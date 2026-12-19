//! Persistent asynchronous job inspection, cancellation, and retention (`MGMT-015`, `MGMT-027`).
//!
//! Every asynchronous job tracks one of six explicit states (`queued`, `running`,
//! `succeeded`, `failed`, `cancellation_requested`, `cancelled`), RFC 3339 UTC
//! timestamps, bounded `0..=100` progress, safe terminal error details, and
//! explicit retention (`DEFAULT_JOB_RETENTION_DAYS`).
//!
//! Commit-boundary atomicity: workers inspect the job row with `FOR UPDATE`
//! inside the same PostgreSQL transaction that commits the target mutation.
//! An already-committed operation remains `succeeded` and can never be
//! overwritten to `cancelled`.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::atomic::Ordering;

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::ApiQuery;

pub(super) const DEFAULT_JOB_RETENTION_DAYS: i32 = 7;
pub(super) const MAX_ACTIVE_JOBS_GLOBAL: i64 = 128;
pub(super) const MAX_ACTIVE_JOBS_PER_ACTOR: i64 = 16;
const JOB_PRUNE_BATCH: i64 = 500;
const DEFAULT_LIST_LIMIT: u32 = 100;
const MAX_LIST_LIMIT: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    CancellationRequested,
    Cancelled,
}

impl JobState {
    #[cfg(test)]
    pub(crate) const ALL: &'static [Self] = &[
        Self::Queued,
        Self::Running,
        Self::Succeeded,
        Self::Failed,
        Self::CancellationRequested,
        Self::Cancelled,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::CancellationRequested => "cancellation_requested",
            Self::Cancelled => "cancelled",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "cancellation_requested" => Some(Self::CancellationRequested),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Running | Self::CancellationRequested
        )
    }

    #[cfg(test)]
    pub(crate) const fn is_terminal(self) -> bool {
        !self.is_active()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct JobDto {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) state: String,
    pub(crate) actor: String,
    pub(crate) target_zone: Option<String>,
    pub(crate) progress_percent: i16,
    pub(crate) progress_message: String,
    pub(crate) result: Option<Value>,
    pub(crate) error_code: Option<String>,
    pub(crate) error_message: Option<String>,
    pub(crate) retention_days: i32,
    pub(crate) created_at: String,
    pub(crate) started_at: Option<String>,
    pub(crate) completed_at: Option<String>,
    pub(crate) updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct JobListDto {
    pub(crate) items: Vec<JobDto>,
    pub(crate) retention_days: i32,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct JobListQuery {
    pub(super) state: Option<String>,
    pub(super) limit: Option<u32>,
}

macro_rules! job_select_columns {
    () => {
        "id, kind, state, actor, target_zone, progress_percent, progress_message, \
         result_json AS result, error_code, error_message, retention_days, \
         to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at, \
         to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS started_at, \
         to_char(completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS completed_at, \
         to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS updated_at"
    };
}

pub(crate) fn clamp_progress(percent: i16) -> i16 {
    percent.clamp(0, 100)
}

pub(super) fn validate_job_id(raw: &str) -> Result<&str, ApiError> {
    let valid = raw.strip_prefix("job_").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !valid {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidPathParameter,
            "job_id must match job_<32 lowercase hex characters>",
        )
        .with_field("job_id"));
    }
    Ok(raw)
}

pub(super) fn generate_job_id() -> Result<String, ApiError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| ApiError::internal("failed to generate secure random job identifier"))?;
    let mut out = String::with_capacity(4 + 32);
    out.push_str("job_");
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Convert any `ApiError` into a safe terminal `(error_code, error_message)`
/// pair guaranteed free of SQL, credentials, or stack traces (`MGMT-025`, `MGMT-027`).
pub(super) fn safe_terminal_error(error: &ApiError) -> (String, String) {
    let (code, message) = error.safe_parts();
    if code == ErrorCode::Internal {
        (
            ErrorCode::Internal.as_str().to_string(),
            "asynchronous job failed on the server".to_string(),
        )
    } else {
        let truncated = if message.len() > 512 {
            format!("{}...", &message[..509])
        } else {
            message.to_string()
        };
        (code.as_str().to_string(), truncated)
    }
}

/// Delete only expired terminal jobs (`succeeded`, `failed`, `cancelled`) whose
/// explicit `retention_days` window has elapsed. Active jobs (`queued`,
/// `running`, `cancellation_requested`) are NEVER removed (`MGMT-027`).
pub async fn prune_expired_terminal_jobs(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        r#"DELETE FROM jobs
           WHERE ctid IN (
               SELECT ctid FROM jobs
               WHERE state IN ('succeeded', 'failed', 'cancelled')
                 AND completed_at IS NOT NULL
                 AND completed_at < NOW() - make_interval(days => retention_days)
               LIMIT $1
           )"#,
    )
    .bind(JOB_PRUNE_BATCH)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Redact configuration-secret keys inside job results (`SEC-011`) without
/// altering DNS record RDATA fields in zone exports.
pub(crate) fn redact_job_result(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let lower = k.to_ascii_lowercase();
                    let is_config_secret = lower.contains("secret")
                        || lower.contains("password")
                        || lower.contains("token")
                        || lower.contains("authorization")
                        || lower.contains("private_key")
                        || lower == "credential"
                        || lower == "credentials";
                    if is_config_secret {
                        (k, Value::String("[REDACTED]".to_string()))
                    } else {
                        (k, redact_job_result(v))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_job_result).collect()),
        other => other,
    }
}

/// Insert a new `queued` job inside the caller's PostgreSQL transaction while
/// enforcing bounded active job caps fail-closed.
pub(super) async fn enqueue_job_tx(
    tx: &mut Transaction<'_, Postgres>,
    kind: &str,
    actor: &str,
    target_zone: Option<&str>,
    progress_message: &str,
    retention_days: i32,
) -> Result<JobDto, ApiError> {
    let active_total = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*)::BIGINT FROM jobs WHERE state IN ('queued', 'running', 'cancellation_requested')",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    if active_total >= MAX_ACTIVE_JOBS_GLOBAL {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Overloaded,
            "too many active asynchronous jobs; retry shortly",
        )
        .with_header(header::RETRY_AFTER, HeaderValue::from_static("5")));
    }

    let active_actor = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*)::BIGINT FROM jobs WHERE actor = $1 AND state IN ('queued', 'running', 'cancellation_requested')",
    )
    .bind(actor)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    if active_actor >= MAX_ACTIVE_JOBS_PER_ACTOR {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Overloaded,
            "too many active asynchronous jobs for this principal; wait for completion or cancel an active job",
        )
        .with_header(header::RETRY_AFTER, HeaderValue::from_static("5")));
    }

    let job_id = generate_job_id()?;
    sqlx::query_as::<_, JobDto>(concat!(
        "INSERT INTO jobs (id, kind, state, actor, target_zone, progress_percent, progress_message, retention_days) \
         VALUES ($1, $2, 'queued', $3, $4, 0, $5, $6) \
         RETURNING ",
        job_select_columns!()
    ))
    .bind(&job_id)
    .bind(kind)
    .bind(actor)
    .bind(target_zone)
    .bind(progress_message)
    .bind(retention_days.clamp(1, 365))
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)
}

/// Atomically transition a `queued` job to `running`. Returns `false` if the
/// job was already cancelled or no longer queued.
pub(super) async fn mark_running(
    pool: &PgPool,
    job_id: &str,
    progress_percent: i16,
    progress_message: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        r#"UPDATE jobs
           SET state = 'running',
               started_at = COALESCE(started_at, NOW()),
               progress_percent = $2,
               progress_message = $3,
               updated_at = NOW()
           WHERE id = $1 AND state = 'queued'"#,
    )
    .bind(job_id)
    .bind(clamp_progress(progress_percent))
    .bind(progress_message)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Update bounded progress while a job is still `running` or
/// `cancellation_requested`.
pub(super) async fn update_progress(
    pool: &PgPool,
    job_id: &str,
    progress_percent: i16,
    progress_message: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"UPDATE jobs
           SET progress_percent = $2,
               progress_message = $3,
               updated_at = NOW()
           WHERE id = $1 AND state IN ('running', 'cancellation_requested')"#,
    )
    .bind(job_id)
    .bind(clamp_progress(progress_percent))
    .bind(progress_message)
    .execute(pool)
    .await?;
    Ok(())
}

/// Commit-boundary check inside the mutation transaction: locks the job row
/// `FOR UPDATE`. Returns `Ok(true)` if the job was marked `succeeded` inside
/// `tx` (ready for the caller to `COMMIT`), or `Ok(false)` if cancellation was
/// requested before commit (caller MUST roll back `tx` and call
/// `finalize_cancelled`).
pub(super) async fn commit_or_detect_cancel_tx(
    tx: &mut Transaction<'_, Postgres>,
    job_id: &str,
    result_json: &Value,
    progress_message: &str,
) -> Result<bool, ApiError> {
    let current_state: Option<String> =
        sqlx::query_scalar("SELECT state FROM jobs WHERE id = $1 FOR UPDATE")
            .bind(job_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(ApiError::internal)?;

    match current_state.as_deref() {
        Some("running") => {
            let redacted_result = redact_job_result(result_json.clone());
            sqlx::query(
                r#"UPDATE jobs
                   SET state = 'succeeded',
                       progress_percent = 100,
                       progress_message = $2,
                       result_json = $3,
                       error_code = NULL,
                       error_message = NULL,
                       completed_at = NOW(),
                       updated_at = NOW()
                   WHERE id = $1"#,
            )
            .bind(job_id)
            .bind(progress_message)
            .bind(&redacted_result)
            .execute(&mut **tx)
            .await
            .map_err(ApiError::internal)?;
            Ok(true)
        }
        Some("cancellation_requested") | Some("cancelled") => Ok(false),
        other => Err(ApiError::internal(format!(
            "unexpected job state at commit boundary: {other:?}"
        ))),
    }
}

pub(super) async fn finalize_cancelled(
    pool: &PgPool,
    job_id: &str,
    progress_message: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"UPDATE jobs
           SET state = 'cancelled',
               progress_message = $2,
               completed_at = COALESCE(completed_at, NOW()),
               updated_at = NOW()
           WHERE id = $1 AND state IN ('queued', 'running', 'cancellation_requested')"#,
    )
    .bind(job_id)
    .bind(progress_message)
    .execute(pool)
    .await?;
    Ok(())
}

pub(super) async fn finalize_failed(
    pool: &PgPool,
    job_id: &str,
    error_code: &str,
    error_message: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"UPDATE jobs
           SET state = 'failed',
               progress_message = 'job failed',
               error_code = $2,
               error_message = $3,
               completed_at = COALESCE(completed_at, NOW()),
               updated_at = NOW()
           WHERE id = $1 AND state IN ('queued', 'running', 'cancellation_requested')"#,
    )
    .bind(job_id)
    .bind(error_code)
    .bind(error_message)
    .execute(pool)
    .await?;
    Ok(())
}

/// Transition orphaned `running` or `cancellation_requested` jobs left behind
/// by an abrupt process termination into `failed` on startup.
pub(crate) async fn reconcile_interrupted_jobs(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        r#"UPDATE jobs
           SET state = 'failed',
               progress_message = 'job interrupted by process restart',
               error_code = 'process_restarted',
               error_message = 'job was still running when the server restarted',
               completed_at = COALESCE(completed_at, NOW()),
               updated_at = NOW()
           WHERE state IN ('running', 'cancellation_requested')"#,
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

pub(super) async fn list_jobs(
    State(state): State<ApiState>,
    ApiQuery(query): ApiQuery<JobListQuery>,
) -> Result<Json<JobListDto>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if !(1..=MAX_LIST_LIMIT).contains(&limit) {
        return Err(ApiError::bad_request_field(
            ErrorCode::ValueOutOfRange,
            "limit",
            format!("limit must be between 1 and {MAX_LIST_LIMIT}"),
        )
        .with_param("min", 1)
        .with_param("max", MAX_LIST_LIMIT));
    }

    let state_filter = match query.state.as_deref() {
        Some(raw) => match JobState::parse(raw) {
            Some(parsed) => Some(parsed.as_str()),
            None => {
                return Err(ApiError::bad_request_field(
                    ErrorCode::InvalidQuery,
                    "state",
                    "state must be one of queued, running, succeeded, failed, cancellation_requested, cancelled",
                ));
            }
        },
        None => None,
    };

    let items = if let Some(filter) = state_filter {
        sqlx::query_as::<_, JobDto>(concat!(
            "SELECT ",
            job_select_columns!(),
            " FROM jobs WHERE state = $1 ORDER BY created_at DESC, id DESC LIMIT $2"
        ))
        .bind(filter)
        .bind(i64::from(limit))
        .fetch_all(&state.pool)
        .await
        .map_err(ApiError::internal)?
    } else {
        sqlx::query_as::<_, JobDto>(concat!(
            "SELECT ",
            job_select_columns!(),
            " FROM jobs ORDER BY created_at DESC, id DESC LIMIT $1"
        ))
        .bind(i64::from(limit))
        .fetch_all(&state.pool)
        .await
        .map_err(ApiError::internal)?
    };

    Ok(Json(JobListDto {
        items,
        retention_days: state.job_retention_days.load(Ordering::Relaxed),
    }))
}

pub(super) async fn get_job(
    State(state): State<ApiState>,
    Path(job_id): Path<String>,
) -> Result<Json<JobDto>, ApiError> {
    let job_id = validate_job_id(&job_id)?;
    let job = sqlx::query_as::<_, JobDto>(concat!(
        "SELECT ",
        job_select_columns!(),
        " FROM jobs WHERE id = $1"
    ))
    .bind(job_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::not_found(ErrorCode::JobNotFound, "job not found"))?;
    Ok(Json(job))
}

pub(super) async fn cancel_job(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    Path(job_id): Path<String>,
) -> Result<Json<JobDto>, ApiError> {
    let job_id = validate_job_id(&job_id)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;

    let existing = sqlx::query_as::<_, JobDto>(concat!(
        "SELECT ",
        job_select_columns!(),
        " FROM jobs WHERE id = $1 FOR UPDATE"
    ))
    .bind(job_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::not_found(ErrorCode::JobNotFound, "job not found"))?;

    let prev_state = existing.state.clone();
    let updated = match JobState::parse(&existing.state) {
        Some(JobState::Queued) => sqlx::query_as::<_, JobDto>(concat!(
            "UPDATE jobs \
             SET state = 'cancelled', \
                 progress_message = 'cancelled before execution', \
                 completed_at = NOW(), \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        ))
        .bind(job_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?,
        Some(JobState::Running) => sqlx::query_as::<_, JobDto>(concat!(
            "UPDATE jobs \
             SET state = 'cancellation_requested', \
                 progress_message = 'cancellation requested', \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        ))
        .bind(job_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?,
        // Cancellation requested or any terminal state (`succeeded`, `failed`,
        // `cancelled`) MUST preserve the actual persisted outcome (MGMT-027).
        _ => existing,
    };

    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "job.cancel",
            resource_type: "job",
            resource_name: &updated.id,
            zone_name: updated.target_zone.as_deref().unwrap_or(""),
            zone_revision: None,
            detail: serde_json::json!({
                "job_id": updated.id,
                "kind": updated.kind,
                "previous_state": prev_state,
                "resulting_state": updated.state,
            }),
        },
    )
    .await?;

    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Json(updated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_states_cover_all_six_mgmt027_states_and_active_terminal_partition() {
        let names: Vec<&str> = JobState::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "queued",
                "running",
                "succeeded",
                "failed",
                "cancellation_requested",
                "cancelled",
            ]
        );
        for state in JobState::ALL {
            assert_eq!(JobState::parse(state.as_str()), Some(*state));
            assert_ne!(state.is_active(), state.is_terminal());
        }
        assert!(JobState::Queued.is_active());
        assert!(JobState::Running.is_active());
        assert!(JobState::CancellationRequested.is_active());
        assert!(JobState::Succeeded.is_terminal());
        assert!(JobState::Failed.is_terminal());
        assert!(JobState::Cancelled.is_terminal());
        assert_eq!(JobState::parse("unknown"), None);
    }

    #[test]
    fn job_id_validation_rejects_malformed_and_path_traversal_inputs() {
        let generated = generate_job_id().expect("generate_job_id must succeed");
        assert!(validate_job_id(&generated).is_ok());
        for bad in [
            "",
            "job_",
            "job_1234",
            "prev_0123456789abcdef0123456789abcdef",
            "job_0123456789ABCDEF0123456789ABCDEF",
            "job_0123456789abcdef0123456789abcdeg",
            "../etc/passwd",
            "job_0123456789abcdef0123456789abcdef/extra",
        ] {
            let err = validate_job_id(bad).expect_err(&format!("must reject {bad:?}"));
            assert_eq!(err.code(), ErrorCode::InvalidPathParameter);
        }
    }

    #[test]
    fn progress_is_clamped_and_internal_errors_never_leak_sql_or_secrets() {
        assert_eq!(clamp_progress(-50), 0);
        assert_eq!(clamp_progress(0), 0);
        assert_eq!(clamp_progress(42), 42);
        assert_eq!(clamp_progress(150), 100);

        let internal =
            ApiError::internal("FATAL: password authentication failed for user postgres");
        let (code, msg) = safe_terminal_error(&internal);
        assert_eq!(code, "internal");
        assert!(!msg.contains("postgres"));
        assert!(!msg.contains("password"));

        let conflict = ApiError::conflict(ErrorCode::ZoneExists, "zone already exists");
        let (code, msg) = safe_terminal_error(&conflict);
        assert_eq!(code, "zone_exists");
        assert_eq!(msg, "zone already exists");
    }

    #[test]
    fn sec011_redact_job_result_masks_config_secrets_without_altering_dns_rdata() {
        let sample_secret = "a".repeat(24);
        let sample_token = "b".repeat(24);
        let sample_pw = "c".repeat(20);
        let input = serde_json::json!({
            "webhook_secret": sample_secret,
            "api_token": sample_token,
            "nested": {
                "db_password": sample_pw,
                "rdata": "\"secret=public-txt-record-value\""
            }
        });
        let redacted = redact_job_result(input);
        assert_eq!(redacted["webhook_secret"], "[REDACTED]");
        assert_eq!(redacted["api_token"], "[REDACTED]");
        assert_eq!(redacted["nested"]["db_password"], "[REDACTED]");
        assert_eq!(
            redacted["nested"]["rdata"],
            "\"secret=public-txt-record-value\""
        );
    }
}
