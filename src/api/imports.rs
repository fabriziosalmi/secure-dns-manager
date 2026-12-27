//! Side-effect-free canonical JSON import previews and revision-bound apply.

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::jobs;
use crate::config::ApiRole;

use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::{ApiJson, ApiQuery};
use super::models::{CreateRecord, RecordDto, ZoneDto};
use super::validation::{
    canonical_dns_name, canonical_rdata_wire, invalid_rdata, name_error, next_serial,
    present_stored_rdata, validate_record, validate_soa, zone_record_error,
};
use axum::Json;
use axum::extract::{Extension, State};
use axum::http::header::{CONTENT_TYPE, IF_NONE_MATCH, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest;
use sqlx::{Postgres, QueryBuilder, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) const MAX_IMPORT_RECORDS: usize = 10_000;
const MAX_IMPORT_PLAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_CANONICALIZATION_NOTICES: usize = 200;
const IMPORT_PREVIEW_TTL_SECONDS: i64 = 900;
const MAX_ACTIVE_PREVIEWS_PER_ACTOR: i64 = 64;
const MAX_ACTIVE_PREVIEWS_GLOBAL: i64 = 4_096;
const PREVIEW_PRUNE_BATCH: i64 = 500;
pub(super) const IMPORT_FORMAT: &str = "secure-dns-manager.zone-export";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum ImportMode {
    Create,
    Replace,
}

impl ImportMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Replace => "replace",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportDocument {
    format: String,
    version: u8,
    exported_at: String,
    zone: ImportZone,
    records: Vec<ImportRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ImportZone {
    name: String,
    active: bool,
    soa: ImportSoa,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ImportSoa {
    mname: String,
    rname: String,
    serial: i64,
    refresh: i64,
    retry: i64,
    expire: i64,
    minimum: i64,
    ttl: i32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ImportRecord {
    name: String,
    rtype: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rtype_code: Option<u16>,
    rclass: String,
    ttl: i32,
    rdata: String,
    active: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalizationNotice {
    scope: &'static str,
    owner: String,
    field: &'static str,
    before: String,
    after: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportValidateQuery {
    mode: ImportMode,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportModeQuery {
    mode: ImportMode,
    #[serde(default, rename = "async")]
    async_mode: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct RecordChange {
    action: &'static str,
    before: Option<ImportRecord>,
    after: Option<ImportRecord>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct FieldChange {
    field: &'static str,
    current: Value,
    imported: Value,
    effective: Value,
}

#[derive(Clone, Debug, Serialize)]
struct ImportPlanCore {
    schema_version: u8,
    mode: ImportMode,
    zone: String,
    base_etag: Option<String>,
    source_serial: i64,
    effective_serial: i64,
    creates: usize,
    updates: usize,
    deletes: usize,
    record_changes: Vec<RecordChange>,
    soa_changes: Vec<FieldChange>,
    conflicts: Vec<String>,
    /// One stable code per conflict, in the same order (MGMT-025), so a
    /// client can show the conflict in its own language.
    conflict_codes: Vec<&'static str>,
    warnings: Vec<String>,
    /// One stable code per warning, in the same order.
    warning_codes: Vec<&'static str>,
    /// Explicit report of any formatting/casing normalization applied during
    /// import preparation (IO-006). DNS data loss is never allowed.
    canonicalization_notices: Vec<CanonicalizationNotice>,
}

/// The preview warning for a replaced zone whose document serial differs
/// from the serial the server will apply.
const SOURCE_SERIAL_INFORMATIONAL: &str = "source_serial_informational";
/// The preview warning emitted when one or more input fields were
/// re-canonicalized (formatting/casing/trailing-dot normalization; IO-006).
const CANONICALIZATION_APPLIED: &str = "canonicalization_applied";

#[derive(Debug, Serialize)]
pub(super) struct ImportPreview {
    #[serde(flatten)]
    core: ImportPlanCore,
    plan_hash: String,
    preview_id: Option<String>,
    preview_expires_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct ImportResult {
    schema_version: u8,
    mode: ImportMode,
    zone: ZoneDto,
    changed: bool,
    creates: usize,
    updates: usize,
    deletes: usize,
    source_serial: i64,
    effective_serial: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RecordKey {
    name: String,
    rtype: String,
    rclass: String,
    rdata_wire: Vec<u8>,
}

#[derive(Clone)]
struct PreparedDocument {
    zone: ImportZone,
    records: Vec<ImportRecord>,
    canonicalization_notices: Vec<CanonicalizationNotice>,
    canonicalization_total: usize,
}

#[derive(Clone)]
struct Snapshot {
    zone: Option<ZoneDto>,
    records: Vec<RecordDto>,
}

fn generate_preview_id() -> Result<String, ApiError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| {
        ApiError::internal("failed to generate secure random import preview identifier")
    })?;
    let mut out = String::with_capacity(5 + 32);
    out.push_str("prev_");
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

async fn issue_preview_token(
    pool: &sqlx::PgPool,
    preview: &ImportPreview,
    actor: &str,
) -> Result<(String, String), ApiError> {
    let preview_id = generate_preview_id()?;
    // Bounded opportunistic prune so expired rows never cause unbounded DELETE scans.
    let _ = sqlx::query(
        r#"DELETE FROM import_previews
           WHERE ctid IN (
               SELECT ctid FROM import_previews
               WHERE expires_at < now() - interval '1 hour'
               LIMIT $1
           )"#,
    )
    .bind(PREVIEW_PRUNE_BATCH)
    .execute(pool)
    .await;

    // Evict oldest unconsumed previews for this principal above the per-actor cap.
    let _ = sqlx::query(
        r#"DELETE FROM import_previews
           WHERE ctid IN (
               SELECT ctid FROM import_previews
               WHERE actor = $1 AND consumed_at IS NULL AND expires_at > now()
               ORDER BY created_at DESC
               OFFSET $2
           )"#,
    )
    .bind(actor)
    .bind(MAX_ACTIVE_PREVIEWS_PER_ACTOR - 1)
    .execute(pool)
    .await;

    // Enforce global active preview cap fail-closed to prevent table/WAL bloat.
    let active_total = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*)::BIGINT FROM import_previews WHERE consumed_at IS NULL AND expires_at > now()",
    )
    .fetch_one(pool)
    .await
    .map_err(ApiError::internal)?;
    if active_total >= MAX_ACTIVE_PREVIEWS_GLOBAL {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Overloaded,
            "too many active import previews; retry shortly",
        )
        .with_header(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("5"),
        ));
    }

    let expires_at = sqlx::query_scalar::<_, String>(
        r#"INSERT INTO import_previews (preview_id, plan_hash, zone_name, mode, base_etag, actor, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, now() + ($7::bigint * interval '1 second'))
           RETURNING to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#,
    )
    .bind(&preview_id)
    .bind(&preview.plan_hash)
    .bind(&preview.core.zone)
    .bind(preview.core.mode.as_str())
    .bind(preview.core.base_etag.as_deref())
    .bind(actor)
    .bind(IMPORT_PREVIEW_TTL_SECONDS)
    .fetch_one(pool)
    .await
    .map_err(ApiError::internal)?;
    Ok((preview_id, expires_at))
}

#[derive(sqlx::FromRow)]
struct StoredImportPreview {
    plan_hash: String,
    zone_name: String,
    mode: String,
    base_etag: Option<String>,
    actor: String,
    expired: bool,
    consumed: bool,
}

async fn consume_preview_token(
    tx: &mut Transaction<'_, Postgres>,
    preview_id: &str,
    preview: &ImportPreview,
    actor: &str,
) -> Result<(), ApiError> {
    let row = sqlx::query_as::<_, StoredImportPreview>(
        r#"SELECT plan_hash, zone_name, mode, base_etag, actor,
                  (expires_at <= now()) AS expired,
                  (consumed_at IS NOT NULL) AS consumed
           FROM import_previews
           WHERE preview_id = $1
           FOR UPDATE"#,
    )
    .bind(preview_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| {
        ApiError::precondition_failed(
            ErrorCode::ImportPreviewInvalid,
            "X-Import-Preview-Id does not match an issued preview; validate the document again",
        )
        .with_param("header", "X-Import-Preview-Id")
    })?;

    if row.consumed {
        return Err(ApiError::precondition_failed(
            ErrorCode::ImportPreviewReused,
            "X-Import-Preview-Id has already been consumed; validate the document again",
        )
        .with_param("header", "X-Import-Preview-Id"));
    }
    if row.expired {
        return Err(ApiError::precondition_failed(
            ErrorCode::ImportPreviewExpired,
            "X-Import-Preview-Id has expired; validate the document again",
        )
        .with_param("header", "X-Import-Preview-Id"));
    }
    if row.actor != actor
        || row.plan_hash != preview.plan_hash
        || row.zone_name != preview.core.zone
        || row.mode != preview.core.mode.as_str()
        || row.base_etag != preview.core.base_etag
    {
        return Err(ApiError::precondition_failed(
            ErrorCode::ImportPreviewInvalid,
            "X-Import-Preview-Id is bound to a different principal, plan, zone, mode, or revision",
        )
        .with_param("header", "X-Import-Preview-Id"));
    }

    sqlx::query("UPDATE import_previews SET consumed_at = now() WHERE preview_id = $1")
        .bind(preview_id)
        .execute(&mut **tx)
        .await
        .map_err(ApiError::internal)?;
    Ok(())
}

pub(super) async fn validate_import(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiQuery(query): ApiQuery<ImportValidateQuery>,
    ApiJson(document): ApiJson<ImportDocument>,
) -> Result<Json<ImportPreview>, ApiError> {
    let prepared = prepare_document(document)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    let snapshot = load_snapshot(&mut tx, &prepared.zone.name, false).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    let mut preview = make_preview(query.mode, &prepared, &snapshot)?;
    check_plan_size(&preview)?;
    // Only admin principals can apply imports; keep ReadOnly previews strictly
    // zero-write against PostgreSQL (F-01).
    if preview.core.conflicts.is_empty() && ctx.role == ApiRole::Admin {
        let (preview_id, expires_at) =
            issue_preview_token(&state.pool, &preview, ctx.principal_id.as_ref()).await?;
        preview.preview_id = Some(preview_id);
        preview.preview_expires_at = Some(expires_at);
        check_plan_size(&preview)?;
    }
    Ok(Json(preview))
}

pub(super) async fn apply_import(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiQuery(query): ApiQuery<ImportModeQuery>,
    headers: HeaderMap,
    ApiJson(document): ApiJson<ImportDocument>,
) -> Result<Response, ApiError> {
    let prepared = prepare_document(document)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let snapshot = load_snapshot(&mut tx, &prepared.zone.name, true).await?;
    check_precondition(&headers, query.mode, snapshot.zone.as_ref())?;
    let preview = make_preview(query.mode, &prepared, &snapshot)?;
    if !preview.core.conflicts.is_empty() {
        return Err(ApiError::conflict(
            ErrorCode::ImportConflict,
            preview.core.conflicts.join("; "),
        ));
    }
    let supplied_plan = headers
        .get("x-import-plan")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::precondition_required(
                "X-Import-Plan",
                "X-Import-Plan from the reviewed preview is required",
            )
        })?;
    if supplied_plan != preview.plan_hash {
        return Err(ApiError::precondition_failed(
            ErrorCode::ImportPlanStale,
            "the import plan changed since the preview; validate the document again",
        )
        .with_param("header", "X-Import-Plan"));
    }
    let supplied_preview_id = headers
        .get("x-import-preview-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::precondition_required(
                "X-Import-Preview-Id",
                "X-Import-Preview-Id from the reviewed preview is required",
            )
        })?;
    consume_preview_token(
        &mut tx,
        supplied_preview_id,
        &preview,
        ctx.principal_id.as_ref(),
    )
    .await?;

    if query.async_mode {
        let retention_days = state
            .job_retention_days
            .load(std::sync::atomic::Ordering::Relaxed);
        let job = jobs::enqueue_job_tx(
            &mut tx,
            "zone_import",
            ctx.principal_id.as_ref(),
            Some(&prepared.zone.name),
            "queued for asynchronous zone import",
            retention_days,
        )
        .await?;
        tx.commit().await.map_err(ApiError::internal)?;

        let job_id = job.id.clone();
        let pool = state.pool.clone();
        let worker_ctx = ctx.clone();
        let worker_headers = headers.clone();
        let expected_plan_hash = preview.plan_hash.clone();
        let preview_id_owned = supplied_preview_id.to_string();
        let mode = query.mode;
        let auth = state.auth.clone();
        let mut tasks = state.import_tasks.lock().await;
        // Reap finished handles so the set never grows without bound.
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            run_async_import_job(
                pool,
                auth,
                worker_ctx,
                job_id,
                mode,
                worker_headers,
                prepared,
                expected_plan_hash,
                preview_id_owned,
            )
            .await;
        });
        drop(tasks);

        let mut response = (StatusCode::ACCEPTED, Json(&job)).into_response();
        if let Ok(location) = HeaderValue::from_str(&format!("/api/v1/jobs/{}", job.id)) {
            response.headers_mut().insert(LOCATION, location);
        }
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        return Ok(response);
    }

    let (zone, changed) = match query.mode {
        ImportMode::Create => {
            let zone = insert_zone(&mut tx, &prepared.zone).await?;
            insert_records(&mut tx, zone.id, &prepared.records).await?;
            (zone, true)
        }
        ImportMode::Replace => {
            let current = snapshot
                .zone
                .as_ref()
                .expect("replace conflicts are rejected before apply");
            if preview.core.creates + preview.core.updates + preview.core.deletes == 0
                && preview.core.soa_changes.is_empty()
            {
                // Commit so the single-use preview_id is consumed while leaving
                // the zone row and revision untouched.
                tx.commit().await.map_err(ApiError::internal)?;
                let result = ImportResult {
                    schema_version: 1,
                    mode: query.mode,
                    zone: current.clone(),
                    changed: false,
                    creates: 0,
                    updates: 0,
                    deletes: 0,
                    source_serial: prepared.zone.soa.serial,
                    effective_serial: current.soa_serial,
                };
                return Ok(super::etag::response_with_serial(
                    Json(result),
                    current.id,
                    current.revision,
                    current.soa_serial,
                ));
            }
            let serial = next_serial(current.soa_serial)?;
            apply_record_diff(&mut tx, current.id, &snapshot.records, &prepared.records).await?;
            let revision = current.revision.checked_add(1).ok_or_else(|| {
                ApiError::conflict(
                    ErrorCode::ZoneRevisionExhausted,
                    "zone management revision is exhausted",
                )
            })?;
            let zone = update_zone(&mut tx, current.id, revision, serial, &prepared.zone).await?;
            (zone, true)
        }
    };
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: match query.mode {
                ImportMode::Create => "import.create",
                ImportMode::Replace => "import.replace",
            },
            resource_type: "import",
            resource_name: &zone.name,
            zone_name: &zone.name,
            zone_revision: Some(zone.revision),
            detail: serde_json::json!({
                "zone_id": zone.id,
                "preview_id": supplied_preview_id,
                "creates": preview.core.creates,
                "updates": preview.core.updates,
                "deletes": preview.core.deletes,
                "effective_serial": zone.soa_serial,
            }),
        },
    )
    .await?;
    super::records::ensure_zone_signable(&mut tx, state.auth.as_ref(), &zone.name).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    let result = ImportResult {
        schema_version: 1,
        mode: query.mode,
        zone: zone.clone(),
        changed,
        creates: preview.core.creates,
        updates: preview.core.updates,
        deletes: preview.core.deletes,
        source_serial: prepared.zone.soa.serial,
        effective_serial: zone.soa_serial,
    };
    let status = if query.mode == ImportMode::Create {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let mut response = super::etag::response_with_serial(
        (status, Json(result)),
        zone.id,
        zone.revision,
        zone.soa_serial,
    );
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn run_async_import_job(
    pool: sqlx::PgPool,
    auth: Option<crate::auth::AuthEngine>,
    ctx: RequestContext,
    job_id: String,
    mode: ImportMode,
    headers: HeaderMap,
    prepared: PreparedDocument,
    expected_plan_hash: String,
    preview_id: String,
) {
    let _ = jobs::prune_expired_terminal_jobs(&pool).await;
    match jobs::mark_running(&pool, &job_id, 10, "starting asynchronous zone import").await {
        Ok(true) => {}
        Ok(false) => return,
        Err(err) => {
            tracing::error!(job_id = %job_id, error = %err, "failed to claim queued import job");
            return;
        }
    }

    match execute_async_import_tx(
        &pool,
        auth.as_ref(),
        &ctx,
        &job_id,
        mode,
        &headers,
        &prepared,
        &expected_plan_hash,
        &preview_id,
    )
    .await
    {
        Ok(AsyncImportOutcome::Committed) => {}
        Ok(AsyncImportOutcome::CancelledBeforeCommit) => {
            if let Err(finalize_err) =
                jobs::finalize_cancelled(&pool, &job_id, "cancelled before commit").await
            {
                tracing::error!(job_id = %job_id, error = %finalize_err, "failed to finalize cancelled import job");
            }
        }
        Err(err) => {
            let (code, message) = jobs::safe_terminal_error(&err);
            if let Err(finalize_err) = jobs::finalize_failed(&pool, &job_id, &code, &message).await
            {
                tracing::error!(job_id = %job_id, code = %code, error = %finalize_err, "failed to finalize failed import job");
            }
        }
    }
}

enum AsyncImportOutcome {
    Committed,
    CancelledBeforeCommit,
}

#[allow(clippy::too_many_arguments)]
async fn execute_async_import_tx(
    pool: &sqlx::PgPool,
    auth: Option<&crate::auth::AuthEngine>,
    ctx: &RequestContext,
    job_id: &str,
    mode: ImportMode,
    headers: &HeaderMap,
    prepared: &PreparedDocument,
    expected_plan_hash: &str,
    preview_id: &str,
) -> Result<AsyncImportOutcome, ApiError> {
    let mut tx = pool.begin().await.map_err(ApiError::internal)?;
    let snapshot = load_snapshot(&mut tx, &prepared.zone.name, true).await?;
    let _ = jobs::update_progress(pool, job_id, 50, "validating and applying zone import").await;

    check_precondition(headers, mode, snapshot.zone.as_ref())?;
    let preview = make_preview(mode, prepared, &snapshot)?;
    if !preview.core.conflicts.is_empty() {
        return Err(ApiError::conflict(
            ErrorCode::ImportConflict,
            preview.core.conflicts.join("; "),
        ));
    }
    if preview.plan_hash != expected_plan_hash {
        return Err(ApiError::precondition_failed(
            ErrorCode::ImportPlanStale,
            "the import plan changed before asynchronous execution could commit",
        ));
    }

    let (zone, changed) = match mode {
        ImportMode::Create => {
            let zone = insert_zone(&mut tx, &prepared.zone).await?;
            insert_records(&mut tx, zone.id, &prepared.records).await?;
            (zone, true)
        }
        ImportMode::Replace => {
            let current = snapshot
                .zone
                .as_ref()
                .expect("replace conflicts are rejected before apply");
            if preview.core.creates + preview.core.updates + preview.core.deletes == 0
                && preview.core.soa_changes.is_empty()
            {
                (current.clone(), false)
            } else {
                let serial = next_serial(current.soa_serial)?;
                apply_record_diff(&mut tx, current.id, &snapshot.records, &prepared.records)
                    .await?;
                let revision = current.revision.checked_add(1).ok_or_else(|| {
                    ApiError::conflict(
                        ErrorCode::ZoneRevisionExhausted,
                        "zone management revision is exhausted",
                    )
                })?;
                let zone =
                    update_zone(&mut tx, current.id, revision, serial, &prepared.zone).await?;
                (zone, true)
            }
        }
    };

    if changed {
        audit::record(
            &mut tx,
            ctx,
            AuditEventRecord {
                action: match mode {
                    ImportMode::Create => "import.create",
                    ImportMode::Replace => "import.replace",
                },
                resource_type: "import",
                resource_name: &zone.name,
                zone_name: &zone.name,
                zone_revision: Some(zone.revision),
                detail: serde_json::json!({
                    "zone_id": zone.id,
                    "job_id": job_id,
                    "preview_id": preview_id,
                    "creates": preview.core.creates,
                    "updates": preview.core.updates,
                    "deletes": preview.core.deletes,
                    "effective_serial": zone.soa_serial,
                }),
            },
        )
        .await?;
    }

    let result = ImportResult {
        schema_version: 1,
        mode,
        zone: zone.clone(),
        changed,
        creates: preview.core.creates,
        updates: preview.core.updates,
        deletes: preview.core.deletes,
        source_serial: prepared.zone.soa.serial,
        effective_serial: zone.soa_serial,
    };
    let result_json = serde_json::to_value(&result).map_err(ApiError::internal)?;

    // Commit-boundary atomicity (MGMT-027): inspect jobs.state FOR UPDATE inside
    // the exact same transaction as the zone mutation. If cancellation was
    // requested before we reached the commit boundary, roll back the zone
    // mutation and report `cancelled`; otherwise commit both atomically as
    // `succeeded`.
    super::records::ensure_zone_signable(&mut tx, auth, &zone.name).await?;
    let should_commit =
        jobs::commit_or_detect_cancel_tx(&mut tx, job_id, &result_json, "zone import committed")
            .await?;
    if !should_commit {
        let _ = tx.rollback().await;
        return Ok(AsyncImportOutcome::CancelledBeforeCommit);
    }

    tx.commit().await.map_err(ApiError::internal)?;
    Ok(AsyncImportOutcome::Committed)
}

fn check_precondition(
    headers: &HeaderMap,
    mode: ImportMode,
    current: Option<&ZoneDto>,
) -> Result<(), ApiError> {
    match mode {
        ImportMode::Create => {
            let supplied = headers
                .get(IF_NONE_MATCH)
                .and_then(|value| value.to_str().ok());
            if supplied != Some("*") {
                return Err(ApiError::precondition_required(
                    "If-None-Match",
                    "If-None-Match: * is required to create an imported zone",
                ));
            }
            if current.is_some() {
                return Err(ApiError::conflict(
                    ErrorCode::ZoneExists,
                    "zone already exists; choose replace and review its preview",
                ));
            }
        }
        ImportMode::Replace => {
            let zone = current.ok_or_else(|| {
                ApiError::not_found(ErrorCode::ZoneNotFound, "zone to replace not found")
            })?;
            super::etag::require_match(headers, zone.id, zone.revision)?;
        }
    }
    Ok(())
}

fn prepare_document(document: ImportDocument) -> Result<PreparedDocument, ApiError> {
    if document.format != IMPORT_FORMAT || document.version != 1 {
        return Err(ApiError::bad_request(
            ErrorCode::UnsupportedImportFormat,
            "unsupported import format or version; expected secure-dns-manager.zone-export v1",
        ));
    }
    if !is_export_timestamp(&document.exported_at) {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidTimestamp,
            "exported_at",
            "must be an RFC 3339 timestamp",
        ));
    }
    let record_count = document.records.len();
    if record_count > MAX_IMPORT_RECORDS {
        return Err(ApiError::payload_too_large(
            ErrorCode::ImportTooManyRecords,
            format!("import exceeds the {MAX_IMPORT_RECORDS} record limit"),
        )
        .with_param("max", MAX_IMPORT_RECORDS));
    }
    let mut zone = document.zone;
    let mut canonicalization_notices = Vec::new();
    let raw_zone_name = zone.name.clone();
    zone.name =
        canonical_dns_name(&zone.name, true).map_err(|error| error.with_field("zone.name"))?;
    if raw_zone_name != zone.name {
        canonicalization_notices.push(CanonicalizationNotice {
            scope: "zone",
            owner: zone.name.clone(),
            field: "name",
            before: raw_zone_name,
            after: zone.name.clone(),
        });
    }
    let raw_mname = zone.soa.mname.clone();
    zone.soa.mname = canonical_dns_name(&zone.soa.mname, false)
        .map_err(|error| error.with_field("zone.soa.mname"))?;
    if raw_mname != zone.soa.mname {
        canonicalization_notices.push(CanonicalizationNotice {
            scope: "zone",
            owner: zone.name.clone(),
            field: "soa.mname",
            before: raw_mname,
            after: zone.soa.mname.clone(),
        });
    }
    let raw_rname = zone.soa.rname.clone();
    zone.soa.rname = canonical_dns_name(&zone.soa.rname, false)
        .map_err(|error| error.with_field("zone.soa.rname"))?;
    if raw_rname != zone.soa.rname {
        canonicalization_notices.push(CanonicalizationNotice {
            scope: "zone",
            owner: zone.name.clone(),
            field: "soa.rname",
            before: raw_rname,
            after: zone.soa.rname.clone(),
        });
    }
    validate_soa(
        &zone.soa.serial,
        &zone.soa.refresh,
        &zone.soa.retry,
        &zone.soa.expire,
        &zone.soa.minimum,
        &zone.soa.ttl,
    )?;

    let mut records = Vec::with_capacity(record_count);
    let mut identities = BTreeSet::new();
    for (index, record) in document.records.into_iter().enumerate() {
        let raw_name = record.name.clone();
        let raw_rtype = record.rtype.clone();
        let raw_rclass = record.rclass.clone();
        let raw_rdata = record.rdata.clone();
        let supplied_rtype_code = record.rtype_code;
        // An export document carries stored rows; read their TXT text the way
        // the server serves it, so exports made before canonical TXT restore
        // the same character-strings.
        let rdata = present_stored_rdata(&record.rtype, record.rdata);
        let input = validate_record(
            CreateRecord {
                name: record.name,
                rtype: record.rtype,
                rclass: record.rclass,
                ttl: record.ttl,
                rdata,
                active: record.active,
            },
            &zone.name,
        )
        .map_err(|error| error.in_import_record(index))?;
        let expected_rtype_code = crate::auth::database::parse_rtype(&input.rtype)
            .map(u16::from)
            .map_err(|error| {
                ApiError::bad_request_field(
                    ErrorCode::InvalidRecordType,
                    "rtype",
                    error.to_string(),
                )
                .in_import_record(index)
            })?;
        if let Some(supplied) = supplied_rtype_code
            && supplied != expected_rtype_code
        {
            return Err(ApiError::bad_request_field(
                ErrorCode::InvalidRecordType,
                "rtype_code",
                format!(
                    "numeric rtype_code {supplied} does not match rtype {} ({expected_rtype_code})",
                    input.rtype
                ),
            )
            .in_import_record(index));
        }
        if raw_name != input.name {
            canonicalization_notices.push(CanonicalizationNotice {
                scope: "record",
                owner: input.name.clone(),
                field: "name",
                before: raw_name,
                after: input.name.clone(),
            });
        }
        if raw_rtype != input.rtype {
            canonicalization_notices.push(CanonicalizationNotice {
                scope: "record",
                owner: input.name.clone(),
                field: "rtype",
                before: raw_rtype,
                after: input.rtype.clone(),
            });
        }
        if raw_rclass != input.rclass {
            canonicalization_notices.push(CanonicalizationNotice {
                scope: "record",
                owner: input.name.clone(),
                field: "rclass",
                before: raw_rclass,
                after: input.rclass.clone(),
            });
        }
        if raw_rdata != input.rdata {
            canonicalization_notices.push(CanonicalizationNotice {
                scope: "record",
                owner: input.name.clone(),
                field: "rdata",
                before: raw_rdata,
                after: input.rdata.clone(),
            });
        }
        let record = ImportRecord {
            name: input.name,
            rtype: input.rtype,
            rtype_code: Some(expected_rtype_code),
            rclass: input.rclass,
            ttl: input.ttl,
            rdata: input.rdata,
            active: input.active,
        };
        // The record API keeps one active and one inactive copy of a record
        // apart (it checks duplicates per state), and an export carries
        // both, so a document may too; two copies in the same state are a
        // duplicate.
        let key = record_key(&record).map_err(|error| error.in_import_record(index))?;
        if !identities.insert((key, record.active)) {
            return Err(ApiError::bad_request(
                ErrorCode::DuplicateRecord,
                "duplicates the canonical RDATA and active state of another record",
            )
            .in_import_record(index));
        }
        records.push(record);
    }
    records.sort_by_key(|record| {
        (
            record_key(record).expect("records were validated"),
            record.active,
        )
    });
    canonicalization_notices.sort();
    let canonicalization_total = canonicalization_notices.len();
    canonicalization_notices.truncate(MAX_CANONICALIZATION_NOTICES);
    validate_complete_zone(&zone, &records)?;
    Ok(PreparedDocument {
        zone,
        records,
        canonicalization_notices,
        canonicalization_total,
    })
}

fn validate_complete_zone(zone: &ImportZone, records: &[ImportRecord]) -> Result<(), ApiError> {
    let origin = crate::protocol::name::DnsName::from_str(&zone.name)
        .map_err(|error| name_error(error).with_field("zone.name"))?;
    let mname = crate::protocol::name::DnsName::from_str(&zone.soa.mname)
        .map_err(|error| name_error(error).with_field("zone.soa.mname"))?;
    let rname = crate::protocol::name::DnsName::from_str(&zone.soa.rname)
        .map_err(|error| name_error(error).with_field("zone.soa.rname"))?;
    let soa = crate::protocol::rdata::SoaData {
        mname,
        rname,
        serial: zone.soa.serial as u32,
        refresh: zone.soa.refresh as u32,
        retry: zone.soa.retry as u32,
        expire: zone.soa.expire as u32,
        minimum: zone.soa.minimum as u32,
    };
    let mut serving = crate::auth::zone::Zone::new(origin.clone(), soa, zone.soa.ttl as u32);
    let mut active_types: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut rrset_counts: HashMap<(String, String, String), usize> = HashMap::new();
    for record in records {
        *rrset_counts
            .entry((
                record.name.clone(),
                record.rtype.clone(),
                record.rclass.clone(),
            ))
            .or_default() += 1;
        if rrset_counts[&(
            record.name.clone(),
            record.rtype.clone(),
            record.rclass.clone(),
        )] > 1_000
        {
            return Err(ApiError::bad_request_field(
                ErrorCode::ImportRrsetTooLarge,
                "records",
                "RRset exceeds the 1000 record import limit",
            )
            .with_param("max", 1_000));
        }
        if !record.active {
            continue;
        }
        active_types
            .entry(record.name.clone())
            .or_default()
            .insert(record.rtype.clone());
        let rtype =
            crate::auth::database::parse_rtype(&record.rtype).map_err(ApiError::internal)?;
        let rclass =
            crate::auth::database::parse_rclass(&record.rclass).map_err(ApiError::internal)?;
        let rdata =
            crate::auth::database::parse_rdata_str(rtype, &record.rdata).map_err(|error| {
                invalid_rdata(format!("invalid RDATA: {error}"), error).with_field("records")
            })?;
        serving
            .add_record(crate::protocol::record::ResourceRecord {
                name: crate::protocol::name::DnsName::from_str(&record.name)
                    .map_err(ApiError::internal)?,
                rtype,
                rclass,
                ttl: record.ttl as u32,
                rdata,
            })
            .map_err(|error| zone_record_error(error).with_field("records"))?;
    }
    for (owner, types) in &active_types {
        if types.contains("CNAME")
            && (owner == &zone.name
                || types
                    .iter()
                    .any(|rtype| !matches!(rtype.as_str(), "CNAME" | "RRSIG" | "NSEC")))
        {
            return Err(ApiError::bad_request_field(
                ErrorCode::CnameConflict,
                "records",
                format!("active CNAME at {owner} conflicts with other data"),
            )
            .with_param("owner", owner.clone()));
        }
    }
    serving
        .validate_dname_owners()
        .and_then(|()| serving.validate_nothing_below_dname())
        .map_err(|error| {
            ApiError::bad_request_field(ErrorCode::DnameConflict, "records", error.to_string())
        })?;
    if let Some(owner) = crate::auth::cds::owner_mixing_delete(&serving) {
        return Err(ApiError::bad_request_field(
            ErrorCode::CdsDeleteConflict,
            "records",
            format!("the CDS or CDNSKEY delete signal at {owner} must be the only active record of its type (RFC 8078 section 4)"),
        )
        .with_param("owner", owner.to_dotted()));
    }
    if zone.active {
        let apex_has_ns = records.iter().any(|record| {
            record.active
                && record.name == zone.name
                && record.rtype == "NS"
                && record.rclass == "IN"
        });
        if !apex_has_ns {
            return Err(ApiError::conflict(
                ErrorCode::ZoneRequiresApexNs,
                "an active imported zone requires an active IN NS record at its apex",
            ));
        }
        serving
            .validate_srv_targets()
            .map_err(|error| zone_record_error(error).with_field("records"))?;
    }
    Ok(())
}

fn make_preview(
    mode: ImportMode,
    prepared: &PreparedDocument,
    snapshot: &Snapshot,
) -> Result<ImportPreview, ApiError> {
    let current = snapshot.zone.as_ref();
    let mut conflicts = Vec::new();
    let mut conflict_codes = Vec::new();
    match (mode, current) {
        (ImportMode::Create, Some(_)) => {
            conflicts
                .push("zone already exists; select replace to review synchronization".to_string());
            conflict_codes.push(ErrorCode::ZoneExists.as_str());
        }
        (ImportMode::Replace, None) => {
            conflicts.push(
                "zone to replace does not exist; select create to import a new zone".to_string(),
            );
            conflict_codes.push(ErrorCode::ZoneNotFound.as_str());
        }
        _ => {}
    }
    let old = stored_records(&snapshot.records)?;
    let mut record_changes = Vec::new();
    let mut creates = 0;
    let mut updates = 0;
    let mut deletes = 0;
    for change in diff_records(&old, &prepared.records)? {
        match change {
            RecordDiff::Create(new) => {
                if mode == ImportMode::Create || current.is_some() {
                    creates += 1;
                    record_changes.push(RecordChange {
                        action: "create",
                        before: None,
                        after: Some(new.clone()),
                    });
                }
            }
            RecordDiff::Update { before, after, .. } => {
                updates += 1;
                record_changes.push(RecordChange {
                    action: "update",
                    before: Some(before.clone()),
                    after: Some(after.clone()),
                });
            }
            RecordDiff::Delete { before, .. } => {
                if current.is_some() {
                    deletes += 1;
                    record_changes.push(RecordChange {
                        action: "delete",
                        before: Some(before.clone()),
                        after: None,
                    });
                }
            }
        }
    }
    record_changes.sort_by_key(change_sort_key);

    let mut soa_changes = Vec::new();
    if let Some(current) = current {
        add_field_change(
            &mut soa_changes,
            "mname",
            &current.soa_mname,
            &prepared.zone.soa.mname,
            &prepared.zone.soa.mname,
        );
        add_field_change(
            &mut soa_changes,
            "rname",
            &current.soa_rname,
            &prepared.zone.soa.rname,
            &prepared.zone.soa.rname,
        );
        add_field_change(
            &mut soa_changes,
            "refresh",
            current.soa_refresh,
            prepared.zone.soa.refresh,
            prepared.zone.soa.refresh,
        );
        add_field_change(
            &mut soa_changes,
            "retry",
            current.soa_retry,
            prepared.zone.soa.retry,
            prepared.zone.soa.retry,
        );
        add_field_change(
            &mut soa_changes,
            "expire",
            current.soa_expire,
            prepared.zone.soa.expire,
            prepared.zone.soa.expire,
        );
        add_field_change(
            &mut soa_changes,
            "minimum",
            current.soa_minimum,
            prepared.zone.soa.minimum,
            prepared.zone.soa.minimum,
        );
        add_field_change(
            &mut soa_changes,
            "ttl",
            current.soa_ttl,
            prepared.zone.soa.ttl,
            prepared.zone.soa.ttl,
        );
        add_field_change(
            &mut soa_changes,
            "active",
            current.active,
            prepared.zone.active,
            prepared.zone.active,
        );
    }
    let changed = creates + updates + deletes > 0 || !soa_changes.is_empty();
    let effective_serial = match current {
        None => prepared.zone.soa.serial,
        Some(current) if changed => next_serial(current.soa_serial)?,
        Some(current) => current.soa_serial,
    };
    let mut warnings = Vec::new();
    let mut warning_codes = Vec::new();
    if let Some(current) = current
        && current.soa_serial != prepared.zone.soa.serial
    {
        warnings.push(format!(
            "source SOA serial {} is informational; the effective serial will be {}",
            prepared.zone.soa.serial, effective_serial
        ));
        warning_codes.push(SOURCE_SERIAL_INFORMATIONAL);
    }
    if prepared.canonicalization_total > 0 {
        let shown = prepared.canonicalization_notices.len();
        let detail = if prepared.canonicalization_total > shown {
            format!(
                "{} input fields were normalized to canonical DNS presentation ({shown} shown in canonicalization_notices); no DNS data was dropped",
                prepared.canonicalization_total
            )
        } else {
            format!(
                "{} input fields were normalized to canonical DNS presentation (see canonicalization_notices); no DNS data was dropped",
                prepared.canonicalization_total
            )
        };
        warnings.push(detail);
        warning_codes.push(CANONICALIZATION_APPLIED);
    }
    let core = ImportPlanCore {
        schema_version: 1,
        mode,
        zone: prepared.zone.name.clone(),
        base_etag: current.map(|zone| zone.etag.clone()),
        source_serial: prepared.zone.soa.serial,
        effective_serial,
        creates,
        updates,
        deletes,
        record_changes,
        soa_changes,
        conflicts,
        conflict_codes,
        warnings,
        warning_codes,
        canonicalization_notices: prepared.canonicalization_notices.clone(),
    };
    let canonical = serde_json::to_vec(&(&core, &prepared.zone, &prepared.records))
        .map_err(ApiError::internal)?;
    let digest = sha2::Sha256::digest(canonical);
    let plan_hash = format!(
        "sha256:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    Ok(ImportPreview {
        core,
        plan_hash,
        preview_id: None,
        preview_expires_at: None,
    })
}

fn add_field_change<T: Serialize + PartialEq>(
    changes: &mut Vec<FieldChange>,
    field: &'static str,
    current: T,
    imported: T,
    effective: T,
) {
    if current != imported {
        changes.push(FieldChange {
            field,
            current: serde_json::to_value(current).expect("serializable value"),
            imported: serde_json::to_value(imported).expect("serializable value"),
            effective: serde_json::to_value(effective).expect("serializable value"),
        });
    }
}

fn is_export_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 27
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'.'
        && bytes[26] == b'Z'
        && bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 4 | 7 | 10 | 13 | 16 | 19 | 26) || byte.is_ascii_digit()
        })
}

fn change_sort_key(change: &RecordChange) -> (RecordKey, bool) {
    let record = change
        .after
        .as_ref()
        .or(change.before.as_ref())
        .expect("change has a record");
    (
        record_key(record).expect("validated record has canonical wire data"),
        record.active,
    )
}

/// One step that turns the stored records of a zone into the records of an
/// import document. Stored records carry their row id.
#[derive(Debug, PartialEq)]
enum RecordDiff<'a> {
    Create(&'a ImportRecord),
    Update {
        id: i64,
        before: &'a ImportRecord,
        after: &'a ImportRecord,
    },
    Delete {
        id: i64,
        before: &'a ImportRecord,
    },
}

/// The stored records with their row ids, in the form the diff compares.
fn stored_records(records: &[RecordDto]) -> Result<Vec<(i64, ImportRecord)>, ApiError> {
    records
        .iter()
        .map(|record| Ok((record.id, import_record_from_dto(record)?)))
        .collect()
}

/// The changes from `old` (stored rows) to `new` (the document), shared by
/// the preview and the apply so their counts are the same (IO-002, IO-003).
///
/// A record's identity is its owner, type, class and canonical wire RDATA. A
/// zone may hold an active and an inactive copy of one identity, so within
/// an identity a document record first matches a stored row in the same
/// state (unchanged, or a TTL update). A document record left without one
/// takes a remaining stored row of the other state, which is a state change
/// (an update), or is created. Every stored row left over is deleted, so a
/// replace leaves exactly the document's records, including when the zone
/// holds two rows of one identity and state. Stored rows are taken in id
/// order, so the plan is deterministic.
fn diff_records<'a>(
    old: &'a [(i64, ImportRecord)],
    new: &'a [ImportRecord],
) -> Result<Vec<RecordDiff<'a>>, ApiError> {
    type Group<'a> = (Vec<(i64, &'a ImportRecord)>, Vec<&'a ImportRecord>);
    let mut groups: BTreeMap<RecordKey, Group<'a>> = BTreeMap::new();
    for (id, record) in old {
        groups
            .entry(record_key(record)?)
            .or_default()
            .0
            .push((*id, record));
    }
    for record in new {
        groups
            .entry(record_key(record)?)
            .or_default()
            .1
            .push(record);
    }
    let mut changes = Vec::new();
    for (mut stored, documented) in groups.into_values() {
        stored.sort_by_key(|(id, _)| *id);
        let mut unmatched = Vec::new();
        for after in documented {
            match stored
                .iter()
                .position(|(_, before)| before.active == after.active)
            {
                Some(index) => {
                    let (id, before) = stored.remove(index);
                    if before.ttl != after.ttl {
                        changes.push(RecordDiff::Update { id, before, after });
                    }
                }
                None => unmatched.push(after),
            }
        }
        for after in unmatched {
            if stored.is_empty() {
                changes.push(RecordDiff::Create(after));
            } else {
                let (id, before) = stored.remove(0);
                changes.push(RecordDiff::Update { id, before, after });
            }
        }
        changes.extend(
            stored
                .into_iter()
                .map(|(id, before)| RecordDiff::Delete { id, before }),
        );
    }
    Ok(changes)
}

fn record_key(record: &ImportRecord) -> Result<RecordKey, ApiError> {
    Ok(RecordKey {
        name: record.name.clone(),
        rtype: record.rtype.clone(),
        rclass: record.rclass.clone(),
        rdata_wire: canonical_rdata_wire(&record.rtype, &record.rdata)?,
    })
}

fn import_record_from_dto(record: &RecordDto) -> Result<ImportRecord, ApiError> {
    let rtype_code = crate::auth::database::parse_rtype(&record.rtype)
        .map(u16::from)
        .ok();
    Ok(ImportRecord {
        name: record.name.clone(),
        rtype: record.rtype.clone(),
        rtype_code,
        rclass: record.rclass.clone(),
        ttl: record.ttl,
        rdata: present_stored_rdata(&record.rtype, record.rdata.clone()),
        active: record.active,
    })
}

async fn load_snapshot(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
    for_update: bool,
) -> Result<Snapshot, ApiError> {
    let query = if for_update {
        r#"SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('"zone-%s-revision-%s"', id, revision) AS etag FROM zones WHERE name=$1 FOR UPDATE"#
    } else {
        r#"SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('"zone-%s-revision-%s"', id, revision) AS etag FROM zones WHERE name=$1"#
    };
    let zone = sqlx::query_as::<_, ZoneDto>(query)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await
        .map_err(ApiError::internal)?;
    let records = if let Some(zone) = &zone {
        sqlx::query_as::<_, RecordDto>(
            "SELECT id, zone_id, name, rtype, rclass, ttl, rdata, active FROM records WHERE zone_id=$1 ORDER BY lower(name) COLLATE \"C\", name COLLATE \"C\", rtype COLLATE \"C\", rclass COLLATE \"C\", ttl, rdata COLLATE \"C\", active",
        )
        .bind(zone.id)
        .fetch_all(&mut **tx)
        .await
        .map_err(ApiError::internal)?
    } else {
        Vec::new()
    };
    Ok(Snapshot { zone, records })
}

fn check_plan_size(preview: &ImportPreview) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec(preview)
        .map_err(ApiError::internal)?
        .len();
    if bytes > MAX_IMPORT_PLAN_BYTES {
        return Err(ApiError::payload_too_large(
            ErrorCode::ImportPreviewTooLarge,
            format!("import preview exceeds the {MAX_IMPORT_PLAN_BYTES} byte response limit"),
        )
        .with_param("max_bytes", MAX_IMPORT_PLAN_BYTES));
    }
    Ok(())
}

async fn insert_zone(
    tx: &mut Transaction<'_, Postgres>,
    zone: &ImportZone,
) -> Result<ZoneDto, ApiError> {
    sqlx::query_as::<_, ZoneDto>(
        r#"INSERT INTO zones (name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('"zone-%s-revision-%s"', id, revision) AS etag"#,
    )
    .bind(&zone.name)
    .bind(&zone.soa.mname)
    .bind(&zone.soa.rname)
    .bind(zone.soa.serial)
    .bind(zone.soa.refresh)
    .bind(zone.soa.retry)
    .bind(zone.soa.expire)
    .bind(zone.soa.minimum)
    .bind(zone.soa.ttl)
    .bind(zone.active)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_import_write_error)
}

async fn update_zone(
    tx: &mut Transaction<'_, Postgres>,
    id: i64,
    revision: i64,
    serial: i64,
    zone: &ImportZone,
) -> Result<ZoneDto, ApiError> {
    sqlx::query_as::<_, ZoneDto>(
        r#"UPDATE zones SET soa_mname=$2, soa_rname=$3, soa_serial=$4, soa_refresh=$5, soa_retry=$6, soa_expire=$7, soa_minimum=$8, soa_ttl=$9, active=$10, revision=$11, updated_at=NOW() WHERE id=$1 RETURNING id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('"zone-%s-revision-%s"', id, revision) AS etag"#,
    )
    .bind(id)
    .bind(&zone.soa.mname)
    .bind(&zone.soa.rname)
    .bind(serial)
    .bind(zone.soa.refresh)
    .bind(zone.soa.retry)
    .bind(zone.soa.expire)
    .bind(zone.soa.minimum)
    .bind(zone.soa.ttl)
    .bind(zone.active)
    .bind(revision)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)
}

async fn insert_records(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: i64,
    records: &[ImportRecord],
) -> Result<(), ApiError> {
    if records.is_empty() {
        return Ok(());
    }
    for batch in records.chunks(8_000) {
        let mut query = QueryBuilder::<Postgres>::new(
            "INSERT INTO records (zone_id,name,rtype,rclass,ttl,rdata,active) ",
        );
        query.push_values(batch, |mut row, record| {
            row.push_bind(zone_id)
                .push_bind(&record.name)
                .push_bind(&record.rtype)
                .push_bind(&record.rclass)
                .push_bind(record.ttl)
                .push_bind(&record.rdata)
                .push_bind(record.active);
        });
        query
            .build()
            .execute(&mut **tx)
            .await
            .map_err(map_import_write_error)?;
    }
    Ok(())
}

async fn apply_record_diff(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: i64,
    old_records: &[RecordDto],
    new_records: &[ImportRecord],
) -> Result<(), ApiError> {
    let old = stored_records(old_records)?;
    let mut deleted = Vec::new();
    let mut updates = Vec::new();
    let mut inserts = Vec::new();
    for change in diff_records(&old, new_records)? {
        match change {
            RecordDiff::Create(record) => inserts.push(record.clone()),
            RecordDiff::Update { id, after, .. } => updates.push((id, after.ttl, after.active)),
            RecordDiff::Delete { id, .. } => deleted.push(id),
        }
    }
    if !deleted.is_empty() {
        sqlx::query("DELETE FROM records WHERE zone_id=$1 AND id=ANY($2)")
            .bind(zone_id)
            .bind(deleted)
            .execute(&mut **tx)
            .await
            .map_err(ApiError::internal)?;
    }
    if !updates.is_empty() {
        let mut query = QueryBuilder::<Postgres>::new(
            "UPDATE records AS r SET ttl=v.ttl, active=v.active FROM (",
        );
        query.push_values(&updates, |mut row, (id, ttl, active)| {
            row.push_bind(id).push_bind(ttl).push_bind(active);
        });
        query.push(") AS v(id, ttl, active) WHERE r.id=v.id AND r.zone_id=");
        query.push_bind(zone_id);
        query
            .build()
            .execute(&mut **tx)
            .await
            .map_err(ApiError::internal)?;
    }
    if !inserts.is_empty() {
        insert_records(tx, zone_id, &inserts).await?;
    }
    Ok(())
}

fn map_import_write_error(error: sqlx::Error) -> ApiError {
    if let sqlx::Error::Database(database) = &error
        && database.code().as_deref() == Some("23505")
    {
        return ApiError::conflict(
            ErrorCode::ImportConflict,
            "zone already exists or import contains duplicate data",
        );
    }
    ApiError::internal(error)
}

#[cfg(test)]
mod demo_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    fn document(records: Vec<ImportRecord>) -> PreparedDocument {
        PreparedDocument {
            zone: ImportZone {
                name: "example.test.".into(),
                active: false,
                soa: ImportSoa {
                    mname: "ns1.example.test.".into(),
                    rname: "hostmaster.example.test.".into(),
                    serial: 42,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                    ttl: 3600,
                },
            },
            records,
            canonicalization_notices: Vec::new(),
            canonicalization_total: 0,
        }
    }

    fn record(rdata: &str, ttl: i32, active: bool) -> ImportRecord {
        ImportRecord {
            name: "www.example.test.".into(),
            rtype: "A".into(),
            rtype_code: Some(1),
            rclass: "IN".into(),
            ttl,
            rdata: rdata.into(),
            active,
        }
    }

    #[test]
    fn preview_hash_binds_mode_source_and_zone_revision_and_noop_keeps_local_serial() {
        let zone = ZoneDto {
            id: 2,
            name: "example.test.".into(),
            soa_mname: "ns1.example.test.".into(),
            soa_rname: "hostmaster.example.test.".into(),
            soa_serial: 41,
            soa_refresh: 3600,
            soa_retry: 900,
            soa_expire: 604800,
            soa_minimum: 300,
            soa_ttl: 3600,
            active: false,
            revision: 7,
            etag: super::super::etag::value(2, 7),
            load_state: None,
        };
        let item = record("192.0.2.1", 300, true);
        let snapshot = Snapshot {
            zone: Some(zone),
            records: vec![],
        };
        let prepared = document(vec![item.clone()]);
        let preview = make_preview(ImportMode::Replace, &prepared, &snapshot).unwrap();
        assert_eq!(preview.core.creates, 1);
        assert_eq!(preview.core.effective_serial, 42);
        assert!(preview.core.base_etag.is_some());
        let create = make_preview(ImportMode::Create, &prepared, &snapshot).unwrap();
        assert_ne!(preview.plan_hash, create.plan_hash);
        assert_eq!(create.core.conflicts.len(), 1);
        assert_eq!(create.core.conflict_codes, ["zone_exists"]);
    }

    fn stored(id: i64, record: &ImportRecord) -> RecordDto {
        RecordDto {
            id,
            zone_id: 2,
            name: record.name.clone(),
            rtype: record.rtype.clone(),
            rclass: record.rclass.clone(),
            ttl: record.ttl,
            rdata: record.rdata.clone(),
            active: record.active,
        }
    }

    fn existing_zone() -> ZoneDto {
        ZoneDto {
            id: 2,
            name: "example.test.".into(),
            soa_mname: "ns1.example.test.".into(),
            soa_rname: "hostmaster.example.test.".into(),
            soa_serial: 42,
            soa_refresh: 3600,
            soa_retry: 900,
            soa_expire: 604800,
            soa_minimum: 300,
            soa_ttl: 3600,
            active: false,
            revision: 7,
            etag: super::super::etag::value(2, 7),
            load_state: None,
        }
    }

    /// Issue #53: an active and an inactive copy of one record are two
    /// identities. Matching is per state first, a leftover pair of opposite
    /// states is one update, and every stored row the document does not
    /// account for is deleted, including a second row of one identity and
    /// state.
    #[test]
    fn the_diff_matches_records_per_identity_and_state() {
        let active = record("192.0.2.1", 300, true);
        let inactive = record("192.0.2.1", 300, false);
        let twins = [(1, active.clone()), (2, inactive.clone())];
        let ids = |changes: Vec<RecordDiff>| -> Vec<String> {
            changes
                .into_iter()
                .map(|change| match change {
                    RecordDiff::Create(after) => format!("create {}", after.active),
                    RecordDiff::Update { id, after, .. } => {
                        format!("update {id} to {} {}", after.active, after.ttl)
                    }
                    RecordDiff::Delete { id, .. } => format!("delete {id}"),
                })
                .collect()
        };
        // The export of a zone holding both copies imports unchanged.
        let both = [active.clone(), inactive.clone()];
        assert_eq!(
            ids(diff_records(&twins, &both).unwrap()),
            Vec::<String>::new()
        );
        // A document without the record deletes both rows.
        assert_eq!(
            ids(diff_records(&twins, &[]).unwrap()),
            ["delete 1", "delete 2"]
        );
        // Only the inactive copy, with a new TTL: the inactive row is updated
        // and the active one deleted.
        let inactive_600 = record("192.0.2.1", 600, false);
        assert_eq!(
            ids(diff_records(&twins, std::slice::from_ref(&inactive_600)).unwrap()),
            ["update 2 to false 600", "delete 1"]
        );
        // A state change of a single copy is one update, not a delete and a
        // create.
        assert_eq!(
            ids(diff_records(&twins[..1], std::slice::from_ref(&inactive)).unwrap()),
            ["update 1 to false 300"]
        );
        // Adding the other copy is one create.
        assert_eq!(
            ids(diff_records(&twins[..1], &both).unwrap()),
            ["create false"]
        );
        // Two stored rows of one identity and state: the lower id is kept.
        let duplicated = [(5, active.clone()), (3, active.clone())];
        assert_eq!(
            ids(diff_records(&duplicated, std::slice::from_ref(&active)).unwrap()),
            ["delete 5"]
        );
    }

    /// Issue #53 through the preview: the counts cover both copies, and the
    /// plan does not depend on the document's record order.
    #[test]
    fn a_replace_preview_counts_both_copies_of_a_record() {
        let active = record("192.0.2.1", 300, true);
        let inactive = record("192.0.2.1", 300, false);
        let other = record("192.0.2.2", 300, true);
        let snapshot = Snapshot {
            zone: Some(existing_zone()),
            records: vec![stored(1, &active), stored(2, &inactive), stored(3, &other)],
        };
        let unchanged = make_preview(
            ImportMode::Replace,
            &document(vec![active.clone(), inactive.clone(), other.clone()]),
            &snapshot,
        )
        .unwrap();
        assert_eq!(
            (
                unchanged.core.creates,
                unchanged.core.updates,
                unchanged.core.deletes
            ),
            (0, 0, 0)
        );
        let without = make_preview(
            ImportMode::Replace,
            &document(vec![other.clone()]),
            &snapshot,
        )
        .unwrap();
        assert_eq!(
            (
                without.core.creates,
                without.core.updates,
                without.core.deletes
            ),
            (0, 0, 2)
        );
        let deleted: Vec<bool> = without
            .core
            .record_changes
            .iter()
            .map(|change| change.before.as_ref().unwrap().active)
            .collect();
        assert_eq!(deleted, [false, true]);
    }

    /// Issue #53: a document may hold an active and an inactive copy of one
    /// record; two copies in the same state are a duplicate. The prepared
    /// order is canonical, so the plan hash does not depend on it.
    #[test]
    fn a_document_may_hold_both_states_of_a_record_but_not_one_state_twice() {
        let parse = |records: Value| {
            prepare_document(
                serde_json::from_value(serde_json::json!({
                    "format": "secure-dns-manager.zone-export",
                    "version": 1,
                    "exported_at": "2026-11-07T00:00:00.000000Z",
                    "zone": {"name": "example.test.", "active": false, "soa": {
                        "mname": "ns1.example.test.", "rname": "hostmaster.example.test.",
                        "serial": 42, "refresh": 3600, "retry": 900, "expire": 604800,
                        "minimum": 300, "ttl": 3600}},
                    "records": records,
                }))
                .unwrap(),
            )
        };
        let www = |active: bool, rdata: &str| serde_json::json!({"name": "www.example.test.", "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": rdata, "active": active});
        let forward = parse(serde_json::json!([
            www(true, "192.0.2.1"),
            www(false, "192.0.2.1")
        ]))
        .unwrap();
        let backward = parse(serde_json::json!([
            www(false, "192.0.2.1"),
            www(true, "192.0.2.1")
        ]))
        .unwrap();
        assert_eq!(forward.records, backward.records);
        assert_eq!(forward.records.len(), 2);
        let snapshot = Snapshot {
            zone: Some(existing_zone()),
            records: vec![],
        };
        assert_eq!(
            make_preview(ImportMode::Replace, &forward, &snapshot)
                .unwrap()
                .plan_hash,
            make_preview(ImportMode::Replace, &backward, &snapshot)
                .unwrap()
                .plan_hash
        );
        let Err(error) = parse(serde_json::json!([
            www(true, "192.0.2.1"),
            www(true, "192.0.2.1")
        ])) else {
            panic!("two active copies of one record were accepted");
        };
        assert_eq!(error.code(), ErrorCode::DuplicateRecord);
        assert_eq!(error.param("record"), Some(&serde_json::json!(2)));
    }

    #[test]
    fn semantic_rdata_is_used_for_deterministic_diff_keys() {
        let first = record("192.0.2.1", 300, true);
        let second = record("192.0.2.1", 300, true);
        assert_eq!(record_key(&first).unwrap(), record_key(&second).unwrap());
        let different = record("192.0.2.2", 300, true);
        assert_ne!(record_key(&first).unwrap(), record_key(&different).unwrap());
    }

    #[test]
    fn import_record_limit_accepts_exact_cap_and_rejects_one_over() {
        let make_doc = |count: usize| -> ImportDocument {
            let mut records = Vec::with_capacity(count);
            if count > 0 {
                records.push(ImportRecord {
                    name: "example.test.".into(),
                    rtype: "NS".into(),
                    rtype_code: Some(2),
                    rclass: "IN".into(),
                    ttl: 3600,
                    rdata: "ns1.example.test.".into(),
                    active: true,
                });
            }
            for i in 1..count {
                records.push(ImportRecord {
                    name: format!("h{i}.example.test."),
                    rtype: "A".into(),
                    rtype_code: Some(1),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: "192.0.2.1".into(),
                    active: true,
                });
            }
            ImportDocument {
                format: IMPORT_FORMAT.into(),
                version: 1,
                exported_at: "2026-12-15T00:00:00.000000Z".into(),
                zone: ImportZone {
                    name: "example.test.".into(),
                    active: true,
                    soa: ImportSoa {
                        mname: "ns1.example.test.".into(),
                        rname: "hostmaster.example.test.".into(),
                        serial: 42,
                        refresh: 3600,
                        retry: 900,
                        expire: 604800,
                        minimum: 300,
                        ttl: 3600,
                    },
                },
                records,
            }
        };

        let at_limit = prepare_document(make_doc(MAX_IMPORT_RECORDS))
            .expect("import with exact MAX_IMPORT_RECORDS must succeed");
        assert_eq!(at_limit.records.len(), MAX_IMPORT_RECORDS);

        let Err(over_limit) = prepare_document(make_doc(MAX_IMPORT_RECORDS + 1)) else {
            panic!("import with MAX_IMPORT_RECORDS + 1 must be rejected");
        };
        assert_eq!(over_limit.code(), ErrorCode::ImportTooManyRecords);
        assert_eq!(
            over_limit.param("max"),
            Some(&serde_json::json!(MAX_IMPORT_RECORDS))
        );
    }

    #[test]
    fn import_plan_byte_limit_accepts_exact_cap_and_rejects_one_over() {
        let make_preview = |warning_len: usize| -> ImportPreview {
            ImportPreview {
                core: ImportPlanCore {
                    schema_version: 1,
                    mode: ImportMode::Create,
                    zone: "example.test.".into(),
                    base_etag: None,
                    source_serial: 1,
                    effective_serial: 1,
                    creates: 0,
                    updates: 0,
                    deletes: 0,
                    record_changes: Vec::new(),
                    soa_changes: Vec::new(),
                    conflicts: Vec::new(),
                    conflict_codes: Vec::new(),
                    warnings: vec!["x".repeat(warning_len)],
                    warning_codes: Vec::new(),
                    canonicalization_notices: Vec::new(),
                },
                plan_hash: "0".repeat(64),
                preview_id: None,
                preview_expires_at: None,
            }
        };

        let base_len = serde_json::to_vec(&make_preview(0)).unwrap().len();
        let exact_warning_len = MAX_IMPORT_PLAN_BYTES - base_len;
        let at_limit = make_preview(exact_warning_len);
        assert_eq!(
            serde_json::to_vec(&at_limit).unwrap().len(),
            MAX_IMPORT_PLAN_BYTES
        );
        check_plan_size(&at_limit).expect("plan at exact MAX_IMPORT_PLAN_BYTES must pass");

        let over_limit = make_preview(exact_warning_len + 1);
        assert_eq!(
            serde_json::to_vec(&over_limit).unwrap().len(),
            MAX_IMPORT_PLAN_BYTES + 1
        );
        let err = check_plan_size(&over_limit)
            .expect_err("plan at MAX_IMPORT_PLAN_BYTES + 1 must be rejected");
        assert_eq!(err.code(), ErrorCode::ImportPreviewTooLarge);
        assert_eq!(
            err.param("max_bytes"),
            Some(&serde_json::json!(MAX_IMPORT_PLAN_BYTES))
        );
    }

    #[test]
    fn io001_rejects_unknown_fields_wrong_format_version_malformed_and_overlimit_documents() {
        // Unknown top-level field must fail deserialization fail-closed.
        let with_unknown = serde_json::json!({
            "format": IMPORT_FORMAT,
            "version": 1,
            "exported_at": "2026-12-15T00:00:00.000000Z",
            "unexpected_field": true,
            "zone": {
                "name": "example.test.",
                "active": false,
                "soa": {
                    "mname": "ns1.example.test.",
                    "rname": "hostmaster.example.test.",
                    "serial": 1,
                    "refresh": 3600,
                    "retry": 900,
                    "expire": 604800,
                    "minimum": 300,
                    "ttl": 3600
                }
            },
            "records": []
        });
        assert!(
            serde_json::from_value::<ImportDocument>(with_unknown).is_err(),
            "unknown field in ImportDocument must be rejected"
        );

        let base_doc = || ImportDocument {
            format: IMPORT_FORMAT.into(),
            version: 1,
            exported_at: "2026-12-15T00:00:00.000000Z".into(),
            zone: ImportZone {
                name: "example.test.".into(),
                active: false,
                soa: ImportSoa {
                    mname: "ns1.example.test.".into(),
                    rname: "hostmaster.example.test.".into(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                    ttl: 3600,
                },
            },
            records: Vec::new(),
        };

        // Wrong format string.
        let mut wrong_format = base_doc();
        wrong_format.format = "bind-zonefile".into();
        assert!(prepare_document(wrong_format).is_err());

        // Unsupported version.
        let mut wrong_version = base_doc();
        wrong_version.version = 2;
        assert!(prepare_document(wrong_version).is_err());

        // Malformed record fails with record index location.
        let mut bad_record = base_doc();
        bad_record.records.push(ImportRecord {
            name: "www.example.test.".into(),
            rtype: "A".into(),
            rtype_code: None,
            rclass: "IN".into(),
            ttl: 300,
            rdata: "not-an-ip".into(),
            active: true,
        });
        let Err(err) = prepare_document(bad_record) else {
            panic!("malformed record must be rejected");
        };
        assert_eq!(err.field(), Some("records"));
        assert_eq!(err.param("record"), Some(&serde_json::json!(1)));
        assert_eq!(err.param("record_field"), Some(&serde_json::json!("rdata")));
    }

    #[test]
    fn io002_repeated_preview_is_byte_identical_and_order_independent() {
        let make_doc = |reversed: bool| {
            let mut records = vec![
                ImportRecord {
                    name: "example.test.".into(),
                    rtype: "NS".into(),
                    rtype_code: Some(2),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: "ns1.example.test.".into(),
                    active: true,
                },
                ImportRecord {
                    name: "a.example.test.".into(),
                    rtype: "A".into(),
                    rtype_code: Some(1),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: "192.0.2.1".into(),
                    active: true,
                },
                ImportRecord {
                    name: "b.example.test.".into(),
                    rtype: "AAAA".into(),
                    rtype_code: Some(28),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: "2001:db8::1".into(),
                    active: true,
                },
            ];
            if reversed {
                records.reverse();
            }
            prepare_document(ImportDocument {
                format: IMPORT_FORMAT.into(),
                version: 1,
                exported_at: "2026-12-15T00:00:00.000000Z".into(),
                zone: ImportZone {
                    name: "example.test.".into(),
                    active: true,
                    soa: ImportSoa {
                        mname: "ns1.example.test.".into(),
                        rname: "hostmaster.example.test.".into(),
                        serial: 7,
                        refresh: 3600,
                        retry: 900,
                        expire: 604800,
                        minimum: 300,
                        ttl: 3600,
                    },
                },
                records,
            })
            .unwrap()
        };

        let empty_snapshot = Snapshot {
            zone: None,
            records: Vec::new(),
        };
        let first = make_preview(ImportMode::Create, &make_doc(false), &empty_snapshot).unwrap();
        let second = make_preview(ImportMode::Create, &make_doc(false), &empty_snapshot).unwrap();
        let reordered = make_preview(ImportMode::Create, &make_doc(true), &empty_snapshot).unwrap();

        let first_bytes = serde_json::to_vec(&first).unwrap();
        let second_bytes = serde_json::to_vec(&second).unwrap();
        let reordered_bytes = serde_json::to_vec(&reordered).unwrap();
        assert_eq!(first_bytes, second_bytes);
        assert_eq!(first_bytes, reordered_bytes);
        assert_eq!(first.plan_hash, reordered.plan_hash);
    }

    #[test]
    fn io004_numeric_rtype_code_mismatch_is_rejected_and_multi_type_wire_round_trip_is_lossless() {
        let make_rec =
            |name: &str, rtype: &str, rtype_code: Option<u16>, rdata: &str, active: bool| {
                ImportRecord {
                    name: name.into(),
                    rtype: rtype.into(),
                    rtype_code,
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: rdata.into(),
                    active,
                }
            };

        // Break-test: mismatched numeric rtype_code must be rejected with invalid_record_type.
        let bad = ImportDocument {
            format: IMPORT_FORMAT.into(),
            version: 1,
            exported_at: "2026-12-15T00:00:00.000000Z".into(),
            zone: ImportZone {
                name: "example.test.".into(),
                active: false,
                soa: ImportSoa {
                    mname: "ns1.example.test.".into(),
                    rname: "hostmaster.example.test.".into(),
                    serial: 10,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                    ttl: 3600,
                },
            },
            records: vec![make_rec(
                "www.example.test.",
                "A",
                Some(28),
                "192.0.2.1",
                true,
            )],
        };
        let Err(err) = prepare_document(bad) else {
            panic!("mismatched rtype_code must be rejected");
        };
        assert_eq!(err.code(), ErrorCode::InvalidRecordType);
        assert_eq!(
            err.param("record_field"),
            Some(&serde_json::json!("rtype_code"))
        );

        // Lossless multi-type round-trip comparing canonical wire bytes.
        let multi = vec![
            make_rec("example.test.", "NS", Some(2), "ns1.example.test.", true),
            make_rec("a.example.test.", "A", Some(1), "192.0.2.10", true),
            make_rec("a.example.test.", "A", Some(1), "192.0.2.10", false),
            make_rec("aaaa.example.test.", "AAAA", Some(28), "2001:db8::1", true),
            make_rec(
                "mx.example.test.",
                "MX",
                Some(15),
                "10 mail.example.test.",
                true,
            ),
            make_rec(
                "txt.example.test.",
                "TXT",
                Some(16),
                "\"hello\" \"world\"",
                true,
            ),
            make_rec(
                "caa.example.test.",
                "CAA",
                Some(257),
                "0 issue \"letsencrypt.org\"",
                true,
            ),
            make_rec(
                "https.example.test.",
                "HTTPS",
                Some(65),
                "1 . alpn=\"h2,h3\" port=8443 ipv4hint=192.0.2.1",
                true,
            ),
            make_rec(
                "opaque.example.test.",
                "TYPE65280",
                Some(65280),
                "\\# 4 deadbeef",
                true,
            ),
        ];
        let prepared = prepare_document(ImportDocument {
            format: IMPORT_FORMAT.into(),
            version: 1,
            exported_at: "2026-12-15T00:00:00.000000Z".into(),
            zone: ImportZone {
                name: "example.test.".into(),
                active: true,
                soa: ImportSoa {
                    mname: "ns1.example.test.".into(),
                    rname: "hostmaster.example.test.".into(),
                    serial: 10,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                    ttl: 3600,
                },
            },
            records: multi.clone(),
        })
        .expect("multi-type document must validate cleanly");

        assert_eq!(prepared.records.len(), multi.len());
        for original in &multi {
            let wire_before = canonical_rdata_wire(&original.rtype, &original.rdata).unwrap();
            let found = prepared
                .records
                .iter()
                .find(|r| {
                    r.name == original.name
                        && r.rtype == original.rtype
                        && r.active == original.active
                })
                .expect("record preserved across prepare");
            assert_eq!(found.rtype_code, original.rtype_code);
            let wire_after = canonical_rdata_wire(&found.rtype, &found.rdata).unwrap();
            assert_eq!(wire_before, wire_after, "wire RDATA must be byte-identical");
        }
    }

    #[test]
    fn io006_preview_reports_canonicalization_notices_only_when_input_is_rewritten() {
        let canonical = prepare_document(ImportDocument {
            format: IMPORT_FORMAT.into(),
            version: 1,
            exported_at: "2026-12-15T00:00:00.000000Z".into(),
            zone: ImportZone {
                name: "example.test.".into(),
                active: false,
                soa: ImportSoa {
                    mname: "ns1.example.test.".into(),
                    rname: "hostmaster.example.test.".into(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                    ttl: 3600,
                },
            },
            records: vec![ImportRecord {
                name: "www.example.test.".into(),
                rtype: "AAAA".into(),
                rtype_code: Some(28),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "2001:db8::1".into(),
                active: true,
            }],
        })
        .unwrap();
        let empty = Snapshot {
            zone: None,
            records: Vec::new(),
        };
        let clean_preview = make_preview(ImportMode::Create, &canonical, &empty).unwrap();
        assert!(clean_preview.core.canonicalization_notices.is_empty());
        assert!(
            !clean_preview
                .core
                .warning_codes
                .contains(&CANONICALIZATION_APPLIED)
        );

        let non_canonical = prepare_document(ImportDocument {
            format: IMPORT_FORMAT.into(),
            version: 1,
            exported_at: "2026-12-15T00:00:00.000000Z".into(),
            zone: ImportZone {
                name: "EXAMPLE.TEST".into(),
                active: false,
                soa: ImportSoa {
                    mname: "NS1.EXAMPLE.TEST".into(),
                    rname: "hostmaster.example.test.".into(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                    ttl: 3600,
                },
            },
            records: vec![ImportRecord {
                name: "WWW.EXAMPLE.TEST".into(),
                rtype: "txt".into(),
                rtype_code: None,
                rclass: "in".into(),
                ttl: 300,
                rdata: "v=spf1".into(),
                active: true,
            }],
        })
        .unwrap();
        let rewritten_preview = make_preview(ImportMode::Create, &non_canonical, &empty).unwrap();
        assert!(
            rewritten_preview
                .core
                .warning_codes
                .contains(&CANONICALIZATION_APPLIED)
        );
        assert!(
            rewritten_preview
                .core
                .canonicalization_notices
                .iter()
                .any(|n| n.scope == "zone" && n.field == "name" && n.after == "example.test.")
        );
        assert!(
            rewritten_preview
                .core
                .canonicalization_notices
                .iter()
                .any(|n| n.scope == "record" && n.field == "rtype" && n.after == "TXT")
        );
        assert!(
            rewritten_preview
                .core
                .canonicalization_notices
                .iter()
                .any(|n| n.scope == "record" && n.field == "rdata" && n.after == "\"v=spf1\"")
        );
    }
}
