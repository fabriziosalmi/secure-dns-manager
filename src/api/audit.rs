//! Transactional append-only audit trail (`SEC-007`, `SEC-010`, `OPS-005`, `MGMT-019`).
//!
//! Every mutating API handler calls [`record`] inside its own SQL transaction
//! before committing so committed changes always have a matching audit row and
//! rolled-back or failed requests never leave orphan audit records.

use super::ApiState;
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::ApiQuery;
use super::pagination::{self, Page};
use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) struct AuditEventRecord<'a> {
    pub(super) action: &'static str,
    pub(super) resource_type: &'static str,
    pub(super) resource_name: &'a str,
    pub(super) zone_name: &'a str,
    pub(super) zone_revision: Option<i64>,
    pub(super) detail: Value,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub(super) struct AuditEventDto {
    pub(super) id: i64,
    pub(super) occurred_at: String,
    pub(super) request_id: String,
    pub(super) actor: String,
    pub(super) actor_role: String,
    pub(super) action: String,
    pub(super) outcome: String,
    pub(super) resource_type: String,
    pub(super) resource_name: String,
    pub(super) zone_name: String,
    pub(super) zone_revision: Option<i64>,
    pub(super) detail: Value,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct AuditListQuery {
    pub(super) limit: Option<u32>,
    pub(super) cursor: Option<String>,
    pub(super) zone: Option<String>,
    pub(super) actor: Option<String>,
    pub(super) action: Option<String>,
}

/// Redact tokens, secrets, passwords, and raw RDATA fields before storing or
/// logging audit detail JSON (SEC-007).
fn is_sensitive_audit_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("authorization")
        || lower.contains("rdata")
        || lower.contains("private_key")
        || lower == "key"
        || lower == "credential"
        || lower == "credentials"
}

pub(super) fn sanitize_detail(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    if is_sensitive_audit_key(&k) {
                        (k, Value::String("[REDACTED]".to_string()))
                    } else {
                        (k, sanitize_detail(v))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(sanitize_detail).collect()),
        other => other,
    }
}

/// Extract a canonical zone name segment from `/api/v1/zones/{zone}...` paths.
pub(super) fn extract_zone_from_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/v1/zones/")?;
    let segment = rest.split('/').next().filter(|s| !s.is_empty())?;
    let trimmed = segment.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(format!("{}.", trimmed.to_ascii_lowercase()))
}

/// Insert a committed audit record inside the caller's PostgreSQL transaction
/// and emit a structured server-side audit log line.
pub(super) async fn record(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ctx: &RequestContext,
    event: AuditEventRecord<'_>,
) -> Result<(), ApiError> {
    let detail = sanitize_detail(event.detail);
    sqlx::query(
        "INSERT INTO audit_events \
         (request_id, actor, actor_role, action, outcome, resource_type, resource_name, zone_name, zone_revision, detail) \
         VALUES ($1, $2, $3, $4, 'committed', $5, $6, $7, $8, $9)",
    )
    .bind(ctx.request_id.as_ref())
    .bind(ctx.principal_id.as_ref())
    .bind(ctx.role.as_str())
    .bind(event.action)
    .bind(event.resource_type)
    .bind(event.resource_name)
    .bind(event.zone_name)
    .bind(event.zone_revision)
    .bind(&detail)
    .execute(&mut **tx)
    .await
    .map_err(ApiError::internal)?;

    tracing::info!(
        target: "rdns::audit",
        request_id = %ctx.request_id,
        actor = %ctx.principal_id,
        role = ctx.role.as_str(),
        action = event.action,
        outcome = "committed",
        resource_type = event.resource_type,
        resource_name = event.resource_name,
        zone = event.zone_name,
        zone_revision = event.zone_revision,
        "management audit event"
    );
    Ok(())
}

/// Persist an append-only audit row for an authenticated principal whose
/// operation was denied by RBAC (HTTP 403). Never fails the auth response if
/// PostgreSQL is temporarily unreachable.
pub(super) async fn record_denied(
    pool: &sqlx::PgPool,
    request_id: &str,
    principal_id: &str,
    role: crate::config::ApiRole,
    method: &axum::http::Method,
    path: &str,
) {
    let resource_name = format!("{method} {path}");
    let zone_name = extract_zone_from_path(path).unwrap_or_default();
    let detail = sanitize_detail(serde_json::json!({
        "method": method.as_str(),
        "path": path,
        "reason": "forbidden_role",
    }));

    tracing::warn!(
        target: "rdns::audit",
        request_id = %request_id,
        actor = %principal_id,
        role = role.as_str(),
        action = "auth.denied",
        outcome = "denied",
        resource_type = "api",
        resource_name = %resource_name,
        zone = %zone_name,
        "API request forbidden for principal role"
    );

    if let Err(error) = sqlx::query(
        "INSERT INTO audit_events \
         (request_id, actor, actor_role, action, outcome, resource_type, resource_name, zone_name, zone_revision, detail) \
         VALUES ($1, $2, $3, 'auth.denied', 'denied', 'api', $4, $5, NULL, $6)",
    )
    .bind(request_id)
    .bind(principal_id)
    .bind(role.as_str())
    .bind(&resource_name)
    .bind(&zone_name)
    .bind(&detail)
    .execute(pool)
    .await
    {
        tracing::debug!(
            request_id = %request_id,
            error = %error,
            "could not persist denied audit event to PostgreSQL"
        );
    }
}

fn parse_audit_cursor(raw: Option<&str>) -> Result<Option<i64>, ApiError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let parsed = value
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| {
            ApiError::bad_request_field(
                ErrorCode::InvalidCursor,
                "cursor",
                "cursor must be a positive integer event id",
            )
        })?;
    Ok(Some(parsed))
}

fn normalize_filter(raw: Option<String>, field: &'static str) -> Result<Option<String>, ApiError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 255 {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidQuery,
            field,
            "filter exceeds 255 characters",
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub(super) async fn list_audit_events(
    State(state): State<ApiState>,
    ApiQuery(query): ApiQuery<AuditListQuery>,
) -> Result<Json<Page<AuditEventDto>>, ApiError> {
    let limit = pagination::page_size(query.limit)?;
    let before_id = parse_audit_cursor(query.cursor.as_deref())?;
    let zone = normalize_filter(query.zone, "zone")?;
    let actor = normalize_filter(query.actor, "actor")?;
    let action = normalize_filter(query.action, "action")?;

    let mut rows = sqlx::query_as::<_, AuditEventDto>(
        "SELECT id, \
                to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at, \
                request_id, actor, actor_role, action, outcome, resource_type, resource_name, zone_name, zone_revision, detail \
         FROM audit_events \
         WHERE ($1::bigint IS NULL OR id < $1) \
           AND ($2::text IS NULL OR zone_name = $2) \
           AND ($3::text IS NULL OR actor = $3) \
           AND ($4::text IS NULL OR action = $4) \
         ORDER BY id DESC \
         LIMIT $5",
    )
    .bind(before_id)
    .bind(zone.as_deref())
    .bind(actor.as_deref())
    .bind(action.as_deref())
    .bind(i64::from(limit) + 1)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?;

    let next_cursor = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last().map(|last| last.id.to_string())
    } else {
        None
    };

    Ok(Json(Page {
        items: rows,
        next_cursor,
    }))
}

#[cfg(test)]
mod tests {
    use super::{
        AuditListQuery, extract_zone_from_path, normalize_filter, parse_audit_cursor,
        sanitize_detail,
    };

    #[test]
    fn audit_cursor_accepts_positive_ids_and_rejects_invalid_values() {
        assert_eq!(parse_audit_cursor(None).unwrap(), None);
        assert_eq!(parse_audit_cursor(Some("42")).unwrap(), Some(42));
        for invalid in ["0", "-1", "abc", ""] {
            assert!(
                parse_audit_cursor(Some(invalid)).is_err(),
                "accepted invalid audit cursor {invalid:?}"
            );
        }
    }

    #[test]
    fn audit_filters_reject_unknown_query_fields_and_overlong_values() {
        assert!(
            serde_json::from_str::<AuditListQuery>(r#"{"unknown":"x"}"#).is_err(),
            "unknown audit query parameters must be rejected"
        );
        assert_eq!(normalize_filter(Some("  ".into()), "actor").unwrap(), None);
        assert_eq!(
            normalize_filter(Some(" admin ".into()), "actor").unwrap(),
            Some("admin".into())
        );
        assert!(normalize_filter(Some("x".repeat(256)), "actor").is_err());
    }

    #[test]
    fn sanitize_detail_redacts_tokens_secrets_and_sensitive_rdata_keys() {
        let raw = serde_json::json!({
            "record_id": 7,
            "rtype": "TXT",
            "rdata": "\"v=secret-dkim-material\"",
            "bearer_token": "super-secret-token-value",
            "nested": {
                "authorization": "Bearer xyz",
                "password": "db-password",
                "ttl": 300
            }
        });
        let cleaned = sanitize_detail(raw);
        assert_eq!(cleaned["record_id"], 7);
        assert_eq!(cleaned["rtype"], "TXT");
        assert_eq!(cleaned["rdata"], "[REDACTED]");
        assert_eq!(cleaned["bearer_token"], "[REDACTED]");
        assert_eq!(cleaned["nested"]["authorization"], "[REDACTED]");
        assert_eq!(cleaned["nested"]["password"], "[REDACTED]");
        assert_eq!(cleaned["nested"]["ttl"], 300);
        let serialized = cleaned.to_string();
        assert!(!serialized.contains("secret-dkim-material"));
        assert!(!serialized.contains("super-secret-token-value"));
        assert!(!serialized.contains("db-password"));
    }

    #[test]
    fn extract_zone_from_api_path_parses_zone_routes() {
        assert_eq!(
            extract_zone_from_path("/api/v1/zones/Example.Test/records"),
            Some("example.test.".to_string())
        );
        assert_eq!(
            extract_zone_from_path("/api/v1/zones/example.test."),
            Some("example.test.".to_string())
        );
        assert_eq!(extract_zone_from_path("/api/v1/zones"), None);
        assert_eq!(extract_zone_from_path("/api/v1/imports"), None);
    }
}
