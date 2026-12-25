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
use super::validation::canonical_dns_name;
use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(super) const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
/// Transaction-scoped PostgreSQL advisory lock serializing audit chain head
/// reads and inserts so concurrent writers always produce a single linear chain.
const AUDIT_CHAIN_LOCK_ID: i64 = 7_391_042_150;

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
    pub(super) prev_hash: String,
    pub(super) event_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct AuditChainVerification {
    pub(super) valid: bool,
    pub(super) checked_events: usize,
    pub(super) first_broken_id: Option<i64>,
    pub(super) head_hash: Option<String>,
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
    let segment = percent_encoding::percent_decode_str(segment).decode_utf8_lossy();
    if let Ok(zone) = canonical_dns_name(&segment, true) {
        return Some(zone);
    }
    let trimmed = segment.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(format!("{}.", trimmed.to_ascii_lowercase()))
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(&map[*k]));
            }
            out.push('}');
            out
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => other.to_string(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_event_hash(
    prev_hash: &str,
    request_id: &str,
    actor: &str,
    actor_role: &str,
    action: &str,
    outcome: &str,
    resource_type: &str,
    resource_name: &str,
    zone_name: &str,
    zone_revision: Option<i64>,
    detail: &Value,
) -> String {
    let mut hasher = Sha256::new();
    for field in [
        prev_hash,
        request_id,
        actor,
        actor_role,
        action,
        outcome,
        resource_type,
        resource_name,
        zone_name,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    let rev = zone_revision.map(|r| r.to_string()).unwrap_or_default();
    hasher.update((rev.len() as u64).to_be_bytes());
    hasher.update(rev.as_bytes());
    let detail_canon = canonical_json(detail);
    hasher.update((detail_canon.len() as u64).to_be_bytes());
    hasher.update(detail_canon.as_bytes());
    hex_lower(&hasher.finalize())
}

/// Insert a committed audit record inside the caller's PostgreSQL transaction
/// and emit a structured server-side audit log line.
pub(super) async fn record(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ctx: &RequestContext,
    event: AuditEventRecord<'_>,
) -> Result<(), ApiError> {
    record_as(
        tx,
        ctx.request_id.as_ref(),
        ctx.principal_id.as_ref(),
        ctx.role.as_str(),
        event,
    )
    .await
}

/// [`record`] for an actor that is not an API principal, such as the TSIG
/// key of an RFC 2136 update (`actor_role = "ddns"`).
pub(super) async fn record_as(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    request_id: &str,
    actor: &str,
    actor_role: &str,
    event: AuditEventRecord<'_>,
) -> Result<(), ApiError> {
    let detail = sanitize_detail(event.detail);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUDIT_CHAIN_LOCK_ID)
        .execute(&mut **tx)
        .await
        .map_err(ApiError::internal)?;

    let prev_hash: String = sqlx::query_scalar(
        "SELECT event_hash FROM audit_events WHERE event_hash <> '' ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(ApiError::internal)?
    .unwrap_or_else(|| GENESIS_HASH.to_string());

    let event_hash = compute_event_hash(
        &prev_hash,
        request_id,
        actor,
        actor_role,
        event.action,
        "committed",
        event.resource_type,
        event.resource_name,
        event.zone_name,
        event.zone_revision,
        &detail,
    );

    sqlx::query(
        "INSERT INTO audit_events \
         (request_id, actor, actor_role, action, outcome, resource_type, resource_name, zone_name, zone_revision, detail, prev_hash, event_hash) \
         VALUES ($1, $2, $3, $4, 'committed', $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(request_id)
    .bind(actor)
    .bind(actor_role)
    .bind(event.action)
    .bind(event.resource_type)
    .bind(event.resource_name)
    .bind(event.zone_name)
    .bind(event.zone_revision)
    .bind(&detail)
    .bind(&prev_hash)
    .bind(&event_hash)
    .execute(&mut **tx)
    .await
    .map_err(ApiError::internal)?;

    tracing::info!(
        target: "rdns::audit",
        request_id = %request_id,
        actor = %actor,
        role = actor_role,
        action = event.action,
        outcome = "committed",
        resource_type = event.resource_type,
        resource_name = event.resource_name,
        zone = event.zone_name,
        zone_revision = event.zone_revision,
        event_hash = %event_hash,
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

    let persisted: Result<(), sqlx::Error> = async {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(AUDIT_CHAIN_LOCK_ID)
            .execute(&mut *tx)
            .await?;
        let prev_hash: String = sqlx::query_scalar(
            "SELECT event_hash FROM audit_events WHERE event_hash <> '' ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or_else(|| GENESIS_HASH.to_string());
        let event_hash = compute_event_hash(
            &prev_hash,
            request_id,
            principal_id,
            role.as_str(),
            "auth.denied",
            "denied",
            "api",
            &resource_name,
            &zone_name,
            None,
            &detail,
        );
        sqlx::query(
            "INSERT INTO audit_events \
             (request_id, actor, actor_role, action, outcome, resource_type, resource_name, zone_name, zone_revision, detail, prev_hash, event_hash) \
             VALUES ($1, $2, $3, 'auth.denied', 'denied', 'api', $4, $5, NULL, $6, $7, $8)",
        )
        .bind(request_id)
        .bind(principal_id)
        .bind(role.as_str())
        .bind(&resource_name)
        .bind(&zone_name)
        .bind(&detail)
        .bind(&prev_hash)
        .bind(&event_hash)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;

    if let Err(error) = persisted {
        tracing::debug!(
            request_id = %request_id,
            cause = %super::error::internal_cause(&error),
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
                request_id, actor, actor_role, action, outcome, resource_type, resource_name, zone_name, zone_revision, detail, prev_hash, event_hash \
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

#[derive(sqlx::FromRow)]
struct AuditChainRow {
    id: i64,
    request_id: String,
    actor: String,
    actor_role: String,
    action: String,
    outcome: String,
    resource_type: String,
    resource_name: String,
    zone_name: String,
    zone_revision: Option<i64>,
    detail: Value,
    prev_hash: String,
    event_hash: String,
}

fn verify_rows(rows: &[AuditChainRow]) -> AuditChainVerification {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut head_hash: Option<String> = None;
    for (idx, row) in rows.iter().enumerate() {
        let recomputed = compute_event_hash(
            &row.prev_hash,
            &row.request_id,
            &row.actor,
            &row.actor_role,
            &row.action,
            &row.outcome,
            &row.resource_type,
            &row.resource_name,
            &row.zone_name,
            row.zone_revision,
            &row.detail,
        );
        if row.prev_hash != expected_prev || row.event_hash != recomputed {
            return AuditChainVerification {
                valid: false,
                checked_events: idx + 1,
                first_broken_id: Some(row.id),
                head_hash,
            };
        }
        expected_prev = row.event_hash.clone();
        head_hash = Some(row.event_hash.clone());
    }
    AuditChainVerification {
        valid: true,
        checked_events: rows.len(),
        first_broken_id: None,
        head_hash,
    }
}

/// Verify the cryptographic SHA-256 hash chain across all chained audit events.
pub(super) async fn verify_audit_chain(
    State(state): State<ApiState>,
) -> Result<Json<AuditChainVerification>, ApiError> {
    let rows = sqlx::query_as::<_, AuditChainRow>(
        "SELECT id, request_id, actor, actor_role, action, outcome, resource_type, \
                resource_name, zone_name, zone_revision, detail, prev_hash, event_hash \
         FROM audit_events \
         WHERE event_hash <> '' \
         ORDER BY id ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?;

    Ok(Json(verify_rows(&rows)))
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
        assert_eq!(
            extract_zone_from_path("/api/v1/zones/0%2F25.2.0.192.in-addr.arpa/records"),
            Some("0/25.2.0.192.in-addr.arpa.".to_string())
        );
        assert_eq!(extract_zone_from_path("/api/v1/zones"), None);
        assert_eq!(extract_zone_from_path("/api/v1/imports"), None);
    }

    #[test]
    fn hash_chain_links_events_deterministically_and_detects_tampering() {
        use super::{AuditChainRow, GENESIS_HASH, compute_event_hash, verify_rows};

        let detail1 = serde_json::json!({"b": 2, "a": 1});
        let detail1_reordered = serde_json::json!({"a": 1, "b": 2});
        let h1 = compute_event_hash(
            GENESIS_HASH,
            "req-1",
            "admin",
            "admin",
            "zone.create",
            "committed",
            "zone",
            "example.test.",
            "example.test.",
            Some(1),
            &detail1,
        );
        let h1_reordered = compute_event_hash(
            GENESIS_HASH,
            "req-1",
            "admin",
            "admin",
            "zone.create",
            "committed",
            "zone",
            "example.test.",
            "example.test.",
            Some(1),
            &detail1_reordered,
        );
        assert_eq!(h1, h1_reordered, "JSON key order must not change hash");
        assert_eq!(h1.len(), 64);

        let detail2 = serde_json::json!({"scope": "all"});
        let h2 = compute_event_hash(
            &h1,
            "req-2",
            "admin",
            "admin",
            "cache.flush",
            "committed",
            "cache",
            "*",
            "",
            None,
            &detail2,
        );

        let mut rows = vec![
            AuditChainRow {
                id: 1,
                request_id: "req-1".into(),
                actor: "admin".into(),
                actor_role: "admin".into(),
                action: "zone.create".into(),
                outcome: "committed".into(),
                resource_type: "zone".into(),
                resource_name: "example.test.".into(),
                zone_name: "example.test.".into(),
                zone_revision: Some(1),
                detail: detail1,
                prev_hash: GENESIS_HASH.into(),
                event_hash: h1.clone(),
            },
            AuditChainRow {
                id: 2,
                request_id: "req-2".into(),
                actor: "admin".into(),
                actor_role: "admin".into(),
                action: "cache.flush".into(),
                outcome: "committed".into(),
                resource_type: "cache".into(),
                resource_name: "*".into(),
                zone_name: "".into(),
                zone_revision: None,
                detail: detail2,
                prev_hash: h1,
                event_hash: h2.clone(),
            },
        ];

        let ok = verify_rows(&rows);
        assert!(ok.valid);
        assert_eq!(ok.checked_events, 2);
        assert_eq!(ok.first_broken_id, None);
        assert_eq!(ok.head_hash.as_deref(), Some(h2.as_str()));

        // Tampering with row 1's actor must break verification at row 1.
        rows[0].actor = "attacker".into();
        let tampered = verify_rows(&rows);
        assert!(!tampered.valid);
        assert_eq!(tampered.first_broken_id, Some(1));
    }
}
