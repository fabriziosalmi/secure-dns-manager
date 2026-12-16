//! Schema-driven runtime settings API and configuration secret management (`MGMT-018`, `MGMT-028`, `SEC-011`).
//!
//! Every server setting declares type, units, validation range, default,
//! effective value, effective source, mutability, and restart/reload behavior
//! in one shared schema.
//!
//! Deterministic source precedence (highest to lowest):
//!   `env` > `database` > `config_file` > `default`
//!
//! Configuration secrets (`SEC-011`):
//! - Never returned raw after submission (`effective_value` is always `null`).
//! - Expose only `configured: bool`, `effective_source`, and `updated_at`.
//! - Omitting a secret key in `PATCH /api/v1/settings` preserves the current value.
//! - Rotation (`{"action":"rotate","value":"..."}`) and clearing (`{"action":"clear"}`)
//!   are explicit audited operations whose values are never recorded in audit rows or logs.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::header::{CONTENT_TYPE, ETAG, IF_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::ApiJson;
use super::jobs::DEFAULT_JOB_RETENTION_DAYS;

/// Deterministic precedence order from highest priority to lowest (`MGMT-028`).
pub(crate) const PRECEDENCE_ORDER: [&str; 4] = ["env", "database", "config_file", "default"];

const MIN_SECRET_LEN: usize = 16;
const MAX_SECRET_LEN: usize = 512;

/// Immutable baseline captured from startup configuration and environment so
/// `config_file` vs `default` vs `env` provenance is deterministic.
#[derive(Clone, Debug)]
pub struct SettingsSnapshot {
    pub server_mode: String,
    pub cache_max_entries: usize,
    pub cache_max_estimated_bytes: usize,
    pub cache_max_ttl: u32,
    pub cache_negative_ttl: u32,
    pub cache_stale_max_ttl: u32,
    pub security_rate_limit: u32,
    pub security_rate_limit_ipv6_prefix_len: u8,
    pub database_source_is_env: bool,
    pub api_token_source_is_env: bool,
}

impl Default for SettingsSnapshot {
    fn default() -> Self {
        Self {
            server_mode: "both".to_string(),
            cache_max_entries: 100_000,
            cache_max_estimated_bytes: 128 * 1024 * 1024,
            cache_max_ttl: 86_400,
            cache_negative_ttl: 300,
            cache_stale_max_ttl: 0,
            security_rate_limit: 0,
            security_rate_limit_ipv6_prefix_len: 64,
            database_source_is_env: true,
            api_token_source_is_env: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SettingItemDto {
    pub(crate) key: String,
    pub(crate) category: String,
    pub(crate) value_type: String,
    pub(crate) units: Option<String>,
    pub(crate) min: Option<i64>,
    pub(crate) max: Option<i64>,
    pub(crate) default_value: Option<Value>,
    pub(crate) effective_value: Option<Value>,
    pub(crate) effective_source: String,
    pub(crate) mutability: String,
    pub(crate) reload_behavior: String,
    pub(crate) is_secret: bool,
    pub(crate) configured: bool,
    pub(crate) updated_at: Option<String>,
    pub(crate) description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SettingsDocumentDto {
    pub(crate) schema_version: u8,
    pub(crate) revision: i64,
    pub(crate) etag: String,
    pub(crate) precedence: Vec<String>,
    pub(crate) items: Vec<SettingItemDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateSettingsRequest {
    pub(crate) settings: BTreeMap<String, Value>,
}

#[derive(sqlx::FromRow, Clone)]
struct StoredSettingRow {
    key: String,
    value_json: Option<Value>,
    is_secret: bool,
    secret_present: bool,
    updated_at: String,
}

#[derive(Clone, Copy)]
struct SettingSpec {
    key: &'static str,
    category: &'static str,
    value_type: &'static str,
    units: Option<&'static str>,
    min: Option<i64>,
    max: Option<i64>,
    mutability: &'static str,
    reload_behavior: &'static str,
    is_secret: bool,
    env_var: Option<&'static str>,
    description: &'static str,
}

const SETTING_SPECS: &[SettingSpec] = &[
    SettingSpec {
        key: "cache.max_ttl",
        category: "cache",
        value_type: "integer",
        units: Some("seconds"),
        min: Some(60),
        max: Some(604_800),
        mutability: "runtime",
        reload_behavior: "immediate",
        is_secret: false,
        env_var: Some("RDNS_CACHE_MAX_TTL"),
        description: "Upper TTL ceiling applied to cached positive DNS answers.",
    },
    SettingSpec {
        key: "cache.negative_ttl",
        category: "cache",
        value_type: "integer",
        units: Some("seconds"),
        min: Some(1),
        max: Some(86_400),
        mutability: "runtime",
        reload_behavior: "immediate",
        is_secret: false,
        env_var: Some("RDNS_CACHE_NEGATIVE_TTL"),
        description: "Upper TTL ceiling applied to cached negative (NXDOMAIN/NODATA) DNS responses.",
    },
    SettingSpec {
        key: "cache.stale_max_ttl",
        category: "cache",
        value_type: "integer",
        units: Some("seconds"),
        min: Some(0),
        max: Some(604_800),
        mutability: "runtime",
        reload_behavior: "immediate",
        is_secret: false,
        env_var: Some("RDNS_CACHE_STALE_MAX_TTL"),
        description: "Serve-stale grace window (RFC 8767); 0 disables serve-stale.",
    },
    SettingSpec {
        key: "security.rate_limit",
        category: "security",
        value_type: "integer",
        units: Some("queries_per_second"),
        min: Some(0),
        max: Some(1_000_000),
        mutability: "runtime",
        reload_behavior: "immediate",
        is_secret: false,
        env_var: Some("RDNS_SECURITY_RATE_LIMIT"),
        description: "Per-source token-bucket query rate limit; 0 disables rate limiting.",
    },
    SettingSpec {
        key: "jobs.retention_days",
        category: "jobs",
        value_type: "integer",
        units: Some("days"),
        min: Some(1),
        max: Some(365),
        mutability: "runtime",
        reload_behavior: "immediate",
        is_secret: false,
        env_var: Some("RDNS_JOBS_RETENTION_DAYS"),
        description: "Retention window for terminal asynchronous jobs; active jobs are never pruned.",
    },
    SettingSpec {
        key: "server.mode",
        category: "server",
        value_type: "string",
        units: None,
        min: None,
        max: None,
        mutability: "read_only",
        reload_behavior: "restart_required",
        is_secret: false,
        env_var: None,
        description: "Effective DNS server operating mode (authoritative, resolver, or both).",
    },
    SettingSpec {
        key: "cache.max_entries",
        category: "cache",
        value_type: "integer",
        units: Some("entries"),
        min: Some(0),
        max: Some(10_000_000),
        mutability: "restart_required",
        reload_behavior: "restart_required",
        is_secret: false,
        env_var: None,
        description: "Maximum cached RRset entries allocated at startup.",
    },
    SettingSpec {
        key: "cache.max_estimated_bytes",
        category: "cache",
        value_type: "integer",
        units: Some("bytes"),
        min: Some(0),
        max: Some(10_737_418_240),
        mutability: "restart_required",
        reload_behavior: "restart_required",
        is_secret: false,
        env_var: None,
        description: "Approximate memory ceiling for cached DNS responses.",
    },
    SettingSpec {
        key: "security.rate_limit_ipv6_prefix_len",
        category: "security",
        value_type: "integer",
        units: Some("bits"),
        min: Some(1),
        max: Some(128),
        mutability: "read_only",
        reload_behavior: "restart_required",
        is_secret: false,
        env_var: None,
        description: "IPv6 prefix length used to aggregate per-source rate-limit buckets.",
    },
    SettingSpec {
        key: "api.token",
        category: "secrets",
        value_type: "secret",
        units: None,
        min: None,
        max: None,
        mutability: "read_only",
        reload_behavior: "restart_required",
        is_secret: true,
        env_var: None,
        description: "Management API bearer authentication token(s); raw values are never returned.",
    },
    SettingSpec {
        key: "database.connection",
        category: "secrets",
        value_type: "secret",
        units: None,
        min: None,
        max: None,
        mutability: "read_only",
        reload_behavior: "restart_required",
        is_secret: true,
        env_var: None,
        description: "PostgreSQL connection URI and credentials; raw values are never returned.",
    },
    SettingSpec {
        key: "notifications.webhook_secret",
        category: "secrets",
        value_type: "secret",
        units: None,
        min: None,
        max: None,
        mutability: "runtime",
        reload_behavior: "immediate",
        is_secret: true,
        env_var: Some("RDNS_NOTIFICATIONS_WEBHOOK_SECRET"),
        description: "HMAC signing secret for outbound operator webhook notifications; rotate or clear explicitly.",
    },
];

fn spec_for(key: &str) -> Option<&'static SettingSpec> {
    SETTING_SPECS.iter().find(|s| s.key == key)
}

pub(crate) fn settings_etag(revision: i64) -> String {
    format!("\"settings-revision-{revision}\"")
}

/// Deterministic precedence resolver (`env > database > config_file > default`)
/// tested directly in unit and integration tests (`MGMT-028`).
pub(crate) fn resolve_precedence(
    env_value: Option<Value>,
    db_value: Option<Value>,
    config_value: Option<Value>,
    default_value: Value,
) -> (Value, &'static str) {
    if let Some(v) = env_value {
        return (v, "env");
    }
    if let Some(v) = db_value {
        return (v, "database");
    }
    if let Some(v) = config_value {
        return (v, "config_file");
    }
    (default_value, "default")
}

fn read_env_integer(var: &str, min: i64, max: i64) -> Option<i64> {
    let raw = std::env::var(var).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = trimmed.parse::<i64>().ok()?;
    if (min..=max).contains(&parsed) {
        Some(parsed)
    } else {
        None
    }
}

fn read_env_secret_present(var: &str) -> bool {
    std::env::var(var)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn default_value_for(key: &str) -> Option<Value> {
    match key {
        "cache.max_ttl" => Some(json!(86_400)),
        "cache.negative_ttl" => Some(json!(300)),
        "cache.stale_max_ttl" => Some(json!(0)),
        "security.rate_limit" => Some(json!(0)),
        "jobs.retention_days" => Some(json!(DEFAULT_JOB_RETENTION_DAYS)),
        "server.mode" => Some(json!("both")),
        "cache.max_entries" => Some(json!(100_000)),
        "cache.max_estimated_bytes" => Some(json!(128 * 1024 * 1024)),
        "security.rate_limit_ipv6_prefix_len" => Some(json!(64)),
        _ => None,
    }
}

fn config_value_for(key: &str, snap: &SettingsSnapshot) -> Option<Value> {
    let default = default_value_for(key)?;
    let configured = match key {
        "cache.max_ttl" => json!(snap.cache_max_ttl),
        "cache.negative_ttl" => json!(snap.cache_negative_ttl),
        "cache.stale_max_ttl" => json!(snap.cache_stale_max_ttl),
        "security.rate_limit" => json!(snap.security_rate_limit),
        "jobs.retention_days" => json!(DEFAULT_JOB_RETENTION_DAYS),
        "server.mode" => json!(snap.server_mode),
        "cache.max_entries" => json!(snap.cache_max_entries),
        "cache.max_estimated_bytes" => json!(snap.cache_max_estimated_bytes),
        "security.rate_limit_ipv6_prefix_len" => json!(snap.security_rate_limit_ipv6_prefix_len),
        _ => return None,
    };
    if configured != default {
        Some(configured)
    } else {
        None
    }
}

/// Apply effective runtime settings (combining `env > database > config_file > default`)
/// into the live server subsystems immediately (`MGMT-028`).
fn apply_runtime_items(state: &ApiState, items: &[SettingItemDto]) {
    for item in items {
        let Some(val) = item.effective_value.as_ref().and_then(Value::as_i64) else {
            continue;
        };
        match item.key.as_str() {
            "cache.max_ttl" => {
                if let Ok(v) = u32::try_from(val) {
                    state.cache.set_max_ttl(v);
                }
            }
            "cache.negative_ttl" => {
                if let Ok(v) = u32::try_from(val) {
                    state.cache.set_negative_ttl(v);
                }
            }
            "cache.stale_max_ttl" => {
                if let Ok(v) = u32::try_from(val) {
                    state.cache.set_stale_window(v);
                }
            }
            "security.rate_limit" => {
                if let Ok(v) = u32::try_from(val) {
                    state.rate_limiter.set_limit(v);
                }
            }
            "jobs.retention_days" => {
                if let Ok(v) = i32::try_from(val) {
                    state
                        .job_retention_days
                        .store(v.clamp(1, 365), Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }
}

async fn load_stored_rows(
    pool: &PgPool,
) -> Result<(i64, HashMap<String, StoredSettingRow>), ApiError> {
    let revision: i64 =
        sqlx::query_scalar("SELECT revision FROM settings_meta WHERE singleton = 1")
            .fetch_optional(pool)
            .await
            .map_err(ApiError::internal)?
            .unwrap_or(1);

    let rows = sqlx::query_as::<_, StoredSettingRow>(
        r#"SELECT
               key,
               value_json,
               is_secret,
               (secret_value IS NOT NULL AND length(secret_value) > 0) AS secret_present,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at
           FROM runtime_settings"#,
    )
    .fetch_all(pool)
    .await
    .map_err(ApiError::internal)?;

    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        map.insert(row.key.clone(), row);
    }
    Ok((revision, map))
}

fn build_document(
    revision: i64,
    snap: &SettingsSnapshot,
    stored: &HashMap<String, StoredSettingRow>,
) -> SettingsDocumentDto {
    let mut items = Vec::with_capacity(SETTING_SPECS.len());
    for spec in SETTING_SPECS {
        let row = stored.get(spec.key);
        if spec.is_secret {
            let (configured, source) = match spec.key {
                "api.token" => (
                    true,
                    if snap.api_token_source_is_env {
                        "env"
                    } else {
                        "config_file"
                    },
                ),
                "database.connection" => (
                    true,
                    if snap.database_source_is_env {
                        "env"
                    } else {
                        "config_file"
                    },
                ),
                _ => {
                    let env_present = spec.env_var.is_some_and(read_env_secret_present);
                    let db_present = row.is_some_and(|r| r.is_secret && r.secret_present);
                    if env_present {
                        (true, "env")
                    } else if db_present {
                        (true, "database")
                    } else {
                        (false, "default")
                    }
                }
            };
            // SEC-011: NEVER return raw secret values; expose only status/source metadata.
            items.push(SettingItemDto {
                key: spec.key.to_string(),
                category: spec.category.to_string(),
                value_type: spec.value_type.to_string(),
                units: spec.units.map(str::to_string),
                min: spec.min,
                max: spec.max,
                default_value: None,
                effective_value: None,
                effective_source: source.to_string(),
                mutability: spec.mutability.to_string(),
                reload_behavior: spec.reload_behavior.to_string(),
                is_secret: true,
                configured,
                updated_at: row.map(|r| r.updated_at.clone()),
                description: spec.description.to_string(),
            });
        } else {
            let default_val = default_value_for(spec.key).unwrap_or(Value::Null);
            let env_val = match (spec.env_var, spec.min, spec.max) {
                (Some(var), Some(min), Some(max)) => {
                    read_env_integer(var, min, max).map(|v| json!(v))
                }
                _ => None,
            };
            let db_val = row.and_then(|r| r.value_json.clone());
            let config_val = config_value_for(spec.key, snap);
            let (effective_val, source) =
                resolve_precedence(env_val, db_val, config_val, default_val.clone());

            items.push(SettingItemDto {
                key: spec.key.to_string(),
                category: spec.category.to_string(),
                value_type: spec.value_type.to_string(),
                units: spec.units.map(str::to_string),
                min: spec.min,
                max: spec.max,
                default_value: Some(default_val),
                effective_value: Some(effective_val),
                effective_source: source.to_string(),
                mutability: spec.mutability.to_string(),
                reload_behavior: spec.reload_behavior.to_string(),
                is_secret: false,
                configured: true,
                updated_at: row.map(|r| r.updated_at.clone()),
                description: spec.description.to_string(),
            });
        }
    }

    SettingsDocumentDto {
        schema_version: 1,
        revision,
        etag: settings_etag(revision),
        precedence: PRECEDENCE_ORDER.iter().map(|s| (*s).to_string()).collect(),
        items,
    }
}

/// Apply persisted PostgreSQL runtime settings on API startup while honoring
/// `env > database > config_file > default` precedence (`MGMT-028`).
pub(super) async fn load_persisted_runtime_settings(state: &ApiState) {
    match load_stored_rows(&state.pool).await {
        Ok((revision, stored)) => {
            let doc = build_document(revision, &state.settings_snapshot, &stored);
            apply_runtime_items(state, &doc.items);
        }
        Err(err) => {
            tracing::warn!(
                error = ?err,
                "could not load persisted runtime settings at startup; keeping config/env defaults"
            );
        }
    }
}

pub(super) async fn get_settings(State(state): State<ApiState>) -> Result<Response, ApiError> {
    let (revision, stored) = load_stored_rows(&state.pool).await?;
    let doc = build_document(revision, &state.settings_snapshot, &stored);
    Ok(response_with_settings_etag(&doc))
}

enum ParsedUpdate {
    Integer(i64),
    SecretRotate(String),
    SecretClear,
}

fn validate_secret_action(key: &str, raw: &Value) -> Result<ParsedUpdate, ApiError> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::InvalidFieldValue,
            "secret settings require an explicit {\"action\":\"rotate\",\"value\":\"...\"} or {\"action\":\"clear\"} object",
        )
        .with_field(format!("settings.{key}")));
    };
    let action = obj.get("action").and_then(Value::as_str).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::InvalidFieldValue,
            "secret update must specify action: 'rotate' or 'clear'",
        )
        .with_field(format!("settings.{key}"))
    })?;
    match action {
        "rotate" => {
            for k in obj.keys() {
                if k != "action" && k != "value" {
                    return Err(ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        ErrorCode::UnknownField,
                        format!("unknown field '{k}' in secret rotate request"),
                    )
                    .with_field(format!("settings.{key}.{k}")));
                }
            }
            let secret = obj.get("value").and_then(Value::as_str).ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::MissingField,
                    "secret rotate action requires a non-empty string value",
                )
                .with_field(format!("settings.{key}.value"))
            })?;
            if secret.len() < MIN_SECRET_LEN
                || secret.len() > MAX_SECRET_LEN
                || !secret.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::ValueOutOfRange,
                    format!(
                        "secret value must be {MIN_SECRET_LEN} to {MAX_SECRET_LEN} printable non-whitespace ASCII characters"
                    ),
                )
                .with_field(format!("settings.{key}.value"))
                .with_param("min", MIN_SECRET_LEN)
                .with_param("max", MAX_SECRET_LEN));
            }
            Ok(ParsedUpdate::SecretRotate(secret.to_string()))
        }
        "clear" => {
            if obj.len() != 1 {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::UnknownField,
                    "secret clear action accepts only the 'action' field",
                )
                .with_field(format!("settings.{key}")));
            }
            Ok(ParsedUpdate::SecretClear)
        }
        _ => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::InvalidFieldValue,
            "secret action must be 'rotate' or 'clear'",
        )
        .with_field(format!("settings.{key}.action"))),
    }
}

fn validate_update(key: &str, raw: &Value) -> Result<ParsedUpdate, ApiError> {
    let spec = spec_for(key).ok_or_else(|| {
        ApiError::bad_request(
            ErrorCode::UnknownSetting,
            format!("unknown setting key: {key}"),
        )
        .with_field(format!("settings.{key}"))
    })?;
    if spec.mutability != "runtime" {
        return Err(ApiError::conflict(
            ErrorCode::SettingReadOnly,
            format!(
                "setting '{key}' is {} ({}) and cannot be changed via PATCH /api/v1/settings",
                spec.mutability, spec.reload_behavior
            ),
        )
        .with_field(format!("settings.{key}")));
    }
    if spec.is_secret {
        return validate_secret_action(key, raw);
    }
    if spec.value_type == "integer" {
        let Some(num) = raw.as_i64() else {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::InvalidFieldValue,
                format!("setting '{key}' requires an integer value"),
            )
            .with_field(format!("settings.{key}")));
        };
        let min = spec.min.unwrap_or(i64::MIN);
        let max = spec.max.unwrap_or(i64::MAX);
        if !(min..=max).contains(&num) {
            return Err(ApiError::bad_request(
                ErrorCode::ValueOutOfRange,
                format!("setting '{key}' must be between {min} and {max}"),
            )
            .with_field(format!("settings.{key}"))
            .with_param("min", min)
            .with_param("max", max));
        }
        return Ok(ParsedUpdate::Integer(num));
    }
    Err(ApiError::internal(format!(
        "unsupported runtime setting type for {key}"
    )))
}

pub(super) async fn update_settings(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<UpdateSettingsRequest>,
) -> Result<Response, ApiError> {
    if body.settings.is_empty() {
        return Err(ApiError::bad_request_field(
            ErrorCode::EmptyUpdate,
            "settings",
            "provide at least one setting to update",
        ));
    }
    if body.settings.len() > SETTING_SPECS.len() {
        return Err(ApiError::bad_request_field(
            ErrorCode::ValueOutOfRange,
            "settings",
            format!(
                "at most {} settings may be updated at once",
                SETTING_SPECS.len()
            ),
        )
        .with_param("max", SETTING_SPECS.len()));
    }

    let mut validated: Vec<(String, ParsedUpdate)> = Vec::with_capacity(SETTING_SPECS.len());
    for (key, value) in &body.settings {
        let parsed = validate_update(key, value)?;
        validated.push((key.clone(), parsed));
    }

    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let current_revision: i64 =
        sqlx::query_scalar("SELECT revision FROM settings_meta WHERE singleton = 1 FOR UPDATE")
            .fetch_one(&mut *tx)
            .await
            .map_err(ApiError::internal)?;

    let current_etag = settings_etag(current_revision);
    if let Some(if_match) = headers.get(IF_MATCH) {
        let supplied = if_match.to_str().unwrap_or("").trim();
        if supplied != current_etag {
            return Err(ApiError::precondition_failed(
                ErrorCode::PreconditionFailed,
                "settings revision changed; reload GET /api/v1/settings and retry",
            ));
        }
    }

    let mut changed_keys: Vec<String> = Vec::new();
    let mut secret_events: Vec<(&'static str, String)> = Vec::new();

    for (key, update) in &validated {
        match update {
            ParsedUpdate::Integer(num) => {
                let value_json = json!(*num);
                let prev: Option<Option<Value>> =
                    sqlx::query_scalar("SELECT value_json FROM runtime_settings WHERE key = $1")
                        .bind(key)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(ApiError::internal)?;

                let already_same = prev.flatten().as_ref() == Some(&value_json);
                sqlx::query(
                    r#"INSERT INTO runtime_settings (key, value_json, is_secret, secret_value, updated_by, updated_at)
                       VALUES ($1, $2, FALSE, NULL, $3, NOW())
                       ON CONFLICT (key) DO UPDATE
                       SET value_json = EXCLUDED.value_json,
                           is_secret = FALSE,
                           secret_value = NULL,
                           updated_by = EXCLUDED.updated_by,
                           updated_at = NOW()"#,
                )
                .bind(key)
                .bind(&value_json)
                .bind(ctx.principal_id.as_ref())
                .execute(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
                if !already_same {
                    changed_keys.push(key.clone());
                }
            }
            ParsedUpdate::SecretRotate(new_secret) => {
                // SEC-011: persist rotated secret without ever logging or auditing its value.
                sqlx::query(
                    r#"INSERT INTO runtime_settings (key, value_json, is_secret, secret_value, updated_by, updated_at)
                       VALUES ($1, NULL, TRUE, $2, $3, NOW())
                       ON CONFLICT (key) DO UPDATE
                       SET value_json = NULL,
                           is_secret = TRUE,
                           secret_value = EXCLUDED.secret_value,
                           updated_by = EXCLUDED.updated_by,
                           updated_at = NOW()"#,
                )
                .bind(key)
                .bind(new_secret)
                .bind(ctx.principal_id.as_ref())
                .execute(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
                changed_keys.push(key.clone());
                secret_events.push(("settings.secret.rotate", key.clone()));
            }
            ParsedUpdate::SecretClear => {
                let result = sqlx::query(
                    r#"INSERT INTO runtime_settings (key, value_json, is_secret, secret_value, updated_by, updated_at)
                       VALUES ($1, NULL, TRUE, NULL, $2, NOW())
                       ON CONFLICT (key) DO UPDATE
                       SET value_json = NULL,
                           is_secret = TRUE,
                           secret_value = NULL,
                           updated_by = EXCLUDED.updated_by,
                           updated_at = NOW()"#,
                )
                .bind(key)
                .bind(ctx.principal_id.as_ref())
                .execute(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
                if result.rows_affected() > 0 {
                    changed_keys.push(key.clone());
                    secret_events.push(("settings.secret.clear", key.clone()));
                }
            }
        }
    }

    let next_revision = if changed_keys.is_empty() {
        current_revision
    } else {
        sqlx::query_scalar::<_, i64>(
            "UPDATE settings_meta SET revision = revision + 1, updated_at = NOW() WHERE singleton = 1 RETURNING revision",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?
    };

    // Record transactional audit events (SEC-007, SEC-011): secret values are
    // NEVER placed into audit detail or logs.
    let non_secret_keys: Vec<&String> = changed_keys
        .iter()
        .filter(|k| spec_for(k).is_some_and(|s| !s.is_secret))
        .collect();
    if !non_secret_keys.is_empty() {
        let mut sanitized_changes = serde_json::Map::new();
        for (key, update) in &validated {
            if let ParsedUpdate::Integer(v) = update {
                sanitized_changes.insert(key.clone(), json!(v));
            }
        }
        audit::record(
            &mut tx,
            &ctx,
            AuditEventRecord {
                action: "settings.update",
                resource_type: "settings",
                resource_name: "global",
                zone_name: "",
                zone_revision: Some(next_revision),
                detail: json!({
                    "keys": non_secret_keys,
                    "values": sanitized_changes,
                    "revision": next_revision,
                }),
            },
        )
        .await?;
    }
    for (action, secret_key) in &secret_events {
        audit::record(
            &mut tx,
            &ctx,
            AuditEventRecord {
                action,
                resource_type: "setting_secret",
                resource_name: secret_key,
                zone_name: "",
                zone_revision: Some(next_revision),
                detail: json!({
                    "key": secret_key,
                    "revision": next_revision,
                }),
            },
        )
        .await?;
    }

    let rows = sqlx::query_as::<_, StoredSettingRow>(
        r#"SELECT
               key,
               value_json,
               is_secret,
               (secret_value IS NOT NULL AND length(secret_value) > 0) AS secret_present,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at
           FROM runtime_settings"#,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(ApiError::internal)?;

    tx.commit().await.map_err(ApiError::internal)?;

    let mut stored = HashMap::with_capacity(rows.len());
    for row in rows {
        stored.insert(row.key.clone(), row);
    }
    let doc = build_document(next_revision, &state.settings_snapshot, &stored);
    // Apply effective post-update runtime values immediately to live subsystems (MGMT-028).
    apply_runtime_items(&state, &doc.items);

    Ok(response_with_settings_etag(&doc))
}

fn response_with_settings_etag(doc: &SettingsDocumentDto) -> Response {
    let mut response = (StatusCode::OK, Json(doc)).into_response();
    if let Ok(etag) = HeaderValue::from_str(&doc.etag) {
        response.headers_mut().insert(ETAG, etag);
    }
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mgmt028_precedence_is_deterministic_env_gt_database_gt_config_gt_default() {
        assert_eq!(
            resolve_precedence(Some(json!(1)), Some(json!(2)), Some(json!(3)), json!(4)),
            (json!(1), "env")
        );
        assert_eq!(
            resolve_precedence(None, Some(json!(2)), Some(json!(3)), json!(4)),
            (json!(2), "database")
        );
        assert_eq!(
            resolve_precedence(None, None, Some(json!(3)), json!(4)),
            (json!(3), "config_file")
        );
        assert_eq!(
            resolve_precedence(None, None, None, json!(4)),
            (json!(4), "default")
        );
    }

    #[test]
    fn mgmt028_schema_declares_complete_metadata_and_rejects_invalid_or_readonly_updates() {
        let doc = build_document(1, &SettingsSnapshot::default(), &HashMap::new());
        assert_eq!(
            doc.precedence,
            vec!["env", "database", "config_file", "default"]
        );
        assert!(doc.items.len() >= 10);
        for item in &doc.items {
            assert!(!item.key.is_empty());
            assert!(matches!(
                item.mutability.as_str(),
                "runtime" | "restart_required" | "read_only"
            ));
            assert!(matches!(
                item.reload_behavior.as_str(),
                "immediate" | "restart_required" | "none"
            ));
            if item.is_secret {
                assert!(
                    item.effective_value.is_none(),
                    "secret {} leaked value",
                    item.key
                );
                assert!(
                    item.default_value.is_none(),
                    "secret {} leaked default",
                    item.key
                );
            }
        }

        // Unknown setting -> 400 unknown_setting
        let unknown = validate_update("bogus.key", &json!(1)).err().unwrap();
        assert_eq!(unknown.code(), ErrorCode::UnknownSetting);

        // Read-only / restart-required setting -> 409 setting_read_only
        let ro = validate_update("server.mode", &json!("resolver"))
            .err()
            .unwrap();
        assert_eq!(ro.code(), ErrorCode::SettingReadOnly);
        let restart = validate_update("cache.max_entries", &json!(5000))
            .err()
            .unwrap();
        assert_eq!(restart.code(), ErrorCode::SettingReadOnly);

        // Out-of-range runtime setting -> 400 value_out_of_range
        let oob = validate_update("cache.max_ttl", &json!(5)).err().unwrap();
        assert_eq!(oob.code(), ErrorCode::ValueOutOfRange);

        // Wrong type -> 422 invalid_field_value
        let wrong_type = validate_update("cache.max_ttl", &json!("3600"))
            .err()
            .unwrap();
        assert_eq!(wrong_type.code(), ErrorCode::InvalidFieldValue);
    }

    #[test]
    fn sec011_secret_updates_require_explicit_rotate_or_clear_and_never_return_raw_values() {
        // Raw string assignment is rejected: explicit action object required.
        let raw_err = validate_update(
            "notifications.webhook_secret",
            &json!("raw-secret-1234567890"),
        )
        .err()
        .unwrap();
        assert_eq!(raw_err.code(), ErrorCode::InvalidFieldValue);

        // Too short secret rejected.
        let short_err = validate_update(
            "notifications.webhook_secret",
            &json!({"action": "rotate", "value": "too-short"}),
        )
        .err()
        .unwrap();
        assert_eq!(short_err.code(), ErrorCode::ValueOutOfRange);

        // Valid rotate and clear accepted.
        assert!(matches!(
            validate_update(
                "notifications.webhook_secret",
                &json!({"action": "rotate", "value": "super-secret-webhook-key-2026"})
            ),
            Ok(ParsedUpdate::SecretRotate(_))
        ));
        assert!(matches!(
            validate_update("notifications.webhook_secret", &json!({"action": "clear"})),
            Ok(ParsedUpdate::SecretClear)
        ));

        // Even when DB holds a secret, build_document returns ONLY configured=true, effective_value=None.
        let mut stored = HashMap::new();
        stored.insert(
            "notifications.webhook_secret".to_string(),
            StoredSettingRow {
                key: "notifications.webhook_secret".to_string(),
                value_json: None,
                is_secret: true,
                secret_present: true,
                updated_at: "2026-12-16T12:00:00.000000Z".to_string(),
            },
        );
        let doc = build_document(2, &SettingsSnapshot::default(), &stored);
        let secret_item = doc
            .items
            .iter()
            .find(|i| i.key == "notifications.webhook_secret")
            .unwrap();
        assert!(secret_item.configured);
        assert_eq!(secret_item.effective_source, "database");
        assert!(secret_item.effective_value.is_none());
    }
}
