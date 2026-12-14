//! Authenticated recursive cache management endpoint (`MGMT-020`).

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::RequestContext;
use super::error::ApiError;
use super::extract::ApiJson;
use super::validation::canonical_dns_name;
use crate::protocol::name::DnsName;
use axum::Json;
use axum::extract::{Extension, State};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CacheFlushRequest {
    #[serde(default)]
    pub(super) name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CacheFlushResponse {
    pub(super) scope: String,
    pub(super) name: Option<String>,
    pub(super) entries_before: usize,
    pub(super) entries_after: usize,
    pub(super) flushed_entries: usize,
}

/// Flush either the entire recursive cache or every cached entry matching a
/// single canonical domain name, recording an atomic PostgreSQL audit event.
pub(super) async fn flush_cache(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiJson(payload): ApiJson<CacheFlushRequest>,
) -> Result<Json<CacheFlushResponse>, ApiError> {
    let target = match payload.name.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            let canonical =
                canonical_dns_name(raw, true).map_err(|error| error.with_field("name"))?;
            let dns_name = DnsName::from_str(&canonical)
                .map_err(|error| super::validation::name_error(error).with_field("name"))?;
            Some((canonical, dns_name))
        }
        _ => None,
    };

    let entries_before = state.cache.stats().entries;
    let (scope, name_out, resource_name) = match &target {
        Some((canonical, _)) => (
            "name".to_string(),
            Some(canonical.clone()),
            canonical.as_str(),
        ),
        None => ("all".to_string(), None, "*"),
    };

    // Commit the PostgreSQL audit record before mutating the in-memory cache so
    // a database failure can never produce an unaudited cache flush.
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "cache.flush",
            resource_type: "cache",
            resource_name,
            zone_name: "",
            zone_revision: None,
            detail: json!({
                "scope": scope,
                "name": name_out,
                "entries_before": entries_before,
            }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;

    match &target {
        Some((_, dns_name)) => state.cache.flush_name(dns_name),
        None => state.cache.flush(),
    }

    let entries_after = state.cache.stats().entries;
    let flushed_entries = entries_before.saturating_sub(entries_after);

    Ok(Json(CacheFlushResponse {
        scope,
        name: name_out,
        entries_before,
        entries_after,
        flushed_entries,
    }))
}
