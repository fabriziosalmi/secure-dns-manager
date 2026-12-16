use super::ApiState;
use super::error::{ApiError, ErrorCode};
use super::extract::ApiPath;
use super::validation::canonical_dns_name;
use crate::telemetry::{QueryPath, RcodeClass, Transport};
use axum::Json;
use axum::extract::State;
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
pub(super) struct RuntimeStats {
    schema_version: u32,
    boot_id: String,
    started_at_unix_ms: u64,
    sampled_at_unix_ms: u64,
    cache: crate::cache::fast_store::CacheStats,
    udp: UdpStats,
}

#[derive(Serialize)]
struct UdpStats {
    inflight_rejections: u64,
    resolution_timeouts: u64,
    inflight_limit: usize,
}

#[derive(Serialize)]
pub(super) struct ZoneInventorySummary {
    total_zones: i64,
    active_zones: i64,
    inactive_zones: i64,
    total_records: i64,
    active_records: i64,
}

#[derive(Serialize)]
pub(super) struct QueryStatsSummary {
    total: u64,
    by_transport: BTreeMap<String, u64>,
    by_rcode: BTreeMap<String, u64>,
    by_path: BTreeMap<String, u64>,
}

#[derive(Serialize)]
pub(super) struct GlobalStats {
    schema_version: u32,
    boot_id: String,
    started_at_unix_ms: u64,
    sampled_at_unix_ms: u64,
    zones: ZoneInventorySummary,
    queries: QueryStatsSummary,
    cache: crate::cache::fast_store::CacheStats,
    udp: UdpStats,
}

#[derive(Serialize)]
pub(super) struct ZoneRuntimeStats {
    total: u64,
    noerror: u64,
    nxdomain: u64,
    nodata: u64,
}

#[derive(Serialize)]
pub(super) struct ZoneStats {
    schema_version: u32,
    zone: String,
    active: bool,
    revision: i64,
    soa_serial: i64,
    total_records: i64,
    active_records: i64,
    inactive_records: i64,
    records_by_type: BTreeMap<String, i64>,
    queries: ZoneRuntimeStats,
    boot_id: String,
    started_at_unix_ms: u64,
    sampled_at_unix_ms: u64,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn collect_query_summary(telemetry: &crate::telemetry::MetricsRegistry) -> QueryStatsSummary {
    let mut total = 0u64;
    let mut by_transport = BTreeMap::new();
    let mut by_rcode = BTreeMap::new();
    for rcode in RcodeClass::ALL {
        by_rcode.insert(rcode.as_label().to_string(), 0u64);
    }
    for transport in Transport::ALL {
        let mut t_sum = 0u64;
        for rcode in RcodeClass::ALL {
            let count = telemetry.queries_count(transport, rcode);
            t_sum += count;
            *by_rcode.entry(rcode.as_label().to_string()).or_insert(0) += count;
        }
        by_transport.insert(transport.as_label().to_string(), t_sum);
        total += t_sum;
    }
    let mut by_path = BTreeMap::new();
    for path in QueryPath::ALL {
        by_path.insert(
            path.as_label().to_string(),
            telemetry.query_path_count(path),
        );
    }
    QueryStatsSummary {
        total,
        by_transport,
        by_rcode,
        by_path,
    }
}

pub(super) async fn stats(State(state): State<ApiState>) -> Json<RuntimeStats> {
    // Counters are independent atomics and this is a best-effort point-in-time
    // snapshot, not a transaction across all runtime subsystems.
    let udp = state.telemetry.udp_counters();
    Json(RuntimeStats {
        schema_version: 1,
        boot_id: state.identity.boot_id.clone(),
        started_at_unix_ms: state.identity.started_at_unix_ms,
        sampled_at_unix_ms: now_unix_ms(),
        cache: state.cache.stats(),
        udp: UdpStats {
            inflight_rejections: udp.inflight_rejections,
            resolution_timeouts: udp.resolution_timeouts,
            inflight_limit: udp.inflight_limit,
        },
    })
}

/// Global inventory + runtime statistics snapshot (`MGMT-017`, `GET /api/v1/stats`).
pub(super) async fn global_stats(
    State(state): State<ApiState>,
) -> Result<Json<GlobalStats>, ApiError> {
    let (total_zones, active_zones, total_records, active_records): (i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT \
                (SELECT COUNT(*)::BIGINT FROM zones), \
                (SELECT COUNT(*)::BIGINT FROM zones WHERE active), \
                (SELECT COUNT(*)::BIGINT FROM records), \
                (SELECT COUNT(*)::BIGINT FROM records WHERE active)",
        )
        .fetch_one(&state.pool)
        .await
        .map_err(ApiError::internal)?;

    let udp = state.telemetry.udp_counters();
    Ok(Json(GlobalStats {
        schema_version: 1,
        boot_id: state.identity.boot_id.clone(),
        started_at_unix_ms: state.identity.started_at_unix_ms,
        sampled_at_unix_ms: now_unix_ms(),
        zones: ZoneInventorySummary {
            total_zones,
            active_zones,
            inactive_zones: total_zones - active_zones,
            total_records,
            active_records,
        },
        queries: collect_query_summary(&state.telemetry),
        cache: state.cache.stats(),
        udp: UdpStats {
            inflight_rejections: udp.inflight_rejections,
            resolution_timeouts: udp.resolution_timeouts,
            inflight_limit: udp.inflight_limit,
        },
    }))
}

/// Per-zone inventory + runtime query statistics (`MGMT-017`, `GET /api/v1/zones/{zone}/stats`).
pub(super) async fn zone_stats(
    State(state): State<ApiState>,
    ApiPath(zone): ApiPath<String>,
) -> Result<Json<ZoneStats>, ApiError> {
    let name = canonical_dns_name(&zone, true)?;
    let row: Option<(i64, String, bool, i64, i64)> =
        sqlx::query_as("SELECT id, name, active, revision, soa_serial FROM zones WHERE name = $1")
            .bind(&name)
            .fetch_optional(&state.pool)
            .await
            .map_err(ApiError::internal)?;

    let Some((zone_id, canonical_name, active, revision, soa_serial)) = row else {
        return Err(ApiError::not_found(
            ErrorCode::ZoneNotFound,
            "zone not found",
        ));
    };

    let (total_records, active_records): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT, COUNT(*) FILTER (WHERE active)::BIGINT \
         FROM records WHERE zone_id = $1",
    )
    .bind(zone_id)
    .fetch_one(&state.pool)
    .await
    .map_err(ApiError::internal)?;

    let type_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT rtype, COUNT(*)::BIGINT FROM records WHERE zone_id = $1 GROUP BY rtype ORDER BY rtype",
    )
    .bind(zone_id)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let records_by_type: BTreeMap<String, i64> = type_rows.into_iter().collect();

    let zone_counters = state.telemetry.zone_query_counters(&canonical_name);
    Ok(Json(ZoneStats {
        schema_version: 1,
        zone: canonical_name,
        active,
        revision,
        soa_serial,
        total_records,
        active_records,
        inactive_records: total_records - active_records,
        records_by_type,
        queries: ZoneRuntimeStats {
            total: zone_counters.queries_total,
            noerror: zone_counters.noerror_total,
            nxdomain: zone_counters.nxdomain_total,
            nodata: zone_counters.nodata_total,
        },
        boot_id: state.identity.boot_id.clone(),
        started_at_unix_ms: state.identity.started_at_unix_ms,
        sampled_at_unix_ms: now_unix_ms(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheStore;
    use crate::runtime::RuntimeIdentity;
    use crate::telemetry::MetricsRegistry;
    use serde_json::to_value;
    use std::time::Duration;

    #[test]
    fn runtime_stats_contract_is_versioned_bounded_and_serializable() {
        let cache = CacheStore::with_memory_limit(64, 4096, 86400, 60);
        let telemetry = MetricsRegistry::with_udp_inflight_limit(2048);
        let identity = RuntimeIdentity::new();
        let udp = telemetry.udp_counters();
        let value = to_value(RuntimeStats {
            schema_version: 1,
            boot_id: identity.boot_id.clone(),
            started_at_unix_ms: identity.started_at_unix_ms,
            sampled_at_unix_ms: 1_800_000_000_000,
            cache: cache.stats(),
            udp: UdpStats {
                inflight_rejections: udp.inflight_rejections,
                resolution_timeouts: udp.resolution_timeouts,
                inflight_limit: udp.inflight_limit,
            },
        })
        .unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["boot_id"], identity.boot_id);
        assert!(value["started_at_unix_ms"].as_u64().unwrap() > 0);
        assert_eq!(value["cache"]["max_entries"], 64);
        assert_eq!(value["cache"]["max_estimated_bytes"], 4096);
        assert!(value["sampled_at_unix_ms"].as_u64().is_some());
        assert_eq!(value["udp"]["inflight_limit"], 2048);
        assert_eq!(value.as_object().unwrap().len(), 6);
    }

    #[test]
    fn mgmt017_global_and_zone_stats_contracts_serialize_and_aggregate_queries() {
        let telemetry = MetricsRegistry::with_udp_inflight_limit(1024);
        telemetry.record_query_response(
            Transport::Udp,
            RcodeClass::NoError,
            Duration::from_micros(200),
        );
        telemetry.record_query_response(
            Transport::Dot,
            RcodeClass::NxDomain,
            Duration::from_micros(500),
        );
        telemetry.record_query_path(QueryPath::Authoritative);
        telemetry.record_zone_query("example.test.", RcodeClass::NoError, false);
        telemetry.record_zone_query("example.test.", RcodeClass::NoError, true);
        telemetry.record_zone_query("example.test.", RcodeClass::NxDomain, false);

        let summary = collect_query_summary(&telemetry);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.by_transport["udp"], 1);
        assert_eq!(summary.by_transport["dot"], 1);
        assert_eq!(summary.by_rcode["NOERROR"], 1);
        assert_eq!(summary.by_rcode["NXDOMAIN"], 1);
        assert_eq!(summary.by_path["authoritative"], 1);

        let z = telemetry.zone_query_counters("EXAMPLE.TEST.");
        assert_eq!(z.queries_total, 3);
        assert_eq!(z.noerror_total, 1);
        assert_eq!(z.nodata_total, 1);
        assert_eq!(z.nxdomain_total, 1);
    }
}
