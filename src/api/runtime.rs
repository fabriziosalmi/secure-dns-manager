use super::ApiState;
use axum::Json;
use axum::extract::State;
use serde::Serialize;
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

pub(super) async fn stats(State(state): State<ApiState>) -> Json<RuntimeStats> {
    // Counters are independent atomics and this is a best-effort point-in-time
    // snapshot, not a transaction across all runtime subsystems.
    let udp = state.telemetry.udp_counters();
    let sampled_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64;
    Json(RuntimeStats {
        schema_version: 1,
        boot_id: state.identity.boot_id.clone(),
        started_at_unix_ms: state.identity.started_at_unix_ms,
        sampled_at_unix_ms,
        cache: state.cache.stats(),
        udp: UdpStats {
            inflight_rejections: udp.inflight_rejections,
            resolution_timeouts: udp.resolution_timeouts,
            inflight_limit: udp.inflight_limit,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheStore;
    use crate::runtime::RuntimeIdentity;
    use crate::telemetry::MetricsRegistry;
    use serde_json::to_value;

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
}
