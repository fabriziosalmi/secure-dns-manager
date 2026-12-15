use axum::Json;
use axum::extract::State;
use serde_json::Value;

use super::ApiState;

pub(super) async fn get(State(state): State<ApiState>) -> Json<Value> {
    Json((*state.capabilities).clone())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn payload(
    mode: &'static str,
    resolution_mode: &'static str,
    udp_addresses: &[std::net::SocketAddr],
    tcp_addresses: &[std::net::SocketAddr],
    dot_addresses: Option<&[std::net::SocketAddr]>,
    resolver_enabled: bool,
    dns64_enabled: bool,
    udp_inflight_limit: usize,
    tcp_per_source_limit: usize,
    query_timeout_ms: u64,
) -> Value {
    fn listener(
        implementation: &'static str,
        state: &'static str,
        addresses: &[std::net::SocketAddr],
    ) -> Value {
        serde_json::json!({
            "implementation": implementation,
            "state": state,
            "addresses": addresses,
        })
    }

    fn upstream(implementation: &'static str, state: &'static str) -> Value {
        serde_json::json!({ "implementation": implementation, "state": state })
    }

    let dot_listener = match dot_addresses {
        Some(addresses) if !addresses.is_empty() => {
            listener("partially_supported", "enabled", addresses)
        }
        _ => listener("partially_supported", "disabled", &[]),
    };
    let udp_listener = listener(
        "implemented",
        if udp_addresses.is_empty() {
            "disabled"
        } else {
            "enabled"
        },
        udp_addresses,
    );
    let tcp_listener = listener(
        "implemented",
        if tcp_addresses.is_empty() {
            "disabled"
        } else {
            "enabled"
        },
        tcp_addresses,
    );
    let upstream_state = if resolver_enabled {
        "enabled"
    } else {
        "disabled"
    };
    let effective_query_timeout_ms = if query_timeout_ms == 0 {
        30_000
    } else {
        query_timeout_ms
    };
    let effective_udp_timeout_ms = if query_timeout_ms == 0 {
        3_000
    } else {
        query_timeout_ms
    };

    serde_json::json!({
        "schema_version": 1,
        "server_version": env!("CARGO_PKG_VERSION"),
        "api_schema_version": "v1",
        "mode": mode,
        "resolution_mode": resolution_mode,
        "dns64": {
            "enabled": resolver_enabled && dns64_enabled,
            "supported_prefix_lengths": [32, 40, 48, 56, 64, 96],
        },
        "transports": {
            "udp": {
                "listener": udp_listener,
                "upstream": upstream("implemented", upstream_state),
                "limits": {
                    "udp_max_inflight": udp_inflight_limit,
                    "query_timeout_ms": effective_udp_timeout_ms,
                },
            },
            "tcp": {
                "listener": tcp_listener,
                "upstream": upstream("implemented", upstream_state),
                "limits": {
                    "process_stream_connections": crate::listener::MAX_DNS_STREAM_CONNECTIONS,
                    "listener_connections": 512,
                    "per_source_connections": tcp_per_source_limit,
                    "idle_timeout_seconds": 10,
                    "frame_read_timeout_seconds": 5,
                    "query_timeout_ms": effective_query_timeout_ms,
                },
            },
            "dot": {
                "listener": dot_listener,
                "upstream": upstream("unsupported", "disabled"),
                "limits": {
                    "listener_connections": 256,
                    "process_stream_connections": crate::listener::MAX_DNS_STREAM_CONNECTIONS,
                    "per_source_connections": tcp_per_source_limit,
                    "handshake_timeout_seconds": 5,
                    "idle_timeout_seconds": 10,
                    "frame_read_timeout_seconds": 5,
                    "query_timeout_ms": effective_query_timeout_ms,
                },
            },
            "doh": {
                "listener": listener("unsupported", "disabled", &[]),
                "upstream": upstream("unsupported", "disabled"),
            },
            "doq": {
                "listener": listener("unsupported", "disabled", &[]),
                "upstream": upstream("unsupported", "disabled"),
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::payload;
    use std::net::SocketAddr;

    #[test]
    fn capability_contract_reports_effective_roles_without_claiming_unsupported_transports() {
        let udp = ["127.0.0.1:53".parse::<SocketAddr>().unwrap()];
        let tcp = ["127.0.0.1:53".parse::<SocketAddr>().unwrap()];
        let dot = ["127.0.0.1:853".parse::<SocketAddr>().unwrap()];
        let value = payload(
            "both",
            "iterative",
            &udp,
            &tcp,
            Some(&dot),
            true,
            true,
            4096,
            64,
            0,
        );

        assert_eq!(value["server_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(value["api_schema_version"], "v1");
        assert_eq!(value["mode"], "both");
        assert_eq!(value["resolution_mode"], "iterative");
        assert_eq!(value["dns64"]["enabled"], true);
        assert_eq!(
            value["dns64"]["supported_prefix_lengths"],
            serde_json::json!([32, 40, 48, 56, 64, 96])
        );
        assert_eq!(
            value["transports"]["tcp"]["limits"]["per_source_connections"],
            64
        );
        assert_eq!(
            value["transports"]["dot"]["limits"]["per_source_connections"],
            64
        );
        assert_eq!(value["transports"]["udp"]["listener"]["state"], "enabled");
        assert_eq!(value["transports"]["udp"]["upstream"]["state"], "enabled");
        assert_eq!(
            value["transports"]["udp"]["listener"]["implementation"],
            "implemented"
        );
        assert_eq!(value["transports"]["dot"]["listener"]["state"], "enabled");
        assert_eq!(
            value["transports"]["dot"]["listener"]["implementation"],
            "partially_supported"
        );
        assert_eq!(
            value["transports"]["dot"]["upstream"]["implementation"],
            "unsupported"
        );
        assert_eq!(
            value["transports"]["doh"]["listener"]["implementation"],
            "unsupported"
        );
        assert_eq!(
            value["transports"]["doq"]["upstream"]["implementation"],
            "unsupported"
        );
        assert_eq!(
            value["transports"]["tcp"]["limits"]["frame_read_timeout_seconds"],
            5
        );
    }

    #[test]
    fn capability_contract_disables_absent_listeners_and_resolver_upstreams_in_authoritative_mode()
    {
        let value = payload(
            "authoritative",
            "none",
            &[],
            &[],
            None,
            false,
            true,
            1024,
            64,
            0,
        );
        assert_eq!(value["resolution_mode"], "none");
        assert_eq!(value["dns64"]["enabled"], false);
        assert_eq!(
            value["dns64"]["supported_prefix_lengths"],
            serde_json::json!([32, 40, 48, 56, 64, 96])
        );
        assert_eq!(value["transports"]["udp"]["listener"]["state"], "disabled");
        assert_eq!(value["transports"]["tcp"]["listener"]["state"], "disabled");
        assert_eq!(value["transports"]["dot"]["listener"]["state"], "disabled");
        assert_eq!(
            value["transports"]["dot"]["listener"]["implementation"],
            "partially_supported"
        );
        assert_eq!(value["transports"]["tcp"]["upstream"]["state"], "disabled");
    }

    #[test]
    fn resolver_upstreams_are_disabled_when_the_mode_has_no_recursion_acl() {
        let value = payload(
            "both",
            "forwarder",
            &[],
            &[],
            None,
            false,
            false,
            1024,
            64,
            0,
        );
        assert_eq!(value["mode"], "both");
        assert_eq!(value["resolution_mode"], "forwarder");
        assert_eq!(
            value["transports"]["udp"]["upstream"]["implementation"],
            "implemented"
        );
        assert_eq!(value["transports"]["udp"]["upstream"]["state"], "disabled");
        assert_eq!(value["transports"]["tcp"]["upstream"]["state"], "disabled");
    }

    #[test]
    fn capabilities_report_configured_resource_limits_and_query_timeout_override() {
        let value = payload(
            "both",
            "iterative",
            &[],
            &[],
            None,
            true,
            false,
            2048,
            32,
            12_500,
        );
        assert_eq!(
            value["transports"]["udp"]["limits"]["udp_max_inflight"],
            2048
        );
        assert_eq!(
            value["transports"]["tcp"]["limits"]["per_source_connections"],
            32
        );
        assert_eq!(
            value["transports"]["udp"]["limits"]["query_timeout_ms"],
            12_500
        );
        assert_eq!(
            value["transports"]["tcp"]["limits"]["query_timeout_ms"],
            12_500
        );
        assert_eq!(
            value["transports"]["dot"]["limits"]["query_timeout_ms"],
            12_500
        );
    }
}
