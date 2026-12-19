use axum::Json;
use axum::extract::State;
use axum::http::header;
use serde_json::Value;

use super::ApiState;

/// Canonical OpenAPI 3.1 contract embedded directly from `spec/openapi/api-v1.openapi.json`
/// so the live `GET /api/v1/openapi.json` endpoint cannot drift from the CI-checked spec (`API-001`).
pub(super) const OPENAPI_V1_JSON: &str = include_str!("../../spec/openapi/api-v1.openapi.json");

pub(super) async fn get(State(state): State<ApiState>) -> Json<Value> {
    Json((*state.capabilities).clone())
}

pub(super) async fn openapi() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "application/json")],
        OPENAPI_V1_JSON,
    )
}

/// Structured inputs for [`payload`], avoiding 21 positional arguments.
pub(crate) struct CapabilitiesInput<'a> {
    pub mode: &'static str,
    pub resolution_mode: &'static str,
    pub udp_addresses: &'a [std::net::SocketAddr],
    pub tcp_addresses: &'a [std::net::SocketAddr],
    pub dot_addresses: Option<&'a [std::net::SocketAddr]>,
    pub doh_addresses: Option<&'a [std::net::SocketAddr]>,
    pub doh_path: Option<&'a str>,
    pub doq_addresses: Option<&'a [std::net::SocketAddr]>,
    pub dot_upstream_configured: bool,
    pub doh_upstream_configured: bool,
    pub doq_upstream_configured: bool,
    pub zone_transfers_configured: bool,
    pub online_dnssec_signing_configured: bool,
    pub resolver_enabled: bool,
    pub dnssec_enabled: bool,
    pub qname_minimization_configured: bool,
    pub rpz_enabled: bool,
    pub dns64_enabled: bool,
    pub udp_inflight_limit: usize,
    pub tcp_per_source_limit: usize,
    pub query_timeout_ms: u64,
}

pub(crate) fn payload(input: &CapabilitiesInput<'_>) -> Value {
    let CapabilitiesInput {
        mode,
        resolution_mode,
        udp_addresses,
        tcp_addresses,
        dot_addresses,
        doh_addresses,
        doh_path,
        doq_addresses,
        dot_upstream_configured,
        doh_upstream_configured,
        doq_upstream_configured,
        zone_transfers_configured,
        online_dnssec_signing_configured,
        resolver_enabled,
        dnssec_enabled,
        qname_minimization_configured,
        rpz_enabled,
        dns64_enabled,
        udp_inflight_limit,
        tcp_per_source_limit,
        query_timeout_ms,
    } = *input;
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
    let dot_upstream_state = if resolver_enabled && dot_upstream_configured {
        "enabled"
    } else {
        "disabled"
    };
    let doh_upstream_state = if resolver_enabled && doh_upstream_configured {
        "enabled"
    } else {
        "disabled"
    };
    let doq_upstream_state = if resolver_enabled && doq_upstream_configured {
        "enabled"
    } else {
        "disabled"
    };
    let doh_listener = match doh_addresses {
        Some(addresses) if !addresses.is_empty() => {
            listener("partially_supported", "enabled", addresses)
        }
        _ => listener("partially_supported", "disabled", &[]),
    };
    let effective_doh_path = doh_path.unwrap_or(crate::listener::doh::DEFAULT_DOH_PATH);
    let doq_listener = match doq_addresses {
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
    let qname_minimization_effective =
        resolver_enabled && resolution_mode == "iterative" && qname_minimization_configured;
    let qname_minimization_reason = if !resolver_enabled {
        "resolver_disabled"
    } else if resolution_mode == "forwarder" {
        "forwarding_mode_sends_original_question"
    } else if qname_minimization_configured {
        "active_iterative"
    } else {
        "disabled_by_config"
    };
    let authoritative_enabled = mode == "authoritative" || mode == "both";
    let edns_rt = crate::protocol::edns::runtime();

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
        "qname_minimization": {
            "configured": qname_minimization_configured,
            "effective": qname_minimization_effective,
            "reason": qname_minimization_reason,
        },
        "authoritative_dnssec": {
            "record_storage_and_serving": if authoritative_enabled { "enabled" } else { "disabled" },
            "online_zone_signing": if authoritative_enabled && online_dnssec_signing_configured { "enabled" } else { "disabled" },
            "key_rollover": if authoritative_enabled && online_dnssec_signing_configured { "enabled" } else { "disabled" },
            "authenticated_responses_require_pre_signed_records": !(authoritative_enabled && online_dnssec_signing_configured),
        },
        "features": {
            "dnssec": if resolver_enabled && dnssec_enabled { "enabled" } else { "disabled" },
            "qname_minimization": if qname_minimization_effective { "enabled" } else { "disabled" },
            "rpz": if rpz_enabled { "enabled" } else { "disabled" },
            "dns64": if resolver_enabled && dns64_enabled { "enabled" } else { "disabled" },
            "import_export": "enabled",
            "cache_flush": if resolver_enabled { "enabled" } else { "disabled" },
            "diagnostics": "enabled",
            "audit_hash_chain": "enabled",
            "zone_transfers": if authoritative_enabled && zone_transfers_configured { "enabled" } else { "disabled" },
            "async_jobs": "enabled",
            "runtime_settings_api": "enabled",
            "dns_cookies": if edns_rt.cookies_enabled { "enabled" } else { "disabled" },
            "extended_dns_errors": if edns_rt.extended_dns_errors { "enabled" } else { "disabled" },
            "tcp_keepalive": if edns_rt.tcp_keepalive_enabled { "enabled" } else { "disabled" },
            "edns_client_subnet": if edns_rt.ecs_enabled { "enabled" } else { "disabled" },
            "nsid": if edns_rt.nsid.is_some() { "enabled" } else { "disabled" },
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
                "upstream": upstream("implemented", dot_upstream_state),
                "trust_profile": {
                    "rfc": "RFC 7858",
                    "tls_versions": ["TLSv1.2", "TLSv1.3"],
                    "alpn": ["dot"],
                    "authentication": "server_pkix",
                    "upstream_verification": "strict_pkix_hostname",
                    "client_auth": "none",
                    "hot_reload": true,
                    "sni_multihost": true,
                    "rejects_expired_certs": true,
                },
                "limitations": [],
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
                "listener": doh_listener,
                "upstream": upstream("implemented", doh_upstream_state),
                "path": effective_doh_path,
                "trust_profile": {
                    "rfc": "RFC 8484",
                    "tls_versions": ["TLSv1.2", "TLSv1.3"],
                    "alpn": ["h2", "http/1.1"],
                    "methods": ["GET", "POST"],
                    "content_type": "application/dns-message",
                    "authentication": "server_pkix",
                    "upstream_verification": "strict_pkix_hostname",
                    "client_auth": "none",
                    "hot_reload": true,
                    "sni_multihost": true,
                    "rejects_expired_certs": true,
                },
                "limitations": [],
                "limits": {
                    "listener_connections": crate::listener::doh::MAX_DOH_CONNECTIONS,
                    "process_stream_connections": crate::listener::MAX_DNS_STREAM_CONNECTIONS,
                    "per_source_connections": tcp_per_source_limit,
                    "handshake_timeout_seconds": 5,
                    "header_read_timeout_seconds": 10,
                    "body_read_timeout_seconds": 5,
                    "max_wire_bytes": crate::listener::doh::MAX_DNS_WIRE_SIZE,
                    "query_timeout_ms": effective_query_timeout_ms,
                },
            },
            "doq": {
                "listener": doq_listener,
                "upstream": upstream("implemented", doq_upstream_state),
                "trust_profile": {
                    "rfc": "RFC 9250",
                    "tls_versions": ["TLSv1.3"],
                    "alpn": ["doq"],
                    "authentication": "server_pkix",
                    "upstream_verification": "strict_pkix_hostname",
                    "client_auth": "none",
                    "hot_reload": true,
                    "sni_multihost": true,
                    "rejects_expired_certs": true,
                    "zero_rtt": false,
                },
                "limitations": [],
                "limits": {
                    "listener_connections": crate::listener::doq::MAX_DOQ_CONNECTIONS,
                    "process_stream_connections": crate::listener::MAX_DNS_STREAM_CONNECTIONS,
                    "per_source_connections": tcp_per_source_limit,
                    "handshake_timeout_seconds": 5,
                    "max_concurrent_streams": crate::listener::doq::DEFAULT_DOQ_MAX_CONCURRENT_STREAMS,
                    "max_wire_bytes": crate::listener::doq::MAX_DNS_WIRE_SIZE,
                    "query_timeout_ms": effective_query_timeout_ms,
                },
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::{CapabilitiesInput, payload};
    use std::net::SocketAddr;

    #[test]
    fn capability_contract_reports_effective_roles_without_claiming_unsupported_transports() {
        let udp = ["127.0.0.1:53".parse::<SocketAddr>().unwrap()];
        let tcp = ["127.0.0.1:53".parse::<SocketAddr>().unwrap()];
        let dot = ["127.0.0.1:853".parse::<SocketAddr>().unwrap()];
        let doh = ["127.0.0.1:443".parse::<SocketAddr>().unwrap()];
        let doq = ["127.0.0.1:853".parse::<SocketAddr>().unwrap()];
        let value = payload(&CapabilitiesInput {
            mode: "both",
            resolution_mode: "iterative",
            udp_addresses: &udp,
            tcp_addresses: &tcp,
            dot_addresses: Some(&dot),
            doh_addresses: Some(&doh),
            doh_path: Some("/dns-query"),
            doq_addresses: Some(&doq),
            dot_upstream_configured: true,
            doh_upstream_configured: true,
            doq_upstream_configured: true,
            zone_transfers_configured: true,
            online_dnssec_signing_configured: true,
            resolver_enabled: true,
            dnssec_enabled: true,
            qname_minimization_configured: true,
            rpz_enabled: true,
            dns64_enabled: true,
            udp_inflight_limit: 4096,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });

        assert_eq!(value["server_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(value["api_schema_version"], "v1");
        assert_eq!(value["mode"], "both");
        assert_eq!(value["resolution_mode"], "iterative");
        assert_eq!(value["dns64"]["enabled"], true);
        assert_eq!(value["qname_minimization"]["configured"], true);
        assert_eq!(value["qname_minimization"]["effective"], true);
        assert_eq!(value["qname_minimization"]["reason"], "active_iterative");
        assert_eq!(value["features"]["dnssec"], "enabled");
        assert_eq!(value["features"]["qname_minimization"], "enabled");
        assert_eq!(value["features"]["rpz"], "enabled");
        assert_eq!(value["features"]["dns64"], "enabled");
        assert_eq!(value["features"]["import_export"], "enabled");
        assert_eq!(value["features"]["cache_flush"], "enabled");
        assert_eq!(value["features"]["diagnostics"], "enabled");
        assert_eq!(value["features"]["audit_hash_chain"], "enabled");
        assert_eq!(value["features"]["zone_transfers"], "enabled");
        assert_eq!(
            value["authoritative_dnssec"]["online_zone_signing"],
            "enabled"
        );
        assert_eq!(value["authoritative_dnssec"]["key_rollover"], "enabled");
        assert_eq!(
            value["authoritative_dnssec"]["authenticated_responses_require_pre_signed_records"],
            false
        );
        assert_eq!(value["features"]["async_jobs"], "enabled");
        assert_eq!(value["features"]["runtime_settings_api"], "enabled");
        assert_eq!(value["features"]["dns_cookies"], "enabled");
        assert_eq!(value["features"]["extended_dns_errors"], "enabled");
        assert_eq!(value["features"]["tcp_keepalive"], "enabled");
        assert_eq!(value["features"]["nsid"], "disabled");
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
            "implemented"
        );
        assert_eq!(value["transports"]["dot"]["upstream"]["state"], "enabled");
        assert_eq!(
            value["transports"]["doh"]["listener"]["implementation"],
            "partially_supported"
        );
        assert_eq!(value["transports"]["doh"]["listener"]["state"], "enabled");
        assert_eq!(value["transports"]["doh"]["path"], "/dns-query");
        assert_eq!(
            value["transports"]["doh"]["upstream"]["implementation"],
            "implemented"
        );
        assert_eq!(value["transports"]["doh"]["upstream"]["state"], "enabled");
        assert_eq!(
            value["transports"]["doq"]["listener"]["implementation"],
            "partially_supported"
        );
        assert_eq!(value["transports"]["doq"]["listener"]["state"], "enabled");
        assert_eq!(
            value["transports"]["doq"]["upstream"]["implementation"],
            "implemented"
        );
        assert_eq!(value["transports"]["doq"]["upstream"]["state"], "enabled");
        assert_eq!(
            value["transports"]["tcp"]["limits"]["frame_read_timeout_seconds"],
            5
        );
    }

    #[test]
    fn capability_contract_disables_absent_listeners_and_resolver_upstreams_in_authoritative_mode()
    {
        let value = payload(&CapabilitiesInput {
            mode: "authoritative",
            resolution_mode: "none",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: false,
            dnssec_enabled: true,
            qname_minimization_configured: true,
            rpz_enabled: false,
            dns64_enabled: true,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        assert_eq!(value["resolution_mode"], "none");
        assert_eq!(value["dns64"]["enabled"], false);
        assert_eq!(value["qname_minimization"]["effective"], false);
        assert_eq!(value["qname_minimization"]["reason"], "resolver_disabled");
        assert_eq!(value["features"]["dnssec"], "disabled");
        assert_eq!(value["features"]["qname_minimization"], "disabled");
        assert_eq!(value["features"]["rpz"], "disabled");
        assert_eq!(value["features"]["dns64"], "disabled");
        assert_eq!(value["features"]["cache_flush"], "disabled");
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
        let value = payload(&CapabilitiesInput {
            mode: "both",
            resolution_mode: "forwarder",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: false,
            dnssec_enabled: false,
            qname_minimization_configured: true,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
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
        let value = payload(&CapabilitiesInput {
            mode: "both",
            resolution_mode: "iterative",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: true,
            dnssec_enabled: true,
            qname_minimization_configured: true,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 2048,
            tcp_per_source_limit: 32,
            query_timeout_ms: 12_500,
        });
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

    #[test]
    fn wire003_transport_capability_matrix_isolates_dot_doh_doq_roles_and_limitations() {
        let dot = ["127.0.0.1:853".parse::<SocketAddr>().unwrap()];
        let enabled = payload(&CapabilitiesInput {
            mode: "authoritative",
            resolution_mode: "none",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: Some(&dot),
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: false,
            dnssec_enabled: false,
            qname_minimization_configured: false,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        // Enabling DoT listener must never enable DoT upstream, DoH listener/upstream, or DoQ (WIRE-003).
        assert_eq!(enabled["transports"]["dot"]["listener"]["state"], "enabled");
        assert_eq!(
            enabled["transports"]["dot"]["upstream"]["implementation"],
            "implemented"
        );
        assert_eq!(
            enabled["transports"]["dot"]["upstream"]["state"],
            "disabled"
        );
        assert_eq!(
            enabled["transports"]["dot"]["trust_profile"]["rfc"],
            "RFC 7858"
        );
        assert_eq!(
            enabled["transports"]["dot"]["trust_profile"]["alpn"],
            serde_json::json!(["dot"])
        );
        assert_eq!(
            enabled["transports"]["dot"]["trust_profile"]["rejects_expired_certs"],
            true
        );
        assert_eq!(
            enabled["transports"]["doh"]["listener"]["implementation"],
            "partially_supported"
        );
        assert_eq!(
            enabled["transports"]["doh"]["listener"]["state"],
            "disabled"
        );
        assert_eq!(
            enabled["transports"]["doh"]["upstream"]["implementation"],
            "implemented"
        );
        assert_eq!(
            enabled["transports"]["doh"]["upstream"]["state"],
            "disabled"
        );
        assert_eq!(
            enabled["transports"]["doq"]["listener"]["implementation"],
            "partially_supported"
        );
        assert_eq!(
            enabled["transports"]["doq"]["listener"]["state"],
            "disabled"
        );
        assert_eq!(
            enabled["transports"]["doq"]["upstream"]["implementation"],
            "implemented"
        );
        assert_eq!(
            enabled["transports"]["doq"]["upstream"]["state"],
            "disabled"
        );
        for encrypted in ["dot", "doh", "doq"] {
            assert_eq!(
                enabled["transports"][encrypted]["trust_profile"]["sni_multihost"],
                true
            );
            assert_eq!(
                enabled["transports"][encrypted]["limitations"],
                serde_json::json!([])
            );
        }
    }

    #[test]
    fn rec006_capabilities_never_claim_qname_minimization_in_forwarding_mode() {
        let forwarding_configured = payload(&CapabilitiesInput {
            mode: "both",
            resolution_mode: "forwarder",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: true,
            dnssec_enabled: true,
            qname_minimization_configured: true,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        assert_eq!(
            forwarding_configured["qname_minimization"]["configured"],
            true
        );
        assert_eq!(
            forwarding_configured["qname_minimization"]["effective"],
            false
        );
        assert_eq!(
            forwarding_configured["qname_minimization"]["reason"],
            "forwarding_mode_sends_original_question"
        );
        assert_eq!(
            forwarding_configured["features"]["qname_minimization"],
            "disabled"
        );

        let iterative_disabled = payload(&CapabilitiesInput {
            mode: "resolver",
            resolution_mode: "iterative",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: true,
            dnssec_enabled: true,
            qname_minimization_configured: false,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        assert_eq!(
            iterative_disabled["qname_minimization"]["configured"],
            false
        );
        assert_eq!(iterative_disabled["qname_minimization"]["effective"], false);
        assert_eq!(
            iterative_disabled["qname_minimization"]["reason"],
            "disabled_by_config"
        );
        assert_eq!(
            iterative_disabled["features"]["qname_minimization"],
            "disabled"
        );

        let iterative_active = payload(&CapabilitiesInput {
            mode: "resolver",
            resolution_mode: "iterative",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: true,
            dnssec_enabled: true,
            qname_minimization_configured: true,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        assert_eq!(iterative_active["qname_minimization"]["configured"], true);
        assert_eq!(iterative_active["qname_minimization"]["effective"], true);
        assert_eq!(
            iterative_active["qname_minimization"]["reason"],
            "active_iterative"
        );
        assert_eq!(
            iterative_active["features"]["qname_minimization"],
            "enabled"
        );
    }

    #[test]
    fn auth008_capabilities_separate_dnssec_storage_from_signing_and_rollover() {
        let auth = payload(&CapabilitiesInput {
            mode: "authoritative",
            resolution_mode: "none",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: false,
            resolver_enabled: false,
            dnssec_enabled: false,
            qname_minimization_configured: false,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        assert_eq!(
            auth["authoritative_dnssec"]["record_storage_and_serving"],
            "enabled"
        );
        assert_eq!(
            auth["authoritative_dnssec"]["online_zone_signing"],
            "disabled"
        );
        assert_eq!(auth["authoritative_dnssec"]["key_rollover"], "disabled");
        assert_eq!(
            auth["authoritative_dnssec"]["authenticated_responses_require_pre_signed_records"],
            true
        );
        assert_eq!(auth["features"]["zone_transfers"], "disabled");

        let auth_signed = payload(&CapabilitiesInput {
            mode: "authoritative",
            resolution_mode: "none",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: false,
            online_dnssec_signing_configured: true,
            resolver_enabled: false,
            dnssec_enabled: false,
            qname_minimization_configured: false,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        assert_eq!(
            auth_signed["authoritative_dnssec"]["online_zone_signing"],
            "enabled"
        );
        assert_eq!(
            auth_signed["authoritative_dnssec"]["key_rollover"],
            "enabled"
        );
        assert_eq!(
            auth_signed["authoritative_dnssec"]["authenticated_responses_require_pre_signed_records"],
            false
        );

        let resolver_only = payload(&CapabilitiesInput {
            mode: "resolver",
            resolution_mode: "iterative",
            udp_addresses: &[],
            tcp_addresses: &[],
            dot_addresses: None,
            doh_addresses: None,
            doh_path: None,
            doq_addresses: None,
            dot_upstream_configured: false,
            doh_upstream_configured: false,
            doq_upstream_configured: false,
            zone_transfers_configured: true,
            online_dnssec_signing_configured: true,
            resolver_enabled: true,
            dnssec_enabled: true,
            qname_minimization_configured: true,
            rpz_enabled: false,
            dns64_enabled: false,
            udp_inflight_limit: 1024,
            tcp_per_source_limit: 64,
            query_timeout_ms: 0,
        });
        assert_eq!(
            resolver_only["authoritative_dnssec"]["record_storage_and_serving"],
            "disabled"
        );
        assert_eq!(
            resolver_only["authoritative_dnssec"]["online_zone_signing"],
            "disabled"
        );
        assert_eq!(
            resolver_only["authoritative_dnssec"]["key_rollover"],
            "disabled"
        );
        assert_eq!(resolver_only["features"]["zone_transfers"], "disabled");
    }

    #[test]
    fn embedded_openapi_v1_spec_is_valid_openapi_3_1_document() {
        let doc: serde_json::Value =
            serde_json::from_str(super::OPENAPI_V1_JSON).expect("embedded OpenAPI must be JSON");
        assert_eq!(doc["openapi"], "3.1.0");
        assert!(doc["paths"]["/api/v1/openapi.json"]["get"].is_object());
        assert!(doc["paths"]["/api/v1/capabilities"]["get"].is_object());
    }
}
