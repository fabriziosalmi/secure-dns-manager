//! Controlled local-engine DNS query diagnostics (`DIAG-001`, `DIAG-002`).
//!
//! Queries are executed exclusively against the local server's configured
//! authoritative, RPZ, cache, and resolver pipeline — never against arbitrary
//! caller-supplied network targets.

use super::ApiState;
use super::error::{ApiError, ErrorCode};
use super::extract::ApiJson;
use super::validation::canonical_dns_name;
use crate::auth::database::parse_rtype;
use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::presentation::format_rdata;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

const DIAGNOSTICS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DiagnosticsQueryRequest {
    pub(super) name: String,
    #[serde(default)]
    pub(super) rtype: Option<String>,
    #[serde(default)]
    pub(super) dnssec_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DiagnosticsRecordDto {
    pub(super) name: String,
    pub(super) rtype: String,
    pub(super) rclass: String,
    pub(super) ttl: u32,
    pub(super) rdata: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DiagnosticsQueryResponse {
    pub(super) name: String,
    pub(super) rtype: String,
    pub(super) rcode: String,
    pub(super) authoritative: bool,
    pub(super) authenticated_data: bool,
    pub(super) truncated: bool,
    pub(super) recursion_available: bool,
    pub(super) duration_ms: u64,
    pub(super) answers: Vec<DiagnosticsRecordDto>,
    pub(super) authority: Vec<DiagnosticsRecordDto>,
    pub(super) additional: Vec<DiagnosticsRecordDto>,
}

fn rcode_name(rcode: Rcode) -> String {
    match rcode {
        Rcode::NoError => "NOERROR".to_string(),
        Rcode::FormErr => "FORMERR".to_string(),
        Rcode::ServFail => "SERVFAIL".to_string(),
        Rcode::NxDomain => "NXDOMAIN".to_string(),
        Rcode::NotImp => "NOTIMP".to_string(),
        Rcode::Refused => "REFUSED".to_string(),
        Rcode::YxDomain => "YXDOMAIN".to_string(),
        Rcode::YxRrset => "YXRRSET".to_string(),
        Rcode::NxRrset => "NXRRSET".to_string(),
        Rcode::NotAuth => "NOTAUTH".to_string(),
        Rcode::NotZone => "NOTZONE".to_string(),
        Rcode::Unknown(code) => format!("RCODE{code}"),
    }
}

fn rclass_name(rclass: RecordClass) -> String {
    match rclass {
        RecordClass::IN => "IN".to_string(),
        RecordClass::CH => "CH".to_string(),
        RecordClass::HS => "HS".to_string(),
        RecordClass::ANY => "ANY".to_string(),
        RecordClass::Unknown(code) => format!("CLASS{code}"),
    }
}

fn format_record(rr: &ResourceRecord) -> DiagnosticsRecordDto {
    DiagnosticsRecordDto {
        name: rr.name.to_string(),
        rtype: rr.rtype.to_string(),
        rclass: rclass_name(rr.rclass),
        ttl: rr.ttl,
        rdata: format_rdata(&rr.rdata).unwrap_or_else(|| format!("{:?}", rr.rdata)),
    }
}

fn diagnostic_query(name: DnsName, qtype: RecordType, dnssec_ok: bool) -> Message {
    Message {
        header: Header {
            id: 0x4449,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            // Asks for AD in the reply also without DO (RFC 6840 §5.7).
            ad: true,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 1,
        },
        questions: vec![Question {
            name,
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: Some(EdnsOpt {
            dnssec_ok,
            ..EdnsOpt::default()
        }),
    }
}

/// Execute a bounded DNS diagnostic query against the local server engine.
pub(super) async fn run_query(
    State(state): State<ApiState>,
    ApiJson(payload): ApiJson<DiagnosticsQueryRequest>,
) -> Result<Json<DiagnosticsQueryResponse>, ApiError> {
    let canonical =
        canonical_dns_name(&payload.name, true).map_err(|error| error.with_field("name"))?;
    let dns_name = DnsName::from_str(&canonical)
        .map_err(|error| super::validation::name_error(error).with_field("name"))?;

    let rtype_raw = payload
        .rtype
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("A");
    let rtype = parse_rtype(rtype_raw).map_err(|err| {
        ApiError::bad_request_field(ErrorCode::InvalidRecordType, "rtype", err.to_string())
    })?;
    if !rtype.is_zone_data_type() && rtype != RecordType::SOA {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidRecordType,
            "rtype",
            "meta and zone-transfer RRTYPE codes are not allowed in query diagnostics",
        ));
    }

    let dnssec_ok = payload.dnssec_ok.unwrap_or(false);
    let wire = diagnostic_query(dns_name, rtype, dnssec_ok).encode();

    let started = Instant::now();
    let recursion_allowed = state.resolver.is_some();
    let raw_response = tokio::time::timeout(
        DIAGNOSTICS_QUERY_TIMEOUT,
        crate::listener::handle_query_observed(
            &wire,
            &state.cache,
            &state.resolver,
            &state.auth,
            &state.rpz,
            recursion_allowed,
            None,
        ),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            axum::http::StatusCode::GATEWAY_TIMEOUT,
            ErrorCode::Internal,
            "diagnostic query exceeded the 5 second execution limit",
        )
    })?;
    let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;

    let response = Message::decode(&raw_response).map_err(|err| {
        ApiError::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::Internal,
            format!("failed to decode diagnostic DNS response: {err}"),
        )
    })?;

    Ok(Json(DiagnosticsQueryResponse {
        name: canonical,
        rtype: rtype.to_string(),
        rcode: rcode_name(response.header.rcode),
        authoritative: response.header.aa,
        authenticated_data: response.header.ad,
        truncated: response.header.tc,
        recursion_available: response.header.ra,
        duration_ms,
        answers: response.answers.iter().map(format_record).collect(),
        authority: response.authority.iter().map(format_record).collect(),
        additional: response.additional.iter().map(format_record).collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::config::ApiRole;
    use axum::http::StatusCode;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[test]
    fn diagnostic_query_asks_for_the_ad_bit() {
        for dnssec_ok in [false, true] {
            let query = diagnostic_query(DnsName::root(), RecordType::NS, dnssec_ok);
            assert!(query.header.ad);
            assert_eq!(query.edns.unwrap().dnssec_ok, dnssec_ok);
        }
    }

    #[tokio::test]
    async fn diagnostics_query_answers_authoritative_zone_and_rejects_arbitrary_fields() {
        let catalog = ZoneCatalog::new();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN example.com.\n@ 3600 IN SOA ns1.example.com. admin.example.com. 1 3600 900 604800 300\n@ 3600 IN NS ns1.example.com.\nwww 300 IN A 192.0.2.42\n",
            &DnsName::from_str("example.com.").unwrap(),
        )
        .unwrap();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://u:p@127.0.0.1:1/db")
            .unwrap();
        let (_tx, warnings) = tokio::sync::watch::channel(Arc::<[String]>::from(Vec::new()));
        let ro_secret = "r".repeat(32);
        let state = ApiState {
            pool,
            cache: crate::cache::CacheStore::with_memory_limit(32, 4096, 3600, 60),
            auth,
            resolver: None,
            rpz: crate::rpz::RpzEngine::new(),
            principals: Arc::from(vec![
                super::super::auth::ApiPrincipal::new(
                    "reader",
                    ApiRole::ReadOnly,
                    ro_secret.clone(),
                )
                .unwrap(),
            ]),
            oidc: None,
            health_warnings: warnings,
            component_health: crate::runtime::ComponentHealth::new(),
            db_sync_health: crate::auth::database::DatabaseSyncHealth::new(),
            identity: crate::runtime::RuntimeIdentity::new(),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
            capabilities: Arc::new(serde_json::json!({})),
            rate_limiter: crate::security::rate_limit::RateLimiter::new(0),
            forward_zones: super::super::forward_zones::ForwardZoneControl::new(None, &[]),
            settings_snapshot: Arc::new(super::super::settings::SettingsSnapshot::default()),
            job_retention_days: Arc::new(std::sync::atomic::AtomicI32::new(
                super::super::jobs::DEFAULT_JOB_RETENTION_DAYS,
            )),
            import_tasks: Arc::new(tokio::sync::Mutex::new(tokio::task::JoinSet::new())),
        };
        let app = super::super::router(state, 8, Duration::from_secs(5));

        // Readonly token with Idempotency-Key must NOT touch PostgreSQL (pool points at dead port 1).
        let ok = app
            .clone()
            .oneshot(
                axum::http::Request::post("/api/v1/diagnostics/query")
                    .header("authorization", format!("Bearer {ro_secret}"))
                    .header("content-type", "application/json")
                    .header("idempotency-key", "ro-must-not-persist")
                    .body(axum::body::Body::from(
                        r#"{"name":"www.example.com","rtype":"A"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(ok.headers().get("idempotency-replayed").is_none());
        let body = axum::body::to_bytes(ok.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["rcode"], "NOERROR");
        assert_eq!(json["authoritative"], true);
        assert_eq!(json["answers"][0]["rdata"], "192.0.2.42");

        // When resolver is None (authoritative-only or empty allow_recursion ACL), non-authoritative
        // names must return REFUSED rather than recursing outbound.
        let refused = app
            .clone()
            .oneshot(
                axum::http::Request::post("/api/v1/diagnostics/query")
                    .header("authorization", format!("Bearer {ro_secret}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"name":"external.invalid.","rtype":"A"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::OK);
        let refused_body = axum::body::to_bytes(refused.into_body(), usize::MAX)
            .await
            .unwrap();
        let refused_json: serde_json::Value = serde_json::from_slice(&refused_body).unwrap();
        assert_eq!(refused_json["rcode"], "REFUSED");
        assert_eq!(refused_json["recursion_available"], false);

        // Unknown fields (such as an SSRF "server" target) are rejected with 422.
        let ssrf = app
            .oneshot(
                axum::http::Request::post("/api/v1/diagnostics/query")
                    .header("authorization", format!("Bearer {ro_secret}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"name":"www.example.com","server":"169.254.169.254"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ssrf.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
