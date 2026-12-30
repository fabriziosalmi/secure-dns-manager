//! Authenticated PostgreSQL-backed DNS management API.
//!
//! REST is the shared contract for UI, CLI and MCP clients; transport, domain
//! validation, persistence handlers and request types live in separate modules.

mod audit;
pub(crate) mod auth;
mod cache;
pub(crate) mod capabilities;
mod ddns;
mod diagnostics;
pub(crate) use ddns::PgUpdateStore;
mod dnssec_transfers;
mod error;
mod etag;
mod extract;
pub(crate) mod forward_zones;
mod health;
mod idempotency;
mod imports;
pub mod jobs;
mod listener;
mod models;
pub(crate) mod oidc;
mod pagination;
mod records;
mod request_id;
mod runtime;
mod sessions;
pub(crate) mod settings;
mod validation;
mod zone_file;
mod zones;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Router, middleware};
use error::{ApiError, ErrorCode};
use sqlx::postgres::PgPool;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::Duration;
use tokio::sync::{Semaphore, watch};

const MAX_API_REQUEST_BODY_BYTES: usize = 1024 * 1024;
/// Bound the number of requests allowed to wait on PostgreSQL or perform API
/// work. At saturation, fail fast so load cannot accumulate as unbounded tasks.
const MAX_API_INFLIGHT_REQUESTS: usize = 64;
/// Connection bounds of the API listener (SEC-005, issue #51): a request
/// head, on a new connection or on a kept-alive one between requests, must
/// arrive in full within 10 seconds, and at most 256 connections are held at
/// once. Constants, like the body and in-flight limits; docs/api.md states
/// them.
const API_CONNECTION_LIMITS: listener::ConnectionLimits = listener::ConnectionLimits {
    header_read_timeout: Duration::from_secs(10),
    max_connections: 256,
};
/// The whole body of an authenticated request must arrive within this time.
const API_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// A sign-in request comes from someone not yet known, so its body is small.
const MAX_SIGN_IN_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub(super) struct ApiState {
    pub(super) pool: PgPool,
    pub(super) cache: crate::cache::CacheStore,
    pub(super) auth: Option<crate::auth::AuthEngine>,
    pub(super) resolver: Option<crate::resolver::Resolver>,
    pub(super) rpz: crate::rpz::RpzEngine,
    pub(super) principals: Arc<[auth::ApiPrincipal]>,
    pub(super) oidc: Option<Arc<oidc::OidcProvider>>,
    /// Configuration warnings. A startup probe may append to them after the
    /// API starts, so each read takes the current list.
    pub(super) health_warnings: watch::Receiver<Arc<[String]>>,
    pub(super) component_health: crate::runtime::ComponentHealth,
    pub(super) db_sync_health: crate::auth::database::DatabaseSyncHealth,
    pub(super) identity: crate::runtime::RuntimeIdentity,
    pub(super) telemetry: Arc<crate::telemetry::MetricsRegistry>,
    pub(super) capabilities: Arc<serde_json::Value>,
    pub(super) rate_limiter: crate::security::rate_limit::RateLimiter,
    pub(super) forward_zones: forward_zones::ForwardZoneControl,
    pub(super) settings_snapshot: Arc<settings::SettingsSnapshot>,
    pub(super) job_retention_days: Arc<AtomicI32>,
    /// Tracked background tasks spawned for asynchronous zone import jobs so
    /// shutdown can drain or abort them instead of leaving detached tasks.
    pub(super) import_tasks: Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>,
}

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    listener: tokio::net::TcpListener,
    principals: Vec<auth::ApiPrincipal>,
    oidc: Option<oidc::OidcProvider>,
    pool: PgPool,
    cache: crate::cache::CacheStore,
    auth: Option<crate::auth::AuthEngine>,
    resolver: Option<crate::resolver::Resolver>,
    rpz: crate::rpz::RpzEngine,
    health_warnings: watch::Receiver<Arc<[String]>>,
    component_health: crate::runtime::ComponentHealth,
    db_sync_health: crate::auth::database::DatabaseSyncHealth,
    identity: crate::runtime::RuntimeIdentity,
    telemetry: Arc<crate::telemetry::MetricsRegistry>,
    capabilities: serde_json::Value,
    rate_limiter: crate::security::rate_limit::RateLimiter,
    settings_snapshot: settings::SettingsSnapshot,
    forward_zones: forward_zones::ForwardZoneControl,
    shutdown: watch::Receiver<bool>,
    started: Option<tokio::sync::oneshot::Sender<()>>,
) -> anyhow::Result<()> {
    if principals.is_empty() {
        anyhow::bail!("at least one API bearer token principal must be configured");
    }
    let state = ApiState {
        pool,
        cache,
        auth,
        resolver,
        rpz,
        principals: Arc::from(principals),
        oidc: oidc.map(Arc::new),
        health_warnings,
        component_health,
        db_sync_health,
        identity,
        telemetry,
        capabilities: Arc::new(capabilities),
        rate_limiter,
        forward_zones,
        settings_snapshot: Arc::new(settings_snapshot),
        job_retention_days: Arc::new(AtomicI32::new(jobs::DEFAULT_JOB_RETENTION_DAYS)),
        import_tasks: Arc::new(tokio::sync::Mutex::new(tokio::task::JoinSet::new())),
    };
    let import_tasks = state.import_tasks.clone();
    if state.db_sync_health.awaiting_database() {
        // Started from the catalog snapshot: the stored settings are read
        // once PostgreSQL is verified.
        let settings_state = state.clone();
        tokio::spawn(async move {
            settings_state.db_sync_health.wait_for_database().await;
            settings::load_persisted_runtime_settings(&settings_state).await;
        });
    } else {
        settings::load_persisted_runtime_settings(&state).await;
    }
    let app = router(state, MAX_API_INFLIGHT_REQUESTS, API_BODY_READ_TIMEOUT);
    if let Some(started) = started {
        let _ = started.send(());
    }
    let result = serve_router(listener, app, shutdown).await;
    shutdown_import_tasks(import_tasks).await;
    result?;
    Ok(())
}

async fn shutdown_import_tasks(tasks: Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>) {
    let mut set = tasks.lock().await;
    if set.is_empty() {
        return;
    }
    let pending = set.len();
    tracing::info!(pending, "waiting for in-flight async import jobs to finish");
    let drain = tokio::time::timeout(Duration::from_secs(10), async {
        while set.join_next().await.is_some() {}
    })
    .await;
    if drain.is_err() {
        let remaining = set.len();
        tracing::warn!(
            remaining,
            "aborting in-flight async import jobs after shutdown grace period"
        );
        set.abort_all();
        while set.join_next().await.is_some() {}
    }
}

/// Every API route behind its middleware: request ID (outermost), body
/// limit, in-flight limit, authentication and the body read deadline.
fn router(state: ApiState, max_inflight_requests: usize, body_read_timeout: Duration) -> Router {
    let request_slots = Arc::new(Semaphore::new(max_inflight_requests));
    // The only routes without authentication: they are how a person gets it.
    let sign_in = Router::new()
        .route("/api/v1/auth/methods", get(sessions::auth_methods))
        .route(
            "/api/v1/auth/oidc/start",
            axum::routing::post(sessions::start_sign_in),
        )
        .route(
            "/api/v1/auth/oidc/complete",
            axum::routing::post(sessions::complete_sign_in),
        )
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn_with_state(
            extract::BodyPolicy {
                timeout: body_read_timeout,
                max_bytes: MAX_SIGN_IN_BODY_BYTES,
            },
            extract::read_body_within,
        ))
        .layer(DefaultBodyLimit::max(MAX_SIGN_IN_BODY_BYTES));
    let protected = Router::new()
        .route("/api/v1/openapi.json", get(capabilities::openapi))
        .route("/api/v1/capabilities", get(capabilities::get))
        .route("/api/v1/health", get(health::health))
        .route(
            "/api/v1/zones",
            get(zones::list_zones).post(zones::create_zone),
        )
        .route(
            "/api/v1/zones/{zone}",
            get(zones::get_zone)
                .patch(zones::update_zone)
                .delete(zones::delete_zone),
        )
        .route("/api/v1/zones/{zone}/export", get(zones::export_zone))
        .route(
            "/api/v1/zones/{zone}/dnssec",
            get(dnssec_transfers::get_zone_dnssec),
        )
        .route(
            "/api/v1/zones/{zone}/dnssec/actions",
            axum::routing::post(dnssec_transfers::run_zone_dnssec_action),
        )
        .route(
            "/api/v1/zones/{zone}/transfers",
            get(dnssec_transfers::get_zone_transfers),
        )
        .route(
            "/api/v1/zones/{zone}/transfers/notify",
            axum::routing::post(dnssec_transfers::trigger_zone_notify),
        )
        .route(
            "/api/v1/secondary-zones",
            get(dnssec_transfers::list_secondary_zones),
        )
        .route(
            "/api/v1/secondary-zones/{zone}/refresh",
            axum::routing::post(dnssec_transfers::refresh_secondary_zone),
        )
        .route(
            "/api/v1/imports/convert",
            axum::routing::post(zone_file::convert_zone_file),
        )
        .route(
            "/api/v1/imports/validate",
            axum::routing::post(imports::validate_import),
        )
        .route(
            "/api/v1/imports",
            axum::routing::post(imports::apply_import),
        )
        .route(
            "/api/v1/zones/{zone}/records",
            get(records::list_records).post(records::create_record),
        )
        .route(
            "/api/v1/zones/{zone}/records/{record_id}",
            get(records::get_record)
                .put(records::update_record)
                .delete(records::delete_record),
        )
        .route("/api/v1/runtime/stats", get(runtime::stats))
        .route("/api/v1/stats", get(runtime::global_stats))
        .route("/api/v1/zones/{zone}/stats", get(runtime::zone_stats))
        .route(
            "/api/v1/cache/flush",
            axum::routing::post(cache::flush_cache),
        )
        .route(
            "/api/v1/diagnostics/query",
            axum::routing::post(diagnostics::run_query),
        )
        .route("/api/v1/audit", get(audit::list_audit_events))
        .route("/api/v1/audit/verify", get(audit::verify_audit_chain))
        .route("/api/v1/jobs", get(jobs::list_jobs))
        .route(
            "/api/v1/jobs/{job_id}",
            get(jobs::get_job).delete(jobs::cancel_job),
        )
        .route(
            "/api/v1/settings",
            get(settings::get_settings).patch(settings::update_settings),
        )
        .route(
            "/api/v1/forward-zones",
            get(forward_zones::list_forward_zones),
        )
        .route(
            "/api/v1/forward-zones/{zone}",
            axum::routing::put(forward_zones::put_forward_zone)
                .delete(forward_zones::delete_forward_zone),
        )
        .route(
            "/api/v1/auth/session",
            get(sessions::get_current_session).delete(sessions::delete_current_session),
        )
        .route("/api/v1/auth/sessions", get(sessions::list_sessions))
        .route(
            "/api/v1/auth/sessions/{session_id}",
            axum::routing::delete(sessions::revoke_session),
        )
        .fallback(route_not_found)
        .method_not_allowed_fallback(method_not_allowed)
        // Inside read_body_within and authorize: mutating requests carrying
        // Idempotency-Key can safely replay stored 2xx responses (MGMT-029).
        .layer(middleware::from_fn_with_state(
            state.clone(),
            idempotency::enforce,
        ))
        // Inside authentication: only an authenticated body is read.
        .layer(middleware::from_fn_with_state(
            extract::BodyPolicy {
                timeout: body_read_timeout,
                max_bytes: MAX_API_REQUEST_BODY_BYTES,
            },
            extract::read_body_within,
        ))
        // Inside authentication: a caller without the token learns nothing
        // about the database from it.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            refuse_while_awaiting_database,
        ))
        // A layer, not a route layer: an unknown path or method is answered
        // only after authentication, so it reveals nothing to a caller
        // without the token.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authorize,
        ));
    // Layers run outermost last: the request ID is assigned before anything
    // can reject the request, so every response carries it. Every response
    // also carries Cache-Control: no-store (A-15).
    protected
        .merge(sign_in)
        .layer(middleware::from_fn_with_state(
            request_slots,
            limit_concurrent_requests,
        ))
        .layer(DefaultBodyLimit::max(MAX_API_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn(request_id::assign))
        .layer(middleware::from_fn(no_store_cache_control))
        .with_state(state)
}

/// After a start from the catalog snapshot, every request except the
/// health check is refused with 503 until PostgreSQL is reachable and its
/// schema verified: no write reaches a database this binary has not checked.
async fn refuse_while_awaiting_database(
    State(state): State<ApiState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if state.db_sync_health.awaiting_database() && request.uri().path() != "/api/v1/health" {
        return error::ApiError::database_unavailable().into_response();
    }
    next.run(request).await
}

async fn no_store_cache_control(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

async fn limit_concurrent_requests(
    State(slots): State<Arc<Semaphore>>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let Some(_permit) = try_acquire_request_slot(&slots) else {
        return api_overloaded_response();
    };
    next.run(request).await
}

fn try_acquire_request_slot(slots: &Arc<Semaphore>) -> Option<tokio::sync::OwnedSemaphorePermit> {
    Arc::clone(slots).try_acquire_owned().ok()
}

async fn route_not_found() -> ApiError {
    ApiError::not_found(ErrorCode::RouteNotFound, "no API route has this path")
}

async fn method_not_allowed() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        ErrorCode::MethodNotAllowed,
        "this API route does not accept the request method",
    )
}

fn api_overloaded_response() -> Response {
    let mut response = ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::Overloaded,
        "the management API is at capacity; retry after one second",
    )
    .into_response();
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from_static("1"),
    );
    response
}

async fn serve_router(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    listener::serve(listener, app, API_CONNECTION_LIMITS, shutdown).await
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::get;
    use std::sync::Arc;
    use tokio::sync::Notify;

    #[derive(Clone)]
    struct PermitHandler {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    async fn permit_handler(State(state): State<PermitHandler>) -> StatusCode {
        state.started.notify_one();
        state.release.notified().await;
        StatusCode::OK
    }

    #[tokio::test]
    async fn api_rejects_over_capacity_without_queuing_and_recovers_slot() {
        use tower::ServiceExt;
        let handler = PermitHandler {
            started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        };
        let app = Router::new()
            .route("/slow", get(permit_handler))
            .layer(middleware::from_fn_with_state(
                Arc::new(Semaphore::new(1)),
                limit_concurrent_requests,
            ))
            .with_state(handler.clone());
        let first_app = app.clone();
        let first = tokio::spawn(async move {
            first_app
                .oneshot(
                    axum::http::Request::get("/slow")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            handler.started.notified(),
        )
        .await
        .expect("first request must hold the only permit");

        let saturated = app
            .clone()
            .oneshot(
                axum::http::Request::get("/slow")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(saturated.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(saturated.headers().get("retry-after").unwrap(), "1");
        let body = axum::body::to_bytes(saturated.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "overloaded", "{body}");
        assert!(body["request_id"].as_str().is_some_and(|id| !id.is_empty()));

        handler.release.notify_one();
        assert_eq!(first.await.unwrap().unwrap().status(), StatusCode::OK);
        let recovered_app = app.clone();
        let recovered = tokio::spawn(async move {
            recovered_app
                .oneshot(
                    axum::http::Request::get("/slow")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            handler.started.notified(),
        )
        .await
        .expect("permit must be reusable after request completion");
        handler.release.notify_one();
        assert_eq!(recovered.await.unwrap().unwrap().status(), StatusCode::OK);
    }

    #[derive(Clone)]
    struct SlowRequest {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    async fn slow_handler(State(state): State<SlowRequest>) -> StatusCode {
        state.started.notify_one();
        state.release.notified().await;
        StatusCode::OK
    }

    #[tokio::test]
    async fn graceful_shutdown_drains_active_http_requests_and_stops_accepting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = SlowRequest {
            started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        };
        let app = Router::new()
            .route("/slow", get(slow_handler))
            .with_state(state.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve_router(listener, app, shutdown_rx));
        let client = reqwest::Client::new();
        let request = tokio::spawn(async move {
            client
                .get(format!("http://{address}/slow"))
                .header(reqwest::header::CONNECTION, "close")
                .send()
                .await
        });

        tokio::time::timeout(std::time::Duration::from_secs(1), state.started.notified())
            .await
            .expect("request should enter the handler before shutdown");
        shutdown_tx.send(true).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        assert!(!server.is_finished(), "server must drain an active request");

        state.release.notify_one();
        let response = tokio::time::timeout(std::time::Duration::from_secs(1), request)
            .await
            .expect("in-flight request should finish")
            .unwrap()
            .expect("in-flight HTTP request should return a response");
        assert_eq!(response.status(), StatusCode::OK);
        tokio::time::timeout(std::time::Duration::from_secs(1), server)
            .await
            .expect("server should stop after draining")
            .unwrap()
            .unwrap();

        let stopped = reqwest::get(format!("http://{address}/slow")).await;
        assert!(
            stopped.is_err(),
            "server must stop accepting after shutdown"
        );
    }
}

#[cfg(test)]
mod sql_text_tests {
    /// SEC-006: sqlx 0.9 accepts only `&'static str` SQL, so a query built at
    /// run time does not compile and values reach PostgreSQL only as bind
    /// parameters. Its one escape hatch is the Assert-SqlSafe wrapper; no
    /// source file may use it.
    #[test]
    fn no_source_file_opts_out_of_static_sql() {
        let escape_hatch = concat!("Assert", "SqlSafe");
        let mut pending = vec![std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut scanned = 0;
        while let Some(path) = pending.pop() {
            for entry in std::fs::read_dir(&path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    assert!(
                        !source.contains(escape_hatch),
                        "{} opts out of static SQL with {escape_hatch}",
                        path.display()
                    );
                    scanned += 1;
                }
            }
        }
        assert!(scanned > 50, "only {scanned} source files scanned");
    }
}

/// MGMT-025 at the router: every rejection the API can produce before it
/// reaches PostgreSQL, and one internal error, answered through the real
/// middleware stack. The pool is lazy and points at a closed port with a
/// password, so a handler that reaches the database fails without one.
#[cfg(test)]
mod error_contract_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, header};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    const TOKEN: &str = "error-contract-test-token-0123456789abcdef";
    const DB_PASSWORD: &str = "not-a-real-db-password-7f3a";

    fn app() -> Router {
        app_with_slots(8)
    }

    fn app_with_slots(slots: usize) -> Router {
        app_with(slots, API_BODY_READ_TIMEOUT)
    }

    fn app_with(slots: usize, body_read_timeout: Duration) -> Router {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(500))
            .connect_lazy(&format!(
                "postgres://rdns:{DB_PASSWORD}@127.0.0.1:1/rdns_contract"
            ))
            .unwrap();
        let (_, health_warnings) = watch::channel(Arc::from(Vec::<String>::new()));
        router(
            ApiState {
                pool,
                cache: crate::cache::CacheStore::new(32, 60, 86400, 60),
                auth: None,
                resolver: None,
                rpz: crate::rpz::RpzEngine::new(),
                principals: Arc::from(vec![
                    auth::ApiPrincipal::new(
                        "test-admin",
                        crate::config::ApiRole::Admin,
                        TOKEN.to_string(),
                    )
                    .unwrap(),
                ]),
                oidc: None,
                health_warnings,
                component_health: crate::runtime::ComponentHealth::new(),
                db_sync_health: crate::auth::database::DatabaseSyncHealth::new(),
                identity: crate::runtime::RuntimeIdentity::new(),
                telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
                capabilities: Arc::new(json!({})),
                rate_limiter: crate::security::rate_limit::RateLimiter::new(0),
                forward_zones: forward_zones::ForwardZoneControl::new(None, &[]),
                settings_snapshot: Arc::new(settings::SettingsSnapshot::default()),
                job_retention_days: Arc::new(AtomicI32::new(jobs::DEFAULT_JOB_RETENTION_DAYS)),
                import_tasks: Arc::new(tokio::sync::Mutex::new(tokio::task::JoinSet::new())),
            },
            slots,
            body_read_timeout,
        )
    }

    /// SEC-005 (issue #51), over the real listener: an authenticated body
    /// that does not arrive within the body deadline is answered 408
    /// `invalid_body` with a request ID and the connection is closed; a
    /// request without the token is answered 401 at once, its body unread,
    /// and its connection closed too.
    #[tokio::test]
    async fn a_request_body_that_does_not_arrive_in_time_is_answered_408_and_closed() {
        use std::time::Instant;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const BODY_TIMEOUT: Duration = Duration::from_millis(300);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (_shutdown, stop) = watch::channel(false);
        tokio::spawn(listener::serve(
            listener,
            app_with(8, BODY_TIMEOUT),
            API_CONNECTION_LIMITS,
            stop,
        ));
        // Declares a 100-byte body and sends 7 bytes of it.
        let send = |authorization: String| async move {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let since = Instant::now();
            stream
                .write_all(
                    format!(
                        "POST /api/v1/zones HTTP/1.1\r\nHost: api\r\nAuthorization: {authorization}\r\n\
                         Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"name\""
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut received = Vec::new();
            let mut buffer = [0; 1024];
            loop {
                match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await {
                    Err(_) => panic!(
                        "connection still open after 5 s: {}",
                        String::from_utf8_lossy(&received)
                    ),
                    Ok(Ok(0) | Err(_)) => break,
                    Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
                }
            }
            (since.elapsed(), String::from_utf8(received).unwrap())
        };

        let (elapsed, response) = send(format!("Bearer {TOKEN}")).await;
        assert!(response.starts_with("HTTP/1.1 408"), "{response}");
        assert!(
            response.to_ascii_lowercase().contains("connection: close"),
            "{response}"
        );
        let body: Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["code"], "invalid_body", "{body}");
        assert!(body["request_id"].as_str().is_some_and(|id| !id.is_empty()));
        assert!(
            elapsed >= BODY_TIMEOUT - Duration::from_millis(50),
            "{elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");

        let (elapsed, response) = send("Bearer wrong".into()).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    }

    struct Reply {
        status: StatusCode,
        headers: axum::http::HeaderMap,
        header_id: String,
        allow: Option<String>,
        body: Value,
        text: String,
    }

    async fn send(request: Request<Body>) -> Reply {
        send_to(app(), request).await
    }

    async fn send_to(app: Router, request: Request<Body>) -> Reply {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let header_id = headers
            .get("x-request-id")
            .expect("every response carries X-Request-Id")
            .to_str()
            .unwrap()
            .to_string();
        let allow = headers
            .get(header::ALLOW)
            .map(|value| value.to_str().unwrap().to_string());
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("error body is not JSON: {text}"));
        Reply {
            status,
            headers,
            header_id,
            allow,
            body,
            text,
        }
    }

    fn authed(method: &str, uri: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
    }

    fn get(uri: &str) -> Request<Body> {
        authed("GET", uri).body(Body::empty()).unwrap()
    }

    fn json_request(method: &str, uri: &str, body: &str) -> Request<Body> {
        authed(method, uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// The error carries `code`, `field` (or none) and the request ID of the
    /// X-Request-Id header, and only the documented keys.
    fn assert_error(reply: &Reply, status: StatusCode, code: &str, field: Option<&str>) {
        assert_eq!(reply.status, status, "{}", reply.text);
        assert_eq!(reply.body["code"], code, "{}", reply.text);
        assert_eq!(reply.body["field"].as_str(), field, "{}", reply.text);
        assert!(
            reply.body["error"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
        assert_eq!(reply.body["request_id"], reply.header_id, "{}", reply.text);
        assert!(request_id::is_safe(&reply.header_id));
        for key in reply.body.as_object().unwrap().keys() {
            assert!(
                ["error", "code", "field", "params", "request_id"].contains(&key.as_str()),
                "undocumented key {key}: {}",
                reply.text
            );
        }
    }

    #[tokio::test]
    async fn unauthorized_is_one_body_with_a_code_and_request_id() {
        for uri in [
            "/api/v1/zones",
            "/api/v1/no-such-route",
            "/api/v1/zones/x/records/1",
        ] {
            let reply = send(
                Request::get(uri)
                    .header(header::AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_error(&reply, StatusCode::UNAUTHORIZED, "unauthorized", None);
            let mut keys: Vec<&String> = reply.body.as_object().unwrap().keys().collect();
            keys.sort();
            assert_eq!(keys, ["code", "error", "request_id"], "{}", reply.text);
            assert_eq!(reply.body["error"], "unauthorized");
        }
    }

    /// T4 (A-11):
    /// - No Authorization header: 401 with WWW-Authenticate: Bearer realm="rdns"
    /// - Wrong token: 401 with WWW-Authenticate: Bearer realm="rdns", error="invalid_token"
    /// - bearer <valid> and BEARER <valid>: authenticated (passes auth)
    #[tokio::test]
    async fn t4_auth_scheme_and_www_authenticate() {
        let no_auth = send(
            Request::get("/api/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(no_auth.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            no_auth
                .headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer realm=\"rdns\"")
        );

        let wrong_token = send(
            Request::get("/api/v1/capabilities")
                .header(header::AUTHORIZATION, "Bearer wrong-token-value")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(wrong_token.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            wrong_token
                .headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer realm=\"rdns\", error=\"invalid_token\"")
        );

        let lower = send(
            Request::get("/api/v1/capabilities")
                .header(header::AUTHORIZATION, format!("bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(lower.status, StatusCode::OK);

        let upper = send(
            Request::get("/api/v1/capabilities")
                .header(header::AUTHORIZATION, format!("BEARER {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(upper.status, StatusCode::OK);
    }

    /// An unreachable database causes pool acquisition timeout and returns 503
    /// database_unavailable with Retry-After: 1 and logs the failure without
    /// leaking connection strings or credentials.
    #[tokio::test]
    async fn unreachable_database_gives_503_database_unavailable() {
        use std::io::Write;
        use std::sync::Mutex;

        #[derive(Clone)]
        struct LogCapture(Arc<Mutex<Vec<u8>>>);
        impl Write for LogCapture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // tracing-core caches each callsite's Interest for the whole process.
        // While exactly one dispatcher is registered (this test's scoped one),
        // a callsite first hit on another test thread takes its Interest from
        // that thread's default, which is no subscriber, and caches `never`:
        // the event below is then dropped (tracing-core 0.1.36 callsite.rs,
        // `has_just_one`). A second, inert dispatcher alive for the whole
        // process keeps the Interest computed over every registered dispatcher.
        static INERT_DISPATCH: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        INERT_DISPATCH
            .get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));

        let captured = Arc::new(Mutex::new(Vec::new()));
        let writer = LogCapture(captured.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();

        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://rdns:pw@127.0.0.1:1/rdns")
            .unwrap();

        let (_, health_warnings) = watch::channel(Arc::from(Vec::<String>::new()));
        let test_router = router(
            ApiState {
                pool: pool.clone(),
                cache: crate::cache::CacheStore::new(32, 60, 86400, 60),
                auth: None,
                resolver: None,
                rpz: crate::rpz::RpzEngine::new(),
                principals: Arc::from(vec![
                    auth::ApiPrincipal::new(
                        "test-admin",
                        crate::config::ApiRole::Admin,
                        TOKEN.to_string(),
                    )
                    .unwrap(),
                ]),
                oidc: None,
                health_warnings,
                component_health: crate::runtime::ComponentHealth::new(),
                db_sync_health: crate::auth::database::DatabaseSyncHealth::new(),
                identity: crate::runtime::RuntimeIdentity::new(),
                telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
                capabilities: Arc::new(json!({})),
                rate_limiter: crate::security::rate_limit::RateLimiter::new(0),
                forward_zones: forward_zones::ForwardZoneControl::new(None, &[]),
                settings_snapshot: Arc::new(settings::SettingsSnapshot::default()),
                job_retention_days: Arc::new(AtomicI32::new(jobs::DEFAULT_JOB_RETENTION_DAYS)),
                import_tasks: Arc::new(tokio::sync::Mutex::new(tokio::task::JoinSet::new())),
            },
            8,
            API_BODY_READ_TIMEOUT,
        );

        let _guard = tracing::subscriber::set_default(subscriber);
        let reply = send_to(
            test_router,
            json_request(
                "POST",
                "/api/v1/zones",
                r#"{"name": "test.example.", "soa_mname": "ns1.test.example.", "soa_rname": "hostmaster.test.example."}"#,
            ),
        )
        .await;

        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.body["code"], "database_unavailable");
        assert_eq!(
            reply
                .headers
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );

        let log_output = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
        assert!(
            log_output.contains("database pool timed out"),
            "log must contain 'database pool timed out': {log_output}"
        );
        assert!(
            log_output.contains(&reply.header_id),
            "log must contain request ID {}: {log_output}",
            reply.header_id
        );
    }

    /// T7 (A-15): Cache-Control: no-store on a 200 read, a 4xx error, a 401,
    /// and an export.
    #[tokio::test]
    async fn t7_cache_control_no_store_on_all_responses() {
        let ok_read = send(get("/api/v1/capabilities")).await;
        assert_eq!(ok_read.status, StatusCode::OK);
        assert_eq!(
            ok_read
                .headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let not_found = send(get("/api/v1/no-such-route")).await;
        assert_eq!(not_found.status, StatusCode::NOT_FOUND);
        assert_eq!(
            not_found
                .headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let unauth = send(
            Request::get("/api/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth
                .headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let export_err = send(get("/api/v1/zones/nonexistent.test/export")).await;
        assert_eq!(
            export_err
                .headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    #[tokio::test]
    async fn unknown_routes_and_methods_are_json_errors() {
        let missing = send(get("/api/v1/no-such-route")).await;
        assert_error(&missing, StatusCode::NOT_FOUND, "route_not_found", None);
        let method = send(
            authed("PATCH", "/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_error(
            &method,
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            None,
        );
        assert_eq!(method.allow.as_deref(), Some("GET,HEAD"));
    }

    #[tokio::test]
    async fn json_body_rejections_are_json_errors_naming_the_field() {
        let no_type = send(
            authed("POST", "/api/v1/zones")
                .body(Body::from(r#"{"name":"a.example."}"#))
                .unwrap(),
        )
        .await;
        assert_error(
            &no_type,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            None,
        );
        let syntax = send(json_request("POST", "/api/v1/zones", "{\"name\":")).await;
        assert_error(&syntax, StatusCode::BAD_REQUEST, "invalid_json", None);
        let unknown = send(json_request(
            "POST",
            "/api/v1/zones",
            r#"{"name":"a.example.","soa_mname":"ns.a.example.","soa_rname":"h.a.example.","actve":true}"#,
        ))
        .await;
        assert_error(
            &unknown,
            StatusCode::UNPROCESSABLE_ENTITY,
            "unknown_field",
            Some("actve"),
        );
        let missing = send(json_request(
            "POST",
            "/api/v1/zones",
            r#"{"name":"a.example.","soa_rname":"h.a.example."}"#,
        ))
        .await;
        assert_error(
            &missing,
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_field",
            Some("soa_mname"),
        );
        let typed = send(json_request(
            "POST",
            "/api/v1/zones",
            r#"{"name":"a.example.","soa_mname":"ns.a.example.","soa_rname":"h.a.example.","soa_ttl":2147483648}"#,
        ))
        .await;
        assert_error(
            &typed,
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field_value",
            Some("soa_ttl"),
        );
        let large = send(json_request(
            "POST",
            "/api/v1/zones",
            &format!(r#"{{"name":"{}"}}"#, "a".repeat(MAX_API_REQUEST_BODY_BYTES)),
        ))
        .await;
        assert_error(
            &large,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            None,
        );
        assert_eq!(
            large.body["params"]["max_bytes"],
            MAX_API_REQUEST_BODY_BYTES
        );
    }

    #[tokio::test]
    async fn path_and_query_rejections_are_json_errors_naming_the_parameter() {
        for uri in [
            "/api/v1/zones/a.example/records/abc",
            "/api/v1/zones/a.example/records/0",
        ] {
            let reply = send(get(uri)).await;
            assert_error(
                &reply,
                StatusCode::BAD_REQUEST,
                "invalid_path_parameter",
                Some("record_id"),
            );
        }
        for (query, code, field) in [
            ("limit=abc", "invalid_query", "limit"),
            ("active=maybe", "invalid_query", "active"),
            ("bogus=1", "unknown_field", "bogus"),
            ("limit=0", "value_out_of_range", "limit"),
            ("sort=size", "invalid_sort", "sort"),
            ("q=citt%C3%A0", "invalid_search", "q"),
            ("cursor=not-a-cursor", "invalid_cursor", "cursor"),
        ] {
            let reply = send(get(&format!("/api/v1/zones?{query}"))).await;
            assert_error(&reply, StatusCode::BAD_REQUEST, code, Some(field));
        }
        let range = send(get("/api/v1/zones?limit=0")).await;
        assert_eq!(range.body["params"], json!({"min": 1, "max": 1000}));
        let sort = send(get("/api/v1/zones?sort=size")).await;
        assert_eq!(
            sort.body["params"]["allowed"],
            json!(["name", "-name", "active", "-active"])
        );
        let search = send(get("/api/v1/zones?q=citt%C3%A0")).await;
        assert_eq!(search.body["params"]["max_length"], 253);
        let record_type = send(get("/api/v1/zones/a.example/records?type=A-B")).await;
        assert_error(
            &record_type,
            StatusCode::BAD_REQUEST,
            "invalid_record_type",
            Some("type"),
        );
        let mode = send(json_request("POST", "/api/v1/imports/validate", "{}")).await;
        assert_error(
            &mode,
            StatusCode::BAD_REQUEST,
            "missing_field",
            Some("mode"),
        );
    }

    #[tokio::test]
    async fn zone_validation_errors_carry_a_code_per_kind() {
        let body = |field: &str, value: Value| {
            let mut body = json!({"name": "a.example.", "soa_mname": "ns.a.example.", "soa_rname": "h.a.example."});
            body[field] = value;
            body.to_string()
        };
        for (field, value, code) in [
            ("name", json!("bad..name."), "dns_name_empty_label"),
            ("name", json!("bad name."), "invalid_dns_label"),
            ("soa_rname", json!("me@example.com."), "invalid_dns_label"),
            ("name", json!("xn--bad-.example."), "dns_label_hyphen"),
            (
                "name",
                json!(format!("{}.example.", "a".repeat(64))),
                "dns_label_too_long",
            ),
            ("soa_mname", json!("."), "root_name_not_allowed"),
            ("soa_serial", json!(4_294_967_296_i64), "value_out_of_range"),
            ("soa_refresh", json!(-1), "value_out_of_range"),
            ("soa_ttl", json!(-1), "value_out_of_range"),
        ] {
            let reply = send(json_request("POST", "/api/v1/zones", &body(field, value))).await;
            assert_error(&reply, StatusCode::BAD_REQUEST, code, Some(field));
        }
        let label = send(json_request(
            "POST",
            "/api/v1/zones",
            &body("name", json!("bad name.")),
        ))
        .await;
        assert_eq!(label.body["params"]["label"], "bad name");
        let long = send(json_request(
            "POST",
            "/api/v1/zones",
            &body("name", json!(format!("{}.example.", "a".repeat(64)))),
        ))
        .await;
        assert_eq!(long.body["params"]["max"], 63);
        let ttl = send(json_request(
            "POST",
            "/api/v1/zones",
            &body("soa_ttl", json!(-1)),
        ))
        .await;
        assert_eq!(ttl.body["params"], json!({"min": 0, "max": 2147483647}));
        let active = send(json_request(
            "POST",
            "/api/v1/zones",
            &body("active", json!(true)),
        ))
        .await;
        assert_error(&active, StatusCode::CONFLICT, "zone_created_inactive", None);
    }

    /// The in-flight limit answers before authentication; its 503 is a JSON
    /// error with the request ID like every other.
    #[tokio::test]
    async fn an_overloaded_api_answers_with_a_code_and_the_request_id() {
        let reply = send_to(
            app_with_slots(0),
            authed("GET", "/api/v1/zones")
                .header("x-request-id", "overload-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_error(&reply, StatusCode::SERVICE_UNAVAILABLE, "overloaded", None);
        assert_eq!(reply.header_id, "overload-1");
    }

    #[tokio::test]
    async fn the_request_id_round_trips_and_an_unsafe_one_is_replaced() {
        let echoed = send(
            authed("GET", "/api/v1/no-such-route")
                .header("x-request-id", "client-req_42.a:b")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(echoed.header_id, "client-req_42.a:b");
        assert_eq!(echoed.body["request_id"], "client-req_42.a:b");
        for unsafe_id in ["has space", "quote\"x", &"a".repeat(65)] {
            let replaced = send(
                authed("GET", "/api/v1/no-such-route")
                    .header("x-request-id", unsafe_id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_ne!(replaced.header_id, unsafe_id);
            assert_eq!(replaced.header_id.len(), 32, "{}", replaced.header_id);
            assert!(
                replaced
                    .header_id
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            );
            assert_eq!(replaced.body["request_id"], replaced.header_id);
        }
        let first = send(get("/api/v1/no-such-route")).await;
        let second = send(get("/api/v1/no-such-route")).await;
        assert_ne!(first.header_id, second.header_id);
    }

    #[tokio::test]
    async fn a_database_failure_is_internal_without_database_details() {
        let reply = send(get("/api/v1/zones")).await;
        assert_error(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "database_unavailable",
            None,
        );
        assert_eq!(
            reply.body["error"],
            "database service is temporarily unavailable"
        );
        assert_eq!(
            reply
                .headers
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let lowered = reply.text.to_ascii_lowercase();
        for leak in [
            DB_PASSWORD,
            "rdns_contract",
            "postgres",
            "127.0.0.1",
            "connection",
            "refused",
            "timed out",
            "select",
            "sqlx",
            "panicked",
            "backtrace",
            "src/",
        ] {
            assert!(
                !lowered.contains(leak),
                "error body leaks {leak}: {}",
                reply.text
            );
        }
    }

    #[test]
    fn a_non_pool_internal_error_returns_500() {
        let err = ApiError::internal(sqlx::Error::RowNotFound);
        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.code(), ErrorCode::Internal);
    }
}
