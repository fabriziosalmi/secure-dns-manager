use crate::config::ApiRole;
use axum::extract::State;
use axum::http::{
    HeaderValue, Method, StatusCode, header::AUTHORIZATION, header::WWW_AUTHENTICATE,
};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::ApiState;
use super::error::{ApiError, ErrorCode};
use super::request_id;

pub(crate) const MIN_API_TOKEN_BYTES: usize = 32;

/// Resolved bearer token bound to a principal label, role, lifetime, and optional zone scope.
#[derive(Clone)]
pub struct ApiPrincipal {
    pub id: Arc<str>,
    pub role: ApiRole,
    secret: Arc<Zeroizing<Vec<u8>>>,
    pub expires_at_unix: Option<u64>,
    pub revoked: bool,
    pub allowed_zones: Arc<[Arc<str>]>,
}

impl ApiPrincipal {
    pub fn new(id: impl Into<Arc<str>>, role: ApiRole, secret: String) -> anyhow::Result<Self> {
        if secret.len() < MIN_API_TOKEN_BYTES {
            anyhow::bail!(
                "API token for principal '{}' must contain at least {MIN_API_TOKEN_BYTES} bytes",
                id.into()
            );
        }
        Ok(Self {
            id: id.into(),
            role,
            secret: Arc::new(Zeroizing::new(secret.into_bytes())),
            expires_at_unix: None,
            revoked: false,
            allowed_zones: Arc::from([]),
        })
    }

    /// Attach optional expiration, revocation flag, and per-zone scope allowlist.
    pub fn with_policy(
        mut self,
        expires_at_unix: Option<u64>,
        revoked: bool,
        zones: &[String],
    ) -> Self {
        self.expires_at_unix = expires_at_unix;
        self.revoked = revoked;
        self.allowed_zones = zones
            .iter()
            .map(|z| normalize_zone_scope(z))
            .filter(|z| !z.is_empty())
            .map(Arc::from)
            .collect::<Vec<_>>()
            .into();
        self
    }

    fn is_expired_at(&self, now_unix: u64) -> bool {
        self.expires_at_unix.is_some_and(|exp| now_unix >= exp)
    }

    fn allows_path(&self, path: &str) -> bool {
        if self.allowed_zones.is_empty() {
            return true;
        }
        if matches!(
            path,
            "/api/v1/health" | "/api/v1/capabilities" | "/api/v1/openapi.json"
        ) {
            return true;
        }
        let Some(zone) = extract_zone_from_path(path) else {
            return false;
        };
        let normalized = normalize_zone_scope(zone);
        self.allowed_zones
            .iter()
            .any(|allowed| allowed.as_ref() == normalized)
    }
}

fn normalize_zone_scope(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn extract_zone_from_path(path: &str) -> Option<&str> {
    for prefix in ["/api/v1/zones/", "/api/v1/secondary-zones/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let zone = rest.split('/').next().unwrap_or("");
            if !zone.is_empty() {
                return Some(zone);
            }
        }
    }
    None
}

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Per-request authenticated context propagated to every management handler.
#[derive(Debug, Clone)]
pub(super) struct RequestContext {
    pub(super) request_id: Arc<str>,
    pub(super) principal_id: Arc<str>,
    pub(super) role: ApiRole,
}

/// Authenticate the bearer token in constant time across all configured principals
/// and enforce read-only vs admin authorization.
pub(super) async fn authorize(
    State(state): State<ApiState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let request_id: Arc<str> = Arc::from(request_id::current());
    let header = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());

    let (supplied, token_presented) = match header {
        Some(h) => extract_bearer_token(h),
        None => (None, false),
    };

    let matched = supplied.and_then(|value| match_principal(&state.principals, value));
    match matched {
        Some(principal) => {
            if principal.revoked || principal.is_expired_at(current_unix_secs()) {
                tracing::warn!(
                    target: "rdns::audit",
                    request_id = %request_id,
                    actor = %principal.id,
                    outcome = "denied",
                    revoked = principal.revoked,
                    expired = principal.is_expired_at(current_unix_secs()),
                    method = %request.method(),
                    path = %request.uri().path(),
                    "API token revoked or expired"
                );
                unauthorized(true).into_response()
            } else if !principal.allows_path(request.uri().path()) {
                super::audit::record_denied(
                    &state.pool,
                    &request_id,
                    &principal.id,
                    principal.role,
                    request.method(),
                    request.uri().path(),
                )
                .await;
                ApiError::new(
                    StatusCode::FORBIDDEN,
                    ErrorCode::Forbidden,
                    "forbidden: token is not scoped for this resource",
                )
                .into_response()
            } else if !role_allows_request(principal.role, request.method(), request.uri().path()) {
                super::audit::record_denied(
                    &state.pool,
                    &request_id,
                    &principal.id,
                    principal.role,
                    request.method(),
                    request.uri().path(),
                )
                .await;
                ApiError::new(
                    StatusCode::FORBIDDEN,
                    ErrorCode::Forbidden,
                    "forbidden: read-only token cannot modify resources",
                )
                .into_response()
            } else {
                request.extensions_mut().insert(RequestContext {
                    request_id,
                    principal_id: principal.id.clone(),
                    role: principal.role,
                });
                next.run(request).await
            }
        }
        None => {
            tracing::warn!(
                target: "rdns::audit",
                request_id = %request_id,
                actor = "anonymous",
                outcome = "denied",
                method = %request.method(),
                path = %request.uri().path(),
                token_presented,
                "API authentication denied"
            );
            // The same body for every route, method and zone, whether or not it
            // exists: only the request ID and WWW-Authenticate differ.
            unauthorized(token_presented).into_response()
        }
    }
}

/// Matches the Bearer scheme case-insensitively (RFC 9110 §11.1), followed by
/// one or more spaces and the token.
fn extract_bearer_token(header: &str) -> (Option<&[u8]>, bool) {
    if header.len() >= 6 && header[..6].eq_ignore_ascii_case("bearer") {
        let rest = &header[6..];
        if rest.starts_with(' ') {
            let token = rest.trim_start_matches(' ');
            if !token.is_empty() {
                return (Some(token.as_bytes()), true);
            }
        }
    }
    (None, false)
}

fn unauthorized(token_presented: bool) -> ApiError {
    let header_val = if token_presented {
        HeaderValue::from_static("Bearer realm=\"rdns\", error=\"invalid_token\"")
    } else {
        HeaderValue::from_static("Bearer realm=\"rdns\"")
    };
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthorized,
        "unauthorized",
    )
    .with_header(WWW_AUTHENTICATE, header_val)
}

/// Evaluate every configured token without short-circuiting so response timing
/// does not reveal which slot matched.
fn match_principal<'a>(
    principals: &'a [ApiPrincipal],
    supplied: &[u8],
) -> Option<&'a ApiPrincipal> {
    let mut matched: Option<&'a ApiPrincipal> = None;
    for candidate in principals {
        let is_match = candidate.secret.len() == supplied.len()
            && bool::from(supplied.ct_eq(candidate.secret.as_ref()));
        if is_match {
            matched = Some(candidate);
        }
    }
    matched
}

fn role_allows_request(role: ApiRole, method: &Method, path: &str) -> bool {
    match role {
        ApiRole::Admin => true,
        ApiRole::ReadOnly => {
            matches!(*method, Method::GET | Method::HEAD)
                || (*method == Method::POST
                    && matches!(
                        path,
                        "/api/v1/imports/convert"
                            | "/api/v1/imports/validate"
                            | "/api/v1/diagnostics/query"
                    ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::Extension;
    use axum::middleware;
    use axum::routing::{get, post};
    use tower::ServiceExt;

    fn test_state(principals: Vec<ApiPrincipal>) -> ApiState {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://u:p@127.0.0.1:1/db")
            .unwrap();
        let (_tx, warnings) = tokio::sync::watch::channel(Arc::<[String]>::from(Vec::new()));
        ApiState {
            pool,
            cache: crate::cache::CacheStore::with_memory_limit(16, 4096, 3600, 60),
            auth: None,
            resolver: None,
            rpz: crate::rpz::RpzEngine::new(),
            principals: Arc::from(principals),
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
        }
    }

    async fn echo_ctx(Extension(ctx): Extension<RequestContext>) -> String {
        format!(
            "{}:{}:{}",
            ctx.principal_id,
            ctx.role.as_str(),
            ctx.request_id
        )
    }

    fn test_router(principals: Vec<ApiPrincipal>) -> Router {
        let state = test_state(principals);
        Router::new()
            .route("/api/v1/zones", get(echo_ctx).post(echo_ctx))
            .route("/api/v1/imports/validate", post(echo_ctx))
            .route_layer(middleware::from_fn_with_state(state.clone(), authorize))
            .layer(middleware::from_fn(request_id::assign))
            .with_state(state)
    }

    #[tokio::test]
    async fn unauthenticated_and_wrong_token_are_rejected_with_401_and_request_id() {
        let admin_secret = "a".repeat(32);
        let app = test_router(vec![
            ApiPrincipal::new("admin", ApiRole::Admin, admin_secret).unwrap(),
        ]);

        let missing = app
            .clone()
            .oneshot(
                axum::http::Request::get("/api/v1/zones")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert!(missing.headers().get(&request_id::HEADER).is_some());
        assert_eq!(
            missing.headers().get(WWW_AUTHENTICATE).unwrap(),
            "Bearer realm=\"rdns\""
        );

        let wrong = app
            .oneshot(
                axum::http::Request::get("/api/v1/zones")
                    .header(AUTHORIZATION, format!("Bearer {}", "b".repeat(32)))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(wrong.headers().get(&request_id::HEADER).is_some());
        assert_eq!(
            wrong.headers().get(WWW_AUTHENTICATE).unwrap(),
            "Bearer realm=\"rdns\", error=\"invalid_token\""
        );
    }

    #[tokio::test]
    async fn readonly_token_can_read_and_validate_imports_but_is_forbidden_from_mutations() {
        let ro_secret = "r".repeat(32);
        let app = test_router(vec![
            ApiPrincipal::new("auditor", ApiRole::ReadOnly, ro_secret.clone()).unwrap(),
        ]);

        let read_res = app
            .clone()
            .oneshot(
                axum::http::Request::get("/api/v1/zones")
                    .header(AUTHORIZATION, format!("Bearer {ro_secret}"))
                    .header(&request_id::HEADER, "req-ro-1")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_res.status(), StatusCode::OK);
        assert_eq!(
            read_res.headers().get(&request_id::HEADER).unwrap(),
            "req-ro-1"
        );
        let body = axum::body::to_bytes(read_res.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "auditor:readonly:req-ro-1"
        );

        let validate_res = app
            .clone()
            .oneshot(
                axum::http::Request::post("/api/v1/imports/validate")
                    .header(AUTHORIZATION, format!("Bearer {ro_secret}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(validate_res.status(), StatusCode::OK);
        assert!(role_allows_request(
            ApiRole::ReadOnly,
            &Method::POST,
            "/api/v1/imports/convert"
        ));

        let write_res = app
            .oneshot(
                axum::http::Request::post("/api/v1/zones")
                    .header(AUTHORIZATION, format!("Bearer {ro_secret}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_res.status(), StatusCode::FORBIDDEN);
        assert!(write_res.headers().get(&request_id::HEADER).is_some());
    }

    #[tokio::test]
    async fn dual_admin_tokens_both_authenticate_for_zero_downtime_rotation() {
        let old_secret = "1".repeat(32);
        let new_secret = "2".repeat(32);
        let app = test_router(vec![
            ApiPrincipal::new("admin-old", ApiRole::Admin, old_secret.clone()).unwrap(),
            ApiPrincipal::new("admin-new", ApiRole::Admin, new_secret.clone()).unwrap(),
        ]);

        for (secret, expected_actor) in [(old_secret, "admin-old"), (new_secret, "admin-new")] {
            let res = app
                .clone()
                .oneshot(
                    axum::http::Request::post("/api/v1/zones")
                        .header(AUTHORIZATION, format!("Bearer {secret}"))
                        .header(&request_id::HEADER, "unsafe header;drop")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let req_id = res
                .headers()
                .get(&request_id::HEADER)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert_ne!(req_id, "unsafe header;drop");
            assert_eq!(req_id.len(), 32);
            let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
            assert!(
                std::str::from_utf8(&body)
                    .unwrap()
                    .starts_with(&format!("{expected_actor}:admin:"))
            );
        }
    }

    #[test]
    fn bearer_scheme_is_case_insensitive_and_handles_spaces() {
        assert_eq!(
            extract_bearer_token("Bearer tok"),
            (Some(b"tok".as_slice()), true)
        );
        assert_eq!(
            extract_bearer_token("bearer tok"),
            (Some(b"tok".as_slice()), true)
        );
        assert_eq!(
            extract_bearer_token("BEARER tok"),
            (Some(b"tok".as_slice()), true)
        );
        assert_eq!(
            extract_bearer_token("Bearer   tok"),
            (Some(b"tok".as_slice()), true)
        );
        assert_eq!(extract_bearer_token("Bearer "), (None, false));
        assert_eq!(extract_bearer_token("Bearer"), (None, false));
        assert_eq!(extract_bearer_token("Basic tok"), (None, false));
    }

    #[test]
    fn principal_policy_enforces_expiry_revocation_and_zone_scope() {
        let p = ApiPrincipal::new("zone-bot", ApiRole::Admin, "t".repeat(32))
            .unwrap()
            .with_policy(Some(1000), false, &["Example.COM.".to_string()]);
        assert!(!p.is_expired_at(999));
        assert!(p.is_expired_at(1000));
        assert!(p.allows_path("/api/v1/zones/example.com/records"));
        assert!(p.allows_path("/api/v1/zones/EXAMPLE.COM./export"));
        assert!(p.allows_path("/api/v1/secondary-zones/example.com/refresh"));
        assert!(p.allows_path("/api/v1/health"));
        assert!(!p.allows_path("/api/v1/zones/other.example/records"));
        assert!(!p.allows_path("/api/v1/zones"));
        assert!(!p.allows_path("/api/v1/settings"));

        let revoked = ApiPrincipal::new("revoked-bot", ApiRole::Admin, "r".repeat(32))
            .unwrap()
            .with_policy(None, true, &[]);
        assert!(revoked.revoked);
        assert!(revoked.allows_path("/api/v1/zones"));
    }
}
