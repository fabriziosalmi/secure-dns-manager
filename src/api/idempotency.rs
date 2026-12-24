//! Optional `Idempotency-Key` support for safe write retries (`MGMT-029`).
//!
//! Runs inside authentication and bounded body reading. When a mutating
//! request carries `Idempotency-Key`, the server fingerprints `(method,
//! path_and_query, body)` with SHA-256 and keys it by `(key, actor, method,
//! path)` in PostgreSQL:
//! - Same key + same fingerprint -> replays the stored 2xx response verbatim
//!   with `Idempotency-Replayed: true` without re-applying the write.
//! - Same key + different fingerprint -> rejects with `409 idempotency_key_conflict`.
//! - Invalid header syntax -> rejects with `400 invalid_idempotency_key`.

use super::ApiState;
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode, internal_cause};
use crate::config::ApiRole;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_TYPE, ETAG};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

pub(super) const HEADER_NAME: &str = "idempotency-key";
const REPLAYED_HEADER: HeaderName = HeaderName::from_static("idempotency-replayed");
const MAX_KEY_LEN: usize = 128;
const MAX_STORED_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(sqlx::FromRow)]
struct StoredIdempotencyRow {
    request_sha256: String,
    status_code: i16,
    response_etag: Option<String>,
    response_body: Vec<u8>,
}

pub(super) fn validate_key(raw: &str) -> Result<&str, ApiError> {
    if raw.is_empty() || raw.len() > MAX_KEY_LEN || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidIdempotencyKey,
            "Idempotency-Key",
            "Idempotency-Key must be 1 to 128 visible ASCII characters",
        ));
    }
    Ok(raw)
}

/// Precondition and single-use review headers bound into the idempotency
/// request fingerprint (F-02), so reusing an Idempotency-Key with different or
/// missing revision/preview guards returns 409 idempotency_key_conflict instead
/// of replaying a stale 2xx response.
const FINGERPRINT_HEADERS: [&str; 4] = [
    "if-match",
    "if-none-match",
    "x-import-plan",
    "x-import-preview-id",
];

pub(super) fn request_fingerprint(
    method: &Method,
    path_and_query: &str,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(path_and_query.as_bytes());
    hasher.update(b"\n");
    for name in FINGERPRINT_HEADERS {
        hasher.update(name.as_bytes());
        hasher.update(b":");
        match headers.get(name) {
            Some(value) => {
                let bytes = value.as_bytes();
                hasher.update(b"1:");
                hasher.update((bytes.len() as u64).to_be_bytes());
                hasher.update(bytes);
            }
            None => {
                hasher.update(b"0:");
            }
        }
        hasher.update(b"\n");
    }
    hasher.update(body);
    hex_lower(&hasher.finalize())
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

/// Returns `true` only for state-mutating endpoints. Side-effect-free POST
/// endpoints permitted to `ApiRole::ReadOnly` (`/api/v1/imports/convert`,
/// `/api/v1/imports/validate` and `/api/v1/diagnostics/query`) are explicitly excluded so read-only callers
/// can never persist rows in PostgreSQL `idempotency_keys`.
fn is_idempotent_write_route(method: &Method, path: &str) -> bool {
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return false;
    }
    if *method == Method::POST
        && matches!(
            path,
            "/api/v1/imports/convert" | "/api/v1/imports/validate" | "/api/v1/diagnostics/query"
        )
    {
        return false;
    }
    true
}

pub(super) async fn enforce(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Response {
    if !is_idempotent_write_route(request.method(), request.uri().path()) {
        return next.run(request).await;
    }

    let Some(raw_header) = request.headers().get(HEADER_NAME) else {
        return next.run(request).await;
    };

    let Some(ctx) = request.extensions().get::<RequestContext>().cloned() else {
        return next.run(request).await;
    };
    if ctx.role != ApiRole::Admin {
        return next.run(request).await;
    }

    let key = match raw_header.to_str().ok().map(validate_key) {
        Some(Ok(valid)) => valid.to_string(),
        Some(Err(err)) => return err.into_response(),
        None => {
            return ApiError::bad_request_field(
                ErrorCode::InvalidIdempotencyKey,
                "Idempotency-Key",
                "Idempotency-Key must be valid ASCII",
            )
            .into_response();
        }
    };

    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| path.clone());

    let (parts, body) = request.into_parts();
    let body_bytes: Bytes =
        match axum::body::to_bytes(body, super::MAX_API_REQUEST_BODY_BYTES + 1).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return ApiError::bad_request(
                    ErrorCode::InvalidBody,
                    "the request body could not be read",
                )
                .into_response();
            }
        };

    let fingerprint = request_fingerprint(&method, &path_and_query, &parts.headers, &body_bytes);

    let existing = sqlx::query_as::<_, StoredIdempotencyRow>(
        "SELECT request_sha256, status_code, response_etag, response_body \
         FROM idempotency_keys \
         WHERE key = $1 AND actor = $2 AND method = $3 AND path = $4 \
           AND created_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(&key)
    .bind(ctx.principal_id.as_ref())
    .bind(method.as_str())
    .bind(&path)
    .fetch_optional(&state.pool)
    .await;

    match existing {
        Ok(Some(row)) => {
            if row.request_sha256 != fingerprint {
                return ApiError::new(
                    StatusCode::CONFLICT,
                    ErrorCode::IdempotencyKeyConflict,
                    "Idempotency-Key was already used with a different request payload",
                )
                .with_field("Idempotency-Key")
                .into_response();
            }
            let status = StatusCode::from_u16(row.status_code as u16).unwrap_or(StatusCode::OK);
            let mut response = Response::builder()
                .status(status)
                .header(REPLAYED_HEADER, HeaderValue::from_static("true"))
                .body(Body::from(row.response_body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            if status != StatusCode::NO_CONTENT {
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            }
            if let Some(etag) = row.response_etag
                && let Ok(val) = HeaderValue::from_str(&etag)
            {
                response.headers_mut().insert(ETAG, val);
            }
            return response;
        }
        Ok(None) => {}
        Err(error) => return ApiError::internal(error).into_response(),
    }

    let rebuilt = Request::from_parts(parts, Body::from(body_bytes));
    let response = next.run(rebuilt).await;
    if !response.status().is_success() {
        return response;
    }

    let status_code = response.status().as_u16() as i16;
    let etag = response
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let (resp_parts, resp_body) = response.into_parts();
    let resp_bytes = match axum::body::to_bytes(resp_body, MAX_STORED_RESPONSE_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::error!(
                max_bytes = MAX_STORED_RESPONSE_BYTES,
                error = %error,
                "failed to buffer idempotent response body"
            );
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorCode::Internal,
                "failed to buffer idempotent response",
            )
            .into_response();
        }
    };

    // Opportunistically purge expired keys (>24h) before inserting so the table stays bounded.
    let _ =
        sqlx::query("DELETE FROM idempotency_keys WHERE created_at < NOW() - INTERVAL '24 hours'")
            .execute(&state.pool)
            .await;

    if let Err(error) = sqlx::query(
        "INSERT INTO idempotency_keys \
         (key, actor, method, path, request_sha256, status_code, response_etag, response_body) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (key, actor, method, path) DO NOTHING",
    )
    .bind(&key)
    .bind(ctx.principal_id.as_ref())
    .bind(method.as_str())
    .bind(&path)
    .bind(&fingerprint)
    .bind(status_code)
    .bind(etag.as_deref())
    .bind(resp_bytes.as_ref())
    .execute(&state.pool)
    .await
    {
        tracing::warn!(
            request_id = %ctx.request_id,
            cause = %internal_cause(&error),
            "failed to store Idempotency-Key response after committed write"
        );
    }

    Response::from_parts(resp_parts, Body::from(resp_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_key_syntax_and_produces_stable_request_fingerprints() {
        assert!(validate_key("req-2026-12-14-abc123").is_ok());
        assert!(validate_key("").is_err());
        assert!(validate_key("has space").is_err());
        assert!(validate_key("line\nbreak").is_err());
        assert!(validate_key(&"k".repeat(129)).is_err());
        assert!(validate_key(&"k".repeat(128)).is_ok());

        let empty = axum::http::HeaderMap::new();
        let fp1 = request_fingerprint(
            &Method::POST,
            "/api/v1/zones",
            &empty,
            br#"{"name":"a.test."}"#,
        );
        let fp2 = request_fingerprint(
            &Method::POST,
            "/api/v1/zones",
            &empty,
            br#"{"name":"a.test."}"#,
        );
        let fp3 = request_fingerprint(
            &Method::POST,
            "/api/v1/zones",
            &empty,
            br#"{"name":"b.test."}"#,
        );
        assert_eq!(fp1.len(), 64);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);

        // F-02 break-test: changing or omitting any precondition/preview header must change the fingerprint.
        for (hdr, val_a, val_b) in [
            ("if-match", "\"zone-1-revision-1\"", "\"zone-1-revision-2\""),
            ("if-none-match", "*", "\"other\""),
            ("x-import-plan", "sha256:aaa", "sha256:bbb"),
            (
                "x-import-preview-id",
                "prev_00000000000000000000000000000001",
                "prev_00000000000000000000000000000002",
            ),
        ] {
            let mut ha = axum::http::HeaderMap::new();
            ha.insert(
                axum::http::header::HeaderName::from_static(hdr),
                HeaderValue::from_static(val_a),
            );
            let mut hb = axum::http::HeaderMap::new();
            hb.insert(
                axum::http::header::HeaderName::from_static(hdr),
                HeaderValue::from_static(val_b),
            );
            let fp_none = request_fingerprint(&Method::POST, "/api/v1/imports", &empty, b"{}");
            let fp_a = request_fingerprint(&Method::POST, "/api/v1/imports", &ha, b"{}");
            let fp_b = request_fingerprint(&Method::POST, "/api/v1/imports", &hb, b"{}");
            assert_ne!(
                fp_none, fp_a,
                "header {hdr} presence must affect fingerprint"
            );
            assert_ne!(fp_a, fp_b, "header {hdr} value must affect fingerprint");
        }
    }

    #[test]
    fn excludes_read_only_post_endpoints_from_idempotency_persistence() {
        assert!(!is_idempotent_write_route(
            &Method::POST,
            "/api/v1/imports/convert"
        ));
        assert!(!is_idempotent_write_route(
            &Method::POST,
            "/api/v1/imports/validate"
        ));
        assert!(!is_idempotent_write_route(
            &Method::POST,
            "/api/v1/diagnostics/query"
        ));
        assert!(!is_idempotent_write_route(&Method::GET, "/api/v1/zones"));
        assert!(is_idempotent_write_route(&Method::POST, "/api/v1/zones"));
        assert!(is_idempotent_write_route(&Method::POST, "/api/v1/imports"));
        assert!(is_idempotent_write_route(
            &Method::POST,
            "/api/v1/cache/flush"
        ));
        assert!(is_idempotent_write_route(
            &Method::PATCH,
            "/api/v1/zones/example.com."
        ));
        assert!(is_idempotent_write_route(
            &Method::PUT,
            "/api/v1/zones/example.com./records/1"
        ));
        assert!(is_idempotent_write_route(
            &Method::DELETE,
            "/api/v1/zones/example.com."
        ));
    }
}
