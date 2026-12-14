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
use super::error::{ApiError, ErrorCode};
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

pub(super) fn request_fingerprint(method: &Method, path_and_query: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(path_and_query.as_bytes());
    hasher.update(b"\n");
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

fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

pub(super) async fn enforce(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Response {
    if !is_mutating(request.method()) {
        return next.run(request).await;
    }

    let Some(raw_header) = request.headers().get(HEADER_NAME) else {
        return next.run(request).await;
    };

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

    let Some(ctx) = request.extensions().get::<RequestContext>().cloned() else {
        return next.run(request).await;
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

    let fingerprint = request_fingerprint(&method, &path_and_query, &body_bytes);

    let existing = sqlx::query_as::<_, StoredIdempotencyRow>(
        "SELECT request_sha256, status_code, response_etag, response_body \
         FROM idempotency_keys \
         WHERE key = $1 AND actor = $2 AND method = $3 AND path = $4",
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
    let resp_bytes = match axum::body::to_bytes(resp_body, 8 * 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorCode::Internal,
                "failed to buffer idempotent response",
            )
            .into_response();
        }
    };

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
            error = %error,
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

        let fp1 = request_fingerprint(&Method::POST, "/api/v1/zones", br#"{"name":"a.test."}"#);
        let fp2 = request_fingerprint(&Method::POST, "/api/v1/zones", br#"{"name":"a.test."}"#);
        let fp3 = request_fingerprint(&Method::POST, "/api/v1/zones", br#"{"name":"b.test."}"#);
        assert_eq!(fp1.len(), 64);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
    }
}
