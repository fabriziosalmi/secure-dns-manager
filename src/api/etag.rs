use axum::http::header::{ETAG, IF_MATCH};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};

use super::error::ApiError;

pub(super) fn value(zone_id: i64, revision: i64) -> String {
    format!("\"zone-{zone_id}-revision-{revision}\"")
}

pub(super) fn require_match(
    headers: &HeaderMap,
    zone_id: i64,
    revision: i64,
) -> Result<(), ApiError> {
    let supplied = headers
        .get(IF_MATCH)
        .ok_or_else(ApiError::if_match_required)?
        .to_str()
        .map_err(|_| ApiError::stale_etag())?;
    if supplied != value(zone_id, revision) {
        return Err(ApiError::stale_etag());
    }
    Ok(())
}

pub(super) fn response<T: IntoResponse>(body: T, zone_id: i64, revision: i64) -> Response {
    let mut response = body.into_response();
    let header = HeaderValue::from_str(&value(zone_id, revision))
        .expect("generated zone ETag is a valid HTTP header value");
    response.headers_mut().insert(ETAG, header);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precondition_requires_the_exact_strong_zone_etag() {
        let expected = value(42, 7);
        let mut headers = HeaderMap::new();
        assert_eq!(
            require_match(&headers, 42, 7)
                .unwrap_err()
                .into_response()
                .status(),
            axum::http::StatusCode::PRECONDITION_REQUIRED
        );

        headers.insert(
            IF_MATCH,
            HeaderValue::from_static("W/\"zone-42-revision-7\""),
        );
        assert_eq!(
            require_match(&headers, 42, 7)
                .unwrap_err()
                .into_response()
                .status(),
            axum::http::StatusCode::PRECONDITION_FAILED
        );

        headers.insert(IF_MATCH, HeaderValue::from_str(&expected).unwrap());
        assert!(require_match(&headers, 42, 7).is_ok());
    }
}
