//! Request extractors whose rejections are API errors (MGMT-025).
//!
//! axum's own `Json`, `Path` and `Query` reject with a plain-text body. These
//! wrappers run them and turn every rejection into an `ApiError`, so a body,
//! path or query the API cannot read still gets a JSON error with a stable
//! code, the field it names and the request ID.

use std::borrow::Cow;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Request, State};
use axum::http::header::CONNECTION;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;

use super::error::{ApiError, ErrorCode};

/// A JSON request body.
pub(super) struct ApiJson<T>(pub(super) T);
/// Path parameters.
pub(super) struct ApiPath<T>(pub(super) T);
/// Query parameters.
pub(super) struct ApiQuery<T>(pub(super) T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        axum::Json::<T>::from_request(request, state)
            .await
            .map(|axum::Json(value)| Self(value))
            .map_err(json_rejection)
    }
}

impl<T, S> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        axum::extract::Path::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Path(value)| Self(value))
            .map_err(path_rejection)
    }
}

impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(value)| Self(value))
            .map_err(query_rejection)
    }
}

fn json_rejection(rejection: JsonRejection) -> ApiError {
    match rejection {
        JsonRejection::MissingJsonContentType(_) => ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::UnsupportedMediaType,
            "expected a JSON body with Content-Type: application/json",
        ),
        JsonRejection::JsonSyntaxError(_) => {
            ApiError::bad_request(ErrorCode::InvalidJson, "the request body is not valid JSON")
        }
        JsonRejection::JsonDataError(error) => {
            let (path, message) = deserialize_error::<serde_json::Error>(&error);
            data_error(StatusCode::UNPROCESSABLE_ENTITY, path, &message)
        }
        rejection if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            payload_too_large(super::MAX_API_REQUEST_BODY_BYTES)
        }
        _ => ApiError::bad_request(ErrorCode::InvalidBody, "the request body could not be read"),
    }
}

fn payload_too_large(max_bytes: usize) -> ApiError {
    ApiError::payload_too_large(
        ErrorCode::PayloadTooLarge,
        format!("the request body exceeds the {max_bytes} byte limit"),
    )
    .with_param("max_bytes", max_bytes)
}

/// The deadline and size limit of a request body. The router enforces the
/// size with `DefaultBodyLimit`; here it is only named in the error.
#[derive(Clone, Copy)]
pub(super) struct BodyPolicy {
    pub(super) timeout: Duration,
    pub(super) max_bytes: usize,
}

/// Reads the whole request body before the handler runs, within `timeout`
/// of the request head (SEC-005, issue #51): a body that arrives slower is
/// answered with 408 `invalid_body` and the connection is closed, so a
/// client cannot hold a request open by trickling its body. The size limit
/// is the router's `DefaultBodyLimit`, as for every extractor. It runs after
/// authentication, so the body of a request without the token is never read.
pub(super) async fn read_body_within(
    State(policy): State<BodyPolicy>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let read = Bytes::from_request(Request::from_parts(parts.clone(), body), &());
    match tokio::time::timeout(policy.timeout, read).await {
        Ok(Ok(bytes)) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Ok(Err(rejection)) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            payload_too_large(policy.max_bytes).into_response()
        }
        Ok(Err(_)) => {
            ApiError::bad_request(ErrorCode::InvalidBody, "the request body could not be read")
                .into_response()
        }
        Err(_) => {
            let mut response = ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                ErrorCode::InvalidBody,
                "the request body did not arrive in time",
            )
            .into_response();
            response
                .headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            response
        }
    }
}

fn query_rejection(rejection: QueryRejection) -> ApiError {
    match rejection {
        QueryRejection::FailedToDeserializeQueryString(error) => {
            let (path, message) = deserialize_error::<serde_urlencoded::de::Error>(&error);
            data_error(StatusCode::BAD_REQUEST, path, &message)
        }
        _ => ApiError::bad_request(ErrorCode::InvalidQuery, "the query string cannot be read"),
    }
}

fn path_rejection(rejection: PathRejection) -> ApiError {
    use axum::extract::path::ErrorKind;
    match rejection {
        PathRejection::FailedToDeserializePathParams(error) => {
            let key = match error.kind() {
                ErrorKind::ParseErrorAtKey { key, .. }
                | ErrorKind::InvalidUtf8InPathParam { key }
                | ErrorKind::DeserializeError { key, .. } => Some(key.clone()),
                _ => None,
            };
            let error = ApiError::bad_request(
                ErrorCode::InvalidPathParameter,
                "a path parameter cannot be read",
            );
            match key.and_then(safe_field) {
                Some(key) => error.with_field(key),
                None => error,
            }
        }
        rejection => ApiError::internal(rejection.body_text()),
    }
}

/// The JSON or query path and the deserializer's message, for an extractor
/// error that wraps `serde_path_to_error::Error<E>`.
fn deserialize_error<E>(error: &(dyn std::error::Error + 'static)) -> (Option<String>, String)
where
    E: std::error::Error + 'static,
{
    let mut source = error.source();
    while let Some(current) = source {
        if let Some(found) = current.downcast_ref::<serde_path_to_error::Error<E>>() {
            let path = found.path().to_string();
            let path = (path != "." && !path.contains('?')).then_some(path);
            return (path, found.inner().to_string());
        }
        source = current.source();
    }
    (None, String::new())
}

/// A well-formed body or query that does not fit the route's type. serde's
/// messages for unknown and missing fields are fixed ("unknown field `x`",
/// "missing field `x`"); the field name is taken from them.
fn data_error(status: StatusCode, path: Option<String>, message: &str) -> ApiError {
    let named = |prefix: &str| {
        message
            .strip_prefix(prefix)
            .and_then(|rest| rest.split('`').next())
            .map(str::to_owned)
    };
    let joined = |name: String| match &path {
        Some(parent) if parent != &name && !parent.ends_with(&format!(".{name}")) => {
            format!("{parent}.{name}")
        }
        _ => name,
    };
    let (code, field, text) = if let Some(name) = named("unknown field `") {
        (
            ErrorCode::UnknownField,
            Some(joined(name)),
            "the request names a field this route does not accept",
        )
    } else if let Some(name) = named("missing field `") {
        (
            ErrorCode::MissingField,
            Some(joined(name)),
            "a required field is missing",
        )
    } else if status == StatusCode::BAD_REQUEST {
        (
            ErrorCode::InvalidQuery,
            path,
            "a query parameter has an invalid value",
        )
    } else {
        (
            ErrorCode::InvalidFieldValue,
            path,
            "a field has the wrong type or an out-of-range value",
        )
    };
    let error = ApiError::new(status, code, text);
    match field.and_then(safe_field) {
        Some(field) => error.with_field(field),
        None => error,
    }
}

/// A field name or path echoed back to the client: bounded and limited to
/// characters that JSON field names in this API use.
fn safe_field(field: String) -> Option<Cow<'static, str>> {
    ((1..=128).contains(&field.len())
        && field
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'[' | b']')))
    .then_some(Cow::Owned(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_errors_name_the_field_from_the_serde_message() {
        let unknown = data_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            "unknown field `actve`, expected one of `name`, `active` at line 1 column 9",
        );
        assert_eq!(unknown.code(), ErrorCode::UnknownField);
        assert_eq!(unknown.field(), Some("actve"));
        let nested = data_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("zone.soa".into()),
            "missing field `ttl` at line 1 column 9",
        );
        assert_eq!(nested.code(), ErrorCode::MissingField);
        assert_eq!(nested.field(), Some("zone.soa.ttl"));
        let typed = data_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("soa_ttl".into()),
            "invalid value: integer `2147483648`, expected i32",
        );
        assert_eq!(typed.code(), ErrorCode::InvalidFieldValue);
        assert_eq!(typed.field(), Some("soa_ttl"));
        let query = data_error(
            StatusCode::BAD_REQUEST,
            Some("limit".into()),
            "invalid digit found in string",
        );
        assert_eq!(query.code(), ErrorCode::InvalidQuery);
        assert_eq!(query.field(), Some("limit"));
    }

    #[test]
    fn an_unsafe_field_name_is_not_echoed() {
        let error = data_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            "unknown field `<script>`, expected one of `name`",
        );
        assert_eq!(error.code(), ErrorCode::UnknownField);
        assert_eq!(error.field(), None);
    }
}
