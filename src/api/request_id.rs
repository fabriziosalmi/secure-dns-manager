//! Request IDs (MGMT-025).
//!
//! Every API request gets one ID. A client may supply its own in
//! `X-Request-Id` when it is 1 to 64 characters of ASCII letters, digits,
//! `-`, `_`, `.` or `:`; any other value, or none, is replaced by 32 random
//! hex digits. The ID is returned in the `X-Request-Id` header of every
//! response, in the `request_id` of every error body, and in the server log
//! line of every internal error, so an operator can match a report from the
//! UI, the CLI or the MCP adapter to the log.

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;

pub(super) const HEADER: HeaderName = HeaderName::from_static("x-request-id");
const MAX_LEN: usize = 64;

tokio::task_local! {
    static REQUEST_ID: String;
}

/// The ID of the request being served. Outside a request (unit tests that
/// build a response directly) a fresh ID is returned, so an error body
/// always carries one.
pub(super) fn current() -> String {
    REQUEST_ID
        .try_with(Clone::clone)
        .unwrap_or_else(|_| generate())
}

/// A client-supplied ID is reused only when it is short and made of
/// characters that are safe in a header, a JSON string and a log line.
pub(super) fn is_safe(value: &str) -> bool {
    (1..=MAX_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn generate() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        // Without OS randomness the ID still has to be unique within the
        // process: fall back to a counter mixed with the clock.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let count = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or_default();
        bytes[..8].copy_from_slice(&now.to_be_bytes());
        bytes[8..].copy_from_slice(&count.to_be_bytes());
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The outermost API middleware: it chooses the request's ID, serves the
/// request with that ID in scope, and sets `X-Request-Id` on the response,
/// whatever produced it.
pub(super) async fn assign(request: Request, next: Next) -> Response {
    let id = request
        .headers()
        .get(&HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| is_safe(value))
        .map_or_else(generate, str::to_owned);
    let mut response = REQUEST_ID.scope(id.clone(), next.run(request)).await;
    response.headers_mut().insert(
        HEADER,
        HeaderValue::from_str(&id).expect("a request ID is a valid header value"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_short_header_safe_client_ids() {
        for safe in ["a", "req-1", "01J9Z3K4_x.y:z", &"a".repeat(64)] {
            assert!(is_safe(safe), "{safe}");
        }
        for unsafe_value in [
            "",
            &"a".repeat(65),
            "has space",
            "new\nline",
            "quote\"",
            "semi;colon",
            "slash/",
            "città",
            "{\"json\":1}",
        ] {
            assert!(!is_safe(unsafe_value), "{unsafe_value:?}");
        }
    }

    #[test]
    fn generated_ids_are_32_hex_digits_and_differ() {
        let first = generate();
        let second = generate();
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(is_safe(&first));
        assert_ne!(first, second);
    }
}
