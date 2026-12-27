//! Management API errors (MGMT-025).
//!
//! Every error response has one JSON shape: a human `error` message, a stable
//! machine-readable `code`, the request `field` (or JSON path) when the error
//! names one, structured `params` for any server value a client needs to
//! render the message itself (a limit, a label, a record index), and the
//! `request_id` of the request. The codes are defined once, in `ErrorCode`,
//! and documented in one table in docs/api.md; a test keeps the two equal.
//! Bodies never contain SQL, database messages, credentials, stack traces or
//! secret values: an internal failure is logged with its request ID and a
//! coarse cause, and the client receives only `internal`.

use std::borrow::Cow;

use axum::Json;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Map, Value};

use super::request_id;

macro_rules! error_codes {
    ($($(#[$doc:meta])* $variant:ident => $code:literal,)*) => {
        /// A stable machine-readable error code. A code is never renamed or
        /// reused for another meaning; new failure kinds get new codes.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum ErrorCode {
            $($(#[$doc])* $variant,)*
        }

        impl ErrorCode {
            /// Every code, in the order docs/api.md lists them.
            #[cfg(test)]
            pub(crate) const ALL: &'static [Self] = &[$(Self::$variant,)*];

            pub(crate) const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)*
                }
            }
        }
    };
}

error_codes! {
    /// 401: the bearer token is missing or wrong.
    Unauthorized => "unauthorized",
    /// 403: the authenticated principal lacks the role required for this operation.
    Forbidden => "forbidden",
    /// 400: the identity provider's code or ID token could not be verified.
    SignInFailed => "sign_in_failed",
    /// 403: no group of the signed-in user has a role on this server.
    SignInNotAllowed => "sign_in_not_allowed",
    /// 404: no identity provider is configured.
    OidcNotConfigured => "oidc_not_configured",
    /// 502: the identity provider cannot be reached or used.
    IdentityProviderUnavailable => "identity_provider_unavailable",
    /// 404: no open sign-in session has this ID.
    SessionNotFound => "session_not_found",
    /// 404: no route under /api/v1 has this path.
    RouteNotFound => "route_not_found",
    /// 405: the route exists but does not accept this method.
    MethodNotAllowed => "method_not_allowed",
    /// 415: a JSON body was sent without `Content-Type: application/json`.
    UnsupportedMediaType => "unsupported_media_type",
    /// 413: the request body exceeds the API body limit.
    PayloadTooLarge => "payload_too_large",
    /// 400: the body is not syntactically valid JSON.
    InvalidJson => "invalid_json",
    /// 400: the body could not be read.
    InvalidBody => "invalid_body",
    /// 422 (body) or 400 (query): a field the route does not accept.
    UnknownField => "unknown_field",
    /// 422 (body) or 400 (query): a required field is absent.
    MissingField => "missing_field",
    /// 422: a body field has the wrong JSON type or does not fit its type.
    InvalidFieldValue => "invalid_field_value",
    /// 400: a query parameter cannot be read.
    InvalidQuery => "invalid_query",
    /// 400: a path parameter cannot be read or is out of range.
    InvalidPathParameter => "invalid_path_parameter",
    /// 503: the API is at its in-flight request limit.
    Overloaded => "overloaded",
    /// 500: the operation failed on the server; the request ID locates the log entry.
    Internal => "internal",
    /// 400: an update names no field to change.
    EmptyUpdate => "empty_update",
    /// 400: a DNS name cannot be parsed.
    InvalidDnsName => "invalid_dns_name",
    /// 400: a DNS name exceeds 255 octets.
    DnsNameTooLong => "dns_name_too_long",
    /// 400: a DNS label exceeds 63 octets.
    DnsLabelTooLong => "dns_label_too_long",
    /// 400: a DNS name contains an empty label (two dots in a row).
    DnsNameEmptyLabel => "dns_name_empty_label",
    /// 400: a DNS label contains a character other than a letter, digit, hyphen or underscore.
    InvalidDnsLabel => "invalid_dns_label",
    /// 400: a DNS label begins or ends with a hyphen.
    DnsLabelHyphen => "dns_label_hyphen",
    /// 400: the root name is not allowed in this field.
    RootNameNotAllowed => "root_name_not_allowed",
    /// 400: the record owner is not inside the zone.
    NameOutsideZone => "name_outside_zone",
    /// 400: the record type is not a known mnemonic or TYPE number.
    InvalidRecordType => "invalid_record_type",
    /// 400: query, meta and reserved types (and SOA) cannot be stored as zone data.
    RecordTypeNotStorable => "record_type_not_storable",
    /// 400: the record type is not supported by the PostgreSQL backend.
    RecordTypeNotSupported => "record_type_not_supported",
    /// 400: the record class is not a known mnemonic or CLASS number.
    InvalidRecordClass => "invalid_record_class",
    /// 400: managed zones support class IN only.
    RecordClassNotSupported => "record_class_not_supported",
    /// 400: a number is outside its allowed range.
    ValueOutOfRange => "value_out_of_range",
    /// 400: the SOA serial is not newer under RFC 1982.
    SoaSerialNotNewer => "soa_serial_not_newer",
    /// 400: a domain name in RDATA must be fully qualified.
    FqdnRequired => "fqdn_required",
    /// 400: the RDATA does not parse for its type.
    InvalidRdata => "invalid_rdata",
    /// 400: the cursor is not valid for this collection, sort and filters.
    InvalidCursor => "invalid_cursor",
    /// 400: the sort value is not one the collection accepts.
    InvalidSort => "invalid_sort",
    /// 400: the search text is not printable ASCII or is too long.
    InvalidSearch => "invalid_search",
    /// 400: the import document is not secure-dns-manager.zone-export v1.
    UnsupportedImportFormat => "unsupported_import_format",
    /// 400: a BIND zone file cannot be converted; the message names the line.
    InvalidZoneFile => "invalid_zone_file",
    /// 400: a BIND zone file has no SOA record.
    ZoneFileWithoutSoa => "zone_file_without_soa",
    /// 400: a forward zone's upstream server cannot be used.
    InvalidForwarder => "invalid_forwarder",
    /// 400: a timestamp is not RFC 3339.
    InvalidTimestamp => "invalid_timestamp",
    /// 400: an import document repeats a record with the same canonical RDATA.
    DuplicateRecord => "duplicate_record",
    /// 400: an import RRset exceeds its record limit.
    ImportRrsetTooLarge => "import_rrset_too_large",
    /// 404: the zone does not exist.
    ZoneNotFound => "zone_not_found",
    /// 404: the record does not exist in the zone.
    RecordNotFound => "record_not_found",
    /// 404: no stored forward zone has this name.
    ForwardZoneNotFound => "forward_zone_not_found",
    /// 404: the asynchronous job does not exist.
    JobNotFound => "job_not_found",
    /// 409: a zone with this name already exists.
    ZoneExists => "zone_exists",
    /// 409: the zone already has a record with this owner, type and RDATA.
    RecordExists => "record_exists",
    /// 409: a new zone must be created inactive.
    ZoneCreatedInactive => "zone_created_inactive",
    /// 409: an active zone needs an active IN NS record at its apex.
    ZoneRequiresApexNs => "zone_requires_apex_ns",
    /// 409: the last active apex NS of an active zone cannot be removed.
    LastApexNs => "last_apex_ns",
    /// 409 (record write) or 400 (import): a CNAME shares its owner with other active data.
    CnameConflict => "cname_conflict",
    /// 409 (record write) or 400 (import): data below a DNAME owner, a DNAME above data, or a second DNAME at one owner (RFC 6672 §2.4).
    DnameConflict => "dname_conflict",
    /// 409 (record write) or 400 (import): a CDS or CDNSKEY delete signal beside other records of its type (RFC 8078 §4).
    CdsDeleteConflict => "cds_delete_conflict",
    /// 409 (record write) or 400 (import): records of one RRset must share one TTL.
    RrsetTtlMismatch => "rrset_ttl_mismatch",
    /// 409: an SRV target is an alias.
    SrvTargetAlias => "srv_target_alias",
    /// 409: an in-zone SRV target has no A or AAAA record.
    SrvTargetMissingAddress => "srv_target_missing_address",
    /// 409: the zone management revision cannot advance further.
    ZoneRevisionExhausted => "zone_revision_exhausted",
    /// 409: online DNSSEC signing refuses the zone as the change would leave it.
    ZoneSigningFailed => "zone_signing_failed",
    /// 409: the forward zone is set in the configuration file, not in the database.
    ForwardZoneFromConfigFile => "forward_zone_from_config_file",
    /// 409: no more forward zones can be stored.
    ForwardZoneLimitExceeded => "forward_zone_limit_exceeded",
    /// 409: the server does not run a resolver.
    ResolverDisabled => "resolver_disabled",
    /// 409: the import cannot be applied in this mode.
    ImportConflict => "import_conflict",
    /// 428: a required precondition header is absent.
    PreconditionRequired => "precondition_required",
    /// 412: the If-Match ETag is stale or weak.
    PreconditionFailed => "precondition_failed",
    /// 412: X-Import-Plan does not match the plan the server computes now.
    ImportPlanStale => "import_plan_stale",
    /// 412: X-Import-Preview-Id does not match an issued preview for this plan, zone, mode, and revision.
    ImportPreviewInvalid => "import_preview_invalid",
    /// 412: X-Import-Preview-Id has expired; validate the document again.
    ImportPreviewExpired => "import_preview_expired",
    /// 412: X-Import-Preview-Id has already been consumed; validate the document again.
    ImportPreviewReused => "import_preview_reused",
    /// 412: the zone changed while a record listing was paged.
    ListingChanged => "listing_changed",
    /// 413: an import document has too many records.
    ImportTooManyRecords => "import_too_many_records",
    /// 413: an import preview exceeds its response limit.
    ImportPreviewTooLarge => "import_preview_too_large",
    /// 413: a zone export exceeds its response limit.
    ZoneExportTooLarge => "zone_export_too_large",
    /// 428: exact-target confirmation is required for destructive deletes.
    ConfirmationRequired => "confirmation_required",
    /// 400: the confirmation parameter does not match the target.
    ConfirmationMismatch => "confirmation_mismatch",
    /// 409: an RRset exceeds its record limit.
    RrsetLimitExceeded => "rrset_limit_exceeded",
    /// 409: the zone exceeds its record limit.
    ZoneRecordLimitExceeded => "zone_record_limit_exceeded",
    /// 503: the database is temporarily unavailable.
    DatabaseUnavailable => "database_unavailable",
    /// 400: the Idempotency-Key header is empty, overlong, or contains non-printable ASCII.
    InvalidIdempotencyKey => "invalid_idempotency_key",
    /// 409: an Idempotency-Key was reused with a different request payload.
    IdempotencyKeyConflict => "idempotency_key_conflict",
    /// 400: the setting key is not defined in the server settings schema.
    UnknownSetting => "unknown_setting",
    /// 409: the setting is read-only or requires a restart and cannot be modified at runtime.
    SettingReadOnly => "setting_read_only",
    /// 409: a DNSSEC key rollover step would remove what caches may still need.
    DnssecStepTooEarly => "dnssec_step_too_early",
    /// 409: a DNSSEC key rollover step does not fit the state of the keys.
    DnssecStepRefused => "dnssec_step_refused",
}

impl Serialize for ErrorCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[derive(Debug, Serialize)]
pub(super) struct ErrorBody {
    pub(super) error: String,
    pub(super) code: ErrorCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) field: Option<Cow<'static, str>>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub(super) params: Map<String, Value>,
    pub(super) request_id: String,
}

#[derive(Debug)]
pub(super) struct ApiError {
    pub(super) status: StatusCode,
    code: ErrorCode,
    message: String,
    field: Option<Cow<'static, str>>,
    params: Map<String, Value>,
    headers: Option<Box<HeaderMap>>,
}

impl ApiError {
    pub(super) fn new(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            field: None,
            params: Map::new(),
            headers: None,
        }
    }
    pub(super) fn safe_parts(&self) -> (ErrorCode, &str) {
        (self.code, &self.message)
    }
    #[cfg(test)]
    pub(super) fn code(&self) -> ErrorCode {
        self.code
    }
    #[cfg(test)]
    pub(super) fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }
    #[cfg(test)]
    pub(super) fn param(&self, name: &str) -> Option<&Value> {
        self.params.get(name)
    }
    #[cfg(test)]
    pub(super) fn headers(&self) -> Option<&HeaderMap> {
        self.headers.as_deref()
    }
    pub(super) fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers
            .get_or_insert_with(|| Box::new(HeaderMap::new()))
            .insert(name, value);
        self
    }
    pub(super) fn bad_request(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }
    pub(super) fn bad_request_field(
        code: ErrorCode,
        field: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self::bad_request(code, message).with_field(field)
    }
    pub(super) fn not_found(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }
    pub(super) fn conflict(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }
    pub(super) fn conflict_field(
        code: ErrorCode,
        field: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self::conflict(code, message).with_field(field)
    }
    pub(super) fn rrset_limit_exceeded(field: &'static str, message: impl Into<String>) -> Self {
        Self::conflict_field(ErrorCode::RrsetLimitExceeded, field, message)
    }
    pub(super) fn zone_record_limit_exceeded(message: impl Into<String>) -> Self {
        Self::conflict(ErrorCode::ZoneRecordLimitExceeded, message)
    }
    pub(super) fn database_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::DatabaseUnavailable,
            "database service is temporarily unavailable",
        )
        .with_header(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from_static("1"),
        )
    }
    pub(super) fn payload_too_large(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, code, message)
    }
    pub(super) fn with_field(mut self, field: impl Into<Cow<'static, str>>) -> Self {
        self.field = Some(field.into());
        self
    }
    pub(super) fn with_param(mut self, name: &'static str, value: impl Into<Value>) -> Self {
        self.params.insert(name.to_string(), value.into());
        self
    }
    /// A record of an import document failed: the error keeps its code and
    /// params, names the `records` field, and adds the 1-based record number
    /// (`record`) and the record field it named (`record_field`).
    pub(super) fn in_import_record(mut self, index: usize) -> Self {
        let number = index + 1;
        if let Some(field) = self.field.take() {
            self.params
                .insert("record_field".into(), Value::String(field.into_owned()));
        }
        self.params.insert("record".into(), Value::from(number));
        self.message = format!("record {number}: {}", self.message);
        self.with_field("records")
    }
    /// A required precondition header is absent (428); `header` names it.
    pub(super) fn precondition_required(header: &'static str, message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::PRECONDITION_REQUIRED,
            ErrorCode::PreconditionRequired,
            message,
        )
        .with_param("header", header)
    }
    pub(super) fn confirmation_required(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::PRECONDITION_REQUIRED,
            ErrorCode::ConfirmationRequired,
            message,
        )
        .with_field("confirm")
    }
    pub(super) fn confirmation_mismatch(message: impl Into<String>) -> Self {
        Self::bad_request_field(ErrorCode::ConfirmationMismatch, "confirm", message)
    }
    pub(super) fn if_match_required() -> Self {
        Self::precondition_required(
            "If-Match",
            "If-Match with the current zone ETag is required",
        )
    }
    pub(super) fn precondition_failed(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(StatusCode::PRECONDITION_FAILED, code, message)
    }
    pub(super) fn stale_etag() -> Self {
        Self::precondition_failed(
            ErrorCode::PreconditionFailed,
            "zone ETag is stale; read the zone again before retrying",
        )
        .with_param("header", "If-Match")
    }
    /// A number outside `min..=max`; the bounds are params so a client can
    /// state them in its own language.
    pub(super) fn out_of_range(min: i64, max: i64, message: impl Into<String>) -> Self {
        Self::bad_request(ErrorCode::ValueOutOfRange, message)
            .with_param("min", min)
            .with_param("max", max)
    }
    /// An operation failed on the server. The client sees only `internal`;
    /// the log records the request ID and a coarse cause (for a database
    /// error, its kind and SQLSTATE), never the SQL, the database message,
    /// a connection string or the error text.
    pub(super) fn internal<E: std::fmt::Display + 'static>(error: E) -> Self {
        let request_id = request_id::current();
        tracing::error!(
            request_id = %request_id,
            cause = %internal_cause(&error),
            "DNS management API operation failed"
        );
        if let Some(sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed) =
            (&error as &dyn std::any::Any).downcast_ref::<sqlx::Error>()
        {
            return Self::database_unavailable();
        }
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::Internal,
            "internal server error",
        )
    }
}

/// A cause for the server log that carries no SQL, no database message and
/// no connection details: the sqlx error kind and, for a database error, its
/// SQLSTATE code.
pub(super) fn internal_cause(error: &dyn std::any::Any) -> String {
    if let Some(error) = error.downcast_ref::<sqlx::Error>() {
        return match error {
            sqlx::Error::Database(database) => format!(
                "database error sqlstate={}",
                database.code().as_deref().unwrap_or("none")
            ),
            sqlx::Error::PoolTimedOut => "database pool timed out".into(),
            sqlx::Error::PoolClosed => "database pool closed".into(),
            sqlx::Error::Io(_) => "database I/O error".into(),
            sqlx::Error::Tls(_) => "database TLS error".into(),
            sqlx::Error::Protocol(_) => "database protocol error".into(),
            sqlx::Error::RowNotFound => "database row not found".into(),
            sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => {
                "database value decode error".into()
            }
            _ => "database error".into(),
        };
    }
    if error.is::<serde_json::Error>() {
        return "serialization error".into();
    }
    "server invariant violated".into()
}

/// Redact credential patterns (URLs with `user:pass@`, `password=...`, `token=...`,
/// `Bearer ...`) before logging server-side internal error details (`SEC-006`).
#[allow(dead_code)]
pub(super) fn redact_error_detail(raw: &str) -> String {
    const MAX_LEN: usize = 512;
    let mut sanitized = String::with_capacity(raw.len().min(MAX_LEN));
    for ch in raw.chars() {
        if ch == '\n' || ch == '\r' {
            sanitized.push(' ');
        } else {
            sanitized.push(ch);
        }
    }
    // Redact `scheme://user:pass@host` credentials.
    let mut out = String::with_capacity(sanitized.len());
    let mut rest = sanitized.as_str();
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let authority_end = rest.find(['/', ' ', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[authority_end..];
    }
    out.push_str(rest);

    // Redact `Bearer <secret>` and `password=<secret>` / `token=<secret>` tokens.
    let redacted_words: Vec<String> = out
        .split_whitespace()
        .scan(false, |redact_next, token| {
            if *redact_next {
                *redact_next = false;
                return Some("[REDACTED]".to_string());
            }
            if token.eq_ignore_ascii_case("bearer") {
                *redact_next = true;
                return Some("Bearer".to_string());
            }
            let lower = token.to_ascii_lowercase();
            for key in ["password=", "passwd=", "token=", "secret="] {
                if let Some(pos) = lower.find(key) {
                    let prefix = &token[..pos + key.len()];
                    return Some(format!("{prefix}[REDACTED]"));
                }
            }
            Some(token.to_string())
        })
        .collect();
    let joined = redacted_words.join(" ");
    if joined.len() > MAX_LEN {
        let mut cut = MAX_LEN;
        while !joined.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &joined[..cut])
    } else {
        joined
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let request_id = request_id::current();
        tracing::debug!(
            request_id = %request_id,
            status = self.status.as_u16(),
            code = self.code.as_str(),
            "DNS management API request rejected"
        );
        let mut response = (
            self.status,
            Json(ErrorBody {
                error: self.message,
                code: self.code,
                field: self.field,
                params: self.params,
                request_id,
            }),
        )
            .into_response();
        if let Some(headers) = self.headers {
            response.headers_mut().extend(*headers);
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiError, ErrorBody, ErrorCode, redact_error_detail};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::Map;

    #[test]
    fn redact_error_detail_strips_urls_passwords_and_bearer_tokens() {
        // Assembled at runtime so the source never holds a URL with inline credentials.
        let url = ["postgres://rdns", "super-secret-pw@db.internal:5432/rdns"].join(":");
        let raw =
            format!("failed connecting to {url} with password=rawpass and Bearer tok_1234567890");
        let redacted = redact_error_detail(&raw);
        for secret in ["super-secret-pw", "rawpass", "tok_1234567890"] {
            assert!(
                !redacted.contains(secret),
                "secret {secret} leaked in redacted error: {redacted}"
            );
        }
        assert!(redacted.contains("db.internal:5432/rdns"));
    }

    #[tokio::test]
    async fn internal_error_omits_detail_from_http_response_body() {
        let response =
            ApiError::internal("postgres://user:secret@host/db relation zones_secret_123")
                .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(!text.contains("secret"));
        assert!(!text.contains("zones_secret_123"));
        let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["error"], "internal server error");
        assert_eq!(parsed["code"], "internal");
        assert!(parsed["request_id"].as_str().is_some());
    }

    #[test]
    fn omits_field_and_params_for_general_api_errors() {
        let value = serde_json::to_value(ErrorBody {
            error: "unauthorized".into(),
            code: ErrorCode::Unauthorized,
            field: None,
            params: Map::new(),
            request_id: "abc".into(),
        })
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "error": "unauthorized", "code": "unauthorized", "request_id": "abc" })
        );
    }

    #[test]
    fn includes_field_and_params_for_input_validation_errors() {
        let mut params = Map::new();
        params.insert("detail".into(), "bad address".into());
        let value = serde_json::to_value(ErrorBody {
            error: "invalid RDATA".into(),
            code: ErrorCode::InvalidRdata,
            field: Some("rdata".into()),
            params,
            request_id: "abc".into(),
        })
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "error": "invalid RDATA",
                "code": "invalid_rdata",
                "field": "rdata",
                "params": { "detail": "bad address" },
                "request_id": "abc"
            })
        );
    }

    #[test]
    fn an_import_record_error_keeps_its_code_and_names_the_record() {
        let error = super::ApiError::bad_request_field(
            ErrorCode::InvalidRdata,
            "rdata",
            "invalid RDATA: bad address",
        )
        .with_param("detail", "bad address")
        .in_import_record(2);
        assert_eq!(error.code(), ErrorCode::InvalidRdata);
        assert_eq!(error.field(), Some("records"));
        assert_eq!(error.param("record"), Some(&serde_json::json!(3)));
        assert_eq!(
            error.param("record_field"),
            Some(&serde_json::json!("rdata"))
        );
        assert_eq!(
            error.param("detail"),
            Some(&serde_json::json!("bad address"))
        );
    }

    #[test]
    fn codes_are_unique_lower_snake_case() {
        let mut seen = std::collections::BTreeSet::new();
        for code in ErrorCode::ALL {
            let text = code.as_str();
            assert!(
                !text.is_empty()
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
                    && !text.starts_with('_')
                    && !text.ends_with('_'),
                "{text} is not lower_snake_case"
            );
            assert!(seen.insert(text), "{text} is defined twice");
        }
    }

    /// docs/api.md lists every code in one table, and only these codes, in
    /// the order `ErrorCode` defines them.
    #[test]
    fn the_documented_code_table_is_exactly_the_error_code_set() {
        let docs = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/api.md"),
        )
        .unwrap();
        let table = docs
            .split("<!-- error-codes:start -->")
            .nth(1)
            .and_then(|rest| rest.split("<!-- error-codes:end -->").next())
            .expect("docs/api.md marks the error code table");
        let documented: Vec<&str> = table
            .lines()
            .filter_map(|line| line.strip_prefix("| `"))
            .filter_map(|line| line.split('`').next())
            .collect();
        let defined: Vec<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
        assert_eq!(documented, defined);
    }

    #[test]
    fn database_unavailable_has_retry_after_header() {
        use axum::http::StatusCode;
        let err = super::ApiError::database_unavailable();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.code(), ErrorCode::DatabaseUnavailable);
        assert_eq!(
            err.headers()
                .and_then(|h| h.get(axum::http::header::RETRY_AFTER))
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }
}
