use super::error::{ApiError, ErrorCode};
use super::models::CreateRecord;
use crate::auth::database::{canonical_rtype_name, parse_rclass, parse_rdata_str, parse_rtype};
use crate::auth::zone::ZoneRecordError;
use crate::protocol::character_string::{
    format_character_strings, parse_management_strings, parse_stored_strings,
};
use crate::protocol::name::{DnsName, NameError};
use crate::protocol::presentation::format_rdata;
use crate::protocol::rdata::validate_rfc9461_dns_svcb;
use crate::protocol::record::{RecordClass, RecordType};

pub(super) fn validate_record(
    mut input: CreateRecord,
    zone: &str,
) -> Result<CreateRecord, ApiError> {
    input.name =
        canonical_dns_name(&input.name, false).map_err(|error| error.with_field("name"))?;
    let zone_name = DnsName::from_str(zone).map_err(name_error)?;
    let record_name =
        DnsName::from_str(&input.name).map_err(|error| name_error(error).with_field("name"))?;
    let labels = zone_name.labels();
    let name_labels = record_name.labels();
    if name_labels.len() < labels.len()
        || &name_labels[name_labels.len() - labels.len()..] != labels
    {
        return Err(ApiError::bad_request_field(
            ErrorCode::NameOutsideZone,
            "name",
            "record owner must be inside the selected zone",
        ));
    }
    let rtype = parse_rtype(&input.rtype).map_err(|e| {
        ApiError::bad_request_field(ErrorCode::InvalidRecordType, "rtype", e.to_string())
    })?;
    if !rtype.is_zone_data_type() {
        return Err(ApiError::bad_request_field(
            ErrorCode::RecordTypeNotStorable,
            "rtype",
            "query, meta, and reserved RRTYPE codes cannot be stored as zone data",
        ));
    }
    if !matches!(
        rtype,
        RecordType::A
            | RecordType::AAAA
            | RecordType::NS
            | RecordType::CNAME
            | RecordType::PTR
            | RecordType::MX
            | RecordType::AFSDB
            | RecordType::X25
            | RecordType::ISDN
            | RecordType::RT
            | RecordType::TXT
            | RecordType::HINFO
            | RecordType::SRV
            | RecordType::DNAME
            | RecordType::CAA
            | RecordType::DS
            | RecordType::DNSKEY
            | RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::SVCB
            | RecordType::HTTPS
            | RecordType::Unknown(_)
    ) {
        return Err(ApiError::bad_request_field(
            ErrorCode::RecordTypeNotSupported,
            "rtype",
            "record type is not supported by the PostgreSQL backend",
        ));
    }
    input.rtype = canonical_rtype_name(rtype);
    let rclass = parse_rclass(&input.rclass).map_err(|e| {
        ApiError::bad_request_field(ErrorCode::InvalidRecordClass, "rclass", e.to_string())
    })?;
    if rclass != RecordClass::IN {
        return Err(ApiError::bad_request_field(
            ErrorCode::RecordClassNotSupported,
            "rclass",
            "B0 authoritative zones support class IN only",
        ));
    }
    input.rclass = "IN".to_string();
    if input.ttl < 0 {
        return Err(
            ApiError::out_of_range(0, i64::from(i32::MAX), "TTL cannot be negative")
                .with_field("ttl"),
        );
    }
    // RFC 3597 §5: `\# length hex` for a type this server knows is that
    // type's RDATA. The API keeps accepting it and stores the type's own
    // presentation form, so the row reads like any other record of the type
    // and passes the same checks below (fully qualified targets, TXT
    // canonical strings). Types without a typed form stay in generic form.
    if input.rdata.trim_start().starts_with("\\#") {
        let parsed = parse_rdata_str(rtype, &input.rdata)
            .map_err(|error| invalid_rdata(format!("invalid RDATA: {error}"), error))?;
        if let Some(presentation) = format_rdata(&parsed) {
            input.rdata = presentation;
        }
    }
    let target = match rtype {
        RecordType::NS | RecordType::CNAME | RecordType::PTR => Some(input.rdata.trim()),
        RecordType::DNAME if !input.rdata.trim_start().starts_with("\\#") => {
            Some(input.rdata.trim())
        }
        RecordType::Unknown(17) if !input.rdata.trim_start().starts_with("\\#") => {
            if input.rdata.split_whitespace().count() != 2 {
                let message = "RP requires exactly mailbox and TXT domain names";
                return Err(invalid_rdata(message, message));
            }
            None
        }
        RecordType::MX | RecordType::AFSDB | RecordType::RT => {
            input.rdata.split_whitespace().nth(1)
        }
        RecordType::Unknown(35) if !input.rdata.trim_start().starts_with("\\#") => {
            input.rdata.split_whitespace().last()
        }
        RecordType::SRV => input.rdata.split_whitespace().nth(3),
        RecordType::SVCB | RecordType::HTTPS => input.rdata.split_whitespace().nth(1),
        _ => None,
    };
    if rtype == RecordType::Unknown(17) && !input.rdata.trim_start().starts_with("\\#") {
        for target in input.rdata.split_whitespace() {
            if !has_unescaped_trailing_dot(target) {
                return Err(ApiError::bad_request_field(
                    ErrorCode::FqdnRequired,
                    "rdata",
                    "RP mailbox and TXT domain names must be fully qualified with a trailing dot",
                ));
            }
        }
    }
    if target.is_some_and(|target| !has_unescaped_trailing_dot(target)) {
        return Err(ApiError::bad_request_field(
            ErrorCode::FqdnRequired,
            "rdata",
            "domain-name RDATA targets must be fully qualified with a trailing dot",
        ));
    }
    if rtype == RecordType::TXT && !input.rdata.trim_start().starts_with("\\#") {
        // RFC 1035 §3.3.14: one or more character-strings. The API accepts
        // quoted strings (or one unquoted word) and stores the canonical form.
        let strings = parse_management_strings(&input.rdata)
            .map_err(|error| invalid_rdata(format!("invalid TXT RDATA: {error}"), error))?;
        input.rdata = format_character_strings(&strings);
    }
    let parsed_rdata = parse_rdata_str(rtype, &input.rdata)
        .map_err(|error| invalid_rdata(format!("invalid RDATA: {error}"), error))?;
    crate::auth::zone_parser::validate_new_rdata(rtype, &parsed_rdata)
        .map_err(|error| invalid_rdata(format!("invalid RDATA: {error}"), error))?;
    // The digits may come in quotes, as BIND writes them; store one form.
    if rtype == RecordType::X25
        && let Some(presentation) = format_rdata(&parsed_rdata)
    {
        input.rdata = presentation;
    }
    validate_rfc9461_dns_svcb(&record_name, rtype, &parsed_rdata)
        .map_err(|error| invalid_rdata(format!("invalid RDATA: {error}"), error))?;
    Ok(input)
}

/// Present stored RDATA in the form the API writes today. TXT rows stored
/// before the API canonicalized them (for example unquoted text) are shown in
/// the canonical quoted form of the strings the server actually serves, so a
/// client can send the value back unchanged. Other types and unreadable rows
/// are returned as stored.
pub(super) fn present_stored_rdata(rtype: &str, rdata: String) -> String {
    if !rtype.eq_ignore_ascii_case("TXT") || rdata.trim_start().starts_with("\\#") {
        return rdata;
    }
    match parse_stored_strings(&rdata) {
        Ok(strings) => format_character_strings(&strings),
        Err(_) => rdata,
    }
}

pub(super) fn canonical_rdata_wire(rtype: &str, rdata: &str) -> Result<Vec<u8>, ApiError> {
    let rtype = parse_rtype(rtype).map_err(|error| {
        ApiError::bad_request_field(ErrorCode::InvalidRecordType, "rtype", error.to_string())
    })?;
    let parsed = parse_rdata_str(rtype, rdata)
        .map_err(|error| invalid_rdata(format!("invalid RDATA: {error}"), error))?;
    let mut wire = Vec::new();
    parsed
        .try_encode_canonical(&mut wire)
        .map_err(|error| invalid_rdata(format!("invalid RDATA: {error}"), error))?;
    Ok(wire)
}

fn has_unescaped_trailing_dot(name: &str) -> bool {
    if !name.ends_with('.') {
        return false;
    }
    let backslashes = name[..name.len() - 1]
        .bytes()
        .rev()
        .take_while(|&b| b == b'\\')
        .count();
    backslashes.is_multiple_of(2)
}

pub(super) fn canonical_dns_name(value: &str, allow_root: bool) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty() || value == "." {
        if allow_root {
            return Ok(".".into());
        }
        return Err(ApiError::bad_request(
            ErrorCode::RootNameNotAllowed,
            "root name is not allowed here",
        ));
    }
    let normalized =
        crate::protocol::idna_profile::normalize_dns_name_idna(value).map_err(|err| match err {
            crate::protocol::idna_profile::IdnaError::EmptyLabel => ApiError::bad_request(
                ErrorCode::DnsNameEmptyLabel,
                "domain name contains an empty label",
            ),
            crate::protocol::idna_profile::IdnaError::LabelTooLong { label, .. } => {
                ApiError::bad_request(
                    ErrorCode::DnsLabelTooLong,
                    format!("DNS label '{label}' exceeds 63 octets"),
                )
                .with_param("label", label)
                .with_param("max", 63)
            }
            crate::protocol::idna_profile::IdnaError::NameTooLong { .. } => {
                ApiError::bad_request(ErrorCode::DnsNameTooLong, "DNS name exceeds 255 octets")
                    .with_param("max", 255)
            }
            crate::protocol::idna_profile::IdnaError::LeadingOrTrailingHyphen { label } => {
                ApiError::bad_request(
                    ErrorCode::DnsLabelHyphen,
                    format!("DNS label '{label}' cannot begin or end with a hyphen"),
                )
                .with_param("label", label)
            }
            crate::protocol::idna_profile::IdnaError::InvalidLabel { label, reason } => {
                ApiError::bad_request(
                    ErrorCode::InvalidDnsLabel,
                    format!("invalid DNS label '{label}': {reason}"),
                )
                .with_param("label", label)
            }
        })?;
    let name = DnsName::from_str(&normalized).map_err(name_error)?;
    Ok(name.to_dotted())
}

pub(super) fn validate_soa(
    serial: &i64,
    refresh: &i64,
    retry: &i64,
    expire: &i64,
    minimum: &i64,
    ttl: &i32,
) -> Result<(), ApiError> {
    validate_serial(*serial)?;
    for value in [refresh, retry, expire, minimum] {
        validate_soa_timer(*value)?;
    }
    validate_soa_ttl(*ttl)
}
pub(super) fn validate_soa_timer(value: i64) -> Result<(), ApiError> {
    if !(0..=u32::MAX as i64).contains(&value) {
        return Err(ApiError::out_of_range(
            0,
            i64::from(u32::MAX),
            "SOA timer must fit in an unsigned 32-bit integer",
        ));
    }
    Ok(())
}
pub(super) fn validate_soa_ttl(value: i32) -> Result<(), ApiError> {
    if !(0..=i32::MAX).contains(&value) {
        return Err(ApiError::out_of_range(
            0,
            i64::from(i32::MAX),
            "SOA TTL must be between 0 and 2147483647 per RFC 2181",
        ));
    }
    Ok(())
}
pub(super) fn validate_serial(value: i64) -> Result<(), ApiError> {
    if !(0..=u32::MAX as i64).contains(&value) {
        return Err(ApiError::out_of_range(
            0,
            i64::from(u32::MAX),
            "SOA serial must fit in an unsigned 32-bit integer",
        ));
    }
    Ok(())
}

pub(super) fn next_serial(value: i64) -> Result<i64, ApiError> {
    validate_serial(value)?;
    Ok(i64::from((value as u32).wrapping_add(1)))
}

pub(super) fn serial_is_newer(candidate: i64, current: i64) -> Result<bool, ApiError> {
    validate_serial(candidate)?;
    validate_serial(current)?;
    let distance = (candidate as u32).wrapping_sub(current as u32);
    Ok(distance != 0 && distance < 0x8000_0000)
}

pub(super) fn plan_soa_serial(
    current: i64,
    requested: Option<i64>,
    soa_fields_changed: bool,
) -> Result<i64, ApiError> {
    validate_serial(current).map_err(|_| ApiError::internal("stored SOA serial is invalid"))?;
    match requested {
        Some(candidate) => {
            validate_serial(candidate)?;
            if candidate == current {
                if soa_fields_changed {
                    return Err(ApiError::bad_request_field(
                        ErrorCode::SoaSerialNotNewer,
                        "soa_serial",
                        "SOA changes require a newer RFC 1982 serial",
                    ));
                }
                Ok(current)
            } else if serial_is_newer(candidate, current)? {
                Ok(candidate)
            } else {
                Err(ApiError::bad_request_field(
                    ErrorCode::SoaSerialNotNewer,
                    "soa_serial",
                    "SOA serial must be newer under RFC 1982 serial arithmetic",
                ))
            }
        }
        None if soa_fields_changed => next_serial(current),
        None => Ok(current),
    }
}
/// A unique violation is the conflict `code` names; any other database error
/// is internal.
pub(super) fn map_write_error(
    code: ErrorCode,
    message: &'static str,
) -> impl Fn(sqlx::Error) -> ApiError {
    move |error| {
        if let sqlx::Error::Database(db) = &error
            && db.code().as_deref() == Some("23505")
        {
            return ApiError::conflict(code, message);
        }
        ApiError::internal(error)
    }
}

/// A DNS name that does not parse; the code says why, and a length limit is
/// a param.
pub(super) fn name_error(error: NameError) -> ApiError {
    let message = error.to_string();
    match error {
        NameError::LabelTooLong(_) => {
            ApiError::bad_request(ErrorCode::DnsLabelTooLong, message).with_param("max", 63)
        }
        NameError::NameTooLong(_) => {
            ApiError::bad_request(ErrorCode::DnsNameTooLong, message).with_param("max", 255)
        }
        NameError::EmptyLabel => ApiError::bad_request(ErrorCode::DnsNameEmptyLabel, message),
        _ => ApiError::bad_request(ErrorCode::InvalidDnsName, message),
    }
}

/// A record the zone model refuses. Conflicts with other active data are
/// 409; the rest describe the record itself and are 400.
pub(super) fn zone_record_error(error: ZoneRecordError) -> ApiError {
    let message = error.to_string();
    match error {
        ZoneRecordError::SrvTargetAlias => {
            ApiError::conflict(ErrorCode::SrvTargetAlias, message).with_field("rdata")
        }
        ZoneRecordError::SrvTargetMissingAddress => {
            ApiError::conflict(ErrorCode::SrvTargetMissingAddress, message).with_field("rdata")
        }
        ZoneRecordError::OwnerOutsideZone => {
            ApiError::bad_request_field(ErrorCode::NameOutsideZone, "name", message)
        }
        ZoneRecordError::ClassMismatch => {
            ApiError::bad_request_field(ErrorCode::RecordClassNotSupported, "rclass", message)
        }
        ZoneRecordError::SoaManagedByZone => {
            ApiError::bad_request_field(ErrorCode::RecordTypeNotStorable, "rtype", message)
        }
        ZoneRecordError::TtlMismatch => {
            ApiError::bad_request_field(ErrorCode::RrsetTtlMismatch, "ttl", message)
        }
        ZoneRecordError::DuplicateRdata => {
            ApiError::bad_request_field(ErrorCode::DuplicateRecord, "rdata", message)
        }
        ZoneRecordError::ZoneLimit => {
            ApiError::payload_too_large(ErrorCode::ImportTooManyRecords, message)
                .with_param("max", crate::auth::zone::MAX_RECORDS_PER_ZONE)
        }
        ZoneRecordError::RrsetLimit => {
            ApiError::bad_request(ErrorCode::ImportRrsetTooLarge, message)
                .with_param("max", crate::auth::zone::MAX_RECORDS_PER_RRSET)
        }
        ZoneRecordError::InvalidDnsSvcbMapping => invalid_rdata(message.clone(), message),
        ZoneRecordError::DataBelowDname
        | ZoneRecordError::MultipleDname
        | ZoneRecordError::NonApexNsAndDname
        | ZoneRecordError::WildcardDname => {
            ApiError::conflict_field(ErrorCode::DnameConflict, "name", message)
        }
        ZoneRecordError::CnameAndDname
        | ZoneRecordError::CnameAndOtherData
        | ZoneRecordError::MultipleCname => {
            ApiError::conflict_field(ErrorCode::CnameConflict, "name", message)
        }
        ZoneRecordError::MissingApexNs => {
            ApiError::conflict(ErrorCode::ZoneRequiresApexNs, message)
        }
    }
}

/// RDATA that does not parse for its type. The parser's diagnostic is
/// protocol text, not translated: it is the `detail` param, so a client can
/// show a message of its own and quote the diagnostic.
pub(super) fn invalid_rdata(message: impl Into<String>, detail: impl ToString) -> ApiError {
    ApiError::bad_request_field(ErrorCode::InvalidRdata, "rdata", message)
        .with_param("detail", detail.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[test]
    fn zone_model_refusals_map_to_codes_and_limits_are_params() {
        use axum::http::StatusCode;
        let rrset = zone_record_error(ZoneRecordError::RrsetLimit);
        assert_eq!(rrset.code(), ErrorCode::ImportRrsetTooLarge);
        assert_eq!(rrset.param("max"), Some(&serde_json::json!(1_000)));
        let zone = zone_record_error(ZoneRecordError::ZoneLimit);
        assert_eq!(zone.code(), ErrorCode::ImportTooManyRecords);
        assert_eq!(zone.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(zone.param("max"), Some(&serde_json::json!(1_000_000)));
        for (error, code, status) in [
            (
                ZoneRecordError::SrvTargetAlias,
                ErrorCode::SrvTargetAlias,
                StatusCode::CONFLICT,
            ),
            (
                ZoneRecordError::SrvTargetMissingAddress,
                ErrorCode::SrvTargetMissingAddress,
                StatusCode::CONFLICT,
            ),
            (
                ZoneRecordError::TtlMismatch,
                ErrorCode::RrsetTtlMismatch,
                StatusCode::BAD_REQUEST,
            ),
            (
                ZoneRecordError::DuplicateRdata,
                ErrorCode::DuplicateRecord,
                StatusCode::BAD_REQUEST,
            ),
            (
                ZoneRecordError::InvalidDnsSvcbMapping,
                ErrorCode::InvalidRdata,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let mapped = zone_record_error(error);
            assert_eq!((mapped.code(), mapped.status), (code, status));
        }
    }

    #[test]
    fn canonicalizes_and_rejects_names_outside_dns_label_rules() {
        assert_eq!(
            canonical_dns_name("WWW.Example.COM.", false).unwrap(),
            "www.example.com."
        );
        assert_eq!(canonical_dns_name(".", true).unwrap(), ".");
        assert!(canonical_dns_name("bad name.example", false).is_err());
        assert!(canonical_dns_name("xn--bad-.example", false).is_err());
        assert_eq!(
            canonical_dns_name("0/25.2.0.192.in-addr.arpa", false).unwrap(),
            "0/25.2.0.192.in-addr.arpa."
        );
    }

    #[test]
    fn validates_record_rdata_and_zone_scope() {
        let valid = CreateRecord {
            name: "www.example.com".into(),
            rtype: "A".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: "192.0.2.1".into(),
            active: true,
        };
        assert!(validate_record(valid, "example.com.").is_ok());
        let out_of_zone = CreateRecord {
            name: "www.other.test".into(),
            rtype: "A".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: "192.0.2.1".into(),
            active: true,
        };
        assert!(validate_record(out_of_zone, "example.com.").is_err());
        let bad_rdata = CreateRecord {
            name: "www.example.com".into(),
            rtype: "A".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: "not-an-ip".into(),
            active: true,
        };
        assert!(validate_record(bad_rdata, "example.com.").is_err());

        let afsdb = CreateRecord {
            name: "afs.example.com".into(),
            rtype: "AFSDB".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: "1 bigbird.toaster.com.".into(),
            active: true,
        };
        assert!(validate_record(afsdb, "example.com.").is_ok());

        for invalid in [
            "1 bigbird.toaster.com. extra",
            "65536 bigbird.toaster.com.",
            "1 relative",
        ] {
            let afsdb = CreateRecord {
                name: "afs.example.com".into(),
                rtype: "AFSDB".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: invalid.into(),
                active: true,
            };
            assert!(validate_record(afsdb, "example.com.").is_err(), "{invalid}");
        }

        for (address, valid) in [
            ("311061700956", true),
            ("\"311061700956\"", true),
            ("123", false),
            ("12a4", false),
            ("\"3110\" \"6170\"", false),
        ] {
            let x25 = CreateRecord {
                name: "x25.example.com".into(),
                rtype: "X25".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: address.into(),
                active: true,
            };
            let stored = validate_record(x25, "example.com.").map(|record| record.rdata);
            assert_eq!(
                stored.ok().as_deref(),
                valid.then_some("311061700956"),
                "{address}"
            );
        }

        let rt = CreateRecord {
            name: "route.example.com".into(),
            rtype: "RT".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: "2 relay.example.net.".into(),
            active: true,
        };
        assert!(validate_record(rt, "example.com.").is_ok());
        for rdata in [
            "65536 relay.example.net.",
            "2 relay.example.net. extra",
            "2 relay",
        ] {
            let invalid = CreateRecord {
                name: "route.example.com".into(),
                rtype: "RT".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: rdata.into(),
                active: true,
            };
            assert!(validate_record(invalid, "example.com.").is_err(), "{rdata}");
        }
    }

    #[test]
    fn rejects_soa_as_an_ordinary_record() {
        let error = validate_record(
            CreateRecord {
                name: "example.com.".into(),
                rtype: "SOA".into(),
                rclass: "IN".into(),
                ttl: 3600,
                rdata: "ns.example.com. hostmaster.example.com. 1 3600 900 604800 300".into(),
                active: true,
            },
            "example.com.",
        )
        .expect_err("SOA is a zone property and must not be writable as an ordinary record");
        assert_eq!(
            error.into_response().status(),
            axum::http::StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn rejects_soa_written_as_generic_type6() {
        let error = validate_record(
            CreateRecord {
                name: "example.com.".into(),
                rtype: "TYPE6".into(),
                rclass: "IN".into(),
                ttl: 3600,
                rdata: "\\# 0".into(),
                active: true,
            },
            "example.com.",
        )
        .expect_err("RFC 3597 TYPE6 is SOA and must not bypass the zone-property rule");
        assert_eq!(
            error.into_response().status(),
            axum::http::StatusCode::BAD_REQUEST
        );
    }

    fn generic(data: &[u8]) -> String {
        if data.is_empty() {
            return "\\# 0".into();
        }
        let hex: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("\\# {} {hex}", data.len())
    }

    #[test]
    fn every_record_type_in_generic_form_goes_through_the_api_without_panicking() {
        // WIRE-A-1: the management API and the PostgreSQL loader read the
        // same `\#` text; no type code and no payload may panic either.
        for code in crate::protocol::rdata::generic_type_codes() {
            for data in crate::protocol::rdata::generic_payloads(u64::from(code) + 7) {
                let rdata = generic(&data);
                let input = CreateRecord {
                    name: "x.example.com.".into(),
                    rtype: format!("TYPE{code}"),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: rdata.clone(),
                    active: true,
                };
                if let Ok(stored) = validate_record(input, "example.com.") {
                    // What the API stores must load again.
                    let rtype = parse_rtype(&stored.rtype).unwrap();
                    assert!(
                        parse_rdata_str(rtype, &stored.rdata).is_ok(),
                        "TYPE{code} {rdata} stored as {}",
                        stored.rdata
                    );
                }
                let _ = parse_rdata_str(RecordType::from(code), &rdata);
            }
        }
    }

    #[test]
    fn api_stores_a_known_type_given_in_generic_form_in_its_own_presentation_form() {
        // RFC 3597 §5 decision: the API keeps accepting `\#` for a known
        // type and stores the type's presentation form, which the loader
        // reads back to the same RDATA.
        for (rtype, rdata) in crate::protocol::rdata::typed_rdata_samples() {
            if rtype == RecordType::SOA {
                continue; // the zone's SOA is not an ordinary record
            }
            let mut wire = Vec::new();
            rdata.encode(&mut wire);
            let stored = validate_record(
                CreateRecord {
                    name: "x.example.com.".into(),
                    rtype: format!("TYPE{}", u16::from(rtype)),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: generic(&wire),
                    active: true,
                },
                "example.com.",
            )
            .unwrap_or_else(|error| panic!("{rtype}: {error:?}"));
            assert!(
                !stored.rdata.starts_with("\\#"),
                "{rtype}: {}",
                stored.rdata
            );
            assert_eq!(
                parse_rdata_str(rtype, &stored.rdata).unwrap(),
                rdata,
                "{rtype}: {}",
                stored.rdata
            );
        }
        // Opaque types keep the generic form.
        let stored = validate_record(
            CreateRecord {
                name: "x.example.com.".into(),
                rtype: "TYPE65400".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "\\# 3 010203".into(),
                active: true,
            },
            "example.com.",
        )
        .unwrap();
        assert_eq!(stored.rdata, "\\# 3 010203");
        // A CNAME in generic form becomes its target, so the FQDN rule and
        // CNAME chasing see a name, not hex.
        let stored = validate_record(
            CreateRecord {
                name: "www.example.com.".into(),
                rtype: "CNAME".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "\\# 15 0174076578616d706c6503636f6d00".into(),
                active: true,
            },
            "example.com.",
        )
        .unwrap();
        assert_eq!(stored.rdata, "t.example.com.");
    }

    #[test]
    fn txt_api_validation_rejects_a_single_character_string_over_255_octets() {
        let rdata = format!("\"{}\"", "x".repeat(256));
        let input = CreateRecord {
            name: "www.example.com".into(),
            rtype: "TXT".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata,
            active: true,
        };
        assert!(validate_record(input, "example.com.").is_err());
        assert!(canonical_rdata_wire("TXT", &format!("\"{}\"", "x".repeat(256))).is_err());
    }

    fn txt_record(rdata: &str) -> CreateRecord {
        CreateRecord {
            name: "txt.example.com".into(),
            rtype: "txt".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: rdata.into(),
            active: true,
        }
    }

    fn txt_wire(strings: &[&[u8]]) -> Vec<u8> {
        strings
            .iter()
            .flat_map(|string| std::iter::once(string.len() as u8).chain(string.iter().copied()))
            .collect()
    }

    #[test]
    fn txt_api_stores_canonical_multi_string_text_and_round_trips_its_wire() {
        let first = format!("v=DKIM1; k=rsa; p={}", "M".repeat(237));
        let second = "Q".repeat(45);
        assert_eq!(first.len(), 255);
        for (input, canonical, wire) in [
            (
                "\"v=spf1 mx -all\"".to_string(),
                "\"v=spf1 mx -all\"".to_string(),
                txt_wire(&[b"v=spf1 mx -all"]),
            ),
            (
                "verification=value".to_string(),
                "\"verification=value\"".to_string(),
                txt_wire(&[b"verification=value"]),
            ),
            (
                "\"a\"   \"b\"".to_string(),
                "\"a\" \"b\"".to_string(),
                txt_wire(&[b"a", b"b"]),
            ),
            (
                "\"say \\\"hi\\\"\" \"back\\\\slash\" \"\\065\\009\"".to_string(),
                "\"say \\\"hi\\\"\" \"back\\\\slash\" \"A\\009\"".to_string(),
                txt_wire(&[b"say \"hi\"", b"back\\slash", b"A\t"]),
            ),
            (
                format!("\"{first}\" \"{second}\""),
                format!("\"{first}\" \"{second}\""),
                txt_wire(&[first.as_bytes(), second.as_bytes()]),
            ),
            ("\"\" \"\"".to_string(), "\"\" \"\"".to_string(), vec![0, 0]),
        ] {
            let accepted = validate_record(txt_record(&input), "example.com.")
                .unwrap_or_else(|error| panic!("{input}: {error:?}"));
            assert_eq!(accepted.rtype, "TXT");
            assert_eq!(accepted.rdata, canonical, "{input}");
            assert_eq!(canonical_rdata_wire("TXT", &accepted.rdata).unwrap(), wire);
            // Writing the canonical text again is a no-op.
            let again = validate_record(txt_record(&canonical), "example.com.").unwrap();
            assert_eq!(again.rdata, canonical);
        }
    }

    #[test]
    fn txt_api_rejects_text_it_cannot_store_exactly() {
        for invalid in [
            format!("\"{}\"", "x".repeat(256)),
            format!("\"{}\" \"ok\"", "x".repeat(256)),
            "v=spf1 mx -all".to_string(),
            "\"a\" b".to_string(),
            "\"a\"\"b\"".to_string(),
            "\"unterminated".to_string(),
            "\"bad\\256\"".to_string(),
            "\"bad\\12\"".to_string(),
            "plain\\032word".to_string(),
            "".to_string(),
        ] {
            let error = validate_record(txt_record(&invalid), "example.com.")
                .expect_err(&format!("{invalid:?} must be rejected"));
            let error = format!("{error:?}");
            assert!(
                error.contains("field: Some(\"rdata\")"),
                "{invalid}: {error}"
            );
        }
    }

    #[test]
    fn stored_txt_rows_are_presented_in_the_canonical_form_of_their_served_strings() {
        for (stored, presented) in [
            ("\"v=spf1 mx -all\"", "\"v=spf1 mx -all\""),
            ("v=spf1 mx -all", "\"v=spf1 mx -all\""),
            ("verification=value", "\"verification=value\""),
            // The old loader stripped every outer quote, here the closing one.
            ("say \"hi\"", "\"say \\\"hi\""),
            ("", "\"\""),
            ("\"a\" \"b\"", "\"a\" \"b\""),
        ] {
            let shown = present_stored_rdata("TXT", stored.to_string());
            assert_eq!(shown, presented, "{stored:?}");
            // The presented text is accepted back and keeps the served wire.
            let accepted = validate_record(txt_record(&shown), "example.com.").unwrap();
            assert_eq!(
                canonical_rdata_wire("TXT", &accepted.rdata).unwrap(),
                canonical_rdata_wire("TXT", stored).unwrap(),
                "{stored:?}"
            );
        }
        assert_eq!(
            present_stored_rdata("TXT", "\\# 3 616263".into()),
            "\\# 3 616263"
        );
        assert_eq!(present_stored_rdata("A", "192.0.2.1".into()), "192.0.2.1");
    }

    #[test]
    fn txt_zone_file_and_api_paths_produce_identical_wire_for_the_same_text() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let dkim = format!(
            "\"v=DKIM1; k=rsa; p={}\" \"{}\"",
            "M".repeat(237),
            "Q".repeat(45)
        );
        for text in [
            "\"v=spf1 mx -all\"",
            "\"a\" \"b\" \"\"",
            "\"say \\\"hi\\\"\" \"\\065\\009\\255\"",
            "\"città\"",
            dkim.as_str(),
        ] {
            let zone = crate::auth::zone_parser::parse_zone_str(
                &format!(
                    "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 60\n@ NS ns.example.com.\ntxt TXT {text}\n"
                ),
                &origin,
            )
            .unwrap_or_else(|error| panic!("{text}: {error}"));
            let rrset = zone
                .lookup(
                    &DnsName::from_str("txt.example.com.").unwrap(),
                    RecordType::TXT,
                )
                .unwrap();
            let mut zone_wire = Vec::new();
            rrset.records[0].rdata.encode(&mut zone_wire);
            let accepted = validate_record(txt_record(text), "example.com.").unwrap();
            assert_eq!(
                canonical_rdata_wire("TXT", &accepted.rdata).unwrap(),
                zone_wire,
                "{text}"
            );
            assert_eq!(
                canonical_rdata_wire("TXT", text).unwrap(),
                zone_wire,
                "{text}"
            );
        }
    }

    #[test]
    fn validates_caa_records_through_the_management_api_path() {
        let make = |rdata: &str| CreateRecord {
            name: "www.example.com".into(),
            rtype: "CAA".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: rdata.into(),
            active: true,
        };
        assert!(
            validate_record(
                make("128 ISSUE \"ca.example;\\032accounturi=https://ca.example/acct/1\""),
                "example.com."
            )
            .is_ok()
        );
        assert!(
            validate_record(
                make("128 XCUSTOM \"ca.example policy\\032team\""),
                "example.com."
            )
            .is_ok()
        );
        assert!(validate_record(make("0 issue \"ca.example invalid\""), "example.com.").is_err());
        assert!(
            validate_record(make("0 iodef \"ftp://bad.example.com\""), "example.com.").is_err()
        );
        assert!(validate_record(make("1 issue \"ca.example\""), "example.com.").is_err());
        assert!(validate_record(make("0 issue \"unterminated"), "example.com.").is_err());
    }

    #[test]
    fn validates_dnssec_and_rfc3597_records_for_management_api() {
        for (rtype, rdata) in [
            ("DNSKEY", "257 3 15 AQID"),
            (
                "DS",
                "12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
            (
                "RRSIG",
                "A 15 2 300 20240201000000 20240101000000 12345 example.com. AQID",
            ),
            ("TYPE65400", "\\# 3 010203"),
        ] {
            let input = CreateRecord {
                name: "www.example.com".into(),
                rtype: rtype.into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: rdata.into(),
                active: true,
            };
            let result = validate_record(input, "example.com.");
            assert!(result.is_ok(), "{rtype} {rdata}: {:?}", result.err());
        }
    }

    #[test]
    fn managed_records_accept_only_data_rrtype_ranges() {
        for rtype in [
            "TYPE0",
            "TYPE41",
            "TYPE249",
            "TYPE250",
            "TYPE251",
            "TYPE252",
            "TYPE253",
            "TYPE254",
            "TYPE255",
            "TYPE65535",
        ] {
            let input = CreateRecord {
                name: "opaque.example.com".into(),
                rtype: rtype.into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "\\# 0".into(),
                active: true,
            };
            let error = validate_record(input, "example.com.").unwrap_err();
            let error = format!("{error:?}");
            assert!(error.contains("field: Some(\"rtype\")"), "{rtype}: {error}");
            assert!(
                error.contains(
                    "query, meta, and reserved RRTYPE codes cannot be stored as zone data"
                ),
                "{rtype}: {error}"
            );
        }
        for rtype in ["TYPE127", "TYPE256", "TYPE61440", "TYPE65280", "TYPE65534"] {
            let input = CreateRecord {
                name: "opaque.example.com".into(),
                rtype: rtype.into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "\\# 0".into(),
                active: true,
            };
            assert!(validate_record(input, "example.com.").is_ok(), "{rtype}");
        }
    }

    #[test]
    fn validates_svcb_and_https_management_records() {
        for (rtype, rdata) in [
            ("SVCB", "1 . alpn=h2,h3 port=443"),
            ("SVCB", "1 . alpn=h2 dohpath=/dns-query{?dns}"),
            ("SVCB", "1 . dohpath=/q{?name,dns}"),
            ("HTTPS", "1 . alpn=h2,h3 port=443"),
            ("HTTPS", "1 . tls-supported-groups=29,23"),
            ("SVCB", "1 . docpath=dns,query"),
            ("SVCB", "1 . docpath"),
            ("NSEC3PARAM", "1 0 12 a1b2"),
            ("NSEC3", "1 0 0 - 00000000000000000000000000000000 A NS"),
            ("TLSA", "\\# 4 01020304"),
            ("DNAME", "\\# 5 03666f6f00"),
            // order 1, preference 0, three empty strings, replacement ".".
            // (Four octets, order and preference alone, are no NAPTR: RFC
            // 3597 §5 applies the type's rules to the generic form too.)
            ("NAPTR", "\\# 8 0001000000000000"),
            ("DNAME", "target.example.com."),
            ("RP", "hostmaster.example.com. contact.example.com."),
            ("RP", ". ."),
            ("LOC", "42 21 54 N 71 6 18 W -24m 30m 10000m 10m"),
            ("LOC", "42 N 71 W 0m"),
            ("LOC", "42 21 .5 N 71 W +10m .5m"),
            ("CSYNC", "66 3 A NS AAAA"),
            ("CSYNC", "66 3"),
            ("CSYNC", "\\# 6 000000420003"),
            ("NAPTR", "100 10 \"s\" \"SIP+D2U\" \"\" sip.example.com."),
            ("CERT", "PKIX 38696 8 AQIDBA=="),
            ("CERT", "\\# 9 000197280801020304"),
            (
                "CDS",
                "38696 8 2 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            ("CDNSKEY", "257 3 8 AQIDBA=="),
            ("CDS", "0 0 0 0"),
            ("CDNSKEY", "0 3 0 0"),
            ("OPENPGPKEY", "AQIDBA=="),
            ("OPENPGPKEY", "\\# 4 01020304"),
            ("URI", "10 1 \"https://example.com/path\""),
            (
                "URI",
                "\\# 28 000a000168747470733a2f2f6578616d706c652e636f6d2f70617468",
            ),
            (
                "SSHFP",
                "4 2 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                "TLSA",
                "3 1 1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                "SMIMEA",
                "3 1 2 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
        ] {
            let input = CreateRecord {
                name: "www.example.com".into(),
                rtype: rtype.into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: rdata.into(),
                active: true,
            };
            assert!(validate_record(input, "example.com.").is_ok(), "{rtype}");
        }
        for rdata in [
            "hostmaster.example.com. contact",
            "hostmaster.example.com.",
            "hostmaster.example.com. contact.example.com. extra.example.com.",
            "1 . tls-supported-groups=29,29",
            "1 . tls-supported-groups=+29",
            "1 . docpath=,dns",
            "1 . dohpath=/dns-query",
            "1 . dohpath=https://resolver.example/q{?dns}",
            "1 . dohpath=/q{?dns,,name}",
            "1 . dohpath=/q{dns:0}",
            "1 . dohpath=/q#fragment{?dns}",
        ] {
            let input = CreateRecord {
                name: "www.example.com".into(),
                rtype: "HTTPS".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: rdata.into(),
                active: true,
            };
            assert!(validate_record(input, "example.com.").is_err(), "{rdata}");
        }
        let invalid_dname = CreateRecord {
            name: "www.example.com".into(),
            rtype: "DNAME".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: "target.example.net".into(),
            active: true,
        };
        assert!(validate_record(invalid_dname, "example.com.").is_err());
        let invalid_naptr = CreateRecord {
            name: "www.example.com".into(),
            rtype: "NAPTR".into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: "100 10 \"s\" \"SIP+D2U\" \"\" sip.example.com".into(),
            active: true,
        };
        assert!(validate_record(invalid_naptr, "example.com.").is_err());
    }

    #[test]
    fn rfc9461_dns_svcb_requires_dohpath_for_http_alpn_only_at_dns_binding_names() {
        let make = |name: &str, rtype: &str, rdata: &str| CreateRecord {
            name: name.into(),
            rtype: rtype.into(),
            rclass: "IN".into(),
            ttl: 300,
            rdata: rdata.into(),
            active: true,
        };

        assert!(
            validate_record(
                make("_dns.example.com", "SVCB", "1 . alpn=h2"),
                "example.com."
            )
            .is_err()
        );
        assert!(
            validate_record(
                make("_853._dns.example.com", "SVCB", "1 . alpn=h3"),
                "example.com."
            )
            .is_err()
        );
        assert!(
            validate_record(
                make(
                    "_dns.example.com",
                    "SVCB",
                    "1 . alpn=h2 dohpath=/dns-query{?dns}"
                ),
                "example.com."
            )
            .is_ok()
        );
        assert!(
            validate_record(
                make("_dns.example.com", "SVCB", "1 . alpn=dot"),
                "example.com."
            )
            .is_ok()
        );
        assert!(
            validate_record(
                make("_dns.example.com", "SVCB", "0 target.example.com."),
                "example.com."
            )
            .is_ok()
        );
        assert!(
            validate_record(
                make("web.example.com", "SVCB", "1 . alpn=h2"),
                "example.com."
            )
            .is_ok()
        );
        assert!(
            validate_record(
                make("_dns.example.com", "HTTPS", "1 . alpn=h2"),
                "example.com."
            )
            .is_ok()
        );
    }

    #[test]
    fn managed_zone_records_are_internet_class_only() {
        for rclass in ["CH", "HS"] {
            let input = CreateRecord {
                name: "www.example.com".into(),
                rtype: "A".into(),
                rclass: rclass.into(),
                ttl: 300,
                rdata: "192.0.2.1".into(),
                active: true,
            };
            assert!(validate_record(input, "example.com.").is_err());
        }
    }

    /// RFC 4343 §4: the owner is the key of the database, in lowercase; the
    /// names in the RDATA keep the case that the client sent.
    #[test]
    fn api_keeps_the_letter_case_of_rdata_names_and_lowercases_the_owner() {
        for (rtype, rdata) in [
            ("NS", "Ns1.Target.Example."),
            ("CNAME", "WwW.Target.Example."),
            ("MX", "10 MaiL.Target.Example."),
            ("SRV", "1 2 3 SrV.Target.Example."),
            ("RP", "BoX.Example. TxT.Example."),
            ("HTTPS", "1 SvC.Target.Example."),
        ] {
            let input = CreateRecord {
                name: "WwW.Example.COM.".into(),
                rtype: rtype.into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: rdata.into(),
                active: true,
            };
            let stored = validate_record(input, "example.com.").unwrap();
            assert_eq!(stored.name, "www.example.com.");
            assert_eq!(stored.rdata, rdata, "{rtype}");
        }
    }

    #[test]
    fn canonical_rdata_wire_bytes_normalize_dns_names() {
        assert_eq!(
            canonical_rdata_wire("CNAME", "WWW.Example.COM.").unwrap(),
            canonical_rdata_wire("CNAME", "www.example.com.").unwrap()
        );
        assert_eq!(
            canonical_rdata_wire("AAAA", "2001:0db8:0:0::1").unwrap(),
            canonical_rdata_wire("AAAA", "2001:db8::1").unwrap()
        );
    }

    #[test]
    fn soa_unsigned_timer_and_ttl_boundaries_are_enforced() {
        assert!(validate_soa_timer(0).is_ok());
        assert!(validate_soa_timer(u32::MAX as i64).is_ok());
        assert!(validate_soa_timer(-1).is_err());
        assert!(validate_soa_timer(u32::MAX as i64 + 1).is_err());
        assert!(validate_soa_ttl(0).is_ok());
        assert!(validate_soa_ttl(i32::MAX).is_ok());
        assert!(validate_soa_ttl(-1).is_err());
    }

    #[test]
    fn serial_boundaries_are_enforced() {
        assert!(validate_serial(u32::MAX as i64).is_ok());
        assert!(validate_serial(u32::MAX as i64 + 1).is_err());
        assert!(validate_serial(-1).is_err());
    }

    #[test]
    fn serial_increment_wraps_modulo_two_to_32() {
        assert_eq!(next_serial(0).unwrap(), 1);
        assert_eq!(next_serial(u32::MAX as i64).unwrap(), 0);
        assert!(next_serial(u32::MAX as i64 + 1).is_err());
    }

    #[test]
    fn serial_comparison_obeys_rfc1982_half_range() {
        assert!(serial_is_newer(0, u32::MAX as i64).unwrap());
        assert!(serial_is_newer(0x7fff_ffff, 0).unwrap());
        assert!(!serial_is_newer(0, 0).unwrap());
        assert!(!serial_is_newer(0x8000_0000, 0).unwrap());
        assert!(!serial_is_newer(0, 0x8000_0000).unwrap());
        assert!(serial_is_newer(-1, 0).is_err());
    }

    #[test]
    fn soa_change_uses_exactly_one_valid_serial_policy() {
        assert_eq!(plan_soa_serial(8, None, true).unwrap(), 9);
        assert_eq!(plan_soa_serial(u32::MAX as i64, None, true).unwrap(), 0);
        assert_eq!(plan_soa_serial(8, Some(10), true).unwrap(), 10);
        assert_eq!(plan_soa_serial(8, Some(8), false).unwrap(), 8);
        assert!(plan_soa_serial(8, Some(8), true).is_err());
        assert!(plan_soa_serial(8, Some(7), false).is_err());
        assert!(plan_soa_serial(8, Some(0x8000_0008), false).is_err());
    }

    #[test]
    fn rr002_api_preserves_caa_tag_case_and_accepts_rfc3597_class1() {
        let stored = validate_record(
            CreateRecord {
                name: "example.com.".into(),
                rtype: "CAA".into(),
                rclass: "CLASS1".into(),
                ttl: 300,
                rdata: "0 ISSUE \"ca.example\"".into(),
                active: true,
            },
            "example.com.",
        )
        .expect("CLASS1 normalizes to IN and uppercase CAA tag is preserved");
        assert_eq!(stored.rclass, "IN");
        let parsed = parse_rdata_str(RecordType::CAA, &stored.rdata).unwrap();
        let crate::protocol::rdata::RData::CAA(caa) = parsed else {
            panic!("expected CAA");
        };
        assert_eq!(caa.tag, "ISSUE");

        // Generic \# CAA with uppercase tag also preserves tag case through format_rdata.
        let mut wire = Vec::new();
        crate::protocol::rdata::RData::CAA(crate::protocol::rdata::CaaData {
            flags: 0,
            tag: "ISSUEWILD".into(),
            value: b"ca.example".to_vec(),
        })
        .encode(&mut wire);
        let stored_generic = validate_record(
            CreateRecord {
                name: "example.com.".into(),
                rtype: "TYPE257".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: generic(&wire),
                active: true,
            },
            "example.com.",
        )
        .unwrap();
        assert!(
            stored_generic.rdata.contains("ISSUEWILD"),
            "generic CAA must preserve tag case: {}",
            stored_generic.rdata
        );
        // Non-IN RFC 3597 class is still rejected on B0 IN-only zones.
        assert!(
            validate_record(
                CreateRecord {
                    name: "www.example.com.".into(),
                    rtype: "A".into(),
                    rclass: "CLASS3".into(),
                    ttl: 300,
                    rdata: "192.0.2.1".into(),
                    active: true,
                },
                "example.com.",
            )
            .is_err()
        );
    }

    #[test]
    fn rr012_api_validates_all_rfc9460_appendix_d_vectors_and_rejects_d3_failures() {
        fn decode_hex(s: &str) -> Vec<u8> {
            let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            (0..clean.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
                .collect()
        }

        let valid_vectors: &[(&str, &str, &str)] = &[
            (
                "HTTPS",
                "0 foo.example.com.",
                "0000 03666f6f076578616d706c6503636f6d00",
            ),
            ("SVCB", "1 .", "0001 00"),
            (
                "SVCB",
                "16 foo.example.com. port=53",
                "0010 03666f6f076578616d706c6503636f6d00 0003 0002 0035",
            ),
            (
                "SVCB",
                "1 foo.example.com. key667=hello",
                "0001 03666f6f076578616d706c6503636f6d00 029b 0005 68656c6c6f",
            ),
            (
                "SVCB",
                r#"1 foo.example.com. key667="hello\210qoo""#,
                "0001 03666f6f076578616d706c6503636f6d00 029b 0009 68656c6c6fd2716f6f",
            ),
            (
                "SVCB",
                r#"1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1""#,
                "0001 03666f6f076578616d706c6503636f6d00 0006 0020 20010db8000000000000000000000001 20010db8000000000000000000530001",
            ),
            (
                "SVCB",
                r#"1 example.com. ipv6hint="2001:db8:122:344::192.0.2.33""#,
                "0001 076578616d706c6503636f6d00 0006 0010 20010db8012203440000 0000c0000221",
            ),
            (
                "SVCB",
                "16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1",
                "0010 03666f6f076578616d706c65036f726700 0000 0004 0001 0004 0001 0009 02 6832 05 68332d3139 0004 0004 c0000201",
            ),
            (
                "SVCB",
                r#"16 foo.example.org. alpn="f\\\\oo\\,bar,h2""#,
                "0010 03666f6f076578616d706c65036f726700 0001 000c 08 665c6f6f2c626172 02 6832",
            ),
            (
                "SVCB",
                r"16 foo.example.org. alpn=f\\\092oo\092,bar,h2",
                "0010 03666f6f076578616d706c65036f726700 0001 000c 08 665c6f6f2c626172 02 6832",
            ),
        ];

        for &(rtype_str, presentation, expected_hex) in valid_vectors {
            let expected_wire = decode_hex(expected_hex);
            let stored = validate_record(
                CreateRecord {
                    name: "svc.example.com.".into(),
                    rtype: rtype_str.into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: presentation.into(),
                    active: true,
                },
                "example.com.",
            )
            .unwrap_or_else(|e| {
                panic!("RFC 9460 valid vector rejected ({rtype_str} {presentation}): {e:?}")
            });
            let rtype = parse_rtype(&stored.rtype).unwrap();
            let parsed = parse_rdata_str(rtype, &stored.rdata).unwrap();
            let mut actual_wire = Vec::new();
            parsed.encode(&mut actual_wire);
            assert_eq!(
                actual_wire, expected_wire,
                "wire mismatch for {presentation}"
            );

            // Generic \# form through the API also round-trips to the exact wire octets.
            let stored_generic = validate_record(
                CreateRecord {
                    name: "svc.example.com.".into(),
                    rtype: rtype_str.into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: generic(&expected_wire),
                    active: true,
                },
                "example.com.",
            )
            .unwrap_or_else(|e| panic!("RFC 9460 generic vector rejected ({rtype_str}): {e:?}"));
            let reparsed = parse_rdata_str(rtype, &stored_generic.rdata).unwrap();
            let mut reparsed_wire = Vec::new();
            reparsed.encode(&mut reparsed_wire);
            assert_eq!(reparsed_wire, expected_wire);
        }

        // RFC 9460 Appendix D.3 failure vectors must all be rejected by the API.
        for invalid in [
            "1 foo.example.com. key123=abc key123=def",
            "1 foo.example.com. mandatory",
            "1 foo.example.com. alpn",
            "1 foo.example.com. port",
            "1 foo.example.com. ipv4hint",
            "1 foo.example.com. ipv6hint",
            "1 foo.example.com. no-default-alpn=abc",
            "1 foo.example.com. mandatory=key123",
            "1 foo.example.com. mandatory=mandatory",
            "1 foo.example.com. mandatory=key123,key123 key123=abc",
        ] {
            assert!(
                validate_record(
                    CreateRecord {
                        name: "svc.example.com.".into(),
                        rtype: "SVCB".into(),
                        rclass: "IN".into(),
                        ttl: 300,
                        rdata: invalid.into(),
                        active: true,
                    },
                    "example.com.",
                )
                .is_err(),
                "RFC 9460 D.3 invalid vector must be rejected: {invalid}"
            );
        }
        // API requires FQDN for SVCB/HTTPS target names even when valid in root zone files.
        assert!(
            validate_record(
                CreateRecord {
                    name: "svc.example.com.".into(),
                    rtype: "SVCB".into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: "1 svc.example.com".into(),
                    active: true,
                },
                "example.com.",
            )
            .is_err()
        );
    }

    #[test]
    fn rr006_spf_v1_uses_txt_and_legacy_type99_is_opaque_only() {
        // RFC 7208 §3.1: SPF v1 is provisioned as TXT.
        let spf_txt = validate_record(
            CreateRecord {
                name: "example.com.".into(),
                rtype: "TXT".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "\"v=spf1 mx -all\"".into(),
                active: true,
            },
            "example.com.",
        )
        .expect("SPF v1 via TXT must be accepted");
        assert_eq!(spf_txt.rtype, "TXT");

        // Legacy SPF mnemonic is NOT offered as a normal structured workflow.
        assert!(
            validate_record(
                CreateRecord {
                    name: "example.com.".into(),
                    rtype: "SPF".into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: "\"v=spf1 mx -all\"".into(),
                    active: true,
                },
                "example.com.",
            )
            .is_err()
        );

        // Legacy RRTYPE 99 may only be stored via explicit RFC 3597 opaque syntax.
        // 12 bytes: length octet 0x0b + "v=spf1 -all" (11 bytes).
        let legacy_opaque = validate_record(
            CreateRecord {
                name: "example.com.".into(),
                rtype: "TYPE99".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "\\# 12 0b763d73706631202d616c6c".into(),
                active: true,
            },
            "example.com.",
        )
        .expect("explicit RFC 3597 opaque TYPE99 must be allowed as legacy opaque data");
        assert_eq!(legacy_opaque.rtype, "TYPE99");
        assert!(legacy_opaque.rdata.starts_with("\\#"));
    }

    #[test]
    fn rr009_api_validates_ttl_bounds_and_canonical_duplicate_semantics() {
        // Negative TTL is rejected with field "ttl"; RFC 2181 max (i32::MAX) is accepted.
        let neg_err = validate_record(
            CreateRecord {
                name: "www.example.com.".into(),
                rtype: "A".into(),
                rclass: "IN".into(),
                ttl: -1,
                rdata: "192.0.2.1".into(),
                active: true,
            },
            "example.com.",
        )
        .unwrap_err();
        assert!(format!("{neg_err:?}").contains("field: Some(\"ttl\")"));

        assert!(
            validate_record(
                CreateRecord {
                    name: "www.example.com.".into(),
                    rtype: "A".into(),
                    rclass: "IN".into(),
                    ttl: i32::MAX,
                    rdata: "192.0.2.1".into(),
                    active: true,
                },
                "example.com.",
            )
            .is_ok()
        );

        // Canonical wire equality catches case/formatting variants as duplicates.
        assert_eq!(
            canonical_rdata_wire("MX", "10 Mail.Example.COM.").unwrap(),
            canonical_rdata_wire("MX", "10 mail.example.com.").unwrap()
        );
        assert_eq!(
            canonical_rdata_wire("AAAA", "2001:0db8:0000:0000:0000:0000:0000:0001").unwrap(),
            canonical_rdata_wire("AAAA", "2001:db8::1").unwrap()
        );
    }

    #[test]
    fn validate_record_canonicalizes_rfc3597_type_aliases_to_mnemonics() {
        let cases = [
            ("TYPE5", "target.example.com.", "CNAME"),
            ("type1", "192.0.2.1", "A"),
            ("type39", "other.example.com.", "DNAME"),
            ("type33", "10 5 443 svc.example.com.", "SRV"),
            (
                "type46",
                "A 15 2 300 20261201000000 20261001000000 12345 example.com. AQID",
                "RRSIG",
            ),
            ("type65280", "\\# 2 0102", "TYPE65280"),
        ];
        for (input_rtype, rdata, expected) in cases {
            let validated = validate_record(
                CreateRecord {
                    name: "www.example.com.".into(),
                    rtype: input_rtype.into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: rdata.into(),
                    active: true,
                },
                "example.com.",
            )
            .unwrap_or_else(|err| panic!("expected {input_rtype} to validate: {err:?}"));
            assert_eq!(
                validated.rtype, expected,
                "RFC 3597 alias {input_rtype} must canonicalize to {expected}"
            );
        }
    }

    #[test]
    fn rr013_typed_rdata_rejects_malformed_truncated_trailing_and_out_of_range_inputs() {
        let invalid_cases = [
            ("A", "192.0.2.1 extra"),
            ("A", "999.0.2.1"),
            ("AAAA", "2001:db8::1 extra"),
            ("AAAA", "2001:db8:::1"),
            ("NS", "ns1.example.com. trailing"),
            ("CNAME", "target.example.com. trailing"),
            ("PTR", "host.example.com. trailing"),
            ("MX", "10"),
            ("MX", "70000 mail.example.com."),
            ("MX", "10 mail.example.com. trailing"),
            ("SRV", "10 5 443"),
            ("SRV", "10 5 70000 svc.example.com."),
            ("SRV", "10 5 443 svc.example.com. trailing"),
            ("CAA", "0"),
            ("CAA", "256 issue \"ca.example\""),
            ("CAA", "1 issue \"ca.example\""),
            ("TLSA", "3 1 1"),
            ("TLSA", "3 1 1 deadbeef"),
            ("TLSA", "\\# 3 030100"),
            ("SMIMEA", "\\# 7 030101deadbeef"),
            ("SSHFP", "1 2"),
            ("SSHFP", "1 2 deadbeef"),
            ("SSHFP", "\\# 6 0102deadbeef"),
            ("LOC", "42 21 54 N"),
            ("CSYNC", "1 999 A"),
            ("DNSKEY", "257 3"),
            ("DS", "12345 13 2 deadbeef"),
            ("RRSIG", "A 13 2 300"),
            ("SVCB", "1 . mandatory=alpn"),
            ("HTTPS", "0 svc.example.com. alpn=h2"),
            ("TXT", "unquoted multiple words"),
        ];
        for (rtype, rdata) in invalid_cases {
            let err = validate_record(
                CreateRecord {
                    name: "www.example.com.".into(),
                    rtype: rtype.into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: rdata.into(),
                    active: true,
                },
                "example.com.",
            )
            .expect_err(&format!(
                "expected malformed {rtype} ({rdata:?}) to be rejected"
            ));
            assert_eq!(
                err.field(),
                Some("rdata"),
                "malformed {rtype} ({rdata:?}) must identify the rdata field, got {err:?}"
            );
        }
    }

    #[test]
    fn rr005_all_31_structured_types_valid_canonical_roundtrip_and_malformed_boundaries() {
        // Every single structured RR type mandated by SPECS.md RR-005 (31 types total):
        // A, AAAA, NS, CNAME, PTR, MX, TXT, SRV, CAA, DS, DNSKEY, RRSIG, NSEC, NSEC3,
        // SVCB, HTTPS, HINFO, SSHFP, TLSA, NAPTR, DNAME, RP, LOC, CERT, OPENPGPKEY,
        // SMIMEA, CDS, CDNSKEY, CSYNC, ZONEMD, URI.
        let digest32 = "ab".repeat(32);
        let digest48 = "cd".repeat(48);
        let digest64 = "ef".repeat(64);
        let nsec3_hash = "0".repeat(32);

        let valid_cases: Vec<(&str, &str, String)> = vec![
            ("A", "a.example.com.", "192.0.2.1".into()),
            ("AAAA", "aaaa.example.com.", "2001:db8::1".into()),
            ("NS", "sub.example.com.", "ns1.example.com.".into()),
            ("CNAME", "alias.example.com.", "target.example.com.".into()),
            ("PTR", "1.2.0.192.example.com.", "host.example.com.".into()),
            ("MX", "mail.example.com.", "10 mx.example.com.".into()),
            ("TXT", "txt.example.com.", "\"v=spf1\" \"-all\"".into()),
            (
                "SRV",
                "_sip._tcp.example.com.",
                "10 5 5060 sip.example.com.".into(),
            ),
            (
                "CAA",
                "caa.example.com.",
                "0 issue \"letsencrypt.org\"".into(),
            ),
            ("DS", "sub.example.com.", format!("38696 13 2 {digest32}")),
            ("DNSKEY", "example.com.", "257 3 13 AQIDBA==".into()),
            (
                "RRSIG",
                "www.example.com.",
                "A 13 2 300 20300101000000 20250101000000 38696 example.com. AQIDBA==".into(),
            ),
            (
                "NSEC",
                "www.example.com.",
                "z.example.com. A NS RRSIG NSEC".into(),
            ),
            (
                "NSEC3",
                "hash.example.com.",
                format!("1 0 0 - {nsec3_hash} A NS"),
            ),
            (
                "SVCB",
                "svc.example.com.",
                "1 svc.example.com. alpn=h2,h3 port=8443".into(),
            ),
            ("HTTPS", "web.example.com.", "1 . alpn=h2 port=443".into()),
            ("HINFO", "host.example.com.", "\"x86_64\" \"Linux\"".into()),
            ("SSHFP", "ssh.example.com.", format!("4 2 {digest32}")),
            (
                "TLSA",
                "_443._tcp.example.com.",
                format!("3 1 1 {digest32}"),
            ),
            (
                "NAPTR",
                "naptr.example.com.",
                "100 10 \"s\" \"SIP+D2U\" \"\" _sip._udp.example.com.".into(),
            ),
            ("DNAME", "old.example.com.", "new.example.com.".into()),
            (
                "RP",
                "rp.example.com.",
                "hostmaster.example.com. info.example.com.".into(),
            ),
            (
                "LOC",
                "loc.example.com.",
                "42 21 54 N 71 6 18 W -24m 30m 10000m 10m".into(),
            ),
            ("CERT", "cert.example.com.", "PKIX 38696 8 AQIDBA==".into()),
            ("OPENPGPKEY", "pgp.example.com.", "AQIDBA==".into()),
            ("SMIMEA", "mail.example.com.", format!("3 1 2 {digest64}")),
            ("CDS", "example.com.", format!("38696 13 2 {digest32}")),
            ("CDNSKEY", "example.com.", "257 3 13 AQIDBA==".into()),
            ("CSYNC", "example.com.", "66 3 A NS AAAA".into()),
            (
                "ZONEMD",
                "example.com.",
                format!("2026121601 1 1 {digest48}"),
            ),
            (
                "URI",
                "_http._tcp.example.com.",
                "10 1 \"https://example.com/path\"".into(),
            ),
        ];
        assert_eq!(
            valid_cases.len(),
            31,
            "RR-005 requires all 31 structured types"
        );

        for (rtype, owner, rdata) in &valid_cases {
            let validated = validate_record(
                CreateRecord {
                    name: (*owner).into(),
                    rtype: (*rtype).into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: rdata.clone(),
                    active: true,
                },
                "example.com.",
            )
            .unwrap_or_else(|e| panic!("valid RR-005 {rtype} ({rdata}) failed: {e:?}"));
            assert_eq!(validated.rtype, *rtype);

            let wire_1 = canonical_rdata_wire(&validated.rtype, &validated.rdata)
                .unwrap_or_else(|e| panic!("canonical wire encode failed for {rtype}: {e:?}"));
            assert!(!wire_1.is_empty(), "{rtype} produced empty canonical wire");

            // Round-trip via generic RFC 3597 wire -> API presentation -> canonical wire.
            let hex: String = wire_1.iter().map(|b| format!("{b:02x}")).collect();
            let generic = format!("\\# {} {hex}", wire_1.len());
            let roundtripped = validate_record(
                CreateRecord {
                    name: (*owner).into(),
                    rtype: (*rtype).into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: generic,
                    active: true,
                },
                "example.com.",
            )
            .unwrap_or_else(|e| panic!("RFC 3597 round-trip failed for {rtype}: {e:?}"));
            let wire_2 = canonical_rdata_wire(&roundtripped.rtype, &roundtripped.rdata)
                .unwrap_or_else(|e| panic!("second wire encode failed for {rtype}: {e:?}"));
            assert_eq!(
                wire_1, wire_2,
                "canonical wire round-trip drifted for {rtype}"
            );
        }

        // Malformed / out-of-range / truncated break-test for EVERY SINGLE ONE of the 31 RR-005 types.
        let invalid_all_31: Vec<(&str, &str)> = vec![
            ("A", "256.0.0.1"),
            ("AAAA", "2001:db8:::1"),
            ("NS", "ns1.example.com"), // missing trailing dot
            ("CNAME", "target.example.com"),
            ("PTR", "host.example.com"),
            ("MX", "70000 mail.example.com."),
            ("TXT", "unquoted two words"),
            ("SRV", "10 5 70000 svc.example.com."),
            ("CAA", "256 issue \"ca.example\""),
            ("DS", "38696 13 2 deadbeef"), // wrong SHA-256 digest length
            ("DNSKEY", "257 99 13 AQIDBA=="), // protocol != 3
            ("RRSIG", "A 13 2 300"),       // truncated
            ("NSEC", "next.example.com."), // missing type bitmap
            ("NSEC3", "1 0 70000 - 00000000000000000000000000000000 A"), // iterations > u16
            ("SVCB", "1 . mandatory=alpn"), // mandatory key not present
            ("HTTPS", "0 svc.example.com. alpn=h2"), // alias mode with params
            ("HINFO", "\"only-cpu\""),     // missing OS
            ("SSHFP", "4 2 deadbeef"),     // wrong SHA-256 length
            ("TLSA", "3 1 1 deadbeef"),    // wrong SHA-256 length
            ("NAPTR", "70000 10 \"s\" \"SIP+D2U\" \"\" ."), // order > u16
            ("DNAME", "target.example.com"), // missing trailing dot
            ("RP", "only-one-name.example.com."), // missing txt-dname
            ("LOC", "95 0 0 N 0 0 0 E 0m"), // latitude > 90
            ("CERT", "PKIX 70000 8 AQIDBA=="), // key tag > u16
            ("OPENPGPKEY", "!!!not-base64!!!"),
            ("SMIMEA", "3 1 2 deadbeef"),      // wrong SHA-512 length
            ("CDS", "38696 13 2 deadbeef"),    // wrong SHA-256 length
            ("CDNSKEY", "257 99 13 AQIDBA=="), // protocol != 3
            ("CSYNC", "66 999 A"),             // invalid flags
            ("ZONEMD", "2026121601 1 1 deadbeef"), // wrong SHA-384 length
            ("URI", "70000 1 \"https://example.com\""), // priority > u16
        ];
        assert_eq!(
            invalid_all_31.len(),
            31,
            "every RR-005 type must have a malformed break-test"
        );

        for (rtype, bad_rdata) in invalid_all_31 {
            let err = validate_record(
                CreateRecord {
                    name: "test.example.com.".into(),
                    rtype: rtype.into(),
                    rclass: "IN".into(),
                    ttl: 300,
                    rdata: bad_rdata.into(),
                    active: true,
                },
                "example.com.",
            )
            .expect_err(&format!(
                "malformed RR-005 {rtype} ({bad_rdata:?}) must be rejected"
            ));
            assert_eq!(
                err.field(),
                Some("rdata"),
                "malformed {rtype} ({bad_rdata:?}) must pinpoint rdata field, got {err:?}"
            );
        }
    }
}
