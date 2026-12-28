//! Converts a BIND zone file to the canonical JSON import document. Nothing
//! is stored: the document then goes through the import preview and apply.

use super::ApiState;
use super::error::{ApiError, ErrorCode};
use super::extract::ApiJson;
use super::imports::{IMPORT_FORMAT, MAX_IMPORT_RECORDS};
use super::models::{
    CreateRecord, ZoneExportDocument, ZoneExportMetadata, ZoneExportRecord, ZoneExportSoa,
};
use super::validation::{canonical_dns_name, name_error, validate_record};
use crate::auth::database::{canonical_rtype_name, parse_rdata_str};
use crate::auth::zone_parser::{ImportedRecord, ParseError, parse_import_zone_file};
use crate::protocol::name::DnsName;
use crate::protocol::presentation::format_rdata;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use std::fmt::Write;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConvertZoneFileRequest {
    /// The zone's name: a zone file does not have to contain it.
    zone: String,
    /// The text of the file.
    zone_file: String,
}

pub(super) async fn convert_zone_file(
    State(state): State<ApiState>,
    ApiJson(request): ApiJson<ConvertZoneFileRequest>,
) -> Result<Json<ZoneExportDocument>, ApiError> {
    let mut document = convert(&request.zone, &request.zone_file)?;
    document.exported_at = sqlx::query_scalar::<_, String>(
        "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    Ok(Json(document))
}

/// The document, without its timestamp.
fn convert(zone: &str, zone_file: &str) -> Result<ZoneExportDocument, ApiError> {
    let zone = canonical_dns_name(zone, false).map_err(|error| error.with_field("zone"))?;
    let origin = DnsName::from_str(&zone).map_err(|error| name_error(error).with_field("zone"))?;
    // Windows editors can start a file with a byte order mark.
    let text = zone_file.strip_prefix('\u{feff}').unwrap_or(zone_file);
    let parsed = parse_import_zone_file(text, &origin).map_err(|error| match error {
        ParseError::Syntax { line, message } => line_error(line, &message),
        ParseError::NoSoa => ApiError::bad_request_field(
            ErrorCode::ZoneFileWithoutSoa,
            "zone_file",
            "the zone file has no SOA record",
        ),
        other => ApiError::internal(other),
    })?;
    if parsed.records.len() > MAX_IMPORT_RECORDS {
        return Err(ApiError::payload_too_large(
            ErrorCode::ImportTooManyRecords,
            format!("import exceeds the {MAX_IMPORT_RECORDS} record limit"),
        )
        .with_param("max", MAX_IMPORT_RECORDS));
    }
    let records = parsed
        .records
        .iter()
        .map(|imported| convert_record(imported, &zone))
        .collect::<Result<_, _>>()?;
    let soa = parsed.soa;
    Ok(ZoneExportDocument {
        format: IMPORT_FORMAT,
        version: 1,
        exported_at: String::new(),
        zone: ZoneExportMetadata {
            name: zone,
            active: true,
            soa: ZoneExportSoa {
                mname: soa.mname.to_presentation(),
                rname: soa.rname.to_presentation(),
                serial: soa.serial.into(),
                refresh: soa.refresh.into(),
                retry: soa.retry.into(),
                expire: soa.expire.into(),
                minimum: soa.minimum.into(),
                ttl: ttl(parsed.soa_ttl)?,
            },
        },
        records,
    })
}

fn convert_record(imported: &ImportedRecord, zone: &str) -> Result<ZoneExportRecord, ApiError> {
    let record = &imported.record;
    // The import would refuse the same records, but by their position in the
    // document: check them here, where the line is known.
    let input = validate_record(
        CreateRecord {
            name: record.name.to_presentation(),
            rtype: canonical_rtype_name(record.rtype),
            rclass: "IN".to_string(),
            ttl: ttl(record.ttl)?,
            rdata: rdata_text(imported)?,
            active: true,
        },
        zone,
    )
    .map_err(|error| line_error(imported.line, error.safe_parts().1))?;
    Ok(ZoneExportRecord {
        name: input.name,
        rtype: input.rtype,
        rtype_code: record.rtype.into(),
        rclass: input.rclass,
        ttl: input.ttl,
        rdata: input.rdata,
        active: true,
    })
}

/// The RDATA in presentation form with absolute names. A type that has no
/// formatter keeps the text of the file when it alone gives the same RDATA,
/// and is otherwise written in the generic form of RFC 3597.
fn rdata_text(imported: &ImportedRecord) -> Result<String, ApiError> {
    let record = &imported.record;
    if let Some(text) = format_rdata(&record.rdata) {
        return Ok(text);
    }
    if parse_rdata_str(record.rtype, &imported.rdata_text).is_ok_and(|same| same == record.rdata) {
        return Ok(imported.rdata_text.clone());
    }
    let mut wire = Vec::new();
    record
        .rdata
        .try_encode(&mut wire)
        .map_err(|error| line_error(imported.line, error))?;
    let mut text = format!("\\# {} ", wire.len());
    for byte in wire {
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}

/// The parser refuses a larger TTL, except as the SOA MINIMUM used for a TTL.
fn ttl(value: u32) -> Result<i32, ApiError> {
    i32::try_from(value).map_err(|_| {
        ApiError::out_of_range(0, i64::from(i32::MAX), "TTL exceeds the RFC 2181 maximum")
            .with_field("zone_file")
    })
}

fn line_error(line: usize, message: &str) -> ApiError {
    ApiError::bad_request_field(
        ErrorCode::InvalidZoneFile,
        "zone_file",
        format!("line {line}: {message}"),
    )
    .with_param("line", line)
    .with_param("detail", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOA: &str = "@ IN SOA ns1 hostmaster 7 1h 15m 1w 5m\n";

    fn records(text: &str) -> Vec<(String, String, i32, String)> {
        convert("Example.Test", text)
            .unwrap()
            .records
            .into_iter()
            .map(|record| (record.name, record.rtype, record.ttl, record.rdata))
            .collect()
    }

    fn row(name: &str, rtype: &str, ttl: i32, rdata: &str) -> (String, String, i32, String) {
        (name.into(), rtype.into(), ttl, rdata.into())
    }

    fn refused(text: &str) -> (Option<u64>, String) {
        let error = convert("example.test", text).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidZoneFile);
        assert_eq!(error.field(), Some("zone_file"));
        (
            error.param("line").and_then(serde_json::Value::as_u64),
            error.param("detail").unwrap().as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn converts_the_declared_bind_grammar() {
        let text = concat!(
            "\u{feff}$TTL 1h ; default\r\n",
            "@ IN SOA ns1 host\\.master (\r\n",
            "  2026122401 ; serial\r\n",
            "  1h 15m 1w 5m )\r\n",
            "  NS ns1\r\n",
            "ns1 300 IN A 192.0.2.1\r\n",
            "    IN 600 AAAA 2001:db8::1\r\n",
            "txt TXT \"a;b (c)\" plain\r\n",
            "odd TYPE65400 \\# 2 abcd\r\n",
            "$ORIGIN sub.example.test.\r\n",
            "www CNAME @\r\n",
            "@ MX 10 mail\r\n",
            "relay X25 \"311061700956\"\r\n",
            "relay ISDN 150862028003217 004\r\n",
        );
        let document = convert("Example.Test", text).unwrap();
        assert_eq!(document.zone.name, "example.test.");
        let soa = &document.zone.soa;
        assert_eq!(soa.rname, "host\\046master.example.test.");
        assert_eq!(
            (
                soa.serial,
                soa.refresh,
                soa.retry,
                soa.expire,
                soa.minimum,
                soa.ttl
            ),
            (2_026_122_401, 3600, 900, 604_800, 300, 3600)
        );
        assert_eq!(
            records(text),
            [
                row("example.test.", "NS", 3600, "ns1.example.test."),
                row("ns1.example.test.", "A", 300, "192.0.2.1"),
                row("ns1.example.test.", "AAAA", 600, "2001:db8::1"),
                row("txt.example.test.", "TXT", 3600, "\"a;b (c)\" \"plain\""),
                row("odd.example.test.", "TYPE65400", 3600, "\\# 2 abcd"),
                row("www.sub.example.test.", "CNAME", 3600, "sub.example.test."),
                row("sub.example.test.", "MX", 3600, "10 mail.sub.example.test."),
                row("relay.sub.example.test.", "X25", 3600, "311061700956"),
                row(
                    "relay.sub.example.test.",
                    "ISDN",
                    3600,
                    "\"150862028003217\" \"004\""
                ),
            ]
        );
    }

    #[test]
    fn a_ttl_that_is_not_written_follows_bind() {
        // Without $TTL and before any TTL: the SOA MINIMUM, for the whole file.
        let text = format!("{SOA}@ NS ns1\nns1 60 A 192.0.2.1\nb A 192.0.2.2\n");
        assert_eq!(convert("example.test", &text).unwrap().zone.soa.ttl, 300);
        assert_eq!(
            records(&text)
                .iter()
                .map(|record| record.2)
                .collect::<Vec<_>>(),
            [300, 60, 300]
        );
        // With a TTL on the SOA: the last TTL written.
        let text = "@ 900 IN SOA ns1 h 7 1 1 1 5\n@ NS ns1\nns1 60 A 192.0.2.1\nb A 192.0.2.2\n";
        assert_eq!(
            records(text)
                .iter()
                .map(|record| record.2)
                .collect::<Vec<_>>(),
            [900, 60, 60]
        );
        // No TTL to use at all.
        let (line, detail) = refused(&format!("@ NS ns1\n{SOA}"));
        assert_eq!(line, Some(1));
        assert!(detail.contains("no TTL"), "{detail}");
    }

    #[test]
    fn types_without_a_formatter_stay_readable_and_keep_their_names() {
        let digest = "ab".repeat(32);
        let text = format!(
            "{SOA}_443._tcp.www TLSA 3 1 1 {digest}\nn NAPTR 1 2 \"U\" \"SIP\" \"\" next\nr RP admin.example.test. .\n"
        );
        let found = records(&text);
        assert_eq!(found[0].3, format!("3 1 1 {digest}"));
        // A relative name cannot be copied: it would lose the origin.
        let wire = crate::auth::database::parse_rdata_str(
            crate::protocol::record::RecordType::Unknown(35),
            "1 2 \"U\" \"SIP\" \"\" next.example.test.",
        )
        .unwrap();
        assert!(found[1].3.starts_with("\\# "), "{}", found[1].3);
        assert_eq!(
            crate::auth::database::parse_rdata_str(
                crate::protocol::record::RecordType::Unknown(35),
                &found[1].3
            )
            .unwrap(),
            wire
        );
        assert_eq!(found[2].3, "admin.example.test. .");
    }

    /// RFC 3597 §3: the names in RDATA keep their case, whether the type has a
    /// formatter, keeps the text of the file or is written in generic form.
    #[test]
    fn names_in_rdata_keep_their_case() {
        let found = records(&format!(
            "{SOA}s HTTPS 1 Host\nm MX 1 Mail\nd DNAME Target.Example.\nn NAPTR 1 2 \"U\" \"SIP\" \"\" Next\n"
        ));
        let wire = |label: &str| {
            label
                .bytes()
                .map(|octet| format!("{octet:02x}"))
                .collect::<String>()
        };
        assert_eq!(found[0].3, "1 Host.example.test.");
        assert_eq!(found[1].3, "1 Mail.example.test.");
        assert_eq!(found[2].3, "Target.Example.");
        assert!(found[3].3.contains(&wire("Next")), "{}", found[3].3);
    }

    #[test]
    fn hexadecimal_data_may_be_split_as_bind_writes_it() {
        let text = format!(
            "{SOA}t TLSA 3 1 1 {a} {b}\ns SMIMEA 3 1 1 {a} {b}\nf SSHFP 1 2 {a} {b}\nd NS ns1\nd DS 1 8 2 {a} {b}\n",
            a = "AB".repeat(28),
            b = "CD".repeat(4)
        );
        for (_, rtype, _, rdata) in records(&text) {
            if rtype != "NS" {
                let rtype = crate::auth::database::parse_rtype(&rtype).unwrap();
                let mut wire = Vec::new();
                parse_rdata_str(rtype, &rdata)
                    .unwrap()
                    .try_encode_canonical(&mut wire)
                    .unwrap();
                assert_eq!(wire[wire.len() - 5..], [0xab, 0xcd, 0xcd, 0xcd, 0xcd]);
            }
        }
    }

    #[test]
    fn unsupported_input_is_refused_with_its_line() {
        for (rest, expected_line, expected) in [
            ("$INCLUDE /etc/passwd\n", 2, "$INCLUDE"),
            ("$GENERATE 0-70000 h$ A 192.0.2.1\n", 2, "limit"),
            ("\n\nwww A 192.0.2.999\n", 4, "invalid rdata"),
            ("www BOGUS x\n", 2, "unknown record type"),
            ("other.invalid. A 192.0.2.1\n", 2, "zone"),
            ("a..b A 192.0.2.1\n", 2, "invalid name"),
            ("$ORIGIN a..b\n", 2, "invalid name"),
            ("w A 192.0.2.1\nw A 192.0.2.1\n", 3, "duplicate"),
            ("w 1 A 192.0.2.1\nw 2 A 192.0.2.2\n", 3, "TTL"),
            ("w CH TXT x\n", 2, "class IN"),
            ("w TXT (\nx\n", 2, "unclosed"),
        ] {
            let (line, detail) = refused(&format!("{SOA}{rest}"));
            assert_eq!(line, Some(expected_line), "{rest}: {detail}");
            assert!(
                detail.to_lowercase().contains(&expected.to_lowercase()),
                "{rest}: {detail}"
            );
        }
    }

    #[test]
    fn a_file_without_soa_or_with_too_many_records_is_refused() {
        let generated = convert(
            "example.test",
            &format!("{SOA}$GENERATE 1-3 h$ A 192.0.2.$\n"),
        )
        .expect("$GENERATE should import");
        assert_eq!(generated.records.len(), 3);
        assert_eq!(
            convert("example.test", "$TTL 60\nw A 192.0.2.1\n")
                .unwrap_err()
                .code(),
            ErrorCode::ZoneFileWithoutSoa
        );
        let mut text = SOA.to_string();
        for index in 0..=MAX_IMPORT_RECORDS {
            let _ = writeln!(text, "h{index} A 192.0.2.1");
        }
        assert_eq!(
            convert("example.test", &text).unwrap_err().code(),
            ErrorCode::ImportTooManyRecords
        );
    }
}
