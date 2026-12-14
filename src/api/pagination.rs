//! Keyset pagination for collection routes (API-002).
//!
//! Collections return `{"items": [...], "next_cursor": "..." | null}` in the
//! total order the client chose with `sort` (UI-007, MGMT-023). A page holds
//! at most `limit` items (default 100, at most 1000). The cursor is opaque to
//! clients: it carries the sort and the filters it was issued for and the
//! position of the last returned item. A zone cursor holds the zone's sort
//! key (its name and state). A record cursor holds the zone revision and the
//! last record's id only: the listing reads that record's sort key by id in
//! the same zone revision, so a cursor stays small whatever the size of the
//! record's RDATA (issue #52). A listing that spans pages sees one order and
//! one revision, or fails with 400 (another sort or filters) or 412 (a
//! changed zone) and starts again.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::error::{ApiError, ErrorCode};

pub(super) const DEFAULT_PAGE_SIZE: u32 = 100;
pub(super) const MAX_PAGE_SIZE: u32 = 1000;
const MAX_SEARCH_LEN: usize = 253;
const MAX_CURSOR_LEN: usize = 4096;

#[derive(Debug, Serialize)]
pub(super) struct Page<T> {
    pub(super) items: Vec<T>,
    pub(super) next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ZoneListQuery {
    pub(super) limit: Option<u32>,
    pub(super) cursor: Option<String>,
    pub(super) q: Option<String>,
    pub(super) active: Option<bool>,
    pub(super) sort: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordListQuery {
    pub(super) limit: Option<u32>,
    pub(super) cursor: Option<String>,
    pub(super) q: Option<String>,
    #[serde(rename = "type")]
    pub(super) rtype: Option<String>,
    #[serde(rename = "class")]
    pub(super) rclass: Option<String>,
    pub(super) active: Option<bool>,
    pub(super) sort: Option<String>,
}

/// A zone list order. Each one is total, since zone names are unique:
/// `Name` is (name); `Active` is (active, name), inactive first. A `Desc`
/// variant reverses every component.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(super) enum ZoneSort {
    #[default]
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "-name")]
    NameDesc,
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "-active")]
    ActiveDesc,
}

/// A record list order. Each one ends in the unique record id, so it is
/// total: `Name` is (name, type, RDATA, id); `Type` is (type, name, RDATA,
/// id); `Ttl` is (TTL, name, type, RDATA, id); `Active` is (active, name,
/// type, RDATA, id), inactive first. A `Desc` variant reverses every
/// component, so paging stays one row comparison.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(super) enum RecordSort {
    #[default]
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "-name")]
    NameDesc,
    #[serde(rename = "type")]
    Type,
    #[serde(rename = "-type")]
    TypeDesc,
    #[serde(rename = "ttl")]
    Ttl,
    #[serde(rename = "-ttl")]
    TtlDesc,
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "-active")]
    ActiveDesc,
}

impl ZoneSort {
    /// Every value `sort` accepts; the first is the default.
    pub(super) const ALL: [Self; 4] = [Self::Name, Self::NameDesc, Self::Active, Self::ActiveDesc];

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::NameDesc => "-name",
            Self::Active => "active",
            Self::ActiveDesc => "-active",
        }
    }
}

impl RecordSort {
    /// Every value `sort` accepts; the first is the default.
    pub(super) const ALL: [Self; 8] = [
        Self::Name,
        Self::NameDesc,
        Self::Type,
        Self::TypeDesc,
        Self::Ttl,
        Self::TtlDesc,
        Self::Active,
        Self::ActiveDesc,
    ];

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::NameDesc => "-name",
            Self::Type => "type",
            Self::TypeDesc => "-type",
            Self::Ttl => "ttl",
            Self::TtlDesc => "-ttl",
            Self::Active => "active",
            Self::ActiveDesc => "-active",
        }
    }
}

/// Filters in canonical form; a cursor is valid only for the same filters.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ZoneFilters {
    pub(super) q: Option<String>,
    pub(super) active: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordFilters {
    pub(super) q: Option<String>,
    pub(super) rtype: Option<String>,
    pub(super) rclass: Option<String>,
    pub(super) active: Option<bool>,
}

/// The sort a zone page was listed with and the sort key of its last zone.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ZoneCursor {
    pub(super) filters: ZoneFilters,
    pub(super) sort: ZoneSort,
    pub(super) name: String,
    pub(super) active: bool,
}

/// The sort a record page was listed with, the zone revision of its first
/// page and the id of its last record. The record's sort key values are not
/// carried: in the same revision the listing reads them by id, so the cursor
/// length does not depend on the record (a TXT record may hold about 64 KB).
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordCursor {
    pub(super) zone_id: i64,
    pub(super) revision: i64,
    pub(super) filters: RecordFilters,
    pub(super) sort: RecordSort,
    pub(super) id: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
enum Cursor<T> {
    // v2 added the sort and its key values; records v3 replaced the key
    // values with the record id. An older cursor is rejected like any other
    // invalid cursor.
    #[serde(rename = "zones.v2")]
    Zones(T),
    #[serde(rename = "records.v3")]
    Records(T),
}

pub(super) fn page_size(limit: Option<u32>) -> Result<u32, ApiError> {
    match limit {
        None => Ok(DEFAULT_PAGE_SIZE),
        Some(limit) if (1..=MAX_PAGE_SIZE).contains(&limit) => Ok(limit),
        Some(_) => Err(ApiError::out_of_range(
            1,
            i64::from(MAX_PAGE_SIZE),
            format!("limit must be between 1 and {MAX_PAGE_SIZE}"),
        )
        .with_field("limit")),
    }
}

impl ZoneListQuery {
    pub(super) fn filters(&self) -> Result<ZoneFilters, ApiError> {
        Ok(ZoneFilters {
            q: search_term(self.q.as_deref())?,
            active: self.active,
        })
    }

    pub(super) fn sort(&self) -> Result<ZoneSort, ApiError> {
        sort_value(self.sort.as_deref(), &ZoneSort::ALL, ZoneSort::as_str)
    }
}

impl RecordListQuery {
    pub(super) fn filters(&self) -> Result<RecordFilters, ApiError> {
        Ok(RecordFilters {
            q: search_term(self.q.as_deref())?,
            rtype: mnemonic("type", self.rtype.as_deref())?,
            rclass: mnemonic("class", self.rclass.as_deref())?,
            active: self.active,
        })
    }

    pub(super) fn sort(&self) -> Result<RecordSort, ApiError> {
        sort_value(self.sort.as_deref(), &RecordSort::ALL, RecordSort::as_str)
    }
}

/// `sort` is exactly one of `allowed`; absent means the first, the default.
/// Any other value, blank included, is a 400 naming the field.
fn sort_value<T: Copy>(
    value: Option<&str>,
    allowed: &[T],
    name: fn(T) -> &'static str,
) -> Result<T, ApiError> {
    let Some(value) = value else {
        return Ok(allowed[0]);
    };
    allowed
        .iter()
        .copied()
        .find(|sort| name(*sort) == value)
        .ok_or_else(|| {
            let names: Vec<&str> = allowed.iter().map(|sort| name(*sort)).collect();
            ApiError::bad_request_field(
                ErrorCode::InvalidSort,
                "sort",
                format!("sort must be one of {}", names.join(", ")),
            )
            .with_param("allowed", names)
        })
}

/// `q` matches an ASCII case-insensitive substring. Blank means no filter.
fn search_term(q: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(q) = q.map(str::trim).filter(|q| !q.is_empty()) else {
        return Ok(None);
    };
    if q.len() > MAX_SEARCH_LEN || !q.is_ascii() || q.chars().any(|c| c.is_ascii_control()) {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidSearch,
            "q",
            format!("q must be printable ASCII of at most {MAX_SEARCH_LEN} characters"),
        )
        .with_param("max_length", MAX_SEARCH_LEN));
    }
    Ok(Some(q.to_ascii_lowercase()))
}

/// Type and class filters match the stored upper-case mnemonic exactly.
fn mnemonic(field: &'static str, value: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_empty() || value.len() > 16 || !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
        let code = if field == "class" {
            ErrorCode::InvalidRecordClass
        } else {
            ErrorCode::InvalidRecordType
        };
        return Err(ApiError::bad_request_field(
            code,
            field,
            format!("{field} must be a record {field} mnemonic"),
        ));
    }
    Ok(Some(value.to_ascii_uppercase()))
}

pub(super) fn encode_zone_cursor(cursor: ZoneCursor) -> String {
    encode(&Cursor::Zones(cursor))
}

pub(super) fn encode_record_cursor(cursor: RecordCursor) -> String {
    encode(&Cursor::Records(cursor))
}

pub(super) fn decode_zone_cursor(value: &str) -> Result<ZoneCursor, ApiError> {
    match decode(value)? {
        Cursor::Zones(cursor) => Ok(cursor),
        Cursor::Records(_) => Err(invalid_cursor()),
    }
}

pub(super) fn decode_record_cursor(value: &str) -> Result<RecordCursor, ApiError> {
    match decode(value)? {
        Cursor::Records(cursor) => Ok(cursor),
        Cursor::Zones(_) => Err(invalid_cursor()),
    }
}

fn encode<T: Serialize>(cursor: &Cursor<T>) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(cursor).expect("cursor serializes"))
}

fn decode<T: DeserializeOwned>(value: &str) -> Result<Cursor<T>, ApiError> {
    if value.len() > MAX_CURSOR_LEN {
        return Err(invalid_cursor());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| invalid_cursor())?;
    serde_json::from_slice(&bytes).map_err(|_| invalid_cursor())
}

pub(super) fn invalid_cursor() -> ApiError {
    ApiError::bad_request_field(
        ErrorCode::InvalidCursor,
        "cursor",
        "cursor is not valid for this collection, sort and filters; start the listing again",
    )
}

/// Checks the shape of a static keyset list query: its ORDER BY names the
/// sort key first and the unique key last, every component in one
/// direction; the keyset comparison compares the same columns in the same
/// order with `>` ascending and `<` descending; and every text column
/// compares bytewise (`COLLATE "C"`) in both places.
#[cfg(test)]
pub(super) fn assert_keyset_order(
    sql: &str,
    first: &str,
    unique_last: &str,
    descending: bool,
    text_columns: &[&str],
    parameters: &[(&str, &str)],
) {
    let base = |column: &str| column.split(' ').next().unwrap().to_string();
    let order: Vec<&str> = sql
        .rsplit_once(" ORDER BY ")
        .expect("list query is ordered")
        .1
        .split(" LIMIT ")
        .next()
        .unwrap()
        .split(", ")
        .collect();
    let keyset = sql
        .split_once("IS NULL OR ")
        .expect("list query has a keyset")
        .1
        .split(") AND (")
        .next()
        .unwrap();
    let (operator, opposite) = if descending {
        (" < ", " > ")
    } else {
        (" > ", " < ")
    };
    assert!(!keyset.contains(opposite), "{keyset}");
    let (left, right) = keyset.split_once(operator).expect("keyset comparison");
    let strip = |side: &str| -> Vec<String> {
        side.trim_start_matches('(')
            .trim_end_matches(')')
            .split(", ")
            .map(str::to_string)
            .collect()
    };
    let (left, right) = (strip(left), strip(right));
    assert_eq!(left.len(), right.len(), "{keyset}");
    let undirected: Vec<&str> = order
        .iter()
        .map(|column| column.trim_end_matches(" DESC"))
        .collect();
    assert_eq!(left, undirected, "keyset and ORDER BY differ: {sql}");
    assert!(
        order
            .iter()
            .all(|column| column.ends_with(" DESC") == descending),
        "mixed directions: {order:?}"
    );
    assert_eq!(base(order[0]), first, "{order:?}");
    assert_eq!(base(order[order.len() - 1]), unique_last, "{order:?}");
    for (column, parameter) in left.iter().zip(&right) {
        // Each column is compared with the cursor value of that column.
        let expected = parameters
            .iter()
            .find(|(name, _)| *name == base(column))
            .unwrap_or_else(|| panic!("no cursor parameter for {column}"))
            .1;
        assert_eq!(parameter, expected, "{keyset}");
    }
    for column in &undirected {
        if text_columns.contains(&base(column).as_str()) {
            assert!(
                column.ends_with(" COLLATE \"C\""),
                "{column} is not bytewise"
            );
        } else {
            assert!(!column.contains("COLLATE"), "{column}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_size_defaults_and_rejects_values_outside_one_to_the_maximum() {
        assert_eq!(page_size(None).unwrap(), DEFAULT_PAGE_SIZE);
        assert_eq!(page_size(Some(1)).unwrap(), 1);
        assert_eq!(page_size(Some(MAX_PAGE_SIZE)).unwrap(), MAX_PAGE_SIZE);
        assert!(page_size(Some(0)).is_err());
        assert!(page_size(Some(MAX_PAGE_SIZE + 1)).is_err());
    }

    #[test]
    fn cursors_round_trip_and_are_bound_to_their_collection() {
        let record = RecordCursor {
            zone_id: 4,
            revision: 9,
            filters: RecordFilters {
                q: Some("www".into()),
                ..RecordFilters::default()
            },
            sort: RecordSort::TtlDesc,
            id: 12,
        };
        let encoded = encode_record_cursor(record);
        assert!(
            encoded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        let decoded = decode_record_cursor(&encoded).unwrap();
        assert_eq!((decoded.id, decoded.sort), (12, RecordSort::TtlDesc));
        assert!(decode_zone_cursor(&encoded).is_err());

        let zone = encode_zone_cursor(ZoneCursor {
            filters: ZoneFilters::default(),
            sort: ZoneSort::ActiveDesc,
            name: "example.".into(),
            active: true,
        });
        let decoded = decode_zone_cursor(&zone).unwrap();
        assert_eq!(
            (decoded.name.as_str(), decoded.sort),
            ("example.", ZoneSort::ActiveDesc)
        );
        assert!(decode_record_cursor(&zone).is_err());
    }

    #[test]
    fn version_one_cursors_are_rejected() {
        // The shapes issued before the sort parameter existed.
        let zone = URL_SAFE_NO_PAD
            .encode(r#"{"zones.v1":{"filters":{"q":null,"active":null},"name":"example."}}"#);
        let record = URL_SAFE_NO_PAD.encode(
            r#"{"records.v1":{"zone_id":4,"revision":9,"filters":{"q":null,"rtype":null,"rclass":null,"active":null},"name":"www.example.","rtype":"A","rdata":"192.0.2.1","id":12}}"#,
        );
        assert!(decode_zone_cursor(&zone).is_err());
        assert!(decode_record_cursor(&record).is_err());
    }

    #[test]
    fn sort_values_are_the_documented_keys_with_an_optional_minus() {
        let zones: Vec<&str> = ZoneSort::ALL.iter().map(|sort| sort.as_str()).collect();
        assert_eq!(zones, ["name", "-name", "active", "-active"]);
        let records: Vec<&str> = RecordSort::ALL.iter().map(|sort| sort.as_str()).collect();
        assert_eq!(
            records,
            [
                "name", "-name", "type", "-type", "ttl", "-ttl", "active", "-active"
            ]
        );
        for sort in RecordSort::ALL {
            // The cursor stores the sort with the spelling of the parameter.
            assert_eq!(
                serde_json::to_value(sort).unwrap(),
                serde_json::json!(sort.as_str())
            );
            assert_eq!(
                sort_value(Some(sort.as_str()), &RecordSort::ALL, RecordSort::as_str).unwrap(),
                sort
            );
        }
        for sort in ZoneSort::ALL {
            assert_eq!(
                serde_json::to_value(sort).unwrap(),
                serde_json::json!(sort.as_str())
            );
            assert_eq!(
                sort_value(Some(sort.as_str()), &ZoneSort::ALL, ZoneSort::as_str).unwrap(),
                sort
            );
        }
        assert_eq!(
            sort_value(None, &RecordSort::ALL, RecordSort::as_str).unwrap(),
            RecordSort::Name
        );
        assert_eq!(
            sort_value(None, &ZoneSort::ALL, ZoneSort::as_str).unwrap(),
            ZoneSort::Name
        );
        for bad in [
            "", "NAME", "+name", "--name", "id", "rdata", "name,ttl", " name",
        ] {
            let error = sort_value(Some(bad), &RecordSort::ALL, RecordSort::as_str).unwrap_err();
            assert_eq!(error.status, axum::http::StatusCode::BAD_REQUEST, "{bad:?}");
        }
        for bad in ["type", "ttl", "-ttl"] {
            assert!(
                sort_value(Some(bad), &ZoneSort::ALL, ZoneSort::as_str).is_err(),
                "{bad}"
            );
        }
    }

    /// Issue #52: the largest record cursor the API can issue (every filter
    /// at its maximum, a search of characters JSON escapes, the largest ids)
    /// fits the decode limit with room to spare, and the v2 shape that
    /// carried the record's RDATA is rejected.
    #[test]
    fn record_cursors_stay_small_and_the_rdata_carrying_shape_is_rejected() {
        let largest = encode_record_cursor(RecordCursor {
            zone_id: i64::MAX,
            revision: i64::MAX,
            filters: RecordFilters {
                q: Some("\"".repeat(MAX_SEARCH_LEN)),
                rtype: Some("A".repeat(16)),
                rclass: Some("C".repeat(16)),
                active: Some(false),
            },
            sort: RecordSort::ActiveDesc,
            id: i64::MAX,
        });
        assert!(largest.len() <= 1024, "{} characters", largest.len());
        assert!(decode_record_cursor(&largest).is_ok());

        let v2 = URL_SAFE_NO_PAD.encode(
            r#"{"records.v2":{"zone_id":4,"revision":9,"filters":{"q":null,"rtype":null,"rclass":null,"active":null},"sort":"name","name":"www.example.","rtype":"A","rdata":"192.0.2.1","ttl":300,"active":true,"id":12}}"#,
        );
        assert_eq!(
            decode_record_cursor(&v2).unwrap_err().code(),
            ErrorCode::InvalidCursor
        );
    }

    #[test]
    fn malformed_or_oversized_cursors_are_rejected() {
        for value in ["", "not base64!", "e30", &"A".repeat(MAX_CURSOR_LEN + 1)] {
            assert!(decode_record_cursor(value).is_err(), "{value:.20}");
        }
    }

    #[test]
    fn filters_are_canonical_and_bounded() {
        assert_eq!(search_term(Some("  WWW ")).unwrap().as_deref(), Some("www"));
        assert_eq!(search_term(Some("   ")).unwrap(), None);
        assert!(search_term(Some("caf\u{e9}")).is_err());
        assert!(search_term(Some("a\tb")).is_err());
        assert!(search_term(Some(&"a".repeat(MAX_SEARCH_LEN + 1))).is_err());
        assert_eq!(
            mnemonic("type", Some("aaaa")).unwrap().as_deref(),
            Some("AAAA")
        );
        assert!(mnemonic("type", Some("")).is_err());
        assert!(mnemonic("type", Some("A;B")).is_err());
    }
}
