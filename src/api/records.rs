use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::models::{CreateRecord, DeleteQuery, RecordDto, UpdateRecord};
use super::pagination::{self, Page, RecordCursor, RecordListQuery, RecordSort};
use super::validation::{
    canonical_dns_name, canonical_rdata_wire, map_write_error, next_serial, present_stored_rdata,
    validate_record, zone_record_error,
};
use crate::auth::database::{parse_rclass, parse_rdata_str, parse_rtype};
use crate::auth::zone::{Zone, ZoneRecordError};
use crate::protocol::name::DnsName;
use crate::protocol::rdata::SoaData;
use crate::protocol::record::{RecordType, ResourceRecord};

/// The path of one record: `/zones/{zone}/records/{record_id}`. Named
/// fields, so a parameter that does not parse is reported by its name.
#[derive(serde::Deserialize)]
pub(super) struct RecordPath {
    zone: String,
    record_id: i64,
}

/// One page of a zone's records after the cursor key, matching the filters,
/// in the total order of one `RecordSort`. `q` is an ASCII case-insensitive
/// substring of name, type, class or RDATA; the `C` collation keeps `lower`
/// from folding non-ASCII characters, and makes the order and the keyset
/// comparison bytewise whatever the database collation. Parameters: $1 zone
/// id; the cursor record's $2 id (NULL on the first page) and its stored $3
/// name, $4 type, $5 RDATA, $6 TTL and $7 active, read by id; then $8 q, $9
/// type, $10 class and $11 active filters, and $12 limit. The keyset comparison lists the ORDER BY columns
/// in the same order, with `>` ascending and `<` descending, so a
/// descending sort reverses every component. The SQL is static: one
/// complete query per sort.
macro_rules! list_records_sql {
    ($keyset:literal, $order:literal) => {
        concat!(
            "SELECT r.id, r.zone_id, r.name, r.rtype, r.rclass, r.ttl, r.rdata, r.active FROM records r WHERE r.zone_id=$1 AND ($2::bigint IS NULL OR ",
            $keyset,
            ") AND ($8::text IS NULL OR strpos(lower(r.name COLLATE \"C\"), $8) > 0 OR strpos(lower(r.rtype COLLATE \"C\"), $8) > 0 OR strpos(lower(r.rclass COLLATE \"C\"), $8) > 0 OR strpos(lower(r.rdata COLLATE \"C\"), $8) > 0) AND ($9::text IS NULL OR r.rtype=$9) AND ($10::text IS NULL OR r.rclass=$10) AND ($11::boolean IS NULL OR r.active=$11) ORDER BY ",
            $order,
            " LIMIT $12"
        )
    };
}

const LIST_RECORDS_BY_NAME: &str = list_records_sql!(
    "(r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id) > ($3::text, $4::text, $5::text, $2::bigint)",
    "r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id"
);
const LIST_RECORDS_BY_NAME_DESC: &str = list_records_sql!(
    "(r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id) < ($3::text, $4::text, $5::text, $2::bigint)",
    "r.name COLLATE \"C\" DESC, r.rtype COLLATE \"C\" DESC, r.rdata COLLATE \"C\" DESC, r.id DESC"
);
const LIST_RECORDS_BY_TYPE: &str = list_records_sql!(
    "(r.rtype COLLATE \"C\", r.name COLLATE \"C\", r.rdata COLLATE \"C\", r.id) > ($4::text, $3::text, $5::text, $2::bigint)",
    "r.rtype COLLATE \"C\", r.name COLLATE \"C\", r.rdata COLLATE \"C\", r.id"
);
const LIST_RECORDS_BY_TYPE_DESC: &str = list_records_sql!(
    "(r.rtype COLLATE \"C\", r.name COLLATE \"C\", r.rdata COLLATE \"C\", r.id) < ($4::text, $3::text, $5::text, $2::bigint)",
    "r.rtype COLLATE \"C\" DESC, r.name COLLATE \"C\" DESC, r.rdata COLLATE \"C\" DESC, r.id DESC"
);
const LIST_RECORDS_BY_TTL: &str = list_records_sql!(
    "(r.ttl, r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id) > ($6::integer, $3::text, $4::text, $5::text, $2::bigint)",
    "r.ttl, r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id"
);
const LIST_RECORDS_BY_TTL_DESC: &str = list_records_sql!(
    "(r.ttl, r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id) < ($6::integer, $3::text, $4::text, $5::text, $2::bigint)",
    "r.ttl DESC, r.name COLLATE \"C\" DESC, r.rtype COLLATE \"C\" DESC, r.rdata COLLATE \"C\" DESC, r.id DESC"
);
const LIST_RECORDS_BY_ACTIVE: &str = list_records_sql!(
    "(r.active, r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id) > ($7::boolean, $3::text, $4::text, $5::text, $2::bigint)",
    "r.active, r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id"
);
const LIST_RECORDS_BY_ACTIVE_DESC: &str = list_records_sql!(
    "(r.active, r.name COLLATE \"C\", r.rtype COLLATE \"C\", r.rdata COLLATE \"C\", r.id) < ($7::boolean, $3::text, $4::text, $5::text, $2::bigint)",
    "r.active DESC, r.name COLLATE \"C\" DESC, r.rtype COLLATE \"C\" DESC, r.rdata COLLATE \"C\" DESC, r.id DESC"
);

fn list_records_sql(sort: RecordSort) -> &'static str {
    match sort {
        RecordSort::Name => LIST_RECORDS_BY_NAME,
        RecordSort::NameDesc => LIST_RECORDS_BY_NAME_DESC,
        RecordSort::Type => LIST_RECORDS_BY_TYPE,
        RecordSort::TypeDesc => LIST_RECORDS_BY_TYPE_DESC,
        RecordSort::Ttl => LIST_RECORDS_BY_TTL,
        RecordSort::TtlDesc => LIST_RECORDS_BY_TTL_DESC,
        RecordSort::Active => LIST_RECORDS_BY_ACTIVE,
        RecordSort::ActiveDesc => LIST_RECORDS_BY_ACTIVE_DESC,
    }
}

/// The stored sort key of the record a cursor names.
#[derive(sqlx::FromRow)]
struct CursorRow {
    id: i64,
    name: String,
    rtype: String,
    rdata: String,
    ttl: i32,
    active: bool,
}

pub(super) async fn list_records(
    State(state): State<ApiState>,
    ApiPath(zone): ApiPath<String>,
    ApiQuery(query): ApiQuery<RecordListQuery>,
) -> Result<Response, ApiError> {
    let name = canonical_dns_name(&zone, true)?;
    let limit = pagination::page_size(query.limit)?;
    let filters = query.filters()?;
    let sort = query.sort()?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let (zone_id, revision) =
        sqlx::query_as::<_, (i64, i64)>("SELECT id, revision FROM zones WHERE name=$1 FOR SHARE")
            .bind(&name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found(ErrorCode::ZoneNotFound, "zone not found"))?;
    let after = match query.cursor.as_deref() {
        None => None,
        Some(value) => {
            let cursor = pagination::decode_record_cursor(value)?;
            if cursor.zone_id != zone_id || cursor.filters != filters || cursor.sort != sort {
                return Err(pagination::invalid_cursor());
            }
            if cursor.revision != revision {
                return Err(ApiError::precondition_failed(
                    ErrorCode::ListingChanged,
                    "zone changed since the first page; start the listing again",
                ));
            }
            // Every record write locks the zone row FOR UPDATE and advances
            // its revision, and this transaction holds it FOR SHARE at the
            // cursor's revision, so the record that ended the previous page
            // is still there with the same sort key. A cursor whose id is not
            // in the zone was not issued by this listing.
            let after = sqlx::query_as::<_, CursorRow>(
                "SELECT id, name, rtype, rdata, ttl, active FROM records WHERE zone_id=$1 AND id=$2",
            )
            .bind(zone_id)
            .bind(cursor.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(pagination::invalid_cursor)?;
            Some(after)
        }
    };
    let mut rows = sqlx::query_as::<_, RecordDto>(list_records_sql(sort))
        .bind(zone_id)
        .bind(after.as_ref().map(|cursor| cursor.id))
        .bind(after.as_ref().map(|cursor| cursor.name.as_str()))
        .bind(after.as_ref().map(|cursor| cursor.rtype.as_str()))
        .bind(after.as_ref().map(|cursor| cursor.rdata.as_str()))
        .bind(after.as_ref().map(|cursor| cursor.ttl))
        .bind(after.as_ref().map(|cursor| cursor.active))
        .bind(filters.q.as_deref())
        .bind(filters.rtype.as_deref())
        .bind(filters.rclass.as_deref())
        .bind(filters.active)
        .bind(i64::from(limit) + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    let next_cursor = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last().map(|last| {
            pagination::encode_record_cursor(RecordCursor {
                zone_id,
                revision,
                filters,
                sort,
                id: last.id,
            })
        })
    } else {
        None
    };
    for row in &mut rows {
        row.rdata = present_stored_rdata(&row.rtype, std::mem::take(&mut row.rdata));
    }
    Ok(super::etag::response(
        Json(Page {
            items: rows,
            next_cursor,
        }),
        zone_id,
        revision,
    ))
}

pub(super) async fn get_record(
    State(state): State<ApiState>,
    ApiPath(RecordPath { zone, record_id }): ApiPath<RecordPath>,
) -> Result<Response, ApiError> {
    if record_id <= 0 {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidPathParameter,
            "record_id",
            "record_id must be positive",
        ));
    }
    let zone_name = canonical_dns_name(&zone, true)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let (zone_id, revision) =
        sqlx::query_as::<_, (i64, i64)>("SELECT id, revision FROM zones WHERE name=$1 FOR SHARE")
            .bind(&zone_name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found(ErrorCode::ZoneNotFound, "zone not found"))?;
    let record = sqlx::query_as::<_, RecordDto>(
        "SELECT id, zone_id, name, rtype, rclass, ttl, rdata, active FROM records WHERE zone_id=$1 AND id=$2",
    )
    .bind(zone_id)
    .bind(record_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::not_found(ErrorCode::RecordNotFound, "record not found"))?;
    tx.commit().await.map_err(ApiError::internal)?;
    let record = RecordDto {
        rdata: present_stored_rdata(&record.rtype, record.rdata),
        ..record
    };
    Ok(super::etag::response(Json(record), zone_id, revision))
}

pub(super) async fn create_record(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    ApiPath(zone): ApiPath<String>,
    ApiJson(input): ApiJson<CreateRecord>,
) -> Result<Response, ApiError> {
    let zone_name = canonical_dns_name(&zone, true)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let (zone_id, zone_serial, revision, zone_active) = lock_zone(&mut tx, &zone_name).await?;
    super::etag::require_match(&headers, zone_id, revision)?;
    let input = validate_record(input, &zone_name)?;
    enforce_zone_record_limit(&mut tx, zone_id).await?;
    enforce_rrset_limit(
        &mut tx,
        zone_id,
        &input.name,
        &input.rtype,
        &input.rclass,
        None,
    )
    .await?;
    if input.active {
        enforce_cname_exclusivity(
            &mut tx,
            zone_id,
            &zone_name,
            &input.name,
            &input.rtype,
            None,
        )
        .await?;
        enforce_dname_rules(&mut tx, zone_id, &zone_name, &input, None, false).await?;
        enforce_cds_delete_rule(&mut tx, zone_id, &input, None).await?;
        enforce_rrset_ttl(
            &mut tx,
            zone_id,
            &input.name,
            &input.rtype,
            &input.rclass,
            input.ttl,
            None,
        )
        .await?;
    }
    if input.active && zone_active {
        validate_srv_targets_targeted(
            &mut tx,
            zone_id,
            &zone_name,
            None,
            Some(RecordTargetInfo {
                name: &input.name,
                rtype: &input.rtype,
                rdata: &input.rdata,
                active: input.active,
            }),
            None,
        )
        .await?;
    }
    if duplicate_rdata(&mut tx, zone_id, &input, None).await? {
        return Err(ApiError::conflict(
            ErrorCode::RecordExists,
            "record already exists",
        ));
    }
    let row = sqlx::query_as::<_, RecordDto>("INSERT INTO records (zone_id,name,rtype,rclass,ttl,rdata,active) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id,zone_id,name,rtype,rclass,ttl,rdata,active")
        .bind(zone_id).bind(input.name).bind(input.rtype).bind(input.rclass).bind(input.ttl).bind(input.rdata).bind(input.active)
        .fetch_one(&mut *tx).await.map_err(map_write_error(ErrorCode::RecordExists, "record already exists"))?;
    let (next_revision, next_zone_serial) =
        bump_serial(&mut tx, zone_id, zone_serial, revision).await?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "record.create",
            resource_type: "record",
            resource_name: &row.name,
            zone_name: &zone_name,
            zone_revision: Some(next_revision),
            detail: serde_json::json!({
                "record_id": row.id,
                "rtype": row.rtype,
                "rclass": row.rclass,
                "ttl": row.ttl,
                "active": row.active,
            }),
        },
    )
    .await?;
    ensure_zone_signable(&mut tx, state.auth.as_ref(), &zone_name).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(super::etag::response_with_serial(
        (StatusCode::CREATED, Json(row)),
        zone_id,
        next_revision,
        next_zone_serial,
    ))
}

pub(super) async fn update_record(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    ApiPath(RecordPath { zone, record_id }): ApiPath<RecordPath>,
    ApiJson(input): ApiJson<UpdateRecord>,
) -> Result<Response, ApiError> {
    if record_id <= 0 {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidPathParameter,
            "record_id",
            "record_id must be positive",
        ));
    }
    let zone_name = canonical_dns_name(&zone, true)?;
    if input.is_empty() {
        return Err(ApiError::bad_request(
            ErrorCode::EmptyUpdate,
            "provide at least one field to update",
        ));
    }
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let (zone_id, zone_serial, revision, zone_active) = lock_zone(&mut tx, &zone_name).await?;
    super::etag::require_match(&headers, zone_id, revision)?;
    let current = fetch_record(&mut tx, &zone_name, record_id).await?;
    let mut merged = CreateRecord {
        name: input.name.unwrap_or_else(|| current.name.clone()),
        rtype: input.rtype.unwrap_or_else(|| current.rtype.clone()),
        rclass: input.rclass.unwrap_or_else(|| current.rclass.clone()),
        ttl: input.ttl.unwrap_or(current.ttl),
        rdata: input.rdata.unwrap_or_else(|| current.rdata.clone()),
        active: input.active.unwrap_or(current.active),
    };
    merged = validate_record(merged, &zone_name)?;
    ensure_apex_ns_survives(
        &mut tx,
        current.zone_id,
        &zone_name,
        &current,
        Some(&merged),
        Some(record_id),
    )
    .await?;
    let unchanged = current.name == merged.name
        && current.rtype == merged.rtype
        && current.rclass == merged.rclass
        && current.ttl == merged.ttl
        && current.active == merged.active
        && canonical_rdata_wire(&current.rtype, &current.rdata)
            .map_err(|_| ApiError::internal("stored record contains invalid RDATA"))?
            == canonical_rdata_wire(&merged.rtype, &merged.rdata)?;
    if unchanged {
        tx.rollback().await.map_err(ApiError::internal)?;
        return Ok(super::etag::response_with_serial(
            Json(current),
            zone_id,
            revision,
            zone_serial,
        ));
    }
    if merged.name != current.name
        || merged.rtype != current.rtype
        || merged.rclass != current.rclass
    {
        enforce_rrset_limit(
            &mut tx,
            current.zone_id,
            &merged.name,
            &merged.rtype,
            &merged.rclass,
            Some(record_id),
        )
        .await?;
    }
    if merged.active {
        enforce_cname_exclusivity(
            &mut tx,
            current.zone_id,
            &zone_name,
            &merged.name,
            &merged.rtype,
            Some(record_id),
        )
        .await?;
        enforce_dname_rules(
            &mut tx,
            current.zone_id,
            &zone_name,
            &merged,
            Some(record_id),
            current.active && current.name == merged.name && current.rtype == merged.rtype,
        )
        .await?;
        enforce_cds_delete_rule(&mut tx, current.zone_id, &merged, Some(record_id)).await?;
        enforce_rrset_ttl(
            &mut tx,
            current.zone_id,
            &merged.name,
            &merged.rtype,
            &merged.rclass,
            merged.ttl,
            Some(record_id),
        )
        .await?;
    }
    if zone_active && (current.active || merged.active) {
        validate_srv_targets_targeted(
            &mut tx,
            current.zone_id,
            &zone_name,
            Some(RecordTargetInfo {
                name: &current.name,
                rtype: &current.rtype,
                rdata: &current.rdata,
                active: current.active,
            }),
            Some(RecordTargetInfo {
                name: &merged.name,
                rtype: &merged.rtype,
                rdata: &merged.rdata,
                active: merged.active,
            }),
            Some(record_id),
        )
        .await?;
    }
    if duplicate_rdata(&mut tx, current.zone_id, &merged, Some(record_id)).await? {
        return Err(ApiError::conflict(
            ErrorCode::RecordExists,
            "record already exists",
        ));
    }
    let row = sqlx::query_as::<_, RecordDto>("UPDATE records SET name=$3,rtype=$4,rclass=$5,ttl=$6,rdata=$7,active=$8,updated_at=NOW() WHERE zone_id=$1 AND id=$2 RETURNING id,zone_id,name,rtype,rclass,ttl,rdata,active")
        .bind(current.zone_id).bind(record_id).bind(merged.name).bind(merged.rtype).bind(merged.rclass).bind(merged.ttl).bind(merged.rdata).bind(merged.active)
        .fetch_one(&mut *tx).await.map_err(map_write_error(ErrorCode::RecordExists, "record already exists"))?;
    let (next_revision, next_zone_serial) =
        bump_serial(&mut tx, current.zone_id, zone_serial, revision).await?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "record.update",
            resource_type: "record",
            resource_name: &row.name,
            zone_name: &zone_name,
            zone_revision: Some(next_revision),
            detail: serde_json::json!({
                "record_id": row.id,
                "rtype": row.rtype,
                "ttl_before": current.ttl,
                "ttl_after": row.ttl,
                "active_before": current.active,
                "active_after": row.active,
            }),
        },
    )
    .await?;
    ensure_zone_signable(&mut tx, state.auth.as_ref(), &zone_name).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(super::etag::response_with_serial(
        Json(row),
        zone_id,
        next_revision,
        next_zone_serial,
    ))
}

pub(super) async fn delete_record(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    ApiPath(RecordPath { zone, record_id }): ApiPath<RecordPath>,
    ApiQuery(query): ApiQuery<DeleteQuery>,
) -> Result<Response, ApiError> {
    if record_id <= 0 {
        return Err(ApiError::bad_request_field(
            ErrorCode::InvalidPathParameter,
            "record_id",
            "record_id must be positive",
        ));
    }
    let confirm = match query.confirm.as_deref() {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => {
            return Err(ApiError::confirmation_required(
                "exact-target confirmation is required for delete",
            ));
        }
    };
    if confirm != record_id.to_string() {
        return Err(ApiError::confirmation_mismatch(
            "confirmation does not match the target record id",
        ));
    }
    let zone_name = canonical_dns_name(&zone, true)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let (zone_id, zone_serial, revision, zone_active) = lock_zone(&mut tx, &zone_name).await?;
    super::etag::require_match(&headers, zone_id, revision)?;
    let current = fetch_record(&mut tx, &zone_name, record_id).await?;
    if zone_active && current.active {
        validate_srv_targets_targeted(
            &mut tx,
            current.zone_id,
            &zone_name,
            Some(RecordTargetInfo {
                name: &current.name,
                rtype: &current.rtype,
                rdata: &current.rdata,
                active: current.active,
            }),
            None,
            Some(record_id),
        )
        .await?;
    }
    ensure_apex_ns_survives(
        &mut tx,
        current.zone_id,
        &zone_name,
        &current,
        None,
        Some(record_id),
    )
    .await?;
    sqlx::query("DELETE FROM records WHERE id=$1 AND zone_id=$2")
        .bind(record_id)
        .bind(current.zone_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    let (next_revision, next_zone_serial) =
        bump_serial(&mut tx, current.zone_id, zone_serial, revision).await?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "record.delete",
            resource_type: "record",
            resource_name: &current.name,
            zone_name: &zone_name,
            zone_revision: Some(next_revision),
            detail: serde_json::json!({
                "record_id": record_id,
                "rtype": current.rtype,
                "rclass": current.rclass,
            }),
        },
    )
    .await?;
    ensure_zone_signable(&mut tx, state.auth.as_ref(), &zone_name).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(super::etag::response_with_serial(
        StatusCode::NO_CONTENT,
        zone_id,
        next_revision,
        next_zone_serial,
    ))
}

async fn lock_zone(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone: &str,
) -> Result<(i64, i64, i64, bool), ApiError> {
    sqlx::query_as::<_, (i64, i64, i64, bool)>(
        "SELECT id, soa_serial, revision, active FROM zones WHERE name=$1 FOR UPDATE",
    )
    .bind(zone)
    .fetch_optional(&mut **tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::not_found(ErrorCode::ZoneNotFound, "zone not found"))
}

pub(super) struct RecordTargetInfo<'a> {
    pub name: &'a str,
    pub rtype: &'a str,
    pub rdata: &'a str,
    pub active: bool,
}

fn candidate_delegation_names(origin: &DnsName, target: &DnsName) -> Vec<DnsName> {
    let origin_len = origin.labels().len();
    let name_labels = target.labels();
    let mut candidates = Vec::new();
    for i in (origin_len + 1)..=name_labels.len() {
        let candidate_labels = &name_labels[name_labels.len() - i..];
        if let Ok(candidate) = DnsName::from_labels(candidate_labels)
            && candidate != *origin
        {
            candidates.push(candidate);
        }
    }
    candidates
}

fn collect_touched_record_name(
    rec: Option<&RecordTargetInfo<'_>>,
    touched: &mut Vec<DnsName>,
    check_equals: &mut bool,
    check_below: &mut bool,
) {
    if let Some(r) = rec
        && r.active
    {
        if let Ok(name) = DnsName::from_str(r.name)
            && !touched.contains(&name)
        {
            touched.push(name);
        }
        match r.rtype {
            "A" | "AAAA" | "CNAME" => *check_equals = true,
            "NS" => *check_below = true,
            _ => {}
        }
    }
}

fn rtypes_target_matches(rec: &RecordTargetInfo<'_>, target: &DnsName) -> bool {
    rec.active && DnsName::from_str(rec.name).is_ok_and(|name| name == *target)
}

/// Whether the zone has SRV records and a wildcard or DNAME, before or after
/// the write. Any name can then decide what an SRV target resolves to, because
/// a name that exists hides the wildcard: the whole zone has to be checked.
async fn target_may_be_synthesized(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    old: Option<&RecordTargetInfo<'_>>,
    new: Option<&RecordTargetInfo<'_>>,
    exclude_id: Option<i64>,
) -> Result<bool, ApiError> {
    let written = || old.into_iter().chain(new).filter(|record| record.active);
    let synthesizes = written().any(|r| r.name.starts_with("*.") || r.rtype == "DNAME");
    let is_srv = written().any(|record| record.rtype == "SRV");
    sqlx::query_scalar::<_, bool>(
        "SELECT ($3 OR EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND rtype='SRV' AND active=TRUE AND ($2::BIGINT IS NULL OR id<>$2))) \
         AND ($4 OR EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND (name LIKE '*.%' OR rtype='DNAME') AND active=TRUE AND ($2::BIGINT IS NULL OR id<>$2)))",
    )
    .bind(zone_id)
    .bind(exclude_id)
    .bind(is_srv)
    .bind(synthesizes)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)
}

pub(super) async fn validate_srv_targets_targeted(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    zone_name: &str,
    old: Option<RecordTargetInfo<'_>>,
    new: Option<RecordTargetInfo<'_>>,
    exclude_id: Option<i64>,
) -> Result<(), ApiError> {
    let origin = DnsName::from_str(zone_name)
        .map_err(|error| ApiError::internal(format!("stored zone name is invalid: {error}")))?;

    if target_may_be_synthesized(tx, zone_id, old.as_ref(), new.as_ref(), exclude_id).await? {
        return validate_srv_targets_in_zone(tx, zone_id, zone_name, exclude_id, new.as_ref())
            .await;
    }

    let mut touched_names = Vec::new();
    let mut check_srv_targeting_touched = false;
    let mut check_srv_below_touched = false;

    collect_touched_record_name(
        old.as_ref(),
        &mut touched_names,
        &mut check_srv_targeting_touched,
        &mut check_srv_below_touched,
    );
    collect_touched_record_name(
        new.as_ref(),
        &mut touched_names,
        &mut check_srv_targeting_touched,
        &mut check_srv_below_touched,
    );

    let mut srv_targets_to_validate: Vec<DnsName> = Vec::new();

    // 1. The written record itself, when new is an active SRV
    if let Some(new_rec) = &new
        && new_rec.active
        && new_rec.rtype == "SRV"
    {
        let rdata = parse_rdata_str(RecordType::SRV, new_rec.rdata).map_err(|error| {
            ApiError::bad_request_field(ErrorCode::InvalidRdata, "rdata", error.to_string())
        })?;
        if let crate::protocol::rdata::RData::SRV(srv) = rdata
            && !srv_targets_to_validate.contains(&srv.target)
        {
            srv_targets_to_validate.push(srv.target);
        }
    }

    // 2 & 3. Active SRVs targeting a touched name or below a touched name
    if check_srv_targeting_touched || check_srv_below_touched {
        let rows = sqlx::query_as::<_, (i64, String, String)>(
            "SELECT id, name, rdata FROM records WHERE zone_id=$1 AND rtype='SRV' AND active=TRUE AND ($2::BIGINT IS NULL OR id<>$2)"
        )
        .bind(zone_id)
        .bind(exclude_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(ApiError::internal)?;

        for (srv_id, _srv_name, srv_rdata) in rows {
            let rdata = match parse_rdata_str(RecordType::SRV, &srv_rdata) {
                Ok(crate::protocol::rdata::RData::SRV(srv)) => srv,
                Ok(_) => continue,
                Err(error) => {
                    tracing::error!("stored SRV record {srv_id} RDATA is invalid: {error}");
                    return Err(ApiError::internal(format!(
                        "stored record RDATA is invalid: {error}"
                    )));
                }
            };
            let target = rdata.target;
            let mut should_recheck = false;
            if check_srv_targeting_touched && touched_names.iter().any(|tn| tn == &target) {
                should_recheck = true;
            }
            if check_srv_below_touched
                && !should_recheck
                && touched_names.iter().any(|tn| target.is_subdomain_of(tn))
            {
                should_recheck = true;
            }
            if should_recheck && !srv_targets_to_validate.contains(&target) {
                srv_targets_to_validate.push(target);
            }
        }
    }

    if srv_targets_to_validate.is_empty() {
        return Ok(());
    }

    for target in srv_targets_to_validate {
        // Root target and out-of-zone targets are exempt
        if target == DnsName::root() || !target.is_subdomain_of(&origin) {
            continue;
        }

        // Targets below a delegation (NS at a name strictly below apex) are exempt
        let candidates = candidate_delegation_names(&origin, &target);
        if !candidates.is_empty() {
            let is_delegated_by_new = new.as_ref().is_some_and(|new_rec| {
                new_rec.active
                    && new_rec.rtype == "NS"
                    && DnsName::from_str(new_rec.name).is_ok_and(|n| candidates.contains(&n))
            });

            let candidate_names: Vec<String> = candidates.iter().map(|c| c.to_dotted()).collect();
            let has_delegation = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND rtype='NS' AND name=ANY($2) AND active=TRUE AND ($3::BIGINT IS NULL OR id<>$3))"
            )
            .bind(zone_id)
            .bind(&candidate_names)
            .bind(exclude_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(ApiError::internal)?;

            if is_delegated_by_new || has_delegation {
                continue;
            }
        }

        // Fetch active rtypes at target
        let target_str = target.to_dotted();
        let mut active_rtypes = sqlx::query_scalar::<_, String>(
            "SELECT rtype FROM records WHERE zone_id=$1 AND name=$2 AND active=TRUE AND ($3::BIGINT IS NULL OR id<>$3)"
        )
        .bind(zone_id)
        .bind(&target_str)
        .bind(exclude_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(ApiError::internal)?;

        if let Some(new_rec) = &new
            && rtypes_target_matches(new_rec, &target)
        {
            active_rtypes.push(new_rec.rtype.to_string());
        }

        if active_rtypes.iter().any(|rt| rt == "CNAME") {
            return Err(zone_record_error(ZoneRecordError::SrvTargetAlias));
        }

        if !active_rtypes.iter().any(|rt| rt == "A" || rt == "AAAA") {
            return Err(zone_record_error(ZoneRecordError::SrvTargetMissingAddress));
        }
    }

    Ok(())
}

pub(super) async fn validate_srv_targets_in_zone(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    zone_name: &str,
    exclude_id: Option<i64>,
    replacement: Option<&RecordTargetInfo<'_>>,
) -> Result<(), ApiError> {
    let origin = DnsName::from_str(zone_name)
        .map_err(|error| ApiError::internal(format!("stored zone name is invalid: {error}")))?;
    let soa = SoaData {
        mname: origin.clone(),
        rname: origin.clone(),
        serial: 1,
        refresh: 0,
        retry: 0,
        expire: 0,
        minimum: 0,
    };
    let mut zone = Zone::new(origin, soa, 0);
    let rows = sqlx::query_as::<_, (String, String, String, i32, String)>(
        "SELECT name, rtype, rclass, ttl, rdata FROM records WHERE zone_id=$1 AND active=TRUE AND ($2::BIGINT IS NULL OR id<>$2)",
    )
    .bind(zone_id)
    .bind(exclude_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    for (name, rtype, rclass, ttl, rdata) in rows {
        let record = ResourceRecord {
            name: DnsName::from_str(&name).map_err(|error| {
                ApiError::internal(format!("stored record name is invalid: {error}"))
            })?,
            rtype: parse_rtype(&rtype).map_err(|error| {
                ApiError::internal(format!("stored record type is invalid: {error}"))
            })?,
            rclass: parse_rclass(&rclass).map_err(|error| {
                ApiError::internal(format!("stored record class is invalid: {error}"))
            })?,
            ttl: u32::try_from(ttl).map_err(|error| {
                ApiError::internal(format!("stored record TTL is invalid: {error}"))
            })?,
            rdata: parse_rdata_str(parse_rtype(&rtype).map_err(ApiError::internal)?, &rdata)
                .map_err(|error| {
                    ApiError::internal(format!("stored record RDATA is invalid: {error}"))
                })?,
        };
        zone.add_record(record).map_err(|error| match error {
            ZoneRecordError::ZoneLimit => {
                ApiError::zone_record_limit_exceeded("zone record limit exceeded")
                    .with_param("max", crate::auth::zone::MAX_RECORDS_PER_ZONE)
            }
            ZoneRecordError::RrsetLimit => {
                ApiError::rrset_limit_exceeded("name", "rrset record limit exceeded")
                    .with_param("max", crate::auth::zone::MAX_RECORDS_PER_RRSET)
            }
            _ => ApiError::internal(format!("stored zone data is invalid: {error}")),
        })?;
    }
    if let Some(replacement) = replacement.filter(|record| record.active) {
        let rtype = parse_rtype(replacement.rtype).map_err(|error| {
            ApiError::internal(format!("validated record type became invalid: {error}"))
        })?;
        let name = DnsName::from_str(replacement.name).map_err(|error| {
            ApiError::internal(format!("validated record name became invalid: {error}"))
        })?;
        let record = ResourceRecord {
            ttl: zone.lookup(&name, rtype).map_or(0, |rrset| rrset.ttl),
            name,
            rtype,
            rclass: zone.rclass,
            rdata: parse_rdata_str(rtype, replacement.rdata).map_err(|error| {
                ApiError::internal(format!("validated record RDATA became invalid: {error}"))
            })?,
        };
        match zone.add_record(record) {
            // The caller reports a duplicate as such.
            Ok(()) | Err(ZoneRecordError::DuplicateRdata) => {}
            Err(ZoneRecordError::ZoneLimit) => {
                return Err(
                    ApiError::zone_record_limit_exceeded("zone record limit exceeded")
                        .with_param("max", crate::auth::zone::MAX_RECORDS_PER_ZONE),
                );
            }
            Err(ZoneRecordError::RrsetLimit) => {
                return Err(
                    ApiError::rrset_limit_exceeded("name", "rrset record limit exceeded")
                        .with_param("max", crate::auth::zone::MAX_RECORDS_PER_RRSET),
                );
            }
            Err(error) => {
                return Err(ApiError::internal(format!(
                    "validated zone update is invalid: {error}"
                )));
            }
        }
    }
    zone.validate_srv_targets().map_err(|error| match error {
        ZoneRecordError::SrvTargetAlias | ZoneRecordError::SrvTargetMissingAddress => {
            zone_record_error(error)
        }
        ZoneRecordError::ZoneLimit => {
            ApiError::zone_record_limit_exceeded("zone record limit exceeded")
                .with_param("max", crate::auth::zone::MAX_RECORDS_PER_ZONE)
        }
        ZoneRecordError::RrsetLimit => {
            ApiError::rrset_limit_exceeded("name", "rrset record limit exceeded")
                .with_param("max", crate::auth::zone::MAX_RECORDS_PER_RRSET)
        }
        _ => ApiError::internal(error),
    })
}

async fn fetch_record(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone: &str,
    record_id: i64,
) -> Result<RecordDto, ApiError> {
    let record = sqlx::query_as::<_, RecordDto>("SELECT r.id, r.zone_id, r.name, r.rtype, r.rclass, r.ttl, r.rdata, r.active FROM records r JOIN zones z ON z.id=r.zone_id WHERE z.name=$1 AND r.id=$2 FOR UPDATE OF r")
        .bind(zone).bind(record_id).fetch_optional(&mut **tx).await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found(ErrorCode::RecordNotFound, "record not found"))?;
    // An update that leaves rdata out keeps the served strings of a row
    // stored before TXT canonicalization instead of failing validation.
    Ok(RecordDto {
        rdata: present_stored_rdata(&record.rtype, record.rdata),
        ..record
    })
}

async fn enforce_cname_exclusivity(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    zone_name: &str,
    name: &str,
    rtype: &str,
    exclude_id: Option<i64>,
) -> Result<(), ApiError> {
    // RFC 1034 §3.6.2 / RFC 2181 §10.1: the zone apex always holds the
    // synthesized SOA record, so an active CNAME at the apex is forbidden even
    // while the zone is an inactive draft without apex NS records yet.
    if rtype == "CNAME" && name == zone_name {
        return Err(ApiError::conflict_field(
            ErrorCode::CnameConflict,
            "name",
            "CNAME records cannot be placed at the zone apex",
        ));
    }
    let Some(exclude_id) = exclude_id else {
        return enforce_cname_conflict(tx, zone_id, name, rtype, None).await;
    };
    enforce_cname_conflict(tx, zone_id, name, rtype, Some(exclude_id)).await
}

async fn enforce_cname_conflict(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    name: &str,
    rtype: &str,
    exclude_id: Option<i64>,
) -> Result<(), ApiError> {
    let has_conflict = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND name=$2 AND active=TRUE AND ($3='CNAME' OR rtype='CNAME') AND NOT ((rtype IN ('RRSIG', 'NSEC') AND $3='CNAME') OR (rtype='CNAME' AND $3 IN ('RRSIG', 'NSEC'))) AND ($4::BIGINT IS NULL OR id<>$4))",
    )
    .bind(zone_id).bind(name).bind(rtype).bind(exclude_id)
    .fetch_one(&mut **tx).await.map_err(ApiError::internal)?;
    if has_conflict {
        return Err(ApiError::conflict_field(
            ErrorCode::CnameConflict,
            "name",
            "CNAME records cannot coexist with other active data at the same name",
        ));
    }
    Ok(())
}

/// An NSEC3 record, or an RRSIG over one: its hashed owner sits below the
/// apex by construction (RFC 5155 §7.1), also when the apex holds a DNAME,
/// so the DNAME descendant rule does not apply to it (as at zone-file load).
fn is_nsec3_chain_record(rtype: &str, rdata: &str) -> bool {
    rtype == "NSEC3"
        || (rtype == "RRSIG"
            && rdata.split_whitespace().next().is_some_and(|covered| {
                matches!(covered.to_ascii_uppercase().as_str(), "NSEC3" | "TYPE50")
            }))
}

/// RFC 6672 §2.3/§2.4/§3.3: no DNAME beside non-apex NS, no wildcard DNAME
/// owners, no resource records below a DNAME owner, and DNAME is a singleton
/// type. A dynamic update can hide active records below a new DNAME (§5.2);
/// with `keeps_place` an edit of an active record that keeps its owner and
/// type may then leave them there.
async fn enforce_dname_rules(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    zone_name: &str,
    input: &CreateRecord,
    exclude_id: Option<i64>,
    keeps_place: bool,
) -> Result<(), ApiError> {
    let conflict = |message: &str| {
        ApiError::conflict_field(ErrorCode::DnameConflict, "name", message.to_string())
    };
    let owner = DnsName::from_str(&input.name).map_err(|error| {
        ApiError::internal(format!("validated record name became invalid: {error}"))
    })?;
    let origin = DnsName::from_str(zone_name)
        .map_err(|error| ApiError::internal(format!("stored zone name is invalid: {error}")))?;
    if !keeps_place && !is_nsec3_chain_record(&input.rtype, &input.rdata) {
        let labels = owner.labels();
        let ancestors = (1..=labels.len().saturating_sub(origin.labels().len()))
            .map(|start| DnsName::from_labels(&labels[start..]).map(|name| name.to_dotted()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                ApiError::internal(format!("validated record name became invalid: {error}"))
            })?;
        if !ancestors.is_empty() {
            let below_dname = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND active=TRUE AND rtype='DNAME' AND name=ANY($2) AND ($3::BIGINT IS NULL OR id<>$3))",
            )
            .bind(zone_id)
            .bind(&ancestors)
            .bind(exclude_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(ApiError::internal)?;
            if below_dname {
                return Err(conflict("records cannot exist below an active DNAME owner"));
            }
        }
    }
    if input.rtype == "NS" && owner != origin {
        let same_owner_dname = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND active=TRUE AND rtype='DNAME' AND name=$2 AND ($3::BIGINT IS NULL OR id<>$3))",
        )
        .bind(zone_id)
        .bind(&input.name)
        .bind(exclude_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(ApiError::internal)?;
        if same_owner_dname {
            return Err(conflict(
                "a non-apex NS record cannot coexist with an active DNAME (RFC 6672 section 2.3)",
            ));
        }
    }
    if input.rtype != "DNAME" {
        return Ok(());
    }
    if owner.labels().first().is_some_and(|l| l == "*") {
        return Err(conflict(
            "a wildcard owner cannot hold a DNAME record (RFC 6672 section 3.3)",
        ));
    }
    if owner != origin {
        let same_owner_ns = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND active=TRUE AND rtype='NS' AND name=$2 AND ($3::BIGINT IS NULL OR id<>$3))",
        )
        .bind(zone_id)
        .bind(&input.name)
        .bind(exclude_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(ApiError::internal)?;
        if same_owner_ns {
            return Err(conflict(
                "a DNAME cannot coexist with a non-apex NS record (RFC 6672 section 2.3)",
            ));
        }
    }
    let second_dname = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND active=TRUE AND rtype='DNAME' AND name=$2 AND ($3::BIGINT IS NULL OR id<>$3))",
    )
    .bind(zone_id)
    .bind(&input.name)
    .bind(exclude_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    if second_dname {
        return Err(conflict("an owner can hold only one active DNAME record"));
    }
    if keeps_place {
        return Ok(());
    }
    let suffix = format!(".{}", input.name);
    let data_below = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND active=TRUE AND right(name, $3) = $2 AND NOT (rtype='NSEC3' OR (rtype='RRSIG' AND upper(split_part(btrim(rdata), ' ', 1)) IN ('NSEC3', 'TYPE50'))) AND ($4::BIGINT IS NULL OR id<>$4))",
    )
    .bind(zone_id)
    .bind(&suffix)
    .bind(i32::try_from(suffix.len()).map_err(ApiError::internal)?)
    .bind(exclude_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    if data_below {
        return Err(conflict(
            "a DNAME cannot be placed above active records at its subdomains",
        ));
    }
    Ok(())
}

/// RFC 8078 §4: a CDS or CDNSKEY delete signal is the only active record of
/// its RRset.
async fn enforce_cds_delete_rule(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    input: &CreateRecord,
    exclude_id: Option<i64>,
) -> Result<(), ApiError> {
    if !matches!(input.rtype.as_str(), "CDS" | "CDNSKEY") {
        return Ok(());
    }
    let mut texts = sqlx::query_scalar::<_, String>(
        "SELECT rdata FROM records WHERE zone_id=$1 AND name=$2 AND rtype=$3 AND active=TRUE AND ($4::BIGINT IS NULL OR id<>$4)",
    )
    .bind(zone_id)
    .bind(&input.name)
    .bind(&input.rtype)
    .bind(exclude_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    texts.push(input.rdata.clone());
    let rtype = parse_rtype(&input.rtype).map_err(ApiError::internal)?;
    let rrset = texts
        .iter()
        .map(|text| parse_rdata_str(rtype, text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(ApiError::internal)?;
    if crate::auth::cds::mixes_delete(&rrset) {
        return Err(ApiError::conflict_field(
            ErrorCode::CdsDeleteConflict,
            "rdata",
            "a CDS or CDNSKEY delete signal must be the only active record of its type (RFC 8078 section 4)",
        ));
    }
    Ok(())
}

async fn enforce_rrset_ttl(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    name: &str,
    rtype: &str,
    rclass: &str,
    ttl: i32,
    exclude_id: Option<i64>,
) -> Result<(), ApiError> {
    // RFC 4034 permits an RRSIG RRset to contain signatures whose wire TTLs
    // reflect different Original TTL values from the RRsets they cover.
    // RFC 4035 requires each signature's TTL to match its covered RRset, so
    // enforcing the ordinary RFC 2181 RRset TTL rule here would reject valid
    // DNSSEC data before the authoritative loader can preserve it.
    if !requires_uniform_rrset_ttl(rtype) {
        return Ok(());
    }
    let mismatch = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND name=$2 AND rtype=$3 AND rclass=$4 AND active=TRUE AND ttl<>$5 AND ($6::BIGINT IS NULL OR id<>$6))",
    )
    .bind(zone_id)
    .bind(name)
    .bind(rtype)
    .bind(rclass)
    .bind(ttl)
    .bind(exclude_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    if mismatch {
        return Err(ApiError::conflict_field(
            ErrorCode::RrsetTtlMismatch,
            "ttl",
            "all records in an active RRset must use the same TTL",
        ));
    }
    Ok(())
}

fn requires_uniform_rrset_ttl(rtype: &str) -> bool {
    rtype != "RRSIG"
}

async fn duplicate_rdata(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    input: &CreateRecord,
    exclude_id: Option<i64>,
) -> Result<bool, ApiError> {
    let incoming = canonical_rdata_wire(&input.rtype, &input.rdata)?;
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT rdata FROM records WHERE zone_id=$1 AND name=$2 AND rtype=$3 AND rclass=$4 AND active=$5 AND ($6::BIGINT IS NULL OR id<>$6)",
    )
    .bind(zone_id)
    .bind(&input.name)
    .bind(&input.rtype)
    .bind(&input.rclass)
    .bind(input.active)
    .bind(exclude_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(ApiError::internal)?;

    for existing in rows {
        let existing_wire = canonical_rdata_wire(&input.rtype, &existing)
            .map_err(|_| ApiError::internal("stored record contains invalid RDATA"))?;
        if incoming == existing_wire {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn ensure_apex_ns_survives(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    zone_name: &str,
    current: &RecordDto,
    replacement: Option<&CreateRecord>,
    record_id: Option<i64>,
) -> Result<(), ApiError> {
    let current_is_apex_ns = current.name == zone_name
        && current.rtype == "NS"
        && current.rclass == "IN"
        && current.active;
    let replacement_is_apex_ns = replacement.is_some_and(|replacement| {
        replacement.name == zone_name
            && replacement.rtype == "NS"
            && replacement.rclass == "IN"
            && replacement.active
    });
    if !current_is_apex_ns || replacement_is_apex_ns {
        return Ok(());
    }
    let zone_active = sqlx::query_scalar::<_, bool>("SELECT active FROM zones WHERE id=$1")
        .bind(zone_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(ApiError::internal)?;
    if !zone_active {
        return Ok(());
    }
    let another_apex_ns = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND name=$2 AND rtype='NS' AND rclass='IN' AND active=TRUE AND ($3::BIGINT IS NULL OR id<>$3))",
    )
    .bind(zone_id)
    .bind(zone_name)
    .bind(record_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    if !another_apex_ns {
        return Err(ApiError::conflict(
            ErrorCode::LastApexNs,
            "cannot remove the last active apex NS from an active zone; deactivate the zone first",
        ));
    }
    Ok(())
}

async fn bump_serial(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    current_serial: i64,
    current_revision: i64,
) -> Result<(i64, i64), ApiError> {
    let serial = next_serial(current_serial).map_err(|_| {
        ApiError::internal("stored SOA serial is outside the unsigned 32-bit range")
    })?;
    let revision = current_revision.checked_add(1).ok_or_else(|| {
        ApiError::conflict(
            ErrorCode::ZoneRevisionExhausted,
            "zone management revision is exhausted",
        )
    })?;
    let result =
        sqlx::query("UPDATE zones SET soa_serial=$2, revision=$3, updated_at=NOW() WHERE id=$1")
            .bind(zone_id)
            .bind(serial)
            .bind(revision)
            .execute(&mut **tx)
            .await
            .map_err(ApiError::internal)?;
    if result.rows_affected() != 1 {
        return Err(ApiError::internal(
            "zone disappeared during record transaction",
        ));
    }
    Ok((revision, serial))
}

/// Online signing must accept the zone as this transaction leaves it. The
/// catalog keeps serving the last snapshot it could sign, so a change the
/// signer refuses would be stored, answered as a success and never served,
/// and every later change to the zone with it. Inactive zones are not served
/// and are not checked; without an authoritative engine nothing signs.
pub(super) async fn ensure_zone_signable(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    auth: Option<&crate::auth::AuthEngine>,
    zone_name: &str,
) -> Result<(), ApiError> {
    let Some(engine) = auth else {
        return Ok(());
    };
    let origin = DnsName::from_str(zone_name).map_err(ApiError::internal)?;
    if !engine.catalog().signs_zone(&origin) {
        return Ok(());
    }
    let Some(locked) = crate::auth::database::DatabaseBackend::lock_zone_for_update(tx, zone_name)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(());
    };
    let catalog = engine.catalog().clone();
    // Signing a large zone is CPU work: keep it off the async workers.
    let checked = tokio::task::spawn_blocking(move || catalog.check_signing(&locked.zone))
        .await
        .map_err(ApiError::internal)?;
    checked.map_err(|error| {
        tracing::warn!(
            zone = %zone_name,
            error = %error,
            "Refused a zone change that online DNSSEC signing cannot sign"
        );
        ApiError::conflict(
            ErrorCode::ZoneSigningFailed,
            "online DNSSEC signing refuses the zone as this change would leave it; nothing was stored",
        )
    })
}

pub(super) async fn enforce_zone_record_limit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
) -> Result<(), ApiError> {
    enforce_zone_record_limit_with_cap(tx, zone_id, crate::auth::zone::MAX_RECORDS_PER_ZONE).await
}

pub(super) async fn enforce_zone_record_limit_with_cap(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    max: usize,
) -> Result<(), ApiError> {
    let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM records WHERE zone_id=$1")
        .bind(zone_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(ApiError::internal)?;
    check_zone_record_count(count, max)
}

pub(super) fn check_zone_record_count(count: i64, max: usize) -> Result<(), ApiError> {
    if count < 0 || count as usize >= max {
        return Err(
            ApiError::zone_record_limit_exceeded("zone record limit exceeded")
                .with_param("max", max),
        );
    }
    Ok(())
}

pub(super) async fn enforce_rrset_limit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    name: &str,
    rtype: &str,
    rclass: &str,
    exclude_id: Option<i64>,
) -> Result<(), ApiError> {
    enforce_rrset_limit_with_cap(
        tx,
        zone_id,
        name,
        rtype,
        rclass,
        exclude_id,
        crate::auth::zone::MAX_RECORDS_PER_RRSET,
    )
    .await
}

pub(super) async fn enforce_rrset_limit_with_cap(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    zone_id: i64,
    name: &str,
    rtype: &str,
    rclass: &str,
    exclude_id: Option<i64>,
    max: usize,
) -> Result<(), ApiError> {
    let count = match exclude_id {
        Some(id) => {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM records WHERE zone_id=$1 AND name=$2 AND rtype=$3 AND rclass=$4 AND id<>$5",
            )
            .bind(zone_id)
            .bind(name)
            .bind(rtype)
            .bind(rclass)
            .bind(id)
            .fetch_one(&mut **tx)
            .await
            .map_err(ApiError::internal)?
        }
        None => {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM records WHERE zone_id=$1 AND name=$2 AND rtype=$3 AND rclass=$4",
            )
            .bind(zone_id)
            .bind(name)
            .bind(rtype)
            .bind(rclass)
            .fetch_one(&mut **tx)
            .await
            .map_err(ApiError::internal)?
        }
    };
    check_rrset_record_count(count, max)
}

pub(super) fn check_rrset_record_count(count: i64, max: usize) -> Result<(), ApiError> {
    if count < 0 || count as usize >= max {
        return Err(
            ApiError::rrset_limit_exceeded("name", "rrset record limit exceeded")
                .with_param("max", max),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn every_record_order_ends_with_the_unique_record_id_in_one_direction_and_bytewise() {
        // An active and an inactive copy of one record may share name, type
        // and RDATA; without a unique final key their order is unspecified.
        use super::RecordSort;
        for sort in RecordSort::ALL {
            let first = match sort {
                RecordSort::Name | RecordSort::NameDesc => "r.name",
                RecordSort::Type | RecordSort::TypeDesc => "r.rtype",
                RecordSort::Ttl | RecordSort::TtlDesc => "r.ttl",
                RecordSort::Active | RecordSort::ActiveDesc => "r.active",
            };
            super::pagination::assert_keyset_order(
                super::list_records_sql(sort),
                first,
                "r.id",
                sort.as_str().starts_with('-'),
                &["r.name", "r.rtype", "r.rdata"],
                &[
                    ("r.id", "$2::bigint"),
                    ("r.name", "$3::text"),
                    ("r.rtype", "$4::text"),
                    ("r.rdata", "$5::text"),
                    ("r.ttl", "$6::integer"),
                    ("r.active", "$7::boolean"),
                ],
            );
        }
    }
    use super::requires_uniform_rrset_ttl;

    #[test]
    fn rrsig_rrsets_preserve_per_signature_ttls() {
        assert!(!requires_uniform_rrset_ttl("RRSIG"));
        assert!(requires_uniform_rrset_ttl("A"));
        assert!(requires_uniform_rrset_ttl("MX"));
    }

    #[test]
    fn t3_zone_record_limit_check() {
        use crate::api::error::ErrorCode;
        use axum::http::StatusCode;

        // Injected small limit = 5 to test zone limit enforcement without needing 1,000,000 records.
        // In production, enforce_zone_record_limit always passes MAX_RECORDS_PER_ZONE (1,000,000).
        let small_limit = 5;
        assert!(super::check_zone_record_count(4, small_limit).is_ok());
        let err = super::check_zone_record_count(5, small_limit).unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code(), ErrorCode::ZoneRecordLimitExceeded);
        assert_eq!(err.param("max"), Some(&serde_json::json!(5)));

        // RRset limit check
        let small_rrset_limit = 3;
        assert!(super::check_rrset_record_count(2, small_rrset_limit).is_ok());
        let err = super::check_rrset_record_count(3, small_rrset_limit).unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code(), ErrorCode::RrsetLimitExceeded);
        assert_eq!(err.field(), Some("name"));
        assert_eq!(err.param("max"), Some(&serde_json::json!(3)));
    }
}
