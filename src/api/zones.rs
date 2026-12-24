use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::models::{
    CreateZone, DeleteQuery, RecordDto, UpdateZone, ZoneDto, ZoneExportDocument,
    ZoneExportMetadata, ZoneExportRecord, ZoneExportSoa,
};
use super::pagination::{self, Page, ZoneCursor, ZoneListQuery, ZoneSort};
use super::validation::{
    canonical_dns_name, map_write_error, plan_soa_serial, present_stored_rdata, validate_serial,
    validate_soa_timer, validate_soa_ttl,
};
use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

pub(super) const MAX_ZONE_EXPORT_BYTES: usize = 1024 * 1024;

/// One page of zones after the cursor key, in the order of one `ZoneSort`;
/// `q` is an ASCII case-insensitive substring of the zone name. Parameters:
/// $1 cursor name (NULL on the first page), $2 cursor active, $3 q, $4 the
/// active filter, $5 limit, $6 the only zones the caller may see (NULL for
/// all). The keyset comparison lists the ORDER BY
/// columns in the same order, with `>` ascending and `<` descending; text
/// compares bytewise (`COLLATE "C"`) in both, whatever the database
/// collation. The SQL is static: one complete query per sort.
macro_rules! list_zones_sql {
    ($keyset:literal, $order:literal) => {
        concat!(
            "SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('\"zone-%s-revision-%s\"', id, revision) AS etag FROM zones WHERE ($1::text IS NULL OR ",
            $keyset,
            ") AND ($3::text IS NULL OR strpos(lower(name COLLATE \"C\"), $3) > 0) AND ($4::boolean IS NULL OR active = $4) AND ($6::text[] IS NULL OR name = ANY($6)) ORDER BY ",
            $order,
            " LIMIT $5"
        )
    };
}

const LIST_ZONES_BY_NAME: &str =
    list_zones_sql!("name COLLATE \"C\" > $1::text", "name COLLATE \"C\"");
const LIST_ZONES_BY_NAME_DESC: &str =
    list_zones_sql!("name COLLATE \"C\" < $1::text", "name COLLATE \"C\" DESC");
const LIST_ZONES_BY_ACTIVE: &str = list_zones_sql!(
    "(active, name COLLATE \"C\") > ($2::boolean, $1::text)",
    "active, name COLLATE \"C\""
);
const LIST_ZONES_BY_ACTIVE_DESC: &str = list_zones_sql!(
    "(active, name COLLATE \"C\") < ($2::boolean, $1::text)",
    "active DESC, name COLLATE \"C\" DESC"
);

fn list_zones_sql(sort: ZoneSort) -> &'static str {
    match sort {
        ZoneSort::Name => LIST_ZONES_BY_NAME,
        ZoneSort::NameDesc => LIST_ZONES_BY_NAME_DESC,
        ZoneSort::Active => LIST_ZONES_BY_ACTIVE,
        ZoneSort::ActiveDesc => LIST_ZONES_BY_ACTIVE_DESC,
    }
}

pub(super) async fn list_zones(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiQuery(query): ApiQuery<ZoneListQuery>,
) -> Result<Json<Page<ZoneDto>>, ApiError> {
    let limit = pagination::page_size(query.limit)?;
    let filters = query.filters()?;
    let sort = query.sort()?;
    let after = match query.cursor.as_deref() {
        None => None,
        Some(value) => {
            let cursor = pagination::decode_zone_cursor(value)?;
            if cursor.filters != filters || cursor.sort != sort {
                return Err(pagination::invalid_cursor());
            }
            Some(cursor)
        }
    };
    let mut rows = sqlx::query_as::<_, ZoneDto>(list_zones_sql(sort))
        .bind(after.as_ref().map(|cursor| cursor.name.as_str()))
        .bind(after.as_ref().map(|cursor| cursor.active))
        .bind(filters.q.as_deref())
        .bind(filters.active)
        .bind(i64::from(limit) + 1)
        .bind(ctx.access.visible_zones())
        .fetch_all(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    let next_cursor = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last().map(|last| {
            pagination::encode_zone_cursor(ZoneCursor {
                filters,
                sort,
                name: last.name.clone(),
                active: last.active,
            })
        })
    } else {
        None
    };
    for row in &mut rows {
        row.load_state = state.db_sync_health.zone_status(&row.name);
    }
    Ok(Json(Page {
        items: rows,
        next_cursor,
    }))
}

pub(super) async fn get_zone(
    State(state): State<ApiState>,
    ApiPath(zone): ApiPath<String>,
) -> Result<Response, ApiError> {
    let name = canonical_dns_name(&zone, true)?;
    let mut row = sqlx::query_as::<_, ZoneDto>("SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('\"zone-%s-revision-%s\"', id, revision) AS etag FROM zones WHERE name = $1")
        .bind(name)
        .fetch_optional(&state.pool)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found(ErrorCode::ZoneNotFound, "zone not found"))?;
    row.load_state = state.db_sync_health.zone_status(&row.name);
    Ok(super::etag::response_with_serial(
        Json(row.clone()),
        row.id,
        row.revision,
        row.soa_serial,
    ))
}

pub(super) async fn export_zone(
    State(state): State<ApiState>,
    ApiPath(zone): ApiPath<String>,
) -> Result<Response, ApiError> {
    let name = canonical_dns_name(&zone, true)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;

    let current = sqlx::query_as::<_, ZoneDto>(
        r#"SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('"zone-%s-revision-%s"', id, revision) AS etag FROM zones WHERE name=$1"#,
    )
    .bind(name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::not_found(ErrorCode::ZoneNotFound, "zone not found"))?;

    // Estimate worst-case JSON escaping before materializing the record set.
    // DNS owner/type/class strings are canonical ASCII; arbitrary RDATA can
    // require six JSON bytes per input byte when escaped.
    let (record_count, record_bytes) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT COUNT(*)::BIGINT, COALESCE(SUM(2::BIGINT * octet_length(name)::BIGINT + 2::BIGINT * octet_length(rtype)::BIGINT + 2::BIGINT * octet_length(rclass)::BIGINT + 6::BIGINT * octet_length(rdata)::BIGINT + 128), 0)::BIGINT FROM records WHERE zone_id=$1",
    )
    .bind(current.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let zone_metadata_bytes = 512_i64.saturating_add(2_i64.saturating_mul(
        current.name.len() as i64 + current.soa_mname.len() as i64 + current.soa_rname.len() as i64,
    ));
    check_export_estimated_size(record_count, record_bytes, zone_metadata_bytes)?;

    let exported_at = sqlx::query_scalar::<_, String>(
        "SELECT to_char(transaction_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let records = sqlx::query_as::<_, RecordDto>(
        r#"SELECT id, zone_id, name, rtype, rclass, ttl, rdata, active FROM records WHERE zone_id=$1 ORDER BY lower(name) COLLATE "C", name COLLATE "C", rtype COLLATE "C", rclass COLLATE "C", ttl, rdata COLLATE "C", active"#,
    )
    .bind(current.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;

    let document = ZoneExportDocument {
        format: "secure-dns-manager.zone-export",
        version: 1,
        exported_at,
        zone: ZoneExportMetadata {
            name: current.name,
            active: current.active,
            soa: ZoneExportSoa {
                mname: current.soa_mname,
                rname: current.soa_rname,
                serial: current.soa_serial,
                refresh: current.soa_refresh,
                retry: current.soa_retry,
                expire: current.soa_expire,
                minimum: current.soa_minimum,
                ttl: current.soa_ttl,
            },
        },
        records: records
            .into_iter()
            .map(|record| {
                let rtype_code = crate::auth::database::parse_rtype(&record.rtype)
                    .map(u16::from)
                    .map_err(ApiError::internal)?;
                Ok(ZoneExportRecord {
                    rdata: present_stored_rdata(&record.rtype, record.rdata),
                    name: record.name,
                    rtype: record.rtype,
                    rtype_code,
                    rclass: record.rclass,
                    ttl: record.ttl,
                    active: record.active,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?,
    };
    let bytes = serde_json::to_vec(&document).map_err(ApiError::internal)?;
    check_export_serialized_size(&bytes)?;
    let mut response = super::etag::response(Body::from(bytes), current.id, current.revision);
    response.headers_mut().insert(
        CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(response)
}

pub(super) async fn create_zone(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiJson(mut input): ApiJson<CreateZone>,
) -> Result<Response, ApiError> {
    if input.active {
        return Err(ApiError::conflict(
            ErrorCode::ZoneCreatedInactive,
            "new zones are inactive drafts; add an active apex NS record, then activate the zone",
        ));
    }
    // Each validation error names the request field it rejects, so a form can
    // show it next to that field.
    input.name = canonical_dns_name(&input.name, true).map_err(|error| error.with_field("name"))?;
    input.soa_mname = canonical_dns_name(&input.soa_mname, false)
        .map_err(|error| error.with_field("soa_mname"))?;
    input.soa_rname = canonical_dns_name(&input.soa_rname, false)
        .map_err(|error| error.with_field("soa_rname"))?;
    validate_serial(input.soa_serial).map_err(|error| error.with_field("soa_serial"))?;
    for (field, value) in [
        ("soa_refresh", input.soa_refresh),
        ("soa_retry", input.soa_retry),
        ("soa_expire", input.soa_expire),
        ("soa_minimum", input.soa_minimum),
    ] {
        validate_soa_timer(value).map_err(|error| error.with_field(field))?;
    }
    validate_soa_ttl(input.soa_ttl).map_err(|error| error.with_field("soa_ttl"))?;

    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let result = sqlx::query_as::<_, ZoneDto>(
        "INSERT INTO zones (name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('\"zone-%s-revision-%s\"', id, revision) AS etag"
    )
        .bind(input.name)
        .bind(input.soa_mname)
        .bind(input.soa_rname)
        .bind(input.soa_serial)
        .bind(input.soa_refresh)
        .bind(input.soa_retry)
        .bind(input.soa_expire)
        .bind(input.soa_minimum)
        .bind(input.soa_ttl)
        .bind(input.active)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| {
            // The zone name is the only unique column a new zone can collide on.
            let error = map_write_error(ErrorCode::ZoneExists, "zone already exists")(error);
            if error.status == StatusCode::CONFLICT {
                error.with_field("name")
            } else {
                error
            }
        })?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "zone.create",
            resource_type: "zone",
            resource_name: &result.name,
            zone_name: &result.name,
            zone_revision: Some(result.revision),
            detail: serde_json::json!({
                "zone_id": result.id,
                "active": result.active,
                "soa_serial": result.soa_serial,
            }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;
    let id = result.id;
    let revision = result.revision;
    let serial = result.soa_serial;
    Ok(super::etag::response_with_serial(
        (StatusCode::CREATED, Json(result)),
        id,
        revision,
        serial,
    ))
}

pub(super) async fn update_zone(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    ApiPath(zone): ApiPath<String>,
    ApiJson(mut input): ApiJson<UpdateZone>,
) -> Result<Response, ApiError> {
    let name = canonical_dns_name(&zone, true)?;
    if input.is_empty() {
        return Err(ApiError::bad_request(
            ErrorCode::EmptyUpdate,
            "provide at least one field to update",
        ));
    }
    if let Some(value) = &input.soa_mname {
        input.soa_mname =
            Some(canonical_dns_name(value, false).map_err(|error| error.with_field("soa_mname"))?);
    }
    if let Some(value) = &input.soa_rname {
        input.soa_rname =
            Some(canonical_dns_name(value, false).map_err(|error| error.with_field("soa_rname"))?);
    }
    if let Some(value) = input.soa_serial {
        validate_serial(value).map_err(|error| error.with_field("soa_serial"))?;
    }
    for (field, value) in [
        ("soa_refresh", input.soa_refresh),
        ("soa_retry", input.soa_retry),
        ("soa_expire", input.soa_expire),
        ("soa_minimum", input.soa_minimum),
    ] {
        if let Some(value) = value {
            validate_soa_timer(value).map_err(|error| error.with_field(field))?;
        }
    }
    if let Some(value) = input.soa_ttl {
        validate_soa_ttl(value).map_err(|error| error.with_field("soa_ttl"))?;
    }
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let current = sqlx::query_as::<_, ZoneDto>(
        "SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('\"zone-%s-revision-%s\"', id, revision) AS etag FROM zones WHERE name=$1 FOR UPDATE",
    )
    .bind(name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::not_found(ErrorCode::ZoneNotFound, "zone not found"))?;
    super::etag::require_match(&headers, current.id, current.revision)?;

    validate_serial(current.soa_serial).map_err(|_| {
        ApiError::internal("stored SOA serial is outside the unsigned 32-bit range")
    })?;
    let soa_mname = input.soa_mname.unwrap_or_else(|| current.soa_mname.clone());
    let soa_rname = input.soa_rname.unwrap_or_else(|| current.soa_rname.clone());
    let soa_refresh = input.soa_refresh.unwrap_or(current.soa_refresh);
    let soa_retry = input.soa_retry.unwrap_or(current.soa_retry);
    let soa_expire = input.soa_expire.unwrap_or(current.soa_expire);
    let soa_minimum = input.soa_minimum.unwrap_or(current.soa_minimum);
    let soa_ttl = input.soa_ttl.unwrap_or(current.soa_ttl);
    let active = input.active.unwrap_or(current.active);
    if active && !current.active {
        let total_count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM records WHERE zone_id=$1")
                .bind(current.id)
                .fetch_one(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
        if total_count as usize > crate::auth::zone::MAX_RECORDS_PER_ZONE {
            return Err(ApiError::conflict(
                ErrorCode::ZoneRecordLimitExceeded,
                "zone record limit exceeded",
            )
            .with_param("max", crate::auth::zone::MAX_RECORDS_PER_ZONE));
        }

        let largest_rrset = sqlx::query_as::<_, (String, i64)>(
            "SELECT name, COUNT(*) FROM records WHERE zone_id=$1 GROUP BY name, rtype, rclass HAVING COUNT(*) > $2 LIMIT 1",
        )
        .bind(current.id)
        .bind(crate::auth::zone::MAX_RECORDS_PER_RRSET as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        if let Some((_rrset_name, _count)) = largest_rrset {
            return Err(ApiError::conflict_field(
                ErrorCode::RrsetLimitExceeded,
                "name",
                "rrset record limit exceeded",
            )
            .with_param("max", crate::auth::zone::MAX_RECORDS_PER_RRSET));
        }

        let has_apex_ns = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM records WHERE zone_id=$1 AND name=$2 AND rtype='NS' AND rclass='IN' AND active=TRUE)",
        )
        .bind(current.id)
        .bind(&current.name)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        if !has_apex_ns {
            return Err(ApiError::conflict(
                ErrorCode::ZoneRequiresApexNs,
                "zone cannot be activated: add at least one active IN NS record at the zone apex",
            ));
        }
        super::records::validate_srv_targets_in_zone(
            &mut tx,
            current.id,
            &current.name,
            None,
            None,
        )
        .await?;
    }

    let soa_fields_changed = soa_mname != current.soa_mname
        || soa_rname != current.soa_rname
        || soa_refresh != current.soa_refresh
        || soa_retry != current.soa_retry
        || soa_expire != current.soa_expire
        || soa_minimum != current.soa_minimum
        || soa_ttl != current.soa_ttl;
    let active_changed = active != current.active;
    let soa_serial = plan_soa_serial(current.soa_serial, input.soa_serial, soa_fields_changed)?;

    let changed = soa_fields_changed || active_changed || soa_serial != current.soa_serial;
    if !changed {
        tx.rollback().await.map_err(ApiError::internal)?;
        return Ok(super::etag::response_with_serial(
            Json(current.clone()),
            current.id,
            current.revision,
            current.soa_serial,
        ));
    }
    let revision = current.revision.checked_add(1).ok_or_else(|| {
        ApiError::conflict(
            ErrorCode::ZoneRevisionExhausted,
            "zone management revision is exhausted",
        )
    })?;

    let row = sqlx::query_as::<_, ZoneDto>(
        "UPDATE zones SET soa_mname=$2, soa_rname=$3, soa_serial=$4, soa_refresh=$5, soa_retry=$6, soa_expire=$7, soa_minimum=$8, soa_ttl=$9, active=$10, revision=$11, updated_at=NOW() WHERE id=$1 RETURNING id, name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active, revision, format('\"zone-%s-revision-%s\"', id, revision) AS etag",
    )
    .bind(current.id)
    .bind(soa_mname)
    .bind(soa_rname)
    .bind(soa_serial)
    .bind(soa_refresh)
    .bind(soa_retry)
    .bind(soa_expire)
    .bind(soa_minimum)
    .bind(soa_ttl)
    .bind(active)
    .bind(revision)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "zone.update",
            resource_type: "zone",
            resource_name: &row.name,
            zone_name: &row.name,
            zone_revision: Some(row.revision),
            detail: serde_json::json!({
                "zone_id": row.id,
                "active_before": current.active,
                "active_after": row.active,
                "soa_serial_before": current.soa_serial,
                "soa_serial_after": row.soa_serial,
                "soa_fields_changed": soa_fields_changed,
            }),
        },
    )
    .await?;
    super::records::ensure_zone_signable(&mut tx, state.auth.as_ref(), &row.name).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(super::etag::response_with_serial(
        Json(row.clone()),
        row.id,
        row.revision,
        row.soa_serial,
    ))
}

pub(super) fn check_zone_delete_confirmation(
    zone: &str,
    confirm: Option<&str>,
) -> Result<(), ApiError> {
    let name = canonical_dns_name(zone, true)?;
    let confirm = match confirm {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => {
            return Err(ApiError::confirmation_required(
                "exact-target confirmation is required for delete",
            ));
        }
    };
    let canonical_confirm = canonical_dns_name(confirm, true).ok();
    if canonical_confirm.as_deref() != Some(name.as_str()) {
        return Err(ApiError::confirmation_mismatch(
            "confirmation does not match the target zone",
        ));
    }
    Ok(())
}

pub(super) async fn delete_zone(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    ApiPath(zone): ApiPath<String>,
    ApiQuery(query): ApiQuery<DeleteQuery>,
) -> Result<Response, ApiError> {
    check_zone_delete_confirmation(&zone, query.confirm.as_deref())?;
    let name = canonical_dns_name(&zone, true)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let (id, revision) =
        sqlx::query_as::<_, (i64, i64)>("SELECT id, revision FROM zones WHERE name=$1 FOR UPDATE")
            .bind(&name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found(ErrorCode::ZoneNotFound, "zone not found"))?;
    super::etag::require_match(&headers, id, revision)?;
    sqlx::query("DELETE FROM zones WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "zone.delete",
            resource_type: "zone",
            resource_name: &name,
            zone_name: &name,
            zone_revision: Some(revision),
            detail: serde_json::json!({ "zone_id": id }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(super::etag::response(StatusCode::NO_CONTENT, id, revision))
}

fn check_export_estimated_size(
    record_count: i64,
    record_bytes: i64,
    zone_metadata_bytes: i64,
) -> Result<(), ApiError> {
    if record_bytes.saturating_add(zone_metadata_bytes) > MAX_ZONE_EXPORT_BYTES as i64 {
        return Err(ApiError::payload_too_large(
            ErrorCode::ZoneExportTooLarge,
            format!(
                "zone export exceeds the {} byte response limit ({record_count} records)",
                MAX_ZONE_EXPORT_BYTES
            ),
        )
        .with_param("max_bytes", MAX_ZONE_EXPORT_BYTES));
    }
    Ok(())
}

fn check_export_serialized_size(bytes: &[u8]) -> Result<(), ApiError> {
    if bytes.len() > MAX_ZONE_EXPORT_BYTES {
        return Err(ApiError::payload_too_large(
            ErrorCode::ZoneExportTooLarge,
            format!(
                "zone export exceeds the {} byte response limit",
                MAX_ZONE_EXPORT_BYTES
            ),
        )
        .with_param("max_bytes", MAX_ZONE_EXPORT_BYTES));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_ZONE_EXPORT_BYTES, ZoneSort, check_export_estimated_size, check_export_serialized_size,
        list_zones_sql,
    };

    #[test]
    fn zone_export_byte_limit_accepts_exact_cap_and_rejects_one_over() {
        use super::ErrorCode;

        check_export_estimated_size(10, MAX_ZONE_EXPORT_BYTES as i64 - 512, 512)
            .expect("estimated export at exact MAX_ZONE_EXPORT_BYTES must pass");
        let est_err = check_export_estimated_size(10, MAX_ZONE_EXPORT_BYTES as i64 - 511, 512)
            .expect_err("estimated export at MAX_ZONE_EXPORT_BYTES + 1 must fail");
        assert_eq!(est_err.code(), ErrorCode::ZoneExportTooLarge);
        assert_eq!(
            est_err.param("max_bytes"),
            Some(&serde_json::json!(MAX_ZONE_EXPORT_BYTES))
        );

        let exact_bytes = vec![b'a'; MAX_ZONE_EXPORT_BYTES];
        check_export_serialized_size(&exact_bytes)
            .expect("serialized export at exact MAX_ZONE_EXPORT_BYTES must pass");
        let over_bytes = vec![b'a'; MAX_ZONE_EXPORT_BYTES + 1];
        let ser_err = check_export_serialized_size(&over_bytes)
            .expect_err("serialized export at MAX_ZONE_EXPORT_BYTES + 1 must fail");
        assert_eq!(ser_err.code(), ErrorCode::ZoneExportTooLarge);
        assert_eq!(
            ser_err.param("max_bytes"),
            Some(&serde_json::json!(MAX_ZONE_EXPORT_BYTES))
        );
    }

    #[test]
    fn t7_zone_delete_confirmation_canonicalization() {
        use super::check_zone_delete_confirmation;

        // confirm=Example.Test. canonicalizes to example.test and matches
        assert!(check_zone_delete_confirmation("example.test", Some("Example.Test.")).is_ok());
        assert!(check_zone_delete_confirmation("Example.Test.", Some("example.test")).is_ok());

        // confirm=example.test.evil does not match
        assert!(check_zone_delete_confirmation("example.test", Some("example.test.evil")).is_err());
        // confirm missing or empty
        assert!(check_zone_delete_confirmation("example.test", None).is_err());
        assert!(check_zone_delete_confirmation("example.test", Some("")).is_err());
    }

    #[test]
    fn every_zone_order_is_total_one_directional_and_bytewise() {
        for sort in ZoneSort::ALL {
            let first = match sort {
                ZoneSort::Name | ZoneSort::NameDesc => "name",
                ZoneSort::Active | ZoneSort::ActiveDesc => "active",
            };
            super::pagination::assert_keyset_order(
                list_zones_sql(sort),
                first,
                "name",
                sort.as_str().starts_with('-'),
                &["name"],
                &[("name", "$1::text"), ("active", "$2::boolean")],
            );
        }
    }
}
