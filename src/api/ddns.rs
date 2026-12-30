//! RFC 2136 dynamic updates stored in PostgreSQL (RFC 2136 §3.5).
//!
//! One update is one transaction: the zone row is locked with the same
//! `FOR UPDATE` every management API write takes, the update is planned
//! against the stored records, the difference is written, the serial and the
//! zone revision advance, an audit event is recorded, and the transaction
//! commits. Only then is NOERROR sent. Every stored row passes the same
//! `validate_record` as an API write, so the API reads and edits it like any
//! other record.

use super::audit::{self, AuditEventRecord};
use super::models::CreateRecord;
use super::validation::{canonical_dns_name, validate_record};
use crate::auth::catalog::ZoneCatalog;
use crate::auth::database::{DatabaseBackend, LockedZone, canonical_rtype_name, parse_rdata_str};
use crate::auth::ddns::{PreparedUpdate, UpdateFuture, UpdateStore, plan_update};
use crate::auth::transfer::zone_non_soa_records_sorted;
use crate::auth::zone::Zone;
use crate::protocol::Rcode;
use crate::protocol::name::DnsName;
use crate::protocol::record::{RecordType, ResourceRecord};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// The whole transaction, under the 3 s UDP query timeout so a UDP client
/// receives SERVFAIL rather than silence.
const UPDATE_DEADLINE: Duration = Duration::from_millis(2500);
/// Waiting for another writer's zone row lock.
const LOCK_TIMEOUT: &str = "SET LOCAL lock_timeout = '1500ms'";
const STATEMENT_TIMEOUT: &str = "SET LOCAL statement_timeout = '2000ms'";
/// Publishing the committed zone before the reply. The update is already
/// stored; if this runs late, the change notification publishes it.
const RELOAD_DEADLINE: Duration = Duration::from_millis(500);

pub(crate) struct PgUpdateStore {
    backend: Arc<DatabaseBackend>,
    catalog: ZoneCatalog,
}

impl PgUpdateStore {
    pub(crate) fn new(backend: Arc<DatabaseBackend>, catalog: ZoneCatalog) -> Self {
        Self { backend, catalog }
    }
}

enum Outcome {
    Unchanged,
    Rejected(Rcode),
    Committed {
        revision: i64,
        serial: u32,
        added: usize,
        removed: usize,
    },
}

/// The stored rows an update changes.
struct RowChanges {
    deletes: Vec<i64>,
    ttl_ids: Vec<i64>,
    ttls: Vec<i32>,
    inserts: Vec<CreateRecord>,
}

impl UpdateStore for PgUpdateStore {
    fn apply<'a>(&'a self, update: &'a PreparedUpdate) -> UpdateFuture<'a> {
        Box::pin(async move {
            let zone_name = update.origin().to_dotted();
            if self.backend.sync_health().awaiting_database() {
                tracing::warn!(
                    zone = %zone_name,
                    client = %update.client_ip(),
                    "RFC 2136 UPDATE refused while serving the catalog snapshot; PostgreSQL is not verified yet; answering SERVFAIL"
                );
                return Rcode::ServFail;
            }
            let outcome =
                match tokio::time::timeout(UPDATE_DEADLINE, self.store(update, &zone_name)).await {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(error)) => {
                        tracing::error!(
                            zone = %zone_name,
                            client = %update.client_ip(),
                            error = %error,
                            "RFC 2136 UPDATE was not stored; answering SERVFAIL"
                        );
                        return Rcode::ServFail;
                    }
                    Err(_) => {
                        tracing::warn!(
                            zone = %zone_name,
                            client = %update.client_ip(),
                            deadline_ms = UPDATE_DEADLINE.as_millis() as u64,
                            "RFC 2136 UPDATE was not stored before the deadline; answering SERVFAIL"
                        );
                        return Rcode::ServFail;
                    }
                };
            match outcome {
                Outcome::Unchanged => Rcode::NoError,
                Outcome::Rejected(rcode) => rcode,
                Outcome::Committed {
                    revision,
                    serial,
                    added,
                    removed,
                } => {
                    tracing::info!(
                        zone = %zone_name,
                        revision,
                        serial,
                        added,
                        removed,
                        client = %update.client_ip(),
                        tsig = update.tsig_key_name(),
                        "Stored an RFC 2136 UPDATE in PostgreSQL"
                    );
                    match tokio::time::timeout(
                        RELOAD_DEADLINE,
                        self.backend.reload_zone(&zone_name),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => tracing::warn!(
                            zone = %zone_name,
                            error = %error,
                            "Stored RFC 2136 UPDATE is not published yet; the change notification will retry"
                        ),
                        Err(_) => tracing::warn!(
                            zone = %zone_name,
                            "Stored RFC 2136 UPDATE is not published yet; the change notification will publish it"
                        ),
                    }
                    Rcode::NoError
                }
            }
        })
    }
}

impl PgUpdateStore {
    async fn store(&self, update: &PreparedUpdate, zone_name: &str) -> anyhow::Result<Outcome> {
        let mut tx = self.backend.pool().begin().await?;
        sqlx::query(LOCK_TIMEOUT).execute(&mut *tx).await?;
        sqlx::query(STATEMENT_TIMEOUT).execute(&mut *tx).await?;
        let Some(locked) = DatabaseBackend::lock_zone_for_update(&mut tx, zone_name).await? else {
            return Ok(Outcome::Rejected(Rcode::NotAuth));
        };
        let candidate = match plan_update(&locked.zone, update) {
            Err(rcode) => return Ok(Outcome::Rejected(rcode)),
            Ok(None) => return Ok(Outcome::Unchanged),
            Ok(Some(candidate)) => candidate,
        };
        if let Err(error) = self.catalog.check_signing(&candidate) {
            tracing::error!(
                zone = %zone_name,
                error = %error,
                "Online DNSSEC signing of the updated zone failed; nothing is stored"
            );
            return Ok(Outcome::Rejected(Rcode::ServFail));
        }
        let changes = match row_changes(&locked, &candidate, zone_name) {
            Ok(changes) => changes,
            Err(reason) => {
                tracing::warn!(
                    zone = %zone_name,
                    reason = %reason,
                    "RFC 2136 UPDATE refused: a record cannot be stored"
                );
                return Ok(Outcome::Rejected(Rcode::Refused));
            }
        };
        let soa = match stored_soa(&candidate) {
            Ok(soa) => soa,
            Err(reason) => {
                tracing::warn!(
                    zone = %zone_name,
                    reason = %reason,
                    "RFC 2136 UPDATE refused: the SOA cannot be stored"
                );
                return Ok(Outcome::Rejected(Rcode::Refused));
            }
        };
        let revision = locked
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("zone management revision is exhausted"))?;

        if !changes.deletes.is_empty() {
            sqlx::query("DELETE FROM records WHERE zone_id = $1 AND id = ANY($2)")
                .bind(locked.id)
                .bind(&changes.deletes)
                .execute(&mut *tx)
                .await?;
        }
        if !changes.ttl_ids.is_empty() {
            sqlx::query(
                "UPDATE records AS r SET ttl = u.ttl, updated_at = NOW() \
                 FROM UNNEST($2::BIGINT[], $3::INTEGER[]) AS u(id, ttl) \
                 WHERE r.zone_id = $1 AND r.id = u.id",
            )
            .bind(locked.id)
            .bind(&changes.ttl_ids)
            .bind(&changes.ttls)
            .execute(&mut *tx)
            .await?;
        }
        if !changes.inserts.is_empty() {
            let names: Vec<&str> = changes.inserts.iter().map(|r| r.name.as_str()).collect();
            let rtypes: Vec<&str> = changes.inserts.iter().map(|r| r.rtype.as_str()).collect();
            let rclasses: Vec<&str> = changes.inserts.iter().map(|r| r.rclass.as_str()).collect();
            let ttls: Vec<i32> = changes.inserts.iter().map(|r| r.ttl).collect();
            let rdatas: Vec<&str> = changes.inserts.iter().map(|r| r.rdata.as_str()).collect();
            sqlx::query(
                "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
                 SELECT $1, u.name, u.rtype, u.rclass, u.ttl, u.rdata, TRUE \
                 FROM UNNEST($2::TEXT[], $3::TEXT[], $4::TEXT[], $5::INTEGER[], $6::TEXT[]) \
                 AS u(name, rtype, rclass, ttl, rdata)",
            )
            .bind(locked.id)
            .bind(&names)
            .bind(&rtypes)
            .bind(&rclasses)
            .bind(&ttls)
            .bind(&rdatas)
            .execute(&mut *tx)
            .await?;
        }
        let updated = sqlx::query(
            "UPDATE zones SET soa_mname = $2, soa_rname = $3, soa_serial = $4, soa_refresh = $5, \
             soa_retry = $6, soa_expire = $7, soa_minimum = $8, soa_ttl = $9, revision = $10, \
             updated_at = NOW() WHERE id = $1",
        )
        .bind(locked.id)
        .bind(&soa.mname)
        .bind(&soa.rname)
        .bind(i64::from(candidate.soa.serial))
        .bind(i64::from(candidate.soa.refresh))
        .bind(i64::from(candidate.soa.retry))
        .bind(i64::from(candidate.soa.expire))
        .bind(i64::from(candidate.soa.minimum))
        .bind(soa.ttl)
        .bind(revision)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            anyhow::bail!("zone row disappeared under its lock");
        }

        let added = changes.inserts.len();
        let removed = changes.deletes.len();
        let tsig_key_name = update.tsig_key_name();
        let actor = match &tsig_key_name {
            Some(key) => format!("tsig:{key}"),
            None => format!("ip:{}", update.client_ip()),
        };
        audit::record_as(
            &mut tx,
            &super::request_id::current(),
            &actor,
            "ddns",
            AuditEventRecord {
                action: "zone.dynamic_update",
                resource_type: "zone",
                resource_name: zone_name,
                zone_name,
                zone_revision: Some(revision),
                detail: serde_json::json!({
                    "client_ip": update.client_ip().to_string(),
                    "tsig_key_name": tsig_key_name,
                    "added": added,
                    "removed": removed,
                    "ttl_changed": changes.ttl_ids.len(),
                    "soa_serial": candidate.soa.serial,
                }),
            },
        )
        .await
        .map_err(|error| anyhow::anyhow!("audit event not recorded: {error:?}"))?;
        tx.commit().await?;
        Ok(Outcome::Committed {
            revision,
            serial: candidate.soa.serial,
            added,
            removed,
        })
    }
}

/// Match the stored rows to the planned zone: rows the plan dropped are
/// deleted, rows whose TTL changed are updated, and records the plan added
/// become new rows in the API's stored form.
fn row_changes(
    locked: &LockedZone,
    candidate: &Zone,
    zone_name: &str,
) -> Result<RowChanges, String> {
    let mut stored: HashMap<(DnsName, RecordType), Vec<(i64, &ResourceRecord)>> = HashMap::new();
    for (id, record) in &locked.rows {
        stored
            .entry((record.name.clone(), record.rtype))
            .or_default()
            .push((*id, record));
    }
    let mut changes = RowChanges {
        deletes: Vec::new(),
        ttl_ids: Vec::new(),
        ttls: Vec::new(),
        inserts: Vec::new(),
    };
    for record in zone_non_soa_records_sorted(candidate) {
        let rrset = stored.get_mut(&(record.name.clone(), record.rtype));
        let matched = rrset.and_then(|rows| {
            rows.iter()
                .position(|(_, row)| row.rclass == record.rclass && row.rdata == record.rdata)
                .map(|index| rows.swap_remove(index))
        });
        match matched {
            Some((id, row)) => {
                if row.ttl != record.ttl {
                    changes.ttl_ids.push(id);
                    changes.ttls.push(stored_ttl(record.ttl)?);
                }
            }
            None => changes.inserts.push(stored_record(&record, zone_name)?),
        }
    }
    changes.deletes = stored
        .into_values()
        .flat_map(|rows| rows.into_iter().map(|(id, _)| id))
        .collect();
    changes.deletes.sort_unstable();
    Ok(changes)
}

fn stored_ttl(ttl: u32) -> Result<i32, String> {
    i32::try_from(ttl).map_err(|_| format!("TTL {ttl} is above 2147483647 (RFC 2181 section 8)"))
}

/// The row the management API would store for `record`. The RDATA goes in
/// as RFC 3597 generic text, which `validate_record` turns into the type's
/// own presentation form, and must read back as the same RDATA.
fn stored_record(record: &ResourceRecord, zone_name: &str) -> Result<CreateRecord, String> {
    let mut wire = Vec::new();
    record
        .rdata
        .try_encode(&mut wire)
        .map_err(|error| format!("{} RDATA cannot be encoded: {error}", record.name))?;
    let mut rdata = format!("\\# {}", wire.len());
    if !wire.is_empty() {
        rdata.push(' ');
        for octet in &wire {
            rdata.push_str(&format!("{octet:02x}"));
        }
    }
    let input = CreateRecord {
        name: record.name.to_presentation(),
        rtype: canonical_rtype_name(record.rtype),
        rclass: "IN".to_string(),
        ttl: stored_ttl(record.ttl)?,
        rdata,
        active: true,
    };
    let checked = validate_record(input, zone_name)
        .map_err(|error| format!("{} {:?}: {error:?}", record.name, record.rtype))?;
    let read_back = parse_rdata_str(record.rtype, &checked.rdata)
        .map_err(|error| format!("{} stored RDATA does not read back: {error}", record.name))?;
    if read_back != record.rdata {
        return Err(format!(
            "{} {:?}: the stored RDATA reads back differently",
            record.name, record.rtype
        ));
    }
    Ok(checked)
}

struct StoredSoa {
    mname: String,
    rname: String,
    ttl: i32,
}

fn stored_soa(zone: &Zone) -> Result<StoredSoa, String> {
    let name = |name: &DnsName| {
        canonical_dns_name(&name.to_presentation(), false).map_err(|error| format!("{error:?}"))
    };
    Ok(StoredSoa {
        mname: name(&zone.soa.mname)?,
        rname: name(&zone.soa.rname)?,
        ttl: stored_ttl(zone.soa_ttl)?,
    })
}
