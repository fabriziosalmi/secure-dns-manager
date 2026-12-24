//! Secondary (slave) authoritative zone synchronization (Wave 6A).
//!
//! Implements inbound RFC 5936 AXFR, RFC 1995 IXFR (with automatic AXFR
//! fallback), RFC 8945 TSIG authentication (including §5.3.1 chained
//! multi-message response verification), RFC 1035 SOA refresh/retry/expire
//! timers, and immediate pull wakeups triggered by authenticated RFC 1996
//! inbound NOTIFY packets.

use super::catalog::ZoneCatalog;
use super::transfer::{
    QTYPE_AXFR, QTYPE_IXFR, serial_ge, serial_gt, zone_non_soa_records_sorted, zone_soa_record,
};
use super::zone::{MAX_RECORDS_PER_ZONE, Zone};
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::{RData, SoaData};
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use crate::protocol::tsig::{TsigKey, TsigResponseVerifier, sign_request};
use crate::protocol::{Opcode, Rcode};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

const TRANSFER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_IO_TIMEOUT: Duration = Duration::from_secs(10);
const SOA_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_TRANSFER_MESSAGES: usize = 65_536;
const MAX_TRANSFER_WIRE_BYTES: usize = 64 * 1024 * 1024;

/// Runtime specification for a single secondary authoritative zone.
#[derive(Clone)]
pub struct SecondaryZoneSpec {
    pub origin: DnsName,
    pub primaries: Vec<SocketAddr>,
    pub tsig_key: Option<TsigKey>,
    pub min_refresh_secs: u32,
    pub max_refresh_secs: u32,
}

/// Result of a single synchronization attempt against a primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecondarySyncOutcome {
    UpToDate {
        serial: u32,
    },
    TransferredAxfr {
        serial: u32,
        records: usize,
    },
    TransferredIxfr {
        old_serial: u32,
        new_serial: u32,
        deleted: usize,
        added: usize,
    },
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn next_query_id() -> u16 {
    // RFC 5452 §9.2: unpredictable transaction IDs for outbound SOA probes and transfers.
    let mut bytes = [0u8; 2];
    if getrandom::fill(&mut bytes).is_ok() {
        return u16::from_be_bytes(bytes);
    }
    use std::sync::atomic::{AtomicU16, Ordering};
    static FALLBACK: AtomicU16 = AtomicU16::new(0x1337);
    FALLBACK.fetch_add(1, Ordering::Relaxed)
}

fn build_soa_query(
    origin: &DnsName,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<(u16, Vec<u8>, Vec<u8>)> {
    let txid = next_query_id();
    let mut wire = Message {
        header: Header {
            id: txid,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![Question {
            name: origin.clone(),
            qtype: RecordType::SOA,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
    .encode();
    let req_mac = if let Some(key) = tsig_key {
        sign_request(&mut wire, key)?
    } else {
        Vec::new()
    };
    Ok((txid, wire, req_mac))
}

fn build_transfer_query(
    origin: &DnsName,
    current_zone: Option<&Zone>,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<(u16, Vec<u8>, Vec<u8>, bool)> {
    let txid = next_query_id();
    let is_ixfr = current_zone.is_some();
    let authority = match current_zone {
        Some(zone) => vec![zone_soa_record(zone)],
        None => Vec::new(),
    };
    let mut wire = Message {
        header: Header {
            id: txid,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: authority.len() as u16,
            ar_count: 0,
        },
        questions: vec![Question {
            name: origin.clone(),
            qtype: RecordType::Unknown(if is_ixfr { QTYPE_IXFR } else { QTYPE_AXFR }),
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority,
        additional: Vec::new(),
        edns: None,
    }
    .encode();
    let req_mac = if let Some(key) = tsig_key {
        sign_request(&mut wire, key)?
    } else {
        Vec::new()
    };
    Ok((txid, wire, req_mac, is_ixfr))
}

async fn write_tcp_frame(stream: &mut TcpStream, wire: &[u8]) -> anyhow::Result<()> {
    let len = u16::try_from(wire.len())
        .map_err(|_| anyhow::anyhow!("DNS TCP frame exceeds 65535 bytes"))?;
    tokio::time::timeout(TRANSFER_IO_TIMEOUT, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(wire).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP write timed out"))??;
    Ok(())
}

async fn read_tcp_frame(stream: &mut TcpStream) -> anyhow::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    match tokio::time::timeout(TRANSFER_IO_TIMEOUT, stream.read_exact(&mut len_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => anyhow::bail!("TCP read timed out waiting for frame length"),
    }
    let frame_len = u16::from_be_bytes(len_buf) as usize;
    if frame_len < 12 {
        anyhow::bail!("truncated DNS TCP response frame ({frame_len} bytes)");
    }
    let mut buf = vec![0u8; frame_len];
    tokio::time::timeout(TRANSFER_IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("TCP read timed out waiting for frame body"))??;
    Ok(Some(buf))
}

/// Probe a primary's apex SOA over UDP (falling back to TCP on TC=1 or UDP error).
/// When `tsig_key` is configured, an unsigned or invalidly signed response is rejected.
pub async fn query_primary_soa(
    origin: &DnsName,
    primary: SocketAddr,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<SoaData> {
    let (expected_txid, wire, req_mac) = build_soa_query(origin, tsig_key)?;
    let bind_addr = if primary.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };

    let resp_wire = match async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.send_to(&wire, primary).await?;
        let mut buf = vec![0u8; 4096];
        // RFC 5452: enforce exact primary source SocketAddr on UDP SOA probe.
        let (n, peer) = tokio::time::timeout(SOA_PROBE_TIMEOUT, sock.recv_from(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("UDP SOA probe timed out"))??;
        if peer != primary {
            anyhow::bail!(
                "UDP SOA probe received packet from unexpected source {peer} (expected {primary})"
            );
        }
        buf.truncate(n);
        Ok::<Vec<u8>, anyhow::Error>(buf)
    }
    .await
    {
        Ok(buf)
            if buf.len() >= 12
                && (buf[2] & 0x80) != 0
                && (buf[2] & 0x02) == 0
                && u16::from_be_bytes([buf[0], buf[1]]) == expected_txid =>
        {
            buf
        }
        _ => {
            let mut stream =
                tokio::time::timeout(TRANSFER_CONNECT_TIMEOUT, TcpStream::connect(primary))
                    .await
                    .map_err(|_| anyhow::anyhow!("TCP SOA probe connect timed out"))??;
            write_tcp_frame(&mut stream, &wire).await?;
            read_tcp_frame(&mut stream)
                .await?
                .ok_or_else(|| anyhow::anyhow!("TCP SOA probe closed without response"))?
        }
    };

    let unsigned = if let Some(key) = tsig_key {
        let mut verifier = TsigResponseVerifier::new(key.clone(), req_mac);
        verifier
            .verify_next_at(&resp_wire, now_unix_secs())
            .map_err(|e| anyhow::anyhow!("SOA TSIG verification failed: {e:?}"))?
    } else {
        resp_wire
    };

    let msg = Message::decode(&unsigned)
        .map_err(|e| anyhow::anyhow!("failed to decode SOA response: {e}"))?;
    if !msg.header.qr || msg.header.id != expected_txid {
        anyhow::bail!(
            "primary SOA response header mismatch (qr={}, id={}, expected={expected_txid})",
            msg.header.qr,
            msg.header.id
        );
    }
    if msg.header.rcode != Rcode::NoError {
        anyhow::bail!("primary SOA query returned {:?}", msg.header.rcode);
    }
    for rr in &msg.answers {
        if rr.name == *origin
            && let RData::SOA(ref soa) = rr.rdata
        {
            return Ok(soa.clone());
        }
    }
    anyhow::bail!("primary SOA response did not contain apex SOA for {origin}");
}

fn validate_transfer_record(origin: &DnsName, rr: &ResourceRecord) -> anyhow::Result<()> {
    if !rr.name.is_subdomain_of(origin) {
        anyhow::bail!(
            "transfer record owner {} is outside zone bailiwick {origin}",
            rr.name
        );
    }
    if rr.rclass != RecordClass::IN {
        anyhow::bail!(
            "transfer record {} has unsupported class {:?} (expected IN)",
            rr.name,
            rr.rclass
        );
    }
    if !rr.rtype.is_zone_data_type() {
        anyhow::bail!(
            "transfer record {} carries non-zone-data RRTYPE {:?}",
            rr.name,
            rr.rtype
        );
    }
    Ok(())
}

/// Apply streamed AXFR or RFC 1995 IXFR answer records to produce a validated `Zone`.
pub fn apply_transfer_records(
    origin: &DnsName,
    current_zone: Option<&Zone>,
    records: Vec<ResourceRecord>,
) -> anyhow::Result<(Option<Zone>, SecondarySyncOutcome)> {
    let Some(first) = records.first() else {
        anyhow::bail!("empty transfer response for {origin}");
    };
    let RData::SOA(ref final_soa) = first.rdata else {
        anyhow::bail!("transfer for {origin} did not start with an SOA record");
    };
    if first.name != *origin {
        anyhow::bail!(
            "transfer opening SOA owner {} does not match expected zone {origin}",
            first.name
        );
    }
    let final_soa_ttl = first.ttl;
    let final_serial = final_soa.serial;

    // Single SOA response: zone is already up-to-date (RFC 1995 §2).
    if records.len() == 1 {
        if let Some(cur) = current_zone
            && serial_ge(cur.soa.serial, final_serial)
        {
            return Ok((
                None,
                SecondarySyncOutcome::UpToDate {
                    serial: cur.soa.serial,
                },
            ));
        }
        anyhow::bail!("single-SOA transfer response for {origin} without matching local zone");
    }

    let Some(last) = records.last() else {
        unreachable!();
    };
    match &last.rdata {
        RData::SOA(end_soa) if last.name == *origin && end_soa.serial == final_serial => {}
        _ => anyhow::bail!("transfer for {origin} did not end with matching closing SOA"),
    }

    // Distinguish IXFR delta sequence from full AXFR:
    // RFC 1995 §2: if the second record is an SOA with serial < final_serial (and matches
    // our current zone), this is an incremental IXFR delta stream.
    let body = &records[1..records.len() - 1];
    let is_ixfr_delta = matches!(
        body.first(),
        Some(rr) if rr.name == *origin
            && matches!(&rr.rdata, RData::SOA(s) if s.serial != final_serial)
    );

    if is_ixfr_delta {
        let Some(cur) = current_zone else {
            anyhow::bail!("received IXFR delta for {origin} without a base zone");
        };
        let old_serial = cur.soa.serial;
        let mut working = zone_non_soa_records_sorted(cur);
        let mut idx = 0usize;
        let mut expected_from = old_serial;
        let mut total_deleted = 0usize;
        let mut total_added = 0usize;

        while idx < body.len() {
            let RData::SOA(ref del_soa) = body[idx].rdata else {
                anyhow::bail!("malformed IXFR delta for {origin}: expected deletion SOA");
            };
            if del_soa.serial != expected_from {
                anyhow::bail!(
                    "non-contiguous IXFR delta for {origin}: expected from_serial {expected_from}, got {}",
                    del_soa.serial
                );
            }
            idx += 1;

            // Collect deletions until the next apex SOA (the addition SOA).
            while idx < body.len() {
                if body[idx].name == *origin && matches!(body[idx].rdata, RData::SOA(_)) {
                    break;
                }
                let del_rr = &body[idx];
                if let Some(pos) = working.iter().position(|r| {
                    r.name == del_rr.name
                        && r.rtype == del_rr.rtype
                        && r.rclass == del_rr.rclass
                        && r.rdata == del_rr.rdata
                }) {
                    working.swap_remove(pos);
                    total_deleted += 1;
                }
                idx += 1;
            }

            if idx >= body.len() {
                anyhow::bail!("truncated IXFR delta for {origin}: missing addition SOA");
            }
            let RData::SOA(ref add_soa) = body[idx].rdata else {
                unreachable!();
            };
            expected_from = add_soa.serial;
            idx += 1;

            // Collect additions until the next apex SOA (next delta) or end of body.
            while idx < body.len() {
                if body[idx].name == *origin && matches!(body[idx].rdata, RData::SOA(_)) {
                    break;
                }
                validate_transfer_record(origin, &body[idx])?;
                working.push(body[idx].clone());
                total_added += 1;
                idx += 1;
            }
        }

        if expected_from != final_serial {
            anyhow::bail!(
                "IXFR delta chain for {origin} ended at serial {expected_from}, expected {final_serial}"
            );
        }

        let mut zone = Zone::new(origin.clone(), final_soa.clone(), final_soa_ttl);
        for rr in working {
            zone.add_record(rr)
                .map_err(|e| anyhow::anyhow!("IXFR record rejected for {origin}: {e}"))?;
        }
        return Ok((
            Some(zone),
            SecondarySyncOutcome::TransferredIxfr {
                old_serial,
                new_serial: final_serial,
                deleted: total_deleted,
                added: total_added,
            },
        ));
    }

    // Full AXFR (or IXFR full-zone fallback): build a fresh Zone from all non-SOA records.
    let mut zone = Zone::new(origin.clone(), final_soa.clone(), final_soa_ttl);
    let mut count = 0usize;
    for rr in body {
        if rr.name == *origin && matches!(rr.rdata, RData::SOA(_)) {
            continue;
        }
        validate_transfer_record(origin, rr)?;
        zone.add_record(rr.clone())
            .map_err(|e| anyhow::anyhow!("AXFR record rejected for {origin}: {e}"))?;
        count += 1;
    }
    Ok((
        Some(zone),
        SecondarySyncOutcome::TransferredAxfr {
            serial: final_serial,
            records: count,
        },
    ))
}

async fn run_tcp_transfer(
    origin: &DnsName,
    primary: SocketAddr,
    current_zone: Option<&Zone>,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<(Option<Zone>, SecondarySyncOutcome)> {
    let (expected_txid, wire, req_mac, _is_ixfr) =
        build_transfer_query(origin, current_zone, tsig_key)?;
    let mut stream = tokio::time::timeout(TRANSFER_CONNECT_TIMEOUT, TcpStream::connect(primary))
        .await
        .map_err(|_| anyhow::anyhow!("TCP transfer connect to {primary} timed out"))??;
    write_tcp_frame(&mut stream, &wire).await?;

    let mut verifier = tsig_key.map(|k| TsigResponseVerifier::new(k.clone(), req_mac));
    let mut all_records: Vec<ResourceRecord> = Vec::new();
    let mut opening_soa_serial: Option<u32> = None;
    let mut total_bytes = 0usize;

    for msg_idx in 0..MAX_TRANSFER_MESSAGES {
        let Some(frame) = read_tcp_frame(&mut stream).await? else {
            break;
        };
        total_bytes += frame.len();
        if total_bytes > MAX_TRANSFER_WIRE_BYTES {
            anyhow::bail!("transfer for {origin} exceeded {MAX_TRANSFER_WIRE_BYTES}-byte limit");
        }

        let unsigned = if let Some(ref mut v) = verifier {
            v.verify_next_at(&frame, now_unix_secs()).map_err(|e| {
                anyhow::anyhow!("TSIG verification failed on frame {msg_idx}: {e:?}")
            })?
        } else {
            frame
        };

        let msg = Message::decode(&unsigned)
            .map_err(|e| anyhow::anyhow!("failed to decode transfer frame {msg_idx}: {e}"))?;
        if !msg.header.qr || msg.header.id != expected_txid {
            anyhow::bail!(
                "transfer frame {msg_idx} header mismatch (qr={}, id={}, expected={expected_txid})",
                msg.header.qr,
                msg.header.id
            );
        }
        if msg.header.rcode != Rcode::NoError {
            anyhow::bail!(
                "primary {primary} rejected transfer with {:?}",
                msg.header.rcode
            );
        }

        for rr in msg.answers {
            if all_records.len() >= MAX_RECORDS_PER_ZONE {
                anyhow::bail!("transfer for {origin} exceeded {MAX_RECORDS_PER_ZONE} records");
            }
            if opening_soa_serial.is_none()
                && rr.name == *origin
                && let RData::SOA(ref soa) = rr.rdata
            {
                opening_soa_serial = Some(soa.serial);
            }
            all_records.push(rr);
        }

        // Check termination:
        // 1. Single-SOA response in first message when current_zone is already up to date.
        if msg_idx == 0
            && all_records.len() == 1
            && let Some(cur) = current_zone
            && let Some(serial) = opening_soa_serial
            && serial_ge(cur.soa.serial, serial)
        {
            break;
        }
        // 2. Closing SOA matching opening SOA serial (after at least 2 records).
        if all_records.len() >= 2
            && let Some(open_serial) = opening_soa_serial
            && let Some(last) = all_records.last()
            && last.name == *origin
            && matches!(&last.rdata, RData::SOA(s) if s.serial == open_serial)
        {
            break;
        }
    }

    apply_transfer_records(origin, current_zone, all_records)
}

/// Pull a secondary zone from `primary`, trying IXFR first when `current_zone`
/// is present and automatically falling back to AXFR if IXFR is unsupported.
pub async fn pull_zone_from_primary(
    origin: &DnsName,
    primary: SocketAddr,
    current_zone: Option<&Zone>,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<(Option<Zone>, SecondarySyncOutcome)> {
    match run_tcp_transfer(origin, primary, current_zone, tsig_key).await {
        Ok(res) => Ok(res),
        Err(ixfr_err) if current_zone.is_some() => {
            tracing::warn!(
                zone = %origin,
                %primary,
                error = %ixfr_err,
                "IXFR pull failed; falling back to full AXFR"
            );
            run_tcp_transfer(origin, primary, None, tsig_key).await
        }
        Err(err) => Err(err),
    }
}

struct SecondaryZoneRuntime {
    spec: SecondaryZoneSpec,
    last_sync: Option<Instant>,
    next_attempt: Instant,
    expires_at: Option<Instant>,
}

/// Background coordinator managing SOA refresh/retry/expire timers and
/// inbound NOTIFY-triggered transfers for all configured secondary zones.
pub struct SecondaryManager {
    catalog: ZoneCatalog,
    zones: HashMap<String, SecondaryZoneRuntime>,
    notify_rx: mpsc::Receiver<DnsName>,
}

impl SecondaryManager {
    pub fn new(
        catalog: ZoneCatalog,
        specs: Vec<SecondaryZoneSpec>,
    ) -> (Self, mpsc::Sender<DnsName>) {
        let (tx, rx) = mpsc::channel(256);
        let now = Instant::now();
        let mut zones = HashMap::with_capacity(specs.len());
        for spec in specs {
            let key = spec.origin.to_dotted().to_ascii_lowercase();
            catalog.mark_secondary(spec.origin.clone());
            zones.insert(
                key,
                SecondaryZoneRuntime {
                    spec,
                    last_sync: None,
                    next_attempt: now,
                    expires_at: None,
                },
            );
        }
        (
            Self {
                catalog,
                zones,
                notify_rx: rx,
            },
            tx,
        )
    }

    pub fn spawn(mut self, mut shutdown_rx: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                // Evict any expired zones (RFC 1035 §4.2.2) and compute next wakeup.
                let now = Instant::now();
                let mut due_keys = Vec::new();
                let mut next_wake = now + Duration::from_secs(30);

                for (key, rt) in &mut self.zones {
                    if let Some(exp) = rt.expires_at
                        && now >= exp
                    {
                        tracing::error!(
                            zone = %rt.spec.origin,
                            "Secondary zone SOA EXPIRE elapsed without successful refresh; removing expired zone"
                        );
                        self.catalog.remove_missing(&rt.spec.origin);
                        rt.expires_at = None;
                        rt.last_sync = None;
                    }
                    if now >= rt.next_attempt {
                        due_keys.push(key.clone());
                    } else if rt.next_attempt < next_wake {
                        next_wake = rt.next_attempt;
                    }
                }

                for key in due_keys {
                    self.sync_zone_key(&key, false).await;
                }

                // Recompute next wakeup after sync attempts.
                let sleep_until = self
                    .zones
                    .values()
                    .map(|rt| rt.next_attempt)
                    .min()
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(30));
                let sleep_dur = sleep_until.saturating_duration_since(Instant::now());

                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(notified_origin) = self.notify_rx.recv() => {
                        let key = notified_origin.to_dotted().to_ascii_lowercase();
                        if self.zones.contains_key(&key) {
                            tracing::info!(
                                zone = %notified_origin,
                                "Inbound NOTIFY received for secondary zone; triggering immediate sync"
                            );
                            self.sync_zone_key(&key, true).await;
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        })
    }

    async fn sync_zone_key(&mut self, key: &str, force_pull: bool) {
        let Some(rt) = self.zones.get_mut(key) else {
            return;
        };
        let origin = rt.spec.origin.clone();
        let primaries = rt.spec.primaries.clone();
        let tsig_key = rt.spec.tsig_key.clone();
        let min_r = rt.spec.min_refresh_secs;
        let max_r = rt.spec.max_refresh_secs;
        let current_arc: Option<Arc<Zone>> = self
            .catalog
            .find_zone(&origin)
            .filter(|z| z.origin == origin);

        let mut last_err: Option<anyhow::Error> = None;
        for primary in primaries {
            // When we already have a local zone and this is a periodic refresh (not a NOTIFY),
            // probe the primary SOA first to avoid unnecessary TCP transfer connections.
            if !force_pull && let Some(ref cur) = current_arc {
                match query_primary_soa(&origin, primary, tsig_key.as_ref()).await {
                    Ok(remote_soa) if !serial_gt(remote_soa.serial, cur.soa.serial) => {
                        let now = Instant::now();
                        let refresh = remote_soa.refresh.clamp(min_r, max_r);
                        rt.last_sync = Some(now);
                        rt.next_attempt = now + Duration::from_secs(u64::from(refresh));
                        rt.expires_at =
                            Some(now + Duration::from_secs(u64::from(remote_soa.expire.max(60))));
                        tracing::debug!(
                            zone = %origin,
                            %primary,
                            serial = cur.soa.serial,
                            next_refresh_secs = refresh,
                            "Secondary zone is up to date"
                        );
                        return;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        last_err = Some(e);
                        continue;
                    }
                }
            }

            match pull_zone_from_primary(
                &origin,
                primary,
                current_arc.as_deref(),
                tsig_key.as_ref(),
            )
            .await
            {
                Ok((maybe_zone, outcome)) => {
                    let now = Instant::now();
                    let active_soa = if let Some(new_zone) = maybe_zone {
                        let soa = new_zone.soa.clone();
                        self.catalog.insert(new_zone);
                        soa
                    } else if let Some(ref cur) = current_arc {
                        cur.soa.clone()
                    } else {
                        continue;
                    };
                    let refresh = active_soa.refresh.clamp(min_r, max_r);
                    rt.last_sync = Some(now);
                    rt.next_attempt = now + Duration::from_secs(u64::from(refresh));
                    rt.expires_at =
                        Some(now + Duration::from_secs(u64::from(active_soa.expire.max(60))));
                    tracing::info!(
                        zone = %origin,
                        %primary,
                        ?outcome,
                        next_refresh_secs = refresh,
                        "Synchronized secondary zone from primary"
                    );
                    return;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        // All primaries failed: schedule retry using SOA retry (clamped) or min_refresh_secs.
        let retry_secs = current_arc
            .as_ref()
            .map(|z| z.soa.retry.clamp(min_r, max_r))
            .unwrap_or(min_r);
        rt.next_attempt = Instant::now() + Duration::from_secs(u64::from(retry_secs));
        tracing::warn!(
            zone = %origin,
            retry_secs,
            error = ?last_err,
            "Secondary zone sync failed across all primaries; will retry"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::engine::AuthEngine;
    use crate::auth::transfer::{TransferPolicy, ZoneTransferRule, handle_stream_transfer};
    use crate::auth::zone_parser::parse_zone_str;
    use crate::protocol::tsig::{TsigAlgorithm, TsigKeyRing};
    use crate::security::acl::RecursionAcl;
    use tokio::net::TcpListener;

    async fn start_mock_primary(auth: AuthEngine) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, peer)) = listener.accept().await {
                let auth_clone = auth.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut wire = vec![0u8; len];
                    if stream.read_exact(&mut wire).await.is_err() {
                        return;
                    }
                    if let Some(frames) = handle_stream_transfer(
                        &wire,
                        peer.ip(),
                        Some(&auth_clone),
                        auth_clone.transfer_policy(),
                    ) {
                        for frame in frames {
                            let flen = (frame.len() as u16).to_be_bytes();
                            let _ = stream.write_all(&flen).await;
                            let _ = stream.write_all(&frame).await;
                        }
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn secondary_axfr_then_ixfr_and_tsig_fail_closed_break_test() {
        let origin = DnsName::from_str("sec-unit.test.").unwrap();
        let z1 = parse_zone_str(
            "$ORIGIN sec-unit.test.\n$TTL 300\n@ IN SOA ns1.sec-unit.test. hostmaster.sec-unit.test. 10 3600 600 86400 120\n@ IN NS ns1.sec-unit.test.\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\nold IN A 192.0.2.99\n",
            &origin,
        )
        .unwrap();
        let z2 = parse_zone_str(
            "$ORIGIN sec-unit.test.\n$TTL 300\n@ IN SOA ns1.sec-unit.test. hostmaster.sec-unit.test. 11 3600 600 86400 120\n@ IN NS ns1.sec-unit.test.\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\nv2 IN A 192.0.2.202\n",
            &origin,
        )
        .unwrap();

        let key = TsigKey::new(
            DnsName::from_str("xfr.sec-unit.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let wrong_key = TsigKey::new(
            DnsName::from_str("xfr.sec-unit.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"fedcba9876543210fedcba9876543210".to_vec(),
        )
        .unwrap();

        let mut keyring = TsigKeyRing::new();
        keyring.insert(key.clone());
        let policy = Arc::new(TransferPolicy::new(
            true,
            keyring,
            ZoneTransferRule {
                allow_transfer: RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
                allow_notify: RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
                allow_update: RecursionAcl::from_cidrs(&[]),
                also_notify: Vec::new(),
                allowed_tsig_keys: vec![key.canonical_key_id()],
                require_tsig: true,
                notify_tsig_key: Some(key.canonical_key_id()),
            },
            HashMap::new(),
        ));

        let primary_catalog = ZoneCatalog::new();
        primary_catalog.insert(z1);
        let primary_auth = AuthEngine::new(primary_catalog.clone()).with_transfer_policy(policy);
        let primary_addr = start_mock_primary(primary_auth).await;

        // Break-test: wrong TSIG secret MUST fail closed.
        let bad = pull_zone_from_primary(&origin, primary_addr, None, Some(&wrong_key)).await;
        assert!(bad.is_err(), "wrong TSIG key must fail closed");

        // 1. Cold-start AXFR pull.
        let (pulled_v1, outcome1) = pull_zone_from_primary(&origin, primary_addr, None, Some(&key))
            .await
            .expect("AXFR with valid TSIG must succeed");
        assert!(matches!(
            outcome1,
            SecondarySyncOutcome::TransferredAxfr { serial: 10, .. }
        ));
        let sec_v1 = pulled_v1.expect("AXFR must produce Zone");
        assert_eq!(sec_v1.soa.serial, 10);

        // 2. Primary updates to serial 11 (records IXFR delta in ZoneJournal).
        primary_catalog.insert(z2);

        // 3. Secondary pulls incremental IXFR delta.
        let (pulled_v2, outcome2) =
            pull_zone_from_primary(&origin, primary_addr, Some(&sec_v1), Some(&key))
                .await
                .expect("IXFR delta pull must succeed");
        assert_eq!(
            outcome2,
            SecondarySyncOutcome::TransferredIxfr {
                old_serial: 10,
                new_serial: 11,
                deleted: 1,
                added: 1,
            }
        );
        let sec_v2 = pulled_v2.expect("IXFR must produce updated Zone");
        assert_eq!(sec_v2.soa.serial, 11);
        assert!(
            sec_v2
                .lookup(
                    &DnsName::from_str("v2.sec-unit.test.").unwrap(),
                    RecordType::A
                )
                .is_some()
        );
        assert!(
            sec_v2
                .lookup(
                    &DnsName::from_str("old.sec-unit.test.").unwrap(),
                    RecordType::A
                )
                .is_none()
        );
    }

    #[test]
    fn sec_audit_s2_rejects_out_of_bailiwick_and_meta_rr_in_axfr_and_ixfr() {
        let origin = DnsName::from_str("sec-bailiwick.test.").unwrap();
        let soa = SoaData {
            mname: DnsName::from_str("ns1.sec-bailiwick.test.").unwrap(),
            rname: DnsName::from_str("admin.sec-bailiwick.test.").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        };
        let soa_rr = ResourceRecord {
            name: origin.clone(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::SOA(soa),
        };
        let ns_rr = ResourceRecord {
            name: origin.clone(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(DnsName::from_str("ns1.sec-bailiwick.test.").unwrap()),
        };

        // 1. Out-of-bailiwick owner injected in AXFR MUST fail.
        let evil_rr = ResourceRecord {
            name: DnsName::from_str("hijack.other.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.99".parse().unwrap()),
        };
        let err = apply_transfer_records(
            &origin,
            None,
            vec![soa_rr.clone(), ns_rr.clone(), evil_rr, soa_rr.clone()],
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("bailiwick"),
            "expected bailiwick rejection, got: {err}"
        );

        // 2. Non-zone-data RRTYPE (OPT=41 / AXFR=252) injected in AXFR MUST fail.
        let meta_rr = ResourceRecord {
            name: DnsName::from_str("meta.sec-bailiwick.test.").unwrap(),
            rtype: RecordType::Unknown(252),
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: 252,
                data: vec![1, 2, 3],
            },
        };
        let err =
            apply_transfer_records(&origin, None, vec![soa_rr.clone(), ns_rr, meta_rr, soa_rr])
                .unwrap_err();
        assert!(
            err.to_string().contains("non-zone-data"),
            "expected non-zone-data rejection, got: {err}"
        );
    }

    #[tokio::test]
    async fn sec_audit_s1_rejects_mismatched_txid_on_primary_soa_probe() {
        let origin = DnsName::from_str("txid.test.").unwrap();
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let req = read_tcp_frame(&mut stream).await.unwrap().unwrap();
            let req_id = u16::from_be_bytes([req[0], req[1]]);
            let bad_resp = Message {
                header: Header {
                    id: req_id.wrapping_add(1), // deliberately wrong TXID
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: false,
                    ra: false,
                    ad: false,
                    cd: false,
                    rcode: Rcode::NoError,
                    qd_count: 0,
                    an_count: 1,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: Vec::new(),
                answers: vec![ResourceRecord {
                    name: DnsName::from_str("txid.test.").unwrap(),
                    rtype: RecordType::SOA,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::SOA(SoaData {
                        mname: DnsName::from_str("ns1.txid.test.").unwrap(),
                        rname: DnsName::from_str("admin.txid.test.").unwrap(),
                        serial: 42,
                        refresh: 3600,
                        retry: 600,
                        expire: 86400,
                        minimum: 300,
                    }),
                }],
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            }
            .encode();
            write_tcp_frame(&mut stream, &bad_resp).await.unwrap();
        });

        let err = query_primary_soa(&origin, addr, None).await.unwrap_err();
        assert!(
            err.to_string().contains("header mismatch"),
            "expected TXID header mismatch rejection, got: {err}"
        );
        server.await.unwrap();
    }
}
