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
use super::zone::{MAX_RECORDS_PER_ZONE, Zone, ZoneRecordError};
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::{RData, SoaData};
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use crate::protocol::tsig::{TsigKey, TsigResponseVerifier, sign_request};
use crate::protocol::{Opcode, Rcode};
use crate::security::acl::RecursionAcl;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

const TRANSFER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_IO_TIMEOUT: Duration = Duration::from_secs(10);
const SOA_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_TRANSFER_MESSAGES: usize = 65_536;
const MAX_TRANSFER_WIRE_BYTES: usize = 64 * 1024 * 1024;
/// Longest one zone transfer from one primary may take, however steadily its
/// messages arrive (BIND's `max-transfer-time-in` default).
const TRANSFER_TOTAL_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
/// Secondary zones checked at the same time.
const MAX_CONCURRENT_SYNCS: usize = 16;

/// Runtime specification for a single secondary authoritative zone.
#[derive(Clone)]
pub struct SecondaryZoneSpec {
    pub origin: DnsName,
    pub primaries: Vec<SocketAddr>,
    pub tsig_key: Option<TsigKey>,
    /// Clients whose RFC 2136 updates go on to the primaries.
    pub allow_update_forwarding: RecursionAcl,
    pub min_refresh_secs: u32,
    pub max_refresh_secs: u32,
}

/// Request to check a secondary zone now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondaryWakeup {
    pub origin: DnsName,
    /// The host that sent the NOTIFY; `None` for a request of the operator.
    pub source: Option<IpAddr>,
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

pub(super) fn next_query_id() -> u16 {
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

pub(super) async fn write_tcp_frame(stream: &mut TcpStream, wire: &[u8]) -> anyhow::Result<()> {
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

pub(super) async fn read_tcp_frame(stream: &mut TcpStream) -> anyhow::Result<Option<Vec<u8>>> {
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

/// Send the SOA query over UDP and wait for its response: any other packet and
/// any response without a valid TSIG is ignored until the timeout (RFC 5452
/// §9.1, RFC 8945 §5.4). `None` means that the caller must use TCP.
async fn probe_soa_over_udp(
    primary: SocketAddr,
    txid: u16,
    wire: &[u8],
    signed: Option<(&TsigKey, &[u8])>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let bind_addr = if primary.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.send_to(wire, primary).await?;
    let deadline = tokio::time::Instant::now() + SOA_PROBE_TIMEOUT;
    let mut buf = vec![0u8; 4096];
    while let Ok(received) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
        let (len, peer) = received?;
        let packet = &buf[..len];
        let answers_us = peer == primary
            && Header::decode(packet).is_ok_and(|header| header.qr && header.id == txid);
        if !answers_us {
            continue;
        }
        if packet[2] & 0x02 != 0 {
            return Ok(None);
        }
        let Some((key, mac)) = signed else {
            return Ok(Some(packet.to_vec()));
        };
        match TsigResponseVerifier::new(key.clone(), mac.to_vec())
            .verify_next_at(packet, now_unix_secs())
        {
            Ok(unsigned) => return Ok(Some(unsigned)),
            Err(error) => {
                tracing::warn!(%primary, %error, "Ignored an SOA response with an invalid TSIG");
            }
        }
    }
    Ok(None)
}

/// RFC 7766 §7: a question section in the response must be that of the query.
/// Without one, the ID on this connection is all there is to compare.
fn answers_question(response: &Message, origin: &DnsName, qtype: RecordType) -> bool {
    response.questions.iter().all(|question| {
        question.name == *origin && question.qtype == qtype && question.qclass == RecordClass::IN
    })
}

/// Probe a primary's apex SOA over UDP (falling back to TCP on TC=1, timeout or
/// UDP error). When `tsig_key` is configured, an unsigned or invalidly signed
/// response is rejected.
pub async fn query_primary_soa(
    origin: &DnsName,
    primary: SocketAddr,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<SoaData> {
    let (expected_txid, wire, req_mac) = build_soa_query(origin, tsig_key)?;
    let signed = tsig_key.map(|key| (key, req_mac.as_slice()));
    let unsigned = match probe_soa_over_udp(primary, expected_txid, &wire, signed).await {
        Ok(Some(unsigned)) => unsigned,
        _ => {
            let mut stream =
                tokio::time::timeout(TRANSFER_CONNECT_TIMEOUT, TcpStream::connect(primary))
                    .await
                    .map_err(|_| anyhow::anyhow!("TCP SOA probe connect timed out"))??;
            write_tcp_frame(&mut stream, &wire).await?;
            let response = read_tcp_frame(&mut stream)
                .await?
                .ok_or_else(|| anyhow::anyhow!("TCP SOA probe closed without response"))?;
            match signed {
                Some((key, mac)) => TsigResponseVerifier::new(key.clone(), mac.to_vec())
                    .verify_next_at(&response, now_unix_secs())
                    .map_err(|e| anyhow::anyhow!("SOA TSIG verification failed: {e}"))?,
                None => response,
            }
        }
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
    if !answers_question(&msg, origin, RecordType::SOA) {
        anyhow::bail!("primary SOA response is for another question");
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

/// Add a transferred record. A duplicate is ignored (RFC 5936 §2.2). If the
/// primary gives the records of an RRset different TTLs, all of them get the
/// lowest (RFC 2181 §5.2).
fn add_transferred(zone: &mut Zone, mut rr: ResourceRecord) -> anyhow::Result<()> {
    let owner = rr.name.clone();
    if rr.rtype != RecordType::RRSIG
        && let Some(rrset) = zone.rrsets.get_mut(&(rr.name.clone(), rr.rtype, rr.rclass))
        && rrset.ttl != rr.ttl
    {
        rr.ttl = rr.ttl.min(rrset.ttl);
        rrset.ttl = rr.ttl;
        for record in &mut rrset.records {
            record.ttl = rr.ttl;
        }
    }
    match zone.add_record(rr) {
        Ok(()) | Err(ZoneRecordError::DuplicateRdata) => Ok(()),
        Err(e) => anyhow::bail!("transferred record {owner} rejected: {e}"),
    }
}

/// Finds the last record of an AXFR or IXFR response while it arrives.
#[derive(Default)]
struct TransferProgress {
    opening_serial: Option<u32>,
    records: usize,
    /// SOAs of the difference sequences (RFC 1995 §4) so far; 0 in a full zone.
    difference_soas: usize,
    complete: bool,
}

impl TransferProgress {
    fn observe(&mut self, origin: &DnsName, rr: &ResourceRecord) -> anyhow::Result<()> {
        if self.complete {
            anyhow::bail!("transfer for {origin} has records after its closing SOA");
        }
        self.records += 1;
        let serial = match &rr.rdata {
            RData::SOA(soa) if rr.name == *origin => Some(soa.serial),
            _ => None,
        };
        let Some(opening) = self.opening_serial else {
            if serial.is_none() {
                anyhow::bail!("transfer for {origin} did not start with its SOA record");
            }
            self.opening_serial = serial;
            return Ok(());
        };
        let Some(serial) = serial else {
            return Ok(());
        };
        if self.difference_soas > 0 || (self.records == 2 && serial != opening) {
            // Old and new SOA alternate: the closing SOA is where an old one
            // would be, and the last new SOA has the same serial.
            self.difference_soas += 1;
            self.complete = serial == opening && self.difference_soas % 2 == 1;
        } else if serial == opening {
            self.complete = true;
        } else {
            anyhow::bail!("transfer for {origin} contains SOA {serial} inside zone {opening}");
        }
        Ok(())
    }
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
        let mut working: HashMap<(DnsName, RecordType), Vec<ResourceRecord>> = HashMap::new();
        for rr in zone_non_soa_records_sorted(cur) {
            let rrset = working.entry((rr.name.clone(), rr.rtype)).or_default();
            rrset.push(rr);
        }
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
                if let Some(rrset) = working.get_mut(&(del_rr.name.clone(), del_rr.rtype))
                    && let Some(pos) = rrset.iter().position(|r| r.rdata == del_rr.rdata)
                {
                    rrset.remove(pos);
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
                let rr = body[idx].clone();
                let rrset = working.entry((rr.name.clone(), rr.rtype)).or_default();
                if let Some(same) = rrset.iter_mut().find(|r| r.rdata == rr.rdata) {
                    *same = rr;
                } else {
                    rrset.push(rr);
                    total_added += 1;
                }
                idx += 1;
            }
        }

        if expected_from != final_serial {
            anyhow::bail!(
                "IXFR delta chain for {origin} ended at serial {expected_from}, expected {final_serial}"
            );
        }

        let mut zone = Zone::new(origin.clone(), final_soa.clone(), final_soa_ttl);
        for rr in working.into_values().flatten() {
            add_transferred(&mut zone, rr)?;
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
    for rr in body {
        if rr.name == *origin && matches!(rr.rdata, RData::SOA(_)) {
            continue;
        }
        validate_transfer_record(origin, rr)?;
        add_transferred(&mut zone, rr.clone())?;
    }
    let records = zone.rrsets.values().map(|rrset| rrset.records.len()).sum();
    Ok((
        Some(zone),
        SecondarySyncOutcome::TransferredAxfr {
            serial: final_serial,
            records,
        },
    ))
}

async fn run_tcp_transfer(
    origin: &DnsName,
    primary: SocketAddr,
    current_zone: Option<&Zone>,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<(Option<Zone>, SecondarySyncOutcome)> {
    let (expected_txid, wire, req_mac, is_ixfr) =
        build_transfer_query(origin, current_zone, tsig_key)?;
    let mut stream = tokio::time::timeout(TRANSFER_CONNECT_TIMEOUT, TcpStream::connect(primary))
        .await
        .map_err(|_| anyhow::anyhow!("TCP transfer connect to {primary} timed out"))??;
    write_tcp_frame(&mut stream, &wire).await?;

    let qtype = RecordType::Unknown(if is_ixfr { QTYPE_IXFR } else { QTYPE_AXFR });
    let mut verifier = tsig_key.map(|k| TsigResponseVerifier::new(k.clone(), req_mac));
    let mut all_records: Vec<ResourceRecord> = Vec::new();
    let mut progress = TransferProgress::default();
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
            v.verify_next_at(&frame, now_unix_secs())
                .map_err(|e| anyhow::anyhow!("TSIG verification failed on frame {msg_idx}: {e}"))?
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
        if !answers_question(&msg, origin, qtype) {
            anyhow::bail!("transfer frame {msg_idx} is for another question");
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
            progress.observe(origin, &rr)?;
            all_records.push(rr);
        }

        // One SOA that is not newer than ours is a complete IXFR response.
        if msg_idx == 0
            && progress.records == 1
            && let Some(cur) = current_zone
            && let Some(serial) = progress.opening_serial
            && serial_ge(cur.soa.serial, serial)
        {
            progress.complete = true;
        }
        if progress.complete {
            break;
        }
    }

    if !progress.complete {
        anyhow::bail!("transfer for {origin} ended before its closing SOA");
    }
    if verifier.is_some_and(|v| !v.ends_signed()) {
        anyhow::bail!("the last message of the transfer for {origin} has no TSIG");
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

/// The queued wakeups as one entry for each zone, with every host that sent one.
fn group_wakeups(queued: Vec<SecondaryWakeup>) -> Vec<(String, Vec<IpAddr>)> {
    let mut zones: Vec<(String, Vec<IpAddr>)> = Vec::new();
    for wakeup in queued {
        let key = wakeup.origin.to_dotted().to_ascii_lowercase();
        let index = zones
            .iter()
            .position(|(zone, _)| *zone == key)
            .unwrap_or_else(|| {
                zones.push((key, Vec::new()));
                zones.len() - 1
            });
        let sources = &mut zones[index].1;
        if let Some(source) = wakeup.source.map(|ip| ip.to_canonical())
            && !sources.contains(&source)
        {
            sources.push(source);
        }
    }
    zones
}

struct SecondaryZoneRuntime {
    spec: SecondaryZoneSpec,
    last_sync: Option<Instant>,
    next_attempt: Instant,
    expires_at: Option<Instant>,
}

/// What one check of a zone decided about its timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncTimers {
    /// The zone is current: check again after `refresh_secs`, and it expires
    /// `expire_secs` from now unless a later check succeeds.
    Synced { refresh_secs: u32, expire_secs: u32 },
    /// No primary answered usefully: try again after `retry_secs`.
    Failed { retry_secs: u32 },
}

/// Background coordinator managing SOA refresh/retry/expire timers and
/// inbound NOTIFY-triggered transfers for all configured secondary zones.
///
/// Every zone is checked in its own task, at most `MAX_CONCURRENT_SYNCS` at a
/// time, so a primary that is slow rather than down holds back only its own
/// zone, and a transfer never lasts longer than `transfer_timeout`.
pub struct SecondaryManager {
    catalog: ZoneCatalog,
    zones: HashMap<String, SecondaryZoneRuntime>,
    notify_rx: mpsc::Receiver<SecondaryWakeup>,
    /// Zones whose check is running now.
    in_flight: HashSet<String>,
    /// Zones to check as soon as they are not in flight, with the hosts whose
    /// NOTIFY asked for it (RFC 1996 §4.4: copies that arrive during a
    /// transfer are one more check, not many).
    requested: HashMap<String, Vec<IpAddr>>,
    transfer_timeout: Duration,
}

impl SecondaryManager {
    pub fn new(
        catalog: ZoneCatalog,
        specs: Vec<SecondaryZoneSpec>,
    ) -> (Self, mpsc::Sender<SecondaryWakeup>) {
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
                in_flight: HashSet::new(),
                requested: HashMap::new(),
                transfer_timeout: TRANSFER_TOTAL_TIMEOUT,
            },
            tx,
        )
    }

    pub fn spawn(mut self, mut shutdown_rx: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            // Dropping the set at shutdown aborts the checks still running.
            let mut running: JoinSet<SyncTimers> = JoinSet::new();
            let mut running_keys: HashMap<tokio::task::Id, String> = HashMap::new();
            loop {
                self.expire_zones();
                self.start_due_checks(&mut running, &mut running_keys);

                let sleep_dur = self.next_wakeup().saturating_duration_since(Instant::now());
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(done) = running.join_next_with_id(), if !running.is_empty() => {
                        let (id, timers) = match done {
                            Ok((id, timers)) => (id, Some(timers)),
                            Err(error) => {
                                tracing::error!(%error, "Secondary zone check ended without a result");
                                (error.id(), None)
                            }
                        };
                        if let Some(key) = running_keys.remove(&id) {
                            self.in_flight.remove(&key);
                            let timers = timers.unwrap_or_else(|| self.failed_timers(&key));
                            self.apply_timers(&key, timers);
                        }
                    }
                    Some(first) = self.notify_rx.recv() => {
                        let mut queued = vec![first];
                        while let Ok(next) = self.notify_rx.try_recv() {
                            queued.push(next);
                        }
                        for (key, sources) in group_wakeups(queued) {
                            if self.zones.contains_key(&key) {
                                tracing::info!(
                                    zone = %key,
                                    ?sources,
                                    "Inbound NOTIFY received for secondary zone; triggering immediate sync"
                                );
                                let requested = self.requested.entry(key).or_default();
                                for source in sources {
                                    if !requested.contains(&source) {
                                        requested.push(source);
                                    }
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        })
    }

    /// Evict the zones whose SOA EXPIRE elapsed (RFC 1035 §4.2.2).
    fn expire_zones(&mut self) {
        let now = Instant::now();
        for rt in self.zones.values_mut() {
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
        }
    }

    /// Zones that are due or were asked for, and are not being checked now.
    fn waiting_keys(&self, now: Instant) -> Vec<String> {
        let mut keys: Vec<String> = self
            .zones
            .iter()
            .filter(|(key, rt)| {
                !self.in_flight.contains(*key)
                    && (now >= rt.next_attempt || self.requested.contains_key(*key))
            })
            .map(|(key, _)| key.clone())
            .collect();
        // The longest-waiting zones get the free slots first.
        keys.sort_by_key(|key| self.zones[key].next_attempt);
        keys
    }

    fn start_due_checks(
        &mut self,
        running: &mut JoinSet<SyncTimers>,
        running_keys: &mut HashMap<tokio::task::Id, String>,
    ) {
        for key in self.waiting_keys(Instant::now()) {
            if running.len() >= MAX_CONCURRENT_SYNCS {
                break;
            }
            let notified_by = self.requested.remove(&key).unwrap_or_default();
            let spec = self.zones[&key].spec.clone();
            let catalog = self.catalog.clone();
            let transfer_timeout = self.transfer_timeout;
            let handle = running.spawn(async move {
                sync_zone(&catalog, &spec, &notified_by, transfer_timeout).await
            });
            running_keys.insert(handle.id(), key.clone());
            self.in_flight.insert(key);
        }
    }

    /// When the loop must look at the timers again. A completed check or a
    /// NOTIFY wakes it earlier.
    fn next_wakeup(&self) -> Instant {
        let now = Instant::now();
        let fallback = now + Duration::from_secs(30);
        if !self.waiting_keys(now).is_empty() {
            // Zones wait for a free slot, which only a completed check frees.
            return fallback;
        }
        self.zones
            .iter()
            .filter(|(key, _)| !self.in_flight.contains(*key))
            .map(|(_, rt)| rt.next_attempt)
            .min()
            .map_or(fallback, |next| next.min(fallback))
    }

    fn failed_timers(&self, key: &str) -> SyncTimers {
        let Some(rt) = self.zones.get(key) else {
            return SyncTimers::Failed { retry_secs: 0 };
        };
        SyncTimers::Failed {
            retry_secs: retry_secs(&self.catalog, &rt.spec),
        }
    }

    fn apply_timers(&mut self, key: &str, timers: SyncTimers) {
        let Some(rt) = self.zones.get_mut(key) else {
            return;
        };
        let now = Instant::now();
        match timers {
            SyncTimers::Synced {
                refresh_secs,
                expire_secs,
            } => {
                rt.last_sync = Some(now);
                rt.next_attempt = now + Duration::from_secs(u64::from(refresh_secs));
                rt.expires_at = Some(now + Duration::from_secs(u64::from(expire_secs)));
            }
            SyncTimers::Failed { retry_secs } => {
                rt.next_attempt = now + Duration::from_secs(u64::from(retry_secs));
            }
        }
    }

    /// Check one zone in place, as the background loop would.
    #[cfg(test)]
    async fn sync_zone_key(&mut self, key: &str, notified_by: &[IpAddr]) {
        let Some(rt) = self.zones.get(key) else {
            return;
        };
        let spec = rt.spec.clone();
        let timers = sync_zone(&self.catalog, &spec, notified_by, self.transfer_timeout).await;
        self.apply_timers(key, timers);
    }
}

/// SOA RETRY of the zone being served, clamped to the configured bounds, or
/// `min_refresh_secs` while nothing is served yet.
fn retry_secs(catalog: &ZoneCatalog, spec: &SecondaryZoneSpec) -> u32 {
    catalog
        .find_zone(&spec.origin)
        .filter(|zone| zone.origin == spec.origin)
        .map(|zone| {
            zone.soa
                .retry
                .clamp(spec.min_refresh_secs, spec.max_refresh_secs)
        })
        .unwrap_or(spec.min_refresh_secs)
}

/// Check the zone with its primaries and transfer it when it changed. The
/// ones that sent a NOTIFY (`notified_by`) come first and are all asked:
/// the others may not have the change yet (RFC 1996 §3.11). Each transfer
/// from one primary is abandoned after `transfer_timeout`.
async fn sync_zone(
    catalog: &ZoneCatalog,
    spec: &SecondaryZoneSpec,
    notified_by: &[IpAddr],
    transfer_timeout: Duration,
) -> SyncTimers {
    let origin = &spec.origin;
    let notified = |primary: &SocketAddr| notified_by.contains(&primary.ip().to_canonical());
    let mut primaries = spec.primaries.clone();
    primaries.sort_by_key(|primary| !notified(primary));
    let tsig_key = spec.tsig_key.as_ref();
    let min_r = spec.min_refresh_secs;
    let max_r = spec.max_refresh_secs;
    let current_arc: Option<Arc<Zone>> = catalog.find_zone(origin).filter(|z| z.origin == *origin);

    let mut last_err: Option<anyhow::Error> = None;
    let mut unchanged: Option<SoaData> = None;
    for primary in primaries.iter().copied() {
        if unchanged.is_some() && !notified(&primary) {
            break;
        }
        // When we already have a local zone, probe the primary SOA first to
        // avoid unnecessary TCP transfer connections.
        if let Some(ref cur) = current_arc {
            match query_primary_soa(origin, primary, tsig_key).await {
                Ok(remote_soa) if !serial_gt(remote_soa.serial, cur.soa.serial) => {
                    tracing::debug!(
                        zone = %origin,
                        %primary,
                        serial = cur.soa.serial,
                        "Secondary zone is up to date"
                    );
                    unchanged = Some(remote_soa);
                    continue;
                }
                Ok(_) => {}
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
        }

        let pulled = tokio::time::timeout(
            transfer_timeout,
            pull_zone_from_primary(origin, primary, current_arc.as_deref(), tsig_key),
        )
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "transfer of {origin} from {primary} did not finish within {}s",
                transfer_timeout.as_secs()
            ))
        });
        match pulled {
            Ok((maybe_zone, outcome)) => {
                let active_soa = if let Some(new_zone) = maybe_zone {
                    let soa = new_zone.soa.clone();
                    catalog.insert(new_zone);
                    soa
                } else if let Some(ref cur) = current_arc {
                    cur.soa.clone()
                } else {
                    continue;
                };
                let refresh = active_soa.refresh.clamp(min_r, max_r);
                tracing::info!(
                    zone = %origin,
                    %primary,
                    ?outcome,
                    next_refresh_secs = refresh,
                    "Synchronized secondary zone from primary"
                );
                return SyncTimers::Synced {
                    refresh_secs: refresh,
                    expire_secs: active_soa.expire.max(60),
                };
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    if let Some(soa) = unchanged {
        return SyncTimers::Synced {
            refresh_secs: soa.refresh.clamp(min_r, max_r),
            expire_secs: soa.expire.max(60),
        };
    }

    // All primaries failed: schedule retry using SOA retry (clamped) or min_refresh_secs.
    let retry_secs = retry_secs(catalog, spec);
    tracing::warn!(
        zone = %origin,
        retry_secs,
        error = ?last_err,
        "Secondary zone sync failed across all primaries; will retry"
    );
    SyncTimers::Failed { retry_secs }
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
            "$ORIGIN sec-unit.test.\n$TTL 300\n@ IN SOA ns1.sec-unit.test. hostmaster.sec-unit.test. 10 3600 600 86400 120\n@ IN NS ns1.sec-unit.test.\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\nlong IN TXT \"a zone longer than its changes, so that the primary sends them and not the whole zone\"\nold IN A 192.0.2.99\n",
            &origin,
        )
        .unwrap();
        let z2 = parse_zone_str(
            "$ORIGIN sec-unit.test.\n$TTL 300\n@ IN SOA ns1.sec-unit.test. hostmaster.sec-unit.test. 11 3600 600 86400 120\n@ IN NS ns1.sec-unit.test.\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\nlong IN TXT \"a zone longer than its changes, so that the primary sends them and not the whole zone\"\nv2 IN A 192.0.2.202\n",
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

    /// RFC 2181 §5.2: a primary that sends one RRset with different TTLs does
    /// not lose the zone; every record gets the lowest.
    #[test]
    fn rfc2181_transferred_rrset_with_different_ttls_gets_the_lowest() {
        let origin = DnsName::from_str("ttl.test").unwrap();
        let soa = crate::protocol::rdata::SoaData {
            mname: origin.clone(),
            rname: origin.clone(),
            serial: 1,
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 1,
        };
        for ttls in [[300, 60, 900], [60, 300, 900], [900, 300, 60]] {
            let mut zone = Zone::new(origin.clone(), soa.clone(), 300);
            for (last, ttl) in (1u8..).zip(ttls) {
                let record = ResourceRecord {
                    name: origin.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl,
                    rdata: RData::A([192, 0, 2, last].into()),
                };
                add_transferred(&mut zone, record).unwrap();
            }
            let rrset = zone.lookup(&origin, RecordType::A).unwrap();
            assert_eq!(rrset.ttl, 60);
            assert_eq!(rrset.records.len(), 3);
            assert!(rrset.records.iter().all(|record| record.ttl == 60));
        }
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

    fn soa(serial: u32) -> ResourceRecord {
        let name = |text: &str| DnsName::from_str(text).unwrap();
        ResourceRecord {
            name: name("xfr-in.test."),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::SOA(SoaData {
                mname: name("ns1.xfr-in.test."),
                rname: name("admin.xfr-in.test."),
                serial,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        }
    }

    fn a(owner: &str, last: u8) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str(&format!("{owner}.xfr-in.test.")).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A([192, 0, 2, last].into()),
        }
    }

    /// Serve every TCP connection with the messages of `script`, one per item;
    /// the first message has the ID of the request, and so do the others.
    async fn scripted_primary(script: Vec<Vec<ResourceRecord>>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let request = read_tcp_frame(&mut stream).await.unwrap().unwrap();
                for answers in &script {
                    let mut reply = Message::decode(&request).unwrap();
                    reply.header.qr = true;
                    reply.authority.clear();
                    reply.answers = answers.clone();
                    if write_tcp_frame(&mut stream, &reply.encode()).await.is_err() {
                        break;
                    }
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn transfers_accept_one_record_per_message_and_ignore_duplicates() {
        let origin = DnsName::from_str("xfr-in.test.").unwrap();
        let single = |records: &[ResourceRecord]| -> Vec<Vec<ResourceRecord>> {
            records.iter().map(|rr| vec![rr.clone()]).collect()
        };
        let addresses = |zone: &Zone, owner: &str| {
            zone.lookup(&a(owner, 0).name, RecordType::A)
                .map_or(0, |rrset| rrset.records.len())
        };

        // The records of an RRset need not be together (RFC 5936 §2.2).
        let axfr = single(&[soa(1), a("w", 1), a("x", 1), a("w", 2), a("w", 1), soa(1)]);
        let primary = scripted_primary(axfr).await;
        let (zone, outcome) = run_tcp_transfer(&origin, primary, None, None)
            .await
            .unwrap();
        let zone = zone.unwrap();
        assert_eq!(
            outcome,
            SecondarySyncOutcome::TransferredAxfr {
                serial: 1,
                records: 3
            }
        );
        assert_eq!((addresses(&zone, "w"), addresses(&zone, "x")), (2, 1));

        // The last new SOA of an IXFR is not its closing SOA, even alone at
        // the end of a message.
        let ixfr = single(&[
            soa(3),
            soa(1),
            a("x", 1),
            soa(2),
            a("y", 1),
            a("w", 2),
            soa(2),
            a("y", 1),
            soa(3),
            a("z", 1),
            soa(3),
        ]);
        let primary = scripted_primary(ixfr).await;
        let (zone, outcome) = run_tcp_transfer(&origin, primary, Some(&zone), None)
            .await
            .unwrap();
        let zone = zone.unwrap();
        assert_eq!(
            outcome,
            SecondarySyncOutcome::TransferredIxfr {
                old_serial: 1,
                new_serial: 3,
                deleted: 2,
                added: 2
            }
        );
        let counts = ["w", "x", "y", "z"].map(|owner| addresses(&zone, owner));
        assert_eq!(counts, [2, 0, 0, 1]);

        for (script, reason) in [
            (vec![vec![soa(1), a("w", 1)]], "ended before"),
            (vec![vec![soa(1), soa(1), a("w", 1)]], "after its closing"),
            (
                vec![vec![soa(2), a("w", 1), soa(1), a("w", 2), soa(2)]],
                "inside zone",
            ),
            (vec![vec![a("w", 1), soa(1)]], "did not start"),
        ] {
            let primary = scripted_primary(script).await;
            let error = run_tcp_transfer(&origin, primary, None, None)
                .await
                .unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    /// RFC 7766 §7: the ID alone does not make a response the right one.
    #[tokio::test]
    async fn a_response_to_another_question_is_refused() {
        let origin = DnsName::from_str("xfr-in.test.").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary = listener.local_addr().unwrap();
        let (questions, mut next) = tokio::sync::mpsc::unbounded_channel::<Vec<Question>>();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let request = read_tcp_frame(&mut stream).await.unwrap().unwrap();
                let mut reply = Message::decode(&request).unwrap();
                reply.header.qr = true;
                reply.questions = next.recv().await.unwrap();
                reply.header.qd_count = reply.questions.len() as u16;
                let transfer =
                    Message::decode(&request).unwrap().questions[0].qtype != RecordType::SOA;
                reply.answers = vec![soa(1); if transfer { 2 } else { 1 }];
                write_tcp_frame(&mut stream, &reply.encode()).await.unwrap();
            }
        });
        let question = |name: &str, qtype| {
            vec![Question {
                name: DnsName::from_str(name).unwrap(),
                qtype,
                qclass: RecordClass::IN,
            }]
        };
        let axfr = RecordType::Unknown(QTYPE_AXFR);
        for (reply, accepted) in [
            (Vec::new(), true),
            (question("XFR-in.test.", axfr), true),
            (question("other.test.", axfr), false),
            (question("xfr-in.test.", RecordType::A), false),
        ] {
            questions.send(reply).unwrap();
            let result = run_tcp_transfer(&origin, primary, None, None).await;
            match result {
                Ok(_) => assert!(accepted),
                Err(error) => {
                    assert!(!accepted, "{error}");
                    assert!(error.to_string().contains("another question"), "{error}");
                }
            }
        }
        for (reply, accepted) in [
            (question("xfr-in.test.", RecordType::SOA), true),
            (question("other.test.", RecordType::SOA), false),
        ] {
            questions.send(reply).unwrap();
            let result = query_primary_soa(&origin, primary, None).await;
            assert_eq!(result.is_ok(), accepted);
        }
    }

    #[tokio::test]
    async fn soa_probe_ignores_packets_that_are_not_the_signed_response() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = primary.local_addr().unwrap();
        let origin = DnsName::from_str("xfr-in.test.").unwrap();
        let name = DnsName::from_str("probe-key.test.").unwrap();
        let key = TsigKey::new(name, TsigAlgorithm::HmacSha256, vec![3; 32]).unwrap();
        let mut ring = TsigKeyRing::new();
        ring.insert(key.clone());
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = primary.recv_from(&mut buf).await.unwrap();
            let request = crate::protocol::tsig::extract_tsig(&buf[..len])
                .unwrap()
                .unwrap();
            let verified = crate::protocol::tsig::verify_request(&request, &ring).unwrap();
            let mut reply = Message::decode(&request.unsigned_message).unwrap();
            reply.header.qr = true;
            reply.answers = vec![soa(9)];
            let forged = reply.encode();
            primary.send_to(&forged, peer).await.unwrap();
            reply.answers = vec![soa(5)];
            let mut signed = reply.encode();
            crate::protocol::tsig::TsigResponseSigner::from_verified(&verified)
                .sign_next(&mut signed)
                .unwrap();
            let mut wrong_id = signed.clone();
            wrong_id[0] ^= 1;
            primary.send_to(&wrong_id, peer).await.unwrap();
            primary.send_to(&signed, peer).await.unwrap();
        });
        let found = query_primary_soa(&origin, addr, Some(&key)).await.unwrap();
        assert_eq!(found.serial, 5);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_notify_asks_the_primary_that_sent_it_first() {
        // Two primaries on two addresses; each counts the SOA queries it gets.
        let origin = DnsName::from_str("xfr-in.test.").unwrap();
        let mut primaries = Vec::new();
        let mut counters = Vec::new();
        for ip in ["127.0.0.1:0", "127.0.0.2:0"] {
            let socket = UdpSocket::bind(ip).await.unwrap();
            primaries.push(socket.local_addr().unwrap());
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            counters.push(count.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut reply = Message::decode(&buf[..len]).unwrap();
                    reply.header.qr = true;
                    reply.answers = vec![soa(1)];
                    let _ = socket.send_to(&reply.encode(), peer).await;
                }
            });
        }
        let catalog = ZoneCatalog::new();
        let RData::SOA(data) = soa(1).rdata else {
            unreachable!()
        };
        catalog.insert(Zone::new(origin.clone(), data, 300));
        let spec = SecondaryZoneSpec {
            origin: origin.clone(),
            primaries: primaries.clone(),
            tsig_key: None,
            allow_update_forwarding: RecursionAcl::from_cidrs(&[]),
            min_refresh_secs: 60,
            max_refresh_secs: 3600,
        };
        let (mut manager, _tx) = SecondaryManager::new(catalog, vec![spec]);
        let mut asked = async |sources: &[IpAddr]| {
            for count in &counters {
                count.store(0, std::sync::atomic::Ordering::SeqCst);
            }
            manager.sync_zone_key("xfr-in.test.", sources).await;
            [0, 1].map(|i: usize| counters[i].load(std::sync::atomic::Ordering::SeqCst))
        };
        let (first, second) = (primaries[0].ip(), primaries[1].ip());
        assert_eq!(asked(&[]).await, [1, 0]);
        assert_eq!(asked(&[second]).await, [0, 1]);
        assert_eq!(asked(&[second, first]).await, [1, 1]);
        assert_eq!(asked(&["192.0.2.9".parse().unwrap()]).await, [1, 0]);
    }

    #[test]
    fn queued_notifies_for_one_zone_become_one_check() {
        let wakeup = |zone: &str, source: Option<&str>| SecondaryWakeup {
            origin: DnsName::from_str(zone).unwrap(),
            source: source.map(|ip| ip.parse().unwrap()),
        };
        let groups = group_wakeups(vec![
            wakeup("one.test.", Some("192.0.2.1")),
            wakeup("two.test.", None),
            wakeup("ONE.test.", Some("::ffff:192.0.2.1")),
            wakeup("one.test.", Some("192.0.2.2")),
        ]);
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(
            groups,
            [
                ("one.test.".into(), vec![ip("192.0.2.1"), ip("192.0.2.2")]),
                ("two.test.".into(), vec![]),
            ]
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

    fn soa_data(origin: &str, serial: u32) -> SoaData {
        SoaData {
            mname: DnsName::from_str(&format!("ns1.{origin}")).unwrap(),
            rname: DnsName::from_str(&format!("admin.{origin}")).unwrap(),
            serial,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }
    }

    /// Answer every SOA query on `socket` with `serial` for `origin`, counting them.
    fn answer_soa(
        socket: UdpSocket,
        origin: &'static str,
        serial: u32,
    ) -> Arc<std::sync::atomic::AtomicUsize> {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = count.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut reply = Message::decode(&buf[..len]).unwrap();
                reply.header.qr = true;
                reply.answers = vec![ResourceRecord {
                    name: DnsName::from_str(origin).unwrap(),
                    rtype: RecordType::SOA,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::SOA(soa_data(origin, serial)),
                }];
                let _ = socket.send_to(&reply.encode(), peer).await;
            }
        });
        count
    }

    fn spec_for(origin: &str, primary: SocketAddr, refresh_secs: u32) -> SecondaryZoneSpec {
        SecondaryZoneSpec {
            origin: DnsName::from_str(origin).unwrap(),
            primaries: vec![primary],
            tsig_key: None,
            allow_update_forwarding: RecursionAcl::from_cidrs(&[]),
            min_refresh_secs: refresh_secs,
            max_refresh_secs: refresh_secs,
        }
    }

    #[tokio::test]
    async fn a_slow_primary_does_not_hold_back_the_other_zones() {
        // The primary of slow.test. announces a newer serial, then accepts the
        // transfer and never answers it: each read waits for the I/O timeout.
        let slow_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_udp.local_addr().unwrap();
        let slow_tcp = TcpListener::bind(slow_addr).await.unwrap();
        let _slow_soa = answer_soa(slow_udp, "slow.test.", 2);
        let (accepted_tx, mut accepted_rx) = mpsc::channel::<()>(4);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = slow_tcp.accept().await {
                held.push(stream);
                let _ = accepted_tx.try_send(());
            }
        });
        // fast.test. is current and is checked every second.
        let fast_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast_udp.local_addr().unwrap();
        let fast_checks = answer_soa(fast_udp, "fast.test.", 1);

        let catalog = ZoneCatalog::new();
        for origin in ["slow.test.", "fast.test."] {
            catalog.insert(Zone::new(
                DnsName::from_str(origin).unwrap(),
                soa_data(origin, 1),
                300,
            ));
        }
        let (manager, _tx) = SecondaryManager::new(
            catalog,
            vec![
                spec_for("slow.test.", slow_addr, 3600),
                spec_for("fast.test.", fast_addr, 1),
            ],
        );
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = manager.spawn(shutdown_rx);

        tokio::time::timeout(Duration::from_secs(5), accepted_rx.recv())
            .await
            .expect("the slow primary receives the transfer request")
            .unwrap();
        // While that transfer waits, the other zone keeps its schedule.
        fast_checks.store(0, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let checks = fast_checks.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            checks >= 2,
            "fast.test. was checked {checks} times while slow.test. was transferring"
        );

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("the manager stops at shutdown without waiting for the transfer")
            .unwrap();
    }

    #[tokio::test]
    async fn a_transfer_that_never_finishes_is_abandoned_at_the_deadline() {
        // Every message arrives well within the per-message I/O timeout, but
        // the transfer never sends its closing SOA.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let request = read_tcp_frame(&mut stream).await.unwrap().unwrap();
                    let mut opening = Message::decode(&request).unwrap();
                    opening.header.qr = true;
                    opening.authority.clear();
                    opening.answers = vec![soa(2)];
                    if write_tcp_frame(&mut stream, &opening.encode())
                        .await
                        .is_err()
                    {
                        return;
                    }
                    for host in 0u8.. {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let mut reply = Message::decode(&request).unwrap();
                        reply.header.qr = true;
                        reply.authority.clear();
                        reply.answers = vec![a(&format!("h{host}"), host)];
                        if write_tcp_frame(&mut stream, &reply.encode()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let catalog = ZoneCatalog::new();
        let spec = spec_for("xfr-in.test.", primary, 60);

        let timers = tokio::time::timeout(
            Duration::from_secs(10),
            sync_zone(&catalog, &spec, &[], Duration::from_secs(1)),
        )
        .await
        .expect("the transfer is abandoned at its deadline");
        assert_eq!(timers, SyncTimers::Failed { retry_secs: 60 });
        assert!(catalog.find_zone(&spec.origin).is_none());
    }
}
