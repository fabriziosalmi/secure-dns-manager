//! Authoritative zone transfers and notifications:
//! - RFC 5936 AXFR (multi-message TCP/DoT streaming with SOA framing)
//! - RFC 1995 IXFR (incremental delta journal + automatic AXFR fallback + UDP single-SOA hint)
//! - RFC 1996 NOTIFY (inbound authenticated NOTIFY handling + outbound NOTIFY sender)
//! - RFC 8945 TSIG request verification and chained multi-message response signing.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use parking_lot::Mutex;

use crate::auth::engine::AuthEngine;
use crate::auth::zone::Zone;
use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use crate::protocol::tsig::{
    TsigError, TsigKey, TsigKeyRing, TsigResponseSigner, VerifiedTsig, append_tsig_error_response,
    extract_tsig, verify_request,
};
use crate::security::acl::RecursionAcl;

/// QTYPE code for IXFR (RFC 1995).
pub const QTYPE_IXFR: u16 = 251;

/// QTYPE code for AXFR (RFC 5936).
pub const QTYPE_AXFR: u16 = 252;

/// Target maximum wire size per AXFR/IXFR TCP message before adding optional TSIG RR.
/// Leaves >5 KiB headroom below the 65,535-byte RFC 7766 TCP frame ceiling.
const MAX_TRANSFER_CHUNK_BYTES: usize = 60_000;

/// Maximum incremental deltas retained per zone origin in [`ZoneJournal`].
const MAX_DELTAS_PER_ZONE: usize = 32;

/// Maximum distinct zones tracked in [`ZoneJournal`].
const MAX_JOURNALED_ZONES: usize = 4_096;

/// RFC 1982 serial number arithmetic: returns `true` iff `a > b` modulo 2^32.
#[inline]
pub fn serial_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

/// RFC 1982 serial number arithmetic: returns `true` iff `a >= b` modulo 2^32.
#[inline]
pub fn serial_ge(a: u32, b: u32) -> bool {
    a == b || serial_gt(a, b)
}

/// Single serial transition stored for RFC 1995 IXFR responses.
#[derive(Debug, Clone)]
pub struct ZoneDelta {
    pub from_serial: u32,
    pub to_serial: u32,
    pub old_soa: ResourceRecord,
    pub new_soa: ResourceRecord,
    pub deleted: Vec<ResourceRecord>,
    pub added: Vec<ResourceRecord>,
}

/// Bounded IXFR delta journal shared by [`crate::auth::ZoneCatalog`].
/// Optionally persisted to disk so IXFR history survives restarts.
#[derive(Debug, Default)]
pub struct ZoneJournal {
    zones: Mutex<HashMap<String, VecDeque<ZoneDelta>>>,
    persist_path: Mutex<Option<std::path::PathBuf>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedJournal {
    version: u32,
    zones: HashMap<String, Vec<PersistedDelta>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedDelta {
    from_serial: u32,
    to_serial: u32,
    old_soa_b64: String,
    new_soa_b64: String,
    deleted_b64: Vec<String>,
    added_b64: Vec<String>,
}

fn encode_rr_b64(rr: &ResourceRecord) -> String {
    use base64::Engine;
    let mut wire = Vec::with_capacity(64);
    rr.name.encode(&mut wire);
    wire.extend_from_slice(&u16::from(rr.rtype).to_be_bytes());
    wire.extend_from_slice(&u16::from(rr.rclass).to_be_bytes());
    wire.extend_from_slice(&rr.ttl.to_be_bytes());
    let mut rdata = Vec::new();
    rr.rdata.encode(&mut rdata);
    wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    wire.extend_from_slice(&rdata);
    base64::engine::general_purpose::STANDARD.encode(wire)
}

fn decode_rr_b64(s: &str) -> anyhow::Result<ResourceRecord> {
    use base64::Engine;
    let wire = base64::engine::general_purpose::STANDARD.decode(s)?;
    let (rr, _) = ResourceRecord::decode(&wire, 0)?;
    Ok(rr)
}

impl ZoneJournal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable atomic on-disk persistence of IXFR deltas at `path`.
    pub fn set_persistence_path(&self, path: std::path::PathBuf) {
        *self.persist_path.lock() = Some(path);
    }

    /// Load persisted IXFR deltas from `path` if the file exists.
    pub fn load_from_file(&self, path: &std::path::Path) -> anyhow::Result<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let raw = std::fs::read_to_string(path)?;
        let persisted: PersistedJournal = serde_json::from_str(&raw)?;
        if persisted.version != 1 {
            anyhow::bail!("unsupported IXFR journal version {}", persisted.version);
        }
        let mut guard = self.zones.lock();
        let mut loaded = 0usize;
        for (zone, deltas) in persisted.zones {
            if guard.len() >= MAX_JOURNALED_ZONES && !guard.contains_key(&zone) {
                break;
            }
            let queue = guard.entry(zone).or_default();
            for pd in deltas.into_iter().take(MAX_DELTAS_PER_ZONE) {
                let delta = ZoneDelta {
                    from_serial: pd.from_serial,
                    to_serial: pd.to_serial,
                    old_soa: decode_rr_b64(&pd.old_soa_b64)?,
                    new_soa: decode_rr_b64(&pd.new_soa_b64)?,
                    deleted: pd
                        .deleted_b64
                        .iter()
                        .map(|s| decode_rr_b64(s))
                        .collect::<anyhow::Result<Vec<_>>>()?,
                    added: pd
                        .added_b64
                        .iter()
                        .map(|s| decode_rr_b64(s))
                        .collect::<anyhow::Result<Vec<_>>>()?,
                };
                if queue.len() >= MAX_DELTAS_PER_ZONE {
                    queue.pop_front();
                }
                queue.push_back(delta);
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    /// Atomically persist all journaled IXFR deltas to `path` (mode `0600`).
    pub fn save_to_file(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let persisted = {
            let guard = self.zones.lock();
            let mut zones = HashMap::with_capacity(guard.len());
            for (zone, queue) in guard.iter() {
                let deltas = queue
                    .iter()
                    .map(|d| PersistedDelta {
                        from_serial: d.from_serial,
                        to_serial: d.to_serial,
                        old_soa_b64: encode_rr_b64(&d.old_soa),
                        new_soa_b64: encode_rr_b64(&d.new_soa),
                        deleted_b64: d.deleted.iter().map(encode_rr_b64).collect(),
                        added_b64: d.added.iter().map(encode_rr_b64).collect(),
                    })
                    .collect();
                zones.insert(zone.clone(), deltas);
            }
            PersistedJournal { version: 1, zones }
        };
        let json = serde_json::to_vec(&persisted)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Record a serial transition from `old` to `new` when `new.soa.serial > old.soa.serial`
    /// in RFC 1982 serial arithmetic.
    pub fn record_transition(&self, old: &Zone, new: &Zone) {
        if !serial_gt(new.soa.serial, old.soa.serial) {
            return;
        }
        let old_rrs = zone_non_soa_records_sorted(old);
        let new_rrs = zone_non_soa_records_sorted(new);

        let old_keys: HashMap<Vec<u8>, ResourceRecord> = old_rrs
            .into_iter()
            .map(|rr| (canonical_rr_wire(&rr), rr))
            .collect();
        let new_keys: HashMap<Vec<u8>, ResourceRecord> = new_rrs
            .into_iter()
            .map(|rr| (canonical_rr_wire(&rr), rr))
            .collect();

        let mut deleted: Vec<ResourceRecord> = old_keys
            .iter()
            .filter(|(k, _)| !new_keys.contains_key(*k))
            .map(|(_, rr)| rr.clone())
            .collect();
        let mut added: Vec<ResourceRecord> = new_keys
            .iter()
            .filter(|(k, _)| !old_keys.contains_key(*k))
            .map(|(_, rr)| rr.clone())
            .collect();

        sort_records_canonically(&mut deleted);
        sort_records_canonically(&mut added);

        let delta = ZoneDelta {
            from_serial: old.soa.serial,
            to_serial: new.soa.serial,
            old_soa: zone_soa_record(old),
            new_soa: zone_soa_record(new),
            deleted,
            added,
        };

        let key = new.origin.to_dotted().to_ascii_lowercase();
        let mut guard = self.zones.lock();
        if !guard.contains_key(&key) && guard.len() >= MAX_JOURNALED_ZONES {
            return;
        }
        let queue = guard.entry(key).or_default();
        if queue.len() >= MAX_DELTAS_PER_ZONE {
            queue.pop_front();
        }
        queue.push_back(delta);
        drop(guard);
        if let Some(path) = self.persist_path.lock().clone()
            && let Err(e) = self.save_to_file(&path)
        {
            tracing::warn!(path = %path.display(), error = %e, "Failed to persist IXFR journal");
        }
    }

    /// Return the contiguous sequence of deltas bridging `from_serial` to `to_serial`,
    /// or `None` if history is incomplete (caller falls back to full AXFR per RFC 1995 §2).
    pub fn deltas_since(
        &self,
        origin: &DnsName,
        from_serial: u32,
        to_serial: u32,
    ) -> Option<Vec<ZoneDelta>> {
        let key = origin.to_dotted().to_ascii_lowercase();
        let guard = self.zones.lock();
        let queue = guard.get(&key)?;
        let start_idx = queue.iter().position(|d| d.from_serial == from_serial)?;
        let mut result = Vec::with_capacity(queue.len().saturating_sub(start_idx));
        let mut expected_from = from_serial;
        for delta in queue.iter().skip(start_idx) {
            if delta.from_serial != expected_from {
                return None;
            }
            result.push(delta.clone());
            expected_from = delta.to_serial;
            if expected_from == to_serial {
                return Some(result);
            }
        }
        None
    }

    /// Return `(entry_count, oldest_from_serial, newest_to_serial)` for `origin`.
    pub fn summary(&self, origin: &DnsName) -> (usize, Option<u32>, Option<u32>) {
        let key = origin.to_dotted().to_ascii_lowercase();
        let guard = self.zones.lock();
        let Some(queue) = guard.get(&key) else {
            return (0, None, None);
        };
        let oldest = queue.front().map(|d| d.from_serial);
        let newest = queue.back().map(|d| d.to_serial);
        (queue.len(), oldest, newest)
    }
}

/// Access control and notification rule for global or per-zone transfers.
#[derive(Clone)]
pub struct ZoneTransferRule {
    pub allow_transfer: RecursionAcl,
    pub allow_notify: RecursionAcl,
    pub allow_update: RecursionAcl,
    pub also_notify: Vec<SocketAddr>,
    pub allowed_tsig_keys: Vec<String>,
    pub require_tsig: bool,
    pub notify_tsig_key: Option<String>,
}

impl Default for ZoneTransferRule {
    fn default() -> Self {
        Self {
            allow_transfer: RecursionAcl::from_cidrs(&[]),
            allow_notify: RecursionAcl::from_cidrs(&[]),
            allow_update: RecursionAcl::from_cidrs(&[]),
            also_notify: Vec::new(),
            allowed_tsig_keys: Vec::new(),
            require_tsig: false,
            notify_tsig_key: None,
        }
    }
}

impl ZoneTransferRule {
    pub(super) fn key_allowed(&self, key: Option<&TsigKey>) -> bool {
        if self.require_tsig || !self.allowed_tsig_keys.is_empty() {
            let Some(k) = key else {
                return false;
            };
            // Fail closed: require_tsig without an explicit allowed_tsig_keys list
            // never grants access to arbitrary keys in the shared keyring.
            if self.allowed_tsig_keys.is_empty() {
                return false;
            }
            let kid = k.canonical_key_id();
            return self.allowed_tsig_keys.iter().any(|allowed| allowed == &kid);
        }
        true
    }

    fn authorizes_transfer(&self, client_ip: IpAddr, key: Option<&TsigKey>) -> bool {
        // Fail closed per capability: AXFR/IXFR requires an explicit matching allow_transfer ACL.
        if !self.allow_transfer.is_configured() || !self.allow_transfer.is_allowed(client_ip) {
            return false;
        }
        self.key_allowed(key)
    }

    fn authorizes_notify(&self, client_ip: IpAddr, key: Option<&TsigKey>) -> bool {
        // Fail closed per capability: inbound NOTIFY requires an explicit matching allow_notify ACL.
        if !self.allow_notify.is_configured() || !self.allow_notify.is_allowed(client_ip) {
            return false;
        }
        self.key_allowed(key)
    }

    pub(crate) fn authorizes_update(&self, client_ip: IpAddr, key: Option<&TsigKey>) -> bool {
        // Fail closed per capability: RFC 2136 UPDATE requires an explicit matching allow_update ACL.
        if !self.allow_update.is_configured() || !self.allow_update.is_allowed(client_ip) {
            return false;
        }
        self.key_allowed(key)
    }
}

/// Called with the zone of every accepted NOTIFY and the address that sent it.
type NotifyCallback = Arc<dyn Fn(&DnsName, IpAddr) + Send + Sync>;

/// Process-wide zone transfer (AXFR/IXFR), NOTIFY, and TSIG policy.
///
/// Disabled (fail-closed) by default so unconfigured deployments reject
/// AXFR/IXFR/NOTIFY with `NOTIMP`.
#[derive(Clone, Default)]
pub struct TransferPolicy {
    enabled: bool,
    keyring: TsigKeyRing,
    global: ZoneTransferRule,
    zones: HashMap<String, ZoneTransferRule>,
    on_notify: Option<NotifyCallback>,
}

impl TransferPolicy {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn new(
        enabled: bool,
        keyring: TsigKeyRing,
        global: ZoneTransferRule,
        zones: HashMap<String, ZoneTransferRule>,
    ) -> Self {
        Self {
            enabled,
            keyring,
            global,
            zones,
            on_notify: None,
        }
    }

    pub fn with_on_notify(mut self, callback: NotifyCallback) -> Self {
        self.on_notify = Some(callback);
        self
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn keyring(&self) -> &TsigKeyRing {
        &self.keyring
    }

    pub fn rule_for(&self, origin: &DnsName) -> &ZoneTransferRule {
        let key = origin.to_dotted().to_ascii_lowercase();
        self.zones.get(&key).unwrap_or(&self.global)
    }

    pub fn notify_targets_for(&self, origin: &DnsName) -> (Vec<SocketAddr>, Option<TsigKey>) {
        let rule = self.rule_for(origin);
        let key = rule
            .notify_tsig_key
            .as_deref()
            .and_then(|name| DnsName::from_str(name).ok())
            .and_then(|dns_name| self.keyring.get(&dns_name).cloned());
        (rule.also_notify.clone(), key)
    }
}

/// Build the zone's apex SOA [`ResourceRecord`].
pub fn zone_soa_record(zone: &Zone) -> ResourceRecord {
    ResourceRecord {
        name: zone.origin.clone(),
        rtype: RecordType::SOA,
        rclass: zone.rclass,
        ttl: zone.soa_ttl,
        rdata: RData::SOA(zone.soa.clone()),
    }
}

fn canonical_rr_wire(rr: &ResourceRecord) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    rr.name.encode_canonical(&mut buf);
    buf.extend_from_slice(&u16::from(rr.rtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(rr.rclass).to_be_bytes());
    buf.extend_from_slice(&rr.ttl.to_be_bytes());
    let mut rdata = Vec::new();
    rr.rdata.encode(&mut rdata);
    buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    buf.extend_from_slice(&rdata);
    buf
}

fn sort_records_canonically(records: &mut [ResourceRecord]) {
    records.sort_by_cached_key(|rr| {
        let name_key: Vec<Vec<u8>> = rr
            .name
            .wire_labels()
            .iter()
            .rev()
            .map(|l| l.to_ascii_lowercase())
            .collect();
        (name_key, u16::from(rr.rtype), canonical_rr_wire(rr))
    });
}

/// Collect all non-SOA resource records in `zone` in deterministic canonical order.
pub fn zone_non_soa_records_sorted(zone: &Zone) -> Vec<ResourceRecord> {
    let mut records = Vec::new();
    for rrset in zone.rrsets.values() {
        if rrset.rtype == RecordType::SOA {
            continue;
        }
        records.extend(rrset.records.iter().cloned());
    }
    sort_records_canonically(&mut records);
    records
}

/// AXFR (RFC 5936): opening SOA, every other record, closing SOA.
fn full_zone_records(zone: &Zone) -> Vec<ResourceRecord> {
    let mut records = vec![zone_soa_record(zone)];
    records.extend(zone_non_soa_records_sorted(zone));
    records.push(zone_soa_record(zone));
    records
}

/// IXFR (RFC 1995 §4): the difference sequences between two current SOAs.
fn incremental_records(deltas: Vec<ZoneDelta>, soa: &ResourceRecord) -> Vec<ResourceRecord> {
    let mut records = vec![soa.clone()];
    for delta in deltas {
        records.push(delta.old_soa);
        records.extend(delta.deleted);
        records.push(delta.new_soa);
        records.extend(delta.added);
    }
    records.push(soa.clone());
    records
}

/// Whether an incremental transfer takes more octets than the full zone.
fn is_longer_than_zone(incremental: &[ResourceRecord], zone: &Zone) -> bool {
    let size = |rr: &ResourceRecord| canonical_rr_wire(rr).len();
    // Both have the opening and the closing SOA.
    let mut remaining: usize = incremental.iter().map(size).sum();
    remaining = remaining.saturating_sub(2 * size(&zone_soa_record(zone)));
    for rr in zone.rrsets.values().flat_map(|rrset| &rrset.records) {
        if rr.rtype == RecordType::SOA {
            continue;
        }
        remaining = remaining.saturating_sub(size(rr));
        if remaining == 0 {
            return false;
        }
    }
    remaining > 0
}

pub(crate) fn is_transfer_or_notify(wire: &[u8]) -> Option<(Opcode, u16)> {
    let header = Header::decode(wire).ok()?;
    if header.qr {
        return None;
    }
    if header.opcode == Opcode::Notify {
        return Some((Opcode::Notify, 0));
    }
    if header.opcode != Opcode::Query || header.qd_count == 0 {
        return None;
    }
    let (_, consumed) = DnsName::decode(wire, HEADER_SIZE).ok()?;
    let qtype_pos = HEADER_SIZE + consumed;
    if qtype_pos + 2 > wire.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([wire[qtype_pos], wire[qtype_pos + 1]]);
    if matches!(qtype, QTYPE_IXFR | QTYPE_AXFR) {
        return Some((Opcode::Query, qtype));
    }
    None
}

fn is_transfer_type(qtype: RecordType) -> bool {
    matches!(u16::from(qtype), QTYPE_IXFR | QTYPE_AXFR)
}

fn build_error_frame(
    req_header: &Header,
    question: Option<&Question>,
    rcode: Rcode,
    aa: bool,
) -> Vec<u8> {
    // A reply copies the CD bit of an ordinary query (RFC 4035 §3.2.2); the bit
    // must be zero in a transfer (RFC 5936 §2.2.1) and has no use in a NOTIFY.
    let cd = req_header.cd
        && req_header.opcode == Opcode::Query
        && !question.is_some_and(|q| is_transfer_type(q.qtype));
    let questions = question.cloned().into_iter().collect::<Vec<_>>();
    Message {
        header: Header {
            id: req_header.id,
            qr: true,
            opcode: req_header.opcode,
            aa,
            tc: false,
            rd: req_header.rd,
            ra: false,
            ad: false,
            cd,
            rcode,
            qd_count: questions.len() as u16,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions,
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
    .encode()
}

/// Add the OPT of the reply, before any TSIG.
pub(super) fn with_opt(mut reply: Vec<u8>, opt: Option<&EdnsOpt>) -> Vec<u8> {
    if let Some(opt) = opt {
        crate::listener::append_opt_and_bump_ar(&mut reply, opt);
    }
    reply
}

/// The reply to a verified request that its OPT stops: header, question and
/// OPT (RFC 6891 §7).
pub(super) fn bad_edns_reply(
    header: &Header,
    bad: &crate::listener::BadEdns,
    verified: Option<&VerifiedTsig>,
) -> Vec<u8> {
    let reply = with_opt(
        build_error_frame(header, bad.question.as_ref(), bad.rcode, false),
        Some(&bad.opt),
    );
    match verified {
        Some(verified) => sign_reply(reply, verified, usize::from(u16::MAX)),
        None => reply,
    }
}

/// RFC 5936 §2.2.5: the OPT goes in the first message.
fn encode_chunked_transfer_messages(
    req_header: &Header,
    question: &Question,
    records: Vec<ResourceRecord>,
    opt: Option<&EdnsOpt>,
    verified_tsig: Option<&VerifiedTsig>,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut current_answers: Vec<ResourceRecord> = Vec::with_capacity(records.len().min(512));
    let opt_size = with_opt(vec![0; HEADER_SIZE], opt).len() - HEADER_SIZE;
    let mut current_size = HEADER_SIZE + 64 + opt_size;
    let mut signer = verified_tsig.map(TsigResponseSigner::from_verified);

    let flush = |answers: &mut Vec<ResourceRecord>,
                 frames: &mut Vec<Vec<u8>>,
                 signer: &mut Option<TsigResponseSigner>|
     -> anyhow::Result<()> {
        if answers.is_empty() {
            return Ok(());
        }
        let is_first = frames.is_empty();
        let questions = if is_first {
            vec![question.clone()]
        } else {
            Vec::new()
        };
        let an_count = u16::try_from(answers.len())?;
        let msg = Message {
            header: Header {
                id: req_header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: req_header.rd,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: questions.len() as u16,
                an_count,
                ns_count: 0,
                ar_count: 0,
            },
            questions,
            answers: std::mem::take(answers),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: opt.filter(|_| is_first).cloned(),
        };
        let mut wire = msg.try_encode_preserving_case()?;
        if let Some(s) = signer.as_mut() {
            s.sign_next(&mut wire)?;
        }
        frames.push(wire);
        Ok(())
    };

    for rr in records {
        let rr_est = canonical_rr_wire(&rr).len() + 4;
        if !current_answers.is_empty()
            && (current_size + rr_est > MAX_TRANSFER_CHUNK_BYTES
                || current_answers.len() >= u16::MAX as usize)
        {
            flush(&mut current_answers, &mut frames, &mut signer)?;
            current_size = HEADER_SIZE + 16;
        }
        current_size += rr_est;
        current_answers.push(rr);
    }
    flush(&mut current_answers, &mut frames, &mut signer)?;
    Ok(frames)
}

/// Returns `true` when `wire` carries a trailing TSIG RR (or malformed TSIG)
/// that must be verified and response-signed per RFC 8945 §5.2.
pub fn wire_has_tsig(wire: &[u8]) -> bool {
    if wire.len() < HEADER_SIZE || (wire[10] == 0 && wire[11] == 0) {
        return false;
    }
    matches!(extract_tsig(wire), Ok(Some(_)) | Err(_))
}

/// Whether `wire` has a TSIG with a MAC.
pub fn is_signed(wire: &[u8]) -> bool {
    matches!(extract_tsig(wire), Ok(Some(tsig)) if !tsig.record.mac.is_empty())
}

/// Log a request whose TSIG is not valid and build the RFC 8945 §5.2 reply:
/// FORMERR when the TSIG cannot be read, else NOTAUTH with the TSIG error.
/// `unsigned_wire` is the request without its TSIG, when that is known.
pub fn build_tsig_error_reply(
    wire: &[u8],
    unsigned_wire: Option<&[u8]>,
    error: &TsigError,
    keyring: &TsigKeyRing,
    client_ip: Option<IpAddr>,
) -> Vec<u8> {
    let Ok(raw_header) = Header::decode(wire) else {
        return Vec::new();
    };
    tracing::warn!(
        client_ip = client_ip.map(tracing::field::display),
        %error,
        "Rejected a request with an invalid TSIG"
    );
    let opt = client_ip.and_then(|ip| match crate::listener::reply_opt(wire, ip) {
        Ok(opt) => opt,
        // The TSIG error comes first.
        Err(bad) => Some(EdnsOpt {
            extended_rcode: 0,
            ..bad.opt
        }),
    });
    let q = unsigned_wire
        .and_then(|u| Message::decode(u).ok())
        .and_then(|m| m.questions.into_iter().next());
    let rcode = match error {
        TsigError::FormatError(_) => Rcode::FormErr,
        _ => Rcode::NotAuth,
    };
    let resp = build_error_frame(&raw_header, q.as_ref(), rcode, false);
    let mut resp = with_opt(resp, opt.as_ref());
    if let Err(err) = append_tsig_error_response(&mut resp, error, keyring) {
        tracing::error!(error = %err, "failed to add the TSIG error to a reply; dropping it");
        return Vec::new();
    }
    resp
}

/// Sign the reply to a verified request. When it does not fit `limit` octets
/// with its TSIG, the client gets the question alone with TC=1 and NOERROR
/// (RFC 8945 §5.3), plus the OPT that RFC 6891 §6.1.1 requires. An empty reply
/// means that nothing may be sent.
pub fn sign_reply(resp: Vec<u8>, verified: &VerifiedTsig, limit: usize) -> Vec<u8> {
    let sign = |mut wire: Vec<u8>| match TsigResponseSigner::from_verified(verified)
        .sign_next(&mut wire)
    {
        Ok(()) => wire,
        Err(err) => {
            tracing::error!(error = %err, "failed to TSIG-sign a reply; dropping unsigned frame");
            Vec::new()
        }
    };
    let signed = sign(resp);
    if signed.len() <= limit {
        return signed;
    }
    let Ok(Some(original)) = extract_tsig(&signed) else {
        return Vec::new();
    };
    let Ok(mut short) = Message::decode(&original.unsigned_message) else {
        return Vec::new();
    };
    short.header.tc = true;
    short.header.rcode = Rcode::NoError;
    short.answers.clear();
    short.authority.clear();
    short.additional.clear();
    if let Some(opt) = &mut short.edns {
        opt.extended_rcode = 0;
        opt.options
            .retain(|option| option.code == crate::protocol::edns::opt_code::COOKIE);
    }
    let signed = sign(short.encode());
    if signed.len() <= limit {
        return signed;
    }
    // Only names close to 255 octets get here.
    short.questions.clear();
    sign(short.encode())
}

/// Handle a stream (TCP or DoT) AXFR, IXFR, or NOTIFY request when `policy.is_enabled()`.
///
/// Returns `None` if `policy` is disabled or the packet is an ordinary query,
/// allowing the caller to run the normal DNS query path.
pub fn handle_stream_transfer(
    wire: &[u8],
    client_ip: IpAddr,
    auth: Option<&AuthEngine>,
    policy: &TransferPolicy,
) -> Option<Vec<Vec<u8>>> {
    if !policy.is_enabled() {
        return None;
    }
    let (opcode, qtype) = is_transfer_or_notify(wire)?;
    Some(execute_transfer_or_notify(
        wire, client_ip, auth, policy, opcode, qtype, false,
    ))
}

/// Handle a UDP IXFR or NOTIFY request when `policy.is_enabled()`.
///
/// AXFR over UDP is intentionally NOT handled here (returns `None` -> UDP `NOTIMP`
/// per RFC 5936 §4).
pub fn handle_udp_transfer_or_notify(
    wire: &[u8],
    client_ip: IpAddr,
    auth: Option<&AuthEngine>,
    policy: &TransferPolicy,
) -> Option<Vec<u8>> {
    if !policy.is_enabled() {
        return None;
    }
    let (opcode, qtype) = is_transfer_or_notify(wire)?;
    if opcode == Opcode::Query && qtype == QTYPE_AXFR {
        return None;
    }
    let frames = execute_transfer_or_notify(wire, client_ip, auth, policy, opcode, qtype, true);
    frames.into_iter().next()
}

/// Split the TSIG off a request and verify it (RFC 8945 §5.2). Returns the
/// request header, the message without its TSIG and the verified key, or the
/// reply to send instead (see [`build_tsig_error_reply`]).
pub(super) fn verify_request_tsig(
    wire: &[u8],
    policy: &TransferPolicy,
    client_ip: IpAddr,
) -> Result<(Header, Vec<u8>, Option<VerifiedTsig>), Vec<u8>> {
    let raw_header = Header::decode(wire).map_err(|_| Vec::new())?;
    let reject = |unsigned: Option<&[u8]>, error: &TsigError| {
        build_tsig_error_reply(wire, unsigned, error, &policy.keyring, Some(client_ip))
    };
    match extract_tsig(wire) {
        Ok(Some(extracted)) => match verify_request(&extracted, &policy.keyring) {
            Ok(verified) => Ok((raw_header, extracted.unsigned_message, Some(verified))),
            Err(error) => Err(reject(Some(&extracted.unsigned_message), &error)),
        },
        Ok(None) => Ok((raw_header, wire.to_vec(), None)),
        Err(error) => Err(reject(None, &error)),
    }
}

fn execute_transfer_or_notify(
    wire: &[u8],
    client_ip: IpAddr,
    auth: Option<&AuthEngine>,
    policy: &TransferPolicy,
    opcode: Opcode,
    qtype: u16,
    is_udp: bool,
) -> Vec<Vec<u8>> {
    // 1. Extract and cryptographically verify TSIG if present (RFC 8945 §5.2).
    let opt = crate::listener::reply_opt(wire, client_ip);
    let verified = verify_request_tsig(wire, policy, client_ip);
    let (raw_header, unsigned_wire, verified_tsig) = match verified {
        Ok(verified) => verified,
        Err(reply) if reply.is_empty() => return Vec::new(),
        Err(reply) => return vec![reply],
    };

    let opt = match opt {
        Ok(opt) => opt,
        Err(bad) => {
            return vec![bad_edns_reply(&raw_header, &bad, verified_tsig.as_ref())];
        }
    };

    let sign_single = |resp: Vec<u8>, verified: Option<&VerifiedTsig>| -> Vec<Vec<u8>> {
        let resp = with_opt(resp, opt.as_ref());
        match verified {
            Some(v) => vec![sign_reply(resp, v, usize::from(u16::MAX))],
            None => vec![resp],
        }
    };

    // 2. Decode unsigned DNS message and validate question section.
    let msg = match Message::decode(&unsigned_wire) {
        Ok(m) if m.questions.len() == 1 => m,
        _ => {
            return sign_single(
                build_error_frame(&raw_header, None, Rcode::FormErr, false),
                verified_tsig.as_ref(),
            );
        }
    };
    let question = &msg.questions[0];
    let verified_key = verified_tsig.as_ref().map(|v| &v.key);

    // 3. Locate exact authoritative zone (transfers/notify only apply to zone apexes).
    let Some(auth) = auth else {
        return sign_single(
            build_error_frame(&raw_header, Some(question), Rcode::NotAuth, false),
            verified_tsig.as_ref(),
        );
    };
    let zone = auth
        .catalog()
        .find_zone(&question.name)
        .filter(|z| z.origin == question.name && z.rclass == question.qclass);
    // A secondary zone may be notified before its first transfer.
    let awaited = opcode == Opcode::Notify
        && question.qclass == RecordClass::IN
        && auth.catalog().is_secondary(&question.name);
    if zone.is_none() && !awaited {
        return sign_single(
            build_error_frame(&raw_header, Some(question), Rcode::NotAuth, false),
            verified_tsig.as_ref(),
        );
    }
    let origin = zone.as_ref().map_or(&question.name, |z| &z.origin);

    let rule = policy.rule_for(origin);

    // 4. Handle RFC 1996 inbound NOTIFY.
    if opcode == Opcode::Notify {
        if !rule.authorizes_notify(client_ip, verified_key) {
            // RFC 1996 §3.10: log it. The REFUSED ends the retransmissions.
            tracing::warn!(
                zone = %origin,
                %client_ip,
                tsig = verified_key.map(|k| k.canonical_key_id()),
                "Ignored a NOTIFY from a host that is not an allowed primary"
            );
            return sign_single(
                build_error_frame(&raw_header, Some(question), Rcode::Refused, false),
                verified_tsig.as_ref(),
            );
        }
        // RFC 1996 §3.11: a change of the SOA is the only event there is.
        if question.qtype == RecordType::SOA {
            if let Some(cb) = &policy.on_notify {
                cb(origin, client_ip);
            }
            tracing::info!(
                zone = %origin,
                %client_ip,
                tsig = verified_key.map(|k| k.canonical_key_id()),
                "Accepted authenticated RFC 1996 NOTIFY"
            );
        }
        return sign_single(
            build_error_frame(&raw_header, Some(question), Rcode::NoError, true),
            verified_tsig.as_ref(),
        );
    }
    let Some(zone) = zone else {
        return Vec::new();
    };

    // 5. Authorize AXFR / IXFR transfer.
    if !rule.authorizes_transfer(client_ip, verified_key) {
        tracing::warn!(
            zone = %zone.origin,
            %client_ip,
            qtype,
            "Refused unauthorized zone transfer request"
        );
        return sign_single(
            build_error_frame(&raw_header, Some(question), Rcode::Refused, false),
            verified_tsig.as_ref(),
        );
    }

    // 6. Execute IXFR (RFC 1995) or AXFR (RFC 5936).
    let soa_rr = zone_soa_record(&zone);
    let records: Vec<ResourceRecord> = if qtype == QTYPE_IXFR {
        let Some(client_soa) = msg.authority.iter().find_map(|rr| match &rr.rdata {
            RData::SOA(soa) if rr.name == zone.origin => Some(soa),
            _ => None,
        }) else {
            return sign_single(
                build_error_frame(&raw_header, Some(question), Rcode::FormErr, false),
                verified_tsig.as_ref(),
            );
        };

        if serial_ge(client_soa.serial, zone.soa.serial) {
            // Client is already up to date: return single current SOA (RFC 1995 §2).
            vec![soa_rr]
        } else {
            // No contiguous journal, or one longer than the zone itself
            // (RFC 1995 §5): the full zone, as in an AXFR (RFC 1995 §4).
            auth.catalog()
                .journal_deltas(&zone.origin, client_soa.serial, zone.soa.serial)
                .map(|deltas| incremental_records(deltas, &soa_rr))
                .filter(|records| !is_longer_than_zone(records, &zone))
                .unwrap_or_else(|| full_zone_records(&zone))
        }
    } else {
        full_zone_records(&zone)
    };

    let frames = match encode_chunked_transfer_messages(
        &raw_header,
        question,
        records,
        opt.as_ref(),
        verified_tsig.as_ref(),
    ) {
        Ok(f) => f,
        Err(err) => {
            tracing::error!(zone = %zone.origin, error = %err, "Failed to encode zone transfer");
            return sign_single(
                build_error_frame(&raw_header, Some(question), Rcode::ServFail, false),
                verified_tsig.as_ref(),
            );
        }
    };

    // RFC 1995 §4: over UDP, if IXFR response does not fit in a single UDP datagram,
    // send a single-SOA reply signaling the secondary to retry IXFR over TCP.
    if is_udp {
        let udp_budget = crate::listener::effective_udp_response_size(msg.edns.as_ref());
        if frames.len() > 1 || frames.first().is_some_and(|f| f.len() > udp_budget) {
            let single_soa = encode_chunked_transfer_messages(
                &raw_header,
                question,
                vec![zone_soa_record(&zone)],
                opt.as_ref(),
                None,
            )
            .unwrap_or_default();
            return match &verified_tsig {
                Some(v) => single_soa
                    .into_iter()
                    .map(|frame| sign_reply(frame, v, udp_budget))
                    .collect(),
                None => single_soa,
            };
        }
    }

    frames
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{ZoneCatalog, zone_parser};
    use crate::protocol::tsig::{TsigAlgorithm, TsigResponseVerifier, sign_request};
    use std::net::Ipv4Addr;

    fn sample_zone(serial: u32, extra_records: &str) -> Zone {
        let text = format!(
            "$ORIGIN xfr.test.\n@ 3600 IN SOA ns1.xfr.test. hostmaster.xfr.test. {serial} 3600 900 604800 300\n@ 3600 IN NS ns1.xfr.test.\nns1 3600 IN A 198.51.100.1\n{extra_records}"
        );
        zone_parser::parse_zone_str(&text, &DnsName::from_str("xfr.test.").unwrap()).unwrap()
    }

    fn build_query(
        qname: &str,
        qtype: u16,
        opcode: Opcode,
        authority: Vec<ResourceRecord>,
        tsig_key: Option<&TsigKey>,
    ) -> (Vec<u8>, Option<Vec<u8>>) {
        let mut wire = Message {
            header: Header {
                id: 0x3344,
                qr: false,
                opcode,
                aa: opcode == Opcode::Notify,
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
                name: DnsName::from_str(qname).unwrap(),
                qtype: RecordType::from(qtype),
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority,
            additional: Vec::new(),
            edns: None,
        }
        .encode();
        let mac = tsig_key.map(|k| sign_request(&mut wire, k).unwrap());
        (wire, mac)
    }

    #[test]
    fn rfc1982_serial_arithmetic_handles_wraparound() {
        assert!(serial_gt(2, 1));
        assert!(!serial_gt(1, 2));
        assert!(!serial_gt(1, 1));
        assert!(serial_ge(1, 1));
        assert!(serial_gt(0, u32::MAX));
        assert!(!serial_gt(u32::MAX, 0));
    }

    /// RFC 7873 §§5.2.2-5.2.5 and RFC 5936 §2.2.5.
    #[tokio::test]
    async fn replies_to_transfer_notify_and_update_requests_carry_the_cookie() {
        use crate::auth::ddns::{handle_update, test_support};
        use crate::protocol::edns::{EdnsOption, opt_code};

        let catalog = ZoneCatalog::new();
        let many: String = (0..4000)
            .map(|i| format!("a{i} 300 IN A 198.51.100.10\n"))
            .collect();
        catalog.insert(sample_zone(100, &many));
        let key = TsigKey::new(
            DnsName::from_str("sec.xfr.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            vec![0x42u8; 32],
        )
        .unwrap();
        let mut keyring = TsigKeyRing::new();
        keyring.insert(key.clone());
        let local = || RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]);
        let rule = ZoneTransferRule {
            allow_transfer: local(),
            allow_notify: local(),
            allow_update: local(),
            also_notify: Vec::new(),
            allowed_tsig_keys: Vec::new(),
            require_tsig: false,
            notify_tsig_key: None,
        };
        let policy = Arc::new(TransferPolicy::new(true, keyring, rule, HashMap::new()));
        let auth = test_support::with_memory_store(
            AuthEngine::new(catalog.clone()).with_transfer_policy(policy.clone()),
            &catalog,
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (notify, _) = build_query("xfr.test.", 6, Opcode::Notify, vec![], None);
        let (axfr, _) = build_query("xfr.test.", QTYPE_AXFR, Opcode::Query, vec![], None);
        let (ixfr, _) = build_query("xfr.test.", QTYPE_IXFR, Opcode::Query, vec![], None);
        let (missing, _) = build_query("none.test.", QTYPE_AXFR, Opcode::Query, vec![], None);
        let update = test_support::add_a_update(7, "xfr.test.", "new.xfr.test.", [192, 0, 2, 1]);
        for (request, rcode) in [
            (&notify, Rcode::NoError),
            (&axfr, Rcode::NoError),
            (&ixfr, Rcode::FormErr), // no SOA in the request
            (&missing, Rcode::NotAuth),
            (&update, Rcode::NoError),
        ] {
            for (cookie_len, signed) in [(8, false), (8, true), (7, true)] {
                let opt = EdnsOpt {
                    options: vec![EdnsOption {
                        code: opt_code::COOKIE,
                        data: vec![9; cookie_len],
                    }],
                    ..EdnsOpt::default()
                };
                let mut wire = with_opt(request.clone(), Some(&opt));
                let mac = signed.then(|| sign_request(&mut wire, &key).unwrap());
                let frames = match handle_update(
                    &wire,
                    ip,
                    &auth,
                    std::time::Duration::from_secs(5),
                )
                .await
                {
                    Some(reply) => vec![reply],
                    None => handle_stream_transfer(&wire, ip, Some(&auth), &policy).unwrap(),
                };
                let mut verifier = mac.map(|mac| TsigResponseVerifier::new(key.clone(), mac));
                for (index, frame) in frames.iter().enumerate() {
                    if let Some(verifier) = &mut verifier {
                        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
                        verifier.verify_next_at(frame, now).unwrap();
                    }
                    let reply = Message::decode(frame).unwrap();
                    let cookie = reply
                        .edns
                        .as_ref()
                        .and_then(|opt| Some(opt.options.first()?.data.clone()));
                    if cookie_len == 7 {
                        assert_eq!((reply.header.rcode, frames.len()), (Rcode::FormErr, 1));
                        assert!(reply.edns.is_some());
                        continue;
                    }
                    assert_eq!(reply.header.rcode, rcode);
                    if index == 0 {
                        let cookie = cookie.unwrap();
                        assert_eq!((&cookie[..8], cookie.len()), (&[9; 8][..], 24));
                    } else {
                        assert_eq!(cookie, None);
                    }
                }
                if request == &axfr && cookie_len == 8 {
                    assert!(frames.len() > 1);
                }
            }
        }
        // RFC 6891 §§6.1.1, 6.1.3, 7: a request with two OPTs or another EDNS
        // version is not run. The answer is FORMERR or BADVERS, with an OPT.
        let serial = |catalog: &ZoneCatalog| {
            let zone = catalog.find_zone(&DnsName::from_str("xfr.test.").unwrap());
            zone.unwrap().soa.serial
        };
        let before = serial(&catalog);
        for request in [&notify, &axfr, &update] {
            let version_1 = EdnsOpt {
                version: 1,
                dnssec_ok: true,
                ..EdnsOpt::default()
            };
            let other_version = with_opt(request.clone(), Some(&version_1));
            let plain = EdnsOpt::default();
            let two = with_opt(with_opt(request.clone(), Some(&plain)), Some(&plain));
            for (mut wire, rcode) in [(other_version, 16), (two, 1)] {
                for signed in [false, true] {
                    let mac = signed.then(|| sign_request(&mut wire, &key).unwrap());
                    let frames =
                        match handle_update(&wire, ip, &auth, std::time::Duration::from_secs(5))
                            .await
                        {
                            Some(reply) => vec![reply],
                            None => {
                                handle_stream_transfer(&wire, ip, Some(&auth), &policy).unwrap()
                            }
                        };
                    assert_eq!(frames.len(), 1);
                    if let Some(mac) = mac {
                        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
                        TsigResponseVerifier::new(key.clone(), mac)
                            .verify_next_at(&frames[0], now)
                            .unwrap();
                    }
                    let reply = Message::decode(&frames[0]).unwrap();
                    assert_eq!(reply.rcode_value(), rcode);
                    assert_eq!((reply.questions.len(), reply.answers.len()), (1, 0));
                    let opt = reply.edns.unwrap();
                    assert_eq!((opt.version, opt.dnssec_ok), (0, rcode == 16));
                }
            }
        }
        assert_eq!(serial(&catalog), before, "no update was stored");
        // Without an OPT in the request there is none in the reply.
        let reply = handle_stream_transfer(&notify, ip, Some(&auth), &policy).unwrap();
        assert!(Message::decode(&reply[0]).unwrap().edns.is_none());
    }

    #[test]
    fn axfr_ixfr_notify_and_tsig_end_to_end_with_break_tests() {
        let catalog = ZoneCatalog::new();
        // A zone longer than its changes, so that IXFR is worth it.
        let filler: String = (0..20)
            .map(|i| format!("bulk{i} 300 IN A 198.51.100.30\n"))
            .collect();
        for (serial, records) in [
            (100, "a 300 IN A 198.51.100.10\n"),
            (101, "a 300 IN A 198.51.100.10\nb 300 IN A 198.51.100.20\n"),
            (102, "b 300 IN A 198.51.100.20\n"),
        ] {
            catalog.insert(sample_zone(serial, &format!("{records}{filler}")));
        }
        let auth = AuthEngine::new(catalog.clone());

        let key = TsigKey::new(
            DnsName::from_str("sec.xfr.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            vec![0x42u8; 32],
        )
        .unwrap();
        let mut keyring = TsigKeyRing::new();
        keyring.insert(key.clone());

        let notified = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notified_clone = notified.clone();
        let policy = TransferPolicy::new(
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
        )
        .with_on_notify(Arc::new(move |_, _| {
            notified_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));

        let allowed_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let denied_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));

        // 1. Authenticated AXFR -> opening SOA, all records, closing SOA, valid TSIG chain.
        let (axfr_req, axfr_mac) =
            build_query("xfr.test.", QTYPE_AXFR, Opcode::Query, vec![], Some(&key));
        let frames = handle_stream_transfer(&axfr_req, allowed_ip, Some(&auth), &policy).unwrap();
        assert!(!frames.is_empty());
        let mut verifier = TsigResponseVerifier::new(key.clone(), axfr_mac.unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let unsigned = verifier.verify_next_at(&frames[0], now).unwrap();
        let decoded = Message::decode(&unsigned).unwrap();
        assert_eq!(decoded.header.rcode, Rcode::NoError);
        assert!(decoded.header.aa);
        assert_eq!(decoded.answers.first().unwrap().rtype, RecordType::SOA);
        assert_eq!(decoded.answers.last().unwrap().rtype, RecordType::SOA);
        assert!(
            decoded
                .answers
                .iter()
                .any(|r| r.name.to_dotted() == "b.xfr.test.")
        );

        // 2. Break-test: unsigned AXFR when require_tsig=true -> REFUSED.
        let (unsigned_req, _) = build_query("xfr.test.", QTYPE_AXFR, Opcode::Query, vec![], None);
        let refused_frames =
            handle_stream_transfer(&unsigned_req, allowed_ip, Some(&auth), &policy).unwrap();
        assert_eq!(
            Message::decode(&refused_frames[0]).unwrap().header.rcode,
            Rcode::Refused
        );

        // 3. Break-test: wrong IP even with valid TSIG -> REFUSED (signed).
        let (bad_ip_req, _) =
            build_query("xfr.test.", QTYPE_AXFR, Opcode::Query, vec![], Some(&key));
        let bad_ip_frames =
            handle_stream_transfer(&bad_ip_req, denied_ip, Some(&auth), &policy).unwrap();
        let ex = extract_tsig(&bad_ip_frames[0]).unwrap().unwrap();
        assert_eq!(
            Message::decode(&ex.unsigned_message).unwrap().header.rcode,
            Rcode::Refused
        );

        // 4. Break-test: unknown TSIG key -> NOTAUTH + TSIG BADKEY.
        let bogus_key = TsigKey::new(
            DnsName::from_str("bogus.xfr.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            vec![0x77u8; 32],
        )
        .unwrap();
        let (bogus_req, _) = build_query(
            "xfr.test.",
            QTYPE_AXFR,
            Opcode::Query,
            vec![],
            Some(&bogus_key),
        );
        let bogus_frames =
            handle_stream_transfer(&bogus_req, allowed_ip, Some(&auth), &policy).unwrap();
        let bogus_ex = extract_tsig(&bogus_frames[0]).unwrap().unwrap();
        assert_eq!(
            Message::decode(&bogus_ex.unsigned_message)
                .unwrap()
                .header
                .rcode,
            Rcode::NotAuth
        );
        assert_eq!(
            bogus_ex.record.error,
            crate::protocol::tsig::tsig_error::BADKEY
        );

        // 5. Incremental IXFR from serial 100 -> 102 emits two contiguous deltas (100->101, 101->102).
        let client_soa_100 = zone_soa_record(&sample_zone(100, ""));
        let (ixfr_req, ixfr_mac) = build_query(
            "xfr.test.",
            QTYPE_IXFR,
            Opcode::Query,
            vec![client_soa_100],
            Some(&key),
        );
        let ixfr_frames =
            handle_stream_transfer(&ixfr_req, allowed_ip, Some(&auth), &policy).unwrap();
        let mut ixfr_ver = TsigResponseVerifier::new(key.clone(), ixfr_mac.unwrap());
        let ixfr_msg =
            Message::decode(&ixfr_ver.verify_next_at(&ixfr_frames[0], now).unwrap()).unwrap();
        assert_eq!(ixfr_msg.header.rcode, Rcode::NoError);
        // Opening SOA(102), SOA(100), SOA(101), +b, SOA(101), -a, SOA(102), Closing SOA(102) = 8 RRs.
        let soa_serials: Vec<u32> = ixfr_msg
            .answers
            .iter()
            .filter_map(|r| match &r.rdata {
                RData::SOA(s) => Some(s.serial),
                _ => None,
            })
            .collect();
        assert_eq!(soa_serials, vec![102, 100, 101, 101, 102, 102]);

        // 6. Up-to-date IXFR (serial 102) -> single current SOA only.
        let client_soa_102 = zone_soa_record(&sample_zone(102, ""));
        let (ixfr_cur_req, _) = build_query(
            "xfr.test.",
            QTYPE_IXFR,
            Opcode::Query,
            vec![client_soa_102],
            Some(&key),
        );
        let ixfr_cur_frames =
            handle_stream_transfer(&ixfr_cur_req, allowed_ip, Some(&auth), &policy).unwrap();
        let ex_cur = extract_tsig(&ixfr_cur_frames[0]).unwrap().unwrap();
        let cur_msg = Message::decode(&ex_cur.unsigned_message).unwrap();
        assert_eq!(cur_msg.answers.len(), 1);
        assert_eq!(cur_msg.answers[0].rtype, RecordType::SOA);

        // 7. Authenticated RFC 1996 NOTIFY -> NOERROR + AA=1 + callback invoked.
        let (notify_req, _) = build_query("xfr.test.", 6, Opcode::Notify, vec![], Some(&key));
        let notify_resp =
            handle_udp_transfer_or_notify(&notify_req, allowed_ip, Some(&auth), &policy).unwrap();
        let notify_ex = extract_tsig(&notify_resp).unwrap().unwrap();
        let notify_msg = Message::decode(&notify_ex.unsigned_message).unwrap();
        assert_eq!(notify_msg.header.rcode, Rcode::NoError);
        assert_eq!(notify_msg.header.opcode, Opcode::Notify);
        assert!(notify_msg.header.aa);
        assert_eq!(notified.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn live_tcp_axfr_multimessage_tsig_and_udp_notify_roundtrip() {
        use crate::cache::CacheStore;
        use crate::listener::{PerSourceStreamLimiter, StreamContext};
        use crate::rpz::RpzEngine;
        use crate::security::rate_limit::RateLimiter;
        use crate::security::rrl::{ResponseRateLimiter, RrlConfig};
        use crate::telemetry::MetricsRegistry;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::{Semaphore, watch};

        // Build a large zone (>75 KiB) so AXFR MUST split into >= 2 TCP frames with chained TSIG!
        let mut extra = String::new();
        for i in 0..400 {
            extra.push_str(&format!(
                "h{i} 300 IN TXT \"payload-{i:04}-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
            ));
        }
        let catalog = ZoneCatalog::new();
        catalog.insert(sample_zone(2026041701, &extra));

        let key = TsigKey::new(
            DnsName::from_str("live-xfr.xfr.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            vec![0x5Au8; 32],
        )
        .unwrap();
        let mut keyring = TsigKeyRing::new();
        keyring.insert(key.clone());

        let notify_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notify_hits_cb = notify_hits.clone();
        let policy = Arc::new(
            TransferPolicy::new(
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
            )
            .with_on_notify(Arc::new(move |_, _| {
                notify_hits_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })),
        );
        let auth = AuthEngine::new(catalog).with_transfer_policy(policy);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // 1. Live TCP listener multi-message TSIG AXFR.
        let tcp_sock = crate::listener::tcp::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let tcp_addr = tcp_sock.local_addr().unwrap();
        let tcp_ctx = StreamContext {
            cache: CacheStore::new(64, 60, 3600, 300),
            resolver: None,
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::from_cidrs(&[]),
            connection_budget: Arc::new(Semaphore::new(64)),
            per_source_budget: PerSourceStreamLimiter::new(64),
            telemetry: Arc::new(MetricsRegistry::new()),
        };
        let tcp_task = tokio::spawn(crate::listener::tcp::serve_listener(
            tcp_sock,
            tcp_ctx,
            shutdown_rx.clone(),
        ));

        let (axfr_req, axfr_mac) =
            build_query("xfr.test.", QTYPE_AXFR, Opcode::Query, vec![], Some(&key));
        let mut conn = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let req_len = u16::try_from(axfr_req.len()).unwrap();
        conn.write_all(&req_len.to_be_bytes()).await.unwrap();
        conn.write_all(&axfr_req).await.unwrap();
        conn.flush().await.unwrap();

        let mut verifier = TsigResponseVerifier::new(key.clone(), axfr_mac.unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut frame_count = 0usize;
        let mut soa_count = 0usize;
        let mut txt_count = 0usize;
        loop {
            let flen = conn.read_u16().await.unwrap() as usize;
            let mut frame = vec![0u8; flen];
            conn.read_exact(&mut frame).await.unwrap();
            let unsigned = verifier.verify_next_at(&frame, now).unwrap();
            let msg = Message::decode(&unsigned).unwrap();
            assert_eq!(msg.header.rcode, Rcode::NoError);
            assert!(msg.header.aa);
            frame_count += 1;
            for rr in &msg.answers {
                if rr.rtype == RecordType::SOA {
                    soa_count += 1;
                } else if rr.rtype == RecordType::TXT {
                    txt_count += 1;
                }
            }
            if soa_count >= 2 {
                break;
            }
        }
        assert!(
            frame_count >= 2,
            "large zone AXFR must span >= 2 TSIG-chained TCP frames (got {frame_count})"
        );
        assert_eq!(soa_count, 2);
        assert_eq!(txt_count, 400);
        drop(conn);

        // 2. Live UDP listener + outbound send_notify_udp with TSIG.
        let udp_socks = crate::listener::udp::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let udp_addr = udp_socks.local_addr().unwrap();
        let udp_ctx = crate::listener::udp::UdpListenerContext {
            cache: CacheStore::new(64, 60, 3600, 300),
            resolver: None,
            auth: Some(auth),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            rrl: ResponseRateLimiter::from_config(RrlConfig::default()),
            acl: RecursionAcl::from_cidrs(&[]),
            inflight: Arc::new(Semaphore::new(64)),
            telemetry: Arc::new(MetricsRegistry::new()),
        };
        let udp_task = tokio::spawn(crate::listener::udp::serve_sockets(
            udp_socks,
            udp_ctx,
            shutdown_rx,
        ));

        let notify_rcode = crate::auth::notify::send_notify_udp(
            &DnsName::from_str("xfr.test.").unwrap(),
            udp_addr,
            Some(&key),
            crate::auth::notify::NotifySchedule::INTERACTIVE,
        )
        .await
        .unwrap();
        assert_eq!(notify_rcode, Rcode::NoError);
        assert_eq!(notify_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        let _ = shutdown_tx.send(true);
        let _ = tcp_task.await;
        let _ = udp_task.await;
    }

    /// A server that lets localhost transfer and notify without a key.
    fn open_auth(zone: Zone) -> (AuthEngine, TransferPolicy) {
        let localhost = || RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]);
        let rule = ZoneTransferRule {
            allow_transfer: localhost(),
            allow_notify: localhost(),
            ..ZoneTransferRule::default()
        };
        let policy = TransferPolicy::new(true, TsigKeyRing::new(), rule, HashMap::new());
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        (AuthEngine::new(catalog), policy)
    }

    #[test]
    fn transfer_keeps_letter_case_and_clears_cd() {
        let (auth, policy) = open_auth(sample_zone(
            1,
            "Www 300 IN A 198.51.100.2\nwWw 300 IN TXT x\nm 300 IN MX 1 NS1.xfr.test.\n",
        ));
        let (mut request, _) = build_query("XFR.test.", QTYPE_AXFR, Opcode::Query, vec![], None);
        request[3] |= 0x10; // CD
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let frames = handle_stream_transfer(&request, ip, Some(&auth), &policy).unwrap();
        let reply = Message::decode(&frames[0]).unwrap();
        assert!(!reply.header.cd);
        assert_eq!(reply.questions[0].name.wire_labels()[0], b"XFR");
        let first_label = |rtype| {
            let rr = reply.answers.iter().find(|rr| rr.rtype == rtype).unwrap();
            rr.name.wire_labels()[0].clone()
        };
        assert_eq!(first_label(RecordType::SOA), b"xfr");
        assert_eq!(first_label(RecordType::TXT), b"wWw");
        assert!(
            reply
                .answers
                .iter()
                .any(|rr| { rr.rtype == RecordType::A && rr.name.wire_labels()[0] == b"Www" })
        );
        assert!(reply.answers.iter().any(|rr| {
            matches!(&rr.rdata, RData::MX { exchange, .. } if exchange.wire_labels()[0] == b"NS1")
        }));
        // An error reply to a transfer has no CD bit either.
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let refused = handle_stream_transfer(&request, other, Some(&auth), &policy).unwrap();
        let refused = Message::decode(&refused[0]).unwrap();
        assert_eq!(refused.header.rcode, Rcode::Refused);
        assert!(!refused.header.cd);
    }

    #[test]
    fn ixfr_sends_the_full_zone_when_the_history_is_longer() {
        let filler = |label: &str, count: usize| -> String {
            (0..count)
                .map(|i| format!("{label}{i} 300 IN A 198.51.100.30\n"))
                .collect()
        };
        let (auth, policy) = open_auth(sample_zone(1, &filler("old", 30)));
        auth.catalog().insert(sample_zone(2, &filler("new", 30)));
        auth.catalog().insert(sample_zone(
            3,
            &format!("{}x 300 IN A 198.51.100.3\n", filler("new", 30)),
        ));
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let transfer = |serial| {
            let soa = zone_soa_record(&sample_zone(serial, ""));
            let (request, _) = build_query("xfr.test.", QTYPE_IXFR, Opcode::Query, vec![soa], None);
            let frames = handle_stream_transfer(&request, ip, Some(&auth), &policy).unwrap();
            Message::decode(&frames[0]).unwrap().answers
        };
        // 1 -> 3 replaces every record: SOA, NS, ns1, 31 records, SOA.
        let full = transfer(1);
        assert_eq!(full.len(), 35);
        assert_eq!(full[1].rtype, RecordType::NS);
        // 2 -> 3 adds one: SOA, old SOA, new SOA, x, SOA.
        assert_eq!(transfer(2).len(), 5);
    }

    #[test]
    fn notify_reports_its_sender_also_for_a_zone_not_transferred_yet() {
        let (auth, policy) = open_auth(sample_zone(1, ""));
        let awaited = DnsName::from_str("awaited.test.").unwrap();
        auth.catalog().mark_secondary(awaited.clone());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let policy = policy.with_on_notify(Arc::new(move |zone, source| {
            log.lock().push((zone.clone(), source));
        }));
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let notify = |zone: &str, qtype: u16, source: IpAddr| {
            let (wire, _) = build_query(zone, qtype, Opcode::Notify, vec![], None);
            let reply = handle_udp_transfer_or_notify(&wire, source, Some(&auth), &policy).unwrap();
            Message::decode(&reply).unwrap().header.rcode
        };
        assert_eq!(notify("awaited.test.", 6, ip), Rcode::NoError);
        assert_eq!(*seen.lock(), [(awaited, ip)]);
        // Another type is answered and starts nothing.
        assert_eq!(notify("xfr.test.", 1, ip), Rcode::NoError);
        assert_eq!(notify("other.test.", 6, ip), Rcode::NotAuth);
        let stranger = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(notify("awaited.test.", 6, stranger), Rcode::Refused);
        assert_eq!(seen.lock().len(), 1);
    }

    #[test]
    fn a_malformed_tsig_gets_formerr() {
        let (auth, policy) = open_auth(sample_zone(1, ""));
        let name = DnsName::from_str("k.xfr.test.").unwrap();
        let key = TsigKey::new(name, TsigAlgorithm::HmacSha256, vec![1; 32]).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (mut wire, _) = build_query("xfr.test.", QTYPE_AXFR, Opcode::Query, vec![], Some(&key));
        wire.push(0);
        let frames = handle_stream_transfer(&wire, ip, Some(&auth), &policy).unwrap();
        let reply = Message::decode(&frames[0]).unwrap();
        assert_eq!(reply.header.rcode, Rcode::FormErr);
        assert!(extract_tsig(&frames[0]).unwrap().is_none());
    }

    #[test]
    fn sec_audit_f1_tsig_acl_blocks_cross_zone_and_cross_capability_bypass() {
        let catalog = ZoneCatalog::new();
        let tenant_origin = DnsName::from_str("tenant-a.test.").unwrap();
        let tenant_zone = zone_parser::parse_zone_str(
            "$ORIGIN tenant-a.test.\n$TTL 300\n@ IN SOA ns1.tenant-a.test. hostmaster.tenant-a.test. 1 3600 900 604800 300\n@ IN NS ns1.tenant-a.test.\na 300 IN A 198.51.100.1\n",
            &tenant_origin,
        )
        .unwrap();
        let internal_origin = DnsName::from_str("internal.test.").unwrap();
        let internal_zone = zone_parser::parse_zone_str(
            "$ORIGIN internal.test.\n$TTL 300\n@ IN SOA ns1.internal.test. hostmaster.internal.test. 1 3600 900 604800 300\n@ IN NS ns1.internal.test.\nsecret 300 IN TXT \"private\"\n",
            &internal_origin,
        )
        .unwrap();
        catalog.insert(tenant_zone);
        catalog.insert(internal_zone);
        let auth = AuthEngine::new(catalog);

        let key_a_b64 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
        let notify_key_b64 = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=";
        let cfg_toml = format!(
            r#"
[server]
mode = "authoritative"
[authoritative.transfer]
enabled = true
require_tsig = true
[[authoritative.transfer.tsig_keys]]
name = "key-a.test."
algorithm = "hmac-sha256"
secret = "{key_a_b64}"
[[authoritative.transfer.tsig_keys]]
name = "notify-only.test."
algorithm = "hmac-sha256"
secret = "{notify_key_b64}"
[[authoritative.transfer.zones]]
zone = "tenant-a.test."
allow_transfer = ["10.0.0.1/32"]
tsig_keys = ["key-a.test."]
require_tsig = true
"#
        );
        let cfg: crate::config::Config = toml::from_str(&cfg_toml).unwrap();
        let policy = cfg.authoritative.transfer.build_policy().unwrap();
        let key_a = TsigKey::from_base64("key-a.test.", "hmac-sha256", key_a_b64).unwrap();
        let arbitrary_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let tenant_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        // 1. Cross-zone fallback MUST fail closed: key-a cannot AXFR unlisted internal.test.
        let (axfr_internal, _) = build_query(
            "internal.test.",
            QTYPE_AXFR,
            Opcode::Query,
            vec![],
            Some(&key_a),
        );
        let resp =
            handle_stream_transfer(&axfr_internal, arbitrary_ip, Some(&auth), &policy).unwrap();
        let ex = extract_tsig(&resp[0]).unwrap().unwrap();
        assert_eq!(
            Message::decode(&ex.unsigned_message).unwrap().header.rcode,
            Rcode::Refused,
            "zone-scoped key must not pull unlisted zones via global fallback"
        );

        // 2. Cross-capability escalation MUST fail closed: transfer-only rule denies NOTIFY
        // from both arbitrary IPs and even the transfer-allowed IP.
        for ip in [arbitrary_ip, tenant_ip] {
            let (notify_req, _) =
                build_query("tenant-a.test.", 6, Opcode::Notify, vec![], Some(&key_a));
            let notify_resp =
                handle_udp_transfer_or_notify(&notify_req, ip, Some(&auth), &policy).unwrap();
            let ex_n = extract_tsig(&notify_resp).unwrap().unwrap();
            assert_eq!(
                Message::decode(&ex_n.unsigned_message)
                    .unwrap()
                    .header
                    .rcode,
                Rcode::Refused,
                "transfer-only rule with empty allow_notify must deny NOTIFY from {ip}"
            );
        }

        // 3. Authorized AXFR of tenant-a.test. from 10.0.0.1 with key-a STILL succeeds.
        let (axfr_ok, _) = build_query(
            "tenant-a.test.",
            QTYPE_AXFR,
            Opcode::Query,
            vec![],
            Some(&key_a),
        );
        let ok_frames = handle_stream_transfer(&axfr_ok, tenant_ip, Some(&auth), &policy).unwrap();
        let ex_ok = extract_tsig(&ok_frames[0]).unwrap().unwrap();
        assert_eq!(
            Message::decode(&ex_ok.unsigned_message)
                .unwrap()
                .header
                .rcode,
            Rcode::NoError
        );
    }

    #[test]
    fn persistent_ixfr_journal_roundtrips_across_restart() {
        let dir = std::env::temp_dir().join(format!(
            "rdns-ixfr-journal-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ixfr-journal.json");

        let origin = DnsName::from_str("ixfr.example.").unwrap();
        let z1 = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.10\n",
            &origin,
        )
        .unwrap();
        let z2 = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns hostmaster 2 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.20\n",
            &origin,
        )
        .unwrap();

        let journal = ZoneJournal::new();
        journal.set_persistence_path(path.clone());
        journal.record_transition(&z1, &z2);
        assert!(path.exists());

        let reloaded = ZoneJournal::new();
        let loaded = reloaded.load_from_file(&path).unwrap();
        assert_eq!(loaded, 1);
        let deltas = reloaded.deltas_since(&origin, 1, 2).expect("delta 1->2");
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].deleted.len(), 1);
        assert_eq!(deltas[0].added.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
