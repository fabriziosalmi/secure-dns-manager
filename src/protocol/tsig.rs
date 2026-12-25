//! RFC 8945 Secret Key Transaction Authentication for DNS (TSIG).
//!
//! Supports HMAC-SHA1 (§6, legacy peers only: the configuration refuses it
//! unless asked), HMAC-SHA256, HMAC-SHA384, and HMAC-SHA512 using `ring::hmac` with
//! constant-time verification (`subtle::ConstantTimeEq`), strict clock fudge
//! validation (`BADTIME` with 48-bit server time in Other Data per §5.2.3),
//! single-message request/response signing (§4.3), and multi-message AXFR/IXFR
//! MAC chaining (§5.3.1).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ring::hmac;
use subtle::ConstantTimeEq;

use crate::protocol::header::HEADER_SIZE;
use crate::protocol::name::DnsName;

/// TSIG RRTYPE code (RFC 8945 §4.2).
pub const TSIG_TYPE: u16 = 250;

/// TSIG RRCLASS (`ANY`, RFC 8945 §4.2).
pub const TSIG_CLASS_ANY: u16 = 255;

/// Default RFC 8945 §10 fudge window (300 seconds).
pub const DEFAULT_TSIG_FUDGE_SECS: u16 = 300;

/// TSIG error codes (RFC 8945 §4.2 / RFC 6895 §2.3).
pub mod tsig_error {
    pub const NOERROR: u16 = 0;
    pub const BADSIG: u16 = 16;
    pub const BADKEY: u16 = 17;
    pub const BADTIME: u16 = 18;
    pub const BADTRUNC: u16 = 22;
}

/// RFC 8945 §5.3.1: the most messages without a TSIG a client accepts between
/// two signed messages.
const MAX_UNSIGNED_INTERMEDIARY_MESSAGES: usize = 99;

/// Supported RFC 8945 HMAC algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TsigAlgorithm {
    /// Mandatory to implement, not recommended to use (RFC 8945 §6).
    HmacSha1,
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl TsigAlgorithm {
    /// Parse a TSIG algorithm name (case-insensitive, with or without trailing dot).
    pub fn parse(name: &str) -> Option<Self> {
        let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
        match normalized.as_str() {
            "hmac-sha1" => Some(Self::HmacSha1),
            "hmac-sha256" => Some(Self::HmacSha256),
            "hmac-sha384" => Some(Self::HmacSha384),
            "hmac-sha512" => Some(Self::HmacSha512),
            _ => None,
        }
    }

    /// Canonical DNS algorithm name per RFC 8945 §6.
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::HmacSha1 => "hmac-sha1.",
            Self::HmacSha256 => "hmac-sha256.",
            Self::HmacSha384 => "hmac-sha384.",
            Self::HmacSha512 => "hmac-sha512.",
        }
    }

    pub fn dns_name(self) -> DnsName {
        DnsName::from_str(self.canonical_name()).expect("valid static TSIG algorithm name")
    }

    fn ring_algorithm(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::HmacSha256 => hmac::HMAC_SHA256,
            Self::HmacSha384 => hmac::HMAC_SHA384,
            Self::HmacSha512 => hmac::HMAC_SHA512,
        }
    }

    /// Full HMAC digest length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::HmacSha1 => 20,
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    /// Whether RFC 8945 §5.2.2.1 allows a MAC of `len` octets: no longer than
    /// the digest, no shorter than 10 octets or half the digest.
    fn allows_mac_len(self, len: usize) -> bool {
        (self.digest_len() / 2).max(10) <= len && len <= self.digest_len()
    }

    /// Shortest MAC this server accepts (RFC 8945 §7): all the RFC allows,
    /// except that HMAC-SHA1 is not cut below the 96 bits of §6.
    const fn policy_min_mac_len(self) -> usize {
        match self {
            Self::HmacSha1 => 12,
            _ => self.digest_len() / 2,
        }
    }
}

/// Named shared secret for TSIG authentication.
#[derive(Clone)]
pub struct TsigKey {
    pub name: DnsName,
    pub algorithm: TsigAlgorithm,
    secret: Vec<u8>,
}

impl std::fmt::Debug for TsigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsigKey")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl TsigKey {
    pub fn new(name: DnsName, algorithm: TsigAlgorithm, secret: Vec<u8>) -> anyhow::Result<Self> {
        if secret.len() < 16 {
            anyhow::bail!(
                "TSIG key '{}' secret must be at least 16 bytes (got {})",
                name,
                secret.len()
            );
        }
        Ok(Self {
            name,
            algorithm,
            secret,
        })
    }

    pub fn from_base64(name: &str, algorithm: &str, secret_b64: &str) -> anyhow::Result<Self> {
        let dns_name = DnsName::from_str(name)
            .map_err(|e| anyhow::anyhow!("invalid TSIG key name '{name}': {e}"))?;
        let alg = TsigAlgorithm::parse(algorithm).ok_or_else(|| {
            anyhow::anyhow!(
                "unsupported TSIG algorithm '{algorithm}' (supported: hmac-sha1, hmac-sha256, hmac-sha384, hmac-sha512)"
            )
        })?;
        let secret = BASE64_STANDARD
            .decode(secret_b64.trim().as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid base64 TSIG secret for '{name}': {e}"))?;
        Self::new(dns_name, alg, secret)
    }

    /// Whether the secret has fewer octets than the HMAC output, the length
    /// RFC 8945 §8 recommends.
    pub fn secret_is_short(&self) -> bool {
        self.secret.len() < self.algorithm.digest_len()
    }

    pub fn canonical_key_id(&self) -> String {
        self.name.to_dotted().to_ascii_lowercase()
    }

    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(self.algorithm.ring_algorithm(), &self.secret)
    }
}

/// Collection of named TSIG keys indexed by lowercase canonical DNS name.
#[derive(Debug, Clone, Default)]
pub struct TsigKeyRing {
    keys: HashMap<String, TsigKey>,
}

impl TsigKeyRing {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: TsigKey) {
        self.keys.insert(key.canonical_key_id(), key);
    }

    pub fn get(&self, name: &DnsName) -> Option<&TsigKey> {
        self.keys.get(&name.to_dotted().to_ascii_lowercase())
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Decoded RFC 8945 §4.2 TSIG resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsigRecord {
    pub key_name: DnsName,
    pub algorithm_name: DnsName,
    pub time_signed: u64,
    pub fudge: u16,
    pub mac: Vec<u8>,
    pub original_id: u16,
    pub error: u16,
    pub other_data: Vec<u8>,
}

/// Extracted TSIG record alongside the wire message with TSIG removed and
/// `ARCOUNT` decremented by 1 (ready for digest computation).
#[derive(Debug, Clone)]
pub struct ExtractedTsig {
    pub record: TsigRecord,
    pub unsigned_message: Vec<u8>,
}

/// Errors encountered when parsing or verifying an inbound TSIG record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsigError {
    /// Structural wire violation (TSIG not last, duplicate TSIG, wrong class/TTL, truncated).
    FormatError(&'static str),
    /// Unknown key name or unsupported/mismatched algorithm -> `NOTAUTH` + TSIG `BADKEY (17)`.
    BadKey {
        key_name: DnsName,
        algorithm_name: DnsName,
        original_id: u16,
    },
    /// MAC verification failed -> `NOTAUTH` + TSIG `BADSIG (16)`.
    BadSig {
        key: DnsName,
        algorithm_name: DnsName,
        original_id: u16,
    },
    /// Timestamp outside `fudge` window -> `NOTAUTH` + TSIG `BADTIME (18)` (signed with server time).
    BadTime {
        key_name: DnsName,
        client_time_signed: u64,
        client_fudge: u16,
        request_mac: Vec<u8>,
        original_id: u16,
    },
    /// The MAC matches and RFC 8945 §5.2.2.1 allows its length, but it is too
    /// short for the local policy -> `NOTAUTH` + `BADTRUNC (22)` (signed).
    BadTrunc {
        key_name: DnsName,
        request_mac: Vec<u8>,
        original_id: u16,
    },
}

impl std::fmt::Display for TsigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FormatError(reason) => write!(f, "malformed TSIG: {reason}"),
            Self::BadKey {
                key_name,
                algorithm_name,
                ..
            } => write!(
                f,
                "BADKEY: unknown key {key_name} or algorithm {algorithm_name}"
            ),
            Self::BadSig { key, .. } => write!(f, "BADSIG: wrong MAC for key {key}"),
            Self::BadTime {
                key_name,
                client_time_signed,
                ..
            } => write!(
                f,
                "BADTIME: key {key_name}, time signed {client_time_signed} is outside the window"
            ),
            Self::BadTrunc {
                key_name,
                request_mac,
                ..
            } => write!(
                f,
                "BADTRUNC: key {key_name}, a MAC of {} octets is too short",
                request_mac.len()
            ),
        }
    }
}

/// Why a client does not accept a response to a signed request (RFC 8945 §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsigResponseError {
    /// The TSIG is malformed, absent or absent for too long.
    Format(&'static str),
    /// The key or the algorithm is not the one of the request.
    WrongKey,
    /// The MAC does not match.
    BadMac,
    /// The MAC matches, but the time signed is outside the window.
    ClockSkew { time_signed: u64 },
    /// The server reports a TSIG error. `server_time` comes with BADTIME.
    /// Anyone can forge the report when `signed` is false.
    Server {
        error: u16,
        signed: bool,
        server_time: Option<u64>,
    },
}

impl std::fmt::Display for TsigResponseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(reason) => f.write_str(reason),
            Self::WrongKey => f.write_str("TSIG key or algorithm differs from the request"),
            Self::BadMac => f.write_str("TSIG MAC does not match"),
            Self::ClockSkew { time_signed } => write!(
                f,
                "TSIG time signed {time_signed} is outside the window: check both clocks"
            ),
            Self::Server {
                error,
                signed,
                server_time,
            } => {
                let name = match *error {
                    tsig_error::BADSIG => "BADSIG",
                    tsig_error::BADKEY => "BADKEY",
                    tsig_error::BADTIME => "BADTIME",
                    tsig_error::BADTRUNC => "BADTRUNC",
                    _ => "TSIG error",
                };
                let trust = if *signed { "signed" } else { "unsigned" };
                write!(f, "server reports {name} ({error}, {trust} reply)")?;
                if let Some(time) = server_time {
                    write!(f, ", server time {time}")?;
                }
                Ok(())
            }
        }
    }
}

/// Verified TSIG context returned on a valid inbound request, ready to sign
/// single or multi-message responses.
#[derive(Debug, Clone)]
pub struct VerifiedTsig {
    pub key: TsigKey,
    pub request_mac: Vec<u8>,
    pub original_id: u16,
    pub fudge: u16,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn encode_u48_be(value: u64) -> [u8; 6] {
    let bytes = value.to_be_bytes();
    [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

fn decode_u48_be(slice: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[2..8].copy_from_slice(slice);
    u64::from_be_bytes(bytes)
}

fn skip_dns_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while pos < wire.len() {
        let len = wire[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= wire.len()).then_some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

/// Inspect a raw DNS wire packet for a TSIG record in the Additional section.
///
/// - Returns `Ok(None)` if the packet contains no TSIG record.
/// - Returns `Err(TsigError::FormatError(_))` if a TSIG record appears before
///   the last Additional record, if multiple TSIG records exist, or if the
///   TSIG header/RDATA is malformed (RFC 8945 §5.1).
/// - Returns `Ok(Some(ExtractedTsig))` with the parsed TSIG record and the
///   exact unsigned packet (TSIG stripped, `ARCOUNT` decremented by 1).
pub fn extract_tsig(wire: &[u8]) -> Result<Option<ExtractedTsig>, TsigError> {
    if wire.len() < HEADER_SIZE {
        return Ok(None);
    }
    let qd_count = u16::from_be_bytes([wire[4], wire[5]]);
    let an_count = u16::from_be_bytes([wire[6], wire[7]]);
    let ns_count = u16::from_be_bytes([wire[8], wire[9]]);
    let ar_count = u16::from_be_bytes([wire[10], wire[11]]);
    if ar_count == 0 {
        return Ok(None);
    }

    let mut pos = HEADER_SIZE;
    for _ in 0..qd_count {
        pos = skip_dns_name(wire, pos).ok_or(TsigError::FormatError("malformed question name"))?;
        if pos + 4 > wire.len() {
            return Err(TsigError::FormatError("truncated question"));
        }
        pos += 4;
    }
    for _ in 0..(usize::from(an_count) + usize::from(ns_count)) {
        pos = skip_dns_name(wire, pos).ok_or(TsigError::FormatError("malformed RR name"))?;
        if pos + 10 > wire.len() {
            return Err(TsigError::FormatError("truncated RR header"));
        }
        let rdlen = usize::from(u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]));
        pos = pos
            .checked_add(10)
            .and_then(|p| p.checked_add(rdlen))
            .filter(|&end| end <= wire.len())
            .ok_or(TsigError::FormatError("truncated RR rdata"))?;
    }

    let mut found: Option<(usize, TsigRecord)> = None;
    for idx in 0..ar_count {
        let rr_start = pos;
        let (owner, name_consumed) = DnsName::decode(wire, pos)
            .map_err(|_| TsigError::FormatError("malformed additional RR name"))?;
        let after_name = pos + name_consumed;
        if after_name + 10 > wire.len() {
            return Err(TsigError::FormatError("truncated additional RR header"));
        }
        let rtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
        let rclass = u16::from_be_bytes([wire[after_name + 2], wire[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            wire[after_name + 4],
            wire[after_name + 5],
            wire[after_name + 6],
            wire[after_name + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([
            wire[after_name + 8],
            wire[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .filter(|&end| end <= wire.len())
            .ok_or(TsigError::FormatError("truncated additional RR rdata"))?;

        if rtype == TSIG_TYPE {
            // RFC 8945 §5.1: TSIG MUST be the only TSIG and the last RR in Additional.
            if found.is_some() || idx + 1 != ar_count {
                return Err(TsigError::FormatError(
                    "TSIG must be the sole and final Additional record",
                ));
            }
            if rclass != TSIG_CLASS_ANY || ttl != 0 {
                return Err(TsigError::FormatError("TSIG must have CLASS=ANY and TTL=0"));
            }
            let record = decode_tsig_rdata(owner, wire, rdata_start, rdata_end)?;
            found = Some((rr_start, record));
        }
        pos = rdata_end;
    }

    let Some((tsig_offset, record)) = found else {
        return Ok(None);
    };
    if pos != wire.len() {
        return Err(TsigError::FormatError("trailing bytes after TSIG record"));
    }

    let mut unsigned_message = wire[..tsig_offset].to_vec();
    let new_ar = ar_count - 1;
    unsigned_message[10..12].copy_from_slice(&new_ar.to_be_bytes());
    Ok(Some(ExtractedTsig {
        record,
        unsigned_message,
    }))
}

fn decode_tsig_rdata(
    key_name: DnsName,
    wire: &[u8],
    start: usize,
    end: usize,
) -> Result<TsigRecord, TsigError> {
    let (algorithm_name, alg_consumed) = DnsName::decode_uncompressed(wire, start)
        .map_err(|_| TsigError::FormatError("invalid TSIG algorithm name"))?;
    let mut pos = start + alg_consumed;
    // 6 (time_signed) + 2 (fudge) + 2 (mac_size) = 10 bytes
    if pos + 10 > end {
        return Err(TsigError::FormatError("truncated TSIG fixed fields"));
    }
    let time_signed = decode_u48_be(&wire[pos..pos + 6]);
    pos += 6;
    let fudge = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
    pos += 2;
    let mac_len = usize::from(u16::from_be_bytes([wire[pos], wire[pos + 1]]));
    pos += 2;
    if pos + mac_len + 6 > end {
        return Err(TsigError::FormatError("truncated TSIG MAC or trailer"));
    }
    let mac = wire[pos..pos + mac_len].to_vec();
    pos += mac_len;
    let original_id = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
    pos += 2;
    let error = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
    pos += 2;
    let other_len = usize::from(u16::from_be_bytes([wire[pos], wire[pos + 1]]));
    pos += 2;
    if pos + other_len != end {
        return Err(TsigError::FormatError("TSIG other_data length mismatch"));
    }
    let other_data = wire[pos..pos + other_len].to_vec();

    Ok(TsigRecord {
        key_name,
        algorithm_name,
        time_signed,
        fudge,
        mac,
        original_id,
        error,
        other_data,
    })
}

/// Encode a TSIG resource record and append it to `message` (updating `ARCOUNT`).
fn append_tsig_rr(message: &mut Vec<u8>, record: &TsigRecord) -> anyhow::Result<()> {
    if message.len() < HEADER_SIZE {
        anyhow::bail!("DNS message shorter than header");
    }
    let mut rdata = Vec::with_capacity(64 + record.mac.len() + record.other_data.len());
    record.algorithm_name.encode_canonical(&mut rdata);
    rdata.extend_from_slice(&encode_u48_be(record.time_signed));
    rdata.extend_from_slice(&record.fudge.to_be_bytes());
    let mac_len = u16::try_from(record.mac.len())?;
    rdata.extend_from_slice(&mac_len.to_be_bytes());
    rdata.extend_from_slice(&record.mac);
    rdata.extend_from_slice(&record.original_id.to_be_bytes());
    rdata.extend_from_slice(&record.error.to_be_bytes());
    let other_len = u16::try_from(record.other_data.len())?;
    rdata.extend_from_slice(&other_len.to_be_bytes());
    rdata.extend_from_slice(&record.other_data);

    let rdlen = u16::try_from(rdata.len())?;
    record.key_name.encode_canonical(message);
    message.extend_from_slice(&TSIG_TYPE.to_be_bytes());
    message.extend_from_slice(&TSIG_CLASS_ANY.to_be_bytes());
    message.extend_from_slice(&0u32.to_be_bytes());
    message.extend_from_slice(&rdlen.to_be_bytes());
    message.extend_from_slice(&rdata);

    let ar_count = u16::from_be_bytes([message[10], message[11]]);
    let next_ar = ar_count
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("ARCOUNT overflow appending TSIG"))?;
    message[10..12].copy_from_slice(&next_ar.to_be_bytes());
    Ok(())
}

/// Compute RFC 8945 §4.3 HMAC over optional prior MAC + unsigned DNS message + TSIG variables.
#[allow(clippy::too_many_arguments)]
fn compute_tsig_mac(
    key: &TsigKey,
    prior_mac: Option<&[u8]>,
    unsigned_messages: &[u8],
    unsigned_message: &[u8],
    original_id: u16,
    time_signed: u64,
    fudge: u16,
    error: u16,
    other_data: &[u8],
    timers_only: bool,
) -> Vec<u8> {
    let mut ctx = hmac::Context::with_key(&key.hmac_key());

    // 1. Optional Request MAC / Prior MAC (RFC 8945 §4.3.1, §5.3.1).
    if let Some(mac) = prior_mac {
        let len = mac.len() as u16;
        ctx.update(&len.to_be_bytes());
        ctx.update(mac);
    }

    // 2. Messages since the last TSIG (§5.3.1), then the unsigned DNS message
    // with Original ID in header bytes 0..2.
    ctx.update(unsigned_messages);
    ctx.update(&original_id.to_be_bytes());
    ctx.update(&unsigned_message[2..]);

    // 3. TSIG Variables (§4.3.3) or TSIG Timers only (§5.3.1 continuation).
    if timers_only {
        ctx.update(&encode_u48_be(time_signed));
        ctx.update(&fudge.to_be_bytes());
    } else {
        let mut vars = Vec::with_capacity(128 + other_data.len());
        key.name.encode_canonical(&mut vars);
        vars.extend_from_slice(&TSIG_CLASS_ANY.to_be_bytes());
        vars.extend_from_slice(&0u32.to_be_bytes());
        key.algorithm.dns_name().encode_canonical(&mut vars);
        vars.extend_from_slice(&encode_u48_be(time_signed));
        vars.extend_from_slice(&fudge.to_be_bytes());
        vars.extend_from_slice(&error.to_be_bytes());
        vars.extend_from_slice(&(other_data.len() as u16).to_be_bytes());
        vars.extend_from_slice(other_data);
        ctx.update(&vars);
    }

    ctx.sign().as_ref().to_vec()
}

/// Verify an extracted inbound TSIG record against `keyring` at `now_unix`.
pub fn verify_request_at(
    extracted: &ExtractedTsig,
    keyring: &TsigKeyRing,
    now_unix: u64,
) -> Result<VerifiedTsig, TsigError> {
    let rec = &extracted.record;
    let Some(key) = keyring.get(&rec.key_name) else {
        return Err(TsigError::BadKey {
            key_name: rec.key_name.clone(),
            algorithm_name: rec.algorithm_name.clone(),
            original_id: rec.original_id,
        });
    };

    let Some(req_alg) = TsigAlgorithm::parse(&rec.algorithm_name.to_dotted()) else {
        return Err(TsigError::BadKey {
            key_name: rec.key_name.clone(),
            algorithm_name: rec.algorithm_name.clone(),
            original_id: rec.original_id,
        });
    };
    if req_alg != key.algorithm {
        return Err(TsigError::BadKey {
            key_name: rec.key_name.clone(),
            algorithm_name: rec.algorithm_name.clone(),
            original_id: rec.original_id,
        });
    }

    // RFC 8945 §5.2.2.1: a MAC of a length nobody may generate is FORMERR.
    if !key.algorithm.allows_mac_len(rec.mac.len()) {
        return Err(TsigError::FormatError("TSIG MAC size is not allowed"));
    }

    // RFC 8945 §5.2.2: verify signature BEFORE checking timestamp so attackers
    // cannot probe server clock without knowing the shared secret.
    let expected = compute_tsig_mac(
        key,
        None,
        &[],
        &extracted.unsigned_message,
        rec.original_id,
        rec.time_signed,
        rec.fudge,
        rec.error,
        &rec.other_data,
        false,
    );
    let mac_matches: bool = expected[..rec.mac.len()].ct_eq(&rec.mac).into();
    if !mac_matches {
        return Err(TsigError::BadSig {
            key: rec.key_name.clone(),
            algorithm_name: rec.algorithm_name.clone(),
            original_id: rec.original_id,
        });
    }

    // RFC 8945 §5.2.3: verify |now - time_signed| <= min(client_fudge, MAX_SERVER_TSIG_FUDGE_SECS)
    // so an attacker cannot widen replay acceptance to 18.2 hours via u16::MAX fudge.
    let diff = now_unix.abs_diff(rec.time_signed);
    let effective_fudge = u64::from(rec.fudge.min(DEFAULT_TSIG_FUDGE_SECS));
    if diff > effective_fudge {
        return Err(TsigError::BadTime {
            key_name: rec.key_name.clone(),
            client_time_signed: rec.time_signed,
            client_fudge: rec.fudge,
            request_mac: rec.mac.clone(),
            original_id: rec.original_id,
        });
    }

    // RFC 8945 §5.2.4: the truncation policy comes last.
    if rec.mac.len() < key.algorithm.policy_min_mac_len() {
        return Err(TsigError::BadTrunc {
            key_name: rec.key_name.clone(),
            request_mac: rec.mac.clone(),
            original_id: rec.original_id,
        });
    }

    Ok(VerifiedTsig {
        key: key.clone(),
        request_mac: rec.mac.clone(),
        original_id: rec.original_id,
        fudge: rec.fudge,
    })
}

/// Verify an extracted inbound TSIG record against `keyring` using the current wall clock.
pub fn verify_request(
    extracted: &ExtractedTsig,
    keyring: &TsigKeyRing,
) -> Result<VerifiedTsig, TsigError> {
    verify_request_at(extracted, keyring, current_unix_secs())
}

/// Sign an outbound DNS request (no prior MAC) with `key` and append the TSIG RR.
pub fn sign_request_at(
    message: &mut Vec<u8>,
    key: &TsigKey,
    now_unix: u64,
    fudge: u16,
) -> anyhow::Result<Vec<u8>> {
    if message.len() < HEADER_SIZE {
        anyhow::bail!("DNS message shorter than header");
    }
    let original_id = u16::from_be_bytes([message[0], message[1]]);
    let mac = compute_tsig_mac(
        key,
        None,
        &[],
        message,
        original_id,
        now_unix,
        fudge,
        tsig_error::NOERROR,
        &[],
        false,
    );
    let rec = TsigRecord {
        key_name: key.name.clone(),
        algorithm_name: key.algorithm.dns_name(),
        time_signed: now_unix,
        fudge,
        mac: mac.clone(),
        original_id,
        error: tsig_error::NOERROR,
        other_data: Vec::new(),
    };
    append_tsig_rr(message, &rec)?;
    Ok(mac)
}

/// Sign an outbound DNS request using the current wall clock and default 300 s fudge.
pub fn sign_request(message: &mut Vec<u8>, key: &TsigKey) -> anyhow::Result<Vec<u8>> {
    sign_request_at(message, key, current_unix_secs(), DEFAULT_TSIG_FUDGE_SECS)
}

/// Append a TSIG error RR onto a `NOTAUTH` response per RFC 8945 §5.2.
///
/// - For `BADKEY` / `BADSIG`: unsigned TSIG RR (empty MAC).
/// - For `BADTRUNC`: signed TSIG RR (§5.3.2).
/// - For `BADTIME`: signed TSIG RR carrying 48-bit server time in `other_data` (§5.2.3).
pub fn append_tsig_error_response(
    response: &mut Vec<u8>,
    error: &TsigError,
    keyring: &TsigKeyRing,
) -> anyhow::Result<()> {
    let now = current_unix_secs();
    match error {
        TsigError::FormatError(_) => Ok(()),
        TsigError::BadKey {
            key_name,
            algorithm_name,
            original_id,
        } => append_tsig_rr(
            response,
            &TsigRecord {
                key_name: key_name.clone(),
                algorithm_name: algorithm_name.clone(),
                time_signed: now,
                fudge: DEFAULT_TSIG_FUDGE_SECS,
                mac: Vec::new(),
                original_id: *original_id,
                error: tsig_error::BADKEY,
                other_data: Vec::new(),
            },
        ),
        TsigError::BadSig {
            key,
            algorithm_name,
            original_id,
        } => append_tsig_rr(
            response,
            &TsigRecord {
                key_name: key.clone(),
                algorithm_name: algorithm_name.clone(),
                time_signed: now,
                fudge: DEFAULT_TSIG_FUDGE_SECS,
                mac: Vec::new(),
                original_id: *original_id,
                error: tsig_error::BADSIG,
                other_data: Vec::new(),
            },
        ),
        TsigError::BadTrunc {
            key_name,
            request_mac,
            original_id,
        } => append_signed_tsig_error(
            response,
            keyring.get(key_name),
            request_mac,
            TsigRecord {
                key_name: key_name.clone(),
                algorithm_name: key_name.clone(),
                time_signed: now,
                fudge: DEFAULT_TSIG_FUDGE_SECS,
                mac: Vec::new(),
                original_id: *original_id,
                error: tsig_error::BADTRUNC,
                other_data: Vec::new(),
            },
        ),
        TsigError::BadTime {
            key_name,
            client_time_signed,
            client_fudge,
            request_mac,
            original_id,
        } => append_signed_tsig_error(
            response,
            keyring.get(key_name),
            request_mac,
            TsigRecord {
                key_name: key_name.clone(),
                algorithm_name: key_name.clone(),
                time_signed: *client_time_signed,
                fudge: *client_fudge,
                mac: Vec::new(),
                original_id: *original_id,
                error: tsig_error::BADTIME,
                other_data: encode_u48_be(now).to_vec(),
            },
        ),
    }
}

/// Sign `record` with `key`, whose names it takes, and append it (§5.3.2).
fn append_signed_tsig_error(
    response: &mut Vec<u8>,
    key: Option<&TsigKey>,
    request_mac: &[u8],
    mut record: TsigRecord,
) -> anyhow::Result<()> {
    let Some(key) = key else {
        return Ok(());
    };
    record.key_name = key.name.clone();
    record.algorithm_name = key.algorithm.dns_name();
    record.mac = compute_tsig_mac(
        key,
        Some(request_mac),
        &[],
        response,
        record.original_id,
        record.time_signed,
        record.fudge,
        record.error,
        &record.other_data,
        false,
    );
    // A BADTRUNC reply keeps its full MAC, as a hint of an accepted size
    // (§5.4.4); BADTIME copies the size of the request, like any other reply.
    if record.error != tsig_error::BADTRUNC {
        record.mac.truncate(request_mac.len());
    }
    append_tsig_rr(response, &record)
}

/// Stateful RFC 8945 §5.3.1 multi-message TSIG response signer for single
/// responses and multi-message AXFR/IXFR streams.
pub struct TsigResponseSigner {
    key: TsigKey,
    prior_mac: Vec<u8>,
    original_id: u16,
    fudge: u16,
    message_index: usize,
}

impl TsigResponseSigner {
    pub fn from_verified(verified: &VerifiedTsig) -> Self {
        Self {
            key: verified.key.clone(),
            prior_mac: verified.request_mac.clone(),
            original_id: verified.original_id,
            fudge: verified.fudge,
            message_index: 0,
        }
    }

    /// Sign the next response message in sequence and advance the MAC chain.
    /// Each MAC is as long as the one of the request: RFC 8945 leaves the size
    /// open, but BIND 9.20.30 refuses a reply with any other size.
    pub fn sign_next_at(&mut self, response: &mut Vec<u8>, now_unix: u64) -> anyhow::Result<()> {
        let timers_only = self.message_index > 0;
        let mut mac = compute_tsig_mac(
            &self.key,
            Some(&self.prior_mac),
            &[],
            response,
            self.original_id,
            now_unix,
            self.fudge,
            tsig_error::NOERROR,
            &[],
            timers_only,
        );
        mac.truncate(self.prior_mac.len());
        let rec = TsigRecord {
            key_name: self.key.name.clone(),
            algorithm_name: self.key.algorithm.dns_name(),
            time_signed: now_unix,
            fudge: self.fudge,
            mac: mac.clone(),
            original_id: self.original_id,
            error: tsig_error::NOERROR,
            other_data: Vec::new(),
        };
        append_tsig_rr(response, &rec)?;
        self.prior_mac = mac;
        self.message_index += 1;
        Ok(())
    }

    pub fn sign_next(&mut self, response: &mut Vec<u8>) -> anyhow::Result<()> {
        self.sign_next_at(response, current_unix_secs())
    }
}

/// Stateful RFC 8945 §5.3.1 verifier for single or multi-message TSIG responses.
pub struct TsigResponseVerifier {
    key: TsigKey,
    prior_mac: Vec<u8>,
    message_index: usize,
    /// Messages without a TSIG since the last signed one, as received.
    unsigned_messages: Vec<u8>,
    unsigned_count: usize,
}

impl TsigResponseVerifier {
    pub fn new(key: TsigKey, request_mac: Vec<u8>) -> Self {
        Self {
            key,
            prior_mac: request_mac,
            message_index: 0,
            unsigned_messages: Vec::new(),
            unsigned_count: 0,
        }
    }

    /// Check the next message and return it without its TSIG. After the first
    /// message, up to 99 messages in a row may have no TSIG: the next signed
    /// message authenticates them, so use nothing before
    /// [`Self::ends_signed`] is true.
    pub fn verify_next_at(
        &mut self,
        wire: &[u8],
        now_unix: u64,
    ) -> Result<Vec<u8>, TsigResponseError> {
        let extracted = extract_tsig(wire).map_err(|error| match error {
            TsigError::FormatError(reason) => TsigResponseError::Format(reason),
            _ => TsigResponseError::Format("malformed TSIG"),
        })?;
        let Some(extracted) = extracted else {
            if self.message_index == 0 {
                return Err(TsigResponseError::Format("missing TSIG on signed response"));
            }
            if self.unsigned_count == MAX_UNSIGNED_INTERMEDIARY_MESSAGES {
                return Err(TsigResponseError::Format(
                    "more than 99 messages in a row without a TSIG",
                ));
            }
            self.unsigned_count += 1;
            self.unsigned_messages.extend_from_slice(wire);
            return Ok(wire.to_vec());
        };
        let rec = &extracted.record;
        let server_error = |signed| TsigResponseError::Server {
            error: rec.error,
            signed,
            server_time: (rec.error == tsig_error::BADTIME && rec.other_data.len() == 6)
                .then(|| decode_u48_be(&rec.other_data)),
        };
        if rec.mac.is_empty() && rec.error != tsig_error::NOERROR {
            return Err(server_error(false));
        }
        if rec.key_name != self.key.name
            || TsigAlgorithm::parse(&rec.algorithm_name.to_dotted()) != Some(self.key.algorithm)
        {
            return Err(TsigResponseError::WrongKey);
        }
        if !self.key.algorithm.allows_mac_len(rec.mac.len()) {
            return Err(TsigResponseError::Format("TSIG MAC size is not allowed"));
        }
        let expected = compute_tsig_mac(
            &self.key,
            Some(&self.prior_mac),
            &self.unsigned_messages,
            &extracted.unsigned_message,
            rec.original_id,
            rec.time_signed,
            rec.fudge,
            rec.error,
            &rec.other_data,
            self.message_index > 0,
        );
        if !bool::from(expected[..rec.mac.len()].ct_eq(&rec.mac)) {
            return Err(TsigResponseError::BadMac);
        }
        if rec.error != tsig_error::NOERROR {
            return Err(server_error(true));
        }
        if now_unix.abs_diff(rec.time_signed) > u64::from(rec.fudge) {
            return Err(TsigResponseError::ClockSkew {
                time_signed: rec.time_signed,
            });
        }
        // This server never truncates its MACs, so a shorter one than the
        // local policy accepts is not from a peer that agreed to it.
        if rec.mac.len() < self.key.algorithm.policy_min_mac_len() {
            return Err(TsigResponseError::Format("TSIG MAC is too short"));
        }
        self.prior_mac = rec.mac.clone();
        self.message_index += 1;
        self.unsigned_messages.clear();
        self.unsigned_count = 0;
        Ok(extracted.unsigned_message)
    }

    /// Whether the last message had a valid TSIG, so that every message up to
    /// it is authenticated (RFC 8945 §5.3.1).
    pub fn ends_signed(&self) -> bool {
        self.message_index > 0 && self.unsigned_count == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::header::Header;
    use crate::protocol::message::Message;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::{Question, RecordClass, RecordType};

    fn sample_query_wire(id: u16) -> Vec<u8> {
        Message {
            header: Header {
                id,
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
                name: DnsName::from_str("example.test.").unwrap(),
                qtype: RecordType::Unknown(252), // AXFR
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode()
    }

    fn test_key(alg: TsigAlgorithm) -> TsigKey {
        TsigKey::new(
            DnsName::from_str("xfr-key.example.test.").unwrap(),
            alg,
            vec![0x11u8; 32],
        )
        .unwrap()
    }

    #[test]
    fn tsig_request_and_multimessage_chain_roundtrip_all_algorithms() {
        let now = 1_750_000_000u64;
        for alg in [
            TsigAlgorithm::HmacSha1,
            TsigAlgorithm::HmacSha256,
            TsigAlgorithm::HmacSha384,
            TsigAlgorithm::HmacSha512,
        ] {
            let key = test_key(alg);
            let mut ring = TsigKeyRing::new();
            ring.insert(key.clone());

            let mut req = sample_query_wire(0x1234);
            let req_mac = sign_request_at(&mut req, &key, now, 300).unwrap();
            assert_eq!(req_mac.len(), alg.digest_len());

            let extracted = extract_tsig(&req).unwrap().expect("TSIG present");
            let verified = verify_request_at(&extracted, &ring, now + 42).unwrap();
            assert_eq!(verified.original_id, 0x1234);

            // Multi-message AXFR chain (3 consecutive signed messages).
            let mut signer = TsigResponseSigner::from_verified(&verified);
            let mut verifier = TsigResponseVerifier::new(key.clone(), req_mac);
            for idx in 0..3u16 {
                let mut resp = sample_query_wire(0x1234);
                resp[2] |= 0x84; // QR=1, AA=1
                resp[0..2].copy_from_slice(&(0x1234 + idx).to_be_bytes());
                signer.sign_next_at(&mut resp, now + 42).unwrap();
                let verified_msg = verifier.verify_next_at(&resp, now + 42).unwrap();
                assert!(verifier.ends_signed());
                assert_eq!(verified_msg[10..12], [0, 0]);
            }
        }
    }

    #[test]
    fn tsig_rejects_badkey_badsig_badtime_and_nonfinal_tsig() {
        let now = 1_750_000_000u64;
        let key = test_key(TsigAlgorithm::HmacSha256);
        let mut ring = TsigKeyRing::new();
        ring.insert(key.clone());

        // 1. Tampered query byte -> BADSIG.
        let mut tampered = sample_query_wire(0x5678);
        sign_request_at(&mut tampered, &key, now, 300).unwrap();
        tampered[13] ^= 0x01;
        let ex = extract_tsig(&tampered).unwrap().unwrap();
        assert!(matches!(
            verify_request_at(&ex, &ring, now),
            Err(TsigError::BadSig { .. })
        ));

        // 2. Clock skew beyond fudge -> BADTIME + signed error response with 48-bit server time.
        let mut skewed = sample_query_wire(0x5678);
        sign_request_at(&mut skewed, &key, now - 600, 300).unwrap();
        let ex_time = extract_tsig(&skewed).unwrap().unwrap();
        let err_time = verify_request_at(&ex_time, &ring, now).unwrap_err();
        assert!(matches!(err_time, TsigError::BadTime { .. }));
        let mut err_resp = sample_query_wire(0x5678);
        err_resp[2] |= 0x80;
        err_resp[3] = (err_resp[3] & 0xF0) | u8::from(Rcode::NotAuth);
        append_tsig_error_response(&mut err_resp, &err_time, &ring).unwrap();
        let err_ex = extract_tsig(&err_resp).unwrap().unwrap();
        assert_eq!(err_ex.record.error, tsig_error::BADTIME);
        assert_eq!(err_ex.record.other_data.len(), 6);
        assert!(!err_ex.record.mac.is_empty());

        // 3. Unknown key -> BADKEY.
        let unknown = TsigKey::new(
            DnsName::from_str("unknown.example.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            vec![0x22u8; 32],
        )
        .unwrap();
        let mut unknown_req = sample_query_wire(0x9999);
        sign_request_at(&mut unknown_req, &unknown, now, 300).unwrap();
        let ex_unknown = extract_tsig(&unknown_req).unwrap().unwrap();
        assert!(matches!(
            verify_request_at(&ex_unknown, &ring, now),
            Err(TsigError::BadKey { .. })
        ));

        // 4. H4 break-test: server caps client-requested fudge to DEFAULT_TSIG_FUDGE_SECS (300s),
        // rejecting a 600s-old replayed request even if the client set fudge=65535.
        let mut wide_fudge = sample_query_wire(0x7777);
        sign_request_at(&mut wide_fudge, &key, now - 600, u16::MAX).unwrap();
        let ex_wide = extract_tsig(&wide_fudge).unwrap().unwrap();
        assert!(matches!(
            verify_request_at(&ex_wide, &ring, now),
            Err(TsigError::BadTime { .. })
        ));
    }

    /// Cut or extend the MAC of a signed message to `len` octets.
    fn with_mac_len(wire: &[u8], len: usize) -> Vec<u8> {
        let mut tsig = extract_tsig(wire).unwrap().unwrap();
        tsig.record.mac.resize(len, 0);
        append_tsig_rr(&mut tsig.unsigned_message, &tsig.record).unwrap();
        tsig.unsigned_message
    }

    #[test]
    fn rfc8945_mac_sizes_are_accepted_refused_or_malformed() {
        let now = current_unix_secs();
        for (alg, accepted, too_short, malformed) in [
            (
                TsigAlgorithm::HmacSha1,
                &[12, 20][..],
                &[10, 11][..],
                &[0, 9, 21][..],
            ),
            (TsigAlgorithm::HmacSha256, &[16, 32], &[], &[0, 15, 33]),
            (TsigAlgorithm::HmacSha384, &[24, 48], &[], &[0, 23, 49]),
            (TsigAlgorithm::HmacSha512, &[32, 64], &[], &[0, 31, 65]),
        ] {
            let key = test_key(alg);
            let mut ring = TsigKeyRing::new();
            ring.insert(key.clone());
            let mut request = sample_query_wire(7);
            sign_request_at(&mut request, &key, now, 300).unwrap();
            let check = |len| {
                let tsig = extract_tsig(&with_mac_len(&request, len)).unwrap().unwrap();
                verify_request_at(&tsig, &ring, now)
            };

            for &len in accepted {
                // Every reply covers the truncated MAC and has one of its size.
                let verified = check(len).unwrap();
                assert_eq!(verified.request_mac.len(), len);
                let mac = || verified.request_mac.clone();
                let mut signer = TsigResponseSigner::from_verified(&verified);
                let mut verifier = TsigResponseVerifier::new(key.clone(), mac());
                let mut sign = || {
                    let mut reply = sample_query_wire(7);
                    signer.sign_next_at(&mut reply, now).unwrap();
                    let tsig = extract_tsig(&reply).unwrap().unwrap();
                    assert_eq!(tsig.record.mac.len(), len, "{alg:?}");
                    reply
                };
                let reply = sign();
                verifier.verify_next_at(&reply, now).unwrap();
                verifier.verify_next_at(&sign(), now).unwrap();

                // So has the reply to a request with a wrong time.
                let late = extract_tsig(&with_mac_len(&request, len)).unwrap().unwrap();
                let error = verify_request_at(&late, &ring, now + 1000).unwrap_err();
                assert!(matches!(error, TsigError::BadTime { .. }), "{error:?}");
                let mut bad_time = sample_query_wire(7);
                append_tsig_error_response(&mut bad_time, &error, &ring).unwrap();
                let tsig = extract_tsig(&bad_time).unwrap().unwrap();
                assert_eq!(tsig.record.mac.len(), len, "{alg:?}");
                assert!(matches!(
                    TsigResponseVerifier::new(key.clone(), mac()).verify_next_at(&bad_time, now),
                    Err(TsigResponseError::Server { signed: true, .. })
                ));

                for &len in malformed.iter().chain(too_short) {
                    assert!(
                        TsigResponseVerifier::new(key.clone(), mac())
                            .verify_next_at(&with_mac_len(&reply, len), now)
                            .is_err()
                    );
                }
            }
            for &len in malformed {
                let error = check(len).unwrap_err();
                assert!(matches!(error, TsigError::FormatError(_)), "{alg:?} {len}");
            }
            for &len in too_short {
                // The client can verify the BADTRUNC reply (RFC 8945 §5.3.2).
                let error = check(len).unwrap_err();
                let TsigError::BadTrunc { request_mac, .. } = &error else {
                    panic!("{error:?}");
                };
                let mut reply = sample_query_wire(7);
                append_tsig_error_response(&mut reply, &error, &ring).unwrap();
                assert_eq!(
                    TsigResponseVerifier::new(key.clone(), request_mac.clone())
                        .verify_next_at(&reply, now),
                    Err(TsigResponseError::Server {
                        error: tsig_error::BADTRUNC,
                        signed: true,
                        server_time: None,
                    })
                );
            }
        }
    }

    #[test]
    fn rfc8945_client_reports_server_errors_and_wrong_keys() {
        let now = current_unix_secs();
        let key = test_key(TsigAlgorithm::HmacSha256);
        let mut ring = TsigKeyRing::new();
        ring.insert(key.clone());
        let mut late = sample_query_wire(7);
        let mac = sign_request_at(&mut late, &key, now - 900, 300).unwrap();
        let reply_to = |wire: &[u8], ring: &TsigKeyRing| {
            let tsig = extract_tsig(wire).unwrap().unwrap();
            let error = verify_request_at(&tsig, ring, now).unwrap_err();
            let mut reply = sample_query_wire(7);
            append_tsig_error_response(&mut reply, &error, ring).unwrap();
            reply
        };
        let verify = |reply: &[u8]| {
            TsigResponseVerifier::new(key.clone(), mac.clone())
                .verify_next_at(reply, now)
                .unwrap_err()
        };

        let error = verify(&reply_to(&late, &ring));
        let TsigResponseError::Server {
            error: tsig_error::BADTIME,
            signed: true,
            server_time: Some(time),
        } = error
        else {
            panic!("{error:?}");
        };
        assert!(time.abs_diff(now) < 60);
        assert!(error.to_string().contains(&time.to_string()));

        assert_eq!(
            verify(&reply_to(&late, &TsigKeyRing::new())),
            TsigResponseError::Server {
                error: tsig_error::BADKEY,
                signed: false,
                server_time: None,
            }
        );

        // Signed by a key that is not the one of the request.
        let other = TsigKey::new(
            DnsName::from_str("other-key.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            vec![0x11; 32],
        )
        .unwrap();
        let mut reply = sample_query_wire(7);
        sign_request_at(&mut reply, &other, now, 300).unwrap();
        assert_eq!(verify(&reply), TsigResponseError::WrongKey);
    }

    #[test]
    fn rfc8945_client_accepts_99_messages_in_a_row_without_a_tsig() {
        let now = current_unix_secs();
        let key = test_key(TsigAlgorithm::HmacSha256);
        // Sign the first and the last message only, as an old server may do.
        let stream = |unsigned: usize| {
            let request_mac = vec![9; 32];
            let mut first = sample_query_wire(1);
            let mut signer = TsigResponseSigner {
                key: key.clone(),
                prior_mac: request_mac.clone(),
                original_id: 1,
                fudge: 300,
                message_index: 0,
            };
            signer.sign_next_at(&mut first, now).unwrap();
            let middle: Vec<Vec<u8>> = (0..unsigned)
                .map(|id| sample_query_wire(id as u16))
                .collect();
            let mut last = sample_query_wire(1);
            let mac = compute_tsig_mac(
                &key,
                Some(&signer.prior_mac),
                &middle.concat(),
                &last,
                1,
                now,
                300,
                0,
                &[],
                true,
            );
            let record = TsigRecord {
                mac,
                other_data: Vec::new(),
                ..extract_tsig(&first).unwrap().unwrap().record
            };
            append_tsig_rr(&mut last, &record).unwrap();
            (request_mac, first, middle, last)
        };

        let (mac, first, middle, last) = stream(99);
        let mut verifier = TsigResponseVerifier::new(key.clone(), mac.clone());
        assert!(!verifier.ends_signed());
        verifier.verify_next_at(&first, now).unwrap();
        for message in &middle {
            assert_eq!(&verifier.verify_next_at(message, now).unwrap(), message);
            assert!(!verifier.ends_signed());
        }
        verifier.verify_next_at(&last, now).unwrap();
        assert!(verifier.ends_signed());

        // A changed unsigned message breaks the next signature.
        let mut verifier = TsigResponseVerifier::new(key.clone(), mac);
        verifier.verify_next_at(&first, now).unwrap();
        for message in &middle {
            let mut message = message.clone();
            message[1] ^= 1;
            verifier.verify_next_at(&message, now).unwrap();
        }
        assert_eq!(
            verifier.verify_next_at(&last, now),
            Err(TsigResponseError::BadMac)
        );

        let (mac, first, middle, _) = stream(100);
        let mut verifier = TsigResponseVerifier::new(key.clone(), mac.clone());
        verifier.verify_next_at(&first, now).unwrap();
        let results: Vec<bool> = middle
            .iter()
            .map(|message| verifier.verify_next_at(message, now).is_ok())
            .collect();
        assert_eq!(results.iter().position(|ok| !ok), Some(99));
        // The first message must be signed.
        assert!(
            TsigResponseVerifier::new(key, mac)
                .verify_next_at(&middle[0], now)
                .is_err()
        );
    }
}
