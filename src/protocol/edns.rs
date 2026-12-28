//! EDNS(0) support (RFC 6891) — wire primitives plus a process-wide
//! runtime knob for the server's advertised UDP payload size. The runtime
//! is initialised once at startup from [`Config`](crate::config::Config)
//! and read from both listener (inbound responses) and resolver (outbound
//! queries) without threading a parameter through every call site.
//!
//! OPT is a pseudo-RR carried in the additional section. It reuses the normal
//! RR wire layout but repurposes the CLASS and TTL fields:
//!
//! ```text
//!   NAME      .                                (root label, single 0x00)
//!   TYPE      OPT (41)                         (2 bytes)
//!   CLASS     requestor's UDP payload size     (2 bytes)
//!   TTL       ext-rcode(8) | version(8) | DO(1) | Z(15)   (4 bytes)
//!   RDLENGTH  length of RDATA                  (2 bytes)
//!   RDATA     concatenated { code(2), len(2), data } triples
//! ```
//!
//! We strip OPT out of the RR stream at `Message` decode time and store it as
//! `Option<EdnsOpt>` on the message so the rest of the code can ignore the
//! fact that these fields are overloaded.

/// Hard floor that RFC 6891 requires an EDNS responder to accept.
pub const MIN_UDP_PAYLOAD_SIZE: u16 = 512;

/// Safe default advertised UDP payload size. Matches DNS Flag Day 2020 —
/// below the typical ~1500 B Ethernet MTU after IPv6 + UDP headers, which
/// avoids IP fragmentation (and the spoofing risks fragmentation enables).
pub const DEFAULT_UDP_PAYLOAD_SIZE: u16 = 1232;

/// Default privacy cap for RFC 7871 IPv4 EDNS Client Subnet prefixes.
pub const DEFAULT_ECS_IPV4_PREFIX_LEN: u8 = 24;

/// Default privacy cap for RFC 7871 IPv6 EDNS Client Subnet prefixes.
pub const DEFAULT_ECS_IPV6_PREFIX_LEN: u8 = 56;

/// Process-wide EDNS runtime settings. Single-sourced so every path —
/// server responses, outbound recursive queries, truncation calculations —
/// agrees on what "our UDP capacity" and EDNS option policies are.
#[derive(Debug, Clone)]
pub struct EdnsRuntime {
    pub udp_payload_size: u16,
    /// Respond to RFC 7873 / RFC 9018 DNS Cookie options.
    pub cookies_enabled: bool,
    /// When true, UDP queries carrying a client-only or invalid server cookie
    /// receive `BADCOOKIE` (extended RCODE 23) with a fresh server cookie.
    /// TCP and DoT queries never receive `BADCOOKIE` per RFC 7873 §5.2.3.
    pub cookies_require_valid: bool,
    /// Stateless SipHash-2-4 RFC 9018 cookie generator and verifier.
    pub cookie_engine: super::cookie::CookieEngine,
    /// Optional RFC 5001 Name Server Identifier bytes returned when a client
    /// sends an NSID option. `None` disables NSID replies.
    pub nsid: Option<Vec<u8>>,
    /// Respond to RFC 7828 `edns-tcp-keepalive` options over TCP and DoT.
    pub tcp_keepalive_enabled: bool,
    /// Emit RFC 8914 Extended DNS Error options on EDNS responses.
    pub extended_dns_errors: bool,
    /// Opt-in RFC 7871 EDNS Client Subnet (ECS) handling (disabled by default).
    pub ecs_enabled: bool,
    /// Maximum IPv4 prefix length preserved for ECS privacy clamping (default /24).
    pub ecs_ipv4_prefix_len: u8,
    /// Maximum IPv6 prefix length preserved for ECS privacy clamping (default /56).
    pub ecs_ipv6_prefix_len: u8,
}

impl Default for EdnsRuntime {
    fn default() -> Self {
        Self {
            udp_payload_size: DEFAULT_UDP_PAYLOAD_SIZE,
            cookies_enabled: true,
            cookies_require_valid: false,
            cookie_engine: super::cookie::CookieEngine::random(),
            nsid: None,
            tcp_keepalive_enabled: true,
            extended_dns_errors: true,
            ecs_enabled: false,
            ecs_ipv4_prefix_len: DEFAULT_ECS_IPV4_PREFIX_LEN,
            ecs_ipv6_prefix_len: DEFAULT_ECS_IPV6_PREFIX_LEN,
        }
    }
}

impl EdnsRuntime {
    /// The size of a buffer for one UDP message: at least what this server
    /// tells its peers that it can receive (RFC 6891 section 6.2.3).
    pub fn udp_receive_size(&self) -> usize {
        usize::from(self.udp_payload_size).max(4096)
    }

    /// Clamp to RFC-legal bounds. Under 512 is a protocol violation;
    /// pragmatic upper bound of 65535 (u16 max) matches OPT CLASS field.
    pub fn from_config(udp_payload_size: u16) -> Self {
        Self {
            udp_payload_size: udp_payload_size.max(MIN_UDP_PAYLOAD_SIZE),
            ..Self::default()
        }
    }
}

static RUNTIME: std::sync::OnceLock<arc_swap::ArcSwap<EdnsRuntime>> = std::sync::OnceLock::new();

fn runtime_slot() -> &'static arc_swap::ArcSwap<EdnsRuntime> {
    RUNTIME.get_or_init(|| arc_swap::ArcSwap::from_pointee(EdnsRuntime::default()))
}

/// Install the runtime configuration. Called at startup by `server::run`.
pub fn install_runtime(rt: EdnsRuntime) {
    runtime_slot().store(std::sync::Arc::new(rt));
}

/// Get a lock-free guard to the current EDNS runtime. Falls back to
/// `EdnsRuntime::default()` if nothing has been installed — lets tests and
/// CLI tools exercise the EDNS paths without standing up the full server.
pub fn runtime() -> arc_swap::Guard<std::sync::Arc<EdnsRuntime>> {
    runtime_slot().load()
}

/// Low 4 bits of RFC 7873 `BADCOOKIE` (extended RCODE 23 = `(1 << 4) | 7`).
pub const BADCOOKIE_RCODE_LO: u8 = 7;
/// Upper 8 bits of RFC 7873 `BADCOOKIE` carried in OPT `extended_rcode`.
pub const BADCOOKIE_EXTENDED_RCODE_HI: u8 = 1;

/// EDNS option codes referenced by protocol consumers and tests.
#[allow(dead_code)]
pub mod opt_code {
    /// RFC 5001 Name Server Identifier (NSID).
    pub const NSID: u16 = 3;
    /// RFC 7871 EDNS Client Subnet (parsed/preserved opaquely).
    pub const CLIENT_SUBNET: u16 = 8;
    /// RFC 7873 / RFC 9018 DNS Cookie.
    pub const COOKIE: u16 = 10;
    /// RFC 7828 edns-tcp-keepalive.
    pub const TCP_KEEPALIVE: u16 = 11;
    /// RFC 8914 Extended DNS Error (EDE).
    pub const EXTENDED_DNS_ERROR: u16 = 15;
    /// RFC 8914 info-code 6, DNSSEC Bogus; sent with an EXTRA-TEXT when
    /// validation stops at the per-response work limit.
    pub const EDE_DNSSEC_BOGUS: u16 = 6;
    pub const EDE_UNSUPPORTED_NSEC3_ITERATIONS: u16 = 27;
}

/// RFC 8914 Extended DNS Error (EDE) INFO-CODE values.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum EdeCode {
    Other = 0,
    UnsupportedDnskeyAlgorithm = 1,
    UnsupportedDsDigestType = 2,
    StaleAnswer = 3,
    ForgedAnswer = 4,
    DnssecIndeterminate = 5,
    DnssecBogus = 6,
    SignatureExpired = 7,
    SignatureNotYetValid = 8,
    DnskeyMissing = 9,
    RrsigsMissing = 10,
    NoZoneKeyBitSet = 11,
    NsecMissing = 12,
    CachedError = 13,
    NotReady = 14,
    Blocked = 15,
    Prohibited = 18,
    StaleNxdomainAnswer = 19,
    NotAuthoritative = 20,
    NotSupported = 21,
    NoReachableAuthority = 22,
    NetworkError = 23,
    InvalidData = 24,
    UnsupportedNsec3Iterations = 27,
    /// RFC 9824 section 3.5: a type that is never data was asked for.
    InvalidQueryType = 30,
}

impl EdeCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// A single EDNS option, kept opaque by the wire layer. Option-specific
/// semantics are implemented only by explicit protocol consumers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

impl EdnsOption {
    /// Construct an RFC 8914 Extended DNS Error option (`info_code || extra_text`).
    pub fn extended_dns_error(code: EdeCode, extra_text: &str) -> Self {
        let mut data = Vec::with_capacity(2 + extra_text.len());
        data.extend_from_slice(&code.as_u16().to_be_bytes());
        data.extend_from_slice(extra_text.as_bytes());
        Self {
            code: opt_code::EXTENDED_DNS_ERROR,
            data,
        }
    }

    /// Construct an RFC 7828 `edns-tcp-keepalive` option with timeout in units of 100 ms.
    pub fn tcp_keepalive(timeout_100ms: u16) -> Self {
        Self {
            code: opt_code::TCP_KEEPALIVE,
            data: timeout_100ms.to_be_bytes().to_vec(),
        }
    }

    /// The timeout of a server's RFC 7828 `edns-tcp-keepalive` option.
    pub fn tcp_keepalive_timeout(&self) -> Option<std::time::Duration> {
        let units = <[u8; 2]>::try_from(self.data.as_slice()).ok()?;
        (self.code == opt_code::TCP_KEEPALIVE)
            .then(|| std::time::Duration::from_millis(u64::from(u16::from_be_bytes(units)) * 100))
    }

    /// Construct an RFC 5001 NSID option carrying the configured server identifier bytes.
    pub fn nsid(id: &[u8]) -> Self {
        Self {
            code: opt_code::NSID,
            data: id.to_vec(),
        }
    }

    /// Construct an RFC 7873 / RFC 9018 COOKIE option carrying client + server cookies.
    pub fn cookie(client_cookie: [u8; 8], server_cookie: [u8; 16]) -> Self {
        Self {
            code: opt_code::COOKIE,
            data: super::cookie::CookieEngine::encode_option_data(client_cookie, server_cookie),
        }
    }

    /// Construct an RFC 7871 EDNS Client Subnet (ECS) option.
    pub fn client_subnet(ecs: &ClientSubnet) -> Self {
        Self {
            code: opt_code::CLIENT_SUBNET,
            data: ecs.encode(),
        }
    }

    /// Extract the 16-bit RFC 8914 EDE INFO-CODE when this is a valid EDE option.
    pub fn ede_info_code(&self) -> Option<u16> {
        if self.code == opt_code::EXTENDED_DNS_ERROR && self.data.len() >= 2 {
            Some(u16::from_be_bytes([self.data[0], self.data[1]]))
        } else {
            None
        }
    }
}

/// RFC 7871 EDNS Client Subnet (ECS) option (code 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSubnet {
    /// IANA Address Family Number: `1` (IPv4) or `2` (IPv6).
    pub family: u16,
    /// Significant leftmost bits of the client address (`0..=32` for IPv4, `0..=128` for IPv6).
    pub source_prefix_len: u8,
    /// Scope prefix length (`0` in queries; `0` in responses means valid for all addresses).
    pub scope_prefix_len: u8,
    /// Truncated address bytes (`ceil(source_prefix_len / 8)` octets, trailing bits zeroed).
    pub address: Vec<u8>,
}

impl ClientSubnet {
    pub const FAMILY_IPV4: u16 = 1;
    pub const FAMILY_IPV6: u16 = 2;

    fn max_bits_for_family(family: u16) -> Result<u8, &'static str> {
        match family {
            Self::FAMILY_IPV4 => Ok(32),
            Self::FAMILY_IPV6 => Ok(128),
            _ => Err("unsupported ECS address family"),
        }
    }

    fn mask_trailing_bits(bytes: &mut [u8], prefix_len: u8) {
        let rem = prefix_len % 8;
        if rem != 0
            && let Some(last) = bytes.last_mut()
        {
            *last &= 0xFFu8 << (8 - rem);
        }
    }

    fn has_nonzero_trailing_bits(bytes: &[u8], prefix_len: u8) -> bool {
        let rem = prefix_len % 8;
        if rem != 0
            && let Some(last) = bytes.last()
        {
            return (*last & !(0xFFu8 << (8 - rem))) != 0;
        }
        false
    }

    /// Decode an RFC 7871 §6 ECS option from wire bytes (lenient: masks trailing host bits).
    pub fn decode(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 4 {
            return Err("ECS option shorter than 4-byte header");
        }
        let family = u16::from_be_bytes([data[0], data[1]]);
        let max_bits = Self::max_bits_for_family(family)?;
        let source_prefix_len = data[2];
        let scope_prefix_len = data[3];
        if source_prefix_len > max_bits {
            return Err("ECS source prefix length exceeds address family size");
        }
        if scope_prefix_len > max_bits {
            return Err("ECS scope prefix length exceeds address family size");
        }
        let expected_addr_len = usize::from(source_prefix_len).div_ceil(8);
        if data.len() != 4 + expected_addr_len {
            return Err("ECS address length does not match source prefix length");
        }
        let mut address = data[4..].to_vec();
        Self::mask_trailing_bits(&mut address, source_prefix_len);
        Ok(Self {
            family,
            source_prefix_len,
            scope_prefix_len,
            address,
        })
    }

    /// Decode and strictly validate an RFC 7871 §6 ECS option from a client query,
    /// rejecting non-zero `SCOPE PREFIX-LENGTH` and non-zero trailing host bits
    /// (mapped to `FORMERR`).
    pub fn decode_query(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 4 {
            return Err("ECS option shorter than 4-byte header");
        }
        let family = u16::from_be_bytes([data[0], data[1]]);
        let max_bits = Self::max_bits_for_family(family)?;
        let source_prefix_len = data[2];
        let scope_prefix_len = data[3];
        if source_prefix_len > max_bits {
            return Err("ECS source prefix length exceeds address family size");
        }
        if scope_prefix_len != 0 {
            return Err("RFC 7871 §6 requires scope prefix length 0 in queries");
        }
        let expected_addr_len = usize::from(source_prefix_len).div_ceil(8);
        if data.len() != 4 + expected_addr_len {
            return Err("ECS address length does not match source prefix length");
        }
        let address = data[4..].to_vec();
        if Self::has_nonzero_trailing_bits(&address, source_prefix_len) {
            return Err("RFC 7871 §6 requires trailing host bits in ECS query address to be 0");
        }
        Ok(Self {
            family,
            source_prefix_len,
            scope_prefix_len: 0,
            address,
        })
    }

    /// Parse a CIDR string (e.g. `198.51.100.0/24` or `2001:db8::/32`) into a
    /// canonical `ClientSubnet` with `scope_prefix_len = 0`.
    pub fn from_cidr(cidr: &str) -> Result<Self, &'static str> {
        let (addr_str, prefix_str) = cidr
            .split_once('/')
            .ok_or("ECS CIDR must be in address/prefix form")?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| "invalid ECS CIDR prefix length")?;
        let ip: std::net::IpAddr = addr_str
            .parse()
            .map_err(|_| "invalid ECS CIDR IP address")?;
        let (family, full_bytes, max_bits) = match ip {
            std::net::IpAddr::V4(v4) => (Self::FAMILY_IPV4, v4.octets().to_vec(), 32u8),
            std::net::IpAddr::V6(v6) => (Self::FAMILY_IPV6, v6.octets().to_vec(), 128u8),
        };
        if prefix_len > max_bits {
            return Err("ECS CIDR prefix length exceeds address family size");
        }
        let byte_len = usize::from(prefix_len).div_ceil(8);
        let mut address = full_bytes[..byte_len].to_vec();
        Self::mask_trailing_bits(&mut address, prefix_len);
        Ok(Self {
            family,
            source_prefix_len: prefix_len,
            scope_prefix_len: 0,
            address,
        })
    }

    /// Normalized `(family, prefix_len, masked_address)` cache key tuple.
    pub fn prefix_key(&self, prefix_len: u8) -> (u16, u8, Vec<u8>) {
        let max_bits = match self.family {
            Self::FAMILY_IPV4 => 32,
            Self::FAMILY_IPV6 => 128,
            _ => 0,
        };
        let clamped = prefix_len.min(self.source_prefix_len).min(max_bits);
        let byte_len = usize::from(clamped).div_ceil(8);
        let mut addr = self
            .address
            .iter()
            .copied()
            .take(byte_len)
            .collect::<Vec<_>>();
        Self::mask_trailing_bits(&mut addr, clamped);
        (self.family, clamped, addr)
    }

    /// Normalized cache key using this option's `source_prefix_len`.
    pub fn source_prefix_key(&self) -> (u16, u8, Vec<u8>) {
        self.prefix_key(self.source_prefix_len)
    }

    /// Normalized cache key using this option's `scope_prefix_len`.
    pub fn scope_prefix_key(&self) -> (u16, u8, Vec<u8>) {
        self.prefix_key(self.scope_prefix_len)
    }

    /// Returns `true` if `a` and `b` match on their first `bits` bits.
    fn prefixes_match(a: &[u8], b: &[u8], bits: u8) -> bool {
        if bits == 0 {
            return true;
        }
        let full_bytes = usize::from(bits / 8);
        let rem_bits = bits % 8;
        if a.len() < full_bytes || b.len() < full_bytes {
            return false;
        }
        if a[..full_bytes] != b[..full_bytes] {
            return false;
        }
        if rem_bits != 0 {
            let mask = 0xFFu8 << (8 - rem_bits);
            match (a.get(full_bytes), b.get(full_bytes)) {
                (Some(ab), Some(bb)) => (ab & mask) == (bb & mask),
                _ => false,
            }
        } else {
            true
        }
    }

    /// Returns `true` if `ip` falls inside this subnet's `(family, source_prefix_len, address)`.
    pub fn matches_ip(&self, ip: std::net::IpAddr) -> bool {
        match (self.family, ip) {
            (Self::FAMILY_IPV4, std::net::IpAddr::V4(v4)) => {
                Self::prefixes_match(&self.address, &v4.octets(), self.source_prefix_len)
            }
            (Self::FAMILY_IPV6, std::net::IpAddr::V6(v6)) => {
                Self::prefixes_match(&self.address, &v6.octets(), self.source_prefix_len)
            }
            _ => false,
        }
    }

    /// Returns `true` if `self` (a rule subnet) matches a query `ClientSubnet`.
    /// A query with a shorter prefix than the rule cannot be guaranteed to lie
    /// inside the rule subnet and returns `false`.
    pub fn matches_subnet(&self, query: &ClientSubnet) -> bool {
        if self.family != query.family || query.source_prefix_len < self.source_prefix_len {
            return false;
        }
        Self::prefixes_match(&self.address, &query.address, self.source_prefix_len)
    }

    /// RFC 7871 §7.3.1: returns `true` if a cached response carrying `self`
    /// (with `scope_prefix_len`) is valid for a query carrying `query`.
    pub fn covers(&self, query: &ClientSubnet) -> bool {
        if self.scope_prefix_len == 0 {
            return true;
        }
        if self.family != query.family || query.source_prefix_len < self.scope_prefix_len {
            return false;
        }
        Self::prefixes_match(&self.address, &query.address, self.scope_prefix_len)
    }

    /// Encode this ECS option to wire RDATA bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.address.len());
        out.extend_from_slice(&self.family.to_be_bytes());
        out.push(self.source_prefix_len);
        out.push(self.scope_prefix_len);
        out.extend_from_slice(&self.address);
        out
    }

    /// Build an RFC 7871 §7.3.1 global-scope response ECS option echoing the
    /// query's `FAMILY`, `SOURCE PREFIX-LENGTH`, and masked `ADDRESS` with
    /// `SCOPE PREFIX-LENGTH = 0` (suitable for all client addresses).
    pub fn to_global_scope_response(&self) -> Self {
        Self {
            family: self.family,
            source_prefix_len: self.source_prefix_len,
            scope_prefix_len: 0,
            address: self.address.clone(),
        }
    }

    /// Build a response ECS option echoing this query's address/prefix with
    /// the given `scope_prefix_len`.
    pub fn with_scope(&self, scope_prefix_len: u8) -> Self {
        let max_bits = match self.family {
            Self::FAMILY_IPV4 => 32,
            Self::FAMILY_IPV6 => 128,
            _ => 0,
        };
        Self {
            family: self.family,
            source_prefix_len: self.source_prefix_len,
            scope_prefix_len: scope_prefix_len.min(max_bits),
            address: self.address.clone(),
        }
    }

    /// Clamp this ECS prefix to the configured IPv4/IPv6 privacy caps (RFC 7871 §7.1.2).
    /// Preserves `source_prefix_len == 0` (explicit client privacy opt-out).
    pub fn truncate_for_privacy(&self, max_v4: u8, max_v6: u8) -> Self {
        let cap = match self.family {
            Self::FAMILY_IPV4 => max_v4.min(32),
            Self::FAMILY_IPV6 => max_v6.min(128),
            _ => 0,
        };
        let clamped_len = self.source_prefix_len.min(cap);
        let byte_len = usize::from(clamped_len).div_ceil(8);
        let mut address = self
            .address
            .iter()
            .copied()
            .take(byte_len)
            .collect::<Vec<_>>();
        Self::mask_trailing_bits(&mut address, clamped_len);
        Self {
            family: self.family,
            source_prefix_len: clamped_len,
            scope_prefix_len: 0,
            address,
        }
    }

    /// Construct a privacy-capped ECS option from a client IP address.
    pub fn from_client_ip(ip: std::net::IpAddr, max_v4: u8, max_v6: u8) -> Self {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let prefix = max_v4.min(32);
                let byte_len = usize::from(prefix).div_ceil(8);
                let mut address = v4.octets()[..byte_len].to_vec();
                Self::mask_trailing_bits(&mut address, prefix);
                Self {
                    family: Self::FAMILY_IPV4,
                    source_prefix_len: prefix,
                    scope_prefix_len: 0,
                    address,
                }
            }
            std::net::IpAddr::V6(v6) => {
                let prefix = max_v6.min(128);
                let byte_len = usize::from(prefix).div_ceil(8);
                let mut address = v6.octets()[..byte_len].to_vec();
                Self::mask_trailing_bits(&mut address, prefix);
                Self {
                    family: Self::FAMILY_IPV6,
                    source_prefix_len: prefix,
                    scope_prefix_len: 0,
                    address,
                }
            }
        }
    }
}

/// Parsed EDNS(0) pseudo-record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdnsOpt {
    /// Requestor's advertised UDP payload size (the OPT CLASS field).
    pub udp_payload_size: u16,
    /// Upper 8 bits of the extended 12-bit rcode (RFC 6891 §6.1.3). The low
    /// 4 bits live in the message header.
    pub extended_rcode: u8,
    /// EDNS version. Only 0 is defined; anything else should draw BADVERS.
    pub version: u8,
    /// DNSSEC OK bit (RFC 3225).
    pub dnssec_ok: bool,
    /// Remaining 15 bits of the flags field. Reserved, MUST be sent as 0, but
    /// we preserve them on decode so roundtrip doesn't silently mutate input.
    pub z: u16,
    /// OPT options, in wire order.
    pub options: Vec<EdnsOption>,
}

impl Default for EdnsOpt {
    fn default() -> Self {
        Self {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        }
    }
}

/// The Compact Answers OK flag (RFC 9824 section 5.1): the bit after DO.
pub const COMPACT_ANSWERS_OK: u16 = 0x4000;

#[derive(Debug, thiserror::Error)]
pub enum EdnsError {
    #[error("option header truncated at offset {0}")]
    OptionTruncated(usize),
    #[error("option data length {len} exceeds remaining RDATA at offset {offset}")]
    OptionOverflow { offset: usize, len: usize },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EdnsEncodeError {
    #[error("EDNS option data length {len} exceeds the 65535-octet option limit")]
    OptionDataTooLong { len: usize },
    #[error("EDNS options require {len} octets, exceeding the 65535-octet OPT RDATA limit")]
    OptionsRdataTooLong { len: usize },
}

impl EdnsOpt {
    /// Build an `EdnsOpt` from the raw CLASS and TTL fields of an OPT RR plus
    /// its RDATA. Errors only on malformed option triples; unknown codes pass
    /// through as opaque `EdnsOption`s so we can round-trip future extensions.
    pub fn from_rr_fields(
        class_field: u16,
        ttl_field: u32,
        rdata: &[u8],
    ) -> Result<Self, EdnsError> {
        let extended_rcode = ((ttl_field >> 24) & 0xFF) as u8;
        let version = ((ttl_field >> 16) & 0xFF) as u8;
        let dnssec_ok = (ttl_field & 0x0000_8000) != 0;
        let z = (ttl_field & 0x0000_7FFF) as u16;

        let options = decode_options(rdata)?;

        Ok(Self {
            udp_payload_size: class_field,
            extended_rcode,
            version,
            dnssec_ok,
            z,
            options,
        })
    }

    /// Pack flags into the wire TTL-field layout.
    pub fn ttl_field(&self) -> u32 {
        let mut v: u32 = 0;
        v |= (self.extended_rcode as u32) << 24;
        v |= (self.version as u32) << 16;
        if self.dnssec_ok {
            v |= 0x0000_8000;
        }
        v |= (self.z & 0x7FFF) as u32;
        v
    }

    /// Encode this OPT as a full pseudo-resource-record appended to `buf`.
    /// Emits root name, type=OPT(41), class=payload_size, ttl=flags, rdlen+rdata.
    pub fn encode_rr(&self, buf: &mut Vec<u8>) {
        self.try_encode_rr(buf)
            .expect("EDNS options must fit in the OPT RDATA length field");
    }

    /// Fallibly encode this OPT without truncating option data or RDATA.
    /// The output buffer is left untouched if any option cannot be represented.
    pub fn try_encode_rr(&self, buf: &mut Vec<u8>) -> Result<(), EdnsEncodeError> {
        let rdata_len = self.options.iter().try_fold(0usize, |total, opt| {
            let data_len = opt.data.len();
            if data_len > u16::MAX as usize {
                return Err(EdnsEncodeError::OptionDataTooLong { len: data_len });
            }
            let option_len = 4 + data_len;
            let next = total.saturating_add(option_len);
            if next > u16::MAX as usize {
                return Err(EdnsEncodeError::OptionsRdataTooLong { len: next });
            }
            Ok(next)
        })?;

        buf.push(0x00); // root NAME
        buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT
        buf.extend_from_slice(&self.udp_payload_size.to_be_bytes()); // CLASS
        buf.extend_from_slice(&self.ttl_field().to_be_bytes()); // TTL (flags)

        let rdlen_pos = buf.len();
        buf.extend_from_slice(&[0, 0]); // rdlength placeholder
        let rdata_start = buf.len();

        for opt in &self.options {
            buf.extend_from_slice(&opt.code.to_be_bytes());
            buf.extend_from_slice(&(opt.data.len() as u16).to_be_bytes());
            buf.extend_from_slice(&opt.data);
        }

        debug_assert_eq!(buf.len() - rdata_start, rdata_len);
        buf[rdlen_pos..rdlen_pos + 2].copy_from_slice(&(rdata_len as u16).to_be_bytes());
        Ok(())
    }

    /// True if this OPT requests an EDNS version we don't support; the
    /// listeners answer such queries with BADVERS (RFC 6891 §6.1.3).
    pub fn is_unsupported_version(&self) -> bool {
        self.version != 0
    }

    /// Append an RFC 8914 Extended DNS Error option unless the same one is
    /// already present. One with the same info-code from an upstream server
    /// has another text, and both are kept.
    pub fn push_ede(&mut self, code: EdeCode, extra_text: &str) {
        let option = EdnsOption::extended_dns_error(code, extra_text);
        if !self.options.contains(&option) {
            self.options.push(option);
        }
    }

    /// Return all RFC 8914 EDE info-codes present in this OPT record.
    #[allow(dead_code)]
    pub fn ede_codes(&self) -> Vec<u16> {
        self.options
            .iter()
            .filter_map(EdnsOption::ede_info_code)
            .collect()
    }
}

/// Test-only RAII guard for overriding the global `EdnsRuntime` without
/// racing across parallel unit tests.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) struct ScopedEdnsRuntime {
    previous: std::sync::Arc<EdnsRuntime>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
#[allow(dead_code)]
impl ScopedEdnsRuntime {
    pub(crate) fn install(rt: EdnsRuntime) -> Self {
        static TEST_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        let lock = TEST_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = runtime_slot().swap(std::sync::Arc::new(rt));
        Self {
            previous,
            _lock: lock,
        }
    }
}

#[cfg(test)]
impl Drop for ScopedEdnsRuntime {
    fn drop(&mut self) {
        runtime_slot().store(self.previous.clone());
    }
}

fn decode_options(rdata: &[u8]) -> Result<Vec<EdnsOption>, EdnsError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < rdata.len() {
        if pos + 4 > rdata.len() {
            return Err(EdnsError::OptionTruncated(pos));
        }
        let code = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        let data_start = pos + 4;
        let data_end = data_start + len;
        if data_end > rdata.len() {
            return Err(EdnsError::OptionOverflow { offset: pos, len });
        }
        out.push(EdnsOption {
            code,
            data: rdata[data_start..data_end].to_vec(),
        });
        pos = data_end;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_clamps_below_min_to_512() {
        let rt = EdnsRuntime::from_config(200);
        assert_eq!(rt.udp_payload_size, MIN_UDP_PAYLOAD_SIZE);
    }

    #[test]
    fn runtime_preserves_valid_values() {
        for &sz in &[512u16, 1232, 4096, 16384, 65535] {
            assert_eq!(EdnsRuntime::from_config(sz).udp_payload_size, sz);
        }
    }

    #[test]
    fn receive_buffers_hold_what_the_server_advertises() {
        for (advertised, buffer) in [(512, 4096), (1232, 4096), (4096, 4096), (65535, 65535)] {
            let runtime = EdnsRuntime::from_config(advertised);
            assert_eq!(runtime.udp_receive_size(), buffer);
        }
    }

    #[test]
    fn runtime_default_matches_flag_day() {
        assert_eq!(
            EdnsRuntime::default().udp_payload_size,
            DEFAULT_UDP_PAYLOAD_SIZE
        );
        assert_eq!(DEFAULT_UDP_PAYLOAD_SIZE, 1232);
    }

    #[test]
    fn default_advertises_1232() {
        // DNS Flag Day 2020 convention — stay below common MTU to dodge
        // IP fragmentation. Change requires explicit config.
        assert_eq!(EdnsOpt::default().udp_payload_size, 1232);
    }

    #[test]
    fn ttl_field_packs_extended_rcode_version_do() {
        let opt = EdnsOpt {
            udp_payload_size: 4096,
            extended_rcode: 0x12,
            version: 0x34,
            dnssec_ok: true,
            z: 0,
            options: Vec::new(),
        };
        let ttl = opt.ttl_field();
        assert_eq!(ttl >> 24, 0x12, "extended rcode in high byte");
        assert_eq!((ttl >> 16) & 0xFF, 0x34, "version in next byte");
        assert_eq!(ttl & 0x0000_8000, 0x8000, "DO bit at bit 15 of low half");
    }

    #[test]
    fn from_rr_fields_parses_class_ttl_flags() {
        // CLASS = 4096, extended-rcode=0, version=0, DO=1.
        let ttl = 0x0000_8000;
        let opt = EdnsOpt::from_rr_fields(4096, ttl, &[]).unwrap();
        assert_eq!(opt.udp_payload_size, 4096);
        assert_eq!(opt.extended_rcode, 0);
        assert_eq!(opt.version, 0);
        assert!(opt.dnssec_ok);
        assert!(opt.options.is_empty());
    }

    #[test]
    fn unsupported_version_detected() {
        let opt = EdnsOpt::from_rr_fields(1232, 0x0001_0000, &[]).unwrap();
        assert_eq!(opt.version, 1);
        assert!(opt.is_unsupported_version());
    }

    #[test]
    fn options_roundtrip_opaque() {
        let original = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: true,
            z: 0,
            options: vec![
                EdnsOption {
                    code: opt_code::COOKIE,
                    data: b"12345678".to_vec(),
                },
                EdnsOption {
                    code: opt_code::CLIENT_SUBNET,
                    data: vec![0, 1, 24, 0, 192, 0, 2],
                },
                EdnsOption {
                    code: 0xFFFE,
                    data: vec![0xAA, 0xBB],
                }, // future/unknown
            ],
        };
        let mut rr = Vec::new();
        original.encode_rr(&mut rr);

        // Strip the RR framing (root name + type + class + ttl + rdlen) by hand
        // to isolate the fields the message-level decoder will supply.
        assert_eq!(rr[0], 0x00, "root name");
        assert_eq!(u16::from_be_bytes([rr[1], rr[2]]), 41u16);
        let class = u16::from_be_bytes([rr[3], rr[4]]);
        let ttl = u32::from_be_bytes([rr[5], rr[6], rr[7], rr[8]]);
        let rdlen = u16::from_be_bytes([rr[9], rr[10]]) as usize;
        let rdata = &rr[11..11 + rdlen];

        let decoded = EdnsOpt::from_rr_fields(class, ttl, rdata).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn empty_rdata_roundtrip() {
        let original = EdnsOpt::default();
        let mut rr = Vec::new();
        original.encode_rr(&mut rr);

        let class = u16::from_be_bytes([rr[3], rr[4]]);
        let ttl = u32::from_be_bytes([rr[5], rr[6], rr[7], rr[8]]);
        let rdlen = u16::from_be_bytes([rr[9], rr[10]]) as usize;
        assert_eq!(rdlen, 0);
        let decoded = EdnsOpt::from_rr_fields(class, ttl, &[]).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn truncated_option_header_errors() {
        // 3 bytes — not enough for the 4-byte { code, len } header.
        let err = EdnsOpt::from_rr_fields(1232, 0, &[0x00, 0x0A, 0x00]);
        assert!(matches!(err, Err(EdnsError::OptionTruncated(0))));
    }

    #[test]
    fn option_length_overflow_errors() {
        // code=COOKIE, len=100 but only 2 payload bytes follow.
        let rdata = [0x00, 0x0A, 0x00, 0x64, 0xAA, 0xBB];
        let err = EdnsOpt::from_rr_fields(1232, 0, &rdata);
        assert!(matches!(err, Err(EdnsError::OptionOverflow { .. })));
    }

    #[test]
    fn z_bits_preserved_on_roundtrip() {
        // Caller set a non-zero Z (RFC says MUST be zero on send, but decoding
        // MUST ignore — we preserve them so we never silently mutate).
        let ttl = 0x0000_4321; // DO=0, Z=0x4321
        let opt = EdnsOpt::from_rr_fields(1232, ttl, &[]).unwrap();
        assert_eq!(opt.z, 0x4321);
        assert_eq!(opt.ttl_field() & 0x7FFF, 0x4321);
    }

    #[test]
    fn zero_length_option_roundtrip() {
        // NSID is often a probe: option code present, zero-length data.
        let original = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: vec![EdnsOption {
                code: opt_code::NSID,
                data: Vec::new(),
            }],
        };
        let mut rr = Vec::new();
        original.encode_rr(&mut rr);
        let class = u16::from_be_bytes([rr[3], rr[4]]);
        let ttl = u32::from_be_bytes([rr[5], rr[6], rr[7], rr[8]]);
        let rdlen = u16::from_be_bytes([rr[9], rr[10]]) as usize;
        let rdata = &rr[11..11 + rdlen];
        let decoded = EdnsOpt::from_rr_fields(class, ttl, rdata).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn encoder_rejects_option_larger_than_u16_without_mutating_output() {
        let opt = EdnsOpt {
            options: vec![EdnsOption {
                code: 65000,
                data: vec![0xA5; u16::MAX as usize + 1],
            }],
            ..EdnsOpt::default()
        };
        let mut output = vec![0xAA, 0xBB];
        assert_eq!(
            opt.try_encode_rr(&mut output),
            Err(EdnsEncodeError::OptionDataTooLong {
                len: u16::MAX as usize + 1
            })
        );
        assert_eq!(output, [0xAA, 0xBB]);
    }

    #[test]
    fn encoder_rejects_aggregate_option_data_over_u16_without_mutating_output() {
        let opt = EdnsOpt {
            options: vec![
                EdnsOption {
                    code: 65000,
                    data: vec![0xA5; 32_766],
                },
                EdnsOption {
                    code: 65001,
                    data: vec![0x5A; 32_766],
                },
            ],
            ..EdnsOpt::default()
        };
        let mut output = vec![0xAA];
        assert_eq!(
            opt.try_encode_rr(&mut output),
            Err(EdnsEncodeError::OptionsRdataTooLong { len: 65_540 })
        );
        assert_eq!(output, [0xAA]);
    }

    #[test]
    fn encoder_accepts_exact_maximum_opt_rdata_and_roundtrips() {
        let opt = EdnsOpt {
            options: vec![EdnsOption {
                code: 65000,
                data: vec![0xC3; u16::MAX as usize - 4],
            }],
            ..EdnsOpt::default()
        };
        let mut rr = Vec::new();
        opt.try_encode_rr(&mut rr).expect("65535-octet OPT RDATA");
        assert_eq!(u16::from_be_bytes([rr[9], rr[10]]), u16::MAX);
        assert_eq!(
            EdnsOpt::from_rr_fields(
                u16::from_be_bytes([rr[3], rr[4]]),
                u32::from_be_bytes([rr[5], rr[6], rr[7], rr[8]]),
                &rr[11..]
            )
            .unwrap(),
            opt
        );
    }

    #[test]
    fn rfc7871_client_subnet_codec_validation_and_privacy_clamping() {
        // 1. Valid IPv4 /24 query (198.51.100.0/24) + global-scope response (SCOPE=0).
        let raw_v4 = [0x00, 0x01, 24, 0, 198, 51, 100];
        let ecs_v4 = ClientSubnet::decode_query(&raw_v4).unwrap();
        assert_eq!(ecs_v4.family, ClientSubnet::FAMILY_IPV4);
        assert_eq!(ecs_v4.source_prefix_len, 24);
        assert_eq!(ecs_v4.scope_prefix_len, 0);
        assert_eq!(ecs_v4.address, vec![198, 51, 100]);
        assert_eq!(ecs_v4.to_global_scope_response().encode(), raw_v4);

        // 2. Non-zero trailing host bits in query address are rejected strictly (FORMERR),
        //    while lenient response decoding masks them cleanly.
        let raw_unmasked = [0x00, 0x01, 20, 0, 198, 51, 0xFF];
        assert!(ClientSubnet::decode_query(&raw_unmasked).is_err());
        let masked = ClientSubnet::decode(&raw_unmasked).unwrap();
        assert_eq!(masked.address, vec![198, 51, 0xF0]);

        // 2b. CIDR parsing, IP/subnet matching, and response scope coverage.
        let rule = ClientSubnet::from_cidr("198.51.100.42/24").unwrap();
        assert_eq!(rule.address, vec![198, 51, 100]);
        assert!(rule.matches_ip("198.51.100.99".parse().unwrap()));
        assert!(!rule.matches_ip("198.51.101.1".parse().unwrap()));
        assert!(rule.matches_subnet(&ecs_v4));
        assert!(!rule.matches_subnet(&ClientSubnet::from_cidr("198.51.0.0/16").unwrap()));
        let scoped = rule.with_scope(24);
        assert!(scoped.covers(&ClientSubnet::from_cidr("198.51.100.128/25").unwrap()));
        assert!(!scoped.covers(&ClientSubnet::from_cidr("198.51.101.0/24").unwrap()));
        assert!(
            rule.to_global_scope_response()
                .covers(&ClientSubnet::from_cidr("203.0.113.0/24").unwrap())
        );

        // 3. Privacy clamping: IPv4 /32 -> /24, IPv6 /128 -> /56, and /0 opt-out preserved.
        let v4_host = ClientSubnet::from_client_ip("198.51.100.42".parse().unwrap(), 32, 128);
        let v4_clamped = v4_host.truncate_for_privacy(24, 56);
        assert_eq!(v4_clamped.source_prefix_len, 24);
        assert_eq!(v4_clamped.address, vec![198, 51, 100]);

        let v6_host =
            ClientSubnet::from_client_ip("2001:db8:abcd:1234::1".parse().unwrap(), 32, 128);
        let v6_clamped = v6_host.truncate_for_privacy(24, 56);
        assert_eq!(v6_clamped.source_prefix_len, 56);
        assert_eq!(
            v6_clamped.address,
            vec![0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0x12]
        );

        let opt_out = ClientSubnet::decode_query(&[0x00, 0x01, 0, 0]).unwrap();
        assert_eq!(opt_out.truncate_for_privacy(24, 56).source_prefix_len, 0);
        assert!(opt_out.address.is_empty());

        // 4. Malformed ECS queries MUST be rejected (mapped to FORMERR by listener).
        assert!(ClientSubnet::decode_query(&[0x00, 0x01, 24]).is_err()); // truncated header
        assert!(ClientSubnet::decode_query(&[0x00, 0x03, 24, 0, 1, 2, 3]).is_err()); // unknown family
        assert!(ClientSubnet::decode_query(&[0x00, 0x01, 33, 0, 1, 2, 3, 4, 5]).is_err()); // >32
        assert!(ClientSubnet::decode_query(&[0x00, 0x01, 24, 24, 198, 51, 100]).is_err()); // non-zero scope in query
        assert!(ClientSubnet::decode_query(&[0x00, 0x01, 24, 0, 198, 51]).is_err()); // short addr
        assert!(ClientSubnet::decode_query(&[0x00, 0x01, 24, 0, 198, 51, 100, 0]).is_err()); // trailing byte
    }
}
