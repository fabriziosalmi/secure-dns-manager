use super::name::{CompressionMap, DnsName};
use super::record::RecordType;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Parsed RDATA for supported record types.
// Variant names are the RFC mnemonics (AAAA, CNAME, SOA, ...), not Rust acronyms.
#[allow(clippy::upper_case_acronyms)]
///
/// Equality is the RFC 3597 §6 / RFC 2136 §1.1 comparison: bitwise, except
/// that names in the types published before RFC 3597 ignore ASCII case.
#[derive(Debug, Clone)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    NS(DnsName),
    CNAME(DnsName),
    PTR(DnsName),
    MX {
        preference: u16,
        exchange: DnsName,
    },
    /// RFC 1183 AFSDB preference and host name. Unlike MX, this RDATA name
    /// is not eligible for message compression under RFC 3597.
    AFSDB {
        subtype: u16,
        hostname: DnsName,
    },
    /// RFC 1183 X.25 PSDN address, represented as one decimal character-string.
    X25(Vec<u8>),
    /// RFC 1183 ISDN address and optional hexadecimal subaddress.
    ISDN {
        address: Vec<u8>,
        subaddress: Option<Vec<u8>>,
    },
    /// RFC 1183 Route Through preference and intermediate host.
    RT {
        preference: u16,
        intermediate_host: DnsName,
    },
    SOA(SoaData),
    TXT(Vec<Vec<u8>>),
    SRV(SrvData),
    CAA(CaaData),
    /// RFC 1035 HINFO (cpu, os). Also used for RFC 8482 ANY responses.
    HINFO {
        cpu: Vec<u8>,
        os: Vec<u8>,
    },
    /// RFC 9460 SVCB — also reused by HTTPS which differs only in type code.
    SVCB(SvcbData),
    HTTPS(SvcbData),
    /// Fallback for unsupported or DNSSEC types — stores raw bytes
    Raw {
        type_code: u16,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaData {
    pub mname: DnsName,
    pub rname: DnsName,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvData {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: DnsName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaaData {
    pub flags: u8,
    pub tag: String,
    pub value: Vec<u8>,
}

/// Validate the CAA property tag under RFC 8659 §4.1 without changing it.
/// Tag matching is case-insensitive, but the octets are RDATA: a received
/// or authored tag is kept as written so the RRset stays byte-identical and
/// its RRSIG still verifies (RFC 4034 §6.2 does not lowercase CAA).
pub fn validate_caa_tag(tag: &str) -> Result<(), String> {
    if !tag.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err("CAA tag may contain only ASCII letters and digits".into());
    }
    if !(1..=u8::MAX as usize).contains(&tag.len()) {
        return Err("CAA tag must contain between 1 and 255 ASCII characters".into());
    }
    Ok(())
}

/// Validate CAA flags when admitting a record into authoritative zone data.
pub fn validate_caa_flags(flags: u8) -> Result<(), String> {
    if flags & !0x80 != 0 {
        return Err("CAA reserved flag bits must be zero".into());
    }
    Ok(())
}

/// Validate RFC 8659 property-value syntax for standard CAA tags:
/// - `issue` / `issuewild` (RFC 8659 §4.2): optional LDH issuer domain name
///   followed by optional `; tag=value` parameters (empty or `;` denies issuance).
/// - `iodef` (RFC 8659 §4.4): `mailto:`, `http://`, or `https://` URI without
///   whitespace or control characters.
/// - Unknown / extension tags are left opaque per RFC 8659 §4.1.
pub fn validate_caa_value(tag: &str, value: &[u8]) -> Result<(), String> {
    match tag.to_ascii_lowercase().as_str() {
        "issue" | "issuewild" => validate_caa_issue_value(tag, value),
        "iodef" => validate_caa_iodef_value(value),
        _ => Ok(()),
    }
}

fn validate_caa_issue_value(tag: &str, value: &[u8]) -> Result<(), String> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b))
    {
        return Err(format!(
            "CAA {tag} value must contain only printable ASCII characters (RFC 8659 §4.2)"
        ));
    }
    let text = std::str::from_utf8(value).expect("validated ASCII is valid UTF-8");
    let (domain_part, params_part) = match text.split_once(';') {
        Some((d, p)) => (d, Some(p)),
        None => (text, None),
    };
    let domain = domain_part.trim_matches(|c| c == ' ' || c == '\t');
    if !domain.is_empty() && !is_valid_caa_issuer_domain(domain) {
        return Err(format!(
            "CAA {tag} issuer domain '{domain}' is not a valid LDH domain name (RFC 8659 §4.2)"
        ));
    }
    if let Some(params) = params_part {
        for raw_param in params.split(';') {
            let param = raw_param.trim_matches(|c| c == ' ' || c == '\t');
            if param.is_empty() {
                continue;
            }
            let Some((raw_k, raw_v)) = param.split_once('=') else {
                return Err(format!(
                    "CAA {tag} parameter '{param}' must use tag=value syntax (RFC 8659 §4.2)"
                ));
            };
            let k = raw_k.trim_matches(|c| c == ' ' || c == '\t');
            let v = raw_v.trim_matches(|c| c == ' ' || c == '\t');
            // Same grammar as a label of the issuer domain, without its limit.
            let inner_hyphens_only = !k.starts_with('-') && !k.ends_with('-');
            if k.is_empty()
                || !inner_hyphens_only
                || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(format!(
                    "CAA {tag} parameter tag '{k}' must be ASCII letters and digits, with hyphens only between them (RFC 8659 §4.2)"
                ));
            }
            // The value may be empty.
            if !v.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b';') {
                return Err(format!(
                    "CAA {tag} parameter '{k}' value must contain only visible non-semicolon ASCII characters (RFC 8659 §4.2)"
                ));
            }
        }
    }
    Ok(())
}

fn is_valid_caa_issuer_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn validate_caa_iodef_value(value: &[u8]) -> Result<(), String> {
    if value.is_empty() || !value.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(
            "CAA iodef value must be a non-empty URI without whitespace or control characters (RFC 8659 §4.4)"
                .into(),
        );
    }
    let text = std::str::from_utf8(value).expect("validated ASCII is valid UTF-8");
    let lower = text.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("mailto:") {
        if rest.is_empty() || !rest.contains('@') || rest.starts_with('@') || rest.ends_with('@') {
            return Err(
                "CAA iodef mailto URI must include a valid recipient address (RFC 8659 §4.4)"
                    .into(),
            );
        }
        return Ok(());
    }
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if host.is_empty() {
            return Err("CAA iodef HTTP(S) URI must include a host (RFC 8659 §4.4)".into());
        }
        return Ok(());
    }
    Err("CAA iodef URI scheme must be mailto:, http://, or https:// (RFC 8659 §4.4)".into())
}

/// RFC 9460 SVCB/HTTPS rdata. TargetName is uncompressed on the wire.
/// SvcParams is kept as an opaque blob so we can round-trip unknown/future
/// parameter keys without losing data.
#[derive(Debug, Clone)]
pub struct SvcbData {
    pub priority: u16,
    pub target: DnsName,
    pub params: Vec<u8>,
}

/// SVCB and HTTPS are newer than RFC 3597, so §6 compares the target name
/// case-sensitively, as a server that does not know the types would.
impl PartialEq for SvcbData {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority
            && self.target.wire_labels() == other.target.wire_labels()
            && self.params == other.params
    }
}

impl Eq for SvcbData {}

impl PartialEq for RData {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::A(a), Self::A(b)) => a == b,
            (Self::AAAA(a), Self::AAAA(b)) => a == b,
            (Self::NS(a), Self::NS(b))
            | (Self::CNAME(a), Self::CNAME(b))
            | (Self::PTR(a), Self::PTR(b)) => a == b,
            (
                Self::MX {
                    preference: a,
                    exchange: a_name,
                },
                Self::MX {
                    preference: b,
                    exchange: b_name,
                },
            )
            | (
                Self::AFSDB {
                    subtype: a,
                    hostname: a_name,
                },
                Self::AFSDB {
                    subtype: b,
                    hostname: b_name,
                },
            )
            | (
                Self::RT {
                    preference: a,
                    intermediate_host: a_name,
                },
                Self::RT {
                    preference: b,
                    intermediate_host: b_name,
                },
            ) => a == b && a_name == b_name,
            (Self::X25(a), Self::X25(b)) => a == b,
            (
                Self::ISDN {
                    address: a,
                    subaddress: a_sub,
                },
                Self::ISDN {
                    address: b,
                    subaddress: b_sub,
                },
            ) => a == b && a_sub == b_sub,
            (Self::SOA(a), Self::SOA(b)) => a == b,
            (Self::TXT(a), Self::TXT(b)) => a == b,
            (Self::SRV(a), Self::SRV(b)) => a == b,
            (Self::CAA(a), Self::CAA(b)) => a == b,
            (Self::HINFO { cpu: a, os: a_os }, Self::HINFO { cpu: b, os: b_os }) => {
                a == b && a_os == b_os
            }
            (Self::SVCB(a), Self::SVCB(b)) | (Self::HTTPS(a), Self::HTTPS(b)) => a == b,
            (
                Self::Raw {
                    type_code: a_type,
                    data: a,
                },
                Self::Raw {
                    type_code: b_type,
                    data: b,
                },
            ) => a_type == b_type && raw_rdata_equal(*a_type, a, b),
            _ => false,
        }
    }
}

impl Eq for RData {}

#[derive(Debug, thiserror::Error)]
pub enum RDataError {
    #[error("rdata too short for {0}")]
    TooShort(&'static str),

    #[error("{field} RDATA has {trailing} trailing octets")]
    TrailingData {
        field: &'static str,
        trailing: usize,
    },

    #[error("name decode error in rdata: {0}")]
    Name(#[from] super::name::NameError),

    #[error("invalid rdata: {0}")]
    Invalid(String),
}

impl RData {
    /// Return the uncompressed wire length, rejecting fields that cannot be
    /// represented by their DNS wire length octets.
    pub(crate) fn wire_len(&self) -> Result<usize, &'static str> {
        let len = match self {
            Self::A(_) => 4,
            Self::AAAA(_) => 16,
            Self::NS(name) | Self::CNAME(name) | Self::PTR(name) => name.wire_len(),
            Self::MX { exchange, .. } => 2 + exchange.wire_len(),
            Self::AFSDB { hostname, .. } => 2 + hostname.wire_len(),
            Self::RT {
                intermediate_host, ..
            } => 2 + intermediate_host.wire_len(),
            Self::X25(address) => {
                validate_x25_address(address)?;
                address.len() + 1
            }
            Self::ISDN {
                address,
                subaddress,
            } => {
                validate_isdn_address(address)?;
                if let Some(subaddress) = subaddress {
                    validate_isdn_subaddress(subaddress)?;
                }
                1 + address.len() + subaddress.as_ref().map_or(0, |value| 1 + value.len())
            }
            Self::SOA(soa) => soa.mname.wire_len() + soa.rname.wire_len() + 20,
            Self::TXT(strings) => {
                if strings.is_empty() {
                    return Err("TXT RDATA must contain at least one character-string");
                }
                strings
                    .iter()
                    .try_fold(0usize, |total, string| {
                        if string.len() > u8::MAX as usize {
                            return None;
                        }
                        total.checked_add(string.len() + 1)
                    })
                    .ok_or("TXT character-string exceeds 255 octets or RDATA length overflow")?
            }
            Self::SRV(srv) => 6 + srv.target.wire_len(),
            Self::CAA(caa) => {
                if !(1..=u8::MAX as usize).contains(&caa.tag.len())
                    || !caa.tag.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err("CAA tag must contain 1..=255 ASCII alphanumeric octets");
                }
                2 + caa.tag.len() + caa.value.len()
            }
            Self::HINFO { cpu, os } => {
                if cpu.len() > u8::MAX as usize || os.len() > u8::MAX as usize {
                    return Err("HINFO character-string exceeds 255 octets");
                }
                cpu.len() + os.len() + 2
            }
            Self::SVCB(svcb) | Self::HTTPS(svcb) => 2 + svcb.target.wire_len() + svcb.params.len(),
            Self::Raw { data, .. } => data.len(),
        };
        Ok(len)
    }

    /// Decode RDATA from wire format given the record type.
    pub fn decode(
        rtype: RecordType,
        buf: &[u8],
        offset: usize,
        rdlength: usize,
    ) -> Result<Self, RDataError> {
        let rdata_end = offset
            .checked_add(rdlength)
            .ok_or(RDataError::TooShort("rdata offset overflow"))?;

        // Bounds guard: ensure rdata region does not extend beyond the buffer
        if rdata_end > buf.len() {
            return Err(RDataError::TooShort("rdata extends beyond buffer"));
        }

        match rtype {
            RecordType::A => {
                if rdlength != 4 {
                    return Err(RDataError::TooShort("A"));
                }
                let addr = Ipv4Addr::new(
                    buf[offset],
                    buf[offset + 1],
                    buf[offset + 2],
                    buf[offset + 3],
                );
                Ok(Self::A(addr))
            }

            RecordType::AAAA => {
                if rdlength != 16 {
                    return Err(RDataError::TooShort("AAAA"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[offset..offset + 16]);
                Ok(Self::AAAA(Ipv6Addr::from(octets)))
            }

            RecordType::NS => {
                let (name, consumed) = DnsName::decode(buf, offset)?;
                ensure_exact_rdata_length("NS", consumed, rdlength)?;
                Ok(Self::NS(name))
            }

            RecordType::CNAME => {
                let (name, consumed) = DnsName::decode(buf, offset)?;
                ensure_exact_rdata_length("CNAME", consumed, rdlength)?;
                Ok(Self::CNAME(name))
            }

            RecordType::PTR => {
                let (name, consumed) = DnsName::decode(buf, offset)?;
                ensure_exact_rdata_length("PTR", consumed, rdlength)?;
                Ok(Self::PTR(name))
            }

            RecordType::MX => {
                if rdlength < 3 {
                    return Err(RDataError::TooShort("MX"));
                }
                let preference = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                let (exchange, consumed) = DnsName::decode(buf, offset + 2)?;
                ensure_exact_rdata_length("MX", 2 + consumed, rdlength)?;
                Ok(Self::MX {
                    preference,
                    exchange,
                })
            }

            RecordType::AFSDB => {
                if rdlength < 3 {
                    return Err(RDataError::TooShort("AFSDB"));
                }
                let subtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                let (hostname, consumed) = DnsName::decode(buf, offset + 2)?;
                ensure_exact_rdata_length("AFSDB", 2 + consumed, rdlength)?;
                Ok(Self::AFSDB { subtype, hostname })
            }

            RecordType::RT => {
                if rdlength < 3 {
                    return Err(RDataError::TooShort("RT"));
                }
                let preference = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                let (intermediate_host, consumed) = DnsName::decode(buf, offset + 2)?;
                ensure_exact_rdata_length("RT", 2 + consumed, rdlength)?;
                Ok(Self::RT {
                    preference,
                    intermediate_host,
                })
            }

            RecordType::X25 => {
                if rdlength < 1 {
                    return Err(RDataError::TooShort("X25"));
                }
                let length = buf[offset] as usize;
                if length + 1 != rdlength {
                    return Err(RDataError::Invalid(
                        "X25 character-string length mismatch".into(),
                    ));
                }
                let address = buf[offset + 1..rdata_end].to_vec();
                validate_x25_address(&address)
                    .map_err(|error| RDataError::Invalid(error.into()))?;
                Ok(Self::X25(address))
            }

            RecordType::ISDN => {
                if rdlength < 2 {
                    return Err(RDataError::TooShort("ISDN"));
                }
                let address_len = buf[offset] as usize;
                if address_len == 0 || address_len + 1 > rdlength {
                    return Err(RDataError::Invalid("ISDN address length mismatch".into()));
                }
                let address_start = offset + 1;
                let address_end = address_start + address_len;
                let address = buf[address_start..address_end].to_vec();
                validate_isdn_address(&address)
                    .map_err(|error| RDataError::Invalid(error.into()))?;
                let subaddress = if address_end == rdata_end {
                    None
                } else {
                    let length = buf[address_end] as usize;
                    if address_end + 1 + length != rdata_end {
                        return Err(RDataError::Invalid(
                            "ISDN subaddress length mismatch".into(),
                        ));
                    }
                    let value = buf[address_end + 1..rdata_end].to_vec();
                    validate_isdn_subaddress(&value)
                        .map_err(|error| RDataError::Invalid(error.into()))?;
                    Some(value)
                };
                Ok(Self::ISDN {
                    address,
                    subaddress,
                })
            }

            RecordType::SOA => {
                let (mname, mname_len) = DnsName::decode(buf, offset)?;
                if mname_len > rdlength {
                    return Err(RDataError::TooShort("SOA mname"));
                }
                let (rname, rname_len) = DnsName::decode(buf, offset + mname_len)?;
                if mname_len + rname_len > rdlength {
                    return Err(RDataError::TooShort("SOA rname"));
                }
                let pos = offset + mname_len + rname_len;
                if pos + 20 > rdata_end {
                    return Err(RDataError::TooShort("SOA"));
                }
                ensure_exact_rdata_length("SOA", mname_len + rname_len + 20, rdlength)?;
                let serial =
                    u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
                let refresh =
                    u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
                let retry =
                    u32::from_be_bytes([buf[pos + 8], buf[pos + 9], buf[pos + 10], buf[pos + 11]]);
                let expire = u32::from_be_bytes([
                    buf[pos + 12],
                    buf[pos + 13],
                    buf[pos + 14],
                    buf[pos + 15],
                ]);
                let minimum = u32::from_be_bytes([
                    buf[pos + 16],
                    buf[pos + 17],
                    buf[pos + 18],
                    buf[pos + 19],
                ]);
                Ok(Self::SOA(SoaData {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                }))
            }

            RecordType::TXT => {
                if rdlength == 0 {
                    return Err(RDataError::TooShort(
                        "TXT requires at least one character-string",
                    ));
                }
                let mut strings = Vec::new();
                let mut pos = offset;
                while pos < rdata_end {
                    if pos >= buf.len() {
                        return Err(RDataError::TooShort("TXT"));
                    }
                    let str_len = buf[pos] as usize;
                    pos += 1;
                    if pos + str_len > rdata_end {
                        return Err(RDataError::TooShort("TXT"));
                    }
                    strings.push(buf[pos..pos + str_len].to_vec());
                    pos += str_len;
                }
                Ok(Self::TXT(strings))
            }

            RecordType::SRV => {
                if rdlength < 7 {
                    return Err(RDataError::TooShort("SRV"));
                }
                let priority = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                let weight = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
                let port = u16::from_be_bytes([buf[offset + 4], buf[offset + 5]]);
                // RFC 2782 forbids compressing the target, but RFC 2052
                // required it: RFC 3597 §4 says to decompress it on receipt.
                let (target, consumed) = DnsName::decode(buf, offset + 6)?;
                ensure_exact_rdata_length("SRV", 6 + consumed, rdlength)?;
                Ok(Self::SRV(SrvData {
                    priority,
                    weight,
                    port,
                    target,
                }))
            }

            RecordType::CAA => {
                if rdlength < 2 {
                    return Err(RDataError::TooShort("CAA"));
                }
                let flags = buf[offset];
                let tag_len = buf[offset + 1] as usize;
                if offset + 2 + tag_len > rdata_end {
                    return Err(RDataError::TooShort("CAA"));
                }
                let tag = std::str::from_utf8(&buf[offset + 2..offset + 2 + tag_len])
                    .map_err(|e| RDataError::Invalid(format!("CAA tag not UTF-8: {}", e)))?
                    .to_string();
                validate_caa_tag(&tag).map_err(RDataError::Invalid)?;
                let value = buf[offset + 2 + tag_len..rdata_end].to_vec();
                Ok(Self::CAA(CaaData { flags, tag, value }))
            }

            RecordType::HINFO => {
                // Two length-prefixed character-strings: cpu, os.
                if rdlength < 1 {
                    return Err(RDataError::TooShort("HINFO"));
                }
                let cpu_len = buf[offset] as usize;
                let cpu_end = offset + 1 + cpu_len;
                if cpu_end > rdata_end {
                    return Err(RDataError::TooShort("HINFO cpu"));
                }
                let cpu = buf[offset + 1..cpu_end].to_vec();
                if cpu_end >= rdata_end {
                    return Err(RDataError::TooShort("HINFO os"));
                }
                let os_len = buf[cpu_end] as usize;
                let os_end = cpu_end + 1 + os_len;
                if os_end > rdata_end {
                    return Err(RDataError::TooShort("HINFO os"));
                }
                ensure_exact_rdata_length("HINFO", os_end - offset, rdlength)?;
                let os = buf[cpu_end + 1..os_end].to_vec();
                Ok(Self::HINFO { cpu, os })
            }

            RecordType::SVCB | RecordType::HTTPS => {
                if rdlength < 3 {
                    return Err(RDataError::TooShort("SVCB/HTTPS"));
                }
                let priority = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                let (target, consumed) = DnsName::decode_uncompressed(buf, offset + 2)?;
                if 2 + consumed > rdlength {
                    return Err(RDataError::TooShort("SVCB/HTTPS target"));
                }
                let params_start = offset + 2 + consumed;
                let params = buf[params_start..rdata_end].to_vec();
                validate_svc_params(&params, priority == 0)?;
                let data = SvcbData {
                    priority,
                    target,
                    params,
                };
                Ok(match rtype {
                    RecordType::HTTPS => Self::HTTPS(data),
                    _ => Self::SVCB(data),
                })
            }

            // For DNSSEC and unknown types, store raw bytes. Names inside the
            // RDATA of types whose layout is known are stored uncompressed
            // (RFC 3597 §4), so a received compression pointer is never
            // copied into another message where it would point elsewhere.
            _ => {
                let type_code = u16::from(rtype);
                let data = match decompress_raw_rdata(type_code, buf, offset, rdata_end) {
                    Err(_) if is_retired_name_type(type_code) => buf[offset..rdata_end].to_vec(),
                    result => result?,
                };
                Ok(Self::Raw {
                    type_code: u16::from(rtype),
                    data,
                })
            }
        }
    }

    /// RFC 3597 §5: RDATA written in the generic `\# length hex` form for a
    /// type this server knows is the same RDATA as its usual form, and all
    /// further processing must treat it as that type. Decode it to the typed
    /// variant when there is one (opaque RDATA otherwise). The octets must be
    /// exactly the uncompressed wire form of the result: a compression pointer
    /// has no meaning outside a message, so it is rejected, as is anything a
    /// typed decoder would not give back unchanged.
    pub fn from_generic(rtype: RecordType, data: &[u8]) -> Result<Self, RDataError> {
        let rdata = Self::decode(rtype, data, 0, data.len())?;
        let mut encoded = Vec::with_capacity(data.len());
        rdata
            .try_encode(&mut encoded)
            .map_err(|error| RDataError::Invalid(error.into()))?;
        if encoded != data {
            return Err(RDataError::Invalid(
                "generic RDATA must be the uncompressed wire form of its type".into(),
            ));
        }
        Ok(rdata)
    }

    /// Encode this RDATA to wire format.
    pub fn encode(&self, buf: &mut Vec<u8>) {
        self.try_encode(buf)
            .expect("RDATA must fit its DNS wire length fields");
    }

    /// Fallibly encode canonical RDATA, validating all DNS length fields
    /// before mutating the destination buffer.
    pub fn try_encode_canonical(&self, buf: &mut Vec<u8>) -> Result<(), &'static str> {
        self.wire_len()?;
        let mut encoded = Vec::new();
        match self {
            Self::NS(name) | Self::CNAME(name) | Self::PTR(name) => {
                name.encode_canonical(&mut encoded)
            }
            Self::MX {
                preference,
                exchange,
            } => {
                encoded.extend_from_slice(&preference.to_be_bytes());
                exchange.encode_canonical(&mut encoded);
            }
            Self::AFSDB { subtype, hostname } => {
                encoded.extend_from_slice(&subtype.to_be_bytes());
                hostname.encode_canonical(&mut encoded);
            }
            Self::RT {
                preference,
                intermediate_host,
            } => {
                encoded.extend_from_slice(&preference.to_be_bytes());
                intermediate_host.encode_canonical(&mut encoded);
            }
            Self::X25(address) => {
                encoded.push(address.len() as u8);
                encoded.extend_from_slice(address);
            }
            Self::ISDN {
                address,
                subaddress,
            } => {
                encoded.push(address.len() as u8);
                encoded.extend_from_slice(address);
                if let Some(subaddress) = subaddress {
                    encoded.push(subaddress.len() as u8);
                    encoded.extend_from_slice(subaddress);
                }
            }
            Self::SOA(soa) => {
                soa.mname.encode_canonical(&mut encoded);
                soa.rname.encode_canonical(&mut encoded);
                encoded.extend_from_slice(&soa.serial.to_be_bytes());
                encoded.extend_from_slice(&soa.refresh.to_be_bytes());
                encoded.extend_from_slice(&soa.retry.to_be_bytes());
                encoded.extend_from_slice(&soa.expire.to_be_bytes());
                encoded.extend_from_slice(&soa.minimum.to_be_bytes());
            }
            Self::SRV(srv) => {
                encoded.extend_from_slice(&srv.priority.to_be_bytes());
                encoded.extend_from_slice(&srv.weight.to_be_bytes());
                encoded.extend_from_slice(&srv.port.to_be_bytes());
                srv.target.encode_canonical(&mut encoded);
            }
            Self::SVCB(svcb) | Self::HTTPS(svcb) => {
                encoded.extend_from_slice(&svcb.priority.to_be_bytes());
                // Newer than RFC 3597: §7 keeps the case of the target.
                svcb.target.encode(&mut encoded);
                encoded.extend_from_slice(&svcb.params);
            }
            Self::Raw { type_code, data } => {
                if let Some(canonical) = canonicalize_raw_rdata(*type_code, data)? {
                    encoded = canonical;
                } else {
                    encoded.extend_from_slice(data);
                }
            }
            _ => self.encode_validated(&mut encoded),
        }
        if encoded.len() > u16::MAX as usize {
            return Err("canonical RDATA exceeds the DNS 65535-octet limit");
        }
        buf.extend_from_slice(&encoded);
        Ok(())
    }

    /// Fallibly encode RDATA. Invalid character-string lengths are rejected
    /// before the output buffer is modified.
    pub fn try_encode(&self, buf: &mut Vec<u8>) -> Result<(), &'static str> {
        self.wire_len()?;
        self.encode_validated(buf);
        Ok(())
    }

    fn encode_validated(&self, buf: &mut Vec<u8>) {
        match self {
            Self::A(addr) => {
                buf.extend_from_slice(&addr.octets());
            }
            Self::AAAA(addr) => {
                buf.extend_from_slice(&addr.octets());
            }
            Self::NS(name) | Self::CNAME(name) | Self::PTR(name) => {
                name.encode(buf);
            }
            Self::MX {
                preference,
                exchange,
            } => {
                buf.extend_from_slice(&preference.to_be_bytes());
                exchange.encode(buf);
            }
            Self::AFSDB { subtype, hostname } => {
                buf.extend_from_slice(&subtype.to_be_bytes());
                hostname.encode(buf);
            }
            Self::RT {
                preference,
                intermediate_host,
            } => {
                buf.extend_from_slice(&preference.to_be_bytes());
                intermediate_host.encode(buf);
            }
            Self::X25(address) => {
                buf.push(address.len() as u8);
                buf.extend_from_slice(address);
            }
            Self::ISDN {
                address,
                subaddress,
            } => {
                buf.push(address.len() as u8);
                buf.extend_from_slice(address);
                if let Some(subaddress) = subaddress {
                    buf.push(subaddress.len() as u8);
                    buf.extend_from_slice(subaddress);
                }
            }
            Self::SOA(soa) => {
                soa.mname.encode(buf);
                soa.rname.encode(buf);
                buf.extend_from_slice(&soa.serial.to_be_bytes());
                buf.extend_from_slice(&soa.refresh.to_be_bytes());
                buf.extend_from_slice(&soa.retry.to_be_bytes());
                buf.extend_from_slice(&soa.expire.to_be_bytes());
                buf.extend_from_slice(&soa.minimum.to_be_bytes());
            }
            Self::TXT(strings) => {
                for s in strings {
                    buf.push(s.len() as u8);
                    buf.extend_from_slice(s);
                }
            }
            Self::SRV(srv) => {
                buf.extend_from_slice(&srv.priority.to_be_bytes());
                buf.extend_from_slice(&srv.weight.to_be_bytes());
                buf.extend_from_slice(&srv.port.to_be_bytes());
                srv.target.encode(buf);
            }
            Self::CAA(caa) => {
                buf.push(caa.flags);
                buf.push(caa.tag.len() as u8);
                buf.extend_from_slice(caa.tag.as_bytes());
                buf.extend_from_slice(&caa.value);
            }
            Self::HINFO { cpu, os } => {
                buf.push(cpu.len() as u8);
                buf.extend_from_slice(cpu);
                buf.push(os.len() as u8);
                buf.extend_from_slice(os);
            }
            Self::SVCB(svcb) | Self::HTTPS(svcb) => {
                buf.extend_from_slice(&svcb.priority.to_be_bytes());
                svcb.target.encode(buf);
                buf.extend_from_slice(&svcb.params);
            }
            Self::Raw { data, .. } => {
                buf.extend_from_slice(data);
            }
        }
    }

    /// Compression-aware encode. Names inside rdata for the types listed
    /// in RFC 3597 §4 (NS, CNAME, PTR, MX.exchange, SOA.mname, SOA.rname)
    /// participate in message-wide compression; everything else encodes
    /// the same bytes as `encode`. SRV/SVCB/HTTPS target names stay
    /// uncompressed per RFC 2782 / RFC 9460 §2.2.
    pub fn encode_compressed(&self, buf: &mut Vec<u8>, map: &mut CompressionMap) {
        match self {
            Self::NS(name) | Self::CNAME(name) | Self::PTR(name) => {
                name.encode_compressed(buf, map);
            }
            Self::MX {
                preference,
                exchange,
            } => {
                buf.extend_from_slice(&preference.to_be_bytes());
                exchange.encode_compressed(buf, map);
            }
            Self::SOA(soa) => {
                soa.mname.encode_compressed(buf, map);
                soa.rname.encode_compressed(buf, map);
                buf.extend_from_slice(&soa.serial.to_be_bytes());
                buf.extend_from_slice(&soa.refresh.to_be_bytes());
                buf.extend_from_slice(&soa.retry.to_be_bytes());
                buf.extend_from_slice(&soa.expire.to_be_bytes());
                buf.extend_from_slice(&soa.minimum.to_be_bytes());
            }
            // All other types encode identically to the non-compressed path.
            _ => self.encode(buf),
        }
    }
}

/// RFC 1183 §3.1 requires the X.121 address as decimal digits beginning with
/// its four-digit DNIC; national dialing prefixes are not part of the value.
pub fn validate_x25_address(address: &[u8]) -> Result<(), &'static str> {
    if !(4..=u8::MAX as usize).contains(&address.len()) {
        return Err("X25 address must contain between 4 and 255 decimal digits");
    }
    if !address.iter().all(u8::is_ascii_digit) {
        return Err("X25 address must contain only decimal digits");
    }
    Ok(())
}

/// RFC 1183 §3.2 requires a non-empty IA5 address in one character-string.
pub fn validate_isdn_address(address: &[u8]) -> Result<(), &'static str> {
    if !(1..=u8::MAX as usize).contains(&address.len()) {
        return Err("ISDN address must contain between 1 and 255 IA5 octets");
    }
    if !address.iter().all(u8::is_ascii) {
        return Err("ISDN address must contain only IA5 characters");
    }
    Ok(())
}

/// An explicit RFC 1183 ISDN subaddress is a non-empty hexadecimal string.
pub fn validate_isdn_subaddress(subaddress: &[u8]) -> Result<(), &'static str> {
    if !(1..=u8::MAX as usize).contains(&subaddress.len()) {
        return Err("ISDN subaddress must contain between 1 and 255 hexadecimal digits");
    }
    if !subaddress.iter().all(u8::is_ascii_hexdigit) {
        return Err("ISDN subaddress must contain only hexadecimal digits");
    }
    Ok(())
}

fn ensure_exact_rdata_length(
    field: &'static str,
    consumed: usize,
    rdlength: usize,
) -> Result<(), RDataError> {
    if consumed > rdlength {
        return Err(RDataError::TooShort(field));
    }
    if consumed < rdlength {
        return Err(RDataError::TrailingData {
            field,
            trailing: rdlength - consumed,
        });
    }
    Ok(())
}

/// Octets before the first domain name, and number of consecutive names, in
/// the RDATA of the opaque types whose DNSSEC canonical form is downcased:
/// those listed in RFC 3597 §7, and RRSIG. NAPTR (35) also has three
/// character-strings between its fixed fields and its name. NSEC is left out on purpose,
/// because RFC 6840 §5.1 keeps the case of its next name, and so are all types
/// newer than RFC 3597.
fn raw_rdata_name_layout(type_code: u16, data: &[u8]) -> Option<(usize, usize)> {
    Some(match type_code {
        // MD, MF, MB, MG, MR, DNAME, and NXT (name plus type bitmap)
        3 | 4 | 7 | 8 | 9 | 30 | 39 => (0, 1),
        14 | 17 => (0, 2),      // MINFO, RP
        18 | 21 | 36 => (2, 1), // AFSDB, RT, KX
        26 => (2, 2),           // PX
        24 | 46 => (18, 1),     // SIG, RRSIG
        35 => (4, 1),           // NAPTR
        38 => {
            // A6 (RFC 2874 §3.1): prefix length, the address bits after the
            // prefix, and a prefix name unless the prefix length is zero.
            let prefix_bits = usize::from(*data.first()?);
            let suffix_bits = 128usize.checked_sub(prefix_bits)?;
            (1 + suffix_bits.div_ceil(8), usize::from(prefix_bits != 0))
        }
        _ => return None,
    })
}

/// Equality of opaque RDATA of one type (RFC 3597 §6): bitwise, except that
/// the names of the types above also match when only their ASCII case differs.
fn raw_rdata_equal(type_code: u16, left: &[u8], right: &[u8]) -> bool {
    if left == right {
        return true;
    }
    if left.len() != right.len() || !left.eq_ignore_ascii_case(right) {
        return false;
    }
    matches!(
        (
            canonicalize_raw_rdata(type_code, left),
            canonicalize_raw_rdata(type_code, right),
        ),
        (Ok(Some(left)), Ok(Some(right))) if left == right
    )
}

/// Copy received opaque RDATA, writing every domain name of a type whose
/// layout is known in uncompressed form. RFC 3597 §4: a receiver MUST
/// decompress names in the RDATA of the RFC 1035 well-known types (MD, MF,
/// MB, MG, MR, MINFO) and SHOULD do so for RP, AFSDB, RT, SIG, PX, NXT, NAPTR
/// and SRV (AFSDB, RT and SRV have typed decoders). Pointers are resolved
/// against the whole message in `buf`; each name must start and end inside
/// this RDATA. Types whose names must never be compressed (DNAME, KX, A6,
/// RRSIG, NSEC, and every type unknown here) stay opaque octets, as RFC 3597
/// §4 requires for types that are not well-known.
fn decompress_raw_rdata(
    type_code: u16,
    buf: &[u8],
    offset: usize,
    rdata_end: usize,
) -> Result<Vec<u8>, RDataError> {
    let data = &buf[offset..rdata_end];
    let compressible = matches!(type_code, 3 | 4 | 7 | 8 | 9 | 14 | 17 | 24 | 26 | 30 | 35);
    let Some((prefix_len, name_count)) =
        raw_rdata_name_layout(type_code, data).filter(|_| compressible)
    else {
        return Ok(data.to_vec());
    };
    if data.len() < prefix_len {
        return Err(RDataError::TooShort("RDATA fixed fields"));
    }
    let mut pos = offset + prefix_len;
    if type_code == 35 {
        for _ in 0..3 {
            let Some(&length) = buf.get(pos).filter(|_| pos < rdata_end) else {
                return Err(RDataError::TooShort("NAPTR character-string"));
            };
            pos += 1 + length as usize;
            if pos > rdata_end {
                return Err(RDataError::TooShort("NAPTR character-string"));
            }
        }
    }
    let mut decompressed = buf[offset..pos].to_vec();
    for _ in 0..name_count {
        if pos >= rdata_end {
            return Err(RDataError::TooShort("RDATA domain name"));
        }
        let (name, consumed) = DnsName::decode(&buf[..rdata_end], pos)?;
        pos += consumed;
        name.encode(&mut decompressed);
    }
    decompressed.extend_from_slice(&buf[pos..rdata_end]);
    Ok(decompressed)
}

/// NXT (retired by RFC 3755) and A6 (historic since RFC 6563). RDATA of these
/// types that does not have their format is kept as opaque octets instead of
/// being refused, so one such record cannot make a zone or a message fail.
fn is_retired_name_type(type_code: u16) -> bool {
    matches!(type_code, 30 | 38)
}

/// DNSSEC canonical form of opaque RDATA (RFC 4034 §6.2 as limited by RFC 3597
/// §7 and RFC 6840 §5.1), or `None` for RDATA whose octets stay as they are.
fn canonicalize_raw_rdata(type_code: u16, data: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    match downcase_raw_rdata_names(type_code, data) {
        Err(_) if is_retired_name_type(type_code) => Ok(None),
        result => result,
    }
}

fn downcase_raw_rdata_names(type_code: u16, data: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    let Some((prefix_len, name_count)) = raw_rdata_name_layout(type_code, data) else {
        return Ok(None);
    };
    if data.len() < prefix_len {
        return Err("canonical RDATA is shorter than its fixed fields");
    }
    let mut encoded = data[..prefix_len].to_vec();
    let mut offset = prefix_len;
    if type_code == 35 {
        for _ in 0..3 {
            let Some(&length) = data.get(offset) else {
                return Err("NAPTR character-string length is missing");
            };
            offset += 1;
            offset = offset
                .checked_add(length as usize)
                .ok_or("NAPTR character-string length overflow")?;
            if offset > data.len() {
                return Err("NAPTR character-string exceeds RDATA");
            }
        }
        encoded.extend_from_slice(&data[prefix_len..offset]);
    }
    for _ in 0..name_count {
        let (name, consumed) = DnsName::decode_uncompressed(data, offset)
            .map_err(|_| "canonical RDATA contains an invalid or compressed domain name")?;
        offset = offset
            .checked_add(consumed)
            .ok_or("canonical domain-name offset overflow")?;
        name.encode_canonical(&mut encoded);
    }
    if offset > data.len() {
        return Err("canonical domain name exceeds RDATA");
    }
    encoded.extend_from_slice(&data[offset..]);
    Ok(Some(encoded))
}

/// Validate the SvcParam framing, ordering, and RFC 9460 self-consistency
/// rules. Unknown keys remain opaque so newer registrations can round-trip.
/// In AliasMode the values mean nothing and are not checked (§2.4.2).
fn validate_svc_params(params: &[u8], is_alias: bool) -> Result<(), RDataError> {
    let mut entries = Vec::new();
    let mut offset = 0;
    let mut previous_key = None;
    while offset < params.len() {
        if params.len() - offset < 4 {
            return Err(RDataError::Invalid(
                "truncated SVCB/HTTPS service parameter header".into(),
            ));
        }
        let key = u16::from_be_bytes([params[offset], params[offset + 1]]);
        let length = u16::from_be_bytes([params[offset + 2], params[offset + 3]]) as usize;
        offset += 4;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= params.len())
            .ok_or_else(|| {
                RDataError::Invalid("truncated SVCB/HTTPS service parameter value".into())
            })?;
        if previous_key.is_some_and(|previous| key <= previous) {
            return Err(RDataError::Invalid(
                "SVCB/HTTPS service parameters must have unique increasing keys".into(),
            ));
        }
        if key == u16::MAX {
            return Err(RDataError::Invalid(
                "SVCB/HTTPS service parameter key 65535 is reserved".into(),
            ));
        }
        let value = &params[offset..end];
        match key {
            _ if is_alias => {}
            0 if value.is_empty() || !value.len().is_multiple_of(2) => {
                return Err(RDataError::Invalid(
                    "SVCB mandatory must contain a non-empty list of 16-bit keys".into(),
                ));
            }
            1 => {
                let mut cursor = 0;
                if value.is_empty() {
                    return Err(RDataError::Invalid(
                        "SVCB alpn must contain at least one protocol ID".into(),
                    ));
                }
                while cursor < value.len() {
                    let size = value[cursor] as usize;
                    cursor += 1;
                    if size == 0 || cursor + size > value.len() {
                        return Err(RDataError::Invalid(
                            "SVCB alpn contains an empty or truncated protocol ID".into(),
                        ));
                    }
                    cursor += size;
                }
            }
            2 if !value.is_empty() => {
                return Err(RDataError::Invalid(
                    "SVCB no-default-alpn value must be empty".into(),
                ));
            }
            3 if value.len() != 2 => {
                return Err(RDataError::Invalid(
                    "SVCB port value must be exactly two bytes".into(),
                ));
            }
            4 if value.is_empty() || !value.len().is_multiple_of(4) => {
                return Err(RDataError::Invalid(
                    "SVCB ipv4hint must contain one or more IPv4 addresses".into(),
                ));
            }
            5 if value.is_empty() => {
                return Err(RDataError::Invalid(
                    "SVCB ech value must not be empty".into(),
                ));
            }
            6 if value.is_empty() || !value.len().is_multiple_of(16) => {
                return Err(RDataError::Invalid(
                    "SVCB ipv6hint must contain one or more IPv6 addresses".into(),
                ));
            }
            7 => validate_dohpath(value)?,
            8 if !value.is_empty() => {
                return Err(RDataError::Invalid("SVCB ohttp value must be empty".into()));
            }
            9 if value.is_empty() || !value.len().is_multiple_of(2) => {
                return Err(RDataError::Invalid(
                    "SVCB tls-supported-groups must contain 16-bit values".into(),
                ));
            }
            9 => {
                let groups = value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>();
                let mut unique = groups.clone();
                unique.sort_unstable();
                unique.dedup();
                if groups.len() != unique.len() {
                    return Err(RDataError::Invalid(
                        "SVCB tls-supported-groups must not repeat a codepoint".into(),
                    ));
                }
            }
            10 => {
                let mut cursor = 0;
                while cursor < value.len() {
                    let segment_length = value[cursor] as usize;
                    cursor += 1;
                    if segment_length == 0 || cursor + segment_length > value.len() {
                        return Err(RDataError::Invalid(
                            "SVCB docpath contains an empty or truncated path segment".into(),
                        ));
                    }
                    cursor += segment_length;
                }
            }
            _ => {}
        }
        entries.push((key, value));
        previous_key = Some(key);
        offset = end;
    }

    if is_alias {
        return Ok(());
    }
    let keys = entries.iter().map(|(key, _)| *key).collect::<Vec<_>>();
    if keys.binary_search(&2).is_ok() && keys.binary_search(&1).is_err() {
        return Err(RDataError::Invalid(
            "SVCB no-default-alpn requires alpn".into(),
        ));
    }
    if let Ok(index) = keys.binary_search(&0) {
        let mandatory = entries[index].1;
        let mut previous = None;
        for pair in mandatory.as_chunks::<2>().0 {
            let key = u16::from_be_bytes([pair[0], pair[1]]);
            if key == 0 || previous.is_some_and(|previous| key <= previous) {
                return Err(RDataError::Invalid(
                    "SVCB mandatory keys must be unique, increasing, and exclude mandatory itself"
                        .into(),
                ));
            }
            if keys.binary_search(&key).is_err() {
                return Err(RDataError::Invalid(format!(
                    "SVCB mandatory key {key} is not present"
                )));
            }
            previous = Some(key);
        }
    }
    Ok(())
}

/// Enforce RFC 9461's DNS service binding requirement for DoH records.
/// Ordinary SVCB records remain governed by their own protocol mapping.
pub fn validate_rfc9461_dns_svcb(
    owner: &DnsName,
    rtype: RecordType,
    rdata: &RData,
) -> Result<(), &'static str> {
    if rtype != RecordType::SVCB || !is_rfc9461_dns_owner(owner) {
        return Ok(());
    }
    let RData::SVCB(data) = rdata else {
        return Ok(());
    };
    if data.priority == 0 {
        return Ok(());
    }
    validate_svc_params(&data.params, false).map_err(|_| "invalid SVCB service parameters")?;

    let Some(alpn) = svcb_param_value(&data.params, 1) else {
        return Ok(());
    };
    let mut offset = 0;
    let mut supports_http = false;
    while offset < alpn.len() {
        let length = alpn[offset] as usize;
        offset += 1;
        let protocol = &alpn[offset..offset + length];
        supports_http |= matches!(protocol, b"h2" | b"h3" | b"http/1.1");
        offset += length;
    }
    if supports_http && svcb_param_value(&data.params, 7).is_none() {
        return Err("RFC 9461 requires dohpath when DNS SVCB ALPN advertises HTTP");
    }
    Ok(())
}

fn is_rfc9461_dns_owner(owner: &DnsName) -> bool {
    let labels = owner.labels();
    labels.first().is_some_and(|label| label == "_dns")
        || labels.get(1).is_some_and(|label| {
            label == "_dns"
                && labels[0].strip_prefix('_').is_some_and(|port| {
                    !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
                })
        })
}

fn svcb_param_value(params: &[u8], requested_key: u16) -> Option<&[u8]> {
    let mut offset = 0;
    while offset < params.len() {
        if params.len() - offset < 4 {
            return None;
        }
        let key = u16::from_be_bytes([params[offset], params[offset + 1]]);
        let length = u16::from_be_bytes([params[offset + 2], params[offset + 3]]) as usize;
        offset += 4;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= params.len())?;
        if key == requested_key {
            return Some(&params[offset..end]);
        }
        offset = end;
    }
    None
}

/// RFC 9461 requires `dohpath` to be a UTF-8 relative URI Template containing
/// the `dns` variable and producing a usable HTTP `:path`. Keep validation at
/// the wire decoder boundary as well as in the master-file parser so
/// API/database-loaded opaque RDATA cannot bypass these key-specific rules.
fn validate_dohpath(value: &[u8]) -> Result<(), RDataError> {
    let template = std::str::from_utf8(value)
        .map_err(|_| RDataError::Invalid("SVCB dohpath must be valid UTF-8".into()))?;
    if template.is_empty() {
        return Err(RDataError::Invalid("SVCB dohpath must not be empty".into()));
    }
    let has_absolute_scheme = template.split_once(':').is_some_and(|(prefix, _)| {
        !prefix.is_empty()
            && prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
            && prefix.as_bytes()[0].is_ascii_alphabetic()
    });
    if has_absolute_scheme || !template.starts_with('/') || template.starts_with("//") {
        return Err(RDataError::Invalid(
            "SVCB dohpath must be a relative URI Template that produces an absolute-path :path"
                .into(),
        ));
    }

    let mut rest = template;
    let mut has_dns_variable = false;
    while let Some(open) = rest.find('{') {
        validate_dohpath_literal(&rest[..open])?;
        rest = &rest[open + 1..];
        let close = rest.find('}').ok_or_else(|| {
            RDataError::Invalid("SVCB dohpath contains an unterminated template expression".into())
        })?;
        let expression = &rest[..close];
        let (operator, variables) = expression
            .chars()
            .next()
            .filter(|character| {
                matches!(
                    character,
                    '+' | '#' | '.' | '/' | ';' | '?' | '&' | '=' | ',' | '!' | '@' | '|'
                )
            })
            .map_or((None, expression), |operator| {
                (Some(operator), &expression[operator.len_utf8()..])
            });
        if operator == Some('#') {
            return Err(RDataError::Invalid(
                "SVCB dohpath must not produce a URI fragment".into(),
            ));
        }
        if variables.is_empty() || variables.contains('{') {
            return Err(RDataError::Invalid(
                "SVCB dohpath contains an invalid URI Template expression".into(),
            ));
        }
        for variable in variables.split(',') {
            let name = parse_uri_template_varspec(variable)?;
            if name == "dns" {
                has_dns_variable = true;
            }
        }
        rest = &rest[close + 1..];
    }
    validate_dohpath_literal(rest)?;
    if !has_dns_variable {
        return Err(RDataError::Invalid(
            "SVCB dohpath URI Template must contain the dns variable".into(),
        ));
    }
    Ok(())
}

fn parse_uri_template_varspec(variable: &str) -> Result<&str, RDataError> {
    let modifier_index = variable.find([':', '*']);
    let (name, modifier) = modifier_index.map_or((variable, None), |index| {
        (&variable[..index], variable[index..].chars().next())
    });
    let valid_modifier = match modifier {
        None => true,
        Some('*') => modifier_index.is_some_and(|index| index + 1 == variable.len()),
        Some(':') => {
            let length = &variable[modifier_index.unwrap() + 1..];
            !length.is_empty()
                && length.len() <= 4
                && length.as_bytes()[0].is_ascii_digit()
                && length.as_bytes()[0] != b'0'
                && length.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    };
    if !valid_modifier || !valid_uri_template_varname(name) {
        return Err(RDataError::Invalid(
            "SVCB dohpath contains an invalid URI Template variable or modifier".into(),
        ));
    }
    Ok(name)
}

fn valid_uri_template_varname(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let bytes = name.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'.' => {
                if index == 0 || index + 1 == bytes.len() || bytes[index - 1] == b'.' {
                    return false;
                }
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len()
                    || !bytes[index + 1].is_ascii_hexdigit()
                    || !bytes[index + 2].is_ascii_hexdigit()
                {
                    return false;
                }
                index += 3;
            }
            byte if byte.is_ascii_alphanumeric() || byte == b'_' => {
                index += 1;
            }
            _ => return false,
        }
    }
    true
}

fn validate_dohpath_literal(literal: &str) -> Result<(), RDataError> {
    let bytes = literal.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len()
                    || !bytes[index + 1].is_ascii_hexdigit()
                    || !bytes[index + 2].is_ascii_hexdigit()
                {
                    return Err(RDataError::Invalid(
                        "SVCB dohpath contains an invalid percent-encoding".into(),
                    ));
                }
                index += 3;
            }
            b'{' | b'}' | b' ' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'|' => {
                return Err(RDataError::Invalid(
                    "SVCB dohpath contains an invalid URI Template literal".into(),
                ));
            }
            b'#' => {
                return Err(RDataError::Invalid(
                    "SVCB dohpath must not produce a URI fragment".into(),
                ));
            }
            byte if byte.is_ascii() && !(0x21..=0x7e).contains(&byte) => {
                return Err(RDataError::Invalid(
                    "SVCB dohpath contains an invalid URI Template literal".into(),
                ));
            }
            byte if byte.is_ascii() => index += 1,
            _ => {
                let character = literal[index..]
                    .chars()
                    .next()
                    .expect("valid UTF-8 boundary");
                let codepoint = character as u32;
                if !matches!(
                    codepoint,
                    0x00A0..=0xD7FF
                        | 0xE000..=0xF8FF
                        | 0xF900..=0xFDCF
                        | 0xFDF0..=0xFFEF
                        | 0x10000..=0xEFFFD
                        | 0xF0000..=0xFFFFD
                        | 0x100000..=0x10FFFD
                ) || (codepoint & 0xFFFF) >= 0xFFFE
                    || (0xFDD0..=0xFDEF).contains(&codepoint)
                {
                    return Err(RDataError::Invalid(
                        "SVCB dohpath contains an invalid URI Template literal".into(),
                    ));
                }
                index += character.len_utf8();
            }
        }
    }
    Ok(())
}

/// Deterministic payloads for the generic-form sweeps: edge cases, then
/// pseudo-random octets (xorshift) of lengths 0 to 47.
#[cfg(test)]
pub(crate) fn generic_payloads(seed: u64) -> Vec<Vec<u8>> {
    let mut payloads = vec![
        Vec::new(),
        vec![0],
        vec![0xc0, 0x00],
        vec![0; 22],
        vec![0; 255],
        vec![0x3f; 64],
        [vec![0, 1], vec![0xc0, 0x02]].concat(),
    ];
    let mut state = seed | 1;
    for length in 0..48usize {
        for _ in 0..2 {
            let mut payload = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                payload.push(state as u8);
            }
            payloads.push(payload);
        }
    }
    payloads
}

/// Every named RecordType and a sweep of type codes.
#[cfg(test)]
pub(crate) fn generic_type_codes() -> Vec<u16> {
    let mut codes: Vec<u16> = (0..=300).collect();
    codes.extend([
        1_000, 32_768, 61_439, 61_440, 65_279, 65_280, 65_400, 65_534, 65_535,
    ]);
    codes
}

/// One valid value of every type that has a typed `RData` variant, for the
/// RFC 3597 generic-form tests of the zone-file and management API paths.
#[cfg(test)]
pub(crate) fn typed_rdata_samples() -> Vec<(RecordType, RData)> {
    let name = |text: &str| DnsName::from_str(text).unwrap();
    let svcb = SvcbData {
        priority: 1,
        target: name("svc.example.net."),
        // alpn=h2,h3 port=8443
        params: vec![
            0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3', 0, 3, 0, 2, 0x20, 0xfb,
        ],
    };
    vec![
        (RecordType::A, RData::A(Ipv4Addr::new(192, 0, 2, 1))),
        (
            RecordType::AAAA,
            RData::AAAA("2001:db8::53".parse().unwrap()),
        ),
        (RecordType::NS, RData::NS(name("ns1.example.net."))),
        (RecordType::CNAME, RData::CNAME(name("Target.Example.net."))),
        (RecordType::PTR, RData::PTR(name("host.example.net."))),
        (
            RecordType::MX,
            RData::MX {
                preference: 10,
                exchange: name("mx.example.net."),
            },
        ),
        (
            RecordType::AFSDB,
            RData::AFSDB {
                subtype: 1,
                hostname: name("afs.example.net."),
            },
        ),
        (RecordType::X25, RData::X25(b"311061700956".to_vec())),
        (
            RecordType::ISDN,
            RData::ISDN {
                address: b"150862028003217".to_vec(),
                subaddress: Some(b"004".to_vec()),
            },
        ),
        (
            RecordType::RT,
            RData::RT {
                preference: 2,
                intermediate_host: name("relay.example.net."),
            },
        ),
        (
            RecordType::SOA,
            RData::SOA(SoaData {
                mname: name("ns1.example.net."),
                rname: name("hostmaster.example.net."),
                serial: 2026110601,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            }),
        ),
        (
            RecordType::TXT,
            RData::TXT(vec![
                b"v=spf1 -all".to_vec(),
                b"a \"quoted\\\" \x01".to_vec(),
            ]),
        ),
        (
            RecordType::SRV,
            RData::SRV(SrvData {
                priority: 0,
                weight: 5,
                port: 5060,
                target: name("sip.example.net."),
            }),
        ),
        (
            RecordType::CAA,
            RData::CAA(CaaData {
                flags: 128,
                tag: "issue".into(),
                value: b"ca.example; account=1".to_vec(),
            }),
        ),
        (
            RecordType::HINFO,
            RData::HINFO {
                cpu: b"RISC-V".to_vec(),
                os: b"Linux 6".to_vec(),
            },
        ),
        (RecordType::SVCB, RData::SVCB(svcb.clone())),
        (RecordType::HTTPS, RData::HTTPS(svcb)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::name::{DnsName, NameError};

    #[test]
    fn generic_rdata_of_a_known_type_decodes_to_its_typed_variant() {
        for (rtype, rdata) in typed_rdata_samples() {
            let mut wire = Vec::new();
            rdata.encode(&mut wire);
            assert_eq!(RData::from_generic(rtype, &wire).unwrap(), rdata, "{rtype}");
        }
        // MINFO keeps opaque RDATA, but only in uncompressed form.
        let minfo = [1, b'r', 0, 1, b'e', 0];
        assert!(matches!(
            RData::from_generic(RecordType::from(14), &minfo),
            Ok(RData::Raw { type_code: 14, .. })
        ));
        let compressed = [1, b'r', 0, 1, b'e', 0xc0, 0x00];
        assert!(RData::from_generic(RecordType::from(14), &compressed).is_err());
        // NS with a pointer back to its own first octet.
        assert!(RData::from_generic(RecordType::NS, &[1, b'a', 0xc0, 0x00]).is_err());
        assert!(RData::from_generic(RecordType::A, &[192, 0, 2]).is_err());
    }

    fn roundtrip(rtype: RecordType, rdata: &RData) -> RData {
        let mut buf = Vec::new();
        rdata.encode(&mut buf);
        RData::decode(rtype, &buf, 0, buf.len()).expect("decode")
    }

    #[test]
    fn structured_rdata_rejects_trailing_octets_instead_of_dropping_them() {
        let mut name = Vec::new();
        DnsName::from_str("example.com").unwrap().encode(&mut name);
        let mut cases = Vec::new();
        for rtype in [RecordType::NS, RecordType::CNAME, RecordType::PTR] {
            let mut wire = name.clone();
            wire.push(0xaa);
            cases.push((rtype, wire));
        }
        let mut mx = vec![0, 10];
        mx.extend_from_slice(&name);
        mx.push(0xaa);
        cases.push((RecordType::MX, mx));

        let mut soa = name.clone();
        soa.extend_from_slice(&name);
        soa.extend_from_slice(&[0; 20]);
        soa.push(0xaa);
        cases.push((RecordType::SOA, soa));

        let mut srv = vec![0; 6];
        srv.extend_from_slice(&name);
        srv.push(0xaa);
        cases.push((RecordType::SRV, srv));
        cases.push((RecordType::HINFO, vec![0, 0, 0xaa]));

        for (rtype, wire) in cases {
            assert!(
                matches!(
                    RData::decode(rtype, &wire, 0, wire.len()),
                    Err(RDataError::TrailingData { trailing: 1, .. })
                ),
                "{rtype:?} accepted trailing data"
            );
        }
    }

    #[test]
    fn rdata_decoder_rejects_overflowing_or_out_of_bounds_ranges() {
        assert!(matches!(
            RData::decode(RecordType::TXT, &[], usize::MAX, 1),
            Err(RDataError::TooShort("rdata offset overflow"))
        ));
        assert!(matches!(
            RData::decode(RecordType::TXT, &[], usize::MAX - 1, 4),
            Err(RDataError::TooShort("rdata offset overflow"))
        ));
        assert!(matches!(
            RData::decode(RecordType::TXT, &[], 1, 0),
            Err(RDataError::TooShort("rdata extends beyond buffer"))
        ));
    }

    #[test]
    fn srv_target_is_decompressed_and_svcb_target_is_not() {
        let mut wire = Vec::new();
        DnsName::from_str("example.com").unwrap().encode(&mut wire);
        let target_offset = wire.len();

        let mut srv = vec![0; 6];
        srv.extend_from_slice(&[0xc0, 0x00]);
        wire.extend_from_slice(&srv);
        // RFC 3597 §4: accepted compressed from old senders (RFC 2052), but
        // always sent uncompressed (RFC 2782).
        let decoded = RData::decode(RecordType::SRV, &wire, target_offset, srv.len()).unwrap();
        let mut expected = vec![0; 6];
        DnsName::from_str("example.com")
            .unwrap()
            .encode(&mut expected);
        let mut map = crate::protocol::name::CompressionMap::default();
        let mut encoded = Vec::new();
        decoded.encode_compressed(&mut encoded, &mut map);
        assert_eq!(encoded, expected);
        // A pointer means nothing in generic zone text.
        assert!(RData::from_generic(RecordType::SRV, &srv).is_err());

        let svcb_offset = wire.len();
        let svcb = [0, 1, 0xc0, 0x00];
        wire.extend_from_slice(&svcb);
        assert!(matches!(
            RData::decode(RecordType::SVCB, &wire, svcb_offset, svcb.len()),
            Err(RDataError::Name(NameError::CompressionNotAllowed))
        ));
    }

    fn wire_name(name: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        DnsName::from_str(name).unwrap().encode(&mut wire);
        wire
    }

    fn canonical_form(rdata: &RData) -> Vec<u8> {
        let mut canonical = Vec::new();
        rdata.try_encode_canonical(&mut canonical).unwrap();
        canonical
    }

    /// RFC 3597 §6 and §7, RFC 6840 §5.1: for types newer than RFC 3597 and
    /// for NSEC, the canonical form and equality keep the case of names.
    #[test]
    fn names_in_new_types_and_nsec_keep_their_case() {
        for (rtype, prefix, suffix) in [
            (RecordType::SVCB, vec![0, 1], vec![0, 3, 0, 2, 1, 187]),
            (RecordType::HTTPS, vec![0, 0], vec![]),
            (RecordType::NSEC, vec![], vec![0, 1, 0x40]),
            (RecordType::Unknown(65400), vec![], vec![]),
        ] {
            let build = |name: &str| {
                let wire = [prefix.clone(), wire_name(name), suffix.clone()].concat();
                let rdata = RData::decode(rtype, &wire, 0, wire.len()).unwrap();
                assert_eq!(canonical_form(&rdata), wire, "{rtype}");
                rdata
            };
            let mixed = build("Host.Example");
            assert_eq!(mixed, build("Host.Example"), "{rtype}");
            assert_ne!(mixed, build("host.example"), "{rtype}");
        }
    }

    /// The types published before RFC 3597 compare names without regard to
    /// case, whether this server decodes them or keeps them opaque.
    #[test]
    fn names_in_old_types_compare_without_case() {
        for (rtype, prefix, suffix) in [
            (RecordType::NS, vec![], vec![]),
            (RecordType::SRV, vec![0; 6], vec![]),
            (RecordType::DNAME, vec![], vec![]),
            (RecordType::Unknown(36), vec![0, 1], vec![]),
            (RecordType::Unknown(30), vec![], vec![0x40]),
            // A6 with 64 prefix bits: 8 address octets, then the name.
            (
                RecordType::Unknown(38),
                [vec![64], vec![b'A'; 8]].concat(),
                vec![],
            ),
        ] {
            let build = |name: &str, suffix: &[u8]| {
                let wire = [prefix.clone(), wire_name(name), suffix.to_vec()].concat();
                RData::decode(rtype, &wire, 0, wire.len()).unwrap()
            };
            let mixed = build("Host.Example", &suffix);
            let lower = build("host.example", &suffix);
            assert_eq!(mixed, lower, "{rtype}");
            assert_eq!(canonical_form(&mixed), canonical_form(&lower), "{rtype}");
            // Only the names ignore case, not the octets around them.
            let expected = [prefix.clone(), wire_name("host.example"), suffix.clone()].concat();
            assert_eq!(canonical_form(&mixed), expected, "{rtype}");
            assert_ne!(mixed, build("other.example", &suffix), "{rtype}");
        }
        let a6 = |octet: u8| RData::Raw {
            type_code: 38,
            data: [vec![64], vec![octet; 8], wire_name("example")].concat(),
        };
        assert_ne!(a6(b'A'), a6(b'a'));
        // Without a prefix name, or with an impossible prefix length, there
        // is no name to change.
        for data in [[vec![0], vec![b'A'; 16]].concat(), vec![129, b'A'], vec![]] {
            let rdata = RData::Raw {
                type_code: 38,
                data: data.clone(),
            };
            assert_eq!(canonical_form(&rdata), data);
        }
    }

    #[test]
    fn malformed_rdata_of_retired_types_stays_opaque() {
        for type_code in [30, 38] {
            for data in [
                &[][..],
                &[0xde, 0xad, 0xbe, 0xef],
                &[1],
                &[127, b'A', 5, b'B'],
            ] {
                let rtype = RecordType::from(type_code);
                let rdata = RData::from_generic(rtype, data).unwrap();
                assert_eq!(canonical_form(&rdata), data, "TYPE{type_code}");
                assert_eq!(RData::decode(rtype, data, 0, data.len()).unwrap(), rdata);
            }
        }
    }

    #[test]
    fn canonical_raw_rdata_lowercases_embedded_domain_names() {
        for (type_code, fixed_prefix, suffix) in [
            (39, 0usize, Vec::new()),        // DNAME
            (30, 0usize, vec![0x40, 0x01]),  // NXT bitmap
            (46, 18usize, vec![0xAA, 0xBB]), // RRSIG signer + signature
        ] {
            let name = DnsName::from_str("Next.ExAmPlE").unwrap();
            let mut wire = vec![0; fixed_prefix];
            name.encode(&mut wire);
            wire.extend_from_slice(&suffix);
            let data = RData::Raw {
                type_code,
                data: wire,
            };
            let mut canonical = Vec::new();
            data.try_encode_canonical(&mut canonical).unwrap();

            let mut expected = vec![0; fixed_prefix];
            DnsName::from_str("next.example")
                .unwrap()
                .encode(&mut expected);
            expected.extend_from_slice(&suffix);
            assert_eq!(canonical, expected, "TYPE{type_code}");
        }
    }

    #[test]
    fn canonical_raw_rdata_handles_prefixes_and_naptr_character_strings() {
        let first = DnsName::from_str("One.ExAmPlE").unwrap();
        let second = DnsName::from_str("Two.ExAmPlE").unwrap();

        let mut afsdb = vec![0, 1];
        first.encode(&mut afsdb);
        let mut expected_afsdb = vec![0, 1];
        DnsName::from_str("one.example")
            .unwrap()
            .encode(&mut expected_afsdb);
        let mut actual_afsdb = Vec::new();
        RData::Raw {
            type_code: 18,
            data: afsdb,
        }
        .try_encode_canonical(&mut actual_afsdb)
        .unwrap();
        assert_eq!(actual_afsdb, expected_afsdb);

        let mut minfo = Vec::new();
        first.encode(&mut minfo);
        second.encode(&mut minfo);
        let mut expected_minfo = Vec::new();
        DnsName::from_str("one.example")
            .unwrap()
            .encode(&mut expected_minfo);
        DnsName::from_str("two.example")
            .unwrap()
            .encode(&mut expected_minfo);
        let mut actual_minfo = Vec::new();
        RData::Raw {
            type_code: 14,
            data: minfo,
        }
        .try_encode_canonical(&mut actual_minfo)
        .unwrap();
        assert_eq!(actual_minfo, expected_minfo);

        let mut naptr = vec![0, 1, 0, 2, 1, b'S', 1, b'U', 1, b'R'];
        first.encode(&mut naptr);
        let mut expected_naptr = vec![0, 1, 0, 2, 1, b'S', 1, b'U', 1, b'R'];
        DnsName::from_str("one.example")
            .unwrap()
            .encode(&mut expected_naptr);
        let mut actual_naptr = Vec::new();
        RData::Raw {
            type_code: 35,
            data: naptr,
        }
        .try_encode_canonical(&mut actual_naptr)
        .unwrap();
        assert_eq!(actual_naptr, expected_naptr);
    }

    #[test]
    fn fallible_rdata_encoder_rejects_oversized_caa_and_hinfo_without_writing() {
        let invalid = [
            RData::CAA(CaaData {
                flags: 0,
                tag: "x".repeat(256),
                value: Vec::new(),
            }),
            RData::HINFO {
                cpu: vec![0; 256],
                os: Vec::new(),
            },
        ];
        for rdata in invalid {
            let mut out = vec![0xaa];
            assert!(rdata.try_encode(&mut out).is_err());
            assert_eq!(out, [0xaa]);
        }
    }

    #[test]
    fn https_alias_mode_roundtrip() {
        let rdata = RData::HTTPS(SvcbData {
            priority: 0,
            target: DnsName::from_str("svc.example.com").unwrap(),
            params: Vec::new(),
        });
        assert_eq!(roundtrip(RecordType::HTTPS, &rdata), rdata);
    }

    #[test]
    fn https_service_mode_with_params_roundtrip() {
        // SvcParamKey=1 (alpn), value length 9, "h2"+"http/1.1" length-prefixed
        let params = vec![
            0x00, 0x01, // key: alpn
            0x00, 0x0C, // value length: 12
            0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ];
        let rdata = RData::HTTPS(SvcbData {
            priority: 1,
            target: DnsName::root(),
            params,
        });
        assert_eq!(roundtrip(RecordType::HTTPS, &rdata), rdata);
    }

    #[test]
    fn svcb_roundtrip() {
        let rdata = RData::SVCB(SvcbData {
            priority: 5,
            target: DnsName::from_str("backend.example.com").unwrap(),
            params: vec![0x00, 0x03, 0x00, 0x02, 0x01, 0xBB], // port=443
        });
        assert_eq!(roundtrip(RecordType::SVCB, &rdata), rdata);
    }

    #[test]
    fn validates_registered_tls_supported_groups_and_docpath_wire_values() {
        let mut valid = vec![0, 1, 0]; // priority 1, root target
        valid.extend_from_slice(&[0, 9, 0, 4, 0, 29, 0, 23]);
        assert!(RData::decode(RecordType::HTTPS, &valid, 0, valid.len()).is_ok());

        let mut duplicate_group = vec![0, 1, 0];
        duplicate_group.extend_from_slice(&[0, 9, 0, 4, 0, 29, 0, 29]);
        assert!(
            RData::decode(
                RecordType::HTTPS,
                &duplicate_group,
                0,
                duplicate_group.len()
            )
            .is_err()
        );

        let mut valid_docpath = vec![0, 1, 0];
        valid_docpath.extend_from_slice(&[0, 10, 0, 4, 3, b'd', b'n', b's']);
        assert!(RData::decode(RecordType::HTTPS, &valid_docpath, 0, valid_docpath.len()).is_ok());

        let mut empty_segment = vec![0, 1, 0];
        empty_segment.extend_from_slice(&[0, 10, 0, 1, 0]);
        assert!(RData::decode(RecordType::HTTPS, &empty_segment, 0, empty_segment.len()).is_err());

        let mut truncated_segment = vec![0, 1, 0];
        truncated_segment.extend_from_slice(&[0, 10, 0, 2, 3, b'd']);
        assert!(
            RData::decode(
                RecordType::HTTPS,
                &truncated_segment,
                0,
                truncated_segment.len()
            )
            .is_err()
        );
    }

    /// RFC 9460 §2.4.2: recipients ignore the parameters of an AliasMode
    /// record. Only their framing (§2.2) must be right.
    #[test]
    fn alias_mode_ignores_parameter_values_but_not_broken_framing() {
        let decode = |priority: u8, params: &[u8]| {
            let mut wire = vec![0, priority, 1, b'a', 0];
            wire.extend_from_slice(params);
            RData::decode(RecordType::HTTPS, &wire, 0, wire.len())
        };
        // port with one octet, an empty alpn, mandatory without its key
        for values in [
            &[0, 3, 0, 1, 9][..],
            &[0, 1, 0, 0],
            &[0, 0, 0, 2, 0, 1],
            &[0, 2, 0, 0],
        ] {
            assert!(decode(1, values).is_err());
            let alias = decode(0, values).unwrap();
            let mut wire = Vec::new();
            alias.encode(&mut wire);
            assert_eq!(&wire[5..], values, "the parameters are passed on");
        }
        for framing in [
            &[0, 3, 0, 2, 9][..],
            &[0, 3, 0],
            &[0, 9, 0, 0, 0, 8, 0, 0],
            &[0, 9, 0, 0, 0, 9, 0, 0],
        ] {
            assert!(decode(0, framing).is_err());
        }
    }

    #[test]
    fn dohpath_requires_relative_utf8_template_with_dns_variable() {
        let make_wire = |value: &[u8]| {
            let mut wire = vec![0, 1, 0]; // ServiceMode, root target
            wire.extend_from_slice(&[0, 7]);
            wire.extend_from_slice(&(value.len() as u16).to_be_bytes());
            wire.extend_from_slice(value);
            wire
        };

        for valid in [
            b"/dns-query{?dns}".as_slice(),
            b"/q{?name,dns}".as_slice(),
            b"/q{+dns}".as_slice(),
            b"/q{dns_name}{?dns}".as_slice(),
            b"/q{dns%2Dname}{?dns}".as_slice(),
            b"/q{dns:3}".as_slice(),
        ] {
            let wire = make_wire(valid);
            assert!(
                RData::decode(RecordType::SVCB, &wire, 0, wire.len()).is_ok(),
                "valid URI Template rejected: {}",
                String::from_utf8_lossy(valid)
            );
        }

        for invalid in [
            b"".as_slice(),
            b"/dns-query".as_slice(),
            b"https://resolver.example/q{?dns}".as_slice(),
            b"//resolver.example/q{?dns}".as_slice(),
            b"/q{?dns".as_slice(),
            b"/q}x{?dns}".as_slice(),
            b"/q{dns:abc}".as_slice(),
            b"/q{dns-name}{?dns}".as_slice(),
            b"/q{dns..name}{?dns}".as_slice(),
            b"/q{dns%xx}{?dns}".as_slice(),
            b"/q{dns:0}".as_slice(),
            b"/q{dns:10000}".as_slice(),
            b"/q{dns**}".as_slice(),
            b"/q{?name}".as_slice(),
            b"/q%xy{?dns}".as_slice(),
            b"/q#fragment{?dns}".as_slice(),
            &[b'/', 0xff, b'{', b'?', b'd', b'n', b's', b'}'],
        ] {
            let wire = make_wire(invalid);
            assert!(RData::decode(RecordType::SVCB, &wire, 0, wire.len()).is_err());
        }
    }

    #[test]
    fn https_truncated_rdata_errors() {
        // Only the priority field, no target, no params.
        let buf = [0x00, 0x01];
        let err = RData::decode(RecordType::HTTPS, &buf, 0, buf.len());
        assert!(
            err.is_err(),
            "expected truncated HTTPS to error, got {:?}",
            err
        );
    }

    #[test]
    fn hinfo_roundtrip() {
        let rdata = RData::HINFO {
            cpu: b"RFC8482".to_vec(),
            os: Vec::new(),
        };
        assert_eq!(roundtrip(RecordType::HINFO, &rdata), rdata);

        let rdata2 = RData::HINFO {
            cpu: b"amd64".to_vec(),
            os: b"linux".to_vec(),
        };
        assert_eq!(roundtrip(RecordType::HINFO, &rdata2), rdata2);
    }

    #[test]
    fn hinfo_truncated_errors() {
        // cpu_len=5 but only 2 bytes follow
        let buf = [0x05, b'a', b'b'];
        assert!(RData::decode(RecordType::HINFO, &buf, 0, buf.len()).is_err());
    }

    #[test]
    fn https_too_short_for_priority_errors() {
        let buf = [0x00];
        let err = RData::decode(RecordType::HTTPS, &buf, 0, buf.len());
        assert!(err.is_err());
    }

    // ---- Phase 3: comprehensive per-type round-trip coverage ----

    #[test]
    fn a_roundtrip() {
        let rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(roundtrip(RecordType::A, &rdata), rdata);
    }

    #[test]
    fn aaaa_roundtrip() {
        let rdata = RData::AAAA("2001:db8::1".parse().unwrap());
        assert_eq!(roundtrip(RecordType::AAAA, &rdata), rdata);
    }

    #[test]
    fn ns_roundtrip() {
        let rdata = RData::NS(DnsName::from_str("ns1.example.com").unwrap());
        assert_eq!(roundtrip(RecordType::NS, &rdata), rdata);
    }

    #[test]
    fn cname_roundtrip() {
        let rdata = RData::CNAME(DnsName::from_str("target.example.com").unwrap());
        assert_eq!(roundtrip(RecordType::CNAME, &rdata), rdata);
    }

    #[test]
    fn ptr_roundtrip() {
        let rdata = RData::PTR(DnsName::from_str("host.example.com").unwrap());
        assert_eq!(roundtrip(RecordType::PTR, &rdata), rdata);
    }

    #[test]
    fn mx_roundtrip() {
        let rdata = RData::MX {
            preference: 10,
            exchange: DnsName::from_str("mail.example.com").unwrap(),
        };
        assert_eq!(roundtrip(RecordType::MX, &rdata), rdata);
    }

    #[test]
    fn afsdb_matches_rfc1183_vector_and_decompresses_legacy_names() {
        let rdata = RData::AFSDB {
            subtype: 1,
            hostname: DnsName::from_str("bigbird.toaster.com.").unwrap(),
        };
        let mut encoded = Vec::new();
        rdata.encode(&mut encoded);
        assert_eq!(
            encoded,
            [
                0, 1, 7, b'b', b'i', b'g', b'b', b'i', b'r', b'd', 7, b't', b'o', b'a', b's', b't',
                b'e', b'r', 3, b'c', b'o', b'm', 0
            ]
        );
        assert_eq!(
            RData::decode(RecordType::AFSDB, &encoded, 0, encoded.len()).unwrap(),
            rdata
        );

        // RFC 3597 recommends decompressing AFSDB's legacy embedded name.
        let mut message = Vec::new();
        DnsName::from_str("bigbird.toaster.com.")
            .unwrap()
            .encode(&mut message);
        let rdata_offset = message.len();
        message.extend_from_slice(&[0, 2, 0xc0, 0]);
        let decoded = RData::decode(RecordType::AFSDB, &message, rdata_offset, 4).unwrap();
        assert_eq!(
            decoded,
            RData::AFSDB {
                subtype: 2,
                hostname: DnsName::from_str("bigbird.toaster.com.").unwrap(),
            }
        );
        let mut decompressed = Vec::new();
        decoded.encode(&mut decompressed);
        assert_eq!(&decompressed[..2], &[0, 2]);
        assert_eq!(&decompressed[2..], &encoded[2..]);
    }

    #[test]
    fn x25_matches_rfc1183_wire_vector_and_rejects_invalid_addresses() {
        let rdata = RData::X25(b"311061700956".to_vec());
        let mut encoded = Vec::new();
        rdata.try_encode(&mut encoded).unwrap();
        assert_eq!(encoded, b"\x0c311061700956");
        assert_eq!(
            RData::decode(RecordType::X25, &encoded, 0, encoded.len()).unwrap(),
            rdata
        );
        let mut canonical = Vec::new();
        rdata.try_encode_canonical(&mut canonical).unwrap();
        assert_eq!(canonical, encoded);

        for invalid in [b"123".as_slice(), b"12a4", b"123".repeat(86).as_slice()] {
            assert!(validate_x25_address(invalid).is_err());
        }
        assert!(RData::decode(RecordType::X25, b"\x0412a4", 0, 5).is_err());
        assert!(RData::decode(RecordType::X25, b"\x051234", 0, 5).is_err());
        let mut untouched = vec![0xaa];
        assert!(
            RData::X25(b"12a4".to_vec())
                .try_encode(&mut untouched)
                .is_err()
        );
        assert_eq!(untouched, [0xaa]);
    }

    #[test]
    fn isdn_matches_rfc1183_single_and_dual_string_vectors() {
        let address = b"150862028003217".to_vec();
        let rdata = RData::ISDN {
            address: address.clone(),
            subaddress: Some(b"004".to_vec()),
        };
        let mut encoded = Vec::new();
        rdata.try_encode(&mut encoded).unwrap();
        let mut expected = vec![15];
        expected.extend_from_slice(b"150862028003217");
        expected.push(3);
        expected.extend_from_slice(b"004");
        assert_eq!(encoded, expected);
        assert_eq!(
            RData::decode(RecordType::ISDN, &encoded, 0, encoded.len()).unwrap(),
            rdata
        );

        let address_only = RData::ISDN {
            address: address.clone(),
            subaddress: None,
        };
        let mut single = Vec::new();
        address_only.try_encode(&mut single).unwrap();
        assert_eq!(single, [vec![15], address].concat());
        assert_eq!(
            RData::decode(RecordType::ISDN, &single, 0, single.len()).unwrap(),
            address_only
        );

        for invalid in [
            RData::ISDN {
                address: vec![],
                subaddress: None,
            },
            RData::ISDN {
                address: vec![0x80],
                subaddress: None,
            },
            RData::ISDN {
                address: b"123".to_vec(),
                subaddress: Some(b"00G".to_vec()),
            },
        ] {
            assert!(invalid.try_encode(&mut Vec::new()).is_err());
        }
        assert!(RData::decode(RecordType::ISDN, &[0, 0], 0, 2).is_err());
        assert!(RData::decode(RecordType::ISDN, &[1, b'1', 2, b'0'], 0, 4).is_err());
    }

    #[test]
    fn rt_matches_rfc1183_preference_and_intermediate_host_wire_format() {
        let data = RData::RT {
            preference: 2,
            intermediate_host: DnsName::from_str("relay.example.com.").unwrap(),
        };
        let mut wire = Vec::new();
        data.try_encode(&mut wire).unwrap();
        let mut expected = vec![0, 2];
        DnsName::from_str("relay.example.com.")
            .unwrap()
            .encode(&mut expected);
        assert_eq!(wire, expected);
        assert_eq!(
            RData::decode(RecordType::RT, &wire, 0, wire.len()).unwrap(),
            data
        );

        let mut canonical = Vec::new();
        data.try_encode_canonical(&mut canonical).unwrap();
        let mut expected_canonical = vec![0, 2];
        DnsName::from_str("relay.example.com.")
            .unwrap()
            .encode_canonical(&mut expected_canonical);
        assert_eq!(canonical, expected_canonical);

        let mut compressed_message = Vec::new();
        DnsName::from_str("relay.example.com.")
            .unwrap()
            .encode(&mut compressed_message);
        compressed_message.extend_from_slice(&[0, 2, 0xc0, 0]);
        let decoded = RData::decode(
            RecordType::RT,
            &compressed_message,
            compressed_message.len() - 4,
            4,
        )
        .unwrap();
        assert_eq!(decoded, data, "legacy compressed RT names are decoded");

        assert!(RData::decode(RecordType::RT, &[0, 2], 0, 2).is_err());
        assert!(RData::decode(RecordType::RT, &[0, 2, 0, 0], 0, 4).is_err());
    }

    #[test]
    fn soa_roundtrip() {
        let rdata = RData::SOA(SoaData {
            mname: DnsName::from_str("ns1.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 2024010101,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        });
        assert_eq!(roundtrip(RecordType::SOA, &rdata), rdata);
    }

    #[test]
    fn txt_single_string_roundtrip() {
        let rdata = RData::TXT(vec![b"hello world".to_vec()]);
        assert_eq!(roundtrip(RecordType::TXT, &rdata), rdata);
    }

    #[test]
    fn txt_multi_string_roundtrip() {
        let rdata = RData::TXT(vec![
            b"v=spf1".to_vec(),
            b"ip4:192.0.2.0/24".to_vec(),
            b"-all".to_vec(),
        ]);
        assert_eq!(roundtrip(RecordType::TXT, &rdata), rdata);
    }

    #[test]
    fn txt_empty_string_roundtrip() {
        let rdata = RData::TXT(vec![Vec::new()]);
        assert_eq!(roundtrip(RecordType::TXT, &rdata), rdata);
    }

    #[test]
    fn txt_rdata_requires_at_least_one_character_string() {
        assert!(matches!(
            RData::decode(RecordType::TXT, &[], 0, 0),
            Err(RDataError::TooShort(_))
        ));

        let empty_string_wire = [0];
        assert_eq!(
            RData::decode(RecordType::TXT, &empty_string_wire, 0, 1).unwrap(),
            RData::TXT(vec![Vec::new()])
        );
        assert!(RData::TXT(Vec::new()).try_encode(&mut Vec::new()).is_err());
    }

    #[test]
    fn txt_max_length_string_roundtrip() {
        let rdata = RData::TXT(vec![vec![b'x'; 255]]);
        assert_eq!(roundtrip(RecordType::TXT, &rdata), rdata);
    }

    #[test]
    fn txt_oversized_character_string_is_rejected_without_mutating_output() {
        let invalid = RData::TXT(vec![vec![b'x'; 256]]);
        let mut out = vec![0xaa];
        assert!(invalid.try_encode(&mut out).is_err());
        assert_eq!(out, [0xaa]);
    }

    #[test]
    fn srv_roundtrip() {
        let rdata = RData::SRV(SrvData {
            priority: 10,
            weight: 60,
            port: 5060,
            target: DnsName::from_str("sipserver.example.com").unwrap(),
        });
        assert_eq!(roundtrip(RecordType::SRV, &rdata), rdata);
    }

    #[test]
    fn caa_roundtrip() {
        let rdata = RData::CAA(CaaData {
            flags: 0,
            tag: "issue".to_string(),
            value: b"letsencrypt.org".to_vec(),
        });
        assert_eq!(roundtrip(RecordType::CAA, &rdata), rdata);
    }

    #[test]
    fn dnssec_types_raw_roundtrip() {
        // DS, DNSKEY, RRSIG, NSEC, NSEC3 all fall through to RData::Raw.
        // We just need to prove the bytes come back untouched.
        let payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34, 0x56, 0x78];
        for rtype in [
            RecordType::DS,
            RecordType::DNSKEY,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::NSEC3,
        ] {
            let decoded = RData::decode(rtype, &payload, 0, payload.len()).expect("decode");
            let mut encoded = Vec::new();
            decoded.encode(&mut encoded);
            assert_eq!(encoded, payload, "{:?} round-trip", rtype);
        }
    }

    // ---- Malformed-input assertions: must return Err, never panic ----

    #[test]
    fn a_wrong_length_errors() {
        assert!(RData::decode(RecordType::A, &[1, 2, 3], 0, 3).is_err());
        assert!(RData::decode(RecordType::A, &[1, 2, 3, 4, 5], 0, 5).is_err());
    }

    #[test]
    fn aaaa_wrong_length_errors() {
        assert!(RData::decode(RecordType::AAAA, &[0u8; 15], 0, 15).is_err());
        assert!(RData::decode(RecordType::AAAA, &[0u8; 17], 0, 17).is_err());
    }

    #[test]
    fn mx_too_short_errors() {
        // rdlength 1 is not enough for a preference (2 bytes) + name.
        assert!(RData::decode(RecordType::MX, &[0x00], 0, 1).is_err());
    }

    #[test]
    fn srv_too_short_errors() {
        assert!(RData::decode(RecordType::SRV, &[0u8; 4], 0, 4).is_err());
    }

    #[test]
    fn caa_tag_len_overflow_errors() {
        // flags=0, tag_len=10 but only 3 bytes of rdata follow.
        let buf = [0x00, 0x0A, b'a', b'b', b'c'];
        assert!(RData::decode(RecordType::CAA, &buf, 0, buf.len()).is_err());
    }

    #[test]
    fn caa_wire_decoder_rejects_invalid_tags_and_keeps_the_case_of_valid_tags() {
        // RFC 8659 makes tag matching case-insensitive; it does not allow a
        // server to rewrite the RDATA it passes on. The octets must come
        // back out exactly, in the normal and the canonical encoding.
        let uppercase = [0, 5, b'I', b'S', b'S', b'U', b'E', b'x'];
        let RData::CAA(decoded) =
            RData::decode(RecordType::CAA, &uppercase, 0, uppercase.len()).expect("valid CAA")
        else {
            panic!("expected CAA RDATA");
        };
        assert_eq!(decoded.tag, "ISSUE");
        assert_eq!(decoded.value, b"x");
        let rdata = RData::CAA(decoded);
        let mut encoded = Vec::new();
        rdata.encode(&mut encoded);
        assert_eq!(encoded, uppercase);
        let mut canonical = Vec::new();
        rdata.try_encode_canonical(&mut canonical).unwrap();
        assert_eq!(canonical, uppercase);

        for tag in [b"".as_slice(), b"issue-"] {
            let mut wire = vec![0, tag.len() as u8];
            wire.extend_from_slice(tag);
            assert!(RData::decode(RecordType::CAA, &wire, 0, wire.len()).is_err());
        }
        let long_tag = vec![b'a'; 255];
        let mut wire = vec![0, u8::MAX];
        wire.extend_from_slice(&long_tag);
        assert!(RData::decode(RecordType::CAA, &wire, 0, wire.len()).is_ok());
        let non_ascii = [0, 2, 0xc3, 0xa9];
        assert!(RData::decode(RecordType::CAA, &non_ascii, 0, non_ascii.len()).is_err());
    }

    #[test]
    fn txt_string_len_overflow_errors() {
        // string_len=10 but only 3 payload bytes.
        let buf = [0x0A, b'a', b'b', b'c'];
        assert!(RData::decode(RecordType::TXT, &buf, 0, buf.len()).is_err());
    }

    #[test]
    fn rdata_end_past_buffer_errors() {
        // Claiming rdlength 100 with a 4-byte buffer must be rejected, not panic.
        let buf = [0u8; 4];
        assert!(RData::decode(RecordType::A, &buf, 0, 100).is_err());
    }

    #[test]
    fn cname_name_past_end_errors() {
        // label says 10 bytes but only 3 follow.
        let buf = [0x0A, b'a', b'b', b'c'];
        assert!(RData::decode(RecordType::CNAME, &buf, 0, buf.len()).is_err());
    }
}
