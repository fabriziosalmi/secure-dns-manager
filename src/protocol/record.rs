use super::name::{CompressionMap, DnsName};
use super::rdata::{RData, RDataError};

/// DNS record types (RFC 1035 + extensions)
// Variant names are the RFC mnemonics (AAAA, CNAME, SOA, ...), not Rust acronyms.
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    A,      // 1 - IPv4 address
    NS,     // 2 - Name server
    CNAME,  // 5 - Canonical name
    SOA,    // 6 - Start of authority
    PTR,    // 12 - Pointer
    HINFO,  // 13 - Host info (used for RFC 8482 ANY responses)
    MX,     // 15 - Mail exchange
    AFSDB,  // 18 - AFS database location (RFC 1183)
    X25,    // 19 - X.25 PSDN address (RFC 1183)
    ISDN,   // 20 - ISDN address (RFC 1183)
    RT,     // 21 - Route through (RFC 1183)
    TXT,    // 16 - Text
    AAAA,   // 28 - IPv6 address
    SRV,    // 33 - Service locator
    DNAME,  // 39 - Delegation name (RFC 6672)
    OPT,    // 41 - EDNS(0) pseudo-record
    DS,     // 43 - Delegation signer (DNSSEC)
    RRSIG,  // 46 - DNSSEC signature
    NSEC,   // 47 - Next secure (DNSSEC)
    DNSKEY, // 48 - DNS key (DNSSEC)
    NSEC3,  // 50 - NSEC3 (DNSSEC)
    SVCB,   // 64 - Service binding (RFC 9460)
    HTTPS,  // 65 - HTTPS service binding (RFC 9460)
    CAA,    // 257 - Certification authority authorization
    ANY,    // 255 - Wildcard query type (QTYPE only)
    Unknown(u16),
}

impl From<u16> for RecordType {
    fn from(val: u16) -> Self {
        match val {
            1 => Self::A,
            2 => Self::NS,
            5 => Self::CNAME,
            6 => Self::SOA,
            12 => Self::PTR,
            13 => Self::HINFO,
            15 => Self::MX,
            18 => Self::AFSDB,
            19 => Self::X25,
            20 => Self::ISDN,
            21 => Self::RT,
            16 => Self::TXT,
            28 => Self::AAAA,
            33 => Self::SRV,
            39 => Self::DNAME,
            41 => Self::OPT,
            43 => Self::DS,
            46 => Self::RRSIG,
            47 => Self::NSEC,
            48 => Self::DNSKEY,
            50 => Self::NSEC3,
            64 => Self::SVCB,
            65 => Self::HTTPS,
            255 => Self::ANY,
            257 => Self::CAA,
            v => Self::Unknown(v),
        }
    }
}

impl From<RecordType> for u16 {
    fn from(val: RecordType) -> u16 {
        match val {
            RecordType::A => 1,
            RecordType::NS => 2,
            RecordType::CNAME => 5,
            RecordType::SOA => 6,
            RecordType::PTR => 12,
            RecordType::HINFO => 13,
            RecordType::MX => 15,
            RecordType::AFSDB => 18,
            RecordType::X25 => 19,
            RecordType::ISDN => 20,
            RecordType::RT => 21,
            RecordType::TXT => 16,
            RecordType::AAAA => 28,
            RecordType::SRV => 33,
            RecordType::DNAME => 39,
            RecordType::OPT => 41,
            RecordType::DS => 43,
            RecordType::RRSIG => 46,
            RecordType::NSEC => 47,
            RecordType::DNSKEY => 48,
            RecordType::NSEC3 => 50,
            RecordType::SVCB => 64,
            RecordType::HTTPS => 65,
            RecordType::ANY => 255,
            RecordType::CAA => 257,
            RecordType::Unknown(v) => v,
        }
    }
}

impl RecordType {
    /// Whether this RRTYPE code represents data that can be stored in a zone.
    /// RFC 3597 §2 excludes only the QTYPE and meta-TYPE codes and range from
    /// the types a server must handle without knowing them. The range that RFC
    /// 6895 reserves for future use (61440-65279) and the private-use codes are
    /// therefore opaque data like any other type; 0 and 65535 stay reserved.
    pub const fn is_zone_data_type(self) -> bool {
        match self {
            Self::OPT | Self::ANY => false,
            Self::Unknown(code) => {
                matches!(code, 1..=127 | 256..=65_534)
            }
            _ => true,
        }
    }

    /// Whether a question for this type is a format error: OPT, and the codes
    /// 128 to 250, which RFC 6895 section 3.1 keeps for QTYPEs and meta-TYPEs.
    /// NXNAME and TSIG are not questions, TKEY (RFC 2930) is not supported, and
    /// the answer to an unknown one would not be data to store or to pass on.
    /// 251 to 255 are the QTYPEs in use: IXFR, AXFR, MAILB, MAILA and ANY.
    pub const fn is_invalid_question(self) -> bool {
        matches!(self, Self::OPT | Self::Unknown(128..=250))
    }
}

impl std::fmt::Display for RecordType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::A => write!(f, "A"),
            Self::NS => write!(f, "NS"),
            Self::CNAME => write!(f, "CNAME"),
            Self::SOA => write!(f, "SOA"),
            Self::PTR => write!(f, "PTR"),
            Self::HINFO => write!(f, "HINFO"),
            Self::MX => write!(f, "MX"),
            Self::AFSDB => write!(f, "AFSDB"),
            Self::X25 => write!(f, "X25"),
            Self::ISDN => write!(f, "ISDN"),
            Self::RT => write!(f, "RT"),
            Self::TXT => write!(f, "TXT"),
            Self::AAAA => write!(f, "AAAA"),
            Self::SRV => write!(f, "SRV"),
            Self::DNAME => write!(f, "DNAME"),
            Self::OPT => write!(f, "OPT"),
            Self::DS => write!(f, "DS"),
            Self::RRSIG => write!(f, "RRSIG"),
            Self::NSEC => write!(f, "NSEC"),
            Self::DNSKEY => write!(f, "DNSKEY"),
            Self::NSEC3 => write!(f, "NSEC3"),
            Self::SVCB => write!(f, "SVCB"),
            Self::HTTPS => write!(f, "HTTPS"),
            Self::ANY => write!(f, "ANY"),
            Self::CAA => write!(f, "CAA"),
            Self::Unknown(v) => write!(f, "TYPE{}", v),
        }
    }
}

/// DNS record classes (RFC 1035)
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordClass {
    IN,  // 1 - Internet
    CH,  // 3 - Chaos
    HS,  // 4 - Hesiod
    ANY, // 255 - Any (query only)
    Unknown(u16),
}

impl From<u16> for RecordClass {
    fn from(val: u16) -> Self {
        match val {
            1 => Self::IN,
            3 => Self::CH,
            4 => Self::HS,
            255 => Self::ANY,
            v => Self::Unknown(v),
        }
    }
}

impl From<RecordClass> for u16 {
    fn from(val: RecordClass) -> u16 {
        match val {
            RecordClass::IN => 1,
            RecordClass::CH => 3,
            RecordClass::HS => 4,
            RecordClass::ANY => 255,
            RecordClass::Unknown(v) => v,
        }
    }
}

/// A DNS resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    pub name: DnsName,
    pub rtype: RecordType,
    pub rclass: RecordClass,
    pub ttl: u32,
    pub rdata: RData,
}

/// A DNS question entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: DnsName,
    pub qtype: RecordType,
    pub qclass: RecordClass,
}

impl Question {
    /// Decode a question from wire format.
    pub fn decode(buf: &[u8], offset: usize) -> Result<(Self, usize), QuestionError> {
        let (name, name_len) = DnsName::decode(buf, offset).map_err(QuestionError::Name)?;

        let pos = offset + name_len;
        if pos + 4 > buf.len() {
            return Err(QuestionError::TooShort);
        }

        let qtype = RecordType::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
        let qclass = RecordClass::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));

        Ok((
            Self {
                name,
                qtype,
                qclass,
            },
            name_len + 4,
        ))
    }

    /// Compression-aware encode. The question name is almost always the
    /// first name in a response, so it both consults and seeds the map.
    pub fn encode_compressed(&self, buf: &mut Vec<u8>, map: &mut CompressionMap) {
        self.name.encode_compressed(buf, map);
        buf.extend_from_slice(&u16::from(self.qtype).to_be_bytes());
        buf.extend_from_slice(&u16::from(self.qclass).to_be_bytes());
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QuestionError {
    #[error("name decode error: {0}")]
    Name(#[from] super::name::NameError),

    #[error("question section too short")]
    TooShort,
}

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("name decode error: {0}")]
    Name(#[from] super::name::NameError),

    #[error("record too short")]
    TooShort,

    #[error("rdata decode error: {0}")]
    RData(#[from] super::rdata::RDataError),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordEncodeError {
    #[error("invalid RDATA: {0}")]
    InvalidRdata(&'static str),
    #[error("RDATA length {0} exceeds the DNS maximum of 65535 octets")]
    RdataTooLong(usize),
}

/// The cap on TTLs that RFC 8767 §4 recommends: 7 days.
const MAX_RECOMMENDED_TTL: u32 = 604_800;

impl ResourceRecord {
    /// Decode a resource record from wire format.
    pub fn decode(buf: &[u8], offset: usize) -> Result<(Self, usize), RecordError> {
        let (name, name_len) = DnsName::decode(buf, offset)?;

        let pos = offset + name_len;
        if pos + 10 > buf.len() {
            return Err(RecordError::TooShort);
        }

        let rtype = RecordType::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
        let rclass = RecordClass::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
        let mut ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        // RFC 8767 §4: a received TTL with the most significant bit set is a
        // very large one, not zero as in RFC 2181 §8, and TTLs should be
        // capped at 7 days. The caches cap the others. The OPT pseudo-RR uses this
        // field for the extended RCODE, VERSION and flags (RFC 6891 §6.1.3).
        if ttl & 0x8000_0000 != 0 && rtype != RecordType::OPT {
            ttl = MAX_RECOMMENDED_TTL;
        }
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;

        let rdata_start = pos + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > buf.len() {
            return Err(RecordError::TooShort);
        }

        let rdata = decode_wire_rdata(rtype, rclass, buf, rdata_start, rdlength)?;

        Ok((
            Self {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            },
            name_len + 10 + rdlength,
        ))
    }

    /// Encode a record only if its RDATA is representable by the 16-bit
    /// RFC 1035 RDLENGTH field. Validation happens before the output changes.
    pub fn try_encode_compressed(
        &self,
        buf: &mut Vec<u8>,
        map: &mut CompressionMap,
    ) -> Result<(), RecordEncodeError> {
        let expected_len = self
            .rdata
            .wire_len()
            .map_err(RecordEncodeError::InvalidRdata)?;
        if expected_len > u16::MAX as usize {
            return Err(RecordEncodeError::RdataTooLong(expected_len));
        }
        self.name.encode_compressed(buf, map);
        buf.extend_from_slice(&u16::from(self.rtype).to_be_bytes());
        buf.extend_from_slice(&u16::from(self.rclass).to_be_bytes());
        buf.extend_from_slice(&self.ttl.to_be_bytes());

        // Reserve two bytes for rdlength, encode rdata in place (so any
        // compression pointers carry correct absolute offsets), then
        // back-patch the length.
        let len_pos = buf.len();
        buf.extend_from_slice(&[0, 0]);
        let rdata_start = buf.len();
        self.rdata.encode_compressed(buf, map);
        let rdlen = (buf.len() - rdata_start) as u16;
        buf[len_pos..len_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
        Ok(())
    }
}

/// Decode RDATA from a received DNS wire message (WIRE-A-8).
///
/// Structural framing errors (`TooShort`, `TrailingData`, invalid/looping
/// `DnsName`) remain fatal message errors. Semantic zone-admission checks on
/// uncompressed types (`X25`, `ISDN`, `CAA`, `SVCB`, `HTTPS`) and IN-only
/// types carried in a non-IN class fall back to opaque `RData::Raw` so a
/// single non-zone-admissible upstream RR does not discard an entire
/// forwarded response (RFC 3597 §5).
fn decode_wire_rdata(
    rtype: RecordType,
    rclass: RecordClass,
    buf: &[u8],
    rdata_start: usize,
    rdlength: usize,
) -> Result<RData, RecordError> {
    let rdata_end = rdata_start + rdlength;
    match RData::decode(rtype, buf, rdata_start, rdlength) {
        Ok(rdata) => Ok(rdata),
        Err(RDataError::Invalid(_))
            if matches!(
                rtype,
                RecordType::X25
                    | RecordType::ISDN
                    | RecordType::CAA
                    | RecordType::SVCB
                    | RecordType::HTTPS
            ) =>
        {
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data: buf[rdata_start..rdata_end].to_vec(),
            })
        }
        Err(_)
            if rclass != RecordClass::IN
                && matches!(
                    rtype,
                    RecordType::A
                        | RecordType::AAAA
                        | RecordType::SRV
                        | RecordType::SVCB
                        | RecordType::HTTPS
                        | RecordType::CAA
                ) =>
        {
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data: buf[rdata_start..rdata_end].to_vec(),
            })
        }
        Err(err) => Err(RecordError::RData(err)),
    }
}

/// Give every record of an RRset the lowest TTL among them (RFC 2181 §5.2),
/// and drop repeated records (RFC 2181 §5). RRSIG records form one set for
/// each type they cover, because their TTL is that of the covered RRset (RFC
/// 4034 §3).
#[allow(dead_code)]
pub(crate) fn unify_rrsets(records: &mut Vec<ResourceRecord>) {
    use std::collections::{HashMap, HashSet};

    if records.len() < 2 {
        return;
    }
    let key = |record: &ResourceRecord| {
        let covered = match &record.rdata {
            RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
                data.first_chunk::<2>().copied()
            }
            _ => None,
        };
        (record.name.clone(), record.rtype, record.rclass, covered)
    };
    // For each set, the lowest TTL and the RDATA seen, in canonical form.
    let mut sets: HashMap<_, (u32, HashSet<Vec<u8>>)> = HashMap::new();
    records.retain(|record| {
        let (ttl, seen) = sets
            .entry(key(record))
            .or_insert_with(|| (record.ttl, HashSet::new()));
        *ttl = record.ttl.min(*ttl);
        let mut rdata = Vec::new();
        record.rdata.try_encode_canonical(&mut rdata).is_err() || seen.insert(rdata)
    });
    for record in records {
        if let Some((ttl, _)) = sets.get(&key(record)) {
            record.ttl = *ttl;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RecordClass, RecordType, ResourceRecord, unify_rrsets};
    use crate::protocol::name::DnsName;
    use crate::protocol::rdata::RData;

    /// Root-owned RR of `rtype` with the given TTL and empty-or-A RDATA.
    fn rr_wire(rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut wire = vec![0];
        wire.extend_from_slice(&rtype.to_be_bytes());
        wire.extend_from_slice(&[0x10, 0x00]);
        wire.extend_from_slice(&ttl.to_be_bytes());
        wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(rdata);
        wire
    }

    #[test]
    fn rfc2181_rrsets_get_one_ttl_and_no_repeated_record() {
        let record = |name: &str, rtype: RecordType, ttl: u32, rdata: RData| ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype,
            rclass: RecordClass::IN,
            ttl,
            rdata,
        };
        let a = |name: &str, ttl: u32, last: u8| {
            record(name, RecordType::A, ttl, RData::A([192, 0, 2, last].into()))
        };
        let rrsig = |ttl: u32, covered: u8| {
            let type_code = u16::from(RecordType::RRSIG);
            let data = vec![0, covered, 9];
            record(
                "a.test",
                RecordType::RRSIG,
                ttl,
                RData::Raw { type_code, data },
            )
        };
        let mut records = vec![
            a("a.test", 300, 1),
            a("b.test", 900, 1),
            a("A.test", 60, 2),
            a("a.test", 30, 1),
            rrsig(300, 1),
            rrsig(3600, 15),
            a("a.test", 600, 3),
        ];
        unify_rrsets(&mut records);
        assert_eq!(
            records,
            [
                a("a.test", 30, 1),
                a("b.test", 900, 1),
                a("a.test", 30, 2),
                rrsig(300, 1),
                rrsig(3600, 15),
                a("a.test", 30, 3),
            ]
        );
        assert_eq!(
            records.iter().map(|record| record.ttl).collect::<Vec<_>>(),
            [30, 900, 30, 300, 3600, 30]
        );
    }

    #[test]
    fn received_ttl_with_the_top_bit_set_is_read_as_seven_days() {
        // RFC 8767 §4.
        for (received, expected) in [
            (0x8000_0001, 604_800),
            (0x8000_0000, 604_800),
            (u32::MAX, 604_800),
            (0x7fff_ffff, 0x7fff_ffff),
            (300, 300),
            (0, 0),
        ] {
            let wire = rr_wire(1, received, &[192, 0, 2, 1]);
            let (rr, _) = ResourceRecord::decode(&wire, 0).unwrap();
            assert_eq!(rr.ttl, expected, "received TTL {received:#x}");
            assert_eq!(rr.rclass, RecordClass::Unknown(0x1000));
            assert_eq!(rr.rdata, RData::A("192.0.2.1".parse().unwrap()));
        }
        // The rule applies to every type except OPT, not only to addresses:
        // TXT, NS, MX and an unassigned private-use type.
        for (rtype, rdata) in [
            (16u16, &[1u8, b'x'][..]),
            (2, &[0][..]),
            (15, &[0, 10, 0][..]),
            (65_280, &[1, 2, 3][..]),
        ] {
            let wire = rr_wire(rtype, 0x8000_0001, rdata);
            let (rr, _) = ResourceRecord::decode(&wire, 0).unwrap();
            assert_eq!(rr.ttl, 604_800, "TYPE{rtype} with a top-bit TTL");
        }
        // OPT carries extended RCODE, VERSION and DO in the TTL field.
        let wire = rr_wire(41, 0xff00_8000, &[]);
        let (opt, _) = ResourceRecord::decode(&wire, 0).unwrap();
        assert_eq!(opt.ttl, 0xff00_8000);
    }

    #[test]
    fn zone_data_type_policy_separates_data_from_query_meta_and_reserved_ranges() {
        for code in [1, 127, 256, 61_439, 61_440, 62_347, 65_279, 65_280, 65_534] {
            assert!(RecordType::from(code).is_zone_data_type(), "TYPE{code}");
        }
        for code in [0, 128, 248, 249, 250, 251, 252, 253, 254, 255, 41, 65_535] {
            assert!(!RecordType::from(code).is_zone_data_type(), "TYPE{code}");
        }
        assert!(!RecordType::OPT.is_zone_data_type());
        assert!(!RecordType::ANY.is_zone_data_type());
        assert!(RecordType::A.is_zone_data_type());
        assert_eq!(RecordType::from(39), RecordType::DNAME);
        assert_eq!(u16::from(RecordType::DNAME), 39);
        assert_eq!(RecordType::DNAME.to_string(), "DNAME");
        assert!(RecordType::DNAME.is_zone_data_type());
    }
}
