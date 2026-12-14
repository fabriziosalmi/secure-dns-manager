use sha1::Sha1;
use sha2::{Sha256, Sha384};

/// DNSSEC algorithm numbers (RFC 8624)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// RSA/SHA-1 (algorithm 5); RFC 9905 requires insecure status when this
    /// is the only available signature algorithm (RFC 9905).
    RsaSha1,
    /// RSA/SHA-1 with NSEC3 (algorithm 7); RFC 9905 requires insecure status
    /// when this is the only available signature algorithm (RFC 9905).
    RsaSha1Nsec3,
    /// RSA/SHA-256 (algorithm 8) — MUST implement
    RsaSha256,
    /// RSA/SHA-512 (algorithm 10)
    RsaSha512,
    /// ECDSA P-256/SHA-256 (algorithm 13) — MUST implement
    EcdsaP256Sha256,
    /// ECDSA P-384/SHA-384 (algorithm 14)
    EcdsaP384Sha384,
    /// Ed25519 (algorithm 15) — RECOMMENDED
    Ed25519,
    /// Ed448 (algorithm 16) — RECOMMENDED
    Ed448,
    /// Unknown algorithm
    Unknown(u8),
}

impl From<u8> for Algorithm {
    fn from(val: u8) -> Self {
        match val {
            5 => Self::RsaSha1,
            7 => Self::RsaSha1Nsec3,
            8 => Self::RsaSha256,
            10 => Self::RsaSha512,
            13 => Self::EcdsaP256Sha256,
            14 => Self::EcdsaP384Sha384,
            15 => Self::Ed25519,
            16 => Self::Ed448,
            v => Self::Unknown(v),
        }
    }
}

impl From<Algorithm> for u8 {
    fn from(val: Algorithm) -> u8 {
        match val {
            Algorithm::RsaSha1 => 5,
            Algorithm::RsaSha1Nsec3 => 7,
            Algorithm::RsaSha256 => 8,
            Algorithm::RsaSha512 => 10,
            Algorithm::EcdsaP256Sha256 => 13,
            Algorithm::EcdsaP384Sha384 => 14,
            Algorithm::Ed25519 => 15,
            Algorithm::Ed448 => 16,
            Algorithm::Unknown(v) => v,
        }
    }
}

impl Algorithm {
    /// Whether this implementation has cryptographic verification code for
    /// the algorithm. This is separate from current policy acceptance.
    pub fn has_crypto_verifier(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }

    /// RFC 9905 deprecates these algorithms for DNSSEC delegation and
    /// signing. Keep their cryptographic implementation available for
    /// compatibility, but do not use them to establish a Secure status.
    pub fn is_deprecated_for_dnssec_signing(&self) -> bool {
        matches!(self, Self::RsaSha1 | Self::RsaSha1Nsec3)
    }
}

/// DNSSEC digest types (for DS records)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestType {
    Sha1,   // 1 — delegation use MUST NOT; validation support MUST (RFC 9905)
    Sha256, // 2 — MUST implement
    Sha384, // 4
    Unknown(u8),
}

impl From<u8> for DigestType {
    fn from(val: u8) -> Self {
        match val {
            1 => Self::Sha1,
            2 => Self::Sha256,
            4 => Self::Sha384,
            v => Self::Unknown(v),
        }
    }
}

impl DigestType {
    /// Whether this implementation can compute the DS digest.
    pub fn is_supported(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

/// DNSKEY record flags
pub const DNSKEY_FLAG_ZONE_KEY: u16 = 0x0100; // bit 7
/// RFC 5011 DNSKEY REVOKE flag (DNSKEY Flags bit 8).
pub const DNSKEY_FLAG_REVOKE: u16 = 0x0080;
pub const DNSKEY_FLAG_SEP: u16 = 0x0001; // bit 15 (Secure Entry Point / KSK)

/// DNSKEY protocol field (always 3 for DNSSEC)
pub const DNSKEY_PROTOCOL: u8 = 3;

/// Parsed DNSKEY record data.
#[derive(Debug, Clone)]
pub struct DnskeyData {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: Algorithm,
    pub public_key: Vec<u8>,
}

impl DnskeyData {
    /// Parse from raw RDATA bytes.
    pub fn from_rdata(data: &[u8]) -> Option<Self> {
        if data.len() < 4 {
            return None;
        }
        Some(Self {
            flags: u16::from_be_bytes([data[0], data[1]]),
            protocol: data[2],
            algorithm: Algorithm::from(data[3]),
            public_key: data[4..].to_vec(),
        })
    }

    /// Whether this is a Zone Signing Key (ZSK).
    pub fn is_zone_key(&self) -> bool {
        self.flags & DNSKEY_FLAG_ZONE_KEY != 0
    }

    /// Whether this is a Key Signing Key (KSK / SEP).
    pub fn is_ksk(&self) -> bool {
        self.flags & DNSKEY_FLAG_SEP != 0
    }

    /// Whether RFC 5011 has marked this key as revoked.
    pub fn is_revoked(&self) -> bool {
        self.flags & DNSKEY_FLAG_REVOKE != 0
    }

    /// Calculate the key tag (RFC 4034 Appendix B).
    pub fn key_tag(&self) -> u16 {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&self.flags.to_be_bytes());
        rdata.push(self.protocol);
        rdata.push(u8::from(self.algorithm));
        rdata.extend_from_slice(&self.public_key);

        let mut ac: u32 = 0;
        for (i, &byte) in rdata.iter().enumerate() {
            if i & 1 == 0 {
                ac += (byte as u32) << 8;
            } else {
                ac += byte as u32;
            }
        }
        ac += (ac >> 16) & 0xFFFF;
        (ac & 0xFFFF) as u16
    }

    /// DNSKEY RDATA bytes used by DS digest calculation.
    pub fn to_rdata(&self) -> Vec<u8> {
        let mut rdata = Vec::with_capacity(4 + self.public_key.len());
        rdata.extend_from_slice(&self.flags.to_be_bytes());
        rdata.push(self.protocol);
        rdata.push(u8::from(self.algorithm));
        rdata.extend_from_slice(&self.public_key);
        rdata
    }
}

/// Parsed DS record data.
#[derive(Debug, Clone)]
pub struct DsData {
    pub key_tag: u16,
    pub algorithm: Algorithm,
    pub digest_type: DigestType,
    pub digest: Vec<u8>,
}

impl DsData {
    pub fn from_rdata(data: &[u8]) -> Option<Self> {
        if data.len() < 4 {
            return None;
        }
        Some(Self {
            key_tag: u16::from_be_bytes([data[0], data[1]]),
            algorithm: Algorithm::from(data[2]),
            digest_type: DigestType::from(data[3]),
            digest: data[4..].to_vec(),
        })
    }

    /// Check this DS against a DNSKEY using the canonical owner name.
    /// Unsupported digest algorithms return `None`; callers ignore such DS
    /// records (RFC 6840 section 5.2) instead of treating them as a mismatch.
    pub fn matches_key(
        &self,
        owner: &crate::protocol::name::DnsName,
        key: &DnskeyData,
    ) -> Option<bool> {
        if key.protocol != DNSKEY_PROTOCOL
            || self.key_tag != key.key_tag()
            || self.algorithm != key.algorithm
        {
            return Some(false);
        }
        let mut input = Vec::new();
        owner.encode_canonical(&mut input);
        input.extend_from_slice(&key.to_rdata());
        let digest = match self.digest_type {
            DigestType::Sha1 => <Sha1 as sha1::Digest>::digest(&input).to_vec(),
            DigestType::Sha256 => <Sha256 as sha2::Digest>::digest(&input).to_vec(),
            DigestType::Sha384 => <Sha384 as sha2::Digest>::digest(&input).to_vec(),
            DigestType::Unknown(_) => return None,
        };
        Some(digest == self.digest)
    }
}

/// Parsed RRSIG record data.
#[derive(Debug, Clone)]
pub struct RrsigData {
    pub type_covered: u16,
    pub algorithm: Algorithm,
    pub labels: u8,
    pub original_ttl: u32,
    pub sig_expiration: u32,
    pub sig_inception: u32,
    pub key_tag: u16,
    pub signer_name: Vec<u8>, // Wire format name
    pub signature: Vec<u8>,
}

impl RrsigData {
    pub fn from_rdata(data: &[u8]) -> Option<Self> {
        if data.len() < 18 {
            return None;
        }
        let type_covered = u16::from_be_bytes([data[0], data[1]]);
        let algorithm = Algorithm::from(data[2]);
        let labels = data[3];
        let original_ttl = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let sig_expiration = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let sig_inception = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
        let key_tag = u16::from_be_bytes([data[16], data[17]]);

        // Parse signer name (wire format) starting at offset 18
        let mut pos = 18;
        let name_start = pos;
        loop {
            if pos >= data.len() {
                return None;
            }
            let len = data[pos] as usize;
            if len == 0 {
                pos += 1;
                break;
            }
            if len > 63 || len & 0xc0 != 0 {
                return None;
            }
            pos = pos.checked_add(1 + len)?;
            if pos > data.len() {
                return None;
            }
        }
        if pos >= data.len() {
            return None;
        }
        let signer_name = data[name_start..pos].to_vec();
        let signature = data[pos..].to_vec();

        Some(Self {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            sig_expiration,
            sig_inception,
            key_tag,
            signer_name,
            signature,
        })
    }

    /// Check if the signature is currently valid (not expired, not future).
    pub fn is_time_valid(&self, now_unix: u32) -> bool {
        // RFC 4034 timestamps use 32-bit serial arithmetic. The validity
        // interval must be less than half the serial space to be ordered.
        let interval = self.sig_expiration.wrapping_sub(self.sig_inception);
        interval < (1 << 31) && now_unix.wrapping_sub(self.sig_inception) <= interval
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() & 1, 0);
        value
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).unwrap() as u8;
                let low = (pair[1] as char).to_digit(16).unwrap() as u8;
                (high << 4) | low
            })
            .collect()
    }

    #[test]
    fn ds_digest_types_match_known_dnskey_vectors() {
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::RsaSha256,
            public_key: vec![1; 256],
        };
        assert_eq!(key.key_tag(), 33929);
        let owner = crate::protocol::name::DnsName::root();
        for (digest_type, digest) in [
            (DigestType::Sha1, "cc0f2c95d09e83f09cb4264440a681a6df893f97"),
            (
                DigestType::Sha256,
                "3071070da6333ed7b79ce7c88ed123eed654ec73e09cf4db3017657c70235e4c",
            ),
            (
                DigestType::Sha384,
                "83c90f5c36defbce81a47f6ddbded73fe2b96d77677dcac3e1e963fad071001c6e0d6704c9dc7161aba3208d2ee919f9",
            ),
        ] {
            let ds = DsData {
                key_tag: 33929,
                algorithm: Algorithm::RsaSha256,
                digest_type,
                digest: hex(digest),
            };
            assert_eq!(ds.matches_key(&owner, &key), Some(true), "{digest_type:?}");
        }
        let unsupported = DsData {
            key_tag: 33929,
            algorithm: Algorithm::RsaSha256,
            digest_type: DigestType::Unknown(99),
            digest: vec![],
        };
        assert_eq!(unsupported.matches_key(&owner, &key), None);
    }

    #[test]
    fn test_algorithm_roundtrip() {
        assert_eq!(Algorithm::from(5), Algorithm::RsaSha1);
        assert_eq!(u8::from(Algorithm::RsaSha1), 5);
        assert_eq!(Algorithm::from(7), Algorithm::RsaSha1Nsec3);
        assert_eq!(u8::from(Algorithm::RsaSha1Nsec3), 7);
        assert_eq!(Algorithm::from(8), Algorithm::RsaSha256);
        assert_eq!(u8::from(Algorithm::RsaSha256), 8);
        assert_eq!(Algorithm::from(13), Algorithm::EcdsaP256Sha256);
        assert_eq!(Algorithm::from(15), Algorithm::Ed25519);
        assert_eq!(Algorithm::from(16), Algorithm::Ed448);
        assert_eq!(u8::from(Algorithm::Ed448), 16);
    }

    #[test]
    fn test_dnskey_key_tag() {
        // Known test vector key tag calculation
        let key = DnskeyData {
            flags: 257, // KSK
            protocol: 3,
            algorithm: Algorithm::RsaSha256,
            public_key: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let tag = key.key_tag();
        assert!(tag > 0); // Just verify it computes without panic
        assert!(key.is_ksk());
        assert!(key.is_zone_key());
    }

    #[test]
    fn test_dnskey_flags() {
        let zsk = DnskeyData {
            flags: 256, // ZSK only
            protocol: 3,
            algorithm: Algorithm::EcdsaP256Sha256,
            public_key: vec![],
        };
        assert!(zsk.is_zone_key());
        assert!(!zsk.is_ksk());
        assert!(!zsk.is_revoked());
        let original_tag = zsk.key_tag();

        let revoked = DnskeyData {
            flags: 0x0101 | DNSKEY_FLAG_REVOKE,
            ..zsk
        };
        assert!(revoked.is_revoked());
        assert!(revoked.is_ksk());
        assert!(revoked.is_zone_key());
        assert_ne!(revoked.key_tag(), original_tag);
    }

    #[test]
    fn rrsig_parser_rejects_truncated_or_compressed_signer_names() {
        let mut truncated = vec![0; 19];
        truncated[18] = 63;
        assert!(RrsigData::from_rdata(&truncated).is_none());

        let mut compressed = vec![0; 21];
        compressed[18] = 0xc0;
        assert!(RrsigData::from_rdata(&compressed).is_none());

        let mut empty_signature = vec![0; 19];
        empty_signature[18] = 0;
        assert!(RrsigData::from_rdata(&empty_signature).is_none());
    }
}
