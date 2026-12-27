use super::algorithms::{Algorithm, DigestType, DnskeyData, DsData};
use crate::protocol::name::DnsName;
use base64::Engine;
use sha2::{Digest, Sha256};

/// Packaged root trust anchors published by IANA.
///
/// This static set is not an RFC 5011 rollover implementation. Update it from
/// IANA's authenticated root-anchor publication and keep overlapping anchors
/// while they remain valid.
pub fn root_trust_anchors() -> Vec<TrustAnchor> {
    vec![
        // KSK-2017 remains a valid trust anchor during its post-publication period.
        TrustAnchor {
            key_tag: 20326,
            algorithm: Algorithm::RsaSha256,
            digest_hex: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
                .to_string(),
        },
        // KSK-2024 began signing the root zone on 2026-10-11.
        TrustAnchor {
            key_tag: 38696,
            algorithm: Algorithm::RsaSha256,
            digest_hex: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"
                .to_string(),
        },
    ]
}

/// The trust anchors of `[resolver] dnssec_trust_anchors` (RFC 4035 §4.4).
#[derive(Debug, Clone, Default)]
pub struct ConfiguredTrustAnchors {
    /// Used instead of the packaged root anchors, unless empty.
    pub root: Vec<TrustAnchor>,
    /// Every other zone with its anchors.
    pub zones: Vec<(DnsName, Vec<TrustAnchor>)>,
}

impl ConfiguredTrustAnchors {
    /// Parse DS and DNSKEY records in text form, one per entry, as `dig`,
    /// `dnssec-keygen` and `dnssec-signzone` write them. An entry that could
    /// never validate anything is an error.
    pub fn parse<T: AsRef<str>>(entries: &[T]) -> anyhow::Result<Self> {
        let mut parsed = Self::default();
        for entry in entries {
            let entry = entry.as_ref();
            let (zone, anchor) = parse_anchor(entry).map_err(|error| {
                anyhow::anyhow!("resolver.dnssec_trust_anchors entry {entry:?}: {error}")
            })?;
            if zone.is_root() {
                parsed.root.push(anchor);
            } else if let Some((_, anchors)) =
                parsed.zones.iter_mut().find(|(name, _)| *name == zone)
            {
                anchors.push(anchor);
            } else {
                parsed.zones.push((zone, vec![anchor]));
            }
        }
        Ok(parsed)
    }
}

fn parse_anchor(entry: &str) -> anyhow::Result<(DnsName, TrustAnchor)> {
    let mut fields = entry
        .split(';')
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let owner = fields.next().unwrap_or_default();
    let zone = DnsName::from_str(owner)
        .map_err(|error| anyhow::anyhow!("invalid zone name {owner:?}: {error}"))?;
    let rtype = fields
        .by_ref()
        .find(|field| !field.eq_ignore_ascii_case("IN") && field.parse::<u32>().is_err())
        .unwrap_or_default();
    let mut number = |name: &str| -> anyhow::Result<u16> {
        fields
            .next()
            .and_then(|field| field.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("invalid {name}"))
    };
    let algorithm = |value: u16| -> anyhow::Result<Algorithm> {
        let algorithm = Algorithm::from(u8::try_from(value)?);
        if !algorithm.has_crypto_verifier() || algorithm.is_deprecated_for_dnssec_signing() {
            anyhow::bail!("DNSSEC algorithm {value} is not supported");
        }
        Ok(algorithm)
    };
    let ds = if rtype.eq_ignore_ascii_case("DS") {
        let key_tag = number("key tag")?;
        let algorithm = algorithm(number("algorithm")?)?;
        let digest_type = number("digest type")?;
        let digest_length = match digest_type {
            2 => 32,
            4 => 48,
            _ => anyhow::bail!("digest type {digest_type} is not supported; use 2 or 4"),
        };
        let digest_hex: String = fields.collect();
        if decode_hex(&digest_hex).is_none_or(|digest| digest.len() != digest_length) {
            anyhow::bail!("the digest is not {digest_length} bytes in hexadecimal");
        }
        TrustAnchor {
            key_tag,
            algorithm,
            digest_hex,
        }
    } else if rtype.eq_ignore_ascii_case("DNSKEY") {
        let flags = number("flags")?;
        let protocol = number("protocol")?;
        let algorithm = algorithm(number("algorithm")?)?;
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(fields.collect::<String>())
            .map_err(|error| anyhow::anyhow!("invalid public key: {error}"))?;
        let key = DnskeyData {
            flags,
            protocol: u8::try_from(protocol)?,
            algorithm,
            public_key,
        };
        let anchor = TrustAnchor::for_key(&zone, &key);
        if !anchor.matches_key_of(&zone, &key) {
            anyhow::bail!("not an active zone key of a valid length");
        }
        anchor
    } else {
        anyhow::bail!("expected a DS or DNSKEY record");
    };
    Ok((zone, ds))
}

/// A trust anchor — a known-good DNSKEY or DS digest of a zone.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub key_tag: u16,
    pub algorithm: Algorithm,
    /// DS digest over canonical owner name + DNSKEY RDATA. Its length says
    /// the digest type: SHA-256 (2) or SHA-384 (4).
    pub digest_hex: String,
}

impl TrustAnchor {
    /// The SHA-256 anchor for a DNSKEY of `zone`.
    pub(super) fn for_key(zone: &DnsName, key: &DnskeyData) -> Self {
        let mut input = Vec::new();
        zone.encode_canonical(&mut input);
        input.extend_from_slice(&key.to_rdata());
        Self {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_hex: Sha256::digest(&input)
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect(),
        }
    }

    /// Verify that a root DNSKEY matches this trust anchor.
    #[cfg(test)]
    pub fn matches_key(&self, key: &DnskeyData) -> bool {
        self.matches_key_of(&DnsName::root(), key)
    }

    /// Verify that a DNSKEY of `zone` matches this trust anchor. The SEP flag
    /// is not looked at (RFC 4034 §2.1.1).
    pub fn matches_key_of(&self, zone: &DnsName, key: &DnskeyData) -> bool {
        if key.key_tag() != self.key_tag {
            return false;
        }
        if key.algorithm != self.algorithm {
            return false;
        }
        if key.protocol != super::algorithms::DNSKEY_PROTOCOL
            || !key.is_zone_key()
            || key.is_revoked()
        {
            return false;
        }
        // Verify the public key has reasonable length for the algorithm
        // RSA-2048 keys are ~256 bytes, RSA-4096 are ~512 bytes
        match key.algorithm {
            Algorithm::RsaSha1
            | Algorithm::RsaSha1Nsec3
            | Algorithm::RsaSha256
            | Algorithm::RsaSha512 => {
                if key.public_key.len() < 128 || key.public_key.len() > 1024 {
                    return false;
                }
            }
            Algorithm::EcdsaP256Sha256 => {
                if key.public_key.len() != 64 {
                    return false;
                }
            }
            Algorithm::EcdsaP384Sha384 => {
                if key.public_key.len() != 96 {
                    return false;
                }
            }
            Algorithm::Ed25519 => {
                if key.public_key.len() != 32 {
                    return false;
                }
            }
            Algorithm::Ed448 => {
                if key.public_key.len() != 57 {
                    return false;
                }
            }
            _ => return false,
        }
        let Some(expected) = decode_hex(&self.digest_hex) else {
            return false;
        };
        DsData {
            key_tag: self.key_tag,
            algorithm: self.algorithm,
            digest_type: if expected.len() == 48 {
                DigestType::Sha384
            } else {
                DigestType::Sha256
            },
            digest: expected,
        }
        .matches_key(zone, key)
        .unwrap_or(false)
    }
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() & 1 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)? as u8;
            let low = (pair[1] as char).to_digit(16)? as u8;
            Some((high << 4) | low)
        })
        .collect()
}

/// DNSSEC validation status for a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationStatus {
    /// Signatures validated successfully
    Secure,
    /// No DNSSEC records present (unsigned zone)
    Insecure,
    /// Validation attempted but failed
    Bogus,
    /// No trust anchor covers the data (RFC 4035 section 4.3), so it was not
    /// validated: a CD=1 answer, a non-IN class, or validation disabled. A
    /// validating resolver never serves an answer in this state to a CD=0
    /// client for a name below its root anchor.
    Indeterminate,
    /// The signed denial uses NSEC3 iterations above the local validation cap.
    UnsupportedNsec3Iterations,
    /// Validation stopped at a per-response work limit (KeyTrap class);
    /// treated as Bogus.
    ValidationLimitExceeded,
}

impl ValidationStatus {
    /// Order used to combine RRset results: the response takes the worst.
    fn severity(self) -> u8 {
        match self {
            Self::Secure => 0,
            Self::Insecure => 1,
            Self::UnsupportedNsec3Iterations => 2,
            Self::Indeterminate => 3,
            Self::Bogus => 4,
            Self::ValidationLimitExceeded => 5,
        }
    }

    /// The less trustworthy of two RRset results (RFC 4035 section 3.2.3:
    /// a response is only as secure as its least secure RRset).
    pub fn worst(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }

    /// Whether a validating resolver may answer a CD=0 client with data in
    /// this state: Secure, provably Insecure, or an authenticated NSEC3
    /// iteration overrun that RFC 9276 section 3.2 allows to be insecure.
    pub fn is_servable_after_validation(self) -> bool {
        matches!(
            self,
            Self::Secure | Self::Insecure | Self::UnsupportedNsec3Iterations
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4035_configured_trust_anchors_accept_the_text_form_of_ds_and_dnskey() {
        let packaged = root_trust_anchors();
        let ds = format!(
            ". 172800 IN DS 20326 8 2 {} {} ; KSK-2017",
            &packaged[0].digest_hex[..56],
            packaged[0].digest_hex[56..].to_lowercase()
        );
        let public_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let key = |flags| DnskeyData {
            flags,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: vec![7; 32],
        };
        let configured = ConfiguredTrustAnchors::parse(&[
            ds,
            // The SEP flag is not needed (RFC 4034 §2.1.1).
            format!("Corp.Example. IN DNSKEY 256 3 15 {public_key}"),
            format!(
                "corp.example dnskey 257 3 15 {} {}",
                &public_key[..8],
                &public_key[8..]
            ),
            format!("other.example. 300 DS 1 13 4 {}", "ab".repeat(48)),
        ])
        .unwrap();
        assert_eq!(configured.root.len(), 1);
        assert_eq!(configured.root[0].key_tag, 20326);
        assert!(
            configured.root[0]
                .digest_hex
                .eq_ignore_ascii_case(&packaged[0].digest_hex)
        );
        assert_eq!(configured.zones.len(), 2);
        let (corp, anchors) = &configured.zones[0];
        assert_eq!(corp.to_dotted(), "corp.example.");
        assert!(anchors[0].matches_key_of(corp, &key(256)));
        assert!(!anchors[0].matches_key_of(corp, &key(257)));
        assert!(anchors[1].matches_key_of(corp, &key(257)));
        // An anchor is for one zone.
        assert!(!anchors[1].matches_key(&key(257)));
        assert_eq!(configured.zones[1].1.len(), 1);
    }

    #[test]
    fn rfc4035_configured_trust_anchor_that_cannot_validate_is_an_error() {
        let digest = "00".repeat(32);
        for (entry, reason) in [
            (String::new(), "expected a DS or DNSKEY record"),
            (
                "corp.example.".to_string(),
                "expected a DS or DNSKEY record",
            ),
            (
                "corp.example. A 192.0.2.1".to_string(),
                "expected a DS or DNSKEY record",
            ),
            (format!("a..b. DS 1 13 2 {digest}"), "invalid zone name"),
            (format!("corp. DS x 13 2 {digest}"), "invalid key tag"),
            (
                format!("corp. DS 1 5 2 {digest}"),
                "algorithm 5 is not supported",
            ),
            (
                format!("corp. DS 1 99 2 {digest}"),
                "algorithm 99 is not supported",
            ),
            (
                format!("corp. DS 1 13 1 {}", "00".repeat(20)),
                "digest type 1 is not supported",
            ),
            (
                format!("corp. DS 1 13 4 {digest}"),
                "the digest is not 48 bytes",
            ),
            (
                "corp. DS 1 13 2 zz".to_string(),
                "the digest is not 32 bytes",
            ),
            (
                "corp. DNSKEY 257 3 15 ???".to_string(),
                "invalid public key",
            ),
            (
                "corp. DNSKEY 257 3 15 AAAA".to_string(),
                "not an active zone key",
            ),
            (
                format!(
                    "corp. DNSKEY 385 3 15 {}",
                    base64::engine::general_purpose::STANDARD.encode([7u8; 32])
                ),
                "not an active zone key",
            ),
        ] {
            let error = ConfiguredTrustAnchors::parse(&[&entry])
                .unwrap_err()
                .to_string();
            assert!(error.contains(reason), "{entry:?}: {error}");
        }
    }

    #[test]
    fn test_root_trust_anchors() {
        let anchors = root_trust_anchors();
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0].key_tag, 20326);
        assert_eq!(anchors[0].algorithm, Algorithm::RsaSha256);
        assert_eq!(anchors[1].key_tag, 38696);
        assert_eq!(anchors[1].algorithm, Algorithm::RsaSha256);
    }

    #[test]
    fn current_iana_root_ksk_matches_published_ds() {
        // KSK-2024 DNSKEY from the IANA root-anchor publication / RFC 9718.
        let public_key = decode_hex("03010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d87").unwrap();
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::RsaSha256,
            public_key,
        };
        assert!(root_trust_anchors()[1].matches_key(&key));

        let mut altered = key.clone();
        altered.public_key[10] ^= 1;
        assert!(!root_trust_anchors()[1].matches_key(&altered));
    }

    #[test]
    fn malformed_anchor_digest_never_matches() {
        let anchor = TrustAnchor {
            key_tag: 1,
            algorithm: Algorithm::RsaSha256,
            digest_hex: "xyz".into(),
        };
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::RsaSha256,
            public_key: vec![1; 256],
        };
        assert!(!anchor.matches_key(&key));
    }

    #[test]
    fn revoked_dnskey_is_never_accepted_as_a_trust_anchor() {
        use sha2::{Digest, Sha256};

        let key = DnskeyData {
            flags: 257 | super::super::algorithms::DNSKEY_FLAG_REVOKE,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: vec![0x5a; 32],
        };
        let mut digest_input = Vec::new();
        crate::protocol::name::DnsName::root().encode(&mut digest_input);
        digest_input.extend_from_slice(&key.to_rdata());
        let digest = Sha256::digest(&digest_input);
        let anchor = TrustAnchor {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_hex: digest.iter().map(|byte| format!("{byte:02X}")).collect(),
        };

        assert!(!anchor.matches_key(&key));
    }
}
