use super::algorithms::{Algorithm, DigestType, DnskeyData, DsData};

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

/// A trust anchor — a known-good DNSKEY or DS digest for the root zone.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub key_tag: u16,
    pub algorithm: Algorithm,
    /// DS digest type 2 (SHA-256), over canonical owner name + DNSKEY RDATA.
    pub digest_hex: String,
}

impl TrustAnchor {
    /// Verify that a DNSKEY matches this trust anchor.
    pub fn matches_key(&self, key: &DnskeyData) -> bool {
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
        // Verify the key is a KSK
        if !key.is_ksk() {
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
            digest_type: DigestType::Sha256,
            digest: expected,
        }
        .matches_key(&crate::protocol::name::DnsName::root(), key)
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
