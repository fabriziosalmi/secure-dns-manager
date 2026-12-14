//! DNSSEC RRSIG canonicalization and cryptographic verification.
//!
//! This module verifies one signed RRset against a supplied DNSKEY. It does
//! not establish that the key is trusted; callers must build and validate the
//! DS/DNSKEY chain before treating the result as Secure.

use crate::dnssec::algorithms::{Algorithm, DnskeyData, RrsigData};
use crate::protocol::name::DnsName;
use crate::protocol::record::{RecordClass, ResourceRecord};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, UnparsedPublicKey,
};
use sha2::Digest;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RrsigError {
    #[error("RRset is empty")]
    EmptyRrset,
    #[error("RRset contains records with inconsistent owner, type, or class")]
    InconsistentRrset,
    #[error("RRSIG does not cover this RRset")]
    TypeMismatch,
    #[error("DNSKEY does not match the RRSIG signer, algorithm, or key tag")]
    KeyMismatch,
    #[error("DNSKEY protocol or zone-key flags are invalid")]
    InvalidDnskey,
    #[error("a revoked DNSKEY cannot validate ordinary DNS data")]
    RevokedDnskey,
    #[error("RFC 5011 revocation signatures must cover a DNSKEY RRset")]
    InvalidRevocationScope,
    #[error("the revoked DNSKEY is not present in the signed trust-point DNSKEY RRset")]
    RevocationKeyMissing,
    #[error("signature is outside its validity interval")]
    TimeInvalid,
    #[error("RRSIG signer name is malformed")]
    InvalidSigner,
    #[error("RRSIG label count is invalid for the RRset owner")]
    InvalidLabels,
    #[error("DNSSEC algorithm is unsupported")]
    UnsupportedAlgorithm,
    #[error("DNSKEY public key has invalid encoding")]
    InvalidPublicKey,
    #[error("canonical RDATA exceeds the DNS wire length limit")]
    RdataTooLong,
    #[error("RDATA has an invalid canonical DNS wire representation: {0}")]
    InvalidCanonicalRdata(&'static str),
    #[error("cryptographic signature verification failed")]
    BadSignature,
}

/// Verify one RRset signature. Trust in `key` must be established separately.
pub fn verify_rrset(
    key_owner: &DnsName,
    rrset: &[ResourceRecord],
    rrsig: &RrsigData,
    key: &DnskeyData,
    now_unix: u32,
) -> Result<(), RrsigError> {
    verify_rrset_inner(key_owner, rrset, rrsig, key, now_unix, false)
}

/// Verify the self-signature that proves an RFC 5011 DNSKEY revocation.
/// This exception is deliberately scoped to DNSKEY RRsets; revoked keys must
/// never validate ordinary answer, denial, or delegation RRsets.
pub(crate) fn verify_revocation_rrset(
    key_owner: &DnsName,
    rrset: &[ResourceRecord],
    rrsig: &RrsigData,
    key: &DnskeyData,
    now_unix: u32,
) -> Result<(), RrsigError> {
    if !key.is_revoked() || !key.is_ksk() {
        return Err(RrsigError::InvalidDnskey);
    }
    let Some(first) = rrset.first() else {
        return Err(RrsigError::InvalidRevocationScope);
    };
    if first.rtype != crate::protocol::record::RecordType::DNSKEY {
        return Err(RrsigError::InvalidRevocationScope);
    }
    if first.name != *key_owner
        || !rrset.iter().any(|record| {
            record.name == *key_owner
                && matches!(
                    &record.rdata,
                    crate::protocol::rdata::RData::Raw { type_code, data }
                        if *type_code == u16::from(crate::protocol::record::RecordType::DNSKEY)
                            && data == &key.to_rdata()
                )
        })
    {
        return Err(RrsigError::RevocationKeyMissing);
    }
    verify_rrset_inner(key_owner, rrset, rrsig, key, now_unix, true)
}

fn verify_rrset_inner(
    key_owner: &DnsName,
    rrset: &[ResourceRecord],
    rrsig: &RrsigData,
    key: &DnskeyData,
    now_unix: u32,
    allow_revoked_for_revocation: bool,
) -> Result<(), RrsigError> {
    let first = rrset.first().ok_or(RrsigError::EmptyRrset)?;
    if u16::from(first.rtype) != rrsig.type_covered {
        return Err(RrsigError::TypeMismatch);
    }
    if rrset
        .iter()
        .any(|rr| rr.name != first.name || rr.rtype != first.rtype || rr.rclass != first.rclass)
    {
        return Err(RrsigError::InconsistentRrset);
    }
    if key.protocol != 3 || !key.is_zone_key() {
        return Err(RrsigError::InvalidDnskey);
    }
    if key.is_revoked() && !allow_revoked_for_revocation {
        return Err(RrsigError::RevokedDnskey);
    }
    if key.algorithm != rrsig.algorithm
        || key.key_tag() != rrsig.key_tag
        || decode_signer(&rrsig.signer_name)? != *key_owner
    {
        return Err(RrsigError::KeyMismatch);
    }
    if !rrsig.is_time_valid(now_unix) {
        return Err(RrsigError::TimeInvalid);
    }

    let signed_data = canonical_signed_data(first.rclass, rrset, rrsig)?;
    verify_signature(key, &signed_data, &rrsig.signature)
}

fn decode_signer(wire: &[u8]) -> Result<DnsName, RrsigError> {
    let (name, consumed) = DnsName::decode(wire, 0).map_err(|_| RrsigError::InvalidSigner)?;
    if consumed != wire.len() {
        return Err(RrsigError::InvalidSigner);
    }
    Ok(name)
}

pub(crate) fn canonical_signed_data(
    rclass: RecordClass,
    rrset: &[ResourceRecord],
    rrsig: &RrsigData,
) -> Result<Vec<u8>, RrsigError> {
    let owner = &rrset[0].name;
    let owner_labels = owner.labels().len();
    let signed_labels = usize::from(rrsig.labels);
    if signed_labels > owner_labels {
        return Err(RrsigError::InvalidLabels);
    }
    let canonical_owner = if signed_labels < owner_labels {
        let mut labels = Vec::with_capacity(signed_labels + 1);
        labels.push("*".to_string());
        labels.extend_from_slice(&owner.labels()[owner_labels - signed_labels..]);
        DnsName::from_labels(&labels).map_err(|_| RrsigError::InvalidLabels)?
    } else {
        owner.clone()
    };

    let signer = decode_signer(&rrsig.signer_name)?;
    let mut signed = Vec::new();
    signed.extend_from_slice(&rrsig.type_covered.to_be_bytes());
    signed.push(u8::from(rrsig.algorithm));
    signed.push(rrsig.labels);
    signed.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
    signed.extend_from_slice(&rrsig.sig_expiration.to_be_bytes());
    signed.extend_from_slice(&rrsig.sig_inception.to_be_bytes());
    signed.extend_from_slice(&rrsig.key_tag.to_be_bytes());
    signer.encode_canonical(&mut signed);

    let mut canonical_records = Vec::with_capacity(rrset.len());
    for rr in rrset {
        let mut rdata = Vec::new();
        rr.rdata
            .try_encode_canonical(&mut rdata)
            .map_err(RrsigError::InvalidCanonicalRdata)?;
        let rdlength = u16::try_from(rdata.len()).map_err(|_| RrsigError::RdataTooLong)?;
        let mut record = Vec::with_capacity(12 + canonical_owner.wire_len() + rdata.len());
        canonical_owner.encode_canonical(&mut record);
        record.extend_from_slice(&u16::from(rr.rtype).to_be_bytes());
        record.extend_from_slice(&u16::from(rclass).to_be_bytes());
        record.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
        record.extend_from_slice(&rdlength.to_be_bytes());
        record.extend_from_slice(&rdata);
        canonical_records.push((rdata, record));
    }
    // RFC 4034 §6.3 orders canonical RRsets by canonical RDATA. Sorting the
    // complete wire RR would compare RDLENGTH before RDATA and can change the
    // signed order when records have different lengths (notably mixed DNSKEY
    // algorithms).
    canonical_records.sort_by(|left, right| left.0.cmp(&right.0));
    if canonical_records
        .windows(2)
        .any(|pair| pair[0].0 == pair[1].0)
    {
        return Err(RrsigError::InconsistentRrset);
    }
    for (_, record) in canonical_records {
        signed.extend_from_slice(&record);
    }
    Ok(signed)
}

fn verify_signature(
    key: &DnskeyData,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), RrsigError> {
    match key.algorithm {
        Algorithm::RsaSha1
        | Algorithm::RsaSha1Nsec3
        | Algorithm::RsaSha256
        | Algorithm::RsaSha512 => {
            let (exponent, modulus) = parse_rsa_dnskey(&key.public_key)?;
            let first_significant = modulus
                .iter()
                .position(|byte| *byte != 0)
                .ok_or(RrsigError::InvalidPublicKey)?;
            let modulus_bits = (modulus.len() - first_significant - 1) * 8
                + (8 - usize::try_from(modulus[first_significant].leading_zeros()).unwrap_or(8));
            let minimum_bits = match key.algorithm {
                Algorithm::RsaSha1 | Algorithm::RsaSha1Nsec3 | Algorithm::RsaSha256 => 512,
                Algorithm::RsaSha512 => 1024,
                _ => unreachable!(),
            };
            if !(minimum_bits..=4096).contains(&modulus_bits) {
                return Err(RrsigError::InvalidPublicKey);
            }

            if modulus_bits < 1024 {
                // Ring intentionally has no verifier below 1024 bits. RFC
                // 5702 permits 512-bit RSA/SHA-256. Use bounded public-key
                // modular exponentiation plus strict PKCS#1 v1.5 encoding
                // checks for the standards-defined 512-1023 range. This path
                // handles public values only; no private-key operation exists.
                verify_legacy_size_rsa(key.algorithm, modulus, exponent, message, signature_bytes)
            } else {
                let components = ring::signature::RsaPublicKeyComponents {
                    n: modulus,
                    e: exponent,
                };
                let algorithm = match key.algorithm {
                    Algorithm::RsaSha1 | Algorithm::RsaSha1Nsec3 if modulus_bits < 2048 => {
                        &ring::signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
                    }
                    Algorithm::RsaSha1 | Algorithm::RsaSha1Nsec3 => {
                        &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
                    }
                    Algorithm::RsaSha256 if modulus_bits < 2048 => {
                        &ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY
                    }
                    Algorithm::RsaSha512 if modulus_bits < 2048 => {
                        &ring::signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY
                    }
                    Algorithm::RsaSha256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    Algorithm::RsaSha512 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
                    _ => unreachable!(),
                };
                components
                    .verify(algorithm, message, signature_bytes)
                    .map_err(|_| RrsigError::BadSignature)
            }
        }
        Algorithm::EcdsaP256Sha256 => {
            if key.public_key.len() != 64 || signature_bytes.len() != 64 {
                return Err(RrsigError::InvalidPublicKey);
            }
            let mut point = [0u8; 65];
            point[0] = 4;
            point[1..].copy_from_slice(&key.public_key);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature_bytes)
                .map_err(|_| RrsigError::BadSignature)
        }
        Algorithm::EcdsaP384Sha384 => {
            if key.public_key.len() != 96 || signature_bytes.len() != 96 {
                return Err(RrsigError::InvalidPublicKey);
            }
            let mut point = [0u8; 97];
            point[0] = 4;
            point[1..].copy_from_slice(&key.public_key);
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
                .verify(message, signature_bytes)
                .map_err(|_| RrsigError::BadSignature)
        }
        Algorithm::Ed25519 => {
            if key.public_key.len() != 32 || signature_bytes.len() != 64 {
                return Err(RrsigError::InvalidPublicKey);
            }
            UnparsedPublicKey::new(&ED25519, &key.public_key)
                .verify(message, signature_bytes)
                .map_err(|_| RrsigError::BadSignature)
        }
        Algorithm::Ed448 => {
            use ed448_goldilocks_plus::{Signature, VerifyingKey};

            let public_key: &[u8; 57] = key
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| RrsigError::InvalidPublicKey)?;
            let signature =
                Signature::try_from(signature_bytes).map_err(|_| RrsigError::BadSignature)?;
            let verifying_key =
                VerifyingKey::from_bytes(public_key).map_err(|_| RrsigError::InvalidPublicKey)?;
            verifying_key
                .verify_raw(&signature, message)
                .map_err(|_| RrsigError::BadSignature)
        }
        Algorithm::Unknown(_) => Err(RrsigError::UnsupportedAlgorithm),
    }
}

fn verify_legacy_size_rsa(
    algorithm: Algorithm,
    modulus_bytes: &[u8],
    exponent_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), RrsigError> {
    use num_bigint_dig::BigUint;
    use subtle::ConstantTimeEq;

    if signature_bytes.len() != modulus_bytes.len() {
        return Err(RrsigError::BadSignature);
    }
    let modulus = BigUint::from_bytes_be(modulus_bytes);
    let exponent = BigUint::from_bytes_be(exponent_bytes);
    let signature = BigUint::from_bytes_be(signature_bytes);
    if modulus_bytes.last().is_none_or(|byte| byte & 1 == 0)
        || exponent_bytes.last().is_none_or(|byte| byte & 1 == 0)
        || exponent <= BigUint::from(1u8)
        // Bound the modular exponentiation cost an attacker-chosen key can
        // impose; ring applies the same 33-bit ceiling to larger moduli.
        || exponent.bits() > 33
        || exponent >= modulus
        || signature >= modulus
    {
        return Err(RrsigError::BadSignature);
    }

    let (digest_info_prefix, digest): (&[u8], Vec<u8>) = match algorithm {
        Algorithm::RsaSha1 | Algorithm::RsaSha1Nsec3 => (
            &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            <sha1::Sha1 as sha1::Digest>::digest(message).to_vec(),
        ),
        Algorithm::RsaSha256 => (
            &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            sha2::Sha256::digest(message).to_vec(),
        ),
        Algorithm::RsaSha512 => (
            &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
            sha2::Sha512::digest(message).to_vec(),
        ),
        _ => return Err(RrsigError::UnsupportedAlgorithm),
    };

    let encoded_len = modulus_bytes.len();
    let digest_info_len = digest_info_prefix.len() + digest.len();
    if encoded_len < digest_info_len + 11 {
        return Err(RrsigError::BadSignature);
    }
    let padding_len = encoded_len - digest_info_len - 3;
    let mut expected = Vec::with_capacity(encoded_len);
    expected.extend_from_slice(&[0x00, 0x01]);
    expected.resize(2 + padding_len, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(digest_info_prefix);
    expected.extend_from_slice(&digest);

    let recovered = signature.modpow(&exponent, &modulus).to_bytes_be();
    if recovered.len() > encoded_len {
        return Err(RrsigError::BadSignature);
    }
    let mut recovered_padded = vec![0; encoded_len - recovered.len()];
    recovered_padded.extend_from_slice(&recovered);
    if expected.ct_eq(&recovered_padded).unwrap_u8() == 1 {
        Ok(())
    } else {
        Err(RrsigError::BadSignature)
    }
}

fn parse_rsa_dnskey(key: &[u8]) -> Result<(&[u8], &[u8]), RrsigError> {
    let Some(&first) = key.first() else {
        return Err(RrsigError::InvalidPublicKey);
    };
    let (exponent_len, exponent_offset): (usize, usize) = if first == 0 {
        if key.len() < 3 {
            return Err(RrsigError::InvalidPublicKey);
        }
        (u16::from_be_bytes([key[1], key[2]]) as usize, 3)
    } else {
        (first as usize, 1)
    };
    let modulus_offset = exponent_offset
        .checked_add(exponent_len)
        .ok_or(RrsigError::InvalidPublicKey)?;
    if exponent_len == 0 || exponent_len > 512 || modulus_offset >= key.len() {
        return Err(RrsigError::InvalidPublicKey);
    }
    let exponent = &key[exponent_offset..modulus_offset];
    let modulus = &key[modulus_offset..];
    if modulus.len() > 512 || exponent[0] == 0 || modulus[0] == 0 {
        return Err(RrsigError::InvalidPublicKey);
    }
    Ok((exponent, modulus))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::RecordType;
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA512, RsaKeyPair,
    };

    #[test]
    fn canonical_rrset_orders_by_rdata_before_rdlength() {
        let owner = DnsName::root();
        let mut long_rdata = vec![1, 1, 3, 8];
        long_rdata.resize(180, 0xff);
        let mut short_rdata = vec![1, 1, 3, 16];
        short_rdata.resize(61, 0);
        let rrset = vec![
            ResourceRecord {
                name: owner.clone(),
                rtype: RecordType::DNSKEY,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::DNSKEY),
                    data: short_rdata,
                },
            },
            ResourceRecord {
                name: owner.clone(),
                rtype: RecordType::DNSKEY,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::DNSKEY),
                    data: long_rdata,
                },
            },
        ];
        let mut signer_name = Vec::new();
        owner.encode(&mut signer_name);
        let signature = RrsigData {
            type_covered: u16::from(RecordType::DNSKEY),
            algorithm: Algorithm::Ed448,
            labels: 0,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: 1,
            signer_name,
            signature: Vec::new(),
        };

        let signed = canonical_signed_data(RecordClass::IN, &rrset, &signature).unwrap();
        // RRSIG fixed fields + root signer consume 19 bytes; a root-owner RR
        // header consumes 11 more. RFC canonical RDATA order puts algorithm 8
        // before algorithm 16 even though its RDATA is longer.
        assert_eq!(signed[30 + 3], 8);
        let second_record = 30 + 180;
        assert_eq!(signed[second_record + 11 + 3], 16);
    }

    #[test]
    fn verifies_rfc5702_512_bit_rsa_sha256_vector_and_rejects_tampering() {
        use base64::Engine as _;

        // RFC 5702 §6.1 publishes this 512-bit RSA DNSKEY, signed A RRset,
        // and RRSIG as a complete interoperability test vector.
        let rsa_public_key = base64::engine::general_purpose::STANDARD
            .decode("AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=")
            .unwrap();
        let mut dnskey_rdata = vec![1, 0, 3, 8];
        dnskey_rdata.extend_from_slice(&rsa_public_key);
        let key = DnskeyData::from_rdata(&dnskey_rdata).unwrap();
        assert_eq!(key.algorithm, Algorithm::RsaSha256);
        assert_eq!(key.key_tag(), 9033);

        let owner = DnsName::from_str("www.example.net").unwrap();
        let signer = DnsName::from_str("example.net").unwrap();
        let rrset = vec![ResourceRecord {
            name: owner,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::A("192.0.2.91".parse().unwrap()),
        }];
        let mut signer_name = Vec::new();
        signer.encode(&mut signer_name);
        let signature = base64::engine::general_purpose::STANDARD
            .decode("kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==")
            .unwrap();
        let sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: Algorithm::RsaSha256,
            labels: 3,
            original_ttl: 3600,
            sig_expiration: 1_893_456_000,
            sig_inception: 946_684_800,
            key_tag: 9033,
            signer_name,
            signature,
        };

        verify_rrset(&signer, &rrset, &sig, &key, 1_800_000_000).unwrap();

        let mut undersized_key = key.clone();
        // RFC 5702's 512-bit floor is checked before modular exponentiation.
        undersized_key.public_key[4] &= 0x7f;
        assert_eq!(
            verify_signature(&undersized_key, b"bounded input", &sig.signature),
            Err(RrsigError::InvalidPublicKey)
        );

        let mut malformed_exponent = key.clone();
        malformed_exponent.public_key[3] = 2;
        assert_eq!(
            verify_signature(&malformed_exponent, b"bounded input", &sig.signature),
            Err(RrsigError::BadSignature)
        );

        let mut forged = sig;
        forged.signature[0] ^= 1;
        assert_eq!(
            verify_rrset(&signer, &rrset, &forged, &key, 1_800_000_000),
            Err(RrsigError::BadSignature)
        );
    }

    #[test]
    fn verifies_rsa_sha1_dnssec_algorithms_5_and_7() {
        use base64::Engine as _;

        // Fixed 1024-bit RSA/SHA-1 test vector. The test key was generated
        // solely for this fixture; its private component is not retained.
        let modulus_hex = "b2f59cbe07b43997558890551f8cf77378b226b88263ac45ccb1e3b85a074781e0bd954c17b1b3ebd4bbbbe4888436cd1ca0302e52c73fa84ac20db5047674eb32bea6113bd61b032663fea376faec4bbab6fcad6e9e19629f04ccf2df3b4ea7390dfc9d68f3d8bd299cb36e3bed2e464a5b89846abfd6a1dcd3de1e0c7ebacf";
        let (pairs, remainder) = modulus_hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        let modulus = pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let signature = base64::engine::general_purpose::STANDARD
            .decode("b6ne2G7GJOo0A+sQN77gMNZdGdgHEAPMeeg6agXpypTfS1x2bDiv//KOOXw/Z+FQbhuF2JPX0Xb2fHI/nmWwSgINvmY6T4ZMjnkteoUaY3cerbvPFBhrhgiwRNa1pmtYpgmKGfT68FKf5g8SWLoUIefMrbIPgT5h0GIZ88+wfeI=")
            .unwrap();
        let message = b"rDNS RFC 8624 DNSSEC algorithm validation fixture";
        for algorithm in [Algorithm::RsaSha1, Algorithm::RsaSha1Nsec3] {
            let mut public_key = vec![3, 1, 0, 1];
            public_key.extend_from_slice(&modulus);
            let key = DnskeyData {
                flags: 256,
                protocol: 3,
                algorithm,
                public_key,
            };
            assert_eq!(verify_signature(&key, message, &signature), Ok(()));
            let mut tampered = signature.clone();
            tampered[0] ^= 1;
            assert_eq!(
                verify_signature(&key, message, &tampered),
                Err(RrsigError::BadSignature)
            );
        }
    }

    #[test]
    fn verifies_ed25519_rrset_and_rejects_tampering() {
        let owner = DnsName::from_str("www.example.test").unwrap();
        let signer = DnsName::from_str("example.test").unwrap();
        let keypair = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let public_key = keypair.public_key().as_ref().to_vec();
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key,
        };
        let mut rrset = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 30,
            rdata: RData::A("192.0.2.7".parse().unwrap()),
        }];
        let mut sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: Algorithm::Ed25519,
            labels: owner.labels().len() as u8,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: key.key_tag(),
            signer_name: {
                let mut wire = Vec::new();
                signer.encode(&mut wire);
                wire
            },
            signature: Vec::new(),
        };
        let data = canonical_signed_data(RecordClass::IN, &rrset, &sig).unwrap();
        sig.signature = keypair.sign(&data).as_ref().to_vec();
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, &key, 1_500_000_000),
            Ok(())
        );

        rrset[0].rdata = RData::A("192.0.2.8".parse().unwrap());
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, &key, 1_500_000_000),
            Err(RrsigError::BadSignature)
        );
    }

    #[test]
    fn signed_caa_with_an_uppercase_tag_verifies_after_wire_decoding() {
        // WIRE-A-6: the signer covers the CAA octets as sent ("ISSUE").
        // The signed data is built from opaque RDATA so it does not depend on
        // the CAA codec; the RRset that is verified comes from the decoder.
        let owner = DnsName::from_str("example.test").unwrap();
        let keypair = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: keypair.public_key().as_ref().to_vec(),
        };
        let caa_wire = b"\x00\x05ISSUEca.example".to_vec();
        let as_sent = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::CAA,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::CAA),
                data: caa_wire.clone(),
            },
        }];
        let mut sig = RrsigData {
            type_covered: u16::from(RecordType::CAA),
            algorithm: Algorithm::Ed25519,
            labels: 2,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: key.key_tag(),
            signer_name: {
                let mut wire = Vec::new();
                owner.encode(&mut wire);
                wire
            },
            signature: Vec::new(),
        };
        let data = canonical_signed_data(RecordClass::IN, &as_sent, &sig).unwrap();
        sig.signature = keypair.sign(&data).as_ref().to_vec();

        let received = vec![ResourceRecord {
            rdata: RData::decode(RecordType::CAA, &caa_wire, 0, caa_wire.len()).unwrap(),
            ..as_sent[0].clone()
        }];
        assert!(matches!(&received[0].rdata, RData::CAA(_)));
        assert_eq!(
            verify_rrset(&owner, &received, &sig, &key, 1_500_000_000),
            Ok(())
        );
    }

    #[test]
    fn verifies_ed448_rfc8032_vector_and_rejects_tampering() {
        use ed448_goldilocks_plus::{SecretKey, SigningKey};

        // RFC 8032 Ed448 vector 1 public key; sign the empty message and
        // verify through the production DNSSEC algorithm-16 path.
        let secret = SecretKey::from([
            0x6c, 0x82, 0xa5, 0x62, 0xcb, 0x80, 0x8d, 0x10, 0xd6, 0x32, 0xbe, 0x89, 0xc8, 0x51,
            0x3e, 0xbf, 0x6c, 0x92, 0x9f, 0x34, 0xdd, 0xfa, 0x8c, 0x9f, 0x63, 0xc9, 0x96, 0x0e,
            0xf6, 0xe3, 0x48, 0xa3, 0x52, 0x8c, 0x8a, 0x3f, 0xcc, 0x2f, 0x04, 0x4e, 0x39, 0xa3,
            0xfc, 0x5b, 0x94, 0x49, 0x2f, 0x8f, 0x03, 0x2e, 0x75, 0x49, 0xa2, 0x00, 0x98, 0xf9,
            0x5b,
        ]);
        let signing_key = SigningKey::from(&secret);
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed448,
            public_key: signing_key.verifying_key().as_bytes().to_vec(),
        };
        let signature = signing_key.sign_raw(&[]).to_bytes().to_vec();
        assert_eq!(verify_signature(&key, &[], &signature), Ok(()));
        let mut altered = signature;
        altered[0] ^= 1;
        assert_eq!(
            verify_signature(&key, &[], &altered),
            Err(RrsigError::BadSignature)
        );
        let mut malformed_key = key;
        malformed_key.public_key.pop();
        assert_eq!(
            verify_signature(&malformed_key, &[], &altered),
            Err(RrsigError::InvalidPublicKey)
        );
    }

    #[test]
    fn revoked_dnskey_only_verifies_its_self_signed_dnskey_rrset_for_revocation() {
        use crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;

        let signer = DnsName::root();
        let keypair = Ed25519KeyPair::from_seed_unchecked(&[0x31; 32]).unwrap();
        let key = DnskeyData {
            flags: 257 | DNSKEY_FLAG_REVOKE,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: keypair.public_key().as_ref().to_vec(),
        };
        let dnskey_rrset = vec![ResourceRecord {
            name: signer.clone(),
            rtype: RecordType::DNSKEY,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::DNSKEY),
                data: key.to_rdata(),
            },
        }];
        let mut dnskey_sig = RrsigData {
            type_covered: u16::from(RecordType::DNSKEY),
            algorithm: key.algorithm,
            labels: 0,
            original_ttl: 3600,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: key.key_tag(),
            signer_name: {
                let mut wire = Vec::new();
                signer.encode(&mut wire);
                wire
            },
            signature: Vec::new(),
        };
        let data = canonical_signed_data(RecordClass::IN, &dnskey_rrset, &dnskey_sig).unwrap();
        dnskey_sig.signature = keypair.sign(&data).as_ref().to_vec();
        assert_eq!(
            verify_rrset(&signer, &dnskey_rrset, &dnskey_sig, &key, 1_500_000_000),
            Err(RrsigError::RevokedDnskey),
            "revoked key must not validate the DNSKEY set through the normal path"
        );
        assert_eq!(
            verify_revocation_rrset(&signer, &dnskey_rrset, &dnskey_sig, &key, 1_500_000_000),
            Ok(())
        );

        let mut non_revoked_key = key.clone();
        non_revoked_key.flags &= !DNSKEY_FLAG_REVOKE;
        let rrset_without_revoked_key = vec![ResourceRecord {
            rdata: RData::Raw {
                type_code: u16::from(RecordType::DNSKEY),
                data: non_revoked_key.to_rdata(),
            },
            ..dnskey_rrset[0].clone()
        }];
        assert_eq!(
            verify_revocation_rrset(
                &signer,
                &rrset_without_revoked_key,
                &dnskey_sig,
                &key,
                1_500_000_000,
            ),
            Err(RrsigError::RevocationKeyMissing)
        );

        let answer_rrset = vec![ResourceRecord {
            name: DnsName::from_str("www.example.test").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 30,
            rdata: RData::A("192.0.2.31".parse().unwrap()),
        }];
        let owner = answer_rrset[0].name.clone();
        let mut answer_sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: key.algorithm,
            labels: owner.labels().len() as u8,
            original_ttl: 30,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: key.key_tag(),
            signer_name: dnskey_sig.signer_name.clone(),
            signature: Vec::new(),
        };
        let data = canonical_signed_data(RecordClass::IN, &answer_rrset, &answer_sig).unwrap();
        answer_sig.signature = keypair.sign(&data).as_ref().to_vec();
        assert_eq!(
            verify_rrset(&signer, &answer_rrset, &answer_sig, &key, 1_500_000_000),
            Err(RrsigError::RevokedDnskey)
        );
        assert_eq!(
            verify_revocation_rrset(&signer, &answer_rrset, &answer_sig, &key, 1_500_000_000),
            Err(RrsigError::InvalidRevocationScope)
        );
    }

    #[test]
    fn verifies_ecdsa_p256_and_p384_signatures() {
        verify_ecdsa_fixture(Algorithm::EcdsaP256Sha256, &ECDSA_P256_SHA256_FIXED_SIGNING);
        verify_ecdsa_fixture(Algorithm::EcdsaP384Sha384, &ECDSA_P384_SHA384_FIXED_SIGNING);
    }

    fn verify_ecdsa_fixture(
        algorithm: Algorithm,
        signing_algorithm: &'static ring::signature::EcdsaSigningAlgorithm,
    ) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(signing_algorithm, &rng).unwrap();
        let keypair = EcdsaKeyPair::from_pkcs8(signing_algorithm, pkcs8.as_ref(), &rng).unwrap();
        let point = keypair.public_key().as_ref();
        assert_eq!(point.first(), Some(&4));
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm,
            public_key: point[1..].to_vec(),
        };
        let owner = DnsName::from_str("www.example.test").unwrap();
        let signer = DnsName::from_str("example.test").unwrap();
        let rrset = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 30,
            rdata: RData::A("192.0.2.7".parse().unwrap()),
        }];
        let mut sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm,
            labels: owner.labels().len() as u8,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: key.key_tag(),
            signer_name: {
                let mut wire = Vec::new();
                signer.encode(&mut wire);
                wire
            },
            signature: Vec::new(),
        };
        let data = canonical_signed_data(RecordClass::IN, &rrset, &sig).unwrap();
        sig.signature = keypair.sign(&rng, &data).unwrap().as_ref().to_vec();
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, &key, 1_500_000_000),
            Ok(())
        );
    }

    #[test]
    fn verifies_ed25519_rrset_across_rrsig_serial_time_wrap() {
        let owner = DnsName::from_str("www.example.test").unwrap();
        let signer = DnsName::from_str("example.test").unwrap();
        let keypair = Ed25519KeyPair::from_seed_unchecked(&[19u8; 32]).unwrap();
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: keypair.public_key().as_ref().to_vec(),
        };
        let rrset = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A("192.0.2.19".parse().unwrap()),
        }];
        let inception = u32::MAX - 20;
        let expiration = 20;
        let mut signer_name = Vec::new();
        signer.encode(&mut signer_name);
        let mut sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: Algorithm::Ed25519,
            labels: owner.labels().len() as u8,
            original_ttl: 300,
            sig_expiration: expiration,
            sig_inception: inception,
            key_tag: key.key_tag(),
            signer_name,
            signature: Vec::new(),
        };
        let signed_data = canonical_signed_data(RecordClass::IN, &rrset, &sig).unwrap();
        sig.signature = keypair.sign(&signed_data).as_ref().to_vec();

        assert_eq!(verify_rrset(&signer, &rrset, &sig, &key, 10), Ok(()));
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, &key, inception.wrapping_sub(1)),
            Err(RrsigError::TimeInvalid)
        );
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, &key, expiration + 1),
            Err(RrsigError::TimeInvalid)
        );
    }

    #[test]
    fn verifies_modern_rrsets_across_rrsig_serial_time_wrap() {
        let rng = ring::rand::SystemRandom::new();
        for (algorithm, signing_algorithm) in [
            (Algorithm::EcdsaP256Sha256, &ECDSA_P256_SHA256_FIXED_SIGNING),
            (Algorithm::EcdsaP384Sha384, &ECDSA_P384_SHA384_FIXED_SIGNING),
        ] {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(signing_algorithm, &rng).unwrap();
            let keypair =
                EcdsaKeyPair::from_pkcs8(signing_algorithm, pkcs8.as_ref(), &rng).unwrap();
            let public_key = keypair.public_key().as_ref();
            assert_eq!(public_key.first(), Some(&4));
            let key = DnskeyData {
                flags: 256,
                protocol: 3,
                algorithm,
                public_key: public_key[1..].to_vec(),
            };
            verify_wrapped_rrset(&key, |data| {
                keypair.sign(&rng, data).unwrap().as_ref().to_vec()
            });
        }

        let ed25519 = Ed25519KeyPair::from_seed_unchecked(&[29u8; 32]).unwrap();
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: ed25519.public_key().as_ref().to_vec(),
        };
        verify_wrapped_rrset(&key, |data| ed25519.sign(data).as_ref().to_vec());

        use ed448_goldilocks_plus::{SecretKey, SigningKey};
        let secret = SecretKey::from([
            0x6c, 0x82, 0xa5, 0x62, 0xcb, 0x80, 0x8d, 0x10, 0xd6, 0x32, 0xbe, 0x89, 0xc8, 0x51,
            0x3e, 0xbf, 0x6c, 0x92, 0x9f, 0x34, 0xdd, 0xfa, 0x8c, 0x9f, 0x63, 0xc9, 0x96, 0x0e,
            0xf6, 0xe3, 0x48, 0xa3, 0x52, 0x8c, 0x8a, 0x3f, 0xcc, 0x2f, 0x04, 0x4e, 0x39, 0xa3,
            0xfc, 0x5b, 0x94, 0x49, 0x2f, 0x8f, 0x03, 0x2e, 0x75, 0x49, 0xa2, 0x00, 0x98, 0xf9,
            0x5b,
        ]);
        let ed448 = SigningKey::from(&secret);
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed448,
            public_key: ed448.verifying_key().as_bytes().to_vec(),
        };
        verify_wrapped_rrset(&key, |data| ed448.sign_raw(data).to_bytes().to_vec());
    }

    #[test]
    #[ignore = "requires OpenSSL to generate an ephemeral RSA test key"]
    fn verifies_rsa_rrsets_across_rrsig_serial_time_wrap() {
        // Generate the private key in memory through a pipe so no private key
        // fixture is stored in the repository or left on disk.
        use std::process::{Command, Stdio};

        let mut generator = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-pkeyopt",
                "rsa_keygen_pubexp:65537",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("OpenSSL must be installed for this ignored test");
        let generated_pem = generator.stdout.take().unwrap();
        let pkcs8 = Command::new("openssl")
            .args(["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"])
            .stdin(Stdio::from(generated_pem))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .expect("OpenSSL must be installed for this ignored test");
        assert!(generator.wait().unwrap().success());
        assert!(pkcs8.status.success());
        let keypair = RsaKeyPair::from_pkcs8(&pkcs8.stdout).unwrap();
        let components = ring::signature::RsaPublicKeyComponents::<Vec<u8>>::from(keypair.public());
        let mut public_key = Vec::with_capacity(3 + components.e.len() + components.n.len());
        assert!(components.e.len() < 256);
        public_key.push(components.e.len() as u8);
        public_key.extend_from_slice(&components.e);
        public_key.extend_from_slice(&components.n);
        let rng = ring::rand::SystemRandom::new();

        for (algorithm, encoding) in [
            (Algorithm::RsaSha256, &RSA_PKCS1_SHA256),
            (Algorithm::RsaSha512, &RSA_PKCS1_SHA512),
        ] {
            let key = DnskeyData {
                flags: 256,
                protocol: 3,
                algorithm,
                public_key: public_key.clone(),
            };
            verify_wrapped_rrset(&key, |data| {
                let mut signature = vec![0; keypair.public().modulus_len()];
                keypair.sign(encoding, &rng, data, &mut signature).unwrap();
                signature
            });
        }
    }

    fn verify_wrapped_rrset(key: &DnskeyData, sign: impl FnOnce(&[u8]) -> Vec<u8>) {
        let owner = DnsName::from_str("www.example.test").unwrap();
        let signer = DnsName::from_str("example.test").unwrap();
        let rrset = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A("192.0.2.29".parse().unwrap()),
        }];
        let mut signer_name = Vec::new();
        signer.encode(&mut signer_name);
        let mut sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: key.algorithm,
            labels: owner.labels().len() as u8,
            original_ttl: 300,
            sig_expiration: 20,
            sig_inception: u32::MAX - 20,
            key_tag: key.key_tag(),
            signer_name,
            signature: Vec::new(),
        };
        let data = canonical_signed_data(RecordClass::IN, &rrset, &sig).unwrap();
        sig.signature = sign(&data);

        assert_eq!(verify_rrset(&signer, &rrset, &sig, key, 10), Ok(()));
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, key, sig.sig_inception),
            Ok(())
        );
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, key, sig.sig_expiration),
            Ok(())
        );
        assert_eq!(
            verify_rrset(
                &signer,
                &rrset,
                &sig,
                key,
                sig.sig_inception.wrapping_sub(1)
            ),
            Err(RrsigError::TimeInvalid)
        );
        assert_eq!(
            verify_rrset(&signer, &rrset, &sig, key, sig.sig_expiration + 1),
            Err(RrsigError::TimeInvalid)
        );
    }

    #[test]
    fn signature_validity_uses_dns_serial_arithmetic() {
        let mut sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: Algorithm::Ed25519,
            labels: 1,
            original_ttl: 300,
            sig_expiration: 20,
            sig_inception: u32::MAX - 20,
            key_tag: 1,
            signer_name: vec![0],
            signature: vec![],
        };
        assert!(sig.is_time_valid(u32::MAX - 1));
        assert!(sig.is_time_valid(10));
        assert!(!sig.is_time_valid(21));

        sig.sig_inception = 0;
        sig.sig_expiration = (1 << 31) - 1;
        assert!(
            sig.is_time_valid(0),
            "the largest defined interval is valid"
        );
        sig.sig_expiration = 1 << 31;
        assert!(
            !sig.is_time_valid(0),
            "the half-space interval has undefined serial ordering"
        );
        sig.sig_inception = 20;
        sig.sig_expiration = 10;
        assert!(
            !sig.is_time_valid(20),
            "an interval longer than half the serial space is invalid"
        );
    }

    #[test]
    fn rsa_dnskey_encoding_reaches_verifier_and_rejects_bad_signature() {
        let mut public_key = vec![3, 1, 0, 1]; // exponent length 3, exponent 65537
        public_key.extend(std::iter::repeat_n(0xD3, 256));
        let key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::RsaSha256,
            public_key,
        };
        assert_eq!(
            verify_signature(&key, b"dnssec test vector", &vec![0; 256]),
            Err(RrsigError::BadSignature)
        );
    }

    #[test]
    fn rrset_canonical_order_does_not_depend_on_wire_order_or_ttl() {
        let signer = DnsName::from_str("example.test").unwrap();
        let owner = DnsName::from_str("www.example.test").unwrap();
        let mut first = ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.1".parse().unwrap()),
        };
        let mut second = first.clone();
        second.rdata = RData::A("192.0.2.2".parse().unwrap());
        let sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: Algorithm::Ed25519,
            labels: owner.labels().len() as u8,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: 1,
            signer_name: {
                let mut wire = Vec::new();
                signer.encode(&mut wire);
                wire
            },
            signature: Vec::new(),
        };
        let normal =
            canonical_signed_data(RecordClass::IN, &[first.clone(), second.clone()], &sig).unwrap();
        first.ttl = 1;
        second.ttl = 999;
        let reversed = canonical_signed_data(RecordClass::IN, &[second, first], &sig).unwrap();
        assert_eq!(normal, reversed);
    }

    #[test]
    fn canonical_signed_data_is_case_insensitive_for_names() {
        let mixed_owner = DnsName::from_str("WwW.ExAmPlE.TeSt").unwrap();
        let canonical_owner = DnsName::from_str("www.example.test").unwrap();
        let make_rr = |name: DnsName| ResourceRecord {
            name,
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(DnsName::from_str("TaRgEt.ExAmPlE.TeSt").unwrap()),
        };
        let make_sig = |signer: &str| {
            let mut signer_name = Vec::new();
            DnsName::from_str(signer).unwrap().encode(&mut signer_name);
            RrsigData {
                type_covered: u16::from(RecordType::CNAME),
                algorithm: Algorithm::Ed25519,
                labels: 3,
                original_ttl: 300,
                sig_expiration: 2_000_000_000,
                sig_inception: 1_000_000_000,
                key_tag: 1234,
                signer_name,
                signature: Vec::new(),
            }
        };
        let mixed = canonical_signed_data(
            RecordClass::IN,
            &[make_rr(mixed_owner)],
            &make_sig("ExAmPlE.TeSt"),
        )
        .unwrap();
        let lower = canonical_signed_data(
            RecordClass::IN,
            &[make_rr(canonical_owner)],
            &make_sig("example.test"),
        )
        .unwrap();
        assert_eq!(mixed, lower);
    }

    #[test]
    fn canonical_rrsig_input_matches_explicit_wire_vector() {
        let signer = DnsName::from_str("example.test").unwrap();
        let owner = DnsName::from_str("www.example.test").unwrap();
        let rrset = [ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 7,
            rdata: RData::A("192.0.2.7".parse().unwrap()),
        }];
        let mut signer_wire = Vec::new();
        signer.encode(&mut signer_wire);
        let sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: Algorithm::Ed25519,
            labels: owner.labels().len() as u8,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: 0x0102,
            signer_name: signer_wire,
            signature: Vec::new(),
        };
        let expected = vec![
            0, 1, 15, 3, // type, algorithm, labels
            0, 0, 1, 44, // original TTL
            0x77, 0x35, 0x94, 0, // expiration
            0x3b, 0x9a, 0xca, 0, // inception
            1, 2, // key tag
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0, 3, b'w',
            b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't',
            0, // canonical owner
            0, 1, // type A
            0, 1, // class IN
            0, 0, 1, 44, // original TTL
            0, 4, // RDLENGTH
            192, 0, 2, 7, // RDATA
        ];
        assert_eq!(
            canonical_signed_data(RecordClass::IN, &rrset, &sig).unwrap(),
            expected
        );
    }
}
