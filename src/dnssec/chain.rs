//! Pure DNSSEC trust-chain building primitives.
//!
//! These functions authenticate DNSKEY RRsets from an already authenticated
//! parent. Network fetching, authenticated denial, and resolver AD semantics
//! are intentionally handled by later layers.
//!
//! Validation work is bounded per client response (KeyTrap class,
//! CVE-2023-50387): see [`ValidationBudget`] and the `MAX_*` limits below.

use super::algorithms::{DnskeyData, DsData, RrsigData};
use super::rrsig::{verify_revocation_rrset, verify_rrset};
use super::trust_anchor::TrustAnchor;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// RRSIGs examined for one RRset. Further RRSIGs over the same RRset are
/// ignored; a zone signs each RRset once per algorithm and key in use.
pub const MAX_RRSIGS_PER_RRSET: usize = 8;
/// DNSKEYs tried for one RRSIG (or one DS record) when several keys share its
/// algorithm and key tag. Key tags are 16 bits and collide on purpose in a
/// hostile zone.
pub const MAX_KEYS_PER_KEY_TAG: usize = 4;
/// Signature verifications, successful or not, performed while validating
/// one response, including the chain material that response needs.
pub const MAX_SIGNATURE_VERIFICATIONS_PER_RESPONSE: usize = 128;
/// Failed signature verifications tolerated while validating one response.
pub const MAX_SIGNATURE_FAILURES_PER_RESPONSE: usize = 16;

/// Counters for the per-response validation work limits. A response that
/// exceeds a limit is not validated further: it is Bogus (SERVFAIL for a
/// client that did not set CD) and carries an Extended DNS Error.
#[derive(Debug, Default)]
pub struct ValidationBudget {
    verifications: AtomicUsize,
    failures: AtomicUsize,
}

impl ValidationBudget {
    fn charge_verification(&self) -> Result<(), ChainValidationError> {
        let used = self.verifications.fetch_add(1, Ordering::Relaxed) + 1;
        if used > MAX_SIGNATURE_VERIFICATIONS_PER_RESPONSE {
            return Err(ChainValidationError::ValidationLimitExceeded);
        }
        Ok(())
    }

    fn record_failure(&self) -> Result<(), ChainValidationError> {
        let failed = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failed > MAX_SIGNATURE_FAILURES_PER_RESPONSE {
            return Err(ChainValidationError::ValidationLimitExceeded);
        }
        Ok(())
    }

    /// Signature verifications attempted so far.
    #[cfg(test)]
    pub fn verifications(&self) -> usize {
        self.verifications.load(Ordering::Relaxed)
    }
}

tokio::task_local! {
    static VALIDATION_BUDGET: Arc<ValidationBudget>;
}

/// Run `future` with one validation budget. Nested calls (chain material
/// fetched while a response is validated) share the outer budget.
pub async fn with_validation_budget<F>(future: F) -> F::Output
where
    F: std::future::Future,
{
    if VALIDATION_BUDGET.try_with(|_| ()).is_ok() {
        future.await
    } else {
        VALIDATION_BUDGET
            .scope(Arc::new(ValidationBudget::default()), future)
            .await
    }
}

/// Run `future` charging the given budget, so a test can read its counters.
#[cfg(test)]
pub async fn with_observed_validation_budget<F>(
    budget: Arc<ValidationBudget>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    VALIDATION_BUDGET.scope(budget, future).await
}

/// Run `f` charging the given budget (synchronous variant for unit tests).
#[cfg(test)]
pub fn with_observed_validation_budget_sync<R>(
    budget: Arc<ValidationBudget>,
    f: impl FnOnce() -> R,
) -> R {
    VALIDATION_BUDGET.sync_scope(budget, f)
}

/// The budget of the response being validated. Outside any scope (direct
/// library use) each call gets its own budget, still bounded per call.
fn current_budget() -> Arc<ValidationBudget> {
    VALIDATION_BUDGET
        .try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::new(ValidationBudget::default()))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ChainValidationError {
    #[error("upstream DNS query returned error RCODE {0}")]
    UpstreamRcode(u16),
    #[error("upstream DNS query for DNSSEC material failed")]
    UpstreamUnavailable,
    #[error("required DNSSEC RRset is missing")]
    MissingRrset,
    #[error("DS denial proof form is not supported")]
    UnsupportedDenialProof,
    #[error("DNSSEC RRset contains malformed or inconsistent records")]
    MalformedRrset,
    #[error("no DNSKEY matched a configured trust anchor")]
    TrustAnchorMismatch,
    #[error("no DS record matched a child DNSKEY")]
    DsMismatch,
    #[error("no applicable RRSIG verified the RRset")]
    SignatureInvalid,
    #[error("all candidate DNSSEC algorithms are unsupported")]
    UnsupportedAlgorithm,
    #[error("DNSSEC signing uses a deprecated algorithm (RFC 9905)")]
    InsecureSigningAlgorithm,
    #[error("DNSKEY or DS record uses an unsupported digest or algorithm")]
    UnsupportedDigest,
    #[error("authenticated parent denial proves an insecure delegation")]
    InsecureDelegation,
    #[error("authenticated DS denial is for a non-delegation name")]
    NotDelegation,
    #[error("authenticated NSEC3 denial exceeds the supported iteration limit")]
    UnsupportedNsec3Iterations,
    #[error("RFC 5011 trust-anchor state could not be durably committed")]
    TrustAnchorState,
    #[error("DNSSEC validation work limit exceeded")]
    ValidationLimitExceeded,
}

/// An RRset together with the RRSIG records that cover it.
pub struct SignedRrset<'a> {
    pub records: &'a [ResourceRecord],
    pub signatures: &'a [ResourceRecord],
}

/// Authenticate the root DNSKEY RRset using a root trust anchor.
/// On success, every DNSKEY in the signed RRset is authenticated.
#[cfg(test)]
pub fn authenticate_root_dnskey_rrset(
    records: &[ResourceRecord],
    anchors: &[TrustAnchor],
    now_unix: u32,
) -> Result<Vec<DnskeyData>, ChainValidationError> {
    authenticate_root_dnskey_rrset_with_validators(records, anchors, now_unix)
        .map(|authenticated| authenticated.keys)
}

/// The authenticated keys of a trust point and every currently trusted key whose
/// signature independently validates the DNSKEY RRset. RFC 5011 needs the
/// signer set to decide whether all keys that authorized an add-pending key
/// have since been revoked.
pub struct AuthenticatedDnskeyRrset {
    pub keys: Vec<DnskeyData>,
    pub validating_keys: Vec<DnskeyData>,
    /// The Original TTL field of a signature that validated. The TTL of the
    /// records is not signed, and is lower in an answer from a cache.
    pub original_ttl: u32,
}

#[cfg(test)]
pub fn authenticate_root_dnskey_rrset_with_validators(
    records: &[ResourceRecord],
    anchors: &[TrustAnchor],
    now_unix: u32,
) -> Result<AuthenticatedDnskeyRrset, ChainValidationError> {
    authenticate_anchored_dnskey_rrset(&DnsName::root(), records, anchors, now_unix)
}

/// Authenticate the DNSKEY RRset of `zone` with the trust anchors of `zone`.
pub fn authenticate_anchored_dnskey_rrset(
    zone: &DnsName,
    records: &[ResourceRecord],
    anchors: &[TrustAnchor],
    now_unix: u32,
) -> Result<AuthenticatedDnskeyRrset, ChainValidationError> {
    let rrset = collect_rrset(records, zone, RecordType::DNSKEY)?;
    let keys = parse_dnskeys(&rrset)?;
    let anchored_keys: Vec<_> = keys
        .iter()
        .filter(|key| {
            anchors
                .iter()
                .any(|anchor| anchor.matches_key_of(zone, key))
        })
        .cloned()
        .collect();
    if anchored_keys.is_empty() {
        return Err(ChainValidationError::TrustAnchorMismatch);
    }
    let signatures = collect_signatures(records, zone, RecordType::DNSKEY)?;
    let mut validating_keys = Vec::new();
    let mut original_ttl = None;
    for key in &anchored_keys {
        if let Ok(signature) = verify_signed_rrset(
            zone,
            &rrset,
            &signatures,
            std::slice::from_ref(key),
            now_unix,
        ) {
            validating_keys.push(key.clone());
            original_ttl = Some(signature.original_ttl);
        }
    }
    let Some(original_ttl) = original_ttl else {
        verify_signed_rrset(zone, &rrset, &signatures, &anchored_keys, now_unix)?;
        return Err(ChainValidationError::SignatureInvalid);
    };
    Ok(AuthenticatedDnskeyRrset {
        keys,
        validating_keys,
        original_ttl,
    })
}

/// Return DNSKEYs of `zone` whose REVOKE bit is accompanied by a valid
/// self-signature over this exact DNSKEY RRset. Invalid or missing
/// self-signatures do not constitute RFC 5011 revocations.
pub fn verified_key_revocations(
    zone: &DnsName,
    records: &[ResourceRecord],
    now_unix: u32,
) -> Result<Vec<DnskeyData>, ChainValidationError> {
    let rrset = collect_rrset(records, zone, RecordType::DNSKEY)?;
    let keys = parse_dnskeys(&rrset)?;
    let signatures = collect_signatures(records, zone, RecordType::DNSKEY)?;
    let budget = current_budget();
    let mut revoked = Vec::new();
    for key in keys.into_iter().filter(DnskeyData::is_revoked) {
        let mut self_signed = false;
        for signature in signatures
            .iter()
            .filter(|signature| {
                signature.algorithm == key.algorithm && signature.key_tag == key.key_tag()
            })
            .take(MAX_RRSIGS_PER_RRSET)
        {
            budget.charge_verification()?;
            if verify_revocation_rrset(zone, &rrset, signature, &key, now_unix).is_ok() {
                self_signed = true;
                break;
            }
            budget.record_failure()?;
        }
        if self_signed {
            revoked.push(key);
        }
    }
    Ok(revoked)
}

/// Authenticate a child DNSKEY RRset from a trusted parent key set.
///
/// The parent-signed DS RRset must match at least one child DNSKEY. That key
/// then verifies the complete child DNSKEY RRset, authenticating its ZSKs too.
pub fn authenticate_child_dnskey_rrset(
    parent_owner: &DnsName,
    parent_keys: &[DnskeyData],
    ds: SignedRrset<'_>,
    child_owner: &DnsName,
    child_dnskeys: SignedRrset<'_>,
    now_unix: u32,
) -> Result<Vec<DnskeyData>, ChainValidationError> {
    let ds_rrset = collect_rrset(ds.records, child_owner, RecordType::DS)?;
    let ds_sigs = collect_signatures(ds.signatures, child_owner, RecordType::DS)?;
    verify_signed_rrset(parent_owner, &ds_rrset, &ds_sigs, parent_keys, now_unix).map_err(
        |error| {
            tracing::debug!(
                child = %child_owner,
                parent = %parent_owner,
                error = %error,
                "Parent-signed DS RRset did not validate"
            );
            error
        },
    )?;

    let ds_data = parse_ds_records(&ds_rrset)?;
    let accepted_ds_present = ds_data.iter().any(|ds| {
        ds.algorithm.has_crypto_verifier() && !ds.algorithm.is_deprecated_for_dnssec_signing()
    });
    if !accepted_ds_present {
        return Err(
            if ds_data
                .iter()
                .any(|ds| ds.algorithm.is_deprecated_for_dnssec_signing())
            {
                ChainValidationError::InsecureSigningAlgorithm
            } else {
                ChainValidationError::UnsupportedAlgorithm
            },
        );
    }

    let dnskey_rrset = collect_rrset(child_dnskeys.records, child_owner, RecordType::DNSKEY)?;
    let child_keys = parse_dnskeys(&dnskey_rrset)?;
    // RFC 4035 section 5.2 and RFC 6840 section 5.2: DS records with an
    // unsupported algorithm or digest type are ignored. Only when every DS
    // record is ignored is the delegation treated as unsigned; otherwise a
    // usable DS must match a child key or the chain is Bogus.
    let usable_ds: Vec<_> = ds_data
        .iter()
        .filter(|ds| {
            ds.algorithm.has_crypto_verifier()
                && !ds.algorithm.is_deprecated_for_dnssec_signing()
                && ds.digest_type.is_supported()
        })
        .collect();
    if usable_ds.is_empty() {
        return Err(ChainValidationError::UnsupportedDigest);
    }
    let mut matched_keys: Vec<DnskeyData> = Vec::new();
    for ds in &usable_ds {
        for key in child_keys
            .iter()
            .filter(|key| key.algorithm == ds.algorithm && key.key_tag() == ds.key_tag)
            .take(MAX_KEYS_PER_KEY_TAG)
        {
            if ds.matches_key(child_owner, key) == Some(true)
                && !matched_keys
                    .iter()
                    .any(|matched| matched.to_rdata() == key.to_rdata())
            {
                matched_keys.push(key.clone());
            }
        }
    }
    if matched_keys.is_empty() {
        return Err(ChainValidationError::DsMismatch);
    }

    let key_sigs = collect_signatures(child_dnskeys.signatures, child_owner, RecordType::DNSKEY)?;
    verify_signed_rrset(
        child_owner,
        &dnskey_rrset,
        &key_sigs,
        &matched_keys,
        now_unix,
    )
    .map(|_| ())
    .map_err(|error| {
        tracing::debug!(
            child = %child_owner,
            error = %error,
            dnskey_count = dnskey_rrset.len(),
            signature_count = key_sigs.len(),
            matched_key_count = matched_keys.len(),
            "Child DNSKEY RRset did not validate"
        );
        error
    })?;
    Ok(child_keys)
}

/// Verify one response RRset with a previously authenticated zone key set.
pub fn verify_rrset_with_trusted_keys(
    signer: &DnsName,
    rrset: &[ResourceRecord],
    signatures: &[ResourceRecord],
    keys: &[DnskeyData],
    now_unix: u32,
) -> Result<(), ChainValidationError> {
    let first = rrset.first().ok_or(ChainValidationError::MissingRrset)?;
    let sigs = collect_signatures(signatures, &first.name, first.rtype)?;
    verify_signed_rrset(signer, rrset, &sigs, keys, now_unix).map(|_| ())
}

/// Decode the signer name from a wire-format RRSIG record.
pub fn rrsig_signer(record: &ResourceRecord) -> Option<DnsName> {
    if record.rtype != RecordType::RRSIG {
        return None;
    }
    let RData::Raw { type_code, data } = &record.rdata else {
        return None;
    };
    if *type_code != u16::from(RecordType::RRSIG) {
        return None;
    }
    let sig = RrsigData::from_rdata(data)?;
    let (signer, consumed) = DnsName::decode(&sig.signer_name, 0).ok()?;
    (consumed == sig.signer_name.len()).then_some(signer)
}

fn collect_rrset(
    records: &[ResourceRecord],
    owner: &DnsName,
    rtype: RecordType,
) -> Result<Vec<ResourceRecord>, ChainValidationError> {
    let rrset: Vec<_> = records
        .iter()
        .filter(|rr| rr.name == *owner && rr.rtype == rtype && rr.rclass == RecordClass::IN)
        .cloned()
        .collect();
    if rrset.is_empty() {
        return Err(ChainValidationError::MissingRrset);
    }
    if rrset.iter().any(|rr| {
        rr.ttl != rrset[0].ttl
            || !matches!(&rr.rdata, RData::Raw { type_code, .. } if *type_code == u16::from(rtype))
    }) {
        return Err(ChainValidationError::MalformedRrset);
    }
    Ok(rrset)
}

fn collect_signatures(
    records: &[ResourceRecord],
    owner: &DnsName,
    covered: RecordType,
) -> Result<Vec<RrsigData>, ChainValidationError> {
    let signatures: Vec<_> = records
        .iter()
        .filter(|rr| {
            rr.name == *owner && rr.rtype == RecordType::RRSIG && rr.rclass == RecordClass::IN
        })
        .filter_map(|rr| match &rr.rdata {
            RData::Raw { type_code, data } if *type_code == u16::from(RecordType::RRSIG) => {
                RrsigData::from_rdata(data)
            }
            _ => None,
        })
        .filter(|sig| sig.type_covered == u16::from(covered))
        .collect();
    if signatures.is_empty() {
        return Err(ChainValidationError::MissingRrset);
    }
    Ok(signatures)
}

/// The zone keys of a DNSKEY RRset. A key without the Zone Key flag or with
/// another protocol is not used (RFC 4034 sections 2.1.1 and 2.1.2), and does
/// not take the other keys of the RRset with it.
fn parse_dnskeys(rrset: &[ResourceRecord]) -> Result<Vec<DnskeyData>, ChainValidationError> {
    let mut keys = Vec::with_capacity(rrset.len());
    for rr in rrset {
        let RData::Raw { data, .. } = &rr.rdata else {
            return Err(ChainValidationError::MalformedRrset);
        };
        let key = DnskeyData::from_rdata(data).ok_or(ChainValidationError::MalformedRrset)?;
        if key.protocol == 3 && key.is_zone_key() && !key.public_key.is_empty() {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return Err(ChainValidationError::MalformedRrset);
    }
    Ok(keys)
}

fn parse_ds_records(rrset: &[ResourceRecord]) -> Result<Vec<DsData>, ChainValidationError> {
    rrset
        .iter()
        .map(|rr| match &rr.rdata {
            RData::Raw { data, .. } => {
                DsData::from_rdata(data).ok_or(ChainValidationError::MalformedRrset)
            }
            _ => Err(ChainValidationError::MalformedRrset),
        })
        .collect()
}

/// Returns the signature that verified the RRset.
fn verify_signed_rrset<'a>(
    signer: &DnsName,
    rrset: &[ResourceRecord],
    signatures: &'a [RrsigData],
    keys: &[DnskeyData],
    now_unix: u32,
) -> Result<&'a RrsigData, ChainValidationError> {
    let budget = current_budget();
    let mut considered = 0usize;
    for sig in signatures {
        if !DnsName::decode(&sig.signer_name, 0)
            .map(|(name, consumed)| name == *signer && consumed == sig.signer_name.len())
            .unwrap_or(false)
        {
            continue;
        }
        if considered == MAX_RRSIGS_PER_RRSET {
            break;
        }
        considered += 1;
        // The RRSIG algorithm field is unauthenticated input: a signature
        // with an unknown or deprecated algorithm is never verified and never
        // decides the result on its own (RFC 6840 section 5.11).
        if !sig.algorithm.has_crypto_verifier() || sig.algorithm.is_deprecated_for_dnssec_signing()
        {
            continue;
        }
        for key in keys
            .iter()
            .filter(|key| key.algorithm == sig.algorithm && key.key_tag() == sig.key_tag)
            .take(MAX_KEYS_PER_KEY_TAG)
        {
            budget.charge_verification()?;
            match verify_rrset(signer, rrset, sig, key, now_unix) {
                Ok(()) => return Ok(sig),
                Err(error) => {
                    tracing::debug!(
                        signer = %signer,
                        owner = %rrset[0].name,
                        rtype = %rrset[0].rtype,
                        algorithm = u8::from(sig.algorithm),
                        key_tag = sig.key_tag,
                        error = %error,
                        "DNSSEC signature candidate rejected"
                    );
                    budget.record_failure()?;
                }
            }
        }
    }
    // RFC 4035 section 5.2, RFC 6840 section 5.2 and RFC 9905 section 2: an
    // RRset is insecure for algorithm reasons only when the authenticated
    // key set offers no supported, non-deprecated algorithm. Otherwise the
    // zone signs every RRset with that algorithm and its absence is Bogus.
    let usable_key = keys.iter().any(|key| {
        key.algorithm.has_crypto_verifier() && !key.algorithm.is_deprecated_for_dnssec_signing()
    });
    if usable_key || keys.is_empty() {
        Err(ChainValidationError::SignatureInvalid)
    } else if keys
        .iter()
        .any(|key| key.algorithm.is_deprecated_for_dnssec_signing())
    {
        Err(ChainValidationError::InsecureSigningAlgorithm)
    } else {
        Err(ChainValidationError::UnsupportedAlgorithm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::algorithms::Algorithm;
    use crate::dnssec::rrsig::canonical_signed_data;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use sha2::Digest;

    const NOW: u32 = 1_500_000_000;

    fn dnskey(owner: &DnsName, key: &DnskeyData) -> ResourceRecord {
        ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::DNSKEY,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::DNSKEY),
                data: key.to_rdata(),
            },
        }
    }

    fn sign_rrset(
        owner: &DnsName,
        rrset: &[ResourceRecord],
        signer: &DnsName,
        key: &DnskeyData,
        keypair: &Ed25519KeyPair,
    ) -> ResourceRecord {
        let mut signer_wire = Vec::new();
        signer.encode(&mut signer_wire);
        let mut sig = RrsigData {
            type_covered: u16::from(rrset[0].rtype),
            algorithm: key.algorithm,
            labels: owner.labels().len() as u8,
            original_ttl: rrset[0].ttl,
            sig_expiration: NOW + 1000,
            sig_inception: NOW - 1000,
            key_tag: key.key_tag(),
            signer_name: signer_wire.clone(),
            signature: Vec::new(),
        };
        let signed = canonical_signed_data(RecordClass::IN, rrset, &sig).unwrap();
        sig.signature = keypair.sign(&signed).as_ref().to_vec();
        let mut data = Vec::new();
        data.extend_from_slice(&sig.type_covered.to_be_bytes());
        data.push(u8::from(sig.algorithm));
        data.push(sig.labels);
        data.extend_from_slice(&sig.original_ttl.to_be_bytes());
        data.extend_from_slice(&sig.sig_expiration.to_be_bytes());
        data.extend_from_slice(&sig.sig_inception.to_be_bytes());
        data.extend_from_slice(&sig.key_tag.to_be_bytes());
        data.extend_from_slice(&signer_wire);
        data.extend_from_slice(&sig.signature);
        ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: rrset[0].ttl,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data,
            },
        }
    }

    fn anchor_for(key: &DnskeyData) -> TrustAnchor {
        let mut input = Vec::new();
        DnsName::root().encode(&mut input);
        input.extend_from_slice(&key.to_rdata());
        let digest = sha2::Sha256::digest(input);
        TrustAnchor {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_hex: digest.iter().map(|byte| format!("{byte:02X}")).collect(),
        }
    }

    fn ds_record(owner: &DnsName, key: &DnskeyData) -> ResourceRecord {
        let mut input = Vec::new();
        owner.encode(&mut input);
        input.extend_from_slice(&key.to_rdata());
        let digest = sha2::Sha256::digest(input);
        let mut data = Vec::new();
        data.extend_from_slice(&key.key_tag().to_be_bytes());
        data.push(u8::from(key.algorithm));
        data.push(2);
        data.extend_from_slice(&digest);
        ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::DS,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::DS),
                data,
            },
        }
    }

    fn keypair(seed: u8, flags: u16) -> (DnskeyData, Ed25519KeyPair) {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let key = DnskeyData {
            flags,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        (key, pair)
    }

    /// DNSSEC-A-4: the RRSIG algorithm field is unauthenticated. With a trusted
    /// modern key, an RRSIG that claims algorithm 5, 7 or an unknown number
    /// must not make the RRset insecure: it is a signature failure (Bogus).
    /// Only an authenticated key set without a usable algorithm is insecure.
    #[test]
    fn rfc9905_legacy_rrsig_never_downgrades_a_trusted_modern_key() {
        let owner = DnsName::from_str("www.example.test").unwrap();
        let signer = DnsName::from_str("example.test").unwrap();
        let (key, pair) = keypair(31, 256);
        let rrset = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A("192.0.2.31".parse().unwrap()),
        }];
        let modern = sign_rrset(&owner, &rrset, &signer, &key, &pair);
        let mut legacy_5 = modern.clone();
        let RData::Raw { data, .. } = &mut legacy_5.rdata else {
            unreachable!();
        };
        data[2] = 5;
        let mut legacy_7 = modern.clone();
        let RData::Raw { data, .. } = &mut legacy_7.rdata else {
            unreachable!();
        };
        data[2] = 7;
        let mut unknown = modern.clone();
        let RData::Raw { data, .. } = &mut unknown.rdata else {
            unreachable!();
        };
        data[2] = 253;

        for forged in [&legacy_5, &legacy_7, &unknown] {
            assert_eq!(
                verify_rrset_with_trusted_keys(
                    &signer,
                    &rrset,
                    std::slice::from_ref(forged),
                    std::slice::from_ref(&key),
                    NOW,
                ),
                Err(ChainValidationError::SignatureInvalid),
                "an RRSIG's algorithm field must not decide insecurity"
            );
        }

        assert_eq!(
            verify_rrset_with_trusted_keys(
                &signer,
                &rrset,
                &[legacy_5.clone(), unknown.clone()],
                std::slice::from_ref(&key),
                NOW,
            ),
            Err(ChainValidationError::SignatureInvalid)
        );

        // An authenticated key set that offers only deprecated or unknown
        // algorithms is the RFC 9905 / RFC 4035 section 5.2 insecure case.
        let legacy_key = DnskeyData {
            algorithm: Algorithm::RsaSha1,
            ..key.clone()
        };
        let unknown_key = DnskeyData {
            algorithm: Algorithm::Unknown(253),
            ..key.clone()
        };
        assert_eq!(
            verify_rrset_with_trusted_keys(
                &signer,
                &rrset,
                std::slice::from_ref(&legacy_5),
                std::slice::from_ref(&legacy_key),
                NOW,
            ),
            Err(ChainValidationError::InsecureSigningAlgorithm)
        );
        assert_eq!(
            verify_rrset_with_trusted_keys(
                &signer,
                &rrset,
                std::slice::from_ref(&unknown),
                std::slice::from_ref(&unknown_key),
                NOW,
            ),
            Err(ChainValidationError::UnsupportedAlgorithm)
        );

        assert_eq!(
            verify_rrset_with_trusted_keys(
                &signer,
                &rrset,
                &[legacy_5.clone(), legacy_7.clone(), modern.clone()],
                std::slice::from_ref(&key),
                NOW,
            ),
            Ok(())
        );

        let mut bad_modern = modern;
        let RData::Raw { data, .. } = &mut bad_modern.rdata else {
            unreachable!();
        };
        *data.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_rrset_with_trusted_keys(
                &signer,
                &rrset,
                &[legacy_5, legacy_7, bad_modern],
                std::slice::from_ref(&key),
                NOW,
            ),
            Err(ChainValidationError::SignatureInvalid)
        );
    }

    #[test]
    fn rfc9905_legacy_only_ds_makes_child_delegation_insecure() {
        let root = DnsName::root();
        let child = DnsName::from_str("example.test").unwrap();
        let (parent_key, parent_pair) = keypair(32, 257);
        let mut ds = ds_record(&child, &keypair(33, 257).0);
        let RData::Raw { data, .. } = &mut ds.rdata else {
            unreachable!();
        };
        data[2] = 7;
        let ds_signature = sign_rrset(
            &child,
            std::slice::from_ref(&ds),
            &root,
            &parent_key,
            &parent_pair,
        );

        assert!(matches!(
            authenticate_child_dnskey_rrset(
                &root,
                std::slice::from_ref(&parent_key),
                SignedRrset {
                    records: std::slice::from_ref(&ds),
                    signatures: std::slice::from_ref(&ds_signature),
                },
                &child,
                SignedRrset {
                    records: &[],
                    signatures: &[],
                },
                NOW,
            ),
            Err(ChainValidationError::InsecureSigningAlgorithm)
        ));
    }

    #[test]
    fn rfc9905_legacy_ds_does_not_downgrade_a_modern_ds_chain() {
        let root = DnsName::root();
        let child = DnsName::from_str("example.test").unwrap();
        let (parent_key, parent_pair) = keypair(34, 257);
        let (child_key, child_pair) = keypair(35, 257);
        let child_keys = vec![dnskey(&child, &child_key)];
        let child_signature = sign_rrset(&child, &child_keys, &child, &child_key, &child_pair);
        let modern_ds = ds_record(&child, &child_key);
        let mut legacy_ds = modern_ds.clone();
        let RData::Raw { data, .. } = &mut legacy_ds.rdata else {
            unreachable!();
        };
        data[2] = 5;
        let ds_records = vec![legacy_ds, modern_ds];
        let ds_signature = sign_rrset(&child, &ds_records, &root, &parent_key, &parent_pair);

        let authenticated = authenticate_child_dnskey_rrset(
            &root,
            std::slice::from_ref(&parent_key),
            SignedRrset {
                records: &ds_records,
                signatures: std::slice::from_ref(&ds_signature),
            },
            &child,
            SignedRrset {
                records: &child_keys,
                signatures: std::slice::from_ref(&child_signature),
            },
            NOW,
        )
        .unwrap();
        assert_eq!(authenticated.len(), 1);
        assert_eq!(authenticated[0].key_tag(), child_key.key_tag());
    }

    #[test]
    fn rfc9905_legacy_rrset_is_insecure_after_a_supported_authenticated_chain() {
        let root = DnsName::root();
        let child = DnsName::from_str("example.test").unwrap();
        let (root_key, root_pair) = keypair(36, 257);
        let root_keys = vec![dnskey(&root, &root_key)];
        let root_signature = sign_rrset(&root, &root_keys, &root, &root_key, &root_pair);
        let trusted_root = authenticate_root_dnskey_rrset(
            &[root_keys[0].clone(), root_signature],
            &[anchor_for(&root_key)],
            NOW,
        )
        .unwrap();

        let (child_key, child_pair) = keypair(37, 257);
        let child_keys = vec![dnskey(&child, &child_key)];
        let child_dnskey_signature =
            sign_rrset(&child, &child_keys, &child, &child_key, &child_pair);
        let ds = ds_record(&child, &child_key);
        let ds_signature = sign_rrset(
            &child,
            std::slice::from_ref(&ds),
            &root,
            &root_key,
            &root_pair,
        );
        let trusted_child = authenticate_child_dnskey_rrset(
            &root,
            &trusted_root,
            SignedRrset {
                records: &[ds],
                signatures: &[ds_signature],
            },
            &child,
            SignedRrset {
                records: &child_keys,
                signatures: &[child_dnskey_signature],
            },
            NOW,
        )
        .unwrap();

        let owner = DnsName::from_str("www.example.test").unwrap();
        let rrset = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A("192.0.2.37".parse().unwrap()),
        }];
        let modern_signature = sign_rrset(&owner, &rrset, &child, &child_key, &child_pair);
        for legacy_algorithm in [5, 7] {
            let mut legacy_signature = modern_signature.clone();
            let RData::Raw { data, .. } = &mut legacy_signature.rdata else {
                unreachable!();
            };
            data[2] = legacy_algorithm;

            // DNSSEC-A-4: the chain authenticated a modern key, so an RRSIG
            // that only claims a legacy algorithm is a failed signature, not
            // a downgrade to Insecure.
            assert_eq!(
                verify_rrset_with_trusted_keys(
                    &child,
                    &rrset,
                    &[legacy_signature.clone()],
                    &trusted_child,
                    NOW,
                ),
                Err(ChainValidationError::SignatureInvalid),
                "legacy algorithm {legacy_algorithm} alone must not produce Secure or Insecure status"
            );
            // RFC 9905 section 2: the RRset is insecure when the
            // authenticated DNSKEY set itself offers only legacy algorithms.
            let legacy_keys: Vec<_> = trusted_child
                .iter()
                .map(|key| DnskeyData {
                    algorithm: Algorithm::from(legacy_algorithm),
                    ..key.clone()
                })
                .collect();
            assert_eq!(
                verify_rrset_with_trusted_keys(
                    &child,
                    &rrset,
                    &[legacy_signature.clone()],
                    &legacy_keys,
                    NOW,
                ),
                Err(ChainValidationError::InsecureSigningAlgorithm),
                "an authenticated legacy-only key set makes algorithm {legacy_algorithm} data insecure"
            );
            assert_eq!(
                verify_rrset_with_trusted_keys(
                    &child,
                    &rrset,
                    &[legacy_signature, modern_signature.clone()],
                    &trusted_child,
                    NOW,
                ),
                Ok(()),
                "a valid modern signature must preserve Secure status with algorithm {legacy_algorithm} present"
            );
        }
    }

    #[test]
    fn rfc9905_sha1_ds_digest_remains_valid_for_a_modern_signing_algorithm() {
        let root = DnsName::root();
        let child = DnsName::from_str("example.test").unwrap();
        let (parent_key, parent_pair) = keypair(36, 257);
        let (child_key, child_pair) = keypair(37, 257);

        let mut digest_input = Vec::new();
        child.encode_canonical(&mut digest_input);
        digest_input.extend_from_slice(&child_key.to_rdata());
        let digest = <sha1::Sha1 as sha1::Digest>::digest(&digest_input);
        let mut ds_rdata = Vec::new();
        ds_rdata.extend_from_slice(&child_key.key_tag().to_be_bytes());
        ds_rdata.push(u8::from(child_key.algorithm));
        ds_rdata.push(1);
        ds_rdata.extend_from_slice(&digest);
        let ds = ResourceRecord {
            name: child.clone(),
            rtype: RecordType::DS,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::DS),
                data: ds_rdata,
            },
        };
        let ds_signature = sign_rrset(
            &child,
            std::slice::from_ref(&ds),
            &root,
            &parent_key,
            &parent_pair,
        );
        let child_keys = vec![dnskey(&child, &child_key)];
        let child_signature = sign_rrset(&child, &child_keys, &child, &child_key, &child_pair);

        let authenticated = authenticate_child_dnskey_rrset(
            &root,
            std::slice::from_ref(&parent_key),
            SignedRrset {
                records: std::slice::from_ref(&ds),
                signatures: std::slice::from_ref(&ds_signature),
            },
            &child,
            SignedRrset {
                records: &child_keys,
                signatures: std::slice::from_ref(&child_signature),
            },
            NOW,
        )
        .unwrap();
        assert_eq!(authenticated.len(), 1);
        assert_eq!(authenticated[0].key_tag(), child_key.key_tag());
    }

    #[test]
    fn root_dnskey_authentication_reports_each_validating_trust_anchor() {
        let root = DnsName::root();
        let (first_key, first_pair) = keypair(21, 257);
        let (second_key, second_pair) = keypair(22, 257);
        let rrset = vec![dnskey(&root, &first_key), dnskey(&root, &second_key)];
        let first_sig = sign_rrset(&root, &rrset, &root, &first_key, &first_pair);
        let second_sig = sign_rrset(&root, &rrset, &root, &second_key, &second_pair);
        let authenticated = authenticate_root_dnskey_rrset_with_validators(
            &[rrset[0].clone(), rrset[1].clone(), first_sig, second_sig],
            &[anchor_for(&first_key), anchor_for(&second_key)],
            NOW,
        )
        .unwrap();

        let mut validating_tags: Vec<_> = authenticated
            .validating_keys
            .iter()
            .map(DnskeyData::key_tag)
            .collect();
        validating_tags.sort_unstable();
        let mut expected_tags = vec![first_key.key_tag(), second_key.key_tag()];
        expected_tags.sort_unstable();
        assert_eq!(validating_tags, expected_tags);
        assert_eq!(authenticated.keys.len(), 2);
    }

    #[test]
    fn root_key_revocation_requires_valid_self_signature_over_included_key() {
        let root = DnsName::root();
        let (revoked, pair) = keypair(23, 257 | super::super::algorithms::DNSKEY_FLAG_REVOKE);
        let rrset = vec![dnskey(&root, &revoked)];
        let signature = sign_rrset(&root, &rrset, &root, &revoked, &pair);
        let verified =
            verified_key_revocations(&root, &[rrset[0].clone(), signature.clone()], NOW).unwrap();
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].to_rdata(), revoked.to_rdata());

        let mut forged = signature;
        if let RData::Raw { data, .. } = &mut forged.rdata {
            *data.last_mut().unwrap() ^= 1;
        }
        assert!(
            verified_key_revocations(&root, &[rrset[0].clone(), forged], NOW)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn authenticates_root_anchor_then_child_ds_and_dnskey_rrsets() {
        let root = DnsName::root();
        let child = DnsName::from_str("example.test").unwrap();
        let (root_ksk, root_pair) = keypair(7, 257);
        let (root_zsk, root_zsk_pair) = keypair(8, 256);
        let root_keys = vec![dnskey(&root, &root_ksk), dnskey(&root, &root_zsk)];
        let root_sig = sign_rrset(&root, &root_keys, &root, &root_ksk, &root_pair);
        let mut root_material = root_keys;
        root_material.push(root_sig);
        let trusted_root =
            authenticate_root_dnskey_rrset(&root_material, &[anchor_for(&root_ksk)], NOW).unwrap();
        assert_eq!(trusted_root.len(), 2);

        let (child_ksk, child_pair) = keypair(9, 257);
        let (child_zsk, _) = keypair(10, 256);
        let child_keys = vec![dnskey(&child, &child_ksk), dnskey(&child, &child_zsk)];
        let child_sig = sign_rrset(&child, &child_keys, &child, &child_ksk, &child_pair);

        let ds = ds_record(&child, &child_ksk);
        let ds_sig = sign_rrset(
            &child,
            std::slice::from_ref(&ds),
            &root,
            &root_zsk,
            &root_zsk_pair,
        );
        let trusted_child = authenticate_child_dnskey_rrset(
            &root,
            &trusted_root,
            SignedRrset {
                records: std::slice::from_ref(&ds),
                signatures: std::slice::from_ref(&ds_sig),
            },
            &child,
            SignedRrset {
                records: &child_keys,
                signatures: std::slice::from_ref(&child_sig),
            },
            NOW,
        )
        .unwrap();
        assert_eq!(trusted_child.len(), 2);

        let mut forged_sig = child_sig;
        if let RData::Raw { data, .. } = &mut forged_sig.rdata {
            *data.last_mut().unwrap() ^= 1;
        }
        assert!(matches!(
            authenticate_child_dnskey_rrset(
                &root,
                &trusted_root,
                SignedRrset {
                    records: std::slice::from_ref(&ds),
                    signatures: std::slice::from_ref(&ds_sig),
                },
                &child,
                SignedRrset {
                    records: &child_keys,
                    signatures: std::slice::from_ref(&forged_sig),
                },
                NOW,
            ),
            Err(ChainValidationError::SignatureInvalid)
        ));
    }

    #[test]
    fn rejects_child_dnskey_when_ds_does_not_match() {
        let root = DnsName::root();
        let child = DnsName::from_str("example.test").unwrap();
        let (root_key, root_pair) = keypair(11, 257);
        let root_rr = dnskey(&root, &root_key);
        let root_sig = sign_rrset(
            &root,
            std::slice::from_ref(&root_rr),
            &root,
            &root_key,
            &root_pair,
        );
        let trusted_root =
            authenticate_root_dnskey_rrset(&[root_rr, root_sig], &[anchor_for(&root_key)], NOW)
                .unwrap();

        let (child_key, child_pair) = keypair(12, 257);
        let child_rr = dnskey(&child, &child_key);
        let child_sig = sign_rrset(
            &child,
            std::slice::from_ref(&child_rr),
            &child,
            &child_key,
            &child_pair,
        );
        let (wrong_key, _) = keypair(13, 257);
        let ds = ds_record(&child, &wrong_key);
        let ds_sig = sign_rrset(
            &child,
            std::slice::from_ref(&ds),
            &root,
            &root_key,
            &root_pair,
        );

        assert!(matches!(
            authenticate_child_dnskey_rrset(
                &root,
                &trusted_root,
                SignedRrset {
                    records: &[ds],
                    signatures: &[ds_sig],
                },
                &child,
                SignedRrset {
                    records: &[child_rr],
                    signatures: &[child_sig],
                },
                NOW,
            ),
            Err(ChainValidationError::DsMismatch)
        ));
    }

    /// Build a DNSKEY with an arbitrary (not necessarily valid) Ed25519 public
    /// key whose key tag is `tag`, by solving the last two public-key octets.
    fn colliding_key(seed: u16, tag: u16) -> DnskeyData {
        let mut public_key = vec![0u8; 32];
        for (index, byte) in public_key.iter_mut().enumerate().take(30) {
            *byte = (seed as usize * 31 + index * 7) as u8;
        }
        let mut key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key,
        };
        for value in 0..=u16::MAX {
            key.public_key[30] = (value >> 8) as u8;
            key.public_key[31] = value as u8;
            if key.key_tag() == tag {
                return key;
            }
        }
        unreachable!("every key tag is reachable by the last two octets")
    }

    /// DNSSEC-A-6 (KeyTrap class, CVE-2023-50387): many RRSIGs over one
    /// RRset, each matching many DNSKEYs that share its key tag, must not
    /// cost RRSIGs x keys verifications. The work stops at the per-response
    /// failure limit and the result is the work-limit error.
    #[test]
    fn validation_work_limits_are_the_documented_values() {
        // docs/RFC_COMPLIANCE.md states these limits; changing one is a
        // documented decision, not a side effect.
        assert_eq!(MAX_RRSIGS_PER_RRSET, 8);
        assert_eq!(MAX_KEYS_PER_KEY_TAG, 4);
        assert_eq!(MAX_SIGNATURE_VERIFICATIONS_PER_RESPONSE, 128);
        assert_eq!(MAX_SIGNATURE_FAILURES_PER_RESPONSE, 16);
    }

    #[test]
    fn keytrap_colliding_key_tags_and_signatures_are_bounded() {
        let owner = DnsName::from_str("www.trap.test").unwrap();
        let signer = DnsName::from_str("trap.test").unwrap();
        let (real_key, real_pair) = keypair(61, 256);
        let tag = real_key.key_tag();
        let mut keys: Vec<_> = (0..64).map(|seed| colliding_key(seed, tag)).collect();
        keys.push(real_key.clone());
        assert!(keys.iter().all(|key| key.key_tag() == tag));
        let rrset = vec![ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A("192.0.2.61".parse().unwrap()),
        }];
        let genuine = sign_rrset(&owner, &rrset, &signer, &real_key, &real_pair);
        let signatures: Vec<_> = (0..64u8)
            .map(|index| {
                let mut forged = genuine.clone();
                let RData::Raw { data, .. } = &mut forged.rdata else {
                    unreachable!();
                };
                *data.last_mut().unwrap() ^= index | 1;
                forged
            })
            .collect();

        let budget = Arc::new(ValidationBudget::default());
        let started = std::time::Instant::now();
        let result = with_observed_validation_budget_sync(budget.clone(), || {
            verify_rrset_with_trusted_keys(&signer, &rrset, &signatures, &keys, NOW)
        });
        let elapsed = started.elapsed();
        assert_eq!(result, Err(ChainValidationError::ValidationLimitExceeded));
        assert!(
            budget.verifications() <= MAX_SIGNATURE_FAILURES_PER_RESPONSE + 1,
            "{} verifications for 64 RRSIGs x 65 colliding keys",
            budget.verifications()
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "bounded validation took {elapsed:?}"
        );

        // Without a shared budget, one RRset still costs at most
        // MAX_RRSIGS_PER_RRSET x MAX_KEYS_PER_KEY_TAG attempts, and the
        // genuine signature placed after the forged ones is never reached.
        let mut with_genuine_last = signatures.clone();
        with_genuine_last.push(genuine.clone());
        assert!(
            verify_rrset_with_trusted_keys(&signer, &rrset, &with_genuine_last, &keys, NOW)
                .is_err()
        );
        // A genuine signature among the first RRSIGs still validates.
        let budget = Arc::new(ValidationBudget::default());
        let mut genuine_first = vec![genuine];
        genuine_first.extend(signatures.iter().cloned());
        let mut keys_real_first = vec![real_key];
        keys_real_first.extend(keys.iter().take(64).cloned());
        assert_eq!(
            with_observed_validation_budget_sync(budget.clone(), || {
                verify_rrset_with_trusted_keys(
                    &signer,
                    &rrset,
                    &genuine_first,
                    &keys_real_first,
                    NOW,
                )
            }),
            Ok(())
        );
        assert_eq!(budget.verifications(), 1);
    }

    /// RFC 6840 section 5.2: a DS with an unknown digest type is ignored. A
    /// usable DS that does not match the child keys is Bogus even when an
    /// unknown-digest DS is also present (it used to be Indeterminate); a DS
    /// set whose only usable algorithm has unknown digests is insecure.
    #[test]
    fn unknown_ds_digest_is_ignored_and_never_hides_a_mismatch() {
        let root = DnsName::root();
        let child = DnsName::from_str("example.test").unwrap();
        let (parent_key, parent_pair) = keypair(62, 257);
        let (child_key, child_pair) = keypair(63, 257);
        let (other_key, _) = keypair(64, 257);
        let child_keys = vec![dnskey(&child, &child_key)];
        let child_signature = sign_rrset(&child, &child_keys, &child, &child_key, &child_pair);
        let mismatched_ds = ds_record(&child, &other_key);
        let mut unknown_digest_ds = ds_record(&child, &child_key);
        let RData::Raw { data, .. } = &mut unknown_digest_ds.rdata else {
            unreachable!();
        };
        data[3] = 99;

        let authenticate = |ds_records: Vec<ResourceRecord>| {
            let ds_signature = sign_rrset(&child, &ds_records, &root, &parent_key, &parent_pair);
            authenticate_child_dnskey_rrset(
                &root,
                std::slice::from_ref(&parent_key),
                SignedRrset {
                    records: &ds_records,
                    signatures: std::slice::from_ref(&ds_signature),
                },
                &child,
                SignedRrset {
                    records: &child_keys,
                    signatures: std::slice::from_ref(&child_signature),
                },
                NOW,
            )
        };
        assert!(matches!(
            authenticate(vec![mismatched_ds, unknown_digest_ds.clone()]),
            Err(ChainValidationError::DsMismatch)
        ));
        assert!(matches!(
            authenticate(vec![unknown_digest_ds]),
            Err(ChainValidationError::UnsupportedDigest)
        ));
    }
}
