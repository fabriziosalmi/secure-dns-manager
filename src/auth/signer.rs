//! Online authoritative DNSSEC zone signing, denial-of-existence chain
//! synthesis, and RFC 6781 key-rollover management (RFC 4034, RFC 4035,
//! RFC 5155, RFC 6781, RFC 9077, RFC 9276).
//!
//! Supports Ed25519 (Algorithm 15) and ECDSA P-256/SHA-256 (Algorithm 13) via
//! `ring`, RSA/SHA-256 (Algorithm 8, 2048 bits) via `aws-lc-rs`, persistent owner-only (`0600`) atomic key storage, automatic KSK/ZSK
//! generation, key and algorithm rollovers (`rollover`), DS
//! export (SHA-256 / SHA-384), and automatic NSEC / NSEC3 / NSEC3 Opt-Out chain
//! generation with delegation-cut awareness.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::encoding::AsDer as _;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use parking_lot::Mutex;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

use crate::auth::cds::{self, CDNSKEY_TYPE, CDS_TYPE};
use crate::auth::rollover::{
    NextStep, ParentDs, RolloverAction, RolloverOutcome, RolloverRefusal, RolloverTiming,
    TtlHistory,
};
use crate::auth::zone::{Zone, ZoneCut};
use crate::dnssec::algorithms::{
    Algorithm, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL, DigestType, DnskeyData,
    DsData, RrsigData,
};
use crate::dnssec::denial::{base32hex_encode, nsec3_hash};
use crate::dnssec::rrsig::canonical_signed_data;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordType, ResourceRecord};

const NSEC3PARAM_TYPE: RecordType = RecordType::Unknown(51);

/// Default signature validity (14 days, RFC 6781 operational norm).
pub const DEFAULT_SIGNATURE_VALIDITY_SECS: u32 = 1_209_600;
/// Default signature inception backdate (1 hour for clock-skew tolerance).
pub const DEFAULT_INCEPTION_OFFSET_SECS: u32 = 3_600;
/// Default re-sign lead time before signature expiration (3 days).
pub const DEFAULT_RESIGN_BEFORE_EXPIRY_SECS: u32 = 259_200;
/// Default DNSKEY RRset TTL (1 hour).
pub const DEFAULT_DNSKEY_TTL: u32 = 3_600;
/// Hard ceiling on NSEC3 additional iterations (RFC 9276 / KeyTrap defense).
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

/// The algorithms that a validator must support (RFC 8624, RFC 9904).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
    RsaSha256,
}

impl SigningAlgorithm {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ed25519" | "15" => Some(Self::Ed25519),
            "ecdsa-p256-sha256" | "ecdsap256sha256" | "p256" | "13" => Some(Self::EcdsaP256Sha256),
            "rsa-sha256" | "rsasha256" | "8" => Some(Self::RsaSha256),
            _ => None,
        }
    }

    pub const fn dnssec_algorithm(self) -> Algorithm {
        match self {
            Self::Ed25519 => Algorithm::Ed25519,
            Self::EcdsaP256Sha256 => Algorithm::EcdsaP256Sha256,
            Self::RsaSha256 => Algorithm::RsaSha256,
        }
    }
}

/// Authenticated denial-of-existence chain mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenialMode {
    Nsec,
    Nsec3 {
        salt: Vec<u8>,
        iterations: u16,
        opt_out: bool,
    },
}

/// Role of a managed DNSSEC key (RFC 6781 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyRole {
    Ksk,
    Zsk,
}

/// Lifecycle state of a managed DNSSEC key (RFC 6781 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyState {
    /// Published in DNSKEY RRset for pre-publication rollover; does not sign.
    Published,
    /// Published in DNSKEY RRset and actively signing RRsets for its role.
    Active,
    /// Still published in DNSKEY RRset during rollover drain; no new signatures.
    Retired,
    /// Signs the zone data; its DNSKEY is not published yet (algorithm rollover).
    Introduced,
    /// Signs the zone data; its DNSKEY is not published any more (algorithm rollover).
    Withdrawn,
}

/// Persisted private + public DNSSEC key entry. Private PKCS#8 bytes are
/// redacted in `Debug` output.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredDnssecKey {
    pub role: KeyRole,
    pub state: KeyState,
    pub algorithm: SigningAlgorithm,
    pub flags: u16,
    pub key_tag: u16,
    pub created_at_unix: u64,
    /// When the key got its state. Files of earlier releases do not have it.
    #[serde(default)]
    pub state_since_unix: Option<u64>,
    /// When caches no longer hold what was published before that.
    #[serde(default)]
    pub not_before_unix: Option<u64>,
    /// When the operator confirmed the DS record of this KSK at the parent.
    #[serde(default)]
    pub ds_published_at_unix: Option<u64>,
    pub public_key_b64: String,
    pkcs8_b64: String,
}

impl std::fmt::Debug for StoredDnssecKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredDnssecKey")
            .field("role", &self.role)
            .field("state", &self.state)
            .field("algorithm", &self.algorithm)
            .field("flags", &self.flags)
            .field("key_tag", &self.key_tag)
            .field("created_at_unix", &self.created_at_unix)
            .field("state_since_unix", &self.state_since_unix)
            .field("not_before_unix", &self.not_before_unix)
            .field("ds_published_at_unix", &self.ds_published_at_unix)
            .field("pkcs8_b64", &"[REDACTED]")
            .finish()
    }
}

impl StoredDnssecKey {
    pub fn generate(role: KeyRole, algorithm: SigningAlgorithm) -> anyhow::Result<Self> {
        let rng = SystemRandom::new();
        let flags = match role {
            KeyRole::Ksk => DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
            KeyRole::Zsk => DNSKEY_FLAG_ZONE_KEY,
        };
        let (pkcs8_bytes, public_key) = match algorithm {
            SigningAlgorithm::Ed25519 => {
                let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| anyhow::anyhow!("Ed25519 key generation failed"))?;
                let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
                    .map_err(|_| anyhow::anyhow!("Ed25519 PKCS#8 parse failed"))?;
                (doc.as_ref().to_vec(), pair.public_key().as_ref().to_vec())
            }
            SigningAlgorithm::EcdsaP256Sha256 => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| anyhow::anyhow!("ECDSA P-256 key generation failed"))?;
                let pair =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
                        .map_err(|_| anyhow::anyhow!("ECDSA P-256 PKCS#8 parse failed"))?;
                // SEC1 uncompressed EC point is 0x04 || X(32) || Y(32); RFC 6605
                // DNSKEY stores raw 64-byte X || Y without the 0x04 prefix.
                let pub_raw = pair.public_key().as_ref();
                if pub_raw.len() != 65 || pub_raw[0] != 0x04 {
                    anyhow::bail!(
                        "unexpected ECDSA P-256 public key encoding (len={})",
                        pub_raw.len()
                    );
                }
                (doc.as_ref().to_vec(), pub_raw[1..].to_vec())
            }
            SigningAlgorithm::RsaSha256 => {
                let failed = |_| anyhow::anyhow!("RSA key generation failed");
                let doc = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
                    .and_then(|pair| pair.as_der())
                    .map_err(failed)?;
                let pair = ring::signature::RsaKeyPair::from_pkcs8(doc.as_ref())
                    .map_err(|_| anyhow::anyhow!("RSA PKCS#8 parse failed"))?;
                let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(pair.public());
                // RFC 3110 §2: exponent length, exponent, modulus.
                let mut public_key = vec![u8::try_from(public.e.len())?];
                public_key.extend_from_slice(&public.e);
                public_key.extend_from_slice(&public.n);
                (doc.as_ref().to_vec(), public_key)
            }
        };

        let dnskey = DnskeyData {
            flags,
            protocol: DNSKEY_PROTOCOL,
            algorithm: algorithm.dnssec_algorithm(),
            public_key: public_key.clone(),
        };
        let key_tag = dnskey.key_tag();
        Ok(Self {
            role,
            state: KeyState::Active,
            algorithm,
            flags,
            key_tag,
            created_at_unix: current_unix_secs(),
            state_since_unix: None,
            not_before_unix: None,
            ds_published_at_unix: None,
            public_key_b64: BASE64_STANDARD.encode(&public_key),
            pkcs8_b64: BASE64_STANDARD.encode(&pkcs8_bytes),
        })
    }

    pub fn state_since_unix(&self) -> u64 {
        self.state_since_unix.unwrap_or(self.created_at_unix)
    }

    /// Whether the DNSKEY RRset has the key.
    fn is_published(&self) -> bool {
        !matches!(self.state, KeyState::Introduced | KeyState::Withdrawn)
    }

    pub fn dnskey_data(&self) -> anyhow::Result<DnskeyData> {
        let public_key = BASE64_STANDARD
            .decode(self.public_key_b64.as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid stored DNSKEY public_key_b64: {e}"))?;
        Ok(DnskeyData {
            flags: self.flags,
            protocol: DNSKEY_PROTOCOL,
            algorithm: self.algorithm.dnssec_algorithm(),
            public_key,
        })
    }

    /// Decode the private key, once for all the signatures of a zone.
    fn load(&self) -> anyhow::Result<SigningKey<'_>> {
        let pkcs8 = Zeroizing::new(
            BASE64_STANDARD
                .decode(self.pkcs8_b64.as_bytes())
                .map_err(|e| anyhow::anyhow!("invalid stored PKCS#8 key material: {e}"))?,
        );
        let rng = SystemRandom::new();
        let pair = match self.algorithm {
            SigningAlgorithm::Ed25519 => PrivateKey::Ed25519(
                Ed25519KeyPair::from_pkcs8(&pkcs8)
                    .map_err(|_| anyhow::anyhow!("failed to load Ed25519 signing key"))?,
            ),
            SigningAlgorithm::EcdsaP256Sha256 => PrivateKey::EcdsaP256(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
                    .map_err(|_| anyhow::anyhow!("failed to load ECDSA P-256 signing key"))?,
            ),
            SigningAlgorithm::RsaSha256 => PrivateKey::Rsa(
                aws_lc_rs::rsa::KeyPair::from_pkcs8(&pkcs8)
                    .map_err(|_| anyhow::anyhow!("failed to load RSA signing key"))?,
            ),
        };
        Ok(SigningKey { stored: self, pair })
    }
}

enum PrivateKey {
    Ed25519(Ed25519KeyPair),
    EcdsaP256(EcdsaKeyPair),
    Rsa(aws_lc_rs::rsa::KeyPair),
}

/// A stored key that is ready to sign.
struct SigningKey<'a> {
    stored: &'a StoredDnssecKey,
    pair: PrivateKey,
}

impl SigningKey<'_> {
    /// Sign canonical RFC 4034 §6.2 RRset bytes with this private key.
    fn sign_bytes(&self, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        match &self.pair {
            PrivateKey::Ed25519(pair) => Ok(pair.sign(payload).as_ref().to_vec()),
            PrivateKey::EcdsaP256(pair) => {
                let sig = pair
                    .sign(&SystemRandom::new(), payload)
                    .map_err(|_| anyhow::anyhow!("ECDSA P-256 signature failed"))?;
                Ok(sig.as_ref().to_vec())
            }
            PrivateKey::Rsa(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(
                    &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                    &aws_lc_rs::rand::SystemRandom::new(),
                    payload,
                    &mut signature,
                )
                .map_err(|_| anyhow::anyhow!("RSA signature failed"))?;
                Ok(signature)
            }
        }
    }
}

/// The keys that sign an RRset: those of its role, and for an algorithm that
/// only keys of the other role have, one of these. RFC 4035 §2.2 wants a
/// signature for each algorithm in the DNSKEY RRset.
fn covering_every_algorithm<'a, 'b>(
    role: &'b [SigningKey<'a>],
    other: &'b [SigningKey<'a>],
) -> Vec<&'b SigningKey<'a>> {
    let mut signers: Vec<_> = role.iter().collect();
    for key in other {
        if signers
            .iter()
            .all(|signer| signer.stored.algorithm != key.stored.algorithm)
        {
            signers.push(key);
        }
    }
    signers
}

/// On-disk key bundle for one authoritative zone origin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZoneKeyBundle {
    pub schema_version: u32,
    pub zone: String,
    pub keys: Vec<StoredDnssecKey>,
    /// The highest TTL in the zone.
    #[serde(default)]
    pub zone_ttl: TtlHistory,
    #[serde(default)]
    pub dnskey_ttl: TtlHistory,
}

impl ZoneKeyBundle {
    /// The algorithm for a new key of `role`: the one that the zone already
    /// uses. Another algorithm needs signatures with both over the whole zone
    /// (RFC 4035 §2.2), which only the algorithm rollover makes.
    pub(super) fn rollover_algorithm(
        &self,
        role: KeyRole,
        configured: SigningAlgorithm,
    ) -> SigningAlgorithm {
        let current = self
            .keys
            .iter()
            .find(|key| key.role == role && key.state == KeyState::Active)
            .map_or(configured, |key| key.algorithm);
        if current != configured {
            tracing::warn!(
                zone = %self.zone,
                ?current,
                ?configured,
                "The new DNSSEC key keeps the algorithm of the zone, not the configured one"
            );
        }
        current
    }
}

/// Exported Delegation Signer (DS) record ready for publication in a parent zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedDsRecord {
    pub zone: DnsName,
    pub key_tag: u16,
    pub algorithm: Algorithm,
    pub parent: ParentDs,
    pub digest_type: DigestType,
    pub digest: Vec<u8>,
}

impl ExportedDsRecord {
    pub fn digest_hex(&self) -> String {
        let mut out = String::with_capacity(self.digest.len() * 2);
        for b in &self.digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02X}");
        }
        out
    }

    #[allow(dead_code)]
    pub fn to_ds_data(&self) -> DsData {
        DsData {
            key_tag: self.key_tag,
            algorithm: self.algorithm,
            digest_type: self.digest_type,
            digest: self.digest.clone(),
        }
    }

    pub fn presentation(&self) -> String {
        let dt: u8 = match self.digest_type {
            DigestType::Sha1 => 1,
            DigestType::Sha256 => 2,
            DigestType::Sha384 => 4,
            DigestType::Unknown(v) => v,
        };
        format!(
            "{} IN DS {} {} {} {}",
            self.zone,
            self.key_tag,
            u8::from(self.algorithm),
            dt,
            self.digest_hex()
        )
    }
}

/// Policy driving online authoritative DNSSEC signing.
#[derive(Debug, Clone)]
pub struct SigningPolicy {
    pub key_directory: PathBuf,
    pub algorithm: SigningAlgorithm,
    pub denial: DenialMode,
    pub signature_validity_secs: u32,
    pub inception_offset_secs: u32,
    pub resign_before_expiry_secs: u32,
    pub dnskey_ttl: u32,
    /// Publish RFC 7344 / RFC 8078 `CDS` and `CDNSKEY` records signed by the KSK.
    pub publish_cds: bool,
    pub rollover: RolloverTiming,
    /// Lowercase canonical origins to sign. Empty means sign every authoritative zone.
    pub zones: HashSet<String>,
}

/// Thread-safe online DNSSEC signer + persistent key store (`0600` files).
pub struct OnlineDnssecSigner {
    policy: SigningPolicy,
    bundles: Mutex<HashMap<String, ZoneKeyBundle>>,
}

impl OnlineDnssecSigner {
    pub fn new(policy: SigningPolicy) -> anyhow::Result<Self> {
        ensure_secure_key_directory(&policy.key_directory)?;
        Ok(Self {
            policy,
            bundles: Mutex::new(HashMap::new()),
        })
    }

    pub fn policy(&self) -> &SigningPolicy {
        &self.policy
    }

    pub fn should_sign(&self, origin: &DnsName) -> bool {
        if self.policy.zones.is_empty() {
            return true;
        }
        let key = origin.to_dotted().to_ascii_lowercase();
        self.policy.zones.contains(&key)
    }

    fn bundle_path(&self, canonical_origin: &str) -> PathBuf {
        let name = canonical_origin.trim_end_matches('.');
        let file = |stem: &str| self.policy.key_directory.join(format!("{stem}.keys.json"));
        if name.is_empty() {
            return file("root");
        }
        let encoded = percent_encoding::utf8_percent_encode(name, KEY_FILE_ENCODE_SET).to_string();
        let path = file(&encoded);
        if encoded == name || path.exists() {
            return path;
        }
        // Earlier releases wrote `_` for such a character, so the zones `0/25`
        // and `0_25` shared one file. Keep it for the zone it belongs to: new
        // keys would break the DS record in the parent zone.
        let earlier = file(&name.replace(
            |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.',
            "_",
        ));
        if earlier.exists() && !belongs_to_another_zone(&earlier, canonical_origin) {
            return earlier;
        }
        path
    }

    fn ensure_zone_keys_locked(
        &self,
        cache: &mut HashMap<String, ZoneKeyBundle>,
        canonical: &str,
    ) -> anyhow::Result<ZoneKeyBundle> {
        if let Some(existing) = cache.get(canonical) {
            return Ok(existing.clone());
        }

        let path = self.bundle_path(canonical);
        if let Some(mut bundle) = read_secure_key_bundle(&path, canonical)? {
            // An earlier release did not store when a key was retired: count
            // from now, and store it so that a restart does not start again.
            let mut dated = false;
            for key in &mut bundle.keys {
                if key.state == KeyState::Retired && key.state_since_unix.is_none() {
                    key.state_since_unix = Some(current_unix_secs());
                    dated = true;
                }
            }
            if dated && let Err(error) = write_secure_key_bundle(&path, &bundle) {
                tracing::warn!(zone = %canonical, %error, "Failed to store when DNSSEC keys were retired");
            }
            cache.insert(canonical.to_string(), bundle.clone());
            return Ok(bundle);
        }

        let ksk = StoredDnssecKey::generate(KeyRole::Ksk, self.policy.algorithm)?;
        let zsk = StoredDnssecKey::generate(KeyRole::Zsk, self.policy.algorithm)?;
        let bundle = ZoneKeyBundle {
            schema_version: 1,
            zone: canonical.to_string(),
            keys: vec![ksk, zsk],
            zone_ttl: TtlHistory::default(),
            dnskey_ttl: TtlHistory::default(),
        };
        write_secure_key_bundle(&path, &bundle)?;
        tracing::info!(
            zone = %canonical,
            algorithm = ?self.policy.algorithm,
            ksk_tag = bundle.keys[0].key_tag,
            zsk_tag = bundle.keys[1].key_tag,
            "Generated persistent DNSSEC KSK/ZSK key pair"
        );
        cache.insert(canonical.to_string(), bundle.clone());
        Ok(bundle)
    }

    /// Load existing zone keys from `key_directory`, or generate a fresh KSK + ZSK
    /// pair and persist atomically with mode `0600`.
    pub fn ensure_zone_keys(&self, origin: &DnsName) -> anyhow::Result<ZoneKeyBundle> {
        let canonical = origin.to_dotted().to_ascii_lowercase();
        let mut cache = self.bundles.lock();
        self.ensure_zone_keys_locked(&mut cache, &canonical)
    }

    /// Note the TTLs of a zone that is about to be published: a rollover waits
    /// until the caches have dropped what they hold (RFC 6781 §4.1).
    pub fn record_zone_ttl(&self, zone: &Zone, now: u64) {
        let canonical = zone.origin.to_dotted().to_ascii_lowercase();
        let highest = zone
            .rrsets
            .values()
            .flat_map(|rrset| &rrset.records)
            .map(|record| record.ttl)
            .fold(zone.soa_ttl, u32::max);
        let mut cache = self.bundles.lock();
        let Ok(mut bundle) = self.ensure_zone_keys_locked(&mut cache, &canonical) else {
            return; // Signing the zone reports it.
        };
        let zone_changed = bundle.zone_ttl.record(highest, now);
        if zone_changed && highest > self.policy.resign_before_expiry_secs {
            tracing::warn!(
                zone = %canonical,
                ttl = highest,
                resign_before_expiry_secs = self.policy.resign_before_expiry_secs,
                "A TTL in the zone is longer than the time left on a signature when it is renewed: caches may drop records early (RFC 6781 section 4.4.2)"
            );
        }
        if bundle.dnskey_ttl.record(self.policy.dnskey_ttl, now) || zone_changed {
            if let Err(error) = write_secure_key_bundle(&self.bundle_path(&canonical), &bundle) {
                tracing::warn!(zone = %canonical, %error, "Failed to store the TTLs that DNSSEC key rollovers wait for");
            }
            cache.insert(canonical, bundle);
        }
    }

    /// Whether [`Self::rollover`] would take this step now.
    pub fn check_rollover(
        &self,
        origin: &DnsName,
        action: RolloverAction,
        now: u64,
        force: bool,
    ) -> anyhow::Result<Result<(), RolloverRefusal>> {
        Ok(self
            .ensure_zone_keys(origin)?
            .check(action, &self.policy.rollover, now, force))
    }

    /// Take one step of a key or algorithm rollover and store the keys. The
    /// caller signs the zone again. A refused step returns [`RolloverRefusal`].
    pub fn rollover(
        &self,
        origin: &DnsName,
        action: RolloverAction,
        now: u64,
        force: bool,
    ) -> anyhow::Result<RolloverOutcome> {
        let canonical = origin.to_dotted().to_ascii_lowercase();
        let timing = &self.policy.rollover;
        let mut cache = self.bundles.lock();
        let mut bundle = self.ensure_zone_keys_locked(&mut cache, &canonical)?;
        bundle.check(action, timing, now, force)?;
        bundle.dnskey_ttl.record(self.policy.dnskey_ttl, now);
        let outcome = bundle.apply(action, self.policy.algorithm, timing, now, force)?;
        write_secure_key_bundle(&self.bundle_path(&canonical), &bundle)?;
        tracing::info!(zone = %canonical, ?action, force, "DNSSEC rollover step taken");
        cache.insert(canonical, bundle);
        Ok(outcome)
    }

    /// The steps that the rollovers of a zone wait for.
    pub fn next_steps(&self, origin: &DnsName) -> anyhow::Result<Vec<NextStep>> {
        Ok(self
            .ensure_zone_keys(origin)?
            .next_steps(&self.policy.rollover))
    }

    /// Export SHA-256 (digest type 2) and SHA-384 (digest type 4) DS records for
    /// every active KSK of `origin`, and what the parent should do with each.
    pub fn export_ds_records(
        &self,
        origin: &DnsName,
        now: u64,
    ) -> anyhow::Result<Vec<ExportedDsRecord>> {
        let bundle = self.ensure_zone_keys(origin)?;
        let mut out = Vec::with_capacity(bundle.keys.len() * 2);
        for (key, parent) in bundle.parent_ds(&self.policy.rollover, now) {
            let dnskey = key.dnskey_data()?;
            let mut input = Vec::with_capacity(128);
            origin.encode_canonical(&mut input);
            input.extend_from_slice(&dnskey.to_rdata());

            out.push(ExportedDsRecord {
                zone: origin.clone(),
                key_tag: dnskey.key_tag(),
                algorithm: dnskey.algorithm,
                parent,
                digest_type: DigestType::Sha256,
                digest: Sha256::digest(&input).to_vec(),
            });
            out.push(ExportedDsRecord {
                zone: origin.clone(),
                key_tag: dnskey.key_tag(),
                algorithm: dnskey.algorithm,
                parent,
                digest_type: DigestType::Sha384,
                digest: Sha384::digest(&input).to_vec(),
            });
        }
        Ok(out)
    }

    /// Sign `zone` at the current wall-clock timestamp.
    pub fn sign_zone(&self, zone: &Zone) -> anyhow::Result<Zone> {
        self.sign_zone_at(zone, current_unix_secs() as u32)
    }

    /// Sign `zone` at explicit Unix timestamp `now_unix` (deterministic for tests).
    pub fn sign_zone_at(&self, zone: &Zone, now_unix: u32) -> anyhow::Result<Zone> {
        let bundle = self.ensure_zone_keys(&zone.origin)?;
        let load = |role, unpublished: bool| {
            bundle
                .keys
                .iter()
                .filter(move |key| {
                    key.role == role
                        && if unpublished {
                            !key.is_published()
                        } else {
                            key.state == KeyState::Active
                        }
                })
                .map(StoredDnssecKey::load)
                .collect::<anyhow::Result<Vec<_>>>()
        };
        let active_ksks = load(KeyRole::Ksk, false)?;
        let active_zsks = load(KeyRole::Zsk, false)?;
        // In an algorithm rollover the zone data has signatures of keys that
        // the DNSKEY RRset does not have yet, or any more.
        let mut unpublished = load(KeyRole::Zsk, true)?;
        unpublished.extend(load(KeyRole::Ksk, true)?);
        if active_ksks.is_empty() || active_zsks.is_empty() {
            anyhow::bail!(
                "zone '{}' must have at least one active KSK and one active ZSK",
                zone.origin
            );
        }

        let origin = zone.origin.clone();
        let inception = now_unix.saturating_sub(self.policy.inception_offset_secs);
        let expiration = now_unix.wrapping_add(self.policy.signature_validity_secs);
        // RFC 9077: NSEC/NSEC3 TTL is min(SOA TTL, SOA MINIMUM).
        let denial_ttl = zone.soa_ttl.min(zone.soa.minimum);

        // 1. Collect base (non-auto-DNSSEC) records from `zone`.
        let mut base_records: Vec<ResourceRecord> = Vec::new();
        for rrset in zone.rrsets.values() {
            if matches!(
                rrset.rtype,
                RecordType::SOA
                    | RecordType::DNSKEY
                    | RecordType::RRSIG
                    | RecordType::NSEC
                    | RecordType::NSEC3
            ) || rrset.rtype == NSEC3PARAM_TYPE
                || (matches!(rrset.rtype, CDS_TYPE | CDNSKEY_TYPE) && rrset.name == origin)
            {
                continue;
            }
            base_records.extend(rrset.records.iter().cloned());
        }

        // Data below a zone cut or a DNAME is never signed or included in
        // NSEC/NSEC3 chains (RFC 4035 §2.2, RFC 6672 §2.4).
        let is_occluded = |name: &DnsName| match zone.find_cut(name) {
            Some(ZoneCut::Delegation(ns)) => ns.name != *name,
            Some(ZoneCut::Dname(_)) => true,
            None => false,
        };
        let is_delegation_apex = |name: &DnsName| zone.is_delegation_point(name);

        // 2. Emit published DNSKEY records (Active + Published + Retired).
        let mut dnskey_records: Vec<ResourceRecord> = Vec::with_capacity(bundle.keys.len());
        for key in bundle.keys.iter().filter(|key| key.is_published()) {
            let dk = key.dnskey_data()?;
            dnskey_records.push(ResourceRecord {
                name: origin.clone(),
                rtype: RecordType::DNSKEY,
                rclass: zone.rclass,
                ttl: self.policy.dnskey_ttl,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::DNSKEY),
                    data: dk.to_rdata(),
                },
            });
        }

        // 2b. Emit RFC 7344 / RFC 8078 CDS (TYPE 59) and CDNSKEY (TYPE 60) for the KSKs
        //     whose DS records the parent should have now,
        //     or the RFC 8078 §4 delete signal when the zone data asks for it. Either
        //     stored record is enough: both types are published and match (RFC 7344 §4).
        let mut cds_cdnskey_records: Vec<ResourceRecord> = Vec::new();
        if let Some(ttl) = cds::delete_request_ttl(zone) {
            for (rtype, data) in [
                (CDS_TYPE, cds::CDS_DELETE),
                (CDNSKEY_TYPE, cds::CDNSKEY_DELETE),
            ] {
                cds_cdnskey_records.push(ResourceRecord {
                    name: origin.clone(),
                    rtype,
                    rclass: zone.rclass,
                    ttl,
                    rdata: RData::Raw {
                        type_code: u16::from(rtype),
                        data: data.to_vec(),
                    },
                });
            }
        } else if self.policy.publish_cds {
            for key in bundle.wanted_by_parent(&self.policy.rollover, u64::from(now_unix)) {
                let dk = key.dnskey_data()?;
                let dk_wire = dk.to_rdata();
                cds_cdnskey_records.push(ResourceRecord {
                    name: origin.clone(),
                    rtype: CDNSKEY_TYPE,
                    rclass: zone.rclass,
                    ttl: self.policy.dnskey_ttl,
                    rdata: RData::Raw {
                        type_code: u16::from(CDNSKEY_TYPE),
                        data: dk_wire.clone(),
                    },
                });
                let mut ds_input = Vec::with_capacity(128);
                origin.encode_canonical(&mut ds_input);
                ds_input.extend_from_slice(&dk_wire);
                for (dt_byte, digest) in [
                    (2u8, Sha256::digest(&ds_input).to_vec()),
                    (4u8, Sha384::digest(&ds_input).to_vec()),
                ] {
                    let mut cds_wire = Vec::with_capacity(4 + digest.len());
                    cds_wire.extend_from_slice(&key.key_tag.to_be_bytes());
                    cds_wire.push(u8::from(key.algorithm.dnssec_algorithm()));
                    cds_wire.push(dt_byte);
                    cds_wire.extend_from_slice(&digest);
                    cds_cdnskey_records.push(ResourceRecord {
                        name: origin.clone(),
                        rtype: CDS_TYPE,
                        rclass: zone.rclass,
                        ttl: self.policy.dnskey_ttl,
                        rdata: RData::Raw {
                            type_code: u16::from(CDS_TYPE),
                            data: cds_wire,
                        },
                    });
                }
            }
        }

        // 3. Emit NSEC3PARAM when using NSEC3 (RFC 5155 §4.1.2: flags=0, TTL=0).
        let mut nsec3param_records: Vec<ResourceRecord> = Vec::new();
        if let DenialMode::Nsec3 {
            ref salt,
            iterations,
            ..
        } = self.policy.denial
        {
            let mut rdata = Vec::with_capacity(5 + salt.len());
            rdata.push(1); // SHA-1
            rdata.push(0); // Flags MUST be 0 in NSEC3PARAM
            rdata.extend_from_slice(&iterations.to_be_bytes());
            rdata.push(salt.len() as u8);
            rdata.extend_from_slice(salt);
            nsec3param_records.push(ResourceRecord {
                name: origin.clone(),
                rtype: NSEC3PARAM_TYPE,
                rclass: zone.rclass,
                ttl: 0,
                rdata: RData::Raw {
                    type_code: u16::from(NSEC3PARAM_TYPE),
                    data: rdata,
                },
            });
        }

        // 4. Build authoritative owner -> type-set map (excluding occluded glue below cuts).
        let mut owner_types: BTreeMap<Vec<Vec<u8>>, (DnsName, BTreeSet<u16>)> = BTreeMap::new();
        // Always include zone apex with SOA.
        owner_types
            .entry(canonical_key(&origin))
            .or_insert_with(|| (origin.clone(), BTreeSet::new()))
            .1
            .insert(u16::from(RecordType::SOA));

        for rr in base_records
            .iter()
            .chain(dnskey_records.iter())
            .chain(cds_cdnskey_records.iter())
            .chain(nsec3param_records.iter())
        {
            if is_occluded(&rr.name) {
                continue;
            }
            if is_delegation_apex(&rr.name) && !matches!(rr.rtype, RecordType::NS | RecordType::DS)
            {
                // Non-NS/DS records at a delegation point are occluded glue.
                continue;
            }
            owner_types
                .entry(canonical_key(&rr.name))
                .or_insert_with(|| (rr.name.clone(), BTreeSet::new()))
                .1
                .insert(u16::from(rr.rtype));
        }

        // 5. Synthesize NSEC or NSEC3 denial chain.
        let rrsig_code = u16::from(RecordType::RRSIG);
        let ds_code = u16::from(RecordType::DS);
        let mut denial_records: Vec<ResourceRecord> = Vec::new();
        match &self.policy.denial {
            DenialMode::Nsec => {
                let owners: Vec<&(DnsName, BTreeSet<u16>)> = owner_types.values().collect();
                for (idx, (owner, types)) in owners.iter().enumerate() {
                    let next_owner = &owners[(idx + 1) % owners.len()].0;
                    let mut bitmap = types.clone();
                    bitmap.insert(u16::from(RecordType::NSEC));
                    // RRSIG is present at every authoritative owner (including signed delegations with DS).
                    bitmap.insert(rrsig_code);
                    let mut data = Vec::new();
                    next_owner.encode(&mut data);
                    data.extend_from_slice(&encode_type_bitmap(&bitmap));
                    denial_records.push(ResourceRecord {
                        name: owner.clone(),
                        rtype: RecordType::NSEC,
                        rclass: zone.rclass,
                        ttl: denial_ttl,
                        rdata: RData::Raw {
                            type_code: u16::from(RecordType::NSEC),
                            data,
                        },
                    });
                }
            }
            DenialMode::Nsec3 {
                salt,
                iterations,
                opt_out,
            } => {
                let mut hashed: BTreeMap<Vec<u8>, BTreeSet<u16>> = BTreeMap::new();
                for (owner, types) in owner_types.values() {
                    let is_unsigned_delegation =
                        is_delegation_apex(owner) && !types.contains(&ds_code);
                    if *opt_out && is_unsigned_delegation {
                        continue;
                    }
                    // Include every empty non-terminal ancestor between owner and origin (RFC 5155 §7.1).
                    let labels = owner.labels();
                    let origin_len = origin.labels().len();
                    if labels.len() >= origin_len {
                        for start in 0..=(labels.len() - origin_len) {
                            let ancestor = DnsName::from_labels(&labels[start..])
                                .map_err(|e| anyhow::anyhow!("ancestor name error: {e}"))?;
                            hashed
                                .entry(nsec3_hash(&ancestor, salt, *iterations))
                                .or_default();
                        }
                    }
                    let mut bitmap = types.clone();
                    if !is_unsigned_delegation {
                        bitmap.insert(rrsig_code);
                    }
                    hashed.insert(nsec3_hash(owner, salt, *iterations), bitmap);
                }

                let hashes: Vec<Vec<u8>> = hashed.keys().cloned().collect();
                for (idx, (hash, bitmap)) in hashed.iter().enumerate() {
                    let next_hash = &hashes[(idx + 1) % hashes.len()];
                    let mut data = Vec::with_capacity(6 + salt.len() + next_hash.len() + 32);
                    data.push(1); // SHA-1
                    data.push(u8::from(*opt_out));
                    data.extend_from_slice(&iterations.to_be_bytes());
                    data.push(salt.len() as u8);
                    data.extend_from_slice(salt);
                    data.push(next_hash.len() as u8);
                    data.extend_from_slice(next_hash);
                    data.extend_from_slice(&encode_type_bitmap(bitmap));

                    let hashed_owner_str = if origin.labels().is_empty() {
                        format!("{}.", base32hex_encode(hash))
                    } else {
                        format!("{}.{}", base32hex_encode(hash), origin)
                    };
                    let owner = DnsName::from_str(&hashed_owner_str)?;
                    denial_records.push(ResourceRecord {
                        name: owner,
                        rtype: RecordType::NSEC3,
                        rclass: zone.rclass,
                        ttl: denial_ttl,
                        rdata: RData::Raw {
                            type_code: u16::from(RecordType::NSEC3),
                            data,
                        },
                    });
                }
            }
        }

        // 6. Group signable RRsets (SOA + authoritative base + DNSKEY + NSEC3PARAM + NSEC/NSEC3).
        let soa_rr = ResourceRecord {
            name: origin.clone(),
            rtype: RecordType::SOA,
            rclass: zone.rclass,
            ttl: zone.soa_ttl,
            rdata: RData::SOA(zone.soa.clone()),
        };

        let mut rrsets_by_key: BTreeMap<(Vec<Vec<u8>>, u16), Vec<ResourceRecord>> = BTreeMap::new();
        for rr in base_records
            .iter()
            .chain(dnskey_records.iter())
            .chain(cds_cdnskey_records.iter())
            .chain(nsec3param_records.iter())
            .chain(denial_records.iter())
            .chain(std::iter::once(&soa_rr))
        {
            // The hashed owner of an NSEC3 record is below the apex, also when
            // the apex holds a DNAME (RFC 5155 §7.1).
            if rr.rtype != RecordType::NSEC3 && is_occluded(&rr.name) {
                continue;
            }
            if is_delegation_apex(&rr.name)
                && !matches!(rr.rtype, RecordType::DS | RecordType::NSEC)
            {
                // Delegation NS and glue are not authoritative data and MUST NOT be signed;
                // parent-authoritative DS and delegation-point NSEC MUST be signed (RFC 4035 §§2.2-2.3).
                continue;
            }
            rrsets_by_key
                .entry((canonical_key(&rr.name), u16::from(rr.rtype)))
                .or_default()
                .push(rr.clone());
        }

        // 7. Produce RRSIGs: Active KSKs sign DNSKEY, CDS, and CDNSKEY RRsets (RFC 7344 §4.1);
        //    Active ZSKs sign all other RRsets. Unpublished keys sign everything but the
        //    DNSKEY RRset (RFC 6781 §4.1.4).
        let ksk_signers = covering_every_algorithm(&active_ksks, &active_zsks);
        let zsk_signers = covering_every_algorithm(&active_zsks, &active_ksks);
        let mut rrsigs: Vec<ResourceRecord> = Vec::with_capacity(rrsets_by_key.len());
        for rrset in rrsets_by_key.values() {
            let is_ksk_signed_rrset = rrset[0].name == origin
                && (rrset[0].rtype == RecordType::DNSKEY
                    || rrset[0].rtype == CDS_TYPE
                    || rrset[0].rtype == CDNSKEY_TYPE);
            let signers = if is_ksk_signed_rrset {
                &ksk_signers
            } else {
                &zsk_signers
            };
            let unpublished = unpublished
                .iter()
                .filter(|_| rrset[0].rtype != RecordType::DNSKEY);
            for key in signers.iter().copied().chain(unpublished) {
                rrsigs.push(sign_rrset(&origin, rrset, key, inception, expiration)?);
            }
        }

        // 8. Assemble signed Zone snapshot and verify serving invariants.
        let mut signed = Zone::new(origin, zone.soa.clone(), zone.soa_ttl);
        signed.rclass = zone.rclass;
        signed.source_zone_id = zone.source_zone_id;
        signed.source_revision = zone.source_revision;
        for rr in base_records
            .into_iter()
            .chain(dnskey_records)
            .chain(cds_cdnskey_records)
            .chain(nsec3param_records)
            .chain(denial_records)
            .chain(rrsigs)
        {
            signed
                .add_record(rr)
                .map_err(|e| anyhow::anyhow!("failed to insert signed zone record: {e}"))?;
        }
        signed
            .validate_for_serving()
            .map_err(|e| anyhow::anyhow!("signed zone failed serving invariants: {e}"))?;
        Ok(signed)
    }

    /// Whether the signed `zone` offers the parent another KSK than it should
    /// by now: a rollover wait that ends changes the CDNSKEY RRset (RFC 7344).
    fn offers_another_ksk(&self, zone: &Zone, now_unix: u32) -> bool {
        if !self.policy.publish_cds || cds::delete_request_ttl(zone).is_some() {
            return false;
        }
        let Ok(bundle) = self.ensure_zone_keys(&zone.origin) else {
            return false;
        };
        let wanted: HashSet<Vec<u8>> = bundle
            .wanted_by_parent(&self.policy.rollover, u64::from(now_unix))
            .filter_map(|key| Some(key.dnskey_data().ok()?.to_rdata()))
            .collect();
        let offered: HashSet<Vec<u8>> = zone
            .lookup(&zone.origin, CDNSKEY_TYPE)
            .map(|rrset| &rrset.records)
            .into_iter()
            .flatten()
            .filter_map(|record| match &record.rdata {
                RData::Raw { data, .. } => Some(data.clone()),
                _ => None,
            })
            .collect();
        wanted != offered
    }

    /// Return `true` when `zone` has no RRSIGs, its earliest RRSIG expiration
    /// lies within `resign_before_expiry_secs` of `now_unix`, or its CDS and
    /// CDNSKEY records are out of date.
    pub fn needs_resign(&self, zone: &Zone, now_unix: u32) -> bool {
        if self.offers_another_ksk(zone, now_unix) {
            return true;
        }
        let mut earliest_expiry: Option<u32> = None;
        for rrset in zone.rrsets.values() {
            if rrset.rtype != RecordType::RRSIG {
                continue;
            }
            for rr in &rrset.records {
                if let RData::Raw { data, .. } = &rr.rdata
                    && let Some(sig) = RrsigData::from_rdata(data)
                {
                    earliest_expiry = Some(match earliest_expiry {
                        Some(cur) if cur.wrapping_sub(sig.sig_expiration) < 0x8000_0000 => {
                            sig.sig_expiration
                        }
                        Some(cur) => cur,
                        None => sig.sig_expiration,
                    });
                }
            }
        }
        let Some(expiry) = earliest_expiry else {
            return true;
        };
        let threshold = now_unix.wrapping_add(self.policy.resign_before_expiry_secs);
        // True if expiry <= threshold in RFC 1982 serial arithmetic.
        expiry == threshold || threshold.wrapping_sub(expiry) < 0x8000_0000
    }
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn canonical_key(owner: &DnsName) -> Vec<Vec<u8>> {
    owner
        .wire_labels()
        .iter()
        .rev()
        .map(|label| label.to_ascii_lowercase())
        .collect()
}

fn encode_type_bitmap(types: &BTreeSet<u16>) -> Vec<u8> {
    let mut windows: BTreeMap<u8, [u8; 32]> = BTreeMap::new();
    for &rtype in types {
        let bit = usize::from(rtype & 0xff);
        windows.entry((rtype >> 8) as u8).or_insert([0; 32])[bit / 8] |= 0x80 >> (bit % 8);
    }
    let mut bitmap = Vec::with_capacity(windows.len() * 6);
    for (window, octets) in windows {
        let len = octets.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        bitmap.push(window);
        bitmap.push(len as u8);
        bitmap.extend_from_slice(&octets[..len]);
    }
    bitmap
}

fn sign_rrset(
    signer_origin: &DnsName,
    rrset: &[ResourceRecord],
    key: &SigningKey<'_>,
    inception: u32,
    expiration: u32,
) -> anyhow::Result<ResourceRecord> {
    let first = &rrset[0];
    let mut signer_wire = Vec::new();
    signer_origin.encode_canonical(&mut signer_wire);

    let wildcard_offset = usize::from(first.name.labels().first().is_some_and(|l| l == "*"));
    let labels = (first.name.labels().len() - wildcard_offset) as u8;

    let mut rrsig = RrsigData {
        type_covered: u16::from(first.rtype),
        algorithm: key.stored.algorithm.dnssec_algorithm(),
        labels,
        original_ttl: first.ttl,
        sig_expiration: expiration,
        sig_inception: inception,
        key_tag: key.stored.key_tag,
        signer_name: signer_wire,
        signature: Vec::new(),
    };
    let signed_data = canonical_signed_data(first.rclass, rrset, &rrsig)
        .map_err(|e| anyhow::anyhow!("failed to build canonical RRSIG input: {e}"))?;
    rrsig.signature = key.sign_bytes(&signed_data)?;

    let mut rdata = Vec::with_capacity(18 + rrsig.signer_name.len() + rrsig.signature.len());
    rdata.extend_from_slice(&rrsig.type_covered.to_be_bytes());
    rdata.push(u8::from(rrsig.algorithm));
    rdata.push(rrsig.labels);
    rdata.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
    rdata.extend_from_slice(&rrsig.sig_expiration.to_be_bytes());
    rdata.extend_from_slice(&rrsig.sig_inception.to_be_bytes());
    rdata.extend_from_slice(&rrsig.key_tag.to_be_bytes());
    rdata.extend_from_slice(&rrsig.signer_name);
    rdata.extend_from_slice(&rrsig.signature);

    Ok(ResourceRecord {
        name: first.name.clone(),
        rtype: RecordType::RRSIG,
        rclass: first.rclass,
        ttl: first.ttl,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data: rdata,
        },
    })
}

const MAX_KEY_BUNDLE_BYTES: u64 = 1_048_576;

fn ensure_secure_key_directory(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| {
            anyhow::anyhow!("failed to create DNSSEC key dir {}: {e}", dir.display())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
                anyhow::anyhow!(
                    "failed to set 0700 permissions on DNSSEC key dir {}: {e}",
                    dir.display()
                )
            })?;
        }
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| anyhow::anyhow!("cannot stat DNSSEC key dir {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        anyhow::bail!(
            "DNSSEC key directory {} must be a real directory (not a symlink)",
            dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            anyhow::bail!(
                "DNSSEC key directory {} must be owned by effective UID {} (got UID {})",
                dir.display(),
                euid,
                meta.uid()
            );
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            anyhow::bail!(
                "DNSSEC key directory {} must not be group/world-writable (mode {:04o})",
                dir.display(),
                mode
            );
        }
    }
    Ok(())
}

/// TOCTOU-free key bundle loader: opens with `O_NOFOLLOW | O_CLOEXEC` and validates
/// file type, UID ownership, `0600` mode, and size cap on the open descriptor (`fstat`).
const KEY_ENCRYPTION_ENV_VAR: &str = "RDNS_DNSSEC_KEY_ENCRYPTION_KEY";
const ENCRYPTED_BUNDLE_FORMAT: &str = "rdns-encrypted-key-bundle-v1";
const ENCRYPTED_BUNDLE_ALG: &str = "aes-256-gcm";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedZoneKeyBundle {
    format: String,
    zone: String,
    alg: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

fn load_key_encryption_key() -> anyhow::Result<Option<Zeroizing<[u8; 32]>>> {
    let raw = match std::env::var(KEY_ENCRYPTION_ENV_VAR) {
        Ok(v) if !v.trim().is_empty() => Zeroizing::new(v),
        _ => return Ok(None),
    };
    parse_encryption_key_hex(raw.trim()).map(Some)
}

fn parse_encryption_key_hex(hex: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!(
            "{KEY_ENCRYPTION_ENV_VAR} must be exactly 64 hexadecimal characters (32 bytes)"
        );
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).expect("ascii hex");
        key[i] = u8::from_str_radix(pair, 16)
            .map_err(|_| anyhow::anyhow!("{KEY_ENCRYPTION_ENV_VAR} contains invalid hex"))?;
    }
    Ok(key)
}

fn bundle_aad(zone: &str) -> Vec<u8> {
    format!("{ENCRYPTED_BUNDLE_FORMAT}:{zone}").into_bytes()
}

fn encrypt_bundle_json(bundle: &ZoneKeyBundle, key: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
    let mut plaintext = Zeroizing::new(serde_json::to_vec_pretty(bundle)?);
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| anyhow::anyhow!("failed to generate CSPRNG AEAD nonce: {e}"))?;
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| anyhow::anyhow!("failed to initialize AES-256-GCM key"))?;
    let sealing_key = LessSafeKey::new(unbound);
    sealing_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(bundle_aad(&bundle.zone)),
            &mut *plaintext,
        )
        .map_err(|_| anyhow::anyhow!("failed to encrypt DNSSEC key bundle"))?;
    let envelope = EncryptedZoneKeyBundle {
        format: ENCRYPTED_BUNDLE_FORMAT.to_string(),
        zone: bundle.zone.clone(),
        alg: ENCRYPTED_BUNDLE_ALG.to_string(),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext_b64: BASE64_STANDARD.encode(plaintext.as_slice()),
    };
    Ok(serde_json::to_vec_pretty(&envelope)?)
}

fn decode_bundle_json(
    raw: &str,
    expected_zone: &str,
    key: Option<&[u8; 32]>,
    path: &Path,
) -> anyhow::Result<ZoneKeyBundle> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| anyhow::anyhow!("failed to parse DNSSEC key file {}: {e}", path.display()))?;
    if value.get("format").and_then(|v| v.as_str()) == Some(ENCRYPTED_BUNDLE_FORMAT) {
        let envelope: EncryptedZoneKeyBundle = serde_json::from_value(value).map_err(|e| {
            anyhow::anyhow!(
                "failed to parse encrypted DNSSEC key file {}: {e}",
                path.display()
            )
        })?;
        if envelope.alg != ENCRYPTED_BUNDLE_ALG {
            anyhow::bail!(
                "DNSSEC key file {} uses unsupported encryption algorithm '{}'",
                path.display(),
                envelope.alg
            );
        }
        if envelope.zone != expected_zone {
            anyhow::bail!(
                "DNSSEC key file {} zone mismatch: expected '{}', got '{}'",
                path.display(),
                expected_zone,
                envelope.zone
            );
        }
        let Some(key_bytes) = key else {
            anyhow::bail!(
                "DNSSEC key file {} is encrypted; set {KEY_ENCRYPTION_ENV_VAR}",
                path.display()
            );
        };
        let nonce_raw = BASE64_STANDARD
            .decode(envelope.nonce_b64.as_bytes())
            .map_err(|e| {
                anyhow::anyhow!(
                    "invalid nonce_b64 in encrypted DNSSEC key file {}: {e}",
                    path.display()
                )
            })?;
        let nonce_bytes: [u8; 12] = nonce_raw.try_into().map_err(|_| {
            anyhow::anyhow!(
                "encrypted DNSSEC key file {} has invalid nonce length (expected 12 bytes)",
                path.display()
            )
        })?;
        let mut ciphertext = Zeroizing::new(
            BASE64_STANDARD
                .decode(envelope.ciphertext_b64.as_bytes())
                .map_err(|e| {
                    anyhow::anyhow!(
                        "invalid ciphertext_b64 in encrypted DNSSEC key file {}: {e}",
                        path.display()
                    )
                })?,
        );
        let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| anyhow::anyhow!("failed to initialize AES-256-GCM key"))?;
        let opening_key = LessSafeKey::new(unbound);
        let plaintext = opening_key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(bundle_aad(expected_zone)),
                &mut ciphertext,
            )
            .map_err(|_| {
                anyhow::anyhow!(
                    "failed to decrypt DNSSEC key file {} (wrong {KEY_ENCRYPTION_ENV_VAR} or tampered ciphertext)",
                    path.display()
                )
            })?;
        return serde_json::from_slice(plaintext).map_err(|e| {
            anyhow::anyhow!(
                "failed to parse decrypted DNSSEC key file {}: {e}",
                path.display()
            )
        });
    }
    serde_json::from_value(value)
        .map_err(|e| anyhow::anyhow!("failed to parse DNSSEC key file {}: {e}", path.display()))
}

/// The characters of a zone name that are percent-encoded in its file name.
const KEY_FILE_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_');

/// Whether a key file names a zone other than `zone`. A file that cannot be
/// read is not taken for another zone's, so that reading it reports the error.
fn belongs_to_another_zone(path: &Path, zone: &str) -> bool {
    use std::io::Read;
    let mut raw = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_KEY_BUNDLE_BYTES).read_to_end(&mut raw))
        .ok()
        .and_then(|_| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|value| value.get("zone")?.as_str().map(|owner| owner != zone))
        .unwrap_or(false)
}

fn read_secure_key_bundle(
    path: &Path,
    expected_zone: &str,
) -> anyhow::Result<Option<ZoneKeyBundle>> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            anyhow::bail!(
                "failed to securely open DNSSEC key file {} (must be a regular non-symlink file): {e}",
                path.display()
            );
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("cannot fstat DNSSEC key file {}: {e}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("DNSSEC key file {} must be a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            anyhow::bail!(
                "DNSSEC key file {} must be owned by effective UID {} (got UID {})",
                path.display(),
                euid,
                meta.uid()
            );
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "DNSSEC key file {} must be owner-only (0600), got mode {:04o}",
                path.display(),
                mode
            );
        }
    }
    if meta.len() > MAX_KEY_BUNDLE_BYTES {
        anyhow::bail!(
            "DNSSEC key file {} exceeds maximum size ({} > {} bytes)",
            path.display(),
            meta.len(),
            MAX_KEY_BUNDLE_BYTES
        );
    }
    let mut raw = String::new();
    file.take(MAX_KEY_BUNDLE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| anyhow::anyhow!("failed to read DNSSEC key file {}: {e}", path.display()))?;
    if raw.len() as u64 > MAX_KEY_BUNDLE_BYTES {
        anyhow::bail!(
            "DNSSEC key file {} exceeds maximum size ({} bytes)",
            path.display(),
            MAX_KEY_BUNDLE_BYTES
        );
    }
    let encryption_key = load_key_encryption_key()?;
    let bundle = decode_bundle_json(&raw, expected_zone, encryption_key.as_deref(), path)?;
    if bundle.zone != expected_zone {
        anyhow::bail!(
            "DNSSEC key file {} zone mismatch: expected '{}', got '{}'",
            path.display(),
            expected_zone,
            bundle.zone
        );
    }
    Ok(Some(bundle))
}

fn write_secure_key_bundle(path: &Path, bundle: &ZoneKeyBundle) -> anyhow::Result<()> {
    use std::io::Write;
    let payload = match load_key_encryption_key()? {
        Some(key) => Zeroizing::new(encrypt_bundle_json(bundle, &key)?),
        None => Zeroizing::new(serde_json::to_vec_pretty(bundle)?),
    };
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|e| anyhow::anyhow!("failed to generate CSPRNG temp filename nonce: {e}"))?;
    let nonce_hex = u64::from_be_bytes(nonce);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid DNSSEC key path {}", path.display()))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("DNSSEC key path has no parent: {}", path.display()))?;
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{nonce_hex:016x}",
        std::process::id()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = opts.open(&tmp_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to exclusively create DNSSEC temp key file {}: {e}",
            tmp_path.display()
        )
    })?;
    if let Err(e) = file.write_all(&payload).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent).map_err(|e| {
            anyhow::anyhow!(
                "failed to open DNSSEC key directory {} for fsync: {e}",
                parent.display()
            )
        })?;
        dir.sync_all().map_err(|e| {
            anyhow::anyhow!(
                "failed to fsync DNSSEC key directory {}: {e}",
                parent.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::auth::engine::AuthResult;
    use crate::auth::{AuthEngine, ZoneCatalog, zone_parser};
    use crate::dnssec::chain::verify_rrset_with_trusted_keys;
    use crate::dnssec::denial::{DenialProof, prove_denial};
    use crate::protocol::record::RecordClass;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct TempKeyDir(pub(crate) PathBuf);
    impl TempKeyDir {
        pub(crate) fn new() -> Self {
            let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "rdns-dnssec-signer-test-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(dir)
        }
    }
    impl Drop for TempKeyDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn unsigned_sample_zone() -> Zone {
        let origin = DnsName::from_str("signed.test.").unwrap();
        zone_parser::parse_zone_str(
            "$ORIGIN signed.test.\n\
             @ 3600 IN SOA ns1.signed.test. hostmaster.signed.test. 2026041701 3600 900 604800 300\n\
             @ 3600 IN NS ns1.signed.test.\n\
             ns1 3600 IN A 198.51.100.1\n\
             www 300 IN A 198.51.100.10\n\
             *.wild 300 IN A 198.51.100.20\n\
             deep.ent 300 IN A 198.51.100.30\n\
             child 3600 IN NS ns1.child.signed.test.\n\
             ns1.child 3600 IN A 198.51.100.99\n",
            &origin,
        )
        .unwrap()
    }

    #[test]
    fn online_signer_output_validates_with_every_algorithm_and_denial_mode() {
        let now = 1_800_000_000u32;
        let origin = DnsName::from_str("signed.test.").unwrap();

        for (alg, denial) in [
            (SigningAlgorithm::Ed25519, DenialMode::Nsec),
            (SigningAlgorithm::RsaSha256, DenialMode::Nsec),
            (
                SigningAlgorithm::EcdsaP256Sha256,
                DenialMode::Nsec3 {
                    salt: Vec::new(),
                    iterations: 0,
                    opt_out: false,
                },
            ),
            (
                SigningAlgorithm::Ed25519,
                DenialMode::Nsec3 {
                    salt: vec![0xAB, 0xCD],
                    iterations: 1,
                    opt_out: true,
                },
            ),
        ] {
            let key_dir = TempKeyDir::new();
            let signer = Arc::new(
                OnlineDnssecSigner::new(SigningPolicy {
                    key_directory: key_dir.0.clone(),
                    algorithm: alg,
                    denial: denial.clone(),
                    signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
                    inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
                    resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
                    dnskey_ttl: DEFAULT_DNSKEY_TTL,
                    publish_cds: true,
                    rollover: RolloverTiming::default(),
                    zones: HashSet::new(),
                })
                .unwrap(),
            );

            // Export DS records and prove they match the generated KSK via DsData::matches_key.
            let ds_records = signer.export_ds_records(&origin, 0).unwrap();
            assert_eq!(ds_records.len(), 2); // SHA-256 + SHA-384
            let bundle = signer.ensure_zone_keys(&origin).unwrap();
            let ksk = bundle
                .keys
                .iter()
                .find(|k| k.role == KeyRole::Ksk)
                .unwrap()
                .dnskey_data()
                .unwrap();
            let zsk = bundle
                .keys
                .iter()
                .find(|k| k.role == KeyRole::Zsk)
                .unwrap()
                .dnskey_data()
                .unwrap();
            for ds in &ds_records {
                assert_eq!(ds.to_ds_data().matches_key(&origin, &ksk), Some(true));
                assert!(ds.presentation().contains("IN DS"));
            }

            // Sign zone and verify through live AuthEngine + production validator!
            let signed = signer.sign_zone_at(&unsigned_sample_zone(), now).unwrap();
            assert!(!signer.needs_resign(&signed, now));
            assert!(signer.needs_resign(
                &signed,
                now + DEFAULT_SIGNATURE_VALIDITY_SECS - DEFAULT_RESIGN_BEFORE_EXPIRY_SECS + 1
            ));

            let catalog = ZoneCatalog::new();
            catalog.insert(signed);
            let engine = AuthEngine::new(catalog);

            // 1. Positive A answer carries valid ZSK RRSIG.
            let AuthResult::Answer(a_resp) = engine.query(
                &DnsName::from_str("www.signed.test.").unwrap(),
                RecordType::A,
                RecordClass::IN,
                true,
            ) else {
                panic!("expected authoritative A answer");
            };
            let a_rrset: Vec<_> = a_resp
                .answers
                .iter()
                .filter(|r| r.rtype == RecordType::A)
                .cloned()
                .collect();
            let a_sigs: Vec<_> = a_resp
                .answers
                .iter()
                .filter(|r| r.rtype == RecordType::RRSIG)
                .cloned()
                .collect();
            assert_eq!(a_sigs.len(), 1);
            verify_rrset_with_trusted_keys(
                &origin,
                &a_rrset,
                &a_sigs,
                &[ksk.clone(), zsk.clone()],
                now,
            )
            .expect("A RRset RRSIG must verify");

            // 2. Apex DNSKEY answer carries valid KSK RRSIG.
            let AuthResult::Answer(dk_resp) =
                engine.query(&origin, RecordType::DNSKEY, RecordClass::IN, true)
            else {
                panic!("expected DNSKEY answer");
            };
            let dk_rrset: Vec<_> = dk_resp
                .answers
                .iter()
                .filter(|r| r.rtype == RecordType::DNSKEY)
                .cloned()
                .collect();
            let dk_sigs: Vec<_> = dk_resp
                .answers
                .iter()
                .filter(|r| r.rtype == RecordType::RRSIG)
                .cloned()
                .collect();
            assert_eq!(dk_rrset.len(), 2);
            assert_eq!(dk_sigs.len(), 1);
            verify_rrset_with_trusted_keys(
                &origin,
                &dk_rrset,
                &dk_sigs,
                std::slice::from_ref(&ksk),
                now,
            )
            .expect("DNSKEY RRset must verify with KSK");

            // 3. NXDOMAIN carries cryptographically valid NSEC/NSEC3 proof accepted by prove_denial!
            let missing = DnsName::from_str("missing.signed.test.").unwrap();
            let AuthResult::Answer(nxd_resp) =
                engine.query(&missing, RecordType::A, RecordClass::IN, true)
            else {
                panic!("expected NXDOMAIN");
            };
            assert_eq!(
                nxd_resp.header.rcode,
                crate::protocol::rcode::Rcode::NxDomain
            );
            let proof = prove_denial(&missing, RecordType::A, true, &nxd_resp.authority);
            assert!(
                matches!(proof, DenialProof::Proven | DenialProof::InsecureDelegation),
                "expected valid NXDOMAIN proof for {alg:?}/{denial:?}, got {proof:?}"
            );

            // 4. Delegation referral carries NS + glue without signing delegation NS.
            let AuthResult::Answer(ref_resp) = engine.query(
                &DnsName::from_str("app.child.signed.test.").unwrap(),
                RecordType::A,
                RecordClass::IN,
                true,
            ) else {
                panic!("expected referral");
            };
            assert!(!ref_resp.header.aa);
            assert!(ref_resp.authority.iter().any(|r| r.rtype == RecordType::NS));
            assert!(
                !ref_resp.authority.iter().any(|r| {
                    r.rtype == RecordType::RRSIG
                        && matches!(&r.rdata, RData::Raw { data, .. } if RrsigData::from_rdata(data).is_some_and(|s| s.type_covered == u16::from(RecordType::NS)))
                }),
                "delegation NS MUST NOT be signed"
            );
        }
    }

    /// RFC 6672 §2.4 and §5.2: names below a DNAME are not in the zone as
    /// DNSSEC sees it. They get no signature and no place in the denial chain.
    #[test]
    fn rfc6672_names_below_a_dname_are_not_signed_or_in_the_denial_chain() {
        let now = 1_800_000_000u32;
        let name = |text: &str| DnsName::from_str(text).unwrap();
        for denial in [
            DenialMode::Nsec,
            DenialMode::Nsec3 {
                salt: Vec::new(),
                iterations: 0,
                opt_out: false,
            },
        ] {
            for owner in ["deep.ent.signed.test.", "signed.test."] {
                let key_dir = TempKeyDir::new();
                let mut policy = policy(key_dir.0.clone(), SigningAlgorithm::Ed25519);
                policy.denial = denial.clone();
                let signer = OnlineDnssecSigner::new(policy).unwrap();
                let mut unsigned = unsigned_sample_zone();
                let mut target = Vec::new();
                name("new.example.").encode(&mut target);
                for (below, rtype, rdata) in [
                    (
                        "",
                        RecordType::DNAME,
                        RData::Raw {
                            type_code: 39,
                            data: target,
                        },
                    ),
                    (
                        "x.y.",
                        RecordType::A,
                        RData::A("192.0.2.1".parse().unwrap()),
                    ),
                    ("sub.", RecordType::NS, RData::NS(name("ns.example."))),
                ] {
                    unsigned
                        .add_record(ResourceRecord {
                            name: name(&format!("{below}{owner}")),
                            rtype,
                            rclass: RecordClass::IN,
                            ttl: 300,
                            rdata,
                        })
                        .unwrap();
                }
                let signed = signer.sign_zone_at(&unsigned, now).unwrap();
                let owner = name(owner);
                let hidden =
                    |candidate: &DnsName| *candidate != owner && candidate.is_subdomain_of(&owner);
                assert!(
                    signed
                        .lookup(&name(&format!("x.y.{owner}")), RecordType::A)
                        .is_some()
                );
                for rrset in signed.rrsets.values() {
                    for record in &rrset.records {
                        let RData::Raw { data, .. } = &record.rdata else {
                            continue;
                        };
                        let covers_nsec3 = RrsigData::from_rdata(data)
                            .is_some_and(|sig| sig.type_covered == u16::from(RecordType::NSEC3));
                        match record.rtype {
                            RecordType::NSEC => {
                                assert!(!hidden(&record.name), "{}", record.name);
                                let (next, _) = DnsName::decode(data, 0).unwrap();
                                assert!(!hidden(&next), "{} -> {next}", record.name);
                            }
                            RecordType::RRSIG if !covers_nsec3 => {
                                assert!(!hidden(&record.name), "{}", record.name);
                            }
                            _ => {}
                        }
                    }
                }
                let visible = if owner == signed.origin { 1 } else { 8 };
                if matches!(denial, DenialMode::Nsec3 { .. }) {
                    let nsec3 = || {
                        signed
                            .rrsets
                            .values()
                            .filter(|rrset| rrset.rtype == RecordType::NSEC3)
                    };
                    assert_eq!(nsec3().count(), visible);
                    assert!(
                        nsec3()
                            .all(|rrset| signed.lookup(&rrset.name, RecordType::RRSIG).is_some()),
                        "every NSEC3 record is signed"
                    );
                }
            }
        }
    }

    pub(crate) fn policy(key_directory: PathBuf, algorithm: SigningAlgorithm) -> SigningPolicy {
        SigningPolicy {
            key_directory,
            algorithm,
            denial: DenialMode::Nsec,
            signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
            inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
            resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
            dnskey_ttl: DEFAULT_DNSKEY_TTL,
            publish_cds: true,
            rollover: RolloverTiming::default(),
            zones: HashSet::new(),
        }
    }

    #[test]
    fn rfc5702_rsasha256_keys_have_2048_bits_and_survive_a_reload() {
        for name in ["rsa-sha256", "RSASHA256", "8"] {
            assert_eq!(
                SigningAlgorithm::parse(name),
                Some(SigningAlgorithm::RsaSha256)
            );
        }
        let key_dir = TempKeyDir::new();
        let policy = policy(key_dir.0.clone(), SigningAlgorithm::RsaSha256);
        let origin = DnsName::from_str("signed.test.").unwrap();
        let first = OnlineDnssecSigner::new(policy.clone()).unwrap();
        let tags = |signer: &OnlineDnssecSigner| -> Vec<u16> {
            let bundle = signer.ensure_zone_keys(&origin).unwrap();
            for key in &bundle.keys {
                let dnskey = key.dnskey_data().unwrap();
                assert_eq!(dnskey.algorithm, Algorithm::RsaSha256);
                // RFC 3110 §2: exponent 65537, then the modulus without zeros.
                assert_eq!(dnskey.public_key[..4], [3, 1, 0, 1]);
                assert_eq!(dnskey.public_key.len(), 4 + 256);
                assert!(dnskey.public_key[4] >= 0x80);
            }
            bundle.keys.iter().map(|key| key.key_tag).collect()
        };
        let before = tags(&first);
        assert_eq!(before, tags(&OnlineDnssecSigner::new(policy).unwrap()));
    }

    /// RFC 4035 §2.2: every RRset has a signature of each algorithm that is
    /// in the DNSKEY RRset.
    #[test]
    fn rfc4035_every_rrset_is_signed_with_each_algorithm_of_the_zone() {
        let origin = DnsName::from_str("signed.test.").unwrap();
        let key_dir = TempKeyDir::new();
        let ed25519 = policy(key_dir.0.clone(), SigningAlgorithm::Ed25519);
        let rsa = policy(key_dir.0.clone(), SigningAlgorithm::RsaSha256);
        OnlineDnssecSigner::new(ed25519)
            .unwrap()
            .ensure_zone_keys(&origin)
            .unwrap();

        // Another algorithm in the configuration does not mix the two.
        let signer = OnlineDnssecSigner::new(rsa).unwrap();
        let step = |action, force| {
            signer
                .rollover(&origin, action, current_unix_secs(), force)
                .unwrap()
        };
        step(RolloverAction::PrepublishZsk, false);
        let next = step(RolloverAction::StartKsk, false).new_key_tag.unwrap();
        let bundle = signer.ensure_zone_keys(&origin).unwrap();
        assert_eq!(bundle.keys.len(), 4);
        assert!(
            bundle
                .keys
                .iter()
                .all(|key| key.algorithm == SigningAlgorithm::Ed25519)
        );
        step(RolloverAction::FinishKsk { keep: next }, true);

        // A zone that an earlier release left with two algorithms.
        let mut mixed = signer.ensure_zone_keys(&origin).unwrap();
        mixed.keys.retain(|key| key.role == KeyRole::Zsk);
        mixed
            .keys
            .push(StoredDnssecKey::generate(KeyRole::Ksk, SigningAlgorithm::RsaSha256).unwrap());
        signer
            .bundles
            .lock()
            .insert("signed.test.".to_string(), mixed);
        let signed = signer
            .sign_zone_at(&unsigned_sample_zone(), 1_800_000_000)
            .unwrap();
        let mut algorithms: HashMap<(DnsName, u16), HashSet<u8>> = HashMap::new();
        for record in signed.rrsets.values().flat_map(|rrset| &rrset.records) {
            if let RData::Raw { data, .. } = &record.rdata
                && record.rtype == RecordType::RRSIG
            {
                let sig = RrsigData::from_rdata(data).unwrap();
                algorithms
                    .entry((record.name.clone(), sig.type_covered))
                    .or_default()
                    .insert(u8::from(sig.algorithm));
            }
        }
        assert!(algorithms.contains_key(&(origin, u16::from(RecordType::DNSKEY))));
        for (rrset, found) in algorithms {
            assert_eq!(found, HashSet::from([8, 15]), "{rrset:?}");
        }
    }

    #[test]
    fn rfc6781_zsk_prepublish_and_ksk_double_signature_rollovers_preserve_validation() {
        let now = 1_800_000_000u32;
        let origin = DnsName::from_str("signed.test.").unwrap();
        let key_dir = TempKeyDir::new();
        let signer = OnlineDnssecSigner::new(SigningPolicy {
            key_directory: key_dir.0.clone(),
            algorithm: SigningAlgorithm::Ed25519,
            denial: DenialMode::Nsec,
            signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
            inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
            resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
            dnskey_ttl: DEFAULT_DNSKEY_TTL,
            publish_cds: true,
            rollover: RolloverTiming::default(),
            zones: HashSet::new(),
        })
        .unwrap();

        let step = |action| {
            signer
                .rollover(&origin, action, u64::from(now), true)
                .unwrap()
        };
        let initial = signer.ensure_zone_keys(&origin).unwrap();
        let zsk1_tag = initial
            .keys
            .iter()
            .find(|k| k.role == KeyRole::Zsk)
            .unwrap()
            .key_tag;

        // ZSK pre-publish stage: 3 DNSKEYs published, still signed by ZSK1.
        let zsk2_tag = step(RolloverAction::PrepublishZsk).new_key_tag.unwrap();
        let zone_stage1 = signer.sign_zone_at(&unsigned_sample_zone(), now).unwrap();
        assert_eq!(
            zone_stage1
                .lookup(&origin, RecordType::DNSKEY)
                .unwrap()
                .records
                .len(),
            3
        );
        let a_sig1 = zone_stage1
            .lookup(
                &DnsName::from_str("www.signed.test.").unwrap(),
                RecordType::RRSIG,
            )
            .unwrap()
            .records[0]
            .clone();
        let RData::Raw { data, .. } = a_sig1.rdata else {
            panic!("raw rrsig")
        };
        assert_eq!(RrsigData::from_rdata(&data).unwrap().key_tag, zsk1_tag);

        // ZSK activation stage: ZSK2 signs, ZSK1 still published (Retired).
        step(RolloverAction::ActivateZsk);
        let zone_stage2 = signer.sign_zone_at(&zone_stage1, now).unwrap();
        let a_sig2 = zone_stage2
            .lookup(
                &DnsName::from_str("www.signed.test.").unwrap(),
                RecordType::RRSIG,
            )
            .unwrap()
            .records[0]
            .clone();
        let RData::Raw { data, .. } = a_sig2.rdata else {
            panic!("raw rrsig")
        };
        assert_eq!(RrsigData::from_rdata(&data).unwrap().key_tag, zsk2_tag);

        // Purge retired ZSK1 -> back to 2 DNSKEYs.
        assert_eq!(step(RolloverAction::PurgeRetired).purged, Some(1));

        // KSK double-signature rollover: 2 KSKs both sign DNSKEY RRset.
        let ksk2_tag = step(RolloverAction::StartKsk).new_key_tag.unwrap();
        let zone_ksk = signer.sign_zone_at(&zone_stage2, now).unwrap();
        let apex_sigs = zone_ksk.lookup(&origin, RecordType::RRSIG).unwrap();
        let dnskey_sig_count = apex_sigs
            .records
            .iter()
            .filter(|r| match &r.rdata {
                RData::Raw { data, .. } => RrsigData::from_rdata(data)
                    .is_some_and(|s| s.type_covered == u16::from(RecordType::DNSKEY)),
                _ => false,
            })
            .count();
        assert_eq!(dnskey_sig_count, 2);

        step(RolloverAction::FinishKsk { keep: ksk2_tag });
        let final_bundle = signer.ensure_zone_keys(&origin).unwrap();
        assert_eq!(final_bundle.keys.len(), 2);

        // Verify persisted key file has owner-only 0600 permissions and survives reload.
        let key_path = signer.bundle_path("signed.test.");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let reloaded_signer = OnlineDnssecSigner::new(signer.policy().clone()).unwrap();
        let reloaded_bundle = reloaded_signer.ensure_zone_keys(&origin).unwrap();
        assert_eq!(reloaded_bundle.keys.len(), 2);
        assert!(
            reloaded_bundle
                .keys
                .iter()
                .any(|k| k.role == KeyRole::Ksk && k.key_tag == ksk2_tag)
        );
    }

    #[test]
    fn catalog_check_signing_reports_a_zone_the_signer_cannot_sign() {
        let key_dir = TempKeyDir::new();
        let signer = Arc::new(
            OnlineDnssecSigner::new(SigningPolicy {
                key_directory: key_dir.0.clone(),
                algorithm: SigningAlgorithm::Ed25519,
                denial: DenialMode::Nsec,
                signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
                inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
                resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
                dnskey_ttl: DEFAULT_DNSKEY_TTL,
                publish_cds: false,
                rollover: RolloverTiming::default(),
                zones: HashSet::new(),
            })
            .unwrap(),
        );
        let zone = unsigned_sample_zone();
        let unsigned = ZoneCatalog::new();
        assert!(
            unsigned.check_signing(&zone).is_ok(),
            "without a signer there is nothing to fail"
        );
        let catalog = ZoneCatalog::new();
        catalog.set_signer(signer);
        // A key directory it cannot write: the zone's first keys cannot be stored.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_dir.0, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        assert!(catalog.check_signing(&zone).is_err());
        assert!(
            catalog.find_zone(&zone.origin).is_none(),
            "a dry run publishes nothing"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(catalog.check_signing(&zone).is_ok());
        assert!(catalog.find_zone(&zone.origin).is_none());
    }

    #[test]
    fn catalog_auto_signs_on_insert_and_refreshes_expiring_signatures() {
        let origin = DnsName::from_str("signed.test.").unwrap();
        let key_dir = TempKeyDir::new();
        let signer = Arc::new(
            OnlineDnssecSigner::new(SigningPolicy {
                key_directory: key_dir.0.clone(),
                algorithm: SigningAlgorithm::Ed25519,
                denial: DenialMode::Nsec3 {
                    salt: Vec::new(),
                    iterations: 0,
                    opt_out: false,
                },
                signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
                inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
                resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
                dnskey_ttl: DEFAULT_DNSKEY_TTL,
                publish_cds: true,
                rollover: RolloverTiming::default(),
                zones: HashSet::new(),
            })
            .unwrap(),
        );
        let catalog = ZoneCatalog::new();
        catalog.set_signer(signer.clone());
        catalog.insert(unsigned_sample_zone());

        let served = catalog.find_zone(&origin).unwrap();
        assert_eq!(served.soa.serial, 2026041701);
        assert!(served.lookup(&origin, RecordType::DNSKEY).is_some());
        assert!(served.lookup(&origin, RecordType::RRSIG).is_some());

        // Fast-forward clock into the resign window -> catalog re-signs and bumps SOA serial!
        let future = current_unix_secs() as u32 + DEFAULT_SIGNATURE_VALIDITY_SECS
            - DEFAULT_RESIGN_BEFORE_EXPIRY_SECS
            + 60;
        assert_eq!(catalog.resign_expiring_zones(future), 1);
        let refreshed = catalog.find_zone(&origin).unwrap();
        assert_eq!(refreshed.soa.serial, 2026041702);
        assert!(!signer.needs_resign(&refreshed, future));
    }

    #[test]
    fn sec_audit_f5_nsec_delegation_point_carries_valid_rrsig() {
        let key_dir = TempKeyDir::new();
        let signer = OnlineDnssecSigner::new(SigningPolicy {
            key_directory: key_dir.0.clone(),
            algorithm: SigningAlgorithm::Ed25519,
            denial: DenialMode::Nsec,
            signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
            inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
            resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
            dnskey_ttl: DEFAULT_DNSKEY_TTL,
            publish_cds: true,
            rollover: RolloverTiming::default(),
            zones: HashSet::new(),
        })
        .unwrap();

        let origin = DnsName::from_str("signed.test.").unwrap();
        let now = 1_776_000_000u32;
        let signed = signer.sign_zone_at(&unsigned_sample_zone(), now).unwrap();
        let bundle = signer.ensure_zone_keys(&origin).unwrap();
        let dnskeys: Vec<_> = bundle
            .keys
            .iter()
            .map(|k| k.dnskey_data().unwrap())
            .collect();

        let catalog = ZoneCatalog::new();
        catalog.insert(signed);
        let engine = AuthEngine::new(catalog);

        // 1. Unsigned delegation referral (app.child.signed.test. A, DO=1)
        // 2. Unsigned delegation DS NODATA (child.signed.test. DS, DO=1)
        // 3. NXDOMAIN covered by delegation NSEC (d.signed.test. A, DO=1)
        for (qname, qtype) in [
            ("app.child.signed.test.", RecordType::A),
            ("child.signed.test.", RecordType::DS),
            ("d.signed.test.", RecordType::A),
        ] {
            let AuthResult::Answer(msg) = engine.query(
                &DnsName::from_str(qname).unwrap(),
                qtype,
                RecordClass::IN,
                true,
            ) else {
                panic!("expected authoritative answer for {qname}");
            };
            let deleg_nsec: Vec<ResourceRecord> = msg
                .authority
                .iter()
                .filter(|r| {
                    r.rtype == RecordType::NSEC && r.name.to_dotted() == "child.signed.test."
                })
                .cloned()
                .collect();
            assert_eq!(
                deleg_nsec.len(),
                1,
                "expected delegation NSEC at child.signed.test. for {qname} {qtype:?}"
            );
            let deleg_rrsigs: Vec<ResourceRecord> = msg
                .authority
                .iter()
                .filter(|r| {
                    r.rtype == RecordType::RRSIG && r.name.to_dotted() == "child.signed.test."
                })
                .cloned()
                .collect();
            assert!(
                !deleg_rrsigs.is_empty(),
                "delegation NSEC at child.signed.test. MUST have a covering RRSIG(NSEC) for {qname} {qtype:?}"
            );
            verify_rrset_with_trusted_keys(&origin, &deleg_nsec, &deleg_rrsigs, &dnskeys, now)
                .expect("delegation NSEC RRSIG must cryptographically verify");
        }
    }

    #[cfg(unix)]
    #[test]
    fn sec_audit_f2_key_storage_refuses_symlinks_and_permissive_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let key_dir = TempKeyDir::new();
        let signer = OnlineDnssecSigner::new(SigningPolicy {
            key_directory: key_dir.0.clone(),
            algorithm: SigningAlgorithm::Ed25519,
            denial: DenialMode::Nsec3 {
                salt: Vec::new(),
                iterations: 0,
                opt_out: false,
            },
            signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
            inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
            resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
            dnskey_ttl: DEFAULT_DNSKEY_TTL,
            publish_cds: true,
            rollover: RolloverTiming::default(),
            zones: HashSet::new(),
        })
        .unwrap();

        // 1. Pre-placed symlink at target bundle path MUST be rejected (O_NOFOLLOW).
        let sentinel = key_dir.0.join("sentinel.txt");
        std::fs::write(&sentinel, b"untouched").unwrap();
        let symlink_bundle = key_dir.0.join("symlink.test.keys.json");
        symlink(&sentinel, &symlink_bundle).unwrap();
        let err = signer
            .ensure_zone_keys(&DnsName::from_str("symlink.test.").unwrap())
            .unwrap_err();
        assert!(
            err.to_string().contains("non-symlink") || err.to_string().contains("securely open"),
            "unexpected error for symlink bundle: {err}"
        );
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");

        // 2. Pre-placed permissive 0644 regular file MUST be rejected via fstat.
        let perm_bundle = key_dir.0.join("perm.test.keys.json");
        std::fs::write(&perm_bundle, b"{}").unwrap();
        std::fs::set_permissions(&perm_bundle, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            signer
                .ensure_zone_keys(&DnsName::from_str("perm.test.").unwrap())
                .is_err()
        );

        // 3. Freshly generated bundle is 0600 regular file with no leftover temp files.
        let origin = DnsName::from_str("fresh.test.").unwrap();
        let _ = signer.ensure_zone_keys(&origin).unwrap();
        let created = key_dir.0.join("fresh.test.keys.json");
        let mode = std::fs::symlink_metadata(&created)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// RFC 2181 §11: any label can name a zone. Its key file stays in the
    /// key directory and is its own, and a file with the earlier name is kept.
    #[test]
    fn key_files_of_zones_with_unusual_labels_are_distinct_and_stay_in_their_directory() {
        let key_dir = TempKeyDir::new();
        let signer = || {
            OnlineDnssecSigner::new(SigningPolicy {
                key_directory: key_dir.0.clone(),
                algorithm: SigningAlgorithm::Ed25519,
                denial: DenialMode::Nsec,
                signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
                inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
                resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
                dnskey_ttl: DEFAULT_DNSKEY_TTL,
                publish_cds: false,
                rollover: RolloverTiming::default(),
                zones: HashSet::new(),
            })
            .unwrap()
        };
        let keys = |zone: &str| {
            let bundle = signer().ensure_zone_keys(&DnsName::from_str(zone).unwrap());
            bundle.unwrap().keys[0].key_tag
        };
        let zones = [
            ("0/25.test.", "0%2F25.test.keys.json"),
            ("0_25.test.", "0_25.test.keys.json"),
            (r"\.\./x.test.", "%5C046%5C046%2Fx.test.keys.json"),
            (r"\000.test.", "%5C000.test.keys.json"),
        ];
        let tags = zones.map(|(zone, _)| keys(zone));
        let mut files: Vec<_> = std::fs::read_dir(&key_dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        let mut expected = zones.map(|(_, file)| file);
        expected.sort_unstable();
        assert_eq!(files, expected);
        assert_eq!(zones.map(|(zone, _)| keys(zone)), tags);

        // The file name of earlier releases, while no other zone owns it.
        let earlier = key_dir.0.join("1_25.test.keys.json");
        let tag = keys("1/25.test.");
        std::fs::rename(key_dir.0.join("1%2F25.test.keys.json"), &earlier).unwrap();
        assert_eq!(keys("1/25.test."), tag);
        assert!(!key_dir.0.join("1%2F25.test.keys.json").exists());
    }

    #[test]
    fn rfc7344_synthesizes_ksk_signed_cds_and_cdnskey_and_respects_publish_cds_flag() {
        let origin = DnsName::from_str("signed.test.").unwrap();
        let now = 1_776_000_000u32;

        // 1. Default publish_cds = true emits CDNSKEY (TYPE 60) and SHA-256/SHA-384 CDS (TYPE 59),
        //    both signed by the active KSK and cryptographically verifiable.
        let key_dir = TempKeyDir::new();
        let signer = OnlineDnssecSigner::new(SigningPolicy {
            key_directory: key_dir.0.clone(),
            algorithm: SigningAlgorithm::Ed25519,
            denial: DenialMode::Nsec,
            signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
            inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
            resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
            dnskey_ttl: DEFAULT_DNSKEY_TTL,
            publish_cds: true,
            rollover: RolloverTiming::default(),
            zones: HashSet::new(),
        })
        .unwrap();

        let signed = signer.sign_zone_at(&unsigned_sample_zone(), now).unwrap();
        let bundle = signer.ensure_zone_keys(&origin).unwrap();
        let ksks: Vec<_> = bundle
            .keys
            .iter()
            .filter(|k| k.role == KeyRole::Ksk)
            .map(|k| k.dnskey_data().unwrap())
            .collect();
        assert_eq!(ksks.len(), 1);

        let cds_rrset = signed
            .lookup(&origin, CDS_TYPE)
            .expect("CDS RRset should be synthesized at apex");
        assert_eq!(cds_rrset.records.len(), 2, "expected SHA-256 + SHA-384 CDS");
        let cdnskey_rrset = signed
            .lookup(&origin, CDNSKEY_TYPE)
            .expect("CDNSKEY RRset should be synthesized at apex");
        assert_eq!(
            cdnskey_rrset.records.len(),
            1,
            "expected 1 active KSK CDNSKEY"
        );

        let apex_sigs = signed
            .lookup(&origin, RecordType::RRSIG)
            .expect("apex RRSIGs must exist");
        let cds_sigs: Vec<ResourceRecord> = apex_sigs
            .records
            .iter()
            .filter(|r| match &r.rdata {
                RData::Raw { data, .. } => RrsigData::from_rdata(data)
                    .is_some_and(|s| s.type_covered == u16::from(CDS_TYPE)),
                _ => false,
            })
            .cloned()
            .collect();
        let cdnskey_sigs: Vec<ResourceRecord> = apex_sigs
            .records
            .iter()
            .filter(|r| match &r.rdata {
                RData::Raw { data, .. } => RrsigData::from_rdata(data)
                    .is_some_and(|s| s.type_covered == u16::from(CDNSKEY_TYPE)),
                _ => false,
            })
            .cloned()
            .collect();
        assert_eq!(cds_sigs.len(), 1);
        assert_eq!(cdnskey_sigs.len(), 1);

        verify_rrset_with_trusted_keys(&origin, &cds_rrset.records, &cds_sigs, &ksks, now)
            .expect("CDS RRset must verify against KSK");
        verify_rrset_with_trusted_keys(&origin, &cdnskey_rrset.records, &cdnskey_sigs, &ksks, now)
            .expect("CDNSKEY RRset must verify against KSK");

        // 2. publish_cds = false omits both CDS and CDNSKEY even on re-sign of an already-signed zone.
        let disabled_signer = OnlineDnssecSigner::new(SigningPolicy {
            key_directory: key_dir.0.clone(),
            algorithm: SigningAlgorithm::Ed25519,
            denial: DenialMode::Nsec,
            signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
            inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
            resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
            dnskey_ttl: DEFAULT_DNSKEY_TTL,
            publish_cds: false,
            rollover: RolloverTiming::default(),
            zones: HashSet::new(),
        })
        .unwrap();
        let resigned = disabled_signer.sign_zone_at(&signed, now + 60).unwrap();
        assert!(resigned.lookup(&origin, CDS_TYPE).is_none());
        assert!(resigned.lookup(&origin, CDNSKEY_TYPE).is_none());
    }

    /// RFC 8078 §4: a stored delete signal replaces the synthesized records in
    /// both types, survives a re-sign of the signed snapshot, and ends when
    /// the zone data no longer has it.
    #[test]
    fn a_stored_delete_signal_is_published_signed_in_both_types() {
        let origin = DnsName::from_str("signed.test.").unwrap();
        let now = 1_776_000_000u32;
        for publish_cds in [true, false] {
            let key_dir = TempKeyDir::new();
            let signer = OnlineDnssecSigner::new(SigningPolicy {
                key_directory: key_dir.0.clone(),
                algorithm: SigningAlgorithm::Ed25519,
                denial: DenialMode::Nsec,
                signature_validity_secs: DEFAULT_SIGNATURE_VALIDITY_SECS,
                inception_offset_secs: DEFAULT_INCEPTION_OFFSET_SECS,
                resign_before_expiry_secs: DEFAULT_RESIGN_BEFORE_EXPIRY_SECS,
                dnskey_ttl: DEFAULT_DNSKEY_TTL,
                publish_cds,
                rollover: RolloverTiming::default(),
                zones: HashSet::new(),
            })
            .unwrap();
            let record = |owner: &str, rtype: RecordType, data: &[u8]| ResourceRecord {
                name: DnsName::from_str(owner).unwrap(),
                rtype,
                rclass: RecordClass::IN,
                ttl: 120,
                rdata: RData::Raw {
                    type_code: u16::from(rtype),
                    data: data.to_vec(),
                },
            };
            let bootstrap = "_dsboot.other.test._signal.ns1.signed.test.";
            let mut zone = unsigned_sample_zone();
            zone.add_record(record("signed.test.", CDS_TYPE, &cds::CDS_DELETE))
                .unwrap();
            // An RFC 9615 record for another zone is ordinary data.
            zone.add_record(record(bootstrap, CDS_TYPE, &[0, 1, 15, 2, 7]))
                .unwrap();

            let ksks: Vec<_> = signer
                .ensure_zone_keys(&origin)
                .unwrap()
                .keys
                .iter()
                .filter(|key| key.role == KeyRole::Ksk)
                .map(|key| key.dnskey_data().unwrap())
                .collect();
            let first = signer.sign_zone_at(&zone, now).unwrap();
            let again = signer.sign_zone_at(&first, now + 60).unwrap();
            for signed in [&first, &again] {
                for (rtype, wire) in [
                    (CDS_TYPE, cds::CDS_DELETE),
                    (CDNSKEY_TYPE, cds::CDNSKEY_DELETE),
                ] {
                    let rrset = signed.lookup(&origin, rtype).unwrap();
                    assert_eq!(rrset.records, vec![record("signed.test.", rtype, &wire)]);
                    let signatures: Vec<ResourceRecord> = signed
                        .lookup(&origin, RecordType::RRSIG)
                        .unwrap()
                        .records
                        .iter()
                        .filter(|rr| match &rr.rdata {
                            RData::Raw { data, .. } => RrsigData::from_rdata(data)
                                .is_some_and(|sig| sig.type_covered == u16::from(rtype)),
                            _ => false,
                        })
                        .cloned()
                        .collect();
                    verify_rrset_with_trusted_keys(
                        &origin,
                        &rrset.records,
                        &signatures,
                        &ksks,
                        now + 60,
                    )
                    .unwrap();
                }
                let bootstrap = DnsName::from_str(bootstrap).unwrap();
                assert!(signed.lookup(&bootstrap, CDS_TYPE).is_some());
                assert!(signed.lookup(&bootstrap, RecordType::RRSIG).is_some());
            }

            let withdrawn = signer.sign_zone_at(&unsigned_sample_zone(), now).unwrap();
            assert_eq!(
                withdrawn
                    .lookup(&origin, CDS_TYPE)
                    .map_or(0, |rrset| rrset.records.len()),
                if publish_cds { 2 } else { 0 }
            );
        }
    }

    #[test]
    fn key_bundle_envelope_encryption_roundtrips_and_fails_closed() {
        let key_hex = "a".repeat(64);
        let wrong_hex = "b".repeat(64);
        let key = parse_encryption_key_hex(&key_hex).unwrap();
        let wrong_key = parse_encryption_key_hex(&wrong_hex).unwrap();
        assert!(parse_encryption_key_hex("deadbeef").is_err());

        let zsk = StoredDnssecKey::generate(KeyRole::Zsk, SigningAlgorithm::Ed25519).unwrap();
        let pkcs8_plain = zsk.pkcs8_b64.clone();
        let bundle = ZoneKeyBundle {
            schema_version: 1,
            zone: "example.com.".to_string(),
            keys: vec![zsk],
            zone_ttl: TtlHistory::default(),
            dnskey_ttl: TtlHistory::default(),
        };
        let path = Path::new("example.com.keys.json");

        let encrypted = String::from_utf8(encrypt_bundle_json(&bundle, &key).unwrap()).unwrap();
        assert!(encrypted.contains(ENCRYPTED_BUNDLE_FORMAT));
        assert!(
            !encrypted.contains(&pkcs8_plain),
            "plaintext PKCS#8 must not appear in encrypted bundle"
        );

        let decoded = decode_bundle_json(&encrypted, "example.com.", Some(&key), path).unwrap();
        assert_eq!(decoded.zone, "example.com.");
        assert_eq!(decoded.keys.len(), 1);
        assert_eq!(decoded.keys[0].pkcs8_b64, pkcs8_plain);

        assert!(
            decode_bundle_json(&encrypted, "example.com.", None, path).is_err(),
            "encrypted bundle without key must fail closed"
        );
        assert!(
            decode_bundle_json(&encrypted, "example.com.", Some(&wrong_key), path).is_err(),
            "wrong key must fail closed"
        );
        assert!(
            decode_bundle_json(&encrypted, "other.example.", Some(&key), path).is_err(),
            "zone AAD mismatch must fail closed"
        );

        let mut tampered_val: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        let ct = tampered_val["ciphertext_b64"].as_str().unwrap();
        let mut ct_bytes = BASE64_STANDARD.decode(ct).unwrap();
        ct_bytes[0] ^= 0xff;
        tampered_val["ciphertext_b64"] =
            serde_json::Value::String(BASE64_STANDARD.encode(ct_bytes));
        let tampered = serde_json::to_string(&tampered_val).unwrap();
        assert!(
            decode_bundle_json(&tampered, "example.com.", Some(&key), path).is_err(),
            "tampered ciphertext must fail closed"
        );

        let legacy = serde_json::to_string_pretty(&bundle).unwrap();
        let legacy_with_key =
            decode_bundle_json(&legacy, "example.com.", Some(&key), path).unwrap();
        assert_eq!(legacy_with_key.keys[0].pkcs8_b64, pkcs8_plain);
    }
}
