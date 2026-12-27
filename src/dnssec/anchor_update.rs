//! RFC 5011 trust-anchor rollover state of one trust point.
//!
//! The state machine accepts only DNSKEY RRsets that the caller has already
//! authenticated through the current trust anchors of the zone. Revocation inputs
//! must have passed [`crate::dnssec::rrsig::verify_revocation_rrset`].

use super::algorithms::{DNSKEY_FLAG_REVOKE, DnskeyData};
use super::trust_anchor::TrustAnchor;
use crate::protocol::name::DnsName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex;

const STATE_VERSION: u8 = 1;
const ADD_HOLD_DOWN_SECS: u64 = 30 * 24 * 60 * 60;
const REMOVE_HOLD_DOWN_SECS: u64 = 30 * 24 * 60 * 60;
const MIN_MANAGED_SEP_KEYS: usize = 5;
const MAX_TRACKED_KEYS: usize = 64;
const _: () = assert!(MAX_TRACKED_KEYS >= MIN_MANAGED_SEP_KEYS);
const MAX_STATE_FILE_BYTES: u64 = 8 * 1024 * 1024;
static STATE_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorKeyStatus {
    AddPending,
    Valid,
    Missing,
    Revoked,
    Removed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManagedKey {
    /// Canonical DNSKEY RDATA with REVOKE cleared, used as stable identity.
    identity_rdata: Vec<u8>,
    status: AnchorKeyStatus,
    first_seen: u64,
    last_seen: u64,
    observations: u32,
    add_hold_down_secs: u64,
    authorizers: Vec<Vec<u8>>,
    revoked_missing_since: Option<u64>,
}

/// Serializable state of an RFC 5011 trust point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustAnchorUpdateState {
    version: u8,
    /// The zone of the trust point: a DS digest covers its name. Each zone
    /// has a file of its own, whose name says which.
    #[serde(skip, default = "DnsName::root")]
    zone: DnsName,
    keys: BTreeMap<String, ManagedKey>,
}

impl Default for TrustAnchorUpdateState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            zone: DnsName::root(),
            keys: BTreeMap::new(),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AnchorUpdateError {
    #[error("unsupported trust-anchor state version")]
    UnsupportedVersion,
    #[error("DNSKEY observation exceeds the supported key bound")]
    TooManyKeys,
    #[error("DNSKEY observation contains an invalid zone key")]
    InvalidKey,
    #[error("a validating key was not in the authenticated DNSKEY RRset")]
    InvalidAuthorizer,
    #[error("a revocation was not self-authenticated or was absent from the RRset")]
    InvalidRevocation,
    #[error("no trusted signer is available for a new SEP key")]
    MissingAuthorizers,
    #[error("serialized trust-anchor state is invalid")]
    InvalidState,
    #[error("trust-anchor state storage failed: {0}")]
    StateStore(String),
}

impl TrustAnchorUpdateState {
    /// Decode persisted state. Invalid or unknown state fails closed; callers
    /// must not silently replace it with packaged anchors.
    pub fn decode(bytes: &[u8]) -> Result<Self, AnchorUpdateError> {
        let state: Self =
            serde_json::from_slice(bytes).map_err(|_| AnchorUpdateError::InvalidState)?;
        if state.version != STATE_VERSION {
            return Err(AnchorUpdateError::UnsupportedVersion);
        }
        if state.keys.len() > MAX_TRACKED_KEYS {
            return Err(AnchorUpdateError::TooManyKeys);
        }
        for (key, entry) in &state.keys {
            let Some(identity) = DnskeyData::from_rdata(&entry.identity_rdata) else {
                return Err(AnchorUpdateError::InvalidState);
            };
            if key != &key_id(&entry.identity_rdata).ok_or(AnchorUpdateError::InvalidState)?
                || !identity.is_zone_key()
                || identity.is_revoked()
                || entry.authorizers.len() > MAX_TRACKED_KEYS
                || entry.authorizers.iter().any(|wire| {
                    DnskeyData::from_rdata(wire).is_none_or(|authorizer| {
                        authorizer.is_revoked() || !authorizer.is_zone_key()
                    })
                })
            {
                return Err(AnchorUpdateError::InvalidState);
            }
        }
        Ok(state)
    }

    pub fn encode(&self) -> Result<Vec<u8>, AnchorUpdateError> {
        if self.version != STATE_VERSION || self.keys.len() > MAX_TRACKED_KEYS {
            return Err(AnchorUpdateError::InvalidState);
        }
        serde_json::to_vec(self).map_err(|_| AnchorUpdateError::InvalidState)
    }

    /// Process one fully authenticated root DNSKEY RRset.
    ///
    /// `validating_keys` must be the set of current trust-anchor DNSKEYs whose
    /// RRSIGs were independently verified. `verified_revocations` must contain
    /// only keys that passed the RFC 5011 self-signature check.
    pub fn observe_validated_root_rrset(
        &mut self,
        now: u64,
        original_ttl: u32,
        keys: &[DnskeyData],
        validating_keys: &[DnskeyData],
        verified_revocations: &[DnskeyData],
        packaged_anchors: &[TrustAnchor],
    ) -> Result<(), AnchorUpdateError> {
        let mut candidate = self.clone();
        candidate.observe_validated_root_rrset_inner(
            now,
            original_ttl,
            keys,
            validating_keys,
            verified_revocations,
            packaged_anchors,
        )?;
        *self = candidate;
        Ok(())
    }

    fn observe_validated_root_rrset_inner(
        &mut self,
        now: u64,
        original_ttl: u32,
        keys: &[DnskeyData],
        validating_keys: &[DnskeyData],
        verified_revocations: &[DnskeyData],
        packaged_anchors: &[TrustAnchor],
    ) -> Result<(), AnchorUpdateError> {
        if self.version != STATE_VERSION {
            return Err(AnchorUpdateError::UnsupportedVersion);
        }
        if keys.len() > MAX_TRACKED_KEYS || self.keys.len() > MAX_TRACKED_KEYS {
            return Err(AnchorUpdateError::TooManyKeys);
        }

        let mut observed = BTreeMap::new();
        for key in keys {
            if key.protocol != 3 || !key.is_zone_key() || key.public_key.is_empty() {
                return Err(AnchorUpdateError::InvalidKey);
            }
            let id = key_id(&key.to_rdata()).ok_or(AnchorUpdateError::InvalidKey)?;
            // Of a key that is there with and without REVOKE, the revoked
            // form counts.
            let seen = observed.entry(id).or_insert(key);
            if key.is_revoked() {
                *seen = key;
            }
        }

        let observed_rdata: HashSet<Vec<u8>> = keys.iter().map(DnskeyData::to_rdata).collect();
        if validating_keys.is_empty()
            || validating_keys.iter().any(|key| {
                key.is_revoked()
                    || !observed_rdata.contains(&key.to_rdata())
                    || (!packaged_anchors
                        .iter()
                        .any(|anchor| anchor.matches_key_of(&self.zone, key))
                        && self
                            .keys
                            .get(&key_id(&key.to_rdata()).unwrap_or_default())
                            .is_none_or(|entry| {
                                !matches!(
                                    entry.status,
                                    AnchorKeyStatus::Valid | AnchorKeyStatus::Missing
                                )
                            }))
            })
        {
            return Err(AnchorUpdateError::InvalidAuthorizer);
        }
        if verified_revocations
            .iter()
            .any(|key| !key.is_revoked() || !observed_rdata.contains(&key.to_rdata()))
        {
            return Err(AnchorUpdateError::InvalidRevocation);
        }

        // Bootstrap packaged trust anchors from the first authenticated root
        // DNSKEY set, including a valid self-revocation observed on first use.
        for key in keys {
            let mut unrevoked = key.clone();
            unrevoked.flags &= !DNSKEY_FLAG_REVOKE;
            let is_packaged = packaged_anchors
                .iter()
                .any(|anchor| anchor.matches_key_of(&self.zone, &unrevoked));
            if !is_packaged {
                continue;
            }
            let identity_rdata = unrevoked.to_rdata();
            let id = key_id(&identity_rdata).ok_or(AnchorUpdateError::InvalidKey)?;
            let initial_status = if verified_revocations
                .iter()
                .any(|revoked| key_id(&revoked.to_rdata()).as_deref() == Some(id.as_str()))
            {
                AnchorKeyStatus::Revoked
            } else {
                AnchorKeyStatus::Valid
            };
            self.keys.entry(id).or_insert_with(|| ManagedKey {
                identity_rdata,
                status: initial_status,
                first_seen: now,
                last_seen: now,
                observations: 1,
                add_hold_down_secs: 0,
                authorizers: Vec::new(),
                revoked_missing_since: None,
            });
        }

        // A self-authenticated revocation is immediate and permanent.
        for revoked in verified_revocations {
            let identity_rdata =
                normalized_rdata(revoked).ok_or(AnchorUpdateError::InvalidRevocation)?;
            let id = key_id(&identity_rdata).ok_or(AnchorUpdateError::InvalidRevocation)?;
            if let Some(entry) = self.keys.get_mut(&id)
                && matches!(
                    entry.status,
                    AnchorKeyStatus::Valid | AnchorKeyStatus::Missing
                )
            {
                entry.status = AnchorKeyStatus::Revoked;
                entry.revoked_missing_since = None;
            }
        }

        let active_ids: HashSet<String> = self
            .keys
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    entry.status,
                    AnchorKeyStatus::Valid | AnchorKeyStatus::Missing
                )
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut remove_pending = Vec::new();
        for (id, entry) in &mut self.keys {
            let present = observed.contains_key(id);
            let present_unrevoked = observed.get(id).is_some_and(|key| !key.is_revoked());
            match entry.status {
                AnchorKeyStatus::AddPending => {
                    let all_authorizers_revoked = !entry.authorizers.is_empty()
                        && entry.authorizers.iter().all(|wire| {
                            key_id(wire).is_some_and(|authorizer| !active_ids.contains(&authorizer))
                        });
                    if !present_unrevoked || all_authorizers_revoked {
                        remove_pending.push(id.clone());
                        continue;
                    }
                    entry.observations = entry.observations.saturating_add(1);
                    entry.last_seen = now;
                    if now.saturating_sub(entry.first_seen) >= entry.add_hold_down_secs
                        && entry.observations >= 2
                    {
                        entry.status = AnchorKeyStatus::Valid;
                    }
                }
                AnchorKeyStatus::Valid => {
                    if !present {
                        entry.status = AnchorKeyStatus::Missing;
                    } else {
                        entry.last_seen = now;
                    }
                }
                AnchorKeyStatus::Missing => {
                    if present {
                        entry.status = AnchorKeyStatus::Valid;
                        entry.last_seen = now;
                    }
                }
                AnchorKeyStatus::Revoked => {
                    if present {
                        entry.revoked_missing_since = None;
                    } else {
                        let missing_since = *entry.revoked_missing_since.get_or_insert(now);
                        if now.saturating_sub(missing_since) >= REMOVE_HOLD_DOWN_SECS {
                            entry.status = AnchorKeyStatus::Removed;
                        }
                    }
                }
                AnchorKeyStatus::Removed => {}
            }
        }
        for id in remove_pending {
            self.keys.remove(&id);
        }

        let mut authorizer_rdata: Vec<Vec<u8>> =
            validating_keys.iter().map(DnskeyData::to_rdata).collect();
        authorizer_rdata.sort();
        authorizer_rdata.dedup();
        if authorizer_rdata.is_empty()
            && keys.iter().any(|key| {
                key.is_ksk()
                    && !key.is_revoked()
                    && !packaged_anchors
                        .iter()
                        .any(|anchor| anchor.matches_key_of(&self.zone, key))
                    && !self
                        .keys
                        .contains_key(&key_id(&key.to_rdata()).unwrap_or_default())
            })
        {
            return Err(AnchorUpdateError::MissingAuthorizers);
        }

        for key in keys.iter().filter(|key| key.is_ksk() && !key.is_revoked()) {
            let identity_rdata = key.to_rdata();
            let id = key_id(&identity_rdata).ok_or(AnchorUpdateError::InvalidKey)?;
            if self.keys.contains_key(&id)
                || packaged_anchors
                    .iter()
                    .any(|anchor| anchor.matches_key_of(&self.zone, key))
            {
                continue;
            }
            if self.keys.len() >= MAX_TRACKED_KEYS && !self.purge_oldest_removed(packaged_anchors) {
                return Err(AnchorUpdateError::TooManyKeys);
            }
            let add_hold_down_secs = ADD_HOLD_DOWN_SECS.max(u64::from(original_ttl));
            self.keys.insert(
                id,
                ManagedKey {
                    identity_rdata,
                    status: AnchorKeyStatus::AddPending,
                    first_seen: now,
                    last_seen: now,
                    observations: 1,
                    add_hold_down_secs,
                    authorizers: authorizer_rdata.clone(),
                    revoked_missing_since: None,
                },
            );
        }
        Ok(())
    }

    /// Make room for a new key: forget the removed key that was seen last the
    /// longest ago (RFC 5011 section 4.2). A configured one stays, or its
    /// configuration would make it valid again.
    fn purge_oldest_removed(&mut self, packaged_anchors: &[TrustAnchor]) -> bool {
        let oldest = self
            .keys
            .iter()
            .filter(|(_, entry)| {
                entry.status == AnchorKeyStatus::Removed
                    && DnskeyData::from_rdata(&entry.identity_rdata).is_some_and(|key| {
                        !packaged_anchors
                            .iter()
                            .any(|anchor| anchor.matches_key_of(&self.zone, &key))
                    })
            })
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(id, _)| id.clone());
        oldest.is_some_and(|id| self.keys.remove(&id).is_some())
    }

    /// The keys whose status differs from `previous`, for the log.
    fn log_changes(&self, previous: &Self) {
        for (id, entry) in &self.keys {
            let before = previous.keys.get(id).map(|entry| entry.status);
            if before == Some(entry.status) {
                continue;
            }
            let Some(key) = DnskeyData::from_rdata(&entry.identity_rdata) else {
                continue;
            };
            tracing::info!(
                zone = %self.zone,
                key_tag = key.key_tag(),
                algorithm = u8::from(key.algorithm),
                from = ?before,
                to = ?entry.status,
                "RFC 5011 trust anchor changed state"
            );
        }
    }

    #[cfg(test)]
    pub fn key_status(&self, key: &DnskeyData) -> Option<AnchorKeyStatus> {
        let id = key_id(&normalized_rdata(key)?)?;
        self.keys.get(&id).map(|entry| entry.status)
    }

    /// Return active managed keys as DNSKEY records for chain validation.
    /// Packaged keys are bootstrapped into this set after their first
    /// successfully authenticated DNSKEY RRset.
    pub fn active_keys(&self) -> Vec<DnskeyData> {
        self.keys
            .values()
            .filter(|entry| {
                matches!(
                    entry.status,
                    AnchorKeyStatus::Valid | AnchorKeyStatus::Missing
                )
            })
            .filter_map(|entry| DnskeyData::from_rdata(&entry.identity_rdata))
            .collect()
    }

    pub fn active_anchors(&self, packaged: &[TrustAnchor]) -> Vec<TrustAnchor> {
        let mut active = packaged
            .iter()
            .filter(|packaged_anchor| {
                !self.keys.values().any(|entry| {
                    let Some(key) = DnskeyData::from_rdata(&entry.identity_rdata) else {
                        return false;
                    };
                    packaged_anchor.matches_key_of(&self.zone, &key)
                        && matches!(
                            entry.status,
                            AnchorKeyStatus::Revoked | AnchorKeyStatus::Removed
                        )
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        for key in self.active_keys() {
            if packaged
                .iter()
                .any(|anchor| anchor.matches_key_of(&self.zone, &key))
            {
                continue;
            }
            let anchor = TrustAnchor::for_key(&self.zone, &key);
            if !active.iter().any(|existing| {
                existing.key_tag == anchor.key_tag
                    && existing.algorithm == anchor.algorithm
                    && existing.digest_hex.eq_ignore_ascii_case(&anchor.digest_hex)
            }) {
                active.push(anchor);
            }
        }
        active
    }

    pub fn trust_point_deleted(&self, packaged: &[TrustAnchor]) -> bool {
        self.active_anchors(packaged).is_empty()
    }

    /// Apply only independently self-verified REVOKE signals. RFC 5011
    /// revocation is immediate and does not require another unrevoked key to
    /// authenticate the same DNSKEY RRset.
    pub fn observe_verified_revocations(
        &mut self,
        now: u64,
        keys: &[DnskeyData],
        verified_revocations: &[DnskeyData],
        packaged_anchors: &[TrustAnchor],
    ) -> Result<(), AnchorUpdateError> {
        let mut candidate = self.clone();
        candidate.observe_verified_revocations_inner(
            now,
            keys,
            verified_revocations,
            packaged_anchors,
        )?;
        *self = candidate;
        Ok(())
    }

    fn observe_verified_revocations_inner(
        &mut self,
        now: u64,
        keys: &[DnskeyData],
        verified_revocations: &[DnskeyData],
        packaged_anchors: &[TrustAnchor],
    ) -> Result<(), AnchorUpdateError> {
        if self.version != STATE_VERSION {
            return Err(AnchorUpdateError::UnsupportedVersion);
        }
        let observed: HashSet<Vec<u8>> = keys.iter().map(DnskeyData::to_rdata).collect();
        for revoked in verified_revocations {
            if !revoked.is_revoked() || !observed.contains(&revoked.to_rdata()) {
                return Err(AnchorUpdateError::InvalidRevocation);
            }
            let identity_rdata =
                normalized_rdata(revoked).ok_or(AnchorUpdateError::InvalidRevocation)?;
            let id = key_id(&identity_rdata).ok_or(AnchorUpdateError::InvalidRevocation)?;
            let existing_active = self.keys.get(&id).is_some_and(|entry| {
                matches!(
                    entry.status,
                    AnchorKeyStatus::Valid | AnchorKeyStatus::Missing
                )
            });
            if self
                .keys
                .get(&id)
                .is_some_and(|entry| entry.status == AnchorKeyStatus::Removed)
            {
                continue;
            }
            let packaged = packaged_anchors.iter().any(|anchor| {
                DnskeyData::from_rdata(&identity_rdata)
                    .is_some_and(|key| anchor.matches_key_of(&self.zone, &key))
            });
            if !existing_active && !packaged {
                continue;
            }
            let entry = self.keys.entry(id).or_insert_with(|| ManagedKey {
                identity_rdata,
                status: AnchorKeyStatus::Revoked,
                first_seen: now,
                last_seen: now,
                observations: 1,
                add_hold_down_secs: 0,
                authorizers: Vec::new(),
                revoked_missing_since: None,
            });
            if matches!(
                entry.status,
                AnchorKeyStatus::Valid | AnchorKeyStatus::Missing
            ) {
                entry.status = AnchorKeyStatus::Revoked;
                entry.revoked_missing_since = None;
            }
        }
        Ok(())
    }
}

/// Durable RFC 5011 state store. Each state transition is persisted atomically
/// before it is made visible to the resolver; storage failure therefore
/// prevents accepting a new anchor or forgetting a revocation.
pub struct PersistentTrustAnchorStore {
    path: PathBuf,
    // Keep an OS-level lock for the store lifetime so multiple processes (or
    // containers sharing the same state volume) cannot overwrite snapshots.
    _lock_file: File,
    state: Mutex<TrustAnchorUpdateState>,
}

impl PersistentTrustAnchorStore {
    /// Open the state of the root zone.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AnchorUpdateError> {
        Self::open_with(path.into(), remove_stale_state_temps)
    }

    /// Open the state of another zone, in a file next to `root_path`.
    pub fn open_zone(root_path: &Path, zone: &DnsName) -> Result<Self, AnchorUpdateError> {
        let mut store = Self::open(zone_state_path(root_path, zone))?;
        store.state.get_mut().zone = zone.clone();
        Ok(store)
    }

    fn open_with<F>(path: PathBuf, cleanup_stale_temps: F) -> Result<Self, AnchorUpdateError>
    where
        F: FnOnce(&Path) -> Result<(), AnchorUpdateError>,
    {
        validate_state_parent(&path)?;
        let lock_file = acquire_state_lock(&path)?;
        let state = load_state(&path)?;
        cleanup_stale_temps(&path)?;
        Ok(Self {
            path,
            _lock_file: lock_file,
            state: Mutex::new(state),
        })
    }

    /// Hand the active anchors to `publish`, in the order of the changes.
    pub async fn publish_active_anchors(
        &self,
        packaged: &[TrustAnchor],
        publish: impl FnOnce(Vec<TrustAnchor>),
    ) {
        let state = self.state.lock().await;
        publish(state.active_anchors(packaged));
    }

    pub async fn active_anchors(&self, packaged: &[TrustAnchor]) -> Vec<TrustAnchor> {
        self.state.lock().await.active_anchors(packaged)
    }

    pub async fn trust_point_deleted(&self, packaged: &[TrustAnchor]) -> bool {
        self.state.lock().await.trust_point_deleted(packaged)
    }

    pub async fn observe_verified_revocations(
        &self,
        now: u64,
        keys: &[DnskeyData],
        verified_revocations: &[DnskeyData],
        packaged_anchors: &[TrustAnchor],
    ) -> Result<bool, AnchorUpdateError> {
        let mut state = self.state.lock().await;
        if verified_revocations.is_empty() {
            return Ok(state.trust_point_deleted(packaged_anchors));
        }
        let mut candidate = state.clone();
        candidate.observe_verified_revocations(
            now,
            keys,
            verified_revocations,
            packaged_anchors,
        )?;
        let path = self.path.clone();
        let encoded = candidate.encode()?;
        tokio::task::spawn_blocking(move || persist_state(&path, &encoded))
            .await
            .map_err(|error| AnchorUpdateError::StateStore(error.to_string()))??;
        let deleted = candidate.trust_point_deleted(packaged_anchors);
        candidate.log_changes(&state);
        *state = candidate;
        Ok(deleted)
    }

    #[cfg(test)]
    pub async fn key_status(&self, key: &DnskeyData) -> Option<AnchorKeyStatus> {
        self.state.lock().await.key_status(key)
    }

    pub async fn observe_validated_root_rrset(
        &self,
        now: u64,
        original_ttl: u32,
        keys: &[DnskeyData],
        validating_keys: &[DnskeyData],
        verified_revocations: &[DnskeyData],
        packaged_anchors: &[TrustAnchor],
    ) -> Result<Vec<TrustAnchor>, AnchorUpdateError> {
        let mut state = self.state.lock().await;
        let mut candidate = state.clone();
        candidate.observe_validated_root_rrset(
            now,
            original_ttl,
            keys,
            validating_keys,
            verified_revocations,
            packaged_anchors,
        )?;
        let path = self.path.clone();
        let encoded = candidate.encode()?;
        tokio::task::spawn_blocking(move || persist_state(&path, &encoded))
            .await
            .map_err(|error| AnchorUpdateError::StateStore(error.to_string()))??;
        candidate.log_changes(&state);
        *state = candidate;
        Ok(state.active_anchors(packaged_anchors))
    }
}

/// The state file of a zone below the root: `anchors.json` has
/// `anchors.json.zone-corp.example.json` next to it. A name that is long or
/// has other characters than letters, digits, hyphens and underscores is
/// written as its SHA-256 digest.
fn zone_state_path(root_path: &Path, zone: &DnsName) -> PathBuf {
    let dotted = zone.to_dotted();
    let name = dotted.trim_end_matches('.');
    let plain = name.len() <= 100
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    let label = if plain {
        name.to_string()
    } else {
        let mut wire = Vec::new();
        zone.encode_canonical(&mut wire);
        format!(
            "sha256-{}",
            Sha256::digest(&wire)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    };
    let mut path = root_path.as_os_str().to_os_string();
    path.push(format!(".zone-{label}.json"));
    PathBuf::from(path)
}

fn acquire_state_lock(path: &Path) -> Result<File, AnchorUpdateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).mode(0o600);
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
        let file = options.open(&lock_path).map_err(|error| {
            AnchorUpdateError::StateStore(format!(
                "cannot open RFC 5011 state lock {}: {error}",
                lock_path.display()
            ))
        })?;
        let metadata = file.metadata().map_err(|error| {
            AnchorUpdateError::StateStore(format!("cannot inspect RFC 5011 state lock: {error}"))
        })?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o022 != 0 {
            return Err(AnchorUpdateError::StateStore(
                "RFC 5011 state lock must be a regular file not writable by group or others"
                    .to_string(),
            ));
        }
        // SAFETY: flock only reads the valid descriptor and does not retain the
        // pointer; the File remains owned by the store for the lock lifetime.
        let result = unsafe {
            nix::libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&file),
                nix::libc::LOCK_EX | nix::libc::LOCK_NB,
            )
        };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(nix::libc::EWOULDBLOCK) {
                return Err(AnchorUpdateError::StateStore(
                    "RFC 5011 state file is already open by another process".to_string(),
                ));
            }
            return Err(AnchorUpdateError::StateStore(format!(
                "cannot lock RFC 5011 state file: {error}"
            )));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(AnchorUpdateError::StateStore(
            "persistent RFC 5011 state requires Unix file locking".to_string(),
        ))
    }
}

fn validate_state_parent(path: &Path) -> Result<(), AnchorUpdateError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::metadata(parent).map_err(|error| {
        AnchorUpdateError::StateStore(format!(
            "state parent {} must already exist: {error}",
            parent.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(AnchorUpdateError::StateStore(
            "state parent must be a directory".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(AnchorUpdateError::StateStore(
                "state parent must not be group- or world-writable".to_string(),
            ));
        }
    }
    Ok(())
}

fn load_state(path: &Path) -> Result<TrustAnchorUpdateState, AnchorUpdateError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TrustAnchorUpdateState::default());
        }
        Err(error) => {
            return Err(AnchorUpdateError::StateStore(format!(
                "cannot open state file {}: {error}",
                path.display()
            )));
        }
    };
    let metadata = file
        .metadata()
        .map_err(|error| AnchorUpdateError::StateStore(error.to_string()))?;
    if !metadata.is_file() {
        return Err(AnchorUpdateError::StateStore(
            "state path must be a regular, non-symlink file".to_string(),
        ));
    }
    if metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(AnchorUpdateError::StateStore(
            "state file exceeds the 8 MiB limit".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(AnchorUpdateError::StateStore(
                "state file must not be group- or world-writable".to_string(),
            ));
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| AnchorUpdateError::StateStore(error.to_string()))?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(AnchorUpdateError::StateStore(
            "state file exceeds the 8 MiB limit".to_string(),
        ));
    }
    TrustAnchorUpdateState::decode(&bytes)
}

fn read_existing_state_bytes(path: &Path) -> Result<Option<Vec<u8>>, AnchorUpdateError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(AnchorUpdateError::StateStore(format!(
                "cannot read previous state before atomic replacement: {error}"
            )));
        }
    };
    let metadata = file
        .metadata()
        .map_err(|error| AnchorUpdateError::StateStore(error.to_string()))?;
    if !metadata.is_file() || metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(AnchorUpdateError::StateStore(
            "existing state must be a regular file within the 8 MiB limit".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(AnchorUpdateError::StateStore(
                "state file must not be group- or world-writable".to_string(),
            ));
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| AnchorUpdateError::StateStore(error.to_string()))?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(AnchorUpdateError::StateStore(
            "state file exceeds the 8 MiB limit".to_string(),
        ));
    }
    TrustAnchorUpdateState::decode(&bytes)?;
    Ok(Some(bytes))
}

fn remove_stale_state_temps(path: &Path) -> Result<(), AnchorUpdateError> {
    remove_stale_state_temps_with(path, |parent| File::open(parent)?.sync_all())
}

fn remove_stale_state_temps_with<F>(
    path: &Path,
    mut sync_parent: F,
) -> Result<(), AnchorUpdateError>
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| AnchorUpdateError::StateStore("state path has no filename".to_string()))?
            .to_string_lossy();
        let entries = fs::read_dir(parent).map_err(|error| {
            AnchorUpdateError::StateStore(format!(
                "cannot scan trust-anchor state directory for stale temporary files: {error}"
            ))
        })?;
        // SAFETY: geteuid has no pointer arguments and only returns the
        // effective user ID of the current process.
        let effective_uid = unsafe { nix::libc::geteuid() };
        let mut removed_any = false;
        for entry in entries {
            let entry = entry.map_err(|error| {
                AnchorUpdateError::StateStore(format!(
                    "cannot inspect trust-anchor state directory entry: {error}"
                ))
            })?;
            let Some(candidate) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_state_temp_name(&candidate, &name) {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path()).map_err(|error| {
                AnchorUpdateError::StateStore(format!(
                    "cannot inspect stale trust-anchor temporary file: {error}"
                ))
            })?;
            if !metadata.file_type().is_file()
                || metadata.uid() != effective_uid
                || metadata.len() > MAX_STATE_FILE_BYTES
                || metadata.permissions().mode() & 0o077 != 0
            {
                continue;
            }
            match fs::remove_file(entry.path()) {
                Ok(()) => removed_any = true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(AnchorUpdateError::StateStore(format!(
                        "cannot remove stale trust-anchor temporary file: {error}"
                    )));
                }
            }
        }
        if removed_any {
            sync_parent(parent).map_err(|error| {
                    AnchorUpdateError::StateStore(format!(
                        "cannot sync trust-anchor state directory after stale temporary cleanup: {error}"
                    ))
                })?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        let _ = &mut sync_parent;
    }
    Ok(())
}

fn is_state_temp_name(candidate: &str, name: &str) -> bool {
    let Some(body) = candidate
        .strip_prefix(&format!(".{name}."))
        .and_then(|body| body.strip_suffix(".tmp"))
    else {
        return false;
    };
    let parts = body.split('.').collect::<Vec<_>>();
    match parts.as_slice() {
        [pid, sequence] => pid.parse::<u32>().is_ok() && sequence.parse::<u64>().is_ok(),
        ["rollback", pid, sequence] => {
            pid.parse::<u32>().is_ok() && sequence.parse::<u64>().is_ok()
        }
        _ => false,
    }
}

fn write_synced_temp(parent: &Path, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let sequence = STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    write_synced_temp_from_sequence(parent, name, bytes, sequence)
}

fn write_synced_temp_from_sequence(
    parent: &Path,
    name: &str,
    bytes: &[u8],
    sequence: u64,
) -> std::io::Result<PathBuf> {
    write_synced_temp_from_sequence_with(parent, name, bytes, sequence, |file, bytes| {
        file.write_all(bytes).and_then(|()| file.sync_all())
    })
}

fn write_synced_temp_from_sequence_with<F>(
    parent: &Path,
    name: &str,
    bytes: &[u8],
    mut sequence: u64,
    mut write_and_sync: F,
) -> std::io::Result<PathBuf>
where
    F: FnMut(&mut File, &[u8]) -> std::io::Result<()>,
{
    loop {
        let temp = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                sequence = sequence.checked_add(1).ok_or_else(|| {
                    std::io::Error::other("temporary state filename sequence is exhausted")
                })?;
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Err(error) = write_and_sync(&mut file, bytes) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        return Ok(temp);
    }
}

fn persist_state(path: &Path, bytes: &[u8]) -> Result<(), AnchorUpdateError> {
    persist_state_with(path, bytes, |parent| File::open(parent)?.sync_all())
}

fn persist_state_with<F>(path: &Path, bytes: &[u8], sync_parent: F) -> Result<(), AnchorUpdateError>
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    persist_state_with_io(path, bytes, write_synced_temp, sync_parent)
}

fn persist_state_with_io<F, G>(
    path: &Path,
    bytes: &[u8],
    mut write_temp: F,
    mut sync_parent: G,
) -> Result<(), AnchorUpdateError>
where
    F: FnMut(&Path, &str, &[u8]) -> std::io::Result<PathBuf>,
    G: FnMut(&Path) -> std::io::Result<()>,
{
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(AnchorUpdateError::StateStore(
            "state file exceeds the 8 MiB limit".to_string(),
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    validate_state_parent(path)?;
    let name = path
        .file_name()
        .ok_or_else(|| AnchorUpdateError::StateStore("state path has no filename".to_string()))?
        .to_string_lossy();
    let previous = read_existing_state_bytes(path)?;
    let temp = write_temp(parent, &name, bytes).map_err(|error| {
        AnchorUpdateError::StateStore(format!("cannot write temporary state: {error}"))
    })?;
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(AnchorUpdateError::StateStore(format!(
            "cannot atomically replace state: {error}"
        )));
    }
    if let Err(sync_error) = sync_parent(parent) {
        let rollback = match previous {
            Some(previous) => write_temp(parent, &format!("{name}.rollback"), &previous).and_then(
                |rollback_temp| match fs::rename(&rollback_temp, path) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        let _ = fs::remove_file(&rollback_temp);
                        Err(error)
                    }
                },
            ),
            None => fs::remove_file(path),
        };
        if let Err(rollback_error) = rollback {
            return Err(AnchorUpdateError::StateStore(format!(
                "state rename succeeded but parent sync failed ({sync_error}); rollback failed ({rollback_error}), persisted state is uncertain"
            )));
        }
        if let Err(rollback_sync_error) = sync_parent(parent) {
            return Err(AnchorUpdateError::StateStore(format!(
                "state rename succeeded but parent sync failed ({sync_error}); old state was restored in the directory but rollback sync failed ({rollback_sync_error}), persisted state is uncertain"
            )));
        }
        return Err(AnchorUpdateError::StateStore(format!(
            "parent directory sync failed after state rename; previous state restored: {sync_error}"
        )));
    }
    Ok(())
}

fn normalized_rdata(key: &DnskeyData) -> Option<Vec<u8>> {
    let mut key = key.clone();
    key.flags &= !DNSKEY_FLAG_REVOKE;
    Some(key.to_rdata())
}

fn key_id(rdata: &[u8]) -> Option<String> {
    let key = DnskeyData::from_rdata(rdata)?;
    let normalized = normalized_rdata(&key)?;
    Some(
        normalized
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    /// Some tests spawn this test binary as a child process. A fork briefly
    /// duplicates every open descriptor, including other tests' state-file
    /// flocks, so a store dropped meanwhile stays locked until the child execs.
    /// Tests that open stores or spawn children hold this guard.
    static STORE_PROCESS_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    use super::*;
    use crate::dnssec::algorithms::Algorithm;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn key(seed: u8, flags: u16) -> DnskeyData {
        DnskeyData {
            flags,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: vec![seed; 32],
        }
    }

    fn anchor(key: &DnskeyData) -> TrustAnchor {
        TrustAnchor::for_key(&DnsName::root(), key)
    }

    #[test]
    fn new_sep_key_waits_for_hold_down_and_a_fresh_second_observation() {
        let original = key(1, 257);
        let candidate = key(2, 257);
        let anchors = [anchor(&original)];
        let mut state = TrustAnchorUpdateState::default();

        state
            .observe_validated_root_rrset(
                100,
                86_400,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                101,
                86_400,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(
            state.key_status(&candidate),
            Some(AnchorKeyStatus::AddPending)
        );
        assert_eq!(state.active_keys().len(), 1);

        state
            .observe_validated_root_rrset(
                101 + ADD_HOLD_DOWN_SECS,
                86_400,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&candidate), Some(AnchorKeyStatus::Valid));
        assert_eq!(state.active_keys().len(), 2);
    }

    #[test]
    fn manages_at_least_five_concurrent_sep_candidates_per_trust_point() {
        let original = key(90, 257);
        let candidates: Vec<_> = (91..96).map(|seed| key(seed, 257)).collect();
        let anchors = [anchor(&original)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                86_400,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        let mut rrset = vec![original.clone()];
        rrset.extend(candidates.iter().cloned());
        state
            .observe_validated_root_rrset(
                200,
                86_400,
                &rrset,
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        for candidate in &candidates {
            assert_eq!(
                state.key_status(candidate),
                Some(AnchorKeyStatus::AddPending)
            );
        }
        let restored = TrustAnchorUpdateState::decode(&state.encode().unwrap()).unwrap();
        assert_eq!(restored.keys.len(), 6);
        let mut state = restored;
        state
            .observe_validated_root_rrset(
                200 + ADD_HOLD_DOWN_SECS,
                86_400,
                &rrset,
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        for candidate in &candidates {
            assert_eq!(
                state.key_status(candidate),
                Some(AnchorKeyStatus::Valid),
                "each of five concurrent SEP candidates must complete its hold-down"
            );
        }
        assert_eq!(state.active_keys().len(), 6);
    }

    #[test]
    fn tracked_key_limit_accepts_boundary_and_rejects_overflow_atomically() {
        let original = key(1, 257);
        let anchors = [anchor(&original)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                86_400,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();

        let mut boundary_rrset = vec![original.clone()];
        boundary_rrset.extend((2..=MAX_TRACKED_KEYS as u8).map(|seed| key(seed, 257)));
        state
            .observe_validated_root_rrset(
                200,
                86_400,
                &boundary_rrset,
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.keys.len(), MAX_TRACKED_KEYS);

        let before_overflow = state.encode().unwrap();
        let overflow_candidate = key((MAX_TRACKED_KEYS + 1) as u8, 257);
        let mut overflow_rrset = boundary_rrset;
        overflow_rrset.push(overflow_candidate.clone());
        assert_eq!(
            state.observe_validated_root_rrset(
                300,
                86_400,
                &overflow_rrset,
                std::slice::from_ref(&original),
                &[],
                &anchors,
            ),
            Err(AnchorUpdateError::TooManyKeys)
        );
        assert_eq!(state.encode().unwrap(), before_overflow);
        assert_eq!(state.key_status(&overflow_candidate), None);
    }

    #[test]
    fn pending_key_absence_resets_its_acceptance_timer() {
        let original = key(3, 257);
        let candidate = key(4, 257);
        let anchors = [anchor(&original)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                86_400,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                200,
                86_400,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                300,
                86_400,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&candidate), None);

        state
            .observe_validated_root_rrset(
                400,
                86_400,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        let entry = state
            .keys
            .get(&key_id(&candidate.to_rdata()).unwrap())
            .unwrap();
        assert_eq!(entry.status, AnchorKeyStatus::AddPending);
        assert_eq!(entry.first_seen, 400);
    }

    #[test]
    fn revoked_add_pending_key_is_never_promoted_to_a_trust_anchor() {
        let original = key(97, 257);
        let candidate = key(98, 257);
        let anchors = [anchor(&original)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                86_400,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                200,
                86_400,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        let mut revoked_candidate = candidate.clone();
        revoked_candidate.flags |= DNSKEY_FLAG_REVOKE;
        state
            .observe_validated_root_rrset(
                300,
                86_400,
                &[original.clone(), revoked_candidate.clone()],
                std::slice::from_ref(&original),
                std::slice::from_ref(&revoked_candidate),
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&candidate), None);
        assert_eq!(state.active_keys().len(), 1);
    }

    #[test]
    fn larger_original_dnskey_ttl_extends_add_hold_down() {
        let original = key(5, 257);
        let candidate = key(6, 257);
        let anchors = [anchor(&original)];
        let original_ttl = u32::try_from(ADD_HOLD_DOWN_SECS + 3600).unwrap();
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                original_ttl,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                101,
                original_ttl,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                100 + ADD_HOLD_DOWN_SECS,
                original_ttl,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(
            state.key_status(&candidate),
            Some(AnchorKeyStatus::AddPending)
        );
    }

    #[test]
    fn authenticated_revocation_is_immediate_and_removed_state_is_tombstoned() {
        let original = key(7, 257);
        let spare = key(8, 257);
        let anchors = [anchor(&original), anchor(&spare)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                3600,
                &[original.clone(), spare.clone()],
                &[original.clone(), spare.clone()],
                &[],
                &anchors,
            )
            .unwrap();
        let revoked = key(7, 257 | DNSKEY_FLAG_REVOKE);
        state
            .observe_validated_root_rrset(
                200,
                3600,
                &[revoked.clone(), spare.clone()],
                std::slice::from_ref(&spare),
                std::slice::from_ref(&revoked),
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Revoked));
        let id = key_id(&original.to_rdata()).unwrap();
        assert!(
            state
                .active_keys()
                .iter()
                .all(|active| key_id(&active.to_rdata()).as_deref() != Some(id.as_str()))
        );
        assert_eq!(state.active_keys().len(), 1);

        state
            .observe_validated_root_rrset(
                201,
                3600,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                201 + REMOVE_HOLD_DOWN_SECS,
                3600,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Removed));
        let encoded = state.encode().unwrap();
        let restored = TrustAnchorUpdateState::decode(&encoded).unwrap();
        assert_eq!(
            restored.key_status(&original),
            Some(AnchorKeyStatus::Removed)
        );
        assert_eq!(restored.active_keys().len(), 1);
    }

    #[test]
    fn authenticated_revocation_moves_missing_anchor_to_permanently_revoked() {
        let original = key(21, 257);
        let spare = key(22, 257);
        let anchors = [anchor(&original), anchor(&spare)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                3_600,
                &[original.clone(), spare.clone()],
                &[original.clone(), spare.clone()],
                &[],
                &anchors,
            )
            .unwrap();

        state
            .observe_validated_root_rrset(
                200,
                3_600,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Missing));
        assert!(state.active_keys().iter().any(|active| {
            key_id(&active.to_rdata()).as_deref() == key_id(&original.to_rdata()).as_deref()
        }));

        let revoked = key(21, 257 | DNSKEY_FLAG_REVOKE);
        state
            .observe_validated_root_rrset(
                300,
                3_600,
                &[revoked.clone(), spare.clone()],
                std::slice::from_ref(&spare),
                std::slice::from_ref(&revoked),
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Revoked));
        assert!(state.active_keys().iter().all(|active| {
            key_id(&active.to_rdata()).as_deref() != key_id(&original.to_rdata()).as_deref()
        }));

        state
            .observe_validated_root_rrset(
                301,
                3_600,
                &[original.clone(), spare.clone()],
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Revoked));
        assert!(state.active_keys().iter().all(|active| {
            key_id(&active.to_rdata()).as_deref() != key_id(&original.to_rdata()).as_deref()
        }));
    }

    #[test]
    fn revoked_key_removal_requires_thirty_consecutive_days_absent() {
        let original = key(17, 257);
        let spare = key(18, 257);
        let anchors = [anchor(&original), anchor(&spare)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                1_000,
                3_600,
                &[original.clone(), spare.clone()],
                &[original.clone(), spare.clone()],
                &[],
                &anchors,
            )
            .unwrap();

        let mut revoked = original.clone();
        revoked.flags |= DNSKEY_FLAG_REVOKE;
        let revoked_set = [revoked.clone(), spare.clone()];
        state
            .observe_validated_root_rrset(
                2_000,
                3_600,
                &revoked_set,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&revoked),
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Revoked));
        let id = key_id(&original.to_rdata()).unwrap();
        assert!(
            state
                .active_keys()
                .iter()
                .all(|active| key_id(&active.to_rdata()).as_deref() != Some(id.as_str()))
        );

        // A still-published revoked key is not absent and cannot accrue its
        // removal hold-down. The trust-anchor revocation itself is permanent.
        state
            .observe_validated_root_rrset(
                2_000 + REMOVE_HOLD_DOWN_SECS,
                3_600,
                &revoked_set,
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.keys[&id].status, AnchorKeyStatus::Revoked);
        assert_eq!(state.keys[&id].revoked_missing_since, None);

        let absent_at = 2_000 + REMOVE_HOLD_DOWN_SECS + 1;
        state
            .observe_validated_root_rrset(
                absent_at,
                3_600,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.keys[&id].revoked_missing_since, Some(absent_at));

        let returned_at = absent_at + REMOVE_HOLD_DOWN_SECS - 1;
        // A zone rollback that republishes the same key without REVOKE does
        // not undo an already authenticated revocation.
        let unrevoked_returned_set = [original.clone(), spare.clone()];
        state
            .observe_validated_root_rrset(
                returned_at,
                3_600,
                &unrevoked_returned_set,
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Revoked));
        assert_eq!(state.keys[&id].revoked_missing_since, None);
        assert!(
            state
                .active_keys()
                .iter()
                .all(|active| key_id(&active.to_rdata()).as_deref() != Some(id.as_str()))
        );

        let absent_again_at = returned_at + 1;
        state
            .observe_validated_root_rrset(
                absent_again_at,
                3_600,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                absent_again_at + REMOVE_HOLD_DOWN_SECS - 1,
                3_600,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Revoked));
        state
            .observe_validated_root_rrset(
                absent_again_at + REMOVE_HOLD_DOWN_SECS,
                3_600,
                std::slice::from_ref(&spare),
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Removed));

        // Removal is a tombstone: a later unrevoked appearance cannot
        // resurrect the key as an anchor.
        state
            .observe_validated_root_rrset(
                absent_again_at + REMOVE_HOLD_DOWN_SECS + 1,
                3_600,
                &[original.clone(), spare.clone()],
                std::slice::from_ref(&spare),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&original), Some(AnchorKeyStatus::Removed));
        assert!(
            state
                .active_keys()
                .iter()
                .all(|active| key_id(&active.to_rdata()).as_deref() != Some(id.as_str()))
        );
    }

    #[test]
    fn unauthenticated_revoke_flag_does_not_revoke_a_valid_anchor() {
        let original = key(19, 257);
        let spare = key(20, 257);
        let anchors = [anchor(&original), anchor(&spare)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                1_000,
                3_600,
                &[original.clone(), spare.clone()],
                &[original.clone(), spare.clone()],
                &[],
                &anchors,
            )
            .unwrap();

        let mut unauthenticated_revoke = original.clone();
        unauthenticated_revoke.flags |= DNSKEY_FLAG_REVOKE;
        state
            .observe_validated_root_rrset(
                2_000,
                3_600,
                &[unauthenticated_revoke, spare.clone()],
                std::slice::from_ref(&spare),
                &[], // The caller found no valid RRSIG(DNSKEY) self-signature.
                &anchors,
            )
            .unwrap();

        assert_eq!(
            state.key_status(&original),
            Some(AnchorKeyStatus::Valid),
            "the REVOKE bit alone cannot revoke a trust anchor"
        );
        assert!(
            state
                .active_keys()
                .iter()
                .any(|active| key_id(&active.to_rdata()).as_deref()
                    == key_id(&original.to_rdata()).as_deref())
        );
    }

    #[test]
    fn valid_anchor_missing_from_one_rrset_returns_to_valid_when_seen_again() {
        let first = key(113, 257);
        let second = key(114, 257);
        let anchors = [anchor(&first), anchor(&second)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                10,
                3600,
                &[first.clone(), second.clone()],
                std::slice::from_ref(&first),
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                20,
                3600,
                std::slice::from_ref(&second),
                std::slice::from_ref(&second),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&first), Some(AnchorKeyStatus::Missing));
        assert!(state.active_anchors(&anchors).iter().any(|anchor| {
            anchor.key_tag == anchors[0].key_tag && anchor.digest_hex == anchors[0].digest_hex
        }));

        state
            .observe_validated_root_rrset(
                30,
                3600,
                &[first.clone(), second.clone()],
                std::slice::from_ref(&second),
                &[],
                &anchors,
            )
            .unwrap();
        assert_eq!(state.key_status(&first), Some(AnchorKeyStatus::Valid));
    }

    #[test]
    fn trust_point_is_deleted_only_after_every_packaged_anchor_is_revoked() {
        let first = key(111, 257);
        let second = key(112, 257);
        let anchors = [anchor(&first), anchor(&second)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                10,
                3600,
                &[first.clone(), second.clone()],
                std::slice::from_ref(&first),
                &[],
                &anchors,
            )
            .unwrap();

        let mut revoked_first = first.clone();
        revoked_first.flags |= DNSKEY_FLAG_REVOKE;
        state
            .observe_verified_revocations(
                20,
                &[revoked_first.clone(), second.clone()],
                std::slice::from_ref(&revoked_first),
                &anchors,
            )
            .unwrap();
        assert!(!state.trust_point_deleted(&anchors));

        let mut revoked_second = second.clone();
        revoked_second.flags |= DNSKEY_FLAG_REVOKE;
        state
            .observe_verified_revocations(
                30,
                &[revoked_first.clone(), revoked_second.clone()],
                &[revoked_first, revoked_second],
                &anchors,
            )
            .unwrap();
        assert!(state.trust_point_deleted(&anchors));
        let restored = TrustAnchorUpdateState::decode(&state.encode().unwrap()).unwrap();
        assert!(restored.trust_point_deleted(&anchors));
    }

    #[tokio::test]
    async fn trust_point_deletion_survives_process_restart() {
        let _process_guard = STORE_PROCESS_GUARD.lock().await;
        const CHILD_STATE_ENV: &str = "RDNS_RFC5011_CHILD_STATE";
        let original = key(115, 257);
        let mut revoked = original.clone();
        revoked.flags |= DNSKEY_FLAG_REVOKE;
        let anchors = [anchor(&original)];

        if let Some(path) = std::env::var_os(CHILD_STATE_ENV) {
            let store = PersistentTrustAnchorStore::open(PathBuf::from(path)).unwrap();
            assert!(store.trust_point_deleted(&anchors).await);
            assert_eq!(
                store.key_status(&original).await,
                Some(AnchorKeyStatus::Revoked)
            );
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-subprocess-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("anchors.json");
        let store = PersistentTrustAnchorStore::open(&path).unwrap();
        assert!(
            store
                .observe_verified_revocations(
                    100,
                    std::slice::from_ref(&revoked),
                    std::slice::from_ref(&revoked),
                    &anchors,
                )
                .await
                .unwrap()
        );
        drop(store);

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("dnssec::anchor_update::tests::trust_point_deletion_survives_process_restart")
            .arg("--nocapture")
            .env(CHILD_STATE_ENV, &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child process failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn invalid_revocation_or_authorizer_is_rejected_before_state_changes() {
        let anchor_key = key(9, 257);
        let candidate = key(10, 257);
        let unknown_authorizer = key(11, 257);
        let mut state = TrustAnchorUpdateState::default();
        let result = state.observe_validated_root_rrset(
            100,
            3600,
            &[anchor_key.clone(), candidate.clone()],
            std::slice::from_ref(&unknown_authorizer),
            &[],
            &[anchor(&anchor_key)],
        );
        assert_eq!(result, Err(AnchorUpdateError::InvalidAuthorizer));
        assert!(state.keys.is_empty());

        let result = state.observe_validated_root_rrset(
            101,
            3600,
            &[anchor_key.clone(), candidate.clone()],
            std::slice::from_ref(&anchor_key),
            std::slice::from_ref(&candidate),
            &[anchor(&anchor_key)],
        );
        assert_eq!(result, Err(AnchorUpdateError::InvalidRevocation));
        assert!(state.keys.is_empty());
    }

    #[test]
    fn candidate_timer_restarts_when_all_original_authorizers_are_revoked() {
        let first_anchor = key(12, 257);
        let second_anchor = key(13, 257);
        let candidate = key(14, 257);
        let anchors = [anchor(&first_anchor), anchor(&second_anchor)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                3600,
                &[first_anchor.clone(), second_anchor.clone()],
                &[first_anchor.clone(), second_anchor.clone()],
                &[],
                &anchors,
            )
            .unwrap();
        state
            .observe_validated_root_rrset(
                200,
                3600,
                &[
                    first_anchor.clone(),
                    second_anchor.clone(),
                    candidate.clone(),
                ],
                std::slice::from_ref(&first_anchor),
                &[],
                &anchors,
            )
            .unwrap();
        let revoked_first = key(12, 257 | DNSKEY_FLAG_REVOKE);
        state
            .observe_validated_root_rrset(
                300,
                3600,
                &[
                    revoked_first.clone(),
                    second_anchor.clone(),
                    candidate.clone(),
                ],
                std::slice::from_ref(&second_anchor),
                std::slice::from_ref(&revoked_first),
                &anchors,
            )
            .unwrap();
        let entry = state
            .keys
            .get(&key_id(&candidate.to_rdata()).unwrap())
            .unwrap();
        assert_eq!(entry.status, AnchorKeyStatus::AddPending);
        assert_eq!(entry.first_seen, 300);
        assert_eq!(entry.authorizers, vec![second_anchor.to_rdata()]);
    }

    #[tokio::test]
    async fn durable_store_survives_restart_and_commits_before_exposing_new_anchor() {
        let _process_guard = STORE_PROCESS_GUARD.lock().await;
        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("root-anchors.json");
        let original = key(31, 257);
        let candidate = key(32, 257);
        let anchors = [anchor(&original)];
        {
            let store = PersistentTrustAnchorStore::open(&path).unwrap();
            store
                .observe_validated_root_rrset(
                    100,
                    3600,
                    std::slice::from_ref(&original),
                    std::slice::from_ref(&original),
                    &[],
                    &anchors,
                )
                .await
                .unwrap();
            let active = store
                .observe_validated_root_rrset(
                    200,
                    3600,
                    &[original.clone(), candidate.clone()],
                    std::slice::from_ref(&original),
                    &[],
                    &anchors,
                )
                .await
                .unwrap();
            assert_eq!(active.len(), 1, "pending key is not exposed as an anchor");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let restored = PersistentTrustAnchorStore::open(&path).unwrap();
        assert_eq!(
            restored.key_status(&candidate).await,
            Some(AnchorKeyStatus::AddPending)
        );
        let active = restored
            .observe_validated_root_rrset(
                200 + ADD_HOLD_DOWN_SECS,
                3600,
                &[original.clone(), candidate.clone()],
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .await
            .unwrap();
        assert_eq!(
            restored.key_status(&candidate).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(active.len(), 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn durable_store_write_failure_does_not_publish_candidate_or_revoke_anchor() {
        let _process_guard = STORE_PROCESS_GUARD.lock().await;
        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-write-failure-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("root-anchors.json");
        let original = key(41, 257);
        let candidate = key(42, 257);
        let anchors = [anchor(&original)];
        let store = PersistentTrustAnchorStore::open(&path).unwrap();
        store
            .observe_validated_root_rrset(
                100,
                3600,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .await
            .unwrap();

        if unsafe { libc::geteuid() } == 0 {
            eprintln!(
                "skipping durable_store_write_failure permission check: running as root bypasses mode 0o500"
            );
            let _ = fs::remove_dir_all(&directory);
            return;
        }
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(matches!(
            store
                .observe_validated_root_rrset(
                    200,
                    3600,
                    &[original.clone(), candidate.clone()],
                    std::slice::from_ref(&original),
                    &[],
                    &anchors,
                )
                .await,
            Err(AnchorUpdateError::StateStore(_))
        ));
        assert_eq!(store.key_status(&candidate).await, None);
        assert_eq!(
            store.key_status(&original).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(store.active_anchors(&anchors).await.len(), 1);

        let mut revoked = original.clone();
        revoked.flags |= DNSKEY_FLAG_REVOKE;
        assert!(matches!(
            store
                .observe_verified_revocations(
                    201,
                    std::slice::from_ref(&revoked),
                    std::slice::from_ref(&revoked),
                    &anchors,
                )
                .await,
            Err(AnchorUpdateError::StateStore(_))
        ));
        assert_eq!(
            store.key_status(&original).await,
            Some(AnchorKeyStatus::Valid),
            "failed persistence must not expose a revocation in memory"
        );
        assert_eq!(store.active_anchors(&anchors).await.len(), 1);
        drop(store);

        assert_eq!(
            fs::read_dir(&directory).unwrap().count(),
            2,
            "failed atomic writes must not leave temporary state files"
        );
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let restored = PersistentTrustAnchorStore::open(&path).unwrap();
        assert_eq!(
            restored.key_status(&original).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(restored.key_status(&candidate).await, None);
        assert_eq!(restored.active_anchors(&anchors).await.len(), 1);
        drop(restored);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn enospc_during_partial_state_write_preserves_previous_file_and_removes_temp() {
        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-enospc-write-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("root-anchors.json");
        let previous = TrustAnchorUpdateState::default().encode().unwrap();
        let original = key(47, 257);
        let anchors = [anchor(&original)];
        let mut candidate = TrustAnchorUpdateState::default();
        candidate
            .observe_validated_root_rrset(
                100,
                3600,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        let candidate = candidate.encode().unwrap();
        persist_state(&path, &previous).unwrap();

        let result = persist_state_with_io(
            &path,
            &candidate,
            |parent, name, bytes| {
                write_synced_temp_from_sequence_with(
                    parent,
                    name,
                    bytes,
                    STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
                    |file, bytes| {
                        file.write_all(&bytes[..bytes.len() / 2])?;
                        Err(std::io::Error::from_raw_os_error(nix::libc::ENOSPC))
                    },
                )
            },
            |_| Ok(()),
        );
        assert!(matches!(
            result,
            Err(AnchorUpdateError::StateStore(message))
                if message.contains("cannot write temporary state")
        ));
        assert_eq!(fs::read(&path).unwrap(), previous);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        assert!(TrustAnchorUpdateState::decode(&fs::read(&path).unwrap()).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn post_rename_directory_sync_failure_restores_previous_state_file() {
        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-post-rename-failure-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("root-anchors.json");
        let previous = TrustAnchorUpdateState::default().encode().unwrap();
        let original = key(51, 257);
        let anchors = [anchor(&original)];
        let mut candidate = TrustAnchorUpdateState::default();
        candidate
            .observe_validated_root_rrset(
                100,
                3600,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        let candidate = candidate.encode().unwrap();
        assert_ne!(previous, candidate);
        persist_state(&path, &previous).unwrap();

        let mut sync_calls = 0;
        let result = persist_state_with(&path, &candidate, |_| {
            sync_calls += 1;
            if sync_calls == 1 {
                Err(std::io::Error::other("injected directory sync failure"))
            } else {
                Ok(())
            }
        });
        assert!(matches!(result, Err(AnchorUpdateError::StateStore(_))));
        assert_eq!(
            fs::read(&path).unwrap(),
            previous,
            "a failed post-rename commit must restore the old durable state"
        );
        assert_eq!(sync_calls, 2, "rollback must sync the parent directory too");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

        fs::remove_file(&path).unwrap();
        let mut sync_calls = 0;
        assert!(matches!(
            persist_state_with(&path, &candidate, |_| {
                sync_calls += 1;
                if sync_calls == 1 {
                    Err(std::io::Error::other("injected initial state sync failure"))
                } else {
                    Ok(())
                }
            }),
            Err(AnchorUpdateError::StateStore(_))
        ));
        assert_eq!(sync_calls, 2);
        assert!(
            !path.exists(),
            "failed initial commit must remove its new state file"
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);

        persist_state(&path, &previous).unwrap();
        let mut sync_calls = 0;
        let error = persist_state_with(&path, &candidate, |_| {
            sync_calls += 1;
            Err(std::io::Error::other(
                "injected repeated directory sync failure",
            ))
        })
        .unwrap_err();
        assert!(matches!(
            error,
            AnchorUpdateError::StateStore(message)
                if message.contains("persisted state is uncertain")
        ));
        assert_eq!(sync_calls, 2);
        assert_eq!(fs::read(&path).unwrap(), previous);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn synced_state_temp_skips_many_names_left_by_crashed_processes() {
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-stale-temp-{}-{}",
            std::process::id(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let name = "root-anchors.json";
        let stale_names = (41..81)
            .map(|sequence| {
                directory.join(format!(".{name}.{}.{sequence}.tmp", std::process::id()))
            })
            .collect::<Vec<_>>();
        for stale in &stale_names {
            fs::write(stale, b"interrupted write from a prior process").unwrap();
        }

        let temp = write_synced_temp_from_sequence(&directory, name, b"new state", 41).unwrap();
        assert_eq!(
            temp.file_name().unwrap().to_string_lossy(),
            format!(".{name}.{}.81.tmp", std::process::id())
        );
        for stale in stale_names {
            assert_eq!(
                fs::read(stale).unwrap(),
                b"interrupted write from a prior process"
            );
        }
        assert_eq!(fs::read(&temp).unwrap(), b"new state");
        assert_eq!(
            fs::metadata(&temp).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn opening_store_removes_only_owned_stale_state_temporaries() {
        let _process_guard = STORE_PROCESS_GUARD.blocking_lock();
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-stale-cleanup-{}-{}",
            std::process::id(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let state = directory.join("root-anchors.json");
        let stale = directory.join(".root-anchors.json.123.7.tmp");
        let rollback = directory.join(".root-anchors.json.rollback.123.8.tmp");
        for path in [&stale, &rollback] {
            fs::write(path, b"incomplete state temp").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let unrelated = directory.join(".root-anchors.json.notes.tmp");
        let malformed = directory.join(".root-anchors.json.pid.not-a-number.tmp");
        let symlinked = directory.join(".root-anchors.json.123.9.tmp");
        let symlink_target = directory.join("preserve-me");
        fs::write(&unrelated, b"unrelated").unwrap();
        fs::write(&malformed, b"malformed name").unwrap();
        fs::write(&symlink_target, b"symlink target").unwrap();
        symlink(&symlink_target, &symlinked).unwrap();

        let store = PersistentTrustAnchorStore::open(&state).unwrap();
        drop(store);
        assert!(!stale.exists());
        assert!(!rollback.exists());
        assert!(unrelated.exists());
        assert!(malformed.exists());
        assert!(
            symlinked
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(symlink_target).unwrap(), b"symlink target");
        assert!(directory.join("root-anchors.json.lock").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_stale_temp_directory_sync_rejects_open_and_allows_later_recovery() {
        let _process_guard = STORE_PROCESS_GUARD.lock().await;
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-stale-sync-failure-{}-{}",
            std::process::id(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("root-anchors.json");
        let anchor_key = key(29, 257);
        let anchors = [anchor(&anchor_key)];
        let mut state = TrustAnchorUpdateState::default();
        state
            .observe_validated_root_rrset(
                100,
                3600,
                std::slice::from_ref(&anchor_key),
                std::slice::from_ref(&anchor_key),
                &[],
                &anchors,
            )
            .unwrap();
        let valid_state = state.encode().unwrap();
        persist_state(&path, &valid_state).unwrap();
        let stale = directory.join(format!(".root-anchors.json.{}.17.tmp", std::process::id()));
        fs::write(&stale, b"interrupted update").unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();

        let result = PersistentTrustAnchorStore::open_with(path.clone(), |state_path| {
            remove_stale_state_temps_with(state_path, |_| {
                Err(std::io::Error::other("injected directory sync failure"))
            })
        });
        let error = match result {
            Ok(store) => {
                drop(store);
                panic!("store opened despite the injected directory sync failure");
            }
            Err(error) => error,
        };
        assert!(matches!(
            error,
            AnchorUpdateError::StateStore(message)
                if message.contains("after stale temporary cleanup")
        ));
        assert!(!stale.exists());
        assert_eq!(
            TrustAnchorUpdateState::decode(&fs::read(&path).unwrap())
                .unwrap()
                .encode()
                .unwrap(),
            valid_state
        );

        let recovered = PersistentTrustAnchorStore::open(&path).unwrap();
        assert_eq!(
            recovered.key_status(&anchor_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(recovered);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_file_lock_rejects_a_second_process_until_store_is_dropped() {
        let _process_guard = STORE_PROCESS_GUARD.blocking_lock();
        const CHILD_MODE: &str = "RDNS_TEST_STATE_LOCK_CHILD_MODE";
        const CHILD_PATH: &str = "RDNS_TEST_STATE_LOCK_PATH";
        if let Ok(mode) = std::env::var(CHILD_MODE) {
            let path = std::env::var_os(CHILD_PATH).expect("child state path");
            let result = PersistentTrustAnchorStore::open(PathBuf::from(path));
            match mode.as_str() {
                "blocked" => assert!(
                    matches!(result, Err(AnchorUpdateError::StateStore(message))
                        if message.contains("already open")),
                    "second process must fail closed while another store holds the lock"
                ),
                "available" => assert!(
                    result.is_ok(),
                    "state lock must be released when the owning process exits"
                ),
                other => panic!("unexpected child mode: {other}"),
            }
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-process-lock-{}-{}",
            std::process::id(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("root-anchors.json");
        let store = PersistentTrustAnchorStore::open(&path).unwrap();

        let run_child = |mode: &str| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("dnssec::anchor_update::tests::state_file_lock_rejects_a_second_process_until_store_is_dropped")
                .arg("--nocapture")
                .env(CHILD_MODE, mode)
                .env(CHILD_PATH, &path)
                .output()
                .unwrap()
        };
        let blocked = run_child("blocked");
        assert!(
            blocked.status.success(),
            "competing process did not fail closed: {}",
            String::from_utf8_lossy(&blocked.stderr)
        );
        drop(store);

        let available = run_child("available");
        assert!(
            available.status.success(),
            "state lock was not released after process exit: {}",
            String::from_utf8_lossy(&available.stderr)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_store_rejects_unsafe_lock_paths_without_following_them() {
        let _process_guard = STORE_PROCESS_GUARD.blocking_lock();
        use std::os::unix::fs::symlink;

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-lock-path-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();

        let state_path = directory.join("root-anchors.json");
        let lock_path = directory.join("root-anchors.json.lock");
        let target = directory.join("unrelated-file");
        let sentinel = b"preserve unrelated file contents";
        fs::write(&target, sentinel).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &lock_path).unwrap();

        assert!(matches!(
            PersistentTrustAnchorStore::open(&state_path),
            Err(AnchorUpdateError::StateStore(_))
        ));
        assert_eq!(fs::read(&target).unwrap(), sentinel);
        assert!(!state_path.exists());

        fs::remove_file(&lock_path).unwrap();
        fs::write(&lock_path, b"private lock placeholder").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(matches!(
            PersistentTrustAnchorStore::open(&state_path),
            Err(AnchorUpdateError::StateStore(message))
                if message.contains("state lock must be a regular file not writable by group or others")
        ));
        assert!(!state_path.exists());

        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let store = PersistentTrustAnchorStore::open(&state_path)
            .expect("a private regular lock file must be accepted");
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_kill_during_partial_state_write_preserves_committed_state() {
        let _process_guard = STORE_PROCESS_GUARD.lock().await;
        use std::os::unix::process::ExitStatusExt;

        const CHILD_MODE: &str = "RDNS_TEST_PARTIAL_STATE_WRITE_CRASH";
        const CHILD_PATH: &str = "RDNS_TEST_PARTIAL_STATE_WRITE_PATH";
        if std::env::var_os(CHILD_MODE).is_some() {
            let path = PathBuf::from(std::env::var_os(CHILD_PATH).expect("child state path"));
            let store = PersistentTrustAnchorStore::open(&path).unwrap();
            let original = key(61, 257);
            let candidate_key = key(62, 257);
            let anchors = [anchor(&original)];
            let mut candidate = TrustAnchorUpdateState::decode(&fs::read(&path).unwrap()).unwrap();
            candidate
                .observe_validated_root_rrset(
                    200,
                    3600,
                    &[original.clone(), candidate_key],
                    std::slice::from_ref(&original),
                    &[],
                    &anchors,
                )
                .unwrap();
            let candidate = candidate.encode().unwrap();
            let result = persist_state_with_io(
                &path,
                &candidate,
                |parent, name, bytes| {
                    write_synced_temp_from_sequence_with(
                        parent,
                        name,
                        bytes,
                        STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
                        |file, bytes| {
                            file.write_all(&bytes[..bytes.len() / 2])?;
                            file.sync_all()?;
                            let partial_temp =
                                fs::read_dir(parent)?.filter_map(Result::ok).find(|entry| {
                                    entry.file_name().to_str().is_some_and(|candidate| {
                                        is_state_temp_name(candidate, name)
                                    })
                                });
                            let partial_temp = partial_temp.ok_or_else(|| {
                                std::io::Error::other("partial state temp was not created")
                            })?;
                            let marker = parent.join("process-kill-marker");
                            fs::write(
                                marker,
                                format!(
                                    "{} {}",
                                    partial_temp.file_name().to_string_lossy(),
                                    partial_temp.metadata()?.len()
                                ),
                            )?;
                            // Ensure the committed state and test marker are
                            // durable before abruptly terminating this process.
                            File::open(parent)?.sync_all()?;
                            // Abruptly terminate while the old state is still
                            // authoritative and the candidate temp is partial.
                            unsafe {
                                nix::libc::kill(nix::libc::getpid(), nix::libc::SIGKILL);
                            }
                            Err(std::io::Error::other("SIGKILL unexpectedly returned"))
                        },
                    )
                },
                |_| Ok(()),
            );
            drop(store);
            panic!("partial-write crash injector returned: {result:?}");
        }

        let directory = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!(
                "rdns-rfc5011-partial-crash-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
        // ./target is absent when CARGO_TARGET_DIR points elsewhere.
        fs::create_dir_all(directory.parent().unwrap()).unwrap();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("root-anchors.json");
        let original = key(61, 257);
        let anchors = [anchor(&original)];
        let mut previous_state = TrustAnchorUpdateState::default();
        previous_state
            .observe_validated_root_rrset(
                100,
                3600,
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                &[],
                &anchors,
            )
            .unwrap();
        let previous = previous_state.encode().unwrap();
        persist_state(&path, &previous).unwrap();

        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("dnssec::anchor_update::tests::process_kill_during_partial_state_write_preserves_committed_state")
            .arg("--nocapture")
            .env(CHILD_MODE, "1")
            .env(CHILD_PATH, &path)
            .output()
            .unwrap();
        assert_eq!(
            child.status.signal(),
            Some(nix::libc::SIGKILL),
            "child must be terminated at the partial-temp-write point: {}",
            String::from_utf8_lossy(&child.stderr)
        );
        let marker = fs::read_to_string(directory.join("process-kill-marker")).unwrap();
        assert!(marker.contains(".root-anchors.json."), "marker={marker}");
        assert_eq!(fs::read(&path).unwrap(), previous);

        let recovered = PersistentTrustAnchorStore::open(&path)
            .expect("restart should reclaim the released process lock");
        assert_eq!(
            recovered.key_status(&original).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(recovered.active_anchors(&anchors).await.len(), 1);
        drop(recovered);
        fs::remove_file(directory.join("process-kill-marker")).unwrap();
        assert_eq!(
            fs::read_dir(&directory).unwrap().count(),
            2,
            "recovery should leave only the state and private lock files"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn state_store_rejects_corrupt_and_symlinked_files() {
        let _process_guard = STORE_PROCESS_GUARD.blocking_lock();
        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-invalid-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let corrupt = directory.join("corrupt.json");
        fs::write(&corrupt, b"{invalid").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&corrupt, fs::Permissions::from_mode(0o600)).unwrap();
        match PersistentTrustAnchorStore::open(&corrupt) {
            Err(error) => assert_eq!(error, AnchorUpdateError::InvalidState),
            Ok(_) => panic!("corrupt trust-anchor state unexpectedly loaded"),
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = directory.join("target.json");
            fs::write(&target, TrustAnchorUpdateState::default().encode().unwrap()).unwrap();
            let link = directory.join("link.json");
            symlink(&target, &link).unwrap();
            assert!(matches!(
                PersistentTrustAnchorStore::open(&link),
                Err(AnchorUpdateError::StateStore(_))
            ));
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_store_rejects_group_writable_files_and_parent_directories() {
        let _process_guard = STORE_PROCESS_GUARD.blocking_lock();
        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-permissions-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            STATE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("state.json");
        fs::write(&path, TrustAnchorUpdateState::default().encode().unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(matches!(
            PersistentTrustAnchorStore::open(&path),
            Err(AnchorUpdateError::StateStore(message))
                if message.contains("state file must not be group- or world-writable")
        ));

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            PersistentTrustAnchorStore::open(&path),
            Err(AnchorUpdateError::StateStore(message))
                if message.contains("state parent must not be group- or world-writable")
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    fn observe(
        state: &mut TrustAnchorUpdateState,
        now: u64,
        keys: &[DnskeyData],
        signer: &DnskeyData,
        anchors: &[TrustAnchor],
    ) -> Result<(), AnchorUpdateError> {
        let revoked: Vec<_> = keys
            .iter()
            .filter(|key| key.is_revoked())
            .cloned()
            .collect();
        state.observe_validated_root_rrset(
            now,
            3600,
            keys,
            std::slice::from_ref(signer),
            &revoked,
            anchors,
        )
    }

    #[tokio::test]
    async fn each_zone_has_its_own_state_that_survives_a_restart() {
        let _process_guard = STORE_PROCESS_GUARD.lock().await;
        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-zones-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let root_path = directory.join("anchors.json");
        let zone = DnsName::from_str("corp.example.").unwrap();
        let (original, added) = (key(120, 257), key(121, 257));
        // A configured key does not need the SEP flag (RFC 4034 section 2.1.1).
        let without_sep = key(122, 256);
        let anchors = [
            TrustAnchor::for_key(&zone, &original),
            TrustAnchor::for_key(&zone, &without_sep),
        ];
        let rrset = [original.clone(), without_sep.clone(), added.clone()];
        let root = PersistentTrustAnchorStore::open(&root_path).unwrap();
        let store = PersistentTrustAnchorStore::open_zone(&root_path, &zone).unwrap();
        for now in [100, 100 + ADD_HOLD_DOWN_SECS] {
            store
                .observe_validated_root_rrset(
                    now,
                    3600,
                    &rrset,
                    &[original.clone(), without_sep.clone()],
                    &[],
                    &anchors,
                )
                .await
                .unwrap();
        }
        drop(store);
        let store = PersistentTrustAnchorStore::open_zone(&root_path, &zone).unwrap();
        let active = store.active_anchors(&anchors).await;
        for key in &rrset {
            assert!(
                active
                    .iter()
                    .any(|anchor| anchor.matches_key_of(&zone, key))
            );
        }
        assert!(root.key_status(&added).await.is_none());
        drop((root, store));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn state_files_of_different_zones_never_collide() {
        let root = Path::new("/state/anchors.json");
        let long = format!("{0}.{0}.{0}.", "a".repeat(60));
        let paths: HashSet<PathBuf> = ["corp.", "corp.lock.", "corp.json.", "corp.json.lock."]
            .into_iter()
            .chain(["a\\/b.", "a\\/c.", &long])
            .flat_map(|zone| {
                let path = zone_state_path(root, &DnsName::from_str(zone).unwrap());
                assert_eq!(path.parent(), root.parent(), "{zone}");
                let mut lock = path.clone().into_os_string();
                lock.push(".lock");
                [path, PathBuf::from(lock)]
            })
            .chain([
                root.to_path_buf(),
                PathBuf::from("/state/anchors.json.lock"),
            ])
            .collect();
        assert_eq!(paths.len(), 2 * 7 + 2);
        assert_eq!(
            zone_state_path(root, &DnsName::from_str("Corp.Example.").unwrap()),
            Path::new("/state/anchors.json.zone-corp.example.json")
        );
    }

    #[test]
    fn key_published_with_and_without_revoke_is_revoked() {
        let (old, other) = (key(123, 257), key(124, 257));
        let anchors = [anchor(&old), anchor(&other)];
        let mut state = TrustAnchorUpdateState::default();
        observe(
            &mut state,
            100,
            &[old.clone(), other.clone()],
            &other,
            &anchors,
        )
        .unwrap();
        let mut gone = old.clone();
        gone.flags |= DNSKEY_FLAG_REVOKE;
        let rrset = [old.clone(), gone, other.clone()];
        observe(&mut state, 200, &rrset, &other, &anchors).unwrap();
        assert_eq!(state.key_status(&old), Some(AnchorKeyStatus::Revoked));
        assert_eq!(state.key_status(&other), Some(AnchorKeyStatus::Valid));
        assert_eq!(state.active_keys().len(), 1);
    }

    /// A zone that changes its key every month fills the table with removed
    /// keys. The oldest one makes room, but not a configured one.
    #[test]
    fn oldest_removed_key_makes_room_for_a_new_one() {
        let (configured, current) = (key(1, 257), key(2, 257));
        let anchors = [anchor(&configured), anchor(&current)];
        let mut state = TrustAnchorUpdateState::default();
        observe(
            &mut state,
            100,
            &[configured.clone(), current.clone()],
            &current,
            &anchors,
        )
        .unwrap();
        let template = state.keys[&key_id(&configured.to_rdata()).unwrap()].clone();
        state
            .keys
            .get_mut(&key_id(&configured.to_rdata()).unwrap())
            .unwrap()
            .status = AnchorKeyStatus::Removed;
        for seed in 3..=MAX_TRACKED_KEYS as u8 {
            let removed = key(seed, 257).to_rdata();
            state.keys.insert(
                key_id(&removed).unwrap(),
                ManagedKey {
                    identity_rdata: removed,
                    status: AnchorKeyStatus::Removed,
                    last_seen: 200 + u64::from(seed),
                    ..template.clone()
                },
            );
        }
        assert_eq!(state.keys.len(), MAX_TRACKED_KEYS);
        let added = key(200, 257);
        observe(
            &mut state,
            1000,
            &[current.clone(), added.clone()],
            &current,
            &anchors,
        )
        .unwrap();
        assert_eq!(state.key_status(&added), Some(AnchorKeyStatus::AddPending));
        assert_eq!(state.key_status(&key(3, 257)), None);
        assert_eq!(
            state.key_status(&key(4, 257)),
            Some(AnchorKeyStatus::Removed)
        );
        assert_eq!(
            state.key_status(&configured),
            Some(AnchorKeyStatus::Removed)
        );
        assert_eq!(state.keys.len(), MAX_TRACKED_KEYS);
    }
}
