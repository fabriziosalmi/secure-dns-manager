//! Key rollovers of the online signer: the steps of RFC 6781 §4.1 and the
//! time that has to pass between them (RFC 6781 §4.1.4, RFC 7583 §3).
//!
//! A step removes something that a cache may still need, so it is refused
//! until everything published before the previous step has expired.
//!
//! | Rollover | Steps |
//! |---|---|
//! | ZSK, pre-publication | publish the key; sign with it; remove the old key |
//! | KSK, double signature | publish the key and sign with both; DS at the parent; remove the old key |
//! | Algorithm, conservative | sign the zone with both; publish the new keys; DS at the parent; remove the old keys; remove their signatures |

use super::signer::{KeyRole, KeyState, SigningAlgorithm, StoredDnssecKey, ZoneKeyBundle};
use serde::{Deserialize, Serialize};

/// Delays that the server cannot observe (RFC 7583 §2: Dprp, DprpP, TTLds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloverTiming {
    /// Time until every server of the zone has a new version.
    pub propagation_secs: u32,
    /// TTL of the DS records in the parent zone.
    pub parent_ds_ttl: u32,
    /// Time until every server of the parent zone has a new version.
    pub parent_propagation_secs: u32,
}

impl Default for RolloverTiming {
    fn default() -> Self {
        Self {
            propagation_secs: 3_600,
            parent_ds_ttl: 86_400,
            parent_propagation_secs: 3_600,
        }
    }
}

/// The TTL that was published, and until when a cache may hold a record with
/// a higher one from before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TtlHistory {
    ttl: u32,
    older_until_unix: u64,
}

impl TtlHistory {
    /// Note the TTL in force from `now`. Returns whether anything changed.
    pub fn record(&mut self, ttl: u32, now: u64) -> bool {
        if ttl < self.ttl {
            self.older_until_unix = self.older_until_unix.max(now + u64::from(self.ttl));
        }
        let changed = ttl != self.ttl;
        self.ttl = ttl;
        changed
    }

    /// When the last record published before `since` has left the caches.
    fn expired_at(&self, since: u64) -> u64 {
        self.older_until_unix.max(since + u64::from(self.ttl))
    }
}

/// A change of the keys of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverAction {
    PrepublishZsk,
    ActivateZsk,
    PurgeRetired,
    StartKsk,
    /// The operator saw the DS record of the new KSK, and only that, on
    /// every server of the parent zone.
    DsPublished,
    FinishKsk {
        keep: u16,
    },
    StartAlgorithm {
        to: SigningAlgorithm,
    },
    AdvanceAlgorithm,
    CancelAlgorithm,
}

/// What a step did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RolloverOutcome {
    pub new_key_tag: Option<u16>,
    pub purged: Option<usize>,
}

/// Why a step was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloverRefusal {
    /// Caches may still need what the step removes.
    TooEarly { not_before_unix: u64, now_unix: u64 },
    /// The step does not fit the state of the keys.
    Conflict(String),
}

impl std::fmt::Display for RolloverRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooEarly {
                not_before_unix,
                now_unix,
            } => write!(
                f,
                "caches may still hold data from before the previous step: this step is possible in {} seconds",
                not_before_unix.saturating_sub(*now_unix)
            ),
            Self::Conflict(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for RolloverRefusal {}

fn conflict(message: impl Into<String>) -> RolloverRefusal {
    RolloverRefusal::Conflict(message.into())
}

/// A step that a rollover in progress waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextStep {
    pub action: &'static str,
    pub key_tag: u16,
    pub not_before_unix: u64,
}

/// What the parent zone should do with the DS records of a KSK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentDs {
    /// It should have them.
    Publish,
    /// Not yet: a cache may still have the DNSKEY RRset without this key.
    Wait,
    /// The DS records of the new KSK replace them.
    Remove,
}

impl ZoneKeyBundle {
    fn in_state(&self, state: KeyState) -> impl Iterator<Item = &StoredDnssecKey> {
        self.keys.iter().filter(move |key| key.state == state)
    }

    fn active(&self, role: KeyRole) -> impl Iterator<Item = &StoredDnssecKey> {
        self.in_state(KeyState::Active)
            .filter(move |key| key.role == role)
    }

    /// The KSK that takes over, while the previous one is still there.
    fn incoming_ksk(&self) -> Option<&StoredDnssecKey> {
        (self.active(KeyRole::Ksk).count() > 1)
            .then(|| self.active(KeyRole::Ksk).last())
            .flatten()
    }

    /// The incoming KSK when it brings another algorithm to the whole zone.
    fn incoming_algorithm(&self) -> Option<&StoredDnssecKey> {
        self.incoming_ksk().filter(|new| {
            self.active(KeyRole::Ksk)
                .any(|key| key.algorithm != new.algorithm)
                && self
                    .active(KeyRole::Zsk)
                    .any(|key| key.algorithm == new.algorithm)
        })
    }

    fn algorithm_rollover_in_progress(&self) -> bool {
        self.incoming_algorithm().is_some()
            || self
                .keys
                .iter()
                .any(|key| matches!(key.state, KeyState::Introduced | KeyState::Withdrawn))
    }

    /// When the step after the one that gave `key` its state is safe.
    fn ready_at(&self, key: &StoredDnssecKey, timing: &RolloverTiming) -> u64 {
        key.not_before_unix
            .unwrap_or_else(|| self.expired_after(key.state, key.state_since_unix(), timing))
    }

    /// When what was published before `since` has expired, for a key that got
    /// `state` then.
    fn expired_after(&self, state: KeyState, since: u64, timing: &RolloverTiming) -> u64 {
        let dnskey = self.dnskey_ttl.expired_at(since);
        let expired = match state {
            // The DNSKEY RRset changed.
            KeyState::Published | KeyState::Active | KeyState::Withdrawn => dnskey,
            // The signatures of the zone changed.
            KeyState::Retired | KeyState::Introduced => dnskey.max(self.zone_ttl.expired_at(since)),
        };
        expired + u64::from(timing.propagation_secs)
    }

    /// The steps that the rollovers in progress wait for.
    pub fn next_steps(&self, timing: &RolloverTiming) -> Vec<NextStep> {
        let mut steps = Vec::new();
        for (state, action) in [
            (KeyState::Published, "activate_zsk"),
            (KeyState::Introduced, "advance_algorithm_rollover"),
            (KeyState::Withdrawn, "advance_algorithm_rollover"),
        ] {
            if let Some(key) = self
                .in_state(state)
                .max_by_key(|key| self.ready_at(key, timing))
            {
                steps.push(NextStep {
                    action,
                    key_tag: key.key_tag,
                    not_before_unix: self.ready_at(key, timing),
                });
            }
        }
        // Each retired key can go as soon as its own signatures have expired.
        if let Some(key) = self
            .in_state(KeyState::Retired)
            .min_by_key(|key| self.ready_at(key, timing))
        {
            steps.push(NextStep {
                action: "purge_retired",
                key_tag: key.key_tag,
                not_before_unix: self.ready_at(key, timing),
            });
        }
        if let Some(new) = self.incoming_ksk() {
            let (action, not_before_unix) = match new.ds_published_at_unix {
                None => ("ds_published", self.ready_at(new, timing)),
                Some(at) => (
                    if self.incoming_algorithm().is_some() {
                        "advance_algorithm_rollover"
                    } else {
                        "finish_ksk_rollover"
                    },
                    at + u64::from(timing.parent_ds_ttl)
                        + u64::from(timing.parent_propagation_secs),
                ),
            };
            steps.push(NextStep {
                action,
                key_tag: new.key_tag,
                not_before_unix,
            });
        }
        steps
    }

    /// The active KSKs, each with what the parent should do with its DS records.
    pub fn parent_ds(
        &self,
        timing: &RolloverTiming,
        now: u64,
    ) -> Vec<(&StoredDnssecKey, ParentDs)> {
        let incoming = self.incoming_ksk().map(|new| {
            let ready = new.ds_published_at_unix.is_some() || now >= self.ready_at(new, timing);
            (new.key_tag, ready)
        });
        self.active(KeyRole::Ksk)
            .map(|key| {
                let parent = match incoming {
                    None => ParentDs::Publish,
                    Some((tag, true)) if tag == key.key_tag => ParentDs::Publish,
                    Some((tag, false)) if tag == key.key_tag => ParentDs::Wait,
                    Some((_, true)) => ParentDs::Remove,
                    Some((_, false)) => ParentDs::Publish,
                };
                (key, parent)
            })
            .collect()
    }

    /// The KSKs whose DS records the parent should have now.
    pub fn wanted_by_parent(
        &self,
        timing: &RolloverTiming,
        now: u64,
    ) -> impl Iterator<Item = &StoredDnssecKey> {
        self.parent_ds(timing, now)
            .into_iter()
            .filter(|(_, parent)| *parent == ParentDs::Publish)
            .map(|(key, _)| key)
    }

    /// Whether `action` may be taken now. `force` skips the waits and the
    /// confirmation of the DS records: after a key compromise it can be right
    /// to break validation for a while (RFC 6781 §4.2).
    pub fn check(
        &self,
        action: RolloverAction,
        timing: &RolloverTiming,
        now: u64,
        force: bool,
    ) -> Result<(), RolloverRefusal> {
        let step = |name: &str| {
            self.next_steps(timing)
                .into_iter()
                .find(|step| step.action == name)
        };
        let waited = |not_before_unix: u64| {
            if force || now >= not_before_unix {
                Ok(())
            } else {
                Err(RolloverRefusal::TooEarly {
                    not_before_unix,
                    now_unix: now,
                })
            }
        };
        let no_algorithm_rollover = || {
            if self.algorithm_rollover_in_progress() {
                Err(conflict(
                    "the zone is changing its algorithm: finish or cancel that first",
                ))
            } else {
                Ok(())
            }
        };
        let ds_not_confirmed = || {
            conflict(
                "the DS record of the new KSK is not confirmed: check it on every server of the parent zone, then run ds_published",
            )
        };
        let not_offered = |new: &StoredDnssecKey| {
            if force || (new.ds_published_at_unix.is_none() && now < self.ready_at(new, timing)) {
                Ok(())
            } else {
                Err(conflict(format!(
                    "the parent zone may already have the DS record of the new KSK {}: complete the rollover, then start another one",
                    new.key_tag
                )))
            }
        };
        match action {
            RolloverAction::PrepublishZsk => no_algorithm_rollover(),
            RolloverAction::ActivateZsk => match step("activate_zsk") {
                Some(step) => waited(step.not_before_unix),
                None => Err(conflict("the zone has no pre-published ZSK")),
            },
            RolloverAction::PurgeRetired => {
                step("purge_retired").map_or(Ok(()), |step| waited(step.not_before_unix))
            }
            RolloverAction::StartKsk => {
                no_algorithm_rollover()?;
                match self.incoming_ksk() {
                    Some(new) => Err(conflict(format!(
                        "the rollover to KSK {} is still in progress",
                        new.key_tag
                    ))),
                    None => Ok(()),
                }
            }
            RolloverAction::DsPublished => {
                let new = self
                    .incoming_ksk()
                    .ok_or_else(|| conflict("no KSK waits for a DS record in the parent zone"))?;
                if new.ds_published_at_unix.is_some() {
                    return Err(conflict(format!(
                        "the DS record of KSK {} is already confirmed",
                        new.key_tag
                    )));
                }
                waited(self.ready_at(new, timing))
            }
            RolloverAction::FinishKsk { keep } => {
                no_algorithm_rollover()?;
                if !self.active(KeyRole::Ksk).any(|key| key.key_tag == keep) {
                    return Err(conflict(format!("the zone has no active KSK {keep}")));
                }
                match self.incoming_ksk() {
                    None => Ok(()),
                    Some(new) if new.key_tag != keep => not_offered(new),
                    Some(_) => match step("finish_ksk_rollover") {
                        Some(step) => waited(step.not_before_unix),
                        None if force => Ok(()),
                        None => Err(ds_not_confirmed()),
                    },
                }
            }
            RolloverAction::StartAlgorithm { to } => {
                if self.keys.iter().any(|key| key.state != KeyState::Active)
                    || self.incoming_ksk().is_some()
                {
                    return Err(conflict(
                        "a key rollover of this zone is still in progress: finish it first",
                    ));
                }
                if self.keys.iter().any(|key| key.algorithm == to) {
                    return Err(conflict("the zone already has a key of this algorithm"));
                }
                Ok(())
            }
            RolloverAction::AdvanceAlgorithm => match step("advance_algorithm_rollover") {
                Some(step) => waited(step.not_before_unix),
                None if self.incoming_algorithm().is_none() => {
                    Err(conflict("the zone is not changing its algorithm"))
                }
                None if force => Ok(()),
                None => Err(ds_not_confirmed()),
            },
            RolloverAction::CancelAlgorithm => {
                if self.in_state(KeyState::Introduced).next().is_some() {
                    return Ok(());
                }
                let new = self.incoming_algorithm().ok_or_else(|| {
                    conflict("the zone has no algorithm change that can be cancelled")
                })?;
                if self
                    .active(KeyRole::Zsk)
                    .all(|key| key.algorithm == new.algorithm)
                {
                    return Err(conflict(
                        "the zone has no other ZSK to go back to: complete the rollover",
                    ));
                }
                not_offered(new)
            }
        }
    }

    /// Take a step that [`Self::check`] allows.
    pub fn apply(
        &mut self,
        action: RolloverAction,
        configured: SigningAlgorithm,
        timing: &RolloverTiming,
        now: u64,
        force: bool,
    ) -> anyhow::Result<RolloverOutcome> {
        let mut outcome = RolloverOutcome::default();
        match action {
            RolloverAction::PrepublishZsk => {
                let algorithm = self.rollover_algorithm(KeyRole::Zsk, configured);
                outcome.new_key_tag = Some(self.add_key(
                    KeyRole::Zsk,
                    algorithm,
                    KeyState::Published,
                    timing,
                    now,
                )?);
            }
            RolloverAction::ActivateZsk => {
                self.change_state(timing, now, |key| match (key.role, key.state) {
                    (KeyRole::Zsk, KeyState::Active) => Some(KeyState::Retired),
                    (KeyRole::Zsk, KeyState::Published) => Some(KeyState::Active),
                    _ => None,
                });
            }
            RolloverAction::PurgeRetired => {
                let due: Vec<u16> = self
                    .in_state(KeyState::Retired)
                    .filter(|key| force || now >= self.ready_at(key, timing))
                    .map(|key| key.key_tag)
                    .collect();
                self.keys
                    .retain(|key| key.state != KeyState::Retired || !due.contains(&key.key_tag));
                outcome.purged = Some(due.len());
            }
            RolloverAction::StartKsk => {
                let algorithm = self.rollover_algorithm(KeyRole::Ksk, configured);
                outcome.new_key_tag =
                    Some(self.add_key(KeyRole::Ksk, algorithm, KeyState::Active, timing, now)?);
            }
            RolloverAction::DsPublished => {
                let tag = self.incoming_ksk().map(|key| key.key_tag);
                for key in &mut self.keys {
                    if key.role == KeyRole::Ksk && Some(key.key_tag) == tag {
                        key.ds_published_at_unix = Some(now);
                    }
                }
            }
            RolloverAction::FinishKsk { keep } => {
                self.withdraw(timing, now, |key| {
                    key.role == KeyRole::Ksk && key.key_tag != keep
                });
            }
            RolloverAction::StartAlgorithm { to } => {
                outcome.new_key_tag =
                    Some(self.add_key(KeyRole::Zsk, to, KeyState::Introduced, timing, now)?);
            }
            RolloverAction::AdvanceAlgorithm => {
                let introduced = self
                    .in_state(KeyState::Introduced)
                    .next()
                    .map(|key| key.algorithm);
                if let Some(algorithm) = introduced {
                    self.change_state(timing, now, |key| {
                        (key.state == KeyState::Introduced).then_some(KeyState::Active)
                    });
                    outcome.new_key_tag = Some(self.add_key(
                        KeyRole::Ksk,
                        algorithm,
                        KeyState::Active,
                        timing,
                        now,
                    )?);
                } else if let Some(algorithm) = self.incoming_algorithm().map(|key| key.algorithm) {
                    self.withdraw(timing, now, |key| key.algorithm != algorithm);
                } else {
                    outcome.purged = Some(self.in_state(KeyState::Withdrawn).count());
                    self.keys.retain(|key| key.state != KeyState::Withdrawn);
                }
            }
            RolloverAction::CancelAlgorithm => {
                if let Some(algorithm) = self.incoming_algorithm().map(|key| key.algorithm) {
                    self.withdraw(timing, now, |key| key.algorithm == algorithm);
                } else {
                    // No DNSKEY RRset had these keys: nothing needs their signatures.
                    self.keys.retain(|key| key.state != KeyState::Introduced);
                }
            }
        }
        Ok(outcome)
    }

    fn add_key(
        &mut self,
        role: KeyRole,
        algorithm: SigningAlgorithm,
        state: KeyState,
        timing: &RolloverTiming,
        now: u64,
    ) -> anyhow::Result<u16> {
        // Steps name a key by its tag, so a zone has no two keys with the same.
        let mut key = loop {
            let key = StoredDnssecKey::generate(role, algorithm)?;
            if self.keys.iter().all(|other| other.key_tag != key.key_tag) {
                break key;
            }
        };
        key.created_at_unix = now;
        key.state = state;
        key.state_since_unix = Some(now);
        key.not_before_unix = Some(self.expired_after(state, now, timing));
        let tag = key.key_tag;
        self.keys.push(key);
        Ok(tag)
    }

    fn change_state(
        &mut self,
        timing: &RolloverTiming,
        now: u64,
        next: impl Fn(&StoredDnssecKey) -> Option<KeyState>,
    ) {
        for index in 0..self.keys.len() {
            if let Some(state) = next(&self.keys[index]) {
                let not_before = self.expired_after(state, now, timing);
                let key = &mut self.keys[index];
                key.state = state;
                key.state_since_unix = Some(now);
                key.not_before_unix = Some(not_before);
            }
        }
    }

    /// Take keys out of the DNSKEY RRset. Caches keep the earlier RRset for
    /// its TTL, and with it the rule that every RRset has a signature of each
    /// algorithm in it (RFC 4035 §2.2): for an algorithm that leaves, the keys
    /// that sign the zone go on signing (RFC 6781 §4.1.4).
    fn withdraw(
        &mut self,
        timing: &RolloverTiming,
        now: u64,
        leaves: impl Fn(&StoredDnssecKey) -> bool,
    ) {
        let mut covered: Vec<SigningAlgorithm> = self
            .keys
            .iter()
            .filter(|key| key.state == KeyState::Active && !leaves(key))
            .map(|key| key.algorithm)
            .collect();
        let mut signers = Vec::new();
        for role in [KeyRole::Zsk, KeyRole::Ksk] {
            let found: Vec<_> = self
                .active(role)
                .filter(|key| leaves(key) && !covered.contains(&key.algorithm))
                .map(|key| (key.key_tag, key.algorithm))
                .collect();
            for (tag, algorithm) in found {
                signers.push(tag);
                covered.push(algorithm);
            }
        }
        self.keys
            .retain(|key| !leaves(key) || signers.contains(&key.key_tag));
        self.change_state(timing, now, |key| {
            leaves(key).then_some(KeyState::Withdrawn)
        });
    }
}
