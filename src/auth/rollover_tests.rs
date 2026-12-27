//! RFC 6781 §4.1: what a cache may hold together during a rollover must
//! validate, and the waits are no longer than that needs.

use super::rollover::{ParentDs, RolloverAction, RolloverRefusal, RolloverTiming};
use super::signer::tests::{TempKeyDir, policy};
use super::signer::{DenialMode, KeyState, OnlineDnssecSigner, SigningAlgorithm, SigningPolicy};
use super::zone::Zone;
use super::zone_parser;
use crate::auth::cds::CDNSKEY_TYPE;
use crate::dnssec::algorithms::{DnskeyData, RrsigData};
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::RecordType;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const START: u64 = 1_800_000_000;
const TIMING: RolloverTiming = RolloverTiming {
    propagation_secs: 600,
    parent_ds_ttl: 9_000,
    parent_propagation_secs: 300,
};
const DNSKEY_TTL: u32 = 1_800;

/// A key as validators name it.
type Key = (u16, u8);

fn origin() -> DnsName {
    DnsName::from_str("roll.test.").unwrap()
}

fn unsigned_zone(ttl: u32) -> Zone {
    zone_parser::parse_zone_str(
        &format!(
            "$ORIGIN roll.test.\n\
             @ 300 IN SOA ns1 hostmaster 1 3600 900 604800 300\n\
             @ 300 IN NS ns1\n\
             ns1 300 IN A 192.0.2.53\n\
             www {ttl} IN A 192.0.2.80\n"
        ),
        &origin(),
    )
    .unwrap()
}

fn rollover_policy(dir: &Path) -> SigningPolicy {
    SigningPolicy {
        rollover: TIMING,
        dnskey_ttl: DNSKEY_TTL,
        denial: DenialMode::Nsec,
        ..policy(dir.to_path_buf(), SigningAlgorithm::Ed25519)
    }
}

fn raw(rdata: &RData) -> &[u8] {
    match rdata {
        RData::Raw { data, .. } => data,
        other => panic!("raw RDATA expected, got {other:?}"),
    }
}

fn keys_of(zone: &Zone, rtype: RecordType) -> HashSet<Key> {
    zone.lookup(&zone.origin, rtype)
        .map(|rrset| &rrset.records)
        .into_iter()
        .flatten()
        .map(|record| {
            let key = DnskeyData::from_rdata(raw(&record.rdata)).unwrap();
            (key.key_tag(), u8::from(key.algorithm))
        })
        .collect()
}

/// Something that was published for a time, and its TTL in caches.
struct Published<T> {
    from: u64,
    until: u64,
    what: T,
}

fn together<A, B>(a: &Published<A>, b: &Published<B>) -> bool {
    a.from.max(b.from) < a.until.min(b.until)
}

type SignedRrset = ((DnsName, u16), HashSet<Key>);

/// One zone, its parent, and everything that caches saw of them.
struct World {
    signer: OnlineDnssecSigner,
    now: u64,
    versions: Vec<(u64, Zone)>,
    parent: Vec<(u64, HashSet<Key>)>,
    _dir: TempKeyDir,
}

impl World {
    fn new() -> Self {
        let dir = TempKeyDir::new();
        let signer = OnlineDnssecSigner::new(rollover_policy(&dir.0)).unwrap();
        let mut world = Self {
            signer,
            now: START,
            versions: Vec::new(),
            parent: Vec::new(),
            _dir: dir,
        };
        world.publish();
        let ds = world.wanted_ds();
        world.parent.push((START, ds));
        world
    }

    fn publish(&mut self) {
        let zone = unsigned_zone(7_200);
        self.signer.record_zone_ttl(&zone, self.now);
        let signed = self.signer.sign_zone_at(&zone, self.now as u32).unwrap();
        self.versions.push((self.now, signed));
    }

    fn wanted_ds(&self) -> HashSet<Key> {
        self.signer
            .export_ds_records(&origin(), self.now)
            .unwrap()
            .into_iter()
            .filter(|ds| ds.parent == ParentDs::Publish)
            .map(|ds| (ds.key_tag, u8::from(ds.algorithm)))
            .collect()
    }

    /// Take `action` as soon as the server allows it, or `early` seconds
    /// before with `force`.
    fn step(&mut self, action: RolloverAction, early: u64) {
        let name = match action {
            RolloverAction::ActivateZsk => "activate_zsk",
            RolloverAction::PurgeRetired => "purge_retired",
            RolloverAction::DsPublished => "ds_published",
            RolloverAction::FinishKsk { .. } => "finish_ksk_rollover",
            RolloverAction::AdvanceAlgorithm => "advance_algorithm_rollover",
            _ => "",
        };
        let waiting = self
            .signer
            .next_steps(&origin())
            .unwrap()
            .into_iter()
            .find(|step| step.action == name);
        let mut action = action;
        if let Some(step) = waiting {
            assert!(step.not_before_unix > self.now, "{name} has no wait");
            if let RolloverAction::FinishKsk { keep } = &mut action {
                *keep = step.key_tag;
            }
            self.now = step.not_before_unix - 1;
            let refused = self
                .signer
                .rollover(&origin(), action, self.now, false)
                .unwrap_err()
                .downcast::<RolloverRefusal>()
                .unwrap();
            assert_eq!(
                refused,
                RolloverRefusal::TooEarly {
                    not_before_unix: step.not_before_unix,
                    now_unix: self.now
                }
            );
            self.now = step.not_before_unix - early;
        } else {
            assert_eq!(name, "", "{name} is not waited for");
            self.now += 10;
        }
        self.signer
            .rollover(&origin(), action, self.now, early > 0)
            .unwrap();
        if action == RolloverAction::DsPublished {
            let ds = self.wanted_ds();
            assert_eq!(ds.len(), 1);
            self.parent.push((self.now, ds));
        }
        self.publish();
    }

    fn check(&self) -> Result<(), String> {
        let end = |index: usize, ttl: u32| {
            self.versions
                .get(index + 1)
                .map_or(u64::MAX, |(next, _)| next + 600 + u64::from(ttl))
        };
        let mut dnskeys: Vec<Published<(HashSet<Key>, HashSet<Key>)>> = Vec::new();
        let mut data: Vec<Published<SignedRrset>> = Vec::new();
        for (index, (from, zone)) in self.versions.iter().enumerate() {
            let mut signatures: HashMap<(DnsName, u16), HashSet<Key>> = HashMap::new();
            for record in zone.rrsets.values().flat_map(|rrset| &rrset.records) {
                if record.rtype == RecordType::RRSIG {
                    let sig = RrsigData::from_rdata(raw(&record.rdata)).unwrap();
                    signatures
                        .entry((record.name.clone(), sig.type_covered))
                        .or_default()
                        .insert((sig.key_tag, u8::from(sig.algorithm)));
                }
            }
            for ((name, rtype), signers) in signatures {
                let rtype = RecordType::from(rtype);
                let ttl = if rtype == RecordType::SOA {
                    zone.soa_ttl
                } else {
                    zone.lookup(&name, rtype).unwrap().records[0].ttl
                };
                let until = end(index, ttl);
                if rtype == RecordType::DNSKEY {
                    dnskeys.push(Published {
                        from: *from,
                        until,
                        what: (keys_of(zone, RecordType::DNSKEY), signers),
                    });
                } else {
                    data.push(Published {
                        from: *from,
                        until,
                        what: ((name, u16::from(rtype)), signers),
                    });
                }
            }
        }
        // Each algorithm of the DNSKEY RRset has a usable signature.
        for keys in &dnskeys {
            for rrset in data.iter().filter(|rrset| together(keys, rrset)) {
                for algorithm in keys.what.0.iter().map(|key| key.1) {
                    if !(rrset.what.1.intersection(&keys.what.0)).any(|key| key.1 == algorithm) {
                        return Err(format!(
                            "{:?} has no signature of algorithm {algorithm}",
                            rrset.what.0
                        ));
                    }
                }
            }
        }
        // So has each algorithm of the DS RRset, over the DNSKEY RRset.
        for (index, (from, ds)) in self.parent.iter().enumerate() {
            let ds = Published {
                from: *from,
                until: self
                    .parent
                    .get(index + 1)
                    .map_or(u64::MAX, |(next, _)| next + 300 + 9_000),
                what: ds,
            };
            for keys in dnskeys.iter().filter(|keys| together(*keys, &ds)) {
                let (published, signers) = &keys.what;
                if !ds
                    .what
                    .iter()
                    .all(|key| published.contains(key) && signers.contains(key))
                {
                    return Err(format!("DS {:?} does not match {published:?}", ds.what));
                }
            }
        }
        Ok(())
    }
}

/// The rollover validates in every cache when each step is taken as soon as
/// it is allowed, and no longer does when one wait ends a second early.
fn assert_safe_and_tight(actions: &[RolloverAction]) -> World {
    for early in 1..actions.len() {
        let mut world = World::new();
        for (index, action) in actions.iter().enumerate() {
            world.step(*action, u64::from(index == early));
        }
        assert!(world.check().is_err(), "step {early} may come earlier");
    }
    let mut world = World::new();
    for action in actions {
        world.step(*action, 0);
    }
    world.check().unwrap();
    assert_eq!(world.signer.next_steps(&origin()).unwrap(), []);
    assert_eq!(
        keys_of(&world.versions.last().unwrap().1, RecordType::DNSKEY).len(),
        2
    );
    world
}

#[test]
fn rfc6781_zsk_rollover_waits_for_the_caches() {
    assert_safe_and_tight(&[
        RolloverAction::PrepublishZsk,
        RolloverAction::ActivateZsk,
        RolloverAction::PurgeRetired,
    ]);
}

#[test]
fn rfc6781_ksk_rollover_waits_for_the_caches_and_the_parent() {
    assert_safe_and_tight(&[
        RolloverAction::StartKsk,
        RolloverAction::DsPublished,
        RolloverAction::FinishKsk { keep: 0 },
    ]);
}

#[test]
fn rfc6781_algorithm_rollover_validates_in_every_cache() {
    let world = assert_safe_and_tight(&[
        RolloverAction::StartAlgorithm {
            to: SigningAlgorithm::EcdsaP256Sha256,
        },
        RolloverAction::AdvanceAlgorithm,
        RolloverAction::DsPublished,
        RolloverAction::AdvanceAlgorithm,
        RolloverAction::AdvanceAlgorithm,
    ]);
    // RFC 6781 §4.1.4, figure 8: which algorithms each version has in the
    // DNSKEY RRset and in the signatures of the zone data.
    let stages: Vec<_> = world
        .versions
        .iter()
        .map(|(_, zone)| {
            let algorithms = |keys: HashSet<Key>| {
                let mut found: Vec<u8> = keys.into_iter().map(|key| key.1).collect();
                found.sort_unstable();
                found.dedup();
                found
            };
            let signed = zone
                .lookup(
                    &DnsName::from_str("www.roll.test.").unwrap(),
                    RecordType::RRSIG,
                )
                .unwrap()
                .records
                .iter()
                .map(|record| RrsigData::from_rdata(raw(&record.rdata)).unwrap())
                .map(|sig| (sig.key_tag, u8::from(sig.algorithm)))
                .collect();
            (
                algorithms(keys_of(zone, RecordType::DNSKEY)),
                algorithms(signed),
                algorithms(keys_of(zone, CDNSKEY_TYPE)),
            )
        })
        .collect();
    assert_eq!(
        stages,
        [
            (vec![15], vec![15], vec![15]),
            (vec![15], vec![13, 15], vec![15]),
            (vec![13, 15], vec![13, 15], vec![15]),
            (vec![13, 15], vec![13, 15], vec![13]),
            (vec![13], vec![13, 15], vec![13]),
            (vec![13], vec![13], vec![13]),
        ]
    );
}

#[test]
fn rfc6781_algorithm_rollover_can_be_cancelled_before_the_parent_knows() {
    let start = RolloverAction::StartAlgorithm {
        to: SigningAlgorithm::EcdsaP256Sha256,
    };
    let mut world = World::new();
    world.step(start, 0);
    world.step(RolloverAction::CancelAlgorithm, 0);
    assert_eq!(world.signer.next_steps(&origin()).unwrap(), []);

    // With the keys published, their signatures stay for as long as caches
    // may have the DNSKEY RRset with them.
    world.step(start, 0);
    world.step(RolloverAction::AdvanceAlgorithm, 0);
    world.step(RolloverAction::CancelAlgorithm, 0);
    world.step(RolloverAction::AdvanceAlgorithm, 0);
    world.check().unwrap();
    assert_eq!(world.signer.next_steps(&origin()).unwrap(), []);
    let algorithms: HashSet<u8> = keys_of(&world.versions.last().unwrap().1, RecordType::DNSKEY)
        .into_iter()
        .map(|key| key.1)
        .collect();
    assert_eq!(algorithms, HashSet::from([15]));

    // Once the CDS records offer the new KSK, the parent may have it.
    world.step(start, 0);
    world.step(RolloverAction::AdvanceAlgorithm, 0);
    let ready = world.signer.next_steps(&origin()).unwrap()[0].not_before_unix;
    let refused = world
        .signer
        .rollover(&origin(), RolloverAction::CancelAlgorithm, ready, false);
    assert!(refused.unwrap_err().to_string().contains("parent zone"));
}

#[test]
fn rfc6781_ksk_rollover_needs_the_ds_record_at_the_parent() {
    let mut world = World::new();
    let old = *keys_of(&world.versions[0].1, CDNSKEY_TYPE)
        .iter()
        .next()
        .unwrap();
    world.step(RolloverAction::StartKsk, 0);
    let ds = world.signer.next_steps(&origin()).unwrap()[0];
    assert_eq!(ds.action, "ds_published");
    let finish = |keep, at, force| {
        world
            .signer
            .check_rollover(&origin(), RolloverAction::FinishKsk { keep }, at, force)
            .unwrap()
    };
    // Not without a confirmation, however long ago the key was published...
    assert!(matches!(
        finish(ds.key_tag, ds.not_before_unix + 1_000_000, false),
        Err(RolloverRefusal::Conflict(message)) if message.contains("ds_published")
    ));
    // ... but the operator can insist (RFC 6781 §4.2).
    assert_eq!(finish(ds.key_tag, world.now, true), Ok(()));
    // Going back is possible until the CDS records offer the new key.
    assert_eq!(finish(old.0, ds.not_before_unix - 1, false), Ok(()));
    assert!(finish(old.0, ds.not_before_unix, false).is_err());
    assert!(finish(1, world.now, true).is_err() || ds.key_tag == 1 || old.0 == 1);

    // The records for the parent change by themselves when the wait ends.
    let zone = &world.versions.last().unwrap().1;
    assert_eq!(keys_of(zone, CDNSKEY_TYPE), HashSet::from([old]));
    assert!(
        !world
            .signer
            .needs_resign(zone, ds.not_before_unix as u32 - 1)
    );
    assert!(world.signer.needs_resign(zone, ds.not_before_unix as u32));
    let next = world
        .signer
        .sign_zone_at(&unsigned_zone(300), ds.not_before_unix as u32)
        .unwrap();
    assert_eq!(
        keys_of(&next, CDNSKEY_TYPE),
        HashSet::from([(ds.key_tag, 15)])
    );
    assert!(!world.signer.needs_resign(&next, ds.not_before_unix as u32));
}

#[test]
fn rfc6781_rollovers_do_not_overlap_an_algorithm_change() {
    let mut world = World::new();
    let algorithm = RolloverAction::StartAlgorithm {
        to: SigningAlgorithm::EcdsaP256Sha256,
    };
    let refused = |world: &World, action| {
        world
            .signer
            .check_rollover(&origin(), action, world.now + 1_000_000, true)
            .unwrap()
            .is_err()
    };
    for action in [
        RolloverAction::ActivateZsk,
        RolloverAction::DsPublished,
        RolloverAction::AdvanceAlgorithm,
        RolloverAction::CancelAlgorithm,
        RolloverAction::StartAlgorithm {
            to: SigningAlgorithm::Ed25519,
        },
    ] {
        assert!(refused(&world, action), "{action:?}");
    }
    world.step(RolloverAction::PrepublishZsk, 0);
    assert!(refused(&world, algorithm));
    world.step(RolloverAction::ActivateZsk, 0);
    assert!(refused(&world, algorithm));
    world.step(RolloverAction::PurgeRetired, 0);
    world.step(algorithm, 0);
    for action in [
        RolloverAction::PrepublishZsk,
        RolloverAction::StartKsk,
        algorithm,
    ] {
        assert!(refused(&world, action), "{action:?}");
    }
    // A restart in the middle keeps the state and the wait.
    let steps = world.signer.next_steps(&origin()).unwrap();
    let reloaded = OnlineDnssecSigner::new(world.signer.policy().clone()).unwrap();
    assert_eq!(reloaded.next_steps(&origin()).unwrap(), steps);
}

/// A TTL that was lowered shortly before still counts.
#[test]
fn rfc6781_a_rollover_waits_for_the_ttl_that_caches_saw() {
    let dir = TempKeyDir::new();
    let signer = OnlineDnssecSigner::new(rollover_policy(&dir.0)).unwrap();
    signer.record_zone_ttl(&unsigned_zone(86_400), START);
    signer.record_zone_ttl(&unsigned_zone(300), START + 1_000);
    let run = |action, now| signer.rollover(&origin(), action, now, false).unwrap();
    run(RolloverAction::PrepublishZsk, START + 1_000);
    run(RolloverAction::ActivateZsk, START + 1_000 + 1_800 + 600);
    assert_eq!(
        signer.next_steps(&origin()).unwrap()[0].not_before_unix,
        START + 1_000 + 86_400 + 600
    );
}

/// Key files of earlier releases have no times: a published or active key
/// counts from its creation, a retired one from the first start.
#[test]
fn key_files_of_earlier_releases_get_their_waits() {
    let dir = TempKeyDir::new();
    let signer = OnlineDnssecSigner::new(rollover_policy(&dir.0)).unwrap();
    let now = super::signer::current_unix_secs();
    signer
        .rollover(&origin(), RolloverAction::PrepublishZsk, START, false)
        .unwrap();
    signer
        .rollover(&origin(), RolloverAction::ActivateZsk, START, true)
        .unwrap();
    signer
        .rollover(&origin(), RolloverAction::PrepublishZsk, START, false)
        .unwrap();
    let path = std::fs::read_dir(&dir.0)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let bundle = file.as_object_mut().unwrap();
    bundle.remove("zone_ttl");
    bundle.remove("dnskey_ttl");
    for key in bundle["keys"].as_array_mut().unwrap() {
        let key = key.as_object_mut().unwrap();
        key.remove("state_since_unix");
        key.remove("not_before_unix");
        key.remove("ds_published_at_unix");
    }
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();

    let steps = |zone_ttl| {
        let signer = OnlineDnssecSigner::new(rollover_policy(&dir.0)).unwrap();
        signer.record_zone_ttl(&unsigned_zone(zone_ttl), now);
        let steps = signer.next_steps(&origin()).unwrap();
        assert_eq!(steps[0].action, "activate_zsk");
        assert_eq!(steps[0].not_before_unix, START + 1_800 + 600);
        assert_eq!(steps[1].action, "purge_retired");
        steps[1].not_before_unix
    };
    let first = steps(7_200);
    assert!(
        (now..now + 60).contains(&(first - 7_200 - 600)),
        "{first} {now}"
    );
    assert_eq!(steps(7_200), first);
}

/// An earlier release could leave a zone whose KSK and ZSK have different
/// algorithms: a key that leaves still signs until caches forget its algorithm.
#[test]
fn a_last_key_of_an_algorithm_keeps_signing_after_it_leaves() {
    let dir = TempKeyDir::new();
    let ecdsa = SigningPolicy {
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        ..rollover_policy(&dir.0)
    };
    let signer = OnlineDnssecSigner::new(ecdsa).unwrap();
    let mut bundle = signer.ensure_zone_keys(&origin()).unwrap();
    bundle.keys[1] = super::signer::StoredDnssecKey::generate(
        super::signer::KeyRole::Zsk,
        SigningAlgorithm::Ed25519,
    )
    .unwrap();
    let ed25519 = super::signer::StoredDnssecKey::generate(
        super::signer::KeyRole::Ksk,
        SigningAlgorithm::Ed25519,
    )
    .unwrap();
    bundle.keys.push(ed25519);
    let step = |bundle: &mut super::signer::ZoneKeyBundle| {
        bundle
            .check(RolloverAction::AdvanceAlgorithm, &TIMING, START, true)
            .unwrap();
        bundle
            .apply(
                RolloverAction::AdvanceAlgorithm,
                SigningAlgorithm::Ed25519,
                &TIMING,
                START,
                true,
            )
            .unwrap();
    };
    step(&mut bundle);
    let states: Vec<_> = bundle.keys.iter().map(|key| key.state).collect();
    assert_eq!(
        states,
        [KeyState::Withdrawn, KeyState::Active, KeyState::Active]
    );
    step(&mut bundle);
    assert_eq!(bundle.keys.len(), 2);
}
