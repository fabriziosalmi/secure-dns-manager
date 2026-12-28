use super::signer::{OnlineDnssecSigner, current_unix_secs};
use super::transfer::{ZoneDelta, ZoneJournal};
use super::zone::Zone;
use super::zone_parser;
use super::zone_tree::{ZoneSourceVersion, ZoneTree};
use crate::protocol::name::DnsName;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

/// Manages all loaded zones. Thread-safe via RwLock for read-heavy workloads.
#[derive(Clone)]
pub struct ZoneCatalog {
    inner: Arc<RwLock<ZoneTree>>,
    journal: Arc<ZoneJournal>,
    notify_tx: Arc<RwLock<Option<tokio::sync::mpsc::Sender<DnsName>>>>,
    signer: Arc<RwLock<Option<Arc<OnlineDnssecSigner>>>>,
    /// Zones pulled from a primary. The configured zone source (directory or
    /// PostgreSQL) does not hold them, so its reloads must not remove them.
    secondary: Arc<RwLock<HashSet<DnsName>>>,
}

impl ZoneCatalog {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(ZoneTree::new())),
            journal: Arc::new(ZoneJournal::new()),
            notify_tx: Arc::new(RwLock::new(None)),
            signer: Arc::new(RwLock::new(None)),
            secondary: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    /// Access the bounded IXFR delta journal.
    pub fn journal(&self) -> &Arc<ZoneJournal> {
        &self.journal
    }

    /// Declare a zone as pulled from a primary: only its refresh and expire
    /// timers may remove it.
    pub fn mark_secondary(&self, origin: DnsName) {
        self.secondary.write().insert(origin);
    }

    /// Whether the zone is pulled from a primary.
    pub fn is_secondary(&self, origin: &DnsName) -> bool {
        self.secondary.read().contains(origin)
    }

    /// Attach an online authoritative DNSSEC signer so every loaded, reloaded,
    /// or PostgreSQL-synced zone matching the signer's policy is signed
    /// transparently before publication.
    pub fn set_signer(&self, signer: Arc<OnlineDnssecSigner>) {
        *self.signer.write() = Some(signer);
    }

    /// Return the active online DNSSEC signer, if configured.
    pub fn signer(&self) -> Option<Arc<OnlineDnssecSigner>> {
        self.signer.read().clone()
    }

    /// Immediately re-sign a single loaded zone (bumping SOA serial by 1 so
    /// IXFR deltas and outbound NOTIFY propagate the refreshed signatures).
    /// Returns `Ok(true)` if the zone was re-signed, or `Ok(false)` if not loaded.
    pub fn resign_zone(&self, origin: &DnsName) -> anyhow::Result<bool> {
        let Some(signer) = self.signer.read().clone() else {
            anyhow::bail!("online DNSSEC signing is not enabled");
        };
        let Some(current) = self.find_zone(origin).filter(|z| &z.origin == origin) else {
            return Ok(false);
        };
        let mut next_input = (*current).clone();
        next_input.soa.serial = next_input.soa.serial.wrapping_add(1);
        signer.record_zone_ttl(&next_input, current_unix_secs());
        let signed = signer.sign_zone(&next_input)?;
        self.insert_presigned(signed);
        Ok(true)
    }

    /// Whether a zone with this origin is signed online when it is loaded.
    pub fn signs_zone(&self, origin: &DnsName) -> bool {
        self.signer
            .read()
            .as_ref()
            .is_some_and(|signer| signer.should_sign(origin))
    }

    /// Sign `zone` as a load would and discard the result: an error means
    /// the zone could be stored but not served signed.
    pub fn check_signing(&self, zone: &Zone) -> anyhow::Result<()> {
        let Some(signer) = self.signer.read().clone() else {
            return Ok(());
        };
        if !signer.should_sign(&zone.origin) {
            return Ok(());
        }
        signer.sign_zone(zone).map(|_| ())
    }

    /// The delegation problems that the loaded version of `zone` does not have,
    /// so that the log names each of them once and not at every change.
    fn new_delegation_problems(&self, zone: &Zone) -> Vec<String> {
        let mut problems = zone.delegation_problems();
        if !problems.is_empty()
            && let Some(current) = self
                .find_zone(&zone.origin)
                .filter(|current| current.origin == zone.origin)
        {
            let known = current.delegation_problems();
            problems.retain(|problem| !known.contains(problem));
        }
        problems
    }

    fn maybe_sign_zone(&self, zone: Zone) -> anyhow::Result<Zone> {
        let signer = self
            .signer
            .read()
            .clone()
            .filter(|signer| signer.should_sign(&zone.origin));
        for problem in super::cds::problems(&zone, signer.is_some()) {
            tracing::warn!(zone = %zone.origin, problem, "CDS or CDNSKEY records need attention");
        }
        for problem in self.new_delegation_problems(&zone) {
            tracing::warn!(zone = %zone.origin, problem, "Zone data needs attention (RFC 1035 section 5.2)");
        }
        match signer {
            Some(signer) => {
                signer.record_zone_ttl(&zone, current_unix_secs());
                signer.sign_zone(&zone)
            }
            None => Ok(zone),
        }
    }

    /// Re-sign any loaded zone whose RRSIGs are approaching expiration,
    /// bumping the SOA serial atomically so IXFR and outbound NOTIFY propagate
    /// the refreshed signatures.
    pub fn resign_expiring_zones(&self, now_unix: u32) -> usize {
        let Some(signer) = self.signer.read().clone() else {
            return 0;
        };
        let origins = self.zone_names();
        let mut resigned = 0usize;
        for origin in origins {
            if !signer.should_sign(&origin) {
                continue;
            }
            let Some(current) = self.find_zone(&origin).filter(|z| z.origin == origin) else {
                continue;
            };
            if !signer.needs_resign(&current, now_unix) {
                continue;
            }
            let mut next_input = (*current).clone();
            next_input.soa.serial = next_input.soa.serial.wrapping_add(1);
            match signer.sign_zone_at(&next_input, now_unix) {
                Ok(signed) => {
                    self.insert_presigned(signed);
                    resigned += 1;
                }
                Err(err) => {
                    tracing::error!(
                        zone = %origin,
                        error = %err,
                        "Scheduled DNSSEC re-signing failed; keeping existing signed snapshot"
                    );
                }
            }
        }
        resigned
    }

    /// Attach a bounded outbound RFC 1996 NOTIFY sender triggered whenever a
    /// zone snapshot is replaced with a newer SOA serial.
    pub fn set_notify_sender(&self, tx: tokio::sync::mpsc::Sender<DnsName>) {
        *self.notify_tx.write() = Some(tx);
    }

    /// RFC 6672 §2.4: "a server ought to refuse to load a zone subordinate to
    /// the owner of a DNAME record in the ancestor zone". The two zones can
    /// have different owners and load in any order, so the zone is served to
    /// those who ask this server for it, and the log says who will not.
    fn warn_if_hidden(tree: &ZoneTree, origin: &DnsName) {
        if let Some(parent) = tree.zone_with_dname_above(origin) {
            tracing::warn!(
                zone = %origin,
                parent = %parent,
                "A DNAME in the parent zone redirects every name of this zone; resolvers that start at the parent do not reach it (RFC 6672 section 2.4)"
            );
        }
    }

    fn emit_zone_change(&self, old: Option<Arc<Zone>>, new: &Zone) {
        if let Some(prev) = old {
            self.journal.record_transition(&prev, new);
            if super::transfer::serial_gt(new.soa.serial, prev.soa.serial)
                && let Some(tx) = self.notify_tx.read().as_ref()
            {
                match tx.try_send(new.origin.clone()) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(origin)) => {
                        crate::metrics::record_notify_dropped();
                        tracing::warn!(zone = %origin, "outbound NOTIFY queue is full; dropping wakeup");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(origin)) => {
                        crate::metrics::record_notify_dropped();
                        tracing::warn!(zone = %origin, "outbound NOTIFY queue is closed; dropping wakeup");
                    }
                }
            }
        }
    }

    /// Look up contiguous RFC 1995 IXFR deltas bridging `from_serial` to `to_serial`.
    pub fn journal_deltas(
        &self,
        origin: &DnsName,
        from_serial: u32,
        to_serial: u32,
    ) -> Option<Vec<ZoneDelta>> {
        self.journal.deltas_since(origin, from_serial, to_serial)
    }

    /// Return `(entry_count, oldest_from_serial, newest_to_serial)` for `origin`.
    pub fn journal_summary(&self, origin: &DnsName) -> (usize, Option<u32>, Option<u32>) {
        self.journal.summary(origin)
    }

    /// Load all zone files from a directory.
    /// Expects files named like "example.com.zone".
    pub fn load_directory(&self, dir: &Path) -> anyhow::Result<usize> {
        let mut count = 0;

        if !dir.exists() {
            tracing::warn!(path = %dir.display(), "Zone directory does not exist");
            return Ok(0);
        }

        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.extension().and_then(|e| e.to_str()) != Some("zone") {
                continue;
            }

            // Derive origin from filename: "example.com.zone" -> "example.com"
            let origin_str = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| anyhow::anyhow!("Invalid zone filename: {}", path.display()))?;

            let origin = DnsName::from_str(origin_str)
                .map_err(|e| anyhow::anyhow!("Invalid zone name '{}': {}", origin_str, e))?;

            match zone_parser::parse_zone_file(&path, &origin) {
                Ok(zone) => {
                    let record_count = zone.record_count();
                    tracing::info!(
                        zone = %origin,
                        records = record_count,
                        "Loaded zone"
                    );
                    self.insert(zone);
                    count += 1;
                }
                Err(e) => {
                    tracing::error!(
                        zone = %origin,
                        path = %path.display(),
                        error = %e,
                        "Failed to load zone"
                    );
                }
            }
        }

        Ok(count)
    }

    /// Atomically reload all `*.zone` files from `dir`.
    ///
    /// Every zone file is parsed into a staging `ZoneTree` first. If `dir` is
    /// unreadable or any zone file fails to parse, the existing live catalog is
    /// kept untouched and an error is returned. Secondary zones have no file
    /// and are kept.
    pub fn reload_directory(&self, dir: &Path) -> anyhow::Result<usize> {
        let mut next = ZoneTree::new();
        let mut count = 0usize;

        for entry in std::fs::read_dir(dir)
            .map_err(|e| anyhow::anyhow!("cannot read zone directory {}: {e}", dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("zone") {
                continue;
            }
            let origin_str = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| anyhow::anyhow!("Invalid zone filename: {}", path.display()))?;
            let origin = DnsName::from_str(origin_str)
                .map_err(|e| anyhow::anyhow!("Invalid zone name '{}': {}", origin_str, e))?;
            let zone = zone_parser::parse_zone_file(&path, &origin).map_err(|e| {
                anyhow::anyhow!(
                    "failed to parse zone '{}' from {}: {e}",
                    origin,
                    path.display()
                )
            })?;
            let zone = self.maybe_sign_zone(zone).map_err(|e| {
                anyhow::anyhow!(
                    "failed to sign zone '{}' from {}: {e}",
                    origin,
                    path.display()
                )
            })?;
            next.insert(zone);
            count += 1;
        }

        let mut changed: Vec<(Arc<Zone>, DnsName)> = Vec::new();
        {
            let mut tree = self.inner.write();
            for origin in self.secondary.read().iter() {
                if next.find_zone(origin).is_none_or(|z| z.origin != *origin)
                    && let Some(pulled) = tree.find_zone(origin).filter(|z| z.origin == *origin)
                {
                    next.insert(Zone::clone(pulled));
                }
            }
            for origin in next.zone_names().into_iter().cloned().collect::<Vec<_>>() {
                Self::warn_if_hidden(&next, &origin);
                if let (Some(prev), Some(curr)) = (tree.find_zone(&origin), next.find_zone(&origin))
                    && prev.origin == origin
                    && curr.origin == origin
                {
                    self.journal.record_transition(prev, curr);
                    if super::transfer::serial_gt(curr.soa.serial, prev.soa.serial) {
                        changed.push((Arc::clone(curr), origin));
                    }
                }
            }
            *tree = next;
        }
        if let Some(tx) = self.notify_tx.read().as_ref() {
            for (_, origin) in changed {
                match tx.try_send(origin) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(origin)) => {
                        crate::metrics::record_notify_dropped();
                        tracing::warn!(zone = %origin, "outbound NOTIFY queue is full during reload; dropping wakeup");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(origin)) => {
                        crate::metrics::record_notify_dropped();
                        tracing::warn!(zone = %origin, "outbound NOTIFY queue is closed during reload; dropping wakeup");
                    }
                }
            }
        }
        tracing::info!(zones = count, dir = %dir.display(), "Atomically reloaded zone files");
        Ok(count)
    }

    /// Insert or replace a zone, applying online DNSSEC signing when configured.
    pub fn insert(&self, zone: Zone) {
        let zone = match self.maybe_sign_zone(zone) {
            Ok(signed) => signed,
            Err(err) => {
                tracing::error!(error = %err, "Online DNSSEC signing failed on zone insert; skipping update");
                return;
            }
        };
        self.insert_presigned(zone);
    }

    fn insert_presigned(&self, zone: Zone) {
        let origin = zone.origin.clone();
        let (prev, curr) = {
            let mut tree = self.inner.write();
            let prev = tree
                .find_zone(&origin)
                .filter(|z| z.origin == origin)
                .map(Arc::clone);
            tree.insert(zone);
            Self::warn_if_hidden(&tree, &origin);
            let curr = tree
                .find_zone(&origin)
                .filter(|z| z.origin == origin)
                .map(Arc::clone);
            (prev, curr)
        };
        if let Some(curr) = curr {
            self.emit_zone_change(prev, &curr);
        }
    }

    /// Insert a PostgreSQL snapshot unless it would replace a newer revision.
    pub fn insert_versioned(&self, mut zone: Zone, zone_id: i64, revision: i64) -> bool {
        let origin = zone.origin.clone();
        {
            let tree = self.inner.read();
            if let Some(current) = tree.source_version(&origin) {
                let current_generation = (current.zone_id, current.revision);
                let incoming_generation = (zone_id, revision);
                if current_generation > incoming_generation
                    || (current_generation == incoming_generation && !current.active)
                {
                    return false;
                }
            }
        }
        zone = match self.maybe_sign_zone(zone) {
            Ok(signed) => signed,
            Err(err) => {
                tracing::error!(
                    zone = %origin,
                    error = %err,
                    "Online DNSSEC signing failed on PostgreSQL zone snapshot; keeping last-known-good snapshot"
                );
                return false;
            }
        };
        let (prev, curr) = {
            let mut tree = self.inner.write();
            let incoming = ZoneSourceVersion {
                zone_id,
                revision,
                active: true,
            };
            if let Some(current) = tree.source_version(&origin) {
                let current_generation = (current.zone_id, current.revision);
                let incoming_generation = (zone_id, revision);
                if current_generation > incoming_generation
                    || (current_generation == incoming_generation && !current.active)
                {
                    return false;
                }
            }
            let prev = tree
                .find_zone(&origin)
                .filter(|z| z.origin == origin)
                .map(Arc::clone);
            tree.set_source_version(origin.clone(), incoming);
            zone.source_zone_id = Some(zone_id);
            zone.source_revision = Some(revision);
            tree.insert(zone);
            Self::warn_if_hidden(&tree, &origin);
            let curr = tree
                .find_zone(&origin)
                .filter(|z| z.origin == origin)
                .map(Arc::clone);
            (prev, curr)
        };
        if let Some(curr) = curr {
            self.emit_zone_change(prev, &curr);
        }
        true
    }

    /// Remove a database-backed zone while preserving its revision watermark.
    pub fn remove_versioned(&self, origin: &DnsName, zone_id: i64, revision: i64) -> bool {
        let mut tree = self.inner.write();
        let incoming_generation = (zone_id, revision);
        if tree
            .source_version(origin)
            .is_some_and(|current| (current.zone_id, current.revision) > incoming_generation)
        {
            return false;
        }
        tree.set_source_version(
            origin.clone(),
            ZoneSourceVersion {
                zone_id,
                revision,
                active: false,
            },
        );
        tree.remove(origin);
        true
    }

    /// Remove an absent zone and tombstone the latest known database version.
    pub fn remove_missing(&self, origin: &DnsName) {
        let mut tree = self.inner.write();
        if let Some(mut version) = tree.source_version(origin) {
            version.active = false;
            tree.set_source_version(origin.clone(), version);
        }
        tree.remove(origin);
    }

    pub fn has_database_version(&self, origin: &DnsName, zone_id: i64, revision: i64) -> bool {
        self.inner
            .read()
            .source_version(origin)
            .is_some_and(|version| {
                version.active && version.zone_id == zone_id && version.revision == revision
            })
    }

    /// Find the zone that is authoritative for a given name. The result is
    /// the served snapshot itself, shared: the read lock is held only to
    /// copy the pointer, and a reload never changes a snapshot in place.
    pub fn find_zone(&self, name: &DnsName) -> Option<Arc<Zone>> {
        let tree = self.inner.read();
        tree.find_zone(name).map(Arc::clone)
    }

    /// Origin of the zone that is authoritative for a name, without cloning
    /// the zone.
    pub fn find_zone_origin(&self, name: &DnsName) -> Option<DnsName> {
        let tree = self.inner.read();
        tree.find_zone(name).map(|zone| zone.origin.clone())
    }

    /// Find the closest loaded ancestor zone, excluding an exact origin match.
    pub fn find_parent_zone(&self, name: &DnsName) -> Option<Arc<Zone>> {
        let tree = self.inner.read();
        tree.find_parent_zone(name).map(Arc::clone)
    }

    /// List all zone origins.
    pub fn zone_names(&self) -> Vec<DnsName> {
        let tree = self.inner.read();
        tree.zone_names().into_iter().cloned().collect()
    }

    /// Number of loaded zones.
    pub fn zone_count(&self) -> usize {
        let tree = self.inner.read();
        tree.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::engine::{AuthEngine, AuthResult};
    use crate::protocol::rdata::RData;
    use crate::protocol::rdata::SoaData;
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn revisioned_test_zone(revision: u32, prefix: [u8; 3]) -> Zone {
        let origin = DnsName::from_str("example.com").unwrap();
        let mut zone = Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns1.example.com").unwrap(),
                rname: DnsName::from_str("admin.example.com").unwrap(),
                serial: revision,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            3600,
        );
        let owner = DnsName::from_str("www.example.com").unwrap();
        for last_octet in [1, 2] {
            zone.add_record(ResourceRecord {
                name: owner.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], last_octet)),
            })
            .unwrap();
        }
        zone
    }

    #[test]
    fn delegation_problems_are_reported_once() {
        let catalog = ZoneCatalog::new();
        let origin = DnsName::from_str("example.test").unwrap();
        let zone = |extra: &str| {
            let text = format!("$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns.other.test.\n{extra}");
            zone_parser::parse_zone_str(&text, &origin).unwrap()
        };
        let broken = zone("sub NS ns.sub\n");
        assert_eq!(catalog.new_delegation_problems(&broken).len(), 1);
        catalog.insert(broken);
        let changed = zone("sub NS ns.sub\nwww A 192.0.2.1\n");
        assert!(catalog.new_delegation_problems(&changed).is_empty());
        let worse = zone("sub NS ns.sub\ntwo NS ns.two\n");
        assert_eq!(catalog.new_delegation_problems(&worse).len(), 1);
    }

    #[test]
    fn concurrent_authoritative_queries_observe_only_complete_zone_rrsets() {
        // Prediction: while 1,000 whole-zone revisions replace the served
        // catalog entry, every authoritative A answer is exactly the old
        // two-address RRset or the new two-address RRset. No query can see an
        // empty or mixed RRset.
        const READERS: usize = 4;
        const QUERIES_PER_READER: usize = 2_500;
        const REVISIONS: u32 = 1_000;
        let catalog = ZoneCatalog::new();
        assert!(catalog.insert_versioned(revisioned_test_zone(1, [192, 0, 2]), 7, 1));
        let engine = AuthEngine::new(catalog.clone());
        let name = DnsName::from_str("www.example.com").unwrap();
        let barrier = Arc::new(Barrier::new(READERS + 1));
        let old_rrset = vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        let new_rrset = vec![
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2),
        ];

        let readers: Vec<_> = (0..READERS)
            .map(|_| {
                let engine = engine.clone();
                let barrier = Arc::clone(&barrier);
                let name = name.clone();
                let old_rrset = old_rrset.clone();
                let new_rrset = new_rrset.clone();
                thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..QUERIES_PER_READER {
                        let AuthResult::Answer(message) =
                            engine.query(&name, RecordType::A, RecordClass::IN, false)
                        else {
                            panic!("the active zone must answer the query");
                        };
                        let mut actual: Vec<_> = message
                            .answers
                            .iter()
                            .map(|record| match &record.rdata {
                                RData::A(address) => *address,
                                _ => panic!("the A RRset must contain only A RDATA"),
                            })
                            .collect();
                        actual.sort_unstable();
                        assert!(
                            actual == old_rrset || actual == new_rrset,
                            "query observed a partial or mixed RRset: {actual:?}"
                        );
                    }
                })
            })
            .collect();

        barrier.wait();
        for revision in 2..=(REVISIONS + 1) {
            let prefix = if revision % 2 == 0 {
                [198, 51, 100]
            } else {
                [192, 0, 2]
            };
            assert!(catalog.insert_versioned(
                revisioned_test_zone(revision, prefix),
                7,
                i64::from(revision),
            ));
        }
        for reader in readers {
            reader.join().unwrap();
        }
    }

    /// ARCH-007 with shared snapshots: while one writer reloads ascending
    /// revisions and another keeps offering a stale one, every reader sees
    /// the SOA serial (equal to the revision) only move forward, and the
    /// stale revision is never installed.
    #[test]
    fn reloads_while_querying_never_serve_an_older_revision() {
        const READERS: usize = 4;
        const QUERIES_PER_READER: usize = 2_000;
        const REVISIONS: u32 = 500;
        let catalog = ZoneCatalog::new();
        assert!(catalog.insert_versioned(revisioned_test_zone(2, [192, 0, 2]), 7, 2));
        let engine = AuthEngine::new(catalog.clone());
        let apex = DnsName::from_str("example.com").unwrap();
        let barrier = Arc::new(Barrier::new(READERS + 2));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let readers: Vec<_> = (0..READERS)
            .map(|_| {
                let engine = engine.clone();
                let barrier = Arc::clone(&barrier);
                let apex = apex.clone();
                thread::spawn(move || {
                    barrier.wait();
                    let mut last = 0u32;
                    for _ in 0..QUERIES_PER_READER {
                        let AuthResult::Answer(message) =
                            engine.query(&apex, RecordType::SOA, RecordClass::IN, false)
                        else {
                            panic!("the active zone must answer the query");
                        };
                        let RData::SOA(soa) = &message.answers[0].rdata else {
                            panic!("the apex SOA query must return the SOA");
                        };
                        assert!(
                            soa.serial >= last,
                            "revision went backwards: {} after {last}",
                            soa.serial
                        );
                        last = soa.serial;
                    }
                })
            })
            .collect();
        let stale = {
            let catalog = catalog.clone();
            let barrier = Arc::clone(&barrier);
            let done = Arc::clone(&done);
            thread::spawn(move || {
                barrier.wait();
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    assert!(
                        !catalog.insert_versioned(revisioned_test_zone(1, [203, 0, 113]), 7, 1),
                        "a stale revision must not replace a newer one"
                    );
                }
            })
        };

        barrier.wait();
        for revision in 3..=(REVISIONS + 2) {
            assert!(catalog.insert_versioned(
                revisioned_test_zone(revision, [198, 51, 100]),
                7,
                i64::from(revision),
            ));
        }
        for reader in readers {
            reader.join().unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        stale.join().unwrap();
        let served = catalog.find_zone(&apex).unwrap();
        assert_eq!(served.source_revision, Some(i64::from(REVISIONS + 2)));
        assert_eq!(served.soa.serial, REVISIONS + 2);
    }

    #[test]
    fn test_catalog_insert_find() {
        let catalog = ZoneCatalog::new();

        let origin = DnsName::from_str("example.com").unwrap();
        let zone = Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns1.example.com").unwrap(),
                rname: DnsName::from_str("admin.example.com").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            3600,
        );

        catalog.insert(zone);
        assert_eq!(catalog.zone_count(), 1);

        let found = catalog.find_zone(&DnsName::from_str("www.example.com").unwrap());
        assert!(found.is_some());
        assert_eq!(found.unwrap().origin, origin);
    }

    #[test]
    fn older_database_snapshot_cannot_replace_newer_zone_revision() {
        let catalog = ZoneCatalog::new();
        let origin = DnsName::from_str("example.com").unwrap();
        let mut newer = Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns1.example.com").unwrap(),
                rname: DnsName::from_str("admin.example.com").unwrap(),
                serial: 8,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            3600,
        );
        newer.soa.mname = DnsName::from_str("new-ns.example.com").unwrap();
        assert!(catalog.insert_versioned(newer, 42, 8));

        let older = Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns1.example.com").unwrap(),
                rname: DnsName::from_str("admin.example.com").unwrap(),
                serial: 7,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            3600,
        );
        assert!(!catalog.insert_versioned(older, 42, 7));
        let served = catalog.find_zone(&origin).unwrap();
        assert_eq!(served.source_revision, Some(8));
        assert_eq!(served.soa.serial, 8);
        assert!(!catalog.remove_versioned(&origin, 42, 7));
        assert!(catalog.remove_versioned(&origin, 42, 9));
        assert!(catalog.find_zone(&origin).is_none());
        assert!(!catalog.insert_versioned(
            Zone::new(
                origin.clone(),
                SoaData {
                    mname: DnsName::from_str("ns1.example.com").unwrap(),
                    rname: DnsName::from_str("admin.example.com").unwrap(),
                    serial: 8,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                },
                3600,
            ),
            42,
            8,
        ));
        assert!(catalog.insert_versioned(
            Zone::new(
                origin.clone(),
                SoaData {
                    mname: DnsName::from_str("ns1.example.com").unwrap(),
                    rname: DnsName::from_str("admin.example.com").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                },
                3600,
            ),
            43,
            1,
        ));
    }

    /// A secondary zone has no file: a reload keeps the pulled copy, while a
    /// zone whose file is gone is still removed.
    #[test]
    fn reload_directory_keeps_secondary_zones() {
        let dir =
            std::env::temp_dir().join(format!("rdns-catalog-secondary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let catalog = ZoneCatalog::new();
        let pulled = DnsName::from_str("corp.local").unwrap();
        let removed = DnsName::from_str("removed.example").unwrap();
        for origin in [&pulled, &removed] {
            catalog.insert(
                zone_parser::parse_zone_str(
                    "$TTL 300\n@ IN SOA ns1 hostmaster 7 3600 900 604800 300\n@ IN NS ns1\n",
                    origin,
                )
                .unwrap(),
            );
        }
        catalog.mark_secondary(pulled.clone());

        assert_eq!(catalog.reload_directory(&dir).unwrap(), 0);
        assert_eq!(catalog.find_zone(&pulled).unwrap().soa.serial, 7);
        assert!(catalog.find_zone(&removed).is_none());

        // SOA EXPIRE still removes it.
        catalog.remove_missing(&pulled);
        assert_eq!(catalog.reload_directory(&dir).unwrap(), 0);
        assert!(catalog.find_zone(&pulled).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_directory_swaps_atomically_and_preserves_last_known_good_on_error() {
        let dir =
            std::env::temp_dir().join(format!("rdns-catalog-reload-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let zone_path = dir.join("example.com.zone");
        std::fs::write(
            &zone_path,
            "$TTL 300\n@ IN SOA ns1.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns1.example.com.\nwww IN A 192.0.2.1\n",
        )
        .unwrap();

        let catalog = ZoneCatalog::new();
        assert_eq!(catalog.reload_directory(&dir).unwrap(), 1);
        let origin = DnsName::from_str("example.com").unwrap();
        assert_eq!(catalog.find_zone(&origin).unwrap().soa.serial, 1);

        // Write a malformed zone file alongside a valid update: reload must reject
        // the batch and preserve serial 1 without publishing partial updates.
        std::fs::write(
            &zone_path,
            "$TTL 300\n@ IN SOA ns1.example.com. hostmaster.example.com. 2 3600 900 604800 300\n@ IN NS ns1.example.com.\nwww IN A 192.0.2.2\n",
        )
        .unwrap();
        let broken_path = dir.join("broken.example.zone");
        std::fs::write(&broken_path, "this is not a valid zone file\n").unwrap();

        assert!(catalog.reload_directory(&dir).is_err());
        assert_eq!(
            catalog.find_zone(&origin).unwrap().soa.serial,
            1,
            "last-known-good zone must remain active after a failed reload"
        );
        assert_eq!(catalog.zone_count(), 1);

        // Remove the broken file and reload: serial 2 is published atomically.
        std::fs::remove_file(&broken_path).unwrap();
        assert_eq!(catalog.reload_directory(&dir).unwrap(), 1);
        assert_eq!(catalog.find_zone(&origin).unwrap().soa.serial, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_and_reordered_versioned_updates_never_regress_revision_under_burst() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;

        let origin = DnsName::from_str("burst.example.com").unwrap();
        let catalog = ZoneCatalog::new();
        let make_rev = |rev: i64| {
            Zone::new(
                origin.clone(),
                SoaData {
                    mname: DnsName::from_str("ns1.burst.example.com").unwrap(),
                    rname: DnsName::from_str("admin.burst.example.com").unwrap(),
                    serial: rev as u32,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                },
                3600,
            )
        };

        assert!(catalog.insert_versioned(make_rev(1), 100, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let reader_catalog = catalog.clone();
        let reader_origin = origin.clone();
        let reader_stop = stop.clone();

        let reader = thread::spawn(move || {
            let mut max_seen = 0i64;
            while !reader_stop.load(Ordering::Relaxed) {
                if let Some(zone) = reader_catalog.find_zone(&reader_origin) {
                    let rev = zone.source_revision.unwrap_or(0);
                    assert!(
                        rev >= max_seen,
                        "served catalog regressed from revision {max_seen} to {rev}"
                    );
                    assert_eq!(zone.soa.serial, rev as u32);
                    max_seen = rev;
                }
            }
            max_seen
        });

        // Deliver duplicated, coalesced, and out-of-order snapshots across threads.
        let schedule = [5, 3, 5, 12, 8, 2, 19, 12, 15, 20, 19, 7, 20];
        let handles: Vec<_> = schedule
            .iter()
            .copied()
            .map(|rev| {
                let c = catalog.clone();
                let z = make_rev(rev);
                thread::spawn(move || {
                    let _ = c.insert_versioned(z, 100, rev);
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        // Final delivery of stale snapshot must be rejected.
        assert!(!catalog.insert_versioned(make_rev(19), 100, 19));
        // Duplicate delivery of current revision is idempotent and keeps serial 20.
        assert!(catalog.insert_versioned(make_rev(20), 100, 20));

        stop.store(true, Ordering::Relaxed);
        let _ = reader.join().unwrap();

        let final_zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(final_zone.source_revision, Some(20));
        assert_eq!(final_zone.soa.serial, 20);
    }

    #[test]
    fn arch001_in_memory_catalog_answers_queries_without_storage_and_scales_boundedly() {
        use crate::auth::AuthEngine;
        use crate::auth::engine::AuthResult;
        use crate::protocol::Rcode;
        use std::net::Ipv4Addr;

        // Populate 64 zones x 64 A records (4,096 records total) purely in memory.
        let catalog = ZoneCatalog::new();
        for z in 0..64u32 {
            let origin = DnsName::from_str(&format!("z{z}.arch001.test.")).unwrap();
            let mut zone = Zone::new(
                origin.clone(),
                SoaData {
                    mname: DnsName::from_str(&format!("ns1.z{z}.arch001.test.")).unwrap(),
                    rname: DnsName::from_str(&format!("hostmaster.z{z}.arch001.test.")).unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604_800,
                    minimum: 300,
                },
                300,
            );
            zone.add_record(ResourceRecord {
                name: origin.clone(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::NS(DnsName::from_str(&format!("ns1.z{z}.arch001.test.")).unwrap()),
            })
            .unwrap();
            for r in 0..64u8 {
                zone.add_record(ResourceRecord {
                    name: DnsName::from_str(&format!("h{r}.z{z}.arch001.test.")).unwrap(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, r)),
                })
                .unwrap();
            }
            catalog.insert(zone);
        }
        assert_eq!(catalog.zone_count(), 64);

        let engine = AuthEngine::new(catalog);
        // Verify fast, storage-free lookups across first, middle, and last zones.
        for (z, r) in [(0u32, 0u8), (31, 42), (63, 63)] {
            let qname = DnsName::from_str(&format!("h{r}.z{z}.arch001.test.")).unwrap();
            let AuthResult::Answer(resp) =
                engine.query(&qname, RecordType::A, RecordClass::IN, false)
            else {
                panic!("expected authoritative answer for {qname}");
            };
            assert_eq!(resp.header.rcode, Rcode::NoError);
            assert!(matches!(
                resp.answers.first().map(|rr| &rr.rdata),
                Some(RData::A(ip)) if *ip == Ipv4Addr::new(192, 0, 2, r)
            ));
        }
    }

    #[test]
    fn arch004_failed_zone_file_reload_preserves_last_known_good_catalog() {
        use crate::auth::AuthEngine;
        use crate::auth::engine::AuthResult;
        use std::net::Ipv4Addr;

        let dir = std::env::temp_dir().join(format!(
            "rdns-arch004-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let alpha_path = dir.join("alpha.test.zone");
        let beta_path = dir.join("beta.test.zone");
        let valid_alpha = "$ORIGIN alpha.test.\n\
            @ 300 IN SOA ns1.alpha.test. hostmaster.alpha.test. 1 3600 900 604800 300\n\
            @ 300 IN NS ns1.alpha.test.\n\
            www 300 IN A 192.0.2.10\n";
        let valid_beta = "$ORIGIN beta.test.\n\
            @ 300 IN SOA ns1.beta.test. hostmaster.beta.test. 1 3600 900 604800 300\n\
            @ 300 IN NS ns1.beta.test.\n\
            www 300 IN A 192.0.2.20\n";
        std::fs::write(&alpha_path, valid_alpha).unwrap();
        std::fs::write(&beta_path, valid_beta).unwrap();

        let catalog = ZoneCatalog::new();
        assert_eq!(catalog.load_directory(&dir).unwrap(), 2);
        let engine = AuthEngine::new(catalog.clone());

        let assert_a = |qname: &str, expected: Ipv4Addr| {
            let name = DnsName::from_str(qname).unwrap();
            let AuthResult::Answer(resp) =
                engine.query(&name, RecordType::A, RecordClass::IN, false)
            else {
                panic!("expected authoritative answer for {qname}");
            };
            assert!(matches!(
                resp.answers.first().map(|rr| &rr.rdata),
                Some(RData::A(ip)) if *ip == expected
            ));
        };
        assert_a("www.alpha.test.", Ipv4Addr::new(192, 0, 2, 10));
        assert_a("www.beta.test.", Ipv4Addr::new(192, 0, 2, 20));

        // Break-test 1: syntax error in alpha.test.zone must fail reload and keep BOTH zones live.
        std::fs::write(
            &alpha_path,
            "$ORIGIN alpha.test.\nwww 300 IN A not-an-ip-address\n",
        )
        .unwrap();
        assert!(
            catalog.reload_directory(&dir).is_err(),
            "corrupted zone file must fail directory reload"
        );
        assert_eq!(catalog.zone_count(), 2);
        assert_a("www.alpha.test.", Ipv4Addr::new(192, 0, 2, 10));
        assert_a("www.beta.test.", Ipv4Addr::new(192, 0, 2, 20));

        // Break-test 2: broken $INCLUDE directive must also fail reload and preserve last-known-good.
        std::fs::write(
            &alpha_path,
            "$ORIGIN alpha.test.\n$INCLUDE nonexistent-file.zone\n",
        )
        .unwrap();
        assert!(catalog.reload_directory(&dir).is_err());
        assert_a("www.alpha.test.", Ipv4Addr::new(192, 0, 2, 10));
        assert_a("www.beta.test.", Ipv4Addr::new(192, 0, 2, 20));

        // Recovery: repairing alpha.test.zone publishes the new version cleanly.
        let repaired_alpha = "$ORIGIN alpha.test.\n\
            @ 300 IN SOA ns1.alpha.test. hostmaster.alpha.test. 2 3600 900 604800 300\n\
            @ 300 IN NS ns1.alpha.test.\n\
            www 300 IN A 192.0.2.99\n";
        std::fs::write(&alpha_path, repaired_alpha).unwrap();
        assert_eq!(catalog.reload_directory(&dir).unwrap(), 2);
        assert_a("www.alpha.test.", Ipv4Addr::new(192, 0, 2, 99));
        assert_a("www.beta.test.", Ipv4Addr::new(192, 0, 2, 20));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
