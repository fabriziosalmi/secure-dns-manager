use super::entry::{CacheEntry, CacheKey};
use crate::fasthash::{FxBuildHasher, fx_hash};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// Number of cache shards. Power of 2 for fast modulo.
const NUM_SHARDS: usize = 256;

#[derive(Debug, Clone, serde::Serialize)]
pub struct CacheStats {
    pub entries: usize,
    pub max_entries: usize,
    pub estimated_bytes: usize,
    pub max_estimated_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub insertions: u64,
    pub rejected_admissions: u64,
    pub evictions: u64,
    pub flushes: u64,
}

/// One cached entry and its position in the shard's insertion order.
struct Slot {
    entry: Arc<CacheEntry>,
    seq: u64,
}

/// One shard: the entries, plus their insertion order for eviction.
///
/// Every insert or replacement appends `(key, seq)` to `order` and stamps the
/// slot with the same `seq`. An element of `order` whose `seq` no longer
/// matches its key's slot belongs to a key that was replaced or removed since;
/// eviction skips it. `compact_if_needed` keeps such elements fewer than the
/// live entries plus a small constant, so `order` stays `O(len)` and taking
/// the oldest entry is `O(1)` amortized.
struct Shard {
    map: HashMap<Arc<CacheKey>, Slot, FxBuildHasher>,
    order: VecDeque<(Arc<CacheKey>, u64)>,
    next_seq: u64,
}

impl Shard {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            map: HashMap::with_capacity_and_hasher(capacity, FxBuildHasher::default()),
            order: VecDeque::with_capacity(capacity),
            next_seq: 0,
        }
    }

    #[inline]
    fn get(&self, key: &CacheKey) -> Option<&Arc<CacheEntry>> {
        self.map.get(key).map(|slot| &slot.entry)
    }

    #[inline]
    fn len(&self) -> usize {
        self.map.len()
    }

    fn values(&self) -> impl Iterator<Item = &Arc<CacheEntry>> {
        self.map.values().map(|slot| &slot.entry)
    }

    /// Insert or replace `key`, which becomes the newest entry of the shard.
    /// Returns the entry it replaced.
    fn upsert(&mut self, key: CacheKey, entry: Arc<CacheEntry>) -> Option<Arc<CacheEntry>> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let existing = self
            .map
            .get_key_value(&key)
            .map(|(shared, _)| shared.clone());
        let (shared, replaced) = match existing {
            Some(shared) => {
                let slot = self.map.get_mut(&key).expect("key was just found");
                slot.seq = seq;
                (shared, Some(std::mem::replace(&mut slot.entry, entry)))
            }
            None => {
                let shared = Arc::new(key);
                self.map.insert(shared.clone(), Slot { entry, seq });
                (shared, None)
            }
        };
        self.order.push_back((shared, seq));
        self.compact_if_needed();
        replaced
    }

    fn remove(&mut self, key: &CacheKey) -> Option<Arc<CacheEntry>> {
        let removed = self.map.remove(key).map(|slot| slot.entry);
        if removed.is_some() {
            self.compact_if_needed();
        }
        removed
    }

    /// Remove and return the entry inserted or replaced longest ago.
    fn pop_oldest(&mut self) -> Option<Arc<CacheEntry>> {
        while let Some((key, seq)) = self.order.pop_front() {
            if self.map.get(&*key).is_some_and(|slot| slot.seq == seq) {
                return self.map.remove(&*key).map(|slot| slot.entry);
            }
        }
        None
    }

    fn retain(&mut self, mut keep: impl FnMut(&CacheKey, &CacheEntry) -> bool) {
        self.map.retain(|key, slot| keep(key, &slot.entry));
        self.compact_if_needed();
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() > 2 * self.map.len() + 32 {
            let map = &self.map;
            self.order
                .retain(|(key, seq)| map.get(&**key).is_some_and(|slot| slot.seq == *seq));
        }
    }
}

/// High-performance sharded DNS cache using parking_lot RwLock.
/// Optimized for read-heavy workloads (cache hits are ~99% of queries).
#[derive(Clone)]
pub struct FastCacheStore {
    inner: Arc<FastCacheInner>,
}

struct FastCacheInner {
    shards: Vec<RwLock<Shard>>,
    max_entries: usize,
    max_estimated_bytes: usize,
    entry_count: AtomicUsize,
    estimated_bytes: AtomicUsize,
    eviction_lock: Mutex<()>,
    evict_cursor: AtomicUsize,
    max_ttl: AtomicU32,
    negative_ttl: AtomicU32,
    /// Seconds past expiry that expired entries remain eligible for
    /// serve-stale (RFC 8767). Zero ⇒ feature disabled; entries evicted
    /// at expiry like a non-serve-stale cache.
    stale_window_secs: AtomicU32,
    hits: AtomicU64,
    misses: AtomicU64,
    insertions: AtomicU64,
    rejected_admissions: AtomicU64,
    evictions: AtomicU64,
    flushes: AtomicU64,
    invalidation_epoch: AtomicU64,
}

impl FastCacheStore {
    /// Test constructor. The second argument is the former positive TTL
    /// floor; it is ignored because the cache never raises a received TTL.
    #[cfg(test)]
    pub fn new(max_entries: usize, _ignored_min_ttl: u32, max_ttl: u32, negative_ttl: u32) -> Self {
        Self::with_memory_limit(
            max_entries,
            super::DEFAULT_MAX_ESTIMATED_BYTES,
            max_ttl,
            negative_ttl,
        )
    }

    pub fn with_memory_limit(
        max_entries: usize,
        max_estimated_bytes: usize,
        max_ttl: u32,
        negative_ttl: u32,
    ) -> Self {
        let per_shard = max_entries / NUM_SHARDS + 1;
        let shards = (0..NUM_SHARDS)
            .map(|_| RwLock::new(Shard::with_capacity(per_shard / 4)))
            .collect();

        Self {
            inner: Arc::new(FastCacheInner {
                shards,
                max_entries,
                max_estimated_bytes,
                entry_count: AtomicUsize::new(0),
                estimated_bytes: AtomicUsize::new(0),
                eviction_lock: Mutex::new(()),
                evict_cursor: AtomicUsize::new(0),
                max_ttl: AtomicU32::new(max_ttl),
                negative_ttl: AtomicU32::new(negative_ttl),
                stale_window_secs: AtomicU32::new(0),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
                insertions: AtomicU64::new(0),
                rejected_admissions: AtomicU64::new(0),
                evictions: AtomicU64::new(0),
                flushes: AtomicU64::new(0),
                invalidation_epoch: AtomicU64::new(0),
            }),
        }
    }

    /// Configured positive maximum TTL ceiling in seconds.
    #[inline]
    pub fn max_ttl(&self) -> u32 {
        self.inner.max_ttl.load(Ordering::Relaxed)
    }

    /// Update the positive maximum TTL ceiling at runtime (MGMT-028).
    pub fn set_max_ttl(&self, secs: u32) {
        self.inner.max_ttl.store(secs, Ordering::Relaxed);
    }

    /// Configured negative TTL ceiling in seconds.
    #[inline]
    pub fn negative_ttl(&self) -> u32 {
        self.inner.negative_ttl.load(Ordering::Relaxed)
    }

    /// Update the negative TTL ceiling at runtime (MGMT-028).
    pub fn set_negative_ttl(&self, secs: u32) {
        self.inner.negative_ttl.store(secs, Ordering::Relaxed);
    }

    /// Monotonic counter incremented on every full cache flush.
    #[cfg(test)]
    #[inline]
    pub fn flush_epoch(&self) -> u64 {
        self.inner.flushes.load(Ordering::Relaxed)
    }

    /// Monotonic counter incremented on every explicit cache flush or
    /// operator per-name flush so auxiliary resolver caches stay synchronized.
    #[inline]
    pub fn invalidation_epoch(&self) -> u64 {
        self.inner.invalidation_epoch.load(Ordering::Acquire)
    }

    /// Whether this cache can retain any entry under its configured limits.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.inner.max_entries > 0 && self.inner.max_estimated_bytes > 0
    }

    /// Configure serve-stale (RFC 8767) grace window. Expired entries
    /// remain in the cache and are returned by [`lookup_stale`] for up to
    /// this many seconds past their original TTL. `0` disables the
    /// feature; eviction then runs exactly at expiry.
    pub fn set_stale_window(&self, secs: u32) {
        self.inner.stale_window_secs.store(secs, Ordering::Relaxed);
    }

    #[inline]
    fn stale_window(&self) -> u32 {
        self.inner.stale_window_secs.load(Ordering::Relaxed)
    }

    #[inline]
    fn shard_idx(key: &CacheKey) -> usize {
        // FxHash (not SipHash) — the key space is bounded by the cache size and
        // eviction, so DoS-resistance is unnecessary here and SipHash dominated
        // the cached hot path. The shard HashMap uses the same fast hasher.
        fx_hash(key) as usize & (NUM_SHARDS - 1)
    }

    /// Look up a fresh cache entry. Uses read lock for maximum concurrency.
    /// Returns `None` if not found or expired. Expired entries are not
    /// returned here even if they're still inside the serve-stale window —
    /// serve-stale is deliberately a resolver-level fallback, never a
    /// fast-path shortcut that skips a fresh resolution attempt.
    ///
    /// When serve-stale is disabled (`stale_window_secs == 0`) an expired
    /// entry found here is opportunistically removed to keep the cache
    /// clean. When enabled, we leave the entry in place so `lookup_stale`
    /// can find it after the fresh attempt fails.
    pub fn lookup(&self, key: &CacheKey) -> Option<Arc<CacheEntry>> {
        let idx = Self::shard_idx(key);
        let stale_window = self.stale_window();

        // Fast path: read lock only
        let expired = {
            let shard = self.inner.shards[idx].read();
            if let Some(entry) = shard.get(key) {
                if !entry.is_expired() {
                    self.inner.hits.fetch_add(1, Ordering::Relaxed);
                    return Some(entry.clone());
                }
                // Expired. If stale is enabled, keep the entry in place for
                // lookup_stale; otherwise fall through to opportunistic GC.
                if stale_window > 0 {
                    self.inner.misses.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                entry.clone()
            } else {
                self.inner.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };

        // Expired and serve-stale is off — remove.
        {
            let mut shard = self.inner.shards[idx].write();
            if shard
                .get(key)
                .is_some_and(|current| Arc::ptr_eq(current, &expired))
                && let Some(removed) = shard.remove(key)
            {
                self.inner.entry_count.fetch_sub(1, Ordering::Relaxed);
                self.inner
                    .estimated_bytes
                    .fetch_sub(removed.accounted_bytes, Ordering::Relaxed);
            }
        }
        self.inner.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Read a fresh entry for resolver-internal minimization decisions without
    /// counting protocol cache hits or misses. An expired value is left for
    /// the normal lookup or periodic expiry path to remove.
    pub fn lookup_internal(&self, key: &CacheKey) -> Option<Arc<CacheEntry>> {
        let idx = Self::shard_idx(key);
        let shard = self.inner.shards[idx].read();
        let entry = shard.get(key)?;
        (!entry.is_expired()).then(|| entry.clone())
    }

    /// Serve-stale lookup (RFC 8767). Returns an entry that is expired but
    /// still within the configured `stale_window_secs`. The resolver uses
    /// this to start a bounded refresh attempt and serves the entry only
    /// after the response budget expires or a recent refresh is in flight
    /// or has failed.
    ///
    /// Returns `None` when serve-stale is disabled, when the entry is
    /// absent, when the entry is fresh (caller should have used `lookup`),
    /// or when the entry is past the grace window.
    pub fn lookup_stale(&self, key: &CacheKey) -> Option<Arc<CacheEntry>> {
        let stale_window = self.stale_window();
        if stale_window == 0 {
            return None;
        }
        let idx = Self::shard_idx(key);
        let shard = self.inner.shards[idx].read();
        let entry = shard.get(key)?;
        if entry.is_stale_usable(stale_window) {
            Some(entry.clone())
        } else {
            None
        }
    }

    /// Insert a cache entry with TTL capping and size enforcement.
    ///
    /// The cache never extends a received TTL (RFC 1035 §4.1.3, REC-003): a
    /// positive TTL is capped at `max_ttl` and a negative one at
    /// the lower of `negative_ttl` and `max_ttl` (RFC 2308 §5: the limit for
    /// negative answers "should not be greater than that applied to positive
    /// answers"), but neither is raised. An entry whose TTL is zero is
    /// not retained.
    pub fn insert(&self, key: CacheKey, entry: CacheEntry) {
        self.insert_preserving_ttl(key, entry);
    }

    /// Insert a protocol-derived entry without a TTL floor. RFC TTLs may be
    /// capped downward but are never extended.
    pub fn insert_preserving_ttl(&self, key: CacheKey, mut entry: CacheEntry) {
        if entry.original_ttl == 0 {
            return;
        }
        entry.original_ttl = if entry.negative {
            entry
                .original_ttl
                .min(self.negative_ttl())
                .min(self.max_ttl())
        } else {
            entry.original_ttl.min(self.max_ttl())
        };

        self.insert_entry(key, entry);
    }

    fn insert_entry(&self, key: CacheKey, mut entry: CacheEntry) {
        // A zero-capacity cache is a supported configuration: never retain an
        // entry, even though a rounded per-shard limit would admit one per shard.
        if self.inner.max_entries == 0 {
            self.inner
                .rejected_admissions
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let estimated_bytes = entry.estimated_cache_bytes(&key);
        if estimated_bytes > self.inner.max_estimated_bytes {
            self.inner
                .rejected_admissions
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        entry.accounted_bytes = estimated_bytes;
        let entry = Arc::new(entry);
        let idx = Self::shard_idx(&key);
        if self.try_reserve_capacity(estimated_bytes) {
            let replaced = self.inner.shards[idx].write().upsert(key, entry);
            if let Some(old) = replaced {
                self.inner.entry_count.fetch_sub(1, Ordering::Relaxed);
                self.inner
                    .estimated_bytes
                    .fetch_sub(old.accounted_bytes, Ordering::Relaxed);
            }
            self.inner.insertions.fetch_add(1, Ordering::Relaxed);
            return;
        }

        // At capacity, by entry count or by bytes: evict the oldest entries
        // until the new one fits, so a full cache keeps admitting new names.
        // This path is serialized; lookups and ordinary insertions do not
        // take the coordinator lock, and each eviction is O(1) amortized.
        let _eviction_guard = self.inner.eviction_lock.lock();
        loop {
            {
                let mut shard = self.inner.shards[idx].write();
                match shard.get(&key).map(|existing| existing.accounted_bytes) {
                    Some(old_bytes) => {
                        if estimated_bytes <= old_bytes
                            || self.try_reserve_bytes(estimated_bytes - old_bytes)
                        {
                            if estimated_bytes < old_bytes {
                                self.inner
                                    .estimated_bytes
                                    .fetch_sub(old_bytes - estimated_bytes, Ordering::Relaxed);
                            }
                            shard.upsert(key, entry);
                            self.inner.insertions.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                    None => {
                        if self.try_reserve_capacity(estimated_bytes) {
                            shard.upsert(key, entry);
                            self.inner.insertions.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            }
            if !self.evict_oldest() {
                self.inner
                    .rejected_admissions
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }

    fn try_reserve_capacity(&self, bytes: usize) -> bool {
        if !self.try_reserve_bytes(bytes) {
            return false;
        }
        let mut count = self.inner.entry_count.load(Ordering::Relaxed);
        while count < self.inner.max_entries {
            match self.inner.entry_count.compare_exchange_weak(
                count,
                count + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(updated) => count = updated,
            }
        }
        self.inner
            .estimated_bytes
            .fetch_sub(bytes, Ordering::Relaxed);
        false
    }

    fn try_reserve_bytes(&self, bytes: usize) -> bool {
        if bytes > self.inner.max_estimated_bytes {
            return false;
        }
        let mut used = self.inner.estimated_bytes.load(Ordering::Relaxed);
        while used <= self.inner.max_estimated_bytes.saturating_sub(bytes) {
            match self.inner.estimated_bytes.compare_exchange_weak(
                used,
                used + bytes,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(updated) => used = updated,
            }
        }
        false
    }

    /// Evict the oldest entry of the next non-empty shard in round-robin
    /// order; the aggregate count and byte budget enforce the hard limits.
    fn evict_oldest(&self) -> bool {
        let start = self.inner.evict_cursor.fetch_add(1, Ordering::Relaxed) % NUM_SHARDS;
        for offset in 0..NUM_SHARDS {
            let shard_index = (start + offset) % NUM_SHARDS;
            let evicted = self.inner.shards[shard_index].write().pop_oldest();
            if let Some(entry) = evicted {
                self.inner.entry_count.fetch_sub(1, Ordering::Relaxed);
                self.inner
                    .estimated_bytes
                    .fetch_sub(entry.accounted_bytes, Ordering::Relaxed);
                self.inner.evictions.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    pub fn flush(&self) {
        let mut total = 0usize;
        let mut bytes = 0usize;
        for shard in &self.inner.shards {
            let mut s = shard.write();
            total += s.len();
            bytes =
                bytes.saturating_add(s.values().map(|entry| entry.accounted_bytes).sum::<usize>());
            s.clear();
        }
        self.inner.entry_count.fetch_sub(total, Ordering::Relaxed);
        self.inner
            .estimated_bytes
            .fetch_sub(bytes, Ordering::Relaxed);
        self.inner.flushes.fetch_add(1, Ordering::Relaxed);
        self.inner
            .invalidation_epoch
            .fetch_add(1, Ordering::Release);
        self.inner
            .evictions
            .fetch_add(total as u64, Ordering::Relaxed);
    }

    pub fn flush_name(&self, name: &crate::protocol::name::DnsName) {
        self.flush_name_filter(name, None);
        self.inner
            .invalidation_epoch
            .fetch_add(1, Ordering::Release);
    }

    /// Flush cached entries for `name` strictly within `rclass` so non-IN
    /// negative responses never evict class-IN records.
    pub fn flush_name_class(
        &self,
        name: &crate::protocol::name::DnsName,
        rclass: crate::protocol::record::RecordClass,
    ) {
        self.flush_name_filter(name, Some(rclass));
    }

    fn flush_name_filter(
        &self,
        name: &crate::protocol::name::DnsName,
        rclass: Option<crate::protocol::record::RecordClass>,
    ) {
        let mut bytes = 0usize;
        for shard in &self.inner.shards {
            let mut s = shard.write();
            let before = s.len();
            s.retain(|k, entry| {
                let class_matches = rclass.is_none_or(|wanted| k.rclass == wanted);
                if &k.name == name && class_matches {
                    bytes = bytes.saturating_add(entry.accounted_bytes);
                    false
                } else {
                    true
                }
            });
            self.inner
                .entry_count
                .fetch_sub(before - s.len(), Ordering::Relaxed);
        }
        self.inner
            .estimated_bytes
            .fetch_sub(bytes, Ordering::Relaxed);
    }

    /// Remove one exact cache entry without changing public hit/miss stats.
    pub fn remove(&self, key: &CacheKey) -> bool {
        let idx = Self::shard_idx(key);
        let removed = self.inner.shards[idx].write().remove(key);
        if let Some(entry) = removed {
            self.inner.entry_count.fetch_sub(1, Ordering::Relaxed);
            self.inner
                .estimated_bytes
                .fetch_sub(entry.accounted_bytes, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub fn stats(&self) -> CacheStats {
        let entries: usize = self.inner.shards.iter().map(|s| s.read().len()).sum();
        CacheStats {
            entries,
            max_entries: self.inner.max_entries,
            estimated_bytes: self.inner.estimated_bytes.load(Ordering::Relaxed),
            max_estimated_bytes: self.inner.max_estimated_bytes,
            hits: self.inner.hits.load(Ordering::Relaxed),
            misses: self.inner.misses.load(Ordering::Relaxed),
            insertions: self.inner.insertions.load(Ordering::Relaxed),
            rejected_admissions: self.inner.rejected_admissions.load(Ordering::Relaxed),
            evictions: self.inner.evictions.load(Ordering::Relaxed),
            flushes: self.inner.flushes.load(Ordering::Relaxed),
        }
    }

    /// Evict entries that are past their stale-serving window. When
    /// serve-stale is disabled this reduces to "evict anything expired".
    pub fn evict_expired(&self) {
        let stale_window = self.stale_window();
        let mut evicted = 0usize;
        for shard in &self.inner.shards {
            let mut s = shard.write();
            let before = s.len();
            let mut removed_bytes = 0usize;
            s.retain(|_, entry| {
                if entry.is_past_stale_window(stale_window) {
                    removed_bytes = removed_bytes.saturating_add(entry.accounted_bytes);
                    false
                } else {
                    true
                }
            });
            let removed = before - s.len();
            evicted += removed;
            self.inner.entry_count.fetch_sub(removed, Ordering::Relaxed);
            self.inner
                .estimated_bytes
                .fetch_sub(removed_bytes, Ordering::Relaxed);
        }
        if evicted > 0 {
            self.inner
                .evictions
                .fetch_add(evicted as u64, Ordering::Relaxed);
        }
    }

    pub fn spawn_expiry_task(self, interval: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                self.evict_expired();
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_ttl_limit_is_not_above_the_positive_one() {
        for (max_ttl, negative_ttl, expected) in [(100, 300, 100), (300, 100, 100)] {
            let cache = FastCacheStore::new(16, 0, max_ttl, negative_ttl);
            let key = CacheKey::nxdomain(
                crate::protocol::name::DnsName::from_str("absent.test.").unwrap(),
                RecordClass::IN,
            );
            let entry = CacheEntry::new(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                900,
                true,
                crate::protocol::rcode::Rcode::NxDomain,
            );
            cache.insert(key.clone(), entry);
            let stored = cache.lookup_internal(&key).unwrap();
            assert_eq!(stored.original_ttl, expected);
        }
    }
    use crate::protocol::name::DnsName;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
    use std::net::Ipv4Addr;

    fn make_key(name: &str) -> CacheKey {
        CacheKey::new(
            DnsName::from_str(name).unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
    }

    fn make_entry(name: &str, ip: Ipv4Addr, ttl: u32) -> CacheEntry {
        let rr = ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::A(ip),
        };
        CacheEntry::new(
            vec![rr],
            vec![],
            vec![],
            ttl,
            false,
            crate::protocol::rcode::Rcode::NoError,
        )
    }

    #[test]
    fn test_fast_cache_insert_lookup() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        let entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);

        store.insert(key.clone(), entry);

        let result = store.lookup(&key);
        assert!(result.is_some());
        assert_eq!(result.unwrap().answers.len(), 1);
    }

    #[test]
    fn test_fast_cache_miss() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        assert!(store.lookup(&make_key("nonexistent.com")).is_none());
    }

    #[test]
    fn test_fast_cache_stats() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        let entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);

        store.insert(key.clone(), entry);
        store.lookup(&key); // hit
        store.lookup(&make_key("miss.com")); // miss

        let stats = store.stats();
        assert_eq!(stats.entries, 1);
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
    }

    #[test]
    fn internal_lookup_does_not_change_public_hit_or_miss_counters() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        store.insert(
            key.clone(),
            make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 30),
        );

        assert!(store.lookup_internal(&key).is_some());
        assert!(
            store
                .lookup_internal(&make_key("missing.example"))
                .is_none()
        );

        let stats = store.stats();
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.misses, 0);
    }

    #[test]
    fn protocol_cache_insert_does_not_raise_ttl_to_configured_floor() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        store.insert_preserving_ttl(
            key.clone(),
            make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 30),
        );

        assert_eq!(store.lookup_internal(&key).unwrap().original_ttl, 30);
    }

    #[test]
    fn test_fast_cache_flush() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        for i in 0..100 {
            let name = format!("test{}.com", i);
            store.insert(
                make_key(&name),
                make_entry(&name, Ipv4Addr::new(1, 2, 3, i as u8), 300),
            );
        }
        assert_eq!(store.stats().entries, 100);
        store.flush();
        assert_eq!(store.stats().entries, 0);
    }

    #[test]
    fn test_stale_lookup_disabled_returns_none() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(120);
        store.insert(key.clone(), entry);
        // stale disabled by default
        assert!(store.lookup_stale(&key).is_none());
    }

    #[test]
    fn test_stale_lookup_returns_expired_within_window() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.set_stale_window(86400);
        let key = make_key("example.com");
        // 10 s past the clamped 60 s TTL.
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(70);
        store.insert(key.clone(), entry);
        // Fresh lookup: none.
        assert!(store.lookup(&key).is_none());
        // Stale lookup: entry returned.
        let stale = store.lookup_stale(&key).expect("entry within stale window");
        assert_eq!(stale.answers.len(), 1);
    }

    #[test]
    fn test_stale_lookup_none_past_window() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.set_stale_window(120); // 2 minute window
        let key = make_key("example.com");
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        // 5 minutes past insertion → 4 minutes past 60 s TTL → beyond 2 min window.
        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(300);
        store.insert(key.clone(), entry);
        assert!(store.lookup(&key).is_none());
        assert!(store.lookup_stale(&key).is_none());
    }

    #[test]
    fn test_lookup_does_not_evict_within_stale_window() {
        // Regression: without the "leave-in-place when stale enabled" branch,
        // a miss-that-found-expired would immediately delete the entry and
        // lookup_stale would never see it.
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.set_stale_window(86400);
        let key = make_key("example.com");
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(120);
        store.insert(key.clone(), entry);
        let _ = store.lookup(&key); // fresh path — expired, must NOT delete
        let stale = store.lookup_stale(&key);
        assert!(
            stale.is_some(),
            "serve-stale entry must survive prior fresh lookup"
        );
    }

    #[test]
    fn flush_name_removes_only_entries_for_that_name() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.insert(
            make_key("example.com"),
            make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 300),
        );
        store.insert(
            make_key("other.com"),
            make_entry("other.com", Ipv4Addr::new(5, 6, 7, 8), 300),
        );

        store.flush_name(&DnsName::from_str("example.com").unwrap());

        assert!(store.lookup(&make_key("example.com")).is_none());
        assert!(store.lookup(&make_key("other.com")).is_some());
    }

    /// REC-003 / RFC 1035 §4.1.3: the cache may cap a received TTL but never
    /// raise it. This test used to assert that a 10 s answer was stored for
    /// 60 s (the old `min_ttl` floor), which served data 50 s past its TTL.
    #[test]
    fn test_fast_cache_ttl_clamping() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        store.insert(
            key.clone(),
            make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 10),
        );
        let cached = store.lookup(&key).unwrap();
        assert_eq!(cached.original_ttl, 10, "a short TTL is never raised");

        let long = make_key("long.example.com");
        store.insert(
            long.clone(),
            make_entry("long.example.com", Ipv4Addr::new(1, 2, 3, 5), 100_000),
        );
        assert_eq!(
            store.lookup(&long).unwrap().original_ttl,
            86400,
            "a long TTL is capped at max_ttl"
        );
    }

    #[test]
    fn zero_capacity_cache_does_not_retain_entries() {
        let store = FastCacheStore::new(0, 0, 86400, 300);
        assert!(!store.is_enabled());
        let key = make_key("zero-capacity.example.");
        store.insert(
            key.clone(),
            make_entry("zero-capacity.example.", Ipv4Addr::new(192, 0, 2, 1), 300),
        );

        assert_eq!(store.stats().entries, 0);
        assert!(store.lookup(&key).is_none());
    }

    #[test]
    fn zero_byte_budget_disables_cache_admission() {
        let store = FastCacheStore::with_memory_limit(100, 0, 86400, 300);
        assert!(!store.is_enabled());
        assert_eq!(store.stats().entries, 0);
    }

    #[test]
    fn configured_cache_capacity_is_a_hard_aggregate_limit() {
        for capacity in [1, 3, 32, NUM_SHARDS, NUM_SHARDS + 7] {
            let store = FastCacheStore::new(capacity, 0, 86400, 300);
            for index in 0..(capacity + NUM_SHARDS * 2) {
                let name = format!("cap-{capacity}-{index}.example.");
                store.insert(
                    make_key(&name),
                    make_entry(&name, Ipv4Addr::new(192, 0, 2, (index % 255) as u8), 300),
                );
                assert!(
                    store.stats().entries <= capacity,
                    "cache exceeded configured aggregate capacity {capacity}"
                );
            }
            assert_eq!(store.stats().entries, capacity);
        }
    }

    #[test]
    fn configured_cache_byte_budget_is_a_hard_aggregate_limit_and_flush_releases_it() {
        let first_key = make_key("budget-0.example.");
        let first_entry = make_entry("budget-0.example.", Ipv4Addr::new(192, 0, 2, 1), 300);
        let budget = first_entry.estimated_cache_bytes(&first_key) * 4;
        let store = FastCacheStore::with_memory_limit(100, budget, 86400, 300);

        for index in 0..64 {
            let name = format!("budget-{index}.example.");
            store.insert(
                make_key(&name),
                make_entry(&name, Ipv4Addr::new(192, 0, 2, (index % 255) as u8), 300),
            );
            assert!(store.stats().estimated_bytes <= budget);
        }
        // A full byte budget evicts the oldest entries instead of refusing
        // new names. Names from budget-10 on are one byte longer, so only
        // three of the last ones fit in the budget of four short ones.
        assert_eq!(store.stats().entries, 3);
        assert_eq!(store.stats().evictions, 61);
        assert_eq!(store.stats().rejected_admissions, 0);
        assert!(store.lookup(&first_key).is_none());
        assert!(store.lookup(&make_key("budget-63.example.")).is_some());

        store.flush();
        assert_eq!(store.stats().entries, 0);
        assert_eq!(store.stats().estimated_bytes, 0);
    }

    #[test]
    fn rejected_or_replaced_cache_entries_keep_byte_accounting_exact() {
        let key = make_key("budget.example.").clone();
        let entry = make_entry("budget.example.", Ipv4Addr::new(192, 0, 2, 1), 300).clone();
        let estimate = entry.estimated_cache_bytes(&key);

        let rejected = FastCacheStore::with_memory_limit(10, 0, 86400, 300);
        rejected.insert(key.clone(), entry.clone());
        assert_eq!(rejected.stats().entries, 0);
        assert_eq!(rejected.stats().estimated_bytes, 0);
        assert_eq!(rejected.stats().rejected_admissions, 1);

        let store = FastCacheStore::with_memory_limit(10, estimate, 86400, 300);
        store.insert(key.clone(), entry.clone());
        assert_eq!(store.stats().estimated_bytes, estimate);
        store.insert(key.clone(), entry);
        assert_eq!(store.stats().entries, 1);
        assert_eq!(store.stats().estimated_bytes, estimate);
        assert!(store.remove(&key));
        assert_eq!(store.stats().estimated_bytes, 0);
        assert!(!store.remove(&key));
    }

    #[test]
    fn a_larger_replacement_at_capacity_keeps_byte_accounting_exact() {
        // Cloned first: the estimate counts allocated label capacity, and the
        // cache stores clones.
        let key = make_key("grow.example.").clone();
        let small = make_entry("grow.example.", Ipv4Addr::new(192, 0, 2, 1), 300);
        let mut large = make_entry("grow.example.", Ipv4Addr::new(192, 0, 2, 1), 300);
        large.answers.push(large.answers[0].clone());
        large.answers[1].rdata = RData::A(Ipv4Addr::new(192, 0, 2, 2));
        let (small_bytes, large_bytes) = (
            small.estimated_cache_bytes(&key),
            large.estimated_cache_bytes(&key),
        );
        assert!(large_bytes > small_bytes);
        // One entry fills the count limit, so the replacement takes the
        // at-capacity path.
        let store = FastCacheStore::with_memory_limit(1, small_bytes + large_bytes, 86400, 300);
        store.insert(key.clone(), small);
        store.insert(key.clone(), large);
        assert_eq!(store.stats().entries, 1);
        assert_eq!(store.lookup_internal(&key).unwrap().answers.len(), 2);
        assert_eq!(store.stats().estimated_bytes, large_bytes);
        assert!(store.remove(&key));
        assert_eq!(store.stats().estimated_bytes, 0);
    }

    #[test]
    fn a_full_cache_admits_a_new_name_by_evicting_the_oldest_one() {
        let names: Vec<String> = (0..6).map(|i| format!("full-{i}.example.")).collect();
        let bytes = make_entry(&names[0], Ipv4Addr::new(192, 0, 2, 1), 300)
            .estimated_cache_bytes(&make_key(&names[0]));
        // Room for five entries by bytes, while the entry limit is far away.
        let store = FastCacheStore::with_memory_limit(1000, bytes * 5, 86400, 300);
        for name in &names {
            store.insert(
                make_key(name),
                make_entry(name, Ipv4Addr::new(192, 0, 2, 1), 300),
            );
        }
        let stats = store.stats();
        assert_eq!(stats.entries, 5);
        assert_eq!(stats.evictions, 1);
        assert_eq!(stats.rejected_admissions, 0);
        assert!(stats.estimated_bytes <= bytes * 5);
        assert!(
            store.lookup(&make_key(&names[5])).is_some(),
            "the new name must be cached"
        );
        assert!(
            store.lookup(&make_key(&names[0])).is_none(),
            "the oldest name makes room"
        );
    }

    #[test]
    fn a_shard_evicts_in_insertion_order_and_skips_replaced_or_removed_keys() {
        let mut shard = Shard::with_capacity(4);
        let entry = |ip| Arc::new(make_entry("x.example.", Ipv4Addr::new(192, 0, 2, ip), 300));
        for name in ["a.example.", "b.example.", "c.example.", "d.example."] {
            assert!(shard.upsert(make_key(name), entry(1)).is_none());
        }
        // Replacing a makes it the newest; removing b leaves a stale element.
        assert!(shard.upsert(make_key("a.example."), entry(2)).is_some());
        assert!(shard.remove(&make_key("b.example.")).is_some());
        let evicted: Vec<u8> = std::iter::from_fn(|| shard.pop_oldest())
            .map(|e| match e.answers[0].rdata {
                RData::A(ip) => ip.octets()[3],
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(evicted, vec![1, 1, 2]);
        assert_eq!(shard.len(), 0);
        assert!(shard.get(&make_key("a.example.")).is_none());
    }

    #[test]
    fn a_shard_order_stays_bounded_when_one_key_is_replaced_many_times() {
        let mut shard = Shard::with_capacity(4);
        let entry = Arc::new(make_entry("hot.example.", Ipv4Addr::new(192, 0, 2, 1), 300));
        for _ in 0..10_000 {
            shard.upsert(make_key("hot.example."), entry.clone());
            assert!(shard.order.len() <= 2 * shard.len() + 33);
        }
        assert_eq!(shard.len(), 1);
        assert!(shard.pop_oldest().is_some());
        assert!(shard.pop_oldest().is_none());
    }

    #[test]
    fn concurrent_cache_misses_cannot_exceed_the_aggregate_byte_budget() {
        let seed_key = make_key("seed.example.");
        let seed = make_entry("seed.example.", Ipv4Addr::new(198, 51, 100, 1), 300);
        let budget = seed.estimated_cache_bytes(&seed_key) * 31;
        let store = FastCacheStore::with_memory_limit(4096, budget, 86400, 300);
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let mut threads = Vec::new();
        for worker in 0..8 {
            let store = store.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                for index in 0..128 {
                    let name = format!("budget-{worker}-{index}.example.");
                    store.insert(
                        make_key(&name),
                        make_entry(&name, Ipv4Addr::new(198, 51, worker, index as u8), 300),
                    );
                }
            }));
        }
        barrier.wait();
        for thread in threads {
            thread.join().unwrap();
        }
        let stats = store.stats();
        assert!(stats.estimated_bytes <= budget);
        assert!(stats.entries > 0);
        assert!(stats.entries <= 31);
        assert!(stats.evictions > 0);
    }

    #[test]
    fn concurrent_cache_misses_cannot_exceed_the_aggregate_capacity() {
        let capacity = 31;
        let store = FastCacheStore::new(capacity, 0, 86400, 300);
        let barrier = Arc::new(std::sync::Barrier::new(17));
        let mut threads = Vec::new();
        for worker in 0..16 {
            let store = store.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                for index in 0..128 {
                    let name = format!("worker-{worker}-{index}.example.");
                    store.insert(
                        make_key(&name),
                        make_entry(&name, Ipv4Addr::new(198, 51, worker, index as u8), 300),
                    );
                }
            }));
        }
        barrier.wait();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(store.stats().entries, capacity);
    }

    /// REC-003: capacity-driven evictions and full cache flushes must be
    /// observable via CacheStats and release retained memory accounting.
    #[test]
    fn evictions_and_flushes_are_observable_under_capacity_and_flush() {
        let store = FastCacheStore::new(64, 0, 86400, 300);
        for index in 0..16 {
            let name = format!("obs-{index}.example.");
            store.insert(
                make_key(&name),
                make_entry(&name, Ipv4Addr::new(192, 0, 2, index as u8), 300),
            );
        }
        let before_flush = store.stats();
        assert_eq!(before_flush.entries, 16);
        assert!(before_flush.estimated_bytes > 0);
        assert_eq!(before_flush.flushes, 0);
        assert_eq!(store.flush_epoch(), 0);

        store.flush();
        let after_flush = store.stats();
        assert_eq!(after_flush.entries, 0);
        assert_eq!(after_flush.estimated_bytes, 0);
        assert_eq!(after_flush.flushes, 1);
        assert_eq!(store.flush_epoch(), 1);
        assert!(
            after_flush.evictions >= 16,
            "flush must account evicted entries, got {}",
            after_flush.evictions
        );
    }
}
