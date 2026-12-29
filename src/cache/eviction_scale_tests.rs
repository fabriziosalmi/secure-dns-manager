//! Measurement of cache admission at capacity (issue #208).
//!
//! Run in release:
//! `cargo test --release --all-features --bin rdns eviction_at_capacity_report -- --ignored --exact --nocapture`

use super::entry::{CacheEntry, CacheKey};
use super::fast_store::FastCacheStore;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn key(i: usize) -> CacheKey {
    CacheKey::new(
        DnsName::from_str(&format!("h{i}.zone{}.example.", i % 997)).unwrap(),
        RecordType::A,
        RecordClass::IN,
    )
}

fn entry(i: usize) -> CacheEntry {
    let name = DnsName::from_str(&format!("h{i}.zone{}.example.", i % 997)).unwrap();
    let rr = ResourceRecord {
        name,
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 3600,
        rdata: RData::A(Ipv4Addr::from(i as u32)),
    };
    CacheEntry::new(vec![rr], vec![], vec![], 3600, false, Rcode::NoError)
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let index = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[index].as_secs_f64() * 1e6
}

fn fill(cache: &FastCacheStore, count: usize) -> Duration {
    let started = Instant::now();
    for i in 0..count {
        cache.insert(key(i), entry(i));
    }
    started.elapsed()
}

#[test]
#[ignore = "measurement, run on demand in release"]
fn eviction_at_capacity_report() {
    let sample_key = key(123_456);
    let sample_bytes = entry(123_456).estimated_cache_bytes(&sample_key);
    println!(
        "SIZE estimated_bytes_per_single_a_entry={sample_bytes} entries_in_default_byte_budget={}",
        super::DEFAULT_MAX_ESTIMATED_BYTES / sample_bytes
    );

    // Default limits: which one binds first?
    let defaults = FastCacheStore::with_memory_limit(
        1_000_000,
        super::DEFAULT_MAX_ESTIMATED_BYTES,
        86_400,
        3_600,
    );
    fill(&defaults, 1_100_000);
    let stats = defaults.stats();
    println!(
        "DEFAULTS entries={} evictions={} rejected_admissions={}",
        stats.entries, stats.evictions, stats.rejected_admissions
    );
    drop(defaults);

    let entries: usize = std::env::var("RDNS_EVICTION_BENCH_ENTRIES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000_000);
    let inserts = 20_000usize;
    let cache = FastCacheStore::with_memory_limit(entries, usize::MAX / 4, 86_400, 3_600);
    let filled_in = fill(&cache, entries);
    println!(
        "FILL entries={entries} per_shard={} fill_secs={:.2}",
        entries / 256,
        filled_in.as_secs_f64()
    );

    // One thread, unique misses at capacity: every insert evicts.
    let mut samples = Vec::with_capacity(inserts);
    let started = Instant::now();
    for i in entries..entries + inserts {
        let (k, e) = (key(i), entry(i));
        let t = Instant::now();
        cache.insert(k, e);
        samples.push(t.elapsed());
    }
    let elapsed = started.elapsed();
    samples.sort_unstable();
    println!(
        "INSERT threads=1 n={inserts} per_sec={:.0} p50_us={:.1} p99_us={:.1} max_us={:.1}",
        inserts as f64 / elapsed.as_secs_f64(),
        percentile(&samples, 0.50),
        percentile(&samples, 0.99),
        percentile(&samples, 1.0)
    );
    assert_eq!(cache.stats().entries, entries);

    // Four writer threads plus one reader of cached names.
    let cache = Arc::new(cache);
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let (cache, stop) = (cache.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut latencies = Vec::with_capacity(1 << 20);
            let mut i = 0usize;
            while !stop.load(Ordering::Relaxed) {
                // Recent names survive the oldest-first eviction.
                let k = key(entries + inserts + (i % 1000));
                let t = Instant::now();
                std::hint::black_box(cache.lookup(&k));
                latencies.push(t.elapsed());
                i += 1;
            }
            latencies
        })
    };
    for i in entries + inserts..entries + inserts + 1000 {
        cache.insert(key(i), entry(i));
    }
    let base = entries + inserts + 1000;
    let started = Instant::now();
    let writers: Vec<_> = (0..4)
        .map(|t| {
            let cache = cache.clone();
            std::thread::spawn(move || {
                for i in 0..inserts / 4 {
                    let n = base + t * inserts + i;
                    cache.insert(key(n), entry(n));
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().unwrap();
    }
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let mut reads = reader.join().unwrap();
    reads.sort_unstable();
    println!(
        "INSERT threads=4 n={inserts} per_sec={:.0}",
        inserts as f64 / elapsed.as_secs_f64()
    );
    println!(
        "LOOKUP during_evictions n={} p50_us={:.2} p99_us={:.2} p999_us={:.1} max_us={:.1}",
        reads.len(),
        percentile(&reads, 0.50),
        percentile(&reads, 0.99),
        percentile(&reads, 0.999),
        percentile(&reads, 1.0)
    );
    assert_eq!(cache.stats().entries, entries);
}
