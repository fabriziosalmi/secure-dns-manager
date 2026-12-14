//! Sharded, memory-bounded DNS Response Rate Limiting (RRL) with configurable
//! prefix aggregation and `TC=1` slip.
//!
//! RRL blunts UDP amplification attacks where a spoofed source address is
//! flooded with repeated identical answers. Legitimate clients that receive a
//! slipped (`TC=1`) response retry over TCP, while spoofed amplification
//! traffic loses both amplification factor and volume.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::rate_limit::canonicalize_ip;

const NUM_SHARDS: usize = 64;
const MAX_ENTRIES_PER_SHARD: usize = 2_048;

pub const DEFAULT_RRL_RESPONSES_PER_SECOND: u32 = 100;
pub const DEFAULT_RRL_SLIP: u32 = 2;
pub const DEFAULT_RRL_IPV4_PREFIX_LEN: u8 = 24;
pub const DEFAULT_RRL_IPV6_PREFIX_LEN: u8 = 56;

/// Configuration for [`ResponseRateLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RrlConfig {
    /// Maximum identical responses per second per source prefix. `0` disables RRL.
    pub responses_per_second: u32,
    /// Slip ratio for rate-limited responses:
    /// - `0`: drop all rate-limited responses silently.
    /// - `1`: return a truncated (`TC=1`) slip response for every limited reply.
    /// - `N > 1`: return a truncated (`TC=1`) slip response for every Nth limited
    ///   reply and drop the remaining `N - 1`.
    pub slip: u32,
    /// IPv4 aggregation prefix length (`1..=32`, default `/24`).
    pub ipv4_prefix_len: u8,
    /// IPv6 aggregation prefix length (`1..=128`, default `/56`).
    pub ipv6_prefix_len: u8,
}

impl Default for RrlConfig {
    fn default() -> Self {
        Self {
            responses_per_second: DEFAULT_RRL_RESPONSES_PER_SECOND,
            slip: DEFAULT_RRL_SLIP,
            ipv4_prefix_len: DEFAULT_RRL_IPV4_PREFIX_LEN,
            ipv6_prefix_len: DEFAULT_RRL_IPV6_PREFIX_LEN,
        }
    }
}

/// Action the UDP listener should take for a candidate response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrlDecision {
    /// Send the full response normally.
    Allow,
    /// Truncate the response to header + question (+ OPT) with `TC=1` and send it.
    Slip,
    /// Silently drop the response.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RrlPrefix {
    V4(u32),
    V6(u128),
}

type RrlKey = (RrlPrefix, u64, u8);

struct RrlBucket {
    count: u32,
    suppressed: u32,
    window_start: Instant,
}

struct ResponseRateLimiterInner {
    shards: Vec<Mutex<HashMap<RrlKey, RrlBucket>>>,
    limit: u32,
    slip: u32,
    ipv4_prefix_len: u8,
    ipv6_prefix_len: u8,
}

/// Sharded, memory-bounded DNS Response Rate Limiter.
#[derive(Clone)]
pub struct ResponseRateLimiter {
    inner: Arc<ResponseRateLimiterInner>,
}

impl ResponseRateLimiter {
    /// Build a limiter with the given per-second limit and default slip (`/24`, `/56`, `slip=2`).
    #[allow(dead_code)]
    pub fn new(responses_per_second: u32) -> Self {
        Self::from_config(RrlConfig {
            responses_per_second,
            ..RrlConfig::default()
        })
    }

    /// Build a limiter from an explicit [`RrlConfig`].
    pub fn from_config(cfg: RrlConfig) -> Self {
        let shards = (0..NUM_SHARDS)
            .map(|_| Mutex::new(HashMap::new()))
            .collect();
        Self {
            inner: Arc::new(ResponseRateLimiterInner {
                shards,
                limit: cfg.responses_per_second,
                slip: cfg.slip,
                ipv4_prefix_len: cfg.ipv4_prefix_len.clamp(1, 32),
                ipv6_prefix_len: cfg.ipv6_prefix_len.clamp(1, 128),
            }),
        }
    }

    /// Evaluate whether a UDP response to `src` for `(qname_hash, rcode)` should be
    /// sent normally, slipped (`TC=1`), or silently dropped.
    pub fn check(&self, src: &SocketAddr, qname_hash: u64, rcode: u8) -> RrlDecision {
        if self.inner.limit == 0 {
            return RrlDecision::Allow;
        }
        let ip = canonicalize_ip(src.ip());
        if is_trusted_source(ip) {
            return RrlDecision::Allow;
        }

        let prefix = mask_prefix(ip, self.inner.ipv4_prefix_len, self.inner.ipv6_prefix_len);
        let key: RrlKey = (prefix, qname_hash, rcode);
        let shard_idx = shard_for_key(&key);
        let now = Instant::now();

        let mut shard = self.inner.shards[shard_idx].lock();
        if shard.len() >= MAX_ENTRIES_PER_SHARD && !shard.contains_key(&key) {
            // Evict the oldest bucket so spoofed floods cannot OOM the shard or
            // starve fresh legitimate entries once stale windows accumulate.
            if let Some(oldest_key) = shard
                .iter()
                .min_by_key(|(_, bucket)| bucket.window_start)
                .map(|(k, _)| *k)
            {
                shard.remove(&oldest_key);
            }
        }

        let bucket = shard.entry(key).or_insert_with(|| RrlBucket {
            count: 0,
            suppressed: 0,
            window_start: now,
        });

        if now.duration_since(bucket.window_start) >= Duration::from_secs(1) {
            bucket.count = 1;
            bucket.suppressed = 0;
            bucket.window_start = now;
            return RrlDecision::Allow;
        }

        bucket.count = bucket.count.saturating_add(1);
        if bucket.count <= self.inner.limit {
            return RrlDecision::Allow;
        }

        bucket.suppressed = bucket.suppressed.saturating_add(1);
        if self.inner.slip > 0 && bucket.suppressed.is_multiple_of(self.inner.slip) {
            RrlDecision::Slip
        } else {
            RrlDecision::Drop
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.inner
            .shards
            .iter()
            .all(|shard| shard.lock().is_empty())
    }

    /// Remove stale buckets older than 10 seconds across all shards.
    pub fn evict_stale(&self) {
        let Some(cutoff) = Instant::now().checked_sub(Duration::from_secs(10)) else {
            return;
        };
        for shard in &self.inner.shards {
            let mut guard = shard.lock();
            guard.retain(|_, bucket| bucket.window_start > cutoff);
        }
    }
}

/// RFC 2544 / RFC 6815 laboratory-only IPv4 benchmark range (`198.18.0.0/15`).
fn is_benchmarking_ipv4(addr: Ipv4Addr) -> bool {
    u32::from(addr) & 0xfffe_0000 == u32::from(Ipv4Addr::new(198, 18, 0, 0))
}

/// RRL defends against external amplification attacks; skip trusted local/LAN
/// and laboratory benchmarking ranges so internal clients behind a shared
/// prefix do not starve each other on popular names.
fn is_trusted_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || is_benchmarking_ipv4(v4),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn mask_prefix(ip: IpAddr, ipv4_prefix_len: u8, ipv6_prefix_len: u8) -> RrlPrefix {
    match ip {
        IpAddr::V4(v4) => {
            let mask = if ipv4_prefix_len >= 32 {
                u32::MAX
            } else {
                !0u32 << (32 - ipv4_prefix_len)
            };
            RrlPrefix::V4(u32::from(v4) & mask)
        }
        IpAddr::V6(v6) => {
            let mask = if ipv6_prefix_len >= 128 {
                u128::MAX
            } else {
                !0u128 << (128 - ipv6_prefix_len)
            };
            RrlPrefix::V6(u128::from(v6) & mask)
        }
    }
}

fn shard_for_key(key: &RrlKey) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    match key.0 {
        RrlPrefix::V4(v4) => {
            mix(&mut h, &[4]);
            mix(&mut h, &v4.to_be_bytes());
        }
        RrlPrefix::V6(v6) => {
            mix(&mut h, &[6]);
            mix(&mut h, &v6.to_be_bytes());
        }
    }
    mix(&mut h, &key.1.to_be_bytes());
    mix(&mut h, &[key.2]);
    (h as usize) & (NUM_SHARDS - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};

    fn v4_src(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), 53000))
    }

    fn v6_src(text: &str) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(
            text.parse::<Ipv6Addr>().unwrap(),
            53000,
            0,
            0,
        ))
    }

    #[test]
    fn ipv6_buckets_aggregate_on_56_not_32() {
        let rrl = ResponseRateLimiter::from_config(RrlConfig {
            responses_per_second: 2,
            slip: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        // Two hosts in the SAME /56 share one bucket.
        let same_a = v6_src("2001:db8:1234:ab00::1");
        let same_b = v6_src("2001:db8:1234:abff::dead");
        // A host in a DIFFERENT /56 inside the SAME /32 must NOT share the bucket.
        let other_56_same_32 = v6_src("2001:db8:1234:ac00::1");

        assert_eq!(rrl.check(&same_a, 42, 0), RrlDecision::Allow);
        assert_eq!(rrl.check(&same_b, 42, 0), RrlDecision::Allow);
        assert_eq!(
            rrl.check(&same_b, 42, 0),
            RrlDecision::Drop,
            "hosts in the same /56 must share the RRL bucket"
        );
        assert_eq!(
            rrl.check(&other_56_same_32, 42, 0),
            RrlDecision::Allow,
            "a distinct /56 inside the same /32 must have an independent RRL bucket"
        );
    }

    #[test]
    fn ipv4_buckets_aggregate_on_24_and_exempt_trusted_sources() {
        let rrl = ResponseRateLimiter::from_config(RrlConfig {
            responses_per_second: 2,
            slip: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let pub_a = v4_src(198, 51, 100, 1);
        let pub_b = v4_src(198, 51, 100, 200);
        let other_24 = v4_src(198, 51, 101, 1);
        assert_eq!(rrl.check(&pub_a, 7, 0), RrlDecision::Allow);
        assert_eq!(rrl.check(&pub_b, 7, 0), RrlDecision::Allow);
        assert_eq!(rrl.check(&pub_b, 7, 0), RrlDecision::Drop);
        assert_eq!(rrl.check(&other_24, 7, 0), RrlDecision::Allow);

        // Trusted sources (loopback, RFC 1918, benchmarking, ULA, and IPv4-mapped loopback) bypass RRL.
        let trusted = [
            v4_src(127, 0, 0, 1),
            v4_src(10, 0, 0, 5),
            v4_src(192, 168, 1, 10),
            v4_src(198, 18, 0, 1),
            v6_src("::1"),
            v6_src("fd12:3456::1"),
            v6_src("::ffff:127.0.0.1"),
            v6_src("::ffff:10.0.0.5"),
        ];
        for src in trusted {
            for _ in 0..10 {
                assert_eq!(
                    rrl.check(&src, 7, 0),
                    RrlDecision::Allow,
                    "{src} must bypass RRL"
                );
            }
        }
    }

    #[test]
    fn slip_alternates_tc_and_drop_according_to_configured_ratio() {
        let slip2 = ResponseRateLimiter::from_config(RrlConfig {
            responses_per_second: 1,
            slip: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let src = v4_src(203, 0, 113, 9);
        assert_eq!(slip2.check(&src, 99, 0), RrlDecision::Allow);
        assert_eq!(slip2.check(&src, 99, 0), RrlDecision::Drop);
        assert_eq!(slip2.check(&src, 99, 0), RrlDecision::Slip);
        assert_eq!(slip2.check(&src, 99, 0), RrlDecision::Drop);
        assert_eq!(slip2.check(&src, 99, 0), RrlDecision::Slip);

        let slip1 = ResponseRateLimiter::from_config(RrlConfig {
            responses_per_second: 1,
            slip: 1,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        assert_eq!(slip1.check(&src, 99, 0), RrlDecision::Allow);
        assert_eq!(slip1.check(&src, 99, 0), RrlDecision::Slip);
        assert_eq!(slip1.check(&src, 99, 0), RrlDecision::Slip);
    }

    #[test]
    fn ipv4_mapped_public_ipv6_shares_bucket_with_ipv4() {
        let rrl = ResponseRateLimiter::from_config(RrlConfig {
            responses_per_second: 1,
            slip: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let v4 = v4_src(203, 0, 113, 5);
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(203, 0, 113, 42).to_ipv6_mapped(),
            53000,
            0,
            0,
        ));
        assert_eq!(rrl.check(&v4, 123, 0), RrlDecision::Allow);
        assert_eq!(rrl.check(&mapped, 123, 0), RrlDecision::Drop);
    }

    #[test]
    fn spoofed_flood_cannot_grow_rrl_shard_past_cap() {
        let rrl = ResponseRateLimiter::from_config(RrlConfig {
            responses_per_second: 1,
            slip: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        });
        let target_shard = 0usize;
        let mut keys = Vec::with_capacity(MAX_ENTRIES_PER_SHARD + 1);
        let mut qname_hash = 1u64;
        let prefix = mask_prefix(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 24, 56);
        while keys.len() <= MAX_ENTRIES_PER_SHARD {
            let candidate: RrlKey = (prefix, qname_hash, 0);
            if shard_for_key(&candidate) == target_shard {
                keys.push(candidate);
            }
            qname_hash += 1;
        }

        let now = Instant::now();
        {
            let mut shard = rrl.inner.shards[target_shard].lock();
            for (idx, key) in keys[..MAX_ENTRIES_PER_SHARD].iter().copied().enumerate() {
                let window_start = if idx == 0 {
                    now - Duration::from_secs(2)
                } else {
                    now
                };
                shard.insert(
                    key,
                    RrlBucket {
                        count: 1,
                        suppressed: 0,
                        window_start,
                    },
                );
            }
        }

        let fresh = keys[MAX_ENTRIES_PER_SHARD];
        let src = v4_src(203, 0, 113, 1);
        assert_eq!(rrl.check(&src, fresh.1, 0), RrlDecision::Allow);
        let shard = rrl.inner.shards[target_shard].lock();
        assert_eq!(shard.len(), MAX_ENTRIES_PER_SHARD);
        assert!(
            !shard.contains_key(&keys[0]),
            "oldest entry must be evicted"
        );
        assert!(shard.contains_key(&fresh));
    }
}
