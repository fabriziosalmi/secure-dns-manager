use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

/// Default IPv6 prefix length used to group clients into per-source buckets.
/// Grouping by `/64` prevents a single subscriber with a standard `/64`
/// allocation from bypassing per-source rate limits by rotating host IDs.
pub const DEFAULT_RATE_LIMIT_IPV6_PREFIX_LEN: u8 = 64;

/// Canonicalize IPv4-mapped IPv6 addresses to their IPv4 equivalent.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            // Check for IPv4-mapped IPv6 (::ffff:x.x.x.x)
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                ip
            }
        }
        _ => ip,
    }
}

/// Mask an IPv6 address down to its leading `prefix_len` bits (`1..=128`).
#[inline]
pub fn mask_ipv6_prefix(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let len = prefix_len.clamp(1, 128);
    let mask = if len == 128 {
        u128::MAX
    } else {
        !0u128 << (128 - len)
    };
    Ipv6Addr::from(u128::from(addr) & mask)
}

/// Per-source rate limiter using a token bucket algorithm.
/// Each IPv4 host or IPv6 prefix (default `/64`) gets `limit` tokens per second,
/// with a burst capacity of `limit`.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<RateLimiterInner>,
}

struct RateLimiterInner {
    /// Per-source bucket state, sharded to reduce contention.
    shards: Vec<Mutex<HashMap<IpAddr, Bucket>>>,
    /// Maximum queries per second per source key (0 = disabled).
    limit: AtomicU32,
    /// Prefix length (`1..=128`) used to aggregate IPv6 clients.
    ipv6_prefix_len: u8,
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

const NUM_SHARDS: usize = 64;
const MAX_ENTRIES_PER_SHARD: usize = 10_000;

impl RateLimiter {
    /// Create a new rate limiter with the default IPv6 `/64` aggregation prefix.
    /// `limit` is max queries per second per source IPv4 host or IPv6 `/64`.
    /// A limit of 0 disables rate limiting (all queries allowed).
    #[allow(dead_code)]
    pub fn new(limit: u32) -> Self {
        Self::with_ipv6_prefix_len(limit, DEFAULT_RATE_LIMIT_IPV6_PREFIX_LEN)
    }

    /// Create a new rate limiter with an explicit IPv6 aggregation prefix length (`1..=128`).
    pub fn with_ipv6_prefix_len(limit: u32, ipv6_prefix_len: u8) -> Self {
        let shards = (0..NUM_SHARDS)
            .map(|_| Mutex::new(HashMap::new()))
            .collect();
        Self {
            inner: Arc::new(RateLimiterInner {
                shards,
                limit: AtomicU32::new(limit),
                ipv6_prefix_len: ipv6_prefix_len.clamp(1, 128),
            }),
        }
    }

    /// Update the per-source rate limit at runtime (MGMT-028). Existing
    /// buckets are reset so a tightened or newly enabled limit applies
    /// immediately on the next query.
    pub fn set_limit(&self, limit: u32) {
        let prev = self.inner.limit.swap(limit, Ordering::Relaxed);
        if prev != limit {
            for shard in &self.inner.shards {
                shard.lock().clear();
            }
        }
    }

    /// Check if a query from this IP should be allowed.
    /// Returns `true` if allowed, `false` if rate-limited.
    #[inline]
    pub fn check(&self, ip: IpAddr) -> bool {
        let current_limit = self.inner.limit.load(Ordering::Relaxed);
        if current_limit == 0 {
            return true;
        }
        let ip = match canonicalize_ip(ip) {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => IpAddr::V6(mask_ipv6_prefix(v6, self.inner.ipv6_prefix_len)),
        };

        let shard_idx = shard_for_ip(&ip);
        let mut shard = self.inner.shards[shard_idx].lock();

        // Prevent memory exhaustion: cap entries per shard.
        // When full, evict the oldest entry to make room instead of rejecting.
        if shard.len() >= MAX_ENTRIES_PER_SHARD && !shard.contains_key(&ip) {
            // Evict the oldest entry
            if let Some(oldest_ip) = shard
                .iter()
                .min_by_key(|(_, b)| b.last_refill)
                .map(|(ip, _)| *ip)
            {
                shard.remove(&oldest_ip);
            }
        }

        let now = Instant::now();
        let limit = current_limit as f64;

        let bucket = shard.entry(ip).or_insert_with(|| Bucket {
            tokens: limit,
            last_refill: now,
        });

        // Refill tokens based on elapsed time
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * limit).min(limit);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Evict stale entries (IPs not seen for > 60 seconds) to prevent memory growth.
    pub fn evict_stale(&self) {
        let cutoff = Instant::now() - std::time::Duration::from_secs(60);
        let mut evicted = 0usize;
        for shard in &self.inner.shards {
            let mut s = shard.lock();
            let before = s.len();
            s.retain(|_, bucket| bucket.last_refill > cutoff);
            evicted += before - s.len();
        }
        if evicted > 0 {
            tracing::debug!(evicted, "Rate limiter: evicted stale entries");
        }
    }

    /// Spawn a background task to periodically evict stale entries.
    pub fn spawn_cleanup_task(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                ticker.tick().await;
                self.evict_stale();
            }
        })
    }
}

fn shard_for_ip(ip: &IpAddr) -> usize {
    let hash = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // FNV-1a-inspired hash
            let mut h: u32 = 2166136261;
            for &b in &o {
                h ^= b as u32;
                h = h.wrapping_mul(16777619);
            }
            h
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut h: u32 = 2166136261;
            for &b in &o {
                h ^= b as u32;
                h = h.wrapping_mul(16777619);
            }
            h
        }
    };
    hash as usize & (NUM_SHARDS - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_rate_limiter_allows_within_limit() {
        let limiter = RateLimiter::new(10);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

        // First 10 should be allowed (burst capacity)
        for _ in 0..10 {
            assert!(limiter.check(ip));
        }
        // 11th should be denied
        assert!(!limiter.check(ip));
    }

    #[test]
    fn test_rate_limiter_disabled_when_zero() {
        let limiter = RateLimiter::new(0);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        for _ in 0..10000 {
            assert!(limiter.check(ip));
        }
    }

    #[test]
    fn test_rate_limiter_different_ips_independent() {
        let limiter = RateLimiter::new(2);
        let ip1 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));

        assert!(limiter.check(ip1));
        assert!(limiter.check(ip1));
        assert!(!limiter.check(ip1)); // ip1 exhausted

        assert!(limiter.check(ip2)); // ip2 still has tokens
        assert!(limiter.check(ip2));
        assert!(!limiter.check(ip2)); // ip2 exhausted
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_the_same_rate_limit_bucket() {
        let limiter = RateLimiter::new(1);
        let ipv4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());

        assert!(limiter.check(ipv4));
        assert!(!limiter.check(mapped));
    }

    #[test]
    fn unique_source_ips_cannot_grow_a_shard_past_its_cap() {
        let limiter = RateLimiter::new(1);
        let shard_idx = 0;
        let mut candidate = 0u32;
        let mut ips = Vec::with_capacity(MAX_ENTRIES_PER_SHARD + 1);
        while ips.len() <= MAX_ENTRIES_PER_SHARD {
            let ip = IpAddr::V4(Ipv4Addr::from(candidate.to_be_bytes()));
            candidate = candidate.wrapping_add(1);
            if shard_for_ip(&ip) == shard_idx {
                ips.push(ip);
            }
        }

        let now = Instant::now();
        {
            let mut shard = limiter.inner.shards[shard_idx].lock();
            for (index, ip) in ips[..MAX_ENTRIES_PER_SHARD].iter().copied().enumerate() {
                let last_refill = if index == 0 {
                    now - std::time::Duration::from_secs(1)
                } else {
                    now
                };
                shard.insert(
                    ip,
                    Bucket {
                        tokens: 1.0,
                        last_refill,
                    },
                );
            }
        }

        assert!(limiter.check(ips[MAX_ENTRIES_PER_SHARD]));
        let shard = limiter.inner.shards[shard_idx].lock();
        assert_eq!(shard.len(), MAX_ENTRIES_PER_SHARD);
        assert!(
            !shard.contains_key(&ips[0]),
            "the oldest bucket should be evicted"
        );
        assert!(shard.contains_key(&ips[MAX_ENTRIES_PER_SHARD]));
    }

    #[test]
    fn ipv6_hosts_in_same_64_share_one_rate_limit_bucket_while_distinct_64s_are_independent() {
        let limiter = RateLimiter::new(2);
        let host_a: IpAddr = "2001:db8:aaaa:bbbb::1".parse().unwrap();
        let host_b: IpAddr = "2001:db8:aaaa:bbbb:ffff:ffff:ffff:fffe".parse().unwrap();
        let other_net: IpAddr = "2001:db8:aaaa:bbbc::1".parse().unwrap();

        assert!(limiter.check(host_a));
        assert!(limiter.check(host_b));
        assert!(
            !limiter.check(host_b),
            "rotating host IDs within one /64 must not bypass the rate limit"
        );

        assert!(
            limiter.check(other_net),
            "a distinct /64 prefix must have its own bucket"
        );
    }

    #[test]
    fn custom_ipv6_prefix_length_is_honored() {
        let limiter = RateLimiter::with_ipv6_prefix_len(1, 128);
        let host_a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let host_b: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        assert!(limiter.check(host_a));
        assert!(!limiter.check(host_a));
        assert!(limiter.check(host_b));
    }
}
