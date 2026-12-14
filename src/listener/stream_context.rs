use crate::auth::AuthEngine;
use crate::cache::CacheStore;
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::{
    DEFAULT_RATE_LIMIT_IPV6_PREFIX_LEN, RateLimiter, canonicalize_ip, mask_ipv6_prefix,
};
use crate::telemetry::{MetricsRegistry, StreamTransport};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// RAII guard tracking an open TCP or DoT connection in [`MetricsRegistry`].
pub(crate) struct ActiveStreamGuard {
    telemetry: Arc<MetricsRegistry>,
    transport: StreamTransport,
}

impl ActiveStreamGuard {
    pub(crate) fn new(telemetry: Arc<MetricsRegistry>, transport: StreamTransport) -> Self {
        telemetry.stream_connection_opened(transport);
        Self {
            telemetry,
            transport,
        }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.telemetry.stream_connection_closed(self.transport);
    }
}

/// Combined process-wide admission ceiling for accepted DNS/TCP and DoT
/// connections. This preserves the existing single-listener limits (512 +
/// 256) while preventing additional bind addresses from multiplying them.
pub(crate) const MAX_DNS_STREAM_CONNECTIONS: usize = 768;

/// Process-wide per-source concurrent stream connection limiter (`SEC-013`).
///
/// Prevents a single IPv4 host or IPv6 prefix (default `/64`, matching
/// [`RateLimiter`]) from exhausting the shared 768-connection pool across TCP
/// and DNS-over-TLS listeners. A `max_per_ip` of `0` disables the per-source
/// ceiling.
pub struct PerSourceStreamLimiter {
    max_per_ip: usize,
    ipv6_prefix_len: u8,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

pub struct PerSourceStreamGuard {
    limiter: Arc<PerSourceStreamLimiter>,
    ip: IpAddr,
    active: bool,
}

impl PerSourceStreamLimiter {
    #[allow(dead_code)]
    pub fn new(max_per_ip: usize) -> Arc<Self> {
        Self::with_ipv6_prefix_len(max_per_ip, DEFAULT_RATE_LIMIT_IPV6_PREFIX_LEN)
    }

    pub fn with_ipv6_prefix_len(max_per_ip: usize, ipv6_prefix_len: u8) -> Arc<Self> {
        Arc::new(Self {
            max_per_ip,
            ipv6_prefix_len: ipv6_prefix_len.clamp(1, 128),
            counts: Mutex::new(HashMap::new()),
        })
    }

    fn bucket_key(&self, ip: IpAddr) -> IpAddr {
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => IpAddr::V6(mask_ipv6_prefix(v6, self.ipv6_prefix_len)),
        }
    }

    #[cfg(test)]
    pub fn max_per_ip(&self) -> usize {
        self.max_per_ip
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerSourceStreamGuard> {
        let key = self.bucket_key(ip);
        if self.max_per_ip == 0 {
            return Some(PerSourceStreamGuard {
                limiter: Arc::clone(self),
                ip: key,
                active: false,
            });
        }
        let mut guard = self.counts.lock();
        let entry = guard.entry(key).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(PerSourceStreamGuard {
            limiter: Arc::clone(self),
            ip: key,
            active: true,
        })
    }

    #[cfg(test)]
    pub(crate) fn active_for(&self, ip: IpAddr) -> usize {
        let key = self.bucket_key(ip);
        self.counts.lock().get(&key).copied().unwrap_or(0)
    }
}

impl Default for PerSourceStreamLimiter {
    fn default() -> Self {
        Self {
            max_per_ip: crate::config::DEFAULT_TCP_MAX_CONNECTIONS_PER_IP,
            ipv6_prefix_len: DEFAULT_RATE_LIMIT_IPV6_PREFIX_LEN,
            counts: Mutex::new(HashMap::new()),
        }
    }
}

impl Drop for PerSourceStreamGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut guard = self.limiter.counts.lock();
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

/// Shared handles for the stream (TCP and DNS-over-TLS) listeners. Wrapped
/// in an `Arc` once per listener so each accepted connection clones a single
/// pointer instead of every engine handle.
pub struct StreamContext {
    pub cache: CacheStore,
    pub resolver: Option<Resolver>,
    pub auth: Option<AuthEngine>,
    pub rpz: RpzEngine,
    pub rate_limiter: RateLimiter,
    pub acl: RecursionAcl,
    /// Shared by every TCP and DNS-over-TLS listener in the process.
    pub connection_budget: Arc<Semaphore>,
    /// Shared per-source concurrent connection cap across TCP and DoT.
    pub per_source_budget: Arc<PerSourceStreamLimiter>,
    /// Shared lock-free runtime metrics registry.
    pub telemetry: Arc<MetricsRegistry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_source_stream_limiter_aggregates_ipv6_by_prefix_and_canonicalizes_ipv4_mapped() {
        let limiter = PerSourceStreamLimiter::new(2);
        let a: IpAddr = "2001:db8:aaaa:bbbb::1".parse().unwrap();
        let b: IpAddr = "2001:db8:aaaa:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:aaaa:bbbb::3".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:aaaa:cccc::1".parse().unwrap();

        let g1 = limiter.try_acquire(a).expect("first /64 host allowed");
        let g2 = limiter.try_acquire(b).expect("second /64 host allowed");
        assert!(
            limiter.try_acquire(c).is_none(),
            "third host in the same IPv6 /64 must be capped"
        );
        let g_other = limiter
            .try_acquire(other_prefix)
            .expect("distinct /64 gets its own bucket");

        drop(g1);
        assert_eq!(limiter.active_for(c), 1);
        let g3 = limiter
            .try_acquire(c)
            .expect("slot released after guard drop");
        drop((g2, g3, g_other));
        assert_eq!(limiter.active_for(a), 0);

        // IPv4-mapped IPv6 shares bucket with plain IPv4.
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        let m1 = limiter.try_acquire(v4).unwrap();
        let m2 = limiter.try_acquire(mapped).unwrap();
        assert!(limiter.try_acquire(v4).is_none());
        drop((m1, m2));
        assert_eq!(limiter.active_for(v4), 0);
    }
}
