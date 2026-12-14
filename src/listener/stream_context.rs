use crate::auth::AuthEngine;
use crate::cache::CacheStore;
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::RateLimiter;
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
/// Prevents a single source IP from exhausting the shared 768-connection pool
/// across TCP and DNS-over-TLS listeners. A `max_per_ip` of `0` disables the
/// per-source ceiling.
pub struct PerSourceStreamLimiter {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

pub struct PerSourceStreamGuard {
    limiter: Arc<PerSourceStreamLimiter>,
    ip: IpAddr,
    active: bool,
}

impl PerSourceStreamLimiter {
    pub fn new(max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_ip,
            counts: Mutex::new(HashMap::new()),
        })
    }

    #[cfg(test)]
    pub fn max_per_ip(&self) -> usize {
        self.max_per_ip
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerSourceStreamGuard> {
        if self.max_per_ip == 0 {
            return Some(PerSourceStreamGuard {
                limiter: Arc::clone(self),
                ip,
                active: false,
            });
        }
        let mut guard = self.counts.lock();
        let entry = guard.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(PerSourceStreamGuard {
            limiter: Arc::clone(self),
            ip,
            active: true,
        })
    }

    #[cfg(test)]
    pub(crate) fn active_for(&self, ip: IpAddr) -> usize {
        self.counts.lock().get(&ip).copied().unwrap_or(0)
    }
}

impl Default for PerSourceStreamLimiter {
    fn default() -> Self {
        Self {
            max_per_ip: crate::config::DEFAULT_TCP_MAX_CONNECTIONS_PER_IP,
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
