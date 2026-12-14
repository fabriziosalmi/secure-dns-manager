use crate::auth::AuthEngine;
use crate::cache::CacheStore;
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::RateLimiter;
use crate::telemetry::{MetricsRegistry, StreamTransport};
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
    /// Shared lock-free runtime metrics registry.
    pub telemetry: Arc<MetricsRegistry>,
}
