//! Component readiness tracking, hot-reload coordination, and essential-task supervision.

use crate::auth::ZoneCatalog;
use crate::listener::doq::ReloadableDoqConfig;
use crate::listener::tls::ReloadableTlsAcceptor;
use crate::rpz::RpzEngine;
use crate::telemetry::{MetricsRegistry, ReloadComponent};
use parking_lot::RwLock;
use serde::Serialize;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Immutable identity of the running process instance (`OPS-004`).
#[derive(Debug, Clone)]
pub struct RuntimeIdentity {
    pub boot_id: String,
    pub started_at_unix_ms: u64,
    pub started_at_unix_secs: f64,
}

impl RuntimeIdentity {
    pub fn new() -> Self {
        let mut bytes = [0u8; 16];
        if getrandom::fill(&mut bytes).is_err() {
            let pid = std::process::id().to_be_bytes();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .to_be_bytes();
            bytes[..4].copy_from_slice(&pid);
            bytes[4..16].copy_from_slice(&nanos[4..16]);
        }
        let mut boot_id = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut boot_id, "{b:02x}");
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            boot_id,
            started_at_unix_ms: now.as_millis().min(u64::MAX as u128) as u64,
            started_at_unix_secs: now.as_secs_f64(),
        }
    }
}

impl Default for RuntimeIdentity {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ListenerState {
    Starting,
    Ready,
    Failed(String),
}

impl ListenerState {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ok",
            Self::Failed(_) => "unavailable",
        }
    }

    fn error(&self) -> Option<&str> {
        match self {
            Self::Failed(err) => Some(err.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ListenerEntry {
    transport: &'static str,
    address: String,
    state: ListenerState,
}

/// Point-in-time readiness snapshot of a single DNS listener.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ListenerSnapshot {
    pub transport: &'static str,
    pub address: String,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Point-in-time RPZ policy reload health (`POL-001`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RpzHealthSnapshot {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reload_ok_at_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reload_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reload_error_at_unix_ms: Option<u64>,
}

impl Default for RpzHealthSnapshot {
    fn default() -> Self {
        Self {
            status: "ok",
            last_reload_ok_at_unix_ms: None,
            last_reload_error: None,
            last_reload_error_at_unix_ms: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RpzReloadState {
    last_reload_ok_at_unix_ms: Option<u64>,
    last_reload_error: Option<String>,
    last_reload_error_at_unix_ms: Option<u64>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// Shared readiness registry for configured DNS listeners and RPZ reloads (`MGMT-002`, `POL-001`).
#[derive(Debug, Clone, Default)]
pub struct ComponentHealth {
    listeners: Arc<RwLock<Vec<ListenerEntry>>>,
    rpz: Arc<RwLock<RpzReloadState>>,
}

impl ComponentHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a configured DNS listener before spawning its task.
    pub fn register_listener(&self, transport: &'static str, address: SocketAddr) -> usize {
        let mut listeners = self.listeners.write();
        let id = listeners.len();
        listeners.push(ListenerEntry {
            transport,
            address: address.to_string(),
            state: ListenerState::Starting,
        });
        id
    }

    /// Mark a previously registered listener as ready to serve traffic.
    pub fn mark_ready(&self, id: usize) {
        if let Some(entry) = self.listeners.write().get_mut(id) {
            entry.state = ListenerState::Ready;
        }
    }

    /// Mark a previously registered listener as failed.
    pub fn mark_failed(&self, id: usize, error: impl Into<String>) {
        if let Some(entry) = self.listeners.write().get_mut(id) {
            entry.state = ListenerState::Failed(error.into());
        }
    }

    /// Aggregate listener readiness string: `"ok"` when every registered
    /// listener is ready, `"unavailable"` if any listener is not ready.
    pub fn listeners_status(&self) -> &'static str {
        let listeners = self.listeners.read();
        if listeners
            .iter()
            .all(|entry| matches!(entry.state, ListenerState::Ready))
        {
            "ok"
        } else {
            "unavailable"
        }
    }

    /// Detailed snapshot for every registered DNS listener.
    pub fn listener_snapshots(&self) -> Vec<ListenerSnapshot> {
        self.listeners
            .read()
            .iter()
            .map(|entry| ListenerSnapshot {
                transport: entry.transport,
                address: entry.address.clone(),
                state: entry.state.as_str(),
                error: entry.state.error().map(ToOwned::to_owned),
            })
            .collect()
    }

    /// Record a successful RPZ policy load or reload (`POL-001`).
    pub fn record_rpz_reload_ok(&self) {
        let mut rpz = self.rpz.write();
        rpz.last_reload_ok_at_unix_ms = Some(now_unix_ms());
        rpz.last_reload_error = None;
        rpz.last_reload_error_at_unix_ms = None;
    }

    /// Record a failed RPZ policy load or reload while last-known-good remains active (`POL-001`).
    pub fn record_rpz_reload_error(&self, error: impl Into<String>) {
        let mut rpz = self.rpz.write();
        rpz.last_reload_error = Some(error.into());
        rpz.last_reload_error_at_unix_ms = Some(now_unix_ms());
    }

    /// Snapshot current RPZ reload health for `/api/v1/health`.
    pub fn rpz_snapshot(&self) -> RpzHealthSnapshot {
        let rpz = self.rpz.read();
        RpzHealthSnapshot {
            status: if rpz.last_reload_error.is_some() {
                "degraded"
            } else {
                "ok"
            },
            last_reload_ok_at_unix_ms: rpz.last_reload_ok_at_unix_ms,
            last_reload_error: rpz.last_reload_error.clone(),
            last_reload_error_at_unix_ms: rpz.last_reload_error_at_unix_ms,
        }
    }
}

/// Result of reloading one subsystem.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentReloadStatus {
    pub component: &'static str,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Summary returned by [`ReloadCoordinator::reload_all`].
#[derive(Debug, Clone, Serialize)]
pub struct ReloadReport {
    pub ok: bool,
    pub components: Vec<ComponentReloadStatus>,
}

/// Coordinates atomic hot-reloads across RPZ, DoT/DoH TLS certificates, and
/// file-backed authoritative zones from both `SIGHUP` and `rdns-control`.
#[derive(Clone, Default)]
pub struct ReloadCoordinator {
    rpz: Option<Arc<RpzEngine>>,
    tls: Option<ReloadableTlsAcceptor>,
    doh_tls: Option<ReloadableTlsAcceptor>,
    doq_tls: Option<ReloadableDoqConfig>,
    zone_files: Option<(ZoneCatalog, PathBuf)>,
    telemetry: Option<Arc<MetricsRegistry>>,
    component_health: Option<ComponentHealth>,
}

impl ReloadCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_rpz(mut self, rpz: Arc<RpzEngine>) -> Self {
        self.rpz = Some(rpz);
        self
    }

    pub fn with_tls(mut self, tls: ReloadableTlsAcceptor) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn with_doh_tls(mut self, doh_tls: ReloadableTlsAcceptor) -> Self {
        self.doh_tls = Some(doh_tls);
        self
    }

    pub fn with_doq_tls(mut self, doq_tls: ReloadableDoqConfig) -> Self {
        self.doq_tls = Some(doq_tls);
        self
    }

    pub fn with_zone_files(mut self, catalog: ZoneCatalog, directory: PathBuf) -> Self {
        self.zone_files = Some((catalog, directory));
        self
    }

    pub fn with_telemetry(mut self, telemetry: Arc<MetricsRegistry>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    pub fn with_component_health(mut self, component_health: ComponentHealth) -> Self {
        self.component_health = Some(component_health);
        self
    }

    fn record(&self, component: ReloadComponent, ok: bool) {
        if let Some(t) = &self.telemetry {
            t.record_reload(component, ok);
        }
    }

    pub fn reload_rpz(&self) -> anyhow::Result<usize> {
        let Some(rpz) = &self.rpz else {
            anyhow::bail!("rpz not configured");
        };
        let res = rpz.reload_all();
        self.record(ReloadComponent::Rpz, res.is_ok());
        if let Some(health) = &self.component_health {
            match &res {
                Ok(_) => health.record_rpz_reload_ok(),
                Err(err) => health.record_rpz_reload_error(err.to_string()),
            }
        }
        res
    }

    pub fn reload_tls(&self) -> anyhow::Result<()> {
        if self.tls.is_none() && self.doh_tls.is_none() && self.doq_tls.is_none() {
            anyhow::bail!("tls not configured");
        }
        let mut errors = Vec::new();
        if let Some(tls) = &self.tls {
            match tls.reload() {
                Ok(()) => {
                    if let Some(telemetry) = &self.telemetry {
                        telemetry.set_dot_cert_not_after(tls.cert_not_after_unix());
                    }
                }
                Err(err) => errors.push(format!("dot: {err}")),
            }
        }
        if let Some(doh_tls) = &self.doh_tls
            && let Err(err) = doh_tls.reload()
        {
            errors.push(format!("doh: {err}"));
        }
        if let Some(doq_tls) = &self.doq_tls
            && let Err(err) = doq_tls.reload()
        {
            errors.push(format!("doq: {err}"));
        }
        let res = if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{}", errors.join("; ")))
        };
        self.record(ReloadComponent::Tls, res.is_ok());
        res
    }

    pub fn reload_zones(&self) -> anyhow::Result<usize> {
        let Some((catalog, dir)) = &self.zone_files else {
            anyhow::bail!("zone-files authoritative source not configured");
        };
        let res = catalog.reload_directory(dir);
        self.record(ReloadComponent::Zones, res.is_ok());
        res
    }

    /// Reload every configured hot-reloadable subsystem independently.
    ///
    /// A failure in one subsystem keeps its last-known-good state and is
    /// reported in the summary without blocking the other subsystems.
    pub fn reload_all(&self) -> ReloadReport {
        let mut components = Vec::new();
        let mut all_ok = true;

        if self.rpz.is_some() {
            match self.reload_rpz() {
                Ok(n) => components.push(ComponentReloadStatus {
                    component: "rpz",
                    ok: true,
                    count: Some(n),
                    error: None,
                }),
                Err(err) => {
                    all_ok = false;
                    components.push(ComponentReloadStatus {
                        component: "rpz",
                        ok: false,
                        count: None,
                        error: Some(err.to_string()),
                    });
                }
            }
        }

        if self.tls.is_some() || self.doh_tls.is_some() || self.doq_tls.is_some() {
            match self.reload_tls() {
                Ok(()) => components.push(ComponentReloadStatus {
                    component: "tls",
                    ok: true,
                    count: None,
                    error: None,
                }),
                Err(err) => {
                    all_ok = false;
                    components.push(ComponentReloadStatus {
                        component: "tls",
                        ok: false,
                        count: None,
                        error: Some(err.to_string()),
                    });
                }
            }
        }

        if self.zone_files.is_some() {
            match self.reload_zones() {
                Ok(n) => components.push(ComponentReloadStatus {
                    component: "zones",
                    ok: true,
                    count: Some(n),
                    error: None,
                }),
                Err(err) => {
                    all_ok = false;
                    components.push(ComponentReloadStatus {
                        component: "zones",
                        ok: false,
                        count: None,
                        error: Some(err.to_string()),
                    });
                }
            }
        }

        ReloadReport {
            ok: all_ok,
            components,
        }
    }
}

/// Result returned when a supervised service task terminates.
pub struct ServiceExit {
    pub name: String,
    pub listener_id: Option<usize>,
    pub essential: bool,
    pub result: anyhow::Result<()>,
}

/// Supervise service tasks until either `shutdown` resolves (graceful shutdown)
/// or an essential task exits unexpectedly (fail-fast with drain).
///
/// Returns `Ok(())` on clean signal-driven shutdown and `Err(...)` if an
/// essential service terminated early.
pub async fn supervise_services<F>(
    mut services: JoinSet<ServiceExit>,
    component_health: &ComponentHealth,
    shutdown_tx: &watch::Sender<bool>,
    drain_timeout: Duration,
    shutdown_signal: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown_signal);
    let mut failure: Option<anyhow::Error> = None;

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown_signal => {
                tracing::info!("Shutdown signal received");
                break;
            }
            joined = services.join_next(), if !services.is_empty() => {
                match joined {
                    Some(Ok(exit)) => {
                        if let Some(id) = exit.listener_id {
                            let reason = match &exit.result {
                                Ok(()) => "listener exited unexpectedly".to_string(),
                                Err(err) => err.to_string(),
                            };
                            component_health.mark_failed(id, reason);
                        }
                        if exit.essential {
                            let err = match exit.result {
                                Ok(()) => anyhow::anyhow!(
                                    "essential service '{}' exited unexpectedly",
                                    exit.name
                                ),
                                Err(err) => anyhow::anyhow!(
                                    "essential service '{}' failed: {err}",
                                    exit.name
                                ),
                            };
                            tracing::error!(service = %exit.name, error = %err, "Essential service terminated; initiating fail-fast shutdown");
                            failure = Some(err);
                            break;
                        }
                        if let Err(err) = exit.result {
                            tracing::error!(service = %exit.name, error = %err, "Non-essential service stopped");
                        }
                    }
                    Some(Err(join_err)) => {
                        let err = anyhow::anyhow!("supervised service task panicked or was aborted: {join_err}");
                        tracing::error!(error = %err, "Supervised service task failed; initiating fail-fast shutdown");
                        failure = Some(err);
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    let _ = shutdown_tx.send(true);
    let drained = tokio::time::timeout(drain_timeout, async {
        while let Some(res) = services.join_next().await {
            if let Ok(exit) = res
                && let Err(err) = exit.result
            {
                tracing::warn!(service = %exit.name, error = %err, "Service returned error during shutdown drain");
            }
        }
    })
    .await;

    if drained.is_err() {
        tracing::warn!(
            timeout_seconds = drain_timeout.as_secs(),
            "one or more services did not drain before shutdown deadline; aborting them"
        );
        services.abort_all();
        while services.join_next().await.is_some() {}
    }

    match failure {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    #[test]
    fn component_health_reports_unavailable_when_any_listener_is_not_ready() {
        let health = ComponentHealth::new();
        assert_eq!(health.listeners_status(), "ok");

        let udp = health.register_listener(
            "udp",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353)),
        );
        let tcp = health.register_listener(
            "tcp",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353)),
        );
        assert_eq!(
            health.listeners_status(),
            "unavailable",
            "starting listeners must not report ready"
        );

        health.mark_ready(udp);
        assert_eq!(health.listeners_status(), "unavailable");

        health.mark_ready(tcp);
        assert_eq!(health.listeners_status(), "ok");

        health.mark_failed(tcp, "accept failed");
        assert_eq!(health.listeners_status(), "unavailable");
        let snapshots = health.listener_snapshots();
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].state, "ok");
        assert_eq!(snapshots[1].state, "unavailable");
        assert_eq!(snapshots[1].error.as_deref(), Some("accept failed"));
    }

    #[tokio::test]
    async fn supervisor_fails_fast_marks_listener_failed_and_drains_peers() {
        let health = ComponentHealth::new();
        let listener_id = health.register_listener(
            "udp",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353)),
        );
        health.mark_ready(listener_id);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let peer_drained = Arc::new(AtomicBool::new(false));
        let peer_flag = peer_drained.clone();

        let mut services = JoinSet::new();
        services.spawn(async move {
            let mut rx = shutdown_rx;
            let _ = rx.changed().await;
            peer_flag.store(true, Ordering::SeqCst);
            ServiceExit {
                name: "peer-listener".into(),
                listener_id: None,
                essential: true,
                result: Ok(()),
            }
        });
        services.spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            ServiceExit {
                name: "udp:127.0.0.1:5353".into(),
                listener_id: Some(listener_id),
                essential: true,
                result: Err(anyhow::anyhow!("socket died")),
            }
        });

        let outcome = supervise_services(
            services,
            &health,
            &shutdown_tx,
            Duration::from_secs(2),
            std::future::pending::<()>(),
        )
        .await;

        let err = outcome.expect_err("essential service death must fail fast");
        assert!(err.to_string().contains("udp:127.0.0.1:5353"));
        assert!(err.to_string().contains("socket died"));
        assert_eq!(health.listeners_status(), "unavailable");
        assert!(
            peer_drained.load(Ordering::SeqCst),
            "peer services must receive shutdown signal and drain"
        );
    }

    #[tokio::test]
    async fn supervisor_returns_ok_on_graceful_shutdown_and_aborts_stuck_task() {
        let health = ComponentHealth::new();
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let trigger = Arc::new(Notify::new());
        let trigger_wait = trigger.clone();

        let dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = dropped.clone();

        struct DropSignal(Arc<AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let mut services = JoinSet::new();
        services.spawn(async move {
            let _guard = DropSignal(task_dropped);
            std::future::pending::<()>().await;
            ServiceExit {
                name: "stuck".into(),
                listener_id: None,
                essential: true,
                result: Ok(()),
            }
        });

        let trigger_sender = trigger.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            trigger_sender.notify_one();
        });

        let outcome = supervise_services(
            services,
            &health,
            &shutdown_tx,
            Duration::from_millis(25),
            async move {
                trigger_wait.notified().await;
            },
        )
        .await;

        outcome.expect("signal-driven shutdown must return Ok(())");
        assert!(
            dropped.load(Ordering::SeqCst),
            "stuck service must be aborted and joined after drain timeout"
        );
    }

    #[test]
    fn reload_coordinator_isolates_subsystem_failures_and_reports_status() {
        let dir =
            std::env::temp_dir().join(format!("rdns-reload-coord-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let rpz_path = dir.join("policy.rpz");
        std::fs::write(&rpz_path, "blocked.example CNAME .\n").unwrap();
        let rpz = Arc::new(RpzEngine::new());
        let rpz_name = crate::protocol::name::DnsName::from_str("policy.rpz").unwrap();
        rpz.load_zone_file(&rpz_path, &rpz_name).unwrap();

        let catalog = ZoneCatalog::new();
        let missing_zones_dir = dir.join("does-not-exist");

        let coordinator = ReloadCoordinator::new()
            .with_rpz(rpz.clone())
            .with_zone_files(catalog, missing_zones_dir);

        std::fs::write(
            &rpz_path,
            "blocked.example CNAME .\nsecond.example CNAME .\n",
        )
        .unwrap();
        let report = coordinator.reload_all();
        assert!(
            !report.ok,
            "overall report must be false when one subsystem fails"
        );
        assert_eq!(report.components.len(), 2);
        assert_eq!(report.components[0].component, "rpz");
        assert!(report.components[0].ok);
        assert_eq!(report.components[0].count, Some(2));
        assert_eq!(report.components[1].component, "zones");
        assert!(!report.components[1].ok);
        assert!(report.components[1].error.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rpz_reload_failure_surfaces_degraded_health_and_recovers_on_next_ok_reload() {
        let dir = std::env::temp_dir().join(format!("rdns-rpz-health-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rpz_path = dir.join("policy.rpz");
        std::fs::write(&rpz_path, "blocked.example CNAME .\n").unwrap();

        let rpz = Arc::new(RpzEngine::new());
        let zone = crate::protocol::name::DnsName::from_str("policy.rpz.").unwrap();
        assert_eq!(rpz.load_zone_file(&rpz_path, &zone).unwrap(), 1);

        let health = ComponentHealth::new();
        health.record_rpz_reload_ok();
        let coordinator = ReloadCoordinator::new()
            .with_rpz(rpz.clone())
            .with_component_health(health.clone());

        // Corrupt policy file: reload fails, LKG stays intact, health degrades.
        std::fs::write(&rpz_path, "malformed line without action\n").unwrap();
        assert!(coordinator.reload_rpz().is_err());
        let degraded = health.rpz_snapshot();
        assert_eq!(degraded.status, "degraded");
        assert!(degraded.last_reload_error.is_some());
        assert!(degraded.last_reload_error_at_unix_ms.is_some());
        assert!(degraded.last_reload_ok_at_unix_ms.is_some());

        // Repair policy file: reload succeeds and health recovers to ok.
        std::fs::write(
            &rpz_path,
            "blocked.example CNAME .\nsecond.example CNAME .\n",
        )
        .unwrap();
        assert_eq!(coordinator.reload_rpz().unwrap(), 2);
        let recovered = health.rpz_snapshot();
        assert_eq!(recovered.status, "ok");
        assert!(recovered.last_reload_error.is_none());
        assert!(recovered.last_reload_error_at_unix_ms.is_none());
        assert!(recovered.last_reload_ok_at_unix_ms.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
