use crate::cache::CacheStore;
use crate::rpz::{BlockEvents, RpzEngine};
use crate::runtime::ReloadCoordinator;
use crate::telemetry::MetricsRegistry;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const MAX_CONTROL_CONNECTIONS: usize = 32;
const MAX_CONTROL_COMMAND_BYTES: usize = 4096;

/// Unix socket control server for runtime management and live streaming.
#[derive(Clone)]
pub struct ControlServer {
    cache: CacheStore,
    rpz: Option<Arc<RpzEngine>>,
    events: Option<BlockEvents>,
    reload: Option<ReloadCoordinator>,
    telemetry: Arc<MetricsRegistry>,
}

impl ControlServer {
    pub fn new(cache: CacheStore) -> Self {
        Self {
            cache,
            rpz: None,
            events: None,
            reload: None,
            telemetry: Arc::new(MetricsRegistry::new()),
        }
    }

    /// Builder: attach the shared runtime telemetry registry.
    pub fn with_telemetry(mut self, telemetry: Arc<MetricsRegistry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Builder: attach the RPZ engine so `stats-json`, `top-blocked`, and
    /// `reload-rpz` can serve real data.
    pub fn with_rpz(mut self, rpz: Arc<RpzEngine>) -> Self {
        self.rpz = Some(rpz);
        self
    }

    /// Builder: attach the block-event sink so `tail-blocks` can stream.
    pub fn with_events(mut self, events: BlockEvents) -> Self {
        self.events = Some(events);
        self
    }

    /// Builder: attach the unified reload coordinator for TLS, RPZ, and zone-file reloads.
    pub fn with_reload(mut self, reload: ReloadCoordinator) -> Self {
        self.reload = Some(reload);
        self
    }

    /// Bind the unix control socket so callers can bind before dropping privileges.
    pub fn bind(&self, socket_path: &Path) -> anyhow::Result<UnixListener> {
        let _ = std::fs::remove_file(socket_path);
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        bind_control_socket(socket_path)
    }

    /// Start listening on the unix control socket.
    #[cfg(test)]
    pub async fn serve(
        &self,
        socket_path: &Path,
        shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let listener = self.bind(socket_path)?;
        self.serve_listener(listener, socket_path, shutdown).await
    }

    /// Serve control commands on an already-bound unix control socket.
    pub async fn serve_listener(
        &self,
        listener: UnixListener,
        socket_path: &Path,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let semaphore = Arc::new(Semaphore::new(MAX_CONTROL_CONNECTIONS));
        let mut connections = JoinSet::new();

        tracing::info!(path = %socket_path.display(), "Control socket listening");

        loop {
            let accepted = tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                _ = connections.join_next(), if !connections.is_empty() => continue,
                accepted = listener.accept() => accepted?,
            };
            let (stream, _) = accepted;
            let permit = match semaphore.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    drop(stream);
                    continue;
                }
            };
            let server = self.clone();
            connections.spawn(async move {
                let _permit = permit;
                if let Err(e) = server.handle_connection(stream).await {
                    tracing::debug!(error = %e, "Control connection error");
                }
            });
        }

        while connections.join_next().await.is_some() {}
        drop(listener);
        let _ = tokio::fs::remove_file(socket_path).await;
        Ok(())
    }

    async fn handle_connection(&self, stream: tokio::net::UnixStream) -> anyhow::Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        loop {
            let n = match read_control_command_line(&mut reader, &mut line).await {
                Ok(n) => n,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                    writer.write_all(b"ERROR: command too long\n").await?;
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            };
            if n == 0 {
                return Ok(());
            }

            let trimmed = line.trim();
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.is_empty() {
                writer.write_all(b"ERROR: empty command\n").await?;
                continue;
            }

            match parts[0].to_lowercase().as_str() {
                "watch" => {
                    let secs: u64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
                    let secs = secs.clamp(1, 60);
                    self.cmd_watch(&mut writer, secs).await?;
                    return Ok(());
                }
                "tail-blocks" => {
                    let n: usize = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                    self.cmd_tail_blocks(&mut writer, n).await?;
                    return Ok(());
                }
                _ => {
                    let response = self.handle_command(trimmed);
                    writer.write_all(response.as_bytes()).await?;
                    writer.write_all(b"\n").await?;
                    writer.flush().await?;
                }
            }
        }
    }

    fn handle_command(&self, command: &str) -> String {
        let parts: Vec<&str> = command.split_whitespace().collect();
        if parts.is_empty() {
            return "ERROR: empty command".to_string();
        }

        match parts[0].to_lowercase().as_str() {
            "stats" => self.cmd_stats(),
            "stats-json" => self.cmd_stats_json(),
            "top-blocked" => {
                let n: usize = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
                self.cmd_top_blocked(n)
            }
            "reload-rpz" => self.cmd_reload_rpz(),
            "reload-tls" => self.cmd_reload_tls(),
            "reload-zones" => self.cmd_reload_zones(),
            "reload-all" => self.cmd_reload_all(),
            "flush" | "flush-cache" => self.cmd_flush_cache(),
            "flush-name" => {
                if parts.len() < 2 {
                    "ERROR: flush-name requires a domain name".to_string()
                } else {
                    self.cmd_flush_name(parts[1])
                }
            }
            "ping" => "PONG".to_string(),
            "version" => format!("rDNS {}", env!("CARGO_PKG_VERSION")),
            "help" => self.cmd_help(),
            _ => format!("ERROR: unknown command '{}'", parts[0]),
        }
    }

    fn cmd_stats(&self) -> String {
        let stats = self.cache.stats();
        let udp = self.telemetry.udp_counters();
        format!(
            "cache.entries={}\n\
             cache.max_entries={}\n\
             cache.estimated_bytes={}\n\
             cache.max_estimated_bytes={}\n\
             cache.hits={}\n\
             cache.misses={}\n\
             cache.insertions={}\n\
             cache.rejected_admissions={}\n\
             cache.evictions={}\n\
             cache.hit_rate={:.2}%\n\
             udp.inflight_limit={}\n\
             udp.inflight_rejections_total={}\n\
             udp.resolution_timeouts_total={}\n\
             OK",
            stats.entries,
            stats.max_entries,
            stats.estimated_bytes,
            stats.max_estimated_bytes,
            stats.hits,
            stats.misses,
            stats.insertions,
            stats.rejected_admissions,
            stats.evictions,
            if stats.hits + stats.misses > 0 {
                (stats.hits as f64 / (stats.hits + stats.misses) as f64) * 100.0
            } else {
                0.0
            },
            udp.inflight_limit,
            udp.inflight_rejections,
            udp.resolution_timeouts,
        )
    }

    fn cmd_stats_json(&self) -> String {
        let snap = self.snapshot();
        serde_json::to_string(&snap).unwrap_or_else(|e| format!("ERROR: {}", e))
    }

    fn snapshot(&self) -> StatsSnapshot {
        let cache = self.cache.stats();
        let (rpz_total_hits, rpz_zones, rpz_rules, rpz_zone_count) = match &self.rpz {
            Some(rpz) => (
                rpz.total_hits(),
                rpz.zone_stats(),
                rpz.rule_count() as u64,
                rpz.zone_count() as u64,
            ),
            None => (0, Vec::new(), 0, 0),
        };

        let hit_rate = if cache.hits + cache.misses > 0 {
            (cache.hits as f64 / (cache.hits + cache.misses) as f64) * 100.0
        } else {
            0.0
        };

        StatsSnapshot {
            ts: now_ms(),
            cache: CacheSnapshot {
                entries: cache.entries as u64,
                max_entries: cache.max_entries as u64,
                estimated_bytes: cache.estimated_bytes as u64,
                max_estimated_bytes: cache.max_estimated_bytes as u64,
                hits: cache.hits,
                misses: cache.misses,
                insertions: cache.insertions,
                rejected_admissions: cache.rejected_admissions,
                evictions: cache.evictions,
                hit_rate_pct: hit_rate,
            },
            rpz: RpzSnapshot {
                rules: rpz_rules,
                zones: rpz_zone_count,
                hits: rpz_total_hits,
                per_action: self
                    .rpz
                    .as_ref()
                    .map(|r| r.action_stats())
                    .unwrap_or_default(),
                per_zone: rpz_zones
                    .into_iter()
                    .map(|z| ZoneSnapshot {
                        name: z.name,
                        rules: z.rules,
                        hits: z.hits,
                    })
                    .collect(),
            },
        }
    }

    fn cmd_top_blocked(&self, n: usize) -> String {
        let n = n.clamp(1, 1000);
        let items = match &self.events {
            Some(e) => e
                .top_blocked_redacted(n)
                .into_iter()
                .map(|(qname, hits)| TopItem { qname, hits })
                .collect(),
            None => Vec::new(),
        };
        serde_json::to_string(&TopResponse { items }).unwrap_or_else(|e| format!("ERROR: {}", e))
    }

    fn cmd_reload_rpz(&self) -> String {
        if let Some(reload) = &self.reload {
            return match reload.reload_rpz() {
                Ok(n) => serde_json::json!({ "ok": true, "rules": n }).to_string(),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            };
        }
        match &self.rpz {
            Some(rpz) => match rpz.reload_all() {
                Ok(n) => serde_json::json!({ "ok": true, "rules": n }).to_string(),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            },
            None => "{\"ok\":false,\"error\":\"rpz not configured\"}".to_string(),
        }
    }

    fn cmd_reload_tls(&self) -> String {
        match &self.reload {
            Some(reload) => match reload.reload_tls() {
                Ok(()) => "{\"ok\":true}".to_string(),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            },
            None => "{\"ok\":false,\"error\":\"tls not configured\"}".to_string(),
        }
    }

    fn cmd_reload_zones(&self) -> String {
        match &self.reload {
            Some(reload) => match reload.reload_zones() {
                Ok(n) => serde_json::json!({ "ok": true, "zones": n }).to_string(),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            },
            None => "{\"ok\":false,\"error\":\"zone-files authoritative source not configured\"}"
                .to_string(),
        }
    }

    fn cmd_reload_all(&self) -> String {
        if let Some(reload) = &self.reload {
            let report = reload.reload_all();
            return serde_json::to_string(&report).unwrap_or_else(|e| format!("ERROR: {e}"));
        }
        self.cmd_reload_rpz()
    }

    async fn cmd_watch(
        &self,
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        secs: u64,
    ) -> anyhow::Result<()> {
        let mut tick = tokio::time::interval(Duration::from_secs(secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let snap = self.snapshot();
            let mut line = match serde_json::to_string(&snap) {
                Ok(s) => s,
                Err(e) => serde_json::json!({ "error": e.to_string() }).to_string(),
            };
            line.push('\n');
            if writer.write_all(line.as_bytes()).await.is_err() {
                return Ok(());
            }
            if writer.flush().await.is_err() {
                return Ok(());
            }
        }
    }

    async fn cmd_tail_blocks(
        &self,
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        replay: usize,
    ) -> anyhow::Result<()> {
        let Some(events) = self.events.clone() else {
            writer
                .write_all(b"{\"error\":\"events not configured\"}\n")
                .await?;
            return Ok(());
        };

        // Subscribe BEFORE replaying so we don't miss anything between the two.
        let mut rx = events.subscribe();
        if replay > 0 {
            for ev in events.recent(replay) {
                let mut line = serde_json::to_string(&ev)?;
                line.push('\n');
                if writer.write_all(line.as_bytes()).await.is_err() {
                    return Ok(());
                }
            }
            writer.flush().await.ok();
        }

        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let mut line = match serde_json::to_string(&ev) {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    line.push('\n');
                    if writer.write_all(line.as_bytes()).await.is_err() {
                        return Ok(());
                    }
                    if writer.flush().await.is_err() {
                        return Ok(());
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Slow client — keep going, drop the missed events.
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            }
        }
    }

    fn cmd_flush_cache(&self) -> String {
        self.cache.flush();
        "OK: cache flushed".to_string()
    }

    fn cmd_flush_name(&self, name: &str) -> String {
        match crate::protocol::name::DnsName::from_str(name) {
            Ok(dns_name) => {
                self.cache.flush_name(&dns_name);
                format!("OK: flushed entries for {}", name)
            }
            Err(e) => format!("ERROR: invalid name '{}': {}", name, e),
        }
    }

    fn cmd_help(&self) -> String {
        "Commands:\n\
         stats             - Cache statistics (text)\n\
         stats-json        - Full snapshot as JSON (cache + RPZ + per-zone)\n\
         watch <secs>      - Stream stats-json every N seconds (1..60)\n\
         tail-blocks [N]   - Replay last N block events then live-tail (JSONL)\n\
         top-blocked [N]   - Top N blocked qnames (JSON)\n\
         reload-rpz        - Rebuild RPZ state from disk\n\
         reload-tls        - Reload DoT TLS certificate and key from disk\n\
         reload-zones      - Atomically reload file-backed authoritative zones\n\
         reload-all        - Reload RPZ, DoT TLS and zone files\n\
         flush-cache       - Flush all cache entries\n\
         flush-name <n>    - Flush cache entries for a domain\n\
         ping              - Liveness check\n\
         version           - Server version\n\
         help              - Show this help\n\
         OK"
        .to_string()
    }
}

/// Bind the control socket with mode 0660 without touching the process
/// umask, which other threads share: a temporary umask would also apply to
/// files and directories they create meanwhile. The socket is bound inside
/// a private 0700 directory beside the final path, so it is never reachable
/// with wider permissions, then given mode 0660 and renamed into place.
fn bind_control_socket(socket_path: &Path) -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    let parent = socket_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Short names: Unix socket paths are limited to about 104 bytes.
    let staging = parent.join(format!(
        ".c{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let staged = staging.join("s");
    let bound = (|| -> anyhow::Result<UnixListener> {
        let listener = UnixListener::bind(&staged)?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o660))?;
        std::fs::rename(&staged, socket_path)?;
        Ok(listener)
    })();
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_dir(&staging);
    bound
}

async fn read_control_command_line<R>(reader: &mut R, line: &mut String) -> std::io::Result<usize>
where
    R: AsyncBufRead + Unpin,
{
    line.clear();
    let mut limited = (&mut *reader).take((MAX_CONTROL_COMMAND_BYTES + 1) as u64);
    let bytes_read = limited.read_line(line).await?;
    if bytes_read > MAX_CONTROL_COMMAND_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "control command exceeds byte limit",
        ));
    }
    Ok(bytes_read)
}

#[derive(serde::Serialize)]
struct StatsSnapshot {
    ts: u64,
    cache: CacheSnapshot,
    rpz: RpzSnapshot,
}

#[derive(serde::Serialize)]
struct CacheSnapshot {
    entries: u64,
    max_entries: u64,
    estimated_bytes: u64,
    max_estimated_bytes: u64,
    hits: u64,
    misses: u64,
    insertions: u64,
    rejected_admissions: u64,
    evictions: u64,
    hit_rate_pct: f64,
}

#[derive(serde::Serialize)]
struct RpzSnapshot {
    rules: u64,
    zones: u64,
    hits: u64,
    per_action: crate::rpz::engine::ActionStats,
    per_zone: Vec<ZoneSnapshot>,
}

#[derive(serde::Serialize)]
struct ZoneSnapshot {
    name: String,
    rules: u64,
    hits: u64,
}

#[derive(serde::Serialize)]
struct TopResponse {
    items: Vec<TopItem>,
}

#[derive(serde::Serialize)]
struct TopItem {
    qname: String,
    hits: u64,
}

fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::Duration;

    #[tokio::test]
    async fn overlong_control_line_reads_only_the_bounded_prefix() {
        let input = vec![b'x'; MAX_CONTROL_COMMAND_BYTES + 1_000_000];
        let cursor = Cursor::new(input);
        let mut reader = BufReader::with_capacity(1, cursor);
        let mut line = String::new();

        let error = read_control_command_line(&mut reader, &mut line)
            .await
            .expect_err("overlong command must be rejected");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(line.len(), MAX_CONTROL_COMMAND_BYTES + 1);
        assert_eq!(
            reader.get_ref().position(),
            (MAX_CONTROL_COMMAND_BYTES + 1) as u64,
            "the control handler must stop reading after the bounded prefix"
        );
    }

    #[tokio::test]
    async fn control_line_accepts_exact_byte_limit_with_newline() {
        let mut input = vec![b'x'; MAX_CONTROL_COMMAND_BYTES - 1];
        input.push(b'\n');
        let mut reader = BufReader::with_capacity(1, Cursor::new(input));
        let mut line = String::new();

        let bytes_read = read_control_command_line(&mut reader, &mut line)
            .await
            .expect("a command at the limit must be accepted");

        assert_eq!(bytes_read, MAX_CONTROL_COMMAND_BYTES);
        assert_eq!(line.len(), MAX_CONTROL_COMMAND_BYTES);
    }

    #[test]
    fn test_command_parsing() {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let server = ControlServer::new(cache);

        assert!(server.handle_command("ping").contains("PONG"));
        assert!(server.handle_command("version").contains("rDNS"));
        let stats = server.handle_command("stats");
        assert!(stats.contains("cache.entries="));
        assert!(stats.contains("udp.inflight_limit="));
        assert!(stats.contains("udp.inflight_rejections_total="));
        assert!(stats.contains("udp.resolution_timeouts_total="));
        assert!(server.handle_command("flush-cache").contains("OK"));
        assert!(server.handle_command("help").contains("Commands:"));
        assert!(server.handle_command("unknown").contains("ERROR"));
        assert!(server.handle_command("flush-name").contains("ERROR"));
        assert!(
            server
                .handle_command("flush-name example.com")
                .contains("OK")
        );
    }

    #[test]
    fn test_stats_json_is_valid_json() {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let server = ControlServer::new(cache);
        let out = server.handle_command("stats-json");
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert!(v["cache"]["max_entries"].is_number());
        assert!(v["cache"]["estimated_bytes"].is_number());
        assert!(v["cache"]["max_estimated_bytes"].is_number());
        assert!(v["rpz"]["rules"].is_number());
    }

    #[test]
    fn test_reload_rpz_without_engine() {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let server = ControlServer::new(cache);
        assert!(
            server
                .handle_command("reload-rpz")
                .contains("not configured")
        );
    }

    #[test]
    fn failed_rpz_reload_reply_is_valid_json_with_the_error() {
        let dir = std::env::temp_dir().join(format!("rdns-control-rpz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("zone\u{1}name.rpz");
        std::fs::write(&path, "blocked.example CNAME .\n").unwrap();
        let rpz = crate::rpz::RpzEngine::new();
        rpz.load_zone_file(
            &path,
            &crate::protocol::name::DnsName::from_str("block.rpz").unwrap(),
        )
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        let server = ControlServer::new(CacheStore::new(32, 60, 86400, 60)).with_rpz(Arc::new(rpz));

        let reply = server.handle_command("reload-rpz");
        let value: serde_json::Value = serde_json::from_str(&reply)
            .unwrap_or_else(|error| panic!("reply is not JSON ({error}): {reply}"));
        assert_eq!(value["ok"], false);
        assert!(
            value["error"]
                .as_str()
                .unwrap()
                .contains("keeping the current policy"),
            "{reply}"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn test_top_blocked_empty() {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let server = ControlServer::new(cache);
        let out = server.handle_command("top-blocked 10");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_stats_json_includes_per_action_and_top_blocked_redacts_subdomains() {
        use crate::protocol::name::DnsName;

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let rpz = Arc::new(RpzEngine::new());
        let events = BlockEvents::new();
        rpz.set_event_sink(events.clone());
        let zone = DnsName::from_str("policy.rpz").unwrap();
        rpz.load_zone_str("*.ads.example CNAME .\nredir.example A 192.0.2.99\n", &zone)
            .unwrap();

        assert!(
            rpz.check(&DnsName::from_str("secret-cookie.user.ads.example").unwrap())
                .is_some()
        );
        assert!(
            rpz.check(&DnsName::from_str("redir.example").unwrap())
                .is_some()
        );

        let server = ControlServer::new(cache).with_rpz(rpz).with_events(events);

        let stats_raw = server.handle_command("stats-json");
        let stats: serde_json::Value = serde_json::from_str(&stats_raw).unwrap();
        assert_eq!(stats["rpz"]["per_action"]["nxdomain"], 1);
        assert_eq!(stats["rpz"]["per_action"]["redirect"], 1);
        assert_eq!(stats["rpz"]["per_action"]["drop"], 0);

        let top_raw = server.handle_command("top-blocked 10");
        assert!(
            !top_raw.contains("secret-cookie"),
            "top-blocked must redact raw subdomain labels: {top_raw}"
        );
        assert!(
            top_raw.contains("*.ads.example."),
            "top-blocked should aggregate under redacted suffix: {top_raw}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn binding_the_control_socket_does_not_change_permissions_of_concurrent_files() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        // Unix socket paths are limited to about 104 bytes; keep this short.
        let root = std::env::temp_dir().join(format!("rdns-um-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let observer_stop = stop.clone();
        let observer_root = root.join("observer");
        std::fs::create_dir(&observer_root).unwrap();
        // Another thread keeps creating directories while sockets are bound;
        // the process umask must never make them untraversable.
        let observer = std::thread::spawn(move || {
            let mut damaged = 0usize;
            let mut index = 0usize;
            while !observer_stop.load(Ordering::Relaxed) {
                let dir = observer_root.join(index.to_string());
                std::fs::create_dir(&dir).unwrap();
                let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
                if mode & 0o100 == 0 {
                    damaged += 1;
                }
                std::fs::remove_dir(&dir).unwrap();
                index += 1;
            }
            damaged
        });
        for index in 0..200 {
            let socket_path = root.join(format!("c{index}"));
            let server = ControlServer::new(CacheStore::new(32, 60, 86400, 60));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let task_path = socket_path.clone();
            let task = tokio::spawn(async move { server.serve(&task_path, shutdown_rx).await });
            tokio::time::timeout(Duration::from_secs(2), async {
                while !socket_path.exists() {
                    assert!(!task.is_finished(), "control socket failed to bind");
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("control socket should appear");
            assert_eq!(
                std::fs::metadata(&socket_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o660
            );
            shutdown_tx.send(true).unwrap();
            task.await.unwrap().unwrap();
            assert!(
                std::fs::read_dir(&root).unwrap().all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".c")),
                "the private staging directory must be removed"
            );
        }
        stop.store(true, Ordering::Relaxed);
        let damaged = observer.join().unwrap();
        std::fs::remove_dir_all(&root).ok();
        assert_eq!(
            damaged, 0,
            "directories created while binding lost their execute bit"
        );
    }

    #[tokio::test]
    async fn unix_socket_serves_an_exact_limit_line_and_closes_on_an_oversized_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let socket_path = std::env::temp_dir().join(format!(
            "rdns-control-limit-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let server = ControlServer::new(CacheStore::new(32, 60, 86400, 60));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task_path = socket_path.clone();
        let task = tokio::spawn(async move { server.serve(&task_path, shutdown_rx).await });
        let connect = || async {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match tokio::net::UnixStream::connect(&socket_path).await {
                        Ok(stream) => break stream,
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            })
            .await
            .expect("control listener should bind")
        };

        // Exactly MAX_CONTROL_COMMAND_BYTES including the newline is accepted.
        let mut exact = connect().await;
        let mut line = format!("{:<width$}", "ping", width = MAX_CONTROL_COMMAND_BYTES - 1);
        line.push('\n');
        assert_eq!(line.len(), MAX_CONTROL_COMMAND_BYTES);
        exact.write_all(line.as_bytes()).await.unwrap();
        let mut reply = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), exact.read(&mut reply))
            .await
            .expect("exact-limit command should be answered")
            .unwrap();
        assert!(String::from_utf8_lossy(&reply[..n]).contains("PONG"));
        drop(exact);

        // One MiB without a newline, and the write side stays open: only a
        // limit enforced while reading can end the command. The server must
        // reject it after limit + 1 bytes and close the connection.
        let (mut reader, mut writer) = connect().await.into_split();
        let flood = tokio::spawn(async move {
            let _ = writer.write_all(&vec![b'a'; 1024 * 1024]).await;
            let _keep_write_side_open = writer;
            std::future::pending::<()>().await;
        });
        // The server closes with unread input queued. macOS then delivers
        // the error line and EOF; Linux resets the stream, which may discard
        // part of the line. Either way the connection must end promptly.
        let mut response = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(2), reader.read_to_end(&mut response))
            .await
            .expect("an oversized command must close the connection");
        let error_line = b"ERROR: command too long\n";
        match ended {
            Ok(_) => assert_eq!(response, error_line),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                assert!(error_line.starts_with(&response), "{response:?}");
            }
            Err(error) => panic!("unexpected close: {error}"),
        }
        flood.abort();

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("control listener should finish")
            .expect("control listener task should join")
            .expect("control listener should shut down cleanly");
    }

    #[tokio::test]
    async fn shutdown_stops_accepting_and_drains_control_connection() {
        let socket_path = std::env::temp_dir().join(format!(
            "rdns-control-shutdown-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let server = ControlServer::new(CacheStore::new(32, 60, 86400, 60));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task_path = socket_path.clone();
        let task = tokio::spawn(async move { server.serve(&task_path, shutdown_rx).await });
        let client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match tokio::net::UnixStream::connect(&socket_path).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("control listener should bind");

        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished(), "open control connection should drain");

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("control listener should finish after client closes")
            .expect("control listener task should join")
            .expect("control listener should shut down cleanly");
        assert!(!socket_path.exists());
    }
}
