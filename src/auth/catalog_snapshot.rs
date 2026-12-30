//! Last-known-good copy of the PostgreSQL catalog on local disk.
//!
//! When `[authoritative.database] snapshot_file` is set, the server keeps the
//! rows of every zone it loaded from PostgreSQL, and the stored forward
//! zones, and writes them to that file atomically. If PostgreSQL cannot be
//! reached when the server starts, it serves the zones in the file instead,
//! refuses writes until PostgreSQL is back and its schema is verified, and
//! then reconciles with the database.
//!
//! The file holds the rows as PostgreSQL stores them (the fields of a
//! `secure-dns-manager.zone-export` v1 record), so loading it goes through
//! the same parser and serving checks as loading the database.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SNAPSHOT_FORMAT: &str = "secure-dns-manager.catalog-snapshot";
pub const SNAPSHOT_VERSION: u32 = 1;
/// Larger files are refused before they are read.
pub const MAX_SNAPSHOT_BYTES: u64 = 1 << 30;
/// How often the writer looks for changes.
pub const WRITE_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// An unchanged catalog is written again this often, so the time it was
/// last confirmed against PostgreSQL stays recent.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(3600);

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSoa {
    pub mname: String,
    pub rname: String,
    pub serial: i64,
    pub refresh: i64,
    pub retry: i64,
    pub expire: i64,
    pub minimum: i64,
    pub ttl: i32,
}

/// One stored record row, as PostgreSQL holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecord {
    pub name: String,
    pub rtype: String,
    pub rclass: String,
    pub ttl: i32,
    pub rdata: String,
}

/// An active zone at the database version the server loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotZone {
    pub id: i64,
    pub revision: i64,
    pub name: String,
    pub soa: SnapshotSoa,
    pub records: Vec<SnapshotRecord>,
}

/// One stored forward zone row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotForwardZone {
    pub name: String,
    pub transport: String,
    pub forwarders: serde_json::Value,
    pub dnssec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotForwardZones {
    pub revision: i64,
    pub items: Vec<SnapshotForwardZone>,
}

/// What the checksum covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotBody {
    /// The last time the catalog was reconciled with PostgreSQL.
    pub confirmed_at_unix_ms: u64,
    /// Sorted by name.
    pub zones: Vec<SnapshotZone>,
    /// `None` when the stored forward zones were never read.
    pub forward_zones: Option<SnapshotForwardZones>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    format: String,
    version: u32,
    sha256: String,
    #[serde(borrow)]
    body: &'a RawValue,
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The file contents for a body.
pub fn encode(body: &SnapshotBody) -> anyhow::Result<Vec<u8>> {
    let body = serde_json::to_string(body)?;
    let sha = sha256_hex(body.as_bytes());
    let mut out = Vec::with_capacity(body.len() + 160);
    out.extend_from_slice(
        format!(
            "{{\"format\":\"{SNAPSHOT_FORMAT}\",\"version\":{SNAPSHOT_VERSION},\"sha256\":\"{sha}\",\"body\":"
        )
        .as_bytes(),
    );
    out.extend_from_slice(body.as_bytes());
    out.extend_from_slice(b"}\n");
    Ok(out)
}

/// Check the format, version and checksum, then the age.
pub fn decode(bytes: &[u8], max_age: Duration, now_unix_ms: u64) -> anyhow::Result<SnapshotBody> {
    let envelope: Envelope<'_> = serde_json::from_slice(bytes)
        .map_err(|error| anyhow::anyhow!("not a catalog snapshot: {error}"))?;
    if envelope.format != SNAPSHOT_FORMAT || envelope.version != SNAPSHOT_VERSION {
        anyhow::bail!(
            "unsupported catalog snapshot format {} v{}; expected {SNAPSHOT_FORMAT} v{SNAPSHOT_VERSION}",
            envelope.format,
            envelope.version
        );
    }
    let actual = sha256_hex(envelope.body.get().as_bytes());
    if actual != envelope.sha256 {
        anyhow::bail!("catalog snapshot checksum does not match its contents");
    }
    let body: SnapshotBody = serde_json::from_str(envelope.body.get())?;
    let age_ms = now_unix_ms.saturating_sub(body.confirmed_at_unix_ms);
    if u128::from(age_ms) > max_age.as_millis() {
        anyhow::bail!(
            "catalog snapshot was last confirmed against PostgreSQL {} s ago, more than snapshot_max_age_secs = {}",
            age_ms / 1000,
            max_age.as_secs()
        );
    }
    Ok(body)
}

/// Read and check a snapshot file.
pub fn read(path: &Path, max_age: Duration) -> anyhow::Result<SnapshotBody> {
    let read = || -> anyhow::Result<SnapshotBody> {
        let len = std::fs::metadata(path)?.len();
        if len > MAX_SNAPSHOT_BYTES {
            anyhow::bail!("file is {len} bytes, more than the {MAX_SNAPSHOT_BYTES} byte limit");
        }
        let bytes = std::fs::read(path)?;
        decode(&bytes, max_age, now_unix_ms())
    };
    read().map_err(|error| {
        anyhow::anyhow!(
            "catalog snapshot {} cannot be used: {error}",
            path.display()
        )
    })
}

/// Replace `path` with `bytes`: a new file with mode 0600 in the same
/// directory, synced, renamed over the old one, then the directory synced.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid snapshot path {}", path.display()))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|error| anyhow::anyhow!("failed to generate a temp file name: {error}"))?;
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{:016x}",
        std::process::id(),
        u64::from_be_bytes(nonce)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options
        .open(&tmp_path)
        .map_err(|error| anyhow::anyhow!("failed to create {}: {error}", tmp_path.display()))?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    #[cfg(unix)]
    std::fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| anyhow::anyhow!("failed to sync {}: {error}", parent.display()))?;
    Ok(())
}

/// The rows the server serves, kept for the next write.
#[derive(Debug, Default)]
pub struct CatalogSnapshotState {
    zones: Mutex<BTreeMap<String, Arc<SnapshotZone>>>,
    forward_zones: Mutex<Option<SnapshotForwardZones>>,
    /// Bumped on every change.
    generation: AtomicU64,
    /// 0 until the catalog is first reconciled with PostgreSQL.
    confirmed_at_unix_ms: AtomicU64,
}

impl CatalogSnapshotState {
    pub fn new() -> Self {
        Self::default()
    }

    fn changed(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub fn record_zone(&self, zone: SnapshotZone) {
        self.zones.lock().insert(zone.name.clone(), Arc::new(zone));
        self.changed();
    }

    pub fn remove_zone(&self, name: &str) {
        if self.zones.lock().remove(name).is_some() {
            self.changed();
        }
    }

    pub fn record_forward_zones(&self, forward_zones: SnapshotForwardZones) {
        let mut current = self.forward_zones.lock();
        if current.as_ref() != Some(&forward_zones) {
            *current = Some(forward_zones);
            drop(current);
            self.changed();
        }
    }

    /// The catalog matches PostgreSQL as of now.
    pub fn confirm(&self, now_unix_ms: u64) {
        self.confirmed_at_unix_ms
            .fetch_max(now_unix_ms, Ordering::AcqRel);
    }

    /// Start from a snapshot read at boot. Its confirmation time is kept:
    /// the file is written again only after PostgreSQL confirms it.
    pub fn seed(&self, body: &SnapshotBody) {
        let mut zones = self.zones.lock();
        zones.clear();
        for zone in &body.zones {
            zones.insert(zone.name.clone(), Arc::new(zone.clone()));
        }
        drop(zones);
        *self.forward_zones.lock() = body.forward_zones.clone();
        self.changed();
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn confirmed_at_unix_ms(&self) -> u64 {
        self.confirmed_at_unix_ms.load(Ordering::Acquire)
    }

    /// The body to write now. Rows are copied out by pointer; the lock is
    /// not held while the body is serialized.
    pub fn body(&self) -> SnapshotBody {
        let zones: Vec<Arc<SnapshotZone>> = self.zones.lock().values().cloned().collect();
        SnapshotBody {
            confirmed_at_unix_ms: self.confirmed_at_unix_ms(),
            zones: zones.iter().map(|zone| (**zone).clone()).collect(),
            forward_zones: self.forward_zones.lock().clone(),
        }
    }
}

/// What the writer last wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Written {
    pub generation: u64,
    pub confirmed_at_unix_ms: u64,
}

/// Whether the file needs writing: never before PostgreSQL confirmed the
/// catalog, then on any change, and at least every `REFRESH_INTERVAL`
/// while PostgreSQL keeps confirming it.
pub fn due(state: &CatalogSnapshotState, last: Option<Written>) -> Option<Written> {
    let now = Written {
        generation: state.generation(),
        confirmed_at_unix_ms: state.confirmed_at_unix_ms(),
    };
    if now.confirmed_at_unix_ms == 0 {
        return None;
    }
    match last {
        None => Some(now),
        Some(last) if last.generation != now.generation => Some(now),
        Some(last)
            if u128::from(
                now.confirmed_at_unix_ms
                    .saturating_sub(last.confirmed_at_unix_ms),
            ) >= REFRESH_INTERVAL.as_millis() =>
        {
            Some(now)
        }
        Some(_) => None,
    }
}

/// Keep the file in line with the served catalog.
pub async fn run_writer(state: Arc<CatalogSnapshotState>, path: std::path::PathBuf) {
    let mut last: Option<Written> = None;
    let mut interval = tokio::time::interval(WRITE_CHECK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let Some(next) = due(&state, last) else {
            continue;
        };
        let state = state.clone();
        let target = path.clone();
        let result = tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
            let body = state.body();
            let zones = body.zones.len();
            write_atomic(&target, &encode(&body)?)?;
            Ok(zones)
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|result| result);
        match result {
            Ok(zones) => {
                tracing::debug!(path = %path.display(), zones, "Wrote the catalog snapshot");
                last = Some(next);
            }
            Err(error) => tracing::warn!(
                path = %path.display(),
                error = %error,
                "Could not write the catalog snapshot; the previous file is unchanged"
            ),
        }
    }
}

/// SQLSTATEs that mean the server could not be reached or is not accepting
/// connections yet: class 08 (connection exception), and 57P01-57P03
/// (shut down, or starting up).
pub fn is_unreachable_sqlstate(code: &str) -> bool {
    code.starts_with("08") || matches!(code, "57P01" | "57P02" | "57P03")
}

/// Whether a connection error means PostgreSQL is unreachable, as opposed
/// to refusing this server (credentials, TLS, a missing database). Only an
/// unreachable database makes the server fall back to the snapshot.
pub fn is_unreachable(error: &anyhow::Error) -> bool {
    match error.downcast_ref::<sqlx::Error>() {
        Some(sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed) => true,
        Some(sqlx::Error::Database(database)) => database
            .code()
            .is_some_and(|code| is_unreachable_sqlstate(&code)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str, revision: i64) -> SnapshotZone {
        SnapshotZone {
            id: 7,
            revision,
            name: name.to_string(),
            soa: SnapshotSoa {
                mname: format!("ns1.{name}"),
                rname: format!("hostmaster.{name}"),
                serial: 2026123001,
                refresh: 3600,
                retry: 600,
                expire: 604800,
                minimum: 300,
                ttl: 3600,
            },
            records: vec![SnapshotRecord {
                name: format!("www.{name}"),
                rtype: "A".into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: "192.0.2.10".into(),
            }],
        }
    }

    fn body(confirmed_at_unix_ms: u64) -> SnapshotBody {
        SnapshotBody {
            confirmed_at_unix_ms,
            zones: vec![zone("example.com.", 3)],
            forward_zones: Some(SnapshotForwardZones {
                revision: 2,
                items: vec![SnapshotForwardZone {
                    name: "corp.internal.".into(),
                    transport: "plain".into(),
                    forwarders: serde_json::json!([{"address": "10.0.0.53:53"}]),
                    dnssec: false,
                }],
            }),
        }
    }

    const DAY: Duration = Duration::from_secs(86_400);

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "rdns-snapshot-{tag}-{}-{:016x}",
            std::process::id(),
            u64::from_be_bytes(nonce)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_snapshot_reads_back_as_written() {
        let written = body(1_000_000);
        let bytes = encode(&written).unwrap();
        let read = decode(&bytes, DAY, 1_000_000 + 60_000).unwrap();
        assert_eq!(read, written);
        let envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(envelope["format"], SNAPSHOT_FORMAT);
        assert_eq!(envelope["version"], SNAPSHOT_VERSION);
    }

    #[test]
    fn a_snapshot_whose_contents_changed_is_refused() {
        let bytes = encode(&body(1_000_000)).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let tampered = text.replace("192.0.2.10", "192.0.2.66");
        assert_ne!(text, tampered);
        let error = decode(tampered.as_bytes(), DAY, 1_000_000).unwrap_err();
        assert!(error.to_string().contains("checksum"), "{error}");
    }

    #[test]
    fn a_snapshot_of_another_format_or_version_is_refused() {
        let text = String::from_utf8(encode(&body(1_000_000)).unwrap()).unwrap();
        for (from, to) in [
            (SNAPSHOT_FORMAT, "secure-dns-manager.zone-export"),
            ("\"version\":1", "\"version\":2"),
        ] {
            let changed = text.replacen(from, to, 1);
            let error = decode(changed.as_bytes(), DAY, 1_000_000).unwrap_err();
            assert!(error.to_string().contains("unsupported"), "{error}");
        }
    }

    #[test]
    fn a_snapshot_older_than_the_maximum_age_is_refused() {
        let confirmed = 10_000_000_u64;
        let bytes = encode(&body(confirmed)).unwrap();
        let max_age = Duration::from_secs(3600);
        assert!(decode(&bytes, max_age, confirmed + 3_600_000).is_ok());
        let error = decode(&bytes, max_age, confirmed + 3_600_001).unwrap_err();
        assert!(
            error.to_string().contains("snapshot_max_age_secs"),
            "{error}"
        );
    }

    #[test]
    fn writing_replaces_the_file_with_mode_0600_and_leaves_no_temp_file() {
        let dir = temp_dir("write");
        let path = dir.join("catalog.snapshot.json");
        std::fs::write(&path, b"old").unwrap();
        let written = body(now_unix_ms());
        let bytes = encode(&written).unwrap();
        write_atomic(&path, &bytes).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from("catalog.snapshot.json")]
        );
        assert_eq!(read(&path, DAY).unwrap(), written);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_larger_than_the_limit_is_refused_before_it_is_read() {
        let dir = temp_dir("large");
        let path = dir.join("catalog.snapshot.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_SNAPSHOT_BYTES + 1).unwrap();
        let error = read(&path, DAY).unwrap_err();
        assert!(error.to_string().contains("byte limit"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_writer_waits_for_a_confirmation_then_writes_on_change_and_hourly() {
        let state = CatalogSnapshotState::new();
        state.record_zone(zone("example.com.", 1));
        assert_eq!(
            due(&state, None),
            None,
            "never written before PostgreSQL confirms"
        );

        state.confirm(1_000);
        let first = due(&state, None).expect("first write");
        assert_eq!(due(&state, Some(first)), None, "nothing changed");

        state.record_zone(zone("example.com.", 2));
        let second = due(&state, Some(first)).expect("a changed zone is written");

        state.confirm(1_000 + REFRESH_INTERVAL.as_millis() as u64 - 1);
        assert_eq!(due(&state, Some(second)), None);
        state.confirm(1_000 + REFRESH_INTERVAL.as_millis() as u64);
        assert!(due(&state, Some(second)).is_some(), "refreshed hourly");

        let body = state.body();
        assert_eq!(body.zones.len(), 1);
        assert_eq!(body.zones[0].revision, 2);
    }

    #[test]
    fn unchanged_forward_zones_and_absent_zones_do_not_count_as_changes() {
        let state = CatalogSnapshotState::new();
        let forward = body(0).forward_zones.unwrap();
        state.record_forward_zones(forward.clone());
        let generation = state.generation();
        state.record_forward_zones(forward);
        state.remove_zone("missing.example.");
        assert_eq!(state.generation(), generation);
    }

    #[test]
    fn only_connection_failures_count_as_an_unreachable_database() {
        let refused = anyhow::Error::from(sqlx::Error::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        )));
        assert!(is_unreachable(&refused));
        assert!(is_unreachable(&anyhow::Error::from(
            sqlx::Error::PoolTimedOut
        )));
        assert!(!is_unreachable(&anyhow::Error::from(
            sqlx::Error::Configuration("bad url".into())
        )));
        assert!(!is_unreachable(&anyhow::anyhow!("migration 5 is pending")));
        for code in ["08001", "08006", "57P03"] {
            assert!(is_unreachable_sqlstate(code), "{code}");
        }
        // Wrong password, unknown database, no permission: not an outage.
        for code in ["28P01", "3D000", "42501"] {
            assert!(!is_unreachable_sqlstate(code), "{code}");
        }
    }
}
