//! PostgreSQL backend for zone storage.
//! Only compiled when the `postgres` feature is enabled.

#[cfg(feature = "postgres")]
mod inner {
    use crate::auth::catalog::ZoneCatalog;
    use crate::auth::catalog_snapshot::{
        CatalogSnapshotState, SnapshotBody, SnapshotRecord, SnapshotSoa, SnapshotZone,
    };
    use crate::auth::zone::Zone;
    use crate::config::DatabaseConfig;
    use crate::protocol::name::DnsName;
    use crate::protocol::rdata::{RData, SoaData};
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
    use parking_lot::RwLock;
    use serde::Serialize;
    use sqlx::postgres::{PgListener, PgPool, PgPoolOptions};
    use std::collections::{HashMap, HashSet};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::sync::Mutex;

    fn now_unix_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64
    }

    /// Per-zone catalog load status surfaced on management reads (`OPS-003`).
    #[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
    pub struct ZoneLoadStatus {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_loaded_at_unix_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_loaded_revision: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_error: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_error_at_unix_ms: Option<u64>,
    }

    /// Aggregate database zone-synchronization snapshot for `/api/v1/health`.
    #[derive(Debug, Clone, Serialize, PartialEq, Eq)]
    pub struct DatabaseSyncSnapshot {
        pub listener_connected: bool,
        pub errored_zones: usize,
        /// `"snapshot"` while the server serves the local catalog snapshot
        /// and waits for PostgreSQL, `"database"` otherwise.
        pub catalog_source: &'static str,
        /// When PostgreSQL last confirmed the snapshot being served.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub snapshot_confirmed_at_unix_ms: Option<u64>,
    }

    /// Shared per-zone load status and PostgreSQL LISTEN connection health.
    #[derive(Debug, Clone, Default)]
    pub struct DatabaseSyncHealth {
        listener_connected: Arc<AtomicBool>,
        zones: Arc<RwLock<HashMap<String, ZoneLoadStatus>>>,
        /// Set while the server serves a snapshot and PostgreSQL has not
        /// yet been reached and verified. Writes are refused meanwhile.
        awaiting_database: Arc<AtomicBool>,
        snapshot_confirmed_at_unix_ms: Arc<AtomicU64>,
        database_verified: Arc<tokio::sync::Notify>,
    }

    impl DatabaseSyncHealth {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn set_listener_connected(&self, connected: bool) {
            self.listener_connected.store(connected, Ordering::Relaxed);
        }

        pub fn record_zone_loaded(&self, zone_name: &str, revision: i64) {
            let now = now_unix_ms();
            let mut zones = self.zones.write();
            let entry = zones.entry(zone_name.to_string()).or_default();
            entry.last_loaded_at_unix_ms = Some(now);
            entry.last_loaded_revision = Some(revision);
            entry.last_error = None;
            entry.last_error_at_unix_ms = None;
        }

        pub fn record_zone_error(&self, zone_name: &str, error: impl Into<String>) {
            let now = now_unix_ms();
            let mut zones = self.zones.write();
            let entry = zones.entry(zone_name.to_string()).or_default();
            entry.last_error = Some(error.into());
            entry.last_error_at_unix_ms = Some(now);
        }

        pub fn record_zone_inactive_or_removed(&self, zone_name: &str) {
            self.zones.write().remove(zone_name);
        }

        pub fn zone_status(&self, zone_name: &str) -> Option<ZoneLoadStatus> {
            self.zones.read().get(zone_name).cloned()
        }

        pub fn snapshot(&self) -> DatabaseSyncSnapshot {
            let errored_zones = self
                .zones
                .read()
                .values()
                .filter(|status| status.last_error.is_some())
                .count();
            let awaiting = self.awaiting_database();
            DatabaseSyncSnapshot {
                listener_connected: self.listener_connected.load(Ordering::Relaxed),
                errored_zones,
                catalog_source: if awaiting { "snapshot" } else { "database" },
                snapshot_confirmed_at_unix_ms: awaiting
                    .then(|| self.snapshot_confirmed_at_unix_ms.load(Ordering::Acquire)),
            }
        }

        /// The server serves a snapshot confirmed at `confirmed_at_unix_ms`
        /// and has not verified PostgreSQL yet.
        pub fn set_serving_snapshot(&self, confirmed_at_unix_ms: u64) {
            self.snapshot_confirmed_at_unix_ms
                .store(confirmed_at_unix_ms, Ordering::Release);
            self.awaiting_database.store(true, Ordering::Release);
        }

        /// PostgreSQL is reachable, its schema verified, and the catalog
        /// reconciled with it.
        pub fn set_database_verified(&self) {
            self.awaiting_database.store(false, Ordering::Release);
            self.database_verified.notify_waiters();
        }

        /// True while writes must be refused: PostgreSQL has not been
        /// verified since the server started from a snapshot.
        pub fn awaiting_database(&self) -> bool {
            self.awaiting_database.load(Ordering::Acquire)
        }

        /// Return once PostgreSQL is verified (at once if it already is).
        pub async fn wait_for_database(&self) {
            loop {
                let notified = self.database_verified.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !self.awaiting_database() {
                    return;
                }
                notified.await;
            }
        }
    }

    /// Database-backed zone loader.
    pub struct DatabaseBackend {
        pool: PgPool,
        catalog: ZoneCatalog,
        catalog_sync: Mutex<()>,
        reconcile_interval: Duration,
        sync_health: DatabaseSyncHealth,
        snapshot: Option<Arc<CatalogSnapshotState>>,
    }

    impl DatabaseBackend {
        /// Connect to PostgreSQL using configured pool and reconciliation limits.
        pub async fn connect_with_config(
            db_cfg: &DatabaseConfig,
            catalog: ZoneCatalog,
        ) -> anyhow::Result<Self> {
            let pool = Self::pool_options(db_cfg)
                .connect(&db_cfg.connection)
                .await?;

            tracing::info!(
                max_connections = db_cfg.max_connections,
                acquire_timeout_ms = db_cfg.acquire_timeout_ms,
                reconcile_interval_secs = db_cfg.reconcile_interval_secs,
                "Connected to PostgreSQL"
            );

            Ok(Self::with_pool(pool, db_cfg, catalog))
        }

        /// A backend whose pool connects on first use, for a server that
        /// starts from a snapshot while PostgreSQL is unreachable.
        pub fn connect_lazy_with_config(
            db_cfg: &DatabaseConfig,
            catalog: ZoneCatalog,
        ) -> anyhow::Result<Self> {
            let pool = Self::pool_options(db_cfg).connect_lazy(&db_cfg.connection)?;
            Ok(Self::with_pool(pool, db_cfg, catalog))
        }

        fn pool_options(db_cfg: &DatabaseConfig) -> PgPoolOptions {
            PgPoolOptions::new()
                .max_connections(db_cfg.max_connections)
                .acquire_timeout(Duration::from_millis(db_cfg.acquire_timeout_ms))
        }

        fn with_pool(pool: PgPool, db_cfg: &DatabaseConfig, catalog: ZoneCatalog) -> Self {
            Self {
                pool,
                catalog,
                catalog_sync: Mutex::new(()),
                reconcile_interval: Duration::from_secs(db_cfg.reconcile_interval_secs),
                sync_health: DatabaseSyncHealth::new(),
                snapshot: None,
            }
        }

        /// Keep the rows of every loaded zone in `state` for the snapshot file.
        pub fn with_snapshot(mut self, state: Arc<CatalogSnapshotState>) -> Self {
            self.snapshot = Some(state);
            self
        }

        /// Serve the zones of a snapshot read at startup. Every zone goes
        /// through the same parser and serving checks as a database load; one
        /// that fails rejects the whole snapshot. Writes stay refused until
        /// PostgreSQL is verified.
        pub fn load_snapshot(&self, body: &SnapshotBody) -> anyhow::Result<usize> {
            for snapshot_zone in &body.zones {
                let (row, records) = rows_from_snapshot(snapshot_zone);
                let zone = build_zone(&row, &records).map_err(|error| {
                    anyhow::anyhow!("catalog snapshot zone '{}': {error}", snapshot_zone.name)
                })?;
                if !self.catalog.insert_versioned(zone, row.id, row.revision) {
                    anyhow::bail!(
                        "catalog snapshot zone '{}' could not be loaded (see the signing error above)",
                        snapshot_zone.name
                    );
                }
                self.sync_health
                    .record_zone_loaded(&snapshot_zone.name, snapshot_zone.revision);
            }
            if let Some(state) = &self.snapshot {
                state.seed(body);
            }
            self.sync_health
                .set_serving_snapshot(body.confirmed_at_unix_ms);
            Ok(body.zones.len())
        }

        /// Return a cheap clone of the pool for the HTTP management API.
        pub fn pool(&self) -> PgPool {
            self.pool.clone()
        }

        /// Return a cheap handle to per-zone load and listener sync status (`OPS-003`).
        pub fn sync_health(&self) -> DatabaseSyncHealth {
            self.sync_health.clone()
        }

        /// Apply pending database migrations using a dedicated connection.
        pub async fn run_migrations(connection_string: &str) -> anyhow::Result<()> {
            let pool = PgPoolOptions::new()
                .max_connections(2)
                .acquire_timeout(Duration::from_secs(10))
                .connect(connection_string)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "failed to connect to database for migrations: {}",
                        sanitize_db_error(&e.to_string())
                    )
                })?;

            sqlx::migrate!("./migrations")
                .run(&pool)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "failed to apply database migrations: {}",
                        sanitize_db_error(&e.to_string())
                    )
                })?;

            pool.close().await;
            tracing::info!("Database migrations applied");
            Ok(())
        }

        /// Verify that all embedded migrations have been applied to the database.
        ///
        /// Verifies that `_sqlx_migrations` exists and contains an entry for every
        /// embedded migration with matching checksum and success = true.
        ///
        /// If any migration is pending or has a mismatched checksum, returns an error
        /// directing the operator to run `rdns --migrate-only` with `RDNS_MIGRATE_DATABASE_URL`.
        pub async fn verify_migrations(&self) -> anyhow::Result<()> {
            let table_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM information_schema.tables
                    WHERE table_schema = 'public' AND table_name = '_sqlx_migrations'
                )",
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to check _sqlx_migrations table: {}",
                    sanitize_db_error(&e.to_string())
                )
            })?;

            if !table_exists {
                anyhow::bail!(
                    "database migrations are pending: _sqlx_migrations table does not exist. Run 'rdns --migrate-only' with RDNS_MIGRATE_DATABASE_URL before starting the server."
                );
            }

            #[derive(sqlx::FromRow)]
            struct MigrationRecord {
                version: i64,
                checksum: Vec<u8>,
                success: bool,
            }

            let applied = sqlx::query_as::<_, MigrationRecord>(
                "SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to query _sqlx_migrations: {}",
                    sanitize_db_error(&e.to_string())
                )
            })?;

            let applied_map: std::collections::HashMap<i64, (Vec<u8>, bool)> = applied
                .into_iter()
                .map(|r| (r.version, (r.checksum, r.success)))
                .collect();

            let migrator = sqlx::migrate!("./migrations");
            let embedded_versions: std::collections::HashSet<i64> =
                migrator.iter().map(|m| m.version).collect();

            // An applied migration this binary does not embed means the schema is
            // newer than the binary. Report the lowest such version, so the message
            // does not depend on hash order.
            if let Some(version) = applied_map
                .keys()
                .filter(|version| !embedded_versions.contains(version))
                .min()
            {
                anyhow::bail!(
                    "database schema is newer than this binary: migration version {} is applied in the database but not embedded in this binary. Upgrade the binary before starting the server.",
                    version
                );
            }

            for migration in migrator.iter() {
                match applied_map.get(&migration.version) {
                    Some((checksum, success)) => {
                        if !*success {
                            anyhow::bail!(
                                "database migration {} is marked as failed. Run 'rdns --migrate-only' with RDNS_MIGRATE_DATABASE_URL before starting the server.",
                                migration.version
                            );
                        }
                        if checksum.as_slice() != migration.checksum.as_ref() {
                            anyhow::bail!(
                                "database migration {} checksum mismatch. Run 'rdns --migrate-only' with RDNS_MIGRATE_DATABASE_URL before starting the server.",
                                migration.version
                            );
                        }
                    }
                    None => {
                        anyhow::bail!(
                            "database migration {} is pending. Run 'rdns --migrate-only' with RDNS_MIGRATE_DATABASE_URL before starting the server.",
                            migration.version
                        );
                    }
                }
            }

            tracing::info!("Database migrations verified (all embedded migrations applied)");
            Ok(())
        }

        /// Load all active zones from the database into the catalog.
        pub async fn load_all_zones(&self) -> anyhow::Result<usize> {
            self.reconcile_catalog().await
        }

        /// Compare the serving catalog to committed PostgreSQL versions.
        async fn reconcile_catalog(&self) -> anyhow::Result<usize> {
            let _sync = self.catalog_sync.lock().await;
            let rows = sqlx::query_as::<_, ZoneVersionRow>(
                "SELECT id, name, revision, active FROM zones ORDER BY name",
            )
            .fetch_all(&self.pool)
            .await?;
            let database_names = rows
                .iter()
                .map(|row| row.name.clone())
                .collect::<HashSet<_>>();

            for row in rows {
                let origin = match DnsName::from_str(&row.name) {
                    Ok(origin) => origin,
                    Err(error) => {
                        self.sync_health
                            .record_zone_error(&row.name, format!("invalid zone name: {error}"));
                        tracing::error!(zone = %row.name, error = %error, "Invalid zone name in PostgreSQL catalog");
                        continue;
                    }
                };
                if row.active {
                    if !self
                        .catalog
                        .has_database_version(&origin, row.id, row.revision)
                        && let Err(error) = self.reload_zone_locked(&row.name).await
                    {
                        self.sync_health
                            .record_zone_error(&row.name, error.to_string());
                        tracing::error!(zone = %row.name, error = %error, "Zone reconciliation failed; keeping the last known-good catalog version");
                    }
                } else {
                    if self.catalog.remove_versioned(&origin, row.id, row.revision) {
                        self.snapshot_removed(&row.name);
                    }
                    self.sync_health.record_zone_inactive_or_removed(&row.name);
                }
            }

            for origin in self.catalog.zone_names() {
                let name = origin.to_dotted();
                if !database_names.contains(&name)
                    && !self.catalog.is_secondary(&origin)
                    && let Err(error) = self.reload_zone_locked(&name).await
                {
                    tracing::error!(zone = %name, error = %error, "Deleted-zone reconciliation failed");
                }
            }

            if let Some(state) = &self.snapshot {
                state.confirm(crate::auth::catalog_snapshot::now_unix_ms());
            }
            Ok(self.catalog.zone_count())
        }

        fn snapshot_removed(&self, zone_name: &str) {
            if let Some(state) = &self.snapshot {
                state.remove_zone(zone_name);
            }
        }

        /// Load a single consistent snapshot and apply it in serialized order.
        async fn reload_zone_locked(&self, zone_name: &str) -> anyhow::Result<()> {
            let mut tx = self.pool.begin().await?;
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await?;
            let zone_row = sqlx::query_as::<_, ZoneRow>(
                "SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, \
                 soa_retry, soa_expire, soa_minimum, soa_ttl, revision, active \
                 FROM zones WHERE name = $1",
            )
            .bind(zone_name)
            .fetch_optional(&mut *tx)
            .await?;

            match zone_row {
                Some(row) if row.active => {
                    let (zone, records) = self.load_zone(&mut tx, &row).await?;
                    tx.commit().await?;
                    if self.catalog.insert_versioned(zone, row.id, row.revision) {
                        if let Some(state) = &self.snapshot {
                            state.record_zone(snapshot_from_rows(&row, records));
                        }
                        self.sync_health.record_zone_loaded(&row.name, row.revision);
                        tracing::info!(
                            zone = zone_name,
                            revision = row.revision,
                            "Applied PostgreSQL zone snapshot"
                        );
                    } else {
                        tracing::debug!(
                            zone = zone_name,
                            revision = row.revision,
                            "Ignored stale PostgreSQL zone snapshot"
                        );
                    }
                }
                Some(row) => {
                    tx.commit().await?;
                    let origin = DnsName::from_str(&row.name)?;
                    if self.catalog.remove_versioned(&origin, row.id, row.revision) {
                        self.snapshot_removed(&row.name);
                    }
                    self.sync_health.record_zone_inactive_or_removed(&row.name);
                }
                None => {
                    tx.commit().await?;
                    if let Ok(origin) = DnsName::from_str(zone_name) {
                        self.catalog.remove_missing(&origin);
                    }
                    self.snapshot_removed(zone_name);
                    self.sync_health.record_zone_inactive_or_removed(zone_name);
                }
            }
            Ok(())
        }

        /// The zone a row describes, without its records.
        fn empty_zone(zone_row: &ZoneRow) -> anyhow::Result<Zone> {
            let origin = DnsName::from_str(&zone_row.name)
                .map_err(|e| anyhow::anyhow!("Invalid zone name '{}': {}", zone_row.name, e))?;

            let soa = SoaData {
                mname: DnsName::from_str(&zone_row.soa_mname)?,
                rname: DnsName::from_str(&zone_row.soa_rname)?,
                serial: db_u32(zone_row.soa_serial, "SOA serial")?,
                refresh: db_u32(zone_row.soa_refresh, "SOA refresh")?,
                retry: db_u32(zone_row.soa_retry, "SOA retry")?,
                expire: db_u32(zone_row.soa_expire, "SOA expire")?,
                minimum: db_u32(zone_row.soa_minimum, "SOA minimum")?,
            };

            Ok(Zone::new(
                origin,
                soa,
                db_u32(zone_row.soa_ttl.into(), "SOA TTL")?,
            ))
        }

        /// Lock an active zone's row (`FOR UPDATE`, the lock every management
        /// API write takes) and read the zone with the ids of its active
        /// record rows. `None` when the zone is missing or inactive.
        pub async fn lock_zone_for_update(
            tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
            zone_name: &str,
        ) -> anyhow::Result<Option<LockedZone>> {
            let Some(row) = sqlx::query_as::<_, ZoneRow>(
                "SELECT id, name, soa_mname, soa_rname, soa_serial, soa_refresh, \
                 soa_retry, soa_expire, soa_minimum, soa_ttl, revision, active \
                 FROM zones WHERE name = $1 FOR UPDATE",
            )
            .bind(zone_name)
            .fetch_optional(&mut **tx)
            .await?
            else {
                return Ok(None);
            };
            if !row.active {
                return Ok(None);
            }
            let mut zone = Self::empty_zone(&row)?;
            let records = sqlx::query_as::<_, IdRecordRow>(
                "SELECT id, name, rtype, rclass, ttl, rdata \
                 FROM records WHERE zone_id = $1 AND active = TRUE ORDER BY id",
            )
            .bind(row.id)
            .fetch_all(&mut **tx)
            .await?;
            let mut rows = Vec::with_capacity(records.len());
            for record in records {
                let rr = parse_record_row(&RecordRow {
                    name: record.name,
                    rtype: record.rtype,
                    rclass: record.rclass,
                    ttl: record.ttl,
                    rdata: record.rdata,
                })?;
                zone.add_record(rr.clone()).map_err(|error| {
                    anyhow::anyhow!("invalid zone data in '{}': {error}", row.name)
                })?;
                rows.push((record.id, rr));
            }
            Ok(Some(LockedZone {
                id: row.id,
                revision: row.revision,
                zone,
                rows,
            }))
        }

        /// Load a zone's records from the same repeatable-read snapshot as
        /// its metadata. The rows come back too, for the snapshot file.
        async fn load_zone(
            &self,
            tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
            zone_row: &ZoneRow,
        ) -> anyhow::Result<(Zone, Vec<RecordRow>)> {
            let records = sqlx::query_as::<_, RecordRow>(
                "SELECT name, rtype, rclass, ttl, rdata \
                 FROM records WHERE zone_id = $1 AND active = TRUE",
            )
            .bind(zone_row.id)
            .fetch_all(&mut **tx)
            .await?;
            let zone = build_zone(zone_row, &records)?;
            Ok((zone, records))
        }

        /// Reload a specific zone from a fresh consistent PostgreSQL snapshot.
        pub async fn reload_zone(&self, zone_name: &str) -> anyhow::Result<()> {
            let _sync = self.catalog_sync.lock().await;
            self.reload_zone_locked(zone_name).await
        }

        /// LISTEN first, reconcile immediately, then recover notification loss periodically.
        pub async fn listen_for_changes(self: Arc<Self>) -> anyhow::Result<()> {
            let reconcile_interval = self.reconcile_interval;
            loop {
                self.sync_health.set_listener_connected(false);
                let mut listener = match PgListener::connect_with(&self.pool).await {
                    Ok(listener) => listener,
                    Err(error) => {
                        tracing::error!(error = %error, "Could not connect PostgreSQL zone listener; retrying");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                if let Err(error) = listener.listen("rdns_zone_change").await {
                    tracing::error!(error = %error, "Could not subscribe to PostgreSQL zone changes; retrying");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                self.sync_health.set_listener_connected(true);
                tracing::info!(
                    reconcile_interval_secs = reconcile_interval.as_secs(),
                    "PostgreSQL zone listener subscribed"
                );
                if let Err(error) = self.reconcile_catalog().await {
                    tracing::error!(error = %error, "Initial catalog reconciliation failed");
                }

                let mut interval = tokio::time::interval(reconcile_interval);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        received = listener.recv() => match received {
                            Ok(notification) => {
                                let zone_name = notification.payload();
                                if let Err(error) = self.reload_zone(zone_name).await {
                                    self.sync_health.record_zone_error(zone_name, error.to_string());
                                    tracing::error!(zone = zone_name, error = %error, "Notification reload failed; periodic reconciliation will retry");
                                }
                            }
                            Err(error) => {
                                self.sync_health.set_listener_connected(false);
                                tracing::error!(error = %error, "PostgreSQL zone listener disconnected; reconnecting");
                                break;
                            }
                        },
                        _ = interval.tick() => {
                            if let Err(error) = self.reconcile_catalog().await {
                                tracing::error!(error = %error, "Periodic catalog reconciliation failed");
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    #[derive(sqlx::FromRow)]
    struct ZoneRow {
        id: i64,
        name: String,
        soa_mname: String,
        soa_rname: String,
        soa_serial: i64,
        soa_refresh: i64,
        soa_retry: i64,
        soa_expire: i64,
        soa_minimum: i64,
        soa_ttl: i32,
        revision: i64,
        active: bool,
    }

    #[derive(sqlx::FromRow)]
    struct ZoneVersionRow {
        id: i64,
        name: String,
        revision: i64,
        active: bool,
    }

    /// A zone read under its row lock for an RFC 2136 update.
    pub struct LockedZone {
        pub id: i64,
        pub revision: i64,
        pub zone: Zone,
        /// Active record rows: database id and the record it holds.
        pub rows: Vec<(i64, ResourceRecord)>,
    }

    #[derive(sqlx::FromRow)]
    struct IdRecordRow {
        id: i64,
        name: String,
        rtype: String,
        rclass: String,
        ttl: i32,
        rdata: String,
    }

    #[derive(sqlx::FromRow)]
    struct RecordRow {
        name: String,
        rtype: String,
        rclass: String,
        ttl: i32,
        rdata: String,
    }

    /// A zone from its row and active record rows, under the serving rules
    /// a zone file meets. Database loads and snapshot loads both use it.
    fn build_zone(zone_row: &ZoneRow, records: &[RecordRow]) -> anyhow::Result<Zone> {
        let mut zone = DatabaseBackend::empty_zone(zone_row)?;
        for record in records {
            match parse_record_row(record) {
                Ok(rr) => {
                    if !zone.contains_name(&rr.name) {
                        anyhow::bail!("record '{}' is outside zone '{}'", rr.name, zone_row.name);
                    }
                    zone.add_record(rr).map_err(|error| {
                        anyhow::anyhow!("invalid zone data in '{}': {error}", zone_row.name)
                    })?;
                }
                Err(e) => {
                    anyhow::bail!("invalid {} record '{}': {e}", record.rtype, record.name)
                }
            }
        }

        // The same serving rules as a zone file: a row written outside
        // the API cannot put a zone the loader would refuse on the wire;
        // the catalog keeps the last good version instead (ARCH-004).
        zone.validate_for_serving().map_err(|error| {
            anyhow::anyhow!("invalid zone data in '{}': {error}", zone_row.name)
        })?;

        Ok(zone)
    }

    /// The snapshot entry for a zone the catalog accepted.
    fn snapshot_from_rows(row: &ZoneRow, records: Vec<RecordRow>) -> SnapshotZone {
        SnapshotZone {
            id: row.id,
            revision: row.revision,
            name: row.name.clone(),
            soa: SnapshotSoa {
                mname: row.soa_mname.clone(),
                rname: row.soa_rname.clone(),
                serial: row.soa_serial,
                refresh: row.soa_refresh,
                retry: row.soa_retry,
                expire: row.soa_expire,
                minimum: row.soa_minimum,
                ttl: row.soa_ttl,
            },
            records: records
                .into_iter()
                .map(|record| SnapshotRecord {
                    name: record.name,
                    rtype: record.rtype,
                    rclass: record.rclass,
                    ttl: record.ttl,
                    rdata: record.rdata,
                })
                .collect(),
        }
    }

    /// The rows a snapshot entry was made from.
    fn rows_from_snapshot(zone: &SnapshotZone) -> (ZoneRow, Vec<RecordRow>) {
        let row = ZoneRow {
            id: zone.id,
            name: zone.name.clone(),
            soa_mname: zone.soa.mname.clone(),
            soa_rname: zone.soa.rname.clone(),
            soa_serial: zone.soa.serial,
            soa_refresh: zone.soa.refresh,
            soa_retry: zone.soa.retry,
            soa_expire: zone.soa.expire,
            soa_minimum: zone.soa.minimum,
            soa_ttl: zone.soa.ttl,
            revision: zone.revision,
            active: true,
        };
        let records = zone
            .records
            .iter()
            .map(|record| RecordRow {
                name: record.name.clone(),
                rtype: record.rtype.clone(),
                rclass: record.rclass.clone(),
                ttl: record.ttl,
                rdata: record.rdata.clone(),
            })
            .collect();
        (row, records)
    }

    /// Parse a database record row into a ResourceRecord.
    fn parse_record_row(row: &RecordRow) -> anyhow::Result<ResourceRecord> {
        let name = DnsName::from_str(&row.name)?;
        let rtype = parse_rtype(&row.rtype)?;
        let rclass = parse_rclass(&row.rclass)?;
        let rdata = parse_rdata_str(rtype, &row.rdata)?;

        Ok(ResourceRecord {
            name,
            rtype,
            rclass,
            ttl: db_u32(row.ttl.into(), "record TTL")?,
            rdata,
        })
    }

    fn db_u32(value: i64, field: &str) -> anyhow::Result<u32> {
        u32::try_from(value)
            .map_err(|_| anyhow::anyhow!("{field} is outside the unsigned 32-bit range"))
    }

    pub fn parse_rtype(s: &str) -> anyhow::Result<RecordType> {
        match s.to_uppercase().as_str() {
            "A" => Ok(RecordType::A),
            "WKS" => Ok(RecordType::Unknown(11)),
            "MD" => Ok(RecordType::Unknown(3)),
            "MF" => Ok(RecordType::Unknown(4)),
            "MB" => Ok(RecordType::Unknown(7)),
            "MG" => Ok(RecordType::Unknown(8)),
            "MR" => Ok(RecordType::Unknown(9)),
            "MINFO" => Ok(RecordType::Unknown(14)),
            "LOC" => Ok(RecordType::Unknown(29)),
            "CSYNC" => Ok(RecordType::Unknown(62)),
            "RP" => Ok(RecordType::Unknown(17)),
            "AAAA" => Ok(RecordType::AAAA),
            "NS" => Ok(RecordType::NS),
            "CNAME" => Ok(RecordType::CNAME),
            "SOA" => Ok(RecordType::SOA),
            "PTR" => Ok(RecordType::PTR),
            "MX" => Ok(RecordType::MX),
            "AFSDB" => Ok(RecordType::AFSDB),
            "X25" => Ok(RecordType::X25),
            "ISDN" => Ok(RecordType::ISDN),
            "RT" => Ok(RecordType::RT),
            "TXT" => Ok(RecordType::TXT),
            "HINFO" => Ok(RecordType::HINFO),
            "SRV" => Ok(RecordType::SRV),
            "CAA" => Ok(RecordType::CAA),
            "DS" => Ok(RecordType::DS),
            "DNSKEY" => Ok(RecordType::DNSKEY),
            "RRSIG" => Ok(RecordType::RRSIG),
            "NSEC" => Ok(RecordType::NSEC),
            "NSEC3" => Ok(RecordType::NSEC3),
            "NSEC3PARAM" => Ok(RecordType::Unknown(51)),
            "DNAME" => Ok(RecordType::DNAME),
            "SSHFP" => Ok(RecordType::Unknown(44)),
            "TLSA" => Ok(RecordType::Unknown(52)),
            "SMIMEA" => Ok(RecordType::Unknown(53)),
            "NAPTR" => Ok(RecordType::Unknown(35)),
            "CERT" => Ok(RecordType::Unknown(37)),
            "CDS" => Ok(RecordType::Unknown(59)),
            "CDNSKEY" => Ok(RecordType::Unknown(60)),
            "OPENPGPKEY" => Ok(RecordType::Unknown(61)),
            "ZONEMD" => Ok(RecordType::Unknown(63)),
            "URI" => Ok(RecordType::Unknown(256)),
            "SVCB" => Ok(RecordType::SVCB),
            "HTTPS" => Ok(RecordType::HTTPS),
            value if value.starts_with("TYPE") => {
                let digits = &value[4..];
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    anyhow::bail!("Invalid record type: {}", s);
                }
                digits
                    .parse::<u16>()
                    .map(RecordType::from)
                    .map_err(|_| anyhow::anyhow!("Invalid record type: {}", s))
            }
            _ => anyhow::bail!("Unknown record type: {}", s),
        }
    }

    /// Return the canonical uppercase mnemonic for any RRTYPE supported by
    /// `parse_rtype`, preventing RFC 3597 aliases such as `TYPE5` or `TYPE39`
    /// from bypassing string-keyed CNAME/DNAME/SRV/RRset invariants.
    pub fn canonical_rtype_name(rtype: RecordType) -> String {
        match rtype {
            RecordType::A => "A".to_string(),
            RecordType::AAAA => "AAAA".to_string(),
            RecordType::NS => "NS".to_string(),
            RecordType::CNAME => "CNAME".to_string(),
            RecordType::SOA => "SOA".to_string(),
            RecordType::PTR => "PTR".to_string(),
            RecordType::MX => "MX".to_string(),
            RecordType::AFSDB => "AFSDB".to_string(),
            RecordType::X25 => "X25".to_string(),
            RecordType::ISDN => "ISDN".to_string(),
            RecordType::RT => "RT".to_string(),
            RecordType::TXT => "TXT".to_string(),
            RecordType::HINFO => "HINFO".to_string(),
            RecordType::SRV => "SRV".to_string(),
            RecordType::CAA => "CAA".to_string(),
            RecordType::DS => "DS".to_string(),
            RecordType::DNSKEY => "DNSKEY".to_string(),
            RecordType::RRSIG => "RRSIG".to_string(),
            RecordType::NSEC => "NSEC".to_string(),
            RecordType::NSEC3 => "NSEC3".to_string(),
            RecordType::SVCB => "SVCB".to_string(),
            RecordType::HTTPS => "HTTPS".to_string(),
            RecordType::Unknown(3) => "MD".to_string(),
            RecordType::Unknown(4) => "MF".to_string(),
            RecordType::Unknown(7) => "MB".to_string(),
            RecordType::Unknown(8) => "MG".to_string(),
            RecordType::Unknown(9) => "MR".to_string(),
            RecordType::Unknown(11) => "WKS".to_string(),
            RecordType::Unknown(14) => "MINFO".to_string(),
            RecordType::Unknown(17) => "RP".to_string(),
            RecordType::Unknown(29) => "LOC".to_string(),
            RecordType::Unknown(35) => "NAPTR".to_string(),
            RecordType::Unknown(37) => "CERT".to_string(),
            RecordType::DNAME => "DNAME".to_string(),
            RecordType::Unknown(44) => "SSHFP".to_string(),
            RecordType::Unknown(51) => "NSEC3PARAM".to_string(),
            RecordType::Unknown(52) => "TLSA".to_string(),
            RecordType::Unknown(53) => "SMIMEA".to_string(),
            RecordType::Unknown(59) => "CDS".to_string(),
            RecordType::Unknown(60) => "CDNSKEY".to_string(),
            RecordType::Unknown(61) => "OPENPGPKEY".to_string(),
            RecordType::Unknown(62) => "CSYNC".to_string(),
            RecordType::Unknown(63) => "ZONEMD".to_string(),
            RecordType::Unknown(256) => "URI".to_string(),
            other => format!("TYPE{}", u16::from(other)),
        }
    }

    pub fn parse_rclass(s: &str) -> anyhow::Result<RecordClass> {
        let upper = s.to_ascii_uppercase();
        match upper.as_str() {
            "IN" => Ok(RecordClass::IN),
            "CH" => Ok(RecordClass::CH),
            "HS" => Ok(RecordClass::HS),
            "ANY" => Ok(RecordClass::ANY),
            value if value.starts_with("CLASS") => {
                let digits = &value[5..];
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    anyhow::bail!("Unknown record class: {}", s);
                }
                digits
                    .parse::<u16>()
                    .map(RecordClass::from)
                    .map_err(|_| anyhow::anyhow!("Unknown record class: {}", s))
            }
            _ => anyhow::bail!("Unknown record class: {}", s),
        }
    }

    /// Parse RDATA from its text representation (as stored in the database).
    pub fn parse_rdata_str(rtype: RecordType, rdata: &str) -> anyhow::Result<RData> {
        let trimmed = rdata.trim();
        if rtype == RecordType::Unknown(35) && !trimmed.starts_with("\\#") {
            return crate::auth::zone_parser::parse_rdata(rtype, &[trimmed], &DnsName::root())
                .map_err(anyhow::Error::msg);
        }
        if matches!(
            rtype,
            RecordType::DS
                | RecordType::DNSKEY
                | RecordType::RRSIG
                | RecordType::NSEC
                | RecordType::NSEC3
                | RecordType::SVCB
                | RecordType::HTTPS
                | RecordType::HINFO
                | RecordType::X25
                | RecordType::ISDN
                | RecordType::RT
                | RecordType::CAA
                | RecordType::DNAME
                | RecordType::Unknown(_)
        ) || trimmed.starts_with("\\#")
        {
            let tokens = crate::auth::zone_parser::split_masterfile_tokens(trimmed);
            return crate::auth::zone_parser::parse_rdata(rtype, &tokens, &DnsName::root())
                .map_err(anyhow::Error::msg);
        }
        match rtype {
            RecordType::A => {
                let ip: Ipv4Addr = rdata.trim().parse()?;
                Ok(RData::A(ip))
            }
            RecordType::AAAA => {
                let ip: Ipv6Addr = rdata.trim().parse()?;
                Ok(RData::AAAA(ip))
            }
            RecordType::NS | RecordType::CNAME | RecordType::PTR => {
                let parts: Vec<&str> = rdata.split_whitespace().collect();
                if parts.len() != 1 {
                    anyhow::bail!("Invalid {:?} rdata: {}", rtype, rdata);
                }
                let target = DnsName::from_str(parts[0])?;
                Ok(match rtype {
                    RecordType::NS => RData::NS(target),
                    RecordType::CNAME => RData::CNAME(target),
                    RecordType::PTR => RData::PTR(target),
                    _ => unreachable!(),
                })
            }
            RecordType::MX => {
                let parts: Vec<&str> = rdata.split_whitespace().collect();
                if parts.len() != 2 {
                    anyhow::bail!("Invalid MX rdata: {}", rdata);
                }
                let preference: u16 = parts[0].parse()?;
                let exchange = DnsName::from_str(parts[1])?;
                Ok(RData::MX {
                    preference,
                    exchange,
                })
            }
            RecordType::AFSDB => {
                let parts: Vec<&str> = rdata.split_whitespace().collect();
                if parts.len() != 2 {
                    anyhow::bail!("Invalid AFSDB rdata: {}", rdata);
                }
                let subtype: u16 = parts[0].parse()?;
                let hostname = DnsName::from_str(parts[1])?;
                Ok(RData::AFSDB { subtype, hostname })
            }
            RecordType::RT => {
                let parts: Vec<&str> = rdata.split_whitespace().collect();
                if parts.len() != 2 {
                    anyhow::bail!("Invalid RT rdata: {}", rdata);
                }
                let preference: u16 = parts[0].parse()?;
                let intermediate_host = DnsName::from_str(parts[1])?;
                Ok(RData::RT {
                    preference,
                    intermediate_host,
                })
            }
            RecordType::TXT => {
                // One or more RFC 1035 character-strings. Rows written before
                // the API validated TXT syntax keep their one-string reading.
                let strings = crate::protocol::character_string::parse_stored_strings(rdata)
                    .map_err(|error| anyhow::anyhow!("invalid TXT character-strings: {error}"))?;
                Ok(RData::TXT(strings))
            }
            RecordType::SRV => {
                let parts: Vec<&str> = rdata.split_whitespace().collect();
                if parts.len() != 4 {
                    anyhow::bail!("Invalid SRV rdata: {}", rdata);
                }
                Ok(RData::SRV(crate::protocol::rdata::SrvData {
                    priority: parts[0].parse()?,
                    weight: parts[1].parse()?,
                    port: parts[2].parse()?,
                    target: DnsName::from_str(parts[3])?,
                }))
            }
            _ => anyhow::bail!("Unsupported record type for DB: {:?}", rtype),
        }
    }

    pub async fn run_migrations(connection_string: &str) -> anyhow::Result<()> {
        DatabaseBackend::run_migrations(connection_string).await
    }

    fn sanitize_db_error(msg: &str) -> String {
        let mut result = String::with_capacity(msg.len());
        let mut rest = msg;
        loop {
            let next_match = [
                ("postgresql://", "postgresql://[redacted]"),
                ("postgres://", "postgres://[redacted]"),
            ]
            .into_iter()
            .filter_map(|(scheme, replacement)| {
                rest.find(scheme)
                    .map(|idx| (idx, scheme.len(), replacement))
            })
            .min_by_key(|(idx, _, _)| *idx);

            match next_match {
                Some((start, _scheme_len, replacement)) => {
                    result.push_str(&rest[..start]);
                    let url_rest = &rest[start..];
                    let end = url_rest
                        .find(|c: char| {
                            c.is_whitespace() || c == '\'' || c == '"' || c == ';' || c == ','
                        })
                        .unwrap_or(url_rest.len());
                    result.push_str(replacement);
                    rest = &url_rest[end..];
                }
                None => {
                    result.push_str(rest);
                    break;
                }
            }
        }
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn snapshot_zone(records: Vec<SnapshotRecord>) -> SnapshotZone {
            SnapshotZone {
                id: 41,
                revision: 9,
                name: "snap.example.".into(),
                soa: SnapshotSoa {
                    mname: "ns1.snap.example.".into(),
                    rname: "hostmaster.snap.example.".into(),
                    serial: 7,
                    refresh: 3600,
                    retry: 600,
                    expire: 604800,
                    minimum: 300,
                    ttl: 3600,
                },
                records,
            }
        }

        fn record(name: &str, rtype: &str, rdata: &str) -> SnapshotRecord {
            SnapshotRecord {
                name: name.into(),
                rtype: rtype.into(),
                rclass: "IN".into(),
                ttl: 300,
                rdata: rdata.into(),
            }
        }

        #[test]
        fn a_snapshot_zone_is_the_rows_it_was_made_from() {
            let zone = snapshot_zone(vec![
                record("snap.example.", "NS", "ns1.snap.example."),
                record("ns1.snap.example.", "A", "192.0.2.53"),
                record("www.snap.example.", "TXT", "\"v=1\""),
            ]);
            let (row, records) = rows_from_snapshot(&zone);
            assert!(row.active);
            let built = build_zone(&row, &records).unwrap();
            assert_eq!(built.soa.serial, 7);
            assert_eq!(snapshot_from_rows(&row, records), zone);
        }

        #[test]
        fn a_snapshot_zone_meets_the_rules_of_a_database_load() {
            for bad in [
                record("www.other.example.", "A", "192.0.2.1"),
                record("www.snap.example.", "A", "not-an-address"),
                record("www.snap.example.", "NOPE", "1"),
            ] {
                let zone = snapshot_zone(vec![
                    record("snap.example.", "NS", "ns1.snap.example."),
                    record("ns1.snap.example.", "A", "192.0.2.53"),
                    bad.clone(),
                ]);
                let (row, records) = rows_from_snapshot(&zone);
                assert!(build_zone(&row, &records).is_err(), "{bad:?} was accepted");
            }
        }

        #[test]
        fn sanitize_db_error_redacts_multiple_urls_and_both_schemes() {
            // Assembled at runtime so the source never holds a URL with inline credentials.
            let first = [
                "postgres://app_user",
                "secret_pass1@db1.internal:5432/rdns_db",
            ]
            .join(":");
            let second = [
                "postgresql://migrate_user",
                "secret_pass2@db2.internal:5432/rdns_db",
            ]
            .join(":");
            let msg = format!("failed to connect to {first} and {second}; check network");
            let sanitized = sanitize_db_error(&msg);
            assert_eq!(
                sanitized,
                "failed to connect to postgres://[redacted] and postgresql://[redacted]; check network"
            );
            assert!(!sanitized.contains("secret_pass1"));
            assert!(!sanitized.contains("secret_pass2"));
        }

        #[test]
        fn postgres_rdata_parser_accepts_dnssec_and_generic_records() {
            assert_eq!(parse_rtype("dnskey").unwrap(), RecordType::DNSKEY);
            assert_eq!(
                parse_rtype("TYPE65400").unwrap(),
                RecordType::Unknown(65400)
            );
            assert_eq!(parse_rtype("TYPE1").unwrap(), RecordType::A);
            assert_eq!(parse_rtype("hinfo").unwrap(), RecordType::HINFO);
            assert_eq!(parse_rtype("wks").unwrap(), RecordType::Unknown(11));
            for (mnemonic, code) in [
                ("MD", 3),
                ("MF", 4),
                ("MB", 7),
                ("MG", 8),
                ("MR", 9),
                ("MINFO", 14),
            ] {
                assert_eq!(
                    parse_rtype(mnemonic).unwrap(),
                    RecordType::Unknown(code),
                    "{mnemonic}"
                );
            }
            assert_eq!(parse_rtype("rp").unwrap(), RecordType::Unknown(17));
            assert_eq!(parse_rtype("rt").unwrap(), RecordType::RT);
            assert_eq!(parse_rtype("loc").unwrap(), RecordType::Unknown(29));
            assert_eq!(parse_rtype("csync").unwrap(), RecordType::Unknown(62));
            assert_eq!(parse_rtype("TLSA").unwrap(), RecordType::Unknown(52));
            assert_eq!(
                parse_rdata_str(parse_rtype("WKS").unwrap(), "192.0.2.25 TCP SMTP HTTP",).unwrap(),
                RData::Raw {
                    type_code: 11,
                    data: vec![192, 0, 2, 25, 6, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0x80],
                }
            );
            let mut mailbox_wire = Vec::new();
            DnsName::from_str("mailbox.example.com.")
                .unwrap()
                .encode(&mut mailbox_wire);
            for (mnemonic, code) in [("MD", 3), ("MF", 4), ("MB", 7), ("MG", 8), ("MR", 9)] {
                assert_eq!(
                    parse_rdata_str(parse_rtype(mnemonic).unwrap(), "mailbox.example.com.")
                        .unwrap(),
                    RData::Raw {
                        type_code: code,
                        data: mailbox_wire.clone()
                    },
                    "{mnemonic}"
                );
            }
            let mut minfo_wire = mailbox_wire.clone();
            DnsName::from_str("errors.example.com.")
                .unwrap()
                .encode(&mut minfo_wire);
            assert_eq!(
                parse_rdata_str(
                    parse_rtype("MINFO").unwrap(),
                    "mailbox.example.com. errors.example.com."
                )
                .unwrap(),
                RData::Raw {
                    type_code: 14,
                    data: minfo_wire
                }
            );
            for (rtype, text) in [
                (RecordType::DNSKEY, "257 3 15 AQID"),
                (
                    RecordType::DS,
                    "12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                ),
                (
                    RecordType::RRSIG,
                    "A 15 2 300 20240201000000 20240101000000 12345 example.com. AQID",
                ),
                (RecordType::Unknown(65400), "\\# 3 010203"),
                (RecordType::HTTPS, "1 . alpn=h2,h3 port=443"),
                (RecordType::HINFO, "\"x86_64\" \"Linux\""),
                (RecordType::CAA, "0 ISSUE \"ca.example\""),
                (RecordType::Unknown(51), "1 0 12 a1b2"),
                (RecordType::DNAME, "target.example.com."),
                (
                    RecordType::Unknown(17),
                    "hostmaster.example.com. contact.example.com.",
                ),
                (
                    RecordType::Unknown(29),
                    "42 21 54 N 71 6 18 W -24m 30m 10000m 10m",
                ),
                (RecordType::Unknown(62), "66 3 A NS AAAA"),
                (
                    RecordType::Unknown(35),
                    "100 10 \"s\" \"SIP+D2U\" \"\" sip.example.com.",
                ),
                (RecordType::Unknown(37), "PKIX 38696 8 AQIDBA=="),
                (
                    RecordType::Unknown(59),
                    "38696 8 2 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
                (RecordType::Unknown(60), "257 3 8 AQIDBA=="),
                (RecordType::Unknown(61), "AQIDBA=="),
                (
                    RecordType::NSEC3,
                    "1 0 0 - 00000000000000000000000000000000 A NS",
                ),
                (
                    RecordType::Unknown(256),
                    "10 1 \"https://example.com/path\"",
                ),
                (RecordType::Unknown(52), "\\# 3 010203"),
            ] {
                assert!(parse_rdata_str(rtype, text).is_ok(), "{rtype}: {text}");
            }
            assert!(
                parse_rdata_str(
                    RecordType::Unknown(63),
                    &format!("20 1 1 {}", "ab".repeat(48))
                )
                .is_ok()
            );
            let RData::CAA(caa) = parse_rdata_str(RecordType::CAA, "0 ISSUE \"ca.example\"")
                .expect("CAA API presentation parser")
            else {
                panic!("expected CAA RDATA");
            };
            assert_eq!(caa.tag, "ISSUE");
            let RData::CAA(escaped) = parse_rdata_str(
                RecordType::CAA,
                "0 xcustom \"ca.example authority\\032team\"",
            )
            .expect("CAA escaped value") else {
                panic!("expected CAA RDATA");
            };
            assert_eq!(escaped.value, b"ca.example authority team");
            let RData::CAA(issue_escaped) = parse_rdata_str(
                RecordType::CAA,
                "0 issue \"ca.example;\\032validationmethods=dns-01\"",
            )
            .expect("RFC 8659 §4.2 escaped space before parameter") else {
                panic!("expected CAA RDATA");
            };
            assert_eq!(issue_escaped.value, b"ca.example; validationmethods=dns-01");
            for invalid in [
                "0 \"\" \"ca.example\"",
                "0 issue- \"ca.example\"",
                "0 issué \"ca.example\"",
                "1 issue \"ca.example\"",
            ] {
                assert!(
                    parse_rdata_str(RecordType::CAA, invalid).is_err(),
                    "{invalid}"
                );
            }
            assert!(
                parse_rdata_str(
                    RecordType::CAA,
                    &format!("0 {} \"ca.example\"", "a".repeat(256))
                )
                .is_err()
            );
            assert!(parse_rdata_str(RecordType::CAA, "128 issue \"ca.example\"").is_ok());
        }

        #[test]
        fn txt_management_parser_rejects_a_character_string_over_255_octets() {
            let oversized = format!("\"{}\"", "x".repeat(256));
            assert!(parse_rdata_str(RecordType::TXT, &oversized).is_err());
            assert!(parse_rdata_str(RecordType::TXT, &"x".repeat(256)).is_err());
        }

        fn served_txt_wire(stored: &str) -> Vec<u8> {
            let mut wire = Vec::new();
            parse_rdata_str(RecordType::TXT, stored)
                .unwrap_or_else(|error| panic!("{stored:?}: {error}"))
                .encode(&mut wire);
            wire
        }

        #[test]
        fn postgres_txt_rows_are_served_with_their_exact_character_strings() {
            // Multi-string rows: each string keeps its own length octet.
            assert_eq!(
                served_txt_wire("\"a\" \"b\""),
                [1, b'a', 1, b'b'],
                "two strings must not be served as the one string a\" \"b"
            );
            let first = format!("v=DKIM1; k=rsa; p={}", "M".repeat(237));
            let second = "Q".repeat(45);
            let mut dkim = vec![255];
            dkim.extend_from_slice(first.as_bytes());
            dkim.push(45);
            dkim.extend_from_slice(second.as_bytes());
            assert_eq!(served_txt_wire(&format!("\"{first}\" \"{second}\"")), dkim);
            // Escapes are decoded (RFC 1035 §5.1).
            assert_eq!(
                served_txt_wire("\"say \\\"hi\\\" \\065\\\\\""),
                [
                    11, b's', b'a', b'y', b' ', b'"', b'h', b'i', b'"', b' ', b'A', b'\\'
                ]
            );
            assert_eq!(served_txt_wire("\"\" \"\""), [0, 0]);
        }

        #[test]
        fn postgres_txt_rows_written_before_canonical_txt_keep_their_served_bytes() {
            // Each pair is a stored form the old loader accepted and the bytes
            // it served as one character-string.
            for (stored, old_bytes) in [
                ("\"v=spf1 mx -all\"", "v=spf1 mx -all"),
                ("v=spf1 mx -all", "v=spf1 mx -all"),
                (
                    "  v=spf1 include:_spf.example.com ~all  ",
                    "v=spf1 include:_spf.example.com ~all",
                ),
                ("verification=value", "verification=value"),
                ("\"\"", ""),
                ("", ""),
                ("say \"hi\" there", "say \"hi\" there"),
                ("plain\\032word", "plain\\032word"),
                ("\"unterminated", "unterminated"),
                ("\"a\"\"b\"", "a\"\"b"),
            ] {
                let mut expected = vec![old_bytes.len() as u8];
                expected.extend_from_slice(old_bytes.as_bytes());
                assert_eq!(served_txt_wire(stored), expected, "{stored:?}");
            }
        }

        #[test]
        fn database_sync_health_preserves_last_loaded_revision_across_errors_and_clears_on_recovery()
         {
            let health = DatabaseSyncHealth::new();
            assert!(!health.snapshot().listener_connected);
            assert_eq!(health.snapshot().errored_zones, 0);

            health.set_listener_connected(true);
            health.record_zone_loaded("example.com.", 4);
            let loaded = health.zone_status("example.com.").unwrap();
            assert_eq!(loaded.last_loaded_revision, Some(4));
            assert!(loaded.last_loaded_at_unix_ms.is_some());
            assert_eq!(loaded.last_error, None);

            health.record_zone_error("example.com.", "invalid A record");
            let errored = health.zone_status("example.com.").unwrap();
            assert_eq!(
                errored.last_loaded_revision,
                Some(4),
                "last-known-good revision must remain visible during a load failure"
            );
            assert_eq!(errored.last_error.as_deref(), Some("invalid A record"));
            assert!(errored.last_error_at_unix_ms.is_some());
            assert_eq!(health.snapshot().errored_zones, 1);

            health.record_zone_loaded("example.com.", 5);
            let recovered = health.zone_status("example.com.").unwrap();
            assert_eq!(recovered.last_loaded_revision, Some(5));
            assert_eq!(recovered.last_error, None);
            assert_eq!(health.snapshot().errored_zones, 0);

            health.record_zone_inactive_or_removed("example.com.");
            assert!(health.zone_status("example.com.").is_none());
        }
    }
}

#[cfg(feature = "postgres")]
pub use inner::{
    DatabaseBackend, DatabaseSyncHealth, DatabaseSyncSnapshot, LockedZone, ZoneLoadStatus,
    canonical_rtype_name, parse_rclass, parse_rdata_str, parse_rtype, run_migrations,
};
