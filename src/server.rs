use crate::auth::{AuthEngine, ZoneCatalog};
use crate::cache::CacheStore;
use crate::config::{AuthSource, Config, ServerMode};
use crate::dnssec::DnssecValidator;
use crate::dnssec::anchor_update::PersistentTrustAnchorStore;
use crate::listener;
use crate::resolver::Resolver;
use crate::resolver::dns64::{Dns64Mapping, Dns64Range};
use crate::resolver::recursive::{Dns64ExclusionPrefix, Dns64Prefix};
use crate::rpz::RpzEngine;
use crate::runtime::{ComponentHealth, ReloadCoordinator, RuntimeIdentity, ServiceExit};
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::RateLimiter;
use crate::security::rrl::{ResponseRateLimiter, RrlConfig};
use crate::telemetry::MetricsRegistry;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::signal;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::info;

const API_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// The listener of the management API and what it is started with.
#[cfg(feature = "postgres")]
type BoundApi = (
    tokio::net::TcpListener,
    Vec<crate::api::auth::ApiPrincipal>,
    Option<crate::api::oidc::OidcProvider>,
    sqlx::PgPool,
    crate::auth::database::DatabaseSyncHealth,
    SocketAddr,
);

pub async fn run(cfg: Config) -> anyhow::Result<()> {
    let recursion_acl = RecursionAcl::from_cidrs(&cfg.security.allow_recursion);
    #[cfg(feature = "postgres")]
    let resolution_mode = if cfg.server.mode == ServerMode::Authoritative {
        "none"
    } else if !cfg.resolver.forwarders.is_empty()
        || !cfg.resolver.dot_forwarders.is_empty()
        || !cfg.resolver.doh_forwarders.is_empty()
        || !cfg.resolver.doq_forwarders.is_empty()
    {
        "forwarder"
    } else {
        "iterative"
    };
    #[cfg(feature = "postgres")]
    let capabilities =
        crate::api::capabilities::payload(&crate::api::capabilities::CapabilitiesInput {
            mode: match cfg.server.mode {
                ServerMode::Resolver => "resolver",
                ServerMode::Authoritative => "authoritative",
                ServerMode::Both => "both",
            },
            resolution_mode,
            udp_addresses: &cfg.listeners.udp,
            tcp_addresses: &cfg.listeners.tcp,
            dot_addresses: cfg
                .listeners
                .tls
                .as_ref()
                .map(|tls| tls.addresses.as_slice()),
            doh_addresses: cfg
                .listeners
                .doh
                .as_ref()
                .map(|doh| doh.addresses.as_slice()),
            doh_path: cfg.listeners.doh.as_ref().map(|doh| doh.path.as_str()),
            doq_addresses: cfg
                .listeners
                .doq
                .as_ref()
                .map(|doq| doq.addresses.as_slice()),
            dot_upstream_configured: !cfg.resolver.dot_forwarders.is_empty(),
            doh_upstream_configured: !cfg.resolver.doh_forwarders.is_empty(),
            doq_upstream_configured: !cfg.resolver.doq_forwarders.is_empty(),
            zone_transfers_configured: cfg.authoritative.transfer.enabled,
            online_dnssec_signing_configured: cfg.authoritative.dnssec.enabled,
            resolver_enabled: cfg.server.mode != ServerMode::Authoritative
                && recursion_acl.is_configured(),
            dnssec_enabled: cfg.resolver.dnssec,
            qname_minimization_configured: cfg.resolver.qname_minimization,
            rpz_enabled: !cfg.rpz.zones.is_empty(),
            dns64_enabled: cfg.resolver.dns64,
            udp_inflight_limit: cfg.limits.udp_max_inflight,
            tcp_per_source_limit: cfg.limits.tcp_max_connections_per_ip,
            query_timeout_ms: cfg.resolver.query_timeout_ms,
        });
    #[cfg(feature = "postgres")]
    let api_principals = if cfg.api.enabled {
        if cfg.server.mode == ServerMode::Resolver {
            anyhow::bail!("[api].enabled requires authoritative or both server mode");
        }
        let primary_token = std::env::var(&cfg.api.token_env).map_err(|_| {
            anyhow::anyhow!(
                "API enabled but environment variable '{}' is not set",
                cfg.api.token_env
            )
        })?;
        let mut principals = Vec::with_capacity(1 + cfg.api.tokens.len());
        principals.push(
            crate::api::auth::ApiPrincipal::new(
                cfg.api.operator_id.as_str(),
                crate::config::ApiRole::Admin,
                primary_token,
            )
            .map_err(|err| {
                anyhow::anyhow!(
                    "API enabled but environment variable '{}' is invalid: {err}",
                    cfg.api.token_env
                )
            })?,
        );
        for extra in &cfg.api.tokens {
            let secret = std::env::var(&extra.token_env).map_err(|_| {
                anyhow::anyhow!(
                    "API token '{}' references unset environment variable '{}'",
                    extra.id,
                    extra.token_env
                )
            })?;
            principals.push(
                crate::api::auth::ApiPrincipal::new(extra.id.as_str(), extra.role, secret)
                    .map(|p| p.with_policy(extra.expires_at_unix, extra.revoked, &extra.zones))
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "API token '{}' environment variable '{}' is invalid: {err}",
                            extra.id,
                            extra.token_env
                        )
                    })?,
            );
        }
        let oidc = match &cfg.api.oidc {
            None => None,
            Some(oidc) => {
                let secret = oidc
                    .client_secret_env
                    .as_ref()
                    .map(|name| {
                        std::env::var(name).ok().filter(|value| !value.is_empty()).ok_or_else(|| {
                            anyhow::anyhow!(
                                "api.oidc.client_secret_env references unset environment variable '{name}'"
                            )
                        })
                    })
                    .transpose()?;
                Some(crate::api::oidc::OidcProvider::new(oidc.clone(), secret)?)
            }
        };
        Some((principals, oidc))
    } else {
        None
    };
    #[cfg(not(feature = "postgres"))]
    if cfg.api.enabled && cfg.server.mode == ServerMode::Resolver {
        anyhow::bail!("[api].enabled requires authoritative or both server mode");
    }
    let recursion_health_warnings = recursion_acl.health_warnings();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    #[cfg(not(feature = "postgres"))]
    if cfg.api.enabled || cfg.authoritative.source == AuthSource::Database {
        anyhow::bail!(
            "PostgreSQL zones and the management API require building with --features postgres"
        );
    }

    // Install EDNS runtime before any listener or resolver starts.
    crate::protocol::edns::install_runtime(build_edns_runtime(&cfg.edns)?);

    // Initialize cache
    if cfg.cache.min_ttl != 0 {
        tracing::warn!(
            min_ttl = cfg.cache.min_ttl,
            "cache.min_ttl is ignored: the cache never raises a received TTL (RFC 1035 section 4.1.3); remove the setting"
        );
    }
    let cache = CacheStore::with_memory_limit(
        cfg.cache.max_entries,
        cfg.cache.max_bytes,
        cfg.cache.max_ttl,
        cfg.cache.negative_ttl,
    );
    if cfg.cache.serve_stale {
        cache.set_stale_window(cfg.cache.stale_max_ttl);
        info!(
            stale_max_ttl = cfg.cache.stale_max_ttl,
            stale_answer_ttl = cfg.cache.stale_answer_ttl,
            "Serve-stale enabled (RFC 8767)"
        );
    }

    // Spawn cache expiry background task (sweep every 60s)
    let _expiry_handle = cache.clone().spawn_expiry_task(Duration::from_secs(60));

    // Parse forwarder addresses
    let forwarders = cfg.resolver.forwarder_addrs()?;

    // Parse RFC 7858 DNS-over-TLS forwarder targets (strict PKIX)
    let mut dot_forwarders = Vec::with_capacity(cfg.resolver.dot_forwarders.len());
    for target_cfg in &cfg.resolver.dot_forwarders {
        let addr = target_cfg.socket_addr()?;
        let target = crate::resolver::dot_upstream::DotUpstreamTarget::new(
            addr,
            target_cfg.server_name.trim(),
            target_cfg.ca_file.as_deref(),
        )?;
        dot_forwarders.push(target);
    }

    // Parse RFC 8484 DNS-over-HTTPS forwarder targets (strict PKIX, HTTP/2 + HTTP/1.1)
    let mut doh_forwarders = Vec::with_capacity(cfg.resolver.doh_forwarders.len());
    for target_cfg in &cfg.resolver.doh_forwarders {
        let addr = target_cfg.socket_addr()?;
        let target = crate::resolver::doh_upstream::DohUpstreamTarget::new(
            addr,
            target_cfg.server_name.trim(),
            &target_cfg.path,
            target_cfg.ca_file.as_deref(),
        )?;
        doh_forwarders.push(target);
    }

    // Parse RFC 9250 DNS-over-QUIC forwarder targets (strict TLS 1.3 PKIX)
    let mut doq_forwarders = Vec::with_capacity(cfg.resolver.doq_forwarders.len());
    for target_cfg in &cfg.resolver.doq_forwarders {
        let addr = target_cfg.socket_addr()?;
        let target = crate::resolver::doq_upstream::DoqUpstreamTarget::new(
            addr,
            target_cfg.server_name.trim(),
            target_cfg.ca_file.as_deref(),
        )?;
        doq_forwarders.push(target);
    }

    // Create DNSSEC validator
    let dnssec_validator = DnssecValidator::new(cfg.resolver.dnssec);

    let trust_anchor_store = match &cfg.resolver.dnssec_trust_anchor_state_file {
        Some(path) => {
            if !cfg.resolver.dnssec {
                anyhow::bail!(
                    "[resolver].dnssec_trust_anchor_state_file requires [resolver].dnssec = true"
                );
            }
            if cfg.server.mode == ServerMode::Authoritative {
                anyhow::bail!(
                    "[resolver].dnssec_trust_anchor_state_file requires resolver or both server mode"
                );
            }
            let store = PersistentTrustAnchorStore::open(path).map_err(|error| {
                anyhow::anyhow!("could not open RFC 5011 trust-anchor state: {error}")
            })?;
            Some((path, std::sync::Arc::new(store)))
        }
        None => None,
    };

    // Resolver uses the cache's stale-answer TTL regardless of whether
    // serve-stale is on — if the cache has no stale entries, the resolver
    // never reaches the stale-response builder.
    let stale_answer_ttl = cfg.cache.stale_answer_ttl;

    // Shared runtime identity and lock-free telemetry registry injected across
    // resolver, listeners, reload coordinator, API, control socket and metrics.
    let runtime_identity = RuntimeIdentity::new();
    let telemetry = std::sync::Arc::new(MetricsRegistry::with_udp_inflight_limit(
        cfg.limits.udp_max_inflight,
    ));

    // Create resolver (used in resolver and both modes)
    let probed_forwarders = forwarders.clone();
    let has_dot_forwarders = !dot_forwarders.is_empty();
    let has_doh_forwarders = !doh_forwarders.is_empty();
    let has_doq_forwarders = !doq_forwarders.is_empty();
    let has_encrypted_forwarders = has_dot_forwarders || has_doh_forwarders || has_doq_forwarders;
    let resolver = match cfg.server.mode {
        ServerMode::Resolver | ServerMode::Both => {
            if (!forwarders.is_empty() || has_encrypted_forwarders)
                && cfg.resolver.qname_minimization
            {
                tracing::warn!(
                    forwarder_count = forwarders.len(),
                    dot_forwarder_count = dot_forwarders.len(),
                    doh_forwarder_count = doh_forwarders.len(),
                    doq_forwarder_count = doq_forwarders.len(),
                    "qname_minimization is enabled in configuration but inactive in forwarding mode: configured forwarders receive the original client question (REC-006)"
                );
            }
            let mut resolver = if cfg.resolver.forward_zones.is_empty() {
                Resolver::new(
                    cache.clone(),
                    forwarders,
                    cfg.resolver.max_recursion_depth,
                    dnssec_validator,
                    cfg.resolver.qname_minimization,
                    stale_answer_ttl,
                )
            } else {
                Resolver::try_with_forward_zones(
                    cache.clone(),
                    forwarders,
                    cfg.resolver.max_recursion_depth,
                    dnssec_validator,
                    cfg.resolver.qname_minimization,
                    stale_answer_ttl,
                    &cfg.resolver.forward_zones,
                )?
            };
            resolver.set_stale_response_timeout(Duration::from_millis(
                cfg.cache.stale_response_timeout_ms,
            ))?;
            if has_dot_forwarders {
                info!(
                    count = dot_forwarders.len(),
                    "RFC 7858 DNS-over-TLS upstream forwarding enabled (strict PKIX)"
                );
                resolver.set_dot_forwarders(dot_forwarders)?;
            }
            if has_doh_forwarders {
                info!(
                    count = doh_forwarders.len(),
                    "RFC 8484 DNS-over-HTTPS upstream forwarding enabled (strict PKIX)"
                );
                resolver.set_doh_forwarders(doh_forwarders)?;
            }
            if has_doq_forwarders {
                info!(
                    count = doq_forwarders.len(),
                    "RFC 9250 DNS-over-QUIC upstream forwarding enabled (strict TLS 1.3 PKIX)"
                );
                resolver.set_doq_forwarders(doq_forwarders)?;
            }
            resolver = resolver.with_telemetry(telemetry.clone());
            let mut sources = crate::resolver::outgoing::Sources::new(
                &cfg.resolver.outgoing_addresses,
                &cfg.resolver.outgoing_avoid_ports,
            )?;
            sources.avoid_reserved_ports();
            sources.check_addresses();
            resolver.set_sources(sources)?;
            let anchors = crate::dnssec::trust_anchor::ConfiguredTrustAnchors::parse(
                &cfg.resolver.dnssec_trust_anchors,
            )?;
            if !anchors.root.is_empty() {
                tracing::info!(
                    count = anchors.root.len(),
                    "Configured root trust anchors replace the packaged ones"
                );
            }
            for (zone, anchors) in &anchors.zones {
                tracing::info!(zone = %zone, count = anchors.len(), "Trust anchors configured");
            }
            resolver = resolver.with_trust_anchors(anchors);
            if cfg.resolver.query_timeout_ms != 0 {
                resolver.set_query_timeout(Duration::from_millis(cfg.resolver.query_timeout_ms))?;
            }
            Some(resolver)
        }
        ServerMode::Authoritative => None,
    };

    let resolver = match (resolver, trust_anchor_store) {
        (Some(resolver), Some((path, store))) => Some(
            resolver
                .with_trust_anchor_store(store)
                .with_zone_trust_anchor_stores(|zone| {
                    PersistentTrustAnchorStore::open_zone(path, zone).map_err(|error| {
                        anyhow::anyhow!(
                            "could not open RFC 5011 trust-anchor state of {zone}: {error}"
                        )
                    })
                })
                .await?,
        ),
        (resolver, None) => resolver,
        (None, Some(_)) => unreachable!("RFC 5011 store rejected in authoritative-only mode"),
    };

    // DNS64 (RFC 6147): enable AAAA synthesis when configured. An invalid
    // prefix logs an error and leaves DNS64 off rather than failing boot —
    // the resolver still answers, just without synthesis.
    let resolver = match (resolver, cfg.resolver.dns64) {
        (Some(r), true) => match (
            parse_dns64_prefix(&cfg.resolver.dns64_prefix),
            parse_dns64_exclusions(&cfg.resolver.dns64_excluded_ipv6_prefixes),
            parse_dns64_ranges(&cfg.resolver.dns64_ranges),
        ) {
            (Some(prefix), Some(exclusions), Some(ranges)) => {
                let private = cfg.resolver.dns64_well_known_prefix_for_private;
                if !prefix.has_zero_u_octet() {
                    tracing::warn!(
                        prefix = %cfg.resolver.dns64_prefix,
                        "bits 64 to 71 of the DNS64 prefix are not zero (RFC 6052 section 2.2)"
                    );
                }
                if Some(prefix) == crate::resolver::dns64::well_known_prefix() && !private {
                    tracing::info!(
                        "DNS64 makes no AAAA records for private IPv4 addresses under 64:ff9b::/96; \
                         set dns64_ranges to give them a prefix"
                    );
                }
                Some(
                    r.with_dns64(prefix)
                        .with_dns64_exclusions(exclusions)
                        .with_dns64_mapping(Dns64Mapping::new(ranges, private)),
                )
            }
            (prefix, exclusions, ranges) => {
                tracing::error!(
                    prefix = %cfg.resolver.dns64_prefix,
                    invalid_exclusions = ?cfg.resolver.dns64_excluded_ipv6_prefixes
                        .iter()
                        .filter(|value| Dns64ExclusionPrefix::parse(value).is_none())
                        .collect::<Vec<_>>(),
                    prefix_valid = prefix.is_some(),
                    exclusions_valid = exclusions.is_some(),
                    ranges_valid = ranges.is_some(),
                    "invalid DNS64 configuration; DNS64 disabled"
                );
                Some(r)
            }
        },
        (r, _) => r,
    };

    // In forwarder mode the validator fetches the whole chain of trust
    // through the global forwarders. One that strips RRSIGs or refuses
    // DNSKEY/DS queries makes every recursive answer fail validation, which
    // is correct but looks like an outage: probe each forwarder once and keep
    // a persistent health warning that names the configuration to change.
    // Iterative mode fetches the root keys from the root servers: probe two.
    // The probe runs in the background so it never delays the listeners.
    // Without the management API the probe's log lines are the only signal.
    #[cfg_attr(not(feature = "postgres"), allow(unused_variables))]
    let (health_warnings_tx, health_warnings) = watch::channel(std::sync::Arc::<[String]>::from(
        recursion_health_warnings.clone(),
    ));
    let mut handles = Vec::new();

    let component_health = ComponentHealth::new();

    // Create authoritative engine (used in authoritative and both modes)
    #[cfg(feature = "postgres")]
    let mut bound_api: Option<BoundApi> = None;
    // Started after the sandbox, like the other housekeeping tasks.
    #[cfg(feature = "postgres")]
    let mut snapshot_writer: Option<(
        std::sync::Arc<crate::auth::catalog_snapshot::CatalogSnapshotState>,
        std::path::PathBuf,
    )> = None;
    #[cfg(feature = "postgres")]
    let mut forward_zones = crate::api::forward_zones::ForwardZoneControl::new(
        resolver.clone(),
        &cfg.resolver.forward_zones,
    );
    let mut reloadable_zone_files: Option<(ZoneCatalog, std::path::PathBuf)> = None;
    let auth_engine = match cfg.server.mode {
        ServerMode::Authoritative | ServerMode::Both => {
            let catalog = ZoneCatalog::new();
            if let Some(ref journal_path) = cfg.authoritative.transfer.ixfr_journal_file {
                match catalog.journal().load_from_file(journal_path) {
                    Ok(count) => info!(
                        path = %journal_path.display(),
                        deltas = count,
                        "Loaded persistent IXFR journal"
                    ),
                    Err(e) => tracing::warn!(
                        path = %journal_path.display(),
                        error = %e,
                        "Failed to load persistent IXFR journal; starting empty"
                    ),
                }
                catalog.journal().set_persistence_path(journal_path.clone());
            }
            let online_signer = build_dnssec_signer(&cfg.authoritative.dnssec)?;
            if let Some(ref signer) = online_signer {
                catalog.set_signer(signer.clone());
                info!(
                    algorithm = ?signer.policy().algorithm,
                    key_dir = %signer.policy().key_directory.display(),
                    "Online authoritative DNSSEC signing enabled"
                );
            }

            #[cfg(feature = "postgres")]
            let mut database_backend = None;
            // The forward zones of the snapshot the server started from,
            // when PostgreSQL was unreachable.
            #[cfg(feature = "postgres")]
            let mut started_from_snapshot: Option<
                Option<crate::auth::catalog_snapshot::SnapshotForwardZones>,
            > = None;

            match cfg.authoritative.source {
                AuthSource::ZoneFiles => {
                    let count = catalog.load_directory(&cfg.authoritative.directory)?;
                    info!(zones = count, "Loaded zone files");
                    reloadable_zone_files =
                        Some((catalog.clone(), cfg.authoritative.directory.clone()));
                }
                AuthSource::Database => {
                    if let Some(ref db_cfg) = cfg.authoritative.database {
                        #[cfg(feature = "postgres")]
                        {
                            use crate::auth::catalog_snapshot;
                            use crate::auth::database::DatabaseBackend;
                            let snapshot_state = db_cfg.snapshot_file.as_ref().map(|path| {
                                (
                                    std::sync::Arc::new(
                                        catalog_snapshot::CatalogSnapshotState::new(),
                                    ),
                                    path.clone(),
                                )
                            });
                            let backend = match DatabaseBackend::connect_with_config(
                                db_cfg,
                                catalog.clone(),
                            )
                            .await
                            {
                                Ok(backend) => {
                                    let backend = match &snapshot_state {
                                        Some((state, _)) => backend.with_snapshot(state.clone()),
                                        None => backend,
                                    };
                                    backend.verify_migrations().await?;
                                    let loaded = backend.load_all_zones().await?;
                                    info!(zones = loaded, "Loaded PostgreSQL zones");
                                    backend
                                }
                                // Only an unreachable database falls back to the
                                // snapshot; credentials, TLS or a missing database
                                // stop the start as before.
                                Err(error) => {
                                    let Some((state, path)) = snapshot_state
                                        .as_ref()
                                        .filter(|_| catalog_snapshot::is_unreachable(&error))
                                    else {
                                        return Err(error);
                                    };
                                    let body = catalog_snapshot::read(
                                        path,
                                        Duration::from_secs(db_cfg.snapshot_max_age_secs),
                                    )
                                    .map_err(|snapshot_error| {
                                        anyhow::anyhow!(
                                            "PostgreSQL is unreachable ({error}), and {snapshot_error}"
                                        )
                                    })?;
                                    let backend = DatabaseBackend::connect_lazy_with_config(
                                        db_cfg,
                                        catalog.clone(),
                                    )?
                                    .with_snapshot(state.clone());
                                    let loaded = backend.load_snapshot(&body)?;
                                    tracing::warn!(
                                        zones = loaded,
                                        path = %path.display(),
                                        confirmed_at_unix_ms = body.confirmed_at_unix_ms,
                                        error = %error,
                                        "PostgreSQL is unreachable; serving the catalog snapshot read-only until it is back"
                                    );
                                    started_from_snapshot = Some(body.forward_zones);
                                    backend
                                }
                            };
                            if let Some((state, _)) = &snapshot_state {
                                forward_zones = forward_zones.clone().with_snapshot(state.clone());
                            }
                            snapshot_writer = snapshot_state;
                            database_backend = Some(std::sync::Arc::new(backend));
                        }
                        #[cfg(not(feature = "postgres"))]
                        {
                            let _ = db_cfg;
                            anyhow::bail!(
                                "authoritative.source='database' requires building with --features postgres"
                            );
                        }
                    } else {
                        anyhow::bail!(
                            "authoritative.source='database' requires [authoritative.database].connection"
                        );
                    }
                }
                AuthSource::None => {}
            }

            #[cfg(feature = "postgres")]
            if cfg.api.enabled && database_backend.is_none() {
                anyhow::bail!(
                    "[api].enabled requires authoritative.source='database' and an active authoritative server mode"
                );
            }

            #[cfg(feature = "postgres")]
            if let Some(backend) = database_backend.clone() {
                // Before any listener answers: a query for a private zone
                // must not go to the public DNS.
                if let Some(snapshot_forward_zones) = started_from_snapshot.take() {
                    forward_zones
                        .apply_snapshot(snapshot_forward_zones.as_ref())
                        .await
                        .map_err(|error| {
                            anyhow::anyhow!(
                                "could not apply the forward zones of the catalog snapshot: {error}"
                            )
                        })?;
                    handles.push(tokio::spawn(recover_from_snapshot(
                        backend.clone(),
                        forward_zones.clone(),
                    )));
                } else {
                    forward_zones.sync(&backend.pool()).await.map_err(|error| {
                        anyhow::anyhow!("could not load the stored forward zones: {error}")
                    })?;
                    handles.push(tokio::spawn(forward_zones.clone().poll(backend.pool())));

                    let listener_backend = backend.clone();
                    handles.push(tokio::spawn(async move {
                        if let Err(error) = listener_backend.listen_for_changes().await {
                            tracing::error!(error = %error, "PostgreSQL zone listener stopped");
                        }
                    }));
                }

                if let Some((principals, oidc)) = api_principals {
                    let address = cfg.api.address;
                    let listener = tokio::net::TcpListener::bind(address).await?;
                    bound_api = Some((
                        listener,
                        principals,
                        oidc,
                        backend.pool(),
                        backend.sync_health(),
                        address,
                    ));
                }
            }

            let mut transfer_policy = cfg.authoritative.transfer.build_policy()?;
            let mut secondary_notify_tx: Option<
                tokio::sync::mpsc::Sender<crate::auth::secondary::SecondaryWakeup>,
            > = None;
            let mut secondary_specs_for_engine: Vec<crate::auth::secondary::SecondaryZoneSpec> =
                Vec::new();
            if !cfg.authoritative.secondary_zones.is_empty() {
                let mut specs = Vec::with_capacity(cfg.authoritative.secondary_zones.len());
                for sec in &cfg.authoritative.secondary_zones {
                    let origin = crate::protocol::name::DnsName::from_str(&sec.zone)?;
                    let primaries: Vec<SocketAddr> = sec
                        .primaries
                        .iter()
                        .map(|p| p.parse::<SocketAddr>())
                        .collect::<Result<_, _>>()?;
                    let tsig_key = match sec.tsig_key.as_deref() {
                        Some(kname) => {
                            let parsed = crate::protocol::name::DnsName::from_str(kname)?;
                            Some(transfer_policy.keyring().get(&parsed).cloned().ok_or_else(
                                || {
                                    anyhow::anyhow!(
                                        "secondary zone '{}' references unknown tsig_key '{}'",
                                        sec.zone,
                                        kname
                                    )
                                },
                            )?)
                        }
                        None => None,
                    };
                    specs.push(crate::auth::secondary::SecondaryZoneSpec {
                        origin,
                        primaries,
                        tsig_key,
                        allow_update_forwarding: crate::security::acl::RecursionAcl::from_cidrs(
                            &sec.allow_update_forwarding,
                        ),
                        min_refresh_secs: sec.min_refresh_secs,
                        max_refresh_secs: sec.max_refresh_secs,
                    });
                }
                let sec_count = specs.len();
                secondary_specs_for_engine = specs.clone();
                let (sec_mgr, sec_tx) =
                    crate::auth::secondary::SecondaryManager::new(catalog.clone(), specs);
                handles.push(sec_mgr.spawn(shutdown_rx.clone()));
                secondary_notify_tx = Some(sec_tx);
                info!(
                    zones = sec_count,
                    "Secondary authoritative zone synchronization enabled (AXFR/IXFR/NOTIFY)"
                );
            }

            if transfer_policy.is_enabled()
                && (reloadable_zone_files.is_some() || secondary_notify_tx.is_some())
            {
                // Coalesce inbound RFC 1996 NOTIFY bursts into a single sequential
                // debounced reload task for file-backed zones and immediate pull wakeups
                // for secondary zones.
                let notify_trigger = std::sync::Arc::new(tokio::sync::Notify::new());
                let last_notified_zone =
                    std::sync::Arc::new(parking_lot::Mutex::new(String::new()));
                let cb_trigger = notify_trigger.clone();
                let cb_zone = last_notified_zone.clone();
                let cb_sec_tx = secondary_notify_tx.clone();
                let has_file_reload = reloadable_zone_files.is_some();
                transfer_policy =
                    transfer_policy.with_on_notify(std::sync::Arc::new(move |origin, source| {
                        if let Some(ref tx) = cb_sec_tx {
                            let wakeup = crate::auth::secondary::SecondaryWakeup {
                                origin: origin.clone(),
                                source: Some(source),
                            };
                            if tx.try_send(wakeup).is_err() {
                                tracing::warn!(
                                    zone = %origin,
                                    "secondary zone queue is full; the refresh timer will pick up the change"
                                );
                            }
                        }
                        if has_file_reload {
                            *cb_zone.lock() = origin.to_dotted();
                            cb_trigger.notify_one();
                        }
                    }));

                if let Some((ref reload_catalog, ref reload_dir)) = reloadable_zone_files {
                    let worker_catalog = reload_catalog.clone();
                    let worker_dir = reload_dir.clone();
                    let worker_zone = last_notified_zone;
                    let mut reload_shutdown = shutdown_rx.clone();
                    handles.push(tokio::spawn(async move {
                        const NOTIFY_RELOAD_DEBOUNCE: Duration = Duration::from_millis(200);
                        loop {
                            tokio::select! {
                                biased;
                                _ = reload_shutdown.changed() => {
                                    if *reload_shutdown.borrow() {
                                        break;
                                    }
                                    continue;
                                }
                                _ = notify_trigger.notified() => {}
                            }
                            // Coalesce additional NOTIFY packets arriving within the debounce window.
                            tokio::select! {
                                biased;
                                _ = reload_shutdown.changed() => {
                                    if *reload_shutdown.borrow() {
                                        break;
                                    }
                                }
                                _ = tokio::time::sleep(NOTIFY_RELOAD_DEBOUNCE) => {}
                            }
                            let cat = worker_catalog.clone();
                            let dir = worker_dir.clone();
                            let zone_name = worker_zone.lock().clone();
                            let _ = tokio::task::spawn_blocking(move || match cat.reload_directory(&dir) {
                                Ok(count) => tracing::info!(
                                    zone = %zone_name,
                                    zones = count,
                                    "Reloaded zone files after authenticated RFC 1996 NOTIFY"
                                ),
                                Err(err) => tracing::warn!(
                                    zone = %zone_name,
                                    error = %err,
                                    "Zone-file reload after RFC 1996 NOTIFY failed; keeping last-known-good catalog"
                                ),
                            })
                            .await;
                        }
                    }));
                }
            }
            let transfer_policy = std::sync::Arc::new(transfer_policy);
            if transfer_policy.is_enabled() {
                let (notify_tx, notify_rx) =
                    tokio::sync::mpsc::channel::<crate::protocol::name::DnsName>(256);
                catalog.set_notify_sender(notify_tx);
                handles.push(tokio::spawn(crate::auth::notify::run_outbound_notify(
                    transfer_policy.clone(),
                    notify_rx,
                    shutdown_rx.clone(),
                    crate::auth::notify::NotifySchedule::BACKGROUND,
                )));
                info!("Authoritative zone transfers (AXFR/IXFR/NOTIFY/TSIG) enabled");
            }
            if let Some(ref signer) = online_signer {
                for origin in catalog.zone_names() {
                    if signer.should_sign(&origin)
                        && let Ok(ds_list) = signer
                            .export_ds_records(&origin, crate::auth::signer::current_unix_secs())
                    {
                        for ds in ds_list {
                            info!(zone = %origin, ds = %ds.presentation(), parent = ?ds.parent, "Active DNSSEC DS record");
                        }
                    }
                }
                let resign_catalog = catalog.clone();
                let mut resign_shutdown = shutdown_rx.clone();
                handles.push(tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(3_600));
                    tick.tick().await;
                    loop {
                        tokio::select! {
                            biased;
                            _ = resign_shutdown.changed() => {
                                if *resign_shutdown.borrow() {
                                    break;
                                }
                            }
                            _ = tick.tick() => {
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs() as u32;
                                let count = resign_catalog.resign_expiring_zones(now);
                                if count > 0 {
                                    info!(zones = count, "Refreshed expiring DNSSEC zone signatures");
                                }
                            }
                        }
                    }
                }));
            }
            #[cfg(feature = "postgres")]
            let update_store = database_backend.clone().map(|backend| {
                std::sync::Arc::new(crate::api::PgUpdateStore::new(backend, catalog.clone()))
                    as std::sync::Arc<dyn crate::auth::ddns::UpdateStore>
            });
            let ecs_views: Vec<crate::auth::engine::EcsViewRule> = cfg
                .authoritative
                .ecs_views
                .iter()
                .map(crate::auth::engine::EcsViewRule::from_config)
                .collect::<anyhow::Result<Vec<_>>>()?;
            let mut engine = AuthEngine::new(catalog)
                .with_transfer_policy(transfer_policy)
                .with_any_hinfo_ttl(cfg.authoritative.any_hinfo_ttl)
                .with_ecs_views(ecs_views);
            #[cfg(feature = "postgres")]
            if let Some(store) = update_store {
                engine = engine.with_update_store(store);
            }
            if let Some(sec_tx) = secondary_notify_tx {
                engine = engine.with_secondary_zones(secondary_specs_for_engine, sec_tx);
            }
            Some(engine)
        }
        ServerMode::Resolver => None,
    };

    // Create RPZ engine, attach event sink for live block streaming, then load
    // policy zones from config. Fail closed by default (`[rpz].fail_closed = true`)
    // so a broken or missing policy file refuses startup instead of running unprotected.
    let rpz_engine = RpzEngine::with_precedence(cfg.rpz.precedence);
    let block_events = crate::rpz::BlockEvents::new();
    rpz_engine.set_event_sink(block_events.clone());
    for zone_cfg in &cfg.rpz.zones {
        let zone_name = crate::protocol::name::DnsName::from_str(&zone_cfg.name)
            .map_err(|e| anyhow::anyhow!("rpz zone name {:?} is invalid: {e}", zone_cfg.name))?;
        match rpz_engine.load_zone_file_with_override(
            &zone_cfg.file,
            &zone_name,
            zone_cfg.action_override.map(Into::into),
        ) {
            Ok(count) => {
                info!(zone = %zone_cfg.name, rules = count, "RPZ zone loaded");
                component_health.record_rpz_reload_ok();
            }
            Err(e) if cfg.rpz.fail_closed => {
                anyhow::bail!(
                    "RPZ zone '{}' ({}) failed to load with fail_closed=true: {e}",
                    zone_cfg.name,
                    zone_cfg.file.display()
                );
            }
            Err(e) => {
                component_health.record_rpz_reload_error(format!("{}: {e}", zone_cfg.name));
                tracing::error!(
                    zone = %zone_cfg.name,
                    path = %zone_cfg.file.display(),
                    error = %e,
                    "Failed to load RPZ zone (continuing because [rpz].fail_closed = false)"
                );
            }
        }
    }
    let rpz_engine_arc = std::sync::Arc::new(rpz_engine.clone());

    // Create rate limiter and UDP RRL
    let rate_limiter = RateLimiter::with_ipv6_prefix_len(
        cfg.security.rate_limit,
        cfg.security.rate_limit_ipv6_prefix_len,
    );
    if cfg.security.rate_limit > 0 {
        info!(
            rate_limit = cfg.security.rate_limit,
            ipv6_prefix_len = cfg.security.rate_limit_ipv6_prefix_len,
            "Per-source rate limiting enforced"
        );
    }
    // Always keep rate-limiter shard cleanup active so runtime rate-limit
    // updates via PATCH /api/v1/settings remain bounded even when startup limit = 0.
    handles.push(rate_limiter.clone().spawn_cleanup_task());
    let rrl = ResponseRateLimiter::from_config(RrlConfig {
        responses_per_second: cfg.security.rrl_responses_per_second,
        slip: cfg.security.rrl_slip,
        ipv4_prefix_len: cfg.security.rrl_ipv4_prefix_len,
        ipv6_prefix_len: cfg.security.rrl_ipv6_prefix_len,
    });
    if cfg.security.rrl_responses_per_second > 0 {
        info!(
            responses_per_second = cfg.security.rrl_responses_per_second,
            slip = cfg.security.rrl_slip,
            ipv4_prefix_len = cfg.security.rrl_ipv4_prefix_len,
            ipv6_prefix_len = cfg.security.rrl_ipv6_prefix_len,
            "UDP response rate limiting (RRL) enabled"
        );
    }

    // Fail closed on an empty ACL. Public recursion is an explicit
    // configuration choice and must remain visible in health diagnostics.
    if !recursion_health_warnings.is_empty() {
        for warning in &recursion_health_warnings {
            tracing::warn!(security_warning = %warning, "Explicitly configured open recursion");
        }
    } else if recursion_acl.is_configured() {
        info!(
            entries = cfg.security.allow_recursion.len(),
            "Recursion ACL enforced"
        );
    } else {
        info!("Recursion denied to all clients: no allow_recursion ACL entries configured");
    }

    // Pre-bind every configured socket synchronously before dropping privileges
    // and entering the platform sandbox. A bind conflict or permission error
    // therefore aborts startup immediately instead of racing privilege drop.
    let udp_inflight =
        std::sync::Arc::new(tokio::sync::Semaphore::new(cfg.limits.udp_max_inflight));
    let mut bound_udp = Vec::with_capacity(cfg.listeners.udp.len());
    for addr in &cfg.listeners.udp {
        let sockets = listener::udp::bind(*addr)
            .map_err(|e| anyhow::anyhow!("failed to bind UDP listener {addr}: {e}"))?;
        let listener_id = component_health.register_listener("udp", *addr);
        bound_udp.push((*addr, listener_id, sockets));
    }

    // TCP and DoT listeners share one process-wide connection ceiling and
    // one per-source concurrency budget.
    let stream_connection_budget = std::sync::Arc::new(tokio::sync::Semaphore::new(
        listener::MAX_DNS_STREAM_CONNECTIONS,
    ));
    let stream_per_source_budget = listener::PerSourceStreamLimiter::with_ipv6_prefix_len(
        cfg.limits.tcp_max_connections_per_ip,
        cfg.security.rate_limit_ipv6_prefix_len,
    );
    let mut bound_tcp = Vec::with_capacity(cfg.listeners.tcp.len());
    for addr in &cfg.listeners.tcp {
        let sock = listener::tcp::bind(*addr)
            .map_err(|e| anyhow::anyhow!("failed to bind TCP listener {addr}: {e}"))?;
        let listener_id = component_health.register_listener("tcp", *addr);
        bound_tcp.push((*addr, listener_id, sock));
    }

    let mut bound_dot = Vec::new();
    let mut reloadable_tls = None;
    if let Some(ref tls_cfg) = cfg.listeners.tls {
        let acceptor = listener::tls::ReloadableTlsAcceptor::from_files_with_sni(
            tls_cfg.cert.clone(),
            tls_cfg.key.clone(),
            tls_cfg.sni_certs.clone(),
            vec![b"dot".to_vec()],
        )?;
        telemetry.set_dot_cert_not_after(acceptor.cert_not_after_unix());
        reloadable_tls = Some(acceptor.clone());
        for addr in &tls_cfg.addresses {
            let sock = listener::tls::bind(*addr)
                .map_err(|e| anyhow::anyhow!("failed to bind DoT listener {addr}: {e}"))?;
            let listener_id = component_health.register_listener("dot", *addr);
            bound_dot.push((*addr, listener_id, sock, acceptor.clone()));
        }
    }

    let mut bound_doh = Vec::new();
    let mut reloadable_doh_tls = None;
    if let Some(ref doh_cfg) = cfg.listeners.doh {
        let acceptor = listener::tls::ReloadableTlsAcceptor::from_files_with_sni(
            doh_cfg.cert.clone(),
            doh_cfg.key.clone(),
            doh_cfg.sni_certs.clone(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )?;
        reloadable_doh_tls = Some(acceptor.clone());
        for addr in &doh_cfg.addresses {
            let sock = listener::doh::bind(*addr)
                .map_err(|e| anyhow::anyhow!("failed to bind DoH listener {addr}: {e}"))?;
            let listener_id = component_health.register_listener("doh", *addr);
            bound_doh.push((
                *addr,
                listener_id,
                sock,
                acceptor.clone(),
                doh_cfg.path.clone(),
            ));
        }
    }

    let mut bound_doq = Vec::new();
    let mut reloadable_doq_tls = None;
    if let Some(ref doq_cfg) = cfg.listeners.doq {
        let doq_config = listener::doq::ReloadableDoqConfig::from_files_with_sni(
            doq_cfg.cert.clone(),
            doq_cfg.key.clone(),
            doq_cfg.sni_certs.clone(),
            doq_cfg.max_concurrent_streams,
            Duration::from_secs(doq_cfg.idle_timeout_secs),
        )?;
        reloadable_doq_tls = Some(doq_config.clone());
        for addr in &doq_cfg.addresses {
            let sock = listener::doq::bind(*addr)
                .map_err(|e| anyhow::anyhow!("failed to bind DoQ listener {addr}: {e}"))?;
            let listener_id = component_health.register_listener("doq", *addr);
            bound_doq.push((*addr, listener_id, sock, doq_config.clone()));
        }
    }

    let mut reload_coordinator = ReloadCoordinator::new()
        .with_rpz(rpz_engine_arc.clone())
        .with_telemetry(telemetry.clone())
        .with_component_health(component_health.clone());
    if let Some(tls) = reloadable_tls {
        reload_coordinator = reload_coordinator.with_tls(tls);
    }
    if let Some(doh_tls) = reloadable_doh_tls {
        reload_coordinator = reload_coordinator.with_doh_tls(doh_tls);
    }
    if let Some(doq_tls) = reloadable_doq_tls {
        reload_coordinator = reload_coordinator.with_doq_tls(doq_tls);
    }
    if let Some((catalog, dir)) = reloadable_zone_files {
        reload_coordinator = reload_coordinator.with_zone_files(catalog, dir);
    }

    // Pre-bind control socket before privilege drop / sandbox entry.
    let control = crate::control::ControlServer::new(cache.clone())
        .with_rpz(rpz_engine_arc.clone())
        .with_events(block_events.clone())
        .with_reload(reload_coordinator.clone())
        .with_telemetry(telemetry.clone());
    let bound_control = control.bind(&cfg.control.socket).map_err(|e| {
        anyhow::anyhow!(
            "failed to bind control socket {}: {e}",
            cfg.control.socket.display()
        )
    })?;

    // Pre-bind Prometheus metrics listener when enabled.
    let bound_metrics = if cfg.metrics.enabled {
        let addr = cfg.metrics.address;
        let sock = crate::metrics::bind(addr)
            .map_err(|e| anyhow::anyhow!("failed to bind metrics listener {addr}: {e}"))?;
        Some((addr, sock))
    } else {
        None
    };

    // Write PID file
    crate::security::privilege::write_pidfile(&cfg.server.pidfile)?;

    // Drop privileges after all sockets are bound.
    // When running as root, failure is fatal to avoid running the server with full privileges.
    if let Err(e) = crate::security::privilege::drop_privileges(&cfg.server.user, &cfg.server.group)
    {
        #[cfg(unix)]
        if nix::unistd::Uid::effective().is_root() {
            anyhow::bail!("Running as root but failed to drop privileges: {}", e);
        }
        tracing::warn!(error = %e, "Could not drop privileges (not running as root)");
    }

    // Enter platform sandbox — fatal when explicitly enabled
    if cfg.security.sandbox {
        let mut writable_paths = Vec::new();
        if let Some(parent) = cfg.server.pidfile.parent()
            && !parent.as_os_str().is_empty()
        {
            writable_paths.push(parent.to_path_buf());
        }
        if let Some(ref ta_file) = cfg.resolver.dnssec_trust_anchor_state_file
            && let Some(parent) = ta_file.parent()
            && !parent.as_os_str().is_empty()
        {
            writable_paths.push(parent.to_path_buf());
        }
        if cfg.authoritative.dnssec.enabled {
            writable_paths.push(cfg.authoritative.dnssec.key_directory.clone());
        }
        if let Some(ref log_file) = cfg.logging.query_log_file
            && let Some(parent) = log_file.parent()
            && !parent.as_os_str().is_empty()
        {
            writable_paths.push(parent.to_path_buf());
        }
        if let Some(snapshot_file) = cfg
            .authoritative
            .database
            .as_ref()
            .and_then(|db| db.snapshot_file.as_ref())
            && let Some(parent) = snapshot_file.parent()
            && !parent.as_os_str().is_empty()
        {
            writable_paths.push(parent.to_path_buf());
        }
        crate::security::sandbox::enter_sandbox_with_writable_paths(&writable_paths)?;
    }

    // After the privilege drop: the file belongs to the service user.
    #[cfg(feature = "postgres")]
    if let Some((state, path)) = snapshot_writer.take() {
        handles.push(tokio::spawn(crate::auth::catalog_snapshot::run_writer(
            state, path,
        )));
    }

    // Spawn background resolver housekeeping tasks only after privileges are
    // dropped and the sandbox is active.
    if resolver.is_some() && cfg.resolver.dnssec && !has_encrypted_forwarders {
        handles.push(tokio::spawn(async move {
            use crate::resolver::dnssec_probe;
            let found = if probed_forwarders.is_empty() {
                let roots = crate::resolver::iterator::root_hints();
                dnssec_probe::root_server_health_warning(
                    &roots[..roots.len().min(2)],
                    dnssec_probe::PROBE_TIMEOUT,
                )
                .await
                .into_iter()
                .collect()
            } else {
                dnssec_probe::forwarder_health_warnings(
                    &probed_forwarders,
                    dnssec_probe::PROBE_TIMEOUT,
                )
                .await
            };
            if !found.is_empty() {
                health_warnings_tx.send_modify(|warnings| {
                    *warnings = warnings.iter().cloned().chain(found).collect();
                });
            }
        }));
    }
    if let Some(resolver) = resolver
        .as_ref()
        .filter(|_| cfg.resolver.forwarders.is_empty() && !has_encrypted_forwarders)
    {
        let resolver = resolver.clone();
        handles.push(tokio::spawn(async move {
            match resolver.prime_root_servers().await {
                Ok(count) if count > 0 => {
                    info!(servers = count, "Primed root server hints (RFC 8109)");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "Startup root priming query failed; retaining compiled root hints"
                    );
                }
            }
        }));
    }
    if let Some(resolver) = resolver
        .as_ref()
        .filter(|_| cfg.resolver.dnssec_trust_anchor_state_file.is_some())
    {
        let resolver = resolver.clone();
        let refresh_shutdown = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            resolver.run_trust_anchor_refresh(refresh_shutdown).await;
        }));
    }

    // Spawn supervised service tasks on already-bound listeners.
    let mut services: JoinSet<ServiceExit> = JoinSet::new();

    for (addr, listener_id, sockets) in bound_udp {
        let resolver = resolver.clone();
        let cache = cache.clone();
        let auth = auth_engine.clone();
        let rpz = rpz_engine.clone();
        let rl = rate_limiter.clone();
        let acl = recursion_acl.clone();
        let inflight = udp_inflight.clone();
        let telemetry = telemetry.clone();
        let rrl = rrl.clone();
        let listener_shutdown = shutdown_rx.clone();
        component_health.mark_ready(listener_id);
        services.spawn(async move {
            let result = listener::udp::serve_sockets(
                sockets,
                listener::udp::UdpListenerContext {
                    cache,
                    resolver,
                    auth,
                    rpz,
                    rate_limiter: rl,
                    rrl,
                    acl,
                    inflight,
                    telemetry,
                },
                listener_shutdown,
            )
            .await;
            ServiceExit {
                name: format!("udp:{addr}"),
                listener_id: Some(listener_id),
                essential: true,
                result,
            }
        });
        info!(%addr, "UDP listener started");
    }

    for (addr, listener_id, sock) in bound_tcp {
        let ctx = listener::StreamContext {
            cache: cache.clone(),
            resolver: resolver.clone(),
            auth: auth_engine.clone(),
            rpz: rpz_engine.clone(),
            rate_limiter: rate_limiter.clone(),
            acl: recursion_acl.clone(),
            connection_budget: stream_connection_budget.clone(),
            per_source_budget: stream_per_source_budget.clone(),
            telemetry: telemetry.clone(),
        };
        let tcp_max_connections = cfg.limits.tcp_max_connections;
        let listener_shutdown = shutdown_rx.clone();
        component_health.mark_ready(listener_id);
        services.spawn(async move {
            let result = listener::tcp::serve_listener_with_max_connections(
                sock,
                ctx,
                listener_shutdown,
                tcp_max_connections,
            )
            .await;
            ServiceExit {
                name: format!("tcp:{addr}"),
                listener_id: Some(listener_id),
                essential: true,
                result,
            }
        });
        info!(%addr, "TCP listener started");
    }

    for (addr, listener_id, sock, acceptor) in bound_dot {
        let ctx = listener::StreamContext {
            cache: cache.clone(),
            resolver: resolver.clone(),
            auth: auth_engine.clone(),
            rpz: rpz_engine.clone(),
            rate_limiter: rate_limiter.clone(),
            acl: recursion_acl.clone(),
            connection_budget: stream_connection_budget.clone(),
            per_source_budget: stream_per_source_budget.clone(),
            telemetry: telemetry.clone(),
        };
        let listener_shutdown = shutdown_rx.clone();
        component_health.mark_ready(listener_id);
        services.spawn(async move {
            let result =
                listener::tls::serve_listener(sock, acceptor, ctx, listener_shutdown).await;
            ServiceExit {
                name: format!("dot:{addr}"),
                listener_id: Some(listener_id),
                essential: true,
                result,
            }
        });
        info!(%addr, "DNS-over-TLS listener started");
    }

    for (addr, listener_id, sock, acceptor, doh_path) in bound_doh {
        let ctx = listener::StreamContext {
            cache: cache.clone(),
            resolver: resolver.clone(),
            auth: auth_engine.clone(),
            rpz: rpz_engine.clone(),
            rate_limiter: rate_limiter.clone(),
            acl: recursion_acl.clone(),
            connection_budget: stream_connection_budget.clone(),
            per_source_budget: stream_per_source_budget.clone(),
            telemetry: telemetry.clone(),
        };
        let doh_max_connections = cfg.limits.doh_max_connections;
        let listener_shutdown = shutdown_rx.clone();
        component_health.mark_ready(listener_id);
        services.spawn(async move {
            let result = listener::doh::serve_listener_with_max_connections(
                sock,
                acceptor,
                doh_path,
                ctx,
                listener_shutdown,
                doh_max_connections,
            )
            .await;
            ServiceExit {
                name: format!("doh:{addr}"),
                listener_id: Some(listener_id),
                essential: true,
                result,
            }
        });
        info!(%addr, "DNS-over-HTTPS listener started");
    }

    for (addr, listener_id, sock, doq_config) in bound_doq {
        let ctx = listener::StreamContext {
            cache: cache.clone(),
            resolver: resolver.clone(),
            auth: auth_engine.clone(),
            rpz: rpz_engine.clone(),
            rate_limiter: rate_limiter.clone(),
            acl: recursion_acl.clone(),
            connection_budget: stream_connection_budget.clone(),
            per_source_budget: stream_per_source_budget.clone(),
            telemetry: telemetry.clone(),
        };
        let doq_max_connections = cfg.limits.doq_max_connections;
        let listener_shutdown = shutdown_rx.clone();
        component_health.mark_ready(listener_id);
        services.spawn(async move {
            let result = listener::doq::serve_listener_with_max_connections(
                sock,
                doq_config,
                ctx,
                listener_shutdown,
                doq_max_connections,
            )
            .await;
            ServiceExit {
                name: format!("doq:{addr}"),
                listener_id: Some(listener_id),
                essential: true,
                result,
            }
        });
        info!(%addr, "DNS-over-QUIC listener started");
    }

    #[cfg(feature = "postgres")]
    if let Some((listener, principals, oidc, pool, db_sync_health, address)) = bound_api {
        let api_forward_zones = forward_zones.clone();
        let runtime_cache = cache.clone();
        let api_auth = auth_engine.clone();
        let api_resolver = if recursion_acl.is_configured() {
            resolver.clone()
        } else {
            None
        };
        let api_rpz = rpz_engine.clone();
        let api_shutdown = shutdown_rx.clone();
        let health_warnings = health_warnings.clone();
        let api_component_health = component_health.clone();
        let api_identity = runtime_identity.clone();
        let api_telemetry = telemetry.clone();
        let api_capabilities = capabilities.clone();
        let api_rate_limiter = rate_limiter.clone();
        let api_settings_snapshot = crate::api::settings::SettingsSnapshot {
            server_mode: match cfg.server.mode {
                ServerMode::Resolver => "resolver",
                ServerMode::Authoritative => "authoritative",
                ServerMode::Both => "both",
            }
            .to_string(),
            cache_max_entries: cfg.cache.max_entries,
            cache_max_estimated_bytes: cfg.cache.max_bytes,
            cache_max_ttl: cfg.cache.max_ttl,
            cache_negative_ttl: cfg.cache.negative_ttl,
            cache_stale_max_ttl: cfg.cache.stale_max_ttl,
            security_rate_limit: cfg.security.rate_limit,
            security_rate_limit_ipv6_prefix_len: cfg.security.rate_limit_ipv6_prefix_len,
            database_source_is_env: cfg
                .authoritative
                .database
                .as_ref()
                .is_some_and(|db| db.connection.starts_with("env:")),
            api_token_source_is_env: true,
        };
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        services.spawn(async move {
            match crate::api::jobs::reconcile_interrupted_jobs(&pool).await {
                Ok(0) => {}
                Ok(count) => {
                    tracing::warn!(count, "reconciled interrupted async jobs after restart");
                }
                Err(err) => {
                    tracing::error!(error = %err, "failed to reconcile interrupted async jobs on startup");
                }
            }
            let result = crate::api::serve(
                listener,
                principals,
                oidc,
                pool,
                runtime_cache,
                api_auth,
                api_resolver,
                api_rpz,
                health_warnings,
                api_component_health,
                db_sync_health,
                api_identity,
                api_telemetry,
                api_capabilities,
                api_rate_limiter,
                api_settings_snapshot,
                api_forward_zones,
                api_shutdown,
                Some(started_tx),
            )
            .await;
            ServiceExit {
                name: format!("api:{address}"),
                listener_id: None,
                essential: true,
                result,
            }
        });
        if started_rx.await.is_ok() {
            info!(%address, "DNS management API started");
        }
    }

    {
        let socket_path = cfg.control.socket.clone();
        let listener_shutdown = shutdown_rx.clone();
        services.spawn(async move {
            let result = control
                .serve_listener(bound_control, &socket_path, listener_shutdown)
                .await;
            ServiceExit {
                name: "control-socket".into(),
                listener_id: None,
                essential: false,
                result,
            }
        });
        info!(path = %cfg.control.socket.display(), "Control socket started");
    }

    // SIGHUP handler: hot-reload RPZ, DoT TLS certificates, and file-backed zones.
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let reload_for_sighup = reload_coordinator.clone();
        if let Ok(mut hup) = signal(SignalKind::hangup()) {
            handles.push(tokio::spawn(async move {
                while hup.recv().await.is_some() {
                    let report = reload_for_sighup.reload_all();
                    for item in &report.components {
                        if item.ok {
                            info!(
                                component = item.component,
                                count = item.count,
                                "SIGHUP: component reloaded"
                            );
                        } else {
                            tracing::error!(
                                component = item.component,
                                error = item.error.as_deref().unwrap_or("unknown error"),
                                "SIGHUP: component reload failed; keeping last-known-good state"
                            );
                        }
                    }
                }
            }));
        }
    }

    if let Some((addr, sock)) = bound_metrics {
        let cache = cache.clone();
        let metrics_telemetry = telemetry.clone();
        let metrics_identity = runtime_identity.clone();
        let metrics_rpz = Some(rpz_engine_arc.clone());
        let listener_shutdown = shutdown_rx.clone();
        services.spawn(async move {
            let result = crate::metrics::serve_listener(
                sock,
                cache,
                metrics_telemetry,
                metrics_identity,
                metrics_rpz,
                listener_shutdown,
            )
            .await;
            ServiceExit {
                name: format!("metrics:{addr}"),
                listener_id: None,
                essential: false,
                result,
            }
        });
        info!(%addr, "Prometheus metrics endpoint started");
    }

    info!("rDNS ready");

    let supervision_result = crate::runtime::supervise_services(
        services,
        &component_health,
        &shutdown_tx,
        API_SHUTDOWN_TIMEOUT,
        shutdown_signal(),
    )
    .await;

    info!("Shutting down");
    crate::security::privilege::remove_pidfile(&cfg.server.pidfile);

    // Housekeeping tasks without a cooperative shutdown path stop here.
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }

    supervision_result
}

/// After a start from the catalog snapshot: reach PostgreSQL, verify its
/// schema, apply its forward zones and reconcile the catalog with it, then
/// follow it as a normal start does. Until then writes stay refused.
#[cfg(feature = "postgres")]
async fn recover_from_snapshot(
    backend: std::sync::Arc<crate::auth::database::DatabaseBackend>,
    forward_zones: crate::api::forward_zones::ForwardZoneControl,
) {
    const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);
    let pool = backend.pool();
    let mut delay = Duration::from_secs(1);
    loop {
        let attempt = async {
            backend.verify_migrations().await?;
            forward_zones.sync(&pool).await?;
            backend.load_all_zones().await
        }
        .await;
        match attempt {
            Ok(zones) => {
                backend.sync_health().set_database_verified();
                info!(
                    zones,
                    "PostgreSQL is reachable and verified; the catalog follows the database again"
                );
                break;
            }
            Err(error) => {
                if crate::auth::catalog_snapshot::is_unreachable(&error) {
                    tracing::warn!(error = %error, retry_in_secs = delay.as_secs(), "PostgreSQL is still unreachable; serving the catalog snapshot");
                } else {
                    tracing::error!(error = %error, retry_in_secs = delay.as_secs(), "PostgreSQL is reachable but cannot be used yet; serving the catalog snapshot and refusing writes");
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
        }
    }
    let listener_backend = backend.clone();
    tokio::join!(forward_zones.poll(pool), async move {
        if let Err(error) = listener_backend.listen_for_changes().await {
            tracing::error!(error = %error, "PostgreSQL zone listener stopped");
        }
    });
}

async fn shutdown_signal() {
    let ctrl_c = signal::ctrl_c();
    #[cfg(unix)]
    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler");

    #[cfg(unix)]
    tokio::select! {
        _ = ctrl_c => {},
        _ = sigterm.recv() => {},
    }

    #[cfg(not(unix))]
    ctrl_c.await.ok();
}

#[cfg(test)]
mod shutdown_tests {
    use crate::runtime::{ComponentHealth, ServiceExit, supervise_services};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::sync::watch;
    use tokio::task::JoinSet;

    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn service_that_exceeds_shutdown_deadline_is_aborted_and_joined() {
        let dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = dropped.clone();
        let health = ComponentHealth::new();
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let mut services = JoinSet::new();
        services.spawn(async move {
            let _signal = DropSignal(task_dropped);
            std::future::pending::<()>().await;
            ServiceExit {
                name: "stuck".into(),
                listener_id: None,
                essential: true,
                result: Ok(()),
            }
        });

        supervise_services(
            services,
            &health,
            &shutdown_tx,
            Duration::from_millis(10),
            std::future::ready(()),
        )
        .await
        .expect("signal shutdown should complete after aborting stuck services");
        assert!(
            dropped.load(Ordering::SeqCst),
            "aborted task must be joined"
        );
    }

    #[tokio::test]
    async fn shutdown_aborts_in_flight_reload_preserving_last_known_good_catalog() {
        use crate::auth::catalog::ZoneCatalog;
        use crate::auth::zone_parser::parse_zone_str;
        use crate::protocol::name::DnsName;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::RecordType;
        use std::net::Ipv4Addr;

        let origin = DnsName::from_str("example.test.").unwrap();
        let good_zone = parse_zone_str(
            "$ORIGIN example.test.\n@ 3600 IN SOA ns1.example.test. hostmaster.example.test. 1 3600 900 604800 300\n@ 3600 IN NS ns1.example.test.\nwww 300 IN A 192.0.2.10\n",
            &origin,
        )
        .expect("parse good zone");
        let catalog = Arc::new(ZoneCatalog::new());
        catalog.insert(good_zone);

        let dropped = Arc::new(AtomicBool::new(false));
        let reload_dropped = dropped.clone();
        let reload_catalog = catalog.clone();
        let reload_origin = origin.clone();
        let health = ComponentHealth::new();
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let mut services = JoinSet::new();

        // Simulate a catalog reload task stalled mid-fetch before atomic swap when SIGTERM arrives.
        services.spawn(async move {
            let _signal = DropSignal(reload_dropped);
            let candidate = parse_zone_str(
                "$ORIGIN example.test.\n@ 3600 IN SOA ns1.example.test. hostmaster.example.test. 2 3600 900 604800 300\n@ 3600 IN NS ns1.example.test.\nwww 300 IN A 192.0.2.20\n",
                &reload_origin,
            )
            .expect("parse candidate zone");
            std::future::pending::<()>().await;
            reload_catalog.insert(candidate);
            ServiceExit {
                name: "catalog-reload".into(),
                listener_id: None,
                essential: false,
                result: Ok(()),
            }
        });

        supervise_services(
            services,
            &health,
            &shutdown_tx,
            Duration::from_millis(15),
            std::future::ready(()),
        )
        .await
        .expect("shutdown should abort stalled reload cleanly");

        assert!(
            dropped.load(Ordering::SeqCst),
            "in-flight reload task must be dropped on shutdown"
        );
        let qname = DnsName::from_str("www.example.test.").unwrap();
        let zone = catalog
            .find_zone(&qname)
            .expect("last-known-good zone must remain present after aborted reload");
        let rrset = zone
            .lookup(&qname, RecordType::A)
            .expect("last-known-good A record must remain intact");
        assert_eq!(rrset.records.len(), 1);
        assert_eq!(
            rrset.records[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 10))
        );
    }
}

/// Parse a canonical RFC 6052 prefix, defaulting a bare address to /96.
fn parse_dns64_prefix(s: &str) -> Option<Dns64Prefix> {
    Dns64Prefix::parse(s)
}

fn parse_dns64_exclusions(values: &[String]) -> Option<Vec<Dns64ExclusionPrefix>> {
    values
        .iter()
        .map(|value| Dns64ExclusionPrefix::parse(value))
        .collect()
}

/// `None` when a range is not valid or is there twice.
fn parse_dns64_ranges(values: &[crate::config::Dns64RangeConfig]) -> Option<Vec<Dns64Range>> {
    let ranges = values
        .iter()
        .map(|value| Dns64Range::parse(&value.ipv4, &value.prefix))
        .collect::<Option<Vec<_>>>()?;
    let repeated = ranges.iter().enumerate().any(|(index, range)| {
        ranges[..index]
            .iter()
            .any(|other| other.same_network(range))
    });
    (!repeated).then_some(ranges)
}

/// Build the runtime EDNS configuration from pure config values.
pub(crate) fn build_edns_runtime(
    cfg: &crate::config::EdnsConfig,
) -> anyhow::Result<crate::protocol::edns::EdnsRuntime> {
    cfg.validate()?;
    let resolve_secret = |configured: Option<&str>,
                          env_fallback: &str,
                          field: &str|
     -> anyhow::Result<Option<[u8; 16]>> {
        let raw = match configured {
            Some(val) if val.starts_with("env:") => {
                let var = &val[4..];
                Some(std::env::var(var).map_err(|_| {
                    anyhow::anyhow!("{field} references unset environment variable '{var}'")
                })?)
            }
            Some(val) => Some(val.to_string()),
            None => std::env::var(env_fallback)
                .ok()
                .filter(|v| !v.trim().is_empty()),
        };
        match raw {
            Some(hex) => crate::protocol::cookie::CookieEngine::parse_hex_secret(&hex)
                .map(Some)
                .map_err(|e| anyhow::anyhow!("{field}: {e}")),
            None => Ok(None),
        }
    };

    let primary = resolve_secret(
        cfg.cookie_secret.as_deref(),
        "RDNS_COOKIE_SECRET",
        "edns.cookie_secret",
    )?;
    let previous = resolve_secret(
        cfg.cookie_previous_secret.as_deref(),
        "RDNS_COOKIE_PREVIOUS_SECRET",
        "edns.cookie_previous_secret",
    )?;
    let cookie_engine = match primary {
        Some(secret) => crate::protocol::cookie::CookieEngine::new(secret, previous),
        None => crate::protocol::cookie::CookieEngine::random_after(previous),
    };

    let mut rt = crate::protocol::edns::EdnsRuntime::from_config(cfg.udp_payload_size);
    rt.cookies_enabled = cfg.cookies_enabled;
    rt.cookies_require_valid = cfg.cookies_require_valid;
    rt.cookie_engine = cookie_engine;
    rt.nsid = cfg.nsid.as_ref().map(|s| s.as_bytes().to_vec());
    rt.tcp_keepalive_enabled = cfg.tcp_keepalive_enabled;
    rt.extended_dns_errors = cfg.extended_dns_errors;
    rt.ecs_enabled = cfg.ecs_enabled;
    rt.ecs_ipv4_prefix_len = cfg.ecs_ipv4_prefix_len;
    rt.ecs_ipv6_prefix_len = cfg.ecs_ipv6_prefix_len;
    Ok(rt)
}

/// Build the online authoritative DNSSEC signer from pure config values.
fn build_dnssec_signer(
    cfg: &crate::config::AuthoritativeDnssecConfig,
) -> anyhow::Result<Option<std::sync::Arc<crate::auth::signer::OnlineDnssecSigner>>> {
    cfg.validate()?;
    if !cfg.enabled {
        return Ok(None);
    }
    let algorithm =
        crate::auth::signer::SigningAlgorithm::parse(&cfg.algorithm).expect("validated algorithm");
    let denial = match cfg.denial.trim().to_ascii_lowercase().as_str() {
        "nsec" => crate::auth::signer::DenialMode::Nsec,
        _ => {
            if cfg.nsec3_iterations > 0 {
                tracing::warn!(
                    nsec3_iterations = cfg.nsec3_iterations,
                    "RFC 9276 section 3.1 requires 0 additional NSEC3 iterations; validating resolvers may treat the signed zones as unsigned or fail"
                );
            }
            crate::auth::signer::DenialMode::Nsec3 {
                salt: crate::config::decode_hex_salt(&cfg.nsec3_salt_hex)?,
                iterations: cfg.nsec3_iterations,
                opt_out: cfg.nsec3_opt_out,
            }
        }
    };
    let mut zones = std::collections::HashSet::with_capacity(cfg.zones.len());
    for z in &cfg.zones {
        let origin = crate::protocol::name::DnsName::from_str(z)?;
        zones.insert(origin.to_dotted().to_ascii_lowercase());
    }
    let signer =
        crate::auth::signer::OnlineDnssecSigner::new(crate::auth::signer::SigningPolicy {
            key_directory: cfg.key_directory.clone(),
            algorithm,
            denial,
            signature_validity_secs: cfg.signature_validity_secs,
            inception_offset_secs: cfg.inception_offset_secs,
            resign_before_expiry_secs: cfg.resign_before_expiry_secs,
            dnskey_ttl: cfg.dnskey_ttl,
            publish_cds: cfg.publish_cds,
            rollover: crate::auth::rollover::RolloverTiming {
                propagation_secs: cfg.propagation_delay_secs,
                parent_ds_ttl: cfg.parent_ds_ttl,
                parent_propagation_secs: cfg.parent_propagation_delay_secs,
            },
            zones,
        })?;
    Ok(Some(std::sync::Arc::new(signer)))
}

#[cfg(test)]
mod dns64_config_tests {
    use super::{Dns64Prefix, parse_dns64_exclusions, parse_dns64_prefix};

    #[test]
    fn parses_valid_prefixes_and_rejects_others() {
        assert_eq!(
            parse_dns64_prefix("64:ff9b::/96"),
            Dns64Prefix::parse("64:ff9b::/96")
        );
        assert_eq!(
            parse_dns64_prefix("2001:db8:2::"),
            Dns64Prefix::parse("2001:db8:2::/96")
        );
        for prefix_len in [32, 40, 48, 56, 64, 96] {
            assert!(parse_dns64_prefix(&format!("2001:db8::/{prefix_len}")).is_some());
        }
        assert_eq!(parse_dns64_prefix("64:ff9b::/72"), None);
        assert_eq!(parse_dns64_prefix("2001:db8::1/96"), None);
        assert_eq!(parse_dns64_prefix("not-an-ip"), None);
        assert_eq!(parse_dns64_prefix("10.0.0.1/96"), None);
    }

    #[test]
    fn parses_dns64_ranges_from_the_configuration() {
        let ranges = |toml: &str| {
            let config = toml::from_str::<crate::config::Config>(&format!(
                "[server]\nmode = \"resolver\"\n{toml}"
            ))
            .unwrap();
            super::parse_dns64_ranges(&config.resolver.dns64_ranges).map(|ranges| ranges.len())
        };
        assert_eq!(ranges(""), Some(0));
        let ten = "[[resolver.dns64_ranges]]\nipv4 = \"10.0.0.0/8\"\nprefix = \"2001:db8::/96\"\n";
        let lan = "[[resolver.dns64_ranges]]\nipv4 = \"10.1.0.0/16\"\nprefix = \"none\"\n";
        assert_eq!(ranges(&format!("{ten}{lan}")), Some(2));
        assert_eq!(
            ranges(&format!("{ten}{lan}{ten}")),
            None,
            "a range is there twice"
        );
        assert_eq!(ranges(&ten.replace("/96", "/72")), None);
    }

    #[test]
    fn parses_canonical_dns64_exclusion_ranges() {
        assert_eq!(parse_dns64_exclusions(&[]), Some(Vec::new()));
        assert!(
            parse_dns64_exclusions(&[
                "2001:db8:abcd::/48".to_string(),
                "fd00::/8".to_string(),
                "2001:db8::1/128".to_string(),
            ])
            .is_some()
        );
        assert_eq!(
            parse_dns64_exclusions(&["2001:db8::1/64".to_string()]),
            None,
            "host bits must be zero in canonical CIDR configuration"
        );
        assert_eq!(
            parse_dns64_exclusions(&["2001:db8::/129".to_string()]),
            None
        );
        assert_eq!(parse_dns64_exclusions(&["192.0.2.0/24".to_string()]), None);
    }
}
