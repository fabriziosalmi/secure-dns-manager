use super::StreamContext;
use super::stream_context::ActiveStreamGuard;
use crate::telemetry::{QueryPath, RcodeClass, StreamRejectScope, StreamTransport, Transport};
use arc_swap::ArcSwap;
use rustls::ServerConfig;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

/// Maximum concurrent DoT connections.
const MAX_DOT_CONNECTIONS: usize = 256;

/// Timeout for TLS handshake completion.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Idle timeout for DoT connections waiting for the next query.
const DOT_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for reading a single DNS query payload.
const DOT_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for writing a response back to the client.
const DOT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for overall query resolution.
const DOT_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Load TLS certificate and key, returning a configured TlsAcceptor.
pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| anyhow::anyhow!("Failed to read cert {}: {}", cert_path.display(), e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("Failed to parse cert {}: {}", cert_path.display(), e))?;

    if certs.is_empty() {
        anyhow::bail!("No certificates found in {}", cert_path.display());
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| anyhow::anyhow!("Failed to read key {}: {}", key_path.display(), e))?;

    // Both ring and aws-lc may be enabled transitively. Select the provider
    // explicitly instead of relying on a process-global default (which can
    // panic when more than one provider is compiled in).
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Lock-free hot-reloadable TLS acceptor for DNS-over-TLS listeners.
///
/// Cheap to clone (`Arc` internally). New accepted connections load the current
/// `Arc<TlsAcceptor>` via `ArcSwap`; established connections finish cleanly on
/// the previous acceptor. A failed reload leaves the last-known-good acceptor
/// untouched.
#[derive(Clone)]
pub struct ReloadableTlsAcceptor {
    inner: Arc<ReloadableTlsAcceptorInner>,
}

struct ReloadableTlsAcceptorInner {
    current: ArcSwap<TlsAcceptor>,
    paths: Option<(PathBuf, PathBuf)>,
}

impl ReloadableTlsAcceptor {
    pub fn from_files(cert_path: PathBuf, key_path: PathBuf) -> anyhow::Result<Self> {
        let acceptor = build_tls_acceptor(&cert_path, &key_path)?;
        Ok(Self {
            inner: Arc::new(ReloadableTlsAcceptorInner {
                current: ArcSwap::from_pointee(acceptor),
                paths: Some((cert_path, key_path)),
            }),
        })
    }

    pub fn from_static(acceptor: TlsAcceptor) -> Self {
        Self {
            inner: Arc::new(ReloadableTlsAcceptorInner {
                current: ArcSwap::from_pointee(acceptor),
                paths: None,
            }),
        }
    }

    #[inline]
    pub fn current(&self) -> Arc<TlsAcceptor> {
        self.inner.current.load_full()
    }

    /// Re-read and validate cert/key from disk, swapping atomically on success.
    pub fn reload(&self) -> anyhow::Result<()> {
        let Some((cert_path, key_path)) = &self.inner.paths else {
            anyhow::bail!("TLS acceptor has no backing certificate files");
        };
        let next = build_tls_acceptor(cert_path, key_path)?;
        self.inner.current.store(Arc::new(next));
        tracing::info!(
            cert = %cert_path.display(),
            "DNS-over-TLS certificate reloaded"
        );
        Ok(())
    }
}

impl From<TlsAcceptor> for ReloadableTlsAcceptor {
    fn from(acceptor: TlsAcceptor) -> Self {
        Self::from_static(acceptor)
    }
}

/// Bind the DNS-over-TLS listening socket.
///
/// Mirrors `tcp::bind`: enables `SO_REUSEADDR` and sets `IPV6_V6ONLY` on IPv6
/// sockets so configured IPv4 and IPv6 wildcard listeners can coexist on Linux.
pub fn bind(addr: SocketAddr) -> anyhow::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(MAX_DOT_CONNECTIONS as i32)?;
    Ok(socket.into())
}

/// Serve DNS over TLS on a listener from [`bind`].
pub async fn serve_listener(
    listener: std::net::TcpListener,
    acceptor: impl Into<ReloadableTlsAcceptor>,
    ctx: StreamContext,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let acceptor = acceptor.into();
    let addr = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    let semaphore = Arc::new(Semaphore::new(MAX_DOT_CONNECTIONS));
    let ctx = Arc::new(ctx);
    let mut connections = JoinSet::new();
    tracing::info!(%addr, max_connections = MAX_DOT_CONNECTIONS, "DNS-over-TLS listener bound");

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
            accepted = listener.accept() => accepted,
        };
        let (stream, src) = match accepted {
            Ok(pair) => pair,
            Err(e) if super::is_resource_exhaustion(&e) => {
                tracing::warn!(%addr, error = %e, "DoT accept() failed: resource exhaustion (EMFILE/ENFILE); backing off");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(e) if super::is_transient_accept_error(&e) => {
                // Peer aborted before accept(); kernel discards the queued
                // sockaddr, so source IP is unrecoverable here. Use tcpdump
                // on the listening interface if you need to identify the client.
                tracing::debug!(%addr, error = %e, "DoT accept() aborted before peer address available (peer RST mid-handshake)");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        tracing::debug!(%src, "DoT connection accepted");
        super::configure_dns_tcp_stream(&stream);
        if !ctx.rate_limiter.check(src.ip()) {
            ctx.telemetry.record_query_path(QueryPath::RateLimited);
            drop(stream);
            continue;
        }

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Dot, StreamRejectScope::Listener);
                tracing::debug!(%src, "DoT connection rejected: at capacity");
                drop(stream);
                continue;
            }
        };
        let process_permit = match ctx.connection_budget.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Dot, StreamRejectScope::Process);
                tracing::debug!(%src, "DoT connection rejected: process-wide capacity reached");
                drop(stream);
                continue;
            }
        };
        let Some(per_source_permit) = ctx.per_source_budget.try_acquire(src.ip()) else {
            ctx.telemetry
                .record_stream_rejection(StreamTransport::Dot, StreamRejectScope::PerSource);
            tracing::debug!(%src, "DoT connection rejected: per-source capacity reached");
            drop(stream);
            continue;
        };

        let acceptor = acceptor.current();
        let ctx = ctx.clone();
        let recursion_allowed = ctx.acl.is_allowed(src.ip());

        connections.spawn(async move {
            let _permits = (permit, process_permit, per_source_permit); // held until task completes
            let _active = ActiveStreamGuard::new(ctx.telemetry.clone(), StreamTransport::Dot);

            // Timeout the TLS handshake
            let tls_stream =
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(%src, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%src, "TLS handshake timed out");
                        return;
                    }
                };

            if let Err(e) = handle_tls_connection(tls_stream, &ctx, recursion_allowed, src).await {
                tracing::debug!(%src, error = %e, "DoT connection error");
            }
        });
    }

    // Stop accepting new TLS connections, then drain handshakes and
    // established clients under the server coordinator's shared deadline.
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn handle_tls_connection(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    ctx: &StreamContext,
    recursion_allowed: bool,
    src: SocketAddr,
) -> anyhow::Result<()> {
    loop {
        // Per-query rate limit check
        if !ctx.rate_limiter.check(src.ip()) {
            ctx.telemetry.record_query_path(QueryPath::RateLimited);
            // Rate limited — close connection
            return Ok(());
        }

        let Some(buf) =
            super::read_dns_stream_frame(&mut stream, DOT_IDLE_TIMEOUT, DOT_READ_TIMEOUT, "DoT")
                .await?
        else {
            return Ok(());
        };

        // A response (QR=1) is never answered. Skip the frame and keep the
        // connection for the queries that follow it.
        if super::is_dns_response(&buf) {
            continue;
        }

        let started = Instant::now();
        let mut response = match tokio::time::timeout(
            super::effective_query_timeout(DOT_QUERY_TIMEOUT),
            super::handle_query_observed(
                &buf,
                &ctx.cache,
                &ctx.resolver,
                &ctx.auth,
                &ctx.rpz,
                recursion_allowed,
                Some(&ctx.telemetry),
            ),
        )
        .await
        {
            Ok(resp) => resp,
            Err(_) => {
                tracing::debug!("DoT query resolution timed out");
                continue; // Skip this query, wait for next
            }
        };

        // Empty response = RPZ Drop — close connection silently
        if response.is_empty() {
            return Ok(());
        }

        super::limit_dns_stream_response(&mut response)?;
        super::write_dns_stream_frame(&mut stream, &response, DOT_WRITE_TIMEOUT, "DoT").await?;

        ctx.telemetry.record_query_response(
            Transport::Dot,
            RcodeClass::from_wire_response(&response),
            started.elapsed(),
        );
        super::log_query(src, &buf, &response, "tls");
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::MAX_DOT_CONNECTIONS;
    use crate::cache::CacheStore;
    use crate::listener::StreamContext;
    use crate::rpz::RpzEngine;
    use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};
    use rustls::ServerConfig;
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio::sync::watch;
    use tokio_rustls::TlsAcceptor;

    #[derive(Debug)]
    struct NoCertificates;

    impl ResolvesServerCert for NoCertificates {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    #[tokio::test]
    async fn shutdown_drains_tls_handshake_task() {
        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();

        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCertificates));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, acceptor, ctx, shutdown_rx));
        let client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("listener should bind");

        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !server.is_finished(),
            "TLS handshake task should be draining"
        );

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should finish after handshake peer closes")
            .expect("listener task should join")
            .expect("listener should shut down cleanly");

        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn dot_listener_rejects_connection_257_while_256_handshakes_are_held() {
        use tokio::io::AsyncReadExt;

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();

        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCertificates));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, acceptor, ctx, shutdown_rx));

        let mut peers = Vec::with_capacity(MAX_DOT_CONNECTIONS);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        peers.push(stream);
                        if peers.len() == MAX_DOT_CONNECTIONS {
                            break;
                        }
                    }
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("all 256 TCP peers should connect");
        // Connections intentionally send no ClientHello, so each server task
        // remains in its bounded handshake phase and retains one DoT permit.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut overflow = TcpStream::connect(addr)
            .await
            .expect("overflow peer connects");
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), overflow.read(&mut byte))
            .await
            .expect("over-capacity peer must be closed promptly")
            .expect("reading the rejected peer should succeed");
        assert_eq!(
            read, 0,
            "257th accepted peer must be closed without TLS data"
        );

        drop(overflow);
        drop(peers);
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server should drain after the held peers close")
            .expect("server task should join")
            .expect("DoT listener should stop cleanly");
    }

    #[test]
    fn dot_bind_sets_ipv6_only_on_v6_sockets() {
        use std::net::Ipv6Addr;

        let addr = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0);
        let Ok(listener) = super::bind(addr) else {
            // Skip if IPv6 loopback is disabled on the host.
            return;
        };
        let sock = socket2::SockRef::from(&listener);
        assert!(
            sock.only_v6().expect("IPV6_V6ONLY must be queryable"),
            "DoT IPv6 listener must set IPV6_V6ONLY so IPv4 and IPv6 listeners coexist"
        );
    }

    #[test]
    fn reloadable_tls_acceptor_keeps_last_good_on_invalid_reload() {
        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCertificates));
        let static_acceptor =
            super::ReloadableTlsAcceptor::from_static(TlsAcceptor::from(Arc::new(config)));
        let before = static_acceptor.current();
        assert!(static_acceptor.reload().is_err());
        let after = static_acceptor.current();
        assert!(Arc::ptr_eq(&before, &after));
    }
}
