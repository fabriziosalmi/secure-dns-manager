use super::StreamContext;
use super::stream_context::ActiveStreamGuard;
use crate::config::TlsSniCertConfig;
use crate::telemetry::{
    DotHandshakeOutcome, QueryPath, StreamRejectScope, StreamTransport, Transport,
};
use arc_swap::ArcSwap;
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
pub(super) const DOT_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

static PROFILE: super::stream::StreamProfile = super::stream::StreamProfile {
    name: "DoT",
    log_name: "tls",
    transport: Transport::Dot,
    idle_timeout: DOT_IDLE_TIMEOUT,
    read_timeout: DOT_READ_TIMEOUT,
    write_timeout: DOT_WRITE_TIMEOUT,
    query_timeout: DOT_QUERY_TIMEOUT,
};

/// Parse a single DER TLV element, returning `(tag, value_slice, rest)`.
fn der_read_tlv(input: &[u8]) -> anyhow::Result<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("truncated DER element"))?;
    let (&first_len, rest) = rest
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("truncated DER length"))?;
    let (len, rest) = if first_len & 0x80 == 0 {
        (usize::from(first_len), rest)
    } else {
        let num_bytes = usize::from(first_len & 0x7F);
        if num_bytes == 0 || num_bytes > 4 || rest.len() < num_bytes {
            anyhow::bail!("invalid DER length encoding");
        }
        let mut len = 0usize;
        for &b in &rest[..num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[num_bytes..])
    };
    if rest.len() < len {
        anyhow::bail!("DER value length exceeds buffer");
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// Convert a proleptic Gregorian UTC timestamp to seconds since 1970-01-01T00:00:00Z
/// using Howard Hinnant's civil-from-days algorithm.
fn civil_to_unix_secs(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> anyhow::Result<u64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        anyhow::bail!("out-of-range X.509 timestamp component");
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    let total = days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec);
    u64::try_from(total).map_err(|_| anyhow::anyhow!("X.509 timestamp predates Unix epoch"))
}

fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> anyhow::Result<u64> {
    if !bytes.is_ascii() {
        anyhow::bail!("non-ASCII X.509 validity timestamp");
    }
    let s = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("non-ASCII X.509 validity timestamp"))?;
    let (year, rest) = match tag {
        // UTCTime (RFC 5280 §4.1.2.5.1): YYMMDDHHMMSSZ
        0x17 => {
            if s.len() != 13 || !s.ends_with('Z') {
                anyhow::bail!("invalid UTCTime format '{s}'");
            }
            let yy: i64 = s[0..2].parse()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        // GeneralizedTime (RFC 5280 §4.1.2.5.2): YYYYMMDDHHMMSSZ
        0x18 => {
            if s.len() != 15 || !s.ends_with('Z') {
                anyhow::bail!("invalid GeneralizedTime format '{s}'");
            }
            let year: i64 = s[0..4].parse()?;
            (year, &s[4..14])
        }
        other => anyhow::bail!("unexpected X.509 time tag 0x{other:02x}"),
    };
    let month: u32 = rest[0..2].parse()?;
    let day: u32 = rest[2..4].parse()?;
    let hour: u32 = rest[4..6].parse()?;
    let min: u32 = rest[6..8].parse()?;
    let sec: u32 = rest[8..10].parse()?;
    civil_to_unix_secs(year, month, day, hour, min, sec)
}

/// Extract `(not_before_unix, not_after_unix)` from a DER-encoded X.509 certificate.
pub(crate) fn extract_cert_validity_unix(cert_der: &[u8]) -> anyhow::Result<(u64, u64)> {
    let (tag, cert_seq, _) = der_read_tlv(cert_der)?;
    if tag != 0x30 {
        anyhow::bail!("X.509 certificate must start with SEQUENCE");
    }
    let (tbs_tag, mut tbs, _) = der_read_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        anyhow::bail!("X.509 TBSCertificate must be a SEQUENCE");
    }
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = der_read_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber, signature AlgorithmIdentifier, issuer Name
    for _ in 0..3 {
        let (_, _, rest) = der_read_tlv(tbs)?;
        tbs = rest;
    }
    // validity SEQUENCE { notBefore, notAfter }
    let (val_tag, validity, _) = der_read_tlv(tbs)?;
    if val_tag != 0x30 {
        anyhow::bail!("X.509 Validity must be a SEQUENCE");
    }
    let (nb_tag, nb_bytes, rest) = der_read_tlv(validity)?;
    let (na_tag, na_bytes, _) = der_read_tlv(rest)?;
    let not_before = parse_asn1_time_unix(nb_tag, nb_bytes)?;
    let not_after = parse_asn1_time_unix(na_tag, na_bytes)?;
    if not_after < not_before {
        anyhow::bail!("X.509 certificate notAfter precedes notBefore");
    }
    Ok((not_before, not_after))
}

/// Multi-host SNI certificate resolver supporting exact DNS hostnames,
/// single-label wildcards (`*.example.com`, RFC 6125), and a default fallback
/// certificate when SNI is absent or unmatched.
#[derive(Debug)]
struct MultiCertSniResolver {
    default_cert: Arc<CertifiedKey>,
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: HashMap<String, Arc<CertifiedKey>>,
}

impl ResolvesServerCert for MultiCertSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(raw_name) = client_hello.server_name() {
            let name = raw_name.trim_end_matches('.').to_ascii_lowercase();
            if let Some(cert) = self.exact.get(&name) {
                return Some(Arc::clone(cert));
            }
            if let Some((_, suffix)) = name.split_once('.')
                && suffix.contains('.')
                && let Some(cert) = self.wildcards.get(suffix)
            {
                return Some(Arc::clone(cert));
            }
        }
        Some(Arc::clone(&self.default_cert))
    }
}

fn load_certified_key_with_metadata(
    cert_path: &Path,
    key_path: &Path,
    provider: &rustls::crypto::CryptoProvider,
) -> anyhow::Result<(Arc<CertifiedKey>, u64)> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| anyhow::anyhow!("Failed to read cert {}: {}", cert_path.display(), e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("Failed to parse cert {}: {}", cert_path.display(), e))?;

    if certs.is_empty() {
        anyhow::bail!("No certificates found in {}", cert_path.display());
    }

    let (not_before, not_after) = extract_cert_validity_unix(certs[0].as_ref()).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read leaf certificate validity in {}: {e}",
            cert_path.display()
        )
    })?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now_unix > not_after {
        anyhow::bail!(
            "TLS leaf certificate {} is expired (notAfter={not_after}, now={now_unix})",
            cert_path.display()
        );
    }
    if now_unix < not_before {
        anyhow::bail!(
            "TLS leaf certificate {} is not yet valid (notBefore={not_before}, now={now_unix})",
            cert_path.display()
        );
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| anyhow::anyhow!("Failed to read key {}: {}", key_path.display(), e))?;
    let certified_key = CertifiedKey::from_der(certs, key, provider)
        .map_err(|e| anyhow::anyhow!("Failed to load key pair {}: {e}", key_path.display()))?;
    Ok((Arc::new(certified_key), not_after))
}

/// Load TLS default certificate/key plus optional per-SNI certificates, enforce
/// validity bounds on every leaf certificate, and return
/// `(rustls::ServerConfig, earliest_leaf_not_after_unix)`.
pub(crate) fn build_rustls_server_config_with_sni(
    cert_path: &Path,
    key_path: &Path,
    sni_certs: &[TlsSniCertConfig],
    alpn_protocols: &[Vec<u8>],
) -> anyhow::Result<(ServerConfig, u64)> {
    // Both ring and aws-lc may be enabled transitively. Select the provider
    // explicitly instead of relying on a process-global default (which can
    // panic when more than one provider is compiled in).
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (default_cert, mut earliest_not_after) =
        load_certified_key_with_metadata(cert_path, key_path, &provider)?;

    let mut exact = HashMap::new();
    let mut wildcards = HashMap::new();
    for entry in sni_certs {
        let normalized = entry.normalized_server_name()?;
        let (cert_key, not_after) =
            load_certified_key_with_metadata(&entry.cert, &entry.key, &provider)?;
        earliest_not_after = earliest_not_after.min(not_after);
        if let Some(suffix) = normalized.strip_prefix("*.") {
            if wildcards.insert(suffix.to_string(), cert_key).is_some() {
                anyhow::bail!("duplicate SNI certificate for wildcard {:?}", normalized);
            }
        } else if exact.insert(normalized.clone(), cert_key).is_some() {
            anyhow::bail!("duplicate SNI certificate for server_name {:?}", normalized);
        }
    }

    let resolver = MultiCertSniResolver {
        default_cert,
        exact,
        wildcards,
    };
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    // Advertise configured ALPN tokens (RFC 7858 "dot" for DoT, "h2"/"http/1.1" for DoH, "doq" for DoQ).
    config.alpn_protocols = alpn_protocols.to_vec();
    // RFC 7858 §3.4: clients can resume their sessions. Every connection takes
    // two entries with TLS 1.3, so the default of 256 serves few clients.
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);

    Ok((config, earliest_not_after))
}

fn build_tls_acceptor_with_metadata(
    cert_path: &Path,
    key_path: &Path,
    sni_certs: &[TlsSniCertConfig],
    alpn_protocols: &[Vec<u8>],
) -> anyhow::Result<(TlsAcceptor, u64)> {
    let (config, not_after) =
        build_rustls_server_config_with_sni(cert_path, key_path, sni_certs, alpn_protocols)?;
    Ok((TlsAcceptor::from(Arc::new(config)), not_after))
}

/// Load TLS certificate and key, returning a configured TlsAcceptor for DoT.
#[allow(dead_code)]
pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    build_tls_acceptor_with_metadata(cert_path, key_path, &[], &[b"dot".to_vec()])
        .map(|(acceptor, _)| acceptor)
}

/// Lock-free hot-reloadable TLS acceptor for DNS-over-TLS and DNS-over-HTTPS listeners.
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
    sni_certs: Vec<TlsSniCertConfig>,
    alpn_protocols: Vec<Vec<u8>>,
    not_after_unix: AtomicU64,
}

impl ReloadableTlsAcceptor {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_files(cert_path: PathBuf, key_path: PathBuf) -> anyhow::Result<Self> {
        Self::from_files_with_sni(cert_path, key_path, Vec::new(), vec![b"dot".to_vec()])
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_files_with_alpn(
        cert_path: PathBuf,
        key_path: PathBuf,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        Self::from_files_with_sni(cert_path, key_path, Vec::new(), alpn_protocols)
    }

    pub fn from_files_with_sni(
        cert_path: PathBuf,
        key_path: PathBuf,
        sni_certs: Vec<TlsSniCertConfig>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        let (acceptor, not_after) =
            build_tls_acceptor_with_metadata(&cert_path, &key_path, &sni_certs, &alpn_protocols)?;
        Ok(Self {
            inner: Arc::new(ReloadableTlsAcceptorInner {
                current: ArcSwap::from_pointee(acceptor),
                paths: Some((cert_path, key_path)),
                sni_certs,
                alpn_protocols,
                not_after_unix: AtomicU64::new(not_after),
            }),
        })
    }

    pub fn from_static(acceptor: TlsAcceptor) -> Self {
        Self {
            inner: Arc::new(ReloadableTlsAcceptorInner {
                current: ArcSwap::from_pointee(acceptor),
                paths: None,
                sni_certs: Vec::new(),
                alpn_protocols: Vec::new(),
                not_after_unix: AtomicU64::new(0),
            }),
        }
    }

    #[inline]
    pub fn current(&self) -> Arc<TlsAcceptor> {
        self.inner.current.load_full()
    }

    /// Active earliest leaf certificate `notAfter` Unix timestamp (`0` for static test acceptors).
    pub fn cert_not_after_unix(&self) -> u64 {
        self.inner.not_after_unix.load(Ordering::Relaxed)
    }

    /// Re-read and validate default and SNI cert/key pairs from disk, swapping atomically on success.
    pub fn reload(&self) -> anyhow::Result<()> {
        let Some((cert_path, key_path)) = &self.inner.paths else {
            anyhow::bail!("TLS acceptor has no backing certificate files");
        };
        let (next, not_after) = build_tls_acceptor_with_metadata(
            cert_path,
            key_path,
            &self.inner.sni_certs,
            &self.inner.alpn_protocols,
        )?;
        self.inner.current.store(Arc::new(next));
        self.inner
            .not_after_unix
            .store(not_after, Ordering::Relaxed);
        tracing::info!(
            cert = %cert_path.display(),
            sni_count = self.inner.sni_certs.len(),
            not_after_unix = not_after,
            "TLS certificate(s) reloaded"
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
        let peer = super::stream::StreamPeer {
            src,
            recursion_allowed: ctx.acl.is_allowed(src.ip()),
            listener_budget: semaphore.clone(),
            shutdown: shutdown.clone(),
        };

        connections.spawn(async move {
            let _permits = (permit, process_permit, per_source_permit); // held until task completes
            let _active = ActiveStreamGuard::new(ctx.telemetry.clone(), StreamTransport::Dot);

            // Timeout the TLS handshake
            let tls_stream =
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => {
                        ctx.telemetry.record_dot_handshake(DotHandshakeOutcome::Ok);
                        s
                    }
                    Ok(Err(e)) => {
                        ctx.telemetry
                            .record_dot_handshake(DotHandshakeOutcome::Failed);
                        tracing::debug!(%src, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        ctx.telemetry
                            .record_dot_handshake(DotHandshakeOutcome::Timeout);
                        tracing::debug!(%src, "TLS handshake timed out");
                        return;
                    }
                };

            if let Err(e) = super::stream::serve_connection(tls_stream, ctx, peer, &PROFILE).await {
                tracing::debug!(%src, error = %e, "DoT connection error");
            }
        });
    }

    // Stop accepting new TLS connections, then drain handshakes and
    // established clients under the server coordinator's shared deadline.
    while connections.join_next().await.is_some() {}
    Ok(())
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

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(0x00);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn to_pem(label: &str, der: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut pem = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str(&format!("-----END {label}-----\n"));
        pem
    }

    /// Build a real ECDSA P-256 CA + signed X.509v3 leaf certificate (`CA:FALSE`,
    /// DNS SAN, explicit UTCTime validity bounds) in pure Rust via `ring`.
    fn generate_ca_and_leaf_dot_cert(
        dns_san: &str,
        serial: u8,
        not_before_utc: &str,
        not_after_utc: &str,
    ) -> (Vec<u8>, String, String) {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

        let rng = SystemRandom::new();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng)
                .unwrap();
        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
                .unwrap();

        let sig_alg = der_seq(&[der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
        )]);
        let spki_alg = der_seq(&[
            der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]);
        let cn_name = |cn: &str| {
            let atv = der_seq(&[
                der_tlv(0x06, &[0x55, 0x04, 0x03]),
                der_tlv(0x0C, cn.as_bytes()),
            ]);
            der_seq(&[der_tlv(0x31, &atv)])
        };
        let ca_name = cn_name("rdns-test-ca");
        let leaf_name = cn_name(dns_san);

        // 1. Self-signed CA certificate (CA:TRUE, valid 2020..2040).
        let ca_validity = der_seq(&[
            der_tlv(0x17, b"200101000000Z"),
            der_tlv(0x17, b"400101000000Z"),
        ]);
        let ca_spki = der_seq(&[
            spki_alg.clone(),
            der_bit_string(ca_kp.public_key().as_ref()),
        ]);
        let bc_ca = der_seq(&[der_tlv(0x01, &[0xFF])]);
        let ext_bc_ca = der_seq(&[
            der_tlv(0x06, &[0x55, 0x1D, 0x13]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &bc_ca),
        ]);
        let ca_tbs = der_seq(&[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[0x7F]),
            sig_alg.clone(),
            ca_name.clone(),
            ca_validity,
            ca_name.clone(),
            ca_spki,
            der_tlv(0xA3, &der_seq(&[ext_bc_ca])),
        ]);
        let ca_sig = ca_kp.sign(&rng, &ca_tbs).unwrap();
        let ca_der = der_seq(&[ca_tbs, sig_alg.clone(), der_bit_string(ca_sig.as_ref())]);

        // 2. End-entity leaf certificate signed by CA (CA:FALSE + SAN dNSName).
        let leaf_validity = der_seq(&[
            der_tlv(0x17, not_before_utc.as_bytes()),
            der_tlv(0x17, not_after_utc.as_bytes()),
        ]);
        let leaf_spki = der_seq(&[spki_alg, der_bit_string(leaf_kp.public_key().as_ref())]);
        let bc_leaf = der_seq(&[]); // BasicConstraints cA defaults to FALSE
        let ext_bc_leaf = der_seq(&[
            der_tlv(0x06, &[0x55, 0x1D, 0x13]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &bc_leaf),
        ]);
        let san_val = der_seq(&[der_tlv(0x82, dns_san.as_bytes())]);
        let ext_san = der_seq(&[der_tlv(0x06, &[0x55, 0x1D, 0x11]), der_tlv(0x04, &san_val)]);
        let leaf_tbs = der_seq(&[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[serial]),
            sig_alg.clone(),
            ca_name,
            leaf_validity,
            leaf_name,
            leaf_spki,
            der_tlv(0xA3, &der_seq(&[ext_bc_leaf, ext_san])),
        ]);
        let leaf_sig = ca_kp.sign(&rng, &leaf_tbs).unwrap();
        let leaf_der = der_seq(&[leaf_tbs, sig_alg, der_bit_string(leaf_sig.as_ref())]);

        let cert_pem = to_pem("CERTIFICATE", &leaf_der);
        let key_pem = to_pem("PRIVATE KEY", leaf_pkcs8.as_ref());
        (ca_der, cert_pem, key_pem)
    }

    fn write_temp_cert_pair(
        tag: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("rdns-wire004-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert_pem).unwrap();
        std::fs::write(&key_path, key_pem).unwrap();
        (cert_path, key_path)
    }

    fn build_dot_client_config(trusted_root_der: Option<&[u8]>) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        if let Some(der) = trusted_root_der {
            roots
                .add(rustls::pki_types::CertificateDer::from(der.to_vec()))
                .unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"dot".to_vec()];
        Arc::new(cfg)
    }

    async fn send_dot_query<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        id: u16,
        qname: &str,
    ) -> crate::protocol::message::Message {
        use crate::protocol::header::Header;
        use crate::protocol::message::Message;
        use crate::protocol::name::DnsName;
        use crate::protocol::record::{Question, RecordClass, RecordType};
        use crate::protocol::{Opcode, Rcode};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let query = Message {
            header: Header {
                id,
                qr: false,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: DnsName::from_str(qname).unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let wire = query.encode();
        let len = (wire.len() as u16).to_be_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();

        let mut resp_len = [0u8; 2];
        stream.read_exact(&mut resp_len).await.unwrap();
        let mut resp_buf = vec![0u8; usize::from(u16::from_be_bytes(resp_len))];
        stream.read_exact(&mut resp_buf).await.unwrap();
        Message::decode(&resp_buf).unwrap()
    }

    #[tokio::test]
    async fn dot_connections_end_with_close_notify_and_sessions_are_resumed() {
        use rustls::pki_types::ServerName;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (ca, cert, key) =
            generate_ca_and_leaf_dot_cert("dns.example.test", 1, "250101000000Z", "350101000000Z");
        let (cert_path, key_path) = write_temp_cert_pair("resume", &cert, &key);
        let acceptor =
            super::ReloadableTlsAcceptor::from_files(cert_path.clone(), key_path).unwrap();
        let listener = super::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(8)),
            per_source_budget: Arc::new(crate::listener::PerSourceStreamLimiter::default()),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, acceptor, ctx, shutdown_rx));

        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(ca.clone()))
                .unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            for expected in [
                rustls::HandshakeKind::Full,
                rustls::HandshakeKind::Resumed,
                rustls::HandshakeKind::Resumed,
            ] {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let mut tls = connector
                    .connect(ServerName::try_from("dns.example.test").unwrap(), tcp)
                    .await
                    .unwrap();
                send_dot_query(&mut tls, 1, "www.example.test.").await;
                assert_eq!(tls.get_ref().1.handshake_kind(), Some(expected));
                // A zero-length message ends the connection. Without
                // close_notify the read would fail with UnexpectedEof.
                tls.write_all(&[0, 0]).await.unwrap();
                assert_eq!(tls.read(&mut [0; 1]).await.unwrap(), 0);
            }
        }
        server.abort();
        let _ = std::fs::remove_dir_all(cert_path.parent().unwrap());
    }

    #[tokio::test]
    async fn wire004_dot_e2e_strict_pkix_alpn_pipelining_trust_rejection_and_hot_reload() {
        use crate::auth::{AuthEngine, ZoneCatalog};
        use crate::protocol::Rcode;
        use crate::protocol::name::DnsName;
        use crate::protocol::rdata::RData;
        use crate::telemetry::{DotHandshakeOutcome, RcodeClass, Transport};
        use rustls::pki_types::ServerName;
        use tokio_rustls::TlsConnector;

        // 1. Provision valid v1 cert for dns.example.test (2025..2035).
        let (cert1_der, cert1_pem, key1_pem) =
            generate_ca_and_leaf_dot_cert("dns.example.test", 1, "250101000000Z", "350101000000Z");
        let (cert_path, key_path) = write_temp_cert_pair("e2e", &cert1_pem, &key1_pem);
        let acceptor =
            super::ReloadableTlsAcceptor::from_files(cert_path.clone(), key_path.clone())
                .expect("valid v1 cert must load");
        let v1_not_after = acceptor.cert_not_after_unix();
        assert!(v1_not_after > 1_900_000_000, "notAfter should parse 2035");

        // Build authoritative catalog serving example.test.
        let catalog = ZoneCatalog::new();
        let zone_text = "$ORIGIN example.test.\n\
            @ 300 IN SOA ns1.example.test. hostmaster.example.test. 1 3600 900 604800 300\n\
            @ 300 IN NS ns1.example.test.\n\
            www 300 IN A 192.0.2.77\n";
        let origin = DnsName::from_str("example.test.").unwrap();
        let zone =
            crate::auth::zone_parser::parse_zone_str(zone_text, &origin).expect("zone parses");
        catalog.insert(zone);

        let telemetry = Arc::new(crate::telemetry::MetricsRegistry::new());
        telemetry.set_dot_cert_not_after(v1_not_after);
        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: Some(AuthEngine::new(catalog)),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: Arc::new(crate::listener::PerSourceStreamLimiter::default()),
            telemetry: telemetry.clone(),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(
            listener,
            acceptor.clone(),
            ctx,
            shutdown_rx,
        ));

        // 2. Strict PKIX client with matching SNI negotiates ALPN "dot" and runs 2 queries on 1 stream.
        let connector_v1 = TlsConnector::from(build_dot_client_config(Some(&cert1_der)));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector_v1
            .connect(ServerName::try_from("dns.example.test").unwrap(), tcp)
            .await
            .expect("strict PKIX handshake with matching SAN must succeed");
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"dot".as_slice()),
            "DoT server must negotiate RFC 7858 ALPN 'dot'"
        );

        let resp1 = send_dot_query(&mut tls, 0x1111, "www.example.test.").await;
        assert_eq!(resp1.header.id, 0x1111);
        assert_eq!(resp1.header.rcode, Rcode::NoError);
        assert!(matches!(
            resp1.answers.first().map(|rr| &rr.rdata),
            Some(RData::A(ip)) if *ip == Ipv4Addr::new(192, 0, 2, 77)
        ));

        let resp2 = send_dot_query(&mut tls, 0x2222, "missing.example.test.").await;
        assert_eq!(resp2.header.id, 0x2222);
        assert_eq!(resp2.header.rcode, Rcode::NxDomain);
        drop(tls);

        // 3. Trust-boundary break-tests: wrong SNI hostname & untrusted CA must fail handshake.
        let tcp_wrong_sni = TcpStream::connect(addr).await.unwrap();
        assert!(
            connector_v1
                .connect(
                    ServerName::try_from("wrong.example.test").unwrap(),
                    tcp_wrong_sni
                )
                .await
                .is_err(),
            "DoT client must reject server cert whose SAN does not match SNI"
        );

        let connector_untrusted = TlsConnector::from(build_dot_client_config(None));
        let tcp_untrusted = TcpStream::connect(addr).await.unwrap();
        assert!(
            connector_untrusted
                .connect(
                    ServerName::try_from("dns.example.test").unwrap(),
                    tcp_untrusted
                )
                .await
                .is_err(),
            "DoT client without trusted CA must reject server certificate"
        );

        // 4. Hot-reload valid v2 cert (2025..2036) -> new connections serve v2 cert.
        let (cert2_der, cert2_pem, key2_pem) =
            generate_ca_and_leaf_dot_cert("dns.example.test", 2, "250101000000Z", "360101000000Z");
        std::fs::write(&cert_path, &cert2_pem).unwrap();
        std::fs::write(&key_path, &key2_pem).unwrap();
        acceptor
            .reload()
            .expect("valid v2 cert reload must succeed");
        let v2_not_after = acceptor.cert_not_after_unix();
        assert!(v2_not_after > v1_not_after);
        telemetry.set_dot_cert_not_after(v2_not_after);

        let connector_v2 = TlsConnector::from(build_dot_client_config(Some(&cert2_der)));
        let tcp_v2 = TcpStream::connect(addr).await.unwrap();
        let mut tls_v2 = connector_v2
            .connect(ServerName::try_from("dns.example.test").unwrap(), tcp_v2)
            .await
            .expect("reloaded v2 cert must authenticate new connections");
        let resp3 = send_dot_query(&mut tls_v2, 0x3333, "www.example.test.").await;
        assert_eq!(resp3.header.rcode, Rcode::NoError);
        drop(tls_v2);

        // 5. Expired cert break-test: reload rejects expired cert and preserves last-known-good v2.
        let (_expired_der, expired_pem, expired_key_pem) =
            generate_ca_and_leaf_dot_cert("dns.example.test", 3, "200101000000Z", "200102000000Z");
        std::fs::write(&cert_path, &expired_pem).unwrap();
        std::fs::write(&key_path, &expired_key_pem).unwrap();
        let err = acceptor
            .reload()
            .expect_err("expired certificate reload must be rejected");
        assert!(
            err.to_string().contains("expired"),
            "unexpected error: {err}"
        );
        assert_eq!(acceptor.cert_not_after_unix(), v2_not_after);

        // Last-known-good v2 still serves queries after failed expired reload.
        let tcp_still_v2 = TcpStream::connect(addr).await.unwrap();
        let mut tls_still_v2 = connector_v2
            .connect(
                ServerName::try_from("dns.example.test").unwrap(),
                tcp_still_v2,
            )
            .await
            .expect("last-known-good v2 cert must remain active after failed reload");
        let resp4 = send_dot_query(&mut tls_still_v2, 0x4444, "www.example.test.").await;
        assert_eq!(resp4.header.rcode, Rcode::NoError);
        drop(tls_still_v2);

        // 6. Verify observable operational metrics (WIRE-004).
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(telemetry.dot_handshakes_count(DotHandshakeOutcome::Ok), 3);
        assert!(telemetry.dot_handshakes_count(DotHandshakeOutcome::Failed) >= 1);
        assert_eq!(
            telemetry.queries_count(Transport::Dot, RcodeClass::NoError),
            3
        );
        assert_eq!(
            telemetry.queries_count(Transport::Dot, RcodeClass::NxDomain),
            1
        );
        assert_eq!(telemetry.dot_cert_not_after(), v2_not_after);

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(cert_path.parent().unwrap());
    }

    #[test]
    fn sec_audit_h1_asn1_time_rejects_multibyte_utf8_without_panic() {
        // 13-byte valid UTF-8 starting with 2-byte 'é' (0xC3 0xA9): previously panicked on s[0..2] / s[2..12].
        let non_ascii = "é0101000000Z".as_bytes();
        assert_eq!(non_ascii.len(), 13);
        assert!(super::parse_asn1_time_unix(0x17, non_ascii).is_err());
    }

    #[tokio::test]
    async fn wave8b_multicert_sni_selects_exact_wildcard_fallback_and_fails_closed_on_bad_reload() {
        use super::{ReloadableTlsAcceptor, TlsSniCertConfig};
        use crate::auth::{AuthEngine, ZoneCatalog};
        use crate::cache::CacheStore;
        use crate::protocol::name::DnsName;
        use crate::protocol::rcode::Rcode;
        use crate::rpz::RpzEngine;
        use crate::security::acl::RecursionAcl;
        use crate::security::rate_limit::RateLimiter;
        use rustls::pki_types::ServerName;
        use std::net::{Ipv4Addr, SocketAddrV4};

        let (default_ca, default_cert, default_key) =
            generate_ca_and_leaf_dot_cert("default.sni.test", 1, "200101000000Z", "350101000000Z");
        let (alpha_ca, alpha_cert, alpha_key) =
            generate_ca_and_leaf_dot_cert("alpha.sni.test", 2, "200101000000Z", "350101000000Z");
        let (wild_ca, wild_cert, wild_key) =
            generate_ca_and_leaf_dot_cert("*.wild.test", 3, "200101000000Z", "350101000000Z");

        let (default_cert_path, default_key_path) =
            write_temp_cert_pair("sni-default", &default_cert, &default_key);
        let (alpha_cert_path, alpha_key_path) =
            write_temp_cert_pair("sni-alpha", &alpha_cert, &alpha_key);
        let (wild_cert_path, wild_key_path) =
            write_temp_cert_pair("sni-wild", &wild_cert, &wild_key);

        let acceptor = ReloadableTlsAcceptor::from_files_with_sni(
            default_cert_path.clone(),
            default_key_path.clone(),
            vec![
                TlsSniCertConfig {
                    server_name: "ALPHA.SNI.TEST.".to_string(),
                    cert: alpha_cert_path.clone(),
                    key: alpha_key_path.clone(),
                },
                TlsSniCertConfig {
                    server_name: "*.wild.test".to_string(),
                    cert: wild_cert_path.clone(),
                    key: wild_key_path.clone(),
                },
            ],
            vec![b"dot".to_vec()],
        )
        .unwrap();

        let catalog = ZoneCatalog::new();
        let zone_text = "\
            $ORIGIN example.test.\n\
            @ 300 IN SOA ns1.example.test. hostmaster.example.test. 1 3600 900 604800 300\n\
            @ 300 IN NS ns1.example.test.\n\
            www 300 IN A 192.0.2.77\n";
        let origin = DnsName::from_str("example.test.").unwrap();
        let zone =
            crate::auth::zone_parser::parse_zone_str(zone_text, &origin).expect("zone parses");
        catalog.insert(zone);
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: Some(AuthEngine::new(catalog)),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: Arc::new(crate::listener::PerSourceStreamLimiter::default()),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(
            listener,
            acceptor.clone(),
            ctx,
            shutdown_rx,
        ));

        // 1. Exact SNI match serves alpha cert (trusted only by alpha_ca).
        let alpha_connector =
            tokio_rustls::TlsConnector::from(build_dot_client_config(Some(&alpha_ca)));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = alpha_connector
            .connect(ServerName::try_from("alpha.sni.test").unwrap(), tcp)
            .await
            .expect("exact SNI must select alpha certificate");
        let resp = send_dot_query(&mut tls, 0x1001, "www.example.test.").await;
        assert_eq!(resp.header.rcode, Rcode::NoError);
        drop(tls);

        // 2. Single-label wildcard SNI match serves wildcard cert (trusted only by wild_ca).
        let wild_connector =
            tokio_rustls::TlsConnector::from(build_dot_client_config(Some(&wild_ca)));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = wild_connector
            .connect(ServerName::try_from("api.wild.test").unwrap(), tcp)
            .await
            .expect("single-label wildcard SNI must select *.wild.test certificate");
        let resp = send_dot_query(&mut tls, 0x1002, "www.example.test.").await;
        assert_eq!(resp.header.rcode, Rcode::NoError);
        drop(tls);

        // 3. Break-test: multi-label subdomain a.b.wild.test MUST NOT match *.wild.test (RFC 6125).
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let err = wild_connector
            .connect(ServerName::try_from("a.b.wild.test").unwrap(), tcp)
            .await;
        assert!(
            err.is_err(),
            "multi-label subdomain must not match single-label wildcard cert"
        );

        // 4. Unmatched SNI falls back to default cert (trusted only by default_ca).
        let default_connector =
            tokio_rustls::TlsConnector::from(build_dot_client_config(Some(&default_ca)));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = default_connector
            .connect(ServerName::try_from("default.sni.test").unwrap(), tcp)
            .await
            .expect("unmatched SNI must fall back to default certificate");
        let resp = send_dot_query(&mut tls, 0x1003, "www.example.test.").await;
        assert_eq!(resp.header.rcode, Rcode::NoError);
        drop(tls);

        // 5. Break-test: corrupting an SNI cert causes reload() to fail closed and preserves last-known-good state.
        let backup_alpha = std::fs::read(&alpha_cert_path).unwrap();
        std::fs::write(&alpha_cert_path, b"not a valid pem").unwrap();
        assert!(
            acceptor.reload().is_err(),
            "reload with corrupted SNI cert must fail closed"
        );
        std::fs::write(&alpha_cert_path, backup_alpha).unwrap();

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = alpha_connector
            .connect(ServerName::try_from("alpha.sni.test").unwrap(), tcp)
            .await
            .expect("last-known-good SNI cert must remain active after failed reload");
        let resp = send_dot_query(&mut tls, 0x1004, "www.example.test.").await;
        assert_eq!(resp.header.rcode, Rcode::NoError);
        drop(tls);

        shutdown_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        for path in [&default_cert_path, &alpha_cert_path, &wild_cert_path] {
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }
}
