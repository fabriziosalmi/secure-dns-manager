use crate::cache::CacheStore;
use crate::rpz::RpzEngine;
use crate::runtime::RuntimeIdentity;
use crate::telemetry::{
    DnssecOutcome, LATENCY_BUCKET_LABELS, MetricsRegistry, QueryPath, RcodeClass, ReloadComponent,
    StreamRejectScope, StreamTransport, Transport, UpstreamError,
};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const MAX_METRICS_CONNECTIONS: usize = 16;
const METRICS_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Bind the Prometheus metrics HTTP listener.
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
    socket.listen(MAX_METRICS_CONNECTIONS as i32)?;
    Ok(socket.into())
}

/// Serve metrics on an already bound, non-blocking listener.
pub async fn serve_listener(
    listener: std::net::TcpListener,
    cache: CacheStore,
    telemetry: Arc<MetricsRegistry>,
    identity: RuntimeIdentity,
    rpz: Option<Arc<RpzEngine>>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    let semaphore = Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS));
    let mut connections = JoinSet::new();
    tracing::info!(%addr, "Prometheus metrics endpoint started");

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
        let (mut stream, _) = accepted;
        let cache = cache.clone();
        let telemetry = telemetry.clone();
        let identity = identity.clone();
        let rpz = rpz.clone();

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                drop(stream);
                continue;
            }
        };

        connections.spawn(async move {
            let _permit = permit;
            let mut buf = vec![0u8; 4096];
            let n = match tokio::time::timeout(
                METRICS_READ_TIMEOUT,
                tokio::io::AsyncReadExt::read(&mut stream, &mut buf),
            )
            .await
            {
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => return,
            };

            let request = String::from_utf8_lossy(&buf[..n]);
            let first_line = request.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            if path != "/metrics" {
                let body = "404 Not Found\n";
                let response = format!(
                    "HTTP/1.1 404 Not Found\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\
                     \r\n\
                     {}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                return;
            }

            if method != "GET" && method != "HEAD" {
                let body = "405 Method Not Allowed\n";
                let response = format!(
                    "HTTP/1.1 405 Method Not Allowed\r\n\
                     Allow: GET, HEAD\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\
                     \r\n\
                     {}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                return;
            }

            let metrics = build_metrics(&cache, &telemetry, &identity, rpz.as_deref());
            let headers = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n",
                metrics.len()
            );

            if method == "HEAD" {
                let _ = stream.write_all(headers.as_bytes()).await;
            } else {
                let response = format!("{}{}", headers, metrics);
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
    }

    while connections.join_next().await.is_some() {}
    Ok(())
}

/// Escape a Prometheus label value per the text exposition format.
fn escape_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

use std::sync::atomic::{AtomicU64, Ordering};

static NOTIFY_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Record an outbound RFC 1996 NOTIFY wakeup dropped because the bounded
/// notification queue was full or closed.
pub(crate) fn record_notify_dropped() {
    NOTIFY_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// Build Prometheus-format metrics string with strictly bounded label cardinality.
pub(crate) fn build_metrics(
    cache: &CacheStore,
    telemetry: &MetricsRegistry,
    identity: &RuntimeIdentity,
    rpz: Option<&RpzEngine>,
) -> String {
    let stats = cache.stats();
    let udp = telemetry.udp_counters();
    let mut out = String::with_capacity(8192);

    let _ = writeln!(
        out,
        "# HELP rdns_cache_entries Current number of cache entries\n\
         # TYPE rdns_cache_entries gauge\n\
         rdns_cache_entries {}\n\
         \n\
         # HELP rdns_cache_max_entries Maximum cache capacity\n\
         # TYPE rdns_cache_max_entries gauge\n\
         rdns_cache_max_entries {}\n\
         \n\
         # HELP rdns_cache_estimated_bytes Estimated retained cache bytes\n\
         # TYPE rdns_cache_estimated_bytes gauge\n\
         rdns_cache_estimated_bytes {}\n\
         \n\
         # HELP rdns_cache_max_estimated_bytes Configured cache byte budget\n\
         # TYPE rdns_cache_max_estimated_bytes gauge\n\
         rdns_cache_max_estimated_bytes {}\n\
         \n\
         # HELP rdns_cache_hits_total Total cache hits\n\
         # TYPE rdns_cache_hits_total counter\n\
         rdns_cache_hits_total {}\n\
         \n\
         # HELP rdns_cache_misses_total Total cache misses\n\
         # TYPE rdns_cache_misses_total counter\n\
         rdns_cache_misses_total {}\n\
         \n\
         # HELP rdns_cache_insertions_total Total cache insertions\n\
         # TYPE rdns_cache_insertions_total counter\n\
         rdns_cache_insertions_total {}\n\
         \n\
         # HELP rdns_cache_admission_rejections_total Cache entries not admitted (larger than the byte budget, or the cache is disabled)\n\
         # TYPE rdns_cache_admission_rejections_total counter\n\
         rdns_cache_admission_rejections_total {}\n\
         \n\
         # HELP rdns_cache_evictions_total Total cache evictions\n\
         # TYPE rdns_cache_evictions_total counter\n\
         rdns_cache_evictions_total {}\n\
         \n\
         # HELP rdns_udp_inflight_rejections_total UDP cache-miss queries dropped at the process-wide inflight limit\n\
         # TYPE rdns_udp_inflight_rejections_total counter\n\
         rdns_udp_inflight_rejections_total {}\n\
         \n\
         # HELP rdns_udp_resolution_timeouts_total UDP cache-miss resolutions cancelled at the query deadline\n\
         # TYPE rdns_udp_resolution_timeouts_total counter\n\
         rdns_udp_resolution_timeouts_total {}",
        stats.entries,
        stats.max_entries,
        stats.estimated_bytes,
        stats.max_estimated_bytes,
        stats.hits,
        stats.misses,
        stats.insertions,
        stats.rejected_admissions,
        stats.evictions,
        udp.inflight_rejections,
        udp.resolution_timeouts,
    );

    out.push_str(
        "\n# HELP rdns_queries_total Total DNS responses sent, by transport and RCODE\n\
         # TYPE rdns_queries_total counter\n",
    );
    for transport in Transport::ALL {
        for rcode in RcodeClass::ALL {
            let _ = writeln!(
                out,
                "rdns_queries_total{{transport=\"{}\",rcode=\"{}\"}} {}",
                transport.as_label(),
                rcode.as_label(),
                telemetry.queries_count(transport, rcode),
            );
        }
    }

    out.push_str(
        "\n# HELP rdns_query_path_total Total DNS queries handled, by resolution or policy path\n\
         # TYPE rdns_query_path_total counter\n",
    );
    for path in QueryPath::ALL {
        let _ = writeln!(
            out,
            "rdns_query_path_total{{path=\"{}\"}} {}",
            path.as_label(),
            telemetry.query_path_count(path),
        );
    }

    out.push_str(
        "\n# HELP rdns_dnssec_validations_total Total DNSSEC validation classifications\n\
         # TYPE rdns_dnssec_validations_total counter\n",
    );
    for outcome in DnssecOutcome::ALL {
        let _ = writeln!(
            out,
            "rdns_dnssec_validations_total{{outcome=\"{}\"}} {}",
            outcome.as_label(),
            telemetry.dnssec_outcome_count(outcome),
        );
    }

    out.push_str(
        "\n# HELP rdns_upstream_errors_total Total upstream resolution errors by kind\n\
         # TYPE rdns_upstream_errors_total counter\n",
    );
    for kind in UpstreamError::ALL {
        let _ = writeln!(
            out,
            "rdns_upstream_errors_total{{kind=\"{}\"}} {}",
            kind.as_label(),
            telemetry.upstream_error_count(kind),
        );
    }

    out.push_str(
        "\n# HELP rdns_query_duration_seconds DNS query handling latency in seconds by transport\n\
         # TYPE rdns_query_duration_seconds histogram\n",
    );
    for transport in Transport::ALL {
        let t = transport.as_label();
        let (buckets, count, sum_secs) = telemetry.latency_snapshot(transport);
        for (idx, le) in LATENCY_BUCKET_LABELS.iter().enumerate() {
            let _ = writeln!(
                out,
                "rdns_query_duration_seconds_bucket{{transport=\"{t}\",le=\"{le}\"}} {}",
                buckets[idx]
            );
        }
        let _ = writeln!(
            out,
            "rdns_query_duration_seconds_bucket{{transport=\"{t}\",le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            out,
            "rdns_query_duration_seconds_sum{{transport=\"{t}\"}} {sum_secs:.9}"
        );
        let _ = writeln!(
            out,
            "rdns_query_duration_seconds_count{{transport=\"{t}\"}} {count}"
        );
    }

    out.push_str(
        "\n# HELP rdns_stream_connections_active Current open DNS/TCP and DoT connections\n\
         # TYPE rdns_stream_connections_active gauge\n",
    );
    for transport in StreamTransport::ALL {
        let _ = writeln!(
            out,
            "rdns_stream_connections_active{{transport=\"{}\"}} {}",
            transport.as_label(),
            telemetry.stream_connections_active(transport),
        );
    }

    out.push_str(
        "\n# HELP rdns_stream_rejections_total Stream connections rejected at listener or process capacity\n\
         # TYPE rdns_stream_rejections_total counter\n",
    );
    for transport in StreamTransport::ALL {
        for scope in StreamRejectScope::ALL {
            let _ = writeln!(
                out,
                "rdns_stream_rejections_total{{transport=\"{}\",scope=\"{}\"}} {}",
                transport.as_label(),
                scope.as_label(),
                telemetry.stream_rejections(transport, scope),
            );
        }
    }

    out.push_str(
        "\n# HELP rdns_reloads_total Hot-reload attempts by subsystem and outcome\n\
         # TYPE rdns_reloads_total counter\n",
    );
    for component in ReloadComponent::ALL {
        let c = component.as_label();
        let (ok, err, _) = telemetry.reloads(component);
        let _ = writeln!(
            out,
            "rdns_reloads_total{{component=\"{c}\",result=\"ok\"}} {ok}"
        );
        let _ = writeln!(
            out,
            "rdns_reloads_total{{component=\"{c}\",result=\"error\"}} {err}"
        );
    }

    out.push_str(
        "\n# HELP rdns_last_reload_timestamp_seconds Unix timestamp of last successful reload by subsystem (0 if never reloaded)\n\
         # TYPE rdns_last_reload_timestamp_seconds gauge\n",
    );
    for component in ReloadComponent::ALL {
        let c = component.as_label();
        let (_, _, ts) = telemetry.reloads(component);
        let _ = writeln!(
            out,
            "rdns_last_reload_timestamp_seconds{{component=\"{c}\"}} {ts}"
        );
    }

    out.push_str(
        "\n# HELP rdns_dot_tls_handshakes_total DNS-over-TLS handshake attempts by outcome\n\
         # TYPE rdns_dot_tls_handshakes_total counter\n",
    );
    for outcome in crate::telemetry::DotHandshakeOutcome::ALL {
        let count = telemetry.dot_handshakes_count(outcome);
        let label = outcome.as_label();
        let _ = writeln!(
            out,
            "rdns_dot_tls_handshakes_total{{result=\"{label}\"}} {count}"
        );
    }

    out.push_str(
        "\n# HELP rdns_dns_cookie_requests_total Queries with a DNS COOKIE option by what it held\n\
         # TYPE rdns_dns_cookie_requests_total counter\n",
    );
    for request in crate::telemetry::CookieRequest::ALL {
        let _ = writeln!(
            out,
            "rdns_dns_cookie_requests_total{{result=\"{}\"}} {}",
            request.as_label(),
            telemetry.cookie_requests_count(request)
        );
    }
    let _ = write!(
        out,
        "\n# HELP rdns_dns_badcookie_responses_total Queries answered with BADCOOKIE\n\
         # TYPE rdns_dns_badcookie_responses_total counter\n\
         rdns_dns_badcookie_responses_total {}\n",
        telemetry.badcookie_responses_count()
    );

    let dot_not_after = telemetry.dot_cert_not_after();
    let _ = write!(
        out,
        "\n# HELP rdns_dot_cert_not_after_timestamp_seconds Unix timestamp when the active DoT leaf certificate expires (0 if DoT is disabled)\n\
         # TYPE rdns_dot_cert_not_after_timestamp_seconds gauge\n\
         rdns_dot_cert_not_after_timestamp_seconds {dot_not_after}\n",
    );

    if let Some(rpz) = rpz {
        let zone_stats = rpz.zone_stats();
        if !zone_stats.is_empty() {
            out.push_str(
                "\n# HELP rdns_rpz_zone_rules Current number of loaded rules per configured RPZ zone\n\
                 # TYPE rdns_rpz_zone_rules gauge\n",
            );
            for z in &zone_stats {
                let _ = writeln!(
                    out,
                    "rdns_rpz_zone_rules{{zone=\"{}\"}} {}",
                    escape_label_value(&z.name),
                    z.rules
                );
            }
            out.push_str(
                "\n# HELP rdns_rpz_zone_hits_total Total policy matches per configured RPZ zone\n\
                 # TYPE rdns_rpz_zone_hits_total counter\n",
            );
            for z in &zone_stats {
                let _ = writeln!(
                    out,
                    "rdns_rpz_zone_hits_total{{zone=\"{}\"}} {}",
                    escape_label_value(&z.name),
                    z.hits
                );
            }
        }
        let actions = rpz.action_stats();
        let _ = write!(
            out,
            "\n# HELP rdns_rpz_action_hits_total Total RPZ policy matches by bounded action\n\
             # TYPE rdns_rpz_action_hits_total counter\n\
             rdns_rpz_action_hits_total{{action=\"nxdomain\"}} {}\n\
             rdns_rpz_action_hits_total{{action=\"nodata\"}} {}\n\
             rdns_rpz_action_hits_total{{action=\"passthru\"}} {}\n\
             rdns_rpz_action_hits_total{{action=\"drop\"}} {}\n\
             rdns_rpz_action_hits_total{{action=\"redirect\"}} {}\n",
            actions.nxdomain, actions.nodata, actions.passthru, actions.drop, actions.redirect,
        );
    }

    let _ = writeln!(
        out,
        "\n# HELP rdns_notify_dropped_total Outbound RFC 1996 NOTIFY wakeups dropped due to full or closed queue\n\
         # TYPE rdns_notify_dropped_total counter\n\
         rdns_notify_dropped_total {}\n\
         \n\
         # HELP rdns_process_start_time_seconds Start time of the process since unix epoch in seconds\n\
         # TYPE rdns_process_start_time_seconds gauge\n\
         rdns_process_start_time_seconds {:.3}\n\
         \n\
         # HELP rdns_info rDNS server information\n\
         # TYPE rdns_info gauge\n\
         rdns_info{{version=\"{}\"}} 1",
        NOTIFY_DROPPED_TOTAL.load(Ordering::Relaxed),
        identity.started_at_unix_secs,
        env!("CARGO_PKG_VERSION"),
    );

    out
}

#[cfg(test)]
mod shutdown_tests {
    use crate::cache::CacheStore;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener};
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio::sync::watch;

    #[tokio::test]
    async fn shutdown_stops_accepting_and_drains_metrics_connection() {
        let listener =
            StdTcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(
            listener,
            CacheStore::new(32, 60, 86400, 60),
            std::sync::Arc::new(crate::telemetry::MetricsRegistry::new()),
            crate::runtime::RuntimeIdentity::new(),
            None,
            shutdown_rx,
        ));
        let client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("metrics listener should bind");

        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !server.is_finished(),
            "open metrics connection should drain"
        );

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("metrics listener should finish after client closes")
            .expect("metrics listener task should join")
            .expect("metrics listener should shut down cleanly");
        assert!(TcpStream::connect(addr).await.is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::name::DnsName;
    use std::collections::HashSet;
    use std::time::Duration;

    #[test]
    fn test_build_metrics() {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let telemetry = MetricsRegistry::new();
        telemetry.record_query_response(
            Transport::Udp,
            RcodeClass::NoError,
            Duration::from_micros(200),
        );
        telemetry.record_query_path(QueryPath::Authoritative);
        telemetry.record_dnssec_outcome(DnssecOutcome::Secure);
        telemetry.record_upstream_error(UpstreamError::Timeout);
        telemetry.record_reload(ReloadComponent::Rpz, true);
        let identity = RuntimeIdentity::new();
        let metrics = build_metrics(&cache, &telemetry, &identity, None);

        assert!(metrics.contains("rdns_cache_entries 0"));
        assert!(metrics.contains("rdns_cache_max_entries 1000"));
        assert!(metrics.contains("rdns_cache_estimated_bytes 0"));
        assert!(metrics.contains("rdns_cache_admission_rejections_total 0"));
        assert!(metrics.contains("rdns_cache_hits_total 0"));
        assert!(metrics.contains("rdns_udp_inflight_rejections_total"));
        assert!(metrics.contains("rdns_udp_resolution_timeouts_total"));
        assert!(metrics.contains("rdns_queries_total{transport=\"udp\",rcode=\"NOERROR\"} 1"));
        assert!(metrics.contains("rdns_query_path_total{path=\"authoritative\"} 1"));
        assert!(metrics.contains("rdns_dnssec_validations_total{outcome=\"secure\"} 1"));
        assert!(metrics.contains("rdns_upstream_errors_total{kind=\"timeout\"} 1"));
        assert!(metrics.contains("rdns_query_duration_seconds_count{transport=\"udp\"} 1"));
        assert!(metrics.contains("rdns_reloads_total{component=\"rpz\",result=\"ok\"} 1"));
        assert!(metrics.contains("rdns_process_start_time_seconds"));
        assert!(metrics.contains("rdns_info"));
    }

    #[test]
    fn prometheus_output_never_emits_high_cardinality_client_or_qname_labels() {
        let cache = CacheStore::new(64, 60, 86400, 300);
        let telemetry = MetricsRegistry::new();
        let identity = RuntimeIdentity::new();
        let rpz = RpzEngine::new();
        let zone = DnsName::from_str("policy.rpz").unwrap();
        rpz.load_zone_str("secret-victim.example CNAME .\n", &zone)
            .unwrap();
        assert!(
            rpz.check(&DnsName::from_str("secret-victim.example").unwrap())
                .is_some()
        );

        let metrics = build_metrics(&cache, &telemetry, &identity, Some(&rpz));
        assert!(
            !metrics.contains("secret-victim.example"),
            "RPZ metrics must never leak queried names"
        );
        assert!(metrics.contains("rdns_rpz_zone_hits_total{zone=\"policy.rpz.\"} 1"));
        assert!(metrics.contains("rdns_rpz_action_hits_total{action=\"nxdomain\"} 1"));

        let allowed_labels: HashSet<&str> = [
            "transport",
            "rcode",
            "path",
            "outcome",
            "kind",
            "le",
            "scope",
            "component",
            "result",
            "zone",
            "action",
            "version",
        ]
        .into_iter()
        .collect();

        for line in metrics.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(start) = line.find('{')
                && let Some(end) = line.rfind('}')
            {
                let labels = &line[start + 1..end];
                for pair in labels.split(',') {
                    let key = pair.split('=').next().unwrap_or("").trim();
                    assert!(
                        allowed_labels.contains(key),
                        "unexpected Prometheus label key {key:?} in line: {line}"
                    );
                }
            }
        }
    }

    #[test]
    fn query_logging_is_disabled_by_default_in_configuration() {
        let logging = crate::config::LoggingConfig::default();
        assert!(
            !logging.query_log,
            "query logging must be off by default (OPS-002)"
        );
    }

    #[tokio::test]
    async fn live_udp_and_tcp_queries_increment_transport_rcode_path_and_latency_metrics() {
        use crate::auth::{AuthEngine, ZoneCatalog, zone_parser::parse_zone_str};
        use crate::listener::StreamContext;
        use crate::listener::udp::UdpListenerContext;
        use crate::protocol::header::Header;
        use crate::protocol::message::Message;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use crate::protocol::record::{Question, RecordClass, RecordType};
        use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};
        use std::net::{Ipv4Addr, SocketAddr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpStream, UdpSocket};
        use tokio::sync::{Semaphore, watch};

        let origin = DnsName::from_str("metrics.example.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns1.metrics.example. admin.metrics.example. 1 3600 900 604800 300\n@ NS ns1.metrics.example.\nwww A 192.0.2.55\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);
        let cache = CacheStore::new(64, 60, 86400, 60);
        let telemetry = Arc::new(MetricsRegistry::new());
        let identity = RuntimeIdentity::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let udp_sockets =
            crate::listener::udp::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let udp_addr = udp_sockets.local_addr().unwrap();
        let udp_task = tokio::spawn(crate::listener::udp::serve_sockets(
            udp_sockets,
            UdpListenerContext {
                cache: cache.clone(),
                resolver: None,
                auth: Some(auth.clone()),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: crate::security::rrl::ResponseRateLimiter::new(0),
                acl: RecursionAcl::from_cidrs(&[]),
                inflight: Arc::new(Semaphore::new(16)),
                telemetry: telemetry.clone(),
            },
            shutdown_rx.clone(),
        ));

        let tcp_listener =
            crate::listener::tcp::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_task = tokio::spawn(crate::listener::tcp::serve_listener(
            tcp_listener,
            StreamContext {
                cache: cache.clone(),
                resolver: None,
                auth: Some(auth),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                acl: RecursionAcl::from_cidrs(&[]),
                connection_budget: Arc::new(Semaphore::new(16)),
                per_source_budget: std::sync::Arc::new(
                    crate::listener::PerSourceStreamLimiter::default(),
                ),
                telemetry: telemetry.clone(),
            },
            shutdown_rx,
        ));

        let query = Message {
            header: Header {
                id: 0x4242,
                qr: false,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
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
                name: DnsName::from_str("www.metrics.example.").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
        .encode();

        let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        udp_client.send_to(&query, udp_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(&buf[..n]).unwrap().header.rcode,
            Rcode::NoError
        );

        let mut tcp_client = TcpStream::connect(tcp_addr).await.unwrap();
        tcp_client.write_u16(query.len() as u16).await.unwrap();
        tcp_client.write_all(&query).await.unwrap();
        let resp_len = tcp_client.read_u16().await.unwrap() as usize;
        let mut tcp_buf = vec![0u8; resp_len];
        tcp_client.read_exact(&mut tcp_buf).await.unwrap();
        assert_eq!(
            Message::decode(&tcp_buf).unwrap().header.rcode,
            Rcode::NoError
        );
        drop(tcp_client);

        let metrics = build_metrics(&cache, &telemetry, &identity, None);
        assert!(metrics.contains("rdns_queries_total{transport=\"udp\",rcode=\"NOERROR\"} 1"));
        assert!(metrics.contains("rdns_queries_total{transport=\"tcp\",rcode=\"NOERROR\"} 1"));
        assert!(metrics.contains("rdns_query_path_total{path=\"authoritative\"} 2"));
        assert!(metrics.contains("rdns_query_duration_seconds_count{transport=\"udp\"} 1"));
        assert!(metrics.contains("rdns_query_duration_seconds_count{transport=\"tcp\"} 1"));

        shutdown_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), udp_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), tcp_task).await;
    }

    #[tokio::test]
    async fn t2_metrics_methods() {
        use std::net::{Ipv4Addr, SocketAddrV4, TcpListener as StdTcpListener};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            StdTcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let _server = tokio::spawn(super::serve_listener(
            listener,
            CacheStore::new(32, 60, 86400, 60),
            Arc::new(MetricsRegistry::new()),
            RuntimeIdentity::new(),
            None,
            shutdown_rx,
        ));

        // GET /metrics -> 200 OK with body
        {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(resp.contains("Content-Type: text/plain"));
            assert!(resp.contains("\r\n\r\n# HELP rdns_cache_entries"));
        }

        // HEAD /metrics -> 200 OK with identical headers and NO body
        {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"HEAD /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(resp.contains("Content-Type: text/plain"));
            let parts: Vec<&str> = resp.split("\r\n\r\n").collect();
            assert_eq!(parts.len(), 2);
            assert_eq!(parts[1], "", "HEAD response must have no body");
        }

        // POST /metrics -> 405 Method Not Allowed with Allow: GET, HEAD
        {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
            assert!(resp.contains("Allow: GET, HEAD\r\n"));
        }

        // GET /not-found -> 404 Not Found
        {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"GET /not-found HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 404 Not Found\r\n"));
        }
    }

    /// Parse a single numeric metric value from Prometheus text output.
    fn scrape_metric_value(metrics_body: &str, name_and_labels: &str) -> Option<f64> {
        for line in metrics_body.lines() {
            if let Some(rest) = line.strip_prefix(name_and_labels)
                && let Some(val_str) = rest.strip_prefix(' ')
            {
                return val_str.trim().parse::<f64>().ok();
            }
        }
        None
    }

    #[tokio::test]
    async fn live_http_metrics_scrape_covers_udp_tcp_dot_cache_dnssec_and_upstream_errors() {
        use crate::auth::{AuthEngine, ZoneCatalog, zone_parser::parse_zone_str};
        use crate::dnssec::DnssecValidator;
        use crate::listener::StreamContext;
        use crate::listener::udp::UdpListenerContext;
        use crate::protocol::header::Header;
        use crate::protocol::message::Message;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
        use crate::resolver::Resolver;
        use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, ServerName};
        use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpStream, UdpSocket};
        use tokio::sync::{Semaphore, watch};

        // Generate an ephemeral CA + leaf EC P-256 cert/key via openssl (zero static keys in git,
        // and WebPKI-compliant so rustls verifies leaf CA:FALSE signed by the ephemeral root CA).
        let cert_dir = std::env::temp_dir().join(format!(
            "rdns-ops001-dot-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&cert_dir).unwrap();
        let ca_cert = cert_dir.join("ca.pem");
        let ca_key = cert_dir.join("ca.key");
        let leaf_csr = cert_dir.join("leaf.csr");
        let leaf_ext = cert_dir.join("leaf.ext");
        let cert_path = cert_dir.join("cert.pem");
        let key_path = cert_dir.join("key.pem");
        std::fs::write(
            &leaf_ext,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )
        .unwrap();
        let run_openssl = |args: &[&str]| {
            let out = std::process::Command::new("openssl")
                .args(args)
                .output()
                .expect("openssl must be available to generate ephemeral test cert");
            assert!(
                out.status.success(),
                "openssl {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=rdns-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
        ]);
        run_openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            leaf_csr.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            leaf_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            leaf_ext.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
        ]);
        let dot_acceptor =
            crate::listener::tls::ReloadableTlsAcceptor::from_files(cert_path.clone(), key_path)
                .unwrap();

        // Spawn a local mock upstream UDP server for recursive cache, DNSSEC, SERVFAIL and timeout paths.
        let upstream_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_addr = upstream_sock.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut upstream_shutdown = shutdown_rx.clone();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let recv = tokio::select! {
                    changed = upstream_shutdown.changed() => {
                        if changed.is_err() || *upstream_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    r = upstream_sock.recv_from(&mut buf) => r,
                };
                let Ok((n, src)) = recv else { continue };
                let Ok(req) = Message::decode(&buf[..n]) else {
                    continue;
                };
                let Some(q) = req.questions.first() else {
                    continue;
                };
                let qname = q.name.to_dotted().to_ascii_lowercase();
                if qname.starts_with("timeout.") {
                    // Drop silently to trigger upstream timeout telemetry.
                    continue;
                }
                let mut resp = Message {
                    header: Header {
                        id: req.header.id,
                        qr: true,
                        opcode: req.header.opcode,
                        aa: false,
                        tc: false,
                        rd: req.header.rd,
                        ra: true,
                        ad: false,
                        cd: req.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: req.questions.len() as u16,
                        an_count: 0,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: req.questions.clone(),
                    answers: vec![],
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                if qname.starts_with("servfail.") {
                    resp.header.rcode = Rcode::ServFail;
                } else {
                    resp.answers.push(ResourceRecord {
                        name: q.name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 300,
                        rdata: RData::A(Ipv4Addr::new(198, 51, 100, 42)),
                    });
                    resp.header.an_count = 1;
                }
                let _ = upstream_sock.send_to(&resp.encode(), src).await;
            }
        });

        let origin = DnsName::from_str("ops001.example.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns1.ops001.example. admin.ops001.example. 1 3600 900 604800 300\n@ NS ns1.ops001.example.\nwww A 192.0.2.77\nsecret TXT \"v=never-in-metrics-token-12345\"\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);
        let cache = CacheStore::with_memory_limit(128, 65536, 86400, 60);
        let telemetry = Arc::new(MetricsRegistry::with_udp_inflight_limit(64));
        let identity = RuntimeIdentity::new();

        // Resolver with DNSSEC enabled + fast 150ms upstream timeout for deterministic testing.
        let mut resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            4,
            DnssecValidator::new(true),
            false,
            30,
        )
        .with_telemetry(telemetry.clone());
        resolver
            .set_query_timeout(Duration::from_millis(150))
            .unwrap();

        // Bind UDP, TCP, DoT, and HTTP /metrics listeners.
        let udp_sockets =
            crate::listener::udp::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let udp_addr = udp_sockets.local_addr().unwrap();
        let udp_task = tokio::spawn(crate::listener::udp::serve_sockets(
            udp_sockets,
            UdpListenerContext {
                cache: cache.clone(),
                resolver: Some(resolver.clone()),
                auth: Some(auth.clone()),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: crate::security::rrl::ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(64)),
                telemetry: telemetry.clone(),
            },
            shutdown_rx.clone(),
        ));

        let tcp_listener =
            crate::listener::tcp::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_task = tokio::spawn(crate::listener::tcp::serve_listener(
            tcp_listener,
            StreamContext {
                cache: cache.clone(),
                resolver: Some(resolver.clone()),
                auth: Some(auth.clone()),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                connection_budget: Arc::new(Semaphore::new(32)),
                per_source_budget: std::sync::Arc::new(
                    crate::listener::PerSourceStreamLimiter::default(),
                ),
                telemetry: telemetry.clone(),
            },
            shutdown_rx.clone(),
        ));

        let dot_listener =
            crate::listener::tls::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let dot_addr = dot_listener.local_addr().unwrap();
        let dot_task = tokio::spawn(crate::listener::tls::serve_listener(
            dot_listener,
            dot_acceptor,
            StreamContext {
                cache: cache.clone(),
                resolver: Some(resolver),
                auth: Some(auth),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                connection_budget: Arc::new(Semaphore::new(32)),
                per_source_budget: std::sync::Arc::new(
                    crate::listener::PerSourceStreamLimiter::default(),
                ),
                telemetry: telemetry.clone(),
            },
            shutdown_rx.clone(),
        ));

        let metrics_listener =
            StdTcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        metrics_listener.set_nonblocking(true).unwrap();
        let metrics_addr = metrics_listener.local_addr().unwrap();
        let metrics_task = tokio::spawn(super::serve_listener(
            metrics_listener,
            cache.clone(),
            telemetry.clone(),
            identity,
            None,
            shutdown_rx,
        ));

        let make_query = |id: u16, qname: &str, qtype: RecordType, rd: bool, cd: bool| {
            Message {
                header: Header {
                    id,
                    qr: false,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd,
                    ra: false,
                    ad: false,
                    cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: DnsName::from_str(qname).unwrap(),
                    qtype,
                    qclass: RecordClass::IN,
                }],
                answers: vec![],
                authority: vec![],
                additional: vec![],
                edns: None,
            }
            .encode()
        };

        let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut buf = [0u8; 4096];

        // 1. Live UDP authoritative query (including TXT with sensitive RDATA).
        for (id, name, qtype) in [
            (0x1001, "www.ops001.example.", RecordType::A),
            (0x1002, "secret.ops001.example.", RecordType::TXT),
        ] {
            let q = make_query(id, name, qtype, false, false);
            udp_client.send_to(&q, udp_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                Message::decode(&buf[..n]).unwrap().header.rcode,
                Rcode::NoError
            );
        }

        // 2. Live TCP authoritative query.
        {
            let q = make_query(0x1003, "www.ops001.example.", RecordType::A, false, false);
            let mut tcp = TcpStream::connect(tcp_addr).await.unwrap();
            tcp.write_u16(q.len() as u16).await.unwrap();
            tcp.write_all(&q).await.unwrap();
            let len = tcp.read_u16().await.unwrap() as usize;
            let mut resp = vec![0u8; len];
            tcp.read_exact(&mut resp).await.unwrap();
            assert_eq!(Message::decode(&resp).unwrap().header.rcode, Rcode::NoError);
        }

        // 3. Live DoT (TLS) authoritative query.
        {
            let mut root_store = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_file_iter(&ca_cert).unwrap() {
                root_store.add(cert.unwrap()).unwrap();
            }
            let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let tcp = TcpStream::connect(dot_addr).await.unwrap();
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let q = make_query(0x1004, "www.ops001.example.", RecordType::A, false, false);
            tls.write_u16(q.len() as u16).await.unwrap();
            tls.write_all(&q).await.unwrap();
            tls.flush().await.unwrap();
            let len = tls.read_u16().await.unwrap() as usize;
            let mut resp = vec![0u8; len];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(Message::decode(&resp).unwrap().header.rcode, Rcode::NoError);
        }

        // 4. Live recursive query with CD=1 (populates cache + DNSSEC validation metric),
        // followed by repeat CD=1 query (hits cache).
        for id in [0x1005u16, 0x1006u16] {
            let q = make_query(id, "ok.upstream.example.", RecordType::A, true, true);
            udp_client.send_to(&q, udp_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                Message::decode(&buf[..n]).unwrap().header.rcode,
                Rcode::NoError
            );
        }

        // 5. Live recursive query returning upstream SERVFAIL.
        {
            let q = make_query(
                0x1007,
                "servfail.upstream.example.",
                RecordType::A,
                true,
                true,
            );
            udp_client.send_to(&q, udp_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                Message::decode(&buf[..n]).unwrap().header.rcode,
                Rcode::ServFail
            );
        }

        // 6. Live recursive query hitting upstream timeout.
        {
            let q = make_query(
                0x1008,
                "timeout.upstream.example.",
                RecordType::A,
                true,
                true,
            );
            udp_client.send_to(&q, udp_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                Message::decode(&buf[..n]).unwrap().header.rcode,
                Rcode::ServFail
            );
        }

        // Scrape HTTP GET /metrics and verify all OPS-001 + OPS-002 invariants.
        let mut http = TcpStream::connect(metrics_addr).await.unwrap();
        http.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw_http = String::new();
        http.read_to_string(&mut raw_http).await.unwrap();
        assert!(raw_http.starts_with("HTTP/1.1 200 OK\r\n"));
        let body = raw_http.split("\r\n\r\n").nth(1).unwrap();

        assert!(
            scrape_metric_value(
                body,
                "rdns_queries_total{transport=\"udp\",rcode=\"NOERROR\"}"
            )
            .unwrap()
                >= 4.0
        );
        assert_eq!(
            scrape_metric_value(
                body,
                "rdns_queries_total{transport=\"tcp\",rcode=\"NOERROR\"}"
            ),
            Some(1.0)
        );
        assert_eq!(
            scrape_metric_value(
                body,
                "rdns_queries_total{transport=\"dot\",rcode=\"NOERROR\"}"
            ),
            Some(1.0)
        );
        assert!(
            scrape_metric_value(body, "rdns_query_duration_seconds_count{transport=\"udp\"}")
                .unwrap()
                >= 6.0
        );
        assert_eq!(
            scrape_metric_value(body, "rdns_query_duration_seconds_count{transport=\"tcp\"}"),
            Some(1.0)
        );
        assert_eq!(
            scrape_metric_value(body, "rdns_query_duration_seconds_count{transport=\"dot\"}"),
            Some(1.0)
        );
        assert!(
            scrape_metric_value(body, "rdns_query_path_total{path=\"authoritative\"}").unwrap()
                >= 4.0
        );
        assert!(
            scrape_metric_value(body, "rdns_query_path_total{path=\"recursive\"}").unwrap() >= 4.0
        );
        assert!(scrape_metric_value(body, "rdns_cache_hits_total").unwrap() >= 1.0);
        assert!(scrape_metric_value(body, "rdns_cache_misses_total").unwrap() >= 1.0);
        let dnssec_total: f64 = ["secure", "insecure", "bogus", "indeterminate"]
            .iter()
            .filter_map(|outcome| {
                scrape_metric_value(
                    body,
                    &format!("rdns_dnssec_validations_total{{outcome=\"{outcome}\"}}"),
                )
            })
            .sum();
        assert!(
            dnssec_total >= 2.0,
            "expected live DNSSEC validation counters >= 2, got {dnssec_total}\n{body}"
        );
        assert!(
            scrape_metric_value(body, "rdns_upstream_errors_total{kind=\"servfail\"}").unwrap()
                >= 1.0,
            "expected servfail upstream error counter >= 1\n{body}"
        );
        assert!(
            scrape_metric_value(body, "rdns_upstream_errors_total{kind=\"timeout\"}").unwrap()
                >= 1.0,
            "expected timeout upstream error counter >= 1\n{body}"
        );
        // OPS-002: zero user-controlled QNAME or sensitive RDATA leakage in Prometheus output.
        for forbidden in [
            "ops001.example",
            "upstream.example",
            "never-in-metrics-token-12345",
            "127.0.0.1",
        ] {
            assert!(
                !body.contains(forbidden),
                "Prometheus output leaked forbidden value {forbidden:?}"
            );
        }

        shutdown_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), udp_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), tcp_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), dot_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), metrics_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), upstream_task).await;
        let _ = std::fs::remove_dir_all(&cert_dir);
    }
}
