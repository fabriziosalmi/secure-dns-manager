//! The management API's HTTP/1.1 connection loop (SEC-005, issue #51).
//!
//! `axum::serve` gives hyper no timer, and hyper disables its request-head
//! timeout without one, so a client that opened a connection and sent part
//! of a request head held it, and a file descriptor shared with the DNS
//! listeners, for as long as it liked; nothing bounded how many it held.
//! This loop serves the same router with three bounds:
//!
//! - a request head must arrive in full within `header_read_timeout`. hyper
//!   starts that timer whenever a connection waits for a request head, so it
//!   is also the idle timeout of a kept-alive connection between requests;
//! - at most `max_connections` connections are held at once; one accepted
//!   beyond that is closed at once, before any byte is read;
//! - the request body deadline is the router's (`super::extract`).
//!
//! It speaks HTTP/1.1 only, as `axum::serve` did with the features this
//! crate enables.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const API_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const API_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
pub(super) struct ConnectionLimits {
    pub(super) header_read_timeout: Duration,
    pub(super) max_connections: usize,
}

/// Serves `app` on `listener` until `shutdown` is true, then stops
/// accepting, lets every connection finish its current request and returns
/// when all of them are closed.
pub(super) async fn serve(
    listener: TcpListener,
    app: Router,
    limits: ConnectionLimits,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    // Dropping the sender tells every connection task to shut down.
    let (stop, stopped) = watch::channel(());
    let mut connections = JoinSet::new();
    loop {
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(error) => {
                    accept_failed(error).await;
                    continue;
                }
            },
            () = shutdown_requested(&mut shutdown) => break,
            // Reap finished connection tasks so the set stays as small as
            // the number of open connections.
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::debug!(
                max_connections = limits.max_connections,
                "management API connection limit reached; closing a new connection"
            );
            drop(stream);
            continue;
        };
        let app = app.clone();
        let mut stopped = stopped.clone();
        connections.spawn(async move {
            let _slot = slot;
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_read_timeout);
            let io = TokioIo::new(crate::listener::WriteTimeoutIo::new(
                stream,
                API_WRITE_TIMEOUT,
            ));
            let connection = builder.serve_connection(io, TowerToHyperService::new(app));
            tokio::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => return,
                _ = stopped.changed() => {}
            }
            connection.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(API_SHUTDOWN_DRAIN_TIMEOUT, connection).await;
        });
    }
    drop(listener);
    drop(stop);
    let _ = tokio::time::timeout(API_SHUTDOWN_DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn shutdown_requested(shutdown: &mut watch::Receiver<bool>) {
    if !*shutdown.borrow() {
        let _ = shutdown.changed().await;
    }
}

/// A failed accept: a connection reset before it was accepted is skipped;
/// any other error, such as running out of file descriptors, is logged and
/// the loop pauses for a second instead of spinning.
async fn accept_failed(error: std::io::Error) {
    use std::io::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    ) {
        return;
    }
    tracing::error!(%error, "management API accept failed; retrying in one second");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// Slow and idle clients against the real listener on a loopback port.
#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::net::SocketAddr;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const HEADER_TIMEOUT: Duration = Duration::from_millis(300);
    const REQUEST: &[u8] = b"GET /ok HTTP/1.1\r\nHost: api\r\n\r\n";

    async fn start(limits: ConnectionLimits) -> (SocketAddr, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route("/ok", get(|| async { "ok" }));
        let (shutdown, receiver) = watch::channel(false);
        tokio::spawn(serve(listener, app, limits, receiver));
        (address, shutdown)
    }

    /// Reads until the server closes the connection: the time from `since`
    /// and the bytes received, or None if it is still open at `since + wait`.
    async fn closed(
        stream: &mut TcpStream,
        since: Instant,
        wait: Duration,
    ) -> Option<(Duration, Vec<u8>)> {
        let mut received = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            match tokio::time::timeout_at((since + wait).into(), stream.read(&mut buffer)).await {
                Err(_) => return None,
                Ok(Ok(0) | Err(_)) => return Some((since.elapsed(), received)),
                Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
            }
        }
    }

    /// Sends one complete request and reads its response, which leaves a
    /// kept-alive connection idle.
    async fn round_trip(stream: &mut TcpStream) -> String {
        stream.write_all(REQUEST).await.unwrap();
        let mut received = Vec::new();
        let mut buffer = [0; 1024];
        while !received.ends_with(b"ok") {
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                .await
                .expect("the server answers a complete request")
                .unwrap();
            assert!(read > 0, "closed before the response");
            received.extend_from_slice(&buffer[..read]);
        }
        String::from_utf8(received).unwrap()
    }

    /// Slowloris: connections that send part of a request head, at once or
    /// one byte every 50 ms, are closed once the header timeout has passed
    /// since they connected, although bytes keep arriving.
    #[tokio::test]
    async fn a_request_head_that_does_not_complete_in_time_is_closed() {
        let (address, _shutdown) = start(ConnectionLimits {
            header_read_timeout: HEADER_TIMEOUT,
            max_connections: 16,
        })
        .await;
        let mut partial = Vec::new();
        for _ in 0..4 {
            let since = Instant::now();
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream
                .write_all(b"GET /ok HTTP/1.1\r\nHost: api\r\n")
                .await
                .unwrap();
            partial.push((since, stream));
        }
        let since = Instant::now();
        let (mut reader, mut writer) = TcpStream::connect(address).await.unwrap().into_split();
        let feeder = tokio::spawn(async move {
            for byte in
                b"GET /ok HTTP/1.1\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            {
                if writer.write_all(&[*byte]).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Keep the write half open: only the server may end this.
            std::future::pending::<()>().await;
        });
        for (since, mut stream) in partial {
            let (elapsed, _) = closed(&mut stream, since, Duration::from_secs(5))
                .await
                .expect("a partial request head is closed");
            assert!(
                elapsed >= HEADER_TIMEOUT - Duration::from_millis(50),
                "{elapsed:?}"
            );
            assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        }
        let mut buffer = [0; 256];
        let closed_at = loop {
            match tokio::time::timeout_at(
                (since + Duration::from_secs(5)).into(),
                reader.read(&mut buffer),
            )
            .await
            {
                Err(_) => panic!("a trickled request head is still open after 5 s"),
                Ok(Ok(0) | Err(_)) => break since.elapsed(),
                Ok(Ok(_)) => {}
            }
        };
        // The feeder needs 3.5 s for its bytes; the server ends it first.
        assert!(closed_at < Duration::from_secs(3), "{closed_at:?}");
        feeder.abort();
    }

    /// A kept-alive connection that sends nothing after a response is closed
    /// after the header timeout: it is also the idle timeout.
    #[tokio::test]
    async fn an_idle_kept_alive_connection_is_closed() {
        let (address, _shutdown) = start(ConnectionLimits {
            header_read_timeout: HEADER_TIMEOUT,
            max_connections: 16,
        })
        .await;
        let mut stream = TcpStream::connect(address).await.unwrap();
        let response = round_trip(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let idle_since = Instant::now();
        let (elapsed, received) = closed(&mut stream, idle_since, Duration::from_secs(5))
            .await
            .expect("an idle connection is closed");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        assert!(
            elapsed >= HEADER_TIMEOUT - Duration::from_millis(50),
            "{elapsed:?}"
        );
        // hyper closes on a header timeout without a response.
        assert!(
            received.is_empty(),
            "{}",
            String::from_utf8_lossy(&received)
        );
    }

    /// With the cap reached, a new connection is closed at once without an
    /// answer, the held ones keep working, and a freed slot is used again.
    #[tokio::test]
    async fn connections_beyond_the_cap_are_closed_until_a_slot_is_free() {
        let (address, _shutdown) = start(ConnectionLimits {
            header_read_timeout: Duration::from_secs(30),
            max_connections: 2,
        })
        .await;
        let mut first = TcpStream::connect(address).await.unwrap();
        let mut second = TcpStream::connect(address).await.unwrap();
        assert!(round_trip(&mut first).await.starts_with("HTTP/1.1 200"));
        assert!(round_trip(&mut second).await.starts_with("HTTP/1.1 200"));

        for _ in 0..3 {
            let since = Instant::now();
            let mut extra = TcpStream::connect(address).await.unwrap();
            let _ = extra.write_all(REQUEST).await;
            let (elapsed, received) = closed(&mut extra, since, Duration::from_secs(2))
                .await
                .expect("a connection beyond the cap is closed");
            assert!(
                received.is_empty(),
                "{}",
                String::from_utf8_lossy(&received)
            );
            assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        }
        assert!(round_trip(&mut first).await.starts_with("HTTP/1.1 200"));

        drop(second);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let mut next = TcpStream::connect(address).await.unwrap();
            if next.write_all(REQUEST).await.is_ok() {
                let mut buffer = [0; 64];
                if let Ok(Ok(read)) =
                    tokio::time::timeout(Duration::from_secs(1), next.read(&mut buffer)).await
                    && buffer[..read].starts_with(b"HTTP/1.1 200")
                {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "the freed slot was not reused");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
