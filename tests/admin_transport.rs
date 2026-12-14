//! SEC-003, client side (MGMT-A-17): `rdns-admin` sends the bearer token over
//! HTTPS, or over plain HTTP only to a loopback address unless
//! `RDNS_ALLOW_PLAIN_HTTP=1`, never through an HTTP proxy in clear, and
//! never to a redirect target.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const TOKEN: &str = "admin-transport-test-token";

/// The (request line, Authorization header) of each request a listener saw.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Records the request line and Authorization header of each request and
/// answers `200 {}`.
fn record(listener: TcpListener, seen: Seen) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { return };
        let seen = Arc::clone(&seen);
        std::thread::spawn(move || answer(stream, &seen));
    }
}

fn answer(stream: TcpStream, seen: &Mutex<Vec<(String, String)>>) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut authorization = String::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            authorization = value.trim().to_string();
        }
    }
    seen.lock()
        .unwrap()
        .push((request_line.trim_end().to_string(), authorization));
    let _ = reader.get_mut().write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
}

fn listen() -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let server_seen = Arc::clone(&seen);
    std::thread::spawn(move || record(listener, server_seen));
    (port, seen)
}

/// Runs `rdns-admin` with a clean proxy environment plus `env`.
fn admin(url: &str, env: &[(&str, String)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rdns-admin"));
    command
        .args(["--url", url, "--timeout", "5", "health"])
        .env("RDNS_API_TOKEN", TOKEN);
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "RDNS_ALLOW_PLAIN_HTTP",
    ] {
        command.env_remove(name);
    }
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

#[test]
fn plain_http_to_a_remote_host_is_refused_before_any_request() {
    // 192.0.2.0/24 is TEST-NET-1. The refusal must come from the URL check:
    // an HTTP proxy that would carry the request records nothing.
    let (proxy, proxied) = listen();
    for url in ["http://192.0.2.10:1", "http://dns.example.net:8080"] {
        let output = admin(url, &[("HTTP_PROXY", format!("http://127.0.0.1:{proxy}"))]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{url}: {stderr}");
        assert!(
            stderr.contains("refusing to send the API token over plain HTTP"),
            "{url}: {stderr}"
        );
        assert!(!stderr.contains(TOKEN), "{stderr}");
    }
    assert_eq!(*proxied.lock().unwrap(), Vec::new());
}

#[test]
fn plain_http_to_loopback_is_sent_directly_and_never_through_a_proxy() {
    let (api, seen) = listen();
    let (proxy, proxied) = listen();
    let proxy_url = format!("http://127.0.0.1:{proxy}");
    let output = admin(
        &format!("http://127.0.0.1:{api}"),
        &[
            ("HTTP_PROXY", proxy_url.clone()),
            ("http_proxy", proxy_url.clone()),
            ("ALL_PROXY", proxy_url),
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        *proxied.lock().unwrap(),
        Vec::new(),
        "the proxy saw the token"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(
            "GET /api/v1/health HTTP/1.1".to_string(),
            format!("Bearer {TOKEN}")
        )]
    );
}

#[test]
fn a_redirect_is_reported_and_never_followed() {
    let (target, reached) = listen();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                line.clear();
            }
            let reply = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{target}/api/v1/health\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = reader.get_mut().write_all(reply.as_bytes());
        }
    });
    let output = admin(&format!("http://127.0.0.1:{api}"), &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("307"), "{stderr}");
    assert_eq!(
        *reached.lock().unwrap(),
        Vec::new(),
        "the redirect was followed"
    );
}
