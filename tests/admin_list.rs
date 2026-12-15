//! `rdns-admin ... list --all` follows `next_cursor` and starts again when
//! the zone changes between pages (412), so it never prints a listing that
//! mixes two zone revisions.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};

/// Serves `replies` in order, one per request, and records each request line.
/// Every connection gets its own thread: an HTTP client may open a new
/// connection while an earlier keep-alive connection is still open, and a
/// stub that read connections one at a time would never answer it.
fn stub(replies: Vec<(u16, &'static str)>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let replies = Arc::new(Mutex::new(replies.into_iter()));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let log = Arc::clone(&log);
            let replies = Arc::clone(&replies);
            std::thread::spawn(move || serve(stream, &log, &replies));
        }
    });
    (url, seen)
}

fn serve(
    stream: TcpStream,
    log: &Mutex<Vec<String>>,
    replies: &Mutex<std::vec::IntoIter<(u16, &'static str)>>,
) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                break;
            }
        }
        // Record and take the reply under one lock, so the log order is the
        // order in which replies were handed out.
        let (status, body) = {
            let mut log = log.lock().unwrap();
            log.push(line.trim().to_string());
            replies
                .lock()
                .unwrap()
                .next()
                .unwrap_or((500, r#"{"error":"stub exhausted"}"#))
        };
        let reply = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if reader.get_mut().write_all(reply.as_bytes()).is_err() {
            return;
        }
    }
}

fn admin(url: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
        .args(["--url", url, "--timeout", "5"])
        .args(args)
        .env("RDNS_API_TOKEN", "list-token")
        .output()
        .unwrap()
}

const CHANGED: (u16, &str) = (
    412,
    r#"{"error":"zone changed since the first page; start the listing again","code":"listing_changed","request_id":"stub-412"}"#,
);

#[test]
fn list_all_starts_again_when_the_zone_changes_between_pages() {
    let (url, seen) = stub(vec![
        (200, r#"{"items":[{"id":1}],"next_cursor":"c1"}"#),
        CHANGED,
        (200, r#"{"items":[{"id":2}],"next_cursor":"c2"}"#),
        (200, r#"{"items":[{"id":3}],"next_cursor":null}"#),
    ]);
    let output = admin(
        &url,
        &["records", "list", "example.test", "--all", "--limit", "1"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({"items": [{"id": 2}, {"id": 3}], "next_cursor": null})
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert!(
        seen[1].contains("cursor=c1") && !seen[2].contains("cursor="),
        "{seen:?}"
    );
}

#[test]
fn list_all_gives_up_after_three_attempts() {
    let (url, seen) = stub(vec![
        (200, r#"{"items":[],"next_cursor":"c"}"#),
        CHANGED,
        (200, r#"{"items":[],"next_cursor":"c"}"#),
        CHANGED,
        (200, r#"{"items":[],"next_cursor":"c"}"#),
        CHANGED,
    ]);
    let output = admin(&url, &["records", "list", "example.test", "--all"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("412"), "{stderr}");
    assert!(
        stderr.contains("code: listing_changed") && stderr.contains("request_id: stub-412"),
        "{stderr}"
    );
    assert_eq!(seen.lock().unwrap().len(), 6);
}

/// MGMT-025: a failed command prints the server's message, stable code,
/// field and request ID on stderr, prints nothing on stdout, and exits 1:
/// a read, a page of a list, the zone read before a write, and an import.
#[test]
fn a_failed_request_prints_the_code_field_and_request_id_and_exits_one() {
    let dir = std::env::temp_dir().join(format!("rdns-admin-errors-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let document = dir.join("zone.json");
    std::fs::write(
        &document,
        r#"{"format":"secure-dns-manager.zone-export","version":1,"exported_at":"2026-11-05T00:00:00Z","zone":{"name":"errors.example.","active":false,"soa":{"mname":"ns1.errors.example.","rname":"hostmaster.errors.example.","serial":1,"refresh":3600,"retry":900,"expire":604800,"minimum":300,"ttl":3600}},"records":[]}"#,
    )
    .unwrap();
    let document = document.to_str().unwrap();
    let cases = [
        (
            vec!["zones", "get", "missing.test"],
            (
                404,
                r#"{"error":"zone not found","code":"zone_not_found","request_id":"req-get-1"}"#,
            ),
            5,
            "API returned HTTP 404 Not Found: zone not found (code: zone_not_found, request_id: req-get-1)",
        ),
        (
            vec!["zones", "list", "--sort", "name"],
            (
                400,
                r#"{"error":"q must be printable ASCII","code":"invalid_search","field":"q","request_id":"req-list-2"}"#,
            ),
            1,
            "API returned HTTP 400 Bad Request: q must be printable ASCII (code: invalid_search, field: q, request_id: req-list-2)",
        ),
        (
            vec![
                "records",
                "create",
                "missing.test",
                "--name",
                "www.missing.test.",
                "--type",
                "A",
                "--rdata",
                "192.0.2.1",
            ],
            (
                404,
                r#"{"error":"zone not found","code":"zone_not_found","request_id":"req-write-3"}"#,
            ),
            5,
            "could not read current zone revision: API returned HTTP 404 Not Found: zone not found (code: zone_not_found, request_id: req-write-3)",
        ),
        (
            vec![
                "zones",
                "import",
                "apply",
                document,
                "--mode",
                "create",
                "--plan-hash",
                "sha256:00",
                "--preview-id",
                "prev_00000000000000000000000000000000",
            ],
            (
                409,
                r#"{"error":"zone already exists; choose replace and review its preview","code":"zone_exists","request_id":"req-import-4"}"#,
            ),
            4,
            "API returned HTTP 409 Conflict: zone already exists; choose replace and review its preview (code: zone_exists, request_id: req-import-4)",
        ),
    ];
    for (args, reply, expected_code, expected) in cases {
        let (url, _) = stub(vec![reply]);
        let output = admin(&url, &args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{args:?}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(stderr.trim(), format!("rdns-admin: {expected}"), "{args:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The query parameters of a recorded request line, in order.
fn query(line: &str) -> Vec<(String, String)> {
    let target = line.split(' ').nth(1).unwrap();
    let query = target.split_once('?').map_or("", |(_, query)| query);
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap();
            (key.to_string(), value.to_string())
        })
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

#[test]
fn list_all_sends_the_sort_with_every_cursor() {
    let (url, seen) = stub(vec![
        (200, r#"{"items":[{"id":3}],"next_cursor":"c1"}"#),
        (200, r#"{"items":[{"id":1}],"next_cursor":"c2"}"#),
        (200, r#"{"items":[{"id":2}],"next_cursor":null}"#),
    ]);
    let output = admin(
        &url,
        &[
            "records",
            "list",
            "example.test",
            "--all",
            "--limit",
            "1",
            "--sort",
            "-ttl",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        printed["items"],
        serde_json::json!([{"id": 3}, {"id": 1}, {"id": 2}])
    );
    let seen = seen.lock().unwrap();
    let sent: Vec<Vec<(String, String)>> = seen.iter().map(|line| query(line)).collect();
    assert_eq!(
        sent,
        vec![
            pairs(&[("limit", "1"), ("sort", "-ttl")]),
            pairs(&[("limit", "1"), ("sort", "-ttl"), ("cursor", "c1")]),
            pairs(&[("limit", "1"), ("sort", "-ttl"), ("cursor", "c2")]),
        ],
        "{seen:?}"
    );
}

#[test]
fn every_sort_value_reaches_the_api_unchanged() {
    for (resource, sorts) in [
        (
            &["records", "list", "example.test"][..],
            &[
                "name", "-name", "type", "-type", "ttl", "-ttl", "active", "-active",
            ][..],
        ),
        (
            &["zones", "list"][..],
            &["name", "-name", "active", "-active"][..],
        ),
    ] {
        for sort in sorts {
            // Both spellings: a separate value starting with "-", and "=".
            for args in [vec!["--sort", sort], vec![]] {
                let joined = format!("--sort={sort}");
                let args: Vec<&str> = if args.is_empty() {
                    vec![joined.as_str()]
                } else {
                    args
                };
                let (url, seen) = stub(vec![(200, r#"{"items":[],"next_cursor":null}"#)]);
                let all: Vec<&str> = resource.iter().copied().chain(args).collect();
                let output = admin(&url, &all);
                assert!(
                    output.status.success(),
                    "{all:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(
                    query(&seen.lock().unwrap()[0]),
                    pairs(&[("sort", sort)]),
                    "{all:?}"
                );
            }
        }
    }
}

#[test]
fn list_flags_are_bounded_and_cursor_excludes_all() {
    let (url, seen) = stub(Vec::new());
    for args in [
        &["zones", "list", "--limit", "0"][..],
        &["zones", "list", "--limit", "1001"],
        &["zones", "list", "--all", "--cursor", "c"],
        &["zones", "list", "--sort", "ttl"],
        &["zones", "list", "--sort", "type"],
        &["zones", "list", "--sort", "size"],
        &["records", "list", "example.test", "--sort", "rdata"],
        &["records", "list", "example.test", "--sort", "NAME"],
        &["records", "list", "example.test", "--sort", "+name"],
        &["records", "list", "example.test", "--sort", "--name"],
        &["records", "list", "example.test", "--sort", ""],
    ] {
        assert!(!admin(&url, args).status.success(), "{args:?}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "invalid flags reached the API"
    );
}

#[test]
fn the_stub_answers_a_new_connection_while_an_earlier_one_stays_open() {
    let (url, _) = stub(vec![(200, r#"{"items":[],"next_cursor":null}"#)]);
    let address = url.trim_start_matches("http://");
    // An idle keep-alive connection, as an HTTP client's pool may hold.
    let _idle = TcpStream::connect(address).unwrap();
    let mut active = TcpStream::connect(address).unwrap();
    active
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    active
        .write_all(b"GET /api/v1/zones HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    let mut status = String::new();
    BufReader::new(active)
        .read_line(&mut status)
        .expect("the stub must answer while another connection is open");
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
}
