//! T3 and T4: rdns-admin delete confirmation order, ETag pinning, and race handling.
//!
//! T3 proves that `rdns-admin zones delete` and `records delete` read the target
//! and pin its ETag before prompting the operator. When the zone changes while
//! the prompt is open, the DELETE sends the old ETag, fails with 412, and exits
//! non-zero.
//!
//! T4 proves that `--yes` and `--if-match <etag>` still read the target, skip
//! the prompt, and send exactly the specified ETag and `confirm` parameter.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Debug)]
struct RequestRecord {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

struct StubServer {
    url: String,
    requests: Arc<Mutex<Vec<RequestRecord>>>,
    revision: Arc<AtomicU64>,
    get_received: Arc<AtomicBool>,
}

impl StubServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let revision = Arc::new(AtomicU64::new(1));
        let get_received = Arc::new(AtomicBool::new(false));

        let s_requests = Arc::clone(&requests);
        let s_revision = Arc::clone(&revision);
        let s_get_received = Arc::clone(&get_received);

        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let reqs = Arc::clone(&s_requests);
                let rev = Arc::clone(&s_revision);
                let get_rx = Arc::clone(&s_get_received);
                thread::spawn(move || handle_client(stream, reqs, rev, get_rx));
            }
        });

        Self {
            url: format!("http://127.0.0.1:{port}"),
            requests,
            revision,
            get_received,
        }
    }
}

fn handle_client(
    stream: TcpStream,
    requests: Arc<Mutex<Vec<RequestRecord>>>,
    revision: Arc<AtomicU64>,
    get_received: Arc<AtomicBool>,
) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let mut headers = HashMap::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let name = k.trim().to_ascii_lowercase();
                let value = v.trim().to_string();
                if name == "content-length" {
                    content_length = value.parse().unwrap_or(0);
                }
                headers.insert(name, value);
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            let _ = reader.read_exact(&mut body);
        }

        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let (method, path) = (parts[0].to_string(), parts[1].to_string());
        requests.lock().unwrap().push(RequestRecord {
            method: method.clone(),
            path: path.clone(),
            headers: headers.clone(),
        });

        let current_rev = revision.load(Ordering::SeqCst);
        let etag = format!("\"zone-1-revision-{current_rev}\"");

        if method == "GET" {
            get_received.store(true, Ordering::SeqCst);
            let resp_body = if path.starts_with("/api/v1/zones/") && path.contains("/records/") {
                // Single record
                r#"{"id":7,"zone_id":1,"name":"www.z.","rtype":"A","rclass":"IN","ttl":300,"rdata":"192.0.2.1","active":true}"#
            } else if path.ends_with("/records") || path.contains("/records?") {
                // Record list
                r#"{"items":[],"next_cursor":null}"#
            } else {
                // Zone
                r#"{"id":1,"name":"z","soa_serial":2026110701,"active":true,"revision":1,"etag":"\"zone-1-revision-1\""}"#
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = reader.get_mut().write_all(reply.as_bytes());
            continue;
        }

        if method == "DELETE" {
            let req_if_match = headers.get("if-match").map(|s| s.as_str()).unwrap_or("");
            if req_if_match == etag || req_if_match == "\"zone-1-revision-99\"" {
                let reply =
                    format!("HTTP/1.1 204 No Content\r\nETag: {etag}\r\nContent-Length: 0\r\n\r\n");
                let _ = reader.get_mut().write_all(reply.as_bytes());
            } else {
                let err_body = r#"{"error":"zone ETag is stale; read the zone again before retrying","code":"precondition_failed","request_id":"00000000000000000000000000000001"}"#;
                let reply = format!(
                    "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{err_body}",
                    err_body.len()
                );
                let _ = reader.get_mut().write_all(reply.as_bytes());
            }
            return;
        }

        let _ = reader
            .get_mut()
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        return;
    }
}

/// T3: rdns-admin zones delete z race test against stub server.
/// Proves that the GET happens before the prompt, the ETag is pinned to rev 1,
/// the stub changes to rev 2 during the prompt, and the DELETE carrying rev 1 fails 412.
#[test]
fn t3_cli_zone_delete_race_pins_read_etag_and_fails_on_stale_revision() {
    let stub = StubServer::start();

    let mut child = Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
        .args(["--url", &stub.url, "--timeout", "5", "zones", "delete", "z"])
        .env("RDNS_API_TOKEN", "test-token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until the stub has recorded the GET before answering the prompt
    for _ in 0..100 {
        if stub.get_received.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        stub.get_received.load(Ordering::SeqCst),
        "CLI must perform GET before prompting"
    );

    // Advance stub revision to rev 2 while prompt is open
    stub.revision.store(2, Ordering::SeqCst);

    // Operator answers 'y'
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"y\n");
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        !output.status.success(),
        "CLI must exit non-zero when delete precondition fails"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("precondition_failed") || stderr.contains("412"),
        "stderr must report 412 precondition_failed: {stderr}"
    );

    let requests = stub.requests.lock().unwrap().clone();
    let record_requests: Vec<_> = requests
        .iter()
        .filter(|r| r.path.contains("/records"))
        .collect();
    assert!(
        record_requests.is_empty(),
        "CLI must not request /records when deleting a zone, but sent: {record_requests:?}"
    );
    assert!(
        stderr.contains("z") && stderr.contains("2026110701") && stderr.contains("active: true"),
        "stderr prompt must contain the zone name, serial, and active state: {stderr}"
    );

    let delete_req = requests
        .iter()
        .find(|r| r.method == "DELETE")
        .expect("CLI must have sent DELETE");

    assert_eq!(delete_req.path, "/api/v1/zones/z?confirm=z");
    assert_eq!(
        delete_req.headers.get("if-match").map(|s| s.as_str()),
        Some("\"zone-1-revision-1\""),
        "DELETE must carry the ETag that was read before the prompt"
    );
}

/// T3: rdns-admin records delete z 7 race test against stub server.
#[test]
fn t3_cli_record_delete_race_pins_read_etag_and_fails_on_stale_revision() {
    let stub = StubServer::start();

    let mut child = Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
        .args([
            "--url",
            &stub.url,
            "--timeout",
            "5",
            "records",
            "delete",
            "z",
            "7",
        ])
        .env("RDNS_API_TOKEN", "test-token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until the stub has recorded the GET before answering the prompt
    for _ in 0..100 {
        if stub.get_received.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        stub.get_received.load(Ordering::SeqCst),
        "CLI must perform GET before prompting"
    );

    // Advance stub revision to rev 2 while prompt is open
    stub.revision.store(2, Ordering::SeqCst);

    // Operator answers 'y'
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"y\n");
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        !output.status.success(),
        "CLI must exit non-zero when delete precondition fails"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("precondition_failed") || stderr.contains("412"),
        "stderr must report 412 precondition_failed: {stderr}"
    );

    let requests = stub.requests.lock().unwrap().clone();
    let delete_req = requests
        .iter()
        .find(|r| r.method == "DELETE")
        .expect("CLI must have sent DELETE");

    assert_eq!(delete_req.path, "/api/v1/zones/z/records/7?confirm=7");
    assert_eq!(
        delete_req.headers.get("if-match").map(|s| s.as_str()),
        Some("\"zone-1-revision-1\""),
        "DELETE must carry the ETag that was read before the prompt"
    );
}

/// T4: --yes and --if-match <etag> pins explicit ETag and sends confirm parameter.
#[test]
fn t4_cli_delete_with_yes_and_explicit_if_match() {
    let stub = StubServer::start();

    // Zone delete with --yes and --if-match
    let output = Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
        .args([
            "--url",
            &stub.url,
            "--timeout",
            "5",
            "zones",
            "delete",
            "z",
            "--yes",
            "--if-match",
            "\"zone-1-revision-99\"",
        ])
        .env("RDNS_API_TOKEN", "test-token")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "CLI zones delete must succeed with valid explicit if-match: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Record delete with --yes and --if-match
    let output_rec = Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
        .args([
            "--url",
            &stub.url,
            "--timeout",
            "5",
            "records",
            "delete",
            "z",
            "7",
            "--yes",
            "--if-match",
            "\"zone-1-revision-99\"",
        ])
        .env("RDNS_API_TOKEN", "test-token")
        .output()
        .unwrap();

    assert!(
        output_rec.status.success(),
        "CLI records delete must succeed with valid explicit if-match: {}",
        String::from_utf8_lossy(&output_rec.stderr)
    );

    let requests = stub.requests.lock().unwrap().clone();
    let delete_reqs: Vec<&RequestRecord> =
        requests.iter().filter(|r| r.method == "DELETE").collect();
    assert_eq!(delete_reqs.len(), 2);

    assert_eq!(delete_reqs[0].path, "/api/v1/zones/z?confirm=z");
    assert_eq!(
        delete_reqs[0].headers.get("if-match").map(|s| s.as_str()),
        Some("\"zone-1-revision-99\"")
    );

    assert_eq!(delete_reqs[1].path, "/api/v1/zones/z/records/7?confirm=7");
    assert_eq!(
        delete_reqs[1].headers.get("if-match").map(|s| s.as_str()),
        Some("\"zone-1-revision-99\"")
    );
}
