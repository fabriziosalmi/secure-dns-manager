//! MGMT-024 retry policy: `rdns-admin` never resends a write on its own.
//!
//! A stub API answers reads with a zone ETag and, for every write, reads the
//! whole request and closes the connection without replying, so the client
//! cannot know whether the write was applied. Each write must reach the API
//! exactly once.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};

const ETAG: &str = "\"zone-3-revision-8\"";

fn serve(listener: TcpListener, writes: Arc<Mutex<Vec<String>>>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { return };
        let writes = Arc::clone(&writes);
        std::thread::spawn(move || handle(stream, &writes));
    }
}

fn handle(stream: TcpStream, writes: &Mutex<Vec<String>>) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let mut length = 0usize;
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).unwrap_or(0) == 0 {
                return;
            }
            if header == "\r\n" {
                break;
            }
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let mut parts = request_line.split_whitespace();
        let (method, path) = (parts.next().unwrap(), parts.next().unwrap());
        if method == "GET" {
            let body = "{}";
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {ETAG}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            reader.get_mut().write_all(reply.as_bytes()).unwrap();
            continue;
        }
        writes.lock().unwrap().push(format!("{method} {path}"));
        // Drop the connection: the response to this write is lost.
        return;
    }
}

#[test]
fn a_write_whose_response_is_lost_is_sent_exactly_once() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let writes = Arc::new(Mutex::new(Vec::new()));
    let server_writes = Arc::clone(&writes);
    std::thread::spawn(move || serve(listener, server_writes));

    let dir = std::env::temp_dir().join(format!("rdns-admin-retry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let document = dir.join("zone.json");
    std::fs::write(
        &document,
        r#"{"format":"secure-dns-manager.zone-export","version":1,"exported_at":"2026-11-05T00:00:00Z","zone":{"name":"retry.example.","active":false,"soa":{"mname":"ns1.retry.example.","rname":"hostmaster.retry.example.","serial":1,"refresh":3600,"retry":900,"expire":604800,"minimum":300,"ttl":3600}},"records":[]}"#,
    )
    .unwrap();
    let document = document.to_str().unwrap();

    let commands: [&[&str]; 7] = [
        &[
            "zones",
            "create",
            "retry.example.",
            "--mname",
            "ns1.retry.example.",
            "--rname",
            "hostmaster.retry.example.",
        ],
        &["zones", "update", "retry.example.", "--refresh", "1800"],
        &["zones", "delete", "retry.example.", "--yes"],
        &[
            "records",
            "create",
            "retry.example.",
            "--name",
            "www.retry.example.",
            "--type",
            "TXT",
            "--rdata",
            "\"x\"",
        ],
        &["records", "update", "retry.example.", "7", "--ttl", "600"],
        &["records", "delete", "retry.example.", "7", "--yes"],
        &[
            "zones",
            "import",
            "apply",
            document,
            "--mode",
            "replace",
            "--plan-hash",
            "sha256:reviewed",
            "--preview-id",
            "prev_reviewed1234567890abcdef12345678",
            "--if-match",
            ETAG,
        ],
    ];
    for args in commands {
        let before = writes.lock().unwrap().len();
        let output = Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
            .args(["--url", &url, "--timeout", "5"])
            .args(args)
            .env("RDNS_API_TOKEN", "retry-policy-token")
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "{args:?} must fail when the response is lost"
        );
        let sent = writes.lock().unwrap()[before..].to_vec();
        assert_eq!(
            sent.len(),
            1,
            "{args:?}: {sent:?}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
