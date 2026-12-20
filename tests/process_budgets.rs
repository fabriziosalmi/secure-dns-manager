//! Process-level checks that need the real `rdns` binary and its listener
//! wiring in `server::run`, not listener functions given a shared budget.

use rdns_server::protocol::header::Header;
use rdns_server::protocol::message::Message;
use rdns_server::protocol::name::DnsName;
use rdns_server::protocol::opcode::Opcode;
use rdns_server::protocol::rcode::Rcode;
use rdns_server::protocol::record::{Question, RecordClass, RecordType};
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn query(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    Message {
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
            name: DnsName::from_str(name).unwrap(),
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
    .encode()
}

/// The group the spawned server drops to when the tests run as root: the
/// primary group of `nobody` as the system resolves it. It is `nobody` on
/// macOS and `nogroup` on Debian and Ubuntu, where a fixed `group = "nobody"`
/// makes a root server refuse to start (`Group 'nobody' not found`).
fn primary_group_of_nobody() -> String {
    let user = nix::unistd::User::from_name("nobody")
        .expect("look up user nobody")
        .expect("user nobody exists");
    nix::unistd::Group::from_gid(user.gid)
        .expect("look up the primary group of nobody")
        .expect("the primary group of nobody exists")
        .name
}

/// The port is released before rdns binds it; a parallel process may take
/// it, which `wait_ready` detects, and the caller then retries.
fn unused_udp_port() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Every listener answers an NXNAME query (RFC 9824) on its synchronous
/// path, which uses no cache-miss budget.
fn wait_ready(server: &mut Server, listeners: &[SocketAddr]) -> bool {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    for (index, listener) in listeners.iter().enumerate() {
        let id = 0x7000 + index as u16;
        loop {
            if Instant::now() > deadline || server.child.try_wait().unwrap().is_some() {
                return false;
            }
            client
                .send_to(
                    &query(id, "ready.test.", RecordType::Unknown(128)),
                    listener,
                )
                .unwrap();
            let mut packet = [0u8; 512];
            if let Ok((len, from)) = client.recv_from(&mut packet)
                && from == *listener
                && Message::decode(&packet[..len]).is_ok_and(|m| m.header.id == id)
            {
                break;
            }
        }
    }
    true
}

fn start_resolver(
    upstream: SocketAddr,
    listeners: &[SocketAddr],
    udp_max_inflight: usize,
) -> Server {
    let dir = std::env::temp_dir().join(format!(
        "rdns-process-budget-{}-{}",
        std::process::id(),
        listeners[0].port()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let udp = listeners
        .iter()
        .map(|address| format!("\"{address}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let nobody_group = primary_group_of_nobody();
    let config = format!(
        r#"[server]
mode = "resolver"
user = "nobody"
group = "{nobody_group}"
pidfile = "{dir}/rdns.pid"

[limits]
udp_max_inflight = {udp_max_inflight}

[listeners]
udp = [{udp}]
tcp = []

[resolver]
forwarders = ["{upstream}"]
dnssec = false

[control]
socket = "{dir}/control.sock"

[metrics]
enabled = false

[logging]
level = "warn"
format = "text"

[security]
sandbox = false
rate_limit = 0
allow_recursion = ["127.0.0.0/8"]
"#,
        dir = dir.display()
    );
    let config_path = dir.join("rdns.toml");
    std::fs::write(&config_path, config).unwrap();
    let log = std::fs::File::create(dir.join("rdns.log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_rdns"))
        .arg("-c")
        .arg(&config_path)
        .env("RDNS_LOCK_PATH", dir.join("rdns.lock"))
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    Server { child, dir }
}

/// Wait for a query for `name` at the mock upstream, ignoring others
/// (for example retransmissions of an earlier query).
fn upstream_receives(
    upstream: &UdpSocket,
    name: &str,
    within: Duration,
) -> Option<(Message, SocketAddr)> {
    let deadline = Instant::now() + within;
    let mut packet = [0u8; 2048];
    while Instant::now() < deadline {
        upstream
            .set_read_timeout(Some(
                deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1)),
            ))
            .unwrap();
        let Ok((len, from)) = upstream.recv_from(&mut packet) else {
            continue;
        };
        if let Ok(message) = Message::decode(&packet[..len])
            && message
                .questions
                .first()
                .is_some_and(|q| q.name.to_dotted() == name)
        {
            return Some((message, from));
        }
    }
    None
}

#[test]
fn udp_listeners_share_one_process_wide_cache_miss_budget() {
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let (mut server, listeners) = (0..3)
        .find_map(|_| {
            let listeners = [unused_udp_port(), unused_udp_port()];
            let mut server = start_resolver(upstream_addr, &listeners, 1);
            wait_ready(&mut server, &listeners).then_some((server, listeners))
        })
        .expect("rdns should start and answer on both UDP listeners");
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // The first cache miss takes the only process-wide permit and stays
    // pending at the upstream.
    client
        .send_to(
            &query(0x5101, "first.budget.test.", RecordType::A),
            listeners[0],
        )
        .unwrap();
    let (first, first_peer) =
        upstream_receives(&upstream, "first.budget.test.", Duration::from_secs(2))
            .expect("the first cache miss should be forwarded");

    // A cache miss on the other listener finds no permit and is dropped.
    client
        .send_to(
            &query(0x5102, "second.budget.test.", RecordType::A),
            listeners[1],
        )
        .unwrap();
    assert!(
        upstream_receives(&upstream, "second.budget.test.", Duration::from_millis(500)).is_none(),
        "a second UDP listener must not have its own cache-miss budget"
    );

    // Answering the first query releases the permit for every listener.
    let mut answer = first.clone();
    answer.header.qr = true;
    answer.header.ra = true;
    upstream.send_to(&answer.encode(), first_peer).unwrap();
    let mut packet = [0u8; 512];
    let (len, _) = client
        .recv_from(&mut packet)
        .expect("the first query should be answered");
    assert_eq!(Message::decode(&packet[..len]).unwrap().header.id, 0x5101);
    let recovered = (0..20).any(|attempt| {
        client
            .send_to(
                &query(0x5110 + attempt, "third.budget.test.", RecordType::A),
                listeners[1],
            )
            .unwrap();
        upstream_receives(&upstream, "third.budget.test.", Duration::from_millis(200)).is_some()
    });
    assert!(
        recovered,
        "the released permit must serve the other listener"
    );

    let _ = server.child.kill();
}

/// T5 (MGMT-A-12, SEC-003): Starting the real binary with the API enabled and a
/// 10-byte token must exit non-zero within a bounded time; stderr names the
/// environment variable, never its value; stdout and stderr never contain
/// "rDNS ready" or "DNS management API started".
#[test]
fn t5_startup_with_short_api_token_fails_before_listeners_bind() {
    let dir = std::env::temp_dir().join(format!(
        "rdns-startup-token-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let nobody_group = primary_group_of_nobody();
    let config = format!(
        r#"[server]
mode = "authoritative"
user = "nobody"
group = "{nobody_group}"
pidfile = "{dir}/rdns.pid"

[listeners]
udp = []
tcp = []

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_TEST_DB_URL"

[api]
enabled = true
address = "127.0.0.1:{port}"
token_env = "RDNS_TEST_SHORT_TOKEN"

[control]
socket = "{dir}/c"

[metrics]
enabled = false

[logging]
level = "info"
format = "text"

[security]
sandbox = false
"#,
        dir = dir.display()
    );
    let cfg_path = dir.join("rdns.toml");
    std::fs::write(&cfg_path, config).unwrap();

    let short_token = "10bytestok"; // exactly 10 bytes (< 32 bytes)
    let output = Command::new(env!("CARGO_BIN_EXE_rdns"))
        .arg("-c")
        .arg(&cfg_path)
        .env(
            "RDNS_TEST_DB_URL",
            "postgres://unused:unused@127.0.0.1:1/unused",
        )
        .env("RDNS_TEST_SHORT_TOKEN", short_token)
        .env("RDNS_LOCK_PATH", dir.join("rdns.lock"))
        .output()
        .expect("rdns should execute");

    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !output.status.success(),
        "process must exit non-zero when token is shorter than 32 bytes"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");

    assert!(
        stderr.contains("RDNS_TEST_SHORT_TOKEN"),
        "stderr must name the environment variable: {stderr}"
    );
    assert!(
        !combined.contains("rDNS ready"),
        "stdout and stderr must never contain 'rDNS ready': {combined}"
    );
    assert!(
        !combined.contains("DNS management API started"),
        "stdout and stderr must never contain 'DNS management API started': {combined}"
    );
    assert!(
        !combined.contains(short_token),
        "stdout and stderr must never contain the token value: {combined}"
    );
}
