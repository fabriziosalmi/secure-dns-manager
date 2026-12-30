//! Management API tests over HTTP against the real `rdns` process and a
//! PostgreSQL database. They need `RDNS_TEST_DATABASE_URL` and are ignored by
//! a plain `cargo test`; `tests/api/run.sh` starts a disposable PostgreSQL
//! and runs them.
#![cfg(feature = "postgres")]

use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TOKEN: &str = "api-http-test-token-0123456789abcdef0123456789abcdef";
const RO_TOKEN: &str = "api-http-readonly-token-fedcba9876543210fedcba9876543210";
const DDNS_KEY_NAME: &str = "ddns-key.test.";
/// Base64 of the 32 octets "0123456789abcdef0123456789abcdef".
const DDNS_SECRET_B64: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// The client secret in tests/api/run.sh's Dex configuration.
const OIDC_SECRET: &str = "oidc-test-client-secret";

struct Api {
    child: Child,
    dir: PathBuf,
    base: String,
    client: Client,
}

impl Drop for Api {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn database_url() -> String {
    std::env::var("RDNS_TEST_DATABASE_URL").expect(
        "RDNS_TEST_DATABASE_URL must point at a disposable PostgreSQL; run tests/api/run.sh",
    )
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

/// Every role URL is required: a missing variable fails the test instead of
/// silently skipping it or falling back to another role.
fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set; run tests/api/run.sh"))
}

/// The bootstrap superuser, used only to create databases and run db-init.sql.
fn admin_database_url() -> String {
    required_env("RDNS_TEST_ADMIN_DATABASE_URL")
}

/// The schema owner role `rdns_migrate`.
fn migrate_database_url() -> String {
    required_env("RDNS_TEST_MIGRATE_DATABASE_URL")
}

fn test_app_password() -> String {
    required_env("RDNS_TEST_APP_PASSWORD")
}

fn test_migrate_password() -> String {
    required_env("RDNS_TEST_MIGRATE_PASSWORD")
}

async fn migrate_pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&migrate_database_url())
        .await
        .expect("connect as rdns_migrate")
}

async fn admin_pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&admin_database_url())
        .await
        .expect("connect as the bootstrap superuser")
}

fn unique(prefix: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{prefix}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

async fn start() -> Api {
    start_listening(false).await.0
}

/// The API plus an authoritative UDP listener on a free loopback port.
async fn start_with_dns() -> (Api, u16) {
    start_listening(true).await
}

async fn start_listening(dns: bool) -> (Api, u16) {
    start_listening_with(dns, "").await
}

/// The API plus a UDP listener that accepts TSIG-signed RFC 2136 updates
/// from 127.0.0.1 with the key `DDNS_KEY_NAME`.
async fn start_with_ddns() -> (Api, u16) {
    let transfer = format!(
        r#"
[authoritative.transfer]
enabled = true
allow_update = ["127.0.0.1/32"]
require_tsig = true
allowed_tsig_keys = ["{DDNS_KEY_NAME}"]

[[authoritative.transfer.tsig_keys]]
name = "{DDNS_KEY_NAME}"
algorithm = "hmac-sha256"
secret = "env:RDNS_TEST_DDNS_SECRET"
"#
    );
    start_listening_with(true, &transfer).await
}

/// `start_with_ddns` with online signing (NSEC3 with no salt and no extra
/// iterations, the defaults) and keys in a fresh directory.
async fn start_with_signed_ddns() -> (Api, u16) {
    let keys = std::env::temp_dir().join(unique("ddns-keys"));
    let transfer = format!(
        r#"
[authoritative.transfer]
enabled = true
allow_update = ["127.0.0.1/32"]
require_tsig = true
allowed_tsig_keys = ["{DDNS_KEY_NAME}"]

[[authoritative.transfer.tsig_keys]]
name = "{DDNS_KEY_NAME}"
algorithm = "hmac-sha256"
secret = "env:RDNS_TEST_DDNS_SECRET"

[authoritative.dnssec]
enabled = true
key_directory = "{keys}"
"#,
        keys = keys.display()
    );
    start_listening_with(true, &transfer).await
}

/// The RFC 5155 hashed owner label of `name` with no salt and no extra
/// iterations: base32hex of SHA-1 over the canonical wire form.
fn nsec3_label(name: &str) -> String {
    use sha1::Digest;
    let mut wire = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        wire.push(label.len() as u8);
        wire.extend(label.to_ascii_lowercase().bytes());
    }
    wire.push(0);
    let digest = sha1::Sha1::digest(&wire);
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut bits = 0u32;
    let mut held = 0u32;
    let mut out = String::new();
    for byte in digest {
        bits = (bits << 8) | u32::from(byte);
        held += 8;
        while held >= 5 {
            held -= 5;
            out.push(ALPHABET[((bits >> held) & 31) as usize] as char);
        }
    }
    out
}

async fn start_listening_with(dns: bool, authoritative_extra: &str) -> (Api, u16) {
    start_server("authoritative", dns, authoritative_extra).await
}

async fn start_server(mode: &str, dns: bool, authoritative_extra: &str) -> (Api, u16) {
    start_server_with(
        mode,
        dns,
        authoritative_extra,
        &database_url(),
        |status, _| status == StatusCode::OK,
    )
    .await
}

/// `start_server` against `database_url`, ready once a health reply passes
/// `ready`.
async fn start_server_with(
    mode: &str,
    dns: bool,
    authoritative_extra: &str,
    database_url: &str,
    ready: fn(StatusCode, &Value) -> bool,
) -> (Api, u16) {
    for _ in 0..3 {
        let dns_port = if dns {
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        } else {
            0
        };
        let udp = if dns {
            format!("\"127.0.0.1:{dns_port}\"")
        } else {
            String::new()
        };
        // The port is released before rdns binds it; readiness below
        // detects a lost race and the loop retries with another port.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // Short directory: it also holds the control socket (~104-byte limit).
        let dir = std::env::temp_dir().join(format!(
            "rdns-api-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let nobody_group = primary_group_of_nobody();
        let config = format!(
            r#"[server]
mode = "{mode}"
user = "nobody"
group = "{nobody_group}"
pidfile = "{dir}/rdns.pid"

[listeners]
udp = [{udp}]
tcp = []

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
{authoritative_extra}
[api]
enabled = true
address = "127.0.0.1:{port}"
token_env = "RDNS_TEST_API_TOKEN"
operator_id = "primary-admin"

[[api.tokens]]
id = "auditor-ro"
role = "readonly"
token_env = "RDNS_TEST_RO_TOKEN"

[control]
socket = "{dir}/c"

[metrics]
enabled = false

[logging]
level = "warn"
format = "text"

[security]
sandbox = false
"#,
            dir = dir.display(),
            udp = udp,
            authoritative_extra = authoritative_extra
        );
        std::fs::write(dir.join("rdns.toml"), config).unwrap();
        // rdns logs to stdout; both streams go to rdns.log, which a test
        // reads to match a request ID to its log line.
        let log = std::fs::File::create(dir.join("rdns.log")).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rdns"));
        cmd.arg("-c")
            .arg(dir.join("rdns.toml"))
            .env("RDNS_DATABASE_URL", database_url)
            .env("RDNS_TEST_API_TOKEN", TOKEN)
            .env("RDNS_TEST_RO_TOKEN", RO_TOKEN)
            .env("RDNS_TEST_DDNS_SECRET", DDNS_SECRET_B64)
            .env("RDNS_TEST_OIDC_SECRET", OIDC_SECRET)
            .env("RDNS_LOCK_PATH", dir.join("rdns.lock"));
        let child = cmd
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut api = Api {
            child,
            dir,
            base: format!("http://127.0.0.1:{port}"),
            client: Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline && api.child.try_wait().unwrap().is_none() {
            if let Ok(response) = api
                .client
                .get(format!("{}/api/v1/health", api.base))
                .bearer_auth(TOKEN)
                .send()
                .await
            {
                let status = response.status();
                let body = response.json::<Value>().await.unwrap_or(Value::Null);
                if ready(status, &body) {
                    return (api, dns_port);
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let log = std::fs::read_to_string(api.dir.join("rdns.log")).unwrap_or_default();
        eprintln!("rdns did not become ready on port {port}:\n{log}");
    }
    panic!("rdns management API did not start");
}

struct Reply {
    status: StatusCode,
    etag: Option<String>,
    /// The X-Request-Id response header.
    request_id: Option<String>,
    headers: reqwest::header::HeaderMap,
    body: Value,
    text: String,
}

fn request_id_header(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("x-request-id")
        .map(|value| value.to_str().unwrap().to_string())
}

/// MGMT-025: an error body carries `code`, `field` (or none) and the
/// request ID the X-Request-Id header carries, and no other key than the
/// documented ones.
#[track_caller]
fn assert_error(reply: &Reply, status: StatusCode, code: &str, field: Option<&str>) {
    assert_eq!(reply.status, status, "{}", reply.text);
    assert_eq!(reply.body["code"], code, "{}", reply.text);
    assert_eq!(reply.body["field"].as_str(), field, "{}", reply.text);
    assert!(
        reply.body["error"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "{}",
        reply.text
    );
    let header = reply
        .request_id
        .as_deref()
        .expect("every response carries X-Request-Id");
    assert_eq!(reply.body["request_id"], header, "{}", reply.text);
    for key in reply.body.as_object().unwrap().keys() {
        assert!(
            ["error", "code", "field", "params", "request_id"].contains(&key.as_str()),
            "undocumented key {key}: {}",
            reply.text
        );
    }
}

impl Api {
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        if_match: Option<&str>,
    ) -> Reply {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(TOKEN);
        if let Some(etag) = if_match {
            request = request.header("If-Match", etag);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let etag = response
            .headers()
            .get("etag")
            .map(|value| value.to_str().unwrap().to_string());
        let request_id = request_id_header(&response);
        let headers = response.headers().clone();
        let text = response.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Reply {
            status,
            etag,
            request_id,
            headers,
            body,
            text,
        }
    }

    async fn create_zone(&self, name: &str) -> Reply {
        let reply = self
            .call(
                Method::POST,
                "/api/v1/zones",
                Some(json!({"name": name, "soa_mname": format!("ns1.{name}"), "soa_rname": format!("hostmaster.{name}")})),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        reply
    }

    async fn zone(&self, name: &str) -> Reply {
        let reply = self
            .call(Method::GET, &format!("/api/v1/zones/{name}"), None, None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        reply
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn every_route_requires_the_bearer_token_and_does_not_reveal_whether_a_zone_exists() {
    let api = start().await;
    let zone = format!("{}.example.", unique("auth"));
    api.create_zone(&zone).await;
    let existing = zone.trim_end_matches('.');
    // Every route and method the API serves, for an existing and a missing
    // zone and record.
    let mut routes = vec![
        (Method::GET, "/api/v1/capabilities".to_string()),
        (Method::GET, "/api/v1/health".to_string()),
        (Method::GET, "/api/v1/runtime/stats".to_string()),
        (Method::GET, "/api/v1/zones".to_string()),
        (Method::POST, "/api/v1/zones".to_string()),
        (Method::GET, "/api/v1/forward-zones".to_string()),
        (
            Method::PUT,
            "/api/v1/forward-zones/corp.example".to_string(),
        ),
        (
            Method::DELETE,
            "/api/v1/forward-zones/corp.example".to_string(),
        ),
        (Method::GET, "/api/v1/auth/session".to_string()),
        (Method::DELETE, "/api/v1/auth/session".to_string()),
        (Method::GET, "/api/v1/auth/sessions".to_string()),
        (Method::DELETE, "/api/v1/auth/sessions/1".to_string()),
        // Shaped like a session token's route, but not a sign-in route.
        (Method::GET, "/api/v1/auth/oidc".to_string()),
        (Method::POST, "/api/v1/imports/convert".to_string()),
        (Method::POST, "/api/v1/imports/validate".to_string()),
        (Method::POST, "/api/v1/imports".to_string()),
    ];
    for zone_path in [existing.to_string(), "missing-zone.example".to_string()] {
        let base = format!("/api/v1/zones/{zone_path}");
        for method in [Method::GET, Method::PATCH, Method::DELETE] {
            routes.push((method, base.clone()));
        }
        routes.push((Method::GET, format!("{base}/export")));
        routes.push((Method::GET, format!("{base}/records")));
        routes.push((Method::POST, format!("{base}/records")));
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            routes.push((method, format!("{base}/records/1")));
        }
    }
    // An unknown route or method is answered only after authentication.
    routes.push((Method::GET, "/api/v1/no-such-route".to_string()));
    routes.push((Method::PATCH, "/api/v1/health".to_string()));
    let mut bodies = std::collections::BTreeSet::new();
    for (method, path) in routes {
        for authorization in [
            None,
            Some("Bearer wrong-token-value"),
            Some("Bearer rdns_session_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            Some(&*format!("Basic {TOKEN}")),
        ] {
            let mut request = api
                .client
                .request(method.clone(), format!("{}{path}", api.base));
            if let Some(value) = authorization {
                request = request.header("Authorization", value);
            }
            let response = request.send().await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path} with {authorization:?}"
            );
            let header = request_id_header(&response).expect("401 carries X-Request-Id");
            let mut body: Value = response.json().await.unwrap();
            // MGMT-025: the request ID is the only part that differs, and the
            // body holds nothing but the message, the code and that ID.
            assert_eq!(body["request_id"], header);
            body.as_object_mut().unwrap().remove("request_id");
            bodies.insert(body.to_string());
        }
    }
    assert_eq!(
        bodies.into_iter().collect::<Vec<_>>(),
        [json!({"error": "unauthorized", "code": "unauthorized"}).to_string()],
        "unauthorized responses must not differ by route or zone"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn stale_or_missing_preconditions_change_nothing() {
    let api = start().await;
    let zone = format!("{}.example.", unique("stale"));
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let created = api.create_zone(&zone).await;
    let first_etag = created.etag.clone().unwrap();

    let updated = api
        .call(
            Method::PATCH,
            &path,
            Some(json!({"soa_refresh": 1800})),
            Some(&first_etag),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);
    let current = api.zone(&zone).await;

    let missing = api
        .call(
            Method::PATCH,
            &path,
            Some(json!({"soa_refresh": 1200})),
            None,
        )
        .await;
    assert_eq!(
        missing.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        missing.text
    );
    let stale = api
        .call(
            Method::PATCH,
            &path,
            Some(json!({"soa_refresh": 1200})),
            Some(&first_etag),
        )
        .await;
    assert_eq!(
        stale.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        stale.text
    );
    let stale_record = api
        .call(
            Method::POST,
            &format!("{path}/records"),
            Some(json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "192.0.2.1"})),
            Some(&first_etag),
        )
        .await;
    assert_eq!(
        stale_record.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        stale_record.text
    );

    let after = api.zone(&zone).await;
    assert_eq!(
        after.etag, current.etag,
        "a rejected write moved the revision"
    );
    assert_eq!(after.body["soa_refresh"], 1800);
    assert_eq!(after.body["soa_serial"], current.body["soa_serial"]);
    let records = api
        .call(Method::GET, &format!("{path}/records"), None, None)
        .await;
    assert_eq!(
        records.body["items"],
        json!([]),
        "a rejected record write persisted"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_no_op_update_keeps_revision_and_serial() {
    let api = start().await;
    let zone = format!("{}.example.", unique("noop"));
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let created = api.create_zone(&zone).await;
    let refresh = created.body["soa_refresh"].clone();

    let same = api
        .call(
            Method::PATCH,
            &path,
            Some(json!({"soa_refresh": refresh})),
            created.etag.as_deref(),
        )
        .await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.text);
    assert_eq!(same.etag, created.etag);
    let after = api.zone(&zone).await;
    assert_eq!(after.etag, created.etag);
    assert_eq!(after.body["soa_serial"], created.body["soa_serial"]);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn an_exhausted_zone_revision_fails_closed_instead_of_wrapping() {
    let api = start().await;
    let zone = format!("{}.example.", unique("exhausted"));
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    sqlx::query("UPDATE zones SET revision = $1 WHERE name = $2")
        .bind(i64::MAX)
        .bind(&zone)
        .execute(&pool)
        .await
        .unwrap();
    let before = api.zone(&zone).await;

    let zone_write = api
        .call(
            Method::PATCH,
            &path,
            Some(json!({"soa_refresh": 1800})),
            before.etag.as_deref(),
        )
        .await;
    assert_eq!(
        zone_write.status,
        StatusCode::CONFLICT,
        "{}",
        zone_write.text
    );
    let record_write = api
        .call(
            Method::POST,
            &format!("{path}/records"),
            Some(json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "192.0.2.1"})),
            before.etag.as_deref(),
        )
        .await;
    assert_eq!(
        record_write.status,
        StatusCode::CONFLICT,
        "{}",
        record_write.text
    );

    let after = api.zone(&zone).await;
    assert_eq!(after.etag, before.etag, "the revision changed or wrapped");
    assert_eq!(after.body, before.body);
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM zones WHERE name = $1")
        .bind(&zone)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(revision, i64::MAX);
    let records = api
        .call(Method::GET, &format!("{path}/records"), None, None)
        .await;
    assert_eq!(records.body["items"], json!([]));
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn unknown_fields_are_rejected_and_nothing_is_written() {
    let api = start().await;
    let zone = format!("{}.example.", unique("unknown"));
    let rejected = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({"name": zone, "soa_mname": format!("ns1.{zone}"), "soa_rname": format!("hostmaster.{zone}"), "actve": true})),
            None,
        )
        .await;
    assert!(
        rejected.status.is_client_error(),
        "{} {}",
        rejected.status,
        rejected.text
    );
    let missing = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            None,
            None,
        )
        .await;
    assert_eq!(
        missing.status,
        StatusCode::NOT_FOUND,
        "a rejected body created the zone"
    );

    let created = api.create_zone(&zone).await;
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let record = api
        .call(
            Method::POST,
            &format!("{path}/records"),
            Some(json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "192.0.2.1", "zone_id": 1})),
            created.etag.as_deref(),
        )
        .await;
    assert!(
        record.status.is_client_error(),
        "{} {}",
        record.status,
        record.text
    );
    assert_eq!(api.zone(&zone).await.etag, created.etag);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_database_failure_is_reported_without_database_details() {
    let api = start().await;
    let zone = format!("{}.example.", unique("dbfail"));
    api.create_zone(&zone).await;
    let pool = migrate_pool().await;
    sqlx::query("ALTER TABLE records RENAME TO records_unavailable")
        .execute(&pool)
        .await
        .unwrap();
    let failed = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{}/records", zone.trim_end_matches('.')),
            None,
            None,
        )
        .await;
    sqlx::query("ALTER TABLE records_unavailable RENAME TO records")
        .execute(&pool)
        .await
        .unwrap();
    assert_error(&failed, StatusCode::INTERNAL_SERVER_ERROR, "internal", None);
    assert_eq!(failed.body["error"], "internal server error");
    let lowered = failed.text.to_ascii_lowercase();
    for leak in [
        "records",
        "relation",
        "does not exist",
        "postgres",
        "sqlx",
        "sqlstate",
        "42p01",
    ] {
        assert!(
            !lowered.contains(leak),
            "error body leaks {leak}: {}",
            failed.text
        );
    }
    // The server log names the same request ID and the SQLSTATE, so an
    // operator can find the failure, and holds no SQL, database message or
    // connection string.
    let request_id = failed.request_id.clone().unwrap();
    let log_path = api.dir.join("rdns.log");
    let deadline = Instant::now() + Duration::from_secs(5);
    let log = loop {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains(&request_id) || Instant::now() > deadline {
            break log;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let line = log
        .lines()
        .find(|line| line.contains(&request_id))
        .unwrap_or_else(|| panic!("no log line names request {request_id}"));
    assert!(line.contains("sqlstate=42P01"), "{line}");
    let lowered_log = log.to_ascii_lowercase();
    for leak in [
        "records_unavailable",
        "relation",
        "does not exist",
        "select ",
    ] {
        assert!(!lowered_log.contains(leak), "the server log leaks {leak}");
    }
    let url = database_url();
    let password = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@'))
        .and_then(|(credentials, _)| credentials.split_once(':'))
        .map(|(_, password)| password.to_string())
        .expect("the test database URL has a password");
    // Never printed: the assertion names the leak, not the value.
    assert!(
        !log.contains(&password) && !log.contains(&url),
        "the server log contains the database password or URL"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_duplicate_zone_is_a_conflict_without_database_details() {
    let api = start().await;
    let zone = format!("{}.example.", unique("duplicate"));
    api.create_zone(&zone).await;
    let duplicate = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({"name": zone, "soa_mname": format!("ns1.{zone}"), "soa_rname": format!("hostmaster.{zone}")})),
            None,
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT, "{}", duplicate.text);
    assert_eq!(duplicate.body["field"], "name", "{}", duplicate.text);
    let lowered = duplicate.text.to_ascii_lowercase();
    for leak in [
        "duplicate key",
        "zones_name",
        "constraint",
        "postgres",
        "sqlx",
        "sqlstate",
        "23505",
    ] {
        assert!(
            !lowered.contains(leak),
            "conflict body leaks {leak}: {}",
            duplicate.text
        );
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn zone_validation_errors_name_the_field_they_reject() {
    let api = start().await;
    let zone = format!("{}.example.", unique("fields"));
    let valid = json!({"name": zone, "soa_mname": format!("ns1.{zone}"), "soa_rname": format!("hostmaster.{zone}")});
    for (field, value) in [
        ("name", json!("bad..name.")),
        ("soa_mname", json!("bad..ns.")),
        ("soa_rname", json!("bad..mail.")),
        ("soa_serial", json!(4_294_967_296_i64)),
        ("soa_refresh", json!(-1)),
        ("soa_retry", json!(-1)),
        ("soa_expire", json!(4_294_967_296_i64)),
        ("soa_minimum", json!(-1)),
        ("soa_ttl", json!(-1)),
    ] {
        let mut body = valid.clone();
        body[field] = value;
        let reply = api
            .send(Method::POST, "/api/v1/zones", Some(&body), &[])
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{field}: {}",
            reply.text
        );
        assert_eq!(reply.body["field"], field, "{}", reply.text);
    }
    let absent = api
        .send(Method::GET, &format!("/api/v1/zones/{zone}"), None, &[])
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND, "{}", absent.text);

    let created = api.create_zone(&zone).await;
    let etag = created.etag.clone().unwrap();
    for (field, value) in [
        ("soa_mname", json!("bad..ns.")),
        ("soa_rname", json!("bad..mail.")),
        ("soa_serial", json!(-1)),
        ("soa_refresh", json!(-1)),
        ("soa_retry", json!(-1)),
        ("soa_expire", json!(-1)),
        ("soa_minimum", json!(-1)),
        ("soa_ttl", json!(-1)),
    ] {
        let reply = api
            .send(
                Method::PATCH,
                &format!("/api/v1/zones/{zone}"),
                Some(&json!({ field: value })),
                &[("If-Match", &etag)],
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{field}: {}",
            reply.text
        );
        assert_eq!(reply.body["field"], field, "{}", reply.text);
    }
    assert_eq!(api.zone(&zone).await.etag.as_deref(), Some(etag.as_str()));
}

impl Api {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        headers: &[(&str, &str)],
    ) -> Reply {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(TOKEN);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let etag = response
            .headers()
            .get("etag")
            .map(|value| value.to_str().unwrap().to_string());
        let request_id = request_id_header(&response);
        let headers = response.headers().clone();
        let text = response.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Reply {
            status,
            etag,
            request_id,
            headers,
            body,
            text,
        }
    }

    /// Zone revision (from the ETag), SOA serial and the sorted record set.
    async fn state(&self, zone: &str) -> (i64, i64, Vec<(String, String, String)>) {
        let current = self.zone(zone).await;
        let revision = current
            .etag
            .as_deref()
            .and_then(|etag| etag.trim_matches('"').rsplit('-').next())
            .and_then(|value| value.parse().ok())
            .expect("zone ETag carries the revision");
        let records = self
            .call(
                Method::GET,
                &format!(
                    "/api/v1/zones/{}/records?limit=1000",
                    zone.trim_end_matches('.')
                ),
                None,
                None,
            )
            .await;
        assert_eq!(
            records.body["next_cursor"],
            Value::Null,
            "state() reads one page"
        );
        let mut set: Vec<(String, String, String)> = records.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| {
                (
                    record["name"].as_str().unwrap().to_string(),
                    record["rtype"].as_str().unwrap().to_string(),
                    record["rdata"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        set.sort();
        (revision, current.body["soa_serial"].as_i64().unwrap(), set)
    }

    async fn export(&self, zone: &str) -> Value {
        let reply = self
            .call(
                Method::GET,
                &format!("/api/v1/zones/{}/export", zone.trim_end_matches('.')),
                None,
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        reply.body
    }

    async fn preview(&self, mode: &str, document: &Value) -> Reply {
        let reply = self
            .send(
                Method::POST,
                &format!("/api/v1/imports/validate?mode={mode}"),
                Some(document),
                &[],
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        reply
    }

    async fn add_txt(&self, zone: &str, owner: &str, text: &str) {
        let etag = self.zone(zone).await.etag;
        let created = self
            .call(
                Method::POST,
                &format!("/api/v1/zones/{}/records", zone.trim_end_matches('.')),
                Some(json!({"name": format!("{owner}.{zone}"), "rtype": "TXT", "rdata": format!("\"{text}\"")})),
                etag.as_deref(),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    }
}

fn txt_records(zone: &str, count: usize, prefix: &str) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({"name": format!("{prefix}{index:04}.{zone}"), "rtype": "TXT", "rclass": "IN",
                   "ttl": 300, "rdata": format!("\"{prefix}-{index}\""), "active": true})
        })
        .collect()
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_replace_import_advances_serial_and_revision_exactly_once_for_many_records() {
    let api = start().await;
    let zone = format!("{}.example.", unique("bulk"));
    api.create_zone(&zone).await;
    api.add_txt(&zone, "old", "replaced").await;
    let (revision, serial, _) = api.state(&zone).await;

    let mut document = api.export(&zone).await;
    document["records"] = Value::Array(txt_records(&zone, 300, "bulk"));
    let preview = api.preview("replace", &document).await;
    assert_eq!(preview.body["creates"], 300);
    assert_eq!(preview.body["deletes"], 1);
    let applied = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&document),
            &[
                ("If-Match", preview.body["base_etag"].as_str().unwrap()),
                ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
                (
                    "X-Import-Preview-Id",
                    preview.body["preview_id"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.text);
    assert_eq!(applied.body["changed"], true);

    let (after_revision, after_serial, records) = api.state(&zone).await;
    assert_eq!(
        after_revision,
        revision + 1,
        "revision must advance exactly once"
    );
    assert_eq!(after_serial, serial + 1, "serial must advance exactly once");
    assert_eq!(records.len(), 300);
    assert!(records.iter().all(|(name, _, _)| name.starts_with("bulk")));

    // Importing the same content again is a no-op: nothing moves.
    let again = api.export(&zone).await;
    let preview = api.preview("replace", &again).await;
    assert_eq!(
        (
            preview.body["creates"].as_u64(),
            preview.body["updates"].as_u64(),
            preview.body["deletes"].as_u64()
        ),
        (Some(0), Some(0), Some(0))
    );
    let no_op = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&again),
            &[
                ("If-Match", preview.body["base_etag"].as_str().unwrap()),
                ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
                (
                    "X-Import-Preview-Id",
                    preview.body["preview_id"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(no_op.status, StatusCode::OK, "{}", no_op.text);
    assert_eq!(no_op.body["changed"], false);
    assert_eq!(
        api.state(&zone).await,
        (after_revision, after_serial, records)
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn failed_or_stale_imports_change_neither_serial_revision_nor_records() {
    let api = start().await;
    let zone = format!("{}.example.", unique("failed"));
    api.create_zone(&zone).await;
    for owner in ["keep-a", "keep-b", "keep-c"] {
        api.add_txt(&zone, owner, owner).await;
    }
    let mut document = api.export(&zone).await;
    let mut records = txt_records(&zone, 50, "new");
    records.push(
        json!({"name": format!("zzz-fail.{zone}"), "rtype": "TXT", "rclass": "IN",
                        "ttl": 300, "rdata": "\"inject-db-failure\"", "active": true}),
    );
    document["records"] = Value::Array(records);
    let preview = api.preview("replace", &document).await;
    let plan = preview.body["plan_hash"].as_str().unwrap().to_string();
    let preview_id = preview.body["preview_id"].as_str().unwrap().to_string();
    let base = preview.body["base_etag"].as_str().unwrap().to_string();
    let baseline = api.state(&zone).await;
    let apply = |headers: Vec<(&'static str, String)>| {
        let document = document.clone();
        let api = &api;
        async move {
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect();
            api.send(
                Method::POST,
                "/api/v1/imports?mode=replace",
                Some(&document),
                &headers,
            )
            .await
        }
    };

    let no_plan = apply(vec![("If-Match", base.clone())]).await;
    assert_eq!(
        no_plan.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        no_plan.text
    );
    let wrong_plan = apply(vec![
        ("If-Match", base.clone()),
        ("X-Import-Plan", format!("sha256:{}", "0".repeat(64))),
    ])
    .await;
    assert_eq!(
        wrong_plan.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        wrong_plan.text
    );
    let no_match = apply(vec![("X-Import-Plan", plan.clone())]).await;
    assert_eq!(
        no_match.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        no_match.text
    );
    assert_eq!(
        api.state(&zone).await,
        baseline,
        "a rejected import changed the zone"
    );

    // A database failure in the middle of the write: the three existing
    // records are deleted and 50 inserted before the last insert fails.
    let pool = migrate_pool().await;
    for statement in [
        "CREATE FUNCTION rdns_test_fail_import() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         IF NEW.rdata LIKE '%inject-db-failure%' THEN RAISE EXCEPTION 'injected failure'; END IF; \
         RETURN NEW; END $$",
        "CREATE TRIGGER rdns_test_fail_import BEFORE INSERT ON records \
         FOR EACH ROW EXECUTE FUNCTION rdns_test_fail_import()",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    let failed = apply(vec![
        ("If-Match", base.clone()),
        ("X-Import-Plan", plan.clone()),
        ("X-Import-Preview-Id", preview_id.clone()),
    ])
    .await;
    for statement in [
        "DROP TRIGGER rdns_test_fail_import ON records",
        "DROP FUNCTION rdns_test_fail_import()",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text
    );
    assert_eq!(
        api.state(&zone).await,
        baseline,
        "a failed import left a partial write"
    );

    // A preview made stale by a concurrent change cannot be applied.
    let refreshed = api.zone(&zone).await;
    let patched = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            Some(json!({"soa_refresh": 1800})),
            refreshed.etag.as_deref(),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{}", patched.text);
    let after_patch = api.state(&zone).await;
    let stale = apply(vec![
        ("If-Match", base.clone()),
        ("X-Import-Plan", plan.clone()),
        ("X-Import-Preview-Id", preview_id.clone()),
    ])
    .await;
    assert_eq!(
        stale.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        stale.text
    );
    assert_eq!(
        api.state(&zone).await,
        after_patch,
        "a stale import changed the zone"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn create_and_replace_are_separate_explicit_modes() {
    let api = start().await;
    let zone = format!("{}.example.", unique("modes"));
    api.create_zone(&zone).await;
    let document = api.export(&zone).await;

    let without_mode = api
        .send(
            Method::POST,
            "/api/v1/imports/validate",
            Some(&document),
            &[],
        )
        .await;
    assert!(
        without_mode.status.is_client_error(),
        "{} {}",
        without_mode.status,
        without_mode.text
    );
    let preview = api.preview("create", &document).await;
    let create_existing = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&document),
            &[
                ("If-None-Match", "*"),
                (
                    "X-Import-Plan",
                    preview.body["plan_hash"].as_str().unwrap_or("none"),
                ),
            ],
        )
        .await;
    assert_eq!(
        create_existing.status,
        StatusCode::CONFLICT,
        "{}",
        create_existing.text
    );

    let new_zone = format!("{}.example.", unique("modes-new"));
    let mut fresh = document.clone();
    fresh["zone"]["name"] = json!(new_zone);
    fresh["zone"]["soa"]["mname"] = json!(format!("ns1.{new_zone}"));
    fresh["zone"]["soa"]["rname"] = json!(format!("hostmaster.{new_zone}"));
    let preview = api.preview("create", &fresh).await;
    let plan = preview.body["plan_hash"].as_str().unwrap();
    let preview_id = preview.body["preview_id"].as_str().unwrap();
    let missing_guard = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&fresh),
            &[("X-Import-Plan", plan), ("X-Import-Preview-Id", preview_id)],
        )
        .await;
    assert_eq!(
        missing_guard.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        missing_guard.text
    );
    let replace_missing = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&fresh),
            &[
                ("If-Match", "\"zone-0-revision-0\""),
                ("X-Import-Plan", plan),
                ("X-Import-Preview-Id", preview_id),
            ],
        )
        .await;
    assert_eq!(
        replace_missing.status,
        StatusCode::NOT_FOUND,
        "{}",
        replace_missing.text
    );
    let created = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&fresh),
            &[
                ("If-None-Match", "*"),
                ("X-Import-Plan", plan),
                ("X-Import-Preview-Id", preview_id),
            ],
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
}

impl Api {
    /// Applies a reviewed replace import and returns the apply reply.
    async fn apply_replace(&self, document: &Value, preview: &Reply) -> Reply {
        let applied = self
            .send(
                Method::POST,
                "/api/v1/imports?mode=replace",
                Some(document),
                &[
                    ("If-Match", preview.body["base_etag"].as_str().unwrap()),
                    ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
                    (
                        "X-Import-Preview-Id",
                        preview.body["preview_id"].as_str().unwrap(),
                    ),
                ],
            )
            .await;
        assert_eq!(applied.status, StatusCode::OK, "{}", applied.text);
        applied
    }
}

/// Issue #53 (IO-002, IO-003, IO-004): the record API allows an active and
/// an inactive copy of one record, and the export carries both. That export
/// re-imports as a no-op and round-trips, a replace document without the
/// record deletes both rows, a document that holds only one of them deletes
/// the other, and the preview counts equal the applied counts.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn an_active_and_an_inactive_copy_of_a_record_round_trip_and_replace_removes_both() {
    let api = start().await;
    let zone = format!("{}.example.", unique("twins"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    let www = |active: bool| json!({"name": format!("www.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.1", "active": active});
    api.add_record(&zone, www(true)).await;
    api.add_record(&zone, www(false)).await;
    api.add_record(
        &zone,
        json!({"name": format!("mail.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.2", "active": true}),
    )
    .await;
    let www_rows = |items: &[Value]| -> Vec<bool> {
        let mut states: Vec<bool> = items
            .iter()
            .filter(|item| item["name"] == format!("www.{zone}"))
            .map(|item| item["active"].as_bool().unwrap())
            .collect();
        states.sort_unstable();
        states
    };

    // The export of both copies validates and applies as a no-op, and the
    // zone exports the same records again.
    let exported = api.export(&zone).await;
    assert_eq!(
        www_rows(exported["records"].as_array().unwrap()),
        [false, true]
    );
    let preview = api.preview("replace", &exported).await;
    assert_eq!(
        (
            &preview.body["creates"],
            &preview.body["updates"],
            &preview.body["deletes"]
        ),
        (&json!(0), &json!(0), &json!(0)),
        "{}",
        preview.text
    );
    let applied = api.apply_replace(&exported, &preview).await;
    assert_eq!(applied.body["changed"], false, "{}", applied.text);
    assert_eq!(api.export(&zone).await["records"], exported["records"]);

    // Only the inactive copy, with another TTL: one update, one delete.
    let mut inactive_only = exported.clone();
    inactive_only["records"] = Value::Array(
        exported["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|record| record["name"] != format!("www.{zone}") || record["active"] == false)
            .map(|record| {
                let mut record = record.clone();
                if record["name"] == format!("www.{zone}") {
                    record["ttl"] = json!(600);
                }
                record
            })
            .collect(),
    );
    let preview = api.preview("replace", &inactive_only).await;
    assert_eq!(
        (&preview.body["updates"], &preview.body["deletes"]),
        (&json!(1), &json!(1)),
        "{}",
        preview.text
    );
    let applied = api.apply_replace(&inactive_only, &preview).await;
    for count in ["creates", "updates", "deletes"] {
        assert_eq!(applied.body[count], preview.body[count], "{count}");
    }
    let listed = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await;
    let items = listed.body["items"].as_array().unwrap();
    assert_eq!(www_rows(items), [false]);
    assert!(
        items
            .iter()
            .any(|item| item["name"] == format!("www.{zone}") && item["ttl"] == 600)
    );

    // Put both copies back, then replace with a document without them: both
    // rows are deleted, and the preview said so.
    let preview = api.preview("replace", &exported).await;
    assert_eq!(
        (
            &preview.body["creates"],
            &preview.body["updates"],
            &preview.body["deletes"]
        ),
        (&json!(1), &json!(1), &json!(0)),
        "{}",
        preview.text
    );
    api.apply_replace(&exported, &preview).await;
    let mut without = exported.clone();
    without["records"] = Value::Array(
        exported["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|record| record["name"] != format!("www.{zone}"))
            .cloned()
            .collect(),
    );
    let preview = api.preview("replace", &without).await;
    assert_eq!(preview.body["deletes"], 2, "{}", preview.text);
    let applied = api.apply_replace(&without, &preview).await;
    assert_eq!(applied.body["deletes"], 2, "{}", applied.text);
    let listed = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await;
    assert_eq!(
        www_rows(listed.body["items"].as_array().unwrap()),
        Vec::<bool>::new()
    );
    assert_eq!(api.export(&zone).await["records"], without["records"]);
}

/// MGMT-024 retry policy: every write is conditional, so a client that
/// replays a write after an unknown outcome can never apply it twice.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn replaying_a_successful_write_never_applies_it_twice() {
    let api = start().await;
    let zone = format!("{}.example.", unique("replay"));
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let records = format!("{path}/records");

    // Each step: send the write, then replay the identical request.
    async fn twice(
        api: &Api,
        method: Method,
        path: &str,
        body: Option<&Value>,
        headers: &[(&str, &str)],
    ) -> (Reply, Reply) {
        let first = api.send(method.clone(), path, body, headers).await;
        let replay = api.send(method, path, body, headers).await;
        (first, replay)
    }

    let create = json!({"name": zone, "soa_mname": format!("ns1.{zone}"), "soa_rname": format!("hostmaster.{zone}")});
    let (first, replay) = twice(&api, Method::POST, "/api/v1/zones", Some(&create), &[]).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    assert_eq!(replay.status, StatusCode::CONFLICT, "{}", replay.text);
    let after = api.state(&zone).await;
    assert_eq!(after.0, 1, "a replayed zone creation changed the zone");

    let etag = api.zone(&zone).await.etag.unwrap();
    let record = json!({"name": format!("www.{zone}"), "rtype": "TXT", "rdata": "\"replay\""});
    let (first, replay) = twice(
        &api,
        Method::POST,
        &records,
        Some(&record),
        &[("If-Match", &etag)],
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    assert_eq!(
        replay.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        replay.text
    );
    let after = api.state(&zone).await;
    assert_eq!(
        after.2.len(),
        1,
        "a replayed record creation added a second record"
    );
    let record_id = first.body["id"].as_i64().unwrap();
    let record_path = format!("{records}/{record_id}");
    let record_delete_path = format!("{record_path}?confirm={record_id}");

    let checks: [(Method, &str, Option<Value>); 3] = [
        (Method::PUT, &record_path, Some(json!({"ttl": 600}))),
        (Method::PATCH, &path, Some(json!({"soa_refresh": 1800}))),
        (Method::DELETE, &record_delete_path, None),
    ];
    for (method, target, body) in checks {
        let etag = api.zone(&zone).await.etag.unwrap();
        let before = api.state(&zone).await;
        let (first, replay) = twice(
            &api,
            method.clone(),
            target,
            body.as_ref(),
            &[("If-Match", &etag)],
        )
        .await;
        assert!(
            first.status.is_success(),
            "{method} {target}: {} {}",
            first.status,
            first.text
        );
        assert_eq!(
            replay.status,
            StatusCode::PRECONDITION_FAILED,
            "{method} {target}: {}",
            replay.text
        );
        let after = api.state(&zone).await;
        assert_eq!(
            (after.0, after.1),
            (before.0 + 1, before.1 + 1),
            "{method} {target} applied more than once"
        );
        // The write, the zone, the record collection and a record read all
        // expose the same new zone revision.
        let current = api.zone(&zone).await.etag;
        assert_eq!(
            first.etag, current,
            "{method} {target} returned a stale or no ETag"
        );
        let listed = api.call(Method::GET, &records, None, None).await;
        assert_eq!(listed.etag, current, "record collection ETag");
        if method != Method::DELETE {
            let read = api.call(Method::GET, &record_path, None, None).await;
            assert_eq!(read.etag, current, "record read ETag");
        }
    }

    let mut document = api.export(&zone).await;
    document["records"] = Value::Array(txt_records(&zone, 3, "import"));
    let preview = api.preview("replace", &document).await;
    let before = api.state(&zone).await;
    let (first, replay) = twice(
        &api,
        Method::POST,
        "/api/v1/imports?mode=replace",
        Some(&document),
        &[
            ("If-Match", preview.body["base_etag"].as_str().unwrap()),
            ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
            (
                "X-Import-Preview-Id",
                preview.body["preview_id"].as_str().unwrap(),
            ),
        ],
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    assert_eq!(
        replay.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        replay.text
    );
    let after = api.state(&zone).await;
    assert_eq!(
        (after.0, after.1),
        (before.0 + 1, before.1 + 1),
        "a replayed import applied twice"
    );

    let copy = format!("{}.example.", unique("replay-copy"));
    let mut fresh = document.clone();
    fresh["zone"]["name"] = json!(copy);
    fresh["records"] = Value::Array(txt_records(&copy, 3, "import"));
    let preview = api.preview("create", &fresh).await;
    let (first, replay) = twice(
        &api,
        Method::POST,
        "/api/v1/imports?mode=create",
        Some(&fresh),
        &[
            ("If-None-Match", "*"),
            ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
            (
                "X-Import-Preview-Id",
                preview.body["preview_id"].as_str().unwrap(),
            ),
        ],
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    assert_eq!(replay.status, StatusCode::CONFLICT, "{}", replay.text);
    let created = api.state(&copy).await;
    assert_eq!(
        (created.0, created.2.len()),
        (1, 3),
        "a replayed create import changed the new zone"
    );

    let etag = api.zone(&copy).await.etag.unwrap();
    let copy_name = copy.trim_end_matches('.');
    let copy_path = format!("/api/v1/zones/{copy_name}?confirm={copy_name}");
    let (first, replay) = twice(
        &api,
        Method::DELETE,
        &copy_path,
        None,
        &[("If-Match", &etag)],
    )
    .await;
    assert!(first.status.is_success(), "{} {}", first.status, first.text);
    assert_eq!(replay.status, StatusCode::NOT_FOUND, "{}", replay.text);
}

impl Api {
    /// Replaces the zone's records through a reviewed import.
    async fn replace_records(&self, zone: &str, records: Vec<Value>) {
        let mut document = self.export(zone).await;
        document["records"] = Value::Array(records);
        let preview = self.preview("replace", &document).await;
        let applied = self
            .send(
                Method::POST,
                "/api/v1/imports?mode=replace",
                Some(&document),
                &[
                    ("If-Match", preview.body["base_etag"].as_str().unwrap()),
                    ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
                    (
                        "X-Import-Preview-Id",
                        preview.body["preview_id"].as_str().unwrap(),
                    ),
                ],
            )
            .await;
        assert_eq!(applied.status, StatusCode::OK, "{}", applied.text);
    }

    /// Follows `next_cursor` from `path` (which already has a query string)
    /// and returns every page.
    async fn pages(&self, path: &str) -> Vec<Vec<Value>> {
        let mut pages = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let url = match &cursor {
                Some(cursor) => format!("{path}&cursor={cursor}"),
                None => path.to_string(),
            };
            let page = self.call(Method::GET, &url, None, None).await;
            assert_eq!(page.status, StatusCode::OK, "{url}: {}", page.text);
            pages.push(page.body["items"].as_array().unwrap().clone());
            match page.body["next_cursor"].as_str() {
                Some(next) => cursor = Some(next.to_string()),
                None => return pages,
            }
            assert!(pages.len() <= 2000, "listing does not terminate");
        }
    }
}

fn ids(items: &[Value]) -> Vec<i64> {
    items
        .iter()
        .map(|item| item["id"].as_i64().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn record_and_zone_collections_page_in_a_stable_total_order_with_bounded_size() {
    let api = start().await;
    let zone = format!("{}.example.", unique("pages"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.replace_records(&zone, txt_records(&zone, 250, "page"))
        .await;

    let all = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await;
    let all = all.body["items"].as_array().unwrap().clone();
    assert_eq!(all.len(), 250);
    let order: Vec<(String, String, String, i64)> = all
        .iter()
        .map(|r| {
            (
                r["name"].as_str().unwrap().to_string(),
                r["rtype"].as_str().unwrap().to_string(),
                r["rdata"].as_str().unwrap().to_string(),
                r["id"].as_i64().unwrap(),
            )
        })
        .collect();
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(
        order, sorted,
        "records are not in (name, type, rdata, id) order"
    );

    let default = api.call(Method::GET, &records, None, None).await;
    assert_eq!(default.body["items"].as_array().unwrap().len(), 100);
    assert!(default.body["next_cursor"].is_string());

    let pages = api.pages(&format!("{records}?limit=7")).await;
    assert_eq!(pages.len(), 36);
    assert!(pages.iter().all(|page| page.len() <= 7));
    assert_eq!(
        ids(&pages.concat()),
        ids(&all),
        "paged listing differs from the full listing"
    );
    // A collection that ends exactly on a page boundary has no empty page.
    assert_eq!(api.pages(&format!("{records}?limit=125")).await.len(), 2);
    assert_eq!(api.pages(&format!("{records}?limit=250")).await.len(), 1);

    for bad in [
        "limit=0",
        "limit=1001",
        "limit=-1",
        "limit=ten",
        "page=2",
        "sort=size",
        "order=name",
    ] {
        let reply = api
            .call(Method::GET, &format!("{records}?{bad}"), None, None)
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{bad}: {}",
            reply.text
        );
        let reply = api
            .call(Method::GET, &format!("/api/v1/zones?{bad}"), None, None)
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "zones {bad}: {}",
            reply.text
        );
    }

    let prefix = unique("zpage");
    let mut names = Vec::new();
    for index in 0..5 {
        let name = format!("{prefix}-{index}.example.");
        api.create_zone(&name).await;
        names.push(name);
    }
    let pages = api
        .pages(&format!("/api/v1/zones?limit=2&q={prefix}"))
        .await;
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![2, 2, 1]
    );
    let listed: Vec<String> = pages
        .concat()
        .iter()
        .map(|zone| zone["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(listed, names, "zones are not listed in name order");
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn list_order_is_bytewise_whatever_the_database_collation() {
    let api = start().await;
    // tests/api/run.sh uses an ICU en-US database, where "_" sorts before
    // digits and lower case before upper case; bytewise order is the reverse.
    let tag = unique("collate");
    let zones = [format!("0{tag}.example."), format!("_{tag}.example.")];
    for zone in &zones {
        api.create_zone(zone).await;
    }
    let listed: Vec<String> = api
        .pages(&format!("/api/v1/zones?q={tag}&limit=1"))
        .await
        .concat()
        .iter()
        .map(|zone| zone["name"].as_str().unwrap().to_string())
        .collect();
    let mut bytewise = zones.to_vec();
    bytewise.sort();
    assert_eq!(listed, bytewise, "zones are not in bytewise name order");

    let zone = &zones[0];
    let txt = |name: &str, text: &str| json!({"name": name, "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": format!("\"{text}\""), "active": true});
    api.replace_records(
        zone,
        vec![
            txt(&format!("_a.{zone}"), "a"),
            txt(&format!("0a.{zone}"), "a"),
            txt(&format!("b.{zone}"), "a"),
            txt(&format!("b.{zone}"), "B"),
        ],
    )
    .await;
    let path = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    let keys = |page: &[Value]| -> Vec<(String, String, String)> {
        page.iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().to_string(),
                    r["rtype"].as_str().unwrap().to_string(),
                    r["rdata"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    let listed = keys(&api.pages(&format!("{path}?limit=1")).await.concat());
    let mut bytewise = listed.clone();
    bytewise.sort();
    assert_eq!(listed.len(), 4);
    assert_eq!(listed, bytewise, "records are not in bytewise order");
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_record_listing_that_spans_a_write_fails_instead_of_mixing_revisions() {
    let api = start().await;
    let zone = format!("{}.example.", unique("spans"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.replace_records(&zone, txt_records(&zone, 30, "span"))
        .await;

    let first = api
        .call(Method::GET, &format!("{records}?limit=10"), None, None)
        .await;
    assert_eq!(
        first.etag,
        api.zone(&zone).await.etag,
        "page carries the zone revision"
    );
    let cursor = first.body["next_cursor"].as_str().unwrap().to_string();
    api.add_txt(&zone, "inserted", "between pages").await;
    let next = api
        .call(
            Method::GET,
            &format!("{records}?limit=10&cursor={cursor}"),
            None,
            None,
        )
        .await;
    assert_eq!(
        next.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        next.text
    );
    let restarted = api.pages(&format!("{records}?limit=10")).await;
    assert_eq!(restarted.concat().len(), 31);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn cursors_are_bound_to_their_collection_zone_and_filters() {
    let api = start().await;
    let zone = format!("{}.example.", unique("bound"));
    let other = format!("{}.example.", unique("bound-other"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    let other_records = format!("/api/v1/zones/{}/records", other.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.create_zone(&other).await;
    api.replace_records(&zone, txt_records(&zone, 5, "bound"))
        .await;
    api.replace_records(&other, txt_records(&other, 5, "bound"))
        .await;

    let page = api
        .call(
            Method::GET,
            &format!("{records}?limit=2&q=bound"),
            None,
            None,
        )
        .await;
    let cursor = page.body["next_cursor"].as_str().unwrap().to_string();
    let zones = api
        .call(Method::GET, "/api/v1/zones?limit=1", None, None)
        .await;
    let zone_cursor = zones.body["next_cursor"].as_str().unwrap().to_string();
    for (label, url) in [
        (
            "other zone",
            format!("{other_records}?limit=2&q=bound&cursor={cursor}"),
        ),
        (
            "changed filter",
            format!("{records}?limit=2&q=boun&cursor={cursor}"),
        ),
        (
            "dropped filter",
            format!("{records}?limit=2&cursor={cursor}"),
        ),
        (
            "record cursor on zones",
            format!("/api/v1/zones?limit=2&cursor={cursor}"),
        ),
        (
            "zone cursor on records",
            format!("{records}?limit=2&cursor={zone_cursor}"),
        ),
        ("garbage", format!("{records}?limit=2&cursor=not-a-cursor")),
    ] {
        let reply = api.call(Method::GET, &url, None, None).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{label}: {}",
            reply.text
        );
    }
    // The same cursor with the same filters and a different page size is fine.
    let next = api
        .call(
            Method::GET,
            &format!("{records}?limit=3&q=bound&cursor={cursor}"),
            None,
            None,
        )
        .await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.text);
    assert_eq!(next.body["items"].as_array().unwrap().len(), 3);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn list_filters_match_the_documented_semantics() {
    let api = start().await;
    let zone = format!("{}.example.", unique("filters"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    let record = |name: &str, rtype: &str, rdata: &str, active: bool| json!({"name": format!("{name}.{zone}"), "rtype": rtype, "rclass": "IN", "ttl": 300, "rdata": rdata, "active": active});
    api.replace_records(
        &zone,
        vec![
            record("www", "A", "192.0.2.1", true),
            record("www", "AAAA", "2001:db8::1", true),
            record("mail", "A", "192.0.2.2", false),
            record("note", "TXT", "\"MixedCase marker\"", true),
            record("WwwUpper", "TXT", "\"plain\"", false),
            record("other", "TXT", "\"nothing\"", true),
        ],
    )
    .await;
    let all = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await;
    let all = all.body["items"].as_array().unwrap().clone();

    // The documented predicate: q is an ASCII case-insensitive substring of
    // name, type, class or RDATA; type, class and active match exactly.
    let expect = |q: Option<&str>, rtype: Option<&str>, active: Option<bool>| -> Vec<i64> {
        ids(&all
            .iter()
            .filter(|r| {
                q.is_none_or(|q| {
                    let q = q.to_ascii_lowercase();
                    ["name", "rtype", "rclass", "rdata"].iter().any(|field| {
                        r[*field]
                            .as_str()
                            .unwrap()
                            .to_ascii_lowercase()
                            .contains(&q)
                    })
                }) && rtype.is_none_or(|t| r["rtype"] == t)
                    && active.is_none_or(|a| r["active"] == a)
            })
            .cloned()
            .collect::<Vec<_>>())
    };
    for (query, q, rtype, active, count) in [
        ("q=WWW", Some("WWW"), None, None, 3),
        ("q=mixedcase", Some("mixedcase"), None, None, 1),
        ("q=aaaa", Some("aaaa"), None, None, 1),
        ("q=in", Some("in"), None, None, 6),
        ("type=txt", None, Some("TXT"), None, 3),
        ("active=false", None, None, Some(false), 2),
        (
            "q=www&type=TXT&active=false",
            Some("www"),
            Some("TXT"),
            Some(false),
            1,
        ),
        ("q=%20%20", None, None, None, 6),
    ] {
        let pages = api.pages(&format!("{records}?limit=1&{query}")).await;
        let listed = ids(&pages.concat());
        assert_eq!(listed, expect(q, rtype, active), "{query}");
        assert_eq!(listed.len(), count, "{query}");
    }
    let by_class = api
        .call(
            Method::GET,
            &format!("{records}?limit=1000&class=ch"),
            None,
            None,
        )
        .await;
    assert_eq!(by_class.body["items"], json!([]));
    for bad in ["q=caf%C3%A9", "type=A%3BB", "type=", "active=maybe"] {
        let reply = api
            .call(Method::GET, &format!("{records}?{bad}"), None, None)
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{bad}: {}",
            reply.text
        );
    }

    let active_zones = api
        .call(
            Method::GET,
            &format!(
                "/api/v1/zones?limit=1000&active=true&q={}",
                zone.trim_end_matches('.')
            ),
            None,
            None,
        )
        .await;
    assert_eq!(
        active_zones.body["items"],
        json!([]),
        "a new zone is an inactive draft"
    );
    let drafts = api
        .call(
            Method::GET,
            &format!(
                "/api/v1/zones?limit=1000&active=false&q={}",
                zone.to_uppercase()
            ),
            None,
            None,
        )
        .await;
    assert_eq!(drafts.body["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn rdns_admin_pages_and_filters_like_the_api() {
    let api = start().await;
    let zone = format!("{}.example.", unique("cli-pages"));
    api.create_zone(&zone).await;
    api.replace_records(&zone, txt_records(&zone, 23, "cli"))
        .await;
    let full = api
        .call(
            Method::GET,
            &format!(
                "/api/v1/zones/{}/records?limit=1000",
                zone.trim_end_matches('.')
            ),
            None,
            None,
        )
        .await;
    let admin = |args: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
            .args(["--url", &api.base, "--timeout", "10"])
            .args(args)
            .env("RDNS_API_TOKEN", TOKEN)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };

    let all = admin(&["records", "list", &zone, "--limit", "4", "--all"]);
    assert_eq!(
        all["items"], full.body["items"],
        "--all differs from the full listing"
    );
    assert_eq!(all["next_cursor"], Value::Null);

    let first = admin(&["records", "list", &zone, "--limit", "20"]);
    assert_eq!(first["items"].as_array().unwrap().len(), 20);
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = admin(&[
        "records", "list", &zone, "--limit", "20", "--cursor", cursor,
    ]);
    assert_eq!(second["items"].as_array().unwrap().len(), 3);
    assert_eq!(second["next_cursor"], Value::Null);

    let filtered = admin(&[
        "records", "list", &zone, "--all", "--q", "CLI-7", "--type", "txt",
    ]);
    let names: Vec<&str> = filtered["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec![format!("cli0007.{zone}")], "{filtered}");
    let zones = admin(&["zones", "list", "--all", "--q", &zone, "--active", "false"]);
    assert_eq!(zones["items"].as_array().unwrap().len(), 1);

    // --sort reaches the API and --all follows the cursors with it.
    let descending = api
        .call(
            Method::GET,
            &format!(
                "/api/v1/zones/{}/records?limit=1000&sort=-name",
                zone.trim_end_matches('.')
            ),
            None,
            None,
        )
        .await;
    let sorted = admin(&[
        "records", "list", &zone, "--all", "--limit", "4", "--sort", "-name",
    ]);
    assert_eq!(sorted["items"], descending.body["items"]);
    assert_ne!(sorted["items"], full.body["items"]);
}

// Sorting (UI-007, MGMT-023): each `sort` value is a documented total order,
// restated here independently of the server. Text is bytewise; a descending
// sort reverses the whole tuple, so it is the ascending listing reversed.

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SortKey {
    Bool(bool),
    Int(i64),
    // Rust compares strings by their UTF-8 bytes, as COLLATE "C" does.
    Text(String),
}

fn documented_order(items: &[Value], sort: &str) -> Vec<i64> {
    let (descending, key) = match sort.strip_prefix('-') {
        Some(key) => (true, key),
        None => (false, sort),
    };
    let text = |item: &Value, field: &str| SortKey::Text(item[field].as_str().unwrap().into());
    let mut keyed: Vec<(Vec<SortKey>, i64)> = items
        .iter()
        .map(|item| {
            let id = item["id"].as_i64().unwrap();
            let mut tuple = match key {
                // A zone name is unique, so (name) and (active, name) are total.
                "zone-name" => vec![text(item, "name")],
                "zone-active" => vec![
                    SortKey::Bool(item["active"].as_bool().unwrap()),
                    text(item, "name"),
                ],
                "name" => vec![text(item, "name"), text(item, "rtype"), text(item, "rdata")],
                "type" => vec![text(item, "rtype"), text(item, "name"), text(item, "rdata")],
                "ttl" => vec![
                    SortKey::Int(item["ttl"].as_i64().unwrap()),
                    text(item, "name"),
                    text(item, "rtype"),
                    text(item, "rdata"),
                ],
                "active" => vec![
                    SortKey::Bool(item["active"].as_bool().unwrap()),
                    text(item, "name"),
                    text(item, "rtype"),
                    text(item, "rdata"),
                ],
                other => panic!("no documented order for {other}"),
            };
            if !key.starts_with("zone-") {
                tuple.push(SortKey::Int(id));
            }
            (tuple, id)
        })
        .collect();
    keyed.sort();
    for pair in keyed.windows(2) {
        assert!(pair[0].0 < pair[1].0, "the order is not total: {pair:?}");
    }
    if descending {
        keyed.reverse();
    }
    keyed.into_iter().map(|(_, id)| id).collect()
}

const RECORD_SORTS: [&str; 8] = [
    "name", "-name", "type", "-type", "ttl", "-ttl", "active", "-active",
];
const ZONE_SORTS: [&str; 4] = ["name", "-name", "active", "-active"];

impl Api {
    async fn add_record(&self, zone: &str, record: Value) {
        let etag = self.zone(zone).await.etag;
        let created = self
            .call(
                Method::POST,
                &format!("/api/v1/zones/{}/records", zone.trim_end_matches('.')),
                Some(record),
                etag.as_deref(),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    }

    /// Every page of `path` (with a query string) as one list, checking that
    /// no item appears twice.
    async fn paged_ids(&self, path: &str) -> Vec<i64> {
        let listed = ids(&self.pages(path).await.concat());
        let mut unique = listed.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), listed.len(), "{path} repeats an item");
        listed
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn every_record_sort_lists_the_documented_bytewise_order_and_pages_without_repeats_or_gaps() {
    let api = start().await;
    let zone = format!("{}.example.", unique("rsort"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    // Under the ICU en-US test database "_" sorts before digits and "a"
    // before "B"; bytewise it is "0" < "B" < "_" < "a". Ties on the first
    // key (TTL 60 and 300, one owner and type, an active and an inactive
    // copy of one record) are broken by the later keys, the last by id.
    let record = |owner: &str, rtype: &str, ttl: i64, rdata: &str, active: bool| {
        let name = if owner.is_empty() {
            zone.clone()
        } else {
            format!("{owner}.{zone}")
        };
        json!({"name": name, "rtype": rtype, "rclass": "IN", "ttl": ttl, "rdata": rdata, "active": active})
    };
    for spec in [
        record("", "NS", 3600, "ns1.example.net.", true),
        record("_a", "TXT", 300, "\"a\"", true),
        record("_a", "TXT", 300, "\"a\"", false),
        record("0a", "TXT", 300, "\"a\"", true),
        record("0a", "MX", 900, &format!("10 mail.{zone}"), true),
        record("a0", "AAAA", 300, "2001:db8::1", true),
        record("a_", "A", 300, "192.0.2.1", true),
        record("b", "TXT", 60, "\"a\"", true),
        record("b", "TXT", 60, "\"B\"", true),
        record("b", "TXT", 60, "\"_\"", true),
        record("b", "TXT", 60, "\"0\"", true),
        record("b", "TXT", 3600, "\"a\"", false),
        record("b", "A", 60, "192.0.2.10", false),
        record("b0", "TXT", 300, "\"x\"", true),
    ] {
        api.add_record(&zone, spec).await;
    }
    let all = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await
        .body["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(all.len(), 14);

    let mut orders = Vec::new();
    for sort in RECORD_SORTS {
        let expected = documented_order(&all, sort);
        let listed = api
            .call(
                Method::GET,
                &format!("{records}?limit=1000&sort={sort}"),
                None,
                None,
            )
            .await;
        assert_eq!(listed.status, StatusCode::OK, "{sort}: {}", listed.text);
        assert_eq!(
            ids(listed.body["items"].as_array().unwrap()),
            expected,
            "sort={sort} is not the documented bytewise order"
        );
        for limit in [1, 2, 3, 5] {
            assert_eq!(
                api.paged_ids(&format!("{records}?limit={limit}&sort={sort}"))
                    .await,
                expected,
                "sort={sort} limit={limit}: pages differ from the full listing"
            );
        }
        // A filter keeps the sort: the active subset in the same order.
        let active: Vec<i64> = expected
            .iter()
            .copied()
            .filter(|id| all.iter().any(|r| r["id"] == *id && r["active"] == true))
            .collect();
        assert_eq!(
            api.paged_ids(&format!("{records}?limit=2&active=true&sort={sort}"))
                .await,
            active,
            "sort={sort} with active=true"
        );
        orders.push(expected);
    }
    // No two sorts give the same order on this data, so a sort that is
    // ignored, or a direction that is not applied, is caught.
    for (index, order) in orders.iter().enumerate() {
        assert!(
            !orders[index + 1..].contains(order),
            "{} gives the order of another sort",
            RECORD_SORTS[index]
        );
    }
    // The default is name.
    assert_eq!(
        api.paged_ids(&format!("{records}?limit=3")).await,
        documented_order(&all, "name")
    );
}

/// Issue #52 (API-002): a record cursor carries the last record's id and the
/// zone revision, not its RDATA, so a record with about 60 KB of TXT RDATA at
/// any page boundary does not stall a listing in any sort, every cursor stays
/// short, and a cursor of the former shape or for a record that is not in the
/// zone fails with `invalid_cursor`.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_record_with_large_rdata_at_a_page_boundary_does_not_stall_any_sort() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let api = start().await;
    let zone = format!("{}.example.", unique("bigrdata"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    // 250 character-strings of 240 octets: about 60 KB of RDATA, near the
    // 65,535-octet RDATA maximum.
    let big = |fill: char| {
        (0..250)
            .map(|_| format!("\"{}\"", fill.to_string().repeat(240)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let record = |owner: &str, rtype: &str, ttl: i64, rdata: &str, active: bool| json!({"name": format!("{owner}.{zone}"), "rtype": rtype, "rclass": "IN", "ttl": ttl, "rdata": rdata, "active": active});
    // 13 strings of 240 octets (about 3.1 KB) first in name order: the
    // cursor that used to carry this RDATA was just over the 4096-character
    // decode limit, so the server rejected it.
    let medium = (0..13)
        .map(|_| format!("\"{}\"", "0".repeat(240)))
        .collect::<Vec<_>>()
        .join(" ");
    for spec in [
        record("0", "TXT", 300, &medium, true),
        record("a", "TXT", 300, &big('a'), true),
        record("a", "TXT", 300, &big('a'), false),
        record("a", "A", 300, "192.0.2.1", true),
        record("b", "TXT", 60, &big('b'), true),
        record("c", "TXT", 3600, "\"c\"", true),
        record("d", "TXT", 3600, &big('d'), false),
    ] {
        api.add_record(&zone, spec).await;
    }
    let all = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await
        .body["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(all.len(), 7);
    assert!(
        all.iter()
            .any(|item| item["rdata"].as_str().unwrap().len() > 60_000)
    );

    for sort in RECORD_SORTS {
        let expected = documented_order(&all, sort);
        for limit in [1, 2] {
            // Every page boundary falls on a large record in some sort.
            let mut listed = Vec::new();
            let mut cursor: Option<String> = None;
            let mut longest_cursor = 0;
            loop {
                let url = match &cursor {
                    Some(cursor) => format!("{records}?limit={limit}&sort={sort}&cursor={cursor}"),
                    None => format!("{records}?limit={limit}&sort={sort}"),
                };
                let page = api.call(Method::GET, &url, None, None).await;
                assert_eq!(
                    page.status,
                    StatusCode::OK,
                    "sort={sort} limit={limit} after {} items: {:.300}",
                    listed.len(),
                    page.text
                );
                listed.extend(ids(page.body["items"].as_array().unwrap()));
                match page.body["next_cursor"].as_str() {
                    Some(next) => {
                        longest_cursor = longest_cursor.max(next.len());
                        cursor = Some(next.to_string());
                    }
                    None => break,
                }
                assert!(listed.len() <= all.len(), "listing does not terminate");
            }
            assert_eq!(listed, expected, "sort={sort} limit={limit}");
            assert!(
                longest_cursor <= 1024,
                "sort={sort} limit={limit}: a {longest_cursor}-character cursor"
            );
        }
    }

    let zone_reply = api.zone(&zone).await;
    let (zone_id, revision) = (
        zone_reply.body["id"].as_i64().unwrap(),
        zone_reply.body["revision"].as_i64().unwrap(),
    );
    let filters = r#"{"q":null,"rtype":null,"rclass":null,"active":null}"#;
    let forged = |json: String| URL_SAFE_NO_PAD.encode(json);
    let missing_id = forged(format!(
        r#"{{"records.v3":{{"zone_id":{zone_id},"revision":{revision},"filters":{filters},"sort":"name","id":{}}}}}"#,
        i64::MAX
    ));
    let v2 = forged(format!(
        r#"{{"records.v2":{{"zone_id":{zone_id},"revision":{revision},"filters":{filters},"sort":"name","name":"a.{zone}","rtype":"A","rdata":"192.0.2.1","ttl":300,"active":true,"id":{}}}}}"#,
        ids(&all)[0]
    ));
    for cursor in [missing_id, v2] {
        let reply = api
            .call(
                Method::GET,
                &format!("{records}?limit=1&cursor={cursor}"),
                None,
                None,
            )
            .await;
        assert_error(
            &reply,
            StatusCode::BAD_REQUEST,
            "invalid_cursor",
            Some("cursor"),
        );
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn every_zone_sort_lists_the_documented_bytewise_order_and_pages_without_repeats_or_gaps() {
    let api = start().await;
    let tag = unique("zsort");
    let zones = [
        format!("0{tag}.example."),
        format!("_{tag}.example."),
        format!("a{tag}.example."),
        format!("a-{tag}.example."),
        format!("b{tag}.example."),
    ];
    for zone in &zones {
        api.create_zone(zone).await;
    }
    // Activate two of them (an active zone needs an active apex NS), so the
    // status sort has both states, and ties broken by a name the ICU test
    // database orders differently ("_" before "0").
    for zone in [&zones[0], &zones[1]] {
        api.add_record(zone, json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true}))
            .await;
        let etag = api.zone(zone).await.etag;
        let activated = api
            .call(
                Method::PATCH,
                &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
                Some(json!({"active": true})),
                etag.as_deref(),
            )
            .await;
        assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
    }
    let all = api
        .call(
            Method::GET,
            &format!("/api/v1/zones?limit=1000&q={tag}"),
            None,
            None,
        )
        .await
        .body["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(all.len(), zones.len());
    let mut orders = Vec::new();
    for sort in ZONE_SORTS {
        let restated = if let Some(key) = sort.strip_prefix('-') {
            format!("-zone-{key}")
        } else {
            format!("zone-{sort}")
        };
        let expected = documented_order(&all, &restated);
        for limit in [1, 2, 1000] {
            assert_eq!(
                api.paged_ids(&format!("/api/v1/zones?limit={limit}&q={tag}&sort={sort}"))
                    .await,
                expected,
                "zones sort={sort} limit={limit}"
            );
        }
        orders.push(expected);
    }
    for (index, order) in orders.iter().enumerate() {
        assert!(
            !orders[index + 1..].contains(order),
            "zones {} gives the order of another sort",
            ZONE_SORTS[index]
        );
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_cursor_is_bound_to_its_sort_and_an_unknown_sort_is_rejected() {
    let api = start().await;
    let zone = format!("{}.example.", unique("sortbound"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.replace_records(&zone, txt_records(&zone, 6, "sortbound"))
        .await;
    for zone_suffix in ["x", "y", "z"] {
        api.create_zone(&format!("{}-{zone_suffix}.example.", unique("sortbound")))
            .await;
    }

    for (path, sorts) in [
        (records.as_str(), &RECORD_SORTS[..]),
        ("/api/v1/zones", &ZONE_SORTS[..]),
    ] {
        for sort in sorts {
            let first = api
                .call(
                    Method::GET,
                    &format!("{path}?limit=1&q=sortbound&sort={sort}"),
                    None,
                    None,
                )
                .await;
            assert_eq!(first.status, StatusCode::OK, "{}", first.text);
            let cursor = first.body["next_cursor"].as_str().unwrap().to_string();
            // The same sort continues; any other sort, or none, is a 400.
            let next = api
                .call(
                    Method::GET,
                    &format!("{path}?limit=1&q=sortbound&sort={sort}&cursor={cursor}"),
                    None,
                    None,
                )
                .await;
            assert_eq!(next.status, StatusCode::OK, "{sort}: {}", next.text);
            let others = sorts
                .iter()
                .filter(|other| *other != sort)
                .map(|other| format!("&sort={other}"))
                .chain((*sort != "name").then(String::new));
            for other in others {
                let reply = api
                    .call(
                        Method::GET,
                        &format!("{path}?limit=1&q=sortbound{other}&cursor={cursor}"),
                        None,
                        None,
                    )
                    .await;
                assert_eq!(
                    (reply.status, reply.body["field"].as_str()),
                    (StatusCode::BAD_REQUEST, Some("cursor")),
                    "{path} cursor of {sort} used with '{other}': {}",
                    reply.text
                );
            }
        }
        for bad in [
            "size", "", "NAME", "%2Bname", "--name", "-", "id", "name,ttl", "rdata",
        ] {
            let reply = api
                .call(Method::GET, &format!("{path}?sort={bad}"), None, None)
                .await;
            assert_eq!(
                (reply.status, reply.body["field"].as_str()),
                (StatusCode::BAD_REQUEST, Some("sort")),
                "{path} sort={bad}: {}",
                reply.text
            );
        }
    }
    // Zones have no type or TTL sort.
    for bad in ["type", "-type", "ttl", "-ttl"] {
        let reply = api
            .call(
                Method::GET,
                &format!("/api/v1/zones?sort={bad}"),
                None,
                None,
            )
            .await;
        assert_eq!(
            (reply.status, reply.body["field"].as_str()),
            (StatusCode::BAD_REQUEST, Some("sort")),
            "zones sort={bad}: {}",
            reply.text
        );
    }
}

/// A UDP DNS query against the test server: the answer section as
/// (owner wire, type, RDATA) plus the RCODE and AA flag.
#[allow(clippy::type_complexity)]
fn dns_answers(port: u16, name: &str, qtype: u16) -> (Vec<(Vec<u8>, u16, Vec<u8>)>, u8, bool) {
    dns_query(port, name, qtype, false)
}

/// `recurse` sets the RD bit.
#[allow(clippy::type_complexity)]
fn dns_query(
    port: u16,
    name: &str,
    qtype: u16,
    recurse: bool,
) -> (Vec<(Vec<u8>, u16, Vec<u8>)>, u8, bool) {
    fn name_wire(name: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }
    fn read_name(packet: &[u8], mut offset: usize) -> (Vec<u8>, usize) {
        let mut wire = Vec::new();
        let mut end = None;
        loop {
            let length = packet[offset];
            if length & 0xc0 == 0xc0 {
                end.get_or_insert(offset + 2);
                offset = (usize::from(length & 0x3f) << 8) | usize::from(packet[offset + 1]);
                continue;
            }
            wire.push(length);
            if length == 0 {
                return (wire, end.unwrap_or(offset + 1));
            }
            wire.extend_from_slice(&packet[offset + 1..offset + 1 + usize::from(length)]);
            offset += 1 + usize::from(length);
        }
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut query = vec![0x7a, 0x11, u8::from(recurse), 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(&name_wire(name));
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    let mut packet = vec![0; 65535];
    let mut length = 0;
    for attempt in 0..3 {
        socket.send_to(&query, ("127.0.0.1", port)).unwrap();
        match socket.recv(&mut packet) {
            Ok(n) => {
                length = n;
                break;
            }
            Err(err)
                if attempt < 2
                    && matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
            {
                continue;
            }
            Err(err) => panic!("UDP query failed after retry: {err}"),
        }
    }
    packet.truncate(length);
    assert_eq!(&packet[..2], &[0x7a, 0x11]);
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = read_name(&packet, 12).1 + 4;
    let mut records = Vec::new();
    for _ in 0..answers {
        let (owner, next) = read_name(&packet, offset);
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlength = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        // A CNAME target may be compressed (RFC 1035 §4.1.4): expand it so
        // callers compare names, not pointer offsets.
        let rdata = if rtype == 5 {
            read_name(&packet, next + 10).0
        } else {
            packet[next + 10..next + 10 + rdlength].to_vec()
        };
        records.push((owner, rtype, rdata));
        offset = next + 10 + rdlength;
    }
    (records, packet[3] & 0x0f, packet[2] & 0x04 != 0)
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn txt_with_several_character_strings_is_stored_canonically_and_served_exactly() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.example.", unique("txt"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.add_record(
        &zone,
        json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true}),
    )
    .await;
    let etag = api.zone(&zone).await.etag;
    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            Some(json!({"active": true})),
            etag.as_deref(),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);

    // A 300-octet DKIM-like value as two character-strings (255 + 45).
    let value = format!("v=DKIM1; k=rsa; p={}", "M".repeat(282));
    let dkim = format!("\"{}\" \"{}\"", &value[..255], &value[255..]);
    let dkim_name = format!("selector._domainkey.{zone}");
    let created = api
        .call(
            Method::POST,
            &records,
            Some(json!({"name": dkim_name, "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": format!("  \"{}\"   \"{}\"  ", &value[..255], &value[255..]), "active": true})),
            api.zone(&zone).await.etag.as_deref(),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(created.body["rdata"], dkim, "stored in the canonical form");

    // One unquoted word is canonicalized; ambiguous or oversized text is refused.
    let word = api
        .call(
            Method::POST,
            &records,
            Some(json!({"name": format!("word.{zone}"), "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": "verification=value", "active": true})),
            api.zone(&zone).await.etag.as_deref(),
        )
        .await;
    assert_eq!(word.status, StatusCode::CREATED, "{}", word.text);
    assert_eq!(word.body["rdata"], "\"verification=value\"");
    for invalid in [
        "v=spf1 mx -all".to_string(),
        format!("\"{}\"", "x".repeat(256)),
        "\"bad\\256\"".to_string(),
    ] {
        let refused = api
            .call(
                Method::POST,
                &records,
                Some(json!({"name": format!("bad.{zone}"), "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": invalid, "active": true})),
                api.zone(&zone).await.etag.as_deref(),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{invalid}: {}",
            refused.text
        );
        assert_eq!(refused.body["field"], "rdata", "{invalid}");
    }

    // A row written before canonical TXT (unquoted words, one string) reads
    // back canonical and an update that leaves rdata out keeps its strings.
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let legacy_id: i64 = sqlx::query_scalar(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) SELECT id, $2, 'TXT', 'IN', 300, 'v=spf1 mx -all', TRUE FROM zones WHERE name = $1 RETURNING id",
    )
    .bind(&zone)
    .bind(format!("legacy.{zone}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    let legacy_path = format!("{records}/{legacy_id}");
    let legacy = api.call(Method::GET, &legacy_path, None, None).await;
    assert_eq!(
        legacy.body["rdata"], "\"v=spf1 mx -all\"",
        "{}",
        legacy.text
    );
    let listed = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await;
    let listed_legacy = listed.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == legacy_id)
        .unwrap();
    assert_eq!(listed_legacy["rdata"], "\"v=spf1 mx -all\"");
    let updated = api
        .call(
            Method::PUT,
            &legacy_path,
            Some(json!({"ttl": 600})),
            api.zone(&zone).await.etag.as_deref(),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);
    assert_eq!(updated.body["rdata"], "\"v=spf1 mx -all\"");
    assert_eq!(updated.body["ttl"], 600);

    // The export carries the canonical text, which imports back unchanged.
    let export = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{}/export", zone.trim_end_matches('.')),
            None,
            None,
        )
        .await;
    assert_eq!(export.status, StatusCode::OK, "{}", export.text);
    let exported: Vec<&str> = export.body["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|record| record["rtype"] == "TXT")
        .map(|record| record["rdata"].as_str().unwrap())
        .collect();
    assert!(exported.contains(&dkim.as_str()), "{exported:?}");
    assert!(exported.contains(&"\"v=spf1 mx -all\""), "{exported:?}");

    // The served wire carries each character-string with its own length.
    let mut dkim_wire = vec![255];
    dkim_wire.extend_from_slice(&value.as_bytes()[..255]);
    dkim_wire.push(45);
    dkim_wire.extend_from_slice(&value.as_bytes()[255..]);
    let mut legacy_wire = vec![14];
    legacy_wire.extend_from_slice(b"v=spf1 mx -all");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (dkim_answers, dkim_rcode, aa) = dns_answers(dns_port, &dkim_name, 16);
        let (legacy_answers, _, _) = dns_answers(dns_port, &format!("legacy.{zone}"), 16);
        let served = dkim_rcode == 0
            && aa
            && dkim_answers
                .iter()
                .any(|(_, rtype, rdata)| *rtype == 16 && *rdata == dkim_wire)
            && legacy_answers
                .iter()
                .any(|(_, rtype, rdata)| *rtype == 16 && *rdata == legacy_wire);
        if served {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "TXT wire was not served exactly: {dkim_answers:?} / {legacy_answers:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Issue #36, ARCH-004: rows written to PostgreSQL outside the API that break
/// a serving rule (a CNAME beside other data or a second CNAME, RFC 2181
/// §10.1; no active apex NS, AUTH-009; two DNAMEs at one owner, RFC 6672 §2.4)
/// make the loader refuse the snapshot, and the last good version keeps
/// answering on the wire. Each bad snapshot also changes the A RRset of
/// `www`; once the rule is repaired, that change is served, which shows the
/// earlier snapshot was read and refused, not missed.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_database_snapshot_that_breaks_a_serving_rule_keeps_the_last_good_zone() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.example.", unique("rules"));
    api.create_zone(&zone).await;
    api.add_record(
        &zone,
        json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true}),
    )
    .await;
    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            Some(json!({"active": true})),
            api.zone(&zone).await.etag.as_deref(),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
    let www = format!("www.{zone}");
    api.add_record(
        &zone,
        json!({"name": www, "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.40", "active": true}),
    )
    .await;
    let served = |octet: u8| {
        let (answers, rcode, aa) = dns_answers(dns_port, &www, 1);
        rcode == 0 && aa && answers.len() == 1 && answers[0].2 == [192, 0, 2, octet]
    };
    let wait_for = |octet: u8, what: String| async move {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !served(octet) {
            assert!(
                Instant::now() < deadline,
                "{what}: 192.0.2.{octet} was not served"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    wait_for(40, "initial zone".to_string()).await;

    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let zone_id = format!("(SELECT id FROM zones WHERE name = '{zone}')");
    let insert = |owner: &str, rtype: &str, rdata: &str| {
        format!(
            "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) SELECT id, '{owner}{zone}', '{rtype}', 'IN', 300, '{rdata}', TRUE FROM zones WHERE name = '{zone}'"
        )
    };
    let delete = |owner: &str, rtype: &str| {
        format!(
            "DELETE FROM records WHERE zone_id = {zone_id} AND name = '{owner}{zone}' AND rtype = '{rtype}'"
        )
    };
    let apex_ns = |active: bool| {
        format!(
            "UPDATE records SET active = {active} WHERE zone_id = {zone_id} AND name = '{zone}' AND rtype = 'NS'"
        )
    };
    let cases = [
        (
            "CNAME beside A",
            vec![insert("www.", "CNAME", "target.example.net.")],
            vec![delete("www.", "CNAME")],
        ),
        (
            "two CNAMEs at one owner",
            vec![
                insert("alias.", "CNAME", "a.example.net."),
                insert("alias.", "CNAME", "b.example.net."),
            ],
            vec![delete("alias.", "CNAME")],
        ),
        (
            "no active apex NS",
            vec![apex_ns(false)],
            vec![apex_ns(true)],
        ),
        (
            "two DNAMEs at one owner",
            vec![
                insert("d.", "DNAME", "t.example.net."),
                insert("d.", "DNAME", "u.example.net."),
            ],
            vec![delete("d.", "DNAME")],
        ),
    ];
    let bump = format!(
        "UPDATE zones SET revision = revision + 1, soa_serial = MOD(soa_serial + 1, 4294967296) WHERE name = '{zone}'"
    );
    let mut good = 40u8;
    for (index, (label, bad, repair)) in cases.into_iter().enumerate() {
        let marker = 41 + index as u8;
        let mut tx = pool.begin().await.unwrap();
        // Every interpolated value is generated by this test (the unique
        // zone name and fixed literals), so the statements are injection-safe.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE records SET rdata = '192.0.2.{marker}' WHERE zone_id = {zone_id} AND name = '{www}' AND rtype = 'A'"
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
        for statement in bad.iter().chain(std::iter::once(&bump)) {
            sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        // The NOTIFY reload runs at once; one reconciliation (5 s) more.
        let observe_until = Instant::now() + Duration::from_secs(6);
        while Instant::now() < observe_until {
            assert!(
                served(good),
                "{label}: the refused snapshot replaced the last good zone"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut tx = pool.begin().await.unwrap();
        for statement in repair.iter().chain(std::iter::once(&bump)) {
            sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        wait_for(marker, format!("{label} repaired")).await;
        good = marker;
    }
}

/// AUTH-001 / RFC 6672: over the real DNS listener a name below a DNAME is
/// answered with the DNAME, the CNAME synthesized from it and the in-zone
/// target (§3.2 step C). The API refuses data below an active DNAME owner,
/// a DNAME above active data and a second DNAME at one owner (§2.4) with
/// 409 dname_conflict, a CNAME beside a DNAME with cname_conflict, and an
/// import with data below a DNAME with 400 dname_conflict.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn dname_is_substituted_on_the_wire_and_data_below_it_is_refused() {
    fn wire(name: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.example.", unique("dname"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.add_record(
        &zone,
        json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true}),
    )
    .await;
    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            Some(json!({"active": true})),
            api.zone(&zone).await.etag.as_deref(),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
    let owner = format!("d.{zone}");
    let target = format!("target.{zone}");
    api.add_record(
        &zone,
        json!({"name": format!("www.{target}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.89", "active": true}),
    )
    .await;
    api.add_record(
        &zone,
        json!({"name": owner, "rtype": "DNAME", "rclass": "IN", "ttl": 600, "rdata": target, "active": true}),
    )
    .await;

    let expected = vec![
        (wire(&owner), 39, wire(&target)),
        (
            wire(&format!("www.{owner}")),
            5,
            wire(&format!("www.{target}")),
        ),
        (wire(&format!("www.{target}")), 1, vec![192, 0, 2, 89]),
    ];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (answers, rcode, aa) = dns_answers(dns_port, &format!("www.{owner}"), 1);
        if answers == expected && rcode == 0 && aa {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "DNAME substitution was not served: rcode={rcode} aa={aa} {answers:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let post = |body: Value| {
        let api = &api;
        let records = records.clone();
        let zone = zone.clone();
        async move {
            let etag = api.zone(&zone).await.etag;
            api.call(Method::POST, &records, Some(body), etag.as_deref())
                .await
        }
    };
    for (body, status, code) in [
        (
            json!({"name": format!("x.{owner}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.1", "active": true}),
            StatusCode::CONFLICT,
            "dname_conflict",
        ),
        (
            json!({"name": format!("deep.x.{owner}"), "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": "\"x\"", "active": true}),
            StatusCode::CONFLICT,
            "dname_conflict",
        ),
        (
            json!({"name": owner, "rtype": "DNAME", "rclass": "IN", "ttl": 600, "rdata": "other.example.net.", "active": true}),
            StatusCode::CONFLICT,
            "dname_conflict",
        ),
        (
            json!({"name": target, "rtype": "DNAME", "rclass": "IN", "ttl": 600, "rdata": "other.example.net.", "active": true}),
            StatusCode::CONFLICT,
            "dname_conflict",
        ),
        (
            json!({"name": owner, "rtype": "CNAME", "rclass": "IN", "ttl": 600, "rdata": "other.example.net.", "active": true}),
            StatusCode::CONFLICT,
            "cname_conflict",
        ),
        (
            json!({"name": owner, "rtype": "NS", "rclass": "IN", "ttl": 600, "rdata": "ns1.other.example.net.", "active": true}),
            StatusCode::CONFLICT,
            "dname_conflict",
        ),
        (
            json!({"name": format!("*.wild.{zone}"), "rtype": "DNAME", "rclass": "IN", "ttl": 600, "rdata": "other.example.net.", "active": true}),
            StatusCode::CONFLICT,
            "dname_conflict",
        ),
    ] {
        let reply = post(body).await;
        assert_error(&reply, status, code, Some("name"));
    }
    // Data at the owner itself is allowed; an inactive record below it is
    // stored but cannot be activated.
    let at_owner = post(json!({"name": owner, "rtype": "TXT", "rclass": "IN", "ttl": 600, "rdata": "\"owner data\"", "active": true})).await;
    assert_eq!(at_owner.status, StatusCode::CREATED, "{}", at_owner.text);
    let inactive = post(json!({"name": format!("x.{owner}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.1", "active": false})).await;
    assert_eq!(inactive.status, StatusCode::CREATED, "{}", inactive.text);
    let activate = api
        .call(
            Method::PUT,
            &format!("{records}/{}", inactive.body["id"]),
            Some(json!({"active": true})),
            api.zone(&zone).await.etag.as_deref(),
        )
        .await;
    assert_error(
        &activate,
        StatusCode::CONFLICT,
        "dname_conflict",
        Some("name"),
    );
    let names: Vec<String> = api
        .call(Method::GET, &format!("{records}?limit=1000"), None, None)
        .await
        .body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["active"] == true)
        .map(|item| item["name"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !names
            .iter()
            .any(|name| name.ends_with(&format!(".{owner}"))),
        "no active record below the DNAME was written: {names:?}"
    );

    let mut document = api.export(&zone).await;
    document["records"] = json!([
        {"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true},
        {"name": owner, "rtype": "DNAME", "rclass": "IN", "ttl": 600, "rdata": target, "active": true},
        {"name": format!("x.{owner}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.1", "active": true},
    ]);
    let import = api
        .send(
            Method::POST,
            "/api/v1/imports/validate?mode=replace",
            Some(&document),
            &[],
        )
        .await;
    assert_error(
        &import,
        StatusCode::BAD_REQUEST,
        "dname_conflict",
        Some("records"),
    );
}

/// RFC 6672 §5.2: a dynamic update can leave active records below a DNAME.
/// The zone still loads, the DNAME answers for them, and the API can change
/// or delete each record where it is, but not add or move one there.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn records_that_a_dname_hides_stay_editable() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.example.", unique("hidden"));
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    let body = |owner: &str, rtype: &str, rdata: &str| json!({"name": format!("{owner}{zone}"), "rtype": rtype, "rclass": "IN", "ttl": 300, "rdata": rdata, "active": true});
    api.add_record(&zone, body("", "NS", "ns1.example.net."))
        .await;
    api.add_record(&zone, body("x.d.", "A", "192.0.2.9")).await;
    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            Some(json!({"active": true})),
            api.zone(&zone).await.etag.as_deref(),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);

    // As the UPDATE transaction stores it.
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) SELECT id, 'd.' || name, 'DNAME', 'IN', 300, 'target.example.net.', TRUE FROM zones WHERE name = $1")
        .bind(&zone)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE zones SET revision = revision + 1, soa_serial = soa_serial + 1 WHERE name = $1",
    )
    .bind(&zone)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let hidden = format!("x.d.{zone}");
    let deadline = Instant::now() + Duration::from_secs(15);
    let answered_types = |expected: &[u16]| {
        let (answers, rcode, _) = dns_answers(dns_port, &hidden, 1);
        rcode == 0
            && answers
                .iter()
                .map(|answer| answer.1)
                .eq(expected.iter().copied())
    };
    while !answered_types(&[39, 5]) {
        assert!(Instant::now() < deadline, "the DNAME does not answer");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let id_of = async |rtype: &str| {
        let list = api
            .call(Method::GET, &format!("{records}?limit=1000"), None, None)
            .await;
        let items = list.body["items"].as_array().unwrap().clone();
        let item = items.iter().find(|item| item["rtype"] == rtype).unwrap();
        item["id"].clone()
    };
    let (a, dname) = (id_of("A").await, id_of("DNAME").await);
    let put = async |id: &Value, change: Value| {
        let etag = api.zone(&zone).await.etag;
        let path = format!("{records}/{id}");
        api.call(Method::PUT, &path, Some(change), etag.as_deref())
            .await
    };
    for (id, change) in [
        (&a, json!({"rdata": "192.0.2.10"})),
        (&dname, json!({"rdata": "other.example.net."})),
    ] {
        let reply = put(id, change).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    }
    for (id, change) in [
        (&a, json!({"name": format!("y.d.{zone}")})),
        (&dname, json!({"active": false})),
        (&dname, json!({"active": true})),
    ] {
        let deactivates = change["active"] == false;
        let reply = put(id, change).await;
        if deactivates {
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        } else {
            assert_error(&reply, StatusCode::CONFLICT, "dname_conflict", Some("name"));
        }
    }
    // Without the DNAME the record is visible again.
    let deadline = Instant::now() + Duration::from_secs(15);
    while !answered_types(&[1]) {
        assert!(Instant::now() < deadline, "the record is still hidden");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    pool.close().await;
}

/// MGMT-025: every error category the API returns over HTTP carries a
/// stable code, the field it names and the request ID of the response.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn every_error_category_carries_a_stable_code_field_and_request_id() {
    let api = start().await;
    let zone = format!("{}.example.", unique("codes"));
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let records = format!("{path}/records");
    let created = api.create_zone(&zone).await;
    let etag = created.etag.clone().unwrap();

    // Transport: route, method, media type, body size, JSON shape.
    let route = api
        .send(Method::GET, "/api/v1/no-such-route", None, &[])
        .await;
    assert_error(&route, StatusCode::NOT_FOUND, "route_not_found", None);
    let method = api.send(Method::PUT, &path, None, &[]).await;
    assert_error(
        &method,
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        None,
    );
    let media = api
        .client
        .post(format!("{}/api/v1/zones", api.base))
        .bearer_auth(TOKEN)
        .body(r#"{"name":"x.example."}"#)
        .send()
        .await
        .unwrap();
    let media = Reply {
        status: media.status(),
        etag: None,
        request_id: request_id_header(&media),
        headers: media.headers().clone(),
        text: String::new(),
        body: media.json().await.unwrap(),
    };
    assert_error(
        &media,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
        None,
    );
    let large = api
        .send(
            Method::POST,
            "/api/v1/zones",
            Some(&json!({"name": "a".repeat(1024 * 1024)})),
            &[],
        )
        .await;
    assert_error(
        &large,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        None,
    );
    assert_eq!(large.body["params"]["max_bytes"], 1024 * 1024);
    let unknown = api
        .send(
            Method::POST,
            &records,
            Some(&json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "192.0.2.1", "zone_id": 1})),
            &[("If-Match", &etag)],
        )
        .await;
    assert_error(
        &unknown,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unknown_field",
        Some("zone_id"),
    );
    let path_param = api
        .send(Method::GET, &format!("{records}/abc"), None, &[])
        .await;
    assert_error(
        &path_param,
        StatusCode::BAD_REQUEST,
        "invalid_path_parameter",
        Some("record_id"),
    );

    // Not found.
    let missing_zone = api
        .send(
            Method::GET,
            "/api/v1/zones/missing-codes.example",
            None,
            &[],
        )
        .await;
    assert_error(&missing_zone, StatusCode::NOT_FOUND, "zone_not_found", None);
    let missing_record = api
        .send(Method::GET, &format!("{records}/999999999"), None, &[])
        .await;
    assert_error(
        &missing_record,
        StatusCode::NOT_FOUND,
        "record_not_found",
        None,
    );

    // Preconditions.
    let required = api
        .send(
            Method::POST,
            &records,
            Some(&json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "192.0.2.1"})),
            &[],
        )
        .await;
    assert_error(
        &required,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
        None,
    );
    assert_eq!(required.body["params"]["header"], "If-Match");
    let stale = api
        .send(
            Method::POST,
            &records,
            Some(&json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "192.0.2.1"})),
            &[("If-Match", "\"zone-1-revision-0\"")],
        )
        .await;
    assert_error(
        &stale,
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed",
        None,
    );

    // Record validation, one code per kind, under the field it names.
    for (record, code, field) in [
        (
            json!({"name": "www.elsewhere.example.", "rtype": "A", "rdata": "192.0.2.1"}),
            "name_outside_zone",
            "name",
        ),
        (
            json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "not-an-address"}),
            "invalid_rdata",
            "rdata",
        ),
        (
            json!({"name": format!("www.{zone}"), "rtype": "CNAME", "rdata": "target.example"}),
            "fqdn_required",
            "rdata",
        ),
        (
            json!({"name": format!("www.{zone}"), "rtype": "BOGUS", "rdata": "x"}),
            "invalid_record_type",
            "rtype",
        ),
        (
            json!({"name": format!("www.{zone}"), "rtype": "A", "rclass": "CH", "rdata": "192.0.2.1"}),
            "record_class_not_supported",
            "rclass",
        ),
        (
            json!({"name": format!("www.{zone}"), "rtype": "A", "ttl": -1, "rdata": "192.0.2.1"}),
            "value_out_of_range",
            "ttl",
        ),
    ] {
        let reply = api
            .send(
                Method::POST,
                &records,
                Some(&record),
                &[("If-Match", &etag)],
            )
            .await;
        assert_error(&reply, StatusCode::BAD_REQUEST, code, Some(field));
    }
    let rdata = api
        .send(
            Method::POST,
            &records,
            Some(&json!({"name": format!("www.{zone}"), "rtype": "A", "rdata": "not-an-address"})),
            &[("If-Match", &etag)],
        )
        .await;
    assert!(
        rdata.body["params"]["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty()),
        "{}",
        rdata.text
    );

    // Conflicts.
    let add = |name: String, rtype: &str, ttl: i32, rdata: &str| json!({"name": name, "rtype": rtype, "ttl": ttl, "rdata": rdata});
    let first = api
        .send(
            Method::POST,
            &records,
            Some(&add(format!("www.{zone}"), "A", 300, "192.0.2.1")),
            &[("If-Match", &etag)],
        )
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    let etag = first.etag.unwrap();
    let v6 = api
        .send(
            Method::POST,
            &records,
            Some(&add(format!("v6.{zone}"), "AAAA", 300, "2001:0db8::1")),
            &[("If-Match", &etag)],
        )
        .await;
    assert_eq!(v6.status, StatusCode::CREATED, "{}", v6.text);
    let etag = v6.etag.unwrap();
    for (record, code, field) in [
        (
            add(format!("www.{zone}"), "A", 300, "192.0.2.1"),
            "record_exists",
            None,
        ),
        (
            add(format!("v6.{zone}"), "AAAA", 300, "2001:db8::1"),
            "record_exists",
            None,
        ),
        (
            add(format!("www.{zone}"), "CNAME", 300, "target.example."),
            "cname_conflict",
            Some("name"),
        ),
        (
            add(format!("www.{zone}"), "A", 600, "192.0.2.2"),
            "rrset_ttl_mismatch",
            Some("ttl"),
        ),
    ] {
        let reply = api
            .send(
                Method::POST,
                &records,
                Some(&record),
                &[("If-Match", &etag)],
            )
            .await;
        assert_error(&reply, StatusCode::CONFLICT, code, field);
    }
    let duplicate_zone = api
        .send(
            Method::POST,
            "/api/v1/zones",
            Some(&json!({"name": zone, "soa_mname": format!("ns1.{zone}"), "soa_rname": format!("hostmaster.{zone}")})),
            &[],
        )
        .await;
    assert_error(
        &duplicate_zone,
        StatusCode::CONFLICT,
        "zone_exists",
        Some("name"),
    );
    let activate = api
        .send(
            Method::PATCH,
            &path,
            Some(&json!({"active": true})),
            &[("If-Match", &etag)],
        )
        .await;
    assert_error(
        &activate,
        StatusCode::CONFLICT,
        "zone_requires_apex_ns",
        None,
    );
    let empty = api
        .send(
            Method::PATCH,
            &path,
            Some(&json!({})),
            &[("If-Match", &etag)],
        )
        .await;
    assert_error(&empty, StatusCode::BAD_REQUEST, "empty_update", None);
    let serial = api
        .send(
            Method::PATCH,
            &path,
            Some(&json!({"soa_serial": 0, "soa_refresh": 1234})),
            &[("If-Match", &etag)],
        )
        .await;
    assert_error(
        &serial,
        StatusCode::BAD_REQUEST,
        "soa_serial_not_newer",
        Some("soa_serial"),
    );

    // Listing: the zone changes between two pages of its records.
    api.add_txt(&zone, "more", "one").await;
    let first_page = api
        .send(Method::GET, &format!("{records}?limit=1"), None, &[])
        .await;
    let cursor = first_page.body["next_cursor"]
        .as_str()
        .expect("a second page exists")
        .to_string();
    api.add_txt(&zone, "changed", "two").await;
    let changed = api
        .send(
            Method::GET,
            &format!("{records}?limit=1&cursor={cursor}"),
            None,
            &[],
        )
        .await;
    assert_error(
        &changed,
        StatusCode::PRECONDITION_FAILED,
        "listing_changed",
        None,
    );

    // Import: a bad record keeps its code and names its position.
    let mut document = api.export(&zone).await;
    document["records"] = json!([
        {"name": format!("ok.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.9", "active": true},
        {"name": format!("bad.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "999.0.2.9", "active": true},
    ]);
    let invalid = api
        .send(
            Method::POST,
            "/api/v1/imports/validate?mode=replace",
            Some(&document),
            &[],
        )
        .await;
    assert_error(
        &invalid,
        StatusCode::BAD_REQUEST,
        "invalid_rdata",
        Some("records"),
    );
    assert_eq!(invalid.body["params"]["record"], 2, "{}", invalid.text);
    assert_eq!(invalid.body["params"]["record_field"], "rdata");
    document["records"] = json!([]);
    let preview = api.preview("create", &document).await;
    assert_eq!(preview.body["conflict_codes"], json!(["zone_exists"]));
    let current = api.zone(&zone).await.etag.unwrap();
    let preview = api.preview("replace", &document).await;
    assert_eq!(preview.body["conflict_codes"], json!([]));
    let stale_plan = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&document),
            &[
                ("If-Match", &current),
                ("X-Import-Plan", &format!("sha256:{}", "0".repeat(64))),
            ],
        )
        .await;
    assert_error(
        &stale_plan,
        StatusCode::PRECONDITION_FAILED,
        "import_plan_stale",
        None,
    );
    let no_guard = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&document),
            &[],
        )
        .await;
    assert_error(
        &no_guard,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
        None,
    );
    assert_eq!(no_guard.body["params"]["header"], "If-None-Match");
    let exists = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&document),
            &[("If-None-Match", "*")],
        )
        .await;
    assert_error(&exists, StatusCode::CONFLICT, "zone_exists", None);
}

/// MGMT-025: a client-supplied safe X-Request-Id comes back in the header
/// and in the error body; an unsafe one is replaced; a success carries one.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn the_request_id_round_trips_over_http_and_an_unsafe_one_is_replaced() {
    let api = start().await;
    let missing = "/api/v1/zones/missing-request-id.example";
    let echoed = api
        .send(
            Method::GET,
            missing,
            None,
            &[("X-Request-Id", "ui-7f3a.1:x")],
        )
        .await;
    assert_error(&echoed, StatusCode::NOT_FOUND, "zone_not_found", None);
    assert_eq!(echoed.request_id.as_deref(), Some("ui-7f3a.1:x"));
    assert_eq!(echoed.body["request_id"], "ui-7f3a.1:x");
    for unsafe_id in ["two words", "<script>", &"x".repeat(65)] {
        let replaced = api
            .send(Method::GET, missing, None, &[("X-Request-Id", unsafe_id)])
            .await;
        let id = replaced.request_id.clone().unwrap();
        assert_ne!(id, unsafe_id);
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()), "{id}");
        assert_eq!(replaced.body["request_id"], id.as_str());
        assert!(!replaced.text.contains(unsafe_id), "{}", replaced.text);
    }
    let ok = api.send(Method::GET, "/api/v1/zones", None, &[]).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(ok.request_id.is_some_and(|id| id.len() == 32));
}

/// MGMT-025 through rdns-admin against the real API: a failed command
/// prints the server's code and the request ID the server assigned.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn rdns_admin_prints_the_server_code_and_request_id() {
    let api = start().await;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rdns-admin"))
        .args(["--url", &api.base, "--timeout", "10"])
        .args(["zones", "get", "missing-cli-errors.example"])
        .env("RDNS_API_TOKEN", TOKEN)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    // CLI-001 semantic exit code: HTTP 404 Not Found exits 5.
    assert_eq!(output.status.code(), Some(5), "{stderr}");
    assert!(
        stderr.starts_with("rdns-admin: API returned HTTP 404 Not Found: zone not found (code: zone_not_found, request_id: "),
        "{stderr}"
    );
    let id = stderr
        .trim()
        .rsplit("request_id: ")
        .next()
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap();
    assert_eq!(id.len(), 32, "{stderr}");
    assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()), "{stderr}");
}

/// T1 (api_http, PostgreSQL): exact-target confirmation is required for zone deletion.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn t1_zone_delete_requires_exact_confirmation() {
    let api = start().await;
    let zone = format!("{}.example.", unique("t1-zone"));
    api.create_zone(&zone).await;
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let etag = api.zone(&zone).await.etag.unwrap();
    let before = api.state(&zone).await;

    // 1. DELETE with valid If-Match and no confirm gives 428 confirmation_required
    let no_confirm = api.call(Method::DELETE, &path, None, Some(&etag)).await;
    assert_eq!(
        no_confirm.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        no_confirm.text
    );
    assert_eq!(no_confirm.body["code"], "confirmation_required");
    assert_eq!(no_confirm.body["field"], "confirm");

    // 2. DELETE with confirm=other.example gives 400 confirmation_mismatch
    let wrong_confirm = api
        .call(
            Method::DELETE,
            &format!("{path}?confirm=other.example"),
            None,
            Some(&etag),
        )
        .await;
    assert_eq!(
        wrong_confirm.status,
        StatusCode::BAD_REQUEST,
        "{}",
        wrong_confirm.text
    );
    assert_eq!(wrong_confirm.body["code"], "confirmation_mismatch");
    assert_eq!(wrong_confirm.body["field"], "confirm");

    // 3. Zone and records still exist, revision unchanged
    let after_refused = api.state(&zone).await;
    assert_eq!(
        after_refused, before,
        "refused deletes must not change zone revision or records"
    );

    // 4. DELETE with exact confirm and If-Match gives 204
    let right_confirm = api
        .call(
            Method::DELETE,
            &format!("{path}?confirm={}", zone.trim_end_matches('.')),
            None,
            Some(&etag),
        )
        .await;
    assert_eq!(
        right_confirm.status,
        StatusCode::NO_CONTENT,
        "{}",
        right_confirm.text
    );

    // Verify zone is gone
    let check = api.call(Method::GET, &path, None, None).await;
    assert_eq!(check.status, StatusCode::NOT_FOUND);
}

/// T2 (api_http, PostgreSQL): exact-target confirmation is required for record deletion.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn t2_record_delete_requires_exact_confirmation() {
    let api = start().await;
    let zone = format!("{}.example.", unique("t2-record"));
    api.create_zone(&zone).await;
    let records_url = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    let rec_res = api
        .call(
            Method::POST,
            &records_url,
            Some(json!({
                "name": format!("www.{zone}"),
                "rtype": "A",
                "rdata": "192.0.2.1",
                "ttl": 300,
                "active": true
            })),
            Some(&api.zone(&zone).await.etag.unwrap()),
        )
        .await;
    assert_eq!(rec_res.status, StatusCode::CREATED, "{}", rec_res.text);
    let record_id = rec_res.body["id"].as_i64().unwrap();
    let rec_path = format!("{records_url}/{record_id}");
    let etag = api.zone(&zone).await.etag.unwrap();
    let before = api.state(&zone).await;

    // 1. DELETE with valid If-Match and no confirm gives 428 confirmation_required
    let no_confirm = api.call(Method::DELETE, &rec_path, None, Some(&etag)).await;
    assert_eq!(
        no_confirm.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        no_confirm.text
    );
    assert_eq!(no_confirm.body["code"], "confirmation_required");
    assert_eq!(no_confirm.body["field"], "confirm");

    // 2. DELETE with wrong id gives 400 confirmation_mismatch
    let wrong_confirm = api
        .call(
            Method::DELETE,
            &format!("{rec_path}?confirm={}", record_id + 999),
            None,
            Some(&etag),
        )
        .await;
    assert_eq!(
        wrong_confirm.status,
        StatusCode::BAD_REQUEST,
        "{}",
        wrong_confirm.text
    );
    assert_eq!(wrong_confirm.body["code"], "confirmation_mismatch");
    assert_eq!(wrong_confirm.body["field"], "confirm");

    // 3. Zone revision and SOA serial do not change on refused requests
    let after_refused = api.state(&zone).await;
    assert_eq!(
        after_refused.0, before.0,
        "zone revision must not change on refused delete"
    );
    assert_eq!(
        after_refused.1, before.1,
        "SOA serial must not change on refused delete"
    );

    // 4. DELETE with exact record id confirm gives 204
    let right_confirm = api
        .call(
            Method::DELETE,
            &format!("{rec_path}?confirm={record_id}"),
            None,
            Some(&etag),
        )
        .await;
    assert_eq!(
        right_confirm.status,
        StatusCode::NO_CONTENT,
        "{}",
        right_confirm.text
    );

    // Verify record is gone
    let check = api.call(Method::GET, &rec_path, None, None).await;
    assert_eq!(check.status, StatusCode::NOT_FOUND);
}

/// T1 (MGMT-A-10, SEC-005): In an active zone, 1,000 active x TXT records;
/// the 1,001st POST gives 409 rrset_limit_exceeded with field "name",
/// and the count stays 1,000.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn t1_rrset_limit_exceeded_on_post_record() {
    let api = start().await;
    let zone = format!("{}.example.", unique("t1-rrset"));
    api.create_zone(&zone).await;

    // Connect to PostgreSQL database for fast bulk insert and inspection
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let zone_id: i64 = sqlx::query_scalar("SELECT id FROM zones WHERE name=$1")
        .bind(&zone)
        .fetch_one(&pool)
        .await
        .unwrap();

    // Add apex NS
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let ns_reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": &zone,
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "ns1.example.com.",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(ns_reply.status, StatusCode::CREATED, "{}", ns_reply.text);

    // Activate the zone
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let act_reply = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone}"),
            Some(json!({ "active": true })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(act_reply.status, StatusCode::OK, "{}", act_reply.text);

    // Bulk insert exactly 1,000 active x TXT records via SQL in one statement
    let owner = format!("x.{zone}");
    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         SELECT $1, $2, 'TXT', 'IN', 300, format('\"val-%s\"', g), true \
         FROM generate_series(1, 1000) AS g",
    )
    .bind(zone_id)
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM records WHERE zone_id=$1 AND name=$2 AND rtype='TXT'",
    )
    .bind(zone_id)
    .bind(&owner)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1000);

    // The 1,001st POST gives 409 rrset_limit_exceeded with field "name"
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": &owner,
                "rtype": "TXT",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "\"val-1001\"",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;

    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "rrset_limit_exceeded");
    assert_eq!(reply.body["field"], "name");
    assert_eq!(reply.body["params"]["max"], 1000);

    // Count stays 1,000
    let count_after: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM records WHERE zone_id=$1 AND name=$2 AND rtype='TXT'",
    )
    .bind(zone_id)
    .bind(&owner)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count_after, 1000);
}

/// T2 (MGMT-A-10, SEC-005): Inactive RRset in an inactive zone: the 1,001st gives
/// 409 rrset_limit_exceeded. Activation of a zone whose rows were inserted over
/// the limit directly by SQL gives 409, not 500.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn t2_inactive_rrset_limit_and_activation_conflict() {
    let api = start().await;
    let zone = format!("{}.example.", unique("t2-inactive-rrset"));
    api.create_zone(&zone).await;

    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let zone_id: i64 = sqlx::query_scalar("SELECT id FROM zones WHERE name=$1")
        .bind(&zone)
        .fetch_one(&pool)
        .await
        .unwrap();

    // Add apex NS directly via SQL so activation prerequisite is satisfied later
    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         VALUES ($1, $2, 'NS', 'IN', 300, 'ns1.example.com.', true)",
    )
    .bind(zone_id)
    .bind(&zone)
    .execute(&pool)
    .await
    .unwrap();

    // Bulk insert exactly 1,000 INACTIVE x TXT records via SQL
    let owner = format!("x.{zone}");
    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         SELECT $1, $2, 'TXT', 'IN', 300, format('\"val-%s\"', g), false \
         FROM generate_series(1, 1000) AS g",
    )
    .bind(zone_id)
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();

    // 1,001st inactive record POST gives 409 rrset_limit_exceeded
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": &owner,
                "rtype": "TXT",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "\"val-1001\"",
                "active": false
            })),
            Some(&z_etag),
        )
        .await;

    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "rrset_limit_exceeded");
    assert_eq!(reply.body["field"], "name");
    assert_eq!(reply.body["params"]["max"], 1000);

    // Insert 1,001st row directly via SQL (bypassing API)
    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         VALUES ($1, $2, 'TXT', 'IN', 300, '\"val-1001\"', false)",
    )
    .bind(zone_id)
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();

    // Activating this zone whose stored rows exceed the RRset limit gives 409, never 500
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let act_reply = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone}"),
            Some(json!({ "active": true })),
            Some(&z_etag),
        )
        .await;

    assert_eq!(act_reply.status, StatusCode::CONFLICT, "{}", act_reply.text);
    assert_eq!(act_reply.body["code"], "rrset_limit_exceeded");
    assert_eq!(act_reply.body["field"], "name");
    assert_eq!(act_reply.body["params"]["max"], 1000);
}

/// F1 (Rev. 2 F5): When the production database connection pool (10 connections,
/// 5 s acquire timeout) is exhausted by concurrent writes blocked on a database
/// lock, an 11th API write fails after the acquire timeout with 503
/// database_unavailable and Retry-After: 1. The server log records the pool
/// timeout with the request ID, and releasing the lock allows the blocked writes
/// to finish cleanly without data corruption.
#[tokio::test]
#[ignore = "needs a running PostgreSQL database"]
async fn t6_pool_exhaustion_gives_503_database_unavailable() {
    let api = start().await;

    // 1. Open a separate SQL connection and start a transaction that takes
    // ACCESS EXCLUSIVE lock on `zones`.
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE zones IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 2. The rdns server pool has max_connections = 10. One connection is held
    // permanently by PgListener (listen_for_changes), leaving exactly 9
    // connections available for API requests.
    // Send 9 concurrent API writes. Each takes a pool connection and blocks
    // on the lock.
    let base_zone = format!("{}.example.", unique("exh"));
    let mname = format!("ns1.{base_zone}");
    let rname = format!("hostmaster.{base_zone}");
    let mut handles = Vec::new();
    for i in 0..9 {
        let url = format!("{}/api/v1/zones", api.base);
        let zone_name = format!("z{i}.{base_zone}");
        let soa_mname = mname.clone();
        let soa_rname = rname.clone();
        handles.push(tokio::spawn(async move {
            let client = Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap();
            client
                .post(url)
                .bearer_auth(TOKEN)
                .json(&json!({
                    "name": zone_name,
                    "soa_mname": soa_mname,
                    "soa_rname": soa_rname,
                }))
                .send()
                .await
        }));
    }

    // 3. Poll PostgreSQL locks until all 9 remaining rdns pool connections are
    // waiting on the zones table lock (1 listener + 9 blocked workers = 10 pool
    // connections). Background zone reconciliation may claim one of those 9
    // slots with AccessShareLock behind our ACCESS EXCLUSIVE lock, which still
    // exhausts the pool identically.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let count: (i64,) = sqlx::query_as(
            "SELECT count(*)::bigint FROM pg_locks \
             WHERE relation = 'zones'::regclass \
               AND mode IN ('RowExclusiveLock', 'AccessShareLock') \
               AND NOT granted",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();

        if count.0 >= 9 {
            break;
        }
        if Instant::now() > deadline {
            let log = std::fs::read_to_string(api.dir.join("rdns.log")).unwrap_or_default();
            panic!(
                "timed out waiting for 9 backends waiting on lock; saw {}\n=== RDNS LOG ===\n{}",
                count.0, log
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Send the next write while the pool is fully exhausted (1 listener + 9 blocked writes = 10 conns).
    // It must wait for the acquire timeout (~5 s) and return 503 database_unavailable
    // with Retry-After: 1.
    let reply = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": format!("z-exhausted.{base_zone}"),
                "soa_mname": format!("ns1.{base_zone}"),
                "soa_rname": format!("hostmaster.{base_zone}"),
            })),
            None,
        )
        .await;

    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        reply.text
    );
    assert_eq!(reply.body["code"], "database_unavailable", "{}", reply.text);
    assert_eq!(
        reply
            .headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("1"),
        "{}",
        reply.text
    );

    let request_id = reply
        .request_id
        .clone()
        .expect("response must carry X-Request-Id");
    let deadline = Instant::now() + Duration::from_secs(5);
    let log = loop {
        let log = std::fs::read_to_string(api.dir.join("rdns.log")).unwrap_or_default();
        if (log.contains("database pool timed out") && log.contains(&request_id))
            || Instant::now() > deadline
        {
            break log;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        log.contains("database pool timed out"),
        "log must contain 'database pool timed out': {log}"
    );
    assert!(
        log.contains(&request_id),
        "log must contain request ID {request_id}: {log}"
    );

    // 4. Release the lock. Every blocked write that acquired a pool slot must
    // complete cleanly with 201; if background zone reconciliation claimed one
    // of the 9 pool slots behind the table lock, at most one background write
    // may have waited on pool.acquire() and timed out with 503.
    tx.rollback().await.unwrap();

    let mut created_count = 0usize;
    let mut unavailable_count = 0usize;
    for handle in handles {
        let res = handle
            .await
            .expect("join handle")
            .expect("send background request");
        match res.status() {
            StatusCode::CREATED => created_count += 1,
            StatusCode::SERVICE_UNAVAILABLE => unavailable_count += 1,
            other => panic!("blocked write returned unexpected status {other} after lock release"),
        }
    }
    assert!(
        created_count >= 8 && unavailable_count <= 1 && created_count + unavailable_count == 9,
        "expected 8..=9 writes to return 201 and at most 1 to time out with 503 when reconciler held a slot; got created={created_count}, unavailable={unavailable_count}"
    );

    // 5. Confirm the pool recovered completely with a fresh write.
    let recovery = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": format!("z-recovered.{base_zone}"),
                "soa_mname": format!("ns1.{base_zone}"),
                "soa_rname": format!("hostmaster.{base_zone}"),
            })),
            None,
        )
        .await;
    assert_eq!(
        recovery.status,
        StatusCode::CREATED,
        "pool must recover cleanly after lock release: {}",
        recovery.text
    );
}

/// F2: A zone seeded to MAX_RECORDS_PER_ZONE (1,000,000) stored rows rejects
/// a new record with 409 zone_record_limit_exceeded, returning max: 1000000
/// and leaving stored count unchanged.
#[tokio::test]
#[ignore = "needs a running PostgreSQL database"]
async fn t3_zone_record_limit_exceeded_on_post_record() {
    let api = start().await;
    let zone = format!("{}.example.", unique("zonelimit"));
    api.create_zone(&zone).await;

    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let zone_id: i64 = sqlx::query_scalar("SELECT id FROM zones WHERE name = $1")
        .bind(&zone)
        .fetch_one(&pool)
        .await
        .unwrap();

    let start_seed = Instant::now();
    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         SELECT $1, 'r' || s || '.' || $2, 'TXT', 'IN', 300, '\"val\"', true \
         FROM generate_series(1, 1000000) AS s",
    )
    .bind(zone_id)
    .bind(&zone)
    .execute(&pool)
    .await
    .unwrap();
    let seed_duration = start_seed.elapsed();
    eprintln!(
        "Seeded 1,000,000 records for zone {zone} in {:.3}s",
        seed_duration.as_secs_f64()
    );

    let count_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM records WHERE zone_id = $1")
        .bind(zone_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count_before, 1_000_000);

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("extra.{zone}"),
                "rtype": "TXT",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "\"extra\"",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;

    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "zone_record_limit_exceeded");
    assert_eq!(reply.body["params"]["max"], 1_000_000);

    let count_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM records WHERE zone_id = $1")
        .bind(zone_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count_after, 1_000_000);
}

/// F3: An RRset of 1,000 records rejects a PUT that moves a record from another
/// owner into the full RRset, giving 409 rrset_limit_exceeded and leaving the
/// record unchanged.
#[tokio::test]
#[ignore = "needs a running PostgreSQL database"]
async fn t3_rrset_limit_exceeded_on_put_record() {
    let api = start().await;
    let zone = format!("{}.example.", unique("rrputlimit"));
    api.create_zone(&zone).await;

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let ns_reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": &zone,
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("ns1.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(ns_reply.status, StatusCode::CREATED, "{}", ns_reply.text);

    let target_owner = format!("target.{zone}");
    let full_owner = format!("full.{zone}");

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let target_reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": &target_owner,
                "rtype": "TXT",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "\"target-initial\"",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(
        target_reply.status,
        StatusCode::CREATED,
        "{}",
        target_reply.text
    );
    let target_id = target_reply.body["id"].as_i64().unwrap();

    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let zone_id: i64 = sqlx::query_scalar("SELECT id FROM zones WHERE name = $1")
        .bind(&zone)
        .fetch_one(&pool)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         SELECT $1, $2, 'TXT', 'IN', 300, format('\"full-%s\"', g), true \
         FROM generate_series(1, 1000) AS g",
    )
    .bind(zone_id)
    .bind(&full_owner)
    .execute(&pool)
    .await
    .unwrap();

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let put_reply = api
        .call(
            Method::PUT,
            &format!("/api/v1/zones/{zone}/records/{target_id}"),
            Some(json!({
                "name": &full_owner,
                "rtype": "TXT",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "\"target-initial\"",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;

    assert_eq!(put_reply.status, StatusCode::CONFLICT, "{}", put_reply.text);
    assert_eq!(put_reply.body["code"], "rrset_limit_exceeded");
    assert_eq!(put_reply.body["field"], "name");
    assert_eq!(put_reply.body["params"]["max"], 1000);

    let (stored_name, stored_rdata): (String, String) =
        sqlx::query_as("SELECT name, rdata FROM records WHERE id = $1")
            .bind(target_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_name, target_owner);
    assert_eq!(stored_rdata, "\"target-initial\"");
}

/// T1 (MGMT-A-19, SEC-005): Creating an A record in a zone with N = 20,000
/// active records reads only the records needed for validation, with
/// pg_stat_statements rows sum strictly below 1,000.
///
/// NOTE on change triggers: records_change_trigger and zones_change_trigger
/// are disabled during this test to isolate the synchronous API validation
/// statements from the background daemon's asynchronous zone catalog reload
/// on NOTIFY (which re-reads the full zone snapshot O(N) in the background).
#[tokio::test]
#[ignore = "needs a running PostgreSQL database"]
async fn t1_srv_target_validation_row_read_count() {
    let api = start().await;
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let ddl_pool = admin_pool().await;

    // Ensure pg_stat_statements extension is available
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
        .execute(&ddl_pool)
        .await
        .unwrap();

    // Clean up any records/zones left by earlier tests so background
    // reconciliation cannot reload them while we measure.
    sqlx::query("DELETE FROM records")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM zones")
        .execute(&pool)
        .await
        .unwrap();

    let zone = format!("{}.example.", unique("srvt1"));
    api.create_zone(&zone).await;

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": zone.clone(),
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 3600,
                "rdata": format!("ns1.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone}"),
            Some(json!({ "active": true })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);

    let (zone_id,): (i64,) = sqlx::query_as("SELECT id FROM zones WHERE name = $1")
        .bind(&zone)
        .fetch_one(&pool)
        .await
        .unwrap();

    let ddl_pool = admin_pool().await;

    sqlx::query("ALTER TABLE records DISABLE TRIGGER records_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE zones DISABLE TRIGGER zones_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();

    // Seed 20,000 active non-SRV records in one SQL insert
    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         SELECT $1, format('h%s.%s', g, $2::text), 'A', 'IN', 300, '192.0.2.1', true \
         FROM generate_series(1, 20000) AS g",
    )
    .bind(zone_id)
    .bind(&zone)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("VACUUM (ANALYZE) records")
        .execute(&ddl_pool)
        .await
        .unwrap();

    // Prepare zone ETag for create_record precondition
    let z_etag = api.zone(&zone).await.etag.unwrap();

    // Reset pg_stat_statements synchronously right before the API call
    sqlx::query("SELECT pg_stat_statements_reset()")
        .execute(&ddl_pool)
        .await
        .unwrap();

    // Do one record create through the API (an A record at a new name)
    let create_reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("single-a.{zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "192.0.2.100",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(
        create_reply.status,
        StatusCode::CREATED,
        "{}",
        create_reply.text
    );

    // Sum rows retrieved/affected and buffer block reads for statements touching records
    let (rows_read, blks): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(rows), 0)::BIGINT, COALESCE(SUM(shared_blks_hit + shared_blks_read), 0)::BIGINT \
         FROM pg_stat_statements \
         WHERE query ILIKE '%records%' AND query NOT ILIKE '%pg_stat_statements%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query("ALTER TABLE records ENABLE TRIGGER records_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE zones ENABLE TRIGGER zones_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();

    eprintln!("T1 STATS: rows={rows_read}, shared_blks={blks}");
    assert!(
        rows_read < 1000,
        "expected statement rows < 1000 on record create in 20,000-row zone, saw {rows_read}"
    );
}

/// T2 (MGMT-A-19, SEC-005): In an active zone, SRV target validation enforces
/// address presence and alias absence on in-zone non-delegated targets, while
/// accepting delegations, out-of-zone targets, and root target.
#[tokio::test]
#[ignore = "needs a running PostgreSQL database"]
async fn t2_srv_target_validation_rules() {
    let api = start().await;
    let zone = format!("{}.example.", unique("srvt2"));
    api.create_zone(&zone).await;

    // Add apex NS
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": zone.clone(),
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 3600,
                "rdata": format!("ns1.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Activate zone
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone}"),
            Some(json!({ "active": true })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);

    // Case 1: an SRV whose in-zone target has no address gives 409 srv_target_missing_address
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.c1.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("10 60 5060 noaddr.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "srv_target_missing_address");

    // Case 2: an SRV whose target has a CNAME gives 409 srv_target_alias
    // First, add an active CNAME at alias.zone pointing outside
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("alias.{zone}"),
                "rtype": "CNAME",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "ext.example.org.",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Now try to add SRV pointing to alias.zone
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.c2.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("10 60 5060 alias.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "srv_target_alias");

    // Setup for Case 3, 4, 5, 6: create an active target with one A record, and an active SRV pointing to it
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("target-a.{zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "192.0.2.1",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let target_a_id = reply.body["id"].as_i64().unwrap();

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.c3.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("10 60 5060 target-a.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Case 5: changing the owner of the only A of a target (update) gives 409 srv_target_missing_address
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::PUT,
            &format!("/api/v1/zones/{zone}/records/{target_a_id}"),
            Some(json!({
                "name": format!("moved-a.{zone}")
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "srv_target_missing_address");

    // Case 6: deactivating that A gives 409 srv_target_missing_address
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::PUT,
            &format!("/api/v1/zones/{zone}/records/{target_a_id}"),
            Some(json!({
                "active": false
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "srv_target_missing_address");

    // Case 4: adding a CNAME at a used SRV target gives 409 srv_target_alias (via updating the target record to CNAME)
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::PUT,
            &format!("/api/v1/zones/{zone}/records/{target_a_id}"),
            Some(json!({
                "rtype": "CNAME",
                "rdata": "ext.example.org."
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "srv_target_alias");

    // Case 3: deleting the only A of a used SRV target gives 409 srv_target_missing_address
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::DELETE,
            &format!("/api/v1/zones/{zone}/records/{target_a_id}?confirm={target_a_id}"),
            None,
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(reply.body["code"], "srv_target_missing_address");

    // Accepted cases:
    // Case 7: an SRV whose target is below a delegation (NS at a child name) must be accepted
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("deleg.child.{zone}"),
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 3600,
                "rdata": "ns1.external.org.",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let deleg_child_ns_id = reply.body["id"].as_i64().unwrap();

    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.c7.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("10 60 5060 srv.deleg.child.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Case 8: an SRV whose target is outside the zone must be accepted
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.c8.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "10 60 5060 server.outside.net.",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Case 9: an SRV whose target is . must be accepted
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.c9.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "10 60 5060 .",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Case 10: deleting the NS of a delegation that an SRV target sits below,
    // when the target then has an address in the zone, must be accepted
    // First, create child2 delegation
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("child2.{zone}"),
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 3600,
                "rdata": "ns2.external.org.",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let child2_ns_id = reply.body["id"].as_i64().unwrap();

    // Create an address record at srv.child2.zone
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("srv.child2.{zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "192.0.2.200",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Create SRV targeting srv.child2.zone
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.c10.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("10 60 5060 srv.child2.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);

    // Now delete the NS at child2.zone. The target srv.child2.zone has an A record, so it must be accepted!
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::DELETE,
            &format!("/api/v1/zones/{zone}/records/{child2_ns_id}?confirm={child2_ns_id}"),
            None,
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text);

    // Case 11 (F2): updating a delegating NS record when an SRV target sits below it
    // without an address must be accepted (delegation is provided by new record state).
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::PUT,
            &format!("/api/v1/zones/{zone}/records/{deleg_child_ns_id}"),
            Some(json!({
                "ttl": 7200,
                "rdata": "ns2.external.org."
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
}

/// T3 (MGMT-A-19, SEC-005): Oracle test comparing targeted SRV validation
/// against Zone::validate_srv_targets over 500+ writes.
#[tokio::test]
#[ignore = "needs a running PostgreSQL database"]
async fn t3_srv_target_validation_oracle() {
    use rdns_server::auth::zone::{Zone, ZoneRecordError};
    use rdns_server::protocol::name::DnsName;
    use rdns_server::protocol::rdata::{RData, SoaData, SrvData};
    use rdns_server::protocol::record::{RecordClass, RecordType, ResourceRecord};

    #[derive(Clone, Debug)]
    struct StoredRec {
        id: i64,
        name: String,
        rtype: String,
        rdata: String,
        active: bool,
    }

    fn make_rr(name: &str, rtype: &str, rdata: &str) -> ResourceRecord {
        let dname = DnsName::from_str(name).unwrap();
        let (rec_type, rdata_obj) = match rtype {
            "A" => (RecordType::A, RData::A(rdata.parse().unwrap())),
            "AAAA" => (RecordType::AAAA, RData::AAAA(rdata.parse().unwrap())),
            "CNAME" => (
                RecordType::CNAME,
                RData::CNAME(DnsName::from_str(rdata).unwrap()),
            ),
            "NS" => (RecordType::NS, RData::NS(DnsName::from_str(rdata).unwrap())),
            "SRV" => {
                let parts: Vec<&str> = rdata.split_whitespace().collect();
                let priority: u16 = parts[0].parse().unwrap();
                let weight: u16 = parts[1].parse().unwrap();
                let port: u16 = parts[2].parse().unwrap();
                let target = DnsName::from_str(parts[3]).unwrap();
                (
                    RecordType::SRV,
                    RData::SRV(SrvData {
                        priority,
                        weight,
                        port,
                        target,
                    }),
                )
            }
            _ => panic!("unsupported type in test"),
        };
        ResourceRecord {
            name: dname,
            rtype: rec_type,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: rdata_obj,
        }
    }

    fn validate_oracle(zone_name: &str, records: &[StoredRec]) -> Result<(), ZoneRecordError> {
        let origin = DnsName::from_str(zone_name).unwrap();
        let soa = SoaData {
            mname: origin.clone(),
            rname: origin.clone(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        };
        let mut z = Zone::new(origin, soa, 3600);
        for r in records {
            if r.active {
                let rr = make_rr(&r.name, &r.rtype, &r.rdata);
                let _ = z.add_record(rr);
            }
        }
        z.validate_srv_targets()
    }

    struct SimpleRng {
        state: u64,
    }
    impl SimpleRng {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.state = x;
            x.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn gen_range(&mut self, max: usize) -> usize {
            (self.next_u64() as usize) % max
        }
    }

    let seed: u64 = 0x52565f54415247;
    let mut rng = SimpleRng::new(seed);

    let api = start().await;
    let _pool = sqlx::PgPool::connect(&database_url()).await.unwrap();

    let zone = format!("{}.example.", unique("srvt3"));
    api.create_zone(&zone).await;

    // Add apex NS
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": zone.clone(),
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 3600,
                "rdata": format!("ns1.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let apex_ns_id = reply.body["id"].as_i64().unwrap();

    // Activate zone
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone}"),
            Some(json!({ "active": true })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);

    // Add child delegation NS
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("child.{zone}"),
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 3600,
                "rdata": "ns2.example.org.",
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let child_ns_id = reply.body["id"].as_i64().unwrap();

    // Add SRV under child delegation without address
    let z_etag = api.zone(&zone).await.etag.unwrap();
    let reply = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(json!({
                "name": format!("_sip._tcp.child.{zone}"),
                "rtype": "SRV",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("10 60 5060 srv.child.{zone}"),
                "active": true
            })),
            Some(&z_etag),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let child_srv_id = reply.body["id"].as_i64().unwrap();

    // Disable triggers during T3 loop so background daemon does not reload 500 times
    let ddl_pool = migrate_pool().await;
    sqlx::query("ALTER TABLE records DISABLE TRIGGER records_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE zones DISABLE TRIGGER zones_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();

    let names = [
        format!("h1.{zone}"),
        format!("child.{zone}"),
        format!("srv.child.{zone}"),
        format!("_sip._tcp.{zone}"),
        format!("_web._tcp.{zone}"),
        format!("noaddr.{zone}"),
        // A wildcard, and names that hide it.
        format!("*.wild.{zone}"),
        format!("a.wild.{zone}"),
        format!("b.a.wild.{zone}"),
    ];

    let templates = [
        ("A", "192.0.2.1".to_string()),
        ("A", "192.0.2.2".to_string()),
        ("AAAA", "2001:db8::1".to_string()),
        ("CNAME", "outside.example.net.".to_string()),
        ("NS", "ns2.example.org.".to_string()),
        ("SRV", format!("10 60 5060 h1.{zone}")),
        ("SRV", format!("10 60 5060 srv.child.{zone}")),
        ("SRV", "10 60 5060 outside.example.net.".to_string()),
        ("SRV", "10 60 5060 .".to_string()),
        ("SRV", format!("10 60 5060 noaddr.{zone}")),
        ("SRV", format!("10 60 5060 a.wild.{zone}")),
        ("SRV", format!("10 60 5060 c.a.wild.{zone}")),
    ];

    let mut records = vec![
        StoredRec {
            id: apex_ns_id,
            name: zone.clone(),
            rtype: "NS".to_string(),
            rdata: format!("ns1.{zone}"),
            active: true,
        },
        StoredRec {
            id: child_ns_id,
            name: format!("child.{zone}"),
            rtype: "NS".to_string(),
            rdata: "ns2.example.org.".to_string(),
            active: true,
        },
        StoredRec {
            id: child_srv_id,
            name: format!("_sip._tcp.child.{zone}"),
            rtype: "SRV".to_string(),
            rdata: format!("10 60 5060 srv.child.{zone}"),
            active: true,
        },
    ];

    let steps = 550;
    for step in 1..=steps {
        let action = if records.len() < 3 {
            0 // create
        } else {
            rng.gen_range(3) // 0: create, 1: update, 2: delete
        };

        match action {
            0 => {
                // Create
                let name = &names[rng.gen_range(names.len())];
                let (rtype, rdata) = &templates[rng.gen_range(templates.len())];
                let active = rng.gen_range(10) < 8; // 80% active

                let mut hypothetical = records.clone();
                hypothetical.push(StoredRec {
                    id: -1,
                    name: name.clone(),
                    rtype: rtype.to_string(),
                    rdata: rdata.clone(),
                    active,
                });
                let oracle_res = validate_oracle(&zone, &hypothetical);

                let z_etag = api.zone(&zone).await.etag.unwrap();
                let reply = api
                    .call(
                        Method::POST,
                        &format!("/api/v1/zones/{zone}/records"),
                        Some(json!({
                            "name": name,
                            "rtype": rtype,
                            "rclass": "IN",
                            "ttl": 300,
                            "rdata": rdata,
                            "active": active
                        })),
                        Some(&z_etag),
                    )
                    .await;

                if reply.status.is_success() {
                    assert!(
                        oracle_res.is_ok(),
                        "Mismatch at step {step} with seed {seed}: targeted accepted create, but oracle returned {:?}",
                        oracle_res
                    );
                    let new_id = reply.body["id"].as_i64().unwrap();
                    records.push(StoredRec {
                        id: new_id,
                        name: name.clone(),
                        rtype: rtype.to_string(),
                        rdata: rdata.clone(),
                        active,
                    });
                } else if reply.status == StatusCode::CONFLICT {
                    let code = reply.body["code"].as_str().unwrap_or("");
                    if code == "srv_target_missing_address" {
                        assert_eq!(
                            oracle_res,
                            Err(ZoneRecordError::SrvTargetMissingAddress),
                            "Mismatch at step {step} with seed {seed}: targeted rejected with srv_target_missing_address, but oracle returned {:?}",
                            oracle_res
                        );
                    } else if code == "srv_target_alias" {
                        assert_eq!(
                            oracle_res,
                            Err(ZoneRecordError::SrvTargetAlias),
                            "Mismatch at step {step} with seed {seed}: targeted rejected with srv_target_alias, but oracle returned {:?}",
                            oracle_res
                        );
                    }
                }
            }
            1 => {
                // Update
                // Pick a record (skip apex NS id)
                let non_apex_indices: Vec<usize> = records
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.id != apex_ns_id && r.id != child_srv_id)
                    .map(|(i, _)| i)
                    .collect();
                if non_apex_indices.is_empty() {
                    continue;
                }

                // Prioritize updating delegating NS records when present to exercise is_delegated_by_new
                let deleg_ns_idx = non_apex_indices
                    .iter()
                    .copied()
                    .find(|&i| records[i].rtype == "NS" && records[i].active);
                let idx = if let Some(dni) = deleg_ns_idx
                    && rng.gen_range(4) == 0
                {
                    dni
                } else {
                    non_apex_indices[rng.gen_range(non_apex_indices.len())]
                };
                let target_rec = &records[idx];

                // Mutate active flag, rdata, or ttl
                let mut new_active = target_rec.active;
                let mut new_rdata = target_rec.rdata.clone();
                let update_kind = rng.gen_range(3);
                let update_json = if update_kind == 0 {
                    // Mutate active
                    new_active = !target_rec.active;
                    json!({ "active": new_active })
                } else if update_kind == 1 && target_rec.rtype == "NS" {
                    // Mutate NS RDATA (exercise is_delegated_by_new at child delegation points)
                    new_rdata = if target_rec.rdata == "ns2.example.org." {
                        "ns3.example.org.".to_string()
                    } else {
                        "ns2.example.org.".to_string()
                    };
                    json!({ "rdata": new_rdata })
                } else if update_kind == 2 && target_rec.rtype == "NS" {
                    // Mutate NS TTL (exercises delegating NS update with active=true)
                    json!({ "ttl": 7200 })
                } else {
                    new_active = !target_rec.active;
                    json!({ "active": new_active })
                };

                let mut hypothetical = records.clone();
                hypothetical[idx].active = new_active;
                hypothetical[idx].rdata = new_rdata.clone();
                let oracle_res = validate_oracle(&zone, &hypothetical);

                let z_etag = api.zone(&zone).await.etag.unwrap();
                let reply = api
                    .call(
                        Method::PUT,
                        &format!("/api/v1/zones/{zone}/records/{}", target_rec.id),
                        Some(update_json),
                        Some(&z_etag),
                    )
                    .await;

                if reply.status.is_success() {
                    assert!(
                        oracle_res.is_ok(),
                        "Mismatch at step {step} with seed {seed}: targeted accepted update, but oracle returned {:?}",
                        oracle_res
                    );
                    records[idx].active = new_active;
                    records[idx].rdata = new_rdata;
                } else if reply.status == StatusCode::CONFLICT {
                    let code = reply.body["code"].as_str().unwrap_or("");
                    if code == "srv_target_missing_address" {
                        assert_eq!(
                            oracle_res,
                            Err(ZoneRecordError::SrvTargetMissingAddress),
                            "Mismatch at step {step} with seed {seed}: targeted rejected update with srv_target_missing_address, but oracle returned {:?}",
                            oracle_res
                        );
                    } else if code == "srv_target_alias" {
                        assert_eq!(
                            oracle_res,
                            Err(ZoneRecordError::SrvTargetAlias),
                            "Mismatch at step {step} with seed {seed}: targeted rejected update with srv_target_alias, but oracle returned {:?}",
                            oracle_res
                        );
                    }
                }
            }
            2 => {
                // Delete
                let non_apex_indices: Vec<usize> = records
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.id != apex_ns_id && r.id != child_srv_id)
                    .map(|(i, _)| i)
                    .collect();
                if non_apex_indices.is_empty() {
                    continue;
                }
                let idx = non_apex_indices[rng.gen_range(non_apex_indices.len())];
                let target_id = records[idx].id;

                let mut hypothetical = records.clone();
                hypothetical.remove(idx);
                let oracle_res = validate_oracle(&zone, &hypothetical);

                let z_etag = api.zone(&zone).await.etag.unwrap();
                let reply = api
                    .call(
                        Method::DELETE,
                        &format!("/api/v1/zones/{zone}/records/{target_id}?confirm={target_id}"),
                        None,
                        Some(&z_etag),
                    )
                    .await;

                if reply.status == StatusCode::NO_CONTENT {
                    assert!(
                        oracle_res.is_ok(),
                        "Mismatch at step {step} with seed {seed}: targeted accepted delete, but oracle returned {:?}",
                        oracle_res
                    );
                    records.remove(idx);
                } else if reply.status == StatusCode::CONFLICT {
                    let code = reply.body["code"].as_str().unwrap_or("");
                    if code == "srv_target_missing_address" {
                        assert_eq!(
                            oracle_res,
                            Err(ZoneRecordError::SrvTargetMissingAddress),
                            "Mismatch at step {step} with seed {seed}: targeted rejected delete with srv_target_missing_address, but oracle returned {:?}",
                            oracle_res
                        );
                    } else if code == "srv_target_alias" {
                        assert_eq!(
                            oracle_res,
                            Err(ZoneRecordError::SrvTargetAlias),
                            "Mismatch at step {step} with seed {seed}: targeted rejected delete with srv_target_alias, but oracle returned {:?}",
                            oracle_res
                        );
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    let ddl_pool = migrate_pool().await;
    sqlx::query("ALTER TABLE records ENABLE TRIGGER records_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE zones ENABLE TRIGGER zones_change_trigger")
        .execute(&ddl_pool)
        .await
        .unwrap();
}

/// Upper bound for any `rdns` process a test expects to exit by itself.
const RDNS_EXIT_LIMIT: Duration = Duration::from_secs(30);

/// Run `cmd` to completion, but never wait longer than `limit`.
///
/// On timeout the child is killed and the test fails naming `what` and `why`,
/// so a broken startup check fails the test instead of hanging the harness.
fn output_within(
    cmd: &mut Command,
    limit: Duration,
    what: &str,
    why: &str,
) -> std::process::Output {
    use std::io::Read;
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn rdns");
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll rdns") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what} did not exit within {} s: {why}", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    std::process::Output {
        status,
        stdout: out_reader.join().unwrap(),
        stderr: err_reader.join().unwrap(),
    }
}

/// Kills the wrapped `rdns` process when the test ends, also on panic.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn run_db_init_sql(pool: &sqlx::PgPool, app_pwd: &str, mig_pwd: &str) -> anyhow::Result<()> {
    let script = include_str!("../deploy/db-init.sql");
    let mut sql_buf = String::new();
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('\\') {
            continue;
        }
        sql_buf.push_str(line);
        sql_buf.push('\n');
    }
    let sql_buf = sql_buf
        .replace(":'app_pwd'", &format!("'{app_pwd}'"))
        .replace(":'mig_pwd'", &format!("'{mig_pwd}'"));

    sqlx::raw_sql(AssertSqlSafe(sql_buf)).execute(pool).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL; run with tests/api/run.sh"]
async fn t1_rdns_app_role_is_not_superuser_and_cannot_create_tables() {
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();

    // 1. SELECT rolsuper FROM pg_roles WHERE rolname = current_user is false
    let rolsuper: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !rolsuper,
        "current_user must not be a superuser (rolsuper must be false)"
    );

    let current_user: String = sqlx::query_scalar("SELECT current_user")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        current_user, "rdns_app",
        "runtime database user must be rdns_app"
    );

    // 2. CREATE TABLE x (i int) fails with permission denied
    let result = sqlx::query("CREATE TABLE x (i int)").execute(&pool).await;
    assert!(
        result.is_err(),
        "rdns_app must not have CREATE privilege on schema public"
    );
    let err_str = result.unwrap_err().to_string();
    assert!(
        err_str.contains("permission denied") || err_str.contains("insufficient_privilege"),
        "expected permission denied error, got: {err_str}"
    );
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL; run with tests/api/run.sh"]
async fn t2_startup_fails_before_binding_on_pending_migration() {
    let admin_pool = admin_pool().await;

    let app_pwd = test_app_password();
    let mig_pwd = test_migrate_password();
    let db_name = format!("rdns_t2_{}", unique("t2"));

    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await
        .unwrap();

    let base_admin_url = admin_database_url();
    let prefix = base_admin_url.rsplit_once('/').unwrap().0;
    let t2_admin_url = format!("{prefix}/{db_name}");
    let t2_admin_pool = sqlx::PgPool::connect(&t2_admin_url).await.unwrap();

    run_db_init_sql(&t2_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();

    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let dir = std::env::temp_dir().join(format!("rdns-t2-{}", unique("dir")));
    std::fs::create_dir_all(&dir).unwrap();
    let nobody_group = primary_group_of_nobody();
    let config = format!(
        r#"[server]
mode = "authoritative"
user = "nobody"
group = "{nobody_group}"
pidfile = "{dir}/rdns.pid"

[listeners]
udp = ["127.0.0.1:{dns_port}"]
tcp = []

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[api]
enabled = true
address = "127.0.0.1:{api_port}"
token_env = "RDNS_TEST_API_TOKEN"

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
    std::fs::write(dir.join("rdns.toml"), config).unwrap();

    let app_base = database_url().rsplit_once('/').unwrap().0.to_string();
    let t2_app_url = format!("{app_base}/{db_name}");

    let output = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("-c")
            .arg(dir.join("rdns.toml"))
            .env("RDNS_DATABASE_URL", &t2_app_url)
            .env("RDNS_TEST_API_TOKEN", TOKEN)
            .env("RDNS_LOCK_PATH", dir.join("rdns.lock")),
        RDNS_EXIT_LIMIT,
        "rdns",
        "the startup check did not fire",
    );

    let combined_output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !output.status.success(),
        "rdns must exit non-zero when database migrations are pending, output: {combined_output}"
    );

    assert!(
        combined_output.contains("--migrate-only"),
        "output must name '--migrate-only', output: {combined_output}"
    );
    assert!(
        combined_output.contains("RDNS_MIGRATE_DATABASE_URL"),
        "output must name 'RDNS_MIGRATE_DATABASE_URL', output: {combined_output}"
    );

    assert!(
        !combined_output.contains("postgres://"),
        "output must not contain database connection URL, output: {combined_output}"
    );
    assert!(
        !combined_output.contains(&app_pwd),
        "output must not contain application password, output: {combined_output}"
    );
    assert!(
        !combined_output.contains(&mig_pwd),
        "output must not contain migration password, output: {combined_output}"
    );

    let table_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'",
    )
    .fetch_one(&t2_admin_pool)
    .await
    .unwrap();
    assert_eq!(
        table_count, 0,
        "schema in public must remain unchanged (0 tables)"
    );

    let probe_connect = std::net::TcpStream::connect(format!("127.0.0.1:{api_port}"));
    assert!(probe_connect.is_err(), "listener must not have been bound");

    drop(t2_admin_pool);
    let _ = sqlx::query(AssertSqlSafe(format!("DROP DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL; run with tests/api/run.sh"]
async fn t3_migrate_only_applies_migrations_and_verifies_default_privileges() {
    let admin_pool = admin_pool().await;

    let app_pwd = test_app_password();
    let mig_pwd = test_migrate_password();
    let db_name = format!("rdns_t3_{}", unique("t3"));

    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await
        .unwrap();

    let base_admin_url = admin_database_url();
    let prefix = base_admin_url.rsplit_once('/').unwrap().0;
    let t3_admin_url = format!("{prefix}/{db_name}");
    let t3_admin_pool = sqlx::PgPool::connect(&t3_admin_url).await.unwrap();

    run_db_init_sql(&t3_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();

    let mig_base = migrate_database_url()
        .rsplit_once('/')
        .unwrap()
        .0
        .to_string();
    let t3_migrate_url = format!("{mig_base}/{db_name}");
    let app_base = database_url().rsplit_once('/').unwrap().0.to_string();
    let t3_app_url = format!("{app_base}/{db_name}");

    let run1 = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("--migrate-only")
            .env("RDNS_MIGRATE_DATABASE_URL", &t3_migrate_url),
        RDNS_EXIT_LIMIT,
        "rdns --migrate-only",
        "the migration run is stuck",
    );
    assert!(
        run1.status.success(),
        "first --migrate-only run must exit 0, stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );

    let run2 = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("--migrate-only")
            .env("RDNS_MIGRATE_DATABASE_URL", &t3_migrate_url),
        RDNS_EXIT_LIMIT,
        "rdns --migrate-only",
        "the migration run is stuck",
    );
    assert!(
        run2.status.success(),
        "second --migrate-only run must exit 0, stderr: {}",
        String::from_utf8_lossy(&run2.stderr)
    );

    let app_pool = sqlx::PgPool::connect(&t3_app_url).await.unwrap();

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(&app_pool)
        .await
        .unwrap();
    assert!(
        count > 0,
        "_sqlx_migrations must contain applied migrations"
    );

    let (zone_id,): (i64,) = sqlx::query_as(
        "INSERT INTO zones (name, soa_mname, soa_rname, revision, active) \
         VALUES ('fresh.example.', 'ns1.example.', 'hostmaster.example.', 1, true) RETURNING id",
    )
    .fetch_one(&app_pool)
    .await
    .unwrap();

    let fetched_rev: i64 = sqlx::query_scalar("SELECT revision FROM zones WHERE id = $1")
        .bind(zone_id)
        .fetch_one(&app_pool)
        .await
        .unwrap();
    assert_eq!(fetched_rev, 1);

    sqlx::query("UPDATE zones SET revision = 2 WHERE id = $1")
        .bind(zone_id)
        .execute(&app_pool)
        .await
        .unwrap();

    let (rec_id,): (i64,) = sqlx::query_as(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         VALUES ($1, 'fresh.example.', 'SOA', 'IN', 3600, 'ns1 hostmaster 1 7200 3600 1209600 300', true) \
         RETURNING id",
    )
    .bind(zone_id)
    .fetch_one(&app_pool)
    .await
    .unwrap();

    let fetched_ttl: i32 = sqlx::query_scalar("SELECT ttl FROM records WHERE id = $1")
        .bind(rec_id)
        .fetch_one(&app_pool)
        .await
        .unwrap();
    assert_eq!(fetched_ttl, 3600);

    sqlx::query("UPDATE records SET ttl = 1800 WHERE id = $1")
        .bind(rec_id)
        .execute(&app_pool)
        .await
        .unwrap();

    sqlx::query("DELETE FROM records WHERE id = $1")
        .bind(rec_id)
        .execute(&app_pool)
        .await
        .unwrap();

    sqlx::query("DELETE FROM zones WHERE id = $1")
        .bind(zone_id)
        .execute(&app_pool)
        .await
        .unwrap();

    drop(app_pool);
    drop(t3_admin_pool);
    let _ = sqlx::query(AssertSqlSafe(format!("DROP DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL; run with tests/api/run.sh"]
async fn t4_upgrade_database_from_superuser_to_separated_roles() {
    let admin_pool = admin_pool().await;

    let app_pwd = test_app_password();
    let mig_pwd = test_migrate_password();
    let db_name = format!("rdns_t4_{}", unique("t4"));

    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await
        .unwrap();

    let base_admin_url = admin_database_url();
    let prefix = base_admin_url.rsplit_once('/').unwrap().0;
    let t4_admin_url = format!("{prefix}/{db_name}");
    let t4_admin_pool = sqlx::PgPool::connect(&t4_admin_url).await.unwrap();

    // 1. Build database in OLD LAYOUT: migrations applied by bootstrap superuser
    let mig_init = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("--migrate-only")
            .env("RDNS_MIGRATE_DATABASE_URL", &t4_admin_url),
        RDNS_EXIT_LIMIT,
        "rdns --migrate-only",
        "the migration run is stuck",
    );
    assert!(
        mig_init.status.success(),
        "bootstrap superuser migrations must succeed"
    );

    let (zone_id,): (i64,) = sqlx::query_as(
        "INSERT INTO zones (name, soa_mname, soa_rname, revision, active) \
         VALUES ('upgrade.example.', 'ns1.upgrade.example.', 'hostmaster.upgrade.example.', 1, true) RETURNING id",
    )
    .fetch_one(&t4_admin_pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         VALUES ($1, 'upgrade.example.', 'NS', 'IN', 3600, 'ns1.upgrade.example.', true)",
    )
    .bind(zone_id)
    .execute(&t4_admin_pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         VALUES ($1, 'upgrade.example.', 'A', 'IN', 300, '192.0.2.42', true)",
    )
    .bind(zone_id)
    .execute(&t4_admin_pool)
    .await
    .unwrap();

    let old_owner: String = sqlx::query_scalar(
        "SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'zones'",
    )
    .fetch_one(&t4_admin_pool)
    .await
    .unwrap();
    assert_ne!(
        old_owner, "rdns_migrate",
        "old layout must not be owned by rdns_migrate"
    );

    // 2. Run db-init.sql to upgrade roles, ownership, and grants
    run_db_init_sql(&t4_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();

    // 3. Run --migrate-only
    let mig_base = migrate_database_url()
        .rsplit_once('/')
        .unwrap()
        .0
        .to_string();
    let t4_migrate_url = format!("{mig_base}/{db_name}");
    let app_base = database_url().rsplit_once('/').unwrap().0.to_string();
    let t4_app_url = format!("{app_base}/{db_name}");

    let mig_run = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("--migrate-only")
            .env("RDNS_MIGRATE_DATABASE_URL", &t4_migrate_url),
        RDNS_EXIT_LIMIT,
        "rdns --migrate-only",
        "the migration run is stuck",
    );
    assert!(
        mig_run.status.success(),
        "--migrate-only on upgraded db must succeed"
    );

    // 4. Verify every object in public is owned by rdns_migrate
    let table_owners: Vec<(String, String)> =
        sqlx::query_as("SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public'")
            .fetch_all(&t4_admin_pool)
            .await
            .unwrap();
    for (tbl, owner) in table_owners {
        assert_eq!(
            owner, "rdns_migrate",
            "table {tbl} must be owned by rdns_migrate"
        );
    }

    let seq_owners: Vec<(String, String)> = sqlx::query_as(
        "SELECT sequencename, sequenceowner FROM pg_sequences WHERE schemaname = 'public'",
    )
    .fetch_all(&t4_admin_pool)
    .await
    .unwrap();
    for (seq, owner) in seq_owners {
        assert_eq!(
            owner, "rdns_migrate",
            "sequence {seq} must be owned by rdns_migrate"
        );
    }

    // 5. Start rdns as rdns_app against the upgraded database
    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let dir = std::env::temp_dir().join(format!("rdns-t4-{}", unique("dir")));
    std::fs::create_dir_all(&dir).unwrap();
    let nobody_group = primary_group_of_nobody();
    let config = format!(
        r#"[server]
mode = "authoritative"
user = "nobody"
group = "{nobody_group}"
pidfile = "{dir}/rdns.pid"

[listeners]
udp = ["127.0.0.1:{dns_port}"]
tcp = []

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[api]
enabled = true
address = "127.0.0.1:{api_port}"
token_env = "RDNS_TEST_API_TOKEN"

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
    std::fs::write(dir.join("rdns.toml"), config).unwrap();

    let log_file = std::fs::File::create(dir.join("rdns.log")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rdns"));
    cmd.arg("-c")
        .arg(dir.join("rdns.toml"))
        .env("RDNS_DATABASE_URL", &t4_app_url)
        .env("RDNS_TEST_API_TOKEN", TOKEN)
        .env("RDNS_LOCK_PATH", dir.join("rdns.lock"))
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file);
    let mut child = KillOnDrop(cmd.spawn().unwrap());

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{api_port}");

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut healthy = false;
    while Instant::now() < deadline && child.0.try_wait().unwrap().is_none() {
        if let Ok(res) = client
            .get(format!("{base}/api/v1/health"))
            .bearer_auth(TOKEN)
            .send()
            .await
            && res.status().is_success()
        {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(healthy, "upgraded rdns server did not become healthy");

    // 6. The zone is served and editable through the API
    let get_zone = client
        .get(format!("{base}/api/v1/zones/upgrade.example"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(get_zone.status(), StatusCode::OK);
    let zone_body: Value = get_zone.json().await.unwrap();
    let z_etag = zone_body["etag"].as_str().unwrap().to_string();

    let post_rec = client
        .post(format!("{base}/api/v1/zones/upgrade.example/records"))
        .bearer_auth(TOKEN)
        .header("If-Match", &z_etag)
        .json(&json!({
            "name": "new.upgrade.example.",
            "rtype": "A",
            "rclass": "IN",
            "ttl": 300,
            "rdata": "192.0.2.142",
            "active": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_rec.status(), StatusCode::CREATED);

    drop(child);

    // 7. Run db-init.sql again: nothing changes
    run_db_init_sql(&t4_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();

    let table_owners_after: Vec<(String, String)> =
        sqlx::query_as("SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public'")
            .fetch_all(&t4_admin_pool)
            .await
            .unwrap();
    for (tbl, owner) in table_owners_after {
        assert_eq!(
            owner, "rdns_migrate",
            "table {tbl} must still be owned by rdns_migrate after rerun"
        );
    }

    drop(t4_admin_pool);
    let _ = sqlx::query(AssertSqlSafe(format!("DROP DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL; run with tests/api/run.sh"]
async fn t6_startup_fails_before_binding_on_newer_schema_migration() {
    let admin_pool = admin_pool().await;

    let app_pwd = test_app_password();
    let mig_pwd = test_migrate_password();
    let db_name = format!("rdns_t6_{}", unique("t6"));

    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await
        .unwrap();

    let admin_base = admin_database_url().rsplit_once('/').unwrap().0.to_string();
    let t6_admin_url = format!("{admin_base}/{db_name}");
    let t6_admin_pool = sqlx::PgPool::connect(&t6_admin_url).await.unwrap();

    run_db_init_sql(&t6_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();

    let mig_base = migrate_database_url()
        .rsplit_once('/')
        .unwrap()
        .0
        .to_string();
    let t6_migrate_url = format!("{mig_base}/{db_name}");

    // Apply all current migrations using rdns --migrate-only
    let mig_run = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("--migrate-only")
            .env("RDNS_MIGRATE_DATABASE_URL", &t6_migrate_url),
        RDNS_EXIT_LIMIT,
        "rdns --migrate-only",
        "the migration run is stuck",
    );
    assert!(
        mig_run.status.success(),
        "--migrate-only run must exit 0, stderr: {}",
        String::from_utf8_lossy(&mig_run.stderr)
    );

    // As rdns_migrate, insert a fake future migration row with higher version
    let t6_migrate_pool = sqlx::PgPool::connect(&t6_migrate_url).await.unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time) \
         VALUES (99991231235959, 'future_migration', now(), true, E'\\x01020304', 10)",
    )
    .execute(&t6_migrate_pool)
    .await
    .unwrap();

    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let dir = std::env::temp_dir().join(format!("rdns-t6-{}", unique("dir")));
    std::fs::create_dir_all(&dir).unwrap();
    let nobody_group = primary_group_of_nobody();
    let config = format!(
        r#"[server]
mode = "authoritative"
user = "nobody"
group = "{nobody_group}"
pidfile = "{dir}/rdns.pid"

[listeners]
udp = ["127.0.0.1:{dns_port}"]
tcp = []

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[api]
enabled = true
address = "127.0.0.1:{api_port}"
token_env = "RDNS_TEST_API_TOKEN"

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
    std::fs::write(dir.join("rdns.toml"), config).unwrap();

    let app_base = database_url().rsplit_once('/').unwrap().0.to_string();
    let t6_app_url = format!("{app_base}/{db_name}");

    let output = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("-c")
            .arg(dir.join("rdns.toml"))
            .env("RDNS_DATABASE_URL", &t6_app_url)
            .env("RDNS_TEST_API_TOKEN", TOKEN)
            .env("RDNS_LOCK_PATH", dir.join("rdns.lock")),
        RDNS_EXIT_LIMIT,
        "rdns",
        "the startup check did not fire",
    );

    let combined_output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !output.status.success(),
        "rdns must exit non-zero when database schema has unknown/newer migration, output: {combined_output}"
    );

    assert!(
        combined_output.contains("99991231235959"),
        "output must name the newer migration version, output: {combined_output}"
    );
    assert!(
        combined_output.contains("database schema is newer than this binary"),
        "output must state database schema is newer than this binary, output: {combined_output}"
    );

    assert!(
        !combined_output.contains("postgres://"),
        "output must not contain postgres:// URL, output: {combined_output}"
    );
    assert!(
        !combined_output.contains("postgresql://"),
        "output must not contain postgresql:// URL, output: {combined_output}"
    );
    assert!(
        !combined_output.contains(&app_pwd),
        "output must not contain application password, output: {combined_output}"
    );

    drop(t6_admin_pool);
    drop(t6_migrate_pool);
    let _ = sqlx::query(AssertSqlSafe(format!("DROP DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Privileges of both roles and the protections of the audit trail, as one
/// deterministic snapshot: tables, sequences, database, schema, role attributes,
/// role memberships, default privileges and triggers.
async fn privilege_snapshot(pool: &sqlx::PgPool) -> Vec<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel|' || c.relname || '|' || c.relowner::regrole::text || '|' || coalesce(c.relacl::text, '') \
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind IN ('r', 'S') \
         UNION ALL SELECT 'db|' || coalesce(datacl::text, '') FROM pg_database WHERE datname = current_database() \
         UNION ALL SELECT 'schema|' || coalesce(nspacl::text, '') FROM pg_namespace WHERE nspname = 'public' \
         UNION ALL SELECT 'role|' || rolname || '|' || concat_ws(',', rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin) \
           FROM pg_roles WHERE rolname IN ('rdns_app', 'rdns_migrate') \
         UNION ALL SELECT 'member|' || roleid::regrole::text || '|' || member::regrole::text \
           FROM pg_auth_members WHERE member::regrole::text IN ('rdns_app', 'rdns_migrate') \
         UNION ALL SELECT 'defacl|' || defaclobjtype::text || '|' || defaclrole::regrole::text || '|' || defaclacl::text FROM pg_default_acl \
         UNION ALL SELECT 'trig|' || tgname || '|' || tgrelid::regclass::text || '|' || tgenabled::text FROM pg_trigger WHERE NOT tgisinternal \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("privilege snapshot");
    assert!(
        rows.iter().any(|r| r.starts_with("rel|audit_events|"))
            && rows.iter().any(|r| r.starts_with("role|rdns_app|")),
        "privilege snapshot is missing the audit table or the serving role: {rows:?}"
    );
    rows
}

/// Assert that `sql`, run on `pool`, fails with `sqlstate` and a message
/// containing `needle`.
async fn assert_denied(pool: &sqlx::PgPool, sql: &'static str, sqlstate: &str, needle: &str) {
    match sqlx::raw_sql(sql).execute(pool).await {
        Ok(_) => panic!("`{sql}` must fail, but it succeeded"),
        Err(sqlx::Error::Database(e)) => {
            assert_eq!(
                e.code().as_deref(),
                Some(sqlstate),
                "`{sql}` failed with the wrong SQLSTATE: {}",
                e.message()
            );
            assert!(
                e.message().contains(needle),
                "`{sql}` failed with an unexpected message: {}",
                e.message()
            );
        }
        Err(other) => panic!("`{sql}` failed outside the database: {other}"),
    }
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL; run with tests/api/run.sh"]
async fn t7_serving_role_cannot_rewrite_the_audit_trail_or_the_migration_ledger() {
    let admin_pool = admin_pool().await;
    let app_pwd = test_app_password();
    let mig_pwd = test_migrate_password();
    let db_name = format!("rdns_t7_{}", unique("t7"));
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE \"{db_name}\"")))
        .execute(&admin_pool)
        .await
        .unwrap();
    let prefix = |url: String| url.rsplit_once('/').unwrap().0.to_string();
    let t7_admin_url = format!("{}/{db_name}", prefix(admin_database_url()));
    let t7_migrate_url = format!("{}/{db_name}", prefix(migrate_database_url()));
    let t7_app_url = format!("{}/{db_name}", prefix(database_url()));
    let t7_admin_pool = sqlx::PgPool::connect(&t7_admin_url).await.unwrap();

    // A fresh database prepared only by db-init.sql and rdns --migrate-only.
    run_db_init_sql(&t7_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();
    let migrated = output_within(
        Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("--migrate-only")
            .env("RDNS_MIGRATE_DATABASE_URL", &t7_migrate_url),
        RDNS_EXIT_LIMIT,
        "rdns --migrate-only",
        "the migration run is stuck",
    );
    assert!(
        migrated.status.success(),
        "--migrate-only must exit 0, stderr: {}",
        String::from_utf8_lossy(&migrated.stderr)
    );

    let app = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&t7_app_url)
        .await
        .unwrap();
    let who: (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolsuper FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(who, ("rdns_app".to_string(), false));

    // The serving role appends to and reads the audit trail ...
    sqlx::raw_sql(
        "INSERT INTO audit_events (request_id, actor, actor_role, action, resource_type, resource_name, zone_name) \
         VALUES ('t7', 'admin', 'admin', 'zone.create', 'zone', 't7.example.', 't7.example.')",
    )
    .execute(&app)
    .await
    .expect("rdns_app must append to audit_events");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(rows, 1);

    // ... and cannot rewrite, empty, or unprotect it.
    assert_denied(
        &app,
        "UPDATE audit_events SET actor = 'forged'",
        "42501",
        "permission denied",
    )
    .await;
    assert_denied(
        &app,
        "DELETE FROM audit_events",
        "42501",
        "permission denied",
    )
    .await;
    assert_denied(&app, "TRUNCATE audit_events", "42501", "permission denied").await;
    assert_denied(
        &app,
        "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete",
        "42501",
        "must be owner",
    )
    .await;
    assert_denied(
        &app,
        "SET session_replication_role = replica",
        "42501",
        "permission denied",
    )
    .await;
    // The migration ledger is read-only for the serving role.
    assert_denied(
        &app,
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (1, 'forged', true, '\\x00', 0)",
        "42501",
        "permission denied",
    )
    .await;
    assert_denied(
        &app,
        "DELETE FROM _sqlx_migrations",
        "42501",
        "permission denied",
    )
    .await;
    // No DDL, no temporary tables, no server programs.
    assert_denied(
        &app,
        "CREATE TABLE t7 (i int)",
        "42501",
        "permission denied",
    )
    .await;
    assert_denied(
        &app,
        "CREATE TEMP TABLE t7 (i int)",
        "42501",
        "temporary tables",
    )
    .await;
    assert_denied(
        &app,
        "COPY (SELECT 1) TO PROGRAM 'true'",
        "42501",
        "external program",
    )
    .await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(rows, 1, "the audit trail must be unchanged");

    // Even the owner cannot empty the audit trail: TRUNCATE has its own trigger.
    let owner = sqlx::PgPool::connect(&t7_migrate_url).await.unwrap();
    assert_denied(&owner, "TRUNCATE audit_events", "P0001", "append-only").await;

    // A second db-init.sql run changes nothing.
    let before = privilege_snapshot(&t7_admin_pool).await;
    run_db_init_sql(&t7_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();
    assert_eq!(
        privilege_snapshot(&t7_admin_pool).await,
        before,
        "a second db-init.sql run must not change any privilege"
    );

    // Rights added by hand are taken back by the next db-init.sql run. The role
    // changes are cluster-wide, so the restore runs before any assertion can fail.
    sqlx::raw_sql(
        "ALTER ROLE rdns_app CREATEDB BYPASSRLS; \
         GRANT rdns_migrate TO rdns_app; \
         DROP ROLE IF EXISTS rdns_t7_granter; \
         CREATE ROLE rdns_t7_granter NOLOGIN; \
         GRANT pg_execute_server_program TO rdns_t7_granter WITH ADMIN OPTION; \
         GRANT pg_execute_server_program TO rdns_app GRANTED BY rdns_t7_granter; \
         GRANT UPDATE, TRUNCATE ON audit_events TO rdns_app; \
         GRANT INSERT ON _sqlx_migrations TO rdns_app; \
         GRANT CREATE ON SCHEMA public TO rdns_app",
    )
    .execute(&t7_admin_pool)
    .await
    .unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "GRANT TEMPORARY ON DATABASE \"{db_name}\" TO PUBLIC"
    )))
    .execute(&t7_admin_pool)
    .await
    .unwrap();
    let tampered = privilege_snapshot(&t7_admin_pool).await;
    run_db_init_sql(&t7_admin_pool, &app_pwd, &mig_pwd)
        .await
        .unwrap();
    let restored = privilege_snapshot(&t7_admin_pool).await;
    sqlx::raw_sql(
        "REVOKE pg_execute_server_program FROM rdns_t7_granter CASCADE; \
         DROP ROLE rdns_t7_granter",
    )
    .execute(&t7_admin_pool)
    .await
    .unwrap();
    assert_ne!(
        tampered, before,
        "the tampering step must change the snapshot, or this test proves nothing"
    );
    assert_eq!(
        restored, before,
        "db-init.sql must take back every right added by hand"
    );

    app.close().await;
    owner.close().await;
    t7_admin_pool.close().await;
    let _ = sqlx::query(AssertSqlSafe(format!(
        "DROP DATABASE \"{db_name}\" WITH (FORCE)"
    )))
    .execute(&admin_pool)
    .await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn audit_events_record_committed_mutations_reject_updates_and_honor_readonly_role() {
    let api = start().await;
    let zone = format!("{}.example.", unique("audit"));
    let zone_path = zone.trim_end_matches('.');

    // Read-only principal can read zones and audit log, but cannot create a zone.
    let ro_read = api
        .client
        .get(format!("{}/api/v1/zones", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_read.status(), StatusCode::OK);
    assert!(ro_read.headers().get("x-request-id").is_some());

    let ro_write = api
        .client
        .post(format!("{}/api/v1/zones", api.base))
        .bearer_auth(RO_TOKEN)
        .header("x-request-id", "audit-denied-1")
        .json(&json!({
            "name": zone,
            "soa_mname": format!("ns1.{zone}"),
            "soa_rname": format!("hostmaster.{zone}")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_write.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ro_write.headers().get("x-request-id").unwrap(),
        "audit-denied-1"
    );

    // Denied mutation by authenticated readonly principal is recorded with outcome = "denied".
    let denied_res = api
        .client
        .get(format!(
            "{}/api/v1/audit?actor=auditor-ro&action=auth.denied&limit=10",
            api.base
        ))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(denied_res.status(), StatusCode::OK);
    let denied_text = denied_res.text().await.unwrap();
    assert!(!denied_text.contains(RO_TOKEN), "audit leaked RO_TOKEN");
    assert!(!denied_text.contains(TOKEN), "audit leaked admin TOKEN");
    let denied_page: Value = serde_json::from_str(&denied_text).unwrap();
    let denied_event = denied_page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ev| ev["request_id"] == "audit-denied-1")
        .unwrap_or_else(|| panic!("expected denied audit row for audit-denied-1: {denied_page}"));
    assert_eq!(denied_event["outcome"], "denied");
    assert_eq!(denied_event["actor"], "auditor-ro");
    assert_eq!(denied_event["actor_role"], "readonly");
    assert_eq!(denied_event["action"], "auth.denied");
    assert!(denied_event["zone_revision"].is_null());

    // Admin creates zone with an explicit X-Request-Id, adds apex NS, activates, then fails a stale write.
    let created = api
        .client
        .post(format!("{}/api/v1/zones", api.base))
        .bearer_auth(TOKEN)
        .header("x-request-id", "audit-create-1")
        .json(&json!({
            "name": zone,
            "soa_mname": format!("ns1.{zone}"),
            "soa_rname": format!("hostmaster.{zone}")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(
        created.headers().get("x-request-id").unwrap(),
        "audit-create-1"
    );
    let etag1 = created
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let rec = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({
                "name": zone,
                "type": "NS",
                "ttl": 300,
                "rdata": format!("ns1.{zone}")
            })),
            Some(&etag1),
        )
        .await;
    assert_eq!(rec.status, StatusCode::CREATED, "{}", rec.text);
    let etag2 = rec.etag.unwrap();

    // Failed write with stale ETag must NOT emit an audit event.
    let stale = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_path}"),
            Some(json!({ "active": true })),
            Some(&etag1),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_path}"),
            Some(json!({ "active": true })),
            Some(&etag2),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
    let etag3 = activated.etag.unwrap();

    // Add a TXT record containing sensitive RDATA; SEC-007 requires it never leaks into audit_events.
    let txt_probe = "rdns-txt-rdata-must-stay-redacted";
    let txt_rec = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({
                "name": format!("probe.{zone}"),
                "type": "TXT",
                "ttl": 300,
                "rdata": format!("\"{txt_probe}\"")
            })),
            Some(&etag3),
        )
        .await;
    assert_eq!(txt_rec.status, StatusCode::CREATED, "{}", txt_rec.text);

    // Read-only principal reads the audit trail with keyset pagination (limit=2).
    let page1_res = api
        .client
        .get(format!("{}/api/v1/audit?zone={zone}&limit=2", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(page1_res.status(), StatusCode::OK);
    let page1_text = page1_res.text().await.unwrap();
    assert!(
        !page1_text.contains(txt_probe),
        "SEC-007 violated: sensitive TXT RDATA leaked into audit response: {page1_text}"
    );
    assert!(!page1_text.contains(TOKEN), "audit leaked admin TOKEN");
    assert!(!page1_text.contains(RO_TOKEN), "audit leaked RO_TOKEN");
    let page1: Value = serde_json::from_str(&page1_text).unwrap();
    let items1 = page1["items"].as_array().unwrap();
    assert_eq!(
        items1.len(),
        2,
        "expected 2 newest events on page 1: {page1}"
    );
    assert_eq!(items1[0]["action"], "record.create");
    assert_eq!(items1[0]["outcome"], "committed");
    assert_eq!(items1[0]["actor"], "primary-admin");
    assert_eq!(items1[0]["actor_role"], "admin");
    assert_eq!(items1[1]["action"], "zone.update");
    assert_eq!(items1[1]["outcome"], "committed");
    let cursor = page1["next_cursor"].as_str().expect("next_cursor expected");

    let page2_res = api
        .client
        .get(format!(
            "{}/api/v1/audit?zone={zone}&limit=2&cursor={cursor}",
            api.base
        ))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(page2_res.status(), StatusCode::OK);
    let page2: Value = page2_res.json().await.unwrap();
    let items2 = page2["items"].as_array().unwrap();
    assert_eq!(
        items2.len(),
        2,
        "expected 2 remaining events on page 2: {page2}"
    );
    assert_eq!(items2[0]["action"], "record.create");
    assert_eq!(items2[0]["outcome"], "committed");
    assert_eq!(items2[1]["action"], "zone.create");
    assert_eq!(items2[1]["outcome"], "committed");
    assert_eq!(items2[1]["request_id"], "audit-create-1");
    assert!(page2["next_cursor"].is_null());

    // Append-only guarantee: the serving role holds no UPDATE or DELETE right
    // (t7), and the trigger rejects them even for the table owner.
    let pool = migrate_pool().await;
    let audit_id = items2[1]["id"].as_i64().unwrap();
    let upd_err = sqlx::query("UPDATE audit_events SET actor = 'tampered' WHERE id = $1")
        .bind(audit_id)
        .execute(&pool)
        .await
        .expect_err("UPDATE on audit_events must be rejected by append-only trigger");
    assert!(
        upd_err.to_string().contains("audit_events is append-only"),
        "unexpected UPDATE error: {upd_err}"
    );
    let del_err = sqlx::query("DELETE FROM audit_events WHERE id = $1")
        .bind(audit_id)
        .execute(&pool)
        .await
        .expect_err("DELETE on audit_events must be rejected by append-only trigger");
    assert!(
        del_err.to_string().contains("audit_events is append-only"),
        "unexpected DELETE error: {del_err}"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn corrupted_zone_load_surfaces_load_state_error_and_recovers_without_leaking_credentials() {
    let api = start().await;
    let zone = format!("{}.test.", unique("ops003"));
    let zone_path = zone.trim_end_matches('.');

    // Create zone, add apex NS, and activate it so DatabaseBackend loads it into the catalog.
    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}")
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let zone_id = created.body["id"].as_i64().unwrap();
    let etag1 = created.etag.unwrap();

    let ns = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({
                "name": zone,
                "type": "NS",
                "ttl": 300,
                "rdata": format!("ns1.{zone}")
            })),
            Some(&etag1),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED, "{}", ns.text);
    let etag2 = ns.etag.unwrap();

    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_path}"),
            Some(json!({ "active": true })),
            Some(&etag2),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);

    // Wait for initial successful catalog load to appear in load_state.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let got = api
            .call(
                Method::GET,
                &format!("/api/v1/zones/{zone_path}"),
                None,
                None,
            )
            .await;
        assert_eq!(got.status, StatusCode::OK);
        if got.body["load_state"]["last_loaded_at_unix_ms"]
            .as_u64()
            .is_some()
            && got.body["load_state"]["last_error"].is_null()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for initial zone load_state: {}",
            got.text
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Inject a corrupted record directly into PostgreSQL (bypassing API validation).
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url())
        .await
        .unwrap();
    let bad_record_id: i64 = sqlx::query_scalar(
        "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata, active) \
         VALUES ($1, $2, 'A', 'IN', 300, 'not-an-ipv4', true) RETURNING id",
    )
    .bind(zone_id)
    .bind(format!("bad.{zone}"))
    .fetch_one(&pool)
    .await
    .unwrap();

    // Poll until load_state.last_error and health.zone_sync.errored_zones surface the failure.
    let db_url = database_url();
    let db_password = db_url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('@').next())
        .and_then(|creds| creds.split(':').nth(1))
        .unwrap_or("");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let got = api
            .call(
                Method::GET,
                &format!("/api/v1/zones/{zone_path}"),
                None,
                None,
            )
            .await;
        assert_eq!(got.status, StatusCode::OK);
        if let Some(err_text) = got.body["load_state"]["last_error"].as_str() {
            assert!(!err_text.is_empty());
            if !db_password.is_empty() {
                assert!(
                    !got.text.contains(db_password),
                    "zone load_state leaked DB credentials"
                );
            }
            assert!(
                got.body["load_state"]["last_error_at_unix_ms"]
                    .as_u64()
                    .is_some()
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for load_state.last_error: {}",
            got.text
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let health = api.call(Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert!(
        health.body["zone_sync"]["errored_zones"].as_u64().unwrap() >= 1,
        "expected errored_zones >= 1 in health: {}",
        health.text
    );
    assert_eq!(health.body["rpz"]["status"], "ok");

    // Repair the corrupted row and confirm load_state.last_error clears.
    sqlx::query("DELETE FROM records WHERE id = $1")
        .bind(bad_record_id)
        .execute(&pool)
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let got = api
            .call(
                Method::GET,
                &format!("/api/v1/zones/{zone_path}"),
                None,
                None,
            )
            .await;
        assert_eq!(got.status, StatusCode::OK);
        if got.body["load_state"]["last_error"].is_null() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for load_state recovery: {}",
            got.text
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let recovered_health = api.call(Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(recovered_health.status, StatusCode::OK);
    assert_eq!(recovered_health.body["zone_sync"]["errored_zones"], 0);
}

async fn start_with_dns_and_metrics() -> (Api, u16, u16) {
    for _ in 0..5 {
        let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let metrics_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        static NEXT_M: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rdns-ops004-{}-{}",
            std::process::id(),
            NEXT_M.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let nobody_group = primary_group_of_nobody();
        let config = format!(
            r#"[server]
mode = "authoritative"
user = "nobody"
group = "{nobody_group}"
pidfile = "{dir}/rdns.pid"

[listeners]
udp = ["127.0.0.1:{dns_port}"]
tcp = []

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[api]
enabled = true
address = "127.0.0.1:{port}"
token_env = "RDNS_TEST_API_TOKEN"
operator_id = "primary-admin"

[control]
socket = "{dir}/c"

[metrics]
enabled = true
address = "127.0.0.1:{metrics_port}"

[logging]
level = "warn"
format = "text"

[security]
sandbox = false
"#,
            dir = dir.display()
        );
        std::fs::write(dir.join("rdns.toml"), config).unwrap();
        let log = std::fs::File::create(dir.join("rdns.log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_rdns"))
            .arg("-c")
            .arg(dir.join("rdns.toml"))
            .env("RDNS_DATABASE_URL", database_url())
            .env("RDNS_TEST_API_TOKEN", TOKEN)
            .env("RDNS_LOCK_PATH", dir.join("rdns.lock"))
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut api = Api {
            child,
            dir,
            base: format!("http://127.0.0.1:{port}"),
            client: Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline && api.child.try_wait().unwrap().is_none() {
            if let Ok(response) = api
                .client
                .get(format!("{}/api/v1/health", api.base))
                .bearer_auth(TOKEN)
                .send()
                .await
                && response.status() == StatusCode::OK
            {
                return (api, dns_port, metrics_port);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    panic!("rdns with metrics did not start");
}

fn parse_prom_metric(body: &str, key: &str) -> f64 {
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix(key)
            && let Some(v) = rest.strip_prefix(' ')
        {
            return v
                .trim()
                .parse::<f64>()
                .unwrap_or_else(|e| panic!("bad metric {key}={v:?}: {e}"));
        }
    }
    panic!("metric {key} not found in Prometheus scrape:\n{body}");
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn runtime_stats_reconcile_with_prometheus_metrics_over_interval_and_reset_on_restart() {
    let (api1, dns_port1, metrics_port1) = start_with_dns_and_metrics().await;

    // Seed an active authoritative zone and wait for catalog load.
    let zone = format!("{}.test.", unique("ops004"));
    let zone_path = zone.trim_end_matches('.');
    let created = api1
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}")
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let etag1 = created.etag.unwrap();
    let ns = api1
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({
                "name": zone,
                "type": "NS",
                "ttl": 300,
                "rdata": format!("ns1.{zone}")
            })),
            Some(&etag1),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED, "{}", ns.text);
    let etag2 = ns.etag.unwrap();
    let a_rec = api1
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({
                "name": format!("www.{zone}"),
                "type": "A",
                "ttl": 300,
                "rdata": "192.0.2.44"
            })),
            Some(&etag2),
        )
        .await;
    assert_eq!(a_rec.status, StatusCode::CREATED, "{}", a_rec.text);
    let etag3 = a_rec.etag.unwrap();
    let active = api1
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_path}"),
            Some(json!({ "active": true })),
            Some(&etag3),
        )
        .await;
    assert_eq!(active.status, StatusCode::OK, "{}", active.text);

    // Wait until UDP serves www.{zone} A.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (answers, rcode, aa) = dns_answers(dns_port1, &format!("www.{zone}"), 1);
        if rcode == 0 && aa && !answers.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "zone did not load on UDP");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Send a fixed burst of 5 UDP queries over the test interval.
    for _ in 0..5 {
        let (_answers, rcode, aa) = dns_answers(dns_port1, &format!("www.{zone}"), 1);
        assert_eq!(rcode, 0);
        assert!(aa);
    }

    // Reconcile GET /api/v1/runtime/stats against HTTP GET /metrics.
    let stats1 = api1
        .call(Method::GET, "/api/v1/runtime/stats", None, None)
        .await;
    assert_eq!(stats1.status, StatusCode::OK);
    let prom1 = api1
        .client
        .get(format!("http://127.0.0.1:{metrics_port1}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert_eq!(
        stats1.body["cache"]["entries"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_entries")
    );
    assert_eq!(
        stats1.body["cache"]["max_entries"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_max_entries")
    );
    assert_eq!(
        stats1.body["cache"]["estimated_bytes"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_estimated_bytes")
    );
    assert_eq!(
        stats1.body["cache"]["max_estimated_bytes"]
            .as_u64()
            .unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_max_estimated_bytes")
    );
    assert_eq!(
        stats1.body["cache"]["hits"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_hits_total")
    );
    assert_eq!(
        stats1.body["cache"]["misses"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_misses_total")
    );
    assert_eq!(
        stats1.body["cache"]["insertions"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_insertions_total")
    );
    assert_eq!(
        stats1.body["cache"]["rejected_admissions"]
            .as_u64()
            .unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_admission_rejections_total")
    );
    assert_eq!(
        stats1.body["cache"]["evictions"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_cache_evictions_total")
    );
    assert_eq!(
        stats1.body["udp"]["inflight_rejections"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_udp_inflight_rejections_total")
    );
    assert_eq!(
        stats1.body["udp"]["resolution_timeouts"].as_u64().unwrap() as f64,
        parse_prom_metric(&prom1, "rdns_udp_resolution_timeouts_total")
    );
    let boot_id_1 = stats1.body["boot_id"].as_str().unwrap().to_string();
    let started_1 = stats1.body["started_at_unix_ms"].as_u64().unwrap();
    let prom_start_1 = parse_prom_metric(&prom1, "rdns_process_start_time_seconds");
    assert!(
        ((started_1 as f64 / 1000.0) - prom_start_1).abs() < 0.01,
        "started_at_unix_ms ({started_1}) does not reconcile with rdns_process_start_time_seconds ({prom_start_1})"
    );
    assert!(
        parse_prom_metric(
            &prom1,
            "rdns_queries_total{transport=\"udp\",rcode=\"NOERROR\"}"
        ) >= 6.0
    );

    // Restart rDNS process and confirm boot_id changes, start time advances, and counters reset to 0.
    drop(api1);
    let (api2, _dns_port2, metrics_port2) = start_with_dns_and_metrics().await;
    let stats2 = api2
        .call(Method::GET, "/api/v1/runtime/stats", None, None)
        .await;
    assert_eq!(stats2.status, StatusCode::OK);
    let prom2 = api2
        .client
        .get(format!("http://127.0.0.1:{metrics_port2}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    let boot_id_2 = stats2.body["boot_id"].as_str().unwrap().to_string();
    let started_2 = stats2.body["started_at_unix_ms"].as_u64().unwrap();
    assert_ne!(boot_id_1, boot_id_2, "restart must produce a fresh boot_id");
    assert!(
        started_2 >= started_1,
        "restarted process start timestamp must not go backwards"
    );
    assert_eq!(
        parse_prom_metric(
            &prom2,
            "rdns_queries_total{transport=\"udp\",rcode=\"NOERROR\"}"
        ),
        0.0,
        "counters must reset to 0 on process restart"
    );
}

/// MGMT-020: authenticated cache flush requires the admin role, clears cache
/// entries, and writes a transactional `cache.flush` audit event.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn cache_flush_requires_admin_flushes_entries_and_writes_audit_event() {
    let api = start().await;

    // Read-only token must be rejected with 403 Forbidden.
    let ro_reply = api
        .client
        .post(format!("{}/api/v1/cache/flush", api.base))
        .bearer_auth(RO_TOKEN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_reply.status(), StatusCode::FORBIDDEN);

    // Admin token succeeds for both single-name and full flushes.
    let name_flush = api
        .call(
            Method::POST,
            "/api/v1/cache/flush",
            Some(json!({ "name": "www.example.test" })),
            None,
        )
        .await;
    assert_eq!(name_flush.status, StatusCode::OK, "{}", name_flush.text);
    assert_eq!(name_flush.body["scope"], "name");
    assert_eq!(name_flush.body["name"], "www.example.test.");

    let full_flush = api
        .call(Method::POST, "/api/v1/cache/flush", Some(json!({})), None)
        .await;
    assert_eq!(full_flush.status, StatusCode::OK, "{}", full_flush.text);
    assert_eq!(full_flush.body["scope"], "all");
    assert!(full_flush.body["name"].is_null());

    // Verify transactional audit event recorded for cache.flush.
    let audit = api
        .call(
            Method::GET,
            "/api/v1/audit?action=cache.flush&limit=10",
            None,
            None,
        )
        .await;
    assert_eq!(audit.status, StatusCode::OK, "{}", audit.text);
    let items = audit.body["items"].as_array().unwrap();
    assert!(
        items.len() >= 2,
        "expected at least 2 cache.flush audit events, got {}",
        items.len()
    );
    assert_eq!(items[0]["resource_type"], "cache");
    assert_eq!(items[0]["outcome"], "committed");
}

/// DIAG-001 / DIAG-002: controlled local-engine query diagnostics are allowed
/// for readonly and admin tokens, answer active authoritative records, and
/// reject meta RR types and unknown (SSRF-style) fields.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn diagnostics_query_answers_active_zone_record_and_rejects_invalid_input() {
    let api = start().await;
    let zone = format!("{}.example.", unique("diag"));
    let created = api.create_zone(&zone).await;
    let mut etag = created.etag.clone().unwrap();
    let zone_path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));

    // Add apex NS and an A record, then activate the zone.
    let ns = api
        .call(
            Method::POST,
            &format!("{zone_path}/records"),
            Some(json!({
                "name": zone,
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "ns1.example.net.",
                "active": true
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED, "{}", ns.text);
    etag = ns.etag.unwrap();

    let host = format!("app.{zone}");
    let rec = api
        .call(
            Method::POST,
            &format!("{zone_path}/records"),
            Some(json!({
                "name": host,
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "198.51.100.77",
                "active": true
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(rec.status, StatusCode::CREATED, "{}", rec.text);
    etag = rec.etag.unwrap();

    let act = api
        .call(
            Method::PATCH,
            &zone_path,
            Some(json!({ "active": true })),
            Some(&etag),
        )
        .await;
    assert_eq!(act.status, StatusCode::OK, "{}", act.text);

    // Wait briefly for LISTEN/NOTIFY catalog sync, then run diagnostic query as readonly principal.
    let mut matched = false;
    for _ in 0..30 {
        let diag = api
            .client
            .post(format!("{}/api/v1/diagnostics/query", api.base))
            .bearer_auth(RO_TOKEN)
            .json(&json!({ "name": host, "rtype": "A", "dnssec_ok": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(diag.status(), StatusCode::OK);
        let body: Value = diag.json().await.unwrap();
        if body["rcode"] == "NOERROR"
            && body["authoritative"] == true
            && body["answers"]
                .as_array()
                .is_some_and(|a| a.iter().any(|r| r["rdata"] == "198.51.100.77"))
        {
            matched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        matched,
        "diagnostics query did not observe synced authoritative record for {host}"
    );

    // Reject unknown SSRF-like fields (422) and meta RR types like ANY (400).
    let ssrf = api
        .call(
            Method::POST,
            "/api/v1/diagnostics/query",
            Some(json!({ "name": host, "server": "169.254.169.254" })),
            None,
        )
        .await;
    assert_eq!(ssrf.status, StatusCode::UNPROCESSABLE_ENTITY);

    let meta = api
        .call(
            Method::POST,
            "/api/v1/diagnostics/query",
            Some(json!({ "name": host, "rtype": "ANY" })),
            None,
        )
        .await;
    assert_eq!(meta.status, StatusCode::BAD_REQUEST);
    assert_eq!(meta.body["code"], "invalid_record_type");
}

/// OPS-005: management audit events form a verifiable SHA-256 hash chain
/// across committed and denied operations, exposed via GET /api/v1/audit/verify.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn audit_hash_chain_verifies_end_to_end() {
    let api = start().await;
    let zone = format!("{}.example.", unique("chain"));
    let created = api.create_zone(&zone).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);

    // Trigger a denied mutation with the readonly token so both committed and denied rows link.
    let denied = api
        .client
        .post(format!("{}/api/v1/cache/flush", api.base))
        .bearer_auth(RO_TOKEN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let verified = api
        .client
        .get(format!("{}/api/v1/audit/verify", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(verified.status(), StatusCode::OK);
    let body: Value = verified.json().await.unwrap();
    assert_eq!(
        body["valid"], true,
        "audit hash chain verification failed: {body}"
    );
    assert!(
        body["checked_events"].as_u64().unwrap() >= 2,
        "expected at least 2 chained audit events: {body}"
    );
    assert!(body["first_broken_id"].is_null());
    assert_eq!(
        body["head_hash"].as_str().map(str::len),
        Some(64),
        "head_hash must be a 64-char SHA-256 hex digest: {body}"
    );
}

/// MGMT-029: Idempotency-Key replays an identical mutating request with the
/// stored response without applying it twice, rejects payload mismatches with
/// 409 idempotency_key_conflict, and rejects malformed keys with 400.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn idempotency_key_replays_identical_write_and_rejects_payload_mismatch() {
    let api = start().await;
    let zone = format!("{}.example.", unique("idem"));
    let other_zone = format!("{}.example.", unique("idem-other"));
    let key = format!("idem-key-{}", unique("req"));
    let payload = json!({
        "name": zone,
        "soa_mname": format!("ns1.{zone}"),
        "soa_rname": format!("hostmaster.{zone}"),
    });

    // Invalid key syntax returns 400 invalid_idempotency_key before creating anything.
    let invalid = api
        .send(
            Method::POST,
            "/api/v1/zones",
            Some(&payload),
            &[("Idempotency-Key", "bad key with space")],
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{}", invalid.text);
    assert_eq!(invalid.body["code"], "invalid_idempotency_key");

    // First write creates the zone (201 Created).
    let first = api
        .send(
            Method::POST,
            "/api/v1/zones",
            Some(&payload),
            &[("Idempotency-Key", &key)],
        )
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    assert!(first.headers.get("idempotency-replayed").is_none());

    // Exact replay with same Idempotency-Key returns the stored 201 + ETag + Idempotency-Replayed: true.
    let replay = api
        .send(
            Method::POST,
            "/api/v1/zones",
            Some(&payload),
            &[("Idempotency-Key", &key)],
        )
        .await;
    assert_eq!(replay.status, StatusCode::CREATED, "{}", replay.text);
    assert_eq!(
        replay
            .headers
            .get("idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(replay.body["id"], first.body["id"]);
    assert_eq!(replay.etag, first.etag);

    // Reusing the same Idempotency-Key with a different payload returns 409 idempotency_key_conflict.
    let conflict = api
        .send(
            Method::POST,
            "/api/v1/zones",
            Some(&json!({
                "name": other_zone,
                "soa_mname": format!("ns1.{other_zone}"),
                "soa_rname": format!("hostmaster.{other_zone}"),
            })),
            &[("Idempotency-Key", &key)],
        )
        .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT, "{}", conflict.text);
    assert_eq!(conflict.body["code"], "idempotency_key_conflict");
}

/// SEC-008: Sending SIGTERM while a zone/record write is blocked mid-flight in
/// PostgreSQL either drains and commits atomically (record + revision + audit)
/// or rolls back cleanly with zero partial rows, leaving a restarted server and
/// catalog completely consistent.
#[cfg(unix)]
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn sigterm_during_in_flight_write_leaves_postgres_and_catalog_consistent() {
    let mut api = start().await;
    let zone = format!("{}.example.", unique("sigterm-write"));

    let created = api
        .send(
            Method::POST,
            "/api/v1/zones",
            Some(&json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}"),
            })),
            &[],
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let zone_etag = created.etag.clone().expect("zone creation ETag");

    let first_rec = api
        .send(
            Method::POST,
            &format!("/api/v1/zones/{zone}/records"),
            Some(&json!({
                "name": format!("www1.{zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "192.0.2.1",
                "active": true,
            })),
            &[("If-Match", &zone_etag)],
        )
        .await;
    assert_eq!(first_rec.status, StatusCode::CREATED, "{}", first_rec.text);
    let rev2_etag = first_rec.etag.clone().expect("rev2 ETag");

    // Lock the zone row in an external transaction so the next API write enters
    // PostgreSQL and stalls mid-flight before commit.
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let mut blocker = pool.begin().await.unwrap();
    let locked_zone_id: i64 = sqlx::query_scalar("SELECT id FROM zones WHERE name = $1 FOR UPDATE")
        .bind(&zone)
        .fetch_one(&mut *blocker)
        .await
        .unwrap();

    let inflight_client = api.client.clone();
    let inflight_url = format!("{}/api/v1/zones/{zone}/records", api.base);
    let www2 = format!("www2.{zone}");
    let inflight_payload = json!({
        "name": www2,
        "rtype": "A",
        "rclass": "IN",
        "ttl": 300,
        "rdata": "192.0.2.2",
        "active": true,
    });
    let inflight_task = tokio::spawn(async move {
        inflight_client
            .post(inflight_url)
            .bearer_auth(TOKEN)
            .header("If-Match", rev2_etag)
            .json(&inflight_payload)
            .send()
            .await
    });

    // Give the request time to enter the DB lock, then send SIGTERM.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let pid = api.child.id();
    let term_status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("send SIGTERM to rdns");
    assert!(term_status.success(), "kill -TERM failed");

    // Hold lock briefly while graceful shutdown begins, then release so the
    // server can finish draining or roll back cleanly.
    tokio::time::sleep(Duration::from_millis(150)).await;
    blocker.rollback().await.unwrap();

    let _ = tokio::time::timeout(Duration::from_secs(12), inflight_task).await;

    let deadline = Instant::now() + Duration::from_secs(12);
    let exit_status = loop {
        if let Some(status) = api.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "rdns did not exit cleanly after SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        exit_status.success(),
        "rdns exited non-zero on SIGTERM: {exit_status:?}"
    );

    // Verify atomic PostgreSQL consistency: www1 intact, and www2 + revision +
    // audit event are either all committed or all absent.
    let www1_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM records WHERE zone_id = $1 AND name = $2")
            .bind(locked_zone_id)
            .bind(format!("www1.{zone}"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        www1_count, 1,
        "previously committed www1 record must remain"
    );

    let www2_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM records WHERE zone_id = $1 AND name = $2")
            .bind(locked_zone_id)
            .bind(&www2)
            .fetch_one(&pool)
            .await
            .unwrap();
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM zones WHERE id = $1")
        .bind(locked_zone_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let www2_audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE zone_name = $1 AND resource_name = $2 AND outcome = 'committed'",
    )
    .bind(&zone)
    .bind(&www2)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert!(
        www2_count == 0 || www2_count == 1,
        "unexpected www2 row count {www2_count}"
    );
    assert_eq!(
        www2_audit_count, www2_count,
        "audit event and record row must commit or roll back atomically"
    );
    assert_eq!(
        revision,
        2 + www2_count,
        "zone revision must match committed record state"
    );

    // Restart a fresh rdns server against the same DB and verify clean read.
    let restarted = start().await;
    let listed = restarted
        .send(
            Method::GET,
            &format!("/api/v1/zones/{zone}/records"),
            None,
            &[],
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    let items = listed.body["items"].as_array().expect("records array");
    assert_eq!(items.len(), (1 + www2_count) as usize);
}

fn zone_serial_header(reply: &Reply) -> i64 {
    reply
        .headers
        .get("x-zone-serial")
        .expect("every write response must carry X-Zone-Serial (AUTH-004)")
        .to_str()
        .unwrap()
        .parse::<i64>()
        .expect("X-Zone-Serial must be a decimal integer")
}

fn dns_query_message(port: u16, name: &str, qtype: u16) -> rdns_server::protocol::message::Message {
    use rdns_server::protocol::header::Header;
    use rdns_server::protocol::message::Message;
    use rdns_server::protocol::name::DnsName;
    use rdns_server::protocol::opcode::Opcode;
    use rdns_server::protocol::rcode::Rcode;
    use rdns_server::protocol::record::{Question, RecordClass, RecordType};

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
            name: DnsName::from_str(name).unwrap(),
            qtype: RecordType::from(qtype),
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    };
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .send_to(&query.encode(), ("127.0.0.1", port))
        .unwrap();
    let mut packet = vec![0u8; 4096];
    let len = socket.recv(&mut packet).unwrap();
    Message::decode(&packet[..len]).expect("server DNS response must decode")
}

/// AUTH-004: verifies RFC 1982 SOA serial wrap (`2^32 - 1 -> 0 -> 1`) in
/// PostgreSQL, inactive-record mutation serial advancement, true no-op serial
/// stability, half-range-ambiguous and non-advancing explicit serial refusal
/// with rollback, and `X-Zone-Serial` exposure on every write response.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn auth004_soa_serial_wrap_half_range_inactive_and_rollback_in_postgres() {
    let api = start().await;
    let zone = format!("{}.example.", unique("auth004"));
    let zone_path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let records_path = format!("{zone_path}/records");

    // 1. Create zone at u32::MAX (4294967295).
    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}"),
                "soa_serial": u32::MAX as i64,
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(created.body["soa_serial"], u32::MAX as i64);
    assert_eq!(zone_serial_header(&created), u32::MAX as i64);
    let mut etag = created.etag.unwrap();

    // 2. Adding an INACTIVE record advances serial modulo 2^32: 4294967295 -> 0.
    let added = api
        .call(
            Method::POST,
            &records_path,
            Some(json!({
                "name": format!("draft.{zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "192.0.2.10",
                "active": false,
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    assert_eq!(zone_serial_header(&added), 0, "serial must wrap to 0");
    assert_eq!(api.zone(&zone).await.body["soa_serial"], 0);
    let record_id = added.body["id"].as_i64().unwrap();
    etag = added.etag.unwrap();

    // 3. True no-op PUT on the inactive record keeps serial at 0 and revision unchanged.
    let before_noop = api.state(&zone).await;
    let noop = api
        .call(
            Method::PUT,
            &format!("{records_path}/{record_id}"),
            Some(json!({"ttl": 300, "active": false})),
            Some(&etag),
        )
        .await;
    assert_eq!(noop.status, StatusCode::OK, "{}", noop.text);
    assert_eq!(zone_serial_header(&noop), 0);
    assert_eq!(api.state(&zone).await, before_noop);

    // 4. Mutating the inactive record advances 0 -> 1.
    let mutated = api
        .call(
            Method::PUT,
            &format!("{records_path}/{record_id}"),
            Some(json!({"ttl": 600, "active": false})),
            Some(&etag),
        )
        .await;
    assert_eq!(mutated.status, StatusCode::OK, "{}", mutated.text);
    assert_eq!(zone_serial_header(&mutated), 1);
    assert_eq!(api.zone(&zone).await.body["soa_serial"], 1);
    etag = mutated.etag.unwrap();

    // 5. Reject non-advancing explicit serial and half-range-ambiguous serial (1 + 2^31).
    let before_bad_serial = api.state(&zone).await;
    for bad_serial in [1i64, 0x8000_0001i64] {
        let refused = api
            .call(
                Method::PATCH,
                &zone_path,
                Some(json!({"soa_refresh": 7200, "soa_serial": bad_serial})),
                Some(&etag),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "serial {bad_serial} must be rejected: {}",
            refused.text
        );
        assert_eq!(
            api.state(&zone).await,
            before_bad_serial,
            "refused serial {bad_serial} must leave zone state unchanged"
        );
    }

    // 6. Explicit forward serial within RFC 1982 half-range succeeds and exposes X-Zone-Serial.
    let explicit = api
        .call(
            Method::PATCH,
            &zone_path,
            Some(json!({"soa_refresh": 7200, "soa_serial": 10})),
            Some(&etag),
        )
        .await;
    assert_eq!(explicit.status, StatusCode::OK, "{}", explicit.text);
    assert_eq!(explicit.body["soa_serial"], 10);
    assert_eq!(zone_serial_header(&explicit), 10);
    etag = explicit.etag.unwrap();

    // 7. Deleting the inactive record advances 10 -> 11 and exposes X-Zone-Serial on 204.
    let deleted = api
        .call(
            Method::DELETE,
            &format!("{records_path}/{record_id}?confirm={record_id}"),
            None,
            Some(&etag),
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    assert_eq!(zone_serial_header(&deleted), 11);
    assert_eq!(api.zone(&zone).await.body["soa_serial"], 11);
}

/// AUTH-005: a multi-record replace import transitioning mixed RR types (`A`,
/// `AAAA`, `TXT`) from v1 to v2 commits atomically in PostgreSQL and swaps
/// atomically in the serving catalog so concurrent UDP readers observe only
/// complete v1 or complete v2 answers (never empty or torn RRsets).
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn auth005_multi_record_replace_is_atomic_on_live_dns_wire_under_concurrent_queries() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.example.", unique("auth005"));
    let zone_path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.add_record(
        &zone,
        json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": format!("ns1.{zone}"), "active": true}),
    )
    .await;
    api.add_record(
        &zone,
        json!({"name": format!("a.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.1", "active": true}),
    )
    .await;
    api.add_record(
        &zone,
        json!({"name": format!("b.{zone}"), "rtype": "AAAA", "rclass": "IN", "ttl": 300, "rdata": "2001:db8::1", "active": true}),
    )
    .await;
    api.add_record(
        &zone,
        json!({"name": format!("c.{zone}"), "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": "\"v1\"", "active": true}),
    )
    .await;
    let etag = api.zone(&zone).await.etag.unwrap();
    let act = api
        .call(
            Method::PATCH,
            &zone_path,
            Some(json!({"active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(act.status, StatusCode::OK, "{}", act.text);

    // Wait until live UDP listener serves v1.
    let a_name = format!("a.{zone}");
    let b_name = format!("b.{zone}");
    let c_name = format!("c.{zone}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (answers, rcode, aa) = dns_answers(dns_port, &a_name, 1);
        if rcode == 0 && aa && answers.len() == 1 && answers[0].2 == [192, 0, 2, 1] {
            break;
        }
        assert!(Instant::now() < deadline, "v1 A record was not served");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Export current zone and build an atomic v2 replace document.
    let mut doc = api.export(&zone).await;
    let serial_before = doc["zone"]["soa"]["serial"].as_i64().unwrap();
    for rec in doc["records"].as_array_mut().unwrap() {
        match rec["rtype"].as_str().unwrap() {
            "A" => rec["rdata"] = json!("192.0.2.2"),
            "AAAA" => rec["rdata"] = json!("2001:db8::2"),
            "TXT" => rec["rdata"] = json!("\"v2\""),
            _ => {}
        }
    }
    let preview = api.preview("replace", &doc).await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.text);

    // Hammer the UDP listener concurrently while applying the replace import.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_reader = Arc::clone(&stop);
    let a_reader = a_name.clone();
    let reader = tokio::task::spawn_blocking(move || {
        let mut seen = 0usize;
        while !stop_reader.load(Ordering::Relaxed) {
            let (answers, rcode, aa) = dns_answers(dns_port, &a_reader, 1);
            assert_eq!(
                rcode, 0,
                "concurrent reader saw non-NOERROR during atomic swap"
            );
            assert!(aa, "concurrent reader saw AA=0 during atomic swap");
            assert_eq!(
                answers.len(),
                1,
                "concurrent reader saw empty/partial RRset"
            );
            assert!(
                answers[0].2 == [192, 0, 2, 1] || answers[0].2 == [192, 0, 2, 2],
                "concurrent reader saw corrupted RDATA: {:?}",
                answers[0].2
            );
            seen += 1;
        }
        seen
    });

    let applied = api.apply_replace(&doc, &preview).await;
    assert_eq!(zone_serial_header(&applied), serial_before + 1);
    assert_eq!(applied.body["effective_serial"], serial_before + 1);

    // Wait for v2 to become visible on wire across all three mixed RR types.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (a_ans, a_rc, a_aa) = dns_answers(dns_port, &a_name, 1);
        let (b_ans, b_rc, b_aa) = dns_answers(dns_port, &b_name, 28);
        let (c_ans, c_rc, c_aa) = dns_answers(dns_port, &c_name, 16);
        if a_rc == 0
            && a_aa
            && a_ans.len() == 1
            && a_ans[0].2 == [192, 0, 2, 2]
            && b_rc == 0
            && b_aa
            && b_ans.len() == 1
            && b_ans[0].2 == [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
            && c_rc == 0
            && c_aa
            && c_ans.len() == 1
            && c_ans[0].2 == b"\x02v2"
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "v2 mixed RRset did not appear on wire"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    stop.store(true, Ordering::Relaxed);
    let queries_observed = reader.await.unwrap();
    assert!(
        queries_observed > 0,
        "concurrent reader must execute queries"
    );

    // A stale-ETag replay of the preview fails with 412 without disturbing v2.
    let stale = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&doc),
            &[
                ("If-Match", preview.body["base_etag"].as_str().unwrap()),
                ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
                (
                    "X-Import-Preview-Id",
                    preview.body["preview_id"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(
        stale.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        stale.text
    );
    let (a_ans, a_rc, a_aa) = dns_answers(dns_port, &a_name, 1);
    assert!(a_rc == 0 && a_aa && a_ans.len() == 1 && a_ans[0].2 == [192, 0, 2, 2]);
}

/// AUTH-009: verifies draft-by-default creation, refusal of active creation
/// and activation without apex NS, multiple apex NS replacement/deactivation
/// permutations, refusal to remove/deactivate the last active apex NS, and
/// zone deactivation removing wire serving while preserving managed data.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn auth009_apex_ns_lifecycle_multiple_members_replacement_and_deactivation() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.example.", unique("auth009"));
    let zone_path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let records_path = format!("{zone_path}/records");

    // 1. Active create without apex NS is refused; default create is inactive draft.
    let active_create = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}"),
                "active": true,
            })),
            None,
        )
        .await;
    assert_error(
        &active_create,
        StatusCode::CONFLICT,
        "zone_created_inactive",
        None,
    );

    let created = api.create_zone(&zone).await;
    assert_eq!(created.body["active"], false);
    let mut etag = created.etag.unwrap();
    let act_no_ns = api
        .call(
            Method::PATCH,
            &zone_path,
            Some(json!({"active": true})),
            Some(&etag),
        )
        .await;
    assert_error(
        &act_no_ns,
        StatusCode::CONFLICT,
        "zone_requires_apex_ns",
        None,
    );
    let draft_resp = dns_query_message(dns_port, &zone, 2);
    assert!(
        !draft_resp.header.aa,
        "inactive draft must not answer authoritatively"
    );

    // 2. Add two active apex NS records and activate.
    let ns1 = api
        .call(
            Method::POST,
            &records_path,
            Some(json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(ns1.status, StatusCode::CREATED, "{}", ns1.text);
    let ns1_id = ns1.body["id"].as_i64().unwrap();
    etag = ns1.etag.unwrap();

    let ns2 = api
        .call(
            Method::POST,
            &records_path,
            Some(json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns2.example.net.", "active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(ns2.status, StatusCode::CREATED, "{}", ns2.text);
    let ns2_id = ns2.body["id"].as_i64().unwrap();
    etag = ns2.etag.unwrap();

    let activated = api
        .call(
            Method::PATCH,
            &zone_path,
            Some(json!({"active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
    etag = activated.etag.unwrap();

    // Wait for both NS records on wire.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let msg = dns_query_message(dns_port, &zone, 2);
        if msg.header.aa && msg.answers.len() == 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "two apex NS records were not served"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 3. Deactivating ns1 succeeds because ns2 remains active.
    let deact_ns1 = api
        .call(
            Method::PUT,
            &format!("{records_path}/{ns1_id}"),
            Some(json!({"active": false})),
            Some(&etag),
        )
        .await;
    assert_eq!(deact_ns1.status, StatusCode::OK, "{}", deact_ns1.text);
    etag = deact_ns1.etag.unwrap();

    // 4. Deactivating or deleting the last active apex NS (ns2) is refused.
    let deact_ns2 = api
        .call(
            Method::PUT,
            &format!("{records_path}/{ns2_id}"),
            Some(json!({"active": false})),
            Some(&etag),
        )
        .await;
    assert_error(&deact_ns2, StatusCode::CONFLICT, "last_apex_ns", None);
    let del_ns2 = api
        .call(
            Method::DELETE,
            &format!("{records_path}/{ns2_id}?confirm={ns2_id}"),
            None,
            Some(&etag),
        )
        .await;
    assert_error(&del_ns2, StatusCode::CONFLICT, "last_apex_ns", None);

    // 5. Replacing ns2 in place with ns3 while staying active succeeds.
    let replace_ns2 = api
        .call(
            Method::PUT,
            &format!("{records_path}/{ns2_id}"),
            Some(json!({"rdata": "ns3.example.net.", "active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(replace_ns2.status, StatusCode::OK, "{}", replace_ns2.text);
    etag = replace_ns2.etag.unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let msg = dns_query_message(dns_port, &zone, 2);
        if msg.header.aa
            && msg.answers.len() == 1
            && matches!(
                &msg.answers[0].rdata,
                rdns_server::protocol::rdata::RData::NS(n) if n.to_dotted() == "ns3.example.net."
            )
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "replaced ns3 apex NS was not served"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 6. Disabling the zone removes it from authoritative wire answers without deleting records.
    let disabled = api
        .call(
            Method::PATCH,
            &zone_path,
            Some(json!({"active": false})),
            Some(&etag),
        )
        .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.text);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let msg = dns_query_message(dns_port, &zone, 2);
        if !msg.header.aa && msg.header.rcode == rdns_server::protocol::rcode::Rcode::Refused {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "disabled zone kept answering authoritatively"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let listed = api.call(Method::GET, &records_path, None, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_eq!(
        listed.body["items"].as_array().unwrap().len(),
        2,
        "disabling a zone must preserve all managed records"
    );
}

/// AUTH-011: verifies unsigned 32-bit SOA serial/timer boundaries (`0` and
/// `u32::MAX`) and RFC 2181 SOA TTL boundaries (`0` and `i32::MAX`) end-to-end
/// through validation, PostgreSQL persistence, REST readback, and live DNS wire
/// decoding, plus pre-persistence rejection of negative and overflow values.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn auth011_soa_unsigned_32bit_timers_and_ttl_boundaries_roundtrip_to_wire() {
    use rdns_server::protocol::rdata::RData;

    let (api, dns_port) = start_with_dns().await;
    let bad_zone = format!("{}.example.", unique("auth011bad"));
    for (field, value) in [
        ("soa_serial", -1i64),
        ("soa_serial", u32::MAX as i64 + 1),
        ("soa_refresh", -1),
        ("soa_refresh", u32::MAX as i64 + 1),
        ("soa_retry", -1),
        ("soa_retry", u32::MAX as i64 + 1),
        ("soa_expire", -1),
        ("soa_expire", u32::MAX as i64 + 1),
        ("soa_minimum", -1),
        ("soa_minimum", u32::MAX as i64 + 1),
        ("soa_ttl", -1),
        ("soa_ttl", i32::MAX as i64 + 1),
    ] {
        let mut payload = json!({
            "name": bad_zone,
            "soa_mname": format!("ns1.{bad_zone}"),
            "soa_rname": format!("hostmaster.{bad_zone}"),
        });
        payload[field] = json!(value);
        let rejected = api
            .call(Method::POST, "/api/v1/zones", Some(payload), None)
            .await;
        assert!(
            rejected.status == StatusCode::BAD_REQUEST
                || rejected.status == StatusCode::UNPROCESSABLE_ENTITY,
            "out-of-range {field}={value} must fail before persistence with 400/422: {} {}",
            rejected.status,
            rejected.text
        );
        assert_eq!(
            rejected.body["field"].as_str(),
            Some(field),
            "out-of-range {field}={value} must name rejected field: {}",
            rejected.text
        );
    }
    let missing = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{}", bad_zone.trim_end_matches('.')),
            None,
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // Zero boundary and u32::MAX / i32::MAX boundary end-to-end to DNS wire.
    for (label, u32_val, ttl_val) in [("zero", 0u32, 0u32), ("max", u32::MAX, i32::MAX as u32)] {
        let zone = format!("{}.example.", unique(&format!("auth011{label}")));
        let zone_path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
        // Adding apex NS + activating advances serial by 1 (NS create); start
        // one step below target serial so the served SOA lands on exact `u32_val`.
        let initial_serial = i64::from(u32_val.wrapping_sub(1));
        let created = api
            .call(
                Method::POST,
                "/api/v1/zones",
                Some(json!({
                    "name": zone,
                    "soa_mname": format!("ns1.{zone}"),
                    "soa_rname": format!("hostmaster.{zone}"),
                    "soa_serial": initial_serial,
                    "soa_refresh": u32_val as i64,
                    "soa_retry": u32_val as i64,
                    "soa_expire": u32_val as i64,
                    "soa_minimum": u32_val as i64,
                    "soa_ttl": ttl_val as i64,
                })),
                None,
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
        api.add_record(
            &zone,
            json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true}),
        )
        .await;
        let etag = api.zone(&zone).await.etag.unwrap();
        let activated = api
            .call(
                Method::PATCH,
                &zone_path,
                Some(json!({"active": true})),
                Some(&etag),
            )
            .await;
        assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
        assert_eq!(activated.body["soa_serial"], u32_val as i64);
        assert_eq!(activated.body["soa_refresh"], u32_val as i64);
        assert_eq!(activated.body["soa_retry"], u32_val as i64);
        assert_eq!(activated.body["soa_expire"], u32_val as i64);
        assert_eq!(activated.body["soa_minimum"], u32_val as i64);
        assert_eq!(activated.body["soa_ttl"], ttl_val as i64);

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let msg = dns_query_message(dns_port, &zone, 6);
            if msg.header.aa && msg.answers.len() == 1 {
                let rr = &msg.answers[0];
                assert_eq!(rr.ttl, ttl_val, "{label}: SOA RR TTL mismatch on wire");
                let RData::SOA(soa) = &rr.rdata else {
                    panic!("expected SOA RDATA");
                };
                assert_eq!(soa.serial, u32_val, "{label}: SOA serial mismatch");
                assert_eq!(soa.refresh, u32_val, "{label}: SOA refresh mismatch");
                assert_eq!(soa.retry, u32_val, "{label}: SOA retry mismatch");
                assert_eq!(soa.expire, u32_val, "{label}: SOA expire mismatch");
                assert_eq!(soa.minimum, u32_val, "{label}: SOA minimum mismatch");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{label}: SOA was not served on wire"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// RR-008: verifies CNAME exclusivity across the management API with explicit
/// rollback assertions (revision, SOA serial, and records unchanged on every
/// refused coexistence write) while permitting RFC 4035 RRSIG and NSEC beside
/// a CNAME.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn rr008_cname_coexistence_refusal_rolls_back_serial_revision_and_records() {
    let api = start().await;
    let zone = format!("{}.example.", unique("rr008"));
    let records_path = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    api.create_zone(&zone).await;
    api.add_record(
        &zone,
        json!({"name": format!("alias.{zone}"), "rtype": "CNAME", "rclass": "IN", "ttl": 300, "rdata": "target.example.net.", "active": true}),
    )
    .await;

    let etag = api.zone(&zone).await.etag.unwrap();
    let snapshot = api.state(&zone).await;

    // Co-located A, TXT, second CNAME, and apex CNAME must all fail with 409
    // cname_conflict and roll back completely (no serial, revision, or row drift).
    for forbidden in [
        json!({"name": format!("alias.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.5", "active": true}),
        json!({"name": format!("alias.{zone}"), "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": "\"blocked\"", "active": true}),
        json!({"name": format!("alias.{zone}"), "rtype": "CNAME", "rclass": "IN", "ttl": 300, "rdata": "other.example.net.", "active": true}),
        json!({"name": zone, "rtype": "CNAME", "rclass": "IN", "ttl": 300, "rdata": "apex.example.net.", "active": true}),
    ] {
        let refused = api
            .call(Method::POST, &records_path, Some(forbidden), Some(&etag))
            .await;
        assert_error(
            &refused,
            StatusCode::CONFLICT,
            "cname_conflict",
            Some("name"),
        );
        assert_eq!(
            api.state(&zone).await,
            snapshot,
            "refused CNAME coexistence must roll back revision, serial, and records"
        );
    }

    // RFC 4035 §3.1.3: RRSIG and NSEC beside CNAME must succeed.
    let rrsig = api
        .call(
            Method::POST,
            &records_path,
            Some(json!({
                "name": format!("alias.{zone}"),
                "rtype": "RRSIG",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "CNAME 15 2 300 20261201000000 20261001000000 12345 example. AQID",
                "active": true,
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(rrsig.status, StatusCode::CREATED, "{}", rrsig.text);
    let etag = rrsig.etag.unwrap();

    let nsec = api
        .call(
            Method::POST,
            &records_path,
            Some(json!({
                "name": format!("alias.{zone}"),
                "rtype": "NSEC",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("next.{zone} CNAME RRSIG NSEC"),
                "active": true,
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(nsec.status, StatusCode::CREATED, "{}", nsec.text);
    let etag = nsec.etag.unwrap();

    // RFC 3597 alias TYPE5 must canonicalize to CNAME and still be refused at apex.
    let type5_apex = api
        .call(
            Method::POST,
            &records_path,
            Some(json!({
                "name": zone,
                "rtype": "TYPE5",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("target.{zone}"),
                "active": true,
            })),
            Some(&etag),
        )
        .await;
    assert_error(
        &type5_apex,
        StatusCode::CONFLICT,
        "cname_conflict",
        Some("name"),
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn openapi_and_capabilities_endpoints_require_auth_and_match_contract() {
    let api = start().await;

    // Unauthenticated requests to /api/v1/openapi.json must be rejected with 401.
    let unauth = api
        .client
        .get(format!("{}/api/v1/openapi.json", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Authenticated request returns canonical OpenAPI 3.1 JSON including itself.
    let spec = api
        .call(Method::GET, "/api/v1/openapi.json", None, None)
        .await;
    assert_eq!(spec.status, StatusCode::OK, "{}", spec.text);
    assert_eq!(spec.body["openapi"], "3.1.0");
    assert!(spec.body["paths"]["/api/v1/openapi.json"]["get"].is_object());
    assert!(spec.body["paths"]["/api/v1/capabilities"]["get"].is_object());

    // Capabilities reports explicit feature-level states (MGMT-026).
    let caps = api
        .call(Method::GET, "/api/v1/capabilities", None, None)
        .await;
    assert_eq!(caps.status, StatusCode::OK, "{}", caps.text);
    let features = caps.body["features"]
        .as_object()
        .expect("capabilities.features must be an object");
    for key in [
        "dnssec",
        "qname_minimization",
        "rpz",
        "dns64",
        "import_export",
        "cache_flush",
        "diagnostics",
        "audit_hash_chain",
        "zone_transfers",
        "async_jobs",
        "runtime_settings_api",
        "dns_cookies",
        "extended_dns_errors",
        "tcp_keepalive",
        "nsid",
    ] {
        let state = features
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("missing capabilities.features.{key}"));
        assert!(
            matches!(state, "enabled" | "disabled" | "partial" | "unsupported"),
            "unexpected feature state for {key}: {state}"
        );
    }
    assert!(caps.body["qname_minimization"]["configured"].is_boolean());
    assert!(caps.body["qname_minimization"]["effective"].is_boolean());
    assert!(caps.body["qname_minimization"]["reason"].is_string());
    assert_eq!(features["zone_transfers"], "disabled");
    assert_eq!(
        caps.body["authoritative_dnssec"]["record_storage_and_serving"],
        "enabled"
    );
    assert_eq!(
        caps.body["authoritative_dnssec"]["online_zone_signing"],
        "disabled"
    );
    assert_eq!(
        caps.body["authoritative_dnssec"]["key_rollover"],
        "disabled"
    );
    assert_eq!(
        caps.body["authoritative_dnssec"]["authenticated_responses_require_pre_signed_records"],
        true
    );
    assert_eq!(features["import_export"], "enabled");
    assert_eq!(features["audit_hash_chain"], "enabled");
    assert_eq!(features["async_jobs"], "enabled");
    assert_eq!(features["runtime_settings_api"], "enabled");
    assert_eq!(features["dns_cookies"], "enabled");
    assert_eq!(features["extended_dns_errors"], "enabled");
    assert_eq!(features["tcp_keepalive"], "enabled");
    assert_eq!(features["nsid"], "disabled");
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn io001_a_bind_zone_file_converts_without_side_effects_and_imports() {
    let api = start().await;
    let zone = format!("{}.example.", unique("bind"));
    let path = format!("/api/v1/zones/{}", zone.trim_end_matches('.'));
    let text = "$TTL 1h\n@ IN SOA ns1 hostmaster 41 1h 15m 1w 5m\n@ NS ns1\nns1 300 A 192.0.2.1\n_443._tcp TLSA 3 1 1 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899\n";
    let convert = async |text: String| {
        let body = json!({"zone": zone, "zone_file": text});
        api.send(Method::POST, "/api/v1/imports/convert", Some(&body), &[])
            .await
    };

    let refused = convert(format!("{text}$INCLUDE other.db\n")).await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(refused.body["code"], "invalid_zone_file");
    assert_eq!(refused.body["params"]["line"], 6);

    let converted = convert(text.to_string()).await;
    assert_eq!(converted.status, 200, "{}", converted.body);
    let document = converted.body;
    let missing = api.send(Method::GET, &path, None, &[]).await;
    assert_eq!(missing.status, 404, "a conversion must store nothing");

    let preview = api
        .send(
            Method::POST,
            "/api/v1/imports/validate?mode=create",
            Some(&document),
            &[],
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.body);
    assert_eq!(preview.body["creates"], 3);
    assert_eq!(preview.body["conflicts"], json!([]));
    assert_eq!(preview.body["canonicalization_notices"], json!([]));
    let applied = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&document),
            &[
                ("if-none-match", "*"),
                ("x-import-plan", preview.body["plan_hash"].as_str().unwrap()),
                (
                    "x-import-preview-id",
                    preview.body["preview_id"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(applied.status, 201, "{}", applied.body);
    assert_eq!(applied.body["effective_serial"], 41);
    assert_eq!(applied.body["zone"]["active"], true);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn io001_invalid_import_documents_fail_with_4xx_and_mutate_nothing() {
    let api = start().await;
    let zone = unique("io001");

    let valid_base = |extra: Option<(&str, Value)>, format: &str, version: i64, rdata: &str| {
        let mut obj = serde_json::Map::new();
        obj.insert("format".into(), json!(format));
        obj.insert("version".into(), json!(version));
        obj.insert("exported_at".into(), json!("2026-12-15T00:00:00.000000Z"));
        if let Some((k, v)) = extra {
            obj.insert(k.into(), v);
        }
        obj.insert(
            "zone".into(),
            json!({
                "name": zone,
                "active": false,
                "soa": {
                    "mname": format!("ns1.{zone}"),
                    "rname": format!("hostmaster.{zone}"),
                    "serial": 1,
                    "refresh": 3600,
                    "retry": 900,
                    "expire": 604800,
                    "minimum": 300,
                    "ttl": 3600,
                }
            }),
        );
        obj.insert(
            "records".into(),
            json!([{
                "name": format!("www.{zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": rdata,
                "active": true,
            }]),
        );
        Value::Object(obj)
    };

    for bad_doc in [
        valid_base(
            Some(("unknown_field", json!(1))),
            "secure-dns-manager.zone-export",
            1,
            "192.0.2.1",
        ),
        valid_base(None, "unsupported-format", 1, "192.0.2.1"),
        valid_base(None, "secure-dns-manager.zone-export", 2, "192.0.2.1"),
        valid_base(None, "secure-dns-manager.zone-export", 1, "not-an-ip"),
    ] {
        let preview = api
            .call(
                Method::POST,
                "/api/v1/imports/validate?mode=create",
                Some(bad_doc.clone()),
                None,
            )
            .await;
        assert!(
            preview.status.is_client_error(),
            "expected 4xx on invalid preview, got {} {}",
            preview.status,
            preview.text
        );
        let apply = api
            .call(
                Method::POST,
                "/api/v1/imports?mode=create",
                Some(json!({ "document": bad_doc, "plan_hash": "0".repeat(64) })),
                None,
            )
            .await;
        assert!(
            apply.status.is_client_error(),
            "expected 4xx on invalid apply, got {} {}",
            apply.status,
            apply.text
        );
    }

    // Confirm no partial zone was created in PostgreSQL.
    let get = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            None,
            None,
        )
        .await;
    assert_eq!(get.status, StatusCode::NOT_FOUND, "{}", get.text);
}

/// API-003 + IO-004 + IO-006: live PostgreSQL verification of server-issued
/// single-use import preview identifiers (missing -> 428, unknown -> 412,
/// expired -> 412, reused even after a semantic no-op -> 412), numeric
/// rtype_code preservation in multi-type export/import round-trips, and
/// canonicalization notices in import previews.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn api003_io004_io006_live_preview_lifecycle_round_trip_and_canonicalization() {
    let api = start().await;
    let zone = format!("{}.example.", unique("api003"));
    let doc = json!({
        "format": "secure-dns-manager.zone-export",
        "version": 1,
        "exported_at": "2026-12-15T12:00:00.000000Z",
        "zone": {
            "name": zone.to_uppercase().trim_end_matches('.'),
            "active": false,
            "soa": {
                "mname": format!("ns1.{zone}"),
                "rname": format!("hostmaster.{zone}"),
                "serial": 100,
                "refresh": 3600,
                "retry": 900,
                "expire": 604800,
                "minimum": 300,
                "ttl": 3600
            }
        },
        "records": [
            { "name": zone, "rtype": "NS", "rtype_code": 2, "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true },
            { "name": format!("www.{zone}"), "rtype": "A", "rtype_code": 1, "rclass": "IN", "ttl": 300, "rdata": "192.0.2.10", "active": true },
            { "name": format!("www.{zone}"), "rtype": "A", "rtype_code": 1, "rclass": "IN", "ttl": 300, "rdata": "192.0.2.10", "active": false },
            { "name": format!("v6.{zone}"), "rtype": "AAAA", "rtype_code": 28, "rclass": "IN", "ttl": 300, "rdata": "2001:db8::1", "active": true },
            { "name": format!("txt.{zone}"), "rtype": "txt", "rclass": "in", "ttl": 300, "rdata": "v=spf1", "active": true },
            { "name": format!("caa.{zone}"), "rtype": "CAA", "rtype_code": 257, "rclass": "IN", "ttl": 300, "rdata": "0 issue \"letsencrypt.org\"", "active": true },
            { "name": format!("https.{zone}"), "rtype": "HTTPS", "rtype_code": 65, "rclass": "IN", "ttl": 300, "rdata": "1 . alpn=\"h2,h3\" port=8443 ipv4hint=192.0.2.1", "active": true },
            { "name": format!("opaque.{zone}"), "rtype": "TYPE65280", "rtype_code": 65280, "rclass": "IN", "ttl": 300, "rdata": "\\# 4 deadbeef", "active": true }
        ]
    });

    // F-01 break-test: a readonly principal can validate an import plan without
    // persisting any row in import_previews or receiving a preview_id.
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let ro_validate = api
        .client
        .post(format!("{}/api/v1/imports/validate?mode=create", api.base))
        .bearer_auth(RO_TOKEN)
        .json(&doc)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_validate.status(), StatusCode::OK);
    let ro_body: Value = ro_validate.json().await.unwrap();
    assert!(
        ro_body["preview_id"].is_null(),
        "readonly validate must not issue a preview_id: {ro_body}"
    );
    assert!(
        ro_body["preview_expires_at"].is_null(),
        "readonly validate must not set preview_expires_at: {ro_body}"
    );
    let ro_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM import_previews WHERE zone_name = $1")
            .bind(&zone)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        ro_rows, 0,
        "readonly validate must not persist rows into import_previews"
    );

    let preview = api.preview("create", &doc).await;
    let plan_hash = preview.body["plan_hash"].as_str().unwrap().to_string();
    let preview_id = preview.body["preview_id"].as_str().unwrap().to_string();
    assert!(preview_id.starts_with("prev_"));
    assert!(preview.body["preview_expires_at"].as_str().is_some());
    assert!(
        preview.body["canonicalization_notices"]
            .as_array()
            .is_some_and(|notices| !notices.is_empty()),
        "expected canonicalization_notices: {}",
        preview.text
    );

    // Break-test 1: missing X-Import-Preview-Id -> 428 precondition_required.
    let missing_id = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&doc),
            &[("If-None-Match", "*"), ("X-Import-Plan", &plan_hash)],
        )
        .await;
    assert_eq!(
        missing_id.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        missing_id.text
    );
    assert_eq!(missing_id.body["code"], "precondition_required");

    // Break-test 2: unknown X-Import-Preview-Id -> 412 import_preview_invalid.
    let bogus_id = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&doc),
            &[
                ("If-None-Match", "*"),
                ("X-Import-Plan", &plan_hash),
                (
                    "X-Import-Preview-Id",
                    "prev_00000000000000000000000000000000",
                ),
            ],
        )
        .await;
    assert_eq!(
        bogus_id.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        bogus_id.text
    );
    assert_eq!(bogus_id.body["code"], "import_preview_invalid");

    // Break-test 3: expired X-Import-Preview-Id -> 412 import_preview_expired.
    sqlx::query(
        "UPDATE import_previews SET expires_at = now() - interval '5 seconds' WHERE preview_id = $1",
    )
    .bind(&preview_id)
    .execute(&pool)
    .await
    .unwrap();
    let expired = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&doc),
            &[
                ("If-None-Match", "*"),
                ("X-Import-Plan", &plan_hash),
                ("X-Import-Preview-Id", &preview_id),
            ],
        )
        .await;
    assert_eq!(
        expired.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        expired.text
    );
    assert_eq!(expired.body["code"], "import_preview_expired");

    // Fresh preview succeeds and creates the zone with exact source serial 100.
    let fresh_preview = api.preview("create", &doc).await;
    let fresh_id = fresh_preview.body["preview_id"].as_str().unwrap();
    let fresh_plan = fresh_preview.body["plan_hash"].as_str().unwrap();

    // F-04 break-test: a preview issued to a different principal is rejected with
    // 412 import_preview_invalid, and once restored the committed audit event records preview_id.
    let original_actor: String =
        sqlx::query_scalar("SELECT actor FROM import_previews WHERE preview_id = $1")
            .bind(fresh_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query("UPDATE import_previews SET actor = 'other-admin' WHERE preview_id = $1")
        .bind(fresh_id)
        .execute(&pool)
        .await
        .unwrap();
    let wrong_actor = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&doc),
            &[
                ("If-None-Match", "*"),
                ("X-Import-Plan", fresh_plan),
                ("X-Import-Preview-Id", fresh_id),
            ],
        )
        .await;
    assert_eq!(
        wrong_actor.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        wrong_actor.text
    );
    assert_eq!(wrong_actor.body["code"], "import_preview_invalid");
    sqlx::query("UPDATE import_previews SET actor = $1 WHERE preview_id = $2")
        .bind(&original_actor)
        .bind(fresh_id)
        .execute(&pool)
        .await
        .unwrap();

    let created = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create",
            Some(&doc),
            &[
                ("If-None-Match", "*"),
                ("X-Import-Plan", fresh_plan),
                ("X-Import-Preview-Id", fresh_id),
            ],
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(created.body["effective_serial"], 100);

    let audited_preview_id: Option<String> = sqlx::query_scalar(
        "SELECT detail->>'preview_id' FROM audit_events \
         WHERE action = 'import.create' AND zone_name = $1 \
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&zone)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited_preview_id.as_deref(), Some(fresh_id));

    // IO-004: exported records carry numeric rtype_code and re-import as a semantic no-op.
    let exported = api.export(&zone).await;
    let exp_records = exported["records"].as_array().unwrap();
    assert_eq!(exp_records.len(), 8);
    assert!(
        exp_records
            .iter()
            .any(|r| r["rtype"] == "HTTPS" && r["rtype_code"] == 65)
    );
    assert!(
        exp_records
            .iter()
            .any(|r| r["rtype"] == "TYPE65280" && r["rtype_code"] == 65280)
    );

    let noop_preview = api.preview("replace", &exported).await;
    assert!(
        noop_preview.body["canonicalization_notices"]
            .as_array()
            .unwrap()
            .is_empty(),
        "already-canonical export must emit zero canonicalization notices"
    );
    let noop_id = noop_preview.body["preview_id"].as_str().unwrap();
    let noop_plan = noop_preview.body["plan_hash"].as_str().unwrap();
    let noop_etag = noop_preview.body["base_etag"].as_str().unwrap();
    let idem_key = format!("idem-preview-{}", unique("f02"));
    let noop = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&exported),
            &[
                ("If-Match", noop_etag),
                ("X-Import-Plan", noop_plan),
                ("X-Import-Preview-Id", noop_id),
                ("Idempotency-Key", &idem_key),
            ],
        )
        .await;
    assert_eq!(noop.status, StatusCode::OK, "{}", noop.text);
    assert_eq!(noop.body["changed"], false);

    // F-02 break-test: reusing the same Idempotency-Key with a different
    // X-Import-Preview-Id must fail with 409 idempotency_key_conflict instead of
    // silently replaying the cached response from the earlier preview.
    let second_preview = api.preview("replace", &exported).await;
    let second_id = second_preview.body["preview_id"].as_str().unwrap();
    assert_ne!(second_id, noop_id);
    let idem_conflict = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&exported),
            &[
                ("If-Match", noop_etag),
                ("X-Import-Plan", noop_plan),
                ("X-Import-Preview-Id", second_id),
                ("Idempotency-Key", &idem_key),
            ],
        )
        .await;
    assert_eq!(
        idem_conflict.status,
        StatusCode::CONFLICT,
        "{}",
        idem_conflict.text
    );
    assert_eq!(idem_conflict.body["code"], "idempotency_key_conflict");

    // Break-test 4: reusing the consumed preview_id even after a no-op (same ETag!) -> 412 import_preview_reused.
    let reused = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&exported),
            &[
                ("If-Match", noop_etag),
                ("X-Import-Plan", noop_plan),
                ("X-Import-Preview-Id", noop_id),
            ],
        )
        .await;
    assert_eq!(
        reused.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        reused.text
    );
    assert_eq!(reused.body["code"], "import_preview_reused");
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn mgmt017_global_and_per_zone_stats_reconcile_inventory_and_authoritative_queries() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.stats.test.", unique("mgmt017"));
    let zone_seg = zone.trim_end_matches('.');

    // Auth break-test: both endpoints reject unauthenticated callers with 401.
    for path in [
        "/api/v1/stats".to_string(),
        format!("/api/v1/zones/{zone_seg}/stats"),
    ] {
        let resp = api
            .client
            .get(format!("{}{path}", api.base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
    }

    // Not-found break-test: unknown zone returns 404 zone_not_found.
    let missing = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{zone_seg}/stats"),
            None,
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text);
    assert_eq!(missing.body["code"], "zone_not_found");

    // Create zone with apex NS, active A, and inactive TXT, then activate.
    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}"),
                "active": false
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let mut etag = created.etag.unwrap();

    for payload in [
        json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true}),
        json!({"name": format!("www.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.55", "active": true}),
        json!({"name": format!("note.{zone}"), "rtype": "TXT", "rclass": "IN", "ttl": 300, "rdata": "\"inactive\"", "active": false}),
    ] {
        let r = api
            .call(
                Method::POST,
                &format!("/api/v1/zones/{zone_seg}/records"),
                Some(payload),
                Some(&etag),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        etag = r.etag.unwrap();
    }

    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_seg}"),
            Some(json!({ "active": true })),
            Some(&etag),
        )
        .await;
    assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);

    // Wait until the live authoritative DNS listener serves www.<zone> A (NOERROR).
    let mut served = false;
    for _ in 0..40 {
        let (answers, rcode, aa) = dns_answers(dns_port, &format!("www.{zone}"), 1);
        if rcode == 0 && aa && !answers.is_empty() {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(served, "zone {zone} did not become live on UDP listener");

    // Issue one NODATA (AAAA on A-only name) and one NXDOMAIN on the live wire.
    let (nodata_answers, nodata_rcode, _) = dns_answers(dns_port, &format!("www.{zone}"), 28);
    assert_eq!(nodata_rcode, 0);
    assert!(nodata_answers.is_empty());
    let (nx_answers, nx_rcode, _) = dns_answers(dns_port, &format!("missing.{zone}"), 1);
    assert_eq!(nx_rcode, 3);
    assert!(nx_answers.is_empty());

    // Readonly principal can read both global and per-zone stats.
    let zstats_resp = api
        .client
        .get(format!("{}/api/v1/zones/{zone_seg}/stats", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(zstats_resp.status(), StatusCode::OK);
    let zstats: Value = zstats_resp.json().await.unwrap();
    assert_eq!(zstats["schema_version"], 1);
    assert_eq!(zstats["zone"], zone);
    assert_eq!(zstats["active"], true);
    assert_eq!(zstats["total_records"], 3);
    assert_eq!(zstats["active_records"], 2);
    assert_eq!(zstats["inactive_records"], 1);
    assert_eq!(zstats["records_by_type"]["A"], 1);
    assert_eq!(zstats["records_by_type"]["NS"], 1);
    assert_eq!(zstats["records_by_type"]["TXT"], 1);
    assert!(
        zstats["queries"]["noerror"].as_u64().unwrap() >= 1,
        "{zstats}"
    );
    assert!(
        zstats["queries"]["nodata"].as_u64().unwrap() >= 1,
        "{zstats}"
    );
    assert!(
        zstats["queries"]["nxdomain"].as_u64().unwrap() >= 1,
        "{zstats}"
    );
    assert_eq!(
        zstats["queries"]["total"].as_u64().unwrap(),
        zstats["queries"]["noerror"].as_u64().unwrap()
            + zstats["queries"]["nodata"].as_u64().unwrap()
            + zstats["queries"]["nxdomain"].as_u64().unwrap()
    );

    let gstats_resp = api
        .client
        .get(format!("{}/api/v1/stats", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(gstats_resp.status(), StatusCode::OK);
    let gstats: Value = gstats_resp.json().await.unwrap();
    assert_eq!(gstats["schema_version"], 1);
    assert!(gstats["zones"]["total_zones"].as_i64().unwrap() >= 1);
    assert!(gstats["zones"]["active_zones"].as_i64().unwrap() >= 1);
    assert!(gstats["zones"]["total_records"].as_i64().unwrap() >= 3);
    assert!(gstats["queries"]["total"].as_u64().unwrap() >= 3);
    assert!(gstats["queries"]["by_transport"]["udp"].as_u64().unwrap() >= 3);
    assert!(
        gstats["queries"]["by_path"]["authoritative"]
            .as_u64()
            .unwrap()
            >= 3
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn rr010_idna_zone_and_raw_dns_labels_roundtrip_across_api_and_wire() {
    let (api, dns_port) = start_with_dns().await;
    let suffix = unique("idna");
    let u_zone = format!("München-{suffix}.example.");
    let expected_a_zone =
        rdns_server::protocol::idna_profile::normalize_dns_name_idna(&u_zone).unwrap();
    assert!(expected_a_zone.starts_with("xn--mnchen-"));
    let a_zone_seg = expected_a_zone.trim_end_matches('.');

    // Break-tests: malformed A-label, trailing hyphen, and non-ASCII dot separator must fail with 400.
    for (bad, expected_code) in [
        ("xn--abc.example.", "invalid_dns_label"),
        ("evil\u{3002}example.", "invalid_dns_label"),
        ("xn--invalid---.example.", "dns_label_hyphen"),
    ] {
        let rej = api
            .call(
                Method::POST,
                "/api/v1/zones",
                Some(json!({
                    "name": bad,
                    "soa_mname": "ns1.example.",
                    "soa_rname": "hostmaster.example.",
                    "active": false
                })),
                None,
            )
            .await;
        assert_eq!(rej.status, StatusCode::BAD_REQUEST, "{bad}: {}", rej.text);
        assert_eq!(rej.body["code"], expected_code, "{bad}: {}", rej.text);
    }

    // Create zone with U-label input; API stores canonical lowercase A-label.
    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": u_zone,
                "soa_mname": format!("ns1.{expected_a_zone}"),
                "soa_rname": format!("hostmaster.{expected_a_zone}"),
                "active": false
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(created.body["name"], expected_a_zone);
    let mut etag = created.etag.unwrap();

    // Add apex NS, a Unicode U-label A record ("café.<zone>"), and a raw non-IDNA underscore TXT ("_dmarc.<zone>").
    let ns = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{a_zone_seg}/records"),
            Some(json!({
                "name": expected_a_zone,
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("ns1.{expected_a_zone}"),
                "active": true
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED, "{}", ns.text);
    etag = ns.etag.unwrap();

    let cafe = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{a_zone_seg}/records"),
            Some(json!({
                "name": format!("café.{u_zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "192.0.2.88",
                "active": true
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(cafe.status, StatusCode::CREATED, "{}", cafe.text);
    assert_eq!(cafe.body["name"], format!("xn--caf-dma.{expected_a_zone}"));
    etag = cafe.etag.unwrap();

    let dmarc = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{a_zone_seg}/records"),
            Some(json!({
                "name": format!("_dmarc.{u_zone}"),
                "rtype": "TXT",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "\"v=DMARC1; p=reject\"",
                "active": true
            })),
            Some(&etag),
        )
        .await;
    assert_eq!(dmarc.status, StatusCode::CREATED, "{}", dmarc.text);
    assert_eq!(dmarc.body["name"], format!("_dmarc.{expected_a_zone}"));
    etag = dmarc.etag.unwrap();

    // Activate and verify live DNS wire serves the A-label owner xn--caf-dma.<a_zone>.
    let act = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{a_zone_seg}"),
            Some(json!({ "active": true })),
            Some(&etag),
        )
        .await;
    assert_eq!(act.status, StatusCode::OK, "{}", act.text);

    let a_qname = format!("xn--caf-dma.{expected_a_zone}");
    let mut answered = false;
    for _ in 0..40 {
        let (answers, rcode, aa) = dns_answers(dns_port, &a_qname, 1);
        if rcode == 0
            && aa
            && answers
                .iter()
                .any(|(_, rtype, rdata)| *rtype == 1 && rdata == &[192, 0, 2, 88])
        {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        answered,
        "IDNA A-label {a_qname} was not answered on live DNS wire"
    );
}

/// RFC 2181 §11: a zone and its records may have any octets in their labels,
/// here the zone of an RFC 2317 classless reverse delegation.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn rfc2181_labels_with_any_octets_are_stored_managed_and_served() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("0/25.{}.in-addr.arpa.", unique("rfc2181"));
    let segment = zone.trim_end_matches('.').replace('/', "%2F");
    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": "ns1.example.",
                "soa_rname": "first\\.last.example.",
                "active": false
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(created.body["name"], zone);
    assert_eq!(created.body["soa_rname"], "first\\046last.example.");
    let mut etag = created.etag.unwrap();

    // Text to send, text stored, target.
    for (owner, stored, rtype, rdata) in [
        ("", "", "NS", "ns1.example."),
        ("1.", "1.", "PTR", "host1.example."),
        ("-a-.", "-a-.", "PTR", "host2.example."),
        ("B\\.c\\ d.", "b\\046c\\032d.", "PTR", "host3.example."),
        ("\\221\\000.", "\\221\\000.", "PTR", "host4.example."),
    ] {
        let record = api
            .call(
                Method::POST,
                &format!("/api/v1/zones/{segment}/records"),
                Some(json!({
                    "name": format!("{owner}{zone}"),
                    "rtype": rtype,
                    "rclass": "IN",
                    "ttl": 300,
                    "rdata": rdata,
                    "active": true
                })),
                Some(&etag),
            )
            .await;
        assert_eq!(record.status, StatusCode::CREATED, "{}", record.text);
        assert_eq!(record.body["name"], format!("{stored}{zone}"));
        etag = record.etag.unwrap();
    }
    let active = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{segment}"),
            Some(json!({ "active": true })),
            Some(&etag),
        )
        .await;
    assert_eq!(active.status, StatusCode::OK, "{}", active.text);

    let mut answered = false;
    for _ in 0..40 {
        let (answers, rcode, aa) = dns_answers(dns_port, &format!("1.{zone}"), 12);
        if rcode == 0 && aa && answers.len() == 1 {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(answered, "1.{zone} was not answered");

    let audit = api
        .call(Method::GET, "/api/v1/audit?limit=5", None, None)
        .await;
    assert!(
        audit.text.contains(&format!("\"zone_name\":\"{zone}\"")),
        "{}",
        audit.text
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn arch001_dns_query_path_answers_from_memory_while_postgres_is_exclusively_locked() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.arch001.test.", unique("arch001"));
    let zone_seg = zone.trim_end_matches('.');

    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}"),
                "active": false
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let mut etag = created.etag.unwrap();
    for payload in [
        json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true}),
        json!({"name": format!("www.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.101", "active": true}),
    ] {
        let r = api
            .call(
                Method::POST,
                &format!("/api/v1/zones/{zone_seg}/records"),
                Some(payload),
                Some(&etag),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        etag = r.etag.unwrap();
    }
    let act = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_seg}"),
            Some(json!({ "active": true })),
            Some(&etag),
        )
        .await;
    assert_eq!(act.status, StatusCode::OK, "{}", act.text);

    // Wait until the zone is loaded in memory on the DNS listener.
    let qname = format!("www.{zone}");
    let mut live = false;
    for _ in 0..40 {
        let (ans, rcode, aa) = dns_answers(dns_port, &qname, 1);
        if rcode == 0
            && aa
            && ans
                .iter()
                .any(|(_, t, d)| *t == 1 && d == &[192, 0, 2, 101])
        {
            live = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(live, "zone {zone} did not load on live UDP listener");

    // Break-test: hold ACCESS EXCLUSIVE LOCK on both zones and records tables in PostgreSQL.
    // Any synchronous SQL query on the DNS request path would block/timeout here.
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE zones, records IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();

    let started = std::time::Instant::now();
    for _ in 0..25 {
        let (ans, rcode, aa) = dns_answers(dns_port, &qname, 1);
        assert_eq!(rcode, 0);
        assert!(aa);
        assert!(
            ans.iter()
                .any(|(_, t, d)| *t == 1 && d == &[192, 0, 2, 101])
        );
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "25 in-memory DNS queries took unexpectedly long ({elapsed:?}) while DB was locked"
    );

    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn arch002_committed_mutations_propagate_within_documented_bound_across_repeated_samples() {
    // Documented release parameter (docs/api.md, ARCH-002): max <= 2,000 ms, p95 <= 1,000 ms.
    const MAX_PROPAGATION_MS: u128 = 2_000;
    const P95_PROPAGATION_MS: u128 = 1_000;

    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.arch002.test.", unique("arch002"));
    let zone_seg = zone.trim_end_matches('.');

    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}"),
                "active": false
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let mut etag = created.etag.unwrap();

    let ns = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_seg}/records"),
            Some(json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED);
    etag = ns.etag.unwrap();

    let initial_a = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_seg}/records"),
            Some(json!({"name": format!("target.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.1", "active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(initial_a.status, StatusCode::CREATED);
    let rec_id = initial_a.body["id"].as_i64().unwrap();
    etag = initial_a.etag.unwrap();

    let act = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_seg}"),
            Some(json!({ "active": true })),
            Some(&etag),
        )
        .await;
    assert_eq!(act.status, StatusCode::OK);
    etag = act.etag.unwrap();

    let qname = format!("target.{zone}");
    let wait_for_ip = |expected_last_octet: u8| -> u128 {
        let start = std::time::Instant::now();
        while start.elapsed().as_millis() <= MAX_PROPAGATION_MS {
            let (ans, rcode, aa) = dns_answers(dns_port, &qname, 1);
            if rcode == 0
                && aa
                && ans
                    .iter()
                    .any(|(_, t, d)| *t == 1 && d == &[192, 0, 2, expected_last_octet])
            {
                return start.elapsed().as_millis();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "ARCH-002 propagation exceeded {MAX_PROPAGATION_MS} ms waiting for 192.0.2.{expected_last_octet}"
        );
    };

    let mut samples_ms = Vec::with_capacity(10);
    // Sample 1: zone activation visibility.
    samples_ms.push(wait_for_ip(1));

    // Samples 2..=9: 8 consecutive PUT record updates.
    for octet in 2u8..=9 {
        let upd = api
            .call(
                Method::PUT,
                &format!("/api/v1/zones/{zone_seg}/records/{rec_id}"),
                Some(json!({
                    "name": qname,
                    "rtype": "A",
                    "rclass": "IN",
                    "ttl": 300,
                    "rdata": format!("192.0.2.{octet}"),
                    "active": true
                })),
                Some(&etag),
            )
            .await;
        assert_eq!(upd.status, StatusCode::OK, "{}", upd.text);
        etag = upd.etag.unwrap();
        samples_ms.push(wait_for_ip(octet));
    }

    // Sample 10: DELETE record -> NXDOMAIN visibility on wire.
    let del = api
        .call(
            Method::DELETE,
            &format!("/api/v1/zones/{zone_seg}/records/{rec_id}?confirm={rec_id}"),
            None,
            Some(&etag),
        )
        .await;
    assert_eq!(del.status, StatusCode::NO_CONTENT, "{}", del.text);
    let del_start = std::time::Instant::now();
    let mut deleted_ms = None;
    while del_start.elapsed().as_millis() <= MAX_PROPAGATION_MS {
        let (ans, rcode, aa) = dns_answers(dns_port, &qname, 1);
        if rcode == 3 && aa && ans.is_empty() {
            deleted_ms = Some(del_start.elapsed().as_millis());
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    samples_ms.push(deleted_ms.expect("DELETE did not propagate within 2000 ms"));

    samples_ms.sort_unstable();
    let max_ms = *samples_ms.last().unwrap();
    let p95_ms = samples_ms[(samples_ms.len() * 95 / 100).min(samples_ms.len() - 1)];
    assert!(
        max_ms <= MAX_PROPAGATION_MS,
        "ARCH-002 max propagation {max_ms} ms exceeded {MAX_PROPAGATION_MS} ms: {samples_ms:?}"
    );
    assert!(
        p95_ms <= P95_PROPAGATION_MS,
        "ARCH-002 p95 propagation {p95_ms} ms exceeded {P95_PROPAGATION_MS} ms: {samples_ms:?}"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn arch003_concurrent_writers_and_failed_multi_record_import_leave_no_partial_state() {
    let (api, dns_port) = start_with_dns().await;
    let zone = format!("{}.arch003.test.", unique("arch003"));
    let zone_seg = zone.trim_end_matches('.');

    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}"),
                "active": false
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let mut etag = created.etag.unwrap();
    let ns = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_seg}/records"),
            Some(json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true})),
            Some(&etag),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED);
    etag = ns.etag.unwrap();
    let act = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_seg}"),
            Some(json!({ "active": true })),
            Some(&etag),
        )
        .await;
    assert_eq!(act.status, StatusCode::OK);
    let shared_etag = act.etag.unwrap();
    let rev_before = act.body["revision"].as_i64().unwrap();
    let serial_before = act.body["soa_serial"].as_i64().unwrap();

    // 1. Concurrent writers racing on the exact same ETag: exactly 1 succeeds (201),
    // exactly 1 fails (412), revision and serial advance by exactly +1, zero partial writes.
    let records_path = format!("/api/v1/zones/{zone_seg}/records");
    let req_a = api.call(
        Method::POST,
        &records_path,
        Some(json!({"name": format!("a.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.10", "active": true})),
        Some(&shared_etag),
    );
    let req_b = api.call(
        Method::POST,
        &records_path,
        Some(json!({"name": format!("b.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.20", "active": true})),
        Some(&shared_etag),
    );
    let (res_a, res_b) = tokio::join!(req_a, req_b);
    let mut statuses = [res_a.status, res_b.status];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::PRECONDITION_FAILED],
        "expected one 201 winner and one 412 loser, got a={} b={}",
        res_a.text,
        res_b.text
    );

    let after_race = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{zone_seg}"),
            None,
            None,
        )
        .await;
    assert_eq!(after_race.status, StatusCode::OK);
    assert_eq!(
        after_race.body["revision"].as_i64().unwrap(),
        rev_before + 1
    );
    assert_eq!(
        after_race.body["soa_serial"].as_i64().unwrap(),
        serial_before + 1
    );
    let current_etag = after_race.etag.unwrap();
    let winner_qname = if res_a.status == StatusCode::CREATED {
        format!("a.{zone}")
    } else {
        format!("b.{zone}")
    };
    let loser_qname = if res_a.status == StatusCode::CREATED {
        format!("b.{zone}")
    } else {
        format!("a.{zone}")
    };

    // 2. Failed multi-record replace import (valid first record + malformed second record):
    // must roll back completely leaving DB revision/serial/records and DNS wire unchanged.
    let bad_multi_doc = json!({
        "format": "secure-dns-manager.zone-export",
        "version": 1,
        "zone": {
            "name": zone,
            "active": true,
            "soa": {
                "mname": format!("ns1.{zone}"),
                "rname": format!("hostmaster.{zone}"),
                "serial": serial_before + 10,
                "refresh": 3600,
                "retry": 900,
                "expire": 604800,
                "minimum": 300,
                "ttl": 300
            }
        },
        "records": [
            {"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true},
            {"name": format!("good1.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.30", "active": true},
            {"name": format!("bad2.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "999.999.999.999", "active": true}
        ]
    });
    let failed_import = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&bad_multi_doc),
            &[
                ("If-Match", &current_etag),
                (
                    "X-Import-Plan",
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                ),
                (
                    "X-Import-Preview-Id",
                    "prev_00000000000000000000000000000000",
                ),
            ],
        )
        .await;
    assert!(
        failed_import.status.is_client_error(),
        "invalid multi-record import must fail 4xx: {}",
        failed_import.text
    );

    let after_failed = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{zone_seg}"),
            None,
            None,
        )
        .await;
    assert_eq!(
        after_failed.body["revision"].as_i64().unwrap(),
        rev_before + 1
    );
    assert_eq!(
        after_failed.body["soa_serial"].as_i64().unwrap(),
        serial_before + 1
    );

    // Wait briefly and verify on live DNS wire: winner exists, loser and good1 do NOT exist.
    let mut winner_seen = false;
    for _ in 0..40 {
        let (ans, rcode, aa) = dns_answers(dns_port, &winner_qname, 1);
        if rcode == 0 && aa && !ans.is_empty() {
            winner_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        winner_seen,
        "winning concurrent write {winner_qname} not visible on wire"
    );
    assert_eq!(dns_answers(dns_port, &loser_qname, 1).1, 3);
    assert_eq!(dns_answers(dns_port, &format!("good1.{zone}"), 1).1, 3);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn mgmt015_mgmt027_async_jobs_lifecycle_commit_boundary_rbac_and_retention() {
    let api = start().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url())
        .await
        .expect("connect test PostgreSQL pool");
    let zone = format!("{}.example.test.", unique("mgmt015"));
    let zone_seg = zone.trim_end_matches('.');

    let create_doc = json!({
        "format": "secure-dns-manager.zone-export",
        "version": 1,
        "exported_at": "2026-12-16T10:00:00.000000Z",
        "zone": {
            "name": zone,
            "active": false,
            "soa": {
                "mname": format!("ns1.{zone}"),
                "rname": format!("hostmaster.{zone}"),
                "serial": 1,
                "refresh": 3600,
                "retry": 900,
                "expire": 604800,
                "minimum": 300,
                "ttl": 300
            }
        },
        "records": [
            {"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true},
            {"name": format!("app.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.10", "active": true}
        ]
    });

    // 1. Validate then enqueue async import (`POST /api/v1/imports?mode=create&async=true` -> 202).
    let preview = api
        .call(
            Method::POST,
            "/api/v1/imports/validate?mode=create",
            Some(create_doc.clone()),
            None,
        )
        .await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.text);
    let plan_hash = preview.body["plan_hash"].as_str().unwrap().to_string();
    let preview_id = preview.body["preview_id"].as_str().unwrap().to_string();

    let enqueue = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create&async=true",
            Some(&create_doc),
            &[
                ("If-None-Match", "*"),
                ("X-Import-Plan", &plan_hash),
                ("X-Import-Preview-Id", &preview_id),
            ],
        )
        .await;
    assert_eq!(enqueue.status, StatusCode::ACCEPTED, "{}", enqueue.text);
    let job_id = enqueue.body["id"].as_str().unwrap().to_string();
    assert!(job_id.starts_with("job_"), "{job_id}");
    assert_eq!(enqueue.body["kind"], "zone_import");
    assert_eq!(enqueue.body["state"], "queued");
    assert_eq!(enqueue.body["progress_percent"], 0);
    assert_eq!(enqueue.body["retention_days"], 7);
    assert!(enqueue.body["created_at"].as_str().is_some());

    // Poll until succeeded.
    let mut final_job = Value::Null;
    for _ in 0..80 {
        let poll = api
            .call(Method::GET, &format!("/api/v1/jobs/{job_id}"), None, None)
            .await;
        assert_eq!(poll.status, StatusCode::OK, "{}", poll.text);
        if poll.body["state"] == "succeeded" {
            final_job = poll.body;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        final_job["state"], "succeeded",
        "async create job did not succeed: {final_job}"
    );
    assert_eq!(final_job["progress_percent"], 100);
    assert!(final_job["started_at"].as_str().is_some());
    assert!(final_job["completed_at"].as_str().is_some());
    assert!(final_job["error_code"].is_null());
    assert!(final_job["result"]["zone"]["name"] == zone);

    // 2. Commit-boundary guarantee: cancelling an already committed job MUST
    // preserve `succeeded` and NEVER report `cancelled` (MGMT-027).
    let cancel_after_commit = api
        .call(
            Method::DELETE,
            &format!("/api/v1/jobs/{job_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(
        cancel_after_commit.status,
        StatusCode::OK,
        "{}",
        cancel_after_commit.text
    );
    assert_eq!(cancel_after_commit.body["state"], "succeeded");
    assert_eq!(cancel_after_commit.body["progress_percent"], 100);

    // 3. RBAC & input validation parity across GET/DELETE /api/v1/jobs.
    let anon = api
        .client
        .get(format!("{}/api/v1/jobs/{job_id}", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    let ro_get = api
        .client
        .get(format!("{}/api/v1/jobs/{job_id}", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_get.status(), StatusCode::OK);
    let ro_get_body: Value = ro_get.json().await.unwrap();
    assert_eq!(ro_get_body["state"], "succeeded");

    let ro_list = api
        .client
        .get(format!("{}/api/v1/jobs?state=succeeded", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_list.status(), StatusCode::OK);
    let ro_list_body: Value = ro_list.json().await.unwrap();
    assert_eq!(ro_list_body["retention_days"], 7);

    let ro_cancel = api
        .client
        .delete(format!("{}/api/v1/jobs/{job_id}", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_cancel.status(), StatusCode::FORBIDDEN);

    let bad_id = api
        .call(Method::GET, "/api/v1/jobs/not-a-job-id", None, None)
        .await;
    assert_eq!(bad_id.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_id.body["code"], "invalid_path_parameter");

    let missing_id = api
        .call(
            Method::GET,
            "/api/v1/jobs/job_00000000000000000000000000000000",
            None,
            None,
        )
        .await;
    assert_eq!(missing_id.status, StatusCode::NOT_FOUND);
    assert_eq!(missing_id.body["code"], "job_not_found");

    let bad_state = api
        .call(Method::GET, "/api/v1/jobs?state=bogus", None, None)
        .await;
    assert_eq!(bad_state.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_state.body["code"], "invalid_query");

    // 4. Deterministic in-flight cancellation at commit boundary:
    // Lock the existing zone's A record row in PostgreSQL so the async replace
    // worker blocks in `running` state (50% progress) right inside apply_record_diff.
    // Issue DELETE -> `cancellation_requested`, release the row lock -> worker
    // rolls back at commit boundary and marks `cancelled` leaving the zone untouched.
    let zone_before = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{zone_seg}"),
            None,
            None,
        )
        .await;
    assert_eq!(zone_before.status, StatusCode::OK);
    let zone_id = zone_before.body["id"].as_i64().unwrap();
    let rev_before = zone_before.body["revision"].as_i64().unwrap();
    let serial_before = zone_before.body["soa_serial"].as_i64().unwrap();

    let replace_doc = json!({
        "format": "secure-dns-manager.zone-export",
        "version": 1,
        "exported_at": "2026-12-16T10:05:00.000000Z",
        "zone": {
            "name": zone,
            "active": false,
            "soa": {
                "mname": format!("ns1.{zone}"),
                "rname": format!("hostmaster.{zone}"),
                "serial": serial_before + 1,
                "refresh": 3600,
                "retry": 900,
                "expire": 604800,
                "minimum": 300,
                "ttl": 300
            }
        },
        "records": [
            {"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone}"), "active": true},
            {"name": format!("app.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.99", "active": true}
        ]
    });
    let replace_preview = api
        .call(
            Method::POST,
            "/api/v1/imports/validate?mode=replace",
            Some(replace_doc.clone()),
            None,
        )
        .await;
    assert_eq!(replace_preview.status, StatusCode::OK);
    let replace_plan = replace_preview.body["plan_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let replace_preview_id = replace_preview.body["preview_id"]
        .as_str()
        .unwrap()
        .to_string();
    let base_etag = replace_preview.body["base_etag"]
        .as_str()
        .unwrap()
        .to_string();

    // Hold a row lock ONLY on `records` so enqueue succeeds immediately while
    // the background worker blocks inside `apply_record_diff`.
    let mut blocker_tx = pool.begin().await.unwrap();
    let _locked: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM records WHERE zone_id = $1 FOR UPDATE")
            .bind(zone_id)
            .fetch_all(&mut *blocker_tx)
            .await
            .unwrap();

    let cancel_enqueue = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace&async=true",
            Some(&replace_doc),
            &[
                ("If-Match", &base_etag),
                ("X-Import-Plan", &replace_plan),
                ("X-Import-Preview-Id", &replace_preview_id),
            ],
        )
        .await;
    assert_eq!(
        cancel_enqueue.status,
        StatusCode::ACCEPTED,
        "{}",
        cancel_enqueue.text
    );
    let cancel_job_id = cancel_enqueue.body["id"].as_str().unwrap().to_string();

    // Wait for worker to reach `running` at 50% (blocked on the `records` row lock).
    let mut saw_running = false;
    for _ in 0..80 {
        let poll = api
            .call(
                Method::GET,
                &format!("/api/v1/jobs/{cancel_job_id}"),
                None,
                None,
            )
            .await;
        if poll.body["state"] == "running" && poll.body["progress_percent"] == 50 {
            saw_running = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_running,
        "worker never reached running state while record row was locked"
    );

    // Request cancellation while running -> MUST transition to `cancellation_requested`.
    let req_cancel = api
        .call(
            Method::DELETE,
            &format!("/api/v1/jobs/{cancel_job_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(req_cancel.status, StatusCode::OK, "{}", req_cancel.text);
    assert_eq!(req_cancel.body["state"], "cancellation_requested");

    // Release row lock -> worker reaches commit boundary, rolls back zone mutation,
    // and marks the job `cancelled`.
    blocker_tx.rollback().await.unwrap();

    let mut cancelled_job = Value::Null;
    for _ in 0..80 {
        let poll = api
            .call(
                Method::GET,
                &format!("/api/v1/jobs/{cancel_job_id}"),
                None,
                None,
            )
            .await;
        if poll.body["state"] == "cancelled" {
            cancelled_job = poll.body;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        cancelled_job["state"], "cancelled",
        "job must roll back to cancelled at commit boundary: {cancelled_job}"
    );
    assert!(cancelled_job["completed_at"].as_str().is_some());

    // Prove the cancelled replace committed ZERO changes to the zone or records.
    let zone_after = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{zone_seg}"),
            None,
            None,
        )
        .await;
    assert_eq!(zone_after.body["revision"].as_i64().unwrap(), rev_before);
    assert_eq!(
        zone_after.body["soa_serial"].as_i64().unwrap(),
        serial_before
    );
    let recs_after = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{zone_seg}/records?type=A"),
            None,
            None,
        )
        .await;
    assert_eq!(recs_after.body["items"][0]["rdata"], "192.0.2.10");

    // 5. Explicit retention break-test (MGMT-027): expired terminal jobs (> 7 days)
    // are pruned while expired-looking active jobs (`queued`, `running`,
    // `cancellation_requested`) are NEVER removed.
    let old_terminal_ids = [
        ("job_11111111111111111111111111111111", "succeeded"),
        ("job_22222222222222222222222222222222", "failed"),
        ("job_33333333333333333333333333333333", "cancelled"),
    ];
    let old_active_ids = [
        ("job_44444444444444444444444444444444", "queued"),
        ("job_55555555555555555555555555555555", "running"),
        (
            "job_66666666666666666666666666666666",
            "cancellation_requested",
        ),
    ];
    for (id, state) in old_terminal_ids {
        sqlx::query(
            "INSERT INTO jobs (id, kind, state, actor, progress_percent, progress_message, retention_days, created_at, completed_at, updated_at) \
             VALUES ($1, 'zone_import', $2, 'primary-admin', 100, 'expired terminal', 7, NOW() - interval '30 days', NOW() - interval '30 days', NOW() - interval '30 days')",
        )
        .bind(id)
        .bind(state)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (id, state) in old_active_ids {
        sqlx::query(
            "INSERT INTO jobs (id, kind, state, actor, progress_percent, progress_message, retention_days, created_at, completed_at, updated_at) \
             VALUES ($1, 'zone_import', $2, 'primary-admin', 10, 'still active', 7, NOW() - interval '30 days', NULL, NOW() - interval '30 days')",
        )
        .bind(id)
        .bind(state)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Also prove queued -> cancelled directly via DELETE /api/v1/jobs/{id} on the
    // queued row AFTER checking retention: first trigger retention prune via a
    // second valid async import job.
    let zone2 = format!("{}.example.test.", unique("mgmt015-prune"));
    let doc2 = json!({
        "format": "secure-dns-manager.zone-export",
        "version": 1,
        "exported_at": "2026-12-16T10:10:00.000000Z",
        "zone": {
            "name": zone2,
            "active": false,
            "soa": {
                "mname": format!("ns1.{zone2}"),
                "rname": format!("hostmaster.{zone2}"),
                "serial": 1,
                "refresh": 3600,
                "retry": 900,
                "expire": 604800,
                "minimum": 300,
                "ttl": 300
            }
        },
        "records": [
            {"name": zone2, "rtype": "NS", "rclass": "IN", "ttl": 300, "rdata": format!("ns1.{zone2}"), "active": true}
        ]
    });
    let p2 = api
        .call(
            Method::POST,
            "/api/v1/imports/validate?mode=create",
            Some(doc2.clone()),
            None,
        )
        .await;
    let e2 = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=create&async=true",
            Some(&doc2),
            &[
                ("If-None-Match", "*"),
                ("X-Import-Plan", p2.body["plan_hash"].as_str().unwrap()),
                (
                    "X-Import-Preview-Id",
                    p2.body["preview_id"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(e2.status, StatusCode::ACCEPTED);
    let j2 = e2.body["id"].as_str().unwrap().to_string();
    for _ in 0..80 {
        let poll = api
            .call(Method::GET, &format!("/api/v1/jobs/{j2}"), None, None)
            .await;
        if poll.body["state"] == "succeeded" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Expired terminal jobs MUST be pruned (404).
    for (id, _) in old_terminal_ids {
        let resp = api
            .call(Method::GET, &format!("/api/v1/jobs/{id}"), None, None)
            .await;
        assert_eq!(
            resp.status,
            StatusCode::NOT_FOUND,
            "expired terminal job {id} should have been pruned"
        );
    }
    // Active jobs MUST NEVER be pruned (200).
    for (id, expected_state) in old_active_ids {
        let resp = api
            .call(Method::GET, &format!("/api/v1/jobs/{id}"), None, None)
            .await;
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "active job {id} ({expected_state}) MUST NOT be pruned"
        );
        assert_eq!(resp.body["state"], expected_state);
    }

    // Cancel the queued job -> immediate transition to `cancelled`.
    let cancel_queued = api
        .call(
            Method::DELETE,
            "/api/v1/jobs/job_44444444444444444444444444444444",
            None,
            None,
        )
        .await;
    assert_eq!(cancel_queued.status, StatusCode::OK);
    assert_eq!(cancel_queued.body["state"], "cancelled");

    // Verify hash-chained audit trail remained 100% valid across all job cancellations.
    let audit_verify = api
        .call(Method::GET, "/api/v1/audit/verify", None, None)
        .await;
    assert_eq!(audit_verify.status, StatusCode::OK);
    assert_eq!(audit_verify.body["valid"], true);

    // Clean up our synthetic active rows so the shared disposable DB stays tidy.
    for (id, _) in old_active_ids {
        let _ = sqlx::query("DELETE FROM jobs WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
    }

    println!(
        "PASS cargo-test mgmt015_mgmt027_async_jobs_lifecycle_commit_boundary_rbac_and_retention"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn mgmt018_mgmt028_sec011_runtime_settings_live_behavior_precedence_and_secret_redaction() {
    let (api, dns_port) = start_with_dns().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url())
        .await
        .expect("connect test PostgreSQL pool");

    // 1. Auth & RBAC parity on GET/PATCH /api/v1/settings (MGMT-018).
    let anon = api
        .client
        .get(format!("{}/api/v1/settings", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    let ro_get = api
        .client
        .get(format!("{}/api/v1/settings", api.base))
        .bearer_auth(RO_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_get.status(), StatusCode::OK);
    let ro_doc: Value = ro_get.json().await.unwrap();
    assert_eq!(
        ro_doc["precedence"],
        json!(["env", "database", "config_file", "default"])
    );

    let ro_patch = api
        .client
        .patch(format!("{}/api/v1/settings", api.base))
        .bearer_auth(RO_TOKEN)
        .json(&json!({ "settings": { "cache.max_ttl": 3600 } }))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_patch.status(), StatusCode::FORBIDDEN);

    // 2. Schema completeness & negative validation (MGMT-028).
    let initial = api.call(Method::GET, "/api/v1/settings", None, None).await;
    assert_eq!(initial.status, StatusCode::OK, "{}", initial.text);
    let initial_etag = initial.etag.clone().expect("settings GET must emit ETag");
    let initial_rev = initial.body["revision"].as_i64().unwrap();
    // Raw bearer token and DB credentials must NEVER appear in GET /api/v1/settings (SEC-011).
    assert!(!initial.text.contains(TOKEN));
    assert!(!initial.text.contains(RO_TOKEN));
    assert!(!initial.text.contains(&database_url()));

    let unknown = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "settings": { "unknown.knob": 1 } })),
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.body["code"], "unknown_setting");

    let readonly_err = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "settings": { "server.mode": "resolver" } })),
            None,
        )
        .await;
    assert_eq!(readonly_err.status, StatusCode::CONFLICT);
    assert_eq!(readonly_err.body["code"], "setting_read_only");

    let oob_err = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "settings": { "cache.max_ttl": 5 } })),
            None,
        )
        .await;
    assert_eq!(oob_err.status, StatusCode::BAD_REQUEST);
    assert_eq!(oob_err.body["code"], "value_out_of_range");

    let stale = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "settings": { "cache.max_ttl": 7200 } })),
            Some("\"settings-revision-999999\""),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    // 3. Live runtime behavior proof (MGMT-028):
    // Create an active zone with an A record and TXT record containing a literal
    // "secret=..." payload (for SEC-011 zone export non-alteration verification).
    let zone = format!("{}.example.test.", unique("mgmt028"));
    let zone_seg = zone.trim_end_matches('.');
    let created = api.create_zone(&zone).await;
    let mut zetag = created.etag.unwrap();
    let ns = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_seg}/records"),
            Some(json!({
                "name": zone,
                "rtype": "NS",
                "rclass": "IN",
                "ttl": 300,
                "rdata": format!("ns1.{zone}"),
                "active": true
            })),
            Some(&zetag),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED, "{}", ns.text);
    zetag = ns.etag.unwrap();
    let arec = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_seg}/records"),
            Some(json!({
                "name": format!("www.{zone}"),
                "rtype": "A",
                "rclass": "IN",
                "ttl": 300,
                "rdata": "192.0.2.42",
                "active": true
            })),
            Some(&zetag),
        )
        .await;
    assert_eq!(arec.status, StatusCode::CREATED, "{}", arec.text);
    zetag = arec.etag.unwrap();
    let txt_payload = "\"secret=public-dns-txt-verification-token\"";
    let txtrec = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_seg}/records"),
            Some(json!({
                "name": format!("txt.{zone}"),
                "rtype": "TXT",
                "rclass": "IN",
                "ttl": 300,
                "rdata": txt_payload,
                "active": true
            })),
            Some(&zetag),
        )
        .await;
    assert_eq!(txtrec.status, StatusCode::CREATED, "{}", txtrec.text);
    zetag = txtrec.etag.unwrap();
    let act = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_seg}"),
            Some(json!({ "active": true })),
            Some(&zetag),
        )
        .await;
    assert_eq!(act.status, StatusCode::OK, "{}", act.text);

    // Wait for authoritative catalog sync to serve www.<zone> on live UDP.
    let qname = format!("www.{zone}");
    let mut synced = false;
    for _ in 0..60 {
        let (ans, rcode, aa) = dns_answers(dns_port, &qname, 1);
        if rcode == 0 && aa && !ans.is_empty() {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(synced, "authoritative zone {qname} not synced to live UDP");

    // Apply live runtime settings: rate_limit = 1 QPS, jobs.retention_days = 14, cache.max_ttl = 7200.
    let updated = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({
                "settings": {
                    "security.rate_limit": 1,
                    "jobs.retention_days": 14,
                    "cache.max_ttl": 7200
                }
            })),
            Some(&initial_etag),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);
    let rev_after = updated.body["revision"].as_i64().unwrap();
    assert_eq!(rev_after, initial_rev + 1);
    let updated_etag = updated.etag.clone().unwrap();
    assert_ne!(updated_etag, initial_etag);

    // Behavior proof A: GET /api/v1/jobs immediately reflects updated retention_days = 14.
    let jobs_after = api.call(Method::GET, "/api/v1/jobs", None, None).await;
    assert_eq!(jobs_after.status, StatusCode::OK);
    assert_eq!(jobs_after.body["retention_days"], 14);

    // Behavior proof B: live UDP listener IMMEDIATELY enforces security.rate_limit = 1 QPS.
    let mut query_wire = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in qname.trim_end_matches('.').split('.') {
        query_wire.push(label.len() as u8);
        query_wire.extend_from_slice(label.as_bytes());
    }
    query_wire.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    let burst_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    burst_sock
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    for _ in 0..15 {
        let _ = burst_sock.send_to(&query_wire, ("127.0.0.1", dns_port));
    }
    let mut replies = 0usize;
    let mut buf = [0u8; 512];
    while burst_sock.recv_from(&mut buf).is_ok() {
        replies += 1;
    }
    assert!(
        replies < 15,
        "live UDP rate limit=1 must drop burst packets, got {replies}/15 replies"
    );
    let stats = api.call(Method::GET, "/api/v1/stats", None, None).await;
    assert_eq!(stats.status, StatusCode::OK);
    assert!(
        stats.body["queries"]["by_path"]["rate_limited"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "stats must record live rate_limited drops: {}",
        stats.text
    );

    // Restore rate_limit = 0 and verify true no-op does not bump revision.
    let restore = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "settings": { "security.rate_limit": 0, "jobs.retention_days": 7 } })),
            Some(&updated_etag),
        )
        .await;
    assert_eq!(restore.status, StatusCode::OK, "{}", restore.text);
    let rev_restored = restore.body["revision"].as_i64().unwrap();
    let noop = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "settings": { "cache.max_ttl": 7200 } })),
            None,
        )
        .await;
    assert_eq!(noop.status, StatusCode::OK);
    assert_eq!(
        noop.body["revision"].as_i64().unwrap(),
        rev_restored,
        "true no-op setting update must not advance revision"
    );

    // 4. SEC-011 secret management: reject raw string, explicit rotate, preserve-on-omit,
    // explicit clear, audit/log redaction, and unaltered DNS RDATA in zone exports.
    let raw_secret_reject = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(
                json!({ "settings": { "notifications.webhook_secret": "raw-not-allowed-123456" } }),
            ),
            None,
        )
        .await;
    assert_eq!(raw_secret_reject.status, StatusCode::UNPROCESSABLE_ENTITY);

    let rotated_secret = "x".repeat(32);
    let rotated = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({
                "settings": {
                    "notifications.webhook_secret": {
                        "action": "rotate",
                        "value": rotated_secret
                    }
                }
            })),
            None,
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.text);
    assert!(
        !rotated.text.contains(&rotated_secret),
        "PATCH response leaked raw secret"
    );
    let sec_item = rotated.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["key"] == "notifications.webhook_secret")
        .unwrap();
    assert_eq!(sec_item["configured"], true);
    assert_eq!(sec_item["effective_source"], "database");
    assert!(sec_item["effective_value"].is_null());

    // Preserve-on-omit: updating another setting keeps the secret intact.
    let omit_update = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "settings": { "cache.max_ttl": 3600 } })),
            None,
        )
        .await;
    assert_eq!(omit_update.status, StatusCode::OK);
    let after_omit_item = omit_update.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["key"] == "notifications.webhook_secret")
        .unwrap();
    assert_eq!(after_omit_item["configured"], true);
    let persisted_secret: Option<String> = sqlx::query_scalar(
        "SELECT secret_value FROM runtime_settings WHERE key = 'notifications.webhook_secret'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persisted_secret.as_deref(), Some(rotated_secret.as_str()));

    // Audit events & server logs MUST NOT contain the raw secret value.
    let audit = api
        .call(Method::GET, "/api/v1/audit?limit=50", None, None)
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    assert!(
        !audit.text.contains(&rotated_secret),
        "audit events leaked raw secret"
    );
    assert!(audit.text.contains("settings.secret.rotate"));
    let log_text = std::fs::read_to_string(api.dir.join("rdns.log")).unwrap_or_default();
    assert!(
        !log_text.contains(&rotated_secret),
        "server log leaked raw secret"
    );

    // Explicit clear resets configured=false and writes settings.secret.clear audit.
    let cleared = api
        .call(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({
                "settings": {
                    "notifications.webhook_secret": { "action": "clear" }
                }
            })),
            None,
        )
        .await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.text);
    let cleared_item = cleared.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["key"] == "notifications.webhook_secret")
        .unwrap();
    assert_eq!(cleared_item["configured"], false);
    assert_eq!(cleared_item["effective_source"], "default");

    let audit_verify = api
        .call(Method::GET, "/api/v1/audit/verify", None, None)
        .await;
    assert_eq!(audit_verify.status, StatusCode::OK);
    assert_eq!(audit_verify.body["valid"], true);

    // Zone export MUST NOT alter DNS record RDATA even when it contains words like "secret" or "token" (SEC-011).
    let export = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{zone_seg}/export"),
            None,
            None,
        )
        .await;
    assert_eq!(export.status, StatusCode::OK, "{}", export.text);
    let exported_txt = export.body["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rtype"] == "TXT")
        .unwrap();
    assert_eq!(exported_txt["rdata"], txt_payload);

    // Restore default cache.max_ttl for tidy shared DB state.
    let _ = sqlx::query("DELETE FROM runtime_settings")
        .execute(&pool)
        .await;

    println!(
        "PASS cargo-test mgmt018_mgmt028_sec011_runtime_settings_live_behavior_precedence_and_secret_redaction"
    );
}

// ---------------------------------------------------------------------------
// RFC 2136 dynamic updates with `source = "database"` (RFC 2136 §3.5).
// ---------------------------------------------------------------------------

/// One RFC 2136 section entry: owner, TYPE, CLASS, TTL and RDATA.
type UpdateRr<'a> = (&'a str, u16, u16, u32, &'a [u8]);

/// Send one TSIG-signed RFC 2136 UPDATE over UDP and return the RCODE.
fn ddns_update(port: u16, zone: &str, prerequisites: &[UpdateRr], updates: &[UpdateRr]) -> u8 {
    use rdns_server::protocol::name::DnsName;
    use rdns_server::protocol::tsig::{TsigKey, sign_request};
    static NEXT_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0x3100);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut wire = Vec::new();
    wire.extend_from_slice(&id.to_be_bytes());
    // QR=0, OPCODE=5 (UPDATE).
    wire.extend_from_slice(&[0x28, 0x00]);
    wire.extend_from_slice(&1u16.to_be_bytes());
    wire.extend_from_slice(&(prerequisites.len() as u16).to_be_bytes());
    wire.extend_from_slice(&(updates.len() as u16).to_be_bytes());
    wire.extend_from_slice(&0u16.to_be_bytes());
    DnsName::from_str(zone).unwrap().encode(&mut wire);
    wire.extend_from_slice(&6u16.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    for &(owner, rtype, rclass, ttl, rdata) in prerequisites.iter().chain(updates) {
        DnsName::from_str(owner).unwrap().encode(&mut wire);
        wire.extend_from_slice(&rtype.to_be_bytes());
        wire.extend_from_slice(&rclass.to_be_bytes());
        wire.extend_from_slice(&ttl.to_be_bytes());
        wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(rdata);
    }
    let key = TsigKey::from_base64(DDNS_KEY_NAME, "hmac-sha256", DDNS_SECRET_B64).unwrap();
    sign_request(&mut wire, &key).unwrap();

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.send_to(&wire, ("127.0.0.1", port)).unwrap();
    let mut packet = vec![0; 65535];
    let length = socket.recv(&mut packet).expect("no reply to the UPDATE");
    assert!(length >= 12, "short UPDATE reply");
    assert_eq!(u16::from_be_bytes([packet[0], packet[1]]), id);
    assert_eq!(packet[2] & 0x78, 0x28, "the reply must carry OPCODE UPDATE");
    packet[3] & 0x0f
}

/// Poll UDP until `name`/`qtype` answers (`present`) or has no answer.
async fn wait_for_dns(port: u16, name: &str, qtype: u16, present: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (answers, rcode, aa) = dns_answers(port, name, qtype);
        let served = rcode == 0 && aa && !answers.is_empty();
        if served == present {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{name} type {qtype}: expected present={present}, got rcode {rcode}, {} answers",
            answers.len()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An active zone with an apex NS, served on `port`. Returns the zone name.
async fn ddns_zone(api: &Api, port: u16, prefix: &str) -> String {
    let zone = format!("{}.test.", unique(prefix));
    let zone_path = zone.trim_end_matches('.');
    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({
                "name": zone,
                "soa_mname": format!("ns1.{zone}"),
                "soa_rname": format!("hostmaster.{zone}")
            })),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let ns = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({ "name": zone, "type": "NS", "ttl": 300, "rdata": format!("ns1.{zone}") })),
            created.etag.as_deref(),
        )
        .await;
    assert_eq!(ns.status, StatusCode::CREATED, "{}", ns.text);
    let active = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{zone_path}"),
            Some(json!({ "active": true })),
            ns.etag.as_deref(),
        )
        .await;
    assert_eq!(active.status, StatusCode::OK, "{}", active.text);
    wait_for_dns(port, &zone, 6, true).await;
    zone
}

async fn zone_etag(api: &Api, zone: &str) -> String {
    let reply = api
        .call(
            Method::GET,
            &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
            None,
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    reply.etag.expect("zone reads carry an ETag")
}

/// Active (name, type, rdata) rows the management API lists for `zone`.
async fn api_records(api: &Api, zone: &str) -> Vec<(String, String, String)> {
    let reply = api
        .call(
            Method::GET,
            &format!(
                "/api/v1/zones/{}/records?limit=500",
                zone.trim_end_matches('.')
            ),
            None,
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    reply.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["active"] == json!(true))
        .map(|item| {
            (
                item["name"].as_str().unwrap().to_string(),
                item["rtype"].as_str().unwrap().to_string(),
                item["rdata"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn soa_serial_on_wire(port: u16, zone: &str) -> u32 {
    let (answers, rcode, _) = dns_answers(port, zone, 6);
    assert_eq!(rcode, 0);
    let rdata = &answers[0].2;
    // MNAME and RNAME are uncompressed only when not pointers; read past both.
    fn skip_name(data: &[u8], mut offset: usize) -> usize {
        loop {
            let length = data[offset];
            if length & 0xc0 == 0xc0 {
                return offset + 2;
            }
            offset += 1 + usize::from(length);
            if length == 0 {
                return offset;
            }
        }
    }
    let after = skip_name(rdata, skip_name(rdata, 0));
    u32::from_be_bytes([
        rdata[after],
        rdata[after + 1],
        rdata[after + 2],
        rdata[after + 3],
    ])
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_dynamic_update_is_stored_in_postgresql_and_survives_a_restart() {
    let (api, port) = start_with_ddns().await;
    let zone = ddns_zone(&api, port, "ddns-restart").await;
    let host = format!("dyn.{zone}");
    let rcode = ddns_update(port, &zone, &[], &[(&host, 1, 1, 300, &[192, 0, 2, 55])]);
    assert_eq!(rcode, 0, "the UPDATE must succeed");
    // The reply comes after the commit and the reload: no polling needed.
    let (answers, rcode, _) = dns_answers(port, &host, 1);
    assert_eq!((rcode, answers.len()), (0, 1), "served right after NOERROR");
    assert!(
        api_records(&api, &zone)
            .await
            .contains(&(host.clone(), "A".into(), "192.0.2.55".into())),
        "the management API lists the updated record"
    );
    drop(api);

    let (api, port) = start_with_ddns().await;
    wait_for_dns(port, &zone, 6, true).await;
    let (answers, rcode, aa) = dns_answers(port, &host, 1);
    assert_eq!(
        (rcode, aa, answers.len()),
        (0, true, 1),
        "the update must survive a restart"
    );
    assert_eq!(answers[0].2, vec![192, 0, 2, 55]);
    drop(api);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_dynamic_update_survives_a_later_api_edit_and_shares_its_serial() {
    let (api, port) = start_with_ddns().await;
    let zone = ddns_zone(&api, port, "ddns-apiedit").await;
    let serial_before = soa_serial_on_wire(port, &zone);
    let host = format!("dyn.{zone}");
    assert_eq!(
        ddns_update(port, &zone, &[], &[(&host, 1, 1, 300, &[192, 0, 2, 56])]),
        0
    );
    assert_eq!(
        soa_serial_on_wire(port, &zone),
        serial_before.wrapping_add(1),
        "one update, one serial step"
    );

    let etag = zone_etag(&api, &zone).await;
    let api_host = format!("api.{zone}");
    let created = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{}/records", zone.trim_end_matches('.')),
            Some(json!({ "name": api_host, "type": "A", "ttl": 300, "rdata": "192.0.2.57" })),
            Some(&etag),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    wait_for_dns(port, &api_host, 1, true).await;

    let (answers, rcode, _) = dns_answers(port, &host, 1);
    assert_eq!(
        (rcode, answers.len()),
        (0, 1),
        "the API edit reloaded the zone from PostgreSQL and must keep the update"
    );
    assert_eq!(
        soa_serial_on_wire(port, &zone),
        serial_before.wrapping_add(2),
        "the API continues from the serial the update stored"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_dynamic_update_records_one_committed_audit_event_with_its_key_and_client() {
    let (api, port) = start_with_ddns().await;
    let zone = ddns_zone(&api, port, "ddns-audit").await;
    let host = format!("dyn.{zone}");
    assert_eq!(
        ddns_update(port, &zone, &[], &[(&host, 1, 1, 300, &[192, 0, 2, 58])]),
        0
    );
    let rows = sqlx::query_as::<_, (String, String, String, String, Option<i64>, Value)>(
        "SELECT actor, actor_role, action, outcome, zone_revision, detail FROM audit_events \
         WHERE zone_name=$1 AND actor_role='ddns' ORDER BY id",
    )
    .bind(&zone)
    .fetch_all(&admin_pool().await)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "exactly one event for one update: {rows:?}");
    let (actor, _role, action, outcome, revision, detail) = &rows[0];
    assert_eq!(actor, &format!("tsig:{DDNS_KEY_NAME}"));
    assert_eq!(action, "zone.dynamic_update");
    assert_eq!(outcome, "committed");
    assert!(revision.is_some());
    assert_eq!(detail["client_ip"], json!("127.0.0.1"));
    assert_eq!(detail["added"], json!(1));
    assert_eq!(detail["removed"], json!(0));
    drop(api);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_dynamic_update_that_cannot_commit_answers_servfail_and_changes_nothing() {
    let (api, port) = start_with_ddns().await;
    let zone = ddns_zone(&api, port, "ddns-servfail").await;
    let host = format!("dyn.{zone}");
    let admin = admin_pool().await;
    let mut blocker = admin.begin().await.unwrap();
    sqlx::query("SELECT id FROM zones WHERE name=$1 FOR UPDATE")
        .bind(&zone)
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let started = Instant::now();
    let host_c = host.clone();
    let zone_c = zone.clone();
    let rcode = tokio::task::spawn_blocking(move || {
        ddns_update(
            port,
            &zone_c,
            &[],
            &[(&host_c, 1, 1, 300, &[192, 0, 2, 59])],
        )
    })
    .await
    .unwrap();
    let waited = started.elapsed();
    blocker.rollback().await.unwrap();
    assert_eq!(rcode, 2, "no commit, no NOERROR: SERVFAIL");
    assert!(
        waited < Duration::from_secs(3),
        "answered within the UDP window: {waited:?}"
    );
    let (answers, _, _) = dns_answers(port, &host, 1);
    assert!(answers.is_empty(), "nothing was applied in memory");
    assert!(
        !api_records(&api, &zone)
            .await
            .iter()
            .any(|(name, _, _)| name == &host),
        "nothing was stored"
    );
    // The same update succeeds once the zone is free again.
    assert_eq!(
        ddns_update(port, &zone, &[], &[(&host, 1, 1, 300, &[192, 0, 2, 59])]),
        0
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn concurrent_dynamic_updates_and_api_writes_lose_nothing() {
    let (api, port) = start_with_ddns().await;
    let zone = ddns_zone(&api, port, "ddns-race").await;
    let serial_before = soa_serial_on_wire(port, &zone);
    let mut updates = Vec::new();
    for i in 0u8..8 {
        let zone = zone.clone();
        updates.push(tokio::task::spawn_blocking(move || {
            let host = format!("c{i}.{zone}");
            ddns_update(
                port,
                &zone,
                &[],
                &[(&host, 1, 1, 300, &[192, 0, 2, 100 + i])],
            )
        }));
    }
    // One API write races the updates; a stale ETag is retried.
    let api_host = format!("api.{zone}");
    loop {
        let etag = zone_etag(&api, &zone).await;
        let created = api
            .call(
                Method::POST,
                &format!("/api/v1/zones/{}/records", zone.trim_end_matches('.')),
                Some(json!({ "name": api_host, "type": "A", "ttl": 300, "rdata": "192.0.2.99" })),
                Some(&etag),
            )
            .await;
        if created.status == StatusCode::PRECONDITION_FAILED {
            continue;
        }
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
        break;
    }
    for update in updates {
        assert_eq!(update.await.unwrap(), 0);
    }
    wait_for_dns(port, &api_host, 1, true).await;
    for i in 0u8..8 {
        wait_for_dns(port, &format!("c{i}.{zone}"), 1, true).await;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while soa_serial_on_wire(port, &zone) != serial_before.wrapping_add(9) {
        assert!(Instant::now() < deadline, "nine writes, nine serial steps");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_cname_update_next_to_other_data_is_ignored_as_rfc_2136_requires() {
    let (api, port) = start_with_ddns().await;
    let zone = ddns_zone(&api, port, "ddns-cname").await;
    let host = format!("host.{zone}");
    assert_eq!(
        ddns_update(port, &zone, &[], &[(&host, 1, 1, 300, &[192, 0, 2, 60])]),
        0
    );
    // RFC 2136 §3.4.2.2: a CNAME update RR at a name with other data is ignored.
    let target = rdns_server::protocol::name::DnsName::from_str(&format!("other.{zone}")).unwrap();
    let mut cname = Vec::new();
    target.encode(&mut cname);
    assert_eq!(
        ddns_update(port, &zone, &[], &[(&host, 5, 1, 300, &cname)]),
        0
    );
    let (answers, _, _) = dns_answers(port, &host, 5);
    assert!(
        answers.iter().all(|(_, rtype, _)| *rtype != 5),
        "the CNAME must not be added next to the A record"
    );
    let (answers, rcode, _) = dns_answers(port, &host, 1);
    assert_eq!((rcode, answers.len()), (0, 1), "the A record stays");
    assert!(
        !api_records(&api, &zone)
            .await
            .iter()
            .any(|(name, rtype, _)| name == &host && rtype == "CNAME"),
        "no CNAME row was stored"
    );
}

/// RFC 8078 §4: a delete signal stored through the API is served in both types
/// by the online signer, never shares its RRset, and ends when it is deleted.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_cds_delete_signal_replaces_the_records_of_the_signer_until_it_is_deleted() {
    const CDS: u16 = 59;
    const CDNSKEY: u16 = 60;
    async fn wait_for_rdata(port: u16, zone: &str, rtype: u16, done: impl Fn(&[Vec<u8>]) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (answers, _, _) = dns_answers(port, zone, rtype);
            let rdata: Vec<Vec<u8>> = answers
                .into_iter()
                .filter(|(_, answer, _)| *answer == rtype)
                .map(|(_, _, rdata)| rdata)
                .collect();
            if done(&rdata) {
                return;
            }
            assert!(Instant::now() < deadline, "TYPE{rtype}: {rdata:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let (api, port) = start_with_signed_ddns().await;
    let zone = ddns_zone(&api, port, "cds-delete").await;
    let records = format!("/api/v1/zones/{}/records", zone.trim_end_matches('.'));
    // SHA-256 and SHA-384 digests of the KSK.
    wait_for_rdata(port, &zone, CDS, |rdata| rdata.len() == 2).await;

    let body = |rdata: &str| json!({"name": zone, "rtype": "CDS", "rclass": "IN", "ttl": 300, "rdata": rdata, "active": true});
    let created = api
        .call(
            Method::POST,
            &records,
            Some(body("0 0 0 0")),
            Some(&zone_etag(&api, &zone).await),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    wait_for_rdata(port, &zone, CDS, |rdata| rdata == [vec![0, 0, 0, 0, 0]]).await;
    wait_for_rdata(port, &zone, CDNSKEY, |rdata| rdata == [vec![0, 0, 3, 0, 0]]).await;

    let key_digest = format!("1 15 2 {}", "ab".repeat(32));
    let beside = api
        .call(
            Method::POST,
            &records,
            Some(body(&key_digest)),
            Some(&zone_etag(&api, &zone).await),
        )
        .await;
    assert_error(
        &beside,
        StatusCode::CONFLICT,
        "cds_delete_conflict",
        Some("rdata"),
    );
    let mut document = api.export(&zone).await;
    let list = document["records"].as_array_mut().unwrap();
    list.push(body(&key_digest));
    let import = api
        .send(
            Method::POST,
            "/api/v1/imports/validate?mode=replace",
            Some(&document),
            &[],
        )
        .await;
    assert_error(
        &import,
        StatusCode::BAD_REQUEST,
        "cds_delete_conflict",
        Some("records"),
    );

    let deleted = api
        .call(
            Method::DELETE,
            &format!(
                "{records}/{}?confirm={}",
                created.body["id"], created.body["id"]
            ),
            None,
            Some(&zone_etag(&api, &zone).await),
        )
        .await;
    assert!(deleted.status.is_success(), "{}", deleted.text);
    wait_for_rdata(port, &zone, CDS, |rdata| rdata.len() == 2).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn an_api_write_that_leaves_the_zone_unsignable_is_refused_and_the_zone_keeps_serving() {
    let (api, port) = start_with_signed_ddns().await;
    let zone = ddns_zone(&api, port, "api-sign").await;
    wait_for_dns(port, &zone, 48, true).await;
    let zone_path = zone.trim_end_matches('.').to_string();
    // A CNAME at the NSEC3 hashed owner of the apex is valid unsigned, but
    // the signed zone would hold a CNAME beside an NSEC3 (RFC 2181 §10.1).
    let owner = format!("{}.{zone}", nsec3_label(&zone));
    let bad = json!({"name": owner, "rtype": "CNAME", "ttl": 300, "rdata": format!("ns1.{zone}")});
    let before = api.state(&zone).await;

    let created = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(bad.clone()),
            Some(&zone_etag(&api, &zone).await),
        )
        .await;
    assert_error(&created, StatusCode::CONFLICT, "zone_signing_failed", None);
    assert_eq!(
        api.state(&zone).await,
        before,
        "a refused create stored nothing"
    );

    // An update that moves a signable CNAME onto that owner is refused too.
    let alias = format!("alias.{zone}");
    let added = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({"name": alias, "rtype": "CNAME", "ttl": 300, "rdata": format!("ns1.{zone}")})),
            Some(&zone_etag(&api, &zone).await),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    wait_for_dns(port, &alias, 5, true).await;
    let alias_id = added.body["id"].as_i64().unwrap();
    let before = api.state(&zone).await;
    let moved = api
        .call(
            Method::PUT,
            &format!("/api/v1/zones/{zone_path}/records/{alias_id}"),
            Some(json!({"name": owner})),
            Some(&zone_etag(&api, &zone).await),
        )
        .await;
    assert_error(&moved, StatusCode::CONFLICT, "zone_signing_failed", None);
    assert_eq!(
        api.state(&zone).await,
        before,
        "a refused update stored nothing"
    );

    // A replace import that carries the record is refused when applied.
    let mut document = api.export(&zone).await;
    document["records"].as_array_mut().unwrap().push(
        json!({"name": owner, "rtype": "CNAME", "rclass": "IN", "ttl": 300,
                     "rdata": format!("ns1.{zone}"), "active": true}),
    );
    let preview = api.preview("replace", &document).await;
    let applied = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace",
            Some(&document),
            &[
                ("If-Match", preview.body["base_etag"].as_str().unwrap()),
                ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
                (
                    "X-Import-Preview-Id",
                    preview.body["preview_id"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_error(&applied, StatusCode::CONFLICT, "zone_signing_failed", None);
    assert_eq!(
        api.state(&zone).await,
        before,
        "a refused import stored nothing"
    );

    // The same import run as a job fails with the same code.
    let preview = api.preview("replace", &document).await;
    let enqueued = api
        .send(
            Method::POST,
            "/api/v1/imports?mode=replace&async=true",
            Some(&document),
            &[
                ("If-Match", preview.body["base_etag"].as_str().unwrap()),
                ("X-Import-Plan", preview.body["plan_hash"].as_str().unwrap()),
                (
                    "X-Import-Preview-Id",
                    preview.body["preview_id"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(enqueued.status, StatusCode::ACCEPTED, "{}", enqueued.text);
    let job_id = enqueued.body["id"].as_str().unwrap().to_string();
    let mut job = Value::Null;
    for _ in 0..200 {
        let poll = api
            .call(Method::GET, &format!("/api/v1/jobs/{job_id}"), None, None)
            .await;
        if poll.body["state"] == "failed" || poll.body["state"] == "succeeded" {
            job = poll.body;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(job["state"], "failed", "{job}");
    assert_eq!(job["error_code"], "zone_signing_failed", "{job}");
    assert_eq!(
        api.state(&zone).await,
        before,
        "a refused import job stored nothing"
    );

    // An inactive zone is not served, so it may hold the record; activating
    // it is the write that would leave a served zone unsignable.
    let draft = format!("{}.test.", unique("api-sign-draft"));
    let draft_path = draft.trim_end_matches('.').to_string();
    let created = api
        .call(
            Method::POST,
            "/api/v1/zones",
            Some(json!({"name": draft, "soa_mname": format!("ns1.{draft}"), "soa_rname": format!("hostmaster.{draft}")})),
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    for record in [
        json!({"name": draft, "rtype": "NS", "ttl": 300, "rdata": format!("ns1.{draft}")}),
        json!({"name": format!("{}.{draft}", nsec3_label(&draft)), "rtype": "CNAME", "ttl": 300, "rdata": format!("ns1.{draft}")}),
    ] {
        let added = api
            .call(
                Method::POST,
                &format!("/api/v1/zones/{draft_path}/records"),
                Some(record),
                Some(&zone_etag(&api, &draft).await),
            )
            .await;
        assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    }
    let activated = api
        .call(
            Method::PATCH,
            &format!("/api/v1/zones/{draft_path}"),
            Some(json!({"active": true})),
            Some(&zone_etag(&api, &draft).await),
        )
        .await;
    assert_error(
        &activated,
        StatusCode::CONFLICT,
        "zone_signing_failed",
        None,
    );
    assert_eq!(api.zone(&draft).await.body["active"], json!(false));

    // The zone was never left unsignable: the next write is served.
    let host = format!("after.{zone}");
    let served = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{zone_path}/records"),
            Some(json!({"name": host, "rtype": "A", "ttl": 300, "rdata": "192.0.2.62"})),
            Some(&zone_etag(&api, &zone).await),
        )
        .await;
    assert_eq!(served.status, StatusCode::CREATED, "{}", served.text);
    wait_for_dns(port, &host, 1, true).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_dynamic_update_whose_zone_cannot_be_signed_answers_servfail_and_changes_nothing() {
    let (api, port) = start_with_signed_ddns().await;
    let zone = ddns_zone(&api, port, "ddns-sign").await;
    wait_for_dns(port, &zone, 48, true).await;
    let serial_before = soa_serial_on_wire(port, &zone);
    // The NSEC3 record of the apex lives at this owner once the zone is
    // signed. A CNAME there is valid in the unsigned zone, but the signed
    // zone would hold a CNAME beside an NSEC3 (RFC 2181 §10.1), so signing
    // fails and the update must not be stored (RFC 2136 §3.5).
    let owner = format!("{}.{zone}", nsec3_label(&zone));
    let target = rdns_server::protocol::name::DnsName::from_str(&format!("ns1.{zone}")).unwrap();
    let mut cname = Vec::new();
    target.encode(&mut cname);
    assert_eq!(
        ddns_update(port, &zone, &[], &[(&owner, 5, 1, 300, &cname)]),
        2,
        "an update that cannot be signed answers SERVFAIL"
    );
    assert!(
        !api_records(&api, &zone)
            .await
            .iter()
            .any(|(name, _, _)| name == &owner),
        "nothing was stored"
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE zone_name=$1 AND actor_role='ddns'",
    )
    .bind(&zone)
    .fetch_one(&admin_pool().await)
    .await
    .unwrap();
    assert_eq!(
        events, 0,
        "no audit event for an update that was not stored"
    );
    assert_eq!(soa_serial_on_wire(port, &zone), serial_before);
    // The zone still takes an update it can sign.
    let host = format!("dyn.{zone}");
    assert_eq!(
        ddns_update(port, &zone, &[], &[(&host, 1, 1, 300, &[192, 0, 2, 61])]),
        0
    );
    wait_for_dns(port, &host, 1, true).await;
    assert_eq!(
        soa_serial_on_wire(port, &zone),
        serial_before.wrapping_add(1)
    );
}

// ---------------------------------------------------------------------------
// Forward zones changed at runtime (MGMT-018, MGMT-024, MGMT-028, API-003).
// ---------------------------------------------------------------------------

/// RFC 6781 §4.1: the API refuses a rollover step that comes before the caches
/// forgot the previous one, and shows what each rollover waits for.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn rfc6781_rollover_steps_wait_and_an_algorithm_can_change() {
    let (api, port) = start_with_signed_ddns().await;
    let zone = ddns_zone(&api, port, "rollover").await;
    let path = format!("/api/v1/zones/{}/dnssec", zone.trim_end_matches('.'));
    let run = async |body: Value| {
        api.call(Method::POST, &format!("{path}/actions"), Some(body), None)
            .await
    };
    let summary = |reply: &Reply| {
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        let states: Vec<String> = reply.body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| {
                format!(
                    "{} {} {}",
                    key["role"].as_str().unwrap(),
                    key["algorithm_code"],
                    key["state"].as_str().unwrap()
                )
            })
            .collect();
        let steps: Vec<String> = reply.body["next_steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["action"].as_str().unwrap().to_string())
            .collect();
        (states.join(", "), steps.join(", "))
    };

    let refused = run(json!({"action": "activate_zsk"})).await;
    assert_error(&refused, StatusCode::CONFLICT, "dnssec_step_refused", None);
    let unknown = run(json!({"action": "start_algorithm_rollover", "algorithm": "dsa"})).await;
    assert_error(
        &unknown,
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_field_value",
        Some("algorithm"),
    );

    let started =
        run(json!({"action": "start_algorithm_rollover", "algorithm": "ecdsa-p256-sha256"})).await;
    assert_eq!(
        summary(&started),
        (
            "ksk 15 active, zsk 15 active, zsk 13 introduced".to_string(),
            "advance_algorithm_rollover".to_string()
        )
    );
    let early = run(json!({"action": "advance_algorithm_rollover"})).await;
    assert_error(&early, StatusCode::CONFLICT, "dnssec_step_too_early", None);
    let not_before = started.body["next_steps"][0]["not_before_unix"]
        .as_u64()
        .unwrap();
    assert_eq!(early.body["params"]["not_before_unix"], not_before);
    // DNSKEY TTL of an hour, and an hour of propagation.
    let since = started.body["keys"][2]["state_since_unix"]
        .as_u64()
        .unwrap();
    assert_eq!(not_before, since + 7_200);

    let forced = async |action: &str| run(json!({"action": action, "force": true})).await;
    let published = forced("advance_algorithm_rollover").await;
    assert_eq!(
        summary(&published),
        (
            "ksk 15 active, zsk 15 active, zsk 13 active, ksk 13 active".to_string(),
            "ds_published".to_string()
        )
    );
    let parent = |reply: &Reply| -> Vec<String> {
        let ds = reply.body["ds_records"].as_array().unwrap();
        ds.iter()
            .filter(|ds| ds["digest_type"] == 2)
            .map(|ds| format!("{} {}", ds["algorithm"], ds["parent"].as_str().unwrap()))
            .collect()
    };
    assert_eq!(parent(&published), ["15 publish", "13 wait"]);
    let confirmed = forced("ds_published").await;
    assert_eq!(parent(&confirmed), ["15 remove", "13 publish"]);
    let early = run(json!({"action": "advance_algorithm_rollover"})).await;
    assert_error(&early, StatusCode::CONFLICT, "dnssec_step_too_early", None);
    assert_eq!(
        summary(&forced("advance_algorithm_rollover").await).0,
        "zsk 15 withdrawn, zsk 13 active, ksk 13 active"
    );
    assert_eq!(
        summary(&forced("advance_algorithm_rollover").await),
        ("zsk 13 active, ksk 13 active".to_string(), String::new())
    );

    // Only the steps that were taken are in the audit trail.
    let actions: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, detail FROM audit_events WHERE zone_name = $1 AND resource_type = 'zone_dnssec' ORDER BY id",
    )
    .bind(&zone)
    .fetch_all(&admin_pool().await)
    .await
    .unwrap();
    let names: Vec<&str> = actions.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "zone.dnssec.start_algorithm_rollover",
            "zone.dnssec.advance_algorithm_rollover",
            "zone.dnssec.ds_published",
            "zone.dnssec.advance_algorithm_rollover",
            "zone.dnssec.advance_algorithm_rollover",
        ]
    );
    assert_eq!(actions[0].1["algorithm"], "ecdsa-p256-sha256");
    assert_eq!(actions[1].1["force"], true);
}

/// A private DNS server on a loopback port that answers every A query with
/// 192.0.2.`last`. It runs until the test process ends.
fn upstream(last: u8) -> String {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut query = [0u8; 1500];
        while let Ok((_, client)) = socket.recv_from(&mut query) {
            let mut end = 12;
            while query[end] != 0 {
                end += 1 + usize::from(query[end]);
            }
            let is_a = query[end + 2] == 1;
            let mut reply = query[..end + 5].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[6..12].copy_from_slice(&[0, u8::from(is_a), 0, 0, 0, 0]);
            if is_a {
                reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, last]);
            }
            let _ = socket.send_to(&reply, client);
        }
    });
    address
}

fn plain_zone(server: &str) -> Value {
    json!({ "transport": "plain", "forwarders": [{ "address": server }], "dnssec": false })
}

/// The last octet of the one A record that `name` resolves to.
fn resolved(port: u16, name: &str) -> Option<u8> {
    let (answers, _, _) = dns_query(port, name, 1, true);
    answers.first().map(|(_, _, rdata)| rdata[3])
}

const FORWARD_ZONES: &str = "/api/v1/forward-zones";

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn mgmt018_forward_zones_change_at_runtime_and_are_audited() {
    let pool = sqlx::PgPool::connect(&database_url()).await.unwrap();
    let clear = "DELETE FROM forward_zones";
    sqlx::query(clear).execute(&pool).await.unwrap();
    let [file, first, second] = [1, 2, 3].map(upstream);
    let label = unique("fwd");
    let zone = format!("{label}.example");
    let host = format!("dc1.{zone}");
    let extra = format!(
        "[[resolver.forward_zones]]\nname = \"{zone}\"\nforwarders = [\"{file}\"]\ndnssec = false\n"
    );
    let (api, dns) = start_server("both", true, &extra).await;
    let (other, other_dns) = start_server("both", true, &extra).await;
    let path = format!("{FORWARD_ZONES}/{zone}");
    let delete = format!("{path}?confirm={zone}.");
    let entry = |reply: &Reply| {
        reply.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == format!("{zone}."))
            .cloned()
    };

    // The configuration file's entry.
    let listed = api.call(Method::GET, FORWARD_ZONES, None, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_eq!(listed.body["resolver_enabled"], true);
    assert_eq!(listed.body["etag"], listed.etag.clone().unwrap());
    let from_file = entry(&listed).unwrap();
    assert_eq!(from_file["source"], "config_file");
    assert_eq!(from_file["forwarders"][0]["address"], file);
    assert_eq!(resolved(dns, &host), Some(1));
    assert_eq!(resolved(other_dns, &host), Some(1));
    let initial = listed.etag.unwrap();
    let refused = api
        .call(Method::DELETE, &delete, None, Some(&initial))
        .await;
    assert_error(
        &refused,
        StatusCode::CONFLICT,
        "forward_zone_from_config_file",
        None,
    );

    // A write needs the current revision, an admin token and valid input.
    let body = plain_zone(&first);
    let missing = api.call(Method::PUT, &path, Some(body.clone()), None).await;
    assert_error(
        &missing,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
        None,
    );
    let readonly = api
        .client
        .put(format!("{}{path}", api.base))
        .bearer_auth(RO_TOKEN)
        .header("If-Match", &initial)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(readonly.status(), StatusCode::FORBIDDEN);
    let unnamed = json!({ "transport": "dot", "forwarders": [{ "address": "192.0.2.1" }] });
    let invalid = api
        .call(Method::PUT, &path, Some(unnamed), Some(&initial))
        .await;
    assert_error(
        &invalid,
        StatusCode::BAD_REQUEST,
        "invalid_forwarder",
        Some("forwarders.0.server_name"),
    );
    let root = format!("{FORWARD_ZONES}/.");
    let root = api
        .call(Method::PUT, &root, Some(body.clone()), Some(&initial))
        .await;
    assert!(root.status.is_client_error(), "{}", root.text);
    assert_eq!(resolved(dns, &host), Some(1));

    // The stored entry overrides the file's at once, cached answer included.
    let stored = api
        .call(Method::PUT, &path, Some(body.clone()), Some(&initial))
        .await;
    assert_eq!(stored.status, StatusCode::OK, "{}", stored.text);
    let overriding = entry(&stored).unwrap();
    assert_eq!(overriding["source"], "database");
    assert_eq!(overriding["overrides_config_file"], true);
    assert_eq!(stored.body["revision"], stored.body["applied_revision"]);
    assert_eq!(resolved(dns, &host), Some(2));
    let revision = stored.etag.clone().unwrap();
    assert_ne!(revision, initial);

    // The same write again changes nothing; a stale one is refused.
    let same = api
        .call(Method::PUT, &path, Some(body), Some(&revision))
        .await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.text);
    assert_eq!(same.etag.as_deref(), Some(&*revision));
    let stale = api
        .call(
            Method::PUT,
            &path,
            Some(plain_zone(&second)),
            Some(&initial),
        )
        .await;
    assert_error(
        &stale,
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed",
        None,
    );
    let updated = api
        .call(
            Method::PUT,
            &path,
            Some(plain_zone(&second)),
            Some(&revision),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);
    assert_eq!(resolved(dns, &host), Some(3));
    let revision = updated.etag.unwrap();

    // Another server on the database follows, and one that starts now
    // answers its first query from the stored entry.
    let deadline = Instant::now() + Duration::from_secs(30);
    while resolved(other_dns, &host) != Some(3) {
        assert!(Instant::now() < deadline, "the other server did not follow");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    drop(other);
    let (started, started_dns) = start_server("both", true, &extra).await;
    assert_eq!(resolved(started_dns, &host), Some(3));
    drop(started);

    // A delete needs the exact name, and puts the file's entry back.
    let unconfirmed = api.call(Method::DELETE, &path, None, Some(&revision)).await;
    assert_error(
        &unconfirmed,
        StatusCode::PRECONDITION_REQUIRED,
        "confirmation_required",
        Some("confirm"),
    );
    let deleted = api
        .call(Method::DELETE, &delete, None, Some(&revision))
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.text);
    assert_eq!(entry(&deleted).unwrap(), from_file);
    assert_eq!(resolved(dns, &host), Some(1));
    let gone = format!("{FORWARD_ZONES}/other-{zone}?confirm=other-{zone}");
    let gone = api
        .call(Method::DELETE, &gone, None, deleted.etag.as_deref())
        .await;
    assert_error(&gone, StatusCode::NOT_FOUND, "forward_zone_not_found", None);

    // Exactly the three changes are audited, each with both values.
    let events: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, detail FROM audit_events WHERE resource_type = 'forward_zone' AND resource_name = $1 ORDER BY id",
    )
    .bind(format!("{zone}."))
    .fetch_all(&pool)
    .await
    .unwrap();
    let address = |value: &Value| {
        value["forwarders"][0]["address"]
            .as_str()
            .map(str::to_owned)
    };
    let events: Vec<_> = events
        .iter()
        .map(|(action, detail)| {
            (
                action.as_str(),
                address(&detail["before"]),
                address(&detail["after"]),
            )
        })
        .collect();
    assert_eq!(
        events,
        [
            ("forward_zone.create", None, Some(first.clone())),
            ("forward_zone.update", Some(first), Some(second.clone())),
            ("forward_zone.delete", Some(second), None),
        ]
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn mgmt018_a_server_without_a_resolver_lists_forward_zones_but_stores_none() {
    let api = start().await;
    let listed = api.call(Method::GET, FORWARD_ZONES, None, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_eq!(listed.body["resolver_enabled"], false);
    let refused = api
        .call(
            Method::PUT,
            &format!("{FORWARD_ZONES}/corp.example"),
            Some(plain_zone("192.0.2.1")),
            listed.etag.as_deref(),
        )
        .await;
    assert_error(&refused, StatusCode::CONFLICT, "resolver_disabled", None);
}

/// Signs in through the real identity provider (Dex) that tests/api/run.sh
/// starts. Its test connector signs in "Kilgore Trout", who is in the group
/// "authors", without asking.
struct SignIn {
    state: String,
    nonce: String,
    verifier: String,
    code: String,
}

impl Api {
    async fn as_caller(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Reply {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if !token.is_empty() {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let request_id = request_id_header(&response);
        let text = response.text().await.unwrap();
        Reply {
            status,
            etag: headers
                .get("etag")
                .map(|value| value.to_str().unwrap().to_string()),
            request_id,
            headers,
            body: serde_json::from_str(&text).unwrap_or(Value::Null),
            text,
        }
    }

    async fn visit_provider(&self) -> SignIn {
        use base64::Engine;
        use sha2::Digest;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let random = |label: &str| b64.encode(sha2::Sha256::digest(unique(label)));
        let (state, nonce, verifier) = (random("state"), random("nonce"), random("verifier"));
        let started = self
            .as_caller(
                "",
                Method::POST,
                "/api/v1/auth/oidc/start",
                Some(json!({
                    "state": state, "nonce": nonce,
                    "code_challenge": b64.encode(sha2::Sha256::digest(&verifier)),
                })),
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{}", started.text);
        // Follow the provider's redirects as a browser would, up to the
        // address of the web UI.
        let browser = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        let mut url =
            reqwest::Url::parse(started.body["authorization_url"].as_str().unwrap()).unwrap();
        for _ in 0..10 {
            if url
                .as_str()
                .starts_with("https://dns.example.com/login/callback?")
            {
                let query: std::collections::HashMap<_, _> =
                    url.query_pairs().into_owned().collect();
                assert_eq!(query["state"], state);
                return SignIn {
                    state,
                    nonce,
                    verifier,
                    code: query["code"].clone(),
                };
            }
            let response = browser.get(url.clone()).send().await.unwrap();
            let status = response.status();
            let location = response.headers().get("location").cloned();
            let Some(location) = location else {
                panic!(
                    "the provider answered {status}: {}",
                    response.text().await.unwrap()
                );
            };
            url = url.join(location.to_str().unwrap()).unwrap();
        }
        panic!("the provider never sent the browser back");
    }

    async fn complete(&self, sign_in: &SignIn) -> Reply {
        self.as_caller(
            "",
            Method::POST,
            "/api/v1/auth/oidc/complete",
            Some(json!({
                "code": sign_in.code, "code_verifier": sign_in.verifier, "nonce": sign_in.nonce,
            })),
        )
        .await
    }

    async fn sign_in(&self) -> String {
        let sign_in = self.visit_provider().await;
        let done = self.complete(&sign_in).await;
        assert_eq!(done.status, StatusCode::CREATED, "{}", done.text);
        done.body["token"].as_str().unwrap().to_string()
    }
}

/// A server that trusts the test provider, with these roles.
async fn start_with_oidc(roles: &str) -> Api {
    let oidc = format!(
        r#"
[api.oidc]
issuer = "{}"
client_id = "rdns"
client_secret_env = "RDNS_TEST_OIDC_SECRET"
redirect_uri = "https://dns.example.com/login/callback"
display_name = "Test ID"
scopes = ["email", "groups"]
username_claim = "email"
{roles}
"#,
        required_env("RDNS_TEST_OIDC_ISSUER")
    );
    start_server("authoritative", false, &oidc).await.0
}

const SESSION: &str = "/api/v1/auth/session";
const SESSIONS: &str = "/api/v1/auth/sessions";
const PERSON: &str = "oidc:kilgore@kilgore.trout";

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn sec015_a_person_signs_in_with_a_role_per_zone_and_every_other_zone_is_closed() {
    let name = unique("oidc");
    let (own, read, closed) = (
        format!("own-{name}.example"),
        format!("read-{name}.example"),
        format!("closed-{name}.example"),
    );
    let api = start_with_oidc(&format!(
        r#"
[[api.oidc.roles]]
group = "authors"
role = "admin"
zones = ["{own}"]

[[api.oidc.roles]]
group = "authors"
role = "readonly"
zones = ["{read}", "{own}"]

[[api.oidc.roles]]
group = "somebody-else"
role = "admin"
"#
    ))
    .await;
    for zone in [&own, &read, &closed] {
        api.create_zone(&format!("{zone}.")).await;
    }
    let methods = api
        .as_caller("", Method::GET, "/api/v1/auth/methods", None)
        .await;
    assert_eq!(methods.body, json!({"oidc": {"display_name": "Test ID"}}));

    let sign_in = api.visit_provider().await;
    assert_ne!(sign_in.state, sign_in.nonce);
    let done = api.complete(&sign_in).await;
    assert_eq!(done.status, StatusCode::CREATED, "{}", done.text);
    assert_eq!(done.headers["cache-control"], "no-store");
    let token = done.body["token"].as_str().unwrap().to_string();
    // The code works once.
    assert_error(
        &api.complete(&sign_in).await,
        StatusCode::BAD_REQUEST,
        "sign_in_failed",
        None,
    );

    let me = api.as_caller(&token, Method::GET, SESSION, None).await;
    assert_eq!(me.body, done.body["session"]);
    assert_eq!(me.body["principal"], PERSON);
    assert_eq!(me.body["kind"], "oidc");
    assert_eq!(me.body["role"], Value::Null);
    assert_eq!(
        me.body["zones"],
        json!([
            {"zone": format!("{own}."), "role": "admin"},
            {"zone": format!("{read}."), "role": "readonly"},
        ])
    );

    // The list shows only the zones of the person, across pages too.
    let mut seen = Vec::new();
    let mut path = "/api/v1/zones?limit=1".to_string();
    loop {
        let page = api.as_caller(&token, Method::GET, &path, None).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        for item in page.body["items"].as_array().unwrap() {
            seen.push(item["name"].as_str().unwrap().to_string());
        }
        match page.body["next_cursor"].as_str() {
            Some(cursor) => path = format!("/api/v1/zones?limit=1&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(seen, [format!("{own}."), format!("{read}.")]);

    let record = |zone: &str| {
        Some(json!({"name": format!("www.{zone}."), "rtype": "A", "ttl": 60, "rdata": "192.0.2.1"}))
    };
    let records = |zone: &str| format!("/api/v1/zones/{zone}/records");
    let etag = api.zone(&own).await.etag.unwrap();
    let written = api
        .client
        .post(format!("{}{}", api.base, records(&own)))
        .bearer_auth(&token)
        .header("If-Match", etag)
        .json(&record(&own))
        .send()
        .await
        .unwrap();
    assert_eq!(written.status(), StatusCode::CREATED);
    let readable = api
        .as_caller(&token, Method::GET, &records(&read), None)
        .await;
    assert_eq!(readable.status, StatusCode::OK, "{}", readable.text);

    // Everything else is refused, and a zone that exists looks like one that
    // does not.
    for (method, path, body) in [
        (Method::POST, records(&read), record(&read)),
        (
            Method::DELETE,
            format!("/api/v1/zones/{read}?confirm={read}"),
            None,
        ),
        (Method::GET, records(&closed), None),
        (Method::GET, records("missing.example"), None),
        (Method::GET, format!("/api/v1/zones/www.{own}"), None),
        (
            Method::POST,
            "/api/v1/zones".into(),
            Some(json!({"name": "new.example."})),
        ),
        (Method::GET, "/api/v1/audit".into(), None),
        (Method::GET, "/api/v1/settings".into(), None),
        (Method::GET, "/api/v1/forward-zones".into(), None),
        (Method::GET, "/api/v1/stats".into(), None),
        (Method::GET, "/api/v1/jobs".into(), None),
        (Method::POST, "/api/v1/imports".into(), Some(json!({}))),
        (Method::POST, "/api/v1/cache/flush".into(), Some(json!({}))),
        (Method::GET, SESSIONS.into(), None),
        (Method::DELETE, format!("{SESSIONS}/1?confirm=1"), None),
        (Method::GET, "/api/v1/no-such-route".into(), None),
    ] {
        let refused = api.as_caller(&token, method.clone(), &path, body).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{method} {path}: {}",
            refused.text
        );
        assert_eq!(refused.body["code"], "forbidden");
    }

    // The audit log names the person; the digest and the token stay out.
    let audit = api
        .call(
            Method::GET,
            &format!("/api/v1/audit?actor={PERSON}&limit=100"),
            None,
            None,
        )
        .await;
    let actions: Vec<&str> = audit.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["action"].as_str().unwrap())
        .collect();
    for action in ["session.create", "record.create", "auth.denied"] {
        assert!(actions.contains(&action), "{action} missing: {actions:?}");
    }
    assert!(!audit.text.contains(&token));

    // Signing out ends the session at once.
    let out = api.as_caller(&token, Method::DELETE, SESSION, None).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT, "{}", out.text);
    let after = api.as_caller(&token, Method::GET, SESSION, None).await;
    assert_error(&after, StatusCode::UNAUTHORIZED, "unauthorized", None);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn sec015_sessions_are_listed_revoked_expire_and_follow_the_configuration() {
    let admin = "\n[[api.oidc.roles]]\ngroup = \"authors\"\nrole = \"admin\"\n";
    let api = start_with_oidc(admin).await;
    let (first, second) = (api.sign_in().await, api.sign_in().await);
    assert_ne!(first, second);
    let id = |reply: &Reply| reply.body["session_id"].as_i64().unwrap();
    let first_id = id(&api.as_caller(&first, Method::GET, SESSION, None).await);
    let second_id = id(&api.as_caller(&second, Method::GET, SESSION, None).await);

    // A person with the admin role on the server may do what a token may.
    let list = api.as_caller(&first, Method::GET, SESSIONS, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text);
    let current: Vec<(i64, bool)> = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["id"].as_i64().unwrap(),
                item["current"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(current[..2], [(second_id, false), (first_id, true)]);
    assert!(!list.text.contains("rdns_session_"));

    let path = format!("{SESSIONS}/{second_id}");
    assert_error(
        &api.call(Method::DELETE, &path, None, None).await,
        StatusCode::PRECONDITION_REQUIRED,
        "confirmation_required",
        Some("confirm"),
    );
    assert_error(
        &api.call(
            Method::DELETE,
            &format!("{path}?confirm={first_id}"),
            None,
            None,
        )
        .await,
        StatusCode::BAD_REQUEST,
        "confirmation_mismatch",
        Some("confirm"),
    );
    let read_only = api
        .as_caller(
            RO_TOKEN,
            Method::DELETE,
            &format!("{path}?confirm={second_id}"),
            None,
        )
        .await;
    assert_error(&read_only, StatusCode::FORBIDDEN, "forbidden", None);
    let confirmed = format!("{path}?confirm={second_id}");
    let revoked = api.call(Method::DELETE, &confirmed, None, None).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.text);
    assert_error(
        &api.call(Method::DELETE, &confirmed, None, None).await,
        StatusCode::NOT_FOUND,
        "session_not_found",
        None,
    );
    let refused = api.as_caller(&second, Method::GET, SESSION, None).await;
    assert_error(&refused, StatusCode::UNAUTHORIZED, "unauthorized", None);

    // A configured token is not a session, and says who it is.
    let me = api.as_caller(RO_TOKEN, Method::GET, SESSION, None).await;
    assert_eq!(
        me.body,
        json!({
            "principal": "auditor-ro", "kind": "token", "role": "readonly", "zones": [],
            "session_id": null, "expires_at_unix": null,
        })
    );
    let not_a_session = api.as_caller(RO_TOKEN, Method::DELETE, SESSION, None).await;
    assert_error(
        &not_a_session,
        StatusCode::NOT_FOUND,
        "session_not_found",
        None,
    );

    // The database holds no token, and an expired session is refused.
    let pool = migrate_pool().await;
    let stored: String = sqlx::query_scalar("SELECT string_agg(s::text, ' ') FROM api_sessions s")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!stored.contains(&first));

    // Another server on the database knows the session. When its
    // configuration gives the group no role, the session is worth nothing.
    let peer = start_with_oidc(admin).await;
    let there = peer.as_caller(&first, Method::GET, SESSION, None).await;
    assert_eq!(there.body["role"], "admin", "{}", there.text);
    let without_role =
        start_with_oidc("\n[[api.oidc.roles]]\ngroup = \"others\"\nrole = \"admin\"\n").await;
    let refused = without_role
        .as_caller(&first, Method::GET, SESSION, None)
        .await;
    assert_error(&refused, StatusCode::UNAUTHORIZED, "unauthorized", None);
    let sign_in = without_role.visit_provider().await;
    assert_error(
        &without_role.complete(&sign_in).await,
        StatusCode::FORBIDDEN,
        "sign_in_not_allowed",
        None,
    );
    let without_oidc = start().await;
    let refused = without_oidc
        .as_caller(&first, Method::GET, SESSION, None)
        .await;
    assert_error(&refused, StatusCode::UNAUTHORIZED, "unauthorized", None);

    sqlx::query("UPDATE api_sessions SET expires_at = NOW() WHERE id = $1")
        .bind(first_id)
        .execute(&pool)
        .await
        .unwrap();
    let expired = api.as_caller(&first, Method::GET, SESSION, None).await;
    assert_error(&expired, StatusCode::UNAUTHORIZED, "unauthorized", None);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn sec015_a_stolen_code_and_a_malformed_sign_in_are_refused() {
    let api =
        start_with_oidc("\n[[api.oidc.roles]]\ngroup = \"authors\"\nrole = \"admin\"\n").await;
    // A code is worth nothing without the PKCE verifier of its sign-in...
    let mut stolen = api.visit_provider().await;
    stolen.verifier = "A".repeat(43);
    assert_error(
        &api.complete(&stolen).await,
        StatusCode::BAD_REQUEST,
        "sign_in_failed",
        None,
    );
    // ...and the nonce ties the ID token to it.
    let mut other = api.visit_provider().await;
    other.nonce = "B".repeat(43);
    assert_error(
        &api.complete(&other).await,
        StatusCode::BAD_REQUEST,
        "sign_in_failed",
        None,
    );

    let start = "/api/v1/auth/oidc/start";
    let good = "a".repeat(43);
    for (field, value) in [
        ("state", "short"),
        ("nonce", "with space with space with space with"),
        ("code_challenge", "too-short"),
    ] {
        let mut body = json!({"state": good, "nonce": good, "code_challenge": good});
        body[field] = value.into();
        assert_error(
            &api.as_caller("", Method::POST, start, Some(body)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field_value",
            Some(field),
        );
    }
    let large = api
        .as_caller(
            "",
            Method::POST,
            start,
            Some(json!({"state": "a".repeat(17_000)})),
        )
        .await;
    assert_error(
        &large,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        None,
    );
    assert_eq!(large.body["params"]["max_bytes"], 16_384);
    let wrong_method = api.as_caller("", Method::GET, start, None).await;
    assert_error(
        &wrong_method,
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        None,
    );

    let without_oidc = start_server("authoritative", false, "").await.0;
    let methods = without_oidc
        .as_caller("", Method::GET, "/api/v1/auth/methods", None)
        .await;
    assert_eq!(methods.body, json!({"oidc": null}));
    let body = json!({"state": good, "nonce": good, "code_challenge": good});
    assert_error(
        &without_oidc
            .as_caller("", Method::POST, start, Some(body))
            .await,
        StatusCode::NOT_FOUND,
        "oidc_not_configured",
        None,
    );
}

/// A TCP proxy in front of PostgreSQL that holds its port for the whole
/// test: while `up` is false it closes every connection at once, as a
/// database host whose PostgreSQL is down does.
struct FlakyPostgres {
    port: u16,
    up: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl FlakyPostgres {
    async fn start(upstream: std::net::SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = up.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    continue;
                };
                if !flag.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                tokio::spawn(async move {
                    if let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
            }
        });
        Self { port, up }
    }

    fn url_for(&self, database_url: &str) -> String {
        let mut url = reqwest::Url::parse(database_url).unwrap();
        url.set_host(Some("127.0.0.1")).unwrap();
        url.set_port(Some(self.port)).unwrap();
        url.to_string()
    }

    fn come_back(&self) {
        self.up.store(true, Ordering::SeqCst);
    }
}

fn postgres_address(database_url: &str) -> std::net::SocketAddr {
    let url = reqwest::Url::parse(database_url).unwrap();
    let host = url.host_str().unwrap();
    let port = url.port().unwrap_or(5432);
    std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
        .unwrap()
        .next()
        .unwrap()
}

fn snapshot_extra(path: &std::path::Path) -> String {
    format!("snapshot_file = \"{}\"\n", path.display())
}

fn serving_snapshot(status: StatusCode, body: &Value) -> bool {
    status == StatusCode::SERVICE_UNAVAILABLE
        && body["zone_sync"]["catalog_source"] == "snapshot"
        && body["listeners"] == "ok"
}

async fn wait_for_file_containing(
    api: &Api,
    path: &std::path::Path,
    needle: &str,
    within: Duration,
) {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if std::fs::read_to_string(path).is_ok_and(|text| text.contains(needle)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let log = std::fs::read_to_string(api.dir.join("rdns.log")).unwrap_or_default();
    panic!(
        "{} does not contain {needle} after {within:?}; rdns log:\n{log}",
        path.display()
    );
}

/// The log of a server that must refuse to start, once it has exited.
async fn start_must_fail(api: &mut Api, within: Duration) -> String {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if let Some(status) = api.child.try_wait().unwrap() {
            assert!(!status.success(), "rdns exited 0");
            return std::fs::read_to_string(api.dir.join("rdns.log")).unwrap_or_default();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("rdns kept running");
}

/// Spawn rdns without waiting for it to be ready.
fn spawn_rdns(authoritative_extra: &str, database_url: &str) -> Api {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rdns-snap-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = format!(
        r#"[server]
mode = "authoritative"
user = "nobody"
group = "{group}"
pidfile = "{dir}/rdns.pid"

[listeners]
udp = []
tcp = []

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
{authoritative_extra}
[api]
enabled = true
address = "127.0.0.1:{port}"
token_env = "RDNS_TEST_API_TOKEN"

[control]
socket = "{dir}/c"

[metrics]
enabled = false

[logging]
level = "warn"
format = "text"

[security]
sandbox = false
"#,
        group = primary_group_of_nobody(),
        dir = dir.display(),
    );
    std::fs::write(dir.join("rdns.toml"), config).unwrap();
    let log = std::fs::File::create(dir.join("rdns.log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_rdns"))
        .arg("-c")
        .arg(dir.join("rdns.toml"))
        .env("RDNS_DATABASE_URL", database_url)
        .env("RDNS_TEST_API_TOKEN", TOKEN)
        .env("RDNS_LOCK_PATH", dir.join("rdns.lock"))
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    Api {
        child,
        dir,
        base: format!("http://127.0.0.1:{port}"),
        client: Client::new(),
    }
}

/// ARCH-009: with `snapshot_file` set, a server that cannot reach PostgreSQL
/// at startup serves the last catalog it loaded, reports it, refuses every
/// API request but the health check, and once PostgreSQL is back verifies
/// it, follows it again and accepts writes.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_server_that_cannot_reach_postgres_at_startup_serves_its_catalog_snapshot_until_postgres_is_back()
 {
    let snapshot_dir = std::env::temp_dir().join(unique("rdns-catalog"));
    std::fs::create_dir_all(&snapshot_dir).unwrap();
    let snapshot = snapshot_dir.join("catalog.snapshot.json");
    let extra = snapshot_extra(&snapshot);
    let zone = format!("{}.example.", unique("snap"));

    // A normal start writes the snapshot, and writes it again with a new zone.
    {
        let (api, dns_port) = start_server("authoritative", true, &extra).await;
        api.create_zone(&zone).await;
        // An active zone needs an active apex NS.
        api.add_record(
            &zone,
            json!({"name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600, "rdata": "ns1.example.net.", "active": true}),
        )
        .await;
        let etag = api.zone(&zone).await.etag;
        let activated = api
            .call(
                Method::PATCH,
                &format!("/api/v1/zones/{}", zone.trim_end_matches('.')),
                Some(json!({"active": true})),
                etag.as_deref(),
            )
            .await;
        assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
        api.add_record(
            &zone,
            json!({"name": format!("www.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.10", "active": true}),
        )
        .await;
        let deadline = Instant::now() + Duration::from_secs(10);
        while dns_answers(dns_port, &format!("www.{zone}"), 1).0.len() != 1 {
            assert!(
                Instant::now() < deadline,
                "the record is not served from PostgreSQL"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        wait_for_file_containing(
            &api,
            &snapshot,
            &format!("www.{zone}"),
            Duration::from_secs(45),
        )
        .await;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&snapshot).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the snapshot is readable by its owner only");
    }

    let postgres = FlakyPostgres::start(postgres_address(&database_url())).await;
    let unreachable = postgres.url_for(&database_url());
    let (api, dns_port) = start_server_with(
        "authoritative",
        true,
        &extra,
        &unreachable,
        serving_snapshot,
    )
    .await;

    // The zone answers from the snapshot.
    let (answers, rcode, _) = dns_answers(dns_port, &format!("www.{zone}"), 1);
    assert_eq!(rcode, 0);
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0].2, vec![192, 0, 2, 10]);

    // Health says where the catalog comes from; no other request is served.
    let health = api.call(Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(
        health.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        health.text
    );
    assert_eq!(health.body["database"], "unavailable", "{}", health.text);
    assert_eq!(health.body["zone_sync"]["catalog_source"], "snapshot");
    assert!(
        health.body["zone_sync"]["snapshot_confirmed_at_unix_ms"]
            .as_u64()
            .is_some(),
        "{}",
        health.text
    );
    let refused = api
        .call(
            Method::POST,
            &format!("/api/v1/zones/{}/records", zone.trim_end_matches('.')),
            Some(json!({"name": format!("new.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.11", "active": true})),
            None,
        )
        .await;
    assert_error(
        &refused,
        StatusCode::SERVICE_UNAVAILABLE,
        "database_unavailable",
        None,
    );
    let anonymous = api
        .client
        .get(format!("{}/api/v1/zones", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(
        anonymous.status(),
        StatusCode::UNAUTHORIZED,
        "the token is checked first"
    );

    // PostgreSQL comes back: the server verifies it and follows it again.
    postgres.come_back();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let health = api.call(Method::GET, "/api/v1/health", None, None).await;
        if health.status == StatusCode::OK {
            assert_eq!(health.body["zone_sync"]["catalog_source"], "database");
            break;
        }
        assert!(Instant::now() < deadline, "not recovered: {}", health.text);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    api.add_record(
        &zone,
        json!({"name": format!("new.{zone}"), "rtype": "A", "rclass": "IN", "ttl": 300, "rdata": "192.0.2.11", "active": true}),
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (answers, _, _) = dns_answers(dns_port, &format!("new.{zone}"), 1);
        if answers.len() == 1 {
            assert_eq!(answers[0].2, vec![192, 0, 2, 11]);
            break;
        }
        assert!(Instant::now() < deadline, "the new record is not served");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(api);
    let _ = std::fs::remove_dir_all(snapshot_dir);
}

/// ARCH-009: the snapshot is used only when PostgreSQL is unreachable, and
/// only if it is intact. A database that refuses the credentials, or a
/// changed snapshot, still stops the start.
#[tokio::test]
#[ignore = "needs PostgreSQL: run tests/api/run.sh"]
async fn a_refused_login_or_a_changed_snapshot_still_stops_the_start() {
    let snapshot_dir = std::env::temp_dir().join(unique("rdns-catalog"));
    std::fs::create_dir_all(&snapshot_dir).unwrap();
    let snapshot = snapshot_dir.join("catalog.snapshot.json");
    let extra = snapshot_extra(&snapshot);
    {
        let (api, _) = start_server("authoritative", false, &extra).await;
        wait_for_file_containing(
            &api,
            &snapshot,
            "secure-dns-manager.catalog-snapshot",
            Duration::from_secs(45),
        )
        .await;
    }

    let mut wrong_password = reqwest::Url::parse(&database_url()).unwrap();
    wrong_password
        .set_password(Some("not-the-password"))
        .unwrap();
    let mut api = spawn_rdns(&extra, wrong_password.as_str());
    let log = start_must_fail(&mut api, Duration::from_secs(30)).await;
    assert!(!log.contains("serving the catalog snapshot"), "{log}");

    let text = std::fs::read_to_string(&snapshot).unwrap();
    let changed = text.replacen("\"confirmed_at_unix_ms\":", "\"confirmed_at_unix_ms\":1", 1);
    assert_ne!(text, changed);
    std::fs::write(&snapshot, changed).unwrap();
    let postgres = FlakyPostgres::start(postgres_address(&database_url())).await;
    let mut api = spawn_rdns(&extra, &postgres.url_for(&database_url()));
    let log = start_must_fail(&mut api, Duration::from_secs(30)).await;
    assert!(log.contains("checksum does not match"), "{log}");
    drop(api);
    let _ = std::fs::remove_dir_all(snapshot_dir);
}
