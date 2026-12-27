use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::{Client, Method, StatusCode};
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Json,
    Human,
}

#[derive(Debug, Parser)]
#[command(
    name = "rdns-admin",
    version,
    about = "Manage rDNS authoritative zones through the management API"
)]
struct Cli {
    /// Base URL of the rDNS management API
    #[arg(long, global = true, default_value = "http://127.0.0.1:8080")]
    url: String,
    /// Seconds to wait for each API request before failing
    #[arg(long, global = true, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Output format: json (default, script-stable) or human (aligned tables/key-value)
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    /// Safe retries on transient network errors or HTTP 503/429 for read-only GET requests (0-5)
    #[arg(long, global = true, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=5))]
    retries: u32,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show effective server mode and listener/upstream transport support
    Capabilities,
    /// Check whether the management API can reach its database
    Health,
    /// Show global, per-zone (`--zone`), or raw runtime (`--runtime`) statistics
    Stats {
        /// Show per-zone inventory and authoritative query statistics
        #[arg(long)]
        zone: Option<String>,
        /// Show raw runtime cache/UDP snapshot (`/api/v1/runtime/stats`)
        #[arg(long)]
        runtime: bool,
    },
    /// Manage the server's recursive DNS cache
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Run controlled DNS diagnostics against the local server engine
    Diag {
        #[command(subcommand)]
        command: DiagCommand,
    },
    /// Query append-only management audit events
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Inspect and cancel asynchronous management jobs
    Jobs {
        #[command(subcommand)]
        command: JobCommand,
    },
    /// Read and update global server settings and secrets
    Settings {
        #[command(subcommand)]
        command: SettingsCommand,
    },
    /// List and manage the domains the resolver forwards to chosen servers
    ForwardZones {
        #[command(subcommand)]
        command: ForwardZoneCommand,
    },
    /// Show what the API token may do, and list or end sign-in sessions
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// List and manage authoritative zones
    Zones {
        #[command(subcommand)]
        command: ZoneCommand,
    },
    /// List and manage records within zones
    Records {
        #[command(subcommand)]
        command: RecordCommand,
    },
}

#[derive(Debug, Subcommand)]
enum CacheCommand {
    /// Flush the entire recursive cache or all entries for one DNS name
    Flush {
        /// Optional canonical DNS name to flush (omit to flush the entire cache)
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DiagCommand {
    /// Execute a bounded DNS diagnostic query against the local server engine
    Query {
        /// Domain name to query
        name: String,
        /// Record type mnemonic (defaults to A)
        #[arg(long = "type", default_value = "A")]
        rtype: String,
        /// Set the EDNS0 DNSSEC OK (DO) flag
        #[arg(long)]
        dnssec: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// List append-only management audit events in reverse chronological order
    List(AuditListArgs),
    /// Verify the cryptographic SHA-256 hash chain across all chained audit events
    Verify,
}

#[derive(Debug, Subcommand)]
enum JobCommand {
    /// List asynchronous management jobs
    List {
        /// Filter by job state (queued, running, succeeded, failed, cancellation_requested, cancelled)
        #[arg(long)]
        state: Option<String>,
        /// Maximum number of jobs to return (1 to 1000)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: Option<u32>,
    },
    /// Inspect one asynchronous job by ID
    Get { id: String },
    /// Request cancellation of a queued or running asynchronous job
    Cancel { id: String },
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    /// Show the effective server settings schema, values, sources, and secret metadata
    Get,
    /// Update a runtime-mutable setting or explicitly rotate/clear a mutable secret
    Set {
        /// Setting key (for example cache.max_ttl, security.rate_limit, jobs.retention_days, notifications.webhook_secret)
        key: String,
        /// New integer/boolean/string value for non-secret settings
        value: Option<String>,
        /// Rotate a secret setting by reading the new secret from this environment variable (never pass secrets as argv)
        #[arg(long, conflicts_with_all = ["value", "clear"])]
        rotate_env: Option<String>,
        /// Explicitly clear a mutable secret setting
        #[arg(long, conflicts_with_all = ["value", "rotate_env"])]
        clear: bool,
        /// Optional settings revision ETag from `settings get`
        #[arg(long)]
        if_match: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ForwardZoneCommand {
    /// List the forward zones from the configuration file and the database
    List,
    /// Create or replace a stored forward zone; it is in force at once
    Set {
        /// Domain name; queries for it and the names below it are forwarded
        name: String,
        /// Transport to the upstream servers
        #[arg(long, default_value = "plain", value_parser = ["plain", "dot", "doh", "doq"])]
        transport: String,
        /// Upstream server: IP or IP:port, then #NAME, the name in its TLS
        /// certificate, for dot, doh and doq. Repeat for more servers
        #[arg(long = "forwarder", value_name = "ADDRESS[#NAME]", required = true)]
        forwarders: Vec<String>,
        /// URL path of the DNS over HTTPS servers (the API default is /dns-query)
        #[arg(long)]
        path: Option<String>,
        /// Do not validate the answers; for an unsigned private zone
        #[arg(long)]
        no_dnssec: bool,
        /// ETag from `forward-zones list` (default: the current one)
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Delete a stored forward zone
    Delete {
        name: String,
        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
        /// ETag from `forward-zones list` (default: the current one)
        #[arg(long)]
        if_match: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Show who the API token is and its role, on the server or on zones
    Whoami,
    /// List the open sessions of people signed in through the identity provider
    Sessions,
    /// End a session; the person must sign in again
    Revoke {
        /// Session ID from `auth sessions`
        id: u64,
        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
struct AuditListArgs {
    /// Items per page, 1 to 1000 (the API default is 100)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    limit: Option<u32>,
    /// Continue from the next_cursor of a previous page (positive event ID)
    #[arg(long, conflicts_with = "all")]
    cursor: Option<String>,
    /// Follow next_cursor and print every page as one list
    #[arg(long)]
    all: bool,
    /// Filter by canonical zone name
    #[arg(long)]
    zone: Option<String>,
    /// Filter by authenticated actor principal ID
    #[arg(long)]
    actor: Option<String>,
    /// Filter by audit action (for example zone.create, record.update)
    #[arg(long)]
    action: Option<String>,
}

impl AuditListArgs {
    fn params(&self) -> Vec<(&'static str, String)> {
        let mut params = Vec::new();
        if let Some(limit) = self.limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(zone) = &self.zone {
            params.push(("zone", zone.clone()));
        }
        if let Some(actor) = &self.actor {
            params.push(("actor", actor.clone()));
        }
        if let Some(action) = &self.action {
            params.push(("action", action.clone()));
        }
        params
    }
}

#[derive(Debug, Subcommand)]
enum ZoneCommand {
    /// List zones, one page at a time (or every page with --all)
    List {
        #[command(flatten)]
        list: ListArgs,
        /// Order: name (default) or active (inactive first); a leading -
        /// reverses it
        #[arg(long, value_enum, allow_hyphen_values = true)]
        sort: Option<ZoneSortArg>,
    },
    /// Show a zone and its SOA settings
    Get { name: String },
    /// Export a zone as a versioned JSON snapshot
    Export { name: String },
    /// Show online DNSSEC signing status, public keys, and exported DS records
    Dnssec { name: String },
    /// Run an audited online DNSSEC action (resign, prepublish_zsk, activate_zsk, purge_retired, start_ksk_rollover, ds_published, finish_ksk_rollover, start_algorithm_rollover, advance_algorithm_rollover, cancel_algorithm_rollover)
    DnssecAction {
        name: String,
        #[arg(long)]
        action: String,
        /// For finish_ksk_rollover: the KSK that stays
        #[arg(long)]
        keep_key_tag: Option<u16>,
        /// For start_algorithm_rollover: ed25519, ecdsa-p256-sha256 or
        /// rsa-sha256 (default: the configured algorithm)
        #[arg(long)]
        algorithm: Option<String>,
        /// Do not wait for caches to expire, for a compromised key: resolvers
        /// that validate can fail for the zone
        #[arg(long)]
        force: bool,
    },
    /// Show zone transfer ACLs, NOTIFY targets, DDNS allow_update ACLs, TSIG key names, and IXFR journal status
    Transfers { name: String },
    /// Trigger immediate outbound RFC 1996 NOTIFY to configured secondary targets
    Notify { name: String },
    /// List configured secondary (slave) authoritative zones and live sync status
    SecondaryList,
    /// Trigger immediate inbound AXFR/IXFR refresh wakeup for a configured secondary zone
    SecondaryRefresh { name: String },
    /// Preview and apply a reviewed canonical JSON zone import
    Import {
        #[command(subcommand)]
        command: ImportCommand,
    },
    /// Create an authoritative zone
    Create(ZoneCreate),
    /// Update a zone's SOA settings or activation state
    Update(ZoneUpdate),
    /// Delete a zone and all of its records
    Delete {
        name: String,
        #[arg(long)]
        yes: bool,
        /// Pin to this ETag; when omitted, the zone's current ETag is read
        #[arg(long)]
        if_match: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ImportCommand {
    /// Convert a BIND zone file to the JSON import document and print it
    Convert {
        file: PathBuf,
        /// The zone's name, such as example.com
        #[arg(long)]
        zone: String,
    },
    /// Validate an export document and print its deterministic diff
    Validate {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = ImportModeArg::Create)]
        mode: ImportModeArg,
    },
    /// Apply a previously reviewed plan hash and single-use preview identifier
    Apply {
        file: PathBuf,
        #[arg(long, value_enum)]
        mode: ImportModeArg,
        #[arg(long)]
        plan_hash: String,
        /// Server-issued single-use preview_id returned by zones import validate
        #[arg(long)]
        preview_id: String,
        /// Required for --mode replace; use base_etag from the preview
        #[arg(long)]
        if_match: Option<String>,
        /// Enqueue the import as an asynchronous background job (returns HTTP 202 and job ID)
        #[arg(long = "async")]
        async_mode: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ImportModeArg {
    Create,
    Replace,
}

impl ImportModeArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Replace => "replace",
        }
    }
}

#[derive(Debug, Args)]
struct ZoneCreate {
    name: String,
    #[arg(long)]
    mname: String,
    #[arg(long)]
    rname: String,
    #[arg(long, default_value_t = 1)]
    serial: i64,
    #[arg(long, default_value_t = 3600)]
    refresh: i64,
    #[arg(long, default_value_t = 900)]
    retry: i64,
    #[arg(long, default_value_t = 604800)]
    expire: i64,
    #[arg(long, default_value_t = 300)]
    minimum: i64,
    #[arg(long, default_value_t = 3600)]
    ttl: i32,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Items per page, 1 to 1000 (the API default is 100)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    limit: Option<u32>,
    /// Continue from the next_cursor of a previous page
    #[arg(long, conflicts_with = "all")]
    cursor: Option<String>,
    /// Follow next_cursor and print every page as one list
    #[arg(long)]
    all: bool,
    /// Case-insensitive substring filter (zones: name; records: name, type,
    /// class or RDATA)
    #[arg(long)]
    q: Option<String>,
    /// Only active (true) or inactive (false) items
    #[arg(long, value_parser = clap::value_parser!(bool))]
    active: Option<bool>,
}

/// The API's zone `sort` values (docs/api.md, Pagination).
#[derive(Clone, Copy, Debug, ValueEnum)]
enum ZoneSortArg {
    #[value(name = "name")]
    Name,
    #[value(name = "-name")]
    NameDesc,
    #[value(name = "active")]
    Active,
    #[value(name = "-active")]
    ActiveDesc,
}

/// The API's record `sort` values (docs/api.md, Pagination).
#[derive(Clone, Copy, Debug, ValueEnum)]
enum RecordSortArg {
    #[value(name = "name")]
    Name,
    #[value(name = "-name")]
    NameDesc,
    #[value(name = "type")]
    Type,
    #[value(name = "-type")]
    TypeDesc,
    #[value(name = "ttl")]
    Ttl,
    #[value(name = "-ttl")]
    TtlDesc,
    #[value(name = "active")]
    Active,
    #[value(name = "-active")]
    ActiveDesc,
}

/// The `sort` query parameter: the value exactly as the API spells it.
fn sort_param(value: &impl ValueEnum) -> (&'static str, String) {
    let name = value
        .to_possible_value()
        .expect("every sort value has a name")
        .get_name()
        .to_string();
    ("sort", name)
}

impl ListArgs {
    fn params(&self) -> Vec<(&'static str, String)> {
        let mut params = Vec::new();
        if let Some(limit) = self.limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(q) = &self.q {
            params.push(("q", q.clone()));
        }
        if let Some(active) = self.active {
            params.push(("active", active.to_string()));
        }
        params
    }
}

#[derive(Debug, Args)]
struct ZoneUpdate {
    name: String,
    #[arg(long)]
    mname: Option<String>,
    #[arg(long)]
    rname: Option<String>,
    #[arg(long)]
    serial: Option<i64>,
    #[arg(long)]
    refresh: Option<i64>,
    #[arg(long)]
    retry: Option<i64>,
    #[arg(long)]
    expire: Option<i64>,
    #[arg(long)]
    minimum: Option<i64>,
    #[arg(long)]
    ttl: Option<i32>,
    /// Set active to true or false
    #[arg(long, value_parser = clap::value_parser!(bool))]
    active: Option<bool>,
}

#[derive(Debug, Subcommand)]
enum RecordCommand {
    /// List a zone's records, one page at a time (or every page with --all)
    List {
        zone: String,
        #[command(flatten)]
        list: ListArgs,
        /// Only records of this type mnemonic, such as A or TXT
        #[arg(long = "type")]
        rtype: Option<String>,
        /// Only records of this class mnemonic, such as IN
        #[arg(long = "class")]
        rclass: Option<String>,
        /// Order: name (default), type, ttl or active (inactive first),
        /// each followed by the remaining keys and the record id; a leading
        /// - reverses it
        #[arg(long, value_enum, allow_hyphen_values = true)]
        sort: Option<RecordSortArg>,
    },
    /// Show one record by ID
    Get { zone: String, id: i64 },
    /// Create a record
    Create(RecordCreate),
    /// Update a record by ID
    Update(RecordUpdate),
    /// Delete a record by ID
    Delete {
        zone: String,
        id: i64,
        #[arg(long)]
        yes: bool,
        /// Pin to this ETag; when omitted, the target is read first to pin its current ETag
        #[arg(long)]
        if_match: Option<String>,
    },
}

#[derive(Debug, Args)]
struct RecordCreate {
    zone: String,
    #[arg(long)]
    name: String,
    #[arg(long = "type")]
    rtype: String,
    #[arg(long, default_value = "IN")]
    rclass: String,
    #[arg(long, default_value_t = 3600)]
    ttl: i32,
    #[arg(long)]
    rdata: String,
    /// Create the record active or inactive (defaults to true)
    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        value_parser = clap::value_parser!(bool)
    )]
    active: bool,
}

#[derive(Debug, Args)]
struct RecordUpdate {
    zone: String,
    id: i64,
    #[arg(long)]
    name: Option<String>,
    #[arg(long = "type")]
    rtype: Option<String>,
    #[arg(long)]
    rclass: Option<String>,
    #[arg(long)]
    ttl: Option<i32>,
    #[arg(long)]
    rdata: Option<String>,
    /// Set active to true or false
    #[arg(long, value_parser = clap::value_parser!(bool))]
    active: Option<bool>,
}

/// Stable CLI exit codes (CLI-001).
const EXIT_GENERAL: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_AUTH: i32 = 3;
const EXIT_CONFLICT: i32 = 4;
const EXIT_NOT_FOUND: i32 = 5;
const EXIT_NETWORK: i32 = 6;

#[derive(Debug)]
struct CliError {
    exit_code: i32,
    message: String,
}

impl CliError {
    fn usage(message: impl Into<String>) -> anyhow::Error {
        Self {
            exit_code: EXIT_USAGE,
            message: message.into(),
        }
        .into()
    }

    fn network(message: impl Into<String>) -> anyhow::Error {
        Self {
            exit_code: EXIT_NETWORK,
            message: message.into(),
        }
        .into()
    }

    fn http(status: StatusCode, message: impl Into<String>) -> anyhow::Error {
        Self {
            exit_code: exit_code_for_status(status),
            message: message.into(),
        }
        .into()
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

fn exit_code_for_status(status: StatusCode) -> i32 {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => EXIT_AUTH,
        StatusCode::NOT_FOUND => EXIT_NOT_FOUND,
        StatusCode::CONFLICT
        | StatusCode::PRECONDITION_FAILED
        | StatusCode::PRECONDITION_REQUIRED => EXIT_CONFLICT,
        StatusCode::TOO_MANY_REQUESTS
        | StatusCode::BAD_GATEWAY
        | StatusCode::SERVICE_UNAVAILABLE
        | StatusCode::GATEWAY_TIMEOUT => EXIT_NETWORK,
        _ => EXIT_GENERAL,
    }
}

fn exit_code_for_error(error: &anyhow::Error) -> i32 {
    if let Some(cli_error) = error.downcast_ref::<CliError>() {
        return cli_error.exit_code;
    }
    if let Some(list_error) = error.downcast_ref::<ListError>() {
        return exit_code_for_status(list_error.status);
    }
    if error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(|err| err.is_timeout() || err.is_connect() || err.is_request())
    {
        return EXIT_NETWORK;
    }
    EXIT_GENERAL
}

fn parse_retry_after_delay(headers: &reqwest::header::HeaderMap) -> Option<std::time::Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(std::time::Duration::from_secs(secs.min(5)))
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

/// Safe retry helper (CLI-001): retries ONLY read-only GET/HEAD requests on
/// transient transport errors or 429/502/503/504 responses. Mutating methods
/// (POST/PUT/PATCH/DELETE) are NEVER retried automatically.
async fn send_with_safe_retries(
    method: &Method,
    retries: u32,
    mut build: impl FnMut() -> reqwest::RequestBuilder,
) -> anyhow::Result<reqwest::Response> {
    let max_attempts = if matches!(*method, Method::GET | Method::HEAD) {
        retries.saturating_add(1)
    } else {
        1
    };
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match build().send().await {
            Ok(response) => {
                if attempt < max_attempts && is_retryable_status(response.status()) {
                    let delay = parse_retry_after_delay(response.headers()).unwrap_or_else(|| {
                        std::time::Duration::from_millis(100 * (1u64 << (attempt - 1).min(4)))
                    });
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Ok(response);
            }
            Err(error) => {
                if attempt < max_attempts && (error.is_timeout() || error.is_connect()) {
                    let delay =
                        std::time::Duration::from_millis(100 * (1u64 << (attempt - 1).min(4)));
                    tokio::time::sleep(delay).await;
                    continue;
                }
                if error.is_timeout() || error.is_connect() {
                    return Err(CliError::network(error.to_string()));
                }
                return Err(error.into());
            }
        }
    }
}

/// Escapes C0, DEL, C1 control characters, and Unicode bidi overrides so
/// untrusted server/DNS strings cannot inject ANSI/OSC escape sequences or
/// forge rows in `--format human` terminal output (F-03).
fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        let is_bidi = matches!(
            code,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
        );
        if ch.is_control() || is_bidi {
            match ch {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\x1b' => out.push_str("\\x1b"),
                _ => {
                    use std::fmt::Write;
                    let _ = write!(&mut out, "\\u{{{code:04x}}}");
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn scalar_cell(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "-".to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => sanitize_terminal_text(s),
        Some(other) => sanitize_terminal_text(&other.to_string()),
    }
}

fn format_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        if i + 1 == headers.len() {
            out.push_str(h);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "{h:<width$}", width = widths[i]);
        }
    }
    out.push('\n');
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            if i + 1 == row.len() {
                out.push_str(cell);
            } else {
                use std::fmt::Write;
                let _ = write!(&mut out, "{cell:<width$}", width = widths[i]);
            }
        }
        out.push('\n');
    }
    out
}

/// RFC 3339 in UTC (Howard Hinnant's civil-from-days algorithm).
fn utc_time(unix: i64) -> String {
    let (days, secs) = (unix.div_euclid(86_400), unix.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        secs / 60 % 60,
        secs % 60
    )
}

fn format_human_value(value: &Value) -> String {
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        if items.is_empty() {
            return "No items.\n".to_string();
        }
        let first = &items[0];
        let mut out = if first.get("soa_serial").is_some() {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    vec![
                        scalar_cell(item.get("name")),
                        scalar_cell(item.get("active")),
                        scalar_cell(item.get("soa_serial")),
                        scalar_cell(item.get("revision")),
                    ]
                })
                .collect();
            format_table(&["NAME", "ACTIVE", "SERIAL", "REVISION"], &rows)
        } else if first.get("rtype").is_some() && first.get("rdata").is_some() {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    vec![
                        scalar_cell(item.get("id")),
                        scalar_cell(item.get("name")),
                        scalar_cell(item.get("rtype")),
                        scalar_cell(item.get("ttl")),
                        scalar_cell(item.get("active")),
                        scalar_cell(item.get("rdata")),
                    ]
                })
                .collect();
            format_table(&["ID", "NAME", "TYPE", "TTL", "ACTIVE", "RDATA"], &rows)
        } else if first.get("transport").is_some() && first.get("forwarders").is_some() {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    let forwarders: Vec<String> = item
                        .get("forwarders")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .map(|forwarder| {
                            let address = scalar_cell(forwarder.get("address"));
                            match forwarder.get("server_name").and_then(Value::as_str) {
                                Some(name) => format!("{address}#{}", sanitize_terminal_text(name)),
                                None => address,
                            }
                        })
                        .collect();
                    vec![
                        scalar_cell(item.get("name")),
                        scalar_cell(item.get("transport")),
                        forwarders.join(", "),
                        scalar_cell(item.get("dnssec")),
                        scalar_cell(item.get("source")),
                    ]
                })
                .collect();
            format_table(
                &["NAME", "TRANSPORT", "FORWARDERS", "DNSSEC", "SOURCE"],
                &rows,
            )
        } else if first.get("principal").is_some() && first.get("expires_at_unix").is_some() {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    let mut roles: Vec<String> = item
                        .get("role")
                        .and_then(Value::as_str)
                        .map(sanitize_terminal_text)
                        .into_iter()
                        .collect();
                    for zone in item
                        .get("zones")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        roles.push(format!(
                            "{}={}",
                            scalar_cell(zone.get("zone")),
                            scalar_cell(zone.get("role"))
                        ));
                    }
                    let time = |name: &str| {
                        item.get(name)
                            .and_then(Value::as_i64)
                            .map_or_else(String::new, utc_time)
                    };
                    vec![
                        scalar_cell(item.get("id")),
                        scalar_cell(item.get("principal")),
                        roles.join(", "),
                        time("created_at_unix"),
                        time("expires_at_unix"),
                    ]
                })
                .collect();
            format_table(&["ID", "PRINCIPAL", "ROLES", "CREATED", "EXPIRES"], &rows)
        } else if first.get("action").is_some() && first.get("actor").is_some() {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    vec![
                        scalar_cell(item.get("id")),
                        scalar_cell(item.get("occurred_at")),
                        scalar_cell(item.get("actor")),
                        scalar_cell(item.get("action")),
                        scalar_cell(item.get("resource_name")),
                        scalar_cell(item.get("outcome")),
                    ]
                })
                .collect();
            format_table(
                &["ID", "TIME", "ACTOR", "ACTION", "RESOURCE", "OUTCOME"],
                &rows,
            )
        } else if first.get("kind").is_some()
            && first.get("state").is_some()
            && first.get("progress_percent").is_some()
        {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    vec![
                        scalar_cell(item.get("id")),
                        scalar_cell(item.get("kind")),
                        scalar_cell(item.get("state")),
                        format!("{}%", scalar_cell(item.get("progress_percent"))),
                        scalar_cell(item.get("target_zone")),
                        scalar_cell(item.get("updated_at")),
                    ]
                })
                .collect();
            format_table(
                &["ID", "KIND", "STATE", "PROGRESS", "ZONE", "UPDATED"],
                &rows,
            )
        } else if first.get("effective_source").is_some() && first.get("mutability").is_some() {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    let is_secret = item
                        .get("is_secret")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let display_val = if is_secret {
                        if item
                            .get("configured")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                        {
                            "[CONFIGURED]".to_string()
                        } else {
                            "[UNSET]".to_string()
                        }
                    } else {
                        scalar_cell(item.get("effective_value"))
                    };
                    vec![
                        scalar_cell(item.get("key")),
                        display_val,
                        scalar_cell(item.get("effective_source")),
                        scalar_cell(item.get("mutability")),
                        scalar_cell(item.get("reload_behavior")),
                        scalar_cell(item.get("units")),
                    ]
                })
                .collect();
            format_table(
                &["KEY", "VALUE", "SOURCE", "MUTABILITY", "RELOAD", "UNITS"],
                &rows,
            )
        } else {
            let mut buf = String::new();
            for item in items {
                buf.push_str(&format!("{}\n", sanitize_terminal_text(&item.to_string())));
            }
            buf
        };
        if let Some(Value::String(cursor)) = value.get("next_cursor") {
            out.push_str(&format!(
                "next_cursor: {}\n",
                sanitize_terminal_text(cursor)
            ));
        }
        return out;
    }

    if let Some(map) = value.as_object() {
        let mut out = String::new();
        for (k, v) in map {
            let safe_k = sanitize_terminal_text(k);
            match v {
                Value::Object(inner) => {
                    out.push_str(&format!("{safe_k}:\n"));
                    for (ik, iv) in inner {
                        out.push_str(&format!(
                            "  {}: {}\n",
                            sanitize_terminal_text(ik),
                            scalar_cell(Some(iv))
                        ));
                    }
                }
                Value::Array(arr) => {
                    out.push_str(&format!("{safe_k}: ({} items)\n", arr.len()));
                }
                _ => {
                    out.push_str(&format!("{safe_k}: {}\n", scalar_cell(Some(v))));
                }
            }
        }
        return out;
    }

    format!("{}\n", scalar_cell(Some(value)))
}

fn write_output(format: OutputFormat, value: &Value) -> anyhow::Result<()> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut lock, value)?;
            writeln!(lock)?;
        }
        OutputFormat::Human => {
            write!(lock, "{}", format_human_value(value))?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        let code = exit_code_for_error(&error);
        eprintln!("rdns-admin: {error}");
        std::process::exit(code);
    }
}

/// SEC-003, client side: the bearer token goes over HTTPS, or over plain
/// HTTP only to a loopback address unless `allow_plain_http`
/// (`RDNS_ALLOW_PLAIN_HTTP=1`) records that the network is trusted. Returns
/// whether the URL is plain HTTP. A refused URL fails before any connection.
fn check_api_url(base: &str, allow_plain_http: bool) -> anyhow::Result<bool> {
    let url = reqwest::Url::parse(base)
        .map_err(|_| anyhow::anyhow!("--url must be an http:// or https:// URL with a host"))?;
    let host = url.host_str().unwrap_or_default();
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>();
    match url.scheme() {
        _ if host.is_empty() => {
            anyhow::bail!("--url must be an http:// or https:// URL with a host")
        }
        "https" => Ok(false),
        "http" if host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback()) => Ok(true),
        "http" if allow_plain_http => Ok(true),
        "http" => anyhow::bail!(
            "refusing to send the API token over plain HTTP to {host}: use https://, a loopback \
             address, or set RDNS_ALLOW_PLAIN_HTTP=1 for a trusted network"
        ),
        _ => anyhow::bail!("--url must be an http:// or https:// URL with a host"),
    }
}

/// Build the API client for `base`, after `check_api_url` accepts it. Every
/// request is bounded by `timeout`, so an unresponsive API fails instead of
/// hanging the command. Redirects are not followed: reqwest keeps the token
/// on a redirect that changes only the scheme, and a 3xx answer is reported
/// like any other non-success status. A plain-HTTP URL is reached directly:
/// an HTTP proxy from the environment would receive the token in clear.
fn http_client(base: &str, timeout: std::time::Duration) -> anyhow::Result<Client> {
    let allow_plain_http = std::env::var("RDNS_ALLOW_PLAIN_HTTP").is_ok_and(|value| value == "1");
    let plain_http = check_api_url(base, allow_plain_http)?;
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("rdns-admin/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(timeout.min(std::time::Duration::from_secs(10)))
        .timeout(timeout);
    if plain_http {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let base = cli.url.trim_end_matches('/').to_string();
    let timeout = std::time::Duration::from_secs(cli.timeout);
    let output_format = cli.format;
    let retries = cli.retries;
    let token = std::env::var("RDNS_API_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());
    if token.is_none() {
        return Err(CliError::usage("set RDNS_API_TOKEN in the environment"));
    }
    let command = cli.command;
    if let Command::Zones {
        command: ZoneCommand::Import { command },
    } = command
    {
        return run_import_command(
            &base,
            token.as_deref().expect("token checked"),
            command,
            timeout,
            output_format,
        )
        .await;
    }
    // The sort is part of the listing's parameters, so --all sends it with
    // every cursor, as the API requires.
    let list = match &command {
        Command::Audit {
            command: AuditCommand::List(args),
        } => Some((
            "/api/v1/audit".to_string(),
            args.all,
            args.cursor.as_deref(),
            args.params(),
        )),
        Command::Zones {
            command: ZoneCommand::List { list, sort },
        } => {
            let mut params = list.params();
            params.extend(sort.as_ref().map(sort_param));
            Some((
                "/api/v1/zones".to_string(),
                list.all,
                list.cursor.as_deref(),
                params,
            ))
        }
        Command::Records {
            command:
                RecordCommand::List {
                    zone,
                    list,
                    rtype,
                    rclass,
                    sort,
                },
        } => {
            let mut params = list.params();
            params.extend(rtype.iter().map(|value| ("type", value.clone())));
            params.extend(rclass.iter().map(|value| ("class", value.clone())));
            params.extend(sort.as_ref().map(sort_param));
            Some((records_path(zone), list.all, list.cursor.as_deref(), params))
        }
        _ => None,
    };
    if let Some((path, all, cursor, params)) = list {
        let client = http_client(&base, timeout)?;
        let url = format!("{base}{path}");
        let token = token.as_deref().expect("token checked");
        let value = if all {
            list_all(&client, &url, token, &params, retries).await?
        } else {
            let mut params = params;
            params.extend(cursor.map(|value| ("cursor", value.to_string())));
            get_page(&client, &url, token, &params, retries).await?
        };
        write_output(output_format, &value)?;
        return Ok(());
    }
    let client = http_client(&base, timeout)?;
    let (method, path, body, explicit_if_match) = match command {
        Command::Capabilities => (Method::GET, "/api/v1/capabilities".to_string(), None, None),
        Command::Health => (Method::GET, "/api/v1/health".to_string(), None, None),
        Command::Stats { zone, runtime } => {
            let path = if let Some(zone_name) = zone {
                format!("{}/stats", zone_path(&zone_name))
            } else if runtime {
                "/api/v1/runtime/stats".to_string()
            } else {
                "/api/v1/stats".to_string()
            };
            (Method::GET, path, None, None)
        }
        Command::Cache { command } => match command {
            CacheCommand::Flush { name } => (
                Method::POST,
                "/api/v1/cache/flush".to_string(),
                Some(serde_json::json!({ "name": name })),
                None,
            ),
        },
        Command::Diag { command } => match command {
            DiagCommand::Query {
                name,
                rtype,
                dnssec,
            } => (
                Method::POST,
                "/api/v1/diagnostics/query".to_string(),
                Some(serde_json::json!({
                    "name": name,
                    "rtype": rtype,
                    "dnssec_ok": dnssec,
                })),
                None,
            ),
        },
        Command::Audit {
            command: AuditCommand::Verify,
        } => (Method::GET, "/api/v1/audit/verify".to_string(), None, None),
        Command::Audit {
            command: AuditCommand::List(_),
        } => {
            unreachable!("audit list is handled before generic request setup")
        }
        Command::Jobs { command } => match command {
            JobCommand::List { state, limit } => {
                let mut params = Vec::new();
                if let Some(state) = state {
                    let encoded = percent_encoding::utf8_percent_encode(
                        &state,
                        percent_encoding::NON_ALPHANUMERIC,
                    );
                    params.push(format!("state={encoded}"));
                }
                if let Some(limit) = limit {
                    params.push(format!("limit={limit}"));
                }
                let path = if params.is_empty() {
                    "/api/v1/jobs".to_string()
                } else {
                    format!("/api/v1/jobs?{}", params.join("&"))
                };
                (Method::GET, path, None, None)
            }
            JobCommand::Get { id } => (Method::GET, job_path(&id), None, None),
            JobCommand::Cancel { id } => (Method::DELETE, job_path(&id), None, None),
        },
        Command::Settings { command } => match command {
            SettingsCommand::Get => (Method::GET, "/api/v1/settings".to_string(), None, None),
            SettingsCommand::Set {
                key,
                value,
                rotate_env,
                clear,
                if_match,
            } => {
                let setting_value = if clear {
                    serde_json::json!({ "action": "clear" })
                } else if let Some(env_var) = rotate_env {
                    let secret = std::env::var(&env_var).map_err(|_| {
                        CliError::usage(format!(
                            "environment variable '{env_var}' is not set for --rotate-env"
                        ))
                    })?;
                    serde_json::json!({ "action": "rotate", "value": secret })
                } else if let Some(raw) = value {
                    parse_setting_cli_value(&raw)
                } else {
                    return Err(CliError::usage(
                        "provide a <value>, --rotate-env <ENV_VAR>, or --clear",
                    ));
                };
                let pinned = match if_match {
                    Some(etag) => Some(reqwest::header::HeaderValue::from_str(&etag)?),
                    None => None,
                };
                (
                    Method::PATCH,
                    "/api/v1/settings".to_string(),
                    Some(serde_json::json!({
                        "settings": {
                            key: setting_value
                        }
                    })),
                    pinned,
                )
            }
        },
        Command::ForwardZones { command } => match command {
            ForwardZoneCommand::List => {
                (Method::GET, "/api/v1/forward-zones".to_string(), None, None)
            }
            ForwardZoneCommand::Set {
                name,
                transport,
                forwarders,
                path,
                no_dnssec,
                if_match,
            } => {
                let body = forward_zone_body(&transport, &forwarders, path.as_deref(), !no_dnssec);
                let etag = forward_zones_etag(&client, &base, token.as_deref(), if_match).await?;
                (
                    Method::PUT,
                    forward_zone_path(&name),
                    Some(body),
                    Some(etag),
                )
            }
            ForwardZoneCommand::Delete {
                name,
                yes,
                if_match,
            } => {
                // Read before the prompt: a change made meanwhile is refused.
                let etag = forward_zones_etag(&client, &base, token.as_deref(), if_match).await?;
                confirm(yes, &format!("Delete forward zone '{name}'?"))?;
                let encoded_confirm = percent_encoding::utf8_percent_encode(
                    &name,
                    percent_encoding::NON_ALPHANUMERIC,
                );
                (
                    Method::DELETE,
                    format!("{}?confirm={encoded_confirm}", forward_zone_path(&name)),
                    None,
                    Some(etag),
                )
            }
        },
        Command::Auth { command } => match command {
            AuthCommand::Whoami => (Method::GET, "/api/v1/auth/session".to_string(), None, None),
            AuthCommand::Sessions => (Method::GET, "/api/v1/auth/sessions".to_string(), None, None),
            AuthCommand::Revoke { id, yes } => {
                confirm(yes, &format!("End session {id}?"))?;
                (Method::DELETE, revoke_session_path(id), None, None)
            }
        },
        Command::Zones { command } => match command {
            ZoneCommand::List { .. } => {
                unreachable!("lists are handled before generic request setup")
            }
            ZoneCommand::Get { name } => (Method::GET, zone_path(&name), None, None),
            ZoneCommand::Export { name } => (Method::GET, zone_export_path(&name), None, None),
            ZoneCommand::Dnssec { name } => (Method::GET, zone_dnssec_path(&name), None, None),
            ZoneCommand::DnssecAction {
                name,
                action,
                keep_key_tag,
                algorithm,
                force,
            } => {
                let mut body = serde_json::json!({ "action": action });
                if let Some(tag) = keep_key_tag {
                    body["keep_key_tag"] = serde_json::json!(tag);
                }
                if let Some(algorithm) = algorithm {
                    body["algorithm"] = serde_json::json!(algorithm);
                }
                if force {
                    body["force"] = serde_json::json!(true);
                }
                (
                    Method::POST,
                    zone_dnssec_actions_path(&name),
                    Some(body),
                    None,
                )
            }
            ZoneCommand::Transfers { name } => {
                (Method::GET, zone_transfers_path(&name), None, None)
            }
            ZoneCommand::Notify { name } => {
                (Method::POST, zone_transfers_notify_path(&name), None, None)
            }
            ZoneCommand::SecondaryList => {
                (Method::GET, "/api/v1/secondary-zones".into(), None, None)
            }
            ZoneCommand::SecondaryRefresh { name } => {
                (Method::POST, secondary_zone_refresh_path(&name), None, None)
            }
            ZoneCommand::Import { .. } => {
                unreachable!("import is handled before generic request setup")
            }
            ZoneCommand::Create(v) => (
                Method::POST,
                "/api/v1/zones".into(),
                Some(json(ZoneBody {
                    name: v.name,
                    soa_mname: v.mname,
                    soa_rname: v.rname,
                    soa_serial: v.serial,
                    soa_refresh: v.refresh,
                    soa_retry: v.retry,
                    soa_expire: v.expire,
                    soa_minimum: v.minimum,
                    soa_ttl: v.ttl,
                    active: false,
                })?),
                None,
            ),
            ZoneCommand::Update(v) => (
                Method::PATCH,
                zone_path(&v.name),
                Some(json(ZoneUpdateBody {
                    soa_mname: v.mname,
                    soa_rname: v.rname,
                    soa_serial: v.serial,
                    soa_refresh: v.refresh,
                    soa_retry: v.retry,
                    soa_expire: v.expire,
                    soa_minimum: v.minimum,
                    soa_ttl: v.ttl,
                    active: v.active,
                })?),
                None,
            ),
            ZoneCommand::Delete {
                name,
                yes,
                if_match,
            } => {
                let mut request = client.get(format!("{base}{}", zone_path(&name)));
                if let Some(token) = token.as_deref() {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await?;
                let status = response.status();
                let request_id = header_request_id(&response);
                let read_etag = response
                    .headers()
                    .get(reqwest::header::ETAG)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("API response did not include a zone ETag"))?;
                let pinned_etag = match if_match {
                    Some(etag) => reqwest::header::HeaderValue::from_str(&etag)?,
                    None => read_etag,
                };
                let bytes = response.bytes().await?;
                if !status.is_success() {
                    anyhow::bail!(
                        "could not read zone before delete: API returned HTTP {status}: {}",
                        api_error_text(&bytes, request_id.as_deref())
                    );
                }
                if !yes {
                    let zone_json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    let serial = zone_json.get("soa_serial").and_then(Value::as_i64);
                    let active = zone_json.get("active").and_then(Value::as_bool);
                    let prompt = match (serial, active) {
                        (Some(serial), Some(active)) => {
                            format!("Delete zone '{name}' (serial: {serial}, active: {active})?")
                        }
                        (Some(serial), None) => {
                            format!("Delete zone '{name}' (serial: {serial})?")
                        }
                        _ => format!("Delete zone '{name}'?"),
                    };
                    confirm(false, &prompt)?;
                }
                let encoded_confirm = percent_encoding::utf8_percent_encode(
                    &name,
                    percent_encoding::NON_ALPHANUMERIC,
                );
                (
                    Method::DELETE,
                    format!("{}?confirm={encoded_confirm}", zone_path(&name)),
                    None,
                    Some(pinned_etag),
                )
            }
        },
        Command::Records { command } => match command {
            RecordCommand::List { .. } => {
                unreachable!("lists are handled before generic request setup")
            }
            RecordCommand::Get { zone, id } => (Method::GET, record_path(&zone, id), None, None),
            RecordCommand::Create(v) => (
                Method::POST,
                records_path(&v.zone),
                Some(json(RecordCreateBody {
                    name: v.name,
                    rtype: v.rtype,
                    rclass: v.rclass,
                    ttl: v.ttl,
                    rdata: v.rdata,
                    active: v.active,
                })?),
                None,
            ),
            RecordCommand::Update(v) => (
                Method::PUT,
                record_path(&v.zone, v.id),
                Some(json(RecordUpdateBody {
                    name: v.name,
                    rtype: v.rtype,
                    rclass: v.rclass,
                    ttl: v.ttl,
                    rdata: v.rdata,
                    active: v.active,
                })?),
                None,
            ),
            RecordCommand::Delete {
                zone,
                id,
                yes,
                if_match,
            } => {
                let mut request = client.get(format!("{base}{}", record_path(&zone, id)));
                if let Some(token) = token.as_deref() {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await?;
                if !response.status().is_success() {
                    let status = response.status();
                    let request_id = header_request_id(&response);
                    let bytes = response.bytes().await?;
                    anyhow::bail!(
                        "could not read record before delete: API returned HTTP {status}: {}",
                        api_error_text(&bytes, request_id.as_deref())
                    );
                }
                let read_etag = response
                    .headers()
                    .get(reqwest::header::ETAG)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("API response did not include a zone ETag"))?;
                let pinned_etag = match if_match {
                    Some(etag) => reqwest::header::HeaderValue::from_str(&etag)?,
                    None => read_etag,
                };
                let bytes = response.bytes().await?;
                let record_json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                if !yes {
                    let prompt = if let (Some(rname), Some(rtype), Some(ttl), Some(rdata)) = (
                        record_json.get("name").and_then(Value::as_str),
                        record_json.get("rtype").and_then(Value::as_str),
                        record_json.get("ttl").and_then(Value::as_i64),
                        record_json.get("rdata").and_then(Value::as_str),
                    ) {
                        format!(
                            "Delete record {id} ({rname} {ttl} IN {rtype} {rdata}) from {zone}?"
                        )
                    } else {
                        format!("Delete record {id} from {zone}?")
                    };
                    confirm(false, &prompt)?;
                }
                (
                    Method::DELETE,
                    format!("{}?confirm={id}", record_path(&zone, id)),
                    None,
                    Some(pinned_etag),
                )
            }
        },
    };
    let if_match = if let Some(etag) = explicit_if_match {
        Some(etag)
    } else if let Some(zone_path) = precondition_zone_path(&method, &path) {
        let url = format!("{base}{zone_path}");
        let response = send_with_safe_retries(&Method::GET, retries, || {
            let mut req = client.get(&url);
            if let Some(tok) = token.as_deref() {
                req = req.bearer_auth(tok);
            }
            req
        })
        .await?;
        if !response.status().is_success() {
            let status = response.status();
            let request_id = header_request_id(&response);
            let bytes = response.bytes().await?;
            return Err(CliError::http(
                status,
                format!(
                    "could not read current zone revision: API returned HTTP {status}: {}",
                    api_error_text(&bytes, request_id.as_deref())
                ),
            ));
        }
        Some(
            response
                .headers()
                .get(reqwest::header::ETAG)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("API response did not include a zone ETag"))?,
        )
    } else {
        None
    };
    let req_url = format!("{base}{path}");
    let response = send_with_safe_retries(&method, retries, || {
        let mut req = client.request(method.clone(), &req_url);
        if let Some(tok) = token.as_deref() {
            req = req.bearer_auth(tok);
        }
        if let Some(etag) = if_match.as_ref() {
            req = req.header(reqwest::header::IF_MATCH, etag);
        }
        if let Some(payload) = body.as_ref() {
            req = req.json(payload);
        }
        req
    })
    .await?;
    let status = response.status();
    let request_id = header_request_id(&response);
    let bytes = response.bytes().await?;
    if !status.is_success() {
        return Err(CliError::http(
            status,
            format!(
                "API returned HTTP {status}: {}",
                api_error_text(&bytes, request_id.as_deref())
            ),
        ));
    }
    if status != StatusCode::NO_CONTENT && !bytes.is_empty() {
        let value: Value = serde_json::from_slice(&bytes)?;
        write_output(output_format, &value)?;
    }
    Ok(())
}

/// The `X-Request-Id` the API returned (MGMT-025).
fn header_request_id(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// The text of a failed API response: the server's message, then its stable
/// code, the field it names and the request ID (MGMT-025), so an operator
/// can script on the code and quote the ID. A body that is not an API error
/// is shown as text; the request ID then comes from the response header.
fn api_error_text(body: &[u8], header_request_id: Option<&str>) -> String {
    let parsed = serde_json::from_slice::<Value>(body).ok();
    let text = |key: &str| {
        parsed
            .as_ref()
            .and_then(|value| value.get(key))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    let mut message = text("error")
        .map(str::to_owned)
        .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string());
    let mut details = Vec::new();
    if let Some(code) = text("code") {
        details.push(format!("code: {code}"));
    }
    if let Some(field) = text("field") {
        details.push(format!("field: {field}"));
    }
    if let Some(id) = text("request_id").or(header_request_id) {
        details.push(format!("request_id: {id}"));
    }
    if !details.is_empty() {
        message = format!("{message} ({})", details.join(", "));
    }
    sanitize_terminal_text(&message)
}

/// Reads one page; any non-2xx status is an error carrying its HTTP status.
async fn get_page(
    client: &Client,
    url: &str,
    token: &str,
    params: &[(&'static str, String)],
    retries: u32,
) -> anyhow::Result<Value> {
    let response = send_with_safe_retries(&Method::GET, retries, || {
        client.get(url).bearer_auth(token).query(params)
    })
    .await?;
    let status = response.status();
    let request_id = header_request_id(&response);
    let bytes = response.bytes().await?;
    if !status.is_success() {
        let message = api_error_text(&bytes, request_id.as_deref());
        return Err(ListError { status, message }.into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[derive(Debug)]
struct ListError {
    status: StatusCode,
    message: String,
}

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "API returned HTTP {}: {}", self.status, self.message)
    }
}

impl std::error::Error for ListError {}

/// Attempts at a full listing; a record listing restarts when the zone
/// changes between pages (412), so the result never mixes two revisions.
const LIST_ATTEMPTS: usize = 3;

async fn list_all(
    client: &Client,
    url: &str,
    token: &str,
    params: &[(&'static str, String)],
    retries: u32,
) -> anyhow::Result<Value> {
    let mut attempt = 1;
    loop {
        match list_pages(client, url, token, params, retries).await {
            Ok(items) => return Ok(serde_json::json!({"items": items, "next_cursor": null})),
            Err(error)
                if attempt < LIST_ATTEMPTS
                    && error
                        .downcast_ref::<ListError>()
                        .is_some_and(|error| error.status == StatusCode::PRECONDITION_FAILED) =>
            {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn list_pages(
    client: &Client,
    url: &str,
    token: &str,
    params: &[(&'static str, String)],
    retries: u32,
) -> anyhow::Result<Vec<Value>> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut page_params = params.to_vec();
        page_params.extend(cursor.take().map(|cursor| ("cursor", cursor)));
        let page = get_page(client, url, token, &page_params, retries).await?;
        let Some(page_items) = page.get("items").and_then(Value::as_array) else {
            anyhow::bail!("API list response has no items array");
        };
        items.extend(page_items.iter().cloned());
        match page.get("next_cursor") {
            Some(Value::String(next)) => cursor = Some(next.clone()),
            Some(Value::Null) => return Ok(items),
            _ => anyhow::bail!("API list response has no valid next_cursor"),
        }
    }
}

async fn run_import_command(
    base: &str,
    token: &str,
    command: ImportCommand,
    timeout: std::time::Duration,
    output_format: OutputFormat,
) -> anyhow::Result<()> {
    let (file, mode, apply_headers, path, async_mode) = match command {
        ImportCommand::Convert { file, zone } => {
            let bytes = read_import_file(&file).await?;
            let zone_file = String::from_utf8(bytes)
                .map_err(|_| CliError::usage("the zone file is not UTF-8 text"))?;
            let document = post_import(
                format!("{base}/api/v1/imports/convert"),
                token,
                &serde_json::json!({"zone": zone, "zone_file": zone_file}),
                Vec::new(),
                timeout,
            )
            .await?;
            // Always JSON: the output is the file that validate and apply read.
            return write_output(OutputFormat::Json, &document);
        }
        ImportCommand::Validate { file, mode } => (
            file,
            mode,
            Vec::<(reqwest::header::HeaderName, String)>::new(),
            "validate",
            false,
        ),
        ImportCommand::Apply {
            file,
            mode,
            plan_hash,
            preview_id,
            if_match,
            async_mode,
        } => {
            if preview_id.trim().is_empty() {
                return Err(CliError::usage(
                    "--preview-id from the reviewed preview is required",
                ));
            }
            let mut headers = vec![
                (
                    reqwest::header::HeaderName::from_static("x-import-plan"),
                    plan_hash,
                ),
                (
                    reqwest::header::HeaderName::from_static("x-import-preview-id"),
                    preview_id,
                ),
            ];
            match mode {
                ImportModeArg::Create => headers.push((reqwest::header::IF_NONE_MATCH, "*".into())),
                ImportModeArg::Replace => headers.push((
                    reqwest::header::IF_MATCH,
                    if_match.ok_or_else(|| {
                        CliError::usage(
                            "--if-match from the reviewed preview is required for replace mode",
                        )
                    })?,
                )),
            }
            (file, mode, headers, "", async_mode)
        }
    };
    let bytes = read_import_file(&file).await?;
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|error| CliError::usage(format!("import document is not valid JSON: {error}")))?;
    let endpoint = if path == "validate" {
        format!("{base}/api/v1/imports/validate?mode={}", mode.as_str())
    } else if async_mode {
        format!("{base}/api/v1/imports?mode={}&async=true", mode.as_str())
    } else {
        format!("{base}/api/v1/imports?mode={}", mode.as_str())
    };
    let value = post_import(endpoint, token, &document, apply_headers, timeout).await?;
    write_output(output_format, &value)?;
    Ok(())
}

async fn read_import_file(file: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    let bytes = tokio::fs::read(file).await.map_err(|err| {
        CliError::usage(format!(
            "could not read import document {}: {err}",
            file.display()
        ))
    })?;
    if bytes.len() > 1024 * 1024 {
        return Err(CliError::usage(
            "import document exceeds the 1 MiB request limit",
        ));
    }
    Ok(bytes)
}

async fn post_import(
    endpoint: String,
    token: &str,
    document: &Value,
    headers: Vec<(reqwest::header::HeaderName, String)>,
    timeout: std::time::Duration,
) -> anyhow::Result<Value> {
    let client = http_client(&endpoint, timeout)?;
    let mut request = client.post(endpoint).bearer_auth(token).json(document);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.send().await.map_err(|err| {
        if err.is_timeout() || err.is_connect() {
            CliError::network(err.to_string())
        } else {
            err.into()
        }
    })?;
    let status = response.status();
    let request_id = header_request_id(&response);
    let body = response.bytes().await?;
    if !status.is_success() {
        return Err(CliError::http(
            status,
            format!(
                "API returned HTTP {status}: {}",
                api_error_text(&body, request_id.as_deref())
            ),
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

fn confirm(yes: bool, prompt: &str) -> anyhow::Result<()> {
    if yes {
        return Ok(());
    }
    eprint!("{prompt} [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim().eq_ignore_ascii_case("y") || answer.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        anyhow::bail!("cancelled")
    }
}

const ZONE_PATH_SEGMENT_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'\\');

fn zone_path(name: &str) -> String {
    let name = percent_encoding::utf8_percent_encode(
        name.trim_end_matches('.'),
        ZONE_PATH_SEGMENT_ENCODE_SET,
    );
    format!("/api/v1/zones/{name}")
}
fn revoke_session_path(id: u64) -> String {
    format!("/api/v1/auth/sessions/{id}?confirm={id}")
}
fn forward_zone_path(name: &str) -> String {
    let name = percent_encoding::utf8_percent_encode(
        name.trim_end_matches('.'),
        ZONE_PATH_SEGMENT_ENCODE_SET,
    );
    format!("/api/v1/forward-zones/{name}")
}
fn forward_zone_body(
    transport: &str,
    forwarders: &[String],
    path: Option<&str>,
    dnssec: bool,
) -> Value {
    let forwarders: Vec<Value> = forwarders
        .iter()
        .map(|forwarder| {
            let (address, server_name) = match forwarder.split_once('#') {
                Some((address, name)) => (address, Some(name)),
                None => (forwarder.as_str(), None),
            };
            serde_json::json!({ "address": address, "server_name": server_name, "path": path })
        })
        .collect();
    serde_json::json!({ "transport": transport, "forwarders": forwarders, "dnssec": dnssec })
}
/// The given ETag or, without one, that of the forward zones as they are now.
async fn forward_zones_etag(
    client: &Client,
    base: &str,
    token: Option<&str>,
    if_match: Option<String>,
) -> anyhow::Result<reqwest::header::HeaderValue> {
    if let Some(etag) = if_match {
        return Ok(reqwest::header::HeaderValue::from_str(&etag)?);
    }
    let mut request = client.get(format!("{base}/api/v1/forward-zones"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await?;
    let status = response.status();
    let request_id = header_request_id(&response);
    let etag = response.headers().get(reqwest::header::ETAG).cloned();
    if !status.is_success() {
        let bytes = response.bytes().await?;
        anyhow::bail!(
            "could not read the forward zones: API returned HTTP {status}: {}",
            api_error_text(&bytes, request_id.as_deref())
        );
    }
    etag.ok_or_else(|| anyhow::anyhow!("API response did not include an ETag"))
}
fn job_path(id: &str) -> String {
    let encoded = percent_encoding::utf8_percent_encode(id, ZONE_PATH_SEGMENT_ENCODE_SET);
    format!("/api/v1/jobs/{encoded}")
}
fn parse_setting_cli_value(raw: &str) -> Value {
    if let Ok(int_val) = raw.parse::<i64>() {
        return Value::Number(int_val.into());
    }
    if raw == "true" {
        return Value::Bool(true);
    }
    if raw == "false" {
        return Value::Bool(false);
    }
    Value::String(raw.to_string())
}
fn records_path(zone: &str) -> String {
    format!("{}/records", zone_path(zone))
}
fn zone_export_path(zone: &str) -> String {
    format!("{}/export", zone_path(zone))
}

fn zone_dnssec_path(zone: &str) -> String {
    format!("{}/dnssec", zone_path(zone))
}

fn zone_dnssec_actions_path(zone: &str) -> String {
    format!("{}/dnssec/actions", zone_path(zone))
}

fn zone_transfers_path(zone: &str) -> String {
    format!("{}/transfers", zone_path(zone))
}

fn zone_transfers_notify_path(zone: &str) -> String {
    format!("{}/transfers/notify", zone_path(zone))
}

fn secondary_zone_refresh_path(zone: &str) -> String {
    let encoded = percent_encoding::utf8_percent_encode(
        zone.trim_end_matches('.'),
        ZONE_PATH_SEGMENT_ENCODE_SET,
    );
    format!("/api/v1/secondary-zones/{encoded}/refresh")
}
fn record_path(zone: &str, id: i64) -> String {
    format!("{}/{}", records_path(zone), id)
}

fn precondition_zone_path(method: &Method, path: &str) -> Option<String> {
    if method == Method::GET || (method == Method::POST && path == "/api/v1/zones") {
        return None;
    }
    let zone = path
        .strip_prefix("/api/v1/zones/")?
        .split('/')
        .next()
        .filter(|zone| !zone.is_empty())?;
    Some(format!("/api/v1/zones/{zone}"))
}

#[cfg(test)]
mod tests {
    use super::{
        AuthCommand, Cli, Command, ForwardZoneCommand, ImportCommand, ImportModeArg, RecordCommand,
        ZoneCommand, api_error_text, check_api_url, format_human_value, forward_zone_body,
        forward_zone_path, http_client, precondition_zone_path, revoke_session_path, utc_time,
        zone_export_path, zone_path,
    };
    use clap::Parser;
    use reqwest::Method;

    #[test]
    fn api_errors_print_the_message_code_field_and_request_id() {
        assert_eq!(
            api_error_text(
                br#"{"error":"record owner must be inside the selected zone","code":"name_outside_zone","field":"name","request_id":"abc123"}"#,
                Some("from-header"),
            ),
            "record owner must be inside the selected zone (code: name_outside_zone, field: name, request_id: abc123)"
        );
        // A body without a request ID falls back to the response header.
        assert_eq!(
            api_error_text(
                br#"{"error":"unauthorized","code":"unauthorized"}"#,
                Some("hdr-1")
            ),
            "unauthorized (code: unauthorized, request_id: hdr-1)"
        );
        // A response that is not an API error body is shown as text.
        assert_eq!(api_error_text(b"Bad Gateway\n", None), "Bad Gateway");
        assert_eq!(
            api_error_text(b"Bad Gateway", Some("proxy-9")),
            "Bad Gateway (request_id: proxy-9)"
        );
    }

    #[test]
    fn the_token_goes_over_https_or_plain_http_to_loopback_unless_opted_in() {
        for url in [
            "https://dns.example.net",
            "https://192.0.2.10:8443",
            "HTTPS://dns.example.net",
        ] {
            assert!(!check_api_url(url, false).unwrap(), "{url}");
        }
        for url in [
            "http://127.0.0.1:8080",
            "http://127.0.0.2:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            assert!(check_api_url(url, false).unwrap(), "{url}");
        }
        for url in [
            "http://192.0.2.10:1",
            "http://dns.example.net:8080",
            "http://[2001:db8::1]:8080",
            "http://[::ffff:127.0.0.1]:8080",
            // Names that only look like loopback are remote.
            "http://localhost.example.net:8080",
            "http://127.0.0.1.example.net:8080",
        ] {
            let error = check_api_url(url, false).unwrap_err().to_string();
            assert!(
                error.contains("refusing to send the API token over plain HTTP"),
                "{url}: {error}"
            );
            assert!(check_api_url(url, true).unwrap(), "{url} with the opt-in");
        }
        for url in [
            "ftp://127.0.0.1",
            "file:///etc/passwd",
            "127.0.0.1:8080",
            "",
        ] {
            assert!(check_api_url(url, true).is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn requests_to_an_unresponsive_api_fail_after_the_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let silent = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let client = http_client(
            &format!("http://{address}"),
            std::time::Duration::from_millis(300),
        )
        .unwrap();

        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.get(format!("http://{address}/api/v1/health")).send(),
        )
        .await
        .expect("request must fail on its own timeout, not hang");
        assert!(outcome.expect_err("silent API cannot answer").is_timeout());
        silent.abort();
    }

    #[test]
    fn timeout_flag_defaults_to_thirty_seconds_and_rejects_zero() {
        assert_eq!(
            Cli::try_parse_from(["rdns-admin", "health"])
                .unwrap()
                .timeout,
            30
        );
        assert_eq!(
            Cli::try_parse_from(["rdns-admin", "--timeout", "5", "health"])
                .unwrap()
                .timeout,
            5
        );
        assert!(Cli::try_parse_from(["rdns-admin", "--timeout", "0", "health"]).is_err());
    }

    #[test]
    fn zone_path_encodes_url_delimiters_as_one_segment() {
        assert_eq!(zone_path("example.com."), "/api/v1/zones/example.com");
        assert_eq!(
            zone_path("example.com/records?x#y"),
            "/api/v1/zones/example.com%2Frecords%3Fx%23y"
        );
    }

    #[test]
    fn zones_export_is_a_read_only_command_for_one_encoded_zone_segment() {
        let parsed =
            Cli::try_parse_from(["rdns-admin", "zones", "export", "example.com."]).unwrap();
        assert!(matches!(
            parsed.command,
            Command::Zones {
                command: ZoneCommand::Export { name }
            } if name == "example.com."
        ));
        assert_eq!(
            zone_export_path("example.com."),
            "/api/v1/zones/example.com/export"
        );
        assert_eq!(
            zone_export_path("example.com/export?x#y"),
            "/api/v1/zones/example.com%2Fexport%3Fx%23y/export"
        );
    }

    #[test]
    fn zone_import_cli_separates_preview_from_reviewed_apply() {
        let convert = ["rdns-admin", "zones", "import", "convert", "db.example"];
        assert!(
            Cli::try_parse_from(convert).is_err(),
            "a zone file does not name its zone, so --zone is required"
        );
        assert!(matches!(
            Cli::try_parse_from(convert.into_iter().chain(["--zone", "example.com"]))
                .unwrap()
                .command,
            Command::Zones {
                command: ZoneCommand::Import {
                    command: ImportCommand::Convert { .. }
                }
            }
        ));

        let preview = Cli::try_parse_from([
            "rdns-admin",
            "zones",
            "import",
            "validate",
            "zone.json",
            "--mode",
            "replace",
        ])
        .unwrap();
        assert!(matches!(
            preview.command,
            Command::Zones {
                command: ZoneCommand::Import {
                    command: ImportCommand::Validate {
                        mode: ImportModeArg::Replace,
                        ..
                    }
                }
            }
        ));

        // API-003: zones import apply must reject missing --preview-id.
        assert!(
            Cli::try_parse_from([
                "rdns-admin",
                "zones",
                "import",
                "apply",
                "zone.json",
                "--mode",
                "replace",
                "--plan-hash",
                "sha256:reviewed",
                "--if-match",
                "\"zone-4-revision-9\"",
            ])
            .is_err(),
            "zones import apply must require --preview-id"
        );

        let apply = Cli::try_parse_from([
            "rdns-admin",
            "zones",
            "import",
            "apply",
            "zone.json",
            "--mode",
            "replace",
            "--plan-hash",
            "sha256:reviewed",
            "--preview-id",
            "prev_0123456789abcdef0123456789abcdef",
            "--if-match",
            "\"zone-4-revision-9\"",
        ])
        .unwrap();
        assert!(matches!(
            apply.command,
            Command::Zones {
                command: ZoneCommand::Import {
                    command: ImportCommand::Apply {
                        mode: ImportModeArg::Replace,
                        if_match: Some(_),
                        ..
                    }
                }
            }
        ));
    }

    #[test]
    fn auth_commands_parse_and_sessions_are_a_table() {
        let parsed = Cli::try_parse_from(["rdns-admin", "auth", "revoke", "7", "--yes"]).unwrap();
        assert!(matches!(
            parsed.command,
            Command::Auth {
                command: AuthCommand::Revoke { id: 7, yes: true }
            }
        ));
        assert_eq!(revoke_session_path(7), "/api/v1/auth/sessions/7?confirm=7");
        assert!(Cli::try_parse_from(["rdns-admin", "auth", "revoke", "all"]).is_err());

        for (unix, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
        ] {
            assert_eq!(utc_time(unix), text);
        }
        let table = format_human_value(&serde_json::json!({ "items": [{
            "id": 7, "principal": "oidc:ada", "subject": "u-1", "role": null,
            "zones": [{ "zone": "example.com.", "role": "admin" }],
            "created_at_unix": 1_800_000_000, "expires_at_unix": 1_800_003_600, "current": false
        }], "truncated": false }));
        for part in [
            "ID",
            "7",
            "oidc:ada",
            "example.com.=admin",
            "2027-01-15T08:00:00Z",
        ] {
            assert!(table.contains(part), "{part} missing from:\n{table}");
        }
    }

    #[test]
    fn forward_zones_set_builds_the_request_and_the_list_is_a_table() {
        let parsed = Cli::try_parse_from([
            "rdns-admin",
            "forward-zones",
            "set",
            "corp.example.",
            "--transport",
            "doh",
            "--forwarder",
            "[2001:db8::1]:443#dns.corp.example",
            "--forwarder",
            "192.0.2.1#dns.corp.example",
            "--path",
            "/q",
            "--no-dnssec",
        ])
        .unwrap();
        let Command::ForwardZones {
            command:
                ForwardZoneCommand::Set {
                    name,
                    transport,
                    forwarders,
                    path,
                    no_dnssec,
                    ..
                },
        } = parsed.command
        else {
            panic!("not a forward-zones set command");
        };
        assert_eq!(
            forward_zone_path(&name),
            "/api/v1/forward-zones/corp.example"
        );
        assert_eq!(
            forward_zone_body(&transport, &forwarders, path.as_deref(), !no_dnssec),
            serde_json::json!({
                "transport": "doh",
                "forwarders": [
                    { "address": "[2001:db8::1]:443", "server_name": "dns.corp.example", "path": "/q" },
                    { "address": "192.0.2.1", "server_name": "dns.corp.example", "path": "/q" }
                ],
                "dnssec": false
            })
        );
        assert_eq!(
            forward_zone_body("plain", &["192.0.2.1".into()], None, true)["forwarders"][0],
            serde_json::json!({ "address": "192.0.2.1", "server_name": null, "path": null })
        );
        for args in [
            &["set", "corp.example"][..],
            &[
                "set",
                "corp.example",
                "--forwarder",
                "192.0.2.1",
                "--transport",
                "tcp",
            ],
        ] {
            assert!(
                Cli::try_parse_from(["rdns-admin", "forward-zones"].iter().chain(args)).is_err()
            );
        }

        let table = format_human_value(&serde_json::json!({ "items": [{
            "name": "corp.example.",
            "transport": "dot",
            "forwarders": [{ "address": "192.0.2.1:853", "server_name": "dns.corp.example" }],
            "dnssec": false,
            "source": "database"
        }]}));
        assert!(table.contains("FORWARDERS"), "{table}");
        assert!(table.contains("192.0.2.1:853#dns.corp.example"), "{table}");
    }

    #[test]
    fn existing_zone_writes_share_the_zone_revision_endpoint() {
        assert_eq!(precondition_zone_path(&Method::POST, "/api/v1/zones"), None);
        assert_eq!(
            precondition_zone_path(&Method::POST, "/api/v1/zones/example.test/records"),
            Some("/api/v1/zones/example.test".into())
        );
        assert_eq!(
            precondition_zone_path(&Method::DELETE, "/api/v1/zones/example.test"),
            Some("/api/v1/zones/example.test".into())
        );
    }

    #[test]
    fn record_create_active_state_defaults_true_and_accepts_false() {
        let base = [
            "rdns-admin",
            "records",
            "create",
            "example.test",
            "--name",
            "www.example.test.",
            "--type",
            "A",
            "--rdata",
            "192.0.2.1",
        ];
        let parsed = Cli::try_parse_from(base).unwrap();
        let Command::Records {
            command: RecordCommand::Create(record),
        } = parsed.command
        else {
            panic!("expected record create command");
        };
        assert!(record.active);

        let parsed = Cli::try_parse_from([
            "rdns-admin",
            "records",
            "create",
            "example.test",
            "--name",
            "www.example.test.",
            "--type",
            "A",
            "--rdata",
            "192.0.2.1",
            "--active",
            "false",
        ])
        .unwrap();
        let Command::Records {
            command: RecordCommand::Create(record),
        } = parsed.command
        else {
            panic!("expected record create command");
        };
        assert!(!record.active);
    }

    #[test]
    fn record_create_accepts_structured_svcb_rdata_as_one_argument() {
        let parsed = Cli::try_parse_from([
            "rdns-admin",
            "records",
            "create",
            "example.test",
            "--name",
            "www.example.test.",
            "--type",
            "HTTPS",
            "--rdata",
            "1 . alpn=h2,h3 port=443",
        ])
        .unwrap();
        let Command::Records {
            command: RecordCommand::Create(record),
        } = parsed.command
        else {
            panic!("expected record create command");
        };
        assert_eq!(record.rtype, "HTTPS");
        assert_eq!(record.rdata, "1 . alpn=h2,h3 port=443");
    }

    #[test]
    fn runtime_stats_command_is_authenticated_management_api_operation() {
        let parsed = Cli::try_parse_from(["rdns-admin", "stats"]).unwrap();
        assert!(matches!(
            parsed.command,
            Command::Stats {
                zone: None,
                runtime: false
            }
        ));
        let per_zone =
            Cli::try_parse_from(["rdns-admin", "stats", "--zone", "example.test."]).unwrap();
        assert!(matches!(
            per_zone.command,
            Command::Stats {
                zone: Some(ref z),
                runtime: false
            } if z == "example.test."
        ));
        let raw_runtime = Cli::try_parse_from(["rdns-admin", "stats", "--runtime"]).unwrap();
        assert!(matches!(
            raw_runtime.command,
            Command::Stats {
                zone: None,
                runtime: true
            }
        ));
    }

    #[test]
    fn capabilities_command_is_available_as_a_read_only_operation() {
        let parsed = Cli::try_parse_from(["rdns-admin", "capabilities"]).unwrap();
        assert!(matches!(parsed.command, Command::Capabilities));
    }
}

fn json(value: impl Serialize) -> anyhow::Result<Value> {
    Ok(serde_json::to_value(value)?)
}

#[derive(Serialize)]
struct ZoneBody {
    name: String,
    soa_mname: String,
    soa_rname: String,
    soa_serial: i64,
    soa_refresh: i64,
    soa_retry: i64,
    soa_expire: i64,
    soa_minimum: i64,
    soa_ttl: i32,
    active: bool,
}
#[derive(Serialize)]
struct ZoneUpdateBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_mname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_rname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_serial: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_refresh: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_retry: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_expire: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_minimum: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    soa_ttl: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active: Option<bool>,
}
#[derive(Serialize)]
struct RecordCreateBody {
    name: String,
    rtype: String,
    rclass: String,
    ttl: i32,
    rdata: String,
    active: bool,
}
#[derive(Serialize)]
struct RecordUpdateBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rclass: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rdata: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active: Option<bool>,
}

#[cfg(test)]
mod audit_cli_tests {
    use super::{AuditCommand, Cli, Command};
    use clap::Parser;

    #[test]
    fn audit_list_parses_filters_and_enforces_cursor_all_exclusivity() {
        let parsed = Cli::try_parse_from([
            "rdns-admin",
            "audit",
            "list",
            "--limit",
            "25",
            "--cursor",
            "42",
            "--zone",
            "example.test.",
            "--actor",
            "primary-admin",
            "--action",
            "zone.create",
        ])
        .unwrap();
        let Command::Audit {
            command: AuditCommand::List(args),
        } = parsed.command
        else {
            panic!("expected audit list command");
        };
        assert_eq!(args.cursor.as_deref(), Some("42"));
        assert_eq!(
            args.params(),
            vec![
                ("limit", "25".into()),
                ("zone", "example.test.".into()),
                ("actor", "primary-admin".into()),
                ("action", "zone.create".into()),
            ]
        );
        assert!(
            Cli::try_parse_from(["rdns-admin", "audit", "list", "--cursor", "42", "--all"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["rdns-admin", "audit", "list", "--limit", "0"]).is_err());
        assert!(Cli::try_parse_from(["rdns-admin", "audit", "list", "--limit", "1001"]).is_err());
    }

    #[test]
    fn cli_reads_token_from_env_only_and_rejects_cli_token_flag() {
        // CLI-001: bearer tokens must come only from RDNS_API_TOKEN (never a CLI argument
        // that would leak into process listings), and --timeout must remain bounded.
        assert!(
            Cli::try_parse_from(["rdns-admin", "--token", "secret", "health"]).is_err(),
            "rdns-admin must reject --token CLI flag"
        );
        let parsed = Cli::try_parse_from(["rdns-admin", "--timeout", "15", "health"]).unwrap();
        assert_eq!(parsed.timeout, 15);
        assert!(Cli::try_parse_from(["rdns-admin", "--timeout", "0", "health"]).is_err());
    }

    #[test]
    fn cli001_format_exit_codes_and_retries_flags() {
        use super::{
            CliError, EXIT_AUTH, EXIT_CONFLICT, EXIT_GENERAL, EXIT_NETWORK, EXIT_NOT_FOUND,
            EXIT_USAGE, OutputFormat, exit_code_for_error, exit_code_for_status,
            format_human_value,
        };
        use reqwest::StatusCode;

        let default_cli = Cli::try_parse_from(["rdns-admin", "health"]).unwrap();
        assert_eq!(default_cli.format, OutputFormat::Json);
        assert_eq!(default_cli.retries, 0);

        let human_cli = Cli::try_parse_from([
            "rdns-admin",
            "--format",
            "human",
            "--retries",
            "3",
            "zones",
            "list",
        ])
        .unwrap();
        assert_eq!(human_cli.format, OutputFormat::Human);
        assert_eq!(human_cli.retries, 3);
        assert!(Cli::try_parse_from(["rdns-admin", "--retries", "6", "health"]).is_err());

        assert_eq!(exit_code_for_status(StatusCode::UNAUTHORIZED), EXIT_AUTH);
        assert_eq!(exit_code_for_status(StatusCode::FORBIDDEN), EXIT_AUTH);
        assert_eq!(exit_code_for_status(StatusCode::NOT_FOUND), EXIT_NOT_FOUND);
        assert_eq!(exit_code_for_status(StatusCode::CONFLICT), EXIT_CONFLICT);
        assert_eq!(
            exit_code_for_status(StatusCode::PRECONDITION_FAILED),
            EXIT_CONFLICT
        );
        assert_eq!(
            exit_code_for_status(StatusCode::PRECONDITION_REQUIRED),
            EXIT_CONFLICT
        );
        assert_eq!(
            exit_code_for_status(StatusCode::SERVICE_UNAVAILABLE),
            EXIT_NETWORK
        );
        assert_eq!(exit_code_for_status(StatusCode::BAD_REQUEST), EXIT_GENERAL);
        assert_eq!(exit_code_for_error(&CliError::usage("bad arg")), EXIT_USAGE);

        let zones_human = format_human_value(&serde_json::json!({
            "items": [{ "name": "example.test.", "active": true, "soa_serial": 42, "revision": 3 }],
            "next_cursor": null
        }));
        assert!(zones_human.contains("NAME") && zones_human.contains("example.test."));
        assert!(!zones_human.contains('{'));

        let health_human = format_human_value(&serde_json::json!({ "status": "ok" }));
        assert_eq!(health_human, "status: ok\n");

        // F-03 break-test: ANSI/OSC escape sequences, C1 CSI, CR/LF, and Unicode bidi
        // controls in DNS record strings must be escaped in --format human output.
        let hostile = format_human_value(&serde_json::json!({
            "items": [{
                "id": 7,
                "name": "caa.example.test.",
                "rtype": "CAA",
                "ttl": 300,
                "active": true,
                "rdata": "0 issue \"ca\x1b[2K\x1b[1A\r\nfake\u{009b}31m\u{202e}spoof\""
            }],
            "next_cursor": "cur\x1b]52;c;YQ==\x07"
        }));
        assert!(!hostile.contains('\x1b'), "ESC must never reach stdout raw");
        assert!(!hostile.contains('\r'), "CR must never reach stdout raw");
        assert!(!hostile.contains('\x07'), "BEL must never reach stdout raw");
        assert!(
            !hostile.contains('\u{009b}'),
            "C1 CSI must never reach stdout raw"
        );
        assert!(
            !hostile.contains('\u{202e}'),
            "Unicode RLO must never reach stdout raw"
        );
        assert!(hostile.contains("\\x1b[2K"));
        assert!(hostile.contains("\\u{009b}"));
        assert!(hostile.contains("\\u{202e}"));

        let hostile_err = super::api_error_text(
            br#"{"error":"bad \u001b[31mrecord\u001b[0m","code":"invalid_input","request_id":"req-\u0007"}"#,
            None,
        );
        assert!(!hostile_err.contains('\x1b'));
        assert!(!hostile_err.contains('\x07'));
        assert!(hostile_err.contains("\\x1b[31m"));
    }

    #[tokio::test]
    async fn cli001_safe_retries_retry_get_503_and_never_retry_mutating_post() {
        use super::{http_client, send_with_safe_retries};
        use reqwest::{Method, StatusCode};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let get_hits = Arc::new(AtomicUsize::new(0));
        let post_hits = Arc::new(AtomicUsize::new(0));
        let gh = get_hits.clone();
        let ph = post_hits.clone();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET ") {
                    let hit = gh.fetch_add(1, Ordering::SeqCst);
                    if hit == 0 {
                        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                    }
                } else {
                    ph.fetch_add(1, Ordering::SeqCst);
                    "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client =
            http_client(&format!("http://{addr}"), std::time::Duration::from_secs(5)).unwrap();
        let get_resp = send_with_safe_retries(&Method::GET, 2, || {
            client.get(format!("http://{addr}/api/v1/health"))
        })
        .await
        .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_eq!(
            get_hits.load(Ordering::SeqCst),
            2,
            "GET must retry once after 503"
        );

        let post_resp = send_with_safe_retries(&Method::POST, 3, || {
            client.post(format!("http://{addr}/api/v1/zones"))
        })
        .await
        .unwrap();
        assert_eq!(post_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            post_hits.load(Ordering::SeqCst),
            1,
            "mutating POST must NEVER be automatically retried"
        );
        server.await.unwrap();
    }

    #[test]
    fn mgmt015_cli_parses_jobs_commands_async_import_and_formats_jobs_table() {
        use super::{ImportCommand, JobCommand, ZoneCommand, format_human_value};
        let list_cli = Cli::try_parse_from([
            "rdns-admin",
            "jobs",
            "list",
            "--state",
            "running",
            "--limit",
            "25",
        ])
        .expect("jobs list parses");
        assert!(matches!(
            list_cli.command,
            Command::Jobs {
                command: JobCommand::List {
                    state: Some(ref s),
                    limit: Some(25)
                }
            } if s == "running"
        ));

        let get_cli = Cli::try_parse_from([
            "rdns-admin",
            "jobs",
            "get",
            "job_0123456789abcdef0123456789abcdef",
        ])
        .expect("jobs get parses");
        assert!(matches!(
            get_cli.command,
            Command::Jobs {
                command: JobCommand::Get { ref id }
            } if id == "job_0123456789abcdef0123456789abcdef"
        ));

        let cancel_cli = Cli::try_parse_from([
            "rdns-admin",
            "jobs",
            "cancel",
            "job_0123456789abcdef0123456789abcdef",
        ])
        .expect("jobs cancel parses");
        assert!(matches!(
            cancel_cli.command,
            Command::Jobs {
                command: JobCommand::Cancel { ref id }
            } if id == "job_0123456789abcdef0123456789abcdef"
        ));

        let async_import = Cli::try_parse_from([
            "rdns-admin",
            "zones",
            "import",
            "apply",
            "zone.json",
            "--mode",
            "create",
            "--plan-hash",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--preview-id",
            "prev_0123456789abcdef0123456789abcdef",
            "--async",
        ])
        .expect("zones import apply --async parses");
        assert!(matches!(
            async_import.command,
            Command::Zones {
                command: ZoneCommand::Import {
                    command: ImportCommand::Apply {
                        async_mode: true,
                        ..
                    }
                }
            }
        ));

        let human = format_human_value(&serde_json::json!({
            "items": [{
                "id": "job_0123456789abcdef0123456789abcdef",
                "kind": "zone_import",
                "state": "running",
                "progress_percent": 50,
                "target_zone": "example.test.",
                "updated_at": "2026-12-16T10:00:00Z"
            }],
            "retention_days": 7
        }));
        assert!(human.contains("ID") && human.contains("PROGRESS"));
        assert!(human.contains("50%"));
        assert!(human.contains("example.test."));
    }

    #[test]
    fn mgmt018_cli_parses_settings_get_set_and_redacts_secrets_in_human_table() {
        use super::{SettingsCommand, format_human_value, parse_setting_cli_value};

        let get_cli = Cli::try_parse_from(["rdns-admin", "settings", "get"]).expect("settings get");
        assert!(matches!(
            get_cli.command,
            Command::Settings {
                command: SettingsCommand::Get
            }
        ));

        let set_cli =
            Cli::try_parse_from(["rdns-admin", "settings", "set", "cache.max_ttl", "3600"])
                .expect("settings set integer");
        assert!(matches!(
            set_cli.command,
            Command::Settings {
                command: SettingsCommand::Set {
                    ref key,
                    value: Some(ref val),
                    rotate_env: None,
                    clear: false,
                    ..
                }
            } if key == "cache.max_ttl" && val == "3600"
        ));

        let rotate_cli = Cli::try_parse_from([
            "rdns-admin",
            "settings",
            "set",
            "notifications.webhook_secret",
            "--rotate-env",
            "NEW_WEBHOOK_SECRET",
        ])
        .expect("settings set --rotate-env");
        assert!(matches!(
            rotate_cli.command,
            Command::Settings {
                command: SettingsCommand::Set {
                    rotate_env: Some(ref env_var),
                    clear: false,
                    ..
                }
            } if env_var == "NEW_WEBHOOK_SECRET"
        ));

        let clear_cli = Cli::try_parse_from([
            "rdns-admin",
            "settings",
            "set",
            "notifications.webhook_secret",
            "--clear",
        ])
        .expect("settings set --clear");
        assert!(matches!(
            clear_cli.command,
            Command::Settings {
                command: SettingsCommand::Set { clear: true, .. }
            }
        ));

        assert_eq!(parse_setting_cli_value("3600"), serde_json::json!(3600));
        assert_eq!(parse_setting_cli_value("true"), serde_json::json!(true));
        assert_eq!(parse_setting_cli_value("both"), serde_json::json!("both"));

        let table = format_human_value(&serde_json::json!({
            "items": [
                {
                    "key": "cache.max_ttl",
                    "effective_value": 3600,
                    "effective_source": "database",
                    "mutability": "runtime",
                    "reload_behavior": "immediate",
                    "units": "seconds",
                    "is_secret": false,
                    "configured": true
                },
                {
                    "key": "notifications.webhook_secret",
                    "effective_value": null,
                    "effective_source": "database",
                    "mutability": "runtime",
                    "reload_behavior": "immediate",
                    "units": null,
                    "is_secret": true,
                    "configured": true
                }
            ]
        }));
        assert!(table.contains("cache.max_ttl"));
        assert!(table.contains("[CONFIGURED]"));
    }
}
