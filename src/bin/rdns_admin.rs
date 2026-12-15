use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::{Client, Method, StatusCode};
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Write};
use std::path::PathBuf;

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
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show effective server mode and listener/upstream transport support
    Capabilities,
    /// Check whether the management API can reach its database
    Health,
    /// Show bounded runtime cache and UDP listener statistics
    Stats,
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
    /// Validate an export document and print its deterministic diff
    Validate {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = ImportModeArg::Create)]
        mode: ImportModeArg,
    },
    /// Apply a previously reviewed plan hash
    Apply {
        file: PathBuf,
        #[arg(long, value_enum)]
        mode: ImportModeArg,
        #[arg(long)]
        plan_hash: String,
        /// Required for --mode replace; use base_etag from the preview
        #[arg(long)]
        if_match: Option<String>,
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

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("rdns-admin: {error}");
        std::process::exit(1);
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
    let token = std::env::var("RDNS_API_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());
    if token.is_none() {
        anyhow::bail!("set RDNS_API_TOKEN in the environment");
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
            list_all(&client, &url, token, &params).await?
        } else {
            let mut params = params;
            params.extend(cursor.map(|value| ("cursor", value.to_string())));
            get_page(&client, &url, token, &params).await?
        };
        let stdout = io::stdout();
        let mut lock = stdout.lock();
        serde_json::to_writer_pretty(&mut lock, &value)?;
        writeln!(lock)?;
        return Ok(());
    }
    let client = http_client(&base, timeout)?;
    let (method, path, body, explicit_if_match) = match command {
        Command::Capabilities => (Method::GET, "/api/v1/capabilities".to_string(), None, None),
        Command::Health => (Method::GET, "/api/v1/health".to_string(), None, None),
        Command::Stats => (Method::GET, "/api/v1/runtime/stats".to_string(), None, None),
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
        Command::Zones { command } => match command {
            ZoneCommand::List { .. } => {
                unreachable!("lists are handled before generic request setup")
            }
            ZoneCommand::Get { name } => (Method::GET, zone_path(&name), None, None),
            ZoneCommand::Export { name } => (Method::GET, zone_export_path(&name), None, None),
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
        let mut request = client.get(format!("{base}{zone_path}"));
        if let Some(token) = token.as_deref() {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            let status = response.status();
            let request_id = header_request_id(&response);
            let bytes = response.bytes().await?;
            anyhow::bail!(
                "could not read current zone revision: API returned HTTP {status}: {}",
                api_error_text(&bytes, request_id.as_deref())
            );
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
    let mut request = client.request(method, format!("{base}{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(etag) = if_match {
        request = request.header(reqwest::header::IF_MATCH, etag);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await?;
    let status = response.status();
    let request_id = header_request_id(&response);
    let bytes = response.bytes().await?;
    if !status.is_success() {
        anyhow::bail!(
            "API returned HTTP {status}: {}",
            api_error_text(&bytes, request_id.as_deref())
        );
    }
    if status != StatusCode::NO_CONTENT && !bytes.is_empty() {
        let value: Value = serde_json::from_slice(&bytes)?;
        let stdout = io::stdout();
        let mut lock = stdout.lock();
        serde_json::to_writer_pretty(&mut lock, &value)?;
        writeln!(lock)?;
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
    message
}

/// Reads one page; any non-2xx status is an error carrying its HTTP status.
async fn get_page(
    client: &Client,
    url: &str,
    token: &str,
    params: &[(&'static str, String)],
) -> anyhow::Result<Value> {
    let response = client
        .get(url)
        .bearer_auth(token)
        .query(params)
        .send()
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
) -> anyhow::Result<Value> {
    let mut attempt = 1;
    loop {
        match list_pages(client, url, token, params).await {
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
) -> anyhow::Result<Vec<Value>> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut page_params = params.to_vec();
        page_params.extend(cursor.take().map(|cursor| ("cursor", cursor)));
        let page = get_page(client, url, token, &page_params).await?;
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
) -> anyhow::Result<()> {
    let (file, mode, apply_headers, path) = match command {
        ImportCommand::Validate { file, mode } => (
            file,
            mode,
            Vec::<(reqwest::header::HeaderName, String)>::new(),
            "validate",
        ),
        ImportCommand::Apply {
            file,
            mode,
            plan_hash,
            if_match,
        } => {
            let mut headers = vec![(
                reqwest::header::HeaderName::from_static("x-import-plan"),
                plan_hash,
            )];
            match mode {
                ImportModeArg::Create => headers.push((reqwest::header::IF_NONE_MATCH, "*".into())),
                ImportModeArg::Replace => headers.push((
                    reqwest::header::IF_MATCH,
                    if_match.ok_or_else(|| {
                        anyhow::anyhow!(
                            "--if-match from the reviewed preview is required for replace mode"
                        )
                    })?,
                )),
            }
            (file, mode, headers, "")
        }
    };
    let bytes = tokio::fs::read(&file).await?;
    if bytes.len() > 1024 * 1024 {
        anyhow::bail!("import document exceeds the 1 MiB request limit");
    }
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("import document is not valid JSON: {error}"))?;
    let endpoint = if path == "validate" {
        format!("{base}/api/v1/imports/validate?mode={}", mode.as_str())
    } else {
        format!("{base}/api/v1/imports?mode={}", mode.as_str())
    };
    let client = http_client(base, timeout)?;
    let mut request = client.post(endpoint).bearer_auth(token).json(&document);
    for (name, value) in apply_headers {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let request_id = header_request_id(&response);
    let body = response.bytes().await?;
    if !status.is_success() {
        anyhow::bail!(
            "API returned HTTP {status}: {}",
            api_error_text(&body, request_id.as_deref())
        );
    }
    let value: Value = serde_json::from_slice(&body)?;
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer_pretty(&mut lock, &value)?;
    writeln!(lock)?;
    Ok(())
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
fn records_path(zone: &str) -> String {
    format!("{}/records", zone_path(zone))
}
fn zone_export_path(zone: &str) -> String {
    format!("{}/export", zone_path(zone))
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
        Cli, Command, ImportCommand, ImportModeArg, RecordCommand, ZoneCommand, api_error_text,
        check_api_url, http_client, precondition_zone_path, zone_export_path, zone_path,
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
        assert!(matches!(parsed.command, Command::Stats));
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
}
