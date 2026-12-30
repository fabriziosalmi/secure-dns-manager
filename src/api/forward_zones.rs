//! Forward zones managed at runtime (`MGMT-018`, `MGMT-028`).
//!
//! An entry in PostgreSQL overrides the `[[resolver.forward_zones]]` entry of
//! the same name in the configuration file; deleting it puts the file's entry
//! back in force. One revision covers the whole collection. Every server on
//! the database polls it, so a change made through one reaches the others.

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::models::DeleteQuery;
use super::validation::canonical_dns_name;
use crate::auth::catalog_snapshot::{
    CatalogSnapshotState, SnapshotForwardZone, SnapshotForwardZones,
};
use crate::config::{
    DohForwarderConfig, DoqForwarderConfig, DotForwarderConfig, ForwardZoneConfig,
    ForwardZoneTransport,
};
use crate::protocol::name::DnsName;
use crate::resolver::Resolver;
use axum::Json;
use axum::extract::{Extension, State};
use axum::http::header::{ETAG, IF_MATCH};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// Every query is compared with each forward zone, so their number is bounded.
const MAX_FORWARD_ZONES: i64 = 256;
const MAX_FORWARDERS: usize = 16;
const DEFAULT_DOH_PATH: &str = "/dns-query";
const POLL_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Transport {
    Plain,
    Dot,
    Doh,
    Doq,
}

impl Transport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Plain => 53,
            Self::Dot | Self::Doq => 853,
            Self::Doh => 443,
        }
    }
}

/// One upstream server, as sent and as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ForwarderInput {
    address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PutForwardZone {
    transport: Transport,
    forwarders: Vec<ForwarderInput>,
    #[serde(default = "validated")]
    dnssec: bool,
}

fn validated() -> bool {
    true
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(super) struct ForwarderDto {
    address: String,
    server_name: Option<String>,
    path: Option<String>,
    /// The configuration file names a CA file for this server. The API can
    /// neither set nor read that path.
    custom_ca: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct ForwardZoneDto {
    name: String,
    transport: Transport,
    forwarders: Vec<ForwarderDto>,
    dnssec: bool,
    source: &'static str,
    overrides_config_file: bool,
    updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct ForwardZonesDocumentDto {
    revision: i64,
    /// The revision this server's resolver uses.
    applied_revision: i64,
    etag: String,
    /// `false` when this server does not run a resolver.
    resolver_enabled: bool,
    items: Vec<ForwardZoneDto>,
}

#[derive(sqlx::FromRow)]
struct StoredForwardZone {
    name: String,
    transport: String,
    forwarders: Value,
    dnssec: bool,
    updated_at: String,
}

const SELECT_STORED: &str = r#"SELECT name, transport, forwarders, dnssec,
    to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at
    FROM forward_zones ORDER BY name COLLATE "C""#;

impl From<&StoredForwardZone> for SnapshotForwardZone {
    fn from(row: &StoredForwardZone) -> Self {
        Self {
            name: row.name.clone(),
            transport: row.transport.clone(),
            forwarders: row.forwarders.clone(),
            dnssec: row.dnssec,
        }
    }
}

impl From<&SnapshotForwardZone> for StoredForwardZone {
    fn from(zone: &SnapshotForwardZone) -> Self {
        Self {
            name: zone.name.clone(),
            transport: zone.transport.clone(),
            forwarders: zone.forwarders.clone(),
            dnssec: zone.dnssec,
            updated_at: String::new(),
        }
    }
}

impl StoredForwardZone {
    fn config(&self) -> anyhow::Result<ForwardZoneConfig> {
        let transport: Transport = serde_json::from_value(json!(self.transport))?;
        let forwarders: Vec<ForwarderInput> = serde_json::from_value(self.forwarders.clone())?;
        Ok(zone_config(&self.name, transport, &forwarders, self.dnssec))
    }
}

/// Brings the resolver's forward zones in line with the configuration file
/// and the database.
#[derive(Clone)]
pub(crate) struct ForwardZoneControl {
    resolver: Option<Resolver>,
    config_file: Arc<[ForwardZoneConfig]>,
    /// The revision in force. Held while a change is applied.
    applied: Arc<tokio::sync::Mutex<i64>>,
    /// Where the stored rows in force are kept for the catalog snapshot.
    snapshot: Option<Arc<CatalogSnapshotState>>,
}

impl ForwardZoneControl {
    pub(crate) fn new(resolver: Option<Resolver>, config_file: &[ForwardZoneConfig]) -> Self {
        Self {
            resolver,
            config_file: Arc::from(config_file),
            applied: Arc::new(tokio::sync::Mutex::new(0)),
            snapshot: None,
        }
    }

    /// Keep the stored rows in force in `state` for the catalog snapshot.
    pub(crate) fn with_snapshot(mut self, state: Arc<CatalogSnapshotState>) -> Self {
        self.snapshot = Some(state);
        self
    }

    /// Put the forward zones of a catalog snapshot in force, before any
    /// listener answers, when PostgreSQL is unreachable at startup.
    pub(crate) async fn apply_snapshot(
        &self,
        forward_zones: Option<&SnapshotForwardZones>,
    ) -> anyhow::Result<()> {
        let mut applied = self.applied.lock().await;
        let stored: Vec<StoredForwardZone> = forward_zones
            .map(|zones| zones.items.iter().map(StoredForwardZone::from).collect())
            .unwrap_or_default();
        if let Some(resolver) = &self.resolver {
            resolver.set_forward_zones(&effective(&self.config_file, &stored)?)?;
        }
        // 0 is below every stored revision: the first sync with PostgreSQL
        // applies the database rows whatever the snapshot held.
        *applied = 0;
        Ok(())
    }

    /// Apply the stored forward zones if their revision is not in force yet.
    /// The revision is read first: rows newer than it are applied again later.
    pub(crate) async fn sync(&self, pool: &PgPool) -> anyhow::Result<()> {
        let mut applied = self.applied.lock().await;
        let revision: i64 =
            sqlx::query_scalar("SELECT revision FROM forward_zones_meta WHERE singleton = 1")
                .fetch_one(pool)
                .await?;
        if *applied == revision {
            return Ok(());
        }
        if self.resolver.is_some() || self.snapshot.is_some() {
            let stored = sqlx::query_as::<_, StoredForwardZone>(SELECT_STORED)
                .fetch_all(pool)
                .await?;
            if let Some(resolver) = &self.resolver {
                resolver.set_forward_zones(&effective(&self.config_file, &stored)?)?;
            }
            if let Some(state) = &self.snapshot {
                state.record_forward_zones(SnapshotForwardZones {
                    revision,
                    items: stored.iter().map(SnapshotForwardZone::from).collect(),
                });
            }
        }
        *applied = revision;
        Ok(())
    }

    /// Keep following the database. A failure leaves the zones in force.
    pub(crate) async fn poll(self, pool: PgPool) {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if let Err(error) = self.sync(&pool).await {
                tracing::warn!(%error, "could not load the forward zones; keeping those in force");
            }
        }
    }
}

/// The canonical name that decides whether two entries are the same zone.
fn zone_key(name: &str) -> String {
    let name = name.trim();
    DnsName::from_str(name).map_or_else(
        |_| name.to_ascii_lowercase(),
        |name| name.to_presentation().to_ascii_lowercase(),
    )
}

/// The file's entries that no stored entry overrides, then the stored ones.
fn effective(
    config_file: &[ForwardZoneConfig],
    stored: &[StoredForwardZone],
) -> anyhow::Result<Vec<ForwardZoneConfig>> {
    let mut zones: Vec<_> = config_file
        .iter()
        .filter(|zone| !stored.iter().any(|row| row.name == zone_key(&zone.name)))
        .cloned()
        .collect();
    for row in stored {
        zones.push(row.config()?);
    }
    Ok(zones)
}

fn zone_config(
    name: &str,
    transport: Transport,
    forwarders: &[ForwarderInput],
    dnssec: bool,
) -> ForwardZoneConfig {
    let mut config = ForwardZoneConfig {
        name: name.to_string(),
        forwarders: Vec::new(),
        dot_forwarders: Vec::new(),
        doh_forwarders: Vec::new(),
        doq_forwarders: Vec::new(),
        dnssec,
    };
    for forwarder in forwarders {
        let address = forwarder.address.clone();
        let server_name = forwarder.server_name.clone().unwrap_or_default();
        match transport {
            Transport::Plain => config.forwarders.push(address),
            Transport::Dot => config.dot_forwarders.push(DotForwarderConfig {
                address,
                server_name,
                ca_file: None,
            }),
            Transport::Doh => config.doh_forwarders.push(DohForwarderConfig {
                address,
                server_name,
                path: forwarder
                    .path
                    .clone()
                    .unwrap_or_else(|| DEFAULT_DOH_PATH.to_string()),
                ca_file: None,
            }),
            Transport::Doq => config.doq_forwarders.push(DoqForwarderConfig {
                address,
                server_name,
                ca_file: None,
            }),
        }
    }
    config
}

fn zone_dto(
    config: &ForwardZoneConfig,
    source: &'static str,
    overrides_config_file: bool,
    updated_at: Option<String>,
) -> anyhow::Result<ForwardZoneDto> {
    let encrypted = |address: anyhow::Result<SocketAddr>,
                     server_name: &str,
                     path: Option<&String>,
                     custom_ca: bool| {
        Ok::<_, anyhow::Error>(ForwarderDto {
            address: address?.to_string(),
            server_name: Some(server_name.trim().to_string()),
            path: path.cloned(),
            custom_ca,
        })
    };
    let (transport, forwarders) = match config.transport()? {
        ForwardZoneTransport::Plain(servers) => (
            Transport::Plain,
            servers
                .iter()
                .map(|server| {
                    Ok(ForwarderDto {
                        address: parse_address(server, Transport::Plain.default_port())
                            .ok_or_else(|| anyhow::anyhow!("invalid forwarder address"))?
                            .to_string(),
                        server_name: None,
                        path: None,
                        custom_ca: false,
                    })
                })
                .collect::<anyhow::Result<_>>()?,
        ),
        ForwardZoneTransport::Dot(servers) => (
            Transport::Dot,
            servers
                .iter()
                .map(|s| encrypted(s.socket_addr(), &s.server_name, None, s.ca_file.is_some()))
                .collect::<anyhow::Result<_>>()?,
        ),
        ForwardZoneTransport::Doh(servers) => (
            Transport::Doh,
            servers
                .iter()
                .map(|s| {
                    encrypted(
                        s.socket_addr(),
                        &s.server_name,
                        Some(&s.path),
                        s.ca_file.is_some(),
                    )
                })
                .collect::<anyhow::Result<_>>()?,
        ),
        ForwardZoneTransport::Doq(servers) => (
            Transport::Doq,
            servers
                .iter()
                .map(|s| encrypted(s.socket_addr(), &s.server_name, None, s.ca_file.is_some()))
                .collect::<anyhow::Result<_>>()?,
        ),
    };
    Ok(ForwardZoneDto {
        name: zone_key(&config.name),
        transport,
        forwarders,
        dnssec: config.dnssec,
        source,
        overrides_config_file,
        updated_at,
    })
}

fn items(
    config_file: &[ForwardZoneConfig],
    stored: Vec<StoredForwardZone>,
) -> anyhow::Result<Vec<ForwardZoneDto>> {
    // Keyed by name: like the resolver, a repeated file entry counts once,
    // and the last one wins.
    let mut items = BTreeMap::new();
    for zone in config_file {
        items.insert(
            zone_key(&zone.name),
            zone_dto(zone, "config_file", false, None)?,
        );
    }
    for row in stored {
        let config = row.config()?;
        let overrides = items.contains_key(&row.name);
        items.insert(
            row.name,
            zone_dto(&config, "database", overrides, Some(row.updated_at))?,
        );
    }
    Ok(items.into_values().collect())
}

fn etag(revision: i64) -> String {
    format!("\"forward-zones-revision-{revision}\"")
}

async fn document(state: &ApiState) -> Result<Response, ApiError> {
    let control = &state.forward_zones;
    let applied_revision = *control.applied.lock().await;
    let revision: i64 =
        sqlx::query_scalar("SELECT revision FROM forward_zones_meta WHERE singleton = 1")
            .fetch_one(&state.pool)
            .await
            .map_err(ApiError::internal)?;
    let stored = sqlx::query_as::<_, StoredForwardZone>(SELECT_STORED)
        .fetch_all(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    let etag = etag(revision);
    let header = HeaderValue::from_str(&etag).map_err(ApiError::internal)?;
    let mut response = Json(ForwardZonesDocumentDto {
        revision,
        applied_revision,
        etag,
        resolver_enabled: control.resolver.is_some(),
        items: items(&control.config_file, stored).map_err(ApiError::internal)?,
    })
    .into_response();
    response.headers_mut().insert(ETAG, header);
    Ok(response)
}

pub(super) async fn list_forward_zones(
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    document(&state).await
}

pub(super) async fn put_forward_zone(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiPath(zone): ApiPath<String>,
    headers: HeaderMap,
    ApiJson(input): ApiJson<PutForwardZone>,
) -> Result<Response, ApiError> {
    let name = canonical_dns_name(&zone, false).map_err(|error| error.with_field("name"))?;
    let Some(resolver) = &state.forward_zones.resolver else {
        return Err(ApiError::conflict(
            ErrorCode::ResolverDisabled,
            "this server does not run a resolver, so it cannot forward a zone",
        ));
    };
    let forwarders = validate_forwarders(input.transport, input.forwarders)?;
    resolver
        .check_forward_zone(&zone_config(
            &name,
            input.transport,
            &forwarders,
            input.dnssec,
        ))
        .map_err(ApiError::internal)?;
    let stored_forwarders = serde_json::to_value(&forwarders).map_err(ApiError::internal)?;

    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    require_revision(&mut tx, &headers).await?;
    let previous = stored_zone(&mut tx, &name).await?;
    let unchanged = previous.as_ref().is_some_and(|row| {
        row.transport == input.transport.as_str()
            && row.forwarders == stored_forwarders
            && row.dnssec == input.dnssec
    });
    if !unchanged {
        if previous.is_none() {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM forward_zones")
                .fetch_one(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
            if count >= MAX_FORWARD_ZONES {
                return Err(ApiError::conflict(
                    ErrorCode::ForwardZoneLimitExceeded,
                    format!("at most {MAX_FORWARD_ZONES} forward zones can be stored"),
                )
                .with_param("max", MAX_FORWARD_ZONES));
            }
        }
        sqlx::query(
            r#"INSERT INTO forward_zones (name, transport, forwarders, dnssec, updated_by)
               VALUES ($1, $2, $3, $4, $5)
               ON CONFLICT (name) DO UPDATE
               SET transport = EXCLUDED.transport,
                   forwarders = EXCLUDED.forwarders,
                   dnssec = EXCLUDED.dnssec,
                   updated_by = EXCLUDED.updated_by,
                   updated_at = NOW()"#,
        )
        .bind(&name)
        .bind(input.transport.as_str())
        .bind(&stored_forwarders)
        .bind(input.dnssec)
        .bind(ctx.principal_id.as_ref())
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        let after = json!({
            "transport": input.transport,
            "forwarders": stored_forwarders,
            "dnssec": input.dnssec,
        });
        commit_change(tx, &state, &ctx, &name, previous, Some(after)).await?;
    }
    document(&state).await
}

pub(super) async fn delete_forward_zone(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiPath(zone): ApiPath<String>,
    ApiQuery(query): ApiQuery<DeleteQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    super::zones::check_zone_delete_confirmation(&zone, query.confirm.as_deref())?;
    let name = canonical_dns_name(&zone, false).map_err(|error| error.with_field("name"))?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    require_revision(&mut tx, &headers).await?;
    let Some(previous) = stored_zone(&mut tx, &name).await? else {
        return Err(
            if state
                .forward_zones
                .config_file
                .iter()
                .any(|zone| zone_key(&zone.name) == name)
            {
                ApiError::conflict(
                    ErrorCode::ForwardZoneFromConfigFile,
                    "this forward zone is set in the configuration file; remove it there",
                )
            } else {
                ApiError::not_found(ErrorCode::ForwardZoneNotFound, "forward zone not found")
            },
        );
    };
    sqlx::query("DELETE FROM forward_zones WHERE name = $1")
        .bind(&name)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    commit_change(tx, &state, &ctx, &name, Some(previous), None).await?;
    document(&state).await
}

/// Lock the collection and compare its revision with `If-Match`.
async fn require_revision(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let supplied = headers.get(IF_MATCH).ok_or_else(|| {
        ApiError::precondition_required(
            "If-Match",
            "If-Match is required; read GET /api/v1/forward-zones first",
        )
    })?;
    let revision: i64 = sqlx::query_scalar(
        "SELECT revision FROM forward_zones_meta WHERE singleton = 1 FOR UPDATE",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::internal)?;
    if supplied.as_bytes() != etag(revision).as_bytes() {
        return Err(ApiError::precondition_failed(
            ErrorCode::PreconditionFailed,
            "the forward zones changed; reload GET /api/v1/forward-zones and retry",
        ));
    }
    Ok(())
}

async fn stored_zone(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    name: &str,
) -> Result<Option<StoredForwardZone>, ApiError> {
    sqlx::query_as::<_, StoredForwardZone>(
        "SELECT name, transport, forwarders, dnssec, updated_at::TEXT AS updated_at FROM forward_zones WHERE name = $1",
    )
    .bind(name)
    .fetch_optional(&mut **tx)
    .await
    .map_err(ApiError::internal)
}

/// Advance the revision, audit the change, commit and put it in force.
async fn commit_change(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    state: &ApiState,
    ctx: &RequestContext,
    name: &str,
    before: Option<StoredForwardZone>,
    after: Option<Value>,
) -> Result<(), ApiError> {
    let revision: i64 = sqlx::query_scalar(
        "UPDATE forward_zones_meta SET revision = revision + 1 WHERE singleton = 1 RETURNING revision",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let action = match (&before, &after) {
        (None, _) => "forward_zone.create",
        (Some(_), Some(_)) => "forward_zone.update",
        (Some(_), None) => "forward_zone.delete",
    };
    let before = before.map(|row| {
        json!({
            "transport": row.transport,
            "forwarders": row.forwarders,
            "dnssec": row.dnssec,
        })
    });
    audit::record(
        &mut tx,
        ctx,
        AuditEventRecord {
            action,
            resource_type: "forward_zone",
            resource_name: name,
            zone_name: "",
            zone_revision: Some(revision),
            detail: json!({ "before": before, "after": after, "revision": revision }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;
    // The change is stored: a failure here must not read as a refused write.
    // `applied_revision` shows it, and the poll tries again.
    if let Err(error) = state.forward_zones.sync(&state.pool).await {
        tracing::error!(%error, "a stored forward zone change is not in force yet");
    }
    Ok(())
}

/// `index` is 0-based like the field path; the params count from 1.
fn invalid_forwarder(index: usize, name: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::bad_request(ErrorCode::InvalidForwarder, message)
        .with_field(format!("forwarders.{index}.{name}"))
        .with_param("forwarder", index + 1)
        .with_param("forwarder_field", name)
}

fn parse_address(address: &str, default_port: u16) -> Option<SocketAddr> {
    let address = address.trim();
    address.parse().ok().or_else(|| {
        address
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, default_port))
    })
}

/// The forwarders in canonical form: an address with its port, and only the
/// fields that the transport uses.
fn validate_forwarders(
    transport: Transport,
    forwarders: Vec<ForwarderInput>,
) -> Result<Vec<ForwarderInput>, ApiError> {
    if forwarders.is_empty() || forwarders.len() > MAX_FORWARDERS {
        return Err(ApiError::out_of_range(
            1,
            MAX_FORWARDERS as i64,
            format!("give 1 to {MAX_FORWARDERS} forwarders"),
        )
        .with_field("forwarders"));
    }
    let mut canonical: Vec<ForwarderInput> = Vec::new();
    for (index, forwarder) in forwarders.into_iter().enumerate() {
        let address = parse_address(&forwarder.address, transport.default_port())
            .filter(|address| {
                address.port() != 0
                    && !address.ip().is_unspecified()
                    && !address.ip().is_multicast()
            })
            .ok_or_else(|| {
                invalid_forwarder(
                    index,
                    "address",
                    "the address must be an IP address, or IP:port",
                )
            })?;
        // RFC 7858 §3.1, RFC 9250 §4.1.1
        if matches!(transport, Transport::Dot | Transport::Doq) && address.port() == 53 {
            return Err(invalid_forwarder(
                index,
                "address",
                "DNS over TLS and DNS over QUIC must not use port 53; the default is 853",
            ));
        }
        let given = |value: Option<String>| {
            value
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };
        let server_name = given(forwarder.server_name);
        let path = given(forwarder.path);
        match (transport, &server_name) {
            (Transport::Plain, Some(_)) => {
                return Err(invalid_forwarder(
                    index,
                    "server_name",
                    "only an encrypted transport uses server_name",
                ));
            }
            (Transport::Dot | Transport::Doh | Transport::Doq, None) => {
                return Err(invalid_forwarder(
                    index,
                    "server_name",
                    "an encrypted transport needs server_name, the name in the server's certificate",
                ));
            }
            (_, Some(name)) if rustls::pki_types::ServerName::try_from(name.as_str()).is_err() => {
                return Err(invalid_forwarder(
                    index,
                    "server_name",
                    "server_name is not a valid TLS server name",
                ));
            }
            _ => {}
        }
        let path = match (transport, path) {
            (Transport::Doh, path) => {
                let path = path.unwrap_or_else(|| DEFAULT_DOH_PATH.to_string());
                if crate::config::validate_doh_path(&path).is_err() {
                    return Err(invalid_forwarder(
                        index,
                        "path",
                        "path must be an absolute URL path such as /dns-query",
                    ));
                }
                Some(path)
            }
            (_, Some(_)) => {
                return Err(invalid_forwarder(
                    index,
                    "path",
                    "only DNS over HTTPS uses path",
                ));
            }
            (_, None) => None,
        };
        let forwarder = ForwarderInput {
            address: address.to_string(),
            server_name,
            path,
        };
        if canonical.contains(&forwarder) {
            return Err(invalid_forwarder(
                index,
                "address",
                "this forwarder is listed twice",
            ));
        }
        canonical.push(forwarder);
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forwarder(address: &str, server_name: Option<&str>, path: Option<&str>) -> ForwarderInput {
        ForwarderInput {
            address: address.into(),
            server_name: server_name.map(Into::into),
            path: path.map(Into::into),
        }
    }

    fn stored(name: &str, address: &str) -> StoredForwardZone {
        StoredForwardZone {
            name: name.into(),
            transport: "plain".into(),
            forwarders: json!([{ "address": address }]),
            dnssec: false,
            updated_at: "2026-12-24T00:00:00.000000Z".into(),
        }
    }

    #[test]
    fn forwarders_are_stored_with_their_port_and_only_the_fields_of_the_transport() {
        for (transport, input, expected) in [
            (
                Transport::Plain,
                forwarder(" 192.0.2.1 ", None, None),
                forwarder("192.0.2.1:53", None, None),
            ),
            (
                Transport::Plain,
                forwarder("[2001:db8::1]:5353", Some(" "), None),
                forwarder("[2001:db8::1]:5353", None, None),
            ),
            (
                Transport::Dot,
                forwarder("2001:db8::1", Some("dns.example"), None),
                forwarder("[2001:db8::1]:853", Some("dns.example"), None),
            ),
            (
                Transport::Doh,
                forwarder("192.0.2.1", Some("dns.example"), None),
                forwarder("192.0.2.1:443", Some("dns.example"), Some("/dns-query")),
            ),
        ] {
            assert_eq!(
                validate_forwarders(transport, vec![input]).unwrap(),
                [expected]
            );
        }
    }

    #[test]
    fn an_unusable_forwarder_is_refused_and_named() {
        let good = || forwarder("192.0.2.1", None, None);
        for (transport, bad, field) in [
            (
                Transport::Plain,
                forwarder("dns.example", None, None),
                "address",
            ),
            (
                Transport::Plain,
                forwarder("192.0.2.1:0", None, None),
                "address",
            ),
            (
                Transport::Plain,
                forwarder("0.0.0.0", None, None),
                "address",
            ),
            (
                Transport::Plain,
                forwarder("224.0.0.1", None, None),
                "address",
            ),
            (
                Transport::Plain,
                forwarder("192.0.2.1:53", None, None),
                "address",
            ),
            (
                Transport::Plain,
                forwarder("192.0.2.2", Some("dns.example"), None),
                "server_name",
            ),
            (
                Transport::Plain,
                forwarder("192.0.2.2", None, Some("/dns-query")),
                "path",
            ),
        ] {
            let error = validate_forwarders(transport, vec![good(), bad]).unwrap_err();
            assert_eq!(
                error.field(),
                Some(format!("forwarders.1.{field}").as_str())
            );
        }
        for (transport, bad, field) in [
            (Transport::Dot, good(), "server_name"),
            (
                Transport::Doq,
                forwarder("192.0.2.1", Some("not a name"), None),
                "server_name",
            ),
            (
                Transport::Doq,
                forwarder("192.0.2.1:53", Some("dns.example"), None),
                "address",
            ),
            (
                Transport::Doh,
                forwarder("192.0.2.1", Some("dns.example"), Some("dns-query")),
                "path",
            ),
        ] {
            let error = validate_forwarders(transport, vec![bad]).unwrap_err();
            assert_eq!(
                error.field(),
                Some(format!("forwarders.0.{field}").as_str())
            );
        }
        assert!(validate_forwarders(Transport::Plain, Vec::new()).is_err());
        let many = (1..=17)
            .map(|n| forwarder(&format!("192.0.2.{n}"), None, None))
            .collect();
        assert!(validate_forwarders(Transport::Plain, many).is_err());
    }

    #[test]
    fn a_stored_zone_overrides_the_file_entry_of_the_same_name() {
        let file = [
            zone_config(
                "Corp.Example",
                Transport::Plain,
                &[forwarder("192.0.2.1", None, None)],
                true,
            ),
            zone_config(
                "other.example.",
                Transport::Plain,
                &[forwarder("192.0.2.2", None, None)],
                true,
            ),
        ];
        let rows = || {
            vec![
                stored("corp.example.", "192.0.2.9:53"),
                stored("new.example.", "192.0.2.8:53"),
            ]
        };
        let zones = effective(&file, &rows()).unwrap();
        let summary: Vec<_> = zones
            .iter()
            .map(|zone| (zone.name.as_str(), zone.forwarders[0].as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("other.example.", "192.0.2.2"),
                ("corp.example.", "192.0.2.9:53"),
                ("new.example.", "192.0.2.8:53"),
            ]
        );
        let listed: Vec<_> = items(&file, rows())
            .unwrap()
            .into_iter()
            .map(|zone| {
                (
                    zone.name,
                    zone.source,
                    zone.overrides_config_file,
                    zone.forwarders[0].address.clone(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                (
                    "corp.example.".to_string(),
                    "database",
                    true,
                    "192.0.2.9:53".to_string()
                ),
                (
                    "new.example.".to_string(),
                    "database",
                    false,
                    "192.0.2.8:53".to_string()
                ),
                (
                    "other.example.".to_string(),
                    "config_file",
                    false,
                    "192.0.2.2:53".to_string()
                ),
            ]
        );
    }
}
