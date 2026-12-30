use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{EnvFilter, fmt};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,

    #[serde(default)]
    pub listeners: ListenersConfig,

    #[serde(default)]
    pub cache: CacheConfig,

    #[serde(default)]
    pub limits: LimitsConfig,

    #[serde(default)]
    pub resolver: ResolverConfig,

    #[serde(default)]
    pub authoritative: AuthoritativeConfig,

    #[serde(default)]
    pub control: ControlConfig,

    #[serde(default)]
    pub metrics: MetricsConfig,

    #[serde(default)]
    pub logging: LoggingConfig,

    #[serde(default)]
    pub security: SecurityConfig,

    #[serde(default)]
    pub rpz: RpzConfig,

    #[serde(default)]
    pub edns: EdnsConfig,

    #[serde(default)]
    pub api: ApiConfig,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ApiRole {
    Admin,
    ReadOnly,
}

impl ApiRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::ReadOnly => "readonly",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTokenConfig {
    /// Stable principal label recorded in audit events (1..=64 safe ASCII chars).
    pub id: String,
    /// Access level granted to this bearer token ("admin" or "readonly").
    pub role: ApiRole,
    /// Environment variable holding the bearer token secret (>= 32 bytes).
    pub token_env: String,
    /// Optional Unix timestamp (seconds) after which this token is rejected with 401.
    #[serde(default)]
    pub expires_at_unix: Option<u64>,
    /// When true, this token is immediately rejected with 401 without removing its entry.
    #[serde(default)]
    pub revoked: bool,
    /// Optional zone allowlist restricting this token to the named zones (empty = global).
    #[serde(default)]
    pub zones: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_api_addr")]
    pub address: SocketAddr,

    #[serde(default = "default_api_token_env")]
    pub token_env: String,

    /// Principal label recorded in audit events for the primary admin token (`SEC-010`).
    #[serde(default = "default_api_operator_id")]
    pub operator_id: String,

    /// Additional bearer tokens for read-only consumers or zero-downtime key rotation.
    #[serde(default)]
    pub tokens: Vec<ApiTokenConfig>,

    /// The API has no TLS. A non-loopback address carries the bearer token
    /// in plain HTTP, so it must be acknowledged as deployment policy (for
    /// example a container port reachable only by a TLS-terminating proxy).
    #[serde(default)]
    pub allow_plain_http_network: bool,

    /// Sign-in to the web UI through an OpenID Connect provider (`SEC-015`).
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
}

/// The page of the web UI that the identity provider sends the browser back to.
pub const OIDC_CALLBACK_PATH: &str = "/login/callback";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Issuer URL, exactly as the provider's discovery document states it.
    pub issuer: String,
    pub client_id: String,
    /// Environment variable holding the client secret. Without it the server
    /// is a public client, protected by PKCE alone.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// Public URL of the web UI followed by `/login/callback`.
    pub redirect_uri: String,
    /// Name of the provider on the sign-in button.
    #[serde(default = "default_oidc_display_name")]
    pub display_name: String,
    /// Scopes requested in addition to `openid`.
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// Claim holding the groups of the user: a string or a list of strings.
    #[serde(default = "default_oidc_groups_claim")]
    pub groups_claim: String,
    /// Claim that names the user in the audit log.
    #[serde(default = "default_oidc_username_claim")]
    pub username_claim: String,
    /// Lifetime of a session. A change of groups at the provider takes effect
    /// at the next sign-in, so this also bounds how long an old role lasts.
    #[serde(default = "default_oidc_session_minutes")]
    pub session_minutes: u32,
    /// PEM bundle for a provider behind a private CA (default: the system's).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// What each group may do. A user in none of them cannot sign in.
    pub roles: Vec<OidcRoleConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcRoleConfig {
    pub group: String,
    pub role: ApiRole,
    /// The zones the role applies to; leave it out for the whole server.
    #[serde(default)]
    pub zones: Option<Vec<String>>,
}

fn default_oidc_display_name() -> String {
    "SSO".to_string()
}

fn default_oidc_scopes() -> Vec<String> {
    vec!["profile".to_string(), "email".to_string()]
}

fn default_oidc_groups_claim() -> String {
    "groups".to_string()
}

fn default_oidc_username_claim() -> String {
    "preferred_username".to_string()
}

const fn default_oidc_session_minutes() -> u32 {
    480
}

/// A URL that carries sign-in codes or secrets: HTTPS, or HTTP to this host.
pub(crate) fn is_https_or_loopback(url: &reqwest::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }),
        _ => false,
    }
}

/// An empty or root entry would widen a zone-limited role to every zone.
fn validate_zone_scope(what: &str, zones: &[String]) -> anyhow::Result<()> {
    for zone in zones {
        let name = zone.trim().trim_end_matches('.');
        if name.is_empty() || crate::protocol::name::DnsName::from_str(name).is_err() {
            anyhow::bail!("{what}: zones entry {zone:?} is not a zone name");
        }
    }
    Ok(())
}

impl OidcConfig {
    fn validate(&self) -> anyhow::Result<()> {
        let url = |field: &str, value: &str| -> anyhow::Result<reqwest::Url> {
            let url = reqwest::Url::parse(value)
                .map_err(|error| anyhow::anyhow!("api.oidc.{field} {value:?}: {error}"))?;
            if !is_https_or_loopback(&url) {
                anyhow::bail!("api.oidc.{field} {value:?} must be an https:// URL");
            }
            if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
                anyhow::bail!(
                    "api.oidc.{field} {value:?} must have no query, fragment or user name"
                );
            }
            Ok(url)
        };
        url("issuer", &self.issuer)?;
        if url("redirect_uri", &self.redirect_uri)?.path() != OIDC_CALLBACK_PATH {
            anyhow::bail!(
                "api.oidc.redirect_uri must be the public URL of the web UI followed by \
                 {OIDC_CALLBACK_PATH}"
            );
        }
        for (field, value) in [
            ("client_id", &self.client_id),
            ("display_name", &self.display_name),
            ("groups_claim", &self.groups_claim),
            ("username_claim", &self.username_claim),
        ] {
            if value.trim().is_empty() {
                anyhow::bail!("api.oidc.{field} must not be empty");
            }
        }
        for scope in &self.scopes {
            if scope.is_empty() || scope.contains(char::is_whitespace) {
                anyhow::bail!("api.oidc.scopes entry {scope:?} is not one scope");
            }
        }
        if !(5..=1440).contains(&self.session_minutes) {
            anyhow::bail!("api.oidc.session_minutes must be between 5 and 1440");
        }
        if self.roles.is_empty() {
            anyhow::bail!("api.oidc needs at least one [[api.oidc.roles]] entry");
        }
        for entry in &self.roles {
            if entry.group.is_empty() {
                anyhow::bail!("api.oidc.roles: group must not be empty");
            }
            if let Some(zones) = &entry.zones {
                let what = format!("api.oidc.roles group {:?}", entry.group);
                if zones.is_empty() {
                    anyhow::bail!(
                        "{what}: zones is empty; name zones, or leave it out for the whole server"
                    );
                }
                validate_zone_scope(&what, zones)?;
            }
        }
        Ok(())
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: default_api_addr(),
            token_env: default_api_token_env(),
            operator_id: default_api_operator_id(),
            tokens: Vec::new(),
            allow_plain_http_network: false,
            oidc: None,
        }
    }
}

fn is_valid_principal_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl ApiConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.enabled && !self.address.ip().is_loopback() && !self.allow_plain_http_network {
            anyhow::bail!(
                "api.address {} is not loopback and the management API has no TLS; bind it to \
                 loopback behind a TLS proxy, or set api.allow_plain_http_network = true when \
                 deployment policy restricts the network (for example a container port reachable \
                 only by the proxy)",
                self.address
            );
        }
        if !is_valid_principal_id(&self.operator_id) {
            anyhow::bail!(
                "api.operator_id {:?} must be 1..=64 ASCII alphanumeric, '.', '_' or '-' characters",
                self.operator_id
            );
        }
        let mut seen_ids = std::collections::HashSet::new();
        seen_ids.insert(self.operator_id.as_str());
        for entry in &self.tokens {
            if !is_valid_principal_id(&entry.id) {
                anyhow::bail!(
                    "api.tokens id {:?} must be 1..=64 ASCII alphanumeric, '.', '_' or '-' characters",
                    entry.id
                );
            }
            if entry.token_env.trim().is_empty() {
                anyhow::bail!(
                    "api.tokens entry '{}' must specify a non-empty token_env",
                    entry.id
                );
            }
            if !seen_ids.insert(entry.id.as_str()) {
                anyhow::bail!(
                    "api.tokens id '{}' duplicates another configured principal id",
                    entry.id
                );
            }
            validate_zone_scope(&format!("api.tokens entry '{}'", entry.id), &entry.zones)?;
        }
        if let Some(oidc) = &self.oidc {
            oidc.validate()?;
        }
        Ok(())
    }
}

fn default_api_addr() -> SocketAddr {
    "127.0.0.1:8080".parse().expect("valid default API address")
}

fn default_api_token_env() -> String {
    "RDNS_API_TOKEN".to_string()
}

fn default_api_operator_id() -> String {
    "admin".to_string()
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdnsConfig {
    /// UDP payload size we advertise on OPT records — both on responses
    /// (telling clients how big an answer they can send us over UDP) and on
    /// outbound recursive queries (telling upstreams how big a response we
    /// can receive). 1232 is the DNS Flag Day 2020 recommendation. Values
    /// below 512 are clamped — RFC 6891 requires an EDNS responder to
    /// accept at least 512.
    #[serde(default = "default_edns_udp_payload_size")]
    pub udp_payload_size: u16,

    /// Enable RFC 7873 / RFC 9018 interoperable DNS Cookies (SipHash-2-4).
    /// Responses include a COOKIE option only when the client query carried one,
    /// and the resolver sends cookies to upstream servers over UDP and TCP.
    /// When false, the option is ignored and never sent.
    #[serde(default = "default_true")]
    pub cookies_enabled: bool,

    /// When true, UDP queries carrying a client-only or invalid server cookie
    /// receive `BADCOOKIE` (extended RCODE 23) with a fresh server cookie.
    /// TCP and DoT queries are never rejected with `BADCOOKIE` per RFC 7873 §5.2.3.
    #[serde(default)]
    pub cookies_require_valid: bool,

    /// Optional 128-bit (32-hex-char) RFC 9018 server cookie secret for anycast
    /// clusters. Supports `env:VAR_NAME`. When omitted (and `RDNS_COOKIE_SECRET`
    /// is unset), a random secret is generated at startup and replaced within
    /// a day. A configured secret is replaced by the operator.
    #[serde(default)]
    pub cookie_secret: Option<String>,

    /// Optional previous 128-bit (32-hex-char) server cookie secret for
    /// zero-downtime key rollover across anycast nodes (RFC 9018 §5).
    /// Supports `env:VAR_NAME` or `RDNS_COOKIE_PREVIOUS_SECRET`.
    #[serde(default)]
    pub cookie_previous_secret: Option<String>,

    /// Optional RFC 5001 Name Server Identifier (NSID) returned when clients
    /// send an NSID EDNS option. Disabled (`None`) by default so internal
    /// hostnames are never disclosed unless explicitly configured.
    #[serde(default)]
    pub nsid: Option<String>,

    /// Enable RFC 7828 `edns-tcp-keepalive` responses on TCP and DoT listeners.
    /// Never emitted over UDP (RFC 7828 §3.3.1).
    #[serde(default = "default_true")]
    pub tcp_keepalive_enabled: bool,

    /// Enable RFC 8914 Extended DNS Error (EDE) options on EDNS responses.
    #[serde(default = "default_true")]
    pub extended_dns_errors: bool,

    /// Opt-in RFC 7871 EDNS Client Subnet (ECS) support: strict query validation,
    /// outbound ECS forwarding (privacy-clamped), cache splitting with scope
    /// tracking, and subnet-aware authoritative views. Disabled by default.
    #[serde(default)]
    pub ecs_enabled: bool,

    /// Maximum IPv4 prefix length sent in outbound ECS queries (0..=32, default 24).
    #[serde(default = "default_ecs_ipv4_prefix_len")]
    pub ecs_ipv4_prefix_len: u8,

    /// Maximum IPv6 prefix length sent in outbound ECS queries (0..=128, default 56).
    #[serde(default = "default_ecs_ipv6_prefix_len")]
    pub ecs_ipv6_prefix_len: u8,
}

impl std::fmt::Debug for EdnsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdnsConfig")
            .field("udp_payload_size", &self.udp_payload_size)
            .field("cookies_enabled", &self.cookies_enabled)
            .field("cookies_require_valid", &self.cookies_require_valid)
            .field(
                "cookie_secret",
                &self.cookie_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "cookie_previous_secret",
                &self.cookie_previous_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("nsid", &self.nsid)
            .field("tcp_keepalive_enabled", &self.tcp_keepalive_enabled)
            .field("extended_dns_errors", &self.extended_dns_errors)
            .field("ecs_enabled", &self.ecs_enabled)
            .field("ecs_ipv4_prefix_len", &self.ecs_ipv4_prefix_len)
            .field("ecs_ipv6_prefix_len", &self.ecs_ipv6_prefix_len)
            .finish()
    }
}

impl Default for EdnsConfig {
    fn default() -> Self {
        Self {
            udp_payload_size: default_edns_udp_payload_size(),
            cookies_enabled: true,
            cookies_require_valid: false,
            cookie_secret: None,
            cookie_previous_secret: None,
            nsid: None,
            tcp_keepalive_enabled: true,
            extended_dns_errors: true,
            ecs_enabled: false,
            ecs_ipv4_prefix_len: default_ecs_ipv4_prefix_len(),
            ecs_ipv6_prefix_len: default_ecs_ipv6_prefix_len(),
        }
    }
}

impl EdnsConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.cookies_enabled && self.cookies_require_valid {
            anyhow::bail!("edns.cookies_require_valid = true requires edns.cookies_enabled = true");
        }
        if self.ecs_ipv4_prefix_len > 32 {
            anyhow::bail!(
                "edns.ecs_ipv4_prefix_len ({}) must be in 0..=32",
                self.ecs_ipv4_prefix_len
            );
        }
        if self.ecs_ipv6_prefix_len > 128 {
            anyhow::bail!(
                "edns.ecs_ipv6_prefix_len ({}) must be in 0..=128",
                self.ecs_ipv6_prefix_len
            );
        }
        if let Some(ref nsid) = self.nsid {
            if nsid.is_empty() {
                anyhow::bail!("edns.nsid must not be empty when configured");
            }
            if nsid.len() > 255 {
                anyhow::bail!("edns.nsid must be at most 255 bytes (got {})", nsid.len());
            }
        }
        if let Some(ref raw) = self.cookie_secret
            && !raw.starts_with("env:")
        {
            crate::protocol::cookie::CookieEngine::parse_hex_secret(raw)
                .map_err(|e| anyhow::anyhow!("edns.cookie_secret: {e}"))?;
        }
        if let Some(ref raw) = self.cookie_previous_secret
            && !raw.starts_with("env:")
        {
            crate::protocol::cookie::CookieEngine::parse_hex_secret(raw)
                .map_err(|e| anyhow::anyhow!("edns.cookie_previous_secret: {e}"))?;
        }
        Ok(())
    }
}

fn default_edns_udp_payload_size() -> u16 {
    crate::protocol::edns::DEFAULT_UDP_PAYLOAD_SIZE
}

fn default_ecs_ipv4_prefix_len() -> u8 {
    crate::protocol::edns::DEFAULT_ECS_IPV4_PREFIX_LEN
}

fn default_ecs_ipv6_prefix_len() -> u8 {
    crate::protocol::edns::DEFAULT_ECS_IPV6_PREFIX_LEN
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub mode: ServerMode,

    #[serde(default = "default_user")]
    pub user: String,

    #[serde(default = "default_group")]
    pub group: String,

    #[serde(default = "default_pidfile")]
    pub pidfile: PathBuf,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServerMode {
    Resolver,
    Authoritative,
    Both,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenersConfig {
    #[serde(default = "default_udp_addrs")]
    pub udp: Vec<SocketAddr>,

    #[serde(default = "default_tcp_addrs")]
    pub tcp: Vec<SocketAddr>,

    #[serde(default)]
    pub tls: Option<TlsListenerConfig>,

    #[serde(default)]
    pub doh: Option<DohListenerConfig>,

    #[serde(default)]
    pub doq: Option<DoqListenerConfig>,
}

/// Per-hostname TLS certificate override selected via TLS SNI on DoT, DoH,
/// and DoQ listeners. Supports exact DNS names and single-label wildcards
/// (`*.example.com`, RFC 6125).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsSniCertConfig {
    pub server_name: String,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl TlsSniCertConfig {
    /// Normalize `server_name` (lowercase, trimmed, trailing dot stripped) and
    /// validate exact hostname or single-label wildcard (`*.example.com`).
    pub fn normalized_server_name(&self) -> anyhow::Result<String> {
        let raw = self.server_name.trim().trim_end_matches('.');
        if raw.is_empty() {
            anyhow::bail!("sni_certs[].server_name must not be empty");
        }
        let lower = raw.to_ascii_lowercase();
        let to_validate = if let Some(rest) = lower.strip_prefix("*.") {
            if rest.is_empty() || !rest.contains('.') || rest.contains('*') {
                anyhow::bail!(
                    "sni_certs[].server_name {:?} is not a valid single-label wildcard hostname",
                    self.server_name
                );
            }
            rest
        } else {
            if lower.contains('*') {
                anyhow::bail!(
                    "sni_certs[].server_name {:?} contains invalid wildcard placement",
                    self.server_name
                );
            }
            lower.as_str()
        };
        if to_validate.parse::<std::net::IpAddr>().is_ok() {
            anyhow::bail!(
                "sni_certs[].server_name {:?} must be a DNS hostname, not an IP literal",
                self.server_name
            );
        }
        rustls::pki_types::ServerName::try_from(to_validate.to_string()).map_err(|_| {
            anyhow::anyhow!(
                "sni_certs[].server_name {:?} is not a valid TLS DNS hostname",
                self.server_name
            )
        })?;
        Ok(lower)
    }
}

fn validate_sni_certs(section: &str, certs: &[TlsSniCertConfig]) -> anyhow::Result<()> {
    let mut seen = std::collections::HashSet::with_capacity(certs.len());
    for entry in certs {
        let normalized = entry
            .normalized_server_name()
            .map_err(|e| anyhow::anyhow!("{section}: {e}"))?;
        if !seen.insert(normalized.clone()) {
            anyhow::bail!(
                "{section}: duplicate sni_certs entry for server_name {:?}",
                normalized
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsListenerConfig {
    pub addresses: Vec<SocketAddr>,
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default)]
    pub sni_certs: Vec<TlsSniCertConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DohListenerConfig {
    pub addresses: Vec<SocketAddr>,
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default = "default_doh_path")]
    pub path: String,
    #[serde(default)]
    pub sni_certs: Vec<TlsSniCertConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoqListenerConfig {
    pub addresses: Vec<SocketAddr>,
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default = "default_doq_max_concurrent_streams")]
    pub max_concurrent_streams: usize,
    #[serde(default = "default_doq_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub sni_certs: Vec<TlsSniCertConfig>,
}

fn default_doq_max_concurrent_streams() -> usize {
    crate::listener::doq::DEFAULT_DOQ_MAX_CONCURRENT_STREAMS
}

fn default_doq_idle_timeout_secs() -> u64 {
    crate::listener::doq::DEFAULT_DOQ_IDLE_TIMEOUT_SECS
}

fn default_doh_path() -> String {
    crate::listener::doh::DEFAULT_DOH_PATH.to_string()
}

impl ListenersConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(ref tls) = self.tls {
            validate_sni_certs("listeners.tls", &tls.sni_certs)?;
            // RFC 7858 §3.1
            if tls.addresses.iter().any(|address| address.port() == 53) {
                anyhow::bail!("listeners.tls.addresses must not use port 53; the default is 853");
            }
        }
        if let Some(ref doh) = self.doh {
            doh.validate()?;
        }
        if let Some(ref doq) = self.doq {
            doq.validate()?;
        }
        Ok(())
    }
}

impl DoqListenerConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.addresses.is_empty() {
            anyhow::bail!("listeners.doq.addresses must not be empty");
        }
        // RFC 9250 §4.1.1
        if self.addresses.iter().any(|address| address.port() == 53) {
            anyhow::bail!("listeners.doq.addresses must not use port 53; the default is 853");
        }
        if !(1..=1024).contains(&self.max_concurrent_streams) {
            anyhow::bail!(
                "listeners.doq.max_concurrent_streams ({}) must be in 1..=1024",
                self.max_concurrent_streams
            );
        }
        if !(1..=300).contains(&self.idle_timeout_secs) {
            anyhow::bail!(
                "listeners.doq.idle_timeout_secs ({}) must be in 1..=300",
                self.idle_timeout_secs
            );
        }
        validate_sni_certs("listeners.doq", &self.sni_certs)?;
        Ok(())
    }
}

/// Validate an RFC 8484 DoH HTTP path template (shared by listener and
/// upstream forwarder configs and runtime target construction).
pub(crate) fn validate_doh_path(path: &str) -> anyhow::Result<()> {
    if !path.starts_with('/')
        || path.len() > 256
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '?' || c == '#')
    {
        anyhow::bail!(
            "DoH path {path:?} must start with '/', be <= 256 bytes, and contain no whitespace, control characters, '?' or '#'"
        );
    }
    Ok(())
}

impl DohListenerConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_doh_path(&self.path).map_err(|e| anyhow::anyhow!("listeners.doh.path {e}"))?;
        validate_sni_certs("listeners.doh", &self.sni_certs)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,

    /// Conservative aggregate retained-memory budget for recursive cache
    /// entries. This is an accounting estimate, not a process-RSS limit.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,

    #[serde(default = "default_max_ttl")]
    pub max_ttl: u32,

    /// Deprecated and ignored. It used to raise short positive TTLs to this
    /// value, which served data past the TTL its owner set. The cache now
    /// caps TTLs at `max_ttl` (positive) and `negative_ttl` (negative) and
    /// never raises them (RFC 1035 §4.1.3, REC-003). A nonzero value is
    /// accepted so existing files still load, and logs a warning.
    #[serde(default = "default_min_ttl")]
    pub min_ttl: u32,

    #[serde(default = "default_negative_ttl")]
    pub negative_ttl: u32,

    /// Serve-stale (RFC 8767): when enabled, expired cache entries are
    /// retained for `stale_max_ttl` seconds and returned to clients when
    /// upstream resolution fails.
    #[serde(default = "default_true")]
    pub serve_stale: bool,

    /// How long an expired entry remains eligible for serve-stale. RFC
    /// 8767 suggests 1-3 days.
    #[serde(default = "default_stale_max_ttl")]
    pub stale_max_ttl: u32,

    /// TTL sent to clients on stale answers. Small values (default 30 s,
    /// matching RFC 8767) make clients re-query soon.
    #[serde(default = "default_stale_answer_ttl")]
    pub stale_answer_ttl: u32,

    /// How long a client waits for fresh data before it gets expired data, in
    /// milliseconds: the client response timer of RFC 8767 §5.
    #[serde(default = "default_stale_response_timeout_ms")]
    pub stale_response_timeout_ms: u64,
}

/// Process-wide resource caps shared by every configured listener.
#[derive(Debug, Clone, Deserialize)]
pub struct LimitsConfig {
    /// Maximum concurrent UDP cache-miss resolutions across all UDP listeners.
    #[serde(default = "default_udp_max_inflight")]
    pub udp_max_inflight: usize,

    /// Maximum concurrent TCP/DoT stream connections accepted from a single
    /// source IP across all stream listeners (`SEC-013`). `0` disables the
    /// per-source cap while keeping the process-wide 768 ceiling.
    #[serde(default = "default_tcp_max_connections_per_ip")]
    pub tcp_max_connections_per_ip: usize,

    /// Maximum concurrent TCP connections accepted per TCP listener.
    #[serde(default = "default_tcp_max_connections")]
    pub tcp_max_connections: usize,

    /// Maximum concurrent DoH TLS connections accepted per DoH listener.
    #[serde(default = "default_doh_max_connections")]
    pub doh_max_connections: usize,

    /// Maximum concurrent DoQ connections accepted per DoQ listener.
    #[serde(default = "default_doq_max_connections")]
    pub doq_max_connections: usize,
}

pub const DEFAULT_UDP_MAX_INFLIGHT: usize = 4096;
pub const MAX_UDP_MAX_INFLIGHT: usize = 8192;
pub const DEFAULT_TCP_MAX_CONNECTIONS_PER_IP: usize = 64;
pub const DEFAULT_TCP_MAX_CONNECTIONS: usize = 512;
pub const DEFAULT_DOH_MAX_CONNECTIONS: usize = 256;
pub const DEFAULT_DOQ_MAX_CONNECTIONS: usize = 256;
pub const MAX_LISTENER_CONNECTIONS: usize = 65_535;

fn default_tcp_max_connections_per_ip() -> usize {
    DEFAULT_TCP_MAX_CONNECTIONS_PER_IP
}

fn default_tcp_max_connections() -> usize {
    DEFAULT_TCP_MAX_CONNECTIONS
}

fn default_doh_max_connections() -> usize {
    DEFAULT_DOH_MAX_CONNECTIONS
}

fn default_doq_max_connections() -> usize {
    DEFAULT_DOQ_MAX_CONNECTIONS
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            udp_max_inflight: default_udp_max_inflight(),
            tcp_max_connections_per_ip: default_tcp_max_connections_per_ip(),
            tcp_max_connections: default_tcp_max_connections(),
            doh_max_connections: default_doh_max_connections(),
            doq_max_connections: default_doq_max_connections(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverConfig {
    #[serde(default)]
    pub forwarders: Vec<String>,

    /// RFC 7858 DNS-over-TLS upstream forwarders with strict PKIX hostname
    /// verification. When non-empty, global forwarding uses TLS exclusively.
    #[serde(default)]
    pub dot_forwarders: Vec<DotForwarderConfig>,

    /// RFC 8484 DNS-over-HTTPS upstream forwarders with strict PKIX hostname
    /// verification, HTTP/2 + HTTP/1.1 connection pooling, and pinned socket
    /// resolution. When non-empty, global forwarding uses DoH exclusively.
    #[serde(default)]
    pub doh_forwarders: Vec<DohForwarderConfig>,

    /// RFC 9250 DNS-over-QUIC upstream forwarders with strict TLS 1.3 PKIX
    /// verification, ALPN `"doq"`, 0-RTT disabled, and multiplexed QUIC
    /// connection pooling. When non-empty, global forwarding uses DoQ exclusively.
    #[serde(default)]
    pub doq_forwarders: Vec<DoqForwarderConfig>,

    /// Enables iterative DNSSEC validation. Validation is enabled by default;
    /// disabling this opts out of cryptographic validation.
    #[serde(default = "default_true")]
    pub dnssec: bool,

    /// Follow the key changes of the root and of every zone that has a trust
    /// anchor (RFC 5011), with the state in this file. Each zone below the
    /// root has its own file next to it. If absent, the trust anchors are the
    /// configured or packaged ones and never change.
    #[serde(default)]
    pub dnssec_trust_anchor_state_file: Option<PathBuf>,

    /// DNSSEC trust anchors as DS or DNSKEY records in text form (RFC 4035
    /// §4.4). Entries for the root replace the packaged root anchors; entries
    /// for another zone make it trusted on its own.
    #[serde(default)]
    pub dnssec_trust_anchors: Vec<String>,

    /// Minimize iterative upstream QNAMEs per RFC 9156. This does not change
    /// the question sent to configured forwarding resolvers.
    #[serde(default = "default_true")]
    pub qname_minimization: bool,

    #[serde(default = "default_max_recursion_depth")]
    pub max_recursion_depth: u8,

    /// Local addresses that plain DNS queries leave from (RFC 5452 §9.2).
    /// Without one for an address family, the operating system chooses.
    #[serde(default)]
    pub outgoing_addresses: Vec<std::net::IpAddr>,

    /// UDP ports, or ranges such as `"4000-4010"`, that queries never leave
    /// from. Every other port from 1024 up can be used.
    #[serde(default)]
    pub outgoing_avoid_ports: Vec<String>,

    /// Per-domain forwarding: queries matching a zone name are forwarded
    /// to zone-specific upstream servers instead of the global forwarders.
    #[serde(default)]
    pub forward_zones: Vec<ForwardZoneConfig>,

    /// DNS64 (RFC 6147): when a AAAA query yields an empty NoError answer,
    /// re-resolve the name for A and synthesize AAAA records by embedding
    /// the IPv4 in `dns64_prefix` (RFC 6052). Pair with a NAT64 translator
    /// configured for the same prefix.
    #[serde(default)]
    pub dns64: bool,

    /// Canonical IPv6 prefix used for DNS64 synthesis, `addr` or `addr/length`
    /// form. RFC 6052 lengths are /32, /40, /48, /56, /64, and /96.
    /// Default: the well-known prefix `64:ff9b::/96`.
    #[serde(default = "default_dns64_prefix")]
    pub dns64_prefix: String,

    /// IPv4 ranges that DNS64 gives another prefix than `dns64_prefix`, or
    /// none (RFC 6147 §5.1.7). The most specific range counts.
    #[serde(default)]
    pub dns64_ranges: Vec<Dns64RangeConfig>,

    /// Also use the Well-Known Prefix `64:ff9b::/96` for private addresses
    /// (RFC 1918 and RFC 6598). RFC 6052 §3.1 forbids it, and a translator
    /// may drop such packets.
    #[serde(default)]
    pub dns64_well_known_prefix_for_private: bool,

    /// Additional IPv6 prefix ranges whose AAAA answers DNS64 treats as
    /// excluded. The mandatory `::ffff:0:0/96` exclusion is always active.
    /// Values must use canonical `network/prefix-length` notation.
    #[serde(default)]
    pub dns64_excluded_ipv6_prefixes: Vec<String>,

    /// Wall-clock ceiling for a single client query's resolution. Applied
    /// uniformly across UDP/TCP/DoT listeners. Zero or unset → built-in
    /// per-transport defaults (UDP 3s, TCP/DoT 30s). Clients that time out
    /// under this ceiling will retry — keep it shorter than the stub
    /// resolver's first retry (5s on glibc/BSD libc) for UDP if you want
    /// the client retry to win over the server's slow answer.
    #[serde(default)]
    pub query_timeout_ms: u64,
}

/// Parse the address of a plain DNS forwarder: `ip:port`, `[ipv6]:port`, or an
/// IP address alone, which gets port 53.
pub fn plain_forwarder_addr(text: &str) -> Option<SocketAddr> {
    let text = text.trim();
    text.parse()
        .ok()
        .or_else(|| Some(SocketAddr::new(text.parse().ok()?, 53)))
}

/// RFC 7858 DNS-over-TLS upstream forwarder target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DotForwarderConfig {
    /// Upstream socket address (`ip:port`, `[ipv6]:port`, or bare IP defaulting to port 853).
    pub address: String,
    /// Required TLS SNI and PKIX certificate SAN hostname.
    pub server_name: String,
    /// Optional custom PEM CA bundle (uses system trust store when omitted).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

impl DotForwarderConfig {
    /// Parse `address` into a `SocketAddr`, defaulting bare IPv4/IPv6 literals to port 853.
    pub fn socket_addr(&self) -> anyhow::Result<SocketAddr> {
        let trimmed = self.address.trim();
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            return Ok(addr);
        }
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, 853));
        }
        anyhow::bail!(
            "resolver.dot_forwarders address {:?} is not a valid IP or IP:port",
            self.address
        );
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let _ = self.socket_addr()?;
        let name = self.server_name.trim();
        if name.is_empty() {
            anyhow::bail!("resolver.dot_forwarders server_name must not be empty");
        }
        rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|_| {
            anyhow::anyhow!(
                "resolver.dot_forwarders server_name {:?} is not a valid TLS server name",
                self.server_name
            )
        })?;
        Ok(())
    }
}

/// RFC 8484 DNS-over-HTTPS upstream forwarder target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DohForwarderConfig {
    /// Upstream socket address (`ip:port`, `[ipv6]:port`, or bare IP defaulting to port 443).
    pub address: String,
    /// Required TLS SNI and PKIX certificate SAN hostname (also HTTP Host/:authority).
    pub server_name: String,
    /// HTTPS endpoint path (default: `/dns-query`).
    #[serde(default = "default_doh_path")]
    pub path: String,
    /// Optional custom PEM CA bundle (uses system trust store when omitted).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

impl DohForwarderConfig {
    /// Parse `address` into a `SocketAddr`, defaulting bare IPv4/IPv6 literals to port 443.
    pub fn socket_addr(&self) -> anyhow::Result<SocketAddr> {
        let trimmed = self.address.trim();
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            return Ok(addr);
        }
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, 443));
        }
        anyhow::bail!(
            "resolver.doh_forwarders address {:?} is not a valid IP or IP:port",
            self.address
        );
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let _ = self.socket_addr()?;
        let name = self.server_name.trim();
        if name.is_empty() {
            anyhow::bail!("resolver.doh_forwarders server_name must not be empty");
        }
        rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|_| {
            anyhow::anyhow!(
                "resolver.doh_forwarders server_name {:?} is not a valid TLS server name",
                self.server_name
            )
        })?;
        validate_doh_path(&self.path)?;
        Ok(())
    }
}

/// RFC 9250 DNS-over-QUIC upstream forwarder target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoqForwarderConfig {
    /// Upstream socket address (`ip:port`, `[ipv6]:port`, or bare IP defaulting to port 853).
    pub address: String,
    /// Required TLS 1.3 SNI and PKIX certificate SAN hostname.
    pub server_name: String,
    /// Optional custom PEM CA bundle (uses system trust store when omitted).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

impl DoqForwarderConfig {
    /// Parse `address` into a `SocketAddr`, defaulting bare IPv4/IPv6 literals to port 853.
    pub fn socket_addr(&self) -> anyhow::Result<SocketAddr> {
        let trimmed = self.address.trim();
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            return Ok(addr);
        }
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, 853));
        }
        anyhow::bail!(
            "resolver.doq_forwarders address {:?} is not a valid IP or IP:port",
            self.address
        );
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let _ = self.socket_addr()?;
        let name = self.server_name.trim();
        if name.is_empty() {
            anyhow::bail!("resolver.doq_forwarders server_name must not be empty");
        }
        rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|_| {
            anyhow::anyhow!(
                "resolver.doq_forwarders server_name {:?} is not a valid TLS server name",
                self.server_name
            )
        })?;
        Ok(())
    }
}

impl ResolverConfig {
    /// The global plain DNS forwarders. An invalid entry is an error: without
    /// it, queries would go to other servers than the configured ones.
    pub fn forwarder_addrs(&self) -> anyhow::Result<Vec<SocketAddr>> {
        self.forwarders
            .iter()
            .map(|text| {
                plain_forwarder_addr(text).ok_or_else(|| {
                    anyhow::anyhow!(
                        "resolver.forwarders address {text:?} is not a valid IP or IP:port"
                    )
                })
            })
            .collect()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        crate::resolver::outgoing::Sources::new(
            &self.outgoing_addresses,
            &self.outgoing_avoid_ports,
        )?;
        if !self.dnssec_trust_anchors.is_empty() && !self.dnssec {
            anyhow::bail!("[resolver].dnssec_trust_anchors requires [resolver].dnssec = true");
        }
        crate::dnssec::trust_anchor::ConfiguredTrustAnchors::parse(&self.dnssec_trust_anchors)?;
        self.forwarder_addrs()?;
        for target in &self.dot_forwarders {
            target.validate()?;
        }
        for target in &self.doh_forwarders {
            target.validate()?;
        }
        for target in &self.doq_forwarders {
            target.validate()?;
        }
        // Multiple encrypted global forwarder transports (DoQ, DoH, DoT) may be
        // configured together for encrypted-only failover (DoQ -> DoH -> DoT).
        for zone in &self.forward_zones {
            zone.validate()?;
        }
        // RFC 9250 §4.1.1. Checked for the file only: a zone that the API
        // stored before this rule must not keep the others from loading.
        let zone_targets = self.forward_zones.iter().map(|zone| &zone.doq_forwarders);
        for target in zone_targets.flatten().chain(&self.doq_forwarders) {
            if target.socket_addr()?.port() == 53 {
                anyhow::bail!(
                    "doq_forwarders address {:?} must not use port 53; the default is 853",
                    target.address
                );
            }
        }
        // RFC 7858 §3.1
        let zone_targets = self.forward_zones.iter().map(|zone| &zone.dot_forwarders);
        for target in zone_targets.flatten().chain(&self.dot_forwarders) {
            if target.socket_addr()?.port() == 53 {
                anyhow::bail!(
                    "dot_forwarders address {:?} must not use port 53; the default is 853",
                    target.address
                );
            }
        }
        Ok(())
    }
}

/// Per-domain forwarding configuration.
///
/// Configure exactly one upstream transport per zone: plaintext `forwarders`,
/// RFC 7858 `dot_forwarders`, RFC 8484 `doh_forwarders`, or RFC 9250
/// `doq_forwarders`. Mixing transports in a single zone is rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardZoneConfig {
    /// Domain name to match (e.g. "corp.example.com").
    pub name: String,
    /// Plaintext upstream DNS servers for this domain (IP or IP:port).
    #[serde(default)]
    pub forwarders: Vec<String>,
    /// RFC 7858 DNS-over-TLS upstream forwarders for this domain.
    #[serde(default)]
    pub dot_forwarders: Vec<DotForwarderConfig>,
    /// RFC 8484 DNS-over-HTTPS upstream forwarders for this domain.
    #[serde(default)]
    pub doh_forwarders: Vec<DohForwarderConfig>,
    /// RFC 9250 DNS-over-QUIC upstream forwarders for this domain.
    #[serde(default)]
    pub doq_forwarders: Vec<DoqForwarderConfig>,
    /// Validate answers from this zone's forwarders. Set to `false` for an
    /// unsigned private zone (e.g. Active Directory) that the public DNS
    /// cannot prove unsigned: its data is then served as Insecure, without
    /// AD, as under an RFC 7646 negative trust anchor. Validation of every
    /// other name is unchanged.
    #[serde(default = "default_true")]
    pub dnssec: bool,
}

/// The DNS64 prefix of one IPv4 range.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns64RangeConfig {
    /// `network/prefix-length`, e.g. "10.0.0.0/8".
    pub ipv4: String,
    /// An RFC 6052 prefix, or "none" for no AAAA records.
    pub prefix: String,
}

/// Mutually exclusive validated transport selection for a [`ForwardZoneConfig`].
#[derive(Debug, Clone, Copy)]
pub enum ForwardZoneTransport<'a> {
    Plain(&'a [String]),
    Dot(&'a [DotForwarderConfig]),
    Doh(&'a [DohForwarderConfig]),
    Doq(&'a [DoqForwarderConfig]),
}

impl ForwardZoneConfig {
    /// Resolve the single configured transport variant, failing closed when
    /// none or more than one transport list is populated.
    pub fn transport(&self) -> anyhow::Result<ForwardZoneTransport<'_>> {
        let configured_kinds = usize::from(!self.forwarders.is_empty())
            + usize::from(!self.dot_forwarders.is_empty())
            + usize::from(!self.doh_forwarders.is_empty())
            + usize::from(!self.doq_forwarders.is_empty());
        if configured_kinds == 0 {
            anyhow::bail!(
                "resolver.forward_zones[{}] must configure one of forwarders, dot_forwarders, doh_forwarders, or doq_forwarders",
                self.name
            );
        }
        if configured_kinds > 1 {
            anyhow::bail!(
                "resolver.forward_zones[{}] must configure at most one transport (forwarders, dot_forwarders, doh_forwarders, or doq_forwarders)",
                self.name
            );
        }
        if !self.doq_forwarders.is_empty() {
            Ok(ForwardZoneTransport::Doq(&self.doq_forwarders))
        } else if !self.doh_forwarders.is_empty() {
            Ok(ForwardZoneTransport::Doh(&self.doh_forwarders))
        } else if !self.dot_forwarders.is_empty() {
            Ok(ForwardZoneTransport::Dot(&self.dot_forwarders))
        } else {
            Ok(ForwardZoneTransport::Plain(&self.forwarders))
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let name = self.name.trim();
        if name.is_empty() {
            anyhow::bail!("resolver.forward_zones[].name must not be empty");
        }
        crate::protocol::name::DnsName::from_str(name).map_err(|e| {
            anyhow::anyhow!(
                "resolver.forward_zones[].name {:?} is invalid: {e}",
                self.name
            )
        })?;
        match self.transport()? {
            ForwardZoneTransport::Doq(targets) => {
                for target in targets {
                    target.validate()?;
                }
            }
            ForwardZoneTransport::Doh(targets) => {
                for target in targets {
                    target.validate()?;
                }
            }
            ForwardZoneTransport::Dot(targets) => {
                for target in targets {
                    target.validate()?;
                }
            }
            ForwardZoneTransport::Plain(servers) => {
                for server in servers {
                    if plain_forwarder_addr(server).is_none() {
                        anyhow::bail!(
                            "resolver.forward_zones[{}].forwarders address {:?} is not a valid IP or IP:port",
                            self.name,
                            server
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeConfig {
    #[serde(default = "default_auth_source")]
    pub source: AuthSource,

    #[serde(default = "default_zone_dir")]
    pub directory: PathBuf,

    /// TTL in seconds of the HINFO record that answers QTYPE=ANY (RFC 8482
    /// §4.2).
    #[serde(default = "default_any_hinfo_ttl")]
    pub any_hinfo_ttl: u32,

    #[serde(default)]
    pub database: Option<DatabaseConfig>,

    /// Opt-in authoritative zone transfer (AXFR RFC 5936, IXFR RFC 1995),
    /// NOTIFY (RFC 1996), and TSIG (RFC 8945) configuration. Disabled by
    /// default so unconfigured deployments fail closed with `NOTIMP`.
    #[serde(default)]
    pub transfer: TransferConfig,

    /// Opt-in online authoritative DNSSEC signing (RFC 4035 / RFC 5155 /
    /// RFC 6781). Disabled by default so unconfigured zones serve only
    /// explicitly pre-signed records.
    #[serde(default)]
    pub dnssec: AuthoritativeDnssecConfig,

    /// Opt-in secondary (slave) authoritative zones pulled via RFC 5936 AXFR /
    /// RFC 1995 IXFR from configured primary nameservers with SOA refresh/retry/
    /// expire timers and RFC 1996 inbound NOTIFY wakeups.
    #[serde(default)]
    pub secondary_zones: Vec<SecondaryZoneConfig>,

    /// Opt-in RFC 7871 subnet-aware authoritative answer overrides
    /// (`[[authoritative.ecs_views]]`). Evaluated only when
    /// `[edns].ecs_enabled = true`.
    #[serde(default)]
    pub ecs_views: Vec<EcsViewConfig>,
}

/// Subnet-aware authoritative answer rule (`[[authoritative.ecs_views]]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EcsViewConfig {
    /// Owner DNS name to match (e.g. `"www.example.com."`).
    pub name: String,
    /// Record type: `"A"` or `"AAAA"`.
    pub rtype: String,
    /// Client subnet in CIDR notation (e.g. `"198.51.100.0/24"` or `"2001:db8::/32"`).
    pub subnet: String,
    /// Replacement IPv4 (for `A`) or IPv6 (for `AAAA`) addresses.
    pub values: Vec<String>,
    /// TTL in seconds for the synthesized RRset (default 300).
    #[serde(default = "default_ecs_view_ttl")]
    pub ttl: u32,
    /// Optional RFC 7871 `SCOPE PREFIX-LENGTH` returned in responses; defaults to
    /// the rule's subnet prefix length and must not exceed the family maximum.
    #[serde(default)]
    pub scope_prefix_len: Option<u8>,
}

fn default_ecs_view_ttl() -> u32 {
    300
}

impl EcsViewConfig {
    pub fn validate(&self, index: usize) -> anyhow::Result<()> {
        crate::protocol::name::DnsName::from_str(&self.name)
            .map_err(|e| anyhow::anyhow!("authoritative.ecs_views[{index}].name: {e}"))?;
        let subnet = crate::protocol::edns::ClientSubnet::from_cidr(&self.subnet)
            .map_err(|e| anyhow::anyhow!("authoritative.ecs_views[{index}].subnet: {e}"))?;
        if self.values.is_empty() {
            anyhow::bail!("authoritative.ecs_views[{index}].values must not be empty");
        }
        match self.rtype.to_ascii_uppercase().as_str() {
            "A" => {
                for v in &self.values {
                    v.parse::<std::net::Ipv4Addr>().map_err(|e| {
                        anyhow::anyhow!("authoritative.ecs_views[{index}].values ({v:?}): {e}")
                    })?;
                }
            }
            "AAAA" => {
                for v in &self.values {
                    v.parse::<std::net::Ipv6Addr>().map_err(|e| {
                        anyhow::anyhow!("authoritative.ecs_views[{index}].values ({v:?}): {e}")
                    })?;
                }
            }
            other => {
                anyhow::bail!(
                    "authoritative.ecs_views[{index}].rtype ({other:?}) must be 'A' or 'AAAA'"
                );
            }
        }
        let max_bits = match subnet.family {
            crate::protocol::edns::ClientSubnet::FAMILY_IPV4 => 32u8,
            _ => 128u8,
        };
        if let Some(scope) = self.scope_prefix_len
            && scope > max_bits
        {
            anyhow::bail!(
                "authoritative.ecs_views[{index}].scope_prefix_len ({scope}) exceeds {max_bits}"
            );
        }
        if self.ttl > 0x7fff_ffff {
            anyhow::bail!(
                "authoritative.ecs_views[{index}].ttl ({}) exceeds RFC 2181 max",
                self.ttl
            );
        }
        Ok(())
    }
}

fn default_any_hinfo_ttl() -> u32 {
    crate::auth::engine::DEFAULT_ANY_HINFO_TTL
}

const MAX_ANY_HINFO_TTL: u32 = 86_400;

fn default_secondary_min_refresh_secs() -> u32 {
    5
}

fn default_secondary_max_refresh_secs() -> u32 {
    86_400
}

/// Secondary (slave) zone pull configuration (`[[authoritative.secondary_zones]]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecondaryZoneConfig {
    /// Authoritative zone origin to pull (e.g. `"example.com."`).
    pub zone: String,
    /// Primary nameservers (`IP:port`) tried in order for SOA refresh and AXFR/IXFR.
    pub primaries: Vec<String>,
    /// Optional TSIG key name referencing `[[authoritative.transfer.tsig_keys]]`.
    #[serde(default)]
    pub tsig_key: Option<String>,
    /// Clients (CIDR) whose RFC 2136 updates for the zone go on to the
    /// primaries. Empty (default): updates for the zone are refused.
    #[serde(default)]
    pub allow_update_forwarding: Vec<String>,
    /// Lower clamp for SOA refresh/retry intervals in seconds (default 5).
    #[serde(default = "default_secondary_min_refresh_secs")]
    pub min_refresh_secs: u32,
    /// Upper clamp for SOA refresh/retry intervals in seconds (default 86400).
    #[serde(default = "default_secondary_max_refresh_secs")]
    pub max_refresh_secs: u32,
}

/// Online authoritative DNSSEC signing configuration (`[authoritative.dnssec]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeDnssecConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_dnssec_key_dir")]
    pub key_directory: PathBuf,

    /// Signing algorithm: `"ed25519"` (default, alg 15) `"ecdsa-p256-sha256"` (alg 13)
    /// or `"rsa-sha256"` (alg 8). For zones that have no keys yet.
    #[serde(default = "default_dnssec_signing_algorithm")]
    pub algorithm: String,

    /// Authenticated denial mode: `"nsec3"` (default, RFC 5155/9276) or `"nsec"` (RFC 4034).
    #[serde(default = "default_dnssec_denial")]
    pub denial: String,

    /// NSEC3 additional hash iterations (`0..=150`, default `0`). RFC 9276 §3.1
    /// requires 0; a higher value is accepted with a warning.
    #[serde(default)]
    pub nsec3_iterations: u16,

    /// Enable NSEC3 Opt-Out for unsigned delegations (RFC 5155 §6).
    #[serde(default)]
    pub nsec3_opt_out: bool,

    /// Optional hex-encoded NSEC3 salt (empty by default per RFC 9276).
    #[serde(default)]
    pub nsec3_salt_hex: String,

    /// RRSIG validity window in seconds (default 14 days, minimum 3,600 s).
    #[serde(default = "default_dnssec_sig_validity")]
    pub signature_validity_secs: u32,

    /// RRSIG inception backdate in seconds for clock-skew tolerance (default 1 hour).
    #[serde(default = "default_dnssec_inception_offset")]
    pub inception_offset_secs: u32,

    /// Re-sign zones automatically when earliest RRSIG expiry is within this window (default 3 days).
    #[serde(default = "default_dnssec_resign_before")]
    pub resign_before_expiry_secs: u32,

    /// DNSKEY RRset TTL in seconds (default 3,600 s, minimum 60 s).
    #[serde(default = "default_dnssec_dnskey_ttl")]
    pub dnskey_ttl: u32,

    /// Publish RFC 7344 / RFC 8078 `CDS` (TYPE 59) and `CDNSKEY` (TYPE 60)
    /// records at the zone apex signed by the KSK (default `true`).
    #[serde(default = "default_true")]
    pub publish_cds: bool,

    /// Time until every server of a signed zone has a new version of it, in
    /// seconds (default 3,600 s). Key rollovers wait for it (RFC 6781 §4.1).
    #[serde(default = "default_dnssec_propagation_delay")]
    pub propagation_delay_secs: u32,

    /// TTL of the DS records in the parent zone, in seconds (default 86,400 s).
    #[serde(default = "default_dnssec_parent_ds_ttl")]
    pub parent_ds_ttl: u32,

    /// Time until every server of the parent zone has a new version of it, in
    /// seconds (default 3,600 s).
    #[serde(default = "default_dnssec_parent_propagation_delay")]
    pub parent_propagation_delay_secs: u32,

    /// Optional explicit zone origins to sign. Empty means sign every authoritative zone.
    #[serde(default)]
    pub zones: Vec<String>,
}

fn default_dnssec_key_dir() -> PathBuf {
    "/var/lib/rdns/keys".into()
}
fn default_dnssec_signing_algorithm() -> String {
    "ed25519".to_string()
}
fn default_dnssec_denial() -> String {
    "nsec3".to_string()
}
fn default_dnssec_sig_validity() -> u32 {
    crate::auth::signer::DEFAULT_SIGNATURE_VALIDITY_SECS
}
fn default_dnssec_inception_offset() -> u32 {
    crate::auth::signer::DEFAULT_INCEPTION_OFFSET_SECS
}
fn default_dnssec_resign_before() -> u32 {
    crate::auth::signer::DEFAULT_RESIGN_BEFORE_EXPIRY_SECS
}
fn default_dnssec_dnskey_ttl() -> u32 {
    crate::auth::signer::DEFAULT_DNSKEY_TTL
}

fn default_dnssec_propagation_delay() -> u32 {
    crate::auth::rollover::RolloverTiming::default().propagation_secs
}
fn default_dnssec_parent_ds_ttl() -> u32 {
    crate::auth::rollover::RolloverTiming::default().parent_ds_ttl
}
fn default_dnssec_parent_propagation_delay() -> u32 {
    crate::auth::rollover::RolloverTiming::default().parent_propagation_secs
}

impl Default for AuthoritativeDnssecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            key_directory: default_dnssec_key_dir(),
            algorithm: default_dnssec_signing_algorithm(),
            denial: default_dnssec_denial(),
            nsec3_iterations: 0,
            nsec3_opt_out: false,
            nsec3_salt_hex: String::new(),
            signature_validity_secs: default_dnssec_sig_validity(),
            inception_offset_secs: default_dnssec_inception_offset(),
            resign_before_expiry_secs: default_dnssec_resign_before(),
            dnskey_ttl: default_dnssec_dnskey_ttl(),
            publish_cds: true,
            propagation_delay_secs: default_dnssec_propagation_delay(),
            parent_ds_ttl: default_dnssec_parent_ds_ttl(),
            parent_propagation_delay_secs: default_dnssec_parent_propagation_delay(),
            zones: Vec::new(),
        }
    }
}

pub(crate) fn decode_hex_salt(hex: &str) -> anyhow::Result<Vec<u8>> {
    let trimmed = hex.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if !trimmed.len().is_multiple_of(2) || trimmed.len() > 510 {
        anyhow::bail!("authoritative.dnssec.nsec3_salt_hex must be even-length hex <= 255 bytes");
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().as_chunks::<2>().0 {
        let s =
            std::str::from_utf8(pair).map_err(|_| anyhow::anyhow!("non-ASCII nsec3_salt_hex"))?;
        let byte = u8::from_str_radix(s, 16)
            .map_err(|_| anyhow::anyhow!("invalid hex byte '{s}' in nsec3_salt_hex"))?;
        out.push(byte);
    }
    Ok(out)
}

impl AuthoritativeDnssecConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if crate::auth::signer::SigningAlgorithm::parse(&self.algorithm).is_none() {
            anyhow::bail!(
                "authoritative.dnssec.algorithm {:?} is unsupported (use 'ed25519', 'ecdsa-p256-sha256' or 'rsa-sha256')",
                self.algorithm
            );
        }
        let denial = self.denial.trim().to_ascii_lowercase();
        if !matches!(denial.as_str(), "nsec" | "nsec3") {
            anyhow::bail!(
                "authoritative.dnssec.denial {:?} must be 'nsec' or 'nsec3'",
                self.denial
            );
        }
        if self.nsec3_iterations > crate::auth::signer::MAX_NSEC3_ITERATIONS {
            anyhow::bail!(
                "authoritative.dnssec.nsec3_iterations {} exceeds maximum {}",
                self.nsec3_iterations,
                crate::auth::signer::MAX_NSEC3_ITERATIONS
            );
        }
        let _ = decode_hex_salt(&self.nsec3_salt_hex)?;
        if self.signature_validity_secs < 3_600 {
            anyhow::bail!(
                "authoritative.dnssec.signature_validity_secs must be >= 3600 (got {})",
                self.signature_validity_secs
            );
        }
        if self.resign_before_expiry_secs >= self.signature_validity_secs {
            anyhow::bail!(
                "authoritative.dnssec.resign_before_expiry_secs ({}) must be smaller than signature_validity_secs ({})",
                self.resign_before_expiry_secs,
                self.signature_validity_secs
            );
        }
        if self.dnskey_ttl < 60 {
            anyhow::bail!(
                "authoritative.dnssec.dnskey_ttl must be >= 60 (got {})",
                self.dnskey_ttl
            );
        }
        for z in &self.zones {
            crate::protocol::name::DnsName::from_str(z)
                .map_err(|e| anyhow::anyhow!("authoritative.dnssec.zones {:?}: {e}", z))?;
        }
        Ok(())
    }
}

/// RFC 8945 TSIG shared-key entry in `[authoritative.transfer]`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TsigKeyConfig {
    /// DNS key name (e.g. `"xfr-primary.example.com."`).
    pub name: String,
    /// Algorithm: `"hmac-sha256"` (default), `"hmac-sha384"`, `"hmac-sha512"`, or
    /// `"hmac-sha1"` when `allow_hmac_sha1` is set.
    #[serde(default = "default_tsig_algorithm")]
    pub algorithm: String,
    /// Base64-encoded shared secret (>= 16 decoded bytes) or `"env:VAR_NAME"`.
    pub secret: String,
}

fn default_tsig_algorithm() -> String {
    "hmac-sha256".to_string()
}

impl std::fmt::Debug for TsigKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsigKeyConfig")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Per-zone transfer and notification override.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ZoneTransferConfig {
    /// Exact authoritative zone origin (e.g. `"example.com."`).
    pub zone: String,
    #[serde(default)]
    pub allow_transfer: Vec<String>,
    #[serde(default)]
    pub allow_notify: Vec<String>,
    #[serde(default)]
    pub allow_update: Vec<String>,
    #[serde(default)]
    pub also_notify: Vec<SocketAddr>,
    #[serde(default)]
    pub tsig_keys: Vec<String>,
    #[serde(default)]
    pub require_tsig: bool,
    #[serde(default)]
    pub notify_tsig_key: Option<String>,
}

/// Authoritative zone transfer (AXFR/IXFR), NOTIFY, and TSIG configuration.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TransferConfig {
    /// Opt-in gate (default `false` -> fail closed with `NOTIMP`).
    #[serde(default)]
    pub enabled: bool,
    /// Global CIDR prefixes allowed to initiate AXFR/IXFR.
    #[serde(default)]
    pub allow_transfer: Vec<String>,
    /// Global CIDR prefixes allowed to send inbound RFC 1996 NOTIFY.
    #[serde(default)]
    pub allow_notify: Vec<String>,
    /// Global CIDR prefixes allowed to send RFC 2136 Dynamic DNS Updates (DDNS).
    #[serde(default)]
    pub allow_update: Vec<String>,
    /// Global secondary endpoints to receive outbound RFC 1996 NOTIFY on serial updates.
    #[serde(default)]
    pub also_notify: Vec<SocketAddr>,
    /// Require valid TSIG authentication on all transfer/notify requests.
    #[serde(default)]
    pub require_tsig: bool,
    /// Optional explicit global allowlist of TSIG key names authorized for unlisted
    /// zones falling back to the global rule. Empty fails closed when `require_tsig`
    /// is true so zone-scoped or outbound `notify_tsig_key` secrets never leak globally.
    #[serde(default)]
    pub allowed_tsig_keys: Vec<String>,
    /// Optional TSIG key name used to sign outbound RFC 1996 NOTIFY messages.
    #[serde(default)]
    pub notify_tsig_key: Option<String>,
    /// Accept keys with `algorithm = "hmac-sha1"`. RFC 8945 §6 requires servers to
    /// implement HMAC-SHA1 and advises against its use.
    #[serde(default)]
    pub allow_hmac_sha1: bool,
    /// Named RFC 8945 TSIG shared keys.
    #[serde(default)]
    pub tsig_keys: Vec<TsigKeyConfig>,
    /// Optional file path for persisting the bounded IXFR delta journal across
    /// restarts (atomic JSON write with mode `0600`).
    #[serde(default)]
    pub ixfr_journal_file: Option<PathBuf>,
    /// Per-zone ACL / TSIG / also-notify overrides.
    #[serde(default)]
    pub zones: Vec<ZoneTransferConfig>,
}

impl TransferConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        for cidr in &self.allow_transfer {
            crate::security::acl::RecursionAcl::validate_cidr(cidr)
                .map_err(|e| anyhow::anyhow!("authoritative.transfer.allow_transfer {e}"))?;
        }
        for cidr in &self.allow_notify {
            crate::security::acl::RecursionAcl::validate_cidr(cidr)
                .map_err(|e| anyhow::anyhow!("authoritative.transfer.allow_notify {e}"))?;
        }
        for cidr in &self.allow_update {
            crate::security::acl::RecursionAcl::validate_cidr(cidr)
                .map_err(|e| anyhow::anyhow!("authoritative.transfer.allow_update {e}"))?;
        }
        let mut key_names = std::collections::HashSet::new();
        for key in &self.tsig_keys {
            let parsed_name = crate::protocol::name::DnsName::from_str(&key.name).map_err(|e| {
                anyhow::anyhow!("authoritative.transfer.tsig_keys name {:?}: {e}", key.name)
            })?;
            let algorithm = crate::protocol::tsig::TsigAlgorithm::parse(&key.algorithm);
            if algorithm == Some(crate::protocol::tsig::TsigAlgorithm::HmacSha1)
                && !self.allow_hmac_sha1
            {
                anyhow::bail!(
                    "authoritative.transfer.tsig_keys '{}' uses hmac-sha1, which RFC 8945 §6 does not recommend: use hmac-sha256, or set authoritative.transfer.allow_hmac_sha1 = true for a peer that has nothing better",
                    key.name
                );
            }
            if algorithm.is_none() {
                anyhow::bail!(
                    "authoritative.transfer.tsig_keys '{}' unsupported algorithm {:?} (use hmac-sha256, hmac-sha384, or hmac-sha512)",
                    key.name,
                    key.algorithm
                );
            }
            if !key.secret.starts_with("env:") {
                let _ = crate::protocol::tsig::TsigKey::from_base64(
                    &key.name,
                    &key.algorithm,
                    &key.secret,
                )?;
            } else if key.secret[4..].trim().is_empty() {
                anyhow::bail!(
                    "authoritative.transfer.tsig_keys '{}' secret env: variable name must not be empty",
                    key.name
                );
            }
            let canonical = parsed_name.to_dotted().to_ascii_lowercase();
            if !key_names.insert(canonical) {
                anyhow::bail!(
                    "authoritative.transfer.tsig_keys duplicate key name {:?}",
                    key.name
                );
            }
        }
        for k in &self.allowed_tsig_keys {
            let canonical = crate::protocol::name::DnsName::from_str(k)
                .map_err(|e| {
                    anyhow::anyhow!("authoritative.transfer.allowed_tsig_keys {:?}: {e}", k)
                })?
                .to_dotted()
                .to_ascii_lowercase();
            if !key_names.contains(&canonical) {
                anyhow::bail!(
                    "authoritative.transfer.allowed_tsig_keys references unknown key {:?}",
                    k
                );
            }
        }
        if let Some(ref notify_key) = self.notify_tsig_key {
            let canonical = crate::protocol::name::DnsName::from_str(notify_key)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "authoritative.transfer.notify_tsig_key {:?}: {e}",
                        notify_key
                    )
                })?
                .to_dotted()
                .to_ascii_lowercase();
            if !key_names.contains(&canonical) {
                anyhow::bail!(
                    "authoritative.transfer.notify_tsig_key {:?} is not defined in tsig_keys",
                    notify_key
                );
            }
        }
        let mut seen_zones = std::collections::HashSet::new();
        for z in &self.zones {
            let origin = crate::protocol::name::DnsName::from_str(&z.zone)
                .map_err(|e| anyhow::anyhow!("authoritative.transfer.zones {:?}: {e}", z.zone))?
                .to_dotted()
                .to_ascii_lowercase();
            if !seen_zones.insert(origin) {
                anyhow::bail!("authoritative.transfer.zones duplicate zone {:?}", z.zone);
            }
            for cidr in &z.allow_transfer {
                crate::security::acl::RecursionAcl::validate_cidr(cidr).map_err(|e| {
                    anyhow::anyhow!(
                        "authoritative.transfer.zones '{}' allow_transfer {e}",
                        z.zone
                    )
                })?;
            }
            for cidr in &z.allow_notify {
                crate::security::acl::RecursionAcl::validate_cidr(cidr).map_err(|e| {
                    anyhow::anyhow!("authoritative.transfer.zones '{}' allow_notify {e}", z.zone)
                })?;
            }
            for cidr in &z.allow_update {
                crate::security::acl::RecursionAcl::validate_cidr(cidr).map_err(|e| {
                    anyhow::anyhow!("authoritative.transfer.zones '{}' allow_update {e}", z.zone)
                })?;
            }
            for k in &z.tsig_keys {
                let canonical = crate::protocol::name::DnsName::from_str(k)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "authoritative.transfer.zones '{}' tsig_key {:?}: {e}",
                            z.zone,
                            k
                        )
                    })?
                    .to_dotted()
                    .to_ascii_lowercase();
                if !key_names.contains(&canonical) {
                    anyhow::bail!(
                        "authoritative.transfer.zones '{}' references unknown tsig_key {:?}",
                        z.zone,
                        k
                    );
                }
            }
            if let Some(ref nk) = z.notify_tsig_key {
                let canonical = crate::protocol::name::DnsName::from_str(nk)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "authoritative.transfer.zones '{}' notify_tsig_key {:?}: {e}",
                            z.zone,
                            nk
                        )
                    })?
                    .to_dotted()
                    .to_ascii_lowercase();
                if !key_names.contains(&canonical) {
                    anyhow::bail!(
                        "authoritative.transfer.zones '{}' references unknown notify_tsig_key {:?}",
                        z.zone,
                        nk
                    );
                }
            }
        }
        Ok(())
    }

    pub fn build_policy(&self) -> anyhow::Result<crate::auth::transfer::TransferPolicy> {
        self.validate()?;
        if !self.enabled {
            return Ok(crate::auth::transfer::TransferPolicy::disabled());
        }
        let mut keyring = crate::protocol::tsig::TsigKeyRing::new();
        for entry in &self.tsig_keys {
            let secret_b64 = if let Some(var) = entry.secret.strip_prefix("env:") {
                std::env::var(var).map_err(|_| {
                    anyhow::anyhow!(
                        "TSIG key '{}' references unset environment variable '{var}'",
                        entry.name
                    )
                })?
            } else {
                entry.secret.clone()
            };
            let key = crate::protocol::tsig::TsigKey::from_base64(
                &entry.name,
                &entry.algorithm,
                &secret_b64,
            )?;
            if key.algorithm == crate::protocol::tsig::TsigAlgorithm::HmacSha1 {
                tracing::warn!(
                    key = %key.name,
                    "TSIG key uses hmac-sha1, which RFC 8945 §6 does not recommend; move its peers to hmac-sha256"
                );
            }
            if key.secret_is_short() {
                tracing::warn!(
                    key = %key.name,
                    "TSIG secret is shorter than the HMAC output (RFC 8945 §8); replace it with a longer random one"
                );
            }
            keyring.insert(key);
        }
        let global_allowed_keys: Vec<String> = self
            .allowed_tsig_keys
            .iter()
            .map(|k| {
                crate::protocol::name::DnsName::from_str(k)
                    .map(|n| n.to_dotted().to_ascii_lowercase())
            })
            .collect::<Result<_, _>>()?;
        let global = crate::auth::transfer::ZoneTransferRule {
            allow_transfer: crate::security::acl::RecursionAcl::from_cidrs(&self.allow_transfer),
            allow_notify: crate::security::acl::RecursionAcl::from_cidrs(&self.allow_notify),
            allow_update: crate::security::acl::RecursionAcl::from_cidrs(&self.allow_update),
            also_notify: self.also_notify.clone(),
            allowed_tsig_keys: global_allowed_keys,
            require_tsig: self.require_tsig,
            notify_tsig_key: self.notify_tsig_key.clone(),
        };
        let mut zones = std::collections::HashMap::new();
        for z in &self.zones {
            let origin = crate::protocol::name::DnsName::from_str(&z.zone)?
                .to_dotted()
                .to_ascii_lowercase();
            let allowed_keys: Vec<String> = z
                .tsig_keys
                .iter()
                .map(|k| {
                    crate::protocol::name::DnsName::from_str(k)
                        .map(|n| n.to_dotted().to_ascii_lowercase())
                })
                .collect::<Result<_, _>>()?;
            zones.insert(
                origin,
                crate::auth::transfer::ZoneTransferRule {
                    allow_transfer: crate::security::acl::RecursionAcl::from_cidrs(
                        &z.allow_transfer,
                    ),
                    allow_notify: crate::security::acl::RecursionAcl::from_cidrs(&z.allow_notify),
                    allow_update: crate::security::acl::RecursionAcl::from_cidrs(&z.allow_update),
                    also_notify: z.also_notify.clone(),
                    allowed_tsig_keys: allowed_keys,
                    require_tsig: z.require_tsig,
                    notify_tsig_key: z.notify_tsig_key.clone(),
                },
            );
        }
        Ok(crate::auth::transfer::TransferPolicy::new(
            true, keyring, global, zones,
        ))
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuthSource {
    ZoneFiles,
    Database,
    None,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    pub connection: String,

    /// Maximum PostgreSQL pool connections (`1..=200`, default `10`).
    #[serde(default = "default_db_max_connections")]
    pub max_connections: u32,

    /// Connection pool acquire timeout in milliseconds (`100..=60000`, default `5000`).
    #[serde(default = "default_db_acquire_timeout_ms")]
    pub acquire_timeout_ms: u64,

    /// Periodic full-catalog reconciliation interval in seconds (`1..=300`, default `5`).
    #[serde(default = "default_db_reconcile_interval_secs")]
    pub reconcile_interval_secs: u64,

    /// Local copy of the last catalog loaded from PostgreSQL. When set, the
    /// server keeps it up to date, and serves it read-only if PostgreSQL is
    /// unreachable at startup. Unset by default: without it, an unreachable
    /// database stops the server from starting.
    #[serde(default)]
    pub snapshot_file: Option<PathBuf>,

    /// Oldest snapshot the server serves at startup, counted from the last
    /// time PostgreSQL confirmed it (`60..=31536000`, default `604800`, 7 days).
    #[serde(default = "default_db_snapshot_max_age_secs")]
    pub snapshot_max_age_secs: u64,
}

pub const DEFAULT_DB_MAX_CONNECTIONS: u32 = 10;
pub const MAX_DB_MAX_CONNECTIONS: u32 = 200;
pub const DEFAULT_DB_ACQUIRE_TIMEOUT_MS: u64 = 5_000;
pub const MIN_DB_ACQUIRE_TIMEOUT_MS: u64 = 100;
pub const MAX_DB_ACQUIRE_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_DB_RECONCILE_INTERVAL_SECS: u64 = 5;
pub const MAX_DB_RECONCILE_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_DB_SNAPSHOT_MAX_AGE_SECS: u64 = 7 * 86_400;
pub const MIN_DB_SNAPSHOT_MAX_AGE_SECS: u64 = 60;
pub const MAX_DB_SNAPSHOT_MAX_AGE_SECS: u64 = 365 * 86_400;

fn default_db_max_connections() -> u32 {
    DEFAULT_DB_MAX_CONNECTIONS
}
fn default_db_acquire_timeout_ms() -> u64 {
    DEFAULT_DB_ACQUIRE_TIMEOUT_MS
}
fn default_db_reconcile_interval_secs() -> u64 {
    DEFAULT_DB_RECONCILE_INTERVAL_SECS
}
fn default_db_snapshot_max_age_secs() -> u64 {
    DEFAULT_DB_SNAPSHOT_MAX_AGE_SECS
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlConfig {
    #[serde(default = "default_control_socket")]
    pub socket: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetricsConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_metrics_addr")]
    pub address: SocketAddr,

    #[serde(default)]
    pub allow_unauthenticated_network: bool,
}

impl MetricsConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.enabled && !self.address.ip().is_loopback() && !self.allow_unauthenticated_network {
            anyhow::bail!(
                "metrics.address {} is not loopback and metrics have no authentication; bind it to \
                 loopback, or set metrics.allow_unauthenticated_network = true when deployment \
                 policy restricts the network (for example an internal container network)",
                self.address
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,

    #[serde(default = "default_log_format")]
    pub format: LogFormat,

    /// Emit one INFO line per resolved query (source, qname, qtype, rcode,
    /// transport). Off by default — busy resolvers can produce a lot of
    /// volume and operators should opt in.
    #[serde(default)]
    pub query_log: bool,

    /// Redact client IPs (/24 IPv4, /48 IPv6, no source port) and QNAME
    /// subdomains (registrable two-label suffix only) when `query_log = true`.
    /// Enabled by default (OPS-002).
    #[serde(default = "default_true")]
    pub query_log_redact: bool,

    /// Optional dedicated file path for query logs. Created with owner-only
    /// `0600` permissions on Unix so query logs remain access-controlled
    /// separately from general service logs.
    #[serde(default)]
    pub query_log_file: Option<PathBuf>,

    /// Documented retention window in days (`1..=365`, default 7) enforced by
    /// the host log rotation / journald policy when query logging is enabled.
    #[serde(default = "default_query_log_retention_days")]
    pub query_log_retention_days: u32,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Text,
}

/// Security posture profile for `[security]` (`SEC-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    /// Default private/internal deployment posture (loopback/private ACLs).
    #[default]
    Private,
    /// Hardened preset for internet-facing / open recursive resolvers: enforces
    /// OS sandboxing, mandatory UDP RRL, tighter per-source QPS/stream caps,
    /// bounded UDP miss concurrency, and stricter recursion depth.
    PublicResolver,
}

pub const PUBLIC_RESOLVER_MAX_RATE_LIMIT: u32 = 200;
pub const PUBLIC_RESOLVER_MAX_RRL_RPS: u32 = 25;
pub const PUBLIC_RESOLVER_MAX_TCP_CONNS_PER_IP: usize = 32;
pub const PUBLIC_RESOLVER_MAX_UDP_INFLIGHT: usize = 2048;
pub const PUBLIC_RESOLVER_MAX_RECURSION_DEPTH: u8 = 20;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Deployment security profile (`"private"` default, or `"public_resolver"`).
    #[serde(default)]
    pub profile: SecurityProfile,

    #[serde(default = "default_true")]
    pub sandbox: bool,

    #[serde(default = "default_rate_limit")]
    pub rate_limit: u32,

    /// IPv6 aggregation prefix length for per-source rate limiting (`1..=128`, default `/64`).
    #[serde(default = "default_rate_limit_ipv6_prefix_len")]
    pub rate_limit_ipv6_prefix_len: u8,

    /// Maximum identical UDP responses per second per public source prefix (`0` disables RRL).
    #[serde(default = "default_rrl_responses_per_second")]
    pub rrl_responses_per_second: u32,

    /// RRL slip ratio: `0` drops all limited replies, `1` sends `TC=1` for all limited replies,
    /// `N > 1` sends `TC=1` for every Nth limited reply and drops the rest.
    #[serde(default = "default_rrl_slip")]
    pub rrl_slip: u32,

    /// IPv4 prefix length for RRL buckets (`1..=32`, default `/24`).
    #[serde(default = "default_rrl_ipv4_prefix_len")]
    pub rrl_ipv4_prefix_len: u8,

    /// IPv6 prefix length for RRL buckets (`1..=128`, default `/56`).
    #[serde(default = "default_rrl_ipv6_prefix_len")]
    pub rrl_ipv6_prefix_len: u8,

    /// CIDR ranges allowed to make recursive queries.
    /// An empty list denies recursion; configure a universal CIDR explicitly to open it.
    /// Example: ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "192.168.0.0/16"]
    #[serde(default = "default_allow_recursion")]
    pub allow_recursion: Vec<String>,
}

// --- Defaults ---

fn default_user() -> String {
    "rdns".into()
}
fn default_group() -> String {
    "rdns".into()
}
fn default_allow_recursion() -> Vec<String> {
    vec!["127.0.0.0/8".into(), "::1/128".into()]
}
fn default_rate_limit_ipv6_prefix_len() -> u8 {
    crate::security::rate_limit::DEFAULT_RATE_LIMIT_IPV6_PREFIX_LEN
}
fn default_rrl_responses_per_second() -> u32 {
    crate::security::rrl::DEFAULT_RRL_RESPONSES_PER_SECOND
}
fn default_rrl_slip() -> u32 {
    crate::security::rrl::DEFAULT_RRL_SLIP
}
fn default_rrl_ipv4_prefix_len() -> u8 {
    crate::security::rrl::DEFAULT_RRL_IPV4_PREFIX_LEN
}
fn default_rrl_ipv6_prefix_len() -> u8 {
    crate::security::rrl::DEFAULT_RRL_IPV6_PREFIX_LEN
}
fn default_pidfile() -> PathBuf {
    "/var/run/rdns/rdns.pid".into()
}
fn default_udp_addrs() -> Vec<SocketAddr> {
    vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()]
}
fn default_tcp_addrs() -> Vec<SocketAddr> {
    vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()]
}
fn default_max_entries() -> usize {
    1_000_000
}
fn default_max_bytes() -> usize {
    crate::cache::DEFAULT_MAX_ESTIMATED_BYTES
}
fn default_udp_max_inflight() -> usize {
    DEFAULT_UDP_MAX_INFLIGHT
}
fn default_max_ttl() -> u32 {
    86400
}
fn default_min_ttl() -> u32 {
    0
}
fn default_negative_ttl() -> u32 {
    300
}
fn default_stale_max_ttl() -> u32 {
    86400 // 1 day, RFC 8767 suggests 1-3
}
fn default_stale_response_timeout_ms() -> u64 {
    crate::resolver::recursive::DEFAULT_STALE_RESPONSE_TIMEOUT.as_millis() as u64
}
const STALE_RESPONSE_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 100..=10_000;
fn default_stale_answer_ttl() -> u32 {
    30 // RFC 8767 §5
}
fn default_true() -> bool {
    true
}
fn default_max_recursion_depth() -> u8 {
    30
}
fn default_dns64_prefix() -> String {
    "64:ff9b::/96".to_string() // RFC 6052 well-known prefix
}
fn default_auth_source() -> AuthSource {
    AuthSource::None
}
fn default_zone_dir() -> PathBuf {
    "/etc/rdns/zones".into()
}
fn default_control_socket() -> PathBuf {
    "/var/run/rdns/control.sock".into()
}
fn default_metrics_addr() -> SocketAddr {
    "127.0.0.1:9153".parse().unwrap()
}
fn default_log_level() -> String {
    "info".into()
}
fn default_log_format() -> LogFormat {
    LogFormat::Json
}
fn default_query_log_retention_days() -> u32 {
    7
}
fn default_rate_limit() -> u32 {
    1000
}

// --- Default trait impls ---

impl Default for ListenersConfig {
    fn default() -> Self {
        Self {
            udp: default_udp_addrs(),
            tcp: default_tcp_addrs(),
            tls: None,
            doh: None,
            doq: None,
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: default_max_entries(),
            max_bytes: default_max_bytes(),
            max_ttl: default_max_ttl(),
            min_ttl: default_min_ttl(),
            negative_ttl: default_negative_ttl(),
            serve_stale: true,
            stale_max_ttl: default_stale_max_ttl(),
            stale_answer_ttl: default_stale_answer_ttl(),
            stale_response_timeout_ms: default_stale_response_timeout_ms(),
        }
    }
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            forwarders: Vec::new(),
            dot_forwarders: Vec::new(),
            doh_forwarders: Vec::new(),
            doq_forwarders: Vec::new(),
            dnssec: true,
            dnssec_trust_anchor_state_file: None,
            dnssec_trust_anchors: Vec::new(),
            qname_minimization: true,
            max_recursion_depth: 30,
            outgoing_addresses: Vec::new(),
            outgoing_avoid_ports: Vec::new(),
            forward_zones: Vec::new(),
            dns64: false,
            dns64_prefix: default_dns64_prefix(),
            dns64_ranges: Vec::new(),
            dns64_well_known_prefix_for_private: false,
            dns64_excluded_ipv6_prefixes: Vec::new(),
            query_timeout_ms: 0,
        }
    }
}

impl Default for AuthoritativeConfig {
    fn default() -> Self {
        Self {
            source: AuthSource::None,
            directory: default_zone_dir(),
            any_hinfo_ttl: default_any_hinfo_ttl(),
            database: None,
            transfer: TransferConfig::default(),
            dnssec: AuthoritativeDnssecConfig::default(),
            secondary_zones: Vec::new(),
            ecs_views: Vec::new(),
        }
    }
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            socket: default_control_socket(),
        }
    }
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: default_metrics_addr(),
            allow_unauthenticated_network: false,
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: LogFormat::Json,
            query_log: false,
            query_log_redact: true,
            query_log_file: None,
            query_log_retention_days: default_query_log_retention_days(),
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            profile: SecurityProfile::Private,
            sandbox: true,
            rate_limit: default_rate_limit(),
            rate_limit_ipv6_prefix_len: default_rate_limit_ipv6_prefix_len(),
            rrl_responses_per_second: default_rrl_responses_per_second(),
            rrl_slip: default_rrl_slip(),
            rrl_ipv4_prefix_len: default_rrl_ipv4_prefix_len(),
            rrl_ipv6_prefix_len: default_rrl_ipv6_prefix_len(),
            allow_recursion: default_allow_recursion(),
        }
    }
}

impl SecurityConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if !(1..=128).contains(&self.rate_limit_ipv6_prefix_len) {
            anyhow::bail!("security.rate_limit_ipv6_prefix_len must be between 1 and 128");
        }
        if !(1..=32).contains(&self.rrl_ipv4_prefix_len) {
            anyhow::bail!("security.rrl_ipv4_prefix_len must be between 1 and 32");
        }
        if !(1..=128).contains(&self.rrl_ipv6_prefix_len) {
            anyhow::bail!("security.rrl_ipv6_prefix_len must be between 1 and 128");
        }
        Ok(())
    }
}

/// Response Policy Zone configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpzConfig {
    /// When `true` (default), startup fails if any configured RPZ zone file
    /// cannot be read or contains malformed policy rules. Set `false` only to
    /// explicitly opt into fail-open startup (`POL-002`).
    #[serde(default = "default_true")]
    pub fail_closed: bool,

    /// Explicit matching precedence across configured policy zones (`POL-002`).
    /// Defaults to `exact_first`; set `first_zone` to let earlier zones win
    /// even when they match via wildcard against a later zone's exact rule.
    #[serde(default)]
    pub precedence: crate::rpz::RpzPrecedence,

    /// RPZ zone files to load at startup.
    #[serde(default)]
    pub zones: Vec<RpzZoneConfig>,
}

impl Default for RpzConfig {
    fn default() -> Self {
        Self {
            fail_closed: true,
            precedence: crate::rpz::RpzPrecedence::default(),
            zones: Vec::new(),
        }
    }
}

/// A single RPZ zone file reference.
#[derive(Debug, Clone, Deserialize)]
pub struct RpzZoneConfig {
    /// Policy zone name (e.g. "rpz.local").
    pub name: String,
    /// Path to the RPZ zone file.
    pub file: PathBuf,
    /// Optional policy action override applied to every trigger loaded from
    /// this zone (`nxdomain`, `nodata`, `passthru`, or `drop`, `POL-002`).
    #[serde(default)]
    pub action_override: Option<crate::rpz::RpzActionOverride>,
}

impl Config {
    /// Construct a validated hardened configuration preset for internet-facing
    /// public recursive resolvers (`SEC-004`).
    #[cfg(test)]
    pub fn public_resolver_preset() -> Self {
        Self {
            server: ServerConfig {
                mode: ServerMode::Resolver,
                user: default_user(),
                group: default_group(),
                pidfile: default_pidfile(),
            },
            listeners: ListenersConfig::default(),
            cache: CacheConfig::default(),
            limits: LimitsConfig {
                udp_max_inflight: PUBLIC_RESOLVER_MAX_UDP_INFLIGHT,
                tcp_max_connections_per_ip: PUBLIC_RESOLVER_MAX_TCP_CONNS_PER_IP,
                tcp_max_connections: default_tcp_max_connections(),
                doh_max_connections: default_doh_max_connections(),
                doq_max_connections: default_doq_max_connections(),
            },
            resolver: ResolverConfig {
                max_recursion_depth: PUBLIC_RESOLVER_MAX_RECURSION_DEPTH,
                ..ResolverConfig::default()
            },
            authoritative: AuthoritativeConfig::default(),
            control: ControlConfig::default(),
            metrics: MetricsConfig::default(),
            logging: LoggingConfig::default(),
            security: SecurityConfig {
                profile: SecurityProfile::PublicResolver,
                sandbox: true,
                rate_limit: PUBLIC_RESOLVER_MAX_RATE_LIMIT,
                rrl_responses_per_second: PUBLIC_RESOLVER_MAX_RRL_RPS,
                allow_recursion: vec!["0.0.0.0/0".into(), "::/0".into()],
                ..SecurityConfig::default()
            },
            rpz: RpzConfig::default(),
            edns: EdnsConfig::default(),
            api: ApiConfig::default(),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.listeners.validate()?;
        self.resolver.validate()?;
        self.edns.validate()?;
        self.cache.validate()?;
        self.limits.validate()?;
        self.security.validate()?;
        self.validate_security_profile()?;
        self.authoritative.validate()?;
        self.rpz.validate()?;
        self.api.validate()?;
        self.logging.validate()?;
        self.metrics.validate()
    }

    fn validate_security_profile(&self) -> anyhow::Result<()> {
        if self.security.profile != SecurityProfile::PublicResolver {
            return Ok(());
        }
        if !self.security.sandbox {
            anyhow::bail!(
                "security.profile = \"public_resolver\" requires security.sandbox = true"
            );
        }
        if !(1..=PUBLIC_RESOLVER_MAX_RATE_LIMIT).contains(&self.security.rate_limit) {
            anyhow::bail!(
                "security.profile = \"public_resolver\" requires security.rate_limit in 1..={PUBLIC_RESOLVER_MAX_RATE_LIMIT} (got {})",
                self.security.rate_limit
            );
        }
        if !(1..=PUBLIC_RESOLVER_MAX_RRL_RPS).contains(&self.security.rrl_responses_per_second) {
            anyhow::bail!(
                "security.profile = \"public_resolver\" requires security.rrl_responses_per_second in 1..={PUBLIC_RESOLVER_MAX_RRL_RPS} (got {})",
                self.security.rrl_responses_per_second
            );
        }
        if !(1..=PUBLIC_RESOLVER_MAX_TCP_CONNS_PER_IP)
            .contains(&self.limits.tcp_max_connections_per_ip)
        {
            anyhow::bail!(
                "security.profile = \"public_resolver\" requires limits.tcp_max_connections_per_ip in 1..={PUBLIC_RESOLVER_MAX_TCP_CONNS_PER_IP} (got {})",
                self.limits.tcp_max_connections_per_ip
            );
        }
        if !(1..=PUBLIC_RESOLVER_MAX_UDP_INFLIGHT).contains(&self.limits.udp_max_inflight) {
            anyhow::bail!(
                "security.profile = \"public_resolver\" requires limits.udp_max_inflight in 1..={PUBLIC_RESOLVER_MAX_UDP_INFLIGHT} (got {})",
                self.limits.udp_max_inflight
            );
        }
        if !(1..=PUBLIC_RESOLVER_MAX_RECURSION_DEPTH).contains(&self.resolver.max_recursion_depth) {
            anyhow::bail!(
                "security.profile = \"public_resolver\" requires resolver.max_recursion_depth in 1..={PUBLIC_RESOLVER_MAX_RECURSION_DEPTH} (got {})",
                self.resolver.max_recursion_depth
            );
        }
        Ok(())
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read config file {}: {}", path.display(), e))?;
        let mut config: Config = toml::from_str(&content)
            .map_err(|e| anyhow::anyhow!("Failed to parse config: {}", e))?;
        config.validate()?;
        if let Some(database) = config.authoritative.database.as_mut()
            && let Some(variable) = database.connection.strip_prefix("env:")
        {
            database.connection = std::env::var(variable).map_err(|_| {
                anyhow::anyhow!(
                    "database connection references unset environment variable '{variable}'"
                )
            })?;
        }
        Ok(config)
    }
}

impl CacheConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.serve_stale && self.stale_answer_ttl == 0 {
            anyhow::bail!(
                "cache.stale_answer_ttl must be greater than zero when serve_stale is enabled"
            );
        }
        if !STALE_RESPONSE_TIMEOUT_MS.contains(&self.stale_response_timeout_ms) {
            anyhow::bail!(
                "cache.stale_response_timeout_ms must be between {} and {} (got {})",
                STALE_RESPONSE_TIMEOUT_MS.start(),
                STALE_RESPONSE_TIMEOUT_MS.end(),
                self.stale_response_timeout_ms
            );
        }
        Ok(())
    }
}

impl AuthoritativeConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.any_hinfo_ttl > MAX_ANY_HINFO_TTL {
            anyhow::bail!(
                "authoritative.any_hinfo_ttl must be at most {MAX_ANY_HINFO_TTL} seconds (got {})",
                self.any_hinfo_ttl
            );
        }
        if let Some(db) = &self.database {
            db.validate()?;
        }
        self.transfer.validate()?;
        // RFC 2136 §3.5: an update is on stable storage before it is answered.
        // Only PostgreSQL stores one; zone files are read, never written.
        let updates_allowed = !self.transfer.allow_update.is_empty()
            || self
                .transfer
                .zones
                .iter()
                .any(|zone| !zone.allow_update.is_empty());
        if updates_allowed && self.source != AuthSource::Database {
            anyhow::bail!(
                "authoritative.transfer allow_update requires authoritative.source = \"database\": \
                 RFC 2136 updates are stored in PostgreSQL before they are answered"
            );
        }
        self.dnssec.validate()?;
        for (i, rule) in self.ecs_views.iter().enumerate() {
            rule.validate(i)?;
        }
        let mut seen_secondary = std::collections::HashSet::new();
        let configured_tsig_names: std::collections::HashSet<String> = self
            .transfer
            .tsig_keys
            .iter()
            .filter_map(|k| crate::protocol::name::DnsName::from_str(&k.name).ok())
            .map(|n| n.to_dotted().to_ascii_lowercase())
            .collect();
        for sec in &self.secondary_zones {
            let origin = crate::protocol::name::DnsName::from_str(&sec.zone).map_err(|e| {
                anyhow::anyhow!(
                    "authoritative.secondary_zones invalid zone '{}': {e}",
                    sec.zone
                )
            })?;
            let canonical = origin.to_dotted().to_ascii_lowercase();
            if !seen_secondary.insert(canonical.clone()) {
                anyhow::bail!("duplicate authoritative.secondary_zones entry for '{canonical}'");
            }
            if sec.primaries.is_empty() {
                anyhow::bail!(
                    "authoritative.secondary_zones '{}' requires at least one primary address",
                    sec.zone
                );
            }
            for primary in &sec.primaries {
                primary.parse::<std::net::SocketAddr>().map_err(|e| {
                    anyhow::anyhow!(
                        "authoritative.secondary_zones '{}' invalid primary '{}': {e}",
                        sec.zone,
                        primary
                    )
                })?;
            }
            for cidr in &sec.allow_update_forwarding {
                crate::security::acl::RecursionAcl::validate_cidr(cidr).map_err(|e| {
                    anyhow::anyhow!(
                        "authoritative.secondary_zones '{}' allow_update_forwarding {e}",
                        sec.zone
                    )
                })?;
            }
            if !sec.allow_update_forwarding.is_empty() && !self.transfer.enabled {
                anyhow::bail!(
                    "authoritative.secondary_zones '{}' allow_update_forwarding requires authoritative.transfer.enabled = true",
                    sec.zone
                );
            }
            if sec.min_refresh_secs == 0 || sec.max_refresh_secs < sec.min_refresh_secs {
                anyhow::bail!(
                    "authoritative.secondary_zones '{}' requires 1 <= min_refresh_secs <= max_refresh_secs",
                    sec.zone
                );
            }
            if let Some(ref key_name) = sec.tsig_key {
                let parsed = crate::protocol::name::DnsName::from_str(key_name).map_err(|e| {
                    anyhow::anyhow!(
                        "authoritative.secondary_zones '{}' invalid tsig_key '{}': {e}",
                        sec.zone,
                        key_name
                    )
                })?;
                let key_id = parsed.to_dotted().to_ascii_lowercase();
                if !configured_tsig_names.contains(&key_id) {
                    anyhow::bail!(
                        "authoritative.secondary_zones '{}' references unknown tsig_key '{}' (must be defined in [[authoritative.transfer.tsig_keys]])",
                        sec.zone,
                        key_name
                    );
                }
            }
        }
        Ok(())
    }
}

impl DatabaseConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if !(1..=MAX_DB_MAX_CONNECTIONS).contains(&self.max_connections) {
            anyhow::bail!(
                "authoritative.database.max_connections must be between 1 and {MAX_DB_MAX_CONNECTIONS}"
            );
        }
        if !(MIN_DB_ACQUIRE_TIMEOUT_MS..=MAX_DB_ACQUIRE_TIMEOUT_MS)
            .contains(&self.acquire_timeout_ms)
        {
            anyhow::bail!(
                "authoritative.database.acquire_timeout_ms must be between {MIN_DB_ACQUIRE_TIMEOUT_MS} and {MAX_DB_ACQUIRE_TIMEOUT_MS}"
            );
        }
        if !(1..=MAX_DB_RECONCILE_INTERVAL_SECS).contains(&self.reconcile_interval_secs) {
            anyhow::bail!(
                "authoritative.database.reconcile_interval_secs must be between 1 and {MAX_DB_RECONCILE_INTERVAL_SECS}"
            );
        }
        if !(MIN_DB_SNAPSHOT_MAX_AGE_SECS..=MAX_DB_SNAPSHOT_MAX_AGE_SECS)
            .contains(&self.snapshot_max_age_secs)
        {
            anyhow::bail!(
                "authoritative.database.snapshot_max_age_secs must be between {MIN_DB_SNAPSHOT_MAX_AGE_SECS} and {MAX_DB_SNAPSHOT_MAX_AGE_SECS}"
            );
        }
        if let Some(path) = &self.snapshot_file
            && path.file_name().is_none()
        {
            anyhow::bail!(
                "authoritative.database.snapshot_file must name a file, got {}",
                path.display()
            );
        }
        Ok(())
    }
}

impl RpzConfig {
    /// Policy zone names must parse, must not be the root, and must be
    /// unique: zones are keyed by name, so a duplicate would share one
    /// registry entry and only one of its files would be reloaded.
    fn validate(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::HashSet::new();
        for zone in &self.zones {
            let name = crate::protocol::name::DnsName::from_str(&zone.name)
                .map_err(|e| anyhow::anyhow!("rpz zone name {:?} is invalid: {e}", zone.name))?;
            if name.labels().is_empty() {
                anyhow::bail!("rpz zone name {:?} must not be the root", zone.name);
            }
            if !seen.insert(name.to_dotted().to_ascii_lowercase()) {
                anyhow::bail!("rpz zone name {:?} is configured more than once", zone.name);
            }
        }
        Ok(())
    }
}

impl LoggingConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if !(1..=365).contains(&self.query_log_retention_days) {
            anyhow::bail!("logging.query_log_retention_days must be between 1 and 365");
        }
        if let Some(path) = &self.query_log_file
            && path.as_os_str().is_empty()
        {
            anyhow::bail!("logging.query_log_file must not be empty");
        }
        Ok(())
    }
}

/// Open or create the dedicated query-log file with owner-only `0600`
/// permissions on Unix (OPS-002 access control).
pub fn open_access_controlled_query_log(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

impl Config {
    /// Render the effective resolved configuration as pretty-printed JSON with
    /// credential-bearing fields redacted. Secret environment variables and key
    /// file contents are never read or emitted.
    pub fn effective_config_json(&self) -> String {
        let value = serde_json::json!({
            "server": {
                "mode": format!("{:?}", self.server.mode).to_ascii_lowercase(),
                "user": self.server.user,
                "group": self.server.group,
                "pidfile": self.server.pidfile,
            },
            "listeners": {
                "udp": self.listeners.udp,
                "tcp": self.listeners.tcp,
                "tls_enabled": self.listeners.tls.is_some(),
                "doh_enabled": self.listeners.doh.is_some(),
                "doq_enabled": self.listeners.doq.is_some(),
            },
            "cache": {
                "max_entries": self.cache.max_entries,
                "max_bytes": self.cache.max_bytes,
                "max_ttl": self.cache.max_ttl,
                "min_ttl": self.cache.min_ttl,
                "negative_ttl": self.cache.negative_ttl,
                "serve_stale": self.cache.serve_stale,
                "stale_max_ttl": self.cache.stale_max_ttl,
                "stale_answer_ttl": self.cache.stale_answer_ttl,
                "stale_response_timeout_ms": self.cache.stale_response_timeout_ms,
            },
            "limits": {
                "udp_max_inflight": self.limits.udp_max_inflight,
                "tcp_max_connections_per_ip": self.limits.tcp_max_connections_per_ip,
                "tcp_max_connections": self.limits.tcp_max_connections,
                "doh_max_connections": self.limits.doh_max_connections,
                "doq_max_connections": self.limits.doq_max_connections,
            },
            "resolver": {
                "forwarders": self.resolver.forwarders,
                "dot_forwarders_count": self.resolver.dot_forwarders.len(),
                "doh_forwarders_count": self.resolver.doh_forwarders.len(),
                "doq_forwarders_count": self.resolver.doq_forwarders.len(),
                "forward_zones_count": self.resolver.forward_zones.len(),
                "dnssec": self.resolver.dnssec,
                "qname_minimization": self.resolver.qname_minimization,
                "outgoing_addresses": self.resolver.outgoing_addresses,
                "outgoing_avoid_ports": self.resolver.outgoing_avoid_ports,
            },
            "authoritative": {
                "database": self.authoritative.database.as_ref().map(|db| serde_json::json!({
                    "connection": redact_connection_url(&db.connection),
                    "max_connections": db.max_connections,
                    "acquire_timeout_ms": db.acquire_timeout_ms,
                    "reconcile_interval_secs": db.reconcile_interval_secs,
                })),
                "secondary_zones_count": self.authoritative.secondary_zones.len(),
                "tsig_keys_count": self.authoritative.transfer.tsig_keys.len(),
            },
            "control": {
                "socket": self.control.socket,
            },
            "metrics": {
                "enabled": self.metrics.enabled,
                "address": self.metrics.address,
                "allow_unauthenticated_network": self.metrics.allow_unauthenticated_network,
            },
            "logging": {
                "level": self.logging.level,
                "format": format!("{:?}", self.logging.format).to_ascii_lowercase(),
                "query_log": self.logging.query_log,
            },
            "security": {
                "profile": format!("{:?}", self.security.profile).to_ascii_lowercase(),
            },
            "rpz": {
                "fail_closed": self.rpz.fail_closed,
                "precedence": format!("{:?}", self.rpz.precedence).to_ascii_lowercase(),
                "zones_count": self.rpz.zones.len(),
            },
            "edns": {
                "udp_payload_size": self.edns.udp_payload_size,
            },
            "api": {
                "enabled": self.api.enabled,
                "address": self.api.address,
                "token_env": self.api.token_env,
                "operator_id": self.api.operator_id,
                "additional_tokens": self.api.tokens.iter().map(|t| serde_json::json!({
                    "id": t.id,
                    "role": t.role.as_str(),
                    "token_env": t.token_env,
                })).collect::<Vec<_>>(),
                "allow_plain_http_network": self.api.allow_plain_http_network,
            },
        });
        serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Mask any password embedded in a database connection URI (`scheme://user:pass@host`).
fn redact_connection_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let Some((authority, tail)) = rest.split_once('@') else {
        return url.to_string();
    };
    let Some((user, _pass)) = authority.split_once(':') else {
        return url.to_string();
    };
    format!("{scheme}://{user}:<redacted>@{tail}")
}

impl LimitsConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if !(1..=MAX_UDP_MAX_INFLIGHT).contains(&self.udp_max_inflight) {
            anyhow::bail!("limits.udp_max_inflight must be between 1 and {MAX_UDP_MAX_INFLIGHT}");
        }
        for (name, value) in [
            ("limits.tcp_max_connections", self.tcp_max_connections),
            ("limits.doh_max_connections", self.doh_max_connections),
            ("limits.doq_max_connections", self.doq_max_connections),
        ] {
            if !(1..=MAX_LISTENER_CONNECTIONS).contains(&value) {
                anyhow::bail!("{name} must be between 1 and {MAX_LISTENER_CONNECTIONS}");
            }
        }
        Ok(())
    }
}

/// Initialise the tracing subscriber with a non-blocking writer.
///
/// Every `info!`/`debug!` goes through a bounded MPSC channel drained by a
/// dedicated background thread. When the channel fills, lines are dropped
/// instead of blocking the caller — DNS response paths must never stall on
/// log I/O. The returned `WorkerGuard` keeps the drain thread alive; it
/// must be bound to a `main`-lifetime variable (drop = flush + shutdown).
#[must_use = "drop the returned guard only when the process exits — losing it stops log output"]
pub fn init_logging(cfg: &LoggingConfig) -> WorkerGuard {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.level));

    let (writer, guard) = tracing_appender::non_blocking(std::io::stdout());

    match cfg.format {
        LogFormat::Json => {
            fmt()
                .json()
                .with_env_filter(filter)
                .with_writer(writer)
                .init();
        }
        LogFormat::Text => {
            fmt().with_env_filter(filter).with_writer(writer).init();
        }
    }

    guard
}

#[cfg(test)]
mod resolver_config_tests {
    use super::{
        CacheConfig, DEFAULT_UDP_MAX_INFLIGHT, LimitsConfig, MAX_UDP_MAX_INFLIGHT, ResolverConfig,
        SecurityConfig,
    };

    #[test]
    fn any_hinfo_ttl_has_a_default_and_a_maximum() {
        let parse = |text| toml::from_str::<super::AuthoritativeConfig>(text).unwrap();
        assert_eq!(parse("").any_hinfo_ttl, 3789);
        assert!(parse("any_hinfo_ttl = 86400").validate().is_ok());
        let error = parse("any_hinfo_ttl = 86401").validate().unwrap_err();
        assert!(error.to_string().contains("authoritative.any_hinfo_ttl"));
    }

    #[test]
    fn recursion_acl_defaults_to_loopback_only_even_when_security_is_omitted() {
        let default = SecurityConfig::default();
        let deserialized: SecurityConfig = toml::from_str("").unwrap();
        let expected = vec!["127.0.0.0/8".to_string(), "::1/128".to_string()];
        assert_eq!(default.allow_recursion, expected);
        assert_eq!(deserialized.allow_recursion, expected);
    }

    #[test]
    fn recursion_acl_can_be_explicitly_closed() {
        let configured: SecurityConfig = toml::from_str("allow_recursion = []").unwrap();
        assert!(configured.allow_recursion.is_empty());
    }

    #[test]
    fn serve_stale_requires_a_nonzero_response_ttl() {
        let enabled = CacheConfig {
            stale_answer_ttl: 0,
            ..CacheConfig::default()
        };
        assert!(enabled.validate().is_err());

        let disabled = CacheConfig {
            serve_stale: false,
            stale_answer_ttl: 0,
            ..CacheConfig::default()
        };
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn cache_memory_budget_defaults_to_a_bounded_value_and_is_configurable() {
        let defaults = CacheConfig::default();
        assert_eq!(defaults.max_bytes, 268_435_456);

        let configured: CacheConfig = toml::from_str("max_bytes = 4096").unwrap();
        assert_eq!(configured.max_bytes, 4096);
        assert_eq!(configured.max_entries, 1_000_000);
    }

    #[test]
    fn udp_inflight_limit_has_bounded_default_and_accepts_maximum() {
        assert_eq!(
            LimitsConfig::default().udp_max_inflight,
            DEFAULT_UDP_MAX_INFLIGHT
        );
        let configured: LimitsConfig = toml::from_str("udp_max_inflight = 8192").unwrap();
        assert_eq!(configured.udp_max_inflight, MAX_UDP_MAX_INFLIGHT);
        assert!(configured.validate().is_ok());
    }

    #[test]
    fn shipped_configurations_pass_validation() {
        for path in [
            "deploy/rdns.toml",
            "deploy/rdns-public-resolver.toml",
            "rdns.toml.example",
        ] {
            let text = std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path),
            )
            .unwrap();
            let config: super::Config =
                toml::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
            config.validate().unwrap_or_else(|e| panic!("{path}: {e}"));
        }
    }

    #[test]
    fn public_resolver_profile_enforces_hardened_abuse_and_concurrency_ceilings() {
        let valid = super::Config::public_resolver_preset();
        assert_eq!(
            valid.security.profile,
            super::SecurityProfile::PublicResolver
        );
        assert!(valid.validate().is_ok());

        let mut no_sandbox = valid.clone();
        no_sandbox.security.sandbox = false;
        assert!(no_sandbox.validate().is_err());

        for bad_rate in [0, super::PUBLIC_RESOLVER_MAX_RATE_LIMIT + 1] {
            let mut cfg = valid.clone();
            cfg.security.rate_limit = bad_rate;
            assert!(cfg.validate().is_err(), "accepted rate_limit={bad_rate}");
        }

        for bad_rrl in [0, super::PUBLIC_RESOLVER_MAX_RRL_RPS + 1] {
            let mut cfg = valid.clone();
            cfg.security.rrl_responses_per_second = bad_rrl;
            assert!(cfg.validate().is_err(), "accepted rrl_rps={bad_rrl}");
        }

        for bad_tcp in [0, super::PUBLIC_RESOLVER_MAX_TCP_CONNS_PER_IP + 1] {
            let mut cfg = valid.clone();
            cfg.limits.tcp_max_connections_per_ip = bad_tcp;
            assert!(cfg.validate().is_err(), "accepted tcp_per_ip={bad_tcp}");
        }

        let mut high_inflight = valid.clone();
        high_inflight.limits.udp_max_inflight = super::PUBLIC_RESOLVER_MAX_UDP_INFLIGHT + 1;
        assert!(high_inflight.validate().is_err());

        for bad_depth in [0, super::PUBLIC_RESOLVER_MAX_RECURSION_DEPTH + 1] {
            let mut cfg = valid.clone();
            cfg.resolver.max_recursion_depth = bad_depth;
            assert!(cfg.validate().is_err(), "accepted depth={bad_depth}");
        }
    }

    #[test]
    fn shipped_configurations_do_not_validate_through_docker_embedded_dns() {
        // Docker's embedded DNS answered without RRSIG records under OrbStack
        // (measured 2026-11-06), so validating through it fails every query.
        for path in [
            "deploy/rdns.toml",
            "deploy/rdns-public-resolver.toml",
            "rdns.toml.example",
        ] {
            let text = std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path),
            )
            .unwrap();
            let config: super::Config = toml::from_str(&text).unwrap();
            if config.resolver.dnssec {
                assert!(
                    !config
                        .resolver
                        .forwarders
                        .iter()
                        .any(|forwarder| forwarder.starts_with("127.0.0.11")),
                    "{path}: dnssec = true must not forward to Docker's embedded DNS"
                );
            }
        }
    }

    #[test]
    fn oidc_sign_in_is_validated_and_a_zone_limit_never_widens() {
        let api = |body: &str| -> anyhow::Result<()> {
            toml::from_str::<super::ApiConfig>(body)
                .map_err(anyhow::Error::from)?
                .validate()
        };
        let oidc = |change: (&str, &str)| {
            let body = r#"
[oidc]
issuer = "https://id.example.com/realms/main"
client_id = "rdns"
redirect_uri = "https://dns.example.com/login/callback"
session_minutes = 60

[[oidc.roles]]
group = "dns-admins"
role = "admin"

[[oidc.roles]]
group = "web"
role = "readonly"
zones = ["example.com."]
"#;
            assert!(body.contains(change.0), "{}", change.0);
            api(&body.replacen(change.0, change.1, 1))
        };
        oidc(("", "")).unwrap();
        oidc((
            "https://id.example.com/realms/main",
            "http://127.0.0.1:5556",
        ))
        .unwrap();
        for bad in [
            ("https://id.example.com", "http://id.example.com"),
            ("realms/main", "realms/main?x=1"),
            ("https://dns.example.com", "http://dns.example.com"),
            ("/login/callback", "/callback"),
            ("client_id = \"rdns\"", "client_id = \"\""),
            ("session_minutes = 60", "session_minutes = 4"),
            ("session_minutes = 60", "session_minutes = 1441"),
            ("session_minutes = 60", "scopes = [\"a b\"]"),
            ("group = \"web\"", "group = \"\""),
            ("role = \"readonly\"", "role = \"owner\""),
            ("[\"example.com.\"]", "[]"),
            ("[\"example.com.\"]", "[\".\"]"),
            ("[\"example.com.\"]", "[\"\"]"),
        ] {
            assert!(oidc(bad).is_err(), "accepted {bad:?}");
        }
        assert!(
            api("[oidc]\nissuer = \"https://a.example\"\nclient_id = \"c\"\nredirect_uri = \"https://b.example/login/callback\"\nroles = []").is_err()
        );

        // For a token, an entry that names no zone used to be dropped, which
        // left the token without any limit.
        let token = |zones: &str| {
            api(&format!(
                "[[tokens]]\nid = \"bot\"\nrole = \"admin\"\ntoken_env = \"T\"\nzones = {zones}"
            ))
        };
        token("[]").unwrap();
        token("[\"example.com\"]").unwrap();
        assert!(token("[\".\"]").is_err());
        assert!(token("[\"\"]").is_err());
    }

    #[test]
    fn plain_http_api_on_a_network_address_requires_explicit_deployment_policy() {
        let api = |text: &str| -> super::ApiConfig { toml::from_str(text).unwrap() };
        assert!(api("enabled = true").validate().is_ok());
        assert!(
            api("enabled = true\naddress = \"[::1]:8080\"")
                .validate()
                .is_ok()
        );
        assert!(
            api("enabled = false\naddress = \"0.0.0.0:8080\"")
                .validate()
                .is_ok()
        );
        assert!(
            api("enabled = true\naddress = \"0.0.0.0:8080\"\nallow_plain_http_network = true")
                .validate()
                .is_ok()
        );
        for address in ["0.0.0.0:8080", "192.0.2.10:8080", "[::]:8080"] {
            let config = api(&format!("enabled = true\naddress = \"{address}\""));
            assert!(
                config.validate().is_err(),
                "accepted plain HTTP API on {address}"
            );
        }
    }

    #[test]
    fn t1_unauthenticated_metrics_on_a_network_address_requires_explicit_deployment_policy() {
        let metrics = |text: &str| -> super::MetricsConfig { toml::from_str(text).unwrap() };
        assert!(metrics("enabled = true").validate().is_ok());
        assert!(
            metrics("enabled = true\naddress = \"[::1]:9153\"")
                .validate()
                .is_ok()
        );
        assert!(
            metrics("enabled = false\naddress = \"0.0.0.0:9153\"")
                .validate()
                .is_ok()
        );
        assert!(
            metrics(
                "enabled = true\naddress = \"0.0.0.0:9153\"\nallow_unauthenticated_network = true"
            )
            .validate()
            .is_ok()
        );
        for address in ["0.0.0.0:9153", "192.0.2.10:9153", "[::]:9153"] {
            let config = metrics(&format!("enabled = true\naddress = \"{address}\""));
            let err = config
                .validate()
                .expect_err(&format!("accepted unauthenticated metrics on {address}"))
                .to_string();
            assert!(
                err.contains("metrics.allow_unauthenticated_network"),
                "error message for {address} did not name metrics.allow_unauthenticated_network: {err}"
            );
        }
    }

    #[test]
    fn rpz_zone_names_must_be_valid_unique_and_not_the_root() {
        let rpz = |names: &[String]| -> super::RpzConfig {
            let zones = names
                .iter()
                .map(|name| format!("[[zones]]\nname = \"{name}\"\nfile = \"/dev/null\"\n"))
                .collect::<String>();
            toml::from_str(&zones).unwrap()
        };
        let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        assert!(rpz(&names(&["ads.rpz", "malware.rpz."])).validate().is_ok());
        for invalid in [
            names(&["bad..name"]),
            names(&["."]),
            names(&["ads.rpz", "ADS.rpz."]),
            vec!["a".repeat(64)],
        ] {
            assert!(rpz(&invalid).validate().is_err(), "accepted {invalid:?}");
        }
    }

    #[test]
    fn rpz_fail_closed_defaults_to_true_and_allows_explicit_opt_out() {
        let default_cfg: super::RpzConfig = toml::from_str("").unwrap();
        assert!(default_cfg.fail_closed);
        assert!(super::RpzConfig::default().fail_closed);

        let fail_open: super::RpzConfig = toml::from_str("fail_closed = false\n").unwrap();
        assert!(!fail_open.fail_closed);
    }

    #[test]
    fn rpz_precedence_and_action_override_config_defaults_and_overrides() {
        let defaults: super::RpzConfig = toml::from_str("").unwrap();
        assert_eq!(defaults.precedence, crate::rpz::RpzPrecedence::ExactFirst);

        let custom: super::RpzConfig = toml::from_str(
            r#"
            fail_closed = true
            precedence = "first_zone"

            [[zones]]
            name = "allow.rpz"
            file = "/etc/rdns/allow.rpz"
            action_override = "passthru"

            [[zones]]
            name = "block.rpz"
            file = "/etc/rdns/block.rpz"
            action_override = "drop"
            "#,
        )
        .unwrap();
        assert_eq!(custom.precedence, crate::rpz::RpzPrecedence::FirstZone);
        assert_eq!(custom.zones.len(), 2);
        assert_eq!(
            custom.zones[0].action_override,
            Some(crate::rpz::RpzActionOverride::Passthru)
        );
        assert_eq!(
            custom.zones[1].action_override,
            Some(crate::rpz::RpzActionOverride::Drop)
        );

        assert!(toml::from_str::<super::RpzConfig>("precedence = \"bogus\"\n").is_err());
        assert!(
            toml::from_str::<super::RpzConfig>(
                "[[zones]]\nname = \"a.rpz\"\nfile = \"/dev/null\"\naction_override = \"bogus\"\n"
            )
            .is_err()
        );
    }

    #[test]
    fn database_pool_settings_default_and_enforce_bounds() {
        let defaults: super::DatabaseConfig =
            toml::from_str("connection = \"postgres://localhost/rdns\"\n").unwrap();
        assert_eq!(defaults.max_connections, super::DEFAULT_DB_MAX_CONNECTIONS);
        assert_eq!(
            defaults.acquire_timeout_ms,
            super::DEFAULT_DB_ACQUIRE_TIMEOUT_MS
        );
        assert_eq!(
            defaults.reconcile_interval_secs,
            super::DEFAULT_DB_RECONCILE_INTERVAL_SECS
        );
        assert!(defaults.validate().is_ok());

        for bad in [
            "connection = \"postgres://localhost/rdns\"\nmax_connections = 0\n",
            "connection = \"postgres://localhost/rdns\"\nmax_connections = 201\n",
            "connection = \"postgres://localhost/rdns\"\nacquire_timeout_ms = 50\n",
            "connection = \"postgres://localhost/rdns\"\nacquire_timeout_ms = 60001\n",
            "connection = \"postgres://localhost/rdns\"\nreconcile_interval_secs = 0\n",
            "connection = \"postgres://localhost/rdns\"\nreconcile_interval_secs = 301\n",
        ] {
            let parsed: super::DatabaseConfig = toml::from_str(bad).unwrap();
            assert!(parsed.validate().is_err(), "accepted invalid config: {bad}");
        }
    }

    #[test]
    fn api_tokens_validate_unique_safe_principal_ids_and_roles() {
        let valid: super::ApiConfig = toml::from_str(
            r#"
            enabled = true
            operator_id = "primary-ops"
            [[tokens]]
            id = "ci-ro"
            role = "readonly"
            token_env = "RDNS_RO_TOKEN"
            [[tokens]]
            id = "rotation-admin"
            role = "admin"
            token_env = "RDNS_ADMIN_NEXT"
            "#,
        )
        .unwrap();
        assert!(valid.validate().is_ok());
        assert_eq!(valid.tokens.len(), 2);
        assert_eq!(valid.tokens[0].role, super::ApiRole::ReadOnly);
        assert_eq!(valid.tokens[1].role, super::ApiRole::Admin);

        for invalid in [
            "operator_id = \"bad id with spaces\"\n",
            "operator_id = \"\"\n",
            "[[tokens]]\nid = \"admin\"\nrole = \"readonly\"\ntoken_env = \"T\"\n",
            "[[tokens]]\nid = \"dup\"\nrole = \"readonly\"\ntoken_env = \"T1\"\n[[tokens]]\nid = \"dup\"\nrole = \"admin\"\ntoken_env = \"T2\"\n",
            "[[tokens]]\nid = \"empty-env\"\nrole = \"readonly\"\ntoken_env = \"\"\n",
        ] {
            let parsed: super::ApiConfig = toml::from_str(invalid).unwrap();
            assert!(
                parsed.validate().is_err(),
                "accepted invalid api config: {invalid}"
            );
        }
    }

    #[test]
    fn udp_inflight_limit_rejects_zero_and_values_above_hard_maximum() {
        for value in [0, MAX_UDP_MAX_INFLIGHT + 1] {
            let configured: LimitsConfig =
                toml::from_str(&format!("udp_max_inflight = {value}")).unwrap();
            assert!(
                configured.validate().is_err(),
                "accepted udp_max_inflight={value}"
            );
        }
    }

    #[test]
    fn listener_connection_limits_default_and_validate_bounds() {
        let defaults = LimitsConfig::default();
        assert_eq!(
            defaults.tcp_max_connections,
            super::DEFAULT_TCP_MAX_CONNECTIONS
        );
        assert_eq!(
            defaults.doh_max_connections,
            super::DEFAULT_DOH_MAX_CONNECTIONS
        );
        assert_eq!(
            defaults.doq_max_connections,
            super::DEFAULT_DOQ_MAX_CONNECTIONS
        );
        assert!(defaults.validate().is_ok());

        for field in [
            "tcp_max_connections",
            "doh_max_connections",
            "doq_max_connections",
        ] {
            for value in [0, super::MAX_LISTENER_CONNECTIONS + 1] {
                let configured: LimitsConfig =
                    toml::from_str(&format!("{field} = {value}")).unwrap();
                assert!(configured.validate().is_err(), "accepted {field}={value}");
            }
        }
    }

    #[test]
    fn redact_connection_url_masks_password_and_preserves_non_secret_parts() {
        assert_eq!(
            super::redact_connection_url("postgres://rdns:s3cr3t@127.0.0.1:5432/rdns"),
            "postgres://rdns:<redacted>@127.0.0.1:5432/rdns"
        );
        assert_eq!(
            super::redact_connection_url("postgres://rdns@127.0.0.1:5432/rdns"),
            "postgres://rdns@127.0.0.1:5432/rdns"
        );
    }

    #[test]
    fn partial_resolver_config_keeps_dnssec_enabled_by_default() {
        let config: ResolverConfig = toml::from_str("forwarders = []").unwrap();
        assert!(config.dnssec);
        assert!(config.dnssec_trust_anchor_state_file.is_none());
    }

    #[test]
    fn resolver_config_can_explicitly_disable_dnssec() {
        let config: ResolverConfig = toml::from_str("dnssec = false").unwrap();
        assert!(!config.dnssec);
    }

    #[test]
    fn resolver_config_checks_the_configured_trust_anchors() {
        let anchor = format!("corp.example. DS 1 13 2 {}", "00".repeat(32));
        let setting = format!("dnssec_trust_anchors = [\"{anchor}\"]");
        let config: ResolverConfig = toml::from_str(&setting).unwrap();
        assert_eq!(config.dnssec_trust_anchors, [anchor]);
        config.validate().unwrap();
        for refused in [
            format!("{setting}\ndnssec = false"),
            setting.replace("DS 1 13", "DS 1 5"),
        ] {
            let config: ResolverConfig = toml::from_str(&refused).unwrap();
            let error = config.validate().unwrap_err().to_string();
            assert!(error.contains("dnssec_trust_anchors"), "{error}");
        }
    }

    #[test]
    fn resolver_config_accepts_an_explicit_rfc5011_state_path() {
        let config: ResolverConfig =
            toml::from_str("dnssec_trust_anchor_state_file = '/var/lib/rdns/root-anchors.json'")
                .unwrap();
        assert_eq!(
            config.dnssec_trust_anchor_state_file.unwrap(),
            std::path::PathBuf::from("/var/lib/rdns/root-anchors.json")
        );
    }

    #[test]
    fn security_config_defaults_and_rejects_invalid_prefix_lengths() {
        let defaults: SecurityConfig = toml::from_str("").unwrap();
        assert_eq!(defaults.rate_limit_ipv6_prefix_len, 64);
        assert_eq!(defaults.rrl_responses_per_second, 100);
        assert_eq!(defaults.rrl_slip, 2);
        assert_eq!(defaults.rrl_ipv4_prefix_len, 24);
        assert_eq!(defaults.rrl_ipv6_prefix_len, 56);
        assert!(defaults.validate().is_ok());

        for bad in [
            "rate_limit_ipv6_prefix_len = 0\n",
            "rate_limit_ipv6_prefix_len = 129\n",
            "rrl_ipv4_prefix_len = 0\n",
            "rrl_ipv4_prefix_len = 33\n",
            "rrl_ipv6_prefix_len = 0\n",
            "rrl_ipv6_prefix_len = 129\n",
        ] {
            let parsed: SecurityConfig = toml::from_str(bad).unwrap();
            assert!(
                parsed.validate().is_err(),
                "accepted invalid security config: {bad}"
            );
        }
    }

    #[test]
    fn logging_config_defaults_to_opt_in_redacted_query_log_with_bounded_retention() {
        let defaults: super::LoggingConfig = toml::from_str("").unwrap();
        assert!(!defaults.query_log);
        assert!(defaults.query_log_redact);
        assert_eq!(defaults.query_log_retention_days, 7);
        assert!(defaults.query_log_file.is_none());
        assert!(defaults.validate().is_ok());

        for bad in [
            "query_log_retention_days = 0",
            "query_log_retention_days = 366",
            "query_log_file = \"\"",
        ] {
            let parsed: super::LoggingConfig = toml::from_str(bad).unwrap();
            assert!(
                parsed.validate().is_err(),
                "accepted invalid logging config: {bad}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn query_log_file_is_created_with_owner_only_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "rdns-query-log-perm-test-{}-{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let file = super::open_access_controlled_query_log(&path).unwrap();
        drop(file);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode, 0o600, "query log file must be owner-only (0600)");
    }

    #[test]
    fn edns_config_validates_nsid_cookie_secrets_and_redacts_debug() {
        let defaults: super::EdnsConfig = toml::from_str("").unwrap();
        assert_eq!(defaults.udp_payload_size, 1232);
        assert!(defaults.cookies_enabled);
        assert!(!defaults.cookies_require_valid);
        assert!(defaults.nsid.is_none());
        assert!(defaults.tcp_keepalive_enabled);
        assert!(defaults.extended_dns_errors);
        assert!(defaults.validate().is_ok());

        let valid_toml = format!(
            "udp_payload_size = 1232\ncookies_enabled = true\ncookies_require_valid = true\ncookie_secret = \"{}\"\ncookie_previous_secret = \"{}\"\nnsid = \"rdns-edge-01\"\ntcp_keepalive_enabled = true\nextended_dns_errors = true\n",
            "a".repeat(32),
            "b".repeat(32),
        );
        let valid: super::EdnsConfig = toml::from_str(&valid_toml).unwrap();
        assert!(valid.validate().is_ok());
        let dbg = format!("{valid:?}");
        assert!(!dbg.contains(&"a".repeat(16)));
        assert!(!dbg.contains(&"b".repeat(16)));
        assert!(dbg.contains("[REDACTED]"));
        let rt = crate::server::build_edns_runtime(&valid).unwrap();
        assert!(rt.cookies_require_valid);
        assert_eq!(rt.nsid.as_deref(), Some(b"rdns-edge-01".as_slice()));

        for bad in [
            r#"nsid = """#,
            r#"cookie_secret = "deadbeef""#,
            r#"cookie_secret = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz""#,
            r#"cookie_previous_secret = "1234""#,
        ] {
            let parsed: super::EdnsConfig = toml::from_str(bad).unwrap();
            assert!(
                parsed.validate().is_err(),
                "must reject invalid edns config: {bad}"
            );
        }
        let oversized_nsid = format!("nsid = \"{}\"", "a".repeat(256));
        let parsed: super::EdnsConfig = toml::from_str(&oversized_nsid).unwrap();
        assert!(parsed.validate().is_err());
    }

    #[test]
    fn doh_listener_and_dot_forwarder_configs_validate_strictly() {
        let raw = r#"
[server]
mode = "both"

[listeners.doh]
addresses = ["127.0.0.1:443"]
cert = "/etc/rdns/cert.pem"
key = "/etc/rdns/key.pem"
path = "/dns-query"

[[resolver.dot_forwarders]]
address = "1.1.1.1"
server_name = "cloudflare-dns.com"

[[resolver.dot_forwarders]]
address = "[2606:4700:4700::1111]:853"
server_name = "cloudflare-dns.com"
"#;
        let cfg: super::Config = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.listeners.doh.as_ref().unwrap().path, "/dns-query");
        assert_eq!(
            cfg.resolver.dot_forwarders[0].socket_addr().unwrap(),
            "1.1.1.1:853".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            cfg.resolver.dot_forwarders[1].socket_addr().unwrap(),
            "[2606:4700:4700::1111]:853"
                .parse::<std::net::SocketAddr>()
                .unwrap()
        );

        let bad_doh_path = r#"
[server]
mode = "resolver"
[listeners.doh]
addresses = ["127.0.0.1:443"]
cert = "/etc/rdns/cert.pem"
key = "/etc/rdns/key.pem"
path = "dns-query?bad=1"
"#;
        let cfg_bad_doh: super::Config = toml::from_str(bad_doh_path).unwrap();
        assert!(cfg_bad_doh.validate().is_err());

        let bad_dot_sni = r#"
[server]
mode = "resolver"
[[resolver.dot_forwarders]]
address = "1.1.1.1:853"
server_name = ""
"#;
        let cfg_bad_dot: super::Config = toml::from_str(bad_dot_sni).unwrap();
        assert!(cfg_bad_dot.validate().is_err());
    }

    #[test]
    fn listeners_sni_certs_validate_exact_wildcards_and_reject_invalid_or_duplicate_names() {
        use std::path::PathBuf;
        let valid = r#"
[server]
mode = "authoritative"

[listeners.tls]
addresses = ["127.0.0.1:853"]
cert = "/etc/rdns/default.crt"
key = "/etc/rdns/default.key"
[[listeners.tls.sni_certs]]
server_name = "DNS1.Example.Test."
cert = "/etc/rdns/dns1.crt"
key = "/etc/rdns/dns1.key"
[[listeners.tls.sni_certs]]
server_name = "*.wild.test"
cert = "/etc/rdns/wild.crt"
key = "/etc/rdns/wild.key"

[listeners.doh]
addresses = ["127.0.0.1:443"]
cert = "/etc/rdns/default.crt"
key = "/etc/rdns/default.key"
[[listeners.doh.sni_certs]]
server_name = "doh.example.test"
cert = "/etc/rdns/doh.crt"
key = "/etc/rdns/doh.key"

[listeners.doq]
addresses = ["127.0.0.1:853"]
cert = "/etc/rdns/default.crt"
key = "/etc/rdns/default.key"
[[listeners.doq.sni_certs]]
server_name = "doq.example.test"
cert = "/etc/rdns/doq.crt"
key = "/etc/rdns/doq.key"
"#;
        let cfg: super::Config = toml::from_str(valid).unwrap();
        cfg.validate().expect("valid multi-cert SNI config");
        let doq_on_53: super::Config =
            toml::from_str(&valid.replace("127.0.0.1:853", "127.0.0.1:53")).unwrap();
        assert!(
            doq_on_53.listeners.doq.is_some() && doq_on_53.validate().is_err(),
            "RFC 9250 §4.1.1 forbids DoQ on port 53"
        );
        assert_eq!(
            cfg.listeners.tls.as_ref().unwrap().sni_certs[0]
                .normalized_server_name()
                .unwrap(),
            "dns1.example.test"
        );
        assert_eq!(
            cfg.listeners.tls.as_ref().unwrap().sni_certs[1]
                .normalized_server_name()
                .unwrap(),
            "*.wild.test"
        );

        // Break-tests: duplicate normalized names, IP literal, empty, invalid wildcards.
        for bad_name in [
            "",
            "127.0.0.1",
            "*.com",
            "*.*.example.test",
            "foo.*.example.test",
            "foo*.example.test",
        ] {
            let entry = super::TlsSniCertConfig {
                server_name: bad_name.to_string(),
                cert: PathBuf::from("/tmp/c.pem"),
                key: PathBuf::from("/tmp/k.pem"),
            };
            assert!(
                entry.normalized_server_name().is_err(),
                "expected invalid SNI server_name {bad_name:?} to fail"
            );
        }

        let dup = r#"
[server]
mode = "authoritative"
[listeners.tls]
addresses = ["127.0.0.1:853"]
cert = "/etc/rdns/default.crt"
key = "/etc/rdns/default.key"
[[listeners.tls.sni_certs]]
server_name = "host.example.test"
cert = "/etc/rdns/a.crt"
key = "/etc/rdns/a.key"
[[listeners.tls.sni_certs]]
server_name = "HOST.EXAMPLE.TEST."
cert = "/etc/rdns/b.crt"
key = "/etc/rdns/b.key"
"#;
        assert!(
            toml::from_str::<super::Config>(dup)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn global_forwarders_are_all_used_or_refused() {
        let config = |forwarders: &[&str]| super::ResolverConfig {
            forwarders: forwarders.iter().map(|text| text.to_string()).collect(),
            ..Default::default()
        };
        let good = config(&[
            "192.0.2.53",
            "192.0.2.53:5353",
            "2001:db8::53",
            "[2001:db8::53]:5353",
            " 198.51.100.53 ",
        ]);
        good.validate().unwrap();
        let addresses: Vec<String> = good
            .forwarder_addrs()
            .unwrap()
            .iter()
            .map(|address| address.to_string())
            .collect();
        assert_eq!(
            addresses,
            [
                "192.0.2.53:53",
                "192.0.2.53:5353",
                "[2001:db8::53]:53",
                "[2001:db8::53]:5353",
                "198.51.100.53:53",
            ]
        );

        for bad in [
            "",
            "192.0.2",
            "192.0.2.53:",
            "192.0.2.53:70000",
            "2001:db8::g",
            "[2001:db8::53]",
            "dns.example",
        ] {
            let error = config(&["192.0.2.53", bad]).validate().unwrap_err();
            let error = error.to_string();
            assert!(
                error.contains("resolver.forwarders") && error.contains(&format!("{bad:?}")),
                "{error}"
            );
        }
    }

    #[test]
    fn encrypted_forward_zones_validate_single_transport_and_reject_mixed_or_empty() {
        let valid = r#"
[server]
mode = "resolver"

[[resolver.forward_zones]]
name = "plain.example.test"
forwarders = ["192.0.2.53", "198.51.100.53:5353"]

[[resolver.forward_zones]]
name = "dot.example.test"
[[resolver.forward_zones.dot_forwarders]]
address = "1.1.1.1"
server_name = "cloudflare-dns.com"

[[resolver.forward_zones]]
name = "doh.example.test"
[[resolver.forward_zones.doh_forwarders]]
address = "1.0.0.1:443"
server_name = "cloudflare-dns.com"
path = "/dns-query"

[[resolver.forward_zones]]
name = "doq.example.test"
[[resolver.forward_zones.doq_forwarders]]
address = "9.9.9.9"
server_name = "dns.quad9.net"
"#;
        let cfg: super::Config = toml::from_str(valid).unwrap();
        cfg.validate()
            .expect("distinct single-transport forward zones must validate");
        assert!(
            cfg.resolver.forward_zones.iter().all(|zone| zone.dnssec),
            "forward zones are validated unless they opt out"
        );
        let opted_out: super::Config = toml::from_str(
            "[server]\nmode = \"resolver\"\n[[resolver.forward_zones]]\nname = \"corp.local\"\nforwarders = [\"192.0.2.53\"]\ndnssec = false\n",
        )
        .unwrap();
        assert!(!opted_out.resolver.forward_zones[0].dnssec);

        // RFC 9250 §4.1.1: DoQ must not use UDP port 53, as client or server.
        let zone = valid.replace("\"9.9.9.9\"", "\"9.9.9.9:53\"");
        let cfg: super::Config = toml::from_str(&zone).unwrap();
        assert!(cfg.validate().unwrap_err().to_string().contains("port 53"));
        let global = "[server]\nmode = \"resolver\"\n[[resolver.doq_forwarders]]\naddress = \"9.9.9.9:53\"\nserver_name = \"dns.quad9.net\"\n";
        let cfg: super::Config = toml::from_str(global).unwrap();
        assert!(cfg.validate().unwrap_err().to_string().contains("port 53"));

        // RFC 7858 §3.1: the same holds for DoT.
        for dot in [
            "[server]\nmode = \"resolver\"\n[[resolver.dot_forwarders]]\naddress = \"9.9.9.9:53\"\nserver_name = \"dns.quad9.net\"\n",
            "[server]\nmode = \"resolver\"\n[[resolver.forward_zones]]\nname = \"corp.local\"\n[[resolver.forward_zones.dot_forwarders]]\naddress = \"9.9.9.9:53\"\nserver_name = \"dns.quad9.net\"\n",
            "[server]\nmode = \"resolver\"\n[listeners.tls]\naddresses = [\"127.0.0.1:53\"]\ncert = \"/c.pem\"\nkey = \"/k.pem\"\n",
        ] {
            let cfg: super::Config = toml::from_str(dot).unwrap();
            assert!(cfg.validate().unwrap_err().to_string().contains("port 53"));
        }

        // Break-test: empty forward zone.
        let empty = r#"
[server]
mode = "resolver"
[[resolver.forward_zones]]
name = "empty.example.test"
"#;
        assert!(
            toml::from_str::<super::Config>(empty)
                .unwrap()
                .validate()
                .is_err()
        );

        // Break-test: mixing plaintext + DoT in the same zone must fail closed.
        let mixed_plain_dot = r#"
[server]
mode = "resolver"
[[resolver.forward_zones]]
name = "mixed.example.test"
forwarders = ["192.0.2.53"]
[[resolver.forward_zones.dot_forwarders]]
address = "1.1.1.1:853"
server_name = "cloudflare-dns.com"
"#;
        assert!(
            toml::from_str::<super::Config>(mixed_plain_dot)
                .unwrap()
                .validate()
                .is_err()
        );

        // Break-test: mixing DoH + DoQ in the same zone must fail closed.
        let mixed_doh_doq = r#"
[server]
mode = "resolver"
[[resolver.forward_zones]]
name = "mixed2.example.test"
[[resolver.forward_zones.doh_forwarders]]
address = "1.1.1.1:443"
server_name = "cloudflare-dns.com"
[[resolver.forward_zones.doq_forwarders]]
address = "9.9.9.9:853"
server_name = "dns.quad9.net"
"#;
        assert!(
            toml::from_str::<super::Config>(mixed_doh_doq)
                .unwrap()
                .validate()
                .is_err()
        );

        // Break-test: invalid plaintext IP.
        let bad_ip = r#"
[server]
mode = "resolver"
[[resolver.forward_zones]]
name = "bad.example.test"
forwarders = ["not-an-ip"]
"#;
        assert!(
            toml::from_str::<super::Config>(bad_ip)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn doh_and_doq_forwarder_configs_validate_strictly_and_enforce_exclusivity() {
        use std::net::SocketAddr;
        let valid_doh = r#"
[server]
mode = "resolver"
[[resolver.doh_forwarders]]
address = "1.1.1.1"
server_name = "cloudflare-dns.com"
[[resolver.doh_forwarders]]
address = "[2606:4700:4700::1111]:8443"
server_name = "cloudflare-dns.com"
path = "/custom-dns"
"#;
        let cfg_doh: super::Config = toml::from_str(valid_doh).unwrap();
        cfg_doh.validate().expect("valid DoH forwarders");
        assert_eq!(
            cfg_doh.resolver.doh_forwarders[0].socket_addr().unwrap(),
            "1.1.1.1:443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(cfg_doh.resolver.doh_forwarders[0].path, "/dns-query");
        assert_eq!(
            cfg_doh.resolver.doh_forwarders[1].socket_addr().unwrap(),
            "[2606:4700:4700::1111]:8443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(cfg_doh.resolver.doh_forwarders[1].path, "/custom-dns");

        let valid_doq = r#"
[server]
mode = "resolver"
[[resolver.doq_forwarders]]
address = "9.9.9.9"
server_name = "dns.quad9.net"
[[resolver.doq_forwarders]]
address = "[2620:fe::fe]:8853"
server_name = "dns.quad9.net"
"#;
        let cfg_doq: super::Config = toml::from_str(valid_doq).unwrap();
        cfg_doq.validate().expect("valid DoQ forwarders");
        assert_eq!(
            cfg_doq.resolver.doq_forwarders[0].socket_addr().unwrap(),
            "9.9.9.9:853".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            cfg_doq.resolver.doq_forwarders[1].socket_addr().unwrap(),
            "[2620:fe::fe]:8853".parse::<SocketAddr>().unwrap()
        );

        let bad_doh_path = r#"
[server]
mode = "resolver"
[[resolver.doh_forwarders]]
address = "1.1.1.1:443"
server_name = "cloudflare-dns.com"
path = "no-leading-slash"
"#;
        assert!(
            toml::from_str::<super::Config>(bad_doh_path)
                .unwrap()
                .validate()
                .is_err()
        );

        let bad_doq_sni = r#"
[server]
mode = "resolver"
[[resolver.doq_forwarders]]
address = "9.9.9.9:853"
server_name = ""
"#;
        assert!(
            toml::from_str::<super::Config>(bad_doq_sni)
                .unwrap()
                .validate()
                .is_err()
        );

        // Configuring multiple encrypted global forwarder transports enables
        // encrypted-only failover (DoQ -> DoH -> DoT) without plain-DNS fallback.
        let multi_encrypted = r#"
[server]
mode = "resolver"
[[resolver.doh_forwarders]]
address = "1.1.1.1:443"
server_name = "cloudflare-dns.com"
[[resolver.doq_forwarders]]
address = "9.9.9.9:853"
server_name = "dns.quad9.net"
[[resolver.dot_forwarders]]
address = "8.8.8.8:853"
server_name = "dns.google"
"#;
        assert!(
            toml::from_str::<super::Config>(multi_encrypted)
                .unwrap()
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn dynamic_updates_require_the_database_source_that_stores_them() {
        let with_source = |source: &str, global: &str, zone: &str| {
            format!(
                r#"
[server]
mode = "authoritative"

[authoritative]
source = "{source}"

[authoritative.transfer]
enabled = true
allow_update = [{global}]

[[authoritative.transfer.zones]]
zone = "example.test."
allow_update = [{zone}]
"#
            )
        };
        let validate = |toml: String| toml::from_str::<super::Config>(&toml).unwrap().validate();
        for (global, zone) in [(r#""10.0.0.0/8""#, ""), ("", r#""10.0.0.0/8""#)] {
            let error = validate(with_source("zone-files", global, zone))
                .expect_err("zone files cannot store an update before the reply")
                .to_string();
            assert!(
                error.contains("allow_update") && error.contains("source = \"database\""),
                "{error}"
            );
            assert!(validate(with_source("database", global, zone)).is_ok());
        }
        assert!(validate(with_source("zone-files", "", "")).is_ok());
    }

    #[test]
    fn update_forwarding_needs_transfers_and_valid_networks() {
        let validate = |enabled: bool, cidr: &str| {
            let toml = format!(
                r#"
[server]
mode = "authoritative"

[authoritative]
source = "none"

[authoritative.transfer]
enabled = {enabled}

[[authoritative.secondary_zones]]
zone = "example.test."
primaries = ["192.0.2.1:53"]
allow_update_forwarding = ["{cidr}"]
"#
            );
            toml::from_str::<super::Config>(&toml)
                .unwrap()
                .validate()
                .map_err(|error| error.to_string())
        };
        validate(true, "10.0.0.0/8").unwrap();
        let disabled = validate(false, "10.0.0.0/8").unwrap_err();
        assert!(disabled.contains("transfer.enabled = true"), "{disabled}");
        let network = validate(true, "10.0.0.0/40").unwrap_err();
        assert!(network.contains("allow_update_forwarding"), "{network}");
    }

    #[test]
    fn authoritative_transfer_tsig_config_validates_and_redacts_secrets() {
        use base64::Engine as _;
        let synth_secret = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
        let valid_toml = format!(
            r#"
[server]
mode = "authoritative"

[authoritative]
source = "zone-files"

[authoritative.transfer]
enabled = true
allow_transfer = ["127.0.0.0/8"]
allow_notify = ["127.0.0.0/8"]
also_notify = ["127.0.0.1:5354"]
require_tsig = true
notify_tsig_key = "xfr.example.test."

[[authoritative.transfer.tsig_keys]]
name = "xfr.example.test."
algorithm = "hmac-sha256"
secret = "{synth_secret}"

[[authoritative.transfer.zones]]
zone = "example.test."
allow_transfer = ["10.0.0.0/8"]
tsig_keys = ["xfr.example.test."]
require_tsig = true
"#
        );
        let cfg: super::Config = toml::from_str(&valid_toml).unwrap();
        assert!(cfg.validate().is_ok());
        let dbg = format!("{:?}", cfg.authoritative.transfer.tsig_keys[0]);
        assert!(!dbg.contains(&synth_secret));
        assert!(dbg.contains("[REDACTED]"));
        let policy = cfg.authoritative.transfer.build_policy().unwrap();
        assert!(policy.is_enabled());

        let unknown_key_ref = format!(
            r#"
[server]
mode = "authoritative"
[authoritative.transfer]
enabled = true
notify_tsig_key = "missing.example.test."
[[authoritative.transfer.tsig_keys]]
name = "xfr.example.test."
algorithm = "hmac-sha256"
secret = "{synth_secret}"
"#
        );
        let cfg_bad: super::Config = toml::from_str(&unknown_key_ref).unwrap();
        assert!(cfg_bad.validate().is_err());
    }

    #[test]
    fn hmac_sha1_tsig_keys_need_an_explicit_setting() {
        let secret =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x42u8; 20]);
        let load = |allow: &str| {
            let raw = format!(
                r#"
[server]
mode = "authoritative"
[authoritative.transfer]
enabled = true
{allow}
[[authoritative.transfer.tsig_keys]]
name = "old-peer.example.test."
algorithm = "hmac-sha1"
secret = "{secret}"
"#
            );
            toml::from_str::<super::Config>(&raw).unwrap()
        };
        for refused in ["", "allow_hmac_sha1 = false"] {
            let error = load(refused).validate().unwrap_err().to_string();
            assert!(error.contains("allow_hmac_sha1"), "{error}");
        }
        let allowed = load("allow_hmac_sha1 = true");
        allowed.validate().unwrap();
        let policy = allowed.authoritative.transfer.build_policy().unwrap();
        let name = crate::protocol::name::DnsName::from_str("old-peer.example.test.").unwrap();
        assert!(policy.keyring().get(&name).is_some());
    }

    #[test]
    fn authoritative_dnssec_online_signing_config_validates_strictly() {
        let valid = r#"
[server]
mode = "authoritative"

[authoritative.dnssec]
enabled = true
key_directory = "/tmp/rdns-keys"
algorithm = "ecdsa-p256-sha256"
denial = "nsec3"
nsec3_iterations = 0
nsec3_opt_out = false
nsec3_salt_hex = "aabb"
signature_validity_secs = 1209600
resign_before_expiry_secs = 259200
zones = ["example.test."]
"#;
        let cfg: super::Config = toml::from_str(valid).unwrap();
        assert!(cfg.validate().is_ok());

        for bad in [
            "algorithm = \"rsasha1\"",
            "denial = \"nsec5\"",
            "nsec3_iterations = 200",
            "nsec3_salt_hex = \"abc\"",
            "signature_validity_secs = 60",
            "signature_validity_secs = 7200\nresign_before_expiry_secs = 7200",
            "dnskey_ttl = 10",
        ] {
            let raw =
                format!("[server]\nmode = \"authoritative\"\n[authoritative.dnssec]\n{bad}\n");
            let parsed: super::Config = toml::from_str(&raw).unwrap();
            assert!(
                parsed.validate().is_err(),
                "must reject invalid authoritative.dnssec config: {bad}"
            );
        }
    }

    #[test]
    fn sec_audit_f1_and_h3_validate_rejects_bad_transfer_cidrs_and_contradictory_cookies() {
        // F1: malformed CIDR entries (e.g. ip:port or bad prefix) MUST fail validation instead
        // of being silently dropped by RecursionAcl::from_cidrs.
        for bad_transfer in [
            "allow_transfer = [\"10.0.0.1:53\"]",
            "allow_notify = [\"not-an-ip\"]",
            "allow_transfer = [\"10.0.0.0/33\"]",
        ] {
            let raw = format!(
                "[server]\nmode = \"authoritative\"\n[authoritative.transfer]\nenabled = true\n{bad_transfer}\n"
            );
            let parsed: super::Config = toml::from_str(&raw).unwrap();
            assert!(
                parsed.validate().is_err(),
                "must reject malformed transfer CIDR: {bad_transfer}"
            );
        }

        // H3: cookies_require_valid = true with cookies_enabled = false MUST fail validation.
        let bad_cookies = "[server]\nmode = \"authoritative\"\n[edns]\ncookies_enabled = false\ncookies_require_valid = true\n";
        let parsed: super::Config = toml::from_str(bad_cookies).unwrap();
        assert!(parsed.validate().is_err());
    }
}
