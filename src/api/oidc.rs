//! OpenID Connect sign-in: authorization code flow with PKCE (`SEC-015`).
//!
//! The browser makes `state`, `nonce` and the PKCE verifier and keeps them, so
//! the server stores nothing for a sign-in that is not finished and a code is
//! worth nothing to anyone but the browser that asked for it. The server holds
//! the client secret, redeems the code and verifies the ID token. Discovery
//! and signing keys are read at each sign-in: a key the provider has rotated
//! or withdrawn is never used.

use crate::config::{OidcConfig, is_https_or_loopback};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::Url;
use ring::signature::{self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const PROVIDER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROVIDER_RESPONSE_BYTES: usize = 1024 * 1024;
/// Anyone can ask for a sign-in, and each one makes requests to the provider.
const MAX_CONCURRENT_SIGN_INS: usize = 8;
const CLOCK_SKEW_SECS: i64 = 60;
const MAX_NAME_CHARS: usize = 128;
const MAX_SUBJECT_BYTES: usize = 255;

/// Why a sign-in stopped. The reason goes to the server log only.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum OidcError {
    /// Too many sign-ins at once.
    Busy,
    /// The provider cannot be used: unreachable, or its answers or this
    /// server's client settings are wrong.
    Provider(String),
    /// The provider or this server refused this code or token.
    Rejected(String),
}

fn provider(reason: impl Into<String>) -> OidcError {
    OidcError::Provider(reason.into())
}

fn rejected(reason: impl Into<String>) -> OidcError {
    OidcError::Rejected(reason.into())
}

/// A person the provider vouches for.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) subject: String,
    pub(super) name: String,
    pub(super) groups: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    access_token: String,
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    error: String,
}

pub struct OidcProvider {
    config: OidcConfig,
    client_secret: Option<zeroize::Zeroizing<String>>,
    client: reqwest::Client,
    sign_ins: Arc<Semaphore>,
}

impl OidcProvider {
    pub fn new(config: OidcConfig, client_secret: Option<String>) -> anyhow::Result<Self> {
        let roots = crate::resolver::dot_upstream::load_root_cert_store(config.ca_file.as_deref())?;
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(PROVIDER_TIMEOUT);
        if config.issuer.starts_with("http://") {
            // Plain HTTP is allowed only to this host; it must not leave it.
            client = client.no_proxy();
        }
        Ok(Self {
            config,
            client_secret: client_secret.map(zeroize::Zeroizing::new),
            client: client.build()?,
            sign_ins: Arc::new(Semaphore::new(MAX_CONCURRENT_SIGN_INS)),
        })
    }

    pub(super) fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Where to send the browser.
    pub(super) async fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, OidcError> {
        let _slot = self.sign_ins.try_acquire().map_err(|_| OidcError::Busy)?;
        let discovery = self.discover().await?;
        let mut url = endpoint("authorization_endpoint", &discovery.authorization_endpoint)?;
        let mut scope = String::from("openid");
        for extra in self.config.scopes.iter().filter(|scope| *scope != "openid") {
            scope.push(' ');
            scope.push_str(extra);
        }
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("scope", &scope)
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    /// Redeem the code and verify who it is for.
    pub(super) async fn sign_in(
        &self,
        code: &str,
        code_verifier: &str,
        nonce: &str,
    ) -> Result<Identity, OidcError> {
        let _slot = self.sign_ins.try_acquire().map_err(|_| OidcError::Busy)?;
        let discovery = self.discover().await?;
        let tokens = self.redeem(&discovery, code, code_verifier).await?;
        let keys: JwkSet = self.get_json("jwks_uri", &discovery.jwks_uri, None).await?;
        let mut claims = verify_id_token(
            &tokens.id_token,
            &keys,
            &self.config.issuer,
            &self.config.client_id,
            nonce,
            unix_now(),
        )?;
        let subject = string_claim(&claims, "sub")
            .filter(|sub| !sub.is_empty() && sub.len() <= MAX_SUBJECT_BYTES)
            .ok_or_else(|| rejected("the ID token has no usable sub claim"))?
            .to_string();

        // Some providers put groups and names only in the userinfo response.
        let wanted = [&self.config.groups_claim, &self.config.username_claim];
        if wanted.iter().any(|claim| !claims.contains_key(*claim))
            && let Some(userinfo) = &discovery.userinfo_endpoint
        {
            let info: Map<String, Value> = self
                .get_json("userinfo_endpoint", userinfo, Some(&tokens.access_token))
                .await?;
            // OpenID Connect Core 5.3.2: without this, a userinfo response
            // for another user could be used.
            if string_claim(&info, "sub") != Some(subject.as_str()) {
                return Err(rejected("the userinfo response is for another subject"));
            }
            for (name, value) in info {
                claims.entry(name).or_insert(value);
            }
        }
        identity(
            &claims,
            subject,
            &self.config.username_claim,
            &self.config.groups_claim,
        )
    }

    async fn discover(&self) -> Result<Discovery, OidcError> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let discovery: Discovery = self.get_json("discovery", &url, None).await?;
        if discovery.issuer != self.config.issuer {
            return Err(provider(format!(
                "the discovery document is for issuer {:?}, not {:?}",
                discovery.issuer, self.config.issuer
            )));
        }
        Ok(discovery)
    }

    async fn redeem(
        &self,
        discovery: &Discovery,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, OidcError> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.config.redirect_uri),
            ("code_verifier", code_verifier),
        ];
        let mut request = self
            .client
            .post(endpoint("token_endpoint", &discovery.token_endpoint)?);
        match &self.client_secret {
            None => form.push(("client_id", &self.config.client_id)),
            // client_secret_basic is the default where none is announced.
            Some(secret)
                if discovery
                    .token_endpoint_auth_methods_supported
                    .as_ref()
                    .is_none_or(|methods| methods.iter().any(|m| m == "client_secret_basic")) =>
            {
                // RFC 6749 section 2.3.1: both parts are form-encoded first.
                let credentials = zeroize::Zeroizing::new(format!(
                    "{}:{}",
                    form_encode(&self.config.client_id),
                    form_encode(secret)
                ));
                request = request.header(
                    reqwest::header::AUTHORIZATION,
                    format!("Basic {}", STANDARD.encode(credentials.as_bytes())),
                );
            }
            Some(secret) => {
                form.push(("client_id", &self.config.client_id));
                form.push(("client_secret", secret));
            }
        }
        let body = {
            let mut encoder = reqwest::Url::parse("http://form.invalid/").expect("valid URL");
            encoder.query_pairs_mut().extend_pairs(&form);
            encoder.query().unwrap_or_default().to_string()
        };
        let response = request
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| provider(format!("token_endpoint: {}", describe(&error))))?;
        let status = response.status();
        let bytes = read_bounded("token_endpoint", response).await?;
        if status.is_success() {
            return serde_json::from_slice(&bytes)
                .map_err(|_| provider("token_endpoint: not an OpenID Connect token response"));
        }
        // Only the standard error code is logged; a description could repeat
        // the code or the secret.
        let error = serde_json::from_slice::<TokenErrorResponse>(&bytes)
            .map(|body| body.error)
            .unwrap_or_default();
        if error == "invalid_grant" {
            return Err(rejected("the provider refused the code (invalid_grant)"));
        }
        let error: String = error
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(64)
            .collect();
        Err(provider(format!(
            "token_endpoint: HTTP {} {error}",
            status.as_u16()
        )))
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        what: &str,
        url: &str,
        access_token: Option<&str>,
    ) -> Result<T, OidcError> {
        let mut request = self
            .client
            .get(endpoint(what, url)?)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(token) = access_token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .map_err(|error| provider(format!("{what}: {}", describe(&error))))?;
        if !response.status().is_success() {
            return Err(provider(format!(
                "{what}: HTTP {}",
                response.status().as_u16()
            )));
        }
        let bytes = read_bounded(what, response).await?;
        serde_json::from_slice(&bytes).map_err(|_| provider(format!("{what}: unexpected content")))
    }
}

fn endpoint(what: &str, url: &str) -> Result<Url, OidcError> {
    Url::parse(url)
        .ok()
        .filter(is_https_or_loopback)
        .ok_or_else(|| provider(format!("{what} is not an https:// URL")))
}

/// The error without its URL, which may carry parameters.
fn describe(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timed out"
    } else if error.is_connect() {
        "could not connect (address, TLS or certificate)"
    } else {
        "request failed"
    }
}

async fn read_bounded(what: &str, mut response: reqwest::Response) -> Result<Vec<u8>, OidcError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| provider(format!("{what}: {}", describe(&error))))?
    {
        if body.len() + chunk.len() > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(provider(format!("{what}: response too large")));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn form_encode(value: &str) -> String {
    let mut url = Url::parse("http://form.invalid/").expect("valid URL");
    url.query_pairs_mut().append_key_only(value);
    url.query().unwrap_or_default().to_string()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[derive(Debug, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

/// Every member is optional: a key of a kind this server does not know must
/// not make the whole set unreadable.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
}

enum KeyAlgorithm {
    Rsa(&'static RsaParameters),
    Ec {
        curve: &'static str,
        coordinate_bytes: usize,
        verify: &'static dyn signature::VerificationAlgorithm,
    },
    Ed25519,
}

/// Public-key signatures only: neither `none` nor an HMAC is ever accepted.
fn key_algorithm(alg: &str) -> Option<KeyAlgorithm> {
    Some(match alg {
        "RS256" => KeyAlgorithm::Rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
        "RS384" => KeyAlgorithm::Rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
        "RS512" => KeyAlgorithm::Rsa(&signature::RSA_PKCS1_2048_8192_SHA512),
        "PS256" => KeyAlgorithm::Rsa(&signature::RSA_PSS_2048_8192_SHA256),
        "PS384" => KeyAlgorithm::Rsa(&signature::RSA_PSS_2048_8192_SHA384),
        "PS512" => KeyAlgorithm::Rsa(&signature::RSA_PSS_2048_8192_SHA512),
        "ES256" => KeyAlgorithm::Ec {
            curve: "P-256",
            coordinate_bytes: 32,
            verify: &signature::ECDSA_P256_SHA256_FIXED,
        },
        "ES384" => KeyAlgorithm::Ec {
            curve: "P-384",
            coordinate_bytes: 48,
            verify: &signature::ECDSA_P384_SHA384_FIXED,
        },
        "EdDSA" => KeyAlgorithm::Ed25519,
        _ => return None,
    })
}

impl Jwk {
    fn fits(&self, alg: &str, algorithm: &KeyAlgorithm, kid: Option<&str>) -> bool {
        let kind = match algorithm {
            KeyAlgorithm::Rsa(_) => self.kty == "RSA",
            KeyAlgorithm::Ec { curve, .. } => {
                self.kty == "EC" && self.crv.as_deref() == Some(*curve)
            }
            KeyAlgorithm::Ed25519 => self.kty == "OKP" && self.crv.as_deref() == Some("Ed25519"),
        };
        kind && self.usage.as_deref().is_none_or(|usage| usage == "sig")
            && self.alg.as_deref().is_none_or(|own| own == alg)
            && kid.is_none_or(|kid| self.kid.as_deref() == Some(kid))
    }

    fn verifies(&self, algorithm: &KeyAlgorithm, message: &[u8], signature: &[u8]) -> bool {
        let part = |value: &Option<String>| {
            value
                .as_deref()
                .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
        };
        match algorithm {
            KeyAlgorithm::Rsa(parameters) => {
                let (Some(n), Some(e)) = (part(&self.n), part(&self.e)) else {
                    return false;
                };
                RsaPublicKeyComponents { n: &n, e: &e }
                    .verify(parameters, message, signature)
                    .is_ok()
            }
            KeyAlgorithm::Ec {
                coordinate_bytes,
                verify,
                ..
            } => {
                let (Some(x), Some(y)) = (part(&self.x), part(&self.y)) else {
                    return false;
                };
                if x.len() != *coordinate_bytes || y.len() != *coordinate_bytes {
                    return false;
                }
                let point = [&[4u8][..], &x, &y].concat();
                UnparsedPublicKey::new(*verify, point)
                    .verify(message, signature)
                    .is_ok()
            }
            KeyAlgorithm::Ed25519 => part(&self.x).is_some_and(|x| {
                UnparsedPublicKey::new(&signature::ED25519, x)
                    .verify(message, signature)
                    .is_ok()
            }),
        }
    }
}

/// OpenID Connect Core 3.1.3.7, with every check required, also over TLS.
fn verify_id_token(
    token: &str,
    keys: &JwkSet,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<Map<String, Value>, OidcError> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(rejected("the ID token is not a signed JWT"));
    };
    let decode = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| rejected("the ID token is not base64url"))
    };
    let jws: JwsHeader = serde_json::from_slice(&decode(header)?)
        .map_err(|_| rejected("the ID token header is not readable"))?;
    if jws.crit.is_some() {
        return Err(rejected("the ID token needs an unknown extension (crit)"));
    }
    let algorithm = key_algorithm(&jws.alg)
        .ok_or_else(|| rejected("the ID token uses a signature algorithm that is not accepted"))?;
    let message = &token.as_bytes()[..header.len() + 1 + payload.len()];
    let signature = decode(signature)?;
    if !keys
        .keys
        .iter()
        .filter(|key| key.fits(&jws.alg, &algorithm, jws.kid.as_deref()))
        .any(|key| key.verifies(&algorithm, message, &signature))
    {
        return Err(rejected(
            "no signing key of the provider verifies the ID token",
        ));
    }

    let claims: Map<String, Value> = serde_json::from_slice(&decode(payload)?)
        .map_err(|_| rejected("the ID token claims are not readable"))?;
    if string_claim(&claims, "iss") != Some(issuer) {
        return Err(rejected("the ID token is from another issuer"));
    }
    let authorized_party = match claims.get("azp") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| rejected("the ID token azp claim is not a string"))?,
        ),
    };
    let for_us = match claims.get("aud") {
        Some(Value::String(audience)) => audience == client_id,
        Some(Value::Array(audiences)) => {
            audiences.iter().any(|entry| entry == client_id)
                && (audiences.len() == 1 || authorized_party.is_some())
        }
        _ => false,
    };
    if !for_us || authorized_party.is_some_and(|party| party != client_id) {
        return Err(rejected("the ID token is for another client"));
    }
    let time = |name: &str| {
        claims
            .get(name)
            .map(|value| value.as_f64().map(|t| t as i64))
    };
    match time("exp") {
        Some(Some(exp)) if exp > now - CLOCK_SKEW_SECS => {}
        _ => return Err(rejected("the ID token has expired")),
    }
    match time("iat") {
        Some(Some(iat)) if iat <= now + CLOCK_SKEW_SECS => {}
        _ => return Err(rejected("the ID token is from the future or has no iat")),
    }
    match time("nbf") {
        None => {}
        Some(Some(nbf)) if nbf <= now + CLOCK_SKEW_SECS => {}
        _ => return Err(rejected("the ID token is not valid yet")),
    }
    if string_claim(&claims, "nonce") != Some(nonce) {
        return Err(rejected("the ID token answers another sign-in (nonce)"));
    }
    Ok(claims)
}

fn string_claim<'a>(claims: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

fn identity(
    claims: &Map<String, Value>,
    subject: String,
    username_claim: &str,
    groups_claim: &str,
) -> Result<Identity, OidcError> {
    let name = string_claim(claims, username_claim)
        .map(str::trim)
        .ok_or_else(|| rejected(format!("the provider sent no {username_claim:?} claim")))?;
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || !name.chars().all(is_visible) {
        return Err(rejected(format!(
            "the {username_claim:?} claim cannot be used as a name"
        )));
    }
    if username_claim == "email" && claims.get("email_verified") == Some(&Value::Bool(false)) {
        return Err(rejected("the provider has not verified the email address"));
    }
    let groups = match claims.get(groups_claim) {
        Some(Value::String(group)) => vec![group.clone()],
        Some(Value::Array(groups)) => groups
            .iter()
            .filter_map(|group| group.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    Ok(Identity {
        subject,
        name: name.to_string(),
        groups,
    })
}

/// The name is shown in the audit log: no control, bidirectional-override or
/// zero-width character may make it look like another one.
fn is_visible(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

#[cfg(test)]
#[path = "oidc_tests.rs"]
mod tests;
