//! Sessions of people signed in through the identity provider (`SEC-015`).
//!
//! A session token is an opaque random bearer token; only its digest is
//! stored. A session holds the groups the person had at sign-in, and the
//! configuration says on every request what those groups may do, so removing
//! a role from the configuration also takes it from open sessions.

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::{Access, RequestContext};
use super::error::{ApiError, ErrorCode};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::models::DeleteQuery;
use super::oidc::{OidcError, OidcProvider};
use super::request_id;
use crate::config::{ApiRole, OidcRoleConfig};
use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Marks a session token, so any other wrong token costs no database query.
const TOKEN_PREFIX: &str = "rdns_session_";
/// Older sessions of the same person end when a new one goes over this.
const MAX_SESSIONS_PER_SUBJECT: i64 = 16;
const MAX_LISTED_SESSIONS: usize = 500;

/// An authenticated caller, before the request path is checked.
pub(super) struct Caller {
    pub(super) actor: Arc<str>,
    pub(super) access: Access,
    pub(super) session_id: Option<i64>,
    pub(super) expires_at_unix: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(super) struct AuthMethodsDto {
    /// `null` when no identity provider is configured.
    oidc: Option<OidcMethodDto>,
}

#[derive(Debug, Serialize)]
pub(super) struct OidcMethodDto {
    display_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StartSignInRequest {
    state: String,
    nonce: String,
    code_challenge: String,
}

#[derive(Debug, Serialize)]
pub(super) struct StartSignInResponse {
    authorization_url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CompleteSignInRequest {
    code: String,
    code_verifier: String,
    nonce: String,
}

#[derive(Serialize)]
pub(super) struct CompleteSignInResponse {
    /// Shown once; the server keeps only its digest.
    token: String,
    session: CurrentSessionDto,
}

#[derive(Debug, Serialize)]
pub(super) struct ZoneRoleDto {
    zone: String,
    role: &'static str,
}

/// Who the caller is and what it may do.
#[derive(Debug, Serialize)]
pub(super) struct CurrentSessionDto {
    principal: String,
    /// `token` (configured) or `oidc` (signed in).
    kind: &'static str,
    /// The role on the whole server; `null` when limited to `zones`.
    role: Option<&'static str>,
    zones: Vec<ZoneRoleDto>,
    session_id: Option<i64>,
    expires_at_unix: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(super) struct SessionDto {
    id: i64,
    principal: String,
    subject: String,
    role: Option<&'static str>,
    zones: Vec<ZoneRoleDto>,
    created_at_unix: i64,
    expires_at_unix: i64,
    /// The session this request was made with.
    current: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct SessionListDto {
    items: Vec<SessionDto>,
    /// More sessions are open than the list can hold; the newest are listed.
    truncated: bool,
}

fn access_of(roles: &[OidcRoleConfig], groups: &[String]) -> Access {
    let mut access = Access::default();
    for entry in roles.iter().filter(|entry| groups.contains(&entry.group)) {
        match &entry.zones {
            None => access.grant_everywhere(entry.role),
            Some(zones) => {
                for zone in zones {
                    access.grant_zone(zone, entry.role);
                }
            }
        }
    }
    access
}

fn roles_of(access: &Access) -> (Option<&'static str>, Vec<ZoneRoleDto>) {
    let zones = access
        .zones()
        .iter()
        .map(|(zone, role)| ZoneRoleDto {
            zone: format!("{zone}."),
            role: role.as_str(),
        })
        .collect();
    (access.everywhere().map(ApiRole::as_str), zones)
}

fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The caller behind a session token; `None` when the token is not one, or
/// its session is over or no longer grants anything.
pub(super) async fn authenticate(
    state: &ApiState,
    supplied: &[u8],
) -> Result<Option<Caller>, ApiError> {
    let Some(provider) = &state.oidc else {
        return Ok(None);
    };
    let Some(token) = std::str::from_utf8(supplied)
        .ok()
        .filter(|token| token.starts_with(TOKEN_PREFIX))
    else {
        return Ok(None);
    };
    let row: Option<(i64, String, Vec<String>, i64)> = sqlx::query_as(
        "SELECT id, actor, groups, EXTRACT(EPOCH FROM expires_at)::BIGINT FROM api_sessions \
         WHERE token_sha256 = $1 AND issuer = $2 AND expires_at > NOW()",
    )
    .bind(digest(token))
    .bind(&provider.config().issuer)
    .fetch_optional(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    Ok(row.and_then(|(id, actor, groups, expires_at)| {
        let access = access_of(&provider.config().roles, &groups);
        (!access.is_empty()).then(|| Caller {
            actor: actor.into(),
            access,
            session_id: Some(id),
            expires_at_unix: Some(expires_at),
        })
    }))
}

/// GET /auth/methods, without authentication: how a person can sign in.
pub(super) async fn auth_methods(State(state): State<ApiState>) -> Json<AuthMethodsDto> {
    Json(AuthMethodsDto {
        oidc: state.oidc.as_ref().map(|provider| OidcMethodDto {
            display_name: provider.config().display_name.clone(),
        }),
    })
}

fn configured(state: &ApiState) -> Result<&OidcProvider, ApiError> {
    state.oidc.as_deref().ok_or_else(|| {
        ApiError::not_found(
            ErrorCode::OidcNotConfigured,
            "no identity provider is configured",
        )
    })
}

fn check_opaque(
    field: &'static str,
    value: &str,
    length: std::ops::RangeInclusive<usize>,
) -> Result<(), ApiError> {
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
    if length.contains(&value.len()) && value.bytes().all(unreserved) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::InvalidFieldValue,
        format!(
            "{field} must be {} to {} URL-safe characters",
            length.start(),
            length.end()
        ),
    )
    .with_field(field))
}

fn sign_in_error(error: OidcError) -> ApiError {
    let request_id = request_id::current();
    match error {
        OidcError::Busy => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Overloaded,
            "too many sign-ins at once; retry after one second",
        )
        .with_header(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        ),
        OidcError::Provider(reason) => {
            tracing::error!(%request_id, %reason, "the identity provider cannot be used");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                ErrorCode::IdentityProviderUnavailable,
                "the identity provider cannot be used; the server log says why",
            )
        }
        OidcError::Rejected(reason) => {
            tracing::warn!(
                target: "rdns::audit",
                %request_id,
                actor = "anonymous",
                outcome = "denied",
                %reason,
                "sign-in refused"
            );
            ApiError::bad_request(
                ErrorCode::SignInFailed,
                "the sign-in could not be verified; start it again",
            )
        }
    }
}

/// POST /auth/oidc/start, without authentication: where to send the browser.
pub(super) async fn start_sign_in(
    State(state): State<ApiState>,
    ApiJson(body): ApiJson<StartSignInRequest>,
) -> Result<Json<StartSignInResponse>, ApiError> {
    let provider = configured(&state)?;
    check_opaque("state", &body.state, 32..=128)?;
    check_opaque("nonce", &body.nonce, 32..=128)?;
    check_opaque("code_challenge", &body.code_challenge, 43..=43)?;
    let authorization_url = provider
        .authorization_url(&body.state, &body.nonce, &body.code_challenge)
        .await
        .map_err(sign_in_error)?;
    Ok(Json(StartSignInResponse { authorization_url }))
}

/// POST /auth/oidc/complete, without authentication: redeem the code the
/// provider gave the browser and open a session.
pub(super) async fn complete_sign_in(
    State(state): State<ApiState>,
    ApiJson(body): ApiJson<CompleteSignInRequest>,
) -> Result<(StatusCode, Json<CompleteSignInResponse>), ApiError> {
    let provider = configured(&state)?;
    check_opaque("nonce", &body.nonce, 32..=128)?;
    check_opaque("code_verifier", &body.code_verifier, 43..=128)?;
    if body.code.is_empty() || body.code.len() > 4096 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::InvalidFieldValue,
            "code must be 1 to 4096 bytes",
        )
        .with_field("code"));
    }
    let identity = provider
        .sign_in(&body.code, &body.code_verifier, &body.nonce)
        .await
        .map_err(sign_in_error)?;

    let config = provider.config();
    // Only the groups that mean something here are kept.
    let mut groups = identity.groups;
    groups.retain(|group| config.roles.iter().any(|entry| entry.group == *group));
    groups.sort();
    groups.dedup();
    // ':' is not allowed in the name of a configured token, so the two can
    // never be mistaken for each other in the audit log.
    let actor = format!("oidc:{}", identity.name);
    let access = access_of(&config.roles, &groups);
    let request_id = request_id::current();
    if access.is_empty() {
        tracing::warn!(
            target: "rdns::audit",
            %request_id,
            %actor,
            subject = %identity.subject,
            outcome = "denied",
            "sign-in refused: no group of this user has a role"
        );
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorCode::SignInNotAllowed,
            "none of your groups has access to this server",
        ));
    }

    let mut random = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| ApiError::internal("no random bytes"))?;
    let token = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(random));

    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    sqlx::query("DELETE FROM api_sessions WHERE expires_at <= NOW()")
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    let (session_id, expires_at_unix): (i64, i64) = sqlx::query_as(
        "INSERT INTO api_sessions (token_sha256, issuer, subject, actor, groups, expires_at) \
         VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(mins => $6)) \
         RETURNING id, EXTRACT(EPOCH FROM expires_at)::BIGINT",
    )
    .bind(digest(&token))
    .bind(&config.issuer)
    .bind(&identity.subject)
    .bind(&actor)
    .bind(&groups)
    .bind(config.session_minutes as i32)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    sqlx::query(
        "DELETE FROM api_sessions WHERE issuer = $1 AND subject = $2 AND id NOT IN \
         (SELECT id FROM api_sessions WHERE issuer = $1 AND subject = $2 ORDER BY id DESC LIMIT $3)",
    )
    .bind(&config.issuer)
    .bind(&identity.subject)
    .bind(MAX_SESSIONS_PER_SUBJECT)
    .execute(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    audit::record_as(
        &mut tx,
        request_id.as_ref(),
        &actor,
        access.highest().as_str(),
        AuditEventRecord {
            action: "session.create",
            resource_type: "session",
            resource_name: &session_id.to_string(),
            zone_name: "",
            zone_revision: None,
            detail: json!({
                "subject": identity.subject,
                "groups": groups,
                "expires_at_unix": expires_at_unix,
            }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;

    let (role, zones) = roles_of(&access);
    Ok((
        StatusCode::CREATED,
        Json(CompleteSignInResponse {
            token,
            session: CurrentSessionDto {
                principal: actor,
                kind: "oidc",
                role,
                zones,
                session_id: Some(session_id),
                expires_at_unix: Some(expires_at_unix),
            },
        }),
    ))
}

pub(super) async fn get_current_session(
    Extension(ctx): Extension<RequestContext>,
) -> Json<CurrentSessionDto> {
    let (role, zones) = roles_of(&ctx.access);
    Json(CurrentSessionDto {
        principal: ctx.principal_id.to_string(),
        kind: if ctx.session_id.is_some() {
            "oidc"
        } else {
            "token"
        },
        role,
        zones,
        session_id: ctx.session_id,
        expires_at_unix: ctx.expires_at_unix,
    })
}

/// Deletes one session with its audit record; `false` when it is not open.
async fn end_session(
    state: &ApiState,
    ctx: &RequestContext,
    id: i64,
    action: &'static str,
) -> Result<bool, ApiError> {
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let ended: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM api_sessions WHERE id = $1 AND expires_at > NOW() RETURNING actor, subject",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let Some((principal, subject)) = ended else {
        return Ok(false);
    };
    audit::record(
        &mut tx,
        ctx,
        AuditEventRecord {
            action,
            resource_type: "session",
            resource_name: &id.to_string(),
            zone_name: "",
            zone_revision: None,
            detail: json!({ "principal": principal, "subject": subject }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(true)
}

fn session_not_found(message: &'static str) -> ApiError {
    ApiError::not_found(ErrorCode::SessionNotFound, message)
}

/// DELETE /auth/session: sign out.
pub(super) async fn delete_current_session(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
) -> Result<StatusCode, ApiError> {
    let id = ctx.session_id.ok_or_else(|| {
        session_not_found("this is a configured token, not a session; it cannot be signed out")
    })?;
    // Already gone is what signing out asks for.
    end_session(&state, &ctx, id, "session.end").await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_sessions(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
) -> Result<Json<SessionListDto>, ApiError> {
    let Some(provider) = &state.oidc else {
        return Ok(Json(SessionListDto {
            items: Vec::new(),
            truncated: false,
        }));
    };
    type Row = (i64, String, String, Vec<String>, i64, i64);
    let mut rows: Vec<Row> = sqlx::query_as(
        "SELECT id, actor, subject, groups, EXTRACT(EPOCH FROM created_at)::BIGINT, \
         EXTRACT(EPOCH FROM expires_at)::BIGINT FROM api_sessions \
         WHERE issuer = $1 AND expires_at > NOW() ORDER BY id DESC LIMIT $2",
    )
    .bind(&provider.config().issuer)
    .bind(MAX_LISTED_SESSIONS as i64 + 1)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let truncated = rows.len() > MAX_LISTED_SESSIONS;
    rows.truncate(MAX_LISTED_SESSIONS);
    let items = rows
        .into_iter()
        .map(
            |(id, principal, subject, groups, created_at_unix, expires_at_unix)| {
                let (role, zones) = roles_of(&access_of(&provider.config().roles, &groups));
                SessionDto {
                    id,
                    principal,
                    subject,
                    role,
                    zones,
                    created_at_unix,
                    expires_at_unix,
                    current: ctx.session_id == Some(id),
                }
            },
        )
        .collect();
    Ok(Json(SessionListDto { items, truncated }))
}

pub(super) async fn revoke_session(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    ApiPath(id): ApiPath<i64>,
    ApiQuery(query): ApiQuery<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    match query.confirm.as_deref() {
        None => {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                ErrorCode::ConfirmationRequired,
                "ending a session requires confirm=<session id>",
            )
            .with_field("confirm"));
        }
        Some(confirm) if confirm != id.to_string() => {
            return Err(ApiError::bad_request(
                ErrorCode::ConfirmationMismatch,
                "confirm does not match the session id",
            )
            .with_field("confirm"));
        }
        Some(_) => {}
    }
    if end_session(&state, &ctx, id, "session.revoke").await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(session_not_found("no open session has this id"))
    }
}
