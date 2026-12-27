//! Authenticated operational endpoints for Wave 4B online authoritative DNSSEC
//! signing and Wave 4A zone transfers (AXFR/IXFR/NOTIFY/TSIG).
//!
//! All write actions require an `admin` bearer token (enforced by auth
//! middleware) and commit an atomic PostgreSQL audit event before mutating
//! signing keys or triggering outbound NOTIFY. Private key material and TSIG
//! shared secrets are never returned (SEC-011).

use super::ApiState;
use super::audit::{self, AuditEventRecord};
use super::auth::RequestContext;
use super::error::{ApiError, ErrorCode};
use super::extract::ApiJson;
use super::validation::canonical_dns_name;
use crate::auth::notify::{NotifySchedule, send_notify_udp};
use crate::auth::rollover::{ParentDs, RolloverAction, RolloverOutcome, RolloverRefusal};
use crate::auth::signer::{
    DenialMode, ExportedDsRecord, KeyRole, KeyState, SigningAlgorithm, current_unix_secs,
};
use crate::protocol::name::DnsName;
use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize)]
pub(super) struct DnssecKeyView {
    pub(super) role: String,
    pub(super) state: String,
    pub(super) algorithm: String,
    pub(super) algorithm_code: u8,
    pub(super) flags: u16,
    pub(super) key_tag: u16,
    pub(super) created_at_unix: u64,
    pub(super) state_since_unix: u64,
    pub(super) ds_published_at_unix: Option<u64>,
    pub(super) public_key_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DsRecordView {
    pub(super) key_tag: u16,
    pub(super) algorithm: u8,
    pub(super) digest_type: u8,
    pub(super) digest_hex: String,
    pub(super) presentation: String,
    /// `publish`, `wait` or `remove`: what the parent zone should do with it.
    pub(super) parent: &'static str,
}

/// A step that a key rollover in progress waits for.
#[derive(Debug, Clone, Serialize)]
pub(super) struct DnssecNextStepView {
    pub(super) action: &'static str,
    pub(super) key_tag: u16,
    pub(super) not_before_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ZoneDnssecResponse {
    pub(super) zone: String,
    pub(super) online_signing_enabled: bool,
    pub(super) zone_signed: bool,
    pub(super) algorithm: Option<String>,
    pub(super) denial: Option<String>,
    pub(super) keys: Vec<DnssecKeyView>,
    pub(super) ds_records: Vec<DsRecordView>,
    pub(super) next_steps: Vec<DnssecNextStepView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ZoneDnssecActionRequest {
    pub(super) action: String,
    #[serde(default)]
    pub(super) keep_key_tag: Option<u16>,
    #[serde(default)]
    pub(super) algorithm: Option<String>,
    #[serde(default)]
    pub(super) force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ZoneDnssecActionResponse {
    pub(super) zone: String,
    pub(super) action: String,
    pub(super) new_key_tag: Option<u16>,
    pub(super) purged_count: Option<usize>,
    pub(super) resigned: bool,
    pub(super) keys: Vec<DnssecKeyView>,
    pub(super) ds_records: Vec<DsRecordView>,
    pub(super) next_steps: Vec<DnssecNextStepView>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ZoneTransfersResponse {
    pub(super) zone: String,
    pub(super) transfers_enabled: bool,
    pub(super) require_tsig: bool,
    pub(super) allow_transfer: Vec<String>,
    pub(super) allow_notify: Vec<String>,
    pub(super) allow_update: Vec<String>,
    pub(super) ddns_enabled: bool,
    pub(super) also_notify: Vec<String>,
    pub(super) allowed_tsig_keys: Vec<String>,
    pub(super) notify_tsig_key: Option<String>,
    pub(super) current_serial: Option<u32>,
    pub(super) ixfr_journal_entries: usize,
    pub(super) ixfr_oldest_serial: Option<u32>,
    pub(super) ixfr_newest_serial: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct NotifyTargetResult {
    pub(super) target: String,
    pub(super) status: String,
    pub(super) rcode: Option<String>,
    pub(super) error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ZoneNotifyResponse {
    pub(super) zone: String,
    pub(super) tsig_key: Option<String>,
    pub(super) targets_attempted: usize,
    pub(super) targets_succeeded: usize,
    pub(super) results: Vec<NotifyTargetResult>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct SecondaryZoneView {
    pub(super) zone: String,
    pub(super) primaries: Vec<String>,
    pub(super) tsig_key: Option<String>,
    pub(super) loaded: bool,
    pub(super) current_serial: Option<u32>,
    pub(super) min_refresh_secs: u32,
    pub(super) max_refresh_secs: u32,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct SecondaryZonesResponse {
    pub(super) secondary_zones: Vec<SecondaryZoneView>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct SecondaryRefreshResponse {
    pub(super) zone: String,
    pub(super) triggered: bool,
    pub(super) current_serial: Option<u32>,
}

fn algorithm_label(alg: SigningAlgorithm) -> &'static str {
    match alg {
        SigningAlgorithm::Ed25519 => "ed25519",
        SigningAlgorithm::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        SigningAlgorithm::RsaSha256 => "rsa-sha256",
    }
}

fn denial_label(mode: &DenialMode) -> &'static str {
    match mode {
        DenialMode::Nsec => "nsec",
        DenialMode::Nsec3 { opt_out: true, .. } => "nsec3-opt-out",
        DenialMode::Nsec3 { opt_out: false, .. } => "nsec3",
    }
}

fn role_label(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Ksk => "ksk",
        KeyRole::Zsk => "zsk",
    }
}

fn state_label(state: KeyState) -> &'static str {
    match state {
        KeyState::Published => "published",
        KeyState::Active => "active",
        KeyState::Retired => "retired",
        KeyState::Introduced => "introduced",
        KeyState::Withdrawn => "withdrawn",
    }
}

fn map_ds_records(ds_list: Vec<ExportedDsRecord>) -> Vec<DsRecordView> {
    ds_list
        .into_iter()
        .map(|ds| DsRecordView {
            key_tag: ds.key_tag,
            algorithm: u8::from(ds.algorithm),
            digest_type: match ds.digest_type {
                crate::dnssec::algorithms::DigestType::Sha1 => 1,
                crate::dnssec::algorithms::DigestType::Sha256 => 2,
                crate::dnssec::algorithms::DigestType::Sha384 => 4,
                crate::dnssec::algorithms::DigestType::Unknown(v) => v,
            },
            digest_hex: ds.digest_hex(),
            presentation: ds.presentation(),
            parent: match ds.parent {
                ParentDs::Publish => "publish",
                ParentDs::Wait => "wait",
                ParentDs::Remove => "remove",
            },
        })
        .collect()
}

async fn resolve_managed_zone(
    state: &ApiState,
    raw_zone: &str,
) -> Result<(String, DnsName, i64), ApiError> {
    let canonical = canonical_dns_name(raw_zone, true).map_err(|e| e.with_field("zone"))?;
    let dns_name = DnsName::from_str(&canonical)
        .map_err(|e| super::validation::name_error(e).with_field("zone"))?;
    let row: Option<(i64,)> = sqlx::query_as("SELECT revision FROM zones WHERE name = $1")
        .bind(&canonical)
        .fetch_optional(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    let Some((revision,)) = row else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            ErrorCode::ZoneNotFound,
            format!("zone '{canonical}' not found"),
        ));
    };
    Ok((canonical, dns_name, revision))
}

type KeyViews = (
    Vec<DnssecKeyView>,
    Vec<DsRecordView>,
    Vec<DnssecNextStepView>,
);

fn collect_zone_keys_and_ds(
    signer: &crate::auth::signer::OnlineDnssecSigner,
    origin: &DnsName,
) -> Result<KeyViews, ApiError> {
    let bundle = signer
        .ensure_zone_keys(origin)
        .map_err(ApiError::internal)?;
    let keys = bundle
        .keys
        .into_iter()
        .map(|k| DnssecKeyView {
            role: role_label(k.role).to_string(),
            state: state_label(k.state).to_string(),
            algorithm: algorithm_label(k.algorithm).to_string(),
            algorithm_code: u8::from(k.algorithm.dnssec_algorithm()),
            flags: k.flags,
            key_tag: k.key_tag,
            created_at_unix: k.created_at_unix,
            state_since_unix: k.state_since_unix(),
            ds_published_at_unix: k.ds_published_at_unix,
            public_key_b64: k.public_key_b64,
        })
        .collect();
    let ds = signer
        .export_ds_records(origin, current_unix_secs())
        .map_err(ApiError::internal)?;
    let next_steps = signer
        .next_steps(origin)
        .map_err(ApiError::internal)?
        .into_iter()
        .map(|step| DnssecNextStepView {
            action: step.action,
            key_tag: step.key_tag,
            not_before_unix: step.not_before_unix,
        })
        .collect();
    Ok((keys, map_ds_records(ds), next_steps))
}

/// `GET /api/v1/zones/{zone}/dnssec`: inspect online DNSSEC signing state,
/// active/published/retired public keys, and exported DS records.
pub(super) async fn get_zone_dnssec(
    State(state): State<ApiState>,
    Path(raw_zone): Path<String>,
) -> Result<Json<ZoneDnssecResponse>, ApiError> {
    let (zone, origin, _revision) = resolve_managed_zone(&state, &raw_zone).await?;

    let signer = state.auth.as_ref().and_then(|a| a.catalog().signer());
    let Some(signer) = signer else {
        return Ok(Json(ZoneDnssecResponse {
            zone,
            online_signing_enabled: false,
            zone_signed: false,
            algorithm: None,
            denial: None,
            keys: Vec::new(),
            ds_records: Vec::new(),
            next_steps: Vec::new(),
        }));
    };

    let policy = signer.policy();
    let zone_signed = signer.should_sign(&origin);
    let (keys, ds_records, next_steps) = if zone_signed {
        collect_zone_keys_and_ds(&signer, &origin)?
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };

    Ok(Json(ZoneDnssecResponse {
        zone,
        online_signing_enabled: true,
        zone_signed,
        algorithm: Some(algorithm_label(policy.algorithm).to_string()),
        denial: Some(denial_label(&policy.denial).to_string()),
        keys,
        ds_records,
        next_steps,
    }))
}

fn rollover_error(error: anyhow::Error) -> ApiError {
    match error.downcast::<RolloverRefusal>() {
        Ok(refusal) => refusal.into(),
        Err(error) => ApiError::internal(error),
    }
}

impl From<RolloverRefusal> for ApiError {
    fn from(refusal: RolloverRefusal) -> Self {
        let message = refusal.to_string();
        match refusal {
            RolloverRefusal::TooEarly {
                not_before_unix,
                now_unix,
            } => Self::conflict(ErrorCode::DnssecStepTooEarly, message)
                .with_param("not_before_unix", not_before_unix)
                .with_param("seconds", not_before_unix.saturating_sub(now_unix)),
            RolloverRefusal::Conflict(_) => Self::conflict(ErrorCode::DnssecStepRefused, message),
        }
    }
}

/// The audit name of an action, and the rollover step it takes; `resign` takes
/// none.
fn parse_action(
    payload: &ZoneDnssecActionRequest,
    configured: SigningAlgorithm,
) -> Result<(&'static str, Option<RolloverAction>), ApiError> {
    let invalid = |field: &'static str, message: String| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::InvalidFieldValue,
            message,
        )
        .with_field(field)
    };
    Ok(match payload.action.trim().to_ascii_lowercase().as_str() {
        "resign" => ("zone.dnssec.resign", None),
        "prepublish_zsk" => (
            "zone.dnssec.prepublish_zsk",
            Some(RolloverAction::PrepublishZsk),
        ),
        "activate_zsk" => (
            "zone.dnssec.activate_zsk",
            Some(RolloverAction::ActivateZsk),
        ),
        "purge_retired" => (
            "zone.dnssec.purge_retired",
            Some(RolloverAction::PurgeRetired),
        ),
        "start_ksk_rollover" => (
            "zone.dnssec.start_ksk_rollover",
            Some(RolloverAction::StartKsk),
        ),
        "ds_published" => (
            "zone.dnssec.ds_published",
            Some(RolloverAction::DsPublished),
        ),
        "finish_ksk_rollover" => {
            let keep = payload.keep_key_tag.ok_or_else(|| {
                invalid(
                    "keep_key_tag",
                    "finish_ksk_rollover requires keep_key_tag".into(),
                )
            })?;
            (
                "zone.dnssec.finish_ksk_rollover",
                Some(RolloverAction::FinishKsk { keep }),
            )
        }
        "start_algorithm_rollover" => {
            let to = match payload.algorithm.as_deref() {
                None => configured,
                Some(name) => SigningAlgorithm::parse(name).ok_or_else(|| {
                    invalid(
                        "algorithm",
                        format!(
                            "unsupported algorithm '{name}'; expected ed25519, ecdsa-p256-sha256 or rsa-sha256"
                        ),
                    )
                })?,
            };
            (
                "zone.dnssec.start_algorithm_rollover",
                Some(RolloverAction::StartAlgorithm { to }),
            )
        }
        "advance_algorithm_rollover" => (
            "zone.dnssec.advance_algorithm_rollover",
            Some(RolloverAction::AdvanceAlgorithm),
        ),
        "cancel_algorithm_rollover" => (
            "zone.dnssec.cancel_algorithm_rollover",
            Some(RolloverAction::CancelAlgorithm),
        ),
        _ => {
            return Err(invalid(
                "action",
                format!(
                    "unsupported DNSSEC action '{}'; expected one of resign, prepublish_zsk, activate_zsk, purge_retired, start_ksk_rollover, ds_published, finish_ksk_rollover, start_algorithm_rollover, advance_algorithm_rollover, cancel_algorithm_rollover",
                    payload.action
                ),
            ));
        }
    })
}

/// `POST /api/v1/zones/{zone}/dnssec/actions`: sign the zone again, after one
/// audited step of a key or algorithm rollover (RFC 6781 §4.1).
pub(super) async fn run_zone_dnssec_action(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    Path(raw_zone): Path<String>,
    ApiJson(payload): ApiJson<ZoneDnssecActionRequest>,
) -> Result<Json<ZoneDnssecActionResponse>, ApiError> {
    let (zone, origin, revision) = resolve_managed_zone(&state, &raw_zone).await?;
    let action = payload.action.trim().to_ascii_lowercase();
    let signer = state.auth.as_ref().and_then(|auth| auth.catalog().signer());
    let configured = signer.as_ref().map_or(SigningAlgorithm::Ed25519, |signer| {
        signer.policy().algorithm
    });
    let (audit_action, step) = parse_action(&payload, configured)?;

    let Some(auth) = state.auth.as_ref() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::SettingReadOnly,
            "authoritative engine is not enabled on this server",
        ));
    };
    let Some(signer) = signer else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::SettingReadOnly,
            "online DNSSEC signing is not enabled on this server",
        ));
    };
    if !signer.should_sign(&origin) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::SettingReadOnly,
            format!("online DNSSEC signing is not enabled for zone '{zone}'"),
        ));
    }

    // A refused step leaves no audit event.
    let now = current_unix_secs();
    if let Some(step) = step {
        signer
            .check_rollover(&origin, step, now, payload.force)
            .map_err(ApiError::internal)??;
    }

    // Commit audit event before mutating key state so DB failures cannot leave unaudited changes.
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: audit_action,
            resource_type: "zone_dnssec",
            resource_name: &zone,
            zone_name: &zone,
            zone_revision: Some(revision),
            detail: json!({
                "action": action,
                "keep_key_tag": payload.keep_key_tag,
                "algorithm": payload.algorithm,
                "force": payload.force,
            }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;

    let RolloverOutcome {
        new_key_tag,
        purged,
    } = match step {
        Some(step) => signer
            .rollover(&origin, step, now, payload.force)
            .map_err(rollover_error)?,
        None => RolloverOutcome::default(),
    };

    let resigned = auth
        .catalog()
        .resign_zone(&origin)
        .map_err(ApiError::internal)?;
    let (keys, ds_records, next_steps) = collect_zone_keys_and_ds(&signer, &origin)?;

    Ok(Json(ZoneDnssecActionResponse {
        zone,
        action,
        new_key_tag,
        purged_count: purged,
        resigned,
        keys,
        ds_records,
        next_steps,
    }))
}

/// `GET /api/v1/zones/{zone}/transfers`: inspect transfer ACLs, NOTIFY targets,
/// TSIG key names (never secrets), and IXFR delta journal status.
pub(super) async fn get_zone_transfers(
    State(state): State<ApiState>,
    Path(raw_zone): Path<String>,
) -> Result<Json<ZoneTransfersResponse>, ApiError> {
    let (zone, origin, _revision) = resolve_managed_zone(&state, &raw_zone).await?;

    let Some(auth) = state.auth.as_ref() else {
        return Ok(Json(ZoneTransfersResponse {
            zone,
            transfers_enabled: false,
            require_tsig: false,
            allow_transfer: Vec::new(),
            allow_notify: Vec::new(),
            allow_update: Vec::new(),
            ddns_enabled: false,
            also_notify: Vec::new(),
            allowed_tsig_keys: Vec::new(),
            notify_tsig_key: None,
            current_serial: None,
            ixfr_journal_entries: 0,
            ixfr_oldest_serial: None,
            ixfr_newest_serial: None,
        }));
    };

    let policy = auth.transfer_policy();
    let rule = policy.rule_for(&origin);
    let current_serial = auth
        .catalog()
        .find_zone(&origin)
        .filter(|z| z.origin == origin)
        .map(|z| z.soa.serial);
    let (ixfr_journal_entries, ixfr_oldest_serial, ixfr_newest_serial) =
        auth.catalog().journal_summary(&origin);

    let allow_update = rule.allow_update.cidrs();
    let ddns_enabled = policy.is_enabled() && !allow_update.is_empty();

    Ok(Json(ZoneTransfersResponse {
        zone,
        transfers_enabled: policy.is_enabled(),
        require_tsig: rule.require_tsig,
        allow_transfer: rule.allow_transfer.cidrs(),
        allow_notify: rule.allow_notify.cidrs(),
        allow_update,
        ddns_enabled,
        also_notify: rule.also_notify.iter().map(ToString::to_string).collect(),
        allowed_tsig_keys: rule.allowed_tsig_keys.clone(),
        notify_tsig_key: rule.notify_tsig_key.clone(),
        current_serial,
        ixfr_journal_entries,
        ixfr_oldest_serial,
        ixfr_newest_serial,
    }))
}

/// `POST /api/v1/zones/{zone}/transfers/notify`: trigger immediate outbound
/// RFC 1996 NOTIFY to every configured `also_notify` secondary for `zone`,
/// returning measured per-target delivery results.
pub(super) async fn trigger_zone_notify(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    Path(raw_zone): Path<String>,
) -> Result<Json<ZoneNotifyResponse>, ApiError> {
    let (zone, origin, revision) = resolve_managed_zone(&state, &raw_zone).await?;

    let Some(auth) = state.auth.as_ref() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::SettingReadOnly,
            "authoritative engine is not enabled on this server",
        ));
    };
    let policy = auth.transfer_policy();
    if !policy.is_enabled() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::SettingReadOnly,
            "authoritative zone transfers and NOTIFY are not enabled on this server",
        ));
    }

    let (targets, tsig_key) = policy.notify_targets_for(&origin);
    let tsig_key_name = tsig_key.as_ref().map(|k| k.canonical_key_id());

    // Commit PostgreSQL audit event before sending network NOTIFY packets.
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "zone.transfers.notify",
            resource_type: "zone_transfers",
            resource_name: &zone,
            zone_name: &zone,
            zone_revision: Some(revision),
            detail: json!({
                "targets": targets.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "tsig_key": tsig_key_name,
            }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;

    let mut results = Vec::with_capacity(targets.len());
    let mut succeeded = 0usize;
    let mut join_set = tokio::task::JoinSet::new();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    for (idx, target) in targets.into_iter().enumerate() {
        let origin = origin.clone();
        let tsig_key = tsig_key.clone();
        let sem = sem.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let outcome = send_notify_udp(
                &origin,
                target,
                tsig_key.as_ref(),
                NotifySchedule::INTERACTIVE,
            )
            .await;
            (idx, target, outcome)
        });
    }
    let mut ordered = Vec::with_capacity(join_set.len());
    while let Some(joined) = join_set.join_next().await {
        if let Ok(item) = joined {
            ordered.push(item);
        }
    }
    ordered.sort_by_key(|(idx, _, _)| *idx);
    for (_, target, outcome) in ordered {
        match outcome {
            Ok(rcode) => {
                let ok = rcode == crate::protocol::Rcode::NoError;
                if ok {
                    succeeded += 1;
                }
                results.push(NotifyTargetResult {
                    target: target.to_string(),
                    status: if ok { "ok" } else { "rejected" }.to_string(),
                    rcode: Some(format!("{rcode:?}")),
                    error: None,
                });
            }
            Err(err) => {
                results.push(NotifyTargetResult {
                    target: target.to_string(),
                    status: "error".to_string(),
                    rcode: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(Json(ZoneNotifyResponse {
        zone,
        tsig_key: tsig_key_name,
        targets_attempted: results.len(),
        targets_succeeded: succeeded,
        results,
    }))
}

/// `GET /api/v1/secondary-zones`: list configured secondary (slave) zones and
/// their live catalog synchronization status (TSIG key names only, never secrets).
pub(super) async fn list_secondary_zones(
    State(state): State<ApiState>,
) -> Result<Json<SecondaryZonesResponse>, ApiError> {
    let Some(auth) = state.auth.as_ref() else {
        return Ok(Json(SecondaryZonesResponse {
            secondary_zones: Vec::new(),
        }));
    };

    let secondary_zones = auth
        .secondary_zones()
        .iter()
        .map(|spec| {
            let loaded_zone = auth
                .catalog()
                .find_zone(&spec.origin)
                .filter(|z| z.origin == spec.origin);
            SecondaryZoneView {
                zone: spec.origin.to_dotted(),
                primaries: spec.primaries.iter().map(ToString::to_string).collect(),
                tsig_key: spec.tsig_key.as_ref().map(|k| k.canonical_key_id()),
                loaded: loaded_zone.is_some(),
                current_serial: loaded_zone.map(|z| z.soa.serial),
                min_refresh_secs: spec.min_refresh_secs,
                max_refresh_secs: spec.max_refresh_secs,
            }
        })
        .collect();

    Ok(Json(SecondaryZonesResponse { secondary_zones }))
}

/// `POST /api/v1/secondary-zones/{zone}/refresh`: trigger an immediate inbound
/// AXFR/IXFR refresh wakeup for a configured secondary zone (admin RBAC + audit).
pub(super) async fn refresh_secondary_zone(
    State(state): State<ApiState>,
    Extension(ctx): Extension<RequestContext>,
    Path(raw_zone): Path<String>,
) -> Result<Json<SecondaryRefreshResponse>, ApiError> {
    let canonical = canonical_dns_name(&raw_zone, true).map_err(|e| e.with_field("zone"))?;
    let origin = DnsName::from_str(&canonical).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidDnsName,
            format!("invalid DNS zone name '{raw_zone}'"),
        )
        .with_field("zone")
    })?;

    let Some(auth) = state.auth.as_ref() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::SettingReadOnly,
            "authoritative engine is not enabled on this server",
        ));
    };

    let Some(spec) = auth.secondary_zones().iter().find(|s| s.origin == origin) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            ErrorCode::ZoneNotFound,
            format!("secondary zone '{canonical}' is not configured"),
        ));
    };

    let zone_dotted = spec.origin.to_dotted();
    let current_serial = auth
        .catalog()
        .find_zone(&origin)
        .filter(|z| z.origin == origin)
        .map(|z| z.soa.serial);

    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    audit::record(
        &mut tx,
        &ctx,
        AuditEventRecord {
            action: "secondary_zone.refresh",
            resource_type: "secondary_zone",
            resource_name: &zone_dotted,
            zone_name: &zone_dotted,
            zone_revision: None,
            detail: json!({
                "primaries": spec.primaries.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "current_serial": current_serial,
            }),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;

    let triggered = auth.trigger_secondary_refresh(&origin);
    Ok(Json(SecondaryRefreshResponse {
        zone: zone_dotted,
        triggered,
        current_serial,
    }))
}
