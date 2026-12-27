//! RFC 2136 §6: a secondary server passes the updates that it receives for a
//! zone on to the primaries of the zone, and their answer back to the client.
//!
//! Off unless the zone has `allow_update_forwarding`. The primary decides
//! about the update; this server decides who may reach it that way.

use super::ddns::{build_update_response, parse_rfc2136_update};
use super::engine::AuthEngine;
use super::secondary::{SecondaryZoneSpec, next_query_id, read_tcp_frame, write_tcp_frame};
use super::transfer::{bad_edns_reply, verify_request_tsig};
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::record::{Question, RecordClass, RecordType};
use crate::protocol::tsig::{TsigKey, TsigResponseVerifier, extract_tsig, sign_request};
use crate::protocol::{Opcode, Rcode};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};

/// Updates being forwarded at one time. RFC 2136 §8.2: clients must not be
/// able to open TCP connections to the primary without a limit. It also ends
/// a loop of servers that name each other as primary (§7: there is no loop
/// detection).
const MAX_FORWARDS: usize = 64;
static FORWARDS: Semaphore = Semaphore::const_new(MAX_FORWARDS);

/// SIG, the type of the transaction signature SIG(0) (RFC 2931).
const TYPE_SIG: RecordType = RecordType::Unknown(24);

/// What goes to the primaries, and how their answer comes back.
enum Outbound {
    /// The message of the client with its own transaction signature, which
    /// only the primary can judge. The answer goes back as it came.
    AsReceived(Vec<u8>),
    /// A message without signature; the client gets the RCODE of the answer.
    Unsigned(Vec<u8>),
    /// Signed with the key that this server shares with the primary.
    Signed {
        wire: Vec<u8>,
        mac: Vec<u8>,
        key: TsigKey,
    },
}

/// Forward `wire`, an RFC 2136 UPDATE from `client_ip`, and return the reply
/// for the client, within `budget`. `None` when it is not for a secondary
/// zone whose updates this client may send through this server: the caller
/// then answers it like any other update.
pub(super) async fn forward_update(
    wire: &[u8],
    client_ip: IpAddr,
    auth: &AuthEngine,
    budget: Duration,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + budget;
    let spec = forwarding_zone(wire, client_ip, auth)?;
    let policy = auth.transfer_policy();
    let extracted = extract_tsig(wire).ok()?;
    let opt = crate::listener::reply_opt(wire, client_ip);

    // RFC 8945 §5.5: a TSIG with a key that this server does not share with
    // the client is for the primary. Any other one is checked here.
    let foreign_key = extracted
        .as_ref()
        .is_some_and(|tsig| policy.keyring().get(&tsig.record.key_name).is_none());
    let (header, unsigned, verified) = match extracted {
        Some(tsig) if foreign_key => (Header::decode(wire).ok()?, tsig.unsigned_message, None),
        _ => match verify_request_tsig(wire, policy, client_ip) {
            Ok(checked) => checked,
            Err(reply) => return Some(reply),
        },
    };
    let opt = match opt {
        Ok(opt) => opt,
        Err(bad) => return Some(bad_edns_reply(&header, &bad, verified.as_ref())),
    };
    let reply = |zone: Option<&Question>, rcode| {
        build_update_response(&header, zone, rcode, verified.as_ref(), opt.as_ref())
    };
    let update = match parse_rfc2136_update(&unsigned) {
        Ok(update) => update,
        Err(rcode) => return Some(reply(None, rcode)),
    };
    let zone = Some(&update.zone);
    let key = verified.as_ref().map(|verified| &verified.key);
    if !foreign_key && !policy.rule_for(&spec.origin).key_allowed(key) {
        tracing::warn!(
            zone = %spec.origin,
            %client_ip,
            "Refused to forward an RFC 2136 UPDATE without an allowed TSIG key"
        );
        return Some(reply(zone, Rcode::Refused));
    }

    // RFC 2136 §6: a new ID. A TSIG has the ID that it covers in its own data;
    // a SIG(0) covers the one of the message, which therefore has to stay.
    let has_sig0 = update
        .last_additional
        .is_some_and(|(_, rtype)| rtype == TYPE_SIG);
    let id = if has_sig0 { header.id } else { next_query_id() };
    let outbound = match (&verified, &spec.tsig_key) {
        (Some(_), Some(key)) => {
            let mut wire = without_final_opt(unsigned, update.last_additional);
            set_id(&mut wire, id);
            match sign_request(&mut wire, key) {
                Ok(mac) => Outbound::Signed {
                    wire,
                    mac,
                    key: key.clone(),
                },
                Err(error) => {
                    tracing::error!(zone = %spec.origin, %error, "Could not sign an UPDATE to forward");
                    return Some(reply(zone, Rcode::ServFail));
                }
            }
        }
        _ if foreign_key || verified.is_some() || has_sig0 => {
            let mut wire = wire.to_vec();
            set_id(&mut wire, id);
            Outbound::AsReceived(wire)
        }
        // Not signed on behalf of the client: the primary sees that nobody
        // authenticated this update.
        _ => {
            let mut wire = without_final_opt(unsigned, update.last_additional);
            set_id(&mut wire, id);
            Outbound::Unsigned(wire)
        }
    };

    let Ok(_permit) = FORWARDS.try_acquire() else {
        tracing::warn!(zone = %spec.origin, %client_ip, "Too many RFC 2136 UPDATEs are being forwarded");
        return Some(reply(zone, Rcode::ServFail));
    };
    let Some((answer, rcode)) = ask_primaries(spec, &outbound, client_ip, deadline).await else {
        return Some(reply(zone, Rcode::ServFail));
    };
    if matches!(outbound, Outbound::AsReceived(_)) {
        let mut answer = answer;
        set_id(&mut answer, header.id);
        return Some(answer);
    }
    Some(reply(zone, rcode))
}

/// The secondary zone that `wire` updates, if `client_ip` may use forwarding.
fn forwarding_zone<'a>(
    wire: &[u8],
    client_ip: IpAddr,
    auth: &'a AuthEngine,
) -> Option<&'a SecondaryZoneSpec> {
    let header = Header::decode(wire).ok()?;
    let (zone, _) = Question::decode(wire, HEADER_SIZE).ok()?;
    if header.qd_count != 1 || zone.qtype != RecordType::SOA || zone.qclass != RecordClass::IN {
        return None;
    }
    auth.secondary_zones().iter().find(|spec| {
        spec.origin == zone.name
            && spec.allow_update_forwarding.is_configured()
            && spec.allow_update_forwarding.is_allowed(client_ip)
    })
}

fn set_id(wire: &mut [u8], id: u16) {
    wire[..2].copy_from_slice(&id.to_be_bytes());
}

/// The message without the OPT at its end, which is between the client and
/// this server only (RFC 6891 §6.2.6).
fn without_final_opt(mut wire: Vec<u8>, last: Option<(usize, RecordType)>) -> Vec<u8> {
    if let Some((offset, RecordType::OPT)) = last {
        wire.truncate(offset);
        let count = u16::from_be_bytes([wire[10], wire[11]]).saturating_sub(1);
        wire[10..12].copy_from_slice(&count.to_be_bytes());
    }
    wire
}

/// Ask the primaries in the order of a transfer (RFC 2136 §6.5) until one
/// decides about the update. If none does, the last answer counts.
async fn ask_primaries(
    spec: &SecondaryZoneSpec,
    outbound: &Outbound,
    client_ip: IpAddr,
    deadline: Instant,
) -> Option<(Vec<u8>, Rcode)> {
    let mut last = None;
    for (index, &primary) in spec.primaries.iter().enumerate() {
        // Every primary that is left gets the same part of the time.
        let left = (spec.primaries.len() - index) as u32;
        let share = deadline.saturating_duration_since(Instant::now()) / left;
        let answer = match timeout(share, exchange(primary, outbound)).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(error)) => {
                tracing::warn!(zone = %spec.origin, %primary, %error, "Could not forward an RFC 2136 UPDATE");
                continue;
            }
            Err(_) => {
                tracing::warn!(zone = %spec.origin, %primary, "No answer in time to a forwarded RFC 2136 UPDATE");
                continue;
            }
        };
        tracing::info!(
            zone = %spec.origin,
            %client_ip,
            %primary,
            rcode = ?answer.1,
            "Forwarded an RFC 2136 UPDATE"
        );
        let decided = matches!(
            answer.1,
            Rcode::NoError
                | Rcode::NxDomain
                | Rcode::Refused
                | Rcode::YxDomain
                | Rcode::YxRrset
                | Rcode::NxRrset
                | Rcode::NotZone
        );
        last = Some(answer);
        if decided {
            break;
        }
    }
    last
}

/// One update and its answer over TCP, which RFC 2136 §6.2 requires for a
/// client that used TCP and allows for any other.
async fn exchange(primary: SocketAddr, outbound: &Outbound) -> anyhow::Result<(Vec<u8>, Rcode)> {
    let (Outbound::AsReceived(wire) | Outbound::Unsigned(wire) | Outbound::Signed { wire, .. }) =
        outbound;
    let mut stream = TcpStream::connect(primary).await?;
    write_tcp_frame(&mut stream, wire).await?;
    let mut answer = read_tcp_frame(&mut stream)
        .await?
        .ok_or_else(|| anyhow::anyhow!("the primary closed the connection without an answer"))?;
    if let Outbound::Signed { mac, key, .. } = outbound {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        answer = TsigResponseVerifier::new(key.clone(), mac.clone())
            .verify_next_at(&answer, now)
            .map_err(|error| anyhow::anyhow!("TSIG of the answer: {error}"))?;
    }
    let header = Header::decode(&answer)
        .map_err(|error| anyhow::anyhow!("malformed answer of the primary: {error}"))?;
    if !header.qr || header.opcode != Opcode::Update || answer[..2] != wire[..2] {
        anyhow::bail!("the primary sent something else than the answer to the update");
    }
    Ok((answer, header.rcode))
}
