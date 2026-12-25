//! Outbound RFC 1996 NOTIFY: the packet, its retransmissions and the task
//! that tells the secondaries about every new zone serial.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use super::transfer::TransferPolicy;
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::record::{Question, RecordClass, RecordType};
use crate::protocol::tsig::{TsigKey, TsigResponseVerifier, sign_request};
use crate::protocol::{Opcode, Rcode};

/// How long to try. The wait for a reply doubles with every transmission.
#[derive(Debug, Clone, Copy)]
pub struct NotifySchedule {
    transmissions: u32,
    first_wait: Duration,
}

impl NotifySchedule {
    /// For an operator who waits for the result: 3 seconds at most.
    pub const INTERACTIVE: Self = Self {
        transmissions: 2,
        first_wait: Duration::from_secs(1),
    };

    /// For a new zone serial: the 5 retransmissions of RFC 1996 §3.6 over
    /// about 5 minutes.
    pub const BACKGROUND: Self = Self {
        transmissions: 6,
        first_wait: Duration::from_secs(5),
    };
}

/// NOTIFY transactions open at once with one secondary, so that a dead one
/// delays only its own.
const MAX_OPEN_PER_TARGET: usize = 32;

/// Build an outbound RFC 1996 NOTIFY wire packet for `origin`, TSIG-signed
/// when there is a key. Returns the packet and its MAC.
fn build_notify_packet(
    origin: &DnsName,
    id: u16,
    tsig_key: Option<&TsigKey>,
) -> anyhow::Result<(Vec<u8>, Option<Vec<u8>>)> {
    let mut wire = Message {
        header: Header {
            id,
            qr: false,
            opcode: Opcode::Notify,
            aa: true,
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
            name: origin.clone(),
            qtype: RecordType::SOA,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
    .encode();
    let mac = tsig_key
        .map(|key| sign_request(&mut wire, key))
        .transpose()?;
    Ok((wire, mac))
}

/// The RCODE of `wire` when it answers our NOTIFY (RFC 1996 §3.6; the socket
/// is connected, so the source is right). With a key the reply must be signed
/// for one of the packets sent (RFC 8945 §5.4).
fn check_reply(
    wire: &[u8],
    origin: &DnsName,
    id: u16,
    signed: Option<(&TsigKey, &[Vec<u8>])>,
) -> anyhow::Result<Rcode> {
    let header = Header::decode(wire).map_err(|_| anyhow::anyhow!("unreadable reply"))?;
    if !header.qr || header.id != id || header.opcode != Opcode::Notify {
        anyhow::bail!("mismatched reply ({} bytes)", wire.len());
    }
    let unsigned = match signed {
        None => wire.to_vec(),
        Some((key, macs)) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut result = Err(anyhow::anyhow!("no packet was signed"));
            for mac in macs {
                result = TsigResponseVerifier::new(key.clone(), mac.clone())
                    .verify_next_at(wire, now)
                    .map_err(|error| anyhow::anyhow!("reply not accepted: {error}"));
                if result.is_ok() {
                    break;
                }
            }
            result?
        }
    };
    let message =
        Message::decode(&unsigned).map_err(|error| anyhow::anyhow!("malformed reply: {error}"))?;
    match message.questions.first() {
        Some(question) if question.name == *origin => Ok(message.header.rcode),
        // A server that cannot read the request may not copy the question.
        None if message.header.rcode != Rcode::NoError => Ok(message.header.rcode),
        _ => anyhow::bail!("the reply is about another zone"),
    }
}

/// Send an RFC 1996 NOTIFY to `target` over UDP until it replies, its port is
/// unreachable or the transmissions of `schedule` are used up.
pub async fn send_notify_udp(
    origin: &DnsName,
    target: SocketAddr,
    tsig_key: Option<&TsigKey>,
    schedule: NotifySchedule,
) -> anyhow::Result<Rcode> {
    let bind_addr: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(target).await?;

    let mut id_bytes = [0u8; 2];
    getrandom::fill(&mut id_bytes).map_err(|e| anyhow::anyhow!("random ID failed: {e}"))?;
    let id = u16::from_be_bytes(id_bytes);

    let mut buf = [0u8; 4096];
    let mut macs = Vec::new();
    let mut wait = schedule.first_wait;
    let mut ignored: Option<anyhow::Error> = None;
    for _ in 0..schedule.transmissions {
        // Signed again every time: the time signed must stay in the window.
        let (packet, mac) = build_notify_packet(origin, id, tsig_key)?;
        macs.extend(mac);
        socket.send(&packet).await?;
        let deadline = Instant::now() + wait;
        while let Ok(received) = tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
            let signed = tsig_key.map(|key| (key, macs.as_slice()));
            match check_reply(&buf[..received?], origin, id, signed) {
                Ok(rcode) => return Ok(rcode),
                Err(reason) => ignored = Some(reason),
            }
        }
        wait *= 2;
    }
    match ignored {
        Some(reason) => anyhow::bail!("NOTIFY to {target} timed out; {reason}"),
        None => anyhow::bail!("NOTIFY to {target} timed out"),
    }
}

/// Send a NOTIFY to the secondaries of every zone that arrives on `changes`.
/// Each secondary has its own task: one that does not reply holds up no other.
/// A newer change of the same zone replaces the NOTIFY still being sent.
pub async fn run_outbound_notify(
    policy: Arc<TransferPolicy>,
    mut changes: mpsc::Receiver<DnsName>,
    mut shutdown: watch::Receiver<bool>,
    schedule: NotifySchedule,
) {
    let mut tasks = JoinSet::new();
    let mut open: HashMap<(DnsName, SocketAddr), AbortHandle> = HashMap::new();
    let mut slots: HashMap<SocketAddr, Arc<Semaphore>> = HashMap::new();
    loop {
        let origin = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
                continue;
            }
            Some(_) = tasks.join_next() => {
                open.retain(|_, task| !task.is_finished());
                continue;
            }
            change = changes.recv() => match change {
                Some(origin) => origin,
                None => return,
            },
        };
        let (targets, key) = policy.notify_targets_for(&origin);
        for target in targets {
            let slots = slots
                .entry(target)
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_OPEN_PER_TARGET)))
                .clone();
            let (zone, key) = (origin.clone(), key.clone());
            let task = tasks.spawn(async move {
                let _slot = slots.acquire_owned().await;
                match send_notify_udp(&zone, target, key.as_ref(), schedule).await {
                    Ok(Rcode::NoError) => {
                        tracing::info!(%zone, %target, "Sent RFC 1996 NOTIFY to secondary");
                    }
                    Ok(rcode) => {
                        tracing::warn!(%zone, %target, ?rcode, "Secondary rejected RFC 1996 NOTIFY");
                    }
                    Err(error) => {
                        tracing::warn!(%zone, %target, %error, "Outbound RFC 1996 NOTIFY failed");
                    }
                }
            });
            if let Some(previous) = open.insert((origin.clone(), target), task) {
                previous.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::transfer::ZoneTransferRule;
    use crate::protocol::tsig::{
        TsigAlgorithm, TsigKeyRing, TsigResponseSigner, extract_tsig, verify_request,
    };

    const FAST: NotifySchedule = NotifySchedule {
        transmissions: 3,
        first_wait: Duration::from_millis(150),
    };

    fn zone() -> DnsName {
        DnsName::from_str("notify.test.").unwrap()
    }

    fn key(byte: u8) -> TsigKey {
        let name = DnsName::from_str("notify-key.test.").unwrap();
        TsigKey::new(name, TsigAlgorithm::HmacSha256, vec![byte; 32]).unwrap()
    }

    fn reply_to(wire: &[u8], change: impl FnOnce(&mut Message)) -> Vec<u8> {
        let mut message = Message::decode(wire).unwrap();
        message.header.qr = true;
        change(&mut message);
        message.encode()
    }

    #[tokio::test]
    async fn notify_ignores_replies_that_do_not_match_and_sends_again() {
        let secondary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = secondary.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = secondary.recv_from(&mut buf).await.unwrap();
            let first = buf[..len].to_vec();
            for wrong in [
                reply_to(&first, |m| m.header.id = m.header.id.wrapping_add(1)),
                reply_to(&first, |m| m.header.opcode = Opcode::Query),
                reply_to(&first, |m| m.header.qr = false),
                reply_to(&first, |m| {
                    m.questions[0].name = DnsName::from_str("other.test.").unwrap();
                }),
            ] {
                secondary.send_to(&wrong, peer).await.unwrap();
            }
            // The second transmission is the same transaction.
            let (len, peer) = secondary.recv_from(&mut buf).await.unwrap();
            assert_eq!(buf[..len], first);
            let reply = reply_to(&first, |m| m.header.rcode = Rcode::NotImp);
            secondary.send_to(&reply, peer).await.unwrap();
        });
        let rcode = send_notify_udp(&zone(), target, None, FAST).await.unwrap();
        assert_eq!(rcode, Rcode::NotImp);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn signed_notify_accepts_only_a_signed_reply() {
        let secondary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = secondary.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut ring = TsigKeyRing::new();
            ring.insert(key(1));
            let mut buf = [0u8; 512];
            let (len, peer) = secondary.recv_from(&mut buf).await.unwrap();
            let request = extract_tsig(&buf[..len]).unwrap().unwrap();
            let verified = verify_request(&request, &ring).unwrap();
            let unsigned = reply_to(&request.unsigned_message, |m| {
                m.header.rcode = Rcode::Refused;
            });
            secondary.send_to(&unsigned, peer).await.unwrap();
            let mut signed = reply_to(&request.unsigned_message, |_| {});
            TsigResponseSigner::from_verified(&verified)
                .sign_next(&mut signed)
                .unwrap();
            secondary.send_to(&signed, peer).await.unwrap();
            // Never answered with a valid signature.
            let (len, peer) = secondary.recv_from(&mut buf).await.unwrap();
            let unsigned = reply_to(&buf[..len], |m| m.additional.clear());
            secondary.send_to(&unsigned, peer).await.unwrap();
        });
        let sent = send_notify_udp(&zone(), target, Some(&key(1)), FAST).await;
        assert_eq!(sent.unwrap(), Rcode::NoError);
        let one = NotifySchedule {
            transmissions: 1,
            ..FAST
        };
        let error = send_notify_udp(&zone(), target, Some(&key(1)), one)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("missing TSIG"), "{error}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_silent_secondary_does_not_delay_the_others() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rule = ZoneTransferRule {
            also_notify: vec![silent.local_addr().unwrap(), live.local_addr().unwrap()],
            ..ZoneTransferRule::default()
        };
        let policy = TransferPolicy::new(true, TsigKeyRing::new(), rule, HashMap::new());
        let (tx, rx) = mpsc::channel(4);
        let (stop, stopped) = watch::channel(false);
        let slow = NotifySchedule {
            transmissions: 1,
            first_wait: Duration::from_secs(60),
        };
        let worker = tokio::spawn(run_outbound_notify(Arc::new(policy), rx, stopped, slow));
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            tx.send(zone()).await.unwrap();
            // The second change also reaches the silent one: it replaces the first.
            for (socket, answers) in [(&silent, false), (&live, true)] {
                let received = socket.recv_from(&mut buf);
                let (len, peer) = tokio::time::timeout(Duration::from_secs(10), received)
                    .await
                    .unwrap()
                    .unwrap();
                if answers {
                    let reply = reply_to(&buf[..len], |_| {});
                    socket.send_to(&reply, peer).await.unwrap();
                }
            }
        }
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .unwrap()
            .unwrap();
    }
}
