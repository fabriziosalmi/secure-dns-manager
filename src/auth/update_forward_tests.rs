//! RFC 2136 §6 and RFC 8945 §5.5: updates that a secondary passes on.

use super::ZoneCatalog;
use super::ddns::{handle_update, test_support};
use super::engine::AuthEngine;
use super::secondary::{SecondaryZoneSpec, read_tcp_frame, write_tcp_frame};
use super::transfer::{TransferPolicy, ZoneTransferRule};
use super::zone_parser::parse_zone_str;
use crate::protocol::Rcode;
use crate::protocol::header::Header;
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use crate::protocol::tsig::{
    TsigAlgorithm, TsigKey, TsigKeyRing, TsigResponseVerifier, extract_tsig, sign_request,
};
use crate::security::acl::RecursionAcl;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const ZONE: &str = "fwd.test.";

fn name(text: &str) -> DnsName {
    DnsName::from_str(text).unwrap()
}

fn key(label: &str, fill: u8) -> TsigKey {
    TsigKey::new(name(label), TsigAlgorithm::HmacSha256, vec![fill; 32]).unwrap()
}

fn policy(keys: &[&TsigKey], allow_update: &[&str], require_tsig: bool) -> Arc<TransferPolicy> {
    let mut ring = TsigKeyRing::new();
    for key in keys {
        ring.insert((*key).clone());
    }
    let cidrs: Vec<String> = allow_update.iter().map(|c| (*c).to_owned()).collect();
    let rule = ZoneTransferRule {
        allow_update: RecursionAcl::from_cidrs(&cidrs),
        allowed_tsig_keys: if require_tsig {
            keys.iter().map(|key| key.canonical_key_id()).collect()
        } else {
            Vec::new()
        },
        require_tsig,
        ..ZoneTransferRule::default()
    };
    Arc::new(TransferPolicy::new(true, ring, rule, HashMap::new()))
}

enum Behaviour {
    Serve(Box<AuthEngine>),
    Rcode(Rcode),
    OtherId,
    Silent,
}

/// A primary on TCP that keeps every message it received.
struct Primary {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Primary {
    async fn start(behaviour: Behaviour) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let wire = read_tcp_frame(&mut stream).await.unwrap().unwrap();
                log.lock().await.push(wire.clone());
                let mut reply = wire.clone();
                reply[2] |= 0x80;
                match &behaviour {
                    Behaviour::Serve(engine) => {
                        reply = handle_update(&wire, CLIENT, engine, Duration::from_secs(5))
                            .await
                            .unwrap();
                    }
                    Behaviour::Rcode(rcode) => reply[3] = u8::from(*rcode),
                    Behaviour::OtherId => reply[0] ^= 0xFF,
                    Behaviour::Silent => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                }
                write_tcp_frame(&mut stream, &reply).await.unwrap();
            }
        });
        Self { addr, seen }
    }

    /// A primary with the zone, which stores updates that `policy` allows.
    async fn serving(policy: Arc<TransferPolicy>) -> (Self, ZoneCatalog) {
        let catalog = ZoneCatalog::new();
        let text = "$ORIGIN fwd.test.\n$TTL 300\n@ IN SOA ns1 admin 1 3600 600 86400 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
        catalog.insert(parse_zone_str(text, &name(ZONE)).unwrap());
        let engine = test_support::with_memory_store(
            AuthEngine::new(catalog.clone()).with_transfer_policy(policy),
            &catalog,
        );
        (
            Self::start(Behaviour::Serve(Box::new(engine))).await,
            catalog,
        )
    }

    async fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().await.clone()
    }
}

/// A secondary for the zone, which it has not loaded yet: forwarding does not
/// need its copy.
fn secondary(
    primaries: &[SocketAddr],
    policy: Arc<TransferPolicy>,
    own_key: Option<&TsigKey>,
    allowed: &[&str],
) -> AuthEngine {
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let cidrs: Vec<String> = allowed.iter().map(|c| (*c).to_owned()).collect();
    AuthEngine::new(ZoneCatalog::new())
        .with_transfer_policy(policy)
        .with_secondary_zones(
            vec![SecondaryZoneSpec {
                origin: name(ZONE),
                primaries: primaries.to_vec(),
                tsig_key: own_key.cloned(),
                allow_update_forwarding: RecursionAcl::from_cidrs(&cidrs),
                min_refresh_secs: 60,
                max_refresh_secs: 3600,
            }],
            tx,
        )
}

async fn send(engine: &AuthEngine, wire: &[u8]) -> Vec<u8> {
    handle_update(wire, CLIENT, engine, Duration::from_secs(2))
        .await
        .unwrap()
}

fn rcode(reply: &[u8]) -> Rcode {
    Header::decode(reply).unwrap().rcode
}

fn verify(reply: &[u8], key: &TsigKey, mac: &[u8]) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    TsigResponseVerifier::new(key.clone(), mac.to_vec())
        .verify_next_at(reply, now)
        .unwrap()
}

fn update(id: u16) -> Vec<u8> {
    test_support::add_a_update(id, ZONE, "dyn.fwd.test.", [192, 0, 2, 55])
}

fn with_opt(mut wire: Vec<u8>) -> Vec<u8> {
    wire.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    wire[11] += 1;
    wire
}

fn has_dyn(catalog: &ZoneCatalog) -> bool {
    catalog
        .find_zone(&name(ZONE))
        .unwrap()
        .lookup(&name("dyn.fwd.test."), RecordType::A)
        .is_some()
}

#[tokio::test]
async fn rfc2136_unsigned_update_reaches_the_primary_with_a_new_id() {
    let (primary, zone) = Primary::serving(policy(&[], &["127.0.0.1/32"], false)).await;
    let own = key("own.key.", 1);
    let server = secondary(
        &[primary.addr],
        policy(&[&own], &[], false),
        Some(&own),
        &["127.0.0.0/8"],
    );
    let mut changed_id = false;
    for id in [0x1234, 0x1235] {
        let reply = send(&server, &with_opt(update(id))).await;
        assert_eq!(rcode(&reply), Rcode::NoError);
        assert_eq!(reply[..2], id.to_be_bytes());
        let seen = primary.seen().await.pop().unwrap();
        changed_id |= seen[..2] != id.to_be_bytes();
        // Neither the OPT of the client nor a signature that would vouch for it.
        assert_eq!(seen[2..], update(id)[2..]);
    }
    assert!(changed_id);
    assert!(has_dyn(&zone));
}

#[tokio::test]
async fn rfc8945_update_with_a_shared_key_is_signed_with_the_key_of_the_primary() {
    let (client, own) = (key("client.key.", 1), key("own.key.", 2));
    let (primary, zone) = Primary::serving(policy(&[&own], &["127.0.0.1/32"], true)).await;
    let server = secondary(
        &[primary.addr],
        policy(&[&client, &own], &[], true),
        Some(&own),
        &["127.0.0.1/32"],
    );
    let mut wire = with_opt(update(7));
    let mac = sign_request(&mut wire, &client).unwrap();
    let reply = verify(&send(&server, &wire).await, &client, &mac);
    assert_eq!((rcode(&reply), reply[1]), (Rcode::NoError, 7));
    assert!(has_dyn(&zone));
    let seen = primary.seen().await;
    let forwarded = extract_tsig(&seen[0]).unwrap().unwrap();
    assert_eq!(forwarded.record.key_name, own.name);
    assert_eq!(forwarded.unsigned_message[2..], update(7)[2..]);

    // Without a valid signature nothing goes on.
    let mut forged = update(8);
    sign_request(&mut forged, &key("client.key.", 9)).unwrap();
    assert_eq!(rcode(&send(&server, &forged).await), Rcode::NotAuth);
    assert_eq!(rcode(&send(&server, &update(9)).await), Rcode::Refused);
    assert_eq!(primary.seen().await.len(), 1);
}

#[tokio::test]
async fn rfc8945_update_with_a_key_for_the_primary_is_forwarded_unchanged() {
    let (client, own) = (key("client.key.", 1), key("own.key.", 2));
    let (primary, zone) = Primary::serving(policy(&[&client], &["127.0.0.1/32"], true)).await;
    // The secondary does not know the key; or knows it and has none of its own.
    for (keys, own_key) in [(vec![&own], Some(&own)), (vec![&client], None)] {
        let server = secondary(
            &[primary.addr],
            policy(&keys, &[], true),
            own_key,
            &["127.0.0.1/32"],
        );
        let mut wire = with_opt(update(7));
        let mac = sign_request(&mut wire, &client).unwrap();
        let reply = send(&server, &wire).await;
        assert_eq!(reply[..2], [0, 7]);
        assert_eq!(rcode(&verify(&reply, &client, &mac)), Rcode::NoError);
        assert_eq!(primary.seen().await.pop().unwrap()[2..], wire[2..]);
    }
    assert!(has_dyn(&zone));
}

#[tokio::test]
async fn rfc2931_update_with_sig0_keeps_its_id() {
    let primary = Primary::start(Behaviour::Rcode(Rcode::Refused)).await;
    let server = secondary(
        &[primary.addr],
        policy(&[], &[], false),
        None,
        &["127.0.0.1/32"],
    );
    let mut wire = with_opt(update(0x4242));
    // SIG(0): root owner, TYPE 24, CLASS ANY, TTL 0; the RDATA is not checked here.
    let rdata = [&[0u8; 18][..], &[0], &[7; 64]].concat();
    wire.extend_from_slice(&[0, 0, 24, 0, 255, 0, 0, 0, 0, 0, rdata.len() as u8]);
    wire.extend_from_slice(&rdata);
    wire[11] += 1;
    let reply = send(&server, &wire).await;
    assert_eq!(rcode(&reply), Rcode::Refused);
    assert_eq!(primary.seen().await, [wire]);
}

#[tokio::test]
async fn rfc2136_next_primary_is_asked_when_one_does_not_decide() {
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let silent = Primary::start(Behaviour::Silent).await;
    let broken = Primary::start(Behaviour::Rcode(Rcode::ServFail)).await;
    let other_id = Primary::start(Behaviour::OtherId).await;
    let (good, zone) = Primary::serving(policy(&[], &["127.0.0.1/32"], false)).await;
    let forward = |primaries: Vec<SocketAddr>| {
        secondary(&primaries, policy(&[], &[], false), None, &["127.0.0.1/32"])
    };
    let server = forward(vec![
        closed,
        silent.addr,
        broken.addr,
        other_id.addr,
        good.addr,
    ]);
    assert_eq!(rcode(&send(&server, &update(1)).await), Rcode::NoError);
    assert!(has_dyn(&zone));

    // A decision of the first one is final.
    let refusing = Primary::start(Behaviour::Rcode(Rcode::Refused)).await;
    let server = forward(vec![refusing.addr, good.addr]);
    assert_eq!(rcode(&send(&server, &update(2)).await), Rcode::Refused);
    assert_eq!(good.seen().await.len(), 1);

    // Nobody decides: the last answer, or SERVFAIL in time.
    let old = Primary::start(Behaviour::Rcode(Rcode::NotImp)).await;
    let server = forward(vec![old.addr, closed]);
    assert_eq!(rcode(&send(&server, &update(3)).await), Rcode::NotImp);
    let started = Instant::now();
    let server = forward(vec![silent.addr, silent.addr]);
    assert_eq!(rcode(&send(&server, &update(4)).await), Rcode::ServFail);
    assert!(started.elapsed() < Duration::from_millis(2500));
}

#[tokio::test]
async fn updates_are_forwarded_only_for_the_networks_of_the_zone() {
    let primary = Primary::start(Behaviour::Rcode(Rcode::NoError)).await;
    // `allow_update` is for zones of this server and does not open forwarding.
    for (allowed, zone_in_update) in [
        (&[][..], ZONE),
        (&["192.0.2.0/24"][..], ZONE),
        (&["127.0.0.1/32"][..], "sub.fwd.test."),
    ] {
        let server = secondary(
            &[primary.addr],
            policy(&[], &["127.0.0.1/32"], false),
            None,
            allowed,
        );
        let wire = test_support::add_a_update(1, zone_in_update, "a.sub.fwd.test.", [192, 0, 2, 1]);
        assert_eq!(rcode(&send(&server, &wire).await), Rcode::NotAuth);
    }
    assert!(primary.seen().await.is_empty());
}
