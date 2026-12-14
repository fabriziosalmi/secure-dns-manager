//! Startup check that each configured forwarder delivers DNSSEC data.
//!
//! A validating resolver in forwarder mode fetches its whole chain of trust
//! (root DNSKEY, DS, child DNSKEY, RRSIGs) through the forwarder. A forwarder
//! that strips RRSIGs or refuses DNSKEY/DS queries makes every answer Bogus,
//! so every recursive query fails with SERVFAIL (RFC 4035 sections 5 and 5.5).
//! That outcome is correct, but on its own it looks like an outage. This probe
//! asks each forwarder once for the root DNSKEY RRset with DO and CD set and
//! turns a forwarder that cannot carry DNSSEC into a logged error and a
//! persistent health warning that names the configuration to change. In
//! iterative mode the same probe goes to two root servers, which detects a
//! network path that answers port-53 queries in their place.

use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::RecordType;
use std::net::SocketAddr;
use std::time::Duration;

/// Upper bound for one forwarder probe, so an unreachable forwarder delays
/// startup by at most this much (forwarders are probed concurrently).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// What a forwarder returned for `. DNSKEY` with DO and CD set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwarderDnssecSupport {
    /// The root DNSKEY RRset arrived with at least one RRSIG covering it.
    Delivered,
    /// NOERROR, but no root DNSKEY RRset or no RRSIG covering it.
    MissingSignatures,
    /// The forwarder answered with an error RCODE.
    ErrorRcode(u16),
    /// No usable response within the probe timeout.
    Unreachable,
}

/// Classify a forwarder's response to the root DNSKEY probe. Only presence
/// is checked here; the resolver still authenticates the data before use.
pub fn classify_root_dnskey_response(response: &Message) -> ForwarderDnssecSupport {
    let rcode = response.rcode_value();
    if rcode != 0 {
        return ForwarderDnssecSupport::ErrorRcode(rcode);
    }
    let root = DnsName::root();
    let has_keys = response
        .answers
        .iter()
        .any(|record| record.name == root && record.rtype == RecordType::DNSKEY);
    let has_key_signature = response.answers.iter().any(|record| {
        record.name == root
            && record.rtype == RecordType::RRSIG
            && matches!(&record.rdata, RData::Raw { data, .. }
                if data.len() >= 2
                    && u16::from_be_bytes([data[0], data[1]]) == u16::from(RecordType::DNSKEY))
    });
    if has_keys && has_key_signature {
        ForwarderDnssecSupport::Delivered
    } else {
        ForwarderDnssecSupport::MissingSignatures
    }
}

/// Ask one forwarder for the root DNSKEY RRset with DO and CD set.
pub async fn probe_forwarder(server: SocketAddr, timeout: Duration) -> ForwarderDnssecSupport {
    match super::forwarder::forward(
        &DnsName::root(),
        RecordType::DNSKEY,
        std::slice::from_ref(&server),
        timeout,
        true,
        true,
    )
    .await
    {
        Ok(response) => classify_root_dnskey_response(&response),
        Err(error) => {
            tracing::debug!(%server, error = %error, "DNSSEC forwarder probe got no response");
            ForwarderDnssecSupport::Unreachable
        }
    }
}

/// The persistent health warning for a forwarder that cannot carry the
/// chain of trust, or `None` when the probe gives no evidence of that.
/// An unreachable forwarder is not reported: that may be transient, and it
/// is not evidence about DNSSEC support.
pub fn health_warning(server: SocketAddr, support: &ForwarderDnssecSupport) -> Option<String> {
    let observed = match support {
        ForwarderDnssecSupport::Delivered | ForwarderDnssecSupport::Unreachable => return None,
        ForwarderDnssecSupport::MissingSignatures => {
            "returned the root DNSKEY RRset without its RRSIG records".to_string()
        }
        ForwarderDnssecSupport::ErrorRcode(rcode) => {
            format!("answered the root DNSKEY query with RCODE {rcode}")
        }
    };
    Some(format!(
        "DNSSEC validation is enabled but forwarder {server} {observed}, so every recursive \
         answer through it fails validation with SERVFAIL. Use iterative resolution \
         (forwarders = []), a forwarder that returns DNSSEC records, or set dnssec = false."
    ))
}

/// Probe servers concurrently; results come back in input order.
async fn probe_all(
    servers: &[SocketAddr],
    timeout: Duration,
) -> Vec<(SocketAddr, ForwarderDnssecSupport)> {
    let mut probes = tokio::task::JoinSet::new();
    for (index, server) in servers.iter().copied().enumerate() {
        probes.spawn(async move { (index, server, probe_forwarder(server, timeout).await) });
    }
    let mut results = Vec::with_capacity(servers.len());
    while let Some(joined) = probes.join_next().await {
        if let Ok(result) = joined {
            results.push(result);
        }
    }
    results.sort_by_key(|(index, _, _)| *index);
    results
        .into_iter()
        .map(|(_, server, support)| (server, support))
        .collect()
}

/// Iterative mode fetches the root DNSKEY RRset from the root servers
/// themselves. Probe the given root hints and return a warning only when
/// none delivered it signed and at least one answered without it, which
/// happens when something on the network path answers port-53 queries in
/// place of the root servers. Silence (no response) is not reported.
pub async fn root_server_health_warning(roots: &[SocketAddr], timeout: Duration) -> Option<String> {
    let results = probe_all(roots, timeout).await;
    if results
        .iter()
        .any(|(_, support)| *support == ForwarderDnssecSupport::Delivered)
    {
        tracing::info!("Root servers return DNSSEC records");
        return None;
    }
    let observed: Vec<String> = results
        .iter()
        .filter_map(|(server, support)| match support {
            ForwarderDnssecSupport::MissingSignatures => {
                Some(format!("{server} returned no signed root DNSKEY RRset"))
            }
            ForwarderDnssecSupport::ErrorRcode(rcode) => {
                Some(format!("{server} answered with RCODE {rcode}"))
            }
            ForwarderDnssecSupport::Delivered | ForwarderDnssecSupport::Unreachable => None,
        })
        .collect();
    if observed.is_empty() {
        tracing::warn!(
            "Could not check whether the root servers return DNSSEC records: no response to the root DNSKEY probe"
        );
        return None;
    }
    let warning = format!(
        "DNSSEC validation is enabled with iterative resolution, but the root DNSKEY probe \
         did not reach a root server that returns DNSSEC records ({}), so recursive answers \
         fail validation with SERVFAIL. Check whether the network path intercepts DNS on \
         port 53, or configure a forwarder that returns DNSSEC records.",
        observed.join("; ")
    );
    tracing::error!("{warning}");
    Some(warning)
}

/// Probe every forwarder concurrently and return one warning per forwarder
/// that cannot carry DNSSEC data. Each outcome is logged.
pub async fn forwarder_health_warnings(
    forwarders: &[SocketAddr],
    timeout: Duration,
) -> Vec<String> {
    let results = probe_all(forwarders, timeout).await;
    let mut warnings = Vec::new();
    for (server, support) in results {
        match health_warning(server, &support) {
            Some(warning) => {
                tracing::error!(%server, ?support, "{warning}");
                warnings.push(warning);
            }
            None if support == ForwarderDnssecSupport::Unreachable => {
                tracing::warn!(
                    %server,
                    "Could not check whether the forwarder returns DNSSEC records: no response to the root DNSKEY probe"
                );
            }
            None => tracing::info!(%server, "Forwarder returns DNSSEC records"),
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::{Question, RecordClass, ResourceRecord};
    use tokio::net::UdpSocket;

    #[derive(Clone, Copy)]
    enum Upstream {
        Signed,
        Stripping,
        Refusing,
        /// SERVFAIL, as the port-53 interceptor measured on 2026-11-06
        /// answered in place of a.root-servers.net.
        Failing,
    }

    fn raw(name: &DnsName, rtype: RecordType, data: Vec<u8>) -> ResourceRecord {
        ResourceRecord {
            name: name.clone(),
            rtype,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::Raw {
                type_code: u16::from(rtype),
                data,
            },
        }
    }

    /// One fake forwarder that answers a single root DNSKEY query in the
    /// given shape. The RRSIG only needs its type-covered field to be read.
    async fn fake_forwarder(shape: Upstream) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            assert!(query.header.cd, "the probe sets CD");
            assert!(query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok));
            let question = query.questions[0].clone();
            assert_eq!(question.name, DnsName::root());
            assert_eq!(question.qtype, RecordType::DNSKEY);
            let root = DnsName::root();
            let key = raw(&root, RecordType::DNSKEY, vec![1, 1, 3, 13, 9, 9, 9, 9]);
            let mut signature = u16::from(RecordType::DNSKEY).to_be_bytes().to_vec();
            signature.extend_from_slice(&[13, 0, 0, 0, 14, 16]);
            let signature = raw(&root, RecordType::RRSIG, signature);
            let (rcode, answers) = match shape {
                Upstream::Signed => (Rcode::NoError, vec![key, signature]),
                Upstream::Stripping => (Rcode::NoError, vec![key]),
                Upstream::Refusing => (Rcode::Refused, vec![]),
                Upstream::Failing => (Rcode::ServFail, vec![]),
            };
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: question.name,
                    qtype: question.qtype,
                    qclass: question.qclass,
                }],
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        });
        (address, task)
    }

    #[tokio::test]
    async fn a_forwarder_that_strips_rrsigs_produces_a_health_warning() {
        let (stripping, stripping_task) = fake_forwarder(Upstream::Stripping).await;
        let (signed, signed_task) = fake_forwarder(Upstream::Signed).await;
        let (refusing, refusing_task) = fake_forwarder(Upstream::Refusing).await;

        assert_eq!(
            probe_forwarder(signed, PROBE_TIMEOUT).await,
            ForwarderDnssecSupport::Delivered
        );
        signed_task.await.unwrap();

        let warnings = forwarder_health_warnings(&[stripping, refusing], PROBE_TIMEOUT).await;
        stripping_task.await.unwrap();
        refusing_task.await.unwrap();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains(&stripping.to_string()), "{warnings:?}");
        assert!(
            warnings[0].contains("without its RRSIG records"),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("SERVFAIL"), "{warnings:?}");
        assert!(warnings[0].contains("forwarders = []"), "{warnings:?}");
        assert!(warnings[1].contains(&refusing.to_string()), "{warnings:?}");
        assert!(warnings[1].contains("RCODE 5"), "{warnings:?}");
    }

    #[tokio::test]
    async fn a_forwarder_that_delivers_dnssec_or_cannot_be_reached_produces_no_warning() {
        let (signed, signed_task) = fake_forwarder(Upstream::Signed).await;
        // Nothing listens here: bind, read the port, drop the socket.
        let silent = {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.local_addr().unwrap()
        };
        let warnings =
            forwarder_health_warnings(&[signed, silent], Duration::from_millis(300)).await;
        signed_task.await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[tokio::test]
    async fn root_probe_warns_when_no_answering_root_server_returns_dnssec() {
        let (failing, failing_task) = fake_forwarder(Upstream::Failing).await;
        let (stripping, stripping_task) = fake_forwarder(Upstream::Stripping).await;
        let warning = root_server_health_warning(&[failing, stripping], PROBE_TIMEOUT)
            .await
            .expect("an intercepted root path is reported");
        failing_task.await.unwrap();
        stripping_task.await.unwrap();
        assert!(
            warning.contains(&format!("{failing} answered with RCODE 2")),
            "{warning}"
        );
        assert!(
            warning.contains(&format!("{stripping} returned no signed root DNSKEY RRset")),
            "{warning}"
        );
        assert!(warning.contains("port 53"), "{warning}");
    }

    #[tokio::test]
    async fn root_probe_is_silent_when_one_root_server_returns_dnssec() {
        let (failing, failing_task) = fake_forwarder(Upstream::Failing).await;
        let (signed, signed_task) = fake_forwarder(Upstream::Signed).await;
        assert_eq!(
            root_server_health_warning(&[failing, signed], PROBE_TIMEOUT).await,
            None
        );
        failing_task.await.unwrap();
        signed_task.await.unwrap();
    }

    #[test]
    fn classification_requires_an_rrsig_that_covers_the_root_dnskey_rrset() {
        let root = DnsName::root();
        let mut response = Message::decode(&[0; 12]).unwrap();
        response.header.qr = true;
        response
            .answers
            .push(raw(&root, RecordType::DNSKEY, vec![1, 1, 3, 13, 9]));
        assert_eq!(
            classify_root_dnskey_response(&response),
            ForwarderDnssecSupport::MissingSignatures
        );
        // An RRSIG over another type does not authenticate the key set.
        let mut soa_signature = u16::from(RecordType::SOA).to_be_bytes().to_vec();
        soa_signature.extend_from_slice(&[13, 0]);
        response
            .answers
            .push(raw(&root, RecordType::RRSIG, soa_signature));
        assert_eq!(
            classify_root_dnskey_response(&response),
            ForwarderDnssecSupport::MissingSignatures
        );
        let mut key_signature = u16::from(RecordType::DNSKEY).to_be_bytes().to_vec();
        key_signature.extend_from_slice(&[13, 0]);
        response
            .answers
            .push(raw(&root, RecordType::RRSIG, key_signature));
        assert_eq!(
            classify_root_dnskey_response(&response),
            ForwarderDnssecSupport::Delivered
        );
        response.header.rcode = Rcode::ServFail;
        assert_eq!(
            classify_root_dnskey_response(&response),
            ForwarderDnssecSupport::ErrorRcode(2)
        );
    }
}
