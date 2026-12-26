//! Second upstream query for a response that did not validate.
//!
//! RFC 4035 §5.4: when a response lacks part of the NSEC RRsets it needs, "a
//! security-aware resolver MUST resend the query in order to attempt to obtain
//! the full collection", and it "MUST bound the work it puts into answering
//! any particular query". The resolver sends a query again once. The second
//! query goes first to servers that did not answer the question the first
//! time, and plain DNS goes over TCP, so that neither one bad server nor a
//! lost part of a UDP response decides the result.

use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use parking_lot::Mutex;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

/// A server, and the question that it answered.
type Answered = (SocketAddr, DnsName, RecordType);

tokio::task_local! {
    /// Who answered the first query, and the queries of its validation.
    static ANSWERED: Arc<Mutex<Vec<Answered>>>;
    /// Set during the second query: who answered each question before.
    static ASK_LAST: Arc<Vec<Answered>>;
}

/// The answers received while `observe` ran.
#[derive(Default)]
pub(super) struct FirstAttempt(Arc<Mutex<Vec<Answered>>>);

impl FirstAttempt {
    pub(super) async fn observe<F: Future>(&self, future: F) -> F::Output {
        ANSWERED.scope(self.0.clone(), future).await
    }

    /// Run the second query and its validation.
    pub(super) async fn resend<F: Future>(self, future: F) -> F::Output {
        let answered = std::mem::take(&mut *self.0.lock());
        ASK_LAST.scope(Arc::new(answered), future).await
    }
}

/// The number of answers is bounded by the outbound query budget.
pub(super) fn record_answer(server: SocketAddr, name: &DnsName, rtype: RecordType) {
    let _ = ANSWERED.try_with(|answered| answered.lock().push((server, name.clone(), rtype)));
}

/// Whether this is a second query, which plain DNS sends over TCP.
pub(super) fn prefers_tcp() -> bool {
    ASK_LAST.try_with(|_| ()).is_ok()
}

/// In a second query, move the servers that already answered this question to
/// the end. The order is otherwise kept.
pub(super) fn order_servers<T>(
    servers: &mut [T],
    name: &DnsName,
    rtype: RecordType,
    address: impl Fn(&T) -> SocketAddr,
) {
    let _ = ASK_LAST.try_with(|last| {
        servers.sort_by_key(|server| {
            let server = address(server);
            last.iter().any(|(answered, asked, asked_type)| {
                *answered == server && *asked_type == rtype && asked == name
            })
        });
    });
}

/// Keep the second-query state in a future that runs as a task of its own.
pub(super) fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let last = ASK_LAST.try_with(Arc::clone).ok();
    async move {
        match last {
            Some(last) => ASK_LAST.scope(last, future).await,
            None => future.await,
        }
    }
}
