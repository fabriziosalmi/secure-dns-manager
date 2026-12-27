//! DNAME redirection in the resolver (RFC 6672).

use crate::protocol::message::Message;
use crate::protocol::name::{DnsName, NameError};
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};

/// The longest chain of aliases that is walked in one response.
const MAX_ALIASES: usize = 16;

#[derive(Debug)]
pub(super) enum DnameTargetError {
    NameTooLong,
    Malformed,
}

/// The name that a DNAME record gives for a name below its owner, or `None`
/// if the record does not apply to `name`. The target is stored as
/// uncompressed type-39 wire data, so a complete, valid name is required.
pub(super) fn dname_target(
    name: &DnsName,
    record: &ResourceRecord,
) -> Result<Option<DnsName>, DnameTargetError> {
    if record.rtype != RecordType::DNAME
        || record.rclass != RecordClass::IN
        || name == &record.name
        || !name.is_subdomain_of(&record.name)
    {
        return Ok(None);
    }
    let RData::Raw {
        type_code: 39,
        data,
    } = &record.rdata
    else {
        return Err(DnameTargetError::Malformed);
    };
    let (target, consumed) = DnsName::decode(data, 0).map_err(|_| DnameTargetError::Malformed)?;
    if consumed != data.len() {
        return Err(DnameTargetError::Malformed);
    }
    match name
        .replace_suffix(&record.name, &target)
        .ok_or(DnameTargetError::Malformed)?
    {
        Ok(target) => Ok(Some(target)),
        Err(NameError::NameTooLong(_)) => Err(DnameTargetError::NameTooLong),
        Err(_) => Err(DnameTargetError::Malformed),
    }
}

/// One step of the alias chain in `answers`.
enum Step {
    /// A CNAME record; `synthesized_from` is the DNAME that gives the same
    /// target.
    Cname {
        index: usize,
        target: DnsName,
        synthesized_from: Option<usize>,
    },
    /// A DNAME record without the CNAME that should come with it.
    Dname { index: usize, target: DnsName },
    /// The substitution makes a name that is too long.
    Overflow,
}

fn next_step(answers: &[ResourceRecord], name: &DnsName) -> Option<Step> {
    let dname =
        answers
            .iter()
            .enumerate()
            .find_map(|(index, record)| match dname_target(name, record) {
                Ok(Some(target)) => Some(Ok((index, target))),
                Err(DnameTargetError::NameTooLong) => Some(Err(())),
                Ok(None) | Err(DnameTargetError::Malformed) => None,
            });
    let cname = answers.iter().enumerate().find_map(|(index, record)| {
        if record.name == *name
            && record.rtype == RecordType::CNAME
            && let RData::CNAME(target) = &record.rdata
        {
            Some((index, target.clone()))
        } else {
            None
        }
    });
    if let Some((index, target)) = cname {
        let synthesized_from = match dname {
            Some(Ok((dname, substituted))) if substituted == target => Some(dname),
            _ => None,
        };
        return Some(Step::Cname {
            index,
            target,
            synthesized_from,
        });
    }
    // Data at the name itself: the DNAME was not used for it.
    if answers.iter().any(|record| record.name == *name) {
        return None;
    }
    match dname? {
        Ok((index, target)) => Some(Step::Dname { index, target }),
        Err(()) => Some(Step::Overflow),
    }
}

/// Finish the DNAME redirections in the answer to a query for `qname`:
/// - a DNAME without its CNAME gets one (RFC 6672 §3.4: a recursive server
///   "MUST perform CNAME synthesis on behalf of clients");
/// - a synthesized CNAME has the TTL of its DNAME (§3.1). Some servers send
///   it with TTL 0, which would keep the whole answer out of the cache;
/// - a substitution that makes a name longer than 255 octets gives YXDOMAIN
///   (§2.2, §3.4.1 step 4.D).
pub(super) fn complete_dname_answer(response: &mut Message, qname: &DnsName) {
    if !response
        .answers
        .iter()
        .any(|record| record.rtype == RecordType::DNAME)
    {
        return;
    }
    let mut name = qname.clone();
    for _ in 0..MAX_ALIASES {
        match next_step(&response.answers, &name) {
            Some(Step::Cname {
                index,
                target,
                synthesized_from,
            }) => {
                if let Some(dname) = synthesized_from {
                    response.answers[index].ttl = response.answers[dname].ttl;
                }
                name = target;
            }
            Some(Step::Dname { index, target }) => {
                let dname = &response.answers[index];
                let cname = ResourceRecord {
                    name,
                    rtype: RecordType::CNAME,
                    rclass: dname.rclass,
                    ttl: dname.ttl,
                    rdata: RData::CNAME(target.clone()),
                };
                // After the DNAME and its signatures, before the data.
                let owner = dname.name.clone();
                let position = response
                    .answers
                    .iter()
                    .rposition(|record| record.name == owner)
                    .map_or(index + 1, |last| last + 1);
                response.answers.insert(position, cname);
                name = target;
            }
            Some(Step::Overflow) => {
                if response.header.rcode == Rcode::NoError {
                    response.header.rcode = Rcode::YxDomain;
                }
                break;
            }
            None => break,
        }
    }
    response.header.an_count = response.answers.len() as u16;
}

/// Whether the aliases that start at `qname` lead to a DNAME whose
/// substitution makes a name that is too long: the only meaning of YXDOMAIN
/// in the answer to a query.
pub(super) fn dname_overflows(answers: &[ResourceRecord], qname: &DnsName) -> bool {
    let mut name = qname.clone();
    for _ in 0..MAX_ALIASES {
        match next_step(answers, &name) {
            Some(Step::Cname { target, .. } | Step::Dname { target, .. }) => name = target,
            Some(Step::Overflow) => return true,
            None => return false,
        }
    }
    false
}

#[cfg(test)]
#[path = "dname_tests.rs"]
mod tests;
