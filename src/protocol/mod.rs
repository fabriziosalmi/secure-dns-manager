pub mod character_string;
pub mod cookie;
pub mod edns;
pub mod header;
pub mod idna_profile;
pub mod message;
pub mod name;
pub mod opcode;
pub mod presentation;
pub mod rcode;
pub mod rdata;
pub mod record;
pub mod tsig;

pub use opcode::Opcode;
pub use rcode::Rcode;

/// Minimal-response authority policy: keep authority only when the client
/// needs SOA for negative caching (RFC 2308). Positive stub-resolver answers
/// omit authority and additional sections to preserve UDP budget and avoid
/// truncation.
#[inline]
pub fn minimal_keep_authority(is_negative: bool) -> bool {
    is_negative
}
