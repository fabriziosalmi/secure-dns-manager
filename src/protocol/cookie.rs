//! Interoperable DNS Cookies (RFC 7873 + RFC 9018).
//!
//! Server cookies follow the RFC 9018 §4 layout:
//! ```text
//!   Version (1 B = 0x01) || Reserved (3 B = 0x000000) || Timestamp (4 B BE) || SipHash-2-4 (8 B)
//! ```
//! where the SipHash-2-4 authentication tag is computed over:
//! ```text
//!   Client Cookie (8 B) || Version (1 B) || Reserved (3 B) || Timestamp (4 B BE) || Client IP (4 or 16 B)
//! ```
//! keyed with a 128-bit server secret. Constant-time tag comparison prevents
//! timing side channels, and an optional previous secret enables zero-downtime
//! rollover across anycast clusters (RFC 9018 §5).

use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use subtle::ConstantTimeEq;

/// RFC 9018 §4.1 server cookie format version.
pub const SERVER_COOKIE_VERSION: u8 = 0x01;
/// RFC 7873 §4 fixed client cookie length.
pub const CLIENT_COOKIE_LEN: usize = 8;
/// RFC 9018 §4 fixed server cookie length.
pub const SERVER_COOKIE_LEN: usize = 16;
/// RFC 7873 §5.2.2 minimum valid combined (client + server) cookie length.
pub const MIN_COMBINED_COOKIE_LEN: usize = 16;
/// RFC 7873 §5.2.2 maximum valid combined (client + server) cookie length.
pub const MAX_COMBINED_COOKIE_LEN: usize = 40;
/// RFC 9018 §4.3 maximum allowed age of a server cookie in seconds (1 hour).
pub const COOKIE_MAX_AGE_SECS: i32 = 3600;
/// RFC 9018 §4.3 maximum allowed future clock skew in seconds (5 minutes).
pub const COOKIE_MAX_FUTURE_SECS: i32 = 300;
/// RFC 9018 §4.3 regeneration threshold in seconds (30 minutes).
pub const COOKIE_REFRESH_AGE_SECS: i32 = 1800;

/// Result of validating an incoming EDNS COOKIE option (RFC 7873 §5.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieValidation {
    /// Option length violates RFC 7873 §5.2.2 (not 8 and not 16..=40):
    /// server MUST respond with `FORMERR`.
    Malformed,
    /// Query carried only the 8-byte Client Cookie.
    ClientOnly { client_cookie: [u8; 8] },
    /// Query carried a Client Cookie plus an unverified, expired, or
    /// mismatched Server Cookie.
    InvalidServerCookie { client_cookie: [u8; 8] },
    /// Query carried a valid RFC 9018 Server Cookie matching the client IP
    /// and current/previous secret within the timestamp window.
    Valid {
        client_cookie: [u8; 8],
        server_cookie: [u8; 16],
        /// True when the cookie was verified with `previous_secret` or is
        /// older than `COOKIE_REFRESH_AGE_SECS` and should be refreshed.
        needs_refresh: bool,
    },
}

/// Stateless RFC 9018 DNS Cookie generator and verifier.
#[derive(Clone)]
pub struct CookieEngine {
    secret: [u8; 16],
    previous_secret: Option<[u8; 16]>,
}

impl fmt::Debug for CookieEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieEngine")
            .field("secret", &"[REDACTED]")
            .field(
                "previous_secret",
                &self.previous_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl CookieEngine {
    /// Create an engine with a fresh cryptographically random 128-bit secret.
    pub fn random() -> Self {
        let mut secret = [0u8; 16];
        getrandom::fill(&mut secret).expect("OS CSPRNG must supply DNS cookie secret");
        Self {
            secret,
            previous_secret: None,
        }
    }

    /// Create an engine with explicit secret material (for deterministic
    /// anycast clusters or test vectors).
    pub fn new(secret: [u8; 16], previous_secret: Option<[u8; 16]>) -> Self {
        Self {
            secret,
            previous_secret,
        }
    }

    /// Parse a 32-character hexadecimal 128-bit secret string.
    pub fn parse_hex_secret(hex: &str) -> Result<[u8; 16], String> {
        let trimmed = hex.trim();
        if trimmed.len() != 32 {
            return Err(format!(
                "cookie secret must be exactly 32 hex characters (16 bytes), got {}",
                trimmed.len()
            ));
        }
        let mut out = [0u8; 16];
        let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
        for (idx, chunk) in pairs.iter().enumerate() {
            let hi = hex_nibble(chunk[0])
                .ok_or_else(|| "cookie secret contains non-hexadecimal character".to_string())?;
            let lo = hex_nibble(chunk[1])
                .ok_or_else(|| "cookie secret contains non-hexadecimal character".to_string())?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(out)
    }

    /// Compute a 16-byte RFC 9018 Server Cookie using the current wall clock.
    pub fn generate(&self, client_cookie: [u8; 8], client_ip: IpAddr) -> [u8; 16] {
        self.generate_at(client_cookie, client_ip, current_unix_u32())
    }

    /// Compute a 16-byte RFC 9018 Server Cookie at an explicit Unix timestamp.
    pub fn generate_at(
        &self,
        client_cookie: [u8; 8],
        client_ip: IpAddr,
        timestamp: u32,
    ) -> [u8; 16] {
        build_server_cookie(&self.secret, client_cookie, client_ip, timestamp)
    }

    /// Validate a query's COOKIE option payload against the current wall clock.
    pub fn validate(&self, option_data: &[u8], client_ip: IpAddr) -> CookieValidation {
        self.validate_at(option_data, client_ip, current_unix_u32())
    }

    /// Validate a query's COOKIE option payload at an explicit Unix timestamp.
    pub fn validate_at(&self, option_data: &[u8], client_ip: IpAddr, now: u32) -> CookieValidation {
        let len = option_data.len();
        if len == CLIENT_COOKIE_LEN {
            let mut client_cookie = [0u8; 8];
            client_cookie.copy_from_slice(option_data);
            return CookieValidation::ClientOnly { client_cookie };
        }
        if !(MIN_COMBINED_COOKIE_LEN..=MAX_COMBINED_COOKIE_LEN).contains(&len) {
            return CookieValidation::Malformed;
        }

        let mut client_cookie = [0u8; 8];
        client_cookie.copy_from_slice(&option_data[..8]);

        // RFC 9018 v1 server cookies are strictly 16 bytes (total option = 24 bytes).
        if len != CLIENT_COOKIE_LEN + SERVER_COOKIE_LEN {
            return CookieValidation::InvalidServerCookie { client_cookie };
        }

        let mut server_cookie = [0u8; 16];
        server_cookie.copy_from_slice(&option_data[8..24]);

        if server_cookie[0] != SERVER_COOKIE_VERSION || server_cookie[1..4] != [0, 0, 0] {
            return CookieValidation::InvalidServerCookie { client_cookie };
        }

        let timestamp = u32::from_be_bytes([
            server_cookie[4],
            server_cookie[5],
            server_cookie[6],
            server_cookie[7],
        ]);
        // RFC 1982 modular 32-bit signed difference: positive = past, negative = future.
        let age = now.wrapping_sub(timestamp) as i32;
        if !(-COOKIE_MAX_FUTURE_SECS..=COOKIE_MAX_AGE_SECS).contains(&age) {
            return CookieValidation::InvalidServerCookie { client_cookie };
        }

        let expected_current =
            build_server_cookie(&self.secret, client_cookie, client_ip, timestamp);
        if bool::from(server_cookie[8..16].ct_eq(&expected_current[8..16])) {
            return CookieValidation::Valid {
                client_cookie,
                server_cookie,
                needs_refresh: age > COOKIE_REFRESH_AGE_SECS,
            };
        }

        if let Some(prev) = &self.previous_secret {
            let expected_prev = build_server_cookie(prev, client_cookie, client_ip, timestamp);
            if bool::from(server_cookie[8..16].ct_eq(&expected_prev[8..16])) {
                return CookieValidation::Valid {
                    client_cookie,
                    server_cookie,
                    needs_refresh: true,
                };
            }
        }

        CookieValidation::InvalidServerCookie { client_cookie }
    }

    /// Encode the 24-byte combined COOKIE option payload (`client || server`).
    pub fn encode_option_data(client_cookie: [u8; 8], server_cookie: [u8; 16]) -> Vec<u8> {
        let mut data = Vec::with_capacity(CLIENT_COOKIE_LEN + SERVER_COOKIE_LEN);
        data.extend_from_slice(&client_cookie);
        data.extend_from_slice(&server_cookie);
        data
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn current_unix_u32() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn build_server_cookie(
    secret: &[u8; 16],
    client_cookie: [u8; 8],
    client_ip: IpAddr,
    timestamp: u32,
) -> [u8; 16] {
    let ts_bytes = timestamp.to_be_bytes();
    let mut input = [0u8; 32]; // max 8 + 1 + 3 + 4 + 16 = 32 bytes
    input[0..8].copy_from_slice(&client_cookie);
    input[8] = SERVER_COOKIE_VERSION;
    input[9..12].copy_from_slice(&[0, 0, 0]);
    input[12..16].copy_from_slice(&ts_bytes);
    let input_len = match client_ip {
        IpAddr::V4(v4) => {
            input[16..20].copy_from_slice(&v4.octets());
            20
        }
        IpAddr::V6(v6) => {
            input[16..32].copy_from_slice(&v6.octets());
            32
        }
    };

    let tag = siphash24(secret, &input[..input_len]);
    let mut server_cookie = [0u8; 16];
    server_cookie[0] = SERVER_COOKIE_VERSION;
    server_cookie[1..4].copy_from_slice(&[0, 0, 0]);
    server_cookie[4..8].copy_from_slice(&ts_bytes);
    server_cookie[8..16].copy_from_slice(&tag);
    server_cookie
}

/// Pure SipHash-2-4 implementation (Aumasson & Bernstein, 2012; RFC 9018 §4.3).
/// Returns the 8-byte little-endian authentication tag.
pub fn siphash24(key: &[u8; 16], msg: &[u8]) -> [u8; 8] {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());

    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let (chunks, rem) = msg.as_chunks::<8>();
    for chunk in chunks {
        let m = u64::from_le_bytes(*chunk);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut last = ((msg.len() & 0xff) as u64) << 56;
    for (i, &b) in rem.iter().enumerate() {
        last |= (b as u64) << (i * 8);
    }

    v3 ^= last;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;

    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);

    (v0 ^ v1 ^ v2 ^ v3).to_le_bytes()
}

#[inline(always)]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn siphash24_matches_reference_test_vector() {
        // Aumasson & Bernstein official SipHash-2-4 test vector for 15-byte message:
        // key = 00 01 .. 0f, msg = 00 01 .. 0e -> hash u64 = 0xa129ca6149be45e5.
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let msg: [u8; 15] = std::array::from_fn(|i| i as u8);
        let tag = siphash24(&key, &msg);
        assert_eq!(u64::from_le_bytes(tag), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn rfc9018_appendix_a1_exact_test_vector() {
        // RFC 9018 Appendix A.1:
        // Client IPv4: 198.51.100.100
        // Timestamp:   1559731985 (0x5cf79f11)
        // Secret:      e5e973e5a6b2a43f48e7dc849e37bfcf
        // Client:      2464c4abcf10c957
        // Expected:    010000005cf79f111f8130c3eee29480
        let secret = CookieEngine::parse_hex_secret("e5e973e5a6b2a43f48e7dc849e37bfcf").unwrap();
        let engine = CookieEngine::new(secret, None);
        let client_cookie: [u8; 8] = from_hex("2464c4abcf10c957").try_into().unwrap();
        let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100));
        let server_cookie = engine.generate_at(client_cookie, client_ip, 1_559_731_985);
        assert_eq!(
            server_cookie.as_slice(),
            from_hex("010000005cf79f111f8130c3eee29480").as_slice()
        );

        let combined = CookieEngine::encode_option_data(client_cookie, server_cookie);
        assert_eq!(
            engine.validate_at(&combined, client_ip, 1_559_731_985),
            CookieValidation::Valid {
                client_cookie,
                server_cookie,
                needs_refresh: false,
            }
        );
    }

    #[test]
    fn cookie_validation_enforces_lengths_ip_binding_time_window_and_rollover() {
        let old_secret =
            CookieEngine::parse_hex_secret("00112233445566778899aabbccddeeff").unwrap();
        let new_secret =
            CookieEngine::parse_hex_secret("ffeeddccbbaa99887766554433221100").unwrap();
        let old_engine = CookieEngine::new(old_secret, None);
        let rolled_engine = CookieEngine::new(new_secret, Some(old_secret));
        let ip6 = IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap());
        let other_ip6 = IpAddr::V6("2001:db8::43".parse::<Ipv6Addr>().unwrap());
        let client = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let ts = 1_700_000_000u32;

        // RFC 7873 §5.2.2 length checks.
        for bad_len in [0usize, 1, 7, 9, 15, 41, 64] {
            assert_eq!(
                rolled_engine.validate_at(&vec![0xAA; bad_len], ip6, ts),
                CookieValidation::Malformed,
                "length {bad_len} must be Malformed (FORMERR)"
            );
        }
        assert_eq!(
            rolled_engine.validate_at(&client, ip6, ts),
            CookieValidation::ClientOnly {
                client_cookie: client
            }
        );
        // Non-16-byte server cookie (valid RFC 7873 framing, foreign format) -> InvalidServerCookie.
        assert_eq!(
            rolled_engine.validate_at(&[0x11; 16], ip6, ts),
            CookieValidation::InvalidServerCookie {
                client_cookie: [0x11; 8]
            }
        );

        // Generated by old secret -> accepted by rolled engine with needs_refresh = true.
        let old_cookie = old_engine.generate_at(client, ip6, ts);
        let combined = CookieEngine::encode_option_data(client, old_cookie);
        assert_eq!(
            rolled_engine.validate_at(&combined, ip6, ts + 10),
            CookieValidation::Valid {
                client_cookie: client,
                server_cookie: old_cookie,
                needs_refresh: true,
            }
        );
        // Different client IP -> rejected.
        assert_eq!(
            rolled_engine.validate_at(&combined, other_ip6, ts + 10),
            CookieValidation::InvalidServerCookie {
                client_cookie: client
            }
        );

        // Current secret timestamp window: +300s future ok, +301s rejected; -3600s ok, -3601s rejected.
        let cur_cookie = rolled_engine.generate_at(client, ip6, ts);
        let cur_combined = CookieEngine::encode_option_data(client, cur_cookie);
        assert!(matches!(
            rolled_engine.validate_at(&cur_combined, ip6, ts - 300),
            CookieValidation::Valid {
                needs_refresh: false,
                ..
            }
        ));
        assert_eq!(
            rolled_engine.validate_at(&cur_combined, ip6, ts - 301),
            CookieValidation::InvalidServerCookie {
                client_cookie: client
            }
        );
        assert!(matches!(
            rolled_engine.validate_at(&cur_combined, ip6, ts + 1800),
            CookieValidation::Valid {
                needs_refresh: false,
                ..
            }
        ));
        assert!(matches!(
            rolled_engine.validate_at(&cur_combined, ip6, ts + 1801),
            CookieValidation::Valid {
                needs_refresh: true,
                ..
            }
        ));
        assert!(matches!(
            rolled_engine.validate_at(&cur_combined, ip6, ts + 3600),
            CookieValidation::Valid {
                needs_refresh: true,
                ..
            }
        ));
        assert_eq!(
            rolled_engine.validate_at(&cur_combined, ip6, ts + 3601),
            CookieValidation::InvalidServerCookie {
                client_cookie: client
            }
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let secret = CookieEngine::parse_hex_secret("e5e973e5a6b2a43f48e7dc849e37bfcf").unwrap();
        let engine = CookieEngine::new(secret, Some(secret));
        let dbg = format!("{engine:?}");
        assert!(!dbg.contains("e5e9"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
