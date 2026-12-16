//! Documented IDNA2008 / UTS #46 NonTransitional DNS name profile (`RR-010`, RFC 5890, RFC 5891).
//!
//! Profile contract:
//! - **Input form**: accepts ASCII labels, U-labels (Unicode), A-labels (`xn--...`),
//!   and raw non-IDNA DNS labels (such as `_dmarc`, `_443._tcp`, or wildcard `*`).
//! - **Storage and wire form**: always canonical lowercase ASCII A-labels with trailing dot
//!   (e.g. `xn--mnchen-3ya.example.`), compatible with RFC 1035 wire encoding, PostgreSQL
//!   bytewise ordering, and RFC 4034 DNSSEC canonical ordering.
//! - **U-label display**: [`display_unicode_dns_name`] converts valid A-labels back to NFC
//!   U-labels for human display while leaving raw non-IDNA labels (`_dmarc`, `*`) and invalid
//!   A-labels untouched.
//! - **Normalization**: UTS #46 NonTransitional (RFC 5891 compliant: `ß` -> `xn--zca`,
//!   not `ss`), NFC equivalence (`cafe\u{0301}` == `caf\u{00e9}` -> `xn--caf-dma`),
//!   STD3 ASCII rules on non-ASCII U-labels, BiDi and Joiner context checks, and strict
//!   A-label round-trip verification (`xn--...` must decode cleanly and re-encode identically).
//! - **Non-IDNA raw DNS labels**: pure-ASCII labels that are not `xn--` A-labels bypass
//!   IDNA hostname policy so service/underscore labels (`_sip._tcp`, `_dmarc`) and wildcards
//!   (`*`) are never rejected solely for failing application hostname rules.
//! - **Invalid labels**: malformed Punycode, BiDi violations, disallowed Unicode code points,
//!   embedded dot injection (fullwidth/ideographic dots splitting a label), empty labels,
//!   leading/trailing hyphens, and labels exceeding 63 octets after Punycode encoding are
//!   rejected explicitly.

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdnaError {
    #[error("domain name contains an empty label")]
    EmptyLabel,
    #[error("DNS label '{label}' exceeds 63 octets ({len})")]
    LabelTooLong { label: String, len: usize },
    #[error("DNS name exceeds 255 octets ({len})")]
    NameTooLong { len: usize },
    #[error("DNS label '{label}' cannot begin or end with a hyphen")]
    LeadingOrTrailingHyphen { label: String },
    #[error("invalid IDNA / DNS label '{label}': {reason}")]
    InvalidLabel { label: String, reason: &'static str },
}

/// Normalize a management-plane DNS name (zone or record owner) according to the
/// documented RFC 5890 / RFC 5891 IDNA profile, returning its canonical dotted
/// A-label ASCII form (or `"."` for root).
pub fn normalize_dns_name_idna(input: &str) -> Result<String, IdnaError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(".".to_string());
    }

    // Reject fullwidth / ideographic dot separators up front so a single raw label
    // cannot silently split into multiple DNS labels via Unicode normalization.
    if trimmed.contains('\u{3002}') || trimmed.contains('\u{FF0E}') || trimmed.contains('\u{FF61}')
    {
        return Err(IdnaError::InvalidLabel {
            label: trimmed.to_string(),
            reason: "non-ASCII dot separators are not allowed; use ASCII '.' between labels",
        });
    }

    let without_trailing_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_trailing_dot.is_empty() {
        return Err(IdnaError::EmptyLabel);
    }

    let uts46 = Uts46::new();
    let mut dotted = String::new();
    let mut wire_len: usize = 1; // terminating root octet

    for raw_label in without_trailing_dot.split('.') {
        if raw_label.is_empty() {
            return Err(IdnaError::EmptyLabel);
        }

        let canonical_label = normalize_single_label(&uts46, raw_label)?;
        if canonical_label.len() > 63 {
            return Err(IdnaError::LabelTooLong {
                label: canonical_label.clone(),
                len: canonical_label.len(),
            });
        }
        wire_len += 1 + canonical_label.len();
        if wire_len > 255 {
            return Err(IdnaError::NameTooLong { len: wire_len });
        }
        dotted.push_str(&canonical_label);
        dotted.push('.');
    }

    Ok(dotted)
}

fn normalize_single_label(uts46: &Uts46, raw_label: &str) -> Result<String, IdnaError> {
    if raw_label.is_ascii() {
        let lower = raw_label.to_ascii_lowercase();
        if lower.starts_with('-') || lower.ends_with('-') {
            return Err(IdnaError::LeadingOrTrailingHyphen {
                label: raw_label.to_string(),
            });
        }
        if lower.starts_with("xn--") {
            // Explicit A-label: validate strict RFC 5891 Punycode + BiDi + round-trip.
            let (unicode, unicode_err) = uts46.to_unicode(
                lower.as_bytes(),
                AsciiDenyList::STD3,
                Hyphens::CheckFirstLast,
            );
            if unicode_err.is_err() {
                return Err(IdnaError::InvalidLabel {
                    label: raw_label.to_string(),
                    reason: "malformed or invalid RFC 5891 A-label",
                });
            }
            // Reject degenerate ASCII-only xn-- labels (RFC 5891 §5.4: A-label must decode to non-ASCII U-label).
            if unicode.is_ascii() {
                return Err(IdnaError::InvalidLabel {
                    label: raw_label.to_string(),
                    reason: "A-label does not decode to a non-ASCII U-label",
                });
            }
            let reencoded = uts46
                .to_ascii(
                    unicode.as_bytes(),
                    AsciiDenyList::STD3,
                    Hyphens::CheckFirstLast,
                    DnsLength::Verify,
                )
                .map_err(|_| IdnaError::InvalidLabel {
                    label: raw_label.to_string(),
                    reason: "A-label failed RFC 5891 round-trip verification",
                })?;
            if reencoded.as_ref() != lower || reencoded.contains('.') {
                return Err(IdnaError::InvalidLabel {
                    label: raw_label.to_string(),
                    reason: "non-canonical RFC 5891 A-label",
                });
            }
            return Ok(lower);
        }

        // Pure ASCII non-IDNA label: do NOT apply application hostname policy so raw DNS
        // labels like `_dmarc`, `_443`, `_tcp`, and wildcard `*` remain valid (RR-010).
        if lower.len() > 63 {
            return Err(IdnaError::LabelTooLong {
                label: raw_label.to_string(),
                len: lower.len(),
            });
        }
        let valid_dns_ascii = lower == "*"
            || lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_dns_ascii {
            return Err(IdnaError::InvalidLabel {
                label: raw_label.to_string(),
                reason: "contains disallowed ASCII characters",
            });
        }
        return Ok(lower);
    }

    // Non-ASCII U-label: apply UTS #46 NonTransitional / IDNA2008 strict conversion.
    let ascii = uts46
        .to_ascii(
            raw_label.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::CheckFirstLast,
            DnsLength::Verify,
        )
        .map_err(|_| IdnaError::InvalidLabel {
            label: raw_label.to_string(),
            reason: "failed RFC 5891 / UTS #46 NonTransitional validation",
        })?;
    let ascii_str = ascii.as_ref();
    if ascii_str.is_empty() || ascii_str.contains('.') {
        return Err(IdnaError::InvalidLabel {
            label: raw_label.to_string(),
            reason: "U-label normalized to empty or multi-label output",
        });
    }
    if ascii_str.len() > 63 {
        return Err(IdnaError::LabelTooLong {
            label: ascii_str.to_string(),
            len: ascii_str.len(),
        });
    }
    Ok(ascii_str.to_ascii_lowercase())
}

/// Convert a canonical A-label DNS name into a human-friendly NFC U-label display string.
///
/// Raw non-IDNA labels (`_dmarc`, `*`, ASCII labels) and any non-decodable `xn--` labels
/// are preserved unchanged. Every valid A-label output round-trips back to the exact same
/// A-label via [`normalize_dns_name_idna`].
#[allow(dead_code)]
pub fn display_unicode_dns_name(a_label_name: &str) -> String {
    let trimmed = a_label_name.trim();
    if trimmed.is_empty() || trimmed == "." {
        return ".".to_string();
    }
    let trailing_dot = trimmed.ends_with('.');
    let body = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let uts46 = Uts46::new();
    let labels: Vec<String> = body
        .split('.')
        .map(|label| {
            if label.len() > 4 && label[..4].eq_ignore_ascii_case("xn--") {
                let (decoded, res) = uts46.to_unicode(
                    label.as_bytes(),
                    AsciiDenyList::STD3,
                    Hyphens::CheckFirstLast,
                );
                if res.is_ok() && !decoded.is_ascii() {
                    return decoded.into_owned();
                }
            }
            label.to_string()
        })
        .collect();
    let mut joined = labels.join(".");
    if trailing_dot {
        joined.push('.');
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rr010_u_label_normalization_a_label_storage_and_display_round_trip() {
        // Basic European & CJK U-labels -> canonical lowercase A-label with trailing dot.
        assert_eq!(
            normalize_dns_name_idna("München.Example.").unwrap(),
            "xn--mnchen-3ya.example."
        );
        assert_eq!(
            normalize_dns_name_idna("日本語.example").unwrap(),
            "xn--wgv71a119e.example."
        );
        // RFC 5891 NonTransitional: German ß stays ß (xn--fuball-cta), NOT "fussball".
        assert_eq!(
            normalize_dns_name_idna("fußball.example.").unwrap(),
            "xn--fuball-cta.example."
        );
        // NFC vs NFD equivalence: decomposed "cafe\u{0301}" equals precomposed "caf\u{00e9}".
        let nfc = normalize_dns_name_idna("caf\u{00e9}.example.").unwrap();
        let nfd = normalize_dns_name_idna("cafe\u{0301}.example.").unwrap();
        assert_eq!(nfc, "xn--caf-dma.example.");
        assert_eq!(nfd, nfc);

        // Display U-label round-trips losslessly back to exact A-label.
        for a_label in [
            "xn--mnchen-3ya.example.",
            "xn--wgv71a119e.example.",
            "xn--fuball-cta.example.",
            "xn--caf-dma.example.",
            "_dmarc.xn--mnchen-3ya.example.",
            "*.xn--mnchen-3ya.example.",
        ] {
            let displayed = display_unicode_dns_name(a_label);
            assert_eq!(
                normalize_dns_name_idna(&displayed).unwrap(),
                a_label,
                "display round-trip failed for {a_label} -> {displayed}"
            );
        }
        assert_eq!(
            display_unicode_dns_name("_dmarc.xn--mnchen-3ya.example."),
            "_dmarc.münchen.example."
        );
    }

    #[test]
    fn rr010_non_idna_raw_dns_labels_are_accepted_without_hostname_rejection() {
        for raw in [
            "_dmarc.example.",
            "_443._tcp.example.",
            "_acme-challenge.münchen.example.",
            "*.münchen.example.",
            "_sip._tls.café.example.",
            "a_b.example.",
        ] {
            let normalized = normalize_dns_name_idna(raw)
                .unwrap_or_else(|e| panic!("raw DNS name '{raw}' must be accepted: {e}"));
            assert!(
                normalized.is_ascii(),
                "stored form must be ASCII: {normalized}"
            );
            assert!(normalized.ends_with('.'));
        }
        assert_eq!(
            normalize_dns_name_idna("_443._tcp.münchen.example.").unwrap(),
            "_443._tcp.xn--mnchen-3ya.example."
        );
    }

    #[test]
    fn rr010_rejects_malformed_a_labels_bidi_violations_dot_injection_and_overlong_punycode() {
        // Malformed / degenerate Punycode A-labels.
        assert!(normalize_dns_name_idna("xn--.example.").is_err());
        assert!(normalize_dns_name_idna("xn--invalid---.example.").is_err());
        assert!(normalize_dns_name_idna("xn--abc.example.").is_err());

        // RFC 5893 BiDi violation: RTL label ending with LTR char.
        assert!(normalize_dns_name_idna("\u{05D0}a.example.").is_err());

        // Non-ASCII dot separator injection rejected explicitly.
        assert!(normalize_dns_name_idna("evil\u{3002}example.com.").is_err());
        assert!(normalize_dns_name_idna("evil\u{FF0E}example.com.").is_err());

        // Punycode expansion exceeding 63 octets must be rejected even if Unicode char count <= 63.
        let long_u_label = format!("{}.example.", "ü".repeat(60));
        assert!(matches!(
            normalize_dns_name_idna(&long_u_label),
            Err(IdnaError::InvalidLabel { .. } | IdnaError::LabelTooLong { .. })
        ));

        // Leading / trailing hyphens and empty labels rejected.
        assert!(normalize_dns_name_idna("-bad.example.").is_err());
        assert!(normalize_dns_name_idna("bad-.example.").is_err());
        assert!(normalize_dns_name_idna("a..example.").is_err());
    }
}
