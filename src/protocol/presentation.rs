//! Master-file presentation of typed RDATA, the inverse of the zone-file
//! parser for every type that has a typed [`RData`] variant. The management
//! API uses it to store RDATA given in RFC 3597 generic form (`\# len hex`)
//! for a known type in that type's own presentation form, and the RFC 9460
//! SVCB/HTTPS test vectors are checked through it in both directions.

use super::character_string::format_character_strings;
use super::rdata::{RData, SvcbData};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Presentation text of `rdata`, or `None` for opaque RDATA (types without a
/// typed variant) and for SVCB/HTTPS parameters that are not well formed.
pub fn format_rdata(rdata: &RData) -> Option<String> {
    Some(match rdata {
        RData::A(address) => address.to_string(),
        RData::AAAA(address) => address.to_string(),
        RData::NS(name) | RData::CNAME(name) | RData::PTR(name) => name.to_presentation(),
        RData::MX {
            preference,
            exchange,
        } => format!("{preference} {}", exchange.to_presentation()),
        RData::AFSDB { subtype, hostname } => {
            format!("{subtype} {}", hostname.to_presentation())
        }
        RData::RT {
            preference,
            intermediate_host,
        } => format!("{preference} {}", intermediate_host.to_presentation()),
        // RFC 1183 §3.1: decimal digits only, validated by every decoder.
        RData::X25(address) => String::from_utf8(address.clone()).ok()?,
        RData::ISDN {
            address,
            subaddress,
        } => {
            let mut strings = vec![address.clone()];
            strings.extend(subaddress.iter().cloned());
            format_character_strings(&strings)
        }
        RData::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            soa.mname.to_presentation(),
            soa.rname.to_presentation(),
            soa.serial,
            soa.refresh,
            soa.retry,
            soa.expire,
            soa.minimum
        ),
        RData::TXT(strings) => format_character_strings(strings),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority,
            srv.weight,
            srv.port,
            srv.target.to_presentation()
        ),
        RData::CAA(caa) => format!(
            "{} {} {}",
            caa.flags,
            caa.tag,
            format_character_strings(std::slice::from_ref(&caa.value))
        ),
        RData::HINFO { cpu, os } => format_character_strings(&[cpu.clone(), os.clone()]),
        RData::SVCB(svcb) | RData::HTTPS(svcb) => format_svcb(svcb)?,
        RData::Raw { .. } => return None,
    })
}

/// RFC 9460 §2.1 presentation: priority, target name, then each SvcParam in
/// wire (ascending key) order.
fn format_svcb(svcb: &SvcbData) -> Option<String> {
    let mut output = format!("{} {}", svcb.priority, svcb.target.to_presentation());
    let params = format_svc_params(&svcb.params)?;
    if !params.is_empty() {
        output.push(' ');
        output.push_str(&params);
    }
    Some(output)
}

/// Format SvcParams wire octets as space-separated `key=value` items.
/// Values are written unquoted: every octet that would need quoting or that
/// the char-string decoder (RFC 9460 Appendix A) would read differently is
/// escaped, and list items are escaped per Appendix A.1 first.
pub fn format_svc_params(params: &[u8]) -> Option<String> {
    let mut items = Vec::new();
    let mut offset = 0;
    while offset < params.len() {
        let header = params.get(offset..offset + 4)?;
        let key = u16::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        offset += 4;
        let value = params.get(offset..offset.checked_add(length)?)?;
        offset += length;
        let name = svc_param_key_name(key);
        let text = match key {
            0 => {
                if value.is_empty() || !value.len().is_multiple_of(2) {
                    return None;
                }
                value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| svc_param_key_name(u16::from_be_bytes([pair[0], pair[1]])))
                    .collect::<Vec<_>>()
                    .join(",")
            }
            1 | 10 => {
                let segments = length_prefixed(value)?;
                if key == 1 && segments.is_empty() {
                    return None;
                }
                escape_char_string(&join_value_list(&segments))
            }
            2 | 8 => {
                if !value.is_empty() {
                    return None;
                }
                String::new()
            }
            3 => {
                let port: [u8; 2] = value.try_into().ok()?;
                u16::from_be_bytes(port).to_string()
            }
            4 => {
                if value.is_empty() || !value.len().is_multiple_of(4) {
                    return None;
                }
                value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|octets| Ipv4Addr::from(*octets).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            }
            5 => BASE64.encode(value),
            6 => {
                if value.is_empty() || !value.len().is_multiple_of(16) {
                    return None;
                }
                value
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|octets| Ipv6Addr::from(*octets).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            }
            9 => {
                if value.is_empty() || !value.len().is_multiple_of(2) {
                    return None;
                }
                value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            }
            _ => escape_char_string(value),
        };
        items.push(if text.is_empty() {
            name
        } else {
            format!("{name}={text}")
        });
    }
    Some(items.join(" "))
}

fn svc_param_key_name(key: u16) -> String {
    match key {
        0 => "mandatory".into(),
        1 => "alpn".into(),
        2 => "no-default-alpn".into(),
        3 => "port".into(),
        4 => "ipv4hint".into(),
        5 => "ech".into(),
        6 => "ipv6hint".into(),
        7 => "dohpath".into(),
        8 => "ohttp".into(),
        9 => "tls-supported-groups".into(),
        10 => "docpath".into(),
        _ => format!("key{key}"),
    }
}

/// Split a sequence of one-octet-length-prefixed, non-empty items.
fn length_prefixed(value: &[u8]) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    let mut offset = 0;
    while offset < value.len() {
        let length = value[offset] as usize;
        offset += 1;
        if length == 0 {
            return None;
        }
        items.push(value.get(offset..offset + length)?);
        offset += length;
    }
    Some(items)
}

/// RFC 9460 Appendix A.1: join list items with commas, writing a comma or a
/// backslash inside an item as `\,` or `\\`.
fn join_value_list(items: &[&[u8]]) -> Vec<u8> {
    let mut joined = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            joined.push(b',');
        }
        for &octet in *item {
            if matches!(octet, b',' | b'\\') {
                joined.push(b'\\');
            }
            joined.push(octet);
        }
    }
    joined
}

/// Write octets so that char-string decoding (RFC 9460 Appendix A) of the
/// unquoted text gives them back: printable ASCII stays literal except the
/// characters the master-file reader treats specially.
fn escape_char_string(octets: &[u8]) -> String {
    let mut output = String::with_capacity(octets.len());
    for &octet in octets {
        match octet {
            b'\\' => output.push_str("\\\\"),
            b'"' | b';' | b'(' | b')' => output.push_str(&format!("\\{octet:03}")),
            0x21..=0x7e => output.push(char::from(octet)),
            _ => output.push_str(&format!("\\{octet:03}")),
        }
    }
    output
}
