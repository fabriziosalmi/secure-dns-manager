//! RFC 1035 `<character-string>` presentation syntax, shared by the zone-file
//! parser, the management API and the PostgreSQL loader so that the three
//! paths cannot drift apart.
//!
//! Grammar ([RFC 1035 §5.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-5.1)):
//! a character-string is either a contiguous run of characters without
//! interior whitespace, or a string enclosed in `"`. Strings are separated by
//! ASCII whitespace. `\X` stands for the character `X` and `\DDD` for the octet
//! with decimal value `DDD`; a backslash followed by a digit must be followed by
//! exactly three digits. Each string holds at most 255 octets after unescaping
//! ([RFC 1035 §3.3](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3)).
//!
//! Three readings exist:
//!
//! * [`parse_zone_file_strings`]: every token is a string, quoted or not, as in
//!   master files.
//! * [`parse_management_strings`]: the API contract. Every string is quoted,
//!   except that a single unquoted word without escapes is accepted, because a
//!   zone file and every earlier API version read it as the same one string.
//!   Unquoted text with several words is rejected: a zone file reads it as
//!   several strings, while the API before this parser stored it as one, so
//!   accepting it would silently pick one of two meanings.
//! * [`parse_stored_strings`]: rows already in PostgreSQL. Text the management
//!   grammar accepts is read with it. Any other stored text was written by the
//!   API before it validated TXT syntax, and the loader then served the trimmed
//!   text without its outer quotes as one string; that reading is kept so no
//!   stored row changes on the wire.
//!
//! [`format_character_strings`] writes the canonical form: every string quoted,
//! one space between strings, printable ASCII literal except `"` and `\`, which
//! are written `\"` and `\\`, and every other octet as `\DDD`.

/// Maximum length of one character-string in octets (RFC 1035 §3.3).
pub const MAX_CHARACTER_STRING_OCTETS: usize = 255;

/// One character-string as written in presentation text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationString {
    pub octets: Vec<u8>,
    pub quoted: bool,
}

/// Split presentation text into character-strings, decoding escapes.
///
/// Leading and trailing Unicode whitespace is ignored. Strings must be
/// separated by ASCII whitespace; a quote inside an unquoted string, an
/// unterminated quote or escape, a malformed decimal escape and a string longer
/// than 255 octets are errors. An empty input yields no strings.
pub fn parse_presentation_strings(text: &str) -> Result<Vec<PresentationString>, String> {
    parse_presentation_strings_up_to(text, MAX_CHARACTER_STRING_OCTETS)
}

/// [`parse_presentation_strings`] with a different per-string limit, for
/// fields that reuse the quoting rules without being RFC 1035
/// character-strings, such as the CAA value (RFC 8659 §4.1.1).
pub fn parse_presentation_strings_up_to(
    text: &str,
    max_octets: usize,
) -> Result<Vec<PresentationString>, String> {
    let mut strings = Vec::new();
    let mut chars = text.trim().chars().peekable();
    while let Some(&first) = chars.peek() {
        if first.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let quoted = first == '"';
        if quoted {
            chars.next();
        }
        let mut octets = Vec::new();
        let mut closed = !quoted;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => decode_escape(&mut chars, &mut octets)?,
                '"' if quoted => {
                    closed = true;
                    if chars.peek().is_some_and(|next| !next.is_ascii_whitespace()) {
                        return Err(
                            "character-strings must be separated by whitespace after a closing quote"
                                .into(),
                        );
                    }
                    break;
                }
                '"' => {
                    return Err(
                        "a quote may only start or end a character-string; write \\\" for a literal quote"
                            .into(),
                    );
                }
                ch if !quoted && ch.is_ascii_whitespace() => break,
                ch => {
                    let mut buffer = [0; 4];
                    octets.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                }
            }
        }
        if !closed {
            return Err("unterminated quoted character-string".into());
        }
        if octets.len() > max_octets {
            return Err(format!(
                "character-string {} is {} octets; the limit is {max_octets}",
                strings.len() + 1,
                octets.len()
            ));
        }
        strings.push(PresentationString { octets, quoted });
    }
    Ok(strings)
}

fn decode_escape(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    octets: &mut Vec<u8>,
) -> Result<(), String> {
    let Some(escaped) = chars.next() else {
        return Err("unterminated escape at the end of a character-string".into());
    };
    if let Some(first) = escaped.to_digit(10) {
        let mut value = first;
        for _ in 0..2 {
            let digit = chars
                .next()
                .and_then(|ch| ch.to_digit(10))
                .ok_or_else(|| "a decimal escape needs exactly three digits (\\DDD)".to_string())?;
            value = value * 10 + digit;
        }
        let octet = u8::try_from(value)
            .map_err(|_| "a decimal escape must be between \\000 and \\255".to_string())?;
        octets.push(octet);
    } else {
        let mut buffer = [0; 4];
        octets.extend_from_slice(escaped.encode_utf8(&mut buffer).as_bytes());
    }
    Ok(())
}

/// Read master-file text: every token is one character-string.
pub fn parse_zone_file_strings(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let strings = parse_presentation_strings(text)?;
    if strings.is_empty() {
        return Err("at least one character-string is required".into());
    }
    Ok(strings.into_iter().map(|string| string.octets).collect())
}

/// Read text submitted to the management API.
pub fn parse_management_strings(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let strings = parse_presentation_strings(text)?;
    if strings.is_empty() {
        return Err(
            "at least one character-string is required; write \"\" for an empty one".into(),
        );
    }
    let single_plain_word = strings.len() == 1 && !text.contains('\\');
    if !single_plain_word && strings.iter().any(|string| !string.quoted) {
        return Err(
            "quote every character-string: \"v=spf1 mx -all\" is one string, \"part one\" \"part two\" are two"
                .into(),
        );
    }
    Ok(strings.into_iter().map(|string| string.octets).collect())
}

/// Read text stored in PostgreSQL (see the module documentation).
pub fn parse_stored_strings(text: &str) -> Result<Vec<Vec<u8>>, String> {
    if let Ok(strings) = parse_management_strings(text) {
        return Ok(strings);
    }
    let legacy = text.trim().trim_matches('"').as_bytes();
    if legacy.len() > MAX_CHARACTER_STRING_OCTETS {
        return Err(format!(
            "character-string is {} octets; the limit is {MAX_CHARACTER_STRING_OCTETS}",
            legacy.len()
        ));
    }
    Ok(vec![legacy.to_vec()])
}

/// Write character-strings in the canonical presentation form.
pub fn format_character_strings(strings: &[Vec<u8>]) -> String {
    let mut output = String::new();
    for (index, string) in strings.iter().enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.push('"');
        for &octet in string {
            match octet {
                b'"' => output.push_str("\\\""),
                b'\\' => output.push_str("\\\\"),
                0x20..=0x7e => output.push(char::from(octet)),
                _ => output.push_str(&format!("\\{octet:03}")),
            }
        }
        output.push('"');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vector {
        note: String,
        text: String,
        management: Option<Vec<String>>,
        canonical: Option<String>,
        stored: Option<Vec<String>>,
    }

    fn octets(hex: &[String]) -> Vec<Vec<u8>> {
        hex.iter()
            .map(|string| {
                (0..string.len())
                    .step_by(2)
                    .map(|index| u8::from_str_radix(&string[index..index + 2], 16).unwrap())
                    .collect()
            })
            .collect()
    }

    /// The vectors are shared with the UI validator (vitest), so both sides
    /// accept and reject exactly the same management input.
    const VECTORS: &str = include_str!("../../ui/src/lib/txt-presentation-vectors.json");

    #[test]
    fn shared_vectors_match_management_stored_and_canonical_readings() {
        let vectors: Vec<Vector> = serde_json::from_str(VECTORS).unwrap();
        assert!(
            vectors.len() >= 30,
            "the shared vector file must not be emptied"
        );
        for vector in vectors {
            let context = format!("{} ({:?})", vector.note, vector.text);
            let management = parse_management_strings(&vector.text).ok();
            assert_eq!(
                management,
                vector.management.as_deref().map(octets),
                "management: {context}"
            );
            assert_eq!(
                management.as_deref().map(format_character_strings),
                vector.canonical,
                "canonical: {context}"
            );
            assert_eq!(
                parse_stored_strings(&vector.text).ok(),
                vector.stored.as_deref().map(octets),
                "stored: {context}"
            );
            if let Some(canonical) = &vector.canonical {
                // The canonical text reads back to the same octets on every path.
                assert_eq!(parse_management_strings(canonical).ok(), management);
                assert_eq!(parse_zone_file_strings(canonical).ok(), management);
                assert_eq!(parse_stored_strings(canonical).ok(), management);
            }
        }
    }

    #[test]
    fn canonical_form_round_trips_every_octet_and_is_idempotent() {
        let every_octet: Vec<Vec<u8>> = (0..=255u8)
            .collect::<Vec<_>>()
            .chunks(200)
            .map(<[u8]>::to_vec)
            .collect();
        let canonical = format_character_strings(&every_octet);
        assert!(canonical.is_ascii());
        assert_eq!(parse_management_strings(&canonical).unwrap(), every_octet);
        assert_eq!(parse_zone_file_strings(&canonical).unwrap(), every_octet);
        assert_eq!(parse_stored_strings(&canonical).unwrap(), every_octet);
        assert_eq!(
            format_character_strings(&parse_management_strings(&canonical).unwrap()),
            canonical
        );
    }

    #[test]
    fn a_string_of_255_octets_is_accepted_and_256_is_rejected_on_every_path() {
        let fits = format!("\"{}\"", "a".repeat(255));
        let over = format!("\"{}\"", "a".repeat(256));
        assert_eq!(parse_management_strings(&fits).unwrap()[0].len(), 255);
        assert_eq!(parse_zone_file_strings(&fits).unwrap()[0].len(), 255);
        for parse in [
            parse_management_strings,
            parse_zone_file_strings,
            parse_stored_strings,
        ] {
            assert!(parse(&over).is_err(), "{over}");
        }
        // Escapes count after decoding: 255 escaped octets still fit.
        let escaped = format!("\"{}\"", "\\065".repeat(255));
        assert_eq!(
            parse_management_strings(&escaped).unwrap()[0],
            vec![b'A'; 255]
        );
        let escaped_over = format!("\"{}\"", "\\065".repeat(256));
        assert!(parse_management_strings(&escaped_over).is_err());
    }

    #[test]
    fn zone_file_reading_splits_unquoted_words_and_rejects_adjacent_strings() {
        assert_eq!(
            parse_zone_file_strings("v=spf1 mx -all").unwrap(),
            vec![b"v=spf1".to_vec(), b"mx".to_vec(), b"-all".to_vec()]
        );
        assert_eq!(
            parse_zone_file_strings("plain\\032word \"q\"").unwrap(),
            vec![b"plain word".to_vec(), b"q".to_vec()]
        );
        assert!(parse_zone_file_strings("\"a\"\"b\"").is_err());
        assert!(parse_zone_file_strings("a\"b").is_err());
        assert!(parse_zone_file_strings("").is_err());
    }
}
