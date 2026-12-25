/// DNS domain name with support for wire-format encoding/decoding
/// including label compression (RFC 1035 Section 4.1.4).
///
/// Names compare case-insensitively while retaining the received/presented
/// octets for case-preserving wire output.
#[derive(Debug, Clone)]
pub struct DnsName {
    /// Labels in order: ["www", "example", "com"] for "www.example.com."
    labels: Vec<String>,
    /// Original wire labels. Kept separately because DNS labels are arbitrary
    /// octets and cannot always be represented by UTF-8 strings.
    wire_labels: Vec<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum NameError {
    #[error("unexpected end of name data")]
    UnexpectedEnd,

    #[error("label too long: {0} bytes (max 63)")]
    LabelTooLong(usize),

    #[error("domain name contains an empty label")]
    EmptyLabel,

    #[error("invalid DNS presentation escape")]
    InvalidEscape,

    #[error("name too long: {0} bytes (max 255)")]
    NameTooLong(usize),

    #[error("compression pointer loop detected")]
    PointerLoop,

    #[error("compression pointer is forbidden in this domain-name field")]
    CompressionNotAllowed,

    #[error("invalid label type: 0x{0:02x}")]
    InvalidLabelType(u8),
}

/// Maximum pointer follows to prevent infinite loops
const MAX_POINTERS: usize = 16;

#[cfg(test)]
thread_local! {
    /// Loop iterations of `decode_inner` on this thread, so tests can assert
    /// that the work done for one name is bounded.
    static DECODE_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Highest byte offset a 14-bit DNS compression pointer can reach. Offsets
/// at or above this must be emitted uncompressed and must not be recorded
/// as compression targets.
pub const MAX_COMPRESSION_OFFSET: u16 = 0x3FFF;

/// Compression state threaded through a single message encode. Maps a
/// label suffix (lowercased unless letter case is preserved) to the byte
/// offset where that suffix begins in the output buffer. Start every message
/// encode with a new map — never reuse across messages.
#[derive(Default)]
pub struct CompressionMap {
    offsets: std::collections::HashMap<Vec<Vec<u8>>, u16, crate::fasthash::FxBuildHasher>,
    preserve_case: bool,
}

impl CompressionMap {
    /// A map that points a name only to an earlier one with the same letter
    /// case (RFC 5936 §3.4).
    pub fn preserving_case() -> Self {
        Self {
            preserve_case: true,
            ..Self::default()
        }
    }

    fn key(&self, labels: &[Vec<u8>]) -> Vec<Vec<u8>> {
        if self.preserve_case {
            labels.to_vec()
        } else {
            canonical_labels(labels)
        }
    }
}

impl PartialEq for DnsName {
    fn eq(&self, other: &Self) -> bool {
        self.labels == other.labels
    }
}

impl Eq for DnsName {}

impl std::hash::Hash for DnsName {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.labels, state);
    }
}

impl DnsName {
    /// Create a root name (empty label list, represents ".").
    pub fn root() -> Self {
        Self {
            labels: Vec::new(),
            wire_labels: Vec::new(),
        }
    }

    /// Create a name from a slice of labels with validation.
    pub fn from_labels(labels: &[String]) -> Result<Self, NameError> {
        let wire_labels: Vec<Vec<u8>> = labels
            .iter()
            .map(|label| parse_label_presentation(label))
            .collect::<Result<_, _>>()?;
        Self::from_wire_labels(wire_labels)
    }

    fn from_wire_labels(wire_labels: Vec<Vec<u8>>) -> Result<Self, NameError> {
        for label in &wire_labels {
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            if label.len() > 63 {
                return Err(NameError::LabelTooLong(label.len()));
            }
        }
        let wire_len: usize = wire_labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1;
        if wire_len > 255 {
            return Err(NameError::NameTooLong(wire_len));
        }
        let normalized = wire_labels
            .iter()
            .map(|label| {
                let mut canonical = label.clone();
                canonical.make_ascii_lowercase();
                format_label(&canonical)
            })
            .collect();
        Ok(Self {
            labels: normalized,
            wire_labels,
        })
    }

    /// Create a name from a dotted string (e.g., "www.example.com" or "www.example.com.").
    // Retain this inherent constructor for existing callers; the standard
    // `FromStr` trait is implemented below for idiomatic parsing.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self, NameError> {
        if s.is_empty() || s == "." {
            return Ok(Self::root());
        }
        let input = s.as_bytes();
        let mut labels = Vec::new();
        let mut label = Vec::new();
        let mut i = 0;
        while i < input.len() {
            match input[i] {
                b'.' => {
                    if label.is_empty() {
                        return Err(NameError::EmptyLabel);
                    }
                    labels.push(std::mem::take(&mut label));
                    i += 1;
                }
                b'\\' => {
                    let (byte, consumed) = parse_escape(input, i)?;
                    label.push(byte);
                    i += consumed;
                }
                byte => {
                    label.push(byte);
                    i += 1;
                }
            }
        }
        if !label.is_empty() {
            labels.push(label);
        }
        Self::from_wire_labels(labels)
    }

    /// Decode a domain name from DNS wire format, handling compression pointers.
    /// Returns the name and the number of bytes consumed from the current position.
    pub fn decode(buf: &[u8], offset: usize) -> Result<(Self, usize), NameError> {
        Self::decode_inner(buf, offset, true)
    }

    /// Decode a domain name field whose RR type forbids DNS name compression.
    pub fn decode_uncompressed(buf: &[u8], offset: usize) -> Result<(Self, usize), NameError> {
        Self::decode_inner(buf, offset, false)
    }

    fn decode_inner(
        buf: &[u8],
        offset: usize,
        allow_compression: bool,
    ) -> Result<(Self, usize), NameError> {
        let mut labels = Vec::new();
        let mut wire_labels = Vec::new();
        let mut pos = offset;
        let mut bytes_consumed = None; // Track where we first jumped
        let mut pointer_count = 0;
        // Start of the run of octets being read now: the name itself, then the
        // target of the last pointer followed. Every octet from here up to
        // `pos` has already been visited, so a pointer must land strictly
        // before it (RFC 1035 §4.1.4: a pointer refers to a prior occurrence).
        // Targets therefore strictly decrease and no offset is read twice.
        let mut segment_start = offset;
        // RFC 1035 §2.3.4: the name, root label included, is at most 255
        // octets. Counted as labels are read so a long chain stops early.
        let mut wire_len: usize = 1;

        loop {
            #[cfg(test)]
            DECODE_STEPS.with(|steps| steps.set(steps.get() + 1));

            if pos >= buf.len() {
                return Err(NameError::UnexpectedEnd);
            }

            let len_byte = buf[pos];

            // Root label (end of name)
            if len_byte == 0 {
                if bytes_consumed.is_none() {
                    bytes_consumed = Some(pos + 1 - offset);
                }
                break;
            }

            // Compression pointer: top 2 bits are 11
            if len_byte & 0xC0 == 0xC0 {
                if !allow_compression {
                    return Err(NameError::CompressionNotAllowed);
                }
                if pos + 1 >= buf.len() {
                    return Err(NameError::UnexpectedEnd);
                }
                let ptr = ((len_byte as usize & 0x3F) << 8) | buf[pos + 1] as usize;

                // Reject forward and self-referencing pointers and pointers
                // into octets this name has already visited (a loop).
                if ptr >= segment_start {
                    return Err(NameError::PointerLoop);
                }

                if bytes_consumed.is_none() {
                    bytes_consumed = Some(pos + 2 - offset);
                }

                pointer_count += 1;
                if pointer_count > MAX_POINTERS {
                    return Err(NameError::PointerLoop);
                }

                segment_start = ptr;
                pos = ptr;
                continue;
            }

            // Regular label: top 2 bits are 00
            if len_byte & 0xC0 != 0 {
                return Err(NameError::InvalidLabelType(len_byte));
            }

            let label_len = len_byte as usize;
            let label_start = pos + 1;
            let label_end = label_start + label_len;

            if label_end > buf.len() {
                return Err(NameError::UnexpectedEnd);
            }

            wire_len += 1 + label_len; // length byte + label data
            if wire_len > 255 {
                return Err(NameError::NameTooLong(wire_len));
            }

            // Keep wire octets distinct from their diagnostic presentation.
            let raw_label = buf[label_start..label_end].to_vec();
            let mut canonical_label = raw_label.clone();
            canonical_label.make_ascii_lowercase();
            labels.push(format_label(&canonical_label));
            wire_labels.push(raw_label);
            pos = label_end;
        }

        // `unwrap_or_else` so the fallback expression is only evaluated in
        // the no-pointer case — after following a pointer `pos` can be
        // less than `offset`, and eager evaluation of `pos + 1 - offset`
        // would panic with underflow even though the Some branch makes
        // the fallback logically unreachable.
        let consumed = bytes_consumed.unwrap_or_else(|| pos + 1 - offset);
        Ok((
            Self {
                labels,
                wire_labels,
            },
            consumed,
        ))
    }

    /// Encode this name in DNS wire format (without compression), preserving
    /// the label octets' case as required for ordinary DNS output.
    pub fn encode(&self, buf: &mut Vec<u8>) {
        for label in &self.wire_labels {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label);
        }
        buf.push(0); // Root label
    }

    /// Encode the canonical DNSSEC wire form, where ASCII letters in labels
    /// are lowercased (RFC 4034 §6.2).
    pub fn encode_canonical(&self, buf: &mut Vec<u8>) {
        for label in &self.wire_labels {
            buf.push(label.len() as u8);
            buf.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        buf.push(0);
    }

    /// Encode this name with RFC 1035 §4.1.4 label compression, consulting
    /// and updating `map`. Suffixes of this name that already appear in
    /// `map` become 2-byte back-pointers; every new prefix-suffix encoded
    /// below offset 0x4000 is recorded for later names to reuse.
    ///
    /// Rules enforced:
    /// - Root label is always emitted as a single 0 byte (never a pointer).
    /// - Pointers use offsets < 0x4000 (14-bit field).
    /// - Suffixes whose starting byte would be ≥ 0x4000 are not recorded,
    ///   so later names never form unreachable pointers.
    pub fn encode_compressed(&self, buf: &mut Vec<u8>, map: &mut CompressionMap) {
        if self.wire_labels.is_empty() {
            buf.push(0);
            return;
        }

        // Find the longest suffix (starting at some label index) that has
        // already been written to the buffer — we'll emit a pointer at
        // that boundary. Scan left-to-right so the first hit is the
        // longest (most labels = longest match).
        let mut match_idx = self.wire_labels.len();
        let mut match_offset: Option<u16> = None;
        for i in 0..self.wire_labels.len() {
            let suffix = map.key(&self.wire_labels[i..]);
            if let Some(&off) = map.offsets.get(&suffix) {
                match_idx = i;
                match_offset = Some(off);
                break;
            }
        }

        // Emit labels[0..match_idx] uncompressed. Each time we're about to
        // write a label at offset `here`, record the suffix rooted there
        // so a later name can compress against it (unless we're past the
        // 14-bit ceiling).
        for i in 0..match_idx {
            let here = buf.len();
            if here <= MAX_COMPRESSION_OFFSET as usize {
                let suffix = map.key(&self.wire_labels[i..]);
                map.offsets.insert(suffix, here as u16);
            }
            let label = &self.wire_labels[i];
            buf.push(label.len() as u8);
            buf.extend_from_slice(label);
        }

        match match_offset {
            Some(off) => {
                let ptr = 0xC000u16 | off;
                buf.extend_from_slice(&ptr.to_be_bytes());
            }
            None => buf.push(0),
        }
    }

    /// Wire-format length of this name (uncompressed).
    pub fn wire_len(&self) -> usize {
        self.wire_labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    /// Return the dotted string representation (e.g., "www.example.com.").
    pub fn to_dotted(&self) -> String {
        if self.labels.is_empty() {
            return ".".to_string();
        }
        let mut s = self.labels.join(".");
        s.push('.');
        s
    }

    /// Master-file presentation of this name, absolute, with the received
    /// letter case. Octets that the zone-file tokenizer or the name parser
    /// would read differently (`.`, `\`, quote, `;`, parentheses, `@`, `$`,
    /// whitespace and non-printable octets) are written as `\DDD`.
    pub fn to_presentation(&self) -> String {
        if self.wire_labels.is_empty() {
            return ".".to_string();
        }
        let mut output = String::new();
        for label in &self.wire_labels {
            for &octet in label {
                match octet {
                    b'.' | b'\\' | b'"' | b';' | b'(' | b')' | b'@' | b'$' => {
                        output.push_str(&format!("\\{octet:03}"))
                    }
                    0x21..=0x7e => output.push(char::from(octet)),
                    _ => output.push_str(&format!("\\{octet:03}")),
                }
            }
            output.push('.');
        }
        output
    }

    /// Check if this name is the root.
    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Get labels slice.
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Return the original DNS label octets for protocol algorithms that must
    /// compare or hash wire labels rather than their escaped presentation.
    /// Only the server binary's cache and DNSSEC modules call this; the
    /// library target compiles `protocol` without them.
    #[allow(dead_code)]
    pub(crate) fn wire_labels(&self) -> &[Vec<u8>] {
        &self.wire_labels
    }

    /// This name with the `parent` suffix replaced by `target` (the DNAME
    /// substitution of RFC 6672 §2.2). Both parts keep their letter case
    /// (RFC 4343 §4.1). `None` if the name is not below `parent`.
    #[allow(dead_code)]
    pub(crate) fn replace_suffix(
        &self,
        parent: &DnsName,
        target: &DnsName,
    ) -> Option<Result<Self, NameError>> {
        if self == parent || !self.is_subdomain_of(parent) {
            return None;
        }
        let prefix_len = self.wire_labels.len() - parent.wire_labels.len();
        let mut labels = self.wire_labels[..prefix_len].to_vec();
        labels.extend_from_slice(&target.wire_labels);
        Some(Self::from_wire_labels(labels))
    }

    /// Check if this name is a subdomain of (or equal to) the given parent name.
    /// e.g., "www.example.com" is a subdomain of "example.com".
    pub fn is_subdomain_of(&self, parent: &DnsName) -> bool {
        if parent.wire_labels.len() > self.wire_labels.len() {
            return false;
        }
        // `labels` stores the canonical, escaped representation.
        let offset = self.labels.len() - parent.labels.len();
        self.labels[offset..] == parent.labels[..]
    }
}

impl std::str::FromStr for DnsName {
    type Err = NameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        DnsName::from_str(s)
    }
}

fn canonical_labels(labels: &[Vec<u8>]) -> Vec<Vec<u8>> {
    labels
        .iter()
        .map(|label| label.iter().map(u8::to_ascii_lowercase).collect())
        .collect()
}

/// Parse one RFC 1035 presentation-format label.
fn parse_label_presentation(label: &str) -> Result<Vec<u8>, NameError> {
    let input = label.as_bytes();
    let mut output = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' {
            let (byte, consumed) = parse_escape(input, i)?;
            output.push(byte);
            i += consumed;
        } else {
            output.push(input[i]);
            i += 1;
        }
    }
    Ok(output)
}

fn parse_escape(input: &[u8], offset: usize) -> Result<(u8, usize), NameError> {
    if offset + 1 >= input.len() {
        return Err(NameError::InvalidEscape);
    }
    if input[offset + 1].is_ascii_digit() {
        if offset + 3 >= input.len()
            || !input[offset + 1..offset + 4].iter().all(u8::is_ascii_digit)
        {
            return Err(NameError::InvalidEscape);
        }
        let value = (input[offset + 1] - b'0') as u16 * 100
            + (input[offset + 2] - b'0') as u16 * 10
            + (input[offset + 3] - b'0') as u16;
        return u8::try_from(value)
            .map(|byte| (byte, 4))
            .map_err(|_| NameError::InvalidEscape);
    }
    Ok((input[offset + 1], 2))
}

/// Render a canonical label for diagnostics and subsequent `from_labels`
/// transformations. Decimal escapes keep arbitrary octets unambiguous.
fn format_label(label: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(label)
        && !text
            .bytes()
            .any(|b| b == b'.' || b == b'\\' || !b.is_ascii_graphic())
    {
        return text.to_ascii_lowercase();
    }
    let mut output = String::new();
    for &byte in label {
        if byte.is_ascii_graphic() && byte != b'.' && byte != b'\\' {
            output.push((byte as char).to_ascii_lowercase());
        } else {
            output.push_str(&format!("\\{byte:03}"));
        }
    }
    output
}

impl std::fmt::Display for DnsName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_dotted())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_name_from_str() {
        let name = DnsName::from_str("www.example.com").unwrap();
        assert_eq!(name.labels(), &["www", "example", "com"]);
        assert_eq!(name.to_dotted(), "www.example.com.");
    }

    /// RFC 4343 §3: only the ASCII letters match in the other case.
    #[test]
    fn rfc4343_every_octet_matches_only_itself_and_its_ascii_case_variant() {
        let name = |octet: u8| DnsName::from_wire_labels(vec![vec![octet]]).unwrap();
        for left in 0..=255u8 {
            for right in 0..=255u8 {
                let expected = left.eq_ignore_ascii_case(&right);
                assert_eq!(name(left) == name(right), expected, "{left} {right}");
                assert_eq!(name(left).is_subdomain_of(&name(right)), expected);
            }
        }
    }

    #[test]
    fn replace_suffix_keeps_the_letter_case_of_both_parts() {
        let name = |text: &str| DnsName::from_str(text).unwrap();
        let replaced = name("WwW.A\\.b.Old.test")
            .replace_suffix(&name("oLD.TEST"), &name("New.Example"))
            .unwrap()
            .unwrap();
        assert_eq!(replaced.to_presentation(), "WwW.A\\046b.New.Example.");
        for unrelated in ["old.test", "xold.test", "test"] {
            assert!(
                name(unrelated)
                    .replace_suffix(&name("old.test"), &name("new.example"))
                    .is_none()
            );
        }
        let long = vec!["a".repeat(63); 3].join(".");
        assert!(matches!(
            name(&format!("{long}.old.test"))
                .replace_suffix(&name("old.test"), &name(&"b".repeat(63))),
            Some(Err(NameError::NameTooLong(_)))
        ));
    }

    #[test]
    fn test_name_from_str_trailing_dot() {
        let name = DnsName::from_str("www.example.com.").unwrap();
        assert_eq!(name.labels(), &["www", "example", "com"]);
    }

    #[test]
    fn standard_from_str_trait_parses_dns_names() {
        let name: DnsName = "WWW.Example.COM.".parse().unwrap();
        assert_eq!(name.to_dotted(), "www.example.com.");
    }

    #[test]
    fn rejects_empty_non_root_labels_in_text_and_label_constructors() {
        for input in ["www..example.com", "www.example.com.."] {
            assert!(matches!(
                DnsName::from_str(input),
                Err(NameError::EmptyLabel)
            ));
        }
        assert!(matches!(
            DnsName::from_labels(&["www".into(), "".into(), "example".into()]),
            Err(NameError::EmptyLabel)
        ));
        assert!(DnsName::root().is_root());
    }

    #[test]
    fn test_root_name() {
        let name = DnsName::from_str(".").unwrap();
        assert!(name.is_root());
        assert_eq!(name.to_dotted(), ".");
    }

    #[test]
    fn test_name_encode_decode_roundtrip() {
        let name = DnsName::from_str("mail.example.org").unwrap();
        let mut buf = Vec::new();
        name.encode(&mut buf);

        let (decoded, consumed) = DnsName::decode(&buf, 0).unwrap();
        assert_eq!(name, decoded);
        assert_eq!(consumed, buf.len());
    }

    #[test]
    fn binary_label_octets_roundtrip_without_hex_substitution() {
        let wire = [
            3, b'a', 0xff, b'b', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ];
        let (decoded, consumed) = DnsName::decode(&wire, 0).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded.to_dotted(), "a\\255b.example.");
        let mut encoded = Vec::new();
        decoded.encode(&mut encoded);
        assert_eq!(encoded, wire);
        let rebuilt = DnsName::from_labels(decoded.labels()).unwrap();
        assert_eq!(rebuilt, decoded);
        assert_eq!(DnsName::from_str(&decoded.to_dotted()).unwrap(), decoded);

        let mut compressed = Vec::new();
        let mut map = CompressionMap::default();
        decoded.encode_compressed(&mut compressed, &mut map);
        let repeated_offset = compressed.len();
        decoded.encode_compressed(&mut compressed, &mut map);
        assert_eq!(&compressed[repeated_offset..], &[0xc0, 0x00]);
        let (first, first_len) = DnsName::decode(&compressed, 0).unwrap();
        let (repeated, _) = DnsName::decode(&compressed, first_len).unwrap();
        assert_eq!(first, decoded);
        assert_eq!(repeated, decoded);

        let escaped_dot = DnsName::from_str(r"a\.b.example").unwrap();
        assert_eq!(escaped_dot.to_dotted(), r"a\046b.example.");
        assert_eq!(
            DnsName::from_str(&escaped_dot.to_dotted()).unwrap(),
            escaped_dot
        );
        assert!(matches!(
            DnsName::from_str(r"bad\999label"),
            Err(NameError::InvalidEscape)
        ));

        let (binary_single_label, _) = DnsName::decode(&[2, 0xc3, 0x28, 0], 0).unwrap();
        let literal_hex_name = DnsName::from_str("c328").unwrap();
        assert_ne!(binary_single_label, literal_hex_name);
        let binary_child = DnsName::decode(
            &[
                2, 0xc3, 0x28, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
            ],
            0,
        )
        .unwrap()
        .0;
        let textual_parent = DnsName::from_str("c328.example").unwrap();
        assert!(!binary_child.is_subdomain_of(&textual_parent));
    }

    #[test]
    fn test_name_wire_format() {
        let name = DnsName::from_str("example.com").unwrap();
        let mut buf = Vec::new();
        name.encode(&mut buf);

        // Expected: \x07example\x03com\x00
        assert_eq!(buf, b"\x07example\x03com\x00");
    }

    #[test]
    fn test_name_compression_pointer() {
        // Build a buffer with "example.com" at offset 0, then a pointer at offset 13
        let mut buf = Vec::new();
        let name = DnsName::from_str("example.com").unwrap();
        name.encode(&mut buf); // bytes 0..13

        // Now write "www" + pointer to offset 0
        buf.push(3); // label length
        buf.extend_from_slice(b"www");
        buf.push(0xC0); // compression pointer
        buf.push(0x00); // pointing to offset 0

        let (decoded, consumed) = DnsName::decode(&buf, 13).unwrap();
        assert_eq!(decoded.to_dotted(), "www.example.com.");
        assert_eq!(consumed, 6); // 1+3 (www label) + 2 (pointer)
    }

    #[test]
    fn test_name_case_insensitive() {
        let name = DnsName::from_str("WWW.Example.COM").unwrap();
        assert_eq!(name.labels(), &["www", "example", "com"]);
        let mut wire = Vec::new();
        name.encode(&mut wire);
        assert_eq!(wire, b"\x03WWW\x07Example\x03COM\x00");
        let (decoded, consumed) = DnsName::decode(&wire, 0).unwrap();
        assert_eq!(consumed, wire.len());
        let mut reencoded = Vec::new();
        decoded.encode(&mut reencoded);
        assert_eq!(reencoded, wire);
        assert_eq!(decoded, DnsName::from_str("www.example.com").unwrap());

        let mut names = std::collections::HashSet::new();
        names.insert(decoded);
        assert!(names.contains(&DnsName::from_str("www.EXAMPLE.com").unwrap()));
    }

    #[test]
    fn compression_lookup_remains_case_insensitive() {
        let mut map = CompressionMap::default();
        let mut wire = Vec::new();
        DnsName::from_str("Example.COM")
            .unwrap()
            .encode_compressed(&mut wire, &mut map);
        let second_start = wire.len();
        DnsName::from_str("www.example.com")
            .unwrap()
            .encode_compressed(&mut wire, &mut map);
        assert_eq!(&wire[second_start..], b"\x03www\xC0\x00");
        let (decoded, _) = DnsName::decode(&wire, second_start).unwrap();
        assert_eq!(decoded, DnsName::from_str("www.example.com").unwrap());
    }

    #[test]
    fn test_label_too_long() {
        let long_label = "a".repeat(64);
        let name = format!("{}.com", long_label);
        assert!(DnsName::from_str(&name).is_err());
    }

    #[test]
    fn case_preserving_compression_points_only_to_the_same_case() {
        let encode = |mut map: CompressionMap| {
            let mut buf = Vec::new();
            for name in ["Host.Example.", "host.Example.", "www.Example."] {
                DnsName::from_str(name)
                    .unwrap()
                    .encode_compressed(&mut buf, &mut map);
            }
            let mut names = Vec::new();
            let mut pos = 0;
            while pos < buf.len() {
                let (name, consumed) = DnsName::decode(&buf, pos).unwrap();
                names.push(name.wire_labels().concat());
                pos += consumed;
            }
            (names, buf.len())
        };
        let (names, len) = encode(CompressionMap::preserving_case());
        assert_eq!(names, [&b"HostExample"[..], b"hostExample", b"wwwExample"]);
        // "Example." is still shared: 14, then two of label + pointer.
        assert_eq!(len, 14 + 7 + 6);
        assert_eq!(encode(CompressionMap::default()).0[1], b"HostExample");
    }

    #[test]
    fn compress_first_name_is_uncompressed() {
        let name = DnsName::from_str("example.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        name.encode_compressed(&mut buf, &mut map);
        assert_eq!(buf, b"\x07example\x03com\x00");
        // Suffixes recorded for later reuse.
        assert_eq!(
            map.offsets.get(&vec![b"example".to_vec(), b"com".to_vec()]),
            Some(&0)
        );
        assert_eq!(map.offsets.get(&vec![b"com".to_vec()]), Some(&8));
    }

    #[test]
    fn compress_exact_suffix_match_emits_pointer() {
        let first = DnsName::from_str("example.com").unwrap();
        let second = DnsName::from_str("www.example.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        first.encode_compressed(&mut buf, &mut map);
        let start = buf.len();
        second.encode_compressed(&mut buf, &mut map);
        // Second name: "\x03www" + pointer(0xC000 | 0)
        assert_eq!(&buf[start..], b"\x03www\xC0\x00");
        // Round-trip both names from the combined buffer.
        let (d1, n1) = DnsName::decode(&buf, 0).unwrap();
        assert_eq!(d1, first);
        let (d2, _) = DnsName::decode(&buf, n1).unwrap();
        assert_eq!(d2, second);
    }

    #[test]
    fn compress_multi_record_shares_canonical_name() {
        // Simulates the youtube shape: one CNAME target followed by many
        // A records that all carry the canonical name. Every repeat name
        // should shrink to a 2-byte pointer.
        let canonical = DnsName::from_str("youtube-ui.l.google.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        canonical.encode_compressed(&mut buf, &mut map);
        let after_first = buf.len();
        for _ in 0..16 {
            canonical.encode_compressed(&mut buf, &mut map);
        }
        // Each subsequent encode must only grow the buffer by 2 bytes.
        let pointer_bytes = buf.len() - after_first;
        assert_eq!(pointer_bytes, 2 * 16);
        // Round-trip any of the pointers to prove it resolves to the full name.
        let (decoded, _) = DnsName::decode(&buf, after_first).unwrap();
        assert_eq!(decoded, canonical);
    }

    #[test]
    fn compress_root_never_pointers() {
        let root = DnsName::root();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        root.encode_compressed(&mut buf, &mut map);
        root.encode_compressed(&mut buf, &mut map);
        assert_eq!(buf, b"\x00\x00");
    }

    #[test]
    fn compress_partial_suffix_pointer() {
        // Write "a.b.com" first, then "b.com" — the second name should
        // become a pointer into the middle of the first.
        let long = DnsName::from_str("a.b.com").unwrap();
        let short = DnsName::from_str("b.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        long.encode_compressed(&mut buf, &mut map);
        let start = buf.len();
        short.encode_compressed(&mut buf, &mut map);
        // "b.com" suffix was registered at offset 2 (after "\x01a").
        assert_eq!(&buf[start..], b"\xC0\x02");
        let (decoded, _) = DnsName::decode(&buf, start).unwrap();
        assert_eq!(decoded, short);
    }

    #[test]
    fn compress_does_not_register_offsets_beyond_ceiling() {
        // Pre-fill the buffer past 0x4000 so the first label lands at an
        // un-pointable offset. The name must still encode correctly, but
        // no suffix should be recorded.
        let mut buf = vec![0u8; (MAX_COMPRESSION_OFFSET as usize) + 5];
        let mut map = CompressionMap::default();
        let name = DnsName::from_str("example.com").unwrap();
        let before = buf.len();
        name.encode_compressed(&mut buf, &mut map);
        // Encoded as uncompressed (13 bytes: 7+1 + 3+1 + 1).
        assert_eq!(buf.len() - before, 13);
        // No entries recorded — all positions were ≥ 0x4000.
        assert!(map.offsets.is_empty());
    }

    #[test]
    fn compress_pointer_at_maximum_14_bit_offset_roundtrips() {
        let mut buf = vec![0u8; MAX_COMPRESSION_OFFSET as usize];
        let mut map = CompressionMap::default();
        let name = DnsName::from_str("x.test").unwrap();

        name.encode_compressed(&mut buf, &mut map);
        let second_offset = buf.len();
        name.encode_compressed(&mut buf, &mut map);

        assert_eq!(
            &buf[second_offset..],
            &[0xFF, 0xFF],
            "the maximum legal pointer target is 0x3fff"
        );
        let (decoded, consumed) = DnsName::decode(&buf, second_offset).unwrap();
        assert_eq!(decoded, name);
        assert_eq!(consumed, 2);
    }

    /// Decode `buf` at `offset` and return the result with the number of
    /// loop iterations `decode_inner` needed.
    fn decode_counting_steps(buf: &[u8], offset: usize) -> (Result<DnsName, NameError>, usize) {
        DECODE_STEPS.with(|steps| steps.set(0));
        let result = DnsName::decode(buf, offset).map(|(name, _)| name);
        (result, DECODE_STEPS.with(std::cell::Cell::get))
    }

    /// A 12-octet header, then `labels` one-octet labels from offset 12, then
    /// a pointer back to offset 12 (the start of the same name).
    fn label_run_ending_in_pointer_to_its_start(labels: usize) -> Vec<u8> {
        let mut buf = vec![0u8; 12];
        for _ in 0..labels {
            buf.extend_from_slice(&[1, b'a']);
        }
        buf.extend_from_slice(&[0xC0, 0x0C]);
        buf
    }

    #[test]
    fn pointer_back_to_an_offset_already_visited_is_rejected_at_once() {
        // "a" then a pointer to the "a" just read: a two-step loop.
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&[1, b'a', 0xC0, 0x0C]);
        let (result, steps) = decode_counting_steps(&buf, 12);
        assert!(matches!(result, Err(NameError::PointerLoop)), "{result:?}");
        assert!(
            steps <= 2,
            "loop must be rejected at the first pointer, took {steps} steps"
        );

        // A pointer that lands in the middle of the run already read.
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&[1, b'a', 1, b'b', 0xC0, 0x0E]);
        let (result, steps) = decode_counting_steps(&buf, 12);
        assert!(matches!(result, Err(NameError::PointerLoop)), "{result:?}");
        assert!(steps <= 3, "took {steps} steps");

        // A loop through two names: name B at 16 points to name A at 12,
        // whose pointer goes back to B.
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&[1, b'a', 0xC0, 0x10, 1, b'b', 0xC0, 0x0C]);
        let (result, steps) = decode_counting_steps(&buf, 16);
        assert!(matches!(result, Err(NameError::PointerLoop)), "{result:?}");
        assert!(steps <= 4, "took {steps} steps");
    }

    #[test]
    fn name_longer_than_255_octets_is_rejected_while_labels_are_read() {
        // 200 two-octet labels already pass 255 octets without any pointer.
        let buf = label_run_ending_in_pointer_to_its_start(200);
        let (result, steps) = decode_counting_steps(&buf, 12);
        assert!(
            matches!(result, Err(NameError::NameTooLong(257))),
            "{result:?}"
        );
        // 127 labels give 255 octets with the root; the 128th passes it.
        assert_eq!(
            steps, 128,
            "decoding must stop at the label that passes 255"
        );
    }

    #[test]
    fn long_pointer_chain_is_rejected_after_a_bounded_number_of_hops() {
        // Root label at 12, then pointers each to the previous one: a chain
        // of strictly decreasing targets with no labels at all.
        let mut buf = vec![0u8; 12];
        buf.push(0);
        for hop in 0..40usize {
            let target = if hop == 0 { 12 } else { 13 + 2 * (hop - 1) };
            buf.extend_from_slice(&[0xC0 | (target >> 8) as u8, target as u8]);
        }
        let last = buf.len() - 2;
        let (result, steps) = decode_counting_steps(&buf, last);
        assert!(matches!(result, Err(NameError::PointerLoop)), "{result:?}");
        assert!(
            steps <= MAX_POINTERS + 1,
            "a chain must stop after {MAX_POINTERS} hops, took {steps} steps"
        );

        // The longest accepted chain still decodes to the root.
        let start = 13 + 2 * (MAX_POINTERS - 1);
        let (result, steps) = decode_counting_steps(&buf, start);
        assert_eq!(result.unwrap(), DnsName::root());
        assert_eq!(steps, MAX_POINTERS + 1);
    }

    #[test]
    fn maximal_tcp_frame_of_labels_and_a_loop_costs_at_most_one_name() {
        // WIRE-A-3: about 32k labels fill a 64 KiB TCP frame, then a pointer
        // loops back to the first. Before the fix the decoder walked all the
        // labels 17 times (about 557k steps, 1.6M allocations) before it
        // reported a loop. Now it stops at the 128th label.
        let buf = label_run_ending_in_pointer_to_its_start((65_535 - 12 - 2) / 2);
        assert!(buf.len() <= 65_535);
        let (result, steps) = decode_counting_steps(&buf, 12);
        assert!(
            matches!(result, Err(NameError::NameTooLong(_))),
            "{result:?}"
        );
        assert!(steps <= 128, "took {steps} steps");
    }

    /// Micro benchmark for WIRE-A-3. Run with
    /// `cargo test --release --lib maximal_tcp_frame_decode_benchmark -- --ignored --nocapture`.
    /// Prediction written before the fix: about 15 to 40 ms per decode before,
    /// under 10 µs after.
    #[test]
    #[ignore = "benchmark; prints the time per decode"]
    fn maximal_tcp_frame_decode_benchmark() {
        let buf = label_run_ending_in_pointer_to_its_start((65_535 - 12 - 2) / 2);
        let rounds = 50u32;
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            std::hint::black_box(DnsName::decode(std::hint::black_box(&buf), 12)).ok();
        }
        let per_decode = started.elapsed() / rounds;
        println!("WIRE-A-3 64 KiB loop frame: {per_decode:?} per decode");
    }

    #[test]
    fn wire_a13_rejects_short_or_out_of_range_decimal_escapes_in_names() {
        for invalid in [
            r"\1.example.com.",
            r"\12.example.com.",
            r"\1a.example.com.",
            r"\12x.example.com.",
            r"foo\9.example.com.",
            r"\256.example.com.",
            r"\999.example.com.",
            r"trailing\",
        ] {
            assert!(
                matches!(DnsName::from_str(invalid), Err(NameError::InvalidEscape)),
                "expected InvalidEscape for {invalid:?}"
            );
        }
        // Valid 3-digit decimal escapes and non-digit escapes remain accepted.
        let valid = DnsName::from_str(r"\065\.b\\c.example.com.").unwrap();
        assert_eq!(valid.wire_labels()[0], b"A.b\\c");
    }
}
