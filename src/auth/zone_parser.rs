use crate::auth::zone::Zone;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::{CaaData, RData, SoaData, SrvData};
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::LazyLock;

const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_ZONE_FILE_BYTES: usize = 16 * 1024 * 1024;

fn read_bounded_text(reader: impl Read, max_bytes: usize) -> std::io::Result<String> {
    let read_limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::with_capacity(max_bytes.min(64 * 1024));
    reader.take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("zone source exceeds {max_bytes} byte limit"),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

impl ParseError {
    /// Adds the line to an error from a helper that does not know it.
    fn at_line(self, line_num: usize) -> Self {
        match self {
            Self::Syntax { line: 0, message } => Self::Syntax {
                line: line_num,
                message,
            },
            other => other,
        }
    }
}

struct WksIanaRegistry {
    protocols: HashMap<String, u8>,
    service_ports: HashMap<(u8, String), Option<u16>>,
}

static WKS_IANA_REGISTRY: LazyLock<WksIanaRegistry> = LazyLock::new(|| {
    let mut registry = WksIanaRegistry {
        protocols: HashMap::new(),
        service_ports: HashMap::new(),
    };
    for line in include_str!("../../spec/iana/wks-registry.tsv").lines() {
        let fields: Vec<_> = line.split('\t').collect();
        match fields.as_slice() {
            ["P", number, name] => {
                let number = number
                    .parse::<u8>()
                    .expect("pinned IANA WKS protocol number must fit in one octet");
                registry.protocols.insert((*name).to_string(), number);
            }
            ["S", protocol, name, port] => {
                let protocol = protocol
                    .parse::<u8>()
                    .expect("pinned IANA WKS service protocol must fit in one octet");
                let port = if *port == "!" {
                    None
                } else {
                    Some(
                        port.parse::<u16>()
                            .expect("pinned IANA WKS service port must fit in two octets"),
                    )
                };
                registry
                    .service_ports
                    .insert((protocol, (*name).to_string()), port);
            }
            _ => panic!("pinned IANA WKS registry row has an invalid format"),
        }
    }
    registry
});

/// The mnemonics of the pinned IANA registry of RR types.
static IANA_TYPE_CODES: LazyLock<HashMap<String, u16>> = LazyLock::new(|| {
    #[derive(serde::Deserialize)]
    struct Registry {
        records: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        #[serde(rename = "type")]
        mnemonic: String,
        value: String,
        category: String,
    }
    let registry: Registry = serde_json::from_str(include_str!("../../spec/iana/dns-rrtypes.json"))
        .expect("the pinned IANA registry of RR types is valid JSON");
    registry
        .records
        .into_iter()
        .filter(|entry| {
            matches!(
                entry.category.as_str(),
                "assigned_data_type" | "reserved_future_use" | "meta_type"
            )
        })
        .filter_map(|entry| Some((entry.mnemonic, entry.value.parse().ok()?)))
        .collect()
});

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("line {line}: {message}")]
    Syntax { line: usize, message: String },

    #[error("no SOA record found in zone file")]
    NoSoa,

    #[error("invalid zone data: {0}")]
    InvalidZoneData(String),
}

/// The TTL of a record that carries none, in a file without `$TTL`.
#[derive(Clone, Copy)]
enum OmittedTtl {
    /// The last TTL written before it (RFC 1035 section 5.1), and 3600
    /// seconds before the first one: zone files the server loads itself.
    LastOr3600,
    /// The rule of BIND: also the last TTL written before it, but an SOA
    /// record that comes before any TTL uses its MINIMUM, which is then the
    /// default for the rest of the file.
    LikeBind,
}

struct ZoneBuild {
    zone_origin: DnsName,
    current_origin: DnsName,
    /// The TTL set by `$TTL`, for records that carry none.
    default_ttl: Option<u32>,
    omitted_ttl: OmittedTtl,
    /// The last TTL written in a record.
    last_ttl: Option<u32>,
    last_name: DnsName,
    records: Vec<(usize, ResourceRecord)>,
    /// The RDATA of each record as written, kept for an import only.
    rdata_text: Option<Vec<String>>,
    soa: Option<(SoaData, u32)>,
    include_root: Option<std::path::PathBuf>,
    active_files: HashSet<std::path::PathBuf>,
    total_file_bytes: usize,
}

impl ZoneBuild {
    fn new(origin: &DnsName, include_root: Option<std::path::PathBuf>) -> Self {
        Self {
            zone_origin: origin.clone(),
            current_origin: origin.clone(),
            default_ttl: None,
            omitted_ttl: OmittedTtl::LastOr3600,
            last_ttl: None,
            last_name: origin.clone(),
            records: Vec::new(),
            rdata_text: None,
            soa: None,
            include_root,
            active_files: HashSet::new(),
            total_file_bytes: 0,
        }
    }

    fn finish(self) -> Result<Zone, ParseError> {
        let (soa_data, soa_ttl) = self.soa.ok_or(ParseError::NoSoa)?;
        let mut zone = Zone::new(self.zone_origin, soa_data, soa_ttl);
        for (line_num, rr) in self.records {
            zone.add_record(rr).map_err(|error| ParseError::Syntax {
                line: line_num,
                message: error.to_string(),
            })?;
        }
        zone.validate_for_serving()
            .and_then(|()| zone.validate_nothing_below_dname())
            .map_err(|error| ParseError::InvalidZoneData(error.to_string()))?;
        Ok(zone)
    }
}

/// Parse an RFC 1035 zone file into a Zone.
/// Relative `$INCLUDE` paths are resolved from the containing file and confined
/// to the top-level zone file's directory.
pub fn parse_zone_file(path: &Path, origin: &DnsName) -> Result<Zone, ParseError> {
    let root = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    let canonical_path = path.canonicalize()?;
    if !canonical_path.starts_with(&root) {
        return Err(ParseError::Syntax {
            line: 1,
            message: "zone file resolves outside its directory".into(),
        });
    }
    if std::fs::metadata(&canonical_path)?.len() > MAX_ZONE_FILE_BYTES as u64 {
        return Err(ParseError::Syntax {
            line: 1,
            message: format!("zone file exceeds {MAX_ZONE_FILE_BYTES} byte limit"),
        });
    }
    let content = read_bounded_text(std::fs::File::open(&canonical_path)?, MAX_ZONE_FILE_BYTES)?;
    let mut build = ZoneBuild::new(origin, Some(root));
    build.active_files.insert(canonical_path.clone());
    parse_zone_content(&content, Some(&canonical_path), 0, &mut build)?;
    build.finish()
}

pub struct ImportedRecord {
    /// The line the record starts on.
    pub line: usize,
    pub record: ResourceRecord,
    /// The RDATA as written. Its relative names are not resolved.
    pub rdata_text: String,
}

/// A zone file uploaded for import, in file order.
pub struct ImportedZoneFile {
    pub soa: SoaData,
    pub soa_ttl: u32,
    pub records: Vec<ImportedRecord>,
}

/// Parse an uploaded zone file. It has no directory, so `$INCLUDE` is refused,
/// and a TTL that is not written follows the rule of BIND.
pub fn parse_import_zone_file(
    content: &str,
    origin: &DnsName,
) -> Result<ImportedZoneFile, ParseError> {
    let mut build = ZoneBuild::new(origin, None);
    build.omitted_ttl = OmittedTtl::LikeBind;
    build.rdata_text = Some(Vec::new());
    parse_zone_content(content, None, 0, &mut build)?;
    let (soa, soa_ttl) = build.soa.ok_or(ParseError::NoSoa)?;
    // The checks of the served zone, for their line numbers.
    let mut zone = Zone::new(build.zone_origin, soa.clone(), soa_ttl);
    for (line, rr) in &build.records {
        zone.add_record(rr.clone())
            .map_err(|error| ParseError::Syntax {
                line: *line,
                message: error.to_string(),
            })?;
    }
    Ok(ImportedZoneFile {
        soa,
        soa_ttl,
        records: build
            .records
            .into_iter()
            .zip(build.rdata_text.unwrap_or_default())
            .map(|((line, record), rdata_text)| ImportedRecord {
                line,
                record,
                rdata_text,
            })
            .collect(),
    })
}

/// Parse a zone file from a string.
#[cfg(any(test, fuzzing))]
pub fn parse_zone_str(content: &str, origin: &DnsName) -> Result<Zone, ParseError> {
    let mut build = ZoneBuild::new(origin, None);
    parse_zone_content(content, None, 0, &mut build)?;
    build.finish()
}

fn parse_zone_content(
    content: &str,
    source_path: Option<&Path>,
    include_depth: usize,
    build: &mut ZoneBuild,
) -> Result<(), ParseError> {
    if content.len() > MAX_ZONE_FILE_BYTES.saturating_sub(build.total_file_bytes) {
        return Err(ParseError::Syntax {
            line: 1,
            message: format!("included zone files exceed {MAX_ZONE_FILE_BYTES} byte limit"),
        });
    }
    build.total_file_bytes += content.len();

    for (line_num, line, owner_omitted) in logical_lines(content)? {
        let line = line.as_str();

        // Handle directives
        if line
            .split_whitespace()
            .next()
            .is_some_and(|directive| directive.eq_ignore_ascii_case("$ORIGIN"))
        {
            let parts = split_masterfile_tokens(line);
            if parts.len() != 2 {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "$ORIGIN requires exactly one domain name".into(),
                });
            }
            build.current_origin = resolve_written_name(parts[1], &build.current_origin)
                .map_err(|error| error.at_line(line_num))?;
            continue;
        }

        if line
            .split_whitespace()
            .next()
            .is_some_and(|directive| directive.eq_ignore_ascii_case("$TTL"))
        {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 2 {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "$TTL requires exactly one value".into(),
                });
            }
            build.default_ttl = Some(parse_ttl(parts[1]).map_err(|e| ParseError::Syntax {
                line: line_num,
                message: format!("invalid TTL: {}", e),
            })?);
            continue;
        }

        if line
            .split_whitespace()
            .next()
            .is_some_and(|directive| directive.eq_ignore_ascii_case("$INCLUDE"))
        {
            let tokens = split_masterfile_tokens(line);
            if !(2..=3).contains(&tokens.len()) {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "$INCLUDE requires a file name and optional origin".into(),
                });
            }
            let Some(root) = build.include_root.as_deref() else {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "$INCLUDE is not available here: this zone source has no directory"
                        .into(),
                });
            };
            if include_depth >= MAX_INCLUDE_DEPTH {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: format!("$INCLUDE nesting exceeds {MAX_INCLUDE_DEPTH}"),
                });
            }
            let Some(parent_path) = source_path else {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "$INCLUDE has no containing file".into(),
                });
            };
            let file_name =
                included_file_name(tokens[1]).map_err(|message| ParseError::Syntax {
                    line: line_num,
                    message,
                })?;
            let requested = Path::new(&file_name);
            let joined = if requested.is_absolute() {
                requested.to_path_buf()
            } else {
                parent_path.parent().unwrap_or(root).join(requested)
            };
            let included_path = joined.canonicalize().map_err(|error| ParseError::Syntax {
                line: line_num,
                message: format!(
                    "cannot resolve included file '{}': {error}",
                    joined.display()
                ),
            })?;
            if !included_path.starts_with(root) {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "$INCLUDE resolves outside the zone directory".into(),
                });
            }
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            }
            let file = open_opts.open(&included_path)?;
            let metadata = file.metadata()?;
            let remaining = MAX_ZONE_FILE_BYTES.saturating_sub(build.total_file_bytes);
            if metadata.len() > remaining as u64 {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: format!("included zone files exceed {MAX_ZONE_FILE_BYTES} byte limit"),
                });
            }
            if !build.active_files.insert(included_path.clone()) {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: format!("recursive $INCLUDE cycle at '{}'", included_path.display()),
                });
            }
            let included_content = read_bounded_text(file, remaining)?;
            let prior_origin = build.current_origin.clone();
            let prior_name = build.last_name.clone();
            if tokens.len() == 3 {
                build.current_origin = resolve_written_name(tokens[2], &build.current_origin)
                    .map_err(|error| error.at_line(line_num))?;
            }
            let parse_result = parse_zone_content(
                &included_content,
                Some(&included_path),
                include_depth + 1,
                build,
            );
            build.current_origin = prior_origin;
            build.last_name = prior_name;
            build.active_files.remove(&included_path);
            parse_result?;
            continue;
        }

        if line
            .split_whitespace()
            .next()
            .is_some_and(|directive| directive.eq_ignore_ascii_case("$GENERATE"))
        {
            let tokens = split_masterfile_tokens(line);
            let expanded = expand_generate_directive(&tokens, line_num)?;
            for row in expanded {
                let row_refs: Vec<&str> = row.iter().map(String::as_str).collect();
                parse_rr_line(&row_refs, false, line_num, build)?;
            }
            continue;
        }

        if line.starts_with('$') {
            return Err(ParseError::Syntax {
                line: line_num,
                message: format!(
                    "unsupported master-file directive: {}",
                    line.split_whitespace().next().unwrap_or(line)
                ),
            });
        }

        // Parse resource record
        let tokens = split_masterfile_tokens(line);
        if tokens.is_empty() {
            continue;
        }
        parse_rr_line(&tokens, owner_omitted, line_num, build)?;
    }
    Ok(())
}

/// Hard safety cap on records produced by a single `$GENERATE` directive.
const MAX_GENERATE_RECORDS: usize = 65_536;

/// Parse and expand a BIND `$GENERATE range lhs [ttl] [class] type rhs` directive.
fn expand_generate_directive(
    tokens: &[&str],
    line_num: usize,
) -> Result<Vec<Vec<String>>, ParseError> {
    if tokens.len() < 5 {
        return Err(ParseError::Syntax {
            line: line_num,
            message: "$GENERATE requires at least: range lhs type rhs".into(),
        });
    }
    let (start, stop, step) =
        parse_generate_range(tokens[1]).map_err(|msg| ParseError::Syntax {
            line: line_num,
            message: format!("invalid $GENERATE range: {msg}"),
        })?;
    let count = ((stop - start) / step) + 1;
    if count as usize > MAX_GENERATE_RECORDS {
        return Err(ParseError::Syntax {
            line: line_num,
            message: format!(
                "$GENERATE produces {count} records, exceeding limit of {MAX_GENERATE_RECORDS}"
            ),
        });
    }

    let mut out = Vec::with_capacity(count as usize);
    let mut current = start;
    while current <= stop {
        let mut row = Vec::with_capacity(tokens.len() - 2);
        // LHS is tokens[2]; TTL/class/type are tokens[3..]; expand `$` in LHS and RHS.
        // We safely expand every token after the range so `$` works in lhs and rhs alike.
        for tok in &tokens[2..] {
            row.push(expand_generate_token(tok, current, line_num)?);
        }
        out.push(row);
        match current.checked_add(step) {
            Some(next) => current = next,
            None => break,
        }
    }
    Ok(out)
}

fn parse_generate_range(range: &str) -> Result<(u64, u64, u64), &'static str> {
    let (bounds, step_str) = match range.split_once('/') {
        Some((b, s)) => (b, Some(s)),
        None => (range, None),
    };
    let (start_str, stop_str) = bounds.split_once('-').ok_or("expected start-stop[/step]")?;
    let start: u64 = start_str.parse().map_err(|_| "invalid start value")?;
    let stop: u64 = stop_str.parse().map_err(|_| "invalid stop value")?;
    let step: u64 = match step_str {
        Some(s) => s.parse().map_err(|_| "invalid step value")?,
        None => 1,
    };
    if step == 0 {
        return Err("step must be >= 1");
    }
    if start > stop {
        return Err("start must be <= stop");
    }
    Ok((start, stop, step))
}

fn expand_generate_token(tok: &str, value: u64, line_num: usize) -> Result<String, ParseError> {
    if !tok.contains('$') {
        return Ok(tok.to_string());
    }
    let mut out = String::with_capacity(tok.len() + 8);
    let bytes = tok.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            let ch = tok[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        if i < bytes.len() && bytes[i] == b'$' {
            out.push('$');
            i += 1;
            continue;
        }
        if i < bytes.len() && bytes[i] == b'{' {
            let Some(rel_end) = tok[i + 1..].find('}') else {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "unclosed ${...} in $GENERATE template".into(),
                });
            };
            let spec = &tok[i + 1..i + 1 + rel_end];
            i += rel_end + 2;
            let formatted =
                format_generate_modifier(value, spec).map_err(|msg| ParseError::Syntax {
                    line: line_num,
                    message: format!("invalid $GENERATE modifier '${{{spec}}}': {msg}"),
                })?;
            out.push_str(&formatted);
        } else {
            out.push_str(&value.to_string());
        }
    }
    Ok(out)
}

fn format_generate_modifier(value: u64, spec: &str) -> Result<String, &'static str> {
    let mut parts = spec.split(',');
    let offset_str = parts.next().unwrap_or("0").trim();
    let width_str = parts.next().map(str::trim);
    let base_str = parts.next().map(str::trim);
    if parts.next().is_some() {
        return Err("too many modifier fields");
    }
    let offset: i128 = if offset_str.is_empty() {
        0
    } else {
        offset_str.parse().map_err(|_| "invalid offset")?
    };
    let width: usize = match width_str {
        None | Some("") => 0,
        Some(w) => w.parse().map_err(|_| "invalid width")?,
    };
    if width > 64 {
        return Err("width exceeds 64");
    }
    let base = match base_str {
        None | Some("") | Some("d") => 'd',
        Some("o") => 'o',
        Some("x") => 'x',
        Some("X") => 'X',
        Some("n") => 'n',
        Some("N") => 'N',
        Some(_) => return Err("unsupported base (use d, o, x, X, n, or N)"),
    };
    let adjusted = i128::from(value)
        .checked_add(offset)
        .ok_or("offset overflow")?;
    if adjusted < 0 {
        return Err("adjusted value is negative");
    }
    let v = adjusted as u128;
    let raw = match base {
        'd' => format!("{v:0width$}"),
        'o' => format!("{v:0width$o}"),
        'x' => format!("{v:0width$x}"),
        'X' => format!("{v:0width$X}"),
        'n' | 'N' => {
            let hex = if base == 'n' {
                format!("{v:0width$x}")
            } else {
                format!("{v:0width$X}")
            };
            hex.chars()
                .rev()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(".")
        }
        _ => unreachable!(),
    };
    Ok(raw)
}

fn parse_rr_line(
    tokens: &[&str],
    owner_omitted: bool,
    line_num: usize,
    build: &mut ZoneBuild,
) -> Result<(), ParseError> {
    let (name, ttl, rclass, rtype, rdata_tokens) = parse_rr_tokens(
        tokens,
        &build.last_name,
        &build.current_origin,
        line_num,
        owner_omitted,
    )
    .map_err(|error| error.at_line(line_num))?;

    build.last_name = name.clone();
    let rdata_tokens =
        unquote_names(rtype, rdata_tokens).map_err(|message| ParseError::Syntax {
            line: line_num,
            message,
        })?;
    let rdata_tokens: Vec<&str> = rdata_tokens.iter().map(AsRef::as_ref).collect();

    let rdata = parse_rdata(rtype, &rdata_tokens, &build.current_origin)
        .and_then(|rdata| validate_new_rdata(rtype, &rdata).map(|()| rdata))
        .map_err(|e| ParseError::Syntax {
            line: line_num,
            message: format!("invalid rdata for {}: {}", rtype, e),
        })?;

    let ttl = match (ttl, build.default_ttl, build.omitted_ttl) {
        (Some(ttl), _, _) => {
            build.last_ttl = Some(ttl);
            ttl
        }
        (None, Some(ttl), _) => ttl,
        (None, None, OmittedTtl::LastOr3600) => build.last_ttl.unwrap_or(3600),
        (None, None, OmittedTtl::LikeBind) => match (build.last_ttl, &rdata) {
            (Some(ttl), _) => ttl,
            (None, RData::SOA(soa)) => {
                build.default_ttl = Some(soa.minimum);
                soa.minimum
            }
            (None, _) => {
                return Err(ParseError::Syntax {
                    line: line_num,
                    message: "no TTL: add $TTL or a TTL on this record".into(),
                });
            }
        },
    };
    let rr = ResourceRecord {
        name,
        rtype,
        rclass,
        ttl,
        rdata,
    };

    if rtype == RecordType::SOA {
        if rr.name != build.zone_origin {
            return Err(ParseError::Syntax {
                line: line_num,
                message: "SOA must be at the zone apex".into(),
            });
        }
        if rr.rclass != RecordClass::IN {
            return Err(ParseError::Syntax {
                line: line_num,
                message: "B0 authoritative zones support class IN only".into(),
            });
        }
        let RData::SOA(soa_data) = &rr.rdata else {
            return Err(ParseError::Syntax {
                line: line_num,
                message: "SOA RDATA did not decode to an SOA record".into(),
            });
        };
        if build.soa.replace((soa_data.clone(), ttl)).is_some() {
            return Err(ParseError::Syntax {
                line: line_num,
                message: "zone must contain exactly one SOA record".into(),
            });
        }
        return Ok(());
    }
    if rr.rclass != RecordClass::IN {
        return Err(ParseError::Syntax {
            line: line_num,
            message: "B0 authoritative zones support class IN only".into(),
        });
    }

    if let Some(texts) = &mut build.rdata_text {
        texts.push(rdata_tokens.join(" "));
    }
    build.records.push((line_num, rr));
    Ok(())
}

/// Split zone content into logical records, returned with the 1-indexed line
/// each record starts on. Comments are stripped and parenthesized groups
/// (RFC 1035 §5.1) are joined onto one line. `;`, `(` and `)` inside quoted
/// strings are literal, so TXT data such as `"v=DKIM1; k=rsa"` survives. A
/// line end inside a quoted string belongs to it and is written as `\010`.
fn logical_lines(content: &str) -> Result<Vec<(usize, String, bool)>, ParseError> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0;
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut owner_omitted = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        if in_quotes {
            buf.push_str("\\010");
        } else if depth == 0 {
            start_line = line_num;
            owner_omitted = raw_line.starts_with(|ch: char| ch.is_ascii_whitespace());
        } else {
            buf.push(' ');
        }

        let mut escaped = false;
        for ch in raw_line.chars() {
            if escaped {
                buf.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' => {
                    buf.push(ch);
                    escaped = true;
                }
                '"' => {
                    buf.push(ch);
                    in_quotes = !in_quotes;
                }
                ';' if !in_quotes => break,
                '(' if !in_quotes => {
                    depth += 1;
                    buf.push(' ');
                }
                ')' if !in_quotes => {
                    depth = depth.checked_sub(1).ok_or_else(|| ParseError::Syntax {
                        line: line_num,
                        message: "unmatched ')'".into(),
                    })?;
                    buf.push(' ');
                }
                _ => buf.push(ch),
            }
        }

        if depth == 0 && !in_quotes {
            let line = buf.trim_ascii_end();
            if !line.trim_ascii_start().is_empty() {
                out.push((start_line, line.to_string(), owner_omitted));
            }
            buf.clear();
        }
    }

    if in_quotes {
        return Err(ParseError::Syntax {
            line: start_line,
            message: "unterminated quoted character-string".into(),
        });
    }
    if depth > 0 {
        return Err(ParseError::Syntax {
            line: start_line,
            message: "unclosed '('".into(),
        });
    }

    Ok(out)
}

/// Name, TTL if the record carries one, class, type and RDATA tokens.
type RrTokens<'a> = (DnsName, Option<u32>, RecordClass, RecordType, Vec<&'a str>);

/// Parse RR tokens into components.
fn parse_rr_tokens<'a>(
    tokens: &'a [&'a str],
    last_name: &DnsName,
    origin: &DnsName,
    line_num: usize,
    owner_omitted: bool,
) -> Result<RrTokens<'a>, ParseError> {
    let mut idx = 0;

    // Determine name
    let name = if owner_omitted {
        last_name.clone()
    } else if tokens[0] == "@" {
        idx += 1;
        origin.clone()
    } else {
        idx += 1;
        resolve_written_name(tokens[0], origin)?
    };

    // Parse optional TTL and class (can appear in either order)
    let mut ttl = None;
    let mut rclass = RecordClass::IN;

    // Try TTL then class, or class then TTL
    if idx < tokens.len()
        && let Ok(t) = parse_ttl(tokens[idx])
    {
        ttl = Some(t);
        idx += 1;
    }
    let class_was_explicit = if idx < tokens.len()
        && let Some(parsed_class) = parse_class_opt(tokens[idx])
    {
        rclass = parsed_class;
        idx += 1;
        true
    } else {
        false
    };
    // TTL may follow an explicit class ("IN 300 TYPE"), but must not
    // consume the first numeric field of RDATA when the class was omitted.
    if idx < tokens.len()
        && let Ok(t) = parse_ttl(tokens[idx])
        && ttl.is_none()
        && class_was_explicit
    {
        ttl = Some(t);
        idx += 1;
    }

    // Record type
    if idx >= tokens.len() {
        return Err(ParseError::Syntax {
            line: line_num,
            message: "missing record type".into(),
        });
    }

    let rtype = parse_record_type(tokens[idx]).ok_or_else(|| ParseError::Syntax {
        line: line_num,
        message: format!("unknown record type: {}", tokens[idx]),
    })?;
    idx += 1;

    let rdata_tokens = tokens[idx..].to_vec();

    Ok((name, ttl, rclass, rtype, rdata_tokens))
}

pub(crate) fn split_masterfile_tokens(line: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = None;
    let mut quoted = false;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            start.get_or_insert(index);
            continue;
        }
        if ch == '"' {
            quoted = !quoted;
            start.get_or_insert(index);
            continue;
        }
        if ch.is_ascii_whitespace() && !quoted {
            if let Some(token_start) = start.take() {
                tokens.push(&line[token_start..index]);
            }
        } else {
            start.get_or_insert(index);
        }
    }
    if let Some(token_start) = start {
        tokens.push(&line[token_start..]);
    }
    tokens
}

/// Parse RDATA from tokens based on record type.
pub(crate) fn parse_rdata(
    rtype: RecordType,
    tokens: &[&str],
    origin: &DnsName,
) -> Result<RData, String> {
    if !rtype.is_zone_data_type() {
        return Err(format!(
            "RRTYPE {} is a query/meta or reserved code and cannot be stored as zone data",
            u16::from(rtype)
        ));
    }
    if tokens.first() == Some(&"\\#") {
        if tokens.len() < 2 {
            return Err("generic RDATA requires \\# length hex-data".into());
        }
        let expected_len: usize = tokens[1]
            .parse()
            .map_err(|_| "generic RDATA length must be a non-negative integer".to_string())?;
        if expected_len == 0 && tokens.len() == 2 {
            validate_generic_rdata(rtype, &[])?;
            return RData::from_generic(rtype, &[])
                .map_err(|error| format!("invalid generic {rtype} RDATA: {error}"));
        }
        if tokens.len() < 3 {
            return Err("generic RDATA requires hex-data for nonzero lengths".into());
        }
        // RFC 3597 §5: every word holds whole octets.
        if tokens[2..].iter().any(|word| word.len() % 2 != 0) {
            return Err(
                "each word of generic RDATA hex-data must contain an even number of digits".into(),
            );
        }
        let hex = tokens[2..].concat();
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("generic RDATA contains a non-hexadecimal digit".into());
        }
        let data = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "generic RDATA contains a non-hexadecimal digit".to_string())?;
        if data.len() != expected_len {
            return Err(format!(
                "generic RDATA length is {}, but {} bytes were provided",
                expected_len,
                data.len()
            ));
        }
        validate_generic_rdata(rtype, &data)?;
        // RFC 3597 §5: a known type keeps its meaning in generic form, so it
        // is stored as typed RDATA (CNAME chasing, glue and additional-section
        // processing match on the typed variants).
        return RData::from_generic(rtype, &data)
            .map_err(|error| format!("invalid generic {rtype} RDATA: {error}"));
    }

    match rtype {
        RecordType::Unknown(11) => parse_wks_rdata(tokens),
        RecordType::Unknown(29) => parse_loc_rdata(tokens),
        RecordType::Unknown(62) => parse_csync_rdata(tokens),
        RecordType::Unknown(3 | 4 | 7 | 8 | 9) => {
            if tokens.len() != 1 {
                return Err(format!("{} requires exactly one domain name", rtype));
            }
            let target = resolve_name(tokens[0], origin).map_err(|error| error.to_string())?;
            let mut data = Vec::with_capacity(target.wire_len());
            target.encode(&mut data);
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        RecordType::Unknown(14) => {
            if tokens.len() != 2 {
                return Err("MINFO requires exactly two domain names".into());
            }
            let mailbox = resolve_name(tokens[0], origin).map_err(|error| error.to_string())?;
            let error_mailbox =
                resolve_name(tokens[1], origin).map_err(|error| error.to_string())?;
            let mut data = Vec::with_capacity(mailbox.wire_len() + error_mailbox.wire_len());
            mailbox.encode(&mut data);
            error_mailbox.encode(&mut data);
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        RecordType::Unknown(17) => {
            if tokens.len() != 2 {
                return Err("RP requires exactly mailbox and TXT domain names".into());
            }
            let mailbox = resolve_name(tokens[0], origin).map_err(|error| error.to_string())?;
            let text_name = resolve_name(tokens[1], origin).map_err(|error| error.to_string())?;
            let mut data = Vec::with_capacity(mailbox.wire_len() + text_name.wire_len());
            mailbox.encode(&mut data);
            text_name.encode(&mut data);
            Ok(RData::Raw {
                type_code: 17,
                data,
            })
        }
        RecordType::A => {
            if tokens.len() != 1 {
                return Err("A requires exactly one IPv4 address".into());
            }
            let ip: Ipv4Addr = tokens[0].parse().map_err(|e| format!("{}", e))?;
            Ok(RData::A(ip))
        }
        RecordType::AAAA => {
            if tokens.len() != 1 {
                return Err("AAAA requires exactly one IPv6 address".into());
            }
            let ip: Ipv6Addr = tokens[0].parse().map_err(|e| format!("{}", e))?;
            Ok(RData::AAAA(ip))
        }
        RecordType::NS => {
            if tokens.len() != 1 {
                return Err("NS requires exactly one nameserver".into());
            }
            let name = resolve_name(tokens[0], origin).map_err(|e| format!("{}", e))?;
            Ok(RData::NS(name))
        }
        RecordType::CNAME => {
            if tokens.len() != 1 {
                return Err("CNAME requires exactly one canonical name".into());
            }
            let name = resolve_name(tokens[0], origin).map_err(|e| format!("{}", e))?;
            Ok(RData::CNAME(name))
        }
        RecordType::PTR => {
            if tokens.len() != 1 {
                return Err("PTR requires exactly one pointer name".into());
            }
            let name = resolve_name(tokens[0], origin).map_err(|e| format!("{}", e))?;
            Ok(RData::PTR(name))
        }
        RecordType::DNAME => {
            if tokens.len() != 1 {
                return Err("DNAME requires exactly one target domain name".into());
            }
            let target = resolve_name(tokens[0], origin).map_err(|error| error.to_string())?;
            let mut data = Vec::with_capacity(target.wire_len());
            target.encode(&mut data);
            validate_generic_rdata(rtype, &data)?;
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        RecordType::Unknown(35) => parse_naptr_rdata(&tokens.join(" "), origin),
        RecordType::Unknown(37) => parse_cert_rdata(tokens),
        RecordType::Unknown(256) => parse_uri_rdata(&tokens.join(" ")),
        RecordType::Unknown(61) => parse_openpgpkey_rdata(tokens),
        RecordType::Unknown(63) => parse_zonemd_rdata(tokens),
        RecordType::MX => {
            if tokens.len() != 2 {
                return Err("MX requires exactly preference and exchange".into());
            }
            let preference: u16 = tokens[0].parse().map_err(|e| format!("{}", e))?;
            let exchange = resolve_name(tokens[1], origin).map_err(|e| format!("{}", e))?;
            Ok(RData::MX {
                preference,
                exchange,
            })
        }
        RecordType::AFSDB => {
            if tokens.len() != 2 {
                return Err("AFSDB requires exactly subtype and hostname".into());
            }
            let subtype: u16 = tokens[0].parse().map_err(|e| format!("{}", e))?;
            let hostname = resolve_name(tokens[1], origin).map_err(|e| format!("{}", e))?;
            Ok(RData::AFSDB { subtype, hostname })
        }
        RecordType::RT => {
            if tokens.len() != 2 {
                return Err("RT requires exactly preference and intermediate host".into());
            }
            let preference: u16 = tokens[0].parse().map_err(|e| format!("{e}"))?;
            let intermediate_host = resolve_name(tokens[1], origin).map_err(|e| e.to_string())?;
            Ok(RData::RT {
                preference,
                intermediate_host,
            })
        }
        RecordType::X25 => {
            // A character-string, quoted or not: BIND writes it in quotes.
            let fields = parse_txt_rdata(&tokens.join(" "))?;
            let [address] = <[Vec<u8>; 1]>::try_from(fields)
                .map_err(|_| "X25 requires exactly one PSDN address".to_string())?;
            crate::protocol::rdata::validate_x25_address(&address).map_err(str::to_string)?;
            Ok(RData::X25(address))
        }
        RecordType::ISDN => {
            if !(1..=2).contains(&tokens.len()) {
                return Err("ISDN requires an address and an optional subaddress".into());
            }
            let fields = parse_txt_rdata(&tokens.join(" "))?;
            if fields.len() != tokens.len() {
                return Err("ISDN requires an address and an optional subaddress".into());
            }
            let address = fields[0].clone();
            crate::protocol::rdata::validate_isdn_address(&address).map_err(str::to_string)?;
            let subaddress = fields.get(1).cloned();
            if let Some(value) = &subaddress {
                crate::protocol::rdata::validate_isdn_subaddress(value).map_err(str::to_string)?;
            }
            Ok(RData::ISDN {
                address,
                subaddress,
            })
        }
        RecordType::SOA => {
            if tokens.len() != 7 {
                return Err(
                    "SOA requires exactly mname rname serial refresh retry expire minimum".into(),
                );
            }
            let mname = resolve_name(tokens[0], origin).map_err(|e| format!("{}", e))?;
            let rname = resolve_name(tokens[1], origin).map_err(|e| format!("{}", e))?;
            let serial: u32 = tokens[2].parse().map_err(|e| format!("{}", e))?;
            let refresh: u32 = parse_ttl(tokens[3]).map_err(|e| e.to_string())?;
            let retry: u32 = parse_ttl(tokens[4]).map_err(|e| e.to_string())?;
            let expire: u32 = parse_ttl(tokens[5]).map_err(|e| e.to_string())?;
            let minimum: u32 = parse_ttl(tokens[6]).map_err(|e| e.to_string())?;
            Ok(RData::SOA(SoaData {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            }))
        }
        RecordType::TXT => {
            // The tokenizer keeps quoted whitespace inside one token, so
            // joining with one space preserves every string boundary.
            let data = parse_txt_rdata(&tokens.join(" "))
                .map_err(|error| format!("invalid TXT character-strings: {error}"))?;
            Ok(RData::TXT(data))
        }
        RecordType::HINFO => {
            let fields = parse_txt_rdata(&tokens.join(" "))?;
            if fields.len() != 2 {
                return Err("HINFO requires CPU and OS character strings".into());
            }
            Ok(RData::HINFO {
                cpu: fields[0].clone(),
                os: fields[1].clone(),
            })
        }
        RecordType::Unknown(44) => parse_sshfp_rdata(tokens),
        RecordType::Unknown(52) | RecordType::Unknown(53) => parse_tlsa_rdata(rtype, tokens),
        RecordType::NSEC => {
            if tokens.len() < 2 {
                return Err("NSEC requires next-domain-name and at least one type".into());
            }
            let next = resolve_name(tokens[0], origin).map_err(|e| e.to_string())?;
            let mut data = Vec::new();
            next.encode(&mut data);
            data.extend_from_slice(&encode_type_bitmaps(&tokens[1..], false)?);
            validate_generic_rdata(rtype, &data)?;
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        RecordType::NSEC3 => {
            if tokens.len() < 5 {
                return Err("NSEC3 requires algorithm flags iterations salt next-hash".into());
            }
            let algorithm = tokens[0]
                .parse::<u8>()
                .map_err(|_| "NSEC3 algorithm must be an unsigned integer".to_string())?;
            let flags = tokens[1]
                .parse::<u8>()
                .map_err(|_| "NSEC3 flags must be an unsigned integer".to_string())?;
            let iterations = tokens[2]
                .parse::<u16>()
                .map_err(|_| "NSEC3 iterations must be an unsigned integer".to_string())?;
            let salt = if tokens[3] == "-" {
                Vec::new()
            } else {
                decode_hex(tokens[3])?
            };
            let next_hash = decode_base32hex(tokens[4])?;
            if salt.len() > u8::MAX as usize || next_hash.len() > u8::MAX as usize {
                return Err("NSEC3 salt and next-hash lengths must fit in one octet".into());
            }
            let mut data = Vec::with_capacity(6 + salt.len() + next_hash.len());
            data.extend_from_slice(&[algorithm, flags]);
            data.extend_from_slice(&iterations.to_be_bytes());
            data.push(salt.len() as u8);
            data.extend_from_slice(&salt);
            data.push(next_hash.len() as u8);
            data.extend_from_slice(&next_hash);
            data.extend_from_slice(&encode_type_bitmaps(&tokens[5..], true)?);
            validate_generic_rdata(rtype, &data)?;
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        RecordType::Unknown(51) => {
            if tokens.len() != 4 {
                return Err("NSEC3PARAM requires algorithm flags iterations salt".into());
            }
            let algorithm = tokens[0]
                .parse::<u8>()
                .map_err(|_| "NSEC3PARAM algorithm must be an unsigned integer".to_string())?;
            let flags = tokens[1]
                .parse::<u8>()
                .map_err(|_| "NSEC3PARAM flags must be an unsigned integer".to_string())?;
            if flags != 0 {
                return Err("NSEC3PARAM flags are reserved and must be zero".into());
            }
            let iterations = tokens[2]
                .parse::<u16>()
                .map_err(|_| "NSEC3PARAM iterations must be an unsigned integer".to_string())?;
            let salt = if tokens[3] == "-" {
                Vec::new()
            } else {
                decode_hex(tokens[3])?
            };
            if salt.len() > u8::MAX as usize {
                return Err("NSEC3PARAM salt length must fit in one octet".into());
            }
            let mut data = Vec::with_capacity(5 + salt.len());
            data.push(algorithm);
            data.push(flags);
            data.extend_from_slice(&iterations.to_be_bytes());
            data.push(salt.len() as u8);
            data.extend_from_slice(&salt);
            Ok(RData::Raw {
                type_code: 51,
                data,
            })
        }
        RecordType::SRV => {
            if tokens.len() != 4 {
                return Err("SRV requires priority weight port target".into());
            }
            let priority: u16 = tokens[0].parse().map_err(|e| format!("{}", e))?;
            let weight: u16 = tokens[1].parse().map_err(|e| format!("{}", e))?;
            let port: u16 = tokens[2].parse().map_err(|e| format!("{}", e))?;
            let target = resolve_name(tokens[3], origin).map_err(|e| format!("{}", e))?;
            Ok(RData::SRV(SrvData {
                priority,
                weight,
                port,
                target,
            }))
        }
        RecordType::SVCB | RecordType::HTTPS => parse_svcb_rdata(rtype, tokens, origin),
        RecordType::CAA => {
            if tokens.len() != 3 {
                return Err("CAA requires exactly flags tag value".into());
            }
            let flags: u8 = tokens[0].parse().map_err(|e| format!("{}", e))?;
            crate::protocol::rdata::validate_caa_flags(flags)?;
            crate::protocol::rdata::validate_caa_tag(tokens[1])?;
            let tag = tokens[1].to_string();
            // The CAA value is the rest of the RDATA, not a 255-octet
            // character-string, but it uses the same quoting and escapes.
            let mut parsed_value =
                crate::protocol::character_string::parse_presentation_strings_up_to(
                    tokens[2],
                    u16::MAX as usize,
                )?;
            if parsed_value.len() != 1 {
                return Err("CAA value must be one presentation string".into());
            }
            let value = parsed_value.pop().expect("one parsed CAA value").octets;
            crate::protocol::rdata::validate_caa_value(&tag, &value)?;
            Ok(RData::CAA(CaaData { flags, tag, value }))
        }
        RecordType::DNSKEY | RecordType::Unknown(60) => {
            if tokens.len() < 4 {
                return Err("DNSKEY/CDNSKEY requires flags protocol algorithm public-key".into());
            }
            let flags: u16 = tokens[0]
                .parse()
                .map_err(|_| "DNSKEY flags must be an unsigned integer".to_string())?;
            let protocol: u8 = tokens[1]
                .parse()
                .map_err(|_| "DNSKEY protocol must be an unsigned integer".to_string())?;
            if protocol != 3 {
                return Err("DNSKEY protocol must be 3".into());
            }
            let algorithm: u8 = tokens[2]
                .parse()
                .map_err(|_| "DNSKEY algorithm must be an unsigned integer".to_string())?;
            let is_cdnskey_delete = rtype == RecordType::Unknown(60)
                && flags == 0
                && protocol == 3
                && algorithm == 0
                // RFC 8078 §4 writes the key as 0; dig and BIND write its Base64.
                && matches!(tokens[3..], ["0" | "AA=="]);
            if rtype == RecordType::Unknown(60) && algorithm == 0 && !is_cdnskey_delete {
                return Err("CDNSKEY algorithm 0 is valid only for the exact delete signal".into());
            }
            let public_key = if is_cdnskey_delete {
                vec![0]
            } else {
                BASE64
                    .decode(tokens[3..].concat())
                    .map_err(|_| "DNSKEY public key is not valid base64".to_string())?
            };
            let mut data = Vec::with_capacity(4 + public_key.len());
            data.extend_from_slice(&flags.to_be_bytes());
            data.push(protocol);
            data.push(algorithm);
            data.extend_from_slice(&public_key);
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        RecordType::DS | RecordType::Unknown(59) => {
            if tokens.len() < 4 {
                return Err("DS requires key-tag algorithm digest-type digest".into());
            }
            let key_tag: u16 = tokens[0]
                .parse()
                .map_err(|_| "DS key-tag must be an unsigned integer".to_string())?;
            let algorithm: u8 = tokens[1]
                .parse()
                .map_err(|_| "DS algorithm must be an unsigned integer".to_string())?;
            let digest_type: u8 = tokens[2]
                .parse()
                .map_err(|_| "DS digest-type must be an unsigned integer".to_string())?;
            let is_cds_delete = rtype == RecordType::Unknown(59)
                && key_tag == 0
                && algorithm == 0
                && digest_type == 0
                && matches!(tokens[3..], ["0" | "00"]);
            if rtype == RecordType::Unknown(59)
                && (algorithm == 0 || digest_type == 0)
                && !is_cds_delete
            {
                return Err(
                    "CDS zero algorithm/digest fields are valid only for the exact delete signal"
                        .into(),
                );
            }
            let digest = if is_cds_delete {
                vec![0]
            } else {
                decode_hex(&tokens[3..].concat())?
            };
            let expected_len = match digest_type {
                1 => Some(20),
                2 => Some(32),
                4 => Some(48),
                _ => None,
            };
            if expected_len.is_some_and(|len| digest.len() != len) {
                return Err(format!(
                    "DS digest type {digest_type} requires {} bytes",
                    expected_len.unwrap()
                ));
            }
            let mut data = Vec::with_capacity(4 + digest.len());
            data.extend_from_slice(&key_tag.to_be_bytes());
            data.push(algorithm);
            data.push(digest_type);
            data.extend_from_slice(&digest);
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        RecordType::RRSIG => {
            if tokens.len() < 9 {
                return Err("RRSIG requires type-covered algorithm labels original-ttl expiration inception key-tag signer signature".into());
            }
            let covered = parse_record_type(tokens[0])
                .ok_or_else(|| format!("unknown RRSIG covered type: {}", tokens[0]))?;
            let algorithm: u8 = tokens[1]
                .parse()
                .map_err(|_| "RRSIG algorithm must be an unsigned integer".to_string())?;
            let labels: u8 = tokens[2]
                .parse()
                .map_err(|_| "RRSIG labels must be an unsigned integer".to_string())?;
            let original_ttl = parse_ttl(tokens[3])?;
            let expiration = parse_dnssec_time(tokens[4])?;
            let inception = parse_dnssec_time(tokens[5])?;
            let key_tag: u16 = tokens[6]
                .parse()
                .map_err(|_| "RRSIG key-tag must be an unsigned integer".to_string())?;
            let signer = resolve_name(tokens[7], origin).map_err(|e| e.to_string())?;
            let mut signer_wire = Vec::new();
            signer.encode(&mut signer_wire);
            let signature = BASE64
                .decode(tokens[8..].concat())
                .map_err(|_| "RRSIG signature is not valid base64".to_string())?;
            let mut data = Vec::with_capacity(18 + signer_wire.len() + signature.len());
            data.extend_from_slice(&u16::from(covered).to_be_bytes());
            data.push(algorithm);
            data.push(labels);
            data.extend_from_slice(&original_ttl.to_be_bytes());
            data.extend_from_slice(&expiration.to_be_bytes());
            data.extend_from_slice(&inception.to_be_bytes());
            data.extend_from_slice(&key_tag.to_be_bytes());
            data.extend_from_slice(&signer_wire);
            data.extend_from_slice(&signature);
            validate_generic_rdata(rtype, &data)?;
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        _ => Err(format!(
            "{rtype} RDATA has no text form here: write it as \\# length hex-data (RFC 3597)"
        )),
    }
}

/// Parse RFC 1035 WKS presentation data: IPv4 address, IP protocol number or
/// mnemonic, then zero or more service port numbers or IANA service mnemonics.
fn parse_wks_rdata(tokens: &[&str]) -> Result<RData, String> {
    if tokens.len() < 2 {
        return Err("WKS requires an IPv4 address and IP protocol number".into());
    }
    let address: Ipv4Addr = tokens[0]
        .parse()
        .map_err(|error| format!("invalid WKS IPv4 address: {error}"))?;
    let protocol = resolve_wks_protocol(tokens[1])?;
    let mut ports = Vec::with_capacity(tokens.len().saturating_sub(2));
    for token in &tokens[2..] {
        let port = resolve_wks_port(token, protocol)?;
        ports.push(port);
    }

    let bitmap_len = ports
        .iter()
        .map(|port| usize::from(*port) / 8 + 1)
        .max()
        .unwrap_or(0);
    let mut data = Vec::with_capacity(5 + bitmap_len);
    data.extend_from_slice(&address.octets());
    data.push(protocol);
    data.resize(5 + bitmap_len, 0);
    for port in ports {
        let index = usize::from(port) / 8;
        let bit = 7 - (port % 8);
        data[5 + index] |= 1 << bit;
    }
    Ok(RData::Raw {
        type_code: 11,
        data,
    })
}

/// Parse RFC 1876 LOC presentation data into its fixed 16-octet wire form.
fn parse_loc_rdata(tokens: &[&str]) -> Result<RData, String> {
    if tokens.len() < 5 {
        return Err("LOC requires latitude, longitude, and altitude".into());
    }
    let (latitude, next) = parse_loc_angle(tokens, 0, 90, "latitude", 'N', 'S')?;
    let (longitude, next) = parse_loc_angle(tokens, next, 180, "longitude", 'E', 'W')?;
    let altitude = tokens
        .get(next)
        .ok_or_else(|| "LOC requires altitude".to_string())?;
    // The routines of RFC 1876 read a plus sign before the altitude only.
    let unsigned = altitude
        .strip_prefix('+')
        .filter(|value| !value.starts_with('-'))
        .unwrap_or(altitude);
    let altitude_cm = parse_loc_measure(unsigned, "altitude")?;
    if !(-10_000_000..=4_284_967_295).contains(&altitude_cm) {
        return Err("LOC altitude must be between -100000 and 42849672.95 meters".into());
    }
    let mut size = 100u64; // RFC default: 1 meter
    let mut horizontal = 1_000_000u64; // RFC default: 10000 meters
    let mut vertical = 1_000u64; // RFC default: 10 meters
    let measures = [&mut size, &mut horizontal, &mut vertical];
    for (offset, slot) in measures.into_iter().enumerate() {
        if let Some(value) = tokens.get(next + 1 + offset) {
            *slot = parse_loc_measure(value, "size/precision")? as u64;
        }
    }
    if tokens.len() > next + 4 {
        return Err("LOC has more than seven measurement fields".into());
    }
    let altitude_wire = u32::try_from(10_000_000i64 + altitude_cm)
        .map_err(|_| "LOC altitude cannot be represented on the wire")?;
    let mut data = Vec::with_capacity(16);
    data.extend_from_slice(&[
        0,
        encode_loc_precision(size)?,
        encode_loc_precision(horizontal)?,
        encode_loc_precision(vertical)?,
    ]);
    data.extend_from_slice(&latitude.to_be_bytes());
    data.extend_from_slice(&longitude.to_be_bytes());
    data.extend_from_slice(&altitude_wire.to_be_bytes());
    Ok(RData::Raw {
        type_code: 29,
        data,
    })
}

/// Parse RFC 7477 CSYNC presentation data into its serial, flags, and type bitmap.
fn parse_csync_rdata(tokens: &[&str]) -> Result<RData, String> {
    if tokens.len() < 2 {
        return Err("CSYNC requires SOA serial and flags".into());
    }
    let serial = tokens[0]
        .parse::<u32>()
        .map_err(|_| "CSYNC SOA serial must be an unsigned 32-bit integer".to_string())?;
    let flags = tokens[1]
        .parse::<u16>()
        .map_err(|_| "CSYNC flags must be an unsigned 16-bit integer".to_string())?;
    if flags & !0x0003 != 0 {
        return Err("CSYNC has reserved flag bits set".into());
    }
    // No type is a valid bitmap: it asks the parent for nothing. BIND takes it.
    let bitmap = encode_type_bitmaps(&tokens[2..], true)?;
    let mut data = Vec::with_capacity(6 + bitmap.len());
    data.extend_from_slice(&serial.to_be_bytes());
    data.extend_from_slice(&flags.to_be_bytes());
    data.extend_from_slice(&bitmap);
    validate_generic_rdata(RecordType::Unknown(62), &data)?;
    Ok(RData::Raw {
        type_code: 62,
        data,
    })
}

fn parse_loc_angle(
    tokens: &[&str],
    start: usize,
    max_degrees: u32,
    label: &str,
    positive: char,
    negative: char,
) -> Result<(u32, usize), String> {
    let degrees = tokens
        .get(start)
        .ok_or_else(|| format!("LOC {label} degrees are missing"))?
        .parse::<u32>()
        .map_err(|_| format!("LOC {label} degrees must be an unsigned integer"))?;
    let is_direction = |value: &str| {
        value.eq_ignore_ascii_case(&positive.to_string())
            || value.eq_ignore_ascii_case(&negative.to_string())
    };
    let (minutes, seconds_text, direction, consumed) = match tokens.get(start + 1) {
        Some(value) if is_direction(value) => (0, "0", *value, 2),
        Some(value) => {
            let minutes = value
                .parse::<u32>()
                .map_err(|_| format!("LOC {label} minutes must be an unsigned integer"))?;
            match tokens.get(start + 2) {
                Some(direction) if is_direction(direction) => (minutes, "0", *direction, 3),
                Some(seconds) => (
                    minutes,
                    *seconds,
                    *tokens
                        .get(start + 3)
                        .ok_or_else(|| format!("LOC {label} direction is missing"))?,
                    4,
                ),
                None => return Err(format!("LOC {label} direction is missing")),
            }
        }
        None => return Err(format!("LOC {label} direction is missing")),
    };
    let seconds = parse_loc_fixed(seconds_text, 3, label)?;
    if degrees > max_degrees || minutes > 59 || seconds >= 60_000 {
        return Err(format!(
            "LOC {label} is outside its legal degree/minute/second range"
        ));
    }
    if degrees == max_degrees && (minutes != 0 || seconds != 0) {
        return Err(format!(
            "LOC {label} at {max_degrees} degrees cannot have minutes or seconds"
        ));
    }
    let magnitude = degrees * 3_600_000 + minutes * 60_000 + seconds as u32;
    let direction = direction.to_ascii_uppercase();
    let positive_direction = direction == positive.to_string();
    if !positive_direction && direction != negative.to_string() {
        return Err(format!(
            "LOC {label} direction must be {positive} or {negative}"
        ));
    }
    let base = 1u32 << 31;
    let encoded = if positive_direction {
        base + magnitude
    } else {
        base - magnitude
    };
    Ok((encoded, start + consumed))
}

fn parse_loc_fixed(value: &str, fractional_digits: usize, label: &str) -> Result<u64, String> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    // `.5` is 0.5, as in the conversion routines of RFC 1876 and in BIND.
    if (whole.is_empty() && fraction.is_empty())
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.len() > fractional_digits
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!(
            "LOC {label} must be a decimal with at most {fractional_digits} fractional digits"
        ));
    }
    let scale = 10u64.pow(fractional_digits as u32);
    let integer = if whole.is_empty() {
        0
    } else {
        whole
            .parse::<u64>()
            .map_err(|_| format!("LOC {label} is outside its supported range"))?
    };
    let fractional = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().unwrap_or(0)
            * 10u64.pow((fractional_digits - fraction.len()) as u32)
    };
    integer
        .checked_mul(scale)
        .and_then(|value| value.checked_add(fractional))
        .ok_or_else(|| format!("LOC {label} is outside its supported range"))
}

fn parse_loc_measure(value: &str, label: &str) -> Result<i64, String> {
    let value = value.strip_suffix('m').unwrap_or(value);
    let (negative, magnitude) = value
        .strip_prefix('-')
        .map_or((false, value), |magnitude| (true, magnitude));
    let centimeters = i64::try_from(parse_loc_fixed(magnitude, 2, label)?)
        .map_err(|_| format!("LOC {label} is outside its supported range"))?;
    if negative {
        centimeters
            .checked_neg()
            .ok_or_else(|| format!("LOC {label} is outside its supported range"))
    } else {
        Ok(centimeters)
    }
}

fn encode_loc_precision(centimeters: u64) -> Result<u8, String> {
    if centimeters > 9_000_000_000 {
        return Err("LOC size/precision must not exceed 90000000 meters".into());
    }
    let mut exponent = 0u8;
    while exponent < 9 && centimeters >= 10u64.pow(u32::from(exponent + 1)) {
        exponent += 1;
    }
    let base = centimeters / 10u64.pow(u32::from(exponent));
    Ok(((base.min(9) as u8) << 4) | exponent)
}

fn resolve_wks_protocol(value: &str) -> Result<u8, String> {
    if let Ok(number) = value.parse::<u8>() {
        return Ok(number);
    }
    WKS_IANA_REGISTRY
        .protocols
        .get(&value.to_ascii_lowercase())
        .copied()
        .ok_or_else(|| format!("unknown WKS IP protocol mnemonic: {value}"))
}

fn resolve_wks_port(value: &str, protocol: u8) -> Result<u16, String> {
    if let Ok(port) = value.parse::<u16>() {
        return Ok(port);
    }
    let name = value.to_ascii_lowercase();
    match WKS_IANA_REGISTRY
        .service_ports
        .get(&(protocol, name.clone()))
    {
        Some(Some(port)) => Ok(*port),
        Some(None) => Err(format!(
            "WKS service mnemonic '{value}' is ambiguous for IP protocol {protocol}; use a numeric port"
        )),
        None => Err(format!(
            "unknown WKS service mnemonic '{value}' for IP protocol {protocol}"
        )),
    }
}

/// SHA-1 (RFC 4255 §3.1.2) and SHA-256 (RFC 6594 §3.1.1).
const SSHFP_DIGESTS: [(u8, usize); 2] = [(1, 20), (2, 32)];
/// SHA-256 and SHA-512 (RFC 6698 §2.1.3, and RFC 8162 §2 for SMIMEA).
const TLSA_DIGESTS: [(u8, usize); 2] = [(1, 32), (2, 64)];

/// Checks for records that enter a zone from a zone file, the API or an UPDATE,
/// but not for rows already in PostgreSQL, which must keep loading.
///
/// The generic form of RFC 3597 skips `parse_sshfp_rdata` and
/// `parse_tlsa_rdata`, but the type keeps its rules (§5). BIND refuses SSHFP
/// with a fingerprint of the wrong length, and TLSA and SMIMEA without
/// association data, also on the wire: its secondaries would not take the zone.
pub(crate) fn validate_new_rdata(rtype: RecordType, rdata: &RData) -> Result<(), String> {
    match (rtype, rdata) {
        (RecordType::Unknown(44), RData::Raw { data, .. }) => {
            let [_, fingerprint_type, fingerprint @ ..] = data.as_slice() else {
                return Err("SSHFP requires algorithm, fingerprint type, and fingerprint".into());
            };
            validate_digest_length(*fingerprint_type, fingerprint, "SSHFP", &SSHFP_DIGESTS)
        }
        (RecordType::Unknown(52 | 53), RData::Raw { data, .. }) => {
            let [_, _, matching_type, association @ ..] = data.as_slice() else {
                return Err(
                    "TLSA/SMIMEA requires usage, selector, matching type, and association data"
                        .into(),
                );
            };
            validate_digest_length(*matching_type, association, "TLSA/SMIMEA", &TLSA_DIGESTS)
        }
        _ => Ok(()),
    }
}

fn parse_sshfp_rdata(tokens: &[&str]) -> Result<RData, String> {
    if tokens.len() < 3 {
        return Err(
            "SSHFP requires algorithm, fingerprint type, and hexadecimal fingerprint".into(),
        );
    }
    let algorithm = parse_u8(tokens[0], "SSHFP algorithm")?;
    let fingerprint_type = parse_u8(tokens[1], "SSHFP fingerprint type")?;
    // The hexadecimal text may contain whitespace, and BIND writes it so.
    let fingerprint = decode_hex(&tokens[2..].concat())?;
    validate_digest_length(fingerprint_type, &fingerprint, "SSHFP", &SSHFP_DIGESTS)?;
    let mut data = vec![algorithm, fingerprint_type];
    data.extend_from_slice(&fingerprint);
    Ok(RData::Raw {
        type_code: 44,
        data,
    })
}

fn parse_tlsa_rdata(rtype: RecordType, tokens: &[&str]) -> Result<RData, String> {
    if tokens.len() < 4 {
        return Err(
            "TLSA/SMIMEA requires usage, selector, matching type, and hexadecimal association data"
                .into(),
        );
    }
    let usage = parse_u8(tokens[0], "TLSA usage")?;
    let selector = parse_u8(tokens[1], "TLSA selector")?;
    let matching_type = parse_u8(tokens[2], "TLSA matching type")?;
    // RFC 6698 section 2.2: whitespace is allowed in the hexadecimal text.
    let association = decode_hex(&tokens[3..].concat())?;
    validate_digest_length(matching_type, &association, "TLSA/SMIMEA", &TLSA_DIGESTS)?;
    let mut data = vec![usage, selector, matching_type];
    data.extend_from_slice(&association);
    Ok(RData::Raw {
        type_code: u16::from(rtype),
        data,
    })
}

fn parse_u8(value: &str, field: &str) -> Result<u8, String> {
    value
        .parse::<u8>()
        .map_err(|_| format!("{field} must be an unsigned 8-bit integer"))
}

fn validate_digest_length(
    kind: u8,
    bytes: &[u8],
    field: &str,
    known_lengths: &[(u8, usize)],
) -> Result<(), String> {
    if bytes.is_empty() {
        return Err(format!("{field} fingerprint data must not be empty"));
    }
    if known_lengths
        .iter()
        .find(|(known_type, _)| *known_type == kind)
        .is_some_and(|(_, length)| *length != bytes.len())
    {
        return Err(format!(
            "{field} fingerprint length does not match type {kind}"
        ));
    }
    Ok(())
}

fn parse_svcb_rdata(rtype: RecordType, tokens: &[&str], origin: &DnsName) -> Result<RData, String> {
    if tokens.len() < 2 {
        return Err("SVCB/HTTPS requires priority and target name".into());
    }
    let priority = tokens[0]
        .parse::<u16>()
        .map_err(|_| "SVCB/HTTPS priority must be an unsigned 16-bit integer".to_string())?;
    if priority == 0 && tokens.len() > 2 {
        return Err(
            "SVCB/HTTPS AliasMode (priority 0) must not include SvcParams (RFC 9460 section 2.4.2)"
                .into(),
        );
    }
    let target = resolve_name(tokens[1], origin).map_err(|error| error.to_string())?;
    let mut params = std::collections::BTreeMap::<u16, Vec<u8>>::new();

    for token in &tokens[2..] {
        let (key_text, value_text) = token
            .split_once('=')
            .map_or((*token, None), |(key, value)| (key, Some(value)));
        let key = parse_svc_param_key(key_text)?;
        // RFC 9460 §2.1: the SvcParamValue is first decoded as a
        // char-string (Appendix A): quotes removed and escapes resolved.
        // Keys whose value is a list split the decoded octets afterwards
        // (Appendix A.1), so "\," and "\\" survive the first step.
        let value = value_text.map(decode_svc_param_char_string).transpose()?;
        let value = match key {
            0 => {
                let value = value.ok_or_else(|| {
                    "SVCB mandatory requires a comma-separated key list".to_string()
                })?;
                let mut keys = split_svc_value_list(&value)?
                    .iter()
                    .map(|item| {
                        std::str::from_utf8(item)
                            .map_err(|_| "SVCB mandatory key must be ASCII".to_string())
                            .and_then(parse_svc_param_key)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                keys.sort_unstable();
                if keys.is_empty() || keys.contains(&0) {
                    return Err("SVCB mandatory must list one or more other keys".into());
                }
                if keys.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err("SVCB mandatory must not repeat a key".into());
                }
                keys.into_iter().flat_map(u16::to_be_bytes).collect()
            }
            1 => {
                let value = value
                    .ok_or_else(|| "SVCB alpn requires one or more protocol IDs".to_string())?;
                let mut wire = Vec::new();
                for id in split_svc_value_list(&value)? {
                    if id.len() > u8::MAX as usize {
                        return Err("SVCB alpn IDs must contain 1 to 255 bytes".into());
                    }
                    wire.push(id.len() as u8);
                    wire.extend_from_slice(&id);
                }
                wire
            }
            2 | 8 => {
                if value.is_some_and(|value| !value.is_empty()) {
                    let name = if key == 2 { "no-default-alpn" } else { "ohttp" };
                    return Err(format!("SVCB {name} does not take a value"));
                }
                Vec::new()
            }
            3 => {
                let value = value.ok_or_else(|| "SVCB port requires a value".to_string())?;
                if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                    return Err("SVCB port must be an integer from 0 to 65535".into());
                }
                let port = std::str::from_utf8(&value)
                    .expect("ASCII digits")
                    .parse::<u16>()
                    .map_err(|_| "SVCB port must be an integer from 0 to 65535".to_string())?;
                port.to_be_bytes().to_vec()
            }
            4 | 6 => {
                let value = value.ok_or_else(|| {
                    if key == 4 {
                        "SVCB ipv4hint requires one or more addresses".to_string()
                    } else {
                        "SVCB ipv6hint requires one or more addresses".to_string()
                    }
                })?;
                let mut wire = Vec::new();
                for address in split_svc_value_list(&value)? {
                    let address = std::str::from_utf8(&address)
                        .map_err(|_| "SVCB address hint must be ASCII".to_string())?;
                    if key == 4 {
                        let address = address
                            .parse::<Ipv4Addr>()
                            .map_err(|_| format!("invalid SVCB IPv4 hint: {address}"))?;
                        wire.extend_from_slice(&address.octets());
                    } else {
                        let address = address
                            .parse::<Ipv6Addr>()
                            .map_err(|_| format!("invalid SVCB IPv6 hint: {address}"))?;
                        wire.extend_from_slice(&address.octets());
                    }
                }
                wire
            }
            5 => {
                let value = value.ok_or_else(|| "SVCB ech requires a base64 value".to_string())?;
                BASE64
                    .decode(&value)
                    .map_err(|_| "SVCB ech value must be valid base64".to_string())?
            }
            9 => {
                let value = value.ok_or_else(|| {
                    "SVCB tls-supported-groups requires a comma-separated list".to_string()
                })?;
                let values = split_svc_value_list(&value)?;
                let mut groups = Vec::with_capacity(values.len());
                let mut seen_groups = std::collections::BTreeSet::new();
                for item in values {
                    if !item.iter().all(u8::is_ascii_digit) {
                        return Err("SVCB TLS group codepoints must use decimal digits only".into());
                    }
                    let group = std::str::from_utf8(&item)
                        .expect("ASCII digits")
                        .parse::<u16>()
                        .map_err(|_| {
                            "SVCB TLS group codepoints must be decimal integers from 0 to 65535"
                                .to_string()
                        })?;
                    if !seen_groups.insert(group) {
                        return Err("SVCB tls-supported-groups must not repeat a codepoint".into());
                    }
                    groups.push(group);
                }
                groups.into_iter().flat_map(u16::to_be_bytes).collect()
            }
            10 => {
                let value = value.unwrap_or_default();
                let mut wire = Vec::new();
                if !value.is_empty() {
                    for segment in split_svc_value_list(&value)? {
                        if segment.len() > u8::MAX as usize {
                            return Err("SVCB docpath segments must contain 1 to 255 octets".into());
                        }
                        wire.push(segment.len() as u8);
                        wire.extend_from_slice(&segment);
                    }
                }
                wire
            }
            // dohpath (7) and every other key: the decoded octets as they are.
            _ => value.unwrap_or_default(),
        };

        if params.insert(key, value).is_some() {
            return Err(format!("SVCB/HTTPS parameter {key_text} is repeated"));
        }
    }

    let mut param_wire = Vec::new();
    for (key, value) in params {
        let length = u16::try_from(value.len())
            .map_err(|_| format!("SVCB/HTTPS parameter {key} exceeds 65535 bytes"))?;
        param_wire.extend_from_slice(&key.to_be_bytes());
        param_wire.extend_from_slice(&length.to_be_bytes());
        param_wire.extend_from_slice(&value);
    }

    let mut wire = Vec::new();
    wire.extend_from_slice(&priority.to_be_bytes());
    target.encode(&mut wire);
    wire.extend_from_slice(&param_wire);
    RData::decode(rtype, &wire, 0, wire.len()).map_err(|error| error.to_string())
}

fn parse_svc_param_key(key: &str) -> Result<u16, String> {
    let key = match key {
        "mandatory" => 0,
        "alpn" => 1,
        "no-default-alpn" => 2,
        "port" => 3,
        "ipv4hint" => 4,
        "ech" => 5,
        "ipv6hint" => 6,
        "dohpath" => 7,
        "ohttp" => 8,
        "tls-supported-groups" => 9,
        "docpath" => 10,
        _ => {
            let number = key
                .strip_prefix("key")
                .ok_or_else(|| format!("unknown SVCB parameter key: {key}"))?;
            if number.is_empty()
                || (number.len() > 1 && number.starts_with('0'))
                || !number.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(format!("invalid SVCB parameter key: {key}"));
            }
            number
                .parse::<u16>()
                .map_err(|_| format!("invalid SVCB parameter key: {key}"))?
        }
    };
    if key == u16::MAX {
        return Err("SVCB parameter key 65535 is reserved".into());
    }
    Ok(key)
}

/// RFC 9460 Appendix A: decode one SvcParamValue as a char-string. A quoted
/// value may hold whitespace; `\DDD` and `\X` escapes are resolved. The
/// result may be longer than 255 octets.
fn decode_svc_param_char_string(value: &str) -> Result<Vec<u8>, String> {
    let mut strings = crate::protocol::character_string::parse_presentation_strings_up_to(
        value,
        u16::MAX as usize,
    )
    .map_err(|error| format!("invalid SVCB parameter value: {error}"))?;
    match strings.len() {
        0 => Ok(Vec::new()),
        1 => Ok(strings.pop().expect("one string").octets),
        _ => Err("an SVCB parameter value must be one character-string".into()),
    }
}

/// RFC 9460 Appendix A.1: split a char-string-decoded value list on commas.
/// In the decoded octets `\,` is a literal comma and `\\` a literal
/// backslash; any other backslash and any empty item are errors.
fn split_svc_value_list(value: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut items = Vec::new();
    let mut item = Vec::new();
    let mut index = 0;
    while index < value.len() {
        match value[index] {
            b'\\' => match value.get(index + 1) {
                Some(&escaped @ (b',' | b'\\')) => {
                    item.push(escaped);
                    index += 2;
                }
                _ => {
                    return Err(
                        "in an SVCB value list a backslash must escape a comma or a backslash"
                            .into(),
                    );
                }
            },
            b',' => {
                items.push(std::mem::take(&mut item));
                index += 1;
            }
            octet => {
                item.push(octet);
                index += 1;
            }
        }
    }
    items.push(item);
    if items.iter().any(Vec::is_empty) {
        return Err("SVCB comma-separated values must not be empty".into());
    }
    Ok(items)
}

/// Validate known RDATA even when its master-file representation is generic.
/// RFC 3597 changes the text syntax, not the type-specific wire requirements.
fn validate_generic_rdata(rtype: RecordType, data: &[u8]) -> Result<(), String> {
    use crate::dnssec::algorithms::{DNSKEY_PROTOCOL, DigestType};

    match rtype {
        RecordType::Unknown(29) => {
            if data.len() != 16 || data[0] != 0 {
                return Err("LOC RDATA must be 16 octets and use version 0".into());
            }
            for (field, value) in [
                ("size", data[1]),
                ("horizontal precision", data[2]),
                ("vertical precision", data[3]),
            ] {
                let base = value >> 4;
                let exponent = value & 0x0f;
                if base > 9 || exponent > 9 || (base == 0 && exponent != 0) {
                    return Err(format!("LOC {field} has an undefined precision encoding"));
                }
            }
            let latitude = u32::from_be_bytes(data[4..8].try_into().expect("fixed LOC length"));
            let longitude = u32::from_be_bytes(data[8..12].try_into().expect("fixed LOC length"));
            let base = 1u32 << 31;
            if latitude.abs_diff(base) > 90 * 3_600_000
                || longitude.abs_diff(base) > 180 * 3_600_000
            {
                return Err("LOC latitude or longitude is outside its legal range".into());
            }
            Ok(())
        }
        RecordType::Unknown(62) => {
            if data.len() < 6 {
                return Err("CSYNC RDATA requires a 6-octet header".into());
            }
            let flags = u16::from_be_bytes([data[4], data[5]]);
            if flags & !0x0003 != 0 {
                return Err("CSYNC has reserved flag bits set".into());
            }
            validate_type_bitmaps(&data[6..], true)
        }
        RecordType::Unknown(17) => {
            let mailbox_len = uncompressed_name_len(data, 0)?;
            let text_offset = mailbox_len;
            let text_len = uncompressed_name_len(data, text_offset)?;
            if mailbox_len + text_len != data.len() {
                return Err("RP RDATA must contain exactly two uncompressed domain names".into());
            }
            Ok(())
        }
        RecordType::Unknown(63) => {
            if data.len() < 18 {
                return Err(
                    "ZONEMD RDATA requires a 6-octet header and at least 12 digest octets".into(),
                );
            }
            match data[5] {
                1 if data.len() != 54 => {
                    Err("ZONEMD SHA-384 digest must be exactly 48 octets".into())
                }
                2 if data.len() != 70 => {
                    Err("ZONEMD SHA-512 digest must be exactly 64 octets".into())
                }
                _ => Ok(()),
            }
        }
        RecordType::Unknown(_) => Ok(()),
        RecordType::ANY | RecordType::OPT => {
            Err(format!("{} cannot be stored as a zone record", rtype))
        }
        RecordType::DNSKEY => {
            let key = crate::dnssec::algorithms::DnskeyData::from_rdata(data)
                .ok_or_else(|| "DNSKEY RDATA is shorter than its fixed fields".to_string())?;
            if key.protocol != DNSKEY_PROTOCOL || key.public_key.is_empty() {
                return Err("DNSKEY requires protocol 3 and non-empty public-key data".into());
            }
            Ok(())
        }
        RecordType::DS => {
            let ds = crate::dnssec::algorithms::DsData::from_rdata(data)
                .ok_or_else(|| "DS RDATA is shorter than its fixed fields".to_string())?;
            let expected = match ds.digest_type {
                DigestType::Sha1 => Some(20),
                DigestType::Sha256 => Some(32),
                DigestType::Sha384 => Some(48),
                DigestType::Unknown(_) => None,
            };
            if ds.digest.is_empty() || expected.is_some_and(|len| ds.digest.len() != len) {
                return Err("DS digest length does not match its digest type".into());
            }
            Ok(())
        }
        RecordType::RRSIG => {
            if data.len() < 19 {
                return Err("RRSIG RDATA is too short".into());
            }
            let signer_len = uncompressed_name_len(data, 18)?;
            if 18 + signer_len >= data.len() {
                return Err("RRSIG signature must not be empty".into());
            }
            Ok(())
        }
        RecordType::NSEC => {
            let name_len = uncompressed_name_len(data, 0)?;
            validate_type_bitmaps(&data[name_len..], false)
        }
        RecordType::NSEC3 => {
            if data.len() < 6 {
                return Err("NSEC3 RDATA is too short".into());
            }
            if data[1] & !1 != 0 {
                return Err("NSEC3 has reserved flag bits set".into());
            }
            let salt_len = data[4] as usize;
            let hash_len_at = 5usize
                .checked_add(salt_len)
                .ok_or_else(|| "NSEC3 salt length overflow".to_string())?;
            if hash_len_at >= data.len() {
                return Err("NSEC3 salt or next-hash length is truncated".into());
            }
            let hash_len = data[hash_len_at] as usize;
            let bitmap_at = hash_len_at + 1 + hash_len;
            if hash_len == 0 || bitmap_at > data.len() {
                return Err("NSEC3 next-hash field is empty or truncated".into());
            }
            if data[0] == 1 && hash_len != 20 {
                return Err("NSEC3 SHA-1 next-hash must be 20 bytes".into());
            }
            // RFC 5155 permits an empty bitmap for an empty non-terminal.
            validate_type_bitmaps(&data[bitmap_at..], true)
        }
        _ => crate::protocol::rdata::RData::decode(rtype, data, 0, data.len())
            .map(|_| ())
            .map_err(|err| format!("invalid {rtype} generic RDATA: {err}")),
    }
}

fn uncompressed_name_len(data: &[u8], start: usize) -> Result<usize, String> {
    let mut pos = start;
    let mut labels = 0usize;
    loop {
        let len = *data
            .get(pos)
            .ok_or_else(|| "truncated uncompressed domain name".to_string())?
            as usize;
        if len == 0 {
            return Ok(pos + 1 - start);
        }
        if len & 0xc0 != 0 || len > 63 {
            return Err("compressed or invalid label in DNSSEC domain name".into());
        }
        pos += 1 + len;
        if pos > data.len() {
            return Err("truncated label in DNSSEC domain name".into());
        }
        labels += 1;
        if labels > 127 {
            return Err("too many labels in DNSSEC domain name".into());
        }
    }
}

fn validate_type_bitmaps(data: &[u8], allow_empty: bool) -> Result<(), String> {
    if data.is_empty() && !allow_empty {
        return Err("DNSSEC type bitmaps must contain at least one window".into());
    }
    let mut pos = 0usize;
    let mut previous_window: Option<u8> = None;
    while pos < data.len() {
        if data.len() - pos < 2 {
            return Err("truncated DNSSEC type bitmap header".into());
        }
        let window = data[pos];
        let len = data[pos + 1] as usize;
        pos += 2;
        if len == 0 || len > 32 || data.len() - pos < len {
            return Err("invalid or truncated DNSSEC type bitmap block".into());
        }
        if previous_window.is_some_and(|previous| window <= previous) {
            return Err("DNSSEC type bitmap windows must be strictly increasing".into());
        }
        if data[pos + len - 1] == 0 {
            return Err("DNSSEC type bitmap block has a trailing zero octet".into());
        }
        previous_window = Some(window);
        pos += len;
    }
    Ok(())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() & 1 != 0 {
        return Err("hex data must contain an even number of digits".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "hex data contains a non-hexadecimal digit".into())
}

fn encode_type_bitmaps(tokens: &[&str], allow_empty: bool) -> Result<Vec<u8>, String> {
    if tokens.is_empty() {
        return if allow_empty {
            Ok(Vec::new())
        } else {
            Err("DNSSEC type bitmap must not be empty".into())
        };
    }
    let mut windows = std::collections::BTreeMap::<u8, Vec<u8>>::new();
    for token in tokens {
        let rtype = parse_record_type(token)
            .ok_or_else(|| format!("unknown DNSSEC bitmap record type: {token}"))?;
        let code = u16::from(rtype);
        if matches!(code, 41 | 255) {
            return Err(format!(
                "DNS pseudo-type {token} cannot appear in an NSEC type bitmap"
            ));
        }
        let window = (code / 256) as u8;
        let octet = usize::from((code % 256) / 8);
        let bitmap = windows.entry(window).or_default();
        bitmap.resize(bitmap.len().max(octet + 1), 0);
        bitmap[octet] |= 0x80 >> (code % 8);
    }
    let total_len: usize = windows.values().map(|bitmap| 2 + bitmap.len()).sum();
    let mut data = Vec::with_capacity(total_len);
    for (window, bitmap) in windows {
        data.push(window);
        data.push(bitmap.len() as u8);
        data.extend_from_slice(&bitmap);
    }
    Ok(data)
}

fn decode_base32hex(input: &str) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(input.len() * 5 / 8);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in input.bytes() {
        let value = match byte.to_ascii_uppercase() {
            b'0'..=b'9' => byte.to_ascii_uppercase() - b'0',
            b'A'..=b'V' => byte.to_ascii_uppercase() - b'A' + 10,
            _ => return Err("NSEC3 next-hash is not valid base32hex".into()),
        };
        accumulator = (accumulator << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push(((accumulator >> bits) & 0xff) as u8);
        }
        accumulator &= (1u32 << bits) - 1;
    }
    if bits > 0 && accumulator != 0 {
        return Err("NSEC3 next-hash has non-zero base32hex padding bits".into());
    }
    if output.is_empty() {
        return Err("NSEC3 next-hash must not be empty".into());
    }
    Ok(output)
}

/// Parse either the unsigned epoch form or the RFC 4034 YYYYMMDDHHMMSS form.
fn parse_dnssec_time(value: &str) -> Result<u32, String> {
    if let Ok(seconds) = value.parse::<u32>() {
        return Ok(seconds);
    }
    if value.len() != 14 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("DNSSEC time must be a 32-bit epoch or YYYYMMDDHHMMSS".into());
    }
    let part = |range: std::ops::Range<usize>| {
        value[range]
            .parse::<i64>()
            .map_err(|_| "invalid DNSSEC time".to_string())
    };
    let year = part(0..4)?;
    let month = part(4..6)?;
    let day = part(6..8)?;
    let hour = part(8..10)?;
    let minute = part(10..12)?;
    let second = part(12..14)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if day < 1 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return Err("DNSSEC time contains an invalid calendar date or time".into());
    }
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days_since_epoch = era * 146_097 + day_of_era - 719_468;
    let timestamp = days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second;
    u32::try_from(timestamp).map_err(|_| "DNSSEC time is outside the 32-bit epoch range".into())
}

/// Parse RFC 1035 master-file character-strings (TXT, HINFO, X25, ISDN) with the
/// grammar shared with the management API and the PostgreSQL loader.
fn parse_txt_rdata(text: &str) -> Result<Vec<Vec<u8>>, String> {
    crate::protocol::character_string::parse_zone_file_strings(text)
}

fn parse_naptr_rdata(text: &str, origin: &DnsName) -> Result<RData, String> {
    let mut rest = text.trim_start();
    let (order_text, after_order) = take_naptr_word(rest)?;
    rest = after_order.trim_start();
    let (preference_text, after_preference) = take_naptr_word(rest)?;
    let order = order_text
        .parse::<u16>()
        .map_err(|_| "NAPTR order must be an unsigned 16-bit integer".to_string())?;
    let preference = preference_text
        .parse::<u16>()
        .map_err(|_| "NAPTR preference must be an unsigned 16-bit integer".to_string())?;
    rest = after_preference.trim_start();

    let (flags, after_flags) = take_naptr_char_string(rest, "flags")?;
    let (services, after_services) = take_naptr_char_string(after_flags, "services")?;
    let (regexp, after_regexp) = take_naptr_char_string(after_services, "regexp")?;
    if flags.len() > u8::MAX as usize
        || services.len() > u8::MAX as usize
        || regexp.len() > u8::MAX as usize
    {
        return Err("NAPTR character strings must not exceed 255 octets".into());
    }
    if !flags.is_empty() && !flags.iter().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err("NAPTR flags may contain only ASCII letters and digits".into());
    }

    let replacement_text = after_regexp.trim();
    if replacement_text.is_empty() || replacement_text.chars().any(char::is_whitespace) {
        return Err("NAPTR requires exactly one replacement domain name".into());
    }
    let replacement = resolve_name(replacement_text, origin).map_err(|error| error.to_string())?;
    if !regexp.is_empty() && !replacement.labels().is_empty() {
        return Err("NAPTR regexp and replacement must not both be non-empty".into());
    }

    let mut data = Vec::with_capacity(
        8 + flags.len() + services.len() + regexp.len() + replacement.wire_len(),
    );
    data.extend_from_slice(&order.to_be_bytes());
    data.extend_from_slice(&preference.to_be_bytes());
    for value in [&flags, &services, &regexp] {
        data.push(value.len() as u8);
        data.extend_from_slice(value);
    }
    replacement.encode(&mut data);
    Ok(RData::Raw {
        type_code: 35,
        data,
    })
}

fn parse_cert_rdata(tokens: &[&str]) -> Result<RData, String> {
    if tokens.len() < 4 {
        return Err(
            "CERT requires certificate type, key tag, algorithm, and Base64 certificate data"
                .into(),
        );
    }
    let cert_type = match tokens[0].to_ascii_uppercase().as_str() {
        "PKIX" => 1,
        "SPKI" => 2,
        "PGP" => 3,
        "IPKIX" => 4,
        "ISPKI" => 5,
        "IPGP" => 6,
        "ACPKIX" => 7,
        "IACPKIX" => 8,
        "URI" => 253,
        "OID" => 254,
        value => value.parse::<u16>().map_err(|_| {
            "CERT type must be a 16-bit number or a registered mnemonic".to_string()
        })?,
    };
    let key_tag = tokens[1]
        .parse::<u16>()
        .map_err(|_| "CERT key tag must be an unsigned 16-bit integer".to_string())?;
    let algorithm = tokens[2]
        .parse::<u8>()
        .map_err(|_| "CERT algorithm must be an unsigned 8-bit integer".to_string())?;
    let encoded = tokens[3..].concat();
    let certificate = BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| "CERT certificate data must be valid Base64".to_string())?;
    if certificate.is_empty() {
        return Err("CERT certificate data must not be empty".into());
    }
    let mut data = Vec::with_capacity(5 + certificate.len());
    data.extend_from_slice(&cert_type.to_be_bytes());
    data.extend_from_slice(&key_tag.to_be_bytes());
    data.push(algorithm);
    data.extend_from_slice(&certificate);
    Ok(RData::Raw {
        type_code: 37,
        data,
    })
}

fn parse_openpgpkey_rdata(tokens: &[&str]) -> Result<RData, String> {
    if tokens.is_empty() {
        return Err("OPENPGPKEY requires a Base64 transferable public key".into());
    }
    let key = BASE64
        .decode(tokens.concat())
        .map_err(|_| "OPENPGPKEY data must be valid Base64".to_string())?;
    if key.is_empty() {
        return Err("OPENPGPKEY data must not be empty".into());
    }
    Ok(RData::Raw {
        type_code: 61,
        data: key,
    })
}

fn parse_zonemd_rdata(tokens: &[&str]) -> Result<RData, String> {
    if tokens.len() < 4 {
        return Err("ZONEMD requires serial, scheme, hash algorithm, and digest".into());
    }
    let serial = tokens[0]
        .parse::<u32>()
        .map_err(|_| "ZONEMD serial must be an unsigned 32-bit integer".to_string())?;
    let scheme = tokens[1]
        .parse::<u8>()
        .map_err(|_| "ZONEMD scheme must be an unsigned 8-bit integer".to_string())?;
    let algorithm = tokens[2]
        .parse::<u8>()
        .map_err(|_| "ZONEMD hash algorithm must be an unsigned 8-bit integer".to_string())?;
    let digest = decode_hex(&tokens[3..].concat())?;
    if digest.len() < 12 {
        return Err("ZONEMD digest must be at least 12 octets".into());
    }
    match algorithm {
        1 if digest.len() != 48 => {
            return Err("ZONEMD SHA-384 digest must be exactly 48 octets".into());
        }
        2 if digest.len() != 64 => {
            return Err("ZONEMD SHA-512 digest must be exactly 64 octets".into());
        }
        _ => {}
    }
    let mut data = Vec::with_capacity(6 + digest.len());
    data.extend_from_slice(&serial.to_be_bytes());
    data.extend_from_slice(&[scheme, algorithm]);
    data.extend_from_slice(&digest);
    Ok(RData::Raw {
        type_code: 63,
        data,
    })
}

fn parse_uri_rdata(text: &str) -> Result<RData, String> {
    let mut rest = text.trim();
    let take_word = |input: &mut &str, label: &str| -> Result<u16, String> {
        let end = input.find(char::is_whitespace).unwrap_or(input.len());
        if end == 0 {
            return Err(format!(
                "URI requires priority, weight, and quoted target ({label})"
            ));
        }
        let value = input[..end]
            .parse::<u16>()
            .map_err(|_| format!("URI {label} must be an unsigned 16-bit integer"))?;
        *input = input[end..].trim_start();
        Ok(value)
    };
    let priority = take_word(&mut rest, "priority")?;
    let weight = take_word(&mut rest, "weight")?;
    let target = decode_uri_target(rest)?;
    let mut data = Vec::with_capacity(4 + target.len());
    data.extend_from_slice(&priority.to_be_bytes());
    data.extend_from_slice(&weight.to_be_bytes());
    data.extend_from_slice(&target);
    Ok(RData::Raw {
        type_code: 256,
        data,
    })
}

fn decode_uri_target(presentation: &str) -> Result<Vec<u8>, String> {
    let bytes = presentation.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err("URI target must be a non-empty quoted URI".into());
    }
    let mut target = Vec::with_capacity(bytes.len() - 2);
    let mut index = 1;
    while index < bytes.len() - 1 {
        if bytes[index] != b'\\' {
            target.push(bytes[index]);
            index += 1;
        } else if index + 1 >= bytes.len() - 1 {
            return Err("URI target has a trailing escape".into());
        } else if bytes[index + 1].is_ascii_digit() {
            if index + 3 >= bytes.len() - 1
                || !bytes[index + 1..index + 4].iter().all(u8::is_ascii_digit)
            {
                return Err(
                    "URI target decimal escape requires exactly three digits (\\DDD)".into(),
                );
            }
            let value = std::str::from_utf8(&bytes[index + 1..index + 4])
                .expect("decimal escape is ASCII")
                .parse::<u16>()
                .expect("decimal escape contains digits");
            if value > u8::MAX as u16 {
                return Err("URI target decimal escape must be between 000 and 255".into());
            }
            target.push(value as u8);
            index += 4;
        } else {
            target.push(bytes[index + 1]);
            index += 2;
        }
    }
    if target.is_empty() || target.len() > u16::MAX as usize - 4 {
        return Err("URI target must contain between 1 and 65531 octets".into());
    }
    let target_text =
        std::str::from_utf8(&target).map_err(|_| "URI target must be ASCII URI text")?;
    if !valid_absolute_uri(target_text) {
        return Err(
            "URI target must be a valid absolute URI with percent-encoded reserved characters"
                .into(),
        );
    }
    Ok(target)
}

fn valid_absolute_uri(uri: &str) -> bool {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return false;
    };
    let mut scheme_chars = scheme.chars();
    if !scheme_chars
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic())
        || !scheme_chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '-'))
    {
        return false;
    }
    let bytes = rest.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        if !(byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&byte)) {
            return false;
        }
        index += 1;
    }
    true
}

fn take_naptr_word(input: &str) -> Result<(&str, &str), String> {
    let end = input.find(char::is_whitespace).ok_or_else(|| {
        "NAPTR requires order, preference, three quoted strings, and replacement".to_string()
    })?;
    if end == 0 {
        return Err("NAPTR numeric fields must not be empty".into());
    }
    Ok((&input[..end], &input[end..]))
}

fn take_naptr_char_string<'a>(input: &'a str, field: &str) -> Result<(Vec<u8>, &'a str), String> {
    let input = input.trim_start();
    let Some(mut rest) = input.strip_prefix('"') else {
        return Err(format!("NAPTR {field} must be a quoted character-string"));
    };
    let mut output = Vec::new();
    let mut offset = 0;
    while offset < rest.len() {
        let ch = rest[offset..]
            .chars()
            .next()
            .expect("offset is within the string");
        if ch == '"' {
            rest = &rest[offset + 1..];
            if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
                return Err(format!("NAPTR {field} must be followed by whitespace"));
            }
            return Ok((output, rest));
        }
        if ch == '\\' {
            let escaped = &rest[offset + 1..];
            if escaped.is_empty() {
                return Err(format!("NAPTR {field} has a trailing escape"));
            }
            let bytes = escaped.as_bytes();
            if bytes[0].is_ascii_digit() {
                if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
                    return Err(format!(
                        "NAPTR {field} decimal escape requires exactly three digits (\\DDD)"
                    ));
                }
                let octet = std::str::from_utf8(&bytes[..3])
                    .expect("decimal escape is ASCII")
                    .parse::<u16>()
                    .expect("decimal escape contains digits");
                if octet > u8::MAX as u16 {
                    return Err(format!(
                        "NAPTR {field} decimal escape must be between 000 and 255"
                    ));
                }
                output.push(octet as u8);
                offset += 4;
            } else {
                let escaped_ch = escaped.chars().next().expect("escaped string is non-empty");
                let mut buffer = [0; 4];
                output.extend_from_slice(escaped_ch.encode_utf8(&mut buffer).as_bytes());
                offset += 1 + escaped_ch.len_utf8();
            }
            continue;
        }
        let mut buffer = [0; 4];
        output.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
        offset += ch.len_utf8();
    }
    Err(format!("NAPTR {field} has an unterminated quoted string"))
}

/// Return true when `name` ends with an unescaped `.` (RFC 1035 §5.1).
/// An odd number of backslashes before the trailing dot escapes the dot so it
/// stays part of the final relative label (`foo\.` is relative; `foo\\.` is
/// absolute).
fn has_unescaped_trailing_dot(name: &str) -> bool {
    if !name.ends_with('.') {
        return false;
    }
    let backslashes = name[..name.len() - 1]
        .bytes()
        .rev()
        .take_while(|&b| b == b'\\')
        .count();
    backslashes.is_multiple_of(2)
}

fn has_trailing_unescaped_backslash(name: &str) -> bool {
    let backslashes = name.bytes().rev().take_while(|&b| b == b'\\').count();
    !backslashes.is_multiple_of(2)
}

/// The text between the quotes of a token that is one quoted string, `None`
/// for a token without quotes.
fn quoted_text(token: &str) -> Result<Option<&str>, String> {
    let mut quotes = Vec::new();
    let mut escaped = false;
    for (index, ch) in token.char_indices() {
        match ch {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => quotes.push(index),
            _ => {}
        }
    }
    match quotes[..] {
        [] => Ok(None),
        [0, last] if last + 1 == token.len() => Ok(Some(&token[1..last])),
        _ => Err(format!(
            "a quote may only start or end a name; write \\\" for a literal quote: {token}"
        )),
    }
}

/// A name as a zone file writes it: RFC 1035 section 5.1 expresses labels as
/// character-strings, so it may be in quotes. Whitespace gets escaped to keep
/// the name one token.
fn unquote_name(token: &str) -> Result<Cow<'_, str>, String> {
    Ok(match quoted_text(token)? {
        None => Cow::Borrowed(token),
        Some(text) if !text.contains([' ', '\t']) => Cow::Borrowed(text),
        Some(text) => Cow::Owned(
            text.replace("\\ ", "\\032")
                .replace(' ', "\\032")
                .replace("\\\t", "\\009")
                .replace('\t', "\\009"),
        ),
    })
}

fn resolve_written_name(token: &str, origin: &DnsName) -> Result<DnsName, ParseError> {
    let name = unquote_name(token).map_err(|message| ParseError::Syntax { line: 0, message })?;
    resolve_name(&name, origin)
}

/// The RDATA of a type that has names and no character-strings, without the
/// quotes around names. The other types read their quotes themselves.
fn unquote_names(rtype: RecordType, tokens: Vec<&str>) -> Result<Vec<Cow<'_, str>>, String> {
    let has_names = matches!(
        rtype,
        RecordType::NS
            | RecordType::CNAME
            | RecordType::SOA
            | RecordType::PTR
            | RecordType::MX
            | RecordType::AFSDB
            | RecordType::RT
            | RecordType::SRV
            | RecordType::DNAME
            | RecordType::NSEC
            | RecordType::RRSIG
            | RecordType::Unknown(3 | 4 | 7 | 8 | 9 | 14 | 17)
    );
    if has_names {
        tokens.into_iter().map(unquote_name).collect()
    } else {
        Ok(tokens.into_iter().map(Cow::Borrowed).collect())
    }
}

/// The file name of `$INCLUDE`, a character-string.
fn included_file_name(token: &str) -> Result<String, String> {
    let mut strings = crate::protocol::character_string::parse_presentation_strings_up_to(
        token,
        u16::MAX as usize,
    )?;
    let name = strings.pop().ok_or("$INCLUDE requires a file name")?;
    String::from_utf8(name.octets).map_err(|_| "the file name is not valid UTF-8".to_string())
}

/// Resolve a name relative to the origin. Names ending with an unescaped "."
/// are absolute (RFC 1035 §5.1).
fn resolve_name(name: &str, origin: &DnsName) -> Result<DnsName, ParseError> {
    if name == "@" {
        return Ok(origin.clone());
    }
    if has_trailing_unescaped_backslash(name) {
        return Err(ParseError::Syntax {
            line: 0,
            message: format!("invalid name '{}': dangling backslash escape", name),
        });
    }
    if has_unescaped_trailing_dot(name) {
        DnsName::from_str(name).map_err(|e| ParseError::Syntax {
            line: 0,
            message: format!("invalid name '{}': {}", name, e),
        })
    } else {
        // Relative name: append origin without doubling the trailing dot when
        // the origin itself is the root zone `.` (WIRE-A-14).
        let full = if origin.is_root() {
            format!("{name}.")
        } else {
            format!("{name}.{}", origin.to_presentation())
        };
        DnsName::from_str(&full).map_err(|e| ParseError::Syntax {
            line: 0,
            message: format!("invalid name '{}': {}", full, e),
        })
    }
}

fn parse_class_opt(s: &str) -> Option<RecordClass> {
    let upper = s.to_ascii_uppercase();
    match upper.as_str() {
        "IN" => Some(RecordClass::IN),
        "CH" => Some(RecordClass::CH),
        "HS" => Some(RecordClass::HS),
        "ANY" => Some(RecordClass::ANY),
        // RFC 3597 §5 generic class syntax: CLASS<u16>.
        _ => upper
            .strip_prefix("CLASS")
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u16>().ok())
            .map(RecordClass::from),
    }
}

fn parse_record_type(s: &str) -> Option<RecordType> {
    let upper = s.to_uppercase();
    if let Some(code) = upper.strip_prefix("TYPE") {
        if code.is_empty() || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return code.parse::<u16>().ok().map(RecordType::from);
    }
    match upper.as_str() {
        "A" => Some(RecordType::A),
        "WKS" => Some(RecordType::Unknown(11)),
        "LOC" => Some(RecordType::Unknown(29)),
        "CSYNC" => Some(RecordType::Unknown(62)),
        "AAAA" => Some(RecordType::AAAA),
        "MD" => Some(RecordType::Unknown(3)),
        "MF" => Some(RecordType::Unknown(4)),
        "MB" => Some(RecordType::Unknown(7)),
        "MG" => Some(RecordType::Unknown(8)),
        "MR" => Some(RecordType::Unknown(9)),
        "MINFO" => Some(RecordType::Unknown(14)),
        "RP" => Some(RecordType::Unknown(17)),
        "NS" => Some(RecordType::NS),
        "CNAME" => Some(RecordType::CNAME),
        "SOA" => Some(RecordType::SOA),
        "PTR" => Some(RecordType::PTR),
        "MX" => Some(RecordType::MX),
        "AFSDB" => Some(RecordType::AFSDB),
        "X25" => Some(RecordType::X25),
        "ISDN" => Some(RecordType::ISDN),
        "RT" => Some(RecordType::RT),
        "TXT" => Some(RecordType::TXT),
        "HINFO" => Some(RecordType::HINFO),
        "SRV" => Some(RecordType::SRV),
        "CAA" => Some(RecordType::CAA),
        "DS" => Some(RecordType::DS),
        "DNSKEY" => Some(RecordType::DNSKEY),
        "RRSIG" => Some(RecordType::RRSIG),
        "NSEC" => Some(RecordType::NSEC),
        "NSEC3" => Some(RecordType::NSEC3),
        "SSHFP" => Some(RecordType::Unknown(44)),
        "TLSA" => Some(RecordType::Unknown(52)),
        "SMIMEA" => Some(RecordType::Unknown(53)),
        "DNAME" => Some(RecordType::DNAME),
        "NAPTR" => Some(RecordType::Unknown(35)),
        "CERT" => Some(RecordType::Unknown(37)),
        "CDS" => Some(RecordType::Unknown(59)),
        "CDNSKEY" => Some(RecordType::Unknown(60)),
        "OPENPGPKEY" => Some(RecordType::Unknown(61)),
        "ZONEMD" => Some(RecordType::Unknown(63)),
        "URI" => Some(RecordType::Unknown(256)),
        "SVCB" => Some(RecordType::SVCB),
        "HTTPS" => Some(RecordType::HTTPS),
        "NSEC3PARAM" => Some(RecordType::Unknown(51)),
        // Its RDATA is written in the generic form of RFC 3597.
        _ => IANA_TYPE_CODES.get(&upper).copied().map(RecordType::from),
    }
}

/// Parse a TTL value (supports bare seconds and BIND-style suffixes: 1h, 30m, etc.)
fn parse_ttl(s: &str) -> Result<u32, String> {
    // RFC 2181 §8 reserves the high bit and defines the largest TTL as
    // 2^31-1. Reject out-of-range input instead of silently changing it.
    const MAX_TTL: u32 = 2_147_483_647;

    if let Ok(n) = s.parse::<u32>() {
        return if n <= MAX_TTL {
            Ok(n)
        } else {
            Err(format!("TTL exceeds RFC 2181 maximum in '{}'", s))
        };
    }

    let mut total: u32 = 0;
    let mut current: u32 = 0;
    let mut component_has_digit = false;
    let mut saw_component = false;

    for ch in s.chars() {
        if ch.is_ascii_digit() {
            current = current
                .checked_mul(10)
                .and_then(|v| v.checked_add(ch.to_digit(10).unwrap()))
                .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;
            component_has_digit = true;
        } else {
            if !component_has_digit {
                return Err(format!("TTL suffix '{}' has no preceding number", ch));
            }
            let multiplier: u32 = match ch.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86400,
                'w' => 604800,
                _ => return Err(format!("invalid TTL suffix: {}", ch)),
            };
            let product = current
                .checked_mul(multiplier)
                .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;
            total = total
                .checked_add(product)
                .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;
            current = 0;
            component_has_digit = false;
            saw_component = true;
        }
    }
    if !component_has_digit && !saw_component {
        return Err(format!("TTL '{}' contains no numeric value", s));
    }
    total = total
        .checked_add(current)
        .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;

    if total > MAX_TTL {
        return Err(format!("TTL exceeds RFC 2181 maximum in '{}'", s));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_zone_source_read_stops_at_limit_plus_one_byte() {
        let source = vec![b'x'; 1024];
        let mut reader = std::io::Cursor::new(source);

        let error = read_bounded_text(&mut reader, 32).unwrap_err();

        assert_eq!(reader.position(), 33);
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("32 byte limit"));
    }

    #[test]
    fn deterministic_malformed_zone_corpus_never_panics() {
        let origin = DnsName::from_str("example.test").unwrap();
        let alphabet = b"@$ORIGINTTLIN1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ ;()\\\".*_+-:\t\n";
        let mut state = 0x8c3c_010c_b475_4c91u64;

        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let length = (state as usize) % 512;
            let mut input = String::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                input.push(alphabet[(state as usize) % alphabet.len()] as char);
            }

            let _ = parse_zone_str(&input, &origin);
        }
    }

    #[test]
    fn rp_rdata_requires_two_names_and_canonicalizes_both() {
        let origin = DnsName::from_str("example.com").unwrap();
        let parsed =
            parse_rdata(RecordType::Unknown(17), &["Hostmaster", "Contact"], &origin).unwrap();
        let expected = parse_rdata(
            RecordType::Unknown(17),
            &["hostmaster.example.com.", "contact.example.com."],
            &origin,
        )
        .unwrap();
        let RData::Raw {
            data: parsed_wire, ..
        } = parsed
        else {
            panic!("RP is raw name-pair data")
        };
        let RData::Raw {
            data: expected_wire,
            ..
        } = &expected
        else {
            panic!("RP is raw name-pair data")
        };
        assert_ne!(
            parsed_wire, *expected_wire,
            "master-file case is retained on ordinary wire data"
        );
        let parsed = RData::Raw {
            type_code: 17,
            data: parsed_wire,
        };
        let mut canonical = Vec::new();
        parsed.try_encode_canonical(&mut canonical).unwrap();
        let mut canonical_expected = Vec::new();
        expected
            .try_encode_canonical(&mut canonical_expected)
            .unwrap();
        assert_eq!(canonical, canonical_expected);
        assert!(parse_rdata(RecordType::Unknown(17), &["only.example."], &origin).is_err());
        assert!(
            parse_rdata(
                RecordType::Unknown(17),
                &["a.example.", "b.example.", "extra.example."],
                &origin
            )
            .is_err()
        );
        let RData::Raw { data, .. } = expected else {
            panic!("RP is raw name-pair data")
        };
        assert!(validate_generic_rdata(RecordType::Unknown(17), &data).is_ok());
        assert!(validate_generic_rdata(RecordType::Unknown(17), &[0]).is_err());
        let mut trailing = data;
        trailing.push(0);
        assert!(validate_generic_rdata(RecordType::Unknown(17), &trailing).is_err());
    }

    #[test]
    fn loc_rdata_matches_rfc_1876_encoding_defaults_and_bounds() {
        assert_eq!(encode_loc_precision(123).unwrap(), 0x12); // 1.23 m encodes at 1 m resolution.
        let loc = parse_rdata(
            RecordType::Unknown(29),
            &[
                "42", "21", "54", "N", "71", "6", "18", "W", "-24m", "30m", "10000m", "10m",
            ],
            &DnsName::root(),
        )
        .unwrap();
        let RData::Raw { data, .. } = &loc else {
            panic!("LOC uses its 16-octet RR format")
        };
        assert_eq!(
            data,
            &[
                0, 0x33, 0x16, 0x13, 0x89, 0x17, 0x2d, 0xd0, 0x70, 0xbe, 0x15, 0xf0, 0x00, 0x98,
                0x8d, 0x20
            ]
        );
        assert!(validate_generic_rdata(RecordType::Unknown(29), data).is_ok());
        let defaults = parse_rdata(
            RecordType::Unknown(29),
            &["42", "N", "71", "W", "0m"],
            &DnsName::root(),
        )
        .unwrap();
        let RData::Raw { data: defaults, .. } = defaults else {
            panic!("LOC uses raw RDATA")
        };
        assert_eq!(&defaults[..4], &[0, 0x12, 0x16, 0x13]);
        for invalid in [
            vec!["91", "N", "71", "W", "0m"],
            vec!["90", "0", "0.001", "N", "71", "W", "0m"],
            vec!["42", "60", "N", "71", "W", "0m"],
            vec!["42", "N", "181", "W", "0m"],
            vec!["42", "N", "71", "W", "42849672.96m"],
            vec!["42", "N", "71", "W", "0m", "1.001m"],
            vec!["42", "Q", "71", "W", "0m"],
        ] {
            assert!(
                parse_rdata(RecordType::Unknown(29), &invalid, &DnsName::root()).is_err(),
                "{invalid:?}"
            );
        }
        for (short, full) in [
            ("0 0 .5 N 0 0 .25 E .5 .5", "0 0 0.5 N 0 0 0.25 E 0.5 0.5"),
            ("0 N 0 E -.5m .01m", "0 N 0 E -0.5m 0.01m"),
            ("0 N 0 E +5.25m", "0 N 0 E 5.25m"),
        ] {
            let parse = |text: &str| {
                let tokens: Vec<_> = text.split(' ').collect();
                parse_rdata(RecordType::Unknown(29), &tokens, &DnsName::root())
            };
            assert_eq!(parse(short).unwrap(), parse(full).unwrap(), "{short}");
        }
        for invalid in ["+-5", "-+5", "++5", ".", "-", "+", "m", "0 +1", "0 ."] {
            let mut tokens = vec!["0", "N", "0", "E"];
            tokens.extend(invalid.split(' '));
            assert!(
                parse_rdata(RecordType::Unknown(29), &tokens, &DnsName::root()).is_err(),
                "{invalid}"
            );
        }
        assert!(validate_generic_rdata(RecordType::Unknown(29), &[0; 15]).is_err());
        let mut unsupported_version = data.clone();
        unsupported_version[0] = 1;
        assert!(validate_generic_rdata(RecordType::Unknown(29), &unsupported_version).is_err());
    }

    #[test]
    fn csync_rdata_matches_rfc_7477_example_and_rejects_reserved_values() {
        let parsed = parse_rdata(
            RecordType::Unknown(62),
            &["66", "3", "A", "NS", "AAAA"],
            &DnsName::root(),
        )
        .unwrap();
        let RData::Raw { type_code, data } = parsed else {
            panic!("CSYNC uses raw RFC 7477 RDATA")
        };
        assert_eq!(type_code, 62);
        assert_eq!(data, [0, 0, 0, 0x42, 0, 3, 0, 4, 0x60, 0, 0, 8]);
        assert!(validate_generic_rdata(RecordType::Unknown(62), &data).is_ok());
        for invalid in [
            vec!["4294967296", "0", "NS"],
            vec!["1", "65536", "NS"],
            vec!["1", "4", "NS"],
            vec!["1", "0", "OPT"],
            vec!["1", "0", "NOTATYPE"],
            vec!["1"],
        ] {
            assert!(
                parse_rdata(RecordType::Unknown(62), &invalid, &DnsName::root()).is_err(),
                "{invalid:?}"
            );
        }
        assert!(validate_generic_rdata(RecordType::Unknown(62), &[0; 8]).is_err());
        assert!(validate_generic_rdata(RecordType::Unknown(62), &[0; 5]).is_err());
        // A bitmap without types, in both forms.
        for tokens in [vec!["66", "3"], vec!["\\#", "6", "000000420003"]] {
            let parsed = parse_rdata(RecordType::Unknown(62), &tokens, &DnsName::root()).unwrap();
            assert!(
                matches!(parsed, RData::Raw { type_code: 62, ref data } if data == &[0, 0, 0, 0x42, 0, 3])
            );
        }
        let mut reserved_flag = data.clone();
        reserved_flag[5] = 4;
        assert!(validate_generic_rdata(RecordType::Unknown(62), &reserved_flag).is_err());
        let mut malformed_bitmap = data;
        malformed_bitmap[7] = 0;
        assert!(validate_generic_rdata(RecordType::Unknown(62), &malformed_bitmap).is_err());
    }

    #[test]
    fn parses_and_validates_svcb_and_https_master_file_rdata() {
        for rtype in [RecordType::SVCB, RecordType::HTTPS] {
            let valid = parse_rdata(
                rtype,
                &["1", ".", "alpn=h2,h3", "port=443", "ipv4hint=192.0.2.1"],
                &DnsName::from_str("example.com.").unwrap(),
            );
            assert!(valid.is_ok(), "{rtype}: {:?}", valid.err());
            // Under root origin `.`, relative TargetName resolves to `<name>.`
            // (RFC 1035 §5.1 / WIRE-A-14); malformed empty labels are rejected.
            let relative_under_root =
                parse_rdata(rtype, &["1", "svc.example.com"], &DnsName::root())
                    .expect("relative SVCB target under root origin must resolve");
            match relative_under_root {
                RData::SVCB(data) | RData::HTTPS(data) => {
                    assert_eq!(data.target.to_dotted(), "svc.example.com.");
                }
                _ => panic!("expected SVCB/HTTPS variant for {rtype}"),
            }
            assert!(parse_rdata(rtype, &["1", "svc..example.com."], &DnsName::root()).is_err());
            assert!(parse_rdata(rtype, &["1", ".", "port=70000"], &DnsName::root()).is_err());
            assert!(
                parse_rdata(
                    rtype,
                    &["1", ".", "port=443", "port=8443"],
                    &DnsName::root()
                )
                .is_err()
            );
            assert!(parse_rdata(rtype, &["1", ".", "no-default-alpn"], &DnsName::root()).is_err());
            assert!(parse_rdata(rtype, &["1", ".", "dohpath="], &DnsName::root()).is_err());
            assert!(
                parse_rdata(
                    rtype,
                    &["1", ".", "dohpath=/q\\032{?dns}"],
                    &DnsName::root()
                )
                .is_err()
            );
        }
        assert!(
            parse_rdata(
                RecordType::SVCB,
                &["1", ".", "alpn=h2", "dohpath=/dns-query{?dns}"],
                &DnsName::root(),
            )
            .is_ok()
        );
        let mandatory = parse_rdata(
            RecordType::HTTPS,
            &["1", ".", "mandatory=alpn,port", "alpn=h2", "port=443"],
            &DnsName::root(),
        );
        assert!(mandatory.is_ok(), "{:?}", mandatory.err());
        assert!(
            parse_rdata(
                RecordType::HTTPS,
                &["1", ".", "mandatory=port", "alpn=h2"],
                &DnsName::root(),
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::HTTPS,
                &["1", ".", "mandatory=port,port", "port=443"],
                &DnsName::root()
            )
            .is_err()
        );

        let tls_groups = parse_rdata(
            RecordType::HTTPS,
            &["1", ".", "tls-supported-groups=29,23"],
            &DnsName::root(),
        )
        .unwrap();
        let RData::HTTPS(data) = tls_groups else {
            panic!("expected HTTPS RDATA")
        };
        assert_eq!(data.params, vec![0, 9, 0, 4, 0, 29, 0, 23]);
        assert!(
            parse_rdata(
                RecordType::HTTPS,
                &["1", ".", "tls-supported-groups=29,29"],
                &DnsName::root(),
            )
            .is_err()
        );

        let docpath = parse_rdata(
            RecordType::SVCB,
            &["1", ".", "docpath=dns,query"],
            &DnsName::root(),
        )
        .unwrap();
        let RData::SVCB(data) = docpath else {
            panic!("expected SVCB RDATA")
        };
        assert_eq!(
            data.params,
            vec![
                0, 10, 0, 10, 3, b'd', b'n', b's', 5, b'q', b'u', b'e', b'r', b'y'
            ]
        );
        let root_docpath =
            parse_rdata(RecordType::SVCB, &["1", ".", "docpath"], &DnsName::root()).unwrap();
        let RData::SVCB(data) = root_docpath else {
            panic!("expected SVCB RDATA")
        };
        assert_eq!(data.params, vec![0, 10, 0, 0]);
    }

    #[test]
    fn maps_advertised_extended_type_mnemonics_to_registered_codes() {
        for (mnemonic, code) in [
            ("NSEC3PARAM", 51),
            ("DNAME", 39),
            ("RP", 17),
            ("X25", 19),
            ("ISDN", 20),
            ("RT", 21),
            ("LOC", 29),
            ("CSYNC", 62),
            ("NAPTR", 35),
            ("CERT", 37),
            ("SSHFP", 44),
            ("TLSA", 52),
            ("SMIMEA", 53),
            ("CDS", 59),
            ("CDNSKEY", 60),
            ("OPENPGPKEY", 61),
            ("ZONEMD", 63),
            ("URI", 256),
            ("WKS", 11),
            ("MD", 3),
            ("MF", 4),
            ("MB", 7),
            ("MG", 8),
            ("MR", 9),
            ("MINFO", 14),
        ] {
            assert_eq!(
                parse_record_type(mnemonic),
                Some(RecordType::from(code)),
                "{mnemonic}"
            );
        }
    }

    #[test]
    fn loads_every_ui_advertised_record_type_from_master_file() {
        let origin = DnsName::from_str("example.com").unwrap();
        let ui_type_list = include_str!("../../ui/src/lib/recordTypes.ts")
            .lines()
            .find(|line| line.starts_with("export const RECORD_TYPES = "))
            .expect("UI record type list exists")
            .split_once('[')
            .expect("UI record type list opens")
            .1
            .split_once(']')
            .expect("UI record type list closes")
            .0
            .split(',')
            .map(|item| item.trim().trim_matches('\''))
            .collect::<Vec<_>>();
        let records = [
            ("A", "192.0.2.1"),
            ("AAAA", "2001:db8::1"),
            ("NS", "ns.example.com."),
            ("CNAME", "target.example.com."),
            ("PTR", "target.example.com."),
            ("MX", "10 mail.example.com."),
            ("AFSDB", "1 bigbird.toaster.com."),
            ("TXT", "\"v=spf1 -all\""),
            ("SRV", "1 2 443 service.example.com."),
            ("CAA", "0 issue \"ca.example\""),
            (
                "DS",
                "12345 8 2 0000000000000000000000000000000000000000000000000000000000000000",
            ),
            ("DNSKEY", "256 3 15 AQ=="),
            (
                "RRSIG",
                "A 15 2 300 20261201000000 20261001000000 12345 example.com. AQ==",
            ),
            ("NSEC", "next.example.com. A NS SOA RRSIG NSEC"),
            ("NSEC3", "1 0 0 - 00000000000000000000000000000000 A NS"),
            ("SVCB", "1 . alpn=h2"),
            ("HTTPS", "1 . alpn=h2"),
            ("NSEC3PARAM", "1 0 0 -"),
            ("HINFO", "\"x86_64\" \"Linux\""),
            ("DNAME", "target.example.com."),
            ("NAPTR", "100 10 \"s\" \"SIP+D2U\" \"\" sip.example.com."),
            ("CERT", "PKIX 1 8 AQ=="),
            (
                "SSHFP",
                "4 2 0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "TLSA",
                "3 1 1 0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "SMIMEA",
                "3 1 1 0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "CDS",
                "12345 8 2 0000000000000000000000000000000000000000000000000000000000000000",
            ),
            ("CDNSKEY", "256 3 15 AQ=="),
            ("OPENPGPKEY", "AQ=="),
            (
                "ZONEMD",
                "1 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            ),
            ("URI", "10 1 \"https://example.com/\""),
            ("RP", "hostmaster.example.com. contact.example.com."),
            ("X25", "311061700956"),
            ("ISDN", "\"150862028003217\" \"004\""),
            ("RT", "2 relay.example.com."),
            ("LOC", "42 21 54 N 71 6 18 W -24m 30m 10000m 10m"),
            ("CSYNC", "66 3 A NS AAAA"),
            ("WKS", "192.0.2.25 TCP SMTP HTTP domain"),
            ("MD", "mail.example.com."),
            ("MF", "mail.example.com."),
            ("MB", "mailbox.example.com."),
            ("MG", "member.example.com."),
            ("MR", "new-name.example.com."),
            ("MINFO", "postmaster.example.com. errors.example.com."),
        ];
        assert_eq!(
            ui_type_list,
            records.iter().map(|(rtype, _)| *rtype).collect::<Vec<_>>(),
            "master-file coverage must track the UI advertised set exactly"
        );
        let mut content = String::from(
            "$TTL 300\n@ IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns.example.com.\n",
        );
        for (index, (rtype, rdata)) in records.iter().enumerate() {
            content.push_str(&format!("r{index} IN {rtype} {rdata}\n"));
        }
        content.push_str("service IN A 192.0.2.53\n");

        let zone = parse_zone_str(&content, &origin).unwrap();
        assert_eq!(records.len(), 43);
        for (index, (rtype, _)) in records.iter().enumerate() {
            let owner = DnsName::from_str(&format!("r{index}.example.com")).unwrap();
            let expected_type = parse_record_type(rtype).expect("UI-advertised type is mapped");
            let rrset = zone
                .lookup(&owner, expected_type)
                .unwrap_or_else(|| panic!("{rtype} did not load at {owner}"));
            assert_eq!(u16::from(rrset.rtype), u16::from(expected_type), "{rtype}");
        }
    }

    #[test]
    fn coverage_guided_fuzz_seed_is_a_valid_advertised_type_zone() {
        let origin = DnsName::from_str("example.com").unwrap();
        let seed = include_str!("../../fuzz/corpus/zone_file/advertised_types_zone");
        let zone = parse_zone_str(seed, &origin).expect("committed fuzz seed must parse");

        let advertised_types = include_str!("../../ui/src/lib/recordTypes.ts")
            .lines()
            .find(|line| line.starts_with("export const RECORD_TYPES = "))
            .expect("UI record type list exists")
            .split_once('[')
            .expect("UI record type list opens")
            .1
            .split_once(']')
            .expect("UI record type list closes")
            .0
            .split(',')
            .map(|item| item.trim().trim_matches('\''))
            .collect::<Vec<_>>();
        assert_eq!(advertised_types.len(), 43);
        for mnemonic in advertised_types {
            let rtype = parse_record_type(mnemonic).expect("advertised type is mapped");
            assert!(
                zone.rrsets.values().any(|rrset| rrset.rtype == rtype),
                "fuzz seed must include UI-advertised type {mnemonic}"
            );
        }
        assert_eq!(
            zone.record_count(),
            45,
            "43 advertised record types plus the SRV target's A record and the apex NS"
        );
    }

    #[test]
    fn caa_tag_validation_matches_one_octet_length_and_case_rules() {
        let origin = DnsName::from_str("example.com").unwrap();
        let parse =
            |tag: &str| parse_rdata(RecordType::CAA, &["0", tag, "\"ca.example\""], &origin);

        let RData::CAA(valid) = parse("ISSUE12345678901234567890").unwrap() else {
            panic!("expected CAA RDATA");
        };
        assert_eq!(valid.tag, "ISSUE12345678901234567890");
        assert!(parse(&"a".repeat(255)).is_ok());
        assert!(parse(&"a".repeat(256)).is_err());
        assert!(parse("").is_err());
        assert!(parse("issue-").is_err());
        assert!(parse("issué").is_err());
        let RData::CAA(spaced) = parse_rdata(
            RecordType::CAA,
            &["0", "xcustom", "\"ca.example authority\""],
            &origin,
        )
        .unwrap() else {
            panic!("expected CAA RDATA");
        };
        assert_eq!(spaced.value, b"ca.example authority");
        let RData::CAA(issue_params) = parse_rdata(
            RecordType::CAA,
            &[
                "0",
                "issue",
                "\"ca.example; accounturi=https://ca.example/acct/1\"",
            ],
            &origin,
        )
        .unwrap() else {
            panic!("expected CAA RDATA");
        };
        assert_eq!(
            issue_params.value,
            b"ca.example; accounturi=https://ca.example/acct/1"
        );
        // RFC 8659 §4.2: empty or semicolon-only issue/issuewild values deny issuance.
        assert!(parse_rdata(RecordType::CAA, &["0", "issue", "\";\""], &origin).is_ok());
        assert!(parse_rdata(RecordType::CAA, &["0", "issuewild", "\"\""], &origin).is_ok());
        assert!(
            parse_rdata(
                RecordType::CAA,
                &["0", "issue", "\"ca.example authority\""],
                &origin
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::CAA,
                &["0", "issue", "\"-bad.example\""],
                &origin
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::CAA,
                &["0", "issue", "\"ca.example; malformedparam\""],
                &origin
            )
            .is_err()
        );
        for (parameters, valid) in [
            ("account-id=230123", true),
            ("a--b=c", true),
            ("account=", true),
            ("a=; b=c", true),
            ("-a=b", false),
            ("a-=b", false),
            ("a_b=c", false),
            ("=b", false),
            ("a=b c", false),
        ] {
            let value = format!("\"ca.example; {parameters}\"");
            assert_eq!(
                parse_rdata(RecordType::CAA, &["0", "issue", &value], &origin).is_ok(),
                valid,
                "{parameters}"
            );
        }
        // RFC 8659 §4.4: iodef requires mailto:, http://, or https:// URI.
        assert!(
            parse_rdata(
                RecordType::CAA,
                &["0", "iodef", "\"mailto:security@example.com\""],
                &origin
            )
            .is_ok()
        );
        assert!(
            parse_rdata(
                RecordType::CAA,
                &["0", "iodef", "\"https://iodef.example.com/report\""],
                &origin
            )
            .is_ok()
        );
        assert!(
            parse_rdata(
                RecordType::CAA,
                &["0", "iodef", "\"ftp://invalid.example.com\""],
                &origin
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::CAA,
                &["0", "iodef", "\"mailto:not-an-address\""],
                &origin
            )
            .is_err()
        );
        let RData::CAA(escaped) = parse_rdata(
            RecordType::CAA,
            &["0", "issue", "\"ca\\046example\""],
            &origin,
        )
        .unwrap() else {
            panic!("expected CAA RDATA");
        };
        assert_eq!(escaped.value, b"ca.example");
        assert!(parse_rdata(RecordType::CAA, &["0", "issue", "\"unterminated"], &origin).is_err());
        assert!(parse_rdata(RecordType::CAA, &["0", "issue", "value", "extra"], &origin).is_err());
        assert!(parse_rdata(RecordType::CAA, &["128", "issue", "value"], &origin).is_ok());
        for reserved_flags in [1, 127, 129, 255] {
            assert!(
                parse_rdata(
                    RecordType::CAA,
                    &[&reserved_flags.to_string(), "issue", "value"],
                    &origin
                )
                .is_err()
            );
        }
    }

    #[test]
    fn parses_rfc2782_unavailable_target_and_rejects_extra_fields() {
        let origin = DnsName::from_str("example.com").unwrap();
        let unavailable = parse_rdata(RecordType::SRV, &["0", "0", "0", "."], &origin)
            .expect("root target denotes an unavailable service");
        assert!(matches!(
            unavailable,
            RData::SRV(SrvData {
                priority: 0,
                weight: 0,
                port: 0,
                target
            }) if target == DnsName::root()
        ));
        assert!(
            parse_rdata(
                RecordType::SRV,
                &["0", "0", "0", "service.example.com.", "ignored"],
                &origin
            )
            .is_err()
        );
    }

    #[test]
    fn validates_in_zone_srv_targets_after_loading_all_master_file_records() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let valid = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\n_sip._tcp SRV 10 20 5060 sip.example.com.\nsip A 192.0.2.10\n",
            &origin,
        )
        .expect("address may appear after the SRV RR in zone-file order");
        assert!(valid.validate_srv_targets().is_ok());

        for (records, expected) in [
            (
                "_sip._tcp SRV 10 20 5060 sip.example.com.\n",
                "in-zone SRV target has no A or AAAA record",
            ),
            (
                "_sip._tcp SRV 10 20 5060 sip.example.com.\nsip CNAME other.example.com.\n",
                "SRV target is an alias",
            ),
        ] {
            let source =
                format!("$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\n{records}");
            let error = parse_zone_str(&source, &origin).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn rejects_extra_fields_for_fixed_arity_master_file_records() {
        let origin = DnsName::from_str("example.com").unwrap();
        for (rtype, fields) in [
            (RecordType::A, vec!["192.0.2.1", "ignored"]),
            (RecordType::AAAA, vec!["2001:db8::1", "ignored"]),
            (RecordType::NS, vec!["ns.example.com.", "ignored"]),
            (RecordType::CNAME, vec!["target.example.com.", "ignored"]),
            (RecordType::PTR, vec!["target.example.com.", "ignored"]),
            (RecordType::MX, vec!["10", "mail.example.com.", "ignored"]),
            (
                RecordType::SOA,
                vec![
                    "ns.example.com.",
                    "hostmaster.example.com.",
                    "1",
                    "3600",
                    "900",
                    "604800",
                    "300",
                    "ignored",
                ],
            ),
        ] {
            assert!(
                parse_rdata(rtype, &fields, &origin).is_err(),
                "{rtype} must reject trailing RDATA fields"
            );
        }
    }

    #[test]
    fn parses_hinfo_presentation_character_strings() {
        let parsed = parse_rdata(
            RecordType::HINFO,
            &["\"x86_64\"", "\"Linux\""],
            &DnsName::root(),
        )
        .unwrap();
        assert!(matches!(parsed, RData::HINFO { cpu, os } if cpu == b"x86_64" && os == b"Linux"));
        assert!(parse_rdata(RecordType::HINFO, &["\"cpu\""], &DnsName::root()).is_err());
    }

    #[test]
    fn parses_dname_target_as_uncompressed_domain_name_rdata() {
        let target = DnsName::from_str("target.example.net.").unwrap();
        let parsed = parse_rdata(
            RecordType::DNAME,
            &["target.example.net."],
            &DnsName::root(),
        )
        .unwrap();
        let mut expected = Vec::new();
        target.encode(&mut expected);
        assert_eq!(
            parsed,
            RData::Raw {
                type_code: 39,
                data: expected,
            }
        );
        assert!(parse_rdata(RecordType::DNAME, &[], &DnsName::root()).is_err());
        assert!(
            parse_rdata(
                RecordType::DNAME,
                &["target.example.net.", "extra.example.net."],
                &DnsName::root(),
            )
            .is_err()
        );
    }

    #[test]
    fn parses_rfc1035_mailbox_and_mailbox_information_records() {
        let origin = DnsName::from_str("example.com.").unwrap();
        for (mnemonic, code) in [("MD", 3), ("MF", 4), ("MB", 7), ("MG", 8), ("MR", 9)] {
            let rtype = parse_record_type(mnemonic).unwrap();
            assert_eq!(u16::from(rtype), code);
            let parsed = parse_rdata(rtype, &["mailbox"], &origin).unwrap();
            let mut expected = Vec::new();
            DnsName::from_str("mailbox.example.com.")
                .unwrap()
                .encode(&mut expected);
            assert_eq!(
                parsed,
                RData::Raw {
                    type_code: code,
                    data: expected,
                },
                "{mnemonic}"
            );
            assert!(parse_rdata(rtype, &["mailbox", "extra"], &origin).is_err());
        }

        let minfo = parse_record_type("MINFO").unwrap();
        assert_eq!(u16::from(minfo), 14);
        let parsed = parse_rdata(minfo, &["responsible", "errors"], &origin).unwrap();
        let mut expected = Vec::new();
        DnsName::from_str("responsible.example.com.")
            .unwrap()
            .encode(&mut expected);
        DnsName::from_str("errors.example.com.")
            .unwrap()
            .encode(&mut expected);
        assert_eq!(
            parsed,
            RData::Raw {
                type_code: 14,
                data: expected,
            }
        );
        assert!(parse_rdata(minfo, &["responsible"], &origin).is_err());
    }

    #[test]
    fn parses_rfc1035_wks_numeric_protocol_and_port_bitmap_boundaries() {
        let rtype = parse_record_type("WKS").unwrap();
        assert_eq!(u16::from(rtype), 11);
        let parsed = parse_rdata(
            rtype,
            &["192.0.2.25", "6", "0", "7", "8", "25", "80", "80"],
            &DnsName::root(),
        )
        .unwrap();
        let RData::Raw { type_code, data } = parsed else {
            panic!("WKS must be kept as opaque wire RDATA");
        };
        assert_eq!(type_code, 11);
        assert_eq!(&data[..5], &[192, 0, 2, 25, 6]);
        assert_eq!(data.len(), 16);
        assert_eq!(data[5], 0x81, "ports 0 and 7 use MSB-first bit order");
        assert_eq!(data[6], 0x80, "port 8 starts the next octet");
        assert_eq!(data[8], 0x40, "port 25 uses bit 6 of octet 3");
        assert_eq!(data[15], 0x80, "port 80 uses the top bit of octet 10");

        let highest_port =
            parse_rdata(rtype, &["192.0.2.25", "255", "65535"], &DnsName::root()).unwrap();
        assert!(
            matches!(highest_port, RData::Raw { type_code: 11, ref data }
            if data.len() == 5 + 8192 && data.last() == Some(&1))
        );

        for invalid in [
            vec!["192.0.2.25"],
            vec!["192.0.2.25", "256"],
            vec!["192.0.2.25", "6", "65536"],
            vec!["192.0.2.25", "not-a-protocol"],
            vec!["192.0.2.25", "6", "not-a-service"],
        ] {
            assert!(
                parse_rdata(rtype, &invalid, &DnsName::root()).is_err(),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn parses_wks_iana_protocol_and_service_mnemonics_deterministically() {
        let rtype = parse_record_type("WKS").unwrap();
        let named = parse_rdata(
            rtype,
            &["192.0.2.25", "TCP", "SMTP", "HTTP", "domain"],
            &DnsName::root(),
        )
        .unwrap();
        let numeric = parse_rdata(
            rtype,
            &["192.0.2.25", "6", "25", "80", "53"],
            &DnsName::root(),
        )
        .unwrap();
        assert_eq!(named, numeric);

        let udp_domain =
            parse_rdata(rtype, &["192.0.2.25", "udp", "domain"], &DnsName::root()).unwrap();
        assert!(matches!(udp_domain, RData::Raw { type_code: 11, ref data }
            if data[4] == 17 && data.len() == 12 && data[11] == 0x04));

        for (protocol, service) in [("tcp", "msp"), ("udp", "msp")] {
            let error = parse_rdata(rtype, &["192.0.2.25", protocol, service], &DnsName::root())
                .unwrap_err();
            assert!(error.contains("ambiguous"), "{error}");
        }
    }

    #[test]
    fn parses_naptr_character_strings_and_uncompressed_replacement() {
        let parsed = parse_rdata(
            RecordType::Unknown(35),
            &[
                "100",
                "10",
                "\"s\"",
                "\"SIP+D2U\"",
                "\"\"",
                "sip.example.net.",
            ],
            &DnsName::root(),
        )
        .unwrap();
        let mut expected = vec![0, 100, 0, 10, 1, b's', 7];
        expected.extend_from_slice(b"SIP+D2U");
        expected.extend_from_slice(&[0]);
        DnsName::from_str("sip.example.net.")
            .unwrap()
            .encode(&mut expected);
        assert_eq!(
            parsed,
            RData::Raw {
                type_code: 35,
                data: expected
            }
        );

        let regexp = parse_rdata(
            RecordType::Unknown(35),
            &["100", "10", "\"\"", "\"\"", "\"!^sip:(.*)$!\\\\1!\"", "."],
            &DnsName::root(),
        );
        assert!(regexp.is_ok(), "{:?}", regexp.err());
        assert!(
            parse_rdata(
                RecordType::Unknown(35),
                &[
                    "100",
                    "10",
                    "\"bad!\"",
                    "\"SIP\"",
                    "\"\"",
                    "sip.example.net."
                ],
                &DnsName::root(),
            )
            .is_err()
        );
        let fields = split_masterfile_tokens("100 10 \"s\" \"SIP  D2U\" \"\" sip.example.net.");
        assert_eq!(fields[3], "\"SIP  D2U\"");
        let spaced = parse_rdata(RecordType::Unknown(35), &fields, &DnsName::root()).unwrap();
        assert!(
            matches!(spaced, RData::Raw { type_code: 35, data } if &data[7..15] == b"SIP  D2U")
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(35),
                &[
                    "100",
                    "10",
                    "\"\"",
                    "\"SIP\"",
                    "\"!x!\"",
                    "sip.example.net."
                ],
                &DnsName::root(),
            )
            .is_err()
        );
    }

    #[test]
    fn parses_cert_headers_and_base64_certificate_data() {
        let parsed = parse_rdata(
            RecordType::Unknown(37),
            &["PKIX", "38696", "8", "AQID", "BA=="],
            &DnsName::root(),
        )
        .unwrap();
        assert_eq!(
            parsed,
            RData::Raw {
                type_code: 37,
                data: vec![0, 1, 151, 40, 8, 1, 2, 3, 4],
            }
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(37),
                &["65535", "65535", "255", "AQID"],
                &DnsName::root(),
            )
            .is_ok()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(37),
                &["PKIX", "65536", "8", "AQID"],
                &DnsName::root(),
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(37),
                &["PKIX", "1", "8", "not base64!"],
                &DnsName::root(),
            )
            .is_err()
        );
    }

    #[test]
    fn parses_cds_and_cdnskey_records_and_delete_signals() {
        let cds = parse_rdata(
            RecordType::Unknown(59),
            &["38696", "8", "2", &"ab".repeat(32)],
            &DnsName::root(),
        )
        .unwrap();
        let mut cds_wire = vec![0x97, 0x28, 8, 2];
        cds_wire.extend([0xab; 32]);
        assert_eq!(
            cds,
            RData::Raw {
                type_code: 59,
                data: cds_wire
            }
        );
        let cdnskey = parse_rdata(
            RecordType::Unknown(60),
            &["257", "3", "8", "AQIDBA=="],
            &DnsName::root(),
        )
        .unwrap();
        assert_eq!(
            cdnskey,
            RData::Raw {
                type_code: 60,
                data: vec![1, 1, 3, 8, 1, 2, 3, 4]
            }
        );
        let cds_delete = parse_rdata(
            RecordType::Unknown(59),
            &["0", "0", "0", "0"],
            &DnsName::root(),
        )
        .unwrap();
        assert_eq!(
            cds_delete,
            RData::Raw {
                type_code: 59,
                data: vec![0, 0, 0, 0, 0]
            }
        );
        let cdnskey_delete = parse_rdata(
            RecordType::Unknown(60),
            &["0", "3", "0", "0"],
            &DnsName::root(),
        )
        .unwrap();
        assert_eq!(
            cdnskey_delete,
            RData::Raw {
                type_code: 60,
                data: vec![0, 0, 3, 0, 0]
            }
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(59),
                &["0", "0", "2", "00"],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(60),
                &["1", "3", "0", "0"],
                &DnsName::root()
            )
            .is_err()
        );
    }

    /// `dig` and BIND write the delete signals with the octet of the digest or
    /// key.
    #[test]
    fn delete_signals_parse_in_every_spelling() {
        let parse = |code, tokens: &[&str]| {
            parse_rdata(RecordType::Unknown(code), tokens, &DnsName::root())
        };
        for (code, tokens) in [
            (59, &["0", "0", "0", "00"][..]),
            (59, &["\\#", "5", "0000000000"]),
            (60, &["0", "3", "0", "AA=="]),
            (60, &["\\#", "5", "0000030000"]),
        ] {
            assert!(
                crate::auth::cds::is_delete(&parse(code, tokens).unwrap()),
                "TYPE{code} {tokens:?}"
            );
        }
        assert!(parse(59, &["0", "0", "0", "0000"]).is_err());
    }

    #[test]
    fn parses_openpgpkey_base64_into_opaque_wire_payload() {
        let parsed =
            parse_rdata(RecordType::Unknown(61), &["AQID", "BA=="], &DnsName::root()).unwrap();
        assert_eq!(
            parsed,
            RData::Raw {
                type_code: 61,
                data: vec![1, 2, 3, 4]
            }
        );
        assert!(parse_rdata(RecordType::Unknown(61), &["not base64!"], &DnsName::root()).is_err());
        assert!(parse_rdata(RecordType::Unknown(61), &[], &DnsName::root()).is_err());
    }

    #[test]
    fn parses_zonemd_presentation_with_algorithm_specific_digest_lengths() {
        let digest = "ab".repeat(48);
        let parsed = parse_rdata(
            RecordType::Unknown(63),
            &["20", "1", "1", &digest],
            &DnsName::root(),
        )
        .unwrap();
        assert!(
            matches!(parsed, RData::Raw { type_code: 63, ref data } if data.len() == 54 && data[..6] == [0, 0, 0, 20, 1, 1])
        );
        let sha512 = "cd".repeat(64);
        assert!(
            parse_rdata(
                RecordType::Unknown(63),
                &["20", "1", "2", &sha512],
                &DnsName::root()
            )
            .is_ok()
        );
        let future = "ef".repeat(12);
        assert!(
            parse_rdata(
                RecordType::Unknown(63),
                &["20", "240", "240", &future],
                &DnsName::root()
            )
            .is_ok()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(63),
                &["20", "1", "1", &"ab".repeat(47)],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(63),
                &["20", "1", "2", &"ab".repeat(48)],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(63),
                &["20", "1", "240", "aabb"],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(63),
                &["4294967296", "1", "1", &digest],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(63),
                &["\\#", "18", "000000140101", &"ab".repeat(6)],
                &DnsName::root()
            )
            .is_err()
        );
    }

    #[test]
    fn parses_uri_presentation_and_rejects_invalid_targets() {
        let parsed = parse_rdata(
            RecordType::Unknown(256),
            &["10", "1", "\"https://example.com/a%20b\""],
            &DnsName::root(),
        )
        .unwrap();
        assert_eq!(
            parsed,
            RData::Raw {
                type_code: 256,
                data: [vec![0, 10, 0, 1], b"https://example.com/a%20b".to_vec()].concat()
            }
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(256),
                &["10", "1", "\"\""],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(256),
                &["10", "1", "\"relative/path\""],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(256),
                &["10", "1", "\"https://example.com/%xy\""],
                &DnsName::root()
            )
            .is_err()
        );
    }

    #[test]
    fn parses_sshfp_tlsa_and_smimea_presentation_data() {
        let sshfp = parse_rdata(
            RecordType::Unknown(44),
            &["4", "2", &"ab".repeat(32)],
            &DnsName::root(),
        )
        .unwrap();
        assert!(matches!(sshfp, RData::Raw { type_code: 44, ref data } if data.len() == 34));
        let tlsa = parse_rdata(
            RecordType::Unknown(52),
            &["3", "1", "1", &"cd".repeat(32)],
            &DnsName::root(),
        )
        .unwrap();
        assert!(matches!(tlsa, RData::Raw { type_code: 52, ref data } if data.len() == 35));
        let smimea = parse_rdata(
            RecordType::Unknown(53),
            &["3", "1", "2", &"ef".repeat(64)],
            &DnsName::root(),
        )
        .unwrap();
        assert!(matches!(smimea, RData::Raw { type_code: 53, ref data } if data.len() == 67));
        assert!(
            parse_rdata(
                RecordType::Unknown(52),
                &["3", "1", "1", "abcd"],
                &DnsName::root()
            )
            .is_err()
        );
        assert!(
            parse_rdata(
                RecordType::Unknown(44),
                &["4", "1", "xyz"],
                &DnsName::root()
            )
            .is_err()
        );
    }

    #[test]
    fn sshfp_in_generic_form_follows_the_same_length_rules() {
        let origin = DnsName::from_str("example.com").unwrap();
        let sha1 = "ab".repeat(20);
        let sha256 = "ab".repeat(32);
        for (rdata, valid) in [
            (format!("SSHFP \\# 22 0201{sha1}"), true),
            (format!("TYPE44 \\# 34 0402{sha256}"), true),
            // A digest type that this server does not know.
            ("SSHFP \\# 4 0403abcd".into(), true),
            ("SSHFP 4 3 abcd".into(), true),
            ("SSHFP \\# 4 0201abcd".into(), false),
            (format!("SSHFP \\# 34 0401{sha256}"), false),
            ("SSHFP \\# 2 0403".into(), false),
            ("SSHFP \\# 1 04".into(), false),
            ("SSHFP \\# 0".into(), false),
        ] {
            let zone =
                format!("$TTL 300\n@ SOA ns admin 1 2 3 4 5\n@ NS ns.other.\nhost {rdata}\n");
            assert_eq!(parse_zone_str(&zone, &origin).is_ok(), valid, "{rdata}");
        }
        // Rows stored by earlier versions still load.
        assert!(
            parse_rdata(
                RecordType::Unknown(44),
                &["\\#", "4", "0201abcd"],
                &DnsName::root()
            )
            .is_ok()
        );
    }

    #[test]
    fn tlsa_and_smimea_in_generic_form_follow_the_same_rules() {
        let origin = DnsName::from_str("example.com").unwrap();
        let sha256 = "cd".repeat(32);
        let long_data = "00".repeat(3000);
        for (mnemonic, code) in [("TLSA", 52), ("SMIMEA", 53)] {
            for (rdata, valid) in [
                (format!("{mnemonic} \\# 35 030101{sha256}"), true),
                (format!("TYPE{code} \\# 67 010102{sha256}{sha256}"), true),
                (format!("{mnemonic} 3 0 0 {long_data}"), true),
                (format!("TYPE{code} \\# 3003 030000{long_data}"), true),
                // Numbers that this server does not know.
                (format!("{mnemonic} \\# 4 ffffffab"), true),
                (format!("{mnemonic} \\# 5 030101abcd"), false),
                (format!("{mnemonic} \\# 35 030102{sha256}"), false),
                (format!("{mnemonic} \\# 3 030100"), false),
                (format!("TYPE{code} \\# 2 0301"), false),
                (format!("TYPE{code} \\# 0"), false),
            ] {
                let zone = format!(
                    "$TTL 300\n@ SOA ns admin 1 2 3 4 5\n@ NS ns.other.\n_443._tcp {rdata}\n"
                );
                assert_eq!(parse_zone_str(&zone, &origin).is_ok(), valid, "{rdata}");
            }
            // Rows stored by earlier versions still load.
            assert!(
                parse_rdata(
                    RecordType::Unknown(code),
                    &["\\#", "3", "030100"],
                    &DnsName::root()
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn txt_parser_preserves_utf8_and_decimal_escapes() {
        assert_eq!(
            parse_txt_rdata("\"città\\032ok\"").unwrap(),
            vec!["città ok".as_bytes()]
        );
        assert!(parse_txt_rdata("\"bad\\999\"").is_err());
        assert!(parse_txt_rdata("\"unterminated").is_err());
        let oversized = format!("\"{}\"", "x".repeat(256));
        assert!(parse_rdata(RecordType::TXT, &[&oversized], &DnsName::root()).is_err());
    }

    #[test]
    fn test_parse_ttl_plain() {
        assert_eq!(parse_ttl("300").unwrap(), 300);
        assert_eq!(parse_ttl("86400").unwrap(), 86400);
        assert_eq!(parse_ttl("2147483647").unwrap(), 2147483647);
        assert!(parse_ttl("2147483648").is_err());
    }

    #[test]
    fn test_parse_ttl_suffixes() {
        assert_eq!(parse_ttl("1h").unwrap(), 3600);
        assert_eq!(parse_ttl("30m").unwrap(), 1800);
        assert_eq!(parse_ttl("1d").unwrap(), 86400);
        assert_eq!(parse_ttl("1w").unwrap(), 604800);
        assert_eq!(parse_ttl("1h30m").unwrap(), 5400);
        assert!(parse_ttl("DS").is_err());
        assert!(parse_ttl("h").is_err());
    }

    #[test]
    fn string_parser_rejects_include_without_a_file_context() {
        let origin = DnsName::from_str("example.com").unwrap();
        let content = "$TTL 300\n$INCLUDE missing.zone\n@ IN SOA ns admin 1 3600 900 604800 300\n";
        assert!(matches!(
            parse_zone_str(content, &origin),
            Err(ParseError::Syntax { .. })
        ));
    }

    #[test]
    fn include_file_uses_local_origin_and_restores_parent_origin_and_owner() {
        static NEXT_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rdns-zone-include-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(dir.join("parts")).unwrap();
        let zone_path = dir.join("example.com.zone");
        std::fs::write(
            &zone_path,
            "$ORIGIN example.com.\n$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\nparent A 192.0.2.1\n$INCLUDE parts/records.inc sub.example.com.\n A 192.0.2.4\nafter A 192.0.2.5\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("parts/records.inc"),
            "inside A 192.0.2.2\n$ORIGIN deeper.sub.example.com.\nleaf A 192.0.2.3\n",
        )
        .unwrap();

        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_file(&zone_path, &origin).unwrap();
        let addresses = |name: &str| {
            let owner = DnsName::from_str(name).unwrap();
            let rrset = zone.lookup(&owner, RecordType::A).unwrap();
            assert_eq!(rrset.ttl, 300);
            rrset
                .records
                .iter()
                .map(|record| record.rdata.clone())
                .collect::<Vec<_>>()
        };
        assert!(
            addresses("inside.sub.example.com.").contains(&RData::A(Ipv4Addr::new(192, 0, 2, 2)))
        );
        assert!(
            addresses("leaf.deeper.sub.example.com.")
                .contains(&RData::A(Ipv4Addr::new(192, 0, 2, 3)))
        );
        assert!(addresses("parent.example.com.").contains(&RData::A(Ipv4Addr::new(192, 0, 2, 4))));
        assert!(addresses("after.example.com.").contains(&RData::A(Ipv4Addr::new(192, 0, 2, 5))));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn coverage_guided_file_parser_seed_exercises_a_valid_include() {
        static NEXT_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rdns-fuzz-include-seed-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let root_path = dir.join("root.zone");
        std::fs::write(
            &root_path,
            "$ORIGIN fuzz.invalid.\n$TTL 300\n@ IN SOA ns.fuzz.invalid. hostmaster.fuzz.invalid. 1 3600 900 604800 300\n@ IN NS ns.fuzz.invalid.\nns IN A 192.0.2.1\n$INCLUDE child.zone\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("child.zone"),
            include_str!("../../fuzz/corpus/zone_file_include/basic_include_child"),
        )
        .unwrap();

        let origin = DnsName::from_str("fuzz.invalid").unwrap();
        let zone = parse_zone_file(&root_path, &origin).expect("valid fuzz include seed");
        let owner = DnsName::from_str("host.fuzz.invalid").unwrap();
        assert_eq!(
            zone.lookup(&owner, RecordType::A)
                .unwrap()
                .records
                .iter()
                .map(|record| record.rdata.clone())
                .collect::<Vec<_>>(),
            vec![RData::A(Ipv4Addr::new(192, 0, 2, 9))]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rfc1035_include_takes_a_quoted_file_name() {
        let dir = std::env::temp_dir().join(format!("rdns-include-quoted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("more hosts.db"), "a A 192.0.2.2\n").unwrap();
        let zone_file = dir.join("example.com.zone");
        let origin = DnsName::from_str("example.com.").unwrap();
        let content = |origin: &str| {
            format!(
                "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 120\n@ NS ns\nns A 192.0.2.1\n$INCLUDE \"more hosts.db\" {origin}\n"
            )
        };
        std::fs::write(&zone_file, content("\"sub\"")).unwrap();
        let zone = parse_zone_file(&zone_file, &origin).unwrap();
        let name = DnsName::from_str("a.sub.example.com.").unwrap();
        assert!(zone.lookup(&name, RecordType::A).is_some());
        // An error in the origin names its line.
        std::fs::write(&zone_file, content("a..b")).unwrap();
        let error = parse_zone_file(&zone_file, &origin)
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("line 5:"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn include_rejects_cycles_and_paths_outside_zone_directory() {
        static NEXT_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rdns-zone-include-security-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let zone_path = dir.join("example.com.zone");
        let child_path = dir.join("child.inc");
        std::fs::write(
            &zone_path,
            "$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\n$INCLUDE child.inc\n",
        )
        .unwrap();
        std::fs::write(&child_path, "$INCLUDE example.com.zone\n").unwrap();
        let origin = DnsName::from_str("example.com.").unwrap();
        let cycle_error = parse_zone_file(&zone_path, &origin)
            .unwrap_err()
            .to_string();
        assert!(
            cycle_error.contains("cycle"),
            "unexpected error: {cycle_error}"
        );

        let outside_path = dir.parent().unwrap().join(format!(
            "rdns-zone-include-outside-{}.inc",
            std::process::id()
        ));
        std::fs::write(&outside_path, "outside A 192.0.2.99\n").unwrap();
        std::fs::write(
            &zone_path,
            format!(
                "$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\n$INCLUDE ../{}\n",
                outside_path.file_name().unwrap().to_string_lossy()
            ),
        )
        .unwrap();
        let escape_error = parse_zone_file(&zone_path, &origin)
            .unwrap_err()
            .to_string();
        assert!(
            escape_error.contains("outside the zone directory"),
            "unexpected error: {escape_error}"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_path, dir.join("escape-link.inc")).unwrap();
            std::fs::write(
                &zone_path,
                "$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\n$INCLUDE escape-link.inc\n",
            )
            .unwrap();
            let symlink_error = parse_zone_file(&zone_path, &origin)
                .unwrap_err()
                .to_string();
            assert!(
                symlink_error.contains("outside the zone directory"),
                "unexpected error: {symlink_error}"
            );
        }

        for index in 0..=MAX_INCLUDE_DEPTH {
            let path = dir.join(format!("depth-{index}.inc"));
            let contents = if index == MAX_INCLUDE_DEPTH {
                "leaf A 192.0.2.10\n".to_string()
            } else {
                format!("$INCLUDE depth-{}.inc\n", index + 1)
            };
            std::fs::write(path, contents).unwrap();
        }
        std::fs::write(
            &zone_path,
            "$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\n$INCLUDE depth-0.inc\n",
        )
        .unwrap();
        let depth_error = parse_zone_file(&zone_path, &origin)
            .unwrap_err()
            .to_string();
        assert!(
            depth_error.contains("nesting exceeds 16"),
            "unexpected error: {depth_error}"
        );
        let oversized_path = dir.join("oversized.zone");
        std::fs::File::create(&oversized_path)
            .unwrap()
            .set_len((MAX_ZONE_FILE_BYTES + 1) as u64)
            .unwrap();
        let size_error = parse_zone_file(&oversized_path, &origin)
            .unwrap_err()
            .to_string();
        assert!(
            size_error.contains("byte limit"),
            "unexpected error: {size_error}"
        );
        std::fs::remove_file(outside_path).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unsupported_rdata_is_rejected_instead_of_loaded_empty() {
        let origin = DnsName::from_str("example.com").unwrap();
        assert!(parse_rdata(RecordType::DS, &["123", "8", "2", "abcd"], &origin).is_err());
    }

    #[test]
    fn parses_rfc3597_unknown_type_and_preserves_rdata_bytes() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\nopaque TYPE65400 \\# 4 DE AD be ef\n",
            &origin,
        )
        .unwrap();
        let owner = DnsName::from_str("opaque.example.com").unwrap();
        let rrset = zone.lookup(&owner, RecordType::Unknown(65400)).unwrap();
        assert_eq!(rrset.records.len(), 1);
        assert_eq!(
            rrset.records[0].rdata,
            RData::Raw {
                type_code: 65400,
                data: vec![0xde, 0xad, 0xbe, 0xef],
            }
        );
    }

    #[test]
    fn generic_type_syntax_for_known_types_keeps_the_registered_type_and_its_meaning() {
        // RFC 3597 §5: TYPE1 \# is an A record and is treated as one.
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\nwww TYPE1 \\# 4 c0000201\n",
            &origin,
        )
        .unwrap();
        let owner = DnsName::from_str("www.example.com").unwrap();
        let rrset = zone.lookup(&owner, RecordType::A).unwrap();
        assert_eq!(
            rrset.records[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 1))
        );
    }

    #[test]
    fn soa_in_generic_form_loads_as_the_zone_soa_instead_of_panicking() {
        // WIRE-A-1: `SOA \#` and `TYPE6 \#` used to reach unreachable!().
        let origin = DnsName::from_str("example.").unwrap();
        for rtype in ["SOA", "TYPE6"] {
            let zone = parse_zone_str(
                &format!(
                    "@ 3600 IN {rtype} \\# 22 0000 00000001 00000e10 00000708 00127500 0000012c\n@ 300 IN NS ns.example.\nwww 300 IN A 192.0.2.1\n"
                ),
                &origin,
            )
            .unwrap_or_else(|error| panic!("{rtype}: {error}"));
            assert_eq!(zone.soa.serial, 1, "{rtype}");
            assert_eq!(zone.soa.refresh, 3600);
            assert_eq!(zone.soa.minimum, 300);
            assert_eq!(zone.soa.mname, DnsName::root());
        }
        // A compression pointer means nothing outside a message.
        let compressed = parse_zone_str(
            "@ 3600 IN SOA \\# 25 01 61 00 c0 00 00000001 00000e10 00000708 00127500 0000012c\n",
            &origin,
        );
        assert!(compressed.is_err(), "{compressed:?}");
    }

    fn generic_hex(data: &[u8]) -> String {
        data.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn every_record_type_in_generic_form_goes_through_the_zone_file_parser_without_panicking() {
        // WIRE-A-1: no type code and no payload may panic the parser. A
        // typed type that parses must come back as its typed variant.
        let origin = DnsName::from_str("example.").unwrap();
        let soa = "@ 3600 IN SOA ns.example. host.example. 1 3600 600 86400 300\n";
        let mut typed = 0;
        for code in crate::protocol::rdata::generic_type_codes() {
            let rtype = RecordType::from(code);
            for data in crate::protocol::rdata::generic_payloads(u64::from(code) + 1) {
                let hex = generic_hex(&data);
                let rdata = if data.is_empty() {
                    String::from("\\# 0")
                } else {
                    format!("\\# {} {hex}", data.len())
                };
                let parsed = parse_rdata(rtype, &split_masterfile_tokens(&rdata), &origin);
                if let Ok(RData::Raw { type_code, .. }) = &parsed {
                    assert_eq!(*type_code, code);
                    assert!(
                        !matches!(
                            rtype,
                            RecordType::A
                                | RecordType::AAAA
                                | RecordType::NS
                                | RecordType::CNAME
                                | RecordType::PTR
                                | RecordType::MX
                                | RecordType::AFSDB
                                | RecordType::X25
                                | RecordType::ISDN
                                | RecordType::RT
                                | RecordType::SOA
                                | RecordType::TXT
                                | RecordType::SRV
                                | RecordType::CAA
                                | RecordType::HINFO
                                | RecordType::SVCB
                                | RecordType::HTTPS
                        ),
                        "TYPE{code} has a typed form but stayed opaque"
                    );
                } else if parsed.is_ok() {
                    typed += 1;
                }
                let zone = if code == 6 {
                    format!("@ 3600 IN TYPE6 {rdata}\n")
                } else {
                    format!("{soa}x 300 IN TYPE{code} {rdata}\n")
                };
                let _ = parse_zone_str(&zone, &origin);
            }
        }
        assert!(typed > 0, "no payload produced typed RDATA");
        // Every typed sample in generic form loads as itself.
        for (rtype, rdata) in crate::protocol::rdata::typed_rdata_samples() {
            let mut wire = Vec::new();
            rdata.encode(&mut wire);
            let generic = format!("\\# {} {}", wire.len(), generic_hex(&wire));
            assert_eq!(
                parse_rdata(rtype, &split_masterfile_tokens(&generic), &origin).unwrap(),
                rdata,
                "{rtype}"
            );
        }
    }

    #[test]
    fn known_types_in_generic_form_are_served_with_their_type_semantics() {
        // WIRE-A-5: a CNAME in \# form is chased; MX and NS in \# form are
        // typed so the engine adds their address records.
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\n\
             www CNAME \\# 15 0174076578616d706c6503636f6d00\n\
             t A 192.0.2.1\n\
             @ MX \\# 18 000a026d78076578616d706c6503636f6d00\n\
             sub NS \\# 16 026e73076578616d706c6503636f6d00\n",
            &origin,
        )
        .unwrap();
        let name = |text: &str| DnsName::from_str(text).unwrap();
        assert_eq!(
            zone.lookup(&name("www.example.com."), RecordType::CNAME)
                .unwrap()
                .records[0]
                .rdata,
            RData::CNAME(name("t.example.com."))
        );
        assert_eq!(
            zone.lookup(&origin, RecordType::MX).unwrap().records[0].rdata,
            RData::MX {
                preference: 10,
                exchange: name("mx.example.com.")
            }
        );
        assert_eq!(
            zone.lookup(&name("sub.example.com."), RecordType::NS)
                .unwrap()
                .records[0]
                .rdata,
            RData::NS(name("ns.example.com."))
        );
    }

    #[test]
    fn generic_rfc3597_afsdb_and_rt_restore_typed_rdata_semantics() {
        let origin = DnsName::from_str("example.com.").unwrap();
        for (rtype, preference, expected_type) in [
            (RecordType::AFSDB, 1u16, RecordType::AFSDB),
            (RecordType::RT, 2u16, RecordType::RT),
        ] {
            let hostname = DnsName::from_str("relay.example.com.").unwrap();
            let mut wire = preference.to_be_bytes().to_vec();
            hostname.encode(&mut wire);
            let hex = wire
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let parsed =
                parse_rdata(rtype, &["\\#", &wire.len().to_string(), &hex], &origin).unwrap();
            assert_eq!(u16::from(expected_type), u16::from(rtype));
            match parsed {
                RData::AFSDB {
                    subtype,
                    hostname: actual,
                } if rtype == RecordType::AFSDB => {
                    assert_eq!(subtype, preference);
                    assert_eq!(actual, hostname);
                }
                RData::RT {
                    preference: actual_preference,
                    intermediate_host,
                } if rtype == RecordType::RT => {
                    assert_eq!(actual_preference, preference);
                    assert_eq!(intermediate_host, hostname);
                }
                other => panic!("generic {rtype} did not restore typed RDATA: {other:?}"),
            }
        }
    }

    /// The examples of RFC 3597 §5, in class IN (the only class of a zone).
    #[test]
    fn parses_the_rfc3597_examples() {
        let origin = DnsName::from_str("example").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\n\
             a CLASS1 TYPE731 \\# 6 abcd (\n  ef 01 23 45 )\n\
             b IN TYPE62347 \\# 0\n\
             e IN A \\# 4 0A000001\n\
             f CLASS1 TYPE1 10.0.0.2\n",
            &origin,
        )
        .unwrap();
        let raw = |type_code: u16, data: &[u8]| RData::Raw {
            type_code,
            data: data.to_vec(),
        };
        for (owner, rtype, expected) in [
            ("a", 731, raw(731, &[0xab, 0xcd, 0xef, 0x01, 0x23, 0x45])),
            ("b", 62347, raw(62347, &[])),
            ("e", 1, RData::A("10.0.0.1".parse().unwrap())),
            ("f", 1, RData::A("10.0.0.2".parse().unwrap())),
        ] {
            let owner = DnsName::from_str(&format!("{owner}.example")).unwrap();
            let rrset = zone.lookup(&owner, RecordType::from(rtype)).unwrap();
            assert_eq!(rrset.records[0].rdata, expected, "{owner}");
        }
    }

    #[test]
    fn rejects_malformed_rfc3597_generic_rdata() {
        let origin = DnsName::from_str("example.com").unwrap();
        let rtype = RecordType::Unknown(65400);
        assert!(parse_rdata(rtype, &["\\#", "3", "aabb"], &origin).is_err());
        assert!(parse_rdata(rtype, &["\\#", "1", "0g"], &origin).is_err());
        assert!(parse_rdata(rtype, &["\\#", "1", "abc"], &origin).is_err());
        // RFC 3597 §5: each word has an even number of digits.
        assert!(parse_rdata(rtype, &["\\#", "2", "abc", "d"], &origin).is_err());
        assert!(parse_rdata(rtype, &["\\#", "1", "+f"], &origin).is_err());
        assert!(parse_rdata(rtype, &["\\#", "2", "\u{20ac}a"], &origin).is_err());
        assert!(parse_rdata(rtype, &["\\#"], &origin).is_err());
        assert_eq!(
            parse_rdata(rtype, &["\\#", "0"], &origin).unwrap(),
            RData::Raw {
                type_code: 65400,
                data: vec![],
            }
        );
        assert!(parse_rdata(RecordType::NSEC, &["\\#", "0"], &origin).is_err());
    }

    #[test]
    fn rejects_query_meta_and_reserved_types_as_zone_file_data() {
        let origin = DnsName::from_str("example.com").unwrap();
        for code in [0, 41, 249, 250, 251, 252, 253, 254, 255, 65_535] {
            assert!(
                parse_rdata(RecordType::from(code), &["\\#", "0"], &origin).is_err(),
                "TYPE{code} must not be stored as zone data"
            );
        }
        for code in [127, 256, 61_440, 65_279, 65_280, 65_534] {
            assert!(
                parse_rdata(RecordType::from(code), &["\\#", "0"], &origin).is_ok(),
                "TYPE{code} is in an allowed data/private-use range"
            );
        }
    }

    #[test]
    fn parses_native_nsec_type_bitmap_syntax() {
        let origin = DnsName::from_str("example.com").unwrap();
        let parsed = parse_rdata(
            RecordType::NSEC,
            &["next", "NS", "SOA", "RRSIG", "NSEC", "DNSKEY"],
            &origin,
        )
        .unwrap();
        let RData::Raw { type_code, data } = parsed else {
            panic!("NSEC must be preserved as wire RDATA");
        };
        assert_eq!(type_code, u16::from(RecordType::NSEC));
        assert_eq!(
            data,
            vec![
                4, b'n', b'e', b'x', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c',
                b'o', b'm', 0, 0, 7, 0x22, 0, 0, 0, 0, 0x03, 0x80,
            ]
        );
        assert!(parse_rdata(RecordType::NSEC, &["next", "TYPE65400"], &origin).is_ok());
        assert!(parse_rdata(RecordType::NSEC, &["next", "OPT"], &origin).is_err());
        assert!(parse_rdata(RecordType::NSEC, &["next", "ANY"], &origin).is_err());
        assert!(parse_rdata(RecordType::NSEC, &["next"], &origin).is_err());
        assert!(parse_rdata(RecordType::NSEC, &["next", "NOT-A-TYPE"], &origin).is_err());
    }

    #[test]
    fn parses_native_nsec3_salt_hash_and_type_bitmap_syntax() {
        let origin = DnsName::from_str("example.com").unwrap();
        let parsed = parse_rdata(
            RecordType::NSEC3,
            &[
                "1",
                "0",
                "0",
                "-",
                "00000000000000000000000000000000",
                "NS",
                "SOA",
                "RRSIG",
                "NSEC3",
            ],
            &origin,
        )
        .unwrap();
        let RData::Raw { type_code, data } = parsed else {
            panic!("NSEC3 must be preserved as wire RDATA");
        };
        assert_eq!(type_code, u16::from(RecordType::NSEC3));
        assert_eq!(&data[..7], &[1, 0, 0, 0, 0, 20, 0]);
        assert!(data[6..26].iter().all(|byte| *byte == 0));
        assert_eq!(&data[26..], &[0, 7, 0x22, 0, 0, 0, 0, 0x02, 0x20]);

        let with_salt = parse_rdata(
            RecordType::NSEC3,
            &["1", "1", "12", "a1B2", "00000000000000000000000000000000"],
            &origin,
        )
        .unwrap();
        let RData::Raw { data, .. } = with_salt else {
            panic!("NSEC3 must be preserved as wire RDATA");
        };
        assert_eq!(&data[..9], &[1, 1, 0, 12, 2, 0xa1, 0xb2, 20, 0]);
        assert!(parse_rdata(RecordType::NSEC3, &["1", "0", "0", "-", "!"], &origin).is_err());

        let params =
            parse_rdata(RecordType::Unknown(51), &["1", "0", "12", "a1B2"], &origin).unwrap();
        assert_eq!(
            params,
            RData::Raw {
                type_code: 51,
                data: vec![1, 0, 0, 12, 2, 0xa1, 0xb2],
            }
        );
        assert!(parse_rdata(RecordType::Unknown(51), &["1", "1", "0", "-"], &origin).is_err());
    }

    #[test]
    fn validates_dnssec_rfc3597_structures_before_preserving_bytes() {
        let valid_nsec = [1, b'x', 0, 0, 1, 0x40];
        assert!(validate_generic_rdata(RecordType::NSEC, &valid_nsec).is_ok());
        assert!(validate_generic_rdata(RecordType::NSEC, &[]).is_err());

        let mut valid_nsec3 = vec![1, 0, 0, 0, 0, 20];
        valid_nsec3.extend_from_slice(&[0; 20]);
        valid_nsec3.extend_from_slice(&[0, 1, 0x40]);
        assert!(validate_generic_rdata(RecordType::NSEC3, &valid_nsec3).is_ok());
        valid_nsec3.truncate(26);
        assert!(validate_generic_rdata(RecordType::NSEC3, &valid_nsec3).is_ok());
        valid_nsec3.extend_from_slice(&[0, 1, 0x40]);
        valid_nsec3[1] = 0x80;
        assert!(validate_generic_rdata(RecordType::NSEC3, &valid_nsec3).is_err());
    }

    #[test]
    fn parses_dnssec_presentation_records_into_wire_rdata() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\n@ DNSKEY 257 3 15 AQID\n@ DS 12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\nwww A 192.0.2.1\nwww RRSIG A 15 2 300 20240201000000 20240101000000 12345 example.com. AQID\n",
            &origin,
        )
        .unwrap();

        let dnskey = zone.lookup(&origin, RecordType::DNSKEY).unwrap();
        assert_eq!(
            dnskey.records[0].rdata,
            RData::Raw {
                type_code: u16::from(RecordType::DNSKEY),
                data: vec![1, 1, 3, 15, 1, 2, 3],
            }
        );
        let ds = zone.lookup(&origin, RecordType::DS).unwrap();
        assert_eq!(
            ds.records[0].rdata,
            RData::Raw {
                type_code: u16::from(RecordType::DS),
                data: vec![
                    0x30, 0x39, 15, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
                ],
            }
        );
        let owner = DnsName::from_str("www.example.com").unwrap();
        let rrsig_rr = &zone.lookup(&owner, RecordType::RRSIG).unwrap().records[0];
        let RData::Raw { data, .. } = &rrsig_rr.rdata else {
            panic!("RRSIG should be preserved as typed raw wire data");
        };
        let rrsig = crate::dnssec::algorithms::RrsigData::from_rdata(data).unwrap();
        assert_eq!(rrsig.type_covered, u16::from(RecordType::A));
        assert_eq!(
            rrsig.algorithm,
            crate::dnssec::algorithms::Algorithm::Ed25519
        );
        assert_eq!(rrsig.original_ttl, 300);
        assert_eq!(rrsig.sig_expiration, 1_706_745_600);
        assert_eq!(rrsig.sig_inception, 1_704_067_200);
        assert_eq!(rrsig.key_tag, 12345);
        assert_eq!(rrsig.signature, vec![1, 2, 3]);
    }

    #[test]
    fn rejects_invalid_dnssec_presentation_fields() {
        let origin = DnsName::from_str("example.com").unwrap();
        assert!(parse_rdata(RecordType::DNSKEY, &["257", "2", "15", "AQID"], &origin).is_err());
        assert!(parse_rdata(RecordType::DNSKEY, &["257", "3", "15", "!!!"], &origin).is_err());
        assert!(parse_rdata(RecordType::DS, &["1", "8", "2", "aabb"], &origin).is_err());
        assert!(
            parse_rdata(
                RecordType::RRSIG,
                &[
                    "A",
                    "15",
                    "2",
                    "300",
                    "20240230000000",
                    "20240101000000",
                    "1",
                    "example.com.",
                    "AQID"
                ],
                &origin
            )
            .is_err()
        );
    }

    #[test]
    fn test_parse_simple_zone() {
        let zone_content = r#"
$TTL 3600
@   IN  SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 300
@   IN  NS  ns1.example.com.
@   IN  NS  ns2.example.com.
@   IN  A   93.184.216.34
www IN  A   93.184.216.34
@   IN  MX  10 mail.example.com.
mail IN A   93.184.216.35
@   IN  TXT "v=spf1 include:_spf.example.com ~all"
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        assert_eq!(zone.origin, origin);
        assert_eq!(zone.soa.serial, 2024010101);

        // Check A record at apex
        let apex_a = zone.lookup(&origin, RecordType::A);
        assert!(apex_a.is_some());

        // Check www A record
        let www = DnsName::from_str("www.example.com").unwrap();
        let www_a = zone.lookup(&www, RecordType::A);
        assert!(www_a.is_some());

        // Check MX record
        let mx = zone.lookup(&origin, RecordType::MX);
        assert!(mx.is_some());

        // Check NS records
        let ns = zone.lookup(&origin, RecordType::NS);
        assert!(ns.is_some());
        assert_eq!(ns.unwrap().records.len(), 2);
    }

    fn zone_with(records: &str) -> Result<Vec<String>, String> {
        let origin = DnsName::from_str("example.com.").unwrap();
        let content = format!(
            "$TTL 300\n@ IN SOA ns hostmaster 1 3600 600 86400 120\n@ IN NS ns\nns IN A 192.0.2.1\n{records}"
        );
        let zone = parse_zone_str(&content, &origin).map_err(|error| error.to_string())?;
        let mut found: Vec<String> = zone
            .rrsets
            .values()
            .flat_map(|rrset| &rrset.records)
            .filter(|rr| rr.name != origin && !rr.name.to_dotted().starts_with("ns."))
            .map(|rr| {
                let rdata = crate::protocol::presentation::format_rdata(&rr.rdata)
                    .unwrap_or_else(|| format!("{:?}", rr.rdata));
                format!("{} {} {rdata}", rr.name.to_presentation(), rr.rtype)
            })
            .collect();
        found.sort();
        Ok(found)
    }

    #[test]
    fn rfc1035_omitted_ttl_is_the_last_stated_one() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let ttls = |content: &str| {
            let zone = parse_zone_str(content, &origin).unwrap();
            ["ns", "a", "b"].map(|owner| {
                let name = DnsName::from_str(&format!("{owner}.example.com.")).unwrap();
                zone.lookup(&name, RecordType::A).unwrap().ttl
            })
        };
        let soa = "IN SOA ns hostmaster 1 3600 600 86400 120";
        assert_eq!(
            ttls(&format!(
                "@ {soa}\n@ NS ns\nns A 192.0.2.1\na 90 A 192.0.2.2\nb A 192.0.2.3\n"
            )),
            [3600, 90, 90]
        );
        // RFC 2308 section 4: $TTL counts for every record after it.
        assert_eq!(
            ttls(&format!(
                "@ 700 {soa}\n@ NS ns\nns A 192.0.2.1\n$TTL 60\na 90 A 192.0.2.2\nb A 192.0.2.3\n"
            )),
            [700, 90, 60]
        );
    }

    #[test]
    fn rfc1035_quoted_strings_can_span_lines() {
        assert_eq!(
            zone_with("t TXT ( \"one ; (\r\n  two\" ; comment\n \"three\" )\nu A 192.0.2.2\n"),
            Ok(vec![
                "t.example.com. TXT \"one ; (\\010  two\" \"three\"".to_string(),
                "u.example.com. A 192.0.2.2".to_string(),
            ])
        );
        assert_eq!(
            zone_with("t TXT \"one\nu A 192.0.2.2\n"),
            Err("line 5: unterminated quoted character-string".to_string())
        );
        assert!(zone_with("t TXT \"one\nu TXT \"two\"\nv A 192.0.2.2\n").is_err());
    }

    #[test]
    fn rfc1035_names_can_be_quoted_and_escaped() {
        assert_eq!(
            zone_with(
                "\"a\" A 192.0.2.2\n\"b c\" CNAME \"d e\"\n$ORIGIN x\\ y\nf MX 10 \"g.example.com.\"\n"
            ),
            Ok(vec![
                "a.example.com. A 192.0.2.2".to_string(),
                "b\\032c.example.com. CNAME d\\032e.example.com.".to_string(),
                "f.x\\032y.example.com. MX 10 g.example.com.".to_string(),
            ])
        );
        for broken in [
            "a\"b\" A 192.0.2.2\n",
            "a CNAME \"b\"c\n",
            "\"\" A 192.0.2.2\n",
        ] {
            assert!(zone_with(broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn only_ascii_whitespace_separates_items() {
        assert_eq!(
            zone_with("t TXT a\u{a0}b\n"),
            Ok(vec!["t.example.com. TXT \"a\\194\\160b\"".to_string()])
        );
    }

    #[test]
    fn rfc1035_hinfo_strings_can_be_empty() {
        assert_eq!(
            zone_with("h HINFO \"\" \"\"\n"),
            Ok(vec!["h.example.com. HINFO \"\" \"\"".to_string()])
        );
        assert!(zone_with("h HINFO \"\"\n").is_err());
    }

    #[test]
    fn every_iana_mnemonic_names_its_type() {
        for (mnemonic, code) in [("APL", 42), ("DSYNC", 66), ("nxname", 128), ("DLV", 32769)] {
            assert_eq!(
                parse_record_type(mnemonic).map(u16::from),
                Some(code),
                "{mnemonic}"
            );
        }
        for (mnemonic, code) in IANA_TYPE_CODES.iter() {
            assert_eq!(parse_record_type(mnemonic).map(u16::from), Some(*code));
        }
        for unknown in ["AXFR", "RESERVED", "*", "APLX", "TYPE", "TYPE65536"] {
            assert_eq!(parse_record_type(unknown), None, "{unknown}");
        }
        // The bitmap of BIND for the same list.
        assert_eq!(
            encode_type_bitmaps(&["A", "APL", "DSYNC", "KEY", "SPF"], false),
            encode_type_bitmaps(&["TYPE1", "TYPE42", "TYPE66", "TYPE25", "TYPE99"], false)
        );
        assert!(zone_with("n EUI48 \\# 6 00005e00532a\n").is_ok());
        assert!(zone_with("n EUI48 00-00-5e-00-53-2a\n").is_err());
        assert!(zone_with("n TSIG \\# 1 00\n").is_err());
    }

    #[test]
    fn test_parse_zone_with_origin_directive() {
        let zone_content = r#"
$ORIGIN example.com.
$TTL 300
@   SOA ns1 admin 1 3600 900 604800 300
@   NS  ns1
ns1 A   192.0.2.1
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        let ns1 = DnsName::from_str("ns1.example.com").unwrap();
        assert!(zone.lookup(&ns1, RecordType::A).is_some());
    }

    #[test]
    fn test_parse_multiline_soa() {
        let zone_content = r#"
$TTL 3600
$ORIGIN example.com.
@   IN  SOA ns1.example.com. admin.example.com. (
        2024010101  ; Serial
        3600        ; Refresh
        900         ; Retry
        604800      ; Expire
        300         ; Negative TTL
    )
@   IN  NS  ns1.example.com.
ns1 IN  A   192.0.2.1
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        assert_eq!(zone.soa.serial, 2024010101);
        assert_eq!(zone.soa.refresh, 3600);
        assert_eq!(zone.soa.retry, 900);
        assert_eq!(zone.soa.expire, 604800);
        assert_eq!(zone.soa.minimum, 300);
        let ns1 = DnsName::from_str("ns1.example.com").unwrap();
        assert!(zone.lookup(&ns1, RecordType::A).is_some());
    }

    #[test]
    fn test_parse_semicolon_and_parens_inside_quotes() {
        let zone_content = r#"
@   IN  SOA ns1 admin 1 3600 900 604800 300
@   IN  NS  ns1
sel._domainkey IN TXT ( "v=DKIM1; k=rsa; "
                        "p=MIGf(abc)" ) ; trailing comment
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        let name = DnsName::from_str("sel._domainkey.example.com").unwrap();
        let rrset = zone.lookup(&name, RecordType::TXT).unwrap();
        match &rrset.records[0].rdata {
            RData::TXT(strings) => {
                assert_eq!(strings[0], b"v=DKIM1; k=rsa; ".to_vec());
                assert_eq!(strings[1], b"p=MIGf(abc)".to_vec());
            }
            other => panic!("expected TXT, got {:?}", other),
        }
    }

    #[test]
    fn test_logical_lines_reports_start_line() {
        let lines =
            logical_lines("; header\n\na IN A 192.0.2.1\nb IN SOA ns1 admin (\n 1 2 3 4 5 )\n")
                .unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].0, 3);
        assert_eq!(lines[1].0, 4);
        assert!(lines[1].1.contains("1 2 3 4 5"));
        assert!(!lines[0].2);
        assert!(!lines[1].2);
    }

    #[test]
    fn distinguishes_owner_names_that_match_rr_types_from_omitted_owners() {
        let origin = DnsName::from_str("example.com").unwrap();
        let content = "$TTL 300\n@ IN SOA ns hostmaster 1 3600 900 604800 300\n@ IN NS ns\nA IN A 192.0.2.1\n  IN AAAA 2001:db8::1\n";
        let zone = parse_zone_str(content, &origin).unwrap();
        let owner = DnsName::from_str("A.example.com").unwrap();
        assert!(zone.lookup(&owner, RecordType::A).is_some());
        assert!(zone.lookup(&owner, RecordType::AAAA).is_some());
    }

    #[test]
    fn test_unbalanced_parens_are_errors() {
        let origin = DnsName::from_str("example.com").unwrap();
        let unclosed = "@ IN SOA ns1 admin (\n 1 3600 900 604800 300\n";
        assert!(matches!(
            parse_zone_str(unclosed, &origin),
            Err(ParseError::Syntax { line: 1, .. })
        ));
        let stray = "@ IN SOA ns1 admin 1 3600 900 604800 300 )\n";
        assert!(matches!(
            parse_zone_str(stray, &origin),
            Err(ParseError::Syntax { line: 1, .. })
        ));
    }

    #[test]
    fn rejects_non_in_zone_classes() {
        let origin = DnsName::from_str("example.com").unwrap();
        let input = "@ CH SOA ns1 admin 1 3600 900 604800 300\n";
        assert!(matches!(
            parse_zone_str(input, &origin),
            Err(ParseError::Syntax { message, .. }) if message.contains("class IN only")
        ));
    }

    /// Issue #36: a zone file is refused, like a PostgreSQL snapshot, when
    /// its apex has no NS RRset (RFC 2181 §6.1, AUTH-009), when a CNAME owner
    /// holds other data or a second CNAME, or when the apex is a CNAME (RFC
    /// 2181 §10.1, RR-008). RRSIG and NSEC beside a CNAME are accepted (RFC
    /// 4035 §2.5).
    #[test]
    fn rfc2181_zone_load_enforces_apex_ns_and_cname_exclusivity() {
        let origin = DnsName::from_str("example.com").unwrap();
        let soa = "$TTL 300\n@ SOA ns.example.com. admin.example.com. 1 3600 900 604800 300\n";
        let head = format!("{soa}@ NS ns.example.com.\nns A 192.0.2.53\n");
        for (zone, expected) in [
            (
                format!("{soa}www A 192.0.2.1\n"),
                "the zone apex has no NS RRset",
            ),
            (
                format!("{head}www CNAME ns.example.com.\nwww A 192.0.2.2\n"),
                "a CNAME owner can hold only RRSIG and NSEC",
            ),
            (
                format!("{head}www A 192.0.2.2\nwww CNAME ns.example.com.\n"),
                "a CNAME owner can hold only RRSIG and NSEC",
            ),
            (
                format!("{head}www CNAME a.example.com.\nwww CNAME b.example.com.\n"),
                "an owner can hold only one CNAME record",
            ),
            (
                format!("{head}@ CNAME target.example.net.\n"),
                "a CNAME owner can hold only RRSIG and NSEC",
            ),
            (
                format!("{head}d DNAME t.example.net.\nx.d A 192.0.2.1\n"),
                "records cannot exist below a DNAME owner",
            ),
        ] {
            let error = parse_zone_str(&zone, &origin).expect_err(&zone).to_string();
            assert!(error.contains(expected), "{zone}: {error}");
        }
        let signed_cname = format!(
            "{head}www CNAME ns.example.com.\nwww RRSIG CNAME 15 3 300 20280201000000 20280101000000 12345 example.com. AQID\nwww NSEC zz.example.com. CNAME RRSIG NSEC\n"
        );
        let accepted = parse_zone_str(&signed_cname, &origin);
        assert!(accepted.is_ok(), "{accepted:?}");
    }

    #[test]
    fn rejects_non_apex_and_duplicate_soa_records() {
        let origin = DnsName::from_str("example.com").unwrap();
        let non_apex = "child SOA ns1 admin 1 3600 900 604800 300\n";
        assert!(matches!(
            parse_zone_str(non_apex, &origin),
            Err(ParseError::Syntax { message, .. }) if message.contains("zone apex")
        ));
        let duplicate = concat!(
            "@ SOA ns1 admin 1 3600 900 604800 300\n",
            "@ SOA ns1 admin 2 3600 900 604800 300\n",
        );
        assert!(matches!(
            parse_zone_str(duplicate, &origin),
            Err(ParseError::Syntax { message, .. }) if message.contains("exactly one SOA")
        ));
    }

    #[test]
    fn rejects_inconsistent_ttl_and_duplicate_rdata_in_master_file() {
        let origin = DnsName::from_str("example.com").unwrap();
        let different_ttl = concat!(
            "@ SOA ns1 admin 1 3600 900 604800 300\n",
            "www 300 IN A 192.0.2.1\n",
            "www 301 IN A 192.0.2.2\n",
        );
        assert!(matches!(
            parse_zone_str(different_ttl, &origin),
            Err(ParseError::Syntax { message, .. }) if message.contains("TTL")
        ));

        let duplicate = concat!(
            "@ SOA ns1 admin 1 3600 900 604800 300\n",
            "www IN A 192.0.2.1\n",
            "www IN A 192.0.2.1\n",
        );
        assert!(matches!(
            parse_zone_str(duplicate, &origin),
            Err(ParseError::Syntax { message, .. }) if message.contains("duplicate")
        ));
    }

    #[test]
    fn test_resolve_name_absolute() {
        let origin = DnsName::from_str("example.com").unwrap();
        let name = resolve_name("foo.bar.com.", &origin).unwrap();
        assert_eq!(name.to_dotted(), "foo.bar.com.");
    }

    #[test]
    fn test_resolve_name_relative() {
        let origin = DnsName::from_str("example.com").unwrap();
        let name = resolve_name("www", &origin).unwrap();
        assert_eq!(name.to_dotted(), "www.example.com.");
    }

    #[test]
    fn test_resolve_name_at() {
        let origin = DnsName::from_str("example.com").unwrap();
        let name = resolve_name("@", &origin).unwrap();
        assert_eq!(name, origin);
    }
}

#[cfg(test)]
mod presentation_tests {
    use super::{
        parse_class_opt, parse_rdata, parse_record_type, parse_zone_str, resolve_name,
        split_masterfile_tokens,
    };
    use crate::protocol::name::DnsName;
    use crate::protocol::presentation::format_rdata;
    use crate::protocol::rdata::{CaaData, RData};
    use crate::protocol::record::{RecordClass, RecordType};

    fn hex(text: &str) -> Vec<u8> {
        let digits: String = text.split_whitespace().collect();
        (0..digits.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&digits[index..index + 2], 16).unwrap())
            .collect()
    }

    fn wire(rdata: &RData) -> Vec<u8> {
        let mut wire = Vec::new();
        rdata.encode(&mut wire);
        wire
    }

    fn parse(rtype: RecordType, presentation: &str) -> Result<RData, String> {
        parse_rdata(
            rtype,
            &split_masterfile_tokens(presentation),
            &DnsName::root(),
        )
    }

    /// RFC 9460 Appendix D.1 and D.2 (figure numbers as in the RFC): type,
    /// presentation forms, the RDATA octets (the RFC's `\#` hex), and the
    /// presentation this server writes for those octets.
    type Vector = (
        u8,
        RecordType,
        Vec<&'static str>,
        &'static str,
        &'static str,
    );

    fn appendix_d_vectors() -> Vec<Vector> {
        vec![
            (
                2,
                RecordType::HTTPS,
                vec!["0 foo.example.com."],
                "0000 03666f6f076578616d706c6503636f6d00",
                "0 foo.example.com.",
            ),
            (3, RecordType::SVCB, vec!["1 ."], "0001 00", "1 ."),
            (
                4,
                RecordType::SVCB,
                vec!["16 foo.example.com. port=53"],
                "0010 03666f6f076578616d706c6503636f6d00 0003 0002 0035",
                "16 foo.example.com. port=53",
            ),
            (
                5,
                RecordType::SVCB,
                vec!["1 foo.example.com. key667=hello"],
                "0001 03666f6f076578616d706c6503636f6d00 029b 0005 68656c6c6f",
                "1 foo.example.com. key667=hello",
            ),
            (
                6,
                RecordType::SVCB,
                vec![r#"1 foo.example.com. key667="hello\210qoo""#],
                "0001 03666f6f076578616d706c6503636f6d00 029b 0009 68656c6c6fd2716f6f",
                r"1 foo.example.com. key667=hello\210qoo",
            ),
            (
                7,
                RecordType::SVCB,
                vec![r#"1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1""#],
                "0001 03666f6f076578616d706c6503636f6d00 0006 0020 \
                 20010db8000000000000000000000001 20010db8000000000000000000530001",
                "1 foo.example.com. ipv6hint=2001:db8::1,2001:db8::53:1",
            ),
            (
                8,
                RecordType::SVCB,
                vec![r#"1 example.com. ipv6hint="2001:db8:122:344::192.0.2.33""#],
                "0001 076578616d706c6503636f6d00 0006 0010 20010db8012203440000 0000c0000221",
                "1 example.com. ipv6hint=2001:db8:122:344::c000:221",
            ),
            (
                9,
                RecordType::SVCB,
                vec![
                    "16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1",
                ],
                "0010 03666f6f076578616d706c65036f726700 0000 0004 0001 0004 \
                 0001 0009 02 6832 05 68332d3139 0004 0004 c0000201",
                "16 foo.example.org. mandatory=alpn,ipv4hint alpn=h2,h3-19 ipv4hint=192.0.2.1",
            ),
            (
                10,
                RecordType::SVCB,
                vec![
                    r#"16 foo.example.org. alpn="f\\\\oo\\,bar,h2""#,
                    r"16 foo.example.org. alpn=f\\\092oo\092,bar,h2",
                ],
                "0010 03666f6f076578616d706c65036f726700 0001 000c 08 665c6f6f2c626172 02 6832",
                r"16 foo.example.org. alpn=f\\\\oo\\,bar,h2",
            ),
        ]
    }

    #[test]
    fn rfc9460_appendix_d_presentation_parses_to_the_exact_wire_octets() {
        for (figure, rtype, presentations, expected, _) in appendix_d_vectors() {
            for presentation in presentations {
                let rdata = parse(rtype, presentation)
                    .unwrap_or_else(|error| panic!("Figure {figure} {presentation}: {error}"));
                assert_eq!(
                    wire(&rdata),
                    hex(expected),
                    "Figure {figure}: {presentation}"
                );
            }
        }
    }

    #[test]
    fn rfc9460_appendix_d_wire_octets_format_to_presentation_that_parses_back() {
        for (figure, rtype, _, expected, formatted) in appendix_d_vectors() {
            let octets = hex(expected);
            let rdata = RData::from_generic(rtype, &octets).unwrap();
            let presentation = format_rdata(&rdata).unwrap();
            assert_eq!(presentation, formatted, "Figure {figure}");
            let reparsed = parse(rtype, &presentation).unwrap();
            assert_eq!(wire(&reparsed), octets, "Figure {figure}");
        }
    }

    #[test]
    fn rfc9460_appendix_d3_failure_cases_are_rejected() {
        for (figure, presentation) in [
            (11, "1 foo.example.com. key123=abc key123=def"),
            (12, "1 foo.example.com. mandatory"),
            (12, "1 foo.example.com. alpn"),
            (12, "1 foo.example.com. port"),
            (12, "1 foo.example.com. ipv4hint"),
            (12, "1 foo.example.com. ipv6hint"),
            (13, "1 foo.example.com. no-default-alpn=abc"),
            (14, "1 foo.example.com. mandatory=key123"),
            (15, "1 foo.example.com. mandatory=mandatory"),
            (16, "1 foo.example.com. mandatory=key123,key123 key123=abc"),
        ] {
            assert!(
                parse(RecordType::SVCB, presentation).is_err(),
                "Figure {figure}: {presentation}"
            );
        }
    }

    #[test]
    fn quoted_svcb_values_are_decoded_before_key_specific_parsing() {
        // WIRE-A-2: the quote characters are not part of the value. BIND
        // prints alpn="h2,h3"; it must give the IDs h2 and h3.
        for (presentation, params) in [
            (r#"1 . alpn="h2,h3""#, "0001 0006 026832 026833"),
            (r#"1 . port="443""#, "0003 0002 01bb"),
            (
                r#"1 . ipv4hint="192.0.2.1,192.0.2.2""#,
                "0004 0008 c0000201 c0000202",
            ),
            (
                r#"1 . alpn=h2 mandatory="alpn""#,
                "0000 0002 0001 0001 0003 026832",
            ),
            (r#"1 . key65000="a b""#, "fde8 0003 612062"),
            (r#"1 . key65000="""#, "fde8 0000"),
            (r"1 . alpn=h\050", "0001 0003 026832"),
        ] {
            let RData::SVCB(svcb) = parse(RecordType::SVCB, presentation).unwrap() else {
                panic!("SVCB");
            };
            assert_eq!(svcb.params, hex(params), "{presentation}");
        }
        // RFC 9461: a quoted HTTP ALPN at a DNS binding name still requires
        // dohpath (before the fix the ID was `"h2"` and slipped through).
        let RData::SVCB(dns) = parse(RecordType::SVCB, r#"1 dns.example. alpn="h2""#).unwrap()
        else {
            panic!("SVCB");
        };
        assert!(
            crate::protocol::rdata::validate_rfc9461_dns_svcb(
                &DnsName::from_str("_dns.resolver.example.").unwrap(),
                RecordType::SVCB,
                &RData::SVCB(dns),
            )
            .is_err()
        );
        for invalid in [
            r#"1 . alpn="h2"x"#,
            r#"1 . alpn="h2"#,
            // Decodes to `a\b`: in a value list a backslash may escape only
            // a comma or a backslash (Appendix A.1).
            r"1 . alpn=a\\b",
            r"1 . alpn=h2,",
            r"1 . port=+443",
            r"1 . alpn=h\25",
        ] {
            assert!(parse(RecordType::SVCB, invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn every_typed_sample_formats_to_presentation_that_parses_back_to_it() {
        for (rtype, rdata) in crate::protocol::rdata::typed_rdata_samples() {
            let presentation = format_rdata(&rdata).unwrap();
            let reparsed = parse(rtype, &presentation)
                .unwrap_or_else(|error| panic!("{rtype} {presentation}: {error}"));
            assert_eq!(reparsed, rdata, "{rtype}: {presentation}");
        }
        assert_eq!(
            format_rdata(&RData::Raw {
                type_code: 65400,
                data: vec![1]
            }),
            None
        );
    }

    #[test]
    fn wire_a13_rejects_short_decimal_escapes_in_uri_and_naptr() {
        let origin = DnsName::from_str("example.com.").unwrap();
        // Short decimal escapes (\1, \12, \1a) must be rejected per RFC 1035 §5.1.
        for bad_uri in [
            r#"10 1 "https://example.com/\1""#,
            r#"10 1 "https://example.com/\12""#,
            r#"10 1 "https://example.com/\1a""#,
        ] {
            let tokens = split_masterfile_tokens(bad_uri);
            assert!(
                parse_rdata(RecordType::Unknown(256), &tokens, &origin).is_err(),
                "URI short decimal escape must fail: {bad_uri}"
            );
        }
        for bad_naptr in [
            r#"100 10 "u" "E2U+sip" "!^.*$!sip:\1!" ."#,
            r#"100 10 "u" "E2U+sip" "!^.*$!sip:\12!" ."#,
            r#"100 10 "u" "E2U+sip" "!^.*$!sip:\1a!" ."#,
        ] {
            assert!(
                parse_rdata(RecordType::Unknown(35), &[bad_naptr], &origin).is_err(),
                "NAPTR short decimal escape must fail: {bad_naptr}"
            );
        }
        // Valid 3-digit decimal escape (\047 = '/') succeeds.
        let ok_uri = split_masterfile_tokens(r#"10 1 "https://example.com\047ok""#);
        assert!(parse_rdata(RecordType::Unknown(256), &ok_uri, &origin).is_ok());
        let ok_naptr = r#"100 10 "u" "E2U+sip" "!^.*$!sip:\065!" ."#;
        assert!(parse_rdata(RecordType::Unknown(35), &[ok_naptr], &origin).is_ok());
    }

    #[test]
    fn wire_a14_resolves_root_origin_and_escaped_trailing_dots() {
        let root = DnsName::root();
        let com = resolve_name("com", &root).expect("relative name under root origin");
        assert_eq!(com.to_dotted(), "com.");
        assert_eq!(resolve_name("@", &root).unwrap(), root);

        // Full root zone with $ORIGIN . and relative names.
        let root_zone = parse_zone_str(
            "$ORIGIN .\n\
             $TTL 300\n\
             @ IN SOA a.root-servers.net. nstld.verisign-grs.com. 1 1800 900 604800 86400\n\
             @ IN NS a.root-servers.net.\n\
             com IN NS a.gtld-servers.net.\n",
            &root,
        )
        .expect("root zone with relative labels must parse cleanly");
        assert!(
            root_zone
                .lookup(&DnsName::from_str("com.").unwrap(), RecordType::NS)
                .is_some()
        );

        // Escaped trailing dot (`foo\.`) is relative; double-backslash dot (`foo\\.`) is absolute.
        let origin = DnsName::from_str("example.com.").unwrap();
        let relative_escaped_dot =
            resolve_name(r"foo\.", &origin).expect("escaped trailing dot is relative");
        assert_eq!(relative_escaped_dot.wire_labels().len(), 3);
        assert_eq!(relative_escaped_dot.wire_labels()[0], b"foo.");
        assert_eq!(relative_escaped_dot.wire_labels()[1], b"example");
        assert_eq!(relative_escaped_dot.wire_labels()[2], b"com");

        let absolute_escaped_backslash =
            resolve_name(r"foo\\.", &origin).expect("double backslash before dot is absolute");
        assert_eq!(absolute_escaped_backslash.wire_labels().len(), 1);
        assert_eq!(absolute_escaped_backslash.wire_labels()[0], b"foo\\");

        // Dangling odd trailing backslashes must fail instead of escaping the
        // appended origin separator dot.
        for bad in [r"foo\", r"foo\\\"] {
            assert!(
                resolve_name(bad, &origin).is_err(),
                "dangling backslash {bad} must fail under non-root origin"
            );
            assert!(
                resolve_name(bad, &root).is_err(),
                "dangling backslash {bad} must fail under root origin"
            );
        }
        let escaped_backslash_relative =
            resolve_name(r"foo\\", &origin).expect("even trailing backslashes are valid");
        assert_eq!(escaped_backslash_relative.wire_labels().len(), 3);
        assert_eq!(escaped_backslash_relative.wire_labels()[0], b"foo\\");
    }

    #[test]
    fn wire_a15_parses_rfc3597_generic_class_syntax() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$ORIGIN example.com.\n\
             $TTL 300\n\
             @ CLASS1 SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n\
             @ class1 NS ns.example.com.\n\
             www 600 CLASS1 A 192.0.2.10\n\
             api CLASS1 600 A 192.0.2.11\n",
            &origin,
        )
        .expect("CLASS1 (IN) must parse per RFC 3597 §5");
        assert_eq!(
            zone.lookup(
                &DnsName::from_str("www.example.com.").unwrap(),
                RecordType::A
            )
            .unwrap()
            .records[0]
                .rdata,
            RData::A("192.0.2.10".parse().unwrap())
        );
        assert_eq!(
            zone.lookup(
                &DnsName::from_str("api.example.com.").unwrap(),
                RecordType::A
            )
            .unwrap()
            .records[0]
                .rdata,
            RData::A("192.0.2.11".parse().unwrap())
        );
        assert_eq!(parse_class_opt("CLASS1"), Some(RecordClass::IN));
        assert_eq!(parse_class_opt("CLASS3"), Some(RecordClass::CH));
        assert_eq!(parse_class_opt("CLASS4"), Some(RecordClass::HS));
        assert_eq!(parse_class_opt("CLASS255"), Some(RecordClass::ANY));
        assert_eq!(parse_class_opt("CLASS99"), Some(RecordClass::Unknown(99)));
        assert_eq!(parse_class_opt("CLASS+1"), None);
        assert_eq!(parse_class_opt("CLASS65536"), None);
        assert_eq!(parse_class_opt("CLASS"), None);
        assert_eq!(parse_record_type("TYPE+1"), None);
    }

    #[test]
    fn rr003_every_typed_and_opaque_record_roundtrips_through_zone_export_and_import() {
        let origin = DnsName::from_str("roundtrip.example.").unwrap();
        let mut zone_text = String::from(
            "$ORIGIN roundtrip.example.\n\
             $TTL 300\n\
             @ 300 IN SOA ns.roundtrip.example. hostmaster.roundtrip.example. 1 3600 900 604800 300\n\
             @ 300 IN NS ns.roundtrip.example.\n\
             ns 300 IN A 192.0.2.1\n",
        );

        let mut expected: Vec<(DnsName, RecordType, RData)> = Vec::new();
        for (idx, (rtype, rdata)) in crate::protocol::rdata::typed_rdata_samples()
            .into_iter()
            .enumerate()
        {
            if matches!(rtype, RecordType::SOA | RecordType::CNAME) {
                continue;
            }
            let owner_str = format!("t{idx}.roundtrip.example.");
            let presentation = format_rdata(&rdata).unwrap();
            zone_text.push_str(&format!("{owner_str} 300 IN {rtype} {presentation}\n"));
            expected.push((DnsName::from_str(&owner_str).unwrap(), rtype, rdata));
        }
        // CNAME at its own exclusive owner.
        let cname_rdata = RData::CNAME(DnsName::from_str("target.roundtrip.example.").unwrap());
        zone_text.push_str("alias.roundtrip.example. 300 IN CNAME target.roundtrip.example.\n");
        expected.push((
            DnsName::from_str("alias.roundtrip.example.").unwrap(),
            RecordType::CNAME,
            cname_rdata,
        ));
        // CAA with uppercase tag (RR-002 case preservation).
        let caa_rdata = RData::CAA(CaaData {
            flags: 0,
            tag: "ISSUE".into(),
            value: b"ca.example".to_vec(),
        });
        zone_text.push_str("caa-upper.roundtrip.example. 300 IN CAA 0 ISSUE \"ca.example\"\n");
        expected.push((
            DnsName::from_str("caa-upper.roundtrip.example.").unwrap(),
            RecordType::CAA,
            caa_rdata,
        ));
        // Opaque RFC 3597 TYPE#### + \# RDATA.
        for (code, bytes) in [
            (65_280u16, vec![]),
            (65_400u16, vec![0xde, 0xad, 0xbe, 0xef]),
        ] {
            let owner_str = format!("opaque-{code}.roundtrip.example.");
            let hex_part: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let generic = if bytes.is_empty() {
                "\\# 0".to_string()
            } else {
                format!("\\# {} {hex_part}", bytes.len())
            };
            zone_text.push_str(&format!("{owner_str} 300 IN TYPE{code} {generic}\n"));
            expected.push((
                DnsName::from_str(&owner_str).unwrap(),
                RecordType::from(code),
                RData::Raw {
                    type_code: code,
                    data: bytes,
                },
            ));
        }

        let imported = parse_zone_str(&zone_text, &origin)
            .expect("exported master file with all typed + opaque records must import cleanly");
        for (owner, rtype, expected_rdata) in expected {
            let rrset = imported
                .lookup(&owner, rtype)
                .unwrap_or_else(|| panic!("missing imported record {owner} {rtype}"));
            assert_eq!(
                rrset.records[0].rdata, expected_rdata,
                "mismatch for {owner} {rtype}"
            );
        }
    }

    #[test]
    fn rr004_zone_parser_rejects_query_meta_and_reserved_rrtypes() {
        let origin = DnsName::from_str("policy.example.").unwrap();
        for forbidden in [
            "bad 300 IN OPT \\# 0",
            "bad 300 IN ANY \\# 0",
            "bad 300 IN AXFR \\# 0",
            "bad 300 IN IXFR \\# 0",
            "bad 300 IN TYPE0 \\# 0",
            "bad 300 IN TYPE41 \\# 0",
            "bad 300 IN TYPE128 \\# 0",
            "bad 300 IN TYPE249 \\# 0",
            "bad 300 IN TYPE250 \\# 0",
            "bad 300 IN TYPE251 \\# 0",
            "bad 300 IN TYPE252 \\# 0",
            "bad 300 IN TYPE255 \\# 0",
            "bad 300 IN TYPE65535 \\# 0",
        ] {
            let zone_text = format!(
                "$ORIGIN policy.example.\n\
                 @ 300 IN SOA ns.policy.example. hostmaster.policy.example. 1 3600 900 604800 300\n\
                 @ 300 IN NS ns.policy.example.\n\
                 {forbidden}\n"
            );
            assert!(
                parse_zone_str(&zone_text, &origin).is_err(),
                "zone parser must reject query/meta/reserved RRTYPE: {forbidden}"
            );
        }
    }

    #[test]
    fn bind_generate_expands_ranges_modifiers_and_enforces_limits() {
        let origin = DnsName::from_str("gen.example.").unwrap();
        let text = "\
$TTL 300
@ IN SOA ns.gen.example. hostmaster.gen.example. 1 3600 900 604800 300
@ IN NS ns.gen.example.
ns IN A 192.0.2.1
$GENERATE 1-3 h$ IN A 192.0.2.$
$GENERATE 0-4/2 pool-${10,3,d} 60 IN A 198.51.100.${10}
$GENERATE 1-2 hex-${0,2,x} IN TXT \"lit-$$-${0,2,X}-${0,2,o}\"
$GENERATE 10-10 nib-${0,4,n} IN PTR host.gen.example.
";
        let zone = parse_zone_str(text, &origin).expect("$GENERATE should parse");
        let a_of = |name: &str| {
            let owner = DnsName::from_str(name).unwrap();
            zone.lookup(&owner, RecordType::A)
                .map(|rs| {
                    rs.records
                        .iter()
                        .map(|r| r.rdata.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            a_of("h1.gen.example."),
            vec![RData::A("192.0.2.1".parse().unwrap())]
        );
        assert_eq!(
            a_of("h2.gen.example."),
            vec![RData::A("192.0.2.2".parse().unwrap())]
        );
        assert_eq!(
            a_of("h3.gen.example."),
            vec![RData::A("192.0.2.3".parse().unwrap())]
        );
        assert_eq!(
            a_of("pool-010.gen.example."),
            vec![RData::A("198.51.100.10".parse().unwrap())]
        );
        assert_eq!(
            a_of("pool-012.gen.example."),
            vec![RData::A("198.51.100.12".parse().unwrap())]
        );
        assert_eq!(
            a_of("pool-014.gen.example."),
            vec![RData::A("198.51.100.14".parse().unwrap())]
        );
        assert!(
            zone.lookup(
                &DnsName::from_str("pool-011.gen.example.").unwrap(),
                RecordType::A
            )
            .is_none()
        );
        let txt = zone
            .lookup(
                &DnsName::from_str("hex-01.gen.example.").unwrap(),
                RecordType::TXT,
            )
            .unwrap();
        assert_eq!(
            txt.records[0].rdata,
            RData::TXT(vec![b"lit-$-01-01".to_vec()])
        );
        assert!(
            zone.lookup(
                &DnsName::from_str("nib-a.0.0.0.gen.example.").unwrap(),
                RecordType::PTR
            )
            .is_some()
        );

        // Rejects oversized ranges, bad steps, reversed bounds, negative offsets, and unclosed modifiers.
        for bad in [
            "$GENERATE 0-70000 h$ A 192.0.2.1\n",
            "$GENERATE 1-5/0 h$ A 192.0.2.$\n",
            "$GENERATE 5-1 h$ A 192.0.2.$\n",
            "$GENERATE 1-2 h${-5} A 192.0.2.$\n",
            "$GENERATE 1-2 h${0,2 A 192.0.2.$\n",
            "$GENERATE 1-2 h$ A 192.0.2.999\n",
        ] {
            let zone_text = format!(
                "$TTL 300\n@ IN SOA ns.gen.example. hostmaster.gen.example. 1 3600 900 604800 300\n@ IN NS ns.gen.example.\n{bad}"
            );
            assert!(
                parse_zone_str(&zone_text, &origin).is_err(),
                "expected $GENERATE rejection for: {bad}"
            );
        }
    }
}
