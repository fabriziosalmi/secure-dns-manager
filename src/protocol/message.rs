use super::edns::{EdnsEncodeError, EdnsError, EdnsOpt};
use super::header::{HEADER_SIZE, Header, HeaderError};
use super::rdata::RData;
use super::record::{
    Question, QuestionError, RecordEncodeError, RecordError, RecordType, ResourceRecord,
};

/// A complete DNS message (query or response).
///
/// EDNS(0) OPT is kept out of `additional` and parked on `edns` so the rest
/// of the codebase doesn't have to constantly filter the additional section
/// for the pseudo-record. On `encode()` we stitch the OPT back in as the
/// last additional record and recompute all section counts from the vec
/// lengths — callers don't need to hand-maintain `header.*_count`.
#[derive(Debug, Clone)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<ResourceRecord>,
    pub authority: Vec<ResourceRecord>,
    pub additional: Vec<ResourceRecord>,
    pub edns: Option<EdnsOpt>,
}

#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("header error: {0}")]
    Header(#[from] HeaderError),

    #[error("question error: {0}")]
    Question(#[from] QuestionError),

    #[error("record error: {0}")]
    Record(#[from] RecordError),

    #[error("record encoding error: {0}")]
    RecordEncode(#[from] RecordEncodeError),

    #[error("edns error: {0}")]
    Edns(#[from] EdnsError),

    #[error("edns encoding error: {0}")]
    EdnsEncode(#[from] EdnsEncodeError),

    /// RFC 6891 §6.1.1: more than one OPT RR is a protocol violation — the
    /// server MUST respond FORMERR.
    #[error("multiple OPT records in message")]
    MultipleOpt,

    /// RFC 6891 §6.1.1: OPT is a pseudo-RR allowed only in the additional
    /// section (never in answer or authority).
    #[error("OPT record is only allowed in the additional section")]
    OptOutsideAdditional,

    /// RFC 6891 §6.1.1: the OPT pseudo-RR MUST have the root domain (`.`) as
    /// its owner name.
    #[error("OPT record owner name must be root ('.'), got '{0}'")]
    OptNonRootOwner(String),

    #[error("{section} section contains {count} entries; DNS allows at most 65535")]
    SectionCountOverflow { section: &'static str, count: usize },

    #[error("{trailing_bytes} trailing octets after declared DNS sections")]
    TrailingData { trailing_bytes: usize },
}

impl Message {
    /// Return the complete 12-bit DNS response code (RFC 6891 §6.1.3).
    /// The DNS header carries the low four bits and the OPT TTL carries the
    /// upper eight bits. Callers making response decisions must use this
    /// accessor instead of `header.rcode` alone.
    pub fn rcode_value(&self) -> u16 {
        let low = u16::from(u8::from(self.header.rcode) & 0x0F);
        let high = self
            .edns
            .as_ref()
            .map_or(0, |opt| u16::from(opt.extended_rcode));
        (high << 4) | low
    }

    /// Decode a DNS message from wire format.
    pub fn decode(buf: &[u8]) -> Result<Self, MessageError> {
        let mut header = Header::decode(buf)?;

        let mut offset = HEADER_SIZE;

        // Cap preallocation to prevent memory abuse from malicious packets
        // claiming huge section counts with minimal data.
        const MAX_PREALLOC: usize = 64;

        // Decode questions
        let mut questions = Vec::with_capacity((header.qd_count as usize).min(MAX_PREALLOC));
        for _ in 0..header.qd_count {
            let (q, consumed) = Question::decode(buf, offset)?;
            offset += consumed;
            questions.push(q);
        }

        // Decode answers
        let mut answers = Vec::with_capacity((header.an_count as usize).min(MAX_PREALLOC));
        for _ in 0..header.an_count {
            let (rr, consumed) = ResourceRecord::decode(buf, offset)?;
            offset += consumed;
            if rr.rtype == RecordType::OPT {
                return Err(MessageError::OptOutsideAdditional);
            }
            answers.push(rr);
        }

        // Decode authority
        let mut authority = Vec::with_capacity((header.ns_count as usize).min(MAX_PREALLOC));
        for _ in 0..header.ns_count {
            let (rr, consumed) = ResourceRecord::decode(buf, offset)?;
            offset += consumed;
            if rr.rtype == RecordType::OPT {
                return Err(MessageError::OptOutsideAdditional);
            }
            authority.push(rr);
        }

        // Decode additional. OPT is intercepted here and parked on `edns`;
        // only non-OPT records end up in `additional`.
        let mut additional = Vec::with_capacity((header.ar_count as usize).min(MAX_PREALLOC));
        let mut edns: Option<EdnsOpt> = None;
        for _ in 0..header.ar_count {
            let (rr, consumed) = ResourceRecord::decode(buf, offset)?;
            offset += consumed;

            if rr.rtype == RecordType::OPT {
                if !rr.name.is_root() {
                    return Err(MessageError::OptNonRootOwner(rr.name.to_dotted()));
                }
                if edns.is_some() {
                    return Err(MessageError::MultipleOpt);
                }
                let rdata_bytes: &[u8] = match &rr.rdata {
                    RData::Raw { data, .. } => data.as_slice(),
                    _ => &[],
                };
                let parsed = EdnsOpt::from_rr_fields(u16::from(rr.rclass), rr.ttl, rdata_bytes)?;
                edns = Some(parsed);
            } else {
                additional.push(rr);
            }
        }

        if offset != buf.len() {
            return Err(MessageError::TrailingData {
                trailing_bytes: buf.len() - offset,
            });
        }

        // Reconcile section counts with the extracted OPT so the invariant
        // `ar_count == additional.len() + edns.is_some() as u16` holds.
        header.ar_count = (additional.len() + edns.as_ref().map_or(0, |_| 1)) as u16;

        Ok(Self {
            header,
            questions,
            answers,
            authority,
            additional,
            edns,
        })
    }

    /// Encode this message to wire format with RFC 1035 §4.1.4 label
    /// compression. A fresh compression map is created per encode — never
    /// reused across messages. Section counts in the emitted header are
    /// computed from the vec lengths and the EDNS presence; callers do
    /// not need to keep `header.*_count` in sync with `answers`,
    /// `authority`, `additional`, `edns`.
    pub fn encode(&self) -> Vec<u8> {
        self.try_encode()
            .expect("DNS message contains EDNS data that cannot be encoded")
    }

    /// Fallibly encode this message without truncating an invalid OPT RR.
    pub fn try_encode(&self) -> Result<Vec<u8>, MessageError> {
        self.try_encode_with(super::name::CompressionMap::default())
    }

    /// Fallibly encode a zone transfer message: name compression keeps the
    /// letter case of every name (RFC 5936 §3.4).
    pub fn try_encode_preserving_case(&self) -> Result<Vec<u8>, MessageError> {
        self.try_encode_with(super::name::CompressionMap::preserving_case())
    }

    fn try_encode_with(
        &self,
        mut map: super::name::CompressionMap,
    ) -> Result<Vec<u8>, MessageError> {
        let mut header = self.header.clone();
        header.qd_count = checked_section_count("question", self.questions.len())?;
        header.an_count = checked_section_count("answer", self.answers.len())?;
        header.ns_count = checked_section_count("authority", self.authority.len())?;
        let additional_count = self
            .additional
            .len()
            .checked_add(usize::from(self.edns.is_some()))
            .ok_or(MessageError::SectionCountOverflow {
                section: "additional",
                count: usize::MAX,
            })?;
        header.ar_count = checked_section_count("additional", additional_count)?;

        let mut buf = Vec::with_capacity(512);
        header.encode(&mut buf);

        for q in &self.questions {
            q.encode_compressed(&mut buf, &mut map);
        }
        for rr in &self.answers {
            rr.try_encode_compressed(&mut buf, &mut map)?;
        }
        for rr in &self.authority {
            rr.try_encode_compressed(&mut buf, &mut map)?;
        }
        for rr in &self.additional {
            rr.try_encode_compressed(&mut buf, &mut map)?;
        }
        // OPT is always owner-name "." with no compressible rdata — encode
        // it directly without consulting the map.
        if let Some(opt) = &self.edns {
            opt.try_encode_rr(&mut buf)?;
        }

        Ok(buf)
    }

    /// Build a SERVFAIL response for a given query. If the query carried OPT,
    /// the response also carries OPT (RFC 6891 §7: a responder that receives
    /// an EDNS query MUST respond with an EDNS response). Extended rcode is
    /// left at 0 — the low nibble of the header already encodes SERVFAIL.
    pub fn servfail(query: &Message) -> Self {
        let edns = query.edns.as_ref().map(|request_opt| EdnsOpt {
            dnssec_ok: request_opt.dnssec_ok,
            ..EdnsOpt::default()
        });
        Self {
            header: Header::servfail_response(&query.header),
            questions: query.questions.clone(),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns,
        }
    }

    /// Build a FORMERR response for a malformed query. OPCODE, RD, CD and RA
    /// are left for the caller to fill from the query and from whether
    /// recursion is available (RFC 1035 §4.1.1).
    pub fn formerr(id: u16) -> Self {
        use super::opcode::Opcode;
        use super::rcode::Rcode;

        Self {
            header: Header {
                id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::FormErr,
                qd_count: 0,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: Vec::new(),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
    }
}

fn checked_section_count(section: &'static str, count: usize) -> Result<u16, MessageError> {
    u16::try_from(count).map_err(|_| MessageError::SectionCountOverflow { section, count })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::edns::{EdnsOption, opt_code};
    use crate::protocol::name::DnsName;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::{RecordClass, RecordType};

    fn query_header(id: u16, qd: u16) -> Header {
        Header {
            id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: qd,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        }
    }

    fn example_question() -> Question {
        Question {
            name: DnsName::from_str("example.com").unwrap(),
            qtype: RecordType::A,
            qclass: RecordClass::IN,
        }
    }

    fn raw_record(data: Vec<u8>) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str("example.com").unwrap(),
            rtype: RecordType::from(65_400),
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: 65_400,
                data,
            },
        }
    }

    #[test]
    fn record_rdata_over_rdlength_limit_is_rejected_before_output() {
        let rr = raw_record(vec![0x5a; 65_536]);
        let mut out = vec![0xaa, 0xbb];
        let mut map = super::super::name::CompressionMap::default();
        assert!(matches!(
            rr.try_encode_compressed(&mut out, &mut map),
            Err(RecordEncodeError::RdataTooLong(65_536))
        ));
        assert_eq!(out, [0xaa, 0xbb]);

        let msg = Message {
            header: query_header(9, 0),
            questions: vec![],
            answers: vec![rr],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        assert!(matches!(
            msg.try_encode(),
            Err(MessageError::RecordEncode(_))
        ));
    }

    #[test]
    fn record_rdata_at_rdlength_limit_roundtrips_without_loss() {
        let msg = Message {
            header: query_header(10, 0),
            questions: vec![],
            answers: vec![raw_record(vec![0xa5; 65_535])],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        let encoded = msg.try_encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        assert_eq!(decoded.answers[0].rdata, msg.answers[0].rdata);
    }

    #[test]
    fn record_rejects_length_prefixed_fields_that_would_be_truncated() {
        let invalid_records = [
            ResourceRecord {
                rdata: RData::CAA(crate::protocol::rdata::CaaData {
                    flags: 0,
                    tag: "x".repeat(256),
                    value: vec![],
                }),
                ..raw_record(vec![])
            },
            ResourceRecord {
                rdata: RData::HINFO {
                    cpu: vec![0; 256],
                    os: vec![],
                },
                ..raw_record(vec![])
            },
        ];

        for rr in invalid_records {
            let mut out = vec![0xaa];
            let mut map = super::super::name::CompressionMap::default();
            assert!(matches!(
                rr.try_encode_compressed(&mut out, &mut map),
                Err(RecordEncodeError::InvalidRdata(_))
            ));
            assert_eq!(out, [0xaa]);
        }
    }

    #[test]
    fn section_counts_reject_u16_overflow_and_account_for_opt() {
        assert_eq!(checked_section_count("question", 65_535).unwrap(), u16::MAX);
        for section in ["question", "answer", "authority", "additional"] {
            assert!(matches!(
                checked_section_count(section, 65_536),
                Err(MessageError::SectionCountOverflow { section: found, count: 65_536 })
                    if found == section
            ));
        }

        let additional_with_opt = 65_535usize + usize::from(true);
        assert!(matches!(
            checked_section_count("additional", additional_with_opt),
            Err(MessageError::SectionCountOverflow {
                section: "additional",
                count: 65_536
            })
        ));

        let msg = Message {
            header: query_header(11, 0),
            questions: std::iter::repeat_with(example_question)
                .take(65_536)
                .collect(),
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        assert!(matches!(
            msg.try_encode(),
            Err(MessageError::SectionCountOverflow {
                section: "question",
                count: 65_536
            })
        ));
    }

    #[test]
    fn roundtrip_without_edns() {
        let msg = Message {
            header: query_header(0x1234, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let bytes = msg.encode();
        let decoded = Message::decode(&bytes).unwrap();
        assert!(decoded.edns.is_none());
        assert_eq!(decoded.header.ar_count, 0);
        assert_eq!(decoded.questions.len(), 1);
    }

    #[test]
    fn roundtrip_preserves_question_name_case_on_wire() {
        let question = Question {
            name: super::super::name::DnsName::from_str("WWW.Example.COM").unwrap(),
            qtype: RecordType::A,
            qclass: super::super::record::RecordClass::IN,
        };
        let msg = Message {
            header: query_header(0x1235, 1),
            questions: vec![question],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let wire = msg.encode();
        assert!(
            wire.windows(17)
                .any(|window| window == b"\x03WWW\x07Example\x03COM\x00")
        );
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded.encode(), wire);
    }

    #[test]
    fn fallible_encoder_rejects_oversized_opt_rdata_instead_of_truncating() {
        let msg = Message {
            header: query_header(0x1236, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                options: vec![EdnsOption {
                    code: 65000,
                    data: vec![0xA5; u16::MAX as usize],
                }],
                ..EdnsOpt::default()
            }),
        };
        assert!(matches!(
            msg.try_encode(),
            Err(MessageError::EdnsEncode(
                super::super::edns::EdnsEncodeError::OptionsRdataTooLong { .. }
            ))
        ));
    }

    #[test]
    fn trailing_octets_after_declared_sections_are_rejected() {
        let msg = Message {
            header: query_header(0x1235, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let mut bytes = msg.encode();
        bytes.extend_from_slice(&[0xDE, 0xAD]);

        assert!(matches!(
            Message::decode(&bytes),
            Err(MessageError::TrailingData { trailing_bytes: 2 })
        ));
    }

    #[test]
    fn roundtrip_with_edns_minimal() {
        let msg = Message {
            header: query_header(0xABCD, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                udp_payload_size: 4096,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: true,
                z: 0,
                options: Vec::new(),
            }),
        };
        let bytes = msg.encode();
        let decoded = Message::decode(&bytes).unwrap();
        let e = decoded.edns.expect("edns preserved on roundtrip");
        assert_eq!(e.udp_payload_size, 4096);
        assert!(e.dnssec_ok);
        assert!(decoded.additional.is_empty());
        assert_eq!(decoded.header.ar_count, 1, "ar_count includes OPT");
    }

    #[test]
    fn roundtrip_with_edns_and_options() {
        let msg = Message {
            header: query_header(1, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                udp_payload_size: 1232,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                z: 0,
                options: vec![
                    EdnsOption {
                        code: opt_code::COOKIE,
                        data: b"clientcki".to_vec(),
                    },
                    EdnsOption {
                        code: opt_code::NSID,
                        data: Vec::new(),
                    },
                ],
            }),
        };
        let bytes = msg.encode();
        let decoded = Message::decode(&bytes).unwrap();
        let e = decoded.edns.expect("edns preserved");
        assert_eq!(e.options.len(), 2);
        assert_eq!(e.options[0].code, opt_code::COOKIE);
        assert_eq!(e.options[0].data, b"clientcki");
        assert_eq!(e.options[1].code, opt_code::NSID);
        assert!(e.options[1].data.is_empty());
    }

    #[test]
    fn malformed_message_corpus_never_panics_decoder() {
        use std::net::Ipv4Addr;

        let question = example_question();
        let seed = Message {
            header: Header {
                qr: true,
                rd: false,
                qd_count: 1,
                an_count: 1,
                ..query_header(0x4d53, 1)
            },
            questions: vec![question.clone()],
            answers: vec![ResourceRecord {
                name: question.name,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 53)),
            }],
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                udp_payload_size: 1232,
                dnssec_ok: true,
                options: vec![EdnsOption {
                    code: opt_code::COOKIE,
                    data: b"12345678client".to_vec(),
                }],
                ..EdnsOpt::default()
            }),
        }
        .encode();

        let mut cases = Vec::new();
        cases.extend((0..=seed.len()).map(|end| seed[..end].to_vec()));
        for offset in 0..seed.len() {
            for bit in 0..8 {
                let mut mutated = seed.clone();
                mutated[offset] ^= 1 << bit;
                cases.push(mutated);
            }
        }

        // Fixed-seed arbitrary wire inputs exercise malformed counts, names,
        // compression pointers, RDLENGTHs and EDNS without external tooling.
        let mut state = 0x6a09_e667_f3bc_c909u64;
        for _ in 0..10_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state as usize) % 1024;
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push(state as u8);
            }
            cases.push(bytes);
        }

        for (index, wire) in cases.iter().enumerate() {
            let decoded = std::panic::catch_unwind(|| Message::decode(wire))
                .unwrap_or_else(|_| panic!("decoder panicked on malformed-wire case {index}"));
            if let Ok(message) = decoded {
                let encoded = std::panic::catch_unwind(|| message.try_encode())
                    .unwrap_or_else(|_| panic!("encoder panicked on case {index}"));
                if let Ok(encoded) = encoded {
                    let roundtrip = Message::decode(&encoded).unwrap_or_else(|err| {
                        panic!("re-encoded wire message failed to decode on case {index}: {err}")
                    });
                    assert_eq!(
                        roundtrip.header, message.header,
                        "header mismatch on case {index}"
                    );
                    assert_eq!(
                        roundtrip.questions, message.questions,
                        "questions mismatch on case {index}"
                    );
                    assert_eq!(
                        roundtrip.answers, message.answers,
                        "answers mismatch on case {index}"
                    );
                    assert_eq!(
                        roundtrip.authority, message.authority,
                        "authority mismatch on case {index}"
                    );
                    assert_eq!(
                        roundtrip.additional, message.additional,
                        "additional mismatch on case {index}"
                    );
                    assert_eq!(
                        roundtrip.edns, message.edns,
                        "edns mismatch on case {index}"
                    );
                    assert_eq!(
                        roundtrip.try_encode().unwrap(),
                        encoded,
                        "re-encode must be idempotent on case {index}"
                    );
                }
            }
        }
    }

    #[test]
    fn additional_non_opt_records_preserved_alongside_edns() {
        // An A record as additional + an OPT: decode must split them, encode
        // must re-interleave them in wire order (additional first, then OPT).
        let a_rr = ResourceRecord {
            name: DnsName::from_str("glue.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        };
        let msg = Message {
            header: query_header(42, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: vec![a_rr.clone()],
            edns: Some(EdnsOpt::default()),
        };
        let bytes = msg.encode();
        let decoded = Message::decode(&bytes).unwrap();
        assert_eq!(decoded.additional.len(), 1);
        assert_eq!(decoded.additional[0], a_rr);
        assert!(decoded.edns.is_some());
        assert_eq!(decoded.header.ar_count, 2);
    }

    #[test]
    fn multiple_opt_records_rejected() {
        // Hand-craft a wire buffer with two OPT records in additional — must
        // error, not silently take the last one.
        let mut msg = Message {
            header: query_header(1, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt::default()),
        };
        // Encode once, then append a second OPT manually and bump ar_count.
        let mut bytes = msg.encode();
        // Bump wire ar_count to 2.
        let ar = u16::from_be_bytes([bytes[10], bytes[11]]) + 1;
        bytes[10..12].copy_from_slice(&ar.to_be_bytes());
        // Append another OPT.
        let extra = EdnsOpt::default();
        extra.encode_rr(&mut bytes);

        let err = Message::decode(&bytes);
        assert!(matches!(err, Err(MessageError::MultipleOpt)));

        // Sanity: adjust the original to keep the test independent of field
        // order above — msg is consumed by encode(), just reference it.
        msg.header.ar_count = 1;
    }

    #[test]
    fn servfail_preserves_opt_presence() {
        let query = Message {
            header: query_header(7, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                udp_payload_size: 4096,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: true,
                z: 0,
                options: Vec::new(),
            }),
        };
        let resp = Message::servfail(&query);
        assert!(resp.edns.is_some(), "OPT-on-query implies OPT-on-response");
        assert!(resp.edns.as_ref().unwrap().dnssec_ok, "DO is echoed");
        // Server advertises its own (default) size, not the client's.
        assert_eq!(resp.edns.as_ref().unwrap().udp_payload_size, 1232);

        // And inverse: query without OPT → response without OPT.
        let plain_query = Message {
            header: query_header(8, 1),
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let resp_plain = Message::servfail(&plain_query);
        assert!(resp_plain.edns.is_none());
    }

    /// Regression: the LG-TV / YouTube report — `www.youtube.com` returns
    /// a CNAME to `youtube-ui.l.google.com` plus 16 A records under that
    /// canonical name. Without compression the encoded response was
    /// ~700 bytes and got TC-truncated on legacy UDP. With compression
    /// every repeat name shrinks to a 2-byte pointer, so the whole
    /// response fits well under the RFC 1035 512-byte UDP ceiling.
    #[test]
    fn encode_youtube_shape_fits_in_legacy_udp() {
        use crate::protocol::name::DnsName;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
        use std::net::Ipv4Addr;

        let qname = DnsName::from_str("www.youtube.com").unwrap();
        let canonical = DnsName::from_str("youtube-ui.l.google.com").unwrap();

        let mut answers = vec![ResourceRecord {
            name: qname.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 118,
            rdata: RData::CNAME(canonical.clone()),
        }];
        for i in 0..16 {
            answers.push(ResourceRecord {
                name: canonical.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 118,
                rdata: RData::A(Ipv4Addr::new(142, 250, 100 + (i as u8 % 10), 1 + i as u8)),
            });
        }

        let msg = Message {
            header: query_header(0x1234, 1),
            questions: vec![Question {
                name: qname,
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers,
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };

        let wire = msg.encode();
        assert!(
            wire.len() <= 512,
            "compressed youtube response should fit in legacy UDP, got {} bytes",
            wire.len()
        );

        // And round-trips cleanly through the decoder.
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded.answers.len(), 17);
    }

    #[test]
    fn encode_recomputes_section_counts() {
        // Caller passes mismatched counts; encode must ignore them and use
        // the actual vec lengths + OPT presence.
        let mut bogus_header = query_header(99, 0);
        bogus_header.an_count = 42;
        bogus_header.ar_count = 99;
        let msg = Message {
            header: bogus_header,
            questions: vec![example_question()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt::default()),
        };
        let bytes = msg.encode();
        let hdr = Header::decode(&bytes).unwrap();
        assert_eq!(hdr.qd_count, 1);
        assert_eq!(hdr.an_count, 0);
        assert_eq!(hdr.ar_count, 1, "just the OPT");
    }

    #[test]
    fn extended_rcodes_compose_and_roundtrip_without_losing_wire_fields() {
        for (rcode, low, high) in [(16, 0, 1), (23, 7, 1), (0xABC, 0xC, 0xAB)] {
            let mut header = query_header(0xCAFE, 0);
            header.rcode = Rcode::from(low);
            let message = Message {
                header,
                questions: Vec::new(),
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: Some(EdnsOpt {
                    extended_rcode: high,
                    ..EdnsOpt::default()
                }),
            };

            assert_eq!(message.rcode_value(), rcode);
            let wire = message.encode();
            let decoded = Message::decode(&wire).unwrap();
            assert_eq!(decoded.rcode_value(), rcode);
            assert_eq!(decoded.encode(), wire);
        }
    }

    /// Uncompressed wire form of a presentation name.
    fn name_wire(name: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        DnsName::from_str(name).unwrap().encode(&mut wire);
        wire
    }

    /// A response for `example.com` of type `rtype` whose single answer has
    /// owner `c0 0c` and the given RDATA, in which `c0 0c` points at the
    /// question name.
    fn response_with_answer_rdata(rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut wire = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        wire.extend_from_slice(&name_wire("example.com"));
        wire.extend_from_slice(&rtype.to_be_bytes());
        wire.extend_from_slice(&[0, 1]);
        wire.extend_from_slice(&[0xc0, 0x0c]);
        wire.extend_from_slice(&rtype.to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 0x0e, 0x10]);
        wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(rdata);
        wire
    }

    #[test]
    fn rfc1035_well_known_rdata_names_are_decompressed_on_receive() {
        // RFC 3597 §4: MD, MF, MB, MG, MR and MINFO are well-known, so a
        // receiver MUST decompress the names in their RDATA. RP, SIG, PX
        // and NAPTR SHOULD be decompressed as well.
        let ptr = [0xc0, 0x0c];
        let ex = name_wire("example.com");
        let label = |l: &[u8]| [&[l.len() as u8][..], l].concat();
        let r_ex = [label(b"r"), ex.clone()].concat();
        let e_ex = [label(b"e"), ex.clone()].concat();
        let sig_prefix: Vec<u8> = (0u8..18).collect();
        let naptr_fixed = [0, 10, 0, 20, 1, b'u', 3, b's', b'i', b'p', 0];
        let cases: Vec<(u16, Vec<u8>, Vec<u8>)> = vec![
            (3, ptr.to_vec(), ex.clone()),
            (4, ptr.to_vec(), ex.clone()),
            (7, [label(b"r"), ptr.to_vec()].concat(), r_ex.clone()),
            (8, ptr.to_vec(), ex.clone()),
            (9, ptr.to_vec(), ex.clone()),
            (
                14,
                [label(b"r"), ptr.to_vec(), label(b"e"), ptr.to_vec()].concat(),
                [r_ex.clone(), e_ex.clone()].concat(),
            ),
            (
                17,
                [ptr.to_vec(), label(b"e"), ptr.to_vec()].concat(),
                [ex.clone(), e_ex.clone()].concat(),
            ),
            (
                24,
                [sig_prefix.clone(), ptr.to_vec(), vec![0xaa, 0xbb]].concat(),
                [sig_prefix.clone(), ex.clone(), vec![0xaa, 0xbb]].concat(),
            ),
            (
                26,
                [vec![0, 5], ptr.to_vec(), label(b"x"), ptr.to_vec()].concat(),
                [vec![0, 5], ex.clone(), label(b"x"), ex.clone()].concat(),
            ),
            (
                30,
                [ptr.to_vec(), vec![0x40, 0x01]].concat(),
                [ex.clone(), vec![0x40, 0x01]].concat(),
            ),
            (
                35,
                [naptr_fixed.to_vec(), ptr.to_vec()].concat(),
                [naptr_fixed.to_vec(), ex.clone()].concat(),
            ),
        ];
        for (rtype, received, expected) in cases {
            let wire = response_with_answer_rdata(rtype, &received);
            let decoded = Message::decode(&wire).unwrap();
            assert_eq!(
                decoded.answers[0].rdata,
                RData::Raw {
                    type_code: rtype,
                    data: expected
                },
                "TYPE{rtype}"
            );
        }
    }

    #[test]
    fn received_minfo_keeps_its_names_when_re_encoded_under_another_question() {
        // WIRE-A-4: the rmailbx `r.<c0 0c>` must stay r.example.com when the
        // answer is copied into a message whose question is www.example.com.
        let rdata = [1, b'r', 0xc0, 0x0c, 1, b'e', 0xc0, 0x0c];
        let upstream = Message::decode(&response_with_answer_rdata(14, &rdata)).unwrap();
        let reply = Message {
            header: upstream.header.clone(),
            questions: vec![Question {
                name: DnsName::from_str("www.example.com").unwrap(),
                qtype: RecordType::from(14),
                qclass: RecordClass::IN,
            }],
            answers: upstream.answers.clone(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let reencoded = Message::decode(&reply.encode()).unwrap();
        let RData::Raw { data, .. } = &reencoded.answers[0].rdata else {
            panic!("MINFO is kept as opaque RDATA");
        };
        let (rmailbx, used) = DnsName::decode_uncompressed(data, 0).unwrap();
        let (emailbx, _) = DnsName::decode_uncompressed(data, used).unwrap();
        assert_eq!(rmailbx.to_dotted(), "r.example.com.");
        assert_eq!(emailbx.to_dotted(), "e.example.com.");
    }

    #[test]
    fn decompressed_rdata_names_must_start_and_end_inside_their_rdata() {
        // RDLENGTH 1 leaves no room for the two-octet pointer, even though
        // the next octet of the message (the first of an additional record's
        // 12-octet owner label) would complete it.
        let mut wire = response_with_answer_rdata(7, &[0xc0]);
        wire[11] = 1;
        wire.extend_from_slice(&name_wire("abcdefghijkl.example.com"));
        wire.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert!(Message::decode(&wire).is_err());
        // NAPTR with no room left for its replacement name.
        let wire = response_with_answer_rdata(35, &[0, 1, 0, 1, 0, 0, 0]);
        assert!(Message::decode(&wire).is_err());
    }

    #[test]
    fn wire_a16_rejects_opt_outside_additional_and_non_root_opt_owner() {
        // RFC 6891 §6.1.1: OPT in answer section must be rejected.
        let mut in_answer = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        in_answer.extend_from_slice(&name_wire("example.com"));
        in_answer.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
        EdnsOpt::default().encode_rr(&mut in_answer);
        assert!(
            matches!(
                Message::decode(&in_answer),
                Err(MessageError::OptOutsideAdditional)
            ),
            "OPT in answer section must be rejected"
        );

        // RFC 6891 §6.1.1: OPT in authority section must be rejected.
        let mut in_authority = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 1, 0, 0];
        in_authority.extend_from_slice(&name_wire("example.com"));
        in_authority.extend_from_slice(&[0, 1, 0, 1]);
        EdnsOpt::default().encode_rr(&mut in_authority);
        assert!(
            matches!(
                Message::decode(&in_authority),
                Err(MessageError::OptOutsideAdditional)
            ),
            "OPT in authority section must be rejected"
        );

        // RFC 6891 §6.1.1: OPT in additional section with non-root owner must be rejected.
        let mut non_root = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 1];
        non_root.extend_from_slice(&name_wire("example.com"));
        non_root.extend_from_slice(&[0, 1, 0, 1]);
        non_root.extend_from_slice(&name_wire("opt.example.com"));
        non_root.extend_from_slice(&u16::from(RecordType::OPT).to_be_bytes());
        non_root.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
        non_root.extend_from_slice(&0u32.to_be_bytes()); // ext-rcode/version/flags
        non_root.extend_from_slice(&0u16.to_be_bytes()); // rdlength
        assert!(
            matches!(
                Message::decode(&non_root),
                Err(MessageError::OptNonRootOwner(ref owner)) if owner == "opt.example.com."
            ),
            "OPT with non-root owner must be rejected"
        );
    }

    #[test]
    fn wire_a8_upstream_rr_failing_zone_admission_does_not_fail_whole_message() {
        // Build an upstream response with a valid A answer and an additional
        // HTTPS RR whose SvcParam dohpath fails strict RFC 9461 zone admission
        // (missing `{dns}` variable), plus a CAA RR with a non-alphanumeric
        // tag and an X25 RR with non-digit bytes.
        let bad_https_rdata: Vec<u8> = vec![
            0x00, 0x01, // priority = 1
            0x00, // target = "."
            0x00, 0x07, // key = 7 (dohpath)
            0x00, 0x0a, // length = 10
            b'/', b'd', b'n', b's', b'-', b'q', b'u', b'e', b'r', b'y',
        ];
        // Break-test: strict zone-admission decoder MUST still reject this RR.
        assert!(
            RData::decode(
                RecordType::HTTPS,
                &bad_https_rdata,
                0,
                bad_https_rdata.len()
            )
            .is_err()
        );

        let bad_caa_rdata = b"\x00\x06issue-ca.example".to_vec();
        assert!(RData::decode(RecordType::CAA, &bad_caa_rdata, 0, bad_caa_rdata.len()).is_err());

        let bad_x25_rdata = b"\x0412a4".to_vec();
        assert!(RData::decode(RecordType::X25, &bad_x25_rdata, 0, bad_x25_rdata.len()).is_err());

        // Construct wire response: 1 question, 1 valid A answer, 3 additional RRs + OPT.
        let mut wire = vec![0x55, 0x66, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 4];
        wire.extend_from_slice(&name_wire("example.com"));
        wire.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
        // Answer: example.com. IN A 192.0.2.9
        wire.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
        // Additional 1: HTTPS failing RFC 9461 zone admission
        wire.extend_from_slice(&[0xc0, 0x0c]);
        wire.extend_from_slice(&u16::from(RecordType::HTTPS).to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        wire.extend_from_slice(&(bad_https_rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(&bad_https_rdata);
        // Additional 2: CAA with hyphenated tag
        wire.extend_from_slice(&[0xc0, 0x0c]);
        wire.extend_from_slice(&u16::from(RecordType::CAA).to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        wire.extend_from_slice(&(bad_caa_rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(&bad_caa_rdata);
        // Additional 3: X25 with non-digit character
        wire.extend_from_slice(&[0xc0, 0x0c]);
        wire.extend_from_slice(&u16::from(RecordType::X25).to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        wire.extend_from_slice(&(bad_x25_rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(&bad_x25_rdata);
        // Additional 4: valid OPT
        EdnsOpt::default().encode_rr(&mut wire);

        let decoded = Message::decode(&wire)
            .expect("forwarded response must decode despite zone-admission-invalid additional RRs");
        assert_eq!(decoded.answers.len(), 1);
        assert_eq!(
            decoded.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9))
        );
        assert_eq!(decoded.additional.len(), 3);
        assert_eq!(
            decoded.additional[0].rdata,
            RData::Raw {
                type_code: u16::from(RecordType::HTTPS),
                data: bad_https_rdata.clone(),
            }
        );
        assert_eq!(
            decoded.additional[1].rdata,
            RData::Raw {
                type_code: u16::from(RecordType::CAA),
                data: bad_caa_rdata.clone(),
            }
        );
        assert_eq!(
            decoded.additional[2].rdata,
            RData::Raw {
                type_code: u16::from(RecordType::X25),
                data: bad_x25_rdata.clone(),
            }
        );
        // Round-trip re-encode preserves exact octets.
        let reencoded = decoded.try_encode().expect("round-trip encode");
        let reparsed = Message::decode(&reencoded).expect("round-trip decode");
        assert_eq!(reparsed.answers, decoded.answers);
        assert_eq!(reparsed.additional, decoded.additional);

        // RFC 3597 §5: IN-only type A carried in CH class with 2-byte RDATA stays opaque.
        let mut ch_wire = vec![0x77, 0x88, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        ch_wire.extend_from_slice(&name_wire("chaos.example"));
        ch_wire.extend_from_slice(&[0, 1, 0, 3]); // QTYPE=A, QCLASS=CH
        ch_wire.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 3, 0, 0, 0, 60, 0, 2, 0xde, 0xad]);
        let ch_decoded =
            Message::decode(&ch_wire).expect("CH-class A with 2-byte RDATA must decode as opaque");
        assert_eq!(
            ch_decoded.answers[0].rdata,
            RData::Raw {
                type_code: 1,
                data: vec![0xde, 0xad],
            }
        );
    }
}
