//! Extract policy-relevant IP→hostname mappings from DNS response packets.
use std::collections::HashSet;

use hickory_proto::{
    op::{Message, MessageType},
    rr::{
        Name, RData,
        rdata::svcb::{SvcParamKey, SvcParamValue},
    },
};

use crate::hosts::is_displayable_hostname;

/// An IP→hostname mapping extracted from a DNS response.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsMapping {
    /// The IP address (as a string) mapped by the DNS record.
    pub ip: String,

    /// The hostname the record maps to.
    pub hostname: String,

    /// The record's TTL in seconds.
    pub ttl: u32,
}

/// Result of attempting to replace an ECH configuration in a DNS response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchRewrite {
    /// At least one ECH configuration was replaced and the message re-encoded.
    ///
    /// Contains the complete DNS response bytes.
    Rewritten(Vec<u8>),

    /// No ECH configuration was present, or the message was not changed.
    Unchanged,
}

/// Replace advertised ECH configurations in a DNS response.
///
/// A rewritten response no longer matches its signatures, so it is returned
/// without DNSSEC evidence (see [`strip_dnssec`]).
///
/// # Errors
///
/// Returns an error when the DNS response cannot be decoded or re-encoded.
pub fn rewrite_ech_config(data: &[u8], replacement: &[u8]) -> Result<EchRewrite, String> {
    let mut message = Message::from_vec(data).map_err(|error| error.to_string())?;

    if message.metadata.message_type != MessageType::Response {
        return Ok(EchRewrite::Unchanged);
    }

    let has_ech = message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
        .any(|record| match &record.data {
            RData::HTTPS(https) => https
                .0
                .svc_params
                .iter()
                .any(|(key, _)| *key == SvcParamKey::EchConfigList),
            RData::SVCB(svcb) => svcb
                .svc_params
                .iter()
                .any(|(key, _)| *key == SvcParamKey::EchConfigList),
            _ => false,
        });

    if !has_ech {
        return Ok(EchRewrite::Unchanged);
    }

    strip_dnssec(&mut message);

    let mut rewritten = false;

    for record in message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
    {
        let params = match &mut record.data {
            RData::HTTPS(https) => &mut https.0.svc_params,
            RData::SVCB(svcb) => &mut svcb.svc_params,
            _ => continue,
        };

        for (key, value) in params {
            if *key == SvcParamKey::EchConfigList {
                let SvcParamValue::EchConfigList(config) = value else {
                    continue;
                };

                config.0 = replacement.to_vec();
                rewritten = true;
            }
        }
    }

    if !rewritten {
        return Ok(EchRewrite::Unchanged);
    }

    message
        .to_vec()
        .map(EchRewrite::Rewritten)
        .map_err(|error| error.to_string())
}

/// Present a response the caller has modified as unauthenticated: clear the AD
/// bit and drop DNSSEC records whose signatures no longer match.
///
/// Validating stubs then accept the answer as insecure instead of rejecting it
/// as bogus, while unmodified responses keep their DNSSEC evidence.
pub fn strip_dnssec(message: &mut Message) {
    message.metadata.authentic_data = false;

    for records in [
        &mut message.answers,
        &mut message.authorities,
        &mut message.additionals,
    ] {
        records.retain(|record| !record.record_type().is_dnssec());
    }
}

fn query_name(message: &Message) -> Option<String> {
    let query = message.queries.first()?;
    Some(normalize_owner(query.name()))
}

fn normalize_owner(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_lowercase()
}

fn ip_from_rdata(rdata: &RData) -> Option<String> {
    match rdata {
        RData::A(addr) => Some(addr.0.to_string()),
        RData::AAAA(addr) => Some(addr.0.to_string()),
        _ => None,
    }
}

fn allowed_owner_names(message: &Message, qname: &str) -> HashSet<String> {
    let mut allowed = HashSet::from([qname.to_string()]);

    loop {
        let mut added = false;

        for record in &message.answers {
            let owner = normalize_owner(&record.name);

            if !allowed.contains(&owner) {
                continue;
            }

            if let RData::CNAME(cname) = &record.data {
                let target = normalize_owner(&cname.0);

                if allowed.insert(target) {
                    added = true;
                }
            }
        }

        if !added {
            break;
        }
    }

    allowed
}

fn mappings_from_svcb_rdata(rdata: &RData, ttl: u32, qname: &str) -> Vec<DnsMapping> {
    let svcb = match rdata {
        RData::HTTPS(https) => &https.0,
        RData::SVCB(svcb) => svcb,
        _ => return Vec::new(),
    };

    let mut mappings = Vec::new();

    for (_key, value) in &svcb.svc_params {
        match value {
            SvcParamValue::Ipv4Hint(hint) => {
                for addr in &hint.0 {
                    mappings.push(DnsMapping {
                        ip: addr.0.to_string(),
                        hostname: qname.to_string(),
                        ttl,
                    });
                }
            }

            SvcParamValue::Ipv6Hint(hint) => {
                for addr in &hint.0 {
                    mappings.push(DnsMapping {
                        ip: addr.0.to_string(),
                        hostname: qname.to_string(),
                        ttl,
                    });
                }
            }

            _ => {}
        }
    }

    mappings
}

/// DNS response mapping used to correlate transport-layer destinations with
/// hostnames.
#[must_use]
pub fn mappings_from_response(data: &[u8]) -> Vec<DnsMapping> {
    let Ok(message) = Message::from_vec(data) else {
        return Vec::new();
    };

    if message.metadata.message_type != MessageType::Response {
        return Vec::new();
    }

    let Some(qname) = query_name(&message) else {
        return Vec::new();
    };

    // The question is a name the client chose; one that is not a plain
    // hostname is never remembered or shown.
    if !is_displayable_hostname(&qname) {
        return Vec::new();
    }

    let allowed = allowed_owner_names(&message, &qname);
    let mut mappings = Vec::new();

    for record in &message.answers {
        let owner = normalize_owner(&record.name);

        if !allowed.contains(&owner) {
            continue;
        }

        let ttl = record.ttl;
        let rdata = &record.data;

        if let Some(ip) = ip_from_rdata(rdata) {
            mappings.push(DnsMapping {
                ip,
                hostname: qname.clone(),
                ttl,
            });
        } else {
            mappings.extend(mappings_from_svcb_rdata(rdata, ttl, &qname));
        }
    }

    mappings
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{
                A, AAAA, CNAME, HTTPS, NULL,
                svcb::{EchConfigList, IpHint, SVCB, SvcParamKey, SvcParamValue},
            },
        },
    };

    use super::{DnsMapping, EchRewrite, mappings_from_response, rewrite_ech_config};

    fn build_a_response(qname: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let name = Name::from_ascii(format!("{qname}.")).expect("valid name");
        let mut message = Message::new(0xBEEF, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(name.clone(), RecordType::A))
            .add_answer(Record::from_rdata(
                name,
                ttl,
                RData::A(A::new(ip[0], ip[1], ip[2], ip[3])),
            ));

        message.to_vec().expect("encode")
    }

    #[test]
    fn mappings_from_a_response() {
        let pkt = build_a_response("api.openai.com", [52, 54, 28, 178], 120);

        assert_eq!(mappings_from_response(&pkt), vec![DnsMapping {
            ip: "52.54.28.178".to_string(),
            hostname: "api.openai.com".to_string(),
            ttl: 120,
        }]);
    }

    #[test]
    fn mappings_from_response_keeps_every_address_for_question() {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(0xBEEF, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(name.clone(), RecordType::A))
            .add_answer(Record::from_rdata(
                name.clone(),
                300,
                RData::A(A::new(172, 66, 147, 243)),
            ))
            .add_answer(Record::from_rdata(
                name,
                300,
                RData::A(A::new(104, 20, 23, 154)),
            ));

        let pkt = message.to_vec().expect("encode");

        assert_eq!(mappings_from_response(&pkt), vec![
            DnsMapping {
                ip: "172.66.147.243".to_string(),
                hostname: "example.com".to_string(),
                ttl: 300,
            },
            DnsMapping {
                ip: "104.20.23.154".to_string(),
                hostname: "example.com".to_string(),
                ttl: 300,
            },
        ]);
    }

    #[test]
    fn mappings_follow_cname_but_keep_query_name() {
        let qname = Name::from_ascii("api.cursor.example.").expect("valid name");
        let cname_target = Name::from_ascii("edge.cursor-cdn.example.").expect("valid name");
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(qname.clone(), RecordType::A))
            .add_answer(Record::from_rdata(
                qname,
                300,
                RData::CNAME(CNAME(cname_target.clone())),
            ))
            .add_answer(Record::from_rdata(
                cname_target,
                300,
                RData::A(A::new(1, 2, 3, 4)),
            ));

        let pkt = message.to_vec().expect("encode");

        assert_eq!(mappings_from_response(&pkt), vec![DnsMapping {
            ip: "1.2.3.4".to_string(),
            hostname: "api.cursor.example".to_string(),
            ttl: 300,
        }]);
    }

    #[test]
    fn mappings_ignore_unrelated_answer_addresses() {
        let qname = Name::from_ascii("api.cursor.example.").expect("valid name");
        let unrelated = Name::from_ascii("unrelated.example.").expect("valid name");
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(qname, RecordType::A))
            .add_answer(Record::from_rdata(
                unrelated,
                300,
                RData::A(A::new(9, 9, 9, 9)),
            ));

        let pkt = message.to_vec().expect("encode");
        assert_eq!(mappings_from_response(&pkt), Vec::new());
    }

    #[test]
    fn mappings_extract_https_ip_hints() {
        let qname = Name::from_ascii("api.cursor.example.").expect("valid name");

        let svcb = SVCB::new(1, Name::root(), vec![
            (
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A::new(1, 2, 3, 4)])),
            ),
            (
                SvcParamKey::Ipv6Hint,
                SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(Ipv6Addr::new(
                    0x2606, 0x4700, 0x7, 0, 0, 0, 0xA29F, 0x874F,
                ))])),
            ),
        ]);

        let mut message = Message::new(0, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(qname.clone(), RecordType::HTTPS))
            .add_answer(Record::from_rdata(qname, 120, RData::HTTPS(HTTPS(svcb))));

        let pkt = message.to_vec().expect("encode");

        assert_eq!(mappings_from_response(&pkt), vec![
            DnsMapping {
                ip: "1.2.3.4".to_string(),
                hostname: "api.cursor.example".to_string(),
                ttl: 120,
            },
            DnsMapping {
                ip: "2606:4700:7::a29f:874f".to_string(),
                hostname: "api.cursor.example".to_string(),
                ttl: 120,
            },
        ]);
    }

    #[test]
    fn rewrites_advertised_ech_config() {
        let qname = Name::from_ascii("example.com.").expect("valid name");

        let svcb = SVCB::new(1, Name::root(), vec![(
            SvcParamKey::EchConfigList,
            SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
        )]);

        let mut message = Message::new(0, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(qname.clone(), RecordType::HTTPS))
            .add_answer(Record::from_rdata(qname, 60, RData::HTTPS(HTTPS(svcb))));

        let result =
            rewrite_ech_config(&message.to_vec().expect("encode"), &[4, 5, 6]).expect("rewrite");

        let EchRewrite::Rewritten(bytes) = result else {
            panic!("expected rewritten response");
        };

        let rewritten = Message::from_vec(&bytes).expect("decode rewritten response");

        let RData::HTTPS(https) = &rewritten.answers[0].data else {
            panic!("expected HTTPS answer");
        };

        assert_eq!(
            https.0.svc_params[0].1,
            SvcParamValue::EchConfigList(EchConfigList(vec![4, 5, 6]))
        );
    }

    #[test]
    fn rewrites_authenticated_ech_config_as_unauthenticated() {
        let qname = Name::from_ascii("example.com.").expect("valid name");

        let svcb = SVCB::new(1, Name::root(), vec![(
            SvcParamKey::EchConfigList,
            SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
        )]);

        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.metadata.authentic_data = true;

        message
            .add_query(Query::query(qname.clone(), RecordType::HTTPS))
            .add_answer(Record::from_rdata(
                qname.clone(),
                60,
                RData::HTTPS(HTTPS(svcb)),
            ))
            .add_answer(Record::from_rdata(qname, 60, RData::Unknown {
                code: RecordType::RRSIG,
                rdata: NULL::with(vec![0; 4]),
            }));

        let EchRewrite::Rewritten(bytes) =
            rewrite_ech_config(&message.to_vec().expect("encode"), &[4, 5, 6]).expect("rewrite")
        else {
            panic!("expected rewritten response");
        };

        let rewritten = Message::from_vec(&bytes).expect("decode rewritten response");

        assert!(!rewritten.metadata.authentic_data);
        assert_eq!(rewritten.answers.len(), 1);

        let RData::HTTPS(https) = &rewritten.answers[0].data else {
            panic!("expected HTTPS answer");
        };

        assert_eq!(
            https.0.svc_params[0].1,
            SvcParamValue::EchConfigList(EchConfigList(vec![4, 5, 6]))
        );
    }

    #[test]
    fn non_response_returns_empty() {
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);

        message.add_query(Query::query(
            Name::from_ascii("test.").expect("valid name"),
            RecordType::A,
        ));

        let pkt = message.to_vec().expect("encode");
        assert_eq!(mappings_from_response(&pkt), Vec::new());
    }

    #[test]
    fn question_names_that_are_not_plain_hostnames_yield_no_mappings() {
        let hostile: [Vec<&[u8]>; 4] = [
            vec![b"bad host".as_slice(), b"example".as_slice()],
            vec![
                b"good".as_slice(),
                b"example?".as_slice(),
                b"evil".as_slice(),
                b"example".as_slice(),
            ],
            vec![b"a#b".as_slice(), b"example".as_slice()],
            vec![b"dotted.label".as_slice(), b"example".as_slice()],
        ];

        for labels in hostile {
            let name = Name::from_labels(labels.iter().copied()).expect("raw labels");
            let mut message = Message::new(0xBEEF, MessageType::Response, OpCode::Query);

            message
                .add_query(Query::query(name.clone(), RecordType::A))
                .add_answer(Record::from_rdata(name, 60, RData::A(A::new(192, 0, 2, 1))));

            let pkt = message.to_vec().expect("encode");
            assert_eq!(mappings_from_response(&pkt), Vec::new(), "{labels:?}");
        }
    }
}
