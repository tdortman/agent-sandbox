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
            if *key == SvcParamKey::EchConfigList
                && let SvcParamValue::EchConfigList(config) = value
            {
                config.0 = replacement.to_vec();
                rewritten = true;
            }
        }
    }

    if !rewritten {
        return Ok(EchRewrite::Unchanged);
    }

    strip_dnssec(&mut message);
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
    let mut owner = name.to_ascii();
    owner.truncate(owner.trim_end_matches('.').len());
    owner.make_ascii_lowercase();
    owner
}

fn ip_from_rdata(rdata: &RData) -> Option<String> {
    match rdata {
        RData::A(addr) => Some(addr.0.to_string()),
        RData::AAAA(addr) => Some(addr.0.to_string()),
        _ => None,
    }
}

/// Normalized owner of one answer record and, for a CNAME, its target.
struct AnswerNames {
    owner: String,
    alias: Option<String>,
}

fn answer_names(message: &Message) -> Vec<AnswerNames> {
    message
        .answers
        .iter()
        .map(|record| AnswerNames {
            owner: normalize_owner(&record.name),
            alias: match &record.data {
                RData::CNAME(cname) => Some(normalize_owner(&cname.0)),
                _ => None,
            },
        })
        .collect()
}

/// The queried name and every name its CNAME chain leads to.
fn allowed_owner_names<'a>(answers: &'a [AnswerNames], qname: &'a str) -> HashSet<&'a str> {
    let mut allowed = HashSet::from([qname]);

    loop {
        let mut added = false;

        for answer in answers {
            if let Some(alias) = &answer.alias
                && allowed.contains(answer.owner.as_str())
            {
                added |= allowed.insert(alias);
            }
        }

        if !added {
            break;
        }
    }

    allowed
}

fn push_svcb_hints(rdata: &RData, ttl: u32, qname: &str, mappings: &mut Vec<DnsMapping>) {
    let svcb = match rdata {
        RData::HTTPS(https) => &https.0,
        RData::SVCB(svcb) => svcb,
        _ => return,
    };

    let mut push = |ip: String| {
        mappings.push(DnsMapping {
            ip,
            hostname: qname.to_string(),
            ttl,
        });
    };

    for (_key, value) in &svcb.svc_params {
        match value {
            SvcParamValue::Ipv4Hint(hint) => {
                for addr in &hint.0 {
                    push(addr.0.to_string());
                }
            }
            SvcParamValue::Ipv6Hint(hint) => {
                for addr in &hint.0 {
                    push(addr.0.to_string());
                }
            }
            _ => {}
        }
    }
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

    let answers = answer_names(&message);
    let allowed = allowed_owner_names(&answers, &qname);
    let mut mappings = Vec::new();

    for (record, names) in message.answers.iter().zip(&answers) {
        if !allowed.contains(names.owner.as_str()) {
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
            push_svcb_hints(rdata, ttl, &qname, &mut mappings);
        }
    }

    mappings
}
