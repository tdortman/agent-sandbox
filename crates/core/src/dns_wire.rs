//! Extract policy-relevant IP→hostname mappings from DNS response packets.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::{
    op::{Message, MessageType},
    rr::{
        RData,
        rdata::svcb::{SvcParamKey, SvcParamValue},
    },
};

use crate::hosts::is_displayable_hostname;

/// Maximum compression pointer hops followed while decoding or comparing a
/// DNS wire name.
const MAX_NAME_JUMPS: usize = 16;

/// Maximum RFC 1035 presentation length of a hostname without trailing dot.
const MAX_WIRE_NAME_LEN: usize = 255;

/// Inline CNAME edges kept on the stack before spilling to the heap.
const INLINE_CNAME_LIMIT: usize = 16;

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
    if matches!(scan_response_for_ech(data), Some(false)) {
        return Ok(EchRewrite::Unchanged);
    }

    let mut message = Message::from_vec(data).map_err(|error| error.to_string())?;

    if message.metadata.message_type != MessageType::Response {
        return Ok(EchRewrite::Unchanged);
    }

    if !rewrite_ech_config_in_place(&mut message, replacement) {
        return Ok(EchRewrite::Unchanged);
    }

    strip_dnssec(&mut message);
    message
        .to_vec()
        .map(EchRewrite::Rewritten)
        .map_err(|error| error.to_string())
}

/// Return whether a DNS response packet carries an `HTTPS` or `SVCB` record
/// containing an `ech` (`EchConfigList`, key 5) service parameter.
#[must_use]
pub fn response_has_ech_param(data: &[u8]) -> bool {
    scan_response_for_ech(data).unwrap_or(false)
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Skip a wire-encoded DNS domain name starting at `offset`, returning the
/// offset immediately after its inline representation.
fn skip_dns_name(data: &[u8], mut offset: usize) -> Option<usize> {
    let mut visited = 0usize;

    loop {
        let len = *data.get(offset)?;

        if len == 0 {
            return Some(offset + 1);
        }

        if len & 0xC0 == 0xC0 {
            let _ = data.get(offset + 1)?;
            return Some(offset + 2);
        }

        if len & 0xC0 != 0 || len > 63 {
            return None;
        }

        visited += usize::from(len) + 1;
        if visited > MAX_WIRE_NAME_LEN + 1 {
            return None;
        }

        offset += usize::from(len) + 1;
        if offset > data.len() {
            return None;
        }
    }
}

/// Step to the next label in a wire-encoded DNS name, following compression
/// pointers up to [`MAX_NAME_JUMPS`]. Returns `Ok(None)` at the root label.
fn next_wire_label<'a>(
    data: &'a [u8],
    offset: &mut usize,
    jumps: &mut usize,
) -> Result<Option<&'a [u8]>, ()> {
    loop {
        let len = *data.get(*offset).ok_or(())?;

        if len == 0 {
            *offset += 1;
            return Ok(None);
        }

        if len & 0xC0 == 0xC0 {
            let low = *data.get(*offset + 1).ok_or(())?;
            let target = usize::from(u16::from_be_bytes([len & 0x3F, low]));

            if *jumps >= MAX_NAME_JUMPS || target >= data.len() {
                return Err(());
            }

            *jumps += 1;
            *offset = target;
            continue;
        }

        if len & 0xC0 != 0 || len > 63 {
            return Err(());
        }

        let start = *offset + 1;
        let end = start + usize::from(len);
        let label = data.get(start..end).ok_or(())?;
        *offset = end;
        return Ok(Some(label));
    }
}

/// Compare two wire-encoded DNS names for ASCII case-insensitive equality
/// without allocating.
fn dns_wire_names_eq(data: &[u8], mut a: usize, mut b: usize) -> bool {
    let mut jumps_a = 0usize;
    let mut jumps_b = 0usize;

    loop {
        let Ok(label_a) = next_wire_label(data, &mut a, &mut jumps_a) else {
            return false;
        };
        let Ok(label_b) = next_wire_label(data, &mut b, &mut jumps_b) else {
            return false;
        };

        match (label_a, label_b) {
            (None, None) => return true,
            (Some(la), Some(lb)) if la.eq_ignore_ascii_case(lb) => {}
            _ => return false,
        }
    }
}

/// Decode a wire-encoded DNS name as lowercase ASCII into `out`, returning the
/// decoded byte length without trailing dot.
fn decode_wire_name_lower(
    data: &[u8],
    mut offset: usize,
    out: &mut [u8; MAX_WIRE_NAME_LEN],
) -> Option<usize> {
    let mut jumps = 0usize;
    let mut pos = 0usize;

    while let Some(label) = next_wire_label(data, &mut offset, &mut jumps).ok()? {
        if label.iter().any(|b| !b.is_ascii() || *b == b'.') {
            return None;
        }

        if pos != 0 {
            if pos >= out.len() {
                return None;
            }
            out[pos] = b'.';
            pos += 1;
        }

        let end = pos.checked_add(label.len())?;
        if end > out.len() {
            return None;
        }

        for (dst, src) in out[pos..end].iter_mut().zip(label) {
            *dst = src.to_ascii_lowercase();
        }
        pos = end;
    }

    Some(pos)
}

fn svcb_has_ech(rdata: &[u8]) -> Option<bool> {
    let mut pos = 2usize; // SvcPriority
    pos = skip_dns_name(rdata, pos)?;

    while pos < rdata.len() {
        let key = read_u16(rdata, pos)?;
        let vlen = usize::from(read_u16(rdata, pos + 2)?);
        pos = pos.checked_add(4)?;
        let end = pos.checked_add(vlen)?;
        if end > rdata.len() {
            return None;
        }

        if key == 5 {
            return Some(true);
        }

        pos = end;
    }

    Some(false)
}

fn scan_response_for_ech(data: &[u8]) -> Option<bool> {
    if data.len() < 12 {
        return None;
    }

    // QR bit unset means this is a query, not a response.
    if data[2] & 0x80 == 0 {
        return Some(false);
    }

    let qdcount = usize::from(read_u16(data, 4)?);
    let ancount = usize::from(read_u16(data, 6)?);
    let nscount = usize::from(read_u16(data, 8)?);
    let arcount = usize::from(read_u16(data, 10)?);

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(data, offset)?;
        offset = offset.checked_add(4)?;
        if offset > data.len() {
            return None;
        }
    }

    let total_rrs = ancount.checked_add(nscount)?.checked_add(arcount)?;
    for _ in 0..total_rrs {
        offset = skip_dns_name(data, offset)?;
        let rtype = read_u16(data, offset)?;
        let rdlen = usize::from(read_u16(data, offset + 8)?);
        offset = offset.checked_add(10)?;
        let end = offset.checked_add(rdlen)?;
        let rdata = data.get(offset..end)?;

        if (rtype == 64 || rtype == 65) && svcb_has_ech(rdata)? {
            return Some(true);
        }

        offset = end;
    }

    Some(false)
}

/// Rewrite every ECH config parameter inside `message` in place, returning
/// whether any parameter was modified.
pub fn rewrite_ech_config_in_place(message: &mut Message, replacement: &[u8]) -> bool {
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
                config.0.clear();
                config.0.extend_from_slice(replacement);
                rewritten = true;
            }
        }
    }

    rewritten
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

struct CnameEdge {
    owner_off: usize,
    target_off: usize,
}

#[allow(
    clippy::large_enum_variant,
    reason = "inline 16 CNAME edges avoid heap allocation on typical DNS responses"
)]
enum CnameList {
    Inline {
        len: usize,
        items: [CnameEdge; INLINE_CNAME_LIMIT],
    },
    Heap(Vec<CnameEdge>),
}

impl CnameList {
    fn new() -> Self {
        Self::Inline {
            len: 0,
            items: std::array::from_fn(|_| CnameEdge {
                owner_off: 0,
                target_off: 0,
            }),
        }
    }

    fn push(&mut self, edge: CnameEdge) {
        match self {
            Self::Inline { len, items } if *len < INLINE_CNAME_LIMIT => {
                items[*len] = edge;
                *len += 1;
            }
            Self::Inline { len, items } => {
                let mut vec = Vec::with_capacity(INLINE_CNAME_LIMIT * 2);
                for item in &items[..*len] {
                    vec.push(CnameEdge {
                        owner_off: item.owner_off,
                        target_off: item.target_off,
                    });
                }
                vec.push(edge);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(edge),
        }
    }

    fn as_slice(&self) -> &[CnameEdge] {
        match self {
            Self::Inline { len, items } => &items[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

enum AllowedOffsets {
    Inline {
        len: usize,
        items: [usize; INLINE_CNAME_LIMIT],
    },
    Heap(Vec<usize>),
}

impl AllowedOffsets {
    const fn new(qname_off: usize) -> Self {
        let mut items = [0usize; INLINE_CNAME_LIMIT];
        items[0] = qname_off;
        Self::Inline { len: 1, items }
    }

    fn as_slice(&self) -> &[usize] {
        match self {
            Self::Inline { len, items } => &items[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    fn contains(&self, data: &[u8], offset: usize) -> bool {
        self.as_slice()
            .iter()
            .any(|&allowed| dns_wire_names_eq(data, allowed, offset))
    }

    fn push(&mut self, offset: usize) {
        match self {
            Self::Inline { len, items } if *len < INLINE_CNAME_LIMIT => {
                items[*len] = offset;
                *len += 1;
            }
            Self::Inline { len, items } => {
                let mut vec = Vec::with_capacity(INLINE_CNAME_LIMIT * 2);
                vec.extend_from_slice(&items[..*len]);
                vec.push(offset);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(offset),
        }
    }
}

fn emit_svcb_hints(rdata: &[u8], ttl: u32, qname: &str, emit: &mut impl FnMut(IpAddr, &str, u32)) {
    let Some(mut pos) = skip_dns_name(rdata, 2) else {
        return;
    };

    while pos < rdata.len() {
        let (Some(key), Some(vlen)) = (read_u16(rdata, pos), read_u16(rdata, pos + 2)) else {
            return;
        };
        let vlen = usize::from(vlen);
        let Some(val_start) = pos.checked_add(4) else {
            return;
        };
        let Some(val_end) = val_start.checked_add(vlen) else {
            return;
        };
        let Some(val) = rdata.get(val_start..val_end) else {
            return;
        };

        if key == 4 && vlen.is_multiple_of(4) {
            for chunk in val.as_chunks::<4>().0 {
                emit(IpAddr::V4(Ipv4Addr::from(*chunk)), qname, ttl);
            }
        } else if key == 6 && vlen.is_multiple_of(16) {
            for chunk in val.as_chunks::<16>().0 {
                emit(IpAddr::V6(Ipv6Addr::from(*chunk)), qname, ttl);
            }
        }

        pos = val_end;
    }
}

/// Extract policy-relevant IP→hostname mappings from a DNS response packet
/// without constructing a `hickory_proto::op::Message` or allocating per
/// mapping.
///
/// Calls `emit(ip, qname, ttl)` for every `A`, `AAAA`, and `SVCB`/`HTTPS`
/// `ipv4hint`/`ipv6hint` answer belonging to the query name or its CNAME
/// chain.
pub fn for_each_mapping_in_response(data: &[u8], mut emit: impl FnMut(IpAddr, &str, u32)) {
    if data.len() < 12 || data[2] & 0x80 == 0 {
        return;
    }

    let (Some(qdcount), Some(ancount)) = (read_u16(data, 4), read_u16(data, 6)) else {
        return;
    };
    let qdcount = usize::from(qdcount);
    let ancount = usize::from(ancount);

    if qdcount == 0 || ancount == 0 {
        return;
    }

    let qname_off = 12usize;
    let mut qname_buf = [0u8; MAX_WIRE_NAME_LEN];
    let Some(qname_len) = decode_wire_name_lower(data, qname_off, &mut qname_buf) else {
        return;
    };
    let Ok(qname) = std::str::from_utf8(&qname_buf[..qname_len]) else {
        return;
    };

    // The question is a name the client chose; one that is not a plain
    // hostname is never remembered or shown.
    if !is_displayable_hostname(qname) {
        return;
    }

    let mut offset = qname_off;
    for _ in 0..qdcount {
        let Some(after) = skip_dns_name(data, offset) else {
            return;
        };
        let Some(next) = after.checked_add(4) else {
            return;
        };
        if next > data.len() {
            return;
        }
        offset = next;
    }

    let answers_start = offset;
    let mut cnames = CnameList::new();
    let mut has_cname = false;

    for _ in 0..ancount {
        let owner_off = offset;
        let Some(after_name) = skip_dns_name(data, offset) else {
            return;
        };
        let (Some(rtype), Some(rdlen)) =
            (read_u16(data, after_name), read_u16(data, after_name + 8))
        else {
            return;
        };
        let Some(rdata_start) = after_name.checked_add(10) else {
            return;
        };
        let Some(rdata_end) = rdata_start.checked_add(usize::from(rdlen)) else {
            return;
        };
        if rdata_end > data.len() {
            return;
        }

        if rtype == 5 {
            has_cname = true;
            cnames.push(CnameEdge {
                owner_off,
                target_off: rdata_start,
            });
        }

        offset = rdata_end;
    }

    let allowed = if has_cname {
        let mut allowed = AllowedOffsets::new(qname_off);
        loop {
            let mut added = false;
            for edge in cnames.as_slice() {
                if allowed.contains(data, edge.owner_off)
                    && !allowed.contains(data, edge.target_off)
                {
                    allowed.push(edge.target_off);
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        Some(allowed)
    } else {
        None
    };

    let mut offset = answers_start;
    for _ in 0..ancount {
        let owner_off = offset;
        let Some(after_name) = skip_dns_name(data, offset) else {
            return;
        };
        let (Some(rtype), Some(ttl), Some(rdlen)) = (
            read_u16(data, after_name),
            read_u32(data, after_name + 4),
            read_u16(data, after_name + 8),
        ) else {
            return;
        };
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + usize::from(rdlen);
        offset = rdata_end;

        let owner_ok = match &allowed {
            Some(list) => list.contains(data, owner_off),
            None => dns_wire_names_eq(data, owner_off, qname_off),
        };
        if !owner_ok {
            continue;
        }

        let rdata = &data[rdata_start..rdata_end];
        match rtype {
            1 if rdata.len() == 4 => {
                let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
                emit(ip, qname, ttl);
            }
            28 if rdata.len() == 16 => {
                if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                    emit(IpAddr::V6(Ipv6Addr::from(octets)), qname, ttl);
                }
            }
            64 | 65 => emit_svcb_hints(rdata, ttl, qname, &mut emit),
            _ => {}
        }
    }
}

/// DNS response mapping used to correlate transport-layer destinations with
/// hostnames.
#[must_use]
pub fn mappings_from_response(data: &[u8]) -> Vec<DnsMapping> {
    let mut mappings = Vec::new();
    for_each_mapping_in_response(data, |ip, hostname, ttl| {
        mappings.push(DnsMapping {
            ip: ip.to_string(),
            hostname: hostname.to_owned(),
            ttl,
        });
    });
    mappings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_label_name(out: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }

    #[test]
    fn wire_mapping_cname_svcb_ech_and_loop_safety() {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, // id, response flags
            0x00, 0x01, 0x00, 0x03, // qd=1, an=3
            0x00, 0x00, 0x00, 0x00,
        ];
        // Question: example.com A IN
        let qoff = pkt.len();
        push_label_name(&mut pkt, "Example.COM");
        pkt.extend_from_slice(&1_u16.to_be_bytes());
        pkt.extend_from_slice(&1_u16.to_be_bytes());

        // Answer 1: CNAME -> alias.example.
        pkt.extend_from_slice(&[0xC0, u8::try_from(qoff).unwrap()]);
        pkt.extend_from_slice(&5_u16.to_be_bytes());
        pkt.extend_from_slice(&1_u16.to_be_bytes());
        pkt.extend_from_slice(&60_u32.to_be_bytes());
        let alias_target_off = pkt.len() + 2;
        let mut cname_rdata = Vec::new();
        push_label_name(&mut cname_rdata, "alias.example");
        pkt.extend_from_slice(&u16::try_from(cname_rdata.len()).unwrap().to_be_bytes());
        pkt.extend_from_slice(&cname_rdata);

        // Answer 2: alias.example A 192.0.2.10
        pkt.extend_from_slice(&[0xC0, u8::try_from(alias_target_off).unwrap()]);
        pkt.extend_from_slice(&1_u16.to_be_bytes());
        pkt.extend_from_slice(&1_u16.to_be_bytes());
        pkt.extend_from_slice(&120_u32.to_be_bytes());
        pkt.extend_from_slice(&4_u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 0, 2, 10]);

        // Answer 3: example.com HTTPS with ipv4hint + ipv6hint + ech (key 5)
        pkt.extend_from_slice(&[0xC0, u8::try_from(qoff).unwrap()]);
        pkt.extend_from_slice(&65_u16.to_be_bytes());
        pkt.extend_from_slice(&1_u16.to_be_bytes());
        pkt.extend_from_slice(&90_u32.to_be_bytes());
        let mut rdata = vec![0x00, 0x01, 0x00]; // priority 1, target "."
        // ipv4hint (key 4): 203.0.113.5
        rdata.extend_from_slice(&4_u16.to_be_bytes());
        rdata.extend_from_slice(&4_u16.to_be_bytes());
        rdata.extend_from_slice(&[203, 0, 113, 5]);
        // ech (key 5): 1 byte payload
        rdata.extend_from_slice(&5_u16.to_be_bytes());
        rdata.extend_from_slice(&1_u16.to_be_bytes());
        rdata.push(0xAA);
        // ipv6hint (key 6): 2001:db8::1
        rdata.extend_from_slice(&6_u16.to_be_bytes());
        rdata.extend_from_slice(&16_u16.to_be_bytes());
        rdata.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        pkt.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        pkt.extend_from_slice(&rdata);

        assert!(response_has_ech_param(&pkt));
        let mut got = Vec::new();
        for_each_mapping_in_response(&pkt, |ip, host, ttl| {
            got.push(DnsMapping {
                ip: ip.to_string(),
                hostname: host.to_owned(),
                ttl,
            });
        });
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].ip, "192.0.2.10");
        assert_eq!(got[0].hostname, "example.com");
        assert_eq!(got[0].ttl, 120);
        assert_eq!(got[1].ip, "203.0.113.5");
        assert_eq!(got[2].ip, "2001:db8::1");

        // Self-referential compression pointer loop must terminate cleanly.
        let loop_pkt = [
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04, 1, 2, 3, 4,
        ];
        assert!(!response_has_ech_param(&loop_pkt));
        assert_eq!(mappings_from_response(&loop_pkt), []);
    }
}
