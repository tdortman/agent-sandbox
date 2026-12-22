//! IP/TCP/UDP header parsing for NFQUEUE packet payloads.
//!
//! Supports both IPv4 and IPv6, TCP SYN detection, and UDP parsing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Transport protocols enforced by the network policy daemon.
pub use agent_sandbox_core::transport::FlowProtocol as TransportProtocol;

/// Parsed metadata from a queued IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: TransportProtocol,
    pub tcp_syn: bool,
    /// Offset of the transport header within the packet: the IPv4 IHL, or 40
    /// plus the total IPv6 extension header length.
    pub transport_offset: usize,
}

impl PacketMeta {
    /// Whether this packet should trigger a policy check.
    #[must_use]
    pub const fn is_policy_boundary(self) -> bool {
        match self.protocol {
            TransportProtocol::Tcp => self.tcp_syn,
            TransportProtocol::Udp => true,
        }
    }

    /// The IP-level protocol number from the wire (`4` or `6`).
    #[must_use]
    pub const fn ip_version(self) -> u8 {
        if self.src_ip.is_ipv4() { 4 } else { 6 }
    }
}

const fn be16(payload: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([payload[offset], payload[offset + 1]])
}

/// Parse an IPv4 packet payload into source/destination IPs, ports, and TCP SYN
/// flag.
///
/// Returns `None` for non-IPv4, truncated, or non-TCP/UDP packets.
pub fn parse_ipv4(payload: &[u8]) -> Option<PacketMeta> {
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(payload[0] & 0x0F) * 4;
    let packet_len = usize::from(be16(payload, 2)).min(payload.len());
    if ihl < 20 || packet_len < ihl {
        return None;
    }
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        payload[16],
        payload[17],
        payload[18],
        payload[19],
    ));
    parse_transport(&payload[..packet_len], ihl, payload[9], src_ip, dst_ip)
}

/// Walk IPv6 extension headers to find the transport protocol and its total
/// offset.
///
/// Recognised extension headers: Hop-by-Hop (0), Routing (43), Destination
/// Options (60), Fragment (44, first-fragment only), Authentication Header
/// (51). Returns `None` for No Next Header (59), ESP (50), unknown headers,
/// truncated extension headers, and non-first fragments.
pub fn parse_ipv6(payload: &[u8]) -> Option<PacketMeta> {
    if payload.len() < 40 || payload[0] >> 4 != 6 {
        return None;
    }
    let packet_len = (40 + usize::from(be16(payload, 4))).min(payload.len());
    let src_ip = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&payload[8..24]).ok()?));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&payload[24..40]).ok()?));
    let mut next_header = payload[6];
    let mut offset = 40;
    loop {
        let hdr_len = match next_header {
            // Hop-by-Hop (0), Routing (43), Destination Options (60):
            // Next Header (1) + Hdr Ext Len (1) + content
            0 | 43 | 60 if offset + 2 <= packet_len => 8 + usize::from(payload[offset + 1]) * 8,
            // Fragment header: fixed 8 bytes, first fragment only.
            44 if offset + 8 <= packet_len && be16(payload, offset + 2) >> 3 == 0 => 8,
            // Authentication Header
            51 if offset + 2 <= packet_len => (usize::from(payload[offset + 1]) + 2) * 4,
            6 | 17 => {
                return parse_transport(
                    &payload[..packet_len],
                    offset,
                    next_header,
                    src_ip,
                    dst_ip,
                );
            }
            // No Next Header (59), ESP (50), truncated, non-first fragment, or
            // unknown.
            _ => return None,
        };
        if offset + hdr_len > packet_len {
            return None;
        }
        next_header = payload[offset];
        offset += hdr_len;
    }
}

fn parse_transport(
    payload: &[u8],
    offset: usize,
    protocol: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<PacketMeta> {
    let (protocol, tcp_syn) = match protocol {
        6 => {
            if payload.len() < offset + 20 {
                return None;
            }
            let tcp_header_len = usize::from(payload[offset + 12] >> 4) * 4;
            if tcp_header_len < 20 || payload.len() < offset + tcp_header_len {
                return None;
            }
            let flags = payload[offset + 13];
            (
                TransportProtocol::Tcp,
                flags & 0x02 != 0 && flags & 0x10 == 0,
            )
        }
        17 => {
            if payload.len() < offset + 8 {
                return None;
            }
            (TransportProtocol::Udp, false)
        }
        _ => return None,
    };
    Some(PacketMeta {
        src_ip,
        dst_ip,
        src_port: be16(payload, offset),
        dst_port: be16(payload, offset + 2),
        protocol,
        tcp_syn,
        transport_offset: offset,
    })
}

/// Extract the UDP payload (bytes after the 8-byte UDP header) from a parsed
/// packet.
///
/// Works for both IPv4 and IPv6. Returns `None` if the packet is shorter than
/// the UDP data offset.
#[must_use]
pub fn udp_payload<'a>(payload: &'a [u8], meta: &PacketMeta) -> Option<&'a [u8]> {
    // The transport offset was already computed by parse_ipv4/parse_ipv6; do
    // not re-walk the IPv4 IHL or IPv6 extension headers here.
    let offset = meta.transport_offset;
    if meta.protocol != TransportProtocol::Udp || payload.len() < offset + 8 {
        return None;
    }
    let total_len = if meta.ip_version() == 6 {
        40 + usize::from(be16(payload, 4))
    } else {
        usize::from(be16(payload, 2))
    }
    .min(payload.len());
    let udp_len = usize::from(be16(payload, offset + 4));
    let start = offset + 8;
    let end = (offset + udp_len).min(total_len);
    (total_len >= start && udp_len >= 8 && end >= start).then(|| &payload[start..end])
}
