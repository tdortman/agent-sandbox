//! Shared transport-protocol vocabulary and flow ownership.
//!
//! Ports do not identify protocols, so TCP carries no scheme table: every
//! non-loopback TCP flow in proxy mode registers for the transparent proxy,
//! which peeks at the first stream bytes (`crate::sniff`) to choose between
//! the HTTP(S) path and a raw passthrough. UDP keeps one configured
//! intercept port (QUIC needs a bound socket per port), but the payload
//! still decides: only long-header QUIC registers for the HTTP/3 backend.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

/// Transport protocol attached to a registered flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowProtocol {
    /// TCP transport.
    Tcp,

    /// UDP transport.
    Udp,
}

impl FlowProtocol {
    /// The lower-case wire name of this protocol (`"tcp"` or `"udp"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// The scheme label for a flow on `port`.
///
/// TCP is always `"tcp"`: whether it carries HTTP is only known after the
/// proxy sniffs the stream. UDP 443 keeps its `"http3"` label for the
/// configured HTTP/3 intercept port; everything else is `"udp"`.
#[must_use]
pub const fn scheme_for(protocol: FlowProtocol, port: u16) -> &'static str {
    match (protocol, port) {
        (FlowProtocol::Udp, 443) => "http3",
        (FlowProtocol::Tcp, _) => "tcp",
        (FlowProtocol::Udp, _) => "udp",
    }
}

/// Which layer owns a flow's policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowOwner {
    /// The transparent proxy backend decodes and authorises the flow.
    ProxyBackend,

    /// The packet classifier consults policy directly for this flow.
    DirectPolicy,
}

/// The proxy-ownership facts the syscall gate and the packet classifier must
/// agree on: whether proxy mode is on and which UDP ports belong to the
/// transparent HTTP/3 route.
#[derive(Debug, Clone)]
pub struct NetworkOwnership {
    /// Whether sandbox flows are routed through the transparent proxy.
    pub proxy_mode: bool,

    /// UDP ports registered for the transparent HTTP/3 proxy. Only consulted
    /// by the packet classifier; the syscall gate skips every UDP target in
    /// proxy mode because the packet filter owns that decision.
    pub udp_proxy_ports: Vec<u16>,
}

impl NetworkOwnership {
    /// Classify one queued flow: does it register for the transparent proxy
    /// backend, or stay on the direct policy path?
    ///
    /// Every TCP flow registers: the proxy sniffs the stream to tell HTTP
    /// apart from raw TCP. UDP registers on its configured intercept ports;
    /// the QUIC payload check happens against the queued datagram. Loopback
    /// never traverses the transparent route in either case.
    #[must_use]
    pub fn flow_owner(&self, protocol: FlowProtocol, dst_ip: IpAddr, dst_port: u16) -> FlowOwner {
        let owned = self.proxy_mode
            && !dst_ip.is_loopback()
            && match protocol {
                FlowProtocol::Tcp => true,
                FlowProtocol::Udp => self.udp_proxy_ports.contains(&dst_port),
            };

        if owned {
            FlowOwner::ProxyBackend
        } else {
            FlowOwner::DirectPolicy
        }
    }

    /// Broker question: may the syscall gate skip this target because another
    /// layer already owns its policy decision?
    ///
    /// In proxy mode the packet filter queues every TCP `SYN` for proxy
    /// registration and every new UDP flow for one deduped transport check,
    /// so a per-syscall prompt would double-gate; the gate therefore skips
    /// every target. The configured DNS endpoint is infrastructure traffic in
    /// every mode.
    #[must_use]
    pub fn syscall_gate_skips(&self, target: SocketAddr, dns_endpoint: Option<SocketAddr>) -> bool {
        self.proxy_mode
            || dns_endpoint.is_some_and(|endpoint| {
                endpoint.ip() == target.ip() && endpoint.port() == target.port()
            })
    }
}
