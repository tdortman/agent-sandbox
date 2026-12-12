//! SSH transport for the normal HTTP backends. Only the broker owns the SSH
//! channel. Each worker serves one intercepted connection and has no SSH keys.

use std::{
    io::{self, IoSlice},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd},
        unix::net::UnixDatagram,
    },
    sync::Arc,
};

use agent_sandbox_core::{
    AttributionToken, FlowProtocol, HttpCheckReply, HttpRequest, HttpScheme, NormalizedPolicyHost,
    ProxyConnectionId, Verdict, VerdictSource,
};
use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
use rama_core::error::{BoxError, BoxErrorExt};
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};

use crate::{
    cert::CertificateIssuer,
    policy::{FlowClaim, PolicyError, flow_key},
};

#[derive(Deserialize)]
struct Start {
    destination: SocketAddr,
    protocol: char,
    certificate: String,
    key: String,
}

#[derive(Clone)]
pub(crate) struct Flow {
    pub destination: SocketAddr,
    pub(crate) secure: bool,
    broker: Arc<UnixDatagram>,
}

/// Serve a single broker-owned flow on the inherited Unix packet socket.
///
/// # Errors
/// Returns an error if the channel, certificate, or HTTP transport fails.
pub async fn run() -> Result<(), BoxError> {
    let broker = UnixDatagram::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut packet = [0; 8192];
    let size = broker.recv(&mut packet)?;
    broker.set_nonblocking(true)?;
    let start: Start = serde_json::from_slice(&packet[..size])?;
    let issuer = CertificateIssuer::from_pem(&start.certificate, &start.key)?;
    let flow = Flow {
        destination: start.destination,
        secure: start.protocol == 'Q',
        broker: Arc::new(broker),
    };
    match start.protocol {
        'A' | 'P' => {
            crate::tcp_backend::serve_remote(
                flow.tcp(b'd').await?,
                flow,
                issuer,
                start.protocol == 'P',
            )
            .await
        }
        'Q' => crate::http3::serve_remote(flow, issuer).await,
        _ => Err(BoxError::from_static_str("unknown SSH proxy protocol")),
    }
}

impl Flow {
    pub fn claim(
        &self,
        protocol: FlowProtocol,
        source: SocketAddr,
    ) -> Result<FlowClaim, PolicyError> {
        Ok(FlowClaim {
            attribution_token: AttributionToken::new(),
            connection_id: ProxyConnectionId::new(),
            flow: flow_key(protocol, source, self.destination)?,
            policy_host: NormalizedPolicyHost::parse(&self.destination.ip().to_string())
                .map_err(PolicyError::Rpc)?,
            owner_cgroup: None,
        })
    }

    // The broker gets only the connected peer. A separate reply socket binds
    // each verdict to its request even when a multiplexed stream is cancelled.
    fn pass(&self, kind: u8, peer: &impl AsRawFd, data: &[u8]) -> Result<(), BoxError> {
        sendmsg::<()>(
            self.broker.as_raw_fd(),
            &[IoSlice::new(&[kind]), IoSlice::new(data)],
            &[ControlMessage::ScmRights(&[peer.as_raw_fd()])],
            MsgFlags::MSG_NOSIGNAL,
            None,
        )?;
        Ok(())
    }

    pub(crate) async fn review(&self, data: &[u8]) -> Result<bool, BoxError> {
        let (mut reply, peer) = tokio::net::UnixStream::pair()?;
        self.pass(b'q', &peer, data)?;
        drop(peer);
        let mut answer = [0];
        tokio::io::AsyncReadExt::read_exact(&mut reply, &mut answer).await?;
        Ok(answer[0] == b'+')
    }

    pub async fn check(&self, request: HttpRequest) -> Result<HttpCheckReply, BoxError> {
        let allowed = request.url.authority.port_number() == self.destination.port()
            && (request.url.scheme == HttpScheme::Https) == self.secure
            && request.session.is_none()
            && self.review(&serde_json::to_vec(&request)?).await?;
        let source = VerdictSource::policy();
        let verdict = if allowed {
            Verdict::allowed(source)
        } else {
            Verdict::denied(source)
        };
        Ok(HttpCheckReply::from_verdict(request, verdict))
    }

    pub async fn tcp(&self, kind: u8) -> Result<rama_tcp::TcpStream, BoxError> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let client = TcpStream::connect(listener.local_addr()?).await?;
        let (peer, source) = listener.accept().await?;
        if source != client.local_addr()? {
            return Err(BoxError::from_static_str("unexpected SSH socket peer"));
        }
        client.set_nodelay(true)?;
        peer.set_nodelay(true)?;
        self.pass(kind, &peer, &[])?;
        Ok(rama_tcp::TcpStream::new(client))
    }

    pub fn udp(&self, kind: u8) -> Result<UdpSocket, BoxError> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let client = UdpSocket::bind(address)?;
        let peer = UdpSocket::bind(address)?;
        client.connect(peer.local_addr()?)?;
        peer.connect(client.local_addr()?)?;
        self.pass(kind, &peer, &[])?;
        Ok(client)
    }
}
