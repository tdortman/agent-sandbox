//! Custom `zbus` Unix socket wrapper enabling zero-copy vectored forwarding
//! without duplicating file descriptors or reparsing D-Bus messages.

use std::{
    io::{self, IoSlice},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::SocketAddr as UnixSocketAddr,
    },
    sync::Arc,
};

use agent_sandbox_core::peer_cred_unix;
use agent_sandbox_sysutil::{recv_with_fds, send_iov_with_fds};
use tokio::{io::Interest, net::UnixStream, sync::Mutex};
use zbus::{
    Address, Message,
    address::{Transport, transport::UnixSocket},
    connection::socket::{ReadHalf, Socket, Split, WriteHalf},
    export::async_trait::async_trait,
    fdo::ConnectionCredentials,
};

/// Shared writer handle synchronized with `zbus`'s `WriteHalf` so control
/// messages (`Hello`, error replies) and vectored forwards never interleave.
#[derive(Clone, Debug)]
pub struct SharedUnixWriter {
    inner: Arc<Mutex<RawUnixWriter>>,
}

#[derive(Debug)]
struct RawUnixWriter {
    stream: Arc<UnixStream>,
}

impl SharedUnixWriter {
    fn new(stream: Arc<UnixStream>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RawUnixWriter { stream })),
        }
    }

    pub(crate) async fn send_message_iov(
        &self,
        iov: &[IoSlice<'_>],
        fds: &[zbus::Fd<'_>],
    ) -> io::Result<()> {
        let guard = self.inner.lock().await;
        if fds.len() <= 16 {
            let mut inline: [BorrowedFd<'_>; 16] = [guard.stream.as_fd(); 16];
            for (dst, src) in inline.iter_mut().zip(fds) {
                *dst = src.as_fd();
            }
            guard.send_iov_locked(iov, &inline[..fds.len()]).await
        } else {
            let heap: Vec<BorrowedFd<'_>> = fds.iter().map(AsFd::as_fd).collect();
            guard.send_iov_locked(iov, &heap).await
        }
    }

    pub(crate) async fn send_message_raw(&self, msg: &Message) -> io::Result<()> {
        let data = msg.data();
        let iov = [IoSlice::new(data.bytes())];
        self.send_message_iov(&iov, data.fds()).await
    }
}

impl RawUnixWriter {
    async fn send_iov_locked(&self, iov: &[IoSlice<'_>], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        let total: usize = iov.iter().map(|s| s.len()).sum();
        if total == 0 {
            return Ok(());
        }
        let mut idx = 0_usize;
        let mut offset = 0_usize;
        let mut fds_pending = !fds.is_empty();
        // Maximum slices used by callers is 3 (prefix, patched u32, suffix).
        let mut scratch: [IoSlice<'_>; 4] = [IoSlice::new(&[]); 4];

        while idx < iov.len() {
            while idx < iov.len() && offset == iov[idx].len() {
                idx += 1;
                offset = 0;
            }
            if idx >= iov.len() {
                break;
            }
            let mut count = 0_usize;
            let mut scan = idx;
            while scan < iov.len() && count < scratch.len() {
                let slice: &[u8] = &iov[scan];
                let start = if scan == idx { offset } else { 0 };
                if start < slice.len() {
                    scratch[count] = IoSlice::new(&slice[start..]);
                    count += 1;
                }
                scan += 1;
            }
            if count == 0 {
                break;
            }
            let attach = if fds_pending { fds } else { &[] };
            let written = self
                .stream
                .async_io(Interest::WRITABLE, || {
                    send_iov_with_fds(&*self.stream, &scratch[..count], attach)
                })
                .await?;
            if written == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            if fds_pending {
                fds_pending = false;
            }
            let mut remaining = written;
            while remaining > 0 && idx < iov.len() {
                let avail = iov[idx].len() - offset;
                if remaining < avail {
                    offset += remaining;
                    remaining = 0;
                } else {
                    remaining -= avail;
                    idx += 1;
                    offset = 0;
                }
            }
        }
        Ok(())
    }
}

/// Custom `zbus` socket wrapping a `tokio::net::UnixStream` while exposing a
/// cloned [`SharedUnixWriter`] for direct vectored writes.
pub struct RawUnixSocket {
    stream: Arc<UnixStream>,
    writer: SharedUnixWriter,
}

/// A [`RawUnixSocket`] paired with its cloned [`SharedUnixWriter`].
pub struct ConnectedRawSocket {
    pub(crate) socket: RawUnixSocket,
    pub(crate) writer: SharedUnixWriter,
}

impl RawUnixSocket {
    pub fn connected(stream: UnixStream) -> ConnectedRawSocket {
        let stream = Arc::new(stream);
        let writer = SharedUnixWriter::new(Arc::clone(&stream));
        ConnectedRawSocket {
            socket: Self {
                stream,
                writer: writer.clone(),
            },
            writer,
        }
    }

    /// Connect directly when `address` names a Unix file or abstract socket.
    /// Returns `Ok(None)` for non-Unix transports so callers can fall back to
    /// `zbus::connection::Builder::address`.
    pub(crate) async fn connect_address(
        address: &str,
    ) -> Result<Option<ConnectedRawSocket>, zbus::Error> {
        let parsed = Address::try_from(address)?;
        let Transport::Unix(unix) = parsed.transport() else {
            return Ok(None);
        };
        let stream = match unix.path() {
            UnixSocket::File(path) => UnixStream::connect(path).await?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            UnixSocket::Abstract(name) => {
                use std::os::{linux::net::SocketAddrExt as _, unix::ffi::OsStrExt as _};
                let addr = UnixSocketAddr::from_abstract_name(name.as_bytes())?;
                let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
                std_stream.set_nonblocking(true)?;
                UnixStream::from_std(std_stream)?
            }
            _ => return Ok(None),
        };
        Ok(Some(Self::connected(stream)))
    }
}

#[derive(Debug)]
pub struct RawUnixReader {
    stream: Arc<UnixStream>,
}

#[derive(Debug)]
pub struct RawUnixWriteHalf {
    writer: SharedUnixWriter,
}

impl Socket for RawUnixSocket {
    type ReadHalf = RawUnixReader;
    type WriteHalf = RawUnixWriteHalf;

    fn split(self) -> Split<Self::ReadHalf, Self::WriteHalf> {
        Split::new(
            RawUnixReader {
                stream: self.stream,
            },
            RawUnixWriteHalf {
                writer: self.writer,
            },
        )
    }
}

#[async_trait]
impl ReadHalf for RawUnixReader {
    // ast-grep-ignore: no-tuple-type -- zbus ReadHalf::recvmsg signature
    async fn recvmsg(&mut self, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        self.stream
            .async_io(Interest::READABLE, || {
                let received = recv_with_fds(&*self.stream, buf)?;
                Ok((received.len, received.fds))
            })
            .await
    }

    fn can_pass_unix_fd(&self) -> bool {
        true
    }

    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        let creds = peer_cred_unix(&self.stream)
            .ok_or_else(|| io::Error::other("cannot read Unix peer credentials"))?;
        Ok(ConnectionCredentials::default()
            .set_unix_user_id(creds.uid)
            .set_process_id(creds.pid))
    }

    fn auth_mechanism(&self) -> zbus::connection::AuthMechanism {
        zbus::connection::AuthMechanism::External
    }
}

#[async_trait]
impl WriteHalf for RawUnixWriteHalf {
    async fn send_message(&mut self, msg: &Message) -> zbus::Result<()> {
        self.writer.send_message_raw(msg).await?;
        Ok(())
    }

    async fn sendmsg(&mut self, buffer: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
        let guard = self.writer.inner.lock().await;
        let iov = [IoSlice::new(buffer)];
        guard
            .stream
            .async_io(Interest::WRITABLE, || {
                send_iov_with_fds(&*guard.stream, &iov, fds)
            })
            .await
    }

    async fn close(&mut self) -> io::Result<()> {
        use std::os::fd::AsRawFd as _;
        let guard = self.writer.inner.lock().await;
        nix::sys::socket::shutdown(guard.stream.as_raw_fd(), nix::sys::socket::Shutdown::Write)
            .map_err(io::Error::from)
    }

    fn can_pass_unix_fd(&self) -> bool {
        true
    }

    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        let guard = self.writer.inner.lock().await;
        let creds = peer_cred_unix(&guard.stream)
            .ok_or_else(|| io::Error::other("cannot read Unix peer credentials"))?;
        drop(guard);
        Ok(ConnectionCredentials::default()
            .set_unix_user_id(creds.uid)
            .set_process_id(creds.pid))
    }

    fn can_resume_writes(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_exact_bytes(stream: &UnixStream, expected_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(expected_len);
        let mut tmp = [0_u8; 64];
        while out.len() < expected_len {
            stream.readable().await.expect("reader readable");
            match stream.try_read(&mut tmp) {
                Ok(0) => panic!("unexpected EOF after {} bytes", out.len()),
                Ok(n) => out.extend_from_slice(&tmp[..n]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => panic!("read failed: {err}"),
            }
        }
        out
    }

    #[tokio::test]
    async fn send_message_iov_skips_empty_slices() {
        let (tx, rx) = UnixStream::pair().expect("UnixStream::pair");
        let connected = RawUnixSocket::connected(tx);

        connected
            .writer
            .send_message_iov(&[IoSlice::new(b"header"), IoSlice::new(&[])], &[])
            .await
            .expect("trailing empty slice");
        assert_eq!(read_exact_bytes(&rx, 6).await, b"header");

        connected
            .writer
            .send_message_iov(
                &[
                    IoSlice::new(&[]),
                    IoSlice::new(b"ab"),
                    IoSlice::new(&[]),
                    IoSlice::new(b"cd"),
                ],
                &[],
            )
            .await
            .expect("leading and middle empty slices");
        assert_eq!(read_exact_bytes(&rx, 4).await, b"abcd");
    }
}
