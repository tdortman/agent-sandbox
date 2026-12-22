//! Host-side remote host broker and SSH agent filter user service.
//!
//! Socket-activated by systemd on `remote.sock` (`FileDescriptorName=remote`)
//! and `agent.sock` (`FileDescriptorName=agent`). Owns host SSH credentials,
//! runs custody resolution for `policyd`, filters SSH agent requests, and
//! executes approved remote operations with an embedded in-process HTTP/1/2/3
//! proxy.

mod agent;
mod group_deny;
mod inventory;
mod policyd;
mod session;
mod ssh_args;

use std::{
    borrow::Cow,
    ffi::OsString,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStringExt, net::UnixListener as StdUnixListener},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

use agent_sandbox_proxy::remote::load_root_cert_store;
use clap::Parser;
use nix::sys::socket::{getsockopt, sockopt};
use serde::Serialize;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream, unix::OwnedReadHalf},
    sync::Semaphore,
};
use tracing::{error, info, warn};

use crate::{
    inventory::{BrokerEnv, InventoryCache, eof, invalid_data, resolve_ssh_config, timed_out},
    policyd::{CallerIdentity, PolicydClient},
    session::{RemoteSession, run_remote_session},
    ssh_args::{extract_destination, parse_remote_args},
};

const MAX_CONCURRENT: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REQUEST_LINE: u64 = 131_072;

#[derive(Debug, Parser)]
#[command(name = "agent-sandbox-remote-broker")]
struct Args {
    /// Path to `policyd`'s host control socket.
    #[arg(
        long,
        env = "AGENT_SANDBOX_POLICY_SOCKET",
        default_value = "/run/agent-sandbox/policy.sock"
    )]
    policy_socket: PathBuf,

    /// Upstream CA certificate bundle for remote HTTPS/HTTP3 connections.
    #[arg(
        long,
        env = "SSL_CERT_FILE",
        default_value = "/etc/ssl/certs/ca-bundle.crt"
    )]
    ca_bundle: PathBuf,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum FrontReply {
    Local,
    Exit { code: i32 },
    Error { message: String },
}

struct BrokerState {
    /// Shared with every session this broker runs.
    env: Arc<BrokerEnv>,
    policyd: Arc<PolicydClient>,
    inventory_cache: InventoryCache,
    roots: Arc<rustls::RootCertStore>,
}

fn open_listener(fd: Option<OwnedFd>, fallback: &Path) -> io::Result<UnixListener> {
    if let Some(fd) = fd {
        let std_listener = StdUnixListener::from(fd);
        std_listener.set_nonblocking(true)?;
        return UnixListener::from_std(std_listener);
    }
    if let Some(parent) = fallback.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(fallback);
    UnixListener::bind(fallback)
}

fn main() -> io::Result<()> {
    // Take systemd socket-activation descriptors BEFORE spawning Tokio worker
    // threads so removing LISTEN_* env vars is strictly single-threaded.
    let [remote_fd, agent_fd] =
        agent_sandbox_sysutil::take_systemd_listen_fds(["remote", "agent"])?;

    agent_sandbox_proxy::install_process_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .init();

    let args = Args::parse();
    let env = BrokerEnv::detect()?;
    std::fs::create_dir_all(&env.masters_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&env.masters_dir, std::fs::Permissions::from_mode(0o700));
    }

    let roots = load_root_cert_store(&args.ca_bundle).map_err(|err| {
        io::Error::other(format!(
            "load CA bundle {}: {err}",
            args.ca_bundle.display()
        ))
    })?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let remote_listener = open_listener(remote_fd, &env.runtime_root.join("remote.sock"))?;
        let agent_listener = open_listener(agent_fd, &env.runtime_root.join("agent.sock"))?;
        let state = Arc::new(BrokerState {
            env: Arc::new(env),
            policyd: Arc::new(PolicydClient::new(args.policy_socket)),
            inventory_cache: InventoryCache::default(),
            roots,
        });
        info!("agent-sandbox-remote-broker ready");
        let _ = tokio::join!(
            spawn_accept_loop(
                remote_listener,
                "remote.sock",
                Arc::clone(&state),
                handle_remote_connection
            ),
            spawn_accept_loop(agent_listener, "agent.sock", state, handle_agent_accept),
        );
        Ok(())
    })
}

fn spawn_accept_loop<F, Fut>(
    listener: UnixListener,
    name: &'static str,
    state: Arc<BrokerState>,
    handler: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(UnixStream, Arc<BrokerState>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
    // `policyd` must always get through, however many connections the
    // sandboxes hold.
    let root_sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let root = getsockopt(&stream, sockopt::PeerCredentials)
                        .is_ok_and(|creds| creds.uid() == 0);
                    let pool = if root { &root_sem } else { &sem };
                    let Ok(permit) = Arc::clone(pool).try_acquire_owned() else {
                        warn!("{name} connection limit reached; rejecting connection");
                        continue;
                    };
                    let st = Arc::clone(&state);
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let _permit = permit;
                        h(stream, st).await;
                    });
                }
                Err(err) => {
                    error!(%err, "{name} accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    })
}

fn peer_pidfd(stream: &UnixStream, pid: u32) -> Option<OwnedFd> {
    getsockopt(stream, sockopt::PeerPidfd).ok().or_else(|| {
        (pid > 0)
            .then(|| agent_sandbox_sysutil::pidfd_open(pid).ok())
            .flatten()
    })
}

fn verified_caller(
    uid: u32,
    pid: u32,
    pidfd: Option<OwnedFd>,
    expected: u32,
) -> Option<CallerIdentity> {
    if uid != expected || pid == 0 {
        return None;
    }
    let caller = CallerIdentity::new(pid, pidfd);
    caller.is_alive().then_some(caller)
}

async fn handle_agent_accept(stream: UnixStream, state: Arc<BrokerState>) {
    let Ok(creds) = getsockopt(&stream, sockopt::PeerCredentials) else {
        return;
    };
    let pid = u32::try_from(creds.pid()).unwrap_or(0);
    let Some(caller) = verified_caller(creds.uid(), pid, peer_pidfd(&stream, pid), state.env.uid)
    else {
        return;
    };
    agent::serve_agent_connection(
        stream,
        caller,
        &state.env,
        &state.policyd,
        &state.inventory_cache,
    )
    .await;
}

struct InitialPayload {
    first_byte: Option<u8>,
    fds: Vec<OwnedFd>,
}

async fn recv_initial_with_fds(stream: &UnixStream) -> io::Result<InitialPayload> {
    let mut first = [0_u8; 1];
    loop {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.readable())
            .await
            .map_err(|_| timed_out("handshake timed out"))??;
        match stream.try_io(tokio::io::Interest::READABLE, || {
            agent_sandbox_sysutil::recv_with_fds(stream.as_fd(), &mut first)
        }) {
            Ok(received) => {
                return Ok(InitialPayload {
                    first_byte: (received.len > 0).then_some(first[0]),
                    fds: received.fds,
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
    }
}

/// Read the front's argument list: a big-endian byte count, then each argument
/// followed by NUL.
async fn read_arguments(reader: &mut BufReader<OwnedReadHalf>) -> io::Result<Vec<OsString>> {
    let payload = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let len = u64::from(reader.read_u32().await?);
        if len > MAX_REQUEST_LINE {
            return Err(invalid_data("SSH arguments exceed maximum size"));
        }
        let mut payload = vec![0; usize::try_from(len).map_err(invalid_data)?];
        reader.read_exact(&mut payload).await?;
        Ok(payload)
    })
    .await
    .map_err(|_| timed_out("SSH arguments timed out"))??;
    Ok(payload
        .split_inclusive(|&b| b == 0)
        .map(|arg| {
            let arg = arg.strip_suffix(&[0]).unwrap_or(arg);
            OsString::from_vec(arg.to_vec())
        })
        .collect())
}

async fn read_capped_line(
    reader: &mut BufReader<OwnedReadHalf>,
    first_byte: Option<u8>,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if let Some(b) = first_byte {
        if b == b'\n' {
            return Ok(buf);
        }
        buf.push(b);
    }
    // One byte past the limit is enough to tell an oversize line.
    let mut bounded = (&mut *reader).take(MAX_REQUEST_LINE + 1);
    let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, bounded.read_until(b'\n', &mut buf))
        .await
        .map_err(|_| timed_out("request line timed out"))??;
    if n == 0 && buf.is_empty() {
        return Err(eof("client closed before sending request"));
    }
    if u64::try_from(buf.len()).is_ok_and(|len| len > MAX_REQUEST_LINE) {
        return Err(invalid_data("request line exceeds maximum size"));
    }
    while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        buf.pop();
    }
    Ok(buf)
}

async fn handle_remote_connection(stream: UnixStream, state: Arc<BrokerState>) {
    let Ok(creds) = getsockopt(&stream, sockopt::PeerCredentials) else {
        return;
    };
    let peer_uid = creds.uid();
    let peer_pid = u32::try_from(creds.pid()).unwrap_or(0);
    let pidfd = peer_pidfd(&stream, peer_pid);
    let Ok(initial) = recv_initial_with_fds(&stream).await else {
        return;
    };

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // 1. Root `policyd` custody query: JSON list of concrete destination names
    //    -> CustodyInventoryWire.
    if peer_uid == 0 {
        drop(initial.fds);
        let Ok(line) = read_capped_line(&mut reader, initial.first_byte).await else {
            return;
        };
        let Ok(names) = serde_json::from_slice::<Vec<Cow<'_, str>>>(&line) else {
            return;
        };
        match state.inventory_cache.resolve(&state.env, names).await {
            Ok(inv) => {
                if let Ok(mut payload) = serde_json::to_vec(&inv.to_wire()) {
                    payload.push(b'\n');
                    let _ = write_half.write_all(&payload).await;
                }
            }
            Err(err) => warn!(%err, "custody inventory resolution failed"),
        }
        return;
    }

    // 2. Same-UID SSH front invocation.
    let Some(caller) = verified_caller(peer_uid, peer_pid, pidfd, state.env.uid) else {
        return;
    };
    let reply = handle_ssh_front(&state, caller, initial, reader)
        .await
        .unwrap_or_else(|message| FrontReply::Error { message });
    let mut bytes = serde_json::to_vec(&reply).unwrap_or_else(|_| {
        br#"{"result":"error","message":"failed to encode broker reply"}"#.to_vec()
    });
    bytes.push(b'\n');
    let _ = write_half.write_all(&bytes).await;
}

async fn handle_ssh_front(
    state: &BrokerState,
    caller: CallerIdentity,
    initial: InitialPayload,
    mut reader: BufReader<OwnedReadHalf>,
) -> Result<FrontReply, String> {
    // Front sends a NUL sentinel byte with [stdin, stdout, stderr] FDs, then
    // the JSON argv line.
    if initial.first_byte != Some(0) {
        return Err("SSH front did not supply stdio descriptors".into());
    }
    let Ok([stdin_fd, stdout_fd, stderr_fd]): Result<[OwnedFd; 3], _> = initial.fds.try_into()
    else {
        return Err("SSH front did not supply stdio descriptors".into());
    };

    let args = read_arguments(&mut reader)
        .await
        .map_err(|err| format!("failed to read SSH arguments: {err}"))?;

    let snapshot = state
        .policyd
        .remote_policy(&caller)
        .await
        .map_err(|err| format!("remote policy lookup failed: {err}"))?;
    let groups = snapshot
        .remote_hosts
        .keys()
        .map(|group| Cow::Borrowed(group.as_str()))
        .collect::<Vec<_>>();
    if groups.is_empty() {
        return Ok(FrontReply::Local);
    }
    let inventory = state
        .inventory_cache
        .resolve(&state.env, groups)
        .await
        .map_err(|err| format!("SSH custody resolution failed: {err}"))?;

    // Classify destination BEFORE strict remote-host option validation so
    // non-custody SSH calls (`ssh devbox`, `ssh -t`, `ssh -i`, `ssh -L`) fall
    // through cleanly to local OpenSSH inside the sandbox (ADR 0005).
    let Some(extracted) = extract_destination(&args) else {
        return Ok(FrontReply::Local);
    };
    let Ok(resolved_probe) =
        resolve_ssh_config(&state.env, &extracted.destination, extracted.port).await
    else {
        return Ok(FrontReply::Local);
    };
    if !inventory.targets.contains_key(&resolved_probe.target) {
        return Ok(FrontReply::Local);
    }

    // Destination IS a remote host: now enforce the strict option allowlist!
    let parsed = parse_remote_args(&state.env, &args).map_err(|err| err.to_string())?;
    let resolved_strict =
        if parsed.destination == extracted.destination && parsed.port == extracted.port {
            resolved_probe
        } else {
            resolve_ssh_config(&state.env, &parsed.destination, parsed.port)
                .await
                .map_err(|err| format!("failed to resolve SSH destination: {err}"))?
        };
    let Some(destination) = inventory
        .destination(&resolved_strict.target, &parsed.destination)
        .map_err(|err| err.to_string())?
    else {
        return Ok(FrontReply::Local);
    };
    let code = run_remote_session(RemoteSession {
        env: Arc::clone(&state.env),
        policyd: Arc::clone(&state.policyd),
        caller,
        route: destination.route,
        destinations: destination.aliases,
        target: resolved_strict.target,
        inventory: state.inventory_cache.clone(),
        parsed,
        initial_snapshot: snapshot,
        roots: Arc::clone(&state.roots),
        stdin_fd,
        stdout_fd,
        stderr_fd,
        signals: reader.into_inner(),
    })
    .await
    .map_err(|err| err.to_string())?;
    Ok(FrontReply::Exit { code })
}
