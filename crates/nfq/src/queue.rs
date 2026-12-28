//! NFQUEUE binding, copy range, the streaming packet scheduler, and the
//! systemd readiness marker.

use std::{
    collections::VecDeque,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use agent_sandbox_core::{FlowProtocol, PersistentRpcClient};
use nfq_updated::{Message, Queue, Verdict};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::mpsc,
};

use crate::{
    flow::{NfqState, handle_packet},
    packet,
};

/// Number of bytes to copy from each queued packet. `u16::MAX` ensures the full
/// UDP DNS response payload is available for hickory-proto parsing (CNAME
/// chains and multi-answer responses routinely exceed the Ethernet MTU).
const COPY_RANGE: u16 = u16::MAX;
/// Packets read from the kernel but not yet handed to a handler. Past this
/// bound reading pauses and the kernel queue absorbs the backlog.
const MAX_PARKED: usize = 256;
/// Packets of one flow that may wait behind the flow's running handler.
/// Further packets of that flow are dropped at once, so a single flow cannot
/// fill the park and stop the reading that other flows depend on. TCP
/// retransmits and UDP senders try again.
const MAX_PARKED_PER_FLOW: usize = 4;
/// Policy clients, one per handler. A handler waiting on a policy prompt
/// occupies its client until the verdict, so the pool is sized well above
/// what one sandbox can have waiting on prompts: policyd lets one scope hold
/// at most `MAX_PROMPTS_PER_SCOPE` (16) in flight and the requests without a
/// scope `MAX_UNATTRIBUTED_PROMPTS` (8), and blocks the rest at once.
const HANDLERS: usize = 64;

pub fn open_queue(queue_num: u16, queue_len: u32) -> std::io::Result<Queue> {
    let mut queue = Queue::open()?;
    queue.bind(queue_num)?;
    queue.set_fail_open(queue_num, false)?;
    queue.set_recv_gso(queue_num, false)?;
    queue.set_copy_range(queue_num, COPY_RANGE)?;
    queue.set_queue_max_len(queue_num, queue_len)?;
    Ok(queue)
}

pub struct ReadyMarker(PathBuf);

impl Drop for ReadyMarker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Identity of one transport flow; packets sharing it are handled in order.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FlowKey {
    protocol: FlowProtocol,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

/// Scheduling constraints of one queued packet.
struct Order {
    /// `None` for unparsed packets.
    flow: Option<FlowKey>,
    /// DNS replies (`src_port == 53`) and unparsed packets.
    barrier: bool,
}

struct Parked {
    packet: Message,
    order: Order,
}

struct WorkItem {
    packet: Message,
    order: Order,
}

struct Finished {
    worker_id: usize,
    packet: Message,
    order: Order,
}

/// Dispatch state: at most one handler per persistent worker runs at a time,
/// and a worker blocked on a policy prompt occupies only its own client.
struct Scheduler {
    policy_socket: String,
    idle_workers: Vec<usize>,
    workers: Vec<std::sync::mpsc::SyncSender<WorkItem>>,
    done_tx: mpsc::UnboundedSender<Finished>,
    running_flows: Vec<FlowKey>,
    skipped: Vec<FlowKey>,
    barrier_running: bool,
    parked: VecDeque<Parked>,
}

impl Scheduler {
    fn spawn_worker(
        &mut self,
        state: &Arc<NfqState>,
        timeout: Duration,
        runtime: &tokio::runtime::Handle,
    ) -> usize {
        let worker_id = self.workers.len();
        let (work_tx, work_rx) = std::sync::mpsc::sync_channel::<WorkItem>(1);
        let done_tx = self.done_tx.clone();
        let state = Arc::clone(state);
        let runtime = runtime.clone();
        let mut client = PersistentRpcClient::new(self.policy_socket.clone());
        let _ = std::thread::Builder::new()
            .name(format!("nfq-worker-{worker_id}"))
            .spawn(move || {
                while let Ok(mut work) = work_rx.recv() {
                    handle_packet(&state, &mut client, timeout, &mut work.packet, &runtime);
                    if done_tx
                        .send(Finished {
                            worker_id,
                            packet: work.packet,
                            order: work.order,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
        self.workers.push(work_tx);
        worker_id
    }

    /// Start every parked packet that may run now, in arrival order.
    fn dispatch(
        &mut self,
        state: &Arc<NfqState>,
        timeout: Duration,
        runtime: &tokio::runtime::Handle,
    ) {
        self.skipped.clear();
        let mut index = 0;
        while !self.barrier_running
            && (!self.idle_workers.is_empty() || self.workers.len() < HANDLERS)
            && index < self.parked.len()
        {
            let order = &self.parked[index].order;
            if let Some(flow) = order
                .flow
                .filter(|flow| self.running_flows.contains(flow) || self.skipped.contains(flow))
            {
                if order.barrier {
                    break;
                }
                self.skipped.push(flow);
                index += 1;
                continue;
            }
            let parked = self.parked.remove(index).expect("index is in bounds");
            let worker_id = self
                .idle_workers
                .pop()
                .unwrap_or_else(|| self.spawn_worker(state, timeout, runtime));
            self.running_flows.extend(parked.order.flow);
            self.barrier_running = parked.order.barrier;
            if let Err(err) = self.workers[worker_id].send(WorkItem {
                packet: parked.packet,
                order: parked.order,
            }) {
                let mut packet = err.0.packet;
                let order = err.0.order;
                tracing::warn!("nfq worker channel closed; dropping packet");
                packet.set_verdict(Verdict::Drop);
                if let Some(flow) = order.flow
                    && let Some(pos) = self.running_flows.iter().position(|key| *key == flow)
                {
                    self.running_flows.swap_remove(pos);
                }
                if order.barrier {
                    self.barrier_running = false;
                }
                let _ = self.done_tx.send(Finished {
                    worker_id,
                    packet,
                    order,
                });
            }
        }
    }

    fn finish(&mut self, finished: Finished) -> Message {
        self.idle_workers.push(finished.worker_id);
        if let Some(flow) = finished.order.flow
            && let Some(pos) = self.running_flows.iter().position(|key| *key == flow)
        {
            self.running_flows.swap_remove(pos);
        }
        if finished.order.barrier {
            self.barrier_running = false;
        }
        finished.packet
    }
}

/// Run bounded independent-flow checks without blocking the async I/O driver.
pub async fn run_queue(
    mut queue: Queue,
    state: NfqState,
    policy_socket: String,
    timeout: Duration,
) -> std::io::Result<()> {
    queue.set_nonblocking(true);
    // SAFETY: `Queue` owns its netlink socket, which stays open until the
    // `AsyncFd` owning the queue is dropped.
    #[allow(unsafe_code, reason = "AsyncFd registration is unsafe")]
    let mut queue = unsafe { AsyncFd::register(queue) }?;
    let state = Arc::new(state);
    let followed = Arc::clone(&state);
    let socket = PathBuf::from(&policy_socket);
    tokio::spawn(async move {
        crate::verdict_cache::follow_decision_generation(followed, socket).await
    });

    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let runtime = tokio::runtime::Handle::current();
    let mut scheduler = Scheduler {
        policy_socket,
        idle_workers: Vec::with_capacity(HANDLERS),
        workers: Vec::with_capacity(HANDLERS),
        done_tx,
        running_flows: Vec::with_capacity(HANDLERS),
        skipped: Vec::with_capacity(MAX_PARKED),
        barrier_running: false,
        parked: VecDeque::with_capacity(MAX_PARKED),
    };

    loop {
        scheduler.dispatch(&state, timeout, &runtime);
        // With nothing parked past the bound, every client is free or a
        // handler is running, so at least one branch is always enabled.
        tokio::select! {
            received = queue.async_io_mut(Interest::READABLE, Queue::recv), if scheduler.parked.len() < MAX_PARKED => match received {
                Ok(mut packet) => {
                    let order = {
            let meta = packet::parse_ipv4(packet.get_payload())
                .or_else(|| packet::parse_ipv6(packet.get_payload()));
            Order {
                flow: meta.map(|meta| FlowKey {
                    protocol: meta.protocol,
                    src_ip: meta.src_ip,
                    src_port: meta.src_port,
                    dst_ip: meta.dst_ip,
                    dst_port: meta.dst_port,
                }),
                barrier: meta.is_none_or(|meta| meta.src_port == 53),
            }
        };
                    let overflow = !order.barrier
                        && order.flow.is_some_and(|flow| {
                            scheduler.parked.iter().filter(|p| p.order.flow == Some(flow)).count()
                                >= MAX_PARKED_PER_FLOW
                        });
                    if overflow {
                        packet.set_verdict(Verdict::Drop);
                        if let Err(error) = queue.get_mut().verdict(packet) {
                            tracing::warn!(%error, "nfqueue verdict error");
                        }
                    } else {
                        scheduler.parked.push_back(Parked { packet, order });
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "nfqueue recv error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            },
            Some(finished) = done_rx.recv() => {
                let packet = scheduler.finish(finished);
                if let Err(error) = queue.get_mut().verdict(packet) {
                    tracing::warn!(%error, "nfqueue verdict error");
                }
            }
        }
    }
}

pub fn write_ready_marker_or_exit(path: &Path) -> ReadyMarker {
    let result = (|| -> std::io::Result<ReadyMarker> {
        let invocation_id = std::env::var("INVOCATION_ID").map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "INVOCATION_ID is required when --ready-file is configured",
            )
        })?;
        if invocation_id.len() != 32
            || !invocation_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "INVOCATION_ID must be exactly 32 lowercase hexadecimal characters",
            ));
        }
        let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
        std::fs::write(&temporary, invocation_id.as_bytes())?;
        let mut permissions = std::fs::metadata(&temporary)?.permissions();
        permissions.set_mode(0o644);
        if let Err(error) = std::fs::set_permissions(&temporary, permissions)
            .and_then(|()| std::fs::rename(&temporary, path))
        {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        Ok(ReadyMarker(path.to_path_buf()))
    })();
    result.unwrap_or_else(|err| {
        eprintln!(
            "agent-sandbox-nfq: failed to write readiness marker {}: {err}",
            path.display()
        );
        std::process::exit(1);
    })
}
