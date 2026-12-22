//! Freeze-aware read-ahead for relayed response bodies.
//!
//! Policyd freezes a sandbox while an approval is pending, and a frozen
//! client stops reading its socket. Relaying one response normally moves a
//! frame upstream-to-downstream only when the downstream wants it, so the
//! proxy stops reading the origin too, and an origin with a send timeout
//! drops a long download or stream that outlasts a long prompt.
//!
//! [`ReadAhead`] sits between the upstream reader (the producer) and the
//! downstream writer (the consumer). Normally the producer reads one item
//! only while the consumer is waiting with nothing queued, which is today's
//! backpressure with no extra buffering. While the owner's cgroup is frozen
//! the producer keeps reading into memory, charged against a byte budget
//! shared by every response in the process. The producer reserves the largest
//! item a read can return before it reads and settles the reservation to the
//! real size afterwards, so the budget is a hard cap, and one owner may hold
//! at most half of it. An exhausted budget or share falls back to
//! backpressure, and the consumer returns budget as it drains the queue after
//! the thaw. Items leave in the order they were read.

use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker},
};

use rama_core::{bytes::Bytes, error::BoxError};
use rama_http::{
    Body,
    body::{Frame, SizeHint, StreamingBody, util::BodyExt},
};
use tokio::sync::Notify;

use crate::freeze::FreezeWatch;

/// Bytes of response data that may sit in read-ahead queues process-wide.
///
/// 128 MiB bridges a 60 s origin send timeout for one download at
/// about 17 Mbit/s (more for a shorter prompt), while capping the proxy's
/// extra memory at a small fraction of a typical host. Responses past the
/// budget fall back to backpressure, no worse than without read-ahead.
pub const READ_AHEAD_BUDGET_BYTES: usize = 128 * 1024 * 1024;

/// The largest item one upstream read is expected to return.
///
/// It is above the 417,792-byte read buffer limit of an HTTP/1 body chunk,
/// far above an HTTP/2 DATA frame or an HTTP/3 chunk. Reserved before every
/// read-ahead read, so it also bounds how many reads may be in flight at
/// once.
pub const READ_AHEAD_MAX_ITEM_BYTES: usize = 512 * 1024;

/// Process-wide byte budget for read-ahead queues.
///
/// Read-ahead reads reserve `max_item` bytes before they read, against both
/// the total limit and the reading owner's share (half the limit), so
/// neither can be exceeded however many producers read at once. A read that
/// returns more than `max_item` is charged in full regardless, as the bytes
/// are already in memory; it then stops further reservations until
/// drained. Reads the consumer is waiting for are charged the same way but
/// never wait for room.
#[derive(Debug)]
pub struct ByteBudget {
    limit: usize,
    max_item: usize,
    state: Mutex<BudgetState>,
    /// Wakes producers waiting for returned budget room.
    freed: Notify,
}

#[derive(Debug)]
struct BudgetState {
    used: usize,
    owners: HashMap<Arc<Path>, usize>,
}

impl ByteBudget {
    /// A budget of `limit` bytes with nothing charged, for reads of at most
    /// `max_item` bytes.
    #[must_use]
    pub fn new(limit: usize, max_item: usize) -> Self {
        Self {
            limit,
            max_item,
            state: Mutex::new(BudgetState {
                used: 0,
                owners: HashMap::new(),
            }),
            freed: Notify::new(),
        }
    }

    /// Bytes currently reserved or held in queues.
    #[must_use]
    pub fn used(&self) -> usize {
        self.lock().used
    }

    /// Bytes currently reserved or held in queues for `owner`.
    #[must_use]
    pub fn used_by(&self, owner: &Path) -> usize {
        self.lock().owners.get(owner).copied().unwrap_or(0)
    }

    fn lock(&self) -> MutexGuard<'_, BudgetState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserve `max_item` bytes for `owner` unless the total limit or the
    /// owner's share would be exceeded.
    fn try_reserve(&self, owner: &Arc<Path>) -> bool {
        let mut state = self.lock();
        let owner_used = state.owners.get(owner).copied().unwrap_or(0);
        if state.used.saturating_add(self.max_item) > self.limit
            || owner_used.saturating_add(self.max_item) > self.limit / 2
        {
            return false;
        }
        state.charge(Some(owner), self.max_item);
        true
    }

    fn charge(&self, owner: Option<&Arc<Path>>, bytes: usize) {
        if bytes > 0 {
            self.lock().charge(owner, bytes);
        }
    }

    fn release(&self, owner: Option<&Arc<Path>>, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut state = self.lock();
        state.used = state.used.saturating_sub(bytes);
        if let Some(owner) = owner
            && let Some(owner_used) = state.owners.get_mut(owner)
        {
            *owner_used = owner_used.saturating_sub(bytes);
            if *owner_used == 0 {
                state.owners.remove(owner);
            }
        }
        drop(state);
        self.freed.notify_waiters();
    }
}

impl BudgetState {
    fn charge(&mut self, owner: Option<&Arc<Path>>, bytes: usize) {
        self.used += bytes;
        if let Some(owner) = owner {
            if let Some(owner_used) = self.owners.get_mut(owner) {
                *owner_used += bytes;
            } else {
                self.owners.insert(Arc::clone(owner), bytes);
            }
        }
    }
}

static PROCESS_BUDGET: LazyLock<Arc<ByteBudget>> = LazyLock::new(|| {
    Arc::new(ByteBudget::new(
        READ_AHEAD_BUDGET_BYTES,
        READ_AHEAD_MAX_ITEM_BYTES,
    ))
});

/// The budget shared by every response in this process.
#[must_use]
pub fn process_budget() -> Arc<ByteBudget> {
    Arc::clone(&PROCESS_BUDGET)
}

#[derive(PartialEq, Eq)]
enum Demand {
    Closed,
    Waiting,
    Idle,
}

struct Queued<T> {
    item: T,
    bytes: usize,
}

/// Where the consumer stands with the next item.
enum Consumer {
    /// Not asking for an item.
    Busy,
    /// Waiting for an item, to be woken through the waker.
    Parked(Waker),
    /// Woken and not yet back for what woke it.
    Woken,
}

impl Consumer {
    /// Mark a parked consumer woken, handing out its waker to be woken
    /// outside the queue lock.
    fn unpark(&mut self) -> Option<Waker> {
        match std::mem::replace(self, Self::Woken) {
            Self::Parked(waker) => Some(waker),
            other => {
                *self = other;
                None
            }
        }
    }
}

struct State<T> {
    items: VecDeque<Queued<T>>,
    /// Bytes this queue has charged to the budget: queued items plus the
    /// reservation of a read in flight.
    held: usize,
    /// The part of `held` reserved for a read that has not settled yet.
    reserved: usize,
    finished: bool,
    closed: bool,
    consumer: Consumer,
}

/// An ordered queue between one producer and one consumer, filled ahead of
/// demand only while the owner's cgroup is frozen.
pub struct ReadAhead<T> {
    owner_cgroup: Option<Arc<Path>>,
    budget: Arc<ByteBudget>,
    state: Mutex<State<T>>,
    producer: Notify,
}

impl<T: Send> ReadAhead<T> {
    /// An empty queue charging `budget`. Without an owner cgroup the producer
    /// only ever reads on demand.
    #[must_use]
    pub fn new(owner_cgroup: Option<Arc<Path>>, budget: Arc<ByteBudget>) -> Self {
        Self {
            owner_cgroup,
            budget,
            state: Mutex::new(State {
                items: VecDeque::new(),
                held: 0,
                reserved: 0,
                finished: false,
                closed: false,
                consumer: Consumer::Busy,
            }),
            producer: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Producer side: wait until one more item may be read. That is the case
    /// while the consumer waits with nothing queued, or while the owner is
    /// frozen and the budget has room for a maximal item, which this call
    /// reserves. Every `true` must be followed by exactly one [`Self::push`]
    /// or [`Self::finish`]. Returns `false` once the consumer is gone.
    ///
    /// The waits are for the consumer (`producer`), the owner's freezer state
    /// and returned budget. Each is watched from before the state it
    /// explains is read, so none can change unseen.
    pub async fn permit(&self) -> bool {
        let mut freeze = FreezeWatch::new();

        loop {
            match self.demand() {
                Demand::Closed => return false,
                Demand::Waiting => return true,
                Demand::Idle => {}
            }

            // Register before checking freeze/budget so no release can slip
            // past unseen between the failed reservation and awaiting.
            let freed = self.budget.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();

            let frozen = self
                .owner_cgroup
                .as_deref()
                .is_some_and(|owner| freeze.frozen(owner));
            if frozen && self.reserve() {
                return true;
            }

            tokio::select! {
                () = self.producer.notified() => {}
                () = freeze.changed() => {}
                () = freed => {}
            }
        }
    }

    /// Reserve budget for the next read-ahead read.
    fn reserve(&self) -> bool {
        let Some(owner) = self.owner_cgroup.as_ref() else {
            return false;
        };
        let mut state = self.lock();
        if state.closed || !self.budget.try_reserve(owner) {
            return false;
        }
        state.reserved = self.budget.max_item;
        state.held += state.reserved;
        true
    }

    /// The consumer's state, read under the lock so no guard outlives it.
    fn demand(&self) -> Demand {
        let state = self.lock();
        if state.closed {
            Demand::Closed
        } else if !matches!(state.consumer, Consumer::Busy) && state.items.is_empty() {
            Demand::Waiting
        } else {
            Demand::Idle
        }
    }

    /// Return the reservation of a read that ended without an item.
    fn release_reservation(&self, state: &mut State<T>) {
        let reserved = std::mem::take(&mut state.reserved);
        state.held -= reserved;
        self.budget.release(self.owner_cgroup.as_ref(), reserved);
    }

    /// Producer side: queue one item of `bytes` bytes, charged to the budget
    /// until the consumer takes it. The read's reservation settles to
    /// `bytes`.
    pub fn push(&self, item: T, bytes: usize) {
        let mut state = self.lock();
        if state.closed {
            return;
        }
        let owner = self.owner_cgroup.as_ref();
        let reserved = std::mem::take(&mut state.reserved);
        if bytes > reserved {
            self.budget.charge(owner, bytes - reserved);
        } else {
            self.budget.release(owner, reserved - bytes);
        }
        state.held = state.held - reserved + bytes;
        state.items.push_back(Queued { item, bytes });
        let waker = state.consumer.unpark();
        drop(state);

        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Producer side: no further items will be pushed.
    pub fn finish(&self) {
        let mut state = self.lock();
        self.release_reservation(&mut state);
        state.finished = true;
        let waker = state.consumer.unpark();
        drop(state);

        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Consumer side: the next item in read order, `None` once the producer
    /// finished and the queue drained. Registers the caller as waiting, which
    /// lets the producer read one item.
    pub fn poll_next(&self, context: &mut Context<'_>) -> Poll<Option<T>> {
        let mut state = self.lock();

        if let Some(queued) = state.items.pop_front() {
            state.held -= queued.bytes;
            state.consumer = Consumer::Busy;
            drop(state);
            self.budget
                .release(self.owner_cgroup.as_ref(), queued.bytes);
            return Poll::Ready(Some(queued.item));
        }

        if state.finished {
            return Poll::Ready(None);
        }

        state.consumer = Consumer::Parked(context.waker().clone());
        drop(state);
        self.producer.notify_one();
        Poll::Pending
    }

    /// Consumer side: drop everything queued, return its budget and stop the
    /// producer.
    pub fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.items.clear();
        state.reserved = 0;
        let held = std::mem::take(&mut state.held);
        self.budget.release(self.owner_cgroup.as_ref(), held);
        drop(state);

        self.producer.notify_one();
    }
}

impl<T> Drop for ReadAhead<T> {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        let held = std::mem::take(&mut state.held);
        self.budget.release(self.owner_cgroup.as_ref(), held);
    }
}

type BodyItem = Result<Frame<Bytes>, BoxError>;

/// A response body whose upstream frames are read ahead while the owner's
/// cgroup is frozen. Frames, trailers, errors and the end of the stream reach
/// the reader in the order the upstream produced them.
pub struct ReadAheadBody {
    queue: Arc<ReadAhead<BodyItem>>,
    /// Reads the upstream body; aborted when the body drops, even mid-read.
    pump: tokio::task::JoinHandle<()>,
    lower: u64,
    upper: Option<u64>,
    delivered: u64,
    done: bool,
}

impl ReadAheadBody {
    /// Take over `inner`, reading it on a task that obeys the read-ahead
    /// rules for `owner_cgroup`.
    pub fn new(inner: Body, owner_cgroup: Arc<Path>, budget: Arc<ByteBudget>) -> Self {
        let hint = inner.size_hint();
        let queue = Arc::new(ReadAhead::new(Some(owner_cgroup), budget));
        let pump = tokio::spawn(pump_body(inner, Arc::clone(&queue)));

        Self {
            queue,
            pump,
            lower: hint.lower(),
            upper: hint.upper(),
            delivered: 0,
            done: false,
        }
    }
}

async fn pump_body(mut inner: Body, queue: Arc<ReadAhead<BodyItem>>) {
    while queue.permit().await {
        match inner.frame().await {
            Some(Ok(frame)) => {
                let bytes = frame.data_ref().map_or(0, Bytes::len);
                queue.push(Ok(frame), bytes);
            }
            Some(Err(error)) => {
                queue.push(Err(error), 0);
                break;
            }
            None => break,
        }
    }

    queue.finish();
}

impl StreamingBody for ReadAheadBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }

        match self.queue.poll_next(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                self.delivered += frame.data_ref().map_or(0, |data| data.len() as u64);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                self.done = true;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_lower(self.lower.saturating_sub(self.delivered));
        if let Some(upper) = self.upper {
            hint.set_upper(upper.saturating_sub(self.delivered));
        }
        hint
    }
}

impl Drop for ReadAheadBody {
    fn drop(&mut self) {
        self.queue.close();
        self.pump.abort();
    }
}

/// Wrap `body` for read-ahead while `owner_cgroup` is frozen. A body that is
/// already at its end, or a flow without an owner cgroup, is returned as is.
/// Must run inside a tokio runtime when it wraps.
pub fn read_ahead_body(body: Body, owner_cgroup: Option<&Arc<Path>>) -> Body {
    match owner_cgroup {
        Some(cgroup) if !body.is_end_stream() => Body::new(ReadAheadBody::new(
            body,
            Arc::clone(cgroup),
            process_budget(),
        )),
        _ => body,
    }
}
