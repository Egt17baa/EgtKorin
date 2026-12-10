// SPDX-License-Identifier: Apache-2.0
//! The filter thread: `poll(2)` over the tun, a wake-up `eventfd` and the upstream sockets.
//!
//! # Panic containment
//!
//! Each unit of work (one tun packet, one batch of replies from one resolver, one timeout sweep,
//! one configuration swap) runs inside [`guard`], a `catch_unwind` that drops the panic and lets
//! the loop continue. The closures are wrapped in `AssertUnwindSafe` because they borrow
//! `&mut Forwarder` and `&mut` handler state. That is sound for these reasons:
//! - `Forwarder` keeps its invariants under unwinding (see `upstream.rs`): an interrupted update
//!   leaves at worst a stale `order` pair or an in-flight counter off by one, never an entry
//!   that can neither be answered nor expire.
//! - The handler's state (`DnsEngine`, `FilterConfig`) is only replaced wholesale (`mem::replace`),
//!   never left half-written; the engine is read-only while deciding.
//! - The event queue, the update mailbox and the `retired` list are `Mutex`es: a panic while one
//!   is held poisons it, and every lock site recovers the guard with `PoisonError::into_inner`,
//!   which is fine because each critical section is a single `push`/`replace`/`take`/`drain` that
//!   leaves the data consistent. Nothing is dropped while one of them is held.
//! - A replaced engine and configuration are never dropped on this thread: `apply` returns them
//!   and they are pushed to `Shared::retired`, from where [`FilterHandle::update`] and
//!   [`FilterHandle::take_retired`] hand them to the caller, who frees them outside any lock (the
//!   JNI registry's included). A panic in `apply` pushes nothing: the update being applied is
//!   lost in the unwind (dropped on this thread, which then ends with `Failed`), and what
//!   `retired` already held stays there until it is taken or the handle is dropped. The engine in
//!   use when the loop ends is dropped by the ending thread; no packet waits behind it then.
//! - The outbox `out` holds complete packets only; it is flushed after every unit.
//!
//! After a timeout sweep or a socket read panicked, the loop runs a recovery step (drop the
//! oldest pending query, or fail that socket) so the same unit cannot panic again on every turn
//! with a zero poll timeout; if the recovery panics too, the loop ends with `Failed`. A panicking
//! packet needs no recovery: it has been read and cannot come back.
//!
//! Anything outside these units (poll, reading the tun, the eventfd) that panics unwinds out of
//! the thread body, is caught in [`thread_main`] and turns the status into
//! [`FilterStatus::Failed`]. The thread ends and drops the tun descriptor (closing it); the
//! process keeps running.

use std::io;
use std::os::fd::OwnedFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll};
use rustix::io::Errno;

use super::config::validate_upstream;
use super::events::{EventQueue, now_unix_ms};
use super::upstream::Forwarder;
use super::{Action, BlockEvent, FilterConfig, FilterStatus, Tuning, TunnelError, classify};
use crate::dns::DnsEngine;

/// Largest packet read from the tun (the IPv4/IPv6 length fields cannot describe more).
const MAX_PACKET: usize = 65_536;
/// Packets read from the tun per wake-up before the resolver sockets get their turn.
const TUN_BATCH: usize = 64;
/// Upper bound of one `poll` wait without pending queries. Waking up once in a while costs
/// nothing measurable and bounds the damage of a lost wake-up.
const IDLE_WAIT: Duration = Duration::from_mins(1);

const RUNNING: u8 = 0;
const STOPPED: u8 = 1;
const FAILED: u8 = 2;

type Update = (DnsEngine, FilterConfig);

/// Engines and configurations replaced in the filter, handed back by [`FilterHandle::update`]
/// and [`FilterHandle::take_retired`] so the caller frees them, off the filter thread and outside
/// any lock it holds (an engine can be up to 128 MiB of lists).
#[must_use = "drop it outside any lock: this frees the replaced engines"]
#[derive(Debug, Default)]
pub struct Retired(Vec<Update>);

impl Retired {
    /// Number of replaced engines held.
    #[doc(hidden)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// State shared between the filter thread and its [`FilterHandle`].
pub(crate) struct Shared {
    status: AtomicU8,
    stop: AtomicBool,
    /// Set (Release) after `update` holds a new value; the loop swaps it back (Acquire) after
    /// each wake-up and after each packet read from the tun, before deciding that packet.
    update_ready: AtomicBool,
    update: Mutex<Option<Update>>,
    /// Engines and configurations the loop replaced (or ignored), waiting for the caller to
    /// take them: the loop never drops one itself.
    retired: Mutex<Vec<Update>>,
    pub(crate) events: Mutex<EventQueue>,
    /// `eventfd` the loop polls; written to wake it for a stop or an update.
    wake: OwnedFd,
    /// Upstream resolvers on any port are accepted (test tuning only).
    any_port: bool,
}

impl Shared {
    fn wake(&self) {
        // A full counter (EAGAIN) still leaves the eventfd readable: the wake-up is not lost.
        let _ = rustix::io::write(&self.wake, &1u64.to_ne_bytes());
    }

    fn take_retired(&self) -> Vec<Update> {
        std::mem::take(&mut *self.retired.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn push_event(&self, e: BlockEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(e);
    }
}

/// What a loop does with packets and configuration updates; the rest of the loop is shared by
/// the filter and the pass-through fallback.
pub(crate) trait Handler: Send + 'static {
    fn on_packet(&mut self, packet: &[u8], fwd: &mut Forwarder, out: &mut Vec<Vec<u8>>);
    /// Applies `update` and returns what it replaced (or `update` itself if it is ignored), for
    /// the caller to free. Replies due to the change (queries failed by a resolver change) are
    /// pushed to `out`.
    fn apply(
        &mut self,
        update: Update,
        fwd: &mut Forwarder,
        out: &mut Vec<Vec<u8>>,
    ) -> Option<Update>;
    /// Called in the read loop just before each read from the tun. Empty in every real handler;
    /// the unit tests use it to stop the loop exactly there.
    fn before_read(&mut self) {}
}

/// Handle to a running filter (or pass-through) thread. Dropping it stops the thread, like
/// [`FilterHandle::stop`].
pub struct FilterHandle {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for FilterHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilterHandle")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl FilterHandle {
    /// Swaps in a new engine and configuration without interrupting the tunnel. Every packet
    /// written to the tun after this returns is decided with them: the loop checks for an update
    /// after each packet it reads and before it decides it. Queries already at the resolver are
    /// answered normally (on their old socket, even if their resolver is no longer listed).
    /// `cfg.block_mode` is not used here: the engine carries its own (see
    /// [`load_engine`](super::load_engine)). On a pass-through handle a valid update is accepted
    /// and ignored.
    ///
    /// An update the loop picks up and then fails to apply (a panic) ends the loop with
    /// [`FilterStatus::Failed`], so it is never lost silently.
    ///
    /// Returns, for the caller to drop outside any lock, the engines replaced so far: those the
    /// loop has swapped out since the last [`FilterHandle::take_retired`] and an earlier update
    /// the loop had not picked up yet, which this one supersedes. This call publishes the update
    /// and wakes the loop before it reads what the loop swapped out, so the engine this update
    /// replaces may already be among them: the loop can apply the update in between. If it does
    /// not, that engine comes back from a later `take_retired` or `update`. Either way each
    /// replaced engine comes back exactly once, while the loop runs and the handle lives: an
    /// update whose apply panics is dropped on the filter thread, and what `retired` holds when
    /// the handle is dropped never comes back (see the module doc).
    ///
    /// # Errors
    /// [`TunnelError::InvalidConfig`] if `cfg` fails [`FilterConfig::validate`]; nothing is
    /// published and the filter keeps its current engine and configuration.
    /// [`TunnelError::NotRunning`] if the loop has ended (stopped or failed): nothing would
    /// apply the update. In both cases `engine` is dropped inside this call.
    pub fn update(&self, engine: DnsEngine, cfg: FilterConfig) -> Result<Retired, TunnelError> {
        validate_upstream(&cfg.upstream, self.shared.any_port)?;
        if self.shared.status.load(Ordering::Acquire) != RUNNING {
            return Err(TunnelError::NotRunning);
        }
        let superseded = self
            .shared
            .update
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace((engine, cfg));
        self.shared.update_ready.store(true, Ordering::Release);
        self.shared.wake();
        let mut retired = self.shared.take_retired();
        retired.extend(superseded);
        Ok(Retired(retired))
    }

    /// Takes the engines and configurations the loop has replaced (or, on a pass-through
    /// handle, ignored) since the last call, for the caller to drop outside any lock.
    pub fn take_retired(&self) -> Retired {
        Retired(self.shared.take_retired())
    }

    /// Takes up to `max` block events, oldest first, and the number of events dropped because
    /// the queue was full since the previous call.
    pub fn drain_events(&self, max: usize) -> (Vec<BlockEvent>, u64) {
        self.shared
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(max)
    }

    #[must_use]
    pub fn status(&self) -> FilterStatus {
        match self.shared.status.load(Ordering::Acquire) {
            RUNNING => FilterStatus::Running,
            STOPPED => FilterStatus::Stopped,
            _ => FilterStatus::Failed,
        }
    }

    /// Wakes the loop, waits for the thread to end and so closes the tun descriptor.
    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for FilterHandle {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake();
        if let Some(t) = self.thread.take() {
            // The thread body catches every panic itself; a join error cannot carry anything
            // actionable, and `stop` must not panic.
            let _ = t.join();
        }
    }
}

/// Starts the filter thread on `tun` (its ownership passes to the thread, which closes it when
/// it ends). Fails on an invalid configuration (see [`FilterConfig::validate`]) or when the
/// descriptor, the wake-up `eventfd`, the random key or the thread cannot be set up.
pub fn spawn_filter(
    tun: OwnedFd,
    engine: DnsEngine,
    cfg: FilterConfig,
) -> Result<FilterHandle, TunnelError> {
    spawn_filter_with(tun, engine, cfg, Tuning::default())
}

/// [`spawn_filter`] with test limits (`test-tuning` feature only).
#[cfg(feature = "test-tuning")]
pub fn spawn_filter_tuned(
    tun: OwnedFd,
    engine: DnsEngine,
    cfg: FilterConfig,
    tuning: Tuning,
) -> Result<FilterHandle, TunnelError> {
    spawn_filter_with(tun, engine, cfg, tuning)
}

fn spawn_filter_with(
    tun: OwnedFd,
    engine: DnsEngine,
    cfg: FilterConfig,
    tuning: Tuning,
) -> Result<FilterHandle, TunnelError> {
    validate_upstream(&cfg.upstream, tuning.any_upstream_port)?;
    let upstream = cfg.upstream.clone();
    spawn(tun, &upstream, tuning, |shared| FilterLoop {
        engine,
        cfg,
        shared,
    })
}

/// Sets up the descriptors and starts a loop thread running the handler built by `make`.
pub(crate) fn spawn<H: Handler>(
    tun: OwnedFd,
    upstream: &[std::net::SocketAddr],
    tuning: Tuning,
    make: impl FnOnce(Arc<Shared>) -> H,
) -> Result<FilterHandle, TunnelError> {
    rustix::io::ioctl_fionbio(&tun, true).map_err(io::Error::from)?;
    let wake =
        eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).map_err(io::Error::from)?;
    let fwd = Forwarder::new(upstream, &tuning)?;
    let shared = Arc::new(Shared {
        status: AtomicU8::new(RUNNING),
        stop: AtomicBool::new(false),
        update_ready: AtomicBool::new(false),
        update: Mutex::new(None),
        retired: Mutex::new(Vec::new()),
        events: Mutex::new(EventQueue::new(tuning.event_capacity)),
        wake,
        any_port: tuning.any_upstream_port,
    });
    let handler = make(Arc::clone(&shared));
    let thread_shared = Arc::clone(&shared);
    let thread = std::thread::Builder::new()
        .name("korin-filter".into())
        .spawn(move || thread_main(tun, thread_shared, handler, fwd))?;
    Ok(FilterHandle {
        shared,
        thread: Some(thread),
    })
}

/// Drops a panic payload; a payload whose destructor panics is leaked rather than unwound.
fn drop_payload(payload: Box<dyn std::any::Any + Send>) {
    if let Err(second) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
        std::mem::forget(second);
    }
}

/// Runs one unit of work; a panic inside it is dropped and reported as `false`. See the module
/// docs for why `AssertUnwindSafe` is sound here.
fn guard(f: impl FnOnce()) -> bool {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => true,
        Err(payload) => {
            drop_payload(payload);
            false
        }
    }
}

/// After a unit panicked, runs `recover` so the same unit cannot fail again on the next turn
/// (which, for a timeout sweep or a readable socket, would make `poll` return at once forever).
/// If recovery panics too the loop gives up: the thread ends with `Failed`.
fn recover(recover: impl FnOnce()) -> io::Result<()> {
    if guard(recover) {
        Ok(())
    } else {
        Err(io::Error::other("recovery after a caught panic failed"))
    }
}

fn thread_main<H: Handler>(tun: OwnedFd, shared: Arc<Shared>, handler: H, fwd: Forwarder) {
    let result = catch_unwind(AssertUnwindSafe(|| run(tun, &shared, handler, fwd)));
    let status = match result {
        Ok(Ok(())) => STOPPED,
        Ok(Err(_)) => FAILED,
        Err(payload) => {
            drop_payload(payload);
            FAILED
        }
    };
    shared.status.store(status, Ordering::Release);
}

/// Writes every reply in `out` to the tun. A reply the tun does not take (queue full, or any
/// other write error) is dropped like a lost datagram; read errors are what end the loop.
fn flush(tun: &OwnedFd, out: &mut Vec<Vec<u8>>) {
    for packet in out.drain(..) {
        if let Err(Errno::INTR) = rustix::io::write(tun, &packet) {
            let _ = rustix::io::write(tun, &packet);
        }
    }
}

/// Applies a published update and hands what it replaced to `Shared::retired` (never dropped
/// here). A panic while applying may leave the engine and the forwarder half-changed, so it ends
/// the loop (`Failed`) instead of running on with a mix of old and new.
fn apply_update<H: Handler>(
    shared: &Shared,
    handler: &mut H,
    fwd: &mut Forwarder,
    out: &mut Vec<Vec<u8>>,
) -> io::Result<()> {
    if !shared.update_ready.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    let update = shared
        .update
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let Some(update) = update else {
        return Ok(());
    };
    let mut replaced = None;
    if !guard(|| replaced = handler.apply(update, fwd, out)) {
        return Err(io::Error::other("applying a filter update panicked"));
    }
    if let Some(r) = replaced {
        shared
            .retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(r);
    }
    Ok(())
}

fn run<H: Handler>(
    tun: OwnedFd,
    shared: &Shared,
    mut handler: H,
    mut fwd: Forwarder,
) -> io::Result<()> {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut ready: Vec<(usize, PollFlags)> = Vec::new();
    // Slot index of each polled upstream socket, reused across turns.
    let mut slots: Vec<usize> = Vec::new();
    let hard = PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL;
    loop {
        if shared.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        if !guard(|| fwd.expire(Instant::now(), &mut out)) {
            // Drop the entry the sweep stopped at, so the next deadline moves forward.
            recover(|| fwd.evict_oldest(&mut out))?;
        }
        flush(&tun, &mut out);

        let wait = fwd
            .next_deadline()
            .map_or(IDLE_WAIT, |d| d.saturating_duration_since(Instant::now()));
        // Round up to whole milliseconds so the wake-up is not a hair before the deadline.
        let wait = Duration::from_millis(
            u64::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(u64::MAX),
        )
        .min(IDLE_WAIT);
        let timeout = Timespec::try_from(wait).ok();

        let (wake_ev, tun_ev) = {
            // Built per turn: `PollFd` borrows the forwarder's sockets, which the rest of the
            // turn mutates, so this vector cannot outlive the block in safe Rust.
            let mut fds = Vec::with_capacity(2 + 4);
            fds.push(PollFd::new(&shared.wake, PollFlags::IN));
            fds.push(PollFd::new(&tun, PollFlags::IN));
            slots.clear();
            for (slot, fd) in fwd.sockets() {
                slots.push(slot);
                fds.push(PollFd::from_borrowed_fd(fd, PollFlags::IN));
            }
            match poll(&mut fds, timeout.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            ready.clear();
            ready.extend(
                slots
                    .iter()
                    .zip(fds.iter().skip(2))
                    .map(|(&slot, fd)| (slot, fd.revents())),
            );
            (
                fds.first().map_or(PollFlags::empty(), PollFd::revents),
                fds.get(1).map_or(PollFlags::empty(), PollFd::revents),
            )
        };

        if !wake_ev.is_empty() {
            if wake_ev.intersects(hard) {
                return Err(io::Error::other("wake-up descriptor failed"));
            }
            let mut counter = [0u8; 8];
            match rustix::io::read(&shared.wake, &mut counter) {
                Ok(_) | Err(Errno::AGAIN | Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if shared.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        apply_update(shared, &mut handler, &mut fwd, &mut out)?;
        flush(&tun, &mut out);

        // Drained: nothing left to read, so an error or hang-up flag is final (with data still
        // queued it is read first; with `IN` but nothing readable it would otherwise spin).
        let mut drained = !tun_ev.contains(PollFlags::IN);
        if !drained {
            for _ in 0..TUN_BATCH {
                handler.before_read();
                match rustix::io::read(&tun, &mut buf) {
                    // Zero bytes: an empty datagram, or end of file on a stream-like descriptor. Either
                    // way stop reading this turn; a hang-up flag then ends the loop below.
                    Ok(0) => {
                        drained = true;
                        break;
                    }
                    Ok(n) => {
                        // After the read, so a packet written after `update` returns is decided
                        // with that update: `update` sets `update_ready` (Release) before it
                        // returns, the packet is written after that, and this read saw the
                        // packet, so the swap here (Acquire) sees the flag. Checked before the
                        // read instead, an update could land between the check and the read.
                        // Replies due to the update go out before this packet's.
                        apply_update(shared, &mut handler, &mut fwd, &mut out)?;
                        let packet = buf.get(..n).unwrap_or_default();
                        // A panic drops this packet only: it has been read, so it cannot repeat.
                        let _ = guard(|| handler.on_packet(packet, &mut fwd, &mut out));
                        flush(&tun, &mut out);
                    }
                    Err(Errno::AGAIN) => {
                        drained = true;
                        break;
                    }
                    Err(Errno::INTR) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if drained && tun_ev.intersects(hard) {
            return Err(io::Error::other("tun descriptor closed or failed"));
        }

        for &(slot, ev) in &ready {
            if !ev.is_empty() {
                if !guard(|| fwd.on_readable(slot, &mut out)) {
                    // The socket may still be readable: drop it (recreated on next use).
                    recover(|| fwd.fail_slot(slot, &mut out))?;
                }
                flush(&tun, &mut out);
            }
        }
    }
}

/// The filter: decides with the engine unless paused.
struct FilterLoop {
    engine: DnsEngine,
    cfg: FilterConfig,
    shared: Arc<Shared>,
}

impl Handler for FilterLoop {
    fn on_packet(&mut self, packet: &[u8], fwd: &mut Forwarder, out: &mut Vec<Vec<u8>>) {
        let engine = (!self.cfg.paused).then_some(&self.engine);
        match classify(engine, &self.cfg.categories, packet) {
            Action::Reply { packet, blocked } => {
                if let Some(b) = blocked {
                    self.shared.push_event(BlockEvent {
                        unix_ms: now_unix_ms(),
                        domain: b.domain,
                        category: b.category,
                        src: b.src,
                        dst: b.dst,
                    });
                }
                out.push(packet);
            }
            Action::Forward(q) => fwd.forward(&q, Instant::now(), out),
            Action::Drop => {}
        }
    }

    /// `cfg` was validated by [`FilterHandle::update`] before it was published. The replaced
    /// engine and configuration are returned, not dropped here.
    fn apply(
        &mut self,
        (engine, cfg): Update,
        fwd: &mut Forwarder,
        out: &mut Vec<Vec<u8>>,
    ) -> Option<Update> {
        if cfg.upstream != self.cfg.upstream {
            fwd.set_upstreams(&cfg.upstream, Instant::now(), out);
        }
        let engine = std::mem::replace(&mut self.engine, engine);
        let cfg = std::mem::replace(&mut self.cfg, cfg);
        Some((engine, cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_contains_a_panic() {
        let mut after = false;
        assert!(!guard(|| panic!("hostile packet")));
        assert!(guard(|| after = true));
        assert!(after, "work after a caught panic still runs");
        assert!(recover(|| ()).is_ok());
        assert!(
            recover(|| panic!("recovery")).is_err(),
            "a failed recovery ends the loop"
        );
    }

    struct PanicOnApply;
    impl Handler for PanicOnApply {
        fn on_packet(&mut self, _: &[u8], _: &mut Forwarder, _: &mut Vec<Vec<u8>>) {}
        fn apply(&mut self, _: Update, _: &mut Forwarder, _: &mut Vec<Vec<u8>>) -> Option<Update> {
            panic!("apply");
        }
    }

    fn cfg() -> FilterConfig {
        FilterConfig {
            upstream: vec!["192.0.2.53:53".parse().unwrap()],
            block_mode: crate::dns::BlockMode::NullIp,
            categories: super::super::config::EnabledCategories {
                ads: true,
                trackers: true,
                phishing: true,
                malware: true,
            },
            paused: false,
        }
    }

    #[test]
    fn a_panic_in_apply_fails_the_loop_and_later_updates_are_errors() {
        let (tun, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let h = spawn(
            OwnedFd::from(tun),
            &cfg().upstream,
            Tuning::default(),
            |_| PanicOnApply,
        )
        .unwrap();
        let engine = || DnsEngine::new(crate::dns::BlockMode::NullIp);
        assert!(h.update(engine(), cfg()).is_ok());
        let start = Instant::now();
        while h.status() == FilterStatus::Running && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(h.status(), FilterStatus::Failed);
        assert!(matches!(
            h.update(engine(), cfg()),
            Err(TunnelError::NotRunning)
        ));
    }

    #[test]
    fn update_after_stop_is_an_error() {
        let (tun, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let h = spawn(
            OwnedFd::from(tun),
            &cfg().upstream,
            Tuning::default(),
            |_| PanicOnApply,
        )
        .unwrap();
        h.shared.stop.store(true, Ordering::Release);
        h.shared.wake();
        let start = Instant::now();
        while h.status() == FilterStatus::Running && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(
            h.update(DnsEngine::new(crate::dns::BlockMode::NullIp), cfg()),
            Err(TunnelError::NotRunning)
        ));
    }

    #[test]
    fn guard_survives_a_payload_whose_drop_panics() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("payload drop");
            }
        }
        assert!(!guard(|| std::panic::panic_any(Bomb)));
    }

    /// Blocks in `apply` until told to go on; says when it got there.
    struct BlockingApply {
        entered: std::sync::mpsc::Sender<()>,
        go: std::sync::mpsc::Receiver<()>,
    }
    impl Handler for BlockingApply {
        fn on_packet(&mut self, _: &[u8], _: &mut Forwarder, _: &mut Vec<Vec<u8>>) {}
        fn apply(
            &mut self,
            update: Update,
            _: &mut Forwarder,
            _: &mut Vec<Vec<u8>>,
        ) -> Option<Update> {
            let _ = self.entered.send(());
            let _ = self.go.recv();
            Some(update)
        }
    }

    #[test]
    fn a_superseded_update_comes_back_in_retired() {
        let (tun, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (go, go_rx) = std::sync::mpsc::channel();
        let h = spawn(
            OwnedFd::from(tun),
            &cfg().upstream,
            Tuning::default(),
            |_| BlockingApply {
                entered: entered_tx,
                go: go_rx,
            },
        )
        .unwrap();
        // Declared after `h`, so it is dropped first even when an assertion fails: the blocked
        // `apply` then returns and dropping `h` can join the thread.
        let go = go;
        let engine = || DnsEngine::new(crate::dns::BlockMode::NullIp);
        // The first update is picked up and the loop blocks applying it.
        assert!(h.update(engine(), cfg()).unwrap().is_empty());
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        // The second waits in the mailbox; the third supersedes it and hands it back.
        assert!(h.update(engine(), cfg()).unwrap().is_empty());
        let back = h.update(engine(), cfg()).unwrap();
        assert_eq!(
            back.len(),
            1,
            "the superseded update is returned, not dropped"
        );
        drop(back);
        // Let the loop apply the first and the third: each comes back through `retired`.
        go.send(()).unwrap();
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        go.send(()).unwrap();
        let start = Instant::now();
        let mut got = 0;
        while got < 2 && start.elapsed() < Duration::from_secs(5) {
            got += h.take_retired().len();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(got, 2);
        assert_eq!(h.status(), FilterStatus::Running);
    }

    /// Stops once, just before a tun read, until told to go on; reports for each packet whether
    /// the update (a paused configuration) had been applied when the packet was decided.
    struct StopBeforeRead {
        at_read: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
        paused: bool,
        decided: std::sync::mpsc::Sender<bool>,
    }
    impl Handler for StopBeforeRead {
        fn on_packet(&mut self, _: &[u8], _: &mut Forwarder, _: &mut Vec<Vec<u8>>) {
            let _ = self.decided.send(self.paused);
        }
        fn apply(
            &mut self,
            (engine, cfg): Update,
            _: &mut Forwarder,
            _: &mut Vec<Vec<u8>>,
        ) -> Option<Update> {
            self.paused = cfg.paused;
            Some((engine, cfg))
        }
        fn before_read(&mut self) {
            if let Some((at_read, go)) = self.at_read.take() {
                let _ = at_read.send(());
                let _ = go.recv();
            }
        }
    }

    #[test]
    fn an_update_that_returns_before_the_read_decides_the_packet() {
        let (tun, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let (at_read_tx, at_read) = std::sync::mpsc::channel();
        let (go, go_rx) = std::sync::mpsc::channel();
        let (decided_tx, decided) = std::sync::mpsc::channel();
        let h = spawn(
            OwnedFd::from(tun),
            &cfg().upstream,
            Tuning::default(),
            |_| StopBeforeRead {
                at_read: Some((at_read_tx, go_rx)),
                paused: false,
                decided: decided_tx,
            },
        )
        .unwrap();
        // Declared after `h`, so it is dropped first even when an assertion fails: the stopped
        // loop then goes on and dropping `h` can join the thread.
        let go = go;
        // A packet waits in the tun, so the loop enters its read loop and stops before the read,
        // past every update check it makes before reading.
        peer.send(b"query").unwrap();
        at_read.recv_timeout(Duration::from_secs(5)).unwrap();
        // The update is published and `update` returns while the loop is stopped there.
        let paused = FilterConfig {
            paused: true,
            ..cfg()
        };
        drop(
            h.update(DnsEngine::new(crate::dns::BlockMode::NullIp), paused)
                .unwrap(),
        );
        go.send(()).unwrap();
        assert_eq!(
            decided.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "a packet read after `update` returned is decided with the update"
        );
        assert_eq!(h.status(), FilterStatus::Running);
    }
}
