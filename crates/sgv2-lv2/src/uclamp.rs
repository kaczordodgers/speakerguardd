//! Keep the speaker data-loop thread above the lowest CPU clock while active.
//!
//! `aurora-power-defaults.service` sets `kernel.sched_util_clamp_min_rt_default = 0`
//! and `asahi-audio`'s `99-asahi.conf` sets `uclamp.min = 0` and `uclamp.max = 128`
//! for PipeWire's real-time threads. Without a utilization floor, `schedutil`
//! can leave the `sgv2-speakers` thread on a cluster at 300 MHz, where a normal
//! 512-frame period already uses more than half the 10.67 ms quantum and a
//! heavier period overruns into a speaker PCM XRUN (speakerguardd#380).
//!
//! [`Floor`] keeps `sched_getattr` / `sched_setattr` off the real-time audio
//! thread:
//! - `run` bumps an atomic beat counter and compares its thread-local TID
//!   against `handled_tid` (steady state: zero syscalls, locks, or
//!   allocations). On the first call after idle it posts its TID and pokes a
//!   non-blocking `eventfd`.
//! - A non-real-time watcher thread (`sgv2-uclamp`) raises that TID's
//!   `sched_util_min` to [`FLOOR`] (capped by its existing `sched_util_max`,
//!   never lowering a higher `sched_util_min`).
//! - When playback stops, `deactivate` and `cleanup` restore the saved
//!   `sched_util_min` immediately. Because the protect filter-chain sets
//!   `node.pause-on-idle = false`, PipeWire can also stop calling `run` on
//!   unlink (`running -> idle`) without invoking `deactivate`; if no `run`
//!   call arrives for [`IDLE_RELEASE_MS`], the watcher restores the saved
//!   `sched_util_min` and blocks indefinitely until the next stream starts
//!   (zero idle wakeups).
//!
//! On a kernel without `CONFIG_UCLAMP_TASK`, or if `sched_getattr` /
//! `sched_setattr` / `eventfd` / thread spawn is refused, [`Floor`] stops
//! retrying for that activation and leaves speaker protection running as
//! before.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Minimum utilization clamp (out of 1024) requested for the active speaker
/// data-loop thread. Matches `asahi-audio`'s `uclamp.max = 128` ceiling and
/// was measured on K114s to end 300 MHz speaker XRUNs (speakerguardd#380).
pub const FLOOR: u32 = 128;

/// Idle gap without any `run` call before releasing the floor when the host
/// idles the protect stage without calling `deactivate` (`node.pause-on-idle =
/// false`). Above a ~75–90 ms XRUN recovery stall, well below battery idle
/// timescales.
pub const IDLE_RELEASE_MS: i32 = 250;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Default)]
struct SchedAttr {
    size: u32,
    sched_policy: u32,
    sched_flags: u64,
    sched_nice: i32,
    sched_priority: u32,
    sched_runtime: u64,
    sched_deadline: u64,
    sched_period: u64,
    sched_util_min: u32,
    sched_util_max: u32,
}

#[cfg(target_os = "linux")]
const _: () = assert!(core::mem::size_of::<SchedAttr>() == 56);

#[cfg(target_os = "linux")]
const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
#[cfg(target_os = "linux")]
const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
#[cfg(target_os = "linux")]
const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;

trait Ops {
    /// Returns `(sched_util_min, sched_util_max)` for `tid`.
    fn get_uclamp(&self, tid: i32) -> Option<(u32, u32)>;
    /// Sets `sched_util_min` for `tid`, keeping policy and params.
    fn set_uclamp_min(&self, tid: i32, min: u32) -> bool;
}

#[derive(Default)]
struct LinuxOps;

#[cfg(target_os = "linux")]
fn current_tid() -> i32 {
    thread_local! {
        static TID: core::cell::Cell<libc::pid_t> = const { core::cell::Cell::new(0) };
    }
    TID.with(|cell| {
        let tid = cell.get();
        if tid != 0 {
            tid
        } else {
            // SAFETY: gettid takes no arguments and returns the caller's TID.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t };
            cell.set(tid);
            tid
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn current_tid() -> i32 {
    0
}

#[cfg(target_os = "linux")]
impl Ops for LinuxOps {
    fn get_uclamp(&self, tid: i32) -> Option<(u32, u32)> {
        let mut attr = SchedAttr::default();
        let size = core::mem::size_of::<SchedAttr>() as u32;
        // SAFETY: `attr` is valid, writable memory matching `size`.
        let rc = unsafe { libc::syscall(libc::SYS_sched_getattr, tid, &mut attr as *mut SchedAttr, size, 0u32) };
        (rc == 0).then_some((attr.sched_util_min, attr.sched_util_max))
    }

    fn set_uclamp_min(&self, tid: i32, min: u32) -> bool {
        let attr = SchedAttr {
            size: core::mem::size_of::<SchedAttr>() as u32,
            sched_flags: SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS | SCHED_FLAG_UTIL_CLAMP_MIN,
            sched_util_min: min,
            ..Default::default()
        };
        // SAFETY: `attr` is fully initialized and its `size` field matches the struct.
        unsafe { libc::syscall(libc::SYS_sched_setattr, tid, &attr as *const SchedAttr, 0u32) == 0 }
    }
}

#[cfg(not(target_os = "linux"))]
impl Ops for LinuxOps {
    fn get_uclamp(&self, _tid: i32) -> Option<(u32, u32)> {
        None
    }
    fn set_uclamp_min(&self, _tid: i32, _min: u32) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Applied {
    tid: i32,
    saved_min: u32,
    set_to: u32,
}

struct FloorCore<O: Ops> {
    ops: O,
    /// Active floor owned by this instance, restored on `release`.
    applied: Option<Applied>,
}

impl<O: Ops> FloorCore<O> {
    fn new(ops: O) -> Self {
        Self { ops, applied: None }
    }

    fn is_applied(&self) -> bool {
        self.applied.is_some()
    }

    fn acquire(&mut self, tid: i32) {
        if tid <= 0 {
            return;
        }
        if let Some(a) = self.applied {
            if a.tid == tid {
                return;
            }
            self.release();
        }
        let Some((cur_min, cur_max)) = self.ops.get_uclamp(tid) else {
            return;
        };
        let target = FLOOR.min(cur_max);
        if cur_min >= target {
            return;
        }
        if self.ops.set_uclamp_min(tid, target) {
            self.applied = Some(Applied { tid, saved_min: cur_min, set_to: target });
        }
    }

    fn release(&mut self) {
        let Some(applied) = self.applied.take() else {
            return;
        };
        if let Some((cur_min, cur_max)) = self.ops.get_uclamp(applied.tid) {
            if cur_min == applied.set_to {
                let _ = self.ops.set_uclamp_min(applied.tid, applied.saved_min.min(cur_max));
            }
        }
    }
}

struct Shared {
    /// Incremented by `run` on every audio call.
    beat: AtomicU64,
    /// TID requested by `run` (`0` when idle or released).
    want_tid: AtomicI32,
    /// TID already handled for the current activation (whether raised, already
    /// high enough, or refused). `run` compares its cached TID against this.
    handled_tid: AtomicI32,
    /// Tells the watcher to exit on `Drop`.
    stop: AtomicBool,
    /// Serializes `FloorCore` between the watcher and `deactivate`/`Drop`.
    /// Never locked by `run`.
    state: Mutex<FloorCore<LinuxOps>>,
    #[cfg(target_os = "linux")]
    wake_fd: i32,
}

impl Shared {
    fn wake(&self) {
        #[cfg(target_os = "linux")]
        if self.wake_fd >= 0 {
            let one: u64 = 1;
            // SAFETY: non-blocking write of an 8-byte counter to our own eventfd.
            unsafe { libc::write(self.wake_fd, (&one as *const u64).cast(), 8) };
        }
    }
}

#[cfg(target_os = "linux")]
fn drain_eventfd(fd: i32) {
    let mut buf = 0u64;
    // SAFETY: non-blocking read of an 8-byte counter from our own eventfd.
    unsafe { libc::read(fd, (&mut buf as *mut u64).cast(), 8) };
}

#[cfg(target_os = "linux")]
fn watch_loop(shared: Arc<Shared>, idle_ms: i32) {
    let mut last_beat = shared.beat.load(Ordering::Acquire);
    while !shared.stop.load(Ordering::Acquire) {
        // Apply any pending activation requested by `run`. Read `want_tid`
        // under `state` so a concurrent `deactivate` cannot race with it.
        let active = {
            let mut core = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            let want = shared.want_tid.load(Ordering::Acquire);
            if want != 0 && shared.handled_tid.load(Ordering::Acquire) != want {
                core.acquire(want);
                shared.handled_tid.store(want, Ordering::Release);
                last_beat = shared.beat.load(Ordering::Acquire);
            }
            core.is_applied()
        };

        if shared.stop.load(Ordering::Acquire) {
            break;
        }

        // Idle: block indefinitely (zero wakeups). Active: check for silence of
        // `run` calls every `idle_ms` in case PipeWire idles without `deactivate`.
        let timeout = if active { idle_ms } else { -1 };
        let mut pfd = libc::pollfd { fd: shared.wake_fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: valid single-element pollfd slice.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if rc > 0 {
            drain_eventfd(shared.wake_fd);
            continue;
        }
        if rc < 0 {
            continue;
        }

        // Timeout while active: release if `run` has not advanced `beat`.
        let now_beat = shared.beat.load(Ordering::Acquire);
        if now_beat != last_beat {
            last_beat = now_beat;
            continue;
        }
        let mut core = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if !core.is_applied() {
            continue;
        }
        // Dekker barrier with `run`: clear `handled_tid` and `want_tid`, then
        // re-read `beat` so neither side can miss a concurrent activation.
        let prev_handled = shared.handled_tid.swap(0, Ordering::SeqCst);
        let _ = shared.want_tid.compare_exchange(prev_handled, 0, Ordering::SeqCst, Ordering::SeqCst);
        let check_beat = shared.beat.load(Ordering::SeqCst);
        if check_beat == last_beat && shared.want_tid.load(Ordering::SeqCst) == 0 {
            core.release();
        } else {
            // A `run` arrived concurrently; keep the floor unless `run` already
            // posted a `want_tid` (which also wrote `wake_fd`).
            if prev_handled != 0
                && shared.want_tid.compare_exchange(0, prev_handled, Ordering::SeqCst, Ordering::SeqCst).is_ok()
            {
                shared.handled_tid.store(prev_handled, Ordering::SeqCst);
            }
            last_beat = check_beat;
        }
    }
    shared.state.lock().unwrap_or_else(|e| e.into_inner()).release();
}

/// Per-instance utilization floor for the thread that executes `run`.
pub struct Floor {
    shared: Arc<Shared>,
    watcher: Option<JoinHandle<()>>,
    local_beat: u64,
}

impl Default for Floor {
    fn default() -> Self {
        Self::new()
    }
}

impl Floor {
    pub fn new() -> Self {
        Self::with_idle_ms(IDLE_RELEASE_MS)
    }

    fn with_idle_ms(idle_ms: i32) -> Self {
        #[cfg(target_os = "linux")]
        let wake_fd = {
            // SAFETY: eventfd with flags only; failure (-1) degrades to no-op.
            unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) }
        };
        let shared = Arc::new(Shared {
            beat: AtomicU64::new(0),
            want_tid: AtomicI32::new(0),
            handled_tid: AtomicI32::new(0),
            stop: AtomicBool::new(false),
            state: Mutex::new(FloorCore::new(LinuxOps)),
            #[cfg(target_os = "linux")]
            wake_fd,
        });
        #[cfg(target_os = "linux")]
        let watcher = if wake_fd >= 0 {
            let s = Arc::clone(&shared);
            std::thread::Builder::new().name("sgv2-uclamp".into()).spawn(move || watch_loop(s, idle_ms)).ok()
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let watcher = {
            let _ = idle_ms;
            None
        };
        Self { shared, watcher, local_beat: 0 }
    }

    /// Notify the watcher that the current audio thread is actively running.
    /// Steady state is one atomic store, one TLS load, and one atomic load:
    /// no syscalls, no locks, no allocations.
    pub fn ensure_current(&mut self) {
        if self.watcher.is_none() {
            return;
        }
        self.local_beat = self.local_beat.wrapping_add(1);
        self.shared.beat.store(self.local_beat, Ordering::SeqCst);
        let tid = current_tid();
        if tid <= 0 || self.shared.handled_tid.load(Ordering::SeqCst) == tid {
            return;
        }
        if self.shared.want_tid.swap(tid, Ordering::SeqCst) != tid {
            self.shared.wake();
        }
    }

    /// Restore the thread's previous `uclamp_min` immediately and re-arm for
    /// the next stream. Called from non-RT `deactivate`, `activate`, and `Drop`.
    pub fn release(&mut self) {
        let mut core = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        self.shared.handled_tid.store(0, Ordering::SeqCst);
        self.shared.want_tid.store(0, Ordering::SeqCst);
        let was_applied = core.is_applied();
        core.release();
        drop(core);
        if was_applied {
            self.shared.wake();
        }
    }
}

impl Drop for Floor {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake();
        if let Some(handle) = self.watcher.take() {
            let _ = handle.join();
        }
        self.shared.state.lock().unwrap_or_else(|e| e.into_inner()).release();
        #[cfg(target_os = "linux")]
        if self.shared.wake_fd >= 0 {
            // SAFETY: owned eventfd closed once after watcher has joined.
            unsafe { libc::close(self.shared.wake_fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeOps {
        clamps: RefCell<HashMap<i32, (u32, u32)>>,
        get_calls: RefCell<usize>,
        set_calls: RefCell<usize>,
        fail_get: bool,
        fail_set: bool,
    }

    impl FakeOps {
        fn new(clamps: &[(i32, u32, u32)]) -> Self {
            Self {
                clamps: RefCell::new(clamps.iter().map(|&(t, mn, mx)| (t, (mn, mx))).collect()),
                get_calls: RefCell::new(0),
                set_calls: RefCell::new(0),
                fail_get: false,
                fail_set: false,
            }
        }
    }

    impl Ops for FakeOps {
        fn get_uclamp(&self, tid: i32) -> Option<(u32, u32)> {
            *self.get_calls.borrow_mut() += 1;
            if self.fail_get {
                return None;
            }
            self.clamps.borrow().get(&tid).copied()
        }

        fn set_uclamp_min(&self, tid: i32, min: u32) -> bool {
            *self.set_calls.borrow_mut() += 1;
            if self.fail_set {
                return false;
            }
            let mut map = self.clamps.borrow_mut();
            let Some(entry) = map.get_mut(&tid) else {
                return false;
            };
            if min > entry.1 {
                return false;
            }
            entry.0 = min;
            true
        }
    }

    #[test]
    fn raises_once_and_restores_on_release() {
        let mut floor = FloorCore::new(FakeOps::new(&[(42, 0, 128)]));
        floor.acquire(42);
        assert!(floor.is_applied());
        assert_eq!(floor.ops.clamps.borrow()[&42], (128, 128));
        assert_eq!(*floor.ops.get_calls.borrow(), 1);
        assert_eq!(*floor.ops.set_calls.borrow(), 1);

        // Repeat acquire for the same TID is a no-op.
        floor.acquire(42);
        assert_eq!(*floor.ops.get_calls.borrow(), 1);
        assert_eq!(*floor.ops.set_calls.borrow(), 1);

        // Release restores the saved floor.
        floor.release();
        assert!(!floor.is_applied());
        assert_eq!(floor.ops.clamps.borrow()[&42], (0, 128));
        assert_eq!(*floor.ops.set_calls.borrow(), 2);

        // Second release is a no-op.
        floor.release();
        assert_eq!(*floor.ops.set_calls.borrow(), 2);
    }

    #[test]
    fn respects_lower_uclamp_max_and_higher_existing_min() {
        // Lower uclamp.max caps the floor without failing.
        let mut capped = FloorCore::new(FakeOps::new(&[(10, 0, 64)]));
        capped.acquire(10);
        assert_eq!(capped.ops.clamps.borrow()[&10], (64, 64));
        capped.release();
        assert_eq!(capped.ops.clamps.borrow()[&10], (0, 64));

        // Higher pre-existing uclamp.min is never lowered.
        let mut higher = FloorCore::new(FakeOps::new(&[(11, 256, 1024)]));
        higher.acquire(11);
        assert!(!higher.is_applied());
        assert_eq!(higher.ops.clamps.borrow()[&11], (256, 1024));
        assert_eq!(*higher.ops.set_calls.borrow(), 0);
        higher.release();
        assert_eq!(higher.ops.clamps.borrow()[&11], (256, 1024));
        assert_eq!(*higher.ops.set_calls.borrow(), 0);
    }

    #[test]
    fn no_uclamp_kernel_and_refused_calls_do_not_fail() {
        // Kernel without CONFIG_UCLAMP_TASK: sched_getattr reports (0, 0).
        let mut no_uclamp = FloorCore::new(FakeOps::new(&[(20, 0, 0)]));
        no_uclamp.acquire(20);
        assert!(!no_uclamp.is_applied());
        assert_eq!(*no_uclamp.ops.get_calls.borrow(), 1);
        assert_eq!(*no_uclamp.ops.set_calls.borrow(), 0);
        no_uclamp.release();
        assert_eq!(*no_uclamp.ops.set_calls.borrow(), 0);

        // sched_getattr refused (e.g. ENOSYS / EPERM).
        let mut ops = FakeOps::new(&[(21, 0, 128)]);
        ops.fail_get = true;
        let mut refused_get = FloorCore::new(ops);
        refused_get.acquire(21);
        assert!(!refused_get.is_applied());
        assert_eq!(*refused_get.ops.set_calls.borrow(), 0);

        // sched_setattr refused (e.g. EOPNOTSUPP / EPERM).
        let mut ops = FakeOps::new(&[(22, 0, 128)]);
        ops.fail_set = true;
        let mut refused_set = FloorCore::new(ops);
        refused_set.acquire(22);
        assert!(!refused_set.is_applied());
        assert_eq!(*refused_set.ops.set_calls.borrow(), 1);
        refused_set.release();
        assert_eq!(*refused_set.ops.set_calls.borrow(), 1);
    }

    #[test]
    fn thread_migration_restores_old_thread_and_external_override_is_kept() {
        let mut floor = FloorCore::new(FakeOps::new(&[(30, 0, 128), (31, 0, 128)]));
        floor.acquire(30);
        assert_eq!(floor.ops.clamps.borrow()[&30], (128, 128));

        // Host moves `run` to another thread without `deactivate`.
        floor.acquire(31);
        assert_eq!(floor.ops.clamps.borrow()[&30], (0, 128));
        assert_eq!(floor.ops.clamps.borrow()[&31], (128, 128));

        // External override while active is preserved on release.
        floor.ops.clamps.borrow_mut().insert(31, (512, 1024));
        floor.release();
        assert_eq!(floor.ops.clamps.borrow()[&31], (512, 1024));
    }
}
