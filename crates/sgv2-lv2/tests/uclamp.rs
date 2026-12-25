//! Real-kernel C ABI checks for the speaker data-loop utilization floor
//! (speakerguardd#380): raised on the thread running `run`, never on the host
//! main thread, and cleared when the stream stops (`deactivate`, idle pause
//! without `deactivate`, or `cleanup`).

#![cfg(target_os = "linux")]

use core::ffi::c_void;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sgv2_lv2::lv2_descriptor;

mod common;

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

const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;

fn get_uclamp(tid: i32) -> Option<(u32, u32)> {
    let mut attr = SchedAttr::default();
    let size = core::mem::size_of::<SchedAttr>() as u32;
    // SAFETY: valid writable SchedAttr matching size.
    let rc = unsafe { libc::syscall(libc::SYS_sched_getattr, tid, &mut attr as *mut SchedAttr, size, 0u32) };
    (rc == 0).then_some((attr.sched_util_min, attr.sched_util_max))
}

fn set_uclamp(tid: i32, min: u32, max: u32) -> bool {
    let attr = SchedAttr {
        size: core::mem::size_of::<SchedAttr>() as u32,
        sched_flags: SCHED_FLAG_KEEP_POLICY
            | SCHED_FLAG_KEEP_PARAMS
            | SCHED_FLAG_UTIL_CLAMP_MIN
            | SCHED_FLAG_UTIL_CLAMP_MAX,
        sched_util_min: min,
        sched_util_max: max,
        ..Default::default()
    };
    // SAFETY: valid initialized SchedAttr matching size.
    unsafe { libc::syscall(libc::SYS_sched_setattr, tid, &attr as *const SchedAttr, 0u32) == 0 }
}

/// Wait up to `cap` for the non-RT watcher thread (or OS `poll` idle timeout)
/// to update `tid`'s uclamp on the real Linux kernel. Hard-capped so a broken
/// or missing watcher fails promptly instead of hanging.
fn wait_for_uclamp(tid: i32, want: (u32, u32), cap: Duration) -> Option<(u32, u32)> {
    let deadline = Instant::now() + cap;
    loop {
        let got = get_uclamp(tid);
        if got == Some(want) || Instant::now() >= deadline {
            return got;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// PipeWire calls `instantiate`, `activate`, `deactivate`, and `cleanup` on
/// its main thread, and `run` on `sgv2-speakers` (which `99-asahi.conf` sets
/// to `uclamp.min = 0, uclamp.max = 128`). On `PAUSED`, PipeWire's
/// `spa_filter_graph_reset` calls `deactivate` immediately followed by
/// `activate`; on `running -> idle` with `node.pause-on-idle = false`,
/// PipeWire stops calling `run` without calling `deactivate`.
///
/// The protect plugin must raise `sgv2-speakers`'s `uclamp.min` to 128 during
/// `run`, never touch the main thread, restore `uclamp.min` to 0 on
/// `deactivate` (and keep it 0 across the immediate `activate`), restore it
/// automatically when `run` stops without `deactivate`, re-raise it on the
/// next `run`, and also restore it on `cleanup` without `deactivate`.
#[test]
fn protect_stage_raises_and_clears_uclamp_floor_on_audio_thread() {
    let lock = common::lock();
    let _env = common::TestEnv::new(&lock);

    // Check whether this kernel supports uclamp before asserting on live values.
    let main_before = get_uclamp(0).expect("sched_getattr on current thread");
    if main_before.1 == 0 {
        return;
    }

    let d = lv2_descriptor(0);
    assert!(!d.is_null());

    // SAFETY: descriptor 0 is static and handle ownership stays serialized
    // between this main thread and the worker thread via channels.
    let handle = unsafe { ((*d).instantiate)(d, 48_000.0, core::ptr::null(), core::ptr::null()) };
    assert!(!handle.is_null());
    let mut in_l = [0.25f32; 64];
    let mut in_r = [-0.25f32; 64];
    let mut out_l = [0.0f32; 64];
    let mut out_r = [0.0f32; 64];
    unsafe {
        ((*d).connect_port)(handle, 0, in_l.as_mut_ptr().cast());
        ((*d).connect_port)(handle, 1, in_r.as_mut_ptr().cast());
        ((*d).connect_port)(handle, 2, out_l.as_mut_ptr().cast());
        ((*d).connect_port)(handle, 3, out_r.as_mut_ptr().cast());
        ((*d).activate.unwrap())(handle);
    }
    assert_eq!(get_uclamp(0), Some(main_before), "main thread uclamp must stay untouched");

    // Dedicated audio thread mimicking `sgv2-speakers` under `99-asahi.conf`.
    let (cmd_tx, cmd_rx) = mpsc::channel::<Option<usize>>();
    let (ack_tx, ack_rx) = mpsc::channel::<i32>();
    let d_addr = d as usize;
    let h_addr = handle as usize;
    let worker = std::thread::spawn(move || {
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        assert!(set_uclamp(0, 0, 128), "worker could not set initial 0/128 clamp");
        ack_tx.send(tid).unwrap();
        while let Ok(Some(frames)) = cmd_rx.recv() {
            // SAFETY: serialized with main thread via channels; buffers outlive worker.
            unsafe { ((*(d_addr as *const sgv2_lv2::Lv2Descriptor)).run)(h_addr as *mut c_void, frames as u32) };
            ack_tx.send(tid).unwrap();
        }
    });

    let worker_tid = ack_rx.recv().unwrap();
    assert_eq!(get_uclamp(worker_tid), Some((0, 128)));

    // First `run` wakes the watcher, which raises `sgv2-speakers` to 128/128.
    cmd_tx.send(Some(64)).unwrap();
    ack_rx.recv().unwrap();
    assert_eq!(
        wait_for_uclamp(worker_tid, (128, 128), Duration::from_secs(2)),
        Some((128, 128)),
        "audio thread uclamp_min should be raised to 128 while active"
    );
    assert_eq!(get_uclamp(0), Some(main_before), "main thread uclamp must stay untouched");

    // Stream pauses with `deactivate` + `activate` (PipeWire `spa_filter_graph_reset`).
    let deactivate = unsafe { (*d).deactivate }.expect("descriptor must expose deactivate to clear floor on pause");
    unsafe {
        deactivate(handle);
    }
    assert_eq!(get_uclamp(worker_tid), Some((0, 128)), "deactivate must restore audio thread uclamp_min to 0");
    unsafe {
        ((*d).activate.unwrap())(handle);
    }
    assert_eq!(
        get_uclamp(worker_tid),
        Some((0, 128)),
        "activate during pause-reset must keep uclamp_min at 0 until run executes"
    );

    // Stream resumes, then goes idle WITHOUT `deactivate` (`node.pause-on-idle = false`).
    // Wait on the real OS `poll` idle-release contract (250 ms, capped at 2 s).
    cmd_tx.send(Some(64)).unwrap();
    ack_rx.recv().unwrap();
    assert_eq!(
        wait_for_uclamp(worker_tid, (128, 128), Duration::from_secs(2)),
        Some((128, 128)),
        "resumed stream must re-apply uclamp_min = 128"
    );
    assert_eq!(
        wait_for_uclamp(worker_tid, (0, 128), Duration::from_secs(2)),
        Some((0, 128)),
        "stopping run calls without deactivate must release uclamp_min back to 0"
    );

    // Next stream starts after idle release, then tears down via `cleanup` without `deactivate`.
    cmd_tx.send(Some(64)).unwrap();
    ack_rx.recv().unwrap();
    assert_eq!(
        wait_for_uclamp(worker_tid, (128, 128), Duration::from_secs(2)),
        Some((128, 128)),
        "new stream after idle release must re-apply uclamp_min = 128"
    );
    unsafe {
        ((*d).cleanup)(handle);
    }
    assert_eq!(get_uclamp(worker_tid), Some((0, 128)), "cleanup must restore audio thread uclamp_min to 0");

    let _ = cmd_tx.send(None);
    worker.join().unwrap();
}

/// Real-kernel checks that a lower `uclamp.max` caps the floor cleanly (no
/// `EINVAL`) and a higher pre-existing `uclamp.min` is never lowered.
#[test]
fn protect_stage_respects_existing_uclamp_bounds_on_kernel() {
    let lock = common::lock();
    let _env = common::TestEnv::new(&lock);

    let Some((_, max)) = get_uclamp(0) else {
        return;
    };
    if max == 0 {
        return;
    }

    let d = lv2_descriptor(0);
    assert!(!d.is_null());

    for (init_min, init_max, want_active) in [(0u32, 64u32, (64u32, 64u32)), (256u32, 1024u32, (256u32, 1024u32))] {
        let handle = unsafe { ((*d).instantiate)(d, 48_000.0, core::ptr::null(), core::ptr::null()) };
        assert!(!handle.is_null());
        let mut in_l = [0.25f32; 64];
        let mut in_r = [-0.25f32; 64];
        let mut out_l = [0.0f32; 64];
        let mut out_r = [0.0f32; 64];
        unsafe {
            ((*d).connect_port)(handle, 0, in_l.as_mut_ptr().cast());
            ((*d).connect_port)(handle, 1, in_r.as_mut_ptr().cast());
            ((*d).connect_port)(handle, 2, out_l.as_mut_ptr().cast());
            ((*d).connect_port)(handle, 3, out_r.as_mut_ptr().cast());
            ((*d).activate.unwrap())(handle);
        }

        let (cmd_tx, cmd_rx) = mpsc::channel::<bool>();
        let (ack_tx, ack_rx) = mpsc::channel::<i32>();
        let d_addr = d as usize;
        let h_addr = handle as usize;
        let worker = std::thread::spawn(move || {
            // SAFETY: gettid has no preconditions.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
            assert!(set_uclamp(0, init_min, init_max));
            ack_tx.send(tid).unwrap();
            if cmd_rx.recv() == Ok(true) {
                // SAFETY: serialized with main thread via channels; buffers outlive worker.
                unsafe { ((*(d_addr as *const sgv2_lv2::Lv2Descriptor)).run)(h_addr as *mut c_void, 64) };
                ack_tx.send(tid).unwrap();
                let _ = cmd_rx.recv();
            }
        });

        let worker_tid = ack_rx.recv().unwrap();
        assert_eq!(get_uclamp(worker_tid), Some((init_min, init_max)));
        cmd_tx.send(true).unwrap();
        ack_rx.recv().unwrap();
        assert_eq!(
            wait_for_uclamp(worker_tid, want_active, Duration::from_secs(2)),
            Some(want_active),
            "active clamp for initial ({init_min}, {init_max})"
        );
        unsafe {
            ((*d).deactivate.unwrap())(handle);
            ((*d).cleanup)(handle);
        }
        assert_eq!(
            get_uclamp(worker_tid),
            Some((init_min, init_max)),
            "restored clamp for initial ({init_min}, {init_max})"
        );
        let _ = cmd_tx.send(false);
        worker.join().unwrap();
    }
}
