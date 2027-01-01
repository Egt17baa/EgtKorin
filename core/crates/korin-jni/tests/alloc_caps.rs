// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The size gates of `korin_jni::api` reject oversized input before doing
//! any work that allocates in proportion to it (P4 of the Plan 3 Rust audit).
//!
//! It also checks that an app scan hashes a large file with constant memory
//! (Plan 5a, review point 1: games with multi-GB splits), that the tracker
//! step over descriptors does the same, and that validating the analyzer's
//! largest reply stays small (Plan 5b Task 2).
//!
//! Its own test binary because the counting `#[global_allocator]` is per
//! binary. The measures are per thread: a measurement sees only what the
//! calling thread allocates, never the test harness or another test (each
//! measured call allocates on the calling thread only: none of them starts a
//! thread). The tests still run one at a time ([`measuring`]) because the
//! large-request failures of [`failing_large`] are process-wide.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[path = "support/apk.rs"]
mod apk;
#[path = "../../korin-core/tests/support/dex.rs"]
mod dex;

use std::os::fd::AsFd;

use korin_core::scan::reply::MAX_REPLY_BYTES;
use korin_core::scan::{ReplyKind, parse_reply};
use korin_jni::api::{
    ErrorKind, MAX_LIST_BYTES, MAX_MANIFEST_BYTES, analyze_app_fds, analyze_file_fd,
    check_list_reader, check_list_size, hash_app, hash_fd, parse_analysis, scan_close, scan_open,
    validate_list_file, verify_manifest,
};

/// The whole budget of one app.
const BUDGET_MS: i64 = 90_000;
const DEX_BUDGET: i64 = 512 << 20;

/// The tracker step's reply over the files at `paths`, as JSON.
fn analyze(id: i64, paths: &[&std::path::Path]) -> serde_json::Value {
    let files: Vec<std::fs::File> = paths
        .iter()
        .map(|p| std::fs::File::open(p).expect("open"))
        .collect();
    let fds: Vec<_> = files.iter().map(AsFd::as_fd).collect();
    let reply = analyze_app_fds(id, &fds, BUDGET_MS, DEX_BUDGET).expect("analyze");
    serde_json::from_slice(&reply).expect("json")
}

/// Wraps the system allocator and, for each thread, adds up the bytes it
/// requests and keeps its live bytes and their peak. While [`failing_large`]
/// is running, it also fails (returns null for) large requests, as a full or
/// fragmented address space would.
struct Counting;

// `const`-initialised `Cell`s of plain integers: no lazy initialisation and
// no destructor, so reading them inside the allocator never allocates and
// works until the thread is gone.
thread_local! {
    /// Bytes this thread has requested.
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    /// Bytes this thread allocated minus those it freed, since its last
    /// [`peak_above_start`]; below zero when it frees a block another thread
    /// allocated.
    static LIVE: Cell<isize> = const { Cell::new(0) };
    /// Highest [`LIVE`] since this thread's last [`peak_above_start`].
    static PEAK: Cell<isize> = const { Cell::new(0) };
}
/// Requests of at least this many bytes are failed (`usize::MAX`: none).
static FAIL_FROM: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Large requests still let through before they start to fail.
static FAIL_SKIP: AtomicUsize = AtomicUsize::new(0);

/// Whether a request of `size` bytes is failed.
fn refused(size: usize) -> bool {
    size >= FAIL_FROM.load(Ordering::Relaxed)
        && FAIL_SKIP
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_err()
}

// A `Layout` size never exceeds `isize::MAX`, so `cast_signed` is exact.
// `try_with` only fails once the thread's storage is gone; such a late
// request is not counted (no measurement is running on that thread).
fn grew(size: usize) {
    let _ = ALLOCATED.try_with(|a| a.set(a.get().wrapping_add(size)));
    let _ = LIVE.try_with(|l| {
        let now = l.get().wrapping_add(size.cast_signed());
        l.set(now);
        let _ = PEAK.try_with(|p| p.set(p.get().max(now)));
    });
}

fn shrank(size: usize) {
    let _ = LIVE.try_with(|l| l.set(l.get().wrapping_sub(size.cast_signed())));
}

// SAFETY: every method forwards to `System` with the caller's arguments
// unchanged, so `System`'s guarantees carry over, or returns null without
// allocating, which `GlobalAlloc` allows for any request (and `realloc` then
// leaves the old block untouched); the counters have no effect on the
// returned memory, and a failed call (null) changes none of them.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refused(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: same contract as the caller's (non-zero size layout).
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if refused(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: as in `alloc`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated by `System` (via this allocator) with
        // this `layout`.
        unsafe { System.dealloc(ptr, layout) };
        shrank(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if refused(new_size) {
            return std::ptr::null_mut();
        }
        // SAFETY: forwarded unchanged; `ptr`/`layout` come from `System`.
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            // On failure the old block stays allocated: so do the counters.
            shrank(layout.size());
            grew(new_size);
        }
        new
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Bytes the calling thread allocated while running `f`.
fn allocated_by<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATED.with(Cell::get);
    let out = f();
    (out, ALLOCATED.with(Cell::get).wrapping_sub(before))
}

/// Serialises the tests of this binary, so the large-request failures of
/// [`failing_large`] only hit the test that asked for them.
fn measuring() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `f` with every request of at least `from` bytes failing, after the
/// first `skip` of them; then allocates normally again, even if `f` panics.
fn failing_large<T>(from: usize, skip: usize, f: impl FnOnce() -> T) -> T {
    struct Disarm;
    impl Drop for Disarm {
        fn drop(&mut self) {
            FAIL_FROM.store(usize::MAX, Ordering::Relaxed);
        }
    }
    FAIL_SKIP.store(skip, Ordering::Relaxed);
    FAIL_FROM.store(from, Ordering::Relaxed);
    let _disarm = Disarm;
    f()
}

/// Highest live bytes of the calling thread above the starting point while
/// running `f`.
fn peak_above_start<T>(f: impl FnOnce() -> T) -> (T, usize) {
    LIVE.with(|l| l.set(0));
    PEAK.with(|p| p.set(0));
    let out = f();
    (out, PEAK.with(Cell::get).cast_unsigned())
}

/// Only the error `String` (a few dozen bytes) may be allocated.
const MESSAGE_ONLY: usize = 64;

#[test]
fn size_gates_reject_before_allocating() {
    let _m = measuring();
    let big = vec![b' '; MAX_MANIFEST_BYTES + 1];
    let (r, n) = allocated_by(|| verify_manifest(&["not hex"], &[0; 7], &big));
    assert_eq!(r.unwrap_err(), "manifest larger than 1 MiB");
    assert!(n <= MESSAGE_ONLY, "{n} bytes allocated");

    let (r, n) =
        allocated_by(|| verify_manifest(&["not hex"], &[0; 65], &big[..MAX_MANIFEST_BYTES]));
    assert_eq!(r.unwrap_err(), "signature must be 64 bytes");
    assert!(n <= MESSAGE_ONLY, "{n} bytes allocated");

    for size in [i64::MIN, -1, i64::MAX] {
        let (r, n) = allocated_by(|| check_list_size(size, usize::MAX));
        assert!(r.is_err());
        assert!(n <= MESSAGE_ONLY, "{n} bytes allocated");
    }

    // Over the cap: refused before the 64 KiB read buffer exists.
    let sha = "0".repeat(64);
    let (r, n) = allocated_by(|| check_list_reader(&sha, MAX_LIST_BYTES + 1, std::io::repeat(0)));
    assert_eq!(r.unwrap_err(), "list file larger than 64 MiB");
    assert!(n <= MESSAGE_ONLY, "{n} bytes allocated");
}

/// What another thread allocates during a measurement is not counted, so the
/// harness, or a test waiting for [`measuring`], cannot push a measured call
/// over its cap.
#[test]
fn other_threads_allocations_are_not_measured() {
    const OTHER: usize = 16 << 20;
    let _m = measuring();
    let go = AtomicBool::new(false);
    let done = AtomicBool::new(false);
    let held = std::thread::scope(|s| {
        let other = s.spawn(|| {
            while !go.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            let held = std::hint::black_box(vec![1u8; OTHER]);
            done.store(true, Ordering::Release);
            held
        });
        // Allocates nothing itself: lets the other thread allocate and waits
        // until it has, so that allocation falls inside both measurements.
        let wait_for_other = || {
            go.store(true, Ordering::Release);
            while !done.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
        };
        let (((), n), peak) = peak_above_start(|| allocated_by(wait_for_other));
        assert_eq!(n, 0, "{n} bytes allocated");
        assert_eq!(peak, 0, "peak {peak} bytes");
        other.join().expect("other thread")
    });
    // Still held after both measurements ended.
    assert_eq!(held.len(), OTHER);
}

/// Size of the sparse file hashed by `large_file_hashed_with_constant_memory`.
const LARGE_FILE: u64 = 300 * 1024 * 1024;
/// Most heap the scan of that file may use at once.
const CONSTANT_MEMORY: usize = 8 * 1024 * 1024;

#[test]
fn large_file_hashed_with_constant_memory() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("split.apk");
    // Sparse: 300 MiB of zeros that take no disk space.
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(LARGE_FILE))
        .expect("sparse file");
    let trackers = r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"fake","name":"Fake","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"#;
    let id = scan_open(trackers, None).expect("open");
    let p = path.to_str().expect("utf-8 temp path").to_owned();
    let (json, peak) = peak_above_start(|| hash_app(id, &[&p], BUDGET_MS));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    let v: serde_json::Value = serde_json::from_str(&json.expect("hash")).expect("json");
    assert_eq!(v["files"][0]["size"], LARGE_FILE);
    assert!(v["files"][0]["sha256"].is_string(), "{v}");
    assert!(peak < CONSTANT_MEMORY, "peak {peak} bytes");
}

/// The tracker step over a descriptor of the same 300 MiB sparse file: not
/// a ZIP, so it reads the end only, says so, and stays under 8 MiB.
#[test]
fn analyze_app_fds_sparse_300mib_peak_under_8mib() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-fds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("split.apk");
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(LARGE_FILE))
        .expect("sparse file");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (v, peak) = peak_above_start(|| analyze(id, &[&path]));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(v["issues"], serde_json::json!(["not_zip"]), "{v}");
    assert_eq!(v["dex_bytes"], 0, "{v}");
    assert!(peak < CONSTANT_MEMORY, "peak {peak} bytes");
}

/// Most heap the validation of the largest reply may use at once.
const PARSE_MEMORY: usize = 4 * 1024 * 1024;

/// Validating a 256 KiB reply (the cap), valid or not, and giving back its
/// canonical JSON stays under 4 MiB: the lists stop at their caps while
/// they are read, and no string is longer than the reply.
#[test]
fn parse_256k_reply_peak_under_4mib() {
    let _m = measuring();
    // Valid: padded with spaces up to the cap.
    let mut valid =
        br#"{"v":1,"kind":"app","analyzer":6,"trackers":["fake"],"issues":[],"dex_bytes":0}"#
            .to_vec();
    valid.resize(MAX_REPLY_BYTES, b' ');
    // Invalid: one tracker id of almost 256 KiB.
    let mut long = br#"{"v":1,"kind":"app","analyzer":6,"trackers":[""#.to_vec();
    long.resize(MAX_REPLY_BYTES - 2, b'a');
    long.extend_from_slice(b"\"]");
    // Invalid: as many one-letter ids as fit (the list stops at 257).
    let mut many = br#"{"v":1,"kind":"app","analyzer":6,"trackers":["a""#.to_vec();
    while many.len() + 4 < MAX_REPLY_BYTES {
        many.extend_from_slice(br#","a""#);
    }
    many.push(b']');
    for (name, bytes, ok) in [
        ("valid", &valid, true),
        ("long", &long, false),
        ("many", &many, false),
    ] {
        assert!(bytes.len() <= MAX_REPLY_BYTES, "{name}");
        let (r, peak) = peak_above_start(|| parse_analysis(bytes, "app"));
        assert_eq!(r.is_ok(), ok, "{name}: {r:?}");
        assert!(peak < PARSE_MEMORY, "{name}: peak {peak} bytes");
        let (r, peak) = peak_above_start(|| parse_reply(bytes, ReplyKind::App));
        assert_eq!(r.is_ok(), ok, "{name}");
        assert!(peak < PARSE_MEMORY, "{name}: peak {peak} bytes");
    }
}

/// Task 17 A1 (Rust I1): a central directory over the 32 MiB default is
/// refused before the ZIP reader parses it (which would hold all of it in
/// memory), and the file keeps its hash. Through the same `hash_app` and
/// `analyze_app_fds` that `nativeHashApp` and `nativeAnalyzeAppFds` call:
/// the hash, then the issue.
#[test]
fn large_directory_refused_before_parsing() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-cd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let bytes =
        apk::apk_with_large_directory(&dex::build_dex(&[apk::FAKE_TYPE]), 32 * 1024 * 1024 + 1);
    let sha = hex::encode(korin_core::hashset::sha256_reader(&bytes[..]).expect("hash"));
    let path = dir.join("base.apk");
    std::fs::write(&path, &bytes).expect("write");
    drop(bytes);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let p = path.to_str().expect("utf-8 temp path").to_owned();
    let (json, peak) = peak_above_start(|| hash_app(id, &[&p], BUDGET_MS));
    let (t, peak2) = peak_above_start(|| analyze(id, &[&path]));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    let v: serde_json::Value = serde_json::from_str(&json.expect("hash")).expect("json");
    assert_eq!(v["files"][0]["sha256"], sha.as_str(), "{v}");
    assert_eq!(v["files"][0]["issue"], serde_json::Value::Null, "{v}");
    assert_eq!(t["issues"], serde_json::json!(["zip_limit"]));
    assert_eq!(t["trackers"], serde_json::json!([]));
    assert!(peak < CONSTANT_MEMORY, "peak {peak} bytes");
    assert!(peak2 < CONSTANT_MEMORY, "peak {peak2} bytes");
}

/// Requests from this size on fail in the tests of Task 17 A2.
const LARGE: usize = 1024 * 1024;

/// Task 17 A2 (Rust M3): a DEX buffer that cannot be reserved (a 32-bit
/// address space with no contiguous room) gives `dex_too_large`; the
/// process does not abort and the file keeps its hash.
#[test]
fn unreservable_dex_buffer_is_dex_too_large() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-dex-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let names: Vec<String> = (0..50_000).map(|i| format!("Lcom/x/C{i:05};")).collect();
    let mut refs: Vec<&str> = names.iter().map(String::as_str).collect();
    refs.push(apk::FAKE_TYPE);
    let dex_bytes = dex::build_dex(&refs);
    assert!(dex_bytes.len() > LARGE, "{}", dex_bytes.len());
    let bytes = apk::apk_with_dex(&dex_bytes);
    let sha = hex::encode(korin_core::hashset::sha256_reader(&bytes[..]).expect("hash"));
    let path = dir.join("base.apk");
    std::fs::write(&path, &bytes).expect("write");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let p = path.to_str().expect("utf-8 temp path").to_owned();
    let normal = analyze(id, &[&path]);
    let failing = failing_large(LARGE, 0, || analyze(id, &[&path]));
    let hashed = hash_app(id, &[&p], BUDGET_MS).expect("hash");
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(normal["trackers"], serde_json::json!(["fake"]), "{normal}");
    assert_eq!(normal["issues"], serde_json::json!([]), "{normal}");
    let v: serde_json::Value = serde_json::from_str(&hashed).expect("json");
    assert_eq!(v["files"][0]["sha256"], sha.as_str(), "{v}");
    assert_eq!(
        failing["issues"],
        serde_json::json!(["dex_too_large"]),
        "{failing}"
    );
    assert_eq!(failing["trackers"], serde_json::json!([]), "{failing}");
}

/// Task 17 A2 (Rust M3): a hash list whose parsed copy cannot be reserved
/// (after its bytes were read, which is the first large request) is an
/// error, not a process abort: `HashSetError::OutOfMemory`, kind `Memory`
/// (spec 5b §6; before, the text of `TooLarge`). So is a list whose bytes
/// cannot be read into memory (the first large request), with the text of
/// a read error.
#[test]
fn unreservable_hash_list_is_an_error() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-khs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let set = korin_core::hashset::HashSet256::build((0..40_000u32).map(|i| {
        let mut h = [0x11u8; 32];
        h[..4].copy_from_slice(&i.to_be_bytes());
        h
    }));
    let khs = set.to_bytes().expect("khs");
    assert!(khs.len() > LARGE + 12, "{}", khs.len());
    let path = dir.join("h.khs");
    std::fs::write(&path, &khs).expect("write");
    drop(khs);
    let p = path.to_str().expect("utf-8 temp path").to_owned();
    let id = scan_open(&apk::trackers_json(), Some(&p)).expect("open");
    scan_close(id).expect("close");
    let r = failing_large(LARGE, 1, || scan_open(&apk::trackers_json(), Some(&p)));
    let read = failing_large(LARGE, 0, || scan_open(&apk::trackers_json(), Some(&p)));
    let validated = failing_large(LARGE, 1, || validate_list_file("hashes", &p));
    let _ = std::fs::remove_dir_all(&dir);
    let err = r.expect_err("no memory for the list");
    assert_eq!(
        err,
        format!("invalid list {path:?}: not enough memory for the hash list")
    );
    assert_eq!(err.kind, ErrorKind::Memory);
    assert_eq!(validated.expect_err("no memory").kind, ErrorKind::Memory);
    let err = read.expect_err("no memory for the bytes");
    assert!(err.message.starts_with("cannot read list"), "{err}");
    assert_eq!(err.kind, ErrorKind::Memory);
}

/// Plan 5c Task 11 review, M1: a `shorteners` or `hosting` list whose parsed
/// copy cannot be reserved (after its bytes were read) is kind `Memory`, as
/// for every other list (spec 5b §6 [S19]), not a bad list (`Content`).
#[test]
fn unreservable_caution_list_is_a_memory_error() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-kfl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let set = korin_core::filter::DomainSet::build_with_key(
        [7; 16],
        (0..200_000u32).map(|i| (format!("n{i}.test"), korin_core::filter::MatchKind::Suffix)),
    );
    let kfl = set.to_bytes().expect("kfl");
    assert!(kfl.len() > LARGE + 32, "{}", kfl.len());
    let path = dir.join("s.kfl");
    std::fs::write(&path, &kfl).expect("write");
    drop(kfl);
    let p = path.to_str().expect("utf-8 temp path").to_owned();
    validate_list_file("shorteners", &p).expect("valid list");
    let shorteners = failing_large(LARGE, 1, || validate_list_file("shorteners", &p));
    let hosting = failing_large(LARGE, 1, || validate_list_file("hosting", &p));
    let _ = std::fs::remove_dir_all(&dir);
    for r in [shorteners, hosting] {
        let err = r.expect_err("no memory for the list");
        assert_eq!(err.kind, ErrorKind::Memory, "{err}");
        assert!(err.message.starts_with("invalid list"), "{err}");
    }
}

// ---------------------------------------------------------------------------
// One file (Plan 5b Task 11, S17, N18)
// ---------------------------------------------------------------------------

const MIB: u64 = 1024 * 1024;

/// CRC-32 (IEEE) of `len` zero bytes after `crc` (a running, not yet
/// inverted, value), with a table: the sparse files below have tens of MiB
/// of zeros.
fn crc_update(mut c: u32, data: impl IntoIterator<Item = u8>) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 == 0 {
                    c >> 1
                } else {
                    (c >> 1) ^ 0xEDB8_8320
                };
            }
            *slot = c;
        }
        t
    });
    for b in data {
        c = t[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    c
}

/// A stored entry of a sparse ZIP: its name and its content, made of bytes
/// that are written and runs of zeros that are holes.
enum Part {
    Bytes(Vec<u8>),
    Zeros(u64),
}

impl Part {
    fn len(&self) -> u64 {
        match self {
            Part::Bytes(b) => b.len() as u64,
            Part::Zeros(n) => *n,
        }
    }
}

/// A stored ZIP as parts (local headers and the directory as bytes, entry
/// contents as parts), so that a file of many MiB of zeros is written as
/// holes. Each entry is `(name, its parts)`.
fn sparse_zip(entries: Vec<(&str, Vec<Part>)>) -> Vec<Part> {
    fn le16(o: &mut Vec<u8>, v: u64) {
        o.extend_from_slice(&u16::try_from(v).expect("u16").to_le_bytes());
    }
    fn le32(o: &mut Vec<u8>, v: u64) {
        o.extend_from_slice(&u32::try_from(v).expect("u32").to_le_bytes());
    }
    let mut out: Vec<Part> = Vec::new();
    let mut offset = 0u64;
    let mut cd = Vec::new();
    let count = entries.len() as u64;
    for (name, parts) in entries {
        let size: u64 = parts.iter().map(Part::len).sum();
        let mut crc = !0u32;
        for p in &parts {
            crc = match p {
                Part::Bytes(b) => crc_update(crc, b.iter().copied()),
                Part::Zeros(n) => crc_update(crc, std::iter::repeat_n(0u8, *n as usize)),
            };
        }
        let crc = u64::from(!crc);
        let mut h = Vec::new();
        le32(&mut h, 0x0403_4b50);
        le16(&mut h, 10);
        le16(&mut h, 0);
        le16(&mut h, 0);
        le16(&mut h, 0);
        le16(&mut h, 0);
        le32(&mut h, crc);
        le32(&mut h, size);
        le32(&mut h, size);
        le16(&mut h, name.len() as u64);
        le16(&mut h, 0);
        h.extend_from_slice(name.as_bytes());
        le32(&mut cd, 0x0201_4b50);
        le16(&mut cd, 20);
        le16(&mut cd, 10);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le32(&mut cd, crc);
        le32(&mut cd, size);
        le32(&mut cd, size);
        le16(&mut cd, name.len() as u64);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le32(&mut cd, 0);
        le32(&mut cd, offset);
        cd.extend_from_slice(name.as_bytes());
        offset += h.len() as u64 + size;
        out.push(Part::Bytes(h));
        out.extend(parts);
    }
    let mut end = Vec::new();
    le32(&mut end, 0x0605_4b50);
    le16(&mut end, 0);
    le16(&mut end, 0);
    le16(&mut end, count);
    le16(&mut end, count);
    le32(&mut end, cd.len() as u64);
    le32(&mut end, offset);
    le16(&mut end, 0);
    cd.extend_from_slice(&end);
    out.push(Part::Bytes(cd));
    out
}

/// Writes `parts` to `path`, the zeros as holes.
fn write_sparse(path: &std::path::Path, parts: &[Part]) {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::File::create(path).expect("create");
    let mut len = 0u64;
    for p in parts {
        match p {
            Part::Bytes(b) => f.write_all(b).expect("write"),
            Part::Zeros(n) => {
                f.seek(SeekFrom::Current(i64::try_from(*n).expect("i64")))
                    .expect("seek");
            }
        }
        len += p.len();
    }
    f.set_len(len).expect("length");
}

/// The hex SHA-256 of `n` zero bytes.
fn zeros_sha(n: u64) -> String {
    use std::io::Read;
    hex::encode(korin_core::hashset::sha256_reader(std::io::repeat(0).take(n)).expect("hash"))
}

/// The analysis of the file at `path` (`nativeAnalyzeFileFd`), as JSON.
fn analyze_file_json(id: i64, path: &std::path::Path) -> serde_json::Value {
    let file = std::fs::File::open(path).expect("open");
    let reply = analyze_file_fd(id, file.as_fd(), 60_000).expect("analyze");
    serde_json::from_slice(&reply).expect("json")
}

/// [S17] A sparse ZIP whose top-level entry is a stored 64 MiB archive
/// holding two stored entries of almost 32 MiB: the walk holds the top
/// entry and one nested entry at once, so the peak stays under 96 MiB plus
/// 4 MiB of margin; and both nested entries were read (they have their
/// hash).
#[test]
fn analyze_fd_sparse_zip_with_64mib_entry_peak_bounded() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let nested = 32 * MIB - 4096;
    let inner = sparse_zip(vec![
        ("a.bin", vec![Part::Zeros(nested)]),
        ("b.bin", vec![Part::Zeros(nested)]),
    ]);
    let inner_len: u64 = inner.iter().map(Part::len).sum();
    assert!(inner_len <= 64 * MIB, "{inner_len}");
    let outer = sparse_zip(vec![("inner.zip", inner)]);
    let path = dir.join("big.zip");
    write_sparse(&path, &outer);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (v, peak) = peak_above_start(|| analyze_file_json(id, &path));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(v["issues"], serde_json::json!([]), "{v}");
    let entries = v["entries"].as_array().expect("entries");
    let sha = zeros_sha(nested);
    for name in ["inner.zip!/a.bin", "inner.zip!/b.bin"] {
        assert!(
            entries
                .iter()
                .any(|e| e["path"] == name && e["sha256"] == sha.as_str()),
            "{name} not read: {v}"
        );
    }
    assert!(entries.iter().any(|e| e["path"] == "inner.zip"), "{v}");
    let bound = (96 * MIB + 4 * MIB) as usize;
    assert!(peak < bound, "peak {peak} bytes");
}

/// Task 10 carry: the worst chain of the walk, a 64 MiB top-level archive
/// holding a 32 MiB archive holding a 32 MiB entry, peaks near 128 MiB
/// (measured 128.1 MiB). With directories made to be large it is more
/// ([`the_directories_open_at_once_have_a_limit`]): the analyzer process must
/// be able to hold 256 MiB (`docs/formats.md`, «Memoria del analizador»).
#[test]
fn analyze_fd_nested_chain_peak_under_256mib() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-chain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let deepest = 32 * MIB - 4096;
    let middle = sparse_zip(vec![("c.bin", vec![Part::Zeros(deepest)])]);
    let middle_len: u64 = middle.iter().map(Part::len).sum();
    let mut top_parts = vec![];
    // The middle archive, then padding up to 64 MiB in the same top entry.
    let pad = 64 * MIB - 4096 - middle_len;
    let top = sparse_zip(vec![
        ("m.zip", middle),
        ("pad.bin", vec![Part::Zeros(pad - 200)]),
    ]);
    top_parts.extend(top);
    let outer = sparse_zip(vec![("t.zip", top_parts)]);
    let path = dir.join("chain.zip");
    write_sparse(&path, &outer);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (v, peak) = peak_above_start(|| analyze_file_json(id, &path));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    let entries = v["entries"].as_array().expect("entries");
    assert!(
        entries
            .iter()
            .any(|e| e["path"] == "t.zip!/m.zip!/c.bin"
                && e["sha256"] == zeros_sha(deepest).as_str()),
        "{v}"
    );
    assert!(peak < (130 * MIB) as usize, "peak {peak} bytes");
}

/// The pages of a file, all of them: how many, and the entries they told.
fn pages_of(id: i64, path: &std::path::Path) -> (usize, usize) {
    use korin_jni::api::analyze_file_page;
    let file = std::fs::File::open(path).expect("open");
    let (mut cursor, mut pages, mut entries) = (String::new(), 0, 0);
    loop {
        let reply = analyze_file_page(id, file.as_fd(), &cursor, 3_000, 900_000).expect("page");
        let page = korin_core::scan::parse_page(&reply, (pages > 0).then_some(&cursor[..]));
        let page = page.expect("a page that is valid");
        assert_eq!(page.file.issues, Vec::<String>::new());
        pages += 1;
        entries += page.file.entries.len();
        match page.next {
            Some(next) => cursor = next,
            None => return (pages, entries),
        }
    }
}

/// The pages of a large file never hold more than one reading of a file of
/// 256 MiB, and what they hold does not grow with the file: an entry over
/// 64 MiB is read as a stream.
#[test]
fn the_pages_hold_the_same_whatever_the_size() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-pages-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let path = dir.join("pages.zip");
    // The chain of `analyze_fd_nested_chain_peak_under_256mib`.
    let chain = || {
        let deepest = 32 * MIB - 4096;
        let middle = sparse_zip(vec![("c.bin", vec![Part::Zeros(deepest)])]);
        let middle_len: u64 = middle.iter().map(Part::len).sum();
        sparse_zip(vec![
            ("m.zip", middle),
            ("pad.bin", vec![Part::Zeros(64 * MIB - 4296 - middle_len)]),
        ])
    };
    write_sparse(&path, &sparse_zip(vec![("t.zip", chain())]));
    let (v, at_once) = peak_above_start(|| analyze_file_json(id, &path));
    assert_eq!(v["issues"], serde_json::json!([]), "{v}");
    let ((_, entries), pages) = peak_above_start(|| pages_of(id, &path));
    assert_eq!(entries, 4);
    println!("a chain of archives: at once {at_once} bytes, in pages {pages}");
    assert!(pages <= at_once + MIB as usize, "{pages} over {at_once}");
    // Without archives inside: an entry over 64 MiB is not held.
    let mut peaks = Vec::new();
    for mib in [65, 260, 1040] {
        write_sparse(
            &path,
            &sparse_zip(vec![("e.bin", vec![Part::Zeros(mib * MIB)])]),
        );
        let ((n, entries), peak) = peak_above_start(|| pages_of(id, &path));
        assert_eq!(entries, 1);
        println!("an entry of {mib} MiB: {peak} bytes, {n} pages");
        peaks.push(peak);
    }
    // And with entries of 60 MiB, which are held one at a time. In release, up
    // to the largest file that is read.
    let counts: &[usize] = if cfg!(debug_assertions) {
        &[4, 16]
    } else {
        &[2, 17, 68]
    };
    for &n in counts {
        let names: Vec<String> = (0..n).map(|i| format!("{i}.bin")).collect();
        let files = names
            .iter()
            .map(|n| (n.as_str(), vec![Part::Zeros(60 * MIB)]));
        write_sparse(&path, &sparse_zip(files.collect()));
        let ((pages, entries), peak) = peak_above_start(|| pages_of(id, &path));
        assert_eq!(entries, n);
        println!("{n} entries of 60 MiB: {peak} bytes, {pages} pages");
        peaks.push(peak);
    }
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        peaks[..3].iter().all(|p| *p < 2 * MIB as usize),
        "{peaks:?}"
    );
    assert!(peaks[2] < peaks[0] + 64 * 1024, "{peaks:?}");
    assert!(
        peaks[3..].iter().all(|p| *p < (96 * MIB) as usize),
        "{peaks:?}"
    );
    assert!(
        peaks[4..].iter().all(|p| *p < peaks[3] + 64 * 1024),
        "{peaks:?}"
    );
}

/// An entry whose buffer cannot be reserved (an address space without room
/// for it) is `entry_size`: the process goes on, the other entries are told
/// and the result is not complete. The same at once and in pages.
#[test]
fn unreservable_entry_buffer_is_entry_size() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-entry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("one-large.zip");
    let parts = sparse_zip(vec![
        ("first.txt", vec![Part::Bytes(b"first".to_vec())]),
        ("large.bin", vec![Part::Zeros(8 * MIB)]),
        ("last.txt", vec![Part::Bytes(b"last".to_vec())]),
    ]);
    write_sparse(&path, &parts);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let file = std::fs::File::open(&path).expect("open");
    let page =
        || korin_jni::api::analyze_file_page(id, file.as_fd(), "", 3_000, 900_000).expect("page");
    let normal = analyze_file_json(id, &path);
    let at_once = failing_large(4 * MIB as usize, 0, || analyze_file_json(id, &path));
    let paged = failing_large(4 * MIB as usize, 0, page);
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(normal["issues"], serde_json::json!([]), "{normal}");
    let paged = korin_core::scan::parse_page(&paged, None).expect("a page that is valid");
    assert_eq!(paged.next, None);
    assert_eq!(paged.file.issues, ["entry_size"]);
    let told: Vec<_> = paged.file.entries.iter().map(|e| &e.path[..]).collect();
    assert_eq!(told, ["first.txt", "last.txt"]);
    assert_eq!(at_once["issues"], serde_json::json!(["entry_size"]));
    let told = at_once["entries"].as_array().expect("entries").iter();
    let told: Vec<_> = told.map(|e| e["path"].as_str().expect("path")).collect();
    assert_eq!(told, ["first.txt", "last.txt"], "{at_once}");
}

/// A ZIP whose directory is as large as wanted, in memory.
#[derive(Default)]
struct WideZip {
    body: Vec<u8>,
    directory: Vec<u8>,
    records: u64,
}

impl WideZip {
    fn record(&mut self, method: u16, crc: u32, sizes: [usize; 2], at: usize, names: [&[u8]; 3]) {
        let [name, extra, comment] = names;
        let d = &mut self.directory;
        d.extend_from_slice(b"PK\x01\x02\x14\0\x14\0\0\0");
        d.extend_from_slice(&method.to_le_bytes());
        d.extend_from_slice(&[0, 0, 0x21, 0]);
        d.extend_from_slice(&crc.to_le_bytes());
        for n in sizes {
            d.extend_from_slice(&u32::try_from(n).expect("u32").to_le_bytes());
        }
        for n in [name.len(), extra.len(), comment.len()] {
            d.extend_from_slice(&u16::try_from(n).expect("u16").to_le_bytes());
        }
        d.extend_from_slice(&[0; 8]);
        d.extend_from_slice(&u32::try_from(at).expect("u32").to_le_bytes());
        d.extend_from_slice(name);
        d.extend_from_slice(extra);
        d.extend_from_slice(comment);
        self.records += 1;
    }

    /// An entry of `size` bytes whose stored or deflated form is `data`.
    fn entry(mut self, name: &str, method: u16, crc: u32, size: usize, data: &[u8]) -> WideZip {
        let at = self.body.len();
        let b = &mut self.body;
        b.extend_from_slice(b"PK\x03\x04\x14\0\0\0");
        b.extend_from_slice(&method.to_le_bytes());
        b.extend_from_slice(&[0, 0, 0x21, 0]);
        b.extend_from_slice(&crc.to_le_bytes());
        for n in [data.len(), size] {
            b.extend_from_slice(&u32::try_from(n).expect("u32").to_le_bytes());
        }
        b.extend_from_slice(&u16::try_from(name.len()).expect("u16").to_le_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(data);
        self.record(
            method,
            crc,
            [data.len(), size],
            at,
            [name.as_bytes(), b"", b""],
        );
        self
    }

    fn stored(self, name: &str, data: &[u8]) -> WideZip {
        let crc = !crc_update(!0, data.iter().copied());
        self.entry(name, 0, crc, data.len(), data)
    }

    /// Records up to `bytes` of directory, each with a comment of this size.
    fn widened(self, bytes: usize, comment: usize) -> WideZip {
        self.commented(bytes, &vec![b'c'; comment])
    }

    /// The same with this comment.
    fn commented(mut self, bytes: usize, comment: &[u8]) -> WideZip {
        while self.directory.len() + 50 + comment.len() <= bytes {
            let n = u32::try_from(self.records).expect("u32");
            // Four bytes of a name of its own.
            let name = [0, 6, 12, 18].map(|by| b'0' + (n >> by & 0x3F) as u8);
            self.record(0, 0, [0, 0], 0, [&name, b"", comment]);
        }
        self
    }

    /// Records up to `bytes` of directory, each with its name again in so many
    /// Unicode Path fields.
    fn renamed(mut self, bytes: usize, fields: usize) -> WideZip {
        while self.directory.len() + 50 + 13 * fields <= bytes {
            let n = u32::try_from(self.records).expect("u32");
            let name = [0, 6, 12, 18].map(|by| b'0' + (n >> by & 0x3F) as u8);
            let crc = !crc_update(!0, name);
            let field = [&b"\x75\x70\x09\0\x01"[..], &crc.to_le_bytes(), &name].concat();
            self.record(0, 0, [0, 0], 0, [&name, &field.repeat(fields), b""]);
        }
        self
    }

    fn done(self) -> Vec<u8> {
        let (at, len) = (self.body.len() as u64, self.directory.len() as u64);
        let mut out = self.body;
        out.extend_from_slice(&self.directory);
        let end = out.len() as u64;
        out.extend_from_slice(b"PK\x06\x06\x2c\0\0\0\0\0\0\0\x2d\0\x2d\0");
        out.extend_from_slice(&[0; 8]);
        for n in [self.records, self.records, len, at] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(b"PK\x06\x07\0\0\0\0");
        out.extend_from_slice(&end.to_le_bytes());
        out.extend_from_slice(&[1, 0, 0, 0]);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&[0xFF; 12]);
        out.extend_from_slice(&[0, 0]);
        out
    }
}

/// So many zeros, deflated just under 100 times.
fn deflated_zeros(n: usize) -> Vec<u8> {
    let (mut out, mut bits, mut held) = (Vec::new(), 0u32, 0);
    // The bits of a fixed code, from the first one.
    let mut put = |code: u32, len: u32| {
        for at in (0..len).rev() {
            bits |= (code >> at & 1) << held;
            held += 1;
            if held == 8 {
                out.push(bits as u8);
                (bits, held) = (0, 0);
            }
        }
    };
    put(0b110, 3);
    let mut left = n;
    while left > 0 {
        put(0x30, 8);
        left -= 1;
        if left >= 258 {
            // 258 bytes as the one before.
            put(0b1100_0101, 8);
            put(0, 5);
            left -= 258;
        }
    }
    put(0, 7);
    put(0, 7);
    out
}

/// One extra field.
fn field(id: u16, data: &[u8]) -> Vec<u8> {
    let size = u16::try_from(data.len()).expect("u16");
    [&id.to_le_bytes()[..], &size.to_le_bytes(), data].concat()
}

/// A Unicode field that says `data` of a record whose own text is `of`.
fn unicode_field(id: u16, of: &[u8], data: &[u8]) -> Vec<u8> {
    let crc = !crc_update(!0, of.iter().copied());
    field(id, &[&[1][..], &crc.to_le_bytes(), data].concat())
}

/// What the ZIP reader keeps of a record may be many times its bytes in the
/// file. Each kind of it, with a directory of nearly 32 MiB and with smaller
/// ones, and with an entry of 64 MiB: under the same limit as any other file,
/// and what is not opened is said.
#[test]
fn a_directory_of_any_kind_has_a_limit() {
    const M: usize = MIB as usize;
    let _m = measuring();
    let name = format!("korin-jni-alloc-kinds-{}.zip", std::process::id());
    let path = std::env::temp_dir().join(name);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let held = 64 * M - 4096;
    let crc = !crc_update(!0, std::iter::repeat_n(0, held));
    let zeros = deflated_zeros(held);
    // The extra fields and the comment of a record of this name.
    type Parts = fn(&[u8]) -> (Vec<u8>, Vec<u8>);
    let kinds: [(&str, Parts); 11] = [
        ("empty fields", |_| {
            (field(0xCAFE, b"").repeat(16_000), vec![])
        }),
        ("fields of a byte", |_| {
            (field(0xCAFE, b"x").repeat(12_800), vec![])
        }),
        ("times", |_| (field(0x5455, &[0]).repeat(12_800), vec![])),
        ("zip64 fields", |_| (field(1, b"").repeat(16_000), vec![])),
        ("alignments", |_| {
            (field(0xD935, &[0, 0]).repeat(10_600), vec![])
        }),
        ("names", |n| {
            (unicode_field(0x7075, n, n).repeat(5_000), vec![])
        }),
        ("a long name", |n| {
            (unicode_field(0x7075, n, &n.repeat(15_000)), vec![])
        }),
        ("comments", |_| (vec![], vec![0xB0; 65_000])),
        ("short comments", |_| (vec![], vec![0xB0])),
        ("nothing", |_| (vec![], vec![])),
        ("names not in UTF-8", |_| (vec![], vec![])),
    ];
    let mut wrong = Vec::new();
    // Three archives, one inside another, of comments that are not ASCII.
    let noted = |zip: WideZip, bytes: usize| zip.commented(bytes, &[0xB0; 65_000]);
    let c = noted(WideZip::default(), 10 * M).done();
    let b = noted(WideZip::default().stored("c.zip", &c), 20 * M).done();
    let a = noted(WideZip::default().stored("b.zip", &b), 31 * M).done();
    std::fs::write(&path, a).expect("write");
    let (_, at_once) = peak_above_start(|| analyze_file_json(id, &path));
    let (issues, paged) = peak_above_start(|| page_issues(id, &path));
    println!("three levels of comments: {at_once} {paged} {issues:?}");
    if at_once.max(paged) > 224 * M || !issues.iter().any(|i| i == "directory") {
        wrong.push(format!("three levels: {at_once} {paged} {issues:?}"));
    }
    for (kind, parts) in kinds {
        let mut read = 0;
        for bytes in [4 * M, 8 * M, 10 * M, 21 * M, 32 * M - 900_000] {
            let mut zip = WideZip::default().entry("held", 8, crc, held, &zeros);
            loop {
                let n = u32::try_from(zip.records).expect("u32");
                let name = [0, 6, 12, 18].map(|by| b'0' + (n >> by & 0x3F) as u8);
                let (extra, comment) = parts(&name);
                let long = [&name[..], &[0xB0; 65_000]].concat();
                let name = if kind == "names not in UTF-8" {
                    &long
                } else {
                    &name[..]
                };
                let size = 46 + name.len() + extra.len() + comment.len();
                if zip.directory.len() + size > bytes {
                    break;
                }
                zip.record(0, 0, [0, 0], 0, [name, &extra, &comment]);
            }
            std::fs::write(&path, zip.done()).expect("write");
            let (v, at_once) = peak_above_start(|| analyze_file_json(id, &path));
            let (issues, paged) = peak_above_start(|| page_issues(id, &path));
            let refused = v["issues"].to_string().contains("\"directory\"");
            read += usize::from(!refused);
            // The tracker step of an app opens it with the same limit.
            let (app, of_app) = peak_above_start(|| analyze(id, &[&path]));
            let app_refuses = app["issues"].to_string().contains("\"zip_limit\"");
            if of_app > 224 * M || (refused && !app_refuses) {
                wrong.push(format!("{kind}, {} MiB, app: {of_app} {app}", bytes / M));
            }
            let size = bytes / M;
            println!("{kind}, {size} MiB: {at_once} {paged} refused: {refused}");
            if at_once.max(paged) > 224 * M
                || refused != issues.iter().any(|i| i == "directory")
                || issues.is_empty()
                || (!refused && at_once < held)
            {
                wrong.push(format!("{kind}, {size} MiB: {at_once} {paged} {issues:?}"));
            }
        }
        // The limit is not under what fits.
        if read < 2 {
            wrong.push(format!("{kind}: {read} read"));
        }
    }
    scan_close(id).expect("close");
    let _ = std::fs::remove_file(&path);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A directory whose last record is broken: the reader notes all the ones
/// before it. With the most records that are opened.
#[test]
fn a_broken_directory_has_the_same_limit() {
    let _m = measuring();
    let name = format!("korin-jni-alloc-broken-{}.zip", std::process::id());
    let path = std::env::temp_dir().join(name);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    for (records, before, refused) in [
        (229_377, 0, false),
        (229_377, MIB as usize, false),
        (458_750, MIB as usize, false),
        (458_753, MIB as usize, true),
    ] {
        let mut zip = WideZip::default();
        zip.body.resize(before, 0);
        zip = zip.widened(50 * records, 0);
        let last = zip.directory.len() - 50;
        zip.directory[last..last + 4].copy_from_slice(b"XXXX");
        std::fs::write(&path, zip.done()).expect("write");
        let (v, peak) = peak_above_start(|| analyze_file_json(id, &path));
        println!("{records} records, {before} before: {peak} {}", v["issues"]);
        assert!(peak <= (224 * MIB) as usize, "{records}: {peak}");
        let said = v["issues"].to_string().contains("\"directory\"");
        assert_eq!(said, refused, "{records}");
        assert_ne!(v["issues"], serde_json::json!([]), "{records}");
    }
    scan_close(id).expect("close");
    let _ = std::fs::remove_file(&path);
}

/// 200 000 records with the fields that the usual programs write: the first
/// entries are read as they are of any other.
#[test]
fn an_ordinary_directory_of_200_000_records_is_read() {
    let _m = measuring();
    let name = format!("korin-jni-alloc-ordinary-{}.zip", std::process::id());
    let path = std::env::temp_dir().join(name);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let owner = [1, 4, 0xE8, 3, 0, 0, 4, 0xE8, 3, 0, 0];
    let ntfs = [&[0, 0, 0, 0, 1, 0, 24, 0][..], &[7; 24]].concat();
    for (program, extra) in [
        ("none", vec![]),
        ("zipalign", field(0xD935, &[4, 0, 0, 0])),
        ("Java", field(0x5455, &[1, 1, 2, 3, 4])),
        ("Java, the first", field(0xCAFE, b"")),
        (
            "Info-ZIP",
            [field(0x5455, &[3, 1, 2, 3, 4]), field(0x7875, &owner)].concat(),
        ),
        ("7-Zip and Windows", field(0x000A, &ntfs)),
    ] {
        let mut zip = WideZip::default();
        for n in 0..10_001 {
            zip = zip.stored(&format!("photos/2026/summer/IMG_{n:06}.txt"), b"");
        }
        zip.directory.clear();
        zip.records = 0;
        for n in 0..200_000 {
            let name = format!("photos/2026/summer/IMG_{n:06}.txt");
            // Every local part is the one of its name, as long as the others.
            let at = n.min(10_000) * (30 + name.len());
            zip.record(0, 0, [0, 0], at, [name.as_bytes(), &extra, b"a note"]);
        }
        std::fs::write(&path, zip.done()).expect("write");
        let (v, peak) = peak_above_start(|| analyze_file_json(id, &path));
        println!("{program}: {peak} {}", v["issues"]);
        // Ten thousand entries do not fit in one reply.
        let want = serde_json::json!(["entries", "result_limit"]);
        assert_eq!(v["issues"], want, "{program}");
        assert_eq!(page_issues(id, &path), ["entries"], "{program}");
    }
    scan_close(id).expect("close");
    let _ = std::fs::remove_file(&path);
}

/// The most that is held at once: archives one inside
/// another whose directories are as large as one may be, and an archive with
/// as many records as fit in one. Read at once and in pages.
#[test]
fn the_directories_open_at_once_have_a_limit() {
    const M: usize = MIB as usize;
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-wide-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("wide.zip");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let deepest = 32 * M - 4096;
    let crc = !crc_update(!0, std::iter::repeat_n(0, deepest));
    let c = deflated_zeros(deepest);
    let wide = 32 * M - 300_000;
    // An archive of 32 MiB with one entry of 32 MiB, in one of 64 MiB.
    let chain = |wide: usize| {
        let room = wide.saturating_sub(c.len());
        let middle = WideZip::default().entry("c.bin", 8, crc, deepest, &c);
        // What the directories leave is another entry: as large in all.
        let pad = vec![b'x'; 32 * M - 300_000 - room - c.len()];
        let middle = middle.stored("pad", &pad).widened(room, 65_000).done();
        let pad = vec![b'x'; 64 * M - 400_000 - wide - middle.len()];
        let top = WideZip::default().stored("m.zip", &middle);
        top.stored("pad", &pad).widened(wide, 65_000).done()
    };
    let (narrow, full) = (chain(0), chain(wide));
    let mut peaks = Vec::new();
    // One after another they are not open at once.
    let alone = WideZip::default().stored("a", b"1").widened(31 * M, 65_000);
    let alone = alone.done();
    for (case, inside, records) in [
        ("a chain", vec![&narrow], ""),
        ("a chain of wide directories", vec![&full], ""),
        ("three in a row", vec![&alone; 3], ""),
        ("many records", vec![], "small"),
        ("the most that fit, and the wide chain", vec![&full], "fit"),
        ("many records and the wide chain", vec![&full], "small"),
        (
            "many records, renamed, and the wide chain",
            vec![&full],
            "renamed",
        ),
    ] {
        let mut outer = WideZip::default();
        for (n, inside) in inside.into_iter().enumerate() {
            outer = outer.stored(&format!("{n}.zip"), inside);
        }
        let bytes = 32 * M - 300_000;
        outer = match records {
            "small" => outer.widened(bytes, 0),
            "renamed" => outer.renamed(bytes, 1),
            "fit" => outer.widened(50 * 450_000, 0),
            _ => outer,
        };
        std::fs::write(&path, outer.done()).expect("write");
        let (v, at_once) = peak_above_start(|| analyze_file_json(id, &path));
        let (issues, paged) = peak_above_start(|| page_issues(id, &path));
        println!(
            "{case}: at once {at_once} bytes, in pages {paged}, {}",
            v["issues"]
        );
        let said: Vec<&str> = v["issues"]
            .as_array()
            .expect("issues")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        let refused = said.contains(&"directory");
        let refused_in_pages = issues.iter().any(|i| i == "directory");
        peaks.push((case, at_once, paged, refused, refused_in_pages));
    }
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    for (case, at_once, paged, refused, refused_in_pages) in peaks {
        let bound = if case == "a chain" { 130 } else { 224 } * M;
        assert!(
            at_once <= bound && paged <= bound,
            "{case}: {at_once} {paged}"
        );
        // What is not opened is said.
        let want = case.starts_with("many") || case.contains("fit");
        assert_eq!((refused, refused_in_pages), (want, want), "{case}");
    }
}

/// The first page of an APK with the most DEX that are read: one of 64 MiB at
/// a time, each with as many types as one may have.
#[test]
fn the_first_page_of_an_apk_holds_one_dex_at_a_time() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-dexes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("many.apk");
    let names: Vec<String> = (0..65_535)
        .map(|n| format!("Lcom/made/{n:x}/{}/up;", "x".repeat(220)))
        .collect();
    let mut dex = dex::build_dex(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let size = u32::try_from(64 * MIB).expect("u32");
    dex[0x20..0x24].copy_from_slice(&size.to_le_bytes());
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    // All eight in release: in a debug build their sums take minutes.
    let last = if cfg!(debug_assertions) { 2 } else { 8 };
    let mut entries = vec![(
        "AndroidManifest.xml".to_string(),
        vec![Part::Bytes(vec![0; 8])],
    )];
    entries.extend((1..=last).map(|n| {
        let name = if n == 1 { String::new() } else { n.to_string() };
        let zeros = Part::Zeros(64 * MIB - dex.len() as u64);
        (
            format!("classes{name}.dex"),
            vec![Part::Bytes(dex.clone()), zeros],
        )
    }));
    let entries = entries.iter_mut();
    let entries = entries.map(|(name, parts)| (name.as_str(), std::mem::take(parts)));
    write_sparse(&path, &sparse_zip(entries.collect()));
    let (issues, peak) = peak_above_start(|| page_issues(id, &path));
    println!("{last} DEX of 64 MiB: {peak} bytes");
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    // The manifest is not one: nothing else is wrong.
    assert_eq!(issues, ["manifest"]);
    assert!(peak <= (224 * MIB) as usize, "{peak}");
}

/// The DEX that takes the most, its names not UTF-8 and so mended as they are
/// read, in an APK with a large directory: one that the tracker step opens and
/// one that it does not. As an installed app, as a file and in pages.
#[test]
fn a_dex_of_names_and_a_large_directory_have_a_limit() {
    let _m = measuring();
    let name = format!("korin-jni-alloc-names-{}.apk", std::process::id());
    let path = std::env::temp_dir().join(name);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let names: Vec<String> = (0..65_535)
        .map(|n| format!("Lcom/made/{n:05x}/{}#;", "x".repeat(230)))
        .collect();
    let mut dex = dex::build_dex(&names.iter().map(String::as_str).collect::<Vec<_>>());
    for at in 0..dex.len() - 3 {
        if dex[at..].starts_with(b"x#;\0") {
            dex[at + 1] = 0xFF;
        }
    }
    let size = 64 * MIB as usize;
    dex[0x20..0x24].copy_from_slice(&u32::try_from(size).expect("u32").to_le_bytes());
    dex.resize(size, 0);
    let mut wrong = Vec::new();
    for (notes, refused) in [(0, false), (360, false), (470, true)] {
        let mut zip = WideZip::default()
            .stored("AndroidManifest.xml", &[0; 8])
            .stored("classes.dex", &dex);
        for n in 0..notes {
            let name = format!("n{n:03}");
            zip.record(0, 0, [0, 0], 0, [name.as_bytes(), b"", &[0xB0; 60_000]]);
        }
        let fields = field(0xCAFE, b"").repeat(16_000);
        for n in 0..if notes == 0 { 0 } else { 46 } {
            let name = format!("f{n:03}");
            zip.record(0, 0, [0, 0], 0, [name.as_bytes(), &fields, b""]);
        }
        std::fs::write(&path, zip.done()).expect("write");
        let (app, of_app) = peak_above_start(|| analyze(id, &[&path]));
        let (file, at_once) = peak_above_start(|| analyze_file_json(id, &path));
        let (_, paged) = peak_above_start(|| page_issues(id, &path));
        println!("{notes} notes: app {of_app}, file {at_once}, pages {paged}, {app}");
        let most = of_app.max(at_once).max(paged);
        let said = app["issues"].to_string().contains("\"zip_limit\"");
        let read = app["dex_bytes"] == size;
        if most > (224 * MIB) as usize || said != refused || read == refused {
            wrong.push(format!("{notes} notes: {most} {app} {}", file["issues"]));
        }
    }
    scan_close(id).expect("close");
    let _ = std::fs::remove_file(&path);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The issues of all the pages of a file.
fn page_issues(id: i64, path: &std::path::Path) -> Vec<String> {
    use korin_jni::api::analyze_file_page;
    let file = std::fs::File::open(path).expect("open");
    let (mut cursor, mut issues) = (None::<String>, Vec::new());
    loop {
        let at = cursor.as_deref();
        let reply = analyze_file_page(id, file.as_fd(), at.unwrap_or(""), 3_000, 900_000);
        let page = korin_core::scan::parse_page(&reply.expect("page"), at).expect("valid");
        issues.extend(page.file.issues);
        match page.next {
            Some(next) => cursor = Some(next),
            None => return issues,
        }
    }
}

/// Over 256 MiB the structure is not read at all: `structure_too_large`,
/// under 1 MiB of heap.
#[test]
fn analyze_fd_300mib_reads_nothing_peak_under_1mib() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-300-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("big.zip");
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(LARGE_FILE))
        .expect("sparse file");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (v, peak) = peak_above_start(|| analyze_file_json(id, &path));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        v["issues"],
        serde_json::json!(["structure_too_large"]),
        "{v}"
    );
    assert_eq!(v["entries"], serde_json::json!([]), "{v}");
    assert!(peak < MIB as usize, "peak {peak} bytes");
}

/// `nativeHashFd` hashes with constant memory (one 64 KiB buffer).
#[test]
fn hash_fd_constant_memory() {
    let _m = measuring();
    let dir = std::env::temp_dir().join(format!("korin-jni-alloc-hfd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("big.bin");
    let size = 64 * MIB;
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(size))
        .expect("sparse file");
    let file = std::fs::File::open(&path).expect("open");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (json, peak) = peak_above_start(|| hash_fd(id, file.as_fd(), 120_000));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    let v: serde_json::Value = serde_json::from_str(&json.expect("hash")).expect("json");
    assert_eq!(v["sha256"], zeros_sha(size).as_str(), "{v}");
    assert_eq!(v["size"], size);
    assert!(peak < MIB as usize, "peak {peak} bytes");
}

/// [N18] Validating a 256 KiB file reply (the cap), valid or not, stays
/// under 4 MiB.
#[test]
fn parse_256k_file_reply_peak_under_4mib() {
    let _m = measuring();
    let head = br#"{"v":1,"kind":"file","analyzer":6,"format":"zip","findings":[],"apk":null,"issues":[],"entries":["#;
    // Valid: as many entries with an empty path as fit.
    let one = format!(r#"{{"path":"","sha256":"{}"}}"#, "0".repeat(64));
    let mut valid = head.to_vec();
    let mut n = 0;
    while valid.len() + one.len() + 3 < MAX_REPLY_BYTES && n < 10_000 {
        if n > 0 {
            valid.push(b',');
        }
        valid.extend_from_slice(one.as_bytes());
        n += 1;
    }
    valid.extend_from_slice(b"]}");
    // Valid: one entry with a 4096-byte path, padded with spaces to the cap.
    let mut padded = head.to_vec();
    padded.extend_from_slice(
        format!(
            r#"{{"path":"{}","sha256":"{}"}}]}}"#,
            "p".repeat(4096),
            "0".repeat(64)
        )
        .as_bytes(),
    );
    padded.resize(MAX_REPLY_BYTES, b' ');
    // Invalid: one path of almost 256 KiB.
    let mut long = head.to_vec();
    long.extend_from_slice(br#"{"path":""#);
    long.resize(MAX_REPLY_BYTES - 80, b'a');
    long.extend_from_slice(format!(r#"","sha256":"{}"}}]}}"#, "0".repeat(64)).as_bytes());
    // Invalid: as many tiny entries as fit (the list stops at 10 001).
    let mut many = head.to_vec();
    let tiny = br#"{"path":"","sha256":""}"#;
    while many.len() + tiny.len() + 3 < MAX_REPLY_BYTES {
        if many.len() > head.len() {
            many.push(b',');
        }
        many.extend_from_slice(tiny);
    }
    many.extend_from_slice(b"]}");
    for (name, bytes, ok) in [
        ("valid", &valid, true),
        ("padded", &padded, true),
        ("long", &long, false),
        ("many", &many, false),
    ] {
        assert!(bytes.len() <= MAX_REPLY_BYTES, "{name}: {}", bytes.len());
        let (r, peak) = peak_above_start(|| parse_analysis(bytes, "file"));
        assert_eq!(r.is_ok(), ok, "{name}: {r:?}");
        assert!(peak < PARSE_MEMORY, "{name}: peak {peak} bytes");
        let (r, peak) = peak_above_start(|| parse_reply(bytes, ReplyKind::File));
        assert_eq!(r.is_ok(), ok, "{name}");
        assert!(peak < PARSE_MEMORY, "{name}: peak {peak} bytes");
    }
}
