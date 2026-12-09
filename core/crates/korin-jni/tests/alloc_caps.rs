// SPDX-License-Identifier: Apache-2.0
//! The size gates of `korin_jni::api` reject oversized input before doing
//! any work that allocates in proportion to it (P4 of the Plan 3 Rust audit).
//!
//! It also checks that an app scan hashes a large file with constant memory
//! (Plan 5a, review point 1: games with multi-GB splits).
//!
//! Its own test binary because the counting `#[global_allocator]` is per
//! binary; the tests run one at a time ([`measuring`]) so no other test
//! thread allocates while a measurement is running.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[path = "support/apk.rs"]
mod apk;
#[path = "../../korin-core/tests/support/dex.rs"]
mod dex;

use korin_jni::api::{
    MAX_LIST_BYTES, MAX_MANIFEST_BYTES, check_list_reader, check_list_size, scan_app, scan_close,
    scan_open, verify_manifest,
};

/// Wraps the system allocator, adds up the bytes requested and keeps the
/// live bytes and their peak. While [`failing_large`] is running, it also
/// fails (returns null for) large requests, as a full or fragmented address
/// space would.
struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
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

fn grew(size: usize) {
    ALLOCATED.fetch_add(size, Ordering::Relaxed);
    let now = LIVE.fetch_add(size, Ordering::Relaxed).wrapping_add(size);
    PEAK.fetch_max(now, Ordering::Relaxed);
}

fn shrank(size: usize) {
    LIVE.fetch_sub(size, Ordering::Relaxed);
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

/// Bytes allocated while running `f`.
fn allocated_by<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATED.load(Ordering::Relaxed);
    let out = f();
    (out, ALLOCATED.load(Ordering::Relaxed) - before)
}

/// Serialises the tests of this binary: a measurement sees only its own
/// allocations.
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

/// Highest live bytes above the starting point while running `f`.
fn peak_above_start<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let start = LIVE.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let out = f();
    (out, PEAK.load(Ordering::Relaxed) - start)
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
    let (json, peak) = peak_above_start(|| scan_app(id, &[&p], true));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    let v: serde_json::Value = serde_json::from_str(&json.expect("scan")).expect("json");
    assert_eq!(v["files"][0]["size"], LARGE_FILE);
    assert!(v["files"][0]["sha256"].is_string(), "{v}");
    // Not a ZIP: the tracker phase reads its end only, and says so.
    assert_eq!(v["tracker_issues"], serde_json::json!(["not_zip"]));
    assert!(peak < CONSTANT_MEMORY, "peak {peak} bytes");
}

/// Task 17 A1 (Rust I1): a central directory over the 32 MiB default is
/// refused before the ZIP reader parses it (which would hold all of it in
/// memory), and the file keeps its hash. Through the same `scan_app` that
/// `nativeScanApp` calls: the JSON carries the hash and the issue.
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
    let (json, peak) = peak_above_start(|| scan_app(id, &[&p], true));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    let v: serde_json::Value = serde_json::from_str(&json.expect("scan")).expect("json");
    assert_eq!(v["files"][0]["sha256"], sha.as_str(), "{v}");
    assert_eq!(v["files"][0]["issue"], serde_json::Value::Null, "{v}");
    assert_eq!(v["tracker_issues"], serde_json::json!(["zip_limit"]));
    assert_eq!(v["trackers"], serde_json::json!([]));
    assert!(peak < CONSTANT_MEMORY, "peak {peak} bytes");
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
    let normal = scan_app(id, &[&p], true).expect("scan");
    let failing = failing_large(LARGE, 0, || scan_app(id, &[&p], true));
    scan_close(id).expect("close");
    let _ = std::fs::remove_dir_all(&dir);
    let v: serde_json::Value = serde_json::from_str(&normal).expect("json");
    assert_eq!(v["trackers"], serde_json::json!(["fake"]), "{v}");
    assert_eq!(v["tracker_issues"], serde_json::json!([]), "{v}");
    let v: serde_json::Value = serde_json::from_str(&failing.expect("scan")).expect("json");
    assert_eq!(v["files"][0]["sha256"], sha.as_str(), "{v}");
    assert_eq!(
        v["tracker_issues"],
        serde_json::json!(["dex_too_large"]),
        "{v}"
    );
    assert_eq!(v["trackers"], serde_json::json!([]), "{v}");
}

/// Task 17 A2 (Rust M3): a hash list whose parsed copy cannot be reserved
/// (after its bytes were read, which is the first large request) is an
/// error, not a process abort. No `HashSetError` variant is an I/O error,
/// so it is reported as an invalid list, with the message of `TooLarge`.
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
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        r.expect_err("no memory for the list"),
        format!("invalid list {path:?}: set has more than u32::MAX hashes")
    );
}
