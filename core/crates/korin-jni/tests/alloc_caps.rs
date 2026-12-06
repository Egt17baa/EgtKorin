// SPDX-License-Identifier: Apache-2.0
//! The size gates of `korin_jni::api` reject oversized input before doing
//! any work that allocates in proportion to it (P4 of the Plan 3 Rust audit).
//!
//! Its own test binary because the counting `#[global_allocator]` is per
//! binary, and a single `#[test]` so no other test thread allocates while a
//! measurement is running.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use korin_jni::api::{
    MAX_LIST_BYTES, MAX_MANIFEST_BYTES, check_list_reader, check_list_size, verify_manifest,
};

/// Wraps the system allocator and adds up the bytes requested.
struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards to `System` with the caller's arguments
// unchanged, so `System`'s guarantees carry over; the counter has no effect
// on the returned memory.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as the caller's (non-zero size layout).
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated by `System` (via `alloc` above) with
        // this `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: forwarded unchanged; `ptr`/`layout` come from `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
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

/// Only the error `String` (a few dozen bytes) may be allocated.
const MESSAGE_ONLY: usize = 64;

#[test]
fn size_gates_reject_before_allocating() {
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
