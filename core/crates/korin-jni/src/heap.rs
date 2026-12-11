// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Live and peak bytes of the Rust heap of `libkorin_jni.so`, counted by its global allocator.
//!
//! [`Counting`] wraps the system allocator (`malloc`/`free` of bionic) and only adds two relaxed
//! atomic updates per call, so the app can tell the engine's own memory apart from the rest of the
//! process (the ART runtime and the Java side also use `malloc`, so `Debug.getNativeHeapAllocatedSize`
//! cannot). Test builds only: feature `heap-stats` (the debug APK; never release or prueba), and
//! the global allocator on Android only (`lib.rs`); on the host the counters stay at 0. The counters are statistics: relaxed ordering is enough, and nothing reads them to decide
//! anything inside the engine.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, counting the bytes it hands out ([`live_bytes`], [`take_peak_bytes`]).
pub struct Counting;

fn grew(size: usize) {
    let now = LIVE.fetch_add(size, Ordering::Relaxed).wrapping_add(size);
    if now > PEAK.load(Ordering::Relaxed) {
        PEAK.fetch_max(now, Ordering::Relaxed);
    }
}

fn shrank(size: usize) {
    // Saturating: a block allocated before the counter started (or freed by another allocator's
    // accounting) must not wrap the statistic around to an absurd value.
    let _ = LIVE.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(size))
    });
}

// SAFETY: every method forwards its arguments unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the only addition is counter arithmetic on atomics, which neither
// allocates nor touches the returned memory. A failed call (null) changes no counter.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` (non-zero size) is passed on unchanged.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as in `alloc`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was returned by this allocator (that is, by `System`) with `layout`.
        unsafe { System.dealloc(ptr, layout) };
        shrank(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract for `realloc` is passed on unchanged.
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            // On failure the old block stays allocated: the counters stay too.
            shrank(layout.size());
            grew(new_size);
        }
        new
    }
}

/// Bytes allocated through the Rust heap right now.
#[must_use]
pub fn live_bytes() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// The highest [`live_bytes`] since the previous call (or since the library was loaded); the peak
/// then restarts from the current live bytes.
#[must_use]
pub fn take_peak_bytes() -> usize {
    let live = LIVE.load(Ordering::Relaxed);
    PEAK.swap(live, Ordering::Relaxed).max(live)
}

#[cfg(test)]
mod tests {
    use super::{Counting, live_bytes, take_peak_bytes};
    use std::alloc::{GlobalAlloc, Layout};

    // Host tests: `Counting` is not the global allocator there (see `lib.rs`), so only the calls
    // below move the counters and the figures are exact.
    #[test]
    fn counts_alloc_realloc_and_dealloc_and_keeps_the_peak() {
        let a = Counting;
        let base = live_bytes();
        let _ = take_peak_bytes();
        let small = Layout::from_size_align(1000, 8).unwrap();
        // SAFETY: non-zero size; every block is freed below with the layout it has then.
        unsafe {
            let p = a.alloc(small);
            assert!(!p.is_null());
            assert_eq!(live_bytes(), base + 1000);
            let q = a.realloc(p, small, 5000);
            assert!(!q.is_null());
            assert_eq!(live_bytes(), base + 5000);
            let z = a.alloc_zeroed(small);
            assert!(!z.is_null());
            assert_eq!(live_bytes(), base + 6000);
            a.dealloc(z, small);
            a.dealloc(q, Layout::from_size_align(5000, 8).unwrap());
        }
        assert_eq!(live_bytes(), base);
        assert_eq!(take_peak_bytes(), base + 6000);
        // The peak restarted from the live bytes.
        assert_eq!(take_peak_bytes(), base);
    }
}
