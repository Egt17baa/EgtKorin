// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! EgtKorin core library.
#![forbid(unsafe_code)]

pub mod check;
pub mod dns;
pub mod domain;
pub mod filter;
pub mod fs;
pub mod hashset;
pub mod lists;
pub mod manifest;
pub mod scan;
pub mod siphash;
pub mod strict_json;
pub mod tunnel;

// Types shared across threads by the JNI layer must stay `Send + Sync`; a field that breaks this
// (an `Rc`, a `Cell`, a raw pointer) fails the build here instead of at the JNI boundary.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<check::CheckLists>();
    assert_send_sync::<dns::DnsEngine>();
    assert_send_sync::<filter::DomainSet>();
    assert_send_sync::<hashset::HashSet256>();
    assert_send_sync::<scan::TrackerDb>();
};

// The JNI layer keeps filter handles in a registry shared by every JVM thread.
#[cfg(any(target_os = "linux", target_os = "android"))]
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<tunnel::FilterHandle>();
};

/// Version of the core library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!super::VERSION.is_empty());
    }
}
