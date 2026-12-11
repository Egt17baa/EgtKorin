// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! The DNS filter's upstream forwarder driven by arbitrary operations (forward, reply, expire,
//! set_upstreams, fail_slot) with real loopback sockets and a virtual clock; `forwarder_ops`
//! asserts the forwarder's invariants after each one (see `korin_core::tunnel::forwarder_ops`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    korin_core::tunnel::forwarder_ops(data);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = data;
});
