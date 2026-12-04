// SPDX-License-Identifier: Apache-2.0
//! EgtKorin core library.
#![forbid(unsafe_code)]

pub mod dns;
pub mod domain;
pub mod filter;
pub mod hashset;
pub mod lists;
pub mod manifest;
pub mod scan;
pub mod siphash;

/// Version of the core library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!super::VERSION.is_empty());
    }
}
