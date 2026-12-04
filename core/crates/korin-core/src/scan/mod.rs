// SPDX-License-Identifier: Apache-2.0
//! Scanning helpers: bounded inspection of untrusted containers.

pub mod archive;

pub use archive::{Entry, Limits, Walk, walk_zip};
