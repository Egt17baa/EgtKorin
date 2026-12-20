// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The link, message and QR checker (spec 5c). It never opens, visits, downloads or resolves what it
//! checks: everything here works on the text it is given.
//!
//! - [`limits`]: the bounds every input is held to ([`CheckLimits`]).
//! - [`url`]: the bounded, WHATWG-style URL and host parser ([`parse_url`], [`parse_host`]).

pub mod limits;
pub mod url;

pub use limits::CheckLimits;
pub use url::{
    DangerousScheme, Host, HostKind, ParsedUrl, Scheme, UrlError, parse_host, parse_url,
};
