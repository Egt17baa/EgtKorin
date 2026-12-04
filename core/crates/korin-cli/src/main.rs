// SPDX-License-Identifier: Apache-2.0
//! EgtKorin command-line tool.
#![forbid(unsafe_code)]

fn main() {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        Some("--version") => println!("korin {}", korin_core::VERSION),
        _ => eprintln!("usage: korin --version"),
    }
}
