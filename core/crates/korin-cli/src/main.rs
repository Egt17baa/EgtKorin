// SPDX-License-Identifier: Apache-2.0
//! EgtKorin command-line tool.
#![forbid(unsafe_code)]

use korin_core::filter::DomainSet;
use korin_core::hashset::{HashSet256, parse_hash_lines};
use korin_core::lists::{ListFormat, parse_list};
use std::process::ExitCode;

const USAGE: &str = "usage: korin --version\n       korin lists compile --format <hosts|domains|adblock> --out <file.kfl> <input>...\n       korin hashes compile --out <file.khs> <input>...";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("korin {}", korin_core::VERSION);
            ExitCode::SUCCESS
        }
        Some("lists") if args.get(1).map(String::as_str) == Some("compile") => {
            match compile(&args[2..]) {
                Ok(line) => {
                    println!("{line}");
                    ExitCode::SUCCESS
                }
                Err(msg) => fail(&msg),
            }
        }
        Some("hashes") if args.get(1).map(String::as_str) == Some("compile") => {
            match compile_hashes(&args[2..]) {
                Ok(line) => {
                    println!("{line}");
                    ExitCode::SUCCESS
                }
                Err(msg) => fail(&msg),
            }
        }
        _ => fail("unknown or missing command"),
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("error: {msg}\n{USAGE}");
    ExitCode::from(2)
}

fn compile(args: &[String]) -> Result<String, String> {
    let mut format = None;
    let mut out = None;
    let mut inputs = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--format" => {
                let v = it.next().ok_or("--format needs a value")?;
                format = Some(match v.as_str() {
                    "hosts" => ListFormat::Hosts,
                    "domains" => ListFormat::Domains,
                    "adblock" => ListFormat::Adblock,
                    other => return Err(format!("unknown format: {other}")),
                });
            }
            "--out" => out = Some(it.next().ok_or("--out needs a value")?),
            s if s.starts_with("--") => return Err(format!("unknown option: {s}")),
            _ => inputs.push(arg),
        }
    }
    let format = format.ok_or("missing --format")?;
    let out = out.ok_or("missing --out")?;
    if inputs.is_empty() {
        return Err("no input files".into());
    }

    let mut all = Vec::new();
    let mut skipped = 0;
    for path in inputs {
        let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let text = String::from_utf8(bytes).map_err(|_| format!("{path}: not valid UTF-8"))?;
        let report = parse_list(&text, format);
        skipped += report.skipped;
        all.extend(report.domains);
    }
    let set = DomainSet::build(all);
    std::fs::write(out, set.to_bytes()).map_err(|e| format!("cannot write {out}: {e}"))?;
    Ok(format!("domains={} skipped={skipped}", set.len()))
}

fn compile_hashes(args: &[String]) -> Result<String, String> {
    let mut out = None;
    let mut inputs = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--out" => out = Some(it.next().ok_or("--out needs a value")?),
            s if s.starts_with("--") => return Err(format!("unknown option: {s}")),
            _ => inputs.push(arg),
        }
    }
    let out = out.ok_or("missing --out")?;
    if inputs.is_empty() {
        return Err("no input files".into());
    }

    let mut all = Vec::new();
    let mut skipped = 0;
    for path in inputs {
        let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let text = String::from_utf8(bytes).map_err(|_| format!("{path}: not valid UTF-8"))?;
        let (hashes, s) = parse_hash_lines(&text);
        skipped += s;
        all.extend(hashes);
    }
    let set = HashSet256::build(all);
    std::fs::write(out, set.to_bytes()).map_err(|e| format!("cannot write {out}: {e}"))?;
    Ok(format!("hashes={} skipped={skipped}", set.len()))
}
