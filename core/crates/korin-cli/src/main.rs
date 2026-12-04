// SPDX-License-Identifier: Apache-2.0
//! EgtKorin command-line tool.
#![forbid(unsafe_code)]

use korin_core::filter::DomainSet;
use korin_core::hashset::{HashSet256, parse_hash_lines};
use korin_core::lists::{ListFormat, parse_list};
use korin_core::manifest::{generate_keypair, sign_manifest, verify_manifest};
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: korin --version\n       korin lists compile --format <hosts|domains|adblock> --out <file.kfl> <input>...\n       korin hashes compile --out <file.khs> <input>...\n       korin keygen --public <out.pub> --secret <out.key>\n       korin manifest sign --secret <key> --out <m.sig> <manifest.json>\n       korin manifest verify --public <pub> --sig <m.sig> <manifest.json>";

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
        Some("keygen") => match keygen(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => fail(&msg),
        },
        Some("manifest") if args.get(1).map(String::as_str) == Some("sign") => {
            match manifest_sign(&args[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(msg) => fail(&msg),
            }
        }
        Some("manifest") if args.get(1).map(String::as_str) == Some("verify") => {
            match manifest_verify(&args[2..]) {
                Ok(Verdict::Ok(line)) => {
                    println!("{line}");
                    ExitCode::SUCCESS
                }
                Ok(Verdict::Rejected(msg)) => {
                    eprintln!("error: {msg}");
                    ExitCode::from(1)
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

/// Parses `--name value` options (each exactly once) plus one positional argument.
fn parse_opts<'a>(
    args: &'a [String],
    names: &[&str],
    positional: bool,
) -> Result<(Vec<&'a str>, Option<&'a str>), String> {
    let mut vals: Vec<Option<&str>> = vec![None; names.len()];
    let mut pos = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if let Some(i) = names.iter().position(|n| *n == arg) {
            let v = it.next().ok_or(format!("{arg} needs a value"))?;
            if vals[i].replace(v).is_some() {
                return Err(format!("{arg} given twice"));
            }
        } else if arg.starts_with("--") {
            return Err(format!("unknown option: {arg}"));
        } else if positional && pos.is_none() {
            pos = Some(arg.as_str());
        } else {
            return Err(format!("unexpected argument: {arg}"));
        }
    }
    let vals = names
        .iter()
        .zip(vals)
        .map(|(n, v)| v.ok_or(format!("missing {n}")))
        .collect::<Result<Vec<_>, _>>()?;
    if positional && pos.is_none() {
        return Err("missing input file".into());
    }
    Ok((vals, pos))
}

fn create_new(path: &str, secret: bool) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let _ = secret;
    opts.open(path)
        .map_err(|e| format!("cannot create {path}: {e}"))
}

fn keygen(args: &[String]) -> Result<(), String> {
    let (v, _) = parse_opts(args, &["--public", "--secret"], false)?;
    let (pub_path, sec_path) = (v[0], v[1]);
    let (pk, sk) = generate_keypair();
    let mut pub_file = create_new(pub_path, false)?;
    let mut sec_file = match create_new(sec_path, true) {
        Ok(f) => f,
        Err(e) => {
            let _ = std::fs::remove_file(pub_path);
            return Err(e);
        }
    };
    let res = writeln!(pub_file, "{}", hex::encode(pk))
        .map_err(|e| format!("cannot write {pub_path}: {e}"))
        .and_then(|()| {
            writeln!(sec_file, "{}", hex::encode(sk))
                .map_err(|e| format!("cannot write {sec_path}: {e}"))
        });
    if res.is_err() {
        let _ = std::fs::remove_file(pub_path);
        let _ = std::fs::remove_file(sec_path);
    }
    res
}

fn read_hex_key<const N: usize>(path: &str) -> Result<[u8; N], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{path}: not valid UTF-8"))?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    let raw = hex::decode(text).map_err(|_| format!("{path}: not valid hex"))?;
    raw.try_into()
        .map_err(|_| format!("{path}: wrong key length (expected {N} bytes)"))
}

fn manifest_sign(args: &[String]) -> Result<(), String> {
    let (v, input) = parse_opts(args, &["--secret", "--out"], true)?;
    let input = input.ok_or("missing input file")?;
    let sk: [u8; 64] = read_hex_key(v[0])?;
    let bytes = std::fs::read(input).map_err(|e| format!("cannot read {input}: {e}"))?;
    let sig = sign_manifest(&bytes, &sk);
    std::fs::write(v[1], sig).map_err(|e| format!("cannot write {}: {e}", v[1]))
}

enum Verdict {
    Ok(String),
    Rejected(String),
}

fn manifest_verify(args: &[String]) -> Result<Verdict, String> {
    let (v, input) = parse_opts(args, &["--public", "--sig"], true)?;
    let input = input.ok_or("missing input file")?;
    let pk: [u8; 32] = read_hex_key(v[0])?;
    let sig = std::fs::read(v[1]).map_err(|e| format!("cannot read {}: {e}", v[1]))?;
    let bytes = std::fs::read(input).map_err(|e| format!("cannot read {input}: {e}"))?;
    Ok(match verify_manifest(&bytes, &sig, &pk) {
        Ok(m) => Verdict::Ok(format!("OK lists={}", m.lists.len())),
        Err(e) => Verdict::Rejected(e.to_string()),
    })
}
