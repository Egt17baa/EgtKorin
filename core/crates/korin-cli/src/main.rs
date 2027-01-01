// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! EgtKorin command-line tool.
#![forbid(unsafe_code)]

mod build;

use korin_core::filter::DomainSet;
use korin_core::hashset::{HashSet256, parse_hash_lines};
use korin_core::lists::{ListFormat, parse_list};
use korin_core::manifest::{
    ListKind, generate_keypair, sign_manifest, validate_manifest_json, verify_manifest,
};
use korin_core::scan::{Limits, ScanContext, TrackerDb, Verdict as ScanVerdict, scan_path};
use std::io::{Read, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: korin --version\n       korin lists compile --format <hosts|domains|adblock> --out <file.kfl> <input>...\n       korin lists build --sources <sources.json> --downloads <dir> --own <dir> [--own <shorteners|hosting>=<file>]... [--own-exact <shorteners|hosting>=<file>]... [--caution-exclude <file>] --never-block <file> --restricted <file> --false-positives <file> --exact-user-content <file> --brands <marcas.json> --tenancy <file> --ads-trackers-exceptions <file> (--popularity <file> --popularity-format crux-csv --popularity-top <n> --popularity-expected <n> --popularity-month <YYYY-MM> --popularity-max-age-days <n> --popularity-canaries <file> | --popularity-pending) --out <dir> --generated-at <YYYY-MM-DDTHH:MM:SSZ> [--previous <manifest.json> --previous-sources <build.out> [--previous-dir <dir>]] [--min-ratio <0..1>] [--hashes-allow <file>] [--source-min-ratio <0..1>] [--source-min-entries <n>] [--max-excluded-ratio <0..1>] [--max-skipped-ratio <0..1>] [--hold <id>:<licence|gone|unverified|stale|stale_unknown|exclude_unreadable|unreachable>]... [--fp-report <file>] [--previous-counts <source-counts.json>] [--dump-entries <dir>] [--public-test-certificates <file>]\n       korin hashes compile --out <file.khs> <input>...\n       korin keygen --public <out.pub> --secret <out.key>\n       korin manifest sign --secret <key> --out <m.sig> <manifest.json>\n       korin manifest verify --public <pub> --sig <m.sig> <manifest.json>\n       korin manifest check <manifest.json> --max-future-hours <n>\n       korin scan --hashes <file.khs> [--trackers <trackers.json>] [--max-full-scan <bytes>] <path>...";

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
        Some("lists") if args.get(1).map(String::as_str) == Some("build") => {
            match build::run(&args[2..]) {
                Ok(output) => {
                    for r in output.lists {
                        println!("{r}");
                    }
                    for r in output.sources {
                        println!("{r}");
                    }
                    for r in output.fp {
                        println!("{r}");
                    }
                    for line in output.holds {
                        println!("{line}");
                    }
                    for line in output.stalkerware {
                        println!("{line}");
                    }
                    for line in output.retirada {
                        println!("{line}");
                    }
                    for line in output.popularity {
                        println!("{line}");
                    }
                    // Last line: publish_lists.py publishes only a build that says `publishable true`.
                    println!("publishable {}", output.publishable);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {}", e.message());
                    if matches!(e, build::BuildError::Usage(_)) {
                        eprintln!("{USAGE}");
                    }
                    ExitCode::from(e.exit_code())
                }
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
        Some("manifest") if args.get(1).map(String::as_str) == Some("check") => {
            match manifest_check(&args[2..]) {
                Ok(Verdict::Ok(line)) => {
                    println!("{line}");
                    ExitCode::SUCCESS
                }
                Ok(Verdict::Rejected(msg)) => {
                    eprintln!("error: {msg}");
                    ExitCode::from(2)
                }
                Err(msg) => fail(&msg),
            }
        }
        Some("scan") => scan(&args[1..]),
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
    let set = DomainSet::build(all).map_err(|e| format!("cannot build domain set: {e}"))?;
    let bytes = set
        .to_bytes()
        .map_err(|e| format!("cannot serialise: {e}"))?;
    std::fs::write(out, bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
    let (exact, suffix) = set.kind_counts();
    Ok(format!(
        "domains={} exact={exact} suffix={suffix} skipped={skipped}",
        set.len()
    ))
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
    let bytes = set
        .to_bytes()
        .map_err(|e| format!("cannot serialise: {e}"))?;
    std::fs::write(out, bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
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

/// Directory holding `path` (`.` for a bare file name).
fn parent_dir(path: &str) -> &std::path::Path {
    match std::path::Path::new(path).parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    }
}

/// Flushes the directory holding `path` to stable storage, so that a newly
/// created file survives a power loss (Unix; a no-op elsewhere).
#[cfg(unix)]
fn sync_parent_dir(path: &str) -> Result<(), String> {
    let dir = parent_dir(path);
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("cannot sync directory {}: {e}", dir.display()))
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &str) -> Result<(), String> {
    Ok(())
}

fn keygen(args: &[String]) -> Result<(), String> {
    let (v, _) = parse_opts(args, &["--public", "--secret"], false)?;
    let (pub_path, sec_path) = (v[0], v[1]);
    let (pk, mut seed) = generate_keypair();
    let mut pub_file = create_new(pub_path, false)?;
    let mut sec_file = match create_new(sec_path, true) {
        Ok(f) => f,
        Err(e) => {
            let _ = std::fs::remove_file(pub_path);
            return Err(e);
        }
    };
    let mut line = hex::encode(seed);
    seed.fill(0);
    line.push('\n');
    let res = writeln!(pub_file, "{}", hex::encode(pk))
        .map_err(|e| format!("cannot write {pub_path}: {e}"))
        .and_then(|()| {
            // Flush both files to stable storage before reporting success: the
            // public key may be published right away, and a power loss must
            // not leave an empty or partial secret behind it.
            pub_file
                .sync_all()
                .map_err(|e| format!("cannot write {pub_path}: {e}"))
        })
        .and_then(|()| {
            sec_file
                .write_all(line.as_bytes())
                .and_then(|()| sec_file.sync_all())
                .map_err(|e| format!("cannot write {sec_path}: {e}"))
        });
    // Overwrite the in-memory copy of the secret before it is dropped.
    let mut bytes = line.into_bytes();
    bytes.fill(0);
    // The files' own fsync does not persist their directory entries.
    let res = res.and_then(|()| sync_parent_dir(pub_path)).and_then(|()| {
        if parent_dir(sec_path) == parent_dir(pub_path) {
            Ok(())
        } else {
            sync_parent_dir(sec_path)
        }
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

/// Refuses a secret key file that group or others can access (Unix only).
/// Checked on the open handle, so the file read is the file checked.
#[cfg(unix)]
fn check_secret_mode(path: &str, file: &std::fs::File) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .map_err(|e| format!("cannot read {path}: {e}"))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{path}: secret key file is accessible by group or others (mode {:o}); \
             run `chmod 600 {path}` and check it was not exposed",
            mode & 0o777
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_secret_mode(_path: &str, _file: &std::fs::File) -> Result<(), String> {
    Ok(())
}

/// Reads the secret key file: exactly 64 hex characters (the 32-byte seed),
/// optionally followed by one newline. On Unix the file must not be
/// accessible by group or others. Buffers holding the secret are
/// overwritten before returning.
fn read_seed(path: &str) -> Result<[u8; 32], String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    check_secret_mode(path, &file)?;
    let mut bytes = Vec::with_capacity(128);
    std::io::Read::read_to_end(&mut file, &mut bytes)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    let text = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let text = text.strip_suffix(b"\r").unwrap_or(text);
    let mut seed = [0u8; 32];
    let res = if text.len() == 64 && hex::decode_to_slice(text, &mut seed).is_ok() {
        Ok(seed)
    } else {
        Err(format!(
            "{path}: secret key must be exactly 64 hex characters (32-byte seed)"
        ))
    };
    bytes.fill(0);
    if res.is_err() {
        seed.fill(0);
    }
    res
}

/// Writes `data` to a temporary file next to `dest`, then renames it over
/// `dest`, so a reader never sees a partial signature.
fn write_atomic(dest: &str, data: &[u8]) -> Result<(), String> {
    let dest_path = std::path::Path::new(dest);
    let dir = parent_dir(dest);
    let name = dest_path
        .file_name()
        .ok_or_else(|| format!("invalid output path {dest}"))?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp{}", std::process::id()));
    let tmp_str = tmp.to_string_lossy().into_owned();
    let mut f = create_new(&tmp_str, false)?;
    let res = f
        .write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {tmp_str}: {e}"))
        .and_then(|()| {
            drop(f);
            std::fs::rename(&tmp, dest_path).map_err(|e| format!("cannot write {dest}: {e}"))
        });
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn manifest_sign(args: &[String]) -> Result<(), String> {
    let (v, input) = parse_opts(args, &["--secret", "--out"], true)?;
    let input = input.ok_or("missing input file")?;
    let mut seed = read_seed(v[0])?;
    let bytes = std::fs::read(input).map_err(|e| format!("cannot read {input}: {e}"))?;
    let res = validate_manifest_json(&bytes)
        .map_err(|e| format!("{input}: {e}"))
        .and_then(|_| sign_manifest(&bytes, &seed).map_err(|e| format!("signing failed: {e}")));
    seed.fill(0);
    write_atomic(v[1], &res?)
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

/// Cap on the manifest read by `manifest check` (the sign job's own cap).
const MAX_MANIFEST_BYTES: u64 = 1 << 20;

/// `korin manifest check <manifest.json> --max-future-hours <n>`: the
/// pre-signing check of the lists workflow. Accepts only what `lists build`
/// produces: a valid manifest (`format` 1, known fields, a published `kind`
/// only, so never `exclude` nor a kind this version does not know, in `lists` or in `incomplete`), at least
/// one list, `id` = `kind`, file name `<kind>-<first 16 hex of sha256>.kfl`
/// (`.khs` for `hashes`, `.kps` for `psl`), and
/// `generated_at` at most `n` hours after the current time.
fn manifest_check(args: &[String]) -> Result<Verdict, String> {
    let (v, input) = parse_opts(args, &["--max-future-hours"], true)?;
    let input = input.ok_or("missing input file")?;
    let hours: i64 = v[0]
        .parse::<u32>()
        .map_err(|_| format!("invalid --max-future-hours: {}", v[0]))?
        .into();
    let mut bytes = Vec::new();
    std::fs::File::open(input)
        .and_then(|f| f.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read {input}: {e}"))?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Ok(Verdict::Rejected(format!(
            "{input}: larger than {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    let m = match validate_manifest_json(&bytes) {
        Ok(m) => m,
        Err(e) => return Ok(Verdict::Rejected(format!("{input}: {e}"))),
    };
    if m.lists.is_empty() {
        return Ok(Verdict::Rejected(format!("{input}: no lists")));
    }
    // `lists build` writes only kinds it knows: an entry this version would ignore is not signed.
    if m.ignored > 0 {
        return Ok(Verdict::Rejected(format!(
            "{input}: {} list(s) of an unknown kind",
            m.ignored
        )));
    }
    if m.incomplete_ignored > 0 {
        return Ok(Verdict::Rejected(format!(
            "{input}: {} incomplete kind(s) of an unknown name",
            m.incomplete_ignored
        )));
    }
    if m.carried_ignored > 0 {
        return Ok(Verdict::Rejected(format!(
            "{input}: {} carried kind(s) of an unknown name",
            m.carried_ignored
        )));
    }
    for l in &m.lists {
        let kind = build::kind_name(l.kind);
        let ext = match l.kind {
            ListKind::Hashes | ListKind::Stalkerware => "khs",
            ListKind::Psl => "kps",
            _ => "kfl",
        };
        let want = format!("{kind}-{}.{ext}", l.sha256.get(..16).unwrap_or_default());
        if l.id != kind || l.file != want {
            return Ok(Verdict::Rejected(format!(
                "{input}: list {:?} must have id {kind:?} and file {want:?}",
                l.id
            )));
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is before 1970".to_owned())?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| "system clock out of range".to_owned())?;
    let at = m.generated_at_unix().unwrap_or(i64::MAX);
    if at > now.saturating_add(hours * 3600) {
        return Ok(Verdict::Rejected(format!(
            "{input}: generated_at {} is more than {hours} h in the future",
            m.generated_at
        )));
    }
    Ok(Verdict::Ok(format!(
        "OK lists={} generated_at={}",
        m.lists.len(),
        m.generated_at
    )))
}

const DEFAULT_MAX_FULL_SCAN: u64 = 268_435_456;
const EMPTY_TRACKERS: &str = r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#;

struct ScanArgs<'a> {
    hashes: &'a str,
    trackers: Option<&'a str>,
    max_full_scan: u64,
    paths: Vec<&'a str>,
}

fn parse_scan_args(args: &[String]) -> Result<ScanArgs<'_>, String> {
    let mut hashes = None;
    let mut trackers = None;
    let mut max_full_scan = None;
    let mut paths = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--hashes" => {
                let v = it.next().ok_or("--hashes needs a value")?;
                if hashes.replace(v.as_str()).is_some() {
                    return Err("--hashes given twice".into());
                }
            }
            "--trackers" => {
                let v = it.next().ok_or("--trackers needs a value")?;
                if trackers.replace(v.as_str()).is_some() {
                    return Err("--trackers given twice".into());
                }
            }
            "--max-full-scan" => {
                let v = it.next().ok_or("--max-full-scan needs a value")?;
                let n: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --max-full-scan: {v}"))?;
                if max_full_scan.replace(n).is_some() {
                    return Err("--max-full-scan given twice".into());
                }
            }
            s if s.starts_with("--") => return Err(format!("unknown option: {s}")),
            _ => paths.push(arg.as_str()),
        }
    }
    if paths.is_empty() {
        return Err("no input paths".into());
    }
    Ok(ScanArgs {
        hashes: hashes.ok_or("missing --hashes")?,
        trackers,
        max_full_scan: max_full_scan.unwrap_or(DEFAULT_MAX_FULL_SCAN),
        paths,
    })
}

fn scan(args: &[String]) -> ExitCode {
    let a = match parse_scan_args(args) {
        Ok(a) => a,
        Err(msg) => return scan_fail(&msg),
    };
    let hashes = match std::fs::read(a.hashes)
        .map_err(|e| format!("cannot read {}: {e}", a.hashes))
        .and_then(|b| HashSet256::from_bytes(&b).map_err(|e| format!("{}: {e}", a.hashes)))
    {
        Ok(h) => h,
        Err(msg) => return scan_fail(&msg),
    };
    let tracker_json = match a.trackers {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => return scan_fail(&format!("cannot read {p}: {e}")),
        },
        None => EMPTY_TRACKERS.to_string(),
    };
    let trackers = match TrackerDb::from_json(&tracker_json) {
        Ok(t) => t,
        Err(e) => return scan_fail(&format!("invalid trackers: {e}")),
    };
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };

    // Exit code: 2 if any path is malware, so a malware hit is never hidden
    // by an unreadable path; otherwise 3 if any path could not be scanned;
    // otherwise 1 if any path has a finding; otherwise 4 if any path was not
    // analysed whole (audit F4); 0 only when every path was analysed whole
    // and is clean. Every I/O error is reported on stderr.
    let mut worst = 0u8;
    let mut incomplete = false;
    let mut io_error = false;
    for path in &a.paths {
        match scan_path(std::path::Path::new(path), &ctx, a.max_full_scan) {
            Ok(report) => {
                let code = match report.verdict {
                    ScanVerdict::Clean | ScanVerdict::Incomplete => 0,
                    ScanVerdict::Risk => 1,
                    ScanVerdict::Malware => 2,
                };
                incomplete |= report.incomplete;
                worst = worst.max(code);
                let line = serde_json::json!({ "path": path, "report": report });
                println!("{line}");
            }
            Err(e) => {
                eprintln!("error: cannot scan {path}: {e}");
                io_error = true;
            }
        }
    }
    ExitCode::from(match (worst, io_error, incomplete) {
        (2, _, _) => 2,
        (_, true, _) => 3,
        (0, false, true) => 4,
        (w, false, _) => w,
    })
}

fn scan_fail(msg: &str) -> ExitCode {
    eprintln!("error: {msg}\n{USAGE}");
    ExitCode::from(3)
}
