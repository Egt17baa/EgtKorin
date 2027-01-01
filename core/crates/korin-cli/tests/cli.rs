// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::filter::DomainSet;
use std::path::PathBuf;
use std::process::Command;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("korin-cli-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn korin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_korin"))
}

#[test]
fn compile_hosts_file() {
    let dir = tmp("ok");
    let input = dir.join("hosts.txt");
    let out = dir.join("out.kfl");
    std::fs::write(&input, "0.0.0.0 ads.a.com t.b.com\nbogus line\n").unwrap();
    let res = korin()
        .args(["lists", "compile", "--format", "hosts", "--out"])
        .arg(&out)
        .arg(&input)
        .output()
        .unwrap();
    assert!(res.status.success());
    assert_eq!(
        String::from_utf8_lossy(&res.stdout).trim(),
        "domains=2 exact=2 suffix=0 skipped=1"
    );
    let bytes = std::fs::read(&out).unwrap();
    assert_eq!(&bytes[..4], b"KFL2");
    let set = DomainSet::from_bytes(&bytes).unwrap();
    assert!(set.matches("ads.a.com"));
    assert!(set.matches("t.b.com"));
    assert!(!set.matches("x.ads.a.com"), "hosts entries are exact");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compile_adblock_file() {
    let dir = tmp("adblock");
    let input = dir.join("rules.txt");
    let out = dir.join("out.kfl");
    std::fs::write(
        &input,
        "! title\n||ads.example^\n||t.example^$third-party\n@@||ok.example^\n",
    )
    .unwrap();
    let res = korin()
        .args(["lists", "compile", "--format", "adblock", "--out"])
        .arg(&out)
        .arg(&input)
        .output()
        .unwrap();
    assert!(res.status.success());
    assert_eq!(
        String::from_utf8_lossy(&res.stdout).trim(),
        "domains=1 exact=0 suffix=1 skipped=2"
    );
    let set = DomainSet::from_bytes(&std::fs::read(&out).unwrap()).unwrap();
    assert!(set.matches("x.ads.example"));
    assert!(!set.matches("t.example"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_format_fails() {
    let dir = tmp("badfmt");
    let input = dir.join("x.txt");
    std::fs::write(&input, "a.com\n").unwrap();
    let res = korin()
        .args(["lists", "compile", "--format", "nope", "--out"])
        .arg(dir.join("o.kfl"))
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(!res.stderr.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_out_and_missing_input_fail() {
    let dir = tmp("missing");
    let res = korin()
        .args(["lists", "compile", "--format", "domains"])
        .arg(dir.join("x.txt"))
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    let res = korin()
        .args(["lists", "compile", "--format", "domains", "--out"])
        .arg(dir.join("o.kfl"))
        .arg(dir.join("nonexistent.txt"))
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_utf8_input_fails() {
    let dir = tmp("utf8");
    let input = dir.join("bad.txt");
    std::fs::write(&input, [0xff, 0xfe]).unwrap();
    let res = korin()
        .args(["lists", "compile", "--format", "domains", "--out"])
        .arg(dir.join("o.kfl"))
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&res.stderr).contains("not valid UTF-8"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_subcommand_fails() {
    let res = korin().arg("bogus").output().unwrap();
    assert_eq!(res.status.code(), Some(2));
}

const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[test]
fn hashes_compile_dedups_and_counts_skipped() {
    let dir = tmp("hashes-ok");
    let input = dir.join("h.txt");
    let out = dir.join("out.khs");
    let upper = EICAR_SHA256.to_uppercase();
    std::fs::write(
        &input,
        format!("# h\n{EICAR_SHA256}\n\"2024-01-01\",\"{upper}\",\"x\"\nnope\n"),
    )
    .unwrap();
    let res = korin()
        .args(["hashes", "compile", "--out"])
        .arg(&out)
        .arg(&input)
        .output()
        .unwrap();
    assert!(res.status.success());
    assert_eq!(
        String::from_utf8_lossy(&res.stdout).trim(),
        "hashes=1 skipped=1"
    );
    let set = korin_core::hashset::HashSet256::from_bytes(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(set.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hashes_compile_crlf_and_bom() {
    let dir = tmp("hashes-bom");
    let input = dir.join("h.txt");
    let out = dir.join("out.khs");
    std::fs::write(&input, format!("\u{feff}{EICAR_SHA256}\r\n")).unwrap();
    let res = korin()
        .args(["hashes", "compile", "--out"])
        .arg(&out)
        .arg(&input)
        .output()
        .unwrap();
    assert!(res.status.success());
    assert_eq!(
        String::from_utf8_lossy(&res.stdout).trim(),
        "hashes=1 skipped=0"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hashes_compile_invalid_utf8_fails() {
    let dir = tmp("hashes-utf8");
    let input = dir.join("h.txt");
    std::fs::write(&input, [0xffu8, 0xfe, b'\n']).unwrap();
    let res = korin()
        .args(["hashes", "compile", "--out"])
        .arg(dir.join("o.khs"))
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&res.stderr).contains("not valid UTF-8"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hashes_compile_missing_args_fail() {
    let res = korin().args(["hashes", "compile"]).output().unwrap();
    assert_eq!(res.status.code(), Some(2));
    let res = korin()
        .args(["hashes", "compile", "--out", "x.khs"])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
}

const MANIFEST: &str = r#"{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","size":12,"sources":[]}]}"#;

fn keygen(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let (p, s) = (dir.join("k.pub"), dir.join("k.key"));
    let res = korin()
        .args(["keygen", "--public"])
        .arg(&p)
        .arg("--secret")
        .arg(&s)
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    (p, s)
}

fn sign(dir: &std::path::Path, secret: &std::path::Path, m: &std::path::Path) -> PathBuf {
    let sig = dir.join("m.sig");
    let res = korin()
        .args(["manifest", "sign", "--secret"])
        .arg(secret)
        .arg("--out")
        .arg(&sig)
        .arg(m)
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    sig
}

fn verify(p: &std::path::Path, sig: &std::path::Path, m: &std::path::Path) -> std::process::Output {
    korin()
        .args(["manifest", "verify", "--public"])
        .arg(p)
        .arg("--sig")
        .arg(sig)
        .arg(m)
        .output()
        .unwrap()
}

#[test]
fn keygen_sign_verify_roundtrip_and_tamper() {
    let dir = tmp("manifest");
    let (p, s) = keygen(&dir);
    assert_eq!(std::fs::read_to_string(&p).unwrap().trim().len(), 64);
    assert_eq!(std::fs::read_to_string(&s).unwrap().trim().len(), 64);
    let m = dir.join("manifest.json");
    std::fs::write(&m, MANIFEST).unwrap();
    let sig = sign(&dir, &s, &m);
    assert_eq!(std::fs::read(&sig).unwrap().len(), 64);
    let res = verify(&p, &sig, &m);
    assert!(res.status.success());
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "OK lists=1");

    let mut bytes = std::fs::read(&m).unwrap();
    bytes[20] ^= 1;
    std::fs::write(&m, bytes).unwrap();
    let res = verify(&p, &sig, &m);
    assert_eq!(res.status.code(), Some(1));
    assert!(!res.stderr.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_with_wrong_key_exits_1_and_missing_file_exits_2() {
    let dir = tmp("manifest-wrongkey");
    let (_, s) = keygen(&dir);
    let m = dir.join("manifest.json");
    std::fs::write(&m, MANIFEST).unwrap();
    let sig = sign(&dir, &s, &m);
    let other = tmp("manifest-wrongkey-other");
    let (p2, _) = keygen(&other);
    assert_eq!(verify(&p2, &sig, &m).status.code(), Some(1));
    assert_eq!(
        verify(&p2, &sig, &dir.join("nope.json")).status.code(),
        Some(2)
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
}

#[test]
fn keygen_refuses_to_overwrite() {
    let dir = tmp("keygen-overwrite");
    let (p, s) = keygen(&dir);
    let before = std::fs::read(&s).unwrap();
    let res = korin()
        .args(["keygen", "--public"])
        .arg(dir.join("other.pub"))
        .arg("--secret")
        .arg(&s)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert_eq!(std::fs::read(&s).unwrap(), before);
    assert!(!dir.join("other.pub").exists());
    let res = korin()
        .args(["keygen", "--public"])
        .arg(&p)
        .arg("--secret")
        .arg(dir.join("other.key"))
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(!dir.join("other.key").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn secret_key_file_is_mode_600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("keygen-mode");
    let (_, s) = keygen(&dir);
    let mode = std::fs::metadata(&s).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keygen_never_prints_secret() {
    let dir = tmp("keygen-quiet");
    let res = korin()
        .args(["keygen", "--public"])
        .arg(dir.join("k.pub"))
        .arg("--secret")
        .arg(dir.join("k.key"))
        .output()
        .unwrap();
    let secret = std::fs::read_to_string(dir.join("k.key")).unwrap();
    let all = [res.stdout, res.stderr].concat();
    assert!(!String::from_utf8_lossy(&all).contains(secret.trim()));
    let _ = std::fs::remove_dir_all(&dir);
}

fn eicar() -> Vec<u8> {
    let a = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$";
    let b = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{a}{b}").into_bytes()
}

fn hashes_file(dir: &std::path::Path, content: &[u8]) -> PathBuf {
    let txt = dir.join("h.txt");
    let khs = dir.join("h.khs");
    std::fs::write(
        &txt,
        format!(
            "{}\n",
            hex::encode(korin_core::hashset::sha256_reader(content).unwrap())
        ),
    )
    .unwrap();
    let res = korin()
        .args(["hashes", "compile", "--out"])
        .arg(&khs)
        .arg(&txt)
        .output()
        .unwrap();
    assert!(res.status.success());
    khs
}

#[test]
fn scan_exit_codes_and_json_output() {
    let dir = tmp("scan");
    let khs = hashes_file(&dir, &eicar());
    let bad = dir.join("e.com");
    let ok = dir.join("ok.txt");
    let risk = dir.join("factura.pdf.exe");
    std::fs::write(&bad, eicar()).unwrap();
    std::fs::write(&ok, "hello").unwrap();
    std::fs::write(&risk, "hello").unwrap();

    let run = |paths: &[&PathBuf]| {
        let mut c = korin();
        c.args(["scan", "--hashes"]).arg(&khs);
        for p in paths {
            c.arg(p);
        }
        c.output().unwrap()
    };
    assert_eq!(run(&[&ok]).status.code(), Some(0));
    assert_eq!(run(&[&risk]).status.code(), Some(1));
    let res = run(&[&bad]);
    assert_eq!(res.status.code(), Some(2));
    let res = run(&[&ok, &risk, &bad]);
    assert_eq!(res.status.code(), Some(2));
    let out = String::from_utf8(res.stdout).unwrap();
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines.len(), 3);
    let v: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(v["report"]["verdict"], "Malware");
    assert_eq!(v["path"], bad.to_str().unwrap());
    let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(v["report"]["verdict"], "Clean");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_usage_and_io_errors_exit_3() {
    let dir = tmp("scan-err");
    let khs = hashes_file(&dir, b"x");
    let ok = dir.join("ok.txt");
    std::fs::write(&ok, "hello").unwrap();
    assert_eq!(
        korin().arg("scan").arg(&ok).output().unwrap().status.code(),
        Some(3)
    );
    let res = korin()
        .args(["scan", "--hashes"])
        .arg(&khs)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(3));
    // Nothing could be scanned: 3.
    let res = korin()
        .args(["scan", "--hashes"])
        .arg(&khs)
        .arg(dir.join("missing"))
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(3));
    assert!(res.stdout.is_empty());
    assert!(!res.stderr.is_empty());
    // An incomplete scan never exits clean: one path failed, so 3 even though
    // the other path scanned clean. The error is on stderr.
    let res = korin()
        .args(["scan", "--hashes"])
        .arg(&khs)
        .arg(dir.join("missing"))
        .arg(&ok)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&res.stdout).lines().count(), 1);
    assert!(!res.stderr.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// m9: malware (2) wins over an I/O error on another path, in either order;
/// any other verdict does not hide the error (3). The error is on stderr.
#[test]
fn scan_malware_beats_io_error() {
    let dir = tmp("scan-precedence");
    let khs = hashes_file(&dir, &eicar());
    let bad = dir.join("e.com");
    let risk = dir.join("factura.pdf.exe");
    std::fs::write(&bad, eicar()).unwrap();
    std::fs::write(&risk, "hello").unwrap();
    let missing = dir.join("missing");
    let mut unreadable = vec![missing.clone()];
    #[cfg(unix)]
    {
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
        unreadable.push(dangling);
    }
    let run = |paths: &[&PathBuf]| {
        let mut c = korin();
        c.args(["scan", "--hashes"]).arg(&khs);
        for p in paths {
            c.arg(p);
        }
        c.output().unwrap()
    };
    for err in &unreadable {
        for paths in [[&bad, err], [err, &bad]] {
            let res = run(&paths);
            assert_eq!(res.status.code(), Some(2), "{paths:?}");
            let out = String::from_utf8(res.stdout).unwrap();
            assert_eq!(out.lines().count(), 1);
            let v: serde_json::Value = serde_json::from_str(out.trim_end()).unwrap();
            assert_eq!(v["report"]["verdict"], "Malware");
            let err_text = String::from_utf8(res.stderr).unwrap();
            assert!(err_text.contains("cannot scan"), "{err_text}");
        }
        // Below malware, an I/O error wins: risk + error is 3, not 1.
        assert_eq!(run(&[&risk, err]).status.code(), Some(3));
    }
    assert_eq!(
        run(&[&missing, &unreadable[unreadable.len() - 1]])
            .status
            .code(),
        Some(3)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn sign_raw(
    secret: &std::path::Path,
    out: &std::path::Path,
    m: &std::path::Path,
) -> std::process::Output {
    korin()
        .args(["manifest", "sign", "--secret"])
        .arg(secret)
        .arg("--out")
        .arg(out)
        .arg(m)
        .output()
        .unwrap()
}

#[test]
fn sign_rejects_secret_that_is_not_64_hex() {
    let dir = tmp("sign-badsecret");
    let m = dir.join("manifest.json");
    std::fs::write(&m, MANIFEST).unwrap();
    let out = dir.join("m.sig");
    let k = dir.join("bad.key");
    for content in [
        "ab".repeat(64),                // legacy 128-hex
        "ab".repeat(31),                // too short
        format!("{}g", "a".repeat(63)), // not hex
        String::new(),
    ] {
        std::fs::write(&k, format!("{content}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let res = sign_raw(&k, &out, &m);
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("64 hex"),
            "{}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert_eq!(res.status.code(), Some(2), "{content:?}");
        assert!(!out.exists());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sign_rejects_invalid_manifest_and_keeps_existing_sig() {
    let dir = tmp("sign-invalid");
    let (_, s) = keygen(&dir);
    let out = dir.join("m.sig");
    std::fs::write(&out, b"previous").unwrap();
    for bad in [
        "not json".to_string(),
        MANIFEST.replace("2026-12-04T00:00:00Z", "x"),
        MANIFEST.replace("\"ads.kfl\"", "\"../x\""),
    ] {
        let m = dir.join("bad.json");
        std::fs::write(&m, &bad).unwrap();
        let res = sign_raw(&s, &out, &m);
        assert_eq!(res.status.code(), Some(2), "{bad}");
        assert_eq!(std::fs::read(&out).unwrap(), b"previous");
    }
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sign_replaces_existing_sig_atomically_without_leftovers() {
    let dir = tmp("sign-atomic");
    let (p, s) = keygen(&dir);
    let m = dir.join("manifest.json");
    std::fs::write(&m, MANIFEST).unwrap();
    let out = dir.join("m.sig");
    std::fs::write(&out, b"previous").unwrap();
    let res = sign_raw(&s, &out, &m);
    assert!(res.status.success());
    assert!(verify(&p, &out, &m).status.success());
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 4, "{names:?}"); // k.pub k.key manifest.json m.sig
    let _ = std::fs::remove_dir_all(&dir);
}

/// N7: a secret key readable by group or others is refused with a clear message.
#[cfg(unix)]
#[test]
fn sign_refuses_group_or_world_accessible_secret() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("sign-perms");
    let (p, s) = keygen(&dir);
    let m = dir.join("manifest.json");
    std::fs::write(&m, MANIFEST).unwrap();
    let out = dir.join("m.sig");
    for mode in [0o644, 0o640, 0o604, 0o660] {
        std::fs::set_permissions(&s, std::fs::Permissions::from_mode(mode)).unwrap();
        let res = sign_raw(&s, &out, &m);
        assert_eq!(res.status.code(), Some(2), "mode {mode:o}");
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(
            err.contains("accessible by group or others") && err.contains("chmod 600"),
            "{err}"
        );
        assert!(!out.exists());
    }
    for mode in [0o600, 0o400] {
        std::fs::set_permissions(&s, std::fs::Permissions::from_mode(mode)).unwrap();
        let sig = sign(&dir, &s, &m);
        assert!(verify(&p, &sig, &m).status.success(), "mode {mode:o}");
        std::fs::remove_file(&sig).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// A one-entry ZIP (stored, no compression) built by hand.
fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let (n, len, crc) = (name.len() as u16, data.len() as u32, crc32(data));
    let mut z = Vec::new();
    z.extend_from_slice(b"PK\x03\x04");
    for v in [20u16, 0, 0, 0, 0] {
        z.extend_from_slice(&v.to_le_bytes()); // version, flags, method, time, date
    }
    for v in [crc, len, len] {
        z.extend_from_slice(&v.to_le_bytes());
    }
    z.extend_from_slice(&n.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(name.as_bytes());
    z.extend_from_slice(data);
    let cd = z.len() as u32;
    z.extend_from_slice(b"PK\x01\x02");
    for v in [20u16, 20, 0, 0, 0, 0] {
        z.extend_from_slice(&v.to_le_bytes()); // made by, needed, flags, method, time, date
    }
    for v in [crc, len, len] {
        z.extend_from_slice(&v.to_le_bytes());
    }
    for v in [n, 0, 0, 0, 0] {
        z.extend_from_slice(&v.to_le_bytes()); // name, extra, comment, disk, int attrs
    }
    z.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    z.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    z.extend_from_slice(name.as_bytes());
    let cd_len = z.len() as u32 - cd;
    z.extend_from_slice(b"PK\x05\x06");
    for v in [0u16, 0, 1, 1] {
        z.extend_from_slice(&v.to_le_bytes());
    }
    z.extend_from_slice(&cd_len.to_le_bytes());
    z.extend_from_slice(&cd.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

#[test]
fn scan_apk_with_unparseable_manifest_is_incomplete() {
    let dir = tmp("scan-bad-manifest");
    let khs = hashes_file(&dir, b"x");
    let apk = dir.join("bad.apk");
    std::fs::write(&apk, stored_zip("AndroidManifest.xml", b"\x03\x00\x08\x00")).unwrap();
    let res = korin()
        .args(["scan", "--hashes"])
        .arg(&khs)
        .arg(&apk)
        .output()
        .unwrap();
    let out = String::from_utf8(res.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["report"]["apk"]["package"], serde_json::Value::Null);
    assert_eq!(v["report"]["incomplete"], true, "{out}");
    // Audit F4: an incomplete report is never `Clean` and never exits 0.
    assert_eq!(v["report"]["verdict"], "Incomplete", "{out}");
    assert_eq!(res.status.code(), Some(4));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Audit F4: exit 0 only when every path was analysed whole and is clean.
/// An incomplete path without findings exits 4; a finding elsewhere
/// (`Risk` 1, `Malware` 2) and an unreadable path (3) take precedence.
#[test]
fn scan_incomplete_never_exits_clean() {
    let dir = tmp("scan-incomplete");
    let khs = hashes_file(&dir, &eicar());
    let ok = dir.join("ok.txt");
    let gz = dir.join("a.gz");
    let big = dir.join("big.bin");
    let risk = dir.join("factura.pdf.exe");
    let bad = dir.join("e.com");
    std::fs::write(&ok, "hello").unwrap();
    std::fs::write(&gz, b"\x1f\x8b\x08\x00rest").unwrap();
    std::fs::write(&big, vec![b'a'; 100]).unwrap();
    std::fs::write(&risk, "hello").unwrap();
    std::fs::write(&bad, eicar()).unwrap();
    let run = |extra: &[&str], paths: &[&PathBuf]| {
        let mut c = korin();
        c.args(["scan", "--hashes"]).arg(&khs).args(extra);
        for p in paths {
            c.arg(p);
        }
        c.output().unwrap()
    };
    let res = run(&[], &[&ok, &gz]);
    assert_eq!(res.status.code(), Some(4), "{res:?}");
    let out = String::from_utf8(res.stdout).unwrap();
    let lines: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["report"]["verdict"], "Clean");
    assert_eq!(lines[1]["report"]["verdict"], "Incomplete");
    // Over --max-full-scan: only hashed.
    let res = run(&["--max-full-scan", "10"], &[&big]);
    assert_eq!(res.status.code(), Some(4), "{res:?}");
    assert_eq!(run(&[], &[&gz, &risk]).status.code(), Some(1));
    assert_eq!(run(&[], &[&gz, &bad]).status.code(), Some(2));
    let missing = dir.join("missing");
    assert_eq!(run(&[], &[&gz, &missing]).status.code(), Some(3));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// korin lists build
// ---------------------------------------------------------------------------

const GEN_AT: &str = "2026-12-04T04:41:00Z";

/// Build inputs in a temporary directory: `sources.json`, `downloads/`,
/// `own/`, `never-block.txt` and `out/`.
struct BuildFixture {
    dir: PathBuf,
    sources: Vec<serde_json::Value>,
    /// Adds the PSL source the false-positive control needs (`psl`, [`PSL_DAT`]) when the fixture has a danger or
    /// group (c) source and no `psl` source of its own (plan 5c Task FP-1).
    auto_psl: bool,
}

/// The files of the false-positive control of a fixture (plan 5c Task FP-1): `(flag, file name, content)`. The
/// restricted suffixes are the repository's own file; the others are empty or minimal.
const FP_FILES: [(&str, &str, &str); 5] = [
    (
        "--false-positives",
        "falsos-positivos.txt",
        "# Regla 7: retiradas que decide el proyecto. Una línea: nombre, fecha, referencia y fuentes que lo listaban.\n\
         # La referencia tiene siempre la forma retirada:<AAAA-MM-DD>-<n> y no dice el motivo. Una línea no es una\n\
         # valoración del dominio. Sin datos personales.\n",
    ),
    ("--exact-user-content", "exactos.txt", "sitio-exacto.test\n"),
    (
        "--brands",
        "marcas.json",
        r#"{"version":1,"brands":[{"id":"prueba","tokens":["prueba"],"domains":["marca-de-prueba.test"]}]}"#,
    ),
    (
        "--tenancy",
        "multiusuario.txt",
        "plataforma.test\thttps://plataforma.test/docs\t2026-12-20\n",
    ),
    (
        "--ads-trackers-exceptions",
        "excepciones.txt",
        "# Nombres exactos que salen de ads y trackers. Una línea no es una valoración del dominio.\n",
    ),
];

/// The PSL of a fixture's automatic `psl` source (ten rules).
const FP_PSL_DAT: &str = "// ===BEGIN ICANN DOMAINS===\ncom\nnet\norg\nio\nuk\nco.uk\nes\ncom.es\ngob.es\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n";

/// A valid `c02b_basis` of a fixture's danger source.
fn basis() -> serde_json::Value {
    serde_json::json!({
        "via": "channel", "date": "2026-12-20", "ref": "FP-0",
        "definition_sha256": "0".repeat(64), "measured": "fp0-medicion.md"
    })
}

/// The kinds the false-positive control reads (danger and group (c)).
const FP_KINDS: [&str; 5] = ["phishing", "malware", "ads", "trackers", "shorteners"];

impl BuildFixture {
    fn new(name: &str) -> BuildFixture {
        let dir = tmp(&format!("build-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["downloads", "own", "out"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(
            dir.join("never-block.txt"),
            "# a fixture name\nprotegido.test\n",
        )
        .unwrap();
        for (_, name, content) in FP_FILES {
            std::fs::write(dir.join(name), content).unwrap();
        }
        BuildFixture {
            dir,
            sources: Vec::new(),
            auto_psl: true,
        }
    }

    /// The arguments of the false-positive control's files.
    fn fp_args(&self) -> Vec<std::ffi::OsString> {
        let mut args: Vec<std::ffi::OsString> = vec![
            "--restricted".into(),
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../data/sufijos-restringidos.txt"
            )
            .into(),
        ];
        for (flag, name, _) in FP_FILES {
            args.push(flag.into());
            args.push(self.dir.join(name).into_os_string());
        }
        args
    }

    fn source_json(id: &str, kind: &str, format: &str) -> serde_json::Value {
        // A psl source has one url (Task 11 review, M4).
        let url = if kind == "psl" {
            "https://publicsuffix.org/list/public_suffix_list.dat".to_owned()
        } else {
            format!("https://lists.example/{id}.txt")
        };
        let mut v = serde_json::json!({
            "id": id, "kind": kind, "format": format,
            "url": url,
            "archive": null, "auth": null, "max_bytes": 1_048_576,
            "name": format!("Source {id}"), "license": "MIT",
            "legal": format!("docs/legal/fuentes-de-datos.md#{id}")
        });
        // A danger source states its nature and its C0.2.b basis (plan 5c Task FP-2).
        if kind == "phishing" || kind == "malware" {
            v["confidence"] = "confirmed".into();
            v["copies"] = serde_json::json!([]);
            v["c02b_basis"] = basis();
        }
        v
    }

    /// Adds a source and writes its (already fetched) download.
    fn source(&mut self, id: &str, kind: &str, format: &str, content: &str) -> &mut Self {
        self.sources.push(Self::source_json(id, kind, format));
        std::fs::write(self.dir.join("downloads").join(id), content).unwrap();
        self
    }

    fn own(&self, kind: &str, content: &str) {
        std::fs::write(self.dir.join("own").join(format!("{kind}.txt")), content).unwrap();
    }

    fn never_block(&self, content: &str) {
        std::fs::write(self.dir.join("never-block.txt"), content).unwrap();
    }

    fn write_sources(&self) {
        let mut sources = self.sources.clone();
        let controlled = sources
            .iter()
            .any(|s| FP_KINDS.contains(&s["kind"].as_str().unwrap_or_default()));
        if self.auto_psl && controlled && !sources.iter().any(|s| s["kind"] == "psl") {
            sources.push(Self::source_json("psl", "psl", "psl"));
            std::fs::write(self.dir.join("downloads").join("psl"), FP_PSL_DAT).unwrap();
        }
        let doc = serde_json::json!({"version": 1, "sources": sources});
        std::fs::write(self.dir.join("sources.json"), doc.to_string()).unwrap();
    }

    fn out(&self) -> PathBuf {
        self.dir.join("out")
    }

    /// Runs `korin lists build` into `out` with `extra` arguments appended.
    fn run_into(&self, out: &std::path::Path, extra: &[&str]) -> std::process::Output {
        self.write_sources();
        let d = &self.dir;
        korin()
            .args(["lists", "build", "--sources"])
            .arg(d.join("sources.json"))
            .arg("--downloads")
            .arg(d.join("downloads"))
            .arg("--own")
            .arg(d.join("own"))
            .arg("--never-block")
            .arg(d.join("never-block.txt"))
            .arg("--out")
            .arg(out)
            .args(self.fp_args())
            .args(extra)
            // Rule 5 has no input unless the test gives one (plan 5c Task FP-2).
            .args(
                (!extra.iter().any(|a| a.starts_with("--popularity")))
                    .then_some("--popularity-pending"),
            )
            .output()
            .unwrap()
    }

    /// Runs a build into a fresh (empty) `out` directory.
    fn run(&self, extra: &[&str]) -> std::process::Output {
        let _ = std::fs::remove_dir_all(self.out());
        std::fs::create_dir_all(self.out()).unwrap();
        let mut args = vec!["--generated-at", GEN_AT];
        args.extend_from_slice(extra);
        self.run_into(&self.out(), &args)
    }

    fn manifest(&self) -> korin_core::manifest::Manifest {
        let bytes = std::fs::read(self.out().join("manifest.json")).unwrap();
        korin_core::manifest::validate_manifest_json(&bytes).unwrap()
    }

    fn list_bytes(&self, id: &str) -> Vec<u8> {
        let m = self.manifest();
        let entry = m.lists.iter().find(|l| l.id == id).unwrap();
        std::fs::read(self.out().join(&entry.file)).unwrap()
    }

    fn domain_set(&self, id: &str) -> DomainSet {
        DomainSet::from_bytes(&self.list_bytes(id)).unwrap()
    }
}

impl Drop for BuildFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn stdout_line<'a>(out: &'a str, id: &str) -> &'a str {
    out.lines()
        .find(|l| l.split_whitespace().next() == Some(id))
        .unwrap_or_else(|| panic!("no line for {id} in {out:?}"))
}

fn assert_ok(res: &std::process::Output) -> String {
    assert!(
        res.status.success(),
        "status {:?}, stderr: {}",
        res.status.code(),
        String::from_utf8_lossy(&res.stderr)
    );
    String::from_utf8(res.stdout.clone()).unwrap()
}

#[test]
fn build_unions_sources_and_own_lists() {
    let mut f = BuildFixture::new("union");
    f.source("hosts-ads", "ads", "hosts", "0.0.0.0 h.ads.example\n")
        .source(
            "adblock-ads",
            "ads",
            "adblock",
            "! c\n||a.ads.example^\n||x.example^$third-party\n",
        );
    f.own("ads", "# own\nown.ads.example\n");
    let out = assert_ok(&f.run(&[]));
    // The `$third-party` rule is a well-formed rule the policy leaves out: filtered, not skipped;
    // the list line counts only the skipped lines.
    assert_eq!(
        stdout_line(&out, "ads"),
        "ads entries=3 skipped=0 removed_never_block=0 removed_excluded=0 removed_allowed=0 bytes=60"
    );
    assert!(
        out.contains("\nsource adblock-ads entries=1 skipped=0 filtered=1\n"),
        "{out}"
    );
    // Only kinds with inputs: `ads`, and the `psl` the fixture adds for the false-positive control.
    let kinds: Vec<&str> = out
        .lines()
        .filter(|l| {
            ![
                "source ",
                "psl ",
                "whole ",
                "popularity",
                "publishable ",
                "retirada_",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        })
        .collect();
    assert_eq!(kinds.len(), 1, "only kinds with inputs: {out}");

    let m = f.manifest();
    assert_eq!(m.generated_at, GEN_AT);
    assert_eq!(m.lists.len(), 2);
    let ads = &m.lists[0];
    assert_eq!(ads.id, "ads");
    assert_eq!(ads.kind, korin_core::manifest::ListKind::Ads);
    assert!(ads.file.starts_with("ads-") && ads.file.ends_with(".kfl"));
    assert_eq!(ads.file.len(), "ads-".len() + 16 + ".kfl".len());
    assert_eq!(&ads.file[4..20], &ads.sha256[..16]);
    let bytes = f.list_bytes("ads");
    assert_eq!(ads.size, bytes.len() as u64);
    ads.check(&bytes[..]).unwrap();
    let names: Vec<&str> = ads.sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        ["Source hosts-ads", "Source adblock-ads", "EgtKorin"]
    );
    let own = &ads.sources[2];
    assert_eq!(own.license, "Apache-2.0");
    assert_eq!(
        own.url,
        "https://github.com/Egt17baa/EgtKorin/blob/main/data/lists/ads.txt"
    );
    assert_eq!(ads.sources[0].url, "https://lists.example/hosts-ads.txt");
    assert_eq!(ads.sources[0].license, "MIT");

    let set = f.domain_set("ads");
    assert!(set.matches("h.ads.example"));
    assert!(
        set.matches("sub.a.ads.example"),
        "adblock rules are suffixes"
    );
    assert!(set.matches("own.ads.example"));
    assert!(!set.matches("x.example"));
}

#[test]
fn lists_follow_fixed_kind_order() {
    let mut f = BuildFixture::new("order");
    let hash = "ab".repeat(32);
    f.source("h", "hashes", "hashes", &format!("{hash}\n"))
        .source("m", "malware", "domains", "m.example\n")
        .source("p", "phishing", "domains", "p.example\n")
        .source("t", "trackers", "domains", "t.example\n");
    f.own("ads", "a.example\n");
    assert_ok(&f.run(&[]));
    let ids: Vec<String> = f.manifest().lists.into_iter().map(|l| l.id).collect();
    assert_eq!(
        ids,
        ["ads", "trackers", "phishing", "malware", "hashes", "psl"]
    );
}

#[test]
fn never_block_removes_exact_and_covering_suffix() {
    let mut f = BuildFixture::new("never");
    f.source(
        "ab",
        "ads",
        "adblock",
        "||example.com^\n||other.example.com^\n",
    )
    .source(
        "dl",
        "ads",
        "domains",
        "other.example.com\nwww.example.com\n",
    );
    f.never_block("# protected\nwww.example.com\n");
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        stdout_line(&out, "ads"),
        "ads entries=2 skipped=0 removed_never_block=2 removed_excluded=0 removed_allowed=0 bytes=52"
    );
    let set = f.domain_set("ads");
    assert!(!set.matches("www.example.com"));
    assert!(
        !set.matches("example.com"),
        "covering suffix dropped entirely"
    );
    assert!(!set.matches("x.example.com"));
    assert!(set.matches("other.example.com"));
    assert!(set.matches("a.other.example.com"));
}

#[test]
fn never_block_counts_one_for_a_single_covering_suffix() {
    let mut f = BuildFixture::new("never-one");
    f.source("ab", "ads", "adblock", "||example.com^\n||ads.example^\n");
    f.never_block("www.example.com\n");
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        stdout_line(&out, "ads"),
        "ads entries=1 skipped=0 removed_never_block=1 removed_excluded=0 removed_allowed=0 bytes=44"
    );
    let set = f.domain_set("ads");
    assert!(!set.matches("www.example.com"));
    assert!(!set.matches("other.example.com"));
}

#[test]
fn real_never_block_protects_github() {
    let mut f = BuildFixture::new("github");
    f.source("dl", "ads", "domains", "github.com\nads.example\n")
        .source("ab", "ads", "adblock", "||githubusercontent.com^\n");
    let real = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../data/never-block.txt");
    f.never_block(&std::fs::read_to_string(real).unwrap());
    let out = assert_ok(&f.run(&[]));
    assert!(
        stdout_line(&out, "ads").contains("removed_never_block=2"),
        "{out}"
    );
    let set = f.domain_set("ads");
    for name in [
        "github.com",
        "objects.githubusercontent.com",
        "raw.githubusercontent.com",
    ] {
        assert!(!set.matches(name), "{name} must not be blocked");
    }
    assert!(set.matches("ads.example"));
}

#[test]
fn hashes_from_plain_and_csv_lines() {
    let mut f = BuildFixture::new("hashes");
    let a = "a1".repeat(32);
    let b = "b2".repeat(32);
    let c = "c3".repeat(32);
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let text = format!(
        "# ESET-style list\n{a}\n\"2026-01-01\",\"{}\",\"x\"\n{c}  sample.exe\n{empty}\n{a}\n",
        b.to_uppercase()
    );
    f.source("h", "hashes", "hashes", &text);
    let out = assert_ok(&f.run(&[]));
    // sha256sum-style line skipped by design; the empty-file hash is dropped
    // by the set and reported as skipped too.
    assert_eq!(
        stdout_line(&out, "hashes"),
        "hashes entries=2 skipped=2 removed_never_block=0 removed_excluded=0 removed_allowed=0 bytes=76"
    );
    let m = f.manifest();
    let entry = &m.lists[0];
    assert_eq!(entry.kind, korin_core::manifest::ListKind::Hashes);
    assert!(entry.file.starts_with("hashes-") && entry.file.ends_with(".khs"));
    let set = korin_core::hashset::HashSet256::from_bytes(&f.list_bytes("hashes")).unwrap();
    let h = |s: &str| <[u8; 32]>::try_from(hex::decode(s).unwrap()).unwrap();
    assert!(set.contains(&h(&a)));
    assert!(set.contains(&h(&b)));
    assert!(!set.contains(&h(&c)));
    assert_eq!(set.len(), 2);
}

#[test]
fn empty_list_fails_with_2() {
    // An own list with no entries is still an input for its kind (a broken
    // downloaded source fails earlier, see source_with_no_valid_entries_fails_with_2).
    let mut f = BuildFixture::new("empty");
    f.source("t", "trackers", "domains", "t.example\n");
    f.own("ads", "# nothing\nnot a domain\n");
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("ads"));
    assert!(
        !f.out().join("manifest.json").exists(),
        "nothing is written on failure"
    );
    assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0);
}

#[test]
fn list_emptied_by_never_block_fails_with_2() {
    let mut f = BuildFixture::new("empty-nb");
    f.source("dl", "ads", "domains", "www.example.com\n");
    f.never_block("www.example.com\n");
    assert_eq!(f.run(&[]).status.code(), Some(2));
}

/// Writes a valid previous manifest with the given `generated_at` and lists
/// `(kind, size)`.
/// `build.out` as the lists workflow stores it (scripts/plan_publish.py
/// `stamp`): `manifest-sha256 <hex>` of the manifest it was built with,
/// then the build's stdout (review N2).
fn stamped(manifest: &std::path::Path, stdout: &str) -> String {
    let bytes = std::fs::read(manifest).unwrap();
    let sha = hex::encode(korin_core::hashset::sha256_reader(bytes.as_slice()).unwrap());
    format!("manifest-sha256 {sha}\n{stdout}")
}

/// A previous build's source lines for a fixture with the one source `dl`,
/// stamped with the previous manifest `prev` (review I4, N2: `--previous`
/// needs `--previous-sources` bound to it); returns the two arguments.
fn prev_sources(f: &BuildFixture, prev: &str) -> [String; 2] {
    let path = f.dir.join("previous-build.out");
    let text = stamped(
        std::path::Path::new(prev),
        "source dl entries=1 skipped=0\n",
    );
    std::fs::write(&path, text).unwrap();
    [
        "--previous-sources".into(),
        path.to_string_lossy().into_owned(),
    ]
}

fn previous_manifest(f: &BuildFixture, generated_at: &str, lists: &[(&str, u64)]) -> String {
    let lists: Vec<serde_json::Value> = lists
        .iter()
        .map(|(kind, size)| {
            serde_json::json!({
                "id": kind, "kind": kind, "file": format!("{kind}-old.kfl"),
                "sha256": "0".repeat(64), "size": size, "sources": []
            })
        })
        .collect();
    let doc = serde_json::json!({"format": 1, "generated_at": generated_at, "lists": lists});
    let path = f.dir.join("previous.json");
    std::fs::write(&path, doc.to_string()).unwrap();
    path.to_string_lossy().into_owned()
}

#[test]
fn shrink_below_ratio_fails_with_2() {
    let mut f = BuildFixture::new("shrink");
    f.source("dl", "ads", "domains", "a.example\nb.example\n");
    // New ads list: 36 + 2 * 8 = 52 bytes.
    let prev = previous_manifest(&f, "2026-12-03T04:41:00Z", &[("ads", 105)]);
    let ps = prev_sources(&f, &prev);
    let res = f.run(&["--previous", &prev, &ps[0], &ps[1]]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("ads"));
    assert!(!f.out().join("manifest.json").exists());

    // Exactly half is allowed; a lower --min-ratio allows more shrinkage.
    let prev = previous_manifest(&f, "2026-12-03T04:41:00Z", &[("ads", 104)]);
    let ps = prev_sources(&f, &prev);
    assert_ok(&f.run(&["--previous", &prev, &ps[0], &ps[1]]));
    let prev = previous_manifest(&f, "2026-12-03T04:41:00Z", &[("ads", 500)]);
    let ps = prev_sources(&f, &prev);
    assert_ok(&f.run(&["--previous", &prev, &ps[0], &ps[1], "--min-ratio", "0.1"]));
}

#[test]
fn kind_missing_from_new_build_fails_with_2() {
    let mut f = BuildFixture::new("missing-kind");
    f.source("dl", "ads", "domains", "a.example\n");
    let prev = previous_manifest(&f, "2026-12-03T04:41:00Z", &[("ads", 44), ("trackers", 44)]);
    let ps = prev_sources(&f, &prev);
    let res = f.run(&["--previous", &prev, &ps[0], &ps[1]]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("trackers"));
}

#[test]
fn not_newer_than_previous_fails_with_2() {
    let mut f = BuildFixture::new("rollback");
    f.source("dl", "ads", "domains", "a.example\n");
    for prev_at in [GEN_AT, "2026-12-05T00:00:00Z"] {
        let prev = previous_manifest(&f, prev_at, &[("ads", 44)]);
        let ps = prev_sources(&f, &prev);
        let res = f.run(&["--previous", &prev, &ps[0], &ps[1]]);
        assert_eq!(res.status.code(), Some(2), "{prev_at}: {res:?}");
    }
    let prev = previous_manifest(&f, "2026-12-04T04:40:59Z", &[("ads", 44)]);
    let ps = prev_sources(&f, &prev);
    assert_ok(&f.run(&["--previous", &prev, &ps[0], &ps[1]]));
}

#[test]
fn invalid_previous_manifest_fails_with_1() {
    let mut f = BuildFixture::new("bad-prev");
    f.source("dl", "ads", "domains", "a.example\n");
    let path = f.dir.join("previous.json");
    std::fs::write(
        &path,
        r#"{"format":1,"generated_at":"yesterday","lists":[]}"#,
    )
    .unwrap();
    let ps = prev_sources(&f, path.to_str().unwrap());
    let res = f.run(&["--previous", path.to_str().unwrap(), &ps[0], &ps[1]]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
}

#[test]
fn missing_download_fails_with_1() {
    let mut f = BuildFixture::new("no-download");
    f.source("dl", "ads", "domains", "a.example\n");
    std::fs::remove_file(f.dir.join("downloads").join("dl")).unwrap();
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("dl"));
}

#[test]
fn download_larger_than_max_bytes_fails_with_1() {
    let mut f = BuildFixture::new("too-big");
    f.source("dl", "ads", "domains", "a.example\n");
    f.sources[0]["max_bytes"] = serde_json::json!(4);
    assert_eq!(f.run(&[]).status.code(), Some(1));
}

/// Runs a build whose single source was modified by `edit`; returns the exit code.
fn build_with_edited_source(name: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Option<i32> {
    let mut f = BuildFixture::new(name);
    f.source("dl", "ads", "domains", "a.example\n");
    edit(&mut f.sources[0]);
    f.run(&[]).status.code()
}

#[test]
fn unknown_field_in_sources_fails_with_1() {
    assert_eq!(
        build_with_edited_source("unknown-field", |s| s["extra"] = serde_json::json!(1)),
        Some(1)
    );
    assert_eq!(
        build_with_edited_source("missing-field", |s| {
            s.as_object_mut().unwrap().remove("license");
        }),
        Some(1)
    );
    let mut f = BuildFixture::new("unknown-top");
    f.source("dl", "ads", "domains", "a.example\n");
    f.write_sources();
    let doc = serde_json::json!({"version": 1, "sources": f.sources, "x": 0});
    std::fs::write(f.dir.join("sources.json"), doc.to_string()).unwrap();
    let res = korin()
        .args(["lists", "build", "--sources"])
        .arg(f.dir.join("sources.json"))
        .arg("--downloads")
        .arg(f.dir.join("downloads"))
        .arg("--own")
        .arg(f.dir.join("own"))
        .arg("--never-block")
        .arg(f.dir.join("never-block.txt"))
        .arg("--out")
        .arg(f.out())
        .args(f.fp_args())
        .args(["--generated-at", GEN_AT, "--popularity-pending"])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&res.stderr).contains("unknown field"),
        "{res:?}"
    );
}

#[test]
fn http_url_rejected_with_1() {
    assert_eq!(
        build_with_edited_source("http", |s| {
            s["url"] = serde_json::json!("http://lists.example/a.txt");
        }),
        Some(1)
    );
}

#[test]
fn invalid_source_specs_fail_with_1() {
    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit); 10] = [
        ("auth", |s| s["auth"] = serde_json::json!("ABUSECH")),
        ("members-no-zip", |s| {
            s["members"] = serde_json::json!("*/x.txt");
        }),
        ("members-empty", |s| {
            s["archive"] = serde_json::json!("zip");
            s["members"] = serde_json::json!("");
        }),
        ("archive", |s| s["archive"] = serde_json::json!("gzip")),
        ("kind", |s| s["kind"] = serde_json::json!("spam")),
        ("format", |s| s["format"] = serde_json::json!("csv")),
        ("kind-format", |s| s["format"] = serde_json::json!("hashes")),
        ("id", |s| s["id"] = serde_json::json!("Bad_Id")),
        ("max-bytes", |s| s["max_bytes"] = serde_json::json!(0)),
        ("legal", |s| {
            s["legal"] = serde_json::json!("elsewhere.md#x")
        }),
    ];
    for (name, edit) in cases {
        assert_eq!(
            build_with_edited_source(&format!("spec-{name}"), edit),
            Some(1),
            "{name}"
        );
    }
}

#[test]
fn zip_source_with_members_is_accepted() {
    let code = build_with_edited_source("zip-members", |s| {
        s["archive"] = serde_json::json!("zip");
        s["members"] = serde_json::json!("*/list.txt");
    });
    assert_eq!(code, Some(0));
}

#[test]
fn duplicate_source_id_fails_with_1() {
    let mut f = BuildFixture::new("dup-id");
    f.source("dl", "ads", "domains", "a.example\n")
        .source("dl", "ads", "domains", "a.example\n");
    assert_eq!(f.run(&[]).status.code(), Some(1));
}

#[test]
fn bad_arguments_fail_with_1() {
    let mut f = BuildFixture::new("args");
    f.source("dl", "ads", "domains", "a.example\n");
    for extra in [
        &["--generated-at", "2026-12-04 04:41:00"][..],
        &["--generated-at", "2026-02-30T00:00:00Z"][..],
        &["--generated-at", GEN_AT, "--min-ratio", "abc"][..],
        &["--generated-at", GEN_AT, "--min-ratio", "1.5"][..],
        &["--generated-at", GEN_AT, "--bogus", "x"][..],
        &[][..],
    ] {
        let res = f.run_into(&f.out(), extra);
        assert_eq!(res.status.code(), Some(1), "{extra:?}");
    }
}

#[test]
fn invalid_never_block_line_fails_with_1() {
    let mut f = BuildFixture::new("bad-nb");
    f.source("dl", "ads", "domains", "a.example\n");
    f.never_block("not a domain\n");
    assert_eq!(f.run(&[]).status.code(), Some(1));
}

#[test]
fn output_is_deterministic_except_kfl_key() {
    let mut f = BuildFixture::new("determinism");
    f.source("dl", "ads", "hosts", "0.0.0.0 a.example b.example\n")
        .source("h", "hashes", "hashes", &format!("{}\n", "d4".repeat(32)));
    f.own("trackers", "t.example\n");
    let out2 = f.dir.join("out2");
    let args = ["--generated-at", GEN_AT];
    let o1 = assert_ok(&f.run_into(&f.out(), &args));
    let o2 = assert_ok(&f.run_into(&out2, &args));
    assert_eq!(o1, o2);
    let read = |d: &std::path::Path| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(d.join("manifest.json")).unwrap()).unwrap()
    };
    let (mut m1, mut m2) = (read(&f.out()), read(&out2));
    let khs = m1["lists"][2]["file"].as_str().unwrap().to_owned();
    assert!(khs.ends_with(".khs"));
    assert_eq!(
        std::fs::read(f.out().join(&khs)).unwrap(),
        std::fs::read(out2.join(&khs)).unwrap()
    );
    for m in [&mut m1, &mut m2] {
        for l in m["lists"].as_array_mut().unwrap() {
            if l["file"].as_str().unwrap().ends_with(".kfl") {
                l["file"] = serde_json::Value::Null;
                l["sha256"] = serde_json::Value::Null;
            }
        }
    }
    assert_eq!(m1, m2);
    let n = |d: &std::path::Path| std::fs::read_dir(d).unwrap().count();
    assert_eq!(
        n(&f.out()),
        5,
        "four lists (the fixture's psl among them) and manifest.json, no temp files"
    );
    assert_eq!(n(&out2), 5);
}

#[test]
fn real_data_files_are_accepted() {
    let f = BuildFixture::new("real-data");
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../data");
    let sources: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{data}/sources.json")).unwrap()).unwrap();
    for s in sources["sources"].as_array().unwrap() {
        let content = match s["format"].as_str().unwrap() {
            // As many distinct hashes as the source's own min_entries floor, if it has one.
            "hashes" => (0..s["min_entries"].as_u64().unwrap_or(1))
                .map(|i| format!("{:064x}\n", 0xf5_0000_0000_u64 + i))
                .collect(),
            // With exclude_apps (plan 5c Task FP-3): its app column and the files fetch_sources.py
            // writes, with as many lines as it asks for. Its file says no name, only their SHA-256, so
            // no row made here is of a reviewed one: a source of kind stalkerware is held, and the rest
            // is built.
            "hashes-csv" => {
                let (id, exclude) = (s["id"].as_str().unwrap(), &s["exclude_apps"]);
                for (suffix, min) in [("apps", "min_names"), ("packages", "min_packages")] {
                    let lines: String = (0..exclude[min].as_u64().unwrap_or(0))
                        .map(|i| format!("com.example.n{i}\n"))
                        .collect();
                    std::fs::write(
                        f.dir.join("downloads").join(format!("{id}.{suffix}")),
                        lines,
                    )
                    .unwrap();
                }
                let pair = &s["pair_columns"];
                format!(
                    "{},{},{},{}\n{},,,Otra\n",
                    s["column"].as_str().unwrap(),
                    pair["package"].as_str().unwrap_or("p"),
                    pair["certificate"].as_str().unwrap_or("c"),
                    exclude["column"].as_str().unwrap_or("x"),
                    "f6".repeat(32),
                )
            }
            // Enough entries that the one the exclusion removes is within
            // --max-excluded-ratio.
            "hosts" => "0.0.0.0 fake.example\n0.0.0.0 kept-1.example\n0.0.0.0 kept-2.example\n\
                        0.0.0.0 kept-3.example\n0.0.0.0 kept-4.example\n"
                .to_owned(),
            "adblock" => "||fake.example^\n".to_owned(),
            "psl" => FP_PSL_DAT.to_owned(),
            // As many distinct names of its own as the source's min_entries floor (plan 5c Task 15:
            // the shortener and hosting sources), so a hosting entry is never another list's name.
            "domains" if s.get("min_entries").is_some() => (0..s["min_entries"].as_u64().unwrap())
                .map(|i| format!("{}-{i}.example\n", s["id"].as_str().unwrap()))
                .collect(),
            _ => "fake.example\n".to_owned(),
        };
        std::fs::write(
            f.dir.join("downloads").join(s["id"].as_str().unwrap()),
            content,
        )
        .unwrap();
    }
    let res = korin()
        .args(["lists", "build", "--sources"])
        .arg(format!("{data}/sources.json"))
        .arg("--downloads")
        .arg(f.dir.join("downloads"))
        .arg("--own")
        .arg(format!("{data}/lists"))
        .arg("--never-block")
        .arg(format!("{data}/never-block.txt"))
        .arg("--out")
        .arg(f.out())
        // The own data files lists.yml passes, the false-positive control's among them (plan 5c Task FP-1).
        .args(["--own", &format!("shorteners={data}/acortadores.txt")])
        .args(["--own", &format!("hosting={data}/alojamientos.txt")])
        .args([
            "--own-exact",
            &format!("hosting={data}/alojamientos-exactos.txt"),
        ])
        .args(["--caution-exclude", &format!("{data}/no-precaucion.txt")])
        .args(["--restricted", &format!("{data}/sufijos-restringidos.txt")])
        .args(["--false-positives", &format!("{data}/falsos-positivos.txt")])
        .args([
            "--exact-user-content",
            &format!("{data}/alojamientos-exactos.txt"),
        ])
        .args(["--brands", &format!("{data}/marcas.json")])
        .args(["--tenancy", &format!("{data}/plataformas-multiusuario.txt")])
        .args([
            "--ads-trackers-exceptions",
            &format!("{data}/excepciones-anuncios-rastreo.txt"),
        ])
        .args([
            "--public-test-certificates",
            &format!("{data}/certificados-publicos-de-prueba.txt"),
        ])
        // The real canaries over a fabricated popularity list that has them (plan 5c Task FP-2).
        .args(popularity_args(
            &f.dir,
            &crux(&REAL_CANARIES.map(|c| (c, 1000))),
            "2026-11",
            REAL_CANARIES.len(),
            &format!("{data}/../scripts/testdata/popularidad-canarios.txt"),
        ))
        .args(["--generated-at", GEN_AT])
        .output()
        .unwrap();
    let out = assert_ok(&res);
    assert!(out.ends_with("publishable true\n"), "{out}");
    let ids: Vec<String> = f.manifest().lists.into_iter().map(|l| l.id).collect();
    // A kind with no source is not built. Since Plan 5c Task FP-R, `malware` has no source in V1.
    assert!(
        !sources["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["kind"] == "malware"),
        "sources.json has a malware source again: expect the malware list here"
    );
    assert_eq!(
        ids,
        [
            "ads",
            "trackers",
            "phishing",
            "hashes",
            "shorteners",
            "hosting",
            "psl"
        ],
        "{out}"
    );
    let m = f.manifest();
    assert!(m.lists[0].sources.iter().any(|s| s.name == "EgtKorin"));
    assert!(m.lists[0].sources.iter().any(|s| s.license == "Unlicense"));
    // Every published source is attributed; the kind "exclude" and "popularity" ones never are, nor
    // the held one of kind "stalkerware" (above).
    let names: Vec<&str> = m
        .lists
        .iter()
        .flat_map(|l| l.sources.iter().map(|s| s.name.as_str()))
        .collect();
    for s in sources["sources"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        assert_eq!(
            names.contains(&name),
            !["exclude", "popularity", "stalkerware"].contains(&s["kind"].as_str().unwrap()),
            "{name} in manifest"
        );
    }
    // The exclusion fixture removes one entry from each phishing source with an `exclude` (none since FP-R took
    // durablenapkin-scam and norwegianlist out).
    let excluding = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["kind"] == "phishing" && s.get("exclude").is_some())
        .count();
    assert!(
        stdout_line(&out, "phishing").contains(&format!("removed_excluded={excluding} ")),
        "{out}"
    );
}

// ---------------------------------------------------------------------------
// hashes-csv sources and per-source lines (Plan 5b Task 7c)
// ---------------------------------------------------------------------------

impl BuildFixture {
    /// Adds a `hashes-csv` source reading `column`.
    fn csv_source(&mut self, id: &str, column: &str, content: &str) -> &mut Self {
        self.source(id, "hashes", "hashes-csv", content);
        self.sources.last_mut().unwrap()["column"] = serde_json::json!(column);
        self
    }

    /// The per-source lines of a build's stdout, in order.
    fn source_lines(out: &str) -> Vec<&str> {
        out.lines().filter(|l| l.starts_with("source ")).collect()
    }
}

#[test]
fn build_prints_one_line_per_source() {
    let mut f = BuildFixture::new("source-lines");
    f.source(
        "dl",
        "ads",
        "domains",
        "a.example\nb.example\nnot a domain\na.example\n",
    )
    .source("ab", "ads", "adblock", "||c.example^\n")
    .source("ex", "exclude", "domains", "b.example\n")
    .source(
        "h",
        "hashes",
        "hashes",
        &format!("{}\nnope\n", "a1".repeat(32)),
    )
    .exclude("dl", &["ex"]);
    f.own("ads", "own.example\n");
    let out = assert_ok(&f.run(&["--max-excluded-ratio", "1"]));
    // The list lines come first and are the ones of before, byte for byte.
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[..2],
        [
            "ads entries=3 skipped=1 removed_never_block=0 removed_excluded=1 removed_allowed=0 bytes=60",
            "hashes entries=1 skipped=1 removed_never_block=0 removed_excluded=0 removed_allowed=0 bytes=44",
        ]
    );
    // Then one line per published source, in sources.json order: entries read from that source before
    // deduplication, exclusion and never-block; no line for own lists nor for kind "exclude" sources.
    assert_eq!(
        BuildFixture::source_lines(&out),
        [
            "source dl entries=3 skipped=1",
            // An adblock source counts its well-formed rules left out apart.
            "source ab entries=1 skipped=0 filtered=0",
            "source h entries=1 skipped=1",
            // The PSL the false-positive control needs (plan 5c Task FP-1), added by the fixture.
            "source psl entries=10 skipped=0",
        ]
    );
    // Then one line per kind built with none of its sources held.
    assert_eq!(
        lines[7..10],
        [
            "whole ads entries=3 from=ab,dl",
            "whole hashes entries=1 only=h:1",
            "whole psl entries=10 from=psl"
        ]
    );
    // Then the three rule-7 counts (plan 5c Task FP-5c), how rule 5 ran (here: pending) and the last line,
    // `publishable` (plan 5c Task FP-2).
    assert_eq!(lines.len(), 15, "{out}");
    assert_eq!(
        lines[10..13],
        [
            "retirada_lines 0",
            "retirada_relisted 0",
            "retirada_relisted_since none"
        ]
    );
    assert_eq!(
        lines[13..],
        [
            "popularity pending: rule 5 did not run; this build is never published",
            "publishable false"
        ]
    );
}

#[test]
fn build_reads_hashes_csv_column() {
    let mut f = BuildFixture::new("csv-column");
    let (a, b, c, cert) = (
        "a1".repeat(32),
        "b2".repeat(32),
        "c3".repeat(32),
        "d4".repeat(20),
    );
    let csv = format!(
        "SHA256,Package Name,Certificate,Version,App\r\n{a},com.a,{cert},1,A\r\n\
         {b},com.b,{cert},1,B\r\n{c},com.c,{cert},1,C\r\n"
    );
    f.csv_source("csv", "SHA256", &csv)
        .source("plain", "hashes", "hashes", &format!("{a}\n"));
    let out = assert_ok(&f.run(&[]));
    assert!(
        stdout_line(&out, "hashes").starts_with("hashes entries=3 skipped=0 "),
        "{out}"
    );
    assert_eq!(
        BuildFixture::source_lines(&out),
        [
            "source csv entries=3 skipped=0",
            "source plain entries=1 skipped=0"
        ]
    );
    let m = f.manifest();
    assert_eq!(m.lists.len(), 1);
    let names: Vec<&str> = m.lists[0].sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Source csv", "Source plain"]);
    let set = korin_core::hashset::HashSet256::from_bytes(&f.list_bytes("hashes")).unwrap();
    for x in [&a, &b, &c] {
        assert!(set.contains(&<[u8; 32]>::try_from(hex::decode(x).unwrap()).unwrap()));
    }
    // `column` never reaches manifest.json: every source object keeps exactly name, url and license.
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(f.out().join("manifest.json")).unwrap()).unwrap();
    for src in json["lists"][0]["sources"].as_array().unwrap() {
        let mut keys: Vec<&str> = src
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["license", "name", "url"]);
    }
}

#[test]
fn build_csv_empty_file_hash_dropped() {
    let mut f = BuildFixture::new("csv-empty-hash");
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let a = "a1".repeat(32);
    f.csv_source("csv", "SHA256", &format!("SHA256,x\n{empty},e\n{a},a\n"));
    let out = assert_ok(&f.run(&[]));
    // The empty-file hash is not an entry of its source (7c review m5): skipped there, and so for the kind.
    assert_eq!(
        BuildFixture::source_lines(&out),
        ["source csv entries=1 skipped=1"]
    );
    assert!(
        stdout_line(&out, "hashes").starts_with("hashes entries=1 skipped=1 "),
        "{out}"
    );
    let set = korin_core::hashset::HashSet256::from_bytes(&f.list_bytes("hashes")).unwrap();
    assert_eq!(set.len(), 1);
    assert!(!set.contains(&<[u8; 32]>::try_from(hex::decode(empty).unwrap()).unwrap()));
}

#[test]
fn build_source_with_only_the_empty_file_hash_fails_with_2() {
    // 7c review m5: the SHA-256 of zero bytes is never a hash-list entry, so a source whose only valid row is
    // that hash has no valid entries and is refused like any other dead source (plain lines and CSV alike).
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let mut f = BuildFixture::new("csv-only-empty-hash");
    f.source("dl", "ads", "domains", "a.example\n");
    f.csv_source("csv", "SHA256", &format!("SHA256,x\n{empty},e\n"));
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("source csv has no valid entries"));
    assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0);

    let mut f = BuildFixture::new("lines-only-empty-hash");
    f.source("dl", "ads", "domains", "a.example\n");
    f.source(
        "h",
        "hashes",
        "hashes",
        &format!("# only the empty file\n{}\n", empty.to_uppercase()),
    );
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("source h has no valid entries"));
}

/// Runs a build with a `hashes-csv` source edited by `edit` (plus a domain source); returns exit code and stderr.
fn build_csv_edited(name: &str, edit: impl FnOnce(&mut BuildFixture)) -> (Option<i32>, String) {
    let mut f = BuildFixture::new(name);
    f.source("dl", "ads", "domains", "a.example\n");
    f.csv_source("csv", "SHA256", &format!("SHA256\n{}\n", "a1".repeat(32)));
    edit(&mut f);
    let res = f.run(&[]);
    (
        res.status.code(),
        String::from_utf8_lossy(&res.stderr).into_owned(),
    )
}

#[test]
fn build_rejects_column_without_hashes_csv() {
    let (code, err) = build_csv_edited("col-no-csv", |f| {
        f.sources[0]["column"] = serde_json::json!("SHA256");
    });
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("column"), "{err}");
    let (code, err) = build_csv_edited("col-hashes", |f| {
        f.sources[1]["format"] = serde_json::json!("hashes");
    });
    assert_eq!(code, Some(1), "{err}");
    // column: a non-empty string of at most 64 bytes without control characters.
    for (n, bad) in [
        serde_json::json!(""),
        serde_json::json!("x".repeat(65)),
        serde_json::json!("SHA\n256"),
        serde_json::json!(5),
    ]
    .into_iter()
    .enumerate()
    {
        let (code, err) =
            build_csv_edited(&format!("col-bad-{n}"), |f| f.sources[1]["column"] = bad);
        assert_eq!(code, Some(1), "{err}");
    }
    let (code, err) = build_csv_edited("col-64", |f| {
        f.sources[1]["column"] = serde_json::json!("x".repeat(64));
        let csv = format!("{}\n{}\n", "x".repeat(64), "a1".repeat(32));
        std::fs::write(f.dir.join("downloads").join("csv"), csv).unwrap();
    });
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn build_rejects_hashes_csv_without_column() {
    let (code, err) = build_csv_edited("csv-no-col", |f| {
        f.sources[1].as_object_mut().unwrap().remove("column");
    });
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("column"), "{err}");
}

#[test]
fn build_rejects_hashes_csv_with_domain_kind() {
    let (code, err) = build_csv_edited("csv-domain-kind", |f| {
        f.sources[1]["kind"] = serde_json::json!("malware");
    });
    assert_eq!(code, Some(1), "{err}");
    let (code, err) = build_csv_edited("csv-exclude-kind", |f| {
        f.sources[1]["kind"] = serde_json::json!("exclude");
        f.sources[0]["exclude"] = serde_json::json!(["csv"]);
    });
    assert_eq!(code, Some(1), "{err}");
}

#[test]
fn build_rejects_exclude_on_hashes_csv() {
    let (code, err) = build_csv_edited("csv-excludes", |f| {
        f.sources[1]["exclude"] = serde_json::json!(["dl"]);
    });
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("exclude"), "{err}");
}

#[test]
fn build_rejects_hashes_csv_as_exclusion_target() {
    let (code, err) = build_csv_edited("csv-excluded", |f| {
        f.sources[0]["exclude"] = serde_json::json!(["csv"]);
    });
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("hash source"), "{err}");
}

#[test]
fn build_csv_missing_column_exits_2() {
    let (code, err) = build_csv_edited("csv-missing-col", |f| {
        let csv = format!("sha256,x\n{},y\n", "a1".repeat(32));
        std::fs::write(f.dir.join("downloads").join("csv"), csv).unwrap();
    });
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("source csv: "), "{err}");
    assert!(err.contains("\"SHA256\""), "{err}");
}

#[test]
fn never_block_drops_bare_platform_domain_keeps_subdomain() {
    // Its own never-block file (data/never-block.txt is not touched by Task 7c).
    let mut f = BuildFixture::new("nb-platform");
    f.source(
        "m",
        "malware",
        "domains",
        "firebaseio.com\nx.firebaseio.com\n",
    );
    f.never_block("# test fixture\nfirebaseio.com\n");
    // Plan 5c Task FP-1: a never-block name protects its subdomains up to their registrable domain (rule 3), so
    // the tenant stays only when the platform is in the tenancy file, which makes it its own registrable domain;
    // the bare apex then goes by rule 1, before never-block.
    f.file(
        "multiusuario.txt",
        "firebaseio.com\thttps://firebase.example/docs\t2026-12-20\n",
    );
    let out = assert_ok(&f.run(&[]));
    assert!(
        stdout_line(&out, "malware").contains("entries=1 skipped=0 removed_never_block=0"),
        "{out}"
    );
    assert!(out.contains("\nfp m rule=1 removed=1\n"), "{out}");
    let set = f.domain_set("malware");
    assert!(set.matches("x.firebaseio.com"));
    assert!(!set.matches("firebaseio.com"));
    assert!(!set.matches("y.firebaseio.com"));
    // Without the tenancy line the tenant is a subdomain of the protected name: out by rule 3.
    f.file(
        "multiusuario.txt",
        "otra-plataforma.test\thttps://otra-plataforma.test/docs\t2026-12-20\n",
    );
    f.source("m2", "malware", "domains", "kept.example\n");
    let out = assert_ok(&f.run(&[]));
    assert!(out.contains("\nfp m rule=3 removed=2\n"), "{out}");
    assert!(!f.domain_set("malware").matches("x.firebaseio.com"));
}

#[test]
fn source_with_no_valid_entries_fails_with_2() {
    let mut f = BuildFixture::new("dead-source");
    f.source("good", "ads", "domains", "a.example\nb.example\n")
        .source("dead", "ads", "domains", "<html>\n<body>error</body>\n");
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("dead"));
    assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0);

    // A source whose only entries are later removed by never-block is not "dead".
    let mut f = BuildFixture::new("nb-source");
    f.source("good", "ads", "domains", "a.example\n").source(
        "prot",
        "ads",
        "domains",
        "www.example.com\n",
    );
    f.never_block("www.example.com\n");
    assert_ok(&f.run(&[]));

    // An empty own list does not fail the build.
    let mut f = BuildFixture::new("empty-own");
    f.source("good", "ads", "domains", "a.example\n");
    f.own("ads", "# nothing yet\n");
    assert_ok(&f.run(&[]));
}

#[test]
fn hash_source_with_no_valid_entries_fails_with_2() {
    let mut f = BuildFixture::new("dead-hashes");
    f.source(
        "good",
        "hashes",
        "hashes",
        &format!("{}\n", "a1".repeat(32)),
    )
    .source("dead", "hashes", "hashes", "not a hash\n");
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("dead"));
}

#[test]
fn build_without_any_list_fails_with_2() {
    let f = BuildFixture::new("no-lists");
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0);
}

#[test]
fn malformed_urls_rejected_with_1() {
    for (i, url) in [
        "https://",
        "https:///path",
        "https:// x",
        "https://a b/c",
        "https://user@lists.example/a.txt",
        "https://user:pw@lists.example/a.txt",
        "https://lists.example/a\u{7}.txt",
        "https://lists.example/a.txt\n",
        "HTTPS://lists.example/a.txt",
        "ftp://lists.example/a.txt",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            build_with_edited_source(&format!("url-{i}"), |s| s["url"] = serde_json::json!(url)),
            Some(1),
            "{url:?}"
        );
    }
    for (i, url) in [
        "https://lists.example",
        "https://lists.example:8443/a.txt?x=1#y",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            build_with_edited_source(&format!("url-ok-{i}"), |s| s["url"] =
                serde_json::json!(url)),
            Some(0),
            "{url:?}"
        );
    }
}

#[test]
fn option_value_starting_with_dashes_is_a_usage_error() {
    let mut f = BuildFixture::new("dash-value");
    f.source("dl", "ads", "domains", "a.example\n");
    f.write_sources();
    let res = korin()
        .args(["lists", "build", "--sources", "--downloads"])
        .arg(f.dir.join("downloads"))
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&res.stderr).contains("--sources needs a value"),
        "{res:?}"
    );
}

#[test]
fn out_must_be_missing_or_empty() {
    let mut f = BuildFixture::new("out-check");
    f.source("dl", "ads", "domains", "a.example\n");
    let args = ["--generated-at", GEN_AT];

    // Non-empty directory: refused, existing content untouched.
    let stale = f.out().join("ads-0000000000000000.kfl");
    std::fs::write(&stale, b"old").unwrap();
    let res = f.run_into(&f.out(), &args);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert_eq!(std::fs::read(&stale).unwrap(), b"old");
    assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 1);

    // A regular file: refused.
    let file = f.dir.join("not-a-dir");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(f.run_into(&file, &args).status.code(), Some(1));

    // Missing (created, including parents) and empty directories are accepted.
    assert_ok(&f.run_into(&f.dir.join("new/nested"), &args));
    let empty = f.dir.join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert_ok(&f.run_into(&empty, &args));
}

// ---------------------------------------------------------------------------
// Per-source exclusion (`exclude`, `kind: "exclude"`)
// ---------------------------------------------------------------------------

impl BuildFixture {
    /// Sets `exclude` on the source `id`.
    fn exclude(&mut self, id: &str, excluded: &[&str]) -> &mut Self {
        let s = self
            .sources
            .iter_mut()
            .find(|s| s["id"] == id)
            .expect("source exists");
        s["exclude"] = serde_json::json!(excluded);
        self
    }
}

#[test]
fn exclude_removes_domains_of_excluded_source() {
    let mut f = BuildFixture::new("exclude");
    f.source("a", "phishing", "domains", "a.com\nb.com\n")
        .source("b", "exclude", "domains", "b.com\n")
        .exclude("a", &["b"]);
    let out = assert_ok(&f.run(&["--max-excluded-ratio", "1"]));
    assert_eq!(
        stdout_line(&out, "phishing"),
        "phishing entries=1 skipped=0 removed_never_block=0 removed_excluded=1 removed_allowed=0 bytes=44"
    );
    let set = f.domain_set("phishing");
    assert!(set.matches("a.com"));
    assert!(!set.matches("b.com"));
}

#[test]
fn exclude_only_subtracts_from_the_source_that_asks_for_it() {
    // Another source of the same kind that lists b.com by itself keeps it:
    // the subtraction happens before the union, not on the whole list.
    let mut f = BuildFixture::new("exclude-scope");
    f.source("a", "phishing", "domains", "a.com\nb.com\n")
        .source("c", "phishing", "domains", "b.com\n")
        .source("b", "exclude", "domains", "b.com\n")
        .exclude("a", &["b"]);
    assert_ok(&f.run(&["--max-excluded-ratio", "1"]));
    assert!(f.domain_set("phishing").matches("b.com"));
}

#[test]
fn exclude_adblock_rules_with_options_cover_subdomains() {
    // NorwegianList writes its scam-shop rules with options (`$doc`), which a
    // published adblock list skips. For subtraction the options are ignored and
    // `||name^` covers every subdomain of name.
    let mut f = BuildFixture::new("exclude-adblock");
    f.source(
        "a",
        "phishing",
        "hosts",
        "0.0.0.0 shop.example\n0.0.0.0 www.shop.example\n0.0.0.0 keep.example\n0.0.0.0 other.example\n",
    )
    .source(
        "n",
        "exclude",
        "adblock",
        "! comment\n||shop.example^$doc,domain=~x.*\n||other.example^\nsite.example##.ad\n",
    )
    .exclude("a", &["n"]);
    let out = assert_ok(&f.run(&["--max-excluded-ratio", "1"]));
    assert!(
        stdout_line(&out, "phishing").contains("removed_excluded=3"),
        "{out}"
    );
    let set = f.domain_set("phishing");
    assert!(set.matches("keep.example"));
    for gone in ["shop.example", "www.shop.example", "other.example"] {
        assert!(!set.matches(gone), "{gone}");
    }
}

#[test]
fn exclude_unknown_id_is_usage_error() {
    let mut f = BuildFixture::new("exclude-unknown");
    f.source("a", "phishing", "domains", "a.com\n")
        .exclude("a", &["nope"]);
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("nope"));
}

#[test]
fn invalid_exclude_specs_fail_with_1() {
    type Setup = fn(&mut BuildFixture);
    let cases: [(&str, Setup); 9] = [
        ("self", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .exclude("a", &["a"]);
        }),
        ("empty-array", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .source("b", "exclude", "domains", "b.com\n")
                .exclude("a", &[]);
        }),
        ("duplicate", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .source("b", "exclude", "domains", "b.com\n")
                .exclude("a", &["b", "b"]);
        }),
        ("not-array", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .source("b", "exclude", "domains", "b.com\n");
            f.sources[0]["exclude"] = serde_json::json!("b");
        }),
        ("not-string", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .source("b", "exclude", "domains", "b.com\n");
            f.sources[0]["exclude"] = serde_json::json!([1]);
        }),
        ("on-hashes", |f| {
            f.source("h", "hashes", "hashes", &format!("{}\n", "a1".repeat(32)))
                .source("b", "exclude", "domains", "b.com\n")
                .exclude("h", &["b"]);
        }),
        ("of-hashes", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .source("h", "hashes", "hashes", &format!("{}\n", "a1".repeat(32)))
                .exclude("a", &["h"]);
        }),
        ("exclude-kind-hashes-format", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .source("b", "exclude", "hashes", &format!("{}\n", "a1".repeat(32)))
                .exclude("a", &["b"]);
        }),
        ("unreferenced-exclude-source", |f| {
            f.source("a", "ads", "domains", "a.com\n")
                .source("b", "exclude", "domains", "b.com\n");
        }),
    ];
    for (name, setup) in cases {
        let mut f = BuildFixture::new(&format!("exclude-spec-{name}"));
        setup(&mut f);
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(1), "{name}");
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(
            err.contains("exclude") && !err.contains("unknown field"),
            "{name}: {err}"
        );
    }
}

#[test]
fn exclude_kind_is_never_published() {
    let mut f = BuildFixture::new("exclude-unpublished");
    f.source("a", "phishing", "domains", "a.com\nb.com\n")
        .source("b", "exclude", "domains", "b.com\nz.com\n")
        .exclude("a", &["b"]);
    let out = assert_ok(&f.run(&["--max-excluded-ratio", "1"]));
    // One list line, one source line and one `whole` line, and those of the fixture's `psl`: nothing for the kind "exclude" source.
    // Then the three rule-7 counts (plan 5c Task FP-5c), the popularity line and `publishable` (plan 5c Task FP-2).
    assert_eq!(out.lines().count(), 11, "{out}");
    assert_eq!(stdout_line(&out, "source"), "source a entries=2 skipped=0");
    let m = f.manifest();
    assert_eq!(m.lists.len(), 2);
    assert_eq!(m.lists[0].id, "phishing");
    let names: Vec<&str> = m.lists[0].sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Source a"]);
    let json = std::fs::read_to_string(f.out().join("manifest.json")).unwrap();
    assert!(!json.contains("exclude"), "{json}");
    assert!(!json.contains("Source b"), "{json}");
    assert!(!f.domain_set("phishing").matches("z.com"));
    // The phishing list, the fixture's psl and the manifest.
    assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 3);
}

#[test]
fn excluded_source_missing_or_dead_fails() {
    // Missing download: 1.
    let mut f = BuildFixture::new("exclude-missing");
    f.source("a", "phishing", "domains", "a.com\n")
        .source("b", "exclude", "domains", "b.com\n")
        .exclude("a", &["b"]);
    std::fs::remove_file(f.dir.join("downloads").join("b")).unwrap();
    assert_eq!(f.run(&[]).status.code(), Some(1));

    // No valid entry (error page): 2, the subtraction must never be skipped silently.
    let mut f = BuildFixture::new("exclude-dead");
    f.source("a", "phishing", "domains", "a.com\n")
        .source("b", "exclude", "adblock", "<html>error</html>\n")
        .exclude("a", &["b"]);
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains('b'));
}

// ---------------------------------------------------------------------------
// korin manifest check
// ---------------------------------------------------------------------------

/// `YYYY-MM-DDTHH:MM:SSZ` for Unix seconds (Hinnant's civil_from_days).
fn timestamp(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

const SHA: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn check_manifest(name: &str, json: &str, extra: &[&str]) -> std::process::Output {
    let dir = tmp(&format!("check-{name}"));
    let m = dir.join("manifest.json");
    std::fs::write(&m, json).unwrap();
    let res = korin()
        .args(["manifest", "check"])
        .arg(&m)
        .args(extra)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

fn manifest_with(generated_at: &str, lists: &str) -> String {
    format!(r#"{{"format":1,"generated_at":"{generated_at}","lists":[{lists}]}}"#)
}

fn list_json(id: &str, kind: &str, file: &str) -> String {
    format!(
        r#"{{"id":"{id}","kind":"{kind}","file":"{file}","sha256":"{SHA}","size":12,"sources":[]}}"#
    )
}

#[test]
fn manifest_check_accepts_valid_manifest() {
    let lists = [
        list_json("ads", "ads", "ads-275a021bbfb6489e.kfl"),
        list_json("hashes", "hashes", "hashes-275a021bbfb6489e.khs"),
    ]
    .join(",");
    for at in [now_unix() - 3600, now_unix() + 47 * 3600] {
        let res = check_manifest(
            "ok",
            &manifest_with(&timestamp(at), &lists),
            &["--max-future-hours", "48"],
        );
        assert_eq!(res.status.code(), Some(0), "{res:?}");
        assert!(String::from_utf8_lossy(&res.stdout).starts_with("OK lists=2"));
    }
}

#[test]
fn manifest_check_rejects_future_generated_at() {
    let lists = list_json("ads", "ads", "ads-275a021bbfb6489e.kfl");
    let at = timestamp(now_unix() + 49 * 3600);
    let res = check_manifest(
        "future",
        &manifest_with(&at, &lists),
        &["--max-future-hours", "48"],
    );
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("future"));
}

#[test]
fn manifest_check_rejects_bad_structure_names_and_kinds() {
    let at = timestamp(now_unix());
    let cases = [
        ("not-json", "nope".to_owned()),
        (
            "format",
            manifest_with(&at, "").replace("\"format\":1", "\"format\":2"),
        ),
        ("no-lists", manifest_with(&at, "")),
        (
            "exclude-kind",
            manifest_with(
                &at,
                &list_json("exclude", "exclude", "exclude-275a021bbfb6489e.kfl"),
            ),
        ),
        (
            "plain-name",
            manifest_with(&at, &list_json("ads", "ads", "ads.kfl")),
        ),
        (
            "wrong-ext",
            manifest_with(&at, &list_json("ads", "ads", "ads-275a021bbfb6489e.khs")),
        ),
        (
            "hash-prefix",
            manifest_with(&at, &list_json("ads", "ads", "ads-0000000000000000.kfl")),
        ),
        (
            "kind-mismatch",
            manifest_with(
                &at,
                &list_json("ads", "trackers", "ads-275a021bbfb6489e.kfl"),
            ),
        ),
        (
            "id-mismatch",
            manifest_with(&at, &list_json("x", "ads", "ads-275a021bbfb6489e.kfl")),
        ),
        (
            "bad-time",
            manifest_with(
                "2026-12-04 00:00:00",
                &list_json("ads", "ads", "ads-275a021bbfb6489e.kfl"),
            ),
        ),
    ];
    for (name, json) in cases {
        let res = check_manifest(name, &json, &["--max-future-hours", "48"]);
        assert_eq!(res.status.code(), Some(2), "{name}: {res:?}");
        assert!(
            !String::from_utf8_lossy(&res.stderr).contains("unknown or missing command"),
            "{name}"
        );
    }
}

#[test]
fn manifest_check_usage_errors_exit_2() {
    let json = manifest_with(
        &timestamp(now_unix()),
        &list_json("ads", "ads", "ads-275a021bbfb6489e.kfl"),
    );
    for extra in [
        &[][..],
        &["--max-future-hours"][..],
        &["--max-future-hours", "-1"][..],
        &["--max-future-hours", "abc"][..],
        &["--max-future-hours", "48", "--bogus", "x"][..],
    ] {
        let res = check_manifest("usage", &json, extra);
        assert_eq!(res.status.code(), Some(2), "{extra:?}: {res:?}");
        assert!(
            !String::from_utf8_lossy(&res.stderr).contains("unknown or missing command"),
            "{extra:?}"
        );
    }
    let res = korin()
        .args([
            "manifest",
            "check",
            "/nonexistent/manifest.json",
            "--max-future-hours",
            "48",
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
}

// ---------------------------------------------------------------------------
// Hash allow-list (`--hashes-allow`)
// ---------------------------------------------------------------------------

fn hashes_allow_fixture(name: &str, allow: &str) -> (BuildFixture, String, String) {
    let mut f = BuildFixture::new(name);
    let (a, b) = ("a1".repeat(32), "b2".repeat(32));
    f.source("h", "hashes", "hashes", &format!("{a}\n{b}\n"))
        .source("t", "hashes", "hashes", &format!("{a}\n"));
    std::fs::write(f.dir.join("hashes-allow.txt"), allow).unwrap();
    (f, a, b)
}

fn allow_arg(f: &BuildFixture) -> String {
    f.dir
        .join("hashes-allow.txt")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn hashes_allow_removes_allowed_hash_from_list() {
    let (f, a, b) = hashes_allow_fixture("allow", "");
    std::fs::write(
        f.dir.join("hashes-allow.txt"),
        format!("# legitimate binary, reported upstream\n{a}  # tool.exe\n\n"),
    )
    .unwrap();
    let arg = allow_arg(&f);
    let out = assert_ok(&f.run(&["--hashes-allow", &arg]));
    assert_eq!(
        stdout_line(&out, "hashes"),
        "hashes entries=1 skipped=0 removed_never_block=0 removed_excluded=0 removed_allowed=1 bytes=44"
    );
    let set = korin_core::hashset::HashSet256::from_bytes(&f.list_bytes("hashes")).unwrap();
    let h = |s: &str| <[u8; 32]>::try_from(hex::decode(s).unwrap()).unwrap();
    assert!(!set.contains(&h(&a)));
    assert!(set.contains(&h(&b)));
}

#[test]
fn hashes_allow_empty_file_changes_nothing() {
    let (f, _, _) = hashes_allow_fixture("allow-empty", "# nothing allowed yet\n");
    let without = assert_ok(&f.run(&[]));
    let arg = allow_arg(&f);
    let with = assert_ok(&f.run(&["--hashes-allow", &arg]));
    assert_eq!(without, with);
    assert!(stdout_line(&with, "hashes").contains("entries=2"), "{with}");
}

#[test]
fn hashes_allow_invalid_line_fails_with_1() {
    for (name, bad) in [
        ("upper", "A1".repeat(32)),
        ("short", "a1".repeat(31)),
        ("domain", "example.com".to_owned()),
        ("two", format!("{} {}", "a1".repeat(32), "b2".repeat(32))),
    ] {
        let (f, _, _) = hashes_allow_fixture(&format!("allow-bad-{name}"), &format!("{bad}\n"));
        let arg = allow_arg(&f);
        let res = f.run(&["--hashes-allow", &arg]);
        assert_eq!(res.status.code(), Some(1), "{name}: {res:?}");
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("invalid line"),
            "{name}: {res:?}"
        );
        assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0, "{name}");
    }
}

#[test]
fn real_hashes_allow_file_is_valid() {
    let mut f = BuildFixture::new("allow-real");
    f.source("h", "hashes", "hashes", &format!("{}\n", "a1".repeat(32)));
    let real = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../data/hashes-allow.txt"
    );
    assert_ok(&f.run(&["--hashes-allow", real]));
}

// ---------------------------------------------------------------------------
// Stable list names (--previous + --previous-dir)
// ---------------------------------------------------------------------------

const GEN_AT_NEXT: &str = "2026-12-05T04:41:00Z";

/// Copies the first build (`out`) to `prev/`, the published state the next
/// build reads, keeps its stdout (`stdout`), stamped, for `--previous-sources`, and
/// returns `(manifest, dir)`.
fn publish_first(f: &BuildFixture, stdout: &str) -> (PathBuf, PathBuf) {
    let text = stamped(&f.out().join("manifest.json"), stdout);
    std::fs::write(f.dir.join("prev-build.out"), text).unwrap();
    let prev = f.dir.join("prev");
    let _ = std::fs::remove_dir_all(&prev);
    std::fs::create_dir_all(&prev).unwrap();
    for e in std::fs::read_dir(f.out()).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), prev.join(e.file_name())).unwrap();
    }
    (prev.join("manifest.json"), prev)
}

/// Builds again into `out2` with `--previous`/`--previous-dir`.
fn build_next(
    f: &BuildFixture,
    manifest: &std::path::Path,
    dir: &std::path::Path,
) -> (String, String) {
    let out2 = f.dir.join("out2");
    let _ = std::fs::remove_dir_all(&out2);
    let res = f.run_into(
        &out2,
        &[
            "--generated-at",
            GEN_AT_NEXT,
            "--previous",
            manifest.to_str().unwrap(),
            "--previous-dir",
            dir.to_str().unwrap(),
            "--previous-sources",
            f.dir.join("prev-build.out").to_str().unwrap(),
        ],
    );
    let stdout = assert_ok(&res);
    (stdout, String::from_utf8(res.stderr).unwrap())
}

fn list_file(m: &korin_core::manifest::Manifest, id: &str) -> (String, String) {
    let l = m.lists.iter().find(|l| l.id == id).unwrap();
    (l.file.clone(), l.sha256.clone())
}

fn stable_fixture(name: &str) -> BuildFixture {
    let mut f = BuildFixture::new(name);
    f.source("dl", "ads", "hosts", "0.0.0.0 a.example b.example\n")
        .source("adb", "trackers", "adblock", "||t.example^\n")
        .source("h", "hashes", "hashes", &format!("{}\n", "d4".repeat(32)));
    f
}

fn next_manifest(f: &BuildFixture) -> korin_core::manifest::Manifest {
    let bytes = std::fs::read(f.dir.join("out2").join("manifest.json")).unwrap();
    korin_core::manifest::validate_manifest_json(&bytes).unwrap()
}

#[test]
fn unchanged_list_keeps_file_name_and_bytes() {
    let f = stable_fixture("stable-same");
    let first_out = assert_ok(&f.run(&[]));
    let first = f.manifest();
    let (m, dir) = publish_first(&f, &first_out);
    let (_, stderr) = build_next(&f, &m, &dir);
    let next = next_manifest(&f);
    for id in ["ads", "trackers", "hashes"] {
        let (file, sha) = list_file(&first, id);
        assert_eq!(list_file(&next, id), (file.clone(), sha), "{id}");
        assert_eq!(
            std::fs::read(f.dir.join("out2").join(&file)).unwrap(),
            std::fs::read(dir.join(&file)).unwrap(),
            "{id}"
        );
    }
    assert!(stderr.contains("ads: unchanged"), "{stderr}");
    assert!(stderr.contains("trackers: unchanged"), "{stderr}");
}

#[test]
fn changed_list_gets_new_name() {
    let mut f = stable_fixture("stable-changed");
    let first_out = assert_ok(&f.run(&[]));
    let first = f.manifest();
    let (m, dir) = publish_first(&f, &first_out);
    // One more ads entry; trackers unchanged.
    f.sources.clear();
    f.source(
        "dl",
        "ads",
        "hosts",
        "0.0.0.0 a.example b.example c.example\n",
    )
    .source("adb", "trackers", "adblock", "||t.example^\n")
    .source("h", "hashes", "hashes", &format!("{}\n", "d4".repeat(32)));
    build_next(&f, &m, &dir);
    let next = next_manifest(&f);
    let (old_file, _) = list_file(&first, "ads");
    let (new_file, _) = list_file(&next, "ads");
    assert_ne!(old_file, new_file);
    // A changed list never keeps the published key.
    let old = DomainSet::from_bytes(&std::fs::read(dir.join(&old_file)).unwrap()).unwrap();
    let new =
        DomainSet::from_bytes(&std::fs::read(f.dir.join("out2").join(&new_file)).unwrap()).unwrap();
    assert_ne!(old.key(), new.key());
    assert!(new.matches("c.example"));
    assert_eq!(list_file(&next, "trackers"), list_file(&first, "trackers"));
}

#[test]
fn previous_dir_with_tampered_file_is_rejected() {
    let f = stable_fixture("stable-tampered");
    let first_out = assert_ok(&f.run(&[]));
    let first = f.manifest();
    let (m, dir) = publish_first(&f, &first_out);
    let (ads, _) = list_file(&first, "ads");
    let (trackers, _) = list_file(&first, "trackers");
    // Tampered ads (same size, one value byte flipped) and missing trackers.
    let mut bytes = std::fs::read(dir.join(&ads)).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80;
    std::fs::write(dir.join(&ads), &bytes).unwrap();
    std::fs::remove_file(dir.join(&trackers)).unwrap();

    let (_, stderr) = build_next(&f, &m, &dir);
    let next = next_manifest(&f);
    for (id, old_file) in [("ads", &ads), ("trackers", &trackers)] {
        let (new_file, _) = list_file(&next, id);
        assert_ne!(
            &new_file, old_file,
            "{id}: unverified file must not be reused"
        );
        let old = DomainSet::from_bytes(&std::fs::read(f.out().join(old_file)).unwrap()).unwrap();
        let new =
            DomainSet::from_bytes(&std::fs::read(f.dir.join("out2").join(&new_file)).unwrap())
                .unwrap();
        assert_ne!(old.key(), new.key(), "{id}: recompiled under a new key");
    }
    assert!(stderr.contains("warning: ads"), "{stderr}");
    assert!(stderr.contains("warning: trackers"), "{stderr}");
}

#[test]
fn previous_dir_needs_previous() {
    let f = stable_fixture("stable-usage");
    let dir = f.dir.join("prev");
    std::fs::create_dir_all(&dir).unwrap();
    let res = f.run(&["--previous-dir", dir.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("--previous-dir needs --previous"));
}

#[test]
fn previous_with_foreign_file_names_is_not_reused() {
    // A previous manifest whose `file` is not <kind>-<16 hex>.kfl is ignored for
    // reuse (the build still succeeds and draws a new key).
    let f = stable_fixture("stable-foreign");
    let first_out = assert_ok(&f.run(&[]));
    let (_, dir) = publish_first(&f, &first_out);
    let first = f.manifest();
    let (ads, sha) = list_file(&first, "ads");
    let size = std::fs::metadata(dir.join(&ads)).unwrap().len();
    std::fs::copy(dir.join(&ads), dir.join("ads.kfl")).unwrap();
    let doc = serde_json::json!({"format": 1, "generated_at": GEN_AT, "lists": [
        {"id": "ads", "kind": "ads", "file": "ads.kfl", "sha256": sha, "size": size, "sources": []}
    ]});
    let m = dir.join("foreign.json");
    std::fs::write(&m, doc.to_string()).unwrap();
    // build.out stamped with the manifest it is the baseline of (review N2).
    std::fs::write(f.dir.join("prev-build.out"), stamped(&m, &first_out)).unwrap();
    let (_, stderr) = build_next(&f, &m, &dir);
    assert_ne!(list_file(&next_manifest(&f), "ads").0, ads);
    assert!(stderr.contains("warning: ads"), "{stderr}");
}

// ---------------------------------------------------------------------------
// Per-source safety bounds (CI audit I1, I2, M7)
// ---------------------------------------------------------------------------

/// `n` distinct domains `<prefix>-<i>.example`, one per line.
fn domains(prefix: &str, n: usize) -> String {
    (0..n).map(|i| format!("{prefix}-{i}.example\n")).collect()
}

/// I1: a source that collapses against the previous build's per-source
/// lines (`--previous-sources`, the build's own stdout) fails closed and
/// names the source; `--source-min-ratio` sets the bound.
#[test]
fn source_collapse_against_previous_fails_with_2() {
    let mut f = BuildFixture::new("source-collapse");
    f.source("big", "malware", "domains", &domains("big", 1000))
        .source("stalker", "malware", "domains", &domains("st", 50));
    let first = assert_ok(&f.run(&[]));
    let (m, _) = publish_first(&f, &first);
    let prev = f.dir.join("prev-build.out");
    let args = |extra: &[&'static str]| {
        let mut a = vec![
            "--generated-at".to_owned(),
            GEN_AT_NEXT.to_owned(),
            "--previous".to_owned(),
            m.to_string_lossy().into_owned(),
            "--previous-sources".to_owned(),
            prev.to_string_lossy().into_owned(),
        ];
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        a
    };
    let run = |extra: &[&'static str]| {
        let a = args(extra);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let out2 = f.dir.join("out2");
        let _ = std::fs::remove_dir_all(&out2);
        f.run_into(&out2, &a)
    };
    // stalker 50 -> 1: the merged list barely shrinks, the source collapsed.
    std::fs::write(f.dir.join("downloads").join("stalker"), domains("st", 1)).unwrap();
    let res = run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    let err = String::from_utf8_lossy(&res.stderr);
    assert!(err.contains("stalker"), "{err}");
    assert!(!f.dir.join("out2").join("manifest.json").exists());
    // Exactly half is allowed; the ratio is configurable.
    std::fs::write(f.dir.join("downloads").join("stalker"), domains("st", 25)).unwrap();
    assert_ok(&run(&[]));
    std::fs::write(f.dir.join("downloads").join("stalker"), domains("st", 24)).unwrap();
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_ok(&run(&["--source-min-ratio", "0.4"]));
    // A source new since the previous build is not compared.
    f.source("new", "malware", "domains", &domains("new", 3));
    let a = args(&["--source-min-ratio", "0.4"]);
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let out2 = f.dir.join("out2");
    let _ = std::fs::remove_dir_all(&out2);
    assert_ok(&f.run_into(&out2, &a));
}

/// Review I4: with `--previous`, `--previous-sources` is required, and a
/// file that is missing, empty, unparsable or lacks a source the previous
/// manifest lists (matched by URL) fails closed: the shrink check is never
/// silently off.
#[test]
fn previous_without_its_source_counts_fails_closed() {
    let mut f = BuildFixture::new("prev-sources-required");
    f.source("big", "malware", "domains", &domains("big", 100))
        .source("stalker", "malware", "domains", &domains("st", 50));
    let first = assert_ok(&f.run(&[]));
    let (m, _) = publish_first(&f, &first);
    let m = m.to_str().unwrap().to_owned();
    let next = ["--generated-at", GEN_AT_NEXT, "--previous", m.as_str()];
    let run = |extra: &[&str]| {
        let mut args = next.to_vec();
        args.extend_from_slice(extra);
        let out2 = f.dir.join("out2");
        let _ = std::fs::remove_dir_all(&out2);
        f.run_into(&out2, &args)
    };
    // No --previous-sources: usage error.
    let res = run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("--previous-sources"));
    // Missing file.
    let missing = f.dir.join("nope.out");
    let res = run(&["--previous-sources", missing.to_str().unwrap()]);
    assert_ne!(res.status.code(), Some(0), "{res:?}");
    // Empty, or no source lines.
    for text in ["", "list malware entries=150\n"] {
        let p = f.dir.join("empty.out");
        std::fs::write(&p, text).unwrap();
        let res = run(&["--previous-sources", p.to_str().unwrap()]);
        assert_eq!(res.status.code(), Some(2), "{text:?}: {res:?}");
    }
    // Unparsable.
    let p = f.dir.join("bad.out");
    std::fs::write(&p, "source big entries=many skipped=0\n").unwrap();
    assert_ne!(
        run(&["--previous-sources", p.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    // A source the previous manifest lists is missing from the file.
    let p = f.dir.join("partial.out");
    let only_big: String = first
        .lines()
        .filter(|l| l.starts_with("source big "))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&p, stamped(std::path::Path::new(&m), &only_big)).unwrap();
    let res = run(&["--previous-sources", p.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("stalker"));
    // The whole previous build.out passes, and the collapse is then caught.
    let p = f.dir.join("prev-build.out");
    assert_ok(&run(&["--previous-sources", p.to_str().unwrap()]));
    std::fs::write(f.dir.join("downloads").join("stalker"), domains("st", 1)).unwrap();
    let res = run(&["--previous-sources", p.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("stalker"));
}

/// Review N2: `--previous-sources` is bound to `--previous` by its first
/// line, `manifest-sha256 <hex>` of the manifest it was built with (the
/// lists workflow stamps it). Without that line, or with another
/// manifest's (an older build's `build.out`), the build fails with 2;
/// without `--previous` it is a usage error.
#[test]
fn previous_sources_bound_to_the_previous_manifest() {
    let mut f = BuildFixture::new("prev-sources-bound");
    f.source("dl", "malware", "domains", &domains("d", 20));
    let first = assert_ok(&f.run(&[]));
    let (m, _) = publish_first(&f, &first);
    let older = f.dir.join("older-manifest.json");
    std::fs::write(&older, b"{\"older\": true}").unwrap();
    let m = m.to_str().unwrap().to_owned();
    let run = |text: &str| {
        let p = f.dir.join("candidate.out");
        std::fs::write(&p, text).unwrap();
        let out2 = f.dir.join("out2");
        let _ = std::fs::remove_dir_all(&out2);
        let args = [
            "--generated-at",
            GEN_AT_NEXT,
            "--previous",
            m.as_str(),
            "--previous-sources",
            p.to_str().unwrap(),
        ];
        f.run_into(&out2, &args)
    };
    let good = stamped(std::path::Path::new(&m), &first);
    assert_ok(&run(&good));
    let res = run(&first);
    assert_eq!(res.status.code(), Some(2), "unstamped: {res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("manifest-sha256"));
    let res = run(&stamped(&older, &first));
    assert_eq!(res.status.code(), Some(2), "other manifest: {res:?}");
    // The line must come first, exactly.
    let res = run(&format!("{first}{}", good.lines().next().unwrap()));
    assert_eq!(res.status.code(), Some(2), "not first: {res:?}");
    let res = run(&good.replacen("manifest-sha256 ", "manifest-sha256  ", 1));
    assert_eq!(res.status.code(), Some(2), "spacing: {res:?}");
    let res = run(&good
        .to_uppercase()
        .replacen("MANIFEST-SHA256", "manifest-sha256", 1));
    assert_ne!(res.status.code(), Some(0), "upper hex: {res:?}");
    // --previous-sources without --previous.
    let p = f.dir.join("prev-build.out");
    let res = f.run(&["--previous-sources", p.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
}

/// Review N6: two sources that share a URL each need their own line: the
/// one without is never taken for a new source and left unchecked.
#[test]
fn sources_sharing_a_url_each_need_a_line() {
    let mut f = BuildFixture::new("prev-sources-shared-url");
    f.source("a", "malware", "domains", &domains("a", 20))
        .source("b", "phishing", "domains", &domains("b", 20));
    f.sources[1]["url"] = f.sources[0]["url"].clone();
    let first = assert_ok(&f.run(&[]));
    let (m, _) = publish_first(&f, &first);
    let only_a: String = first
        .lines()
        .filter(|l| !l.starts_with("source b "))
        .map(|l| format!("{l}\n"))
        .collect();
    let p = f.dir.join("only-a.out");
    std::fs::write(&p, stamped(&m, &only_a)).unwrap();
    let out2 = f.dir.join("out2");
    let args = [
        "--generated-at",
        GEN_AT_NEXT,
        "--previous",
        m.to_str().unwrap(),
        "--previous-sources",
        p.to_str().unwrap(),
    ];
    let res = f.run_into(&out2, &args);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        String::from_utf8_lossy(&res.stderr).contains("source b "),
        "{res:?}"
    );
    let _ = std::fs::remove_dir_all(&out2);
    let p = f.dir.join("prev-build.out");
    let args = [
        "--generated-at",
        GEN_AT_NEXT,
        "--previous",
        m.to_str().unwrap(),
        "--previous-sources",
        p.to_str().unwrap(),
    ];
    assert_ok(&f.run_into(&out2, &args));
}

/// I1: a floor for every published source (`--source-min-entries`).
#[test]
fn source_below_floor_fails_with_2() {
    let mut f = BuildFixture::new("source-floor");
    f.source("small", "ads", "domains", &domains("s", 5));
    assert_ok(&f.run(&[]));
    let res = f.run(&["--source-min-entries", "6"]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("small"));
    assert_ok(&f.run(&["--source-min-entries", "5"]));
}

/// I2: an exclusion that names a one-label suffix (a TLD) is refused, with
/// its options stripped or not.
#[test]
fn exclusion_of_a_tld_fails_with_2() {
    for rule in ["||com^\n", "||net^$important\n"] {
        let mut f = BuildFixture::new("exclude-tld");
        f.source(
            "scam",
            "phishing",
            "hosts",
            "0.0.0.0 evil-scam.com\n0.0.0.0 phish.net\n0.0.0.0 bad.org\n",
        )
        .source(
            "nordic",
            "exclude",
            "adblock",
            &format!("||ok.example^\n{rule}"),
        )
        .exclude("scam", &["nordic"]);
        let res = f.run(&["--max-excluded-ratio", "1"]);
        assert_eq!(res.status.code(), Some(2), "{rule}: {res:?}");
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(err.contains("nordic"), "{err}");
    }
}

/// I2: an exclusion may not remove more than a bounded share of a source
/// (`--max-excluded-ratio`, 0.2 by default).
#[test]
fn exclusion_removing_too_much_fails_with_2() {
    let mut f = BuildFixture::new("exclude-share");
    f.source("a", "phishing", "domains", &domains("a", 10))
        .source(
            "b",
            "exclude",
            "domains",
            "a-0.example\na-1.example\na-2.example\n",
        )
        .exclude("a", &["b"]);
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("source a"));
    assert_ok(&f.run(&["--max-excluded-ratio", "0.3"]));
    // Two of ten (20 %) is within the default.
    std::fs::write(
        f.dir.join("downloads").join("b"),
        "a-0.example\na-1.example\n",
    )
    .unwrap();
    assert_ok(&f.run(&[]));
}

/// M7: a source whose share of skipped lines is over the bound (format
/// drift upstream) fails closed (`--max-skipped-ratio`, 0.5 by default).
#[test]
fn skipped_share_over_bound_fails_with_2() {
    let mut f = BuildFixture::new("skipped-share");
    f.source(
        "drift",
        "ads",
        "domains",
        "ok.example\nnot a domain\nalso bad\n!!!\n",
    );
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(String::from_utf8_lossy(&res.stderr).contains("drift"));
    assert_ok(&f.run(&["--max-skipped-ratio", "0.75"]));
    // Half skipped is within the default.
    std::fs::write(
        f.dir.join("downloads").join("drift"),
        "ok.example\nnot a domain\n",
    )
    .unwrap();
    assert_ok(&f.run(&[]));
}

#[test]
fn bad_source_bound_arguments_fail_with_1() {
    let mut f = BuildFixture::new("bound-args");
    f.source("dl", "ads", "domains", "a.example\n");
    let missing = f.dir.join("nope.out");
    let garbled = f.dir.join("garbled.out");
    std::fs::write(&garbled, "source dl entries=x skipped=0\n").unwrap();
    for extra in [
        vec!["--source-min-ratio", "2"],
        vec!["--source-min-entries", "-1"],
        vec!["--max-excluded-ratio", "x"],
        vec!["--max-skipped-ratio", "1.1"],
        vec!["--previous-sources", missing.to_str().unwrap()],
        vec!["--previous-sources", garbled.to_str().unwrap()],
    ] {
        let res = f.run(&extra);
        assert_eq!(res.status.code(), Some(1), "{extra:?}: {res:?}");
    }
}

/// A source that mixes hashes with other indicators (as
/// Talos's `.txt` files do) may raise its own `max_skipped_ratio` in
/// `sources.json`, up to 0.95 and only with its own `min_entries` floor.
mod per_source_skip_bound {
    use super::*;

    /// `valid` distinct SHA-256 lines and `other` lines of IPs, URLs and
    /// domains, interleaved.
    fn mixed(valid: usize, other: usize) -> String {
        let mut s = String::new();
        for i in 0..valid.max(other) {
            if i < valid {
                s.push_str(&format!("{:064x}\n", i + 1));
            }
            if i < other && i % 2 == 0 {
                s.push_str(&format!("198.51.100.{}\n", i % 250));
            } else if i < other {
                s.push_str(&format!("hxxp://bad{i}.example/x\n"));
            }
        }
        s
    }

    fn fixture(
        name: &str,
        valid: usize,
        other: usize,
        bound: Option<serde_json::Value>,
    ) -> BuildFixture {
        let mut f = BuildFixture::new(name);
        f.source("talos", "hashes", "hashes", &mixed(valid, other));
        if let Some(serde_json::Value::Object(extra)) = bound {
            let obj = f.sources[0].as_object_mut().unwrap();
            obj.extend(extra);
        }
        f
    }

    fn stderr(res: &std::process::Output) -> String {
        String::from_utf8_lossy(&res.stderr).into_owned()
    }

    /// 62 % of the lines are not hashes: the default bound refuses it,
    /// 0.9 with a floor it meets publishes it.
    #[test]
    fn mixed_source_needs_its_own_bound() {
        let f = fixture("mixed-default", 38, 62, None);
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(stderr(&res).contains("talos"), "{}", stderr(&res));
        let f = fixture(
            "mixed-raised",
            38,
            62,
            Some(serde_json::json!({"max_skipped_ratio": 0.9, "min_entries": 30})),
        );
        let out = assert_ok(&f.run(&[]));
        assert!(out.contains("source talos entries=38 skipped=62"), "{out}");
    }

    /// A raised ratio without a floor is refused before anything is built.
    #[test]
    fn raised_ratio_without_floor_is_refused() {
        let f = fixture(
            "mixed-no-floor",
            38,
            62,
            Some(serde_json::json!({"max_skipped_ratio": 0.9})),
        );
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(1), "{res:?}");
        let e = stderr(&res);
        assert!(e.contains("talos") && e.contains("min_entries"), "{e}");
        assert!(std::fs::read_dir(f.out()).unwrap().next().is_none());
    }

    /// A yield under the source's floor fails and names the source.
    #[test]
    fn yield_under_the_floor_fails() {
        let f = fixture(
            "mixed-floor",
            38,
            62,
            Some(serde_json::json!({"max_skipped_ratio": 0.9, "min_entries": 50})),
        );
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        let e = stderr(&res);
        assert!(
            e.contains("source talos") && e.contains("min_entries 50"),
            "{e}"
        );
    }

    /// Above its raised ratio a source still fails, and the ratio itself
    /// may not pass 0.95 (never 1).
    #[test]
    fn ratio_is_still_a_bound_and_capped() {
        let f = fixture(
            "mixed-over",
            5,
            95,
            Some(serde_json::json!({"max_skipped_ratio": 0.9, "min_entries": 5})),
        );
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(stderr(&res).contains("talos"));
        for r in [0.96, 1.0, -0.1] {
            let f = fixture(
                "mixed-cap",
                38,
                62,
                Some(serde_json::json!({"max_skipped_ratio": r, "min_entries": 30})),
            );
            let res = f.run(&[]);
            assert_eq!(res.status.code(), Some(1), "{r}: {res:?}");
            assert!(stderr(&res).contains("max_skipped_ratio"), "{r}");
        }
        // A floor of zero is no floor.
        let f = fixture(
            "mixed-zero-floor",
            38,
            62,
            Some(serde_json::json!({"max_skipped_ratio": 0.9, "min_entries": 0})),
        );
        assert_eq!(f.run(&[]).status.code(), Some(1));
    }
}

// ---------------------------------------------------------------------------
// Caution kinds: shorteners, hosting, psl (plan 5c Task 11)
// ---------------------------------------------------------------------------

/// A small `public_suffix_list.dat` with both sections.
const PSL_DAT: &str = "// comentario\n// ===BEGIN ICANN DOMAINS===\ncom\nuk\nco.uk\n\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n";

impl BuildFixture {
    /// Writes `content` to `name` in the fixture's directory and returns its path as a string.
    fn file(&self, name: &str, content: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }
}

#[test]
fn psl_format_builds_kps1() {
    let mut f = BuildFixture::new("psl");
    f.source("psl", "psl", "psl", PSL_DAT);
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        stdout_line(&out, "psl"),
        "psl entries=4 skipped=0 removed_never_block=0 removed_excluded=0 removed_allowed=0 bytes=28"
    );
    assert!(out.contains("source psl entries=4 skipped=0"), "{out}");
    let m = f.manifest();
    assert_eq!(m.lists.len(), 1);
    let psl = &m.lists[0];
    assert_eq!(psl.id, "psl");
    assert_eq!(psl.kind, korin_core::manifest::ListKind::Psl);
    assert_eq!(psl.file, format!("psl-{}.kps", &psl.sha256[..16]));
    let bytes = f.list_bytes("psl");
    assert_eq!(
        bytes,
        korin_core::check::kps1_from_psl_dat(PSL_DAT).unwrap()
    );
    assert_eq!(bytes, b"KPS1\nco.uk\ncom\ngithub.io\nuk\n");
    korin_core::check::PublicSuffixes::from_kps1(&bytes).unwrap();

    // The format and the kind go together; one PSL source only; a bad file fails closed.
    let code = |edit: &dyn Fn(&mut BuildFixture)| {
        let mut f = BuildFixture::new("psl-bad");
        edit(&mut f);
        f.run(&[]).status.code()
    };
    assert_eq!(
        code(&|f| {
            f.source("p", "psl", "domains", "com\n");
        }),
        Some(1)
    );
    assert_eq!(
        code(&|f| {
            f.source("p", "shorteners", "psl", PSL_DAT);
        }),
        Some(1)
    );
    assert_eq!(
        code(&|f| {
            f.source("p", "psl", "psl", PSL_DAT)
                .source("q", "psl", "psl", PSL_DAT);
        }),
        Some(1)
    );
    assert_eq!(
        code(&|f| {
            f.source("p", "psl", "psl", "com\nuk\n");
        }),
        Some(2)
    );
}

#[test]
fn own_shorteners_are_kept_and_excluded_names_dropped() {
    let mut f = BuildFixture::new("own-caution");
    f.source(
        "sh",
        "shorteners",
        "domains",
        "bit.ly\nfoo.example\nbar.example\nkept.example\n",
    );
    let own = f.file("acortadores.txt", "# propios\nbit.ly\nowned.example\n");
    let exclude = f.file(
        "no-precaucion.txt",
        "# tipo dominio\nshorteners foo.example\nshorteners bit.ly\nshorteners owned.example\n\nhosting bar.example\n",
    );
    let own_arg = format!("shorteners={own}");
    let out = assert_ok(&f.run(&["--own", &own_arg, "--caution-exclude", &exclude]));
    assert_eq!(
        stdout_line(&out, "shorteners"),
        "shorteners entries=4 skipped=0 removed_never_block=0 removed_excluded=1 removed_allowed=0 bytes=68"
    );
    let m = f.manifest();
    let sh = m.lists.iter().find(|l| l.id == "shorteners").unwrap();
    assert!(sh.file.starts_with("shorteners-") && sh.file.ends_with(".kfl"));
    let names: Vec<(&str, &str)> = sh
        .sources
        .iter()
        .map(|s| (s.name.as_str(), s.license.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("Source sh", "MIT"),
            ("EgtKorin (lista propia)", "Apache-2.0")
        ]
    );
    assert_eq!(
        sh.sources[1].url,
        "https://github.com/Egt17baa/EgtKorin/blob/main/data/acortadores.txt"
    );
    let set = f.domain_set("shorteners");
    // The own entries are kept although `--caution-exclude` names them, and win over a source's
    // entry of the same name: `--own` entries are suffixes, so `bit.ly` is no longer exact.
    assert!(set.matches_normalized("x.bit.ly").is_some());
    assert!(!set.matches_exact_entry("bit.ly"));
    assert!(set.matches_normalized("x.owned.example").is_some());
    // The excluded name of a source is dropped, the rest kept as the source has it (exact); the
    // exclusion is per kind.
    assert!(set.matches_normalized("foo.example").is_none());
    assert!(set.matches_exact_entry("bar.example"));
    assert!(set.matches_normalized("x.bar.example").is_none());
    assert!(set.matches_exact_entry("kept.example"));

    // Arguments: a kind that is not a caution domain kind, twice the same kind, a missing or
    // invalid own file, and a bad exclusion line are refused.
    let bad = f.file("bad.txt", "ok.example\nnot a domain!\n");
    let missing = f.dir.join("missing.txt").to_string_lossy().into_owned();
    for extra in [
        vec!["--own".to_owned(), format!("ads={own}")],
        vec!["--own".to_owned(), format!("psl={own}")],
        vec!["--own-exact".to_owned(), format!("phishing={own}")],
        vec![
            "--own".to_owned(),
            own_arg.clone(),
            "--own".to_owned(),
            own_arg.clone(),
        ],
        vec!["--own".to_owned(), format!("shorteners={missing}")],
        vec!["--own".to_owned(), format!("shorteners={bad}")],
        vec![
            "--caution-exclude".to_owned(),
            exclude.clone(),
            "--caution-exclude".to_owned(),
            exclude.clone(),
        ],
    ] {
        let args: Vec<&str> = extra.iter().map(String::as_str).collect();
        assert_eq!(f.run(&args).status.code(), Some(1), "{extra:?}");
    }
    for line in [
        "phishing evil.example",
        "shorteners",
        "shorteners a.example b.example",
        "hosting not a domain!",
        "psl com",
    ] {
        let ex = f.file("ex.txt", &format!("{line}\n"));
        assert_eq!(
            f.run(&["--caution-exclude", &ex]).status.code(),
            Some(1),
            "{line:?}"
        );
    }
}

#[test]
fn caution_kinds_skip_never_block() {
    let mut f = BuildFixture::new("caution-never");
    f.source("sh", "shorteners", "domains", "bit.ly\n")
        .source("ho", "hosting", "adblock", "||github.io^\n||pages.dev^\n")
        .source("ph", "phishing", "domains", "github.io\nevil.example\n");
    f.never_block("github.io\nbit.ly\npages.dev\n");
    let out = assert_ok(&f.run(&[]));
    assert!(
        stdout_line(&out, "shorteners").contains("entries=1 skipped=0 removed_never_block=0"),
        "{out}"
    );
    assert!(
        stdout_line(&out, "hosting").contains("entries=1 skipped=0 removed_never_block=0"),
        "{out}"
    );
    // `pages.dev` (never-block, not a public suffix here) is taken out by the hosting guard,
    // not by never-block; `github.io` is a public suffix and stays.
    assert!(
        out.contains("\nfp-guard ho rule=h3 not_a_platform=1\n"),
        "{out}"
    );
    // `github.io` is a public suffix: the false-positive control takes it out of phishing first (rule 1).
    assert!(
        stdout_line(&out, "phishing").contains("entries=1 skipped=0 removed_never_block=0"),
        "{out}"
    );
    assert!(out.contains("\nfp ph rule=1 removed=1\n"), "{out}");
    assert!(f.domain_set("shorteners").matches("bit.ly"));
    let hosting = f.domain_set("hosting");
    assert!(hosting.matches_proper_parent("user.github.io").is_some());
    assert!(hosting.matches_proper_parent("x.pages.dev").is_none());
    assert!(!f.domain_set("phishing").matches("github.io"));
    // Kinds in their fixed manifest order, the caution kinds after the blocking ones.
    let ids: Vec<String> = f.manifest().lists.into_iter().map(|l| l.id).collect();
    assert_eq!(ids, ["phishing", "shorteners", "hosting", "psl"]);
}

/// CORE-P28: a CSV row that starts with `#` after the header is a rejected row, counted in
/// `skipped` like any other, never dropped silently.
#[test]
fn csv_comment_rows_are_counted() {
    let mut f = BuildFixture::new("csv-comment");
    let (a, b) = ("ab".repeat(32), "cd".repeat(32));
    f.source(
        "csv",
        "hashes",
        "hashes-csv",
        &format!("# cabecera comentada\nSHA256,x\n{a},uno\n# {b},dos\n\n"),
    );
    f.sources[0]["column"] = serde_json::json!("SHA256");
    let out = assert_ok(&f.run(&[]));
    assert!(out.contains("source csv entries=1 skipped=1"), "{out}");
    assert!(
        stdout_line(&out, "hashes").starts_with("hashes entries=1 skipped=1 "),
        "{out}"
    );
}

/// Review point 6: an exact user-content site in `hosting` stays an `Exact` entry even
/// when the never-block list has it and its parent: the caution kinds never go through
/// never-block, and `--caution-exclude` never touches the own lists.
#[test]
fn exact_hosting_entry_survives_never_block_parent() {
    let mut f = BuildFixture::new("exact-hosting");
    f.source(
        "ho",
        "hosting",
        "adblock",
        "||github.io^\n||sites.google.com^\n",
    );
    f.never_block("google.com\nsites.google.com\n");
    let exact = f.file("alojamientos-exactos.txt", "sites.google.com\n");
    let own = f.file("alojamientos.txt", "netlify.app\n");
    let exclude = f.file("no-precaucion.txt", "hosting sites.google.com\n");
    let exact_arg = format!("hosting={exact}");
    let own_arg = format!("hosting={own}");
    let out = assert_ok(&f.run(&[
        "--own-exact",
        &exact_arg,
        "--own",
        &own_arg,
        "--caution-exclude",
        &exclude,
    ]));
    assert!(
        stdout_line(&out, "hosting").contains("entries=3 skipped=0 removed_never_block=0"),
        "{out}"
    );
    let set = f.domain_set("hosting");
    assert!(set.matches_exact_entry("sites.google.com"));
    assert!(set.matches_normalized("x.sites.google.com").is_none());
    assert!(set.matches_proper_parent("sites.google.com").is_none());
    assert!(set.matches_proper_parent("x.netlify.app").is_some());
    assert!(set.matches_proper_parent("x.github.io").is_some());
    let m = f.manifest();
    let urls: Vec<&str> = m.lists[0].sources.iter().map(|s| s.url.as_str()).collect();
    assert_eq!(
        urls,
        [
            "https://lists.example/ho.txt",
            "https://github.com/Egt17baa/EgtKorin/blob/main/data/alojamientos.txt",
            "https://github.com/Egt17baa/EgtKorin/blob/main/data/alojamientos-exactos.txt",
        ]
    );
}

#[test]
fn manifest_check_accepts_caution_kinds_and_refuses_unknown_ones() {
    let at = timestamp(now_unix());
    let lists = [
        list_json(
            "shorteners",
            "shorteners",
            "shorteners-275a021bbfb6489e.kfl",
        ),
        list_json("hosting", "hosting", "hosting-275a021bbfb6489e.kfl"),
        list_json("psl", "psl", "psl-275a021bbfb6489e.kps"),
    ]
    .join(",");
    let res = check_manifest(
        "caution",
        &manifest_with(&at, &lists),
        &["--max-future-hours", "48"],
    );
    assert_eq!(res.status.code(), Some(0), "{res:?}");
    for (name, extra) in [
        (
            "psl-kfl",
            list_json("psl", "psl", "psl-275a021bbfb6489e.kfl"),
        ),
        (
            "hosting-kps",
            list_json("hosting", "hosting", "hosting-275a021bbfb6489e.kps"),
        ),
        (
            "unknown",
            list_json("future", "future", "future-275a021bbfb6489e.kfl"),
        ),
    ] {
        let json = manifest_with(
            &at,
            &[list_json("ads", "ads", "ads-275a021bbfb6489e.kfl"), extra].join(","),
        );
        let res = check_manifest(name, &json, &["--max-future-hours", "48"]);
        assert_eq!(res.status.code(), Some(2), "{name}: {res:?}");
    }
}

/// Conditions (b) of the free hosting sources (dictamen 2026-12-10): a source of `hosting` names
/// the domain under which anyone gets a subdomain, never an exact user-content site. Its entries
/// are suffixes whatever its format, so none reads as `Exact` (the checker's user-content rule);
/// only `--own-exact` gives `Exact` entries, and `--own` gives suffixes.
#[test]
fn hosting_source_entries_are_never_exact() {
    let mut f = BuildFixture::new("hosting-suffix");
    f.source("free", "hosting", "domains", "blogspot.com\nwixsite.com\n")
        .source("h", "hosting", "hosts", "0.0.0.0 weebly.com\n");
    let own = f.file("alojamientos.txt", "github.io\n");
    let own_arg = format!("hosting={own}");
    assert_ok(&f.run(&["--own", &own_arg]));
    let set = f.domain_set("hosting");
    for name in ["blogspot.com", "wixsite.com", "weebly.com", "github.io"] {
        assert!(!set.matches_exact_entry(name), "{name} must not be exact");
        assert!(
            set.matches_proper_parent(&format!("x.{name}")).is_some(),
            "{name}"
        );
        assert!(set.matches_proper_parent(name).is_none(), "{name}");
    }
    assert_eq!(set.kind_counts(), (0, 4));
}

/// One case each way through the checker itself: with the built `hosting` list, a
/// subdomain of a source entry gives `hosting`; the entry itself gives neither `hosting` nor
/// `user_content_host`; only an own exact site gives `user_content_host`.
#[test]
fn hosting_source_entry_signals_only_for_its_subdomains() {
    use korin_core::check::{
        CheckLimits, CheckLists, CheckListsInput, ListInput, SignalCode, check_text,
    };
    let mut f = BuildFixture::new("hosting-signals");
    f.source("free", "hosting", "domains", "blogspot.com\n");
    let exact = f.file("alojamientos-exactos.txt", "sites.google.com\n");
    let exact_arg = format!("hosting={exact}");
    assert_ok(&f.run(&["--own-exact", &exact_arg]));
    let hosting = f.list_bytes("hosting");
    let psl = b"KPS1\ncom\n";
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::NotGiven,
        malware: ListInput::NotGiven,
        shorteners: ListInput::NotGiven,
        hosting: ListInput::Bytes(&hosting),
        psl: ListInput::Bytes(psl),
        brands: ListInput::NotGiven,
        params: ListInput::NotGiven,
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    let signals = |url: &str| -> Vec<SignalCode> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let r = check_text(&lists, url, deadline, &CheckLimits::default());
        let it = r
            .items
            .iter()
            .find(|i| i.text == url)
            .unwrap_or_else(|| panic!("no item {url}: {r:#?}"));
        it.signals.iter().map(|s| s.code).collect()
    };
    let sub = signals("https://x.blogspot.com/");
    assert!(sub.contains(&SignalCode::Hosting), "{sub:?}");
    assert!(!sub.contains(&SignalCode::UserContentHost), "{sub:?}");
    let entry = signals("https://blogspot.com/");
    assert!(
        !entry.contains(&SignalCode::Hosting) && !entry.contains(&SignalCode::UserContentHost),
        "{entry:?}"
    );
    let site = signals("https://sites.google.com/");
    assert!(site.contains(&SignalCode::UserContentHost), "{site:?}");
}

// ---------------------------------------------------------------------------
// False-positive control (plan 5c Task FP-1)
// ---------------------------------------------------------------------------

/// The `fp` lines of a build's stdout, in order.
fn fp_lines(out: &str) -> Vec<&str> {
    out.lines().filter(|l| l.starts_with("fp ")).collect()
}

#[test]
fn missing_psl_fails_closed() {
    for kind in FP_KINDS {
        let mut f = BuildFixture::new(&format!("fp-no-psl-{kind}"));
        f.auto_psl = false;
        f.source("s", kind, "domains", "evil.example\n");
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(2), "{kind}: {res:?}");
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("fp_psl_missing"),
            "{kind}: {res:?}"
        );
        assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0, "{kind}");
    }
    // A build with no source to control needs no PSL.
    let mut f = BuildFixture::new("fp-no-psl-hashes");
    f.auto_psl = false;
    f.source("h", "hashes", "hashes", &format!("{}\n", "ab".repeat(32)))
        .source("ho", "hosting", "domains", "pages.example\n");
    assert_ok(&f.run(&[]));
    // Own lists alone are the project's: not controlled, no PSL needed.
    let f = BuildFixture::new("fp-no-psl-own");
    f.own("ads", "a.example\n");
    assert_ok(&f.run(&[]));
}

#[test]
fn fp_files_are_required_and_fail_closed() {
    let mut f = BuildFixture::new("fp-files");
    f.source("p", "phishing", "domains", "evil.example\n");
    assert_ok(&f.run(&[]));
    // Each file is required: a build never runs without one of its rules.
    let all = f.fp_args();
    for i in (0..all.len()).step_by(2) {
        let mut args: Vec<std::ffi::OsString> = all.clone();
        args.drain(i..i + 2);
        f.write_sources();
        let d = &f.dir;
        let res = korin()
            .args(["lists", "build", "--sources"])
            .arg(d.join("sources.json"))
            .arg("--downloads")
            .arg(d.join("downloads"))
            .arg("--own")
            .arg(d.join("own"))
            .arg("--never-block")
            .arg(d.join("never-block.txt"))
            .arg("--out")
            .arg(f.out())
            .args(&args)
            .args(["--generated-at", GEN_AT, "--popularity-pending"])
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(1), "{:?}: {res:?}", all[i]);
        assert!(
            String::from_utf8_lossy(&res.stderr)
                .contains(&format!("missing {}", all[i].to_string_lossy())),
            "{res:?}"
        );
    }
    // A file that cannot be read whole fails the build, and nothing is written.
    for (name, bad) in [
        (
            "falsos-positivos.txt",
            "com\t2026-12-20\tretirada:2026-12-20-1\tx\n",
        ),
        ("exactos.txt", "not a domain\n"),
        ("marcas.json", "{\"version\":1,\"brands\":[]}"),
        (
            "multiusuario.txt",
            "*.platform.example\thttps://platform.example/\t2026-12-20\n",
        ),
    ] {
        let saved = std::fs::read_to_string(f.dir.join(name)).unwrap();
        f.file(name, bad);
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(1), "{name}: {res:?}");
        assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0, "{name}");
        f.file(name, &saved);
    }
    let res = f.run(&["--restricted", &f.file("restringidos.txt", "# none\n")]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    // Review FP-1, I-1: a file with no data line (empty or only comments) would turn its rule off: refused too.
    for name in ["exactos.txt", "multiusuario.txt", "never-block.txt"] {
        for empty in ["", "# only a comment\n"] {
            let saved = std::fs::read_to_string(f.dir.join(name)).unwrap();
            f.file(name, empty);
            let res = f.run(&[]);
            assert_eq!(res.status.code(), Some(1), "{name} {empty:?}: {res:?}");
            assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0, "{name}");
            f.file(name, &saved);
        }
    }
    assert_ok(&f.run(&[]));
}

#[test]
fn ip_literal_entry_is_dropped_and_counted_in_the_build() {
    let mut f = BuildFixture::new("fp-ip");
    f.source(
        "p",
        "phishing",
        "domains",
        "23.109.87.170\n0x7f.1\nevil.example\n",
    );
    let out = assert_ok(&f.run(&[]));
    assert_eq!(fp_lines(&out), ["fp p rule=1b removed=2"], "{out}");
    let set = f.domain_set("phishing");
    assert!(!set.matches("23.109.87.170"));
    assert!(set.matches("evil.example"));
    // The source line still counts what was read (the shrink check reads it).
    assert!(out.contains("\nsource p entries=3 skipped=0\n"), "{out}");
}

#[test]
fn danger_rules_never_touch_hashes_or_caution_kinds() {
    let mut f = BuildFixture::new("fp-untouched");
    let hash = "cd".repeat(32);
    f.source("h", "hashes", "hashes", &format!("{hash}\n"))
        .source("ho", "hosting", "domains", "pages.example\nayto.gob.es\n")
        .source("sh", "shorteners", "domains", "go.x.gov\nsafe.example\n")
        .source(
            "p",
            "phishing",
            "domains",
            "x.gov\nsafe.example\nevil.example\n",
        );
    f.never_block("safe.example\n");
    let out = assert_ok(&f.run(&[]));
    // Phishing loses the restricted and the protected names; hosting, hashes and the shortener under `gov` and
    // the never-block name in shorteners stay (group (c) has no rule 3 for never-block nor rule 4).
    assert_eq!(
        fp_lines(&out),
        ["fp p rule=3 removed=1", "fp p rule=4 removed=1"],
        "{out}"
    );
    let phishing = f.domain_set("phishing");
    assert!(!phishing.matches("x.gov"));
    assert!(!phishing.matches("safe.example"));
    assert!(phishing.matches("evil.example"));
    let hosting = f.domain_set("hosting");
    assert!(hosting.matches_proper_parent("a.ayto.gob.es").is_some());
    let shorteners = f.domain_set("shorteners");
    assert!(shorteners.matches("go.x.gov"));
    assert!(shorteners.matches("safe.example"));
    let hashes = korin_core::hashset::HashSet256::from_bytes(&f.list_bytes("hashes")).unwrap();
    assert_eq!(hashes.len(), 1);
}

#[test]
fn hosting_of_the_build_makes_tenants_their_own_registrable() {
    // The `hosting` set of the same build (own list and sources) is a suffix set for R(E): a tenant of a hosting
    // platform is not a subdomain of a never-block name that is another tenant of that platform.
    let mut f = BuildFixture::new("fp-hosting-set");
    f.source(
        "ho",
        "hosting",
        "domains",
        "platform.example\nother-host.example\n",
    )
    .source(
        "p",
        "phishing",
        "domains",
        "evil.platform.example\nx.shop.platform.example\nplatform.example\n",
    );
    f.never_block("shop.platform.example\n");
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        fp_lines(&out),
        ["fp p rule=1 removed=1", "fp p rule=3 removed=1"],
        "{out}"
    );
    assert!(f.domain_set("phishing").matches("evil.platform.example"));
    // Named in --caution-exclude, the hosting entry is not a platform: the tenant is an ordinary subdomain.
    let ex = f.file("no-precaucion.txt", "hosting platform.example\n");
    f.source("p2", "phishing", "domains", "other.example\n");
    let out = assert_ok(&f.run(&["--caution-exclude", &ex]));
    assert_eq!(fp_lines(&out), ["fp p rule=3 removed=1"], "{out}");
}

/// Review of FP-1, m-4: a `hosting` source that lists a protected name (never-block or an official brand
/// domain), or a name under one, would make every subdomain its own registrable domain and take rule 3 away
/// from them. That entry is not a platform for the control (`fp-guard`), and stays in the hosting list.
#[test]
fn hosting_source_listing_a_protected_name_keeps_rule_3() {
    let mut f = BuildFixture::new("fp-hosting-guard");
    f.source(
        "ho",
        "hosting",
        "domains",
        "protegida.example\nsub.oficial.example\nlibre.example\n",
    )
    .source(
        "p",
        "phishing",
        "domains",
        "evil.protegida.example\nx.sub.oficial.example\nevil.libre.example\n",
    );
    f.never_block("protegida.example\noficial.example\n");
    let out = assert_ok(&f.run(&[]));
    assert!(
        out.contains("\nfp-guard ho rule=h3 not_a_platform=2\n"),
        "{out}"
    );
    assert_eq!(fp_lines(&out), ["fp p rule=3 removed=2"], "{out}");
    let set = f.domain_set("phishing");
    assert!(!set.matches("evil.protegida.example"));
    assert!(!set.matches("x.sub.oficial.example"));
    assert!(set.matches("evil.libre.example"));
    // Review of FP-3, m-2: the guarded names
    // leave the published `hosting` list too, or the checker would call an official subdomain a
    // free-hosting one; the others stay.
    let hosting = f.domain_set("hosting");
    assert!(
        hosting
            .matches_proper_parent("a.protegida.example")
            .is_none()
    );
    assert!(
        hosting
            .matches_proper_parent("y.sub.oficial.example")
            .is_none()
    );
    assert!(hosting.matches_proper_parent("a.libre.example").is_some());
}

/// Review of FP-3 round 1, m-r1: when two `hosting` sources list the same protected name, the
/// guard counts it for each of them and takes it out of both, so the second one never publishes it.
#[test]
fn protected_name_in_two_hosting_sources_leaves_both() {
    let mut f = BuildFixture::new("fp-hosting-guard-two");
    f.source(
        "ho1",
        "hosting",
        "domains",
        "protegida.example\nlibre.example\n",
    )
    .source(
        "ho2",
        "hosting",
        "domains",
        "protegida.example\notra-libre.example\n",
    )
    .source(
        "p",
        "phishing",
        "domains",
        "evil.protegida.example\nmalo.example\n",
    );
    f.never_block("protegida.example\n");
    let out = assert_ok(&f.run(&[]));
    assert!(
        out.contains("\nfp-guard ho1 rule=h3 not_a_platform=1\n"),
        "{out}"
    );
    assert!(
        out.contains("\nfp-guard ho2 rule=h3 not_a_platform=1\n"),
        "{out}"
    );
    let hosting = f.domain_set("hosting");
    assert!(
        hosting
            .matches_proper_parent("a.protegida.example")
            .is_none()
    );
    assert!(hosting.matches_proper_parent("a.libre.example").is_some());
    assert!(
        hosting
            .matches_proper_parent("a.otra-libre.example")
            .is_some()
    );
}

/// Review of FP-3, I-2: a `hosting` source held for growth is no platform for the control: what
/// it lists is not taken out of `phishing` by rule 1.
#[test]
fn held_hosting_source_is_no_platform_for_the_control() {
    let mut f = BuildFixture::new("fp3-held-hosting");
    f.source(
        "ho",
        "hosting",
        "domains",
        "estafa.test
otra.test
",
    )
    .source(
        "p",
        "phishing",
        "domains",
        "estafa.test
x.otra.test
",
    );
    growth(&mut f, "ho", "ho", 1);
    let own = f.file("alojamientos.txt", "propio.example\n");
    let arg = format!("hosting={own}");
    let out = assert_ok(&f.run(&["--own", &arg]));
    assert_eq!(lines_with(&out, "held "), ["held ho"]);
    assert!(fp_lines(&out).is_empty(), "{out}");
    let set = f.domain_set("phishing");
    assert!(set.matches("estafa.test") && set.matches("x.otra.test"));
}

#[test]
fn real_brands_and_restricted_files_protect_in_danger_kinds() {
    // The official domains of the repository's marcas.json are protected in danger kinds, with their
    // subdomains; ads keep the exact-and-parent semantics.
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../data");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{data}/marcas.json")).unwrap()).unwrap();
    let official = doc["brands"][0]["domains"][0].as_str().unwrap().to_owned();
    let mut f = BuildFixture::new("fp-real-brands");
    f.file(
        "marcas.json",
        &std::fs::read_to_string(format!("{data}/marcas.json")).unwrap(),
    );
    f.source(
        "p",
        "phishing",
        "domains",
        &format!("{official}\nlogin.{official}\nevil.example\n"),
    )
    .source(
        "a",
        "ads",
        "domains",
        &format!("{official}\nads.{official}\nads.example\n"),
    );
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        fp_lines(&out),
        ["fp a rule=c3 removed=1", "fp p rule=3 removed=2"],
        "{out}"
    );
    assert!(
        !f.domain_set("phishing")
            .matches(&format!("login.{official}"))
    );
    assert!(f.domain_set("ads").matches(&format!("ads.{official}")));
    assert!(!f.domain_set("ads").matches(&official));
}

/// `n` filler names of a `domains` source (`<prefix>-<i>.relleno.test`), one per line.
fn filler(prefix: &str, n: usize) -> String {
    (0..n)
        .map(|i| format!("{prefix}-{i}.relleno.test\n"))
        .collect()
}

#[test]
fn ads_trackers_exceptions_remove_only_that_exact_entry() {
    // A name of the exceptions file leaves `ads` and `trackers` as that exact entry (a name entry or a
    // suffix entry of that name), from every source; a more specific entry (a subdomain) of any source stays.
    let mut f = BuildFixture::new("fp-exceptions");
    f.file("excepciones.txt", "# cabecera\nweb.test\notra-web.test\n");
    f.source(
        "a",
        "ads",
        "domains",
        &format!("web.test\nsub.web.test\n{}", filler("a", 400)),
    )
    .source(
        "t",
        "trackers",
        "adblock",
        &format!(
            "||otra-web.test^\n||px.otra-web.test^\n||web.test^\n{}",
            filler("t", 600)
                .lines()
                .map(|l| format!("||{l}^\n"))
                .collect::<String>()
        ),
    );
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        fp_lines(&out),
        ["fp a rule=c4 removed=1", "fp t rule=c4 removed=2"],
        "{out}"
    );
    let ads = f.domain_set("ads");
    assert!(!ads.matches("web.test"));
    assert!(ads.matches("sub.web.test"));
    let trackers = f.domain_set("trackers");
    assert!(!trackers.matches("web.test") && !trackers.matches("otra-web.test"));
    assert!(trackers.matches("px.otra-web.test"));
    // The suffix entry of the name is gone: a subdomain no source lists by itself is no longer blocked.
    assert!(!trackers.matches("x.web.test"));
}

#[test]
fn ads_trackers_exceptions_never_touch_danger_or_caution_kinds() {
    // A name of the exceptions file that a danger source lists stays in the danger list, and the
    // caution kinds do not read the file.
    let mut f = BuildFixture::new("fp-exceptions-other-kinds");
    f.file("excepciones.txt", "web.test\nacorta.test\naloja.test\n");
    f.source("p", "phishing", "domains", "web.test\nacorta.test\n")
        .source("sh", "shorteners", "domains", "acorta.test\nweb.test\n")
        .source("ho", "hosting", "domains", "aloja.test\n")
        .source("a", "ads", "domains", &filler("a", 10));
    let out = assert_ok(&f.run(&[]));
    assert!(fp_lines(&out).is_empty(), "{out}");
    let phishing = f.domain_set("phishing");
    assert!(phishing.matches("web.test") && phishing.matches("acorta.test"));
    let shorteners = f.domain_set("shorteners");
    assert!(shorteners.matches("acorta.test") && shorteners.matches("web.test"));
    assert!(f.domain_set("hosting").matches("x.aloja.test"));
}

#[test]
fn ads_trackers_exceptions_over_half_a_percent_of_a_kind_fail_closed() {
    // The file may remove at most 0.5 % of a kind's entries; above it the build fails (exit 2),
    // publishes nothing and names no domain.
    for (total, ok) in [(400, true), (399, false)] {
        let mut f = BuildFixture::new(&format!("fp-exceptions-cap-{total}"));
        f.file("excepciones.txt", "web.test\notra-web.test\n");
        f.source(
            "a",
            "ads",
            "domains",
            &format!("web.test\notra-web.test\n{}", filler("a", total - 2)),
        )
        .source(
            "t",
            "trackers",
            "domains",
            &format!("web.test\n{}", filler("t", 300)),
        );
        let res = f.run(&[]);
        if ok {
            let out = assert_ok(&res);
            assert!(out.contains("\nfp a rule=c4 removed=2\n"), "{out}");
            continue;
        }
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(
            err.contains("ads_trackers_exceptions") && err.contains("ads"),
            "{err}"
        );
        assert!(!err.contains("web.test"), "{err}");
        assert!(out_is_empty(&f), "{total}");
    }
}

#[test]
fn ads_trackers_exceptions_cap_counts_the_held_sources() {
    // The share is of every source of the kind: a held one counts with its entries of the last release, or
    // with its own floor. One that has neither counts for nothing, so it never makes room under the cap.
    for kind in ["ads", "trackers"] {
        let mut f = BuildFixture::new(&format!("fp-exceptions-cap-held-{kind}"));
        f.file("excepciones.txt", "web.test\notra-web.test\n");
        f.source(
            "small",
            kind,
            "domains",
            &format!("web.test\notra-web.test\n{}", filler("s", 98)),
        )
        .source("large", kind, "domains", &filler("l", 300))
        .source("p", "phishing", "domains", "phish.test\n");
        assert_ok(&f.run(&[]));
        let hold = ["--hold", "large:licence"];
        let counts = |f: &BuildFixture, large: usize| {
            let doc = format!(r#"{{"version":1,"sources":{{"large":{{"entries":{large}}}}}}}"#);
            f.file(&format!("counts-{large}.json"), &doc)
        };
        let (enough, short) = (counts(&f, 300), counts(&f, 299));
        let refused = |f: &BuildFixture, args: &[&str], entries: usize| {
            let res = f.run(&[&hold[..], args].concat());
            assert_eq!(res.status.code(), Some(2), "{kind} {args:?}: {res:?}");
            let err = String::from_utf8_lossy(&res.stderr);
            let total = format!("removes 2 of {entries} entries of {kind}");
            assert!(err.contains(&total), "{args:?}: {err}");
        };
        // Its entries of the last release: 2 of 400 are the cap, 2 of 399 are over it.
        let out = assert_ok(&f.run(&[&hold[..], &["--previous-counts", &enough]].concat()));
        assert!(out.contains("\nheld large\n"), "{out}");
        assert!(f.domain_set("phishing").matches("phish.test"));
        refused(&f, &["--previous-counts", &short], 399);
        // Neither a last release nor a floor.
        refused(&f, &[], 100);
        // Its floor, only without a last release.
        f.edit("large", |s| s["min_entries"] = serde_json::json!(300));
        assert_ok(&f.run(&hold));
        refused(&f, &["--previous-counts", &short], 399);
    }
}

#[test]
fn ads_trackers_exceptions_file_is_read_whole() {
    // One exact name per line, no reason: any other line fails the build (exit 1) and publishes nothing.
    for bad in [
        "web.test\tmotivo\n",
        "web.test motivo\n",
        "*.web.test\n",
        "||web.test^\n",
        "Web.Test\n",
        "web\n",
        "web.test\nweb.test\n",
    ] {
        let mut f = BuildFixture::new("fp-exceptions-bad");
        f.file("excepciones.txt", bad);
        f.source("a", "ads", "domains", &filler("a", 10));
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(1), "{bad:?}: {res:?}");
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("--ads-trackers-exceptions"),
            "{bad:?}: {res:?}"
        );
        assert!(out_is_empty(&f), "{bad:?}");
    }
}

#[test]
fn own_list_of_a_danger_kind_is_refused() {
    // The own lists skip the false-positive control, so a danger kind never has one.
    for kind in ["phishing", "malware"] {
        let mut f = BuildFixture::new(&format!("fp-own-{kind}"));
        f.source("a", "ads", "domains", "ads.example\n");
        assert_ok(&f.run(&[]));
        f.own(kind, "evil.example\n");
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(1), "{kind}: {res:?}");
        assert!(
            String::from_utf8_lossy(&res.stderr).contains(&format!("danger kind {kind}")),
            "{res:?}"
        );
        assert_eq!(std::fs::read_dir(f.out()).unwrap().count(), 0, "{kind}");
        // Nor by kind through --own <kind>=<file>, which takes only the caution kinds.
        let mut g = BuildFixture::new(&format!("fp-own-file-{kind}"));
        g.source("a", "ads", "domains", "ads.example\n");
        let own = g.file("propia.txt", "evil.example\n");
        let res = g.run(&["--own", &format!("{kind}={own}")]);
        assert_eq!(res.status.code(), Some(1), "{kind}: {res:?}");
    }
}

// ---------------------------------------------------------------------------
// Rule 5 (popularity) and rule 6 (nature of the source): plan 5c Task FP-2
// ---------------------------------------------------------------------------

/// `scripts/testdata/popularidad-canarios.txt`, the real canaries.
const REAL_CANARIES: [&str; 13] = [
    "github.com",
    "google.com",
    "apple.com",
    "microsoft.com",
    "wikipedia.org",
    "f-droid.org",
    "paypal.com",
    "amazon.com",
    "amazon.es",
    "facebook.com",
    "ups.com",
    "allegro.pl",
    "agenciatributaria.gob.es",
];

/// A `crux-csv` file: the header, then one https origin per `(host, bucket)`.
fn crux(rows: &[(&str, u32)]) -> String {
    let mut s = "origin,rank\n".to_owned();
    for (host, rank) in rows {
        s.push_str(&format!("https://{host},{rank}\n"));
    }
    s
}

/// Writes `crux` into `dir`, in a file named for `month` as CrUX names it (`2026-11` gives
/// `202611.csv`), and returns the seven popularity flags (top 1 000 000, 60 days).
fn popularity_args(
    dir: &std::path::Path,
    crux: &str,
    month: &str,
    expected: usize,
    canaries: &str,
) -> Vec<std::ffi::OsString> {
    let file = dir.join(format!("{}.csv", month.replace('-', "")));
    std::fs::write(&file, crux).unwrap();
    let mut args: Vec<std::ffi::OsString> = vec!["--popularity".into(), file.into_os_string()];
    for a in [
        "--popularity-format",
        "crux-csv",
        "--popularity-top",
        "1000000",
        "--popularity-expected",
        &expected.to_string(),
        "--popularity-month",
        month,
        "--popularity-max-age-days",
        "60",
        "--popularity-canaries",
        canaries,
    ] {
        args.push(a.into());
    }
    args
}

impl BuildFixture {
    /// Runs a build with a popularity list of `rows` plus the fixture's canary `canario.test`, on
    /// the day of `generated_at`.
    fn run_popular(
        &self,
        rows: &[(&str, u32)],
        month: &str,
        generated_at: &str,
    ) -> std::process::Output {
        let mut all = vec![("canario.test", 1000)];
        all.extend_from_slice(rows);
        let canaries = self.dir.join("canarios.txt");
        std::fs::write(&canaries, "# fixture\ncanario.test\n").unwrap();
        self.run_popular_with(&crux(&all), month, all.len(), &canaries, generated_at)
    }

    fn run_popular_with(
        &self,
        crux: &str,
        month: &str,
        expected: usize,
        canaries: &std::path::Path,
        generated_at: &str,
    ) -> std::process::Output {
        let _ = std::fs::remove_dir_all(self.out());
        std::fs::create_dir_all(self.out()).unwrap();
        let mut args =
            popularity_args(&self.dir, crux, month, expected, canaries.to_str().unwrap());
        args.extend(["--generated-at".into(), generated_at.into()]);
        let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
        self.run_into(&self.out(), &args)
    }

    /// Edits the JSON of source `id`.
    fn edit(&mut self, id: &str, f: impl FnOnce(&mut serde_json::Value)) -> &mut Self {
        f(self.sources.iter_mut().find(|s| s["id"] == id).unwrap());
        self
    }
}

fn fp_line(out: &str, id: &str, rule: &str) -> Option<String> {
    let prefix = format!("fp {id} rule={rule} ");
    out.lines()
        .find(|l| l.starts_with(&prefix))
        .map(str::to_owned)
}

fn stderr_of(res: &std::process::Output) -> String {
    String::from_utf8_lossy(&res.stderr).into_owned()
}

#[test]
fn name_within_first_million_is_removed() {
    let mut f = BuildFixture::new("fp2-popular");
    f.source(
        "p",
        "phishing",
        "domains",
        "popular.test\nlogin.popular.test\nestafa.test\n",
    );
    let out = assert_ok(&f.run_popular(&[("www.popular.test", 1_000_000)], "2026-11", GEN_AT));
    let set = f.domain_set("phishing");
    assert!(set.matches("estafa.test"));
    assert!(!set.matches("popular.test"));
    assert!(!set.matches("login.popular.test"));
    assert_eq!(
        fp_line(&out, "p", "5").as_deref(),
        Some("fp p rule=5 removed=2")
    );
    assert!(out.ends_with("publishable true\n"), "{out}");
}

#[test]
fn real_phishing_under_popular_platform_is_kept() {
    let mut f = BuildFixture::new("fp2-platform");
    f.source("p", "phishing", "domains", "evil.pages.dev\nestafa.test\n")
        .source("h", "hosting", "domains", "pages.dev\n");
    assert_ok(&f.run_popular(&[("pages.dev", 50)], "2026-11", GEN_AT));
    assert!(f.domain_set("phishing").matches("evil.pages.dev"));
}

/// Amendment 65 (second opinion §3.2): the host and its registrable domain are popular.
#[test]
fn crux_www_origin_protects_registrable_domain() {
    let mut f = BuildFixture::new("fp2-www");
    f.source(
        "p",
        "phishing",
        "domains",
        "control.test\npagos.control.test\nestafa.test\n",
    );
    let out = assert_ok(&f.run_popular(&[("www.control.test", 5000)], "2026-11", GEN_AT));
    let set = f.domain_set("phishing");
    assert!(!set.matches("control.test"));
    assert!(!set.matches("pagos.control.test"));
    assert!(set.matches("estafa.test"));
    assert_eq!(
        fp_line(&out, "p", "5").as_deref(),
        Some("fp p rule=5 removed=2")
    );
}

/// Amendment 65: `https://algo.pages.dev` protects `algo.pages.dev` and its subdomains, never
/// `pages.dev`'s other tenants.
#[test]
fn crux_platform_origin_does_not_protect_platform_apex() {
    let mut f = BuildFixture::new("fp2-tenant");
    f.source(
        "p",
        "phishing",
        "domains",
        "evil.pages.dev\nalgo.pages.dev\nx.algo.pages.dev\n",
    )
    .source("h", "hosting", "domains", "pages.dev\n");
    let out = assert_ok(&f.run_popular(&[("algo.pages.dev", 1000)], "2026-11", GEN_AT));
    let set = f.domain_set("phishing");
    assert!(set.matches("evil.pages.dev"));
    assert!(!set.matches("algo.pages.dev"));
    assert!(!set.matches("x.algo.pages.dev"));
    assert_eq!(
        fp_line(&out, "p", "5").as_deref(),
        Some("fp p rule=5 removed=2")
    );
}

#[test]
fn popularity_rule_never_applies_to_ads_or_trackers() {
    let mut f = BuildFixture::new("fp2-ads");
    f.source("a", "ads", "domains", "popular.test\n")
        .source("t", "trackers", "domains", "popular.test\n")
        .source("p", "phishing", "domains", "popular.test\nestafa.test\n");
    let out = assert_ok(&f.run_popular(&[("popular.test", 1000)], "2026-11", GEN_AT));
    assert!(f.domain_set("ads").matches("popular.test"));
    assert!(f.domain_set("trackers").matches("popular.test"));
    assert!(!f.domain_set("phishing").matches("popular.test"));
    assert_eq!(fp_line(&out, "a", "5"), None);
    assert_eq!(fp_line(&out, "t", "5"), None);
}

/// Three ways the popularity list cannot be used: missing, old, short. Exit 2, nothing written.
#[test]
fn popularity_missing_old_or_short_fails_closed() {
    let mut f = BuildFixture::new("fp2-unusable");
    f.source("p", "phishing", "domains", "estafa.test\n");
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, "canario.test\n").unwrap();
    let good = crux(&[("canario.test", 1000), ("otra.test", 1000)]);
    // Missing.
    let args = popularity_args(&f.dir, &good, "2026-11", 2, canaries.to_str().unwrap());
    let mut args: Vec<String> = args.into_iter().map(|a| a.into_string().unwrap()).collect();
    args[1] = f.dir.join("no-existe.csv").to_string_lossy().into_owned();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = f.run(&refs);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable missing"),
        "{res:?}"
    );
    // Old: 62 days after the end of 2026-11.
    let res = f.run_popular_with(&good, "2026-11", 2, &canaries, "2027-01-31T04:41:00Z");
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable old"),
        "{res:?}"
    );
    // Short: 2 origins of 100 expected.
    let res = f.run_popular_with(&good, "2026-11", 100, &canaries, GEN_AT);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable short"),
        "{res:?}"
    );
    assert!(!f.out().join("manifest.json").exists());
    // And a file that is not crux-csv.
    let res = f.run_popular_with("dominio,puesto\n", "2026-11", 1, &canaries, GEN_AT);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable format"),
        "{res:?}"
    );
    // The good file works.
    assert_ok(&f.run_popular_with(&good, "2026-11", 2, &canaries, GEN_AT));
}

/// 60 days counted from the last day of the data month: 2026-11 is usable on
/// 2027-01-29 and not on 2027-01-31.
#[test]
fn popularity_age_counts_from_end_of_data_month() {
    let mut f = BuildFixture::new("fp2-age");
    f.source("p", "phishing", "domains", "estafa.test\n");
    assert_ok(&f.run_popular(&[], "2026-11", "2027-01-29T23:00:00Z"));
    let res = f.run_popular(&[], "2026-11", "2027-01-31T00:00:00Z");
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable old"),
        "{res:?}"
    );
}

/// Guard: with today 2026-12-20, the data month 2027-01 (`202701.csv.gz`)
/// fails, 2026-11 (`202611.csv.gz`) passes; an unreadable month fails too.
#[test]
fn popularity_month_in_the_future_fails_closed() {
    let mut f = BuildFixture::new("fp2-future");
    f.source("p", "phishing", "domains", "estafa.test\n");
    let today = "2026-12-20T04:41:00Z";
    let res = f.run_popular(&[], "2027-01", today);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable future"),
        "{res:?}"
    );
    assert_ok(&f.run_popular(&[], "2026-11", today));
    let res = f.run_popular(&[], "2026-13", today);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable month"),
        "{res:?}"
    );
}

/// Review of FP-2, m-2 and r1-m1: the file name carries exactly one month, `--popularity-month`.
#[test]
fn popularity_month_must_match_the_file_name() {
    let mut f = BuildFixture::new("fp2-file-month");
    f.source("p", "phishing", "domains", "estafa.test\n");
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, "canario.test\n").unwrap();
    let csv = crux(&[("canario.test", 1000)]);
    let named = |name: &str, month: &str| {
        let _ = std::fs::remove_dir_all(f.out());
        std::fs::create_dir_all(f.out()).unwrap();
        let mut args = popularity_args(&f.dir, &csv, month, 1, canaries.to_str().unwrap());
        let file = f.dir.join(name);
        std::fs::write(&file, &csv).unwrap();
        args[1] = file.into_os_string();
        args.extend(["--generated-at".into(), "2026-12-20T04:41:00Z".into()]);
        let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
        f.run_into(&f.out(), &args)
    };
    let res = named("202610.csv", "2026-11");
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable month"),
        "{res:?}"
    );
    assert!(!f.out().join("manifest.json").exists());
    assert_ok(&named("202611.csv", "2026-11"));
    // Review of FP-2, r1-m1: exactly one month; none (CrUX's current.csv.gz) or two fail closed.
    for name in [
        "crux.csv",
        "current.csv",
        "202611-202611.csv",
        "202611-202612.csv",
    ] {
        let res = named(name, "2026-11");
        assert_eq!(res.status.code(), Some(2), "{name}: {res:?}");
        assert!(
            stderr_of(&res).contains("popularity_unusable month"),
            "{name}: {res:?}"
        );
    }
}

/// Review of FP-2, m-4: a popularity file given is checked even when no list needs filtering.
#[test]
fn popularity_is_checked_without_controlled_sources() {
    let mut f = BuildFixture::new("fp2-no-controlled");
    // `hosting` is neither a danger kind nor group (c): no list of this build is filtered.
    f.source("h", "hosting", "domains", "alojamiento.test\n")
        .source("psl", "psl", "psl", FP_PSL_DAT);
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, "canario.test\n").unwrap();
    let missing = f.dir.join("canario-ausente.txt");
    std::fs::write(&missing, "otro.test\n").unwrap();
    let csv = crux(&[("canario.test", 1000)]);
    let res = f.run_popular_with(&csv, "2026-11", 1, &missing, "2026-12-20T04:41:00Z");
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("popularity_unusable canaries"),
        "{res:?}"
    );
    let out = assert_ok(&f.run_popular_with(&csv, "2026-11", 1, &canaries, "2026-12-20T04:41:00Z"));
    assert!(out.contains("popularity format=crux-csv"), "{out}");
    // Without a PSL the check cannot run, and the message says why (review of FP-2, r1-m2).
    let mut g = BuildFixture::new("fp2-no-controlled-no-psl");
    g.source("h", "hosting", "domains", "alojamiento.test\n");
    let res = g.run_popular_with(&csv, "2026-11", 1, &canaries, "2026-12-20T04:41:00Z");
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    let err = stderr_of(&res);
    assert!(
        err.contains("fp_psl_missing") && err.contains("--popularity file"),
        "{err}"
    );
}

/// Amendment 66: 89 of 100 canaries fail, 90 pass.
#[test]
fn popularity_with_under_90_percent_of_canaries_fails_closed() {
    let mut f = BuildFixture::new("fp2-canaries");
    f.source("p", "phishing", "domains", "estafa.test\n");
    let names: Vec<String> = (0..100).map(|i| format!("canario{i}.test")).collect();
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, names.join("\n")).unwrap();
    for (present, ok) in [(89, false), (90, true)] {
        let rows: Vec<(&str, u32)> = names[..present]
            .iter()
            .map(|n| (n.as_str(), 1000))
            .collect();
        let res = f.run_popular_with(&crux(&rows), "2026-11", present, &canaries, GEN_AT);
        if ok {
            let out = assert_ok(&res);
            assert!(out.contains(" canaries=90/100\n"), "{out}");
        } else {
            assert_eq!(res.status.code(), Some(2), "{res:?}");
            assert!(
                stderr_of(&res).contains("popularity_unusable canaries"),
                "{res:?}"
            );
        }
    }
}

#[test]
fn build_report_has_popularity_sha256_month_and_attribution() {
    let mut f = BuildFixture::new("fp2-report");
    f.source("p", "phishing", "domains", "estafa.test\n");
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, "canario.test\n").unwrap();
    let file = "origin,rank\nhttps://canario.test,1000\nhttp://otra.test:8080,5000\nhttps://192.0.2.1,1000\n";
    let out = assert_ok(&f.run_popular_with(file, "2026-11", 2, &canaries, GEN_AT));
    let bytes = std::fs::read(f.dir.join("202611.csv")).unwrap();
    let sha = hex::encode(korin_core::hashset::sha256_reader(&bytes[..]).unwrap());
    let lines: Vec<&str> = out.lines().collect();
    let n = lines.len();
    assert_eq!(
        lines[n - 3..],
        [
            format!(
                "popularity format=crux-csv month=2026-11 sha256={sha} origins=2 skipped=1 top=1000000 canaries=1/1"
            )
            .as_str(),
            "popularity-attribution Chrome UX Report (CrUX) by Google, licensed under CC BY 4.0 \
             (https://developer.chrome.com/docs/crux/), top 1M origins via https://github.com/zakird/crux-top-lists; \
             used only to exclude popular sites from EgtKorin's lists; the dataset itself is not redistributed",
            "publishable true",
        ]
    );
}

/// Decision (a) of the plan's notes: `--popularity-pending` builds without rule 5, says so, and
/// its report ends `publishable false` (`publish_lists.py` never publishes it: the Python half of
/// this test). Rule 5 is never left out by omission.
#[test]
fn popularity_pending_build_is_never_published() {
    let mut f = BuildFixture::new("fp2-pending");
    f.source("p", "phishing", "domains", "popular.test\n");
    let out = assert_ok(&f.run(&["--popularity-pending"]));
    assert!(
        out.ends_with(
            "popularity pending: rule 5 did not run; this build is never published\npublishable false\n"
        ),
        "{out}"
    );
    assert!(f.domain_set("phishing").matches("popular.test"));
    // Neither, or both: a usage error.
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, "canario.test\n").unwrap();
    let mut both: Vec<String> = popularity_args(
        &f.dir,
        &crux(&[("canario.test", 1000)]),
        "2026-11",
        1,
        canaries.to_str().unwrap(),
    )
    .into_iter()
    .map(|a| a.into_string().unwrap())
    .collect();
    both.push("--popularity-pending".into());
    let refs: Vec<&str> = both.iter().map(String::as_str).collect();
    let res = f.run(&refs);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("--popularity-pending excludes --popularity"),
        "{res:?}"
    );
    let res = f.run(&["--popularity-top", "1000000"]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(stderr_of(&res).contains("missing --popularity "), "{res:?}");
}

impl BuildFixture {
    /// Adds the popularity list's source (kind `popularity`, format `crux-csv`; plan 5c Task FP-2
    /// Step 6) without any download: the build never reads it as a source.
    fn popularity_source(&mut self, id: &str) -> &mut Self {
        self.sources
            .push(Self::source_json(id, "popularity", "crux-csv"));
        self.edit(id, |s| s["license"] = "CC-BY-4.0".into())
    }
}

/// Plan 5c Task FP-2 Step 6: the popularity list's source has a kind of its own that is never a
/// list: never read as a source, built, attributed in the manifest nor counted in the report; its
/// file reaches the build only through `--popularity`. Its kind and format go together, and there
/// is one at most.
#[test]
fn popularity_source_is_never_a_published_kind() {
    let mut f = BuildFixture::new("fp2-pop-kind");
    f.source("p", "phishing", "domains", "popular.test\nestafa.test\n")
        .popularity_source("crux-top-1m");
    assert!(!f.dir.join("downloads").join("crux-top-1m").exists());
    let out = assert_ok(&f.run_popular(&[("www.popular.test", 1000)], "2026-11", GEN_AT));
    assert!(out.ends_with("publishable true\n"), "{out}");
    assert!(!out.contains("crux-top-1m"), "{out}");
    let m = f.manifest();
    let ids: Vec<&str> = m.lists.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, ["phishing", "psl"]);
    assert!(
        m.lists
            .iter()
            .flat_map(|l| l.sources.iter())
            .all(|s| s.name != "Source crux-top-1m"),
        "{m:?}"
    );
    assert!(!f.domain_set("phishing").matches("popular.test"));
    for entry in std::fs::read_dir(f.out()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(
            name == "manifest.json" || name.starts_with("phishing-") || name.starts_with("psl-"),
            "{name}"
        );
    }
    // Kind and format together; one popularity source at most; never a kind of the manifest.
    for (edit, why) in [
        (
            serde_json::json!({"format": "domains"}),
            "kind \"popularity\" requires format \"crux-csv\"",
        ),
        (
            serde_json::json!({"kind": "ads"}),
            "kind \"popularity\" requires format \"crux-csv\"",
        ),
    ] {
        let mut g = BuildFixture::new("fp2-pop-kind-bad");
        g.source("p", "phishing", "domains", "estafa.test\n")
            .popularity_source("crux-top-1m")
            .edit("crux-top-1m", |s| {
                for (k, v) in edit.as_object().unwrap() {
                    s[k] = v.clone();
                }
            });
        let res = g.run(&[]);
        assert_eq!(res.status.code(), Some(1), "{res:?}");
        assert!(stderr_of(&res).contains(why), "{res:?}");
    }
    let mut g = BuildFixture::new("fp2-pop-kind-two");
    g.source("p", "phishing", "domains", "estafa.test\n")
        .popularity_source("crux-a")
        .popularity_source("crux-b");
    let res = g.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("only one source may have kind \"popularity\""),
        "{res:?}"
    );
    let lists = [
        list_json("ads", "ads", "ads-275a021bbfb6489e.kfl"),
        list_json(
            "popularity",
            "popularity",
            "popularity-275a021bbfb6489e.kfl",
        ),
    ]
    .join(",");
    let res = check_manifest(
        "fp2-pop-kind",
        &manifest_with(&timestamp(now_unix()), &lists),
        &["--max-future-hours", "48"],
    );
    assert_eq!(res.status.code(), Some(2), "{res:?}");
}

/// Plan 5c Task FP-2 Step 6 (`fuentes-de-datos.md` §10.2, condition 7; second opinion §2.4.7):
/// the licence watch holds the popularity source when its licence line cannot be checked for 14
/// days, changed or is gone, and a hold on it fails the build with nothing written: rule 5 is
/// never left out. The message names neither the source nor the reason (counsel's T-HOLD (a)).
#[test]
fn crux_licence_unverifiable_fails_closed() {
    let mut f = BuildFixture::new("fp2-crux-held");
    f.source("p", "phishing", "domains", "estafa.test\n")
        .popularity_source("crux-top-1m");
    for reason in ["unverified", "licence", "gone", "stale"] {
        let hold = format!("crux-top-1m:{reason}");
        for extra in [
            vec!["--hold", hold.as_str()],
            vec!["--hold", hold.as_str(), "--popularity-pending"],
        ] {
            let res = if extra.len() == 2 {
                let canaries = f.dir.join("canarios.txt");
                std::fs::write(&canaries, "canario.test\n").unwrap();
                let mut args: Vec<String> = popularity_args(
                    &f.dir,
                    &crux(&[("canario.test", 1000)]),
                    "2026-11",
                    1,
                    canaries.to_str().unwrap(),
                )
                .into_iter()
                .map(|a| a.into_string().unwrap())
                .collect();
                args.extend(extra.iter().map(|a| (*a).to_owned()));
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                f.run(&refs)
            } else {
                f.run(&extra)
            };
            assert_eq!(res.status.code(), Some(2), "{reason}: {res:?}");
            let err = stderr_of(&res);
            assert!(err.contains("popularity_unusable held"), "{err}");
            assert!(!err.contains("crux-top-1m"), "{err}");
            assert!(no_hold_reason(&err), "{err}");
            assert!(out_is_empty(&f), "{reason}");
            assert!(String::from_utf8_lossy(&res.stdout).is_empty(), "{res:?}");
        }
    }
}

#[test]
fn community_entry_alone_is_not_listed() {
    let mut f = BuildFixture::new("fp2-alone");
    f.source("k", "phishing", "domains", "otra.test\n")
        .source("c", "phishing", "domains", "sola.test\n")
        .edit("c", |s| s["confidence"] = "community".into());
    let out = assert_ok(&f.run(&[]));
    let set = f.domain_set("phishing");
    assert!(set.matches("otra.test"));
    assert!(!set.matches("sola.test"));
    assert_eq!(
        fp_line(&out, "c", "6").as_deref(),
        Some("fp c rule=6 removed=1")
    );
}

/// Review of FP-2, m-5: a community suffix entry blocks every subdomain, so another source's name
/// entry for the same name does not back it; another source's suffix entry does.
#[test]
fn community_suffix_is_not_corroborated_by_an_exact_entry() {
    let mut f = BuildFixture::new("fp2-suffix-exact");
    f.source("c", "phishing", "adblock", "||ancha.test^\n||doble.test^\n")
        .edit("c", |s| s["confidence"] = "community".into())
        .source("k", "phishing", "domains", "ancha.test\n")
        .source("m", "malware", "adblock", "||doble.test^\n");
    let out = assert_ok(&f.run(&[]));
    let set = f.domain_set("phishing");
    assert!(set.matches("ancha.test"));
    assert!(!set.matches("sub.ancha.test"));
    assert!(set.matches("sub.doble.test"));
    assert_eq!(
        fp_line(&out, "c", "6").as_deref(),
        Some("fp c rule=6 removed=1")
    );
}

#[test]
fn community_entry_with_independent_second_source_is_listed() {
    let mut f = BuildFixture::new("fp2-second");
    f.source(
        "c",
        "phishing",
        "domains",
        "estafa.test\nsub.cubierta.test\nsola.test\n",
    )
    .edit("c", |s| s["confidence"] = "community".into())
    .source(
        "k",
        "phishing",
        "adblock",
        "||estafa.test^\n||cubierta.test^\n",
    );
    let out = assert_ok(&f.run(&[]));
    let set = f.domain_set("phishing");
    assert!(set.matches("estafa.test"));
    assert!(set.matches("sub.cubierta.test"));
    assert!(!set.matches("sola.test"));
    assert_eq!(
        fp_line(&out, "c", "6").as_deref(),
        Some("fp c rule=6 removed=1")
    );
    // A second source of the other danger kind corroborates too.
    let mut g = BuildFixture::new("fp2-second-malware");
    g.source("c", "phishing", "domains", "estafa.test\n")
        .edit("c", |s| s["confidence"] = "community".into())
        .source("m", "malware", "domains", "estafa.test\n");
    assert_ok(&g.run(&[]));
    assert!(g.domain_set("phishing").matches("estafa.test"));
}

/// `copies` is symmetric: two community sources in a copy relation do not corroborate each other.
#[test]
fn copying_source_is_not_a_second_source() {
    let mut f = BuildFixture::new("fp2-copies");
    f.source("k", "phishing", "domains", "otra.test\n")
        .source("a", "phishing", "domains", "estafa.test\n")
        .edit("a", |s| {
            s["confidence"] = "community".into();
            s["copies"] = serde_json::json!(["b"]);
        })
        .source("b", "phishing", "domains", "estafa.test\n")
        .edit("b", |s| s["confidence"] = "community".into());
    let out = assert_ok(&f.run(&[]));
    assert!(!f.domain_set("phishing").matches("estafa.test"));
    assert_eq!(
        fp_line(&out, "a", "6").as_deref(),
        Some("fp a rule=6 removed=1")
    );
    assert_eq!(
        fp_line(&out, "b", "6").as_deref(),
        Some("fp b rule=6 removed=1")
    );
    // Without the relation, each corroborates the other.
    f.edit("a", |s| s["copies"] = serde_json::json!([]));
    assert_ok(&f.run(&[]));
    assert!(f.domain_set("phishing").matches("estafa.test"));
    // A copies id that names no source is refused.
    f.edit("a", |s| s["copies"] = serde_json::json!(["nadie"]));
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("copies names unknown source"),
        "{res:?}"
    );
}

#[test]
fn heuristic_source_never_in_a_dns_kind() {
    let mut f = BuildFixture::new("fp2-heuristic");
    f.source("p", "phishing", "domains", "estafa.test\n")
        .edit("p", |s| s["confidence"] = "heuristic".into());
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("confidence \"heuristic\" never enters a DNS list"),
        "{res:?}"
    );
    // The fields are for danger kinds only.
    let mut g = BuildFixture::new("fp2-heuristic-ads");
    g.source("a", "ads", "domains", "anuncio.test\n")
        .edit("a", |s| s["confidence"] = "heuristic".into());
    let res = g.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("is for the danger kinds"),
        "{res:?}"
    );
}

#[test]
fn danger_source_without_confidence_is_refused() {
    let mut f = BuildFixture::new("fp2-no-confidence");
    f.source("p", "phishing", "domains", "estafa.test\n")
        .edit("p", |s| {
            s.as_object_mut().unwrap().remove("confidence");
        });
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(stderr_of(&res).contains("needs confidence"), "{res:?}");
    for bad in [serde_json::json!("seguro"), serde_json::json!(true)] {
        f.edit("p", |s| s["confidence"] = bad);
        assert_eq!(f.run(&[]).status.code(), Some(1));
    }
}

#[test]
fn danger_source_without_c02b_basis_is_refused() {
    let mut f = BuildFixture::new("fp2-no-basis");
    f.source("p", "malware", "domains", "malo.test\n")
        .edit("p", |s| {
            s.as_object_mut().unwrap().remove("c02b_basis");
        });
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(stderr_of(&res).contains("needs its c02b_basis"), "{res:?}");
    // Each field is required and checked; no field more.
    for (field, value) in [
        ("date", serde_json::json!("2026-02-30")),
        ("definition_sha256", serde_json::json!("ABC")),
        ("ref", serde_json::json!("")),
        ("measured", serde_json::Value::Null),
        ("count", serde_json::json!(3)),
    ] {
        f.edit("p", |s| {
            let mut b = basis();
            b[field] = value;
            s["c02b_basis"] = b;
        });
        assert_eq!(f.run(&[]).status.code(), Some(1), "{field}");
    }
    // Without copies too.
    f.edit("p", |s| {
        s["c02b_basis"] = basis();
        s.as_object_mut().unwrap().remove("copies");
    });
    assert_eq!(f.run(&[]).status.code(), Some(1));
    f.edit("p", |s| s["copies"] = serde_json::json!([]));
    assert_ok(&f.run(&[]));
    // `max_entry_age_days` needs a dated format, and none of today's has one.
    f.edit("p", |s| s["max_entry_age_days"] = 540.into());
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("max_entry_age_days needs a format"),
        "{res:?}"
    );
}

/// Amendment 70: there is no reviewed set; a `one-by-one` basis is a configuration error.
#[test]
fn one_by_one_basis_is_refused() {
    let mut f = BuildFixture::new("fp2-one-by-one");
    f.source("p", "phishing", "domains", "estafa.test\n")
        .edit("p", |s| s["c02b_basis"]["via"] = "one-by-one".into());
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("via \"one-by-one\" is not a basis"),
        "{res:?}"
    );
}

/// An own exact shortener (`--own-exact shorteners=`, `data/acortadores-exactos.txt`)
/// gives `shortener` on its own name only; its subdomains, the provider's own links
/// (`maps.app.goo.gl`), give no `shortener`. An own suffix entry still covers its subdomains.
#[test]
fn own_exact_shortener_covers_only_its_name() {
    use korin_core::check::{
        CheckLimits, CheckLists, CheckListsInput, ListInput, SignalCode, check_text,
    };
    let mut f = BuildFixture::new("shortener-exact");
    f.source("short", "shorteners", "domains", "tinyurl.com\n");
    let exact = f.file("acortadores-exactos.txt", "goo.gl\n");
    let own = f.file("acortadores.txt", "bit.ly\n");
    let exact_arg = format!("shorteners={exact}");
    let own_arg = format!("shorteners={own}");
    assert_ok(&f.run(&["--own-exact", &exact_arg, "--own", &own_arg]));
    let shorteners = f.list_bytes("shorteners");
    let psl = b"KPS1\ncom\ngl\nly\n";
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::NotGiven,
        malware: ListInput::NotGiven,
        shorteners: ListInput::Bytes(&shorteners),
        hosting: ListInput::NotGiven,
        psl: ListInput::Bytes(psl),
        brands: ListInput::NotGiven,
        params: ListInput::NotGiven,
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    let shortener = |url: &str| -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let r = check_text(&lists, url, deadline, &CheckLimits::default());
        let it = r
            .items
            .iter()
            .find(|i| i.text == url)
            .unwrap_or_else(|| panic!("no item {url}: {r:#?}"));
        it.signals.iter().any(|s| s.code == SignalCode::Shortener)
    };
    assert!(shortener("https://goo.gl/abc"));
    assert!(!shortener("https://maps.app.goo.gl/abc"));
    assert!(!shortener("https://photos.app.goo.gl/abc"));
    assert!(shortener("https://bit.ly/abc"));
    assert!(shortener("https://x.bit.ly/abc"));
}

// ---------------------------------------------------------------------------
// Plan 5c Task FP-3: holds with a per-kind floor, source and growth alarms, the removed-entry report
// ---------------------------------------------------------------------------

/// A stdout line that starts with `prefix`.
fn lines_with<'a>(out: &'a str, prefix: &str) -> Vec<&'a str> {
    out.lines().filter(|l| l.starts_with(prefix)).collect()
}

/// The out directory holds nothing (a failed build writes no list and no manifest).
fn out_is_empty(f: &BuildFixture) -> bool {
    std::fs::read_dir(f.out()).map_or(true, |mut d| d.next().is_none())
}

#[test]
fn every_source_of_a_kind_held_leaves_the_kind_out() {
    let mut f = BuildFixture::new("fp3-all-held");
    f.source("a", "ads", "domains", "anuncio.test\n")
        .source("p1", "phishing", "domains", "estafa1.test\n")
        .source("p2", "phishing", "domains", "estafa2.test\n");
    let out = assert_ok(&f.run(&["--hold", "p1:licence", "--hold", "p2:gone"]));
    assert_eq!(lines_with(&out, "held "), ["held p1", "held p2"]);
    assert_eq!(
        lines_with(&out, "kind_withheld "),
        ["kind_withheld phishing held=p1,p2 entries=0 floor=2"]
    );
    assert!(lines_with(&out, "source p1 ").is_empty(), "{out}");
    assert!(lines_with(&out, "source p2 ").is_empty(), "{out}");
    let m = f.manifest();
    assert_eq!(m.withheld, [korin_core::manifest::ListKind::Phishing]);
    assert!(m.lists.iter().all(|l| l.id != "phishing"));
    assert!(m.lists.iter().any(|l| l.id == "ads"));
}

#[test]
fn held_source_keeps_its_min_entries_in_the_kind_floor() {
    let mut f = BuildFixture::new("fp3-floor");
    f.source("p1", "phishing", "domains", "e1.test\ne2.test\ne3.test\n")
        .edit("p1", |s| s["min_entries"] = 3.into())
        .source("p2", "phishing", "domains", "otra.test\n")
        .edit("p2", |s| s["min_entries"] = 5.into());
    // Without p2 phishing has 3 entries; its floor still counts p2's 5: 8.
    let out = assert_ok(&f.run(&["--hold", "p2:unverified"]));
    assert_eq!(
        lines_with(&out, "kind_withheld "),
        ["kind_withheld phishing held=p2 entries=3 floor=8"]
    );
    // --source-min-entries is the floor of a source without a larger min_entries of its own.
    let out = assert_ok(&f.run(&["--hold", "p2:unverified", "--source-min-entries", "2"]));
    assert!(out.contains("floor=8"), "{out}");
}

#[test]
fn kind_at_floor_with_a_hold_is_published() {
    let mut f = BuildFixture::new("fp3-at-floor");
    f.source("p1", "phishing", "domains", "e1.test\ne2.test\ne3.test\n")
        .edit("p1", |s| s["min_entries"] = 2.into())
        .source("p2", "phishing", "domains", "otra.test\n");
    // Floor 2 + 1 = 3; p1 alone gives 3.
    let out = assert_ok(&f.run(&["--hold", "p2:stale"]));
    assert_eq!(lines_with(&out, "held "), ["held p2"]);
    assert!(lines_with(&out, "kind_withheld").is_empty(), "{out}");
    assert!(f.manifest().withheld.is_empty());
    let set = f.domain_set("phishing");
    assert!(set.matches("e3.test"));
    assert!(!set.matches("otra.test"));
}

#[test]
fn held_source_is_not_built() {
    let mut f = BuildFixture::new("fp3-not-built");
    f.source("p1", "phishing", "domains", "e1.test\ne2.test\n")
        .source("p2", "phishing", "domains", "otra.test\n")
        .source("p3", "phishing", "domains", "tercera.test\n");
    // Floor 1 + 1 + 1 = 3; p1 and p3 give 3.
    // A held source is not even read: its download may be gone.
    std::fs::remove_file(f.dir.join("downloads").join("p2")).unwrap();
    let out = assert_ok(&f.run(&["--hold", "p2:gone"]));
    assert_eq!(lines_with(&out, "source p2"), Vec::<&str>::new(), "{out}");
    let m = f.manifest();
    let phishing = m.lists.iter().find(|l| l.id == "phishing").unwrap();
    let names: Vec<&str> = phishing.sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Source p1", "Source p3"]);
    // A hold names a source of the file, once, with a known reason.
    // Review of FP-3, m-1: a source with no possible date is held as `stale_unknown` (the plan's
    // name, which Task 18 reads), a permission hold like the others.
    let out = assert_ok(&f.run(&["--hold", "p2:stale_unknown"]));
    assert_eq!(lines_with(&out, "held "), ["held p2"]);
    for bad in [
        "p2:no_date",
        "nadie:licence",
        "p2:alarm",
        "p2:",
        "p2",
        "p1:licence --hold p1:gone",
    ] {
        let mut args = vec!["--hold"];
        args.extend(bad.split(' '));
        let res = f.run(&args);
        assert_eq!(res.status.code(), Some(1), "{bad}: {res:?}");
    }
}

/// A danger source with an `fp_alarm` that one removal in three passes (rule 3 on the fixture's
/// never-block name `protegido.test`).
fn alarmed_source(f: &mut BuildFixture, id: &str) {
    f.source(
        id,
        "phishing",
        "domains",
        "a.protegido.test\nb.protegido.test\nestafa.test\n",
    )
    .edit(
        id,
        |s| s["fp_alarm"] = serde_json::json!({"max_removed_top10k": 0, "max_removed_share": 0.5}),
    );
}

/// Counsel's texts for FP-3 (T-HOLD-RAW, condition (a)): no hold reason is a word of `text`
/// (`growth-baseline` is not the reason `growth`).
fn no_hold_reason(text: &str) -> bool {
    const REASONS: [&str; 14] = [
        "licence",
        "gone",
        "unverified",
        "stale",
        "stale_unknown",
        "no_date",
        "exclude_unreadable",
        "unreachable",
        "unusable",
        "shrunk",
        "alarm",
        "growth",
        "suffix_rules",
        "permission",
    ];
    !text
        .split(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | ',' | '(' | ')'))
        .any(|w| REASONS.contains(&w))
}

/// Counsel's texts for FP-3: `build.out` (printed in the public log and published) says
/// `held <id>` and never why; the reason lives only in the local `--fp-report`.
#[test]
fn build_output_names_held_sources_without_a_reason() {
    let mut f = BuildFixture::new("fp3-no-reason");
    f.source("a1", "ads", "domains", "uno.test\ncinco.test\n")
        .source("a2", "ads", "domains", "dos.test\ntres.test\ncuatro.test\n")
        .source("p", "phishing", "domains", "estafa.test\n")
        .source("p2", "phishing", "domains", "otra.test\nmas.test\n");
    growth(&mut f, "a2", "a2", 1);
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let out = assert_ok(&f.run(&[
        "--hold",
        "p:licence",
        "--fp-report",
        report.to_str().unwrap(),
    ]));
    assert_eq!(lines_with(&out, "held "), ["held a2", "held p"]);
    assert!(no_hold_reason(&out), "{out}");
    let tsv = std::fs::read_to_string(&report).unwrap();
    assert!(
        tsv.contains("\nsource\theld\na2\tgrowth\np\tlicence\n"),
        "{tsv}"
    );
}

#[test]
fn suspicious_download_that_guts_a_kind_fails_the_build_and_publishes_nothing() {
    let mut f = BuildFixture::new("fp3-suspicious-guts");
    f.source("a", "ads", "domains", "anuncio.test\n");
    alarmed_source(&mut f, "cert-polska");
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("suspicious_hold_guts_kind phishing:"),
        "{res:?}"
    );
    // Counsel's T-HOLD condition (a): no reason, and no source id, in a public log line.
    assert!(no_hold_reason(&stderr_of(&res)), "{res:?}");
    assert!(!stderr_of(&res).contains("cert-polska"), "{res:?}");
    assert!(out_is_empty(&f), "a failed build writes nothing");
    // exclude_unreadable is a suspicion too.
    let mut g = BuildFixture::new("fp3-suspicious-cli");
    g.source("a", "ads", "domains", "anuncio.test\n").source(
        "p",
        "phishing",
        "domains",
        "estafa.test\n",
    );
    let res = g.run(&["--hold", "p:exclude_unreadable"]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(out_is_empty(&g));
}

#[test]
fn permission_hold_that_guts_a_kind_withholds_it() {
    let mut f = BuildFixture::new("fp3-permission-guts");
    f.source("a", "ads", "domains", "anuncio.test\n");
    alarmed_source(&mut f, "cert-polska");
    let out = assert_ok(&f.run(&["--hold", "cert-polska:licence"]));
    assert_eq!(lines_with(&out, "held "), ["held cert-polska"]);
    let m = f.manifest();
    assert_eq!(m.withheld, [korin_core::manifest::ListKind::Phishing]);
    let ids: Vec<&str> = m.lists.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, ["ads", "psl"]);
}

/// A suspicion hold that guts a kind while a permission hold also waits
/// (in another kind, or in the same one) publishes nothing, and the run says a permission hold
/// is waiting (that day it is handled by hand), still with no source and no reason.
#[test]
fn suspicion_and_permission_holds_at_once_publish_nothing_and_say_a_permission_hold_waits() {
    let mut f = BuildFixture::new("fp3-both");
    f.source("a", "ads", "domains", "uno.test\ndos.test\n")
        .source("t", "trackers", "domains", "rastreo.test\n");
    growth(&mut f, "a", "a", 1);
    alarmed_source(&mut f, "cert-polska");
    let res = f.run(&["--hold", "cert-polska:licence"]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    let err = stderr_of(&res);
    assert!(err.contains("suspicious_hold_guts_kind ads:"), "{err}");
    assert!(err.contains("permission_hold_waiting"), "{err}");
    assert!(
        no_hold_reason(&err) && !err.contains("cert-polska"),
        "{err}"
    );
    assert!(out_is_empty(&f));
    // Without the permission hold, no such words.
    let mut g = BuildFixture::new("fp3-both-alone");
    g.source("a", "ads", "domains", "uno.test\ndos.test\n")
        .source("t", "trackers", "domains", "rastreo.test\n")
        .source("p", "phishing", "domains", "estafa.test\n");
    growth(&mut g, "a", "a", 1);
    let res = g.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        !stderr_of(&res).contains("permission_hold_waiting"),
        "{res:?}"
    );
    // Both in the same kind.
    let mut h = BuildFixture::new("fp3-both-same");
    h.source("p1", "phishing", "domains", "e1.test\n").source(
        "p2",
        "phishing",
        "domains",
        "e2.test\ne3.test\n",
    );
    growth(&mut h, "p2", "p2", 1);
    let res = h.run(&["--hold", "p1:stale"]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    let err = stderr_of(&res);
    assert!(err.contains("suspicious_hold_guts_kind phishing:"), "{err}");
    assert!(err.contains("permission_hold_waiting"), "{err}");
    assert!(out_is_empty(&h));
}

#[test]
fn suspicious_hold_above_floor_publishes_kind_without_the_source() {
    let mut f = BuildFixture::new("fp3-suspicious-above");
    f.source("p1", "phishing", "domains", "e1.test\ne2.test\n");
    alarmed_source(&mut f, "p2");
    let out = assert_ok(&f.run(&[]));
    assert_eq!(lines_with(&out, "held "), ["held p2"]);
    let set = f.domain_set("phishing");
    assert!(set.matches("e1.test"));
    assert!(!set.matches("estafa.test"));
    let m = f.manifest();
    assert!(m.withheld.is_empty());
    let phishing = m.lists.iter().find(|l| l.id == "phishing").unwrap();
    assert_eq!(phishing.sources.len(), 1);
}

#[test]
fn every_removed_entry_is_reported_with_its_rule() {
    let mut f = BuildFixture::new("fp3-report");
    f.source(
        "p",
        "phishing",
        "adblock",
        "||github.io^\n||x.protegido.test^\n||famosa.test^\n||estafa.test^\n",
    )
    .source("t", "trackers", "domains", "github.io\nrastreo.test\n");
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, "canario.test\n").unwrap();
    let csv = crux(&[("canario.test", 1000), ("www.famosa.test", 5000)]);
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let _ = std::fs::remove_dir_all(f.out());
    std::fs::create_dir_all(f.out()).unwrap();
    let mut args = popularity_args(&f.dir, &csv, "2026-11", 2, canaries.to_str().unwrap());
    args.extend(
        [
            "--generated-at",
            "2026-12-20T04:41:00Z",
            "--fp-report",
            report.to_str().unwrap(),
        ]
        .map(std::ffi::OsString::from),
    );
    let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
    let out = assert_ok(&f.run_into(&f.out(), &args));
    let tsv = std::fs::read_to_string(&report).unwrap();
    let (rows, summary) = tsv.split_once("\n\n").unwrap();
    assert_eq!(
        rows.lines().collect::<Vec<_>>(),
        [
            "source\tname\trule\trank\tmatched",
            "p\tfamosa.test\t5\t5000\tfamosa.test",
            "p\tgithub.io\t1\t\tgithub.io",
            "p\tx.protegido.test\t3\t\tprotegido.test",
            "t\tgithub.io\tc1\t\tgithub.io",
        ],
        "{tsv}"
    );
    assert_eq!(
        summary.lines().collect::<Vec<_>>(),
        [
            "source\tentries\tremoved\tremoved_by_rule\tremoved_top10k\tremoved_share",
            "p\t4\t3\t1:1,3:1,5:1\t1\t0.7500",
            "t\t2\t1\tc1:1\t0\t0.5000",
        ],
        "{tsv}"
    );
    // The per-name report never goes to stdout; it is never inside --out.
    assert!(
        !out.contains("famosa.test") && !out.contains("protegido.test"),
        "{out}"
    );
    let inside = f.out().join("fp-report.tsv");
    let res = f.run(&["--fp-report", inside.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    // Review of FP-3, m-6: nor through a symbolic link to it.
    #[cfg(unix)]
    {
        let link = f.dir.join("enlace");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(f.out(), &link).unwrap();
        let res = f.run(&["--fp-report", link.join("fp-report.tsv").to_str().unwrap()]);
        assert_eq!(res.status.code(), Some(1), "{res:?}");
        assert!(!f.out().join("fp-report.tsv").exists());
    }
}

#[test]
fn source_over_alarm_limit_is_held_and_named() {
    let mut f = BuildFixture::new("fp3-alarm");
    f.source("p1", "phishing", "domains", "e1.test\ne2.test\n")
        .source(
            "p2",
            "phishing",
            "domains",
            "famosa.test\nwww.famosa.test\nestafa.test\nestafa2.test\nestafa3.test\n",
        )
        .edit(
            "p2",
            |s| {
                s["fp_alarm"] =
                    serde_json::json!({"max_removed_top10k": 1, "max_removed_share": 0.9})
            },
        );
    let canaries = f.dir.join("canarios.txt");
    std::fs::write(&canaries, "canario.test\n").unwrap();
    // Two removed among the first 10 000 (limit 1): held; the share 2/5 is under its limit.
    let res = f.run_popular_with(
        &crux(&[("canario.test", 1000), ("www.famosa.test", 10_000)]),
        "2026-11",
        2,
        &canaries,
        "2026-12-20T04:41:00Z",
    );
    let out = assert_ok(&res);
    assert_eq!(lines_with(&out, "held "), ["held p2"], "{out}");
    assert!(!f.domain_set("phishing").matches("estafa.test"));
    // Ranked past 10 000, the same removals do not count for the alarm.
    let res = f.run_popular_with(
        &crux(&[("canario.test", 1000), ("www.famosa.test", 50_000)]),
        "2026-11",
        2,
        &canaries,
        "2026-12-20T04:41:00Z",
    );
    let out = assert_ok(&res);
    assert!(lines_with(&out, "held ").is_empty(), "{out}");
    assert!(f.domain_set("phishing").matches("estafa.test"));
}

/// A `growth_alarm` of group `g` with cap `max`.
fn growth(f: &mut BuildFixture, id: &str, group: &str, max: u64) {
    f.edit(
        id,
        |s| {
            s["growth_alarm"] =
                serde_json::json!({"group": group, "max_entries": max, "max_growth": 0.5})
        },
    );
}

#[test]
fn group_c_source_over_growth_alarm_is_held() {
    let mut f = BuildFixture::new("fp3-growth-c");
    f.source("a1", "ads", "domains", "uno.test\ndos.test\n")
        .source(
            "a2",
            "ads",
            "domains",
            "tres.test\ncuatro.test\ncinco.test\n",
        );
    growth(&mut f, "a1", "a1", 10);
    growth(&mut f, "a2", "a2", 2);
    let out = assert_ok(&f.run(&[]));
    assert_eq!(lines_with(&out, "held "), ["held a2"]);
    assert_eq!(
        lines_with(&out, "growth-baseline"),
        ["growth-baseline none"]
    );
    let set = f.domain_set("ads");
    assert!(set.matches("uno.test"));
    assert!(!set.matches("tres.test"));
}

#[test]
fn adguard_group_over_its_cap_is_held() {
    let mut f = BuildFixture::new("fp3-adguard");
    f.source(
        "t",
        "trackers",
        "domains",
        "propio.test\notro.test\ntercero.test\n",
    )
    .source("ag1", "trackers", "domains", "a.test\nb.test\n")
    .source("ag2", "trackers", "domains", "c.test\nd.test\n");
    growth(&mut f, "ag1", "adguard", 3);
    growth(&mut f, "ag2", "adguard", 3);
    // 2 + 2 = 4 over the group's 3: both held, though each is under it alone.
    let out = assert_ok(&f.run(&[]));
    assert_eq!(lines_with(&out, "held "), ["held ag1", "held ag2"]);
    let set = f.domain_set("trackers");
    assert!(set.matches("propio.test") && !set.matches("a.test") && !set.matches("c.test"));
    // One group, one limit.
    f.edit("ag2", |s| s["growth_alarm"]["max_entries"] = 4.into());
    assert_eq!(f.run(&[]).status.code(), Some(1));
}

#[test]
fn hosting_source_over_growth_alarm_is_held() {
    let mut f = BuildFixture::new("fp3-growth-hosting");
    f.source("ho", "hosting", "domains", "uno.example\ndos.example\n");
    growth(&mut f, "ho", "ho", 1);
    let own = f.dir.join("alojamientos.txt");
    std::fs::write(&own, "propio.example\n").unwrap();
    let arg = format!("hosting={}", own.display());
    let out = assert_ok(&f.run(&["--own", &arg]));
    assert_eq!(lines_with(&out, "held "), ["held ho"]);
    let set = f.domain_set("hosting");
    assert!(set.matches_proper_parent("x.propio.example").is_some());
    assert!(set.matches_proper_parent("x.uno.example").is_none());
}

#[test]
fn hosting_skips_group_c_build_rules() {
    let mut f = BuildFixture::new("fp3-hosting-no-c");
    f.source("ho", "hosting", "domains", "github.io\nmarca2.test\n")
        .source("a", "ads", "domains", "anuncio.test\n");
    let out = assert_ok(&f.run(&[]));
    assert!(fp_lines(&out).is_empty(), "{out}");
    let set = f.domain_set("hosting");
    assert!(set.matches_proper_parent("x.github.io").is_some());
    assert!(set.matches_proper_parent("x.marca2.test").is_some());
}

#[test]
fn missing_previous_counts_applies_only_the_cap() {
    let mut f = BuildFixture::new("fp3-baseline");
    f.source("a1", "ads", "domains", "uno.test\ncinco.test\n")
        .source("a2", "ads", "domains", "dos.test\ntres.test\ncuatro.test\n");
    growth(&mut f, "a2", "a2", 100);
    // No baseline (absent or unreadable): only the cap.
    let absent = f.dir.join("no-existe.json");
    let garbage = f.file("basura.json", "{nope");
    for path in [absent.to_str().unwrap(), garbage.as_str()] {
        let out = assert_ok(&f.run(&["--previous-counts", path]));
        assert!(lines_with(&out, "held ").is_empty(), "{out}");
        assert_eq!(
            lines_with(&out, "growth-baseline"),
            ["growth-baseline none"]
        );
    }
    // With one: 3 entries over 1 × 1.5.
    let counts = f.file(
        "source-counts.json",
        r#"{"version":1,"sources":{"a2":{"entries":1}}}"#,
    );
    let out = assert_ok(&f.run(&["--previous-counts", &counts]));
    assert_eq!(lines_with(&out, "held "), ["held a2"]);
    assert_eq!(
        lines_with(&out, "growth-baseline"),
        ["growth-baseline previous"]
    );
    // Review of FP-3, m-4: a group where some source has no previous count says so.
    growth(&mut f, "a1", "g", 100);
    growth(&mut f, "a2", "g", 100);
    let out = assert_ok(&f.run(&["--previous-counts", &counts]));
    assert!(lines_with(&out, "held ").is_empty(), "{out}");
    assert_eq!(
        lines_with(&out, "growth-baseline"),
        ["growth-baseline partial g", "growth-baseline previous"]
    );
    growth(&mut f, "a1", "a1", 100);
    growth(&mut f, "a2", "a2", 100);
    // 2 × 1.5 = 3 is not over.
    let counts = f.file(
        "source-counts.json",
        r#"{"version":1,"sources":{"a2":{"entries":2}}}"#,
    );
    let out = assert_ok(&f.run(&["--previous-counts", &counts]));
    assert!(lines_with(&out, "held ").is_empty(), "{out}");
}

/// The baseline the next run reads (`source-counts.json`, as `publish_lists.load_source_counts`
/// writes it from the build's stdout): each `source` line's entries, but a held source keeps
/// its `held-baseline` (review of FP-3, I-1) and one without it has no entries.
fn next_counts(out: &str) -> String {
    let held: Vec<&str> = lines_with(out, "held ")
        .iter()
        .map(|l| l.split(' ').nth(1).unwrap())
        .collect();
    let mut rows = serde_json::Map::new();
    for l in lines_with(out, "source ") {
        let mut p = l.split(' ');
        let id = p.nth(1).unwrap();
        let n: u64 = p.next().unwrap()["entries=".len()..].parse().unwrap();
        if !held.contains(&id) {
            rows.insert(id.into(), serde_json::json!({ "entries": n }));
        }
    }
    for l in lines_with(out, "held-baseline ") {
        let mut p = l.split(' ');
        let id = p.nth(1).unwrap();
        let n: u64 = p.next().unwrap()["entries=".len()..].parse().unwrap();
        rows.insert(id.into(), serde_json::json!({ "entries": n }));
    }
    serde_json::json!({"version": 1, "sources": rows}).to_string()
}

#[test]
fn growth_hold_keeps_the_previous_baseline_for_the_next_day() {
    let mut f = BuildFixture::new("fp3-growth-two-days");
    f.source("a1", "ads", "domains", "uno.test\ncinco.test\n")
        .source("a2", "ads", "domains", "dos.test\ntres.test\ncuatro.test\n");
    growth(&mut f, "a2", "a2", 100);
    // Day 1: a2 grew from 1 to 3 (over 1 × 1.5): held, and its baseline stays 1.
    let day0 = f.file(
        "day0.json",
        r#"{"version":1,"sources":{"a1":{"entries":2},"a2":{"entries":1}}}"#,
    );
    let out = assert_ok(&f.run(&["--previous-counts", &day0]));
    assert_eq!(lines_with(&out, "held "), ["held a2"]);
    assert_eq!(
        lines_with(&out, "held-baseline "),
        ["held-baseline a2 entries=1"]
    );
    // Day 2, same download: still 3 over 1, still held.
    let day1 = f.file("day1.json", &next_counts(&out));
    let out = assert_ok(&f.run(&["--previous-counts", &day1]));
    assert_eq!(lines_with(&out, "held "), ["held a2"], "{out}");
    // A `--hold` source (not read, no `source` line) keeps its baseline too; one with none
    // prints no `held-baseline`.
    let flat = f.file(
        "flat.json",
        r#"{"version":1,"sources":{"a1":{"entries":2},"a2":{"entries":3}}}"#,
    );
    let out = assert_ok(&f.run(&["--previous-counts", &flat, "--hold", "a1:licence"]));
    assert_eq!(lines_with(&out, "held "), ["held a1"], "{out}");
    assert_eq!(
        lines_with(&out, "held-baseline "),
        ["held-baseline a1 entries=2"]
    );
    let out = assert_ok(&f.run(&["--hold", "a1:licence"]));
    assert!(lines_with(&out, "held-baseline ").is_empty(), "{out}");
}

#[test]
fn danger_source_over_growth_limit_is_held() {
    let mut f = BuildFixture::new("fp3-growth-danger");
    f.source("p1", "phishing", "domains", "e1.test\ne4.test\n")
        .source("p2", "phishing", "domains", "e2.test\ne3.test\n");
    growth(&mut f, "p2", "p2", 1);
    let out = assert_ok(&f.run(&[]));
    assert_eq!(lines_with(&out, "held "), ["held p2"]);
    assert!(!f.domain_set("phishing").matches("e2.test"));
}

#[test]
fn more_than_three_suffix_rules_on_suffix_platform_or_popular_name_raise_the_alarm() {
    let mut f = BuildFixture::new("fp3-suffix-rules");
    f.source("p1", "phishing", "domains", "e1.test\ne2.test\n")
        .source(
            "p2",
            "phishing",
            "adblock",
            "||github.io^\n||co.uk^\n||com.es^\n||estafa.test^\n",
        );
    let out = assert_ok(&f.run(&[]));
    assert!(
        lines_with(&out, "held ").is_empty(),
        "3 is not more than 3: {out}"
    );
    std::fs::write(
        f.dir.join("downloads").join("p2"),
        "||github.io^\n||co.uk^\n||com.es^\n||gob.es^\n||estafa.test^\n",
    )
    .unwrap();
    let out = assert_ok(&f.run(&[]));
    assert_eq!(lines_with(&out, "held "), ["held p2"], "{out}");
}

/// A `hashes-csv` source with `exclude_apps` (Echap's `samples.csv` shape).
/// App names as `sources.json` has them: the SHA-256 of each, sorted.
fn name_hashes(names: &[&str]) -> serde_json::Value {
    let mut out: Vec<String> = names
        .iter()
        .map(|n| hex::encode(korin_core::hashset::app_name_hash(n)))
        .collect();
    out.sort();
    out.into()
}

fn echap_source(f: &mut BuildFixture, csv: &str) {
    f.source("echap", "hashes", "hashes-csv", csv)
        .edit("echap", |s| {
            s["column"] = "SHA256".into();
            s["exclude_apps"] = serde_json::json!({
                "column": "App",
                "names_from": "https://lists.example/watchware.yaml",
                "names_also": name_hashes(&["Familia Uno", "Familia Dos"]),
                "min_names": 2,
                "min_packages": 1
            });
        });
}

#[test]
fn echap_hashes_drop_the_samples_of_excluded_apps() {
    let mut f = BuildFixture::new("fp3-echap");
    let (w, t, b, o) = (
        "a1".repeat(32),
        "b2".repeat(32),
        "c3".repeat(32),
        "d4".repeat(32),
    );
    echap_source(
        &mut f,
        &format!(
            "SHA256,Package Name,App\n{w},com.w,app uno\n{t},com.t,Familia Uno\n{b},com.b,Familia Dos\n{o},com.o,Otra\n"
        ),
    );
    std::fs::write(
        f.dir.join("downloads").join("echap.apps"),
        "App Uno\nApp Dos\n",
    )
    .unwrap();
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let out = assert_ok(&f.run(&["--fp-report", report.to_str().unwrap()]));
    assert!(
        stdout_line(&out, "hashes").starts_with("hashes entries=1 "),
        "{out}"
    );
    let tsv = std::fs::read_to_string(&report).unwrap();
    assert!(
        tsv.ends_with(
            "\n\nsource\tapp\tremoved\nechap\tFamilia Dos\t1\nechap\tFamilia Uno\t1\nechap\tapp uno\t1\n"
        ),
        "{tsv}"
    );
}

#[test]
fn echap_hashes_held_when_watchware_unreadable() {
    let mut f = BuildFixture::new("fp3-echap-held");
    let o = "d4".repeat(32);
    echap_source(&mut f, &format!("SHA256,App\n{o},Otra\n"));
    f.source(
        "eset",
        "hashes",
        "hashes",
        &format!("{}\n{}\n", "e5".repeat(32), "f6".repeat(32)),
    );
    // No names file (or an empty one): the build refuses to publish the samples it must not have.
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("unless the fetch holds it"),
        "{res:?}"
    );
    assert!(no_hold_reason(&stderr_of(&res)), "{res:?}");
    for few in ["\n\n", "App Uno\nApp Uno\n"] {
        std::fs::write(f.dir.join("downloads").join("echap.apps"), few).unwrap();
        assert_eq!(f.run(&[]).status.code(), Some(2), "{few:?}");
    }
    // Held, the kind is published without it.
    let out = assert_ok(&f.run(&["--hold", "echap:exclude_unreadable"]));
    assert_eq!(lines_with(&out, "held "), ["held echap"]);
    assert!(
        stdout_line(&out, "hashes").starts_with("hashes entries=2 "),
        "{out}"
    );
}

/// Plan 5c Task FP-2, review m-7: a source held by `--hold` corroborates nothing,
/// in a real build.
#[test]
fn held_source_corroborates_nothing() {
    let mut f = BuildFixture::new("fp3-held-corroborates");
    f.source("c", "phishing", "domains", "estafa.test\notra.test\n")
        .edit("c", |s| s["confidence"] = "community".into())
        .source("k", "phishing", "domains", "estafa.test\n")
        .source("k2", "phishing", "domains", "uno.test\ndos.test\n")
        .source("m", "malware", "domains", "otra.test\n");
    // Held k still counts in the floor (1 + 1 + 1 = 3): c's otra.test and k2 reach it.
    let out = assert_ok(&f.run(&[]));
    assert!(f.domain_set("phishing").matches("estafa.test"), "{out}");
    let out = assert_ok(&f.run(&["--hold", "k:stale"]));
    assert_eq!(
        fp_line(&out, "c", "6").as_deref(),
        Some("fp c rule=6 removed=1")
    );
    let set = f.domain_set("phishing");
    assert!(!set.matches("estafa.test"));
    assert!(set.matches("otra.test"));
}

/// Amendment 70: a build over the shared vectors names none of them on stdout or stderr.
#[test]
fn ci_output_of_fp_control_names_no_domain() {
    let vectors = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../scripts/testdata/fp_vectors.tsv"
    ))
    .unwrap();
    let mut names: Vec<String> = Vec::new();
    let (mut danger, mut ads) = (String::new(), String::new());
    for line in vectors.lines().filter(|l| !l.starts_with('#')) {
        let mut cols = line.split('\t');
        let (Some(first), Some(second)) = (cols.next(), cols.next()) else {
            continue;
        };
        let entry = if first.starts_with('@') {
            second
        } else {
            first
        };
        let name = entry.trim_start_matches("||").trim_end_matches('^');
        if !name.contains('.') || name.contains(':') {
            continue;
        }
        names.push(name.to_owned());
        let line = if entry.starts_with("||") {
            format!("{entry}\n")
        } else {
            format!("||{name}^\n")
        };
        if first.starts_with('@') || matches!(second, "phishing" | "malware") {
            danger.push_str(&line);
        } else {
            ads.push_str(&line);
        }
    }
    assert!(names.len() > 40, "{names:?}");
    // Plan 5c Task FP-4: the 90 names of fp0_regression.tsv too, in a danger source of their own, with a fabricated
    // popularity file that holds them all. A failure prints the hash of a name, never the name.
    let regression = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../scripts/testdata/fp0_regression.tsv"
    ))
    .unwrap();
    let fp0: Vec<String> = regression
        .lines()
        .skip(1)
        .filter_map(|l| l.split('\t').next())
        .map(str::to_owned)
        .collect();
    assert_eq!(fp0.len(), 90);
    let mut f = BuildFixture::new("fp3-r143");
    f.source(
        "p",
        "phishing",
        "adblock",
        &format!("{danger}||estafa.test^\n"),
    )
    .source("k", "phishing", "domains", "estafa1.test\nestafa2.test\n")
    .source("a", "ads", "adblock", &format!("{ads}||anuncio.test^\n"))
    .source(
        "r",
        "malware",
        "domains",
        &format!("{}\nestafa3.test\n", fp0.join("\n")),
    );
    let crux = f.dir.join("202611.csv");
    std::fs::write(
        &crux,
        format!(
            "origin,rank\n{}",
            fp0.iter()
                .map(|n| format!("https://{n},1000\n"))
                .collect::<String>()
        ),
    )
    .unwrap();
    let canaries = f.dir.join("canaries.txt");
    std::fs::write(&canaries, fp0.join("\n")).unwrap();
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let dumps = f.dir.join("fp-dump");
    let res = f.run(&[
        "--fp-report",
        report.to_str().unwrap(),
        "--dump-entries",
        dumps.to_str().unwrap(),
        "--popularity",
        crux.to_str().unwrap(),
        "--popularity-format",
        "crux-csv",
        "--popularity-top",
        "1000000",
        "--popularity-expected",
        "90",
        "--popularity-month",
        "2026-11",
        "--popularity-max-age-days",
        "60",
        "--popularity-canaries",
        canaries.to_str().unwrap(),
    ]);
    let out = assert_ok(&res);
    let err = stderr_of(&res);
    for n in &names {
        assert!(!out.contains(n.as_str()), "{n} on stdout: {out}");
        assert!(!err.contains(n.as_str()), "{n} on stderr: {err}");
    }
    let hash = |n: &str| {
        hex::encode(korin_core::hashset::sha256_reader(n.as_bytes()).unwrap())
            .get(..12)
            .unwrap()
            .to_owned()
    };
    for n in &fp0 {
        assert!(!out.contains(n.as_str()), "fp0 name {} on stdout", hash(n));
        assert!(!err.contains(n.as_str()), "fp0 name {} on stderr", hash(n));
    }
    // The control removed every one of them: the malware list keeps only the fabricated name.
    let dumped = std::fs::read_to_string(dumps.join("malware.txt")).unwrap();
    assert_eq!(dumped, "estafa3.test\n");
    // The local report has them (that is its purpose).
    assert!(
        std::fs::read_to_string(&report)
            .unwrap()
            .contains("github.io")
    );
}

/// Amendment 67: every reader of the manifest in `korin` accepts `withheld`.
#[test]
fn korin_verify_check_and_previous_accept_withheld() {
    let mut f = BuildFixture::new("fp3-withheld-readers");
    f.source("a", "ads", "domains", "anuncio.test\n").source(
        "p",
        "phishing",
        "domains",
        "estafa.test\n",
    );
    let out = assert_ok(&f.run(&["--hold", "p:licence"]));
    let m = f.out().join("manifest.json");
    assert!(
        std::fs::read_to_string(&m)
            .unwrap()
            .contains("\"withheld\"")
    );
    // check
    let res = korin()
        .args(["manifest", "check"])
        .arg(&m)
        .args(["--max-future-hours", "1000000"])
        .output()
        .unwrap();
    assert!(res.status.success(), "{res:?}");
    // verify
    let dir = tmp("fp3-withheld-sign");
    let (p, s) = keygen(&dir);
    let sig = sign(&dir, &s, &m);
    assert!(verify(&p, &sig, &m).status.success());
    // --previous: a kind withheld before is not «published before»; one withheld now is not missing.
    let (pm, pdir) = publish_first(&f, &out);
    let (next, _) = build_next(&f, &pm, &pdir);
    assert!(next.contains("phishing entries=1"), "{next}");
    let (pm, pdir) = publish_first(&f, &assert_ok(&f.run(&[])));
    let out2 = f.dir.join("out2");
    let _ = std::fs::remove_dir_all(&out2);
    let res = f.run_into(
        &out2,
        &[
            "--generated-at",
            GEN_AT_NEXT,
            "--previous",
            pm.to_str().unwrap(),
            "--previous-dir",
            pdir.to_str().unwrap(),
            "--previous-sources",
            f.dir.join("prev-build.out").to_str().unwrap(),
            "--hold",
            "p:licence",
        ],
    );
    assert_ok(&res);
    assert_eq!(
        next_manifest(&f).withheld,
        [korin_core::manifest::ListKind::Phishing]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Plan 5c Task FP-5c: rule-7 lines never lapse; re-listings are counted, never named in the output
// ---------------------------------------------------------------------------

/// Writes the fixture's `falsos-positivos.txt`: the literal header, then `lines`.
fn rule7_file(f: &BuildFixture, lines: &[&str]) {
    let mut text = FP_FILES[0].2.to_owned();
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    std::fs::write(f.dir.join("falsos-positivos.txt"), text).unwrap();
}

fn retirada_lines(out: &str) -> Vec<&str> {
    lines_with(out, "retirada_")
}

#[test]
fn fp5c_rule7_line_holds_against_a_new_source() {
    let mut f = BuildFixture::new("fp5c-holds");
    f.source("cert", "phishing", "domains", "empresa.test\nestafa.test\n")
        .source(
            "nueva",
            "phishing",
            "domains",
            "empresa.test\nwww.empresa.test\notra-estafa.test\n",
        );
    rule7_file(
        &f,
        &["empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert"],
    );
    assert_ok(&f.run(&[]));
    let set = f.domain_set("phishing");
    assert!(!set.matches("empresa.test"));
    assert!(!set.matches("www.empresa.test"));
    assert!(set.matches("estafa.test") && set.matches("otra-estafa.test"));
}

#[test]
fn fp5c_new_source_listing_a_rule7_name_is_counted_as_relisted() {
    let mut f = BuildFixture::new("fp5c-relisted");
    f.source("cert", "phishing", "domains", "empresa.test\ntienda.test\n")
        .source(
            "nueva",
            "phishing",
            "domains",
            "login.empresa.test\nestafa.test\n",
        );
    rule7_file(
        &f,
        &[
            "empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert",
            "tienda.test\t2026-12-01\tretirada:2026-12-01-2\tcert",
            "vieja.test\t2026-11-01\tretirada:2026-11-01-1\tcert",
        ],
    );
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        retirada_lines(&out),
        [
            "retirada_lines 3",
            "retirada_relisted 1",
            &format!("retirada_relisted_since {}", &GEN_AT[..10]),
        ]
    );
}

/// The build's output (printed in the public log, published as `build.out`) carries the
/// totals only; the re-listed names and their sources are only in the local `--fp-report`.
#[test]
fn fp5c_relisted_names_never_in_ci_output() {
    let mut f = BuildFixture::new("fp5c-no-names");
    f.source("cert", "phishing", "domains", "empresa.test\n")
        .source(
            "nueva",
            "phishing",
            "domains",
            "empresa.test\nestafa.test\n",
        );
    rule7_file(
        &f,
        &["empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert"],
    );
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let res = f.run(&["--fp-report", report.to_str().unwrap()]);
    let out = assert_ok(&res);
    assert!(
        retirada_lines(&out).contains(&"retirada_relisted 1"),
        "{out}"
    );
    for public in [out.as_str(), &stderr_of(&res)] {
        assert!(!public.contains("empresa.test"), "{public}");
        assert!(!public.contains("retirada:2026"), "{public}");
    }
    let tsv = std::fs::read_to_string(&report).unwrap();
    assert!(
        tsv.contains("\nname\tretirada_relisted_by\nempresa.test\tnueva\n"),
        "{tsv}"
    );
}

#[test]
fn fp5c_run_summary_counts_rule7_lines() {
    let mut f = BuildFixture::new("fp5c-lines");
    f.source("cert", "phishing", "domains", "estafa.test\n");
    rule7_file(
        &f,
        &[
            "empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert",
            "tienda.test\t2026-12-01\tretirada:2026-12-01-2\tcert",
        ],
    );
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        retirada_lines(&out),
        [
            "retirada_lines 2",
            "retirada_relisted 0",
            "retirada_relisted_since none"
        ]
    );
    // Before `publishable`, the last line.
    assert!(
        out.ends_with("publishable false\n")
            && !out.lines().last().unwrap().starts_with("retirada"),
        "{out}"
    );
}

#[test]
fn fp5c_override_on_platform_or_protected_name_is_refused() {
    for name in ["plataforma.test", "protegido.test", "marca-de-prueba.test"] {
        let mut f = BuildFixture::new("fp5c-refused");
        f.source("cert", "phishing", "domains", "estafa.test\n");
        rule7_file(
            &f,
            &[&format!("{name}\t2026-12-01\tretirada:2026-12-01-1\tcert")],
        );
        let res = f.run(&[]);
        assert_eq!(res.status.code(), Some(1), "{name}: {res:?}");
        assert!(stderr_of(&res).contains("--false-positives"), "{res:?}");
        assert!(out_is_empty(&f), "{name}: a refused build writes nothing");
    }
}

#[test]
fn fp5c_relisted_since_is_carried_while_total_is_positive() {
    let mut f = BuildFixture::new("fp5c-since");
    f.source("cert", "phishing", "domains", "empresa.test\n")
        .source(
            "nueva",
            "phishing",
            "domains",
            "empresa.test\nestafa.test\n",
        );
    rule7_file(
        &f,
        &["empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert"],
    );
    let counts = f.dir.join("source-counts.json");
    let write = |relisted: u64, since: serde_json::Value| {
        let doc = serde_json::json!({"version": 1, "sources": {}, "retirada_lines": 1,
            "retirada_relisted": relisted, "retirada_relisted_since": since});
        std::fs::write(&counts, doc.to_string()).unwrap();
    };
    let since = |out: &str| lines_with(out, "retirada_relisted_since ")[0].to_owned();
    let path = counts.to_str().unwrap();
    write(2, "2026-11-20".into());
    let out = assert_ok(&f.run(&["--previous-counts", path]));
    assert_eq!(since(&out), "retirada_relisted_since 2026-11-20");
    // The previous run had ended (total 0): a new run starts on this build's day.
    write(0, serde_json::Value::Null);
    let out = assert_ok(&f.run(&["--previous-counts", path]));
    assert_eq!(
        since(&out),
        format!("retirada_relisted_since {}", &GEN_AT[..10])
    );
    // Total 0 today: none, whatever the previous run.
    rule7_file(
        &f,
        &["empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert,nueva"],
    );
    write(2, "2026-11-20".into());
    let out = assert_ok(&f.run(&["--previous-counts", path]));
    assert_eq!(since(&out), "retirada_relisted_since none");
}

// ---------------------------------------------------------------------------
// Review FP-5c, I-1: a suffix entry that covers a withdrawn name is removed
// under rule 7, from any source, and counted; exact entries on the parent or a sibling stay.
// ---------------------------------------------------------------------------

const WITHDRAWN_LOGIN: &str = "login.empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert";

fn withdrawn_suffix_build(name: &str, sources: &[(&str, &str, &str)]) -> (BuildFixture, String) {
    let mut f = BuildFixture::new(name);
    for (id, format, text) in sources {
        f.source(id, "phishing", format, text);
    }
    rule7_file(&f, &[WITHDRAWN_LOGIN]);
    let out = assert_ok(&f.run(&[]));
    (f, out)
}

fn assert_suffix_above_removed_and_counted(f: &BuildFixture, out: &str) {
    let set = f.domain_set("phishing");
    assert!(!set.matches("login.empresa.test"), "{out}");
    assert!(!set.matches("empresa.test"), "{out}");
    assert!(set.matches("estafa.test"), "{out}");
    assert!(
        retirada_lines(out).contains(&"retirada_relisted 1"),
        "{out}"
    );
}

#[test]
fn fp5c_suffix_above_withdrawn_name_from_fourth_field_source_is_removed_and_counted() {
    let (f, out) = withdrawn_suffix_build(
        "fp5c-116-fourth",
        &[("cert", "adblock", "||empresa.test^\n||estafa.test^\n")],
    );
    assert_suffix_above_removed_and_counted(&f, &out);
}

#[test]
fn fp5c_suffix_above_withdrawn_name_from_new_source_is_removed_and_counted() {
    let (f, out) = withdrawn_suffix_build(
        "fp5c-116-new",
        &[
            ("cert", "domains", "estafa.test\n"),
            ("nueva", "adblock", "||empresa.test^\n"),
        ],
    );
    assert_suffix_above_removed_and_counted(&f, &out);
}

#[test]
fn fp5c_exact_parent_and_sibling_of_withdrawn_name_stay() {
    let (f, out) = withdrawn_suffix_build(
        "fp5c-116-exact",
        &[(
            "cert",
            "domains",
            "empresa.test\notra.empresa.test\nestafa.test\n",
        )],
    );
    let set = f.domain_set("phishing");
    assert!(
        set.matches("empresa.test") && set.matches("otra.empresa.test"),
        "{out}"
    );
    assert!(
        retirada_lines(&out).contains(&"retirada_relisted 0"),
        "{out}"
    );
}

#[test]
fn fp5c_suffix_above_withdrawn_name_is_in_the_report_under_rule7() {
    let mut f = BuildFixture::new("fp5c-116-report");
    f.source(
        "cert",
        "phishing",
        "adblock",
        "||empresa.test^\n||estafa.test^\n",
    );
    rule7_file(&f, &[WITHDRAWN_LOGIN]);
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let res = f.run(&["--fp-report", report.to_str().unwrap()]);
    let out = assert_ok(&res);
    let tsv = std::fs::read_to_string(&report).unwrap();
    assert!(
        tsv.contains("\ncert\tempresa.test\t7\t\tlogin.empresa.test\n"),
        "{tsv}"
    );
    // The withdrawn name stays out of the public output.
    for public in [out.as_str(), &stderr_of(&res)] {
        assert!(!public.contains("empresa.test"), "{public}");
    }
}

/// Review FP-5c, m-1: a held source is not read today, or is not trusted today: it re-lists
/// nothing, so a day held breaks the run of `retirada_relisted_since` (the FP-5d manual says so).
#[test]
fn fp5c_held_source_is_not_counted_and_breaks_the_relisted_run() {
    let mut f = BuildFixture::new("fp5c-held");
    f.source(
        "cert",
        "phishing",
        "domains",
        "estafa.test\nestafa2.test\nestafa3.test\n",
    )
    .source("nueva", "phishing", "domains", "empresa.test\notra.test\n");
    rule7_file(
        &f,
        &["empresa.test\t2026-12-01\tretirada:2026-12-01-1\tcert"],
    );
    let counts = f.dir.join("source-counts.json");
    let doc = serde_json::json!({"version": 1, "sources": {}, "retirada_lines": 1,
        "retirada_relisted": 1, "retirada_relisted_since": "2026-11-20"});
    std::fs::write(&counts, doc.to_string()).unwrap();
    let path = counts.to_str().unwrap();
    // Not held: counted, and the run goes on.
    let out = assert_ok(&f.run(&["--previous-counts", path]));
    assert_eq!(
        lines_with(&out, "retirada_relisted"),
        ["retirada_relisted 1", "retirada_relisted_since 2026-11-20"]
    );
    // Held today, before the control (`--hold`) or by the control's alarm: not counted, the run
    // ends.
    let out = assert_ok(&f.run(&["--previous-counts", path, "--hold", "nueva:licence"]));
    assert_eq!(
        lines_with(&out, "retirada_relisted"),
        ["retirada_relisted 0", "retirada_relisted_since none"]
    );
    std::fs::write(
        f.dir.join("downloads").join("nueva"),
        "a.protegido.test\nb.protegido.test\nempresa.test\n",
    )
    .unwrap();
    f.edit(
        "nueva",
        |s| s["fp_alarm"] = serde_json::json!({"max_removed_top10k": 0, "max_removed_share": 0.5}),
    );
    let out = assert_ok(&f.run(&["--previous-counts", path]));
    assert_eq!(lines_with(&out, "held "), ["held nueva"], "{out}");
    assert_eq!(
        lines_with(&out, "retirada_relisted"),
        ["retirada_relisted 0", "retirada_relisted_since none"]
    );
}

/// Review FP-5c, m-3: a line of rule 7 on the apex of a platform that a foreign `hosting` source
/// lists invalidates the file end to end, as one on a `--tenancy` platform does.
#[test]
fn fp5c_override_on_foreign_hosting_apex_is_refused() {
    let mut f = BuildFixture::new("fp5c-hosting-apex");
    f.source("cert", "phishing", "domains", "estafa.test\n")
        .source("ho", "hosting", "adblock", "||alojamiento.test^\n");
    rule7_file(
        &f,
        &["alojamiento.test\t2026-12-01\tretirada:2026-12-01-1\tcert"],
    );
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(stderr_of(&res).contains("--false-positives"), "{res:?}");
    assert!(
        stderr_of(&res).contains("may not name a platform"),
        "{res:?}"
    );
    assert!(out_is_empty(&f), "a refused build writes nothing");
    // A tenant under it is its own registrable domain: the line is accepted.
    rule7_file(
        &f,
        &["algo.alojamiento.test\t2026-12-01\tretirada:2026-12-01-1\tcert"],
    );
    assert_ok(&f.run(&[]));
}

/// Plan 5c Task FP-4: `--dump-entries <dir>` writes the final entries of each danger kind, of `shorteners` and of
/// `hosting` (and of `ads` and `trackers`) as sorted text (`||name^` for a suffix entry), for the exit gate only; never inside `--out`.
#[test]
fn dump_entries_writes_final_lists_outside_out() {
    let mut f = BuildFixture::new("fp4-dump");
    f.source(
        "p",
        "phishing",
        "adblock",
        "||zeta.test^\n||protegido.test^\n",
    )
    .source(
        "p2",
        "phishing",
        "domains",
        "alfa.test\nlogin.protegido.test\n",
    )
    .source("m", "malware", "domains", "malo.test\n")
    .source("s", "shorteners", "domains", "corto.test\n")
    .source("a", "ads", "domains", "anuncio.test\n");
    let dumps = f.dir.join("fp-dump");
    let out = assert_ok(&f.run(&["--dump-entries", dumps.to_str().unwrap()]));
    assert_eq!(
        std::fs::read_to_string(dumps.join("phishing.txt")).unwrap(),
        "alfa.test\n||zeta.test^\n"
    );
    assert_eq!(
        std::fs::read_to_string(dumps.join("malware.txt")).unwrap(),
        "malo.test\n"
    );
    assert_eq!(
        std::fs::read_to_string(dumps.join("shorteners.txt")).unwrap(),
        "corto.test\n"
    );
    // `ads` and `trackers` too, after never-block, for the gate's cross with the
    // protected names.
    assert_eq!(
        std::fs::read_to_string(dumps.join("ads.txt")).unwrap(),
        "anuncio.test\n"
    );
    // Only those kinds; nothing of it on stdout.
    let mut names: Vec<String> = std::fs::read_dir(&dumps)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["ads.txt", "malware.txt", "phishing.txt", "shorteners.txt"]
    );
    assert!(!out.contains("alfa.test"), "{out}");
    // Inside --out: refused before anything is built.
    let inside = f.out().join("dump");
    let res = f.run(&["--dump-entries", inside.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(stderr_of(&res).contains("--dump-entries"), "{res:?}");
}

/// The compiled danger lists are asked for the shared names of every file of the build. Here the
/// control lets one through (its host is in the own `hosting` file and not in the control's), so
/// only the check of the result can stop it: exit 2, a count, no name and nothing written.
#[test]
fn compiled_danger_list_with_a_platform_publishes_nothing() {
    let mut f = BuildFixture::new("shared-name");
    f.source(
        "m",
        "malware",
        "domains",
        "malo.test\nanfitrion.ejemplo.test\n",
    );
    let exact = f.file("anfitriones.txt", "anfitrion.ejemplo.test\n");
    let exact = format!("hosting={exact}");
    let dumps = f.dir.join("fp-dump");
    let dump = ["--dump-entries", dumps.to_str().unwrap()];
    let res = f.run(&["--own-exact", &exact, dump[0], dump[1]]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    let err = stderr_of(&res);
    assert!(err.contains("danger_list_shared_name:"), "{err}");
    assert!(err.contains("malware 1;"), "{err}");
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(!err.contains("anfitrion.") && !out.contains("anfitrion."));
    assert!(out_is_empty(&f), "a failed build writes nothing");
    assert!(!dumps.exists(), "nor the dump of its entries");
    // Without that own file the same source builds.
    assert_ok(&f.run(&dump));
}

/// Plan 5c Task 12: the new source formats reach the build through the one choice by `format`;
/// `suricata-et` judges a rule's age against `--generated-at` (2026-12-04 here), not the clock.
#[test]
fn build_reads_the_new_source_formats() {
    let et_rule = |sid: u32, name: &str, updated: &str| {
        format!(
            "alert dns $HOME_NET any -> any any (msg:\"ET PHISHING DNS Query to Domain\"; dns.query; \
             content:\"{name}\"; nocase; bsize:{}; classtype:social-engineering; sid:{sid}; rev:1; \
             metadata:created_at 2024_01_02, updated_at {updated};)\n",
            name.len()
        )
    };
    let et = [
        et_rule(2_050_001, "uno.et.example", "2026_12_04"),
        et_rule(2_050_002, "dos.et.example", "2025_06_04"),
        // 18 months and a day before the build date.
        et_rule(2_050_003, "viejo.et.example", "2025_06_03"),
    ]
    .concat();
    let (a, b) = ("a1".repeat(32), "b2".repeat(32));
    let mut f = BuildFixture::new("new-formats");
    f.source(
        "echap",
        "trackers",
        "echap-websites",
        "- name: Ejemplo\n  packages:\n  - com.ejemplo.app\n  websites:\n  - spy.ejemplo.example\n  - otro.ejemplo.example\n",
    )
    .source("et", "ads", "suricata-et", &et)
    .source(
        "zs",
        "hashes",
        "hashes-text",
        &format!("# iocs\n- {a},\n* {b}\n{a} legit installer\n"),
    );
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        BuildFixture::source_lines(&out)[..3],
        [
            "source echap entries=2 skipped=0",
            "source et entries=2 skipped=0 filtered=1",
            "source zs entries=2 skipped=1",
        ]
    );
    let trackers = f.domain_set("trackers");
    assert!(trackers.matches("spy.ejemplo.example"));
    assert!(!trackers.matches("com.ejemplo.app"));
    let ads = f.domain_set("ads");
    assert!(ads.matches("uno.et.example") && ads.matches("dos.et.example"));
    assert!(!ads.matches("viejo.et.example"));
}

/// A `suricata-et` source's `max_entry_age_days` shortens its
/// window in the build (here 30 days before 2026-12-04); the rules it leaves out are `filtered`.
#[test]
fn build_suricata_et_max_entry_age_shortens_the_window() {
    let rule = |sid: u32, name: &str, updated: &str| {
        format!(
            "alert dns any any -> any any (msg:\"ET PHISHING\"; dns.query; content:\"{name}\"; \
             bsize:{}; sid:{sid}; rev:1; metadata:updated_at {updated};)\n",
            name.len()
        )
    };
    let text = [
        rule(2_050_001, "nuevo.et.example", "2026_11_04"),
        rule(2_050_002, "otro.et.example", "2026_12_01"),
        rule(2_050_003, "mes.et.example", "2026_11_03"),
    ]
    .concat();
    let mut f = BuildFixture::new("et-max-age");
    f.source("et", "ads", "suricata-et", &text);
    f.sources[0]["max_entry_age_days"] = 30.into();
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        BuildFixture::source_lines(&out)[..1],
        ["source et entries=2 skipped=0 filtered=1"]
    );
    let ads = f.domain_set("ads");
    assert!(ads.matches("nuevo.et.example") && !ads.matches("mes.et.example"));
}

/// An `adblock` source counts its well-formed rules the policy leaves
/// out (`$`, a path, a regex, `@@`, a wildcard, a cosmetic rule) in ` filtered=<k>`, outside the
/// skipped ratio; only a malformed line is skipped, and enough of them still fail the build.
#[test]
fn build_adblock_filtered_rules_stay_out_of_the_skipped_ratio() {
    let mut text = String::from("! AdGuard section\n||uno.ab.example^\n||dos.ab.example^\n");
    for i in 0..20 {
        text.push_str(&format!("||t{i}.ab.example^$third-party\n"));
    }
    text.push_str(
        "@@||ok.ab.example^\n||ab.example/ads^\n/banner[0-9]+/\n##.ad\n||*.ab.example^\n",
    );
    text.push_str("not a rule\n");
    let mut f = BuildFixture::new("adblock-filtered");
    f.source("ab", "ads", "adblock", &text);
    let out = assert_ok(&f.run(&[]));
    assert_eq!(
        BuildFixture::source_lines(&out)[..1],
        ["source ab entries=2 skipped=1 filtered=25"]
    );
    let ads = f.domain_set("ads");
    assert!(ads.matches("uno.ab.example") && ads.matches("x.dos.ab.example"));
    assert!(!ads.matches("t0.ab.example") && !ads.matches("ok.ab.example"));
    // Malformed lines over the ratio still fail the build.
    let mut f = BuildFixture::new("adblock-malformed");
    f.source(
        "ab",
        "ads",
        "adblock",
        "||uno.ab.example^\n<html>\n<body>\n",
    );
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    assert!(
        stderr_of(&res).contains("source ab: 2 of 3 lines skipped"),
        "{res:?}"
    );
}

/// The next day's build of a published one, whose `whole` lines are changed for `whole`.
fn build_after(
    f: &BuildFixture,
    manifest: &std::path::Path,
    whole: &str,
    extra: &[&str],
) -> std::process::Output {
    let mut kept: String = std::fs::read_to_string(f.dir.join("prev-build.out"))
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("whole "))
        .flat_map(|l| [l, "\n"])
        .collect();
    kept.push_str(whole);
    let sources = f.dir.join("sources.txt");
    std::fs::write(&sources, kept).unwrap();
    let out2 = f.dir.join("out2");
    let _ = std::fs::remove_dir_all(&out2);
    let mut args = vec![
        "--generated-at",
        GEN_AT_NEXT,
        "--previous",
        manifest.to_str().unwrap(),
        "--previous-sources",
        sources.to_str().unwrap(),
    ];
    args.extend(extra);
    f.run_into(&out2, &args)
}

/// Two `hashes` sources with nothing in common: `grande` with `big` made-up hashes and `chica` with `small`.
fn two_hash_sources(name: &str, big: usize, small: usize) -> BuildFixture {
    let span = |a: usize, b: usize| (a..b).map(|i| format!("{i:064x}\n")).collect::<String>();
    let mut f = BuildFixture::new(name);
    f.source("grande", "hashes", "hashes", &span(1, big + 1))
        .source("chica", "hashes", "hashes", &span(big + 1, big + small + 1));
    f
}

#[test]
fn the_last_whole_day_is_read_from_the_previous_build() {
    let f = two_hash_sources("whole-previous", 8, 2);
    let (prev, _) = publish_first(&f, &assert_ok(&f.run(&[])));
    let day = |whole: &str| {
        let args = ["--hold", "grande:exclude_unreadable", "--min-ratio", "0.1"];
        let r = build_after(&f, &prev, whole, &args);
        let out = String::from_utf8(r.stdout).unwrap();
        (r.status.code(), out.contains("whole hashes "))
    };
    // The 2 left are under a tenth of 21, over a tenth of 20: the last whole day is what counts.
    assert_eq!(day("whole hashes entries=21\n"), (Some(2), false));
    assert_eq!(day("whole hashes entries=20\n"), (Some(0), true));
    // Without it, or for a kind of another version, only its own floor is left and no whole day is made up.
    for none in ["", "whole otro entries=21\n"] {
        assert_eq!(day(none), (Some(0), false), "{none}");
    }
    // A malformed one is never taken for none.
    assert_eq!(day("whole hashes entries=0\n").0, Some(1));
}

/// `lists build` writes only names it knows: one this version would drop is not signed.
#[test]
fn manifest_check_takes_incomplete_kinds_it_knows_only() {
    let lists = list_json("hashes", "hashes", "hashes-275a021bbfb6489e.khs");
    let check = |incomplete: &str| {
        let json = format!(
            r#"{{"format":1,"generated_at":"{}","lists":[{lists}],"incomplete":{incomplete}}}"#,
            timestamp(now_unix())
        );
        let res = check_manifest("incomplete", &json, &["--max-future-hours", "48"]);
        let said = [res.stdout, res.stderr].concat();
        (
            res.status.code(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    assert_eq!(check(r#"["hashes"]"#).0, Some(0));
    for (bad, want) in [
        (
            r#"["hashes","futuro"]"#,
            "1 incomplete kind(s) of an unknown name",
        ),
        (r#"["ads"]"#, "an incomplete kind that is not listed"),
        (r#"["hashes","hashes"]"#, "duplicate incomplete kind"),
    ] {
        let (code, said) = check(bad);
        assert_eq!(code, Some(2), "{bad}: {said}");
        assert!(said.contains(want), "{bad}: {said}");
    }
}

/// The same for a list published again with its date: a name this version would drop is not signed,
/// nor one with a date that is not true of it.
#[test]
fn manifest_check_takes_carried_kinds_it_knows_only() {
    let lists = list_json("hashes", "hashes", "hashes-275a021bbfb6489e.khs");
    let now = now_unix();
    let check = |kind: &str, at: i64| {
        let json = format!(
            r#"{{"format":1,"generated_at":"{}","lists":[{lists}],"carried":[{{"kind":"{kind}","generated_at":"{}"}}]}}"#,
            timestamp(now),
            timestamp(at)
        );
        let res = check_manifest("carried", &json, &["--max-future-hours", "48"]);
        let said = [res.stdout, res.stderr].concat();
        (
            res.status.code(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    let day = 24 * 3600;
    assert_eq!(check("hashes", now - day).0, Some(0));
    for (kind, at, want) in [
        ("futuro", now - day, "1 carried kind(s) of an unknown name"),
        ("ads", now - day, "a carried kind that is not listed"),
        ("hashes", now - 8 * day, "a carried kind over 7 days old"),
    ] {
        let (code, said) = check(kind, at);
        assert_eq!(code, Some(2), "{kind}: {said}");
        assert!(said.contains(want), "{kind}: {said}");
    }
}

// ---------------------------------------------------------------------------
// Kind `stalkerware`
// ---------------------------------------------------------------------------

const CERT: &str = "9ba9a0d0cbbc7be91ad484176ed38f58d8a339e0";
const OTHER_CERT: &str = "90097a76c62a20394a45646b996233d16e79e295";
/// A made-up certificate that the fixture's file of public test ones has.
const TEST_CERT: &str = "0123456789abcdef0123456789abcdef01234567";

/// The made-up names that the fixture's `spy` source may use, apart from [`NEW_NAME`].
const SPY_NAMES: [&str; 12] = [
    "One", "Two", "Three", "Four", "Other", "Shared", "Five", "Six", "Seven", "Eight", "Fifth", "X",
];
/// One that nobody has looked at.
const NEW_NAME: &str = "Brand New";

/// The SHA-256 text of the made-up file number `n`.
fn file(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

fn stalkerware_row(n: u8, package: &str, cert: &str, app: &str) -> String {
    format!("{},{package},{},1,{app}\n", file(n), cert.to_uppercase())
}

/// A `stalkerware` source `spy` of those rows, with the apps and packages that are taken out and
/// the project's file of public test certificates.
fn stalkerware_source(f: &mut BuildFixture, rows: &str) {
    let csv = format!("SHA256,Package Name,Certificate,Version,App\n{rows}");
    f.source("spy", "stalkerware", "hashes-csv", &csv)
        .edit("spy", |s| {
            s["column"] = "SHA256".into();
            s["pair_columns"] =
                serde_json::json!({"package": "Package Name", "certificate": "Certificate"});
            s["reviewed_names"] = name_hashes(&SPY_NAMES);
            s["exclude_apps"] = serde_json::json!({
                "column": "App",
                "names_from": "https://lists.example/watchware.yaml",
                "names_also": name_hashes(&["Family Locator"]),
                "min_names": 2,
                "min_packages": 1
            });
        });
    let downloads = f.dir.join("downloads");
    std::fs::write(downloads.join("spy.apps"), "Watch\nWatch Alias\n").unwrap();
    std::fs::write(downloads.join("spy.packages"), "com.example.watch\n").unwrap();
    std::fs::write(
        f.dir.join("test-certificates.txt"),
        format!("# made up\n{TEST_CERT}  # test key\n"),
    )
    .unwrap();
}

/// Runs a build with the fixture's file of public test certificates.
fn run_stalkerware(f: &BuildFixture, extra: &[&str]) -> std::process::Output {
    let certificates = f.dir.join("test-certificates.txt");
    let mut args = vec!["--public-test-certificates", certificates.to_str().unwrap()];
    args.extend_from_slice(extra);
    f.run(&args)
}

/// Two apps with their pairs, one with a public test certificate and one without any.
fn spy_rows() -> String {
    [
        stalkerware_row(1, "com.example.one", CERT, "One"),
        stalkerware_row(2, "com.example.two", OTHER_CERT, "Two"),
        stalkerware_row(3, "com.example.test", TEST_CERT, "Three"),
        stalkerware_row(4, "com.example.four", "", "Four"),
    ]
    .concat()
}

fn khs_hashes(bytes: &[u8]) -> Vec<String> {
    let (header, body) = bytes.split_at(12);
    assert_eq!(&header[..4], b"KHS1");
    body.chunks(32).map(hex::encode).collect()
}

fn pair_hex(package: &str, cert: &str) -> String {
    hex::encode(korin_core::hashset::package_certificate_value(package, cert).unwrap())
}

#[test]
fn stalkerware_list_holds_files_and_pairs() {
    let mut f = BuildFixture::new("spy-list");
    let watchware = [
        stalkerware_row(0x11, "com.example.w1", CERT, "WATCH"),
        stalkerware_row(0x12, "com.example.w2", CERT, "watch alias"),
        stalkerware_row(0x13, "com.example.watch", OTHER_CERT, "Someone"),
        stalkerware_row(0x14, "com.example.w4", CERT, "Family Locator"),
        // The same file and the same pair as one of the above, under other names.
        stalkerware_row(0x11, "com.example.w5", CERT, "Fifth"),
        stalkerware_row(0x16, "com.example.w4", CERT, "Sixth"),
    ];
    // Two that nobody has looked at: a new app, and one with the package of a reviewed one.
    let new = [
        stalkerware_row(0x17, "com.example.new", CERT, NEW_NAME),
        stalkerware_row(0x18, "com.example.one", OTHER_CERT, NEW_NAME),
    ];
    let rows = [watchware.concat(), new.concat(), spy_rows()];
    stalkerware_source(&mut f, &rows.concat());
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let out = assert_ok(&run_stalkerware(
        &f,
        &["--fp-report", report.to_str().unwrap()],
    ));
    let mut want = vec![
        file(1),
        file(2),
        file(3),
        file(4),
        pair_hex("com.example.one", CERT),
        pair_hex("com.example.two", OTHER_CERT),
    ];
    want.sort();
    assert_eq!(khs_hashes(&f.list_bytes("stalkerware")), want);
    let m = f.manifest();
    let [entry] = &m.lists[..] else {
        panic!("{m:?}");
    };
    assert_eq!(
        entry.file,
        format!("stalkerware-{}.khs", &entry.sha256[..16])
    );
    assert_eq!(entry.sources.len(), 1);
    assert!(
        out.contains(
            "\nstalkerware files=4 pairs=2 excluded_certificates=1\nstalkerware_in_hashes 0\n"
        ),
        "{out}"
    );
    let line = "\nsource spy entries=6 skipped=0 not_reviewed=2\n";
    assert!(out.contains(line), "{out}");
    assert!(
        out.contains("\nwhole stalkerware entries=6 from=spy\n"),
        "{out}"
    );
    // Which apps were taken out is only in the local report.
    for name in ["WATCH", "Fifth", "com.example", NEW_NAME] {
        assert!(!out.contains(name), "{out}");
    }
    let tsv = std::fs::read_to_string(&report).unwrap();
    assert!(
        tsv.contains("\nspy\tFamily Locator\t1\nspy\tFifth\t1\n"),
        "{tsv}"
    );
    let names = "\nsource\tnames_not_reviewed\nspy\t1\n";
    assert!(tsv.contains(names) && !tsv.contains(NEW_NAME), "{tsv}");
    // What the build writes, the check before signing takes.
    let check = korin()
        .args(["manifest", "check"])
        .arg(f.out().join("manifest.json"))
        .args(["--max-future-hours", "999999"])
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");
}

/// The app and the package that one source takes out are not brought back by another one, whose own
/// names do not have them.
#[test]
fn what_one_stalkerware_source_takes_out_no_other_brings_back() {
    let mut f = BuildFixture::new("spy-two");
    let shared = |app| stalkerware_row(0x21, "com.example.shared", CERT, app);
    stalkerware_source(&mut f, &format!("{}{}", spy_rows(), shared("Watch")));
    let mut second = f.sources.iter().find(|s| s["id"] == "spy").unwrap().clone();
    second["id"] = "spy2".into();
    second["url"] = "https://lists.example/spy2".into();
    f.sources.push(second);
    let downloads = f.dir.join("downloads");
    let csv = format!(
        "SHA256,Package Name,Certificate,Version,App\n{}{}",
        shared("Shared"),
        stalkerware_row(0x22, "com.example.other", CERT, "Other")
    );
    std::fs::write(downloads.join("spy2"), csv).unwrap();
    std::fs::write(downloads.join("spy2.apps"), "Nobody\nNo One\n").unwrap();
    std::fs::write(downloads.join("spy2.packages"), "com.example.nobody\n").unwrap();
    assert_ok(&run_stalkerware(&f, &[]));
    let list = khs_hashes(&f.list_bytes("stalkerware"));
    assert!(list.contains(&file(1)) && list.contains(&file(0x22)));
    assert!(!list.contains(&file(0x21)));
    assert!(!list.contains(&pair_hex("com.example.shared", CERT)));
}

/// Changes the fixture's `spy` source, builds and gives the exit code and stderr.
fn stalkerware_edited(edit: impl FnOnce(&mut serde_json::Value)) -> (Option<i32>, String) {
    let mut f = BuildFixture::new(std::thread::current().name().unwrap());
    stalkerware_source(&mut f, &spy_rows());
    f.edit("spy", edit);
    let res = run_stalkerware(&f, &[]);
    (res.status.code(), stderr_of(&res))
}

fn remove(key: &'static str) -> impl FnOnce(&mut serde_json::Value) {
    move |s| {
        s.as_object_mut().unwrap().remove(key).unwrap();
    }
}

#[test]
fn stalkerware_pair_columns_are_required_and_only_there() {
    let (code, err) = stalkerware_edited(remove("pair_columns"));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("needs pair_columns"), "{err}");
    for other in ["hashes", "ads"] {
        let (code, err) = stalkerware_edited(|s| s["kind"] = other.into());
        assert_eq!(code, Some(1), "{other}: {err}");
    }
    let (_, err) = stalkerware_edited(|s| s["kind"] = "hashes".into());
    assert!(err.contains("is for kind \"stalkerware\" only"), "{err}");
    for bad in [
        serde_json::json!(null),
        serde_json::json!({"package": "P"}),
        serde_json::json!({"package": "P", "certificate": "C", "app": "A"}),
        serde_json::json!({"package": "", "certificate": "C"}),
        serde_json::json!({"package": "P", "certificate": 1}),
        // Four different columns.
        serde_json::json!({"package": "P", "certificate": "P"}),
        serde_json::json!({"package": "SHA256", "certificate": "C"}),
        serde_json::json!({"package": "P", "certificate": "App"}),
    ] {
        let (code, err) = stalkerware_edited(|s| s["pair_columns"] = bad.clone());
        assert_eq!(code, Some(1), "{bad}: {err}");
        assert!(err.contains("pair_columns"), "{bad}: {err}");
    }
    // Only the CSV format has columns.
    for format in ["hashes", "hashes-text", "domains"] {
        let (code, err) = stalkerware_edited(|s| s["format"] = format.into());
        assert_eq!(code, Some(1), "{format}: {err}");
        assert!(err.contains("requires format \"hashes-csv\""), "{err}");
    }
}

#[test]
fn stalkerware_needs_exclude_apps() {
    let (code, err) = stalkerware_edited(remove("exclude_apps"));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("needs exclude_apps"), "{err}");
    let (code, err) = stalkerware_edited(|s| {
        s.as_object_mut().unwrap().remove("reviewed_names");
    });
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("needs reviewed_names"), "{err}");
    let (code, err) = stalkerware_edited(|s| {
        s["exclude_apps"]["names_also"] = name_hashes(&["Nobody", "One"]);
    });
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("in names_also too"), "{err}");
    for key in ["min_names", "min_packages"] {
        for bad in [
            serde_json::json!(0),
            serde_json::json!(1.5),
            serde_json::json!(null),
        ] {
            let (code, err) = stalkerware_edited(|s| s["exclude_apps"][key] = bad.clone());
            assert_eq!(code, Some(1), "{key} {bad}: {err}");
            assert!(err.contains(key), "{key} {bad}: {err}");
        }
    }
}

/// The file of public test certificates is the project's own, not a download.
#[test]
fn stalkerware_without_test_certificates_file_is_an_error() {
    let mut f = BuildFixture::new("spy-certificates");
    stalkerware_source(&mut f, &spy_rows());
    let res = f.run(&[]);
    assert_eq!(res.status.code(), Some(1), "{res:?}");
    assert!(
        stderr_of(&res).contains("needs --public-test-certificates"),
        "{res:?}"
    );
    let path = f.dir.join("test-certificates.txt");
    for bad in ["", "# only a comment\n", "61ED\n", &CERT.to_uppercase()] {
        std::fs::write(&path, bad).unwrap();
        let res = run_stalkerware(&f, &[]);
        assert_eq!(res.status.code(), Some(1), "{bad:?}: {res:?}");
        assert!(out_is_empty(&f), "{bad:?}");
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(run_stalkerware(&f, &[]).status.code(), Some(1));
}

#[test]
fn stalkerware_never_enters_hashes_nor_a_filter_kind() {
    let mut f = stable_fixture("spy-apart");
    f.source("p", "phishing", "domains", "estafa.test\n");
    let (m, dir) = publish_first(&f, &assert_ok(&f.run(&[])));
    let before = f.manifest();
    stalkerware_source(&mut f, &spy_rows());
    let certificates = f.dir.join("test-certificates.txt");
    let out2 = f.dir.join("out2");
    let res = f.run_into(
        &out2,
        &[
            "--generated-at",
            GEN_AT_NEXT,
            "--previous",
            m.to_str().unwrap(),
            "--previous-dir",
            dir.to_str().unwrap(),
            "--previous-sources",
            f.dir.join("prev-build.out").to_str().unwrap(),
            "--public-test-certificates",
            certificates.to_str().unwrap(),
        ],
    );
    assert_ok(&res);
    let after = next_manifest(&f);
    assert_eq!(after.lists.len(), before.lists.len() + 1);
    for l in &before.lists {
        assert_eq!(list_file(&after, &l.id), list_file(&before, &l.id));
    }
}

#[test]
fn stalkerware_counts_what_is_also_in_hashes() {
    let mut f = BuildFixture::new("spy-both");
    stalkerware_source(&mut f, &spy_rows());
    f.source(
        "h",
        "hashes",
        "hashes",
        &format!("{}\n{}\n", file(1), file(0x77)),
    );
    let out = assert_ok(&run_stalkerware(&f, &[]));
    assert!(out.contains("\nstalkerware_in_hashes 1\n"), "{out}");
    assert!(khs_hashes(&f.list_bytes("stalkerware")).contains(&file(1)));
    assert!(khs_hashes(&f.list_bytes("hashes")).contains(&file(1)));
}

#[test]
fn hashes_allow_applies_to_stalkerware_files() {
    let mut f = BuildFixture::new("spy-allow");
    stalkerware_source(&mut f, &spy_rows());
    let allow = f.dir.join("allow.txt");
    std::fs::write(&allow, format!("{}\n", file(1))).unwrap();
    let out = assert_ok(&run_stalkerware(
        &f,
        &["--hashes-allow", allow.to_str().unwrap()],
    ));
    assert!(!khs_hashes(&f.list_bytes("stalkerware")).contains(&file(1)));
    assert!(
        out.contains("\nstalkerware files=3 pairs=2 excluded_certificates=1\n"),
        "{out}"
    );
    assert!(stdout_line(&out, "stalkerware").contains(" removed_allowed=1 "));
}

#[test]
fn build_without_the_source_has_no_entry_of_the_kind() {
    let f = stable_fixture("spy-none");
    let out = assert_ok(&f.run(&[]));
    assert!(!out.contains("stalkerware"), "{out}");
    let json = std::fs::read_to_string(f.out().join("manifest.json")).unwrap();
    assert!(!json.contains("stalkerware"), "{json}");
}

/// A certificate that makes no pair is counted with what the source had wrong.
#[test]
fn stalkerware_certificates_that_make_no_pair_are_counted() {
    let mut f = BuildFixture::new("spy-bad-pair");
    let bad = stalkerware_row(5, "one-word", CERT, "Five");
    stalkerware_source(&mut f, &format!("{}{bad}", spy_rows()));
    let out = assert_ok(&run_stalkerware(&f, &[]));
    let line = "\nsource spy entries=7 skipped=1 not_reviewed=0\n";
    assert!(out.contains(line), "{out}");
}

/// Rows of names that nobody has looked at are no fault of the source, and its counts are of what
/// enters.
#[test]
fn what_nobody_has_reviewed_counts_for_nothing() {
    let new: String = (0x40..0x60)
        .map(|n| stalkerware_row(n, &format!("com.example.n{n}"), CERT, NEW_NAME))
        .collect();
    // As many that cannot be read as are used, but few of all.
    let bad = "zz,,,1,X\n".repeat(5);
    let growth =
        |max: u64| serde_json::json!({"group": "spy", "max_entries": max, "max_growth": 9});
    let build = |max: u64, floor: u64| {
        let mut f = BuildFixture::new(&format!("spy-new-{max}-{floor}"));
        f.source("a", "ads", "domains", "anuncio.test\n");
        stalkerware_source(&mut f, &format!("{new}{bad}{}", spy_rows()));
        f.edit("spy", |s| {
            s["growth_alarm"] = growth(max);
            s["min_entries"] = floor.into();
        });
        assert_ok(&run_stalkerware(&f, &[]))
    };
    let out = build(6, 6);
    let line = "\nsource spy entries=6 skipped=5 not_reviewed=32\n";
    assert!(out.contains(line), "{out}");
    for (max, floor) in [(5, 1), (6, 7)] {
        assert!(build(max, floor).contains("\nheld spy\n"), "{max} {floor}");
    }
}

/// A build with lists of other kinds beside the `stalkerware` one.
fn apart_fixture(name: &str) -> BuildFixture {
    let mut f = BuildFixture::new(name);
    f.source("a", "ads", "domains", "anuncio.test\n")
        .source("p", "phishing", "domains", "estafa.test\n")
        .source("h", "hashes", "hashes", &format!("{}\n", file(0x99)));
    stalkerware_source(&mut f, &spy_rows());
    f
}

/// The arguments of a build after the one in `prev`, with the names and bytes of its lists.
fn after_args(f: &BuildFixture) -> Vec<String> {
    let path = |n: &str| f.dir.join(n).to_str().unwrap().to_owned();
    [
        ("--generated-at", GEN_AT_NEXT.to_owned()),
        ("--previous", path("prev/manifest.json")),
        ("--previous-dir", path("prev")),
        ("--previous-sources", path("prev-build.out")),
    ]
    .into_iter()
    .flat_map(|(k, v)| [k.to_owned(), v])
    .collect()
}

/// What the source gives today.
fn spy_download(f: &BuildFixture, rows: &str) {
    let csv = format!("SHA256,Package Name,Certificate,Version,App\n{rows}");
    std::fs::write(on_download(f, "spy"), csv).unwrap();
}

type Edit = fn(&mut BuildFixture);

fn on_download(f: &BuildFixture, name: &str) -> PathBuf {
    f.dir.join("downloads").join(name)
}

/// What a third party gives on a day stops the list of its own kind and no other.
#[test]
fn each_failure_of_a_kind_apart_withholds_only_it() {
    let failures: &[(&str, &[&str], Edit)] = &[
        ("licence", &["--hold", "spy:licence"], |_| {}),
        ("gone", &["--hold", "spy:gone"], |_| {}),
        ("unverified", &["--hold", "spy:unverified"], |_| {}),
        ("stale", &["--hold", "spy:stale"], |_| {}),
        ("stale_unknown", &["--hold", "spy:stale_unknown"], |_| {}),
        (
            "exclude_unreadable",
            &["--hold", "spy:exclude_unreadable"],
            |_| {},
        ),
        ("unreachable", &["--hold", "spy:unreachable"], |f| {
            std::fs::remove_file(on_download(f, "spy")).unwrap();
        }),
        ("no-file", &[], |f| {
            std::fs::remove_file(on_download(f, "spy")).unwrap()
        }),
        ("no-apps", &[], |f| {
            std::fs::remove_file(on_download(f, "spy.apps")).unwrap()
        }),
        ("empty-apps", &[], |f| {
            std::fs::write(on_download(f, "spy.apps"), "\n").unwrap()
        }),
        ("few-apps", &[], |f| {
            std::fs::write(on_download(f, "spy.apps"), "Watch\nWatch\n").unwrap()
        }),
        ("few-packages", &[], |f| {
            f.edit("spy", |s| s["exclude_apps"]["min_packages"] = 2.into());
        }),
        ("rejected-excluded-row", &[], |f| {
            let bad = format!("{},com.example.w,,1,Watch,2\n", file(0x31));
            spy_download(f, &format!("{}{bad}", spy_rows()));
        }),
        ("rejected-excluded-package", &[], |f| {
            let bad = format!("# {},com.example.watch,,1,Other\n", file(0x31));
            spy_download(f, &format!("{}{bad}", spy_rows()));
        }),
        ("nothing-reviewed", &[], |f| {
            f.edit("spy", |s| s["reviewed_names"] = name_hashes(&["Nobody"]));
        }),
        ("bytes-apps", &[], |f| {
            std::fs::write(on_download(f, "spy.apps"), b"\xff\n").unwrap()
        }),
        ("no-packages", &[], |f| {
            std::fs::remove_file(on_download(f, "spy.packages")).unwrap();
        }),
        ("empty-packages", &[], |f| {
            std::fs::write(on_download(f, "spy.packages"), "").unwrap();
        }),
        ("bytes-packages", &[], |f| {
            std::fs::write(on_download(f, "spy.packages"), b"a\xff\n").unwrap();
        }),
        ("column", &[], |f| {
            let text = std::fs::read_to_string(on_download(f, "spy")).unwrap();
            std::fs::write(on_download(f, "spy"), text.replace("Certificate", "Signer")).unwrap();
        }),
        ("bytes", &[], |f| {
            std::fs::write(on_download(f, "spy"), b"SHA256\xff\n").unwrap()
        }),
        ("rejected-rows", &[], |f| {
            let bad = "zz,com.example.x,,1,X\n".repeat(20);
            spy_download(f, &format!("{}{bad}", spy_rows()));
        }),
        ("rejected-certificates", &[], |f| {
            let bad: String = (20..40)
                .map(|n| stalkerware_row(n, "one-word", CERT, "X"))
                .collect();
            spy_download(f, &format!("{}{bad}", spy_rows()));
        }),
        ("shrink", &[], |f| {
            spy_download(f, &stalkerware_row(4, "com.example.four", "", "Four"));
        }),
        ("only-the-empty-file", &[], |f| {
            let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
            spy_download(f, &format!("{empty},,,1,X\n"));
        }),
        ("own-floor", &[], |f| {
            f.edit("spy", |s| s["min_entries"] = 100.into());
        }),
        ("growth", &[], |f| {
            f.edit("spy", |s| {
                s["growth_alarm"] =
                    serde_json::json!({"group": "spy", "max_entries": 5, "max_growth": 0.5});
            });
        }),
        ("all-allowed", &["--hashes-allow", "allow"], |f| {
            let all: String = khs_hashes(&f.list_bytes("stalkerware"))
                .iter()
                .flat_map(|h| [h.as_str(), "\n"])
                .collect();
            std::fs::write(f.dir.join("allow"), all).unwrap();
        }),
        ("most-allowed", &["--hashes-allow", "allow"], |f| {
            let most: String = khs_hashes(&f.list_bytes("stalkerware"))[..4]
                .iter()
                .flat_map(|h| [h.as_str(), "\n"])
                .collect();
            std::fs::write(f.dir.join("allow"), most).unwrap();
        }),
    ];
    let mut wrong = Vec::new();
    // On its first day, and on the day after one it was published on.
    for (name, extra, fail) in failures {
        for first in [false, true] {
            // Only a list that was published before can shrink.
            if first && matches!(*name, "shrink" | "most-allowed") {
                continue;
            }
            let mut f = apart_fixture(&format!("apart-{name}-{first}"));
            let day0 = assert_ok(&run_stalkerware(&f, &[]));
            let before = f.manifest();
            publish_first(&f, &day0);
            if first {
                // The previous publication had no source of the kind.
                let without: String = day0
                    .lines()
                    .filter(|l| !l.contains("spy") && !l.starts_with("stalkerware"))
                    .flat_map(|l| [l, "\n"])
                    .collect();
                let path = f.dir.join("prev/manifest.json");
                let mut m: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                m["lists"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|l| l["id"] != "stalkerware");
                std::fs::write(&path, m.to_string()).unwrap();
                std::fs::write(f.dir.join("prev-build.out"), stamped(&path, &without)).unwrap();
            }
            fail(&mut f);
            let mut args = after_args(&f);
            args.extend(extra.iter().map(|a| match *a {
                "allow" => f.dir.join("allow").to_str().unwrap().to_owned(),
                a => a.to_owned(),
            }));
            args.push("--public-test-certificates".into());
            args.push(f.dir.join("test-certificates.txt").to_str().unwrap().into());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let res = f.run_into(&f.dir.join("out2"), &args);
            if res.status.code() != Some(0) {
                wrong.push(format!("{name} {first}: {}", stderr_of(&res)));
                continue;
            }
            let out = assert_ok(&res);
            let m = next_manifest(&f);
            assert_eq!(
                m.withheld,
                [korin_core::manifest::ListKind::Stalkerware],
                "{name}"
            );
            assert!(m.incomplete.is_empty(), "{name}");
            let dir = f.dir.join("out2");
            for entry in std::fs::read_dir(&dir).unwrap() {
                let file = entry.unwrap().file_name().into_string().unwrap();
                assert!(!file.starts_with("stalkerware"), "{name}: {file}");
            }
            let json = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
            assert!(!json.contains("spy"), "{name}: {json}");
            assert_eq!(m.lists.len(), before.lists.len() - 1, "{name}");
            for l in &m.lists {
                assert_eq!(list_file(&before, &l.id), list_file(&m, &l.id), "{name}");
            }
            assert_eq!(lines_with(&out, "held "), ["held spy"], "{name}");
            assert_eq!(
                lines_with(&out, "kind_withheld "),
                ["kind_withheld stalkerware held=spy entries=0 floor=1"],
                "{name}"
            );
            assert!(lines_with(&out, "stalkerware").is_empty(), "{name}: {out}");
            assert_eq!(
                lines_with(&out, "whole stalkerware "),
                if first {
                    vec![]
                } else {
                    vec!["whole stalkerware entries=6 from=spy"]
                },
                "{name}"
            );
            assert!(no_hold_reason(&out), "{name}: {out}");
            assert!(no_hold_reason(&stderr_of(&res)), "{name}: {res:?}");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The reason of a hold of the build's own is only in the local report.
#[test]
fn a_kind_apart_that_is_unusable_says_why_only_in_the_local_report() {
    let f = apart_fixture("apart-report");
    std::fs::write(on_download(&f, "spy.packages"), "").unwrap();
    let report = f.dir.join("fp-local").join("fp-report.tsv");
    let res = run_stalkerware(&f, &["--fp-report", report.to_str().unwrap()]);
    let out = assert_ok(&res);
    assert!(!out.contains("spy.packages"), "{out}");
    assert!(!stderr_of(&res).contains("spy"), "{res:?}");
    let tsv = std::fs::read_to_string(&report).unwrap();
    assert!(tsv.contains("\nspy\tunusable\n"), "{tsv}");
    assert!(tsv.contains("spy.packages"), "{tsv}");
}

/// The files of this project are no data of the day.
#[test]
fn missing_own_file_stops_everything() {
    for own in ["never-block.txt", "test-certificates.txt"] {
        let f = apart_fixture(&format!("apart-own-{own}"));
        std::fs::remove_file(f.dir.join(own)).unwrap();
        let res = run_stalkerware(&f, &[]);
        assert_eq!(res.status.code(), Some(1), "{own}: {res:?}");
        assert!(out_is_empty(&f), "{own}");
    }
}

/// The same failures in a kind that does not stand apart end as they did.
#[test]
fn other_kinds_keep_their_rules() {
    let failures: [(&str, Edit); 3] = [
        ("file", |f| {
            for id in ["h", "p"] {
                let _ = std::fs::remove_file(on_download(f, id));
            }
        }),
        ("bytes", |f| {
            std::fs::write(on_download(f, "h"), b"\xff\n").unwrap()
        }),
        ("rows", |f| {
            std::fs::write(on_download(f, "p"), "- -\n".repeat(20) + "estafa.test\n").unwrap();
        }),
    ];
    for (name, fail) in failures {
        let mut f = apart_fixture(&format!("apart-others-{name}"));
        let day0 = assert_ok(&run_stalkerware(&f, &[]));
        publish_first(&f, &day0);
        fail(&mut f);
        let mut args = after_args(&f);
        args.push("--public-test-certificates".into());
        args.push(f.dir.join("test-certificates.txt").to_str().unwrap().into());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let res = f.run_into(&f.dir.join("out2"), &args);
        assert!(matches!(res.status.code(), Some(1 | 2)), "{name}: {res:?}");
        assert!(!f.dir.join("out2/manifest.json").exists(), "{name}");
    }
    let f = apart_fixture("apart-others-hold");
    let res = run_stalkerware(&f, &["--hold", "h:exclude_unreadable"]);
    assert_eq!(res.status.code(), Some(2), "{res:?}");
    let out = assert_ok(&run_stalkerware(&f, &["--hold", "h:unreachable"]));
    assert_eq!(
        lines_with(&out, "kind_withheld "),
        ["kind_withheld hashes held=h entries=0 floor=1"]
    );
}

/// A source whose address was one of another kind's list is compared with its own kind only.
#[test]
fn a_source_moved_to_a_kind_apart_is_new_in_it() {
    let mut f = BuildFixture::new("apart-moved");
    f.source("a", "ads", "domains", "anuncio.test\n")
        .source("h", "hashes", "hashes", &format!("{}\n", file(0x99)))
        .source("old", "hashes", "hashes", &format!("{}\n", file(0x98)))
        .edit("old", |s| s["url"] = "https://lists.example/spy".into());
    let day0 = assert_ok(&f.run(&[]));
    publish_first(&f, &day0);
    f.sources.retain(|s| s["id"] != "old");
    stalkerware_source(&mut f, &spy_rows());
    f.edit("spy", |s| s["url"] = "https://lists.example/spy".into());
    let mut args = after_args(&f);
    args.push("--public-test-certificates".into());
    args.push(f.dir.join("test-certificates.txt").to_str().unwrap().into());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = assert_ok(&f.run_into(&f.dir.join("out2"), &args));
    assert!(out.contains("\nstalkerware files=4 pairs=2 "), "{out}");
}
