// SPDX-License-Identifier: Apache-2.0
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
    let _ = std::fs::remove_dir_all(&dir);
}
