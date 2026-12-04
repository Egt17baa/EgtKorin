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
        "domains=2 skipped=1"
    );
    let set = DomainSet::from_bytes(&std::fs::read(&out).unwrap()).unwrap();
    assert!(set.matches("ads.a.com"));
    assert!(set.matches("t.b.com"));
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
