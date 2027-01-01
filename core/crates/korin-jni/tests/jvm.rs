// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Host JVM test of the real exported JNI symbols.
//!
//! Run with `cargo test -p korin-jni --features jvm-test`.
//!
//! How it works:
//! 1. The Java stand-ins in `tests/java` (`KorinNative`, `KorinException`,
//!    `JvmHarness`) are compiled with `javac` into `CARGO_TARGET_TMPDIR`.
//! 2. A JVM is started in-process with the `jni` crate's `invocation`
//!    feature, with that class path and `-Djava.library.path` pointing at the
//!    directory of the host `libkorin_jni.so` cdylib that `cargo build --lib`
//!    reports for this test's profile and features (so it exports
//!    `nativeForcePanic`); see `cdylib_dir`.
//! 3. `KorinNative`'s static initialiser runs `System.loadLibrary("korin_jni")`,
//!    exactly like the app, and the JVM binds the native methods to the
//!    exported `Java_io_github_egt17baa_egtkorin_core_KorinNative_*` symbols.
//! 4. The Rust test calls `JvmHarness`, which calls `KorinNative` and catches
//!    whatever it throws, returning `OK ...`, `KorinException: ...` or
//!    `OTHER <class>: ...`.
//!
//! Without a JDK (no `javac` or no `libjvm`), every test prints an explicit
//! `SKIPPED` message and passes, unless `KORIN_REQUIRE_JVM=1` is set (as in
//! `android.yml`), in which case it fails.
#![cfg(feature = "jvm-test")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use jni::objects::{JByteArray, JIntArray, JObject, JObjectArray, JString, JValue};
use jni::{Env, InitArgsBuilder, JNIVersion, JavaVM, jni_sig, jni_str};
use korin_core::manifest::{generate_keypair, sign_manifest};

#[path = "support/filter.rs"]
mod support;
use support::*;
#[path = "support/apk.rs"]
mod apk;
#[path = "../../korin-core/tests/support/dex.rs"]
mod dex;

const SHA_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn manifest_json() -> Vec<u8> {
    format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[{{"name":"own","url":"https://example.invalid/","license":"Apache-2.0"}}]}}]}}"#
    )
    .into_bytes()
}

fn skip_or_fail(reason: &str) -> Option<JavaVM> {
    if std::env::var_os("KORIN_REQUIRE_JVM").is_some_and(|v| v == "1") {
        panic!("KORIN_REQUIRE_JVM=1 but the JVM test cannot run: {reason}");
    }
    // Written straight to the stderr handle (not `eprintln!`) so libtest's
    // output capture does not hide it; printed once (the JVM is started once).
    let _ = writeln!(std::io::stderr(), "SKIPPED korin-jni JVM tests: {reason}");
    None
}

fn javac() -> PathBuf {
    std::env::var_os("JAVA_HOME")
        .map(|h| Path::new(&h).join("bin").join("javac"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("javac"))
}

/// Cargo profile this test binary was built with, read from its path: the
/// directory above `deps` (layout before Cargo 1.100:
/// `target/<profile>/deps/<test>`) or above `build` (Cargo 1.100:
/// `target/<profile>/build/<package>/<hash>/out/<test>`). `debug` is the
/// `dev` profile's directory.
fn test_profile() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let profile_dir = exe
        .ancestors()
        .skip(1)
        .find(|d| d.file_name().is_some_and(|n| n == "deps" || n == "build"))
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("no Cargo profile directory above {}", exe.display()))?;
    Ok(match profile_dir {
        "debug" => "dev".to_string(),
        other => other.to_string(),
    })
}

/// Directory holding the host `libkorin_jni.so` built with this test's
/// profile and features. Cargo 1.100 no longer leaves the cdylib next to an
/// integration-test binary, and `cargo test` does not copy it to
/// `target/<profile>`, so ask Cargo itself: `cargo build --lib` (a no-op when
/// fresh, a rebuild when stale) reports the exact file in its
/// `compiler-artifact` message, whatever the build-directory layout.
fn cdylib_dir() -> Result<PathBuf, String> {
    let mut features = Vec::new();
    if cfg!(feature = "jvm-test") {
        features.push("jvm-test");
    }
    if cfg!(feature = "heap-stats") {
        features.push("heap-stats");
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", "--locked", "--lib", "-p", "korin-jni"])
        .args(["--profile", &test_profile()?])
        .args(["--features", &features.join(",")])
        .arg("--message-format=json-render-diagnostics")
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo build of the cdylib failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "korin_jni")
        .filter_map(|m| m["filenames"].as_array().cloned())
        .flatten()
        .filter_map(|f| f.as_str().map(PathBuf::from))
        .find(|f| f.file_name().is_some_and(|n| n == "libkorin_jni.so"))
        .and_then(|f| f.parent().map(Path::to_path_buf))
        .ok_or_else(|| "cargo reported no libkorin_jni.so artifact".to_string())
}

fn start_jvm() -> Option<JavaVM> {
    let lib_dir = match cdylib_dir() {
        Ok(d) => d,
        Err(e) => return skip_or_fail(&e),
    };
    if !lib_dir.join("libkorin_jni.so").exists() {
        return skip_or_fail(&format!("no libkorin_jni.so in {}", lib_dir.display()));
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/java");
    let classes = Path::new(env!("CARGO_TARGET_TMPDIR")).join("korin-jni-jvm-classes");
    let _ = std::fs::remove_dir_all(&classes);
    let pkg = src.join("io/github/egt17baa/egtkorin/core");
    let status = Command::new(javac())
        .arg("-d")
        .arg(&classes)
        .arg(pkg.join("KorinNative.java"))
        .arg(pkg.join("KorinException.java"))
        .arg(pkg.join("JvmHarness.java"))
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => return skip_or_fail(&format!("javac failed: {s}")),
        Err(e) => return skip_or_fail(&format!("javac not runnable: {e}")),
    }
    let args = InitArgsBuilder::new()
        .version(JNIVersion::V1_8)
        .option(format!("-Djava.class.path={}", classes.display()))
        .option(format!("-Djava.library.path={}", lib_dir.display()))
        .option("-Xcheck:jni")
        .build()
        .expect("init args");
    match JavaVM::new(args) {
        Ok(vm) => Some(vm),
        Err(e) => skip_or_fail(&format!("cannot start a JVM (libjvm): {e}")),
    }
}

fn jvm() -> Option<&'static JavaVM> {
    static VM: OnceLock<Option<JavaVM>> = OnceLock::new();
    VM.get_or_init(start_jvm).as_ref()
}

fn to_rust(env: &mut Env<'_>, obj: JObject<'_>) -> jni::errors::Result<String> {
    let s = env.cast_local::<JString>(obj)?;
    s.try_to_string(env)
}

fn harness_version() -> Option<String> {
    let vm = jvm()?;
    Some(
        vm.attach_current_thread(|env| -> jni::errors::Result<String> {
            let r = env.call_static_method(
                jni_str!("io/github/egt17baa/egtkorin/core/JvmHarness"),
                jni_str!("version"),
                jni_sig!("()Ljava/lang/String;"),
                &[],
            )?;
            to_rust(env, r.l()?)
        })
        .expect("call version"),
    )
}

/// Calls `JvmHarness.verifyManifest`; `None` passes a Java `null` (for the array or an element).
fn harness_verify_keys(
    keys: Option<&[Option<&str>]>,
    sig: Option<&[u8]>,
    manifest: Option<&[u8]>,
) -> Option<String> {
    let vm = jvm()?;
    Some(
        vm.attach_current_thread(|env| -> jni::errors::Result<String> {
            let k: JObject = match keys {
                Some(keys) => {
                    let arr = JObjectArray::<JString>::new(env, keys.len(), JString::null())?;
                    for (i, key) in keys.iter().enumerate() {
                        if let Some(key) = key {
                            let js = env.new_string(*key)?;
                            arr.set_element(env, i, &js)?;
                        }
                    }
                    arr.into()
                }
                None => JObject::null(),
            };
            let s: JObject = match sig {
                Some(v) => env.byte_array_from_slice(v)?.into(),
                None => JObject::null(),
            };
            let m: JObject = match manifest {
                Some(v) => env.byte_array_from_slice(v)?.into(),
                None => JObject::null(),
            };
            let r = env.call_static_method(
                jni_str!("io/github/egt17baa/egtkorin/core/JvmHarness"),
                jni_str!("verifyManifest"),
                jni_sig!("([Ljava/lang/String;[B[B)Ljava/lang/String;"),
                &[JValue::Object(&k), JValue::Object(&s), JValue::Object(&m)],
            )?;
            to_rust(env, r.l()?)
        })
        .expect("call verifyManifest"),
    )
}

fn harness_verify_opt(
    public_hex: Option<&str>,
    sig: Option<&[u8]>,
    manifest: Option<&[u8]>,
) -> Option<String> {
    match public_hex {
        Some(k) => harness_verify_keys(Some(&[Some(k)]), sig, manifest),
        None => harness_verify_keys(None, sig, manifest),
    }
}

fn harness_verify(public_hex: &str, sig: &[u8], manifest: &[u8]) -> Option<String> {
    harness_verify_opt(Some(public_hex), Some(sig), Some(manifest))
}

/// An argument of a `JvmHarness` call.
enum Arg<'a> {
    Str(Option<&'a str>),
    Int(i32),
    Long(i64),
    /// A `String[]`; `None` elements are Java `null`.
    Strs(&'a [Option<&'a str>]),
    /// A `byte[][]`.
    Bytes2(&'a [&'a [u8]]),
    /// A `byte[]`; `None` is Java `null`.
    Bytes(Option<&'a [u8]>),
    /// An `int[]`; `None` is Java `null`.
    Ints(Option<&'a [i32]>),
}

/// Calls the static `JvmHarness.<name>` with signature `sig` (returning `String`).
fn harness_call(name: &'static str, sig: &'static str, args: &[Arg<'_>]) -> Option<String> {
    harness_call_kind(name, sig, args).map(|(out, _)| out)
}

/// `JvmHarness.lastKind()` on the attached thread: the kind of the `KorinException` the call
/// just before it threw.
fn last_kind(env: &mut Env<'_>) -> jni::errors::Result<String> {
    let r = env.call_static_method(
        jni_str!("io/github/egt17baa/egtkorin/core/JvmHarness"),
        jni_str!("lastKind"),
        jni_sig!("()Ljava/lang/String;"),
        &[],
    )?;
    to_rust(env, r.l()?)
}

/// [`harness_call`], plus the kind of the `KorinException` it caught (`lastKind`, read on the
/// same attached thread): `none` if nothing was thrown, `-` for another exception.
fn harness_call_kind(
    name: &'static str,
    sig: &'static str,
    args: &[Arg<'_>],
) -> Option<(String, String)> {
    let vm = jvm()?;
    Some(
        vm.attach_current_thread(|env| -> jni::errors::Result<(String, String)> {
            let mut objs: Vec<JObject> = Vec::new();
            for a in args {
                match a {
                    Arg::Str(s) => objs.push(match s {
                        Some(v) => env.new_string(*v)?.into(),
                        None => JObject::null(),
                    }),
                    Arg::Strs(items) => {
                        let arr = JObjectArray::<JString>::new(env, items.len(), JString::null())?;
                        for (i, item) in items.iter().enumerate() {
                            if let Some(item) = item {
                                let js = env.new_string(*item)?;
                                arr.set_element(env, i, &js)?;
                            }
                        }
                        objs.push(arr.into());
                    }
                    Arg::Bytes2(items) => {
                        let arr =
                            JObjectArray::<JByteArray>::new(env, items.len(), JByteArray::null())?;
                        for (i, item) in items.iter().enumerate() {
                            let b = env.byte_array_from_slice(item)?;
                            arr.set_element(env, i, &b)?;
                        }
                        objs.push(arr.into());
                    }
                    Arg::Bytes(b) => objs.push(match b {
                        Some(v) => env.byte_array_from_slice(v)?.into(),
                        None => JObject::null(),
                    }),
                    Arg::Ints(items) => objs.push(match items {
                        Some(v) => {
                            let arr = JIntArray::new(env, v.len())?;
                            arr.set_region(env, 0, v)?;
                            arr.into()
                        }
                        None => JObject::null(),
                    }),
                    Arg::Int(_) | Arg::Long(_) => {}
                }
            }
            let mut objs = objs.iter();
            let values: Vec<JValue> = args
                .iter()
                .map(|a| match a {
                    Arg::Str(_) | Arg::Strs(_) | Arg::Bytes2(_) | Arg::Bytes(_) | Arg::Ints(_) => {
                        JValue::Object(objs.next().expect("object arg"))
                    }
                    Arg::Int(i) => JValue::Int(*i),
                    Arg::Long(l) => JValue::Long(*l),
                })
                .collect();
            let name = jni::strings::JNIString::from(name);
            let sig = jni::signature::RuntimeMethodSignature::from_str(sig)?;
            let r = env.call_static_method(
                jni_str!("io/github/egt17baa/egtkorin/core/JvmHarness"),
                &name,
                jni::signature::MethodSignature::from(&sig),
                &values,
            )?;
            let out = to_rust(env, r.l()?)?;
            Ok((out, last_kind(env)?))
        })
        .expect("call JvmHarness"),
    )
}

/// Calls `JvmHarness.checkListFile`; `None` passes a Java `null`.
fn harness_check_opt(sha_hex: Option<&str>, size: i64, bytes: Option<&[u8]>) -> Option<String> {
    let vm = jvm()?;
    Some(
        vm.attach_current_thread(|env| -> jni::errors::Result<String> {
            let h: JObject = match sha_hex {
                Some(v) => env.new_string(v)?.into(),
                None => JObject::null(),
            };
            let b: JObject = match bytes {
                Some(v) => env.byte_array_from_slice(v)?.into(),
                None => JObject::null(),
            };
            let r = env.call_static_method(
                jni_str!("io/github/egt17baa/egtkorin/core/JvmHarness"),
                jni_str!("checkListFile"),
                jni_sig!("(Ljava/lang/String;J[B)Ljava/lang/String;"),
                &[JValue::Object(&h), JValue::Long(size), JValue::Object(&b)],
            )?;
            to_rust(env, r.l()?)
        })
        .expect("call checkListFile"),
    )
}

fn harness_check(sha_hex: &str, size: i64, bytes: &[u8]) -> Option<String> {
    harness_check_opt(Some(sha_hex), size, Some(bytes))
}

fn harness_force_panic() -> Option<String> {
    harness_call("forcePanic", "()Ljava/lang/String;", &[])
}

#[test]
fn version_over_jni() {
    let Some(out) = harness_version() else { return };
    assert_eq!(out, format!("OK {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn verify_manifest_over_jni_returns_json() {
    let m = manifest_json();
    let (public, seed) = generate_keypair();
    let sig = sign_manifest(&m, &seed).expect("sign");
    let Some(out) = harness_verify(&hex::encode(public), &sig, &m) else {
        return;
    };
    assert_eq!(
        out,
        format!(
            r#"OK {{"generated_at_unix":1796342400,"lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[{{"name":"own","url":"https://example.invalid/","license":"Apache-2.0"}}]}}],"ignored":0,"withheld":[],"incomplete":[],"carried":[]}}"#
        )
    );
}

#[test]
fn tampered_signature_over_jni_throws_korin_exception() {
    let m = manifest_json();
    let (public, seed) = generate_keypair();
    let mut sig = sign_manifest(&m, &seed).expect("sign");
    sig[0] ^= 1;
    let Some(out) = harness_verify(&hex::encode(public), &sig, &m) else {
        return;
    };
    assert_eq!(out, "KorinException: bad signature");
}

#[test]
fn oversize_manifest_over_jni_throws_korin_exception() {
    let m = vec![b' '; 1024 * 1024 + 1];
    let Some(out) = harness_verify(&"00".repeat(32), &[0; 64], &m) else {
        return;
    };
    assert_eq!(out, "KorinException: manifest larger than 1 MiB");
}

#[test]
fn oversize_signature_over_jni_throws() {
    let Some(out) = harness_verify(&"00".repeat(32), &[0; 65], b"{}") else {
        return;
    };
    assert_eq!(out, "KorinException: signature must be 64 bytes");
}

#[test]
fn null_arguments_over_jni_throw_korin_exception() {
    let sig = [0u8; 64];
    let Some(out) = harness_verify_opt(None, Some(&sig), Some(b"{}")) else {
        return;
    };
    assert_eq!(out, "KorinException: null argument: publicKeysHex");
    assert_eq!(
        harness_verify_opt(Some("00"), None, Some(b"{}")).expect("jvm"),
        "KorinException: null argument: sig"
    );
    assert_eq!(
        harness_verify_opt(Some("00"), Some(&sig), None).expect("jvm"),
        "KorinException: null argument: manifest"
    );
    assert_eq!(
        harness_check_opt(None, 3, Some(b"abc")).expect("jvm"),
        "KorinException: null argument: sha256Hex"
    );
    assert_eq!(
        harness_check_opt(Some(SHA_ABC), 3, None).expect("jvm"),
        "KorinException: null argument: bytes"
    );
}

#[test]
fn check_list_file_over_jni() {
    let Some(ok) = harness_check(SHA_ABC, 3, b"abc") else {
        return;
    };
    assert_eq!(ok, "OK");
    assert_eq!(
        harness_check(SHA_ABC, 3, b"abd").expect("jvm"),
        "KorinException: file hash does not match manifest"
    );
    assert_eq!(
        harness_check(SHA_ABC, 4, b"abc").expect("jvm"),
        "KorinException: file size does not match manifest"
    );
    assert_eq!(
        harness_check(SHA_ABC, -1, b"abc").expect("jvm"),
        "KorinException: negative size"
    );
    assert_eq!(
        harness_check(SHA_ABC, i64::MIN, b"abc").expect("jvm"),
        "KorinException: negative size"
    );
    // Over the cap: refused from the size alone, before reading the array.
    assert_eq!(
        harness_check(SHA_ABC, (64 << 20) + 1, b"abc").expect("jvm"),
        "KorinException: list file larger than 64 MiB"
    );
    assert_eq!(
        harness_check(SHA_ABC, i64::MAX, b"abc").expect("jvm"),
        "KorinException: list file larger than 64 MiB"
    );
    // A malformed hash is reported before the size.
    assert_eq!(
        harness_check("ABC", -1, b"abc").expect("jvm"),
        "KorinException: sha256 must be 64 lowercase hex characters"
    );
}

/// A list spanning several 64 KiB chunks is hashed in place from the Java
/// array: chunk boundaries must not drop, repeat or reorder bytes.
#[test]
fn multi_chunk_list_file_over_jni() {
    let bytes: Vec<u8> = (0..200_003u32).map(|i| (i % 251) as u8).collect();
    let sha = hex::encode(korin_core::hashset::sha256_reader(&bytes[..]).expect("hash"));
    let len = i64::try_from(bytes.len()).expect("len");
    let Some(ok) = harness_check(&sha, len, &bytes) else {
        return;
    };
    assert_eq!(ok, "OK");
    let mut tampered = bytes.clone();
    tampered[65_536] ^= 1; // first byte of the second chunk
    assert_eq!(
        harness_check(&sha, len, &tampered).expect("jvm"),
        "KorinException: file hash does not match manifest"
    );
}

#[test]
fn panic_over_jni_becomes_korin_exception() {
    let Some(out) = harness_force_panic() else {
        return;
    };
    assert_eq!(out, "KorinException: internal error (panic in native code)");
}

/// A caught panic is `KorinException` of kind `internal` (spec 5b §6).
#[test]
fn panic_is_internal() {
    let Some((out, kind)) = harness_call_kind("forcePanic", "()Ljava/lang/String;", &[]) else {
        return;
    };
    assert_eq!(out, "KorinException: internal error (panic in native code)");
    assert_eq!(kind, "internal");
}

/// The stand-in maps a code it does not know to `internal`, like the app's `KorinException`.
#[test]
fn unknown_kind_code_is_internal() {
    for (code, kind) in [
        ("io", "io"),
        ("memory", "memory"),
        ("bogus", "internal"),
        ("", "internal"),
    ] {
        let Some((out, _)) = harness_call_kind(
            "kindOfCode",
            "(Ljava/lang/String;)Ljava/lang/String;",
            &[Arg::Str(Some(code))],
        ) else {
            return;
        };
        assert_eq!(out, kind, "{code:?}");
    }
}

/// The native side throws `KorinException(code, message)`: the code of each kind reaches Java,
/// and the message is unchanged. (`memory` cannot be provoked over JNI here: its mapping is the
/// same `ErrorKind::code`, pinned in `tests/api.rs` and `tests/alloc_caps.rs`.)
#[test]
fn korin_exception_carries_kind_over_jni() {
    let dir = TempDir::new("jvm-kinds");
    let missing = dir.0.join("missing.kfl");
    let missing = missing.to_str().expect("utf-8");
    let sig = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    let check = "(Ljava/lang/String;J[B)Ljava/lang/String;";
    let cases: Vec<(&'static str, &'static str, Vec<Arg<'_>>, String, &str)> = vec![
        (
            "validateListFile",
            sig,
            vec![Arg::Str(Some("ads")), Arg::Str(Some(missing))],
            format!("KorinException: cannot read list {missing:?}"),
            "io",
        ),
        (
            "checkListFile",
            check,
            vec![
                Arg::Str(Some(SHA_ABC)),
                Arg::Long(3),
                Arg::Bytes(Some(b"abd")),
            ],
            "KorinException: file hash does not match manifest".into(),
            "content",
        ),
        (
            "checkListFile",
            check,
            vec![
                Arg::Str(Some(SHA_ABC)),
                Arg::Long(i64::MAX),
                Arg::Bytes(Some(b"abc")),
            ],
            "KorinException: list file larger than 64 MiB".into(),
            "limit",
        ),
        (
            "checkListFile",
            check,
            vec![Arg::Str(Some(SHA_ABC)), Arg::Long(3), Arg::Bytes(None)],
            "KorinException: null argument: bytes".into(),
            "argument",
        ),
        (
            "validateListFile",
            sig,
            vec![Arg::Str(Some("porn")), Arg::Str(Some(missing))],
            "KorinException: unknown list kind".into(),
            "argument",
        ),
        (
            "hashAppNonString",
            "(JLjava/lang/String;)Ljava/lang/String;",
            vec![Arg::Long(1), Arg::Str(Some("/a.apk"))],
            "KorinException: wrong element type: paths".into(),
            "argument",
        ),
        (
            "filterStart",
            "(ILjava/lang/String;)Ljava/lang/String;",
            vec![Arg::Int(-1), Arg::Str(Some("{}"))],
            "KorinException: invalid tun fd".into(),
            "argument",
        ),
        (
            "checkListFile",
            check,
            vec![
                Arg::Str(Some(SHA_ABC)),
                Arg::Long(3),
                Arg::Bytes(Some(b"abc")),
            ],
            "OK".into(),
            "none",
        ),
    ];
    for (name, sig, args, expected, kind) in cases {
        let Some((out, got)) = harness_call_kind(name, sig, &args) else {
            return;
        };
        assert!(out.starts_with(&expected), "{name}: {out}");
        assert_eq!(got, kind, "{name}: {out}");
    }
}

fn filter_start(fd: i32, config: &str) -> Option<String> {
    harness_call(
        "filterStart",
        "(ILjava/lang/String;)Ljava/lang/String;",
        &[Arg::Int(fd), Arg::Str(Some(config))],
    )
}

fn filter_status(id: i64) -> String {
    harness_call("filterStatus", "(J)Ljava/lang/String;", &[Arg::Long(id)]).expect("jvm")
}

fn filter_stop(id: i64) -> String {
    harness_call("filterStop", "(J)Ljava/lang/String;", &[Arg::Long(id)]).expect("jvm")
}

fn filter_poll(id: i64, max: i32) -> String {
    harness_call(
        "filterPollEvents",
        "(JI)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Int(max)],
    )
    .expect("jvm")
}

fn filter_update(id: i64, config: Option<&str>) -> String {
    harness_call(
        "filterUpdate",
        "(JLjava/lang/String;)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Str(config)],
    )
    .expect("jvm")
}

fn validate_list(kind: Option<&str>, path: Option<&str>) -> Option<String> {
    harness_call(
        "validateListFile",
        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
        &[Arg::Str(kind), Arg::Str(path)],
    )
}

/// The fd of the tun end of a fresh socketpair, ownership released to the caller (the native
/// side takes it over), plus the peer end.
fn raw_tun() -> (i32, std::os::unix::net::UnixDatagram) {
    use std::os::fd::IntoRawFd;
    let (tun, peer) = tun_pair();
    (tun.into_raw_fd(), peer)
}

#[test]
fn filter_start_on_socketpair_blocks_and_stops() {
    let dir = TempDir::new("jvm-filter");
    let ads = dir.write("ads.kfl", &kfl(&["ads.example.com"]));
    let (fd, peer) = raw_tun();
    let Some(out) = filter_start(fd, &config_json(Some(&ads), &[])) else {
        return;
    };
    let id: i64 = out
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("{out}"))
        .parse()
        .expect("handle");
    assert!(id > 0);
    assert_eq!(filter_status(id), "OK 0");

    peer.send(&query_v4("x.ads.example.com", TYPE_A, 0x1234))
        .expect("send");
    assert_eq!(recv_reply(&peer), (0x1234, 0, [0, 0, 0, 0]));
    let polled = filter_poll(id, 10);
    let json = polled
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("{polled}"));
    let v: serde_json::Value = serde_json::from_str(json).expect("json");
    assert_eq!(v["dropped"], 0);
    assert_eq!(v["events"][0]["domain"], "x.ads.example.com");
    assert_eq!(v["events"][0]["category"], "ads");
    assert_eq!(v["events"][0]["src"], "10.0.0.2:40000");
    assert_eq!(v["events"][0]["dst"], "10.111.222.1:53");

    // Hot reload over JNI, then an update error surfaces as KorinException.
    assert_eq!(filter_update(id, Some(&config_json(Some(&ads), &[]))), "OK");
    assert_eq!(
        filter_update(id, Some("{\"upstream\":[]}"))
            .split(':')
            .next(),
        Some("KorinException")
    );
    assert_eq!(
        filter_update(id, None),
        "KorinException: null argument: configJson"
    );
    assert_eq!(
        filter_poll(id, -5),
        "KorinException: max must not be negative"
    );

    assert_eq!(filter_stop(id), "OK");
    assert_eq!(filter_stop(id), "OK", "stop is idempotent");
    assert_eq!(filter_status(id), "OK 1");
    // The filter closed the tun end when it stopped.
    assert!(peer.send(b"x").is_err());
}

#[test]
fn unknown_handle_over_jni_throws() {
    if jvm().is_none() {
        return;
    }
    for id in [0, -7, i64::MAX] {
        assert_eq!(filter_status(id), "KorinException: unknown filter handle");
        assert_eq!(filter_stop(id), "KorinException: unknown filter handle");
        assert_eq!(filter_poll(id, 1), "KorinException: unknown filter handle");
        assert_eq!(
            filter_update(id, Some(&config_json(None, &[]))),
            "KorinException: unknown filter handle"
        );
    }
}

#[test]
fn filter_start_errors_close_the_fd_once() {
    // Invalid config: KorinException, and the fd is closed by the native side.
    let (fd, peer) = raw_tun();
    let Some(out) = filter_start(fd, "{\"upstream\":[\"192.0.2.53:53\"]}") else {
        return;
    };
    assert!(
        out.starts_with("KorinException: invalid filter config: "),
        "{out}"
    );
    assert!(peer.send(b"x").is_err());

    // configJson over 1 MiB (refused from its length, before it is copied).
    let (fd, peer) = raw_tun();
    let big = " ".repeat(1024 * 1024 + 1);
    assert_eq!(
        filter_start(fd, &big).expect("jvm"),
        "KorinException: configJson larger than 1 MiB"
    );
    assert!(peer.send(b"x").is_err());

    // Null config.
    let (fd, peer) = raw_tun();
    assert_eq!(
        harness_call(
            "filterStart",
            "(ILjava/lang/String;)Ljava/lang/String;",
            &[Arg::Int(fd), Arg::Str(None)],
        )
        .expect("jvm"),
        "KorinException: null argument: configJson"
    );
    assert!(peer.send(b"x").is_err());

    // A negative fd is refused without closing anything.
    assert_eq!(
        filter_start(-1, &config_json(None, &[])).expect("jvm"),
        "KorinException: invalid tun fd"
    );

    // Pass-through: bad upstream closes the fd too; a good one starts and stops.
    let (fd, peer) = raw_tun();
    let out = harness_call(
        "passthroughStart",
        "(ILjava/lang/String;)Ljava/lang/String;",
        &[Arg::Int(fd), Arg::Str(Some("[\"192.0.2.53:5353\"]"))],
    )
    .expect("jvm");
    assert_eq!(
        out,
        "KorinException: invalid filter configuration: upstream port must be 53"
    );
    assert!(peer.send(b"x").is_err());
    let (fd, _peer) = raw_tun();
    let out = harness_call(
        "passthroughStart",
        "(ILjava/lang/String;)Ljava/lang/String;",
        &[Arg::Int(fd), Arg::Str(Some("[\"192.0.2.53:53\"]"))],
    )
    .expect("jvm");
    let id: i64 = out
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("{out}"))
        .parse()
        .expect("id");
    assert_eq!(filter_status(id), "OK 0");
    assert_eq!(
        filter_update(id, Some(&config_json(None, &[]))),
        "KorinException: filter is a pass-through"
    );
    assert_eq!(filter_stop(id), "OK");

    // An oversized upstreamJson is named as such (refused before it is copied).
    let (fd, peer) = raw_tun();
    let big = " ".repeat(1024 * 1024 + 1);
    let out = harness_call(
        "passthroughStart",
        "(ILjava/lang/String;)Ljava/lang/String;",
        &[Arg::Int(fd), Arg::Str(Some(&big))],
    )
    .expect("jvm");
    assert_eq!(out, "KorinException: upstreamJson larger than 1 MiB");
    assert!(peer.send(b"x").is_err());
}

#[test]
fn verify_manifest_over_jni_accepts_any_key_of_the_set() {
    let m = manifest_json();
    let (public, seed) = generate_keypair();
    let sig = sign_manifest(&m, &seed).expect("sign");
    let other = hex::encode(generate_keypair().0);
    let public = hex::encode(public);
    let Some(out) = harness_verify_keys(Some(&[Some(&other), Some(&public)]), Some(&sig), Some(&m))
    else {
        return;
    };
    assert!(out.starts_with("OK {"), "{out}");
    assert_eq!(
        harness_verify_keys(Some(&[Some(&other)]), Some(&sig), Some(&m)).expect("jvm"),
        "KorinException: bad signature"
    );
    assert_eq!(
        harness_verify_keys(Some(&[]), Some(&sig), Some(&m)).expect("jvm"),
        "KorinException: need 1 to 8 public keys"
    );
    let nine = [Some(public.as_str()); 9];
    assert_eq!(
        harness_verify_keys(Some(&nine), Some(&sig), Some(&m)).expect("jvm"),
        "KorinException: need 1 to 8 public keys"
    );
    assert_eq!(
        harness_verify_keys(Some(&[Some(&public), None]), Some(&sig), Some(&m)).expect("jvm"),
        "KorinException: null argument: publicKeysHex"
    );
    assert_eq!(
        harness_verify_keys(Some(&[Some(&public.to_uppercase())]), Some(&sig), Some(&m))
            .expect("jvm"),
        "KorinException: public key must be 64 lowercase hex characters"
    );
    // Documented order: manifest size, then signature length, then the keys.
    let big = vec![b' '; 1024 * 1024 + 1];
    assert_eq!(
        harness_verify_keys(Some(&nine), Some(&sig), Some(&big)).expect("jvm"),
        "KorinException: manifest larger than 1 MiB"
    );
    assert_eq!(
        harness_verify_keys(Some(&nine), Some(&[0u8; 3]), Some(&m)).expect("jvm"),
        "KorinException: signature must be 64 bytes"
    );
    assert_eq!(
        harness_verify_keys(None, Some(&[0u8; 3]), Some(&m)).expect("jvm"),
        "KorinException: signature must be 64 bytes"
    );
    // An over-long key string is refused from its length, before it is copied.
    let long = "a".repeat(100_000);
    assert_eq!(
        harness_verify_keys(Some(&[Some(&long)]), Some(&sig), Some(&m)).expect("jvm"),
        "KorinException: public key must be 64 lowercase hex characters"
    );
    // Multi-byte characters count in MUTF-8 bytes: 22 x 3 bytes > 64.
    let wide = "\u{20ac}".repeat(22);
    assert_eq!(
        harness_verify_keys(Some(&[Some(&wide)]), Some(&sig), Some(&m)).expect("jvm"),
        "KorinException: public key must be 64 lowercase hex characters"
    );
}

#[test]
fn verify_manifest_over_jni_json_error_is_fixed() {
    let m = b"{\"format\":1,\"generated_at\":\"signer text\"".to_vec();
    let (public, seed) = generate_keypair();
    let sig = sign_manifest(&m, &seed).expect("sign");
    let Some(out) = harness_verify(&hex::encode(public), &sig, &m) else {
        return;
    };
    assert_eq!(out, "KorinException: invalid manifest JSON");
}

#[test]
fn validate_list_file_over_jni() {
    let dir = TempDir::new("jvm-validate");
    let good = kfl(&["ads.example.com"]);
    let ok = dir.write("ok.kfl", &good);
    let Some(out) = validate_list(Some("ads"), Some(&ok)) else {
        return;
    };
    assert_eq!(out, "OK");
    let cut = dir.write("cut.kfl", &good[..good.len() - 1]);
    let out = validate_list(Some("ads"), Some(&cut)).expect("jvm");
    assert!(out.starts_with("KorinException: invalid list"), "{out}");
    let hashes = dir.write("ok.khs", &khs(&[b"fabricated"]));
    assert_eq!(
        validate_list(Some("hashes"), Some(&hashes)).expect("jvm"),
        "OK"
    );
    assert_eq!(
        validate_list(Some("porn"), Some(&ok)).expect("jvm"),
        "KorinException: unknown list kind"
    );
    assert_eq!(
        validate_list(None, Some(&ok)).expect("jvm"),
        "KorinException: null argument: kind"
    );
    assert_eq!(
        validate_list(Some("ads"), None).expect("jvm"),
        "KorinException: null argument: path"
    );
}

fn scan_open(trackers: &str, hashes: Option<&str>) -> Option<String> {
    harness_call(
        "scanOpen",
        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
        &[Arg::Str(Some(trackers)), Arg::Str(hashes)],
    )
}

fn hash_app(id: i64, paths: &[Option<&str>], budget_ms: i64) -> String {
    harness_call(
        "hashApp",
        "(J[Ljava/lang/String;J)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Strs(paths), Arg::Long(budget_ms)],
    )
    .expect("jvm")
}

fn analyze_app_fds(id: i64, fds: Option<&[i32]>, budget_ms: i64, dex_budget: i64) -> String {
    harness_call(
        "analyzeAppFds",
        "(J[IJJ)Ljava/lang/String;",
        &[
            Arg::Long(id),
            Arg::Ints(fds),
            Arg::Long(budget_ms),
            Arg::Long(dex_budget),
        ],
    )
    .expect("jvm")
}

fn parse_analysis(reply: Option<&[u8]>, kind: Option<&str>) -> String {
    harness_call(
        "parseAnalysis",
        "([BLjava/lang/String;)Ljava/lang/String;",
        &[Arg::Bytes(reply), Arg::Str(kind)],
    )
    .expect("jvm")
}

fn match_hashes(id: i64, hashes: &[&[u8]]) -> String {
    harness_call(
        "matchHashes",
        "(J[[B)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Bytes2(hashes)],
    )
    .expect("jvm")
}

fn scan_close(id: i64) -> String {
    harness_call("scanClose", "(J)Ljava/lang/String;", &[Arg::Long(id)]).expect("jvm")
}

fn check_list_file_at(sha: Option<&str>, size: i64, path: Option<&str>) -> String {
    harness_call(
        "checkListFileAt",
        "(Ljava/lang/String;JLjava/lang/String;)Ljava/lang/String;",
        &[Arg::Str(sha), Arg::Long(size), Arg::Str(path)],
    )
    .expect("jvm")
}

fn ok_id(out: &str) -> i64 {
    out.strip_prefix("OK ")
        .unwrap_or_else(|| panic!("{out}"))
        .parse()
        .expect("id")
}

#[test]
fn hash_app_over_jni_on_fabricated_apk() {
    let dir = TempDir::new("jvm-scan");
    let apk_bytes = apk::apk_with_dex(&dex::build_dex(&[apk::FAKE_TYPE]));
    let base = dir.write("base.apk", &apk_bytes);
    let sha = korin_core::hashset::sha256_reader(&apk_bytes[..]).expect("hash");
    let hashes = dir.write("h.khs", &khs(&[&apk_bytes]));
    let Some(out) = scan_open(&apk::trackers_json(), Some(&hashes)) else {
        return;
    };
    let id = ok_id(&out);
    assert!(id > 0);

    let out = hash_app(id, &[Some(&base)], 90_000);
    let json = out.strip_prefix("OK ").unwrap_or_else(|| panic!("{out}"));
    assert_eq!(
        json,
        format!(
            r#"{{"hashes":true,"files":[{{"sha256":"{}","size":{},"known":true,"issue":null}}]}}"#,
            hex::encode(sha),
            apk_bytes.len()
        )
    );

    assert_eq!(match_hashes(id, &[&[0u8; 32], &sha]), "OK [false, true]");
    assert_eq!(
        match_hashes(id, &[&[0u8; 31]]),
        "KorinException: hash must be 32 bytes"
    );
    assert_eq!(match_hashes(id, &[]), "OK []");

    // Argument errors.
    assert_eq!(
        hash_app(id, &[], 90_000),
        "KorinException: need 1 to 64 paths"
    );
    let many = vec![Some(base.as_str()); 65];
    assert_eq!(
        hash_app(id, &many, 90_000),
        "KorinException: need 1 to 64 paths"
    );
    assert_eq!(
        hash_app(id, &[Some("base.apk")], 90_000),
        "KorinException: path must be absolute"
    );
    let long = format!("/{}", "a".repeat(5000));
    assert_eq!(
        hash_app(id, &[Some(&long)], 90_000),
        "KorinException: path too long"
    );
    assert_eq!(
        hash_app(id, &[Some(&base), None], 90_000),
        "KorinException: null argument: paths"
    );
    for bad in [0, -1, 600_001] {
        assert_eq!(
            hash_app(id, &[Some(&base)], bad),
            "KorinException: budget out of range"
        );
    }
    assert_eq!(
        hash_app(0, &[Some(&base)], 90_000),
        "KorinException: unknown scan handle"
    );
    assert_eq!(
        harness_call(
            "hashApp",
            "(J[Ljava/lang/String;J)Ljava/lang/String;",
            &[Arg::Long(id), Arg::Str(None), Arg::Long(90_000)],
        )
        .expect("jvm"),
        "KorinException: null argument: paths"
    );

    assert_eq!(scan_close(id), "OK");
    assert_eq!(scan_close(id), "OK", "close is idempotent");
    assert_eq!(
        hash_app(id, &[Some(&base)], 90_000),
        "KorinException: unknown scan handle"
    );
    assert_eq!(scan_close(-3), "KorinException: unknown scan handle");

    // Without a hash list.
    let id = ok_id(&scan_open(&apk::trackers_json(), None).expect("jvm"));
    let out = hash_app(id, &[Some(&base)], 90_000);
    assert!(out.starts_with(r#"OK {"hashes":false,"#), "{out}");
    assert_eq!(
        match_hashes(id, &[&sha]),
        "KorinException: scan has no hash list"
    );
    assert_eq!(scan_close(id), "OK");
    assert_eq!(
        scan_open(&apk::trackers_json().replace("Apache-2.0", "MIT"), None).expect("jvm"),
        r#"KorinException: invalid trackers: unexpected license "MIT""#
    );
    assert_eq!(
        harness_call(
            "scanOpen",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            &[Arg::Str(None), Arg::Str(None)],
        )
        .expect("jvm"),
        "KorinException: null argument: trackersJson"
    );
}

/// `nativeAnalyzeAppFds` duplicates the descriptors it is given and never
/// closes them: after the call (a reply, or an error) the caller's
/// descriptors still read the file from where they were, and the reply
/// validates over JNI too.
#[test]
fn analyze_app_fds_does_not_close_caller_fd() {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    let dir = TempDir::new("jvm-fds");
    let dex_bytes = dex::build_dex(&[apk::FAKE_TYPE]);
    let apk_bytes = apk::apk_with_dex(&dex_bytes);
    let base = dir.write("base.apk", &apk_bytes);
    let Some(out) = scan_open(&apk::trackers_json(), None) else {
        return;
    };
    let id = ok_id(&out);
    let mut file = std::fs::File::open(&base).expect("open");
    file.seek(SeekFrom::Start(5)).expect("seek");
    let fd = file.as_raw_fd();
    let out = analyze_app_fds(id, Some(&[fd, fd]), 90_000, 512 << 20);
    let reply = out.strip_prefix("OK ").unwrap_or_else(|| panic!("{out}"));
    assert_eq!(
        reply,
        format!(
            r#"{{"v":1,"kind":"app","analyzer":6,"trackers":["fake"],"issues":[],"dex_bytes":{}}}"#,
            2 * dex_bytes.len()
        )
    );
    assert_eq!(
        parse_analysis(Some(reply.as_bytes()), Some("app")),
        format!("OK {reply}")
    );
    // Errors after the descriptors were read from Java: nothing is closed either.
    assert_eq!(
        analyze_app_fds(id, Some(&[fd]), 0, 512 << 20),
        "KorinException: budget out of range"
    );
    assert_eq!(
        analyze_app_fds(id, Some(&[fd]), 90_000, -1),
        "KorinException: dex budget out of range"
    );
    assert_eq!(
        analyze_app_fds(id, Some(&[fd, -1]), 90_000, 0),
        "KorinException: invalid fd"
    );
    assert_eq!(
        analyze_app_fds(id, Some(&[]), 90_000, 0),
        "KorinException: need 1 to 64 fds"
    );
    assert_eq!(
        analyze_app_fds(id, Some(&[fd; 65]), 90_000, 0),
        "KorinException: need 1 to 64 fds"
    );
    assert_eq!(
        analyze_app_fds(id, None, 90_000, 0),
        "KorinException: null argument: fds"
    );
    assert_eq!(
        analyze_app_fds(0, Some(&[fd]), 90_000, 0),
        "KorinException: unknown scan handle"
    );
    // Still open, and its offset was neither used nor moved.
    assert_eq!(file.stream_position().expect("position"), 5);
    let mut rest = Vec::new();
    file.read_to_end(&mut rest).expect("still readable");
    assert_eq!(rest, apk_bytes[5..]);
    assert_eq!(scan_close(id), "OK");
}

fn hash_fd(id: i64, fd: i32, budget_ms: i64) -> String {
    harness_call(
        "hashFd",
        "(JIJ)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Int(fd), Arg::Long(budget_ms)],
    )
    .expect("jvm")
}

fn analyze_file_fd(id: i64, fd: i32, budget_ms: i64) -> String {
    harness_call(
        "analyzeFileFd",
        "(JIJ)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Int(fd), Arg::Long(budget_ms)],
    )
    .expect("jvm")
}

/// The calls for a large file, as those for one of up to 256 MiB: the
/// descriptor is borrowed, the cursor is text that goes back as it is, and
/// what the app keeps is what `nativeParsePage` gives.
#[test]
fn a_file_is_read_in_pages_over_jni() {
    use std::io::{Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    let dir = TempDir::new("jvm-pages");
    let bytes = apk::apk_with_dex(&dex::build_dex(&[apk::FAKE_TYPE]));
    let base = dir.write("base.apk", &bytes);
    let Some(out) = scan_open(&apk::trackers_json(), None) else {
        return;
    };
    let id = ok_id(&out);
    let mut file = std::fs::File::open(&base).expect("open");
    file.seek(SeekFrom::Start(9)).expect("seek");
    let fd = file.as_raw_fd();
    let hash_large = |id, fd, budget| {
        let args = [Arg::Long(id), Arg::Int(fd), Arg::Long(budget)];
        harness_call("hashLargeFd", "(JIJ)Ljava/lang/String;", &args).expect("jvm")
    };
    let page = |id, fd, cursor: Option<&str>, page_ms, budget| {
        let args = [
            Arg::Long(id),
            Arg::Int(fd),
            Arg::Str(cursor),
            Arg::Long(page_ms),
            Arg::Long(budget),
        ];
        let sig = "(JILjava/lang/String;JJ)Ljava/lang/String;";
        harness_call("analyzeFilePage", sig, &args).expect("jvm")
    };
    let parse = |reply: Option<&[u8]>, cursor: Option<&str>| {
        let args = [Arg::Bytes(reply), Arg::Str(cursor)];
        let sig = "([BLjava/lang/String;)Ljava/lang/String;";
        harness_call("parsePage", sig, &args).expect("jvm")
    };
    assert_eq!(hash_large(id, fd, 600_000), hash_fd(id, fd, 120_000));
    let (mut cursor, mut entries) = (String::new(), 0);
    loop {
        let out = page(id, fd, Some(&cursor), 1, 900_000);
        let reply = out.strip_prefix("OK ").unwrap_or_else(|| panic!("{out}"));
        assert_eq!(parse(Some(reply.as_bytes()), Some(&cursor)), out);
        let v: serde_json::Value = serde_json::from_str(reply).expect("json");
        assert_eq!((&v["kind"], &v["format"]), (&"page".into(), &"apk".into()));
        // The manifest of this APK is made up: only the first page says so.
        let issues = if cursor.is_empty() {
            r#"["manifest"]"#
        } else {
            "[]"
        };
        assert_eq!(v["issues"].to_string(), issues);
        entries += v["entries"].as_array().expect("entries").len();
        match v["next"].as_str() {
            Some(next) => cursor = next.to_string(),
            None => break,
        }
    }
    assert_eq!(entries, 2);
    let long = "1".repeat(401);
    for (out, want) in [
        (hash_large(id, -1, 1), "invalid fd"),
        (hash_large(id, fd, 600_001), "budget out of range"),
        (page(id, -1, Some(""), 1, 1), "invalid fd"),
        (page(id, fd, None, 1, 1), "null argument: cursor"),
        (page(id, fd, Some(&long), 1, 1), "invalid cursor"),
        (page(id, fd, Some("x"), 1, 1), "invalid cursor"),
        (page(id, fd, Some(""), 0, 1), "budget out of range"),
        (page(id, fd, Some(""), 1, 900_001), "budget out of range"),
        (page(0, fd, Some(""), 1, 1), "unknown scan handle"),
        (parse(None, Some("")), "null argument: reply"),
        (parse(Some(b"{}"), None), "null argument: cursor"),
        (parse(Some(&[b' '; 262_145]), Some("")), "reply too large"),
        (parse(Some(b"{}"), Some("x")), "invalid cursor"),
    ] {
        assert_eq!(out, format!("KorinException: {want}"));
    }
    assert_eq!(file.stream_position().expect("still open"), 9);
    assert_eq!(scan_close(id), "OK");
}

/// A file whose name is not valid UTF-8 is listed and opened by its bytes;
/// the descriptor of the folder stays open, and the new one is the caller's.
#[test]
fn a_file_is_opened_by_the_bytes_of_its_name_over_jni() {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let dir = TempDir::new("jvm-names");
    let plain = dir.write("plain.txt", b"no");
    let odd =
        std::path::Path::new(&plain).with_file_name(std::ffi::OsStr::from_bytes(b"a\xff.apk"));
    std::fs::write(&odd, b"by its bytes").expect("write");
    let folder = std::fs::File::open(odd.parent().expect("parent")).expect("open");
    let fd = folder.as_raw_fd();
    let list = |fd, all, budget| {
        let args = [Arg::Int(fd), Arg::Int(all), Arg::Long(budget)];
        harness_call("listNames", "(IIJ)Ljava/lang/String;", &args)
    };
    let open = |fd, name: Option<&str>, dir| {
        let args = [Arg::Int(fd), Arg::Str(name), Arg::Int(dir)];
        harness_call(
            "openName",
            "(ILjava/lang/String;I)Ljava/lang/String;",
            &args,
        )
        .expect("jvm")
    };
    let Some(out) = list(fd, 0, 1_000) else {
        return;
    };
    let shown = "a\u{fffd}.apk";
    let one = format!(r#"{{"name":"61ff2e61706b","shown":"{shown}","kind":"file"}}"#);
    assert_eq!(out, format!(r#"OK {{"entries":[{one}],"complete":true}}"#));
    let all = list(fd, 1, 1_000).expect("jvm");
    assert!(all.contains(r#""shown":"plain.txt""#), "{all}");
    let out = open(fd, Some("61ff2e61706b"), 0);
    let new: i32 = out.strip_prefix("OK ").expect(&out).parse().expect("fd");
    // SAFETY: the call gave this descriptor to its caller, which is this test.
    let mut file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(new) });
    let mut text = String::new();
    file.read_to_string(&mut text).expect("read");
    assert_eq!(text, "by its bytes");
    let long = "61".repeat(256);
    for (out, want) in [
        (list(-1, 0, 1).expect("jvm"), "invalid fd"),
        (list(fd, 0, 0).expect("jvm"), "budget out of range"),
        (
            list(file.as_raw_fd(), 0, 1_000).expect("jvm"),
            "cannot read the folder",
        ),
        (open(-1, Some("61"), 0), "invalid fd"),
        (open(fd, None, 0), "null argument: name"),
        (open(fd, Some(&long), 0), "invalid name"),
        (open(fd, Some(""), 0), "invalid name"),
        (open(fd, Some("6"), 0), "invalid name"),
        (open(fd, Some("FF"), 0), "invalid name"),
        (open(fd, Some("2e2e"), 1), "invalid name"),
        (open(fd, Some("612f62"), 0), "invalid name"),
        (open(fd, Some("6100"), 0), "invalid name"),
        (open(fd, Some("61"), 0), "no such entry"),
        (
            open(fd, Some("61ff2e61706b"), 1),
            "not an entry of that kind",
        ),
    ] {
        assert_eq!(out, format!("KorinException: {want}"));
    }
    assert!(folder.metadata().expect("still open").is_dir());
}

/// Plan 5b Task 11: `nativeHashFd` and `nativeAnalyzeFileFd` borrow the
/// caller's descriptor (`ParcelFileDescriptor.getFd()`) and never close it,
/// whatever they return; its offset is neither used nor moved. Errors are
/// `KorinException` with their kind; `nativeNameFindings` too.
#[test]
fn fd_calls_never_close_the_caller_fd() {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    let dir = TempDir::new("jvm-file-fd");
    let apk_bytes = apk::apk_with_dex(&dex::build_dex(&[apk::FAKE_TYPE]));
    let base = dir.write("base.apk", &apk_bytes);
    let Some(out) = scan_open(&apk::trackers_json(), None) else {
        return;
    };
    let id = ok_id(&out);
    let mut file = std::fs::File::open(&base).expect("open");
    file.seek(SeekFrom::Start(9)).expect("seek");
    let fd = file.as_raw_fd();
    let sha = hex::encode(korin_core::hashset::sha256_reader(&apk_bytes[..]).expect("hash"));
    assert_eq!(
        hash_fd(id, fd, 120_000),
        format!(
            r#"OK {{"hashes":false,"sha256":"{sha}","size":{},"known":false,"issue":null}}"#,
            apk_bytes.len()
        )
    );
    let out = analyze_file_fd(id, fd, 60_000);
    let reply = out.strip_prefix("OK ").unwrap_or_else(|| panic!("{out}"));
    assert!(
        reply.starts_with(r#"{"v":1,"kind":"file","analyzer":6,"format":"apk","#),
        "{reply}"
    );
    assert_eq!(
        parse_analysis(Some(reply.as_bytes()), Some("file")),
        format!("OK {reply}")
    );
    // Errors after the descriptor was received: nothing is closed either.
    for (out, want) in [
        (hash_fd(id, fd, 0), "budget out of range"),
        (analyze_file_fd(id, fd, 600_001), "budget out of range"),
        (hash_fd(0, fd, 120_000), "unknown scan handle"),
        (analyze_file_fd(0, fd, 60_000), "unknown scan handle"),
        (hash_fd(id, -1, 120_000), "invalid fd"),
        (analyze_file_fd(id, -1, 60_000), "invalid fd"),
    ] {
        assert_eq!(out, format!("KorinException: {want}"));
    }
    let (out, kind) = harness_call_kind(
        "hashFd",
        "(JIJ)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Int(-1), Arg::Long(120_000)],
    )
    .expect("jvm");
    assert_eq!(
        (out.as_str(), kind.as_str()),
        ("KorinException: invalid fd", "argument")
    );
    // A descriptor that is not a regular file: a hash says why, the analysis is `unreadable`.
    let d = std::fs::File::open(&dir.0).expect("dir");
    assert_eq!(
        hash_fd(id, d.as_raw_fd(), 120_000),
        r#"OK {"hashes":false,"sha256":null,"size":0,"known":false,"issue":"unreadable"}"#
    );
    assert_eq!(
        analyze_file_fd(id, d.as_raw_fd(), 60_000),
        r#"OK {"v":1,"kind":"file","analyzer":6,"format":"other","findings":[],"entries":[],"apk":null,"issues":["unreadable"]}"#
    );
    // Still open, and its offset was neither used nor moved.
    assert_eq!(file.stream_position().expect("position"), 9);
    let mut rest = Vec::new();
    file.read_to_end(&mut rest).expect("still readable");
    assert_eq!(rest, apk_bytes[9..]);
    let mut again = Vec::new();
    (&d).read_to_end(&mut again)
        .expect_err("a directory, still open");
    assert_eq!(scan_close(id), "OK");

    // The name rule.
    let name = |n: Option<&str>| {
        harness_call_kind(
            "nameFindings",
            "(Ljava/lang/String;)Ljava/lang/String;",
            &[Arg::Str(n)],
        )
        .expect("jvm")
    };
    assert_eq!(name(Some("a.pdf.apk")).0, "OK 1");
    assert_eq!(name(Some("factura\u{202E}fdp.apk")).0, "OK 2");
    assert_eq!(name(Some(&"\u{2066}".repeat(4096))).0, "OK 2");
    let wide = format!("{}.pdf.apk", "\u{FFFD}".repeat(4088));
    assert_eq!(name(Some(&wide)).0, "OK 1");
    assert_eq!(
        name(Some(&"a".repeat(4097))),
        (
            "KorinException: name too long".to_string(),
            "limit".to_string()
        )
    );
    assert_eq!(
        name(None),
        (
            "KorinException: null argument: name".to_string(),
            "argument".to_string()
        )
    );
}

#[test]
fn parse_analysis_over_jni() {
    let valid = br#"{"v":1,"kind":"app","analyzer":6,"trackers":["fake"],"issues":["ratio"],"dex_bytes":7}"#;
    let Some(out) = harness_call(
        "parseAnalysis",
        "([BLjava/lang/String;)Ljava/lang/String;",
        &[Arg::Bytes(Some(valid)), Arg::Str(Some("app"))],
    ) else {
        return;
    };
    assert_eq!(
        out,
        format!("OK {}", std::str::from_utf8(valid).expect("utf-8"))
    );
    assert_eq!(
        parse_analysis(Some(valid), Some("file")),
        "KorinException: wrong reply kind"
    );
    assert_eq!(
        parse_analysis(Some(valid), Some("apk")),
        "KorinException: unknown reply kind"
    );
    assert_eq!(
        parse_analysis(Some(b"{}"), Some("app")),
        "KorinException: invalid reply JSON: missing field `v` at line 1 column 2"
    );
    let big = vec![b' '; 256 * 1024 + 1];
    assert_eq!(
        parse_analysis(Some(&big), Some("app")),
        "KorinException: reply too large"
    );
    assert_eq!(
        parse_analysis(Some(&big), None),
        "KorinException: reply too large",
        "the length before the kind"
    );
    assert_eq!(
        parse_analysis(None, Some("app")),
        "KorinException: null argument: reply"
    );
    assert_eq!(
        parse_analysis(Some(valid), None),
        "KorinException: null argument: kind"
    );
}

/// [N8] The app reads `ANALYZER_VERSION` from the engine: the getter over
/// JNI returns the constant.
#[test]
fn analyzer_version_getter_equals_const() {
    let Some(out) = harness_call("analyzerVersion", "()Ljava/lang/String;", &[]) else {
        return;
    };
    assert_eq!(out, format!("OK {}", korin_core::scan::ANALYZER_VERSION));
}

/// Task 17 A1 (Rust I1): over JNI, a central directory over the 32 MiB
/// default keeps the file's hash and its match, and the tracker step says
/// `zip_limit`.
#[test]
fn large_directory_over_jni_keeps_hash() {
    use std::os::fd::AsRawFd;
    let dir = TempDir::new("jvm-scan-cd");
    let apk_bytes =
        apk::apk_with_large_directory(&dex::build_dex(&[apk::FAKE_TYPE]), 32 * 1024 * 1024 + 1);
    let base = dir.write("base.apk", &apk_bytes);
    let sha = korin_core::hashset::sha256_reader(&apk_bytes[..]).expect("hash");
    let hashes = dir.write("h.khs", &khs(&[&apk_bytes]));
    let size = apk_bytes.len();
    drop(apk_bytes);
    let Some(out) = scan_open(&apk::trackers_json(), Some(&hashes)) else {
        return;
    };
    let id = ok_id(&out);
    let out = hash_app(id, &[Some(&base)], 90_000);
    assert_eq!(
        out,
        format!(
            r#"OK {{"hashes":true,"files":[{{"sha256":"{}","size":{size},"known":true,"issue":null}}]}}"#,
            hex::encode(sha)
        )
    );
    let file = std::fs::File::open(&base).expect("open");
    assert_eq!(
        analyze_app_fds(id, Some(&[file.as_raw_fd()]), 90_000, 512 << 20),
        r#"OK {"v":1,"kind":"app","analyzer":6,"trackers":[],"issues":["zip_limit"],"dex_bytes":0}"#
    );
    assert_eq!(scan_close(id), "OK");
}

#[test]
fn non_string_path_element_throws_korin_exception() {
    let dir = TempDir::new("jvm-scan-types");
    let base = dir.write(
        "base.apk",
        &apk::apk_with_dex(&dex::build_dex(&[apk::FAKE_TYPE])),
    );
    let hashes = dir.write("h.khs", &khs(&[b"fabricated"]));
    let Some(out) = scan_open(&apk::trackers_json(), Some(&hashes)) else {
        return;
    };
    let id = ok_id(&out);
    assert_eq!(
        harness_call(
            "hashAppNonString",
            "(JLjava/lang/String;)Ljava/lang/String;",
            &[Arg::Long(id), Arg::Str(Some(&base))],
        )
        .expect("jvm"),
        "KorinException: wrong element type: paths"
    );
    assert_eq!(
        harness_call(
            "matchHashesNonBytes",
            "(J)Ljava/lang/String;",
            &[Arg::Long(id)],
        )
        .expect("jvm"),
        "KorinException: wrong element type: hashes"
    );
    assert_eq!(scan_close(id), "OK");
}

#[test]
fn check_list_file_at_over_jni() {
    let dir = TempDir::new("jvm-list-at");
    let abc = dir.write("abc", b"abc");
    let Some(ok) = harness_call(
        "checkListFileAt",
        "(Ljava/lang/String;JLjava/lang/String;)Ljava/lang/String;",
        &[Arg::Str(Some(SHA_ABC)), Arg::Long(3), Arg::Str(Some(&abc))],
    ) else {
        return;
    };
    assert_eq!(ok, "OK");
    let abd = dir.write("abd", b"abd");
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), 3, Some(&abd)),
        "KorinException: file hash does not match manifest"
    );
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), 4, Some(&abc)),
        "KorinException: file size does not match manifest"
    );
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), -1, Some(&abc)),
        "KorinException: negative size"
    );
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), (64 << 20) + 1, Some(&abc)),
        "KorinException: list file larger than 64 MiB"
    );
    assert_eq!(
        check_list_file_at(Some("ABC"), -1, Some(&abc)),
        "KorinException: sha256 must be 64 lowercase hex characters"
    );
    // Size before path, as in `api::check_list_path`.
    let long = format!("/{}", "a".repeat(5000));
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), -1, Some(&long)),
        "KorinException: negative size"
    );
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), 3, Some(&long)),
        "KorinException: list path too long"
    );
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), 3, Some("abc")),
        "KorinException: list path must be absolute"
    );
    assert_eq!(
        check_list_file_at(None, 3, Some(&abc)),
        "KorinException: null argument: sha256Hex"
    );
    assert_eq!(
        check_list_file_at(Some(SHA_ABC), 3, None),
        "KorinException: null argument: path"
    );
}

fn check_open(config: &str) -> String {
    harness_call(
        "checkOpen",
        "(Ljava/lang/String;)Ljava/lang/String;",
        &[Arg::Str(Some(config))],
    )
    .expect("jvm")
}

fn check_call(name: &'static str, id: i64, text: &str) -> (String, String) {
    harness_call_kind(
        name,
        "(JLjava/lang/String;J)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Str(Some(text)), Arg::Long(3000)],
    )
    .expect("jvm")
}

fn check_close(id: i64) -> String {
    harness_call("checkClose", "(J)Ljava/lang/String;", &[Arg::Long(id)]).expect("jvm")
}

/// A check config with a `phishing` list naming `phish.test`; every other list `null`.
fn check_config(dir: &TempDir) -> String {
    let phishing = dir.write("phishing.kfl", &kfl(&["phish.test"]));
    serde_json::json!({
        "lists": {
            "phishing": phishing,
            "malware": null,
            "shorteners": null,
            "hosting": null,
            "psl": null,
        },
        "brands": null,
        "params": null,
        "allow": [],
        "never_block": [],
    })
    .to_string()
}

/// The checker over JNI: a report for a link, `KorinException` with its kind for each error.
#[test]
fn check_over_jni() {
    if jvm().is_none() {
        return;
    }
    let dir = TempDir::new("jvm-check");
    let id = ok_id(&check_open(&check_config(&dir)));
    let (out, kind) = check_call("checkText", id, "mira https://phish.test/x");
    let report: serde_json::Value =
        serde_json::from_str(out.strip_prefix("OK ").expect("report")).expect("JSON");
    assert_eq!(
        (report["level"].as_str(), kind.as_str()),
        (Some("danger"), "none")
    );
    let (out, _) = check_call("checkQr", id, "WIFI:S:Casa;T:WPA;P:Secreto-123;;");
    assert!(
        out.starts_with("OK ") && !out.contains("Secreto-123"),
        "{out}"
    );
    // NUL and a supplementary character cross JNI intact (modified UTF-8).
    let (out, _) = check_call("checkText", id, "a\0\u{1F600} https://phish.test/");
    assert!(out.contains("\"danger\""), "{out}");
    let (out, kind) = check_call("checkText", id, &"a".repeat(65_537));
    assert_eq!(
        (out.as_str(), kind.as_str()),
        ("KorinException: text longer than 64 KiB", "limit")
    );
    let (out, kind) = check_call("checkQr", id, &"a".repeat(4097));
    assert_eq!(
        (out.as_str(), kind.as_str()),
        ("KorinException: QR content longer than 4 KiB", "limit")
    );
    let (out, kind) = check_call("checkText", 0, "x");
    assert_eq!(
        (out.as_str(), kind.as_str()),
        ("KorinException: unknown check handle", "argument")
    );
    let (out, kind) = harness_call_kind(
        "checkText",
        "(JLjava/lang/String;J)Ljava/lang/String;",
        &[Arg::Long(id), Arg::Str(None), Arg::Long(3000)],
    )
    .expect("jvm");
    assert_eq!(
        (out.as_str(), kind.as_str()),
        ("KorinException: null argument: text", "argument")
    );
    assert_eq!(check_close(id), "OK");
    assert_eq!(check_close(id), "OK");
    let (out, kind) = harness_call_kind(
        "checkOpen",
        "(Ljava/lang/String;)Ljava/lang/String;",
        &[Arg::Str(Some("{}"))],
    )
    .expect("jvm");
    assert!(
        out.starts_with("KorinException: invalid check config: "),
        "{out}"
    );
    assert_eq!(kind, "content");
}

/// Over the cap, the text is refused with the same error whether the measure before the copy
/// stops it (65 536 supplementary characters are 131 072 UTF-16 units; 65 536 `€` are 196 608
/// MUTF-8 bytes) or the engine does after it (21 846 `€` are 65 538 UTF-8 bytes); 21 845 `€` are
/// checked.
#[test]
fn check_text_is_measured_before_it_is_copied() {
    if jvm().is_none() {
        return;
    }
    let dir = TempDir::new("jvm-check-measure");
    let id = ok_id(&check_open(&check_config(&dir)));
    let repeated = |unit: &str, count: i32| {
        harness_call_kind(
            "checkTextRepeated",
            "(JLjava/lang/String;IJ)Ljava/lang/String;",
            &[
                Arg::Long(id),
                Arg::Str(Some(unit)),
                Arg::Int(count),
                Arg::Long(3000),
            ],
        )
        .expect("jvm")
    };
    for (unit, count) in [("\u{1F600}", 65_536), ("€", 65_536), ("€", 21_846)] {
        let (out, kind) = repeated(unit, count);
        assert_eq!(
            (out.as_str(), kind.as_str()),
            ("KorinException: text longer than 64 KiB", "limit"),
            "{unit} x {count}"
        );
    }
    let (out, kind) = repeated("€", 21_845);
    assert!(out.starts_with("OK "), "{out}");
    assert_eq!(kind, "none");
    assert_eq!(check_close(id), "OK");
}

/// A Java string may hold a lone surrogate (it is not valid UTF-16): the checker refuses it with
/// `content` instead of checking a text with U+FFFD in it, and never panics.
#[test]
fn lone_surrogate_text_is_an_error_not_a_panic() {
    if jvm().is_none() {
        return;
    }
    let dir = TempDir::new("jvm-check-surrogate");
    let id = ok_id(&check_open(&check_config(&dir)));
    let (out, kind) = check_call("checkTextLoneSurrogate", id, "https://phish.test/");
    assert_eq!(
        (out.as_str(), kind.as_str()),
        ("KorinException: text is not valid UTF-16", "content")
    );
    let (out, kind) = check_call("checkQrLoneSurrogate", id, "hola");
    assert_eq!(
        (out.as_str(), kind.as_str()),
        ("KorinException: QR content is not valid UTF-16", "content")
    );
    // The context is still usable.
    let (out, _) = check_call("checkText", id, "https://phish.test/");
    assert!(out.contains("\"danger\""), "{out}");
    assert_eq!(check_close(id), "OK");
}

/// A panic inside a check becomes `KorinException` of kind `internal` (spec 5b §6), and the
/// context is still usable afterwards.
#[test]
fn panic_in_check_becomes_internal_exception() {
    if jvm().is_none() {
        return;
    }
    let dir = TempDir::new("jvm-check-panic");
    let id = ok_id(&check_open(&check_config(&dir)));
    let (out, kind) = check_call("checkText", id, "\0korin-jvm-test-panic");
    assert_eq!(
        (out.as_str(), kind.as_str()),
        (
            "KorinException: internal error (panic in native code)",
            "internal"
        )
    );
    let (out, _) = check_call("checkText", id, "https://phish.test/");
    assert!(out.contains("\"danger\""), "{out}");
    assert_eq!(check_close(id), "OK");
}
