// SPDX-License-Identifier: Apache-2.0
//! Host JVM test of the real exported JNI symbols.
//!
//! Run with `cargo test -p korin-jni --features jvm-test`.
//!
//! How it works:
//! 1. The Java stand-ins in `tests/java` (`KorinNative`, `KorinException`,
//!    `JvmHarness`) are compiled with `javac` into `CARGO_TARGET_TMPDIR`.
//! 2. A JVM is started in-process with the `jni` crate's `invocation`
//!    feature, with that class path and `-Djava.library.path` pointing at the
//!    directory holding the host `libkorin_jni.so` cdylib cargo built for
//!    this test (same features, so it exports `nativeForcePanic`).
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

use jni::objects::{JObject, JString, JValue};
use jni::{Env, InitArgsBuilder, JNIVersion, JavaVM, jni_sig, jni_str};
use korin_core::manifest::{generate_keypair, sign_manifest};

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

/// Directory holding the host cdylib: cargo puts it next to the test binary
/// (`target/<profile>/deps`).
fn cdylib_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    exe.parent().expect("deps dir").to_path_buf()
}

fn start_jvm() -> Option<JavaVM> {
    let lib_dir = cdylib_dir();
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

/// Calls `JvmHarness.verifyManifest`; `None` passes a Java `null`.
fn harness_verify_opt(
    public_hex: Option<&str>,
    sig: Option<&[u8]>,
    manifest: Option<&[u8]>,
) -> Option<String> {
    let vm = jvm()?;
    Some(
        vm.attach_current_thread(|env| -> jni::errors::Result<String> {
            let p: JObject = match public_hex {
                Some(v) => env.new_string(v)?.into(),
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
                jni_sig!("(Ljava/lang/String;[B[B)Ljava/lang/String;"),
                &[JValue::Object(&p), JValue::Object(&s), JValue::Object(&m)],
            )?;
            to_rust(env, r.l()?)
        })
        .expect("call verifyManifest"),
    )
}

fn harness_verify(public_hex: &str, sig: &[u8], manifest: &[u8]) -> Option<String> {
    harness_verify_opt(Some(public_hex), Some(sig), Some(manifest))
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
    let vm = jvm()?;
    Some(
        vm.attach_current_thread(|env| -> jni::errors::Result<String> {
            let r = env.call_static_method(
                jni_str!("io/github/egt17baa/egtkorin/core/JvmHarness"),
                jni_str!("forcePanic"),
                jni_sig!("()Ljava/lang/String;"),
                &[],
            )?;
            to_rust(env, r.l()?)
        })
        .expect("call forcePanic"),
    )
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
            r#"OK {{"generated_at_unix":1796342400,"lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[{{"name":"own","url":"https://example.invalid/","license":"Apache-2.0"}}]}}]}}"#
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
    assert_eq!(out, "KorinException: null argument: publicHex");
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
