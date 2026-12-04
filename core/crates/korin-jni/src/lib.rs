// SPDX-License-Identifier: Apache-2.0
//! JNI bridge for the Kotlin `object io.github.egt17baa.egtkorin.core.KorinNative`.
//!
//! `KorinNative` is a Kotlin `object` whose `external fun`s are not
//! `@JvmStatic`, so they are *instance* methods of the singleton: the second
//! JNI argument is the receiver (`this`, a `jobject`), not a `jclass`. The
//! entry points take it as `JObject` and ignore it (a `jclass` is also a
//! `jobject`, so the same symbols would serve `@JvmStatic` declarations).
//!
//! This crate is the only place in the workspace that is allowed `unsafe`,
//! and the only `unsafe` it uses is the `#[unsafe(no_mangle)]` attribute that
//! exports the `Java_*` symbols. All pointer handling is done by the `jni`
//! crate; the real work is in the safe [`api`] module.
//!
//! # Panic and error safety
//!
//! Every entry point goes through [`entry`], which:
//! - runs the body under `catch_unwind(AssertUnwindSafe(..))`, so no panic
//!   unwinds into the JVM (that would be undefined behaviour; the workspace
//!   release profile keeps `panic = "unwind"` for exactly this reason);
//! - turns an `Err` or a caught panic into
//!   `throw io.github.egt17baa.egtkorin.core.KorinException(message)` and
//!   returns the JNI default value (`null` / nothing), which Kotlin never sees
//!   because the exception is pending;
//! - is itself run inside `EnvUnowned::with_env`, which adds a second
//!   `catch_unwind`, resolved with `ThrowRuntimeExAndDefault` as a last resort
//!   (e.g. if throwing `KorinException` itself fails).
//!
//! Java input is never unwrapped: null references, oversize arrays and
//! malformed strings all become `KorinException`.

#[cfg(all(feature = "jvm-test", target_os = "android"))]
compile_error!(
    "feature `jvm-test` is host-only: it exports the panic-forcing `nativeForcePanic` and pulls in \
     the JVM invocation code; never enable it for an Android build (e.g. via --all-features)"
);

pub mod api;

use std::panic::{AssertUnwindSafe, catch_unwind};

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JObject, JString};
use jni::refs::Reference;
use jni::sys::jlong;
use jni::{Env, EnvUnowned, jni_str};

/// Why an entry point failed. `Message` is shown to Kotlin as is.
enum Failure {
    /// A failure of the API, with a message for the exception.
    Message(String),
    /// A JNI call failed (null argument, out of memory, pending exception...).
    Jni(jni::errors::Error),
}

impl From<jni::errors::Error> for Failure {
    fn from(e: jni::errors::Error) -> Self {
        Self::Jni(e)
    }
}

impl From<String> for Failure {
    fn from(m: String) -> Self {
        Self::Message(m)
    }
}

/// Text of the `KorinException` thrown for a caught panic. The panic payload
/// is not forwarded: it is not meant for users and may be any type.
const PANIC_MESSAGE: &str = "internal error (panic in native code)";

/// Throws `KorinException(message)` unless an exception is already pending
/// (a pending one, e.g. `OutOfMemoryError`, is more precise and must win).
fn throw_korin(env: &mut Env<'_>, message: &str) -> jni::errors::Result<()> {
    if env.exception_check() {
        return Ok(());
    }
    let msg = jni::strings::JNIString::from(message);
    match env.throw_new(
        jni_str!("io/github/egt17baa/egtkorin/core/KorinException"),
        &msg,
    ) {
        // `throw_new` reports the now-pending exception as an error; that
        // pending exception is exactly what we want to hand back to Java.
        Ok(()) | Err(jni::errors::Error::JavaException) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Runs `body` for a native method with the panic and error policy described
/// in the crate documentation.
fn entry<'local, T, F>(mut unowned: EnvUnowned<'local>, body: F) -> T
where
    T: Default,
    F: FnOnce(&mut Env<'local>) -> Result<T, Failure>,
{
    unowned
        .with_env(|env| -> jni::errors::Result<T> {
            let outcome = catch_unwind(AssertUnwindSafe(|| body(&mut *env)));
            let message = match outcome {
                Ok(Ok(value)) => return Ok(value),
                Ok(Err(Failure::Message(m))) => m,
                Ok(Err(Failure::Jni(e))) => format!("JNI error: {e}"),
                Err(payload) => {
                    // Dropping a payload can itself panic: catch that and
                    // leak the second payload rather than unwind.
                    if let Err(second) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                        std::mem::forget(second);
                    }
                    PANIC_MESSAGE.to_owned()
                }
            };
            throw_korin(env, &message)?;
            Ok(T::default())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

/// Fails with `null argument: <name>` if `obj` is a Java `null`, giving
/// Kotlin a clear message instead of the `jni` crate's internal one.
fn non_null(obj: &impl Reference, name: &str) -> Result<(), Failure> {
    if obj.is_null() {
        return Err(Failure::Message(format!("null argument: {name}")));
    }
    Ok(())
}

/// Copies a Java `byte[]` into a `Vec`. `check_len` sees the array length
/// first (one `GetArrayLength`, no allocation) and can reject it before
/// anything is copied.
fn read_bytes(
    env: &Env<'_>,
    array: &JByteArray<'_>,
    name: &str,
    check_len: impl FnOnce(usize) -> Result<(), String>,
) -> Result<Vec<u8>, Failure> {
    non_null(array, name)?;
    check_len(array.len(env)?)?;
    Ok(env.convert_byte_array(array)?)
}

/// Reads a non-null Java `String`.
fn read_string(env: &Env<'_>, s: &JString<'_>, name: &str) -> Result<String, Failure> {
    non_null(s, name)?;
    Ok(s.try_to_string(env)?)
}

/// `KorinNative.nativeVersion(): String`.
// SAFETY (`no_mangle`): the symbol name is unique to this crate (the JNI
// mangled name of a method of a class this project owns), so it cannot clash
// with another exported symbol; the signature matches the JNI calling
// convention for a native method `()Ljava/lang/String;` (receiver, no args).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeVersion<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> JString<'local> {
    entry(unowned, |env| Ok(env.new_string(api::version())?))
}

/// `KorinNative.nativeVerifyManifest(publicHex: String, sig: ByteArray,
/// manifest: ByteArray): String`. Returns the compact JSON of
/// [`api::ManifestInfo`].
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(Ljava/lang/String;[B[B)Ljava/lang/String;` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeVerifyManifest<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    public_hex: JString<'local>,
    sig: JByteArray<'local>,
    manifest: JByteArray<'local>,
) -> JString<'local> {
    entry(unowned, |env| {
        let public_hex = read_string(env, &public_hex, "publicHex")?;
        // Bounds checked before copying; `api` re-checks the exact length.
        let sig = read_bytes(env, &sig, "sig", |len| {
            if len == api::SIGNATURE_BYTES {
                Ok(())
            } else {
                Err("signature must be 64 bytes".into())
            }
        })?;
        let manifest = read_bytes(env, &manifest, "manifest", |len| {
            if len <= api::MAX_MANIFEST_BYTES {
                Ok(())
            } else {
                Err("manifest larger than 1 MiB".into())
            }
        })?;
        let info = api::verify_manifest(&public_hex, &sig, &manifest)?;
        let json = serde_json::to_string(&info).map_err(|e| Failure::Message(e.to_string()))?;
        Ok(env.new_string(json)?)
    })
}

/// `KorinNative.nativeCheckListFile(sha256Hex: String, size: Long, bytes:
/// ByteArray)`. Returns normally if the file matches.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(Ljava/lang/String;J[B)V` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeCheckListFile<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    sha256_hex: JString<'local>,
    size: jlong,
    bytes: JByteArray<'local>,
) {
    entry(unowned, |env| {
        let sha256_hex = read_string(env, &sha256_hex, "sha256Hex")?;
        let size = u64::try_from(size).map_err(|_| Failure::Message("negative size".into()))?;
        // A wrong-length array is rejected before it is copied, so an
        // oversized one never costs a native allocation.
        let bytes = read_bytes(env, &bytes, "bytes", |len| {
            if u64::try_from(len).is_ok_and(|l| l == size) {
                Ok(())
            } else {
                Err("file size does not match manifest".into())
            }
        })?;
        api::check_list_file(&sha256_hex, size, &bytes)?;
        Ok(())
    });
}

/// Test-only `KorinNative.nativeForcePanic()`: panics inside [`entry`] so the
/// JVM test can check that a panic becomes `KorinException`. Not compiled
/// into release builds (feature `jvm-test` only, refused for Android).
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `()V` (receiver only).
#[cfg(feature = "jvm-test")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeForcePanic<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
) {
    entry(unowned, |_env| -> Result<(), Failure> {
        panic!("forced panic for the jvm-test");
    });
}
