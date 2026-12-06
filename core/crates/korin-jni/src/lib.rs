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
//! Java input is never unwrapped: null references and oversize arrays become
//! `KorinException`. Strings are decoded leniently (malformed MUTF-8 turns
//! into U+FFFD) and then fail the hex validation of [`api`].
//!
//! # Memory
//!
//! `sig` (64 bytes) and `manifest` (at most 1 MiB) are copied into Rust only
//! after their array length passed the gate. The list file of
//! `nativeCheckListFile` is never copied: its declared size is checked
//! against [`api::MAX_LIST_BYTES`] (64 MiB) and the array length first, then
//! it is hashed in place, 64 KiB at a time, with `GetByteArrayRegion`, so the
//! native memory used is constant whatever the file size. (An allocation
//! failure in Rust aborts the process, which `catch_unwind` cannot stop; the
//! design keeps every native allocation small and bounded.)
//!
//! # Panic strategy
//!
//! All of the above relies on `panic = "unwind"`: with `panic = "abort"`
//! `catch_unwind` catches nothing and any panic would kill the app. The
//! workspace release profile pins it, and a `compile_error!` refuses to build
//! this crate if any configuration (profile, `CARGO_PROFILE_*` variable,
//! `-C panic=abort` in rustflags) switches it to `abort`.

#[cfg(panic = "abort")]
compile_error!(
    "korin-jni must be built with panic = \"unwind\": every JNI entry point relies on \
     catch_unwind to turn panics into KorinException (see [profile.release] in core/Cargo.toml)"
);

#[cfg(all(feature = "jvm-test", target_os = "android"))]
compile_error!(
    "feature `jvm-test` is host-only: it exports the panic-forcing `nativeForcePanic` and pulls in \
     the JVM invocation code; never enable it for an Android build (e.g. via --all-features)"
);

pub mod api;

use std::io::Read;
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

/// Size of the chunks copied out of a Java `byte[]` while hashing it.
const CHUNK_BYTES: usize = 64 * 1024;

/// `Read` over a Java `byte[]` that copies at most [`CHUNK_BYTES`] at a time
/// with `GetByteArrayRegion`, so the array is never copied whole.
struct JByteArrayReader<'a, 'env, 'local> {
    env: &'a Env<'env>,
    array: &'a JByteArray<'local>,
    /// Next index to read.
    pos: usize,
    /// Array length, read once (Java arrays cannot change length).
    len: usize,
    /// Reused chunk buffer (`jbyte` is `i8`).
    chunk: Vec<i8>,
}

impl Read for JByteArrayReader<'_, '_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf
            .len()
            .min(self.len.saturating_sub(self.pos))
            .min(CHUNK_BYTES);
        if n == 0 {
            return Ok(0);
        }
        if self.chunk.len() < n {
            self.chunk.resize(n, 0);
        }
        let chunk = self
            .chunk
            .get_mut(..n)
            .ok_or_else(|| std::io::Error::other("chunk"))?;
        let start = jni::sys::jsize::try_from(self.pos).map_err(std::io::Error::other)?;
        self.array
            .get_region(self.env, start, chunk)
            .map_err(std::io::Error::other)?;
        for (dst, src) in buf.iter_mut().zip(chunk.iter()) {
            *dst = src.cast_unsigned();
        }
        self.pos += n;
        Ok(n)
    }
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
        // Bounds checked before copying; `api` re-checks them.
        let sig = read_bytes(env, &sig, "sig", api::check_sig_len)?;
        let manifest = read_bytes(env, &manifest, "manifest", api::check_manifest_len)?;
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
        api::check_sha256_hex(&sha256_hex)?;
        non_null(&bytes, "bytes")?;
        let len = bytes.len(env)?;
        // Negative, over 64 MiB or not the array length: rejected before a
        // single byte of the array is read.
        let size = api::check_list_size(size, len)?;
        // Hashed in place, chunk by chunk: the array is never copied whole.
        let reader = JByteArrayReader {
            env,
            array: &bytes,
            pos: 0,
            len,
            chunk: Vec::new(),
        };
        let result = api::check_list_reader(&sha256_hex, size, reader);
        // A failed `GetByteArrayRegion` leaves a Java exception pending (it
        // wins in `throw_korin`); otherwise the API message is thrown.
        result?;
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
