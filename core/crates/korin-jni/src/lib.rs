// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! JNI bridge for the Kotlin `object io.github.egt17baa.egtkorin.core.KorinNative`.
//!
//! `KorinNative` is a Kotlin `object` whose `external fun`s are not
//! `@JvmStatic`, so they are *instance* methods of the singleton: the second
//! JNI argument is the receiver (`this`, a `jobject`), not a `jclass`. The
//! entry points take it as `JObject` and ignore it (a `jclass` is also a
//! `jobject`, so the same symbols would serve `@JvmStatic` declarations).
//!
//! This crate is the only place in the workspace that is allowed `unsafe`.
//! It uses it for at most five things, each with a `// SAFETY:` comment:
//! the `#[unsafe(no_mangle)]` attribute that exports the `Java_*` symbols;
//! two raw JNI calls (`GetStringLength`, `GetStringUTFLength`) that measure a
//! Java string before it is copied, which the `jni` crate does not expose;
//! `OwnedFd::from_raw_fd`, which takes over the tun descriptor Kotlin
//! hands to the filter; `BorrowedFd::borrow_raw`, which borrows the
//! descriptors of `nativeAnalyzeAppFds`, `nativeHashFd`, `nativeHashLargeFd`,
//! `nativeAnalyzeFileFd` and `nativeAnalyzeFilePage` only to duplicate them,
//! and the folder of `nativeListNames` and `nativeOpenName` only to open
//! through it;
//! and, only in
//! test builds (feature `heap-stats`, the debug APK; never release or
//! prueba), the global allocator of `heap`, which forwards every call to the
//! system allocator and counts the bytes. Everything else is done by the
//! `jni` crate; the real work is in the safe [`api`] module.
//!
//! # Panic and error safety
//!
//! Every entry point goes through [`entry`], which runs the body inside
//! `EnvUnowned::with_env` (a `catch_unwind`, so no panic unwinds into the
//! JVM: that would be undefined behaviour, and the workspace release profile
//! keeps `panic = "unwind"` for exactly this reason) and resolves the outcome
//! with this crate's [`ThrowKorinAndDefault`] error policy, which:
//! - leaves an exception that is already pending (e.g. `OutOfMemoryError`)
//!   alone: it is more precise and must win;
//! - otherwise throws
//!   `io.github.egt17baa.egtkorin.core.KorinException(code, message)` for an
//!   `Err`, with the stable code of its [`api::ErrorKind`] (`io`, `content`,
//!   `limit`, `memory`, `argument`, `internal`; a JNI failure is `internal`),
//!   and `KorinException("internal", "internal error (panic in native code)")`
//!   for a panic;
//! - if that throw leaves nothing pending, throws
//!   `java.lang.RuntimeException(message)`; if even that leaves nothing
//!   pending, calls `FatalError`: a native method never returns its JNI
//!   default (`null` / `0`) without an exception for Kotlin to see.
//!
//! Java input is never unwrapped: null references, oversize arrays and
//! oversize strings become `KorinException` (kind `argument`, or `limit` for
//! an oversize JSON string). Every element of an object
//! array (`String[]`, `byte[][]`) is checked with `IsInstanceOf` before it is
//! used (`wrong element type: <name>`). Strings are decoded leniently
//! (malformed MUTF-8 turns into U+FFFD) and then fail the validation of
//! [`api`], except the text and QR content of the checker (`nativeCheckText`,
//! `nativeCheckQr`), which are decoded strictly ([`api::decode_java_utf8`]): a
//! lone surrogate is a `content` error, never a silent replacement.
//!
//! # Memory
//!
//! Every Java string is measured before it is copied (UTF-16 length, then
//! MUTF-8 byte length) and refused if it is over its cap: 64 bytes for hex
//! keys and hashes, 16 for a list kind, 4096 for a path, 1 MiB for
//! `configJson`/`upstreamJson`/`trackersJson`; the checker's text, 65 536
//! UTF-16 units and 131 072 MUTF-8 bytes, and its QR content, 4 096 units and
//! 8 192 bytes. The checker's list files are read by Rust from their paths
//! (each at most 64 MiB, the PSL 2 MiB, 128 MiB in all). `sig` (64 bytes) and
//! `manifest` (at most 1 MiB) are copied into Rust only after their array
//! length passed the gate; at most 8 public keys, 64 scan paths, 64
//! descriptors and 200 000 hashes of exactly 32 bytes (each length-checked
//! before it is copied) are read, and an analyzer reply is copied only after
//! its length passed the 256 KiB gate. The APK files of `nativeHashApp` and
//! the list file of `nativeCheckListFileAt` are read by Rust from their
//! paths, in 64 KiB chunks, and those of `nativeAnalyzeAppFds` from
//! duplicates of the given descriptors: none of their bytes go through Java. The list file of
//! `nativeCheckListFile` is never copied: its declared size is checked against
//! [`api::MAX_LIST_BYTES`] (64 MiB) and the array length first, then it is
//! hashed in place, 64 KiB at a time, with `GetByteArrayRegion`, so the
//! native memory used is constant whatever the file size. (An allocation
//! failure in Rust aborts the process, which `catch_unwind` cannot stop; the
//! design keeps every native allocation small and bounded. List files read
//! from disk by the filter are bounded by 64 MiB each.)
//!
//! # File descriptors
//!
//! `nativeFilterStart` and `nativePassthroughStart` take ownership of
//! `tunFd` as the very first step of their body (before any argument is
//! read). From then on exactly one owner closes it exactly once: on any error
//! (bad argument, bad config, list that does not load, thread setup failure,
//! panic) the `OwnedFd` is dropped and closes it; on success the filter
//! thread owns it and closes it when it ends. A negative `tunFd` is refused
//! (`invalid tun fd`) and nothing is closed.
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
#[cfg(any(feature = "heap-stats", test))]
pub mod heap;

/// Counts the Rust heap ([`heap`]): `KorinNative.nativeHeapLiveBytes` / `nativeHeapTakePeakBytes`.
/// Feature `heap-stats` (the debug APK only) on Android only: a global
/// allocator in this rlib would clash with the counting allocators of the host
/// test binaries (`tests/alloc_caps.rs`).
#[cfg(all(feature = "heap-stats", target_os = "android"))]
#[global_allocator]
static ALLOCATOR: heap::Counting = heap::Counting;

use std::io::Read;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};

use jni::errors::ErrorPolicy;
use jni::objects::{JBooleanArray, JByteArray, JClass, JIntArray, JObject, JObjectArray, JString};
use jni::refs::Reference;
use jni::strings::JNIStr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use jni::sys::jint;
use jni::sys::jlong;
use jni::{Env, EnvUnowned, jni_str};

use api::{ApiError, ErrorKind};

/// Why an entry point failed. `Api` is shown to Kotlin as is (code and message).
enum Failure {
    /// A failure of the API, with its kind and a message for the exception.
    Api(ApiError),
    /// A JNI call failed (out of memory, pending exception...): kind `internal`.
    Jni(jni::errors::Error),
}

impl From<jni::errors::Error> for Failure {
    fn from(e: jni::errors::Error) -> Self {
        Self::Jni(e)
    }
}

impl From<ApiError> for Failure {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

/// Text of the `KorinException` thrown for a caught panic. The panic payload
/// is not forwarded: it is not meant for users and may be any type.
const PANIC_MESSAGE: &str = "internal error (panic in native code)";

impl Failure {
    fn into_api(self) -> ApiError {
        match self {
            Failure::Api(e) => e,
            Failure::Jni(e) => ApiError::internal(format!("JNI error: {e}")),
        }
    }
}

/// Builds `KorinException(code, message)` with its `(String, String)`
/// constructor and throws it. Any failure on the way leaves whatever the JVM
/// raised pending (e.g. `NoSuchMethodError`), or nothing.
fn throw_korin_exception(env: &mut Env<'_>, kind: ErrorKind, message: &str) {
    let _ = env.with_local_frame(4, |env| -> jni::errors::Result<()> {
        let code = env.new_string(kind.code())?;
        let text = env.new_string(message)?;
        let ex = env.new_object(
            jni_str!("io/github/egt17baa/egtkorin/core/KorinException"),
            jni::jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
            &[(&code).into(), (&text).into()],
        )?;
        // `throw` reports the now-pending exception as `Err(JavaException)`.
        let ex = env.cast_local::<jni::objects::JThrowable>(ex)?;
        let _ = env.throw(ex);
        Ok(())
    });
}

/// Makes sure a Java exception is pending when a native method returns its
/// JNI default value. A pending exception (e.g. `OutOfMemoryError`) is kept;
/// otherwise `KorinException(code, message)` is thrown, falling back to
/// `RuntimeException(message)` and, if no exception can be raised at all, to
/// `FatalError` (the JVM is then beyond use anyway).
fn throw_korin(env: &mut Env<'_>, error: &ApiError) {
    if env.exception_check() {
        return;
    }
    throw_korin_exception(env, error.kind, &error.message);
    if env.exception_check() {
        return;
    }
    let msg = jni::strings::JNIString::from(error.message.as_str());
    // `throw_new` reports the now-pending exception as `Err(JavaException)`;
    // what matters is whether an exception is pending afterwards.
    let _ = env.throw_new(jni_str!("java/lang/RuntimeException"), &msg);
    if env.exception_check() {
        return;
    }
    env.fatal_error(jni_str!(
        "korin-jni: cannot raise any Java exception for a native failure"
    ));
}

/// RUST-M1: the crate's own `jni` error policy (see the crate docs). Both
/// hooks always return `Ok`, so the `jni` crate's secondary-failure hooks
/// (which return the default without an exception) are never reached.
struct ThrowKorinAndDefault;

impl<T: Default> ErrorPolicy<T, Failure> for ThrowKorinAndDefault {
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
        err: Failure,
    ) -> jni::errors::Result<T> {
        throw_korin(env, &err.into_api());
        Ok(T::default())
    }

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
        payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        // Dropping a payload can itself panic: catch that and leak the
        // second payload rather than unwind.
        if let Err(second) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
            std::mem::forget(second);
        }
        throw_korin(env, &ApiError::internal(PANIC_MESSAGE));
        Ok(T::default())
    }
}

/// Runs `body` for a native method with the panic and error policy described
/// in the crate documentation.
fn entry<'local, T, F>(mut unowned: EnvUnowned<'local>, body: F) -> T
where
    T: Default,
    F: FnOnce(&mut Env<'local>) -> Result<T, Failure>,
{
    unowned.with_env(body).resolve::<ThrowKorinAndDefault>()
}

/// Fails with `null argument: <name>` if `obj` is a Java `null`, giving
/// Kotlin a clear message instead of the `jni` crate's internal one.
fn non_null(obj: &impl Reference, name: &str) -> Result<(), Failure> {
    if obj.is_null() {
        return Err(ApiError::argument(format!("null argument: {name}")).into());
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
    check_len: impl FnOnce(usize) -> Result<(), ApiError>,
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

/// Reads a non-null Java `String` of at most `max_bytes` MUTF-8 bytes,
/// failing with `too_long()` (before anything is copied) if it is longer
/// (RUST-M4).
fn read_string(
    env: &Env<'_>,
    s: &JString<'_>,
    name: &str,
    max_bytes: usize,
    too_long: fn() -> ApiError,
) -> Result<String, Failure> {
    read_string_capped(env, s, name, max_bytes, max_bytes, too_long)
}

/// [`read_string`] with separate caps: at most `max_units` UTF-16 units and
/// `max_bytes` MUTF-8 bytes, both measured before anything is copied.
fn read_string_capped(
    env: &Env<'_>,
    s: &JString<'_>,
    name: &str,
    max_units: usize,
    max_bytes: usize,
    too_long: fn() -> ApiError,
) -> Result<String, Failure> {
    measure_string(env, s, name, max_units, max_bytes, too_long)?;
    Ok(s.try_to_string(env)?)
}

/// [`read_string_capped`] decoded **strictly** with [`api::decode_java_utf8`]: a Java string
/// that is not valid UTF-16 (a lone surrogate) fails with `not_text()` instead of turning into
/// U+FFFD. For the attacker text of the checker, where a silent replacement would change what
/// is checked.
fn read_text(
    env: &Env<'_>,
    s: &JString<'_>,
    name: &str,
    max_units: usize,
    max_bytes: usize,
    too_long: fn() -> ApiError,
    not_text: fn() -> ApiError,
) -> Result<String, Failure> {
    measure_string(env, s, name, max_units, max_bytes, too_long)?;
    let chars = s.mutf8_chars(env)?;
    Ok(api::decode_java_utf8(chars.to_bytes()).ok_or_else(not_text)?)
}

/// Fails unless `s` is a non-null Java string of at most `max_units` UTF-16
/// units and `max_bytes` MUTF-8 bytes; copies nothing.
fn measure_string(
    env: &Env<'_>,
    s: &JString<'_>,
    name: &str,
    max_units: usize,
    max_bytes: usize,
    too_long: fn() -> ApiError,
) -> Result<(), Failure> {
    non_null(s, name)?;
    if env.exception_check() {
        return Err(Failure::Jni(jni::errors::Error::JavaException));
    }
    let raw_env = env.get_raw();
    let jstr = s.as_raw();
    // SAFETY: `raw_env` is the JNIEnv of the current thread, valid for the
    // whole native call (it comes from the `Env` the JVM handed to this
    // native method); its function table is valid for the JVM's lifetime and
    // `GetStringLength` is a JNI 1.1 function (always present). `jstr` is a
    // non-null (checked above) live local reference to a `java.lang.String`
    // (the JNI signature types the argument as `String`). No exception is
    // pending (checked above), so the call is allowed; it does not throw.
    let units = unsafe { ((**raw_env).v1_1.GetStringLength)(raw_env, jstr) };
    // MUTF-8 needs at most three bytes per UTF-16 unit, so this bound also
    // keeps the byte length below (3 x max_units), far from `jsize` overflow.
    if usize::try_from(units).map_or(true, |u| u > max_units) {
        return Err(too_long().into());
    }
    // SAFETY: as above; `GetStringUTFLength` is also a JNI 1.1 function that
    // does not throw, called with the same valid env and string reference.
    let bytes = unsafe { ((**raw_env).v1_1.GetStringUTFLength)(raw_env, jstr) };
    if usize::try_from(bytes).map_or(true, |b| b > max_bytes) {
        return Err(too_long().into());
    }
    Ok(())
}

/// The class of the elements an object array must hold (`java/lang/String`,
/// `[B`), looked up once per array.
fn element_class<'local>(env: &mut Env<'local>, class: &JNIStr) -> Result<JClass<'local>, Failure> {
    Ok(env.find_class(class)?)
}

/// Element `index` of a Java object array, checked to be non-null and an
/// instance of `class` (M10: the JNI signature types the array, but nothing
/// stops native callers or a mismatched declaration from passing another
/// array; the `jni` crate's typed views trust the type without checking).
fn array_element<'local>(
    env: &mut Env<'local>,
    array: &JObjectArray<'_>,
    index: usize,
    class: &JClass<'_>,
    name: &str,
) -> Result<JObject<'local>, Failure> {
    let obj = array.get_element(env, index)?;
    non_null(&obj, name)?;
    // `IsInstanceOf` is true for null; null was refused above.
    if !env.is_instance_of(&obj, class)? {
        env.delete_local_ref(obj);
        return Err(ApiError::argument(format!("wrong element type: {name}")).into());
    }
    Ok(obj)
}

/// [`read_string`] over element `index` of a `String[]`, after
/// [`array_element`]'s checks; the element's local reference is deleted
/// before returning, so a loop over the array does not fill the local
/// reference table.
fn read_string_element(
    env: &mut Env<'_>,
    array: &JObjectArray<'_>,
    index: usize,
    string_class: &JClass<'_>,
    name: &str,
    max_bytes: usize,
    too_long: fn() -> ApiError,
) -> Result<String, Failure> {
    let obj = array_element(env, array, index, string_class, name)?;
    let s = env.cast_local::<JString>(obj)?;
    let out = read_string(env, &s, name, max_bytes, too_long);
    env.delete_local_ref(s);
    out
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

/// `KorinNative.nativeVerifyManifest(publicKeysHex: Array<String>, sig:
/// ByteArray, manifest: ByteArray): String`. Returns the compact JSON of
/// [`api::ManifestInfo`].
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `([Ljava/lang/String;[B[B)Ljava/lang/String;` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeVerifyManifest<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    public_keys_hex: JObjectArray<'local>,
    sig: JByteArray<'local>,
    manifest: JByteArray<'local>,
) -> JString<'local> {
    entry(unowned, |env| {
        // Same order as `api::verify_manifest`: manifest size, signature
        // length, then the keys. Bounds checked before copying; `api`
        // re-checks them.
        let manifest = read_bytes(env, &manifest, "manifest", api::check_manifest_len)?;
        let sig = read_bytes(env, &sig, "sig", api::check_sig_len)?;
        non_null(&public_keys_hex, "publicKeysHex")?;
        let count = public_keys_hex.len(env)?;
        if count == 0 || count > api::MAX_PUBLIC_KEYS {
            return Err(ApiError::limit("need 1 to 8 public keys").into());
        }
        let string_class = element_class(env, jni_str!("java/lang/String"))?;
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            // Length-gated: a key string over 64 bytes is never copied. The
            // format is checked by `api` (after the sig/manifest gates).
            keys.push(read_string_element(
                env,
                &public_keys_hex,
                i,
                &string_class,
                "publicKeysHex",
                api::PUBLIC_KEY_HEX_CHARS,
                || ApiError::argument(api::BAD_KEY_MESSAGE),
            )?);
        }
        let info = api::verify_manifest(&keys, &sig, &manifest)?;
        let json = serde_json::to_string(&info).map_err(|e| ApiError::internal(e.to_string()))?;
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
        let sha256_hex = read_string(env, &sha256_hex, "sha256Hex", 64, || {
            ApiError::argument("sha256 must be 64 lowercase hex characters")
        })?;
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

/// `KorinNative.nativeValidateListFile(kind: String, path: String)`: loads
/// the list file as the filter would (see [`api::validate_list_file`]).
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(Ljava/lang/String;Ljava/lang/String;)V` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeValidateListFile<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    kind: JString<'local>,
    path: JString<'local>,
) {
    entry(unowned, |env| {
        let kind = read_string(env, &kind, "kind", api::MAX_KIND_BYTES, || {
            ApiError::argument("unknown list kind")
        })?;
        let path = read_string(env, &path, "path", api::MAX_PATH_BYTES, || {
            ApiError::argument("list path too long")
        })?;
        api::validate_list_file(&kind, &path)?;
        Ok(())
    });
}

/// `KorinNative.nativeCheckListFileAt(sha256Hex: String, size: Long, path:
/// String)`: [`api::check_list_path`], the list file read from its path in
/// 64 KiB chunks instead of from a Java array. Returns normally if the file
/// matches.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(Ljava/lang/String;JLjava/lang/String;)V` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeCheckListFileAt<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    sha256_hex: JString<'local>,
    size: jlong,
    path: JString<'local>,
) {
    entry(unowned, |env| {
        let sha256_hex = read_string(env, &sha256_hex, "sha256Hex", 64, || {
            ApiError::argument("sha256 must be 64 lowercase hex characters")
        })?;
        // Same order as `api::check_list_path`: hash format and size before the path.
        api::check_sha256_hex(&sha256_hex)?;
        api::check_declared_list_size(size)?;
        let path = read_string(env, &path, "path", api::MAX_PATH_BYTES, || {
            ApiError::argument("list path too long")
        })?;
        api::check_list_path(&sha256_hex, size, &path)?;
        Ok(())
    });
}

/// `KorinNative.nativeScanOpen(trackersJson: String, hashesPath: String?):
/// Long`: [`api::scan_open`]; a null `hashesPath` opens a context without
/// a hash list.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(Ljava/lang/String;Ljava/lang/String;)J` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeScanOpen<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    trackers_json: JString<'local>,
    hashes_path: JString<'local>,
) -> jlong {
    entry(unowned, |env| {
        let trackers = read_string(
            env,
            &trackers_json,
            "trackersJson",
            api::MAX_TRACKERS_JSON_BYTES,
            || ApiError::limit("trackersJson larger than 1 MiB"),
        )?;
        let hashes = if hashes_path.is_null() {
            None
        } else {
            Some(read_string(
                env,
                &hashes_path,
                "hashesPath",
                api::MAX_PATH_BYTES,
                || ApiError::argument("list path too long"),
            )?)
        };
        Ok(api::scan_open(&trackers, hashes.as_deref())?)
    })
}

/// `KorinNative.nativeHashApp(scan: Long, paths: Array<String>, budgetMs:
/// Long): String`: [`api::hash_app`], step 1 of an app scan. The APK files
/// are read by Rust from their paths; none of their bytes go through Java.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(J[Ljava/lang/String;J)Ljava/lang/String;` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeHashApp<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
    paths: JObjectArray<'local>,
    budget_ms: jlong,
) -> JString<'local> {
    entry(unowned, |env| {
        non_null(&paths, "paths")?;
        let count = paths.len(env)?;
        // At most 64 elements are read, each length-gated before it is copied.
        api::check_path_count(count)?;
        let string_class = element_class(env, jni_str!("java/lang/String"))?;
        let mut checked = Vec::with_capacity(count);
        for i in 0..count {
            checked.push(read_string_element(
                env,
                &paths,
                i,
                &string_class,
                "paths",
                api::MAX_PATH_BYTES,
                || ApiError::argument("path too long"),
            )?);
        }
        let json = api::hash_app(scan, &checked, budget_ms)?;
        Ok(env.new_string(json)?)
    })
}

/// `KorinNative.nativeAnalyzeAppFds(scan: Long, fds: IntArray, budgetMs:
/// Long, dexBudgetBytes: Long): ByteArray`: [`api::analyze_app_fds`], step 2
/// of an app scan, in the isolated analyzer. The descriptors are borrowed:
/// each is duplicated and the duplicate is read; the caller's descriptors
/// are never closed, and their offsets are never used.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(J[IJJ)[B` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeAnalyzeAppFds<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
    fds: JIntArray<'local>,
    budget_ms: jlong,
    dex_budget_bytes: jlong,
) -> JByteArray<'local> {
    entry(unowned, |env| {
        non_null(&fds, "fds")?;
        let count = fds.len(env)?;
        // At most 64 ints are copied.
        api::check_fd_count(count)?;
        let mut raw = vec![0; count];
        fds.get_region(env, 0, &mut raw)?;
        api::check_raw_fds(&raw)?;
        let borrowed: Vec<BorrowedFd<'_>> = raw
            .iter()
            // SAFETY: `BorrowedFd::borrow_raw` needs a descriptor that stays
            // open for the borrow's lifetime, which ends when this call
            // returns, and is not -1 (negatives were refused above). That is
            // the documented contract of `nativeAnalyzeAppFds` (KorinNativeApi
            // KDoc, docs/formats.md «Interfaz JNI»): the caller passes
            // descriptors it owns (`ParcelFileDescriptor.getFd()`) and keeps
            // them open until the call returns. The borrow is only ever
            // duplicated (`try_clone_to_owned`, fcntl F_DUPFD_CLOEXEC) and the
            // duplicate read; nothing here closes, reads or seeks the
            // borrowed descriptor itself. Soundness rests on that contract
            // alone; nothing here can check it. A caller bug that passes a
            // number not open in this process gets EBADF from the
            // duplication, reported as `unreadable`; one that passes a number
            // the caller does not own but that is open elsewhere in the
            // process (another component's descriptor, or a reused number)
            // is duplicated and, if it is a regular file, read.
            .map(|&fd| unsafe { BorrowedFd::borrow_raw(fd) })
            .collect();
        let reply = api::analyze_app_fds(scan, &borrowed, budget_ms, dex_budget_bytes)?;
        Ok(env.byte_array_from_slice(&reply)?)
    })
}

/// Borrows the descriptor `fd` that Kotlin passes as an `Int` for the
/// duration of one call (`nativeHashFd`, `nativeAnalyzeFileFd` and their forms
/// for a large file); a negative one is refused (`invalid fd`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn borrow_fd<'fd>(fd: jint) -> Result<BorrowedFd<'fd>, Failure> {
    if fd < 0 {
        return Err(ApiError::argument("invalid fd").into());
    }
    // SAFETY: `BorrowedFd::borrow_raw` needs a descriptor that stays open for
    // the borrow's lifetime, which ends when the native call returns (the
    // borrow never leaves it), and is not -1 (negatives refused above). That
    // is the documented contract of `nativeHashFd`, `nativeHashLargeFd`,
    // `nativeAnalyzeFileFd` and `nativeAnalyzeFilePage`
    // (KorinNativeApi KDoc, docs/formats.md «Interfaz JNI»), and of
    // `nativeListNames` and `nativeOpenName` for a folder: the caller
    // passes a descriptor it owns (`ParcelFileDescriptor.getFd()`) and keeps
    // it open until the call returns. The borrow is only ever duplicated
    // (`try_clone_to_owned`, fcntl F_DUPFD_CLOEXEC) and the duplicate read,
    // or is the folder of an `openat`; nothing here closes or seeks the borrowed descriptor itself. A caller
    // bug that passes a number not open in this process gets EBADF from the
    // duplication, reported as `unreadable`.
    Ok(unsafe { BorrowedFd::borrow_raw(fd) })
}

/// `KorinNative.nativeHashFd(scan: Long, fd: Int, budgetMs: Long): String`:
/// [`api::hash_fd`], in the app's process. The descriptor is borrowed and
/// duplicated; the caller's is never closed and its offset never moved.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JIJ)Ljava/lang/String;` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeHashFd<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
    fd: jint,
    budget_ms: jlong,
) -> JString<'local> {
    entry(unowned, |env| {
        let fd = borrow_fd(fd)?;
        let json = api::hash_fd(scan, fd, budget_ms)?;
        Ok(env.new_string(json)?)
    })
}

/// `KorinNative.nativeAnalyzeFileFd(scan: Long, fd: Int, budgetMs: Long):
/// ByteArray`: [`api::analyze_file_fd`], in the isolated analyzer. The
/// descriptor is borrowed and duplicated; the caller's is never closed and
/// its offset never used.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JIJ)[B` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeAnalyzeFileFd<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
    fd: jint,
    budget_ms: jlong,
) -> JByteArray<'local> {
    entry(unowned, |env| {
        let fd = borrow_fd(fd)?;
        let reply = api::analyze_file_fd(scan, fd, budget_ms)?;
        Ok(env.byte_array_from_slice(&reply)?)
    })
}

/// `KorinNative.nativeHashLargeFd(scan: Long, fd: Int, budgetMs: Long):
/// String`: [`api::hash_large_fd`], in the app's process. The descriptor is
/// borrowed, as in `nativeHashFd`.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JIJ)Ljava/lang/String;` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeHashLargeFd<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
    fd: jint,
    budget_ms: jlong,
) -> JString<'local> {
    entry(unowned, |env| {
        let fd = borrow_fd(fd)?;
        let json = api::hash_large_fd(scan, fd, budget_ms)?;
        Ok(env.new_string(json)?)
    })
}

/// `KorinNative.nativeAnalyzeFilePage(scan: Long, fd: Int, cursor: String,
/// pageMs: Long, budgetMs: Long): ByteArray`: [`api::analyze_file_page`], in
/// the isolated analyzer. The descriptor is borrowed, as in
/// `nativeAnalyzeFileFd`.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JILjava/lang/String;JJ)[B` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeAnalyzeFilePage<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
    fd: jint,
    cursor: JString<'local>,
    page_ms: jlong,
    budget_ms: jlong,
) -> JByteArray<'local> {
    entry(unowned, |env| {
        let fd = borrow_fd(fd)?;
        let cursor = read_cursor(env, &cursor)?;
        let reply = api::analyze_file_page(scan, fd, &cursor, page_ms, budget_ms)?;
        Ok(env.byte_array_from_slice(&reply)?)
    })
}

/// The cursor of a page: its length is checked before it is copied.
fn read_cursor(env: &Env<'_>, cursor: &JString<'_>) -> Result<String, Failure> {
    let max = korin_core::scan::pages::MAX_CURSOR_BYTES;
    read_string(env, cursor, "cursor", max, || {
        ApiError::content("invalid cursor")
    })
}

/// `KorinNative.nativeParsePage(reply: ByteArray, cursor: String): String`:
/// [`api::parse_page_reply`], in the app's process. The array length is
/// checked (at most 256 KiB) before anything is copied.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `([BLjava/lang/String;)Ljava/lang/String;` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeParsePage<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    reply: JByteArray<'local>,
    cursor: JString<'local>,
) -> JString<'local> {
    entry(unowned, |env| {
        non_null(&reply, "reply")?;
        api::check_reply_len(reply.len(env)?)?;
        let cursor = read_cursor(env, &cursor)?;
        let bytes = read_bytes(env, &reply, "reply", api::check_reply_len)?;
        Ok(env.new_string(api::parse_page_reply(&bytes, &cursor)?)?)
    })
}

/// `KorinNative.nativeListNames(dirFd: Int, all: Boolean, budgetMs: Long):
/// String`: [`api::list_names`], in the app's process. The descriptor is
/// borrowed: the folder is opened again through it.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(IZJ)Ljava/lang/String;` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeListNames<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    dir_fd: jint,
    all: jni::sys::jboolean,
    budget_ms: jlong,
) -> JString<'local> {
    entry(unowned, |env| {
        let json = api::list_names(borrow_fd(dir_fd)?, all, budget_ms)?;
        Ok(env.new_string(json)?)
    })
}

/// `KorinNative.nativeOpenName(dirFd: Int, name: String, dir: Boolean): Int`:
/// [`api::open_name`], in the app's process. The folder's descriptor is
/// borrowed; the one returned belongs to the caller, which closes it.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(ILjava/lang/String;Z)I` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeOpenName<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    dir_fd: jint,
    name: JString<'local>,
    dir: jni::sys::jboolean,
) -> jint {
    entry(unowned, |env| {
        let folder = borrow_fd(dir_fd)?;
        let max = 2 * korin_core::fs::MAX_NAME_BYTES;
        let name = read_string(env, &name, "name", max, || {
            ApiError::argument("invalid name")
        })?;
        Ok(api::open_name(folder, &name, dir)?.into_raw_fd())
    })
}

/// `KorinNative.nativeNameFindings(name: String): Int`:
/// [`api::name_findings`]. The name is measured (at most 4096 UTF-16 units)
/// before it is copied.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(Ljava/lang/String;)I` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeNameFindings<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    name: JString<'local>,
) -> jni::sys::jint {
    entry(unowned, |env| {
        // MUTF-8 takes at most 3 bytes per UTF-16 unit.
        let name = read_string_capped(
            env,
            &name,
            "name",
            api::MAX_NAME_UNITS,
            3 * api::MAX_NAME_UNITS,
            api::name_too_long,
        )?;
        Ok(api::name_findings(&name)?)
    })
}

/// `KorinNative.nativeParseAnalysis(reply: ByteArray, kind: String):
/// String`: [`api::parse_analysis`], in the app's process. The array
/// length is checked (at most 256 KiB) before anything is copied.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `([BLjava/lang/String;)Ljava/lang/String;` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeParseAnalysis<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    reply: JByteArray<'local>,
    kind: JString<'local>,
) -> JString<'local> {
    entry(unowned, |env| {
        non_null(&reply, "reply")?;
        api::check_reply_len(reply.len(env)?)?;
        let kind = read_string(env, &kind, "kind", api::MAX_REPLY_KIND_BYTES, || {
            ApiError::argument("unknown reply kind")
        })?;
        let bytes = read_bytes(env, &reply, "reply", api::check_reply_len)?;
        let json = api::parse_analysis(&bytes, &kind)?;
        Ok(env.new_string(json)?)
    })
}

/// `KorinNative.nativeAnalyzerVersion(): Int`: [`api::analyzer_version`].
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `()I` (receiver only).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeAnalyzerVersion<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> jni::sys::jint {
    entry(unowned, |_env| Ok(api::analyzer_version()))
}

/// `KorinNative.nativeMatchHashes(scan: Long, hashes: Array<ByteArray>):
/// BooleanArray`: [`api::match_hashes`], in the same order.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(J[[B)[Z` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeMatchHashes<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
    hashes: JObjectArray<'local>,
) -> JBooleanArray<'local> {
    entry(unowned, |env| {
        non_null(&hashes, "hashes")?;
        let count = hashes.len(env)?;
        // At most 200 000 elements of exactly 32 bytes are copied: 6.4 MB here, and as much again
        // in `api::match_hashes`, a peak of about 12.8 MB.
        api::check_hash_count(count)?;
        let bytes_class = element_class(env, jni_str!("[B"))?;
        let mut parsed: Vec<[u8; 32]> = Vec::with_capacity(count);
        for i in 0..count {
            let obj = array_element(env, &hashes, i, &bytes_class, "hashes")?;
            let array = env.cast_local::<JByteArray>(obj)?;
            let len = array.len(env);
            let mut raw = [0i8; 32];
            let copied = match len {
                Ok(32) => array.get_region(env, 0, &mut raw).map_err(Failure::from),
                Ok(_) => Err(ApiError::argument("hash must be 32 bytes").into()),
                Err(e) => Err(e.into()),
            };
            env.delete_local_ref(array);
            copied?;
            parsed.push(raw.map(i8::cast_unsigned));
        }
        let matched = api::match_hashes(scan, &parsed)?;
        let out = JBooleanArray::new(env, matched.len())?;
        out.set_region(env, 0, &matched)?;
        Ok(out)
    })
}

/// `KorinNative.nativeCheckOpen(configJson: String): Long`: [`api::check_open`]. The config is
/// measured (at most 1 MiB) before it is copied.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(Ljava/lang/String;)J` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeCheckOpen<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    config_json: JString<'local>,
) -> jlong {
    entry(unowned, |env| {
        let config = read_string(
            env,
            &config_json,
            "configJson",
            api::MAX_CONFIG_BYTES,
            || ApiError::limit("configJson larger than 1 MiB"),
        )?;
        Ok(api::check_open(&config)?)
    })
}

/// The text that makes `nativeCheckText` panic, only with the `jvm-test` feature: the JVM test
/// checks that a panic inside a check becomes `KorinException` of kind `internal`.
#[cfg(feature = "jvm-test")]
const JVM_TEST_PANIC: &str = "\0korin-jvm-test-panic";

/// `KorinNative.nativeCheckText(check: Long, text: String, budgetMs: Long): String`:
/// [`api::check_text`]. The text is measured before it is copied (at most 65 536 UTF-16 units
/// and 131 072 MUTF-8 bytes, which any text of at most 65 536 UTF-8 bytes fits) and decoded
/// strictly: a lone surrogate is `text is not valid UTF-16` (`content`), never U+FFFD.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JLjava/lang/String;J)Ljava/lang/String;` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeCheckText<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    check: jlong,
    text: JString<'local>,
    budget_ms: jlong,
) -> JString<'local> {
    entry(unowned, |env| {
        let text = read_text(
            env,
            &text,
            "text",
            api::MAX_CHECK_TEXT_BYTES,
            2 * api::MAX_CHECK_TEXT_BYTES,
            || ApiError::limit("text longer than 64 KiB"),
            || ApiError::content("text is not valid UTF-16"),
        )?;
        #[cfg(feature = "jvm-test")]
        assert_ne!(text, JVM_TEST_PANIC, "forced panic for the jvm-test");
        Ok(env.new_string(api::check_text(check, &text, budget_ms)?)?)
    })
}

/// `KorinNative.nativeCheckQr(check: Long, payload: String, budgetMs: Long): String`:
/// [`api::check_qr`]. The content is measured (at most 4 096 UTF-16 units and 8 192 MUTF-8
/// bytes) and decoded strictly, like [`nativeCheckText`](Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeCheckText):
/// a lone surrogate is `QR content is not valid UTF-16` (`content`).
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JLjava/lang/String;J)Ljava/lang/String;` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeCheckQr<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    check: jlong,
    payload: JString<'local>,
    budget_ms: jlong,
) -> JString<'local> {
    entry(unowned, |env| {
        let payload = read_text(
            env,
            &payload,
            "payload",
            api::MAX_CHECK_QR_BYTES,
            2 * api::MAX_CHECK_QR_BYTES,
            || ApiError::limit("QR content longer than 4 KiB"),
            || ApiError::content("QR content is not valid UTF-16"),
        )?;
        Ok(env.new_string(api::check_qr(check, &payload, budget_ms)?)?)
    })
}

/// `KorinNative.nativeCheckClose(check: Long)`: idempotent for a known id.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(J)V` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeCheckClose<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    check: jlong,
) {
    entry(unowned, |_env| {
        api::check_close(check)?;
        Ok(())
    });
}

/// `KorinNative.nativeScanClose(scan: Long)`: idempotent for a known id.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(J)V` (receiver first).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeScanClose<'local>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    scan: jlong,
) {
    entry(unowned, |_env| {
        api::scan_close(scan)?;
        Ok(())
    });
}

/// Takes ownership of the tun descriptor handed over by Kotlin.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn take_tun_fd(fd: jint) -> Result<OwnedFd, Failure> {
    if fd < 0 {
        return Err(ApiError::argument("invalid tun fd").into());
    }
    // SAFETY: `OwnedFd::from_raw_fd` needs an open descriptor that nobody
    // else owns (and not -1, excluded above). That is the documented contract
    // of `nativeFilterStart` / `nativePassthroughStart` (KorinNativeApi KDoc,
    // docs/formats.md): Kotlin calls `ParcelFileDescriptor.detachFd()` and
    // passes the result, giving up ownership; it never uses or closes that
    // descriptor again. From here exactly one `OwnedFd` owns it and closes it
    // once (see the crate docs, «File descriptors»).
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `KorinNative.nativeFilterStart(tunFd: Int, configJson: String): Long`.
/// Takes ownership of `tunFd` (closed on any error) and returns the filter id.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(ILjava/lang/String;)J` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeFilterStart<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    tun_fd: jint,
    config_json: JString<'local>,
) -> jlong {
    entry(unowned, |env| {
        // First: from here on any early return closes the descriptor.
        let tun = take_tun_fd(tun_fd)?;
        let config = read_string(
            env,
            &config_json,
            "configJson",
            api::MAX_CONFIG_BYTES,
            || ApiError::limit("configJson larger than 1 MiB"),
        )?;
        Ok(api::filter_start(tun, &config)?)
    })
}

/// `KorinNative.nativePassthroughStart(tunFd: Int, upstreamJson: String):
/// Long`. Same ownership rules as `nativeFilterStart`.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(ILjava/lang/String;)J` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativePassthroughStart<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    tun_fd: jint,
    upstream_json: JString<'local>,
) -> jlong {
    entry(unowned, |env| {
        let tun = take_tun_fd(tun_fd)?;
        let upstream = read_string(
            env,
            &upstream_json,
            "upstreamJson",
            api::MAX_CONFIG_BYTES,
            || ApiError::limit("upstreamJson larger than 1 MiB"),
        )?;
        Ok(api::passthrough_start(tun, &upstream)?)
    })
}

/// `KorinNative.nativeFilterUpdate(handle: Long, configJson: String)`.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JLjava/lang/String;)V` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeFilterUpdate<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    config_json: JString<'local>,
) {
    entry(unowned, |env| {
        let config = read_string(
            env,
            &config_json,
            "configJson",
            api::MAX_CONFIG_BYTES,
            || ApiError::limit("configJson larger than 1 MiB"),
        )?;
        api::filter_update(handle, &config)?;
        Ok(())
    });
}

/// `KorinNative.nativeFilterPollEvents(handle: Long, max: Int): String`.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(JI)Ljava/lang/String;` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeFilterPollEvents<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    max: jint,
) -> JString<'local> {
    entry(unowned, |env| {
        let json = api::filter_poll_events(handle, max)?;
        Ok(env.new_string(json)?)
    })
}

/// `KorinNative.nativeFilterStatus(handle: Long): Int` (0 running, 1
/// stopped, 2 failed).
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(J)I` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeFilterStatus<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> jint {
    entry(unowned, |_env| Ok(api::filter_status(handle)?))
}

/// `KorinNative.nativeFilterStop(handle: Long)`: idempotent for a known id.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `(J)V` (receiver first).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeFilterStop<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) {
    entry(unowned, |_env| {
        api::filter_stop(handle)?;
        Ok(())
    });
}

/// `KorinNative.nativeHeapLiveBytes(): Long`: bytes allocated through the Rust
/// heap of this library right now (`heap::live_bytes`); `-1` without the
/// `heap-stats` feature.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `()J` (receiver only).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeHeapLiveBytes<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> jlong {
    entry(unowned, |_env| Ok(heap_figure(HeapFigure::Live)))
}

/// `KorinNative.nativeHeapTakePeakBytes(): Long`: the highest live bytes since
/// the previous call; the peak restarts from the current live bytes
/// (`heap::take_peak_bytes`); `-1` without the `heap-stats` feature.
// SAFETY (`no_mangle`): unique project-owned JNI symbol; signature matches
// `()J` (receiver only).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_egt17baa_egtkorin_core_KorinNative_nativeHeapTakePeakBytes<
    'local,
>(
    unowned: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> jlong {
    entry(unowned, |_env| Ok(heap_figure(HeapFigure::TakePeak)))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
enum HeapFigure {
    Live,
    TakePeak,
}

/// The figure, or `-1` without the `heap-stats` feature (release and prueba).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn heap_figure(which: HeapFigure) -> jlong {
    #[cfg(feature = "heap-stats")]
    {
        let n = match which {
            HeapFigure::Live => heap::live_bytes(),
            HeapFigure::TakePeak => heap::take_peak_bytes(),
        };
        jlong::try_from(n).unwrap_or(jlong::MAX)
    }
    #[cfg(not(feature = "heap-stats"))]
    {
        let _ = which;
        -1
    }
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
