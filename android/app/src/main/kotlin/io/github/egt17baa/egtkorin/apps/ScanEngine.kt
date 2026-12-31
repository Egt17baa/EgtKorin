// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.safeLog
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One APK file of an app as the engine saw it. [sha256] is the engine's lowercase hex, kept verbatim; it is null
 * exactly when [issue] (a `ScanIssue` code of korin-core, unknown codes included) says why the file was not hashed.
 */
data class FileScan(
    val sha256: String?,
    val size: Long,
    val known: Boolean,
    val issue: String?,
)

/**
 * The result of an app scan (docs/formats.md, «Análisis de apps»): [files] in the order of the paths, [trackers] the
 * tracker ids found, [trackerIssues] why the tracker phase stopped short (empty when it did not). [ScanSession.hash]
 * fills only [hashesLoaded] and [files]: the tracker step runs in the isolated analyzer (Plan 5b).
 */
data class NativeScan(
    val hashesLoaded: Boolean,
    val files: List<FileScan>,
    val trackers: List<String>,
    val trackerIssues: List<String>,
)

/**
 * A failure of the scan engine that already knows its [ScanFailure]. Turn any exception of [ScanEngine.open] or
 * [ScanSession] into a failure with [failureOf].
 */
class ScanEngineException(
    val failure: ScanFailure,
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

/**
 * An open scan context: one per batch of apps, always closed with `use {}` (success, error or cancellation). Closing
 * twice is harmless and close never throws. Every call blocks: call it off the main thread.
 */
interface ScanSession : AutoCloseable {
    /**
     * Step 1 of an app scan: the hashes of one app's APK files (base and splits, 1 to 64 absolute paths), with
     * [budgetMs] (1 to 600 000) of what is left of the app's time. No file is read as a ZIP: the result has no
     * trackers and no tracker issues. A file that cannot be read is reported in the result, not thrown. Throws
     * [ScanEngineException] (no paths ⇒ `PACKAGE_UNREADABLE`, malformed result or closed session ⇒ `ENGINE_ERROR`,
     * library not linked ⇒ `ENGINE_UNAVAILABLE`) or [KorinException] (any error of the engine, a budget out of range
     * included).
     */
    fun hash(
        paths: List<String>,
        budgetMs: Long,
    ): NativeScan

    /**
     * Whether each of [hashes] (32 raw bytes each) is in the hash list, in the same order, without reading any APK.
     * Throws like [hash].
     */
    fun match(hashes: List<ByteArray>): BooleanArray

    override fun close()
}

/**
 * Opens [ScanSession]s. [open] throws [ScanEngineException] (engine not loaded, or its SHA-256 failing its known
 * answers ⇒ `ENGINE_UNAVAILABLE`, no hash list ⇒ `NO_HASH_LIST`), [KorinException] (the engine refused, e.g. too
 * many open contexts) or [IOException] (the tracker signatures could not be read). Callers catch `Exception`, keep
 * cancellation apart, and map it with [failureOf].
 */
fun interface ScanEngine {
    fun open(): ScanSession
}

/**
 * The [ScanEngine] of the Rust engine. [hashesFile] gives the active `hashes` list (`ActiveLists.files["hashes"]`), or
 * null if there is none. Every [open] first checks the engine's SHA-256 ([sha256SelfCheck]) and opens no context when
 * it fails: a wrong hash backend on this CPU must not decide that a file matches, or does not match, the list.
 * [opening] runs the call that asks for a context: the malware list goes first, so its engine opens inside
 * [StalkerwareMatcher.givingWay].
 */
class NativeScanEngine(
    private val native: KorinNativeApi,
    private val trackers: TrackerSignatures,
    private val opening: (() -> Long) -> Long = { open -> open() },
    private val hashesFile: () -> File?,
) : ScanEngine {
    override fun open(): ScanSession {
        if (!native.isEngineAvailable()) throw ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "engine not loaded")
        if (!linked { sha256SelfCheck(native) }) {
            throw ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "engine SHA-256 self-check failed")
        }
        val hashes =
            hashesFile()?.takeIf { it.isFile }
                ?: throw ScanEngineException(ScanFailure.NO_HASH_LIST, "no hash list")
        val json = trackers.json()
        val handle = linked { opening { native.nativeScanOpen(json, hashes.absolutePath) } }
        return NativeScanSession(native, handle)
    }
}

/**
 * The failure a scan engine exception stands for: its own for [ScanEngineException], `ENGINE_UNAVAILABLE` for a
 * library or class that is not linked (any [LinkageError]), `ENGINE_ERROR` for anything else ([KorinException] of
 * any kind, [io.github.egt17baa.egtkorin.core.KorinErrorKind.MEMORY] included (spec 5b §6), [IOException], …).
 */
fun failureOf(error: Throwable): ScanFailure =
    when (error) {
        is ScanEngineException -> error.failure
        is LinkageError -> ScanFailure.ENGINE_UNAVAILABLE
        else -> ScanFailure.ENGINE_ERROR
    }

/** FIPS 180-4's two-block SHA-256 example: 56 ASCII bytes and their digest. */
private const val SELF_CHECK_MESSAGE = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
private const val SELF_CHECK_SHA256 = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"

/**
 * The engine's SHA-256 against a known answer, through `nativeCheckListFile` (the same `sha2` backend as the scan, on
 * this device's CPU, with no JNI entry of its own): it must accept the right digest and refuse the same digest with its
 * last digit changed. Only a [KorinException] counts as a refusal; any other error (a missing symbol included)
 * reaches the caller.
 */
internal fun sha256SelfCheck(native: KorinNativeApi): Boolean {
    val message = SELF_CHECK_MESSAGE.toByteArray(Charsets.US_ASCII)
    val wrong = SELF_CHECK_SHA256.dropLast(1) + if (SELF_CHECK_SHA256.last() == '0') '1' else '0'
    return native.accepts(SELF_CHECK_SHA256, message) && !native.accepts(wrong, message)
}

private fun KorinNativeApi.accepts(
    sha256Hex: String,
    bytes: ByteArray,
): Boolean =
    try {
        nativeCheckListFile(sha256Hex, bytes.size.toLong(), bytes)
        true
    } catch (_: KorinException) {
        false
    }

/** Runs a native call, reporting a missing native symbol as `ENGINE_UNAVAILABLE` instead of an [Error]. */
private inline fun <T> linked(call: () -> T): T =
    try {
        call()
    } catch (e: UnsatisfiedLinkError) {
        throw ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "engine not linked", e)
    }

private class NativeScanSession(
    private val native: KorinNativeApi,
    private val handle: Long,
) : ScanSession {
    private val closed = AtomicBoolean(false)

    private fun ensureOpen() {
        if (closed.get()) throw ScanEngineException(ScanFailure.ENGINE_ERROR, "scan session closed")
    }

    override fun hash(
        paths: List<String>,
        budgetMs: Long,
    ): NativeScan {
        ensureOpen()
        if (paths.isEmpty()) throw ScanEngineException(ScanFailure.PACKAGE_UNREADABLE, "no APK paths")
        val json = linked { native.nativeHashApp(handle, paths.toTypedArray(), budgetMs) }
        return try {
            NativeScanJson.parse(json, paths.size)
        } catch (e: JsonException) {
            throw ScanEngineException(ScanFailure.ENGINE_ERROR, "malformed scan result: ${e.message}", e)
        }
    }

    override fun match(hashes: List<ByteArray>): BooleanArray {
        ensureOpen()
        val out = BooleanArray(hashes.size)
        var start = 0
        while (start < hashes.size) {
            val batch = hashes.subList(start, minOf(start + MAX_MATCH_HASHES, hashes.size))
            val found = linked { native.nativeMatchHashes(handle, batch.toTypedArray()) }
            if (found.size != batch.size) throw ScanEngineException(ScanFailure.ENGINE_ERROR, "match result size")
            found.copyInto(out, start)
            start += batch.size
        }
        return out
    }

    @Suppress("TooGenericExceptionCaught") // Closing must never mask a result or crash the app.
    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try {
            native.nativeScanClose(handle)
        } catch (e: RuntimeException) {
            safeLog("closing scan context failed", e)
        } catch (e: UnsatisfiedLinkError) {
            safeLog("closing scan context failed", e)
        }
    }

    private companion object {
        /** The most hashes `nativeMatchHashes` takes in one call. */
        const val MAX_MATCH_HASHES = 200_000
    }
}

/**
 * Strict reader of the `nativeHashApp` JSON: exact fields (no tracker field: the hash step has none), exact types, and
 * the engine's own invariants.
 */
private object NativeScanJson {
    private val SCAN_KEYS = setOf("hashes", "files")
    private val FILE_KEYS = setOf("sha256", "size", "known", "issue")
    private val SHA256_HEX = Regex("[0-9a-f]{64}")

    private fun ensure(
        ok: Boolean,
        what: String,
    ) {
        if (!ok) throw JsonException(what)
    }

    fun parse(
        json: String,
        pathCount: Int,
    ): NativeScan {
        val root = MiniJson.parse(json)
        ensure(root is Map<*, *> && root.keys == SCAN_KEYS, "scan fields")
        root as Map<*, *>
        val hashes = root["hashes"]
        ensure(hashes is Boolean, "hashes")
        hashes as Boolean
        val files = list(root["files"], "files").map { file(it, hashes) }
        ensure(files.size == pathCount, "${files.size} results for $pathCount paths")
        return NativeScan(hashes, files, emptyList(), emptyList())
    }

    private fun file(
        value: Any?,
        hashesLoaded: Boolean,
    ): FileScan {
        ensure(value is Map<*, *> && value.keys == FILE_KEYS, "file fields")
        value as Map<*, *>
        val sha = optionalString(value["sha256"], "sha256")
        ensure(sha == null || SHA256_HEX.matches(sha), "sha256")
        val size = value["size"]
        ensure(size is Long && size >= 0, "size")
        val known = value["known"]
        ensure(known is Boolean, "known")
        val issue = optionalString(value["issue"], "issue")
        // korin-core: no hash exactly when there is an issue, and only a hash in a loaded list can be known.
        ensure((sha == null) == (issue != null), "sha256 and issue disagree")
        ensure(known == false || (sha != null && hashesLoaded), "known without a hash")
        return FileScan(sha, size as Long, known as Boolean, issue)
    }

    private fun optionalString(
        value: Any?,
        what: String,
    ): String? {
        ensure(value == null || value is String, what)
        return value as String?
    }

    private fun list(
        value: Any?,
        what: String,
    ): List<*> {
        ensure(value is List<*>, what)
        return value as List<*>
    }
}
