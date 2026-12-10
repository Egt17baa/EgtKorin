// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

/**
 * What the app needs from the native engine, so production code can use [KorinNative] and tests a
 * double. Methods throw [KorinException] on every failure. Contract and limits: docs/formats.md,
 * "Interfaz JNI".
 */
@Suppress("TooManyFunctions") // One function per native entry point.
interface KorinNativeApi {
    /** True when `libkorin_jni.so` is loaded (and so the other methods can be called). */
    fun isEngineAvailable(): Boolean

    /**
     * Verifies the Ed25519 signature of [manifest] against a set of 1 to 8 public keys (64
     * lowercase hex characters each; valid if any of them verifies) and returns the manifest info
     * as JSON. A JSON error in the signed manifest is reported as the fixed `invalid manifest JSON`.
     */
    fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String

    /** Returns normally only if [bytes] has exactly [size] bytes and the SHA-256 [sha256Hex]. */
    fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    )

    /**
     * Same check as [nativeCheckListFile] (same order and messages), but the file is read by the
     * engine from the absolute [path] in 64 KiB chunks, never loaded into the Java heap. At most
     * 64 MiB; the path must name a regular file. Reads the file: call it off the main thread.
     *
     * Two message prefixes mean the file could not be read, not that it is wrong, and
     * `lists.checkListAt` depends on them to report a storage failure instead of a bad file:
     * `cannot read list …` (it cannot be opened, or is not a regular file) and `read error: …` (a
     * read failed after the open). Every other message (size or hash mismatch, bad arguments)
     * means the file does not match.
     */
    fun nativeCheckListFileAt(
        sha256Hex: String,
        size: Long,
        path: String,
    )

    /**
     * Loads the list file at the absolute [path] exactly as the filter would and discards it:
     * [kind] `ads`, `trackers`, `phishing` or `malware` is a KFL2 domain set, `hashes` a KHS1 hash
     * set. At most 64 MiB. Returns normally only if it loads. Reads the file: call it off the main
     * thread.
     */
    fun nativeValidateListFile(
        kind: String,
        path: String,
    )

    /**
     * Starts the DNS filter on the tun descriptor [tunFd] with [configJson] (at most 1 MiB) and
     * returns its handle (> 0).
     *
     * **Ownership of [tunFd] passes to the native side on every call, success or failure**: pass
     * `ParcelFileDescriptor.detachFd()` and never use or close that descriptor again. On any error
     * the native side closes it before throwing; on success the filter thread closes it when it
     * stops. Only a negative [tunFd] is refused without closing anything. Reads every list file
     * (up to 64 MiB each): call it off the main thread.
     */
    fun nativeFilterStart(
        tunFd: Int,
        configJson: String,
    ): Long

    /**
     * Starts the unfiltered pass-through fallback on [tunFd] with [upstreamJson], a JSON array of
     * 1 to 4 `"ip:53"` resolvers (at most 1 MiB). Same ownership rules as [nativeFilterStart].
     */
    fun nativePassthroughStart(
        tunFd: Int,
        upstreamJson: String,
    ): Long

    /**
     * Reloads lists, allowlist and configuration of a running filter without cutting the tunnel.
     * A pass-through handle has no engine to reload: it throws `filter is a pass-through`.
     * On any error (thrown) the filter keeps running with its previous engine and configuration.
     * Reads every list file: call it off the main thread.
     */
    fun nativeFilterUpdate(
        handle: Long,
        configJson: String,
    )

    /**
     * Takes up to [max] (≥ 0, capped at 1024) block events as JSON:
     * `{"dropped":n,"events":[{"t":ms,"domain":"…","category":"ads|trackers|phishing|malware",
     * "src":"ip:port","dst":"ip:port"}]}`. A stopped filter returns no events.
     */
    fun nativeFilterPollEvents(
        handle: Long,
        max: Int,
    ): String

    /** 0 running, 1 stopped, 2 failed (the thread ended abnormally: stop it and restart). */
    fun nativeFilterStatus(handle: Long): Int

    /**
     * Stops the filter and closes its tun descriptor. Stopping a stopped handle does nothing. Only
     * the call that actually stops the filter waits for its thread to end: a concurrent second call
     * on the same handle returns at once, possibly before the descriptor is closed.
     */
    fun nativeFilterStop(handle: Long)

    /**
     * Opens an app scan context and returns its handle (> 0): validates [trackersJson] (the
     * `trackers.json` asset, at most 1 MiB, format and licence of docs/formats.md) and loads the
     * KHS1 list at the absolute [hashesPath] (at most 64 MiB), or none if it is null. At most 4
     * contexts are open at once (`too many scan contexts`). Reads the hash list: call it off the
     * main thread.
     */
    fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long

    /**
     * Scans one app's APK files (base and splits: 1 to 64 absolute [paths], each at most 4096
     * bytes) from their paths, with the context [scan], and returns the result as JSON (docs/formats.md,
     * "Análisis de apps"):
     * `{"hashes":true,"files":[{"sha256":"<64 hex>"|null,"size":n,"known":false,"issue":null|"<code>"}],
     * "trackers":["id"],"tracker_issues":["<code>"]}`, `files` in the order of [paths]. With
     * [fullAnalysis] false only the hashes are computed (no DEX is read): `trackers` and
     * `tracker_issues` are empty. A file that cannot be read is reported in `files`, not thrown.
     * Blocks for at most about 90 s plus one DEX: the deadline is checked before every 64 KiB of a
     * hash, so a file still being hashed at 90 s is reported with `time_limit` and no hash. Call it
     * off the main thread.
     */
    fun nativeScanApp(
        scan: Long,
        paths: Array<String>,
        fullAnalysis: Boolean,
    ): String

    /**
     * Whether each of [hashes] (32 bytes each, at most 200 000) is in the context's hash list, in
     * the same order: stored hashes re-matched against a new list without reading any APK again.
     * Throws `scan has no hash list` for a context opened without one. Call it off the main thread.
     */
    fun nativeMatchHashes(
        scan: Long,
        hashes: Array<ByteArray>,
    ): BooleanArray

    /**
     * Closes the scan context. Closing a closed handle does nothing; a scan still running on it
     * finishes first. An id never handed out throws `unknown scan handle`.
     */
    fun nativeScanClose(scan: Long)
}
