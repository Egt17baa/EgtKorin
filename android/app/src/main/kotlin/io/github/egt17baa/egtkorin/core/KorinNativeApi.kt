// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

/**
 * What the app needs from the native engine, so production code can use [KorinNative] and tests a
 * double. Methods throw [KorinException] on every failure. Contract and limits: docs/formats.md,
 * "Interfaz JNI".
 */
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
}
