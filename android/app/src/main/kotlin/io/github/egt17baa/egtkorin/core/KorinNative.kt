// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

/**
 * Raw JNI entry points of `libkorin_jni.so` (contract: docs/formats.md, "Interfaz JNI").
 * No `@JvmStatic`: these are instance methods of the singleton, as the native symbols expect.
 * Call [NativeLoader.ensureLoaded] first. Every failure is a [KorinException]. Filter handles are
 * plain ids kept in a registry on the native side (never pointers); an unknown id throws
 * `KorinException("unknown filter handle")`; app scan contexts are kept the same way
 * (`unknown scan handle`). Every call may block: call them off the main thread.
 */
@Suppress("TooManyFunctions") // One external fun per native entry point.
object KorinNative : KorinNativeApi {
    /** The process's single loader; `AppGraph.nativeLoader` hands out this same instance. */
    val loader = NativeLoader()

    override fun isEngineAvailable(): Boolean = loader.ensureLoaded().isSuccess

    external fun nativeVersion(): String

    external override fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String

    external override fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    )

    external override fun nativeCheckListFileAt(
        sha256Hex: String,
        size: Long,
        path: String,
    )

    external override fun nativeValidateListFile(
        kind: String,
        path: String,
    )

    external override fun nativeFilterStart(
        tunFd: Int,
        configJson: String,
    ): Long

    external override fun nativePassthroughStart(
        tunFd: Int,
        upstreamJson: String,
    ): Long

    external override fun nativeFilterUpdate(
        handle: Long,
        configJson: String,
    )

    external override fun nativeFilterPollEvents(
        handle: Long,
        max: Int,
    ): String

    external override fun nativeFilterStatus(handle: Long): Int

    external override fun nativeFilterStop(handle: Long)

    external override fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long

    external override fun nativeHashApp(
        scan: Long,
        paths: Array<String>,
        budgetMs: Long,
    ): String

    external override fun nativeAnalyzeAppFds(
        scan: Long,
        fds: IntArray,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): ByteArray

    external override fun nativeHashFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String

    external override fun nativeAnalyzeFileFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): ByteArray

    external override fun nativeListNames(
        dirFd: Int,
        all: Boolean,
        budgetMs: Long,
    ): String

    external override fun nativeOpenName(
        dirFd: Int,
        name: String,
        dir: Boolean,
    ): Int

    external override fun nativeHashLargeFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String

    external override fun nativeAnalyzeFilePage(
        scan: Long,
        fd: Int,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): ByteArray

    external override fun nativeParsePage(
        reply: ByteArray,
        cursor: String,
    ): String

    external override fun nativeNameFindings(name: String): Int

    external override fun nativeParseAnalysis(
        reply: ByteArray,
        kind: String,
    ): String

    external override fun nativeAnalyzerVersion(): Int

    external override fun nativeMatchHashes(
        scan: Long,
        hashes: Array<ByteArray>,
    ): BooleanArray

    external override fun nativeScanClose(scan: Long)

    external override fun nativeCheckOpen(configJson: String): Long

    external override fun nativeCheckText(
        check: Long,
        text: String,
        budgetMs: Long,
    ): String

    external override fun nativeCheckQr(
        check: Long,
        payload: String,
        budgetMs: Long,
    ): String

    external override fun nativeCheckClose(check: Long)

    /**
     * Bytes allocated through the engine library's Rust heap right now (its counting allocator), or -1:
     * only the debug build's library has the counter (cargo feature `heap-stats`), never release or prueba.
     */
    external fun nativeHeapLiveBytes(): Long

    /** The highest [nativeHeapLiveBytes] since the previous call (the peak restarts from the live bytes), or -1. */
    external fun nativeHeapTakePeakBytes(): Long
}
