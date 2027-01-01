// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

import java.io.File
import java.io.IOException

/**
 * The engine's `ANALYZER_VERSION` that fake analyzer replies carry: the only copy in the tests, checked against the
 * engine itself by KorinNativeHostTest, so a bump in core/ fails there first and is changed here once.
 */
const val ENGINE_ANALYZER_VERSION = 6

/**
 * Base for test doubles of [KorinNativeApi] that only exercise manifest and list checks: every
 * filter and app-scan entry point fails loudly, so a test that reaches one by mistake does not pass
 * silently. [nativeCheckListFileAt] reads the file and defers to the double's [nativeCheckListFile],
 * as the engine applies the same check to both.
 */
abstract class NoFilterNative : KorinNativeApi {
    private fun unused(): Nothing = throw UnsupportedOperationException("not used by this test")

    override fun nativeCheckListFileAt(
        sha256Hex: String,
        size: Long,
        path: String,
    ) {
        val bytes =
            try {
                File(path).readBytes()
            } catch (_: IOException) {
                throw KorinException("cannot read list")
            }
        nativeCheckListFile(sha256Hex, size, bytes)
    }

    override fun nativeValidateListFile(
        kind: String,
        path: String,
    ): Unit = unused()

    override fun nativeFilterStart(
        tunFd: Int,
        configJson: String,
    ): Long = unused()

    override fun nativePassthroughStart(
        tunFd: Int,
        upstreamJson: String,
    ): Long = unused()

    override fun nativeFilterUpdate(
        handle: Long,
        configJson: String,
    ): Unit = unused()

    override fun nativeFilterPollEvents(
        handle: Long,
        max: Int,
    ): String = unused()

    override fun nativeFilterStatus(handle: Long): Int = unused()

    override fun nativeFilterStop(handle: Long): Unit = unused()

    override fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long = unused()

    override fun nativeHashApp(
        scan: Long,
        paths: Array<String>,
        budgetMs: Long,
    ): String = unused()

    override fun nativeAnalyzeAppFds(
        scan: Long,
        fds: IntArray,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): ByteArray = unused()

    override fun nativeHashFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String = unused()

    override fun nativeAnalyzeFileFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): ByteArray = unused()

    override fun nativeListNames(
        dirFd: Int,
        all: Boolean,
        budgetMs: Long,
    ): String = unused()

    override fun nativeOpenName(
        dirFd: Int,
        name: String,
        dir: Boolean,
    ): Int = unused()

    override fun nativeHashLargeFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String = unused()

    override fun nativeAnalyzeFilePage(
        scan: Long,
        fd: Int,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): ByteArray = unused()

    override fun nativeParsePage(
        reply: ByteArray,
        cursor: String,
    ): String = unused()

    override fun nativeNameFindings(name: String): Int = unused()

    override fun nativeParseAnalysis(
        reply: ByteArray,
        kind: String,
    ): String = unused()

    override fun nativeAnalyzerVersion(): Int = unused()

    override fun nativeMatchHashes(
        scan: Long,
        hashes: Array<ByteArray>,
    ): BooleanArray = unused()

    override fun nativeScanClose(scan: Long): Unit = unused()

    override fun nativeCheckOpen(configJson: String): Long = unused()

    override fun nativeCheckText(
        check: Long,
        text: String,
        budgetMs: Long,
    ): String = unused()

    override fun nativeCheckQr(
        check: Long,
        payload: String,
        budgetMs: Long,
    ): String = unused()

    override fun nativeCheckClose(check: Long): Unit = unused()
}
