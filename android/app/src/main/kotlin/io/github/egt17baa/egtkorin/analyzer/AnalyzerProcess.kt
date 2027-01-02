// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.os.Process
import io.github.egt17baa.egtkorin.safeLog

/**
 * Version of the AIDL contract (`IFileAnalyzer`), which `protocolVersion()` reports: the client refuses a service that
 * reports another one. 2 since Plan 5c Task 21 (`decodeQr`), 3 since large files are read in pages (`analyzeFilePage`),
 * 4 since the person chooses among several QR codes (`decodeQr`).
 * Not the engine's `ANALYZER_VERSION` (unchanged, so no stored file is read again) nor the reply's format
 * ([ANALYZER_REPLY_VERSION]).
 */
const val ANALYZER_PROTOCOL = 4

/**
 * The `"v"` of the analyzer's file and app replies: equal to the engine's `scan::reply::PROTOCOL_VERSION`
 * (`core/crates/korin-core/src/scan/reply.rs`; KorinNativeHostTest checks it against the real library). It matched
 * [ANALYZER_PROTOCOL] by chance until Task 21; the reply's format did not change.
 */
const val ANALYZER_REPLY_VERSION = 1

/** The longest cursor of a page, in bytes (docs/formats.md, `next`). */
const val MAX_CURSOR_BYTES = 400

/** What one page may take, in ms. */
val PAGE_MS = 1L..600_000L

/** What is left of a large file's 15 minutes, in ms. */
val FILE_BUDGET_MS = 1L..900_000L

/**
 * Runs [call] with this thread at background priority, so that the work of a large file gives way to all the rest. If
 * the priority cannot be changed it runs all the same.
 */
internal inline fun <T> atLowPriority(call: () -> T): T {
    val before = threadPriority(Process.THREAD_PRIORITY_BACKGROUND)
    try {
        return call()
    } finally {
        before?.let(::threadPriority)
    }
}

/** Gives this thread [priority]; the one it had, or null if it was not changed. */
@Suppress("TooGenericExceptionCaught") // A priority is a courtesy: it never stops the work.
internal fun threadPriority(priority: Int): Int? =
    try {
        Process.getThreadPriority(0).also { Process.setThreadPriority(priority) }
    } catch (e: RuntimeException) {
        safeLog("analyzer: thread priority not changed", e)
        null
    }

/**
 * True in the isolated `:analyzer` process, the only isolated process of this app (`FileAnalyzerService`): Android says
 * so ([Process.isIsolated]), from the uid's app id in every user, so a secondary user's isolated uid counts too [N16].
 */
fun isAnalyzerProcess(): Boolean = Process.isIsolated()
