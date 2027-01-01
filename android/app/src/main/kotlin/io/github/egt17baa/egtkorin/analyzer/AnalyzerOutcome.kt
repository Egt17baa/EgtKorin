// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.os.ParcelFileDescriptor

/**
 * How one call to the isolated analyzer ended (spec Plan 5b §5.1, §5.12). Only [Reply] carries data, and that data is
 * untrusted: the caller validates it with `nativeParseAnalysis` (`nativeParsePage`) before reading it.
 */
sealed interface AnalyzerOutcome {
    /** The analyzer answered with [bytes] (at most 256 KiB once validated). */
    class Reply(
        val bytes: ByteArray,
    ) : AnalyzerOutcome

    /** The analyzer process died during the call (`DeadObjectException`, or its binder died): `analyzer_died`. */
    data object Died : AnalyzerOutcome

    /** No answer within the budget plus the client's margin; the client unbound it: `analyzer_timeout`. */
    data object TimedOut : AnalyzerOutcome

    /**
     * The analyzer could not be used: the binding was refused or never connected, the protocol differs, the service
     * refused the call, three such failures in a row closed binding for a while, the arguments were out of range or a
     * descriptor was not read-only (refused before binding), or [Analyzer.release] stopped the call. Nothing was
     * analysed.
     */
    data object Unavailable : AnalyzerOutcome
}

/**
 * The isolated analyzer, as the app sees it (the queues of Plan 5b). One call at a time; every call suspends off the
 * main thread and never throws for anything the analyzer does: the result is an [AnalyzerOutcome]. The descriptors
 * stay the caller's: it opens them read-only, and closes them after the call.
 */
interface Analyzer {
    /** One file, within [budgetMs] (1 to 600 000). */
    suspend fun analyzeFile(
        fd: ParcelFileDescriptor,
        budgetMs: Long,
    ): AnalyzerOutcome

    /**
     * One page of a large file, from [cursor] (`""`, then the last page's `next`), of about [pageMs] and within
     * [budgetMs], what is left of the file's time (1 to 900 000). Only the isolated analyzer reads in pages: this
     * default reads nothing.
     */
    suspend fun analyzeFilePage(
        fd: ParcelFileDescriptor,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): AnalyzerOutcome = AnalyzerOutcome.Unavailable

    /** The trackers of one app: its APK files [fds] (1 to 64), what is left of its [budgetMs] and [dexBudgetBytes]. */
    suspend fun analyzeAppFiles(
        fds: List<ParcelFileDescriptor>,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): AnalyzerOutcome

    /**
     * As [analyzeAppFiles], for an app's budget that is running (spec Plan 5b §5.11, one clock per app): [remainingMs]
     * is read once the analyzer is bound and its version checked, so the time that took is not given to the call.
     * Nothing left ⇒ [AnalyzerOutcome.TimedOut] without a call. This default reads it once, before the call.
     */
    suspend fun analyzeAppFilesWithin(
        fds: List<ParcelFileDescriptor>,
        remainingMs: () -> Long,
        dexBudgetBytes: Long,
    ): AnalyzerOutcome {
        val ms = remainingMs()
        return if (ms <= 0) AnalyzerOutcome.TimedOut else analyzeAppFiles(fds, ms, dexBudgetBytes)
    }

    /**
     * Unbinds the analyzer now, which ends its process: «Pausar» calls it
     * (spec §5.11, §6: «Pausar» no espera a una llamada). It never waits for a call: a call in progress returns at once
     * as [AnalyzerOutcome.Unavailable], which means "not analysed, because of the release" (the caller that released
     * knows it, and re-queues the item; it is not counted against the analyzer). The next call binds again.
     */
    fun release()

    /**
     * Unbinds the analyzer only if no call is in progress, and never stops one (Task 16 (2), carried in Task 19): the
     * file queue calls it when it goes idle, so a call of the app queue that shares the analyzer goes on. The next
     * call binds again on demand.
     */
    fun releaseIfIdle() = Unit
}
