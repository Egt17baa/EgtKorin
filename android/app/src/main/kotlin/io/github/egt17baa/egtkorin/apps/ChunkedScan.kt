// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

private const val MAX_PATHS_PER_CALL = 64
private const val ISSUE_TIME_LIMIT = "time_limit"

/**
 * The hash step ([ScanSession.hash]) of one app's [paths]: calls of at most 64 paths, in order, each with what is left
 * of the app's [budget] (one budget for every call, Plan 5b §5.11); the files are concatenated in the order of the
 * paths. With no time left the engine is not called [S4]: every file not hashed yet gets `time_limit`. Each call is
 * caught on its own: when one throws (or the session cannot open) the scan stops there, and the files of the earlier
 * calls are kept with the error, so a known hash already found still decides (KNOWN_MALWARE, PARTIAL); the kept files
 * are then a prefix of the paths. Null scan: not even the first call returned. Cancellation is checked before every
 * call after the first; a cancelled app stores no row. [session] is the batch's session.
 */
@Suppress("TooGenericExceptionCaught") // Engine failures become the row's failure; cancellation is rethrown.
internal suspend fun scanInChunks(
    session: () -> ScanSession,
    paths: List<String>,
    budget: AppBudget,
): Pair<NativeScan?, Throwable?> {
    val parts = mutableListOf<NativeScan>()
    val files = mutableListOf<FileScan>()
    var error: Throwable? = null
    val chunks = paths.chunked(MAX_PATHS_PER_CALL).iterator()
    while (error == null && chunks.hasNext()) {
        val chunk = chunks.next()
        // «Pausar» cancels between two calls; a call itself is bounded by what is left of the app's budget.
        if (parts.isNotEmpty()) currentCoroutineContext().ensureActive()
        val ms = budget.remainingMs()
        if (ms <= 0) break
        try {
            val part = session().hash(chunk, ms)
            parts += part
            files += part.files
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            error = e
        } catch (e: LinkageError) {
            error = e
        }
    }
    error?.let { safeLog("app scan: engine failed", it) }
    if (error != null) return parts.takeIf { it.isNotEmpty() }?.let { scanOf(it, files) } to error
    // Out of time: the files no call reached are not hashed, and say why.
    val late = paths.drop(files.size).map { FileScan(null, 0, false, ISSUE_TIME_LIMIT) }
    return scanOf(parts, files + late) to null
}

/** The hash list was loaded when every call that ran said so; with no call, it is unknown (false). */
private fun scanOf(
    parts: List<NativeScan>,
    files: List<FileScan>,
): NativeScan = NativeScan(parts.isNotEmpty() && parts.all { it.hashesLoaded }, files, emptyList(), emptyList())
