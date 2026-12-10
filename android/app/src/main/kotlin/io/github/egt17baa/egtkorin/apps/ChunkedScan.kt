// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

private const val MAX_PATHS_PER_CALL = 64

/**
 * The hash step ([ScanSession.hash], with [budgetMs] each) of one app's [paths]. More than 64 paths: calls of at most
 * 64, in order; files concatenated, trackers and their issues united. Each
 * call is caught on its own: when one throws (or the session cannot open) the scan stops there, and the files of
 * the earlier calls are kept with the error, so a known hash already found still decides (KNOWN_MALWARE, PARTIAL).
 * The kept files are a prefix of the paths, in order. Null scan: not even the first call returned. Cancellation is
 * checked before every call after the first; a cancelled app stores no row. [session] is the batch's session.
 */
@Suppress("TooGenericExceptionCaught") // Engine failures become the row's failure; cancellation is rethrown.
internal suspend fun scanInChunks(
    session: () -> ScanSession,
    paths: List<String>,
    budgetMs: Long,
): Pair<NativeScan?, Throwable?> {
    val parts = mutableListOf<NativeScan>()
    var error: Throwable? = null
    for (chunk in paths.chunked(MAX_PATHS_PER_CALL)) {
        // «Pausar» waits for at most one call (its budget, at most 90 s), not for every call of a large
        // app (up to 4 calls, about 4 × 90 s).
        if (parts.isNotEmpty()) currentCoroutineContext().ensureActive()
        try {
            parts += session().hash(chunk, budgetMs)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            error = e
        } catch (e: LinkageError) {
            error = e
        }
        if (error != null) break
    }
    error?.let { safeLog("app scan: engine failed", it) }
    val scan =
        parts.singleOrNull() ?: parts.takeIf { it.isNotEmpty() }?.let {
            NativeScan(
                hashesLoaded = it.all { p -> p.hashesLoaded },
                files = it.flatMap { p -> p.files },
                trackers = it.flatMap { p -> p.trackers }.distinct(),
                trackerIssues = it.flatMap { p -> p.trackerIssues }.distinct(),
            )
        }
    return scan to error
}
