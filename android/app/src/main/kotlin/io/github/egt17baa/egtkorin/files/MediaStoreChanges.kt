// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/**
 * When a change heard from MediaStore, which names no folder, is worth a [walk] of the watched ones. A change alone is,
 * [quietMs] after it. While they keep coming (a gallery that is restored), every [quietMs] the [mark] of now is
 * compared with the one taken before the last walk that read everything: another, or one not known, is a walk at once.
 * With the same one there is a walk when they stop coming, and [LONGEST_MS] after the first one at the latest.
 */
class MediaStoreChanges(
    private val scope: CoroutineScope,
    private val quietMs: Long,
    /** What is watched now, and whether it is all there is to watch. */
    private val coverage: () -> WatchCoverage,
    /** What MediaStore and the folders given say now ([MediaStoreLook.mark]); null, or a failure: not known. */
    private val look: suspend (List<File>) -> MediaStoreMark?,
    private val walk: () -> Unit,
) {
    private var heard = 0L

    /** The wait of the changes heard that no walk has covered yet; null: there are none. */
    private var waiting: Job? = null

    @Volatile
    private var walked: MediaStoreMark? = null

    @Synchronized
    fun heard() {
        heard++
        if (waiting == null) waiting = scope.launch { await(quietSince = heardSoFar()) }
    }

    /** A walk is about to begin: it covers what was heard until now. [some] is run if anything was. */
    @Synchronized
    fun cover(some: () -> Unit) {
        val wait = waiting ?: return
        waiting = null
        wait.cancel()
        some()
    }

    /**
     * The mark for the walk that is about to begin; null if it is not only for a change that MediaStore told of: that
     * walk waits for no answer, and the next change is compared with the walk before it.
     */
    suspend fun before(onlyThis: Boolean): MediaStoreMark? = if (onlyThis) mark() else null

    /** The mark of now; null: not known. */
    @Suppress("TooGenericExceptionCaught") // Whatever a provider throws: then each change is walked for.
    private suspend fun mark(): MediaStoreMark? =
        try {
            look(coverage().watched)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file watch: MediaStore not asked", e)
            null
        }

    /** A walk that began after the mark [before] was taken read everything; null: none was taken. */
    fun walked(before: MediaStoreMark?) {
        if (before != null) walked = before
    }

    @Synchronized
    private fun heardSoFar(): Long = heard

    private suspend fun await(quietSince: Long) {
        withTimeoutOrNull(LONGEST_MS) {
            var last = quietSince
            while (true) {
                delay(quietMs)
                val now = heardSoFar()
                if (now == last || newer()) break
                last = now
            }
        }
        val mine = currentCoroutineContext().job
        synchronized(this) {
            if (waiting !== mine) return
            waiting = null
        }
        walk()
    }

    private suspend fun newer(): Boolean {
        // While the watch itself may be missing something, each change is walked for.
        val now = if (coverage().complete) mark() else null
        return now == null || now != walked
    }

    companion object {
        /** The longest that a walk waits while changes keep coming. */
        const val LONGEST_MS = FileWatchHost.MAX_BACKOFF_MS
    }
}
