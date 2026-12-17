// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File

/**
 * The real reader of a path's [FileIdentity] (device, inode, size, mtime and ctime, see [FileIdentities.of]): `stat`
 * of a regular file; null when it is gone, unreadable or not a regular file.
 */
object FileStamps {
    fun read(file: File): FileIdentity? =
        try {
            val st = Os.stat(file.path)
            if (OsConstants.S_ISREG(st.st_mode)) FileIdentities.of(st) else null
        } catch (_: ErrnoException) {
            null
        }
}

/**
 * The watch's debouncing (spec Plan 5b §5.4, «Antirrebote»): a file [touch]ed by a watcher is handed to [emit] once it
 * has had [quietMs] without events **and** two reads of its [stamp] ([FileIdentity]: device, inode, size, mtime and
 * ctime), [quietMs] apart, agree; every event starts its wait again. So a file that is closed and opened again, or
 * written in place with pauses (another app's writes may raise no event through FUSE), is analysed once, when it is
 * stable. A file that is gone or cannot be read ([stamp] null) is dropped: the recovery scan and the periodic check
 * find it if it comes back. Each file waits on its own, in [scope]; [stamp] and [emit] are contained (logged).
 */
class Debouncer(
    private val scope: CoroutineScope,
    private val quietMs: Long = 3_000,
    private val stamp: (File) -> FileIdentity?,
    private val emit: (File) -> Unit,
) {
    /** One file's wait: its entry is told apart by this object, made before its job starts (T1718-m7). */
    private class Wait {
        var job: Job? = null
    }

    private val waiting = HashMap<File, Wait>()

    /** How many files wait now (for the tests). */
    internal fun waitingCount(): Int = synchronized(waiting) { waiting.size }

    fun touch(file: File) {
        synchronized(waiting) {
            waiting.remove(file)?.job?.cancel()
            val wait = Wait()
            // Entered before the job starts: a job that ends inside `launch` (an unconfined scope) still removes it.
            waiting[file] = wait
            wait.job =
                scope.launch {
                    try {
                        settle(file)
                    } finally {
                        synchronized(waiting) { if (waiting[file] === wait) waiting.remove(file) }
                    }
                }
        }
    }

    private suspend fun settle(file: File) {
        delay(quietMs)
        var before = read(file) ?: return
        while (true) {
            delay(quietMs)
            val now = read(file) ?: return
            // The whole identity (re-triage AND-P): a new ctime or inode at the same size and date is a change.
            if (now == before) break
            before = now
        }
        contained("emit") { emit(file) }
    }

    private fun read(file: File): FileIdentity? {
        var s: FileIdentity? = null
        contained("stamp") { s = stamp(file) }
        return s
    }

    @Suppress("TooGenericExceptionCaught") // A failing read or hand-off drops this file only, never the watch.
    private inline fun contained(
        what: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file watch: debounce $what failed", e)
        }
    }
}
