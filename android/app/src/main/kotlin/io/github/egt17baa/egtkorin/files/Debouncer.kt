// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.attribute.BasicFileAttributes

/**
 * The real reader of a path's [FileIdentity] (device, inode, size, mtime and ctime, see [FileIdentities.of]): `stat`
 * of a regular file; null when it is gone, unreadable or not a regular file.
 */
object FileStamps {
    /**
     * Director decisions-7 §40.2 (review I-2, R-106): a lookup by path ([kind]: which one) of [file], traced before it
     * is made, in the debug build only. The matrix's held_empty case counts every such line on the held file before
     * its first `MODIFY`. Inline, on a path already at hand: where [TestHooks.TRACING] is the constant false
     * (release, prueba) nothing of it is left at the call.
     */
    @Suppress("NOTHING_TO_INLINE") // So the constant-false branch goes at each call, with its text.
    inline fun lookup(
        kind: String,
        path: String,
    ) {
        if (TestHooks.TRACING) TestHooks.trace("rt8 lookup $kind path=$path")
    }

    fun read(file: File): FileIdentity? =
        try {
            lookup("stat", file.path)
            val st = Os.stat(file.path)
            if (OsConstants.S_ISREG(st.st_mode)) FileIdentities.of(st) else null
        } catch (_: ErrnoException) {
            null
        }

    /** What [file] is, read without following a link (`lstat`), or [EntryType.UNKNOWN] when that cannot be read. */
    @Suppress("SwallowedException") // A failed read is the answer: unknown, or gone.
    fun entry(file: File): EntryType =
        try {
            lookup("entry", file.path)
            val a = Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            when {
                a.isSymbolicLink -> EntryType.LINK
                a.isRegularFile -> EntryType.REGULAR
                a.isDirectory -> EntryType.FOLDER
                else -> EntryType.OTHER
            }
        } catch (_: NoSuchFileException) {
            EntryType.GONE
        } catch (_: IOException) {
            EntryType.UNKNOWN
        } catch (_: InvalidPathException) {
            // A name that cannot become a path is unknown, never gone (rereview m-3).
            EntryType.UNKNOWN
        } catch (_: SecurityException) {
            EntryType.UNKNOWN
        }

    /**
     * [file] read once without following a link (`lstat`, director decisions-7 §26.6): its type and, for a regular
     * file, its stamp, so a walk looks each entry up once. Gone (ENOENT) or unknown (any other error).
     */
    fun look(file: File): Looked =
        try {
            lookup("lstat", file.path)
            val st = Os.lstat(file.path)
            when {
                OsConstants.S_ISREG(st.st_mode) -> Looked(EntryType.REGULAR, FileIdentities.of(st))
                OsConstants.S_ISDIR(st.st_mode) -> Looked(EntryType.FOLDER, null)
                OsConstants.S_ISLNK(st.st_mode) -> Looked(EntryType.LINK, null)
                else -> Looked(EntryType.OTHER, null)
            }
        } catch (e: ErrnoException) {
            Looked(if (e.errno == OsConstants.ENOENT) EntryType.GONE else EntryType.UNKNOWN, null)
        }

    /** `fstat` of [fd] (debug trace only, row 8): null when it cannot be read. */
    fun readFd(fd: java.io.FileDescriptor): FileIdentity? =
        try {
            FileIdentities.of(Os.fstat(fd))
        } catch (_: ErrnoException) {
            null
        }
}

/** An entry read once ([FileStamps.look]): its [type], and its [stamp] when it is a regular file (else null). */
data class Looked(
    val type: EntryType,
    val stamp: FileIdentity?,
)

/**
 * What a listed entry is, read without following a link (director decisions-7 §22.1, review C-1). [mustBeRead]: an
 * entry whose stamp could not be read and that is a file, a folder or unknown is not covered by a pass that skipped it;
 * one that is gone, a link (a dangling link has nothing to read) or another kind (a FIFO, a socket, a device) is.
 */
enum class EntryType(
    val mustBeRead: Boolean,
) {
    GONE(false),
    LINK(false),
    OTHER(false),
    REGULAR(true),
    FOLDER(true),
    UNKNOWN(true),
}

/**
 * The watch's debouncing (spec Plan 5b §5.4, «Antirrebote»): a file [touch]ed by a watcher is handed to [emit] once it
 * has had [quietMs] without events **and** two reads of its [stamp] ([FileIdentity]: device, inode, size, mtime and
 * ctime), [quietMs] apart, agree; every event starts its wait again (at most [MAX_RESTARTS] times, and a wait
 * reads at most [MAX_ROUNDS] times: a file written forever is handed on within [MAX_WAIT_MS], audit D-2). So a
 * file that is closed and opened again, or written in place with pauses (another app's writes may raise no event
 * through FUSE), is analysed once, when it is stable. A file whose [stamp] cannot be read (null) is dropped: silently
 * when the kernel said it went ([deleted]: a DELETE or MOVED_FROM after its last CREATE, CLOSE_WRITE or MOVED_TO; a
 * temporary name renamed away raises its own event), else as a loss ([onLoss], director decisions-7 §22.1, §26.2: a
 * name EgtKorin cannot address is unknown, never gone), so a recovery scan finds it; nothing is looked up to tell.
 * Each file waits on its own, in [scope], at most [maxWaiting] at once (past it, [onOverflow]); [stamp], [emit],
 * [onOverflow] and [onLoss] are contained.
 */
@Suppress("LongParameterList", "TooManyFunctions") // Each read is a seam for the tests; one function per event.
class Debouncer(
    private val scope: CoroutineScope,
    private val quietMs: Long = 3_000,
    private val stamp: (File) -> FileIdentity?,
    private val emit: (File) -> Unit,
    private val maxWaiting: Int = MAX_WAITING,
    private val onOverflow: () -> Unit = {},
    private val onLoss: () -> Unit = {},
    /** What may be looked up when (director decisions-7 §25.3, §33.1): the last `MODIFY` of each name. */
    private val looks: LookGate = LookGate.process,
) {
    /** One file's wait: its entry is told apart by this object, made before its job starts (T1718-m7). */
    private class Wait(
        /** How many times an event started this file's wait again; past [MAX_RESTARTS] events no longer do. */
        val restarts: Int,
        /** Started by a `MODIFY` (§33.1): looked at once quiet, with no close needed and no second read. */
        val modify: Boolean = false,
    ) {
        var job: Job? = null

        /** An event came once the wait no longer restarts (review m2): the file waits again after its hand-on. */
        var dirty = false

        /** A DELETE or MOVED_FROM came after the last CREATE, CLOSE_WRITE or MOVED_TO (§26.2): gone, if unstamped. */
        var deleted = false

        /** Its reads began: a `MODIFY` from now on is read by a wait of its own, after this one ([again]). */
        var done = false

        /** A `MODIFY` came once its reads began: a `MODIFY` wait follows this one. */
        var again = false
    }

    private val waiting = HashMap<File, Wait>()

    /** How many files wait now (for the tests). */
    internal fun waitingCount(): Int = synchronized(waiting) { waiting.size }

    /**
     * An event on [file]: its wait starts again, at most [MAX_RESTARTS] times (audit D-2: a file written again
     * forever is still handed on). Past [maxWaiting] files waiting, a new one is not kept: [onOverflow] asks for a
     * recovery scan, which finds it (audit D-2, C-5: a flood of files never grows without bound).
     */
    fun touch(file: File) {
        val overflow =
            synchronized(waiting) {
                val previous = waiting[file]
                when {
                    previous != null && previous.restarts >= MAX_RESTARTS -> {
                        previous.dirty = true // its wait goes on, ends within its bound, then waits again
                        previous.deleted = false
                        if (TestHooks.TRACING) TestHooks.trace("rt8 deb dirty path=${file.path}")
                        false
                    }

                    previous == null && waiting.size >= maxWaiting -> {
                        if (TestHooks.TRACING) TestHooks.trace("rt8 deb drop waiting=${waiting.size} path=${file.path}")
                        true
                    }

                    else -> {
                        previous?.job?.cancel()
                        start(file, Wait((previous?.restarts ?: -1) + 1))
                        false
                    }
                }
            }
        if (overflow) contained("overflow") { onOverflow() }
    }

    /**
     * [file] was seen created (director decisions-7 §33.1): empty by the kernel's word, so nothing waits for it; a wait
     * it already has no longer reads it as gone.
     */
    fun created(file: File) {
        synchronized(waiting) { waiting[file]?.deleted = false }
    }

    /**
     * A `MODIFY` of [file] (§33.1, R-109): it is looked at a quiet time after its last `MODIFY`
     * ([LookGate.lastModify]), with no close needed, so a writer that never closes is still read, and read again after
     * each write. O(1): a wait already there takes the new time from the gate, and a `MODIFY` is never a restart
     * ([MAX_RESTARTS]). Past
     * [maxWaiting] files waiting it is not kept, as in [touch].
     */
    fun modified(file: File) {
        val overflow =
            synchronized(waiting) {
                val previous = waiting[file]
                when {
                    previous != null -> {
                        previous.deleted = false
                        if (previous.done) previous.again = true
                        false
                    }

                    waiting.size >= maxWaiting -> {
                        if (TestHooks.TRACING) TestHooks.trace("rt8 deb drop waiting=${waiting.size} path=${file.path}")
                        true
                    }

                    else -> {
                        start(file, Wait(0, modify = true))
                        false
                    }
                }
            }
        if (overflow) contained("overflow") { onOverflow() }
    }

    /**
     * The kernel said [file] went (a DELETE or MOVED_FROM, director decisions-7 §26.2): if it waits and no stamp can be
     * read at the end of its wait, it is gone, not a loss, unless a CREATE, CLOSE_WRITE or MOVED_TO came after.
     */
    fun deleted(file: File) {
        synchronized(waiting) { waiting[file]?.deleted = true }
    }

    // Called under the lock of [waiting].
    private fun start(
        file: File,
        wait: Wait,
    ) {
        // Entered before the job starts: a job that ends inside `launch` (an unconfined scope) still removes it.
        waiting[file] = wait
        wait.job =
            scope.launch {
                try {
                    settle(file, wait)
                } finally {
                    synchronized(waiting) {
                        if (waiting[file] === wait) {
                            waiting.remove(file)
                            if ((wait.dirty || wait.again) && scope.isActive) {
                                start(file, Wait(0, modify = !wait.dirty))
                            }
                        }
                    }
                }
            }
    }

    /**
     * Two reads [quietMs] apart that agree, or at most [MAX_ROUNDS] reads: then the file is handed on anyway. Never
     * inside a quiet time after a `MODIFY` ([quiet], §33.1). A wait started by a `MODIFY` ([Wait.modify]) is handed on
     * at its first read: the quiet time is the kernel's word that the writes paused.
     */
    @Suppress("ReturnCount") // Gone, or stable: each ends the wait before the next read.
    private suspend fun settle(
        file: File,
        wait: Wait,
    ) {
        if (!wait.modify) delay(quietMs)
        quiet(file, wait.modify)
        synchronized(waiting) { wait.done = true }
        var before = read(file) ?: return gone(file, wait)
        val first = before
        var rounds = 0
        while (!wait.modify && rounds < MAX_ROUNDS) {
            delay(quietMs)
            rounds++
            val now = read(file) ?: return gone(file, wait)
            // The whole identity (re-triage AND-P): a new ctime or inode at the same size and date is a change.
            if (now == before) break
            before = now
        }
        if (TestHooks.TRACING) {
            TestHooks.trace(
                "rt8 deb emit rounds=$rounds modify=${wait.modify} first=${first.traced()} last=${before.traced()} " +
                    "path=${file.path}",
            )
        }
        // Stable, or still changing after its bound: the queue scans what is there now, and a later change again.
        contained("emit") { emit(file) }
    }

    /**
     * Waits until [quietMs] passed since [file]'s last `MODIFY` (§33.1). Each `MODIFY` heard meanwhile pushes the
     * look back; a clock that does not move (the tests' `quietLooks`) waits once per `MODIFY` heard. A wait started by
     * a `MODIFY` ([modify]) whose `MODIFY` the gate no longer holds (pushed out past its bound) waits a full quiet time
     * (§35.3), never reads at once.
     */
    private suspend fun quiet(
        file: File,
        modify: Boolean,
    ) {
        var seen = -1L
        while (true) {
            val m = looks.lastModify(file.path)
            if (m == null) {
                if (modify && seen < 0) delay(quietMs)
                return
            }
            val left = m.atMs + quietMs - looks.now()
            if (left <= 0 || m.seq == seen) return
            seen = m.seq
            delay(left)
        }
    }

    /**
     * A wait that ended with no stamp, so nothing was handed on: a loss unless the kernel said [file] went after its
     * last write event (§22.1 W2, §26.2). §40.1 narrows that proof: on a name a listing counted unread or duplicate
     * the heard `DELETE` or `MOVED_FROM` is itself a loss, which the watch counts at the event ([Arrivals.heard]).
     */
    private fun gone(
        file: File,
        wait: Wait,
    ) {
        val deleted = synchronized(waiting) { wait.deleted }
        if (TestHooks.TRACING) TestHooks.trace("rt8 deb gone deleted=$deleted path=${file.path}")
        if (!deleted) contained("loss") { onLoss() }
    }

    private fun read(file: File): FileIdentity? {
        var s: FileIdentity? = null
        FileStamps.lookup("deb", file.path)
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

    companion object {
        /** The most files waiting at once (audit D-2). */
        const val MAX_WAITING = 512

        /** The most times events start one file's wait again. */
        const val MAX_RESTARTS = 20

        /** The most reads of one wait after its first. */
        const val MAX_ROUNDS = 20

        /** The longest a file can wait with the default [quietMs] (3 s): every restart, then every round. */
        const val MAX_WAIT_MS = (MAX_RESTARTS + 1 + MAX_ROUNDS + 1) * 3_000L
    }
}
