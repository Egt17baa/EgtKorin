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
    fun read(file: File): FileIdentity? =
        try {
            val st = Os.stat(file.path)
            if (OsConstants.S_ISREG(st.st_mode)) FileIdentities.of(st) else null
        } catch (_: ErrnoException) {
            null
        }

    /** What [file] is, read without following a link (`lstat`), or [EntryType.UNKNOWN] when that cannot be read. */
    @Suppress("SwallowedException") // A failed read is the answer: unknown, or gone.
    fun entry(file: File): EntryType =
        try {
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
@Suppress("LongParameterList") // Each callback and each read of the file system is a seam for the tests.
class Debouncer(
    private val scope: CoroutineScope,
    private val quietMs: Long = 3_000,
    private val stamp: (File) -> FileIdentity?,
    private val emit: (File) -> Unit,
    private val maxWaiting: Int = MAX_WAITING,
    private val onOverflow: () -> Unit = {},
    private val onLoss: () -> Unit = {},
    /** What may be looked up when (director decisions-7 §25.3): the empty-open files are told to it. */
    private val looks: LookGate = LookGate.process,
    /** How long after a file's `CREATE` it is first looked up when no close came first ([created], §25.3.2). */
    private val firstLookMs: Long = LookGate.X_MS,
) {
    /** One file's wait: its entry is told apart by this object, made before its job starts (T1718-m7). */
    private class Wait(
        /** How many times an event started this file's wait again; past [MAX_RESTARTS] events no longer do. */
        val restarts: Int,
        /** Started by the file's `CREATE`, with no close since (§25.3.2): first looked up [firstLookMs] after it. */
        val open: Boolean = false,
    ) {
        var job: Job? = null

        /** An event came once the wait no longer restarts (review m2): the file waits again after its hand-on. */
        var dirty = false

        /** A DELETE or MOVED_FROM came after the last CREATE, CLOSE_WRITE or MOVED_TO (§26.2): gone, if unstamped. */
        var deleted = false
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
     * [file] was seen created (director decisions-7 §25.3.2): it is first looked up [firstLookMs] after now unless an
     * event ([touch]: its close or a move in) comes first; a file its writer never closes is still offered. A file that
     * already waits keeps its wait. Past [maxWaiting] files waiting it is not kept, as in [touch].
     */
    fun created(file: File) {
        val overflow =
            synchronized(waiting) {
                val previous = waiting[file]
                when {
                    previous != null -> {
                        previous.deleted = false
                        false
                    }

                    waiting.size >= maxWaiting -> {
                        if (TestHooks.TRACING) TestHooks.trace("rt8 deb drop waiting=${waiting.size} path=${file.path}")
                        true
                    }

                    else -> {
                        start(file, Wait(0, open = true))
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
                            if (wait.dirty && scope.isActive) start(file, Wait(0))
                        }
                    }
                }
            }
    }

    /**
     * Two reads [quietMs] apart that agree, or at most [MAX_ROUNDS] reads: then the file is handed on anyway. A wait
     * started by a `CREATE` ([open]) first looks [firstLookMs] after it; if that look reads the file empty, it is not
     * stamped again (director decisions-7 §25.3.3): its close, or the next periodic check, takes it.
     */
    @Suppress("ReturnCount") // Gone, empty and open, or stable: each ends the wait before the next read.
    private suspend fun settle(
        file: File,
        wait: Wait,
    ) {
        val open = wait.open
        delay(if (open) firstLookMs else quietMs)
        var before = read(file) ?: return gone(file, wait)
        // §31.1: empty-open only when the gate still has its CREATE with no close since; else a normal read.
        if (open && before.size == 0L && looks.readEmptyOpen(file.path)) {
            if (TestHooks.TRACING) TestHooks.trace("rt8 deb empty-open path=${file.path}")
            return
        }
        val first = before
        var rounds = 0
        while (rounds < MAX_ROUNDS) {
            delay(quietMs)
            rounds++
            val now = read(file) ?: return gone(file, wait)
            // The whole identity (re-triage AND-P): a new ctime or inode at the same size and date is a change.
            if (now == before) break
            before = now
        }
        if (TestHooks.TRACING) {
            TestHooks.trace(
                "rt8 deb emit rounds=$rounds first=${first.traced()} last=${before.traced()} path=${file.path}",
            )
        }
        // Stable, or still changing after its bound: the queue scans what is there now, and a later change again.
        contained("emit") { emit(file) }
    }

    /**
     * A wait that ended with no stamp, so nothing was handed on: a loss unless the kernel said [file] went after its
     * last write event (§22.1 W2, §26.2).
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
