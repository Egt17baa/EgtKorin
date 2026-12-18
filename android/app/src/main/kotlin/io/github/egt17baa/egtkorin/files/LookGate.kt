// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import io.github.egt17baa.egtkorin.TestHooks
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File

/**
 * When EgtKorin may look up a name another app may be writing (director decisions-7 §25.3, register R-106). A lookup is
 * any call by path that reaches the file (`stat`, `lstat`, `exists`, `isFile`, `length`, `open`, NIO attributes);
 * listing a folder is not one. Measured on shared storage (row 8, Step 0): after a lookup between another app's
 * create and its first write, the size read through the mount can differ from the size on the lower file system.
 * So:
 * - at an event nothing is looked up: a folder is told by the event's `IN_ISDIR` bit ([FileWatcher]);
 * - a file seen created is first looked up after its `CLOSE_WRITE` or `MOVED_TO` (then the debounce), or [xMs] after
 *   its `CREATE`, whichever comes first ([Debouncer.created]); a file its writer never closes is still offered;
 * - a file whose first look read it empty, with no close since ([readEmptyOpen]), is not looked up again before an
 *   event on it ([event]) or a periodic check ([mayLookAgain]). «Open» is only what the kernel said (director
 *   decisions-7 §31.1, NI-1): a name is empty-open only when this process heard its `CREATE` and no `CLOSE_WRITE`,
 *   `MOVED_TO` or `DELETE` since ([Seen]); any other zero-byte file read is a normal row, not behind;
 * - a walk looks up the names of a folder it listed only when the folder had not changed for [xMs] (its `mtime`, read
 *   after the listing, so every listed name was created before it), or else [xMs] after the listing, which is at
 *   least [xMs] after each listed name was created ([namesSafeAt]).
 *
 * [xMs] ([X_MS]) is not below the debounce's quiet time (a closed file is first looked up 3 s after its close) nor
 * below 1 s. The process shares one gate ([process]): the empty-open names are known to every walk.
 */
class LookGate(
    val xMs: Long = X_MS,
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    private val wallMs: () -> Long = System::currentTimeMillis,
    /** A folder's own `mtime` in ms (a lookup of the folder, never of a name in it); null when it cannot be read. */
    private val folderMtimeMs: (File) -> Long? = ::folderMtime,
    /**
     * Whether an event heard in a folder within [xMs] keeps its names waiting (review m-6); false only for the tests
     * of what a walk does, whose clock does not move (the tests' `quietLooks`).
     */
    private val eventsWait: Boolean = true,
) {
    /** Paths whose first look read them empty with no close since, oldest first, at most [MAX_EMPTY_OPEN]. */
    private val emptyOpen = LinkedHashSet<String>()

    /**
     * §31.1: the files whose `CREATE` this process heard with no `CLOSE_WRITE`, `MOVED_TO`, `DELETE` or `MOVED_FROM`
     * since, oldest first, at most [MAX_EMPTY_OPEN]. Guarded by [emptyOpen].
     */
    private val opened = LinkedHashSet<String>()

    /** §31.1: how many empty-open names were pushed out of the bounded set (each traced). Guarded by [emptyOpen]. */
    private var evicted = 0

    /**
     * Re-review 2 of look, m-1: how many names were pushed out of [opened] (each traced). Such a name is then read as
     * any other zero-byte file: a normal row, offered. Guarded by [emptyOpen].
     */
    private var openedOut = 0

    /**
     * How many names are empty-open now (director decisions-7 §28.1 step 1): while any is, the watch is behind (the
     * host's coverage), until an event on it or a periodic check that reads it with bytes ([readWithBytes]).
     */
    private val emptyOpenState = MutableStateFlow(0)
    val emptyOpenNow: StateFlow<Int> = emptyOpenState.asStateFlow()

    /**
     * Review m-6 of the look round: when (by [elapsedMs]) EgtKorin last heard an event in each folder, at most
     * [MAX_EMPTY_OPEN] folders, so a wall clock set forward never makes a folder changed «just now» read as quiet.
     */
    private val folderEvents = LinkedHashMap<String, Long>()

    /**
     * Director decisions-7 §29.3: when (by [elapsedMs]) an event was last heard that holds every folder: a change that
     * names no folder ([anyEvent]), or a folder's event forgotten past the cap while within X. Guarded by
     * [folderEvents].
     */
    private var everyFolderAt: Long? = null

    /** The monotonic clock the walks time their listings with. */
    fun now(): Long = elapsedMs()

    /**
     * When (by [elapsedMs]) the names of [dir], listed at [listedAtMs], may be looked up: at once only when [dir]
     * (read now, after the listing) had not changed for [xMs] by the wall clock **and** no event in it (nor one that
     * holds every folder, [anyEvent]) was heard for [xMs] (decisions-7 §29.3); else [xMs] after the listing. A folder
     * dated ahead of the clock, or whose date cannot be read, waits.
     */
    fun namesSafeAt(
        dir: File,
        listedAtMs: Long,
    ): Long {
        val heard =
            if (eventsWait) {
                synchronized(folderEvents) { listOfNotNull(folderEvents[dir.path], everyFolderAt).maxOrNull() }
            } else {
                null
            }
        val eventWithinX = heard != null && elapsedMs() - heard < xMs
        val changed = if (eventWithinX) null else folderMtimeMs(dir)
        return if (changed != null && changed <= wallMs() - xMs) listedAtMs else listedAtMs + xMs
    }

    /**
     * A look read [path] empty (§25.3.3). True when it is empty-open: its `CREATE` was heard and no close since
     * (§31.1); then it is not looked up again before [event] or a periodic check, and the watch is behind while it
     * stays. False for any other empty file: the reader takes it as a normal row.
     */
    fun readEmptyOpen(path: String): Boolean =
        synchronized(emptyOpen) {
            if (path !in opened) {
                if (emptyOpen.remove(path)) counted()
                return false
            }
            emptyOpen.remove(path)
            emptyOpen.add(path)
            while (emptyOpen.size > MAX_EMPTY_OPEN) {
                val oldest = emptyOpen.first()
                emptyOpen.remove(oldest)
                evicted++
                if (TestHooks.TRACING) TestHooks.trace("rt8 gate empty-open evicted total=$evicted path=$oldest")
            }
            counted()
            true
        }

    /**
     * The periodic check read [path] with bytes, or not as a regular file (§28.1 step 1): no longer empty-open. Read
     * still empty, it stays ([readEmptyOpen]).
     */
    fun readWithBytes(path: String) {
        synchronized(emptyOpen) { if (emptyOpen.remove(path)) counted() }
    }

    /**
     * The periodic check listed [folder] and found only [names] (§28.1 step 1): an empty-open name of [folder] not
     * among them went with no event heard (the watch not running then); it is no longer behind.
     */
    fun listed(
        folder: File,
        names: Collection<String>,
    ) {
        val prefix = folder.path.trimEnd('/') + "/"
        synchronized(emptyOpen) {
            val gone =
                emptyOpen.filter { p ->
                    p.startsWith(prefix) && p.indexOf('/', prefix.length) < 0 && p.substring(prefix.length) !in names
                }
            if (gone.isNotEmpty()) {
                emptyOpen.removeAll(gone.toSet())
                counted()
            }
        }
    }

    // Under the lock of [emptyOpen].
    private fun counted() {
        val n = emptyOpen.size
        if (emptyOpenState.value != n && TestHooks.TRACING) TestHooks.trace("rt8 gate empty-open n=$n")
        emptyOpenState.value = n
    }

    /**
     * An event on [path] (`CLOSE_WRITE`, `MOVED_TO`, `CREATE`, `DELETE`, `MOVED_FROM`): it may be looked up again.
     * [seen] says what it tells of the name's being open (§31.1).
     */
    fun event(
        path: String,
        seen: Seen = Seen.OTHER,
    ) {
        synchronized(emptyOpen) {
            if (emptyOpen.remove(path)) counted()
            when (seen) {
                Seen.CREATED -> {
                    opened.remove(path)
                    opened.add(path)
                    while (opened.size > MAX_EMPTY_OPEN) {
                        val oldest = opened.first()
                        opened.remove(oldest)
                        openedOut++
                        if (TestHooks.TRACING) TestHooks.trace("rt8 gate opened evicted total=$openedOut path=$oldest")
                    }
                }

                Seen.ENDED -> {
                    opened.remove(path)
                }

                Seen.OTHER -> {
                    Unit
                }
            }
        }
        val folder = File(path).parent ?: return
        synchronized(folderEvents) {
            folderEvents.remove(folder)
            folderEvents[folder] = elapsedMs()
            while (folderEvents.size > MAX_EMPTY_OPEN) {
                val oldest = folderEvents.keys.first()
                val at = folderEvents.remove(oldest)
                // Forgotten within X: no folder may be called quiet by its mtime alone until X has passed (§29.3).
                if (at != null && elapsedMs() - at < xMs) everyFolderAt = maxOf(everyFolderAt ?: at, at)
            }
        }
    }

    /** §29.3: a change EgtKorin heard of that names no folder (a MediaStore change); every folder waits X after it. */
    fun anyEvent() {
        synchronized(folderEvents) { everyFolderAt = elapsedMs() }
    }

    /** Whether [path] may be looked up again now: always by a [periodic] check, else unless it reads empty-open. */
    fun mayLookAgain(
        path: String,
        periodic: Boolean,
    ): Boolean = periodic || synchronized(emptyOpen) { path !in emptyOpen }

    /** What an event says of a file's being open (§31.1). */
    enum class Seen {
        /** A file's `CREATE`: open until one of [ENDED]. */
        CREATED,

        /** `CLOSE_WRITE`, `MOVED_TO`, `DELETE` or `MOVED_FROM`: not open (any more). */
        ENDED,

        /** A folder's event, or one that says nothing of it. */
        OTHER,
    }

    /** How many empty-open names were pushed out of the bounded set (§31.1; each traced). */
    internal val emptyOpenEvicted: Int
        get() = synchronized(emptyOpen) { evicted }

    /** How many names were pushed out of the bounded set of open names (m-1; each traced). */
    internal val openedEvicted: Int
        get() = synchronized(emptyOpen) { openedOut }

    /** How many empty-open names are kept (for the tests). */
    internal fun emptyOpenCount(): Int = synchronized(emptyOpen) { emptyOpen.size }

    companion object {
        /** §25.3.2's X: the debounce's quiet time (3 s), itself above 1 s. */
        const val X_MS = 3_000L

        /**
         * The most empty-open names kept; the oldest is forgotten first, and is then looked up as any other name
         * (review m-4 of the look round: at once in a quiet folder).
         */
        const val MAX_EMPTY_OPEN = 4_096

        /** The process's gate: the watch, the recoveries and the full scans share what it knows. */
        val process: LookGate by lazy { LookGate() }

        private fun folderMtime(dir: File): Long? =
            try {
                val st = Os.stat(dir.path)
                st.st_mtim.tv_sec * MS_PER_S + st.st_mtim.tv_nsec / NS_PER_MS
            } catch (_: ErrnoException) {
                null
            }

        private const val MS_PER_S = 1_000L
        private const val NS_PER_MS = 1_000_000L
    }
}
