// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import io.github.egt17baa.egtkorin.TestHooks
import java.io.File

/**
 * When EgtKorin may look up a name another app may be writing (director decisions-7 §25.3, §33.1, registers R-106 and
 * R-109). A lookup is any call by path that reaches the file (`stat`, `lstat`, `exists`, `isFile`, `length`, `open`,
 * NIO attributes); listing a folder is not one. Measured on shared storage (row 8, Step 0): after a lookup between
 * another app's create and its first write, the size read through the mount can differ from the size on the lower
 * file system. In a folder with a live watch, whether a name may be looked up is decided by the kernel's events
 * (§33.1):
 * - at an event nothing is looked up: a folder is told by the event's `IN_ISDIR` bit ([FileWatcher]);
 * - a file whose `CREATE` was heard with no `MODIFY` since is empty by the kernel's word ([unwritten]): nobody looks it
 *   up, not the watch and not a walk, until an event on it, a pass not timed by the writer ([mayLookAgain]'s
 *   `periodic`, §29.4) or a weekly or manual full pass, which looks it up once (§30.3); this holds after its
 *   `CLOSE_WRITE` too (a write of 0 bytes raises no `MODIFY`);
 * - a `MODIFY` heard: the watch first looks a quiet time ([xMs]) after the last one, or at the close
 *   ([Debouncer.modified]); a walk skips a name with a `MODIFY` inside that quiet time ([mayLookAgain]);
 * - what the gate knows of a name holds only while a watch has listened to its folder without a gap (§32.1): it is
 *   forgotten when a run stops ([forgetAll]), under a folder that drops events or whose watch is lost ([forgetUnder]),
 *   and for a name a listing finds gone ([listed]); a forgotten name is any other file;
 * - a walk looks up the names of a folder it listed only when the folder had not changed for [xMs] (its `mtime`, read
 *   after the listing, so every listed name was created before it), or else [xMs] after the listing, which is at
 *   least [xMs] after each listed name was created ([namesSafeAt]): the fallback where no watch listens.
 *
 * Residue, declared (§33.1.5): writes through a shared memory map raise no `MODIFY`. A file mapped, kept open and
 * written after its scan is read again only by the 15-minute check.
 *
 * [xMs] ([X_MS]) is the debounce's quiet time (3 s), not below 1 s. The process shares one gate ([process]).
 */
@Suppress("TooManyFunctions") // One function per question a caller asks; each event's step on its own.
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
    /**
     * §33.1: the files whose `CREATE` this process heard with no `MODIFY`, `MOVED_TO`, `DELETE` or `MOVED_FROM` since,
     * oldest first, at most [MAX_NAMES]: empty by the kernel's word.
     */
    private val opened = LinkedHashSet<String>()

    /**
     * §33.1: the files a `MODIFY` was heard on, with the last one's time and count, oldest first, at most [MAX_NAMES].
     */
    private val written = LinkedHashMap<String, Modify>()

    /** Re-review 2 of look, m-1: how many names were pushed out of [opened] (each traced). Guarded by [opened]. */
    private var openedOut = 0

    /** How many names were pushed out of [written] (each traced). Guarded by [opened]. */
    private var writtenOut = 0

    /** The last `MODIFY` heard on a name: when (by [elapsedMs]) and how many so far. */
    data class Modify(
        val atMs: Long,
        val seq: Long,
    )

    /**
     * Review m-6 of the look round: when (by [elapsedMs]) EgtKorin last heard an event in each folder, at most
     * [MAX_NAMES] folders, so a wall clock set forward never makes a folder changed «just now» read as quiet.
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
     * An event on [path], and what it tells of the file ([seen], §33.1). Nothing is looked up.
     */
    fun event(
        path: String,
        seen: Seen = Seen.OTHER,
    ) {
        synchronized(opened) {
            when (seen) {
                Seen.CREATED -> created(path)
                Seen.MODIFIED -> modified(path)
                Seen.ENDED -> ended(path)
                Seen.CLOSED, Seen.OTHER -> Unit
            }
        }
        val folder = File(path).parent ?: return
        synchronized(folderEvents) {
            folderEvents.remove(folder)
            folderEvents[folder] = elapsedMs()
            while (folderEvents.size > MAX_NAMES) {
                val oldest = folderEvents.keys.first()
                val at = folderEvents.remove(oldest)
                // Forgotten within X: no folder may be called quiet by its mtime alone until X has passed (§29.3).
                if (at != null && elapsedMs() - at < xMs) everyFolderAt = maxOf(everyFolderAt ?: at, at)
            }
        }
    }

    // Under the lock of [opened]: a CREATE; the oldest name past the bound is forgotten, counted and traced (m-1).
    private fun created(path: String) {
        written.remove(path)
        opened.remove(path)
        opened.add(path)
        while (opened.size > MAX_NAMES) {
            val oldest = opened.first()
            opened.remove(oldest)
            openedOut++
            if (TestHooks.TRACING) TestHooks.trace("rt8 gate opened evicted total=$openedOut path=$oldest")
        }
    }

    // Under the lock of [opened]: a MODIFY; the oldest name past the bound is forgotten, counted and traced.
    private fun modified(path: String) {
        opened.remove(path)
        val seq = (written.remove(path)?.seq ?: 0L) + 1
        written[path] = Modify(elapsedMs(), seq)
        while (written.size > MAX_NAMES) {
            val oldest = written.keys.first()
            written.remove(oldest)
            writtenOut++
            if (TestHooks.TRACING) TestHooks.trace("rt8 gate written evicted total=$writtenOut path=$oldest")
        }
    }

    // Under the lock of [opened]: the name no longer names the file the gate knew of.
    private fun ended(path: String) {
        opened.remove(path)
        written.remove(path)
    }

    /** §33.1: [path]'s `CREATE` was heard and no `MODIFY` since: empty by the kernel's word, nobody looks it up. */
    fun unwritten(path: String): Boolean = synchronized(opened) { path in opened }

    /** §33.2: a `MODIFY` was heard on [path] (and not forgotten): a look that reads it empty is a contradiction. */
    fun written(path: String): Boolean = synchronized(opened) { path in written }

    /** The last `MODIFY` heard on [path], or null (none, or forgotten). */
    fun lastModify(path: String): Modify? = synchronized(opened) { written[path] }

    /** §32.1: no watch vouches for any name any more (a run stopped, or events dropped with no folder named). */
    fun forgetAll() {
        synchronized(opened) {
            if (TestHooks.TRACING && (opened.isNotEmpty() || written.isNotEmpty())) {
                TestHooks.trace("rt8 gate forget all opened=${opened.size} written=${written.size}")
            }
            opened.clear()
            written.clear()
        }
    }

    /** §32.1: no watch vouches for the names in or under [folder] any more (it dropped events, or its watch ended). */
    fun forgetUnder(folder: File) {
        val prefix = folder.path.trimEnd('/') + "/"
        synchronized(opened) {
            val a = opened.removeAll { it.startsWith(prefix) }
            val b = written.keys.removeAll { it.startsWith(prefix) }
            if (TestHooks.TRACING && (a || b)) TestHooks.trace("rt8 gate forget under=${folder.path}")
        }
    }

    /** §32.1: a listing of [folder] found only [names]: what the gate knew of any other name directly in it goes. */
    fun listed(
        folder: File,
        names: Collection<String>,
    ) {
        val prefix = folder.path.trimEnd('/') + "/"
        val present = names.toHashSet()
        val gone: (String) -> Boolean = { p ->
            p.startsWith(prefix) && p.indexOf('/', prefix.length) < 0 && p.substring(prefix.length) !in present
        }
        synchronized(opened) {
            opened.removeAll(gone)
            written.keys.removeAll(gone)
        }
    }

    /** §29.3: a change EgtKorin heard of that names no folder (a MediaStore change); every folder waits X after it. */
    fun anyEvent() {
        synchronized(folderEvents) { everyFolderAt = elapsedMs() }
    }

    /**
     * Whether [path] may be looked up now (§33.1): never with a `MODIFY` heard inside the quiet time ([xMs]: the
     * watch's own look comes after it); an [unwritten] name only by a [periodic] pass, one not timed by the writer.
     */
    fun mayLookAgain(
        path: String,
        periodic: Boolean,
    ): Boolean =
        synchronized(opened) {
            val modify = written[path]
            val busy = modify != null && elapsedMs() - modify.atMs < xMs
            !busy && (periodic || path !in opened)
        }

    /** What an event says of a file (§33.1). */
    enum class Seen {
        /** A file's `CREATE`: empty until a `MODIFY`. */
        CREATED,

        /** A file's `MODIFY`: written; looked at a quiet time after the last one, or at the close. */
        MODIFIED,

        /** A file's `CLOSE_WRITE`: what the gate knew of it stays (closed empty is still empty). */
        CLOSED,

        /** `MOVED_TO`, `DELETE` or `MOVED_FROM`: the name no longer names the file the gate knew of. */
        ENDED,

        /** A folder's event, or one that says nothing of it. */
        OTHER,
    }

    /** How many names were pushed out of the bounded set of unwritten names (m-1; each traced). */
    internal val openedEvicted: Int
        get() = synchronized(opened) { openedOut }

    /** How many names were pushed out of the bounded set of written names (each traced). */
    internal val writtenEvicted: Int
        get() = synchronized(opened) { writtenOut }

    companion object {
        /** §25.3.2's X: the debounce's quiet time (3 s), itself above 1 s. */
        const val X_MS = 3_000L

        /**
         * The most names (and folders) kept in each set; the oldest is forgotten first, and is then looked up as any
         * other name (review m-4 of the look round: at once in a quiet folder).
         */
        const val MAX_NAMES = 4_096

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
