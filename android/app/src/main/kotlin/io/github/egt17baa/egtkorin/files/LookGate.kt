// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.safeLog
import java.io.File

/**
 * When EgtKorin may look up a name another app may be writing (director decisions-7 §25.3, §33.1, registers R-106 and
 * R-109). A lookup is any call by path that reaches the file (`stat`, `lstat`, `exists`, `isFile`, `length`, `open`,
 * NIO attributes); listing a folder is not one. Measured on shared storage (row 8, Step 0): after a lookup between
 * another app's create and its first write, the size read through the mount can differ from the size on the lower
 * file system. In a folder with a live watch, whether a name may be looked up is decided by the kernel's events
 * (§33.1):
 * - at an event nothing is looked up: a folder is told by the event's `IN_ISDIR` bit ([FileWatcher]);
 * - a file whose `CREATE` was heard with no `MODIFY` and no close since, while its watch listened without a gap, is
 *   empty by the kernel's word ([unwritten], §35.1): nobody looks it up, not the watch, not a walk, not a recovery and
 *   not the 15-minute check, until an event on it; the weekly or manual full pass looks it up once per pass (§30.3, a
 *   declared limit), and a read of it that finds bytes ends «unwritten» ([read]);
 * - a `CLOSE_WRITE` or `MOVED_TO` always leads to a look after the debounce, `MODIFY` heard or not, and ends
 *   «unwritten» (§35.1): detection of a closed file never depends on `MODIFY`. A close's look that reads bytes in a
 *   name that had no `MODIFY` and no gap breaks the premise on that device: traced and counted ([read],
 *   [premiseBrokenUnder]);
 * - a `MODIFY` heard: the watch first looks a quiet time ([xMs]) after the last one, or at the close
 *   ([Debouncer.modified]); a walk skips a name with a `MODIFY` inside that quiet time ([mayLookAgain]);
 * - a real gap (§35.2: a kernel burst, a stop, a lost or overflowed folder, the cross-check; never a debounce
 *   overflow, where every event was heard) turns each unwritten name in its scope «unvouched» ([gapAll],
 *   [gapUnder]): no walk or recovery that is not periodic looks it up, the watch reads behind while one exists
 *   ([anyUnvouched]), and it is settled by an event on it or by one look of the 15-minute check ([settle]); a name a
 *   listing finds gone is forgotten ([listed]);
 * - a `MODIFY` heard is never forgotten by a gap (§35.3: a gap cannot un-write a file): only a heard `DELETE` or
 *   `MOVED_FROM` on the name, or a listing that finds it gone, clears it; a heard `MOVED_TO` makes its name «may
 *   have been written» whatever came before (§36.2: a rename moves the fact, it does not end it; no pairing); a name
 *   pushed out past the bound is kept by its keyed hash (§36.3, §37.2), and past that set's bound every file not
 *   known unwritten is «may have been written», whatever its last change (§37.3, §39 m-2: no clock), so a look that
 *   reads it empty is never «complete» ([mayHaveBeenWritten]);
 * - a walk looks up the names of a folder it listed only when the folder had not changed for [xMs] (its `mtime`, read
 *   after the listing, so every listed name was created before it), or else [xMs] after the listing, which is at
 *   least [xMs] after each listed name was created ([namesSafeAt]): the fallback where no watch listens.
 *
 * Residue, declared (§33.1.5, RT-L1): writes through a shared memory map raise no `MODIFY`. A file mapped, kept open
 * and written after its scan is read again only by the 15-minute check; one created and never closed nor modified is
 * unwritten, read only by the weekly or manual full pass (RT-L2) until its close.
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
    /**
     * §37.2: a test seam only, the by-name set's hash of a path. Null, in production: this gate's own
     * [KeyedNameHash] (HMAC-SHA256 with a key of its own).
     */
    nameHash: ((String) -> Long)? = null,
) {
    /** §37.2: whether this gate hashes names with its own key (every gate but a test seam's). */
    internal val keyedNameHash: Boolean = nameHash == null

    private val hashName: (String) -> Long = nameHash ?: KeyedNameHash()::of

    /** §37.2, tests only: the by-name set's hash of [path] (never traced, logged or stored). */
    internal fun nameHashOf(path: String): Long = hashName(path)

    /**
     * §33.1: the files whose `CREATE` this process heard with no `MODIFY`, `MOVED_TO`, `DELETE` or `MOVED_FROM` since,
     * nor a read that found bytes ([read]), oldest first, at most [MAX_NAMES]: empty by the kernel's word.
     */
    private val opened = LinkedHashMap<String, Heard>()

    /**
     * §33.1: the files a `MODIFY` was heard on, with the last one's time and count, oldest first, at most [MAX_NAMES].
     */
    private val written = LinkedHashMap<String, Modify>()

    /**
     * §35.1: the names closed while [unwritten] (a `CREATE`, then a close, no `MODIFY`, no gap), until their next read
     * ([read]): a read with bytes breaks the premise. Oldest first, at most [MAX_NAMES]. Guarded by [opened].
     */
    private val bare = LinkedHashMap<String, Heard>()

    /**
     * §35.2: the names that were [unwritten] when a gap came, with when their `CREATE` was heard and when the gap came
     * ([Unvouched]), oldest first, at most [MAX_NAMES]. Guarded by [opened].
     */
    private val unvouched = LinkedHashMap<String, Unvouched>()

    /** When an unvouched name's `CREATE` was heard, and when the gap that unvouched it came (by [elapsedMs]). */
    private data class Unvouched(
        val heardMs: Long,
        val gapMs: Long,
    )

    /** How many names were pushed out of [unvouched] (each traced). Guarded by [opened]. */
    private var unvouchedOut = 0

    /** §35.1: the names whose close's look read bytes with no `MODIFY` and no gap, at most [MAX_NAMES]. */
    private val broken = LinkedHashSet<String>()

    /** How many reads broke the premise (each traced). Guarded by [opened]. */
    private var brokenTotal = 0

    /** Re-review 2 of look, m-1: how many names were pushed out of [opened] (each traced). Guarded by [opened]. */
    private var openedOut = 0

    /** How many names were pushed out of [written] (each traced). Guarded by [opened]. */
    private var writtenOut = 0

    /**
     * §36.2: the names a heard `MOVED_TO` brought a file to, with when, oldest first, at most [MAX_NAMES]: «may have
     * been written», whatever came before. Ended by a heard `DELETE` or `MOVED_FROM` of that name, or a listing that
     * finds it gone. Guarded by [opened].
     */
    private val moved = LinkedHashMap<String, Heard>()

    /** How many names were pushed out of [moved] (each traced). Guarded by [opened]. */
    private var movedOut = 0

    /**
     * §37.3, §39 m-2: whether a name has fallen past [pushedOut]'s bound. From then on every file not known unwritten
     * may have been written ([mayHaveBeenWritten]), whatever its last change: no time is compared (a file's mtime and
     * the gate's wall clock are not to be trusted against each other). Guarded by [opened].
     */
    private var pastBound = false

    /**
     * §36.3: the names pushed out of [written] and [moved], kept by name (a 64-bit hash, [EvictedNames]) for at least
     * [EvictedNames.CAPACITY] names: an empty read of one is never «complete», whatever its last change. Only a heard
     * `DELETE` or `MOVED_FROM` of that name ends it; a listing does not. Past that bound a name leaves the open span of
     * [pastBound] (§37.3). Memory: 2 MiB from the first push-out until the process ends. Guarded by [opened].
     */
    private val pushedOut = EvictedNames()

    /** How many names fell past [pushedOut]'s bound (each traced). Guarded by [opened]. */
    private var spansOut = 0

    /**
     * When an event was heard: by the monotonic clock and by the wall clock. [settled]: an unwritten name put back by
     * the 15-minute check after a gap ([settle]), not by a heard `CREATE`: never vouched new ([vouchesNew], §43 m-4).
     */
    data class Heard(
        val atMs: Long,
        val wallMs: Long,
        val settled: Boolean = false,
    )

    /**
     * The last `MODIFY` heard on a name: when (by [elapsedMs]) and how many so far; and by the wall clock, when the
     * gate first knew of the file ([sinceWallMs]: its `CREATE`, else its first `MODIFY`) and when the last came.
     */
    data class Modify(
        val atMs: Long,
        val seq: Long,
        val sinceWallMs: Long = 0,
        val wallMs: Long = 0,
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

    /** §40.1 (R-108, the twin): the arrivals heard and the names a listing doubted ([Arrivals]). */
    val arrivals = Arrivals(elapsedMs)

    /**
     * An event on [path], and what it tells of the file ([seen], §33.1). Nothing is looked up. True when one file
     * cannot explain it ([Arrivals.heard], §40.1): the caller counts a loss.
     */
    fun event(
        path: String,
        seen: Seen = Seen.OTHER,
    ): Boolean {
        val unexplained = arrivals.heard(path, seen)
        synchronized(opened) {
            when (seen) {
                Seen.CREATED -> created(path)
                Seen.MODIFIED -> modified(path)
                Seen.ENDED -> ended(path)
                Seen.MOVED_IN -> movedIn(path)
                Seen.CLOSED -> closed(path)
                Seen.OTHER -> Unit
            }
        }
        val folder = File(path).parent ?: return unexplained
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
        return unexplained
    }

    // Under the lock of [opened]: a CREATE; the oldest name past the bound is forgotten, counted and traced (m-1).
    private fun created(path: String) {
        written.remove(path)
        bare.remove(path)
        unvouched.remove(path)
        opened.remove(path)
        opened[path] = Heard(elapsedMs(), wallMs())
        while (opened.size > MAX_NAMES) {
            val oldest = opened.keys.first()
            opened.remove(oldest)
            openedOut++
            if (TestHooks.TRACING) TestHooks.trace("rt8 gate opened evicted total=$openedOut path=$oldest")
        }
    }

    // Under the lock of [opened]: a MODIFY; the oldest name past the bound is forgotten, counted and traced.
    private fun modified(path: String) {
        val created = opened.remove(path)
        bare.remove(path)
        unvouched.remove(path)
        val previous = written.remove(path)
        val wall = wallMs()
        val since = previous?.sinceWallMs ?: created?.wallMs ?: wall
        written[path] = Modify(elapsedMs(), (previous?.seq ?: 0L) + 1, since, wall)
        while (written.size > MAX_NAMES) {
            val oldest = written.keys.first()
            val gone = written.remove(oldest)
            writtenOut++
            // §35.3, §36.3: eviction never turns a contradiction into «complete»: the name is kept by its hash.
            if (gone != null) pushOut(oldest)
            if (TestHooks.TRACING) TestHooks.trace("rt8 gate written evicted total=$writtenOut path=$oldest")
        }
    }

    // Under the lock of [opened]: §36.3, [path] is kept by name. §37.3, §39 m-2: once a name falls past the bound,
    // every file not known unwritten may have been written, for the rest of the process.
    private fun pushOut(path: String) {
        if (!pushedOut.add(hashName(path))) return
        spansOut++
        pastBound = true
        if (TestHooks.TRACING) TestHooks.trace("rt8 gate pushed-out past bound total=$spansOut")
        // D1 (the owner's phone): how far real use is from the bound, with no path; at 1, 2, 4, 8, ... names.
        if (spansOut and (spansOut - 1) == 0) safeLog("file watch: $spansOut written names past the by-name bound")
    }

    // Under the lock of [opened]: the name no longer names the file the gate knew of. §39 m-1: no hash is computed
    // while nothing has been pushed out.
    private fun ended(path: String) {
        if (pushedOut.size > 0) pushedOut.remove(hashName(path))
        opened.remove(path)
        written.remove(path)
        moved.remove(path)
        bare.remove(path)
        unvouched.remove(path)
    }

    // Under the lock of [opened]: a MOVED_TO (§36.2). The name now holds a file that may have been written: marked,
    // whatever came before; it ends «unwritten», and no quiet wait or other `written` behaviour comes of it.
    private fun movedIn(path: String) {
        opened.remove(path)
        bare.remove(path)
        unvouched.remove(path)
        written.remove(path)
        moved.remove(path)
        moved[path] = Heard(elapsedMs(), wallMs())
        while (moved.size > MAX_NAMES) {
            val oldest = moved.keys.first()
            val gone = moved.remove(oldest)
            movedOut++
            // Pushed out by the cap: kept as an evicted written name (§36.2, §36.3).
            if (gone != null) pushOut(oldest)
            if (TestHooks.TRACING) TestHooks.trace("rt8 gate moved evicted total=$movedOut path=$oldest")
        }
    }

    // Under the lock of [opened]: a close (§35.1) ends «unwritten»; one with no MODIFY is remembered until its read.
    private fun closed(path: String) {
        // §35.2: a close settles an unvouched name too; its look follows.
        unvouched.remove(path)
        val was = opened.remove(path) ?: return
        bare.remove(path)
        bare[path] = Heard(elapsedMs(), wallMs(), was.settled)
        if (bare.size > MAX_NAMES) bare.remove(bare.keys.first())
    }

    /**
     * §35.1: [path] was read whole, [size] bytes. A name closed while unwritten ([bare]) whose read finds bytes breaks
     * the premise that a write raises `MODIFY` on that device: traced and counted, never hidden.
     *
     * §43.2 case 2 (re-review m-1): a read with bytes also ends «unwritten» ([opened]) for a name not closed yet, so
     * the gate no longer vouches it new ([vouchesNew]): content was seen. Not counted as a broken premise: before its
     * close, the name's `MODIFY` may still be on its way to the gate.
     */
    fun read(
        path: String,
        size: Long,
    ) {
        synchronized(opened) {
            if (size > 0 && opened.remove(path) != null && TestHooks.TRACING) {
                TestHooks.trace("rt8 gate opened read size=$size path=$path")
            }
            if (bare.remove(path) == null || size <= 0) return
            brokenTotal++
            broken.remove(path)
            broken.add(path)
            if (broken.size > MAX_NAMES) broken.remove(broken.first())
        }
        if (TestHooks.TRACING) TestHooks.trace("rt8 gate premise-broken size=$size path=$path")
        safeLog("file watch: a file closed with no write event read $size bytes")
    }

    /** §35.1: how many names in or under [folder] broke the premise (the matrix requires 0 per way of writing). */
    fun premiseBrokenUnder(folder: String): Int {
        val prefix = folder.trimEnd('/') + "/"
        return synchronized(opened) { broken.count { it.startsWith(prefix) } }
    }

    /** §35.1: how many reads broke the premise since the process started. */
    internal val premiseBroken: Int
        get() = synchronized(opened) { brokenTotal }

    /** §33.1: [path]'s `CREATE` was heard and no `MODIFY` since: empty by the kernel's word, nobody looks it up. */
    fun unwritten(path: String): Boolean = synchronized(opened) { path in opened }

    /** §33.2: a `MODIFY` was heard on [path] (and not forgotten): a look that reads it empty is a contradiction. */
    fun written(path: String): Boolean = synchronized(opened) { path in written }

    /**
     * §33.2, §35.3, §36.3: whether the gate cannot say «no `MODIFY` was heard» of [path]: a `MODIFY` or `MOVED_TO`
     * heard, a name pushed out of those marks and kept by name, or, once a name fell past that bound (§37.3, §39 m-2),
     * any name not known unwritten, whatever its last change (no clock is consulted). A look that reads such a file
     * empty is never «complete».
     */
    fun mayHaveBeenWritten(path: String): Boolean =
        synchronized(opened) {
            when {
                path in written || path in moved -> true
                pushedOut.size > 0 && hashName(path) in pushedOut -> true
                path in opened -> false
                else -> pastBound
            }
        }

    /**
     * Director decisions-7 §43.2, case 2: whether the gate vouches that [path] names a **new file, never written**: a
     * `CREATE` this process heard, with nothing written or moved in since, no read that found bytes (m-1) and no gap
     * (still [unwritten], or closed while unwritten and not read since: [bare]), and not a name a listing doubts
     * (§40.1, [Arrivals.doubtful]). A name the gate heard nothing of is not vouched: that is no knowledge, not a
     * `CREATE`; nor is one the 15-minute check settled after a gap ([settle]: a `MODIFY` may have been lost in it),
     * until a new `CREATE` is heard (re-review m-4 of §43). Asked before the read is told ([read] uses the close's mark
     * up).
     */
    fun vouchesNew(path: String): Boolean {
        val heard = synchronized(opened) { opened[path] ?: bare[path] }
        return heard != null && !heard.settled && !arrivals.doubtful(path)
    }

    /** The last `MODIFY` heard on [path], or null (none, or forgotten). */
    fun lastModify(path: String): Modify? = synchronized(opened) { written[path] }

    /**
     * §35.2: a real gap with no folder named (a run stopped, a kernel burst): every unwritten name becomes unvouched,
     * and no close is judged against the premise ([bare]).
     */
    fun gapAll() {
        synchronized(opened) {
            if (TestHooks.TRACING && opened.isNotEmpty()) TestHooks.trace("rt8 gate gap all opened=${opened.size}")
            unvouch { true }
            // §35.3: a gap cannot un-write a file: `written` stays.
            bare.clear()
        }
    }

    /** §35.2: a real gap in or under [folder] (its watch lost or overflowed, or found deaf). */
    fun gapUnder(folder: File) {
        val prefix = folder.path.trimEnd('/') + "/"
        synchronized(opened) {
            val a = unvouch { it.startsWith(prefix) }
            bare.keys.removeAll { it.startsWith(prefix) }
            if (TestHooks.TRACING && a) TestHooks.trace("rt8 gate gap under=${folder.path}")
        }
    }

    // Under the lock of [opened]: the unwritten names [which] selects become unvouched, the oldest past the bound
    // pushed out (counted and traced). Returns whether there was one.
    private fun unvouch(which: (String) -> Boolean): Boolean {
        val moved = opened.keys.filter(which)
        if (moved.isEmpty()) return false
        moved.forEach { p ->
            // Its CREATE's time stays its time: a listing that started after it and lacks it finds it gone (m-3).
            val heard = opened.remove(p)
            unvouched.remove(p)
            val now = elapsedMs()
            unvouched[p] = Unvouched(heard?.atMs ?: now, now)
        }
        while (unvouched.size > MAX_NAMES) {
            val oldest = unvouched.keys.first()
            unvouched.remove(oldest)
            unvouchedOut++
            if (TestHooks.TRACING) TestHooks.trace("rt8 gate unvouched evicted total=$unvouchedOut path=$oldest")
        }
        return true
    }

    /** §35.2: [path] became unvouched in a gap and nothing settled it yet. */
    fun unvouched(path: String): Boolean = synchronized(opened) { path in unvouched }

    /** §35.2: some name is unvouched: the watch reads behind, never «Tiempo real». */
    fun anyUnvouched(): Boolean = synchronized(opened) { unvouched.isNotEmpty() }

    /**
     * §35.2: the 15-minute check looked [path] up ([size]: its size then, null when it is no regular file). An
     * unvouched name is settled: read empty, it is unwritten again from then on, but not vouched new ([vouchesNew],
     * §43 m-4: the gap may have lost a `MODIFY`); otherwise it is any other file.
     */
    fun settle(
        path: String,
        size: Long?,
    ) {
        synchronized(opened) {
            if (unvouched.remove(path) == null) return
            if (size == 0L) {
                opened.remove(path)
                opened[path] = Heard(elapsedMs(), wallMs(), settled = true)
            }
        }
        if (TestHooks.TRACING) TestHooks.trace("rt8 gate settled size=$size path=$path")
    }

    /**
     * §32.1: a listing of [folder] that started at [sinceMs] (by [now], taken before the folder was read) found only
     * [names]: what the gate knew of any other name directly in it goes, but only what it heard before the listing
     * started (re-review m-3): a name created or written while the folder was read is not in its listing, and is not
     * gone. §36.4 m-1: an unvouched name under a subfolder (any depth) the listing no longer has is forgotten too, when
     * the listing started after the gap that unvouched it. A failed listing is never told.
     */
    fun listed(
        folder: File,
        names: Collection<String>,
        sinceMs: Long,
    ) {
        val prefix = folder.path.trimEnd('/') + "/"
        val present = names.toHashSet()
        val gone: (String) -> Boolean = { p ->
            p.startsWith(prefix) && p.indexOf('/', prefix.length) < 0 && p.substring(prefix.length) !in present
        }
        val goneUnder: (String) -> Boolean = { p ->
            val slash = if (p.startsWith(prefix)) p.indexOf('/', prefix.length) else -1
            slash > 0 && p.substring(prefix.length, slash) !in present
        }
        synchronized(opened) {
            opened.entries.removeAll { gone(it.key) && it.value.atMs < sinceMs }
            written.entries.removeAll { gone(it.key) && it.value.atMs < sinceMs }
            moved.entries.removeAll { gone(it.key) && it.value.atMs < sinceMs }
            bare.entries.removeAll { gone(it.key) && it.value.atMs < sinceMs }
            unvouched.entries.removeAll {
                (gone(it.key) && it.value.heardMs < sinceMs) || (goneUnder(it.key) && it.value.gapMs < sinceMs)
            }
        }
        // §40.1: a doubtful name the listing does not have is settled (none there).
        arrivals.listed(folder, present, sinceMs)
    }

    /** §29.3: a change EgtKorin heard of that names no folder (a MediaStore change); every folder waits X after it. */
    fun anyEvent() {
        synchronized(folderEvents) { everyFolderAt = elapsedMs() }
    }

    /**
     * Whether [path] may be looked up now (§33.1, §35.1): never with a `MODIFY` heard inside the quiet time ([xMs]: the
     * watch's own look comes after it), and never while [unwritten], by any pass that asks, the 15-minute check
     * ([periodic]) included; only the weekly or manual full pass, which does not ask, looks it up once. An
     * [unvouched] name only by the 15-minute check (§35.2), which then [settle]s it.
     */
    fun mayLookAgain(
        path: String,
        periodic: Boolean,
    ): Boolean =
        synchronized(opened) {
            val modify = written[path]
            val busy = modify != null && elapsedMs() - modify.atMs < xMs
            !busy && path !in opened && (periodic || path !in unvouched)
        }

    /** What an event says of a file (§33.1). */
    enum class Seen {
        /** A file's `CREATE`: empty until a `MODIFY`. */
        CREATED,

        /** A file's `MODIFY`: written; looked at a quiet time after the last one, or at the close. */
        MODIFIED,

        /** A file's `CLOSE_WRITE`: it is looked at after the debounce, and is no longer «unwritten» (§35.1). */
        CLOSED,

        /** `DELETE` or `MOVED_FROM`: the name no longer names the file the gate knew of. */
        ENDED,

        /**
         * `MOVED_TO` (§36.2): another file now has the name; it may have been written, whatever came before (a rename
         * moves the fact). Looked at after the debounce as any close (§35.1).
         */
        MOVED_IN,

        /** A folder's event, or one that says nothing of it. */
        OTHER,
    }

    /** How many names were pushed out of the bounded set of unwritten names (m-1; each traced). */
    internal val openedEvicted: Int
        get() = synchronized(opened) { openedOut }

    /** How many names were pushed out of the bounded set of unvouched names (each traced). */
    internal val unvouchedEvicted: Int
        get() = synchronized(opened) { unvouchedOut }

    /** How many names were pushed out of the bounded set of written names (each traced). */
    internal val writtenEvicted: Int
        get() = synchronized(opened) { writtenOut }

    /**
     * §36.3, §37.3: how many pushed-out names fell past the by-name bound (each traced; logged at 1, 2, 4, ... with no
     * path, for the owner's phone check D1).
     */
    val pastNameBound: Int
        get() = synchronized(opened) { spansOut }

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
