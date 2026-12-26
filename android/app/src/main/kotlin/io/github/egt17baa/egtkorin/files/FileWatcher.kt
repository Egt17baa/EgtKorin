// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.SystemClock
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.nio.file.Files

/** A watch that can be stopped (a `FileObserver`). */
fun interface Stoppable {
    fun stop()
}

/**
 * The folders watched now, those beyond [WatchedFolders.MAX_DIRS] (left to the 15-minute check), and the roots that
 * are not there to be watched ([missing]: `Download` deleted or moved, or not there yet, audit C-1 and C-2).
 */
data class WatchCoverage(
    val watched: List<File>,
    val overflow: List<File>,
    val missing: List<File> = emptyList(),
    val behind: Boolean = false,
    /**
     * Some folder may be neither watched nor listed (review N1): one the overflow's cap could not list, one whose
     * folder could not be listed, one the system could not be asked about, one with an event, a walk step or a
     * hand-over that failed, or a walk in progress. Cleared only when a full re-walk ends with nothing dropped, and not
     * while a recovery is owed ([FileWatcher.lossOf]).
     */
    val unlisted: Boolean = false,
    /**
     * No clean full re-walk within two [FileWatcher.REWALK_PERIOD_MS] by the monotonic clock, or none known:
     * a hole nobody knows of is bounded too.
     */
    val stale: Boolean = false,
) {
    /**
     * Everything the watch should cover is watched, and no possible loss waits for a recovery ([behind]):
     * only then is it «Tiempo real».
     */
    val complete: Boolean
        get() = watched.isNotEmpty() && overflow.isEmpty() && missing.isEmpty() && !unlisted && !stale && !behind
}

/** The coverage in a debug trace line (row 8 of the real-time matrix). */
internal fun WatchCoverage.traced(): String =
    "complete=$complete unlisted=$unlisted stale=$stale behind=$behind watched=${watched.size} over=${overflow.size} " +
        "missing=${missing.size}"

/**
 * The real-time watch of the [roots] (spec Plan 5b §5.4): one `FileObserver` ([observerFactory]) per folder, down to
 * each root's depth, at most [WatchedFolders.MAX_DIRS]; the rest are [WatchCoverage.overflow]. A file is handed to
 * [onPath] when it was written and closed (`CLOSE_WRITE`) or moved in (`MOVED_TO`: a browser's rename at the end of a
 * download); never on an open or a modify. `CREATE` only adds a new folder (within depth); a folder moved in is added
 * and its files handed on (both listed through [handOff], off the observers' thread). [start] reads «Acceso a todos
 * los archivos» ([access], an unknown state is not granted): without it nothing is watched. Every callback is
 * contained (logged), so one failure never stops the watch; one that may have lost something is a loss ([lossOf]).
 *
 * Audit C-1: a watch ends with its folder. A watched folder deleted or renamed (`DELETE_SELF`, `MOVE_SELF`), or seen
 * deleted or moved away by its parent (`DELETE`, `MOVED_FROM`), leaves the coverage with its subfolders; a folder
 * created or moved in at a watched path replaces the old watch. A required root ([roots]) that is gone, or not there
 * at [start], is [WatchCoverage.missing] until a [refresh] finds it again; the [optionalRoots] are read again at every
 * walk and watched while they exist (review NR3-1). [live] follows every change; [onOverflow] asks for a
 * recovery scan whenever something may have been missed.
 */
@Suppress(
    "TooManyFunctions",
    "LongParameterList",
    "LargeClass", // The watch, its losses and its claims share one lock; split, a step would hold two.
) // One function per step; every seam injected for tests.
class FileWatcher(
    private val roots: List<WatchedRoot>,
    private val observerFactory: (File, (Int, String?) -> Unit) -> Stoppable,
    private val onPath: (File) -> Unit,
    private val access: StorageAccess,
    private val handOff: (() -> Unit) -> Unit = { it() },
    private val onOverflow: () -> Unit = {},
    private val nanos: () -> Long = System::nanoTime,
    private val maxDirs: Int = WatchedFolders.MAX_DIRS,
    private val maxOverflow: Int = MAX_OVERFLOW,
    private val listDir: (File) -> List<File>? = { d -> d.listFiles()?.toList() },
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    private val optionalRoots: () -> List<WatchedRoot> = { emptyList() },
    /** When a name may be looked up; the process's own in the app. */
    private val looks: LookGate = LookGate.process,
    /** A file's `CREATE`: the debouncer looks it up X later unless it is closed first ([Debouncer.created]). */
    private val onCreated: (File) -> Unit = {},
    /** A file's `DELETE` or `MOVED_FROM`: the debouncer's word that it went. */
    private val onDeleted: (File) -> Unit = {},
    /** A file's `MODIFY`: the debouncer looks it up a quiet time after the last one ([Debouncer.modified]). */
    private val onModified: (File) -> Unit = {},
    /** The process's one count of events back to back; a test's own counter only in the tests. */
    private val burst: BurstCounter = BurstCounter.process,
    /** Runs a block after a delay in ms (the host's scope): a walk's names not yet safe to look up are typed then. */
    private val later: (Long, () -> Unit) -> Unit = { _, _ -> },
    /** Whether a path is a folder, not through a link: a lookup of the path, the seam the tests count. */
    private val isFolder: (File) -> Boolean = { f -> f.isDirectory && !Files.isSymbolicLink(f.toPath()) },
    /**
     * What a listed entry is, read once without following a link (`lstat`): a walk step
     * looks each entry up once; the seam the tests count.
     */
    private val typeOf: (File) -> EntryType = FileStamps::entry,
    /**
     * The process's claims on folders, by identity ([folderKey]); a folder
     * is claimed before its observer is created, so no second observer of it is ever made.
     */
    private val claims: WatchClaims = WatchClaims.process,
    private val folderKey: (File) -> WatchClaims.Key? = WatchClaims::keyOf,
    /**
     * The inodes this process's inotify descriptors watch now ([InotifyProbe.processInodes], one read): each walk
     * cross-checks the folders it believes watched against it. Null: no cross-check (the tests' fakes).
     */
    private val kernelWatches: (() -> Set<Long>?)? = null,
) {
    private val lock = Any()

    /**
     * The roots of the last walk (review NR3-1): the required [roots] and the [optionalRoots] that were there. Written
     * by each walk; read by [rank] and [lost].
     */
    @Volatile
    private var rootsNow: List<WatchedRoot> = roots
    private val watched = LinkedHashMap<File, Stoppable>()

    /** Under [lock]: each watched folder's claim ([claims]): its identity and the run that holds it. */
    private val claimed = HashMap<File, Pair<WatchClaims.Key, Run>>()

    /**
     * Under [lock]: whether this watcher runs (between [start] and [stop]), and which run: a stopped run creates no
     * observer, and an observer its add made after the stop is stopped at once.
     */
    private var running = false
    private var generation = 0L

    /** The claim owner: this watcher's run [gen]. */
    private data class Run(
        val watcher: FileWatcher,
        val gen: Long,
    )

    private val overflow = LinkedHashSet<File>()
    private val missing = LinkedHashSet<File>()
    private val liveState = MutableStateFlow(WatchCoverage(emptyList(), emptyList()))

    /**
     * Under [lock]: a folder was dropped (not listed) since the last full re-walk that dropped nothing ([dropped],
     * sticky; [drops] counts them), and the walks in progress ([walks]): with either, the watch is not complete.
     */
    private var dropped = false
    private var drops = 0L
    private var walks = 0

    /** Under [lock]: when (by [elapsedMs]) the last clean full re-walk started, and the watches committed so far. */
    private var cleanAtMs: Long? = null
    private var commits = 0L

    /**
     * Under [lock]: when (by [elapsedMs]) the last walk started, clean or not, and whether a re-walk was asked for by
     * a publish that found the bound passed ([publish], review NR3-4) and has not started yet.
     */
    private var walkedAtMs: Long? = null
    private var rewalkAsked = false

    /**
     * Under [lock]: when (by [elapsedMs]) a failure last asked for a recovery, and the failures since then that asked
     * for none ([lossOf]): with any, a recovery is owed, and the watch is not complete.
     */
    private var failureAskedAtMs: Long? = null
    private var owed = 0L

    /** What the watch covers now, after every change. */
    val live: StateFlow<WatchCoverage> = liveState.asStateFlow()

    /** Starts the watch (a running one is stopped first) and says what it covers. */
    fun start(): WatchCoverage {
        stop()
        synchronized(lock) { running = true }
        // The host's recovery scan at start reads every folder's files: the first walk asks for none.
        if (granted()) refresh(askRecovery = false)
        return coverage()
    }

    /**
     * Watches what is not watched yet: a root back after it was lost, a folder created while nothing saw it, a folder
     * in the overflow that now comes before a watched one ([rank], audit C-3), a watch that failed. A root that is not
     * a folder now is missing (its old watches end). Without access nothing changes.
     */
    fun refresh() = refresh(askRecovery = true)

    /**
     * A watch committed by this walk is of a folder nothing watched: the files written into it before were seen by no
     * event, so a recovery scan is asked for ([askRecovery]). A walk that throws is a loss ([lossOf]): its folders may
     * not be watched, and it is no clean one.
     */
    private fun refresh(askRecovery: Boolean) {
        if (!granted()) return
        val startedMs = elapsedMs()
        val (dropsBefore, commitsBefore) =
            synchronized(lock) {
                walks++
                walkedAtMs = startedMs
                rewalkAsked = false
                drops to commits
            }
        var walked = false
        // Kept if the walk then throws: the folders found deaf are no longer watched.
        var deaf = false
        val added: Boolean
        try {
            lossIfFailed("walk") {
                // Every folder believed watched is checked against the kernel, once per walk.
                deaf = crossCheck()
                walkAll()
                walked = true
            }
        } finally {
            added =
                synchronized(lock) {
                    walks--
                    // Review N1: cleared only by a full re-walk that dropped nothing.
                    if (walked && drops == dropsBefore) {
                        dropped = false
                        cleanAtMs = maxOf(cleanAtMs ?: startedMs, startedMs)
                    }
                    commits != commitsBefore
                }
        }
        if (TestHooks.TRACING) {
            TestHooks.trace("rt8 watch walk at=$startedMs walked=$walked added=$added cov=${coverage().traced()}")
        }
        askOwed()
        publish()
        if ((askRecovery && added) || deaf) contained("overflow") { onOverflow() }
    }

    /**
     * The folders this watcher believes watched whose inode no inotify descriptor of the process
     * watches now ([kernelWatches], one read) went deaf with no event (another observer of the folder stopped, or any
     * other silent end): each is a loss, its observer stopped and its claim released, and the walk that follows
     * watches it again. Returns whether there was one. With a folder watched, a kernel table that cannot be read,
     * nor at a second try, is a drop: whether the folder is still watched is not known, so the watch is not complete
     * until a pass reads the table. It asks for no recovery: that would only read the same table again.
     */
    @Suppress("ReturnCount") // No cross-check, an unreadable table, or no deaf folder: each ends it before the next.
    private fun crossCheck(): Boolean {
        val read = kernelWatches ?: return false
        val table = { readOr<Set<Long>?>(null) { read() } }
        val kernel = table() ?: table()
        if (kernel == null) {
            synchronized(lock) { if (watched.isNotEmpty()) drop() }
            return false
        }
        val ended =
            synchronized(lock) {
                watched.keys
                    .filter { d -> claimed[d]?.first?.let { it.path == null && it.ino !in kernel } == true }
                    .map { d ->
                        looks.gapUnder(d)
                        watched.getValue(d) to claimed.remove(d).also { watched.remove(d) }
                    }
            }
        if (ended.isEmpty()) return false
        if (TestHooks.TRACING) TestHooks.trace("rt8 watch deaf n=${ended.size}")
        safeLog("file watch: ${ended.size} watched folders no longer watched by the system; watched again")
        release(ended)
        return true
    }

    /** Stops each observer, then releases its claim (never before: a new observer would be ended by that stop). */
    private fun release(ended: List<Pair<Stoppable, Pair<WatchClaims.Key, Run>?>>) {
        ended.forEach { (observer, claim) ->
            contained("stop") { observer.stop() }
            claim?.let { (key, owner) -> claims.release(key, owner) }
        }
    }

    private fun walkAll() {
        val now = currentRoots()
        rootsNow = now
        // A watched folder that is no longer there, or under no root of now (a messaging root gone), lost its watch,
        // whether or not its end was seen.
        val watchedNow = synchronized(lock) { watched.keys.toList() }
        watchedNow.filterNot { isFolder(it) && now.any { r -> under(r.dir, it) } }.forEach { lost(it, publish = false) }
        // An overflow folder that is gone is no longer left out of the watch (review m3).
        val goneOver =
            synchronized(lock) { overflow.toList() }
                .filterNot { isFolder(it) && now.any { r -> under(r.dir, it) } }
                .toSet()
        if (goneOver.isNotEmpty()) synchronized(lock) { overflow.removeAll(goneOver) }
        val candidates = mutableListOf<Triple<WatchedRoot, File, Int>>()
        // The names this walk typed already (review m-3 of the look round): the re-list after a commit types
        // only the names it had not.
        val typed = HashSet<File>()
        for (root in now) {
            if (!isFolder(root.dir)) {
                lost(root.dir, publish = false)
                continue
            }
            synchronized(lock) { missing.remove(root.dir) }
            for ((dir, depth) in folders(root, typed)) candidates += Triple(root, dir, depth)
        }
        val known = candidates.mapTo(HashSet()) { it.second } + typed
        // The roots, the known messaging folders and the folders in use first: empty ones cannot take their slots.
        candidates
            .map { it to rank(it.second) }
            .sortedBy { it.second }
            .forEach { (c, r) ->
                val (root, dir, depth) = c
                if (add(root, dir, depth, replace = false, rank = r)) relist(root, dir, depth, known)
            }
    }

    /**
     * The roots as they are now (review NR3-1): the required [roots] (`Download`, missing
     * while it is gone) and the [optionalRoots] that exist now (the messaging folders, read again at every walk: one
     * that appears is watched, one that is gone is not missing). A list that cannot be read is a drop, and the last one
     * read stands meanwhile.
     */
    @Suppress("TooGenericExceptionCaught") // An unreadable list is a gap, never a stop.
    private fun currentRoots(): List<WatchedRoot> {
        val optional =
            try {
                optionalRoots()
            } catch (e: RuntimeException) {
                safeLog("file watch: the messaging folders could not be read", e)
                synchronized(lock) { drop() }
                rootsNow.filterNot { r -> roots.any { it.dir == r.dir } }
            }
        return (roots + optional.filterNot { o -> roots.any { it.dir == o.dir } }).distinctBy { it.dir }
    }

    /**
     * The folders of [root], breadth first, with their depth: the root, then down to its depth, no links. A folder
     * whose names may not be looked up yet (it changed within X) gives only the folders
     * already known (watched or in the overflow); its other names are typed X after its listing ([deferred]), and a
     * folder among them is then handled as a new one.
     */
    private fun folders(
        root: WatchedRoot,
        typed: MutableSet<File>,
    ): List<Pair<File, Int>> {
        val out = mutableListOf(root.dir to 0)
        var i = 0
        while (i < out.size) {
            val (dir, depth) = out[i++]
            // Taken before the folder is read; only a listing that started after a doubt settles it.
            val listedAt = looks.now()
            val entries = (if (depth < root.maxDepth) listed(dir) else null) ?: continue
            // Two entries with the same name in one listing (one of them is not the file it names);
            // Doubtful until a listing settles it.
            val twice = duplicates(dir, entries)
            if (twice.isNotEmpty()) synchronized(lock) { drop() }
            val (known, committed) =
                synchronized(lock) { entries.filter { it in watched || it in overflow } to (dir in watched) }
            val wait = waitFor(dir)
            // A folder not watched yet is listed again once its watch is committed ([relist]): that listing waits.
            if (wait > 0 && committed) {
                defer(dir, wait) { typeLater(root, dir, depth, Names(entries - known.toSet(), listedAt), false) }
            }
            val subfolders =
                if (wait > 0) {
                    known
                } else {
                    val types =
                        entries
                            .distinct()
                            .filter(::mayLook)
                            .associateWith(::type)
                            .also { typed += entries }
                    val again = lazy { listed(dir)?.map { it.name } }
                    if (unread(dir, Names(entries, listedAt), types, twice, again)) synchronized(lock) { drop() }
                    types.filterValues { it == EntryType.FOLDER }.keys
                }
            subfolders.sortedBy { it.name }.forEach { out += it to depth + 1 }
        }
        return out
    }

    /**
     * Whether the names of [dir], listed just now, may be looked up now. If not, [step]
     * runs once they may ([later]), X after the listing at most, counted as a walk until it has run: the watch is not
     * complete meanwhile. A [later] that throws leaves the names untyped: a loss ([lossOf]).
     */
    private fun deferred(
        dir: File,
        step: () -> Unit,
    ): Boolean {
        val wait = waitFor(dir)
        if (wait <= 0) return true
        defer(dir, wait, step)
        return false
    }

    /** How long (ms) until the names of [dir], listed just now, may be looked up; 0 or less: now. */
    private fun waitFor(dir: File): Long {
        val listedAt = looks.now()
        return looks.namesSafeAt(dir, listedAt) - listedAt
    }

    /** [step] after [wait] ms ([later]), counted as a walk until it has run; a failure of either is a loss. */
    @Suppress("TooGenericExceptionCaught")
    private fun defer(
        dir: File,
        wait: Long,
        step: () -> Unit,
    ) {
        if (TestHooks.TRACING) TestHooks.trace("rt8 watch defer ms=$wait dir=${dir.path}")
        synchronized(lock) { walks++ }
        try {
            later(wait) {
                try {
                    lossIfFailed("deferred walk step") { step() }
                } finally {
                    synchronized(lock) { walks-- }
                    publish()
                }
            }
        } catch (e: RuntimeException) {
            lossOf("deferral of a walk step", e)
            synchronized(lock) { walks-- }
            publish()
        }
    }

    /**
     * [dir]'s [names], typed once they may be looked up, each by one lookup ([typeOf]): a folder not watched yet
     * is handled as a new one; with [handOn] (a folder just created or moved in), its files are handed on, at most
     * [MAX_HAND_ON] (past that, or with an entry that cannot be handed on, [onOverflow] asks for a recovery scan). A
     * link is handed on when it leads to a file (its one more lookup, through the link). [checked]: [dir] was just
     * found a folder (a deferred step looks again: it may be gone since).
     */
    @Suppress("LongParameterList") // The folder, where it is, its names, and what the step does with them.
    private fun typeLater(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        listing: Names,
        handOn: Boolean,
        checked: Boolean = false,
    ) {
        if (!checked && !isFolder(dir)) return
        // Two entries with the same name in one listing (one of them is not the file it names);
        // Doubtful until a listing settles it.
        val doubled = duplicates(dir, listing.names)
        val twice = doubled.isNotEmpty()
        // Review I-1 of the look round: a name read empty and open, no event since, is a file the periodic
        // check reads; no walk looks it up again.
        val names = listing.names.distinct().filter(::mayLook)
        val types = names.associateWith { type(it) }
        if (depth < root.maxDepth) {
            names
                .filter { types[it] == EntryType.FOLDER }
                .filter { synchronized(lock) { it !in watched && it !in overflow } }
                .forEach { queueNewFolder(root, it, depth + 1) }
        }
        // The proof listing («listed and then not there»), once for this step, only if some name needs it.
        val again = lazy { listed(dir)?.map { it.name } }
        // A name of a walked folder that does not open is unread, never gone; it is doubted.
        val unread = unread(dir, listing, types, doubled, again)
        if (!handOn) {
            // No complete watch.
            if (twice || unread) synchronized(lock) { drop() }
            return
        }
        val others = names.filter { types[it] != EntryType.FOLDER }
        val files =
            others.filter {
                types[it] == EntryType.REGULAR ||
                    (types[it] == EntryType.LINK && readOr(false) { follows(it).isFile })
            }
        val left = handOnFiles(files, MAX_HAND_ON)
        if (left < 0 || twice || unsure(others.filterNot { it in files }, types, again)) {
            contained("overflow") { onOverflow() }
        }
    }

    /**
     * Whether some of [dir]'s names a walk typed ([types]) could not be opened and
     * are not established gone: of unknown type, or gone to `lstat` and still listed when [dir] is listed once more
     * ([again]: once per folder, only if some name needs it), or when that listing fails. Such a name is unread, never
     * gone. It is doubted ([Arrivals.doubt]), as the names listed twice ([twice]) are; any other typed name
     * that opened is settled, when doubted before its [listing] started ([Arrivals.settle]); and a doubted name the
     * listing has that was not settled (not typed: the gate held the lookup back; or the listing did not start after
     * the doubt) is unread too.
     */
    private fun unread(
        dir: File,
        listing: Names,
        types: Map<File, EntryType>,
        twice: Set<File>,
        again: Lazy<List<String>?>,
    ): Boolean {
        var any = false
        for ((e, type) in types) {
            val unreadable =
                type == EntryType.UNKNOWN || (type == EntryType.GONE && again.value?.contains(e.name) != false)
            when {
                unreadable -> {
                    looks.arrivals.doubt(e.path)
                    any = true
                }

                e !in twice && type != EntryType.GONE -> {
                    looks.arrivals.settle(e.path, listing.listedAtMs)
                }
            }
        }
        // Rule 2: a doubted name the listing has that was not settled (not typed, or the listing did not start after
        // the doubt) is unread too.
        if (listing.names.any { it !in twice && looks.arrivals.doubtful(it.path) }) any = true
        if (TestHooks.TRACING && any) TestHooks.trace("rt8 watch unread dir=${dir.path}")
        return any
    }

    /** A folder's names as one listing gave them, and when (by the gate's clock) that listing started. */
    private class Names(
        val names: List<File>,
        val listedAtMs: Long,
    )

    /**
     * The names listed more than once in [names], [dir]'s listing; each is doubted ([Arrivals.doubt]).
     * Review m-A: traced like any unread name of a walk (debug only; no lookup, the listing is in hand), so the
     * matrix does not take a later event on the doubted name for the first to see it.
     */
    private fun duplicates(
        dir: File,
        names: List<File>,
    ): Set<File> {
        val twice =
            names
                .groupingBy { it }
                .eachCount()
                .filterValues { it > 1 }
                .keys
                .onEach { looks.arrivals.doubt(it.path) }
        if (TestHooks.TRACING && twice.isNotEmpty()) TestHooks.trace("rt8 watch unread dir=${dir.path}")
        return twice
    }

    /**
     * Whether a walk may look [f] up: not a name read empty and open with no event since. Such a name is a
     * file (its first look read one), so no folder is missed; the 15-minute check's recovery looks it up again.
     */
    private fun mayLook(f: File): Boolean = looks.mayLookAgain(f.path, periodic = false)

    /** [link], about to be looked up through the link (its one more lookup): traced. */
    private fun follows(link: File): File = link.also { FileStamps.lookup("follow", it.path) }

    /** [f]'s type by its one lookup ([typeOf]); unknown when that fails. */
    private fun type(f: File): EntryType {
        FileStamps.lookup("type", f.path)
        return readOr(EntryType.UNKNOWN) { typeOf(f) }
    }

    /** [read]'s answer, or [otherwise] when it throws (logged). */
    @Suppress("TooGenericExceptionCaught") // Any failure to read an entry is «not known», never a stopped watch.
    private inline fun <T> readOr(
        otherwise: T,
        read: () -> T,
    ): T =
        try {
            read()
        } catch (e: Exception) {
            safeLog("file watch: a type read failed", e)
            otherwise
        }

    private fun under(
        root: File,
        dir: File,
    ): Boolean = dir == root || dir.path.startsWith(root.path.trimEnd('/') + "/")

    /**
     * Review NR-1: [dir] was listed before its watch started, so a folder made in between raised no event. Once the
     * watch is committed, [dir] is listed again (watch, then list): a subfolder that is not [known] to the walk, nor
     * watched, nor in the overflow is handled as a new folder; a listing that fails is a drop. With [handOn] (a folder
     * just created or moved in) its files are handed on ([typeLater]). Its names are typed X after the listing when it
     * changed within X ([deferred]), each by one lookup.
     */
    private fun relist(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        known: Set<File>,
        handOn: Boolean = false,
    ) {
        val listedAt = looks.now()
        val names = Names((listed(dir) ?: return).filter { it !in known }, listedAt)
        if (deferred(dir) { typeLater(root, dir, depth, names, handOn) }) {
            typeLater(root, dir, depth, names, handOn, checked = true)
        }
    }

    /**
     * [newFolder] off the observers' thread ([handOff]); counted as a walk from now, so the watch is not complete
     * while it waits (review NR-1). It, or a hand-off, that throws is a loss ([lossOf]). [heardAtMs]: when (by
     * [elapsedMs]) the folder's own event was heard, if one was (traced).
     */
    @Suppress("TooGenericExceptionCaught")
    private fun queueNewFolder(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        heardAtMs: Long? = null,
    ) {
        synchronized(lock) { walks++ }
        try {
            handOff {
                try {
                    lossIfFailed("new folder") { newFolder(root, dir, depth, heardAtMs) }
                } finally {
                    synchronized(lock) { walks-- }
                    publish()
                }
            }
        } catch (e: RuntimeException) {
            lossOf("new folder's hand-off", e)
            synchronized(lock) { walks-- }
            publish()
        }
    }

    /** A folder's entries for a walk; one that cannot be listed hides its subfolders: a drop (review N1). */
    private fun listed(dir: File): List<File>? {
        // Re-review m-3: the listing's start, taken before the folder is read.
        val at = looks.now()
        val entries = listDir(dir)
        if (entries == null) synchronized(lock) { drop() } else looks.listed(dir, entries.map { it.name }, at)
        return entries
    }

    /**
     * Under [lock]: some folder may be neither watched nor listed: the coverage is not complete until a
     * clean re-walk. The gate is not told: only events it did not hear are a gap ([LookGate.gapAll],
     * [LookGate.gapUnder]), a kernel's gap or an event that failed before the gate ([heardOrGap]), and whoever finds
     * one tells it. Without that, a name it holds as unwritten is not read by the recovery nor by the 15-minute check.
     */
    private fun drop() {
        dropped = true
        drops++
    }

    fun coverage(): WatchCoverage = synchronized(lock) { coverageLocked() }

    /** Each watched folder's observer as this watcher holds it (the tests' property: one observer per folder). */
    internal fun observersNow(): Map<File, Stoppable> = synchronized(lock) { LinkedHashMap(watched) }

    /** Under [lock]: the coverage as it reads now. */
    private fun coverageLocked(): WatchCoverage =
        WatchCoverage(
            watched.keys.toList(),
            overflow.toList(),
            missing.toList(),
            // An unvouched name is behind until an event or the 15-minute check settles it.
            behind = looks.anyUnvouched(),
            unlisted = dropped || walks > 0 || owed > 0,
            stale = stale(),
        )

    /**
     * Whether the host's backstop should re-walk now: no walk known, or the last one started [periodMs] ago or more
     * (or ahead of the monotonic clock). Read every minute by the host (review NR3-4).
     */
    fun rewalkDue(periodMs: Long = REWALK_PERIOD_MS): Boolean =
        synchronized(lock) {
            val at = walkedAtMs ?: return@synchronized true
            val now = elapsedMs()
            now < at || now - at >= periodMs
        }

    /** Under [lock]: no clean re-walk known, or one older than two periods (or ahead of the monotonic clock). */
    private fun stale(): Boolean {
        val at = cleanAtMs ?: return true
        val now = elapsedMs()
        return now < at || now - at > 2 * REWALK_PERIOD_MS
    }

    /** Stops every observer. */
    fun stop() {
        val all =
            synchronized(lock) {
                watched.map { (d, o) -> o to claimed[d] }.also {
                    watched.clear()
                    claimed.clear()
                    overflow.clear()
                    missing.clear()
                    cleanAtMs = null
                    walkedAtMs = null
                    rewalkAsked = false
                    // The next start's own recovery covers what this run owed.
                    owed = 0
                    // An add of this run still under way creates nothing, or stops what it made.
                    running = false
                    generation++
                    // A stop is a gap: no watch of this run vouches for any name any more.
                    looks.gapAll()
                }
            }
        release(all)
        publish()
    }

    // Already watched (unless [replace]), over the limit, or refused by the system: each its own end. Over the limit,
    // a folder that comes before a watched one ([rank]) takes its slot, and that one goes to the overflow (audit C-3).
    // Any failure of the factory (a folder gone meanwhile, the system's limit of watches, a watch the system did not
    // start) sends the folder to the overflow, tried again at the next refresh, and left meanwhile to the recovery
    // scans and the 15-minute check. The factory (the system call and its check) and the ranks (a listing each) run
    // outside [lock], so the events of the folders already watched are never held by them (review m4).
    // Returns whether this call committed a watch on [dir].
    //
    // The folder is claimed by its identity ([claims]) before its observer
    // is created; the loser of a race creates nothing (the same run: the folder is or will be watched; another run:
    // the folder goes to the overflow and a recovery, whose walk tries it again). A stopped run creates nothing, and
    // an observer made by an add the stop overtook is stopped at once. Every observer is stopped before its claim is
    // released ([release]).
    @Suppress("ReturnCount", "TooGenericExceptionCaught")
    private fun add(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        replace: Boolean,
        rank: Int = rank(dir),
    ): Boolean {
        val old = synchronized(lock) { if (replace) watched.remove(dir)?.let { it to claimed.remove(dir) } else null }
        old?.let { release(listOf(it)) }
        val (full, owner) =
            synchronized(lock) {
                if (!running || dir in watched) return false
                // Review N2: an overflow folder stays listed until its watch is committed ([commit]).
                (watched.size >= maxDirs) to Run(this, generation)
            }
        val victim = if (full) victimFor(rank) else null
        if (full && victim == null) {
            synchronized(lock) { overflowed(dir) }
            return false
        }
        val key = readOr<WatchClaims.Key?>(null) { folderKey(dir) } ?: WatchClaims.Key(-1, -1, dir.path)
        if (!claim(dir, key, owner)) return false
        val observer =
            try {
                observerFactory(dir) { event, name ->
                    lossIfFailed("event") { onEvent(root, dir, depth, event, name) }
                }
            } catch (e: RuntimeException) {
                safeLog("file watch: a folder could not be watched", e)
                claims.release(key, owner)
                val there = isFolder(dir)
                synchronized(lock) { if (there) overflowed(dir) else overflow.remove(dir) }
                return false
            }
        val unused = synchronized(lock) { commit(dir, observer, victim, key to owner) }
        release(unused)
        return unused.none { it.first === observer }
    }

    /**
     * Claims [dir] ([key]) for [owner] before its observer is created. Returns whether this add may create it: the same
     * run's claim means the folder is or will be watched; another run's claim sends the folder to the overflow and a
     * recovery, whose walk tries it again.
     */
    private fun claim(
        dir: File,
        key: WatchClaims.Key,
        owner: Run,
    ): Boolean =
        when (claims.claim(key, owner, dir) { readOr(null) { folderKey(it) ?: WatchClaims.goneOrNull(it) } }) {
            WatchClaims.Claim.WON -> {
                true
            }

            WatchClaims.Claim.MINE -> {
                false
            }

            WatchClaims.Claim.TAKEN -> {
                if (TestHooks.TRACING) TestHooks.trace("rt8 watch claim taken dir=${dir.path}")
                synchronized(lock) { overflowed(dir) }
                contained("overflow") { onOverflow() }
                false
            }
        }

    /**
     * Under [lock]: [observer] watches [dir], in [victim]'s slot when the watch is full. Returns the observers to stop,
     * each with its claim: [victim]'s, or [observer] itself when the run was stopped meanwhile, or another add won the
     * folder or the slot.
     */
    private fun commit(
        dir: File,
        observer: Stoppable,
        victim: File?,
        claim: Pair<WatchClaims.Key, Run>,
    ): List<Pair<Stoppable, Pair<WatchClaims.Key, Run>?>> {
        val unused = mutableListOf<Pair<Stoppable, Pair<WatchClaims.Key, Run>?>>()
        val slot = watched.size < maxDirs || (victim != null && victim in watched)
        when {
            !running || claim.second.gen != generation || dir in watched -> {
                unused += observer to claim
            }

            !slot -> {
                overflowed(dir)
                unused += observer to claim
            }

            else -> {
                if (watched.size >= maxDirs && victim != null) {
                    watched.remove(victim)?.let { unused += it to claimed.remove(victim) }
                    overflowed(victim)
                }
                watched[dir] = observer
                claimed[dir] = claim
                overflow.remove(dir)
                commits++
            }
        }
        return unused
    }

    /** The last watched folder that comes after [rank]; null when none does. Ranked outside [lock] (review m4). */
    private fun victimFor(rank: Int): File? {
        if (rank >= RANK_EMPTY) return null
        val now = synchronized(lock) { watched.keys.toList() }
        return now
            .map { it to rank(it) }
            .filter { it.second > rank }
            .maxByOrNull { it.second }
            ?.first
    }

    /** Under [lock]: [dir] is left out of the watch; at most [MAX_OVERFLOW] are listed (review m3). */
    private fun overflowed(dir: File) {
        // No watch listens to [dir]: a gap there.
        looks.gapUnder(dir)
        if (dir in overflow) return
        if (overflow.size < maxOverflow) overflow += dir else drop()
    }

    /**
     * Which folders take the slots first (audit C-3): a root, then a known messaging folder that saves into
     * `Download` ([WatchedFolders.KNOWN_SUBFOLDERS]) or one inside it, then a folder with something in it, then an
     * empty one ([RANK_EMPTY]).
     */
    private fun rank(dir: File): Int =
        when {
            rootsNow.any { it.dir == dir } -> RANK_ROOT
            known(dir) -> RANK_KNOWN
            dir.list()?.isNotEmpty() == true -> RANK_IN_USE
            else -> RANK_EMPTY
        }

    private fun known(dir: File): Boolean =
        rootsNow.any { root ->
            WatchedFolders.KNOWN_SUBFOLDERS.any { name ->
                val k = File(root.dir, name)
                dir == k || dir.path.startsWith(k.path + "/")
            }
        }

    /**
     * What [mask] tells the gate of a file. A file moved in may have been
     * written, whatever came before; a DELETE or MOVED_FROM ends a name.
     */
    private fun seen(
        mask: Int,
        isDir: Boolean,
    ): LookGate.Seen =
        when {
            isDir -> LookGate.Seen.OTHER
            mask and FileObserver.MOVED_TO != 0 -> LookGate.Seen.MOVED_IN
            mask and ENDS_OPEN != 0 -> LookGate.Seen.ENDED
            mask and FileObserver.CREATE != 0 -> LookGate.Seen.CREATED
            mask and FileObserver.MODIFY != 0 -> LookGate.Seen.MODIFIED
            mask and FileObserver.CLOSE_WRITE != 0 -> LookGate.Seen.CLOSED
            else -> LookGate.Seen.OTHER
        }

    private fun onEvent(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        event: Int,
        name: String?,
    ) {
        heardOrGap(dir) { counted(dir, event, name) }
        val mask = event and FileObserver.ALL_EVENTS
        if (name.isNullOrEmpty()) {
            // The watched folder itself was deleted or moved: its watch is over (audit C-1).
            if (mask and (FileObserver.DELETE_SELF or FileObserver.MOVE_SELF) != 0) lost(dir, publish = true)
            return
        }
        val target = File(dir, name)
        // Nothing is looked up at an event. Folder or file is the event's own IN_ISDIR
        // bit; every event on a name ends what the gate knew of it ([LookGate.event]).
        val isDir = event and IN_ISDIR != 0
        val unexplained = heardOrGap(dir) { looks.event(target.path, seen(mask, isDir)) }
        if (TestHooks.TRACING) {
            TestHooks.trace("rt8 ev mask=${Integer.toHexString(mask)} dir=$isDir path=${target.path}")
        }
        // An arrival one file cannot explain, or any event on a name a listing doubted, is a loss: a
        // recovery lists the folder (only a listing settles such a name).
        if (unexplained) contained("overflow") { onOverflow() }
        if (mask and (FileObserver.DELETE or FileObserver.MOVED_FROM) != 0) {
            if (synchronized(lock) { target in watched || target in overflow }) lost(target, publish = true)
            // The kernel's word that a file went; a wait that then finds no stamp is no loss (unless
            // the name is doubted; then the event was counted a loss just above, and only a listing settles it).
            if (!isDir) lossIfFailed("deleted") { onDeleted(target) }
            return
        }
        when {
            isDir && mask and (FileObserver.CREATE or FileObserver.MOVED_TO) != 0 -> {
                // Listed off the observers' shared thread (audit D-2): a big folder never holds other folders' events.
                if (depth < root.maxDepth) queueNewFolder(root, target, depth + 1, elapsedMs())
            }

            isDir -> {
                Unit
            }

            else -> {
                onFile(target, mask)
            }
        }
    }

    /**
     * [block], the part of an event in [dir] up to the gate. If it throws, the gate did not hear the event and may hold
     * its file as unwritten, which nobody looks up: a gap under [dir], so the 15-minute check reads it. The caller
     * counts the loss.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever failed goes on to the caller.
    private inline fun <T> heardOrGap(
        dir: File,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: Exception) {
            contained("gap") { looks.gapUnder(dir) }
            throw e
        }

    /** A file's event ([mask]) on [target], after the gate heard it. Nothing looked up. */
    private fun onFile(
        target: File,
        mask: Int,
    ) {
        when {
            mask and FileObserver.MOVED_TO != 0 -> {
                onPath(target)
            }

            // A close always leads to a look after the debounce, MODIFY heard or not (the gate heard it first:
            // the name is no longer «unwritten»).
            mask and FileObserver.CLOSE_WRITE != 0 -> {
                onPath(target)
            }

            // Looked up a quiet time after its last MODIFY, or at its close; a writer that never closes is read.
            mask and FileObserver.MODIFY != 0 -> {
                onModified(target)
            }

            // Empty until a MODIFY; nothing waits for it.
            mask and FileObserver.CREATE != 0 -> {
                onCreated(target)
            }
        }
    }

    /**
     * Audit C-5: the system's event queue overflows in a flood, and that overflow reaches no watch (it has no
     * folder). It is seen as its reader drains the full queue: [BURST_EVENTS] events delivered back to back, counted
     * by the process's one [BurstCounter] (a twin of the event before it is not counted, reading (c)),
     * ask for a recovery scan, and again at every further [BURST_EVENTS] of the same run, and are a drop
     * (review NR-2): the events of new folders may be lost, so the watch is not complete until a full re-walk drops
     * nothing. O(1), no I/O. A false burst (a person's app writing that fast) only costs a recovery.
     */
    private fun counted(
        dir: File,
        event: Int,
        name: String?,
    ) {
        if (!burst.heard(dir.path, event, name, nanos())) return
        if (TestHooks.TRACING) TestHooks.trace("rt8 watch burst")
        synchronized(lock) { drop() }
        // The kernel dropped events: a gap everywhere.
        looks.gapAll()
        publish()
        contained("overflow") { onOverflow() }
    }

    /**
     * [dir] is gone (deleted, or moved away): its watch and its subfolders' end, and none of them stays in the
     * overflow. A root gone is missing. A recovery scan is asked for when this came from an event.
     */
    private fun lost(
        dir: File,
        publish: Boolean,
    ) {
        val prefix = dir.path.trimEnd('/') + "/"
        val under: (File) -> Boolean = { it == dir || it.path.startsWith(prefix) }
        val ended =
            synchronized(lock) {
                val gone = watched.keys.filter(under)
                overflow.removeAll(under)
                looks.gapUnder(dir)
                // Only a required root is missing when gone; a messaging root gone is no gap (review NR3-1).
                if (roots.any { it.dir == dir }) missing += dir
                gone.mapNotNull { d -> watched.remove(d)?.let { it to claimed.remove(d) } }
            }
        release(ended)
        if (publish) {
            publish()
            contained("overflow") { onOverflow() }
        }
    }

    /**
     * A folder created or moved in: watched (with its subfolders within depth), replacing a watch of the same path
     * whose end was not seen. Each folder is listed again after its watch starts ([relist], review NR-1), and the files
     * already in it are handed on (created or moved in alike: a file closed before the watch raised no event; one
     * closed after it raises one too, and the queue takes a path once), at most [MAX_HAND_ON]: past that, [onOverflow]
     * asks for a recovery scan, which lists them. Runs counted as a walk ([queueNewFolder]).
     */
    private fun newFolder(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        heardAtMs: Long? = null,
    ) {
        // Gone before its hand-off (created and deleted at once): nothing to watch, nothing left over (review m3).
        if (!isFolder(dir)) return
        val started = add(root, dir, depth, replace = true)
        // How long from the folder's event to its observer started (a name made in between is unheard).
        if (TestHooks.TRACING && started && heardAtMs != null) {
            TestHooks.trace("rt8 watch observer_started ms=${elapsedMs() - heardAtMs} dir=${dir.path}")
        }
        // Its subfolders are handled as new folders by the re-list, each its own hand-on; its names wait X when it
        // changed within X, and its files are handed on then.
        relist(root, dir, depth, emptySet(), handOn = true)
    }

    /**
     * Whether some of a folder's [entries] (not handed on) cannot be and are not established gone (review C-1): by
     * their one lookup ([types]) a file, a folder or of unknown type; or gone to `lstat` and still listed when
     * the folder is listed once more ([again]; a name this process cannot address), or when that
     * listing fails.
     */
    private fun unsure(
        entries: List<File>,
        types: Map<File, EntryType>,
        again: Lazy<List<String>?>,
    ): Boolean =
        entries.any { e ->
            val type = types[e] ?: EntryType.UNKNOWN
            if (type == EntryType.GONE) again.value?.contains(e.name) != false else type.mustBeRead
        }

    /** Hands on at most [left] of [files]; returns how many more may go, or -1 once some were left over. */
    private fun handOnFiles(
        files: List<File>,
        left: Int,
    ): Int {
        files.take(left).forEach { f -> lossIfFailed("new folder's file") { onPath(f) } }
        return if (files.size > left) -1 else left - files.size
    }

    /**
     * Publishes the coverage as it reads now. Review NR3-4: a publish that finds no walk
     * started within two periods (a phone asleep for hours: the monotonic clock counts the sleep) publishes it stale,
     * never complete, and asks for a re-walk at once ([handOff]), once: the stale state lasts one re-walk. A walk that
     * ran and was not clean asks for none here (no loop): the host's tick re-walks it every period. Set under [lock],
     * so an older coverage never takes the place of a newer one: whoever collects [live] does it on a dispatcher of its
     * own, never inside this call.
     */
    private fun publish() {
        val (before, now, ask) =
            synchronized(lock) {
                val before = liveState.value
                val c = coverageLocked()
                val ask = c.stale && overdue() && !rewalkAsked
                if (ask) rewalkAsked = true
                liveState.value = c
                Triple(before, c, ask)
            }
        if (TestHooks.TRACING && now.complete != before.complete) {
            TestHooks.trace("rt8 watch publish cov=${now.traced()}")
        }
        if (ask) contained("re-walk") { handOff { contained("re-walk") { refresh() } } }
    }

    /** Under [lock]: a walk started in this run, and none for more than two periods (or one ahead of the clock). */
    private fun overdue(): Boolean {
        val at = walkedAtMs ?: return false
        val now = elapsedMs()
        return now < at || now - at > 2 * REWALK_PERIOD_MS
    }

    /**
     * Something outside the watcher dropped a file the watch saw (matrix F-1: the debouncer's cap): a drop, so the
     * watch is not complete until a full re-walk drops nothing (review NR-2). Not a gap:
     * every event was heard, so the gate forgets nothing.
     */
    fun dropped() {
        if (TestHooks.TRACING) TestHooks.trace("rt8 watch dropped")
        synchronized(lock) { drop() }
        publish()
    }

    /**
     * [what] failed with [e], so a file or a folder may have been missed: a drop, published, and one recovery
     * ([onOverflow]), at most one every [REWALK_PERIOD_MS] by the monotonic clock, so that what fails every time makes
     * no loop. A failure within that time owes it: the watch is not complete until the first walk after it asks
     * ([askOwed]).
     */
    private fun lossOf(
        what: String,
        e: Exception,
    ) {
        safeLog("file watch: $what failed", e)
        val ask =
            synchronized(lock) {
                drop()
                mayAsk().also { if (!it && running) owed++ }
            }
        publish()
        if (ask) contained("overflow") { onOverflow() }
    }

    /** The recovery owed by failures ([lossOf]), once it may be asked for; owed until it was. */
    private fun askOwed() {
        val paid = synchronized(lock) { if (owed > 0 && mayAsk()) owed else 0 }
        if (paid == 0L) return
        contained("overflow") {
            onOverflow()
            // One that failed meanwhile is still owed.
            synchronized(lock) { owed = maxOf(0, owed - paid) }
        }
    }

    /** Under [lock]: whether a failure may ask for a recovery now; if so, it counts as asked. */
    private fun mayAsk(): Boolean {
        val now = elapsedMs()
        val free = failureAskedAtMs?.let { now < it || now - it >= REWALK_PERIOD_MS } ?: true
        if (free) failureAskedAtMs = now
        return free
    }

    /** Publishes the coverage as it reads now (its age included): the host's own re-walk calls it every period. */
    fun republish() = publish()

    @Suppress("TooGenericExceptionCaught") // An unreadable app op is no access.
    private fun granted(): Boolean =
        try {
            access.granted()
        } catch (e: RuntimeException) {
            safeLog("file watch: access unreadable", e)
            false
        }

    @Suppress("TooGenericExceptionCaught") // A callback must never stop the watch (global constraints).
    private inline fun contained(
        what: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: Exception) {
            safeLog("file watch: $what failed", e)
        }
    }

    /** As [contained], for what may have lost a file or a folder when it fails ([lossOf]). */
    @Suppress("TooGenericExceptionCaught") // A callback must never stop the watch (global constraints).
    private inline fun lossIfFailed(
        what: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: Exception) {
            lossOf(what, e)
        }
    }

    internal companion object {
        private const val RANK_ROOT = 0
        private const val RANK_KNOWN = 1
        private const val RANK_IN_USE = 2
        private const val RANK_EMPTY = 3

        /** The most folders kept in the overflow (review m3); past it the watch is still not complete. */
        const val MAX_OVERFLOW = 1_024

        /** The most files of a folder moved in that are handed on one by one (audit D-2). */
        const val MAX_HAND_ON = 512

        /** [BurstCounter.BURST_EVENTS]: events back to back that make a burst (CI logs each image's queue). */
        const val BURST_EVENTS = BurstCounter.BURST_EVENTS

        /** The events after which a created file is no longer open (or no longer there by that name). */
        private const val ENDS_OPEN = FileObserver.MOVED_TO or FileObserver.DELETE or FileObserver.MOVED_FROM

        /** inotify's bit for an event about a folder, as `FileObserver` hands the event's mask over. */
        const val IN_ISDIR = 0x40000000

        /** How often the host re-walks the folders by itself. */
        const val REWALK_PERIOD_MS = 15 * 60_000L

        /** The folders of [root], breadth first, with their depth: the root, then down to its depth. No links. */
        fun walk(
            root: WatchedRoot,
            listDir: (File) -> List<File>? = { d -> d.listFiles()?.toList() },
        ): List<Pair<File, Int>> {
            val out = mutableListOf(root.dir to 0)
            var i = 0
            while (i < out.size) {
                val (dir, depth) = out[i++]
                if (depth >= root.maxDepth) continue
                listDir(dir)
                    .orEmpty()
                    .filter { it.isDirectory && !Files.isSymbolicLink(it.toPath()) }
                    .sortedBy { it.name }
                    .forEach { out += it to depth + 1 }
            }
            return out
        }

        /**
         * The real observer on [dir], started at once: `CLOSE_WRITE | MOVED_TO | CREATE | MODIFY`, and the ends
         * of folders
         * (`DELETE_SELF | MOVE_SELF | DELETE | MOVED_FROM`, audit C-1).
         */
        fun androidObserver(
            dir: File,
            callback: (Int, String?) -> Unit,
        ): Stoppable {
            val mask =
                FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO or FileObserver.CREATE or FileObserver.MODIFY or
                    FileObserver.DELETE_SELF or FileObserver.MOVE_SELF or FileObserver.DELETE or FileObserver.MOVED_FROM
            val observer =
                object : FileObserver(dir, mask) {
                    override fun onEvent(
                        event: Int,
                        path: String?,
                    ) = callback(event, path)
                }
            observer.startWatching()
            // `startWatching` does not throw when the system refuses the watch (audit C-3): checked by its effect. The
            // stop of a refused start ends only a watch this observer alone made: the folder was claimed before it
            // was created ([WatchClaims]), so no other observer of this process watches it.
            val started = InotifyProbe.watching(dir)
            if (!started) observer.stopWatching()
            check(started) { "file watch: the system did not start the watch" }
            return Stoppable { observer.stopWatching() }
        }
    }
}
