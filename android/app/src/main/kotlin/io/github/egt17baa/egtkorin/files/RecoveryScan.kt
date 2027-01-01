// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.RestoredFileDao
import io.github.egt17baa.egtkorin.data.eachPage
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import java.io.File

/** What a recovery pass did: paths the queue took, and rows of files whose absence was established. */
data class RecoveryResult(
    val queued: Int,
    val forgotten: Int,
    /** Paths to scan the queue could not take now (too many waiting): a later recovery offers them again. */
    val refused: Int = 0,
    /** Folders this pass could not list, or 1 when it read nothing for want of access: not a complete pass. */
    val unread: Int = 0,
)

/** Where the watch hands a path: true when it was taken (see [FileScanQueue.offer]). */
fun interface FileOffers {
    fun offer(path: String): Boolean

    /** Paths taken by [offer] and then thrown away unscanned: each is a loss. */
    val losses: Flow<Unit> get() = emptyFlow()

    /**
     * An arrival whose first look found the file the stored row already describes
     * (one file cannot explain it): each is a loss.
     */
    val unexplained: Flow<Unit> get() = emptyFlow()
}

/**
 * The recovery scan (spec Plan 5b §5.4, «Si el sistema mata el servicio»): after a start, a restart of the service, a
 * change seen by the MediaStore observer or a full queue, it lists the watched folders ([roots], to their depth) and
 * offers [queue] every regular file with no row, or that the queue would not count as unchanged
 * ([FileIdentities.sameFile] on an [emulated] volume: device, inode, size, mtime and ctime all the stored ones, any
 * difference counts, never «newer than»; a row without them, or another volume, is always offered), or a container
 * whose entries were compared with another `hashes` list than the one of now ([hashesListAt]; Task 16's note: without
 * this, a container is matched again only when someone offers its path). A restored file's row carries no identity
 * ([Quarantine]'s restored result, [S10]: the file was just written, within the racy window): it is offered and read
 * once more, and the restore exempts it (review F-M4).
 *
 * Then it forgets the rows under a root of the files no longer there, and only when their absence is established
 * [S22] ([Absence]): with the access granted before and after, and a listed parent without the name. A root or a
 * folder that cannot be listed (not mounted, permission denied, an I/O error) says nothing about its files. Without
 * access nothing is read, offered or forgotten.
 */
@Suppress("LongParameterList", "TooManyFunctions") // Reads as parameters (tests make them fail); one function a step.
class RecoveryScan(
    private val roots: () -> List<WatchedRoot>,
    private val results: FileScanDao,
    /** The user's restores: one goes with the row of its file once that file's absence is established (audit M1). */
    private val restored: RestoredFileDao,
    private val queue: FileOffers,
    private val access: StorageAccess,
    /** Tests only: a file's stamp (`stat`, through a link); with [entry], it stands in for [look]. */
    private val stamp: ((File) -> FileIdentity?)? = null,
    private val listDir: (File) -> List<String>? = { FullScanWalker.boundedList(it, Int.MAX_VALUE)?.toList() },
    private val hashesListAt: () -> Long? = { null },
    /** The clock the queue stamps `scannedAtMs` with: a row scanned since this run started is never forgotten. */
    private val clock: () -> Long = System::currentTimeMillis,
    /** Whether a file is on an emulated volume ([FileIdentities.emulated]); not known ⇒ not emulated. */
    private val emulated: (File) -> Boolean = { false },
    /** Tests only: what a listed entry is without following a link; with [stamp], it stands in for [look]. */
    private val entry: ((File) -> EntryType)? = null,
    /** When a name may be looked up; the process's own in the app. */
    private val looks: LookGate = LookGate.process,
    /**
     * The 15-minute check: a pass not timed by the writer. It looks up no unwritten name either, but
     * it looks up an unvouched one, once, and settles it.
     */
    private val periodic: Boolean = false,
    /**
     * A listed entry read once: its type, without following a link, and its stamp when it
     * is a regular file ([FileStamps.look], one `lstat`). Null: [FileStamps.look], or the tests' [stamp] and [entry].
     */
    look: ((File) -> Looked)? = null,
) {
    private val lookOnce: (File) -> Looked =
        look ?: if (stamp == null && entry == null) {
            FileStamps::look
        } else {
            { f ->
                val type = (entry ?: FileStamps::entry)(f)
                val linked = type == EntryType.REGULAR || type == EntryType.LINK
                Looked(type, if (linked) (stamp ?: FileStamps::read)(f) else null)
            }
        }

    /** A link's stamp, through the link (`stat`): the only second lookup of an entry, for a link only. */
    private val followStamp: (File) -> FileIdentity? = stamp ?: FileStamps::read

    /** Re-review m-3: when (by the gate's clock) each folder's listing of this pass started (cleared per pass). */
    private val listingStarts = java.util.concurrent.ConcurrentHashMap<File, Long>()

    /** How many listings' starts are kept (the running pass's only). */
    internal val listingsKept: Int
        get() = listingStarts.size

    /** Debug trace only (row 8 of the real-time matrix): the number of this scan's runs, and the roots of the last. */
    private var runs = 0

    @Volatile
    private var lastRoots: List<WatchedRoot> = emptyList()

    suspend fun run(): RecoveryResult {
        if (!Absence.granted(access)) return RecoveryResult(0, 0, unread = 1)
        // The starts of the last pass's listings are not this pass's.
        listingStarts.clear()
        val startedAt = clock()
        val run = ++runs
        if (TestHooks.TRACING) TestHooks.trace("rt8 rs start run=$run at=$startedAt")
        val listAt = contained("list date") { hashesListAt() }
        var queued = 0
        var refused = 0
        var forgotten = 0
        var unread = 0
        val walked = roots()
        if (TestHooks.TRACING) lastRoots = walked
        for (root in walked) {
            val listings = HashMap<File, List<String>?>()
            val listed: (File) -> List<String>? = { d ->
                listings.getOrPut(d) {
                    // Re-review m-3: the listing's start, taken before the folder is read.
                    listingStarts[d] = looks.now()
                    contained("list") { listDir(d) }
                }
            }
            if (listed(root.dir) == null) {
                unread++
                continue
            }
            val seen = HashSet<String>()
            val (found, untyped) = files(root, listed)
            unread += untyped
            for ((file, looked) in found) {
                seen += file.path
                when (offered(file, looked, listAt, run)) {
                    Offered.UNREAD -> unread++
                    Offered.QUEUED -> queued++
                    Offered.REFUSED -> refused++
                    Offered.NONE -> Unit
                }
            }
            // A folder that could not be listed hid its files from this pass.
            unread += listings.values.count { it == null }
            forgotten += forget(root, seen, startedAt)
        }
        // Access lost on the way: a listing without it may read as empty.
        if (!Absence.granted(access)) unread++
        return ended(run, RecoveryResult(queued, forgotten, refused, unread))
    }

    /** Logs how [run] ended and returns its [result]. */
    private fun ended(
        run: Int,
        result: RecoveryResult,
    ): RecoveryResult {
        // Every build: how many could not be read, never which (the paths are in the debug trace only).
        if (result.unread > 0) {
            safeLog("file recovery: ${result.unread} entries or folders could not be read; the watch stays delayed")
        }
        if (TestHooks.TRACING) {
            TestHooks.trace(
                "rt8 rs end run=$run queued=${result.queued} refused=${result.refused} forgotten=${result.forgotten}",
            )
        }
        return result
    }

    /**
     * The entries under [root] down to its depth that are not folders (their stamp decides), and how many entries
     * were of a type that could not be read (review C-1: unread, never «a file with no stamp»).
     */
    private suspend fun files(
        root: WatchedRoot,
        listed: (File) -> List<String>?,
    ): Pair<List<Pair<File, Looked>>, Int> {
        val found = ArrayList<Pair<File, Looked>>()
        var untyped = 0
        var level = listOf(root.dir)
        for (depth in 0..root.maxDepth) {
            val next = ArrayList<File>()
            for (dir in level) {
                val (dirs, others, unknown) = children(dir, listed)
                found += others
                untyped += unknown
                if (depth < root.maxDepth) next += dirs
            }
            level = next
        }
        return found to untyped
    }

    /**
     * [dir]'s folders, its other entries, and how many entries are of a type that could not be read. The type is read
     * once, without following a link ([lookOnce], with the stamp of a regular file); a link counts as a folder only if
     * it leads to one (as before).
     */
    @Suppress("CyclomaticComplexMethod") // One look at each name, and what it may turn out to be.
    private suspend fun children(
        dir: File,
        listed: (File) -> List<String>?,
    ): Triple<List<File>, List<Pair<File, Looked>>, Int> {
        val dirs = ArrayList<File>()
        val others = ArrayList<Pair<File, Looked>>()
        var unknown = 0
        // Names that did not open, or listed twice; and whether one was not looked up now.
        var strange = 0
        var held = false
        // The folder listed once more, only if some entry needs it (null inside: that listing failed).
        val again by lazy { contained("list") { listDir(dir) } }
        val listing = listed(dir)
        val names = listing.orEmpty()
        val started = listingStarts[dir]
        noteListed(dir, listing)
        awaitLook(dir)
        // Two entries with the same name in one listing count one unread (one of
        // them is not the file it names); the file the name opens is still compared, once.
        val twice =
            names
                .groupingBy { it }
                .eachCount()
                .filterValues { it > 1 }
                .keys
        for (f in names.distinct().sorted().map { File(dir, it) }) {
            val duplicate = f.name in twice
            if (duplicate) unknown += unread(f, DUPLICATE).also { strange++ }
            // A name with a MODIFY inside the quiet time (the watch reads it after), or created and
            // never written nor closed (empty by the kernel's word), is not looked up.
            if (!looks.mayLookAgain(f.path, periodic)) {
                held = true
                unknown += notLookedAt(f, duplicate)
                continue
            }
            // Listed, yet gone: a contradiction, not an absence. Listed once more: a name still
            // there (one this process cannot address), or a listing that fails, is unknown; one gone between the two
            // looks is gone.
            // One lookup: the type and, for a regular file, the stamp the comparison uses.
            val looked = contained("type") { lookOnce(f) } ?: Looked(EntryType.UNKNOWN, null)
            // The 15-minute check's one look settles an unvouched name (read empty: unwritten again).
            if (periodic) looks.settle(f.path, looked.stamp?.size?.takeIf { looked.type == EntryType.REGULAR })
            unknown += settleOpened(f, looked.type, started, duplicate)
            when (looked.type) {
                EntryType.FOLDER -> {
                    dirs += f
                }

                EntryType.LINK -> {
                    if (leadsToFolder(f)) dirs += f else others += f to looked
                }

                // A name listed twice counted its one unread already.
                EntryType.UNKNOWN, EntryType.GONE -> {
                    if (!duplicate) unknown += unopened(f, looked.type) { again }.also { strange += it }
                }

                EntryType.OTHER, EntryType.REGULAR -> {
                    others += f to looked
                }
            }
        }
        if (strange > 0 && !held) others += byBytes(dir)
        return Triple(dirs, others, unknown)
    }

    /**
     * The files of [dir] whose name is not text, by their bytes: read as any other. The names that the listing gives
     * them count unread all the same, and so does a folder: what happens to them has a name that says nothing, so the
     * watch cannot answer for them.
     */
    private suspend fun byBytes(dir: File): List<Pair<File, Looked>> {
        val read = contained("names") { ByteNames.list(dir) } ?: return emptyList()
        awaitLook(dir)
        return read.entries.filter { it.kind == NamedByBytes.Kind.FILE }.map { entry ->
            val file = File(dir, entry.name)
            file to Looked(EntryType.REGULAR, contained("stamp") { followStamp(file) })
        }
    }

    /** Whether the link [f] leads to a folder: its one more lookup, through the link, traced. */
    private fun leadsToFolder(f: File): Boolean {
        FileStamps.lookup("follow", f.path)
        return contained("stat") { f.isDirectory } == true
    }

    /**
     * A name this listing has once and does not look up (the gate holds the lookup back). If a listing
     * doubted it, it is not settled: still unread (1); else nothing (0). A [duplicate] counted its one unread already.
     */
    private fun notLookedAt(
        file: File,
        duplicate: Boolean,
    ): Int = if (!duplicate && looks.arrivals.doubtful(file.path)) unread(file, DOUBTED) else 0

    /**
     * A name listed once that opened (of [type]) settles a doubt raised before its listing started
     * ([listedAtMs]; only a listing settles one, and a listing whose start is not known settles nothing). A doubt that
     * is left (the listing did not start after it) still counts unread (1). A name that did not open, or listed twice
     * ([duplicate]), is counted by its own branch (0 here).
     */
    private fun settleOpened(
        file: File,
        type: EntryType,
        listedAtMs: Long?,
        duplicate: Boolean,
    ): Int {
        if (duplicate || type == EntryType.UNKNOWN || type == EntryType.GONE) return 0
        if (listedAtMs != null) looks.arrivals.settle(file.path, listedAtMs)
        return if (looks.arrivals.doubtful(file.path)) unread(file, DOUBTED) else 0
    }

    /**
     * What the gate heard of a name before its listing of [dir] started, and that listing no longer has, goes
     * (re-review m-3). A listing whose start is not known forgets nothing.
     */
    private fun noteListed(
        dir: File,
        listing: List<String>?,
    ) {
        val at = listingStarts[dir] ?: return
        if (listing != null) looks.listed(dir, listing, at)
    }

    /**
     * [dir] was just listed; its names are looked up only once they may be, at once when
     * it had not changed for X, else X after the listing.
     */
    private suspend fun awaitLook(dir: File) {
        val listedAt = looks.now()
        val wait = looks.namesSafeAt(dir, listedAt) - listedAt
        if (wait <= 0) return
        if (TestHooks.TRACING) TestHooks.trace("rt8 rs defer ms=$wait dir=${dir.path}")
        delay(wait)
    }

    /**
     * An entry this pass could not read: named with its [type] in the debug trace only (a path is
     * never written to a release log); counted once, as 1.
     */
    private fun unread(
        file: File,
        type: EntryType,
    ): Int = unread(file, type.name)

    /**
     * A listed name that did not open: of unknown type, unread; gone to `lstat`, its folder
     * listed once more ([again], once per folder pass; null: that listing failed): still listed there, or that listing
     * failed, unread; no longer listed, gone (0). Never gone without that proof. Once counted
     * unread ([unread] doubts it), the name is settled only by a listing, never by a heard `DELETE` or `MOVED_FROM`.
     */
    private fun unopened(
        file: File,
        type: EntryType,
        again: () -> List<String>?,
    ): Int = if (type == EntryType.GONE && again()?.contains(file.name) == false) 0 else unread(file, type)

    /** [unread] with its reason as traced: a type, [DUPLICATE] (a name listed twice) or [DOUBTED]. */
    private fun unread(
        file: File,
        type: String,
    ): Int {
        if (TestHooks.TRACING) TestHooks.trace("rt8 rs unread type=$type path=${file.path}")
        // Doubtful until a listing of its folder settles it; any event on it is a loss meanwhile.
        looks.arrivals.doubt(file.path)
        return 1
    }

    /** What became of [file] in this pass: not to be offered, taken, refused, or not compared ([needsScan] null). */
    private enum class Offered { NONE, QUEUED, REFUSED, UNREAD }

    private suspend fun offered(
        file: File,
        looked: Looked,
        listAt: Long?,
        run: Int,
    ): Offered =
        when (needsScan(file, looked, listAt, run)) {
            null -> Offered.UNREAD
            false -> Offered.NONE
            true -> if (queue.offer(file.path)) Offered.QUEUED else Offered.REFUSED
        }

    /**
     * Whether [file] is to be offered; null when it could not be compared (review C-1): its stamp cannot be read and,
     * read without following a link, it is a regular file, a folder or of unknown type. Gone, a link or another kind
     * (a FIFO, a socket) with no stamp is nothing to read.
     */
    @Suppress("ReturnCount") // Unreadable, no row, or compared.
    private suspend fun needsScan(
        file: File,
        looked: Looked,
        listAt: Long?,
        run: Int,
    ): Boolean? {
        // The stamp of the walk's one lookup; a link's, through the link.
        val now = looked.stamp ?: if (looked.type == EntryType.LINK) contained("stamp") { followStamp(file) } else null
        if (now == null) {
            if (TestHooks.TRACING) TestHooks.trace("rt8 rs nostat run=$run path=${file.path}")
            if (!looked.type.mustBeRead) return false
            unread(file, looked.type)
            return null
        }
        val row = results.get(file.path)
        if (row == null) {
            if (TestHooks.TRACING && now.size == 0L) {
                TestHooks.trace("rt8 rs norow run=$run stat=${now.traced()} path=${file.path}")
            }
            return true
        }
        // The queue's own decision (audit R-1/I1): only on an emulated volume, with all five values the stored ones.
        val same = contained("volume") { emulated(file) } == true && FileIdentities.sameFile(row, now)
        traceRow(file, row, now, same, run)
        return !same || stale(row, listAt)
    }

    private fun traceRow(
        file: File,
        row: FileScanResultEntity,
        now: FileIdentity,
        same: Boolean,
        run: Int,
    ) {
        val notable = 0L in listOf(now.size, row.size) || row.size != now.size
        if (!TestHooks.TRACING || !notable) return
        TestHooks.trace(
            "rt8 rs row run=$run same=$same stat=${now.traced()} row=s=${row.size} m=${row.mtimeNs} " +
                "c=${row.ctimeNs} i=${row.ino} skippable=${row.skippable} status=${row.status} path=${file.path}",
        )
    }

    /**
     * Debug builds only (row 8 of the real-time matrix): each row of size 0 under the
     * roots of the last run, with its file as this process sees it now: `stat` of the path, then `fstat` of a
     * descriptor and the bytes it reads.
     */
    suspend fun traceZeroRows() {
        if (!TestHooks.TRACING) return
        for (root in lastRoots) {
            // The trace looks up no name of a folder that changed within X (it is skipped, not awaited).
            val zero = mutableListOf<FileScanResultEntity>()
            eachPage({ after, limit -> results.under(root.dir.path, after, limit) }) { rows ->
                zero += rows.filter { it.size == 0L && mayTrace(File(it.path)) }
                true
            }
            for (row in zero) {
                val file = File(row.path)
                val stat = contained("stamp") { followStamp(file) }
                val read =
                    contained("read") {
                        java.io.FileInputStream(file).use { input ->
                            val bytes = input.readBytes()
                            val fstat = runCatching { FileStamps.readFd(input.fd) }.getOrNull()
                            "fstat=${fstat.traced()} bytes=${bytes.size}"
                        }
                    } ?: "unreadable"
                TestHooks.trace(
                    "rt8 zero row=s=${row.size} m=${row.mtimeNs} c=${row.ctimeNs} i=${row.ino} " +
                        "skippable=${row.skippable} status=${row.status} scannedAt=${row.scannedAtMs} " +
                        "stat=${stat.traced()} $read path=${row.path}",
                )
            }
        }
    }

    /** Whether the debug trace may look up [file]: not empty-open, and its folder quiet for X. */
    private fun mayTrace(file: File): Boolean {
        val folder = file.parentFile ?: return false
        val now = looks.now()
        return looks.mayLookAgain(file.path, false) && looks.namesSafeAt(folder, now) <= now
    }

    private fun stale(
        row: FileScanResultEntity,
        listAt: Long?,
    ): Boolean = row.entries != 0 && row.sha256 != null && listAt != null && row.hashesListAtUnix != listAt

    /**
     * Forgets the rows under [root] not [seen] in the walk whose absence is established **now** (review I2): the
     * folders are listed again here, never taken from the walk's listings, since a file may have arrived (and the queue
     * written its row) after its folder was walked. A row scanned since [startedAt] is never forgotten either, unless
     * stamped by a clock far ahead ([Absence.stampedBefore], audit K-2).
     */
    private suspend fun forget(
        root: WatchedRoot,
        seen: Set<String>,
        startedAt: Long,
    ): Int {
        val listings = HashMap<File, List<String>?>()
        val fresh: (File) -> List<String>? = { d -> listings.getOrPut(d) { contained("list") { listDir(d) } } }
        var forgotten = 0
        eachPage({ after, limit -> results.under(root.dir.path, after, limit) }) { rows ->
            val gone =
                rows
                    .filter { it.path !in seen && Absence.stampedBefore(it.scannedAtMs, startedAt) }
                    .map { it.path }
                    .filter { Absence.established(File(it), access, fresh, root.dir) }
            // The access is read again right before the delete: withdrawn meanwhile, nothing is forgotten.
            if (gone.isNotEmpty() && Absence.granted(access)) {
                results.delete(gone)
                restored.delete(gone)
                forgotten += gone.size
            }
            true
        }
        return forgotten
    }

    @Suppress("TooGenericExceptionCaught") // A failed read is an unknown: the file is not offered, nothing forgotten.
    private inline fun <T> contained(
        what: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file recovery: $what failed", e)
            null
        }

    private companion object {
        /** The trace reason of a name listed twice in one listing. */
        const val DUPLICATE = "DUPLICATE"

        /** As traced: a name a listing doubted, listed once by this pass and not settled by it. */
        const val DOUBTED = "DOUBTED"
    }
}

/**
 * Established absence [S22]: a file is gone only when the access is granted, before and after the listing, and a
 * listed parent does not hold its name (compared ignoring case: shared storage and SD cards ignore it). A parent that
 * cannot be listed is not an answer; with a [root], the folders above it, up to [root], are asked whether it is still
 * there (a deleted folder takes its files with it). Anything that cannot be read is «not established». A name that is
 * not text ([ByteNames]) is looked for by its bytes.
 */
object Absence {
    /**
     * Whether a row stamped [scannedAtMs] may be forgotten by a run started at [startedAt]: stamped before it, or more
     * than [AHEAD_MS] after it (audit K-2: written while the clock was far ahead, its time is unknown, and its file's
     * absence is still to be established). A row stamped during the run is kept.
     */
    fun stampedBefore(
        scannedAtMs: Long,
        startedAt: Long,
    ): Boolean = scannedAtMs < startedAt || scannedAtMs - startedAt > AHEAD_MS

    /** One day: a stamp further ahead of a run's start is of a clock set wrong, not of the run. */
    const val AHEAD_MS = 24L * 60 * 60 * 1000

    fun established(
        path: File,
        access: StorageAccess,
        listParent: (File) -> List<String>?,
    ): Boolean = established(path, access, listParent, null)

    @Suppress("ReturnCount") // No access, outside the root, or no listed parent: each is «not established».
    fun established(
        path: File,
        access: StorageAccess,
        listParent: (File) -> List<String>?,
        root: File?,
    ): Boolean {
        if (!granted(access)) return false
        if (root != null && !path.path.startsWith(root.path.trimEnd('/') + "/")) return false
        var child = path
        while (true) {
            val parent = child.parentFile ?: return false
            val names = ByteNames.names(parent, child.name) { list(listParent, it) }
            if (names != null) return names.none { it.equals(child.name, ignoreCase = true) } && granted(access)
            if (root == null || parent == root) return false
            child = parent
        }
    }

    @Suppress("TooGenericExceptionCaught") // An unreadable app op is never «granted».
    internal fun granted(access: StorageAccess): Boolean =
        try {
            access.granted()
        } catch (e: Exception) {
            safeLog("file recovery: access unreadable", e)
            false
        }

    @Suppress("TooGenericExceptionCaught") // A listing that fails is not a listing.
    private fun list(
        listParent: (File) -> List<String>?,
        dir: File,
    ): List<String>? =
        try {
            listParent(dir)
        } catch (e: Exception) {
            safeLog("file recovery: listing failed", e)
            null
        }
}
