// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.safeLog
import java.io.File
import java.io.IOException
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.attribute.BasicFileAttributes

/**
 * The full scan's walk (spec Plan 5b §5.5, «Qué recorre»): the regular files under [roots], in a fixed order, never
 * through a symbolic link (a link to a file or to a folder is skipped, so no cycle can be followed), and nothing under
 * [excluded] (`Android/data`, `Android/obb` and EgtKorin's own folders: [FullScanRoots.excluded]).
 *
 * **Order** ([ORDER]): roots and paths compare component by component, each name by Unicode code point; a folder's
 * files come where its name sorts among its siblings. So the walk is resumable from the last path done ([walk]'s
 * `after`), even when that path is gone since: the walk goes on from where it would sort.
 *
 * **Caps** (a hostile tree never hangs a pass, and the result never claims it walked everything): folders deeper than
 * [maxDepth] levels under a root are not walked; a pass walks at most [maxFiles] files (counted over the whole pass: a
 * resumed walk is told how many it already walked); a walk looks at most at [maxEntries] entries of any kind (files,
 * folders, links: a maze of empty folders ends too); a folder with more than [maxEntriesPerFolder] entries is not
 * walked (it is never read whole, nor sorted). Each is said by [truncated], read once the sequence is consumed. The
 * walk asks [walk]'s `active` before each entry and each folder, so a stopped run stops listing at once.
 *
 * Names are looked up only when [looks] allows it: the names of a folder that changed
 * within X are read X after its listing ([sleep] waits on the walk's own thread, which the runner runs on I/O).
 *
 * A name that is not text does not lead to its file: a folder with a listed name that is not there, or twice, is asked
 * for the bytes of such names ([ByteNames]), and what has one is walked like the rest, after it.
 *
 * A folder that cannot be listed, or an entry whose attributes cannot be read (an I/O or permission error, a listed
 * name that is not there and is not one of those), is passed over and said by [unlisted]; only an entry that really
 * vanished since its folder was listed (its name is no longer listed) is passed over silently.
 */
@Suppress(
    "LongParameterList", // The plan's roots and caps; the reads and the look gate's wait, for the tests.
    "TooManyFunctions", // One walk, in its steps.
)
class FullScanWalker(
    private val roots: () -> List<File>,
    private val excluded: () -> List<File>,
    private val maxDepth: Int = 32,
    private val maxFiles: Int = 200_000,
    private val maxEntries: Int = 1_000_000,
    private val maxEntriesPerFolder: Int = 100_000,
    /**
     * Lists a folder, at most `maxEntriesPerFolder + 1` names (more say the folder is over the cap); null when it
     * cannot be listed. Tests make it fail.
     */
    private val listDir: (File) -> Array<String>? = { boundedList(it, maxEntriesPerFolder + 1) },
    /** An entry's own attributes, never through a link; throws when they cannot be read. Tests make it fail. */
    private val readAttributes: (File) -> BasicFileAttributes = {
        Files.readAttributes(it.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
    },
    /** When a listed name may be looked up: a folder changed within X has its names read X after listing. */
    private val looks: LookGate = LookGate.process,
    /** Waits that long, in ms, on the walk's own thread (tests advance a clock). */
    private val sleep: (Long) -> Unit = Thread::sleep,
) {
    /** Whether the last walk met a cap (set while its sequence is consumed). */
    @Volatile
    var truncated: Boolean = false
        private set

    /**
     * Whether the last walk passed over a root or a folder that could not be listed (a volume removed half way, an I/O
     * error), or an entry whose attributes could not be read: it did not go through everything either, though no cap
     * was met.
     */
    @Volatile
    var unlisted: Boolean = false
        private set

    /** The roots of now, in the walk's order, without one that is inside another. */
    fun rootsNow(): List<File> {
        val sorted = roots().distinctBy { it.path }.sortedWith { a, b -> ORDER.compare(a.path, b.path) }
        return sorted.filter { root -> sorted.none { it !== root && under(parts(root.path), parts(it.path)) } }
    }

    /** Whether [path] is under a folder the walk never enters (compared ignoring case, as shared storage does). */
    fun excludes(path: String): Boolean {
        val p = parts(path)
        return excluded().any { underIgnoringCase(p, parts(it.path)) }
    }

    /**
     * The regular files after [after] (null: from the start), in [ORDER]; [counted]: how many files this pass already
     * examined, for the cap (those skipped by rule are not in it: a resumed pass may walk a few more). Lazy: a folder
     * is listed when the walk reaches it. Once [active] is false (the run was stopped) the walk ends where it is; its
     * caller must not take that end for the end of the walk.
     */
    fun walk(
        after: String?,
        counted: Int = 0,
        active: () -> Boolean = { true },
    ): Sequence<File> =
        sequence {
            truncated = false
            unlisted = false
            val walk = Walk(after?.let(::parts), excluded().map { parts(it.path) }, counted, active)
            for (root in rootsNow()) {
                if (walk.full) break
                val rootParts = parts(root.path)
                val from = walk.after
                val before = from != null && !under(from, rootParts) && compareParts(rootParts, from) < 0
                if (!before) visit(walk, root, rootParts, 0, from?.takeIf { under(it, rootParts) })
            }
        }

    private class Walk(
        val after: List<String>?,
        val excluded: List<List<String>>,
        var count: Int,
        val active: () -> Boolean,
    ) {
        /** The walk ends: the file or entry cap was met, or the run was stopped. */
        var full = false
        var entries = 0
    }

    /** Walks [dir] ([depth] levels under its root); [after] is set while the walk is on the resumed path's way. */
    @Suppress("ReturnCount") // Stopped, not listed, or over the folder cap: each ends the folder before its entries.
    private suspend fun SequenceScope<File>.visit(
        walk: Walk,
        dir: File,
        dirParts: List<String>,
        depth: Int,
        after: List<String>?,
    ) {
        if (stopped(walk)) return
        if (ByteNames.holds(dir.path)) {
            byBytes(walk, dir, dirParts, depth, after, strange = 0)
            return
        }
        val listedAt = looks.now()
        val names = list(dir)
        if (names == null) {
            unlisted = true
            return
        }
        if (names.size > maxEntriesPerFolder) {
            safeLog("full scan: a folder over the entry cap was not walked")
            truncated = true
            return
        }
        // The names of a folder that changed within X are looked up X after its listing, not before.
        val wait = looks.namesSafeAt(dir, listedAt) - looks.now()
        if (wait > 0) sleep(wait)
        if (stopped(walk)) return
        val next = after?.getOrNull(dirParts.size)
        // Two entries with the same name in one listing: one of them is not the file it names; the file the name opens
        // is walked once.
        val distinct = names.distinct()
        // The proof listing («listed and then not there»), once per folder per pass, only if some name needs it.
        val again = Again(dir)
        for (name in distinct.sortedWith(CODE_POINTS)) {
            if (walk.full) return
            val childParts = dirParts + name
            val position = position(name, next, after, childParts.size)
            if (position != Position.SKIP && walk.excluded.none { underIgnoringCase(childParts, it) }) {
                entry(walk, again, name, childParts, depth, after.takeIf { position == Position.ON_THE_WAY })
            }
        }
        // A walk that goes on inside this folder does not know how many such names it met before.
        val strange = names.size - distinct.size + again.notThere
        if (strange > 0 || next != null) byBytes(walk, dir, dirParts, depth, after, strange)
    }

    /**
     * What [dir] has under a name that is not text, in order: all of it, if [dir] has no path of text itself. They
     * have to be as many as the [strange] names of its listing; if not, or if they could not all be listed, something
     * was not walked ([unlisted]).
     */
    @Suppress("LongParameterList") // As [visit], and the names to explain.
    private suspend fun SequenceScope<File>.byBytes(
        walk: Walk,
        dir: File,
        dirParts: List<String>,
        depth: Int,
        after: List<String>?,
        strange: Int,
    ) {
        if (stopped(walk)) return
        val listedAt = looks.now()
        val read = ByteNames.list(dir)
        val entries = read?.entries.orEmpty()
        if (read?.complete != true || entries.size < strange) {
            safeLog("full scan: a folder has names that lead to no file")
            unlisted = true
        }
        val wait = if (entries.isEmpty()) 0 else looks.namesSafeAt(dir, listedAt) - looks.now()
        if (wait > 0) sleep(wait)
        val next = after?.getOrNull(dirParts.size)
        for (entry in entries.sortedWith { a, b -> CODE_POINTS.compare(a.name, b.name) }) {
            if (stopped(walk)) return
            val parts = dirParts + entry.name
            val position = position(entry.name, next, after, parts.size)
            if (position == Position.SKIP || !counted(walk)) continue
            val child = File(dir, entry.name)
            val inside = after.takeIf { position == Position.ON_THE_WAY }
            when (entry.kind) {
                NamedByBytes.Kind.FILE -> {
                    file(walk, child)
                }

                NamedByBytes.Kind.FOLDER -> {
                    folder(walk, child, parts, depth, inside)
                }

                NamedByBytes.Kind.OTHER -> {}
            }
        }
    }

    /** [dir] and its proof listing, taken at most once (null inside: that listing failed). */
    private inner class Again(
        val dir: File,
    ) {
        val names: Set<String>? by lazy { list(dir)?.toHashSet() }

        /** How many listed names led to nothing, and are listed still. */
        var notThere = 0
    }

    /** Where a name stands with the resumed path: before it, the path itself, on its way, or after it. */
    private enum class Position { SKIP, ON_THE_WAY, AFTER }

    private fun position(
        name: String,
        next: String?,
        after: List<String>?,
        size: Int,
    ): Position {
        if (after == null || next == null) return Position.AFTER
        val c = CODE_POINTS.compare(name, next)
        return when {
            c < 0 -> Position.SKIP

            c > 0 -> Position.AFTER

            // The last path done itself; else the folder it was in, followed with the rest of the path.
            after.size == size -> Position.SKIP

            else -> Position.ON_THE_WAY
        }
    }

    /** One entry of a folder: a link is skipped, a folder walked (or the depth cap said), a regular file yielded. */
    @Suppress("LongParameterList", "ReturnCount") // The entry and the walk's state; stopped, capped or unreadable.
    private suspend fun SequenceScope<File>.entry(
        walk: Walk,
        again: Again,
        name: String,
        childParts: List<String>,
        depth: Int,
        after: List<String>?,
    ) {
        if (stopped(walk) || !counted(walk)) return
        val child = File(again.dir, name)
        // C9adc81 changed: a name read empty and open is looked up too, once per pass, as every
        // name the walk reaches: a pass that skipped a file it knows is there could not be called complete.
        val attributes = attributes(again, name, child) ?: return
        when {
            // A link is never followed, to a file or to a folder (no cycle can be walked).
            attributes.isSymbolicLink -> {}

            attributes.isDirectory -> {
                folder(walk, child, childParts, depth, after)
            }

            attributes.isRegularFile -> {
                file(walk, child)
            }
        }
    }

    /** One more entry of any kind; false: past the cap, the walk ends. */
    private fun counted(walk: Walk): Boolean {
        if (++walk.entries <= maxEntries) return true
        truncated = true
        walk.full = true
        return false
    }

    private suspend fun SequenceScope<File>.folder(
        walk: Walk,
        dir: File,
        parts: List<String>,
        depth: Int,
        after: List<String>?,
    ) {
        if (depth >= maxDepth) truncated = true else visit(walk, dir, parts, depth + 1, after)
    }

    private suspend fun SequenceScope<File>.file(
        walk: Walk,
        file: File,
    ) {
        if (walk.count >= maxFiles) {
            truncated = true
            walk.full = true
        } else {
            walk.count++
            yield(file)
        }
    }

    @Suppress("TooGenericExceptionCaught") // A folder that cannot be listed is passed over, never a failed pass.
    private fun list(dir: File): Array<String>? =
        try {
            listDir(dir)
        } catch (e: Exception) {
            safeLog("full scan: a folder could not be listed", e)
            null
        }

    /** True once the run was stopped (asked before each entry and folder): the walk ends where it is. */
    @Suppress("TooGenericExceptionCaught") // A failing check stops the walk, never the pass's verdict.
    private fun stopped(walk: Walk): Boolean {
        if (walk.full) return true
        val active =
            try {
                walk.active()
            } catch (e: Exception) {
                safeLog("full scan: activity check failed", e)
                false
            }
        if (!active) walk.full = true
        return !active
    }

    /**
     * [child]'s own attributes, never through a link. Null when they cannot be read: silently when it vanished since
     * its folder was listed (its [name] is no longer in the folder's proof listing, [again]), else counted in
     * [Again.notThere] or said by [unlisted] (a name a listing gave that cannot be opened is unread, never gone).
     */
    @Suppress("TooGenericExceptionCaught") // Any failure to read an entry is «not walked», never a failed pass.
    private fun attributes(
        again: Again,
        name: String,
        child: File,
    ): BasicFileAttributes? =
        try {
            FileStamps.lookup("attributes", child.path)
            readAttributes(child)
        } catch (e: NoSuchFileException) {
            notThere(again, name, e)
            null
        } catch (e: InvalidPathException) {
            // What the listing gave cannot even be written as a name.
            notThere(again, name, e)
            null
        } catch (e: Exception) {
            unreadable(e)
            null
        }

    private fun notThere(
        again: Again,
        name: String,
        e: Exception,
    ) {
        val names = again.names
        if (names == null) {
            unreadable(e)
        } else if (name in names) {
            again.notThere++
        }
    }

    private fun unreadable(e: Exception) {
        safeLog("full scan: an entry could not be read", e)
        unlisted = true
    }

    companion object {
        /** At most [limit] names of [dir], in the folder's own order; null when it cannot be listed. */
        fun boundedList(
            dir: File,
            limit: Int,
        ): Array<String>? =
            try {
                Files.newDirectoryStream(dir.toPath()).use { stream ->
                    stream
                        .asSequence()
                        .take(limit)
                        .map { it.fileName.toString() }
                        .toList()
                        .toTypedArray()
                }
            } catch (_: IOException) {
                null
            } catch (_: SecurityException) {
                null
            } catch (_: InvalidPathException) {
                null
            } catch (_: DirectoryIteratorException) {
                null
            }

        /** Names by Unicode code point (not by UTF-16 unit: a character beyond U+FFFF sorts after U+FFFD). */
        val CODE_POINTS: Comparator<String> =
            Comparator { a, b ->
                var i = 0
                var j = 0
                var result = 0
                while (result == 0 && i < a.length && j < b.length) {
                    val x = a.codePointAt(i)
                    val y = b.codePointAt(j)
                    result = x.compareTo(y)
                    i += Character.charCount(x)
                    j += Character.charCount(y)
                }
                if (result != 0) result else (a.length - i).compareTo(b.length - j)
            }

        /** The walk's order of whole paths: component by component, by [CODE_POINTS]; a folder before what it holds. */
        val ORDER: Comparator<String> = Comparator { a, b -> compareParts(parts(a), parts(b)) }

        private fun parts(path: String): List<String> = path.split('/').filter { it.isNotEmpty() }

        private fun compareParts(
            a: List<String>,
            b: List<String>,
        ): Int {
            for (i in 0 until minOf(a.size, b.size)) {
                val c = CODE_POINTS.compare(a[i], b[i])
                if (c != 0) return c
            }
            return a.size.compareTo(b.size)
        }

        /** Whether [path] is [dir] or under it. */
        private fun under(
            path: List<String>,
            dir: List<String>,
        ): Boolean = path.size >= dir.size && dir.indices.all { path[it] == dir[it] }

        private fun underIgnoringCase(
            path: List<String>,
            dir: List<String>,
        ): Boolean = path.size >= dir.size && dir.indices.all { path[it].equals(dir[it], ignoreCase = true) }
    }
}

/** The full scan's roots and the folders it never enters (spec Plan 5b §5.5). */
object FullScanRoots {
    /**
     * The primary shared storage and every mounted volume (`StorageVolume.directory`; null for one not mounted), an SD
     * card included, each once.
     */
    fun of(
        primary: File,
        volumes: List<File?>,
    ): List<File> = (listOf(primary) + volumes.filterNotNull()).distinctBy { it.path }

    /** `Android/data` and `Android/obb` of every root (Android does not let them be read), and the [own] folders. */
    fun excluded(
        roots: List<File>,
        own: List<File>,
    ): List<File> = roots.flatMap { listOf(File(it, "Android/data"), File(it, "Android/obb")) } + own
}
