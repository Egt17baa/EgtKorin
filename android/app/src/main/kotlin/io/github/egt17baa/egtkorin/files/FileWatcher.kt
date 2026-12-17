// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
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
) {
    /** Everything the watch should cover is watched: only then is it «Tiempo real». */
    val complete: Boolean get() = watched.isNotEmpty() && overflow.isEmpty() && missing.isEmpty()
}

/**
 * The real-time watch of the [roots] (spec Plan 5b §5.4): one `FileObserver` ([observerFactory]) per folder, down to
 * each root's depth, at most [WatchedFolders.MAX_DIRS]; the rest are [WatchCoverage.overflow]. A file is handed to
 * [onPath] when it was written and closed (`CLOSE_WRITE`) or moved in (`MOVED_TO`: a browser's rename at the end of a
 * download); never on an open or a modify. `CREATE` only adds a new folder (within depth); a folder moved in is added
 * and its files handed on (both listed through [handOff], off the observers' thread). [start] reads «Acceso a todos
 * los archivos» ([access], an unknown state is not granted): without it nothing is watched. Every callback is
 * contained (logged), so one failure never stops the watch.
 *
 * Audit C-1: a watch ends with its folder. A watched folder deleted or renamed (`DELETE_SELF`, `MOVE_SELF`), or seen
 * deleted or moved away by its parent (`DELETE`, `MOVED_FROM`), leaves the coverage with its subfolders; a folder
 * created or moved in at a watched path replaces the old watch. A root that is gone, or not there at [start], is
 * [WatchCoverage.missing] until a [refresh] finds it again. [live] follows every change; [onOverflow] asks for a
 * recovery scan whenever something may have been missed.
 */
@Suppress("TooManyFunctions") // One function per event and per step of the watch's bookkeeping.
class FileWatcher(
    private val roots: List<WatchedRoot>,
    private val observerFactory: (File, (Int, String?) -> Unit) -> Stoppable,
    private val onPath: (File) -> Unit,
    private val access: StorageAccess,
    private val handOff: (() -> Unit) -> Unit = { it() },
    private val onOverflow: () -> Unit = {},
) {
    private val lock = Any()
    private val watched = LinkedHashMap<File, Stoppable>()
    private val overflow = LinkedHashSet<File>()
    private val missing = LinkedHashSet<File>()
    private val liveState = MutableStateFlow(WatchCoverage(emptyList(), emptyList()))

    /** What the watch covers now, after every change. */
    val live: StateFlow<WatchCoverage> = liveState.asStateFlow()

    /** Starts the watch (a running one is stopped first) and says what it covers. */
    fun start(): WatchCoverage {
        stop()
        if (granted()) refresh()
        return coverage()
    }

    /**
     * Watches what is not watched yet: a root back after it was lost, a folder created while nothing saw it. A root
     * that is not a folder now is missing (its old watches end). Without access nothing changes.
     */
    fun refresh() {
        if (!granted()) return
        // A watched folder that is no longer there lost its watch, whether or not its end was seen.
        val watchedNow = synchronized(lock) { watched.keys.toList() }
        watchedNow.filterNot(::isFolder).forEach { lost(it, publish = false) }
        for (root in roots) {
            if (!isFolder(root.dir)) {
                lost(root.dir, publish = false)
                continue
            }
            synchronized(lock) { missing.remove(root.dir) }
            for ((dir, depth) in walk(root)) add(root, dir, depth, replace = false)
        }
        publish()
    }

    fun coverage(): WatchCoverage =
        synchronized(lock) {
            WatchCoverage(watched.keys.toList(), overflow.toList(), missing.toList())
        }

    /** Stops every observer. */
    fun stop() {
        val all =
            synchronized(lock) {
                watched.values.toList().also {
                    watched.clear()
                    overflow.clear()
                    missing.clear()
                }
            }
        all.forEach { contained("stop") { it.stop() } }
        publish()
    }

    // Already watched (unless [replace]), over the limit, or refused by the system: each its own end. Any failure of
    // the factory (a folder gone meanwhile, the system's limit of watches) sends the folder to the 15-minute check.
    @Suppress("ReturnCount", "TooGenericExceptionCaught")
    private fun add(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        replace: Boolean,
    ) {
        synchronized(lock) {
            val old = if (replace) watched.remove(dir) else null
            old?.let { contained("stop") { it.stop() } }
            if (dir in watched || (!replace && dir in overflow)) return
            overflow.remove(dir)
            if (watched.size >= WatchedFolders.MAX_DIRS) {
                overflow += dir
                return
            }
            val observer =
                try {
                    observerFactory(dir) { event, name ->
                        contained("event") { onEvent(root, dir, depth, event, name) }
                    }
                } catch (e: RuntimeException) {
                    safeLog("file watch: a folder could not be watched", e)
                    overflow += dir
                    return
                }
            watched[dir] = observer
        }
    }

    private fun onEvent(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        event: Int,
        name: String?,
    ) {
        val mask = event and FileObserver.ALL_EVENTS
        if (name.isNullOrEmpty()) {
            // The watched folder itself was deleted or moved: its watch is over (audit C-1).
            if (mask and (FileObserver.DELETE_SELF or FileObserver.MOVE_SELF) != 0) lost(dir, publish = true)
            return
        }
        val target = File(dir, name)
        if (mask and (FileObserver.DELETE or FileObserver.MOVED_FROM) != 0) {
            if (synchronized(lock) { target in watched || target in overflow }) lost(target, publish = true)
            return
        }
        val isDir = isFolder(target)
        when {
            isDir && mask and (FileObserver.CREATE or FileObserver.MOVED_TO) != 0 -> {
                val movedIn = mask and FileObserver.MOVED_TO != 0
                // Listed off the observers' shared thread (audit D-2): a big folder never holds other folders' events.
                if (depth < root.maxDepth) {
                    handOff { contained("new folder") { newFolder(root, target, depth + 1, movedIn) } }
                }
            }

            !isDir && mask and (FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO) != 0 -> {
                onPath(target)
            }
        }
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
                if (roots.any { it.dir == dir }) missing += dir
                gone.mapNotNull { watched.remove(it) }
            }
        ended.forEach { contained("stop") { it.stop() } }
        if (publish) {
            publish()
            contained("overflow") { onOverflow() }
        }
    }

    /**
     * A folder created or moved in: watched (with its subfolders within depth), replacing a watch of the same path
     * whose end was not seen; a moved one's files are handed on, at most [MAX_HAND_ON]: past that, [onOverflow] asks
     * for a recovery scan, which lists them.
     */
    private fun newFolder(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        handOn: Boolean,
    ) {
        val sub = WatchedRoot(dir, root.maxDepth - depth)
        var left = if (handOn) MAX_HAND_ON else 0
        var over = false
        for ((d, level) in walk(sub)) {
            add(root, d, depth + level, replace = true)
            if (handOn && !over) {
                val files = d.listFiles().orEmpty().filter { it.isFile }
                files.take(left).forEach { f -> contained("moved folder") { onPath(f) } }
                over = files.size > left
                left -= minOf(left, files.size)
            }
        }
        publish()
        if (over) contained("overflow") { onOverflow() }
    }

    private fun publish() {
        liveState.value = coverage()
    }

    private fun isFolder(f: File): Boolean = f.isDirectory && !Files.isSymbolicLink(f.toPath())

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

    internal companion object {
        /** The most files of a folder moved in that are handed on one by one (audit D-2). */
        const val MAX_HAND_ON = 512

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
         * The real observer on [dir], started at once: `CLOSE_WRITE | MOVED_TO | CREATE`, and the ends of folders
         * (`DELETE_SELF | MOVE_SELF | DELETE | MOVED_FROM`, audit C-1).
         */
        fun androidObserver(
            dir: File,
            callback: (Int, String?) -> Unit,
        ): Stoppable {
            val mask =
                FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO or FileObserver.CREATE or FileObserver.DELETE_SELF or
                    FileObserver.MOVE_SELF or FileObserver.DELETE or FileObserver.MOVED_FROM
            val observer =
                object : FileObserver(dir, mask) {
                    override fun onEvent(
                        event: Int,
                        path: String?,
                    ) = callback(event, path)
                }
            observer.startWatching()
            return Stoppable { observer.stopWatching() }
        }
    }
}
