// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import io.github.egt17baa.egtkorin.safeLog
import java.io.File
import java.nio.file.Files

/** A watch that can be stopped (a `FileObserver`). */
fun interface Stoppable {
    fun stop()
}

/** The folders watched now, and those beyond [WatchedFolders.MAX_DIRS] (left to the 15-minute check). */
data class WatchCoverage(
    val watched: List<File>,
    val overflow: List<File>,
)

/**
 * The real-time watch of the [roots] (spec Plan 5b §5.4): one `FileObserver` ([observerFactory]) per folder, down to
 * each root's depth, at most [WatchedFolders.MAX_DIRS]; the rest are [WatchCoverage.overflow]. A file is handed to
 * [onPath] when it was written and closed (`CLOSE_WRITE`) or moved in (`MOVED_TO`: a browser's rename at the end of a
 * download); never on an open or a modify. `CREATE` only adds a new folder (within depth); a folder moved in is added
 * and its files handed on. [start] reads «Acceso a todos los archivos» ([access], an unknown state is not granted):
 * without it nothing is watched. Every callback is contained (logged), so one failure never stops the watch.
 */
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
    private val overflow = mutableListOf<File>()

    /** Starts the watch (a running one is stopped first) and says what it covers. */
    fun start(): WatchCoverage {
        stop()
        if (!granted()) return coverage()
        for (root in roots) {
            for ((dir, depth) in walk(root)) add(root, dir, depth)
        }
        return coverage()
    }

    fun coverage(): WatchCoverage = synchronized(lock) { WatchCoverage(watched.keys.toList(), overflow.toList()) }

    /** Stops every observer. */
    fun stop() {
        val all =
            synchronized(lock) {
                watched.values.toList().also {
                    watched.clear()
                    overflow.clear()
                }
            }
        all.forEach { contained("stop") { it.stop() } }
    }

    // Already watched, over the limit, or refused by the system: each its own end. Any failure of the factory (a
    // folder gone meanwhile, the system's limit of watches) sends the folder to the 15-minute check.
    @Suppress("ReturnCount", "TooGenericExceptionCaught")
    private fun add(
        root: WatchedRoot,
        dir: File,
        depth: Int,
    ) {
        synchronized(lock) {
            if (dir in watched || dir in overflow) return
            if (watched.size >= WatchedFolders.MAX_DIRS) {
                overflow += dir
                return
            }
        }
        val observer =
            try {
                observerFactory(dir) { event, name -> contained("event") { onEvent(root, dir, depth, event, name) } }
            } catch (e: RuntimeException) {
                safeLog("file watch: a folder could not be watched", e)
                synchronized(lock) { overflow += dir }
                return
            }
        synchronized(lock) { watched[dir] = observer }
    }

    private fun onEvent(
        root: WatchedRoot,
        dir: File,
        depth: Int,
        event: Int,
        name: String?,
    ) {
        if (name.isNullOrEmpty()) return
        val mask = event and FileObserver.ALL_EVENTS
        val target = File(dir, name)
        val isDir = target.isDirectory && !Files.isSymbolicLink(target.toPath())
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
     * A folder created or moved in: watched (with its subfolders within depth); a moved one's files are handed on, at
     * most [MAX_HAND_ON]: past that, [onOverflow] asks for a recovery scan, which lists them.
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
            add(root, d, depth + level)
            if (handOn && !over) {
                val files = d.listFiles().orEmpty().filter { it.isFile }
                files.take(left).forEach { f -> contained("moved folder") { onPath(f) } }
                over = files.size > left
                left -= minOf(left, files.size)
            }
        }
        if (over) contained("overflow") { onOverflow() }
    }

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

        /** The real observer: `CLOSE_WRITE | MOVED_TO | CREATE` on [dir], started at once. */
        fun androidObserver(
            dir: File,
            callback: (Int, String?) -> Unit,
        ): Stoppable {
            val mask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO or FileObserver.CREATE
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
