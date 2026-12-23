// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import kotlin.random.Random

/**
 * Review N1 and N2 (director decisions-7 §8, R14): «Tiempo real» is a positive result. On a real folder tree with a
 * fake inotify, after any sequence of folder creations, deletions and moves (in, out and within), beyond both caps,
 * with refreshes, watches that fail to start, folders made before a watch is registered (no event, review NR-1), and
 * changes made while a watch is starting: whenever the watch reads
 * complete, no folder within the watched depth is unwatched.
 *
 * R-111 (director decisions-7 §30.2.2, §33.3): the fake inotify behaves as the platform's `FileObserver` measured in
 * facts run ff1f9fd ([PlatformObservers]: the newest observer of a folder takes delivery; a stop of any ends the
 * folder's kernel watch), a walk may run while a watch starts (two adds of one folder close together), and at every
 * step every folder the watch holds has a live kernel watch whose owner is the observer it holds.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileWatcherPropertyTest {
    @get:Rule
    val tmp = TemporaryFolder()

    /** The folder tree, the fake inotify (one callback per watched path) and the hand-offs waiting to run. */
    private inner class World(
        seed: Long,
    ) {
        val rnd = Random(seed)
        val root: File = tmp.newFolder("s$seed", "Download")
        val outside: File = tmp.newFolder("s$seed", "elsewhere")

        /** Each folder's inode as the fake kernel last knew it (a folder gone or moved is still told by it). */
        val lastKey = HashMap<File, Long>()
        val platform = PlatformObservers { d -> PlatformObservers.inodeOf(d) ?: lastKey[d] }
        val later = ArrayDeque<() -> Unit>()
        var names = 0
        var nested = false
        val log = mutableListOf<String>()
        val watcher =
            FileWatcher(
                listOf(WatchedRoot(root, DEPTH)),
                ::observe,
                {},
                StorageAccess { true },
                handOff = { later += it },
                maxDirs = MAX_DIRS,
                maxOverflow = MAX_OVERFLOW,
                looks = quietLooks(),
                claims = WatchClaims(),
                kernelWatches = platform::kernelInodes,
            )

        private fun observe(
            dir: File,
            callback: (Int, String?) -> Unit,
        ): Stoppable {
            // The kernel's order (review NR-1): a folder made before the watch is registered raises no event.
            if (rnd.nextInt(10) == 0) {
                val name = "r${names++}"
                File(dir, name).mkdir()
                log += "silent $dir/$name"
            }
            // A start the system refuses leaves the kernel's watches as they were.
            if (rnd.nextInt(20) == 0) error("not watching")
            PlatformObservers.inodeOf(dir)?.let { lastKey[dir] = it }
            val watch = platform.factory(dir, callback)
            // Something changes while this watch starts (its check runs after the system call); a walk too (R-111).
            if (!nested && rnd.nextInt(8) == 0) {
                nested = true
                step(allowRefresh = rnd.nextInt(3) == 0)
                nested = false
            }
            return watch
        }

        private fun fire(
            dir: File,
            mask: Int,
            name: String?,
        ) {
            platform.fire(dir, mask, name)
        }

        /** Every folder in the tree (the root included), with its depth. */
        fun folders(): List<Pair<File, Int>> = FileWatcher.walk(WatchedRoot(root, Int.MAX_VALUE))

        private fun pick(): File? = folders().filter { it.first != root }.map { it.first }.randomOrNull(rnd)

        private fun create() {
            val parent = folders().filter { it.second <= DEPTH }.map { it.first }.random(rnd)
            val name = "d${names++}"
            File(parent, name).mkdir()
            log += "create $parent/$name"
            fire(parent, FileObserver.CREATE or FileWatcher.IN_ISDIR, name)
        }

        private fun delete() {
            val dir = pick() ?: return
            log += "delete $dir"
            dir.walkBottomUp().filter { it.isDirectory }.toList().forEach { d ->
                d.delete()
                fire(d, FileObserver.DELETE_SELF, null)
                fire(d.parentFile!!, FileObserver.DELETE, d.name)
            }
        }

        private fun move(
            dir: File,
            parent: File,
        ) {
            val to = File(parent, "m${names++}")
            if (!dir.renameTo(to)) return
            log += "move $dir -> $to"
            fire(dir, FileObserver.MOVE_SELF, null)
            fire(dir.parentFile!!, FileObserver.MOVED_FROM, dir.name)
            fire(parent, FileObserver.MOVED_TO or FileWatcher.IN_ISDIR, to.name)
        }

        private fun moveWithin() {
            val dir = pick() ?: return
            val parents = folders().map { it.first }.filter { it != dir && !it.path.startsWith(dir.path + "/") }
            move(dir, parents.random(rnd))
        }

        private fun moveOut() {
            pick()?.let { move(it, outside) }
        }

        private fun moveIn() {
            val dir = outside.listFiles().orEmpty().randomOrNull(rnd) ?: return
            move(dir, folders().map { it.first }.random(rnd))
        }

        fun step(allowRefresh: Boolean = true) {
            when (rnd.nextInt(20)) {
                in 0..8 -> create()
                in 9..11 -> delete()
                in 12..14 -> moveWithin()
                15 -> moveOut()
                16 -> moveIn()
                else -> if (allowRefresh) watcher.refresh().also { log += "refresh" } else create()
            }
        }

        fun settle() {
            while (later.isNotEmpty()) later.removeFirst()()
        }

        /** R-111: every folder the watch holds has a live kernel watch whose owner is the observer it holds. */
        fun checkOwners(seed: Long) {
            val deaf = watcher.observersNow().filter { (dir, held) -> platform.owner(dir) !== held }.keys
            assertTrue("seed $seed: held but not heard $deaf after ${log.takeLast(LOG_TAIL)}", deaf.isEmpty())
        }

        /** Complete ⇒ every folder within the watched depth is watched. */
        fun check(seed: Long) {
            val coverage = watcher.live.value
            if (!coverage.complete) return
            val unwatched = folders().filter { it.second <= DEPTH }.map { it.first }.toSet() - coverage.watched.toSet()
            assertTrue(
                "seed $seed: complete with unwatched $unwatched after ${log.takeLast(LOG_TAIL)}",
                unwatched.isEmpty(),
            )
        }
    }

    @Test
    fun complete_means_every_folder_within_depth_is_watched() {
        for (seed in 1L..SEEDS) {
            val world = World(seed)
            world.watcher.start()
            world.settle()
            world.check(seed)
            world.checkOwners(seed)
            repeat(STEPS) {
                world.step()
                world.settle()
                world.check(seed)
                world.checkOwners(seed)
            }
        }
    }

    private companion object {
        const val DEPTH = 2
        const val MAX_DIRS = 4
        const val MAX_OVERFLOW = 3
        const val SEEDS = 40L
        const val STEPS = 250
        const val LOG_TAIL = 12
    }
}
