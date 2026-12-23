// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * R-111 (director decisions-7 §30.2.2, §33.3), with the platform's `FileObserver` ([PlatformObservers]: the newest
 * observer of a folder takes delivery, a stop of any removes the folder's kernel watch). No second observer is ever
 * created for a folder this process watches; a run replaced stops its observers before the new run creates any; a
 * watch the kernel no longer has is a loss, watched again at the next walk.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SecondObserverTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val platform = PlatformObservers()

    @Suppress("LongParameterList") // Each seam a case changes.
    private fun watcher(
        root: File,
        heard: MutableList<File>,
        later: ArrayDeque<() -> Unit> = ArrayDeque(),
        losses: IntArray = IntArray(1),
        claims: WatchClaims = WatchClaims(),
        factory: (File, (Int, String?) -> Unit) -> Stoppable = platform::factory,
    ) = FileWatcher(
        listOf(WatchedRoot(root, 2)),
        factory,
        { heard += it },
        StorageAccess { true },
        handOff = { later += it },
        onOverflow = { losses[0]++ },
        looks = quietLooks(),
        claims = claims,
        kernelWatches = platform::kernelInodes,
    )

    /** A file closed in [dir]: heard by whoever owns its kernel watch. */
    private fun write(dir: File): File {
        val f = File(dir, "f${System.nanoTime()}.txt").apply { writeText("x") }
        platform.fire(dir, FileObserver.CLOSE_WRITE, f.name)
        return f
    }

    @Test
    fun two_adds_of_one_folder_close_together_leave_it_heard() {
        val root = tmp.newFolder("Download")
        val sub = File(root, "unpack").apply { mkdir() }
        val heard = mutableListOf<File>()
        lateinit var w: FileWatcher
        var nested = false
        // A walk (here, a refresh) adds the same folder while its first add is inside the factory.
        w =
            watcher(root, heard, factory = { dir, cb ->
                if (dir == sub && !nested) {
                    nested = true
                    w.refresh()
                }
                platform.factory(dir, cb)
            })
        w.start()
        val f = write(sub)
        assertTrue("watched: ${w.coverage()}", sub in w.coverage().watched)
        assertEquals("heard by the watch that holds it", listOf(f), heard)
    }

    @Test
    fun a_stopped_runs_late_add_creates_nothing_and_the_new_run_keeps_hearing() {
        val root = tmp.newFolder("Download")
        val claims = WatchClaims()
        val oldHeard = mutableListOf<File>()
        val oldLater = ArrayDeque<() -> Unit>()
        val old = watcher(root, oldHeard, oldLater, claims = claims)
        old.start()
        // A folder made: its add waits for its hand-off when the run is replaced.
        val made = File(root, "new").apply { mkdir() }
        platform.fire(root, FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
        old.stop()
        val heard = mutableListOf<File>()
        val next = watcher(root, heard, claims = claims)
        next.start()
        val startedBefore = platform.started
        while (oldLater.isNotEmpty()) oldLater.removeFirst()()

        assertEquals("the stopped run created no observer", startedBefore, platform.started)
        val f = write(made)
        val g = write(root)
        assertEquals("the new run hears both folders", listOf(f, g), heard)
        assertTrue("the old run hears nothing: $oldHeard", oldHeard.isEmpty())
    }

    @Test
    fun a_watch_the_kernel_lost_is_a_loss_and_is_watched_again_at_the_next_walk() {
        val root = tmp.newFolder("Download")
        val sub = File(root, "a").apply { mkdir() }
        val heard = mutableListOf<File>()
        val losses = IntArray(1)
        val w = watcher(root, heard, losses = losses)
        w.start()
        // Something else in the process starts and stops an observer of the folder: its kernel watch is gone.
        platform.factory(sub) { _, _ -> }.stop()
        assertTrue("deaf now", platform.owner(sub) == null)

        w.refresh()

        assertTrue("a loss: ${losses[0]}", losses[0] >= 1)
        val f = write(sub)
        assertEquals("heard again", listOf(f), heard)
    }

    @Test
    fun the_same_folder_by_a_second_path_gets_no_second_observer() {
        val real = tmp.newFolder("storage", "Download")
        val alias = File(tmp.root, "sdcard")
        java.nio.file.Files
            .createSymbolicLink(alias.toPath(), real.parentFile.toPath())
        val claims = WatchClaims()
        val heard = mutableListOf<File>()
        val first = watcher(real, heard, claims = claims)
        first.start()
        val second = watcher(File(alias, "Download"), mutableListOf(), claims = claims)
        val before = platform.started
        second.start()

        assertEquals("no second observer of the same inode", before, platform.started)
        val f = write(real)
        assertEquals(listOf(f), heard)
    }

    /**
     * Re-review of lane 1 round 2, m-1: each observer is stopped before its claim is released. At every stop, another
     * run's claim on that folder must still be refused (TAKEN); released first, it would win and create an observer
     * the stop then ends (R-111). Red under M12 (the two lines of `release` swapped).
     */
    @Test
    fun every_observer_is_stopped_while_its_claim_is_still_held() {
        val root = tmp.newFolder("Download")
        File(root, "sub").mkdir()
        val claims = WatchClaims()
        val probe = Any()
        val atStop = mutableListOf<Pair<File, WatchClaims.Claim>>()
        val keyOf: (File) -> WatchClaims.Key? = { WatchClaims.Key(1, it.path.hashCode().toLong()) }
        val w =
            FileWatcher(
                listOf(WatchedRoot(root, 2)),
                { dir, cb ->
                    val inner = platform.factory(dir, cb)
                    Stoppable {
                        // Another run claims the folder while this one stops it.
                        val got = claims.claim(keyOf(dir)!!, probe, File(dir.path + "-other")) { keyOf(dir) }
                        if (got == WatchClaims.Claim.WON) claims.release(keyOf(dir)!!, probe)
                        atStop += dir to got
                        inner.stop()
                    }
                },
                {},
                StorageAccess { true },
                looks = quietLooks(),
                claims = claims,
                folderKey = keyOf,
            )
        w.start()
        w.stop()

        assertEquals(2, atStop.size)
        assertTrue("$atStop", atStop.all { it.second == WatchClaims.Claim.TAKEN })
        assertEquals("all released after", 0, claims.count())
    }
}
