// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Review NR3-3 (director decisions-7 §15.4): a folder created in a watched one waits for its hand-off (off the
 * observers' thread) before its watch starts. Until then a file closed in it raises no event, so the watch is not
 * complete; a hand-off that cannot be made leaves the folder unwatched: a drop, until a clean re-walk watches it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class HandOffWindowTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        Stoppable { }
    }

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    /** The reviewer's scratch test 2: red when `queueNewFolder` does not count the waiting folder as a walk. */
    @Test
    fun a_new_folder_waiting_for_its_hand_off_is_not_complete() {
        val later = ArrayDeque<() -> Unit>()
        val root = listOf(WatchedRoot(download, 2))
        val w = FileWatcher(root, factory, {}, StorageAccess { true }, handOff = { later += it }, looks = quietLooks())
        w.start()
        while (later.isNotEmpty()) later.removeFirst()()
        assertTrue(w.live.value.complete)

        val made = File(download, "new").apply { mkdir() }
        observers.getValue(download)(FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
        assertFalse("waiting for its hand-off must not read complete", w.coverage().complete)
        assertFalse(made in observers.keys)

        while (later.isNotEmpty()) later.removeFirst()()
        assertTrue(made in observers.keys)
        assertTrue(w.live.value.complete)
    }

    /**
     * The throwing branch of `queueNewFolder`: the folder is neither watched nor waiting, so it is a drop (not
     * complete) and no longer a walk (a clean re-walk that watches it makes the watch complete again).
     */
    @Test
    fun a_hand_off_that_throws_is_a_drop_until_a_clean_re_walk() {
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { true },
                handOff = { throw IllegalStateException("no thread to hand off to") },
                looks = quietLooks(),
            )
        w.start()
        assertTrue(w.live.value.complete)

        val made = File(download, "new").apply { mkdir() }
        observers.getValue(download)(FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
        assertFalse(made in observers.keys)
        assertTrue("a hand-off refused is a drop: ${w.live.value}", w.live.value.unlisted)
        assertFalse(w.live.value.complete)

        w.refresh()
        assertTrue(made in observers.keys)
        assertTrue("no walk left waiting once re-walked: ${w.live.value}", w.live.value.complete)
    }
}
