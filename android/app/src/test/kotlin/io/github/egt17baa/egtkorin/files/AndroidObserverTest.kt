// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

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
 * Audit C-3, the platform branch (audit-findings table, note 3): `FileObserver.startWatching` does not throw when the
 * system refuses the watch, so [FileWatcher.androidObserver] checks it by its effect ([InotifyProbe.watching]) and a
 * watch that did not start is a failure (the folder goes to the overflow), never a folder counted as watched.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AndroidObserverTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun android_observer_of_a_folder_the_system_does_not_watch_fails() {
        val missing = File(tmp.root, "not-there")
        val events = mutableListOf<Int>()

        val started = runCatching { FileWatcher.androidObserver(missing) { event, _ -> events += event } }

        val failure = started.exceptionOrNull()
        assertTrue("$started", failure is IllegalStateException)
        assertEquals("file watch: the system did not start the watch", failure?.message)
    }

    /** A folder the system does watch (its inode in this process's inotify fdinfo) starts, and stops. */
    @Test
    fun android_observer_of_a_watched_folder_starts() {
        val dir = tmp.newFolder("watched")

        val watch = FileWatcher.androidObserver(dir) { _, _ -> }

        assertTrue(InotifyProbe.watching(dir))
        watch.stop()
    }
}
