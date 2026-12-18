// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * Review NR3-4 (director decisions-7 §15.5), on a virtual clock: a phone asleep for hours. The monotonic clock
 * (`elapsedRealtime`) counts the sleep, the host's `delay` does not. Never «complete» over a re-walk older than two
 * periods; the publish that finds the bound passed asks for a re-walk at once; a one-minute tick is the backstop.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LongSleepTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        Stoppable { observers.remove(dir) }
    }

    /** Calls of the watcher's access check: one per walk once started (the recovery scan has its own). */
    private var walks = 0

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    /**
     * 8 h asleep, then a CREATE (watcher level, hand-offs held so each step shows): the publish after the new folder's
     * watch is not complete (the last re-walk is 8 h old) and asks for a re-walk at once; that re-walk makes it
     * complete.
     */
    @Test
    fun a_publish_past_the_bound_asks_for_a_re_walk_at_once() {
        var now = 1_000L
        val later = ArrayDeque<() -> Unit>()
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { true },
                handOff = { later += it },
                elapsedMs = { now },
                looks = quietLooks(),
            )
        w.start()
        assertTrue(later.isEmpty())
        assertTrue(w.live.value.complete)

        now += EIGHT_HOURS_MS
        val made = File(download, "new").apply { mkdir() }
        observers.getValue(download)(FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
        later.removeFirst()()
        assertTrue(made in observers.keys)
        assertFalse("nothing complete over an 8 h old re-walk: ${w.live.value}", w.live.value.complete)
        assertEquals("a re-walk is asked for at once", 1, later.size)

        later.removeFirst()()
        assertTrue("complete after that re-walk: ${w.live.value}", w.live.value.complete)
        assertTrue(later.isEmpty())
    }

    /**
     * A re-walk that is never clean (a folder that cannot be listed) is not asked for again and again: once per bound
     * passed, and a walk that ran meanwhile asks for none.
     */
    @Test
    fun a_walk_never_clean_asks_one_re_walk_not_a_loop() {
        var now = 1_000L
        val later = ArrayDeque<() -> Unit>()
        val locked = File(download, "locked").apply { mkdir() }
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { true },
                handOff = { later += it },
                listDir = { d -> if (d == locked) null else d.listFiles()?.toList() },
                elapsedMs = { now },
                looks = quietLooks(),
            )
        w.start()
        assertFalse(w.live.value.complete)

        now += EIGHT_HOURS_MS
        w.republish()
        w.republish()
        assertEquals("one re-walk asked for", 1, later.size)
        later.removeFirst()()
        assertTrue("a walk that just ran asks for no other", later.isEmpty())
        assertFalse(w.live.value.complete)
    }

    /** 8 h with no event, then the host's minute tick: one re-walk, and complete throughout (no flicker). */
    @Test
    fun eight_hours_asleep_then_a_tick_re_walks_once_and_stays_complete() =
        runTest {
            var slept = 0L
            val scope = scope()
            val host = host(scope) { testScheduler.currentTime + slept }
            host.start()
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()
            val seen = mutableListOf<WatchCoverage>()
            scope.launch { host.changes.collect { seen += it } }
            runCurrent()
            assertTrue(seen.last().complete)

            slept += EIGHT_HOURS_MS
            val before = walks
            val mark = seen.size
            advanceTimeBy(FileWatchHost.TICK_MS)
            runCurrent()
            assertEquals("one re-walk on the first tick", 1, walks - before)
            assertTrue("never a partial state at waking: ${seen.drop(mark)}", seen.drop(mark).all { it.complete })
            assertTrue(seen.last().complete)
            host.stop()
        }

    /**
     * 8 h, then a CREATE (host level): nothing complete is published over the old walk, a re-walk is asked for at
     * once and complete follows it with no tick (no virtual time passes).
     */
    @Test
    fun eight_hours_asleep_then_a_create_re_walks_at_once_without_a_tick() =
        runTest {
            var slept = 0L
            val scope = scope()
            val host = host(scope) { testScheduler.currentTime + slept }
            host.start()
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()
            val seen = mutableListOf<WatchCoverage>()
            scope.launch { host.changes.collect { seen += it } }
            runCurrent()
            assertTrue(seen.last().complete)

            slept += EIGHT_HOURS_MS
            val before = walks
            val mark = seen.size
            val made = File(download, "new").apply { mkdir() }
            observers.getValue(download)(FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
            runCurrent()
            assertTrue(made in observers.keys)
            assertEquals("one re-walk, at once", 1, walks - before)
            assertTrue("complete with no tick: ${seen.drop(mark)}", seen.last().complete)
            assertTrue(seen.drop(mark).none { it.complete && it.stale })
            host.stop()
        }

    private fun TestScope.scope(): CoroutineScope {
        val background = backgroundScope.coroutineContext
        return CoroutineScope(background + SupervisorJob(background[Job]))
    }

    private fun host(
        scope: CoroutineScope,
        elapsedMs: () -> Long,
    ): FileWatchHost {
        val stamp: (File) -> FileIdentity? = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null }
        return FileWatchHost.create(
            roots = listOf(WatchedRoot(download, 2)),
            access = StorageAccess { true.also { walks++ } },
            queue = { true },
            recovery = { offers ->
                RecoveryScan(
                    roots = { listOf(WatchedRoot(download, 2)) },
                    results = FakeFileScanDao(Cutter()),
                    restored = FakeRestoredFileDao(Cutter()),
                    queue = offers,
                    access = StorageAccess { true },
                    stamp = stamp,
                    looks = quietLooks(),
                )
            },
            resolver = RuntimeEnvironment.getApplication().contentResolver,
            handler = Handler(Looper.getMainLooper()),
            parent = scope,
            observerFactory = factory,
            stamp = stamp,
            quietMs = QUIET_MS,
            elapsedMs = elapsedMs,
            looks = quietLooks(),
        )
    }

    private companion object {
        const val QUIET_MS = 1_000L
        const val EIGHT_HOURS_MS = 8 * 60 * 60_000L
    }
}
