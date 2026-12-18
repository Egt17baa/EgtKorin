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
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * Director decisions-7 §33.1 (it replaces §25.3.2's look at X) through the host as the app wires it: a file another
 * app writes and never closes is offered a quiet time after its `MODIFY` (T3 on the device), and nothing looks it up
 * before then; a file created and never written holds nothing behind (§28.1's state is gone with the look at X).
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LookHostTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun a_file_never_closed_is_offered_a_quiet_time_after_its_modify_and_not_looked_up_before() =
        runTest {
            val download = tmp.newFolder("Download")
            val observers = mutableMapOf<File, (Int, String?) -> Unit>()
            val offered = mutableListOf<Pair<Long, String>>()
            val stamped = mutableListOf<Pair<Long, File>>()
            val scope =
                CoroutineScope(backgroundScope.coroutineContext + SupervisorJob(backgroundScope.coroutineContext[Job]))
            val access = StorageAccess { true }
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { path -> true.also { offered += testScheduler.currentTime to path } },
                    recovery = { offers ->
                        RecoveryScan(
                            roots = { listOf(WatchedRoot(download, 2)) },
                            results = FakeFileScanDao(Cutter()),
                            restored = FakeRestoredFileDao(Cutter()),
                            queue = offers,
                            access = access,
                            looks = quietLooks(),
                        )
                    },
                    resolver = RuntimeEnvironment.getApplication().contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { dir, onEvent ->
                        observers[dir] = onEvent
                        Stoppable {}
                    },
                    stamp = { f ->
                        stamped += testScheduler.currentTime to f
                        if (f.isFile) FakeQuarantineFs.identityOf(f) else null
                    },
                    quietMs = LookGate.X_MS,
                    looks = quietLooks(),
                )
            host.start()
            advanceTimeBy(LookGate.X_MS * 4)
            runCurrent()
            val dropper = File(download, "dropper.apk").apply { writeText("written, never closed") }
            val createdAt = testScheduler.currentTime

            observers.getValue(download)(FileObserver.CREATE, dropper.name)
            observers.getValue(download)(FileObserver.MODIFY, dropper.name)
            advanceTimeBy(LookGate.X_MS - 1)
            assertTrue("looked up before X: $stamped", stamped.none { it.second == dropper })
            advanceTimeBy(LookGate.X_MS * 4)
            runCurrent()

            val offer = offered.single { it.second == dropper.path }
            assertTrue(offer.first >= createdAt + LookGate.X_MS)
            assertEquals(createdAt + LookGate.X_MS, stamped.first { it.second == dropper }.first)
            host.stop()
            scope.cancel()
        }

    /** One host as the app wires it, over [download], with [looks] shared by its parts; its coverage as it changes. */
    private class Rig(
        val host: FileWatchHost,
        val observers: Map<File, (Int, String?) -> Unit>,
        val coverage: List<WatchCoverage>,
        val scope: CoroutineScope,
    )

    private fun kotlinx.coroutines.test.TestScope.rig(
        download: File,
        looks: LookGate,
    ): Rig {
        val observers = mutableMapOf<File, (Int, String?) -> Unit>()
        val context = backgroundScope.coroutineContext
        val scope = CoroutineScope(context + SupervisorJob(context[Job]))
        val access = StorageAccess { true }
        val host =
            FileWatchHost.create(
                roots = listOf(WatchedRoot(download, 2)),
                access = access,
                queue = { true },
                recovery = { offers -> recovery(download, offers, looks, periodic = false) },
                resolver = RuntimeEnvironment.getApplication().contentResolver,
                handler = Handler(Looper.getMainLooper()),
                parent = scope,
                observerFactory = { dir, onEvent ->
                    observers[dir] = onEvent
                    Stoppable {}
                },
                stamp = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null },
                quietMs = LookGate.X_MS,
                looks = looks,
            )
        val seen = mutableListOf<WatchCoverage>()
        backgroundScope.launch { host.changes.collect { seen += it } }
        host.start()
        advanceTimeBy(LookGate.X_MS * 4)
        runCurrent()
        return Rig(host, observers, seen, scope)
    }

    private fun recovery(
        download: File,
        offers: FileOffers,
        looks: LookGate,
        periodic: Boolean,
    ) = RecoveryScan(
        roots = { listOf(WatchedRoot(download, 2)) },
        results = FakeFileScanDao(Cutter()),
        restored = FakeRestoredFileDao(Cutter()),
        queue = offers,
        access = StorageAccess { true },
        looks = looks,
        periodic = periodic,
    )

    /**
     * §33.1: a file created and never written is empty by the kernel's word: the watch stays complete, nothing behind;
     * written, it is offered a quiet time after its MODIFY.
     */
    @Test
    fun a_file_created_and_never_written_holds_nothing_behind() =
        runTest {
            val download = tmp.newFolder("Download")
            val r = rig(download, quietLooks())
            val dropper = File(download, "a.apk").apply { createNewFile() }

            r.observers.getValue(download)(FileObserver.CREATE, dropper.name)
            advanceTimeBy(LookGate.X_MS * 10)
            runCurrent()
            assertFalse("behind: ${r.coverage.last()}", r.coverage.last().behind)
            assertTrue(r.coverage.last().complete)
            r.host.stop()
            r.scope.cancel()
        }

    /** §35.1 (m-4, §29.4 narrowed): no recovery reads a name created and never written, the periodic check included. */
    @Test
    fun no_recovery_reads_a_name_created_and_never_written_the_periodic_check_included() =
        runTest {
            val download = tmp.newFolder("Download")
            val looks = quietLooks()
            val r = rig(download, looks)
            val dropper = File(download, "a.apk").apply { createNewFile() }
            r.observers.getValue(download)(FileObserver.CREATE, dropper.name)
            runCurrent()
            val offered = mutableListOf<String>()

            recovery(download, { true.also { _ -> offered += it } }, looks, periodic = false).run()
            assertEquals("not by a recovery", emptyList<String>(), offered)
            recovery(download, { true.also { _ -> offered += it } }, looks, periodic = true).run()

            assertEquals("not by the periodic check", emptyList<String>(), offered)
            r.host.stop()
            r.scope.cancel()
        }
}
