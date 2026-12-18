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
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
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
 * Director decisions-7 §25.3.2 through the host as the app wires it: a file another app creates and never closes is
 * offered X after its `CREATE` (the old CREATE-time stamp guaranteed it; T3 on the device), and nothing looks it up
 * before then.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LookHostTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun a_file_never_closed_is_offered_x_after_its_create_and_not_looked_up_before() =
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
}
