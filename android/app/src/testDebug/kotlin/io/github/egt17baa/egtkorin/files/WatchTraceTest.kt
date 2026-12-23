// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import io.github.egt17baa.egtkorin.TestHooks
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

/**
 * Matrix F-3: in the debug build the watch traces, per offered file, the trigger that saw it (tag `EgtKorinE2E`):
 * `watch offer: trigger=inotify …` from the watchers, `watch offer: trigger=recovery:<causes> …` from the host's
 * recovery scans. These tests run with the debug source set (`testDebugUnitTest`).
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WatchTraceTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun each_offer_names_its_trigger() =
        runTest {
            val app = RuntimeEnvironment.getApplication()
            val download = tmp.newFolder("Download")
            val observers = mutableMapOf<File, (Int, String?) -> Unit>()
            val scope =
                CoroutineScope(
                    backgroundScope.coroutineContext + SupervisorJob(backgroundScope.coroutineContext[Job]),
                )
            val access = StorageAccess { true }
            val stamp = { f: File ->
                if (f.isFile) FileIdentity(1, f.hashCode().toLong(), f.length(), f.lastModified()) else null
            }
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { true },
                    recovery = { offers ->
                        RecoveryScan(
                            roots = { listOf(WatchedRoot(download, 2)) },
                            results = FakeFileScanDao(Cutter()),
                            restored = FakeRestoredFileDao(Cutter()),
                            queue = offers,
                            access = access,
                            stamp = stamp,
                        )
                    },
                    resolver = app.contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { dir, onEvent ->
                        observers[dir] = onEvent
                        Stoppable {}
                    },
                    stamp = stamp,
                    quietMs = QUIET_MS,
                )
            host.start()
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()

            val seen = File(download, "seen.apk").apply { writeText("by inotify") }
            observers.getValue(download)(FileObserver.CLOSE_WRITE, seen.name)
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()
            assertTrue(TestHooks.traced("watch offer: trigger=inotify accepted=true path=${seen.path}"))

            val quiet = File(download, "quiet.apk").apply { writeText("no inotify event") }
            app.contentResolver.notifyChange(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL, 9), null)
            shadowOf(Looper.getMainLooper()).idle()
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()
            assertTrue(TestHooks.traced("watch offer: trigger=recovery:mediastore accepted=true path=${quiet.path}"))
            host.stop()
        }

    private companion object {
        const val QUIET_MS = 1_000L
    }
}
