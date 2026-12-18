// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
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
 * Re-review 2 of look, m-2 (director decisions-7 §29.3): a MediaStore change names no folder, so every folder waits X
 * after it before a walk looks into it, even one whose date says it is quiet. Through the host as the app wires it
 * (the `DownloadsObserver` callback): red with `looks.anyEvent()` removed from it (G12).
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LookMediaStoreWaitTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun a_media_store_change_makes_a_quiet_folders_walk_wait_x() =
        runTest {
            val download = tmp.newFolder("Download")
            File(download, "made-by-mediastore.pdf").writeText("bytes")
            // The folder's date is old: by its mtime alone it is quiet.
            val looks =
                LookGate(
                    elapsedMs = { testScheduler.currentTime },
                    wallMs = { LookGate.X_MS * 1_000 },
                    folderMtimeMs = { 0L },
                )
            val context = backgroundScope.coroutineContext
            val scope = CoroutineScope(context + SupervisorJob(context[Job]))
            val access = StorageAccess { true }
            val resolver = RuntimeEnvironment.getApplication().contentResolver
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { true },
                    recovery = { offers -> scan(download, offers, looks, mutableListOf()) },
                    resolver = resolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { _, _ -> Stoppable {} },
                    stamp = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null },
                    quietMs = LookGate.X_MS,
                    looks = looks,
                    mediaStore = false,
                )
            host.start()
            advanceTimeBy(LookGate.X_MS * 4)
            runCurrent()

            resolver.notifyChange(MediaStore.Downloads.EXTERNAL_CONTENT_URI, null)
            shadowOf(Looper.getMainLooper()).idle()
            val changedAt = testScheduler.currentTime
            val looked = mutableListOf<Long>()
            backgroundScope.launch { scan(download, { true }, looks, looked).run() }
            advanceTimeBy(LookGate.X_MS - 1)
            runCurrent()
            assertEquals("looked up within X of the change: $looked", emptyList<Long>(), looked)
            advanceTimeBy(LookGate.X_MS)
            runCurrent()
            assertTrue("looked up at last: $looked", looked.isNotEmpty())
            assertTrue("not before X: $looked", looked.all { it >= changedAt + LookGate.X_MS })
            host.stop()
            scope.cancel()
        }

    private fun kotlinx.coroutines.test.TestScope.scan(
        download: File,
        offers: FileOffers,
        looks: LookGate,
        looked: MutableList<Long>,
    ) = RecoveryScan(
        roots = { listOf(WatchedRoot(download, 2)) },
        results = FakeFileScanDao(Cutter()),
        restored = FakeRestoredFileDao(Cutter()),
        queue = offers,
        access = StorageAccess { true },
        looks = looks,
        look = { f ->
            looked += testScheduler.currentTime
            FileStamps.look(f)
        },
    )
}
