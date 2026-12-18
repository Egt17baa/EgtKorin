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
 * Review NR3-1 (director decisions-7 §15.1): the watch's roots are read again at every walk. Only `Download` is
 * required (missing while it is gone); a messaging folder is watched while it exists, one that appears is watched and
 * its files offered, one that is gone is no gap.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WatchRootsTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        Stoppable { observers.remove(dir) }
    }

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private fun existing(vararg dirs: File): () -> List<WatchedRoot> =
        {
            dirs.map { WatchedRoot(it, 0) }.filter { it.dir.isDirectory }
        }

    private fun watcher(
        messaging: () -> List<WatchedRoot>,
        onOverflow: () -> Unit = {},
    ) = FileWatcher(
        listOf(WatchedRoot(download, 2)),
        factory,
        {},
        StorageAccess { true },
        onOverflow = onOverflow,
        optionalRoots = messaging,
        looks = quietLooks(),
    )

    /** A messaging root that goes away (an app uninstalled, a cleaner) is not missing: complete again without it. */
    @Test
    fun a_messaging_root_gone_is_not_missing_and_the_watch_completes() {
        val docs = tmp.newFolder("storage", "WhatsApp", "Media", "WhatsApp Documents")
        val w = watcher(existing(docs))
        w.start()
        assertEquals(listOf(download, docs), w.live.value.watched)
        assertTrue(w.live.value.complete)

        docs.deleteRecursively()
        observers.getValue(docs)(FileObserver.DELETE_SELF, null)
        w.refresh()

        assertEquals(emptyList<File>(), w.live.value.missing)
        assertEquals(listOf(download), w.live.value.watched)
        assertTrue("a messaging root gone is not a gap: ${w.live.value}", w.live.value.complete)
    }

    /**
     * A messaging root made after the start (the first document an app saves, an app installed later) is watched by
     * the next walk, which asks for a recovery scan for the files already in it; the published list of watched folders
     * (the one the screen shows) has it.
     */
    @Test
    fun a_messaging_root_made_after_the_start_is_watched_at_the_next_walk() {
        val docs = File(tmp.root, "storage/Telegram/Telegram Documents")
        var gaps = 0
        val w = watcher(existing(docs), onOverflow = { gaps++ })
        w.start()
        assertEquals(listOf(download), w.live.value.watched)
        assertTrue(w.live.value.complete)

        docs.mkdirs()
        File(docs, "payload.apk").writeText("saved before any watch")
        w.refresh()

        assertTrue("a messaging root made later is watched: ${w.live.value.watched}", docs in w.live.value.watched)
        assertTrue(docs in observers.keys)
        assertEquals("its files go to a recovery scan", 1, gaps)
        assertTrue(w.live.value.complete)
    }

    /**
     * Test 5 of §15.1: `Download` stays required beside the messaging roots: gone, it is missing (never complete); made
     * again, it is watched and the watch is complete.
     */
    @Test
    fun download_gone_is_missing_and_made_again_is_complete_beside_messaging_roots() {
        val docs = tmp.newFolder("storage", "WhatsApp", "Media", "WhatsApp Documents")
        val w = watcher(existing(docs))
        w.start()
        assertTrue(w.live.value.complete)

        download.deleteRecursively()
        observers.getValue(download)(FileObserver.DELETE_SELF, null)
        w.refresh()
        assertEquals(listOf(download), w.live.value.missing)
        assertFalse("Download gone is never complete", w.live.value.complete)

        download.mkdirs()
        w.refresh()
        assertEquals(emptyList<File>(), w.live.value.missing)
        assertEquals(
            setOf(download, docs),
            w.live.value.watched
                .toSet(),
        )
        assertTrue(w.live.value.complete)
    }

    /**
     * Test 4 of §15.1, through the host: a messaging root that appears is watched and its files offered at the next
     * recovery (a MediaStore change asks for one); deleted, it is not missing; made again, it is watched again and its
     * files are offered. The coverage the screen lists is the one watched now.
     */
    @Test
    fun a_messaging_root_made_deleted_and_made_again_is_watched_and_its_files_offered() =
        runTest {
            val docs = File(tmp.root, "storage/WhatsApp/Media/WhatsApp Documents")
            val offered = mutableListOf<String>()
            val background = backgroundScope.coroutineContext
            val scope = CoroutineScope(background + SupervisorJob(background[Job]))
            val host = host(existing(docs), offered, scope)
            host.start()
            runCurrent()
            val seen = mutableListOf<WatchCoverage>()
            scope.launch { host.changes.collect { seen += it } }
            runCurrent()
            assertEquals(listOf(download), seen.last().watched)

            docs.mkdirs()
            val first = File(docs, "first.apk").apply { writeText("first document") }
            mediaStoreChange(host)
            assertTrue("made after the start, watched: ${seen.last().watched}", docs in seen.last().watched)
            assertTrue(first.path in offered)
            assertTrue(seen.last().complete)

            docs.deleteRecursively()
            observers.getValue(docs)(FileObserver.DELETE_SELF, null)
            mediaStoreChange(host)
            assertEquals(emptyList<File>(), seen.last().missing)
            assertEquals(listOf(download), seen.last().watched)
            assertTrue("a messaging root gone is not a gap: ${seen.last()}", seen.last().complete)

            docs.mkdirs()
            val second = File(docs, "second.apk").apply { writeText("second document") }
            mediaStoreChange(host)
            assertTrue("made again, watched again: ${seen.last().watched}", docs in seen.last().watched)
            assertTrue(docs in observers.keys)
            assertTrue(second.path in offered)
            assertTrue(seen.last().complete)
            host.stop()
        }

    private fun TestScope.mediaStoreChange(host: FileWatchHost) {
        host.requestRecovery(FileWatchHost.CAUSE_MEDIA_STORE)
        advanceTimeBy(QUIET_MS * 5)
        runCurrent()
    }

    private fun host(
        messaging: () -> List<WatchedRoot>,
        offered: MutableList<String>,
        scope: CoroutineScope,
    ): FileWatchHost {
        val access = StorageAccess { true }
        val stamp: (File) -> FileIdentity? = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null }
        return FileWatchHost.create(
            roots = listOf(WatchedRoot(download, 2)),
            access = access,
            queue = { path -> true.also { offered += path } },
            recovery = { offers ->
                RecoveryScan(
                    roots = { listOf(WatchedRoot(download, 2)) + messaging() },
                    results = FakeFileScanDao(Cutter()),
                    restored = FakeRestoredFileDao(Cutter()),
                    queue = offers,
                    access = access,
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
            optionalRoots = messaging,
            looks = quietLooks(),
        )
    }

    private companion object {
        const val QUIET_MS = 1_000L
    }
}
