// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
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
import java.io.IOException
import java.util.concurrent.CountDownLatch

/**
 * When the watched folders are walked while MediaStore keeps telling of changes, as the app wires it: at once for what
 * MediaStore or a folder's date tells of them, and at the end, or every five minutes, for what nobody tells.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class MediaStoreChangesTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val primary by lazy { tmp.newFolder("primary") }
    private val download by lazy { File(primary, "Download").also(File::mkdirs) }
    private val messaging by lazy { File(primary, WatchedFolders.MESSAGING.first()) }
    private val kept by lazy { File(download, "kept.pdf") }
    private val photo by lazy { File(primary, "DCIM/photo.jpg") }

    private val store = FakeMediaStore()

    /** When each folder changed; not there, it cannot be read. */
    private val dates = mutableMapOf<String, Long>()
    private val walks = mutableListOf<Long>()
    private var missing = false

    /** What the next walk does after its folders are listed. */
    private var refuses = false
    private val resolver: ContentResolver = RuntimeEnvironment.getApplication().contentResolver
    private lateinit var host: FileWatchHost
    private lateinit var scope: CoroutineScope

    private fun TestScope.watched(block: TestScope.() -> Unit) {
        scope = CoroutineScope(backgroundScope.coroutineContext + SupervisorJob())
        kept.writeText("bytes")
        store.put(kept)
        store.put(File(download, "newest.pdf"))
        store.put(photo)
        dates[download.path] = 1
        val look =
            MediaStoreLook(ForeignProviders({ store }), { WatchedFolders.possible(primary) }, { dates[it.path] })
        host =
            FileWatchHost.create(
                roots = listOf(WatchedRoot(download, 2)) + listOfNotNull(gone()),
                access = { true },
                queue = { !refuses },
                recovery = { offers ->
                    RecoveryScan(
                        roots = { listOf(WatchedRoot(download, 2)).also { walks += testScheduler.currentTime } },
                        results = FakeFileScanDao(Cutter()),
                        restored = FakeRestoredFileDao(Cutter()),
                        queue = offers,
                        access = { true },
                        looks = quietLooks { testScheduler.currentTime },
                    )
                },
                resolver = resolver,
                handler = Handler(Looper.getMainLooper()),
                parent = scope,
                observerFactory = { _, _ -> Stoppable {} },
                looks = quietLooks { testScheduler.currentTime },
                elapsedMs = { testScheduler.currentTime },
                // The answer of a thread of its own does not come in virtual time.
                mediaStoreMark = { dirs -> runBlocking { look.mark(dirs) } },
            )
        try {
            host.start()
            advanceTimeBy(60_000)
            assertEquals("the walk of the start", 1, walks.size)
            assertEquals("waited for MediaStore at the start", 0, store.asked.size)
            // The first change has no earlier one to be compared with.
            changed()
            advanceTimeBy(60_000)
            walks.clear()
            block()
        } finally {
            // Its ticks never end by themselves, and the test would not either.
            host.stop()
            scope.cancel()
        }
    }

    /** A folder that should be watched and is not there. */
    private fun gone() = if (missing) WatchedRoot(File(primary, "gone"), 0) else null

    private fun changed() {
        resolver.notifyChange(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL, 7), null)
        shadowOf(Looper.getMainLooper()).idle()
    }

    /** Photos five a second for [ms]. */
    private fun TestScope.photos(ms: Long) {
        repeat((ms / PHOTO_MS).toInt()) {
            store.put(photo)
            changed()
            advanceTimeBy(PHOTO_MS)
        }
        runCurrent()
    }

    /** In the middle of the photos, [what] is walked for as soon as with no photo at all. */
    private fun atOnce(what: () -> Unit) =
        runTest {
            watched {
                photos(20_000)
                assertEquals("walked for the photos", emptyList<Long>(), walks)
                what()
                photos(SOON_MS)
                assertEquals("walks", 1, walks.size)
                walks.clear()
                photos(20_000)
                assertEquals("walked again for the same", emptyList<Long>(), walks)
            }
        }

    @Test
    fun a_file_listed_in_a_watched_folder_is_walked_for_at_once() = atOnce { store.put(File(download, "new.pdf")) }

    @Test
    fun one_in_its_subfolders_too() = atOnce { store.put(File(download, "Telegram/new.pdf")) }

    @Test
    fun a_file_changed_is_walked_for_at_once() = atOnce { store.put(kept) }

    /** Renamed inside, as many files as before; moved from outside, with the date it had. */
    @Test
    fun a_file_renamed_or_moved_in_is_walked_for_at_once() =
        atOnce {
            store.remove(kept)
            store.put(File(download, "other.pdf"))
        }

    @Test
    fun a_file_that_is_gone_is_walked_for_at_once() = atOnce { store.remove(kept) }

    @Test
    fun a_file_in_a_messaging_folder_that_was_not_there_is_walked_for_at_once() {
        atOnce { store.put(File(messaging, "new.pdf")) }
    }

    @Test
    fun a_messaging_folder_that_appears_is_walked_for_at_once() = atOnce { dates[messaging.path] = 5 }

    /** A name that MediaStore does not list, new or gone. */
    @Test
    fun a_folder_with_another_date_is_walked_for_at_once() = atOnce { dates[download.path] = 2 }

    @Test
    fun what_the_watch_may_have_lost_is_walked_for_at_once() = atOnce { host.loss(FileWatchHost.CAUSE_WATCHER) }

    /** Nor one heard with it: a file may be waiting. */
    @Test
    fun the_walk_for_a_loss_waits_for_no_answer() =
        runTest {
            watched {
                val before = store.asked.size
                changed()
                host.loss(FileWatchHost.CAUSE_WATCHER)
                advanceTimeBy(60_000)
                assertEquals("$walks", 1, walks.size)
                assertEquals("asked MediaStore", before, store.asked.size)
            }
        }

    /** Nobody tells of it: the walks of a burst are one every five minutes, and one when it ends. */
    @Test
    fun what_nobody_tells_waits_five_minutes_at_most_and_the_end_of_the_changes() =
        runTest {
            watched {
                val start = testScheduler.currentTime
                photos(700_000)
                assertEquals(2, walks.size)
                assertTrue("$walks", walks[0] - start <= MINUTES_5 && walks[1] - walks[0] <= MINUTES_5 + PHOTO_MS)
                val end = testScheduler.currentTime
                advanceTimeBy(600_000)
                assertEquals("$walks", 3, walks.size)
                assertTrue("$walks, the last photo at $end", walks[2] - end <= SOON_MS)
            }
        }

    @Test
    fun one_change_alone_is_walked_for_as_always() =
        runTest {
            watched {
                store.put(photo)
                changed()
                val at = testScheduler.currentTime
                advanceTimeBy(60_000)
                assertEquals(listOf(at + FileWatchHost.RECOVERY_QUIET_MS), walks)
            }
        }

    /** A walk asked for by something else is for the change heard before it too: there is no second one. */
    @Test
    fun a_walk_for_something_else_covers_a_change_heard_before_it() =
        runTest {
            watched {
                host.loss(FileWatchHost.CAUSE_WATCHER)
                advanceTimeBy(1_000)
                changed()
                advanceTimeBy(60_000)
                assertEquals("$walks", 1, walks.size)
            }
        }

    /** With no answer that can be compared, each change is walked for, as with no query at all. */
    private fun unknown(why: () -> Unit) =
        runTest {
            watched {
                why()
                photos(60_000)
                assertTrue("only ${walks.size} walks", walks.size >= AS_ALWAYS)
            }
        }

    @Test
    fun a_query_that_fails_is_walked_for() = unknown { store.broken = { throw IOException("no") } }

    @Test
    fun a_query_that_throws_anything_is_walked_for() = unknown { store.broken = { error("no") } }

    @Test
    fun a_query_with_no_answer_is_walked_for() = unknown { store.broken = { null } }

    @Test
    fun a_query_that_does_not_end_is_walked_for() {
        val end = CountDownLatch(1)
        unknown {
            store.broken = {
                end.await()
                null
            }
        }
        end.countDown()
    }

    @Test
    fun a_volume_that_is_not_there_is_walked_for() = unknown { store.version = null }

    @Test
    fun another_version_is_walked_for_at_once() = atOnce { store.version = "two" }

    @Test
    fun a_watch_that_is_not_whole_is_walked_for() {
        missing = true
        unknown { }
    }

    /** What a walk could not hand on is not taken as seen. */
    @Test
    fun a_walk_that_was_refused_is_not_the_one_to_compare_with() =
        runTest {
            watched {
                refuses = true
                store.put(File(download, "new.pdf"))
                changed()
                advanceTimeBy(FileWatchHost.RECOVERY_QUIET_MS + 1)
                assertEquals(1, walks.size)
                photos(30_000)
                assertTrue("only ${walks.size} walks", walks.size > 2)
            }
        }

    /** What the query asks: every folder that may be watched, and the files not finished or in the bin too. */
    @Test
    fun the_query_is_about_the_watched_folders_only() =
        runTest {
            watched {
                val asked = store.asked.last()
                val ends = asked.getStringArray(ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS)!!.toList()
                val folders = listOf("Download") + WatchedFolders.MESSAGING
                assertEquals(folders.flatMap { listOf("$primary/$it/", "$primary/${it}0") }, ends)
                for (arg in listOf(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.QUERY_ARG_MATCH_TRASHED)) {
                    assertEquals(arg, MediaStore.MATCH_INCLUDE, asked.getInt(arg))
                }
            }
        }

    private companion object {
        const val PHOTO_MS = 200L
        const val MINUTES_5 = 300_000L

        /** Two waits: what was heard just after one began is answered at the end of the next. */
        const val SOON_MS = 2 * FileWatchHost.RECOVERY_QUIET_MS

        /** In a minute of changes: one each three seconds, and the three of the wait after each. */
        const val AS_ALWAYS = 10
    }
}
