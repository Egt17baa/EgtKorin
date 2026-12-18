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
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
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
 * Director decisions-7 §22.1 (W1, W2): after any possible loss (the debouncer's cap, an inotify burst, a refused
 * offer, a stamp that could not be read), the watch is not complete until a recovery scan that started after the last
 * loss has ended with nothing refused; a folder walk does not clear it. The screen state is read inside each recovery
 * pass, at its listing of `Download` (the recovery held mid-walk), and «Tiempo real» must come back after that pass.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WatchLossTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val observers = mutableMapOf<File, (Int, String?) -> Unit>()
    private val offered = mutableListOf<String>()

    /** What the queue says it threw away after taking it (decisions-7 §31.2, R-112). */
    private val queueLosses = MutableSharedFlow<Unit>(extraBufferCapacity = 8)

    /** What the queue says one file cannot explain (decisions-7 §40.1, R-108: an arrival that found the twin's row). */
    private val queueUnexplained = MutableSharedFlow<Unit>(extraBufferCapacity = 8)

    /** The gate's clock: the test's virtual time once a host is [started] (§40.1: a doubt is settled by time). */
    private var gateClock: () -> Long = { 0L }

    /** One gate for the watch and its recovery, as the process has. */
    private val gate = quietLooks { gateClock() }
    private lateinit var host: FileWatchHost
    private val stamp: (File) -> FileIdentity? = { f ->
        if (f.isFile && f !in neverStamps) FakeQuarantineFs.identityOf(f) else null
    }

    /** Files that are there but whose stamp cannot be read, by the debouncer and the recovery alike (probe R-B). */
    private val neverStamps = mutableSetOf<File>()

    /** Each recovery pass's number, and the coverage read at its listing of `Download` while [recording]. */
    private var pass = 0
    private var recording = false
    private val atListing = mutableListOf<Pair<Int, WatchCoverage>>()

    /** Run once at the listing of the next pass (then cleared): what happens while that pass is mid-walk. */
    private var duringNextListing: (() -> Unit)? = null

    private fun listDir(d: File): List<String>? {
        val names = d.list()?.toList()
        if (d != download) return names
        pass++
        duringNextListing?.let {
            duringNextListing = null
            it()
        }
        listedAt += now()
        if (lossesToRaise > 0) {
            lossesToRaise--
            host.loss(FileWatchHost.CAUSE_WATCHER)
        }
        if (recording) atListing += pass to runBlocking { host.changes.first() }
        val fails = unlistableOnce
        if (fails) {
            unlistableOnce = false
            failedAt = pass
        }
        return if (fails) null else names
    }

    /** What the screen may claim from the coverage: «Tiempo real» needs it complete and not behind. */
    private fun WatchCoverage.claims(): Boolean = complete && !behind

    /** An inotify burst: [FileWatcher.BURST_EVENTS] events in one window, none of them a written file. */
    private fun burst() {
        repeat(FileWatcher.BURST_EVENTS) { observers.getValue(download)(FileObserver.OPEN, "x$it") }
    }

    /**
     * T-W1a (row8-report «CI trace analysis» §4, API 34 lines 19722–19725): an inotify burst asks for a recovery; that
     * recovery's folder walk ends clean, but until the recovery itself has compared every file and ended, the watch is
     * not complete. Then «Tiempo real» comes back.
     */
    @Test
    fun after_an_inotify_burst_the_watch_is_not_complete_until_a_recovery_ended() =
        runTest {
            host = started()
            assertTrue("steady state: ${host.changes.first()}", host.changes.first().claims())

            recording = true
            burst()
            advanceTimeBy(60_000)
            runCurrent()

            assertTrue("a recovery pass ran after the burst", atListing.isNotEmpty())
            assertTrue(
                "mid-recovery after a burst the watch must not read complete: $atListing",
                atListing.none { it.second.complete || it.second.claims() },
            )
            val end = host.changes.first()
            assertTrue("«Tiempo real» comes back after the recovery: $end", end.claims())
            host.stop()
        }

    /**
     * T-W1b (row8-report §5): a debouncer drop that arrives after a recovery started (after its listing): that pass
     * does not clear it, and the next pass, which started after the drop, reads not complete (not only «behind») until
     * it has ended. Then «Tiempo real» comes back and every dropped file was offered.
     */
    @Test
    fun a_drop_after_a_recovery_started_is_cleared_only_by_a_later_recovery() =
        runTest {
            host = started()
            var files: List<File> = emptyList()
            var dropPass = 0
            duringNextListing = {
                dropPass = pass
                files = (0..Debouncer.MAX_WAITING).map { File(download, "f$it.bin").apply { writeText("x$it") } }
                files.forEach { observers.getValue(download)(FileObserver.CLOSE_WRITE, it.name) }
                recording = true
            }
            host.requestRecovery()
            advanceTimeBy(60_000)
            runCurrent()

            val later = atListing.filter { it.first > dropPass }
            assertTrue("a later pass ran: $atListing", later.isNotEmpty())
            assertFalse("the next pass reads not complete mid-walk: $later", later.first().second.complete)
            assertTrue(files.all { it.path in offered })
            val end = host.changes.first()
            assertTrue("«Tiempo real» comes back after the recovery: $end", end.claims())
            host.stop()
        }

    /**
     * Decisions-7 §31.2 (R-112): a batch the queue took and then threw away unscanned (the access unreadable at that
     * moment) is a loss: the watch is behind, never «Tiempo real», until a recovery that started after it ended, and
     * that recovery offers the thrown-away file again.
     */
    @Test
    fun a_batch_the_queue_threw_away_is_a_loss_and_a_recovery_offers_its_files() =
        runTest {
            host = started()
            assertTrue("steady state: ${host.changes.first()}", host.changes.first().claims())
            val thrown = File(download, "thrown.pdf").apply { writeText("taken, then thrown away") }
            offered.clear()

            queueLosses.emit(Unit)
            runCurrent()
            val after = host.changes.first()
            assertFalse("a thrown-away batch left «Tiempo real»: $after", after.claims())

            advanceTimeBy(60_000)
            runCurrent()
            assertTrue("the recovery offered the thrown-away file: $offered", thrown.path in offered)
            assertTrue("«Tiempo real» comes back after the recovery", host.changes.first().claims())
            host.stop()
        }

    /**
     * Director decisions-7 §40.1 (R-108, the twin): an arrival whose first look found the file the stored row already
     * describes, which the queue reports, is a loss: never «Tiempo real» until a recovery (whose listing shows the
     * duplicate) that started after it ended.
     */
    @Test
    fun an_arrival_the_queue_found_already_stored_is_a_loss_until_a_recovery() =
        runTest {
            host = started()
            assertTrue("steady state: ${host.changes.first()}", host.changes.first().claims())
            val before = pass

            queueUnexplained.emit(Unit)
            runCurrent()
            val after = host.changes.first()
            assertFalse("an unexplained arrival left «Tiempo real»: $after", after.claims())

            advanceTimeBy(60_000)
            runCurrent()
            assertTrue("a recovery listed the folder", pass > before)
            assertTrue("«Tiempo real» comes back after the recovery", host.changes.first().claims())
            host.stop()
        }

    /**
     * A burst during a recovery pass (after its listing): that pass does not clear it; the next pass reads not
     * complete mid-walk; «Tiempo real» comes back after it.
     */
    @Test
    fun a_burst_during_a_recovery_is_cleared_only_by_a_later_recovery() =
        runTest {
            host = started()
            var burstPass = 0
            duringNextListing = {
                burstPass = pass
                burst()
                recording = true
            }
            host.requestRecovery()
            advanceTimeBy(60_000)
            runCurrent()

            val later = atListing.filter { it.first > burstPass }
            assertTrue("a later pass ran: $atListing", later.isNotEmpty())
            assertTrue("mid-walk after the burst: $later", later.none { it.second.complete || it.second.claims() })
            val end = host.changes.first()
            assertTrue("«Tiempo real» comes back after the recovery: $end", end.claims())
            host.stop()
        }

    /** The steady state: with no loss, recoveries asked for (a MediaStore change) never take «Tiempo real» away. */
    @Test
    fun without_a_loss_the_watch_stays_complete() =
        runTest {
            host = started()
            recording = true
            repeat(3) {
                host.requestRecovery(FileWatchHost.CAUSE_MEDIA_STORE)
                advanceTimeBy(10_000)
                runCurrent()
            }
            assertEquals(3, atListing.size)
            assertTrue("$atListing", atListing.all { it.second.claims() })
            assertTrue(host.changes.first().claims())
            host.stop()
        }

    /**
     * Start is a gap too (a handover, a service the system killed: nothing watched meanwhile): until the start's
     * recovery has ended, the watch is not complete; then «Tiempo real» comes.
     */
    @Test
    fun after_a_start_the_watch_is_not_complete_until_its_recovery_ended() =
        runTest {
            recording = true
            host = started()
            assertTrue("the start's recovery ran", atListing.isNotEmpty())
            assertFalse("mid-recovery at start: $atListing", atListing.first().second.complete)
            assertTrue(host.changes.first().claims())
            host.stop()
        }

    /** A recovery that fails (an exception) does not end the loss: it is tried again, and «Tiempo real» comes back. */
    @Test
    fun a_recovery_that_failed_is_tried_again() =
        runTest {
            host = started()
            failRoots = 1
            burst()
            advanceTimeBy(60_000)
            runCurrent()

            assertEquals("the failing pass happened", 0, failRoots)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().claims())
            host.stop()
        }

    /**
     * T-W2 at the host (§22.1): the debouncer's stamp of a written file that is there cannot be read once. That is a
     * loss: the watch is behind (not complete) until a recovery, which offers the file; then «Tiempo real» comes back.
     */
    @Test
    fun an_unreadable_stamp_is_a_loss_the_recovery_covers() =
        runTest {
            host = started()
            val payload = File(download, "payload.apk").apply { writeText("written") }
            unreadableOnce += payload
            val seen = mutableListOf<WatchCoverage>()
            val following = backgroundScope.launch { host.changes.collect { seen += it } }
            observers.getValue(download)(FileObserver.CLOSE_WRITE, payload.name)
            advanceTimeBy(60_000)
            runCurrent()

            assertTrue("the loss was shown: $seen", seen.any { it.behind && !it.complete })
            assertTrue("$offered", payload.path in offered)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().claims())
            following.cancel()
            host.stop()
        }

    /**
     * A recovery pass after a loss that cannot list `Download` (an I/O error) did not compare its files, so it does not
     * end the loss: the next pass still reads not complete mid-walk, and «Tiempo real» comes back once one lists it.
     */
    @Test
    fun a_recovery_that_could_not_list_a_folder_does_not_end_a_loss() =
        runTest {
            host = started()
            unlistableOnce = true
            burst()
            recording = true
            advanceTimeBy(60_000)
            runCurrent()
            val failedPass = failedAt

            val later = atListing.filter { it.first > failedPass }
            assertTrue("the failing pass happened: $failedPass", failedPass > 0)
            assertTrue("a later pass ran: $atListing", later.isNotEmpty())
            assertFalse("the pass after it reads not complete: $later", later.first().second.complete)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().claims())
            host.stop()
        }

    /** The next listing of `Download` by a recovery fails, and at which pass it did. */
    private var unlistableOnce = false
    private var failedAt = 0

    /**
     * Review probe R-B (C-1, Invariant 1): a file that is there but never stamps, for the debouncer and the recovery
     * alike, is never claimed covered: no «Tiempo real» while it was not offered. Once it stamps again, a recovery
     * offers it and «Tiempo real» comes back.
     */
    @Test
    fun a_file_that_never_stamps_is_never_claimed_covered() =
        runTest {
            host = started()
            val payload = File(download, "payload.apk").apply { writeText("written") }
            neverStamps += payload
            observers.getValue(download)(FileObserver.CLOSE_WRITE, payload.name)
            advanceTimeBy(60_000)
            runCurrent()
            val end = host.changes.first()
            assertTrue(
                "INVARIANT 1: claim=${end.claims()} offered=${payload.path in offered}",
                !end.claims() || payload.path in offered,
            )

            neverStamps.clear()
            advanceTimeBy(FileWatchHost.MAX_BACKOFF_MS * 2)
            runCurrent()
            assertTrue(payload.path in offered)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().claims())
            host.stop()
        }

    /**
     * Review probe R-A (I-1): a loss that lands after a recovery loop decided to end, but before its job completed, is
     * still served: a recovery runs, and «Tiempo real» comes back.
     */
    @Test
    fun a_loss_as_a_recovery_ends_still_gets_a_recovery() =
        runTest {
            host = started()
            var fired = false
            host.afterLoop = {
                if (!fired) {
                    fired = true
                    host.loss(FileWatchHost.CAUSE_WATCHER)
                }
            }
            host.requestRecovery(FileWatchHost.CAUSE_MEDIA_STORE)
            advanceTimeBy(10 * 60_000)
            runCurrent()

            assertTrue("probe fired", fired)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().claims())
            host.stop()
        }

    /**
     * Review m-2: a source of losses that never stops (a loss during every pass) does not make recovery passes run
     * back to back: each new pass waits at least the quiet time. The claim stays off meanwhile, and comes back after.
     */
    @Test
    fun a_loss_during_every_pass_does_not_run_passes_back_to_back() =
        runTest {
            host = started()
            now = { testScheduler.currentTime }
            listedAt.clear()
            lossesToRaise = 30
            host.requestRecovery(FileWatchHost.CAUSE_MEDIA_STORE)
            advanceTimeBy(10 * 60_000)
            runCurrent()

            assertEquals("$listedAt", 31, listedAt.size)
            val gaps = listedAt.zipWithNext { a, b -> b - a }
            assertTrue("passes back to back: $gaps", gaps.all { it >= 1_000L })
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().claims())
            host.stop()
        }

    /** How many of the next listings raise a loss (one each), when each listing happened, and the test's clock. */
    private var lossesToRaise = 0
    private val listedAt = mutableListOf<Long>()
    private var now: () -> Long = { 0L }

    /**
     * Rereview m-1 (review m-5): a loss raised while the watch starts (here from the observer factory, inside
     * `watcher.start()`) joins the start's own recovery loop: one pass, never a second loop.
     */
    @Test
    fun a_loss_during_start_joins_the_start_loop() =
        runTest {
            lossWhileWatching = true
            host = started()
            advanceTimeBy(60_000)
            runCurrent()

            assertFalse("the loss was raised", lossWhileWatching)
            assertEquals("passes", 1, pass)
            assertTrue("«Tiempo real» after it: ${host.changes.first()}", host.changes.first().claims())
            host.stop()
        }

    /** The next watch the factory makes raises a loss first (once). */
    private var lossWhileWatching = false

    /** Files whose next debouncer stamp cannot be read (once each). */
    private val unreadableOnce = mutableSetOf<File>()

    /**
     * Review I-2 (Invariant 1): a pass that failed compared nothing, so it never clears a loss. From the burst until a
     * later pass has ended, nothing reads «Tiempo real»: not between the failed pass's end and the next pass, and not
     * mid-way through that next pass.
     */
    @Test
    fun a_failed_pass_never_clears_a_loss() =
        runTest {
            host = started()
            val claimsAt = mutableListOf<Pair<Int, Boolean>>()
            val following = backgroundScope.launch { host.changes.collect { claimsAt += pass to it.claims() } }
            runCurrent()
            val burstAt = pass
            failRoots = 1
            recording = true
            burst()
            advanceTimeBy(60_000)
            runCurrent()

            assertEquals("the failing pass happened", 0, failRoots)
            // The failed pass lists nothing (its roots threw): every state before the next listing is still [burstAt].
            val beforeNext = claimsAt.drop(1).filter { it.first == burstAt }
            assertTrue("no «Tiempo real» after the failed pass: $claimsAt", beforeNext.none { it.second })
            assertTrue("a pass after the failed one ran: $atListing", atListing.isNotEmpty())
            assertFalse("the next pass reads not complete mid-walk: $atListing", atListing.first().second.complete)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().claims())
            following.cancel()
            host.stop()
        }

    /** How many of the next recovery passes fail (their roots cannot be read). */
    private var failRoots = 0

    private fun TestScope.started(): FileWatchHost {
        download = tmp.newFolder("Download")
        gateClock = { testScheduler.currentTime }
        val background = backgroundScope.coroutineContext
        val h = host(CoroutineScope(background + SupervisorJob(background[Job])))
        host = h
        h.start()
        runCurrent()
        advanceTimeBy(5_000)
        runCurrent()
        return h
    }

    private fun host(scope: CoroutineScope): FileWatchHost {
        val access = StorageAccess { true }
        return FileWatchHost.create(
            roots = listOf(WatchedRoot(download, 2)),
            access = access,
            queue =
                object : FileOffers {
                    override fun offer(path: String): Boolean = true.also { offered += path }

                    override val losses: Flow<Unit> get() = queueLosses

                    override val unexplained: Flow<Unit> get() = queueUnexplained
                },
            recovery = { offers ->
                RecoveryScan(
                    roots = {
                        check(failRoots <= 0 || failRoots-- < 0) { "roots unreadable" }
                        listOf(WatchedRoot(download, 2))
                    },
                    results = FakeFileScanDao(Cutter()),
                    restored = FakeRestoredFileDao(Cutter()),
                    queue = offers,
                    access = access,
                    stamp = stamp,
                    listDir = ::listDir,
                    looks = gate,
                )
            },
            resolver = RuntimeEnvironment.getApplication().contentResolver,
            handler = Handler(Looper.getMainLooper()),
            parent = scope,
            observerFactory = { dir, onEvent ->
                observers[dir] = onEvent
                if (lossWhileWatching) {
                    lossWhileWatching = false
                    host.loss(FileWatchHost.CAUSE_WATCHER)
                }
                Stoppable {}
            },
            stamp = { f -> if (unreadableOnce.remove(f)) null else stamp(f) },
            quietMs = 1_000L,
            looks = gate,
        )
    }
}
