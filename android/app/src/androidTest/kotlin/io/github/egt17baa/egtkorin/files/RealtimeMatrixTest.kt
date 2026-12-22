// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.DownloadManager
import android.os.Build
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.MediaStore
import android.util.Base64
import android.util.Log
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.files.watchText
import io.github.egt17baa.egtkorin.ui.home.HomeState
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.File
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

/**
 * The real-time proof matrix (director decisions 7 §12.2, close item R15; owner: «Has todo lo posible para que esté
 * protegido "en tiempo real"»): twelve ways a file arrives, each on the real emulator kernel, each written by
 * **another app** (`e2e-writer.apk`, [E2eWriter]; the shell only where CI must act while the app is dead). «Tiempo
 * real» may be claimed on an Android version only when every row of its column passes.
 *
 * Every row asserts two things: (1) the file is **analysed whole** within the row's bound: a `COMPLETE`
 * `file_scan_results` row whose SHA-256 and size are those of the bytes written, or, when the installed list knows
 * EICAR, a quarantine row with that SHA-256 ([seenAt]; a failed, partial or truncated analysis is never seen). The
 * app's queue reads only the signed lists, so the test cannot give it EICAR without a production change: «in the
 * quarantine» (§12.2) is proven by `FileScanEndToEndTest` on the same images, and here by the hash (controller
 * ruling on review I-2, for the director). (2) the module's state is
 * **truthful**. The claim checked is the one the user sees, [Claim]: the Files tab's watch line says «Tiempo real»
 * (read from `MainActivity`'s own `HomeViewModel`, through the same predicate the tab draws: REALTIME and not
 * delayed). The claim must be shown before the arrival (the claim under test); a file missed while it was shown the
 * whole time is named an Invariant 1 breach; after the arrival it must be shown again within the bound. The burst
 * (row 8) passes only if every file is analysed whole, and the claim is never shown while a file is neither analysed
 * whole nor in the queue ([BurstAccount]; a row for other bytes is not reached: director decisions 7 §18.2).
 *
 * The run without `-e e2eMatrixPhase` holds rows 1–8 (with 3b), 11 (with 11b) and 12, with both triggers as shipped
 * (`-e e2eMatrixTriggers both`, the default: the verdict). CI also runs rows 1–7 (with 3b) and 11 (with 11b) with
 * one trigger alone (`file-observer` or `media-store`, the debug build's `watch-only-*` flags): there a row is a
 * measurement that never fails, and it says which trigger sees each way of arriving. Rows 9 and 10 run in CI phases
 * around a kill and a reboot: `kill-prepare` / `kill-check` and `boot-prepare` / `boot-check` (CI writes the file
 * through the writer's provider with `content call` while the app is dead or just booted, and passes its path, the
 * wall-clock time of the write, and whether `FileWatchService` came back).
 *
 * Each row logs one line `RealtimeMatrixTest row=<n> result=<pass|fail|seen|missed> …` with its trigger
 * configuration, the time in ms, the bound and the claims it saw; CI builds the per-version table from these lines
 * (scripts/realtime_matrix.sh).
 *
 * Rows that wait for the watch lane's round 3 (§12.3) and may be red until it merges: 11 (the messaging folders are
 * not watched: `WatchedFolders.MESSAGING` is empty) and, for an arrival that raises no inotify event, the second
 * trigger on the whole Files collection (`DownloadsObserver` listens to Downloads only). They are not weakened.
 */
@RunWith(AndroidJUnit4::class)
@Suppress("LargeClass", "TooManyFunctions") // One test per row of the matrix, and the steps they share.
class RealtimeMatrixTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val writer = E2eWriter(context)
    private val made = mutableListOf<File>()
    private var scenario: ActivityScenario<MainActivity>? = null
    private var moduleTurnedOn = false
    private var homeState: StateFlow<HomeState>? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
    }

    @After
    fun tearDown() {
        try {
            scope.cancel()
            if (moduleTurnedOn) {
                runBlocking { graph.settings.update { it.copy(filesEnabled = false, realtimeWatch = true) } }
                E2e.waitUntil("the watch let go", STEP_TIMEOUT_MS) {
                    graph.fileWatch.owner.value
                        .let { it == null || it == WatchOwner.NONE }
                }
            }
            runBlocking {
                made.forEach { top ->
                    val paths =
                        listOf(top.path) +
                            graph.db
                                .fileScans()
                                .under(top.path)
                                .map { it.path }
                    paths.chunked(DELETE_CHUNK).forEach { graph.db.fileScans().delete(it) }
                    paths.take(DELETE_CHUNK).forEach { graph.fileAlerts.cancel(FileAlerts.pathTag(it)) }
                    heldUnder(top).forEach {
                        graph.quarantine.delete(it.id)
                        graph.fileAlerts.cancel(FileAlerts.quarantineTag(it.id))
                    }
                }
            }
        } finally {
            scenario?.close()
            made.forEach { if (it.exists() && !it.deleteRecursively()) shellScript("rm -rf '${it.path}'") }
            TRIGGER_FLAGS.forEach { hookFile(it).delete() }
        }
    }

    // ---- the rows ----

    /** Row 1: EICAR written straight into `Download` by the other app. */
    @Test
    fun row01_direct_write_into_download() =
        row(1, "direct_write", ROW_BOUND_MS) {
            startWatch()
            val name = "Download/${unique(1)}.com"
            arrive { listOf(track(writer.write(name))) }
        }

    /** Row 2: written whole under a temporary name (`.crdownload`, skipped by the queue), then renamed (browsers). */
    @Test
    fun row02_temporary_name_then_rename() =
        row(2, "temp_then_rename", ROW_BOUND_MS) {
            startWatch()
            val name = "Download/${unique(2)}.com"
            track(writer.file("$name.crdownload"))
            arrive { listOf(track(writer.writeRename("$name.crdownload", name))) }
        }

    /**
     * Row 3: a real `DownloadManager` download, enqueued by the other app, from a server inside this test on
     * 127.0.0.1 (no internet). The bound runs from the download's end (`STATUS_SUCCESSFUL`); its own time is logged.
     */
    @Test
    fun row03_download_manager_download() =
        row(3, "download_manager", ROW_BOUND_MS) {
            startWatch()
            val name = "${unique(3)}.com"
            val file = track(File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), name))
            LoopbackHttpServer(E2eSamples.eicar()).use { server ->
                val enqueued = SystemClock.elapsedRealtime()
                val id = writer.download(server.url(name), name)
                awaitDownload(id)
                note("download_ms=${SystemClock.elapsedRealtime() - enqueued} requests=${server.requests.get()}")
                arrive { listOf(file) }
            }
        }

    /**
     * Row 3b, the ordinary slow download (director decisions 7 §18.2): the file's content arrives in two halves
     * [SLOW_PAUSE_MS] apart, longer than the debounce and the racy window, so the watch may read it before its content
     * is whole. Two files, at once: a real `DownloadManager` download from this test's server, which sends half of
     * the body, pauses, and sends the rest; and EICAR written by the other app through one open stream, half, the
     * pause, the rest (a browser writing straight into `Download`). Each must be analysed whole (the size and SHA-256
     * of all its bytes) within [ROW_BOUND_MS] past the pause: the bound runs from the arrival's start, so it is
     * [ROW_BOUND_MS] + [SLOW_PAUSE_MS], and the line's `ms` counts the pause too (`write_ms=`, `download_ms=`: each
     * arrival's own time). The row fails unless both pauses happened, as the writer and the server each measured them
     * (`write_gap_ms=`, `server_pauses_ms=`; review-mx2 m1).
     */
    @Test
    fun row03b_slow_download() =
        row(3, "slow_download", ROW_BOUND_MS + SLOW_PAUSE_MS, suffix = "b") {
            startWatch()
            val fetched = "${unique(3)}-slow-download.com"
            val download = track(writer.file("${Environment.DIRECTORY_DOWNLOADS}/$fetched"))
            val written = "Download/${unique(3)}-slow-write.com"
            track(writer.file(written))
            LoopbackHttpServer(E2eSamples.eicar(), pauseAfterHalfMs = SLOW_PAUSE_MS).use { server ->
                arrive {
                    val start = SystemClock.elapsedRealtime()
                    val id = writer.download(server.url(fetched), fetched)
                    val writeGap = writer.writeSlow(written, SLOW_PAUSE_MS)
                    val writeMs = SystemClock.elapsedRealtime() - start
                    note("write_ms=$writeMs write_gap_ms=$writeGap")
                    awaitDownload(id)
                    val downloadMs = SystemClock.elapsedRealtime() - start
                    val pauses = server.pausesMs.toList()
                    note("download_ms=$downloadMs requests=${server.requests.get()} server_pauses_ms=$pauses")
                    // Review-mx2 m1: without both pauses this row is rows 1 and 3 again, and proves nothing more.
                    val missing = SlowPauses.missing(writeGap, writeMs, pauses, downloadMs, SLOW_PAUSE_MS)
                    assertNull(missing, missing)
                    listOf(download, writer.file(written))
                }
            }
        }

    /** Waits for the writer's `DownloadManager` download [id] to succeed; a failed download fails the row. */
    private fun awaitDownload(id: Long) {
        var status = 0 to 0
        E2e.waitUntil("the download $id done", DOWNLOAD_TIMEOUT_MS, POLL_MS, { "status $status" }) {
            status = writer.downloadStatus(id)
            check(status.first != DownloadManager.STATUS_FAILED) { "download failed, reason ${status.second}" }
            status.first == DownloadManager.STATUS_SUCCESSFUL
        }
    }

    /** Row 4: inserted through MediaStore's Downloads by the other app and written by its stream (P6-07). */
    @Test
    fun row04_media_store_insert_by_another_app() =
        row(4, "media_store_insert", ROW_BOUND_MS) {
            startWatch()
            arrive { listOf(track(writer.mediaStore("${unique(4)}.com", "Download/"))) }
        }

    /**
     * Row 5: `mkdir` and a file at once (unpacking), at depth 1, and with `mkdirs a/b` at depth 2 (director decisions
     * 7 §12.2): `Download/a/b/depth2.com`, where `a` is the row's own folder (depth 1) and `b` the one below it (depth
     * 2, the last depth of [WatchedFolders.DOWNLOADS_DEPTH]). One level more is depth 3, outside the watch by design:
     * row 12 asserts that a folder there reads not watched.
     */
    @Test
    fun row05_mkdir_then_file_depth_1_and_2() =
        row(5, "mkdir_then_file", ROW_BOUND_MS) {
            startWatch()
            val one = "Download/${unique(5)}-d1"
            val a = "Download/${unique(5)}-d2"
            track(writer.file(one))
            track(writer.file(a))
            arrive {
                listOf(
                    writer.write("$one/depth1.com", mkdirs = true),
                    writer.write("$a/b/depth2.com", mkdirs = true),
                )
            }
        }

    /** Row 6: a folder made with three files outside the watch, then moved into `Download` in one rename. */
    @Test
    fun row06_folder_moved_in() =
        row(6, "folder_moved_in", ROW_BOUND_MS) {
            startWatch()
            val stage = "${unique(6)}-stage"
            track(writer.file(stage))
            val names = listOf("a.com", "b.com", "c.com")
            names.forEach { writer.write("$stage/in/$it", mkdirs = true) }
            val target = "Download/${unique(6)}"
            track(writer.file(target))
            arrive {
                writer.move("$stage/in", target)
                names.map { File(writer.file(target), it) }
            }
        }

    /** Row 7: a watched folder deleted and made again at once, then a file in it. */
    @Test
    fun row07_folder_deleted_and_recreated() =
        row(7, "folder_recreated", ROW_BOUND_MS) {
            startWatch()
            val relative = "Download/${unique(7)}"
            val dir = track(writer.mkdirs(relative))
            awaitWatched(dir)
            // Director decisions-7 §33.7 (facts run ff1f9fd, 37.2): the delete itself is a change the watch must
            // catch up with (an honest «parcial» meanwhile); the arrival starts once «Tiempo real» is back, bounded.
            deleteAndAwaitBack(dir) { writer.deleteTree(relative) }
            arrive {
                writer.mkdirs(relative)
                listOf(writer.write("$relative/after.com"))
            }
        }

    /**
     * Row 8: [BURST] files at once into a watched folder, EICAR last (director decisions 7 §13.1, re-review I-3). It
     * passes with all three:
     * - every file analysed whole within [BURST_BOUND_MS];
     * - no breach of Invariant 1 past the debounce grace ([BurstAccount]: «Tiempo real» shown while a file is neither
     *   analysed whole, nor waiting, nor in the queue's hand, on polls [BURST_GRACE_MS] apart; with the queue quiet,
     *   with no subtraction at all). A file is reached only by a row with the size and SHA-256 written (or held with
     *   the same): a row that merely exists, for other bytes, is outside (director decisions 7 §18.2);
     * - «Tiempo real» back at the end.
     *
     * Whether the claim dropped while files waited is logged (`claim_dropped=`), never a failure: a queue that keeps up
     * loses nothing and may claim «Tiempo real» throughout. So are the largest in-hand count and the polls under a call
     * that is not a drain batch (`max_in_hand=`, `nondrain_polls=`).
     */
    @Test
    fun row08_burst_of_5000_files() =
        row(8, "burst_5000", BURST_BOUND_MS) {
            assumeTrue("the verdict run only (both triggers)", !measuring)
            startWatch()
            val relative = "Download/${unique(8)}"
            val dir = track(writer.mkdirs(relative))
            awaitWatched(dir)
            val claims = recordClaims()
            val start = System.currentTimeMillis()
            val writeMs = writer.burst(relative, BURST)
            note("burst_write_ms=$writeMs")
            val expected = BURST + 1
            // Files written in the last moments of the burst may still wait their quiet time in the debouncer.
            val account =
                BurstAccount(expected, SystemClock.elapsedRealtime() + BURST_GRACE_MS, BURST_GRACE_MS, DRAIN_BATCH)
            val last = File(dir, "f-last.com")
            val expectedBy =
                (0 until BURST).map { "f-%05d.txt".format(Locale.ROOT, it) }.associateWith { expectedOf(File(dir, it)) }
            var present = 0
            var whole = 0
            try {
                E2e.waitUntil(
                    "$expected files of the burst analysed whole, with no breach",
                    BURST_BOUND_MS,
                    BURST_POLL_MS,
                    {
                        "analysed whole $whole, with a row $present of $expected; ${account.notes()}; " +
                            "${notWhole(dir, last, expectedBy)}; claims ${claims.trail()}"
                    },
                ) {
                    val poll = burstPoll(dir, last, expectedBy)
                    present = poll.present
                    whole = poll.whole
                    account.poll(poll)
                    whole >= expected || account.breach != null
                }
            } finally {
                note(account.notes())
                note(notWhole(dir, last, expectedBy))
                note("trace=${tracedUnder(dir)}")
                probeNotWhole(dir, last, expectedBy)?.let { note(it) }
            }
            done(System.currentTimeMillis() - start)
            assertNull("INVARIANT 1: ${account.breach}; claims ${claims.trail()}", account.breach)
            awaitClaim(true, ROW_BOUND_MS, claims)
        }

    /**
     * One poll of row 8, read in [BurstPoll]'s order: the claim, then `waiting`, the progress, the rows. [last] (EICAR)
     * counts once, by its row or by its quarantine row, never by both (re-review n2). [BurstPoll.whole] counts the
     * burst's files analysed whole ([expectedBy]: the others, by name), the only ones reached (§18.2);
     * [BurstPoll.present] the files with a row of any status, logged.
     */
    private fun burstPoll(
        dir: File,
        last: File,
        expectedBy: Map<String, Expected>,
    ): BurstPoll {
        val claim = claimNow()
        val waiting = graph.fileQueue.waiting.value
        val progress = graph.fileQueue.progress.value
        val rows = runBlocking { graph.db.fileScans().under(dir.path) }
        val others = rows.filter { it.path != last.path }
        val lastReached = rows.any { it.path == last.path } || held(last) != null
        val present = others.size + (if (lastReached) 1 else 0)
        val whole =
            others.count { r -> expectedBy[File(r.path).name]?.let { complete(r, it) } == true } +
                (if (seenAt(last) != null) 1 else 0)
        val at = SystemClock.elapsedRealtime()
        return BurstPoll(at, claim.shown, waiting, progress.running, progress.done, progress.total, whole, present)
    }

    /**
     * Row 8's files that have a row but are not analysed whole (run 50189307839: 36 of 5 001 on API 34, no detail), for
     * its line and its failure, without spaces: how many, by `status/issues`, and the first [NOT_WHOLE_SHOWN] with
     * their size against the size written and whether the hash matches. It reads; it decides nothing.
     */
    private fun notWhole(
        dir: File,
        last: File,
        expectedBy: Map<String, Expected>,
    ): String {
        val rows = runBlocking { graph.db.fileScans().under(dir.path) }
        val off =
            rows.filter { r ->
                if (r.path == last.path) {
                    seenAt(last) == null
                } else {
                    expectedBy[File(r.path).name]?.let { complete(r, it) } != true
                }
            }
        if (off.isEmpty()) return "not_whole=0"
        val kinds = off.groupingBy { "${it.status}/${it.issues.joinToString("+").ifEmpty { "-" }}" }.eachCount()
        val shown =
            off.take(NOT_WHOLE_SHOWN).joinToString(",") { r ->
                val want = if (r.path == last.path) expectedOf(last) else expectedBy[File(r.path).name]
                "${File(r.path).name}:${r.status}:size=${r.size}/${want?.size}:sha=${r.sha256 == want?.sha256}" +
                    ":skippable=${r.skippable}"
            }
        return "not_whole=${off.size} not_whole_kinds=${kinds.entries.joinToString(",") { "${it.key}:${it.value}" }} " +
            "not_whole_first=$shown"
    }

    /**
     * Row 8's step-0 diagnostic ([Row8Probe], director decisions-7 §18.1): each burst file whose row is not whole, and
     * three whole ones as a control, read by this process, the shell, the writer and MediaProvider. It logs only; its
     * own failure is the note it returns.
     */
    @Suppress("TooGenericExceptionCaught") // A diagnostic never fails the row, nor hides its verdict.
    private fun probeNotWhole(
        dir: File,
        last: File,
        expectedBy: Map<String, Expected>,
    ): String? =
        try {
            val rows = runBlocking { graph.db.fileScans().under(dir.path) }.filter { it.path != last.path }
            val (whole, off) = rows.partition { r -> expectedBy[File(r.path).name]?.let { complete(r, it) } == true }
            val control = whole.take(PROBE_CONTROLS).map { File(it.path) }
            Row8Probe(context, writer).probe("row8", off.map { File(it.path) }, control)
            null
        } catch (e: Exception) {
            "probe_failed=${e.javaClass.simpleName}"
        }

    /** Row 11: a file into each messaging folder, made by the test before the watch starts (§12.3). */
    @Test
    fun row11_messaging_folders() =
        row(11, "messaging_folders", ROW_BOUND_MS) {
            val folders = MESSAGING.map { prepareFolder(it) }
            startWatch { first -> assertNoFolderUnwatched(first, folders) }
            // Director decisions-7 §42.2 H-9 (facts run b26a714, 34 and 35): a recovery that defers a folder changed
            // within X reads an honest «parcial» for up to 3 s (§25.3.4); the arrival starts once «Tiempo real» is
            // back, bounded, as in row 7. Review h42 m-8: the coverage is read after it, while the watch reads
            // REALTIME, as its message says.
            awaitNoticesHandled()
            val coverage = graph.fileWatch.coverage.value
            val unwatched = folders.filter { it !in coverage.watched || !InotifyProbe.watching(it) }
            assertTrue(
                "pending the watch lane (§12.3, WatchedFolders.MESSAGING): messaging folders present but not " +
                    "watched while the watch reads REALTIME: $unwatched",
                unwatched.isEmpty(),
            )
            arrive { folders.map { writeMessaging(File(it, "${unique(11)}.com")) } }
        }

    /**
     * Row 11b (director decisions 7 §15.3): a messaging folder that did not exist is made while «Tiempo real» is
     * shown, and a file is written into it at once. Row 11 makes its folders before the watch starts; a folder made
     * after the start is this row. Each file must be analysed whole (exact SHA-256 and size) within [ROW_BOUND_MS],
     * with the claim truthful throughout ([Row.arrive]), and the watch's offer trace must name the trigger that saw it
     * (`trace=` on the row's line). A red row goes to the director, not into a change of the watch (§15.3).
     */
    @Test
    fun row11b_messaging_folder_made_while_watching() =
        row(11, "messaging_folder_made_late", ROW_BOUND_MS, suffix = "b") {
            // The first folder of each path that an app would make: it must not be there before the row.
            val roots = MESSAGING.map { writer.file(appRoot(it)) }
            val there = roots.filter { it.exists() }
            assertTrue("precondition: messaging folders already there before the row: $there", there.isEmpty())
            startWatch()
            // §42.2 H-9: as row 11.
            awaitNoticesHandled()
            val files =
                arrive {
                    MESSAGING.map { relative ->
                        val dir = prepareFolder(relative)
                        writeMessaging(File(dir, "${unique(11)}.com"))
                    }
                }
            val byPath = offers().groupBy({ it.second }, { it.first })
            val untraced = files.filter { byPath[it.path].isNullOrEmpty() }
            assertTrue("no `watch offer:` trace names the trigger of ${untraced.map { it.path }}", untraced.isEmpty())
        }

    /**
     * Row 12: [InotifyProbe] — every folder the coverage lists as watched reads watched on the kernel; negative
     * controls: a folder outside the watch, a folder past the depth of `Download`, and `Download` once real time is
     * off, all read not watched.
     */
    @Test
    fun row12_inotify_probe_with_negative_control() =
        row(12, "inotify_probe", PROBE_BOUND_MS) {
            assumeTrue("the verdict run only (both triggers)", !measuring)
            startWatch()
            val downloads = writer.file("Download")
            val watched = graph.fileWatch.coverage.value.watched
            assertTrue("Download is in the coverage: $watched", downloads in watched)
            val notOnKernel = watched.filterNot(InotifyProbe::watching)
            assertTrue("listed as watched but not on the kernel: $notOnKernel", notOnKernel.isEmpty())
            val outside = track(writer.mkdirs("${unique(12)}-outside"))
            val top = "Download/${unique(12)}"
            track(writer.file(top))
            val deep = writer.mkdirs("$top/a/b")
            val depth1 = writer.file(top)
            val depth2 = writer.file("$top/a")
            awaitWatched(depth1)
            awaitWatched(depth2)
            SystemClock.sleep(SETTLE_MS)
            assertFalse("negative control: a folder outside the watch reads watched: $outside", watching(outside))
            assertFalse("negative control: a folder at depth 3 under Download reads watched: $deep", watching(deep))
            runBlocking { graph.settings.update { it.copy(realtimeWatch = false) } }
            awaitOwner(WatchOwner.PERIODIC_ONLY)
            E2e.waitUntil("Download released once real time is off", PROBE_BOUND_MS) { !watching(downloads) }
            E2e.waitUntil("«Tiempo real» no longer shown once real time is off", PROBE_BOUND_MS) { !claimNow().shown }
            done(0)
        }

    // ---- rows 9 and 10: phases around a kill and a reboot ----

    /** Row 9, phase `kill-prepare`: the module on with real time and the filter off; CI then kills the app. */
    @Test
    fun row09_prepare() = prepare(PHASE_KILL_PREPARE)

    /**
     * Row 9, phase `kill-check`: CI killed the main process (`kill -9`, declared) while `FileWatchService` ran, wrote
     * EICAR through the writer while the app was dead, and saw the service come back. The file must have been
     * analysed by the restarted watch within [KILL_BOUND_MS] of its write; then the reopened app claims REALTIME and
     * a new file is seen within [ROW_BOUND_MS].
     */
    @Test
    fun row09_watch_service_killed_and_restarted() = checkAfter(PHASE_KILL_CHECK, 9, "service_killed", KILL_BOUND_MS)

    /** Row 10, phase `boot-prepare`: the module on with real time and the filter off; CI then reboots. */
    @Test
    fun row10_prepare() = prepare(PHASE_BOOT_PREPARE)

    /**
     * Row 10, phase `boot-check`: CI rebooted, wrote EICAR through the writer once the boot completed, and saw
     * `FileWatchService` start. The file must have been analysed within [BOOT_BOUND_MS] of its write; then the
     * reopened app claims REALTIME and a new file is seen within [ROW_BOUND_MS].
     */
    @Test
    fun row10_after_reboot() = checkAfter(PHASE_BOOT_CHECK, 10, "after_reboot", BOOT_BOUND_MS)

    private fun prepare(wanted: String) {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $wanted` only", phase() == wanted)
        assumeTrue("the verdict run only", !measuring)
        startWatch()
        // The kill or the reboot follows: the module stays on.
        moduleTurnedOn = false
        val watch = graph.fileWatch
        E2e.log("$TEST phase $wanted: module on, owner ${watch.owner.value}, mode ${watch.mode.value}")
    }

    private fun checkAfter(
        wanted: String,
        number: Int,
        name: String,
        boundMs: Long,
    ) {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $wanted` only", phase() == wanted)
        row(number, name, boundMs) {
            moduleTurnedOn = true
            val args = InstrumentationRegistry.getArguments()
            val relative = checkNotNull(args.getString(FILE_ARGUMENT)) { "CI passes -e $FILE_ARGUMENT" }
            val writtenMs = checkNotNull(args.getString(WRITTEN_ARGUMENT)?.toLongOrNull()) { "-e $WRITTEN_ARGUMENT" }
            val service = args.getString(SERVICE_ARGUMENT)
            val file = track(writer.file(relative))
            // Read first: this run's own watch must not be what found it.
            val seen = seenAt(file)
            val backAfter = args.getString(SERVICE_SECONDS_ARGUMENT)
            note("service=$service after_s=$backAfter seen_ms=${seen?.minus(writtenMs)}")
            assertEquals("FileWatchService came back (CI read it before this run)", "running", service)
            val state = describe(file)
            assertNotNull("${file.name}, written while the app was dead or booting, not analysed whole: $state", seen)
            val ms = checkNotNull(seen) - writtenMs
            assertTrue("${file.name} analysed $ms ms after its write, bound $boundMs ms", ms in 0..boundMs)
            done(ms)
            // The reopened app: its claim, and a new file within the ordinary bound.
            launchApp()
            awaitStartWindow()
            awaitClaim(true, STEP_TIMEOUT_MS, null)
            awaitQuiet()
            val after = track(writer.write("Download/${unique(number)}-after.com"))
            val start = System.currentTimeMillis()
            val missing = awaitSeen(listOf(after), start, ROW_BOUND_MS)
            assertTrue("after the restart, ${after.name} was not seen within $ROW_BOUND_MS ms", missing.isEmpty())
        }
    }

    // ---- one row ----

    /** What a row knows while it runs: its notes, its time, and the claims it saw. */
    private inner class Row(
        val boundMs: Long,
    ) {
        val notes = mutableListOf<String>()
        var ms: Long = -1
        var claims: ClaimLog? = null

        fun note(text: String) {
            notes += text
        }

        fun done(elapsedMs: Long) {
            ms = elapsedMs
        }

        /**
         * The arrival: [action] makes the files arrive and returns them. Each must be seen within [boundMs] of the
         * action's start, and the watch must read REALTIME again within the bound.
         */
        fun arrive(action: () -> List<File>): List<File> {
            // Director decisions-7 §33.7 (rows 1 and 3b on 34 in ff1f9fd): every input of the claim, logged. §38.4: the
            // claim and its inputs from one read of the Files tab's state; the coverage is another object, read apart.
            val state = home().value.files
            val before = Claim.of(state)
            val inputs = claimInputs(state)
            val coverage = coverageNow()
            E2e.log("rt8 claim before_arrival shown=${before.shown} $inputs")
            E2e.log("rt8 claim before_arrival_coverage $coverage")
            assertTrue(
                "«Tiempo real» ${if (before.shown) "shown" else "not shown"} before the arrival " +
                    "(shown=${before.shown} claim=$before; read: $inputs; coverage, read apart after it: $coverage)",
                before.shown,
            )
            val log = recordClaims()
            val start = System.currentTimeMillis()
            val files = action()
            val missing = awaitSeen(files, start, boundMs)
            note("trace=${traced(files)}")
            done(files.maxOf { (seenAt(it) ?: Long.MAX_VALUE).coerceAtMost(start + boundMs) - start })
            if (missing.isNotEmpty()) {
                val claimed = log.all().all { it.shown }
                val prefix = if (claimed) "INVARIANT 1: «Tiempo real» shown throughout while " else ""
                fail(
                    "$prefix${missing.map { it.path }} not analysed whole within $boundMs ms " +
                        "(${missing.joinToString("; ", transform = ::describe)}); claims ${log.trail()}",
                )
            }
            awaitClaim(true, boundMs, log)
            return files
        }

        fun recordClaims(): ClaimLog = ClaimLog().also { claims = it }

        /**
         * Row 7 (director decisions-7 §139.3): [delete] takes the watched [dir] away, and «Tiempo real» is waited for
         * only after what the watch itself records of it. The claim from before the delete says nothing: in CI round
         * 1 of Plan 5c Task 24 it was read before the watch had heard the delete on 34, 35 and 36. Recorded: [dir]
         * leaves the watch's coverage and the folders of the tab whose claim is read. Handled: the recovery the lost
         * folder asked for has ended with nothing behind (the folder leaves the coverage an instant before the watch
         * reads behind, so its leaving is not enough). Times since the delete: `delete_recorded_ms=`, `back_ms=`.
         */
        fun deleteAndAwaitBack(
            dir: File,
            delete: () -> Unit,
        ) {
            // The kernel lists a new folder before the coverage does: one that is not there yet cannot leave it.
            E2e.waitUntil("$dir in the watch's coverage before its delete", PROBE_BOUND_MS, POLL_MS, ::coverageNow) {
                covers(dir)
            }
            val mark = mark("delete ${dir.name}")
            val start = SystemClock.elapsedRealtime()
            delete()
            E2e.waitUntil(
                "the watch to record the delete of $dir (a watched folder went and its coverage still has it)",
                boundMs,
                POLL_MS,
                ::coverageNow,
            ) { !covers(dir) && dir.path !in home().value.files.folders }
            val recorded = mark("delete recorded ${dir.name}")
            note("delete_recorded_ms=${SystemClock.elapsedRealtime() - start}")
            awaitBack(mark, FileWatchHost.CAUSE_WATCHER, start, "the recorded delete of $dir") {
                lostTo(mark, recorded)
            }
        }

        /**
         * For the failure of [deleteAndAwaitBack]'s second wait: who took the folder out of the coverage. The delete's
         * event asks for a recovery; a walk already under way that finds the folder gone before that event asks for
         * none, and the wait then ends red with nothing wrong in the watch. The wait is not opened to that case: a
         * watch that heard the delete and asked for no recovery would pass with it.
         */
        private fun lostTo(
            deleted: Mark,
            recorded: Mark,
        ): String {
            val trace = traceSince(deleted)
            val causes = trace.mapNotNull { RECOVERY_START.find(it)?.groupValues?.get(1) }
            val walked = trace.takeWhile { it != recorded.line }.any { WALK_END in it }
            val recovery = recoveryFor(FileWatchHost.CAUSE_WATCHER, trace)
            val who =
                when {
                    trace.isEmpty() -> "the trace could not be read"
                    recovery != null -> "the recovery asked for the delete did not catch up"
                    walked -> "no recovery for it, and a walk ended before the record: it may have found it gone"
                    else -> "no recovery for it, and no walk ended before the record"
                }
            return "$who (recoveries since the delete: $causes)"
        }

        /**
         * Row 11, before the notice it sends (director decisions-7 §142.4): that notice, or a late one of MediaStore,
         * makes the watch walk its folders again and would mend a folder left out before the row looks. So what is
         * judged is [first], the very state whose «Tiempo real» ended the wait of [startWatch]: claim and folders of
         * one read. The state only says what the watch believes, so the kernel is asked at once too (§145.7): a
         * folder it does not watch is deaf (R-111), a red of its own.
         */
        fun assertNoFolderUnwatched(
            first: FilesModuleState,
            folders: List<File>,
        ) {
            val deaf = folders.filterNot(InotifyProbe::watching)
            val unwatched = folders.filter { it.path !in first.folders }
            note("first_claim_unwatched=${unwatched.size} first_claim_deaf=${deaf.size}")
            assertTrue(
                "«Tiempo real» first shown over messaging folders not watched: $unwatched; read: ${claimInputs(first)}",
                unwatched.isEmpty(),
            )
            assertTrue(
                "«Tiempo real» first shown over messaging folders the kernel does not watch (R-111): $deaf",
                deaf.isEmpty(),
            )
        }

        /**
         * Rows 11 and 11b (§139.3 (f)): a MediaStore notice asks for a recovery 3 s later and marks nothing behind
         * until then, so with one pending (the folders just made, the row before's clean-up) the claim from before its
         * «parcial» would do. The watch keeps no record of a pending one. So the row sends a notice of its own: the
         * recovery the watch records for it covers every request made before it. Not with the FileObserver alone:
         * no notice is listened to then. Times since the notice: `notice_recorded_ms=`, `back_ms=`.
         */
        fun awaitNoticesHandled() {
            val start = SystemClock.elapsedRealtime()
            if (triggers == TRIGGERS_FILE_OBSERVER) {
                awaitClaim(true, boundMs, null)
                return
            }
            val mark = mark("notice")
            context.contentResolver.notifyChange(MediaStore.Downloads.EXTERNAL_CONTENT_URI, null)
            val recorded = "the watch to record a MediaStore notice (a recovery for it)"
            E2e.waitUntil(recorded, boundMs, POLL_MS, ::coverageNow) {
                recoveryFor(FileWatchHost.CAUSE_MEDIA_STORE, traceSince(mark)) != null
            }
            note("notice_recorded_ms=${SystemClock.elapsedRealtime() - start}")
            awaitBack(mark, FileWatchHost.CAUSE_MEDIA_STORE, start, "the recorded MediaStore notice")
        }

        /** The recovery for [cause] after [mark] ended with nothing behind, then «Tiempo real»: [boundMs] for both. */
        private fun awaitBack(
            mark: Mark,
            cause: String,
            sinceMs: Long,
            what: String,
            why: () -> String = { "" },
        ) {
            val from = SystemClock.elapsedRealtime()
            val report = { "${coverageNow()} ${why()}" }
            E2e.waitUntil("the watch to catch up after $what", boundMs, POLL_MS, report) {
                recoveryFor(cause, traceSince(mark))?.any { RECOVERY_CAUGHT_UP.containsMatchIn(it) } == true
            }
            val left = boundMs - (SystemClock.elapsedRealtime() - from)
            val now = { "claim ${claimNow()}, ${coverageNow()}" }
            E2e.waitUntil("«Tiempo real» back after $what", left, POLL_MS, now) { claimNow().shown }
            note("back_ms=${SystemClock.elapsedRealtime() - sinceMs}")
        }
    }

    /**
     * Runs row [number] (with [suffix]: row 11b): logs its line, pass or fail (a measurement run logs `seen` or
     * `missed` and never fails); the failure goes on to JUnit with the same reason.
     */
    private fun row(
        number: Int,
        name: String,
        boundMs: Long,
        suffix: String = "",
        body: Row.() -> Unit,
    ) {
        val label = "$number$suffix"
        assumeTrue("the run without a phase", phase() == null || number == 9 || number == 10)
        assertTrue("e2e-writer.apk is installed (CI, scripts/build_e2e_target.sh)", writer.installed())
        val row = Row(boundMs)
        val result =
            try {
                row.body()
                if (measuring) "seen" else "pass"
            } catch (e: AssertionError) {
                row.note("reason=${e.message?.lineSequence()?.firstOrNull()}")
                if (!measuring) {
                    log(label, name, "fail", row)
                    throw e
                }
                "missed"
            } catch (e: IllegalStateException) {
                row.note("reason=$e")
                if (!measuring) {
                    log(label, name, "fail", row)
                    throw e
                }
                "missed"
            }
        log(label, name, result, row)
    }

    private fun log(
        label: String,
        name: String,
        result: String,
        row: Row,
    ) {
        val line =
            "$TEST row=$label result=$result name=$name sdk=${Build.VERSION.SDK_INT} triggers=$triggers " +
                "ms=${row.ms} bound=${row.boundMs} claims=${row.claims?.trail() ?: "-"} ${row.notes.joinToString(" ")}"
        E2e.log(line)
        // Review m3: also in the app's own files, which CI reads with run-as after the runs (a long run can push the
        // line out of logcat). One line per row run; the table takes the last.
        val rows = File(context.filesDir, ROWS_FILE).also { it.parentFile?.mkdirs() }
        rows.appendText(line.replace('\n', ' ') + "\n")
    }

    // ---- the watch ----

    private val triggers: String
        get() = InstrumentationRegistry.getArguments().getString(TRIGGERS_ARGUMENT) ?: TRIGGERS_BOTH

    private val measuring: Boolean get() = triggers != TRIGGERS_BOTH

    /**
     * The module on, real time on, the filter off: `FileWatchService` hosts a new watch (real time off and on again
     * makes one, which reads the trigger flags and the folders that exist now), which must claim REALTIME; then the
     * queue goes quiet.
     * [atFirstClaim] judges the state of the Files tab that first read «Tiempo real», before anything else waits.
     */
    private fun startWatch(atFirstClaim: (FilesModuleState) -> Unit = {}) {
        assertTrue(
            "«Acceso a todos los archivos»: `appops set ${context.packageName} MANAGE_EXTERNAL_STORAGE allow`",
            graph.storageAccess.check(),
        )
        launchApp()
        moduleTurnedOn = true
        runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = false) } }
        awaitOwner(WatchOwner.PERIODIC_ONLY)
        TRIGGER_FLAGS.forEach { hookFile(it).delete() }
        when (triggers) {
            TRIGGERS_BOTH -> Unit
            TRIGGERS_FILE_OBSERVER -> arm(ONLY_FILE_OBSERVER)
            TRIGGERS_MEDIA_STORE -> arm(ONLY_MEDIA_STORE)
            else -> fail("-e $TRIGGERS_ARGUMENT: both, file-observer or media-store, not $triggers")
        }
        runBlocking { graph.settings.update { it.copy(realtimeWatch = true) } }
        awaitOwner(WatchOwner.SERVICE)
        // Without a verified hash list no analysis is complete: no row could be «seen» (review I-2).
        E2e.waitUntil("a verified hash list installed (the bundled snapshot)", STEP_TIMEOUT_MS) {
            home().value.files.hashListAt != null
        }
        awaitStartWindow()
        atFirstClaim(awaitClaim(true, STEP_TIMEOUT_MS, null))
        // Review m1: the host's start recovery (FileWatchHost.start) runs at once and is not seen from here; its
        // quiet time passes before the idle window, so that it never counts as a trigger of the arrival.
        SystemClock.sleep(FileWatchHost.RECOVERY_QUIET_MS)
        awaitQuiet()
    }

    /** The home screen's state, from `MainActivity`'s own view model: the state the Files tab draws. */
    private fun home(): StateFlow<HomeState> {
        homeState?.let { return it }
        launchApp()
        var model: HomeViewModel? = null
        checkNotNull(scenario).onActivity { model = ViewModelProvider(it)[HomeViewModel::class.java] }
        return checkNotNull(model).state.also { homeState = it }
    }

    private fun claimNow(): Claim = Claim.of(home().value.files)

    /**
     * Every input of [Claim.of] as the Files tab's state [f] has it (director decisions-7 §33.7), from that one read
     * (§38.4: the claim judged and its inputs come from the same object).
     */
    private fun claimInputs(f: FilesModuleState): String {
        val text = runCatching { context.resources.getResourceEntryName(watchText(f)) }.getOrElse { "?" }
        return "enabled=${f.enabled} unreadable=${f.unreadable} access_unknown=${f.accessUnknown} " +
            "access=${f.access} delayed=${f.watchDelayed} watch_text=$text mode=${f.watch} queued=${f.queued} " +
            "overdue=${f.periodicOverdue} gap=${f.gap}"
    }

    /** The watcher's coverage now: another object than the Files tab's state, so logged apart from it (§38.4). */
    private fun coverageNow(): String =
        graph.fileWatch.coverage.value.let { c ->
            "cov_complete=${c.complete} behind=${c.behind} unlisted=${c.unlisted} stale=${c.stale} " +
                "watched=${c.watched.size} over=${c.overflow.size} missing=${c.missing.size}"
        }

    private fun covers(dir: File): Boolean = dir in graph.fileWatch.coverage.value.watched

    /** Waits until «Tiempo real» is [shown] or not; the state of the Files tab that ended the wait. */
    private fun awaitClaim(
        shown: Boolean,
        timeoutMs: Long,
        log: ClaimLog?,
    ): FilesModuleState {
        var read = home().value.files
        E2e.waitUntil(
            "the Files tab ${if (shown) "shows" else "does not show"} «Tiempo real» (SDK ${Build.VERSION.SDK_INT}; " +
                "listed ${RealtimeSupport.MEASURED_SDKS})",
            timeoutMs,
            POLL_MS,
            { "claim ${claimNow()}, coverage ${graph.fileWatch.coverage.value}; ${log?.trail()}" },
        ) {
            read = home().value.files
            Claim.of(read).shown == shown
        }
        return read
    }

    /**
     * Director decisions-7 §27.1: right after a start (a clean install, a boot) the 15-minute check has not run yet,
     * so its gap shows and no line says «Tiempo real» (§27.2) until its first run. A row waits through that window
     * before it waits for the claim; its length is logged (`start_window_ms=`). A row red for it is a test matter.
     */
    private fun awaitStartWindow() {
        val start = SystemClock.elapsedRealtime()
        E2e.waitUntil(
            "the 15-minute check's first run after the start (§27.1, the start window)",
            START_WINDOW_MS,
            POLL_MS,
            { "gap ${home().value.files.gap}" },
        ) { !home().value.files.periodicOverdue }
        Log.i(TRACE_TAG, "RealtimeMatrixTest start_window_ms=${SystemClock.elapsedRealtime() - start}")
    }

    private fun awaitOwner(owner: WatchOwner) {
        E2e.waitUntil("watch owner $owner (now ${graph.fileWatch.owner.value})", STEP_TIMEOUT_MS) {
            graph.fileWatch.owner.value == owner
        }
    }

    /** The watch has added [dir] (a new folder within depth): the kernel lists it. */
    private fun awaitWatched(dir: File) {
        E2e.waitUntil("$dir watched on the kernel", PROBE_BOUND_MS, POLL_MS) { watching(dir) }
    }

    private fun watching(dir: File): Boolean = InotifyProbe.watching(dir)

    /** Nothing runs: no periodic check now or within a minute, and the queue idle for a while. */
    private fun awaitQuiet() {
        E2e.waitUntil("the periodic check not running", QUIET_TIMEOUT_MS) {
            val info = periodicInfo()
            val soon = System.currentTimeMillis() + QUIET_MS
            info == null || (info.state != WorkInfo.State.RUNNING && info.nextScheduleTimeMillis > soon)
        }
        var idleSince = SystemClock.elapsedRealtime()
        E2e.waitUntil("the queue idle", QUIET_TIMEOUT_MS) {
            if (graph.fileQueue.progress.value != FileScanProgress.IDLE) idleSince = SystemClock.elapsedRealtime()
            SystemClock.elapsedRealtime() - idleSince >= QUIET_IDLE_MS
        }
    }

    private fun periodicInfo(): WorkInfo? =
        runBlocking {
            WorkManager
                .getInstance(context)
                .getWorkInfosForUniqueWorkFlow(FileScanScheduler.PERIODIC_WORK)
                .first()
        }.firstOrNull { !it.state.isFinished }

    private fun launchApp() {
        if (scenario == null) scenario = ActivityScenario.launch(MainActivity::class.java)
    }

    // ---- what was seen ----

    /**
     * When [file] was analysed whole (a `COMPLETE` row with the SHA-256 and the size of the bytes written: its
     * `scannedAtMs`) or moved (a quarantine row with that SHA-256: its `addedMs`); null otherwise. A failed, partial,
     * only hashed or truncated analysis is never «seen» (review I-2).
     */
    private fun seenAt(file: File): Long? {
        val want = expectedOf(file)
        val row = runBlocking { graph.db.fileScans().get(file.path) }
        if (row != null && complete(row, want)) return row.scannedAtMs
        return held(file)?.takeIf { it.sha256 == want.sha256 && it.size == want.size }?.addedMs
    }

    /** The SHA-256 and the size of what the other app wrote into [file]. */
    private data class Expected(
        val sha256: String,
        val size: Long,
    )

    private fun expectedOf(file: File): Expected {
        val bytes = E2eWriter.bytesOf(file)
        return Expected(E2eSamples.sha256Of(bytes), bytes.size.toLong())
    }

    private fun complete(
        row: FileScanResultEntity,
        want: Expected,
    ): Boolean = row.status == FileStatus.COMPLETE && row.sha256 == want.sha256 && row.size == want.size

    /** What the database holds for [file], for a failure's message. */
    private fun describe(file: File): String {
        val row = runBlocking { graph.db.fileScans().get(file.path) }
        val what =
            when {
                row != null -> {
                    "row ${row.status} ${row.verdict} sha=${row.sha256?.take(SHA_SHOWN)} size=${row.size} " +
                        "issues=${row.issues}"
                }

                else -> {
                    held(file)?.let { "held sha=${it.sha256.take(SHA_SHOWN)}" } ?: "no row"
                }
            }
        return "${file.name}: $what"
    }

    private fun held(file: File): QuarantineEntity? =
        runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }
            .filter { it.originalName == file.name && it.originalDir == file.parent }
            .maxByOrNull { it.addedMs }

    private fun heldUnder(top: File): List<QuarantineEntity> =
        runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }.filter {
            val dir = it.originalDir ?: return@filter false
            dir == top.path || dir.startsWith(top.path + "/") || File(dir, it.originalName).path == top.path
        }

    /** Waits until each of [files] is seen at or after [startWallMs], at most [boundMs]; the ones never seen. */
    private fun awaitSeen(
        files: List<File>,
        startWallMs: Long,
        boundMs: Long,
    ): List<File> {
        val deadline = SystemClock.elapsedRealtime() + boundMs
        var missing = files
        while (missing.isNotEmpty() && SystemClock.elapsedRealtime() <= deadline) {
            missing = missing.filter { f -> seenAt(f)?.let { it < startWallMs - CLOCK_SLACK_MS } ?: true }
            if (missing.isNotEmpty()) SystemClock.sleep(POLL_MS)
        }
        return missing
    }

    // ---- the files ----

    /** A name no earlier run used (rows and files of a failed run are left behind by nothing: [tearDown]). */
    private fun unique(row: Int): String = "egtkorin-rt-$row-${System.nanoTime()}"

    /** [file] (or the folder) is deleted with its rows and quarantine entries after the test. */
    private fun track(file: File): File = file.also { made += it }

    private fun relative(file: File): String = file.path.removePrefix(writer.storage.path + "/")

    /** A messaging folder, made by the writer when it is not there (or by the shell if the writer cannot). */
    private fun prepareFolder(relative: String): File {
        val dir = writer.file(relative)
        if (dir.isDirectory) return dir
        // The top folder the test made, so that the teardown removes only what this test added.
        val top =
            generateSequence(dir) { it.parentFile }
                .takeWhile { it != writer.storage }
                .last { !it.exists() }
        track(top)
        val byWriter = runCatching { writer.mkdirs(relative) }
        if (byWriter.isFailure) {
            E2e.log("$TEST the writer could not make $relative (${byWriter.exceptionOrNull()}); the shell makes it")
            shellScript("mkdir -p '${dir.path}'")
        }
        assertTrue("$relative could not be made", dir.isDirectory)
        return dir
    }

    /** The first folder of [relative] that its app makes: `Telegram`, or `Android/media/org.telegram.messenger`. */
    private fun appRoot(relative: String): String =
        if (relative.startsWith(ANDROID_MEDIA)) {
            ANDROID_MEDIA + relative.removePrefix(ANDROID_MEDIA).substringBefore('/')
        } else {
            relative.substringBefore('/')
        }

    /**
     * EICAR into [file] in a messaging folder: by the writer, or by the shell when the writer may not write there
     * (another app's `Android/media` folder): the row is about the watch, not about who may write where.
     */
    private fun writeMessaging(file: File): File {
        val byWriter = runCatching { writer.write(relative(file)) }
        if (byWriter.isFailure) {
            val why = byWriter.exceptionOrNull()
            E2e.log("$TEST the writer could not write ${file.path} ($why); the shell writes it")
            val eicar = Base64.encodeToString(E2eSamples.eicar(), Base64.NO_WRAP)
            shellScript("printf '%s' '$eicar' | base64 -d > '${file.path}'")
        }
        assertTrue("${file.path} could not be written", file.isFile)
        return file
    }

    // ---- which trigger offered a file: the watch's debug trace (TestHooks.trace, tag EgtKorinE2E) ----

    /** A line of this test in the watch's trace, and when it was written: what comes after it is found from it. */
    private class Mark(
        val line: String,
        val atMs: Long,
    )

    private fun mark(what: String): Mark =
        Mark("$TEST mark ${System.nanoTime()} $what", System.currentTimeMillis()).also { E2e.log(it.line) }

    /** The watch's trace after [mark]; empty if the mark is not in the log (nothing is then taken as recorded). */
    private fun traceSince(mark: Mark): List<String> {
        val at = mark.atMs - CLOCK_SLACK_MS
        val from = String.format(Locale.ROOT, "%d.%03d", at / MS_PER_S, at % MS_PER_S)
        val log = instrumentation.uiAutomation.executeShellCommand("logcat -d -v raw -T $from -s $TRACE_TAG:I")
        val text = ParcelFileDescriptor.AutoCloseInputStream(log).use { it.readBytes().toString(Charsets.UTF_8) }
        val lines = text.lines().map { it.trimEnd('\r') }
        val index = lines.indexOf(mark.line)
        return if (index < 0) emptyList() else lines.drop(index + 1)
    }

    /** What follows the start of the first recovery in [trace] that [cause] asked for; null if none started. */
    private fun recoveryFor(
        cause: String,
        trace: List<String>,
    ): List<String>? {
        val start =
            trace.indexOfFirst {
                cause in
                    RECOVERY_START
                        .find(it)
                        ?.groupValues
                        ?.get(1)
                        .orEmpty()
                        .split('+')
            }
        return if (start < 0) null else trace.drop(start + 1)
    }

    /** Every accepted offer in the log, as (trigger, path): `watch offer: trigger=… accepted=true path=…`. */
    private fun offers(): List<Pair<String, String>> {
        val log = instrumentation.uiAutomation.executeShellCommand("logcat -d -v raw -s $TRACE_TAG:I")
        val text = ParcelFileDescriptor.AutoCloseInputStream(log).use { it.readBytes().toString(Charsets.UTF_8) }
        return text
            .lineSequence()
            .mapNotNull { OFFER.find(it.trimEnd('\r')) }
            .map { it.groupValues[1] to it.groupValues[2] }
            .toList()
    }

    /** Per file, the triggers whose offer of it was accepted: `a.com:inotify+recovery:mediastore;b.com:none`. */
    private fun traced(files: List<File>): String {
        val byPath = offers().groupBy({ it.second }, { it.first })
        return files.joinToString(";") { f -> "${f.name}:${byPath[f.path]?.distinct()?.joinToString("+") ?: "none"}" }
    }

    /** How many distinct files under [dir] each trigger offered: `inotify:4990,recovery:start:11` (row 8). */
    private fun tracedUnder(dir: File): String {
        val prefix = dir.path + "/"
        val byTrigger = offers().filter { it.second.startsWith(prefix) }.groupBy({ it.first }, { it.second })
        if (byTrigger.isEmpty()) return "none"
        return byTrigger.entries.joinToString(",") { (trigger, paths) -> "$trigger:${paths.distinct().size}" }
    }

    /** Runs [script] with the shell user's `sh`, fed on its standard input (a path with spaces stays whole). */
    private fun shellScript(script: String): String {
        val (out, input) = instrumentation.uiAutomation.executeShellCommandRw("sh")
        ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write("$script\n".toByteArray()) }
        return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().toString(Charsets.UTF_8) }
    }

    private fun hookFile(name: String): File = File(File(context.filesDir, HOOKS_DIR), name)

    private fun arm(name: String) {
        val hook = hookFile(name).also { it.parentFile?.mkdirs() }
        assertTrue("armed $hook", hook.createNewFile() || hook.exists())
    }

    private fun phase(): String? = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)

    /** Every claim the Files tab's state made since this log was made, with the monotonic time it was seen. */
    private inner class ClaimLog {
        private val seen = CopyOnWriteArrayList<Pair<Long, Claim>>()

        init {
            val state = home()
            scope.launch(Dispatchers.Unconfined) {
                state.collect { seen += SystemClock.elapsedRealtime() to Claim.of(it.files) }
            }
        }

        fun all(): List<Claim> = seen.map { it.second }

        /** The changes, in order: `TIEMPO_REAL>REALTIME/delayed>TIEMPO_REAL`. */
        fun trail(): String =
            all()
                .map(Claim::toString)
                .fold(mutableListOf<String>()) { acc, c -> acc.also { if (it.lastOrNull() != c) it += c } }
                .joinToString(">")
    }

    /**
     * What the Files tab's watch line says, from the module state it draws: «Tiempo real» exactly when the tab reaches
     * the line (module on, state readable, access known and granted: `FilesModuleCard.kt` `FilesModuleCard` and
     * `AccessAndWatch`), the watch is not delayed (`FilesModuleState.watchDelayed`: behind, or 100 files waiting) and
     * [watchText] names `files_watch_realtime` ([WatchMode.REALTIME]).
     */
    data class Claim(
        val shown: Boolean,
        val mode: WatchMode,
        val delayed: Boolean,
        val queued: Int,
    ) {
        override fun toString(): String =
            when {
                shown -> "TIEMPO_REAL"
                delayed -> "${mode.name}/delayed($queued)"
                else -> mode.name
            }

        companion object {
            fun of(f: FilesModuleState): Claim =
                Claim(
                    shown =
                        f.enabled && !f.unreadable && !f.accessUnknown && f.access && !f.watchDelayed &&
                            watchText(f) == R.string.files_watch_realtime,
                    mode = f.watch,
                    delayed = f.watchDelayed,
                    queued = f.queued,
                )
        }
    }

    private companion object {
        const val TEST = "RealtimeMatrixTest"
        const val PHASE_ARGUMENT = "e2eMatrixPhase"
        const val TRIGGERS_ARGUMENT = "e2eMatrixTriggers"
        const val FILE_ARGUMENT = "e2eMatrixFile"
        const val WRITTEN_ARGUMENT = "e2eMatrixWrittenMs"
        const val SERVICE_ARGUMENT = "e2eMatrixService"
        const val SERVICE_SECONDS_ARGUMENT = "e2eMatrixServiceSeconds"
        const val PHASE_KILL_PREPARE = "kill-prepare"
        const val PHASE_KILL_CHECK = "kill-check"
        const val PHASE_BOOT_PREPARE = "boot-prepare"
        const val PHASE_BOOT_CHECK = "boot-check"
        const val TRIGGERS_BOTH = "both"
        const val TRIGGERS_FILE_OBSERVER = "file-observer"
        const val TRIGGERS_MEDIA_STORE = "media-store"
        const val HOOKS_DIR = "test-hooks"
        const val ONLY_FILE_OBSERVER = "watch-only-file-observer"
        const val ONLY_MEDIA_STORE = "watch-only-media-store"

        /**
         * The bound of one arrival: from the other app's write to the file's row (CI measured the FileObserver path
         * at 6.0–6.5 s on every SDK: decisions 6 §15). The same as WatchEndToEndTest's trigger window.
         */
        const val ROW_BOUND_MS = 30_000L

        /**
         * Row 3b: the pause between the two halves of a slow download (director decisions 7 §18.2: 10 s, longer than
         * the debounce and the racy window).
         */
        const val SLOW_PAUSE_MS = 10_000L

        /** The burst: every file offered or reached by a recovery scan, and analysed. */
        const val BURST_BOUND_MS = 900_000L
        const val BURST = 5_000
        const val BURST_POLL_MS = 1_000L

        /** How many of row 8's files not analysed whole its line names ([notWhole]). */
        const val NOT_WHOLE_SHOWN = 8

        /** Whole files of row 8 read by its step-0 probe beside the stuck ones, as a control. */
        const val PROBE_CONTROLS = 3

        /** After the burst returns: twice the debouncer's quiet time, for the last files still in it. */
        const val BURST_GRACE_MS = 2 * FileWatchHost.RECOVERY_QUIET_MS

        /** `FileScanQueue.DRAIN_BATCH` (`FileScanQueue.kt:935`, private): a call with a longer list is not a batch. */
        const val DRAIN_BATCH = 64

        /** A file written while the app was dead: the sticky restart (CI read 1–10 s) plus its recovery scan. */
        const val KILL_BOUND_MS = 60_000L

        /** A file written as the boot completes: the boot receiver's start of the service plus its recovery scan. */
        const val BOOT_BOUND_MS = 120_000L

        /** A new folder within depth is watched (listed on the kernel) within this. */
        const val PROBE_BOUND_MS = 10_000L
        const val DOWNLOAD_TIMEOUT_MS = 60_000L
        const val STEP_TIMEOUT_MS = 60_000L

        /** §27.1: the start window, one 15-minute period and a minute; the check normally runs within seconds. */
        const val START_WINDOW_MS = 16 * 60_000L
        const val QUIET_TIMEOUT_MS = 600_000L
        const val QUIET_MS = 60_000L
        const val QUIET_IDLE_MS = 3_000L
        const val SETTLE_MS = 3_000L
        const val POLL_MS = 250L
        const val DELETE_CHUNK = 500
        const val SHA_SHOWN = 12

        /** The rows' lines, under the app's `filesDir` (scripts/realtime_matrix.sh reads it with run-as). */
        const val ROWS_FILE = "realtime-matrix/rows.txt"

        /** A row stamped before the arrival is an older one (the wall clock may step by a few ms between reads). */
        const val CLOCK_SLACK_MS = 1_000L

        val TRIGGER_FLAGS = listOf(ONLY_FILE_OBSERVER, ONLY_MEDIA_STORE)

        /** The watch's offer trace (FileWatchHost, debug only; CI checks it is in no release or prueba DEX). */
        val OFFER = Regex("""watch offer: trigger=(\S+) accepted=true path=(.+)$""")
        const val TRACE_TAG = "EgtKorinE2E"

        /** The host's trace of a recovery ([FileWatchHost], debug only): what asked for it, and an end not behind. */
        val RECOVERY_START = Regex("""rt8 host recovery start causes=(\S+)""")
        val RECOVERY_CAUGHT_UP = Regex("""rt8 host recovery end .*behind=false$""")

        /** The watcher's trace of a walk that ended (`FileWatcher.refresh`, debug only). */
        const val WALK_END = "rt8 watch walk at="
        const val MS_PER_S = 1_000L

        /**
         * The messaging folders of §12.3: the four of `WatchedFolders.UNVERIFIED` and WhatsApp Business's. Watching a
         * folder that exists claims nothing about any app (§12.3); these are where the device list expects them.
         */
        const val ANDROID_MEDIA = "Android/media/"

        val MESSAGING =
            listOf(
                "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents",
                "WhatsApp/Media/WhatsApp Documents",
                "Telegram/Telegram Documents",
                "Android/media/org.telegram.messenger/Telegram/Telegram Documents",
                "Android/media/com.whatsapp.w4b/WhatsApp Business/Media/WhatsApp Business Documents",
            )
    }
}
