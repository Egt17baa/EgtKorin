// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FilterState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

/**
 * The app scan's worker on the emulator (final review R3 M2): the app's own scheduler enqueues the `FULL` run
 * («Analizar ahora», `AppGraph.resumeAppScan`) through the real WorkManager, and [AppScanWorker] runs it with the
 * real graph: the scanner, Room, the engine, the lists bundled in the APK and its foreground service
 * (`SystemForegroundService`, type `specialUse` on API 34+). Each test waits for the work to end and asserts that it
 * succeeded, that its foreground notification (id [AppScanWorker.NOTIFICATION_ID], channel [AppScanWorker.CHANNEL],
 * a foreground service's) was posted while it ran, and that the app's process is the one it started in. Then the same
 * with the DNS filter Active (the means of `FilterEndToEndTest`), and, while it is Active, the fabricated target of
 * `AppScanEndToEndTest` installed again: its row appears from the package receiver the VPN service registered,
 * without the periodic run.
 *
 * `MainActivity` stays open, as when the user turns the module on: the work may start its foreground service on every
 * API level. The module is turned on for each test and set back afterwards; the rows of the app scan are deleted
 * before each `FULL` run, so the run reads every app again and lasts long enough to be seen. CI pushes the target's
 * APK and passes its path (`-e e2eTargetApk`); without it every test fails. Each test logs one `EgtKorinE2E` line when
 * it passes, and CI requires all of them (docs/android.md, «Pruebas en el emulador»).
 *
 * What a test changes it puts back (W-C M3): the module's setting (and, when it was off, it waits until none of its
 * work is left), the target installed, the filter off, `MainActivity` closed and the pass's alerts cancelled (waited
 * for, at most 10 s). What it leaves, by design: the app scan rows (deleted before each `FULL` run, then written again
 * by it) and the scan cursor those runs advance; a later test that needs them reads its own. CI's cap for the class is
 * 900 s.
 *
 * Each `FULL` run also records its foreground timeline ([ForegroundTimeline], director decisions 6 §2, Task 6d): it
 * is logged (`timeline` and `shape` lines, tagged with `-e e2eRunTag`) before the run's assertions, which it does not
 * change, and its shape is in the «passed» line. [full_scan_replaced_while_running_keeps_the_foreground] runs only
 * with `-e e2eForegroundReplace true` (CI's manual stress input).
 */
@RunWith(AndroidJUnit4::class)
class AppScanWorkerEndToEndTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val notifications = checkNotNull(context.getSystemService(NotificationManager::class.java))
    private val work = WorkManager.getInstance(context)
    private val pid = Process.myPid()
    private var scenario: ActivityScenario<MainActivity>? = null
    private var moduleBefore: Boolean? = null
    private var filterStarted = false
    private lateinit var targetApk: String

    @Before
    fun setUp() {
        targetApk = targetApkArgument()
        requireNotificationsAllowed()
        assertEquals("the app's process at the start", listOf(pid.toString()), pidsOfApp())
        scenario = ActivityScenario.launch(MainActivity::class.java)
        moduleBefore =
            runBlocking {
                graph.settings.settings
                    .first()
                    .appScanEnabled
            }
        runBlocking { graph.settings.update { it.copy(appScanEnabled = true) } }
        // The app's observer (started by MainActivity) follows the setting: the periodic work is always enqueued.
        E2e.waitUntil("the module's periodic work", STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
            infos(AppScanScheduler.PERIODIC_WORK).any { !it.state.isFinished }
        }
    }

    @After
    fun tearDown() {
        try {
            if (filterStarted) {
                graph.filter.stop()
                waitForFilter("filter off") { it == FilterState.Off }
            }
            moduleBefore?.let { before ->
                runBlocking { graph.settings.update { it.copy(appScanEnabled = before) } }
                if (!before) {
                    val what = "no app scan work left after the module went off"
                    E2e.waitUntil(what, STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
                        ALL_WORK.all { name -> infos(name).all { it.state.isFinished } }
                    }
                }
            }
            if (!targetInstalled()) install()
        } finally {
            cancelScanAlerts()
            scenario?.close()
        }
    }

    @Test
    fun full_scan_runs_as_foreground_work_to_the_end() {
        val run = runFull("full_scan_runs_as_foreground_work_to_the_end")
        assertEquals("the app's process at the end", listOf(pid.toString()), pidsOfApp())
        val negative = leftNotificationIsReported(run.timeline)
        passed("full_scan_runs_as_foreground_work_to_the_end", "${run.summary}, $negative, pid $pid")
    }

    @Test
    fun full_scan_with_the_filter_active_runs_as_foreground_work_to_the_end() {
        startFilter()
        val left = mutableSetOf<String>()
        val run =
            runFull("full_scan_with_the_filter_active_runs_as_foreground_work_to_the_end") { state ->
                if (state !is FilterState.Active) left += state.toString()
            }
        assertTrue("the filter left Active during the FULL run: $left", left.isEmpty())
        assertFilterActive()
        assertEquals("the app's process at the end", listOf(pid.toString()), pidsOfApp())
        val test = "full_scan_with_the_filter_active_runs_as_foreground_work_to_the_end"
        passed(test, "${run.summary}, filter Active, pid $pid")
    }

    @Test
    fun install_while_the_filter_is_active_is_scanned_at_once() {
        startFilter()
        if (!targetInstalled()) install()
        // Whatever the module scheduled when it went on (its FULL or RECONCILE, the periodic run's first pass) ends
        // first: any of them would scan the target by itself.
        awaitQuiet()
        val periodic = periodicInfo()
        val oneTime = oneTimeWork()

        val removed = E2e.shell("pm uninstall $TARGET").trim()
        assertEquals("pm uninstall $TARGET", "Success", removed)
        E2e.waitUntil("the target's row deleted after its removal", ROW_TIMEOUT_MS, diagnose = ::diagnostics) {
            row(TARGET) == null
        }
        val installAt = System.currentTimeMillis()
        install()
        var row = row(TARGET)
        E2e.waitUntil("the target's row after its install", ROW_TIMEOUT_MS, diagnose = ::diagnostics) {
            row = row(TARGET)
            row.let { it != null && it.scannedAtMs >= installAt }
        }
        val waitedMs = checkNotNull(row).scannedAtMs - installAt

        val periodicAfter = periodicInfo()
        assertEquals("the periodic work ran meanwhile", periodic.id, periodicAfter.id)
        val ranMeanwhile = "the periodic work ran meanwhile"
        assertEquals(ranMeanwhile, periodic.nextScheduleTimeMillis, periodicAfter.nextScheduleTimeMillis)
        assertEquals("the periodic work ran meanwhile", WorkInfo.State.ENQUEUED, periodicAfter.state)
        assertEquals("a one-time app scan work ran meanwhile", oneTime, oneTimeWork())
        assertFilterActive()
        assertEquals("the app's process at the end", listOf(pid.toString()), pidsOfApp())
        passed(
            "install_while_the_filter_is_active_is_scanned_at_once",
            "row ${waitedMs}ms after the install, no periodic or one-time run, filter Active, pid $pid",
        )
    }

    /**
     * The directed reproduction of director decisions 6 §2 step 6, run only by CI's manual stress input: a `FULL` run
     * is replaced («Analizar ahora» again) as soon as it runs with its notification shown, [REPLACES] times, and the
     * last one runs to its end. The timeline covers every work. It fails on reading (ii) or (iii) only (service not
     * in the foreground while a work ran, or a notification left behind); (i) is logged in the shape.
     */
    @Test
    fun full_scan_replaced_while_running_keeps_the_foreground() {
        assumeTrue(
            "run with `-e $REPLACE_ARGUMENT true` (CI's manual foreground stress input)",
            InstrumentationRegistry.getArguments().getString(REPLACE_ARGUMENT) == "true",
        )
        val test = "full_scan_replaced_while_running_keeps_the_foreground"
        val memory = MemorySampler(context.packageName).apply { start() }
        settleBeforeFull()
        deleteRows()
        val earlier = infos(AppScanScheduler.FULL_WORK).map { it.id }.toSet()
        val startAt = System.currentTimeMillis()
        val timeline = ForegroundTimeline(context.packageName, startAt).apply { start() }
        var last = emptyList<WorkInfo>()
        try {
            replaceWhileRunning(timeline, startAt)
            timeline.enqueued()
            assertTrue("«Analizar ahora» did not start the last FULL run", runBlocking { graph.resumeAppScan() })
            E2e.waitUntil("the last FULL work to end", FULL_TIMEOUT_MS, pollMs = POLL_MS, diagnose = {
                "FULL work: ${describe(last)}\n${timelineText(timeline, startAt)}\n${diagnostics()}"
            }) {
                last = look(timeline).first.filter { it.id !in earlier }
                ended(last)
            }
            timeline.ended()
            watchTail(timeline)
        } finally {
            timeline.stop()
            memory.stop()
        }
        val shape = logTimeline(test, timeline, startAt)
        logMemory(test, memory)
        val mine = last.filter { it.state != WorkInfo.State.CANCELLED }
        assertEquals("one FULL work not replaced: ${describe(last)}", 1, mine.size)
        assertEquals("the last FULL work's end: ${describe(last)}", WorkInfo.State.SUCCEEDED, mine.single().state)
        // Rules 1, 5 and 6 (director decisions 6 §3.2, §5) over every work; rules 2-4 are the class tests' (a replaced
        // run may be cancelled before its flagged notification is seen).
        val faults = timeline.violations().filter { it.take(2) in setOf("R1", "R5", "R6") }
        assertTrue(
            "foreground fault after $REPLACES replacements: $faults\n${timelineText(timeline, startAt)}",
            faults.isEmpty(),
        )
        assertMemoryRead(memory)
        assertEquals("the app's process at the end", listOf(pid.toString()), pidsOfApp())
        passed(test, "$REPLACES replaced, last SUCCEEDED, foreground timeline $shape, ${memory.summary()}, pid $pid")
    }

    /**
     * Director decisions 6 §11 and §14 (I2), run only with `-e $BACKGROUND_ARGUMENT true` (its own CI step): a `FULL`
     * run in the foreground, the app sent to the back (HOME; no activity of it visible for [BACKGROUND_SETTLE_MS], so
     * the grace after leaving the screen is over), the filter off, and «Analizar ahora» again, which replaces the
     * running work. The new work must either run in the foreground (its own FG3 service sample, id 3) or take the
     * worker's logged «refused» path; and it must end SUCCEEDED. Which of the two happened is logged
     * (`background_replace outcome=<foreground|refused> sdk=<n>`). Neither ⇒ the test fails (Important, to the
     * director, no re-run).
     */
    @Test
    fun full_scan_replaced_in_the_background_enters_the_foreground_or_logs_refused() {
        assumeTrue(
            "run with `-e $BACKGROUND_ARGUMENT true` (its own CI step)",
            InstrumentationRegistry.getArguments().getString(BACKGROUND_ARGUMENT) == "true",
        )
        val test = "full_scan_replaced_in_the_background_enters_the_foreground_or_logs_refused"
        assertTrue("the filter is not off", graph.filterStatus.state.value == FilterState.Off)
        settleBeforeFull()
        deleteRows()
        val earlier = infos(AppScanScheduler.FULL_WORK).map { it.id }.toSet()
        val startAt = System.currentTimeMillis()
        val timeline = ForegroundTimeline(context.packageName, startAt).apply { start() }
        var last = emptyList<WorkInfo>()
        val refusedBefore: Int
        val firstId: UUID
        try {
            assertTrue("«Analizar ahora» did not start the first FULL run", runBlocking { graph.resumeAppScan() })
            E2e.waitUntil("the first FULL run in its own foreground", STEP_TIMEOUT_MS, pollMs = POLL_MS, diagnose = {
                "${timelineText(timeline, startAt)}\n${diagnostics()}"
            }) {
                look(timeline).first.any {
                    it.id !in earlier && it.state == WorkInfo.State.RUNNING && timeline.ownForegroundSeen(it.id)
                }
            }
            firstId = look(timeline).first.first { it.id !in earlier && it.state == WorkInfo.State.RUNNING }.id
            sendToBack(timeline)
            val running = look(timeline).first.firstOrNull { it.id == firstId }?.state
            assertEquals(
                "the first FULL run ended before the replace (nothing to replace)\n${timelineText(timeline, startAt)}",
                WorkInfo.State.RUNNING,
                running,
            )
            refusedBefore = refusedLines()
            timeline.enqueued()
            assertTrue("«Analizar ahora» did not replace the FULL run", runBlocking { graph.resumeAppScan() })
            E2e.waitUntil("the replacing FULL work to end", FULL_TIMEOUT_MS, pollMs = POLL_MS, diagnose = {
                "FULL work: ${describe(last)}\n${timelineText(timeline, startAt)}\n${diagnostics()}"
            }) {
                last = look(timeline).first.filter { it.id !in earlier && it.id != firstId }
                ended(last)
            }
            timeline.ended()
            watchTail(timeline)
        } finally {
            timeline.stop()
        }
        val mine = last.filter { it.state != WorkInfo.State.CANCELLED }
        assertEquals("one replacing FULL work: ${describe(last)}", 1, mine.size)
        val work = mine.single()
        val outcome = backgroundOutcome(timeline, work, refusedBefore, startAt)
        assertEquals("the replacing FULL work's end: ${describe(last)}", WorkInfo.State.SUCCEEDED, work.state)
        assertEquals("the app's process at the end", listOf(pid.toString()), pidsOfApp())
        passed(test, "outcome $outcome, filter off, app in the back, replacing work SUCCEEDED, pid $pid")
    }

    /** HOME, then [BACKGROUND_SETTLE_MS] with no activity of the app visible, looking all the while. */
    private fun sendToBack(timeline: ForegroundTimeline) {
        E2e.shell("input keyevent KEYCODE_HOME")
        E2e.waitUntil("the app's activity gone to the back", STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
            scenario?.state?.isAtLeast(Lifecycle.State.STARTED) == false
        }
        val settleUntil = SystemClock.elapsedRealtime() + BACKGROUND_SETTLE_MS
        while (SystemClock.elapsedRealtime() < settleUntil) {
            look(timeline)
            SystemClock.sleep(QUIET_POLL_MS)
        }
    }

    /** The background replace's outcome, logged; fails when the work neither ran in the foreground nor was refused. */
    private fun backgroundOutcome(
        timeline: ForegroundTimeline,
        work: WorkInfo,
        refusedBefore: Int,
        startAt: Long,
    ): String {
        val foreground = timeline.ownForegroundSeen(work.id)
        val refused = refusedLines() > refusedBefore
        val outcome =
            when {
                foreground && refused -> "foreground+refused"
                foreground -> "foreground"
                refused -> "refused"
                else -> "neither"
            }
        E2e.log("$TEST background_replace outcome=$outcome sdk=${Build.VERSION.SDK_INT}")
        assertTrue(
            "the replacing FULL work in the background neither ran in the foreground (id 3) nor logged «refused» " +
                "(director decisions 6 §11: Important, to the director)\n${timelineText(timeline, startAt)}\n" +
                diagnostics(),
            foreground || refused,
        )
        return outcome
    }

    /** The worker's «foreground refused» warnings in the log so far (counted before and after the replace). */
    private fun refusedLines(): Int =
        E2e
            .shell("logcat -d -s EgtKorin:W")
            .lineSequence()
            .count { REFUSED in it }

    /**
     * Starts `FULL` [REPLACES] times, each start replacing the run before it, and waits each time until the new work is
     * RUNNING with its own notification **and** its own foreground has been seen: its own FG3 service sample, and a
     * later look that saw it RUNNING ([ForegroundTimeline.ownForegroundSeen], director decisions 6 §12). A work
     * replaced earlier (the look that shows its notification is stamped 5-40 ms before the post, and the service's FG3
     * sample may start after it) has only its pre-foreground samples, which no rule may count.
     */
    private fun replaceWhileRunning(
        timeline: ForegroundTimeline,
        startAt: Long,
    ) {
        val newSeenAt = mutableMapOf<UUID, Long>()
        repeat(REPLACES) { round ->
            val before = infos(AppScanScheduler.FULL_WORK).map { it.id }.toSet()
            val enqueuedAt = System.currentTimeMillis()
            if (round > 0) timeline.enqueued()
            assertTrue("«Analizar ahora» did not start FULL run $round", runBlocking { graph.resumeAppScan() })
            val what = "FULL run $round running with its notification and its own foreground"
            E2e.waitUntil(what, STEP_TIMEOUT_MS, pollMs = POLL_MS, diagnose = {
                "${timelineText(timeline, startAt)}\n${diagnostics()}"
            }) {
                // Stamped before the look's query, as every look is: a notification posted between the query and a
                // later stamp would otherwise never count.
                val lookAt = System.currentTimeMillis()
                val (all, shown) = look(timeline)
                // The new work's own notification: posted after the new work was first seen, by which time the
                // replaced one can no longer post (its setForeground throws once it is cancelled; review m5).
                val fresh = all.filter { it.id !in before }
                for (work in fresh) {
                    if (work.id !in newSeenAt) newSeenAt[work.id] = lookAt
                }
                val since = fresh.mapNotNull { newSeenAt[it.id] }.minOrNull() ?: enqueuedAt
                val own = fresh.any { it.state == WorkInfo.State.RUNNING && timeline.ownForegroundSeen(it.id) }
                own && shown != null && shown.postTime >= since
            }
        }
    }

    // ---- the FULL run ----

    /** What a `FULL` run returns: its passed line's text and its recorded timeline. */
    private class FullRun(
        val summary: String,
        val timeline: ForegroundTimeline,
    )

    /**
     * Deletes every row of the app scan, starts `FULL` as «Analizar ahora» does and waits for it to end, recording its
     * foreground timeline and its memory; [during] sees the filter's state at each look. The foreground is asserted
     * by the five rules of director decisions 6 §3.2 ([ForegroundRules]) over the timeline.
     */
    private fun runFull(
        test: String,
        during: (FilterState) -> Unit = {},
    ): FullRun {
        // From before the module's own FULL run (settle) to the end of the tail: a kill during either is explained.
        val memory = MemorySampler(context.packageName).apply { start() }
        settleBeforeFull()
        deleteRows()
        // This run's work is the one whose id is new (one the module enqueued is replaced, and ends CANCELLED).
        val earlier = infos(AppScanScheduler.FULL_WORK).map { it.id }.toSet()
        val startAt = System.currentTimeMillis()
        val timeline = ForegroundTimeline(context.packageName, startAt).apply { start() }
        val channels = mutableSetOf<String>()
        var last = emptyList<WorkInfo>()
        var seenRunning = false
        try {
            assertTrue("«Analizar ahora» did not start the FULL run", runBlocking { graph.resumeAppScan() })
            E2e.waitUntil("the FULL work to end", FULL_TIMEOUT_MS, pollMs = POLL_MS, diagnose = {
                "FULL work: ${describe(last)}\n${timelineText(timeline, startAt)}\n${diagnostics()}"
            }) {
                val (all, shown) = look(timeline)
                last = all.filter { it.id !in earlier }
                if (last.any { it.state == WorkInfo.State.RUNNING }) {
                    seenRunning = true
                    // The channel of this run's notification (one posted after this run was enqueued).
                    shown?.takeIf { it.postTime >= startAt }?.let { channels += it.notification.channelId.toString() }
                }
                during(graph.filterStatus.state.value)
                ended(last)
            }
            timeline.ended()
            watchTail(timeline)
        } finally {
            timeline.stop()
            memory.stop()
        }
        val tookMs = System.currentTimeMillis() - startAt
        val shape = logTimeline(test, timeline, startAt)
        logMemory(test, memory)
        val mine = last.filter { it.state != WorkInfo.State.CANCELLED }
        assertEquals("one FULL work of this run that was not replaced: ${describe(last)}", 1, mine.size)
        val end = mine.single().state
        assertEquals("the FULL work's end: ${describe(last)}\n${diagnostics()}", WorkInfo.State.SUCCEEDED, end)
        assertTrue("the FULL work was never seen RUNNING: ${describe(last)}", seenRunning)
        // The five rules (director decisions 6 §3.2): the service in the foreground with id 3 at every sample; the
        // flagged notification seen; a plain one only at the start, with the service foreground, for at most 2 s;
        // none after the flagged one; none 5 s after the end. They replace the check of the first notification seen.
        val violations = timeline.violations()
        assertTrue(
            "the FULL run's foreground broke the rules: $violations\n${timelineText(timeline, startAt)}\n" +
                diagnostics(),
            violations.isEmpty(),
        )
        assertEquals("the id-3 notification's channel", setOf(AppScanWorker.CHANNEL), channels)
        assertMemoryRead(memory)
        // The pass ran: a reconcile ended after the start, the first scan is done and this run wrote rows.
        val cursor = runBlocking { graph.scanCursor.cursor.first() }
        assertTrue("no reconcile since the start: $cursor", (cursor.lastFullReconcileMs ?: 0) >= startAt)
        assertNotNull("the first scan is not done: $cursor", cursor.initialScanDoneMs)
        val rows = runBlocking { graph.db.appScans().all() }.count { it.scannedAtMs >= startAt }
        assertTrue("no row written by the FULL run", rows > 0)
        val summary =
            "FULL SUCCEEDED in ${tookMs}ms, foreground notification ${AppScanWorker.NOTIFICATION_ID} on " +
                "${AppScanWorker.CHANNEL}, $rows rows, foreground rules kept, foreground timeline $shape, " +
                memory.summary()
        return FullRun(summary, timeline)
    }

    /**
     * The on-device negative of rule 5 (director decisions 6 §3.2): after the run, the test itself (in the app's
     * process) posts a plain notification with id 3, looks once more, and the rules must report it as left behind
     * (rule 5 only); then it is cancelled and gone before the next test.
     */
    private fun leftNotificationIsReported(timeline: ForegroundTimeline): String {
        val plain =
            Notification
                .Builder(context, AppScanWorker.CHANNEL)
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentTitle("e2e: left behind on purpose")
                .build()
        notifications.notify(AppScanWorker.NOTIFICATION_ID, plain)
        try {
            val what = "the test's own id-3 notification shown"
            E2e.waitUntil(what, STEP_TIMEOUT_MS) { foregroundNotification() != null }
            look(timeline)
            val violations = timeline.violations()
            val reported = violations.any { it.startsWith("R5") }
            assertTrue("rule 5 did not report the test's own leftover: $violations", reported)
            assertTrue("rules other than 5 reported: $violations", violations.all { it.startsWith("R5") })
            return "negative: ${violations.single()}"
        } finally {
            notifications.cancel(AppScanWorker.NOTIFICATION_ID)
            E2e.waitUntil("the test's own id-3 notification gone", STEP_TIMEOUT_MS) { foregroundNotification() == null }
        }
    }

    private fun deleteRows() {
        runBlocking {
            val dao = graph.db.appScans()
            dao
                .all()
                .map { it.packageName }
                .chunked(DELETE_CHUNK)
                .forEach { dao.delete(it) }
        }
    }

    // ---- the foreground timeline (director decisions 6 §2) ----

    /**
     * One look: every `FULL` work and the id-3 notification, recorded in [timeline] with the time taken before the
     * works are read; returns both.
     */
    private fun look(timeline: ForegroundTimeline): Pair<List<WorkInfo>, StatusBarNotification?> {
        val at = System.currentTimeMillis()
        val all = infos(AppScanScheduler.FULL_WORK)
        noteFinished(all)
        val shown = foregroundNotification()
        timeline.poll(at, all, shown)
        return all to shown
    }

    /** Keeps looking for the rules' tail after the end: a notification left behind is seen (reading (iii)). */
    private fun watchTail(timeline: ForegroundTimeline) {
        val until = System.currentTimeMillis() + ForegroundRules.TAIL_MS
        while (System.currentTimeMillis() < until) {
            look(timeline)
            SystemClock.sleep(POLL_MS)
        }
        look(timeline)
    }

    /** The earlier `FULL` works as first seen finished, for the time between the previous run's end and this one. */
    private fun noteFinished(works: List<WorkInfo>) {
        val now = System.currentTimeMillis()
        for (work in works) if (work.state.isFinished && work.id !in finishedSeenAt) finishedSeenAt[work.id] = now
    }

    private fun timelineText(
        timeline: ForegroundTimeline,
        startAt: Long,
    ): String = (listOf(previousFull(startAt)) + timeline.lines()).joinToString("\n")

    private fun previousFull(startAt: Long): String =
        finishedSeenAt.entries
            .filter { it.value <= startAt }
            .maxByOrNull { it.value }
            ?.let { "previous FULL ${it.key.short()} first seen finished ${startAt - it.value}ms before the enqueue" }
            ?: "no earlier FULL seen finished in this process"

    /** Logs the run's memory (CI's memory table, director decisions 6 §3.3). */
    private fun logMemory(
        test: String,
        memory: MemorySampler,
    ) {
        E2e.log("$TEST memory [${runTag()}] $test: ${memory.line()} (API ${Build.VERSION.SDK_INT})")
        memory.unreadExcerpt?.let { E2e.log("$TEST memory-unread [${runTag()}] $test: $it") }
    }

    /**
     * Review 2 m-c: a `ps -A` the sampler cannot read fails the run, never reads as «the analyzer did not run». Called
     * after the foreground asserts (review 2 m-i), so that it cannot hide the foreground verdict.
     */
    private fun assertMemoryRead(memory: MemorySampler) {
        assertEquals("`ps -A` not read by the memory sampler: ${memory.unreadExcerpt}", 0, memory.psUnknown)
    }

    /** Logs the timeline and its shape (CI counts the shapes); returns the shape. */
    private fun logTimeline(
        test: String,
        timeline: ForegroundTimeline,
        startAt: Long,
    ): ForegroundShape {
        val shape = timeline.shape()
        val tag = runTag()
        E2e.log("$TEST timeline [$tag] $test: ${previousFull(startAt)}")
        timeline.lines().forEach { E2e.log("$TEST timeline [$tag] $test: $it") }
        E2e.log("$TEST shape [$tag] $test: $shape (API ${Build.VERSION.SDK_INT})")
        return shape
    }

    /**
     * The module's own work ends before this run starts. A RECONCILE it scheduled (first scan done) would fill the rows
     * again while the FULL run waits; a FULL it enqueued when it went on (first scan pending) would show a foreground
     * notification that must not be taken for this run's, so with the first scan pending it is waited for to appear.
     */
    private fun settleBeforeFull() {
        if (runBlocking { graph.scanCursor.cursor.first() }.initialScanDoneMs == null) {
            E2e.waitUntil("the module's own FULL work", STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
                infos(AppScanScheduler.FULL_WORK).isNotEmpty()
            }
        }
        E2e.waitUntil("no RECONCILE or earlier FULL work pending", FULL_TIMEOUT_MS, diagnose = ::diagnostics) {
            val full = infos(AppScanScheduler.FULL_WORK).also(::noteFinished)
            infos(AppScanScheduler.RECONCILE_WORK).all { it.state.isFinished } && full.all { it.state.isFinished }
        }
        // W-C N2: an earlier FULL run ended as one should (done, or replaced by «Analizar ahora»), never FAILED.
        val earlier = infos(AppScanScheduler.FULL_WORK)
        val wrong = earlier.filter { it.state != WorkInfo.State.SUCCEEDED && it.state != WorkInfo.State.CANCELLED }
        assertTrue("earlier FULL works not SUCCEEDED nor CANCELLED: ${describe(wrong)}", wrong.isEmpty())
    }

    /** Ended: nothing waits or runs; a retry (ENQUEUED again after a run) also ends the wait, and fails after it. */
    private fun ended(infos: List<WorkInfo>): Boolean =
        // A work the module enqueued may show up here only as CANCELLED (replaced): this run's own must be there too.
        infos.any { it.state != WorkInfo.State.CANCELLED } &&
            infos.none {
                it.state == WorkInfo.State.RUNNING ||
                    it.state == WorkInfo.State.BLOCKED ||
                    (it.state == WorkInfo.State.ENQUEUED && it.runAttemptCount == 0)
            }

    private fun foregroundNotification(): StatusBarNotification? =
        notifications.activeNotifications.firstOrNull { it.id == AppScanWorker.NOTIFICATION_ID && it.tag == null }

    // ---- the work ----

    private fun infos(name: String): List<WorkInfo> = runBlocking { work.getWorkInfosForUniqueWorkFlow(name).first() }

    /** The ids and states of the one-time works (`FULL`, `RECONCILE`). */
    private fun oneTimeWork(): Map<String, List<Pair<String, WorkInfo.State>>> =
        listOf(AppScanScheduler.FULL_WORK, AppScanScheduler.RECONCILE_WORK).associateWith { name ->
            infos(name).map { it.id.toString() to it.state }
        }

    /** The periodic work, waiting for its next run (exactly one). */
    private fun periodicInfo(): WorkInfo {
        val live = infos(AppScanScheduler.PERIODIC_WORK).filter { !it.state.isFinished }
        assertEquals("one periodic work: ${describe(live)}", 1, live.size)
        return live.single()
    }

    /**
     * The one-time works ended and the periodic one ENQUEUED with its next run at least [PERIODIC_MARGIN_MS] away (its
     * first run, at once after the enqueue, is over).
     */
    private fun awaitQuiet() {
        val what = "the module's work to settle"
        E2e.waitUntil(what, FULL_TIMEOUT_MS, pollMs = QUIET_POLL_MS, diagnose = ::diagnostics) {
            val oneTimeEnded =
                listOf(AppScanScheduler.FULL_WORK, AppScanScheduler.RECONCILE_WORK).all { name ->
                    infos(name).all { it.state.isFinished }
                }
            val periodic = infos(AppScanScheduler.PERIODIC_WORK).filter { !it.state.isFinished }
            oneTimeEnded &&
                periodic.size == 1 &&
                periodic.single().state == WorkInfo.State.ENQUEUED &&
                periodic.single().nextScheduleTimeMillis > System.currentTimeMillis() + PERIODIC_MARGIN_MS
        }
    }

    private fun describe(infos: List<WorkInfo>): String =
        infos.joinToString(prefix = "[", postfix = "]") {
            "${it.id} ${it.state} attempts=${it.runAttemptCount} next=${it.nextScheduleTimeMillis} tags=${it.tags}"
        }

    // ---- the filter ----

    private fun startFilter() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        filterStarted = true
        graph.filter.start()
        waitForFilter("filter active", FILTER_TIMEOUT_MS) { it is FilterState.Active }
    }

    private fun assertFilterActive() {
        val state = graph.filterStatus.state.value
        assertTrue("the filter left Active: $state", state is FilterState.Active)
    }

    private fun waitForFilter(
        what: String,
        timeoutMs: Long = STEP_TIMEOUT_MS,
        condition: (FilterState) -> Boolean,
    ) = E2e.waitUntil(what, timeoutMs, diagnose = ::diagnostics) { condition(graph.filterStatus.state.value) }

    // ---- the target, the rows and the process ----

    private fun targetInstalled(): Boolean =
        try {
            context.packageManager.getApplicationInfo(TARGET, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }

    private fun install() {
        val out = E2e.shell("pm install -r $targetApk").trim()
        assertTrue("pm install $targetApk: $out", out.endsWith("Success"))
    }

    private fun row(name: String) = runBlocking { graph.db.appScans().get(name) }

    /** The pids of the app's process as the shell sees them. */
    private fun pidsOfApp(): List<String> =
        E2e
            .shell("pidof ${context.packageName}")
            .trim()
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }

    /**
     * Cancels what the real scan alerted on this image (app_alerts), so later runs start without it; logged. W-C M2:
     * then waits (at most [CANCEL_TIMEOUT_MS]) until Android lists none of the pass's alerts.
     */
    private fun cancelScanAlerts() {
        val alerts = scanAlerts()
        if (alerts.isNotEmpty()) E2e.log("$TEST alerts of the real scan: ${alerts.map { it.tag ?: "summary" }}")
        alerts.forEach { notifications.cancel(it.tag, it.id) }
        E2e.waitUntil("no app alert left after the cancel", CANCEL_TIMEOUT_MS, diagnose = ::diagnostics) {
            scanAlerts().isEmpty()
        }
    }

    private fun scanAlerts(): List<StatusBarNotification> =
        notifications.activeNotifications.filter { it.notification.channelId == AppAlerts.CHANNEL }

    /** CI grants POST_NOTIFICATIONS with `pm grant` (the foreground notification is checked). */
    private fun requireNotificationsAllowed() {
        assertEquals(
            "POST_NOTIFICATIONS not granted: `adb shell pm grant ${context.packageName} $POST_NOTIFICATIONS`",
            PackageManager.PERMISSION_GRANTED,
            context.checkSelfPermission(POST_NOTIFICATIONS),
        )
        assertTrue("notifications are turned off for the app", notifications.areNotificationsEnabled())
    }

    /** The module's works, the filter, the active notifications and the app's own log lines. */
    private fun diagnostics(): String {
        val works = ALL_WORK.joinToString("\n") { "$it: ${describe(infos(it))}" }
        val active =
            notifications.activeNotifications.joinToString { "${it.tag}/${it.id}/${it.notification.channelId}" }
        val log =
            E2e
                .shell("logcat -d -s EgtKorin:W AndroidRuntime:E")
                .lineSequence()
                .toList()
                .takeLast(DIAGNOSTIC_LINES)
                .joinToString("\n")
        return "$works\nfilter=${graph.filterStatus.state.value}\nactive notifications: $active\nlogcat:\n$log"
    }

    private companion object {
        const val TARGET = "io.github.egt17baa.egtkorin.e2etarget"

        /** Instrumentation argument: where CI pushed the target's APK (`adb push`, readable by the shell user). */
        const val TARGET_APK_ARGUMENT = "e2eTargetApk"

        /** Instrumentation arguments of CI's manual stress input: the directed reproduction, and a tag for the logs. */
        const val REPLACE_ARGUMENT = "e2eForegroundReplace"
        const val RUN_TAG_ARGUMENT = "e2eRunTag"
        const val REPLACES = 3

        /** Director decisions 6 §11, §14 (I2): the background replace, in its own CI step. */
        const val BACKGROUND_ARGUMENT = "e2eBackgroundReplace"

        /** Longer than the system's grace for a foreground start after the app leaves the screen. */
        const val BACKGROUND_SETTLE_MS = 15_000L

        /** AppScanWorker's warning when Android refuses its foreground. */
        const val REFUSED = "app scan: foreground refused"

        /** When each `FULL` work was first seen finished, across the tests of one run of the class (one process). */
        val finishedSeenAt = mutableMapOf<UUID, Long>()
        const val TEST = "AppScanWorkerEndToEndTest"
        const val PASSED = "$TEST passed"
        const val POST_NOTIFICATIONS = Manifest.permission.POST_NOTIFICATIONS
        const val STEP_TIMEOUT_MS = 60_000L
        const val FILTER_TIMEOUT_MS = 60_000L
        const val ROW_TIMEOUT_MS = 60_000L
        const val CANCEL_TIMEOUT_MS = 10_000L

        /** A first pass with the full analysis of every app (the images look rooted: `ro.debuggable=1`). */
        const val FULL_TIMEOUT_MS = 15 * 60_000L
        const val POLL_MS = 50L
        const val QUIET_POLL_MS = 500L
        const val PERIODIC_MARGIN_MS = 5 * 60_000L
        const val DELETE_CHUNK = 500
        const val DIAGNOSTIC_LINES = 40
        val ALL_WORK =
            listOf(AppScanScheduler.PERIODIC_WORK, AppScanScheduler.FULL_WORK, AppScanScheduler.RECONCILE_WORK)

        fun targetApkArgument(): String {
            val value = InstrumentationRegistry.getArguments().getString(TARGET_APK_ARGUMENT).orEmpty()
            if (!value.startsWith("/") || !value.endsWith(".apk") || ' ' in value) {
                fail("run with `-e $TARGET_APK_ARGUMENT <device path of the e2e target APK>`, got '$value'")
            }
            return value
        }

        fun runTag(): String = InstrumentationRegistry.getArguments().getString(RUN_TAG_ARGUMENT) ?: "-"

        fun passed(
            test: String,
            detail: String,
        ) {
            E2e.log("$PASSED $test: $detail (API ${Build.VERSION.SDK_INT})")
        }
    }
}
