// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Notification
import android.app.NotificationManager
import android.app.job.JobScheduler
import android.content.ContentValues
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.database.sqlite.SQLiteDatabase
import android.media.MediaScannerConnection
import android.net.VpnService
import android.os.Build
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.MediaStore
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.apps.AppScanScheduler
import io.github.egt17baa.egtkorin.apps.scanCursorDataStore
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.ui.SystemIntents
import io.github.egt17baa.egtkorin.ui.files.FilesGap
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.home.HomeState
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.home.Shield
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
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

/**
 * The file watch on the emulator (spec Plan 5b §5.13 «Emulador» points 7 and 9–14, §5.4, §5.9, §6 CRY-017; Task 28):
 * what each trigger sees of another app's write, which versions have no real time ([RealtimeSupport]), the ongoing
 * notifications of each owner, the periodic check without real time, the module without «Acceso a todos los archivos»,
 * a 5a install with the module off, the weekly full pass (interrupted and resumed, with its speed), the watch after a
 * reboot, and the system screens that a decoy app must never answer.
 *
 * «Another app» writes as the `shell` user: a script fed to `sh` through `UiAutomation.executeShellCommandRw`
 * (`printf … > /sdcard/Download/<name>`). The debug build's flags ([io.github.egt17baa.egtkorin.TestHooks.flag])
 * leave one trigger alone (`watch-only-file-observer`, `watch-only-media-store`; read when the watch's host is made)
 * or force «no real time» (`force-no-realtime`), or allow real time on an SDK that [RealtimeSupport] does not list
 * yet (`force-realtime`, so that it can be measured). Both are read when the process makes
 * its watch coordinator, so CI arms them with `run-as` before the run; `force-no-realtime` wins.
 *
 * CI gives the app «Acceso a todos los archivos» and `POST_NOTIFICATIONS` before the runs and installs the decoy
 * (`e2e-decoy.apk`, scripts/build_e2e_target.sh). The run without `-e e2eWatchPhase` holds the trigger measurements,
 * the version check, the notifications of each owner, the periodic check and the decoy; every other test runs only in
 * its own CI step, with its phase: `no-realtime`, `no-access` (after `appops … deny`), `db5a-a` / `db5a-b` (`appops …
 * deny` before b: a fresh install has no access), `weekly`, `install` (with the target's path, `-e e2eTargetApk`),
 * `boot-prepare` / `boot-check` (an `adb reboot` between them; CI reads whether `FileWatchService` runs before the
 * check, which `am instrument` would stop, and passes it as `-e e2eBootService running|late|absent`), and
 * `sticky-check` (CI killed the main process while `FileWatchService` ran, declared as a fault, and passes whether the
 * service came back as `-e e2eStickyService running|absent`). Each test logs one `WatchEndToEndTest passed <name>:`
 * line, which CI requires.
 */
@RunWith(AndroidJUnit4::class)
@Suppress("LargeClass") // One test per end-to-end claim and the steps they share; split, they would share less.
class WatchEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val notifications = checkNotNull(context.getSystemService(NotificationManager::class.java))
    private val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
    private val written = mutableListOf<File>()
    private var scenario: ActivityScenario<MainActivity>? = null
    private var moduleTurnedOn = false
    private var filterStarted = false

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
    }

    @After
    fun tearDown() {
        try {
            if (filterStarted) {
                graph.filter.stop()
                E2e.waitUntil("filter off", STEP_TIMEOUT_MS) { graph.filterStatus.state.value == FilterState.Off }
            }
            if (moduleTurnedOn) {
                runBlocking { graph.settings.update { it.copy(filesEnabled = false, realtimeWatch = true) } }
                E2e.waitUntil("the watch let go", STEP_TIMEOUT_MS) {
                    graph.fileWatch.owner.value
                        .let { it == null || it == WatchOwner.NONE }
                }
            }
            // Never on a closed database (the 5a phase a closes it): only when this test wrote a file.
            if (written.isNotEmpty()) runBlocking { graph.db.fileScans().delete(written.map { it.path }) }
        } finally {
            scenario?.close()
            written.forEach { if (!it.delete()) E2e.shell("rm -f ${it.path}") }
            TRIGGER_FLAGS.forEach { hookFile(it).delete() }
        }
    }

    // ---- what each trigger sees of another app's write (measurements) ----

    /**
     * `FileObserver` alone: the shell's write in `Download` reaches the queue within 30 s (logged either way). On an
     * SDK in [RealtimeSupport.MEASURED_SDKS] it must, on every run (a hard assertion, one
     * miss is red); on any other the measurement is logged.
     */
    @Test
    fun shell_write_seen_by_file_observer_within_30s() {
        assumeTrue("the run without a phase", phase() == null)
        val m = measure(FILE_OBSERVER)
        if (listed()) {
            assertTrue(
                "SDK ${Build.VERSION.SDK_INT} is listed for «Tiempo real» but FileObserver did not see the write: " +
                    m.line(),
                m.seen,
            )
        }
        passed("shell_write_seen_by_file_observer_within_30s", "${m.line()} listed=${listed()}")
    }

    /**
     * The MediaStore observer alone (a recovery scan on its change), on the shell's write: a measurement, logged and
     * never asserted (a shell write does not go through MediaStore, so this times the
     * indexer, not our observer; it gates nothing and says nothing of «Tiempo real»).
     */
    @Test
    fun shell_write_media_store_measured() {
        assumeTrue("the run without a phase", phase() == null)
        val m = measure(MEDIA_STORE)
        passed("shell_write_media_store_measured", "${m.line()} listed=${listed()}")
    }

    private fun listed(): Boolean = Build.VERSION.SDK_INT in RealtimeSupport.MEASURED_SDKS

    /**
     * Spec §5.4 «Nunca se dice Tiempo real si no lo hay» (I4, I5):
     * [RealtimeSupport.MEASURED_SDKS] holds this SDK exactly when the `FileObserver` trigger saw the write. Fails both
     * ways: listed but not seen (for review), and seen but not listed (the SDK to add, from several runs).
     */
    @Test
    fun unsupported_versions_match_measurements() {
        assumeTrue("the run without a phase", phase() == null)
        val sdk = Build.VERSION.SDK_INT
        val m = measure(FILE_OBSERVER)
        if (listed() && !m.seen) fail("SDK $sdk is listed but FileObserver did not see the write (${m.line()})")
        if (m.seen && !listed()) fail("FileObserver saw another app's write on SDK $sdk, not listed (${m.line()})")
        passed("unsupported_versions_match_measurements", "sdk=$sdk listed=${listed()} ${m.line()}")
    }

    /**
     * Task 17+18: on shared storage (FUSE), a file given a known modification time reads it
     * back through the watch's own `stat` ([FileStamps.read]: `st_mtim` to the millisecond), and its size.
     */
    @Test
    fun stat_reads_back_a_known_mtime_on_shared_storage() {
        assumeTrue("the run without a phase", phase() == null)
        requireAccess()
        val file = File(downloads, "egtkorin-e2e-mtime-${System.nanoTime()}.txt").also { written += it }
        val bytes = "EgtKorin e2e mtime\n".toByteArray()
        file.writeBytes(bytes)
        assertTrue("setLastModified($KNOWN_MTIME_MS) on ${file.path}", file.setLastModified(KNOWN_MTIME_MS))
        val stamp = checkNotNull(FileStamps.read(file)) { "stat of ${file.path} failed" }
        assertEquals("st_mtim read back to the millisecond", KNOWN_MTIME_MS, stamp.mtimeMs)
        assertEquals("st_size", bytes.size.toLong(), stamp.size)
        passed("stat_reads_back_a_known_mtime_on_shared_storage", "mtimeMs=${stamp.mtimeMs} size=${stamp.size}")
    }

    /**
     * The query of the real MediaStore ([MediaStoreLook]) answers, with the version that Android gives for the volume;
     * a file of another app in `Download` moves its generation and its count, and the count goes down without it.
     */
    @Test
    fun media_store_tells_of_a_file_in_downloads() {
        assumeTrue("the run without a phase", phase() == null)
        requireAccess()
        val before = mark()
        val volume = MediaStore.VOLUME_EXTERNAL_PRIMARY
        assertEquals("the version", MediaStore.getVersion(context, volume), before.version)
        val file = shellWrite("egtkorin-e2e-mark-${System.nanoTime()}.txt")
        val told = awaitMark(file) { it.rows > before.rows && it.generation > before.generation }
        E2e.shell("rm -f ${file.path}")
        val gone = awaitMark(file) { it.rows < told.rows }
        val dates = gone.folders.count { it.value != null }
        assertTrue("the date of Download: ${gone.folders}", gone.folders[downloads.path] != null)
        passed(
            "media_store_tells_of_a_file_in_downloads",
            "rows ${before.rows}, ${told.rows}, ${gone.rows}; generation ${before.generation}, ${told.generation}; " +
                "$dates folders with a date",
        )
    }

    /** What the app would compare now: its query must be answered. */
    private fun mark(): MediaStoreMark =
        checkNotNull(runBlocking { graph.mediaStoreLook.mark(emptyList()) }) { "MediaStore gave no answer" }

    /** [file], written by the shell, is indexed again until the mark is as [wanted]. */
    private fun awaitMark(
        file: File,
        wanted: (MediaStoreMark) -> Boolean,
    ): MediaStoreMark {
        MediaScannerConnection.scanFile(context, arrayOf(file.path), null, null)
        var last = mark()
        E2e.waitUntil("MediaStore tells of ${file.name}", STEP_TIMEOUT_MS, diagnose = { "$last" }) {
            last = mark()
            wanted(last)
        }
        return last
    }

    // ---- the notifications of each owner, and the watch without real time ----

    /** Phase `no-realtime` (`force-no-realtime` armed by CI): the 15-minute check only, and no second notification. */
    @Test
    fun no_realtime_shows_periodic_and_no_second_notification() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_NO_REALTIME` only", phase() == PHASE_NO_REALTIME)
        assertTrue("CI armed force-no-realtime before the run", hookFile(FORCE_NO_REALTIME).isFile)
        try {
            requireAccess()
            turnModuleOn(realtime = true)
            launchApp()
            awaitOwner(WatchOwner.PERIODIC_ONLY)
            assertEquals(WatchMode.PERIODIC, graph.fileWatch.mode.value)
            awaitHome("the files card says periodic") { it.files.watch == WatchMode.PERIODIC }
            SystemClock.sleep(SETTLE_MS)
            assertFalse("no FileWatchService", watchServiceRunning())
            assertNull("no watch notification", watchNotification())
            assertEquals("no ongoing notification of the app", emptyList<Int>(), ongoing())
            assertTrue("the 15-minute check is enqueued", periodicEnqueued())
            passed("no_realtime_shows_periodic_and_no_second_notification", "PERIODIC_ONLY, no ongoing notification")
        } finally {
            hookFile(FORCE_NO_REALTIME).delete()
        }
    }

    /** The filter on: its VPN service hosts the watch; one ongoing notification, never `FileWatchService`'s. */
    @Test
    fun filter_on_one_ongoing_notification() {
        assumeTrue("the run without a phase", phase() == null)
        requireAccess()
        launchApp()
        startFilter()
        turnModuleOn(realtime = true)
        awaitOwner(WatchOwner.FILTER)
        E2e.waitUntil("real time", STEP_TIMEOUT_MS) { graph.fileWatch.mode.value == WatchMode.REALTIME }
        SystemClock.sleep(SETTLE_MS)
        assertEquals("one ongoing notification: ${ongoing()}", 1, ongoing().size)
        assertNull("no watch notification", watchNotification())
        assertFalse("no FileWatchService", watchServiceRunning())
        passed("filter_on_one_ongoing_notification", "owner FILTER, ongoing ${ongoing()}")
    }

    /** The filter off: `FileWatchService` runs with its own ongoing notification in `file_watch`, the only one. */
    @Test
    fun filter_off_watch_service_notification() {
        assumeTrue("the run without a phase", phase() == null)
        requireAccess()
        launchApp()
        turnModuleOn(realtime = true)
        awaitOwner(WatchOwner.SERVICE)
        E2e.waitUntil("real time", STEP_TIMEOUT_MS) { graph.fileWatch.mode.value == WatchMode.REALTIME }
        E2e.waitUntil("the watch notification", STEP_TIMEOUT_MS) { watchNotification() != null }
        val n = checkNotNull(watchNotification())
        assertEquals(FileWatchService.CHANNEL, n.channelId)
        assertTrue("ongoing", n.flags and Notification.FLAG_ONGOING_EVENT != 0)
        assertEquals("the only ongoing one", listOf(FileWatchService.NOTIFICATION_ID), ongoing())
        assertTrue("FileWatchService runs", watchServiceRunning())
        passed("filter_off_watch_service_notification", "owner SERVICE, notification on ${n.channelId}")
    }

    /** Real time off: no ongoing notification, and the 15-minute check (as its work runs it) finds a new file. */
    @Test
    fun realtime_off_no_ongoing_and_periodic_finds_new_file() {
        assumeTrue("the run without a phase", phase() == null)
        requireAccess()
        launchApp()
        turnModuleOn(realtime = false)
        awaitOwner(WatchOwner.PERIODIC_ONLY)
        awaitQuiet()
        assertEquals("no ongoing notification", emptyList<Int>(), ongoing())
        val file = shellWrite("egtkorin-e2e-periodic-${System.nanoTime()}.txt")
        SystemClock.sleep(SETTLE_MS)
        assertNull("nothing watches in real time", row(file))
        val done = runBlocking { graph.periodicFileCheck() }
        assertTrue("the periodic check ended", done)
        assertNotNull("the periodic check found ${file.name}", row(file))
        passed("realtime_off_no_ongoing_and_periodic_finds_new_file", "PERIODIC_ONLY; ${file.name} found by the check")
    }

    // ---- permissions and the 5a install ----

    /** Phase `no-access` (CI: `appops … deny`): the files card and the shield say there is no access; nothing runs. */
    @Test
    fun without_access_screen_and_shield_say_so() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_NO_ACCESS` only", phase() == PHASE_NO_ACCESS)
        assertFalse("CI denied «Acceso a todos los archivos»", graph.storageAccess.check())
        // A known match says more than the missing access, and its shield is red: here there is none.
        val known = runBlocking { graph.db.fileScans().all() }.filter { it.verdict == FileVerdict.KNOWN_MALWARE }
        if (known.isNotEmpty()) E2e.log("$TEST known matches left by earlier tests: ${known.map { it.path }}")
        runBlocking { graph.db.fileScans().delete(known.map { it.path }) }
        turnModuleOn(realtime = true)
        launchApp()
        startFilter()
        val state =
            awaitHome("the files card says no access") {
                it.files.enabled && !it.files.access && it.files.gap == FilesGap.NO_ACCESS
            }
        val shield = awaitHome("the shield says no access") { (it.shield as? Shield.Partial)?.filesGap != null }.shield
        assertEquals(FilesGap.NO_ACCESS, (shield as Shield.Partial).filesGap)
        awaitOwner(WatchOwner.NONE)
        assertFalse("no FileWatchService", watchServiceRunning())
        passed("without_access_screen_and_shield_say_so", "gap ${state.files.gap}, shield $shield")
    }

    /** Phase `db5a-a`: a version-2 database written with the 5a DDL, and EICAR in `Download`; the module off. */
    @Test
    fun module_off_install_and_5a_database_phase_a() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_DB5A_A` only", phase() == PHASE_DB5A_A)
        requireAccess()
        runBlocking { graph.settings.update { it.copy(filesEnabled = false) } }
        File(downloads, DB5A_FILE).writeBytes(E2eSamples.eicar())
        val quarantine = File(context.noBackupFilesDir, "quarantine")
        assertTrue("an empty quarantine before", quarantine.listFiles().isNullOrEmpty())
        quarantine.delete()
        graph.db.close()
        writeVersion2Database()
        E2e.log("$TEST db5a phase_a wrote a version-2 database and ${DB5A_FILE}")
    }

    /**
     * Phase `db5a-b` (CI: `appops … deny`, as a fresh install without the access): the 5a database is migrated and
     * kept, and with the module off nothing changes: the shield is the 5a one, the EICAR file is not moved nor
     * scanned, no permission is asked.
     */
    @Test
    fun module_off_install_and_5a_database_change_nothing() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_DB5A_B` only", phase() == PHASE_DB5A_B)
        try {
            assertFalse("a fresh install has no «Acceso a todos los archivos»", graph.storageAccess.check())
            assertFalse("the module is off", runBlocking { graph.settings.settings.first() }.filesEnabled)
            assertNotNull("the 5a row survived the migration", runBlocking { graph.db.trustedApps().get(DB5A_TRUSTED) })
            launchApp()
            val state = awaitHome("the home state read") { !it.checking && !it.files.settingPending }
            val asIn5a = state.copy(files = FilesModuleState()).shield
            assertEquals("the shield as before (5a)", asIn5a, state.shield)
            assertNull("no file gap", state.files.gap)
            SystemClock.sleep(SETTLE_MS)
            val activities = E2e.shell("dumpsys activity activities")
            val resumed = activities.lineSequence().firstOrNull { "ResumedActivity" in it }
            assertTrue("no permission screen was opened: $resumed", resumed?.contains(context.packageName) == true)
            assertTrue("EICAR not moved", E2e.shell("ls /sdcard/Download/$DB5A_FILE").contains(DB5A_FILE))
            assertEquals("nothing scanned", emptyList<Any>(), runBlocking { graph.db.fileScans().all() })
            val held = runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }
            assertEquals("nothing held", emptyList<Any>(), held)
            passed(
                "module_off_install_and_5a_database_change_nothing",
                "migrated, shield ${state.shield}, EICAR in place, nothing scanned, resumed $resumed",
            )
        } finally {
            E2e.shell("rm -f /sdcard/Download/$DB5A_FILE")
            runBlocking { graph.db.trustedApps().untrust(DB5A_TRUSTED) }
        }
    }

    // ---- the weekly pass ----

    /**
     * Phase `weekly`: the `files-weekly` work runs when the phone is charging and idle (`dumpsys battery set ac 1`, the
     * screen off with `KEYCODE_SLEEP`, then `cmd activity idle-maintenance`, which makes the job scheduler's idle
     * tracker idle only while the screen is off; if the job scheduler still waits, the product's own job is run with
     * `cmd jobscheduler run -f -n <WorkManager's namespace>`, its id read from [JobScheduler]), is stopped half way
     * when it unplugs, and goes on from its cursor (the same pass) once charging and idle again, to the end of the
     * pass. Logs `files_per_second=<n> sdk=<n>` [S7] (a number, not a gate), the cost of a cursor write, and whether
     * a shared-storage folder could not be listed (`unlisted`, Task 20: one that always fails would keep every pass
     * incomplete).
     */
    @Test
    fun weekly_pass_runs_interrupted_and_resumes() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_WEEKLY` only", phase() == PHASE_WEEKLY)
        requireAccess()
        val dir = File(Environment.getExternalStorageDirectory(), WEEKLY_DIR)
        try {
            dir.mkdirs()
            repeat(WEEKLY_FILES) { File(dir, "e2e-$it.txt").writeText("EgtKorin e2e weekly file $it\n") }
            runBlocking { graph.fullScanCursor.write(FullScanCursor()) }
            turnModuleOn(realtime = false)
            FileScanScheduler.enableWeekly(context)
            plugIn()
            val firstStart = SystemClock.elapsedRealtime()
            awaitWeeklyRunning()
            E2e.waitUntil("the pass under way", WEEKLY_TIMEOUT_MS) { cursor().examined >= WEEKLY_INTERRUPT_AT }
            val started = checkNotNull(cursor().passStartedMs) { "no pass started" }
            E2e.shell("dumpsys battery unplug")
            E2e.waitUntil("the work stopped by the unplug", STEP_TIMEOUT_MS, diagnose = ::weeklyJobDiagnostics) {
                weeklyState() != WorkInfo.State.RUNNING
            }
            val firstMs = SystemClock.elapsedRealtime() - firstStart
            val stopped = cursor()
            assertEquals("the pass is kept", started, stopped.passStartedMs)
            E2e.log("$TEST weekly stopped at examined=${stopped.examined} last=${stopped.lastPath}")
            val secondStart = SystemClock.elapsedRealtime()
            plugIn()
            awaitWeeklyRunning()
            val on = awaitResumedPassDone(started, stopped)
            val secondMs = SystemClock.elapsedRealtime() - secondStart
            val done = cursor()
            assertTrue("the pass reached its end: $done", done.lastDoneMs != null)
            assertTrue("the resumed pass kept its count: $stopped then $done", done.examined >= on.examined)
            val perSecond = done.examined * MS_PER_S / (firstMs + secondMs).coerceAtLeast(1)
            val sdk = Build.VERSION.SDK_INT
            E2e.log("$TEST files_per_second=$perSecond sdk=$sdk examined=${done.examined}")
            val writeMs = cursorWriteMs()
            E2e.log("$TEST cursor_write_ms=$writeMs sdk=$sdk")
            E2e.log("$TEST full_scan unlisted=${done.unlisted} truncated=${done.truncated} sdk=$sdk")
            assertFalse(
                "a shared-storage folder could not be listed (Task 20): no pass would be complete",
                done.unlisted,
            )
            passed(
                "weekly_pass_runs_interrupted_and_resumes",
                "stopped at ${stopped.examined}, resumed to ${done.examined}; files_per_second=$perSecond " +
                    "cursor_write_ms=$writeMs",
            )
        } finally {
            E2e.shell("dumpsys battery reset")
            E2e.shell("input keyevent KEYCODE_WAKEUP")
            FileScanScheduler.disable(context)
            runBlocking {
                val rows = graph.db.fileScans().under(dir.path, "", MOST_ROWS)
                graph.db.fileScans().delete(rows.map { it.path })
            }
            dir.deleteRecursively()
        }
    }

    // ---- a new app while only the file watch runs ----

    /**
     * Phase `install`: with the filter off and the watch on, an app installed with no screen of EgtKorin open is
     * analysed at once. The app scanner's own works are cancelled first: only the package receiver can tell it.
     */
    @Test
    fun install_with_the_filter_off_is_analysed_without_opening_the_app() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_INSTALL` only", phase() == PHASE_INSTALL)
        val apk = InstrumentationRegistry.getArguments().getString(TARGET_APK_ARGUMENT).orEmpty()
        assertTrue("-e $TARGET_APK_ARGUMENT <device path of the target's APK>: '$apk'", apk.endsWith(".apk"))
        requireAccess()
        val before = runBlocking { graph.settings.stored.first() }.appScanEnabled
        try {
            launchApp()
            runBlocking { graph.settings.update { it.copy(appScanEnabled = true) } }
            E2e.waitUntil("the app scanner's periodic work", STEP_TIMEOUT_MS) {
                unfinished(AppScanScheduler.PERIODIC_WORK)
            }
            turnModuleOn(realtime = true)
            awaitOwner(WatchOwner.SERVICE)
            E2e.waitUntil("FileWatchService", STEP_TIMEOUT_MS) { watchServiceRunning() }
            // There before the removal, with its row: without one, its absence after it would say nothing.
            installTarget(apk)
            E2e.waitUntil("the target's row before its removal", STEP_TIMEOUT_MS) { appRow() != null }
            scenario?.close()
            scenario = null
            AppScanScheduler.disable(context)
            E2e.waitUntil("no work of the app scanner", STEP_TIMEOUT_MS) { APP_WORK.none(::unfinished) }
            assertEquals("the filter", FilterState.Off, graph.filterStatus.state.value)
            assertEquals("pm uninstall $TARGET", "Success", E2e.shellWithErrors("pm uninstall $TARGET").trim())
            // The removal is heard too: its event takes the row away.
            E2e.waitUntil("no row of the removed app", STEP_TIMEOUT_MS) { appRow() == null }

            val start = SystemClock.elapsedRealtime()
            installTarget(apk)
            E2e.waitUntil("the row of the new app", STEP_TIMEOUT_MS) { appRow() != null }
            val took = SystemClock.elapsedRealtime() - start
            assertTrue("a work of the app scanner ran: it proves nothing", APP_WORK.none(::unfinished))
            assertEquals("the filter", FilterState.Off, graph.filterStatus.state.value)
            passed("install_with_the_filter_off_is_analysed_without_opening_the_app", "row after $took ms")
        } finally {
            runBlocking { graph.settings.update { it.copy(appScanEnabled = before) } }
        }
    }

    private fun installTarget(apk: String) {
        val out = E2e.shell("pm install -r $apk").trim()
        assertTrue("pm install $apk: $out", out.endsWith("Success"))
    }

    private fun appRow() = runBlocking { graph.db.appScans().get(TARGET) }

    private fun unfinished(work: String): Boolean =
        runBlocking {
            WorkManager.getInstance(context).getWorkInfosForUniqueWorkFlow(work).first()
        }.any { !it.state.isFinished }

    // ---- the watch after a reboot ----

    /** Phase `boot-prepare`: the module on with real time and the filter off, so the boot starts `FileWatchService`. */
    @Test
    fun boot_prepare() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_BOOT_PREPARE` only", phase() == PHASE_BOOT_PREPARE)
        requireAccess()
        runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = true) } }
        launchApp()
        awaitOwner(WatchOwner.SERVICE)
        E2e.log("$TEST boot phase_prepare module on, owner SERVICE (the run's end stops the app; the reboot follows)")
    }

    /**
     * Phase `boot-check` (after `adb reboot`): CI saw `FileWatchService` running after the boot, before this run
     * (`-e e2eBootService running`), started by the boot receiver in the boot window with `specialUse` (Task 19).
     */
    @Test
    fun boot_starts_watch_service_on_this_sdk() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_BOOT_CHECK` only", phase() == PHASE_BOOT_CHECK)
        moduleTurnedOn = true
        val seen = InstrumentationRegistry.getArguments().getString(BOOT_ARGUMENT)
        val after = InstrumentationRegistry.getArguments().getString(BOOT_MS_ARGUMENT)
        // What the boot decision read, as stored after the reboot (CI cycle 9: owner NONE on API 34).
        val module = runBlocking { graph.settings.stored.first() }
        E2e.log(
            "$TEST boot state after the reboot: module=${module.filesEnabled} realtime=${module.realtimeWatch} " +
                "access=${graph.storageAccess.check()} (API ${Build.VERSION.SDK_INT})",
        )
        assertEquals("FileWatchService after the boot (CI read it before this run)", "running", seen)
        passed("boot_starts_watch_service_on_this_sdk", "FileWatchService running ${after}s after boot_completed")
    }

    /**
     * Phase `sticky-check` (Task 19): CI started the app with the module on, real time and
     * the filter off (`boot-prepare`'s settings), saw `FileWatchService` in the foreground, declared a `kill` of `main`
     * and killed the main process (`kill -9`), then read whether the service came back in a new process before this
     * run (`-e e2eStickyService running|absent`, `-e e2eStickySeconds`).
     */
    @Test
    fun sticky_restart_brings_the_watch_service_back() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_STICKY_CHECK` only", phase() == PHASE_STICKY_CHECK)
        moduleTurnedOn = true
        val seen = InstrumentationRegistry.getArguments().getString(STICKY_ARGUMENT)
        val after = InstrumentationRegistry.getArguments().getString(STICKY_SECONDS_ARGUMENT)
        assertEquals("FileWatchService after the kill of the main process (CI read it first)", "running", seen)
        passed("sticky_restart_brings_the_watch_service_back", "FileWatchService back ${after}s after the kill")
    }

    // ---- CRY-017 ----

    /** Every system screen the app opens resolves to a system app, never to the decoy that declares the same filter. */
    @Test
    fun system_intents_never_reach_the_decoy() {
        assumeTrue("the run without a phase", phase() == null)
        val pm = context.packageManager
        assertNotNull("the decoy is installed (CI)", runCatching { pm.getPackageInfo(DECOY, 0) }.getOrNull())
        val intents =
            listOf(
                "uninstall" to AppIntents.uninstall(DECOY),
                "app details" to AppIntents.appSettings(DECOY),
                "accessibility" to AppIntents.accessibilitySettings(),
                "security" to AppIntents.deviceAdminSettings(),
                "all files access" to StorageIntents.allFilesAccess(context.packageName),
            )
        val lines =
            intents.map { (name, intent) ->
                val candidates = pm.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY)
                val competes = candidates.any { it.activityInfo.packageName == DECOY }
                assertTrue("the decoy answers $name (a real competitor)", competes)
                val resolved = SystemIntents.resolve(pm, intent)?.component
                assertNotEquals("$name resolved to the decoy", DECOY, resolved?.packageName)
                if (resolved != null) {
                    val app = pm.getApplicationInfo(resolved.packageName, 0)
                    val system = app.flags and ApplicationInfo.FLAG_SYSTEM != 0
                    assertTrue("$name: ${resolved.packageName} is a system app", system)
                }
                "$name→${resolved?.flattenToShortString() ?: "none"}"
            }
        passed("system_intents_never_reach_the_decoy", lines.joinToString("; "))
    }

    // ---- helpers ----

    /** A trigger's measurement: whether the queue got the shell's write within 30 s, and when. */
    data class Measurement(
        val trigger: String,
        val seen: Boolean,
        val ms: Long,
    ) {
        fun line(): String = "trigger=$trigger sdk=${Build.VERSION.SDK_INT} seen=$seen ms=$ms"
    }

    /** Measures [trigger] once per process (the version check reuses it). */
    private fun measure(trigger: String): Measurement =
        MEASURED[trigger] ?: run {
            requireAccess()
            assertTrue(
                "SDK ${Build.VERSION.SDK_INT} is not listed: CI arms $FORCE_REALTIME before the run to measure it",
                listed() || hookFile(FORCE_REALTIME).isFile,
            )
            launchApp()
            // A new host reads the flags: real time off and on again makes one.
            runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = false) } }
            moduleTurnedOn = true
            awaitOwner(WatchOwner.PERIODIC_ONLY)
            TRIGGER_FLAGS.forEach { hookFile(it).delete() }
            arm(if (trigger == FILE_OBSERVER) ONLY_FILE_OBSERVER else ONLY_MEDIA_STORE)
            runBlocking { graph.settings.update { it.copy(realtimeWatch = true) } }
            E2e.waitUntil("real time", STEP_TIMEOUT_MS) { graph.fileWatch.mode.value == WatchMode.REALTIME }
            awaitQuiet()
            val start = SystemClock.elapsedRealtime()
            val file = shellWrite("egtkorin-e2e-$trigger-${System.nanoTime()}.txt")
            var seen = true
            try {
                E2e.waitUntil("${file.name} in the queue", TRIGGER_WINDOW_MS, pollMs = POLL_MS) { row(file) != null }
            } catch (_: AssertionError) {
                seen = false
            }
            val ms = SystemClock.elapsedRealtime() - start
            TRIGGER_FLAGS.forEach { hookFile(it).delete() }
            Measurement(trigger, seen, if (seen) ms else -1).also {
                E2e.log("$TEST ${it.line()}")
                MEASURED[trigger] = it
            }
        }

    /** Writes [name] into `Download` as the shell user (another app), through `sh` fed on its standard input. */
    private fun shellWrite(name: String): File {
        val file = File(downloads, name).also { written += it }
        val script = "printf 'EgtKorin e2e %s\\n' '$name' > /sdcard/Download/$name\necho done\n"
        val (out, input) = instrumentation.uiAutomation.executeShellCommandRw("sh")
        ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write(script.toByteArray()) }
        val said = ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().toString(Charsets.UTF_8) }
        assertTrue("the shell wrote $name: $said", said.contains("done"))
        return file
    }

    private fun row(file: File) = runBlocking { graph.db.fileScans().get(file.path) }

    /** Nothing runs: no periodic check now or within a minute, and the queue idle for a while. */
    private fun awaitQuiet() {
        E2e.waitUntil("the periodic check not running", WEEKLY_TIMEOUT_MS) {
            val info = periodicInfo()
            val soon = System.currentTimeMillis() + QUIET_MS
            info == null || (info.state != WorkInfo.State.RUNNING && info.nextScheduleTimeMillis > soon)
        }
        var idleSince = SystemClock.elapsedRealtime()
        E2e.waitUntil("the queue idle", WEEKLY_TIMEOUT_MS) {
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

    private fun periodicEnqueued(): Boolean = periodicInfo() != null

    private fun weeklyState(): WorkInfo.State? = weeklyInfo()?.state

    private fun cursor(): FullScanCursor = runBlocking { graph.fullScanCursor.read() }

    /**
     * Review I3: waits for the resumed pass to end. A pass that started again would write a new start and count from
     * 0: every look until the end must keep the start of the pass ([started]) and the count at or above where it
     * stopped, and the pass must be seen going on past that point. Returns the first look past it.
     */
    private fun awaitResumedPassDone(
        started: Long,
        stopped: FullScanCursor,
    ): FullScanCursor {
        var lowest = Int.MAX_VALUE
        var goneOn: FullScanCursor? = null
        E2e.waitUntil("the pass done", WEEKLY_TIMEOUT_MS, pollMs = WEEKLY_POLL_MS) {
            val c = cursor()
            if (c.passStartedMs != null) {
                lowest = minOf(lowest, c.examined)
                assertEquals("the same pass goes on (its start): $stopped then $c", started, c.passStartedMs)
                if (goneOn == null && c.examined > stopped.examined) goneOn = c
            }
            c.passStartedMs == null
        }
        assertTrue("the resumed pass counted again from below $stopped: lowest $lowest", lowest >= stopped.examined)
        return checkNotNull(goneOn) { "the resumed pass was never seen going on past $stopped" }
    }

    /** Charging, the screen off, and the job scheduler's idle trigger (it makes the device idle only with it off). */
    private fun plugIn() {
        E2e.shell("dumpsys battery set ac 1")
        E2e.shell("dumpsys battery set status 2")
        E2e.shell("input keyevent KEYCODE_SLEEP")
        SystemClock.sleep(SETTLE_MS)
        E2e.shell("cmd activity idle-maintenance")
    }

    /**
     * Waits for `files-weekly` RUNNING. If the job scheduler has not started it in a minute, the job WorkManager
     * scheduled for it ([weeklyJobId]) is run with `-f` in WorkManager's namespace (CI cycle 6: on API 34 and later
     * WorkManager 2.12 schedules in `androidx.work.systemjobscheduler`, so a `run -f` without `-n` and an id parsed
     * from `dumpsys` without the namespace found nothing to run).
     */
    private fun awaitWeeklyRunning() {
        val deadline = SystemClock.elapsedRealtime() + STEP_TIMEOUT_MS
        while (weeklyState() != WorkInfo.State.RUNNING && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(POLL_MS)
        }
        if (weeklyState() == WorkInfo.State.RUNNING) {
            E2e.log("$TEST weekly started by its constraints (charging and idle)")
            return
        }
        val id = weeklyJobId()
        E2e.log("$TEST weekly not started by its constraints in $STEP_TIMEOUT_MS ms: ${weeklyJobDiagnostics()}")
        assertNotNull("no job of WorkManager's namespace for files-weekly: ${weeklyJobDiagnostics()}", id)
        val ran = E2e.shellWithErrors("cmd jobscheduler run -f -n $WM_NAMESPACE ${context.packageName} $id")
        E2e.log("$TEST weekly forced: job $id in $WM_NAMESPACE: ${ran.trim()}")
        E2e.waitUntil("files-weekly running", STEP_TIMEOUT_MS, diagnose = ::weeklyJobDiagnostics) {
            weeklyState() == WorkInfo.State.RUNNING
        }
    }

    /** The id of the job WorkManager scheduled for `files-weekly` (its extra names the work), from [JobScheduler]. */
    private fun weeklyJobId(): Int? {
        val workId = weeklyInfo()?.id?.toString() ?: return null
        val jobs = checkNotNull(context.getSystemService(JobScheduler::class.java)).forNamespace(WM_NAMESPACE)
        return jobs.allPendingJobs.firstOrNull { it.extras.getString(WM_EXTRA_WORK_SPEC_ID) == workId }?.id
    }

    private fun weeklyInfo(): WorkInfo? =
        runBlocking {
            WorkManager
                .getInstance(context)
                .getWorkInfosForUniqueWorkFlow(FileScanScheduler.WEEKLY_WORK)
                .first()
        }.firstOrNull()

    /** The work's state, its job's id, the screen and the job scheduler's lines for that job. */
    private fun weeklyJobDiagnostics(): String {
        val id = weeklyJobId()
        val power =
            E2e
                .shell("dumpsys power")
                .lineSequence()
                .filter { "mWakefulness=" in it || "mIsPowered=" in it }
                .joinToString(" ") { it.trim() }
        // The app's sections whose header names the id (the header's form varies), else the app's first few.
        val sections =
            E2e
                .shell("dumpsys jobscheduler")
                .split(Regex("\\n(?=\\s*JOB #)"))
                .filter { it.trimStart().startsWith("JOB #") && context.packageName in it.lineSequence().first() }
        val mine = sections.filter { id != null && Regex("\\b$id\\b").containsMatchIn(it.lineSequence().first()) }
        val shown = mine.ifEmpty { sections.take(JOB_SECTIONS) }
        val job = shown.joinToString("\n") { it.lineSequence().take(JOB_LINES).joinToString("\n") }
        return "work=${weeklyInfo()?.state} job=$id power=[$power]\n${job.ifEmpty { "(no dumpsys section)" }}"
    }

    /** The average time of a full-scan cursor write (the pass writes one per file), on a store of its own. */
    private fun cursorWriteMs(): Double {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val file = File(context.cacheDir, "e2e-cursor-cost.preferences_pb")
        return try {
            val store = DataStoreFullScanCursor(scanCursorDataStore(scope) { file })
            val start = SystemClock.elapsedRealtimeNanos()
            runBlocking {
                repeat(CURSOR_WRITES) {
                    store.write(FullScanCursor(passStartedMs = 1, lastPath = "/e2e/$it", examined = it))
                }
            }
            (SystemClock.elapsedRealtimeNanos() - start) / NS_PER_MS / CURSOR_WRITES
        } finally {
            scope.cancel()
            file.delete()
        }
    }

    /** The 5a database (version 2): the DDL Room wrote for version 1 and the 1 to 2 migration, with one trusted app. */
    private fun writeVersion2Database() {
        context.deleteDatabase(AppDatabase.NAME)
        val file = context.getDatabasePath(AppDatabase.NAME)
        file.parentFile?.mkdirs()
        SQLiteDatabase.openOrCreateDatabase(file, null).use { db ->
            V2_DDL.forEach(db::execSQL)
            db.insert(
                "trusted_apps",
                null,
                ContentValues().apply {
                    put("packageName", DB5A_TRUSTED)
                    put("signingDigest", "e2e")
                    put("addedMs", 1L)
                },
            )
            db.version = 2
        }
    }

    private fun requireAccess() {
        assertTrue(
            "«Acceso a todos los archivos»: `appops set ${context.packageName} MANAGE_EXTERNAL_STORAGE allow`",
            graph.storageAccess.check(),
        )
    }

    private fun turnModuleOn(realtime: Boolean) {
        moduleTurnedOn = true
        runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = realtime) } }
    }

    private fun launchApp() {
        if (scenario == null) scenario = ActivityScenario.launch(MainActivity::class.java)
    }

    private fun startFilter() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        filterStarted = true
        graph.filter.start()
        E2e.waitUntil("filter active", STEP_TIMEOUT_MS) { graph.filterStatus.state.value is FilterState.Active }
    }

    private fun awaitOwner(owner: WatchOwner) {
        E2e.waitUntil("watch owner $owner (now ${graph.fileWatch.owner.value})", STEP_TIMEOUT_MS) {
            graph.fileWatch.owner.value == owner
        }
    }

    /** The home screen's state, once [condition] holds (read from `MainActivity`'s own view model). */
    private fun awaitHome(
        what: String,
        condition: (HomeState) -> Boolean,
    ): HomeState {
        var model: HomeViewModel? = null
        checkNotNull(scenario).onActivity { model = ViewModelProvider(it)[HomeViewModel::class.java] }
        val state = checkNotNull(model).state
        E2e.waitUntil(what, STEP_TIMEOUT_MS, diagnose = { "home: ${state.value}" }) { condition(state.value) }
        return state.value
    }

    private fun watchNotification(): Notification? =
        notifications.activeNotifications.firstOrNull { it.id == FileWatchService.NOTIFICATION_ID }?.notification

    /** The ids of the app's ongoing notifications. */
    private fun ongoing(): List<Int> =
        notifications.activeNotifications
            .filter { it.notification.flags and Notification.FLAG_ONGOING_EVENT != 0 }
            .map { it.id }

    private fun watchServiceRunning(): Boolean =
        E2e
            .shell("dumpsys activity services ${context.packageName}")
            .contains("FileWatchService")

    private fun hookFile(name: String): File = File(File(context.filesDir, HOOKS_DIR), name)

    private fun arm(name: String) {
        val hook = hookFile(name).also { it.parentFile?.mkdirs() }
        assertTrue("armed $hook", hook.createNewFile() || hook.exists())
    }

    private companion object {
        const val TEST = "WatchEndToEndTest"
        const val PASSED = "$TEST passed"
        const val PHASE_ARGUMENT = "e2eWatchPhase"
        const val PHASE_NO_REALTIME = "no-realtime"
        const val PHASE_NO_ACCESS = "no-access"
        const val PHASE_DB5A_A = "db5a-a"
        const val PHASE_DB5A_B = "db5a-b"
        const val PHASE_WEEKLY = "weekly"
        const val PHASE_INSTALL = "install"

        /** Instrumentation argument: where CI pushed the target's APK, and its package. */
        const val TARGET_APK_ARGUMENT = "e2eTargetApk"
        const val TARGET = "io.github.egt17baa.egtkorin.e2etarget"
        val APP_WORK =
            listOf(AppScanScheduler.PERIODIC_WORK, AppScanScheduler.FULL_WORK, AppScanScheduler.RECONCILE_WORK)
        const val PHASE_BOOT_PREPARE = "boot-prepare"
        const val PHASE_BOOT_CHECK = "boot-check"
        const val BOOT_ARGUMENT = "e2eBootService"
        const val BOOT_MS_ARGUMENT = "e2eBootSeconds"
        const val PHASE_STICKY_CHECK = "sticky-check"
        const val STICKY_ARGUMENT = "e2eStickyService"
        const val STICKY_SECONDS_ARGUMENT = "e2eStickySeconds"
        const val FORCE_REALTIME = "force-realtime"

        /** 2023-11-14 22:13:20.123 UTC: a time with a millisecond part. */
        const val KNOWN_MTIME_MS = 1_700_000_000_123L
        const val WEEKLY_POLL_MS = 50L
        const val HOOKS_DIR = "test-hooks"
        const val ONLY_FILE_OBSERVER = "watch-only-file-observer"
        const val ONLY_MEDIA_STORE = "watch-only-media-store"
        const val FORCE_NO_REALTIME = "force-no-realtime"
        const val FILE_OBSERVER = "file_observer"
        const val MEDIA_STORE = "media_store"
        const val DECOY = "io.github.egt17baa.e2edecoy"
        const val DB5A_FILE = "egtkorin-e2e-5a.com"
        const val DB5A_TRUSTED = "io.github.egt17baa.e2e.trusted5a"
        const val WEEKLY_DIR = "egtkorin-e2e-weekly"
        const val WEEKLY_FILES = 600
        const val WEEKLY_INTERRUPT_AT = 50
        const val WEEKLY_TIMEOUT_MS = 600_000L
        const val STEP_TIMEOUT_MS = 60_000L
        const val WM_NAMESPACE = "androidx.work.systemjobscheduler"
        const val WM_EXTRA_WORK_SPEC_ID = "EXTRA_WORK_SPEC_ID"
        const val JOB_LINES = 40
        const val JOB_SECTIONS = 3
        const val TRIGGER_WINDOW_MS = 30_000L
        const val SETTLE_MS = 3_000L
        const val POLL_MS = 250L
        const val QUIET_MS = 60_000L
        const val QUIET_IDLE_MS = 3_000L
        const val CURSOR_WRITES = 200
        const val MS_PER_S = 1_000.0
        const val NS_PER_MS = 1_000_000.0

        val TRIGGER_FLAGS = listOf(ONLY_FILE_OBSERVER, ONLY_MEDIA_STORE)

        /** The trigger measurements of this process (the version check reuses them). */
        val MEASURED = mutableMapOf<String, Measurement>()

        /** The 5a schema: Room's DDL for version 1 and the 1 to 2 migration's (the schema is not exported). */
        val V2_DDL =
            listOf(
                "CREATE TABLE IF NOT EXISTS `block_events` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                    "`timeMs` INTEGER NOT NULL, `domain` TEXT NOT NULL, `category` TEXT NOT NULL, " +
                    "`appUid` INTEGER, `appLabel` TEXT)",
                "CREATE INDEX IF NOT EXISTS `index_block_events_timeMs` ON `block_events` (`timeMs`)",
                "CREATE TABLE IF NOT EXISTS `allowed_domains` (`domain` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                    "PRIMARY KEY(`domain`))",
                "CREATE TABLE IF NOT EXISTS room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)",
                "INSERT OR REPLACE INTO room_master_table (id, identity_hash) VALUES (42, 'version-2-hash')",
                "CREATE TABLE IF NOT EXISTS `app_scan_results` (" +
                    "`packageName` TEXT NOT NULL, `label` TEXT NOT NULL, `versionName` TEXT, " +
                    "`versionCode` INTEGER NOT NULL, `lastUpdateTime` INTEGER NOT NULL, " +
                    "`pathsKey` TEXT NOT NULL, `files` TEXT NOT NULL, `system` INTEGER NOT NULL, " +
                    "`fullAnalysis` INTEGER NOT NULL, `status` TEXT NOT NULL, `failure` TEXT, " +
                    "`verdict` TEXT NOT NULL, `reasons` TEXT NOT NULL, `trackers` TEXT NOT NULL, " +
                    "`trackerIssues` TEXT NOT NULL, `signingDigest` TEXT, `hashesListAtUnix` INTEGER, " +
                    "`scannedAtMs` INTEGER NOT NULL, PRIMARY KEY(`packageName`))",
                "CREATE TABLE IF NOT EXISTS `trusted_apps` (" +
                    "`packageName` TEXT NOT NULL, `signingDigest` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                    "PRIMARY KEY(`packageName`))",
            )

        fun phase(): String? = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)

        fun passed(
            test: String,
            detail: String,
        ) {
            E2e.log("$PASSED $test: $detail (API ${Build.VERSION.SDK_INT})")
        }
    }
}
