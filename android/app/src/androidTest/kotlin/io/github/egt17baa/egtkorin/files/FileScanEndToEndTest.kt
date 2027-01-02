// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.app.ActivityManager
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.MediaScannerConnection
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.provider.DocumentsContract
import android.service.notification.StatusBarNotification
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.analyzer.AnalyzerClient
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.analyzer.AnalyzerHangProbe
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.analyzer.AndroidAnalyzerDeaths
import io.github.egt17baa.egtkorin.analyzer.ServiceAnalyzerBinder
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.check.CheckUi
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LARGE_WAITING
import io.github.egt17baa.egtkorin.data.LargeFileProgressEntity
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.E2e.FaultKind
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.files.PickedResultViewModel
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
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
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/**
 * The file antimalware on the emulator, end to end (spec Plan 5b §5.13 «Emulador» points 1–6 and 8; Task 27): a
 * known match in `Download` moved to the quarantine and alerted, a restore that finds its name taken, a delete that an
 * alert only asks for, an Office macro alerted and never moved, the isolated analyzer that crashes, hangs or probes
 * what it can reach, «Analizar archivo» and «Compartir» against another app's provider ([TestDocumentsProvider]), and
 * three kills of the app's process at the points where it must survive (script-driven, two runs each). Files of over
 * 256 MiB are read by a queue and a lane like the app's, over a database of the test's own ([LargeFileRig]).
 *
 * No real malware: the only match is the EICAR test string, built here at run time (never stored in the repository)
 * and written into a KHS1 list of the test's own, which a [FileScanQueue] of the test reads (the app's own list is the
 * one the lists channel installs). Everything else is the app's: its Room database, its quarantine, its alerts, its
 * analyzer service, its provider gate and «Guardar como». The analyzer's crash, hang and probe come from the debug
 * engine's `egtkorin-test-hook:` file heads (cargo feature `test-hooks`, debug APK only).
 *
 * CI gives the app «Acceso a todos los archivos» (`appops set <pkg> MANAGE_EXTERNAL_STORAGE allow`) and
 * `POST_NOTIFICATIONS` before the run. Six tests run only in their own CI step (`-e e2eFilesPhase <phase>`; each is
 * skipped without it): `kill-move-a` / `kill-move-b` ([kill_mid_move_phase_a], [kill_mid_move_phase_b]) and
 * `kill-alert-a` / `kill-alert-b` ([kill_between_file_write_and_alert_phase_a] and `_phase_b`) and `kill-large-a` /
 * `kill-large-b` ([kill_in_a_page_of_a_large_zip_phase_a] and `_phase_b`). Every test that makes a process die on
 * purpose declares the fault first ([E2e.declareFault]). Each test logs one `FileScanEndToEndTest passed <name>:` line,
 * and CI requires all of them (docs/android.md, «Pruebas en el emulador»).
 */
@RunWith(AndroidJUnit4::class)
@Suppress("LargeClass") // One test per end-to-end claim and the steps they share; split, they would share less.
class FileScanEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val notifications = checkNotNull(context.getSystemService(NotificationManager::class.java))
    private val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
    private val clients = mutableListOf<AnalyzerClient>()

    /** Closed after each test: the process has four scan contexts at most, for all the tests and the app's own. */
    private val engines = mutableListOf<FileScanEngine>()
    private val written = mutableListOf<File>()
    private val heldIds = mutableListOf<String>()
    private val rigs = mutableListOf<LargeFileRig>()
    private var scenario: ActivityScenario<MainActivity>? = null
    private var opened: Activity? = null
    private var hashesFile: File? = null
    private var moduleTurnedOn = false
    private var providerUsed = false
    private var filterStarted = false

    /**
     * A system «isn't responding» dialog of another package over a UI step (API 35, the
     * launcher's): closed and the step retried once, logged, carried on the pass line. One per test instance.
     */
    private val anr by lazy { E2e.ForeignAnrGuard(testName.methodName) }

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        val loaded = KorinNative.loader.ensureLoaded()
        assertTrue("libkorin_jni.so did not load: ${loaded.exceptionOrNull()}", loaded.isSuccess)
        assertEquals("the EICAR string as built here", EICAR_SHA256, sha256Of(eicar()))
    }

    @After
    fun tearDown() {
        try {
            engines.forEach { it.releaseContext() }
            clients.forEach { it.release() }
            runBlocking {
                heldIds.forEach { id ->
                    graph.quarantine.delete(id)
                    // Kept until the user closes it: over another test's row it takes the row's buttons off the screen.
                    graph.quarantine.notices.withdraw(NoticeKind.ORIGINAL_MAYBE_LEFT, id)
                    graph.fileAlerts.cancel(FileAlerts.quarantineTag(id))
                }
                if (moduleTurnedOn) endAppsQueue()
                val paths = written.map { it.path }
                graph.db.fileScans().delete(paths)
                paths.forEach { path ->
                    graph.db.restoredFiles().delete(path)
                    graph.fileAlerts.cancelFile(path)
                }
            }
        } finally {
            rigs.forEach { it.delete() }
            if (filterStarted) {
                graph.filter.stop()
                E2e.waitUntil("filter off", STEP_TIMEOUT_MS) { graph.filterStatus.state.value == FilterState.Off }
            }
            scenario?.close()
            opened?.let { activity -> instrumentation.runOnMainSync { activity.finish() } }
            written.forEach { it.delete() }
            hashesFile?.delete()
            // Only a test that used the provider cleans it, and a failure here never hides the test's own (review
            // m10; a missing provider costs each call the system's wait for it to publish).
            if (providerUsed) {
                cleanProvider(TestDocumentsProvider.METHOD_RELEASE)
                cleanProvider(TestDocumentsProvider.METHOD_RESET)
            }
        }
    }

    /**
     * The module off, and the app's queue done with the file it had: it reads on its own what these tests write, and a
     * row that it wrote after they deleted theirs would stay, about a file that is not there, for every later test.
     */
    private suspend fun endAppsQueue() {
        graph.settings.update { it.copy(filesEnabled = false) }
        // Waits for its turn, and with the module off does nothing in it.
        withTimeout(STEP_TIMEOUT_MS) { graph.fileQueue.scanPaths(emptyList(), ScanCause.WATCH) }
    }

    // ---- detection, quarantine and alerts ----

    /**
     * EICAR in `Download`, its hash in the list: moved to the quarantine (a `HELD` row, the original gone, no file row
     * left), and alerted in `file_alerts` (an importance-high channel, so with sound) with «Restaurar», «Borrar» and
     * «Ver detalles».
     */
    @Test
    fun eicar_in_downloads_is_moved_and_alerts_with_sound() {
        requireAccessAndNotifications()
        val file = writeDownload("egtkorin-e2e-eicar.com", eicar())
        val held = scanAndHold(file)

        assertFalse("the original is gone", file.exists())
        assertNull("no file row is left for a moved file", fileRow(file))
        assertEquals(QuarantineState.HELD, held.state)
        assertEquals(EICAR_SHA256, held.sha256.lowercase())
        assertEquals(file.name, held.originalName)
        val alert = awaitAlert(FileAlerts.quarantineTag(held.id))
        assertEquals(FileAlerts.CHANNEL, alert.notification.channelId)
        val channel = checkNotNull(notifications.getNotificationChannel(FileAlerts.CHANNEL))
        assertEquals("importance high: heads-up with sound", NotificationManager.IMPORTANCE_HIGH, channel.importance)
        assertNotNull("the channel has a sound", channel.sound)
        val actions =
            alert.notification.actions
                .orEmpty()
                .map { it.title.toString() }
        val expected =
            listOf(R.string.files_alert_restore, R.string.files_alert_delete, R.string.files_alert_details)
                .map(context::getString)
        assertEquals("the moved alert's actions", expected, actions)
        passed(
            "eicar_in_downloads_is_moved_and_alerts_with_sound",
            "HELD ${held.id}, alert ${alert.tag} on ${channel.id} (importance ${channel.importance}), actions $actions",
        )
    }

    /**
     * What another app (the shell, here) finds in Android's index of files, which is what many file managers show: a
     * file that an app wrote by its path is not there until Android is asked to index it; a restored one is, and one
     * that was moved to the quarantine is not. Seen from the app that wrote it, it is always there.
     */
    @Test
    fun restored_file_is_in_the_index_other_apps_read() {
        requireAccessAndNotifications()
        val control = writeDownload("egtkorin-e2e-not-indexed.txt", "EgtKorin e2e: written by its path".toByteArray())
        val seen = indexedForOthers(control)
        assertFalse("Android shows it without being asked, so a restore needs nothing: $seen", control.name in seen)
        val file = writeDownload("egtkorin-e2e-index.com", eicar())
        MediaScannerConnection.scanFile(context, arrayOf(file.path), null, null)
        awaitIndexed(file)

        val held = scanAndHold(file)
        assertFalse("no ghost of the moved file", file.name in indexedForOthers(file))

        assertEquals(RestoreResult.Restored(file.path), runBlocking { graph.quarantine.restore(held.id) })
        val restoredAt = SystemClock.elapsedRealtime()
        heldIds -= held.id
        awaitIndexed(file)
        val took = SystemClock.elapsedRealtime() - restoredAt
        assertArrayEquals("the file is on the disk", eicar(), file.readBytes())
        passed(
            "restored_file_is_in_the_index_other_apps_read",
            "not asked: absent; moved: absent; restored: there in $took ms, each look included",
        )
    }

    private fun awaitIndexed(file: File) =
        E2e.waitUntil("${file.name} in the index", INDEX_MS, diagnose = { indexedForOthers(file) }) {
            file.name in indexedForOthers(file)
        }

    /** The rows of [file] in the index, as the shell user gets them: not those still being written by another app. */
    private fun indexedForOthers(file: File): String =
        shellScript(
            "content query --uri content://media/external/file --projection _display_name:_size " +
                "--where \"_data='${file.path}'\" 2>&1",
        ).also { assertTrue("an answer of the index: $it", "Row:" in it || "No result found" in it) }

    /** A restore whose name was taken meanwhile is created as «name (restaurado).ext»; the other file is untouched. */
    @Test
    fun restore_with_taken_name_uses_restaurado_suffix() {
        requireAccessAndNotifications()
        val file = writeDownload("egtkorin-e2e-restore.com", eicar())
        val held = scanAndHold(file)
        val taken = "EgtKorin e2e: the name is taken".toByteArray()
        writeDownload(file.name, taken)

        val result = runBlocking { graph.quarantine.restore(held.id) }

        val suffix = context.getString(R.string.files_restored_name_suffix)
        val expected = File(downloads, RestoreNames.candidate(file.name, 1, suffix))
        written += expected
        assertEquals(RestoreResult.Restored(expected.path), result)
        heldIds -= held.id
        assertArrayEquals("the restored bytes", eicar(), expected.readBytes())
        assertArrayEquals("the file that took the name is untouched", taken, file.readBytes())
        assertNull("the quarantine row is gone", runBlocking { graph.db.quarantine().get(held.id) })
        assertNotNull("recorded as restored", runBlocking { graph.db.restoredFiles().get(expected.path) })
        passed("restore_with_taken_name_uses_restaurado_suffix", "restored as '${expected.name}' (suffix '$suffix')")
    }

    /**
     * [N15]: the alert's «Borrar» only opens the quarantine on that row (no row changes); the file is deleted only
     * after a tap on «Borrar» and one on the confirmation, both real taps on the screen (`input tap`).
     */
    @Test
    fun delete_from_alert_opens_quarantine_and_deletes_only_after_tap_and_confirm() {
        requireAccessAndNotifications()
        val others = runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }
        assertTrue("precondition: an empty quarantine (CI's emulator): $others", others.isEmpty())
        val file = writeDownload("egtkorin-e2e-delete.com", eicar())
        val held = scanAndHold(file)
        val alert = awaitAlert(FileAlerts.quarantineTag(held.id))
        val deleteLabel = context.getString(R.string.files_alert_delete)
        val action =
            alert.notification.actions
                .orEmpty()
                .single { it.title.toString() == deleteLabel }
        // MainActivity as the root of the app's task, as the launcher opens it, and the action sent as the shade
        // sends a tap (CI cycle 3: a plain send() from the test, over an ActivityScenario, never showed the
        // quarantine).
        E2e.wakeAndUnlock()
        val launch =
            Intent(context, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        opened = instrumentation.startActivitySync(launch)
        instrumentation.waitForIdleSync()
        val before = checkNotNull(runBlocking { graph.db.quarantine().get(held.id) })

        // Each step may run twice (QuarantineScreen, E2e.ForeignAnrGuard: another package's ANR dialog over it).
        val screen = QuarantineScreen(anr, STEP_TIMEOUT_MS)
        screen.openFromAlert(context, action, context.getString(R.string.quarantine_from_alert))
        SystemClock.sleep(QuarantineScreen.SETTLE_MS)
        assertEquals("the alert's intent changed no row", before, runBlocking { graph.db.quarantine().get(held.id) })

        val label = context.getString(R.string.quarantine_action_delete)
        screen.askToDelete(label, context.getString(R.string.quarantine_confirm_delete_title))
        assertEquals("a tap alone deletes nothing", before, runBlocking { graph.db.quarantine().get(held.id) })
        screen.confirmDelete(label) { runBlocking { graph.db.quarantine().get(held.id) } != null }
        heldIds -= held.id
        val copy = File(File(context.noBackupFilesDir, "quarantine"), held.storedName)
        assertFalse("the held copy is gone", copy.exists())
        passed(
            "delete_from_alert_opens_quarantine_and_deletes_only_after_tap_and_confirm",
            "intent opened ${held.id} unchanged; deleted after tap ${screen.button} and confirm ${screen.confirm}",
        )
    }

    /**
     * A `.docx` with `word/vbaProject.bin` is a RISK, never moved. With nothing else found it is not notified; with an
     * entry that hides its kind too, it is alerted in the risk group with «Ver detalles» alone.
     */
    @Test
    fun docx_with_macro_alerts_risk_and_is_not_moved() {
        requireAccessAndNotifications()
        val plain = writeDownload("egtkorin-e2e-template.docx", docxWithMacro())
        runBlocking { testQueue().scanPaths(listOf(plain.path), ScanCause.WATCH) }
        val template = checkNotNull(fileRow(plain)) { "no row for ${plain.path}" }
        assertEquals(FileVerdict.RISK, template.verdict)
        assertEquals(listOf("office_macro"), template.findings.map { it.code })
        assertNull("nothing was told of it", template.alertedKind)
        assertNull("no alert has its tag", FileAlertTags(context).get(plain.path)?.let(::alertOf))

        val file = writeDownload("egtkorin-e2e-macro.docx", docxWithMacro(disguised = true))
        runBlocking { testQueue().scanPaths(listOf(file.path), ScanCause.WATCH) }

        val row = checkNotNull(fileRow(file)) { "no row for ${file.path}" }
        assertEquals(FileVerdict.RISK, row.verdict)
        assertTrue("office_macro: ${row.findings}", row.findings.any { it.code == "office_macro" })
        assertTrue("never moved", file.exists())
        assertTrue("no quarantine row", heldOf(file.name) == null)
        val alert = awaitAlert(file)
        assertEquals(FileAlerts.GROUP_RISK, alert.notification.group)
        val actions =
            alert.notification.actions
                .orEmpty()
                .map { it.title.toString() }
        assertEquals("the alert's actions", listOf(context.getString(R.string.files_alert_details)), actions)
        passed("docx_with_macro_alerts_risk_and_is_not_moved", "${row.status} RISK ${row.findings}, actions $actions")
    }

    // ---- the isolated analyzer ----

    /**
     * The analyzer aborts on a file (`EGTKORIN-TEST-HOOK:crash`) handed by the app's own queue while the real watch
     * runs: the file's row is FAILED, `UNSCANNED`, `analyzer_died`, **with its hash**; the app's process, its watch
     * (the same mode, its service still running) and its queue (the next file is analysed) go on. Facts run 093ad8b,
     * API 34: two SIGABRTs on this file: a result read inside the racy window is not trusted, `analyzer_died` included,
     * so the freshly written file may be read, and kill the analyzer, once more: at most 2 deaths, and no third read
     * once its row may be skipped.
     */
    @Test
    fun analyzer_crash_leaves_file_unscanned_with_hash_and_watch_alive() {
        requireAccessAndNotifications()
        turnModuleOn()
        scenario = ActivityScenario.launch(MainActivity::class.java)
        E2e.waitUntil("the watch decided", STEP_TIMEOUT_MS) { graph.fileWatch.owner.value != null }
        val ownerBefore = graph.fileWatch.owner.value
        // Review h42 m-1: the mode before is read once «Tiempo real» holds, not inside a recovery's ≤ 3 s PARTIAL:
        // a watch that never reaches REALTIME fails here, bounded, and cannot pass as «unchanged».
        if (ownerBefore == WatchOwner.SERVICE) {
            E2e.waitUntil("the watch reads REALTIME before the crash", MODE_BACK_MS, 250) {
                graph.fileWatch.mode.value == WatchMode.REALTIME
            }
        }
        val modeBefore = graph.fileWatch.mode.value
        val pid = Process.myPid()
        // Declared before the file exists: the watch itself may hand it to the queue first. At least one death,
        // at most two (the first read inside the racy window is not trusted, and the file is read once more).
        E2e.declareFault(
            "analyzer",
            FaultKind.SIGNAL,
            2,
            "the crash file's hook aborts the analyzer; once more if its first read fell in the racy window",
            atLeast = 1,
        )
        // Whole before its name appears (CI cycle 4): written under a temporary name the queue skips, synced, then
        // renamed, so the watch can never open it short. Its row is the crash's.
        val crash = writeDownloadWhole("egtkorin-e2e-crash.bin", "EGTKORIN-TEST-HOOK:crash".toByteArray())
        runBlocking { graph.fileQueue.scanPaths(listOf(crash.path), ScanCause.WATCH) }

        // Offered while the watch has just heard its name appear, it is not opened then: it is read once it is quiet.
        val noRow = { "its row: ${fileRow(crash)}; unstable: ${graph.fileQueue.analyzerUnstable.value}" }
        E2e.waitUntil("the crash file read to its end", STEP_TIMEOUT_MS, diagnose = noRow) {
            fileRow(crash)?.let { it.status != FileStatus.HASHED } ?: false
        }
        val row = checkNotNull(fileRow(crash)) { "no row for the crash file" }
        E2e.log("$TEST crash row: $row; file size ${crash.length()} sha ${sha256Of(crash.readBytes())}")
        assertEquals("the crash file's row: $row", FileVerdict.UNSCANNED, row.verdict)
        assertEquals(FileStatus.FAILED, row.status)
        assertTrue("analyzer_died: ${row.issues}", "analyzer_died" in row.issues)
        assertEquals("the hash is kept", sha256Of(crash.readBytes()), row.sha256?.lowercase())
        val kept = skippableCrashRow(crash)
        // No third: offered again once its row may be skipped, the file is not read again.
        runBlocking { graph.fileQueue.scanPaths(listOf(crash.path), ScanCause.WATCH) }
        val again = checkNotNull(fileRow(crash)) { "the crash file's row is gone" }
        E2e.log("$TEST crash row once skippable, offered again: $again")
        assertEquals("no third read once the row is skippable: $again", kept.scannedAtMs, again.scannedAtMs)
        assertTrue("still analyzer_died: ${again.issues}", "analyzer_died" in again.issues)
        val clean = writeDownload("egtkorin-e2e-after-crash.txt", "EgtKorin e2e: plain text".toByteArray())
        runBlocking { graph.fileQueue.scanPaths(listOf(clean.path), ScanCause.WATCH) }
        // Offered while the watch has just heard it being written, it is not opened then: the watch hands it over once
        // it is quiet. Whichever of the two reads it, it is read.
        val why = { "its row: ${fileRow(clean)}; unstable: ${graph.fileQueue.analyzerUnstable.value}" }
        E2e.waitUntil("the queue analysed the next file", STEP_TIMEOUT_MS, diagnose = why) {
            fileRow(clean)?.status == FileStatus.COMPLETE
        }
        E2e.log("$TEST next file after the crash: ${fileRow(clean)}")
        assertEquals("the app's process", pid, Process.myPid())
        // Facts run b26a714, 34/35/37.2: a recovery that meets a folder changed within
        // X defers it and the watch reads PARTIAL for up to 3 s, as designed. Read at one instant inside that
        // window, the mode was not the one before. It is waited for, bounded, as the matrix's row 7 waits for the
        // claim.
        E2e.waitUntil("the watch's mode back to $modeBefore after the crash", MODE_BACK_MS, 250) {
            graph.fileWatch.mode.value == modeBefore
        }
        assertEquals("the watch's owner", ownerBefore, graph.fileWatch.owner.value)
        if (ownerBefore == WatchOwner.SERVICE) assertTrue("FileWatchService still runs", watchServiceRunning())
        passed(
            "analyzer_crash_leaves_file_unscanned_with_hash_and_watch_alive",
            "FAILED UNSCANNED analyzer_died sha=${row.sha256}; watch $modeBefore/$ownerBefore unchanged",
        )
    }

    /**
     * [N11] the Task 7 probe on a file call: a file that hangs (`EGTKORIN-TEST-HOOK:hang`) with a short budget is
     * `TimedOut`, never `Died`, and the client's unbind kills `:analyzer` [B1] (`killed_by=` logged).
     */
    @Test
    fun analyzer_hang_unbind_kills_isolated_process() {
        graph.analyzer.release()
        val hang = writePrivate("hang.bin", "EGTKORIN-TEST-HOOK:hang".toByteArray())
        val client = client()
        val probe = AnalyzerHangProbe(context, budgetMs())

        val result =
            ParcelFileDescriptor.open(hang, ParcelFileDescriptor.MODE_READ_ONLY).use { fd ->
                probe.run { budget -> client.analyzeFile(fd, budget) }
            }

        E2e.log("$TEST hang ${result.line()} (API ${Build.VERSION.SDK_INT}, ${Build.FINGERPRINT})")
        assertNotEquals("a hang is never Died: ${result.line()}", AnalyzerOutcome.Died, result.outcome)
        assertEquals("the client gave up: ${result.line()}", AnalyzerOutcome.TimedOut, result.outcome)
        assertNotNull("the :analyzer pid was never seen: ${result.line()}", result.pid)
        if (!result.passed) fail("[B1] unbinding did not end :analyzer in time on this image: ${result.line()}")
        passed("analyzer_hang_unbind_kills_isolated_process", result.line())
    }

    /**
     * Whether Android keeps how the isolated analyzer ended, and what the app makes of it: a `SIGKILL` from outside in
     * the middle of a call, and then its own fall. Both lines are logged with every record kept. The kill is never
     * taken for the analyzer's fall ([AnalyzerDeath.UNKNOWN]: Android said nothing, or that it does not know, and the
     * daily try stands), and its fall is never taken for a kill.
     */
    @Test
    fun what_android_says_of_the_end_of_the_isolated_analyzer() {
        // What another test left to the app's queues may still start an analyzer: each queue is waited for.
        runBlocking {
            endAppsQueue()
            withTimeout(STEP_TIMEOUT_MS) { graph.appScanner.rescore(emptyList()) }
        }
        graph.analyzer.release()
        // One asked for a moment ago is not a process yet, so none has to be there for a while.
        var noneSince: Long? = null
        E2e.waitUntil("no analyzer process", STEP_TIMEOUT_MS) {
            val now = SystemClock.elapsedRealtime()
            val none = AnalyzerHangProbe.analyzerProcesses(context).isEmpty()
            noneSince = if (none) noneSince ?: now else null
            noneSince?.let { now - it >= QUIET_MS } ?: false
        }
        val hang = writePrivate("killed.bin", "EGTKORIN-TEST-HOOK:hang".toByteArray())
        val killed =
            endOfAnalyzer(hang) {
                val until = SystemClock.elapsedRealtime() + STEP_TIMEOUT_MS
                val what = "a kill from outside in the middle of a call"
                val done = killAnalyzerReading(context, hang.name, what) { SystemClock.elapsedRealtime() < until }
                assertTrue("the analyzer was not killed in its call", done)
            }
        E2e.declareFault("analyzer", FaultKind.SIGNAL, 1, "the crash file's hook aborts the analyzer")
        val crash = writePrivate("fallen.bin", "EGTKORIN-TEST-HOOK:crash".toByteArray())
        val fallen = endOfAnalyzer(crash) {}
        E2e.log("$TEST isolated_exit_reason killed=$killed fallen=$fallen (API ${Build.VERSION.SDK_INT})")
        assertNotEquals("a kill read as the analyzer's fall", AnalyzerDeath.OTHER, killed)
        assertNotEquals("the analyzer's fall read as a kill", AnalyzerDeath.KILLED, fallen)
        passed("what_android_says_of_the_end_of_the_isolated_analyzer", "killed=$killed fallen=$fallen")
    }

    // ---- a memory card ----

    /**
     * «Análisis completo» reads the memory card too: a file of the list on it is moved and, restored, is back whole in
     * its folder, and a clean one gets its row. CI gives a virtual card on one API (`-e e2eCard <its folder's name in
     * /storage>`); without it, the same on the phone's own storage, and the line says which one.
     */
    @Test
    fun memory_card_is_read_whole_and_its_file_moves_and_comes_back() {
        requireAccessAndNotifications()
        val card = InstrumentationRegistry.getArguments().getString(CARD_ARGUMENT)
        val root = if (card == null) Environment.getExternalStorageDirectory() else File("/storage/$card")
        val where = if (card == null) "phone" else "card"
        val folder = File(root, "Documents/egtkorin-e2e-card").also { it.mkdirs() }
        assertTrue("$where is a folder that can be read: $folder", folder.isDirectory && folder.canRead())
        assertEquals("emulated, which a card is not", card == null, graph.onEmulatedVolume(folder.path))
        val risky = File(folder, "egtkorin-e2e-card.com").also { written += it }
        val clean = File(folder, "egtkorin-e2e-card.txt").also { written += it }
        written += folder
        val list = E2eEicarList(graph)
        moduleTurnedOn = true
        try {
            list.install(EICAR_SHA256)
            runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = false) } }
            risky.writeBytes(eicar())
            clean.writeText("EgtKorin e2e: nothing in it")

            val end = runBlocking { graph.fullScan.run(FullScanKind.MANUAL) }

            assertTrue("the full scan ended: $end", end.completed)
            val row = checkNotNull(fileRow(clean)) { "the clean file of the $where was not read" }
            assertEquals(FileStatus.COMPLETE to FileVerdict.NO_MATCH, row.status to row.verdict)
            assertEquals(sha256Of(clean.readBytes()), row.sha256)
            val held = checkNotNull(heldOf(risky.name)) { "not moved from the $where: ${fileRow(risky)}" }
            heldIds += held.id
            assertEquals(folder.path, held.originalDir)
            assertFalse("the original left the $where", risky.exists())
            assertEquals(RestoreResult.Restored(risky.path), runBlocking { graph.quarantine.restore(held.id) })
            heldIds -= held.id
            assertArrayEquals("the bytes put back", eicar(), risky.readBytes())
        } finally {
            runBlocking { graph.settings.update { it.copy(realtimeWatch = true) } }
            list.restore()
        }
        passed("memory_card_is_read_whole_and_its_file_moves_and_comes_back", "where=$where")
    }

    // ---- files of over 256 MiB ----

    /**
     * A file of the list as the last of the 10 000 entries of a ZIP of 4 GiB: found, by name, once its pages are read,
     * and before that the file is only waiting. Reading it takes the app no more memory than reading one of 300 MiB
     * with as many entries, and the analyzer's peak stays under that of an ordinary file.
     */
    @Test
    fun known_file_at_the_end_of_a_4_gib_zip_is_found_in_the_memory_of_a_small_one() {
        requireAccessAndNotifications()
        val idle = idleAnalyzerKb()
        val engine = WatchedEngine(context, testEngine())
        val rig = rig("e2e-large", engine)
        val small = largeDownload("egtkorin-e2e-300mib.zip", 300L * LargeZips.MIB, "nothing".toByteArray())
        val smallKb = appPeakKb { readWhole(rig, small) }
        val clean = checkNotNull(rig.row(small))
        assertEquals("$clean", FileStatus.COMPLETE, clean.status)
        assertEquals("$clean", FileVerdict.NO_MATCH, clean.verdict)
        assertEquals("every entry read, and once: $clean", LargeZips.ENTRIES, clean.entries)

        val large = largeDownload("egtkorin-e2e-4gib.zip", FOUR_GIB, eicar())
        val start = SystemClock.elapsedRealtime()
        val largeKb = appPeakKb { readWhole(rig, large) }
        val line =
            "app peak ${smallKb}kB with 300 MiB, ${largeKb}kB with ${large.length()} bytes; analyzer idle ${idle}kB, " +
                "peak ${engine.peakKb.get()}kB; ${engine.read.size} pages, ${SystemClock.elapsedRealtime() - start} ms"
        E2e.log("$TEST large_zip $line")
        val row = checkNotNull(rig.row(large))
        assertEquals("$row", FileVerdict.KNOWN_MALWARE, row.verdict)
        assertEquals("there is no room to move it: $row", MoveFailure.NO_SPACE, row.moveFailure)
        assertTrue("it stays", large.exists())
        assertTrue("the app's peak grows with the file: $line", largeKb <= smallKb + APP_MARGIN_KB)
        assertTrue("the analyzer's peak: $line", engine.peakKb.get() - idle in 1..ORDINARY_LIMIT_KB)
        passed("known_file_at_the_end_of_a_4_gib_zip_is_found_in_the_memory_of_a_small_one", line)
    }

    /**
     * In each page of a large ZIP the app goes (its work is left there for ever, and another queue and lane start over
     * what was stored; in the first [APPS_GONE] pages), and then the analyzer is killed: after each, the file waits and
     * never has a good result, and it goes on from the page where it was, never from one already read. Killed twice in
     * the same page, it ends partial with that reason.
     */
    @Test
    fun analyzer_killed_and_app_gone_in_each_page_of_a_large_zip_go_on_from_it() {
        requireAccessAndNotifications()
        val file = largeDownload("egtkorin-e2e-2gib.zip", FOUR_GIB / 2, "nothing".toByteArray())
        val engine = WatchedEngine(context, testEngine(), pageMs = SHORT_PAGE_MS)
        val tries = mutableMapOf<String, Int>()
        engine.fate = { cursor ->
            val before = tries.merge(cursor, 1, Int::plus)!! - 1
            when (before + if (tries.size > APPS_GONE) 1 else 0) {
                0 -> PageFate.APP_GONE
                1 -> PageFate.ANALYZER_KILLED
                else -> PageFate.READ
            }
        }
        val left = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        var rig = rig("e2e-killed", engine)
        try {
            runBlocking { rig.queue.scanPaths(listOf(file.path), ScanCause.WATCH) }
            var place = assertWaits(rig, file)
            var turns = 0
            while (rig.row(file)?.let(FileLimits::waits) == true) {
                assertTrue("it does not end: $place", turns++ < MAX_TURNS)
                engine.gone = false
                val now = rig
                val work = left.launch { now.lane.look(file.path, { true }) {} }
                E2e.waitUntil("the page's end", PAGES_MS) { work.isCompleted || engine.gone }
                if (engine.gone) rig = rig("e2e-killed", engine)
                if (rig.row(file)?.let(FileLimits::waits) != true) break
                val after = assertWaits(rig, file)
                assertTrue("back from $place to $after", after.pages >= place.pages && after.restarts == 0)
                place = after
            }
        } finally {
            left.cancel()
        }
        val row = checkNotNull(rig.row(file))
        val line = "${engine.read.size} pages, ${engine.killed.get()} with the analyzer killed, $row"
        assertEquals("a page read twice: $line", engine.read.size, engine.read.toSet().size)
        assertKilled(engine, atLeast = 2, line)
        assertEquals(line, FileStatus.COMPLETE, row.status)
        assertEquals("every entry, and once: $line", LargeZips.ENTRIES, row.entries)

        engine.fate = { PageFate.ANALYZER_KILLED }
        engine.killed.set(0)
        engine.deaths.clear()
        runBlocking {
            rig.db.fileScans().delete(listOf(file.path))
            rig.queue.scanPaths(listOf(file.path), ScanCause.WATCH)
            var looks = 0
            do {
                assertWaits(rig, file)
                rig.lane.look(file.path, { true }) {}
            } while (rig.row(file)?.let(FileLimits::waits) == true && ++looks < MAX_LOOKS)
        }
        val dead = checkNotNull(rig.row(file))
        assertKilled(engine, atLeast = LargeFileRules.DEATHS, "$dead")
        assertEquals("$dead", FileStatus.PARTIAL, dead.status)
        assertTrue("its reason: $dead", dead.issues.any { it == "analyzer_died" || it == FileScanRules.KILLED })
        passed("analyzer_killed_and_app_gone_in_each_page_of_a_large_zip_go_on_from_it", "$line; then $dead")
    }

    /** The analyzer was killed while it read, and each time the app was told of its death. */
    private fun assertKilled(
        engine: WatchedEngine,
        atLeast: Int,
        line: String,
    ) {
        val times = engine.killed.get()
        assertTrue("the analyzer was not killed in $atLeast pages, but in $times: $line", times >= atLeast)
        val said = engine.deaths.toList()
        assertEquals("the app was not told of each death: $line", List(times) { "analyzer_died" }, said)
    }

    /** A new list over a large ZIP already read, which ended partial: compared with it, and no file opened. */
    @Test
    fun new_list_over_a_partial_large_zip_opens_nothing() {
        requireAccessAndNotifications()
        val file = largeDownload("egtkorin-e2e-partial.zip", 300L * LargeZips.MIB, "nothing".toByteArray(), true)
        val engine = WatchedEngine(context, testEngine())
        readWhole(rig("e2e-list", engine), file)
        val newer = rig("e2e-list", engine, LIST_TIME + 1)
        val before = checkNotNull(newer.row(file))
        assertEquals("$before", FileStatus.PARTIAL, before.status)
        assertEquals("$before", LIST_TIME, before.hashesListAtUnix)
        assertTrue("it was opened to be read", engine.opened.get() > 0)

        engine.opened.set(0)
        runBlocking { newer.queue.rematchStored() }
        val after = checkNotNull(newer.row(file))
        assertEquals("compared with the new list: $after", LIST_TIME + 1, after.hashesListAtUnix)
        assertEquals("nothing else of it changed", before.copy(hashesListAtUnix = LIST_TIME + 1), after)
        assertEquals("files opened", 0, engine.opened.get())
        passed("new_list_over_a_partial_large_zip_opens_nothing", "${after.entries} entries, ${after.issues}")
    }

    /**
     * The peak of the isolated analyzer's whole process (`VmHWM`) over what it has at rest, with a chain of archives of
     * 64, 32 and 32 MiB and with the file made to take the most; then passes of both with the filter on ([PASSES], or
     * as many as CI says: twenty on a small phone): the analyzer answers in all, and the app and its filter go on.
     */
    @Test
    fun analyzer_memory_has_its_limits_and_the_filter_outlives_the_passes() {
        requireAccessAndNotifications()
        val chain = File(context.cacheDir, "e2e-chain.zip").also { written += it }
        val hostile = File(context.cacheDir, "e2e-hostile.zip").also { written += it }
        LargeZips.chain(chain, wide = false)
        LargeZips.chain(hostile, wide = true)
        val idle = idleAnalyzerKb()
        val ofChain = analyzerPeakKb(chain) - idle
        val ofHostile = analyzerPeakKb(hostile) - idle
        val line = "idle=${idle}kB chain=+${ofChain}kB hostile=+${ofHostile}kB"
        E2e.log("$TEST analyzer_peak $line (API ${Build.VERSION.SDK_INT})")
        assertTrue("the chain: $line", ofChain in 1..ORDINARY_LIMIT_KB)
        assertTrue("the hostile file, which is read and takes more: $line", ofHostile in ofChain..HOSTILE_LIMIT_KB)
        val passes = InstrumentationRegistry.getArguments().getString(PASSES_ARGUMENT)?.toInt() ?: PASSES

        startFilter()
        val rig = rig("e2e-passes", WatchedEngine(context, testEngine()))
        var deaths = 0
        repeat(passes) { pass ->
            runBlocking {
                rig.db.fileScans().delete(listOf(chain.path, hostile.path))
                rig.queue.scanPaths(listOf(chain.path, hostile.path), ScanCause.WATCH)
            }
            val rows = listOf(chain, hostile).map { checkNotNull(rig.row(it)) { "no row in pass $pass" } }
            assertNotEquals("the hostile file, in pass $pass: ${rows[1]}", FileStatus.COMPLETE, rows[1].status)
            rows.filter { row -> row.issues.any { it in ANALYZER_ENDED } }.forEach { row ->
                deaths++
                assertNotEquals("a dead analyzer, in pass $pass: $row", FileStatus.COMPLETE, row.status)
            }
            val state = graph.filterStatus.state.value
            assertTrue("the filter in pass $pass: $state", state is FilterState.Active)
        }
        val all = "$line; passes=$passes deaths=$deaths"
        E2e.log("$TEST analyzer_passes $all")
        assertEquals("times that the analyzer gave no answer: $all", 0, deaths)
        passed("analyzer_memory_has_its_limits_and_the_filter_outlives_the_passes", all)
    }

    /**
     * A known match whose name is not UTF-8, written by the shell: found in its folder, opened and compared by the
     * bytes of its name, and never moved. Since Android 16 the shared storage takes no such name: nothing is there.
     */
    @Test
    fun a_name_that_is_not_text_is_read_by_its_bytes() {
        requireAccessAndNotifications()
        val folder = File(downloads, BYTES_FOLDER).also { it.mkdirs() }
        val detail =
            try {
                readByItsBytes(folder)
            } finally {
                // Below the mount, which on some versions does not delete such a name.
                E2e.shell("rm -rf ${folder.path}")
                E2e.shell("su 0 rm -rf /data/media/0/Download/$BYTES_FOLDER")
            }
        val left = E2e.shell("su 0 ls -a /data/media/0/Download").lines().map { it.trim() }
        assertTrue("the folder is still there: $left", "." in left && BYTES_FOLDER !in left)
        passed("a_name_that_is_not_text_is_read_by_its_bytes", detail)
    }

    private fun readByItsBytes(folder: File): String {
        val plain = File(folder, "plain.com").also { it.writeBytes(eicar()) }
        val name = "n=\"\$(printf 'x-\\377\\376.com')\""
        val copy = "$name; cp \"${plain.path}\" \"${folder.path}/\$n\" && echo written"
        val said = shellScript(copy).trim()
        val found = checkNotNull(ByteNames.list(folder)) { "the folder was not read" }
        assertTrue("the folder was not read whole", found.complete)
        if (said != "written") {
            assertTrue("API ${Build.VERSION.SDK_INT} took no such name before", Build.VERSION.SDK_INT >= 36)
            assertEquals("nothing was left", emptyList<NamedByBytes>(), found.entries)
            return "such a name is refused: $said"
        }
        val file = File(folder, found.entries.single().name)
        val rig = rig("e2e-bytes", WatchedEngine(context, testEngine()))
        runBlocking { rig.queue.scanPaths(listOf(file.path), ScanCause.WATCH) }
        val row = checkNotNull(rig.row(file)) { "no row for ${ByteNames.shown(file.name)}" }
        assertEquals("$row", EICAR_SHA256, row.sha256?.lowercase())
        assertEquals("$row", FileVerdict.KNOWN_MALWARE, row.verdict)
        assertEquals("never moved: $row", MoveFailure.OTHER, row.moveFailure)
        assertEquals("it stays", 1, ByteNames.list(folder)?.entries?.size)
        return "KNOWN_MALWARE ${ByteNames.shown(file.name)}"
    }

    /** A compression bomb as the last entry of a large ZIP: the rest is read, and the file ends partial, saying it. */
    @Test
    fun compression_bomb_in_a_large_zip_ends_it_partial_with_its_reason() {
        requireAccessAndNotifications()
        val file = File(downloads, "egtkorin-e2e-bomb.zip").also { written += it }
        LargeZips.bomb(file, 300L * LargeZips.MIB)
        val engine = WatchedEngine(context, testEngine())
        val rig = rig("e2e-bomb", engine)
        readWhole(rig, file)
        val row = checkNotNull(rig.row(file))
        assertEquals("$row", FileStatus.PARTIAL, row.status)
        assertTrue("its reason: $row", "ratio" in row.issues)
        assertFalse("it waits no more: $row", FileLimits.waits(row))
        assertTrue("the analyzer went on: $row", row.issues.none { it in ANALYZER_ENDED } && engine.killed.get() == 0)
        val said = "${row.entries} entries, ${row.issues}"
        passed("compression_bomb_in_a_large_zip_ends_it_partial_with_its_reason", said)
    }

    /**
     * «Mirar ahora» on the sheet of a large file that waits, tapped on the screen: it says that it looks inside, and
     * «Cancelar» leaves the file waiting, with the sentence that says it was cancelled.
     */
    @Test
    fun look_now_starts_and_cancelled_says_so() {
        requireAccessAndNotifications()
        moduleTurnedOn = true
        runBlocking { graph.settings.update { it.copy(filesEnabled = true) } }
        val file = largeDownload("egtkorin-e2e-look.zip", FOUR_GIB, "nothing".toByteArray())
        runBlocking { graph.fileQueue.scanPaths(listOf(file.path), ScanCause.WATCH) }
        // With the watch on, the offer may come while the file has just been written: it is read once it is quiet.
        val why = { "its row: ${fileRow(file)}" }
        E2e.waitUntil("the large file waits for its turn", STEP_TIMEOUT_MS, diagnose = why) {
            fileRow(file)?.let(FileLimits::waits) == true
        }
        val ui = CheckUi(TEST)
        val look = {
            runBlocking { withTimeout(STEP_TIMEOUT_MS) { graph.largeLooks().state.first() } }
                ?.takeIf { it.path == file.path }
        }
        try {
            E2e.wakeAndUnlock()
            val launch =
                Intent(context, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            opened = instrumentation.startActivitySync(launch)
            instrumentation.waitForIdleSync()
            val sheet = FileIntents.details(context, FileAlertTags(context).getOrCreate(file.path))
            sheet.send(context, 0, null, null, null, null, E2e.tapOptions())
            ui.click(R.string.files_large_look_now)
            ui.find("that it looks inside") { it.text == ui.string(R.string.files_large_progress_title) }
            assertEquals("the look on the way", true, look()?.running)
            ui.click(R.string.files_full_cancel)
            val said = ui.string(R.string.files_large_cancelled)
            ui.find("that it was cancelled") { it.text == said }
            assertEquals(LookEnd.CANCELLED, look()?.end)
            val row = checkNotNull(fileRow(file))
            assertEquals("nothing good is said of it: $row", FileStatus.PARTIAL, row.status)
            assertTrue("it goes on waiting: $row", FileLimits.waits(row))
            passed("look_now_starts_and_cancelled_says_so", "«$said», ${row.entries} entries read")
        } finally {
            graph.largeLooks().cancel()
            FileAlertTags(context).remove(file.path)
        }
    }

    /** Phase a: two pages of a large ZIP are read and stored, and the process dies while the third is read. */
    @Test
    fun kill_in_a_page_of_a_large_zip_phase_a() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_LARGE_A` only", phase() == PHASE_LARGE_A)
        requireAccessAndNotifications()
        val file = largeDownload(KILL_LARGE_NAME, FOUR_GIB / 2, "nothing".toByteArray())
        val engine = WatchedEngine(context, testEngine(), pageMs = SHORT_PAGE_MS)
        val rig = rig(KILL_LARGE_RIG, engine)
        engine.fate = { cursor ->
            if (engine.read.size == PAGES_BEFORE_THE_KILL) dieInThisPage(assertWaits(rig, file), engine.read + cursor)
            PageFate.READ
        }
        readWhole(rig, file)
        fail("the process survived its page: ${rig.row(file)}")
    }

    /** Leaves for phase b where the file is at [place] and the cursors of its pages, and ends this process soon. */
    private fun dieInThisPage(
        place: LargeFileProgressEntity,
        cursors: List<String>,
    ) {
        assertEquals("the page asked for is the one stored", place.cursor, cursors.last())
        FileOutputStream(File(context.filesDir, KILL_LARGE_NOTE)).use { out ->
            out.write((listOf("${place.pages}") + cursors).joinToString("\n").toByteArray())
            out.fd.sync()
        }
        E2e.declareFault("main", FaultKind.KILL, 1, "the app ends itself while a page of a large file is read")
        E2e.log("$TEST phase_a armed $PHASE_LARGE_A: page ${place.pages + 1} (the process dies here)")
        thread(name = "kill-app") {
            SystemClock.sleep(IN_THE_PAGE_MS)
            Process.killProcess(Process.myPid())
        }
    }

    /**
     * Phase b, in the next process: the file still waits, half read; it goes on from the last page stored and reads
     * none of the earlier ones again; until the last one is read, nothing says that it is complete.
     */
    @Test
    fun kill_in_a_page_of_a_large_zip_phase_b() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_LARGE_B` only", phase() == PHASE_LARGE_B)
        val file = File(downloads, KILL_LARGE_NAME).also { written += it }
        val note = File(context.filesDir, KILL_LARGE_NOTE).also { written += it }.readText().split("\n")
        val cursors = note.drop(1)
        assertEquals("phase a read its pages", PAGES_BEFORE_THE_KILL + 1, cursors.size)
        val engine = WatchedEngine(context, testEngine(), pageMs = SHORT_PAGE_MS)
        val rig = rig(KILL_LARGE_RIG, engine, goesOn = true)
        val found = assertWaits(rig, file)
        assertEquals("pages stored", note.first().toInt(), found.pages)
        assertEquals("the page where it was", cursors.last(), found.cursor)
        assertTrue("half read: ${rig.row(file)}", checkNotNull(rig.row(file)).entries in 1 until LargeZips.ENTRIES)
        passed("kill_in_a_page_of_a_large_zip_phase_a", "the process died in page ${found.pages + 1}")
        engine.fate = { _ -> PageFate.READ.also { assertWaits(rig, file) } }
        runBlocking { assertTrue("it was left half read", rig.lane.look(file.path, { true }) {}) }
        assertEquals("the first page read again", cursors.last(), engine.read.first())
        assertEquals("read twice", emptySet<String>(), engine.read.toSet() intersect cursors.dropLast(1).toSet())
        val row = checkNotNull(rig.row(file))
        assertEquals("$row", FileStatus.COMPLETE, row.status)
        assertEquals("every entry, and once: $row", LargeZips.ENTRIES, row.entries)
        val went = "went on from page ${found.pages + 1}, ${engine.read.size} more"
        passed("kill_in_a_page_of_a_large_zip_phase_b", went)
    }

    /** A rig of its own, like the app's queue and lane; the same [name] goes on with what was stored. */
    private fun rig(
        name: String,
        engine: WatchedEngine,
        listAt: Long = LIST_TIME,
        goesOn: Boolean = false,
    ): LargeFileRig {
        if (!goesOn && rigs.none { it.name == name }) LargeFileRig.delete(context, name)
        return LargeFileRig(context, name, engine, FilesOn, listAt).also { rigs += it }
    }

    private fun largeDownload(
        name: String,
        total: Long,
        last: ByteArray,
        locked: Boolean = false,
    ): File {
        val file = File(downloads, name)
        written += file
        LargeZips.spread(file, total, last, locked)
        return file
    }

    /** [file] as it is found, which leaves it waiting, and then all its pages. */
    private fun readWhole(
        rig: LargeFileRig,
        file: File,
    ) = runBlocking {
        rig.queue.scanPaths(listOf(file.path), ScanCause.WATCH)
        assertWaits(rig, file)
        assertTrue("it was left half read: ${rig.row(file)}", rig.lane.look(file.path, { true }) {})
    }

    /** [file] is hashed, and only waits: nothing good is said of it. Where it is. */
    private fun assertWaits(
        rig: LargeFileRig,
        file: File,
    ): LargeFileProgressEntity {
        val row = checkNotNull(rig.row(file)) { "no row for ${file.name}" }
        assertEquals("$row", FileStatus.PARTIAL, row.status)
        assertNotNull("its hash: $row", row.sha256)
        assertTrue("it waits: $row", LARGE_WAITING in row.issues)
        return checkNotNull(rig.place(file)) { "where it is, is not known: $row" }
    }

    private fun idleAnalyzerKb(): Int = analyzerPeakKb(writePrivate("tiny.txt", "EgtKorin e2e".toByteArray()))

    /** The peak of a new analyzer's process once it has read [file]. */
    private fun analyzerPeakKb(file: File): Int {
        graph.analyzer.release()
        clients.forEach { it.release() }
        E2e.waitUntil("no analyzer process", STEP_TIMEOUT_MS) {
            AnalyzerHangProbe.analyzerProcesses(context).isEmpty()
        }
        val client = client()
        val outcome =
            ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { fd ->
                runBlocking { client.analyzeFile(fd, ANALYZE_BUDGET_MS) }
            }
        assertTrue("${file.name}: $outcome", outcome is AnalyzerOutcome.Reply)
        return checkNotNull(analyzerPeakKb(context)) { "the analyzer's memory was not read" }.also { client.release() }
    }

    private fun startFilter() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        filterStarted = true
        graph.filter.start()
        E2e.waitUntil("filter active", STEP_TIMEOUT_MS) { graph.filterStatus.state.value is FilterState.Active }
    }

    /** Runs [script] with the shell user's `sh`, fed on its standard input. */
    private fun shellScript(script: String): String {
        val (out, input) = instrumentation.uiAutomation.executeShellCommandRw("sh")
        ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write("$script\n".toByteArray()) }
        return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().toString(Charsets.UTF_8) }
    }

    /** One call over [file] that ends with the analyzer dead, [during] it; what the app makes of that death. */
    private fun endOfAnalyzer(
        file: File,
        during: () -> Unit,
    ): AnalyzerDeath =
        runBlocking {
            val start = System.currentTimeMillis()
            val outcome =
                ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { fd ->
                    val call = async(Dispatchers.IO) { client().analyzeFile(fd, ANALYZE_BUDGET_MS) }
                    during()
                    call.await()
                }
            assertEquals("the analyzer died", AnalyzerOutcome.Died, outcome)
            val death = AndroidAnalyzerDeaths(context).since(start)
            val kept =
                checkNotNull(context.getSystemService(ActivityManager::class.java))
                    .getHistoricalProcessExitReasons(context.packageName, 0, 0)
                    .filter { it.timestamp >= start }
                    .map { "${it.processName} pid=${it.pid} uid=${it.realUid} reason=${it.reason} status=${it.status}" }
            E2e.log("$TEST ends kept since the call: $kept")
            death
        }

    /**
     * The isolated analyzer cannot list the app's files, its quarantine, nor open a socket: the debug engine's probe
     * (`EGTKORIN-TEST-HOOK:probe`) answers `probe_files_denied`, `probe_quarantine_denied` and `probe_net_denied`.
     */
    @Test
    fun isolated_process_cannot_read_files_quarantine_or_open_a_socket() {
        val probe = writePrivate("probe.bin", "EGTKORIN-TEST-HOOK:probe".toByteArray())
        val outcome =
            ParcelFileDescriptor.open(probe, ParcelFileDescriptor.MODE_READ_ONLY).use { fd ->
                runBlocking { client().analyzeFile(fd, ANALYZE_BUDGET_MS) }
            }
        assertTrue("the analyzer answered: $outcome", outcome is AnalyzerOutcome.Reply)
        val json = JSONObject(KorinNative.nativeParseAnalysis((outcome as AnalyzerOutcome.Reply).bytes, "file"))
        val array = json.getJSONArray("issues")
        val issues = (0 until array.length()).map(array::getString)
        val expected = listOf("probe_files_denied", "probe_quarantine_denied", "probe_net_denied")
        assertEquals("what the isolated process reached: $issues", expected, issues.filter { it.startsWith("probe_") })
        passed("isolated_process_cannot_read_files_quarantine_or_open_a_socket", issues.joinToString(","))
    }

    // ---- «Analizar archivo» and «Compartir» (another app's provider) ----

    /** [N14]: the test APK's provider is registered by the system and seen as a documents provider by the app. */
    @Test
    fun test_documents_provider_is_registered_from_the_test_apk() {
        val info = context.packageManager.resolveContentProvider(TestDocumentsProvider.AUTHORITY, 0)
        assertNotNull("the system has no provider ${TestDocumentsProvider.AUTHORITY}", info)
        assertNotEquals("another app's provider", context.packageName, info?.packageName)
        val uri = putDocument("doc-registered.txt", "x".toByteArray())
        assertTrue("DocumentsContract.isDocumentUri", DocumentsContract.isDocumentUri(context, uri))
        passed("test_documents_provider_is_registered_from_the_test_apk", "${info?.packageName} ${info?.name}")
    }

    /** A picked match is shown as such and offered for a move, but nothing is moved, stored or counted by itself. */
    @Test
    fun picked_match_not_moved_nor_counted() {
        val uri = putDocument("doc-picked.com", eicar())
        val before = runBlocking { graph.db.fileScans().all() }
        val quarantineBefore = runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }
        val scans = pickedScans()

        assertEquals(1, runBlocking { scans.scan(listOf(uri)) })

        val result = scans.shown().single()
        assertEquals(FileVerdict.KNOWN_MALWARE, result.decision?.verdict)
        assertTrue("«Mover a cuarentena» offered", result.canMove)
        assertTrue("not moved by itself", documentExists("doc-picked.com"))
        assertEquals("nothing stored or counted", before, runBlocking { graph.db.fileScans().all() })
        assertEquals(quarantineBefore, runBlocking { graph.db.quarantine().inState(QuarantineState.entries) })
        passed("picked_match_not_moved_nor_counted", "KNOWN_MALWARE shown, canMove, nothing stored or moved")
    }

    /**
     * A picked match moved on the user's call: held as PICKED and deleted by its provider; then restored with «Guardar
     * como» into a document of a provider that refuses `"rw"` (Task 24: the app falls back to `"w"`).
     */
    @Test
    fun picked_move_and_save_as_restore() {
        val uri = putDocument("doc-move.com", eicar())
        val scans = pickedScans()
        runBlocking { scans.scan(listOf(uri)) }

        val moved = runBlocking { scans.move(uri) }

        assertTrue("moved: $moved", moved is MoveResult.Moved)
        val id = (moved as MoveResult.Moved).id
        heldIds += id
        val row = checkNotNull(runBlocking { graph.quarantine.row(id) })
        assertEquals(QuarantineOrigin.PICKED, row.origin)
        assertEquals(QuarantineState.HELD, row.state)
        assertFalse("its provider deleted the document", documentExists("doc-move.com"))
        assertFalse(
            "not left at its source",
            scans
                .shown()
                .single()
                .sourceLeft,
        )

        documents(TestDocumentsProvider.METHOD_CREATE, "nowt-saved.com")
        val target = TestDocumentsProvider.uriOf("nowt-saved.com")
        val outcome = runBlocking { graph.saveAsRestore.restore(id, target) }

        assertTrue("restored: $outcome", outcome.result is RestoreResult.Restored)
        heldIds -= id
        assertArrayEquals("the saved bytes", eicar(), documentBytes("nowt-saved.com"))
        val modes = documentModes("nowt-saved.com")
        assertTrue("\"rw\" refused, then \"w\": $modes", modes.indexOf("rw") in 0 until modes.indexOf("w"))
        assertNull("the quarantine row is gone", runBlocking { graph.quarantine.row(id) })
        passed("picked_move_and_save_as_restore", "held $id PICKED, document deleted; saved with modes $modes")
    }

    /**
     * The same move with a document of the system's own documents app, made and granted in its picker as a person does:
     * its provider answers the delete, so the file is gone, nothing says that it may still be there, and no notice is
     * kept. It is the control of the test provider's answer: what a real one gives is what the app takes for a yes.
     */
    @Test
    fun picked_move_is_deleted_by_the_systems_own_provider() {
        requireAccessAndNotifications()
        val uri = createInSystemPicker("egtkorin-e2e-system.com")
        assertNotEquals("not the test's provider", TestDocumentsProvider.AUTHORITY, uri.authority)
        val file = File(downloads, "egtkorin-e2e-system.com").also { written += it }
        checkNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { it.write(eicar()) }
        assertArrayEquals("the document is the file of that name in Download", eicar(), file.readBytes())
        val scans = pickedScans()
        runBlocking { scans.scan(listOf(uri)) }

        val moved = runBlocking { scans.move(uri) }

        assertTrue("moved: $moved", moved is MoveResult.Moved)
        val id = (moved as MoveResult.Moved).id
        heldIds += id
        assertFalse("its provider answered the delete", moved.sourceLeft)
        assertFalse(
            "its card does not say that it may be left",
            scans
                .shown()
                .single()
                .sourceLeft,
        )
        assertFalse("the file is gone", file.exists())
        assertEquals(QuarantineState.HELD, runBlocking { graph.quarantine.row(id) }?.state)
        val told =
            graph.quarantine.notices
                .read()
                .originalMaybeLeft
        assertFalse("no notice of it: $told", file.name in told.names || id in told.unnamed)
        passed("picked_move_is_deleted_by_the_systems_own_provider", "${uri.authority} answered, held $id, no notice")
    }

    /**
     * Task 24: a provider that says it deletes but refuses the delete with a `SecurityException` (a read-only grant):
     * the held copy stays and the user is told to delete the document there (`sourceLeft`); the document is untouched.
     */
    @Test
    fun picked_delete_refused_by_security_exception_keeps_copy_and_says_so() {
        val uri = putDocument("ro-shared.com", eicar())
        val scans = pickedScans()
        runBlocking { scans.scan(listOf(uri)) }

        val moved = runBlocking { scans.move(uri) }

        assertTrue("held: $moved", moved is MoveResult.Moved)
        heldIds += (moved as MoveResult.Moved).id
        assertTrue("the document is untouched", documentExists("ro-shared.com"))
        assertTrue(
            "the user is told to delete it there",
            scans
                .shown()
                .single()
                .sourceLeft,
        )
        passed("picked_delete_refused_by_security_exception_keeps_copy_and_says_so", "held ${moved.id}, sourceLeft")
    }

    /**
     * Task 24: a provider whose read never ends is abandoned at its deadline (the gate closes the descriptor and
     * cancels the call); the time it took is logged, and the gate answers the next document at once.
     */
    @Test
    fun stuck_provider_read_is_abandoned_at_its_deadline() {
        val stuck = TestDocumentsProvider.uriOf("stuck-never.bin")
        val start = SystemClock.elapsedRealtime()
        val thrown = runCatching { runBlocking { graph.providerGate.stage(stuck, STUCK_BUDGET_MS) } }.exceptionOrNull()
        val tookMs = SystemClock.elapsedRealtime() - start
        assertNotNull("a read that never ends is not a document", thrown)
        assertTrue("abandoned at its deadline: $tookMs ms", tookMs < STUCK_BUDGET_MS + STUCK_SLACK_MS)
        val released = documents(TestDocumentsProvider.METHOD_RELEASE).getInt(TestDocumentsProvider.EXTRA_COUNT)
        val next = putDocument("doc-after-stuck.txt", "x".toByteArray())
        val staged = runBlocking { graph.providerGate.stage(next, STEP_TIMEOUT_MS) }
        staged.close()
        passed(
            "stuck_provider_read_is_abandoned_at_its_deadline",
            "abandoned after $tookMs ms (${thrown?.javaClass?.simpleName}), $released pipe(s) left open, next read ok",
        )
    }

    /**
     * Task 24: a real `ACTION_SEND` from another uid (the shell, `am start`) of a document its provider granted to the
     * app is analysed (`checkUriPermission` passes); one of a `file://` URI is refused before anything is opened, and
     * so is a document of the same provider that was never granted.
     */
    @Test
    fun share_accepts_a_granted_content_uri_and_rejects_file() {
        val uri = putDocument("doc-shared.txt", "EgtKorin e2e: shared".toByteArray())
        documents(TestDocumentsProvider.METHOD_GRANT, "doc-shared.txt") {
            putString(TestDocumentsProvider.EXTRA_PACKAGE, context.packageName)
        }

        val accepted = share(uri.toString())
        assertEquals("one file came", 1, accepted.total)
        assertEquals("analysed", 1, accepted.analysed)
        assertNotNull("read whole", accepted.results.single().scan)

        val file = writeDownload("egtkorin-e2e-shared.txt", "x".toByteArray())
        val refused = share(Uri.fromFile(file).toString())
        assertEquals("one file came", 1, refused.total)
        assertEquals("file:// is never opened", 0, refused.analysed)
        assertTrue(refused.results.isEmpty())

        // The same provider, a document it never granted: the check is not vacuous.
        val ungranted = putDocument("doc-ungranted.txt", "EgtKorin e2e: not granted".toByteArray())
        val notGranted = share(ungranted.toString())
        assertEquals("one file came", 1, notGranted.total)
        assertEquals("a content:// not granted is never opened", 0, notGranted.analysed)
        passed(
            "share_accepts_a_granted_content_uri_and_rejects_file",
            "content:// granted analysed, file:// refused, content:// not granted refused",
        )
    }

    // ---- killed mid-move and between the file row and its alert (script-driven, two runs each) ----

    /** Phase a: arms `mid-move-after-q`; the move writes `<id>.q` and the process dies before the original goes. */
    @Test
    fun kill_mid_move_phase_a() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_MOVE_A` only", phase() == PHASE_MOVE_A)
        requireAccessAndNotifications()
        val file = writeDownload(KILL_MOVE_NAME, eicar())
        arm(MID_MOVE)
        E2e.declareFault("main", FaultKind.KILL, 1, "mid-move-after-q kills the app with <id>.q written")
        E2e.log("$TEST phase_a armed $MID_MOVE: scanning ${file.name} (the process dies here)")
        runBlocking { testQueue().scanPaths(listOf(file.path), ScanCause.WATCH) }
        fail("the process survived the armed point $MID_MOVE")
    }

    /** Phase b: the start-up recovery settled the move: one copy of the file, and nothing lost. */
    @Test
    fun kill_mid_move_phase_b() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_MOVE_B` only", phase() == PHASE_MOVE_B)
        val file = File(downloads, KILL_MOVE_NAME).also { written += it }
        assertFalse("phase a's point was used", hookFile(MID_MOVE).exists())
        E2e.waitUntil("no MOVING row after the start-up recovery", STEP_TIMEOUT_MS) {
            runBlocking { graph.db.quarantine().inState(listOf(QuarantineState.MOVING)) }.isEmpty()
        }
        val held = heldOf(KILL_MOVE_NAME)?.also { heldIds += it.id }
        val copy = held?.let { File(File(context.noBackupFilesDir, "quarantine"), it.storedName) }
        val inPlace = file.exists()
        val inQuarantine = held?.state == QuarantineState.HELD && copy?.exists() == true
        passed("kill_mid_move_phase_a", "the process died with <id>.q written (phase b sees the result)")
        assertTrue("one copy only: in place=$inPlace, held=$inQuarantine", inPlace != inQuarantine)
        val survivor = if (inPlace) file else checkNotNull(copy)
        assertEquals("nothing lost: the bytes", EICAR_SHA256, sha256Of(survivor.readBytes()))
        val parts =
            File(context.noBackupFilesDir, "quarantine").listFiles().orEmpty().filter { it.name.endsWith(".part") }
        assertTrue("no partial copy left: $parts", parts.isEmpty())
        passed("kill_mid_move_phase_b", "recovered: ${if (inPlace) "left in place" else "held ${held?.id}"}")
    }

    /** Phase a: arms `after-file-verdict-write`; a RISK row is stored and the process dies before its alert. */
    @Test
    fun kill_between_file_write_and_alert_phase_a() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_ALERT_A` only", phase() == PHASE_ALERT_A)
        requireAccessAndNotifications()
        val file = writeDownload(KILL_ALERT_NAME, docxWithMacro(disguised = true))
        graph.fileAlerts.cancelFile(file.path)
        runBlocking { graph.db.fileScans().delete(listOf(file.path)) }
        // The start-up sweep of phase b sweeps the file module only while it is on (the real setting).
        runBlocking { graph.settings.update { it.copy(filesEnabled = true) } }
        arm(AFTER_FILE_WRITE)
        E2e.declareFault("main", FaultKind.KILL, 1, "after-file-verdict-write kills the app before the alert")
        E2e.log("$TEST phase_a armed $AFTER_FILE_WRITE: scanning ${file.name} (the process dies here)")
        runBlocking { testQueue().scanPaths(listOf(file.path), ScanCause.WATCH) }
        fail("the process survived the armed point $AFTER_FILE_WRITE")
    }

    /** Phase b: the new process's start-up sweep posted the alert phase a could not, and marked it. */
    @Test
    fun kill_between_file_write_and_alert_phase_b() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_ALERT_B` only", phase() == PHASE_ALERT_B)
        val file = File(downloads, KILL_ALERT_NAME).also { written += it }
        moduleTurnedOn = true
        assertFalse("phase a's point was used", hookFile(AFTER_FILE_WRITE).exists())
        val stored = checkNotNull(fileRow(file)) { "phase a stored no row" }
        assertEquals("phase a stored the verdict", FileVerdict.RISK, stored.verdict)
        passed("kill_between_file_write_and_alert_phase_a", "RISK stored at ${stored.scannedAtMs}, no alert before")
        val alert = awaitAlert(file)
        val mark = awaitMark(file, alert)
        passed(
            "kill_between_file_write_and_alert_phase_b",
            "start-up sweep posted ${alert.tag} at ${alert.postTime}, alertedKind=$mark",
        )
    }

    // ---- helpers ----

    /** Scans [file] with the test's queue (EICAR in its list) and returns the HELD row it was moved to. */
    private fun scanAndHold(file: File): QuarantineEntity {
        runBlocking { testQueue().scanPaths(listOf(file.path), ScanCause.WATCH) }
        val held = checkNotNull(heldOf(file.name)) { "${file.name} was not moved: ${fileRow(file)}" }
        heldIds += held.id
        return held
    }

    private fun heldOf(name: String): QuarantineEntity? =
        runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }
            .filter { it.originalName == name }
            .maxByOrNull { it.addedMs }

    /**
     * The crash file's row once it may be skipped. A row read inside the racy window
     * ([FileIdentities.RACY_WINDOW_NS] after the file's last change) is not; the file is offered again after the window
     * (the watch may offer it too), and the read that follows kills the analyzer once more and stores a skippable row.
     * At most [RACY_OFFERS] offers.
     */
    private fun skippableCrashRow(crash: File): FileScanResultEntity {
        var row = checkNotNull(fileRow(crash)) { "no row for the crash file" }
        var offers = 0
        while (!row.skippable && offers < RACY_OFFERS) {
            SystemClock.sleep(FileIdentities.RACY_WINDOW_NS / NS_PER_MS + RACY_MARGIN_MS)
            runBlocking { graph.fileQueue.scanPaths(listOf(crash.path), ScanCause.WATCH) }
            offers++
            row = checkNotNull(fileRow(crash)) { "the crash file's row is gone" }
            E2e.log("$TEST crash row after racy offer $offers: $row")
        }
        assertTrue("the crash file's row may be skipped after $offers offer(s): $row", row.skippable)
        assertTrue("analyzer_died: ${row.issues}", "analyzer_died" in row.issues)
        return row
    }

    private fun fileRow(file: File): FileScanResultEntity? = runBlocking { graph.db.fileScans().get(file.path) }

    /** A [FileScanQueue] like the app's, on the app's database, quarantine and alerts, with the test's list. */
    private fun testQueue(): FileScanQueue =
        FileScanQueue(
            engine = testEngine(),
            results = graph.db.fileScans(),
            quarantine = graph.quarantine,
            restored = graph.db.restoredFiles(),
            alerts = graph.fileAlerts,
            settings = FilesOn,
            access = StorageAccess { graph.storageAccess.check() },
            hashesListAt = { LIST_TIME },
            analyzerVersion = KorinNative::nativeAnalyzerVersion,
            clock = System::currentTimeMillis,
        )

    private fun testEngine(): FileScanEngine {
        val list = hashesFile ?: writeHashList(EICAR_SHA256).also { hashesFile = it }
        val trackers = graph.trackerSignatures
        return NativeFileScanEngine(
            native = KorinNative,
            trackersJson = trackers::json,
            hashesPath = { list.absolutePath },
            analyzer = client(),
            trackerIds = { trackers.entries().keys },
        ).also { engines += it }
    }

    private fun pickedScans(): PickedScans =
        PickedScans(testEngine(), graph.quarantine, graph.providerGate) { DocumentsContract.isDocumentUri(context, it) }

    private fun client(): AnalyzerClient = AnalyzerClient(ServiceAnalyzerBinder(context)).also { clients += it }

    /** A KHS1 list (docs/formats.md) holding [hex], in `cacheDir`. */
    private fun writeHashList(vararg hex: String): File {
        val hashes = hex.map(::bytesOf).sortedWith(UNSIGNED_ORDER)
        val buffer = ByteBuffer.allocate(KHS1_HEADER + SHA256_BYTES * hashes.size).order(ByteOrder.LITTLE_ENDIAN)
        buffer
            .put("KHS1".toByteArray(Charsets.US_ASCII))
            .putShort(1)
            .putShort(0)
            .putInt(hashes.size)
        hashes.forEach { buffer.put(it) }
        return File(context.cacheDir, "e2e-files-hashes.khs").also { it.writeBytes(buffer.array()) }
    }

    private fun writeDownload(
        name: String,
        bytes: ByteArray,
    ): File {
        val file = File(downloads, name)
        file.writeBytes(bytes)
        written += file
        return file
    }

    /**
     * [bytes] at `Download/<name>`, whole before the name exists: written and synced under `.pending-<name>` (a name
     * the queue skips), then renamed.
     */
    private fun writeDownloadWhole(
        name: String,
        bytes: ByteArray,
    ): File {
        val temp = File(downloads, ".pending-$name")
        written += temp
        FileOutputStream(temp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        val file = File(downloads, name)
        written += file
        assertTrue("rename of ${temp.name}", temp.renameTo(file))
        return file
    }

    private fun writePrivate(
        name: String,
        bytes: ByteArray,
    ): File = File(context.cacheDir, "e2e-$name").also { it.writeBytes(bytes) }.also { written += it }

    private fun turnModuleOn() {
        moduleTurnedOn = true
        runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = true) } }
    }

    private fun requireAccessAndNotifications() {
        assertTrue(
            "«Acceso a todos los archivos»: `appops set ${context.packageName} MANAGE_EXTERNAL_STORAGE allow`",
            graph.storageAccess.check(),
        )
        assertEquals(
            "POST_NOTIFICATIONS not granted",
            PackageManager.PERMISSION_GRANTED,
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS),
        )
        assertTrue("notifications are turned off for the app", notifications.areNotificationsEnabled())
    }

    private fun alertOf(tag: String): StatusBarNotification? =
        notifications.activeNotifications.firstOrNull { it.tag == tag && it.id == FileAlerts.ID }

    private fun awaitAlert(tag: String): StatusBarNotification {
        E2e.waitUntil("the alert $tag", STEP_TIMEOUT_MS, diagnose = ::diagnostics) { alertOf(tag) != null }
        return checkNotNull(alertOf(tag))
    }

    /** The alert of [file]'s row: only the app's own record says which one it is. */
    private fun awaitAlert(file: File): StatusBarNotification {
        val tags = FileAlertTags(context)
        E2e.waitUntil("the alert of ${file.name}", STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
            tags.get(file.path)?.let(::alertOf) != null
        }
        return checkNotNull(tags.get(file.path)?.let(::alertOf))
    }

    /**
     * The stored mark of [file]'s [alert], already up, on either path of the product.
     * Fast: the sweep that posted it found it listed and marked it. Slow (`file alert: not listed by the system yet,
     * left pending`): the system listed it a moment after `notify`, the alert stays pending and only the next publish
     * writes the mark (`FileAlerts.postOrConfirm`). The test then causes that publish, the product's own sweep, and
     * requires the mark and the same notification: same `postTime` and `when`, not posted again. On that path, no
     * mark or a second post is a product finding, never retried here.
     */
    private fun awaitMark(
        file: File,
        alert: StatusBarNotification,
    ): String {
        // Sweeps run one at a time: once this holds their lock, the sweep that posted the alert has ended.
        val fast =
            bounded("the alert sweeper's lock (the sweep that posted the alert)") {
                graph.alertSweeper.exclusive { storedMark(file) }
            }
        if (fast != null) {
            E2e.log("$TEST mark path=fast alertedKind=$fast postTime=${alert.postTime}")
            return fast
        }
        // Review H-7 m-2: no wait for the product's confirm delays first. The alert is listed (awaitAlert saw it) and
        // there was one post, so the next publish finds that token live whatever the delays did.
        bounded("the alert sweeper's next sweep (the product's next publish)") {
            graph.alertSweeper.sweep(SweepReason.PASS_START)
        }
        val mark = fileRow(file)?.alertedKind
        val now = alertOf(checkNotNull(alert.tag))
        val line =
            "alertedKind=$mark postTime=${alert.postTime}->${now?.postTime} " +
                "when=${alert.notification.`when`}->${now?.notification?.`when`}"
        E2e.log("$TEST mark path=slow $line")
        val finding = "[product finding] slow path, after the next publish"
        assertNotNull("$finding: no mark: $line", mark)
        assertNotNull("$finding: the alert is gone: $line", now)
        assertEquals("$finding: posted again: $line", alert.postTime, now?.postTime)
        assertEquals("$finding: posted again: $line", alert.notification.`when`, now?.notification?.`when`)
        return checkNotNull(mark)
    }

    /** [file]'s stored mark, read with the database's own suspending call (cancellable inside [bounded]). */
    private suspend fun storedMark(file: File): String? {
        val stored = graph.db.fileScans().get(file.path)
        return stored?.alertedKind
    }

    /**
     * Review H-7 I-1: [block] within the limit the mark wait had before ([STEP_TIMEOUT_MS]); past it, a failure that
     * names [what], with the diagnostics. It runs off this thread, so a call that blocks (a hung binder or database
     * call) cannot hold the limit up.
     */
    private fun <T> bounded(
        what: String,
        block: suspend () -> T,
    ): T {
        val work = CoroutineScope(Dispatchers.IO).async { block() }
        return try {
            runBlocking { withTimeout(STEP_TIMEOUT_MS) { work.await() } }
        } catch (e: TimeoutCancellationException) {
            work.cancel()
            throw AssertionError("timed out after $STEP_TIMEOUT_MS ms waiting for $what; ${diagnostics()}", e)
        }
    }

    private fun watchServiceRunning(): Boolean =
        E2e
            .shell("dumpsys activity services ${context.packageName}")
            .contains("FileWatchService")

    private fun hookFile(name: String): File = File(File(context.filesDir, HOOKS_DIR), name)

    private fun arm(name: String) {
        val hook = hookFile(name).also { it.parentFile?.mkdirs() }
        assertTrue("armed $hook", hook.createNewFile() || hook.exists())
    }

    // ---- the system's documents app ----

    /** An empty document [name] in `Download`, made with the system's picker, which grants it to the app. */
    private fun createInSystemPicker(name: String): Uri {
        E2e.wakeAndUnlock()
        val automation = instrumentation.uiAutomation
        val before = automation.serviceInfo.flags
        automation.serviceInfo =
            automation.serviceInfo.also { it.flags = before or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS }
        val answer = AtomicReference<Uri?>()
        val answered = AtomicBoolean()
        try {
            val main = ActivityScenario.launch(MainActivity::class.java).also { scenario = it }
            main.onActivity { activity ->
                activity.activityResultRegistry
                    .register("e2e-create", CreateInDownload) { uri ->
                        answer.set(uri)
                        answered.set(true)
                    }.launch(name)
            }
            anr.step("«Guardar» in the system's picker") { _ ->
                var tapped = 0L
                E2e.waitUntil("the picker's answer", STEP_TIMEOUT_MS, pollMs = 250, diagnose = {
                    "window ${automation.rootInActiveWindow?.packageName}: ${E2e.windowTexts().map { it.first }}"
                }) {
                    // Its button is not ready at once: tapped again if a tap has done nothing.
                    if (!answered.get() && SystemClock.elapsedRealtime() - tapped > TAP_AGAIN_MS && tapSave()) {
                        tapped = SystemClock.elapsedRealtime()
                    }
                    answered.get()
                }
            }
        } finally {
            automation.serviceInfo = automation.serviceInfo.also { it.flags = before }
        }
        return checkNotNull(answer.get()) { "the system's picker made no document" }
    }

    /** Taps the picker's own button to save (`android:id/button1`), if it is on the screen and enabled. */
    private fun tapSave(): Boolean {
        val automation = instrumentation.uiAutomation
        automation.clearCache()
        val picker = automation.rootInActiveWindow?.takeIf { it.packageName?.toString() != context.packageName }
        val button =
            picker?.findAccessibilityNodeInfosByViewId("android:id/button1").orEmpty().firstOrNull { it.isEnabled }
        return button?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true
    }

    /** The system's «create a document», opened on `Download` of the device's own storage. */
    private object CreateInDownload : ActivityResultContracts.CreateDocument(TestDocumentsProvider.MIME) {
        override fun createIntent(
            context: Context,
            input: String,
        ): Intent =
            super.createIntent(context, input).putExtra(
                DocumentsContract.EXTRA_INITIAL_URI,
                DocumentsContract.buildDocumentUri(EXTERNAL_STORAGE, "primary:Download"),
            )
    }

    // ---- the test provider ----

    private fun documents(
        method: String,
        arg: String? = null,
        extras: Bundle.() -> Unit = {},
    ): Bundle =
        try {
            providerUsed = true
            context.contentResolver.call(TestDocumentsProvider.AUTHORITY, method, arg, Bundle().apply(extras))
                ?: Bundle()
        } catch (e: IllegalArgumentException) {
            fail("the test documents provider is not there: $e")
            Bundle()
        }

    /** A clean-up call to the provider: a failure is logged, never thrown over the test's own (review m10). */
    private fun cleanProvider(method: String) {
        try {
            documents(method)
        } catch (e: AssertionError) {
            E2e.log("$TEST provider clean-up $method failed: $e")
        } catch (e: IllegalStateException) {
            E2e.log("$TEST provider clean-up $method failed: $e")
        }
    }

    private fun putDocument(
        id: String,
        bytes: ByteArray,
    ): Uri {
        documents(TestDocumentsProvider.METHOD_PUT, id) { putByteArray(TestDocumentsProvider.EXTRA_BYTES, bytes) }
        return TestDocumentsProvider.uriOf(id)
    }

    private fun documentExists(id: String): Boolean =
        documents(TestDocumentsProvider.METHOD_EXISTS, id).getBoolean(TestDocumentsProvider.EXTRA_EXISTS)

    private fun documentBytes(id: String): ByteArray? =
        documents(TestDocumentsProvider.METHOD_READ, id).getByteArray(TestDocumentsProvider.EXTRA_BYTES)

    private fun documentModes(id: String): List<String> =
        documents(TestDocumentsProvider.METHOD_MODES, id)
            .getStringArrayList(TestDocumentsProvider.EXTRA_MODES)
            .orEmpty()

    /** `am start` of `ShareActivity` as the shell with one `EXTRA_STREAM`; what its screen's model shows once done. */
    private fun share(stream: String): io.github.egt17baa.egtkorin.ui.files.PickedResultState {
        val monitor = instrumentation.addMonitor(ShareActivity::class.java.name, null, false)
        try {
            val component = "${context.packageName}/${ShareActivity::class.java.name}"
            val out =
                E2e.shellWithErrors(
                    "am start -W -a android.intent.action.SEND -t application/octet-stream " +
                        "--eu android.intent.extra.STREAM $stream -n $component",
                )
            E2e.log("$TEST share $stream: ${out.trim().replace('\n', ' ')}")
            val activity: Activity =
                checkNotNull(instrumentation.waitForMonitorWithTimeout(monitor, STEP_TIMEOUT_MS)) {
                    "ShareActivity did not start: $out"
                }
            try {
                var model: PickedResultViewModel? = null
                instrumentation.runOnMainSync {
                    model = ViewModelProvider(activity as ShareActivity)[PickedResultViewModel::class.java]
                }
                val state = checkNotNull(model).state
                E2e.waitUntil("the share analysed", STEP_TIMEOUT_MS) { !state.value.scanning }
                return state.value
            } finally {
                instrumentation.runOnMainSync { activity.finish() }
            }
        } finally {
            instrumentation.removeMonitor(monitor)
        }
    }

    // ---- the screen ----

    /**
     * The line CI requires of each test (`FileScanEndToEndTest passed <name>:`), with the system ANR dialog of another
     * package closed in the test, if one was ([anr], `foreign_anr_retry=`).
     */
    private fun passed(
        test: String,
        detail: String,
    ) {
        val retry = if (test == testName.methodName) anr.note() else ""
        E2e.log("$PASSED $test: $detail$retry (API ${Build.VERSION.SDK_INT})")
    }

    private fun diagnostics(): String {
        val active =
            notifications.activeNotifications.joinToString { "${it.tag}/${it.id}/${it.notification.channelId}" }
        return "active notifications: $active; analyzer=${AnalyzerHangProbe.analyzerProcesses(context)}"
    }

    /** The module on, as the test's queue reads it; never written. */
    private object FilesOn : SettingsRepository {
        override val settings: Flow<Settings> = flowOf(Settings(filesEnabled = true))

        override suspend fun update(transform: (Settings) -> Settings) = error("read only")
    }

    private companion object {
        /** For a slow emulator; the pass line says how long it took. */
        const val INDEX_MS = 30_000L

        const val TEST = "FileScanEndToEndTest"
        const val PASSED = "$TEST passed"
        const val PHASE_ARGUMENT = "e2eFilesPhase"
        const val PHASE_MOVE_A = "kill-move-a"
        const val PHASE_MOVE_B = "kill-move-b"
        const val PHASE_ALERT_A = "kill-alert-a"
        const val PHASE_ALERT_B = "kill-alert-b"
        const val PHASE_LARGE_A = "kill-large-a"
        const val PHASE_LARGE_B = "kill-large-b"
        const val BUDGET_ARGUMENT = "analyzerBudgetMs"
        const val HOOKS_DIR = "test-hooks"
        const val MID_MOVE = "mid-move-after-q"
        const val AFTER_FILE_WRITE = "after-file-verdict-write"
        const val KILL_MOVE_NAME = "egtkorin-e2e-kill-move.com"
        const val KILL_ALERT_NAME = "egtkorin-e2e-kill-alert.docx"

        const val EICAR_SHA256 = E2eSamples.EICAR_SHA256
        const val DEFAULT_BUDGET_MS = 5_000L
        const val ANALYZE_BUDGET_MS = 60_000L

        const val STEP_TIMEOUT_MS = 60_000L
        const val QUIET_MS = 1_000L

        /** How long the watch's mode may take to read as before (the deferred folder waits X = 3 s). */
        const val MODE_BACK_MS = 30_000L

        /** Offers of the crash file after the racy window, and the margin past the window. */
        const val RACY_OFFERS = 2
        const val RACY_MARGIN_MS = 500L
        const val NS_PER_MS = 1_000_000L
        const val EXTERNAL_STORAGE = "com.android.externalstorage.documents"
        const val TAP_AGAIN_MS = 3_000L
        const val STUCK_BUDGET_MS = 3_000L
        const val STUCK_SLACK_MS = 5_000L
        const val LIST_TIME = 1_800_000_000L
        const val FOUR_GIB = 4L * 1024 * LargeZips.MIB

        /** What the app may take for a file of 4 GiB over one of 300 MiB: the noise of the measure. */
        const val APP_MARGIN_KB = 64L * 1024

        /** The analyzer's peak over its rest, with an ordinary file and with the worst. */
        const val ORDINARY_LIMIT_KB = 144 * 1024
        const val HOSTILE_LIMIT_KB = 240 * 1024
        const val BYTES_FOLDER = "egtkorin-e2e-bytes"
        const val PASSES_ARGUMENT = "e2ePasses"
        const val CARD_ARGUMENT = "e2eCard"
        const val PASSES = 3
        const val SHORT_PAGE_MS = 500L

        /** More than three tries of any number of pages that 2 GiB may take. */
        const val MAX_TURNS = 200
        const val PAGES_MS = 300_000L

        /** More than the two deaths in a page that end a file. */
        const val MAX_LOOKS = 10

        /** Each leaves a minute counted, of the fifteen that a file has. */
        const val APPS_GONE = 8
        const val PAGES_BEFORE_THE_KILL = 2
        const val IN_THE_PAGE_MS = 150L
        const val KILL_LARGE_NAME = "egtkorin-e2e-kill-large.zip"
        const val KILL_LARGE_RIG = "e2e-killed-app"
        const val KILL_LARGE_NOTE = "e2e-killed-app.txt"
        val ANALYZER_ENDED =
            setOf("analyzer_died", "analyzer_timeout", "analyzer_unavailable", FileScanRules.KILLED)

        const val KHS1_HEADER = 12
        const val SHA256_BYTES = 32

        val UNSIGNED_ORDER =
            Comparator<ByteArray> { a, b ->
                val at = a.indices.firstOrNull { a[it] != b[it] }
                if (at == null) a.size - b.size else (a[at].toInt() and 0xff) - (b[at].toInt() and 0xff)
            }

        fun phase(): String? = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)

        fun budgetMs(): Long =
            InstrumentationRegistry
                .getArguments()
                .getString(BUDGET_ARGUMENT)
                ?.toLongOrNull()
                ?.takeIf { it in 1..ANALYZE_BUDGET_MS } ?: DEFAULT_BUDGET_MS

        fun eicar(): ByteArray = E2eSamples.eicar()

        fun docxWithMacro(disguised: Boolean = false): ByteArray = E2eSamples.docxWithMacro(disguised)

        fun sha256Of(bytes: ByteArray): String = E2eSamples.sha256Of(bytes)

        fun bytesOf(hex: String): ByteArray {
            val pairs = hex.chunked(2)
            return ByteArray(pairs.size) { pairs[it].toInt(16).toByte() }
        }
    }
}

/** The results of the last batch. */
private fun PickedScans.shown(): List<PickedResult> = results.value.files
