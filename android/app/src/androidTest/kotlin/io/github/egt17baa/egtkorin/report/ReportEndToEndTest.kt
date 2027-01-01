// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.pm.PackageManager.PackageInfoFlags
import android.os.Build
import android.os.Environment
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AssistantUi
import io.github.egt17baa.egtkorin.check.CheckUi
import io.github.egt17baa.egtkorin.check.ForeignApp
import io.github.egt17baa.egtkorin.check.RecentsThumbnail
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.File
import java.security.MessageDigest
import java.time.LocalDate

/**
 * «Guardar un informe» as a person does it: from the page of an app, through Android's own picker, to a file in
 * Downloads. Needs the app of `android/e2e-watch`, as `AppWatchEndToEndTest`. Each test logs one
 * `ReportEndToEndTest passed <name>:` line, and CI requires all of them on every version.
 */
@RunWith(AndroidJUnit4::class)
class ReportEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val screens by lazy { AssistantUi(testName.methodName) }
    private val ui: CheckUi get() = screens.ui

    @Suppress("DEPRECATION") // The folder that the picker shows, which the app reads with its access to all files.
    private val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
    private val report = File(downloads, context.getString(R.string.report_file_name, LocalDate.now().toString()))
    private lateinit var before: Settings

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        assertTrue("access to all files", graph.storageAccess.check())
        report.delete()
        before = runBlocking { graph.settings.settings.first() }
        // The page of an app shows what was read of it: it is analysed once, as with the module on.
        runBlocking {
            graph.settings.update { it.copy(appScanEnabled = true) }
            graph.appScanner.scanPackages(listOf(APP), force = true)
            checkNotNull(graph.db.appScans().get(APP)) { "$APP not analysed (scripts/build_e2e_target.sh)" }
        }
    }

    @After
    fun tearDown() {
        forgetResult()
        report.delete()
        if (::before.isInitialized) {
            runBlocking { graph.settings.update { it.copy(appScanEnabled = before.appScanEnabled) } }
        }
        screens.close()
    }

    /** A result that nobody saw waits for the next one who opens the report, who would read it as its own. */
    private fun forgetResult() {
        val end = graph.reports.state.value.ended[APP] ?: return
        graph.reports.seen(APP, end)
        graph.reports.forgetSeen(APP)
    }

    /** From the page of the app to the screen of its report. */
    private fun openReport() {
        screens.openApp()
        graph.appDetailRequests.request(APP)
        ui.find("the page of the app") { it.text == ui.string(R.string.apps_detail_title) }
        ui.click(R.string.report_save)
        ui.find("the text before saving") { it.text == ui.string(R.string.report_before) }
    }

    /** Taps «Guardar un informe»: Android's picker is in front, with the neutral name. */
    private fun openPicker() {
        // The title of the screen says the same.
        ui.click("the button that saves") { node ->
            node.text == ui.string(R.string.report_save) &&
                generateSequence(node.info) { it.parent }.any { it.isClickable }
        }
        ui.find("the name in the picker", PICKER_MS) { it.info.isEditable && it.text == report.name }
        val inFront = screens.front()
        E2e.log("report_picker sdk=${Build.VERSION.SDK_INT} front=$inFront")
        assertTrue("not the app's own: $inFront", inFront?.packageName != context.packageName)
    }

    private fun namesInDownloads(): Set<String> = downloads.list().orEmpty().toSet()

    @Test
    fun report_is_saved_in_downloads_whole_and_with_its_fingerprint() {
        ui.flow("save a report") {
            report.delete()
            openReport()
            openPicker()
            ui.click("the picker's own button") { it.id == PICKER_SAVE }
            val (first, rest) = ui.string(R.string.report_saved, PLACE).split(PLACE)
            val said = ui.find("the result", SAVED_MS) { it.text?.startsWith(first) == true }.text.orEmpty()
            val bytes = report.readBytes()
            val sha = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
            assertEquals("the fingerprint of the file", first + sha + rest, said)
            val lines = String(bytes).lines()
            assertTrue("the app: $lines", lines.any { "«$APP»" in it })
            val level = ui.string(R.string.report_level, PLACE).substringBefore(PLACE)
            assertTrue("a level, of an analysis made for it: $lines", lines.any { it.startsWith(level) })
            assertTrue("$lines", ui.string(R.string.report_level_not_given) !in lines)
            assertEquals("its last line", listOf(ui.string(R.string.report_share_warning), ""), lines.takeLast(2))
        }
        passed("${report.length()} bytes, whole, with its fingerprint on the screen${ui.note()}")
    }

    /**
     * «Salir ya» while the report waits for the analysis of other apps: the activity that chose the place is gone
     * before anything is written, and the file is saved whole all the same. How long the others take is not its
     * business: if the save may have ended before the app was gone, the file is whole too, but it is not judged.
     */
    @Test
    fun leaving_the_app_while_it_saves_leaves_the_report_whole() {
        val names = context.packageManager.getInstalledPackages(PackageInfoFlags.of(0)).map { it.packageName }
        val others =
            CoroutineScope(Dispatchers.IO).launch {
                // Again and again: the report waits for the pass that goes on when it is asked for.
                while (true) graph.appScanner.scanPackages(names, force = true)
            }
        var leftInTime = false
        try {
            ui.flow("leave while it saves") {
                E2e.waitUntil("no other save", SAVED_MS) { graph.reports.state.value.saving == null }
                forgetResult()
                report.delete()
                openReport()
                openPicker()
                ui.click("the picker's own button") { it.id == PICKER_SAVE }
                E2e.waitUntil("the save begun", CheckUi.STEP_MS) {
                    graph.reports.state.value
                        .let { it.saving == APP || APP in it.ended }
                }
                ui.click(R.string.action_leave_now)
                E2e.waitUntil("the app closed", CheckUi.STEP_MS) { screens.front()?.packageName != context.packageName }
                SystemClock.sleep(CLOSED_MS)
                leftInTime = report.length() == 0L && graph.reports.state.value.saving == APP
            }
        } finally {
            others.cancel()
        }
        E2e.waitUntil("the end of the save", SAVED_MS) { graph.reports.state.value.saving == null }
        val ended = graph.reports.state.value.ended[APP]
        val sha = MessageDigest.getInstance("SHA-256").digest(report.readBytes()).toHexString()
        // One that ended with its screen in front was seen, and went with it.
        if (leftInTime || ended != null) assertEquals("saved whole", Saved.Done(sha), ended?.saved)
        assertTrue("its last line", report.readText().trimEnd().endsWith(ui.string(R.string.report_share_warning)))
        assertEquals("no permission is left", 0, context.contentResolver.persistedUriPermissions.size)
        val judged = if (leftInTime) "after the app was left" else "NOT JUDGED, perhaps it ended before"
        passed("${report.length()} bytes, whole: $judged${ui.note()}")
    }

    @Test
    fun picker_left_without_choosing_leaves_nothing() {
        ui.flow("leave the picker") {
            val files = namesInDownloads()
            openReport()
            val texts = ui.texts()
            openPicker()
            screens.back()
            ui.find("the text before saving") { it.text == ui.string(R.string.report_before) }
            assertEquals("the screen as it was", texts, ui.texts())
            assertEquals("the files in Downloads", files, namesInDownloads())
        }
        passed("no file and no word of it${ui.note()}")
    }

    /**
     * The image that Android keeps for the recents shows no text of the screen of the report; the other app's, its own.
     * With Android's picker in front the image is of the picker, which the app does not cover: what it shows is logged.
     */
    @Test
    fun recents_image_shows_nothing_of_the_report() {
        val control = ui.flow("the other app") { ForeignApp.controlLook(ui, "report") }
        ui.flow("the report open") { openReport() }
        val look = RecentsThumbnail.take(RecentsThumbnail.taskOf(ACTIVITY), RecentsThumbnail.frame(ui))
        val judged = RecentsThumbnail.log(control, mapOf("report" to look))
        ui.flow("the picker open") {
            openReport()
            openPicker()
        }
        val picker = RecentsThumbnail.take(RecentsThumbnail.taskOf(ACTIVITY), RecentsThumbnail.frame(ui))
        E2e.log("report_picker_thumbnail sdk=${Build.VERSION.SDK_INT} $picker")
        RecentsThumbnail.assertNothingSeen(judged)
        passed("$look${ui.note()}")
    }

    private fun passed(detail: String) {
        E2e.log("$TEST passed ${testName.methodName}: $detail (API ${Build.VERSION.SDK_INT})")
    }

    private companion object {
        const val TEST = "ReportEndToEndTest"
        const val APP = "io.github.egt17baa.e2ewatch"
        const val ACTIVITY = "MainActivity"
        const val PICKER_SAVE = "android:id/button1"
        const val PLACE = "%1\$s"
        const val PICKER_MS = 30_000L

        /** For Android to end the activity after it is no longer in front. */
        const val CLOSED_MS = 3_000L

        /** The analysis that goes before it included. */
        const val SAVED_MS = 180_000L
    }
}
