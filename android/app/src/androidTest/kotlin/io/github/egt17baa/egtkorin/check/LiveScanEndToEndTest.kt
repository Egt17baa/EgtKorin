// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Rect
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Process
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.files.WatchOwner
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.File

/**
 * «Escanear QR» with the camera, end to end (Plan 5c Task 24 Step 1c; director decisions-7 §87.2, §87.4): the
 * permission granted, refused and refused for good, a row without a camera, what the `:scan` process holds, its death,
 * a camera another app has, and what is left behind. Reading a code through the lens is proven on a real phone only
 * (D1).
 *
 * A change of the permission ends the app's process, so CI (android.yml) sets it between runs and says which one this
 * is with `-e e2eCameraPhase`: `ask` (never asked), `fixed` (refused for good), `granted`, and `-e e2eCamera` with the
 * row's camera. Each test runs only in its phase and logs `LiveScanEndToEndTest passed <name>:`, which CI requires.
 */
@RunWith(AndroidJUnit4::class)
@Suppress("TooManyFunctions") // One test per claim and the steps they share.
class LiveScanEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val lists = E2eCheckLists(graph)
    private val ui by lazy { CheckUi(testName.methodName) }

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
    }

    @After
    fun tearDown() {
        try {
            if (CAPTURE in E2e.resumedActivities()) E2e.shell("input keyevent KEYCODE_BACK")
            ui.close()
            E2e.shell("input keyevent KEYCODE_HOME")
        } finally {
            lists.restore()
        }
    }

    // ---- the permission refused ----

    /** «No permitir» in the system's dialog: the fallback sentence, the image button, and no result. */
    @Test
    fun camera_denied_falls_back_to_picker() {
        phase(ASK)
        ui.flow("the permission refused") {
            ui.openChecker()
            tapScan()
            assertTrue("no permission dialog\n${ui.diagnostics()}", ui.permissionDialogShown(CheckUi.STEP_MS))
            ui.answerPermission(DENY_IDS, DENY_TEXT)
            assertFellBack(R.string.check_qr_no_camera_permission)
        }
        passed("the fallback sentence and the image button")
    }

    /** Refused for good (`user-fixed`): the tap shows no dialog, only the fallback sentence. */
    @Test
    fun camera_denied_for_good_falls_back_to_picker() {
        phase(FIXED)
        assertEquals(PackageManager.PERMISSION_DENIED, context.checkSelfPermission(Manifest.permission.CAMERA))
        ui.flow("the permission refused for good") {
            ui.openChecker()
            ui.click(R.string.check_qr_scan)
            assertFalse("a permission dialog", ui.permissionDialogShown(NO_DIALOG_MS))
            assertFellBack(R.string.check_qr_no_camera_permission)
        }
        passed("no dialog, the fallback sentence and the image button")
    }

    /**
     * Task 23's emulator rows N1: what the recents thumbnail keeps of the other app's task when the permission dialog
     * or the photo picker is over the entry (Android then takes the frame of the task, whose top is not the entry).
     * Logged (`recents_thumbnail case=…`); a «yes» goes to the director and is not decided or fixed here.
     */
    @Test
    fun recents_thumbnail_with_something_over_an_entry() {
        phase(ASK)
        val looks = LinkedHashMap<String, RecentsThumbnail.Look>()
        looks["permission_dialog_over_share"] =
            overAShare {
                tapScan()
                assertTrue("no permission dialog\n${ui.diagnostics()}", ui.permissionDialogShown(CheckUi.STEP_MS))
            }
        looks["photo_picker_over_share"] =
            overAShare {
                ui.click(R.string.check_pick_image)
                E2e.waitUntil("the photo picker", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
                    ui.activePackage() != context.packageName && ui.activePackage().isNotEmpty()
                }
            }
        looks.forEach { (case, look) -> E2e.log("recents_thumbnail case=$case $look sdk=${Build.VERSION.SDK_INT}") }
        passed("measured ${looks.keys}")
    }

    // ---- the row without a camera ----

    /**
     * No camera: either the button is not there, or its tap ends in the fallback sentence of a camera that cannot be
     * opened. Never a result. Which of the two is logged.
     */
    @Test
    fun no_camera_row_never_gives_a_result() {
        phase(GRANTED)
        assumeTrue("the row without a camera", camera() == NO_CAMERA)
        val any = context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
        val found =
            ui.flow("the scan without a camera") {
                ui.openChecker()
                val button = ui.shows(R.string.check_qr_scan)
                assertEquals("the button is there only with camera.any", any, button)
                if (button) {
                    ui.click(R.string.check_qr_scan)
                    assertFellBack(R.string.check_qr_camera_failed)
                    "button_then_camera_failed"
                } else {
                    assertEquals("no level on screen", null, ui.heading(ui.texts()))
                    "no_button"
                }
            }
        passed("has_camera_any=$any outcome=$found")
    }

    // ---- the capture screen ----

    /** The permission given: the capture is on top, and in a process of its own. */
    @Test
    fun camera_granted_reaches_the_capture_screen_in_scan() {
        val pid = openCapture()
        assertNotEquals("the capture is not in the app's main process", Process.myPid(), pid)
        E2e.waitUntil("the camera opened by the capture (to the director if not, §87.4)", CheckUi.STEP_MS, diagnose = {
            E2e
                .shell("dumpsys media.camera")
                .lineSequence()
                .take(DUMP_LINES)
                .joinToString("\n")
        }) { cameraClients() > 0 }
        passed("scan_pid=$pid camera_clients=${cameraClients()}")
    }

    /**
     * `:scan` has nothing of the app's live graph: no open file under the databases or the files directory, the
     * engine's library not loaded, and no service of the app in it.
     */
    @Test
    fun scan_process_holds_nothing_of_the_graph() {
        val pid = openCapture()
        val open = ofProcess("ls -l /proc/$pid/fd") { "->" in it }.lineSequence().filter { "->" in it }.toList()
        val data = context.dataDir.name
        val held = open.map { it.substringAfter("->").trim() }.filter { OWN_FILES.matches(it) && data in it }
        assertEquals("files of the app open in :scan", emptyList<String>(), held)
        val maps = ofProcess("cat /proc/$pid/maps") { ".so" in it }
        assertFalse("the engine's library is loaded in :scan", "libkorin_jni.so" in maps)
        val services = E2e.shell("dumpsys activity services ${context.packageName}")
        val inScan =
            services.lineSequence().map { it.trim() }.filter { line ->
                (line.startsWith("app=") || line.startsWith("processName=")) && "${context.packageName}:scan" in line
            }
        assertEquals("services in :scan", emptyList<String>(), inScan.toList())
        // The control: the same two readings do find the engine's library where it is, in this process.
        val mine = ofProcess("cat /proc/${Process.myPid()}/maps") { ".so" in it }
        assertTrue("the reading finds a library that is there", "libkorin_jni.so" in mine || "base.apk" in mine)
        passed("${open.size} descriptors, none of the app's data")
    }

    /**
     * `:scan` killed (declared) while it scans, with the filter on and the files watched: the main process, the filter,
     * the VPN and the watch go on, and the screen says no code was read. With the filter on, the watch runs in the
     * filter's service (`WatchOwner.FILTER`), so that is the service looked at.
     */
    @Test
    fun killing_scan_process_mid_scan_keeps_protection_up() {
        val before = runBlocking { graph.settings.stored.first() }
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        ui.flow("the app in front") { ui.openChecker() }
        try {
            graph.filter.start()
            runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = true) } }
            E2e.waitUntil("filter active, files watched", PROTECTION_MS, diagnose = ::protection) { protects() }
            val pid = openCapture()
            E2e.declareFault("scan", E2e.FaultKind.KILL, 1, "killing_scan_process_mid_scan")
            Process.killProcess(pid)
            E2e.waitUntil(":scan gone", CheckUi.STEP_MS) { pid !in scanPids() }
            val texts = ui.awaitAnswer()
            ui.assertNoResult(texts, R.string.check_qr_not_read)
            SystemClock.sleep(AFTER_KILL_MS)
            assertTrue("the protection went on: ${protection()}", protects())
            assertTrue("in the same process", "MainActivity" in E2e.resumedActivities())
            passed("main pid ${Process.myPid()} as before, ${protection()}")
        } finally {
            graph.filter.stop()
            runBlocking {
                graph.settings.update {
                    it.copy(filesEnabled = before.filesEnabled, realtimeWatch = before.realtimeWatch)
                }
            }
        }
    }

    /**
     * Another app has the camera first. Android may take it from that app for the one on top (it ranks them by
     * priority), and then the capture simply works: which one happened is logged. The camera that cannot be opened is
     * then made certain with the camera service's own shell command (this app's uid counted as idle, so it is refused):
     * the fallback sentence, and no result in either case.
     */
    @Test
    fun camera_held_by_another_app_falls_back_to_picker() {
        phase(GRANTED)
        assumeTrue("a row with a camera", camera() != NO_CAMERA)
        val pid = Process.myPid()
        instrumentation.uiAutomation.grantRuntimePermission(CheckEndToEndTest.TEST_PACKAGE, Manifest.permission.CAMERA)
        E2e.wakeAndUnlock()
        E2e.shell("am start -W -n $HOLDER")
        E2e.waitUntil("the other app has the camera", CheckUi.STEP_MS, diagnose = { cameraDump() }) {
            cameraClients(CheckEndToEndTest.TEST_PACKAGE) > 0
        }
        val outcome =
            ui.flow("the scan while another app has the camera") {
                ui.openChecker()
                ui.click(R.string.check_qr_scan)
                SystemClock.sleep(HELD_MS)
                if (CAPTURE in E2e.resumedActivities()) {
                    E2e.shell("input keyevent KEYCODE_BACK")
                    ui.assertNoResult(ui.awaitAnswer(), R.string.check_qr_not_read)
                    "taken_from_the_other_app"
                } else {
                    assertFellBack(R.string.check_qr_camera_failed)
                    "camera_failed"
                }
            }
        val refused = E2e.shellWithErrors("cmd media.camera set-uid-state ${context.packageName} idle").trim()
        try {
            ui.flow("the scan with the camera refused") {
                ui.openChecker()
                ui.click(R.string.check_qr_scan)
                assertFellBack(R.string.check_qr_camera_failed)
            }
        } finally {
            E2e.shell("cmd media.camera reset-uid-state ${context.packageName}")
        }
        assertEquals("the main process", pid, Process.myPid())
        passed("held_outcome=$outcome, then refused «$refused»: the fallback sentence")
    }

    /** A scan cancelled leaves the app's caches, files and own folder in the shared storage as they were. */
    @Test
    fun live_scan_leaves_no_file_behind() {
        phase(GRANTED)
        assumeTrue("a row with a camera", camera() != NO_CAMERA)
        ui.flow("the checker open") { ui.openChecker() }
        SystemClock.sleep(CheckUi.SETTLE_MS)
        val before = filesOfTheApp()
        openCapture()
        SystemClock.sleep(HELD_MS)
        E2e.shell("input keyevent KEYCODE_BACK")
        ui.assertNoResult(ui.awaitAnswer(), R.string.check_qr_not_read)
        assertEquals("the files of the app", before, filesOfTheApp())
        passed("${before.size} files as they were")
    }

    /** Home with the capture on top: within 2 s the camera service lists no client of the app. */
    @Test
    fun camera_is_released_when_capture_leaves_the_screen() {
        openCapture()
        // The control: the reading does see the app while it has the camera.
        E2e.waitUntil("the camera in use", CheckUi.STEP_MS, diagnose = ::cameraDump) { cameraClients() > 0 }
        E2e.shell("input keyevent KEYCODE_HOME")
        val start = SystemClock.elapsedRealtime()
        E2e.waitUntil("the camera released", RELEASE_MS, pollMs = 50, diagnose = ::cameraDump) { cameraClients() == 0 }
        passed("released_ms=${SystemClock.elapsedRealtime() - start}")
    }

    /**
     * One try, not required: the made-up poster of the 37.0 row's virtual scene read by the live scan gives «Peligro».
     * It logs `virtual_scene_qr=read|not_read` and never fails: the camera of that scene may not even see the poster.
     */
    @Test
    @Suppress("TooGenericExceptionCaught") // Whatever stops the try is «not read», with its reason in the log.
    fun virtual_scene_qr_attempt() {
        phase(GRANTED)
        assumeTrue("the row with the virtual scene", camera() == VIRTUAL_SCENE)
        val outcome =
            try {
                lists.install()
                openCapture()
                val danger = ui.string(R.string.check_level_danger)
                if (danger == ui.heading(ui.awaitAnswer(SCENE_MS))) "read" else "not_read"
            } catch (e: Throwable) {
                E2e.log("$TEST virtual scene: ${e.javaClass.simpleName}")
                "not_read"
            }
        passed("virtual_scene_qr=$outcome")
    }

    // ---- steps ----

    private fun phase(wanted: String) {
        val now = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)
        assumeTrue("CI's run `-e $PHASE_ARGUMENT $wanted` only", now == wanted)
    }

    private fun camera(): String = argument("e2eCamera", "the camera of this emulator")

    /** The checker opened, «Escanear QR» tapped with the permission granted, and the capture on top: `:scan`'s pid. */
    private fun openCapture(): Int {
        phase(GRANTED)
        assumeTrue("a row with a camera", camera() != NO_CAMERA)
        assertEquals(
            "`pm grant ${context.packageName} ${Manifest.permission.CAMERA}` first",
            PackageManager.PERMISSION_GRANTED,
            context.checkSelfPermission(Manifest.permission.CAMERA),
        )
        ui.flow("the capture on top") {
            ui.openChecker()
            ui.click(R.string.check_qr_scan)
            E2e.waitUntil("the capture on top", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
                CAPTURE in E2e.resumedActivities()
            }
        }
        return scanPids().single()
    }

    private fun scanPids(): List<Int> =
        E2e
            .shell("ps -A -o PID,NAME")
            .lineSequence()
            .map { it.trim().split(Regex("\\s+")) }
            .filter { it.size == 2 && it[1] == "${context.packageName}:scan" }
            .map { it[0].toInt() }
            .toList()

    /** Taps «Escanear QR»; where Android asks to explain first (an earlier refusal), the explanation is accepted. */
    private fun tapScan() {
        ui.click(R.string.check_qr_scan)
        val go = ui.string(R.string.check_camera_rationale_continue)
        if (ui.nodes().any { it.text == go }) ui.click(R.string.check_camera_rationale_continue)
    }

    /** The fallback [sentence], no level, and the button that chooses an image. */
    private fun assertFellBack(sentence: Int) {
        ui.assertNoResult(ui.awaitAnswer(), sentence)
        assertTrue("the image button", ui.shows(R.string.check_pick_image))
    }

    /** A share of another app checked, [cover] put over it, and the thumbnail of its task. */
    private fun overAShare(cover: () -> Unit): RecentsThumbnail.Look {
        val places = mutableListOf<Rect>()
        ui.flow("something over a share") {
            E2e.wakeAndUnlock()
            E2e.shell(
                "am start -W --activity-clear-task --activity-new-task " +
                    "--es ${ForeignAppActivity.EXTRA_TEXT} ${CheckEndToEndTest.LISTED} " +
                    "--es ${ForeignAppActivity.EXTRA_SHARE_TO} ${CheckEndToEndTest.SHARE} " +
                    "-n ${CheckEndToEndTest.FOREIGN}",
            )
            ui.awaitAnswer()
            ui.toTop()
            places.clear()
            cover()
        }
        // The texts of the entry cannot be asked for under another window: the band of the screen above the first text
        // of the window on top is looked at (the entry's title is there), but for the status bar.
        val task = RecentsThumbnail.taskOf(ShareActivity::class.java.simpleName)
        val first = ui.nodes().filter { !it.text.isNullOrBlank() }.minOfOrNull { it.bounds.top }
        places += above(first ?: 0)
        return RecentsThumbnail.take(task, places).also { E2e.shell("input keyevent KEYCODE_HOME") }
    }

    /** The band of the screen from the status bar to [limit]; none if it is too thin to hold a text. */
    private fun above(limit: Int): List<Rect> {
        val metrics = context.resources.displayMetrics
        val top = (STATUS_BAR_DP * metrics.density).toInt()
        val bottom = limit - 1
        return if (bottom - top > MIN_BAND) listOf(Rect(0, top, metrics.widthPixels, bottom)) else emptyList()
    }

    private fun protects(): Boolean {
        val watch = graph.fileWatch
        return graph.filterStatus.state.value is FilterState.Active &&
            vpnUp() &&
            watch.owner.value == WatchOwner.FILTER &&
            watch.mode.value == WatchMode.REALTIME
    }

    private fun protection(): String =
        "filter=${graph.filterStatus.state.value} vpn=${vpnUp()} watch=${graph.fileWatch.owner.value}/" +
            "${graph.fileWatch.mode.value}"

    @Suppress("DEPRECATION") // Every network now, not a callback: a reading at this moment.
    private fun vpnUp(): Boolean {
        val networks = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
        return networks.allNetworks.any { network ->
            networks.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    /** What [command] says of a process of the app: as the app (`run-as`), else as root; fails if neither can read. */
    private fun ofProcess(
        command: String,
        read: (String) -> Boolean,
    ): String {
        val tries = listOf("run-as ${context.packageName} $command", "su 0 $command").map(E2e::shellWithErrors)
        return checkNotNull(tries.firstOrNull(read)) { "`$command` not readable: ${tries.map { it.take(DUMP_LINES) }}" }
    }

    /** Clients of [owner] the camera service lists as active (its log of past connections does not match). */
    private fun cameraClients(owner: String = context.packageName): Int =
        Regex("Client Package Name: ${Regex.escape(owner)}(?![.\\w])", RegexOption.IGNORE_CASE)
            .findAll(E2e.shell("dumpsys media.camera"))
            .count()

    private fun cameraDump(): String =
        E2e
            .shell("dumpsys media.camera")
            .lineSequence()
            .filter { "lient" in it }
            .take(DUMP_LINES)
            .joinToString("\n")

    private fun filesOfTheApp(): Map<String, Long> =
        listOfNotNull(context.cacheDir, context.filesDir, context.externalCacheDir, context.getExternalFilesDir(null))
            .flatMap { root ->
                root
                    .walkTopDown()
                    .filter(File::isFile)
                    .map { it.path to it.length() }
                    .toList()
            }.toMap()

    private fun passed(detail: String) {
        E2e.log("$TEST passed ${testName.methodName}: $detail${ui.note()} (API ${Build.VERSION.SDK_INT})")
    }

    private companion object {
        const val TEST = "LiveScanEndToEndTest"
        const val PHASE_ARGUMENT = "e2eCameraPhase"
        const val ASK = "ask"
        const val FIXED = "fixed"
        const val GRANTED = "granted"
        const val NO_CAMERA = "none"
        const val VIRTUAL_SCENE = "virtualscene"
        const val CAPTURE = "ScanCaptureActivity"
        const val HOLDER = "${CheckEndToEndTest.TEST_PACKAGE}/io.github.egt17baa.egtkorin.check.CameraHolderActivity"
        const val NO_DIALOG_MS = 4_000L
        const val HELD_MS = 4_000L
        const val RELEASE_MS = 2_000L
        const val SCENE_MS = 25_000L
        const val PROTECTION_MS = 60_000L
        const val AFTER_KILL_MS = 3_000L
        const val DUMP_LINES = 40
        const val STATUS_BAR_DP = 60
        const val MIN_BAND = 40
        val DENY_IDS = listOf("permission_deny_button", "permission_deny_and_dont_ask_again_button")
        val DENY_TEXT = Regex("(don.t allow|no permitir)", RegexOption.IGNORE_CASE)
        val OWN_FILES = Regex(".*/(databases|files|no_backup|shared_prefs)/.*")
    }
}
