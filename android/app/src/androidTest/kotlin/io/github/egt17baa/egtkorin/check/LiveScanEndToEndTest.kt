// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.Manifest
import android.app.Instrumentation
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import android.system.OsConstants
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.files.WatchOwner
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import io.github.egt17baa.egtkorin.scan.zxing.ScanCaptureActivity
import io.github.egt17baa.egtkorin.ui.check.CheckView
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
import java.io.RandomAccessFile
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/**
 * «Escanear QR» with the camera, end to end (Plan 5c Task 24 Step 1c): the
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
     * Task 23's emulator rows N1: what the recents thumbnail keeps of the other app's task when the permission dialog,
     * the photo picker or an app chosen for the text selected in the field is over the entry (Android then takes the
     * image of the task, whose top is not the entry), and of the app's own task with that dialog over its checker.
     * Logged (`recents_thumbnail case=…`) with a control of its own; a «yes» fails, whatever the control says, and an
     * «unread» too. On the row without a camera too: it has `camera.any`, so the button is there and asks; without the
     * dialog it fails. The picker and the app are then measured again without the flag, as in the next case: with it
     * «no» and without it «yes» is what proves the cover, and Android 16 is the version where that is expected of the
     * picker. The app ([ReaderActivity]) lets this screen be seen under it: one that hides it would leave nothing to
     * measure.
     */
    @Test
    fun recents_thumbnail_with_something_over_an_entry() {
        phase(ASK)
        val looks = LinkedHashMap<String, ThumbnailLook>()
        val control = ForeignApp.controlLook(ui, "something_over")
        val askForTheCamera = {
            tapScan()
            assertTrue("no permission dialog\n${ui.diagnostics()}", ui.permissionDialogShown(CheckUi.STEP_MS))
        }
        looks["permission_dialog_over_share"] = overAShare(cover = askForTheCamera)
        looks["permission_dialog_over_own_checker"] =
            somethingOver(MAIN, askForTheCamera) {
                ui.openChecker()
                ui.check(CheckEndToEndTest.LISTED)
            }
        looks["photo_picker_over_share"] =
            overAShare {
                ui.click(R.string.check_pick_image)
                awaitPicker()
            }
        looks[READER_CASE] =
            overAShare(::frameAtTheTop) {
                chooseTheReader()
                awaitTheReader()
            }
        val judged = RecentsThumbnail.log(control, looks)
        val picker = RecentsThumbnail.Uncovered("photo_picker_over_share", pickerUncovered(), PICKER_SHOWN_IN)
        RecentsThumbnail.logUncovered(picker)
        val reader = RecentsThumbnail.Uncovered(READER_CASE, readerUncovered())
        RecentsThumbnail.logUncovered(reader)
        RecentsThumbnail.assertNothingSeen(judged)
        RecentsThumbnail.assertCoverWasThere(picker, reader)
        passed("measured ${looks.keys}")
    }

    /**
     * Home as soon as the tap on «Escanear QR», with the permission given, has launched the capture over a shared text:
     * the capture is on top of the task and has no window yet. So that this is certain, `:scan` is started by an
     * earlier scan and then stopped (SIGSTOP) until the image is read: it cannot make a window. It is stopped just
     * before the tap, with the share already on the screen: Android kills a process of the background that it cannot
     * freeze, and one that is stopped does not answer it. Android is expected to
     * draw no starting window for a process that runs (not measured). The launch is told from inside this process
     * ([CaptureLaunch]), which gives the flag no more time than the app gave it. [TAPS] times in a row, because the
     * image depends on what Android had applied by then, and one «no» could be luck. Logged and judged as the case
     * above; a run where the capture was not launched and on top before Home, or `:scan` was not stopped all the time,
     * measured nothing: «unread», unless a text is seen. Each run shares a text of its own.
     *
     * Then the same with the flag taken off right after the tap, while the app waits for its frames, so it launches the
     * capture with no cover (`recents_thumbnail_uncovered`; each try also in `recents_uncovered_try`): up to [TAPS]
     * times, until the first «yes». One is enough: it shows that this scene can keep the text on this version, so that
     * the «no» of the cases is the cover's. Without one it is a warning, not a red: on that version the «no» of the
     * cases proves nothing about the cover. With no flag there to take off, the tap did not cover the screen, and that
     * is a red. So is a step of it that fails, with the cases already logged.
     */
    @Test
    fun recents_thumbnail_right_after_the_scan_tap() {
        phase(GRANTED)
        val looks = LinkedHashMap<String, ThumbnailLook>()
        for (tap in 1..TAPS) {
            looks["home_after_the_scan_tap_over_share_$tap"] = homeRightAfterTheScanTap("$TAP_TEXT-$tap")
            // Opening the other app again clears the task the capture was left in.
            ForeignApp.open(ui, CheckEndToEndTest.LISTED, share = false)
        }
        val control = ForeignApp.controlLook(ui, "after_the_scan_tap")
        val judged = RecentsThumbnail.log(control, looks)
        val look =
            ThumbnailLook.untilSeen(TAPS) { tap ->
                val tried = homeRightAfterTheScanTap("$TAP_TEXT-sin-$tap", uncover = true)
                E2e.log("recents_uncovered_try case=home_after_the_scan_tap_$tap $tried")
                // Leaves no capture behind for the next one.
                ForeignApp.open(ui, CheckEndToEndTest.LISTED, share = false)
                tried
            }
        val shownIn = Build.VERSION.SDK_INT.takeIf { it in TAP_SHOWN_IN }
        val uncovered = RecentsThumbnail.Uncovered("home_after_the_scan_tap", look, shownIn)
        RecentsThumbnail.logUncovered(uncovered)
        RecentsThumbnail.assertNothingSeen(judged)
        RecentsThumbnail.assertCoverWasThere(uncovered)
        passed("measured $TAPS times with :scan stopped")
    }

    // ---- the row without a camera ----

    /**
     * No camera: either the button is not there, or its tap ends in the fallback sentence of a camera that cannot be
     * opened, which offers the image (`NoCamera` too). Never a result. Which of the two is logged.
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
        E2e.waitUntil("the camera opened by the capture (for review if not)", CheckUi.STEP_MS, diagnose = {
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
        assertEquals("files of the app open in :scan", emptyList<String>(), ownFilesOpenIn(pid))
        // The control: the same reading finds the open database in this process, which has the graph.
        runBlocking { graph.db.fileScans().all() }
        assertTrue("the reading finds an open database", ownFilesOpenIn(Process.myPid()).any { "/databases/" in it })

        val places =
            RandomAccessFile(context.applicationInfo.sourceDir, "r").use { LibraryMappings.placesIn(it, ENGINE) }
        assertTrue("$ENGINE is in the APK", places.isNotEmpty())
        val maps = ofProcess("cat /proc/$pid/maps") { "/base.apk" in it }
        val loaded = LibraryMappings.codeOf(ENGINE, places, maps)
        assertEquals("the engine's code is loaded in :scan", emptyList<String>(), loaded)
        // The control: the same reading finds the engine's code in this process, which loaded it.
        val own = ofProcess("cat /proc/${Process.myPid()}/maps") { ".so" in it }
        val mine = LibraryMappings.codeOf(ENGINE, places, own)
        assertTrue("the reading finds the engine where it is loaded", mine.isNotEmpty())

        val services = E2e.shellWithErrors("dumpsys activity services ${context.packageName}")
        assertTrue("the services were not read: $services", "ACTIVITY MANAGER SERVICES" in services)
        val inScan =
            services.lineSequence().map { it.trim() }.filter { line ->
                (line.startsWith("app=") || line.startsWith("processName=")) && "${context.packageName}:scan" in line
            }
        assertEquals("services in :scan", emptyList<String>(), inScan.toList())
        passed("no file of the app's data and no code of the engine (${mine.size} mappings of it in the main process)")
    }

    /**
     * `:scan` killed (declared) while it scans, with the filter on and the files watched. Android opens the capture
     * again in a new process (`stateNotNeeded`): the main process, the filter, the VPN and the watch
     * go on, nothing reached the checker from the dead process, and leaving the new capture says no code was read. With
     * the filter on, the watch runs in the filter's service (`WatchOwner.FILTER`), so that is the service looked at.
     */
    @Test
    fun killing_scan_process_mid_scan_keeps_protection_up() {
        phase(GRANTED)
        assumeTrue("a row with a camera", camera() != NO_CAMERA)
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
            E2e.waitUntil("a new :scan with the capture on top", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
                scanPids().any { it != pid } && pid !in scanPids() && CAPTURE in E2e.resumedActivities()
            }
            val again = scanPids().single()
            SystemClock.sleep(AFTER_KILL_MS)
            assertTrue("the protection went on: ${protection()}", protects())
            assertEquals("nothing reached the checker from the dead process", null to false, ui.checkerView())
            E2e.shell("input keyevent KEYCODE_BACK")
            ui.assertNoResult(ui.awaitAnswer(), R.string.check_qr_not_read)
            // The control: the same reading does see what the capture gave the checker when it was left.
            assertEquals(CheckView.LiveNotRead(LiveQrResult.Cancelled) to false, ui.checkerView())
            assertTrue("in the same process", "MainActivity" in E2e.resumedActivities())
            assertTrue("and still protected: ${protection()}", protects())
            passed("main pid ${Process.myPid()} as before, :scan $pid then $again, ${protection()}")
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
        val scan =
            runCatching {
                E2e.waitUntil("the other app has the camera", CheckUi.STEP_MS, diagnose = ::cameraDump) {
                    cameraClients(CheckEndToEndTest.TEST_PACKAGE) > 0
                }
                ui.flow("the scan while another app has the camera") { scanAgainstTheHolder() }
            }
        val end = runCatching { finishHolder() }
        // The first failure is the one told; one of the clean-up goes with it.
        val outcome = scan.onFailure { first -> end.exceptionOrNull()?.let(first::addSuppressed) }.getOrThrow()
        end.getOrThrow()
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

    /** Taps «Escanear QR» and waits for either end: the capture with the camera, or back with the fallback sentence. */
    private fun scanAgainstTheHolder(): String {
        val failed = ui.string(R.string.check_qr_camera_failed)
        ui.openChecker()
        ui.click(R.string.check_qr_scan)
        var scanning = false
        E2e.waitUntil("the camera or its fallback sentence", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
            scanning = CAPTURE in E2e.resumedActivities() && cameraClients() > 0
            scanning || (CAPTURE !in E2e.resumedActivities() && failed in ui.texts())
        }
        if (scanning) {
            SystemClock.sleep(CheckUi.SETTLE_MS)
            if (CAPTURE in E2e.resumedActivities()) E2e.shell("input keyevent KEYCODE_BACK")
        }
        // Taken and then lost again is a camera that failed too: with its own sentence.
        if (failed in ui.awaitAnswer()) {
            assertFellBack(R.string.check_qr_camera_failed)
            return if (scanning) "taken_then_failed" else "camera_failed"
        }
        ui.assertNoResult(ui.awaitAnswer(), R.string.check_qr_not_read)
        return "taken_from_the_other_app"
    }

    /**
     * Ends the other app's activity, so the next test finds the camera free. Without `-W`, which could wait for an
     * activity that ends as it resumes: gone from its task is what tells that it ended.
     */
    private fun finishHolder() {
        E2e.shell("am start --activity-single-top --ez ${CameraHolderActivity.EXTRA_FINISH} true -n $HOLDER")
        E2e.waitUntil("the other app's activity ended", CheckUi.STEP_MS) {
            val tasks = E2e.shellWithErrors("dumpsys activity activities")
            "ACTIVITY MANAGER ACTIVITIES" in tasks && !HOLDER_IN_A_TASK.containsMatchIn(tasks)
        }
        E2e.waitUntil("the other app gave the camera back", CheckUi.STEP_MS, diagnose = ::cameraDump) {
            cameraClients(CheckEndToEndTest.TEST_PACKAGE) == 0
        }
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

    /**
     * Home with the capture on top: within 2 s the camera service lists no client of the app. Past that it fails, but
     * it is watched up to [LATE_MS] to tell a slow emulator from a camera that is not released: `held_ms` is the last
     * time it was seen in use, `released_ms` the first time it was seen free, `key_ms` how long the key itself took.
     */
    @Test
    fun camera_is_released_when_capture_leaves_the_screen() {
        openCapture()
        // The control: the reading does see the app while it has the camera.
        E2e.waitUntil("the camera in use", CheckUi.STEP_MS, diagnose = ::cameraDump) { cameraClients() > 0 }
        val start = SystemClock.elapsedRealtime()
        E2e.shell("input keyevent KEYCODE_HOME")
        val key = SystemClock.elapsedRealtime() - start
        var held = 0L
        E2e.waitUntil("the camera released (still held: not a slow emulator)", LATE_MS, 50, ::cameraDump) {
            val asked = SystemClock.elapsedRealtime() - start
            val free = cameraClients() == 0
            if (!free) held = asked
            free
        }
        val took = SystemClock.elapsedRealtime() - start
        val times = "key_ms=$key held_ms=$held released_ms=$took"
        E2e.log("$TEST camera $times")
        assertTrue("released, but late: $times, bound $RELEASE_MS", took <= RELEASE_MS)
        passed("within $RELEASE_MS ms")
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

    /** The files under the app's own data that process [pid] has open. */
    private fun ownFilesOpenIn(pid: Int): List<String> =
        ofProcess("ls -l /proc/$pid/fd") { "->" in it }
            .lineSequence()
            .filter { "->" in it }
            .map { it.substringAfter("->").trim() }
            .filter { OWN_FILES.matches(it) && context.packageName in it }
            .toList()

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

    /** A share of another app checked, [cover] put over it, and the thumbnail of its task against that screen. */
    private fun overAShare(
        frame: () -> RecentsThumbnail.Frame? = ::frameWithButtons,
        cover: () -> Unit,
    ): ThumbnailLook = somethingOver(SHARE, cover, frame) { openAShare() }

    private fun openAShare(text: String = CheckEndToEndTest.LISTED) {
        ForeignApp.open(ui, text, share = true)
        ui.awaitAnswer()
    }

    /** The checker opened in [activity] with an answer ([open]), [cover] put over it, and its task's thumbnail. */
    private fun somethingOver(
        activity: String,
        cover: () -> Unit,
        frameOf: () -> RecentsThumbnail.Frame? = ::frameWithButtons,
        open: () -> Unit,
    ): ThumbnailLook {
        var frame: RecentsThumbnail.Frame? = null
        ui.flow("something over $activity") {
            open()
            frame = frameOf()
            if (frame != null) cover()
        }
        val before = frame ?: return ThumbnailLook(null, BUTTONS_APART)
        return RecentsThumbnail.take(RecentsThumbnail.taskOf(activity), before)
    }

    private fun awaitPicker() =
        E2e.waitUntil("the photo picker", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
            ui.activePackage() != context.packageName && ui.activePackage().isNotEmpty()
        }

    /** The picker over a share, without the flag that the tap put: taken off at once, before the picker is launched. */
    private fun pickerUncovered(): ThumbnailLook {
        var flagWasOn: Boolean? = null
        val look =
            overAShare {
                val button = ui.nodes().firstOrNull { it.text == ui.string(R.string.check_pick_image) }
                assertTrue("the image button took no click", button?.let(ui::clickNow) == true)
                flagWasOn = uncoverShare()
                awaitPicker()
            }
        return look.uncovered(checkNotNull(flagWasOn) { "the image button was not tapped: $look" }, null)
    }

    /** As [pickerUncovered], with the app chosen for the selected text. */
    private fun readerUncovered(): ThumbnailLook {
        var flagWasOn: Boolean? = null
        val look =
            overAShare(::frameAtTheTop) {
                chooseTheReader()
                flagWasOn = uncoverShare()
                awaitTheReader()
            }
        return look.uncovered(checkNotNull(flagWasOn) { "the other app was not chosen: $look" }, null)
    }

    /** All the text of the share's field selected, and [ReaderActivity] chosen in the toolbar Android shows for it. */
    private fun chooseTheReader() {
        val toolbar = onMain { SelectionToolbar(shares(Stage.RESUMED).single().window) }
        val field = ui.find("the checker's text field") { it.info.isEditable }
        val all = Bundle()
        all.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0)
        all.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, CheckEndToEndTest.LISTED.length)
        assertTrue("selected", field.info.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, all))
        E2e.waitUntil("«$READER» for the selection", CheckUi.STEP_MS, diagnose = {
            "offered: ${onMain(toolbar::offered)}; ${ui.diagnostics()}"
        }) { READER in onMain(toolbar::offered) }
        assertTrue("«$READER» taken", onMain { toolbar.choose(READER) })
    }

    /** By its own word too: the other app of the tests, under the share, is of the same package. */
    private fun awaitTheReader() =
        E2e.waitUntil("the other app over the share", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
            ui.activePackage() == CheckEndToEndTest.TEST_PACKAGE && ui.nodes().any { it.text == READER_WORD }
        }

    /** The screen as it is from its start, where the text field is. */
    private fun frameAtTheTop(): RecentsThumbnail.Frame {
        ui.toTop()
        return RecentsThumbnail.frame(ui)
    }

    /** The screen as it is with its two buttons on it at once, or null: a later click would scroll it otherwise. */
    private fun frameWithButtons(): RecentsThumbnail.Frame? {
        val buttons = setOf(ui.string(R.string.check_pick_image), ui.string(R.string.check_qr_scan))
        // The answer was read to its end: back up, where the buttons are.
        ui.toTop()
        buttons.forEach { button -> ui.find("the button «$button»") { it.text == button } }
        return if (ui.nodes().mapNotNull { it.text }.containsAll(buttons)) RecentsThumbnail.frame(ui) else null
    }

    /** `FLAG_SECURE` taken off the share's window; whether it was there. */
    private fun uncoverShare(): Boolean {
        val flag = WindowManager.LayoutParams.FLAG_SECURE
        return onMain {
            val windows = shares(Stage.RESUMED, Stage.PAUSED, Stage.STOPPED).map { it.window }
            val was = windows.any { it.attributes.flags and flag != 0 }
            windows.forEach { it.clearFlags(flag) }
            was
        }
    }

    /** The screens of a share in any of [stages]; on the main thread. */
    private fun shares(vararg stages: Stage): List<ShareActivity> =
        stages
            .flatMap(ActivityLifecycleMonitorRegistry.getInstance()::getActivitiesInStage)
            .filterIsInstance<ShareActivity>()

    private fun <T> onMain(block: () -> T): T {
        val task = FutureTask(block)
        instrumentation.runOnMainSync(task)
        return task.get()
    }

    /**
     * The capture launched from [share], told from inside this process, where the app runs too. The monitor counts the
     * call as it is made, before Android gets it; [share] is paused when Android has put what was launched on top of
     * it. Only the two in that order are a launch: a pause for another reason has no call before it. Made before
     * the tap; [remove] after the image.
     */
    private inner class CaptureLaunch(
        private val share: ShareActivity,
    ) {
        private val calls = Instrumentation.ActivityMonitor(ScanCaptureActivity::class.java.name, null, false)
        private val paused = CountDownLatch(1)

        @Volatile
        private var calledBeforeThePause = false
        private val observer =
            LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_PAUSE && paused.count > 0) {
                    calledBeforeThePause = calls.hits > 0
                    paused.countDown()
                }
            }

        init {
            instrumentation.addMonitor(calls)
            onMain { share.lifecycle.addObserver(observer) }
        }

        /** Not called yet: what was done until now was done before the launch. */
        fun isStillToCome(): Boolean = calls.hits == 0

        /** Waits for the pause; whether the capture was launched, and is on top since then. */
        fun awaitOnTop(): Boolean = paused.await(LAUNCH_MS, TimeUnit.MILLISECONDS) && calledBeforeThePause

        fun remove() {
            instrumentation.removeMonitor(calls)
            onMain { share.lifecycle.removeObserver(observer) }
        }
    }

    /**
     * The thumbnail of the task of a share of [text], Home pressed as soon as the tap has launched the capture, with a
     * `:scan` that cannot go on; with [uncover], the flag that the tap put is taken off at once, before the capture is
     * launched if this process is quick enough: `flag_off_before_the_launch` says whether it was.
     */
    private fun homeRightAfterTheScanTap(
        text: String,
        uncover: Boolean = false,
    ): ThumbnailLook {
        val scan = idleScan()
        try {
            var frame: RecentsThumbnail.Frame? = null
            var button: ScreenNode? = null
            ui.flow("a share with its answer") {
                openAShare(text)
                frame = frameWithButtons()
                button = ui.nodes().firstOrNull { it.text == ui.string(R.string.check_qr_scan) }
            }
            val before = frame ?: return ThumbnailLook(null, BUTTONS_APART)
            val task = RecentsThumbnail.taskOf(SHARE)
            val share = onMain { shares(Stage.RESUMED).single() }
            val launch = CaptureLaunch(share)
            var tapped = false
            var launched = false
            var flagWasOn = false
            var inTime = false
            val look =
                try {
                    RecentsThumbnail.take(task, before) {
                        stop(scan)
                        tapped = button?.let(ui::clickNow) == true
                        if (uncover) {
                            flagWasOn = uncoverShare()
                            inTime = launch.isStillToCome()
                        }
                        launched = tapped && launch.awaitOnTop()
                    }
                } finally {
                    launch.remove()
                }
            val over = RecentsThumbnail.taskOf(CAPTURE)
            val state = stateOf(scan)
            val heldBack = launched && over == task && state == STOPPED
            val told =
                "why=capture_not_held_back tapped=$tapped launched=$launched task=$task capture_in=$over " +
                    "scan=$state"
            val why = told.takeUnless { heldBack }
            if (uncover) {
                E2e.log("recents_uncovered_order flag_off_before_the_launch=$inTime")
                assertTrue("the scan button took no click: $look", tapped)
            }
            // With nothing launched the app has taken its flag off already: that is no tap without a cover.
            return if (uncover) look.uncovered(flagWasOn || !launched, why) else look.unless(why)
        } finally {
            Process.sendSignal(scan, OsConstants.SIGCONT)
        }
    }

    /** `:scan` alive with nothing to do, after a scan that was left (or ended by itself without a camera): its pid. */
    private fun idleScan(): Int {
        ui.flow("a first scan") {
            ui.openChecker()
            ui.click(R.string.check_qr_scan)
            if (camera() != NO_CAMERA) {
                E2e.waitUntil("the capture on top", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
                    CAPTURE in E2e.resumedActivities()
                }
                E2e.shell("input keyevent KEYCODE_BACK")
            }
            ui.awaitAnswer()
        }
        // Its end needs `:scan`, and the only capture in a task must be the next one.
        E2e.waitUntil("the first capture gone", CheckUi.STEP_MS) { RecentsThumbnail.taskOf(CAPTURE) == null }
        return scanPids().single()
    }

    /**
     * Stops [pid] until it gets a SIGCONT. One that Android has frozen cannot stop yet and keeps the signal pending: it
     * stops when it is thawed, before it runs anything of its own. So either is enough before the tap; after it, only
     * [STOPPED] is.
     */
    private fun stop(pid: Int) {
        Process.sendSignal(pid, OsConstants.SIGSTOP)
        E2e.waitUntil(":scan stopped", CheckUi.STEP_MS, diagnose = { "state=${stateOf(pid)}" }) {
            stateOf(pid) == STOPPED || stopIsPending(pid)
        }
    }

    /** Whether a SIGSTOP waits for the whole process [pid], of this same app; false if there is no such process. */
    private fun stopIsPending(pid: Int): Boolean {
        val status = runCatching { File("/proc/$pid/status").readLines() }.getOrDefault(emptyList())
        val pending = status.firstOrNull { it.startsWith(PENDING) }?.removePrefix(PENDING)?.trim()
        return pending?.toULongOrNull(HEX)?.let { it shr (OsConstants.SIGSTOP - 1) and 1UL } == 1UL
    }

    /** The state letter `ps` gives of process [pid]: [STOPPED] by a signal; empty or a header if there is none. */
    private fun stateOf(pid: Int): String =
        E2e
            .shell("ps -o S -p $pid")
            .trim()
            .lines()
            .last()
            .trim()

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

    /** How many clients of the camera [owner] is; a service that does not answer is a failure, not «none». */
    private fun cameraClients(owner: String = context.packageName): Int {
        val dump = E2e.shellWithErrors("dumpsys media.camera")
        assertTrue("the camera service was not read: $dump", "Service global info" in dump)
        return Regex("Client Package Name: ${Regex.escape(owner)}(?![.\\w])", RegexOption.IGNORE_CASE)
            .findAll(dump)
            .count()
    }

    private fun cameraDump(): String =
        E2e
            .shellWithErrors("dumpsys media.camera")
            .lineSequence()
            .filter { "lient" in it || "[stderr]" in it }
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
        const val ENGINE = "libkorin_jni.so"
        val HOLDER_IN_A_TASK = Regex("Hist +#\\d+: .*CameraHolderActivity")
        const val CAPTURE = "ScanCaptureActivity"
        const val BUTTONS_APART = "why=buttons_not_together"

        /** How many times in a row Home goes out right after the launch of the capture. */
        const val TAPS = 5

        /** What those runs share, each with an end of its own; no other case shares it. */
        const val TAP_TEXT = "https://phishing-ejemplo.test/toque"
        const val READER_CASE = "process_text_app_over_share"

        /** The label of [ReaderActivity] in the test's manifest. */
        const val READER = "Lector e2e"

        /** What [ReaderActivity] shows. */
        const val READER_WORD = "Lector"

        /** Android 16's image showed the text under the picker before the app covered it. */
        const val PICKER_SHOWN_IN = Build.VERSION_CODES.BAKLAVA

        /** Their images showed the text after the scan tap when the app launched the capture at once. */
        val TAP_SHOWN_IN = setOf(Build.VERSION_CODES.VANILLA_ICE_CREAM, Build.VERSION_CODES.BAKLAVA)

        /** The letter of `ps` for a process stopped by a signal. */
        const val STOPPED = "T"

        /** The line of `/proc/<pid>/status` with the signals that wait for a whole process, as a hexadecimal mask. */
        const val PENDING = "ShdPnd:"
        const val HEX = 16
        val SHARE: String = ShareActivity::class.java.simpleName

        /** With its package, as `dumpsys` writes it: other apps have a `MainActivity` too. */
        const val MAIN = "io.github.egt17baa.egtkorin/.MainActivity"
        const val HOLDER = "${CheckEndToEndTest.TEST_PACKAGE}/io.github.egt17baa.egtkorin.check.CameraHolderActivity"

        /** For the capture to be launched: far over the second the app itself waits. */
        const val LAUNCH_MS = 10_000L
        const val NO_DIALOG_MS = 4_000L
        const val HELD_MS = 4_000L
        const val RELEASE_MS = 2_000L
        const val LATE_MS = 20_000L
        const val SCENE_MS = 25_000L
        const val PROTECTION_MS = 60_000L
        const val AFTER_KILL_MS = 3_000L
        const val DUMP_LINES = 40
        val DENY_IDS = listOf("permission_deny_button", "permission_deny_and_dont_ask_again_button")
        val DENY_TEXT = Regex("(don.t allow|no permitir)", RegexOption.IGNORE_CASE)
        val OWN_FILES = Regex(".*/(databases|files|no_backup|shared_prefs)/.*")
    }
}
