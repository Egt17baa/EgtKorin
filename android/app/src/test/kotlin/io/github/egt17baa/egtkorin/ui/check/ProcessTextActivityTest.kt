// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.app.Activity
import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Looper
import android.text.SpannableString
import android.text.Spanned
import android.text.style.URLSpan
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.Refusal
import io.github.egt17baa.egtkorin.files.AndroidDocumentCalls
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.FileSource
import io.github.egt17baa.egtkorin.files.OpenedFile
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.scan.zxing.ScanCaptureActivity
import io.github.egt17baa.egtkorin.ui.files.ImageChoice
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import io.github.egt17baa.egtkorin.ui.files.ShareIntakeTest
import io.github.egt17baa.egtkorin.ui.files.ShareMode
import io.github.egt17baa.egtkorin.ui.files.ShareModeViewModel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import java.io.File
import java.util.Collections

/**
 * «Comprobar con EgtKorin» (Plan 5c Task 23; spec §2.1, §5): the selected text is hostile input, read as plain text,
 * checked off the main thread and shown here; the selection is never replaced (no `setResult`), and no system entry
 * starts the camera or asks for it without a tap on «Escanear QR» (spec §13.5.3). Neither leaves a recents snapshot.
 * A plain `Application` (no app graph): the entry's seams.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class, shadows = [RecentsScreenshotShadow::class])
class ProcessTextActivityTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val fakes = EntryFakes()

    @Before
    fun seams() = fakes.install()

    @After
    fun noSeams() = fakes.uninstall()

    private fun processText(text: CharSequence?): Intent =
        Intent(Intent.ACTION_PROCESS_TEXT).setType("text/plain").apply {
            text?.let { putExtra(Intent.EXTRA_PROCESS_TEXT, it) }
        }

    @Test
    fun process_text_never_sets_a_result() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        // A caller that offers to take a replacement back: it is ignored, always read-only.
        val intent = processText("mira https://ejemplo.test/a").putExtra(Intent.EXTRA_PROCESS_TEXT_READONLY, false)
        val controller = Robolectric.buildActivity(ProcessTextActivity::class.java, intent).setup()
        val activity = controller.get()
        val vm = settled(activity)

        assertEquals(listOf("text:mira https://ejemplo.test/a"), fakes.calls)
        assertTrue(vm.state.value.view is CheckView.Result)
        assertEquals(Activity.RESULT_CANCELED, shadowOf(activity).resultCode)
        assertNull("no text handed back", shadowOf(activity).resultIntent)

        activity.finish()
        assertEquals(Activity.RESULT_CANCELED, shadowOf(activity).resultCode)
        assertNull(shadowOf(activity).resultIntent)
        assertNothingStarted(activity)
    }

    @Test
    fun process_text_reads_charsequence_spans_as_plain_text() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        val shown = "mira https://visible.example/a"
        val spanned = SpannableString(shown)
        spanned.setSpan(URLSpan("https://oculto.example/b"), 0, shown.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)

        assertEquals(shown, ProcessTextIntake.read(processText(spanned)))
        val activity = Robolectric.buildActivity(ProcessTextActivity::class.java, processText(spanned)).setup().get()
        settled(activity)

        assertEquals("only the visible text, never a span's target", listOf("text:$shown"), fakes.calls)
        // What is not a selection's text is nothing: no check, an empty screen.
        val hostile =
            listOf(
                null,
                processText(null),
                processText(""),
                Intent(Intent.ACTION_PROCESS_TEXT).putExtra(Intent.EXTRA_PROCESS_TEXT, 42),
                Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_PROCESS_TEXT, shown),
            )
        for (intent in hostile) assertNull("$intent", ProcessTextIntake.read(intent))
    }

    @Test
    fun process_text_with_hostile_characters_reaches_the_checker_whole() {
        // Review of Task 23, M2: controls, bidi characters and lone surrogates, also inside a spanned selection.
        fakes.textResult = CheckResult.Refused(Refusal.FAILED)
        for (text in ShareIntakeTest.HOSTILE_TEXTS) {
            fakes.calls.clear()
            val spanned = SpannableString(text)
            spanned.setSpan(URLSpan("https://oculto.example/b"), 0, text.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            assertEquals(text, ProcessTextIntake.read(processText(spanned)))

            val controller = Robolectric.buildActivity(ProcessTextActivity::class.java, processText(spanned))
            val activity = controller.setup().get()
            val vm = settled(activity)

            assertEquals(listOf("text:$text"), fakes.calls)
            assertEquals(CheckView.Refused(Refusal.FAILED), vm.state.value.view)
            assertEquals(Activity.RESULT_CANCELED, shadowOf(activity).resultCode)
        }
    }

    @Test
    fun no_system_entry_starts_live_scan() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        fakes.qrResult = doneNow(outcome(CheckLevel.NO_MATCH))
        fakes.read = QrRead.Text("https://ejemplo.test/qr")
        val image = Uri.parse("content://pipes/shared/1")
        val shares =
            listOf(
                Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test/a"),
                Intent(Intent.ACTION_SEND).setType("image/png").putExtra(Intent.EXTRA_STREAM, image),
                Intent(Intent.ACTION_SEND_MULTIPLE)
                    .setType("image/*")
                    .putParcelableArrayListExtra(Intent.EXTRA_STREAM, arrayListOf(image, Uri.parse("content://p/2"))),
                // Hostile: an explicit component, a selector and extras that name the camera's screen.
                Intent(Intent.ACTION_SEND)
                    .setType("text/plain")
                    .putExtra(Intent.EXTRA_TEXT, "WIFI:T:WPA;S:casa;P:secreta;;")
                    .putExtra(Intent.EXTRA_INTENT, Intent(context, ScanCaptureActivity::class.java))
                    .apply {
                        selector = Intent().setComponent(ComponentName(context, ScanCaptureActivity::class.java))
                    },
            )
        ShareActivity.overrides = ShareActivity.Overrides(scans = EntryFakes::noScans, readable = { false })
        try {
            for (intent in shares) {
                val activity = Robolectric.buildActivity(ShareActivity::class.java, intent).setup().get()
                // One image: the screen asks; «Leer el QR» reads the image's QR in `:analyzer`, never the camera.
                val mode = ViewModelProvider(activity)[ShareModeViewModel::class.java].mode
                (mode.value as? ShareMode.AskImage)?.let { activity.chooseForImage(it.uri, ImageChoice.READ_QR) }
                shadowOf(Looper.getMainLooper()).idle()
                assertNothingStarted(activity)
            }
        } finally {
            ShareActivity.overrides = null
        }
        val wifi = processText("WIFI:T:WPA;S:casa;P:secreta;;").putExtra(Intent.EXTRA_PROCESS_TEXT_READONLY, false)
        val activity = Robolectric.buildActivity(ProcessTextActivity::class.java, wifi).setup().get()
        settled(activity)
        assertNothingStarted(activity)
        assertTrue(fakes.calls.toString(), fakes.calls.any { it.startsWith("read:") })
    }

    @Test
    fun entries_leave_no_recents_snapshot() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        val selected = Robolectric.buildActivity(ProcessTextActivity::class.java, processText("https://ejemplo.test"))
        assertEquals(false, recentsScreenshotOf(selected.setup().get()))
        ShareActivity.overrides = ShareActivity.Overrides(scans = EntryFakes::noScans, readable = { false })
        try {
            val send = { type: String -> Intent(Intent.ACTION_SEND).setType(type) }
            val shares =
                listOf(
                    send("text/plain").putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test"),
                    send("image/png").putExtra(Intent.EXTRA_STREAM, Uri.parse("content://p/1")),
                    send("application/pdf").putExtra(Intent.EXTRA_STREAM, Uri.parse("content://p/2")),
                    Intent(),
                )
            for (intent in shares) {
                val activity = Robolectric.buildActivity(ShareActivity::class.java, intent).setup().get()
                assertEquals("$intent", false, recentsScreenshotOf(activity))
            }
        } finally {
            ShareActivity.overrides = null
        }
    }

    @Test
    fun entry_scan_asks_camera_only_on_tap() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        val app = context as Application
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, true)
        val scanLabel = context.getString(R.string.check_qr_scan)

        // «Comprobar con EgtKorin» without the permission: nothing until the tap; the tap asks for CAMERA only.
        ActivityScenario
            .launch<ProcessTextActivity>(
                processText("https://ejemplo.test/a").setClass(context, ProcessTextActivity::class.java),
            ).use { scenario ->
                compose.waitForIdle()
                scenario.onActivity { assertNoCameraYet(it) }
                compose.onNodeWithText(scanLabel).performClick()
                compose.waitForIdle()
                // What a tap launches waits for two frames ([LaunchCover]).
                scenario.onActivity { shown -> repeat(2) { commitFrame(shown) } }
                scenario.onActivity {
                    val request = shadowOf(it).lastRequestedPermission
                    assertNotNull("the tap asks for the camera", request)
                    assertEquals(listOf(Manifest.permission.CAMERA), request!!.requestedPermissions.toList())
                    assertFalse("the capture waits for the answer", scanStarted(it))
                }
            }

        // A shared text with the permission already granted: still nothing until the tap; the tap starts the capture.
        shadowOf(app).grantPermissions(Manifest.permission.CAMERA)
        ShareActivity.overrides = ShareActivity.Overrides(scans = EntryFakes::noScans, readable = { false })
        try {
            val text =
                Intent(Intent.ACTION_SEND)
                    .setClass(context, ShareActivity::class.java)
                    .setType("text/plain")
                    .putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test")
            ActivityScenario.launch<ShareActivity>(text).use { scenario ->
                compose.waitForIdle()
                scenario.onActivity { assertNoCameraYet(it) }
                compose.onNodeWithText(scanLabel).performClick()
                compose.waitForIdle()
                // What a tap launches waits for two frames ([LaunchCover]).
                scenario.onActivity { shown -> repeat(2) { commitFrame(shown) } }
                scenario.onActivity {
                    assertNull("granted: nothing asked", shadowOf(it).lastRequestedPermission)
                    assertTrue("the tap starts the capture", scanStarted(it))
                }
            }
        } finally {
            ShareActivity.overrides = null
        }
    }

    private fun recentsScreenshotOf(activity: Activity): Boolean? =
        Shadow
            .extract<RecentsScreenshotShadow>(activity)
            .recentsScreenshot

    /** After two frames: what a screen launches by itself would wait for them too ([LaunchCover]). */
    private fun assertNoCameraYet(activity: Activity) {
        repeat(2) { commitFrame(activity) }
        assertNull("no permission asked without a tap", shadowOf(activity).lastRequestedPermission)
        assertFalse("no capture without a tap", scanStarted(activity))
    }

    private fun scanStarted(activity: Activity): Boolean {
        val shadow = shadowOf(activity)
        while (true) {
            val intent = shadow.nextStartedActivity ?: return false
            if (intent.component?.className == ScanCaptureActivity::class.java.name) return true
        }
    }

    /** Waits for the entry's check to end; its view model. */
    private fun settled(activity: ProcessTextActivity): CheckViewModel {
        val vm = ViewModelProvider(activity)[CheckViewModel::class.java]
        fakes.await(vm)
        return vm
    }

    /** As [assertNoCameraYet], of anything at all. */
    private fun assertNothingStarted(activity: Activity) {
        compose.waitForIdle()
        repeat(2) { commitFrame(activity) }
        compose.waitForIdle()
        val app = shadowOf(context as Application)
        assertNull("no activity started", app.nextStartedActivity)
        assertNull("no activity started by the screen", shadowOf(activity).nextStartedActivity)
        assertNull("no service started", app.nextStartedService)
        assertNull("no permission asked", shadowOf(activity).lastRequestedPermission)
    }
}

/**
 * The checker seams of the system entries ([CheckEntry.overrides]): each call is recorded, with whether it ran on the
 * main thread (it never may: [onMain]).
 */
internal class EntryFakes {
    val calls: MutableList<String> = Collections.synchronizedList(mutableListOf())
    val onMain: MutableList<String> = Collections.synchronizedList(mutableListOf())

    @Volatile var textResult: CheckResult = CheckResult.Refused(Refusal.FAILED)

    @Volatile var qrResult: CheckResult = CheckResult.Refused(Refusal.FAILED)

    @Volatile var read: QrRead = QrRead.NoCode

    private fun record(call: String) {
        calls += call
        if (Looper.myLooper() == Looper.getMainLooper()) onMain += call
    }

    fun install() {
        CheckEntry.overrides =
            CheckEntry.Overrides(
                checkText = {
                    record("text:$it")
                    textResult
                },
                checkQr = {
                    record("qr:$it")
                    qrResult
                },
                readQr = {
                    record("read:$it")
                    read
                },
            )
    }

    fun uninstall() {
        CheckEntry.overrides = null
    }

    /** Runs the main looper until [vm] is no longer busy. */
    fun await(vm: CheckViewModel) {
        val deadline = System.currentTimeMillis() + WAIT_MS
        do {
            shadowOf(Looper.getMainLooper()).idle()
            if (!vm.state.value.busy) return
            Thread.sleep(POLL_MS)
        } while (System.currentTimeMillis() < deadline)
        error("the check did not end")
    }

    companion object {
        private const val WAIT_MS = 5_000L
        private const val POLL_MS = 10L

        /** A file analysis that never reads anything (the share seams' `readable` refuses every file first). */
        fun noScans(context: Context): PickedScans =
            PickedScans(
                engine = NeverEngine,
                gate = ProviderGate(AndroidDocumentCalls(context.contentResolver), File(context.cacheDir, "picked")),
                hold = { _, _, _, _, _ -> error("never moved here") },
                markTold = {},
                isDocumentUri = { false },
            )
    }

    private object NeverEngine : FileScanEngine {
        override suspend fun open(source: FileSource.Path): OpenedFile = error("never opened here")

        override suspend fun hash(file: OpenedFile): FileHash = error("never hashed here")

        override suspend fun analyze(
            file: OpenedFile,
            hash: FileHash,
        ): FileScanOutcome = error("never analysed here")

        override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
    }
}
