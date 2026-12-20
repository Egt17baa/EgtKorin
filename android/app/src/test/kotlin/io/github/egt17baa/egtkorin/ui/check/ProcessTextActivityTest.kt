// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.app.Activity
import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Looper
import android.text.SpannableString
import android.text.Spanned
import android.text.style.URLSpan
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ApplicationProvider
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
import io.github.egt17baa.egtkorin.ui.files.ShareMode
import io.github.egt17baa.egtkorin.ui.files.ShareModeViewModel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.util.Collections

/**
 * «Comprobar con EgtKorin» (Plan 5c Task 23; spec §2.1, §5): the selected text is hostile input, read as plain text,
 * checked off the main thread and shown here; the selection is never replaced (no `setResult`), and no system entry
 * opens the camera or asks for it (amendment 71, §87.2.3). A plain `Application` (no app graph): the entry's seams.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ProcessTextActivityTest {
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
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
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
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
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
    fun no_system_entry_starts_live_scan() {
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        fakes.qrResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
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

    /** Waits for the entry's check to end; its view model. */
    private fun settled(activity: ProcessTextActivity): CheckViewModel {
        val vm = ViewModelProvider(activity)[CheckViewModel::class.java]
        fakes.await(vm)
        return vm
    }

    private fun assertNothingStarted(activity: Activity) {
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
                discard = { error("never moved here") },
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
