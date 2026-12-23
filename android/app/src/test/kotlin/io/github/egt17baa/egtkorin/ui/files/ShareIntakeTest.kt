// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Looper
import android.os.StrictMode
import androidx.annotation.StringRes
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.Refusal
import io.github.egt17baa.egtkorin.ui.check.CheckView
import io.github.egt17baa.egtkorin.ui.check.CheckViewModel
import io.github.egt17baa.egtkorin.ui.check.EntryFakes
import io.github.egt17baa.egtkorin.ui.check.outcome
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.Collections

/**
 * The one share target (Plan 5c Task 23; spec §11 bis.1): a text goes to the link checker, one image asks, files go to
 * the file analysis as in Plan 5b, and anything hostile is nothing. A plain `Application` (no app graph): the seams of
 * both screens.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es", application = Application::class)
class ShareIntakeTest {
    @get:Rule
    val rule = createAndroidComposeRule<androidx.activity.ComponentActivity>()

    private val fakes = EntryFakes()
    private val readableAsked: MutableList<Uri> = Collections.synchronizedList(mutableListOf())
    private val image = Uri.parse("content://media/shared/7")

    @Before
    fun seams() {
        fakes.install()
        ShareActivity.overrides =
            ShareActivity.Overrides(scans = EntryFakes::noScans, readable = { uri ->
                readableAsked += uri
                false
            })
    }

    @After
    fun noSeams() {
        fakes.uninstall()
        ShareActivity.overrides = null
    }

    private fun sendText(text: CharSequence): Intent =
        Intent(Intent.ACTION_SEND)
            .setType("text/plain")
            .putExtra(Intent.EXTRA_TEXT, text)

    private fun sendStream(
        type: String,
        stream: Uri,
    ): Intent = Intent(Intent.ACTION_SEND).setType(type).putExtra(Intent.EXTRA_STREAM, stream)

    private fun share(intent: Intent): ShareActivity =
        Robolectric
            .buildActivity(ShareActivity::class.java, intent)
            .setup()
            .get()

    private fun modeOf(activity: ShareActivity): ShareMode =
        ViewModelProvider(activity)[ShareModeViewModel::class.java]
            .mode
            .value

    /** The share screen's checker, once its check ended. */
    private fun checked(activity: ShareActivity): CheckViewModel =
        ViewModelProvider(activity)[CheckViewModel::class.java].also(fakes::await)

    private fun str(
        @StringRes id: Int,
    ): String = rule.activity.getString(id)

    @Test
    fun text_share_goes_to_checker() {
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        val text = "Tu paquete: https://ejemplo.test/a"
        assertEquals(SharedInput.Text(text), ShareIntake.read(sendText(text)))

        val activity = share(sendText(text))
        val vm = checked(activity)

        assertEquals(ShareMode.Check, modeOf(activity))
        assertEquals(listOf("text:$text"), fakes.calls)
        assertTrue(vm.state.value.view is CheckView.Result)
        assertEquals("the input holds the shared text", text, vm.state.value.text)
        assertTrue("no file was looked at", readableAsked.isEmpty())
    }

    @Test
    fun hostile_characters_in_a_shared_text_reach_the_checker_whole() {
        // Review of Task 23, M2: controls, bidi overrides and isolates, lone surrogates. Never cleaned or cut here,
        // never a crash: the engine sees the text as sent, and its answer (a result or a refusal) is what is shown.
        for ((text, answer) in HOSTILE_TEXTS.zip(listOf(DONE, REFUSED, DONE, REFUSED))) {
            fakes.calls.clear()
            fakes.textResult = answer
            assertEquals(SharedInput.Text(text), ShareIntake.read(sendText(text)))

            val vm = checked(share(sendText(text)))

            assertEquals(listOf("text:$text"), fakes.calls)
            assertEquals("the input holds the text as sent", text, vm.state.value.text)
            val view = vm.state.value.view
            if (answer == REFUSED) {
                assertEquals(CheckView.Refused(Refusal.FAILED), view)
            } else {
                assertTrue("$view", view is CheckView.Result)
            }
        }
    }

    @Test
    fun single_image_share_asks() {
        assertEquals(SharedInput.Image(image), ShareIntake.read(sendStream("image/png", image)))
        // The stream wins over a text beside it; the type is the sender's, compared as Android normalises it.
        assertEquals(
            SharedInput.Image(image),
            ShareIntake.read(sendStream("IMAGE/JPEG", image).putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test")),
        )

        fakes.read = QrRead.Text("https://ejemplo.test/qr")
        fakes.qrResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        val reading = share(sendStream("image/png", image))
        assertEquals("nothing happens before the choice", ShareMode.AskImage(image), modeOf(reading))
        assertTrue(fakes.calls.isEmpty())
        reading.chooseForImage(image, ImageChoice.READ_QR)
        checked(reading)
        assertEquals(ShareMode.Check, modeOf(reading))
        assertEquals(listOf("read:$image", "qr:https://ejemplo.test/qr"), fakes.calls)
        assertTrue(readableAsked.isEmpty())

        val analysing = share(sendStream("image/png", image))
        analysing.chooseForImage(image, ImageChoice.ANALYZE_FILE)
        waitForFiles(analysing)
        assertEquals(ShareMode.Files, modeOf(analysing))
        assertEquals("the file analysis checks its grant, as for any shared file", listOf(image), readableAsked)

        // The question itself: its two answers, each to its own action.
        val chosen = mutableListOf<String>()
        rule.setContent {
            AuroraTheme { ShareImageChoice({ chosen += "analyze" }, { chosen += "qr" }, { chosen += "back" }) }
        }
        rule.onNodeWithText(str(R.string.check_share_image_question)).assertExists()
        rule.onNodeWithText(str(R.string.check_share_image_read_qr)).performClick()
        rule.onNodeWithText(str(R.string.check_share_image_analyze)).performClick()
        assertEquals(listOf("qr", "analyze"), chosen)
    }

    @Test
    fun files_share_unchanged() {
        val other = Uri.parse("content://media/shared/8")
        assertEquals(
            SharedInput.Files(SharedFiles(listOf(image), 1)),
            ShareIntake.read(sendStream("*/*", image).putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test")),
        )
        assertEquals(
            SharedInput.Files(SharedFiles(listOf(image), 1)),
            ShareIntake.read(sendStream("application/pdf", image)),
        )
        // An image that is not content:// is counted and never opened, as any file; never «Leer el QR».
        val path = Uri.parse("file:///sdcard/Download/qr.png")
        assertEquals(SharedInput.Files(SharedFiles(emptyList(), 1)), ShareIntake.read(sendStream("image/png", path)))
        // Several images are files: the question is for one image only.
        val several =
            Intent(Intent.ACTION_SEND_MULTIPLE)
                .setType("image/*")
                .putParcelableArrayListExtra(Intent.EXTRA_STREAM, arrayListOf(image, other))
        assertEquals(SharedInput.Files(SharedFiles(listOf(image, other), 2)), ShareIntake.read(several))

        val activity = share(several)
        waitForFiles(activity)
        assertEquals(ShareMode.Files, modeOf(activity))
        assertEquals(listOf(image, other), readableAsked)
        assertTrue("never the checker", fakes.calls.isEmpty())
    }

    @Test
    fun huge_shared_text_is_refused_off_main_thread() {
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        val policy = StrictMode.getThreadPolicy()
        StrictMode.setThreadPolicy(
            StrictMode.ThreadPolicy
                .Builder()
                .detectAll()
                .penaltyDeath()
                .build(),
        )
        try {
            // Review point 4: a 200 KiB mail thread, and a text short in characters but over 65 536 bytes of UTF-8.
            for (huge in listOf("a".repeat(HUGE_BYTES), "ñ".repeat(UNDER_LIMIT_CHARS))) {
                val vm = checked(share(sendText(huge)))
                assertEquals(CheckView.Refused(Refusal.TOO_LONG), vm.state.value.view)
                assertEquals("never cut, never put in the input", "", vm.state.value.text)
            }
            assertTrue("refused before the engine", fakes.calls.isEmpty())

            val fits = "https://ejemplo.test/a ".repeat(FITTING_REPEATS)
            val vm = checked(share(sendText(fits)))
            assertTrue(vm.state.value.view is CheckView.Result)
            assertEquals(listOf("text:$fits"), fakes.calls)
            assertTrue("the check ran off the main thread: ${fakes.onMain}", fakes.onMain.isEmpty())
        } finally {
            StrictMode.setThreadPolicy(policy)
        }
    }

    @Test
    fun hostile_extras_are_nothing() {
        val hostile =
            listOf(
                null,
                Intent(),
                Intent(Intent.ACTION_SEND),
                sendText(""),
                Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, 42),
                Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, Bundle()),
                // A stream extra that is not a URI, and no text.
                Intent(Intent.ACTION_SEND).setType("image/png").putExtra(Intent.EXTRA_STREAM, image.toString()),
                Intent(Intent.ACTION_SEND_MULTIPLE).putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test"),
                Intent(Intent.ACTION_SEND_MULTIPLE).putExtra(Intent.EXTRA_STREAM, image),
                Intent(Intent.ACTION_VIEW, image).putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test"),
                Intent(Intent.ACTION_PROCESS_TEXT).putExtra(Intent.EXTRA_PROCESS_TEXT, "https://ejemplo.test"),
            )
        for (intent in hostile) {
            assertEquals("$intent", SharedInput.Nothing, ShareIntake.read(intent))
            if (intent == null) continue
            val activity = share(intent)
            waitForFiles(activity)
            assertEquals(ShareMode.Files, modeOf(activity))
        }
        assertTrue("nothing checked", fakes.calls.isEmpty())
        assertTrue("nothing opened", readableAsked.isEmpty())
    }

    private fun waitForFiles(activity: ShareActivity) {
        val model = ViewModelProvider(activity)[PickedResultViewModel::class.java]
        val deadline = System.currentTimeMillis() + WAIT_MS
        do {
            shadowOf(Looper.getMainLooper()).idle()
            if (!model.state.value.scanning) return
            Thread.sleep(POLL_MS)
        } while (System.currentTimeMillis() < deadline)
    }

    internal companion object {
        /** Texts with controls, bidi characters and lone surrogates (review of Task 23, M2). */
        val HOSTILE_TEXTS =
            listOf(
                "\u202Ehttps://ejemplo.test\u0000\uD800",
                "mira \u2066https://ejemplo.test/a\u2069 \u0007\u001B[31m\u007F",
                "\uDC00https://ejemplo.test/\u200F\u202Dabc\u202C\uD83D",
                "\u0000",
            )
        private val DONE = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        private val REFUSED = CheckResult.Refused(Refusal.FAILED)
        const val HUGE_BYTES = 200 * 1024
        const val UNDER_LIMIT_CHARS = 40_000 // 80 000 bytes of UTF-8
        const val FITTING_REPEATS = 2_000 // 46 000 bytes
        const val WAIT_MS = 5_000L
        const val POLL_MS = 10L
    }
}
