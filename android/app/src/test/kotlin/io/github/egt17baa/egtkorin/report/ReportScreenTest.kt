// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import android.view.MotionEvent
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performClick
import androidx.core.app.ActivityOptionsCompat
import androidx.core.content.IntentCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.assertSaid
import io.github.egt17baa.egtkorin.ui.textsInOrder
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.time.LocalDate

private const val PKG = "com.example.app"

/** The screen that saves a report, over a picker of ours and a saver whose writes end when a test says. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h3000dp")
@Suppress("TooManyFunctions") // One test per claim.
class ReportScreenTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val document = Uri.parse("content://docs/made%20up")
    private var writing = CompletableDeferred<Saved>()
    private var writes = 0
    private val saver =
        ReportSaver(
            ReportSources(
                scan = { _, _ -> 0 },
                row = { null },
                read = { if (gone) null else data() },
                lists = { null },
                write = { _, _ ->
                    writes++
                    writing.await()
                },
                resources = { rule.activity.resources },
                clock = { 1L },
                keep = {},
                release = {},
            ),
            CoroutineScope(Dispatchers.Unconfined),
        )
    private var gone = false
    private var shown by mutableStateOf(true)

    /** The screen is among those that «Atrás» leads to, in front or not. */
    private var open by mutableStateOf(true)
    private val calls = mutableListOf<String>()

    /** What the picker was asked for, and the code to answer it with. */
    private val asked = mutableListOf<Pair<Int, Intent>>()
    private var noPicker = false
    private val picker =
        object : ActivityResultRegistry(), ActivityResultRegistryOwner {
            override val activityResultRegistry: ActivityResultRegistry get() = this

            override fun <I, O> onLaunch(
                requestCode: Int,
                contract: ActivityResultContract<I, O>,
                input: I,
                options: ActivityOptionsCompat?,
            ) {
                if (noPicker) throw ActivityNotFoundException()
                asked += requestCode to contract.createIntent(rule.activity, input)
            }
        }
    private val owner =
        object : LifecycleOwner {
            val registry = LifecycleRegistry.createUnsafe(this).apply { currentState = Lifecycle.State.RESUMED }
            override val lifecycle: Lifecycle get() = registry
        }

    private fun data() =
        ReportData(
            label = Read.Failed,
            packageName = PKG,
            versionCode = Read.Failed,
            versionName = Read.Failed,
            files = Read.Failed,
            certificates = Read.Failed,
            firstInstall = Read.Failed,
            lastUpdate = Read.Failed,
            installer = Read.Failed,
            installerConfirmed = false,
            granted = Read.Failed,
            grantedUnread = emptyList(),
            active = Read.Failed,
            activeUnread = emptyList(),
            declaresVpn = Read.Failed,
            analysedAt = Read.Failed,
            level = Read.Failed,
            reasons = Read.Failed,
            lists = emptyList(),
            phoneModel = "Phone",
            androidVersion = "15",
            appVersion = "1.0",
            madeAtMs = 1,
        )

    private fun string(
        id: Int,
        vararg args: Any,
    ): String = rule.activity.getString(id, *args)

    private fun show() {
        rule.runOnUiThread {
            rule.activity.setContent {
                CompositionLocalProvider(
                    LocalActivityResultRegistryOwner provides picker,
                    LocalLifecycleOwner provides owner,
                ) {
                    AuroraTheme {
                        if (open) ForgetReport(saver, PKG)
                        if (shown) ReportRoute(saver, PKG, { calls += "back" }, { calls += "still visible" })
                    }
                }
            }
        }
        rule.waitForIdle()
    }

    private fun texts() = rule.textsInOrder()

    private fun button(id: Int) = rule.onNode(hasText(string(id)) and hasClickAction() and !hasAnyAncestor(isDialog()))

    private fun inDialog(id: Int) = rule.onNode(hasText(string(id)) and hasClickAction() and hasAnyAncestor(isDialog()))

    private fun dialogs() = rule.onAllNodes(isDialog()).fetchSemanticsNodes().size

    /** Answers the picker with [uri]; null: the person went back. */
    private fun pick(uri: Uri?) {
        val (code, _) = asked.last()
        val answer = if (uri == null) Activity.RESULT_CANCELED else Activity.RESULT_OK
        rule.runOnUiThread { picker.dispatchResult(code, answer, Intent().setData(uri)) }
        rule.waitForIdle()
    }

    private fun end(saved: Saved) {
        rule.runOnUiThread { writing.complete(saved) }
        rule.waitForIdle()
    }

    private fun saved(saved: Saved) {
        show()
        button(R.string.report_save).performClick()
        pick(document)
        end(saved)
    }

    private fun nextLaunched(): Intent? = shadowOf(rule.activity).nextStartedActivity

    @Test
    fun before_saving_shows_what_the_file_is_and_the_photo_option() {
        show()
        val before = texts()
        for (text in listOf(string(R.string.report_before), string(R.string.report_photo), "Paquete: $PKG")) {
            assertEquals(text, 1, before.count { it == text })
        }
        button(R.string.report_save).assertIsEnabled()
        assertFalse("nothing to share yet: $before", string(R.string.report_share) in before)
        rule.onNode(hasText("Lo que se sigue viendo", substring = true)).performClick()
        rule.onNode(hasText("‹ Atrás")).performClick()
        assertEquals(listOf("still visible", "back"), calls)
        rule.onNode(hasText("Salir ya") and hasClickAction()).assertExists()
    }

    @Test
    fun suggested_name_is_neutral() {
        show()
        button(R.string.report_save).performClick()
        val intent = asked.single().second
        assertEquals(Intent.ACTION_CREATE_DOCUMENT, intent.action)
        assertEquals("text/plain", intent.type)
        assertEquals("datos-${LocalDate.now()}.txt", intent.getStringExtra(Intent.EXTRA_TITLE))
    }

    @Test
    fun a_double_tap_opens_one_picker() {
        show()
        button(R.string.report_save).performClick()
        button(R.string.report_save).performClick()
        assertEquals(1, asked.size)
        pick(null)
        button(R.string.report_save).performClick()
        assertEquals("again after going back", 2, asked.size)
    }

    @Test
    fun cancelling_the_picker_leaves_no_file_and_says_nothing() {
        show()
        val before = texts()
        button(R.string.report_save).performClick()
        pick(null)
        assertEquals(before, texts())
        assertEquals(0, writes)
        assertEquals(ReportSaves(), saver.state.value)
    }

    @Test
    fun after_saving_shows_the_fingerprint() {
        val sha = "0123456789abcdef".repeat(4)
        saved(Saved.Done(sha))
        rule.assertSaid(1, string(R.string.report_saved, sha))
        button(R.string.report_share).assertExists()
        assertEquals(1, writes)
    }

    @Test
    fun a_failure_is_said_and_shows_no_fingerprint() {
        show()
        val cases =
            mapOf(
                Saved.NotTouched to R.string.report_not_touched,
                Saved.NotMade to R.string.report_not_made,
                Saved.Failed(leftBehind = true) to R.string.report_maybe_left,
                Saved.Failed(leftBehind = false) to R.string.report_nothing_left,
            )
        for ((saved, text) in cases) {
            writing = CompletableDeferred()
            button(R.string.report_save).performClick()
            pick(document)
            end(saved)
            val said = texts()
            assertEquals("$saved", 1, said.count { it == string(text) })
            assertTrue("$said", said.none { "SHA-256" in it })
            button(R.string.report_share).assertDoesNotExist()
        }
    }

    @Test
    fun an_app_that_is_gone_is_said() {
        gone = true
        show()
        button(R.string.report_save).performClick()
        pick(document)
        val said = texts()
        assertEquals("$said", 1, said.count { it == string(R.string.report_app_gone) })
        for (never in listOf(R.string.report_not_touched, R.string.apps_detail_missing)) {
            assertFalse("$said", string(never) in said)
        }
        assertEquals(0, writes)
    }

    @Test
    fun no_other_save_begins_while_one_goes_on() {
        show()
        button(R.string.report_save).performClick()
        pick(document)
        button(R.string.report_save).assertIsNotEnabled()
        rule.assertSaid(1, string(R.string.report_saving))
        end(Saved.Done("ab"))
        button(R.string.report_save).assertIsEnabled()
        rule.assertSaid(0, string(R.string.report_saving))
    }

    /** The fingerprint has to be written down: another screen over this one does not take it away. */
    @Test
    fun a_result_is_still_there_after_another_screen_over_it() {
        saved(Saved.Done("ab"))
        shown = false
        rule.waitForIdle()
        shown = true
        rule.waitForIdle()
        rule.assertSaid(1, string(R.string.report_saved, "ab"))
        button(R.string.report_share).assertExists()
    }

    /** It ended while the person was in another screen: it is said on coming back, and once. */
    @Test
    fun the_result_is_said_on_coming_back_and_then_forgotten() {
        show()
        button(R.string.report_save).performClick()
        pick(document)
        shown = false
        end(Saved.Done("ab"))
        shown = true
        rule.waitForIdle()
        rule.assertSaid(1, string(R.string.report_saved, "ab"))
        shown = false
        open = false
        rule.waitForIdle()
        assertEquals(ReportSaves(), saver.state.value)
        open = true
        shown = true
        rule.waitForIdle()
        rule.assertSaid(0, string(R.string.report_saved, "ab"))
    }

    /** Closed behind the lock screen or by the system: it was on no screen, so it still has to be said. */
    @Test
    fun a_result_that_nobody_saw_is_kept() = keptIn(Lifecycle.State.CREATED)

    /** Behind another window, as that of Android to choose the place. */
    @Test
    fun a_result_behind_another_window_is_kept() = keptIn(Lifecycle.State.STARTED)

    private fun keptIn(state: Lifecycle.State) {
        show()
        button(R.string.report_save).performClick()
        pick(document)
        rule.runOnIdle { owner.registry.currentState = state }
        end(Saved.Failed(leftBehind = true))
        shown = false
        open = false
        rule.waitForIdle()
        assertEquals(1, saver.state.value.ended.size)
    }

    @Test
    fun with_no_picker_it_is_said_that_nothing_was_opened() {
        noPicker = true
        show()
        button(R.string.report_save).performClick()
        rule.assertSaid(1, string(R.string.report_picker_not_opened))
        assertEquals(0, writes)
        noPicker = false
        button(R.string.report_save).performClick()
        rule.assertSaid(0, string(R.string.report_picker_not_opened))
        assertEquals("nothing logged", emptyList<Any>(), ShadowLog.getLogs().filter { it.tag == "EgtKorin" })
    }

    @Test
    fun sharing_warns_first_and_does_nothing_until_it_is_chosen() {
        saved(Saved.Done("ab"))
        button(R.string.report_share).performClick()
        assertEquals(1, dialogs())
        assertNull(nextLaunched())
        rule.assertSaid(1, string(R.string.report_share_before))
        val no = inDialog(R.string.report_share_no).fetchSemanticsNode().boundsInRoot
        val anyway = inDialog(R.string.report_share_anyway).fetchSemanticsNode().boundsInRoot
        assertTrue("«No compartir» first: $no, $anyway", no.top < anyway.top || no.left < anyway.left)
        val window = inDialog(R.string.report_share_no).fetchSemanticsNode().root as ViewRootForTest
        assertTrue("kept for accessibility tools", window.view.isAccessibilityDataSensitive)

        // Apart from the two, and with no wait.
        val leave = inDialog(R.string.action_leave_now).fetchSemanticsNode().boundsInRoot
        assertTrue("$leave, $no, $anyway", leave.bottom <= minOf(no.top, anyway.top))

        inDialog(R.string.report_share_anyway).performClick()
        assertNull("the second tap of a double one", nextLaunched())
        inDialog(R.string.report_share_no).performClick()
        assertEquals(0, dialogs())
        assertNull(nextLaunched())
    }

    @Test
    fun the_app_can_be_left_from_the_warning_and_nothing_is_shared() {
        saved(Saved.Done("ab"))
        button(R.string.report_share).performClick()
        inDialog(R.string.action_leave_now).performClick()
        assertTrue(rule.activity.isFinishing)
        assertNull(nextLaunched())
    }

    @Test
    fun a_share_menu_that_does_not_open_is_said() {
        saved(Saved.Done("ab"))
        button(R.string.report_share).performClick()
        rule.mainClock.advanceTimeBy(700)
        shadowOf(RuntimeEnvironment.getApplication()).checkActivities(true)
        inDialog(R.string.report_share_anyway).performClick()
        rule.assertSaid(1, string(R.string.report_share_not_opened))
        rule.assertSaid(1, string(R.string.report_saved, "ab"))
    }

    /** What is shared is the document that was saved: no copy of it, and no other word. */
    @Test
    fun what_is_shared_is_the_saved_file() {
        saved(Saved.Done("ab"))
        button(R.string.report_share).performClick()
        rule.mainClock.advanceTimeBy(700)
        tapUnderAnotherWindow(R.string.report_share_anyway)
        assertNull(nextLaunched())
        inDialog(R.string.report_share_anyway).performClick()
        assertEquals(0, dialogs())
        val chooser = nextLaunched()!!
        assertEquals(Intent.ACTION_CHOOSER, chooser.action)
        val send = IntentCompat.getParcelableExtra(chooser, Intent.EXTRA_INTENT, Intent::class.java)!!
        assertEquals(Intent.ACTION_SEND, send.action)
        assertEquals("text/plain", send.type)
        assertEquals(setOf(Intent.EXTRA_STREAM), send.extras!!.keySet())
        assertEquals(document, IntentCompat.getParcelableExtra(send, Intent.EXTRA_STREAM, Uri::class.java))
        assertEquals(document, send.clipData!!.getItemAt(0).uri)
        assertTrue(send.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
        assertEquals(0, send.flags and Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    }

    private fun tapUnderAnotherWindow(id: Int) {
        val node = inDialog(id).fetchSemanticsNode()
        val center = node.boundsInRoot.center
        val down = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val properties = arrayOf(MotionEvent.PointerProperties().apply { toolType = MotionEvent.TOOL_TYPE_FINGER })
            val at =
                MotionEvent.PointerCoords().apply {
                    x = center.x
                    y = center.y
                }
            val flags = MotionEvent.FLAG_WINDOW_IS_OBSCURED
            val event =
                MotionEvent.obtain(down, down + 10, action, 1, properties, arrayOf(at), 0, 0, 1f, 1f, 0, 0, 0, flags)
            rule.runOnUiThread { (node.root as ViewRootForTest).view.dispatchTouchEvent(event) }
            event.recycle()
            rule.waitForIdle()
        }
    }
}
