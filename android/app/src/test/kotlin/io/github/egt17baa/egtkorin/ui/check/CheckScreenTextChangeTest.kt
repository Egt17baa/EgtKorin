// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.ComponentActivity
import androidx.annotation.StringRes
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The check screen when the text changes: a result is drawn only beside the very text that it judges. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class CheckScreenTextChangeTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun str(
        @StringRes id: Int,
    ): String = rule.activity.getString(id)

    private fun shown(text: String): Boolean =
        rule
            .onAllNodesWithText(text, substring = true)
            .fetchSemanticsNodes()
            .isNotEmpty()

    private fun assertShown(text: String) = assertTrue("not shown: $text", shown(text))

    private fun assertNoLevelHeading() {
        val headings =
            listOf(
                R.string.check_level_danger,
                R.string.check_level_caution,
                R.string.check_level_caution_incomplete,
                R.string.check_level_no_match,
                R.string.check_level_unchecked,
                R.string.check_level_nothing_found,
            )
        for (id in headings) assertFalse("shown: ${str(id)}", shown(str(id)))
    }

    /** On the screen: B pasted before the answer of A, and after it. */
    @Test
    fun a_result_is_never_beside_another_text() {
        val clipboard = rule.activity.getSystemService(ClipboardManager::class.java)
        clipboard.setPrimaryClip(ClipData.newPlainText("", "https://segundo.test"))
        val late = CompletableDeferred<CheckResult>()
        val vm =
            CheckViewModel(
                checkTextCall = { late.await() },
                checkQrCall = { error("no qr") },
                readQr = { error("no image") },
                dispatcher = Dispatchers.Unconfined,
                io = Dispatchers.Unconfined,
            )
        rule.setContent { AuroraTheme { CheckRoute(vm, ZxingLiveQrScan(), {}) } }

        vm.setText("https://primero.test")
        rule.onNodeWithText(str(R.string.check_run)).performClick()
        rule.onNodeWithText(str(R.string.check_paste)).performClick()
        late.complete(CheckResult.Done(outcome(CheckLevel.NO_MATCH), null))
        rule.waitForIdle()
        assertShown("segundo.test")
        assertNoLevelHeading()

        vm.setText("https://primero.test")
        rule.waitForIdle()
        rule.onNodeWithText(str(R.string.check_run)).performClick()
        rule.waitForIdle()
        assertShown(str(R.string.check_level_no_match))
        rule.onNodeWithText(str(R.string.check_paste)).performClick()
        rule.waitForIdle()
        assertShown("segundo.test")
        assertNoLevelHeading()
    }

    /** The second guard: a state with a result of another text draws none. */
    @Test
    fun a_state_with_the_result_of_another_text_draws_none() {
        val state =
            CheckUiState("https://segundo.test", view = CheckView.Result(outcome(CheckLevel.NO_MATCH), input = "a"))
        rule.setContent { AuroraTheme { CheckScreen(state, CheckActions()) } }
        assertNoLevelHeading()
    }

    /** A rotation makes the screen again with the same model: the text and its result are still there, together. */
    @Test
    fun a_rotation_keeps_the_text_with_its_result() {
        val fakes = CheckFakes()
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        val vm = fakes.vm()
        val tester = StateRestorationTester(rule)
        tester.setContent { AuroraTheme { CheckRoute(vm, ZxingLiveQrScan(), {}) } }
        vm.setText("https://primero.test")
        rule.onNodeWithText(str(R.string.check_run)).performClick()
        rule.waitForIdle()

        tester.emulateSavedInstanceStateRestore()

        assertShown("primero.test")
        assertShown(str(R.string.check_level_no_match))
        assertEquals("not checked again", 1, fakes.calls.size)
    }
}
