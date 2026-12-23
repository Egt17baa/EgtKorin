// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import androidx.activity.ComponentActivity
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckOutcome
import io.github.egt17baa.egtkorin.check.QrInfo
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * «Contenido leído» of a QR (Plan 5c Task 22, review C-1 and I-1): shown raw only as the engine's `qr.kind` and
 * `qr.redacted` say, never by a rule of the screen's own (Robolectric, Spanish).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class CheckScreenQrContentTest {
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

    private fun assertNotShown(text: String) = assertFalse("shown: $text", shown(text))

    private fun labelOf(node: SemanticsNode): String =
        node.config
            .getOrNull(SemanticsProperties.Text)
            .orEmpty()
            .joinToString(" ") + node.config.getOrNull(SemanticsProperties.ContentDescription).orEmpty()

    /** Shows each result of [results] (outcome to content read) in turn on one screen, calling [check] after each. */
    private fun showEach(
        results: List<Pair<CheckOutcome, String>>,
        check: (String) -> Unit,
    ) {
        var state by mutableStateOf(CheckUiState())
        rule.setContent { AuroraTheme { CheckScreen(state, CheckActions()) } }
        for ((outcome, content) in results) {
            state = CheckUiState(view = CheckView.Result(outcome, ListSources(), content))
            rule.waitForIdle()
            check(content)
        }
    }

    /** Every text and description on screen, merged (what TalkBack reads) and unmerged (every node). */
    private fun everyLabel(): List<String> =
        listOf(true, false).flatMap { unmerged ->
            rule
                .onAllNodes(SemanticsMatcher("any") { true }, useUnmergedTree = unmerged)
                .fetchSemanticsNodes()
                .map(::labelOf)
        }

    /**
     * Review of Task 22, C-1: the engine said it redacted (a `WIFI` marker behind a hangul filler, which Java reads as
     * a letter): the raw content never shows, in no node and in nothing TalkBack reads.
     */
    @Test
    fun redacted_qr_never_shows_the_raw_content() {
        val qr = QrInfo("text", emptyMap(), redacted = true)
        val results =
            listOf('\u115F', '\u1160', '\u3164', '\uFFA0').map { filler ->
                val payload = "W${filler}IFI:S:red;T:WPA;P:secreto;;"
                outcome(CheckLevel.NOTHING_FOUND, links = emptyList(), qr = qr) to payload
            }
        showEach(results) { payload ->
            assertShown(str(R.string.check_content_read))
            assertShown(str(R.string.check_qr_wifi_password_hidden))
            val leaked = everyLabel().filter { "secreto" in it }
            assertTrue("$payload leaked: $leaked", leaked.isEmpty())
        }
    }

    /** Review of Task 22, I-1: with no word from the engine, the content read is shown and no password is spoken of. */
    @Test
    fun unredacted_qr_shows_its_content_even_with_wifi_letters() {
        val results =
            listOf("text" to "how I find it", "url" to "https://hotel.example/wifi-login").map { (kind, payload) ->
                val qr = QrInfo(kind, emptyMap(), redacted = false)
                outcome(CheckLevel.NO_MATCH, links = listOf(link(text = "x")), qr = qr) to payload
            }
        showEach(results) { payload ->
            assertShown(str(R.string.check_content_read))
            assertShown(payload)
            assertNotShown(str(R.string.check_qr_wifi_password_hidden))
        }
    }

    /** A wifi is never shown raw, whatever `redacted` says; nor is a content the engine said nothing of (no `qr`). */
    @Test
    fun wifi_kind_or_missing_qr_never_shows_the_raw_content() {
        val payload = "WIFI:S:red;T:WPA;P:secreto;;"
        val wifi = QrInfo("wifi", mapOf("ssid" to listOf("red")), redacted = false)
        val results =
            listOf(
                outcome(CheckLevel.NOTHING_FOUND, links = emptyList(), qr = wifi) to payload,
                outcome(CheckLevel.UNCHECKED, complete = false, links = emptyList(), qr = null) to payload,
            )
        showEach(results) {
            val leaked = everyLabel().filter { "secreto" in it }
            assertTrue("leaked: $leaked", leaked.isEmpty())
        }
        assertNotShown(str(R.string.check_content_read))
    }
}
