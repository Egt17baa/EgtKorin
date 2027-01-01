// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckSignal
import io.github.egt17baa.egtkorin.check.QrInfo
import io.github.egt17baa.egtkorin.check.Severity
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What a result says first: what the text itself asks, and the card of the danger. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class CheckScreenFirstTest {
    @get:Rule
    val rule = createComposeRule()

    private var view by mutableStateOf<CheckView.Result?>(null)
    private val copied = mutableListOf<String>()

    private fun str(id: Int): String = ApplicationProvider.getApplicationContext<Context>().getString(id)

    private fun show(first: CheckView.Result) {
        view = first
        rule.setContent {
            AuroraTheme { CheckScreen(CheckUiState(view = view!!), CheckActions(onCopyClean = { copied += it.text })) }
        }
    }

    /** The top of the first node that shows [text]. */
    private fun top(text: String): Float =
        rule
            .onAllNodesWithText(text, substring = true)
            .onFirst()
            .fetchSemanticsNode()
            .positionInRoot.y

    /** A text, or a code that holds one, which asks to call a premium-rate number: said beside the heading. */
    @Test
    fun a_premium_number_in_a_text_is_said_with_no_link() {
        val premium = CheckSignal("qr_premium_number", Severity.CAUTION, "+34806123456")
        val text = outcome(CheckLevel.CAUTION, links = emptyList(), said = listOf(premium))
        val code = QrInfo("text", emptyMap(), listOf(premium.copy(part = "")), redacted = true)
        show(CheckView.Result(text, ListSources(), null))
        for (one in listOf(text, outcome(CheckLevel.CAUTION, links = emptyList(), qr = code))) {
            view = CheckView.Result(one, ListSources(), null)
            rule.waitForIdle()
            rule.onAllNodesWithText(str(R.string.check_level_caution)).assertCountEquals(1)
            rule.onAllNodesWithText(str(R.string.check_signal_qr_premium_number)).assertCountEquals(1)
        }
    }

    /** The engine gives the addresses in the order of the text; the card of the danger is the first that is seen. */
    @Test
    fun the_gravest_card_is_the_first() {
        fun card(
            name: String,
            level: CheckLevel,
            issues: List<String> = emptyList(),
        ) = link("https://$name.test/", level, issues = issues).copy(
            cleanStatus = "cleaned",
            cleanUrl = "https://$name.test/clean",
        )
        val listed = CheckSignal("list_phishing", Severity.DANGER, "")
        val links =
            listOf(
                card("one", CheckLevel.NO_MATCH),
                card("two", CheckLevel.NO_MATCH),
                card("doubt", CheckLevel.UNCHECKED, listOf("bad_host")),
                card("odd", CheckLevel.CAUTION),
                card("three", CheckLevel.NO_MATCH),
                card("bad", CheckLevel.DANGER).copy(signals = listOf(listed)),
                card("odder", CheckLevel.CAUTION),
            )
        val result = CheckView.Result(outcome(CheckLevel.DANGER, links = links), ListSources(), null)
        show(result)

        val order = listOf("bad", "odd", "odder", "doubt", "one", "two", "three").map { top("https://$it.test/") }
        assertEquals(order.sorted(), order)
        assertTrue(top(str(R.string.check_level_danger)) < top(str(R.string.check_level_no_match)))

        // Each «copy» is still of its own card.
        rule
            .onAllNodesWithText(str(R.string.check_copy_clean_link))
            .onLast()
            .performScrollTo()
            .performClick()
        assertEquals(listOf("https://three.test/"), copied)
    }
}
