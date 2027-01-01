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
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckSignal
import io.github.egt17baa.egtkorin.check.QrInfo
import io.github.egt17baa.egtkorin.check.Severity
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What a result says first: what the text itself asks. */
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
}
