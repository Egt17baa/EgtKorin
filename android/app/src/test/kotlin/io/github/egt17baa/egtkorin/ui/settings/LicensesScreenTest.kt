// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class LicensesScreenTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `licenses_screen_shows_every_section - title and body of each one, whole`() {
        val sections =
            listOf(
                NoticeSection("", "EgtKorin\nCopyright 2026"),
                NoticeSection("Third-party notices", "- thiserror (MIT OR Apache-2.0)"),
                NoticeSection("Data", "Redistributions in binary form must reproduce the above copyright notice"),
            )
        rule.setContent { AuroraTheme { LicensesScreen(LicensesState(sections = sections, loading = false)) } }
        rule.onNodeWithText("Licencias").assertExists()
        rule.onNodeWithText("EgtKorin\nCopyright 2026").performScrollTo().assertExists()
        sections.drop(1).forEach {
            rule.onNodeWithText(it.title).performScrollTo().assertExists()
            rule.onNodeWithText(it.body).performScrollTo().assertExists()
        }
        rule.onNodeWithText("No se pudo leer el aviso de licencias.").assertDoesNotExist()
    }

    @Test
    fun `unreadable_notice_shows_message_not_crash - the screen says so and still has its title`() {
        rule.setContent { AuroraTheme { LicensesScreen(LicensesState(failed = true, loading = false)) } }
        rule.onNodeWithText("No se pudo leer el aviso de licencias.").assertExists()
        rule.onNodeWithText("Licencias").assertExists()
    }
}
