// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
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
        shown("EgtKorin\nCopyright 2026").assertExists()
        sections.drop(1).forEach {
            shown(it.title).assertExists()
            shown(it.body).assertExists()
        }
        rule.onNodeWithText("No se pudo leer el aviso de licencias.").assertDoesNotExist()
    }

    @Test
    fun `unreadable_notice_shows_message_not_crash - the screen says so and still has its title`() {
        rule.setContent { AuroraTheme { LicensesScreen(LicensesState(failed = true, loading = false)) } }
        rule.onNodeWithText("No se pudo leer el aviso de licencias.").assertExists()
        rule.onNodeWithText("Licencias").assertExists()
    }

    @Test
    fun `licenses_screen_shows_version_source_and_the_gpl_on_demand - in the order of the legal notices`() {
        val state =
            LicensesState(
                sections =
                    listOf(
                        NoticeSection("", "EgtKorin\nCopyright (C) 2026 Egt17baa"),
                        NoticeSection("Additional terms (GNU GPL version 3, section 7)", "(b) Every copy"),
                    ),
                documents =
                    listOf(
                        LegalDocument(LegalDocumentKind.GPL, listOf(NoticeSection("", "GNU GENERAL PUBLIC LICENSE"))),
                        LegalDocument(LegalDocumentKind.APACHE, null),
                        LegalDocument(LegalDocumentKind.RUST, listOf(NoticeSection("zip - MIT", "Copyright (c) zip"))),
                    ),
                loading = false,
                version = "1.2.3",
                sourceUrl = "https://github.com/Egt17baa/EgtKorin/tree/v1.2.3",
            )
        rule.setContent { AuroraTheme { LicensesScreen(state) } }
        shown("Versión: 1.2.3\nCódigo fuente de esta versión: https://github.com/Egt17baa/EgtKorin/tree/v1.2.3")
            .assertExists()
        shown("Licencia de EgtKorin (GNU GPL v3)").assertExists()
        rule.onNodeWithText("GNU GENERAL PUBLIC LICENSE").assertDoesNotExist()
        tagged("licenses_toggle_GPL").assertTextEquals("Mostrar el texto completo").performClick()
        shown("GNU GENERAL PUBLIC LICENSE").assertExists()
        tagged("licenses_toggle_GPL").assertTextEquals("Ocultar el texto").performClick()
        rule.onNodeWithText("GNU GENERAL PUBLIC LICENSE").assertDoesNotExist()
        shown("(b) Every copy").assertExists()
        shown("Licencia Apache 2.0 (ficheros de datos propios y librerías con licencia Apache)")
            .assertExists()
        shown("No se pudo leer este texto.").assertExists()
        shown("Licencias del código de terceros: motor Rust").assertExists()
        tagged("licenses_toggle_RUST").performClick()
        shown("Copyright (c) zip").assertExists()
        shown("zip - MIT").assertExists()
    }

    /** Scrolls the lazy list until a node with exactly [text] is composed, and returns it. */
    private fun shown(text: String): SemanticsNodeInteraction {
        rule.onNode(hasScrollAction()).performScrollToNode(hasText(text))
        return rule.onNodeWithText(text)
    }

    private fun tagged(tag: String): SemanticsNodeInteraction {
        rule.onNode(hasScrollAction()).performScrollToNode(hasTestTag(tag))
        return rule.onNodeWithTag(tag)
    }
}
