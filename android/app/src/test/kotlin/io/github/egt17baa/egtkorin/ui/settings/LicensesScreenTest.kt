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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

private const val RELEASE = "https://github.com/Egt17baa/EgtKorin/releases/tag/v1.2.3"
private const val SOURCE = "(su fuente se adjunta a la publicación de esta versión de EgtKorin)"
private const val LISTS_SOURCE = "(su fuente se adjuntó a la publicación de las listas de EgtKorin)"
private const val LISTS_RELEASE =
    "Publicación de las listas: https://github.com/Egt17baa/EgtKorin/releases/tag/lists-current. Solo conserva las " +
        "listas recientes y sus fuentes."
private const val NOTE =
    "La licencia indicada es la de cada lista compilada. Los datos de cada fuente mantienen sus propias condiciones " +
        "y avisos, que están en NOTICE."
private const val UNVERIFIED =
    "No se puede verificar la licencia de las listas incluidas. Consulta la publicación de esta versión de EgtKorin."
private const val UNVERIFIED_ELSEWHERE =
    "No se puede verificar la licencia de las listas incluidas. Consulta la publicación de las listas de EgtKorin."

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

    @Test
    fun `licenses_screen_names_each_bundled_list_licence - from list-licences_json, with where the source is`() {
        val state =
            LicensesState(
                loading = false,
                releaseUrl = RELEASE,
                listLicences =
                    listOf(
                        ListLicence("ads", "Apache-2.0", hasSource = false),
                        ListLicence("trackers", "GPL-3.0-only", hasSource = true),
                    ),
            )
        rule.setContent { AuroraTheme { LicensesScreen(state) } }
        shown("Licencias de las listas incluidas").assertExists()
        val lines = shown("Lista de anuncios: Apache-2.0\nLista de rastreadores: GPL-3.0-only $SOURCE")
        val note = shown(NOTE)
        val link = shown("Publicación de esta versión: $RELEASE")
        // In the order of fuentes de datos §10.8: the lines, the note, the link.
        assertTrue(note.fetchSemanticsNode().boundsInRoot.top >= lines.fetchSemanticsNode().boundsInRoot.bottom)
        assertTrue(link.fetchSemanticsNode().boundsInRoot.top >= note.fetchSemanticsNode().boundsInRoot.bottom)
        rule.onNodeWithText(UNVERIFIED, substring = true).assertDoesNotExist()
        rule.onNodeWithText("Publicación de las listas", substring = true).assertDoesNotExist()
    }

    @Test
    fun `licenses_screen_notes_under_the_list_lines_that_each_source_keeps_its_terms - counsel 18_2`() {
        val state = LicensesState(loading = false, listLicences = listOf(ListLicence("phishing", "Apache-2.0", false)))
        rule.setContent { AuroraTheme { LicensesScreen(state) } }
        val lines = shown("Lista de phishing: Apache-2.0").fetchSemanticsNode().boundsInRoot
        val note = shown(NOTE).fetchSemanticsNode().boundsInRoot
        assertTrue("the note goes under the list lines", note.top >= lines.bottom)
    }

    @Test
    fun `licenses_screen_names_the_kinds_as_counsel_wrote_them`() {
        val state =
            LicensesState(
                loading = false,
                listLicences =
                    listOf(
                        ListLicence("hashes", "Apache-2.0", false),
                        ListLicence("hosting", "Apache-2.0", false),
                        ListLicence("malware", "Apache-2.0", false),
                        ListLicence("stalkerware", "Apache-2.0", false),
                    ),
            )
        rule.setContent { AuroraTheme { LicensesScreen(state) } }
        shown(
            "Lista de hashes de malware conocido: Apache-2.0\nLista de alojamientos y DNS dinámico: Apache-2.0\n" +
                "Lista de webs de malware: Apache-2.0\nLista de apps espía (stalkerware): Apache-2.0",
        ).assertExists()
    }

    @Test
    fun `licenses_screen_without_list_licences_points_to_release - unverified, no guess`() {
        rule.setContent { AuroraTheme { LicensesScreen(LicensesState(loading = false, releaseUrl = RELEASE)) } }
        shown("Licencias de las listas incluidas").assertExists()
        shown(UNVERIFIED).assertExists()
        shown("Publicación de esta versión: $RELEASE").assertExists()
        rule.onNodeWithText("Apache-2.0", substring = true).assertDoesNotExist()
        rule.onNodeWithText(NOTE).assertDoesNotExist()
    }

    @Test
    fun `licenses_screen_of_a_build_that_is_not_published_says_where_the_source_was - never this version`() {
        val state = LicensesState(loading = false, listLicences = listOf(ListLicence("psl", "MPL-2.0", true)))
        rule.setContent { AuroraTheme { LicensesScreen(state) } }
        shown("Lista de sufijos públicos: MPL-2.0 $LISTS_SOURCE").assertExists()
        shown(LISTS_RELEASE).assertExists()
        rule.onNodeWithText("esta versión de EgtKorin", substring = true).assertDoesNotExist()
        rule.onNodeWithText("Publicación de esta versión", substring = true).assertDoesNotExist()
    }

    @Test
    fun `licenses_screen_of_a_build_that_is_not_published_points_to_the_lists_release - unverified, no guess`() {
        rule.setContent { AuroraTheme { LicensesScreen(LicensesState(loading = false)) } }
        shown(UNVERIFIED_ELSEWHERE).assertExists()
        shown(LISTS_RELEASE).assertExists()
        rule.onNodeWithText("esta versión de EgtKorin", substring = true).assertDoesNotExist()
    }

    @Test
    fun `licenses_screen_without_a_copyleft_list_has_no_link_to_a_release`() {
        val state = LicensesState(loading = false, listLicences = listOf(ListLicence("ads", "Apache-2.0", false)))
        rule.setContent { AuroraTheme { LicensesScreen(state) } }
        shown(NOTE).assertExists()
        rule.onNodeWithText("lists-current", substring = true).assertDoesNotExist()
    }

    @Test
    fun `licenses_screen_shows_the_licence_texts_of_bundled_data - MPL, CC BY-SA and Unicode on demand`() {
        val state =
            LicensesState(
                loading = false,
                documents =
                    listOf(
                        LegalDocument(LegalDocumentKind.MPL, listOf(NoticeSection("", "Mozilla Public License"))),
                        LegalDocument(LegalDocumentKind.CC_BY_SA, listOf(NoticeSection("", "Attribution-ShareAlike"))),
                        LegalDocument(LegalDocumentKind.UNICODE, listOf(NoticeSection("", "UNICODE LICENSE V3"))),
                    ),
            )
        rule.setContent { AuroraTheme { LicensesScreen(state) } }
        shown("Mozilla Public License 2.0 (Public Suffix List)").assertExists()
        shown("Creative Commons Atribución-CompartirIgual 4.0 (listas con datos CC BY-SA)").assertExists()
        shown("Licencia Unicode v3 (datos de Unicode)").assertExists()
        tagged("licenses_toggle_UNICODE").performClick()
        shown("UNICODE LICENSE V3").assertExists()
    }

    @Test
    fun `licence_texts_of_bundled_data_are_app_assets - the three texts, byte for byte, in the debug APK`() {
        val root = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "NOTICE").isFile }
        val assets = RuntimeEnvironment.getApplication().assets
        for (kind in listOf(LegalDocumentKind.MPL, LegalDocumentKind.CC_BY_SA, LegalDocumentKind.UNICODE)) {
            val shipped = assets.open(kind.asset).use { it.readBytes() }
            assertArrayEquals(kind.asset, File(root, kind.asset).readBytes(), shipped)
        }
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
