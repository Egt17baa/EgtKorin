// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertContentDescriptionContains
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Decisions D13 on screen: two sections, the stale line, rows that open the details (Robolectric). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w320dp-h800dp") // Tall enough to compose every row of these lists.
class AppListScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val opened = mutableListOf<String>()

    @Suppress("LongParameterList") // One parameter per column of the row.
    private fun row(
        name: String,
        label: String,
        verdict: AppVerdict,
        status: ScanStatus = ScanStatus.COMPLETE,
        system: Boolean = false,
        trusted: Boolean = false,
        trackers: Int = 0,
    ) = AppRow(name, label, verdict, status, trackers, trusted, system)

    private fun show(state: AppListState) {
        rule.setContent { AuroraTheme { AppListScreen(state, AppListActions(onOpen = { opened += it })) } }
    }

    @Test
    fun `rows open their details, each a 48 dp target that says what it shows`() {
        val rows =
            listOf(
                row("com.example.k", "Cartera", AppVerdict.KNOWN_MALWARE),
                row("com.example.h", "Linterna", AppVerdict.HIGH, trusted = true, trackers = 2),
                row("com.android.s", "Ajustes", AppVerdict.HIGH, system = true),
                row("com.example.f", "Mapas", AppVerdict.LOW, status = ScanStatus.FAILED),
            )
        show(AppListState(loaded = true, main = sortRows(rows), hashListAt = LIST_AT, nowMs = LIST_AT * 1000))

        rule
            .onNodeWithContentDescription("Cartera", substring = true)
            .assertContentDescriptionContains("Coincide con malware conocido", substring = true)
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        rule
            .onNodeWithContentDescription("Linterna", substring = true)
            .assertContentDescriptionContains("Riesgo alto", substring = true)
            .assertContentDescriptionContains("De confianza", substring = true)
            .assertContentDescriptionContains("Rastreadores: 2", substring = true)
        rule
            .onNodeWithContentDescription("Ajustes", substring = true)
            .assertContentDescriptionContains("Sistema", substring = true)
        rule
            .onNodeWithContentDescription("Mapas", substring = true)
            .assertContentDescriptionContains("No se pudo analizar", substring = true)
            .performScrollTo()
            .performClick()
        val low = rule.onAllNodesWithContentDescription("Riesgo bajo", substring = true).fetchSemanticsNodes()
        assertEquals("a failed row never says its stored level", 0, low.size)
        assertEquals(listOf("com.example.k", "com.example.f"), opened)
    }

    @Test
    fun hashed_status_shown_as_incomplete() {
        val rows =
            listOf(
                row("com.example.h", "Hashed", AppVerdict.KNOWN_MALWARE, status = ScanStatus.HASHED),
                row("com.example.c", "Complete", AppVerdict.LOW),
            )
        show(AppListState(loaded = true, main = sortRows(rows), hashListAt = LIST_AT, nowMs = LIST_AT * 1000))

        rule
            .onNodeWithContentDescription("Hashed", substring = true)
            .assertContentDescriptionContains("Coincide con malware conocido", substring = true)
            .assertContentDescriptionContains("Análisis incompleto", substring = true)
        val incomplete =
            rule.onAllNodesWithContentDescription("Análisis incompleto", substring = true).fetchSemanticsNodes()
        assertEquals("only the HASHED row says it", 1, incomplete.size)
    }

    @Test
    fun `system apps come last, under their own heading`() {
        val main = listOf(row("com.example.a", "Alfa", AppVerdict.LOW))
        val system = listOf(row("com.android.b", "Beta", AppVerdict.NOT_RATED, system = true))
        show(AppListState(loaded = true, enabled = true, main = main, system = system))

        val alfa =
            rule
                .onNodeWithContentDescription("Alfa", substring = true)
                .fetchSemanticsNode()
                .boundsInRoot.top
        val heading =
            rule
                .onNodeWithText("Apps del sistema")
                .performScrollTo()
                .fetchSemanticsNode()
                .boundsInRoot.top
        val beta =
            rule
                .onNodeWithContentDescription("Beta", substring = true)
                .performScrollTo()
                .fetchSemanticsNode()
                .boundsInRoot.top
        assert(alfa < heading && heading < beta) { "order: $alfa $heading $beta" }
        rule.onNodeWithText("Apps del sistema").assertExists()
    }

    @Test
    fun `module off shows the stale line`() {
        show(AppListState(loaded = true, enabled = false, main = listOf(row("com.example.a", "Alfa", AppVerdict.LOW))))

        rule.onNodeWithText("Antivirus de apps desactivado: estos resultados pueden estar anticuados").assertExists()
    }

    @Test
    fun `module on, no stale line`() {
        show(AppListState(loaded = true, enabled = true, main = listOf(row("com.example.a", "Alfa", AppVerdict.LOW))))

        assertEquals(
            0,
            rule
                .onAllNodesWithText("estos resultados pueden estar anticuados", substring = true)
                .fetchSemanticsNodes()
                .size,
        )
    }

    @Test
    fun `nothing stored yet, and an unreadable list, are said`() {
        show(AppListState(loaded = true, enabled = true))
        rule.onNodeWithText("Aún no hay apps analizadas.").assertExists()
    }

    @Test
    fun `an unreadable list is said`() {
        show(AppListState(loaded = true, enabled = true, unreadable = true))
        rule.onNodeWithText("No se pudo leer la lista de apps; se volverá a intentar.").assertExists()
    }

    /**
     * The row's TalkBack text keeps the name first, framed as a name: «Segura» (chosen by the app's
     * author) is heard as the app's name, never as a statement, and the verdict follows it.
     */
    @Test
    fun the_label_is_heard_as_a_name() {
        val rows = listOf(row("com.example.s", "Segura", AppVerdict.KNOWN_MALWARE))
        show(AppListState(loaded = true, enabled = true, main = rows))

        val description =
            rule
                .onNodeWithContentDescription("Segura", substring = true)
                .fetchSemanticsNode()
                .config[SemanticsProperties.ContentDescription]
                .joinToString("")
        assertTrue(description, description.startsWith("Nombre de la app: Segura. Coincide con malware conocido"))
    }
}
