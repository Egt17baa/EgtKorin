// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.log

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredWidth
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class LogScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val state =
        LogState(
            items =
                listOf(
                    LogItem(2, "ads.example", FilterCategory.ADS, null, 0, allowed = false),
                    LogItem(1, "ok.example", FilterCategory.ADS, "Browser", 0, allowed = true),
                ),
            loading = false,
        )

    @Test
    fun `log_allow_button_adds_exception - the button carries the domain`() {
        var allowed: String? = null
        rule.setContent { AuroraTheme { LogScreen(state, actions = LogActions(onAllow = { d, _ -> allowed = d })) } }

        rule
            .onNode(hasContentDescription("Permitir este dominio: ads.example"))
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals("ads.example", allowed)
        rule.onNodeWithText("Permitido").assertExists()
        rule.onNodeWithText("Anuncios · Browser · ${Formats.dateTime(0)}").assertExists()
    }

    /** [rows] and what is said of them: no app is named when none is known, and why is said once. */
    private fun assertAppSaidOnlyWhenKnown(
        ads: String,
        why: String,
        unknown: String,
    ) {
        // As an earlier version stored it too: the row has no app, and nothing of it says so.
        var log by mutableStateOf(state)
        rule.setContent { AuroraTheme { LogScreen(log) } }
        rule.onAllNodesWithText(why).assertCountEquals(1)
        for (line in listOf("$ads · ${Formats.dateTime(0)}", "$ads · Browser · ${Formats.dateTime(0)}")) {
            rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(line))
            rule.onNodeWithText(unknown, substring = true, ignoreCase = true).assertDoesNotExist()
        }

        log = LogState(loading = false)
        rule.waitForIdle()
        rule.onNodeWithText(why).assertDoesNotExist()
    }

    @Test
    fun `an app that is not known is not named, and the log says why once`() =
        assertAppSaidOnlyWhenKnown(
            "Anuncios",
            "EgtKorin casi nunca llega a saber qué app pidió cada sitio. Cuando lo sabe, pone su nombre.",
            "app desconocida",
        )

    @Test
    @Config(qualifiers = "en")
    fun `an app that is not known is not named, and the log says why once - in English`() =
        assertAppSaidOnlyWhenKnown(
            "Ads",
            "EgtKorin can almost never tell which app asked for each site. When it can, it shows its name.",
            "unknown app",
        )

    /** Each line of a long name but the last ends at one of its dots; the exception is for the exact name. */
    @Test
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun `a long name is broken after a dot, and the exact one is allowed`() {
        val name = "metrics-collector.region-seven.measurement-service.example-network.example"
        val row = LogItem(1, name, FilterCategory.ADS, null, 0, allowed = false)
        var allowed: String? = null
        var letter by mutableStateOf(1f)
        rule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(1f, letter)) {
                Box(Modifier.requiredWidth(360.dp)) {
                    val actions = LogActions(onAllow = { d, _ -> allowed = d })
                    AuroraTheme { LogScreen(LogState(items = listOf(row), loading = false), actions = actions) }
                }
            }
        }
        for (scale in listOf(1f, 1.3f, 1.5f)) {
            letter = scale
            rule.waitForIdle()
            val layouts = mutableListOf<TextLayoutResult>()
            rule.onNodeWithText(name).performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
            val drawn = layouts.single()
            val lines =
                (0 until drawn.lineCount).map { i ->
                    val end = drawn.getLineEnd(i, visibleEnd = true)
                    val shown = drawn.layoutInput.text.substring(drawn.getLineStart(i), end)
                    shown.filter { it != '\u200B' }
                }
            assertTrue("$scale: $lines", lines.size > 1)
            assertTrue("$scale: $lines", lines.dropLast(1).all { it.endsWith(".") })
            assertEquals(name, lines.joinToString(""))
        }
        rule.onNode(hasContentDescription("Permitir este dominio: $name")).performScrollTo().performClick()
        assertEquals(name, allowed)
    }

    /**
     * «Permitir este dominio» is offered for a `trackers` block as for an `ads` one (at once, with no
     * confirmation), and the exception it asks for is for that block's domain and category.
     */
    @Test
    fun `allow button is offered for a trackers block as for an ads one`() {
        val blocks =
            LogState(
                items =
                    listOf(
                        LogItem(2, "ads.example", FilterCategory.ADS, null, 0, allowed = false),
                        LogItem(1, "trackers.example", FilterCategory.TRACKERS, null, 0, allowed = false),
                    ),
                loading = false,
            )
        val allowed = mutableListOf<Pair<String, FilterCategory>>()
        val actions = LogActions(onAllow = { d, c -> allowed += d to c })
        rule.setContent { AuroraTheme { LogScreen(blocks, actions = actions) } }

        for (domain in listOf("ads.example", "trackers.example")) {
            rule
                .onNode(hasContentDescription("Permitir este dominio: $domain"))
                .performScrollTo()
                .assertHeightIsAtLeast(48.dp)
                .performClick()
        }

        assertEquals(
            listOf("ads.example" to FilterCategory.ADS, "trackers.example" to FilterCategory.TRACKERS),
            allowed,
        )
    }

    @Test
    fun `category chips filter and the back button is reachable`() {
        var filter: FilterCategory? = FilterCategory.MALWARE
        var back = false
        rule.setContent {
            AuroraTheme { LogScreen(state, actions = LogActions(onFilter = { filter = it }, onBack = { back = true })) }
        }
        rule
            .onNodeWithText("Todo")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        rule
            .onNodeWithText("‹ Atrás")
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals(null, filter)
        assertEquals(true, back)
    }

    @Test
    fun `empty log says so`() {
        rule.setContent { AuroraTheme { LogScreen(LogState(loading = false)) } }
        rule.onNodeWithText("No hay bloqueos que mostrar.").assertExists()
    }

    /** What the screen does not show may have been blocked all the same: it never says that nothing was. */
    @Test
    fun `a filter with no rows and a cleared log do not say that nothing was blocked`() {
        val rows = listOf(LogItem(1, "ads.example", FilterCategory.ADS, null, 0, allowed = false))
        var log by mutableStateOf(LogState(items = rows, loading = false))
        val actions =
            LogActions(onFilter = { log = log.copy(filter = it) }, onClear = { log = log.copy(items = emptyList()) })
        rule.setContent { AuroraTheme { LogScreen(log, actions = actions) } }
        rule.onNodeWithText("No hay bloqueos que mostrar.").assertDoesNotExist()

        rule.onNodeWithText("Phishing").performScrollTo().performClick()
        rule.onNodeWithText("No hay bloqueos que mostrar.").assertExists()
        rule.onNodeWithText("No se ha bloqueado nada", substring = true).assertDoesNotExist()

        rule.onNodeWithText("Todo").performScrollTo().performClick()
        rule.onNodeWithText("ads.example").assertExists()
        rule.onNodeWithText("Borrar registro").performScrollTo().performClick()
        rule.onNodeWithText("No hay bloqueos que mostrar.").assertExists()
        rule.onNodeWithText("No se ha bloqueado nada", substring = true).assertDoesNotExist()
    }

    @Test
    fun `clear_log_button - is reachable and asks to clear`() {
        var cleared = false
        rule.setContent { AuroraTheme { LogScreen(state, actions = LogActions(onClear = { cleared = true })) } }

        rule
            .onNodeWithText("Borrar registro")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals(true, cleared)
    }

    @Test
    fun `an empty log has nothing to clear`() {
        rule.setContent { AuroraTheme { LogScreen(LogState(loading = false)) } }
        rule.onNodeWithText("Borrar registro").assertDoesNotExist()
    }

    /**
     * Allow-categories: a phishing or malware block can be allowed from its own row, but only through a confirmation
     * that names the risk; nothing is allowed until «Permitir de todos modos», and then exactly that block's category.
     * One already allowed for its category reads «Permitido».
     */
    @Test
    fun `a danger block is allowed only after a confirmation that names the risk`() {
        val danger =
            LogState(
                items =
                    listOf(
                        LogItem(2, "evil.example", FilterCategory.PHISHING, null, 0, allowed = false),
                        LogItem(1, "worse.example", FilterCategory.MALWARE, null, 0, allowed = true),
                    ),
                loading = false,
            )
        val granted = mutableListOf<Pair<String, FilterCategory>>()
        rule.setContent {
            AuroraTheme { LogScreen(danger, actions = LogActions(onAllow = { d, c -> granted += d to c })) }
        }

        rule.onNodeWithText("No se puede permitir desde aquí", substring = true).assertDoesNotExist()
        rule.onAllNodesWithText("Permitido").assertCountEquals(1)
        rule.onNodeWithText("Permitir este dominio").performClick()
        assertTrue("nothing before the confirmation", granted.isEmpty())
        rule.onNodeWithText("evil.example coincide con una lista de phishing", substring = true).assertExists()
        rule.onNodeWithText("Cerrar").performClick()
        assertTrue(granted.isEmpty())
        rule.onNodeWithText("Permitir este dominio").performClick()
        rule.onNodeWithText("Permitir de todos modos").performClick()
        assertEquals(listOf("evil.example" to FilterCategory.PHISHING), granted)
    }

    /** Review m3: a malware block's confirmation names malware, never phishing, and grants malware. */
    @Test
    fun a_malware_block_names_malware() {
        val danger =
            LogState(
                items = listOf(LogItem(1, "worse.example", FilterCategory.MALWARE, null, 0, allowed = false)),
                loading = false,
            )
        val granted = mutableListOf<Pair<String, FilterCategory>>()
        rule.setContent {
            AuroraTheme { LogScreen(danger, actions = LogActions(onAllow = { d, c -> granted += d to c })) }
        }

        rule.onNodeWithText("Permitir este dominio").performClick()
        rule.onNodeWithText("worse.example coincide con una lista de malware conocido", substring = true).assertExists()
        rule.onNodeWithText("phishing", substring = true).assertDoesNotExist()
        rule.onNodeWithText("Permitir de todos modos").performClick()
        assertEquals(listOf("worse.example" to FilterCategory.MALWARE), granted)
    }
}
