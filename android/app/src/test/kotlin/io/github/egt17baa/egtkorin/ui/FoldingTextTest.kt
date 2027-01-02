// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.content.Context
import android.content.res.Configuration
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.util.Locale

/** A text shown short, and whole with one tap ([FoldingText]). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class FoldingTextTest {
    @get:Rule
    val rule = createComposeRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val text = FoldedText.BOOT_UNSEEN
    private val short = context.getString(text.short)
    private val full = context.getString(text.full)

    @Composable
    private fun Shown(key: Any? = null) = FoldingText(text, Color.Unspecified, key = key)

    private fun show(content: @Composable () -> Unit) = rule.setContent { AuroraTheme { content() } }

    private fun assertOpen(open: Boolean) {
        rule.onNodeWithText(if (open) full else short).assertExists()
        rule.onNodeWithText(if (open) short else full).assertDoesNotExist()
        rule.onNodeWithText(if (open) "Menos detalles" else "Más detalles").assertExists()
        rule.onNodeWithText(if (open) "Más detalles" else "Menos detalles").assertDoesNotExist()
    }

    @Test
    fun `short at first, whole in its place with a tap, and short again with another`() {
        show { Column(Modifier.verticalScroll(rememberScrollState())) { Shown() } }
        assertOpen(false)
        rule.onNodeWithText("Más detalles").assertHeightIsAtLeast(48.dp).performClick()
        assertOpen(true)
        rule.onNodeWithText("Menos detalles").performScrollTo().performClick()
        assertOpen(false)
    }

    @Test
    fun `it outlives a rotation`() {
        val restoration = StateRestorationTester(rule)
        restoration.setContent { AuroraTheme { Column(Modifier.verticalScroll(rememberScrollState())) { Shown() } } }
        rule.onNodeWithText("Más detalles").performClick()
        restoration.emulateSavedInstanceStateRestore()
        assertOpen(true)
    }

    @Test
    fun `it outlives being scrolled away, and only its own row is open`() {
        lateinit var scope: CoroutineScope
        lateinit var scroll: suspend (Int) -> Unit
        show {
            scope = rememberCoroutineScope()
            val state = rememberLazyListState()
            scroll = { state.scrollToItem(it) }
            LazyColumn(state = state) {
                item { Shown(key = 0) }
                items(20) { Spacer(Modifier.height(400.dp)) }
                item { Shown(key = 1) }
            }
        }
        rule.onNodeWithText("Más detalles").performClick()
        rule.runOnIdle { scope.launch { scroll(21) } }
        assertOpen(false)
        rule.runOnIdle { scope.launch { scroll(0) } }
        assertOpen(true)
    }

    @Test
    fun `whoever comes back finds it short`() {
        var here by mutableStateOf(true)
        show { if (here) Column(Modifier.verticalScroll(rememberScrollState())) { Shown() } else Text("otra") }
        rule.onNodeWithText("Más detalles").performClick()
        here = false
        rule.onNodeWithText("otra").assertExists()
        here = true
        assertOpen(false)
    }

    /** Which of the two it is, and the other offered, to who hears it. */
    @Test
    fun `a screen reader opens and closes it`() {
        show { Column(Modifier.verticalScroll(rememberScrollState())) { Shown() } }
        rule
            .onNodeWithText("Más detalles")
            .assert(SemanticsMatcher.keyNotDefined(SemanticsActions.Collapse))
            .performSemanticsAction(SemanticsActions.Expand)
        assertOpen(true)
        rule
            .onNodeWithText("Menos detalles")
            .assert(SemanticsMatcher.keyNotDefined(SemanticsActions.Expand))
            .performSemanticsAction(SemanticsActions.Collapse)
        assertOpen(false)
    }

    @Test
    @Config(qualifiers = "es-$SMALL_PHONE")
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun `with the largest letter nothing is cut, and the button has room for a finger`() {
        show {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, LARGEST_LETTER)) {
                Column(Modifier.verticalScroll(rememberScrollState())) { Shown() }
            }
        }
        for ((words, button) in listOf(short to "Más detalles", full to "Menos detalles")) {
            rule.assertWhole(words, rule.onNodeWithText(words))
            val toggle = rule.onNode(hasText(button)).performScrollTo()
            toggle.assertIsDisplayed().assertHeightIsAtLeast(48.dp).performClick()
        }
    }

    /** One more is a decision, never a convenience: see what may not be folded in [FoldedText]. */
    @Test
    fun `only these texts are folded`() {
        assertEquals(
            listOf("BOOT_UNSEEN", "BOOT_FILTER_FAILED", "BOOT_WATCH_FAILED"),
            FoldedText.entries.map { it.name },
        )
    }

    @Test
    fun `what is in sight is short, in both languages`() {
        for (tag in listOf("es", "en")) {
            val there = Configuration(context.resources.configuration).apply { setLocale(Locale.forLanguageTag(tag)) }
            val resources = context.createConfigurationContext(there).resources
            for (folded in FoldedText.entries) {
                val seen = resources.getString(folded.short)
                assertTrue("$tag $folded: ${seen.length}", seen.length <= 260)
                assertTrue("$tag $folded", resources.getString(folded.full).length > seen.length)
            }
            assertTrue(resources.getString(R.string.details_more).isNotBlank())
        }
    }
}
