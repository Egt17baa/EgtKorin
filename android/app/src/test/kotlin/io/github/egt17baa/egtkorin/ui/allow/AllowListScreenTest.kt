// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.allow

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class AllowListScreenTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `allowlist_remove - each row has a labelled 48 dp Quitar button`() {
        var removed: String? = null
        val state = AllowListState(domains = listOf("a.example", "b.example"), loading = false)
        val actions = AllowListActions(onRemove = { removed = it })
        rule.setContent { AuroraTheme { AllowListScreen(state, actions = actions) } }

        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasContentDescription("Quitar b.example"))
        rule
            .onNode(hasContentDescription("Quitar b.example"))
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals("b.example", removed)
    }

    @Test
    fun `typing a domain and Anadir adds it`() {
        var added: String? = null
        val actions = AllowListActions(onAdd = { added = it })
        rule.setContent { AuroraTheme { AllowListScreen(AllowListState(loading = false), actions = actions) } }
        rule.onNode(hasSetTextAction()).performScrollTo().performTextInput("example.com")
        rule
            .onNodeWithText("Añadir")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals("example.com", added)
    }

    @Test
    fun `a full list is explained`() {
        val state = AllowListState(loading = false, message = AllowMessage.Full)
        rule.setContent { AuroraTheme { AllowListScreen(state) } }
        rule.onNodeWithText("La lista de excepciones está llena; quita alguna antes de añadir otra.").assertExists()
    }

    /**
     * Engine review I5: an exception never claims to let a phishing or malware domain through. One under a recorded
     * phishing or malware block does not apply; the others may not apply (they cover ads and trackers only).
     */
    @Test
    fun `exceptions say whether they apply`() {
        val domains = listOf("a.example", "b.example")
        val state = AllowListState(domains = domains, loading = false, notApplying = setOf("a.example"))
        rule.setContent { AuroraTheme { AllowListScreen(state) } }

        val list = rule.onNode(hasScrollToNodeAction())
        list.performScrollToNode(hasText("No se aplica", substring = true))
        rule.onAllNodesWithText("No se aplica", substring = true).assertCountEquals(1)
        list.performScrollToNode(hasText("Puede no aplicarse", substring = true))
        rule.onAllNodesWithText("Puede no aplicarse", substring = true).assertCountEquals(1)
    }

    /**
     * Allow-categories: an exception granted for phishing or malware (from its block, confirmed) says what it lets
     * through, by name; it never says it covers ads and trackers only.
     */
    @Test
    fun `an exception granted for malware says what it lets through`() {
        val covers = mapOf("bad.example" to setOf(FilterCategory.ADS, FilterCategory.TRACKERS, FilterCategory.MALWARE))
        val state = AllowListState(domains = listOf("bad.example"), loading = false, covers = covers)
        rule.setContent { AuroraTheme { AllowListScreen(state) } }

        rule
            .onNodeWithText(
                "Deja pasar lo bloqueado como: Anuncios, Rastreadores, Malware. " +
                    "Sus subdominios, y el mismo nombre con o sin «www.», pueden seguir bloqueados como phishing o " +
                    "malware.",
            ).assertExists()
        rule.onAllNodesWithText("Puede no aplicarse", substring = true).assertCountEquals(0)
    }

    /**
     * While the block log cannot be read, an exception for a dangerous category says that it could not be checked, and
     * never that it covers ads and trackers only; a plain one says what it always did.
     */
    @Test
    fun `an exception granted for malware says it was not checked while the log is unreadable`() {
        val covers = mapOf("bad.example" to setOf(FilterCategory.ADS, FilterCategory.TRACKERS, FilterCategory.MALWARE))
        val state = mutableStateOf(AllowListState(listOf("bad.example"), false, covers = covers, logUnreadable = true))
        rule.setContent { AuroraTheme { AllowListScreen(state.value) } }
        val notChecked = "EgtKorin no ha podido comprobar si se aplica: no ha podido leer el registro de bloqueos."
        val plain = "Puede no aplicarse: solo cubre anuncios y rastreadores."

        rule.onAllNodesWithText("Deja pasar lo bloqueado como", substring = true).assertCountEquals(1)
        rule.onAllNodesWithText(notChecked).assertCountEquals(1)
        rule.onAllNodesWithText(plain).assertCountEquals(0)

        state.value = state.value.copy(domains = listOf("ads.example"), covers = emptyMap())
        rule.onAllNodesWithText(notChecked).assertCountEquals(0)
        rule.onAllNodesWithText(plain).assertCountEquals(1)
    }
}
