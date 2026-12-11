// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.allow

import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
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

        rule
            .onNode(hasContentDescription("Quitar b.example"))
            .performScrollTo()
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
}
