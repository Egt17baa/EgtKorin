// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class AppScanSettingsScreenTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `the three settings, each a 48 dp target`() {
        val calls = mutableListOf<String>()
        val actions =
            AppScanSettingsActions(
                onEnabled = { calls += "enabled:$it" },
                onScanSystemApps = { calls += "system:$it" },
                scan = ScanPanelActions(onScanNow = { calls += "scan" }),
            )
        val state = AppScanSettingsState(apps = PROTECTING)
        rule.setContent { AuroraTheme { AppScanSettingsScreen(state, actions = actions) } }

        rule
            .onNodeWithText("Antivirus de apps")
            .assertIsOn()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        rule
            .onNodeWithText("Analizar también las apps del sistema", substring = true)
            .assertIsOff()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        rule
            .onNodeWithText("Analizar ahora")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals(listOf("enabled:false", "system:true", "scan"), calls)
    }

    /** Counsel's words: when a new app may not be seen at once. */
    @Test
    fun `the screen says what the app antivirus does not cover`() {
        rule.setContent { AuroraTheme { AppScanSettingsScreen(AppScanSettingsState()) } }
        val title = "Lo que el antivirus de apps no cubre"
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(title))
        rule.onNodeWithText(title).assertExists()
        rule
            .onNodeWithText(
                "La lista de malware conocido no lo tiene todo, y en una versión pueden faltar entradas que otra sí " +
                    "tenía. Que una app no coincida no garantiza nada sobre ella.",
            ).assertExists()
        rule
            .onNodeWithText(
                "Con el filtro o la vigilancia de Descargas en tiempo real en marcha, EgtKorin suele " +
                    "enterarse al momento de una app nueva, aunque no siempre. Si no se entera, la revisa cuando " +
                    "abres EgtKorin o en la revisión de apps de cada 15 minutos, que Android puede retrasar. " +
                    "Mientras el primer análisis de apps esté en pausa, alguna app nueva puede quedar sin " +
                    "revisar hasta que lo reanudes.",
            ).assertExists()
        rule
            .onNodeWithText(
                "EgtKorin solo reconoce los rastreadores de su lista. Que una app no muestre ninguno no quiere " +
                    "decir que no los lleve.",
            ).assertExists()
        val profile =
            rule.onNodeWithText(
                "EgtKorin solo cubre el usuario o perfil del móvil en el que está instalado. No filtra las " +
                    "conexiones ni analiza las apps y los archivos de los demás: por ejemplo, un perfil de trabajo, " +
                    "un espacio privado u otro usuario.",
            )
        profile.assertExists()
        // The last of the card.
        val above = rule.onNodeWithText("los rastreadores de su lista", substring = true)
        assertTrue(profile.getUnclippedBoundsInRoot().top >= above.getUnclippedBoundsInRoot().bottom)
    }

    @Test
    fun `a failed settings read is said`() {
        rule.setContent { AuroraTheme { AppScanSettingsScreen(AppScanSettingsState(settingsFailed = true)) } }
        rule.onNodeWithText("No se pudieron leer o guardar los ajustes del antivirus de apps.").assertExists()
    }
}
