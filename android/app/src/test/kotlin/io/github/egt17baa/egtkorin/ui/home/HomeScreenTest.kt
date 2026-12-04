// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.github.egt17baa.egtkorin.lists.SnapshotState
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.time.Instant

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class HomeScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val partial =
        HomeState(
            engine = EngineStatus.Ready("0.1.0"),
            lists = SnapshotState.Verified(Instant.EPOCH, emptyList()),
            modules = ModuleKind.entries.map { ModuleCard(it) },
            checking = false,
        )

    private fun show(state: HomeState) = rule.setContent { AuroraTheme { HomeScreen(state) } }

    @Test
    fun `partial state shows Proteccion parcial and never Estas protegido`() {
        show(partial)
        rule.onNodeWithText("Protección parcial").assertExists()
        rule.onNodeWithText("Estás protegido").assertDoesNotExist()
    }

    @Test
    fun `scan button is disabled and says it arrives soon`() {
        show(partial)
        rule.onNodeWithText("Analizar ahora").assertIsNotEnabled()
        rule.onNodeWithText("Disponible pronto").assertExists()
    }

    @Test
    fun `the four modules are listed`() {
        show(partial)
        listOf("Antivirus", "Antiphishing", "Anuncios", "Rastreadores").forEach {
            rule.onNodeWithText(it).assertExists()
        }
    }

    @Test
    fun `network apps and advanced tabs show Proximamente`() {
        show(partial)
        listOf("Red", "Apps", "Avanzado").forEach { tab ->
            rule.onNodeWithText(tab).performClick()
            rule.onNodeWithText("Próximamente").assertExists()
        }
        rule.onNodeWithText("Inicio").performClick()
        rule.onNodeWithText("Protección parcial").assertExists()
    }

    @Test
    fun `shield card is announced with status, detail and engine version`() {
        show(partial)
        rule
            .onNode(
                hasContentDescription(
                    "Estado de la protección: Protección parcial. " +
                        "Los módulos de protección aún no están activos. Motor 0.1.0",
                ),
            ).assertExists()
    }

    @Test
    fun `every module card has a content description`() {
        show(partial)
        listOf("Antivirus", "Antiphishing", "Anuncios", "Rastreadores").forEach {
            rule.onNode(hasContentDescription("$it: No activo, Sin datos todavía")).assertExists()
        }
    }

    @Test
    fun `unavailable engine says protection is unavailable`() {
        show(partial.copy(engine = EngineStatus.Unavailable, lists = SnapshotState.EngineUnavailable))
        rule.onNodeWithText("Protección no disponible").assertExists()
        rule.onNodeWithText("Estás protegido").assertDoesNotExist()
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26])
class HomeScreenLegacyApiTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `renders on API 26 without blur and shows Partial protection in English`() {
        val state =
            HomeState(
                EngineStatus.Ready("0.1.0"),
                SnapshotState.Verified(Instant.EPOCH, emptyList()),
                ModuleKind.entries.map { ModuleCard(it) },
                checking = false,
            )
        rule.setContent { AuroraTheme { HomeScreen(state) } }
        rule.onNodeWithText("Partial protection").assertExists()
        rule.onNodeWithText("You are protected").assertDoesNotExist()
    }
}
