// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import android.content.Context
import android.os.SystemClock
import android.view.MotionEvent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.LARGEST_LETTER
import io.github.egt17baa.egtkorin.ui.SMALL_PHONE
import io.github.egt17baa.egtkorin.ui.assertWhole
import io.github.egt17baa.egtkorin.ui.settings.LegalPage
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

private const val SPANISH_TEXT =
    "El filtro usa la función VPN de Android solo para recibir las consultas DNS, las que hace el" +
        " móvil para encontrar cada web o servicio; el resto de tu tráfico no pasa por EgtKorin. " +
        "Mientras esté activado, Android deja de usar «DNS privado: Automático» y envía esas " +
        "consultas a EgtKorin. EgtKorin bloquea las que están en sus listas y reenvía las demás, sin " +
        "cifrar, al DNS de salida elegido (ahora, %1\$s). Ese servicio las recibe junto con la " +
        "dirección IP de tu red, y, como van sin cifrar, también puede verlas quien controle la red " +
        "que usas, por ejemplo la wifi. Puedes cambiar el DNS de salida en Ajustes, donde también " +
        "está lo que el filtro no cubre."

private const val ENGLISH_TEXT =
    "The filter uses Android's VPN feature only to receive DNS queries, the ones the phone makes " +
        "to find each site or service; the rest of your traffic does not go through EgtKorin. While " +
        "it is on, Android stops using “Private DNS: Automatic” and sends those queries to EgtKorin. " +
        "EgtKorin blocks the ones in its lists and forwards the rest, unencrypted, to the chosen " +
        "outgoing DNS (now, %1\$s). That service receives them together with your network's IP address" +
        " and, as they are unencrypted, whoever controls the network you use, such as the Wi-Fi, can " +
        "also see them. You can change the outgoing DNS in Settings, where you can also see what the " +
        "filter does not cover."

private const val SPANISH_UNKNOWN =
    "El filtro usa la función VPN de Android solo para recibir las consultas DNS, las que hace el " +
        "móvil para encontrar cada web o servicio; el resto de tu tráfico no pasa por EgtKorin. Mientras" +
        " esté activado, Android deja de usar «DNS privado: Automático» y envía esas consultas a " +
        "EgtKorin. EgtKorin bloquea las que están en sus listas y reenvía las demás, sin cifrar, al DNS " +
        "de salida elegido en Ajustes; ahora no ha podido leer cuál es. Ese servicio las recibe junto " +
        "con la dirección IP de tu red, y, como van sin cifrar, también puede verlas quien controle la " +
        "red que usas, por ejemplo la wifi. Puedes cambiar el DNS de salida en Ajustes, donde también " +
        "está lo que el filtro no cubre."

private const val ENGLISH_UNKNOWN =
    "The filter uses Android's VPN feature only to receive DNS queries, the ones the phone makes to " +
        "find each site or service; the rest of your traffic does not go through EgtKorin. While it is " +
        "on, Android stops using “Private DNS: Automatic” and sends those queries to EgtKorin. EgtKorin " +
        "blocks the ones in its lists and forwards the rest, unencrypted, to the outgoing DNS chosen in " +
        "Settings; it could not read which one that is now. That service receives them together with " +
        "your network's IP address and, as they are unencrypted, whoever controls the network you use, " +
        "such as the Wi-Fi, can also see them. You can change the outgoing DNS in Settings, where you " +
        "can also see what the filter does not cover."

/** The notice before the filter is turned on for the first time, on a small phone with the largest letter. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Suppress("AbstractClassCanBeConcreteClass") // JUnit runs only the languages.
abstract class FilterFirstStartTest(
    private val text: String,
    private val unknown: String,
) {
    @get:Rule
    val rule = createComposeRule()

    private val done = mutableListOf<String>()
    private var state by mutableStateOf(
        HomeState(EngineStatus.Ready("0.1.0"), checking = false, filter = FilterState.Off),
    )
    private val actions =
        HomeActions(
            onToggle = { done += "filter $it" },
            onLegalPage = { done += "page $it" },
            onFilterNoticeAccepted = {
                done += "accepted"
                state = state.copy(settings = state.settings.copy(filterNoticeAccepted = true))
            },
        )

    private fun str(id: Int): String = ApplicationProvider.getApplicationContext<Context>().getString(id)

    private fun show(settings: Settings = Settings()) {
        state = state.copy(settings = settings)
        rule.setContent { AuroraTheme { HomeScreen(state, actions = actions) } }
    }

    private fun flip() {
        rule.onNode(isToggleable() and hasText(str(R.string.protection_switch))).performScrollTo().performClick()
        rule.waitForIdle()
    }

    private fun asked() = rule.onAllNodes(isDialog()).fetchSemanticsNodes().size

    private fun inDialog(text: String) = rule.onNode(hasText(text) and hasAnyAncestor(isDialog()))

    @Test
    fun the_filter_does_not_start_until_the_notice_is_accepted() {
        show()
        repeat(2) {
            flip()
            assertEquals("asked at each try", 1, asked())
            assertEquals(emptyList<String>(), done)
            inDialog(str(R.string.filter_first_start_cancel)).performClick()
            rule.waitForIdle()
            assertEquals(0, asked())
            assertEquals(emptyList<String>(), done)
        }

        flip()
        inDialog(str(R.string.filter_first_start_confirm)).performClick()
        rule.waitForIdle()
        assertEquals(listOf("accepted", "filter true"), done)
        assertEquals(0, asked())

        // And never again.
        flip()
        assertEquals(0, asked())
        assertEquals(listOf("accepted", "filter true", "filter true"), done)
    }

    @Test
    fun turning_the_filter_off_asks_nothing() {
        show(Settings(filterEnabled = true))
        flip()
        assertEquals(0, asked())
        assertEquals(listOf("filter false"), done)
    }

    @Test
    fun it_names_who_gets_the_queries_and_is_read_whole() {
        val names =
            mapOf(
                Upstream.QUAD9 to R.string.upstream_quad9,
                Upstream.CLOUDFLARE to R.string.upstream_cloudflare,
                Upstream.OPERATOR to R.string.upstream_operator,
            )
        show()
        for ((upstream, name) in names) {
            state = state.copy(settings = Settings(upstream = upstream))
            rule.waitForIdle()
            flip()
            inDialog(str(R.string.filter_first_start_title)).assertIsDisplayed()
            val whole = text.replace("%1\$s", str(name))
            rule.assertWhole(whole, inDialog(whole).performScrollTo())
            inDialog(str(R.string.filter_first_start_confirm)).assertIsDisplayed()
            inDialog(str(R.string.filter_first_start_cancel)).assertIsDisplayed().performClick()
            rule.waitForIdle()
        }
    }

    @Test
    fun a_private_dns_server_is_said_before_the_filter_is_turned_on() {
        show()
        val warning = str(R.string.private_dns_server_set)
        flip()
        inDialog(warning).assertDoesNotExist()
        state = state.copy(privateDnsServerSet = true)
        rule.waitForIdle()
        rule.assertWhole(warning, inDialog(warning).performScrollTo())
    }

    /** Settings that were not read name no outgoing DNS: what is shown instead of them is not what was chosen. */
    @Test
    fun with_settings_not_read_it_names_no_dns() {
        val read = state
        show()
        for (unread in listOf(read.copy(settingsAssumed = true), read.copy(settingsFailed = true))) {
            state = unread
            rule.waitForIdle()
            flip()
            rule.assertWhole(unknown, inDialog(unknown).performScrollTo())
            // Read meanwhile: it says which one.
            state = read
            rule.waitForIdle()
            inDialog(text.replace("%1\$s", str(R.string.upstream_quad9))).assertExists()
            inDialog(str(R.string.filter_first_start_cancel)).performClick()
            rule.waitForIdle()
        }
    }

    /** The two documents of the app, from the first start and not only in the settings. */
    @Test
    fun the_legal_documents_are_on_home_until_the_notice_is_accepted() {
        show()
        for (page in LegalPage.entries) {
            val link = hasText(str(page.label), substring = true) and hasClickAction()
            rule
                .onNode(link)
                .performScrollTo()
                .assertHeightIsAtLeast(48.dp)
                .performClick()
        }
        assertEquals(LegalPage.entries.map { "page $it" }, done)

        state = state.copy(settings = state.settings.copy(filterNoticeAccepted = true))
        rule.waitForIdle()
        for (page in LegalPage.entries) {
            rule.onAllNodes(hasText(str(page.label), substring = true)).assertCountEquals(0)
        }
    }

    /** A touch through another app's window turns nothing on, and the dialog says why. */
    @Test
    fun it_ignores_a_touch_through_another_window() {
        show()
        flip()
        for (flags in listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
            tap(str(R.string.filter_first_start_confirm), flags)
            assertEquals(emptyList<String>(), done)
            assertEquals(1, asked())
        }
        rule.onAllNodes(hasText(str(R.string.obscured_touch_rejected))).assertCountEquals(1)
        tap(str(R.string.filter_first_start_confirm), 0)
        assertEquals(listOf("accepted", "filter true"), done)
    }

    private fun tap(
        label: String,
        flags: Int,
    ) {
        val node = rule.onNodeWithText(label).fetchSemanticsNode()
        val view = (node.root as ViewRootForTest).view
        val at = node.boundsInRoot.center
        val down = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val properties = MotionEvent.PointerProperties().apply { toolType = MotionEvent.TOOL_TYPE_FINGER }
            val coords =
                MotionEvent.PointerCoords().apply {
                    x = at.x
                    y = at.y
                    pressure = 1f
                    size = 1f
                }
            val event =
                MotionEvent.obtain(
                    down,
                    down + 10,
                    action,
                    1,
                    arrayOf(properties),
                    arrayOf(coords),
                    0,
                    0,
                    1f,
                    1f,
                    0,
                    0,
                    0,
                    flags,
                )
            rule.runOnUiThread { view.dispatchTouchEvent(event) }
            event.recycle()
            rule.waitForIdle()
        }
    }
}

@Config(sdk = [35], qualifiers = "es-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class FilterFirstStartSpanishTest : FilterFirstStartTest(SPANISH_TEXT, SPANISH_UNKNOWN)

@Config(sdk = [35], qualifiers = "en-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class FilterFirstStartEnglishTest : FilterFirstStartTest(ENGLISH_TEXT, ENGLISH_UNKNOWN)
