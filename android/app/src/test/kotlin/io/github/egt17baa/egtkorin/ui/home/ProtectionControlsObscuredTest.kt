// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import android.os.SystemClock
import android.view.MotionEvent
import androidx.activity.ComponentActivity
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isSelectable
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.allow.AllowListActions
import io.github.egt17baa.egtkorin.ui.allow.AllowListScreen
import io.github.egt17baa.egtkorin.ui.allow.AllowListState
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsActions
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsScreen
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsState
import io.github.egt17baa.egtkorin.ui.apps.PROTECTING
import io.github.egt17baa.egtkorin.ui.log.LogActions
import io.github.egt17baa.egtkorin.ui.log.LogItem
import io.github.egt17baa.egtkorin.ui.log.LogScreen
import io.github.egt17baa.egtkorin.ui.log.LogState
import io.github.egt17baa.egtkorin.ui.settings.SettingsActions
import io.github.egt17baa.egtkorin.ui.settings.SettingsScreen
import io.github.egt17baa.egtkorin.ui.settings.SettingsState
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * General audit A-I9 (CRY-020 class): the controls that lower the protection (the main switch, a module switch, a
 * pause, the app scanner's switch) ignore a touch that Android marks as passing under another app's window, wholly or
 * in part, and act on a clear one. The touches are real `MotionEvent`s with the window flags set.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class ProtectionControlsObscuredTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val obscured = listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)

    private val state =
        HomeState(
            engine = EngineStatus.Ready("0.1.0"),
            checking = false,
            filter = FilterState.Active(emptySet()),
            privateDnsBypass = false,
            settings = Settings(filterEnabled = true, categories = FilterCategory.entries.toSet()),
            apps = PROTECTING,
        )

    /** A tap (down, then up) at the centre of the node, dispatched to its Compose root with [flags]. */
    private fun SemanticsNodeInteraction.tap(flags: Int) {
        val node = fetchSemanticsNode()
        val view = (node.root as ViewRootForTest).view
        val center = node.boundsInRoot.center
        val down = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val properties =
                arrayOf(
                    MotionEvent.PointerProperties().apply {
                        id = 0
                        toolType = MotionEvent.TOOL_TYPE_FINGER
                    },
                )
            val coords =
                arrayOf(
                    MotionEvent.PointerCoords().apply {
                        x = center.x
                        y = center.y
                        pressure = 1f
                        size = 1f
                    },
                )
            val event =
                MotionEvent.obtain(down, down + 10, action, 1, properties, coords, 0, 0, 1f, 1f, 0, 0, 0, flags)
            rule.runOnUiThread { view.dispatchTouchEvent(event) }
            event.recycle()
            rule.waitForIdle()
        }
    }

    /** Obscured and partly obscured taps on [node] do nothing; a clear one acts once. */
    private fun checkGuarded(
        node: () -> SemanticsNodeInteraction,
        acted: () -> Int,
    ) {
        for (flags in obscured) node().performScrollTo().tap(flags)
        assertEquals(0, acted())
        rule.onNode(hasText("Otra app", substring = true)).assertExists()
        node().performScrollTo().tap(0)
        assertEquals(1, acted())
    }

    @Test
    fun `main switch, module switch and pause ignore obscured touches`() {
        var toggled = 0
        var module = 0
        var paused = 0
        val actions =
            HomeActions(
                onToggle = { toggled++ },
                onModule = { _, _ -> module++ },
                onPause = { paused++ },
            )
        rule.setContent { AuroraTheme { HomeScreen(state, actions = actions, notice = HomeNotice()) } }

        checkGuarded({ rule.onNode(isToggleable() and hasText("Protección")) }) { toggled }
        checkGuarded({ rule.onNode(isToggleable() and hasText("Antiphishing")) }) { module }
        checkGuarded({ rule.onNode(hasText("Pausar 15 min") and hasClickAction()) }) { paused }
    }

    @Test
    fun `the app scanner switch ignores obscured touches`() {
        var changed = 0
        val actions = AppScanSettingsActions(onEnabled = { changed++ })
        rule.setContent {
            AuroraTheme { AppScanSettingsScreen(AppScanSettingsState(apps = PROTECTING), actions = actions) }
        }

        checkGuarded({ rule.onNode(isToggleable() and hasText("Antivirus de apps")) }) { changed }
    }

    /** Review andc I3: «Añadir» lets a domain through the filter, so it ignores obscured touches too. */
    @Test
    fun `adding an allowed domain ignores obscured touches`() {
        val added = mutableListOf<String>()
        val actions = AllowListActions(onAdd = { added += it })
        rule.setContent {
            AuroraTheme { AllowListScreen(AllowListState(loading = false), actions = actions) }
        }
        rule.onNode(hasSetTextAction()).performTextInput("ads.example")

        checkGuarded({ rule.onNode(hasText("Añadir") and hasClickAction()) }) { added.size }
        assertEquals(listOf("ads.example"), added)
    }

    /** Review andc M5: the outgoing DNS and «Actualizar solo con Wi-Fi» change what protects; both ignore them. */
    @Test
    fun `the dns choice and the wifi only switch ignore obscured touches`() {
        var upstream = 0
        var wifi = 0
        val actions = SettingsActions(onUpstream = { upstream++ }, onUpdateOnlyUnmetered = { wifi++ })
        rule.setContent { AuroraTheme { SettingsScreen(SettingsState(), actions = actions) } }

        checkGuarded({ rule.onNode(isSelectable() and hasText("Cloudflare")) }) { upstream }
        checkGuarded({ rule.onNode(isToggleable() and hasText("Actualizar solo con Wi-Fi")) }) { wifi }
    }

    /** Review andc M5: «Borrar registro» erases what was blocked, so it ignores obscured touches. */
    @Test
    fun `clearing the log ignores obscured touches`() {
        var cleared = 0
        val item = LogItem(1, "evil.example", FilterCategory.PHISHING, null, 0, allowed = false)
        val state = LogState(items = listOf(item), loading = false)
        rule.setContent { AuroraTheme { LogScreen(state, actions = LogActions(onClear = { cleared++ })) } }

        checkGuarded({ rule.onNode(hasText("Borrar registro") and hasClickAction()) }) { cleared }
    }
}
