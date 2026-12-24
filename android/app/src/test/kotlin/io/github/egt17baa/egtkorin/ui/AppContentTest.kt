// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppDetailRequests
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.Refusal
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.apps.AppDetailSources
import io.github.egt17baa.egtkorin.ui.apps.AppDetailViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppScanAccess
import io.github.egt17baa.egtkorin.ui.apps.FakeAppsSources
import io.github.egt17baa.egtkorin.ui.check.CheckViewModel
import io.github.egt17baa.egtkorin.ui.home.HomeSources
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.home.PermissionGate
import io.github.egt17baa.egtkorin.ui.home.ProtectionSwitch
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.flowOf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** No `MainActivity` and no `AppGraph` (decisions D5): the real navigation over view models on fakes. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class AppContentTest {
    @get:Rule
    val rule = createComposeRule()

    private val requests = AppDetailRequests()
    private val home =
        HomeViewModel(
            NativeLoader {},
            HomeSources(
                FakeFilterControls(),
                MemorySettings().settings,
                flowOf(null),
                { null },
                { 0L },
                appScan = AppScanAccess(FakeAppsSources().sources(), {}, { true }, { true }),
            ),
            dispatcher = Dispatchers.Unconfined,
            engineVersion = { "1" },
        )
    private val detail =
        AppDetailViewModel(
            AppDetailSources(
                row = { flowOf(null) },
                trust = flowOf(emptyList()),
                settings = flowOf(Settings(appScanEnabled = true)),
                capabilities = { ActiveCapabilities(null, null, null) },
                facts = { _, _ -> null },
                trackers = { emptyMap() },
                trustApp = {},
                untrustApp = {},
                cancelAlert = {},
                scan = { names, force ->
                    scans += names.toList() to force
                    0
                },
                clock = { 0 },
            ),
            dispatcher = Dispatchers.Unconfined,
        )
    private val answer = CompletableDeferred<CheckResult>()
    private val check =
        CheckViewModel(
            checkTextCall = { answer.await() },
            checkQrCall = { answer.await() },
            readQr = { error("no image") },
            dispatcher = Dispatchers.Unconfined,
        )
    private var systemBack: OnBackPressedDispatcher? = null
    private val scans = mutableListOf<Pair<List<String>, Boolean>>()
    private val owner = TestLifecycleOwner()
    private val gate =
        object : PermissionGate {
            override fun requestVpnIfNeeded() = true

            override fun notificationsGranted() = true

            override fun requestNotifications() = Unit
        }

    private fun show() {
        val models =
            ScreenModels(
                home = { home },
                log = { error("not shown") },
                allowList = { error("not shown") },
                settings = { error("not shown") },
                appScanSettings = { error("not shown") },
                appList = { error("not shown") },
                appDetail = { detail },
                licenses = { error("not shown") },
                check = { check },
                liveQrScan = { ZxingLiveQrScan() },
            )
        rule.setContent {
            systemBack = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
            CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                AppContent(models, ProtectionSwitch(gate, {}, {}), {}, requests, SystemScreenUi({}))
            }
        }
        rule.waitForIdle()
    }

    @After
    fun tearDown() {
        home.close()
        detail.close()
    }

    @Test
    fun alert_intent_opens_app_detail() {
        show()
        rule.onNodeWithText("Inicio").assertExists()

        requests.request("com.example.found")
        rule.waitForIdle()

        rule.onNodeWithText("com.example.found", substring = true).assertExists()
        rule.onNodeWithText("Esta app ya no está instalada o aún no se ha analizado.").assertExists()
        assertNull("the request is consumed", requests.pending.value)
    }

    @Test
    fun `a request made before the UI exists is still shown`() {
        requests.request("com.example.early")
        show()

        rule.onNodeWithText("com.example.early", substring = true).assertExists()
        assertNull(requests.pending.value)
    }

    @Test
    fun invalid_request_is_consumed_without_navigating() {
        show()

        requests.request("not a package")
        rule.waitForIdle()

        assertNull(requests.pending.value)
        rule.onNodeWithText("Inicio").assertExists()
        rule.onNodeWithText("not a package", substring = true).assertDoesNotExist()
    }

    @Test
    fun details_replaced_by_a_request_still_refresh_on_the_next_resume() {
        show()
        requests.request("com.example.a")
        rule.waitForIdle()
        assertEquals("the arrival alone scans nothing", emptyList<Pair<List<String>, Boolean>>(), scans)

        requests.request("com.example.b")
        rule.waitForIdle()
        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.STARTED }
        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.RESUMED }
        rule.waitForIdle()

        assertEquals("b, unforced, once; nothing for a", listOf(listOf("com.example.b") to false), scans)
    }

    @Test
    fun `the check screen's back leaves a check that is still at work`() = leavesTheCheck { tapBack() }

    @Test
    fun `the system's back leaves a check that is still at work`() =
        leavesTheCheck { rule.runOnUiThread { checkNotNull(systemBack).onBackPressed() } }

    private fun tapBack() {
        rule.onNodeWithText("Atrás", substring = true).performClick()
    }

    private fun leavesTheCheck(back: () -> Unit) {
        show()
        rule.onNodeWithText("Comprobar enlace, mensaje o QR", substring = true).performScrollTo().performClick()
        rule.waitForIdle()
        check.checkText("https://ejemplo.test")
        rule.waitUntil { check.state.value.busy }

        back()
        rule.waitForIdle()

        rule.onNodeWithText("Inicio").assertExists()
        assertFalse(check.state.value.busy)
        answer.complete(CheckResult.Refused(Refusal.FAILED))
        assertNull("a late answer changes nothing", check.state.value.view)
    }

    /** A lifecycle the test moves by hand (the composition's `LocalLifecycleOwner`). */
    private class TestLifecycleOwner : LifecycleOwner {
        val registry = LifecycleRegistry.createUnsafe(this).apply { currentState = Lifecycle.State.RESUMED }

        override val lifecycle: Lifecycle get() = registry
    }
}
