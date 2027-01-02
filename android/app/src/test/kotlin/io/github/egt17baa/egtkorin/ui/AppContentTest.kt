// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.SaveableStateRegistry
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.BuildConfig
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppDetailRequests
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.Refusal
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.files.FakeDocumentCalls
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.FileSource
import io.github.egt17baa.egtkorin.files.OpenedFile
import io.github.egt17baa.egtkorin.files.ParsedAnalysis
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.files.StalkerwareFileAnswer
import io.github.egt17baa.egtkorin.filter.BootRecord
import io.github.egt17baa.egtkorin.filter.BootSeen
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.lists.UpdateRequest
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.report.ReportSaver
import io.github.egt17baa.egtkorin.report.ReportSources
import io.github.egt17baa.egtkorin.report.Saved
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.apps.AppDetailSources
import io.github.egt17baa.egtkorin.ui.apps.AppDetailViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppScanAccess
import io.github.egt17baa.egtkorin.ui.apps.FakeAppsSources
import io.github.egt17baa.egtkorin.ui.apps.FakeRemovalPhone
import io.github.egt17baa.egtkorin.ui.apps.LIST_AT
import io.github.egt17baa.egtkorin.ui.apps.RemovalState
import io.github.egt17baa.egtkorin.ui.apps.RemovalViewModel
import io.github.egt17baa.egtkorin.ui.apps.WATCHER
import io.github.egt17baa.egtkorin.ui.apps.hiddenRow
import io.github.egt17baa.egtkorin.ui.apps.scanRow
import io.github.egt17baa.egtkorin.ui.check.CheckViewModel
import io.github.egt17baa.egtkorin.ui.check.RecentsScreenshotShadow
import io.github.egt17baa.egtkorin.ui.files.FileDetailSources
import io.github.egt17baa.egtkorin.ui.files.FileDetailViewModel
import io.github.egt17baa.egtkorin.ui.files.PickedResultViewModel
import io.github.egt17baa.egtkorin.ui.files.storedRow
import io.github.egt17baa.egtkorin.ui.home.HomeSources
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.home.PermissionGate
import io.github.egt17baa.egtkorin.ui.home.ProtectionSwitch
import io.github.egt17baa.egtkorin.ui.settings.LegalPage
import io.github.egt17baa.egtkorin.ui.settings.ListsStatus
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel
import io.github.egt17baa.egtkorin.ui.settings.legalPageUrl
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import android.provider.Settings as AndroidSettings

/** No `MainActivity` and no `AppGraph` (decisions D5): the real navigation over view models on fakes. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es", shadows = [RecentsScreenshotShadow::class])
@Suppress("LargeClass") // One test per way through the screens, over the same fakes.
class AppContentTest {
    @get:Rule
    val rule = createComposeRule()

    private val requests = AppDetailRequests()
    private var now = (LIST_AT + 6 * DAY) * 1000
    private val stored = scanRow("com.example.stored")
    private val watcher = hiddenRow().copy(packageName = WATCHER)
    private val homeSettings = MemorySettings()
    private var serverSet = false
    private val bootSeen = MutableStateFlow(BootSeen(BootRecord(), ClockNow(0, 0, 1)))
    private val filter = FakeFilterControls()
    private val home =
        HomeViewModel(
            NativeLoader {},
            HomeSources(
                filter,
                homeSettings.settings,
                flowOf(null),
                { null },
                { 0L },
                privateDnsServerSet = { serverSet },
                listsIncomplete = { emptySet() },
                boot = bootSeen,
                bootUnderstood = { bootSeen.update { it.copy(record = it.record.copy(understood = true)) } },
                acceptFilterNotice = { homeSettings.update { it.copy(filterNoticeAccepted = true) } },
                appScan = AppScanAccess(FakeAppsSources().sources(), {}, { true }, { true }),
            ),
            dispatcher = Dispatchers.Unconfined,
            engineVersion = { "1" },
        )
    private val detail =
        AppDetailViewModel(
            AppDetailSources(
                row = { name -> flowOf(listOf(stored, watcher).firstOrNull { it.packageName == name }) },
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
                clock = { now },
                hashListAt = flowOf(LIST_AT),
            ),
            dispatcher = Dispatchers.Unconfined,
        )
    private val list =
        AppListViewModel(
            flowOf(Settings(appScanEnabled = true)),
            flowOf(listOf(stored)),
            flowOf(emptyList()),
            Dispatchers.Unconfined,
            hashListAt = flowOf(LIST_AT),
            clock = { now },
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
    private var activity: Activity? = null
    private val scans = mutableListOf<Pair<List<String>, Boolean>>()
    private val removal = RemovalViewModel(FakeRemovalPhone().sources(), Dispatchers.Unconfined)
    private val aFile = storedRow("/sdcard/Download/a.pdf")
    private val fileDetail =
        FileDetailViewModel(
            FileDetailSources({ path -> flowOf(aFile.takeIf { it.path == path }) }, { _, _ -> null }),
            Dispatchers.Unconfined,
        )

    @get:Rule
    val tmp = TemporaryFolder()
    private val files = ListedFileEngine()
    private val documents = FakeDocumentCalls()
    private val picked by lazy {
        val scans =
            PickedScans(
                engine = files,
                gate = ProviderGate(documents, File(tmp.root, "picked")),
                hold = { _, _, _, _, _ -> error("never moved here") },
                markTold = {},
                isDocumentUri = { false },
            )
        PickedResultViewModel(scans, Dispatchers.Unconfined)
    }
    private var launched = 0
    private var lastLaunched: Intent? = null
    private var starts = 0
    private val reports =
        ReportSaver(
            ReportSources(
                scan = { _, _ -> 0 },
                row = { null },
                read = { null },
                lists = { null },
                write = { _, _ -> Saved.NotTouched },
                keep = {},
                release = {},
                resources = ApplicationProvider.getApplicationContext<Context>()::getResources,
                clock = { now },
            ),
            CoroutineScope(Dispatchers.Unconfined),
        )
    private val missing = MutableStateFlow(false)
    private val pages = mutableListOf<Intent>()
    private val noBrowser = MutableStateFlow(false)
    private val settings =
        SettingsViewModel(MemorySettings(), NoLists, flowOf(false), { 0L }, Dispatchers.Unconfined)
    private var registry by mutableStateOf<SaveableStateRegistry?>(SaveableStateRegistry(null) { true })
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
                settings = { settings },
                appScanSettings = { error("not shown") },
                appList = { list },
                appDetail = { detail },
                licenses = { error("not shown") },
                check = { check },
                liveQrScan = { ZxingLiveQrScan() },
                removal = { removal },
                fileDetail = { fileDetail },
                picked = { picked },
                reports = { reports },
            )
        rule.setContent {
            val saved = registry ?: return@setContent
            activity = LocalActivity.current
            systemBack = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
            CompositionLocalProvider(LocalLifecycleOwner provides owner, LocalSaveableStateRegistry provides saved) {
                val screens =
                    SystemScreenUi(
                        {
                            launched++
                            lastLaunched = it
                        },
                        missing,
                    )
                val browser = SystemScreenUi({ pages += it }, refused = noBrowser)
                AppContent(models, ProtectionSwitch(gate, { starts++ }, {}), {}, requests, screens, browser = browser)
            }
        }
        rule.waitForIdle()
    }

    /** The app as Android brings it back after ending its process, with [stack] as what was saved of its screens. */
    private fun restoreAt(stack: BackStack) {
        val saved = rule.runOnIdle { checkNotNull(registry).performSave() }
        rule.runOnIdle { registry = null }
        val home = BackStack().encode()
        val restored = saved.mapValues { (_, values) -> values.map { it.replaced(home, stack.encode()) } }
        rule.runOnIdle { registry = SaveableStateRegistry(restored) { true } }
        rule.waitForIdle()
    }

    private fun Any?.replaced(
        text: String,
        by: String,
    ): Any? = if (this is MutableState<*> && (value as? String)?.startsWith(text) == true) mutableStateOf(by) else this

    @After
    fun tearDown() {
        removal.close()
        fileDetail.close()
        picked.close()
        home.close()
        detail.close()
        list.close()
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

    /** The list of hashes ages while the app is behind another one: the screen says so when it is seen again. */
    @Test
    fun the_list_of_apps_asks_the_clock_when_it_is_seen_again() {
        show()
        rule.onNodeWithText("Apps").performClick()
        rule.onNodeWithText("Lista de apps", substring = true).performScrollTo().performClick()
        rule.onNodeWithContentDescription("stored", substring = true).assertExists()
        agesWhileHidden()
    }

    @Test
    fun the_details_of_an_app_ask_the_clock_when_they_are_seen_again() {
        show()
        requests.request(stored.packageName)
        rule.waitForIdle()
        rule.onNodeWithText(stored.packageName, substring = true).assertExists()
        agesWhileHidden()
    }

    private fun agesWhileHidden() {
        val old = ApplicationProvider.getApplicationContext<Context>().getString(R.string.check_lists_old)
        rule.onNodeWithText(old).assertDoesNotExist()

        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.CREATED }
        now = (LIST_AT + 7 * DAY + 1) * 1000
        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.RESUMED }
        rule.waitForIdle()

        rule.onNodeWithText(old).assertExists()
    }

    /** «Ver a quién llamar», in the warning of an app's details, and back to them. */
    @Test
    fun the_warning_of_the_details_leads_to_who_to_call() {
        show()
        requests.request(stored.packageName)
        rule.waitForIdle()
        val uninstall = rule.onNode(hasText("Desinstalar") and hasClickAction())
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Desinstalar"))
        uninstall.performScrollTo().performClick()
        rule.onNodeWithText("Ver a quién llamar").performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithText("Emergencias: 112").assertExists()
        assertEquals(0, launched)
        tapBack()
        rule.onNodeWithText("Emergencias: 112").assertDoesNotExist()
        rule.onNodeWithText("Detalles", substring = true).assertExists()
    }

    /** «Guardar un informe», in the details, and back to them. */
    @Test
    fun the_details_lead_to_the_report_of_that_app() {
        show()
        requests.request(stored.packageName)
        rule.waitForIdle()
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Guardar un informe"))
        rule.onNodeWithText("Guardar un informe").performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithText("Este archivo recoge lo que EgtKorin", substring = true).assertExists()
        rule.onNodeWithText("Paquete: ${stored.packageName}").assertExists()
        tapBack()
        rule.onNodeWithText("Detalles", substring = true).assertExists()
        assertEquals(0, launched)
    }

    /** The same from the assistant. */
    @Test
    fun the_assistant_leads_to_the_report_of_its_app() {
        show()
        openAt(listOf(Screen(Route.RemovalAssistant, WATCHER)))
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Guardar un informe"))
        rule.onNodeWithText("Guardar un informe").performClick()
        rule.waitForIdle()
        rule.onNodeWithText("Este archivo recoge lo que EgtKorin", substring = true).assertExists()
        rule.onNodeWithText("Paquete: $WATCHER").assertExists()
    }

    private fun tap(label: String) {
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(label))
        rule.onNode(hasText(label) and hasClickAction()).performClick()
        rule.waitForIdle()
    }

    /** Which screen it is, kept out of the image of the recents and for accessibility tools all along. */
    private fun assertOn(text: String) {
        rule.onNodeWithText(text, substring = true).assertExists()
        assertEquals(text, false, recentsImage())
        assertTrue(text, sensitive())
    }

    /** «Quiero quitarla» on the sheet, and each «Atrás» one step back along the same road. */
    @Test
    fun the_sheet_leads_to_the_assistant_and_its_report_and_back_to_the_sheet() {
        show()
        requests.request(WATCHER)
        rule.waitForIdle()
        assertOn(ON_SHEET)
        tap("Quiero quitarla")
        assertOn(ON_ASSISTANT)
        tap("Guardar un informe")
        assertOn(ON_REPORT)
        tapBack()
        assertOn(ON_ASSISTANT)
        tapBack()
        assertOn(ON_SHEET)
        assertEquals("nothing of the assistant is kept", RemovalState(), removal.state.value)
        assertEquals(0, launched)
    }

    /** The three places that open the report: the sheet, the warning of the sheet, and the assistant above. */
    @Test
    fun the_report_opened_from_the_sheet_or_from_its_warning_goes_back_to_the_sheet() {
        show()
        for (fromWarning in listOf(false, true)) {
            requests.request(stored.packageName)
            rule.waitForIdle()
            if (fromWarning) {
                tap("Desinstalar")
                val inDialog = hasText("Guardar un informe") and hasAnyAncestor(isDialog())
                rule.onNode(inDialog).performScrollTo().performClick()
                rule.waitForIdle()
            } else {
                tap("Guardar un informe")
            }
            assertOn(ON_REPORT)
            tapBack()
            assertOn(ON_SHEET)
        }
        assertEquals(0, launched)
    }

    /** How a save ended stays while its screen is open, in front or not, and goes with it. */
    @Test
    fun the_result_of_a_report_goes_only_with_its_screen() {
        show()
        requests.request(stored.packageName)
        rule.waitForIdle()
        openAt(listOf(Screen(Route.Report, stored.packageName)))
        rule.runOnIdle { reports.save(stored.packageName, Uri.parse("content://docs/1")) }
        rule.waitForIdle()
        val said = "Android dice que esta app ya no está instalada"
        rule.onNodeWithText(said, substring = true).assertExists()
        rule.onNodeWithText("Lo que se sigue viendo", substring = true).performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithText(said, substring = true).assertDoesNotExist()
        tapBack()
        rule.onNodeWithText(said, substring = true).assertExists()
        tapBack()
        rule.waitForIdle()
        assertEquals(0, reports.state.value.ended.size)
    }

    /** The same from the card of a chosen file that EgtKorin cannot move: its result is kept, not made again. */
    @Test
    fun the_card_of_a_chosen_file_leads_to_who_to_call_and_back_to_the_same_result() {
        val uri = Uri.parse("content://docs/1")
        documents.documents[uri] = tmp.newFile().apply { writeText("chosen") }
        picked.scan(listOf(uri))
        rule.waitUntil(5_000) { picked.state.value.run { !scanning && analysed == 1 } }
        val result = picked.state.value.results
        assertEquals(FileVerdict.RISK, result.single().decision?.verdict)
        show()
        openAt(listOf(Screen(Route.PickedResult)))
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Ver a quién llamar"))
        rule.onNodeWithText("Ver a quién llamar").performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithText("Emergencias: 112").assertExists()
        assertDiscreet("who to call")
        tapBack()
        rule.onNodeWithText("Emergencias: 112").assertDoesNotExist()
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("dejó o envió este archivo", substring = true))
        assertDiscreet("the result again")
        assertEquals(result, picked.state.value.results)
        assertEquals("analysed once", 1, files.analysed.get())
        assertEquals(0, launched)
    }

    /** Opened by a state saved with it on top, as when Android closes the app behind it. */
    @Test
    fun the_assistant_opens_for_its_app_and_forgets_it_on_leaving() {
        show()
        restoreAt(BackStack().push(Screen(Route.RemovalAssistant, WATCHER)))
        rule.onNodeWithText("Quiero quitarla").assertExists()
        rule.onNodeWithText("Paquete: $WATCHER").assertExists()
        assertEquals(false, recentsImage())
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Ver a quién llamar"))
        rule.onNodeWithText("Ver a quién llamar").performClick()
        rule.waitForIdle()
        rule.onNodeWithText("Emergencias: 112").assertExists()
        assertEquals("nothing kept while it is not shown", RemovalState(), removal.state.value)
        tapBack()
        rule.onNodeWithText("Paquete: $WATCHER").assertExists()
        tapBack()
        rule.onNodeWithText("Inicio").assertExists()
        assertEquals(RemovalState(), removal.state.value)
        assertEquals(0, launched)
    }

    /** The screens about apps that may be watching, each with what is saved to open it. */
    private val discreet =
        mapOf(
            "the list" to listOf(Screen(Route.Apps)),
            "the details" to listOf(Screen(Route.AppDetail, "com.example.stored")),
            "the details of none" to listOf(Screen(Route.AppDetail, "com.example.none")),
            "the assistant" to listOf(Screen(Route.RemovalAssistant, WATCHER)),
            "the report" to listOf(Screen(Route.Report, WATCHER)),
            "who to call" to listOf(Screen(Route.Contacts)),
            "what is still seen" to listOf(Screen(Route.StillVisible)),
        )

    /** Those of one file, whatever is said of it: being discreet only for some would say which. */
    private val discreetFiles =
        mapOf(
            "a file" to Screen(Route.FileDetail, FileDetailArg.encode(aFile.path)),
            "a file that is not there" to Screen(Route.FileDetail, FileDetailArg.encode("/sdcard/none.bin")),
            "the picked files" to Screen(Route.PickedResult),
        ).mapValues { listOf(it.value) }

    private fun openAt(screens: List<Screen>) = restoreAt(screens.fold(BackStack(), BackStack::push))

    private fun sensitive(): Boolean {
        val window =
            rule
                .onAllNodes(isRoot())
                .fetchSemanticsNodes()
                .first()
                .root as ViewRootForTest
        return window.view.isAccessibilityDataSensitive
    }

    /** From the first frame, back from another app, and with a dialog or a system screen in between. */
    private fun assertDiscreet(name: String) {
        assertEquals(name, false, recentsImage())
        assertTrue(name, sensitive())
        leaveAndComeBack()
        assertEquals("$name, come back to", false, recentsImage())
        val leave = rule.onNode(hasText("Salir ya") and hasClickAction())
        leave.assertIsDisplayed().assertHeightIsAtLeast(48.dp)
    }

    @Test
    fun every_screen_about_apps_is_discreet_and_can_be_left() = eachIsDiscreet(discreet)

    @Test
    fun the_screens_of_a_file_are_discreet_and_can_be_left() = eachIsDiscreet(discreetFiles)

    private fun eachIsDiscreet(all: Map<String, List<Screen>>) {
        show()
        for ((name, screens) in all) {
            openAt(screens)
            assertDiscreet(name)
            rule.onNodeWithText("‹ Atrás").performClick()
            rule.waitForIdle()
            assertEquals("$name: its last frame may still be on the screen", false, recentsImage())
            assertFalse(name, sensitive())
            leaveAndComeBack()
            assertEquals("$name is left", true, recentsImage())
            rule.onNodeWithText("Salir ya").assertDoesNotExist()
        }
    }

    @Test
    fun the_tab_of_the_apps_is_discreet_and_the_others_are_not() {
        show()
        assertFalse(sensitive())
        rule.onNodeWithText("Apps").performClick()
        rule.waitForIdle()
        assertDiscreet("the tab")
        rule.onNodeWithText("Inicio").performClick()
        rule.waitForIdle()
        assertFalse(sensitive())
        rule.onNodeWithText("Salir ya").assertDoesNotExist()
        assertEquals("not yet", false, recentsImage())
        leaveAndComeBack()
        assertEquals(true, recentsImage())
    }

    /** Not from who to call, that has no button but the two that leave it. */
    @Test
    fun still_visible_text_is_reachable_from_each_screen() {
        show()
        for ((name, screens) in discreet - "who to call" - "what is still seen") {
            openAt(screens)
            val link = hasText("Lo que se sigue viendo", substring = true)
            rule.onNode(hasScrollToNodeAction()).performScrollToNode(link)
            readsWhatIsStillSeen(name)
            tapBack()
        }
        openAt(emptyList())
        rule.onNodeWithText("Apps").performClick()
        readsWhatIsStillSeen("the tab")
    }

    private fun readsWhatIsStillSeen(from: String) {
        rule.onNodeWithText("Lo que se sigue viendo", substring = true).performScrollTo().performClick()
        rule.waitForIdle()
        for (text in listOf("ni oculta que está instalado", "Lo más seguro es pedir ayuda desde otro móvil")) {
            val found = rule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().size
            assertEquals("$from: $text", 1, found)
        }
    }

    /** With the filter off, as it is the first time: the warning is there, and its button opens the phone's screen. */
    @Test
    fun a_private_dns_server_on_the_phone_leads_to_its_network_settings() {
        serverSet = true
        home.refresh()
        show()
        rule.onNodeWithText("Abrir los ajustes de red").performScrollTo().performClick()
        assertEquals(AndroidSettings.ACTION_WIRELESS_SETTINGS, lastLaunched?.action)
    }

    /** This app's own page, and nowhere near the VPN's, where the only thing at hand may turn the filter off. */
    @Test
    fun the_card_about_starting_by_itself_leads_to_this_app_s_page_in_the_settings() {
        bootSeen.value = BootSeen(BootRecord(boot = 1), ClockNow(0, 0, 1))
        filter.state.value = FilterState.Active(emptySet())
        show()
        rule.onNodeWithText("Abrir en los ajustes de Android").performScrollTo().performClick()
        assertEquals(AndroidSettings.ACTION_APPLICATION_DETAILS_SETTINGS, lastLaunched?.action)
        assertEquals("package:${checkNotNull(activity).packageName}", lastLaunched?.dataString)
        rule.onNodeWithText("Entendido").performScrollTo().performClick()
        rule.onNodeWithText("Abrir en los ajustes de Android").assertDoesNotExist()
    }

    /** Each opens its page in the browser, and only when it is tapped; the screens of Android have no part in it. */
    @Test
    fun the_settings_lead_to_the_two_legal_pages_in_the_browser() {
        show()
        openAt(listOf(Screen(Route.Settings)))
        assertEquals("nothing without a tap", 0, pages.size)
        val labels = mapOf(LegalPage.NOTICE to "Aviso legal", LegalPage.PRIVACY to "Política de privacidad")
        assertEquals(LegalPage.entries.toSet(), labels.keys)
        for ((page, label) in labels) {
            pages.clear()
            val link = hasText("$label (en el navegador)", substring = true) and hasClickAction()
            rule.onNode(hasScrollToNodeAction()).performScrollToNode(link)
            rule.onNode(link).assertHeightIsAtLeast(48.dp).performClick()
            rule.waitForIdle()
            val opened = pages.single()
            assertEquals(Intent.ACTION_VIEW, opened.action)
            assertEquals(legalPageUrl(BuildConfig.VERSION_NAME, page), opened.dataString)
        }
        assertEquals(0, launched)

        // And from home, on the first start.
        openAt(listOf(Screen(Route.Home)))
        for ((page, label) in labels) {
            pages.clear()
            val link = hasText("$label (en el navegador)", substring = true) and hasClickAction()
            rule.onNode(link).performScrollTo().performClick()
            rule.waitForIdle()
            assertEquals(legalPageUrl(BuildConfig.VERSION_NAME, page), pages.single().dataString)
        }
        noBrowser.value = true
        rule.waitForIdle()
        rule.onNodeWithText("No se ha podido abrir el navegador", substring = true).assertExists()
    }

    /** The switch of home, through the navigation: the notice comes before the VPN is asked for, and only once. */
    @Test
    fun the_filter_is_first_turned_on_after_its_notice() {
        show()
        val switch = rule.onNode(hasText("Protección") and isToggleable())
        switch.performClick()
        rule.onNodeWithText("Antes de activar el filtro").assertExists()
        assertEquals(0, starts)
        rule.onNodeWithText("Activar el filtro").performClick()
        rule.waitForIdle()
        assertEquals(1, starts)
        switch.performClick()
        rule.onNodeWithText("Antes de activar el filtro").assertDoesNotExist()
        assertEquals(2, starts)
    }

    /** What Android could not open is said over any screen, so its window is as discreet as the one below may be. */
    @Test
    fun the_message_of_a_screen_not_found_is_kept_for_accessibility_tools() {
        missing.value = true
        show()
        val dialog = rule.onNode(isDialog()).fetchSemanticsNode().root as ViewRootForTest
        assertTrue(dialog.view.isAccessibilityDataSensitive)
    }

    @Test
    fun `the check screen's back leaves a check that is still at work`() = leavesTheCheck { tapBack() }

    @Test
    fun `the system's back leaves a check that is still at work`() =
        leavesTheCheck { rule.runOnUiThread { checkNotNull(systemBack).onBackPressed() } }

    /** What Android was last told of the image of this activity for the recents; null: nothing. */
    private fun recentsImage(): Boolean? {
        val shadow = Shadow.extract<RecentsScreenshotShadow>(checkNotNull(activity))
        return shadow.recentsScreenshot
    }

    private fun openTheCheck() {
        rule.onNodeWithText("Comprobar enlace, mensaje o QR", substring = true).performScrollTo().performClick()
    }

    private fun leaveAndComeBack() {
        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.CREATED }
        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.RESUMED }
        rule.waitForIdle()
    }

    @Test
    fun `no image of the checker for the recents, from its first frame`() {
        show()
        assertNotEquals("the other screens have theirs", false, recentsImage())

        val card = rule.onNodeWithText("Comprobar enlace, mensaje o QR", substring = true).performScrollTo()
        rule.mainClock.autoAdvance = false
        card.performClick()
        var frames = 0
        while (rule.onAllNodesWithText("Pegar").fetchSemanticsNodes().isEmpty()) {
            assertTrue("the checker was not shown", frames++ < 20)
            rule.mainClock.advanceTimeByFrame()
        }
        assertEquals(false, recentsImage())
    }

    @Test
    fun `coming back to the checker leaves it with no image for the recents`() {
        show()
        openTheCheck()
        leaveAndComeBack()
        assertEquals(false, recentsImage())
    }

    /** What is on the screen may still be the checker's last frame: it is back with the next start only. */
    @Test
    fun `leaving the checker does not give the image back until the next start with another screen`() {
        show()
        openTheCheck()
        rule.waitForIdle()
        tapBack()
        rule.waitForIdle()
        rule.onNodeWithText("Inicio").assertExists()
        assertEquals("just left", false, recentsImage())

        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.STARTED }
        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.RESUMED }
        assertEquals("a pause is not a start", false, recentsImage())

        leaveAndComeBack()
        assertEquals(true, recentsImage())

        openTheCheck()
        rule.waitForIdle()
        assertEquals("and entered again", false, recentsImage())
    }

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

    private companion object {
        const val DAY = 24L * 60 * 60
        const val ON_SHEET = "Detalles"
        const val ON_ASSISTANT = "La app puede enterarse desde el primer paso."
        const val ON_REPORT = "Este archivo recoge lo que EgtKorin"
    }
}

private object NoLists : ListsStatus {
    override val lastResult = MutableStateFlow<Pair<Long, UpdateResult>?>(null)
    override val installs = flowOf<Any?>(null)

    override fun installedListsAtUnix(): Long? = null

    override val request = MutableStateFlow(UpdateRequest.NONE)

    override suspend fun updateNow() = Unit

    override fun forgetWaiting() = Unit
}

/** Every file is in the list of spy apps. */
private class ListedFileEngine : FileScanEngine {
    val analysed = AtomicInteger()

    override suspend fun open(source: FileSource.Path): OpenedFile = error("not used")

    override suspend fun hash(file: OpenedFile) = FileHash(true, "ab".repeat(32), 6, null, false, 0, nameRuleRan = true)

    override suspend fun analyze(
        file: OpenedFile,
        hash: FileHash,
    ): FileScanOutcome {
        analysed.incrementAndGet()
        val analysis = ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList())
        val answer = StalkerwareFileAnswer(LIST_AT, own = true, entries = emptyList(), whole = true)
        return FileScanOutcome(hash, analysis, null, emptyList(), null, answer)
    }

    override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
}
