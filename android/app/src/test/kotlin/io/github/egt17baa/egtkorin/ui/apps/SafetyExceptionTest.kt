// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.FileScan
import io.github.egt17baa.egtkorin.apps.InstallOrigin
import io.github.egt17baa.egtkorin.apps.NativeScan
import io.github.egt17baa.egtkorin.apps.ScanRows
import io.github.egt17baa.egtkorin.apps.SensitivePermission
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import kotlin.coroutines.CoroutineContext

/**
 * When removing an app, or opening its settings, shows no safety warning: only while everything about it is known and
 * is of now. The view model decides it from the facts read live and the row that the scanner builds from facts; here
 * each case changes one thing of an app that needs no warning.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SafetyExceptionTest {
    private val pkg = "com.example.app"
    private val good = liveFacts(pkg)

    private var facts: () -> AppFacts? = { good }
    private var capabilities = ActiveCapabilities(emptySet(), emptySet(), emptySet())
    private val rows = MutableStateFlow<AppScanResultEntity?>(analysed(good))
    private var row: Flow<AppScanResultEntity?> = rows
    private val settings = MutableStateFlow(Settings(appScanEnabled = true))
    private var hashListAt: Flow<Long?> = flowOf(LIST_AT)
    private var hashListWhole: Flow<ListWhole> = flowOf(ListWhole.WHOLE)
    private var stalkerware: Flow<StalkerwareList> = flowOf(StalkerwareList(unpublished = true))
    private var now = LIST_AT * 1000

    /** The row that the scanner stores for [facts], its tracker step ended with nothing found. */
    private fun analysed(facts: AppFacts): AppScanResultEntity {
        val scan = NativeScan(true, listOf(FileScan("00ff", 1, false, null)), emptyList(), emptyList())
        val rows = ScanRows(LIST_AT, requiresFull = { true }, now = { 1 })
        return checkNotNull(rows.scanned(facts, null, scan, null, full = true)).copy(status = ScanStatus.COMPLETE)
    }

    private fun TestScope.viewModel(dispatcher: CoroutineDispatcher = StandardTestDispatcher(testScheduler)) =
        AppDetailViewModel(
            AppDetailSources(
                row = { row },
                trust = flowOf(emptyList()),
                settings = settings,
                capabilities = { capabilities },
                facts = { _, _ -> facts() },
                trackers = { emptyMap() },
                trustApp = {},
                untrustApp = {},
                cancelAlert = {},
                scan = { _, _ -> 0 },
                clock = { now },
                hashListAt = hashListAt,
                hashListWhole = hashListWhole,
                stalkerwareList = stalkerware,
            ),
            dispatcher = dispatcher,
            log = RecordingLog(),
        )

    /** Whether each step but the two of the accesses, which always warn, warns in the state of now. */
    private fun AppDetailViewModel.warns(): Boolean {
        val state = state.value
        assertTrue(warnsBefore(NoticeableStep.ADMIN_SETTINGS, state))
        assertTrue(warnsBefore(NoticeableStep.ACCESSIBILITY_SETTINGS, state))
        return warnsBefore(NoticeableStep.UNINSTALL, state).also {
            assertEquals(it, warnsBefore(NoticeableStep.APP_SETTINGS, state))
        }
    }

    /** Runs [block] on a view model that is closed at its end, whatever happens: its clock never stops by itself. */
    private fun sheet(block: TestScope.(AppDetailViewModel) -> Unit) =
        runTest {
            val vm = viewModel()
            try {
                block(vm)
            } finally {
                vm.close()
            }
        }

    private fun warnsOnceRead(): Boolean {
        var warns = false
        sheet { vm ->
            vm.show(pkg)
            testScheduler.runCurrent()
            warns = vm.warns()
        }
        return warns
    }

    @Test
    fun everything_known_and_of_now_shows_no_warning() = assertFalse(warnsOnceRead())

    @Test
    fun a_known_access_that_changes_no_level_shows_no_warning() {
        val sms = good.copy(granted = setOf(SensitivePermission.READ_SMS))
        rows.value = analysed(sms)
        facts = { sms }
        assertEquals(AppVerdict.LOW, rows.value?.verdict)
        assertFalse(warnsOnceRead())
    }

    @Test
    fun the_module_off_warns() {
        settings.value = Settings(appScanEnabled = false)
        assertTrue(warnsOnceRead())
    }

    @Test
    fun a_row_that_cannot_be_read_again_warns() {
        row =
            flow {
                emit(rows.value)
                throw IOException("database")
            }
        assertTrue(warnsOnceRead())
    }

    @Test
    fun no_row_warns() {
        rows.value = null
        assertTrue(warnsOnceRead())
    }

    /** Its level is low, but nothing vouches for where it came from. */
    @Test
    fun an_app_not_from_a_known_store_warns() {
        val granted =
            setOf(
                SensitivePermission.READ_SMS,
                SensitivePermission.RECORD_AUDIO,
                SensitivePermission.ACCESS_BACKGROUND_LOCATION,
            )
        for (app in listOf(good, good.copy(granted = granted)).map { it.copy(origin = InstallOrigin.UNKNOWN) }) {
            rows.value = analysed(app)
            facts = { app }
            assertEquals(AppVerdict.LOW, rows.value?.verdict)
            assertTrue("${app.granted}", warnsOnceRead())
        }
    }

    /** Each unknown fact, where the level is low both with and without it: the row is stored complete, with no mark. */
    private fun unknownFactWarns(unknown: AppFacts) {
        rows.value = analysed(unknown)
        facts = { unknown }
        assertEquals("the row alone says low", AppVerdict.LOW, rows.value?.verdict)
        assertFalse(rows.value?.reasons.toString(), rows.value.toString().contains("?"))
        assertTrue(warnsOnceRead())
    }

    @Test
    fun an_unknown_installer_warns() = unknownFactWarns(good.copy(origin = InstallOrigin.UNREADABLE))

    @Test
    fun an_unknown_launcher_icon_warns() = unknownFactWarns(good.copy(hiddenFromLauncher = null))

    @Test
    fun an_unknown_accessibility_access_warns() = unknownFactWarns(good.copy(accessibilityEnabled = null))

    @Test
    fun partly_read_accessibility_warns() {
        facts = { good.copy(accessibilityEnabled = capabilities.accessibilityOf(pkg)) }
        assertFalse(warnsOnceRead())
        capabilities = capabilities.copy(accessibilityWhole = false)
        assertTrue(warnsOnceRead())
    }

    @Test
    fun an_unknown_administrator_access_warns() = unknownFactWarns(good.copy(deviceAdminActive = null))

    @Test
    fun an_unknown_notification_access_warns() = unknownFactWarns(good.copy(notificationListenerEnabled = null))

    @Test
    fun an_unknown_overlay_access_warns() = unknownFactWarns(good.copy(overlayAllowed = null))

    @Test
    fun an_unknown_sms_app_warns_for_an_app_that_asks_for_sms() {
        val asks = good.copy(requested = setOf(SensitivePermission.READ_SMS))
        unknownFactWarns(asks.copy(defaultSmsApp = null))
        unknownFactWarns(asks.copy(granted = asks.requested, defaultSmsApp = null))
        rows.value = analysed(good)
        facts = { good.copy(defaultSmsApp = null) }
        assertFalse("it asks for none", warnsOnceRead())
    }

    @Test
    fun an_unknown_monitoring_mark_warns() = unknownFactWarns(good.copy(monitoring = null))

    @Test
    fun an_unknown_keyboard_warns_for_an_app_that_has_one() {
        unknownFactWarns(good.copy(declaresKeyboard = true, keyboardSelected = null))
        facts = { good.copy(keyboardSelected = null) }
        assertFalse("it has none", warnsOnceRead())
    }

    @Test
    fun an_unknown_autofill_service_warns_for_an_app_that_has_one() {
        unknownFactWarns(good.copy(declaresAutofill = true, autofillSelected = null))
        facts = { good.copy(autofillSelected = null) }
        assertFalse("it has none", warnsOnceRead())
    }

    @Test
    fun an_unknown_signer_warns() = unknownFactWarns(good.copy(signingDigest = null))

    @Test
    fun facts_that_cannot_be_read_warn() {
        facts = { throw IOException("package manager") }
        assertTrue(warnsOnceRead())
    }

    @Test
    fun an_app_that_android_no_longer_lists_warns() {
        facts = { null }
        assertTrue(warnsOnceRead())
    }

    /** The app is not the one analysed: updated, or installed again. */
    @Test
    fun another_version_or_install_warns() {
        val changed =
            mapOf(
                "version" to good.summary.copy(versionCode = 13),
                "update time" to good.summary.copy(lastUpdateTime = 2),
                "install" to good.summary.copy(firstInstallTime = 2),
            )
        for ((case, summary) in changed) {
            facts = { good.copy(summary = summary) }
            assertTrue(case, warnsOnceRead())
        }
    }

    /** An access of now that the row does not have, or the other way round; none changes the level by itself. */
    @Test
    fun other_accesses_than_the_analysed_ones_warn() {
        val with =
            mapOf(
                "accessibility" to good.copy(declaresAccessibilityService = true, accessibilityEnabled = true),
                "notifications" to good.copy(declaresNotificationListener = true, notificationListenerEnabled = true),
                "overlay" to good.copy(overlayAllowed = true),
                "messages" to good.copy(granted = setOf(SensitivePermission.READ_SMS)),
            )
        for ((case, more) in with) {
            assertEquals(case, AppVerdict.LOW, analysed(more).verdict)
            rows.value = analysed(good)
            facts = { more }
            assertTrue("$case on since the analysis", warnsOnceRead())
            rows.value = analysed(more)
            facts = { good }
            assertTrue("$case off since the analysis", warnsOnceRead())
            facts = { more }
            assertFalse("$case as analysed", warnsOnceRead())
        }
    }

    @Test
    fun a_list_other_than_the_one_installed_warns() {
        hashListAt = flowOf(LIST_AT + 1)
        assertTrue(warnsOnceRead())
    }

    @Test
    fun a_list_not_read_yet_none_or_unreadable_warns() {
        val cases =
            mapOf(
                "not read yet" to flow { CompletableDeferred<Unit>().await() },
                "none" to flowOf(null),
                "unreadable" to flow<Long?> { throw IOException("lists") },
            )
        for ((case, at) in cases) {
            hashListAt = at
            assertTrue(case, warnsOnceRead())
        }
    }

    @Test
    fun a_list_not_known_to_have_come_out_whole_warns() {
        val cases =
            mapOf(
                "incomplete" to flowOf(ListWhole.INCOMPLETE),
                "not known" to flowOf(ListWhole.NOT_KNOWN),
                "unreadable" to flow<ListWhole> { throw IOException("lists") },
            )
        for ((case, whole) in cases) {
            hashListWhole = whole
            assertTrue(case, warnsOnceRead())
        }
    }

    @Test
    fun without_a_stalkerware_list_only_one_never_published_shows_no_warning() {
        val cases =
            mapOf(
                "none, and nothing known of it" to flowOf(StalkerwareList()),
                "unreadable" to flow<StalkerwareList> { throw IOException("lists") },
                "installed, and the app not compared" to flowOf(StalkerwareList(LIST_AT, whole = ListWhole.WHOLE)),
            )
        for ((case, list) in cases) {
            stalkerware = list
            assertTrue(case, warnsOnceRead())
        }
    }

    @Test
    fun a_list_out_of_date_warns() {
        now = (LIST_AT + ListsAge.STALE_AFTER_SECONDS) * 1000
        assertFalse("seven days old is still current", warnsOnceRead())
        now += 1000
        assertTrue(warnsOnceRead())
    }

    /** The clock moves on with the sheet open. */
    @Test
    fun a_list_that_gets_old_with_the_sheet_open_warns() =
        sheet { vm ->
            now = (LIST_AT + ListsAge.STALE_AFTER_SECONDS) * 1000
            vm.show(pkg)
            testScheduler.runCurrent()
            assertFalse(vm.warns())
            now += 1000
            vm.visible(true)
            testScheduler.runCurrent()
            assertTrue(vm.warns())
        }

    @Test
    fun any_other_level_warns_with_everything_known() {
        val medium = good.copy(origin = InstallOrigin.UNKNOWN, overlayAllowed = true)
        val high = good.copy(origin = InstallOrigin.UNKNOWN, declaresDeviceAdmin = true, deviceAdminActive = true)
        for ((level, app) in mapOf(AppVerdict.MEDIUM to medium, AppVerdict.HIGH to high)) {
            rows.value = analysed(app)
            assertEquals(level, rows.value?.verdict)
            facts = { app }
            assertTrue("$level", warnsOnceRead())
        }
    }

    @Test
    fun an_analysis_not_complete_warns() {
        val cases =
            mapOf(
                "trackers pending" to analysed(good).copy(status = ScanStatus.HASHED),
                "trackers stopped short" to analysed(good).copy(status = ScanStatus.PARTIAL),
                "a failure is stored" to analysed(good).copy(failure = ScanFailure.TIME_LIMIT),
                "a stored fact is unknown" to analysed(good).copy(reasons = listOf("?ACCESSIBILITY_ACTIVE")),
                "an unknown fact has no name here" to analysed(good).copy(reasons = listOf("?GONE_REASON")),
                "only compared with the list" to analysed(good).copy(fullAnalysis = false),
            )
        for ((case, stored) in cases) {
            rows.value = stored
            assertTrue(case, warnsOnceRead())
        }
    }

    /** While the facts are being read, at first or again after coming back from a system screen, nothing is known. */
    @Test
    fun it_warns_while_the_facts_are_being_read() =
        sheet { vm ->
            assertTrue("nothing shown", vm.warns())
            val seen = mutableListOf<Boolean>()
            facts = {
                seen += vm.warns()
                good
            }
            vm.show(pkg)
            testScheduler.runCurrent()
            assertFalse(vm.warns())
            vm.refresh()
            testScheduler.runCurrent()
            assertFalse(vm.warns())
            assertEquals("warns during each read", listOf(true, true), seen)
        }

    /** From the moment a new read is asked for, not from when it starts. */
    @Test
    fun it_warns_as_soon_as_the_facts_are_asked_for_again() =
        sheet { vm ->
            val again = mapOf("back from a system screen" to vm::refresh, "opened again" to { vm.show(pkg) })
            vm.show(pkg)
            for ((case, ask) in again) {
                testScheduler.runCurrent()
                assertFalse(case, vm.warns())
                ask()
                assertTrue(case, vm.warns())
            }
        }

    /** The task of a read asked for before, of another app, starts in the middle of this app's. */
    @Test
    fun a_late_read_of_another_app_does_not_take_this_ones() {
        lateReadOf { refresh() }
        lateReadOf { show(FIRST) }
    }

    private fun lateReadOf(ask: AppDetailViewModel.() -> Unit) =
        runTest {
            val tasks = HeldTasks()
            val vm = viewModel(tasks)
            capabilities = ActiveCapabilities(setOf(pkg), setOf(pkg), emptySet())
            facts = { good }
            vm.show(FIRST)
            tasks.run()
            vm.ask()
            val late = tasks.held.removeLast()
            vm.show(pkg)
            var started = false
            facts = {
                if (!started) {
                    started = true
                    late.run()
                }
                good
            }
            tasks.run()
            vm.close()

            assertTrue(started)
            assertEquals(pkg, vm.state.value.packageName)
            assertEquals("its administrator and accessibility are shown", capabilities, vm.state.value.capabilities)
            assertEquals(good, vm.state.value.facts)
        }

    private companion object {
        const val FIRST = "com.example.first"
    }

    /** Holds what it is given until [run]; Android's own dispatcher promises no order either. */
    private class HeldTasks : CoroutineDispatcher() {
        val held = ArrayDeque<Runnable>()

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            held.addLast(block)
        }

        fun run() {
            while (held.isNotEmpty()) held.removeFirst().run()
        }
    }

    /** Two reads at once: the one that started first and ends last does not bring back what it saw. */
    @Test
    fun an_earlier_read_that_ends_late_does_not_count() =
        sheet { vm ->
            vm.show(pkg)
            testScheduler.runCurrent()
            val on = good.copy(declaresAccessibilityService = true, accessibilityEnabled = true)
            var nested = false
            facts = {
                if (nested) {
                    on
                } else {
                    nested = true
                    vm.refresh()
                    testScheduler.runCurrent()
                    good
                }
            }
            vm.refresh()
            testScheduler.runCurrent()
            assertTrue(vm.warns())
        }
}
