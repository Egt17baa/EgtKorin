// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.filter.BootCard
import io.github.egt17baa.egtkorin.filter.BootEntry
import io.github.egt17baa.egtkorin.filter.BootRecord
import io.github.egt17baa.egtkorin.filter.BootSeen
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.filter.StrictPrivateDns
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.DAY_MS
import io.github.egt17baa.egtkorin.ui.FakeFilterControls
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.apps.AppScanAccess
import io.github.egt17baa.egtkorin.ui.apps.AppScanPhase
import io.github.egt17baa.egtkorin.ui.apps.FakeAppsSources
import io.github.egt17baa.egtkorin.ui.apps.ScanAction
import io.github.egt17baa.egtkorin.ui.files.FilesAccess
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class HomeViewModelTest {
    private var now = 1_800_000_000_000L
    private val controls = FakeFilterControls().apply { listsLoadedAtUnix.value = (now - DAY_MS) / 1000 }
    private val settings = MutableStateFlow(Settings())
    private val listsChanged = MutableStateFlow<Any?>(null)
    private var installedAt: Long? = (now - DAY_MS) / 1000
    private val log = RecordingLog()
    private val apps = FakeAppsSources()
    private val written = mutableListOf<String>()
    private var writeFails = false
    private var serverSet = false
    private var otherVpn: Boolean? = false
    private var boot: Flow<BootSeen> = emptyFlow()
    private var resumeAnswer = true

    private fun sources(
        settingsFlow: Flow<Settings> = settings,
        installed: () -> Long? = { installedAt },
        incomplete: () -> Set<String>? = { emptySet() },
        stored: Flow<Settings>? = null,
    ) = HomeSources(
        controls,
        settingsFlow,
        listsChanged,
        installed,
        { now },
        listsIncomplete = incomplete,
        stored = stored,
        privateDnsServerSet = { serverSet },
        otherVpn = { otherVpn },
        boot = boot,
        bootUnderstood = {
            check(!writeFails) { "datastore" }
            written += "understood"
        },
        acceptFilterNotice = {
            check(!writeFails) { "datastore" }
            settings.value = settings.value.copy(filterNoticeAccepted = true)
        },
        appScan =
            AppScanAccess(
                sources = apps.sources(),
                setEnabled = { on ->
                    check(!writeFails) { "datastore" }
                    written += "setting:$on"
                },
                pause = {
                    written += "pause"
                    true
                },
                resume = {
                    written += "resume"
                    resumeAnswer
                },
            ),
        files =
            FilesAccess(
                setEnabled = { written += "files:$it" },
                setRealtime = { written += "realtime:$it" },
                scanNow = { written += "full" },
                cancelFull = { written += "cancel" },
            ),
    )

    private fun TestScope.viewModel(
        loader: NativeLoader = NativeLoader {},
        settingsFlow: Flow<Settings> = settings,
        stored: Flow<Settings>? = null,
        version: () -> String = { "0.1.0" },
    ) = HomeViewModel(
        loader = loader,
        sources = sources(settingsFlow, stored = stored),
        dispatcher = StandardTestDispatcher(testScheduler),
        engineVersion = version,
        log = log,
    )

    @Test
    fun `before the check finishes the shield is only Checking`() =
        runTest {
            val vm = viewModel()
            assertEquals(Shield.Checking, vm.state.value.shield)
            vm.close()
        }

    @Test
    fun `the state follows the filter, the bypass flag and the settings`() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertEquals(EngineStatus.Ready("0.1.0"), vm.state.value.engine)
            assertEquals(Shield.Off, vm.state.value.shield)

            settings.value = Settings(filterEnabled = true)
            controls.state.value = FilterState.Active(emptySet())
            testScheduler.advanceUntilIdle()
            assertEquals(Shield.Protected(), vm.state.value.shield)
            assertTrue(vm.state.value.settings.filterEnabled)

            controls.privateDnsBypass.value = StrictPrivateDns.YES
            controls.operatorFallback.value = true
            testScheduler.advanceUntilIdle()
            assertEquals(Shield.PrivateDns, vm.state.value.shield)
            assertTrue(vm.state.value.operatorFallback)
            vm.close()
        }

    /** Before the filter is ever turned on, and again on coming back from the phone's settings. */
    @Test
    fun `a private DNS server set on the phone is known with the filter off`() =
        runTest {
            serverSet = true
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertEquals(Shield.Off, vm.state.value.shield)
            assertTrue(vm.state.value.privateDnsServerSet)

            serverSet = false
            vm.refresh()
            testScheduler.advanceUntilIdle()
            assertFalse(vm.state.value.privateDnsServerSet)

            serverSet = true
            vm.visible(true)
            testScheduler.advanceTimeBy(60_001)
            assertTrue("while it is being looked at", vm.state.value.privateDnsServerSet)
            vm.close()
        }

    @Test
    fun `another VPN is looked for at the start, on coming back and while it is being looked at`() =
        runTest {
            otherVpn = true
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertEquals(true, vm.state.value.otherVpn)

            otherVpn = null
            vm.refresh()
            testScheduler.advanceUntilIdle()
            assertEquals(null, vm.state.value.otherVpn)

            otherVpn = true
            vm.visible(true)
            testScheduler.advanceTimeBy(60_001)
            assertEquals(true, vm.state.value.otherVpn)
            vm.close()
        }

    @Test
    fun `how the protection started is followed, and not read it says nothing`() =
        runTest {
            val seen = BootSeen(BootRecord(boot = 1, first = BootEntry.APP), ClockNow(0, 0, 1))
            var fails = true
            boot =
                flow {
                    emit(seen)
                    if (fails) {
                        fails = false
                        error("datastore")
                    }
                    delay(Long.MAX_VALUE)
                }
            controls.state.value = FilterState.Active(emptySet())
            val vm = viewModel()
            testScheduler.runCurrent()
            assertEquals(null, vm.state.value.bootCard)
            testScheduler.advanceTimeBy(60_000)
            assertEquals("read again", BootCard.UNSEEN, vm.state.value.bootCard)

            vm.bootUnderstood()
            testScheduler.runCurrent()
            assertEquals(listOf("understood"), written)
            vm.close()
        }

    /** Nothing of the first start shows, not for a moment, to who accepted the notice: the settings are read first. */
    @Test
    fun `the first start is known once the settings are read, or cannot be`() =
        runTest {
            val fresh = viewModel()
            val failing = viewModel(settingsFlow = flow { error("datastore") })
            settings.value = Settings()
            assertFalse(fresh.state.value.firstStart)
            testScheduler.runCurrent()
            assertTrue(fresh.state.value.firstStart)
            assertTrue(failing.state.value.firstStart)
            settings.value = Settings(filterNoticeAccepted = true)
            testScheduler.runCurrent()
            assertFalse(fresh.state.value.firstStart)
            fresh.close()
            failing.close()
        }

    /** The defaults that stand for settings that cannot be read arrive like any others: they are not taken for read. */
    @Test
    fun `the outgoing DNS is known only once it was read`() =
        runTest {
            val stored = MutableSharedFlow<Settings>(replay = 1)
            val vm = viewModel(stored = stored)
            assertFalse(vm.state.value.upstreamKnown)
            testScheduler.runCurrent()
            assertTrue(vm.state.value.firstStart)
            assertFalse("the defaults", vm.state.value.upstreamKnown)

            val chosen = Settings(upstream = Upstream.CLOUDFLARE)
            stored.emit(chosen)
            testScheduler.runCurrent()
            assertFalse("still the defaults", vm.state.value.upstreamKnown)
            settings.value = chosen
            testScheduler.runCurrent()
            assertTrue(vm.state.value.upstreamKnown)
            vm.close()

            val failing = viewModel(settingsFlow = flow { error("datastore") })
            testScheduler.runCurrent()
            assertFalse(failing.state.value.upstreamKnown)
            failing.close()
        }

    @Test
    fun `a notice that could not be stored is logged and asked again`() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            vm.acceptFilterNotice()
            testScheduler.advanceUntilIdle()
            assertTrue(vm.state.value.settings.filterNoticeAccepted)

            settings.value = Settings()
            writeFails = true
            vm.acceptFilterNotice()
            testScheduler.advanceUntilIdle()
            assertFalse(vm.state.value.settings.filterNoticeAccepted)
            assertEquals(listOf("filter notice not stored"), log.entries.map { it.first })
            vm.close()
        }

    @Test
    fun `the date of the loaded lists reaches the shield`() =
        runTest {
            controls.state.value = FilterState.Active(emptySet())
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertEquals(Shield.Protected(), vm.state.value.shield)

            controls.listsLoadedAtUnix.value = (now - 8 * DAY_MS) / 1000
            testScheduler.advanceUntilIdle()
            assertEquals(Shield.Partial(emptySet(), emptySet(), lists = ListsGap.STALE), vm.state.value.shield)
            vm.close()
        }

    /** The date is published before the state that rests on it: no «parcial» for a moment when the filter starts. */
    @Test
    fun `the start of the filter never shows a date not yet known`() =
        runTest {
            controls.listsLoadedAtUnix.value = null
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            val seen = mutableListOf<Shield>()
            val follower = launch(UnconfinedTestDispatcher(testScheduler)) { vm.state.collect { seen += it.shield } }

            controls.listsLoadedAtUnix.value = (now - DAY_MS) / 1000
            controls.state.value = FilterState.Active(emptySet())
            testScheduler.advanceUntilIdle()

            follower.cancel()
            assertEquals(listOf(Shield.Off, Shield.Protected()), seen.distinct())
            vm.close()
        }

    @Test
    fun `a loader that fails with a linkage error still leaves Checking`() =
        runTest {
            val vm = viewModel(loader = NativeLoader { throw NoClassDefFoundError("KorinNative") })
            testScheduler.advanceUntilIdle()
            assertEquals(Shield.Unavailable, vm.state.value.shield)
            assertFalse(vm.state.value.checking)
            vm.close()
        }

    @Test
    fun `an engine whose version call fails is Unavailable`() =
        runTest {
            val vm = viewModel(version = { throw UnsatisfiedLinkError("no symbol") })
            testScheduler.advanceUntilIdle()
            assertEquals(EngineStatus.Unavailable, vm.state.value.engine)
            assertEquals(Shield.Unavailable, vm.state.value.shield)
            vm.close()
        }

    @Test
    fun `home_viewmodel_logs_unexpected_error - an Error that is not a LinkageError`() =
        runTest {
            val vm = viewModel(version = { throw AssertionError("engine bug") })
            testScheduler.advanceUntilIdle()

            assertEquals(Shield.Unavailable, vm.state.value.shield)
            assertFalse(vm.state.value.checking)
            assertTrue(log.entries.any { it.second is AssertionError })
            vm.close()
        }

    @Test
    fun `module_card_toggles_category - the switch goes to the filter`() =
        runTest {
            val vm = viewModel()
            vm.setCategory(FilterCategory.PHISHING, false)
            vm.setCategory(FilterCategory.ADS, true)

            assertEquals(listOf("category:PHISHING:false", "category:ADS:true"), controls.calls)
            vm.close()
        }

    @Test
    fun `pause and resume go to the filter with absolute times`() =
        runTest {
            val vm = viewModel()
            vm.pause(15 * 60 * 1000L)
            vm.pause(-1)
            vm.resume()
            vm.stop()

            val until = Settings.PAUSED_UNTIL_REENABLED
            val expected = listOf("pause:${now + 15 * 60 * 1000L}", "pause:$until", "resume", "stop")
            assertEquals(expected, controls.calls)
            vm.close()
        }

    @Test
    fun `lists_older_than_7_days_shows_warning - read in the background, again after an update`() =
        runTest {
            installedAt = (now - 8 * DAY_MS) / 1000
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertTrue(vm.state.value.listsStale)

            installedAt = (now - DAY_MS) / 1000
            listsChanged.value = "updated"
            testScheduler.advanceUntilIdle()
            assertFalse(vm.state.value.listsStale)
            assertEquals(installedAt, vm.state.value.listsInstalledAtUnix)
            vm.close()
        }

    /**
     * Review S-m3: while the screen is visible the clock is read again every minute, so a home screen kept open across
     * the 7-day mark stops saying the lists are current; hidden, it is not read.
     */
    @Test
    fun `the clock ticks every minute while the screen is visible`() =
        runTest {
            installedAt = (now - 7 * DAY_MS + 30_000) / 1000
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertFalse(vm.state.value.listsStale)

            vm.visible(true)
            now += 60_000
            testScheduler.advanceTimeBy(60_001)
            testScheduler.runCurrent()
            assertTrue("a minute later the lists are old", vm.state.value.listsStale)
            assertEquals(now, vm.state.value.nowMs)

            vm.visible(false)
            val seen = vm.state.value.nowMs
            now += 60_000
            testScheduler.advanceTimeBy(120_000)
            assertEquals("hidden: not read", seen, vm.state.value.nowMs)
            vm.close()
        }

    @Test
    fun `a failing settings flow is logged and marks the state, never crashes`() =
        runTest {
            val vm = viewModel(settingsFlow = flow { throw IllegalStateException("datastore") })
            testScheduler.runCurrent()

            assertTrue(vm.state.value.failed)
            assertTrue(log.entries.any { it.second is IllegalStateException })
            vm.close()
        }

    @Test
    fun `settings that fail while the filter runs show the filter state with a note, then recover`() =
        runTest {
            controls.state.value = FilterState.Active(emptySet())
            var reads = 0
            val flaky =
                flow {
                    reads++
                    check(reads > 1) { "datastore" }
                    emit(Settings(filterEnabled = true))
                }
            val vm = viewModel(settingsFlow = flaky)
            testScheduler.runCurrent()

            // Spec 5b §6 M11: the filter state is known, so the shield shows it, with the note; the claim rests on
            // the filter's own `missing`, never on the default settings, and the module cards claim nothing.
            assertEquals(Shield.Protected(), vm.state.value.shield)
            assertTrue(vm.state.value.settingsUnreadable)
            assertTrue(
                vm.state.value.modules
                    .none { it.status == ModuleStatus.Active },
            )
            controls.state.value = FilterState.Off // the filter stops while the settings are failing
            testScheduler.runCurrent()
            assertEquals(FilterState.Off, vm.state.value.filter) // still followed, apart from the settings
            assertEquals(Shield.Off, vm.state.value.shield)
            controls.state.value = FilterState.Active(emptySet())

            testScheduler.advanceTimeBy(1_001)
            testScheduler.runCurrent()

            assertFalse(vm.state.value.failed)
            assertFalse(vm.state.value.settingsUnreadable)
            assertEquals(Shield.Protected(), vm.state.value.shield)
            vm.close()
        }

    @Test
    fun `a failing lists read is logged and leaves the date unknown`() =
        runTest {
            val vm =
                HomeViewModel(
                    loader = NativeLoader {},
                    sources = sources(installed = { error("disk") }),
                    dispatcher = StandardTestDispatcher(testScheduler),
                    engineVersion = { "1" },
                    log = log,
                )
            testScheduler.advanceUntilIdle()

            assertEquals(null, vm.state.value.listsInstalledAtUnix)
            assertTrue(log.entries.isNotEmpty())
            vm.close()
        }

    /** Which lists came out incomplete, when nobody knows it or it cannot be read, is never «none of them». */
    @Test
    fun `a mark of the lists that is not known stays not known`() =
        runTest {
            for (mark in listOf<() -> Set<String>?>({ null }, { error("disk") })) {
                val vm =
                    HomeViewModel(
                        loader = NativeLoader {},
                        sources = sources(incomplete = mark),
                        dispatcher = StandardTestDispatcher(testScheduler),
                        engineVersion = { "1" },
                        log = log,
                    )
                testScheduler.advanceUntilIdle()

                assertTrue("the lists were read", vm.state.value.listsRead)
                assertEquals(null, vm.state.value.listsIncomplete)
                vm.close()
            }
        }

    @Test
    fun antivirus_card_writes_app_scan_setting() =
        runTest {
            val vm = viewModel()
            vm.setModule(ModuleKind.Antivirus, true) {}
            testScheduler.advanceUntilIdle()
            vm.setModule(ModuleKind.Antivirus, false) {}
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("setting:true", "setting:false"), written)
            assertTrue("the card never switches a filter category", controls.calls.isEmpty())
            vm.close()
        }

    @Test
    fun realtime_toggle_writes_setting_only() =
        runTest {
            val vm = viewModel()
            vm.setRealtimeWatch(false)
            testScheduler.advanceUntilIdle()
            vm.setRealtimeWatch(true)
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("realtime:false", "realtime:true"), written)
            assertTrue("the watch switch never touches the filter", controls.calls.isEmpty())
            assertEquals(null, vm.state.value.filesFailed)
            vm.close()
        }

    @Test
    fun full_scan_offered_when_module_turned_on() =
        runTest {
            val vm = viewModel()
            vm.setModule(ModuleKind.Files, true) { written += "ask" }
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("files:true", "ask"), written)
            assertTrue("the first full scan is offered at once", vm.state.value.filesJustEnabled)

            vm.scanFilesNow()
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("files:true", "ask", "full"), written)
            assertFalse("the offer is answered", vm.state.value.filesJustEnabled)

            vm.setModule(ModuleKind.Files, false) { written += "ask" }
            testScheduler.advanceUntilIdle()
            vm.cancelFullFileScan()
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("files:true", "ask", "full", "files:false", "cancel"), written)
            vm.close()
        }

    @Test
    fun malware_sites_card_toggles_malware_category() =
        runTest {
            val vm = viewModel()
            vm.setModule(ModuleKind.MalwareSites, false) { error("never asked") }
            vm.setModule(ModuleKind.Antiphishing, true) {}
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("category:MALWARE:false", "category:PHISHING:true"), controls.calls)
            assertTrue(written.isEmpty())
            vm.close()
        }

    @Test
    fun antivirus_card_on_asks_for_notifications_after_writing() =
        runTest {
            val vm = viewModel()
            vm.setModule(ModuleKind.Antivirus, true) { written += "ask" }
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("setting:true", "ask"), written)

            vm.setModule(ModuleKind.Antivirus, false) { written += "ask" }
            testScheduler.advanceUntilIdle()
            assertEquals("switching off never asks", listOf("setting:true", "ask", "setting:false"), written)

            writeFails = true
            vm.setModule(ModuleKind.Antivirus, true) { written += "ask" }
            testScheduler.advanceUntilIdle()
            assertEquals("a write that failed asks nothing", 3, written.size)
            assertEquals(ScanAction.SWITCH, vm.state.value.appScanFailed)
            vm.close()
        }

    @Test
    fun the_app_scanner_state_and_its_controls_reach_the_home_state() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertEquals(AppScanPhase.DONE, vm.state.value.apps.phase)

            apps.fullRunning.value = true
            resumeAnswer = false
            vm.scanNow()
            testScheduler.advanceUntilIdle()

            assertEquals(AppScanPhase.RUNNING, vm.state.value.apps.phase)
            assertEquals(listOf("resume"), written)
            assertEquals(ScanAction.START, vm.state.value.appScanFailed)
            vm.dismissScanMessage()
            vm.pauseScan()
            testScheduler.advanceUntilIdle()
            assertEquals(null, vm.state.value.appScanFailed)
            assertEquals(listOf("resume", "pause"), written)
            assertFalse(vm.state.value.appScanBusy)
            vm.close()
        }

    @Test
    fun refresh_reads_can_post_again() =
        runTest {
            apps.canPost = false
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertEquals(false, vm.state.value.apps.notificationsAllowed)

            apps.canPost = true
            vm.refresh()
            testScheduler.advanceUntilIdle()
            assertEquals(true, vm.state.value.apps.notificationsAllowed)
            vm.close()
        }
}
