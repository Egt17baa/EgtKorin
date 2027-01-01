// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.Choice
import io.github.egt17baa.egtkorin.apps.SensitivePermission
import io.github.egt17baa.egtkorin.apps.TrackerInfo
import io.github.egt17baa.egtkorin.apps.appFacts
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** Decisions C6, D6, D9 and D10 on the details' view model (plain JVM, fakes only). */
@OptIn(ExperimentalCoroutinesApi::class)
@Suppress("LargeClass") // One test per decision on the details, each with its doubles.
class AppDetailViewModelTest {
    private val pkg = "com.example.app"
    private val rows = MutableStateFlow<Map<String, AppScanResultEntity>>(emptyMap())
    private val trust = MutableStateFlow<List<TrustedAppEntity>>(emptyList())
    private val settings = MutableStateFlow(Settings(appScanEnabled = true))
    private val hashListAt = MutableStateFlow<Long?>(LIST_AT)
    private val calls = mutableListOf<String>()
    private val log = RecordingLog()
    private var capabilities: () -> ActiveCapabilities = { NOBODY }
    private var facts: (String, ActiveCapabilities) -> AppFacts? = { _, _ -> null }
    private var scanGate: CompletableDeferred<Unit>? = null
    private var trustGate: CompletableDeferred<Unit>? = null

    /** Held after the trust row is stored, inside `trustApp`: like Room, a cancellation here finds the row written. */
    private var trustStoredGate: CompletableDeferred<Unit>? = null
    private var scanFails = false
    private var trustFails = false

    private fun TestScope.viewModel() =
        AppDetailViewModel(
            AppDetailSources(
                row = { name -> rows.map { it[name] } },
                trust = trust,
                settings = settings,
                capabilities = {
                    calls += "capabilities"
                    capabilities()
                },
                facts = { name, caps ->
                    calls += "facts:$name"
                    facts(name, caps)
                },
                trackers = { mapOf("admob" to TrackerInfo("Google AdMob", "ads")) },
                trustApp = { e ->
                    trustGate?.await()
                    check(!trustFails) { "database" }
                    calls += "trust:${e.packageName}:${e.signingDigest}:${e.addedMs}"
                    trust.value = trust.value + e
                    trustStoredGate?.await()
                },
                untrustApp = { name ->
                    calls += "untrust:$name"
                    trust.value = trust.value.filter { it.packageName != name }
                },
                cancelAlert = { name -> calls += "cancel:$name" },
                scan = { names, force ->
                    calls += "scan:${names.joinToString()}:$force"
                    scanGate?.await()
                    if (scanFails) throw IOException("engine")
                    names.size
                },
                clock = { 77 },
                hashListAt = hashListAt,
            ),
            dispatcher = StandardTestDispatcher(testScheduler),
            log = log,
        )

    private fun stored(row: AppScanResultEntity) {
        rows.value = rows.value + (row.packageName to row)
    }

    @Test
    fun `show_reads_the_row_trust_setting_capabilities_and_trackers`() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH, trackers = listOf("admob")))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertEquals(pkg, state.packageName)
            assertTrue(state.loaded)
            assertEquals(AppVerdict.HIGH, state.row?.verdict)
            assertTrue(state.enabled)
            assertEquals(NOBODY, state.capabilities)
            assertEquals(TrackerInfo("Google AdMob", "ads"), state.trackers?.get("admob"))
            assertEquals("read once, on show", listOf("capabilities", "facts:$pkg"), calls)
            vm.close()
        }

    @Test
    fun trust_stores_signing_digest_then_cancels_alert() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH, signingDigest = "cafe"))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()

            assertTrue(vm.state.value.canTrust)
            vm.trust()
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("trust:$pkg:cafe:77", "cancel:$pkg"), calls)
            assertTrue(vm.state.value.trusted)
            assertFalse(vm.state.value.canTrust)
            assertTrue(vm.state.value.canUntrust)
            vm.close()
        }

    @Test
    fun `trust_stores_signing_digest_then_cancels_alert - a failed write cancels nothing and is shown`() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.MEDIUM))
            trustFails = true
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()

            vm.trust()
            testScheduler.advanceUntilIdle()

            assertEquals(emptyList<String>(), calls)
            assertEquals(DetailMessage.TRUST_FAILED, vm.state.value.message)
            vm.dismissMessage()
            assertNull(vm.state.value.message)
            vm.close()
        }

    @Test
    fun no_trust_without_a_signing_digest() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH, signingDigest = null))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()

            assertFalse(vm.state.value.canTrust)
            assertTrue("one line says why", vm.state.value.noSigner)
            vm.trust()
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<String>(), calls)
            vm.close()
        }

    @Test
    fun trust_button_hidden_for_known_malware() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE))
            trust.value = listOf(trustOf(pkg))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()

            val state = vm.state.value
            assertFalse(state.canTrust)
            assertFalse("not «Ya no confío» either", state.canUntrust)
            assertFalse("a stored trust row is ignored", state.trusted)
            assertFalse("and not mentioned", state.signerChanged)
            vm.trust()
            vm.untrust()
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<String>(), calls)
            vm.close()
        }

    @Test
    fun `trust is offered for high, medium and low only, never on a failed row`() =
        runTest {
            val vm = viewModel()
            val offered =
                listOf(AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.LOW, AppVerdict.NOT_RATED, AppVerdict.UNSCANNED)
                    .associateWith { verdict ->
                        stored(scanRow(pkg, verdict = verdict))
                        vm.show(pkg)
                        testScheduler.advanceUntilIdle()
                        vm.state.value.canTrust
                    }
            assertEquals(
                mapOf(
                    AppVerdict.HIGH to true,
                    AppVerdict.MEDIUM to true,
                    AppVerdict.LOW to true,
                    AppVerdict.NOT_RATED to false,
                    AppVerdict.UNSCANNED to false,
                ),
                offered,
            )
            stored(scanRow(pkg, verdict = AppVerdict.LOW, status = ScanStatus.FAILED))
            testScheduler.advanceUntilIdle()
            assertFalse(vm.state.value.canTrust)
            vm.close()
        }

    @Test
    fun untrust_posts_no_alert() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH))
            trust.value = listOf(trustOf(pkg))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()

            assertTrue(vm.state.value.trusted)
            vm.untrust()
            testScheduler.advanceUntilIdle()

            assertEquals("only untrust: no cancel, no post", listOf("untrust:$pkg"), calls)
            assertFalse(vm.state.value.trusted)
            vm.close()
        }

    @Test
    fun trust_lost_when_signer_changes_is_explained() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH, signingDigest = "new"))
            trust.value = listOf(trustOf(pkg, digest = "old"))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertFalse(state.trusted)
            assertTrue(state.signerChanged)
            assertTrue("the stale row can be removed", state.canUntrust)
            assertTrue("and the new signer trusted", state.canTrust)
            vm.close()
        }

    /** One given to an earlier install, with the same signer: nothing is said of it, and this one can be trusted. */
    @Test
    fun trust_of_an_earlier_install_does_not_count_and_is_not_explained_as_another_signer() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH).copy(firstInstallTime = 50))
            trust.value = listOf(trustOf(pkg))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            val state = vm.state.value
            assertFalse(state.trusted)
            assertFalse(state.signerChanged)
            assertFalse(state.canUntrust)
            assertTrue(state.canTrust)
            vm.close()
        }

    /** The clock may have been ahead when the app was installed: the trust given now is of it all the same. */
    @Test
    fun trust_is_never_dated_before_the_install() =
        runTest {
            val cases =
                listOf(
                    Triple(null, null, 77L),
                    Triple(76L, 76L, 77L),
                    Triple(100L, null, 100L),
                    Triple(5L, 120L, 120L),
                )
            for ((ofRow, ofNow, expected) in cases) {
                trust.value = emptyList()
                facts = { name, _ -> liveFacts(name).run { copy(summary = summary.copy(firstInstallTime = ofNow)) } }
                stored(scanRow(pkg, verdict = AppVerdict.HIGH).copy(firstInstallTime = ofRow))
                val vm = viewModel()
                vm.show(pkg)
                testScheduler.advanceUntilIdle()
                vm.trust()
                testScheduler.advanceUntilIdle()
                assertEquals("$ofRow $ofNow", expected, trust.value.single().addedMs)
                assertTrue("$ofRow $ofNow", vm.state.value.trusted)
                vm.close()
            }
        }

    @Test
    fun hashed_status_shown_as_incomplete() =
        runTest {
            val vm = viewModel()
            stored(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE, status = ScanStatus.HASHED))
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            assertTrue("a HASHED row is offered the retry of an incomplete analysis", vm.state.value.offersRescan)
            assertTrue(vm.state.value.canRescan)
            vm.close()
        }

    @Test
    fun rescan_is_forced_for_this_package_only_and_only_when_not_complete() =
        runTest {
            val vm = viewModel()
            stored(scanRow(pkg, status = ScanStatus.COMPLETE))
            stored(scanRow("com.example.other", status = ScanStatus.FAILED))
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()

            assertFalse("not on a COMPLETE row", vm.state.value.canRescan)
            vm.rescan()
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<String>(), calls)

            stored(scanRow(pkg, status = ScanStatus.PARTIAL, failure = ScanFailure.TIME_LIMIT))
            testScheduler.advanceUntilIdle()
            assertTrue(vm.state.value.canRescan)
            val gate = CompletableDeferred<Unit>()
            scanGate = gate
            vm.rescan()
            testScheduler.runCurrent()
            assertTrue("«En cola o analizando…»", vm.state.value.rescanning)
            assertFalse("the button is disabled meanwhile", vm.state.value.canRescan)
            vm.rescan()
            testScheduler.runCurrent()
            gate.complete(Unit)
            testScheduler.advanceUntilIdle()
            assertEquals("one forced call, this package only", listOf("scan:$pkg:true"), calls)
            assertFalse(vm.state.value.rescanning)

            calls.clear()
            settings.value = Settings(appScanEnabled = false)
            stored(scanRow(pkg, status = ScanStatus.FAILED, failure = ScanFailure.ENGINE_ERROR))
            testScheduler.advanceUntilIdle()
            assertFalse("not with the module off", vm.state.value.canRescan)
            vm.rescan()
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<String>(), calls)
            vm.close()
        }

    @Test
    fun `rescan_is_forced_for_this_package_only_and_only_when_not_complete - a throw is contained and shown`() =
        runTest {
            stored(scanRow(pkg, status = ScanStatus.FAILED, failure = ScanFailure.FILE_UNREADABLE))
            scanFails = true
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            vm.rescan()
            testScheduler.advanceUntilIdle()

            assertEquals(DetailMessage.RESCAN_FAILED, vm.state.value.message)
            assertFalse(vm.state.value.rescanning)
            assertTrue("the button comes back", vm.state.value.canRescan)
            assertEquals(1, log.entries.size)
            vm.close()
        }

    @Test
    fun refresh_rescans_unforced() =
        runTest {
            stored(scanRow(pkg))
            val vm = viewModel()
            vm.refresh()
            testScheduler.advanceUntilIdle()
            assertEquals("nothing shown yet: nothing to refresh", emptyList<String>(), calls)

            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()
            capabilities = { ActiveCapabilities(emptySet(), setOf(pkg), emptySet()) }
            vm.refresh()
            testScheduler.advanceUntilIdle()

            assertEquals(3, calls.size)
            assertTrue(calls.contains("scan:$pkg:false"))
            assertTrue("capabilities read again", calls.contains("capabilities"))
            assertTrue("and the live facts", calls.contains("facts:$pkg"))
            assertEquals(
                setOf(pkg),
                vm.state.value.capabilities
                    ?.deviceAdmins,
            )

            // The uninstall dialog removed the app: the scan deletes its row.
            rows.value = emptyMap()
            testScheduler.advanceUntilIdle()
            assertNull(vm.state.value.row)
            assertTrue(vm.state.value.loaded)
            vm.close()
        }

    @Test
    fun missing_row_says_not_installed_or_not_analysed() =
        runTest {
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertTrue(state.loaded)
            assertNull(state.row)
            assertFalse(state.canTrust || state.canUntrust || state.canRescan)
            vm.close()
        }

    @Test
    fun unknown_capabilities_show_no_block() =
        runTest {
            stored(scanRow(pkg))
            capabilities = { throw SecurityException("binder") }
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            assertNull("contained, no claim", vm.state.value.capabilities)
            assertTrue(vm.state.value.loaded)
            vm.close()
        }

    @Test
    fun `an unreadable tracker document leaves the ids`() =
        runTest {
            stored(scanRow(pkg, trackers = listOf("admob")))
            val vm =
                AppDetailViewModel(
                    AppDetailSources(
                        row = { name -> rows.map { it[name] } },
                        trust = trust,
                        settings = settings,
                        capabilities = { ActiveCapabilities(null, null, null) },
                        facts = { _, _ -> null },
                        trackers = { throw IOException("malformed") },
                        trustApp = {},
                        untrustApp = {},
                        cancelAlert = {},
                        scan = { _, _ -> 0 },
                        clock = { 0 },
                        hashListAt = hashListAt,
                    ),
                    dispatcher = StandardTestDispatcher(testScheduler),
                    log = log,
                )
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            assertNull(vm.state.value.trackers)
            assertEquals(
                listOf("admob"),
                vm.state.value.row
                    ?.trackers,
            )
            vm.close()
        }

    @Test
    fun `showing another package replaces the state`() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH))
            stored(scanRow("com.example.b", verdict = AppVerdict.LOW))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            vm.show("com.example.b")
            testScheduler.advanceUntilIdle()

            assertEquals("com.example.b", vm.state.value.packageName)
            assertEquals(
                AppVerdict.LOW,
                vm.state.value.row
                    ?.verdict,
            )
            stored(scanRow(pkg, verdict = AppVerdict.MEDIUM))
            testScheduler.advanceUntilIdle()
            assertEquals(
                "the old package's flow is gone",
                AppVerdict.LOW,
                vm.state.value.row
                    ?.verdict,
            )
            vm.close()
        }

    @Test
    fun show_for_the_package_shown_keeps_a_rescan_in_flight() =
        runTest {
            stored(scanRow(pkg, status = ScanStatus.FAILED, failure = ScanFailure.ENGINE_ERROR))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            val gate = CompletableDeferred<Unit>()
            scanGate = gate
            vm.rescan()
            testScheduler.runCurrent()

            vm.show(pkg)
            testScheduler.runCurrent()
            assertTrue(vm.state.value.rescanning)
            assertFalse(vm.state.value.canRescan)
            vm.rescan()
            testScheduler.runCurrent()
            gate.complete(Unit)
            testScheduler.advanceUntilIdle()

            assertEquals("one forced scan only", listOf("scan:$pkg:true"), calls.filter { it.startsWith("scan:") })
            assertFalse("the flag clears", vm.state.value.rescanning)
            vm.close()
        }

    @Test
    fun `show_for_the_package_shown_keeps_a_rescan_in_flight - another package starts without it`() =
        runTest {
            stored(scanRow(pkg, status = ScanStatus.FAILED, failure = ScanFailure.ENGINE_ERROR))
            stored(scanRow("com.example.b", status = ScanStatus.FAILED, failure = ScanFailure.ENGINE_ERROR))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            val gate = CompletableDeferred<Unit>()
            scanGate = gate
            vm.rescan()
            testScheduler.runCurrent()

            vm.show("com.example.b")
            testScheduler.runCurrent()
            assertFalse(vm.state.value.rescanning)
            assertTrue(vm.state.value.canRescan)
            gate.complete(Unit)
            testScheduler.advanceUntilIdle()
            vm.close()
        }

    @Test
    fun show_for_the_package_shown_keeps_a_trust_write_in_flight_and_a_message() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            val gate = CompletableDeferred<Unit>()
            trustGate = gate
            vm.trust()
            testScheduler.runCurrent()

            vm.show(pkg)
            testScheduler.runCurrent()
            assertTrue(vm.state.value.busy)
            assertFalse(vm.state.value.canTrust)
            vm.trust()
            testScheduler.runCurrent()
            gate.complete(Unit)
            testScheduler.advanceUntilIdle()
            assertEquals("one trust write only", 1, calls.count { it.startsWith("trust:") })
            assertFalse(vm.state.value.busy)

            stored(scanRow(pkg, verdict = AppVerdict.HIGH, status = ScanStatus.PARTIAL))
            scanFails = true
            testScheduler.advanceUntilIdle()
            vm.rescan()
            testScheduler.advanceUntilIdle()
            assertEquals(DetailMessage.RESCAN_FAILED, vm.state.value.message)
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            assertEquals("a message not yet dismissed stays", DetailMessage.RESCAN_FAILED, vm.state.value.message)
            vm.close()
        }

    // ---- closing the screen during «Confío» (B5); close() is what onCleared runs ----

    @Test
    fun `cleared while the trust write is suspended - the row is stored and the alert cancelled`() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH, signingDigest = "cafe"))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()
            val gate = CompletableDeferred<Unit>()
            trustStoredGate = gate

            vm.trust()
            testScheduler.runCurrent()
            assertEquals(listOf("trust:$pkg:cafe:77"), calls)
            vm.close()
            gate.complete(Unit)
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("trust:$pkg:cafe:77", "cancel:$pkg"), calls)
            assertEquals(listOf(pkg), trust.value.map { it.packageName })
        }

    @Test
    fun `cleared before the trust write - nothing is stored and no alert cancelled`() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH, signingDigest = "cafe"))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            calls.clear()

            vm.trust()
            vm.close()
            testScheduler.advanceUntilIdle()

            assertEquals(emptyList<String>(), calls)
            assertTrue(trust.value.isEmpty())
        }

    @Test
    fun `cleared during a rescan - the rescan is still cancelled`() =
        runTest {
            stored(scanRow(pkg, verdict = AppVerdict.HIGH, status = ScanStatus.PARTIAL))
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            val gate = CompletableDeferred<Unit>()
            scanGate = gate
            vm.rescan()
            testScheduler.runCurrent()
            assertTrue(gate.isActive)

            vm.close()
            gate.complete(Unit)
            testScheduler.advanceUntilIdle()

            assertTrue("the rescan was cancelled, not run to its end", vm.state.value.rescanning)
        }

    @Test
    fun `unknown_capability_shows_could_not_read_line - from the live facts, read with the capabilities`() =
        runTest {
            stored(scanRow(pkg))
            capabilities = { NOBODY.copy(accessibility = null, notificationListeners = null) }
            var seen: ActiveCapabilities? = null
            facts = { name, caps ->
                seen = caps
                appFacts(name, accessibility = caps.accessibilityOf(name))
                    .copy(declaresNotificationListener = true, notificationListenerEnabled = null)
            }
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            assertEquals(NOBODY.copy(accessibility = null, notificationListeners = null), seen)
            assertEquals(
                listOf(AppCapability.ACCESSIBILITY, AppCapability.NOTIFICATION_ACCESS),
                vm.state.value.unknownCapabilities,
            )
            vm.close()
        }

    @Test
    fun `known_capabilities_show_no_line - an unreadable package or facts claims nothing`() =
        runTest {
            stored(scanRow(pkg))
            facts = { _, _ -> throw IllegalStateException("binder") }
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<AppCapability>(), vm.state.value.unknownCapabilities)
            assertTrue(log.entries.any { it.second is IllegalStateException })

            facts = { _, _ -> null }
            vm.refresh()
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<AppCapability>(), vm.state.value.unknownCapabilities)
            vm.close()
        }

    @Test
    fun `unknown_capability_shows_could_not_read_line - capabilities that throw read as unknown`() =
        runTest {
            stored(scanRow(pkg))
            capabilities = { throw SecurityException("binder") }
            facts = { name, caps -> appFacts(name, accessibility = caps.accessibilityOf(name)) }
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            assertNull(vm.state.value.capabilities)
            assertEquals(listOf(AppCapability.ACCESSIBILITY), vm.state.value.unknownCapabilities)
            vm.close()
        }

    @Test
    fun `unknown_capability_shows_could_not_read_line - when neither read answers, all are unknown`() =
        runTest {
            stored(scanRow(pkg))
            capabilities = { throw SecurityException("binder") }
            facts = { _, _ -> throw IllegalStateException("binder") }
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            assertNull(vm.state.value.capabilities)
            assertEquals(AppCapability.entries.toList(), vm.state.value.unknownCapabilities)

            // A package that is not there any more (facts read, and null) claims nothing.
            facts = { _, _ -> null }
            vm.refresh()
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<AppCapability>(), vm.state.value.unknownCapabilities)
            vm.close()
        }

    /**
     * Review S-I3, the real path: `InstalledApps.capabilities()` never throws, it gives null fields for what it could
     * not read (`InstalledAppsTest.notification_listeners_unreadable_is_unknown`). With the facts failing too, each
     * capability whose set is null is unknown, never absent.
     */
    @Test
    fun `unknown_capability_shows_could_not_read_line - null capability sets with failing facts are unknown`() =
        runTest {
            stored(scanRow(pkg))
            capabilities = { NOBODY.copy(accessibility = null, notificationListeners = null) }
            facts = { _, _ -> throw IllegalStateException("binder") }
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()

            assertEquals(
                listOf(AppCapability.ACCESSIBILITY, AppCapability.NOTIFICATION_ACCESS),
                vm.state.value.unknownCapabilities,
            )
            vm.close()
        }

    @Test
    fun partly_read_accessibility_is_an_unread_capability() {
        val partly = ActiveCapabilities(emptySet(), emptySet(), emptySet(), accessibilityWhole = false)
        assertTrue(AppCapability.ACCESSIBILITY in unreadSets(partly))
        assertFalse(AppCapability.ACCESSIBILITY in unreadSets(partly.copy(accessibilityWhole = true)))
    }

    @Test
    fun partly_read_notification_access_is_an_unread_capability() =
        assertEquals(
            listOf(AppCapability.NOTIFICATION_ACCESS),
            unreadSets(NOBODY.copy(notificationListenersWhole = false)),
        )

    /** Review S-I3: a refresh whose facts read fails keeps the unknown lines already shown. */
    @Test
    fun `unknown_capability_shows_could_not_read_line - a failed refresh keeps the earlier lines`() =
        runTest {
            stored(scanRow(pkg))
            capabilities = { NOBODY }
            facts = { name, _ ->
                appFacts(name, accessibility = null).copy(declaresDeviceAdmin = true, deviceAdminActive = null)
            }
            val vm = viewModel()
            vm.show(pkg)
            testScheduler.advanceUntilIdle()
            val shown = vm.state.value.unknownCapabilities
            assertEquals(listOf(AppCapability.ACCESSIBILITY, AppCapability.DEVICE_ADMIN), shown)

            facts = { _, _ -> throw IllegalStateException("binder") }
            vm.refresh()
            testScheduler.advanceUntilIdle()

            assertEquals(shown, vm.state.value.unknownCapabilities)
            vm.close()
        }

    @Test
    fun `known_capabilities_show_no_line - only declared capabilities with an unknown fact`() {
        val facts =
            appFacts(pkg, accessibility = null).copy(
                declaresAccessibilityService = false,
                declaresDeviceAdmin = true,
                deviceAdminActive = false,
                declaresNotificationListener = false,
                notificationListenerEnabled = null,
            )
        assertEquals(emptyList<AppCapability>(), unknownCapabilities(facts))
        val all =
            facts.copy(
                declaresAccessibilityService = true,
                deviceAdminActive = null,
                declaresNotificationListener = true,
            )
        assertEquals(
            listOf(AppCapability.ACCESSIBILITY, AppCapability.NOTIFICATION_ACCESS, AppCapability.DEVICE_ADMIN),
            unknownCapabilities(all),
        )
    }

    /** The SMS app, the keyboard and the autofill service: one line each, only for an app that could be the one. */
    @Test
    fun `unknown_capability_shows_could_not_read_line - a choice not read, of an app that could be the chosen one`() {
        val unread = liveFacts(pkg).copy(defaultSmsApp = null, keyboardSelected = null, autofillSelected = null)
        assertEquals(emptyList<AppCapability>(), unknownCapabilities(unread))
        val asks = setOf(SensitivePermission.RECEIVE_SMS)
        val could = unread.copy(requested = asks, granted = asks, declaresKeyboard = true, declaresAutofill = true)
        val choices = listOf(AppCapability.SMS_APP, AppCapability.KEYBOARD, AppCapability.AUTOFILL)
        assertEquals(choices, unknownCapabilities(could))
        val read = could.copy(defaultSmsApp = false, keyboardSelected = false, autofillSelected = false)
        assertEquals(emptyList<AppCapability>(), unknownCapabilities(read))

        assertEquals(emptyList<AppCapability>(), unreadSets(NOBODY))
        assertEquals(listOf(AppCapability.SMS_APP), unreadSets(NOBODY.copy(smsApp = Choice.UNREAD)))
        assertEquals(listOf(AppCapability.KEYBOARD), unreadSets(NOBODY.copy(keyboard = Choice.UNREAD)))
        assertEquals(listOf(AppCapability.AUTOFILL), unreadSets(NOBODY.copy(autofill = Choice.UNREAD)))
    }
}
