// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.apps.SensitivePermission.ACCESS_BACKGROUND_LOCATION
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_CALL_LOG
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_SMS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.RECORD_AUDIO
import io.github.egt17baa.egtkorin.apps.SensitivePermission.REQUEST_INSTALL_PACKAGES
import io.github.egt17baa.egtkorin.data.AppVerdict
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * An app that declares itself a parental control: what the declaration changes, and all that it does not. The base
 * reads the screen, draws over other apps and has the SMS, which is a high risk for any other.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ParentalControlTest : AppScannerFixture() {
    private val base =
        facts(
            accessibilityEnabled = true,
            overlayAllowed = true,
            granted = setOf(READ_SMS),
            monitoring = MonitoringMark.CHILD,
            fromGooglePlay = true,
        )

    private fun assertProfile(
        what: String,
        f: AppFacts,
        level: RiskLevel,
        rule: String?,
        watch: WatchLevel?,
    ) {
        val risk = RiskScorer.scoreInstalled(f)
        assertEquals(what, level to rule, risk.level to risk.rule)
        assertEquals("$what: a level", false, risk.undetermined)
        assertEquals(what, watch, watchOf(f).level)
        val verdict = AppVerdict.valueOf(level.name)
        val alert = AlertPolicy.standing(row("a", verdict = verdict, reasons = storedReasons(risk)), trusted = false)
        assertEquals("$what: alert", if (level == RiskLevel.HIGH) AlertKind.HIGH_RISK else null, alert)
    }

    @Test
    fun declared_from_play_with_icon() {
        assertProfile("base", base, RiskLevel.MEDIUM, "P1", WatchLevel.DECLARED)
        val administrator = base.copy(deviceAdminActive = true)
        assertProfile("administrator", administrator, RiskLevel.MEDIUM, "P1", WatchLevel.DECLARED)
    }

    @Test
    fun declaration_absent_unread_other_enterprise_or_misspelt() {
        assertProfile("absent", base.copy(monitoring = MonitoringMark.NONE), RiskLevel.HIGH, "H1", null)
        val unread = base.copy(monitoring = null)
        assertProfile("not read", unread, RiskLevel.HIGH, "H1", null)
        assertEquals(WatchState.UNKNOWN, watchOf(unread).state)
        for (text in listOf("other", "enterprise_management", "Child_monitoring", "child_monitoring ")) {
            val f = base.copy(monitoring = MonitoringMark.of(text))
            assertProfile("«$text»", f, RiskLevel.HIGH, "H1", WatchLevel.DECLARED)
        }
    }

    @Test
    fun other_store_false_or_unread_origin() {
        val store = base.copy(fromGooglePlay = false)
        assertProfile("another store", store, RiskLevel.HIGH, "H1", WatchLevel.DECLARED)
        val outside = store.copy(origin = InstallOrigin.UNKNOWN)
        assertProfile("no store", outside, RiskLevel.HIGH, "H1", WatchLevel.DECLARED)
        val located = outside.copy(granted = outside.granted + ACCESS_BACKGROUND_LOCATION)
        assertProfile("no store, two delicate facts", located, RiskLevel.HIGH, "H1", WatchLevel.CAPABLE)
        val unread = base.copy(fromGooglePlay = null, origin = InstallOrigin.UNREADABLE)
        assertProfile("not read", unread, RiskLevel.HIGH, "H1", WatchLevel.DECLARED)
    }

    @Test
    fun without_icon_or_icon_not_read() {
        for (hidden in listOf(true, null)) {
            val f = base.copy(hiddenFromLauncher = hidden)
            assertProfile("hidden: $hidden", f, RiskLevel.HIGH, "H1", WatchLevel.DECLARED)
        }
    }

    @Test
    fun from_play_location_and_notifications_without_sms() {
        val f =
            facts(
                notificationListenerEnabled = true,
                granted = setOf(ACCESS_BACKGROUND_LOCATION),
                monitoring = MonitoringMark.CHILD,
                fromGooglePlay = true,
            )
        assertProfile("location and notifications", f, RiskLevel.LOW, null, WatchLevel.DECLARED)
    }

    private val outside =
        facts(
            origin = InstallOrigin.UNKNOWN,
            accessibilityEnabled = true,
            granted = setOf(ACCESS_BACKGROUND_LOCATION),
            monitoring = MonitoringMark.CHILD,
        )

    @Test
    fun outside_a_store_with_icon() {
        val hears = outside.copy(granted = outside.granted + RECORD_AUDIO)
        assertProfile("no SMS", hears, RiskLevel.MEDIUM, "M1", WatchLevel.CAPABLE)
        val texts = hears.copy(granted = hears.granted + READ_SMS)
        assertProfile("SMS", texts, RiskLevel.HIGH, "H4", WatchLevel.CAPABLE)
    }

    @Test
    fun outside_a_store_without_icon() {
        val f = outside.copy(hiddenFromLauncher = true)
        assertProfile("hidden", f, RiskLevel.HIGH, "H6", WatchLevel.HIDDEN_ACCESS)
    }

    /** What each combination turns on, and where the app comes from. */
    private val switches: List<(AppFacts) -> AppFacts> =
        listOf(
            { it.copy(accessibilityEnabled = true) },
            { it.copy(overlayAllowed = true) },
            { it.copy(granted = it.granted + READ_SMS) },
            { it.copy(hiddenFromLauncher = true) },
            { it.copy(deviceAdminActive = true) },
            { it.copy(notificationListenerEnabled = true) },
            { it.copy(requested = it.requested + REQUEST_INSTALL_PACKAGES) },
            { it.copy(granted = it.granted + READ_CALL_LOG) },
            { it.copy(granted = it.granted + RECORD_AUDIO) },
            { it.copy(declaresVpn = true) },
            { it.copy(keyboardSelected = true) },
        )
    private val origins: List<(AppFacts) -> AppFacts> =
        listOf(
            { it.copy(fromGooglePlay = true) },
            { it.copy(fromGooglePlay = false) },
            { it.copy(origin = InstallOrigin.UNKNOWN) },
            { it.copy(origin = InstallOrigin.UNREADABLE, fromGooglePlay = null) },
        )

    private fun everyCombination(): Sequence<AppFacts> =
        origins.asSequence().flatMap { from ->
            (0 until (1 shl switches.size)).asSequence().map { bits ->
                switches.filterIndexed { i, _ -> bits shr i and 1 == 1 }.fold(from(facts())) { f, on -> on(f) }
            }
        }

    private fun isBase(f: AppFacts): Boolean =
        f.accessibilityEnabled == true && f.overlayAllowed == true && READ_SMS in f.granted &&
            f.hiddenFromLauncher == false && f.fromGooglePlay == true

    @Test
    fun declaration_changes_only_the_base() {
        var bases = 0
        for (f in everyCombination()) {
            val before = RiskScorer.score(f).level
            for (mark in MonitoringMark.entries - MonitoringMark.NONE) {
                val after = RiskScorer.score(f.copy(monitoring = mark)).level
                if (mark == MonitoringMark.CHILD && isBase(f)) {
                    bases++
                    assertEquals("$f", RiskLevel.HIGH to RiskLevel.MEDIUM, before to after)
                } else {
                    assertEquals("$mark, $f", before, after)
                }
            }
        }
        assertTrue("$bases", bases == 1 shl (switches.size - 4))
    }

    /** What the app says of itself neither hides that it is in the list nor puts it there. */
    @Test
    fun declared_app_in_the_list_is_listed() =
        runTest {
            answer = policyAnswer()
            val spy = "com.example.spy"
            val shown = base.copy(summary = appFacts(spy).summary, pairValues = listOf("0b".repeat(32)))
            val listed = mutableSetOf<String>()
            val list =
                ScanEngine {
                    object : ScanSession {
                        override fun hash(
                            paths: List<String>,
                            budgetMs: Long,
                        ): NativeScan = error("not used")

                        override fun match(hashes: List<ByteArray>): BooleanArray {
                            val answers = hashes.map { hex(it) in listed }
                            return answers.toBooleanArray()
                        }

                        override fun close() = Unit
                    }
                }
            second = StalkerwareMatcher(list) { 7 }
            apps.install(shown)
            val s = scanner(this)
            s.scanPackages(listOf(spy))
            val declared = results.rows.getValue(spy)
            assertEquals(WatchLevel.DECLARED to null, shownLevel(declared) to declared.alertedKind)

            for (inList in listOf(shown.pairValues.orEmpty().single(), hashOf("/data/app/$spy/base.apk"))) {
                listed.clear()
                listed += inList
                s.scanPackages(listOf(spy), force = true)
                val row = results.rows.getValue(spy)
                assertEquals("its risk stays", AppVerdict.MEDIUM, row.verdict)
                assertEquals(MonitoringMark.CHILD, row.monitoringMark)
                assertEquals(WatchLevel.LISTED to AlertKind.STALKERWARE_LIST.name, shownLevel(row) to row.alertedKind)
            }
        }

    @Test
    fun base_that_later_hides_its_icon() =
        runTest {
            answer = policyAnswer()
            val shown = base.copy(summary = appFacts("a").summary)
            apps.install(shown)
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.MEDIUM, results.rows.getValue("a").verdict)
            assertEquals("no alert", null, results.rows.getValue("a").alertedKind)

            apps.install(shown.copy(hiddenFromLauncher = true))
            s.rescore()

            val row = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH to AlertKind.HIGH_RISK.name, row.verdict to row.alertedKind)
        }
}
