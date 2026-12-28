// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.apps.SensitivePermission.ACCESS_BACKGROUND_LOCATION
import io.github.egt17baa.egtkorin.apps.SensitivePermission.CAMERA
import io.github.egt17baa.egtkorin.apps.SensitivePermission.QUERY_ALL_PACKAGES
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_CALL_LOG
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_CONTACTS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_PHONE_STATE
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_SMS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.RECORD_AUDIO
import io.github.egt17baa.egtkorin.apps.SensitivePermission.REQUEST_INSTALL_PACKAGES
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** [watchOf]: which facts together give each level, and when it is not known. */
class WatchLevelTest {
    private val sideloaded = InstallOrigin.UNKNOWN

    /** One condition of a case: its name and the same facts without it. */
    private enum class Condition(
        val without: (AppFacts) -> AppFacts,
    ) {
        HIDDEN({ it.copy(hiddenFromLauncher = false) }),
        SOURCE({ it.copy(origin = InstallOrigin.KNOWN_STORE) }),
        KEYBOARD({ it.copy(keyboardSelected = false) }),
        AUTOFILL({ it.copy(autofillSelected = false) }),
        ACCESSIBILITY({ it.copy(accessibilityEnabled = false) }),
        NOTIFICATIONS({ it.copy(notificationListenerEnabled = false) }),
        VPN({ it.copy(declaresVpn = false) }),
        INSTALLS({ it.copy(requested = it.requested - REQUEST_INSTALL_PACKAGES) }),
        MICROPHONE({ it.copy(granted = it.granted - RECORD_AUDIO) }),
        CALL_LOG({ it.copy(granted = it.granted - READ_CALL_LOG) }),
        LOCATION({ it.copy(granted = it.granted - ACCESS_BACKGROUND_LOCATION) }),
        SMS({ it.copy(granted = it.granted - READ_SMS) }),
    }

    private class Case(
        val name: String,
        val facts: AppFacts,
        val rule: String,
        val level: WatchLevel,
        val conditions: Set<Condition>,
        /** The highest risk left without one of them. */
        val left: RiskLevel,
    )

    private fun hidden(
        keyboard: Boolean = false,
        autofill: Boolean = false,
    ) = facts(origin = sideloaded, hiddenFromLauncher = true, keyboardSelected = keyboard, autofillSelected = autofill)

    private fun readsTheScreen(vararg granted: SensitivePermission) =
        facts(
            origin = sideloaded,
            hiddenFromLauncher = true,
            accessibilityEnabled = true,
            granted = granted.toSet(),
        )

    private val base = setOf(Condition.HIDDEN, Condition.SOURCE)
    private val screen = base + Condition.ACCESSIBILITY
    private val access = WatchLevel.HIDDEN_ACCESS
    private val medium = RiskLevel.MEDIUM

    private val cases =
        listOf(
            Case("keyboard", hidden(keyboard = true), "H5", access, base + Condition.KEYBOARD, medium),
            Case("autofill", hidden(autofill = true), "H5", access, base + Condition.AUTOFILL, medium),
            Case("microphone", readsTheScreen(RECORD_AUDIO), "H6", access, screen + Condition.MICROPHONE, medium),
            Case("calls", readsTheScreen(READ_CALL_LOG), "H6", access, screen + Condition.CALL_LOG, medium),
            Case(
                "location",
                readsTheScreen(ACCESS_BACKGROUND_LOCATION),
                "H6",
                access,
                screen + Condition.LOCATION,
                medium,
            ),
            Case(
                "reads the screen, calls and location",
                readsTheScreen(READ_CALL_LOG, ACCESS_BACKGROUND_LOCATION).copy(hiddenFromLauncher = false),
                "M1",
                WatchLevel.CAPABLE,
                setOf(Condition.SOURCE, Condition.ACCESSIBILITY, Condition.CALL_LOG, Condition.LOCATION),
                medium,
            ),
            Case(
                "notifications, SMS and a VPN",
                facts(
                    origin = sideloaded,
                    notificationListenerEnabled = true,
                    granted = setOf(READ_SMS),
                    declaresVpn = true,
                ),
                "M2",
                WatchLevel.CAPABLE,
                setOf(Condition.SOURCE, Condition.NOTIFICATIONS, Condition.SMS, Condition.VPN),
                medium,
            ),
            Case(
                "installs apps",
                hidden().copy(requested = setOf(REQUEST_INSTALL_PACKAGES), granted = setOf(READ_SMS)),
                "H3",
                access,
                base + Condition.INSTALLS + Condition.SMS,
                // Without the SMS it is still H3: high, and with nothing to watch with.
                RiskLevel.HIGH,
            ),
        )

    @Test
    fun each_condition_removed_lowers_the_result() {
        for (case in cases) {
            assertEquals(case.name, case.rule, RiskScorer.score(case.facts).rule)
            assertEquals(case.name, Watch(case.level, WatchState.KNOWN), watchOf(case.facts))
            for (condition in case.conditions) {
                val less = condition.without(case.facts)
                assertNotEquals("${case.name} without $condition changes the facts", case.facts, less)
                val said = "${case.name} without $condition"
                assertEquals(said, Watch(null, WatchState.KNOWN), watchOf(less))
                assertTrue(said, RiskScorer.score(less).level <= case.left)
            }
        }
    }

    /** One app for each signal, with that one alone. */
    private val alone: Map<RiskReason, AppFacts> =
        mapOf(
            RiskReason.ACCESSIBILITY_ACTIVE to facts(accessibilityEnabled = true),
            RiskReason.DEVICE_ADMIN_ACTIVE to facts(deviceAdminActive = true),
            RiskReason.NOTIFICATION_ACCESS_ACTIVE to facts(notificationListenerEnabled = true),
            RiskReason.OVERLAY to facts(overlayAllowed = true),
            RiskReason.SMS to facts(granted = setOf(READ_SMS)),
            RiskReason.INSTALLS_APPS to facts(requested = setOf(REQUEST_INSTALL_PACKAGES)),
            RiskReason.HIDDEN_FROM_LAUNCHER to facts(hiddenFromLauncher = true),
            RiskReason.UNKNOWN_SOURCE to facts(origin = sideloaded),
            RiskReason.CALLS to facts(granted = setOf(READ_CALL_LOG)),
            RiskReason.CONTACTS to facts(granted = setOf(READ_CONTACTS)),
            RiskReason.BACKGROUND_LOCATION to facts(granted = setOf(ACCESS_BACKGROUND_LOCATION)),
            RiskReason.CAMERA_OR_MIC to facts(granted = setOf(CAMERA)),
            RiskReason.PHONE_STATE to facts(granted = setOf(READ_PHONE_STATE)),
            RiskReason.SEES_ALL_APPS to facts(requested = setOf(QUERY_ALL_PACKAGES)),
            RiskReason.ACCESSIBILITY_DECLARED to facts(declaresAccessibilityService = true),
            RiskReason.DEVICE_ADMIN_DECLARED to facts(declaresDeviceAdmin = true),
            RiskReason.NOTIFICATION_ACCESS_DECLARED to facts(declaresNotificationListener = true),
            RiskReason.KEYBOARD_SELECTED to facts(keyboardSelected = true),
            RiskReason.AUTOFILL_SELECTED to facts(autofillSelected = true),
            RiskReason.DEFAULT_SMS_APP to facts(defaultSmsApp = true),
            RiskReason.DECLARES_VPN to facts(declaresVpn = true),
            RiskReason.MICROPHONE to facts(granted = setOf(RECORD_AUDIO)),
            RiskReason.PARENTAL_FROM_PLAY to facts(monitoring = MonitoringMark.CHILD, fromGooglePlay = true),
        )

    @Test
    fun no_single_signal_gives_a_level_or_a_high_risk() {
        assertEquals(RiskReason.entries.toSet(), alone.keys)
        for ((reason, f) in alone) {
            val risk = RiskScorer.score(f)
            assertTrue("$reason", reason in risk.reasons)
            assertNotEquals("$reason", RiskLevel.HIGH, risk.level)
            // What the app says of itself is repeated, and is the only level that comes from one thing.
            val level = if (reason == RiskReason.PARENTAL_FROM_PLAY) WatchLevel.DECLARED else null
            assertEquals("$reason", Watch(level, WatchState.KNOWN), watchOf(f))
        }
    }

    @Test
    fun the_highest_level_wins() {
        val capable = readsTheScreen(READ_CALL_LOG, ACCESS_BACKGROUND_LOCATION).copy(monitoring = MonitoringMark.CHILD)
        assertEquals(WatchLevel.HIDDEN_ACCESS, watchOf(capable).level)
        assertEquals(WatchLevel.CAPABLE, watchOf(capable.copy(hiddenFromLauncher = false)).level)
        assertEquals(WatchLevel.DECLARED, watchOf(capable.copy(origin = InstallOrigin.KNOWN_STORE)).level)
    }

    /** Reads the screen, draws over it and has the SMS: a high risk wherever it comes from, with its icon or not. */
    @Test
    fun a_high_risk_is_not_enough_for_the_third_level() {
        val high =
            facts(
                origin = sideloaded,
                hiddenFromLauncher = true,
                accessibilityEnabled = true,
                overlayAllowed = true,
                granted = setOf(READ_SMS),
            )
        assertEquals(WatchLevel.HIDDEN_ACCESS, watchOf(high).level)
        for (f in listOf(high.copy(hiddenFromLauncher = false), high.copy(origin = InstallOrigin.KNOWN_STORE))) {
            assertEquals(RiskLevel.HIGH, RiskScorer.score(f).level)
            assertEquals(Watch(null, WatchState.KNOWN), watchOf(f))
        }
    }

    /** One thing counted twice, or one that does not count, is not the second that a level asks for. */
    @Test
    fun what_does_not_count_for_a_level_gives_none() {
        val withIcon = readsTheScreen(READ_CALL_LOG).copy(hiddenFromLauncher = false)
        val none =
            mapOf(
                "the SMS app, which is one thing" to
                    withIcon.copy(granted = setOf(READ_SMS), defaultSmsApp = true),
                "contacts" to withIcon.copy(granted = setOf(READ_CALL_LOG, READ_CONTACTS)),
                "a keyboard, which does not read the screen" to
                    hidden(keyboard = true).copy(
                        hiddenFromLauncher = false,
                        granted = setOf(READ_CALL_LOG, ACCESS_BACKGROUND_LOCATION),
                    ),
                "a VPN alone, with a high risk" to
                    hidden().copy(requested = setOf(REQUEST_INSTALL_PACKAGES), declaresVpn = true),
            )
        for ((what, f) in none) assertEquals(what, Watch(null, WatchState.KNOWN), watchOf(f))
        assertEquals(RiskLevel.HIGH, RiskScorer.score(none.getValue("a VPN alone, with a high risk")).level)
    }

    @Test
    fun every_declaration_gives_the_first_level() {
        for (mark in MonitoringMark.entries) {
            val level = if (mark == MonitoringMark.NONE) null else WatchLevel.DECLARED
            assertEquals("$mark", Watch(level, WatchState.KNOWN), watchOf(facts(monitoring = mark)))
        }
    }

    @Test
    fun declaring_itself_never_removes_a_level() {
        for (f in cases.map { it.facts } + alone.values) {
            val before = watchOf(f.copy(monitoring = MonitoringMark.NONE)).level
            for (mark in MonitoringMark.entries) {
                val after = watchOf(f.copy(monitoring = mark)).level
                assertTrue("$mark", (after?.ordinal ?: -1) >= (before?.ordinal ?: -1))
            }
        }
    }

    /** Each fact not read, over an app that has every other condition of a level. */
    @Test
    fun unknown_fact_that_could_change_the_level_is_unknown() {
        val screen = readsTheScreen(RECORD_AUDIO)
        val notifies = cases.first { it.name.startsWith("notifications") }.facts
        val unread =
            mapOf(
                "accessibility" to screen.copy(accessibilityEnabled = null),
                "icon" to screen.copy(hiddenFromLauncher = null),
                "origin" to screen.copy(origin = InstallOrigin.UNREADABLE),
                "keyboard" to hidden(keyboard = true).copy(keyboardSelected = null),
                "autofill" to hidden(autofill = true).copy(autofillSelected = null),
                "administrator" to
                    hidden().copy(
                        granted = setOf(RECORD_AUDIO),
                        declaresDeviceAdmin = true,
                        deviceAdminActive = null,
                    ),
                "notifications" to notifies.copy(notificationListenerEnabled = null),
                "SMS app" to notifies.copy(granted = emptySet(), defaultSmsApp = null),
                "declaration" to facts(monitoring = null),
            )
        for ((what, f) in unread) assertEquals(what, Watch(null, WatchState.UNKNOWN), watchOf(f))
    }

    @Test
    fun unknown_fact_that_could_not_is_known() {
        val unread =
            listOf(
                facts(accessibilityEnabled = null, declaresAccessibilityService = true),
                facts(hiddenFromLauncher = null),
                facts(origin = InstallOrigin.UNREADABLE),
                facts(keyboardSelected = null, declaresKeyboard = true),
                // It has none, so which one is chosen says nothing of it.
                hidden().copy(keyboardSelected = null, autofillSelected = null),
            )
        for (f in unread) assertEquals(Watch(null, WatchState.KNOWN), watchOf(f))
    }

    @Test
    fun a_known_level_stays_beside_an_unknown_fact_that_could_raise_it() {
        val capable = readsTheScreen(READ_CALL_LOG, ACCESS_BACKGROUND_LOCATION).copy(hiddenFromLauncher = null)
        assertEquals(Watch(WatchLevel.CAPABLE, WatchState.UNKNOWN), watchOf(capable))
    }

    @Test
    fun unread_mark_is_unknown_only_without_a_higher_level() {
        assertEquals(Watch(null, WatchState.UNKNOWN), watchOf(facts(monitoring = null)))
        for (case in cases) {
            assertEquals(case.name, Watch(case.level, WatchState.KNOWN), watchOf(case.facts.copy(monitoring = null)))
        }
    }

    /** «No level» is only said with every fact that could give one read: each of them alone takes it away. */
    @Test
    fun no_level_and_known_needs_every_deciding_fact() {
        val quiet = facts(origin = sideloaded, hiddenFromLauncher = true, granted = setOf(ACCESS_BACKGROUND_LOCATION))
        assertEquals(Watch(null, WatchState.KNOWN), watchOf(quiet))
        val unread =
            listOf(
                quiet.copy(accessibilityEnabled = null, declaresAccessibilityService = true),
                quiet.copy(keyboardSelected = null, declaresKeyboard = true),
                quiet.copy(autofillSelected = null, declaresAutofill = true),
                quiet.copy(deviceAdminActive = null, declaresDeviceAdmin = true),
                quiet.copy(monitoring = null),
            )
        for (f in unread) {
            assertNull(watchOf(f).level)
            assertEquals(WatchState.UNKNOWN, watchOf(f).state)
        }
    }

    @Test
    fun it_is_never_the_level_of_the_list() {
        for (f in cases.map { it.facts } + alone.values) assertNotEquals(WatchLevel.LISTED, watchOf(f).level)
    }
}
