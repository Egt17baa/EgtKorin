// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.apps.RiskReason.ACCESSIBILITY_ACTIVE
import io.github.egt17baa.egtkorin.apps.RiskReason.ACCESSIBILITY_DECLARED
import io.github.egt17baa.egtkorin.apps.RiskReason.BACKGROUND_LOCATION
import io.github.egt17baa.egtkorin.apps.RiskReason.CALLS
import io.github.egt17baa.egtkorin.apps.RiskReason.CAMERA_OR_MIC
import io.github.egt17baa.egtkorin.apps.RiskReason.CONTACTS
import io.github.egt17baa.egtkorin.apps.RiskReason.DEVICE_ADMIN_ACTIVE
import io.github.egt17baa.egtkorin.apps.RiskReason.DEVICE_ADMIN_DECLARED
import io.github.egt17baa.egtkorin.apps.RiskReason.HIDDEN_FROM_LAUNCHER
import io.github.egt17baa.egtkorin.apps.RiskReason.INSTALLS_APPS
import io.github.egt17baa.egtkorin.apps.RiskReason.NOTIFICATION_ACCESS_ACTIVE
import io.github.egt17baa.egtkorin.apps.RiskReason.NOTIFICATION_ACCESS_DECLARED
import io.github.egt17baa.egtkorin.apps.RiskReason.OVERLAY
import io.github.egt17baa.egtkorin.apps.RiskReason.PHONE_STATE
import io.github.egt17baa.egtkorin.apps.RiskReason.SEES_ALL_APPS
import io.github.egt17baa.egtkorin.apps.RiskReason.SMS
import io.github.egt17baa.egtkorin.apps.RiskReason.UNKNOWN_SOURCE
import io.github.egt17baa.egtkorin.apps.SensitivePermission.ACCESS_BACKGROUND_LOCATION
import io.github.egt17baa.egtkorin.apps.SensitivePermission.ANSWER_PHONE_CALLS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.CAMERA
import io.github.egt17baa.egtkorin.apps.SensitivePermission.QUERY_ALL_PACKAGES
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_CALL_LOG
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_CONTACTS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_PHONE_STATE
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_SMS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.RECORD_AUDIO
import io.github.egt17baa.egtkorin.apps.SensitivePermission.REQUEST_INSTALL_PACKAGES
import io.github.egt17baa.egtkorin.apps.SensitivePermission.SEND_SMS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.SYSTEM_ALERT_WINDOW
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RiskScorerTest {
    private val sideloaded = InstallOrigin.UNKNOWN

    private fun assertRule(
        level: RiskLevel,
        rule: String,
        f: AppFacts,
    ) {
        val risk = RiskScorer.score(f)
        assertEquals(level, risk.level)
        assertEquals(rule, risk.rule)
    }

    @Test
    fun h1_accessibility_overlay_sms_is_high() {
        val f = facts(accessibilityEnabled = true, overlayAllowed = true, granted = setOf(SEND_SMS))

        assertRule(RiskLevel.HIGH, "H1", f)
    }

    @Test
    fun h2_device_admin_unknown_source_is_high() {
        assertRule(RiskLevel.HIGH, "H2", facts(deviceAdminActive = true, origin = sideloaded))
    }

    @Test
    fun h3_installs_hidden_unknown_source_is_high() {
        val f = facts(requested = setOf(REQUEST_INSTALL_PACKAGES), hiddenFromLauncher = true, origin = sideloaded)

        assertRule(RiskLevel.HIGH, "H3", f)
    }

    @Test
    fun h4_accessibility_unknown_source_with_sms_or_notifications_is_high() {
        val withSms = facts(accessibilityEnabled = true, origin = sideloaded, granted = setOf(READ_SMS))
        val withNotifications =
            facts(accessibilityEnabled = true, origin = sideloaded, notificationListenerEnabled = true)

        assertRule(RiskLevel.HIGH, "H4", withSms)
        assertRule(RiskLevel.HIGH, "H4", withNotifications)
    }

    @Test
    fun keyboard_or_autofill_chosen_hidden_and_unknown_source_is_high_H5() {
        val hidden = facts(hiddenFromLauncher = true, origin = sideloaded)

        assertRule(RiskLevel.HIGH, "H5", hidden.copy(keyboardSelected = true))
        assertRule(RiskLevel.HIGH, "H5", hidden.copy(autofillSelected = true))
    }

    @Test
    fun chosen_keyboard_alone_raises_nothing() {
        for (origin in listOf(InstallOrigin.KNOWN_STORE, sideloaded)) {
            val keyboard = facts(keyboardSelected = true, autofillSelected = true, origin = origin)
            assertEquals("$origin", RiskLevel.LOW, RiskScorer.score(keyboard).level)
        }
    }

    @Test
    fun reads_the_screen_hidden_unknown_source_and_calls_location_or_microphone_is_high_H6() {
        val hidden = facts(accessibilityEnabled = true, hiddenFromLauncher = true, origin = sideloaded)
        for (permission in listOf(READ_CALL_LOG, ACCESS_BACKGROUND_LOCATION, RECORD_AUDIO)) {
            val f = hidden.copy(granted = setOf(permission))
            assertRule(RiskLevel.HIGH, "H6", f)
            assertRule(RiskLevel.MEDIUM, "M1", f.copy(hiddenFromLauncher = false))
        }
        assertRule(RiskLevel.MEDIUM, "M1", hidden.copy(granted = setOf(CAMERA)))
    }

    @Test
    fun sms_still_decides_before_H6() {
        val f =
            facts(
                accessibilityEnabled = true,
                hiddenFromLauncher = true,
                origin = sideloaded,
                granted = setOf(READ_SMS, RECORD_AUDIO),
            )

        assertRule(RiskLevel.HIGH, "H4", f)
    }

    @Test
    fun declaring_a_vpn_counts_in_M5_and_nowhere_else() {
        val vpn = facts(declaresVpn = true)

        assertRule(RiskLevel.MEDIUM, "M5", vpn.copy(hiddenFromLauncher = true, origin = sideloaded))
        assertEquals(RiskLevel.LOW, RiskScorer.score(vpn).level)
        assertEquals(RiskLevel.LOW, RiskScorer.score(vpn.copy(origin = sideloaded)).level)
        assertRule(RiskLevel.MEDIUM, "M1", vpn.copy(accessibilityEnabled = true, origin = sideloaded))
    }

    @Test
    fun m1_accessibility_unknown_source_is_medium() {
        assertRule(RiskLevel.MEDIUM, "M1", facts(accessibilityEnabled = true, origin = sideloaded))
    }

    @Test
    fun m2_notifications_and_sms_is_medium() {
        assertRule(RiskLevel.MEDIUM, "M2", facts(notificationListenerEnabled = true, granted = setOf(READ_SMS)))
    }

    @Test
    fun m3_overlay_unknown_source_is_medium() {
        assertRule(RiskLevel.MEDIUM, "M3", facts(overlayAllowed = true, origin = sideloaded))
    }

    @Test
    fun m4_device_admin_is_medium() {
        assertRule(RiskLevel.MEDIUM, "M4", facts(deviceAdminActive = true))
    }

    @Test
    fun m5_hidden_unknown_with_personal_data_is_medium() {
        val personal =
            listOf(SEND_SMS, ANSWER_PHONE_CALLS, READ_CONTACTS, ACCESS_BACKGROUND_LOCATION, CAMERA, RECORD_AUDIO)
        for (permission in personal) {
            val f = facts(hiddenFromLauncher = true, origin = sideloaded, granted = setOf(permission))
            assertRule(RiskLevel.MEDIUM, "M5", f)
        }
        // Hidden and sideloaded alone, or with data that is not personal, is not enough.
        assertEquals(RiskLevel.LOW, RiskScorer.score(facts(hiddenFromLauncher = true, origin = sideloaded)).level)
        val phoneState = facts(hiddenFromLauncher = true, origin = sideloaded, granted = setOf(READ_PHONE_STATE))
        assertEquals(RiskLevel.LOW, RiskScorer.score(phoneState).level)
    }

    @Test
    fun no_rule_is_low_without_rule() {
        val risk = RiskScorer.score(facts(granted = setOf(CAMERA, READ_CONTACTS)))

        assertEquals(RiskLevel.LOW, risk.level)
        assertNull(risk.rule)
        assertEquals(listOf(CONTACTS, CAMERA_OR_MIC), risk.reasons)
    }

    @Test
    fun the_first_matching_rule_decides() {
        // Matches H1, H4, M1, M3 and M4: H1 wins.
        val f =
            facts(
                accessibilityEnabled = true,
                overlayAllowed = true,
                granted = setOf(READ_SMS),
                origin = sideloaded,
                deviceAdminActive = true,
            )

        assertRule(RiskLevel.HIGH, "H1", f)
    }

    @Test
    fun unknown_overlay_uses_requested() {
        val unknownRequested = facts(overlayAllowed = null, requested = setOf(SYSTEM_ALERT_WINDOW), origin = sideloaded)
        val unknownNotRequested = facts(overlayAllowed = null, origin = sideloaded)
        val refused = facts(overlayAllowed = false, requested = setOf(SYSTEM_ALERT_WINDOW), origin = sideloaded)

        assertRule(RiskLevel.MEDIUM, "M3", unknownRequested)
        assertFalse(OVERLAY in RiskScorer.score(unknownNotRequested).reasons)
        assertFalse(OVERLAY in RiskScorer.score(refused).reasons)
        assertEquals(RiskLevel.LOW, RiskScorer.score(refused).level)
    }

    @Test
    fun unknown_accessibility_counts_as_declared_only() {
        val f =
            facts(
                accessibilityEnabled = null,
                declaresAccessibilityService = true,
                deviceAdminActive = null,
                declaresDeviceAdmin = true,
                notificationListenerEnabled = null,
                declaresNotificationListener = true,
                overlayAllowed = true,
                granted = setOf(READ_SMS),
                origin = sideloaded,
            )

        val risk = RiskScorer.score(f)

        // Unknown is never "active": H1, H2, H4, M1, M2 and M4 cannot fire; overlay + sideloaded is M3.
        assertEquals("M3", risk.rule)
        assertEquals(RiskLevel.MEDIUM, risk.level)
        val declared = listOf(ACCESSIBILITY_DECLARED, DEVICE_ADMIN_DECLARED, NOTIFICATION_ACCESS_DECLARED)
        val active = listOf(ACCESSIBILITY_ACTIVE, DEVICE_ADMIN_ACTIVE, NOTIFICATION_ACCESS_ACTIVE)
        assertTrue(risk.reasons.containsAll(declared))
        assertFalse(risk.reasons.any { it in active })
    }

    @Test
    fun declared_but_off_is_declared_and_active_is_not_also_declared() {
        val off = RiskScorer.score(facts(accessibilityEnabled = false, declaresAccessibilityService = true))
        val on = RiskScorer.score(facts(accessibilityEnabled = true))

        assertEquals(listOf(ACCESSIBILITY_DECLARED), off.reasons)
        assertEquals(listOf(ACCESSIBILITY_ACTIVE), on.reasons)
    }

    @Test
    fun reasons_start_with_the_rule() {
        val f =
            facts(
                origin = sideloaded,
                deviceAdminActive = true,
                hiddenFromLauncher = true,
                granted = setOf(READ_CONTACTS, READ_CALL_LOG, READ_PHONE_STATE),
                requested = setOf(QUERY_ALL_PACKAGES, REQUEST_INSTALL_PACKAGES),
                declaresAccessibilityService = true,
            )

        val risk = RiskScorer.score(f)

        // H2 (admin + sideloaded) first, though UNKNOWN_SOURCE comes late in the enum; then the rest in enum order.
        assertEquals("H2", risk.rule)
        assertEquals(
            listOf(
                DEVICE_ADMIN_ACTIVE,
                UNKNOWN_SOURCE,
                INSTALLS_APPS,
                HIDDEN_FROM_LAUNCHER,
                CALLS,
                CONTACTS,
                PHONE_STATE,
                SEES_ALL_APPS,
                ACCESSIBILITY_DECLARED,
            ),
            risk.reasons,
        )
    }

    @Test
    fun alternative_signals_of_the_rule_come_with_it() {
        val f =
            facts(
                accessibilityEnabled = true,
                origin = sideloaded,
                granted = setOf(READ_SMS, ACCESS_BACKGROUND_LOCATION),
                notificationListenerEnabled = true,
            )

        val risk = RiskScorer.score(f)

        assertEquals("H4", risk.rule)
        assertEquals(
            listOf(ACCESSIBILITY_ACTIVE, UNKNOWN_SOURCE, NOTIFICATION_ACCESS_ACTIVE, SMS, BACKGROUND_LOCATION),
            risk.reasons,
        )
    }

    @Test
    fun unreadable_origin_is_not_unknown_source() {
        val unreadable = InstallOrigin.UNREADABLE
        val profiles =
            listOf(
                facts(deviceAdminActive = true, origin = unreadable, installer = null),
                facts(accessibilityEnabled = true, origin = unreadable, installer = null, granted = setOf(READ_SMS)),
                facts(
                    requested = setOf(REQUEST_INSTALL_PACKAGES),
                    hiddenFromLauncher = true,
                    origin = unreadable,
                    installer = null,
                ),
                facts(overlayAllowed = true, origin = unreadable, installer = null),
            )

        for (f in profiles) {
            val risk = RiskScorer.score(f)
            assertFalse(UNKNOWN_SOURCE in risk.reasons)
            assertFalse(risk.level == RiskLevel.HIGH)
        }
        assertEquals("M4", RiskScorer.score(profiles[0]).rule)
        assertEquals(RiskLevel.LOW, RiskScorer.score(profiles[3]).level)
    }

    @Test
    fun permissions_count_only_when_granted_and_install_or_query_when_requested() {
        val requestedOnly =
            facts(requested = setOf(READ_SMS, CAMERA, READ_CONTACTS, REQUEST_INSTALL_PACKAGES, QUERY_ALL_PACKAGES))

        assertEquals(listOf(INSTALLS_APPS, SEES_ALL_APPS), RiskScorer.score(requestedOnly).reasons)
    }

    @Test
    fun hidden_unknown_is_not_hidden() {
        val f = facts(hiddenFromLauncher = null, origin = sideloaded, requested = setOf(REQUEST_INSTALL_PACKAGES))

        val risk = RiskScorer.score(f)

        assertEquals(RiskLevel.LOW, risk.level)
        assertFalse(HIDDEN_FROM_LAUNCHER in risk.reasons)
    }

    /**
     * Plan 5b I9c and Task 11 review I1: in an APK file a launcher the manifest leaves to the device
     * (`hiddenFromLauncher == null`) is unknown. It never counts in the score, neither as hidden nor as not hidden,
     * and is listed in [Risk.unknown]: the `launcher_unknown` issue already makes the file's result partial.
     */
    @Test
    fun apk_file_unknown_launcher_is_unknown_not_high() {
        val f = facts(hiddenFromLauncher = null, origin = sideloaded, requested = setOf(REQUEST_INSTALL_PACKAGES))

        val risk = RiskScorer.scoreApkFile(f)

        assertEquals(RiskLevel.LOW, risk.level)
        assertNull(risk.rule)
        assertFalse(HIDDEN_FROM_LAUNCHER in risk.reasons)
        assertEquals(listOf(INSTALLS_APPS, UNKNOWN_SOURCE), risk.reasons)
        assertEquals(listOf(HIDDEN_FROM_LAUNCHER), risk.unknown)
        assertEquals(RiskScorer.score(f).copy(unknown = listOf(HIDDEN_FROM_LAUNCHER)), risk)
        // Nor M5 (hidden, sideloaded and personal data).
        val personal = facts(hiddenFromLauncher = null, origin = sideloaded, granted = setOf(SEND_SMS))
        assertEquals(RiskLevel.LOW, RiskScorer.scoreApkFile(personal).level)
    }

    @Test
    fun apk_file_known_launcher_scores_as_an_app() {
        val alone = facts(hiddenFromLauncher = null, origin = sideloaded)
        assertEquals(RiskLevel.LOW, RiskScorer.scoreApkFile(alone).level)
        assertEquals(listOf(HIDDEN_FROM_LAUNCHER), RiskScorer.scoreApkFile(alone).unknown)
        assertEquals(listOf(UNKNOWN_SOURCE), RiskScorer.scoreApkFile(alone).reasons)

        for (hidden in listOf(true, false)) {
            val f = facts(hiddenFromLauncher = hidden, origin = sideloaded, requested = setOf(REQUEST_INSTALL_PACKAGES))
            assertEquals(RiskScorer.score(f), RiskScorer.scoreApkFile(f))
            assertTrue(RiskScorer.scoreApkFile(f).unknown.isEmpty())
        }
    }

    /**
     * General audit A-I3 (invariant #1): an installed app's fact that could not be read is unknown, never absent. When
     * it could raise the level (accessibility unreadable for an app that declares a service, with SMS and a sideloaded
     * install: H4), it is listed in [Risk.unknown], and the level from the known facts alone stands.
     */
    @Test
    fun installed_unknown_fact_that_could_raise_the_level_is_unknown_not_absent() {
        val f =
            facts(
                accessibilityEnabled = null,
                declaresAccessibilityService = true,
                granted = setOf(READ_SMS),
                origin = sideloaded,
            )

        val risk = RiskScorer.scoreInstalled(f)

        assertEquals(RiskLevel.LOW, risk.level)
        assertEquals(listOf(ACCESSIBILITY_ACTIVE), risk.unknown)
        assertFalse(ACCESSIBILITY_ACTIVE in risk.reasons)
    }

    @Test
    fun installed_every_unreadable_fact_is_unknown_when_it_could_raise_the_level() {
        // Device admin unreadable (declared) with a sideloaded install: H2.
        val admin = facts(deviceAdminActive = null, declaresDeviceAdmin = true, origin = sideloaded)
        assertEquals(listOf(DEVICE_ADMIN_ACTIVE), RiskScorer.scoreInstalled(admin).unknown)
        // Notification access unreadable (declared) with SMS: M2.
        val listener =
            facts(notificationListenerEnabled = null, declaresNotificationListener = true, granted = setOf(READ_SMS))
        assertEquals(listOf(NOTIFICATION_ACCESS_ACTIVE), RiskScorer.scoreInstalled(listener).unknown)
        // Installer unreadable with a device admin: H2 over M4.
        val installer = facts(deviceAdminActive = true, origin = InstallOrigin.UNREADABLE)
        assertEquals(RiskLevel.MEDIUM, RiskScorer.scoreInstalled(installer).level)
        assertEquals(listOf(UNKNOWN_SOURCE), RiskScorer.scoreInstalled(installer).unknown)
        // Launcher unreadable, installs apps, sideloaded: H3.
        val launcher =
            facts(hiddenFromLauncher = null, origin = sideloaded, requested = setOf(REQUEST_INSTALL_PACKAGES))
        assertEquals(listOf(HIDDEN_FROM_LAUNCHER), RiskScorer.scoreInstalled(launcher).unknown)
    }

    @Test
    fun installed_unknown_fact_that_cannot_change_the_level_is_not_listed() {
        // Not declared: the capability cannot be active, whatever the read gave.
        val undeclared = facts(accessibilityEnabled = null, granted = setOf(READ_SMS), origin = sideloaded)
        assertTrue(RiskScorer.scoreInstalled(undeclared).unknown.isEmpty())
        // An unreadable installer alone reaches no rule.
        assertTrue(RiskScorer.scoreInstalled(facts(origin = InstallOrigin.UNREADABLE)).unknown.isEmpty())
        // The known facts already reach HIGH: nothing unknown could raise it, and the HIGH stands.
        val high =
            facts(
                accessibilityEnabled = true,
                overlayAllowed = true,
                granted = setOf(SEND_SMS),
                origin = InstallOrigin.UNREADABLE,
                hiddenFromLauncher = null,
            )
        assertEquals(RiskLevel.HIGH, RiskScorer.scoreInstalled(high).level)
        assertTrue(RiskScorer.scoreInstalled(high).unknown.isEmpty())
    }

    @Test
    fun installed_unknown_facts_are_stored_apart_from_the_reasons() {
        val f =
            facts(
                accessibilityEnabled = null,
                declaresAccessibilityService = true,
                granted = setOf(READ_SMS),
                origin = sideloaded,
            )
        val stored = storedReasons(RiskScorer.scoreInstalled(f))

        assertEquals(listOf("SMS", "UNKNOWN_SOURCE", "ACCESSIBILITY_DECLARED", "?ACCESSIBILITY_ACTIVE"), stored)
        assertEquals(listOf(ACCESSIBILITY_ACTIVE), unknownFacts(stored))
    }

    /**
     * The scorer scores twice, each unknown fact absent and present. For each of the six
     * facts, a case where its presence raises the level is undetermined (no level), and a case where it does not keeps
     * the level, complete. The overlay is not one of them: unread, asking for it counts (review C1, see below).
     */
    @Test
    fun installed_two_scores_differ_for_each_unknown_fact_is_undetermined() {
        val raising =
            mapOf(
                "accessibility" to
                    facts(
                        accessibilityEnabled = null,
                        declaresAccessibilityService = true,
                        overlayAllowed = true,
                        granted = setOf(SEND_SMS),
                    ),
                "admin" to facts(deviceAdminActive = null, declaresDeviceAdmin = true),
                "listener" to
                    facts(
                        notificationListenerEnabled = null,
                        declaresNotificationListener = true,
                        granted = setOf(READ_SMS),
                    ),
                "launcher" to
                    facts(hiddenFromLauncher = null, origin = sideloaded, requested = setOf(REQUEST_INSTALL_PACKAGES)),
                "source" to
                    facts(deviceAdminActive = true, declaresDeviceAdmin = true, origin = InstallOrigin.UNREADABLE),
            )
        raising.forEach { (name, f) ->
            val risk = RiskScorer.scoreInstalled(f)
            assertTrue(name, risk.undetermined)
            assertTrue(name, risk.unknown.isNotEmpty())
            risk.unknown.forEach { assertFalse(name, it in risk.reasons) }
        }
        val standing =
            mapOf(
                "accessibility" to facts(accessibilityEnabled = null, declaresAccessibilityService = true),
                "admin" to
                    facts(
                        deviceAdminActive = null,
                        declaresDeviceAdmin = true,
                        accessibilityEnabled = true,
                        overlayAllowed = true,
                        granted = setOf(SEND_SMS),
                    ),
                "listener" to facts(notificationListenerEnabled = null, declaresNotificationListener = true),
                "launcher" to facts(hiddenFromLauncher = null),
                "source" to facts(origin = InstallOrigin.UNREADABLE),
            )
        standing.forEach { (name, f) ->
            val risk = RiskScorer.scoreInstalled(f)
            assertFalse(name, risk.undetermined)
            assertTrue(name, risk.unknown.isEmpty())
            assertEquals(name, RiskScorer.score(f), risk)
        }
    }

    /**
     * Review C1: AppOps will not tell about another app on a real device (`overlayAllowed == null` for every app that
     * asks for the overlay), so an overlay asked for and unread counts as present, as before §9: never an unknown fact.
     * The H1 profile is HIGH and complete; a sideloaded app that only asks for the overlay is MEDIUM (M3).
     */
    @Test
    fun installed_overlay_asked_for_and_unread_counts_as_present() {
        val h1 =
            facts(
                accessibilityEnabled = true,
                declaresAccessibilityService = true,
                overlayAllowed = null,
                requested = setOf(SYSTEM_ALERT_WINDOW, SEND_SMS),
                granted = setOf(SEND_SMS),
            )
        val high = RiskScorer.scoreInstalled(h1)
        assertEquals(RiskLevel.HIGH, high.level)
        assertEquals("H1", high.rule)
        assertFalse(high.undetermined)
        assertEquals(emptyList<RiskReason>(), high.unknown)

        val overlayOnly = setOf(SYSTEM_ALERT_WINDOW)
        val sideloadedOverlay = facts(overlayAllowed = null, requested = overlayOnly, origin = sideloaded)
        val m3 = RiskScorer.scoreInstalled(sideloadedOverlay)
        assertEquals(RiskLevel.MEDIUM, m3.level)
        assertFalse(m3.undetermined)
        assertEquals(emptyList<RiskReason>(), m3.unknown)
    }

    /**
     * A store's package name that cannot be checked (its flags unreadable, no pinned signer)
     * is UNREADABLE, and no longer silences the rules that need an unknown source: H3's app is undetermined, never LOW.
     * One that names a store which is not installed (a dropper that removed itself) is no system app: UNKNOWN, accused.
     */
    @Test
    fun installed_store_name_that_cannot_be_checked_leaves_the_level_undetermined() {
        val unchecked = InstallSource("com.android.vending", "com.android.vending", null, installerIsSystem = null)
        assertEquals(InstallOrigin.UNREADABLE, KnownStores.originOf(unchecked))
        val dropper =
            facts(
                origin = KnownStores.originOf(unchecked),
                hiddenFromLauncher = true,
                requested = setOf(REQUEST_INSTALL_PACKAGES),
            )
        val risk = RiskScorer.scoreInstalled(dropper)
        assertTrue(risk.undetermined)
        assertEquals(listOf(UNKNOWN_SOURCE), risk.unknown)

        val gone = unchecked.copy(installerIsSystem = false)
        assertEquals(InstallOrigin.UNKNOWN, KnownStores.originOf(gone))
        assertEquals(RiskLevel.HIGH, RiskScorer.scoreInstalled(dropper.copy(origin = KnownStores.originOf(gone))).level)
    }

    @Test
    fun new_reasons_come_last_and_old_names_stay() {
        val names = RiskReason.entries.map { it.name }
        assertEquals(
            listOf(
                "ACCESSIBILITY_ACTIVE",
                "DEVICE_ADMIN_ACTIVE",
                "NOTIFICATION_ACCESS_ACTIVE",
                "OVERLAY",
                "SMS",
                "INSTALLS_APPS",
                "HIDDEN_FROM_LAUNCHER",
                "UNKNOWN_SOURCE",
                "CALLS",
                "CONTACTS",
                "BACKGROUND_LOCATION",
                "CAMERA_OR_MIC",
                "PHONE_STATE",
                "SEES_ALL_APPS",
                "ACCESSIBILITY_DECLARED",
                "DEVICE_ADMIN_DECLARED",
                "NOTIFICATION_ACCESS_DECLARED",
            ),
            names.take(17),
        )
        assertEquals(
            listOf(
                "KEYBOARD_SELECTED",
                "AUTOFILL_SELECTED",
                "DEFAULT_SMS_APP",
                "DECLARES_VPN",
                "MICROPHONE",
                "PARENTAL_FROM_PLAY",
            ),
            names.drop(17),
        )
    }

    /** M2 and H1 with no SMS permission granted: being the SMS app of the phone is enough, and it is said. */
    @Test
    fun chosen_sms_app_counts_as_sms() {
        val listener = facts(notificationListenerEnabled = true, defaultSmsApp = true)
        assertEquals("M2", RiskScorer.score(listener).rule)
        assertEquals(
            listOf(NOTIFICATION_ACCESS_ACTIVE, RiskReason.SMS, RiskReason.DEFAULT_SMS_APP),
            RiskScorer.score(listener).reasons,
        )
        assertEquals(RiskLevel.LOW, RiskScorer.score(listener.copy(defaultSmsApp = false)).level)
        val h1 = facts(accessibilityEnabled = true, overlayAllowed = true, defaultSmsApp = true)
        assertEquals("H1", RiskScorer.score(h1).rule)
    }

    @Test
    fun unknown_choice_counts_only_if_declared() {
        val undeclared = facts(defaultSmsApp = null, keyboardSelected = null, autofillSelected = null)
        assertEquals(emptySet<RiskReason>(), RiskScorer.unknownSignalsOf(undeclared))
        val chosen = setOf(RiskReason.KEYBOARD_SELECTED, RiskReason.AUTOFILL_SELECTED)
        val declared = undeclared.copy(declaresKeyboard = true, declaresAutofill = true)
        assertEquals(chosen, RiskScorer.unknownSignalsOf(declared))
        val read = declared.copy(keyboardSelected = false, autofillSelected = false)
        assertEquals(emptySet<RiskReason>(), RiskScorer.unknownSignalsOf(read))

        // SMS: asked for, none granted, and the SMS app of the phone not read.
        val asks = undeclared.copy(requested = setOf(READ_SMS))
        assertEquals(setOf(RiskReason.SMS), RiskScorer.unknownSignalsOf(asks))
        assertEquals(emptySet<RiskReason>(), RiskScorer.unknownSignalsOf(asks.copy(granted = setOf(READ_SMS))))
        assertEquals(emptySet<RiskReason>(), RiskScorer.unknownSignalsOf(asks.copy(defaultSmsApp = false)))
        val m2 =
            asks.copy(declaresNotificationListener = true, notificationListenerEnabled = true)
        assertTrue(RiskScorer.scoreInstalled(m2).undetermined)
        assertEquals(listOf(RiskReason.SMS), RiskScorer.scoreInstalled(m2).unknown)
    }

    @Test
    fun each_new_fact_gives_its_own_signal() {
        val none = facts(origin = InstallOrigin.KNOWN_STORE)
        assertEquals(emptySet<RiskReason>(), RiskScorer.signalsOf(none))
        val cases =
            mapOf(
                none.copy(keyboardSelected = true) to setOf(RiskReason.KEYBOARD_SELECTED),
                none.copy(autofillSelected = true) to setOf(RiskReason.AUTOFILL_SELECTED),
                none.copy(declaresVpn = true) to setOf(RiskReason.DECLARES_VPN),
                none.copy(granted = setOf(RECORD_AUDIO)) to setOf(CAMERA_OR_MIC, RiskReason.MICROPHONE),
                none.copy(granted = setOf(CAMERA)) to setOf(CAMERA_OR_MIC),
            )
        for ((f, signals) in cases) assertEquals(signals, RiskScorer.signalsOf(f))
    }

    /** The declaration, Google Play and the icon, all three read; anything else is no sign, never an unknown one. */
    @Test
    fun parental_sign_needs_its_three_conditions_read() {
        val parental = facts(monitoring = MonitoringMark.CHILD, fromGooglePlay = true, hiddenFromLauncher = false)
        assertTrue(RiskReason.PARENTAL_FROM_PLAY in RiskScorer.signalsOf(parental))
        val others =
            (MonitoringMark.entries - MonitoringMark.CHILD + null).map { parental.copy(monitoring = it) } +
                listOf(false, null).map { parental.copy(fromGooglePlay = it) } +
                listOf(true, null).map { parental.copy(hiddenFromLauncher = it) }
        for (f in others) {
            assertFalse("$f", RiskReason.PARENTAL_FROM_PLAY in RiskScorer.signalsOf(f))
            assertFalse("$f", RiskReason.PARENTAL_FROM_PLAY in RiskScorer.unknownSignalsOf(f))
        }
    }
}
