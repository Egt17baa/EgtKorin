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
import io.github.egt17baa.egtkorin.apps.SensitivePermission.RECEIVE_SMS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.RECORD_AUDIO
import io.github.egt17baa.egtkorin.apps.SensitivePermission.REQUEST_INSTALL_PACKAGES
import io.github.egt17baa.egtkorin.apps.SensitivePermission.SEND_SMS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.SYSTEM_ALERT_WINDOW
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Facts for one app, with harmless defaults: from Google Play (a system app that recorded itself as the initiator, so
 * `KNOWN_STORE` on every API), visible, nothing granted and no capability active.
 * [requested] is added to [granted] (a granted permission is always requested).
 */
@Suppress("LongParameterList") // Each case names only what it changes.
internal fun facts(
    packageName: String = "com.example.app",
    system: Boolean = false,
    granted: Set<SensitivePermission> = emptySet(),
    requested: Set<SensitivePermission> = emptySet(),
    accessibilityEnabled: Boolean? = false,
    deviceAdminActive: Boolean? = false,
    notificationListenerEnabled: Boolean? = false,
    declaresAccessibilityService: Boolean = accessibilityEnabled == true,
    declaresDeviceAdmin: Boolean = deviceAdminActive == true,
    declaresNotificationListener: Boolean = notificationListenerEnabled == true,
    overlayAllowed: Boolean? = false,
    origin: InstallOrigin = InstallOrigin.KNOWN_STORE,
    installer: String? = "com.android.vending",
    hiddenFromLauncher: Boolean? = false,
    defaultSmsApp: Boolean? = false,
    declaresVpn: Boolean? = false,
    keyboardSelected: Boolean? = false,
    declaresKeyboard: Boolean? = keyboardSelected == true,
    autofillSelected: Boolean? = false,
    declaresAutofill: Boolean? = autofillSelected == true,
    monitoring: MonitoringMark? = MonitoringMark.NONE,
    fromGooglePlay: Boolean? = false,
    pairValues: List<String>? = emptyList(),
): AppFacts =
    AppFacts(
        summary = AppSummary(packageName, 1L, 0L, listOf("/data/app/$packageName/base.apk"), system),
        label = packageName,
        versionName = "1.0",
        requested = requested + granted,
        granted = granted,
        declaresAccessibilityService = declaresAccessibilityService,
        declaresNotificationListener = declaresNotificationListener,
        declaresDeviceAdmin = declaresDeviceAdmin,
        accessibilityEnabled = accessibilityEnabled,
        deviceAdminActive = deviceAdminActive,
        notificationListenerEnabled = notificationListenerEnabled,
        overlayAllowed = overlayAllowed,
        origin = origin,
        installerPackage = installer,
        hiddenFromLauncher = hiddenFromLauncher,
        signingDigest = "00",
        defaultSmsApp = defaultSmsApp,
        declaresVpn = declaresVpn,
        declaresKeyboard = declaresKeyboard,
        keyboardSelected = keyboardSelected,
        declaresAutofill = declaresAutofill,
        autofillSelected = autofillSelected,
        monitoring = monitoring,
        fromGooglePlay = fromGooglePlay,
        pairValues = pairValues,
    )

/**
 * Calibration (spec Plan 5a §4 and §5): fixed profiles of typical apps. No legitimate profile may come out HIGH.
 * The profiles are written from what such apps usually request and hold, not from any real app's manifest.
 */
class CalibrationCases {
    private val sideloaded = InstallOrigin.UNKNOWN

    private fun level(f: AppFacts): RiskLevel = RiskScorer.score(f).level

    @Test
    fun default_fixture_origin_is_what_the_rule_gives_play() {
        // The fixture's default origin is not assumed: it is what the installer-name rule gives a system Play.
        val play = InstallSource(PLAY, PLAY, null, installerIsSystem = true)
        assertEquals(facts().origin, KnownStores.originOf(play))
        assertEquals(PLAY, facts().installerPackage)
    }

    @Test
    fun keyboard_from_play_is_low() {
        val keyboard = facts(granted = setOf(RECORD_AUDIO, READ_CONTACTS), requested = setOf(QUERY_ALL_PACKAGES))

        assertEquals(RiskLevel.LOW, level(keyboard))
    }

    @Test
    fun keyboard_from_fdroid_is_low() {
        // The origin as the installer-name rule gives it (CRY-016): F-Droid is an ordinary app whose pinned signer
        // the system recorded; a client without a pin (Droid-ify) is "outside a known store". Both are LOW.
        val fdroid = "org.fdroid.fdroid"
        val signer = InstallerSigner(KnownStores.SIGNERS.getValue(fdroid), multipleSigners = false)
        val droidify = "com.looker.droidify"
        val sources =
            listOf(
                InstallSource(fdroid, fdroid, signer, installerIsSystem = false),
                InstallSource(droidify, droidify, InstallerSigner(setOf("aa".repeat(32)), false), false),
            )
        assertEquals(
            listOf(InstallOrigin.KNOWN_STORE, InstallOrigin.UNKNOWN),
            sources.map { KnownStores.originOf(it) },
        )
        for (source in sources) {
            val origin = KnownStores.originOf(source)
            val keyboard = facts(granted = setOf(RECORD_AUDIO), origin = origin, installer = source.installer)

            assertEquals("${source.installer}", RiskLevel.LOW, level(keyboard))
        }
    }

    @Test
    fun password_manager_with_accessibility_from_store_is_low() {
        // Autofill through accessibility and an overlay for the fill-in bubble.
        val manager = facts(accessibilityEnabled = true, overlayAllowed = true, granted = setOf(CAMERA))

        assertEquals(RiskLevel.LOW, level(manager))
    }

    @Test
    fun password_manager_sideloaded_is_at_most_medium() {
        // The same app, downloaded from the developer's site; AppOps would not say whether the overlay is allowed.
        val manager =
            facts(
                accessibilityEnabled = true,
                overlayAllowed = null,
                requested = setOf(SYSTEM_ALERT_WINDOW),
                granted = setOf(CAMERA),
                origin = sideloaded,
                installer = "com.google.android.packageinstaller",
            )

        assertNotEquals(RiskLevel.HIGH, level(manager))
    }

    @Test
    fun launcher_seeing_all_apps_is_low() {
        // Sees every app to list them, reads notifications for the badges.
        val launcher =
            facts(
                requested = setOf(QUERY_ALL_PACKAGES),
                granted = setOf(READ_CONTACTS),
                notificationListenerEnabled = true,
            )

        assertEquals(RiskLevel.LOW, level(launcher))
    }

    @Test
    fun banking_app_from_play_is_low() {
        // Older banking apps still read the SMS one-time codes themselves.
        val bank =
            facts(
                granted = setOf(CAMERA, READ_PHONE_STATE, READ_CONTACTS, RECEIVE_SMS, READ_SMS),
                overlayAllowed = null,
                requested = setOf(SYSTEM_ALERT_WINDOW),
                declaresAccessibilityService = true,
                accessibilityEnabled = null,
            )

        assertEquals(RiskLevel.LOW, level(bank))
    }

    @Test
    fun fdroid_client_sideloaded_is_low() {
        val client =
            facts(
                requested = setOf(REQUEST_INSTALL_PACKAGES, QUERY_ALL_PACKAGES),
                origin = sideloaded,
                installer = "com.android.chrome",
            )

        assertEquals(RiskLevel.LOW, level(client))
    }

    @Test
    fun company_mdm_from_play_is_medium() {
        val mdm =
            facts(
                deviceAdminActive = true,
                requested = setOf(QUERY_ALL_PACKAGES, REQUEST_INSTALL_PACKAGES),
                granted = setOf(READ_PHONE_STATE, ACCESS_BACKGROUND_LOCATION),
            )

        assertEquals(RiskLevel.MEDIUM, level(mdm))
    }

    @Test
    fun textbook_banking_trojan_is_high() {
        val trojan =
            facts(
                origin = sideloaded,
                installer = null,
                hiddenFromLauncher = true,
                accessibilityEnabled = true,
                overlayAllowed = true,
                granted = setOf(READ_SMS, RECEIVE_SMS, SEND_SMS),
                notificationListenerEnabled = true,
                requested = setOf(REQUEST_INSTALL_PACKAGES, SYSTEM_ALERT_WINDOW),
            )

        assertEquals(RiskLevel.HIGH, level(trojan))
    }

    @Test
    fun stalkerware_admin_hidden_is_high() {
        val stalkerware =
            facts(
                origin = sideloaded,
                installer = null,
                hiddenFromLauncher = true,
                deviceAdminActive = true,
                granted = setOf(ACCESS_BACKGROUND_LOCATION, READ_SMS, READ_CALL_LOG, RECORD_AUDIO, READ_CONTACTS),
            )

        assertEquals(RiskLevel.HIGH, level(stalkerware))
    }

    @Test
    fun sideloaded_without_permissions_is_low() {
        assertEquals(RiskLevel.LOW, level(facts(origin = sideloaded, installer = null)))
    }

    /**
     * Root suspected: the factory apps are scanned too (spec §6). The scorer only sees the app's facts.
     *
     * The scorer never receives the root state: «under root» in a case name names the case in which a system app is
     * fully analysed (root suspected, or «Analizar también las apps del sistema»), and the assertion on this value
     * only checks the fixture, not the scorer.
     */
    private val rootSuspected =
        RootSignals(
            fileExists = { it == "/system/xbin/su" },
            isInstalled = { false },
            buildTags = { "release-keys" },
            systemProperty = { null },
        )

    @Test
    fun factory_admin_app_under_root_is_not_high() {
        assertTrue(rootSuspected.check().isNotEmpty())
        // A factory "find my device" app: an active device admin with background location.
        val factory =
            facts(
                system = true,
                installer = null,
                deviceAdminActive = true,
                granted = setOf(ACCESS_BACKGROUND_LOCATION, READ_PHONE_STATE),
            )

        assertNotEquals(RiskLevel.HIGH, level(factory))
    }

    @Test
    fun factory_accessibility_app_is_not_high() {
        // A factory accessibility suite (screen reader, switch access) with "Analizar también las apps del sistema".
        val factory =
            facts(
                system = true,
                installer = null,
                accessibilityEnabled = true,
                overlayAllowed = true,
                granted = setOf(READ_PHONE_STATE),
            )

        assertNotEquals(RiskLevel.HIGH, level(factory))
    }

    @Test
    fun factory_assistant_with_sms_under_root_is_high() {
        // Row 8, on the user's rule: rooted ⇒ every app is analysed alike, so H1 keeps applying
        // to a factory app. It is the only HIGH a system app can get, and it needs an accessibility service the user
        // turned on, the overlay and SMS granted.
        assertTrue(rootSuspected.check().isNotEmpty())
        val factory =
            facts(
                system = true,
                installer = null,
                accessibilityEnabled = true,
                overlayAllowed = true,
                granted = setOf(READ_SMS),
            )

        val risk = RiskScorer.score(factory)

        assertEquals(RiskLevel.HIGH to "H1", risk.level to risk.rule)
    }

    private companion object {
        const val PLAY = "com.android.vending"
    }
}
