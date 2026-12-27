// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.InstallOrigin
import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.RiskScorer
import io.github.egt17baa.egtkorin.apps.SensitivePermission
import io.github.egt17baa.egtkorin.apps.reasonText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The facts of an APK file that is not installed, and its risk (spec Plan 5b §5.3, [N7]). */
class ApkFileFactsTest {
    private fun apk(
        permissions: List<String> = emptyList(),
        accessibility: Boolean = false,
        listener: Boolean = false,
        admin: Boolean = false,
        launcher: Boolean? = true,
    ) = ParsedApk("com.example.app", permissions, accessibility, listener, admin, launcher, listOf("ads"))

    @Test
    fun apk_facts_leave_installed_only_facts_unknown() {
        val f =
            ApkFileFacts.of(
                apk(
                    permissions = listOf("android.permission.READ_SMS", "android.permission.CAMERA", "com.x.CUSTOM"),
                    accessibility = true,
                    listener = true,
                    admin = true,
                ),
                "app.apk",
            )
        assertEquals(setOf(SensitivePermission.READ_SMS, SensitivePermission.CAMERA), f.requested)
        assertTrue(f.granted.isEmpty())
        assertTrue(f.declaresAccessibilityService)
        assertTrue(f.declaresNotificationListener)
        assertTrue(f.declaresDeviceAdmin)
        assertNull(f.accessibilityEnabled)
        assertNull(f.deviceAdminActive)
        assertNull(f.notificationListenerEnabled)
        assertNull(f.overlayAllowed)
        assertNull(f.installerPackage)
        assertNull(f.signingDigest)
        assertEquals(InstallOrigin.UNKNOWN, f.origin)
        assertEquals(false, f.hiddenFromLauncher)
        assertEquals("com.example.app", f.summary.packageName)
        assertEquals("app.apk", f.label)

        // Declared, never active: the scorer sees declarations only, and no granted permission.
        val risk = RiskScorer.scoreApkFile(f)
        assertTrue(RiskReason.ACCESSIBILITY_DECLARED in risk.reasons)
        assertFalse(RiskReason.ACCESSIBILITY_ACTIVE in risk.reasons)
        assertFalse(RiskReason.SMS in risk.reasons)
    }

    @Test
    fun unknown_launcher_is_unknown_never_hidden() {
        val f = ApkFileFacts.of(apk(listOf("android.permission.REQUEST_INSTALL_PACKAGES"), launcher = null), "a.apk")
        assertNull(f.hiddenFromLauncher)
        val risk = RiskScorer.scoreApkFile(f)
        assertEquals(RiskLevel.LOW, risk.level)
        assertEquals(listOf(RiskReason.HIDDEN_FROM_LAUNCHER), risk.unknown)
    }

    @Test
    fun dropper_apk_profile_is_high() {
        val f = ApkFileFacts.of(apk(listOf("android.permission.REQUEST_INSTALL_PACKAGES"), launcher = false), "a.apk")
        assertEquals(true, f.hiddenFromLauncher)
        val risk = RiskScorer.scoreApkFile(f)
        assertEquals(RiskLevel.HIGH, risk.level)
        assertEquals("H3", risk.rule)
    }

    /** What an APK file gives today, whatever else is asked of an installed app: level, rule, reasons and unknown. */
    @Test
    fun apk_file_score_does_not_change() {
        val sms = "android.permission.READ_SMS"
        val audio = "android.permission.RECORD_AUDIO"
        val installs = "android.permission.REQUEST_INSTALL_PACKAGES"
        val overlay = "android.permission.SYSTEM_ALERT_WINDOW"
        val source = RiskReason.UNKNOWN_SOURCE
        val hidden = RiskReason.HIDDEN_FROM_LAUNCHER
        val declared =
            listOf(
                source,
                RiskReason.ACCESSIBILITY_DECLARED,
                RiskReason.DEVICE_ADMIN_DECLARED,
                RiskReason.NOTIFICATION_ACCESS_DECLARED,
            )
        val cases =
            mapOf(
                apk() to Risk(RiskLevel.LOW, null, listOf(source)),
                apk(listOf(sms, audio)) to Risk(RiskLevel.LOW, null, listOf(source)),
                apk(listOf(sms), accessibility = true, listener = true, admin = true) to
                    Risk(RiskLevel.LOW, null, declared),
                apk(listOf(overlay)) to Risk(RiskLevel.MEDIUM, "M3", listOf(RiskReason.OVERLAY, source)),
                apk(listOf(installs), launcher = false) to
                    Risk(RiskLevel.HIGH, "H3", listOf(RiskReason.INSTALLS_APPS, hidden, source)),
                apk(listOf(sms, audio), launcher = false) to Risk(RiskLevel.LOW, null, listOf(hidden, source)),
                apk(listOf(sms), launcher = null) to
                    Risk(RiskLevel.LOW, null, listOf(source), unknown = listOf(hidden)),
            )
        for ((file, risk) in cases) {
            assertEquals("$file", risk, RiskScorer.scoreApkFile(ApkFileFacts.of(file, "a.apk")))
        }
    }

    @Test
    fun an_apk_file_is_chosen_for_nothing_and_from_no_store() {
        val f = ApkFileFacts.of(apk(), "a.apk")
        val unread =
            listOf(f.defaultSmsApp, f.declaresVpn, f.declaresKeyboard, f.keyboardSelected, f.declaresAutofill) +
                listOf(f.autofillSelected, f.monitoring, f.pairValues)
        assertTrue("$unread", unread.all { it == null })
        assertEquals(false, f.fromGooglePlay)
    }

    @Test
    fun apk_file_origin_reason_is_file_text() {
        assertEquals(R.string.files_reason_apk_no_store, ApkFileFacts.reasonText(RiskReason.UNKNOWN_SOURCE))
        assertNotEquals(reasonText(RiskReason.UNKNOWN_SOURCE), ApkFileFacts.reasonText(RiskReason.UNKNOWN_SOURCE))
        assertEquals(reasonText(RiskReason.INSTALLS_APPS), ApkFileFacts.reasonText(RiskReason.INSTALLS_APPS))
    }
}
