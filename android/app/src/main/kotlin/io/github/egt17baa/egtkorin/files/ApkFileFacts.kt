// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.AppSummary
import io.github.egt17baa.egtkorin.apps.InstallOrigin
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.SensitivePermission
import io.github.egt17baa.egtkorin.apps.reasonText as appReasonText

/**
 * The [AppFacts] of an APK file that is not installed (spec Plan 5b §5.3), for `RiskScorer.scoreApkFile`. Only what
 * the manifest says is a fact: the permissions it asks for and the components it **declares**. What only exists for an
 * installed app is unknown: no permission is granted, no capability is active (null), the overlay is unknown, there
 * is no installer and no signature. [InstallOrigin.UNKNOWN] is the 5a's «no known store confirmed» (a loose APK was
 * installed by nobody) [N7]; the text shown for it is [reasonText]'s, never the installed app's.
 */
object ApkFileFacts {
    fun of(
        apk: ParsedApk,
        fileName: String,
    ): AppFacts =
        AppFacts(
            summary =
                AppSummary(
                    packageName = apk.packageName.orEmpty(),
                    versionCode = 0,
                    lastUpdateTime = 0,
                    apkPaths = emptyList(),
                    system = false,
                ),
            label = fileName,
            versionName = null,
            requested = apk.permissions.mapNotNull(SensitivePermission::of).toSet(),
            granted = emptySet(),
            declaresAccessibilityService = apk.accessibilityService,
            declaresNotificationListener = apk.notificationListener,
            declaresDeviceAdmin = apk.deviceAdmin,
            accessibilityEnabled = null,
            deviceAdminActive = null,
            notificationListenerEnabled = null,
            overlayAllowed = null,
            origin = InstallOrigin.UNKNOWN,
            installerPackage = null,
            hiddenFromLauncher = apk.launcher?.not(),
            signingDigest = null,
            // Not installed: nobody chose it, and this reading of the file does not tell what it declares.
            defaultSmsApp = null,
            declaresVpn = null,
            declaresKeyboard = null,
            keyboardSelected = null,
            declaresAutofill = null,
            autofillSelected = null,
            monitoring = null,
            fromGooglePlay = false,
            pairValues = null,
        )

    /**
     * The text of [reason] for an APK file: `files_reason_apk_no_store` for its origin (it is not installed, so no
     * store can be named) [N7]; the app texts for the rest. Null for a reason without a text.
     */
    fun reasonText(reason: RiskReason): Int? =
        if (reason == RiskReason.UNKNOWN_SOURCE) R.string.files_reason_apk_no_store else appReasonText(reason)
}
