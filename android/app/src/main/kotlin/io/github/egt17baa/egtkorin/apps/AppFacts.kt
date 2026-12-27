// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

/** The permissions the risk scorer looks at; each is `android.permission.<name>`. */
enum class SensitivePermission {
    READ_SMS,
    RECEIVE_SMS,
    SEND_SMS,
    READ_CALL_LOG,
    WRITE_CALL_LOG,
    CALL_PHONE,
    ANSWER_PHONE_CALLS,
    PROCESS_OUTGOING_CALLS,
    READ_CONTACTS,
    ACCESS_BACKGROUND_LOCATION,
    CAMERA,
    RECORD_AUDIO,
    SYSTEM_ALERT_WINDOW,
    REQUEST_INSTALL_PACKAGES,
    QUERY_ALL_PACKAGES,
    READ_PHONE_STATE,
    ;

    val permission: String get() = "android.permission.$name"

    companion object {
        val FOR_SMS: Set<SensitivePermission> = setOf(READ_SMS, RECEIVE_SMS, SEND_SMS)

        private val byPermission: Map<String, SensitivePermission> = entries.associateBy { it.permission }

        /** The sensitive permission named [permission], or null when it is not one of them. */
        fun of(permission: String?): SensitivePermission? = permission?.let { byPermission[it] }
    }
}

/**
 * Where an app came from: [KNOWN_STORE] when a known store is confirmed as the installer (or the app is a system
 * app), [UNKNOWN] when no known store could be confirmed as the installer (no installer, a browser, a file manager,
 * adb, or a store name the system did not back up...), or [UNREADABLE] when Android would not say who installed it.
 * Only [UNKNOWN] counts as "no known store confirmed": a failed read accuses nobody.
 */
enum class InstallOrigin { KNOWN_STORE, UNKNOWN, UNREADABLE }

/** What says whether an app changed since its last scan. [apkPaths]: the base APK first, then the splits. */
data class AppSummary(
    val packageName: String,
    val versionCode: Long,
    val lastUpdateTime: Long,
    val apkPaths: List<String>,
    val system: Boolean,
    /** `PackageInfo.firstInstallTime`: another one is another install (audit I2); null when not known. */
    val firstInstallTime: Long? = null,
)

/**
 * The facts the risk scorer needs about one app. A nullable fact is null when Android would not tell
 * (unknown), never a guess. In the Plan 5b the facts that only exist for an installed app are null.
 */
data class AppFacts(
    val summary: AppSummary,
    val label: String,
    val versionName: String?,
    val requested: Set<SensitivePermission>,
    val granted: Set<SensitivePermission>,
    val declaresAccessibilityService: Boolean,
    val declaresNotificationListener: Boolean,
    val declaresDeviceAdmin: Boolean,
    val accessibilityEnabled: Boolean?,
    val deviceAdminActive: Boolean?,
    val notificationListenerEnabled: Boolean?,
    val overlayAllowed: Boolean?,
    val origin: InstallOrigin,
    val installerPackage: String?,
    val hiddenFromLauncher: Boolean?,
    val signingDigest: String?,
    /** It is the SMS app of the phone; false for every app of a phone that can have none. */
    val defaultSmsApp: Boolean?,
    /** It has a VPN service, on or not; null only for an APK file. */
    val declaresVpn: Boolean?,
    /** It has a keyboard, and that is the one in use. */
    val declaresKeyboard: Boolean?,
    val keyboardSelected: Boolean?,
    /** It has an autofill service, and that is the one in use. */
    val declaresAutofill: Boolean?,
    val autofillSelected: Boolean?,
    /** What it declares about itself; null: not read. */
    val monitoring: MonitoringMark?,
    /** Installed by Google Play, checked as a known store; null when who installed it could not be read. */
    val fromGooglePlay: Boolean?,
    /**
     * The [PackageCertificate] values of its package; null: its signers were not read. Empty: its package name gives
     * none, so it cannot be compared by pair, which is not the same as «no match».
     */
    val pairValues: List<String>?,
) {
    /** It has a keyboard, and which one is in use could not be read. */
    val keyboardUnknown: Boolean get() = keyboardSelected == null && declaresKeyboard == true

    /** The same of the autofill service. */
    val autofillUnknown: Boolean get() = autofillSelected == null && declaresAutofill == true

    /** It asks for an SMS permission. */
    val asksForSms: Boolean get() = SensitivePermission.FOR_SMS.any { it in requested }

    /** Whether it is the SMS app of the phone could not be read; one that asks for no SMS cannot be it. */
    val smsAppUnknown: Boolean get() = defaultSmsApp == null && asksForSms

    /** The same of an app that was granted no SMS permission: whether it has SMS at all is unknown. */
    val smsUnknown: Boolean get() = smsAppUnknown && SensitivePermission.FOR_SMS.none { it in granted }
}

/** Who the user chose for a role that one app of the phone has; [packageName] null with [read]: nobody. */
data class Choice(
    val read: Boolean,
    val packageName: String?,
) {
    /** Whether [name] is the chosen one; null when it was not read. */
    fun of(name: String): Boolean? = if (read) packageName == name else null

    companion object {
        val UNREAD = Choice(read = false, packageName = null)
        val NOBODY = Choice(read = true, packageName = null)

        /** The app [name], or not read when null: Android gives null both for nobody and for not telling. */
        fun named(name: String?): Choice = if (name == null) UNREAD else Choice(read = true, name)
    }
}

/**
 * Package names with each capability active right now, read once per batch; null = could not be read.
 * [accessibility] joins two sources, the services Android has bound and those switched on in its settings;
 * [accessibilityWhole] is false when one of them was not read whole: an app not named is then unknown, never off. The
 * same of [notificationListeners], with its one source, and [notificationListenersWhole].
 */
data class ActiveCapabilities(
    val accessibility: Set<String>?,
    val deviceAdmins: Set<String>?,
    val notificationListeners: Set<String>?,
    val accessibilityWhole: Boolean = true,
    val notificationListenersWhole: Boolean = true,
    val smsApp: Choice = Choice.UNREAD,
    val keyboard: Choice = Choice.UNREAD,
    val autofill: Choice = Choice.UNREAD,
) {
    /** Whether [name] has an accessibility service on: named by either source, or by none when both were read. */
    fun accessibilityOf(name: String): Boolean? = named(name, accessibility, accessibilityWhole)

    /** Whether [name] has access to the notifications. */
    fun notificationListenerOf(name: String): Boolean? = named(name, notificationListeners, notificationListenersWhole)

    private fun named(
        name: String,
        names: Set<String>?,
        whole: Boolean,
    ): Boolean? =
        when {
            names == null -> null
            name in names -> true
            whole -> false
            else -> null
        }
}

/** `PackageManager.getChangedPackages`: the new sequence number and the packages changed since the old one. */
data class ChangedPackages(
    val sequence: Int,
    val names: List<String>,
)
