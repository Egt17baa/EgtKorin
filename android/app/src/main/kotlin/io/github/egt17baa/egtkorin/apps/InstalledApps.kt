// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.provider.Settings
import android.provider.Telephony
import android.view.accessibility.AccessibilityManager
import android.view.autofill.AutofillManager
import android.view.inputmethod.InputMethodManager
import io.github.egt17baa.egtkorin.safeLog

/**
 * What Android says about the installed apps (spec Plan 5a §5, "Datos de entrada"). Only the current user and
 * profile; EgtKorin itself is left out. Every call reads `PackageManager` or system services and may take a while:
 * never call it on the main thread.
 */
interface InstalledApps {
    /** Every installed app but this one. A failure of the whole listing propagates. */
    fun summaries(): List<AppSummary>

    /** Who has each capability active right now: one read per batch, passed to [facts]. */
    fun capabilities(): ActiveCapabilities

    /**
     * The facts of [packageName], or null when it is no longer installed. Each secondary read is contained (a
     * failure leaves that fact null, or the origin [InstallOrigin.UNREADABLE]); any other failure to read the package
     * itself propagates (Task 10 stores it as `PACKAGE_UNREADABLE`). [knownMark]: what the app is already known to
     * declare about itself, null when that has to be read: it opens its files, and only changes with them.
     */
    fun facts(
        packageName: String,
        caps: ActiveCapabilities,
        knownMark: (AppSummary) -> MonitoringMark? = { null },
    ): AppFacts?

    /**
     * The [PackageCertificate] values of [packageName] from a read of its signers alone, for a row stored without
     * them; null when it is not installed or its signers could not be read.
     */
    fun pairValues(packageName: String): List<String>?

    /**
     * Whether Android knows [packageName], asked for it alone and also as an app that was uninstalled: one that is
     * archived or hidden, or that came with the phone, is still known. False only when Android answers that it does not
     * know it; null when the read failed.
     */
    fun isKnown(packageName: String): Boolean?

    /**
     * Packages changed after [sequence] (a sequence of the current boot: Android counts from 0 at every boot). Null
     * only when Android says nothing changed since then; a read that fails throws (the caller reconciles in full).
     */
    fun changedSince(sequence: Int): ChangedPackages?

    /** `Settings.Global.BOOT_COUNT`, or null when it cannot be read. */
    fun bootCount(): Int?
}

/** Secure setting with the enabled notification listeners (what `NotificationManagerCompat` reads). */
internal const val ENABLED_NOTIFICATION_LISTENERS = "enabled_notification_listeners"

/** What protects an autofill service: Android still takes one with the first name that this permission had. */
internal val AUTOFILL_PERMISSIONS = setOf(Manifest.permission.BIND_AUTOFILL_SERVICE, "android.permission.BIND_AUTOFILL")

private const val FACT_FLAGS =
    PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS

/**
 * [InstalledApps] over `PackageManager` and the system services. [overlayMode] and [secureSetting] are seams for
 * the tests: a secure setting may be unreadable, and an AppOps call may fail. On Android 14 and later (the minimum)
 * AppOps answers about another app; when it cannot verify the package it does not throw but returns the op's default
 * mode (`MODE_DEFAULT`), which [overlayAllowed] reads by the permission's grant (review m2 of the D-apps follow-up).
 */
@Suppress("TooManyFunctions") // One small function per thing that is asked of Android.
class AndroidInstalledApps internal constructor(
    context: Context,
    private val overlayMode: (uid: Int, packageName: String) -> Int,
    private val secureSetting: (String) -> String?,
) : InstalledApps {
    constructor(context: Context) : this(
        context,
        overlayMode = appOpsOverlayMode(context.applicationContext),
        secureSetting = { Settings.Secure.getString(context.applicationContext.contentResolver, it) },
    )

    private val app: Context = context.applicationContext
    private val pm: PackageManager = app.packageManager
    private val self: String = app.packageName

    override fun summaries(): List<AppSummary> =
        pm.allInstalledPackages().mapNotNull { info ->
            val appInfo = info.applicationInfo
            if (info.packageName == self || appInfo == null) null else summaryOf(info, appInfo)
        }

    override fun capabilities(): ActiveCapabilities {
        // Bound: what runs now. Switched on: also a service that Android has not bound yet, or that crashed.
        val bound = read("accessibility services") { boundAccessibility() }
        val switchedOn =
            read("accessibility setting") {
                NamedPackages.of(secureSetting(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES))
            }
        val sources = listOfNotNull(bound, switchedOn)
        val listeners =
            read("notification listeners") {
                // Unset means nobody has access, as NotificationManagerCompat reads it.
                NamedPackages.of(secureSetting(ENABLED_NOTIFICATION_LISTENERS))
            }
        return ActiveCapabilities(
            accessibility = if (sources.isEmpty()) null else sources.flatMap { it.names }.toSet(),
            accessibilityWhole = bound?.whole == true && switchedOn?.whole == true,
            deviceAdmins =
                read("device admins") {
                    val admins = app.getSystemService(DevicePolicyManager::class.java).activeAdmins
                    admins.orEmpty().map { it.packageName }.toSet()
                },
            notificationListeners = listeners?.names,
            notificationListenersWhole = listeners?.whole == true,
            smsApp = read("sms app") { smsApp() } ?: Choice.UNREAD,
            keyboard =
                Choice.named(
                    read("keyboard") {
                        app.getSystemService(InputMethodManager::class.java).currentInputMethodInfo?.packageName
                    },
                ),
            autofill =
                Choice.named(
                    read("autofill service") {
                        app.getSystemService(AutofillManager::class.java).autofillServiceComponentName?.packageName
                    },
                ),
        )
    }

    /** No SMS role (a tablet without it): nobody has it. With the role, no answer is not «nobody»: unknown. */
    private fun smsApp(): Choice =
        if (app.getSystemService(RoleManager::class.java).isRoleAvailable(RoleManager.ROLE_SMS)) {
            Choice.named(Telephony.Sms.getDefaultSmsPackage(app))
        } else {
            Choice.NOBODY
        }

    private fun boundAccessibility(): NamedPackages {
        val manager = app.getSystemService(AccessibilityManager::class.java)
        val services = manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        return NamedPackages.ofAll(services.map { it.packageNameOrNull() })
    }

    override fun facts(
        packageName: String,
        caps: ActiveCapabilities,
        knownMark: (AppSummary) -> MonitoringMark?,
    ): AppFacts? {
        val info =
            try {
                pm.packageInfoOf(packageName, FACT_FLAGS or SigningDigest.FLAG)
            } catch (_: PackageManager.NameNotFoundException) {
                return null
            }
        // No applicationInfo: "not installed" (null).
        return info.applicationInfo?.let { factsOf(info, it, caps, knownMark) }
    }

    override fun pairValues(packageName: String): List<String>? =
        read("signers of a stored row") { PackageCertificate.of(pm.packageInfoOf(packageName, SigningDigest.FLAG)) }

    override fun isKnown(packageName: String): Boolean? =
        read("one app") {
            try {
                pm.packageInfoOf(packageName, PackageManager.MATCH_UNINSTALLED_PACKAGES)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }

    override fun changedSince(sequence: Int): ChangedPackages? =
        pm.getChangedPackages(sequence)?.let { changed ->
            ChangedPackages(changed.sequenceNumber, changed.packageNames.orEmpty().filter { it != self })
        }

    override fun bootCount(): Int? {
        val resolver = app.contentResolver
        return read("boot count") { Settings.Global.getInt(resolver, Settings.Global.BOOT_COUNT) }
    }

    private fun factsOf(
        info: PackageInfo,
        appInfo: ApplicationInfo,
        caps: ActiveCapabilities,
        knownMark: (AppSummary) -> MonitoringMark?,
    ): AppFacts {
        val name = info.packageName
        val summary = summaryOf(info, appInfo)
        val requested = mutableSetOf<SensitivePermission>()
        val granted = mutableSetOf<SensitivePermission>()
        val flags = info.requestedPermissionsFlags ?: IntArray(0)
        info.requestedPermissions.orEmpty().forEachIndexed { i, permission ->
            SensitivePermission.of(permission)?.let { sensitive ->
                requested += sensitive
                if (flags.getOrElse(i) { 0 } and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0) granted += sensitive
            }
        }
        val services = info.services.orEmpty().map { it.permission }
        val receivers = info.receivers.orEmpty().map { it.permission }
        // Null: the install source could not be read (UNREADABLE), unlike a source that names no installer.
        val source = read("installer") { pm.installSourceOf(name) }
        // A system app is the device maker's: it never counts as "outside a store".
        val origin =
            when {
                summary.system -> InstallOrigin.KNOWN_STORE
                source == null -> InstallOrigin.UNREADABLE
                else -> KnownStores.originOf(source)
            }
        return AppFacts(
            summary = summary,
            label = read("label") { appInfo.loadLabel(pm).toString() } ?: name,
            versionName = info.versionName,
            requested = requested,
            granted = granted,
            declaresAccessibilityService = Manifest.permission.BIND_ACCESSIBILITY_SERVICE in services,
            declaresNotificationListener = Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE in services,
            declaresDeviceAdmin = Manifest.permission.BIND_DEVICE_ADMIN in receivers,
            accessibilityEnabled = caps.accessibilityOf(name),
            deviceAdminActive = caps.deviceAdmins?.contains(name),
            notificationListenerEnabled = caps.notificationListenerOf(name),
            overlayAllowed = overlayAllowed(appInfo.uid, name, requested, granted),
            origin = origin,
            installerPackage = source?.installer,
            hiddenFromLauncher =
                if (summary.system) false else read("launcher activities") { !pm.hasLauncherActivity(name) },
            signingDigest = read("signing digest") { SigningDigest.of(info) },
            defaultSmsApp = caps.smsApp.of(name),
            declaresVpn = Manifest.permission.BIND_VPN_SERVICE in services,
            declaresKeyboard = Manifest.permission.BIND_INPUT_METHOD in services,
            keyboardSelected = caps.keyboard.of(name),
            declaresAutofill = AUTOFILL_PERMISSIONS.any { it in services },
            autofillSelected = caps.autofill.of(name),
            monitoring = knownMark(summary) ?: read("monitoring mark") { pm.monitoringMarkOf(name) },
            fromGooglePlay = if (summary.system) false else KnownStores.fromGooglePlay(origin, source?.installer),
            pairValues = read("signers") { PackageCertificate.of(info) },
        )
    }

    /**
     * Overlay granted now. Not requested: false, and AppOps is not asked. Only a real denial is false (rereview n4):
     * `MODE_IGNORED`, `MODE_ERRORED` (what Settings sets), or `MODE_DEFAULT`, which for this appop permission defers to
     * the permission's grant (not granted: denied). On Android 14 and later AppOps answers about another app; when it
     * cannot verify the package (a race with an uninstall or a replace, a ROM that hides it) it returns `MODE_DEFAULT`
     * rather than refusing, so such an answer also reads as not granted: the API cannot tell «never set» from «not
     * verified» (review m2 of the D-apps follow-up, a register row). `MODE_FOREGROUND` or a mode this version does not
     * know is null, as a call that throws is: the scorer counts "requested".
     */
    private fun overlayAllowed(
        uid: Int,
        packageName: String,
        requested: Set<SensitivePermission>,
        granted: Set<SensitivePermission>,
    ): Boolean? =
        if (SensitivePermission.SYSTEM_ALERT_WINDOW !in requested) {
            false
        } else {
            read("overlay") {
                when (overlayMode(uid, packageName)) {
                    AppOpsManager.MODE_ALLOWED -> true
                    AppOpsManager.MODE_IGNORED, AppOpsManager.MODE_ERRORED -> false
                    AppOpsManager.MODE_DEFAULT -> SensitivePermission.SYSTEM_ALERT_WINDOW in granted
                    else -> null
                }
            }
        }
}

/** The packages one source names; [whole] is false when an entry of it could not be read as a component. */
private class NamedPackages(
    val names: Set<String>,
    val whole: Boolean,
) {
    companion object {
        /** A secure setting with components joined by ':'; never set, or empty, names nobody. */
        fun of(setting: String?): NamedPackages {
            val entries = setting.orEmpty().split(':').filter { it.isNotEmpty() }
            return ofAll(entries.map { ComponentName.unflattenFromString(it)?.packageName })
        }

        fun ofAll(packages: List<String?>) = NamedPackages(packages.filterNotNull().toSet(), null !in packages)
    }
}

private fun summaryOf(
    info: PackageInfo,
    appInfo: ApplicationInfo,
): AppSummary =
    AppSummary(
        packageName = info.packageName,
        versionCode = info.longVersionCode,
        lastUpdateTime = info.lastUpdateTime,
        apkPaths = listOfNotNull(appInfo.sourceDir) + appInfo.splitSourceDirs.orEmpty().filterNotNull(),
        system = appInfo.flags and SYSTEM_FLAGS != 0,
        firstInstallTime = info.firstInstallTime,
    )

private const val SYSTEM_FLAGS = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP

private fun AccessibilityServiceInfo.packageNameOrNull(): String? =
    resolveInfo?.serviceInfo?.packageName ?: ComponentName.unflattenFromString(id.orEmpty())?.packageName

/**
 * The permission that AppOps asks for to answer about another app, when that is what [e] says is missing: the CI counts
 * these lines, and the log never has the text of an exception.
 */
private fun missingPermission(e: Exception): String =
    if (e is SecurityException && APP_OPS_STATS in e.message.orEmpty()) ": no $APP_OPS_STATS" else ""

private const val APP_OPS_STATS = "UPDATE_APP_OPS_STATS"

/**
 * One contained read: any failure is logged and gives null ("unknown"). So does running out of memory, which is not an
 * exception: an app chooses how long some of its texts are, and one of them must not end the read of all the others.
 */
@Suppress("TooGenericExceptionCaught") // Any failure of one read is logged and gives "unknown" (null).
private inline fun <T> read(
    what: String,
    block: () -> T?,
): T? =
    try {
        block()
    } catch (e: Exception) {
        safeLog("installed apps: $what unreadable${missingPermission(e)}", e)
        null
    } catch (e: OutOfMemoryError) {
        safeLog("installed apps: $what does not fit in memory", e)
        null
    }

/**
 * Who installed [packageName], as [KnownStores.originOf] needs it: one `getInstallSourceInfo`, whose initiator and its
 * signer the system records itself. A failure of that read propagates (the caller makes it UNREADABLE); the
 * installer's own flags are a separate contained read.
 */
private fun PackageManager.installSourceOf(packageName: String): InstallSource {
    val info = getInstallSourceInfo(packageName)
    val installer = info.installingPackageName
    // One signer: its whole rotation history; several: the signers (never pinned).
    val signing = info.initiatingPackageSigningInfo
    val signer =
        if (signing == null) {
            null
        } else {
            val multiple = signing.hasMultipleSigners()
            val certificates = if (multiple) signing.apkContentsSigners else signing.signingCertificateHistory
            val digests = certificates.orEmpty().map { SigningDigest.sha256Hex(it.toByteArray()) }
            InstallerSigner(digests.toSet(), multiple)
        }
    return InstallSource(installer, info.initiatingPackageName, signer, installerIsSystem = isSystemApp(installer))
}

/** No installer, or one that is not installed: not a system app. Null only when the read failed. */
private fun PackageManager.isSystemApp(packageName: String?): Boolean? =
    if (packageName == null) {
        false
    } else {
        read("installer flags") {
            try {
                val info = getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
                info.flags and SYSTEM_FLAGS != 0
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }
    }

private fun PackageManager.hasLauncherActivity(packageName: String): Boolean {
    val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(packageName)
    return queryIntentActivities(launcher, PackageManager.ResolveInfoFlags.of(0L)).isNotEmpty()
}

private fun PackageManager.packageInfoOf(
    packageName: String,
    flags: Int,
): PackageInfo = getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))

private fun PackageManager.allInstalledPackages(): List<PackageInfo> {
    val noFlags = PackageManager.PackageInfoFlags.of(0L)
    return getInstalledPackages(noFlags)
}

@Suppress("DEPRECATION") // unsafeCheckOpRawNoThrow: its successor is not on every version the app runs on
private fun appOpsOverlayMode(context: Context): (Int, String) -> Int =
    { uid, packageName ->
        // Raw: the mode as it is set. The other calls evaluate MODE_FOREGROUND to what holds at that moment.
        context
            .getSystemService(AppOpsManager::class.java)
            .unsafeCheckOpRawNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, packageName)
    }
