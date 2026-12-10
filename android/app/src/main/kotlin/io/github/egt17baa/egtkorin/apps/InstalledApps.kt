// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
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
     * itself propagates (Task 10 stores it as `PACKAGE_UNREADABLE`).
     */
    fun facts(
        packageName: String,
        caps: ActiveCapabilities,
    ): AppFacts?

    /**
     * Packages changed after [sequence] (a sequence of the current boot: Android counts from 0 at every boot). Null
     * only when Android says nothing changed since then; a read that fails throws (the caller reconciles in full).
     */
    fun changedSince(sequence: Int): ChangedPackages?

    /** `Settings.Global.BOOT_COUNT`, or null when it cannot be read. */
    fun bootCount(): Int?
}

/** Secure setting with the enabled notification listeners (what `NotificationManagerCompat` reads). */
private const val ENABLED_NOTIFICATION_LISTENERS = "enabled_notification_listeners"

private const val FACT_FLAGS =
    PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS

/**
 * [InstalledApps] over `PackageManager` and the system services. [overlayMode] and [secureSetting] are seams for
 * the tests: AppOps refuses (`SecurityException`) to tell an ordinary app about another one on many versions, and
 * a secure setting may be unreadable.
 */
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
        pm.installedPackagesCompat().mapNotNull { info ->
            val appInfo = info.applicationInfo
            if (info.packageName == self || appInfo == null) null else summaryOf(info, appInfo)
        }

    override fun capabilities(): ActiveCapabilities =
        ActiveCapabilities(
            accessibility =
                read("accessibility services") {
                    app
                        .getSystemService(AccessibilityManager::class.java)
                        .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                        .mapNotNull { it.packageNameOrNull() }
                        .toSet()
                },
            deviceAdmins =
                read("device admins") {
                    val admins = app.getSystemService(DevicePolicyManager::class.java).activeAdmins
                    admins.orEmpty().map { it.packageName }.toSet()
                },
            notificationListeners =
                read("notification listeners") {
                    // Unset means nobody has access, as NotificationManagerCompat reads it.
                    secureSetting(ENABLED_NOTIFICATION_LISTENERS)
                        .orEmpty()
                        .split(':')
                        .mapNotNull { ComponentName.unflattenFromString(it)?.packageName }
                        .toSet()
                },
        )

    override fun facts(
        packageName: String,
        caps: ActiveCapabilities,
    ): AppFacts? {
        val info =
            try {
                pm.packageInfoCompat(packageName, FACT_FLAGS or SigningDigest.FLAG)
            } catch (_: PackageManager.NameNotFoundException) {
                return null
            }
        return info.applicationInfo?.let { factsOf(info, it, caps) } // No applicationInfo: "not installed" (null).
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
        return AppFacts(
            summary = summary,
            label = read("label") { appInfo.loadLabel(pm).toString() } ?: name,
            versionName = info.versionName,
            requested = requested,
            granted = granted,
            declaresAccessibilityService = Manifest.permission.BIND_ACCESSIBILITY_SERVICE in services,
            declaresNotificationListener = Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE in services,
            declaresDeviceAdmin = Manifest.permission.BIND_DEVICE_ADMIN in receivers,
            accessibilityEnabled = caps.accessibility?.contains(name),
            deviceAdminActive = caps.deviceAdmins?.contains(name),
            notificationListenerEnabled = caps.notificationListeners?.contains(name),
            overlayAllowed = overlayAllowed(appInfo.uid, name, requested, granted),
            // A system app is the device maker's: it never counts as "outside a store".
            origin =
                when {
                    summary.system -> InstallOrigin.KNOWN_STORE
                    source == null -> InstallOrigin.UNREADABLE
                    else -> KnownStores.originOf(source, Build.VERSION.SDK_INT)
                },
            installerPackage = source?.installer,
            hiddenFromLauncher =
                if (summary.system) false else read("launcher activities") { !pm.hasLauncherActivity(name) },
            signingDigest = read("signing digest") { SigningDigest.of(info) },
        )
    }

    /**
     * Overlay granted now. Not requested: false, and AppOps is not asked. `MODE_DEFAULT` defers to the permission.
     * AppOps usually refuses to answer about another app: then null, and the scorer falls back to "requested".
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
                    AppOpsManager.MODE_DEFAULT -> SensitivePermission.SYSTEM_ALERT_WINDOW in granted
                    else -> false
                }
            }
        }
}

private fun summaryOf(
    info: PackageInfo,
    appInfo: ApplicationInfo,
): AppSummary {
    val versionCode =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION") // versionCode: the only one before API 28
            info.versionCode.toLong()
        }
    return AppSummary(
        packageName = info.packageName,
        versionCode = versionCode,
        lastUpdateTime = info.lastUpdateTime,
        apkPaths = listOfNotNull(appInfo.sourceDir) + appInfo.splitSourceDirs.orEmpty().filterNotNull(),
        system = appInfo.flags and SYSTEM_FLAGS != 0,
    )
}

private const val SYSTEM_FLAGS = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP

private fun AccessibilityServiceInfo.packageNameOrNull(): String? =
    resolveInfo?.serviceInfo?.packageName ?: ComponentName.unflattenFromString(id.orEmpty())?.packageName

/** One contained read: any failure is logged and gives null ("unknown"). */
@Suppress("TooGenericExceptionCaught") // Any failure of one read is logged and gives "unknown" (null).
private inline fun <T> read(
    what: String,
    block: () -> T?,
): T? =
    try {
        block()
    } catch (e: Exception) {
        safeLog("installed apps: $what unreadable", e)
        null
    }

/**
 * Who installed [packageName], as [KnownStores.originOf] needs it. On API 30+ one `getInstallSourceInfo`, whose
 * initiator and its signer the system records itself; before, only the name the installer gave. A failure of that
 * read propagates (the caller makes it UNREADABLE); the installer's own flags are a separate contained read.
 */
private fun PackageManager.installSourceOf(packageName: String): InstallSource =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val info = getInstallSourceInfo(packageName)
        val installer = info.installingPackageName
        // Read here, inside the API 30 check, so that Lint sees the guard of the API 28 SigningInfo calls. One
        // signer: its whole rotation history; several: the signers (never pinned).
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
        InstallSource(installer, info.initiatingPackageName, signer, installerIsSystem = isSystemApp(installer))
    } else {
        @Suppress("DEPRECATION") // getInstallerPackageName: the only source before API 30
        val installer = getInstallerPackageName(packageName)
        InstallSource(installer, initiator = null, initiatorSigner = null, installerIsSystem = isSystemApp(installer))
    }

/** No installer, or one that is not installed: not a system app. Null only when the read failed. */
private fun PackageManager.isSystemApp(packageName: String?): Boolean? =
    if (packageName == null) {
        false
    } else {
        read("installer flags") {
            try {
                val info =
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
                    } else {
                        getApplicationInfo(packageName, 0)
                    }
                info.flags and SYSTEM_FLAGS != 0
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }
    }

private fun PackageManager.hasLauncherActivity(packageName: String): Boolean {
    val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(packageName)
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        queryIntentActivities(launcher, PackageManager.ResolveInfoFlags.of(0L)).isNotEmpty()
    } else {
        @Suppress("DEPRECATION") // The int-flags overload: the only one before API 33
        queryIntentActivities(launcher, 0).isNotEmpty()
    }
}

private fun PackageManager.packageInfoCompat(
    packageName: String,
    flags: Int,
): PackageInfo =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
    } else {
        @Suppress("DEPRECATION") // The int-flags overload: the only one before API 33
        getPackageInfo(packageName, flags)
    }

private fun PackageManager.installedPackagesCompat(): List<PackageInfo> =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
    } else {
        @Suppress("DEPRECATION") // The int-flags overload: the only one before API 33
        getInstalledPackages(0)
    }

private fun appOpsOverlayMode(context: Context): (Int, String) -> Int =
    { uid, packageName ->
        // checkOpNoThrow: what unsafeCheckOpNoThrow (API 29+, deprecated in the current SDK) also calls.
        context
            .getSystemService(AppOpsManager::class.java)
            .checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, packageName)
    }
