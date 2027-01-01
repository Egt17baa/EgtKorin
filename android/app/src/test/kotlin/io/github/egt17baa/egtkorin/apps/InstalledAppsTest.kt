// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.Application
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.content.pm.ServiceInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import io.github.egt17baa.egtkorin.data.ScanStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowAccessibilityManager
import org.robolectric.shadows.ShadowApplicationPackageManager
import org.robolectric.shadows.ShadowDevicePolicyManager
import org.robolectric.shadows.ShadowLog
import org.robolectric.shadows.ShadowSigningInfo
import org.robolectric.util.ReflectionHelpers
import java.security.MessageDigest
import java.util.Base64

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class InstalledAppsTest {
    private val context: Application = RuntimeEnvironment.getApplication()
    private val pm = shadowOf(context.packageManager)
    private val noCaps = ActiveCapabilities(emptySet(), emptySet(), emptySet())

    private fun apps(
        overlayMode: (Int, String) -> Int = { _, _ -> AppOpsManager.MODE_DEFAULT },
        secureSetting: (String) -> String? = { Settings.Secure.getString(context.contentResolver, it) },
    ) = AndroidInstalledApps(context, overlayMode, secureSetting)

    private fun install(
        name: String,
        flags: Int = 0,
        permissions: Map<String, Boolean> = emptyMap(),
        splits: Array<String>? = null,
        configure: PackageInfo.() -> Unit = {},
    ): PackageInfo {
        val info =
            PackageInfo().apply {
                packageName = name
                versionName = "1.2"
                longVersionCode = 7L
                lastUpdateTime = 1_000L
                applicationInfo =
                    ApplicationInfo().apply {
                        packageName = name
                        this.flags = flags
                        sourceDir = "/data/app/$name/base.apk"
                        splitSourceDirs = splits
                        uid = 10_123
                        nonLocalizedLabel = "Label $name"
                    }
                requestedPermissions = permissions.keys.toTypedArray()
                requestedPermissionsFlags =
                    permissions.values.map { if (it) PackageInfo.REQUESTED_PERMISSION_GRANTED else 0 }.toIntArray()
                configure()
            }
        pm.installPackage(info)
        return info
    }

    private fun addLauncher(name: String) {
        val component = ComponentName(name, "$name.Main")
        pm.addActivityIfNotPresent(component)
        pm.addIntentFilterForActivity(
            component,
            IntentFilter(Intent.ACTION_MAIN).apply { addCategory(Intent.CATEGORY_LAUNCHER) },
        )
    }

    private fun service(
        name: String,
        permission: String,
    ) = ServiceInfo().apply {
        packageName = name
        this.name = "$name.Svc"
        this.permission = permission
    }

    private fun sha256(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun joinedDigests(vararg certificates: ByteArray): String {
        val digests = certificates.map { sha256(it) }
        return digests.sorted().joinToString(",")
    }

    /** Robolectric shadows SigningInfo: its public constructor gives an empty one there. */
    private fun signing(
        signers: List<Signature>,
        past: List<Signature>? = null,
    ) = SigningInfo().also { info ->
        val shadow = Shadow.extract<ShadowSigningInfo>(info)
        shadow.setSignatures(signers.toTypedArray())
        past?.let { shadow.setPastSigningCertificates(it.toTypedArray()) }
    }

    @Test
    fun summaries_exclude_self_and_put_base_first() {
        install("com.example.split", splits = arrayOf("/data/app/s/split_b.apk", "/data/app/s/split_a.apk"))
        install(context.packageName)

        val summaries = apps().summaries()

        assertTrue(summaries.none { it.packageName == context.packageName })
        val split = summaries.single { it.packageName == "com.example.split" }
        assertEquals(
            listOf("/data/app/com.example.split/base.apk", "/data/app/s/split_b.apk", "/data/app/s/split_a.apk"),
            split.apkPaths,
        )
        assertEquals(7L, split.versionCode)
        assertEquals(1_000L, split.lastUpdateTime)
    }

    @Test
    fun system_and_updated_system_flags() {
        install("com.example.user")
        install("com.example.system", flags = ApplicationInfo.FLAG_SYSTEM)
        install("com.example.updated", flags = ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)

        val system = apps().summaries().associate { it.packageName to it.system }

        assertEquals(false, system["com.example.user"])
        assertEquals(true, system["com.example.system"])
        assertEquals(true, system["com.example.updated"])
    }

    @Test
    fun granted_comes_from_requested_permissions_flags() {
        install(
            "com.example.perms",
            permissions =
                mapOf(
                    "android.permission.READ_SMS" to true,
                    "android.permission.CAMERA" to false,
                    "android.permission.INTERNET" to true, // not sensitive: ignored
                    "com.example.CUSTOM" to true,
                ),
        )

        val facts = checkNotNull(apps().facts("com.example.perms", noCaps))

        assertEquals(setOf(SensitivePermission.READ_SMS, SensitivePermission.CAMERA), facts.requested)
        assertEquals(setOf(SensitivePermission.READ_SMS), facts.granted)
        assertEquals("Label com.example.perms", facts.label)
        assertEquals("1.2", facts.versionName)
    }

    /** The files of the app are opened to read it: not when the caller already knows it for the app of now. */
    @Test
    fun what_the_app_declares_is_not_read_when_it_is_already_known() {
        val name = "com.example.known"
        install(name)
        val asked = mutableListOf<String>()

        val known =
            apps().facts(name, noCaps) {
                asked += it.packageName
                MonitoringMark.CHILD
            }

        assertEquals(MonitoringMark.CHILD, checkNotNull(known).monitoring)
        assertEquals(listOf(name), asked)
    }

    @Test
    fun declared_services_and_admin_receiver_detected() {
        val name = "com.example.caps"
        install(name) {
            services =
                arrayOf(
                    service(name, "android.permission.BIND_ACCESSIBILITY_SERVICE"),
                    service(name, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"),
                )
            receivers =
                arrayOf(
                    ActivityInfo().apply {
                        packageName = name
                        this.name = "$name.Admin"
                        permission = "android.permission.BIND_DEVICE_ADMIN"
                    },
                )
        }
        install("com.example.plain") {
            services = arrayOf(service("com.example.plain", "android.permission.BIND_JOB_SERVICE"))
        }

        val caps = checkNotNull(apps().facts(name, noCaps))
        val plain = checkNotNull(apps().facts("com.example.plain", noCaps))

        assertTrue(caps.declaresAccessibilityService)
        assertTrue(caps.declaresNotificationListener)
        assertTrue(caps.declaresDeviceAdmin)
        assertFalse(plain.declaresAccessibilityService)
        assertFalse(plain.declaresNotificationListener)
        assertFalse(plain.declaresDeviceAdmin)
    }

    @Test
    fun active_capabilities_marked_per_package() {
        install("com.example.a11y")
        install("com.example.other")
        val a11y =
            AccessibilityServiceInfo().also { info ->
                val resolve = ResolveInfo().apply { serviceInfo = service("com.example.a11y", "") }
                ReflectionHelpers.setField(info, "mResolveInfo", resolve)
            }
        shadowOf(context.getSystemService(AccessibilityManager::class.java))
            .setEnabledAccessibilityServiceList(listOf(a11y))
        shadowOf(context.getSystemService(DevicePolicyManager::class.java))
            .setActiveAdmin(ComponentName("com.example.a11y", "com.example.a11y.Admin"))
        Settings.Secure.putString(
            context.contentResolver,
            "enabled_notification_listeners",
            "com.example.a11y/com.example.a11y.Listener:com.example.x/.L",
        )
        val installed = apps()

        val caps = installed.capabilities()
        val active = checkNotNull(installed.facts("com.example.a11y", caps))
        val other = checkNotNull(installed.facts("com.example.other", caps))

        assertEquals(setOf("com.example.a11y"), caps.accessibility)
        assertEquals(setOf("com.example.a11y"), caps.deviceAdmins)
        assertEquals(setOf("com.example.a11y", "com.example.x"), caps.notificationListeners)
        assertEquals(true, active.accessibilityEnabled)
        assertEquals(true, active.deviceAdminActive)
        assertEquals(true, active.notificationListenerEnabled)
        assertEquals(false, other.accessibilityEnabled)
        assertEquals(false, other.deviceAdminActive)
        assertEquals(false, other.notificationListenerEnabled)
        // A capability set that could not be read stays unknown for every app.
        val unknown = checkNotNull(installed.facts("com.example.a11y", ActiveCapabilities(null, null, null)))
        assertNull(unknown.accessibilityEnabled)
        assertNull(unknown.deviceAdminActive)
        assertNull(unknown.notificationListenerEnabled)
    }

    @Test
    fun overlay_security_exception_is_unknown() {
        install("com.example.overlay", permissions = mapOf("android.permission.SYSTEM_ALERT_WINDOW" to false))
        install("com.example.nooverlay")

        val unreadable = apps(overlayMode = { _, _ -> throw SecurityException("not for other apps") })
        val allowed = apps(overlayMode = { _, _ -> AppOpsManager.MODE_ALLOWED })
        val ignored = apps(overlayMode = { _, _ -> AppOpsManager.MODE_IGNORED })
        val default = apps(overlayMode = { _, _ -> AppOpsManager.MODE_DEFAULT })

        assertNull(checkNotNull(unreadable.facts("com.example.overlay", noCaps)).overlayAllowed)
        assertEquals(true, checkNotNull(allowed.facts("com.example.overlay", noCaps)).overlayAllowed)
        assertEquals(false, checkNotNull(ignored.facts("com.example.overlay", noCaps)).overlayAllowed)
        // MODE_DEFAULT defers to the permission, not granted here.
        assertEquals(false, checkNotNull(default.facts("com.example.overlay", noCaps)).overlayAllowed)
        // Not requested: no overlay, and AppOps is not even asked.
        assertEquals(false, checkNotNull(unreadable.facts("com.example.nooverlay", noCaps)).overlayAllowed)
    }

    /**
     * Where AppOps will not answer about another app (Android 8 threw
     * «UPDATE_APP_OPS_STATS» from `checkOpNoThrow`; on 14+ `checkOperation` no longer asks for it, and any other
     * exception from the call is the same case), the overlay is «unknown», never «no»: the fact is null and the row's
     * reasons (ScanRows stores `RiskScorer.score(facts).reasons`) keep OVERLAY from the requested permission.
     */
    @Test
    fun overlay_unreadable_is_stored_as_unknown_never_no() {
        install("com.example.overlay", permissions = mapOf("android.permission.SYSTEM_ALERT_WINDOW" to false))
        val failures =
            listOf<() -> Int>(
                { throw SecurityException("uid 10077 does not have android.permission.UPDATE_APP_OPS_STATS.") },
                { throw IllegalStateException("system server died") },
            )
        for (failure in failures) {
            val facts = checkNotNull(apps(overlayMode = { _, _ -> failure() }).facts("com.example.overlay", noCaps))
            assertNull(facts.overlayAllowed)
            assertTrue(RiskReason.OVERLAY in RiskScorer.score(facts).reasons)
        }
        // The first says in the log what was missing (the CI counts it), in the app's own words.
        val said = ShadowLog.getLogs().filter { it.tag == "EgtKorin" && "overlay" in it.msg }.map { it.msg }
        assertEquals(1, said.count { "UPDATE_APP_OPS_STATS" in it })
        // A known «no» drops OVERLAY: MODE_IGNORED here; MODE_ERRORED, and MODE_DEFAULT with the permission not
        // granted, do too (below). On 14+ AppOps answers a package it cannot verify with MODE_DEFAULT, not a refusal.
        val refused = apps(overlayMode = { _, _ -> AppOpsManager.MODE_IGNORED }).facts("com.example.overlay", noCaps)
        assertFalse(RiskReason.OVERLAY in RiskScorer.score(checkNotNull(refused)).reasons)
    }

    /**
     * Rereview n4: only a real denial is «not allowed»: MODE_IGNORED, MODE_ERRORED (what Settings' «Mostrar sobre otras
     * apps» sets), and MODE_DEFAULT with the permission not granted. A mode the code does not take as a known answer
     * (MODE_FOREGROUND, an OEM's or a newer one) is unknown (null): asking for the overlay then counts, never a known
     * absence. This pins the mapping of the seam's value; the next test, the call that gives it.
     */
    @Test
    fun overlay_mode_only_a_real_denial_is_not_allowed() {
        install("com.example.overlay", permissions = mapOf("android.permission.SYSTEM_ALERT_WINDOW" to false))

        fun overlay(mode: Int) =
            checkNotNull(apps(overlayMode = { _, _ -> mode }).facts("com.example.overlay", noCaps))
                .overlayAllowed

        assertEquals(false, overlay(AppOpsManager.MODE_IGNORED))
        assertEquals(false, overlay(AppOpsManager.MODE_ERRORED))
        assertEquals(false, overlay(AppOpsManager.MODE_DEFAULT))
        assertNull(overlay(AppOpsManager.MODE_FOREGROUND))
        assertNull(overlay(UNKNOWN_MODE))
        val facts = checkNotNull(apps(overlayMode = { _, _ -> UNKNOWN_MODE }).facts("com.example.overlay", noCaps))
        assertTrue(RiskReason.OVERLAY in RiskScorer.score(facts).reasons)
    }

    /** The mode is read as it is set, not as it stands at that moment: MODE_FOREGROUND reaches the mapping. */
    @Test
    fun overlay_mode_is_read_as_it_is_set() {
        val name = "com.example.overlay"
        val uid = 10_321
        install(name, permissions = mapOf("android.permission.SYSTEM_ALERT_WINDOW" to false)) {
            checkNotNull(applicationInfo).uid = uid
        }
        val appOps = shadowOf(context.getSystemService(AppOpsManager::class.java))

        fun overlay(mode: Int): Boolean? {
            appOps.setMode(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, name, mode)
            return checkNotNull(AndroidInstalledApps(context).facts(name, noCaps)).overlayAllowed
        }

        assertNull(overlay(AppOpsManager.MODE_FOREGROUND))
        assertEquals(true, overlay(AppOpsManager.MODE_ALLOWED))
        assertEquals(false, overlay(AppOpsManager.MODE_IGNORED))
        assertEquals(false, overlay(AppOpsManager.MODE_ERRORED))
    }

    @Test
    fun notification_listeners_unreadable_is_unknown() {
        val unreadable = apps(secureSetting = { throw SecurityException("not readable") })
        val unset = apps(secureSetting = { null })

        assertNull(unreadable.capabilities().notificationListeners)
        assertEquals(emptySet<String>(), unset.capabilities().notificationListeners)
    }

    @Test
    fun partly_read_notification_listeners_leave_an_unnamed_app_unknown() {
        val setting = "nonsense:com.example.named/.Listener"
        val partly = apps(secureSetting = { setting })
        val whole = apps(secureSetting = { setting.substringAfter(':') + ":" })
        install("com.example.named")
        install("com.example.unnamed")

        fun AndroidInstalledApps.enabled(name: String): Boolean? {
            val facts = checkNotNull(facts(name, capabilities()))
            return facts.notificationListenerEnabled
        }
        assertEquals(true, partly.enabled("com.example.named"))
        assertNull(partly.enabled("com.example.unnamed"))
        assertEquals(false, whole.enabled("com.example.unnamed"))
    }

    /**
     * General audit A-I3: the notification listeners' setting throws, for an app that declares a listener and holds
     * SMS (M2 if it were on). The fact is unknown, never «off»: the score lists it, so the result is not complete.
     */
    @Test
    fun unreadable_notification_listeners_leave_the_risk_undetermined() {
        val name = "com.example.listener"
        addLauncher(name)
        install(name, permissions = mapOf("android.permission.READ_SMS" to true)) {
            services = arrayOf(service(name, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"))
        }
        val unreadable = apps(secureSetting = { throw SecurityException("not readable") })

        val facts = checkNotNull(unreadable.facts(name, unreadable.capabilities()))
        val risk = RiskScorer.scoreInstalled(facts)

        assertNull(facts.notificationListenerEnabled)
        assertEquals(RiskLevel.LOW, risk.level)
        assertTrue(RiskReason.NOTIFICATION_ACCESS_ACTIVE in risk.unknown)
        val scan = NativeScan(true, listOf(FileScan("a".repeat(64), 1, false, null)), emptyList(), emptyList())
        assertEquals(ScanStatus.PARTIAL, Verdicts.decide(scan, risk, null, true).first)
    }

    @Test
    fun known_store_installers_are_known_origin() {
        // The store is a system app (an updated one counts too) and the system recorded it as the initiator.
        install(PLAY, flags = ApplicationInfo.FLAG_SYSTEM)
        install(GALAXY, flags = ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)
        install("com.example.play")
        pm.setInstallSourceInfo("com.example.play", PLAY, PLAY)
        install("com.example.galaxy")
        pm.setInstallSourceInfo("com.example.galaxy", GALAXY, GALAXY)

        val facts = checkNotNull(apps().facts("com.example.play", noCaps))
        val galaxy = checkNotNull(apps().facts("com.example.galaxy", noCaps))

        assertEquals(PLAY, facts.installerPackage)
        assertEquals(InstallOrigin.KNOWN_STORE, facts.origin)
        assertEquals(InstallOrigin.KNOWN_STORE, galaxy.origin)
    }

    @Test
    fun store_name_of_a_package_not_installed_or_not_system_is_unknown() {
        // A dropper named like a store that is not on the phone (CRY-016, way 2), and one that is an ordinary app.
        install("com.example.dropped")
        pm.setInstallSourceInfo("com.example.dropped", PLAY, PLAY)
        install(GALAXY)
        install("com.example.fake")
        pm.setInstallSourceInfo("com.example.fake", GALAXY, GALAXY)

        val dropped = checkNotNull(apps().facts("com.example.dropped", noCaps))
        val fake = checkNotNull(apps().facts("com.example.fake", noCaps))

        assertEquals(InstallOrigin.UNKNOWN, dropped.origin)
        assertEquals(PLAY, dropped.installerPackage) // the name is still what Android recorded
        assertEquals(InstallOrigin.UNKNOWN, fake.origin)
    }

    @Test
    fun copied_installer_extra_is_unknown() {
        // CRY-016, way 1: the system installer installed it, carrying Play's name; Play is a system app.
        install(PLAY, flags = ApplicationInfo.FLAG_SYSTEM)
        install("com.example.copied")
        pm.setInstallSourceInfo("com.example.copied", "com.google.android.packageinstaller", PLAY)
        install("com.example.shell") // way 3: `pm install -i com.android.vending`
        pm.setInstallSourceInfo("com.example.shell", "com.android.shell", PLAY)

        assertEquals(InstallOrigin.UNKNOWN, checkNotNull(apps().facts("com.example.copied", noCaps)).origin)
        assertEquals(InstallOrigin.UNKNOWN, checkNotNull(apps().facts("com.example.shell", noCaps)).origin)
    }

    @Test
    fun pinned_store_signer_is_read_from_the_install_source() {
        // F-Droid is an ordinary app here; the system recorded its signing certificate when it installed the app.
        install(FDROID)
        val fdroid = Signature(FDROID_CERTIFICATE)
        val other = Signature(byteArrayOf(7))
        val sources =
            mapOf(
                "com.example.pinned" to signing(listOf(fdroid)),
                "com.example.rotated" to signing(listOf(other), past = listOf(fdroid, other)), // rotated away from it
                "com.example.other" to signing(listOf(other)),
                "com.example.several" to signing(listOf(fdroid, other)),
            )
        for ((name, signer) in sources) {
            install(name)
            pm.setInstallSourceInfo(name, FDROID, signer, null, FDROID, null, 0)
        }

        val origin = sources.keys.associateWith { checkNotNull(apps().facts(it, noCaps)).origin }

        assertEquals(InstallOrigin.KNOWN_STORE, origin["com.example.pinned"])
        assertEquals(InstallOrigin.KNOWN_STORE, origin["com.example.rotated"])
        assertEquals(InstallOrigin.UNKNOWN, origin["com.example.other"])
        assertEquals(InstallOrigin.UNKNOWN, origin["com.example.several"])
    }

    @Test
    @Config(shadows = [FailingInstallerFlags::class])
    fun failed_installer_flags_read_is_unreadable_origin() {
        install(PLAY, flags = ApplicationInfo.FLAG_SYSTEM)
        install("com.example.play")
        pm.setInstallSourceInfo("com.example.play", PLAY, PLAY)
        install("com.example.sideloaded")
        pm.setInstallSourceInfo("com.example.sideloaded", "com.android.chrome", "com.android.chrome")

        val play = checkNotNull(apps().facts("com.example.play", noCaps))
        val sideloaded = checkNotNull(apps().facts("com.example.sideloaded", noCaps))

        assertEquals(InstallOrigin.UNREADABLE, play.origin)
        assertEquals(PLAY, play.installerPackage)
        assertEquals(InstallOrigin.UNKNOWN, sideloaded.origin) // not a store: its flags do not matter
    }

    @Test
    fun null_and_package_installer_are_unknown_origin() {
        install("com.example.sideloaded")
        pm.setInstallSourceInfo("com.example.sideloaded", "com.android.chrome", "com.google.android.packageinstaller")
        install("com.example.adb")
        pm.setInstallSourceInfo("com.example.adb", null, null) // read fine: no installer recorded

        val sideloaded = checkNotNull(apps().facts("com.example.sideloaded", noCaps))
        val adb = checkNotNull(apps().facts("com.example.adb", noCaps))

        assertEquals(InstallOrigin.UNKNOWN, sideloaded.origin)
        assertEquals("com.google.android.packageinstaller", sideloaded.installerPackage)
        assertEquals(InstallOrigin.UNKNOWN, adb.origin)
        assertNull(adb.installerPackage)
    }

    @Test
    fun failed_installer_read_is_unreadable_origin() {
        // Robolectric's getInstallSourceInfo throws NameNotFoundException when no install source was recorded.
        install("com.example.noinstallsource")
        install("com.example.sysnoinstallsource", flags = ApplicationInfo.FLAG_SYSTEM)

        val facts = checkNotNull(apps().facts("com.example.noinstallsource", noCaps))
        val system = checkNotNull(apps().facts("com.example.sysnoinstallsource", noCaps))

        assertEquals(InstallOrigin.UNREADABLE, facts.origin)
        assertNull(facts.installerPackage)
        assertEquals(InstallOrigin.KNOWN_STORE, system.origin) // a factory app stays the device maker's
    }

    @Test
    fun system_app_origin_is_known_store() {
        install("com.example.factory", flags = ApplicationInfo.FLAG_SYSTEM)
        install("com.example.updatedfactory", flags = ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)
        pm.setInstallSourceInfo("com.example.updatedfactory", null, "com.google.android.packageinstaller")

        assertEquals(InstallOrigin.KNOWN_STORE, checkNotNull(apps().facts("com.example.factory", noCaps)).origin)
        assertEquals(InstallOrigin.KNOWN_STORE, checkNotNull(apps().facts("com.example.updatedfactory", noCaps)).origin)
    }

    @Test
    fun hidden_from_launcher_only_for_non_system() {
        install("com.example.visible")
        addLauncher("com.example.visible")
        install("com.example.hidden")
        install("com.example.sysnolauncher", flags = ApplicationInfo.FLAG_SYSTEM)

        assertEquals(false, checkNotNull(apps().facts("com.example.visible", noCaps)).hiddenFromLauncher)
        assertEquals(true, checkNotNull(apps().facts("com.example.hidden", noCaps)).hiddenFromLauncher)
        assertEquals(false, checkNotNull(apps().facts("com.example.sysnolauncher", noCaps)).hiddenFromLauncher)
    }

    @Test
    fun signing_digest_survives_key_rotation() {
        val original = Signature(byteArrayOf(1, 2, 3))
        val rotated = Signature(byteArrayOf(4, 5, 6))
        install("com.example.v1") { signingInfo = signing(listOf(original)) }
        install("com.example.v2") { signingInfo = signing(listOf(rotated), past = listOf(original, rotated)) }
        val other = Signature(byteArrayOf(7))
        install("com.example.multi") { signingInfo = signing(listOf(rotated, other)) }

        val v1 = checkNotNull(apps().facts("com.example.v1", noCaps)).signingDigest
        val v2 = checkNotNull(apps().facts("com.example.v2", noCaps)).signingDigest
        val multi = checkNotNull(apps().facts("com.example.multi", noCaps)).signingDigest

        assertEquals(sha256(byteArrayOf(1, 2, 3)), v1)
        assertEquals(v1, v2)
        assertEquals(joinedDigests(byteArrayOf(4, 5, 6), byteArrayOf(7)), multi)
        assertNotEquals(v1, multi)
    }

    @Test
    fun removed_package_facts_is_null() {
        assertNull(apps().facts("com.example.gone", noCaps))
    }

    @Test
    fun changed_since_null_means_nothing_changed() {
        pm.addChangedPackage(0, "com.example.new") // Robolectric: changed at exactly that sequence
        pm.addChangedPackage(0, context.packageName)
        val installed = apps()

        val changed = checkNotNull(installed.changedSince(0))

        assertEquals(listOf("com.example.new"), changed.names)
        assertTrue(changed.sequence > 0)
        assertNull(installed.changedSince(changed.sequence)) // nothing newer: no reconcile needed
    }

    @Test
    @Config(shadows = [FailingChangedPackages::class])
    fun changed_packages_read_failure_propagates() {
        try {
            apps().changedSince(0)
            fail("a failed read must not look like \"nothing changed\"")
        } catch (e: SecurityException) {
            assertEquals("no access", e.message)
        }
    }

    /** What is kept of an app is deleted for one of these answers only: they are never taken for one another. */
    @Test
    @Config(shadows = [OneAppAsked::class])
    fun an_app_that_is_known_one_that_is_not_and_a_failed_read_are_three_answers() {
        install("com.example.installed")
        assertEquals(true, apps().isKnown("com.example.installed"))
        assertEquals("archived or hidden", true, apps().isKnown(OneAppAsked.KEPT))
        assertEquals(false, apps().isKnown("com.example.never"))
        ShadowLog.clear()
        assertNull(apps().isKnown(OneAppAsked.REFUSED))
        val said = ShadowLog.getLogs().joinToString { it.msg + it.throwable?.stackTraceToString().orEmpty() }
        assertTrue(said, "one app unreadable" in said)
        assertFalse(said, OneAppAsked.REFUSED in said)
    }

    @Test
    fun boot_count_is_read_or_unknown() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, 4)
        assertEquals(4, apps().bootCount())
        // Not a number (Settings.Global.getInt throws SettingNotFoundException): unknown, never 0.
        Settings.Global.putString(context.contentResolver, Settings.Global.BOOT_COUNT, "not a number")
        assertNull(apps().bootCount())
    }

    @Test
    @Config(shadows = [FailingAccessibilityManager::class])
    fun failing_accessibility_read_is_unknown() {
        val caps = apps().capabilities()

        assertNull(caps.accessibilityOf("com.example.a"))
        assertEquals(emptySet<String>(), caps.deviceAdmins)
    }

    /** The services Android has bound, as the accessibility manager lists them. */
    private fun bind(vararg names: String) {
        val bound =
            names.map { name ->
                AccessibilityServiceInfo().also { info ->
                    val resolve = ResolveInfo().apply { serviceInfo = service(name, "") }
                    ReflectionHelpers.setField(info, "mResolveInfo", resolve)
                }
            }
        shadowOf(context.getSystemService(AccessibilityManager::class.java)).setEnabledAccessibilityServiceList(bound)
    }

    @Test
    fun a_bound_service_of_an_unknown_package_leaves_an_unnamed_app_unknown() {
        val manager = shadowOf(context.getSystemService(AccessibilityManager::class.java))
        manager.setEnabledAccessibilityServiceList(listOf(AccessibilityServiceInfo()))
        assertNull(accessibilityWith { "" })
        assertEquals("named by the other source", true, accessibilityWith { "$A11Y/.Svc" })
    }

    /** What the facts of [A11Y] say with the accessibility setting read by [setting]. */
    private fun accessibilityWith(setting: () -> String?): Boolean? {
        install(A11Y)
        val installed =
            apps(secureSetting = { if (it == Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) setting() else null })
        return checkNotNull(installed.facts(A11Y, installed.capabilities())).accessibilityEnabled
    }

    @Test
    fun service_switched_on_and_not_bound_is_enabled() {
        bind()
        assertEquals(true, accessibilityWith { "com.example.x/.S:$A11Y/$A11Y.Svc" })
    }

    @Test
    fun bound_service_missing_from_the_setting_is_enabled() {
        bind(A11Y)
        assertEquals(true, accessibilityWith { "" })
    }

    @Test
    @Config(shadows = [FailingAccessibilityManager::class])
    fun one_source_failing_leaves_an_unnamed_app_unknown() {
        assertNull(accessibilityWith { "com.example.x/.S" })
    }

    @Test
    fun one_source_failing_leaves_an_unnamed_app_unknown_when_it_is_the_setting() {
        bind("com.example.x")
        assertNull("refused", accessibilityWith { throw SecurityException("no access") })
        assertNull("not a list of components", accessibilityWith { "com.example.x/.S:nonsense" })
    }

    @Test
    @Config(shadows = [FailingAccessibilityManager::class])
    fun one_source_failing_keeps_a_named_app_enabled() {
        assertEquals(true, accessibilityWith { "$A11Y/.Svc" })
        assertEquals("beside an entry that is not one", true, accessibilityWith { "nonsense:$A11Y/.Svc" })
    }

    @Test
    @Config(shadows = [FailingAccessibilityManager::class])
    fun both_sources_failing_leave_every_app_unknown() {
        assertNull(accessibilityWith { throw SecurityException("no access") })
        assertNull(apps(secureSetting = { throw SecurityException("no access") }).capabilities().accessibility)
    }

    @Test
    fun both_read_and_unnamed_is_off() {
        bind()
        assertEquals("never set", false, accessibilityWith { null })
        assertEquals("another app", false, accessibilityWith { "com.example.x/.S:" })
    }

    @Test
    @Config(shadows = [FailingDevicePolicyManager::class])
    fun failing_device_admin_read_is_unknown() {
        val caps = apps().capabilities()

        assertNull(caps.deviceAdmins)
        assertEquals(emptySet<String>(), caps.accessibility)
    }

    @Test
    @Config(shadows = [FailingLabel::class])
    fun failing_label_read_falls_back_to_the_package_name() {
        install("com.example.nolabel") {
            applicationInfo!!.nonLocalizedLabel = null
            applicationInfo!!.labelRes = LABEL_RES
        }

        assertEquals("com.example.nolabel", checkNotNull(apps().facts("com.example.nolabel", noCaps)).label)
    }

    private companion object {
        const val A11Y = "com.example.a11y"
        const val LABEL_RES = 0x7f0e0001
        const val PLAY = "com.android.vending"
        const val GALAXY = "com.sec.android.app.samsungapps"
        const val FDROID = "org.fdroid.fdroid"

        /**
         * The F-Droid client's APK signing certificate (DER), copied from the PEM that f-droid.org publishes in
         * «Release Channels and Signing Keys»; its SHA-256 is the pin of `KnownStores.SIGNERS` (docs/android.md).
         */
        val FDROID_CERTIFICATE: ByteArray =
            Base64.getDecoder().decode(
                "MIIDXjCCAkagAwIBAgIETEnNADANBgkqhkiG9w0BAQUFADBxMQswCQYDVQQGEwJVSzEQMA4GA1UE" +
                    "CBMHVW5rbm93bjERMA8GA1UEBxMIV2V0aGVyYnkxEDAOBgNVBAoTB1Vua25vd24xEDAOBgNVBAsT" +
                    "B1Vua25vd24xGTAXBgNVBAMTEENpYXJhbiBHdWx0bmlla3MwHhcNMTAwNzIzMTcxMDI0WhcNMzcx" +
                    "MjA4MTcxMDI0WjBxMQswCQYDVQQGEwJVSzEQMA4GA1UECBMHVW5rbm93bjERMA8GA1UEBxMIV2V0" +
                    "aGVyYnkxEDAOBgNVBAoTB1Vua25vd24xEDAOBgNVBAsTB1Vua25vd24xGTAXBgNVBAMTEENpYXJh" +
                    "biBHdWx0bmlla3MwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCW0HXkfAFOeCLIn9Z/" +
                    "eV0jID4qiEP1O6Tmsb9fL9DiJZOCZ8/K5/v0/lljRq+69AcP25H2b7zfI0ij2SQwUCgk+AUXsVb6" +
                    "sAgJvcjmMb+pr9QtkEWrX9bSjZ4UCvwTAJF7GbfGxN9KSUzx98tKY8gNc0Jl1zWvnk8JRV9CeqZa" +
                    "U1Y/h7M2yiwZ0kT8u6YXugsZ5W7TSv4LJTq5Hi/bEnHxuePDIyAn7YhioRLwcG4jTPI2kUuTm8+V" +
                    "mCHssqbBgFfgcN40KARtlLF14dib15XlNUmaCR9bxlp51Tmo1DiR7FBAWKyyjAg5O1cYtXYAohHo" +
                    "A/SmNOXFfyW5uMRCLG/ZAgMBAAEwDQYJKoZIhvcNAQEFBQADggEBAAjk72memAdnf/VnU9pz77I5" +
                    "DVriwX5NtpHV33p7YPwHGuUJxUFL59XadN8oEeg9NmjEoLGryEufp9lrTN8wu6aFF60qk+IzsEKX" +
                    "KsBVOkgByevge/V+vpo7PW1mOWUmDlDzuPRtsFMXYeYDQKK93DQmCYOX/aVARKF+UkRUn5hptGDK" +
                    "Xm4ha29qLbBYC0gMoq/m7GtG7trPpKpFA4gJ7ODFl4ZT1shfZ45/WiFW0b7dgRd1HmSksNzRQPME" +
                    "CwIYIajZOu2NAbo222yCNyIR/tcU2aMmBwOM39VlvVKf/GNyEqqiwiTvIrYD7M77W/HghcGR1LJP" +
                    "50KxerP1XU5vBe8=",
            )
    }
}

/** An accessibility manager that refuses to list the enabled services. */
@Implements(AccessibilityManager::class)
class FailingAccessibilityManager : ShadowAccessibilityManager() {
    @Implementation
    override fun getEnabledAccessibilityServiceList(feedbackTypeFlags: Int): List<AccessibilityServiceInfo> =
        throw SecurityException("accessibility manager refused")
}

/** A device policy manager that refuses to list the active admins. */
@Implements(DevicePolicyManager::class)
class FailingDevicePolicyManager : ShadowDevicePolicyManager() {
    @Implementation
    override fun getActiveAdmins(): List<ComponentName>? = throw SecurityException("no access")
}

/** A package manager whose label resources cannot be read. */
@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class FailingLabel : ShadowApplicationPackageManager() {
    @Implementation
    override fun getText(
        packageName: String?,
        resid: Int,
        appInfo: ApplicationInfo?,
    ): CharSequence? = throw UnsupportedOperationException("resources unreadable")
}

/** `getChangedPackages` that fails, as a package manager that dies or refuses would. */
@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class FailingChangedPackages : ShadowApplicationPackageManager() {
    @Implementation
    override fun getChangedPackages(sequenceNumber: Int): Any? = throw SecurityException("no access")
}

/** A package manager that refuses to tell about Google Play's own package (its flags cannot be read). */
@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class FailingInstallerFlags : ShadowApplicationPackageManager() {
    @Implementation
    override fun getApplicationInfo(
        packageName: String,
        flags: Int,
    ): ApplicationInfo {
        refuseForPlay(packageName)
        return super.getApplicationInfo(packageName, flags)
    }

    @Implementation
    override fun getApplicationInfo(
        packageName: String,
        flags: Any,
    ): ApplicationInfo {
        refuseForPlay(packageName)
        return super.getApplicationInfo(packageName, flags)
    }

    private fun refuseForPlay(packageName: String) {
        if (packageName == "com.android.vending") throw SecurityException("no access")
    }
}

/** Android asked for one app: [KEPT] is only known with the uninstalled ones asked for too, and [REFUSED] fails. */
@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class OneAppAsked : ShadowApplicationPackageManager() {
    @Implementation
    override fun getPackageInfo(
        packageName: String,
        flags: Any,
    ): PackageInfo {
        val asked = (flags as PackageManager.PackageInfoFlags).value
        if (packageName == REFUSED) throw SecurityException("no access to $packageName")
        if (packageName == KEPT && asked and PackageManager.MATCH_UNINSTALLED_PACKAGES.toLong() != 0L) {
            return PackageInfo().also { it.packageName = packageName }
        }
        return super.getPackageInfo(packageName, flags)
    }

    companion object {
        const val KEPT = "com.example.kept"
        const val REFUSED = "com.example.refused"
    }
}

/** A mode AppOps does not define (an OEM's, or a newer version's). */
private const val UNKNOWN_MODE = 99
