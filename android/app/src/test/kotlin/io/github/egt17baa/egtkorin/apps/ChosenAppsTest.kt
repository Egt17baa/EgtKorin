// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.app.role.RoleManager
import android.content.ComponentName
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.os.Bundle
import android.view.autofill.AutofillManager
import android.view.inputmethod.InputMethodInfo
import android.view.inputmethod.InputMethodManager
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowAutofillManager
import org.robolectric.shadows.ShadowInputMethodManager
import org.robolectric.shadows.ShadowRoleManager
import org.robolectric.shadows.ShadowSigningInfo
import org.robolectric.shadows.ShadowTelephony
import java.io.Serializable

/** The apps chosen for a role of the phone, what an app declares, and where it came from ([AndroidInstalledApps]). */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [35],
    shadows = [ChoiceRoles::class, ChoiceKeyboard::class, ChoiceAutofill::class, RealAppResources::class],
)
class ChosenAppsTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val context: Application = RuntimeEnvironment.getApplication()
    private val pm = shadowOf(context.packageManager)
    private val apps = AndroidInstalledApps(context)

    @After
    fun reset() {
        Choices.smsRole = true
        Choices.keyboard = null
        Choices.autofill = null
        Choices.failing = null
        Choices.failure = Choices.noAccess
        ShadowTelephony.ShadowSms.setDefaultSmsPackage(null)
    }

    private fun install(
        name: String,
        flags: Int = 0,
        configure: PackageInfo.() -> Unit = {},
    ) {
        val info =
            PackageInfo().apply {
                packageName = name
                applicationInfo =
                    ApplicationInfo().apply {
                        packageName = name
                        this.flags = flags
                        sourceDir = "/data/app/$name/base.apk"
                        nonLocalizedLabel = name
                    }
                configure()
            }
        pm.installPackage(info)
    }

    private fun PackageInfo.services(vararg permissions: String) {
        val app = packageName
        services =
            permissions
                .map { bind ->
                    ServiceInfo().apply {
                        packageName = app
                        name = "$app.$bind"
                        permission = "android.permission.$bind"
                    }
                }.toTypedArray()
    }

    private fun PackageInfo.mark(value: String) {
        applicationInfo!!.publicSourceDir = plainApk
        applicationInfo!!.metaData = Bundle().apply { putString("isMonitoringTool", value) }
    }

    /** Of the app [NAME], which declares nothing in its manifest. */
    private val plainApk by lazy { CompiledManifests.apk(folder.newFile(), CompiledManifests.bytes("plain")) }

    private fun facts(name: String): AppFacts = checkNotNull(apps.facts(name, apps.capabilities()))

    @Test
    fun default_sms_app_is_read() {
        install(NAME)
        install(OTHER)
        ShadowTelephony.ShadowSms.setDefaultSmsPackage(NAME)

        assertEquals(Choice(true, NAME), apps.capabilities().smsApp)
        assertEquals(true, facts(NAME).defaultSmsApp)
        assertEquals(false, facts(OTHER).defaultSmsApp)
    }

    @Test
    fun no_sms_role_is_nobody_and_a_null_answer_is_unknown() {
        install(NAME)
        assertEquals(Choice.UNREAD, apps.capabilities().smsApp)
        assertNull(facts(NAME).defaultSmsApp)

        Choices.smsRole = false
        assertEquals(Choice.NOBODY, apps.capabilities().smsApp)
        assertEquals(false, facts(NAME).defaultSmsApp)
    }

    @Test
    fun chosen_keyboard_and_autofill_are_read() {
        install(NAME)
        install(OTHER)
        Choices.keyboard = NAME
        Choices.autofill = OTHER

        assertEquals(true to false, facts(NAME).run { keyboardSelected to autofillSelected })
        assertEquals(false to true, facts(OTHER).run { keyboardSelected to autofillSelected })
    }

    @Test
    fun null_keyboard_or_autofill_is_unknown_never_not_chosen() {
        install(NAME)
        assertEquals(Choice.UNREAD, apps.capabilities().keyboard)
        assertEquals(Choice.UNREAD, apps.capabilities().autofill)
        assertNull(facts(NAME).keyboardSelected)
        assertNull(facts(NAME).autofillSelected)
    }

    @Test
    fun vpn_keyboard_and_autofill_services_are_declared_by_their_permission() {
        fun declared(name: String) = facts(name).run { listOf(declaresVpn, declaresKeyboard, declaresAutofill) }
        install("com.example.none") { services("BIND_JOB_SERVICE") }
        install("com.example.vpn") { services("BIND_VPN_SERVICE") }
        install("com.example.keyboard") { services("BIND_INPUT_METHOD") }
        install("com.example.autofill") { services("BIND_AUTOFILL_SERVICE") }
        install("com.example.oldautofill") { services("BIND_AUTOFILL") }

        assertEquals(listOf(false, false, false), declared("com.example.none"))
        assertEquals(listOf(true, false, false), declared("com.example.vpn"))
        assertEquals(listOf(false, true, false), declared("com.example.keyboard"))
        assertEquals(listOf(false, false, true), declared("com.example.autofill"))
        assertEquals("its first name", listOf(false, false, true), declared("com.example.oldautofill"))
    }

    @Test
    fun monitoring_mark_has_one_value_per_kind() {
        val marks =
            mapOf(
                "child_monitoring" to MonitoringMark.CHILD,
                "enterprise_management" to MonitoringMark.ENTERPRISE,
                "other" to MonitoringMark.OTHER,
                "x" to MonitoringMark.OTHER,
                "Child_Monitoring" to MonitoringMark.OTHER,
                "child_monitoring " to MonitoringMark.OTHER,
            )
        for ((text, mark) in marks) {
            install(NAME) { mark(text) }
            assertEquals(text, mark, facts(NAME).monitoring)
        }
        install("com.example.flag") {
            applicationInfo!!.metaData = Bundle().apply { putBoolean("isMonitoringTool", true) }
        }
        assertEquals("not a text", MonitoringMark.OTHER, facts("com.example.flag").monitoring)
        val absent =
            mapOf(
                "another key" to Bundle().apply { putString("com.example.key", "child_monitoring") },
                "empty" to Bundle().apply { putString("isMonitoringTool", "") },
                "no metadata" to null,
            )
        for ((case, metaData) in absent) {
            install(NAME) {
                applicationInfo!!.publicSourceDir = plainApk
                applicationInfo!!.metaData = metaData
            }
            assertEquals(case, MonitoringMark.NONE, facts(NAME).monitoring)
        }
    }

    /** As on a phone: Android leaves the metadata out of an answer that was not asked for it (Robolectric does not). */
    @Test
    @Config(shadows = [MetadataApart::class])
    fun the_metadata_is_asked_for_apart_and_its_failure_leaves_only_the_mark_unknown() {
        install(NAME) { mark("child_monitoring") }
        val whole = facts(NAME)
        assertEquals(MonitoringMark.CHILD, whole.monitoring)
        Choices.failing = "metadata"
        assertEquals(whole.copy(monitoring = null), facts(NAME))
    }

    @Test
    fun only_google_play_checked_as_a_store_is_google_play() {
        install(PLAY, flags = ApplicationInfo.FLAG_SYSTEM)
        install(MAKER, flags = ApplicationInfo.FLAG_SYSTEM)
        install(NAME)

        fun from(
            initiator: String?,
            installer: String?,
        ): Boolean? {
            pm.setInstallSourceInfo(NAME, initiator, installer)
            return facts(NAME).fromGooglePlay
        }
        assertEquals(true, from(PLAY, PLAY))
        assertEquals("a maker's store", false, from(MAKER, MAKER))
        assertEquals("F-Droid, not checked", false, from(FDROID, FDROID))
        assertEquals("another initiator", false, from("com.example.dropper", PLAY))
        assertEquals("adb", false, from("com.android.shell", null))
        val signer = signing(Signature(byteArrayOf(7)))
        pm.setInstallSourceInfo(NAME, PLAY, signer, null, PLAY, null, 0)
        assertEquals("the signer does not matter for a system store", true, facts(NAME).fromGooglePlay)

        install("com.example.unread") // no install source recorded: Robolectric's read throws
        assertNull(facts("com.example.unread").fromGooglePlay)
        install("com.example.factory", flags = ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)
        pm.setInstallSourceInfo("com.example.factory", PLAY, PLAY)
        assertEquals("a system app", false, facts("com.example.factory").fromGooglePlay)
    }

    private fun signing(vararg signers: Signature?) =
        SigningInfo().also {
            @Suppress("UNCHECKED_CAST") // A null signer makes the read of the signers fail.
            Shadow.extract<ShadowSigningInfo>(it).setSignatures(signers as Array<Signature>)
        }

    /** Every new fact true, and each of its reads failing in turn: that fact is unknown, the rest is as it was. */
    @Test
    fun each_new_read_that_fails_is_unknown_and_the_rest_stay() {
        install(PLAY, flags = ApplicationInfo.FLAG_SYSTEM)
        install(NAME) {
            services("BIND_VPN_SERVICE", "BIND_INPUT_METHOD", "BIND_AUTOFILL_SERVICE")
            mark("child_monitoring")
            signingInfo = signing(Signature(byteArrayOf(1)))
        }
        pm.setInstallSourceInfo(NAME, PLAY, PLAY)
        ShadowTelephony.ShadowSms.setDefaultSmsPackage(NAME)
        Choices.keyboard = NAME
        Choices.autofill = NAME
        val whole = facts(NAME)
        val said = with(whole) { listOf(defaultSmsApp, keyboardSelected, autofillSelected, fromGooglePlay) }
        assertEquals(listOf(true, true, true, true), said)
        assertEquals(MonitoringMark.CHILD, whole.monitoring)
        assertEquals(1, whole.pairValues?.size)
        assertEquals(whole.pairValues, apps.pairValues(NAME))

        fun failing(what: String): AppFacts {
            Choices.failing = what
            return facts(NAME).also { Choices.failing = null }
        }
        assertEquals(whole.copy(defaultSmsApp = null), failing("sms"))
        assertEquals(whole.copy(keyboardSelected = null), failing("keyboard"))
        assertEquals(whole.copy(autofillSelected = null), failing("autofill"))

        fun changed(change: PackageInfo.() -> Unit): AppFacts {
            val info = pm.getInternalMutablePackageInfo(NAME)
            val mark = info.applicationInfo!!.metaData
            val signers = info.signingInfo
            info.change()
            return facts(NAME).also {
                info.applicationInfo!!.metaData = mark
                info.signingInfo = signers
            }
        }
        val unreadableMark = Bundle().apply { putSerializable("isMonitoringTool", Unreadable()) }
        assertEquals(whole.copy(monitoring = null), changed { applicationInfo!!.metaData = unreadableMark })
        val unsigned = whole.copy(signingDigest = null, pairValues = null)
        assertEquals(unsigned, changed { signingInfo = signing(null) })
        assertEquals("no signing data", unsigned, changed { signingInfo = null })
        assertEquals(whole, facts(NAME))
    }

    /** Not an exception: uncaught, it would take with it every fact of the app, and the rest of the pass. */
    @Test
    @Config(shadows = [LabelInResources::class])
    fun a_read_that_runs_out_of_memory_loses_that_fact_alone() {
        install(NAME) {
            mark("child_monitoring")
            applicationInfo!!.nonLocalizedLabel = null
            applicationInfo!!.labelRes = 1
        }
        ShadowTelephony.ShadowSms.setDefaultSmsPackage(NAME)
        Choices.keyboard = NAME
        val whole = facts(NAME)
        assertEquals(MonitoringMark.CHILD, whole.monitoring)
        assertEquals("Label", whole.label)

        fun failing(what: String): AppFacts {
            Choices.failing = what
            return facts(NAME).also { Choices.failing = null }
        }
        Choices.failure = { OutOfMemoryError("no memory") }
        assertEquals(whole.copy(defaultSmsApp = null), failing("sms"))
        assertEquals(whole.copy(keyboardSelected = null), failing("keyboard"))
        val info = checkNotNull(pm.getInternalMutablePackageInfo(NAME).applicationInfo)
        assertEquals("the label", whole.copy(label = NAME), failing("label"))
        info.metaData = Bundle().apply { putSerializable("isMonitoringTool", Unreadable()) }
        assertEquals("the mark", whole.copy(monitoring = null), facts(NAME))
    }

    @Test
    fun pair_values_of_an_app_that_is_gone_are_unknown() {
        assertNull(apps.pairValues("com.example.gone"))
        install("android") { signingInfo = signing(Signature(byteArrayOf(1))) }
        assertTrue(checkNotNull(apps.pairValues("android")).isEmpty())
    }

    private companion object {
        const val NAME = CompiledManifests.NAME
        const val OTHER = "com.example.other"
        const val PLAY = "com.android.vending"
        const val MAKER = "com.sec.android.app.samsungapps"
        const val FDROID = "org.fdroid.fdroid"
    }
}

/** What the phone answers, and which question it refuses. */
private object Choices {
    var smsRole = true
    var keyboard: String? = null
    var autofill: String? = null
    var failing: String? = null

    val noAccess: () -> Throwable = { SecurityException("no access") }
    var failure = noAccess

    fun refuse(what: String) {
        if (failing == what) throw failure()
    }
}

/** A value whose text cannot be had. */
private class Unreadable : Serializable {
    @Suppress("ExceptionRaisedInUnexpectedLocation") // The failing read is the point.
    override fun toString(): String = throw Choices.failure()

    private companion object {
        const val serialVersionUID = 1L
    }
}

@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class LabelInResources : RealAppResources() {
    @Implementation
    override fun getText(
        packageName: String,
        resource: Int,
        app: ApplicationInfo?,
    ): CharSequence {
        Choices.refuse("label")
        return "Label"
    }
}

@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class MetadataApart : RealAppResources() {
    /** Too big an answer when it carries the metadata of the whole package. */
    @Implementation
    override fun getPackageInfo(
        packageName: String,
        flags: Any,
    ): PackageInfo {
        val asked = (flags as PackageManager.PackageInfoFlags).value and PackageManager.GET_META_DATA.toLong() != 0L
        check(!asked) { "too big" }
        return super.getPackageInfo(packageName, flags)
    }

    @Implementation
    override fun getApplicationInfo(
        packageName: String,
        flags: Any,
    ): ApplicationInfo {
        val asked = (flags as PackageManager.ApplicationInfoFlags).value and PackageManager.GET_META_DATA.toLong() != 0L
        if (asked) Choices.refuse("metadata")
        return ApplicationInfo(super.getApplicationInfo(packageName, flags)).also { if (!asked) it.metaData = null }
    }
}

@Implements(RoleManager::class)
class ChoiceRoles : ShadowRoleManager() {
    @Implementation
    override fun isRoleAvailable(roleName: String): Boolean {
        Choices.refuse("sms")
        return roleName == RoleManager.ROLE_SMS && Choices.smsRole
    }
}

@Implements(InputMethodManager::class)
class ChoiceKeyboard : ShadowInputMethodManager() {
    @Implementation
    fun getCurrentInputMethodInfo(): InputMethodInfo? {
        Choices.refuse("keyboard")
        return Choices.keyboard?.let { InputMethodInfo(it, "$it.Ime", "Keyboard", null) }
    }
}

@Implements(AutofillManager::class)
class ChoiceAutofill : ShadowAutofillManager() {
    @Implementation
    override fun getAutofillServiceComponentName(): ComponentName? {
        Choices.refuse("autofill")
        return Choices.autofill?.let { ComponentName(it, "$it.Autofill") }
    }
}
