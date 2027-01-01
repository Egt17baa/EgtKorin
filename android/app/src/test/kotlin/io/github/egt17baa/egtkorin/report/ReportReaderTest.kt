// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.accounts.Account
import android.accounts.AccountManager
import android.app.Application
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.BuildConfig
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.FakeApps
import io.github.egt17baa.egtkorin.apps.InstallOrigin
import io.github.egt17baa.egtkorin.apps.InstalledApps
import io.github.egt17baa.egtkorin.apps.appFacts
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.security.MessageDigest

/** What the report reads of an app, all of it when it is asked for. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ReportReaderTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val apps = FakeApps()
    private var now = 1_000L
    private var granted: (String) -> Granted? = { Granted(listOf("android.permission.CAMERA"), emptyList()) }
    private val reader = ReportReader(apps, { granted(it) }, { now })
    private val certificate = "ab".repeat(32)

    private fun apk(
        name: String,
        content: String,
    ): String = File(tmp.root, name).apply { writeText(content) }.path

    private fun sha(content: String) =
        MessageDigest.getInstance("SHA-256").digest(content.toByteArray()).joinToString("") { "%02x".format(it) }

    /** Everything read, and nothing on. */
    private fun facts(
        paths: List<String>,
        version: Long = 1,
    ): AppFacts {
        val made = appFacts(APP, version, paths = paths, signing = certificate, firstInstall = 5)
        return made.copy(overlayAllowed = false)
    }

    private fun versionNow(): Long = with(apps.installed.getValue(APP)) { summary.versionCode }

    private fun read() = runBlocking { reader.read(APP) }

    @Test
    fun everything_is_read_now_not_from_the_row() {
        val base = apk("base.apk", "one")
        apps.install(facts(listOf(base, apk("split_es.apk", "split"))))
        val first = read()!!
        assertEquals(Read.Value("Label $APP"), first.label)
        assertEquals(APP, first.packageName)
        assertEquals(Read.Value(1L), first.versionCode)
        assertEquals(Read.Value("v1"), first.versionName)
        assertEquals(
            Read.Value(
                listOf(
                    ReportFileHash("base.apk", Read.Value(sha("one"))),
                    ReportFileHash("split_es.apk", Read.Value(sha("split"))),
                ),
            ),
            first.files,
        )
        assertEquals(Read.Value(listOf(certificate)), first.certificates)
        assertEquals(Read.Value(5L), first.firstInstall)
        assertEquals(Read.Value(10L), first.lastUpdate)
        assertEquals(Read.Value("com.android.vending"), first.installer)
        assertTrue(first.installerConfirmed)
        // Not those that the score looks at.
        assertEquals(Read.Value(listOf("android.permission.CAMERA")), first.granted)
        assertEquals(emptyList<String>(), first.grantedUnread)
        assertEquals(Read.Value(emptyList<ReportAccess>()), first.active)
        assertEquals(emptyList<ReportAccess>(), first.activeUnread)
        assertEquals(Read.Value(false), first.declaresVpn)
        assertEquals(Build.MODEL, first.phoneModel)
        assertEquals(Build.VERSION.RELEASE, first.androidVersion)
        assertEquals(BuildConfig.VERSION_NAME, first.appVersion)
        assertEquals(1_000L, first.madeAtMs)
        val put = listOf(first.analysedAt, first.level, first.reasons, first.lists)
        assertEquals("another one puts them", listOf(Read.Failed, Read.Failed, Read.Failed, emptyList<Any>()), put)

        now = 2_000
        File(base).writeText("two")
        apps.install(facts(listOf(base), version = 2).copy(deviceAdminActive = true, declaresVpn = true))
        granted = { Granted(emptyList(), emptyList()) }
        val second = read()!!
        assertEquals(Read.Value(2L), second.versionCode)
        assertEquals(Read.Value("v2"), second.versionName)
        assertEquals(Read.Value(listOf(ReportFileHash("base.apk", Read.Value(sha("two"))))), second.files)
        assertEquals(Read.Value(listOf(ReportAccess.DEVICE_ADMIN)), second.active)
        assertEquals(Read.Value(true), second.declaresVpn)
        assertEquals(Read.Value(emptyList<String>()), second.granted)
        assertEquals(2_000L, second.madeAtMs)
        assertTrue("who has each access is asked again", apps.capabilityReads >= 2)
    }

    @Test
    fun one_failed_read_leaves_the_rest() {
        val base = apk("base.apk", "one")
        val all = facts(listOf(base))
        apps.install(all)
        val whole = read()!!

        fun with(facts: AppFacts): ReportData {
            apps.install(facts)
            return read()!!
        }
        // Android gives the package for a name that is not read.
        assertEquals(whole.copy(label = Read.Failed), with(all.copy(label = APP)))
        assertEquals(whole.copy(certificates = Read.Failed), with(all.copy(signingDigest = null)))
        assertEquals(
            whole.copy(installer = Read.Failed, installerConfirmed = false),
            with(all.copy(origin = InstallOrigin.UNREADABLE, installerPackage = null)),
        )
        assertEquals(
            whole.copy(firstInstall = Read.Failed),
            with(all.copy(summary = all.summary.copy(firstInstallTime = null))),
        )
        val noFiles = all.copy(summary = all.summary.copy(apkPaths = emptyList()))
        assertEquals(whole.copy(files = Read.Failed), with(noFiles))
        assertEquals(whole.copy(versionName = Read.Value(null)), with(all.copy(versionName = null)))
        assertEquals(whole.copy(declaresVpn = Read.Failed), with(all.copy(declaresVpn = null)))
        granted = { null }
        assertEquals(whole.copy(granted = Read.Failed), with(all))

        val gone = File(tmp.root, "split_gone.apk").path
        val split = with(all.copy(summary = all.summary.copy(apkPaths = listOf(gone, base))))
        assertEquals(
            Read.Value(
                listOf(
                    ReportFileHash("split_gone.apk", Read.Failed),
                    ReportFileHash("base.apk", Read.Value(sha("one"))),
                ),
            ),
            split.files,
        )
    }

    /** Each of the seven, one at a time: on, not known, and not known of an app that cannot have it. */
    @Test
    fun each_access_is_looked_at() {
        val off = facts(listOf(apk("base.apk", "one"))).copy(declaresAccessibilityService = false)
        val ways: Map<ReportAccess, (Boolean?, Boolean) -> AppFacts> =
            mapOf(
                ReportAccess.ACCESSIBILITY to
                    { on, has -> off.copy(accessibilityEnabled = on, declaresAccessibilityService = has) },
                ReportAccess.DEVICE_ADMIN to { on, has -> off.copy(deviceAdminActive = on, declaresDeviceAdmin = has) },
                ReportAccess.NOTIFICATIONS to
                    { on, has -> off.copy(notificationListenerEnabled = on, declaresNotificationListener = has) },
                ReportAccess.OVERLAY to { on, _ -> off.copy(overlayAllowed = on) },
                ReportAccess.SMS_APP to
                    { on, has -> off.copy(defaultSmsApp = on, requested = if (has) off.requested else emptySet()) },
                ReportAccess.KEYBOARD to { on, has -> off.copy(keyboardSelected = on, declaresKeyboard = has) },
                ReportAccess.AUTOFILL to { on, has -> off.copy(autofillSelected = on, declaresAutofill = has) },
            )
        assertEquals("all of them", ReportAccess.entries, ways.keys.toList())
        for ((access, way) in ways) {
            apps.install(way(true, true))
            assertEquals("$access", Read.Value(listOf(access)), read()!!.active)
            apps.install(way(null, true))
            val unknown = read()!!
            assertEquals("$access not known", Read.Failed to listOf(access), unknown.active to unknown.activeUnread)
            // Overlay is false, and not null, for an app that does not ask for it.
            if (access == ReportAccess.OVERLAY) continue
            apps.install(way(null, false))
            val without = read()!!
            assertEquals("$access not had", Read.Value(emptyList<ReportAccess>()), without.active)
            assertEquals("$access not had", emptyList<ReportAccess>(), without.activeUnread)
        }
    }

    /** What is on is said although another could not be known. */
    @Test
    fun what_is_not_known_does_not_hide_what_is_on() {
        val all = facts(listOf(apk("base.apk", "one")))
        apps.install(all.copy(accessibilityEnabled = null, overlayAllowed = true))
        granted = { Granted(listOf("android.permission.CAMERA"), listOf("made.up.PERMISSION")) }
        val some = read()!!
        assertEquals(Read.Value(listOf(ReportAccess.OVERLAY)), some.active)
        assertEquals(listOf(ReportAccess.ACCESSIBILITY), some.activeUnread)
        assertEquals(Read.Value(listOf("android.permission.CAMERA")), some.granted)
        assertEquals(listOf("made.up.PERMISSION"), some.grantedUnread)
        granted = { Granted(emptyList(), listOf("made.up.PERMISSION")) }
        assertEquals("one that is not known is not «none»", Read.Failed, read()!!.granted)
    }

    /** The name that Android recorded is written, and whether EgtKorin could confirm it. */
    @Test
    fun an_installer_that_is_not_confirmed_is_named_all_the_same() {
        val all = facts(listOf(apk("base.apk", "one")))
        for (origin in listOf(InstallOrigin.UNKNOWN, InstallOrigin.UNREADABLE)) {
            apps.install(all.copy(origin = origin))
            val data = read()!!
            assertEquals("$origin", Read.Value("com.android.vending"), data.installer)
            assertFalse("$origin", data.installerConfirmed)
        }
    }

    /** A system app counts as a store's although nobody looked at who installed it: that confirms nothing. */
    @Test
    fun the_installer_of_a_system_app_is_not_confirmed() {
        val base = listOf(apk("base.apk", "one"))
        apps.install(facts(base).copy(summary = appFacts(APP, paths = base, system = true).summary))
        val data = read()!!
        assertEquals(InstallOrigin.KNOWN_STORE, apps.installed.getValue(APP).origin)
        assertEquals(Read.Value("com.android.vending"), data.installer)
        assertFalse(data.installerConfirmed)
    }

    /** A preinstalled app without installer: Android may have named none, or not have answered. */
    @Test
    fun a_system_app_without_installer_is_not_said_to_have_none() {
        val base = listOf(apk("base.apk", "one"))
        val system = appFacts(APP, paths = base, system = true).summary
        apps.install(facts(base).copy(summary = system, installerPackage = null))
        assertEquals(Read.Failed, read()!!.installer)
        apps.install(facts(base).copy(origin = InstallOrigin.UNKNOWN, installerPackage = null))
        assertEquals(Read.Value(null), read()!!.installer)
    }

    @Test
    fun a_package_that_cannot_be_read_gives_a_report_that_says_it() {
        apps.throwing[APP] = IllegalStateException("made up")
        val data = read()!!
        assertEquals(APP, data.packageName)
        val all =
            with(data) {
                val ofPackage = listOf(label, versionCode, versionName, files, certificates, firstInstall, lastUpdate)
                ofPackage + listOf(installer, granted, active, declaresVpn, analysedAt, level, reasons)
            }
        assertEquals(List(all.size) { Read.Failed }, all)
    }

    @Test
    fun a_failure_to_read_the_accesses_leaves_the_rest() {
        val base = apk("base.apk", "one")
        val failing =
            object : InstalledApps by apps {
                override fun capabilities(): ActiveCapabilities = error("made up")
            }
        apps.install(facts(listOf(base)))
        val data = runBlocking { ReportReader(failing, { granted(it) }, { now }).read(APP) }!!
        assertEquals(Read.Value("v1"), data.versionName)
    }

    @Test
    fun app_removed_meanwhile_is_null() {
        assertNull("never there", read())
        apps.install(facts(listOf(apk("base.apk", "one"))))
        apps.beforeFacts = { if (apps.factsCalls.size > 2) apps.installed.clear() }
        assertNull("gone while its files were read", read())
    }

    @Test
    fun an_app_updated_meanwhile_is_read_again() {
        val old = facts(listOf(apk("old.apk", "old")))
        apps.install(old)
        apps.beforeFacts = {
            if (apps.factsCalls.size == 2) apps.install(facts(listOf(apk("new.apk", "new")), version = 2))
        }
        granted = { Granted(listOf("made.up.V${versionNow()}"), emptyList()) }
        val data = read()!!
        assertEquals(Read.Value(2L), data.versionCode)
        assertEquals(Read.Value(listOf("made.up.V2")), data.granted)
        assertEquals(Read.Value(listOf(ReportFileHash("new.apk", Read.Value(sha("new"))))), data.files)
    }

    /** The files of one version are never said to be those of another. */
    @Test
    fun an_app_that_does_not_stop_changing_has_no_fingerprints() {
        apps.beforeFacts = {
            apps.install(facts(listOf(apk("base.apk", "one")), version = apps.factsCalls.size.toLong()))
        }
        val data = read()!!
        assertEquals(Read.Failed, data.files)
        assertEquals(Read.Failed, data.granted)
        assertEquals(Read.Value(3L), data.versionCode)
    }

    /** The second look fails: what the first one read is not lost with it. */
    @Test
    fun a_second_read_that_fails_keeps_the_first() {
        apps.install(facts(listOf(apk("base.apk", "one"))))
        apps.beforeFacts = { if (apps.factsCalls.size == 2) error("made up") }
        val data = read()!!
        assertEquals(Read.Value(1L), data.versionCode)
        assertEquals(Read.Value(listOf(ReportFileHash("base.apk", Read.Value(sha("one"))))), data.files)
    }

    /** That a report was asked for is stored nowhere, and the log is somewhere. */
    @Test
    fun the_log_does_not_say_that_a_report_was_asked_for() {
        val failing =
            object : InstalledApps by apps {
                override fun capabilities(): ActiveCapabilities = error(APP)
            }
        apps.install(facts(listOf(File(tmp.root, "gone.apk").path)))
        ShadowLog.clear()
        runBlocking { ReportReader(failing, { null }, { now }).read(APP) }
        apps.throwing[APP] = IllegalStateException(APP)
        read()
        val log = ShadowLog.getLogs().joinToString("\n") { it.msg + it.throwable?.stackTraceToString().orEmpty() }
        // The words of the analysis, which reads the same and is no sign of a report.
        val said =
            ShadowLog
                .getLogs()
                .filter { it.tag == "EgtKorin" }
                .map { it.msg }
                .toSet()
        assertEquals(setOf("app scan: package unreadable"), said)
        assertFalse(log, log.contains("report", ignoreCase = true) || APP in log)
    }

    @Test
    fun a_cancelled_read_stops() =
        runBlocking {
            apps.install(facts(listOf(apk("base.apk", "one"))))
            val inside = CompletableDeferred<Unit>()
            val go = java.util.concurrent.CountDownLatch(1)
            apps.beforeFacts = {
                inside.complete(Unit)
                go.await()
            }
            val reading = async(Dispatchers.Default) { reader.read(APP) }
            inside.await()
            reading.cancel()
            go.countDown()
            reading.cancelAndJoin()
            assertEquals("nothing is read after it", 1, apps.factsCalls.size)
        }

    /** What is around the app in the phone, and what is known of it that the report has no line for. */
    @Test
    fun nothing_else_goes_in() {
        val context = ApplicationProvider.getApplicationContext<Application>()
        shadowOf(AccountManager.get(context)).addAccount(Account("person@example.com", "com.example.account"))
        Settings.Secure.putString(context.contentResolver, Settings.Secure.ANDROID_ID, "a1b2c3d4e5f60718")
        shadowOf(context.getSystemService(TelephonyManager::class.java)).setLine1Number("+34600111222")
        apps.install(facts(listOf(apk("base.apk", "one"))).copy(pairValues = listOf("cd".repeat(32))))
        apps.install(appFacts("com.example.neighbour"))
        val text = reportText(read()!!, ReportWordsForTests.ES)
        val around = listOf("person@example.com", "a1b2c3d4e5f60718", "600111222", "com.example.neighbour")
        val outside = around + "cd".repeat(32) + tmp.root.path
        assertEquals(emptyList<String>(), outside.filter { it in text })
        assertFalse(text, "/base.apk" in text)
        assertTrue(text, "«base.apk» ${sha("one")}" in text)
    }

    private companion object {
        const val APP = "com.example.madeup"
    }
}
