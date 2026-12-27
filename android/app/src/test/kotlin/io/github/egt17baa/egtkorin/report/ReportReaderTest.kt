// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.accounts.Account
import android.accounts.AccountManager
import android.app.Application
import android.os.Build
import android.provider.Settings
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
    private val reader = ReportReader(apps, { now })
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

    private fun read() = runBlocking { reader.read(APP) }

    @Test
    fun everything_is_read_now_not_from_the_row() {
        val base = apk("base.apk", "one")
        apps.install(facts(listOf(base, apk("split_es.apk", "split"))))
        val first = read()!!
        assertEquals(Read.Value("Label $APP"), first.label)
        assertEquals(APP, first.packageName)
        assertEquals(Read.Value("v1 (1)"), first.version)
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
        assertEquals(Read.Value(listOf("android.permission.READ_SMS")), first.granted)
        assertEquals(Read.Value(emptyList<String>()), first.active)
        assertEquals(emptyList<String>(), first.activeUnread)
        assertEquals(Build.MODEL, first.phoneModel)
        assertEquals(Build.VERSION.RELEASE, first.androidVersion)
        assertEquals(BuildConfig.VERSION_NAME, first.appVersion)
        assertEquals(1_000L, first.madeAtMs)
        assertEquals("another one puts them", emptyList<String>() to null, first.levelLines to first.list)

        now = 2_000
        File(base).writeText("two")
        apps.install(facts(listOf(base), version = 2).copy(deviceAdminActive = true, granted = emptySet()))
        val second = read()!!
        assertEquals(Read.Value("v2 (2)"), second.version)
        assertEquals(Read.Value(listOf(ReportFileHash("base.apk", Read.Value(sha("two"))))), second.files)
        assertEquals(Read.Value(listOf("android.permission.BIND_DEVICE_ADMIN")), second.active)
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
            whole.copy(installer = Read.Failed),
            with(all.copy(origin = InstallOrigin.UNREADABLE, installerPackage = null)),
        )
        assertEquals(
            whole.copy(firstInstall = Read.Failed),
            with(all.copy(summary = all.summary.copy(firstInstallTime = null))),
        )
        val noFiles = all.copy(summary = all.summary.copy(apkPaths = emptyList()))
        assertEquals(whole.copy(files = Read.Failed), with(noFiles))
        val numbered = whole.copy(version = Read.Value("(1)"))
        assertEquals("no name, but a number", numbered, with(all.copy(versionName = null)))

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

    /** An access that is on is said although another could not be known; one alone that is not known is not «none». */
    @Test
    fun an_access_that_is_not_known_is_named() {
        val all = facts(listOf(apk("base.apk", "one")))
        val accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        apps.install(all.copy(accessibilityEnabled = null, overlayAllowed = true))
        val some = read()!!
        assertEquals(Read.Value(listOf("android.permission.SYSTEM_ALERT_WINDOW")), some.active)
        assertEquals(listOf(accessibility), some.activeUnread)

        apps.install(all.copy(accessibilityEnabled = null))
        val none = read()!!
        assertEquals(Read.Failed, none.active)
        assertEquals(listOf(accessibility), none.activeUnread)

        // What it does not have cannot be on.
        apps.install(all.copy(accessibilityEnabled = null, declaresAccessibilityService = false))
        assertEquals(emptyList<String>(), read()!!.activeUnread)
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
                listOf(label, version, files, certificates, firstInstall, lastUpdate, installer, granted, active)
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
        assertEquals(Read.Value("v1 (1)"), runBlocking { ReportReader(failing, { now }).read(APP) }!!.version)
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
        val data = read()!!
        assertEquals(Read.Value("v2 (2)"), data.version)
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
        assertEquals(Read.Value("v3 (3)"), data.version)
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
        apps.install(facts(listOf(apk("base.apk", "one"))).copy(pairValues = listOf("cd".repeat(32))))
        apps.install(appFacts("com.example.neighbour"))
        val text = reportText(read()!!, ReportWordsForTests.ES)
        val around = listOf("person@example.com", "a1b2c3d4e5f60718", "com.example.neighbour")
        val outside = around + "cd".repeat(32) + tmp.root.path
        assertEquals(emptyList<String>(), outside.filter { it in text })
        assertFalse(text, "/base.apk" in text)
        assertTrue(text, "base.apk ${sha("one")}" in text)
    }

    private companion object {
        const val APP = "com.example.madeup"
    }
}
