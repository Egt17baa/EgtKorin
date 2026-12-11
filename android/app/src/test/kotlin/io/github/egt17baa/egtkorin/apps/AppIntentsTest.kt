// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.PendingIntent
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException

/** Task 12 ruling E: what the alerts deliver to `MainActivity`, and what an intent from anyone can make it do. */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppIntentsTest {
    private val context: Context = RuntimeEnvironment.getApplication()

    private fun row(
        name: String,
        verdict: AppVerdict,
    ) = AppScanResultEntity(
        packageName = name,
        label = "Label",
        versionName = "1",
        versionCode = 1,
        lastUpdateTime = 1,
        pathsKey = "/data/app/$name/base.apk",
        files = emptyList(),
        system = false,
        fullAnalysis = true,
        status = ScanStatus.COMPLETE,
        failure = null,
        verdict = verdict,
        reasons = emptyList(),
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = "sig-1",
        hashesListAtUnix = 100,
        scannedAtMs = 1,
    )

    private fun saved(intent: PendingIntent): Intent = shadowOf(intent).savedIntent

    private fun ours(
        action: String,
        name: String,
    ): Intent =
        Intent(context, MainActivity::class.java)
            .setAction(action)
            .setData(Uri.parse("package:$name"))
            .putExtra(AppIntents.EXTRA_PACKAGE, name)

    // ---- the intents ----

    @Test
    fun uninstall_intent_targets_package() {
        val intent = AppIntents.uninstall("com.example.app")

        assertEquals(Intent.ACTION_DELETE, intent.action)
        assertEquals("package:com.example.app", intent.dataString)
        assertEquals(0, intent.flags)
        assertNull(intent.extras)
        assertNull(intent.component)

        val settings = AppIntents.appSettings("com.example.app")
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, settings.action)
        assertEquals("package:com.example.app", settings.dataString)
        assertEquals(Settings.ACTION_ACCESSIBILITY_SETTINGS, AppIntents.accessibilitySettings().action)
        assertEquals(Settings.ACTION_SECURITY_SETTINGS, AppIntents.deviceAdminSettings().action)
    }

    @Test
    fun pending_intents_are_immutable_and_distinct_per_package() {
        val detailsA = AppIntents.openDetails(context, "com.a")
        val detailsB = AppIntents.openDetails(context, "com.b")
        val uninstallA = AppIntents.uninstallFromAlert(context, "com.a")
        val uninstallB = AppIntents.uninstallFromAlert(context, "com.b")
        val all = listOf(detailsA, detailsB, uninstallA, uninstallB)

        all.forEach { assertTrue(it.isImmutable) }
        assertEquals(all.size, all.toSet().size)
        assertNotEquals(detailsA, detailsB)
        assertFalse(saved(detailsA).filterEquals(saved(detailsB)))
        // Asking again for the same package gives the same one (no growth in the system's table).
        assertEquals(detailsA, AppIntents.openDetails(context, "com.a"))

        val expected = listOf(detailsA to AppIntents.ACTION_APP_DETAILS, uninstallA to AppIntents.ACTION_APP_UNINSTALL)
        val flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        for ((pending, action) in expected) {
            val intent = saved(pending)
            assertEquals(MainActivity::class.java.name, intent.component?.className)
            assertEquals(context.packageName, intent.component?.packageName)
            assertEquals(action, intent.action)
            assertEquals("package:com.a", intent.dataString)
            assertEquals("com.a", intent.getStringExtra(AppIntents.EXTRA_PACKAGE))
            assertEquals(flags, intent.flags and flags)
            assertEquals(0, shadowOf(pending).requestCode)
            assertTrue(shadowOf(pending).isActivity)
        }
    }

    // ---- requestOf ----

    @Test
    fun request_roundtrips_both_actions() {
        val details = saved(AppIntents.openDetails(context, "com.a"))
        val uninstall = saved(AppIntents.uninstallFromAlert(context, "org.b_c.D9"))

        assertEquals(AlertRequest("com.a", uninstall = false), AppIntents.requestOf(details))
        assertEquals(AlertRequest("org.b_c.D9", uninstall = true), AppIntents.requestOf(uninstall))
        val android = ours(AppIntents.ACTION_APP_UNINSTALL, "android")
        assertEquals(AlertRequest("android", uninstall = true), AppIntents.requestOf(android))
    }

    @Test
    fun request_needs_matching_data_and_extra() {
        val action = AppIntents.ACTION_APP_UNINSTALL
        val noExtra = ours(action, "com.a").apply { removeExtra(AppIntents.EXTRA_PACKAGE) }
        val otherExtra = ours(action, "com.a").putExtra(AppIntents.EXTRA_PACKAGE, "com.b")
        val noData = ours(action, "com.a").setData(null)
        val otherData = ours(action, "com.a").setData(Uri.parse("package:com.b"))
        val otherScheme = ours(action, "com.a").setData(Uri.parse("file:com.a"))
        val fragment = ours(action, "com.a").setData(Uri.parse("package:com.a#x"))
        val notString = ours(action, "com.a").apply { putExtra(AppIntents.EXTRA_PACKAGE, 7) }

        for (intent in listOf(noExtra, otherExtra, noData, otherData, otherScheme, fragment, notString)) {
            assertNull(intent.toString(), AppIntents.requestOf(intent))
        }
    }

    @Test
    fun request_refuses_invalid_package_names() {
        val invalid =
            listOf("", "1abc", "a..b", "a b", "a/b", ".a", "a.", "../etc", "a.1b", "a-b", "é.b", "x".repeat(256))
        val valid = listOf("android", "com.a_b.C9", "a", "x".repeat(255), "A.b_.c")

        invalid.forEach { assertFalse(it, AppIntents.isPackageName(it)) }
        valid.forEach { assertTrue(it, AppIntents.isPackageName(it)) }
        for (name in invalid) {
            assertNull(name, AppIntents.requestOf(ours(AppIntents.ACTION_APP_DETAILS, name)))
        }
    }

    @Test
    fun request_from_recents_is_ignored() {
        val intent = saved(AppIntents.uninstallFromAlert(context, "com.a"))
        intent.addFlags(Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY)

        assertNull(AppIntents.requestOf(intent))
    }

    @Test
    fun foreign_action_is_no_request() {
        assertNull(AppIntents.requestOf(null))
        assertNull(AppIntents.requestOf(ours(Intent.ACTION_MAIN, "com.a")))
        assertNull(AppIntents.requestOf(ours(Intent.ACTION_DELETE, "com.a")))
        assertNull(AppIntents.requestOf(Intent(context, MainActivity::class.java)))
    }

    // ---- UninstallFlow and the handler ----

    /** A handler whose effects are recorded in [events], in order. */
    private class Harness(
        scope: TestScope,
        var stored: AppScanResultEntity?,
        var admins: Set<String>?,
    ) {
        val events = mutableListOf<String>()
        val started = mutableListOf<Intent>()
        var startError: RuntimeException? = null
        var readError: Exception? = null
        val handler =
            AlertRequestHandler(
                row = { name ->
                    events += "row $name"
                    readError?.let { throw it }
                    stored
                },
                activeAdmins = {
                    events += "admins"
                    admins
                },
                startUninstall = {
                    events += "start ${it.dataString}"
                    startError?.let { e -> throw e }
                    started += it
                },
                showDetails = { events += "details $it" },
                io = StandardTestDispatcher(scope.testScheduler),
            )
    }

    @Test
    fun uninstall_flow_needs_known_malware_and_no_active_admin() {
        val malware = row("com.a", AppVerdict.KNOWN_MALWARE)

        assertEquals(UninstallStep.SYSTEM_DIALOG_THEN_DETAILS, UninstallFlow.decide(malware, emptySet()))
        assertEquals(UninstallStep.SYSTEM_DIALOG_THEN_DETAILS, UninstallFlow.decide(malware, setOf("com.other")))
        assertEquals(UninstallStep.SYSTEM_DIALOG_THEN_DETAILS, UninstallFlow.decide(malware, null))
        assertEquals(UninstallStep.DETAILS_ONLY, UninstallFlow.decide(malware, setOf("com.a")))
        assertEquals(UninstallStep.DETAILS_ONLY, UninstallFlow.decide(null, emptySet()))
        for (verdict in AppVerdict.entries - AppVerdict.KNOWN_MALWARE) {
            assertEquals("$verdict", UninstallStep.DETAILS_ONLY, UninstallFlow.decide(row("com.a", verdict), null))
        }
    }

    @Test
    fun admin_active_uninstall_emits_details_intent_instead() =
        runTest {
            val h = Harness(this, row("com.a", AppVerdict.KNOWN_MALWARE), setOf("com.a"))

            h.handler.handle(AlertRequest("com.a", uninstall = true))

            assertTrue(h.started.isEmpty())
            assertEquals(listOf("row com.a", "admins", "details com.a"), h.events)
        }

    @Test
    fun forged_uninstall_for_unflagged_package_opens_no_dialog() =
        runTest {
            for (stored in listOf(null, row("com.a", AppVerdict.HIGH))) {
                val h = Harness(this, stored, emptySet())

                h.handler.handle(AlertRequest("com.a", uninstall = true))

                assertTrue(h.started.isEmpty())
                assertEquals("details com.a", h.events.last())
                assertFalse(h.events.any { it.startsWith("start") })
            }
            // A row that cannot be read counts as none.
            val failing = Harness(this, row("com.a", AppVerdict.KNOWN_MALWARE), emptySet())
            failing.readError = IOException("disk I/O error")
            failing.handler.handle(AlertRequest("com.a", uninstall = true))
            assertTrue(failing.started.isEmpty())
            assertEquals("details com.a", failing.events.last())
        }

    @Test
    fun unknown_admin_state_still_opens_the_dialog() =
        runTest {
            val h = Harness(this, row("com.a", AppVerdict.KNOWN_MALWARE), null)

            h.handler.handle(AlertRequest("com.a", uninstall = true))

            assertEquals(listOf("row com.a", "admins", "start package:com.a", "details com.a"), h.events)
            val intent = h.started.single()
            assertEquals(Intent.ACTION_DELETE, intent.action)
            assertEquals("package:com.a", intent.dataString)
        }

    @Test
    fun details_request_reads_nothing_and_opens_no_dialog() =
        runTest {
            val h = Harness(this, row("com.a", AppVerdict.KNOWN_MALWARE), emptySet())

            h.handler.handle(AlertRequest("com.a", uninstall = false))

            assertEquals(listOf("details com.a"), h.events)
        }

    @Test
    fun failed_dialog_start_still_shows_details() =
        runTest {
            for (error in listOf(ActivityNotFoundException("no installer"), SecurityException("refused"))) {
                val h = Harness(this, row("com.a", AppVerdict.KNOWN_MALWARE), emptySet())
                h.startError = error

                h.handler.handle(AlertRequest("com.a", uninstall = true))

                assertEquals(listOf("row com.a", "admins", "start package:com.a", "details com.a"), h.events)
            }
        }

    @Test
    fun detail_request_is_consumed_once() {
        val requests = AppDetailRequests()
        assertNull(requests.pending.value)

        requests.request("com.a")
        assertEquals("com.a", requests.pending.value)
        requests.consume("com.b") // another screen's stale consume changes nothing
        assertEquals("com.a", requests.pending.value)
        requests.consume("com.a")
        assertNull(requests.pending.value)
        requests.consume("com.a")
        assertNull(requests.pending.value)

        requests.request("com.a")
        requests.request("com.b") // the latest alert wins
        assertEquals("com.b", requests.pending.value)
    }

    @Test
    fun only_app_intents_builds_activity_pending_intents() {
        // CRY-019: the system keys a PendingIntent on request code and Intent.filterEquals, not on the Intent's flags,
        // so a second plain-tap builder with other flags would share (and could empty) openApp's record. Every
        // activity PendingIntent and every Intent for MainActivity is built in AppIntents: openApp and activity().
        val root = File("src/main/kotlin")
        val sources = root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        val builders = Regex("""\bgetActivit(y|ies)\s*\(""")
        val mainActivity = Regex("""\bMainActivity::class\b""")
        val counts =
            sources.associate { file ->
                val text = file.readText()
                file.relativeTo(root).invariantSeparatorsPath to
                    (builders.findAll(text).count() to mainActivity.findAll(text).count())
            }
        val appIntents = "io/github/egt17baa/egtkorin/apps/AppIntents.kt"

        assertTrue("main sources found", sources.size > 10)
        assertEquals(2 to 2, counts[appIntents])
        assertEquals(emptyMap<String, Pair<Int, Int>>(), counts.filter { it.key != appIntents && it.value != (0 to 0) })
    }
}
