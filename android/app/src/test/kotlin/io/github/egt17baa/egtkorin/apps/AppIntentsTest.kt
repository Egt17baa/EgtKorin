// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import io.github.egt17baa.egtkorin.MainActivity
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

/** Task 12 ruling E: what the alerts deliver to `MainActivity`, and what an intent from anyone can make it do. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppIntentsTest {
    private val context: Context = RuntimeEnvironment.getApplication()

    private fun saved(intent: PendingIntent): Intent = shadowOf(intent).savedIntent

    private fun ours(
        action: String,
        name: String,
    ): Intent =
        Intent(context, MainActivity::class.java)
            .setAction(action)
            .setData(Uri.parse("package:$name"))
            .putExtra(AppIntents.EXTRA_PACKAGE, name)

    private fun packageOf(tag: String): String? = mapOf(TAG_A to "com.a", TAG_B to "com.b")[tag]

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
    fun the_screens_of_the_accesses_that_an_app_leaves_are_the_ones_of_the_system() {
        val listener = ComponentName("com.example.app", "com.example.app.Listener")
        val own = AppIntents.notificationAccess(listener)
        assertEquals(Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS, own.action)
        assertEquals(
            listener.flattenToString(),
            own.getStringExtra(Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME),
        )
        val all = AppIntents.notificationAccess(null)
        assertEquals(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS, all.action)
        assertNull(all.extras)
        assertEquals(Settings.ACTION_INPUT_METHOD_SETTINGS, AppIntents.inputMethods().action)
        val autofill = AppIntents.autofillServices("com.example.own")
        assertEquals(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, autofill.action)
        assertEquals("package:com.example.own", autofill.dataString)
        for (intent in listOf(own, all, AppIntents.inputMethods(), autofill)) assertNull(intent.component)
    }

    @Test
    fun pending_intents_are_immutable_and_distinct_per_alert() {
        val detailsA = AppIntents.openDetails(context, TAG_A)
        val detailsB = AppIntents.openDetails(context, TAG_B)
        val all = listOf(detailsA, detailsB)

        all.forEach { assertTrue(it.isImmutable) }
        assertEquals(all.size, all.toSet().size)
        assertNotEquals(detailsA, detailsB)
        assertFalse(saved(detailsA).filterEquals(saved(detailsB)))
        // Asking again for the same alert gives the same one (no growth in the system's table).
        assertEquals(detailsA, AppIntents.openDetails(context, TAG_A))

        val flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        for (pending in listOf(detailsA)) {
            val intent = saved(pending)
            assertEquals(MainActivity::class.java.name, intent.component?.className)
            assertEquals(context.packageName, intent.component?.packageName)
            assertEquals(AppIntents.ACTION_APP_DETAILS, intent.action)
            assertEquals("egtkorin-alert:$TAG_A", intent.dataString)
            assertEquals(TAG_A, intent.getStringExtra(AppIntents.EXTRA_ALERT_TAG))
            assertNull("never the package", intent.getStringExtra(AppIntents.EXTRA_PACKAGE))
            assertEquals(flags, intent.flags and flags)
            assertEquals(0, shadowOf(pending).requestCode)
            assertTrue(shadowOf(pending).isActivity)
        }
    }

    // ---- requestOf ----

    @Test
    fun request_roundtrips_and_an_old_uninstall_action_asks_for_details_only() {
        val details = saved(AppIntents.openDetails(context, TAG_A))
        // Task 29 (legal opinion C1): an alert posted by an older version may still carry «Desinstalar».
        val uninstall = ours(AppIntents.ACTION_APP_UNINSTALL, "org.b_c.D9")

        assertEquals(AlertRequest("com.a"), AppIntents.requestOf(details, ::packageOf))
        assertEquals(AlertRequest("org.b_c.D9"), AppIntents.requestOf(uninstall))
        val android = ours(AppIntents.ACTION_APP_DETAILS, "android")
        assertEquals(AlertRequest("android"), AppIntents.requestOf(android))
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
        val intent = saved(AppIntents.openDetails(context, TAG_A))
        intent.addFlags(Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY)

        assertNull(AppIntents.requestOf(intent, ::packageOf))
    }

    /** `MainActivity` is exported: a tag opens the details only when it is one of this phone's alerts. */
    @Test
    fun a_tag_from_outside_is_no_request() {
        fun tagged(
            tag: String,
            data: String = "egtkorin-alert:$tag",
        ) = Intent(context, MainActivity::class.java)
            .setAction(AppIntents.ACTION_APP_DETAILS)
            .setData(Uri.parse(data))
            .putExtra(AppIntents.EXTRA_ALERT_TAG, tag)

        assertEquals("com.a", AppIntents.requestOf(tagged(TAG_A), ::packageOf)?.packageName)
        val foreign =
            listOf(
                tagged("c".repeat(32)),
                tagged("com.a"),
                tagged(TAG_A, "egtkorin-alert:$TAG_B"),
                tagged(TAG_A, "package:com.a"),
                tagged(TAG_A).setAction(AppIntents.ACTION_APP_UNINSTALL),
                tagged(TAG_A).setData(null),
                // A tag that is not known is never passed over for the package beside it.
                tagged("c".repeat(32), "package:com.a").putExtra(AppIntents.EXTRA_PACKAGE, "com.a"),
            )
        for (intent in foreign) {
            assertNull(intent.toUri(0), AppIntents.requestOf(intent, ::packageOf))
        }
        assertNull("not a package", AppIntents.requestOf(tagged(TAG_A)) { "../etc" })
    }

    @Test
    fun foreign_action_is_no_request() {
        assertNull(AppIntents.requestOf(null))
        assertNull(AppIntents.requestOf(ours(Intent.ACTION_MAIN, "com.a")))
        assertNull(AppIntents.requestOf(ours(Intent.ACTION_DELETE, "com.a")))
        assertNull(AppIntents.requestOf(Intent(context, MainActivity::class.java)))
    }

    // ---- the handler (Task 29, legal opinion C1: no request opens the uninstall dialog) ----

    @Test
    fun every_alert_request_only_opens_the_details() {
        val events = mutableListOf<String>()
        val handler = AlertRequestHandler(showDetails = { events += "details $it" })
        val forged = ours(AppIntents.ACTION_APP_UNINSTALL, "com.a")
        val details = saved(AppIntents.openDetails(context, TAG_B))

        for (intent in listOf(forged, details)) handler.handle(checkNotNull(AppIntents.requestOf(intent, ::packageOf)))

        assertEquals(listOf("details com.a", "details com.b"), events)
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
        // activity PendingIntent and every Intent for MainActivity is built in AppIntents: openApp and alertActivity().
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

    @Test
    fun nothing_is_uninstalled_but_through_the_details_screen_button() {
        // Task 29 (legal opinion C1 (i)): nothing is removed automatically. The only
        // uninstall there is, the system's dialog (`ACTION_DELETE`, built once in AppIntents), is launched only by
        // the button of a step (`SafetyButton`), after its warning (SafetyWarningScreenTest, RemovalAssistantTest); no
        // API that removes a package by itself is used, and the manifest cannot ask for one. The settings of an app
        // and of its accesses open from the same place only, so every one goes through the warning's rule.
        val root = File("src/main/kotlin")
        val sources = root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        val comment = Regex("""^\s*(//|/?\*)""")

        fun count(pattern: Regex) =
            sources
                .associate { file ->
                    val code = file.readLines().filterNot { comment.containsMatchIn(it) }.joinToString("\n")
                    file.relativeTo(root).invariantSeparatorsPath to pattern.findAll(code).count()
                }.filterValues { it > 0 }

        assertTrue("main sources found", sources.size > 10)
        // Each screen by its constant or by the text of its action, and each builder called or passed as a reference.
        val screens =
            mapOf(
                "ACTION_DELETE" to "intent.action.DELETE",
                "ACTION_SECURITY_SETTINGS" to "settings.SECURITY_SETTINGS",
                "ACTION_ACCESSIBILITY_SETTINGS" to "settings.ACCESSIBILITY_SETTINGS",
                "ACTION_APPLICATION_DETAILS_SETTINGS" to "settings.APPLICATION_DETAILS_SETTINGS",
                "ACTION_NOTIFICATION_LISTENER_SETTINGS" to "settings.ACTION_NOTIFICATION_LISTENER_SETTINGS",
                "ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS" to
                    "settings.NOTIFICATION_LISTENER_DETAIL_SETTINGS",
                "ACTION_INPUT_METHOD_SETTINGS" to "settings.INPUT_METHOD_SETTINGS",
                "ACTION_REQUEST_SET_AUTOFILL_SERVICE" to "settings.REQUEST_SET_AUTOFILL_SERVICE",
            )
        for ((constant, text) in screens) {
            assertEquals(constant, mapOf(APP_INTENTS to 1), count(Regex("""\b($constant|${Regex.escape(text)})\b""")))
        }
        val builders =
            listOf("uninstall", "appSettings", "accessibilitySettings", "deviceAdminSettings") +
                listOf("notificationAccess", "inputMethods", "autofillServices")
        for (step in builders) {
            assertEquals(step, mapOf(NOTICEABLE_STEP to 1), count(Regex("""\bAppIntents\s*(\.|::)\s*$step\b""")))
        }
        // This app's own page, from the home's card: no other app can be named there.
        assertEquals(mapOf(APP_CONTENT to 1), count(Regex("""\bAppIntents\s*(\.|::)\s*ownSettings\b""")))
        val removers = Regex("""\b(PackageInstaller|deletePackage|ACTION_UNINSTALL_PACKAGE|uninstallFromAlert)\b""")
        assertEquals(emptyMap<String, Int>(), count(removers))
        val manifest = File("src/main/AndroidManifest.xml").readText()
        assertFalse("deletes packages itself", Regex("""permission\.DELETE_PACKAGES\b""").containsMatchIn(manifest))
    }

    private companion object {
        val TAG_A = "a".repeat(32)
        val TAG_B = "0b".repeat(16)
        const val APP_INTENTS = "io/github/egt17baa/egtkorin/apps/AppIntents.kt"
        const val APP_CONTENT = "io/github/egt17baa/egtkorin/ui/AppContent.kt"
        const val NOTICEABLE_STEP = "io/github/egt17baa/egtkorin/ui/apps/NoticeableStep.kt"
    }
}
