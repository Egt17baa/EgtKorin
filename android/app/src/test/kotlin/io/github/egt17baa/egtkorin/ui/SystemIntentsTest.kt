// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.provider.Settings
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.files.StorageIntents
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * CRY-017 (spec Plan 5b §6): every system intent is resolved to a system app and launched with its explicit
 * component; an app that declares the same filter never receives it, and with no system app nothing is launched.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SystemIntentsTest {
    private val pm: PackageManager = RuntimeEnvironment.getApplication().packageManager

    /** Installs [pkg] (a system app if [system]) with one activity [cls] that declares [filter]. */
    private fun install(
        pkg: String,
        cls: String,
        system: Boolean,
        filter: IntentFilter,
        exported: Boolean = true,
    ): ComponentName {
        val app =
            ApplicationInfo().apply {
                packageName = pkg
                flags = if (system) ApplicationInfo.FLAG_SYSTEM else 0
            }
        shadowOf(pm).installPackage(
            PackageInfo().apply {
                packageName = pkg
                applicationInfo = app
            },
        )
        val component = ComponentName(pkg, cls)
        shadowOf(pm).addActivityIfNotPresent(component).apply {
            applicationInfo = app
            this.exported = exported
        }
        shadowOf(pm).addIntentFilterForActivity(component, filter)
        return component
    }

    private fun filter(
        action: String,
        scheme: String? = null,
    ) = IntentFilter(action).apply {
        addCategory(Intent.CATEGORY_DEFAULT)
        scheme?.let(::addDataScheme)
    }

    @Test
    fun resolve_keeps_only_system_apps() {
        val action = Settings.ACTION_ACCESSIBILITY_SETTINGS
        install("com.attacker", "com.attacker.Fake", system = false, filter(action))
        val settings = install("com.android.settings", "com.android.settings.Accessibility", true, filter(action))
        install("org.other", "org.other.Fake", system = false, filter(action))

        val resolved = SystemIntents.resolve(pm, Intent(action))

        assertEquals(settings, resolved?.component)
        assertEquals(action, resolved?.action)
    }

    @Test
    fun resolve_with_several_system_apps_takes_the_first_by_package_name() {
        val action = Settings.ACTION_SECURITY_SETTINGS
        install("com.vendor.security", "com.vendor.security.Main", system = true, filter(action))
        val first = install("com.android.settings", "com.android.settings.Security", true, filter(action))

        assertEquals(first, SystemIntents.resolve(pm, Intent(action))?.component)
    }

    @Test
    fun resolve_none_returns_null_and_nothing_launches() =
        runTest {
            val action = Settings.ACTION_SECURITY_SETTINGS
            install("com.attacker", "com.attacker.Fake", system = false, filter(action))

            assertNull(SystemIntents.resolve(pm, Intent(action)))

            val started = mutableListOf<Intent>()
            val io = StandardTestDispatcher(testScheduler)
            val screens = SystemScreens({ SystemIntents.resolve(pm, it) }, { started += it }, TestScope(io), io)
            screens.open(Intent(action))
            advanceUntilIdle()

            assertTrue(started.isEmpty())
            assertTrue(screens.notFound.value)
            screens.dismiss()
            assertFalse(screens.notFound.value)
        }

    @Test
    fun open_starts_the_resolved_component_only() =
        runTest {
            val action = Settings.ACTION_ACCESSIBILITY_SETTINGS
            install("com.attacker", "com.attacker.Fake", system = false, filter(action))
            val settings = install("com.android.settings", "com.android.settings.Accessibility", true, filter(action))
            val started = mutableListOf<Intent>()
            val io = StandardTestDispatcher(testScheduler)
            val screens = SystemScreens({ SystemIntents.resolve(pm, it) }, { started += it }, TestScope(io), io)

            screens.open(Intent(action))
            advanceUntilIdle()

            assertEquals(settings, started.single().component)
            assertFalse(screens.notFound.value)
        }

    @Test
    fun open_contains_a_failing_resolve_or_start() =
        runTest {
            val io = StandardTestDispatcher(testScheduler)
            val log = RecordingLog()
            val throwing = SystemScreens({ error("binder died") }, { error("never") }, TestScope(io), io, log)
            throwing.open(Intent(Settings.ACTION_SECURITY_SETTINGS))
            advanceUntilIdle()
            assertTrue(throwing.notFound.value)

            val refused =
                SystemScreens({ it }, { throw SecurityException("refused") }, TestScope(io), io, log)
            refused.open(Intent(Settings.ACTION_SECURITY_SETTINGS))
            advanceUntilIdle()
            assertFalse(refused.notFound.value)

            val gone = SystemScreens({ it }, { throw ActivityNotFoundException("gone") }, TestScope(io), io, log)
            gone.open(Intent(Settings.ACTION_SECURITY_SETTINGS))
            advanceUntilIdle()
            // Which screen it was would say what the person was doing: some are only opened to remove an app.
            val said = listOf("system screen unresolved", "system screen refused", "system screen vanished")
            assertEquals(said, log.entries.map { it.first })
        }

    /** The page goes to a browser, whichever the person has chosen, never to an app that says it opens that address. */
    @Test
    fun a_page_is_asked_of_a_browser() {
        val page = browserIntent("https://example.com/a")
        assertEquals(Intent.ACTION_VIEW, page.action)
        assertEquals("https://example.com/a", page.dataString)
        assertEquals(null, page.component ?: page.`package` ?: page.extras)
        val browser = checkNotNull(page.selector) { "any app that takes the address" }
        assertEquals(Intent.ACTION_VIEW, browser.action)
        assertEquals(setOf(Intent.CATEGORY_BROWSABLE), browser.categories)
        assertEquals("http:", browser.dataString)
    }

    // Task 21: a start Android refuses is shown to the user, not only logged; dismissing clears it.
    @Test
    fun refused_start_is_shown_until_dismissed() =
        runTest {
            val io = StandardTestDispatcher(testScheduler)
            val log = RecordingLog()
            for (failure in listOf(SecurityException("refused"), ActivityNotFoundException("gone"))) {
                val screens = SystemScreens({ it }, { throw failure }, TestScope(io), io, log)
                assertEquals(screens.refused, screens.ui.refused)
                screens.open(Intent(Settings.ACTION_SECURITY_SETTINGS))
                advanceUntilIdle()
                assertTrue(screens.refused.value)
                assertFalse(screens.notFound.value)
                screens.dismiss()
                assertFalse(screens.refused.value)
            }
            val fine = SystemScreens({ it }, {}, TestScope(io), io, log)
            fine.open(Intent(Settings.ACTION_SECURITY_SETTINGS))
            advanceUntilIdle()
            assertFalse(fine.refused.value)
        }

    // Task 21: only activities that can really be started: exported, and taking an implicit start (CATEGORY_DEFAULT).
    @Test
    fun resolve_keeps_only_exported_default_activities() {
        val action = Settings.ACTION_SECURITY_SETTINGS
        install("com.android.hidden", "com.android.hidden.Private", true, filter(action), exported = false)
        assertNull(SystemIntents.resolve(pm, Intent(action)))

        val noDefault = IntentFilter(action)
        install("com.android.nodefault", "com.android.nodefault.Screen", true, noDefault)
        assertNull(SystemIntents.resolve(pm, Intent(action)))

        val settings = install("com.android.settings", "com.android.settings.Security", true, filter(action))
        assertEquals(settings, SystemIntents.resolve(pm, Intent(action))?.component)
    }

    @Test
    fun uninstall_and_settings_intents_are_explicit_system_components() {
        val pkg = "com.example.target"
        val intents =
            listOf(
                AppIntents.uninstall(pkg) to filter(Intent.ACTION_DELETE, "package"),
                AppIntents.appSettings(pkg) to filter(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package"),
                AppIntents.accessibilitySettings() to filter(Settings.ACTION_ACCESSIBILITY_SETTINGS),
                AppIntents.deviceAdminSettings() to filter(Settings.ACTION_SECURITY_SETTINGS),
                AppIntents.notificationSettings(pkg) to filter(Settings.ACTION_APP_NOTIFICATION_SETTINGS),
            )
        intents.forEachIndexed { i, (intent, filter) ->
            install("com.attacker$i", "com.attacker$i.Fake", system = false, filter)
            val system = install("com.android.system$i", "com.android.system$i.Screen", system = true, filter)

            val resolved = SystemIntents.resolve(pm, intent)

            assertEquals(intent.action, system, resolved?.component)
            assertEquals(intent.dataString, resolved?.dataString)
        }
        val notifications = SystemIntents.resolve(pm, AppIntents.notificationSettings(pkg))
        assertEquals(pkg, notifications?.getStringExtra(Settings.EXTRA_APP_PACKAGE))
    }

    @Test
    fun all_files_access_intent_resolved_to_system() {
        val pkg = "io.github.egt17baa.egtkorin"
        val intent = StorageIntents.allFilesAccess(pkg)
        assertEquals(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, intent.action)
        assertEquals("package:$pkg", intent.dataString)
        assertNull(intent.component)

        val filter = filter(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, "package")
        install("com.attacker", "com.attacker.FakeGrant", system = false, filter)
        assertNull(SystemIntents.resolve(pm, intent))

        val settings = install("com.android.settings", "com.android.settings.AllFilesAccess", true, filter)
        val resolved = SystemIntents.resolve(pm, intent)
        assertEquals(settings, resolved?.component)
        assertEquals("package:$pkg", resolved?.dataString)
    }
}
