// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.ComponentInfo
import android.content.pm.PackageInfo
import android.content.pm.ServiceInfo
import android.provider.Settings
import io.github.egt17baa.egtkorin.UNSAID
import io.github.egt17baa.egtkorin.apps.AndroidInstalledApps
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RemovalEntriesTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val reader = RemovalEntryReader(context)
    private val app =
        ApplicationInfo().apply {
            packageName = WATCHER
            nonLocalizedLabel = "Example watcher"
        }

    private fun <T : ComponentInfo> T.named(
        component: String,
        label: String?,
    ) = apply {
        packageName = WATCHER
        name = component
        nonLocalizedLabel = label
        applicationInfo = app
    }

    private fun service(
        component: String,
        needs: String?,
        label: String?,
    ) = ServiceInfo().named(component, label).apply { permission = needs }

    @Before
    fun install() {
        val info =
            PackageInfo().apply {
                packageName = WATCHER
                applicationInfo = app
                services =
                    arrayOf(
                        service("Reader", Manifest.permission.BIND_ACCESSIBILITY_SERVICE, "System service"),
                        service("Reader2", Manifest.permission.BIND_ACCESSIBILITY_SERVICE, "Wi-Fi"),
                        service("Reader3", Manifest.permission.BIND_ACCESSIBILITY_SERVICE, "Wi-Fi"),
                        service("Keys", Manifest.permission.BIND_INPUT_METHOD, "Keys"),
                        service("Fill", Manifest.permission.BIND_AUTOFILL_SERVICE, null),
                        service("Other", null, "Other"),
                    )
                receivers =
                    arrayOf(
                        ActivityInfo().named("Admin", "Updates").apply {
                            permission = Manifest.permission.BIND_DEVICE_ADMIN
                        },
                        ActivityInfo().named("Boot", "Boot"),
                    )
            }
        shadowOf(context.packageManager).installPackage(info)
        ShadowLog.clear()
    }

    private fun listeners(setting: String?) {
        Settings.Secure.putString(context.contentResolver, "enabled_notification_listeners", setting)
    }

    @Test
    fun the_names_are_those_that_the_settings_show() {
        val expected =
            mapOf(
                RemovalStep.ADMIN to listOf("Updates"),
                RemovalStep.ACCESSIBILITY to listOf("System service", "Wi-Fi"),
                RemovalStep.KEYBOARD to listOf("Keys"),
                RemovalStep.AUTOFILL to listOf("Example watcher"),
            )
        assertEquals(expected, reader.entriesOf(WATCHER).names)
    }

    @Test
    fun the_listener_is_the_one_of_that_very_app() {
        val mine = ComponentName(WATCHER, "$WATCHER.Listener")
        val others = "com.example.watcher.two/com.example.watcher.two.L:not a component"
        for ((setting, listener) in listOf(
            "$others:${mine.flattenToString()}" to mine,
            others to null,
            "" to null,
            null to null,
        )) {
            listeners(setting)
            assertEquals("$setting", listener, reader.entriesOf(WATCHER).listener)
        }
    }

    @Test
    fun an_app_that_is_not_there_gives_nothing_and_no_line_of_the_log() {
        listeners(null)
        assertEquals(RemovalEntries(), reader.entriesOf("com.example.none"))
        assertEquals(emptyList<ShadowLog.LogItem>(), ShadowLog.getLogsForTag("EgtKorin"))
    }

    /**
     * What these ask for may fail and be logged, with their lines left out by the name of their class. R8 puts a lambda
     * in a class of its own, with any name: each one here is a class with its name.
     */
    @Test
    fun what_is_read_through_the_doors_that_log_is_not_a_lambda() {
        val sources = RemovalSources.of(context, AndroidInstalledApps(context)) { null }
        for (read in listOf(sources.capabilities, sources.facts, sources.entries, sources.manages)) {
            val name = read.javaClass.name
            assertTrue(name, UNSAID.any(name::startsWith) && "Lambda" !in name)
        }
    }

    @Test
    fun the_manager_of_the_phone_or_of_the_profile_is_known() {
        assertFalse(reader.manages(WATCHER))
        val policy = shadowOf(context.getSystemService(DevicePolicyManager::class.java))
        policy.setProfileOwner(ComponentName(WATCHER, "Admin"))
        assertTrue(reader.manages(WATCHER))
        assertFalse(reader.manages("com.example.other"))
    }

    @Test
    fun the_owner_of_the_phone_manages_it() {
        val policy = shadowOf(context.getSystemService(DevicePolicyManager::class.java))
        policy.setDeviceOwner(ComponentName(WATCHER, "Admin"))
        assertTrue(reader.manages(WATCHER))
    }
}
