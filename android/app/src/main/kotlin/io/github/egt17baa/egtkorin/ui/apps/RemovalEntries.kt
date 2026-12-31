// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ComponentInfo
import android.content.pm.PackageManager
import android.provider.Settings
import io.github.egt17baa.egtkorin.apps.AUTOFILL_PERMISSIONS
import io.github.egt17baa.egtkorin.apps.ENABLED_NOTIFICATION_LISTENERS

/**
 * What the person finds of an app in the settings of Android: the [names] that the app gave there to what each step
 * takes away, which need not be the app's own (a step with none is found by that one), and the [listener] of the
 * notifications that it has on, null when it has none or it could not be read.
 */
data class RemovalEntries(
    val names: Map<RemovalStep, List<String>> = emptyMap(),
    val listener: ComponentName? = null,
)

/**
 * Reads [RemovalEntries] and who manages the phone. For a background thread. A read that fails gives nothing, and is
 * not logged: a line of it would say that these screens were used.
 */
class RemovalEntryReader(
    context: Context,
) {
    private val app = context.applicationContext
    private val pm = app.packageManager

    fun entriesOf(packageName: String): RemovalEntries {
        val names = contained { namesOf(packageName) }.orEmpty()
        return RemovalEntries(names, contained { listenerOf(packageName) })
    }

    /** Whether [packageName] manages this phone or this profile: Android does not let the person remove it. */
    fun manages(packageName: String): Boolean {
        val policy = app.getSystemService(DevicePolicyManager::class.java)
        return policy.isDeviceOwnerApp(packageName) || policy.isProfileOwnerApp(packageName)
    }

    private fun namesOf(packageName: String): Map<RemovalStep, List<String>> {
        val flags = PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        val info = pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        val services = info.services.orEmpty().asList()
        val service = { permissions: Set<String> -> labels(services.filter { it.permission in permissions }) }
        val admins = info.receivers.orEmpty().filter { it.permission == Manifest.permission.BIND_DEVICE_ADMIN }
        return mapOf(
            RemovalStep.ADMIN to labels(admins),
            RemovalStep.ACCESSIBILITY to service(setOf(Manifest.permission.BIND_ACCESSIBILITY_SERVICE)),
            RemovalStep.KEYBOARD to service(setOf(Manifest.permission.BIND_INPUT_METHOD)),
            RemovalStep.AUTOFILL to service(AUTOFILL_PERMISSIONS),
        ).filterValues { it.isNotEmpty() }
    }

    private fun labels(components: List<ComponentInfo>): List<String> =
        components.map { it.loadLabel(pm).toString() }.filter { it.isNotBlank() }.distinct()

    private fun listenerOf(packageName: String): ComponentName? =
        Settings.Secure
            .getString(app.contentResolver, ENABLED_NOTIFICATION_LISTENERS)
            .orEmpty()
            .split(':')
            .firstNotNullOfOrNull { entry ->
                ComponentName.unflattenFromString(entry)?.takeIf { it.packageName == packageName }
            }
}

/** [block], or null if it fails or what it reads does not fit in memory: an app chooses how long its names are. */
@Suppress("TooGenericExceptionCaught") // Any failure of a read is «not known» here.
private inline fun <T> contained(block: () -> T): T? =
    try {
        block()
    } catch (_: Exception) {
        null
    } catch (_: OutOfMemoryError) {
        null
    }
