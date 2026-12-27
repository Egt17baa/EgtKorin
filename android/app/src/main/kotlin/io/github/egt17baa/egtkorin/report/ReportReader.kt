// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.Manifest
import android.app.role.RoleManager
import android.os.Build
import io.github.egt17baa.egtkorin.BuildConfig
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.InstallOrigin
import io.github.egt17baa.egtkorin.apps.InstalledApps
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * Reads what a report says of one app, all of it at that moment: nothing comes from the row of an earlier scan. What
 * could not be read is [Read.Failed], and takes nothing else with it. The level, the reasons and the list are not
 * Android's: whoever asks for the report puts them, in the words of the app's page.
 */
class ReportReader(
    private val apps: InstalledApps,
    private val clock: () -> Long,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    /** The report of [packageName]; null when it is not installed, or no longer is once its files were read. */
    suspend fun read(packageName: String): ReportData? =
        withContext(dispatcher) {
            var asked = facts(packageName)
            var files: Read<List<ReportFileHash>> = Read.Failed
            var before = asked.facts
            var attempts = 0
            while (before != null && attempts++ < ATTEMPTS) {
                files = hashes(before)
                // Its files take a while: it may be another version by now, or gone.
                val now = facts(packageName)
                if (!now.unread) asked = now
                val read = before.summary
                before = asked.facts?.takeIf { it.summary != read }
            }
            // It changed each time: these are not the files of what is said of it.
            if (before != null) files = Read.Failed
            val facts = asked.facts
            when {
                facts != null -> dataOf(facts, files)
                asked.unread -> empty(packageName)
                else -> null
            }
        }

    /** What Android answered: the facts, that it is not installed (null), or nothing ([unread]). */
    private class Asked(
        val facts: AppFacts?,
        val unread: Boolean = false,
    )

    @Suppress("TooGenericExceptionCaught") // Whatever Android throws: the report says that it was not read.
    private fun facts(packageName: String): Asked {
        val capabilities =
            try {
                apps.capabilities()
            } catch (e: Exception) {
                safeLog("report: accesses unreadable", e)
                ActiveCapabilities(null, null, null)
            }
        return try {
            Asked(apps.facts(packageName, capabilities))
        } catch (e: Exception) {
            safeLog("report: app unreadable", e)
            Asked(null, unread = true)
        }
    }

    private suspend fun hashes(facts: AppFacts): Read<List<ReportFileHash>> {
        val paths = facts.summary.apkPaths
        if (paths.isEmpty()) return Read.Failed
        return Read.Value(paths.map { path -> File(path).let { ReportFileHash(it.name, hash(it)) } })
    }

    private suspend fun hash(file: File): Read<String> =
        try {
            FileInputStream(file).use { Read.Value(digestOf(it)) }
        } catch (e: IOException) {
            safeLog("report: file of the app unreadable", e)
            Read.Failed
        }

    private suspend fun digestOf(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(BUFFER)
        var n = input.read(buffer)
        while (n >= 0) {
            currentCoroutineContext().ensureActive()
            digest.update(buffer, 0, n)
            n = input.read(buffer)
        }
        return digest.digest().toHex()
    }

    private fun dataOf(
        facts: AppFacts,
        files: Read<List<ReportFileHash>>,
    ): ReportData {
        val summary = facts.summary
        val accesses = accessesOf(facts)
        val on = accesses.filterValues { it == true }.keys.toList()
        val unread = accesses.filterValues { it == null }.keys.toList()
        return empty(summary.packageName).copy(
            // An app whose name is not read is given that of its package.
            label = if (facts.label == summary.packageName) Read.Failed else Read.Value(facts.label),
            version = Read.Value(listOfNotNull(facts.versionName, "(${summary.versionCode})").joinToString(" ")),
            files = files,
            certificates = readOrFailed(facts.signingDigest?.split(',')),
            firstInstall = readOrFailed(summary.firstInstallTime),
            lastUpdate = Read.Value(summary.lastUpdateTime),
            installer = installerOf(facts),
            granted = Read.Value(facts.granted.map { it.permission }.sorted()),
            active = if (on.isEmpty() && unread.isNotEmpty()) Read.Failed else Read.Value(on),
            activeUnread = unread,
        )
    }

    /** A system app counts as a store's although nobody could say who installed it: then none is not an answer. */
    private fun installerOf(facts: AppFacts): Read<String?> {
        val installer = facts.installerPackage
        val unsure = facts.origin == InstallOrigin.UNREADABLE || (facts.summary.system && installer == null)
        return if (unsure) Read.Failed else Read.Value(installer)
    }

    /** Each access by Android's own name for it, and whether it is on; null: not known, of one that it could have. */
    private fun accessesOf(f: AppFacts): Map<String, Boolean?> {
        fun state(
            on: Boolean?,
            possible: Boolean?,
        ): Boolean? = if (on == null && possible == false) false else on
        return linkedMapOf(
            Manifest.permission.BIND_ACCESSIBILITY_SERVICE to
                state(f.accessibilityEnabled, f.declaresAccessibilityService),
            Manifest.permission.BIND_DEVICE_ADMIN to state(f.deviceAdminActive, f.declaresDeviceAdmin),
            Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE to
                state(f.notificationListenerEnabled, f.declaresNotificationListener),
            Manifest.permission.SYSTEM_ALERT_WINDOW to f.overlayAllowed,
            RoleManager.ROLE_SMS to state(f.defaultSmsApp, f.asksForSms),
            Manifest.permission.BIND_INPUT_METHOD to state(f.keyboardSelected, f.declaresKeyboard),
            Manifest.permission.BIND_AUTOFILL_SERVICE to state(f.autofillSelected, f.declaresAutofill),
        )
    }

    /** The report of an app of which nothing was read. */
    private fun empty(packageName: String) =
        ReportData(
            label = Read.Failed,
            packageName = packageName,
            version = Read.Failed,
            files = Read.Failed,
            certificates = Read.Failed,
            firstInstall = Read.Failed,
            lastUpdate = Read.Failed,
            installer = Read.Failed,
            granted = Read.Failed,
            active = Read.Failed,
            levelLines = emptyList(),
            reasons = emptyList(),
            list = null,
            phoneModel = Build.MODEL,
            androidVersion = Build.VERSION.RELEASE,
            appVersion = BuildConfig.VERSION_NAME,
            madeAtMs = clock(),
        )

    private fun <T : Any> readOrFailed(value: T?): Read<T> = if (value == null) Read.Failed else Read.Value(value)

    private companion object {
        const val ATTEMPTS = 2
        const val BUFFER = 64 * 1024
    }
}

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
