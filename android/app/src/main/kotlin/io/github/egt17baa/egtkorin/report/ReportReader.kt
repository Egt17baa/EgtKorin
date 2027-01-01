// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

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
 * could not be read is [Read.Failed], and takes nothing else with it. The level, the reasons, the
 * lists and the analysis that they come from are not Android's: whoever asks for the report puts them, in the words of
 * the app's page. The log does not say that a report was asked for.
 */
class ReportReader(
    private val apps: InstalledApps,
    private val permissions: GrantedPermissions,
    private val clock: () -> Long,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    /** The report of [packageName]; null when it is not installed, or no longer is once its files were read. */
    suspend fun read(packageName: String): ReportData? =
        withContext(dispatcher) {
            var asked = facts(packageName)
            var files: Read<List<ReportFileHash>> = Read.Failed
            var granted: Granted? = null
            var before = asked.facts
            var attempts = 0
            while (before != null && attempts++ < ATTEMPTS) {
                files = hashes(before)
                granted = permissions.of(packageName)
                // Its files take a while: it may be another version by now, or gone.
                val now = facts(packageName)
                if (!now.unread) asked = now
                val read = before.summary
                before = asked.facts?.takeIf { it.summary != read }
            }
            // It changed each time: these are not the files, nor the permissions, of what is said of it.
            if (before != null) {
                files = Read.Failed
                granted = null
            }
            val facts = asked.facts
            when {
                facts != null -> dataOf(facts, files, granted)
                asked.unread -> empty(packageName)
                else -> null
            }
        }

    /** What Android answered: the facts, that it is not installed (null), or nothing ([unread]). */
    private class Asked(
        val facts: AppFacts?,
        val unread: Boolean = false,
    )

    /** Whatever Android throws, the report says that it was not read. */
    @Suppress("TooGenericExceptionCaught") // Any failure of a read is logged and gives "not read".
    private fun facts(packageName: String): Asked {
        val capabilities =
            try {
                apps.capabilities()
            } catch (e: Exception) {
                safeLog(UNREADABLE, e)
                ActiveCapabilities(null, null, null)
            }
        return try {
            Asked(apps.facts(packageName, capabilities))
        } catch (e: Exception) {
            safeLog(UNREADABLE, e)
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
            safeLog(UNREADABLE, e)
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
        granted: Granted?,
    ): ReportData {
        val summary = facts.summary
        val accesses = accessesOf(facts)
        val on = accesses.filterValues { it == true }.keys.toList()
        val unread = accesses.filterValues { it == null }.keys.toList()
        return empty(summary.packageName).copy(
            // An app whose name is not read is given that of its package.
            label = if (facts.label == summary.packageName) Read.Failed else Read.Value(facts.label),
            versionCode = Read.Value(summary.versionCode),
            versionName = Read.Value(facts.versionName),
            files = files,
            certificates = readOrFailed(facts.signingDigest?.split(',')),
            firstInstall = readOrFailed(summary.firstInstallTime),
            lastUpdate = Read.Value(summary.lastUpdateTime),
            installer = installerOf(facts),
            // The origin of a system app is taken for known, whoever installed it.
            installerConfirmed = facts.origin == InstallOrigin.KNOWN_STORE && !summary.system,
            granted = if (granted == null) Read.Failed else known(granted.dangerous, granted.unread),
            grantedUnread = granted?.unread.orEmpty(),
            active = known(on, unread),
            activeUnread = unread,
            declaresVpn = readOrFailed(facts.declaresVpn),
        )
    }

    /**
     * The name that Android recorded, believed or not. None is not an answer when Android would not say, nor for a
     * system app: it counts as a store's although nobody could say who installed it.
     */
    private fun installerOf(facts: AppFacts): Read<String?> {
        val installer = facts.installerPackage
        val unsure = installer == null && (facts.origin == InstallOrigin.UNREADABLE || facts.summary.system)
        return if (unsure) Read.Failed else Read.Value(installer)
    }

    /** Whether each access is on; null: not known, of one that it could have. */
    private fun accessesOf(f: AppFacts): Map<ReportAccess, Boolean?> =
        ReportAccess.entries.associateWith { access ->
            val (on, possible) =
                when (access) {
                    ReportAccess.ACCESSIBILITY -> f.accessibilityEnabled to f.declaresAccessibilityService
                    ReportAccess.DEVICE_ADMIN -> f.deviceAdminActive to f.declaresDeviceAdmin
                    ReportAccess.NOTIFICATIONS -> f.notificationListenerEnabled to f.declaresNotificationListener
                    ReportAccess.OVERLAY -> f.overlayAllowed to null
                    ReportAccess.SMS_APP -> f.defaultSmsApp to f.asksForSms
                    ReportAccess.KEYBOARD -> f.keyboardSelected to f.declaresKeyboard
                    ReportAccess.AUTOFILL -> f.autofillSelected to f.declaresAutofill
                }
            if (on == null && possible == false) false else on
        }

    /** The report of an app of which nothing was read. */
    private fun empty(packageName: String) =
        ReportData(
            label = Read.Failed,
            packageName = packageName,
            versionCode = Read.Failed,
            versionName = Read.Failed,
            files = Read.Failed,
            certificates = Read.Failed,
            firstInstall = Read.Failed,
            lastUpdate = Read.Failed,
            installer = Read.Failed,
            installerConfirmed = false,
            granted = Read.Failed,
            grantedUnread = emptyList(),
            active = Read.Failed,
            activeUnread = emptyList(),
            declaresVpn = Read.Failed,
            analysedAt = Read.Failed,
            level = Read.Failed,
            reasons = Read.Failed,
            lists = emptyList(),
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

/** Those of which it is known; that there is none is not known while one is not. */
private fun <T> known(
    values: List<T>,
    unread: List<T>,
): Read<List<T>> = if (values.isEmpty() && unread.isNotEmpty()) Read.Failed else Read.Value(values)

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
