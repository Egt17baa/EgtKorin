// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.Choice
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RootSignal
import io.github.egt17baa.egtkorin.apps.ScanCursor
import io.github.egt17baa.egtkorin.apps.ScanProgress
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.apps.appFacts
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow

internal const val DIGEST = "aa11"

/** One stored scan result; only what a test names differs from a complete, low-risk, user app. */
@Suppress("LongParameterList") // A test row with a default for every column.
internal fun scanRow(
    packageName: String,
    verdict: AppVerdict = AppVerdict.LOW,
    status: ScanStatus = ScanStatus.COMPLETE,
    label: String = packageName.substringAfterLast('.'),
    system: Boolean = false,
    signingDigest: String? = DIGEST,
    failure: ScanFailure? = null,
    reasons: List<String> = emptyList(),
    trackers: List<String> = emptyList(),
    trackerIssues: List<String> = emptyList(),
    files: List<ScannedFile> = listOf(ScannedFile("base.apk", "00ff", known = false, issue = null)),
) = AppScanResultEntity(
    packageName = packageName,
    label = label,
    versionName = "1.2",
    versionCode = 12,
    lastUpdateTime = 1,
    pathsKey = "/data/app/$packageName/base.apk",
    files = files,
    system = system,
    fullAnalysis = verdict != AppVerdict.NOT_RATED,
    status = status,
    failure = failure,
    verdict = verdict,
    reasons = reasons,
    trackers = trackers,
    trackerIssues = trackerIssues,
    signingDigest = signingDigest,
    hashesListAtUnix = LIST_AT,
    scannedAtMs = 1_800_000_000_000,
    watchState = WatchState.KNOWN,
    monitoringMark = MonitoringMark.NONE,
    pairValues = emptyList(),
)

/** The live facts of the app of [scanRow]: installed from a store, with a launcher icon and nothing delicate. */
internal fun liveFacts(packageName: String) =
    appFacts(packageName, version = 12, updated = 1).copy(
        requested = emptySet(),
        granted = emptySet(),
        declaresAccessibilityService = false,
        overlayAllowed = false,
    )

/** Every access read, and nobody has any. */
internal val NOBODY =
    ActiveCapabilities(
        accessibility = emptySet(),
        deviceAdmins = emptySet(),
        notificationListeners = emptySet(),
        smsApp = Choice.NOBODY,
        keyboard = Choice.NOBODY,
        autofill = Choice.NOBODY,
    )

internal fun trustOf(
    packageName: String,
    digest: String = DIGEST,
) = TrustedAppEntity(packageName, digest, 1)

/** The module's sources as mutable flows; [cursor] may be swapped for a failing flow. */
internal class FakeAppsSources(
    settings: Settings = Settings(appScanEnabled = true),
    cursor: ScanCursor = ScanCursor(initialScanDoneMs = 1),
) {
    val settings = MutableStateFlow(settings)
    val cursor = MutableStateFlow(cursor)
    val rows = MutableStateFlow<List<AppScanResultEntity>>(emptyList())
    val trust = MutableStateFlow<List<TrustedAppEntity>>(emptyList())
    val progress = MutableStateFlow(ScanProgress.IDLE)
    val fullRunning = MutableStateFlow(false)
    val root = MutableStateFlow<Set<RootSignal>>(emptySet())
    val hashListAt = MutableStateFlow<Long?>(LIST_AT)
    val hashListWhole = MutableStateFlow(ListWhole.WHOLE)
    val stalkerwareList = MutableStateFlow(StalkerwareList(LIST_AT, whole = ListWhole.WHOLE))

    @Volatile var canPost = true
    var canPostCalls = 0

    /** Thrown by the next reads of the notification state (a failed read). */
    var canPostError: Exception? = null

    fun sources(
        cursorFlow: Flow<ScanCursor> = cursor,
        fullRunningFlow: Flow<Boolean> = fullRunning,
        rootFlow: Flow<Set<RootSignal>> = root,
        hashListFlow: Flow<Long?> = hashListAt,
        stalkerwareListFlow: Flow<StalkerwareList> = stalkerwareList,
    ) = AppsSources(
        settings = settings,
        cursor = cursorFlow,
        rows = rows,
        trust = trust,
        progress = progress,
        fullRunning = fullRunningFlow,
        root = rootFlow,
        hashListAt = hashListFlow,
        hashListWhole = hashListWhole,
        stalkerwareList = stalkerwareListFlow,
        canPost = {
            canPostCalls++
            canPostError?.let { throw it }
            canPost
        },
    )
}

/** The `generated_at` of the hash list the test rows were matched with. */
internal const val LIST_AT = 1_700_000_000L

/** A module that protects: on, first scan done, nothing found, a verified hash list installed. */
internal val PROTECTING =
    AppsModuleState(
        enabled = true,
        initialDone = true,
        hashListAt = LIST_AT,
        notificationsAllowed = true,
        hashListWhole = ListWhole.WHOLE,
    )
