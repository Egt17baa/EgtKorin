// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScannedFile

internal const val WATCHED = "com.example.app"

/** What an app with no icon, from no known store and with accesses is found to have. */
internal val HIDDEN_REASONS =
    listOf(
        RiskReason.ACCESSIBILITY_ACTIVE,
        RiskReason.HIDDEN_FROM_LAUNCHER,
        RiskReason.UNKNOWN_SOURCE,
        RiskReason.SMS,
        RiskReason.BACKGROUND_LOCATION,
    ).map { it.name }

internal fun declaredRow(
    mark: MonitoringMark = MonitoringMark.CHILD,
    verdict: AppVerdict = AppVerdict.LOW,
) = scanRow(WATCHED, verdict).copy(watchLevel = WatchLevel.DECLARED, monitoringMark = mark)

internal fun capableRow(verdict: AppVerdict = AppVerdict.MEDIUM) =
    scanRow(WATCHED, verdict, reasons = HIDDEN_REASONS - RiskReason.HIDDEN_FROM_LAUNCHER.name)
        .copy(watchLevel = WatchLevel.CAPABLE)

private fun highRow() = scanRow(WATCHED, AppVerdict.HIGH, reasons = HIDDEN_REASONS)

internal fun hiddenRow() = highRow().copy(watchLevel = WatchLevel.HIDDEN_ACCESS)

/** [this] row, in the list of apps used to watch somebody. */
internal fun AppScanResultEntity.listed(match: StalkerwareMatch = StalkerwareMatch.FILE) =
    copy(stalkerwareMatch = match, stalkerwareListAtUnix = LIST_AT)

internal fun listedRow(match: StalkerwareMatch = StalkerwareMatch.FILE) = highRow().listed(match)

internal fun malwareRow() =
    scanRow(
        WATCHED,
        AppVerdict.KNOWN_MALWARE,
        files = listOf(ScannedFile("base.apk", "ab".repeat(32), known = true, issue = null)),
    )
