// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.res.Resources
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.isListed
import io.github.egt17baa.egtkorin.apps.reasonText
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.HASHES_KIND
import io.github.egt17baa.egtkorin.lists.STALKERWARE_KIND
import io.github.egt17baa.egtkorin.lists.hashSources
import io.github.egt17baa.egtkorin.lists.hashesListAt
import io.github.egt17baa.egtkorin.lists.knownMatchSentence
import io.github.egt17baa.egtkorin.lists.licensedSources
import io.github.egt17baa.egtkorin.lists.stalkerwareList
import io.github.egt17baa.egtkorin.lists.stalkerwareSources
import io.github.egt17baa.egtkorin.lists.wholeness
import io.github.egt17baa.egtkorin.ui.apps.AppDetailState
import io.github.egt17baa.egtkorin.ui.apps.AppRow
import io.github.egt17baa.egtkorin.ui.apps.appRow
import io.github.egt17baa.egtkorin.ui.apps.failureText
import io.github.egt17baa.egtkorin.ui.apps.gravity
import io.github.egt17baa.egtkorin.ui.apps.incomplete
import io.github.egt17baa.egtkorin.ui.apps.listGapText
import io.github.egt17baa.egtkorin.ui.apps.noLevelTitle
import io.github.egt17baa.egtkorin.ui.apps.partialMotives
import io.github.egt17baa.egtkorin.ui.apps.riskBesideLevel
import io.github.egt17baa.egtkorin.ui.apps.spyListGapText
import io.github.egt17baa.egtkorin.ui.apps.verdictTitle
import io.github.egt17baa.egtkorin.ui.apps.watchText

/**
 * [this] with what the stored analysis [row] says of the app, in the words of its page at [nowMs], with the lists
 * [installed] now. [fresh]: that analysis was made for this report. Without one nothing of it is given, only that it
 * found the app in a list, if it did. That it is of the very install that was read is asked by [reportText].
 */
internal fun ReportData.withAnalysis(
    row: AppScanResultEntity?,
    fresh: Boolean,
    installed: ActiveLists?,
    res: Resources,
    nowMs: Long,
): ReportData {
    val lists = row?.let { listsWith(it, installed) }.orEmpty()
    if (row == null || !fresh) return copy(lists = lists)
    val sheet =
        AppDetailState(
            packageName = row.packageName,
            loaded = true,
            row = row,
            matchSources = hashSources(installed),
            nowMs = nowMs,
            hashListAt = installed.hashesListAt(),
            hashListRead = true,
            hashListWhole = installed.wholeness(HASHES_KIND),
            stalkerwareList = stalkerwareList(installed),
            stalkerwareListRead = true,
            stalkerwareSources = stalkerwareSources(installed),
        )
    return copy(
        analysedAt =
            Read.Value(ReportAnalysis(row.versionCode, row.firstInstallTime, row.lastUpdateTime, row.scannedAtMs)),
        level = Read.Value(Level(res, sheet, row).lines()),
        reasons = Read.Value(reasonsOf(res, row)),
        lists = lists,
    )
}

/**
 * Each source of the lists that [row] matches, the one of apps used to watch somebody first. Of a list that is not the
 * installed one only the date of the match is known: its source and licence are then not read, never those of another.
 */
private fun listsWith(
    row: AppScanResultEntity,
    installed: ActiveLists?,
): List<ReportList> {
    fun of(
        kind: String,
        matchedAt: Long?,
        installedAt: Long?,
    ): List<ReportList> {
        val same = matchedAt != null && matchedAt == installedAt
        val sources = if (same) licensedSources(installed, kind) else emptyList()
        return sources
            .map { ReportList(it.name, it.licence, matchedAt) }
            .ifEmpty { listOf(ReportList(source = "", licence = null, listAtUnix = matchedAt)) }
    }
    return buildList {
        if (isListed(row)) {
            addAll(of(STALKERWARE_KIND, row.stalkerwareListAtUnix, stalkerwareList(installed).listAt))
        }
        if (row.verdict == AppVerdict.KNOWN_MALWARE) {
            addAll(of(HASHES_KIND, row.hashesListAtUnix, installed.hashesListAt()))
        }
    }
}

/** The reasons that have a text; a failed analysis gives none. */
private fun reasonsOf(
    res: Resources,
    row: AppScanResultEntity,
): List<String> =
    row.reasons
        .filter { row.status != ScanStatus.FAILED }
        .mapNotNull { name -> RiskReason.entries.firstOrNull { it.name == name } }
        .mapNotNull { reasonText(it) }
        .map { res.getString(it) }

/** What the page of the app says of its level: as there, a low risk is never what stands for it. */
private class Level(
    private val res: Resources,
    private val sheet: AppDetailState,
    private val row: AppScanResultEntity,
) {
    private val shown: AppRow = appRow(row, null)
    private val malware = row.verdict == AppVerdict.KNOWN_MALWARE
    private val failed = row.status == ScanStatus.FAILED

    /** Empty: it was all read and compared, and it has none. */
    fun lines(): List<String> {
        val watch =
            watchText(res, row, sheet.stalkerwareSources)?.let { listOf(res.getString(it.title)) + it.lines }.orEmpty()
        val first = if (malware && shown.level != WatchLevel.LISTED) risk() + watch else watch + risk()
        return first + gaps()
    }

    private fun risk(): List<String> =
        when {
            malware -> {
                val match =
                    knownMatchSentence(
                        res,
                        R.string.apps_known_malware_match,
                        R.string.apps_known_malware_match_no_sources,
                        sheet.matchSources.forMatchAt(row.hashesListAtUnix),
                    )
                listOf(res.getString(R.string.apps_verdict_known_malware), match)
            }

            failed -> {
                val why = row.failure?.let { failureText(it) } ?: R.string.apps_failure_unknown
                listOf(res.getString(R.string.apps_verdict_failed, res.getString(why)))
            }

            shown.level != null && !riskBesideLevel(shown) -> {
                emptyList()
            }

            gravity(shown) == AppVerdict.LOW && !shown.undetermined -> {
                emptyList()
            }

            else -> {
                // What a level of risk is goes with it, as on the page.
                val rated = gravity(shown) in RATED && !shown.undetermined
                listOfNotNull(verdictTitle(shown), R.string.apps_detail_risk_note.takeIf { rated }).map(res::getString)
            }
        }

    /** What could not be read, compared or finished: each one is said. */
    private fun gaps(): List<String> {
        val state = noLevelTitle(row.watchState).takeIf { shown.level != WatchLevel.LISTED }
        val partial =
            if (incomplete(row.status)) {
                partialMotives(row).map { res.getString(R.string.apps_status_partial, res.getString(it)) }
            } else {
                emptyList()
            }
        val lists =
            listOfNotNull(
                sheet.listGap?.let(::listGapText),
                sheet.spyListGap?.let { spyListGapText(it, several = false) },
                R.string.check_lists_old.takeIf { sheet.spyListOld || sheet.listsOld },
            )
        return listOfNotNull(state).map(res::getString) + partial + lists.map(res::getString)
    }

    private companion object {
        val RATED = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM)
    }
}
