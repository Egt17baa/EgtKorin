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
import io.github.egt17baa.egtkorin.ui.apps.gravity
import io.github.egt17baa.egtkorin.ui.apps.incomplete
import io.github.egt17baa.egtkorin.ui.apps.listGapText
import io.github.egt17baa.egtkorin.ui.apps.noLevelTitle
import io.github.egt17baa.egtkorin.ui.apps.partialMotives
import io.github.egt17baa.egtkorin.ui.apps.riskBesideLevel
import io.github.egt17baa.egtkorin.ui.apps.spyListGapText
import io.github.egt17baa.egtkorin.ui.apps.verdictTitle
import io.github.egt17baa.egtkorin.ui.apps.watchText

/** Whether the analysis [row] found the app in a list. */
internal fun matches(row: AppScanResultEntity?): Boolean {
    if (row == null) return false
    return isListed(row) || row.verdict == AppVerdict.KNOWN_MALWARE
}

/**
 * Whether the match of [row] with the list of spy apps is of an analysis before its own. Its date says with which list
 * the files of the row were compared: another one, or none, is not of this analysis.
 */
private fun spyMatchIsKept(
    row: AppScanResultEntity,
    installed: ActiveLists?,
): Boolean {
    val at = row.stalkerwareListAtUnix
    return isListed(row) && (at == null || at != stalkerwareList(installed).listAt)
}

/** The same of the list of known malware, whose date is that of the comparison. */
private fun malwareIsKept(
    row: AppScanResultEntity,
    installed: ActiveLists?,
): Boolean {
    val at = row.hashesListAtUnix
    return row.verdict == AppVerdict.KNOWN_MALWARE && (at == null || at != installed.hashesListAt())
}

/** Whether the app was updated, or installed again, between both. */
private fun changed(
    before: AppScanResultEntity,
    row: AppScanResultEntity,
): Boolean = before.versionCode != row.versionCode || before.lastUpdateTime != row.lastUpdateTime

/** A list that had the app in [before] does not have it in [row]. */
private fun lostOne(
    before: AppScanResultEntity,
    row: AppScanResultEntity,
): Boolean {
    val malware = AppVerdict.KNOWN_MALWARE
    return (isListed(before) && !isListed(row)) || (before.verdict == malware && row.verdict != malware)
}

/** Without the matches that are not of its analysis: the page then says that it was not compared with that list. */
private fun AppScanResultEntity.withoutKept(
    spy: Boolean,
    malware: Boolean,
): AppScanResultEntity =
    copy(
        stalkerwareMatch = stalkerwareMatch.takeUnless { spy },
        stalkerwareListAtUnix = stalkerwareListAtUnix.takeUnless { spy },
        verdict = if (malware) AppVerdict.NOT_RATED else verdict,
    )

/**
 * [this] with what the analysis [row], made for this report, says of the app, in the words of its page at [nowMs], with
 * the lists [installed] now. [before] is what was stored until then. A match that is not of this analysis is not given:
 * beside one that is, the report only says that there was an earlier one, and so it does when a list no longer has an
 * app that changed. Without an analysis, or when it only has matches of before, nothing of it is given. That it is of
 * the very install that was read is asked by [reportText].
 */
internal fun ReportData.withAnalysis(
    row: AppScanResultEntity?,
    before: AppScanResultEntity?,
    installed: ActiveLists?,
    res: Resources,
    nowMs: Long,
): ReportData {
    if (row == null || row.status == ScanStatus.FAILED) return this
    val spyKept = spyMatchIsKept(row, installed)
    val malwareKept = malwareIsKept(row, installed)
    val ofNow = row.withoutKept(spyKept, malwareKept)
    val kept = spyKept || malwareKept
    val lost = before != null && changed(before, row) && lostOne(before, row)
    return if (kept && !matches(ofNow)) {
        this
    } else {
        given(ofNow, installed, res, nowMs).copy(earlierMatchBeside = kept || lost)
    }
}

private fun ReportData.given(
    row: AppScanResultEntity,
    installed: ActiveLists?,
    res: Resources,
    nowMs: Long,
): ReportData {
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
        lists = listsWith(row, installed),
    )
}

/**
 * Each source of the lists that [row] matches, the one of apps used to watch somebody first. When the manifest of a
 * list cannot be read, neither its source nor its licence is.
 */
private fun listsWith(
    row: AppScanResultEntity,
    installed: ActiveLists?,
): List<ReportList> {
    fun of(
        kind: String,
        matchedAt: Long?,
    ): List<ReportList> =
        licensedSources(installed, kind)
            .map { ReportList(it.name, it.licence, matchedAt) }
            .ifEmpty { listOf(ReportList(source = "", licence = null, listAtUnix = matchedAt)) }
    return buildList {
        if (isListed(row)) addAll(of(STALKERWARE_KIND, row.stalkerwareListAtUnix))
        if (row.verdict == AppVerdict.KNOWN_MALWARE) addAll(of(HASHES_KIND, row.hashesListAtUnix))
    }
}

/** The reasons that have a text. */
private fun reasonsOf(
    res: Resources,
    row: AppScanResultEntity,
): List<String> =
    row.reasons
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
