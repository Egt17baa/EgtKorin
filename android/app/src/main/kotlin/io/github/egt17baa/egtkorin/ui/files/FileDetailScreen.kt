// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.text.format.Formatter
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.TrackerInfo
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.LinkCard
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.apps.trackerLine
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * A file's details (spec Plan 5b §5.8): the verdict and its sentence, the reasons in plain words, the clean name with
 * its folder, the size, the full SHA-256 (legal opinion C1), the dates of the analysis and of the list, and what could
 * not be seen; «Mover a cuarentena» for a risk, «Reintentar» for a known match whose move failed (final review I1),
 * «Ver en la cuarentena». The honest limit is on the same screen (C2).
 */
@Composable
fun FileDetailScreen(
    state: FileDetailState,
    actions: FileDetailActions = FileDetailActions(),
) {
    SubScreen(stringResource(R.string.files_detail_title), actions.onBack) {
        val row = state.row
        when {
            state.unreadable -> {
                item { NoticeCard(stringResource(R.string.files_results_unreadable)) }
            }

            row != null -> {
                item {
                    Details(
                        row,
                        state.trackers,
                        FileTexts.pendingAgain(row, state.analyzerVersion),
                        state.hashListAt,
                        state.hashSources,
                    )
                }
            }

            state.loaded && state.shownOutcome !is FileMoveOutcome.Moved -> {
                item { NoticeCard(stringResource(R.string.files_detail_not_found)) }
            }
        }
        state.shownOutcome?.let { outcome -> item { MessageCard(outcomeText(outcome), actions.onDismiss) } }
        if (row != null && state.canMove) {
            item { MoveButton(!state.moving, actions.onMove) }
        }
        if (row != null && state.canRetry) {
            item { MoveButton(!state.moving, actions.onMove, stringResource(R.string.files_action_retry_move)) }
        }
        val moved = (state.shownOutcome as? FileMoveOutcome.Moved)?.id
        item { LinkCard(stringResource(R.string.files_action_view_quarantine)) { actions.onOpenQuarantine(moved) } }
        item { NoticeCard(stringResource(R.string.files_honest_limit)) }
    }
}

@Composable
private fun Details(
    row: FileScanResultEntity,
    trackers: Map<String, TrackerInfo>?,
    /** [FileTexts.pendingAgain]: no verdict of that analysis, no APK level; it waits for a read (decisions-7 §19.3). */
    pendingAgain: Boolean,
    /** `generated_at` of the hash list installed now; null: none, or unknown. */
    hashListAt: Long?,
    /** The installed hash list's sources, named by a known match's sentence of that generation (Tasks 23b, M-4). */
    hashSources: HashSources,
) {
    // [FileTexts.notRematched] (GAP-2, §48.2): not «Sin coincidencias» nor its note; the existing text that files have
    // not been compared with the installed list stands as the title. An APK's level is kept: it is of this version.
    val notRematched = FileTexts.notRematched(row, hashListAt)
    // No list installed (or none readable): the list screen's own text says so, never «the installed list» (m2).
    val noHashList = hashListAt == null
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val body = MaterialTheme.typography.bodyMedium
    // Decisions-7 §43.4 (D-4): a file read empty has its own title and says what was read under it, never under
    // «Lo que no se pudo ver» with the failures.
    val readEmpty = FileLimits.readEmpty(row)
    GlassCard(level = GlassLevel.Medium) {
        Text(FileTexts.nameOf(row.path), color = text, style = MaterialTheme.typography.titleLarge)
        if (pendingAgain) {
            VerdictTitle(stringResource(R.string.files_detail_pending_again), text)
        } else if (notRematched) {
            val gap = if (noHashList) R.string.files_gap_no_hash_list else R.string.files_gap_not_rematched
            VerdictTitle(stringResource(gap), text)
        } else {
            VerdictTitle(stringResource(FileTexts.verdictTitle(row.verdict, row.status, readEmpty)), text)
            FileTexts
                .verdictNote(row.verdict, row.status, apkReasons = row.apkReasons.isNotEmpty(), readEmpty = readEmpty)
                ?.let { note ->
                    val names = hashSources.forMatchAt(row.hashesListAtUnix)
                    val shown = FileTexts.noteText(LocalContext.current.resources, note, names)
                    Text(shown, color = text, style = body)
                }
        }
        row.moveFailure?.let { Text(stringResource(FileTexts.moveFailureText(it)), color = text, style = body) }
        detailLines(row).forEach { Text(it, color = text, style = body) }
    }
    val level = FileTexts.apkLevelTitle(row.apkRisk, row.verdict, row.status).takeUnless { pendingAgain }
    val apkReasons = row.apkReasons.map { apkReasonLine(it) }
    val reasons = row.findings.map { findingLine(it.code, it.path) } + apkReasons.takeIf { level == null }.orEmpty()
    if (reasons.isNotEmpty()) Section(stringResource(R.string.files_detail_reasons), reasons)
    ApkSections(level, apkReasons, row.apkTrackers, trackers)
    if (row.issues.isNotEmpty() && !readEmpty) {
        // «Este formato solo se compara por su hash» stands for its own issue code (spec §5.8).
        val hashOnly = FileTexts.hashOnly(row.issues)
        val note = listOfNotNull(stringResource(R.string.files_hash_only_format).takeIf { hashOnly })
        val others = row.issues.filterNot { hashOnly && FileTexts.isHashOnly(it) }.map { issueLine(it) }
        Section(stringResource(R.string.files_detail_not_seen), note + others)
    }
}

/** Folder, size, full SHA-256, the analysis date and the list's. */
@Composable
private fun detailLines(row: FileScanResultEntity): List<String> {
    val size = Formatter.formatFileSize(LocalContext.current, row.size)
    return listOfNotNull(
        FileTexts.folderOf(row.path)?.let { stringResource(R.string.files_detail_folder, it) },
        stringResource(R.string.files_detail_size, size),
        row.sha256?.let { stringResource(R.string.files_detail_sha256, it) }
            ?: stringResource(R.string.files_detail_sha256_none),
        stringResource(R.string.files_detail_scanned, Formats.dateTime(row.scannedAtMs)),
        row.hashesListAtUnix?.let { stringResource(R.string.files_detail_list, Formats.date(it)) }
            ?: stringResource(R.string.files_detail_no_list),
    )
}

@Composable
internal fun findingLine(
    code: String,
    inside: String?,
): String {
    val text = FileTexts.findingText(code)?.let { stringResource(it) } ?: code
    return inside?.let { "$text (${FileTexts.shownName(it)})" } ?: text
}

@Composable
internal fun issueLine(code: String): String = FileTexts.issueText(code)?.let { stringResource(it) } ?: code

@Composable
internal fun Section(
    title: String,
    lines: List<String>,
    note: String? = null,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    GlassCard {
        Text(
            title,
            color = text,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() },
        )
        lines.forEach { Text("• $it", color = text, style = MaterialTheme.typography.bodyMedium) }
        note?.let { Text(it, color = text, style = MaterialTheme.typography.bodyMedium) }
    }
}

/** One APK risk reason (a `RiskReason` name) as the app texts say it. */
@Composable
internal fun apkReasonLine(name: String): String = FileTexts.apkReasonText(name)?.let { stringResource(it) } ?: name

/** The verdict's title: a heading, the first one of a file's details (review NB-1: TalkBack moves by headings). */
@Composable
internal fun VerdictTitle(
    title: String,
    color: Color,
) = Text(
    title,
    color = color,
    style = MaterialTheme.typography.titleMedium,
    modifier = Modifier.semantics { heading() },
)

/**
 * An APK file's risk (audit verdict seam I2): the section with its [level] ([FileTexts.apkLevelTitle], null: none)
 * and [reasons], and the SDKs found in its code with their note.
 */
@Composable
internal fun ApkSections(
    level: Int?,
    reasons: List<String>,
    trackers: List<String>,
    names: Map<String, TrackerInfo>?,
) {
    if (level != null) Section(stringResource(R.string.files_detail_apk_title, stringResource(level)), reasons)
    if (trackers.isNotEmpty()) {
        Section(
            stringResource(R.string.apps_trackers_title),
            trackers.map { trackerLine(it, names?.get(it)) },
            stringResource(R.string.files_detail_apk_trackers_note),
        )
    }
}

@Composable
private fun outcomeText(outcome: FileMoveOutcome): String =
    when (outcome) {
        is FileMoveOutcome.Moved -> {
            stringResource(R.string.files_detail_moved)
        }

        is FileMoveOutcome.NotMoved -> {
            stringResource(outcome.why?.let(FileTexts::moveFailureText) ?: R.string.files_move_failed_other)
        }
    }
