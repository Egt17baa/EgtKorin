// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.text.format.Formatter
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.buttonLabelColor
import io.github.egt17baa.egtkorin.ui.rejectObscuredTouches
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * The one-off result of «Analizar archivo» or «Compartir con EgtKorin» (spec Plan 5b §5.8): that it is one-off
 * (`files_picked_not_stored`), how many of the files that came were analysed when not all were (`files_picked_count`),
 * and each file with its verdict, the reasons and what could not be seen. A match or a risk offers «Mover a
 * cuarentena» only when its provider can delete the document, and says that restoring it means choosing where to save
 * it; otherwise it says to delete it from the app it came from. What a move did is said with its file's card, and that
 * of a file not shown any more apart, each by its name. The honest limit is on the same screen.
 */
@Composable
fun PickedResultScreen(
    state: PickedResultState,
    actions: PickedResultActions = PickedResultActions(),
) {
    SubScreen(stringResource(R.string.files_action_analyze), actions.onBack) {
        lateMoves(state.late, actions.onDismissLate, actions.onSeen)
        item { NoticeCard(stringResource(R.string.files_picked_not_stored)) }
        if (state.scanning) item { Scanning() }
        if (!state.scanning && state.total > state.analysed) {
            item { NoticeCard(stringResource(R.string.files_picked_count, state.analysed, state.total)) }
        }
        items(state.results, key = { it.uri.toString() }) { result ->
            val uri = result.uri
            val moved = uri in state.moved
            val shown =
                PickedMove(state.said[uri], moved, uri in state.rows, state.moving != null, actions.onSeen) {
                    actions.onDismiss(uri)
                }
            PickedCard(result, state, shown) { actions.onMove(uri) }
        }
        item { NoticeCard(stringResource(R.string.files_honest_limit)) }
        item { NoticeCard(stringResource(R.string.files_pdf_limit)) }
    }
}

@Composable
private fun Scanning() {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    GlassCard {
        Text(
            stringResource(R.string.files_full_progress_title),
            color = text,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
}

/** What a card shows of its file's move: what it [said] (null: nothing, or closed), whether it was [moved]. */
private class PickedMove(
    val said: MoveMessage?,
    val moved: Boolean,
    /** Moved, and still in the quarantine. */
    val held: Boolean,
    /** A move of any file is in flight: no button works. */
    val moving: Boolean,
    /** What it said has been on the screen. */
    val onSeen: (MoveMessage) -> Unit,
    val onDismiss: () -> Unit,
)

@Composable
private fun PickedCard(
    result: PickedResult,
    state: PickedResultState,
    move: PickedMove,
    onMove: () -> Unit,
) {
    val decision = result.decision
    val verdict = decision?.verdict ?: FileVerdict.UNSCANNED
    val status = decision?.status ?: FileStatus.FAILED
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Verdict(result, verdict, status, state)
        Details(result, move, onMove)
    }
}

@Composable
private fun Verdict(
    result: PickedResult,
    verdict: FileVerdict,
    status: FileStatus,
    state: PickedResultState,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val body = MaterialTheme.typography.bodyMedium
    GlassCard(level = GlassLevel.Medium) {
        Text(FileTexts.shownName(result.name), color = text, style = MaterialTheme.typography.titleLarge)
        val readEmpty = FileLimits.readEmpty(verdict, status, result.decision?.issues.orEmpty())
        val apkReasons =
            result.scan
                ?.apkRisk
                ?.reasons
                ?.isNotEmpty() == true
        // Compared with no list at all, it says so with its own issue: the line of old lists is not added to that.
        val compared = result.scan?.hash?.hashesLoaded == true
        val said = FileTexts.verdictTexts(verdict, status, apkReasons, readEmpty, compared && state.listsOld)
        VerdictTitle(stringResource(said.title), text)
        said.notes.forEach { note ->
            val shown = FileTexts.noteText(LocalContext.current.resources, note, state.hashSources)
            Text(shown, color = text, style = body)
        }
        result.scan?.hash?.let { hash ->
            hash.sha256?.let {
                val size = Formatter.formatFileSize(LocalContext.current, hash.size)
                Text(stringResource(R.string.files_detail_size, size), color = text, style = body)
                Text(stringResource(R.string.files_detail_sha256, it), color = text, style = body)
            } ?: Text(stringResource(R.string.files_detail_sha256_none), color = text, style = body)
        }
        state.listShownAt?.takeIf { compared }?.let {
            Text(stringResource(R.string.files_detail_list, Formats.date(it)), color = text, style = body)
        }
    }
}

/** The reasons, what could not be seen, and what the user can do about a match or a risk. */
@Composable
private fun Details(
    result: PickedResult,
    move: PickedMove,
    onMove: () -> Unit,
) {
    val decision = result.decision
    val verdict = decision?.verdict ?: FileVerdict.UNSCANNED
    val status = decision?.status ?: FileStatus.FAILED
    val risk = result.scan?.apkRisk
    val level = FileTexts.apkLevelTitle(risk?.level?.name, verdict, status)
    val apkReasons = risk?.reasons.orEmpty().map { apkReasonLine(it.name) }
    val findings = decision?.findings.orEmpty().map { findingLine(it.code, it.path) }
    val reasons = findings + apkReasons.takeIf { level == null }.orEmpty()
    if (reasons.isNotEmpty()) {
        val notes = FileTexts.reasonNotes(verdict, decision?.findings.orEmpty().map { it.code })
        Section(stringResource(R.string.files_detail_reasons), reasons, notes.map { stringResource(it) })
    }
    result.scan?.let { scan ->
        val trackers =
            scan.analysis
                ?.apk
                ?.trackers
                .orEmpty()
        ApkSections(level, apkReasons, trackers, null)
    }
    // D-4: a file read empty says it under its own title, never with the failures.
    if (decision != null && decision.issues.isNotEmpty() && !FileLimits.readEmpty(verdict, status, decision.issues)) {
        val hashOnly = FileTexts.hashOnly(decision.issues)
        val note = listOfNotNull(stringResource(R.string.files_hash_only_format).takeIf { hashOnly })
        val others = decision.issues.filterNot { hashOnly && FileTexts.isHashOnly(it) }.map { issueLine(it) }
        Section(stringResource(R.string.files_detail_not_seen), note + others)
    }
    move.said?.let { said ->
        Seen(said, { move.onSeen(said) }) { MessageCard(moveSentence(said), move.onDismiss) }
    }
    WhatToDo(result, verdict, move, onMove)
}

/** What the user can do about a match or a risk, or where it is now. */
@Composable
private fun WhatToDo(
    result: PickedResult,
    verdict: FileVerdict,
    move: PickedMove,
    onMove: () -> Unit,
) {
    if (verdict == FileVerdict.KNOWN_MALWARE || verdict == FileVerdict.RISK) {
        if (move.moved) {
            // Once its message is closed, the card still says where the file is, while it is there.
            if (move.said == null && move.held) NoticeCard(movedNotice(result))
        } else if (result.canMove) {
            MoveButton(enabled = !move.moving, onMove = onMove)
            NoticeCard(stringResource(R.string.files_picked_restore_may_not_return))
        } else {
            NoticeCard(stringResource(R.string.files_picked_delete_from_source))
        }
    }
}

@Composable
private fun movedNotice(result: PickedResult): String {
    val moved = FileMoveOutcome.Moved(id = "", sourceLeft = result.sourceLeft)
    return moveSentence(MoveMessage(FileTexts.messageName(result.name), moved))
}

/**
 * A button that moves a file to the quarantine ([label]: «Mover a cuarentena», or «Reintentar» on a file's sheet): a
 * touch under another app's window does nothing and says why (CRY-020, CRY-022). Shared by this screen and
 * [FileDetailScreen].
 */
@Composable
internal fun MoveButton(
    enabled: Boolean,
    onMove: () -> Unit,
    label: String = stringResource(R.string.files_alert_quarantine),
) {
    var blocked by remember { mutableStateOf(false) }
    val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    GlassCard {
        OutlinedButton(
            onClick = {
                blocked = false
                onMove()
            },
            enabled = enabled,
            modifier = Modifier.rejectObscuredTouches { blocked = true }.fillMaxWidth().heightIn(min = MIN_TOUCH),
        ) {
            Text(
                label,
                color = buttonLabelColor(color, enabled),
                style = MaterialTheme.typography.labelLarge,
            )
        }
        if (blocked) ObscuredTouchNote(color)
    }
}
