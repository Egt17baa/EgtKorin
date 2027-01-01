// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.collapse
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.expand
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/**
 * The file results (spec Plan 5b §5.8): only the files with something to say, by gravity; the «Sin coincidencias» are
 * only counted. The honest limit is always on this screen (legal opinion C2), first. The files read empty are never
 * among the listed rows: one counted line, last, opens their list, each titled «Leído vacío».
 */
@Composable
fun FilesScreen(
    state: FilesListState,
    actions: FilesListActions = FilesListActions(),
) {
    // D-4: the files read empty are one counted line, last, that opens and closes their list.
    var readEmptyOpen by rememberSaveable { mutableStateOf(false) }
    val ready = state.loaded && !state.unreadable
    SubScreen(stringResource(R.string.files_results_title), actions.onBack) {
        item { NoticeCard(stringResource(R.string.files_honest_limit)) }
        item { NoticeCard(stringResource(R.string.files_pdf_limit)) }
        if (ready) wholeness(state)
        if (state.unreadable) item { NoticeCard(stringResource(R.string.files_results_unreadable)) }
        if (ready && state.rows.isEmpty() && state.readEmpty.isEmpty()) {
            item { NoticeCard(stringResource(R.string.files_results_empty)) }
        }
        items(state.rows, key = { it.path }) { row -> FileListRow(row) { actions.onOpen(row.path) } }
        if (ready) noMatchCount(state)
        // Never «sin coincidencias» for a result of another analyzer version.
        if (ready && state.pendingAgain > 0) {
            item { NoticeCard(stringResource(R.string.files_gap_analyzer_updated)) }
        }
        // GAP-2: nor for a result compared with an older hash list, or with none installed now.
        if (ready && state.notRematched > 0) {
            val gap = if (state.noHashList) R.string.files_gap_no_hash_list else R.string.files_gap_not_rematched
            item { NoticeCard(stringResource(gap)) }
        }
        if (ready) readEmptyItems(state.readEmpty, readEmptyOpen, actions.onOpen) { readEmptyOpen = !readEmptyOpen }
    }
}

/** What the installed hash list lacks, said once; nothing when it came out whole. */
private fun LazyListScope.wholeness(state: FilesListState) {
    val text = state.wholenessText ?: return
    item { NoticeCard(stringResource(text)) }
}

/** The files with no match, only counted. An old list is said once, beside the count, which stays as it is. */
private fun LazyListScope.noMatchCount(state: FilesListState) {
    if (state.listsOld) item { NoticeCard(stringResource(R.string.check_lists_old)) }
    val n = state.noMatch
    item { NoticeCard(pluralStringResource(R.plurals.files_results_no_match_count, n, n)) }
}

/**
 * D-4: the line that counts the files read empty ([rows]; none: nothing) and, while [open], their
 * rows under it, each titled «Leído vacío». A tap on the line opens or closes the list ([onToggle]).
 */
private fun LazyListScope.readEmptyItems(
    rows: List<FileRow>,
    open: Boolean,
    onOpen: (String) -> Unit,
    onToggle: () -> Unit,
) {
    if (rows.isEmpty()) return
    val count = rows.size
    item { ReadEmptyLine(pluralStringResource(R.plurals.files_results_read_empty_count, count, count), open, onToggle) }
    if (open) items(rows, key = { it.path }) { row -> FileListRow(row) { onOpen(row.path) } }
}

/**
 * Re-review m-6: the counted line opens its list in place, so it is no `LinkCard` (whose «›» opens another
 * screen): its chevron points down or up and is not read out; TalkBack hears whether the list is [open] (its state)
 * and may open or close it (expand, collapse), as a tap does ([onToggle]). One ≥ 56 dp target.
 */
@Composable
private fun ReadEmptyLine(
    label: String,
    open: Boolean,
    onToggle: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val said =
        stringResource(if (open) R.string.files_results_read_empty_open else R.string.files_results_read_empty_closed)
    Row(
        Modifier
            .fillMaxWidth()
            .glass(GlassLevel.Medium)
            .clickable(role = Role.Button, onClick = onToggle)
            .heightIn(min = 56.dp)
            .padding(16.dp)
            .semantics {
                stateDescription = said
                if (open) {
                    collapse {
                        onToggle()
                        true
                    }
                } else {
                    expand {
                        onToggle()
                        true
                    }
                }
            },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, color = text, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
        Text(
            if (open) "▴" else "▾",
            color = text,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.clearAndSetSemantics {},
        )
    }
}

/** One file: its clean name, then its verdict and folder; announced as one button. */
@Composable
private fun FileListRow(
    row: FileRow,
    onClick: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val (line, description) = fileRowTexts(row)
    Column(
        Modifier
            .fillMaxWidth()
            .glass(GlassLevel.Medium)
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = 56.dp)
            .padding(horizontal = 16.dp, vertical = 12.dp)
            .clearAndSetSemantics {
                contentDescription = description
                role = Role.Button
                onClick {
                    onClick()
                    true
                }
            },
    ) {
        Text(row.name, color = text, style = MaterialTheme.typography.titleMedium)
        Text(line, color = text, style = MaterialTheme.typography.bodyMedium)
    }
}

/** What a file's list row shows ([line]: its verdict and folder) and what TalkBack says of it ([description]). */
internal data class FileRowTexts(
    val line: String,
    val description: String,
)

/**
 * The list row's texts of [row]: the verdict's title, an APK's level where [FileRow.apkRisk] is set, or that it waits
 * for a read where [FileRow.pendingAgain] is set.
 */
@Composable
internal fun fileRowTexts(row: FileRow): FileRowTexts {
    val level = row.apkRisk?.let(FileTexts::apkRiskText)
    val verdict =
        when {
            row.pendingAgain -> stringResource(R.string.files_detail_pending_again)
            level != null -> stringResource(R.string.files_detail_apk_title, stringResource(level))
            else -> stringResource(FileTexts.verdictTitle(row.verdict, row.status, row.readEmpty))
        }
    val details = listOf(verdict, row.folder).filter { it.isNotEmpty() }
    return FileRowTexts(details.joinToString(" · "), (listOf(row.name) + details).joinToString(". "))
}
