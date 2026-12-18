// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/**
 * The file results (spec Plan 5b §5.8): only the files with something to say, by gravity; the «Sin coincidencias» are
 * only counted. The honest limit is always on this screen (legal opinion C2), first.
 */
@Composable
fun FilesScreen(
    state: FilesListState,
    actions: FilesListActions = FilesListActions(),
) {
    SubScreen(stringResource(R.string.files_results_title), actions.onBack) {
        item { NoticeCard(stringResource(R.string.files_honest_limit)) }
        if (state.unreadable) item { NoticeCard(stringResource(R.string.files_results_unreadable)) }
        if (state.loaded && !state.unreadable && state.rows.isEmpty()) {
            item { NoticeCard(stringResource(R.string.files_results_empty)) }
        }
        items(state.rows, key = { it.path }) { row -> FileListRow(row) { actions.onOpen(row.path) } }
        if (state.loaded && !state.unreadable) {
            item { NoticeCard(stringResource(R.string.files_results_no_match_count, state.noMatch)) }
        }
        // Decisions-7 §17 V1: never «sin coincidencias» for a result of another analyzer version.
        if (state.loaded && !state.unreadable && state.pendingAgain > 0) {
            item { NoticeCard(stringResource(R.string.files_gap_analyzer_updated)) }
        }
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
 * for a read where [FileRow.pendingAgain] is set (decisions-7 §23.6).
 */
@Composable
internal fun fileRowTexts(row: FileRow): FileRowTexts {
    val level = row.apkRisk?.let(FileTexts::apkRiskText)
    val verdict =
        when {
            row.pendingAgain -> stringResource(R.string.files_detail_pending_again)
            level != null -> stringResource(R.string.files_detail_apk_title, stringResource(level))
            else -> stringResource(FileTexts.verdictTitle(row.verdict, row.status))
        }
    val details = listOf(verdict, row.folder).filter { it.isNotEmpty() }
    return FileRowTexts(details.joinToString(" · "), (listOf(row.name) + details).joinToString(". "))
}
