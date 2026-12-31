// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.help.StillVisibleLink
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * «Lista de apps» (decisions D13): the main section, then «Apps del sistema»; a lazy list (hundreds of rows). With the
 * module off the stored rows stay, under a line that says they may be out of date.
 */
@Composable
fun AppListScreen(
    state: AppListState,
    actions: AppListActions = AppListActions(),
) {
    SubScreen(stringResource(R.string.apps_open_list), actions.onBack) {
        // Before the rows: there may be hundreds of them.
        item { StillVisibleLink(actions.onStillVisible) }
        if (!state.enabled) item { NoticeCard(stringResource(R.string.apps_stale_results)) }
        val gap = state.listGap.takeIf { !state.unreadable }
        if (gap != null) item { NoticeCard(stringResource(listGapText(gap))) }
        val spyGap = state.spyListGap.takeIf { !state.unreadable }
        if (spyGap != null) item { NoticeCard(stringResource(spyListGapText(spyGap, several = true))) }
        if (!state.unreadable && state.listsOld) item { NoticeCard(stringResource(R.string.check_lists_old)) }
        if (state.unreadable) item { NoticeCard(stringResource(R.string.apps_list_unreadable)) }
        val empty = state.main.isEmpty() && state.system.isEmpty()
        if (state.loaded && !state.unreadable && empty) item { NoticeCard(stringResource(R.string.apps_list_empty)) }
        rows(state.main, actions.onOpen)
        if (state.system.isNotEmpty()) {
            item { SectionHeading(stringResource(R.string.apps_list_section_system)) }
            rows(state.system, actions.onOpen)
        }
    }
}

private fun LazyListScope.rows(
    rows: List<AppRow>,
    onOpen: (String) -> Unit,
) {
    items(rows, key = { it.packageName }) { row -> AppListRow(row) { onOpen(row.packageName) } }
}

@Composable
private fun SectionHeading(text: String) {
    Text(
        text,
        color = LocalAuroraColors.current.onBase,
        style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.padding(top = 8.dp).heightIn(min = MIN_TOUCH).semantics { heading() },
    )
}

/** One row: the label, then what it was found to be and its marks; announced as one button. */
@Composable
private fun AppListRow(
    row: AppRow,
    onClick: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val amber = hiddenOrListed(row.level)
    val details = rowDetails(row)
    // The name first (a list is browsed by name), framed as a name, never heard as a statement.
    val description = (listOf(stringResource(R.string.apps_label_named, row.label)) + details).joinToString(". ")
    Row(
        Modifier
            .fillMaxWidth()
            .watchGlass(GlassLevel.Medium, amber)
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
        horizontalArrangement = Arrangement.spacedBy(ICON_GAP),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (amber) Lifebuoy()
        Column {
            Text(row.label, color = text, style = MaterialTheme.typography.titleMedium)
            Text(details.joinToString(" · "), color = text, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun rowDetails(row: AppRow): List<String> =
    buildList {
        rowTitles(row).forEach { add(stringResource(it).removeSuffix(".")) }
        if (incomplete(row.status)) add(stringResource(R.string.apps_list_partial))
        if (row.trusted) add(stringResource(R.string.apps_list_trusted))
        if (row.system) add(stringResource(R.string.apps_list_system))
        if (row.trackers > 0) add(stringResource(R.string.apps_list_trackers, row.trackers))
    }
