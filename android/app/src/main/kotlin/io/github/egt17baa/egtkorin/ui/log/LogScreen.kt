// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.log

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.text
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.text.DisplayText
import io.github.egt17baa.egtkorin.ui.ConfirmedButton
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.allow.messageText
import io.github.egt17baa.egtkorin.ui.categoryText
import io.github.egt17baa.egtkorin.ui.rememberObscuredGuard
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** Recent blocks (domain, category, app, time), a category filter and «Permitir este dominio» (spec Plan 4 §6.5). */
@Composable
fun LogScreen(
    state: LogState,
    modifier: Modifier = Modifier,
    actions: LogActions = LogActions(),
) {
    SubScreen(stringResource(R.string.open_log), actions.onBack, modifier) {
        item { CategoryFilter(state.filter, actions.onFilter) }
        if (state.items.isNotEmpty()) item { ClearLog(actions.onClear) }
        state.message?.let { message ->
            item { MessageCard(messageText(message), actions.onDismissMessage) }
        }
        if (!state.failed && state.visible.isNotEmpty()) item { LogAppNote() }
        when {
            state.failed -> item { NoticeCard(stringResource(R.string.load_failed)) }
            !state.loading && state.visible.isEmpty() -> item { NoticeCard(stringResource(R.string.log_empty)) }
            else -> items(state.visible, key = { it.id }) { LogRow(it, actions.onAllow) }
        }
    }
}

@Composable
private fun CategoryFilter(
    selected: FilterCategory?,
    onFilter: (FilterCategory?) -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Chip(stringResource(R.string.log_filter_all), selected == null) { onFilter(null) }
        FilterCategory.entries.forEach { c ->
            Chip(stringResource(categoryText(c)), selected == c) { onFilter(c) }
        }
    }
}

@Composable
private fun ClearLog(onClear: () -> Unit) {
    val color = LocalAuroraColors.current.onBase
    // Erasing what was blocked: refused under another app's window (review andc M5).
    val guard = rememberObscuredGuard()
    OutlinedButton(
        onClick = {
            guard.clear()
            onClear()
        },
        modifier = guard.modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
    ) {
        Text(stringResource(R.string.action_clear_log), color = color)
    }
    if (guard.blocked) ObscuredTouchNote(color)
}

@Composable
private fun Chip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = { Text(label, color = LocalAuroraColors.current.onBase) },
        modifier = Modifier.heightIn(min = MIN_TOUCH),
    )
}

/** Once, above the rows: why almost none says which app asked. */
@Composable
private fun LogAppNote() =
    Text(
        stringResource(R.string.log_app_rarely_known),
        color = LocalAuroraColors.current.onBase,
        style = MaterialTheme.typography.bodyMedium,
    )

/** [domain] as it is drawn: a long one goes to the next line after one of its dots. Only for drawing it. */
private fun brokenAtDots(domain: String): String = domain.replace(".", ".$BREAK_HERE")

private const val BREAK_HERE = '\u200B'

@Composable
private fun LogRow(
    item: LogItem,
    onAllow: (String, FilterCategory) -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    // Rows stored before the labels were cleaned may hold raw text: both are cleaned for showing (general audit A-I4).
    val app = DisplayText.label(item.appLabel)
    val domain = DisplayText.domain(item.domain)
    val category = stringResource(categoryText(item.category))
    val time = Formats.dateTime(item.timeMs)
    // Hardly ever known: a row without it names none, and the top of the log says why (LogAppNote).
    val meta =
        if (app == null) {
            stringResource(R.string.log_item_meta_no_app, category, time)
        } else {
            stringResource(R.string.log_item_meta, category, app, time)
        }
    GlassCard {
        Text(
            brokenAtDots(domain),
            color = text,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { this.text = AnnotatedString(domain) },
        )
        Text(meta, color = text, style = MaterialTheme.typography.bodyMedium)
        if (item.allowed) {
            Text(stringResource(R.string.log_allowed), color = text, style = MaterialTheme.typography.labelLarge)
        } else if (item.category in LogViewModel.DANGER && dangerRisk(item.category) == null) {
            // A dangerous category with no risk text of its own is never offered (review m3).
            Text(stringResource(R.string.danger_not_allowable), color = text)
        } else if (item.category in LogViewModel.DANGER) {
            // Allow-categories: only after a confirmation that names the risk, and for this block's category only.
            val risk = checkNotNull(dangerRisk(item.category))
            ConfirmedButton(
                label = stringResource(R.string.action_allow_domain),
                title = stringResource(R.string.allow_danger_title),
                text = stringResource(risk, domain),
                confirmLabel = stringResource(R.string.allow_danger_confirm),
            ) { onAllow(item.domain, item.category) }
        } else {
            val description = stringResource(R.string.allow_domain_description, domain)
            // Allowing a blocked domain under another app's window is refused (general audit A-I9).
            val guard = rememberObscuredGuard()
            OutlinedButton(
                onClick = {
                    guard.clear()
                    onAllow(item.domain, item.category)
                },
                modifier =
                    guard.modifier
                        .fillMaxWidth()
                        .heightIn(min = MIN_TOUCH)
                        .semantics { contentDescription = description },
            ) {
                Text(stringResource(R.string.action_allow_domain), color = text)
            }
            if (guard.blocked) ObscuredTouchNote(text)
        }
    }
}

/** The risk a confirmation names for a block of [category]; none for a category that is not dangerous. */
private fun dangerRisk(category: FilterCategory): Int? =
    when (category) {
        FilterCategory.PHISHING -> R.string.allow_danger_text_phishing
        FilterCategory.MALWARE -> R.string.allow_danger_text_malware
        FilterCategory.ADS, FilterCategory.TRACKERS -> null
    }
