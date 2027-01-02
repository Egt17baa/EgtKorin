// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.lists.UpdateRequest
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.LinkCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.SectionTitle
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.listsDateText
import io.github.egt17baa.egtkorin.ui.rememberObscuredGuard
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** Outgoing DNS and list updates (spec Plan 4 §6.5), the licences and the legal pages. */
@Composable
fun SettingsScreen(
    state: SettingsState,
    modifier: Modifier = Modifier,
    actions: SettingsActions = SettingsActions(),
) {
    SubScreen(stringResource(R.string.open_settings), actions.onBack, modifier) {
        if (state.failed) item { NoticeCard(stringResource(R.string.settings_failed)) }
        item { UpstreamCard(state, actions.onUpstream) }
        item { UpdatesCard(state, actions) }
        item { FilterLimits() }
        item { LinkCard(stringResource(R.string.licenses_open), onClick = actions.onLicenses) }
        items(LegalPage.entries) { LinkCard(stringResource(it.label)) { actions.onLegalPage(it) } }
    }
}

@Composable
private fun UpstreamCard(
    state: SettingsState,
    onUpstream: (Upstream) -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    // Where the filter sends the queries: not changed under another app's window (review andc M5).
    val guard = rememberObscuredGuard()
    GlassCard {
        SectionTitle(stringResource(R.string.settings_dns))
        Column(Modifier.fillMaxWidth().selectableGroup()) {
            Upstream.entries.forEach { u ->
                val selected = u == state.upstream
                val choose = {
                    guard.clear()
                    onUpstream(u)
                }
                Row(
                    guard.modifier
                        .fillMaxWidth()
                        .heightIn(min = MIN_TOUCH)
                        .selectable(selected = selected, role = Role.RadioButton, onClick = choose),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = selected, onClick = null)
                    Text(stringResource(upstreamText(u)), color = text, style = MaterialTheme.typography.bodyLarge)
                }
            }
        }
        if (guard.blocked) ObscuredTouchNote(text)
        if (state.upstream == Upstream.OPERATOR && state.operatorFallback) {
            Text(stringResource(R.string.operator_fallback), color = text, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

/**
 * What the DNS filter does not cover, and what turning it on changes (general audit A-I7; spec v1 §8.3 and plan 4's
 * DNS over TCP), in the filter's settings, with the outgoing DNS the queries go to.
 */
@Composable
private fun FilterLimits() {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    val style = MaterialTheme.typography.bodyMedium
    GlassCard {
        SectionTitle(stringResource(R.string.filter_limits_title))
        Text(stringResource(R.string.filter_limits_lists), color = text, style = style)
        Text(stringResource(R.string.filter_limits), color = text, style = style)
        Text(stringResource(R.string.filter_limits_direct_ip), color = text, style = style)
        Text(stringResource(R.string.filter_limits_cname), color = text, style = style)
        Text(stringResource(R.string.filter_limits_same_site), color = text, style = style)
        Text(stringResource(R.string.filter_limits_private_dns), color = text, style = style)
        Text(stringResource(R.string.limits_profile), color = text, style = style)
    }
}

@Composable
private fun UpdatesCard(
    state: SettingsState,
    actions: SettingsActions,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    // When the lists update: not changed under another app's window (review andc M5).
    val guard = rememberObscuredGuard()
    GlassCard {
        SectionTitle(stringResource(R.string.settings_updates))
        Row(
            guard.modifier
                .fillMaxWidth()
                .heightIn(min = MIN_TOUCH)
                .toggleable(
                    value = state.updateOnlyUnmetered,
                    role = Role.Switch,
                    onValueChange = {
                        guard.clear()
                        actions.onUpdateOnlyUnmetered(it)
                    },
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(stringResource(R.string.settings_wifi_only), color = text, modifier = Modifier.weight(1f))
            Switch(checked = state.updateOnlyUnmetered, onCheckedChange = null)
        }
        if (guard.blocked) ObscuredTouchNote(text)
        ListsLines(state)
        Button(onClick = actions.onUpdateNow, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.action_update_now))
        }
        val said =
            when (state.updateRequest) {
                UpdateRequest.NONE -> null
                UpdateRequest.RUNNING -> R.string.update_running
                UpdateRequest.WAITING -> R.string.update_waiting
            }
        if (said != null) {
            Text(
                stringResource(said),
                color = text,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            )
        }
    }
}

@Composable
private fun ListsLines(state: SettingsState) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    val style = MaterialTheme.typography.bodyMedium
    Text(listsDateText(state.listsInstalledAtUnix), color = text, style = style)
    if (state.listsStale) Text(stringResource(R.string.settings_lists_stale), color = text, style = style)
    val last = state.lastUpdate
    val lastLine =
        if (last == null) {
            stringResource(R.string.settings_no_update)
        } else {
            val result = stringResource(updateResultText(last.second, state.listsAge))
            stringResource(R.string.settings_last_update, Formats.dateTime(last.first), result)
        }
    // Read out when an attempt ends: it is the answer to «Actualizar ahora».
    Text(
        lastLine,
        color = text,
        style = style,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
    // The last attempt lives only in memory, which the filter's VPN service can keep after the screens are
    // closed: said as what it is (Task 12 review m3), not as «until you close the app».
    Text(stringResource(R.string.settings_update_status_until_close), color = text, style = style)
}
