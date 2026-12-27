// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.SectionTitle
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.rememberObscuredGuard
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** The app scanner's settings (spec Plan 5a §6): the module switch, system apps, and «Analizar ahora». */
@Composable
fun AppScanSettingsScreen(
    state: AppScanSettingsState,
    modifier: Modifier = Modifier,
    actions: AppScanSettingsActions = AppScanSettingsActions(),
) {
    SubScreen(stringResource(R.string.apps_open_settings), actions.onBack, modifier) {
        if (state.settingsFailed) item { NoticeCard(stringResource(R.string.apps_settings_failed)) }
        item {
            GlassCard {
                SwitchRow(
                    stringResource(R.string.apps_module_title),
                    state.apps.enabled,
                    enabled = !state.busy,
                    onChange = actions.onEnabled,
                )
                SwitchRow(
                    stringResource(R.string.apps_settings_system),
                    state.scanSystemApps,
                    enabled = true,
                    onChange = actions.onScanSystemApps,
                    detail = stringResource(R.string.apps_settings_system_detail),
                )
            }
        }
        item { GlassCard { AppScanPanel(state.apps, state.busy, state.failed, actions.scan) } }
        item { AppScanLimits() }
    }
}

/** What the app antivirus does not cover: with neither service running, no new app is seen at once. */
@Composable
private fun AppScanLimits() {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    GlassCard {
        SectionTitle(stringResource(R.string.apps_limits_title))
        Text(stringResource(R.string.apps_limits_new_app), color = text, style = MaterialTheme.typography.bodyMedium)
        Text(stringResource(R.string.apps_limits_trackers), color = text, style = MaterialTheme.typography.bodyMedium)
        Text(stringResource(R.string.apps_limits_alerts), color = text, style = MaterialTheme.typography.bodyMedium)
        Text(stringResource(R.string.apps_limits_watching), color = text, style = MaterialTheme.typography.bodyMedium)
        Text(
            stringResource(R.string.apps_limits_not_alerted),
            color = text,
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(stringResource(R.string.limits_profile), color = text, style = MaterialTheme.typography.bodyMedium)
    }
}

/** A labelled switch: the whole row (≥ 48 dp) is the target. */
@Composable
private fun SwitchRow(
    label: String,
    checked: Boolean,
    enabled: Boolean,
    onChange: (Boolean) -> Unit,
    detail: String? = null,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    // Turning the app scanner (or a part of it) off under another app's window is refused (general audit A-I9).
    val guard = rememberObscuredGuard()
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = MIN_TOUCH)
            .then(guard.modifier)
            .toggleable(value = checked, enabled = enabled, role = Role.Switch) {
                guard.clear()
                onChange(it)
            },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(label, color = text, style = MaterialTheme.typography.bodyLarge)
            detail?.let { Text(it, color = text, style = MaterialTheme.typography.bodySmall) }
        }
        Switch(checked = checked, onCheckedChange = null, enabled = enabled)
    }
    if (guard.blocked) ObscuredTouchNote(text)
}
