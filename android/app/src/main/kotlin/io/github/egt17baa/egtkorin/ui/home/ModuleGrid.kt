// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.apps.AppsModuleState
import io.github.egt17baa.egtkorin.ui.apps.appScanStateLine
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/**
 * Two-column grid of module cards (a plain Row/Column grid: only five items, and the page scrolls). [apps] gives the
 * Antivirus card its line (the app scanner's state).
 */
@Composable
fun ModuleGrid(
    modules: List<ModuleCard>,
    modifier: Modifier = Modifier,
    apps: AppsModuleState = AppsModuleState(),
    /** A call of the app scanner's controls is in flight: the Antivirus tile takes no tap. */
    appScanBusy: Boolean = false,
    onToggle: (ModuleKind, Boolean) -> Unit = { _, _ -> },
) {
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        modules.chunked(2).forEach { row ->
            Row(
                Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                row.forEach { card ->
                    val enabled = card.kind != ModuleKind.Antivirus || !appScanBusy
                    ModuleTile(card, apps, enabled, Modifier.weight(1f).fillMaxHeight()) { onToggle(card.kind, it) }
                }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

/**
 * One module: the whole tile is its switch (one ≥ 48 dp target), announced as name and status. The Antivirus card's
 * status is the app scanner's state line.
 */
@Composable
private fun ModuleTile(
    card: ModuleCard,
    apps: AppsModuleState,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    onToggle: (Boolean) -> Unit,
) {
    val colors = LocalAuroraColors.current
    val level = GlassLevel.Subtle
    val text = colors.onGlass(level)
    val name = stringResource(moduleName(card.kind))
    val status =
        if (card.kind == ModuleKind.Antivirus) {
            appScanStateLine(apps)
        } else {
            stringResource(moduleStatus(card.status))
        }
    val description = stringResource(R.string.module_description, name, status)
    Column(
        modifier
            .glass(level)
            .toggleable(value = card.enabled, enabled = enabled, role = Role.Switch, onValueChange = onToggle)
            .heightIn(min = MIN_TOUCH)
            .padding(16.dp)
            .semantics(mergeDescendants = true) { contentDescription = description },
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(name, color = text, style = MaterialTheme.typography.titleMedium)
        if (card.kind == ModuleKind.Antivirus) {
            Text(stringResource(R.string.apps_module_title), color = text, style = MaterialTheme.typography.labelMedium)
        }
        Text(status, color = text, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = card.enabled, onCheckedChange = null)
    }
}

private fun moduleStatus(status: ModuleStatus): Int =
    when (status) {
        ModuleStatus.Active -> R.string.module_status_active
        ModuleStatus.NotActive -> R.string.module_status_not_active
        ModuleStatus.NotReady -> R.string.module_status_not_ready
    }

private fun moduleName(kind: ModuleKind): Int =
    when (kind) {
        ModuleKind.Antivirus -> R.string.module_antivirus
        ModuleKind.MalwareSites -> R.string.module_malware_sites
        ModuleKind.Antiphishing -> R.string.module_antiphishing
        ModuleKind.Ads -> R.string.module_ads
        ModuleKind.Trackers -> R.string.module_trackers
    }
