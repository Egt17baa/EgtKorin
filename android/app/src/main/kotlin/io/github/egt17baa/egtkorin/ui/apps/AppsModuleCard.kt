// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.LinkCard
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.buttonLabelColor
import io.github.egt17baa.egtkorin.ui.help.StillVisibleLink
import io.github.egt17baa.egtkorin.ui.rememberObscuredGuard
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** What the scan controls can ask for. */
class ScanPanelActions(
    /** «Analizar ahora» and «Reanudar» (one call). */
    val onScanNow: () -> Unit = {},
    val onPause: () -> Unit = {},
    val onDismiss: () -> Unit = {},
)

/** Everything the Apps tab can ask for. */
class AppsTabActions(
    val scan: ScanPanelActions = ScanPanelActions(),
    val onOpenList: () -> Unit = {},
    val onOpenSettings: () -> Unit = {},
    val onNotificationSettings: () -> Unit = {},
    /** «Lo que se sigue viendo». */
    val onStillVisible: () -> Unit = {},
)

/** The glass levels the app screens draw text on (the contrast test checks each). */
val APPS_GLASS_LEVELS: List<GlassLevel> = listOf(GlassLevel.Subtle, GlassLevel.Medium)

/**
 * The state line and the one button its phase allows (decisions D1): off ⇒ «Analizar ahora» disabled with why;
 * running ⇒ «Pausar» only; paused ⇒ «Reanudar» only; pending or done ⇒ «Analizar ahora». While the state cannot be
 * read, «Analizar ahora». Every button is disabled while [busy]; a failed call is shown until dismissed.
 */
@Composable
fun AppScanPanel(
    apps: AppsModuleState,
    busy: Boolean,
    failed: ScanAction?,
    actions: ScanPanelActions,
    level: GlassLevel = GlassLevel.Subtle,
) {
    val text = LocalAuroraColors.current.onGlass(level)
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            appScanStateLine(apps),
            color = text,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
        when {
            apps.unreadable -> {
                ScanButton(R.string.scan_now, !busy, actions.onScanNow)
            }

            apps.phase == AppScanPhase.OFF -> {
                ScanButton(R.string.scan_now, enabled = false, onClick = {})
                Text(
                    stringResource(R.string.apps_scan_needs_module),
                    color = text,
                    style = MaterialTheme.typography.labelMedium,
                )
            }

            apps.phase == AppScanPhase.RUNNING -> {
                ScanButton(R.string.apps_action_pause, !busy, actions.onPause, outlined = true)
            }

            apps.phase == AppScanPhase.PAUSED -> {
                ScanButton(R.string.apps_action_resume, !busy, actions.onScanNow)
            }

            else -> {
                ScanButton(R.string.scan_now, !busy, actions.onScanNow)
            }
        }
        failed?.let { MessageCard(stringResource(controlFailedText(it)), actions.onDismiss) }
    }
}

@Composable
private fun ScanButton(
    label: Int,
    enabled: Boolean,
    onClick: () -> Unit,
    outlined: Boolean = false,
) {
    val colors = LocalAuroraColors.current
    // «Pausar» under another app's window is refused (general audit A-I9); the others the same, harmlessly.
    val guard = rememberObscuredGuard()
    val modifier = guard.modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)
    val guarded = {
        guard.clear()
        onClick()
    }
    if (outlined) {
        OutlinedButton(onClick = guarded, enabled = enabled, modifier = modifier) {
            Text(
                stringResource(label),
                color = buttonLabelColor(colors.onGlass(GlassLevel.Medium), enabled),
                style = MaterialTheme.typography.labelLarge,
            )
        }
    } else {
        Button(
            onClick = guarded,
            enabled = enabled,
            modifier = modifier,
            colors =
                ButtonDefaults.buttonColors(
                    disabledContainerColor = colors.seed.copy(alpha = 0.25f),
                    disabledContentColor = colors.onBase,
                ),
        ) {
            Text(stringResource(label), style = MaterialTheme.typography.labelLarge)
        }
    }
    if (guard.blocked) ObscuredTouchNote(colors.onGlass(GlassLevel.Medium))
}

/**
 * The Apps tab: the module's state and controls, what it found, the stopped tracker step (while the cursor, read now,
 * records it and the module is on), the root hint (only with signals), the notification hint (module on and alerts
 * cannot be shown), and the links to the list and the module settings.
 */
@Composable
fun AppsModuleCard(
    apps: AppsModuleState,
    busy: Boolean,
    failed: ScanAction?,
    actions: AppsTabActions,
    /** The clock: 0, not asked yet. */
    nowMs: Long = 0,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        GlassCard(level = GlassLevel.Medium) {
            Text(
                stringResource(R.string.apps_module_title),
                color = text,
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.semantics { heading() },
            )
            AppScanPanel(apps, busy, failed, actions.scan, level = GlassLevel.Medium)
            if (apps.enabled && !apps.unreadable) Counts(apps, nowMs)
        }
        // Only from a cursor read now and while a pass can still run it again (Task 13 m1, m2: never claim).
        if (apps.enabled && !apps.unreadable && apps.trackerStepStopped) {
            NoticeCard(stringResource(R.string.apps_tracker_step_stopped))
        }
        // A root notice from a module the user switched off is a statement nobody checks any more.
        if (apps.enabled) rootBannerText(apps.root)?.let { NoticeCard(it) }
        if (apps.enabled && apps.notificationsAllowed != true) NotificationsHint(actions.onNotificationSettings)
        LinkCard(stringResource(R.string.apps_open_list), onClick = actions.onOpenList)
        LinkCard(stringResource(R.string.apps_open_settings), onClick = actions.onOpenSettings)
        StillVisibleLink(actions.onStillVisible)
    }
}

/** The rows were compared with the malware list of now, whole and not old. */
private fun malwareCompared(
    apps: AppsModuleState,
    nowMs: Long,
): Boolean = apps.rowListTimes.isNotEmpty() && apps.listGap == null && !ListsAge.isOldList(apps.hashListAt, nowMs)

@Composable
private fun Counts(
    apps: AppsModuleState,
    nowMs: Long,
) {
    val gap = apps.spyListGap(nowMs)
    val done = apps.initialDone
    val listed = done && apps.spyList != null && apps.spyStamps.isNotEmpty() && gap != SpyListGap.NOT_COMPARED
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val style = MaterialTheme.typography.bodyMedium
    // None found says something only of apps that were all looked at; one found is always said.
    val counts =
        listOf(
            Triple(R.string.apps_count_known_malware, apps.knownMalware, done && malwareCompared(apps, nowMs)),
            Triple(R.string.apps_count_listed, apps.listed, listed),
            Triple(R.string.apps_count_high, apps.high, done),
            Triple(R.string.apps_count_failed, apps.failed, done),
        )
    for ((label, count, zeroSaid) in counts) {
        if (count > 0 || zeroSaid) Text(stringResource(label, count), color = text, style = style)
    }
    if (apps.declared > 0) {
        Text(stringResource(R.string.apps_count_declared, apps.declared), color = text, style = style)
    }
    gap?.let { Text(stringResource(spyListGapText(it, several = true)), color = text, style = style) }
}

/** Decisions D8: alerts cannot be shown (permission or channel); what is found meanwhile is shown only here. */
@Composable
private fun NotificationsHint(onNotificationSettings: () -> Unit) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    GlassCard {
        Text(
            stringResource(R.string.apps_notifications_missing),
            color = text,
            style = MaterialTheme.typography.bodyMedium,
        )
        TextButton(onClick = onNotificationSettings, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.action_allow_notifications), color = text)
        }
    }
}
