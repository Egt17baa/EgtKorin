// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small composable per card and control of the tab.

package io.github.egt17baa.egtkorin.ui.files

import android.text.format.Formatter
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.ui.AllFilesAccessButton
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.LinkCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.buttonLabelColor
import io.github.egt17baa.egtkorin.ui.rejectObscuredTouches
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** The glass levels the file screens put text on (the contrast test checks each, spec v1 §7). */
val FILES_GLASS_LEVELS: List<GlassLevel> = listOf(GlassLevel.Subtle, GlassLevel.Medium)

/** Everything the Files tab can ask for. */
@Suppress("LongParameterList") // One callback per control of the tab, each a no-op by default.
class FilesTabActions(
    /** The module's switch (on asks for consent first: [FilesConsentDialog]). */
    val onEnabled: (Boolean) -> Unit = {},
    /** «Vigilancia en tiempo real»: writes the setting only. */
    val onRealtime: (Boolean) -> Unit = {},
    /** Opens «Acceso a todos los archivos» (after `files_access_explainer`, legal opinion C3). */
    val onGrantAccess: () -> Unit = {},
    val onFullScan: () -> Unit = {},
    val onCancelFullScan: () -> Unit = {},
    val onDismissOffer: () -> Unit = {},
    val onDismissMessage: () -> Unit = {},
    val onOpenResults: () -> Unit = {},
    val onOpenQuarantine: () -> Unit = {},
    val onNotificationSettings: () -> Unit = {},
    /** «Analizar archivo» (Task 24); null hides the button until it exists. */
    val onAnalyzeFile: (() -> Unit)? = null,
)

/** What the tab shows besides the module's state. */
data class FilesTabState(
    val files: FilesModuleState = FilesModuleState(),
    /** A control call is in flight: the switches and buttons are disabled. */
    val busy: Boolean = false,
    val failed: Boolean = false,
    /** The module was switched on in this session: the first full scan is offered at once (spec §5.10). */
    val offerFullScan: Boolean = false,
    /**
     * The hash list installed now is old, or dated after the clock ([FilesModuleState.hashListAt]): the last full pass
     * then says no «Sin coincidencias». Only what this card shows: [FilesModuleState.protects] does not know of it.
     */
    val listsOld: Boolean = false,
)

/**
 * The Files tab (spec Plan 5b §5.8): the module's state and switch, the permission (with the button of Task 21), the
 * real-time switch and its folders, the watch now and why it stopped, the full scan, what the analyzer and the
 * notifications allow, the quarantine and the results; the honest limit is always visible (legal opinion C2).
 */
@Composable
fun FilesModuleCard(
    tab: FilesTabState,
    actions: FilesTabActions,
) {
    val files = tab.files
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        StatusCard(tab, actions)
        FilesFullScanOffer(tab, actions)
        if (tab.failed) MessageCard(stringResource(R.string.files_control_failed), actions.onDismissMessage)
        if (files.enabled && !files.unreadable) FullScanCard(tab, actions)
        if (files.enabled && files.analyzerUnstable) NoticeCard(stringResource(R.string.files_analyzer_unstable))
        if (files.enabled && !files.notificationsAllowed) NotificationsHint(actions.onNotificationSettings)
        actions.onAnalyzeFile?.let { AnalyzeButton(it) }
        LinkCard(quarantineLabel(files), onClick = actions.onOpenQuarantine)
        LinkCard(stringResource(R.string.files_open_results), onClick = actions.onOpenResults)
        NoticeCard(stringResource(R.string.files_honest_limit))
        NoticeCard(stringResource(R.string.files_pdf_limit))
        NoticeCard(stringResource(R.string.files_shown_empty))
    }
}

@Composable
private fun StatusCard(
    tab: FilesTabState,
    actions: FilesTabActions,
) {
    val files = tab.files
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    GlassCard(level = GlassLevel.Medium) {
        Text(
            stringResource(R.string.files_module_title),
            color = text,
            style = MaterialTheme.typography.titleLarge,
            modifier = Modifier.semantics { heading() },
        )
        Text(
            stringResource(filesCardText(files)),
            color = text,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
        SwitchRow(stringResource(R.string.files_module_title), files.enabled, !tab.busy, actions.onEnabled)
        if (files.enabled && !files.unreadable) AccessAndWatch(tab, actions)
    }
}

/**
 * The permission, then the real-time switch (only where real time was measured, C11), the watch now and its folders
 * (only with the permission).
 */
@Composable
private fun AccessAndWatch(
    tab: FilesTabState,
    actions: FilesTabActions,
) {
    val files = tab.files
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val style = MaterialTheme.typography.bodyMedium
    when {
        files.accessUnknown -> {
            return
        }

        !files.access -> {
            Text(stringResource(R.string.files_no_access_only_analyze), color = text, style = style)
            AllFilesAccessButton(onGrant = actions.onGrantAccess)
            return
        }
    }
    if (files.realtimeAvailable) {
        SwitchRow(stringResource(R.string.files_watch_realtime), files.realtimeSetting, !tab.busy, actions.onRealtime)
    }
    val now =
        if (delayedLineShown(files) && files.watchBehind) {
            // A refused offer is not counted among the files waiting (review m7): no number is shown.
            stringResource(R.string.files_watch_behind)
        } else if (delayedLineShown(files)) {
            pluralStringResource(R.plurals.files_watch_delayed, files.queued, files.queued)
        } else {
            stringResource(watchText(files))
        }
    Text(stringResource(R.string.files_watch_now, now), color = text, style = style)
    val watching = files.watch == WatchMode.REALTIME || files.watch == WatchMode.PARTIAL
    if (watching && files.folders.isNotEmpty()) {
        val names =
            files.folders
                .mapNotNull { FileTexts.folderName(it) }
                .distinct()
                .joinToString(", ")
        Text(stringResource(R.string.files_folders_watched, names), color = text, style = style)
    }
    if (watching && files.overflowFolders > 0) {
        val more = pluralStringResource(R.plurals.files_folders_overflow, files.overflowFolders, files.overflowFolders)
        Text(more, color = text, style = style)
    }
}

/**
 * The watch line says it is delayed, with the files waiting, instead of [watchText]; never over an overdue 15-minute
 * check, which comes first.
 */
fun delayedLineShown(files: FilesModuleState): Boolean = files.watchDelayed && !files.periodicOverdue

/**
 * What the watch does now; a stopped one names what still works [S14] and, only if it is Android, the cause. With no
 * watcher and the 15-minute check not known to be enqueued ([WatchMode.UNSCHEDULED], CRY-025) nothing more is claimed.
 */
fun watchText(files: FilesModuleState): Int =
    when (files.watch) {
        // The 15-minute check is the watch's own net; while it is overdue no line says real time.
        WatchMode.REALTIME -> {
            if (files.periodicOverdue) R.string.files_watch_periodic_overdue else R.string.files_watch_realtime
        }

        WatchMode.PARTIAL -> {
            if (files.periodicOverdue) R.string.files_watch_periodic_overdue else R.string.files_watch_partial
        }

        WatchMode.PERIODIC -> {
            if (files.periodicOverdue) R.string.files_watch_periodic_overdue else R.string.files_watch_periodic
        }

        // A stopped watch names the 15-minute check only while it is known to run (audit C-4).
        WatchMode.STOPPED -> {
            if (files.periodicOverdue) R.string.files_watch_stopped else watchStoppedText(files.watchStoppedReason)
        }

        WatchMode.UNSCHEDULED -> {
            R.string.files_watch_stopped
        }
    }

@Composable
private fun SwitchRow(
    label: String,
    checked: Boolean,
    enabled: Boolean,
    onChange: (Boolean) -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = MIN_TOUCH)
            .toggleable(value = checked, enabled = enabled, role = Role.Switch, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, color = text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = null, enabled = enabled)
    }
}

/**
 * Spec §5.10: once the module is on, the first full scan is offered at once (on the Files tab and on Home); else the
 * weekly scan does it. Shown only while the offer stands and no first full scan is done or running.
 */
@Composable
fun FilesFullScanOffer(
    tab: FilesTabState,
    actions: FilesTabActions,
) {
    val files = tab.files
    val pending = !files.initialFullDone && !files.fullRunning
    if (!tab.offerFullScan || !files.enabled || !pending) return
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    GlassCard(level = GlassLevel.Medium) {
        Text(stringResource(R.string.files_full_offer), color = text, style = MaterialTheme.typography.bodyMedium)
        if (tab.files.access) {
            ActionButton(R.string.files_action_full, !tab.busy, actions.onFullScan)
        } else if (!tab.files.accessUnknown) {
            AllFilesAccessButton(onGrant = actions.onGrantAccess)
        }
        TextButton(onClick = actions.onDismissOffer, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.files_full_offer_later), color = text)
        }
    }
}

/** The full scan: where it stands, why it did not go through everything, and «Análisis completo» or «Cancelar». */
@Composable
private fun FullScanCard(
    tab: FilesTabState,
    actions: FilesTabActions,
) {
    val files = tab.files
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    val style = MaterialTheme.typography.bodyMedium
    GlassCard {
        fullScanLines(files, tab.listsOld).forEach { Text(it, color = text, style = style) }
        when {
            files.fullRunning -> ActionButton(R.string.files_full_cancel, !tab.busy, actions.onCancelFullScan, true)
            files.access -> ActionButton(R.string.files_action_full, !tab.busy, actions.onFullScan)
            else -> ActionButton(R.string.files_action_full, enabled = false, onClick = {})
        }
    }
}

/**
 * The full scan in words: running (files gone through), waiting (a pass half done), or the last pass that reached
 * its end, with «Sin coincidencias en lo analizado» only when it went through everything and found nothing (never the
 * bare word: no note is beside it; with their count while files read empty are stored), or, with an old list
 * ([listsOld]), that the lists are old in its place; then why it did not.
 */
@Composable
private fun fullScanLines(
    files: FilesModuleState,
    listsOld: Boolean,
): List<String> =
    buildList {
        when {
            files.fullRunning -> {
                add(stringResource(R.string.files_full_progress_title))
                add(pluralStringResource(R.plurals.files_full_progress_text, files.fullExamined, files.fullExamined))
            }

            files.fullPassPending -> {
                add(stringResource(R.string.files_full_waiting))
            }

            files.lastFullDoneMs != null -> {
                val date = Formats.dateTime(files.lastFullDoneMs)
                add(pluralStringResource(R.plurals.files_full_last, files.fullExamined, date, files.fullExamined))
                val found = files.lastFullFound ?: 0
                when {
                    found > 0 -> add(pluralStringResource(R.plurals.files_full_last_found, found, found))
                    files.fullNoMatchShown && listsOld -> add(stringResource(R.string.check_lists_old))
                    files.fullNoMatchBare -> add(stringResource(R.string.files_full_no_match))
                    files.fullNoMatchShown -> add(noMatchWithReadEmpty(files.readEmpty))
                }
            }

            else -> {
                add(stringResource(R.string.files_full_never))
            }
        }
        fullIncompleteTexts(files).forEach { add(stringResource(it)) }
    }

/** I-3: «Sin coincidencias» said of what was analysed, with the [n] files read empty counted. */
@Composable
private fun noMatchWithReadEmpty(n: Int): String = pluralStringResource(R.plurals.files_full_no_match_read_empty, n, n)

@Composable
private fun ActionButton(
    label: Int,
    enabled: Boolean,
    onClick: () -> Unit,
    outlined: Boolean = false,
) {
    val colors = LocalAuroraColors.current
    val modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)
    if (outlined) {
        OutlinedButton(onClick = onClick, enabled = enabled, modifier = modifier) {
            Text(
                stringResource(label),
                color = buttonLabelColor(colors.onGlass(GlassLevel.Medium), enabled),
                style = MaterialTheme.typography.labelLarge,
            )
        }
    } else {
        Button(
            onClick = onClick,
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
}

@Composable
private fun AnalyzeButton(onClick: () -> Unit) {
    GlassCard { ActionButton(R.string.files_action_analyze, true, onClick) }
}

/** «Cuarentena» with how many files it holds and how much they take (spec §5.6). */
@Composable
private fun quarantineLabel(files: FilesModuleState): String {
    val title = stringResource(R.string.files_action_quarantine_open)
    if (files.unreadable) return title
    val size = Formatter.formatShortFileSize(LocalContext.current, files.quarantine.bytes)
    val count = files.quarantine.count
    return title + " · " + pluralStringResource(R.plurals.files_quarantine_usage, count, count, size)
}

/** Spec §5.7: alerts cannot be shown; what is found meanwhile is shown only here. */
@Composable
private fun NotificationsHint(onNotificationSettings: () -> Unit) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    GlassCard {
        val style = MaterialTheme.typography.bodyMedium
        Text(stringResource(R.string.files_notifications_missing), color = text, style = style)
        TextButton(onClick = onNotificationSettings, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.action_allow_notifications), color = text)
        }
    }
}

/**
 * Legal opinion C3: `files_access_explainer` is shown before the module is switched on; the module (and with it the
 * automatic move) is on only after «Activar», a button that refuses obscured touches (CRY-020).
 */
@Composable
fun FilesConsentDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    // A touch refused under an overlay is said in the dialog, never silently dropped.
    var blocked by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                modifier = Modifier.rejectObscuredTouches { blocked = true }.heightIn(min = MIN_TOUCH),
            ) { Text(stringResource(R.string.files_consent_confirm)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.action_dismiss))
            }
        },
        title = { Text(stringResource(R.string.files_module_title)) },
        text = {
            Column(Modifier.padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.files_access_explainer))
                if (blocked) ObscuredTouchNote(Color.Unspecified)
            }
        },
    )
}
