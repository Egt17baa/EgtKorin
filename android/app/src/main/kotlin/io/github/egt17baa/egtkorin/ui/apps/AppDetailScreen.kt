// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small composable per card and control of the details screen.

package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AlertPolicy
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.reasonText
import io.github.egt17baa.egtkorin.apps.unknownFacts
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.knownMatchSentence
import io.github.egt17baa.egtkorin.text.DisplayText
import io.github.egt17baa.egtkorin.ui.ConfirmedButton
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.buttonLabelColor
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * The details of [packageName] (decisions D6, D10 to D12). A state for another package is not shown. Every action
 * goes through [actions]; «Desinstalar» and the settings buttons only launch the system's own screens (resolved to a
 * system app by `SystemScreens`, CRY-017); «Confío en esta app» ignores obscured touches and asks first (CRY-020).
 * For a known match «Desinstalar» opens «Antes de eliminar» first (Task 29, legal opinion C1):
 * whoever installed an app that watches someone may notice it is gone, so the system's dialog opens only after
 * «Desinstalar de todos modos». Lists keep no source per entry, so this is every known match, not only Echap's. The
 * same screen comes before a known match's «Abrir ajustes de la app»: EgtKorin cannot
 * guard the system's page, which can uninstall the app, but it does not send the user there without the information.
 */
@Composable
fun AppDetailScreen(
    state: AppDetailState,
    packageName: String,
    actions: AppDetailActions = AppDetailActions(),
) {
    val mine = state.packageName == packageName && state.loaded
    val row = state.row.takeIf { mine }
    // A fixed title; the label, chosen by the app's author, is never a heading (AboutCard).
    SubScreen(stringResource(R.string.apps_detail_title), actions.onBack) {
        if (!mine) return@SubScreen
        state.message?.let { m -> item { MessageCard(stringResource(messageText(m)), actions.onDismiss) } }
        if (state.unreadable) item { NoticeCard(stringResource(R.string.apps_detail_unreadable)) }
        if (row == null) {
            if (!state.unreadable) item { Missing(packageName, actions.onBack) }
            return@SubScreen
        }
        item { VerdictCard(state, row) }
        item { AboutCard(row) }
        if (row.trackers.isNotEmpty()) item { TrackersCard(row.trackers, state) }
        item { ActionsCard(state, row, actions) }
    }
}

private fun messageText(message: DetailMessage): Int =
    when (message) {
        DetailMessage.TRUST_FAILED -> R.string.apps_trust_failed
        DetailMessage.UNTRUST_FAILED -> R.string.apps_untrust_failed
        DetailMessage.RESCAN_FAILED -> R.string.apps_rescan_failed
    }

@Composable
private fun Missing(
    packageName: String,
    onBack: () -> Unit,
) {
    GlassCard {
        Body(stringResource(R.string.apps_detail_missing))
        // As the system gives it (the title is fixed): which app the screen was opened for.
        Body(stringResource(R.string.apps_detail_package, packageName))
        DetailButton(stringResource(R.string.navigate_back), onClick = onBack)
    }
}

/** Decisions D11: from the status first; a failed analysis never shows a level or reasons. */
@Composable
private fun VerdictCard(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
    GlassCard(level = GlassLevel.Medium) {
        when {
            row.verdict == AppVerdict.KNOWN_MALWARE -> {
                Heading(stringResource(R.string.apps_verdict_known_malware))
                // Task 23b: the sources the installed hash list names, or the sentence without them; named only when
                // the match was made with that very generation (review M-4).
                val sentence =
                    knownMatchSentence(
                        LocalContext.current.resources,
                        R.string.apps_known_malware_match,
                        R.string.apps_known_malware_match_no_sources,
                        state.matchSources.forMatchAt(row.hashesListAtUnix),
                    )
                Body(sentence, GlassLevel.Medium)
                row.files.filter { it.known }.forEach { file ->
                    // The file name comes from the app's author: cleaned like the label (one line, 40 code points).
                    val name = AlertPolicy.label(file.name, "apk")
                    val line = stringResource(R.string.apps_detail_known_file, name, file.sha256.orEmpty())
                    Body(line, GlassLevel.Medium)
                }
            }

            row.status == ScanStatus.FAILED -> {
                val why = row.failure?.let { failureText(it) } ?: R.string.apps_failure_unknown
                Heading(stringResource(R.string.apps_verdict_failed, stringResource(why)))
            }

            else -> {
                LevelVerdict(state, row)
            }
        }
        if (incomplete(row.status)) {
            partialMotives(row).forEach { motive ->
                Body(stringResource(R.string.apps_status_partial, stringResource(motive)), GlassLevel.Medium)
            }
        }
        if (state.trusted) {
            Body(stringResource(R.string.apps_list_trusted), GlassLevel.Medium)
            Body(stringResource(R.string.apps_trusted_note), GlassLevel.Medium)
        }
        if (state.signerChanged) Body(stringResource(R.string.apps_detail_signer_changed), GlassLevel.Medium)
    }
}

/** The level of an app that matches nothing, what its hash list does not back, and the reasons of the level. */
@Composable
private fun LevelVerdict(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
    // A level on an analysis that is not complete is never heard alone.
    val title = stringResource(verdictTitle(appRow(row, null)))
    val partial = stringResource(R.string.apps_list_partial).takeIf { incomplete(row.status) }
    Heading(listOfNotNull(title, partial).joinToString(" · "))
    state.listGap?.let { Body(stringResource(listGapText(it)), GlassLevel.Medium) }
    if (state.listsOld) Body(stringResource(R.string.check_lists_old), GlassLevel.Medium)
    row.reasons
        .mapNotNull { name -> RiskReason.entries.firstOrNull { it.name == name } }
        .mapNotNull { reasonText(it) }
        .forEach { Body(stringResource(it), GlassLevel.Medium) }
    // Legal opinion M3: only a level (high, medium, low) needs saying what it is.
    val shown = appRow(row, null)
    if (gravity(shown) in LEVELS && !shown.undetermined) {
        Body(stringResource(R.string.apps_detail_risk_note), GlassLevel.Medium)
    }
    // With any level, none included: a low one must not be read as "nobody is watching".
    Body(stringResource(R.string.apps_limits_watching), GlassLevel.Medium)
}

@Composable
private fun AboutCard(row: AppScanResultEntity) {
    GlassCard {
        // The label as the app's name, after the verdict and beside its package, not a heading.
        Body(stringResource(R.string.apps_label_named, AlertPolicy.label(row.label, row.packageName)))
        val version = row.versionName?.let { AlertPolicy.label(it, row.versionCode.toString()) }
        Body(
            if (version != null) {
                stringResource(R.string.apps_detail_version, version, row.versionCode)
            } else {
                stringResource(R.string.apps_detail_version_code, row.versionCode)
            },
        )
        Body(stringResource(R.string.apps_detail_scanned_at, Formats.dateTime(row.scannedAtMs)))
        row.hashesListAtUnix?.let { Body(stringResource(R.string.files_detail_list, Formats.date(it))) }
        // As the system gives it, never through the label's cleaner (legal opinion I2).
        Body(stringResource(R.string.apps_detail_package, row.packageName))
        // CRY-018: a label that mixes alphabets within a word; a neutral line beside the package it points to.
        if (DisplayText.mixesScripts(row.label)) Body(stringResource(R.string.apps_label_mixed_scripts))
    }
}

/** Decisions D12: one line per SDK, always with the note; trackers never move the verdict. */
@Composable
private fun TrackersCard(
    ids: List<String>,
    state: AppDetailState,
) {
    GlassCard {
        Heading(stringResource(R.string.apps_trackers_title), GlassLevel.Subtle)
        ids.forEach { id -> Body(trackerLine(id, state.trackers?.get(id))) }
        Body(stringResource(R.string.apps_trackers_note))
    }
}

@Composable
private fun ActionsCard(
    state: AppDetailState,
    row: AppScanResultEntity,
    actions: AppDetailActions,
) {
    val name = row.packageName
    GlassCard {
        if (state.offersRescan) {
            if (state.rescanning) {
                Body(
                    stringResource(R.string.apps_rescan_running),
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            DetailButton(stringResource(R.string.apps_action_rescan), state.canRescan, actions.onRescan)
        }
        if (state.canTrust) {
            // CRY-020: an overlay must not be able to make the user trust an app; a confirmation says what it means.
            val trust = stringResource(R.string.apps_action_trust)
            ConfirmedButton(trust, null, stringResource(R.string.apps_trusted_note), trust, onConfirm = actions.onTrust)
        }
        if (state.noSigner) Body(stringResource(R.string.apps_detail_no_signer))
        if (state.canUntrust) DetailButton(stringResource(R.string.apps_action_untrust), onClick = actions.onUntrust)
        // Plan 5b §6: a declared capability Android did not say is on or off (legal opinion C9).
        state.unknownCapabilities.forEach { Body(stringResource(UNKNOWN_TEXT.getValue(it))) }
        val capabilities = state.capabilities
        if (capabilities?.deviceAdmins?.contains(name) == true) {
            Body(stringResource(R.string.apps_detail_admin_active))
            DetailButton(stringResource(R.string.apps_action_admin_settings)) {
                actions.launch(AppIntents.deviceAdminSettings())
            }
        }
        if (capabilities?.accessibility?.contains(name) == true) {
            Body(stringResource(R.string.apps_detail_accessibility_active))
            DetailButton(stringResource(R.string.apps_action_accessibility_settings)) {
                actions.launch(AppIntents.accessibilitySettings())
            }
        }
        UninstallButton(row) { actions.launch(AppIntents.uninstall(name)) }
        Body(stringResource(R.string.apps_uninstall_note))
        AppSettingsButton(row) { actions.launch(AppIntents.appSettings(name)) }
    }
}

/**
 * «Abrir ajustes de la app»: for a known match, «Antes de eliminar» first, its text unchanged (the system's page can
 * uninstall the app), and the settings open only on «Abrir ajustes de todos modos»; for any other app, at once.
 */
@Composable
private fun AppSettingsButton(
    row: AppScanResultEntity,
    open: () -> Unit,
) {
    val label = stringResource(R.string.apps_action_app_settings)
    if (row.verdict == AppVerdict.KNOWN_MALWARE) {
        ConfirmedButton(
            label = label,
            title = stringResource(R.string.apps_uninstall_safety_title),
            text = stringResource(R.string.apps_uninstall_safety),
            confirmLabel = stringResource(R.string.apps_settings_safety_confirm),
            onConfirm = open,
            dismissLabel = stringResource(R.string.apps_uninstall_safety_cancel),
        )
    } else {
        DetailButton(label, onClick = open)
    }
}

/**
 * «Desinstalar»: for a known match, «Antes de eliminar» first, which ignores obscured touches like every
 * confirmation (CRY-020) and launches nothing unless «Desinstalar de todos modos» is pressed; for any other app, the
 * system's dialog.
 */
@Composable
private fun UninstallButton(
    row: AppScanResultEntity,
    uninstall: () -> Unit,
) {
    val label = stringResource(R.string.apps_action_uninstall)
    if (row.verdict == AppVerdict.KNOWN_MALWARE) {
        ConfirmedButton(
            label = label,
            title = stringResource(R.string.apps_uninstall_safety_title),
            text = stringResource(R.string.apps_uninstall_safety),
            confirmLabel = stringResource(R.string.apps_uninstall_safety_confirm),
            onConfirm = uninstall,
            dismissLabel = stringResource(R.string.apps_uninstall_safety_cancel),
        )
    } else {
        DetailButton(label, onClick = uninstall)
    }
}

@Composable
private fun Heading(
    text: String,
    level: GlassLevel = GlassLevel.Medium,
) {
    Text(
        text,
        color = LocalAuroraColors.current.onGlass(level),
        style = MaterialTheme.typography.titleLarge,
        modifier = Modifier.semantics { heading() },
    )
}

@Composable
private fun Body(
    text: String,
    level: GlassLevel = GlassLevel.Subtle,
    modifier: Modifier = Modifier,
) {
    val color = LocalAuroraColors.current.onGlass(level)
    Text(text, color = color, style = MaterialTheme.typography.bodyMedium, modifier = modifier)
}

@Composable
private fun DetailButton(
    label: String,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    OutlinedButton(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
        val color = buttonLabelColor(LocalAuroraColors.current.onGlass(GlassLevel.Subtle), enabled)
        Text(label, color = color, style = MaterialTheme.typography.labelLarge)
    }
}

private val LEVELS = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.LOW)

/** Legal opinion §4 and C9: one «could not read» line per capability. */
private val UNKNOWN_TEXT =
    mapOf(
        AppCapability.ACCESSIBILITY to R.string.apps_capability_unknown_accessibility,
        AppCapability.NOTIFICATION_ACCESS to R.string.apps_capability_unknown_notification_access,
        AppCapability.DEVICE_ADMIN to R.string.apps_capability_unknown_device_admin,
    )

/**
 * Why an incomplete analysis is incomplete: the failure, when there is one; otherwise the unknown risk facts (general
 * audit A-I3) and the tracker step (its issues, or not run yet), each that applies; the tracker step when nothing
 * else does.
 */
internal fun partialMotives(row: AppScanResultEntity): List<Int> {
    row.failure?.let { return listOf(failureText(it)) }
    val facts = unknownFacts(row.reasons).isNotEmpty()
    return buildList {
        if (facts) add(R.string.apps_partial_facts)
        if (!facts || row.trackerIssues.isNotEmpty() || row.status == ScanStatus.HASHED) {
            add(R.string.apps_partial_trackers)
        }
    }
}
