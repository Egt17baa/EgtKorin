// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small composable per card and control of the details screen.

package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyListScope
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
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.apps.reasonText
import io.github.egt17baa.egtkorin.apps.shownLevel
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
import io.github.egt17baa.egtkorin.ui.help.StillVisibleLink
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * The details of [packageName] (decisions D6, D10 to D12). A state for another package is not shown. Every action
 * goes through [actions]; «Desinstalar» and the settings buttons only launch the system's own screens (resolved to a
 * system app by `SystemScreens`, CRY-017); «Confío en esta app» ignores obscured touches and asks first (CRY-020).
 * Those are the steps that whoever installed the app may notice, so each is a [SafetyButton], which shows the safety
 * warning first ([warnsBefore]). Where nothing warns, [SafetyLink] gives the same text.
 */
@Composable
fun AppDetailScreen(
    state: AppDetailState,
    packageName: String,
    actions: AppDetailActions = AppDetailActions(),
) {
    val mine = state.packageName == packageName && state.loaded
    val row = state.row.takeIf { mine }
    val warning = rememberSafetyWarning()
    val ask = { step: NoticeableStep? -> warning.value = SafetyWarning(packageName, step) }
    // A fixed title; the label, chosen by the app's author, is never a heading (AboutCard).
    SubScreen(stringResource(R.string.apps_detail_title), actions.onBack) {
        if (!mine) {
            item { StillVisibleLink(actions.onStillVisible) }
            return@SubScreen
        }
        state.message?.let { m -> item { MessageCard(stringResource(messageText(m)), actions.onDismiss) } }
        if (state.unreadable) item { NoticeCard(stringResource(R.string.apps_detail_unreadable)) }
        if (row == null) {
            if (!state.unreadable) item { Missing(packageName, actions.onBack) }
            item { StillVisibleLink(actions.onStillVisible) }
            return@SubScreen
        }
        sheetOrder(row).forEach { part -> sheetPart(part, state, row, actions, ask) }
        item { StillVisibleLink(actions.onStillVisible) }
    }
    // Not read yet, or not readable, is not gone: a warning restored with the screen waits for the row.
    val first = row?.let { firstSentences(it, state.facts) }
    val gone = mine && row == null && !state.unreadable
    val doors = SafetyDoors(actions.launch, actions.onContacts, actions.onReport)
    OpenSafetyWarning(warning, StepTarget(packageName), first, gone, doors)
}

/** The cards of [part]; the parts of [HELP_THEN_REMOVAL] share one, at the place of the first. */
private fun LazyListScope.sheetPart(
    part: SheetPart,
    state: AppDetailState,
    row: AppScanResultEntity,
    actions: AppDetailActions,
    ask: (NoticeableStep?) -> Unit,
) {
    when (part) {
        SheetPart.WATCH -> {
            item { LevelCard(state, row) }
        }

        SheetPart.MALWARE, SheetPart.RISK -> {
            item { VerdictCard(state, row) }
        }

        HELP_THEN_REMOVAL.first() -> {
            item { HelpCard(actions) }
        }

        SheetPart.CONTACTS, SheetPart.KEEP, SheetPart.REPORT, SheetPart.ASSISTANT -> {
            Unit
        }

        SheetPart.FACTS -> {
            item { AboutCard(row) }
            if (row.trackers.isNotEmpty()) item { TrackersCard(row.trackers, state) }
        }

        SheetPart.UNINSTALL -> {
            item { ActionsCard(state, row, actions, ask, removal = true) }
        }

        SheetPart.REST -> {
            item { ActionsCard(state, row, actions, ask, removal = false) }
        }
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

/**
 * What helps and is not noticed, then the way to the assistant that removes the app, each in the place of its
 * [SheetPart]. Opening the assistant changes nothing and no screen of Android: it warns by itself before its first
 * step, so there is no warning here, and its button looks like the others.
 */
@Composable
private fun HelpCard(actions: AppDetailActions) {
    GlassCard {
        HELP_THEN_REMOVAL.forEach { part ->
            when (part) {
                SheetPart.CONTACTS -> DetailButton(stringResource(R.string.contacts_see), onClick = actions.onContacts)
                SheetPart.KEEP -> DetailButton(stringResource(R.string.apps_safety_keep), onClick = actions.onBack)
                SheetPart.REPORT -> DetailButton(stringResource(R.string.report_save), onClick = actions.onReport)
                SheetPart.ASSISTANT -> DetailButton(stringResource(R.string.removal_title), onClick = actions.onRemove)
                else -> Unit
            }
        }
    }
}

/** The way to take the app away where nothing asks for the assistant. */
@Composable
private fun Removal(
    state: AppDetailState,
    packageName: String,
    actions: AppDetailActions,
    ask: (NoticeableStep?) -> Unit,
) {
    SafetyButton(NoticeableStep.UNINSTALL, state, packageName, ask, actions.launch)
    Body(stringResource(R.string.apps_uninstall_note))
}

/** The level of the app and, with any level, what to know before looking for help on this phone. */
@Composable
private fun LevelCard(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
    val text = watchText(LocalContext.current.resources, row, state.stalkerwareSources) ?: return
    val level = shownLevel(row)
    WatchCard(stringResource(text.title), hiddenOrListed(level)) {
        val typing = typingWarning(row, state.facts)?.let { stringResource(it) }
        val lines = if (level == WatchLevel.LISTED) listOf(typing) + text.lines else text.lines + typing
        lines.filterNotNull().forEach { Body(it, GlassLevel.Medium) }
        // A match says more than any level could: whether the facts were read adds nothing to it.
        if (level != WatchLevel.LISTED) LevelNotKnown(row)
        Body(stringResource(R.string.apps_watch_other_phone), GlassLevel.Medium)
    }
}

/** What could not be read could give the app a level, or a higher one. */
@Composable
private fun LevelNotKnown(row: AppScanResultEntity) {
    if (row.watchState != WatchState.KNOWN) Body(stringResource(R.string.apps_watch_unknown), GlassLevel.Medium)
}

/**
 * Decisions D11: from the status first; a failed analysis never shows a level or reasons. Below a level ([LevelCard])
 * the risk is a title only when it is one to look at ([riskBesideLevel]).
 */
@Composable
private fun VerdictCard(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
    GlassCard(level = GlassLevel.Medium) {
        when {
            row.verdict == AppVerdict.KNOWN_MALWARE -> {
                MalwareVerdict(state, row)
            }

            row.status == ScanStatus.FAILED -> {
                val why = row.failure?.let { failureText(it) } ?: R.string.apps_failure_unknown
                Heading(stringResource(R.string.apps_verdict_failed, stringResource(why)))
            }

            else -> {
                LevelVerdict(state, row)
            }
        }
        BesideVerdict(state, row)
        if (incomplete(row.status)) {
            partialMotives(row).forEach { motive ->
                Body(stringResource(R.string.apps_status_partial, stringResource(motive)), GlassLevel.Medium)
            }
        }
        if (state.trusted) Body(stringResource(R.string.apps_list_trusted), GlassLevel.Medium)
        // On a match with the list too: whoever has the phone may not be who marked it.
        state.trustedSinceMs?.let {
            Body(stringResource(R.string.apps_trusted_since, Formats.date(it / MS)), GlassLevel.Medium)
        }
        if (state.trusted) Body(stringResource(R.string.apps_trusted_note), GlassLevel.Medium)
        if (state.signerChanged) Body(stringResource(R.string.apps_detail_signer_changed), GlassLevel.Medium)
    }
}

/** The match with the malware list, with its sources and the files that match. */
@Composable
private fun MalwareVerdict(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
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

/** What the verdict leaves unsaid: with no level, what can be read on this phone; and the gaps of the second list. */
@Composable
private fun BesideVerdict(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
    if (shownLevel(row) == null) {
        typingWarning(row, state.facts)?.let { Body(stringResource(it), GlassLevel.Medium) }
        if (!lowNotKnown(row)) LevelNotKnown(row)
    }
    state.spyListGap?.let { Body(stringResource(spyListGapText(it, several = false)), GlassLevel.Medium) }
    val rated = row.verdict != AppVerdict.KNOWN_MALWARE && row.status != ScanStatus.FAILED
    if (state.spyListOld || (rated && state.listsOld)) {
        Body(stringResource(R.string.check_lists_old), GlassLevel.Medium)
    }
}

/** The level of an app that matches nothing, what its hash list does not back, and the reasons of the level. */
@Composable
private fun LevelVerdict(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
    val shown = appRow(row, null)
    val risk = shown.level == null || riskBesideLevel(shown)
    if (risk) {
        // A level on an analysis that is not complete is never heard alone.
        val title = if (lowNotKnown(row)) R.string.apps_watch_unknown else verdictTitle(shown)
        val partial = stringResource(R.string.apps_list_partial).takeIf { incomplete(row.status) }
        Heading(listOfNotNull(stringResource(title).removeSuffix("."), partial).joinToString(" · "))
    }
    state.listGap?.let { Body(stringResource(listGapText(it)), GlassLevel.Medium) }
    row.reasons
        .mapNotNull { name -> RiskReason.entries.firstOrNull { it.name == name } }
        .mapNotNull { reasonText(it) }
        .forEach { Body(stringResource(it), GlassLevel.Medium) }
    // Legal opinion M3: only a level (high, medium, low) needs saying what it is.
    val told = gravity(shown) in LEVELS && !shown.undetermined
    if (risk && told && !lowNotKnown(row)) {
        Body(stringResource(R.string.apps_detail_risk_note), GlassLevel.Medium)
    }
    // With a level its own card says it.
    if (shown.level == null && (gravity(shown) in LOOKED_AT || shown.undetermined)) {
        Body(stringResource(R.string.apps_watch_other_phone), GlassLevel.Medium)
    }
    // With any level, none included: a low one must not be read as "nobody is watching".
    Body(stringResource(R.string.apps_limits_watching), GlassLevel.Medium)
}

/** A low risk is not said while it is not known that the app has no level: that takes its place. */
private fun lowNotKnown(row: AppScanResultEntity): Boolean {
    val shown = appRow(row, null)
    val low = gravity(shown) == AppVerdict.LOW && !shown.undetermined
    return low && shown.level == null && noLevelTitle(shown.watchState) != null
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

/** Every action but the report and [Removal], which are among them only with [removal]: if not, [HelpCard] has them. */
@Composable
private fun ActionsCard(
    state: AppDetailState,
    row: AppScanResultEntity,
    actions: AppDetailActions,
    ask: (NoticeableStep?) -> Unit,
    removal: Boolean,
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
            DetailButton(stringResource(R.string.apps_action_rescan), state.canRescan, onClick = actions.onRescan)
        }
        if (state.canTrust) {
            // CRY-020: an overlay must not be able to make the user trust an app; a confirmation says what it means.
            val trust = stringResource(R.string.apps_action_trust)
            val question = stringResource(R.string.apps_trust_confirm)
            ConfirmedButton(trust, null, question, trust, onConfirm = actions.onTrust)
        }
        if (state.noSigner) Body(stringResource(R.string.apps_detail_no_signer))
        if (state.canUntrust) DetailButton(stringResource(R.string.apps_action_untrust), onClick = actions.onUntrust)
        // Plan 5b §6: a declared capability Android did not say is on or off (legal opinion C9).
        state.unknownCapabilities.forEach { Body(stringResource(UNKNOWN_TEXT.getValue(it))) }
        val capabilities = state.capabilities
        if (capabilities?.deviceAdmins?.contains(name) == true) {
            Body(stringResource(R.string.apps_detail_admin_active))
            SafetyButton(NoticeableStep.ADMIN_SETTINGS, state, name, ask, actions.launch)
        }
        if (capabilities?.accessibilityOf(name) == true) {
            Body(stringResource(R.string.apps_detail_accessibility_active))
            SafetyButton(NoticeableStep.ACCESSIBILITY_SETTINGS, state, name, ask, actions.launch)
        }
        SafetyLink(state, ask)
        if (removal) {
            DetailButton(stringResource(R.string.report_save), onClick = actions.onReport)
            Removal(state, name, actions, ask)
        }
        SafetyButton(NoticeableStep.APP_SETTINGS, state, name, ask, actions.launch)
    }
}

@Composable
internal fun Heading(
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
internal fun Body(
    text: String,
    level: GlassLevel = GlassLevel.Subtle,
    modifier: Modifier = Modifier,
) {
    val color = LocalAuroraColors.current.onGlass(level)
    Text(text, color = color, style = MaterialTheme.typography.bodyMedium, modifier = modifier)
}

@Composable
internal fun DetailButton(
    label: String,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
    ) {
        val color = buttonLabelColor(LocalAuroraColors.current.onGlass(GlassLevel.Subtle), enabled)
        Text(label, color = color, style = MaterialTheme.typography.labelLarge)
    }
}

private val LEVELS = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.LOW)
private val LOOKED_AT = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM)
private const val MS = 1000L

/** Legal opinion §4 and C9: one «could not read» line per capability. */
private val UNKNOWN_TEXT =
    mapOf(
        AppCapability.ACCESSIBILITY to R.string.apps_capability_unknown_accessibility,
        AppCapability.NOTIFICATION_ACCESS to R.string.apps_capability_unknown_notification_access,
        AppCapability.DEVICE_ADMIN to R.string.apps_capability_unknown_device_admin,
        AppCapability.SMS_APP to R.string.apps_capability_unknown_sms_app,
        AppCapability.KEYBOARD to R.string.apps_capability_unknown_keyboard,
        AppCapability.AUTOFILL to R.string.apps_capability_unknown_autofill,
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
