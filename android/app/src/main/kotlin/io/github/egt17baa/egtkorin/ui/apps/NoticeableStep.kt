// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.apps.hasUnknownMark
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.rejectObscuredTouches
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * A step out of an app's details that whoever installed the app may notice: it opens a system screen that removes the
 * app or changes what it may do. Each is a [SafetyButton], the only thing that opens those screens.
 */
enum class NoticeableStep(
    val label: Int,
    val title: Int,
    val confirm: Int,
) {
    ADMIN_SETTINGS(
        R.string.apps_action_admin_settings,
        R.string.apps_safety_title_settings,
        R.string.apps_settings_safety_confirm,
    ),
    ACCESSIBILITY_SETTINGS(
        R.string.apps_action_accessibility_settings,
        R.string.apps_safety_title_settings,
        R.string.apps_settings_safety_confirm,
    ),
    UNINSTALL(
        R.string.apps_action_uninstall,
        R.string.apps_uninstall_safety_title,
        R.string.apps_uninstall_safety_confirm,
    ),
    APP_SETTINGS(
        R.string.apps_action_app_settings,
        R.string.apps_safety_title_settings,
        R.string.apps_settings_safety_confirm,
    ),
}

/**
 * Whether [step] shows the safety warning first. The buttons of an active access always do; removing the app and its
 * settings do unless [state] says, with nothing unread or unknown, that its risk is low and its analysis complete.
 * No `else`: a step, verdict or status added later does not compile until it is decided here.
 */
fun warnsBefore(
    step: NoticeableStep,
    state: AppDetailState,
): Boolean =
    when (step) {
        NoticeableStep.ADMIN_SETTINGS, NoticeableStep.ACCESSIBILITY_SETTINGS -> true
        NoticeableStep.UNINSTALL, NoticeableStep.APP_SETTINGS -> !knownLow(state)
    }

private fun knownLow(state: AppDetailState): Boolean {
    val row = state.row ?: return false
    val read = !state.unreadable && state.capabilities != null && state.unknownCapabilities.isEmpty()
    return read && low(row.verdict) && complete(row)
}

private fun low(verdict: AppVerdict): Boolean =
    when (verdict) {
        AppVerdict.LOW -> true

        AppVerdict.KNOWN_MALWARE, AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.NOT_RATED, AppVerdict.UNSCANNED,
        -> false
    }

private fun complete(row: AppScanResultEntity): Boolean =
    when (row.status) {
        ScanStatus.COMPLETE -> row.failure == null && !hasUnknownMark(row.reasons)
        ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.HASHED -> false
    }

/** The system screen of [step]: launched only through `SystemScreens` (CRY-017). */
private fun intentOf(
    step: NoticeableStep,
    packageName: String,
): Intent =
    when (step) {
        NoticeableStep.ADMIN_SETTINGS -> AppIntents.deviceAdminSettings()
        NoticeableStep.ACCESSIBILITY_SETTINGS -> AppIntents.accessibilitySettings()
        NoticeableStep.UNINSTALL -> AppIntents.uninstall(packageName)
        NoticeableStep.APP_SETTINGS -> AppIntents.appSettings(packageName)
    }

/**
 * The button of [step] for the app [row] of [state]: with [warnsBefore], it opens the warning, and only the warning's
 * own button calls [launch]; closing, going back or turning the phone never does. The warning's buttons and the one
 * that opens it ignore obscured touches (CRY-020), as `ConfirmedButton` does.
 */
@Composable
internal fun SafetyButton(
    step: NoticeableStep,
    state: AppDetailState,
    row: AppScanResultEntity,
    launch: (Intent) -> Unit,
) {
    // The app that the warning was opened for, not only that it is open: another app's sheet never inherits it.
    var askedFor by rememberSaveable { mutableStateOf<String?>(null) }
    var blocked by remember { mutableStateOf(false) }
    val warns = warnsBefore(step, state)
    val open = { launch(intentOf(step, row.packageName)) }
    val guard = if (warns) Modifier.rejectObscuredTouches { blocked = true } else Modifier
    DetailButton(stringResource(step.label), modifier = guard) {
        blocked = false
        if (warns) askedFor = row.packageName else open()
    }
    val asking = askedFor == row.packageName
    if (blocked && !asking) ObscuredTouchNote(LocalAuroraColors.current.onGlass(GlassLevel.Subtle))
    if (asking) {
        val close = {
            askedFor = null
            blocked = false
        }
        SafetyDialog(step, row.verdict, onClose = close, blocked = blocked) {
            DialogButton(step.confirm, Modifier.rejectObscuredTouches { blocked = true }) {
                close()
                open()
            }
        }
    }
}

/**
 * «¿Te preocupa quién puso esta app?»: the same text, for an app whose removal shows no warning. It only informs: its
 * one button closes it.
 */
@Composable
internal fun SafetyLink(
    state: AppDetailState,
    row: AppScanResultEntity,
) {
    var askedFor by rememberSaveable { mutableStateOf<String?>(null) }
    if (NoticeableStep.entries.any { !warnsBefore(it, state) }) {
        TextButton(
            onClick = { askedFor = row.packageName },
            modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
        ) {
            val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
            Text(stringResource(R.string.apps_safety_link), color = color)
        }
    }
    if (askedFor == row.packageName) {
        SafetyDialog(step = null, row.verdict, onClose = { askedFor = null })
    }
}

/** Counsel's text after its first sentence, one paragraph each, in this order. */
private val COMMON_TEXT =
    listOf(
        R.string.apps_safety_emergency,
        R.string.apps_safety_notice,
        R.string.apps_safety_evidence,
        R.string.apps_safety_passwords,
        R.string.apps_safety_other_ways,
        R.string.apps_safety_company,
        R.string.apps_safety_no_hurry,
        R.string.apps_safety_016,
        R.string.apps_safety_017,
        R.string.apps_safety_footer,
    )

/**
 * The whole text, scrolled when it does not fit, with its buttons always in sight. [goOn] is the button that goes on
 * to [step]: it looks like the one that closes, never more prominent. With no [step] the dialog only informs.
 */
@Composable
private fun SafetyDialog(
    step: NoticeableStep?,
    verdict: AppVerdict,
    onClose: () -> Unit,
    blocked: Boolean = false,
    goOn: @Composable () -> Unit = {},
) {
    val known = verdict == AppVerdict.KNOWN_MALWARE
    val first = if (known) R.string.apps_safety_first_malware else R.string.apps_safety_first_other
    val title = step?.title ?: R.string.apps_uninstall_safety_title
    val keepLabel = if (step == null) R.string.action_dismiss else R.string.apps_safety_keep
    AlertDialog(
        onDismissRequest = onClose,
        // Both buttons in one slot: Material's own two put the one that goes on over the other when they do not fit
        // in a line. Here the one that closes always comes first, seen and read.
        confirmButton = {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(BUTTON_GAP, Alignment.End)) {
                DialogButton(keepLabel, onClick = onClose)
                goOn()
            }
        },
        title = { Text(stringResource(title), modifier = Modifier.semantics { heading() }) },
        text = {
            // Material 3's AlertDialog clips its text slot and does not scroll it.
            Column(Modifier.verticalScroll(rememberScrollState()), Arrangement.spacedBy(PARAGRAPH_GAP)) {
                if (blocked) ObscuredTouchNote(Color.Unspecified)
                (listOf(first) + COMMON_TEXT).forEach { Text(stringResource(it)) }
            }
        },
    )
}

@Composable
private fun DialogButton(
    label: Int,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    TextButton(onClick = onClick, modifier = modifier.heightIn(min = MIN_TOUCH)) {
        Text(stringResource(label), style = MaterialTheme.typography.labelLarge)
    }
}

private val BUTTON_GAP = 8.dp
private val PARAGRAPH_GAP = 12.dp
