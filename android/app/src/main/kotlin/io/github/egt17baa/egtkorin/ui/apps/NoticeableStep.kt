// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // The rule of the steps, their buttons and their one warning.

package io.github.egt17baa.egtkorin.ui.apps

import android.content.ComponentName
import android.content.Intent
import androidx.activity.compose.LocalActivity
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.BuildConfig
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.isListed
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.ui.Discreet
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.rejectObscuredTouches
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import kotlinx.coroutines.delay

/**
 * A step out of an app's details, or of the assistant that removes it, that whoever installed the app may notice: it
 * opens a system screen that removes the app or changes what it may do. Each is a [SafetyButton], the only thing that
 * opens those screens.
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
    NOTIFICATION_SETTINGS(
        R.string.removal_open_notifications,
        R.string.apps_safety_title_settings,
        R.string.apps_settings_safety_confirm,
    ),
    KEYBOARD_SETTINGS(
        R.string.removal_open_keyboard,
        R.string.apps_safety_title_settings,
        R.string.apps_settings_safety_confirm,
    ),
    AUTOFILL_SETTINGS(
        R.string.removal_open_autofill,
        R.string.apps_safety_title_settings,
        R.string.apps_settings_safety_confirm,
    ),
}

/**
 * Whether [step] shows the safety warning first. The buttons of an active access always do; removing the app and its
 * settings do unless its risk is known to be low now ([AppDetailState.knownLow]).
 * No `else`: a step added later does not compile until it is decided here.
 */
fun warnsBefore(
    step: NoticeableStep,
    state: AppDetailState,
): Boolean =
    when (step) {
        NoticeableStep.ADMIN_SETTINGS, NoticeableStep.ACCESSIBILITY_SETTINGS -> true

        NoticeableStep.UNINSTALL, NoticeableStep.APP_SETTINGS -> !state.knownLow

        NoticeableStep.NOTIFICATION_SETTINGS,
        NoticeableStep.KEYBOARD_SETTINGS,
        NoticeableStep.AUTOFILL_SETTINGS,
        -> true
    }

/** The app that a step is taken on, and the [listener] of notifications that it has on; null: none, or not known. */
internal data class StepTarget(
    val packageName: String,
    val listener: ComponentName? = null,
)

/** The system screen of [step]: launched only through `SystemScreens` (CRY-017). */
private fun intentOf(
    step: NoticeableStep,
    target: StepTarget,
): Intent =
    when (step) {
        NoticeableStep.ADMIN_SETTINGS -> AppIntents.deviceAdminSettings()
        NoticeableStep.ACCESSIBILITY_SETTINGS -> AppIntents.accessibilitySettings()
        NoticeableStep.UNINSTALL -> AppIntents.uninstall(target.packageName)
        NoticeableStep.APP_SETTINGS -> AppIntents.appSettings(target.packageName)
        NoticeableStep.NOTIFICATION_SETTINGS -> AppIntents.notificationAccess(target.listener)
        NoticeableStep.KEYBOARD_SETTINGS -> AppIntents.inputMethods()
        NoticeableStep.AUTOFILL_SETTINGS -> AppIntents.autofillServices(BuildConfig.APPLICATION_ID)
    }

/**
 * The safety warning that is open: for which app, and the step it goes on to; with no [step], it was opened by
 * [SafetyLink] and only informs.
 */
internal data class SafetyWarning(
    val packageName: String,
    val step: NoticeableStep?,
)

/** Kept when the phone turns. A step that this version does not know opens nothing. */
private val WARNING_SAVER =
    Saver<SafetyWarning?, List<String>>(
        save = { open -> open?.let { listOf(it.packageName, it.step?.name.orEmpty()) } },
        restore = { (packageName, name) ->
            val step = NoticeableStep.entries.firstOrNull { it.name == name }
            if (step == null && name.isNotEmpty()) null else SafetyWarning(packageName, step)
        },
    )

/**
 * The open warning of the screen, null with none, and none again when one of [keys] changes. The screen holds it
 * outside its list, whose cards come, go and are not composed while out of sight.
 */
@Composable
internal fun rememberSafetyWarning(vararg keys: Any?): MutableState<SafetyWarning?> {
    val none = { mutableStateOf<SafetyWarning?>(null) }
    return rememberSaveable(*keys, stateSaver = WARNING_SAVER, init = none)
}

/**
 * The button of [step] for the app of [state]: with [warnsBefore] it calls [ask], which opens the warning, and
 * ignores obscured touches (CRY-020), as `ConfirmedButton` does; otherwise it calls [launch].
 */
@Composable
internal fun SafetyButton(
    step: NoticeableStep,
    state: AppDetailState,
    packageName: String,
    ask: (NoticeableStep?) -> Unit,
    launch: (Intent) -> Unit,
) {
    val warns = warnsBefore(step, state)
    SafetyButton(step, warns, guarded = warns, StepTarget(packageName), ask, launch)
}

/** The same, for a screen that says itself whether the button [warns] and is [guarded] from obscured touches. */
@Suppress("LongParameterList") // What it does, on what, and its two ways on.
@Composable
internal fun SafetyButton(
    step: NoticeableStep,
    warns: Boolean,
    guarded: Boolean,
    target: StepTarget,
    ask: (NoticeableStep?) -> Unit,
    launch: (Intent) -> Unit,
) {
    var blocked by remember { mutableStateOf(false) }
    val guard = if (guarded) Modifier.rejectObscuredTouches { blocked = true } else Modifier
    DetailButton(stringResource(step.label), modifier = guard) {
        blocked = false
        if (warns) ask(step) else launch(intentOf(step, target))
    }
    if (blocked) ObscuredTouchNote(LocalAuroraColors.current.onGlass(GlassLevel.Subtle))
}

/**
 * «¿Te preocupa quién puso esta app?»: the same text, for an app whose removal shows no warning. It only informs, so
 * an overlay does not take it away.
 */
@Composable
internal fun SafetyLink(
    state: AppDetailState,
    ask: (NoticeableStep?) -> Unit,
) {
    if (NoticeableStep.entries.all { warnsBefore(it, state) }) return
    TextButton(onClick = { ask(null) }, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
        val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
        Text(stringResource(R.string.apps_safety_link), color = color)
    }
}

/** Where the open warning leads: to the screen of its step, to who can be called, or to the report. */
internal class SafetyDoors(
    val launch: (Intent) -> Unit,
    val contacts: () -> Unit,
    /** To the report, which can be saved until the app is gone; offered before uninstalling. */
    val report: () -> Unit = {},
    /** The person goes on with a step: called before its screen opens. */
    val goesOn: (NoticeableStep) -> Unit = {},
)

/**
 * The dialog of [warning] on a screen about the app of [target], which starts with the sentences
 * [first] ([firstSentences]; null while its stored row is not known: the dialog waits). Only its own button opens a
 * screen of Android; closing, going back, seeing who to call or turning the phone never does. The warning is
 * dropped, not
 * hidden, when the screen passes to another app or the app is [gone], so it never opens again by itself.
 */
@Composable
internal fun OpenSafetyWarning(
    warning: MutableState<SafetyWarning?>,
    target: StepTarget,
    first: List<Int>?,
    gone: Boolean,
    doors: SafetyDoors,
) {
    val open = warning.value ?: return
    if (gone || open.packageName != target.packageName) {
        SideEffect { warning.value = null }
    } else if (first != null) {
        val close = { warning.value = null }
        val contacts = {
            close()
            doors.contacts()
        }
        val report = {
            close()
            doors.report()
        }
        val removes = open.step == null || open.step == NoticeableStep.UNINSTALL
        SafetyDialog(wordsOf(open.step, first), close, contacts, report.takeIf { removes }) {
            open.step?.let { step ->
                close()
                doors.goesOn(step)
                doors.launch(intentOf(step, target))
            }
        }
    }
}

/**
 * What the warning about the app of [row] says first: its matches, that with the list of apps used to watch somebody
 * before the malware one; with none, what the app declares of itself, which EgtKorin only repeats: as the live [facts]
 * say, or as the row does when they do not.
 */
internal fun firstSentences(
    row: AppScanResultEntity,
    facts: AppFacts?,
): List<Int> {
    val mark = facts?.monitoring ?: row.monitoringMark
    val matches =
        listOfNotNull(
            R.string.apps_safety_first_listed.takeIf { isListed(row) },
            R.string.apps_safety_first_malware.takeIf { row.verdict == AppVerdict.KNOWN_MALWARE },
        )
    val child = mark == MonitoringMark.CHILD
    val other = if (child) R.string.apps_safety_first_parental else R.string.apps_safety_first_other
    return matches.ifEmpty { listOf(other) }
}

/**
 * What a [SafetyDialog] says: its [title], one paragraph for each of [text], and the labels of the button that closes
 * it ([keep]) and of the one that goes on ([confirm]; null: it only informs).
 */
internal class SafetyWords(
    val title: Int,
    val text: List<Int>,
    val keep: Int,
    val confirm: Int?,
)

private fun wordsOf(
    step: NoticeableStep?,
    first: List<Int>,
) = SafetyWords(
    title = step?.title ?: R.string.apps_uninstall_safety_title,
    text = safetyText(first),
    keep = if (step == null) R.string.action_dismiss else R.string.apps_safety_keep,
    confirm = step?.confirm,
)

/**
 * The whole text, one paragraph each, in this order; what is not said the same of an app and of a file is given. The
 * numbers of 016 and 017 are with the rest of the contacts, one tap away.
 */
internal fun safetyText(
    first: List<Int>,
    notice: Int = R.string.apps_safety_notice,
    evidence: Int = R.string.apps_safety_evidence,
    otherWays: Int = R.string.apps_safety_other_ways,
): List<Int> =
    first +
        listOf(
            R.string.apps_safety_emergency,
            notice,
            evidence,
            R.string.apps_safety_passwords,
            otherWays,
            R.string.apps_safety_company,
            R.string.apps_safety_no_hurry,
            R.string.apps_safety_anar,
            R.string.apps_safety_calls,
        )

/**
 * The whole text of [words] under its title, scrolled when it does not fit, and at its end the button of who to call
 * ([onContacts]) and, where there is one, that of the report ([onReport]). The other buttons are always in sight, and
 * one leaves EgtKorin, since this window covers the one of the screen below. The button that calls [goOn] looks like
 * the one that closes, never more prominent; it ignores obscured touches (CRY-020), and does nothing until the warning
 * has been on screen for [GO_ON_AFTER_MS].
 */
@Composable
internal fun SafetyDialog(
    words: SafetyWords,
    onClose: () -> Unit,
    onContacts: () -> Unit,
    onReport: (() -> Unit)? = null,
    goOn: () -> Unit,
) {
    val activity = LocalActivity.current
    var blocked by remember { mutableStateOf(false) }
    val answers = rememberShownFor(GO_ON_AFTER_MS)
    AlertDialog(
        onDismissRequest = onClose,
        // Both buttons in one slot: Material's own two put the one that goes on over the other when they do not fit
        // in a line. Here the one that closes always comes first, seen and read.
        confirmButton = {
            Column(verticalArrangement = Arrangement.spacedBy(BUTTON_GAP)) {
                // Beside the button that did nothing: in the text it could be scrolled out of sight. It never takes
                // the room of the buttons, which are measured first.
                if (blocked) {
                    val note = Modifier.weight(1f, fill = false).heightIn(max = NOTE_MAX_HEIGHT)
                    Column(note.verticalScroll(rememberScrollState())) {
                        ObscuredTouchNote(MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                FlowRow(Modifier.align(Alignment.End), Arrangement.spacedBy(BUTTON_GAP, Alignment.End)) {
                    DialogButton(words.keep, onClick = onClose)
                    DialogButton(R.string.action_leave_now) { activity?.finishAndRemoveTask() }
                    if (words.confirm != null) {
                        DialogButton(words.confirm, Modifier.rejectObscuredTouches { blocked = true }) {
                            if (answers.value) goOn()
                        }
                    }
                }
            }
        },
        text = {
            // Material 3's AlertDialog clips its text slot and does not scroll it. The title scrolls with the text:
            // fixed above it, on a phone lying down with a large font it leaves two lines to read.
            // One for the whole window, buttons included.
            Discreet {
                Column(Modifier.verticalScroll(rememberScrollState()), Arrangement.spacedBy(PARAGRAPH_GAP)) {
                    Text(
                        stringResource(words.title),
                        color = MaterialTheme.colorScheme.onSurface,
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.semantics { heading() },
                    )
                    words.text.forEach { Text(stringResource(it)) }
                    DialogButton(R.string.contacts_see, onClick = onContacts)
                    onReport?.let { DialogButton(R.string.report_save, onClick = it) }
                }
            }
        },
    )
}

/** True once what calls it has been on screen for [millis], counted from its first frame. */
@Composable
internal fun rememberShownFor(millis: Long): State<Boolean> {
    val shown = remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        withFrameNanos {}
        delay(millis)
        shown.value = true
    }
    return shown
}

@Composable
internal fun DialogButton(
    label: Int,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    TextButton(onClick = onClick, modifier = modifier.heightIn(min = MIN_TOUCH)) {
        Text(stringResource(label), style = MaterialTheme.typography.labelLarge)
    }
}

/**
 * The button that goes on can come up under a finger that has just tapped another one: a second quick tap must not
 * skip the warning.
 */
internal const val GO_ON_AFTER_MS = 600L
private val BUTTON_GAP = 8.dp
private val PARAGRAPH_GAP = 12.dp

/** Of the note of a blocked touch, which scrolls beyond it. */
private val NOTE_MAX_HEIGHT = 120.dp
