// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small composable per card and line of the assistant.

package io.github.egt17baa.egtkorin.ui.apps

import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AlertPolicy
import io.github.egt17baa.egtkorin.ui.DiscreetScreen
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.help.StillVisibleLink
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * «Quiero quitarla»: the steps that the app needs, one at a time, with the name to look for. Nothing opens without a
 * tap. The safety warning comes before the first step, again after leaving this screen or when the app is another than
 * it was, and always before uninstalling.
 */
@Composable
fun RemovalAssistantScreen(
    state: RemovalState,
    packageName: String,
    actions: RemovalActions = RemovalActions(),
) {
    val mine = state.packageName == packageName
    val warning = rememberSafetyWarning(state.install)
    var warned by rememberSaveable(packageName, state.install) { mutableStateOf(false) }
    val target = StepTarget(packageName, state.listener)
    SubScreen(stringResource(R.string.removal_title), actions.onBack) {
        if (mine) {
            cards(state, packageName) { card ->
                val step = noticeOf(card.step)
                val warns = !warned || step == NoticeableStep.UNINSTALL
                val ask = { asked: NoticeableStep? -> warning.value = SafetyWarning(packageName, asked) }
                SafetyButton(step, warns, guarded = true, target, ask) {
                    actions.onOpened(card.step)
                    actions.launch(it)
                }
            }
        }
        item { WaysOutCard(actions, report = !(mine && state.gone)) }
        item { StillVisibleLink(actions.onStillVisible) }
    }
    // A step that is not to be taken any more takes its warning with it.
    val offered = if (state.manages) emptyList() else state.shown.filter { it.result != StepResult.DONE }
    val dropped = mine && state.read && offered.none { noticeOf(it.step) == warning.value?.step }
    val doors =
        SafetyDoors(
            launch = actions.launch,
            contacts = actions.onContacts,
            report = actions.onReport,
            goesOn = { step ->
                warned = true
                RemovalStep.entries.first { noticeOf(it) == step }.let(actions.onOpened)
            },
        )
    OpenSafetyWarning(warning, target, state.first.takeIf { mine }, gone = dropped, doors)
}

/** The app, its steps with the [button] of each one that is not done, and how it ended if it did. */
private fun LazyListScope.cards(
    state: RemovalState,
    packageName: String,
    button: @Composable (RemovalCard) -> Unit,
) {
    state.label?.let { item { AppCard(it, packageName, asks = !state.gone && !state.manages) } }
    if (!state.manages) {
        items(state.shown, key = { it.step }) { card ->
            StepCard(card, card.step in state.opened) {
                if (state.read && card.result != StepResult.DONE) button(card)
            }
        }
    }
    if (state.read && (state.manages || state.stays)) item { NotRemovedCard() }
    if (state.gone) item { GlassCard { Line(R.string.apps_safety_other_ways) } }
}

/** The button of each step: one each, so that a warning open after a rotation still knows its step. */
private fun noticeOf(step: RemovalStep): NoticeableStep =
    when (step) {
        RemovalStep.ADMIN -> NoticeableStep.ADMIN_SETTINGS
        RemovalStep.ACCESSIBILITY -> NoticeableStep.ACCESSIBILITY_SETTINGS
        RemovalStep.NOTIFICATIONS -> NoticeableStep.NOTIFICATION_SETTINGS
        RemovalStep.KEYBOARD -> NoticeableStep.KEYBOARD_SETTINGS
        RemovalStep.AUTOFILL -> NoticeableStep.AUTOFILL_SETTINGS
        RemovalStep.UNINSTALL -> NoticeableStep.UNINSTALL
    }

@Composable
private fun AppCard(
    label: String,
    packageName: String,
    asks: Boolean,
) {
    GlassCard {
        Line(stringResource(R.string.apps_label_named, AlertPolicy.label(label, packageName)))
        Line(stringResource(R.string.apps_detail_package, packageName))
        if (asks) Line(R.string.removal_first_step)
    }
}

/**
 * What the step is, how it stands, and how to do it while it is not done, with its [button]. That it is still active
 * is said once the person has [been] to its screen: before, it is why the step is here.
 */
@Composable
private fun StepCard(
    card: RemovalCard,
    been: Boolean,
    button: @Composable () -> Unit,
) {
    GlassCard {
        Text(
            stringResource(titleOf(card.step)),
            color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle),
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() },
        )
        resultText(card, been)?.let {
            Line(stringResource(it), Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
        if (card.result != StepResult.DONE) {
            val names = card.names.map { AlertPolicy.label(it, it) }
            when (card.step) {
                RemovalStep.ADMIN, RemovalStep.ACCESSIBILITY, RemovalStep.NOTIFICATIONS -> {
                    names.forEach { Line(stringResource(R.string.removal_turn_off, it)) }
                }

                RemovalStep.KEYBOARD, RemovalStep.AUTOFILL -> {
                    names.forEach { Line(stringResource(R.string.removal_choose_other, it)) }
                }

                RemovalStep.UNINSTALL -> {
                    Line(R.string.apps_uninstall_note)
                }
            }
        }
        button()
    }
}

private fun titleOf(step: RemovalStep): Int =
    when (step) {
        RemovalStep.ADMIN -> R.string.removal_step_admin
        RemovalStep.ACCESSIBILITY -> R.string.removal_step_accessibility
        RemovalStep.NOTIFICATIONS -> R.string.removal_step_notifications
        RemovalStep.KEYBOARD -> R.string.removal_step_keyboard
        RemovalStep.AUTOFILL -> R.string.removal_step_autofill
        RemovalStep.UNINSTALL -> R.string.apps_action_uninstall
    }

private fun resultText(
    card: RemovalCard,
    been: Boolean,
): Int? =
    when (card.result) {
        StepResult.DONE -> R.string.removal_done
        StepResult.STILL_ACTIVE -> R.string.removal_still_active.takeIf { been }
        StepResult.UNKNOWN -> R.string.removal_unknown
        null -> null
    }

/** The app stays: Android does not let it be removed, or it was not. */
@Composable
private fun NotRemovedCard() {
    GlassCard {
        Line(R.string.removal_stays)
        Line(R.string.removal_reset)
    }
}

/** The ways on that are not noticed. Of an app that is gone there is no [report] to make. */
@Composable
private fun WaysOutCard(
    actions: RemovalActions,
    report: Boolean,
) {
    GlassCard {
        DetailButton(stringResource(R.string.contacts_see), onClick = actions.onContacts)
        DetailButton(stringResource(R.string.apps_safety_keep), onClick = actions.onBack)
        if (report) DetailButton(stringResource(R.string.report_save), onClick = actions.onReport)
    }
}

@Composable
private fun Line(
    text: String,
    modifier: Modifier = Modifier,
) {
    val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    Text(text, color = color, style = MaterialTheme.typography.bodyMedium, modifier = modifier)
}

@Composable
private fun Line(text: Int) = Line(stringResource(text))

/**
 * The assistant for [packageName] over [vm]. What was read is of when the screen was in front: it is forgotten when
 * the screen is hidden, and read again each time that it comes back. Leaving it, but not turning the phone, forgets
 * all.
 */
@Composable
internal fun RemovalRoute(
    vm: RemovalViewModel,
    packageName: String,
    actions: RemovalActions,
) {
    val activity = LocalActivity.current
    val state by vm.state.collectAsStateWithLifecycle()
    DisposableEffect(vm) {
        onDispose { if (activity?.isChangingConfigurations != true) vm.forget() }
    }
    LifecycleStartEffect(vm) {
        onStopOrDispose { vm.hide() }
    }
    LifecycleResumeEffect(vm, packageName) {
        vm.show(packageName)
        vm.refresh()
        onPauseOrDispose {}
    }
    DiscreetScreen {
        RemovalAssistantScreen(
            state,
            packageName,
            RemovalActions(
                onBack = actions.onBack,
                onContacts = actions.onContacts,
                onStillVisible = actions.onStillVisible,
                onOpened = vm::opened,
                launch = actions.launch,
                onReport = actions.onReport,
            ),
        )
    }
}
