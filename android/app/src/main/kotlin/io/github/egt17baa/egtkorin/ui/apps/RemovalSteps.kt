// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.ActiveCapabilities

/**
 * What the person does to take an app away, in this order: first what keeps it on the phone or lets it watch and act,
 * and at the end the app itself.
 */
enum class RemovalStep { ADMIN, ACCESSIBILITY, NOTIFICATIONS, KEYBOARD, AUTOFILL, UNINSTALL }

/** What was read after a step. [DONE] is only ever said of what was read as done. */
enum class StepResult { DONE, STILL_ACTIVE, UNKNOWN }

/**
 * The steps that the app [name] needs, in the order of [RemovalStep]: each access that it has now, each that it
 * [declared] and that could not be read, and always the last one. Of an app whose declarations could not be read,
 * [declared] is every step: leaving one out would say that it is not needed.
 */
fun stepsFor(
    name: String,
    caps: ActiveCapabilities,
    declared: Set<RemovalStep>,
): List<RemovalStep> =
    RemovalStep.entries.filter { step ->
        step == RemovalStep.UNINSTALL || (activeIn(step, name, caps) ?: (step in declared))
    }

/**
 * How [step] of the app [name] stands by what was read after it: [caps], null when that read failed, and for
 * [RemovalStep.UNINSTALL] whether the app is still [installed], null when that is not known. Both speak of this profile
 * only: a copy in a work profile is another app.
 */
fun resultOf(
    step: RemovalStep,
    name: String,
    caps: ActiveCapabilities?,
    installed: Boolean?,
): StepResult {
    val active = if (step == RemovalStep.UNINSTALL) installed else caps?.let { activeIn(step, name, it) }
    return when (active) {
        true -> StepResult.STILL_ACTIVE
        false -> StepResult.DONE
        null -> StepResult.UNKNOWN
    }
}

/** Whether [name] has now the access that [step] takes away; null: not read, or not whole. */
private fun activeIn(
    step: RemovalStep,
    name: String,
    caps: ActiveCapabilities,
): Boolean? =
    when (step) {
        RemovalStep.ADMIN -> caps.deviceAdmins?.contains(name)
        RemovalStep.ACCESSIBILITY -> caps.accessibilityOf(name)
        RemovalStep.NOTIFICATIONS -> caps.notificationListenerOf(name)
        RemovalStep.KEYBOARD -> caps.keyboard.of(name)
        RemovalStep.AUTOFILL -> caps.autofill.of(name)
        RemovalStep.UNINSTALL -> null
    }
