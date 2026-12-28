// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.Choice
import io.github.egt17baa.egtkorin.ui.apps.RemovalStep.ACCESSIBILITY
import io.github.egt17baa.egtkorin.ui.apps.RemovalStep.ADMIN
import io.github.egt17baa.egtkorin.ui.apps.RemovalStep.AUTOFILL
import io.github.egt17baa.egtkorin.ui.apps.RemovalStep.KEYBOARD
import io.github.egt17baa.egtkorin.ui.apps.RemovalStep.NOTIFICATIONS
import io.github.egt17baa.egtkorin.ui.apps.RemovalStep.UNINSTALL
import org.junit.Assert.assertEquals
import org.junit.Test

private const val APP = "com.example.app"
private const val OTHER = "com.example.other"

/** The app has every access. */
private val ALL =
    ActiveCapabilities(
        accessibility = setOf(OTHER, APP),
        deviceAdmins = setOf(APP),
        notificationListeners = setOf(APP),
        keyboard = Choice.named(APP),
        autofill = Choice.named(APP),
    )

/** Nothing could be read. */
private val UNREAD = ActiveCapabilities(accessibility = null, deviceAdmins = null, notificationListeners = null)

private val ACCESSES = RemovalStep.entries - UNINSTALL

class RemovalStepsTest {
    @Test
    fun only_the_steps_needed_in_order() {
        assertEquals(
            listOf(ADMIN, ACCESSIBILITY, NOTIFICATIONS, KEYBOARD, AUTOFILL, UNINSTALL),
            stepsFor(APP, ALL, declared = emptySet()),
        )
        // What another app has is no step of this one, nor what this one declares and is read as off.
        assertEquals(listOf(ACCESSIBILITY, UNINSTALL), stepsFor(OTHER, ALL, declared = ACCESSES.toSet()))
        assertEquals(listOf(UNINSTALL), stepsFor(APP, NOBODY, declared = ACCESSES.toSet()))
    }

    @Test
    fun each_access_is_its_own_step() {
        val one =
            mapOf(
                ADMIN to NOBODY.copy(deviceAdmins = setOf(APP)),
                ACCESSIBILITY to NOBODY.copy(accessibility = setOf(APP)),
                NOTIFICATIONS to NOBODY.copy(notificationListeners = setOf(APP)),
                KEYBOARD to NOBODY.copy(keyboard = Choice.named(APP)),
                AUTOFILL to NOBODY.copy(autofill = Choice.named(APP)),
            )
        assertEquals(ACCESSES, one.keys.toList())
        one.forEach { (step, caps) ->
            assertEquals(listOf(step, UNINSTALL), stepsFor(APP, caps, declared = emptySet()))
            ACCESSES.forEach {
                val expected = if (it == step) StepResult.STILL_ACTIVE else StepResult.DONE
                assertEquals("$it with $step on", expected, resultOf(it, APP, caps, installed = true))
            }
        }
    }

    @Test
    fun a_declared_access_that_was_not_read_is_a_step() {
        assertEquals(RemovalStep.entries, stepsFor(APP, UNREAD, declared = ACCESSES.toSet()))
        assertEquals(listOf(KEYBOARD, UNINSTALL), stepsFor(APP, UNREAD, declared = setOf(KEYBOARD)))
        // Read only in part: an app that is not named is not known to be off.
        val part = NOBODY.copy(accessibilityWhole = false, notificationListenersWhole = false)
        assertEquals(
            listOf(ACCESSIBILITY, NOTIFICATIONS, UNINSTALL),
            stepsFor(APP, part, declared = ACCESSES.toSet()),
        )
    }

    @Test
    fun a_step_not_done_or_not_read_is_never_done() {
        val part = NOBODY.copy(accessibilityWhole = false, notificationListenersWhole = false)
        ACCESSES.forEach { step ->
            assertEquals("$step", StepResult.STILL_ACTIVE, resultOf(step, APP, ALL, installed = true))
            assertEquals("$step", StepResult.UNKNOWN, resultOf(step, APP, null, installed = true))
            assertEquals("$step", StepResult.UNKNOWN, resultOf(step, APP, UNREAD, installed = true))
            assertEquals("$step", StepResult.DONE, resultOf(step, APP, NOBODY, installed = true))
        }
        listOf(ACCESSIBILITY, NOTIFICATIONS).forEach {
            assertEquals("$it", StepResult.UNKNOWN, resultOf(it, APP, part, installed = true))
        }
    }

    @Test
    fun uninstall_is_done_only_if_the_package_is_gone() {
        // Whatever the accesses say: an app with none is still there.
        listOf(ALL, NOBODY, UNREAD, null).forEach { caps ->
            assertEquals(StepResult.STILL_ACTIVE, resultOf(UNINSTALL, APP, caps, installed = true))
            assertEquals(StepResult.UNKNOWN, resultOf(UNINSTALL, APP, caps, installed = null))
            assertEquals(StepResult.DONE, resultOf(UNINSTALL, APP, caps, installed = false))
        }
    }
}
