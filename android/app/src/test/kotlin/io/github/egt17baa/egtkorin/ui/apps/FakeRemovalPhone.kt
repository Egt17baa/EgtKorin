// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.Choice
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict

internal const val WATCHER = "com.example.watcher"

/** The phone as the assistant reads it, with one app that has every access: a test changes it, or makes it fail. */
internal class FakeRemovalPhone {
    var facts: AppFacts? =
        liveFacts(WATCHER).copy(
            label = "Example watcher",
            declaresDeviceAdmin = true,
            declaresAccessibilityService = true,
            declaresNotificationListener = true,
            declaresKeyboard = true,
            declaresAutofill = true,
        )
    var capabilities = everything()
    var row: AppScanResultEntity? = scanRow(WATCHER, AppVerdict.HIGH)
    var entries = RemovalEntries()
    var manages = false

    /** What fails from now on. */
    val failing = mutableSetOf<Part>()
    var reads = 0

    /** What happens while the phone is being read. */
    var meanwhile: () -> Unit = {}

    enum class Part { ROW, CAPABILITIES, FACTS, ENTRIES, MANAGES }

    private fun <T> read(
        part: Part,
        value: T,
    ): T {
        check(part !in failing) { "$WATCHER unreadable" }
        return value
    }

    fun sources() =
        RemovalSources(
            row = { read(Part.ROW, row) },
            capabilities = {
                reads++
                read(Part.CAPABILITIES, capabilities)
            },
            facts = { _, _ -> read(Part.FACTS, facts) },
            entries = { read(Part.ENTRIES, entries) },
            manages = {
                meanwhile()
                read(Part.MANAGES, manages)
            },
        )

    /** Takes [step] away, as the person does in the settings of Android. */
    fun takeAway(step: RemovalStep) {
        capabilities =
            when (step) {
                RemovalStep.ADMIN -> capabilities.copy(deviceAdmins = emptySet())
                RemovalStep.ACCESSIBILITY -> capabilities.copy(accessibility = emptySet())
                RemovalStep.NOTIFICATIONS -> capabilities.copy(notificationListeners = emptySet())
                RemovalStep.KEYBOARD -> capabilities.copy(keyboard = Choice.named("com.example.keys"))
                RemovalStep.AUTOFILL -> capabilities.copy(autofill = Choice.named("com.example.keys"))
                RemovalStep.UNINSTALL -> capabilities.also { facts = null }
            }
    }

    companion object {
        fun everything(name: String = WATCHER) =
            ActiveCapabilities(
                accessibility = setOf(name),
                deviceAdmins = setOf(name),
                notificationListeners = setOf(name),
                smsApp = Choice.NOBODY,
                keyboard = Choice.named(name),
                autofill = Choice.named(name),
            )
    }
}
