// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.lifecycle.ViewModel
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** The Android permissions behind the protection switch (the activity implements it with the ActivityResult API). */
interface PermissionGate {
    /**
     * True if the app may already open the VPN. Otherwise shows the system consent screen and returns false; the
     * answer then arrives through [ProtectionSwitch.onVpnResult].
     */
    fun requestVpnIfNeeded(): Boolean

    fun notificationsGranted(): Boolean

    /** Asks for POST_NOTIFICATIONS; the answer arrives through [ProtectionSwitch.onNotificationsResult]. */
    fun requestNotifications()
}

enum class SwitchNotice {
    /** The user refused the VPN consent (or it could not be shown): protection stays off. */
    VPN_DENIED,
}

/**
 * What the switch remembers across activity recreation (rotation): a ViewModel, kept by the activity.
 */
class SwitchMemory : ViewModel() {
    internal val notice = MutableStateFlow<SwitchNotice?>(null)
    internal val notificationsMissing = MutableStateFlow(false)

    /**
     * The user refused POST_NOTIFICATIONS while this activity lives (kept across rotation, not across a new
     * activity): do not ask again (the hint stays).
     */
    @Volatile internal var notificationsRefused = false
}

/**
 * Turning protection on: VPN consent first (without it nothing can filter), then start, then, only now (in context,
 * never at launch), the notification permission ([askNotificationsIfNeeded], also used when the
 * app scanner is switched on). A refused notification permission never
 * blocks the filter: the screen only shows a hint that danger alerts are hidden ([notificationsMissing]).
 * Whatever the gate throws is logged and contained.
 */
class ProtectionSwitch(
    private val gate: PermissionGate,
    private val start: () -> Unit,
    private val stop: () -> Unit,
    private val memory: SwitchMemory = SwitchMemory(),
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) {
    private val mutableNotice = memory.notice
    private val mutableMissing = memory.notificationsMissing

    val notice: StateFlow<SwitchNotice?> = mutableNotice.asStateFlow()

    /** Notifications not allowed: danger alerts cannot be shown. */
    val notificationsMissing: StateFlow<Boolean> = mutableMissing.asStateFlow()

    fun toggle(on: Boolean) {
        mutableNotice.value = null
        if (!on) {
            stop()
            return
        }
        when (contained<Boolean?>("vpn consent", null) { gate.requestVpnIfNeeded() }) {
            true -> proceed()

            // the consent screen is up: the answer arrives in onVpnResult
            false -> Unit

            null -> onVpnDenied() // the consent screen could not be shown
        }
    }

    fun onVpnResult(granted: Boolean) {
        if (granted) proceed() else onVpnDenied()
    }

    fun onNotificationsResult(granted: Boolean) {
        mutableMissing.value = !granted
        if (!granted) memory.notificationsRefused = true
    }

    /** Reads the notification permission again (the user may have changed it in the system settings). */
    fun refresh() {
        mutableMissing.value = needsNotificationPermission()
    }

    /**
     * Asks for POST_NOTIFICATIONS if it is missing and was not refused while this activity lives ([SwitchMemory]).
     * Called after protection starts and after the app scanner is switched on (the setting already written), never at
     * launch. A refusal never blocks either; a gate that throws is logged.
     */
    fun askNotificationsIfNeeded() {
        if (memory.notificationsRefused || !needsNotificationPermission()) return
        contained("notification permission", Unit) { gate.requestNotifications() }
    }

    private fun proceed() {
        start()
        askNotificationsIfNeeded()
    }

    private fun onVpnDenied() {
        mutableNotice.value = SwitchNotice.VPN_DENIED
    }

    private fun needsNotificationPermission(): Boolean {
        val granted = contained("notification check", true) { gate.notificationsGranted() }
        return !granted
    }

    @Suppress("TooGenericExceptionCaught") // The gate talks to the framework; nothing it throws may crash the app.
    private inline fun <T> contained(
        what: String,
        fallback: T,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: RuntimeException) {
            log("$what failed", e)
            fallback
        }
}
