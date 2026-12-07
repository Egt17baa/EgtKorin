// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.filter.safeLog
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

    /** Asks for POST_NOTIFICATIONS (API 33+); the answer arrives through [ProtectionSwitch.onNotificationsResult]. */
    fun requestNotifications()
}

enum class SwitchNotice {
    /** The user refused the VPN consent (or it could not be shown): protection stays off. */
    VPN_DENIED,
}

/**
 * Turning protection on: VPN consent first (without it nothing can filter), then start, then, on Android 13+ and
 * only now (in context, never at launch), the notification permission. A refused notification permission never
 * blocks the filter: the screen only shows a hint that danger alerts are hidden ([notificationsMissing]).
 * Whatever the gate throws is logged and contained.
 */
class ProtectionSwitch(
    private val sdkInt: Int,
    private val gate: PermissionGate,
    private val start: () -> Unit,
    private val stop: () -> Unit,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) {
    private val mutableNotice = MutableStateFlow<SwitchNotice?>(null)
    private val mutableMissing = MutableStateFlow(false)

    val notice: StateFlow<SwitchNotice?> = mutableNotice.asStateFlow()

    /** Android 13+ and notifications not allowed: danger alerts cannot be shown. */
    val notificationsMissing: StateFlow<Boolean> = mutableMissing.asStateFlow()

    fun toggle(on: Boolean) {
        mutableNotice.value = null
        if (!on) {
            stop()
            return
        }
        when (contained<Boolean?>("vpn consent", null) { gate.requestVpnIfNeeded() }) {
            true -> proceed()
            false -> Unit // the consent screen is up: the answer arrives in onVpnResult
            null -> onVpnDenied() // the consent screen could not be shown
        }
    }

    fun onVpnResult(granted: Boolean) {
        if (granted) proceed() else onVpnDenied()
    }

    fun onNotificationsResult(granted: Boolean) {
        mutableMissing.value = !granted
    }

    /** Reads the notification permission again (the user may have changed it in the system settings). */
    fun refresh() {
        mutableMissing.value = needsNotificationPermission()
    }

    private fun proceed() {
        start()
        if (needsNotificationPermission()) contained("notification permission", Unit) { gate.requestNotifications() }
    }

    private fun onVpnDenied() {
        mutableNotice.value = SwitchNotice.VPN_DENIED
    }

    private fun needsNotificationPermission(): Boolean =
        sdkInt >= NOTIFICATIONS_PERMISSION_SDK && !contained("notification check", true) { gate.notificationsGranted() }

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

    private companion object {
        const val NOTIFICATIONS_PERMISSION_SDK = 33 // Build.VERSION_CODES.TIRAMISU
    }
}
