// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * Who runs the real-time watch (spec Plan 5b §5.4, «Dónde corre»; the user's decision 3): the filter's VPN service
 * ([FILTER]), the «Vigilancia de archivos» service ([SERVICE]), nobody but the 15-minute check ([PERIODIC_ONLY]), or
 * nothing at all ([NONE]: the module is off or has no access).
 */
enum class WatchOwner { FILTER, SERVICE, PERIODIC_ONLY, NONE }

/**
 * What the watch does now, for the screens (spec §5.4, «Límites honestos»): [REALTIME] the watchers run; [PERIODIC]
 * only the 15-minute check; [STOPPED] **[S14]** the real-time watch was wanted and Android refused its service, and the
 * 15-minute check is enqueued (the coordinator never reports [STOPPED] without it). The screens never say «Tiempo real»
 * without [REALTIME]. With the module off or without access the watch is not shown (the module's state says why).
 */
enum class WatchMode { REALTIME, PERIODIC, STOPPED }

/** The owner of the watch, decided from its inputs only (spec §5.4). */
object WatchPlan {
    /**
     * Module off or without access ⇒ [WatchOwner.NONE]; the switch off or a version without real time ⇒
     * [WatchOwner.PERIODIC_ONLY]; the filter running and not stuck ⇒ [WatchOwner.FILTER]; else [WatchOwner.SERVICE] (a
     * filter that does not end after being asked to stop never takes the watch with it, spec §6 M10).
     */
    @Suppress("LongParameterList") // The plan's six inputs, each a plain fact.
    fun owner(
        enabled: Boolean,
        access: Boolean,
        realtime: Boolean,
        realtimeSupported: Boolean,
        filterRunning: Boolean,
        filterStuck: Boolean,
    ): WatchOwner =
        when {
            !enabled || !access -> WatchOwner.NONE
            !realtime || !realtimeSupported -> WatchOwner.PERIODIC_ONLY
            filterRunning && !filterStuck -> WatchOwner.FILTER
            else -> WatchOwner.SERVICE
        }
}

/**
 * The Android versions where neither trigger of the watch sees what another app writes (spec §5.4: «Nunca se dice
 * Tiempo real si no lo hay»). Measured by the CI's emulator test (spec §5.13, Task 28:
 * `WatchEndToEndTest.unsupported_versions_match_measurements` fails on an image where this set and the measurement
 * disagree), never guessed. Empty until the three images of the CI (API 34, 37.0, 37.2) have been measured; the
 * results are in docs/android.md («Pruebas en el emulador», «Vigilancia»).
 * On such a version the watch is the 15-minute check only and there is no second ongoing notification.
 */
object RealtimeSupport {
    val UNSUPPORTED_SDKS: Set<Int> = emptySet()

    fun supported(
        sdk: Int,
        unsupported: Set<Int> = UNSUPPORTED_SDKS,
    ): Boolean = sdk !in unsupported
}
