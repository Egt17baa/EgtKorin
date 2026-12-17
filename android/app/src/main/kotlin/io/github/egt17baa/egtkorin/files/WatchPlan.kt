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
 * What the watch does now, for the screens (spec §5.4, «Límites honestos»): [REALTIME] the watchers run and cover
 * everything they should; [PARTIAL] they run but some folder is not watched now (a root lost, the overflow, audit C-1
 * and C-3); [PERIODIC] only the 15-minute check, known to be enqueued; [STOPPED] **[S14]** the real-time watch was
 * wanted and Android refused its service, and the 15-minute check is enqueued (the coordinator never reports
 * [STOPPED] without it); [UNSCHEDULED] no watcher runs and the 15-minute check is not known to be enqueued (its
 * enqueue failed, or nothing was decided yet: CRY-025, final review m3), so no screen says «cada 15 minutos». The
 * screens never say «Tiempo real» without [REALTIME]. With the module off or without access the watch is not shown
 * (the module's state says why).
 */
enum class WatchMode { REALTIME, PARTIAL, PERIODIC, STOPPED, UNSCHEDULED }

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
 * The Android versions where the watch is «Tiempo real» (spec §5.4: «Nunca se dice Tiempo real si no lo hay»;
 * director decisions 6 §14 I4 and §15): an allow-list of the SDKs on which the CI's emulator measured the
 * `FileObserver` trigger seeing another app's write in `Download`, every time (`WatchEndToEndTest`'s
 * `shell_write_seen_by_file_observer_within_30s`, a hard assertion on a listed SDK on every push;
 * `unsupported_versions_match_measurements` fails when this set and the measurement disagree). 34, 35, 36 and 37 (37.0
 * and 37.2): seen in each measured run, 6.0 to 6.5 s. The MediaStore trigger is measured only (§15: a shell write does
 * not go through MediaStore). Every other SDK, future ones included, gets «Revisión cada 15 minutos» and no second
 * ongoing notification. Filled from CI measurements only, never guessed; the results are in docs/android.md
 * («Pruebas en el emulador», «Vigilancia»).
 */
object RealtimeSupport {
    val MEASURED_SDKS: Set<Int> = setOf(34, 35, 36, 37)

    fun supported(
        sdk: Int,
        measured: Set<Int> = MEASURED_SDKS,
    ): Boolean = sdk in measured
}
