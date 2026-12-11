// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * What one service instance does with each start request (`onStartCommand`), and its one-way switch to
 * shutting down. Android binds a VpnService while its interface exists, so after [shutdown] the instance
 * lives on until the tunnel is gone; a start that reaches it meanwhile makes it "started" again, and a
 * started service is never destroyed. Such a start therefore stops the instance once more
 * ([Start.STOP_AFTER_TEARDOWN]): `onDestroy` then runs, and [FilterTeardown.destroyed] relaunches the
 * service if the filter is still wanted. The user's intent lives in the settings (written before every
 * start and every stop), so whatever the interleaving the last request wins: on ends Active, off ends Off.
 *
 * Every stop names the last start id this instance has seen (`stopSelf(startId)`), never a plain
 * `stopSelf()`: Android numbers a start when it accepts it and runs `onStartCommand` (and so
 * `startForeground`) later, on the main thread. A plain stop in that window brings the service down while
 * that `startForegroundService()` still waits for its `startForeground()`, and Android then crashes the
 * app (CI run 48200580076). With the id, Android refuses the stop; the start arrives, posts the
 * notification and stops the instance itself ([Start.STOP_AFTER_TEARDOWN]).
 */
class ServiceStarts {
    enum class Start {
        /** The first start of this instance: set the filter up. */
        RUN,

        /** Already running and «VPN siempre activa» poked it: turn the filter setting on. */
        ENABLE,

        /** Already running: nothing to do. */
        NONE,

        /** Started while shutting down: stop again so that the teardown runs and relaunches the service. */
        STOP_AFTER_TEARDOWN,
    }

    private var started = false // main thread only
    private val shuttingDown = AtomicBoolean(false)
    private val lastStartId = AtomicInteger(0) // written on the main thread, read by [shutdown] on any thread

    /**
     * Called from `onStartCommand` (main thread) with its start id, after `startForeground`. For
     * [Start.STOP_AFTER_TEARDOWN] the caller stops with that same [startId].
     */
    fun onStart(
        fromSystem: Boolean,
        startId: Int,
    ): Start {
        // The id is written before shuttingDown is read, and shutdown() sets shuttingDown before it reads the
        // id: either this start sees the shutdown, or the shutdown stops with this id. Reversing either order
        // loses a stop silently (S2 M1): a start taken as NONE and a stale id that Android refuses.
        lastStartId.set(startId)
        return when {
            !started -> Start.RUN.also { started = true }
            shuttingDown.get() -> Start.STOP_AFTER_TEARDOWN
            fromSystem -> Start.ENABLE
            else -> Start.NONE
        }
    }

    /**
     * The start id to stop with (`stopSelf(startId)`), only the first time; null afterwards (already
     * stopping). Any thread. Android ignores the stop if it accepted a newer start meanwhile.
     */
    fun shutdown(): Int? =
        // The CAS comes before the id is read; see onStart for why the order matters (S2 M1).
        if (shuttingDown.compareAndSet(false, true)) lastStartId.get() else null
}
