// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import java.util.concurrent.atomic.AtomicBoolean

/**
 * What one service instance does with each start request (`onStartCommand`), and its one-way switch to
 * shutting down. Android binds a VpnService while its interface exists, so after [shutdown] the instance
 * lives on until the tunnel is gone; a start that reaches it meanwhile makes it "started" again, and a
 * started service is never destroyed. Such a start therefore stops the instance once more
 * ([Start.STOP_AFTER_TEARDOWN]): `onDestroy` then runs, and [FilterTeardown.destroyed] relaunches the
 * service if the filter is still wanted. The user's intent lives in the settings (written before every
 * start and every stop), so whatever the interleaving the last request wins: on ends Active, off ends Off.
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

    /** Called from `onStartCommand` (main thread). */
    fun onStart(fromSystem: Boolean): Start =
        when {
            !started -> Start.RUN.also { started = true }
            shuttingDown.get() -> Start.STOP_AFTER_TEARDOWN
            fromSystem -> Start.ENABLE
            else -> Start.NONE
        }

    /** True only the first time: the caller then stops the service. Any thread. */
    fun shutdown(): Boolean = shuttingDown.compareAndSet(false, true)
}
