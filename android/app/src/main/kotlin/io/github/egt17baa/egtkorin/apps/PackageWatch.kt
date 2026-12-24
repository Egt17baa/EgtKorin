// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * The one owner of the app's [PackageChangeReceiver], held while the filter's service or the file watch's runs, so
 * that a new app is seen at once with either. The first holder registers it, on the app's [context], and the last one
 * removes it: one event for each install with both services on.
 *
 * It is removed [HANDOVER_MS] after the last holder left, unless another one came: when the filter goes off, the file
 * watch's service starts a little later, and an install in between must be heard.
 *
 * [startCollector] runs before the receiver is registered: an event that nobody collects is lost.
 *
 * A registration that fails is tried again after each of [RETRY_MS] while a service still holds it.
 */
class PackageWatch(
    private val context: Context,
    private val scope: CoroutineScope,
    private val startCollector: () -> Unit,
    private val onEvent: (PackageEvent) -> Unit,
) {
    // All guarded by this.
    private val holders = mutableSetOf<Any>()
    private var receiver: PackageChangeReceiver? = null
    private var removal: Job? = null
    private var retry: Job? = null

    /** [holder] runs from now on; again, for one that already holds it, only tries a registration that failed. */
    @Synchronized
    fun hold(holder: Any) {
        holders += holder
        removal?.cancel()
        removal = null
        if (receiver != null) return
        retry?.cancel()
        register(failed = 0)
    }

    /** With the lock held. [failed]: how many of the [RETRY_MS] were already waited for. */
    private fun register(failed: Int) {
        contained("collector", startCollector)
        val new = PackageChangeReceiver(onEvent)
        if (contained("registration") { PackageChangeReceiver.register(context, new) }) {
            receiver = new
            return
        }
        val wait = RETRY_MS.getOrNull(failed) ?: return
        retry =
            scope.launch {
                delay(wait)
                registerIfHeld(failed + 1)
            }
    }

    @Synchronized
    private fun registerIfHeld(failed: Int) {
        if (receiver == null && holders.isNotEmpty()) register(failed)
    }

    /** [holder] ended; one that does not hold it changes nothing. */
    @Synchronized
    fun release(holder: Any) {
        if (!holders.remove(holder) || holders.isNotEmpty()) return
        removal?.cancel()
        removal =
            scope.launch {
                delay(HANDOVER_MS)
                removeIfUnheld()
            }
    }

    @Synchronized
    private fun removeIfUnheld() {
        if (holders.isNotEmpty()) return
        val old = receiver ?: return
        receiver = null
        contained("removal") { context.unregisterReceiver(old) }
    }

    @Suppress("TooGenericExceptionCaught") // Called from service callbacks: nothing here may take the process down.
    private fun contained(
        what: String,
        block: () -> Unit,
    ): Boolean =
        try {
            block()
            true
        } catch (e: Exception) {
            safeLog("package watch: $what failed", e)
            false
        }

    companion object {
        /** More than Android gives a service to enter the foreground (some ten seconds). */
        const val HANDOVER_MS = 15_000L

        /**
         * The waits before each new try of a registration that failed, then none: the next service to start tries
         * again. Waits of a coroutine, which do not wake a phone that sleeps.
         */
        internal val RETRY_MS = listOf(5_000L, 30_000L, 120_000L, 600_000L)
    }
}
