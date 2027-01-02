// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicBoolean

/** What became of the last «Actualizar ahora». */
enum class UpdateRequest {
    NONE,

    /** An attempt is under way. */
    RUNNING,

    /** No network: it waits in the queue for one. */
    WAITING,
}

/**
 * «Actualizar ahora»: an attempt at once, whose outcome [ListsUpdater.lastResult] says; [queue], which Android runs
 * when it sees fit, only without a network ([connected]). The attempt belongs to [scope], not to the screen.
 */
class UpdateNow(
    private val scope: CoroutineScope,
    private val connected: () -> Boolean,
    private val run: suspend () -> UpdateResult,
    private val queue: suspend () -> Unit,
    private val dropQueued: suspend () -> Unit,
) {
    private val busy = AtomicBoolean()
    private val mutableState = MutableStateFlow(UpdateRequest.NONE)
    val state: StateFlow<UpdateRequest> = mutableState.asStateFlow()

    /** Returns when the attempt is over or queued; at once if one is under way. Throws what stopped it. */
    suspend fun request() {
        if (!busy.compareAndSet(false, true)) return
        scope
            .async {
                var end = UpdateRequest.NONE
                try {
                    if (connected()) {
                        mutableState.value = UpdateRequest.RUNNING
                        // Updated or up to date: one that waited has nothing left to do.
                        if (run() !is UpdateResult.Failed) dropQueued()
                    } else {
                        queue()
                        end = UpdateRequest.WAITING
                    }
                } finally {
                    mutableState.value = end
                    busy.set(false)
                }
            }.await()
    }

    /** What waited has run, or the screen is shown afresh. */
    fun forgetWaiting() {
        mutableState.compareAndSet(UpdateRequest.WAITING, UpdateRequest.NONE)
    }
}
