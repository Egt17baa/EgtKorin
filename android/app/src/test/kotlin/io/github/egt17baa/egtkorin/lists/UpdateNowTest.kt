// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** «Actualizar ahora»: an attempt at once with a network, the queue only without one. */
@OptIn(ExperimentalCoroutinesApi::class)
class UpdateNowTest {
    private val did = mutableListOf<String>()
    private var connected = true
    private var outcome: suspend () -> UpdateResult = { UpdateResult.UpToDate }

    private val now =
        UpdateNow(
            scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
            connected = { connected },
            run = { outcome().also { did += "ran" } },
            queue = { did += "queued" },
            dropQueued = { did += "dropped" },
        )

    @Test
    fun with_a_network_it_runs_at_once_and_what_waited_is_dropped() =
        runTest {
            now.request()
            assertEquals(listOf("ran", "dropped"), did)
            assertEquals(UpdateRequest.NONE, now.state.value)
        }

    /** The person has been told; one that waited goes on waiting for a better moment. */
    @Test
    fun a_failed_attempt_leaves_what_waited() =
        runTest {
            outcome = { UpdateResult.Failed(UpdateFailure.NETWORK) }
            now.request()
            assertEquals(listOf("ran"), did)
            assertEquals(UpdateRequest.NONE, now.state.value)
        }

    @Test
    fun without_a_network_it_waits_in_the_queue_until_it_is_forgotten() =
        runTest {
            connected = false
            now.request()
            assertEquals(listOf("queued"), did)
            assertEquals(UpdateRequest.WAITING, now.state.value)
            now.forgetWaiting()
            assertEquals(UpdateRequest.NONE, now.state.value)
        }

    /** A waiting one does not hold the next: the network is back. */
    @Test
    fun one_that_waits_does_not_stop_a_new_one() =
        runTest {
            connected = false
            now.request()
            connected = true
            now.request()
            assertEquals(listOf("queued", "ran", "dropped"), did)
            assertEquals(UpdateRequest.NONE, now.state.value)
        }

    @Test
    fun a_second_tap_while_it_runs_starts_no_other_and_leaving_does_not_stop_it() =
        runTest {
            val answer = CompletableDeferred<UpdateResult>()
            outcome = { answer.await() }
            val screen = launch(UnconfinedTestDispatcher(testScheduler)) { now.request() }
            assertEquals(UpdateRequest.RUNNING, now.state.value)
            now.request()
            now.forgetWaiting()
            assertEquals(UpdateRequest.RUNNING, now.state.value)
            screen.cancel()
            answer.complete(UpdateResult.UpToDate)
            assertEquals(listOf("ran", "dropped"), did)
            assertEquals(UpdateRequest.NONE, now.state.value)
        }

    @Test
    fun what_stops_it_is_thrown_and_the_next_tap_works() =
        runTest {
            outcome = { error("no storage") }
            assertTrue(runCatching { now.request() }.exceptionOrNull() is IllegalStateException)
            assertEquals(UpdateRequest.NONE, now.state.value)
            outcome = { UpdateResult.UpToDate }
            now.request()
            assertEquals(listOf("ran", "dropped"), did)
        }
}
