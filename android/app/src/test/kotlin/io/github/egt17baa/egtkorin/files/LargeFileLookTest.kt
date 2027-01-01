// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** What «Mirar ahora» says of itself while it runs and when it is left. */
@OptIn(ExperimentalCoroutinesApi::class)
class LargeFileLookTest {
    private val read = mutableListOf<String>()
    private var reading: suspend (() -> Boolean, (Int) -> Unit) -> Boolean = { _, _ -> true }
    private var charging = true
    private var stop: LargeStop? = null
    private val asked = mutableListOf<Boolean>()
    private val look =
        LargeFileLook(
            read = { path, allowed, examined ->
                read += path
                reading(allowed, examined)
            },
            power = { beganCharging ->
                asked += beganCharging
                stop
            },
            charging = { charging },
        )

    @Test
    fun it_says_how_far_it_is_and_then_its_result_does() =
        runTest {
            look.run()
            assertEquals("nobody asked", emptyList<String>(), read)
            val go = CompletableDeferred<Unit>()
            reading = { _, examined ->
                examined(7)
                go.await()
                true
            }
            look.ask("/a.zip")
            assertEquals(LargeLook("/a.zip"), look.state.value)
            launch { look.run() }
            runCurrent()
            assertEquals(LargeLook("/a.zip", examined = 7), look.state.value)
            go.complete(Unit)
            runCurrent()
            assertNull(look.state.value)
            look.run()
            assertEquals("once", listOf("/a.zip"), read)
        }

    /** The reason is the phone's own, or none. */
    @Test
    fun left_it_says_why() =
        runTest {
            reading = { allowed, _ -> allowed() && error("not allowed") }
            val ends =
                mapOf(
                    LargeStop.UNPLUGGED to LookEnd.UNPLUGGED,
                    LargeStop.HOT to LookEnd.HOT,
                    LargeStop.SAVER to LookEnd.SAVER,
                    LargeStop.UNKNOWN to LookEnd.OTHER,
                )
            for ((why, end) in ends) {
                stop = why
                look.ask("/a.zip")
                look.run()
                assertEquals(end, look.state.value?.end)
            }
            assertEquals(listOf(true), asked.distinct())
            charging = false
            asked.clear()
            look.ask("/a.zip")
            look.run()
            assertEquals("begun on the battery, it may end on it", listOf(false), asked)

            stop = null
            reading = { _, _ -> false }
            look.ask("/a.zip")
            look.run()
            assertEquals("the phone could go on", LookEnd.OTHER, look.state.value?.end)
        }

    @Test
    fun cancelled_or_stopped_it_says_which() =
        runTest {
            reading = { _, _ -> awaitCancellation() }
            look.ask("/a.zip")
            val stopped = launch { look.run() }
            runCurrent()
            stopped.cancelAndJoin()
            assertEquals("Android, which does not say why", LookEnd.OTHER, look.state.value?.end)

            look.ask("/a.zip")
            val cancelled = launch { look.run() }
            runCurrent()
            look.cancel()
            cancelled.cancelAndJoin()
            assertEquals(LookEnd.CANCELLED, look.state.value?.end)

            look.cancelled()
            assertEquals(LookEnd.CANCELLED, look.state.value?.end)

            // Another one takes its place, also of the same file: the end of the first one says nothing of it.
            for (next in listOf("/b.zip", "/a.zip")) {
                look.ask("/a.zip")
                val first = launch { look.run() }
                runCurrent()
                look.ask(next)
                first.cancelAndJoin()
                look.cancelled()
                assertEquals(LargeLook(next), look.state.value)
            }
        }

    /** On its notification only the work is cancelled: that it was the person is known later. */
    @Test
    fun cancelled_on_its_notification_it_says_so_too() =
        runTest {
            reading = { _, _ -> false }
            look.ask("/a.zip")
            look.run()
            look.cancelled()
            assertEquals(LookEnd.CANCELLED, look.state.value?.end)

            stop = LargeStop.HOT
            reading = { allowed, _ -> allowed() }
            look.ask("/a.zip")
            look.run()
            look.cancelled()
            assertEquals("it had a reason", LookEnd.HOT, look.state.value?.end)
        }
}
