// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.flow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** The collector of package events is there for whoever asked for it, whoever started it. */
class PackageCollectorTest {
    private val scope = CoroutineScope(Job() + Dispatchers.Default)

    @After
    fun tearDown() = scope.cancel()

    /** The lists' upkeep starts it on one thread and a service, which then registers the receiver, on another. */
    @Test
    fun who_asks_while_another_starts_it_waits_until_it_is_subscribed() {
        val entered = CountDownLatch(1)
        val go = CountDownLatch(1)
        val subscribed = AtomicInteger()
        val events =
            flow<PackageEvent> {
                entered.countDown()
                go.await()
                subscribed.incrementAndGet()
                awaitCancellation()
            }
        val collector = PackageCollector(scope, events) { error("no event was sent") }
        val seen = AtomicInteger(-1)

        val first = thread { collector.start() }
        assertTrue(entered.await(WAIT_S, TimeUnit.SECONDS))
        val second =
            thread {
                collector.start()
                seen.set(subscribed.get())
            }
        // It either came back too soon or is held until the first one ends.
        val settled = setOf(Thread.State.TERMINATED, Thread.State.BLOCKED, Thread.State.WAITING)
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_S)
        while (second.state !in settled && System.nanoTime() < end) Thread.sleep(1)
        go.countDown()
        listOf(first, second).forEach { it.join(TimeUnit.SECONDS.toMillis(WAIT_S)) }

        assertEquals("the second one came back with nobody subscribed", 1, seen.get())
        collector.start()
        assertEquals("started again", 1, subscribed.get())
    }

    private companion object {
        const val WAIT_S = 20L
    }
}
