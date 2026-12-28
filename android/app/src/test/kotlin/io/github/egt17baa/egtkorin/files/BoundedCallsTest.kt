// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.CoroutineContext

/** What a call returns has an owner always: the caller, or `discard`, once. */
class BoundedCallsTest {
    private val calls = BoundedCalls(1, "test-bounded")
    private val discarded: MutableList<String> = Collections.synchronizedList(mutableListOf())

    @Test
    fun `value_that_reaches_the_caller_is_not_discarded`() =
        runBlocking {
            assertEquals("copy", calls.call(5_000, discard = { v: String -> discarded += v }) { "copy" })
            assertEquals(emptyList<String>(), discarded)
        }

    @Test
    fun `value_handed_over_as_the_caller_is_cancelled_is_discarded_once`() {
        val thrown = handedOverAsTheWaitEnds { cancelCaller, _ -> cancelCaller() }
        assertTrue("not the time limit: $thrown", thrown !is TimeoutCancellationException)
        assertEquals(listOf("copy"), discarded)
    }

    @Test
    fun `value_handed_over_as_the_time_ends_is_discarded_once`() {
        val thrown = handedOverAsTheWaitEnds { _, endTime -> endTime() }
        assertTrue("the time limit: $thrown", thrown is TimeoutCancellationException)
        assertEquals(listOf("copy"), discarded)
    }

    // --- When a call is refused ---

    /** What [this] answers now: its value, or the class of what it throws. */
    private suspend fun BoundedCalls.answer(budgetMs: Long = 5_000): Any =
        runCatching { call(budgetMs) { "done" } }.getOrElse { it.javaClass }

    /** Leaves a call inside [this] until [hang] ends, abandoned by its caller. */
    private suspend fun BoundedCalls.leaveOneInside(hang: CountDownLatch) {
        val left = runCatching { call(SHORT_MS) { hang.await() } }.exceptionOrNull()
        assertTrue("$left", left is TimeoutCancellationException)
    }

    @Test
    fun calls_one_after_another_are_never_refused() =
        runBlocking {
            val refused =
                (1..2).map { threads ->
                    val calls = BoundedCalls(threads, "test-many")
                    (1..MANY).count { calls.answer(LONG_MS) != "done" }
                }
            assertEquals("with 1 and with 2 threads", listOf(0, 0), refused)
        }

    /**
     * Runs [then] in the only thread of [calls], which cannot be free yet: that of a call whose caller, being already
     * suspended when it returns, goes on there.
     */
    private suspend fun rightAfterACall(then: suspend CoroutineScope.() -> Unit) =
        coroutineScope {
            val suspended = CountDownLatch(1)
            launch(Dispatchers.Unconfined) {
                calls.call(LONG_MS) { suspended.await() }
                then()
            }
            suspended.countDown()
        }

    @Test
    fun a_call_right_after_another_waits_for_its_thread() =
        runBlocking {
            rightAfterACall { assertEquals("done", calls.answer()) }
        }

    @Test
    fun with_every_thread_held_a_call_is_refused_at_once() =
        runBlocking {
            for (threads in 1..2) {
                val calls = BoundedCalls(threads, "test-held")
                val hang = CountDownLatch(1)
                repeat(threads) {
                    assertEquals("one is free", "done", calls.answer())
                    calls.leaveOneInside(hang)
                }
                val started = System.nanoTime()
                repeat(3) { assertEquals(IOException::class.java, calls.answer(LONG_MS)) }
                assertTrue("at once", System.nanoTime() - started < TimeUnit.MILLISECONDS.toNanos(LONG_MS / 2))
                assertEquals(threads, calls.busyThreads)
                hang.countDown()
                calls.awaitFree()
                assertEquals("done", calls.answer())
            }
        }

    /** It waits for the thread of the one before, which is about to be free, and its caller leaves meanwhile. */
    @Test
    fun a_call_whose_caller_left_before_it_began_never_runs() =
        runBlocking {
            val ran = AtomicInteger()
            val abandoned = AtomicInteger()
            rightAfterACall {
                val waiting =
                    launch(start = CoroutineStart.UNDISPATCHED) {
                        calls.call(LONG_MS, onAbandon = { abandoned.incrementAndGet() }) { ran.incrementAndGet() }
                    }
                assertEquals("it waits", 0, ran.get())
                waiting.cancel()
            }
            // As soon as the thread has gone past it, which is not at once.
            val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            var next = calls.answer()
            while (next != "done" && System.nanoTime() < until) next = calls.answer()
            assertEquals("and its place is given back", "done", next)
            assertEquals(0, ran.get())
            assertEquals(1, abandoned.get())
        }

    @Test
    fun a_call_that_throws_gives_its_place_back() =
        runBlocking {
            for (made in listOf(IOException("made up"), StackOverflowError("made up"))) {
                val thrown = runCatching { calls.call<Unit>(LONG_MS) { throw made } }.exceptionOrNull()
                assertEquals(made.javaClass, thrown?.javaClass)
                assertEquals("made up", thrown?.message)
                assertEquals("done", calls.answer())
            }
        }

    /** What came too late is closed in the thread of its call: while that hangs nothing waits behind it. */
    @Test
    fun a_clean_up_that_hangs_costs_one_thread() =
        runBlocking {
            val calls = BoundedCalls(2, "test-clean-up")
            val late = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val cleaning = CountDownLatch(1)
            val left =
                runCatching {
                    calls.call(SHORT_MS, discard = { _: Unit ->
                        cleaning.countDown()
                        hang.await()
                    }) { late.await() }
                }.exceptionOrNull()
            assertTrue("$left", left is TimeoutCancellationException)
            late.countDown()
            assertTrue(cleaning.await(5, TimeUnit.SECONDS))
            assertEquals("the other thread is free", "done", calls.answer())
            val held = CountDownLatch(1)
            calls.leaveOneInside(held)
            assertEquals(IOException::class.java, calls.answer(LONG_MS))
            hang.countDown()
            held.countDown()
            calls.awaitFree()
            repeat(2) { calls.leaveOneInside(CountDownLatch(1)) }
            assertEquals("two places, as before", IOException::class.java, calls.answer(LONG_MS))
        }

    /**
     * The wait ends at any moment around the end of the work: what it returned has one owner, and a clean-up in the
     * thread of the call counts there.
     */
    @Test
    fun a_value_has_one_owner_whenever_the_wait_ends() =
        runBlocking {
            val uncounted = AtomicInteger()
            repeat(RACES) { n ->
                val closed = AtomicInteger()
                val received = AtomicInteger()
                val done = AtomicBoolean()
                val close = { _: Unit ->
                    closed.incrementAndGet()
                    val here = Thread.currentThread().name.startsWith("test-bounded")
                    val second = if (here) runBlocking { calls.answer(SHORT_MS) } else null
                    if (here && second != IOException::class.java) uncounted.incrementAndGet()
                }
                val caller =
                    launch(Dispatchers.Default) {
                        calls.call(LONG_MS, discard = close) { done.set(true) }
                        received.incrementAndGet()
                    }
                while (!done.get() && caller.isActive) Thread.onSpinWait()
                val until = System.nanoTime() + n % 100 * 50
                while (System.nanoTime() < until) Thread.onSpinWait()
                caller.cancel()
                caller.join()
                calls.awaitFree()
                assertEquals("round $n", 1, closed.get() + received.get())
            }
            assertEquals(0, uncounted.get())
        }

    private fun BoundedCalls.awaitFree() {
        val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (busyThreads > 0 && System.nanoTime() < until) Thread.sleep(0, 50_000)
        assertEquals("every thread is free", 0, busyThreads)
    }

    // --- The value and the end of the wait at once ---

    /**
     * What a call throws when [end] ends its wait once the value is handed over and before the caller has it: nobody
     * else can close it then. [end] gets the two ways to end it: the caller cancelled, and the time over.
     */
    private fun handedOverAsTheWaitEnds(end: (cancelCaller: () -> Unit, endTime: () -> Unit) -> Unit): Throwable? =
        runBlocking {
            val dispatcher = EndsWhenHandedOver()
            val caller =
                async(dispatcher, CoroutineStart.LAZY) {
                    runCatching {
                        calls.call(60_000, discard = { v: String -> discarded += v }) {
                            dispatcher.awaitWaiting()
                            "copy"
                        }
                    }.exceptionOrNull()
                }
            val thrown = AtomicReference<Throwable?>()
            dispatcher.end = { limit -> end({ caller.cancel() }, limit::run) }
            caller.invokeOnCompletion { cause -> thrown.set(cause) }
            withTimeout(5_000) { caller.join() }

            assertTrue("the wait ended as the value was handed over", dispatcher.ended)
            thrown.get() ?: caller.await()
        }

    private companion object {
        const val SHORT_MS = 100L
        const val LONG_MS = 20_000L
        const val MANY = 80_000
        const val RACES = 5_000
    }

    /**
     * Runs [end], with the time limit in force, as the value resumes the coroutine that waits for it, which then goes
     * on in place: too late to notice. The value comes only once that coroutine is suspended ([awaitWaiting]), so the
     * order never depends on luck.
     */
    @OptIn(InternalCoroutinesApi::class)
    private class EndsWhenHandedOver :
        CoroutineDispatcher(),
        Delay {
        @Volatile var end: (Runnable) -> Unit = {}

        @Volatile private var limit: Runnable? = null

        @Volatile private var armed = false

        @Volatile var ended = false
            private set

        private val waiting = CountDownLatch(1)

        fun awaitWaiting() {
            check(waiting.await(5, TimeUnit.SECONDS)) { "nobody waits for the value" }
            armed = true
        }

        override fun isDispatchNeeded(context: CoroutineContext): Boolean {
            if (!armed) return true
            armed = false
            end(checkNotNull(limit))
            ended = true
            return false
        }

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) = Dispatchers.Default.dispatch(context) {
            block.run()
            waiting.countDown()
        }

        override fun invokeOnTimeout(
            timeMillis: Long,
            block: Runnable,
            context: CoroutineContext,
        ): DisposableHandle {
            limit = block
            return DisposableHandle {}
        }

        override fun scheduleResumeAfterDelay(
            timeMillis: Long,
            continuation: CancellableContinuation<Unit>,
        ) = error("nothing here waits for a delay")
    }
}
