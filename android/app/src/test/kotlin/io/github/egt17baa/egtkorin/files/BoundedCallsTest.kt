// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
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
