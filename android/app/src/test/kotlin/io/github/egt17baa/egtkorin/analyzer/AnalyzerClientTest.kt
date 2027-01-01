// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.net.Uri
import android.os.DeadObjectException
import android.os.IBinder
import android.os.IInterface
import android.os.Looper
import android.os.Parcel
import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.check.QR_READ_BOUND_MS
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.QrReader
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileDescriptor
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.CoroutineContext

/** The app's client of the isolated analyzer, against a fake service: no second process, the same contract. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One test per rule of the client (Plan 5b §5.1, §5.12; Plan 5c Task 21), with their doubles.
class AnalyzerClientTest {
    private val files = mutableListOf<File>()
    private val opened = mutableListOf<ParcelFileDescriptor>()

    @After
    fun cleanUp() {
        opened.forEach { it.close() }
        files.forEach { it.delete() }
    }

    private fun pfd(): ParcelFileDescriptor {
        val f = File.createTempFile("analyzer", ".apk").also { files += it }
        val fd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
        synchronized(opened) { opened += fd }
        return fd
    }

    /** Waits for the client to bind [count] times; a client that never binds fails here instead of hanging. */
    private fun awaitBinds(
        binder: FakeBinder,
        count: Int,
    ) {
        val deadline = System.nanoTime() + 5_000_000_000L
        while (binder.binds.get() < count) {
            assertTrue("the client never bound (binds = ${binder.binds.get()})", System.nanoTime() < deadline)
            Thread.sleep(1)
        }
    }

    @Test
    fun `version_mismatch_is_unavailable - and the binding is dropped`() =
        runBlocking {
            val binder = FakeBinder { FakeService(version = ANALYZER_PROTOCOL + 1) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd()), 1_000, 0))
            assertEquals(
                0,
                binder.services
                    .single()
                    .appCalls
                    .get(),
            )
            assertEquals(1, binder.unbinds.get())
        }

    @Test
    fun `bind_refused_is_unavailable_not_a_rebind_loop - three failures, then no binding for 10 minutes`() =
        runBlocking {
            var now = 1_000_000L
            val binder = FakeBinder(refuse = true) { FakeService() }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY, nowMs = { now })

            repeat(3) { assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd()), 1_000, 0)) }
            assertEquals(3, binder.binds.get())
            assertEquals("a refused binding is unbound too", 3, binder.unbinds.get())

            repeat(5) {
                now += 60_000
                assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd()), 1_000, 0))
            }
            now = 1_000_000L + AnalyzerClient.UNAVAILABLE_PAUSE_MS - 1
            assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 1_000))
            assertEquals("no binding during the 10 minutes", 3, binder.binds.get())

            now = 1_000_000L + AnalyzerClient.UNAVAILABLE_PAUSE_MS
            binder.refuse = false
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
            assertEquals(4, binder.binds.get())
        }

    @Test
    fun `connection_that_never_arrives_is_unavailable - within the connect timeout`() =
        runBlocking {
            val binder = FakeBinder(connect = false) { FakeService() }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY, connectTimeoutMs = 50)

            assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd()), 1_000, 0))
            assertEquals(1, binder.unbinds.get())
        }

    @Test
    fun `service_exception_is_unavailable - and the next call binds again`() =
        runBlocking {
            val binder = FakeBinder { FakeService(answer = { throw IllegalStateException("engine not available") }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd()), 1_000, 0))
            assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd()), 1_000, 0))
            assertEquals(2, binder.binds.get())
        }

    @Test
    fun `reply_keeps_the_binding - version checked once per binding`() =
        runBlocking {
            val binder = FakeBinder { FakeService(answer = { byteArrayOf(1, 2, 3) }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            val first = client.analyzeAppFiles(listOf(pfd(), pfd()), 1_000, 7)
            val second = client.analyzeAppFiles(listOf(pfd()), 1_000, 7)

            assertArrayEquals(byteArrayOf(1, 2, 3), (first as AnalyzerOutcome.Reply).bytes)
            assertTrue(second is AnalyzerOutcome.Reply)
            assertEquals(1, binder.binds.get())
            assertEquals(
                1,
                binder.services
                    .single()
                    .versionCalls
                    .get(),
            )
            assertEquals(listOf(2, 1), binder.services.single().fdCounts)
            assertEquals(0, binder.unbinds.get())

            client.release()
            assertEquals(1, binder.unbinds.get())
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 7) is AnalyzerOutcome.Reply)
            assertEquals("released: the next call binds again", 2, binder.binds.get())
        }

    @Test
    fun `call_past_budget_plus_margin_unbinds_and_times_out`() =
        runBlocking {
            val hang = CountDownLatch(1)
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        hang.await()
                        byteArrayOf()
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY, marginMs = 100)

            val start = System.nanoTime()
            val outcome = client.analyzeAppFiles(listOf(pfd()), 200, 0)
            val tookMs = (System.nanoTime() - start) / 1_000_000

            assertSame(AnalyzerOutcome.TimedOut, outcome)
            assertTrue("gave up after budget + margin, took $tookMs ms", tookMs in 300L..5_000L)
            assertEquals(1, binder.unbinds.get())
            hang.countDown()
        }

    @Test
    fun `slow_bind_is_deducted_from_the_app_budget - the call gets what is left once bound`() =
        runBlocking {
            var elapsed = 0L
            val binder = FakeBinder { FakeService(onVersion = { elapsed += 30_000 }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            val outcome = client.analyzeAppFilesWithin(listOf(pfd()), { 90_000 - elapsed }, 0)

            val service = binder.services.single()
            assertTrue(outcome is AnalyzerOutcome.Reply)
            assertEquals(listOf(60_000L), service.appBudgets)
            val endsBy = elapsed + service.appBudgets.single() + ANALYZER_MARGIN_MS
            assertTrue("the call's wait ends by 90 s + 15 s: $endsBy", endsBy <= 105_000L)
        }

    @Test
    fun `nothing_left_once_bound_times_out_without_a_call`() =
        runBlocking {
            var elapsed = 0L
            val binder = FakeBinder { FakeService(onVersion = { elapsed += 90_000 }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            assertSame(AnalyzerOutcome.TimedOut, client.analyzeAppFilesWithin(listOf(pfd()), { 90_000 - elapsed }, 0))
            val service = binder.services.single()
            assertEquals(0, service.appCalls.get())
            assertSame(AnalyzerOutcome.TimedOut, client.analyzeAppFilesWithin(listOf(pfd()), { 0L }, 0))
            assertEquals("nothing left before binding: no binding", 1, binder.binds.get())
        }

    @Test
    fun `bind_slower_than_the_budget_times_out_before_the_version_check`() =
        runBlocking {
            var elapsed = 0L
            val binder =
                FakeBinder {
                    elapsed += 90_001 // The bind spent the whole budget.
                    FakeService()
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            assertSame(AnalyzerOutcome.TimedOut, client.analyzeAppFilesWithin(listOf(pfd()), { 90_000 - elapsed }, 0))
            val service = binder.services.single()
            assertEquals("no version check", 0, service.versionCalls.get())
            assertEquals(0, service.appCalls.get())
        }

    @Test
    fun `worst_case_ends_by_the_budget_plus_the_margin - 90 s + 15 s on the fake clock`() =
        runBlocking {
            // The worst case: the bind leaves 1 ms, and the version check then waits its whole timeout, which is
            // min(connect timeout, what is left + margin) = 10 s.
            var elapsed = 0L
            val binder =
                FakeBinder {
                    elapsed += 89_999
                    FakeService(onVersion = { elapsed += AnalyzerClient.CONNECT_TIMEOUT_MS })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            assertSame(AnalyzerOutcome.TimedOut, client.analyzeAppFilesWithin(listOf(pfd()), { 90_000 - elapsed }, 0))
            val service = binder.services.single()
            assertEquals("nothing left after the version check: no call", 0, service.appCalls.get())
            assertTrue("ended by 90 s + 15 s: $elapsed", elapsed <= 90_000 + ANALYZER_MARGIN_MS)
        }

    @Test
    fun `binding_waits_no_longer_than_what_is_left_plus_the_margin - the app's 90 s + 15 s bound`() =
        runBlocking {
            val binder = FakeBinder(connect = false) { FakeService() }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY, marginMs = 100, connectTimeoutMs = 60_000)
            val start = System.nanoTime()

            val outcome = client.analyzeAppFilesWithin(listOf(pfd()), { 200L }, 0)
            val tookMs = (System.nanoTime() - start) / 1_000_000

            assertSame(AnalyzerOutcome.Unavailable, outcome)
            assertTrue("gave up after what is left + margin, not the connect timeout: $tookMs ms", tookMs < 5_000L)
            assertEquals(1, binder.unbinds.get())
        }

    @Test
    fun `dead_object_is_died_and_next_call_rebinds`() =
        runBlocking {
            val calls = AtomicInteger()
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        if (calls.incrementAndGet() == 1) throw DeadObjectException() else byteArrayOf(9)
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            assertSame(AnalyzerOutcome.Died, client.analyzeAppFiles(listOf(pfd()), 1_000, 0))
            assertEquals(1, binder.unbinds.get())
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
            assertEquals(2, binder.binds.get())
            assertNotSame(binder.services[0], binder.services[1])
        }

    @Test
    fun `binder_died_during_call_is_died - without waiting for the budget`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        inCall.countDown()
                        hang.await()
                        byteArrayOf()
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            val outcome =
                withContext(Dispatchers.Default) {
                    val call = async { client.analyzeAppFiles(listOf(pfd()), 60_000, 0) }
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))
                    binder.die()
                    withTimeout(5_000) { call.await() }
                }

            assertSame(AnalyzerOutcome.Died, outcome)
            assertEquals(1, binder.unbinds.get())
            hang.countDown()
        }

    @Test
    fun `binding_lost_during_call_is_died - the service connection says so`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        inCall.countDown()
                        hang.await()
                        byteArrayOf()
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            val outcome =
                withContext(Dispatchers.Default) {
                    val call = async { client.analyzeAppFiles(listOf(pfd()), 60_000, 0) }
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))
                    binder.lose()
                    withTimeout(5_000) { call.await() }
                }

            assertSame(AnalyzerOutcome.Died, outcome)
            hang.countDown()
        }

    @Test
    fun `death_while_idle_is_not_the_next_calls_death - it binds again`() =
        runBlocking {
            val binder = FakeBinder { FakeService(answer = { byteArrayOf(1) }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)

            binder.die()

            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
            assertEquals(2, binder.binds.get())
        }

    @Test
    fun `calls_are_serial - one file at a time`() =
        runBlocking {
            val running = AtomicInteger()
            val most = AtomicInteger()
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        most.accumulateAndGet(running.incrementAndGet(), ::maxOf)
                        Thread.sleep(30)
                        running.decrementAndGet()
                        byteArrayOf()
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            withContext(Dispatchers.Default) {
                (1..6).map { async { client.analyzeAppFiles(listOf(pfd()), 1_000, 0) } }.forEach { it.await() }
            }

            assertEquals(1, most.get())
            assertEquals(
                6,
                binder.services
                    .single()
                    .appCalls
                    .get(),
            )
        }

    @Test
    fun `binder_call_never_on_main_thread - nor on the caller's`() =
        runBlocking {
            val threads = mutableListOf<Thread>()
            val binder =
                FakeBinder {
                    FakeService(
                        onVersion = { synchronized(threads) { threads += Thread.currentThread() } },
                        answer = {
                            synchronized(threads) { threads += Thread.currentThread() }
                            byteArrayOf()
                        },
                    )
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            assertSame(Looper.getMainLooper().thread, Thread.currentThread())
            client.analyzeAppFiles(listOf(pfd()), 1_000, 0)

            assertEquals(2, threads.size)
            threads.forEach { assertNotSame(Looper.getMainLooper().thread, it) }
        }

    @Test
    fun `cancellation_unbinds_without_waiting_for_the_call`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        inCall.countDown()
                        hang.await()
                        byteArrayOf()
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            withContext(Dispatchers.Default) {
                val call = async { client.analyzeAppFiles(listOf(pfd()), 60_000, 0) }
                assertTrue(inCall.await(5, TimeUnit.SECONDS))
                val start = System.nanoTime()
                call.cancel()
                withTimeout(5_000) { call.join() }
                assertTrue((System.nanoTime() - start) / 1_000_000 < 5_000)
            }

            assertEquals(1, binder.unbinds.get())
            assertEquals("the hung call is still running", 1L, hang.count)
            hang.countDown()
        }

    @Test
    fun `cancellation_while_connecting_unbinds - no binding is left behind`() =
        runBlocking {
            val binder = FakeBinder(connect = false) { FakeService() }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY, connectTimeoutMs = 60_000)

            withContext(Dispatchers.Default) {
                val call = async { client.analyzeAppFiles(listOf(pfd()), 1_000, 0) }
                awaitBinds(binder, 1)
                call.cancel()
                withTimeout(5_000) { call.join() }
            }

            assertEquals(1, binder.binds.get())
            assertEquals(1, binder.unbinds.get())
        }

    @Test
    fun `pause_during_a_call_unbinds_at_once - release never waits for the budget (I1)`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        inCall.countDown()
                        hang.await()
                        byteArrayOf(5)
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            val (outcome, tookMs) =
                withContext(Dispatchers.Default) {
                    val call = async { client.analyzeAppFiles(listOf(pfd()), 600_000, 0) }
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))
                    val start = System.nanoTime()
                    client.release()
                    val outcome = withTimeout(5_000) { call.await() }
                    outcome to (System.nanoTime() - start) / 1_000_000
                }

            assertSame("the released call analysed nothing", AnalyzerOutcome.Unavailable, outcome)
            assertTrue("released in $tookMs ms, not after the budget", tookMs < 5_000)
            assertEquals("unbound once", 1, binder.unbinds.get())
            assertEquals("the hung Binder call is still running", 1L, hang.count)
            hang.countDown()
        }

    @Test
    fun `pause_is_not_the_analyzers_failure - released calls never close binding for 10 minutes`() =
        runBlocking {
            val binder = FakeBinder(connect = false) { FakeService() }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY, connectTimeoutMs = 60_000)

            repeat(5) {
                withContext(Dispatchers.Default) {
                    val call = async { client.analyzeAppFiles(listOf(pfd()), 1_000, 0) }
                    awaitBinds(binder, it + 1)
                    client.release()
                    assertSame(AnalyzerOutcome.Unavailable, withTimeout(5_000) { call.await() })
                }
            }

            assertEquals("each released call unbound its binding", 5, binder.unbinds.get())
            binder.connectNow = true
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
            assertEquals(6, binder.binds.get())
        }

    @Test
    fun `release_when_idle_unbinds - the next call binds again`() =
        runBlocking {
            val binder = FakeBinder { FakeService(answer = { byteArrayOf(5) }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)

            client.release()
            client.release()

            assertEquals(1, binder.unbinds.get())
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
            assertEquals(2, binder.binds.get())
        }

    /**
     * Task 16 (2), carried in Task 19: the file queue lets the analyzer go when it is idle, without stopping a call of
     * the app queue that shares it. Idle: unbound at once, and the next call binds again on demand.
     */
    @Test
    fun `release_if_idle_unbinds_only_without_a_call - a call in progress goes on`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val go = CountDownLatch(1)
            val binder =
                FakeBinder {
                    FakeService(answer = {
                        inCall.countDown()
                        go.await()
                        byteArrayOf(5)
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            val outcome =
                withContext(Dispatchers.Default) {
                    val call = async { client.analyzeAppFiles(listOf(pfd()), 600_000, 0) }
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))
                    client.releaseIfIdle()
                    go.countDown()
                    withTimeout(5_000) { call.await() }
                }

            assertTrue("the app queue's call was cut", outcome is AnalyzerOutcome.Reply)
            assertEquals("a busy analyzer is kept", 0, binder.unbinds.get())

            client.releaseIfIdle()
            assertEquals("an idle analyzer goes", 1, binder.unbinds.get())
            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
            assertEquals("bound again on demand", 2, binder.binds.get())
        }

    @Test
    fun `caller_bug_is_refused_before_binding - and never counts towards the pause (M1)`() =
        runBlocking {
            val binder = FakeBinder { FakeService(answer = { byteArrayOf(1) }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            val bad =
                listOf<suspend () -> AnalyzerOutcome>(
                    { client.analyzeAppFiles(emptyList(), 1_000, 0) },
                    { client.analyzeAppFiles(List(65) { pfd() }, 1_000, 0) },
                    { client.analyzeAppFiles(listOf(pfd()), 0, 0) },
                    { client.analyzeAppFiles(listOf(pfd()), 600_001, 0) },
                    { client.analyzeAppFiles(listOf(pfd()), Long.MAX_VALUE, 0) },
                    { client.analyzeAppFiles(listOf(pfd()), 1_000, -1) },
                    { client.analyzeAppFiles(listOf(pfd()), 1_000, 512L * 1024 * 1024 + 1) },
                    { client.analyzeFile(pfd(), 0) },
                    { client.analyzeFile(pfd(), 600_001) },
                )

            bad.forEach { assertSame(AnalyzerOutcome.Unavailable, it()) }

            assertEquals("never bound", 0, binder.binds.get())
            assertTrue(client.analyzeAppFiles(List(64) { pfd() }, 600_000, 512L * 1024 * 1024) is AnalyzerOutcome.Reply)
            assertEquals(1, binder.binds.get())
        }

    @Test
    fun `writable_descriptor_is_refused_before_binding - only read-only ones reach the analyzer (M2)`() =
        runBlocking {
            val writable = pfd()
            val binder = FakeBinder { FakeService(answer = { byteArrayOf(1) }) }
            val client = AnalyzerClient(binder, isReadOnly = { it !== writable })

            assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd(), writable), 1_000, 0))
            assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(writable, 1_000))
            assertEquals(0, binder.binds.get())

            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
        }

    @Test
    fun `refused_writable_descriptor_is_not_counted - no streak, then the analyzer binds (M2)`() =
        runBlocking {
            val writable = pfd()
            val binder = FakeBinder { FakeService(answer = { byteArrayOf(1) }) }
            // The production check (fcntl) runs on the emulator: ReadOnlyDescriptorDeviceTest.
            val client = AnalyzerClient(binder, isReadOnly = { it !== writable })

            repeat(AnalyzerClient.UNAVAILABLE_STREAK + 1) {
                assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(writable), 1_000, 0))
            }
            assertEquals(0, binder.binds.get())

            assertTrue(client.analyzeAppFiles(listOf(pfd()), 1_000, 0) is AnalyzerOutcome.Reply)
            assertEquals(1, binder.binds.get())
        }

    @Test
    fun `error_on_the_call_thread_is_unavailable - never a crash, never a wait for the budget (M3)`() =
        runBlocking {
            val uncaught = AtomicReference<Throwable?>()
            val previous = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught.set(e) }
            try {
                val binder = FakeBinder { FakeService(answer = { throw OutOfMemoryError("reply too big") }) }
                val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

                val start = System.nanoTime()
                val outcome = client.analyzeAppFiles(listOf(pfd()), 10_000, 0)

                assertSame(AnalyzerOutcome.Unavailable, outcome)
                assertTrue((System.nanoTime() - start) / 1_000_000 < 5_000)
                assertEquals(null, uncaught.get())
            } finally {
                Thread.setDefaultUncaughtExceptionHandler(previous)
            }
        }

    @Test
    fun `null_reply_is_unavailable - never thrown at the caller`() =
        runBlocking {
            val binder = FakeBinder { FakeService(answer = { null }) }

            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            assertSame(AnalyzerOutcome.Unavailable, client.analyzeAppFiles(listOf(pfd()), 1_000, 0))
        }

    @Test
    fun `analyze_file_reaches_the_service - and its refusal is unavailable`() =
        runBlocking {
            val binder =
                FakeBinder { FakeService(fileAnswer = { error("analysis failed: unreadable") }) }

            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 60_000))
            assertEquals(
                1,
                binder.services
                    .single()
                    .fileCalls
                    .get(),
            )
        }

    // ---- Plan 5c Task 21: the QR read (C1, C2) ----

    /** A client over a service whose file and QR answers the test switches between calls. */
    private class QrRig(
        nowMs: () -> Long = { 0L },
    ) {
        @Volatile var fileFails = false

        @Volatile var fileAnswer: () -> ByteArray? = { byteArrayOf(9) }

        @Volatile var qrAnswer: () -> ByteArray? = { byteArrayOf(1) }

        val binder =
            FakeBinder {
                FakeService(
                    fileAnswer = { if (fileFails) error("analysis failed") else fileAnswer() },
                    qrAnswer = { qrAnswer() },
                )
            }

        /** Run by each call on its own thread, when it looks at its descriptor. */
        @Volatile var onCheck: () -> Unit = {}
        val client =
            AnalyzerClient(
                binder,
                isReadOnly = {
                    onCheck()
                    true
                },
                nowMs = nowMs,
            )
    }

    @Test
    fun `three_failing_qr_reads_do_not_pause_file_analysis (C1)`() =
        runBlocking {
            val rig = QrRig().apply { qrAnswer = { error("the decoder threw") } }
            val client = rig.client
            rig.fileFails = true
            assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 1_000)) // the file streak is 1

            repeat(3) {
                assertEquals(QrCall.Done(AnalyzerOutcome.Unavailable), client.decodeQr(pfd(), 10_000, A_WHOLE_READ))
            }

            assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 1_000)) // 2 if no QR read counted
            rig.fileFails = false
            val binds = rig.binder.binds.get()
            assertTrue("file analysis is not paused", client.analyzeFile(pfd(), 1_000) is AnalyzerOutcome.Reply)
            assertEquals("it bound to answer", binds + 1, rig.binder.binds.get())
        }

    @Test
    fun `qr_read_during_pause_does_not_extend_it (C1) - unavailable at once, without binding`() =
        runBlocking {
            var now = 1_000_000L
            val rig = QrRig { now }
            val client = rig.client
            rig.fileFails = true
            repeat(3) { assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 1_000)) }
            val binds = rig.binder.binds.get()

            now += AnalyzerClient.UNAVAILABLE_PAUSE_MS - 1
            val start = System.nanoTime()
            assertEquals(QrCall.Done(AnalyzerOutcome.Unavailable), client.decodeQr(pfd(), 10_000, A_WHOLE_READ))
            assertTrue("at once", (System.nanoTime() - start) / 1_000_000 < 1_000)
            assertEquals("no binding during the pause", binds, rig.binder.binds.get())

            now = 1_000_000L + AnalyzerClient.UNAVAILABLE_PAUSE_MS
            rig.fileFails = false
            assertTrue("the pause ends when it was due", client.analyzeFile(pfd(), 1_000) is AnalyzerOutcome.Reply)
        }

    @Test
    fun `successful_qr_read_does_not_reset_file_streak (C1)`() =
        runBlocking {
            val rig = QrRig()
            val client = rig.client
            rig.fileFails = true
            repeat(2) { assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 1_000)) }

            assertTrue((client.decodeQr(pfd(), 10_000, A_WHOLE_READ) as QrCall.Done).outcome is AnalyzerOutcome.Reply)

            assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 1_000)) // the third in a row
            rig.fileFails = false
            val binds = rig.binder.binds.get()
            val paused = client.analyzeFile(pfd(), 1_000)
            assertSame("three file failures in a row pause", AnalyzerOutcome.Unavailable, paused)
            assertEquals(binds, rig.binder.binds.get())
        }

    @Test
    fun `qr_read_queued_behind_long_file_analysis_is_busy_within_bound (63_4)`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val binder =
                FakeBinder {
                    FakeService(fileAnswer = {
                        inCall.countDown()
                        hang.await()
                        byteArrayOf(9)
                    })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            try {
                withContext(Dispatchers.Default) {
                    val file = async { client.analyzeFile(pfd(), 60_000) }
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))

                    val start = System.nanoTime()
                    val qr = client.decodeQr(pfd(), 10_000, A_WHOLE_READ)
                    val tookMs = (System.nanoTime() - start) / 1_000_000

                    assertSame(QrCall.Busy, qr)
                    assertTrue("busy within 5 000 + 1 000 ms, took $tookMs", tookMs in QR_QUEUE_WAIT_MS..6_000L)
                    assertEquals("never bound for the QR", 1, binder.binds.get())
                    assertEquals(
                        0,
                        binder.services
                            .single()
                            .qrCalls
                            .get(),
                    )
                    assertTrue("the file analysis goes on", file.isActive)
                    hang.countDown()
                    assertTrue(file.await() is AnalyzerOutcome.Reply)
                }
            } finally {
                hang.countDown()
            }
        }

    /** A page may hold it for minutes: said apart, and only while it is one. */
    @Test
    fun a_page_of_a_large_file_is_told_from_any_other_analysis() =
        runBlocking {
            val hang = CountDownLatch(1)
            val answer = {
                hang.await()
                byteArrayOf(9)
            }
            val binder = FakeBinder { FakeService(fileAnswer = answer, pageAnswer = answer) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            try {
                withContext(Dispatchers.Default) {
                    val page = async { client.analyzeFilePage(pfd(), "", 1_000, 60_000) }
                    while (binder.services.isEmpty()) delay(5)
                    assertSame(QrCall.BusyLarge, client.decodeQr(pfd(), 10_000, A_WHOLE_READ, queueWaitMs = 50))
                    val file = async { client.analyzeFile(pfd(), 60_000) }
                    hang.countDown()
                    assertTrue(page.await() is AnalyzerOutcome.Reply && file.await() is AnalyzerOutcome.Reply)
                }
            } finally {
                hang.countDown()
            }
        }

    @Test
    fun `file_analysis_after_qr_kills_analyzer_is_complete (63_4)`() =
        runBlocking {
            val rig = QrRig().apply { qrAnswer = { throw DeadObjectException() } }

            assertEquals(QrCall.Done(AnalyzerOutcome.Died), rig.client.decodeQr(pfd(), 10_000, A_WHOLE_READ))

            val reply = rig.client.analyzeFile(pfd(), 60_000)
            assertArrayEquals("the whole reply of the file", byteArrayOf(9), (reply as AnalyzerOutcome.Reply).bytes)
            assertEquals("bound again for the file", 2, rig.binder.binds.get())
        }

    @Test
    fun `busy_qr_does_not_count_towards_unavailable_pause (63_4)`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val hangNext = AtomicBoolean(false)
            val fileFails = AtomicBoolean(true)
            val binder =
                FakeBinder {
                    FakeService(
                        fileAnswer = {
                            if (hangNext.getAndSet(false)) {
                                inCall.countDown()
                                hang.await()
                            }
                            if (fileFails.get()) error("analysis failed") else byteArrayOf(9)
                        },
                        qrAnswer = { error("the decoder threw") },
                    )
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)
            // A QR read that waited for the lock without bound would hang the test: the long call ends within 7 s.
            val stopper = Thread { if (!hang.await(7, TimeUnit.SECONDS)) hang.countDown() }.apply { start() }
            try {
                assertSame(AnalyzerOutcome.Unavailable, client.analyzeFile(pfd(), 1_000)) // streak 1
                withContext(Dispatchers.Default) {
                    hangNext.set(true)
                    val file = async { client.analyzeFile(pfd(), 60_000) } // ends Unavailable: streak 2
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))
                    assertSame(QrCall.Busy, client.decodeQr(pfd(), 10_000, A_WHOLE_READ))
                    hang.countDown()
                    assertSame(AnalyzerOutcome.Unavailable, file.await())
                }
                fileFails.set(false)
                val binds = binder.binds.get()
                val outcome = client.analyzeFile(pfd(), 1_000)
                assertTrue("two failures, not three: no pause", outcome is AnalyzerOutcome.Reply)
                assertEquals(binds + 1, binder.binds.get())
            } finally {
                hang.countDown()
                stopper.join()
            }
        }

    @Test
    fun `qr_read_releases_idle_analyzer (C2) - after every outcome, unless a file analysis waits`() =
        runBlocking {
            val rig = QrRig()
            val client = rig.client
            val answers =
                listOf<() -> ByteArray?>(
                    { byteArrayOf(1) }, // a reply
                    { error("the decoder threw") }, // unavailable
                    { throw DeadObjectException() }, // died
                )
            for ((i, answer) in answers.withIndex()) {
                rig.qrAnswer = answer
                client.decodeQr(pfd(), 10_000, A_WHOLE_READ)
                assertEquals("read $i: bound once, unbound after", rig.binder.binds.get(), rig.binder.unbinds.get())
            }

            // A file analysis waiting for the lock when the read ends keeps the binding and uses it.
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            rig.qrAnswer = {
                inCall.countDown()
                hang.await()
                byteArrayOf(1)
            }
            val fileInCall = CountDownLatch(1)
            val fileHangs = CountDownLatch(1)
            rig.fileAnswer = {
                fileInCall.countDown()
                fileHangs.await()
                byteArrayOf(9)
            }
            val bindsBefore = rig.binder.binds.get()
            val unbindsBefore = rig.binder.unbinds.get()
            try {
                withContext(Dispatchers.Default) {
                    val qr = async { client.decodeQr(pfd(), 10_000, A_WHOLE_READ) }
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))
                    val steps = Steps()
                    val firstStepSeen = CountDownLatch(1)
                    rig.onCheck = {
                        check(steps.awaitOne()) { "the file call did not wait for its check" }
                        firstStepSeen.countDown()
                    }
                    val file = async(steps) { client.analyzeFile(pfd(), 60_000) }
                    // Its first step ends as it asks for the check of its descriptor, and only the check may take it:
                    // taken here, the check would wait for the second one, which ends at the lock and after the check.
                    assertTrue("the file call is checked", firstStepSeen.await(5, TimeUnit.SECONDS))
                    assertTrue("the file call waits", steps.awaitOne())
                    hang.countDown()
                    assertTrue((qr.await() as QrCall.Done).outcome is AnalyzerOutcome.Reply)
                    assertTrue(fileInCall.await(5, TimeUnit.SECONDS))
                    // Read while the file's call is held: once it has ended, the idle analyzer may be unbound or not.
                    assertEquals("the file reused the QR's binding", bindsBefore + 1, rig.binder.binds.get())
                    assertEquals("not unbound under the file", unbindsBefore, rig.binder.unbinds.get())
                    fileHangs.countDown()
                    assertTrue(file.await() is AnalyzerOutcome.Reply)
                }
            } finally {
                hang.countDown()
                fileHangs.countDown()
            }
        }

    /** Runs a coroutine as [Dispatchers.Default] does, and counts the steps it has ended: each one, at a suspension. */
    private class Steps : CoroutineDispatcher() {
        private val ended = Semaphore(0)

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) = Dispatchers.Default.dispatch(
            context,
            Runnable {
                block.run()
                ended.release()
            },
        )

        fun awaitOne(): Boolean = ended.tryAcquire(5, TimeUnit.SECONDS)
    }

    // ---- The call lock comes back, whatever ends the wait for it ----

    /** A free lock is taken without a look at the cancellation: the wait then throws, with the lock held. */
    @Test
    fun `qr_read_cancelled_as_it_takes_the_lock_gives_it_back`() =
        runBlocking {
            for (cancelledAt in 1..3) {
                val client = QrRig().client
                val asked = AtomicInteger()
                lateinit var qr: Deferred<QrCall>
                val remainingMs = {
                    if (asked.incrementAndGet() == cancelledAt) qr.cancel()
                    40_000L
                }
                qr = async(Dispatchers.Default, CoroutineStart.LAZY) { client.decodeQr(pfd(), 10_000, remainingMs) }
                qr.join()

                assertTrue("cancelled as it asks what is left, time $cancelledAt", qr.isCancelled)
                assertAnswersAFile("cancelled at $cancelledAt", client)
            }
        }

    /** The time runs out once the lock is granted and before the wait has said so: it says that there was none. */
    @Test
    fun `qr_read_whose_wait_runs_out_as_it_gets_the_lock_gives_it_back`() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val rig = QrRig()
            rig.fileAnswer = {
                inCall.countDown()
                hang.await()
                byteArrayOf(9)
            }
            val clock = RunsOutWhenResumed()
            val file = async(Dispatchers.Default) { rig.client.analyzeFile(pfd(), 60_000) }
            val qr = async(clock) { rig.client.decodeQr(pfd(), 10_000, A_WHOLE_READ) }
            try {
                assertTrue(inCall.await(5, TimeUnit.SECONDS))
                val asked = CountDownLatch(1)
                rig.onCheck = { check(asked.await(5, TimeUnit.SECONDS)) { "the read did not wait for its check" } }
                clock.step() // to the check of its descriptor
                asked.countDown()
                clock.step() // to the lock, which the file's call holds
            } finally {
                hang.countDown()
            }
            assertTrue(file.await() is AnalyzerOutcome.Reply)
            withTimeout(5_000) { qr.await() }

            assertTrue("the wait ran out", clock.ranOut)
            assertAnswersAFile("timed out", rig.client)
        }

    private suspend fun assertAnswersAFile(
        case: String,
        client: AnalyzerClient,
    ) {
        val outcome = withTimeoutOrNull(5_000) { client.analyzeFile(pfd(), 1_000) }
        assertTrue("$case: the next call finds the lock free, not $outcome", outcome is AnalyzerOutcome.Reply)
    }

    /**
     * Runs a coroutine one step (up to its next suspension) each time the test says so, until something resumes it
     * inside a time limit: that limit is over just then, and the coroutine goes on in place from there. No other
     * limit ever ends.
     */
    @OptIn(InternalCoroutinesApi::class)
    private class RunsOutWhenResumed :
        CoroutineDispatcher(),
        Delay {
        private val ready = LinkedBlockingQueue<Runnable>()

        @Volatile private var limit: Runnable? = null

        @Volatile var ranOut = false
            private set

        fun step() = checkNotNull(ready.poll(5, TimeUnit.SECONDS)) { "no step to run" }.run()

        override fun isDispatchNeeded(context: CoroutineContext): Boolean {
            val ending = limit.takeUnless { ranOut } ?: return !ranOut
            ranOut = true
            ending.run()
            return false
        }

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) = ready.put(block)

        override fun invokeOnTimeout(
            timeMillis: Long,
            block: Runnable,
            context: CoroutineContext,
        ): DisposableHandle {
            if (limit == null) limit = block
            return DisposableHandle {}
        }

        override fun scheduleResumeAfterDelay(
            timeMillis: Long,
            continuation: CancellableContinuation<Unit>,
        ) = error("nothing here waits for a fixed time")
    }

    // ---- Task 21 review I-2: one deadline from the tap; M-1: a timed-out decoder's process is not lent ----

    @Test
    fun `qr_budget_is_what_the_deadline_leaves_past_the_margin (I-2)`() =
        runBlocking {
            val rig = QrRig()

            rig.client.decodeQr(pfd(), 10_000) { 20_000L }

            val service = rig.binder.services.single()
            assertEquals("min(10 s, 20 s left - 15 s margin)", listOf(5_000L), service.qrBudgets)
        }

    @Test
    fun `qr_deadline_spent_before_the_call_times_out_without_binding (I-2)`() =
        runBlocking {
            val rig = QrRig()

            val call = rig.client.decodeQr(pfd(), 10_000) { ANALYZER_MARGIN_MS }

            assertEquals(QrCall.Done(AnalyzerOutcome.TimedOut), call)
            assertEquals("no budget past the margin: never bound", 0, rig.binder.binds.get())
        }

    @Test
    fun `qr_read_from_the_tap_ends_within_40_s - slow open, slow bind, slow version check (I-2)`() =
        runBlocking {
            // Each step takes its whole timeout on the fake clock: the open 10 s, the bind 10 s, the version check
            // 10 s. The read must end by the 40 s from the tap, without calling the decoder past it.
            var now = 7_000_000L
            val binder =
                FakeBinder {
                    now += AnalyzerClient.CONNECT_TIMEOUT_MS
                    FakeService(onVersion = { now += AnalyzerClient.CONNECT_TIMEOUT_MS })
                }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY, nowMs = { now })
            val image = File.createTempFile("qrdeadline", ".png").apply { writeBytes(byteArrayOf(1)) }
            try {
                val slowOpen: suspend (Uri, Long) -> ParcelFileDescriptor = { _, timeoutMs ->
                    now += timeoutMs
                    ParcelFileDescriptor.open(image, ParcelFileDescriptor.MODE_READ_ONLY)
                }
                val reader = QrReader(client, slowOpen, { false }, nowMs = { now })
                val tap = now

                assertSame(QrRead.TimedOut, reader.read(Uri.parse("content://org.example.slow/x.png")))
                assertTrue("ended by the tap + 40 s: ${now - tap}", now - tap <= QR_READ_BOUND_MS)
                assertEquals(
                    "no decoder call past the deadline",
                    0,
                    binder.services
                        .single()
                        .qrCalls
                        .get(),
                )
            } finally {
                image.delete()
            }
        }

    @Test
    fun `timed_out_qr_does_not_lend_its_process_to_the_next_file (M-1)`() =
        runBlocking {
            // The analyzer's decoder thread may still be busy after it answered «timed out»: a file analysis waiting
            // for the lock gets a fresh process, not that one.
            val rig = QrRig()
            val inCall = CountDownLatch(1)
            val hang = CountDownLatch(1)
            rig.qrAnswer = {
                inCall.countDown()
                hang.await()
                byteArrayOf(QrReply.TIMED_OUT)
            }
            try {
                withContext(Dispatchers.Default) {
                    val qr = async { rig.client.decodeQr(pfd(), 10_000, A_WHOLE_READ) }
                    assertTrue(inCall.await(5, TimeUnit.SECONDS))
                    val file = async { rig.client.analyzeFile(pfd(), 60_000) }
                    Thread.sleep(300) // the file call is now waiting for the lock
                    hang.countDown()
                    val outcome = (qr.await() as QrCall.Done).outcome as AnalyzerOutcome.Reply
                    assertArrayEquals(byteArrayOf(QrReply.TIMED_OUT), outcome.bytes)
                    assertArrayEquals(byteArrayOf(9), (file.await() as AnalyzerOutcome.Reply).bytes)
                }
            } finally {
                hang.countDown()
            }
            assertEquals("the file bound a process of its own", 2, rig.binder.binds.get())
            assertEquals(
                0,
                rig.binder.services
                    .last()
                    .qrCalls
                    .get(),
            )
            assertEquals(
                1,
                rig.binder.services
                    .last()
                    .fileCalls
                    .get(),
            )
        }

    @Test
    fun `a_page_has_its_own_limits - a whole file's 15 minutes, and a refusal binds nothing`() =
        runBlocking {
            val binder = FakeBinder { FakeService(pageAnswer = { byteArrayOf(5) }) }
            val client = AnalyzerClient(binder, isReadOnly = READ_ONLY)

            val refused =
                listOf(
                    client.analyzeFilePage(pfd(), "c".repeat(401), 3_000, 900_000),
                    client.analyzeFilePage(pfd(), "", 0, 900_000),
                    client.analyzeFilePage(pfd(), "", 600_001, 900_000),
                    client.analyzeFilePage(pfd(), "", 3_000, 0),
                    client.analyzeFilePage(pfd(), "", 3_000, 900_001),
                    AnalyzerClient(binder, isReadOnly = { false }).analyzeFilePage(pfd(), "", 3_000, 900_000),
                )
            assertTrue(refused.all { it == AnalyzerOutcome.Unavailable })
            assertEquals(0, binder.binds.get())

            val reply = client.analyzeFilePage(pfd(), "1:a", 3_000, 900_000) as AnalyzerOutcome.Reply
            assertArrayEquals(byteArrayOf(5), reply.bytes)
            assertEquals(listOf(Triple("1:a", 3_000L, 900_000L)), binder.services.single().pages)
        }

    @Test
    fun `margin_constants - the client's margin is 15 s and the watchdog adds 15 s more`() {
        assertEquals(15_000L, ANALYZER_MARGIN_MS)
        assertEquals(10_000L, AnalyzerClient.CONNECT_TIMEOUT_MS)
        assertEquals(60_000L + 30_000L, AnalyzerWatchdog().limitMs(60_000))
    }
}

/** A QR read's deadline with the whole 40 s left, which never runs out (the tests of the bound use their own). */
private val A_WHOLE_READ: () -> Long = { 40_000L }

/** Every descriptor counts as read-only (Robolectric has no `fcntl`; the device check is Task 7's). */
private val READ_ONLY: (ParcelFileDescriptor) -> Boolean = { true }

/**
 * The analyzer service as a test sees it. [answer] serves `analyzeAppFiles`, [fileAnswer] `analyzeFile` and [qrAnswer]
 * `decodeQr`; all run on the client's call thread, so they can block it.
 */
private class FakeService(
    private val version: Int = ANALYZER_PROTOCOL,
    private val onVersion: () -> Unit = {},
    private val answer: () -> ByteArray? = { byteArrayOf() },
    private val fileAnswer: () -> ByteArray? = { byteArrayOf() },
    private val qrAnswer: () -> ByteArray? = { byteArrayOf(1) },
    private val pageAnswer: () -> ByteArray? = { byteArrayOf() },
) : IFileAnalyzer {
    val pages: MutableList<Triple<String?, Long, Long>> = Collections.synchronizedList(mutableListOf())

    val versionCalls = AtomicInteger()
    val qrCalls = AtomicInteger()
    val qrBudgets: MutableList<Long> = Collections.synchronizedList(mutableListOf())
    val appCalls = AtomicInteger()
    val fileCalls = AtomicInteger()
    val fdCounts: MutableList<Int> = Collections.synchronizedList(mutableListOf())
    val appBudgets: MutableList<Long> = Collections.synchronizedList(mutableListOf())
    lateinit var binder: IBinder

    override fun protocolVersion(): Int {
        versionCalls.incrementAndGet()
        onVersion()
        return version
    }

    override fun analyzeFile(
        fd: ParcelFileDescriptor?,
        budgetMs: Long,
    ): ByteArray? {
        fileCalls.incrementAndGet()
        return fileAnswer()
    }

    override fun analyzeAppFiles(
        fds: Array<out ParcelFileDescriptor>?,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): ByteArray? {
        appCalls.incrementAndGet()
        fdCounts += fds?.size ?: 0
        appBudgets += budgetMs
        return answer()
    }

    override fun decodeQr(
        fd: ParcelFileDescriptor?,
        budgetMs: Long,
    ): ByteArray? {
        qrCalls.incrementAndGet()
        qrBudgets += budgetMs
        return qrAnswer()
    }

    override fun analyzeFilePage(
        fd: ParcelFileDescriptor?,
        cursor: String?,
        pageMs: Long,
        budgetMs: Long,
    ): ByteArray? {
        pages += Triple(cursor, pageMs, budgetMs)
        return pageAnswer()
    }

    override fun asBinder(): IBinder = binder
}

/**
 * The [AnalyzerBinder] seam with a fake binder per binding: [refuse] makes `bind` return false, [connect] false
 * never connects. [die] fires the death recipients of the current binding, [lose] its `onLost`.
 */
private class FakeBinder(
    @Volatile var refuse: Boolean = false,
    private val connect: Boolean = true,
    private val newService: () -> FakeService,
) : AnalyzerBinder {
    /** Overrides [connect] from now on. */
    @Volatile var connectNow: Boolean = false

    val binds = AtomicInteger()
    val unbinds = AtomicInteger()
    val services: MutableList<FakeService> = Collections.synchronizedList(mutableListOf())
    private val current = AtomicReference<Pair<DeathBinder, () -> Unit>?>()

    override fun bind(
        onConnected: (IBinder) -> Unit,
        onLost: () -> Unit,
    ): Boolean {
        binds.incrementAndGet()
        if (refuse) return false
        val service = newService().also { services += it }
        val binder = DeathBinder(service).also { service.binder = it }
        current.set(binder to onLost)
        if (connect || connectNow) onConnected(binder)
        return true
    }

    override fun unbind() {
        unbinds.incrementAndGet()
        current.set(null)
    }

    fun die() = current.get()?.first?.die()

    fun lose() = current.get()?.second?.invoke()
}

/** A binder whose local interface is [service] and whose death recipients [die] fires. */
private class DeathBinder(
    private val service: IInterface,
) : IBinder {
    private val recipients: MutableList<IBinder.DeathRecipient> = Collections.synchronizedList(mutableListOf())

    fun die() = synchronized(recipients) { recipients.toList() }.forEach { it.binderDied() }

    override fun getInterfaceDescriptor(): String = "io.github.egt17baa.egtkorin.analyzer.IFileAnalyzer"

    override fun pingBinder(): Boolean = true

    override fun isBinderAlive(): Boolean = true

    override fun queryLocalInterface(descriptor: String): IInterface = service

    override fun dump(
        fd: FileDescriptor,
        args: Array<out String>?,
    ) = Unit

    override fun dumpAsync(
        fd: FileDescriptor,
        args: Array<out String>?,
    ) = Unit

    override fun transact(
        code: Int,
        data: Parcel,
        reply: Parcel?,
        flags: Int,
    ): Boolean = throw UnsupportedOperationException("local only")

    override fun linkToDeath(
        recipient: IBinder.DeathRecipient,
        flags: Int,
    ) {
        recipients += recipient
    }

    override fun unlinkToDeath(
        recipient: IBinder.DeathRecipient,
        flags: Int,
    ): Boolean = recipients.remove(recipient)
}
