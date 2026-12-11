// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.CancellationSignal
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import java.io.IOException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Blocking calls into another app's provider (Binder calls the calling thread cannot interrupt), each on one of at
 * most [maxThreads] threads of its own (never `Dispatchers.IO`, shared with the file queue and the quarantine) and
 * awaited at most a deadline (review of Task 24, I1 and I2). Past it the call is **abandoned**: its
 * `CancellationSignal` is cancelled, `onAbandon` runs, the caller goes on, and whatever the call returns later goes
 * to `discard`. With every thread held by a provider that never answers, a new call is refused at once ([IOException]),
 * never queued behind them.
 */
class BoundedCalls(
    private val maxThreads: Int,
    private val name: String,
) {
    private val threadCount = AtomicInteger()
    private val executor =
        ThreadPoolExecutor(
            0,
            maxThreads,
            KEEP_ALIVE_S,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            ThreadFactory { r -> Thread(r, "$name-${threadCount.incrementAndGet()}").apply { isDaemon = true } },
        )

    /** Threads inside a call now, those of abandoned calls included (never more than [maxThreads]). */
    val busyThreads: Int get() = executor.activeCount

    /**
     * Runs [work] on one of the threads and waits at most [budgetMs] for it. Past that (or if the caller is cancelled)
     * the signal is cancelled, [onAbandon] runs and the call is left behind: a value it returns later goes to
     * [discard]. No free thread: [IOException] at once.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever the call throws goes to the caller.
    suspend fun <T> call(
        budgetMs: Long,
        onAbandon: () -> Unit = {},
        discard: (T) -> Unit = {},
        work: (CancellationSignal) -> T,
    ): T {
        val signal = CancellationSignal()
        return withTimeout(budgetMs) {
            suspendCancellableCoroutine { cont ->
                cont.invokeOnCancellation {
                    quietly { signal.cancel() }
                    quietly(onAbandon)
                }
                try {
                    executor.execute {
                        val value =
                            try {
                                work(signal)
                            } catch (e: Throwable) {
                                cont.resumeWithException(e)
                                return@execute
                            }
                        cont.resume(value) { _, left, _ -> quietly { discard(left) } }
                    }
                } catch (e: RejectedExecutionException) {
                    cont.resumeWithException(IOException("every $name thread is busy", e))
                }
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // Cleaning up after a hostile provider must never throw.
    private inline fun quietly(block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            safeLog("provider call: clean-up failed", e)
        }
    }

    private companion object {
        const val KEEP_ALIVE_S = 30L
    }
}
