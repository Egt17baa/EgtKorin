// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.CancellationSignal
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Blocking calls into another app's provider (Binder calls the calling thread cannot interrupt), each on one of at
 * most [maxThreads] threads of its own (never `Dispatchers.IO`, shared with the file queue and the quarantine) and
 * awaited at most a deadline (review of Task 24, I1 and I2). Past it the call is **abandoned**: its
 * `CancellationSignal` is cancelled, `onAbandon` runs, the caller goes on, and whatever the call returns later goes
 * to `discard`. With every thread held by a provider that never answers, a new call is refused at once ([IOException]),
 * never queued behind them.
 *
 * What refuses is a count of the calls that are [inside], not the pool: a caller may go on, and call again, a moment
 * before the thread of its last call is free. That new call waits in the queue for that moment, and there is never one
 * there without a thread about to take it.
 */
class BoundedCalls(
    private val maxThreads: Int,
    private val name: String,
) {
    private val threadCount = AtomicInteger()
    private val executor =
        ThreadPoolExecutor(
            maxThreads,
            maxThreads,
            KEEP_ALIVE_S,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(),
            ThreadFactory { r -> Thread(r, "$name-${threadCount.incrementAndGet()}").apply { isDaemon = true } },
        ).apply { allowCoreThreadTimeOut(true) }

    /** The calls whose work, or the clean-up after it, holds a thread or is about to. */
    private val inside = AtomicInteger()

    /** Threads inside a call now, those of abandoned calls included (never more than [maxThreads]). */
    val busyThreads: Int get() = executor.activeCount

    /**
     * Runs [work] on one of the threads and waits at most [budgetMs] for it. Past that (or if the caller is cancelled)
     * the signal is cancelled, [onAbandon] runs and the call is left behind: a value it returns later goes to
     * [discard], and so does one that comes just as the wait ends. If the wait ends before [work] began, it never does.
     * With [maxThreads] calls inside: [IOException] at once.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever the call throws goes to the caller.
    suspend fun <T> call(
        budgetMs: Long,
        onAbandon: () -> Unit = {},
        discard: (T) -> Unit = {},
        work: (CancellationSignal) -> T,
    ): T {
        val signal = CancellationSignal()
        val owner = AtomicReference<Owner?>()
        try {
            return withTimeout(budgetMs) { awaitCall(signal, owner, onAbandon, discard, work) }
        } catch (e: Throwable) {
            // Handed over, and the wait ended just then: `withTimeout` throws and drops it.
            (owner.get() as? Caller)?.let { quietly(it.close) }
            throw e
        }
    }

    /** Whose is what a call returns, decided once: null while it is not known. */
    private sealed interface Owner

    /** The caller's, who waited until the work returned. [close] discards the value. */
    private class Caller(
        val close: () -> Unit,
    ) : Owner

    /** The call's own: nobody waits for it any more. */
    private data object Abandoned : Owner

    /** [work] on one of the threads, awaited until it answers or the coroutine is cancelled (see [call]). */
    @Suppress("TooGenericExceptionCaught") // Whatever the call throws goes to the caller.
    private suspend fun <T> awaitCall(
        signal: CancellationSignal,
        owner: AtomicReference<Owner?>,
        onAbandon: () -> Unit,
        discard: (T) -> Unit,
        work: (CancellationSignal) -> T,
    ): T =
        suspendCancellableCoroutine { cont ->
            cont.invokeOnCancellation {
                owner.compareAndSet(null, Abandoned)
                quietly { signal.cancel() }
                quietly(onAbandon)
            }
            if (inside.getAndUpdate { if (it < maxThreads) it + 1 else it } >= maxThreads) {
                cont.resumeWithException(IOException("every $name thread is busy"))
                return@suspendCancellableCoroutine
            }
            try {
                executor.execute {
                    // Its place is given back before the caller goes on: it may call again at once.
                    val ended = placed { if (owner.get() == null) worked(signal, owner, discard, work) else null }
                    ended?.fold(cont::resume, cont::resumeWithException)
                }
            } catch (e: Throwable) {
                // No thread could be made for it.
                inside.decrementAndGet()
                cont.resumeWithException(e)
            }
        }

    /** Runs [block], and then gives back the place [inside] that it was let in with. */
    private inline fun <T> placed(block: () -> T): T =
        try {
            block()
        } finally {
            inside.decrementAndGet()
        }

    /**
     * How [work] ended, for the caller; null if nobody waits for it any more. What it returned is then discarded here,
     * with its place still taken: a [discard] that hangs holds this thread too.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever the call throws goes to the caller.
    private fun <T> worked(
        signal: CancellationSignal,
        owner: AtomicReference<Owner?>,
        discard: (T) -> Unit,
        work: (CancellationSignal) -> T,
    ): Result<T>? {
        val value =
            try {
                work(signal)
            } catch (e: Throwable) {
                return Result.failure(e)
            }
        val awaited = owner.compareAndSet(null, Caller { discard(value) })
        if (!awaited) quietly { discard(value) }
        return if (awaited) Result.success(value) else null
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
