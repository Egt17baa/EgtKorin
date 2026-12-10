// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.analyzer

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.DeadObjectException
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.os.SystemClock
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * The client's margin past a call's budget before it gives up and unbinds. The isolated process's own watchdog waits
 * this margin and another 15 s ([AnalyzerWatchdog.EXTRA_MS]) on top, so the client always acts first [B1].
 */
const val ANALYZER_MARGIN_MS = 15_000L

/**
 * How the client reaches the analyzer service: a seam so that the client's logic is tested without a second process.
 * [bind] starts one binding and returns false if Android refused it; [onConnected] gets the service's binder,
 * [onLost] says the binding was lost (process died, binding died or null). [unbind] ends the binding, also a refused
 * one; ending a binding that does not exist does nothing.
 */
interface AnalyzerBinder {
    fun bind(
        onConnected: (IBinder) -> Unit,
        onLost: () -> Unit,
    ): Boolean

    fun unbind()
}

/**
 * The app's side of the isolated analyzer (spec Plan 5b §5.1, §5.12): one call at a time ([Mutex]), each Binder call
 * on a thread of its own, never on the caller's (so never on the main thread), and nothing a hostile file does to the
 * analyzer reaches the caller as anything but an [AnalyzerOutcome].
 *
 * - Binds on demand, and checks `protocolVersion()` once per binding: another version is [AnalyzerOutcome.Unavailable].
 * - Waits at most `budgetMs + marginMs` for an answer; then it unbinds (which ends the isolated process) and returns
 *   [AnalyzerOutcome.TimedOut]. The process's watchdog only fires 15 s later [B1].
 * - A `DeadObjectException`, or the binder dying during the call, is [AnalyzerOutcome.Died].
 * - A refused binding, one that does not connect within [connectTimeoutMs], or an exception from the service is
 *   [AnalyzerOutcome.Unavailable]. After [UNAVAILABLE_STREAK] of those in a row it does not bind again for
 *   [UNAVAILABLE_PAUSE_MS] and answers Unavailable at once (no rebinding loop).
 * - Only a [AnalyzerOutcome.Reply] keeps the binding; after anything else the next call binds again.
 * - A cancelled call unbinds at once and does not wait for the Binder call to return.
 */
class AnalyzerClient(
    private val binder: AnalyzerBinder,
    private val marginMs: Long = ANALYZER_MARGIN_MS,
    private val connectTimeoutMs: Long = CONNECT_TIMEOUT_MS,
    private val nowMs: () -> Long = SystemClock::elapsedRealtime,
) : Analyzer {
    private val mutex = Mutex()

    /** The Binder calls' threads: a hung call keeps its thread until the process dies, never the next call's. */
    private val calls: ExecutorService =
        Executors.newCachedThreadPool { task -> Thread(task, "analyzer-call").apply { isDaemon = true } }

    // Guarded by [mutex], except [releaseRequested], which [release] sets from any thread.
    private var connection: Connection? = null
    private var unavailableStreak = 0
    private var pausedUntil = Long.MIN_VALUE

    @Volatile
    private var releaseRequested = false

    override suspend fun analyzeFile(
        fd: ParcelFileDescriptor,
        budgetMs: Long,
    ): AnalyzerOutcome = call(budgetMs) { it.analyzeFile(fd, budgetMs) }

    override suspend fun analyzeAppFiles(
        fds: List<ParcelFileDescriptor>,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): AnalyzerOutcome {
        val array = fds.toTypedArray()
        return call(budgetMs) { it.analyzeAppFiles(array, budgetMs, dexBudgetBytes) }
    }

    override fun release() {
        releaseRequested = true
        drainRelease()
    }

    /**
     * Unbinds if [release] asked for it and no call holds the mutex. Run by [release] and after every call, so a
     * release that finds a call running happens when that call ends, whatever the interleaving.
     */
    private fun drainRelease() {
        while (releaseRequested && mutex.tryLock()) {
            try {
                if (releaseRequested) {
                    releaseRequested = false
                    disconnect()
                }
            } finally {
                mutex.unlock()
            }
        }
    }

    private suspend fun call(
        budgetMs: Long,
        op: (IFileAnalyzer) -> ByteArray,
    ): AnalyzerOutcome =
        try {
            mutex.withLock {
                try {
                    val outcome = callLocked(budgetMs, op)
                    if (outcome is AnalyzerOutcome.Reply) {
                        unavailableStreak = 0
                    } else {
                        disconnect()
                        count(outcome)
                    }
                    outcome
                } catch (e: CancellationException) {
                    disconnect()
                    throw e
                }
            }
        } finally {
            drainRelease()
        }

    @Suppress("ReturnCount") // One early exit per outcome reads clearer than nesting.
    private suspend fun callLocked(
        budgetMs: Long,
        op: (IFileAnalyzer) -> ByteArray,
    ): AnalyzerOutcome {
        if (nowMs() < pausedUntil) return AnalyzerOutcome.Unavailable
        // A binding whose process died while idle is not this call's death: bind again.
        if (connection?.lost?.isCompleted == true) disconnect()
        val conn = connection ?: connect() ?: return AnalyzerOutcome.Unavailable
        val service = IFileAnalyzer.Stub.asInterface(conn.binder)
        if (!conn.versionChecked) {
            val version = invoke(conn, connectTimeoutMs) { service.protocolVersion() }
            if (version.outcome != null || version.value != ANALYZER_PROTOCOL) return AnalyzerOutcome.Unavailable
            conn.versionChecked = true
        }
        val result = invoke(conn, budgetMs + marginMs) { op(service) }
        result.outcome?.let { return it }
        return result.value?.let { AnalyzerOutcome.Reply(it) } ?: AnalyzerOutcome.Unavailable
    }

    /** Binds and waits for the service; null (and nothing left bound) if it is refused, lost or late. */
    @Suppress("ReturnCount") // A refused and a failed binding each end it at once.
    private suspend fun connect(): Connection? {
        val connected = CompletableDeferred<IBinder>()
        val lost = CompletableDeferred<Unit>()
        val bound =
            binder.bind(
                onConnected = { connected.complete(it) },
                onLost = { lost.complete(Unit) },
            )
        if (!bound) {
            binder.unbind()
            return null
        }
        val service =
            try {
                withTimeoutOrNull(connectTimeoutMs) {
                    select<IBinder?> {
                        connected.onAwait { it }
                        lost.onAwait { null }
                    }
                }
            } catch (e: CancellationException) {
                binder.unbind() // Not yet the connection: the caller's cleanup would not see it.
                throw e
            }
        if (service == null) {
            binder.unbind()
            return null
        }
        val conn = Connection(service, lost)
        try {
            service.linkToDeath({ lost.complete(Unit) }, 0)
        } catch (_: RemoteException) {
            lost.complete(Unit) // Already dead: the call below sees it.
        }
        connection = conn
        return conn
    }

    /**
     * Runs [op] on a call thread and waits at most [timeoutMs] for it. The result holds the value, or the outcome that
     * replaces it: [AnalyzerOutcome.Died], [AnalyzerOutcome.TimedOut] or [AnalyzerOutcome.Unavailable].
     */
    private suspend fun <T> invoke(
        conn: Connection,
        timeoutMs: Long,
        op: () -> T,
    ): CallResult<T> {
        val done = CompletableDeferred<CallResult<T>>()
        calls.execute { done.complete(runBinderCall(op)) }
        return withTimeoutOrNull(timeoutMs) {
            select {
                done.onAwait { it }
                conn.lost.onAwait { CallResult(outcome = AnalyzerOutcome.Died) }
            }
        } ?: CallResult(outcome = AnalyzerOutcome.TimedOut)
    }

    private fun count(outcome: AnalyzerOutcome) {
        if (outcome != AnalyzerOutcome.Unavailable) {
            unavailableStreak = 0
            return
        }
        if (nowMs() < pausedUntil) return // Answered at once, without binding: not another failure.
        unavailableStreak++
        if (unavailableStreak >= UNAVAILABLE_STREAK) pausedUntil = nowMs() + UNAVAILABLE_PAUSE_MS
    }

    /** Ends the current binding, if there is one. */
    private fun disconnect() {
        if (connection == null) return
        connection = null
        binder.unbind()
    }

    private class Connection(
        val binder: IBinder,
        val lost: CompletableDeferred<Unit>,
    ) {
        var versionChecked = false
    }

    companion object {
        /** How long a binding may take to connect before the analyzer counts as unavailable. */
        const val CONNECT_TIMEOUT_MS = 10_000L

        /** Unavailable outcomes in a row that stop binding for [UNAVAILABLE_PAUSE_MS]. */
        const val UNAVAILABLE_STREAK = 3

        /** How long the client does not bind after [UNAVAILABLE_STREAK] unavailable outcomes in a row. */
        const val UNAVAILABLE_PAUSE_MS = 10 * 60_000L
    }
}

/** What a Binder call gave: its [value], or the [outcome] that replaces it. */
private class CallResult<T>(
    val value: T? = null,
    val outcome: AnalyzerOutcome? = null,
)

/** Runs one Binder call: a dead process is [AnalyzerOutcome.Died], anything else it throws a refusal. */
@Suppress("TooGenericExceptionCaught") // Whatever the service throws is a refusal, never the caller's failure.
private fun <T> runBinderCall(op: () -> T): CallResult<T> =
    try {
        CallResult(value = op())
    } catch (_: DeadObjectException) {
        CallResult(outcome = AnalyzerOutcome.Died)
    } catch (e: Exception) {
        safeLog("analyzer: call refused", e)
        CallResult(outcome = AnalyzerOutcome.Unavailable)
    }

/** The production [AnalyzerBinder]: `bindService` on [FileAnalyzerService], the app's own isolated process. */
class ServiceAnalyzerBinder(
    context: Context,
) : AnalyzerBinder {
    private val context = context.applicationContext
    private val lock = Any()
    private var current: ServiceConnection? = null

    override fun bind(
        onConnected: (IBinder) -> Unit,
        onLost: () -> Unit,
    ): Boolean {
        val conn =
            object : ServiceConnection {
                override fun onServiceConnected(
                    name: ComponentName?,
                    service: IBinder?,
                ) {
                    if (service != null) onConnected(service) else onLost()
                }

                override fun onServiceDisconnected(name: ComponentName?) = onLost()

                override fun onBindingDied(name: ComponentName?) = onLost()

                override fun onNullBinding(name: ComponentName?) = onLost()
            }
        synchronized(lock) { current = conn } // A refused binding is unbound too (bindService's contract).
        return try {
            context.bindService(Intent(context, FileAnalyzerService::class.java), conn, Context.BIND_AUTO_CREATE)
        } catch (e: SecurityException) {
            safeLog("analyzer: bind refused", e)
            false
        }
    }

    override fun unbind() {
        val conn = synchronized(lock) { current.also { current = null } } ?: return
        try {
            context.unbindService(conn)
        } catch (e: IllegalArgumentException) {
            safeLog("analyzer: unbind of an unknown binding", e)
        }
    }
}
