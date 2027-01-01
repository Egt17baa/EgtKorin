// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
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
 * - [analyzeAppFilesWithin]: the budget is what is left once bound and version-checked, and binding and the version
 *   check each wait at most what is left plus the margin, so a call never ends more than `marginMs` after the app's
 *   budget (90 s + 15 s). Nothing left after binding ⇒ [AnalyzerOutcome.TimedOut] without a call.
 * - A `DeadObjectException`, or the binder dying during the call, is [AnalyzerOutcome.Died].
 * - A refused binding, one that does not connect within [connectTimeoutMs], or an exception from the service is
 *   [AnalyzerOutcome.Unavailable]. After [UNAVAILABLE_STREAK] of those in a row it does not bind again for
 *   [UNAVAILABLE_PAUSE_MS] and answers Unavailable at once (no rebinding loop).
 * - Only a [AnalyzerOutcome.Reply] keeps the binding; after anything else the next call binds again.
 * - A cancelled call unbinds at once and does not wait for the Binder call to return.
 * - [release] («Pausar») never waits for a call: a call in progress ends at once as
 *   [AnalyzerOutcome.Unavailable] (nothing analysed, not counted towards the pause) and the analyzer is unbound.
 * - Arguments the service would refuse (descriptor count, budgets, a descriptor that is not read-only) are refused
 *   here, before binding, as [AnalyzerOutcome.Unavailable]: a caller bug never binds and never counts towards the
 *   pause. [isReadOnly] is a seam for tests; on the device it is [isReadOnlyDescriptor] (fails closed).
 */
@Suppress("TooManyFunctions") // One override per call of [Analyzer], and the steps of one call each named.
class AnalyzerClient(
    private val binder: AnalyzerBinder,
    private val marginMs: Long = ANALYZER_MARGIN_MS,
    private val connectTimeoutMs: Long = CONNECT_TIMEOUT_MS,
    private val nowMs: () -> Long = SystemClock::elapsedRealtime,
    private val isReadOnly: (ParcelFileDescriptor) -> Boolean = ::isReadOnlyDescriptor,
) : Analyzer,
    QrAnalyzer {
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

    /** Whether the last call of a file or an app to hold [mutex] is of a page of a large file. */
    @Volatile
    private var inLarge = false

    /** Completed by [release] to stop the call in progress; null between calls. */
    @Volatile
    private var stopCurrent: CompletableDeferred<Unit>? = null

    override suspend fun analyzeFile(
        fd: ParcelFileDescriptor,
        budgetMs: Long,
    ): AnalyzerOutcome {
        // Off the caller's thread: the read-only check is a system call on the descriptor.
        val valid = withContext(Dispatchers.IO) { argumentsValid(listOf(fd), budgetMs, 0, isReadOnly) }
        if (!valid) return AnalyzerOutcome.Unavailable
        return call({ budgetMs }) { service, ms -> service.analyzeFile(fd, ms) }
    }

    override suspend fun analyzeFilePage(
        fd: ParcelFileDescriptor,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): AnalyzerOutcome {
        val valid = withContext(Dispatchers.IO) { pageArgumentsValid(fd, cursor, pageMs, budgetMs, isReadOnly) }
        if (!valid) return AnalyzerOutcome.Unavailable
        return call({ budgetMs }, large = true) { service, ms -> service.analyzeFilePage(fd, cursor, pageMs, ms) }
    }

    override suspend fun analyzeAppFiles(
        fds: List<ParcelFileDescriptor>,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): AnalyzerOutcome {
        val valid = withContext(Dispatchers.IO) { argumentsValid(fds, budgetMs, dexBudgetBytes, isReadOnly) }
        if (!valid) return AnalyzerOutcome.Unavailable
        val array = fds.toTypedArray()
        return call({ budgetMs }) { service, ms -> service.analyzeAppFiles(array, ms, dexBudgetBytes) }
    }

    override suspend fun analyzeAppFilesWithin(
        fds: List<ParcelFileDescriptor>,
        remainingMs: () -> Long,
        dexBudgetBytes: Long,
    ): AnalyzerOutcome {
        val first = remainingMs()
        val valid = first > 0 && withContext(Dispatchers.IO) { argumentsValid(fds, first, dexBudgetBytes, isReadOnly) }
        if (!valid) return if (first <= 0) AnalyzerOutcome.TimedOut else AnalyzerOutcome.Unavailable
        val array = fds.toTypedArray()
        return call(remainingMs) { service, ms -> service.analyzeAppFiles(array, ms, dexBudgetBytes) }
    }

    override suspend fun decodeQr(
        fd: ParcelFileDescriptor,
        budgetMs: Long,
        remainingMs: () -> Long,
    ): QrCall = decodeQr(fd, budgetMs, remainingMs, QR_QUEUE_WAIT_MS)

    /**
     * The QR codes of one image (Plan 5c Task 21), within the read's one deadline
     * ([remainingMs], from the tap: Task 21 review I-2). The call's budget is at most [budgetMs] and never past what
     * the deadline leaves once the client's own margin is kept, so the client's last wait (budget plus margin) ends
     * by the deadline; the queue, the bind and the version check are paid out of it, each waiting at most what is left
     * (as [analyzeAppFilesWithin]). No budget left, before the lock or once it is held ⇒ [AnalyzerOutcome.TimedOut]
     * without a call.
     *
     * It waits at most [queueWaitMs] (and never past the deadline) for the call lock (a file or app analysis in
     * progress holds it); still held ⇒ [QrCall.Busy], or [QrCall.BusyLarge] if it is a page of a large file, without
     * binding. Then one call as any other, with these differences:
     *
     * - **C1:** no outcome of a QR read changes the [UNAVAILABLE_STREAK] count or the pause, in either direction (a
     *   hostile image read three times must not stop file analysis for ten minutes). During a pause it is
     *   [AnalyzerOutcome.Unavailable] at once, without binding, and the pause is not extended.
     * - **C2:** when the read ends, whatever its result, the analyzer is unbound unless another call is waiting for the
     *   lock ([releaseIfIdle]), so `:analyzer` does not stay alive after a read.
     * - A reply of [QrReply.TIMED_OUT] unbinds even then: the analyzer's decoder thread may still be busy, and a file
     *   analysis waiting for the lock gets a fresh process, not that one (Task 21 review M-1). Reading that byte to
     *   drop a process can only err the safe way.
     */
    @Suppress("ReturnCount") // One early exit per outcome reads clearer than nesting.
    internal suspend fun decodeQr(
        fd: ParcelFileDescriptor,
        budgetMs: Long,
        remainingMs: () -> Long,
        queueWaitMs: Long,
    ): QrCall {
        val callBudget = { minOf(budgetMs, remainingMs() - marginMs) }
        val first = callBudget()
        if (first <= 0) return QrCall.Done(AnalyzerOutcome.TimedOut)
        val valid = withContext(Dispatchers.IO) { argumentsValid(listOf(fd), first, 0, isReadOnly) }
        if (!valid) return QrCall.Done(AnalyzerOutcome.Unavailable)
        // Set where the lock is taken: `lock` gives it back only if it does not return. A wait that ends, or a caller
        // cancelled, just after it does, comes out as a wait without the lock, or as an exception, with the lock held.
        var locked = false
        return try {
            withTimeoutOrNull(minOf(queueWaitMs, remainingMs())) {
                mutex.lock()
                locked = true
            }
            when {
                locked -> QrCall.Done(decodeQrHoldingLock(fd, callBudget))
                inLarge -> QrCall.BusyLarge
                else -> QrCall.Busy
            }
        } finally {
            if (locked) mutex.unlock()
            drainRelease()
            releaseIfIdle()
        }
    }

    /** The QR call, the [mutex] held: [callBudget] spent in the queue ⇒ timed out, never bound (see [decodeQr]). */
    private suspend fun decodeQrHoldingLock(
        fd: ParcelFileDescriptor,
        callBudget: () -> Long,
    ): AnalyzerOutcome {
        if (callBudget() <= 0) return AnalyzerOutcome.TimedOut
        val outcome = callHoldingLock(callBudget, counted = false) { s, ms -> s.decodeQr(fd, ms) }
        if (outcome is AnalyzerOutcome.Reply && outcome.bytes.firstOrNull() == QrReply.TIMED_OUT) disconnect()
        return outcome
    }

    override fun release() {
        releaseRequested = true
        stopCurrent?.complete(Unit)
        drainRelease()
    }

    /** Unbinds when no call holds the mutex; a call in progress (or waiting for it) keeps the binding. */
    override fun releaseIfIdle() {
        if (!mutex.tryLock()) return
        try {
            disconnect()
        } finally {
            mutex.unlock()
        }
    }

    /**
     * Unbinds if [release] asked for it and no call holds the mutex. Run by [release] and after every call: a call in
     * progress has already been stopped by [release] and unbinds as it ends, so nothing waits for a Binder call.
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

    /** One call; [remainingMs] is its budget, read once bound (see [callLocked]); [op] gets that budget. */
    private suspend fun call(
        remainingMs: () -> Long,
        large: Boolean = false,
        op: (IFileAnalyzer, Long) -> ByteArray,
    ): AnalyzerOutcome =
        try {
            mutex.withLock {
                inLarge = large
                callHoldingLock(remainingMs, counted = true, op)
            }
        } finally {
            drainRelease()
        }

    /**
     * One call, the [mutex] held. Only a [counted] call (a file's or an app's, never a QR read's: C1) moves the
     * [UNAVAILABLE_STREAK] count, and so the pause.
     */
    private suspend fun callHoldingLock(
        remainingMs: () -> Long,
        counted: Boolean,
        op: (IFileAnalyzer, Long) -> ByteArray,
    ): AnalyzerOutcome {
        val stop = CompletableDeferred<Unit>()
        stopCurrent = stop
        if (releaseRequested) stop.complete(Unit) // A release that came before this call could be stopped.
        try {
            val outcome = if (stop.isCompleted) AnalyzerOutcome.Unavailable else callLocked(remainingMs, stop, op)
            if (outcome !is AnalyzerOutcome.Reply) disconnect()
            // A reply always clears the count; a released call's failure is not the analyzer's.
            if (counted && (outcome is AnalyzerOutcome.Reply || !stop.isCompleted)) count(outcome)
            return outcome
        } catch (e: CancellationException) {
            disconnect()
            throw e
        } finally {
            stopCurrent = null
        }
    }

    @Suppress("ReturnCount") // One early exit per outcome reads clearer than nesting.
    private suspend fun callLocked(
        remainingMs: () -> Long,
        stop: CompletableDeferred<Unit>,
        op: (IFileAnalyzer, Long) -> ByteArray,
    ): AnalyzerOutcome {
        if (nowMs() < pausedUntil) return AnalyzerOutcome.Unavailable
        // A binding whose process died while idle is not this call's death: bind again.
        if (connection?.lost?.isCompleted == true) disconnect()
        // Binding and the version check wait [connectTimeoutMs], never past what is left plus the margin.
        val setupTimeout = { minOf(connectTimeoutMs, remainingMs().coerceAtLeast(0) + marginMs) }
        val conn = connection ?: connect(stop, setupTimeout()) ?: return AnalyzerOutcome.Unavailable
        // A bind that spent the budget: no version check (it would wait past the budget plus the margin).
        if (remainingMs() <= 0) return AnalyzerOutcome.TimedOut
        val service = IFileAnalyzer.Stub.asInterface(conn.binder)
        if (!conn.versionChecked) {
            val version = invoke(conn, stop, setupTimeout()) { service.protocolVersion() }
            if (version.outcome != null || version.value != ANALYZER_PROTOCOL) return AnalyzerOutcome.Unavailable
            conn.versionChecked = true
        }
        // The budget is what is left now: binding and the version check were paid out of it.
        val budgetMs = remainingMs()
        if (budgetMs <= 0) return AnalyzerOutcome.TimedOut
        val result = invoke(conn, stop, budgetMs + marginMs) { op(service, budgetMs) }
        result.outcome?.let { return it }
        return result.value?.let { AnalyzerOutcome.Reply(it) } ?: AnalyzerOutcome.Unavailable
    }

    /**
     * Binds and waits at most [timeoutMs] for the service; null (and nothing left bound) if it is refused, lost, late
     * or [stop]ped.
     */
    @Suppress("ReturnCount") // A refused and a failed binding each end it at once.
    private suspend fun connect(
        stop: CompletableDeferred<Unit>,
        timeoutMs: Long,
    ): Connection? {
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
                withTimeoutOrNull(timeoutMs) {
                    select<IBinder?> {
                        connected.onAwait { it }
                        lost.onAwait { null }
                        stop.onAwait { null }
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
        stop: CompletableDeferred<Unit>,
        timeoutMs: Long,
        op: () -> T,
    ): CallResult<T> {
        val done = CompletableDeferred<CallResult<T>>()
        calls.execute { done.complete(runBinderCall(op)) }
        return withTimeoutOrNull(timeoutMs) {
            select {
                done.onAwait { it }
                conn.lost.onAwait { CallResult(outcome = AnalyzerOutcome.Died) }
                stop.onAwait { CallResult(outcome = AnalyzerOutcome.Unavailable) }
            }
        } ?: CallResult(outcome = AnalyzerOutcome.TimedOut)
    }

    private fun count(outcome: AnalyzerOutcome) {
        if (outcome != AnalyzerOutcome.Unavailable) { // A reply, a death or a timeout: the analyzer was there.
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

/** How long a QR read waits for the call lock (a file analysis in progress) before it is [QrCall.Busy]. */
const val QR_QUEUE_WAIT_MS = 5_000L

/**
 * How a QR read through the analyzer ended: [Done] with the call's outcome, or [Busy] or [BusyLarge] (never bound,
 * nothing read).
 */
sealed interface QrCall {
    data class Done(
        val outcome: AnalyzerOutcome,
    ) : QrCall

    /** The call lock stayed held by another analysis for the whole queue wait. */
    data object Busy : QrCall

    /** [Busy] with a page of a large file, which a single huge file inside it can make last for minutes. */
    data object BusyLarge : QrCall
}

/**
 * The isolated analyzer as a QR read sees it (Plan 5c Task 21): [AnalyzerClient] in the app, a fake in the tests. The
 * descriptor stays the caller's: it opens it read-only and closes it after the call.
 */
interface QrAnalyzer {
    /**
     * The QR codes of the image [fd], decoded in `:analyzer` within [budgetMs], the whole call (queue, bind and version
     * check included) ending by the read's deadline, of which [remainingMs] is what is left; the reply is untrusted.
     */
    suspend fun decodeQr(
        fd: ParcelFileDescriptor,
        budgetMs: Long,
        remainingMs: () -> Long,
    ): QrCall
}

/** What a Binder call gave: its [value], or the [outcome] that replaces it. */
private class CallResult<T>(
    val value: T? = null,
    val outcome: AnalyzerOutcome? = null,
)

private const val MAX_FDS = 64
private const val MAX_BUDGET_MS = 600_000L
private const val MAX_DEX_BUDGET_BYTES = 512L * 1024 * 1024

/**
 * The service's own limits (FileAnalyzerService) and read-only descriptors, checked before binding. A refusal is
 * logged: it is a bug of the caller.
 */
private fun argumentsValid(
    fds: List<ParcelFileDescriptor>,
    budgetMs: Long,
    dexBudgetBytes: Long,
    isReadOnly: (ParcelFileDescriptor) -> Boolean,
): Boolean =
    noProblem(
        when {
            fds.size !in 1..MAX_FDS -> "need 1 to $MAX_FDS fds"
            budgetMs !in 1..MAX_BUDGET_MS -> "budget out of range"
            dexBudgetBytes !in 0..MAX_DEX_BUDGET_BYTES -> "dex budget out of range"
            !fds.all(isReadOnly) -> NOT_READ_ONLY
            else -> null
        },
    )

private const val NOT_READ_ONLY = "descriptor is not read-only"

/** [argumentsValid] for a page, which has the limits of a whole large file. */
private fun pageArgumentsValid(
    fd: ParcelFileDescriptor,
    cursor: String,
    pageMs: Long,
    budgetMs: Long,
    isReadOnly: (ParcelFileDescriptor) -> Boolean,
): Boolean =
    noProblem(
        when {
            cursor.toByteArray().size > MAX_CURSOR_BYTES -> "cursor out of range"
            pageMs !in PAGE_MS -> "page budget out of range"
            budgetMs !in FILE_BUDGET_MS -> "budget out of range"
            !isReadOnly(fd) -> NOT_READ_ONLY
            else -> null
        },
    )

private fun noProblem(problem: String?): Boolean {
    problem?.let { safeLog("analyzer: call not made: $it") }
    return problem == null
}

/**
 * Runs one Binder call on an `analyzer-call` thread: a dead process is [AnalyzerOutcome.Died], anything else thrown,
 * an [Error] included (an out-of-memory unparcelling a reply), is [AnalyzerOutcome.Unavailable]. Nothing escapes the
 * thread: an uncaught throwable there would kill the app's process, the filter with it.
 */
@Suppress("TooGenericExceptionCaught") // Whatever the call throws is a refusal, never the app's crash.
private fun <T> runBinderCall(op: () -> T): CallResult<T> =
    try {
        CallResult(value = op())
    } catch (_: DeadObjectException) {
        CallResult(outcome = AnalyzerOutcome.Died)
    } catch (e: Throwable) {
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
