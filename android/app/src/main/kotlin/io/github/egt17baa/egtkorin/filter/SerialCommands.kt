// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Runs suspending commands one at a time, each to its end before the next one starts, in the order
 * [submit] was called (final review I1). The filter's on and off are settings writes followed by a start
 * request; with one queue for the screens, the notification actions and «VPN siempre activa», the writes
 * land in the order the requests were made, so the last request always wins. A command that throws is
 * logged and the queue goes on, whatever it throws.
 *
 * Nothing may hang (decision 3): a command that has not ended [limitMs] after it started is
 * cancelled and abandoned, and the next one starts. Each command runs in a coroutine of its own in the
 * queue's scope, not inside the consumer, so the queue moves on even when the command sits in a call that
 * ignores cancellation (a binder call, blocking I/O); that call keeps its thread until it returns, and
 * whatever the command does after it is dropped at its next suspension point. Against such a blocking call
 * the limit holds only if the scope's dispatcher has more than one thread: on a single thread the blocked
 * call also holds the consumer's timer, and the queue waits for it (production uses `Dispatchers.IO`).
 * [limitMs] must be positive: a zero or negative limit would abandon every command at once.
 */
class SerialCommands(
    private val scope: CoroutineScope,
    private val limitMs: Long = FILTER_COMMAND_LIMIT_MS,
) {
    // A command the channel hands to the consumer is out of the channel before the consumer runs; if the
    // scope ends in between, the consumer resumes cancelled and the command is dropped, so the drain below
    // never sees it. The channel reports every such command here. The other completers: the consumer for the
    // command it took, the drain below for commands still buffered at close, and [submit] for a refused send.
    private val queue =
        Channel<Queued>(Channel.UNLIMITED) { it.done.end(false) }

    private class Queued(
        val command: suspend () -> Unit,
        val limitMs: Long,
        val done: CompletableJob,
    )

    init {
        require(limitMs > 0) { "command limit must be positive: $limitMs ms" }
        val consumer =
            scope.launch {
                for (next in queue) {
                    var worker: Job? = null
                    try {
                        // A command already in the channel is taken without suspending, so without a
                        // cancellation check: once the scope ended, it must not start.
                        currentCoroutineContext().ensureActive()
                        worker = scope.launch { runContained(next.command) }
                        awaitWithinLimit(worker, next.limitMs)
                    } finally {
                        // From the command's own end, not from how the wait ended: a command that finished
                        // just as the scope ended still ran to its end.
                        next.done.end(ranToEnd = worker != null && worker.isCompleted && !worker.isCancelled)
                    }
                }
            }
        // The scope ended: nothing more runs, and nobody may wait for a command forever. A completion
        // handler, not a finally in the consumer: a coroutine cancelled before it first ran never runs its
        // body (seen in CI on Dispatchers.Default), but its handlers always run. Closing first makes every
        // later submit fail at once, so the drain below sees every command that got in.
        consumer.invokeOnCompletion {
            queue.close()
            var left = queue.tryReceive().getOrNull()
            while (left != null) {
                left.done.end(false)
                left = queue.tryReceive().getOrNull()
            }
        }
    }

    /**
     * Queues [command], which may run for [limitMs], and returns a job that always completes, so `join()` always
     * returns:
     * - normally once the command ran to its end, also when it threw (that is logged);
     * - cancelled ([Job.isCancelled]) when it did not: refused by a queue whose scope ended, dropped when the
     *   scope ended before it ran, interrupted by the scope ending while it ran, or abandoned at the limit.
     *
     * Rules for commands. A command does its settings write first and its platform calls after: an abandoned
     * command is then either still in its write (a later write waits behind it inside the store) or past it,
     * so the last request still wins. Never wait, inside a command, for a job of the same queue: it cannot
     * run before the waiting command ends, so the waiting command is abandoned at the limit. A completion
     * handler on the returned job runs on whichever thread ends the job (or at once in the caller, if it has
     * already ended); what it throws while the queue ends the job is logged and goes no further. Use plain
     * `invokeOnCompletion` handlers only, and never make the returned job the parent of another job: a
     * handler that runs while the job is cancelling and throws would leave it cancelling, never completed.
     */
    fun submit(
        limitMs: Long = this.limitMs,
        command: suspend () -> Unit,
    ): Job {
        val done = Job()
        if (queue.trySend(Queued(command, limitMs, done)).isFailure) done.end(false)
        return done
    }

    /**
     * Waits for the command's [worker], at most [limitMs] from the moment the consumer launched it, so the
     * wait for a thread of the dispatcher counts too (time spent behind earlier commands does not). A command
     * still running then is cancelled and not waited for (abandoned); so is one still running when the
     * queue's scope ends.
     */
    private suspend fun awaitWithinLimit(
        worker: Job,
        limitMs: Long,
    ) {
        try {
            val ended = withTimeoutOrNull(limitMs) { worker.join() } != null
            if (!ended && !worker.isCompleted) safeLog("filter command abandoned after $limitMs ms")
        } finally {
            if (!worker.isCompleted) worker.cancel()
        }
    }

    /**
     * Runs [command], containing anything it throws (re-review N1): an `Error` or a stray
     * [CancellationException] from one command must not end the queue, or every later on/off would be
     * dropped until the process dies; nor may it fail the scope. Only its own cancellation goes through.
     */
    @Suppress("TooGenericExceptionCaught") // one failed command must not stop the ones after it
    private suspend fun runContained(command: suspend () -> Unit) {
        try {
            command()
        } catch (e: Throwable) {
            currentCoroutineContext().ensureActive() // abandoned, or the queue's scope ended: stop here
            safeLog("filter command failed", e)
        }
    }
}

/**
 * Completes this job (normally if its command [ranToEnd], cancelled if not), containing whatever a caller's
 * completion handler throws (review M1): a handler must never end the consumer or stop the drain.
 */
@Suppress("TooGenericExceptionCaught") // a caller's handler may throw anything
private fun CompletableJob.end(ranToEnd: Boolean) {
    try {
        if (ranToEnd) complete() else cancel()
    } catch (e: Throwable) {
        safeLog("filter command completion handler failed", e)
    }
}
