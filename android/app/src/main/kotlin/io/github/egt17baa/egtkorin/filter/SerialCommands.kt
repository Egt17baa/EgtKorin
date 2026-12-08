// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch

/**
 * Runs suspending commands one at a time, each to its end before the next one starts, in the order
 * [submit] was called (final review I1). The filter's on and off are settings writes followed by a start
 * request; with one queue for the screens, the notification actions and «VPN siempre activa», the writes
 * land in the order the requests were made, so the last request always wins. A command that throws is
 * logged and the queue goes on, whatever it throws.
 */
class SerialCommands(
    scope: CoroutineScope,
) {
    // A command the channel hands to the consumer is out of the channel before the consumer runs; if the
    // scope ends in between, the consumer resumes cancelled and the command is dropped, so the drain below
    // never sees it. The channel reports every such command here, and its job completes all the same.
    private val queue =
        Channel<Pair<suspend () -> Unit, CompletableJob>>(Channel.UNLIMITED) { (_, done) -> done.complete() }

    init {
        val consumer =
            scope.launch {
                for ((command, done) in queue) {
                    try {
                        run(command)
                    } finally {
                        done.complete()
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
                left.second.complete()
                left = queue.tryReceive().getOrNull()
            }
        }
    }

    /** Queues [command]; the returned job completes once it has run (or failed, or can never run). */
    fun submit(command: suspend () -> Unit): Job {
        val done = Job()
        if (queue.trySend(command to done).isFailure) done.complete()
        return done
    }

    /**
     * Runs [command], containing anything it throws (re-review N1): an `Error` or a stray
     * [CancellationException] from one command must not end the single consumer, or every later on/off
     * would be dropped until the process dies. Only the queue's own cancellation goes through.
     */
    @Suppress("TooGenericExceptionCaught") // one failed command must not stop the ones after it
    private suspend fun run(command: suspend () -> Unit) {
        // A command already in the channel is taken without suspending, so without a cancellation check:
        // once the scope ended, it must not start.
        currentCoroutineContext().ensureActive()
        try {
            command()
        } catch (e: Throwable) {
            currentCoroutineContext().ensureActive() // the queue's scope ended: stop here
            safeLog("filter command failed", e)
        }
    }
}
