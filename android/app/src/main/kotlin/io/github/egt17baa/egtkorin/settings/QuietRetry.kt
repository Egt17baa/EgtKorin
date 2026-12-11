// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.settings

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.retryWhen
import java.io.IOException

/**
 * Restarts the flow after an [IOException], waiting [delayMs] of the attempt number (0, 1, ...) first,
 * and emits nothing for the failure itself: collectors only ever see real values. Any other exception
 * ends the flow.
 */
internal fun <T> Flow<T>.retryQuietly(delayMs: (Long) -> Long): Flow<T> =
    retryWhen { cause, attempt ->
        if (cause !is IOException) return@retryWhen false
        delay(delayMs(attempt))
        true
    }

private const val RETRY_FIRST_MS = 1_000L
private const val RETRY_MAX_MS = 60_000L
private const val RETRY_MAX_SHIFT = 6L

/** Retries for ever after [onFailure], waiting 1 s, 2 s, 4 s... up to 60 s; cancellation is never retried. */
internal fun <T> Flow<T>.retryWithBackoff(onFailure: (Throwable) -> Unit): Flow<T> =
    retryWhen { e, attempt ->
        if (e is CancellationException) throw e
        onFailure(e)
        delay(minOf(RETRY_MAX_MS, RETRY_FIRST_MS shl minOf(attempt, RETRY_MAX_SHIFT).toInt()))
        true
    }
