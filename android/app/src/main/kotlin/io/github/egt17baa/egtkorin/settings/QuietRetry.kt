// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.settings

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
