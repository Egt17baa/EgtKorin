// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * What [work] gives, which is left at once when [allowed], asked every [watchMs], says no or the caller is cancelled:
 * null, or the cancellation, once [left] is done.
 */
internal suspend fun <T : Any> whileAllowed(
    allowed: () -> Boolean,
    watchMs: Long,
    left: suspend () -> Unit = {},
    work: suspend () -> T,
): T? =
    try {
        coroutineScope {
            val reading = async { work() }
            val watch =
                launch {
                    do delay(watchMs) while (allowed())
                    reading.cancel()
                }
            try {
                reading.await()
            } finally {
                watch.cancel()
            }
        }
    } catch (e: CancellationException) {
        withContext(NonCancellable) { left() }
        if (!currentCoroutineContext().isActive) throw e
        // Only the reading, and not the caller.
        null
    }
