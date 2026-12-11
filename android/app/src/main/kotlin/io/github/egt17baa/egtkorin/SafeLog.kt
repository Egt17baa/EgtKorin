// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

/**
 * Logs a warning; never throws (`android.util.Log` is a throwing stub in plain JVM unit tests). Messages may name a
 * package (an exception's text too), so this goes to logcat only, never to a persisted or shared log.
 */
internal fun safeLog(
    message: String,
    e: Throwable? = null,
) {
    try {
        android.util.Log.w("EgtKorin", message, e)
    } catch (_: RuntimeException) {
        // Nothing else to do: logging must never be the thing that fails.
    }
}
