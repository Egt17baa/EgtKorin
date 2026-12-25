// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import io.github.egt17baa.egtkorin.files.QuarantineFsException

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

/**
 * As [safeLog], but of [e] and its causes it logs only their classes: for a failure whose text may hold a path, a
 * file's name or what another app wrote (a `java.nio.file` exception's text is the whole path).
 */
internal fun safeLogKind(
    message: String,
    e: Throwable,
) = safeLog("$message: " + generateSequence(e) { it.cause }.take(MAX_CAUSES).joinToString(" < ", transform = ::kindOf))

private fun kindOf(e: Throwable): String = e.javaClass.name + if (e is QuarantineFsException) "(${e.failure})" else ""

/** A chain of causes may have no end. */
private const val MAX_CAUSES = 8
