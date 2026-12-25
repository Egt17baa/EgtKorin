// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.system.ErrnoException
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.files.QuarantineFsException
import java.util.Collections
import java.util.IdentityHashMap

/**
 * Logs a warning; never throws (`android.util.Log` is a throwing stub in plain JVM unit tests). The only door by which
 * a throwable reaches the device's log (`scripts/test_log_without_exception_text.py`): of [e], its causes and its
 * suppressed ones it writes their classes, a number or a constant of ours and the lines of their stacks, never their
 * text, which may hold a path, a file's name or what another app wrote (that of a `java.nio.file` exception is the
 * whole path). [message] is the caller's own words, with none of those in it.
 */
internal fun safeLog(
    message: String,
    e: Throwable? = null,
) {
    try {
        android.util.Log.w("EgtKorin", message, e?.let { Unworded.of(it, seen()) })
    } catch (_: RuntimeException) {
        // Nothing else to do: logging must never be the thing that fails.
    }
}

/** What is logged in the place of a throwable: [kind] and its stack, without its text. */
private class Unworded(
    private val kind: String,
    cause: Throwable?,
) : Throwable(null, cause) {
    /** Its own stack says nothing: it is given the other's. */
    override fun fillInStackTrace(): Throwable = this

    override fun toString(): String = kind

    companion object {
        /** Each one once, and [MAX_THROWABLES] at most in all: a chain of causes may have no end. */
        fun of(
            e: Throwable,
            seen: MutableSet<Throwable>,
        ): Unworded? {
            if (seen.size >= MAX_THROWABLES || !seen.add(e)) return null
            val unworded = Unworded(kindOf(e), e.cause?.let { of(it, seen) })
            unworded.stackTrace = e.stackTrace
            e.suppressed.forEach { s -> of(s, seen)?.let(unworded::addSuppressed) }
            return unworded
        }
    }
}

private fun seen(): MutableSet<Throwable> = Collections.newSetFromMap(IdentityHashMap())

private fun kindOf(e: Throwable): String {
    val known =
        when (e) {
            is ErrnoException -> "errno ${e.errno}"
            is QuarantineFsException -> e.failure.name
            is KorinException -> e.kind.name
            else -> null
        }
    return e.javaClass.name + known?.let { "($it)" }.orEmpty()
}

private const val MAX_THROWABLES = 16
