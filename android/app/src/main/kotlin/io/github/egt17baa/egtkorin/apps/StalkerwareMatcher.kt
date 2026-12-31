// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.IOException

/**
 * Matches hashes with the installed `stalkerware` list, for apps and files alike: one for the whole process, with at
 * most one scan context, of the few the engine allows. [engine] opens it with that list; [listAt] is the list's date,
 * null without one.
 *
 * The context is opened by the first comparison and kept while [listAt] stays the same. [release] closes it: at the
 * end of every pass and when the list changes. The malware list goes first: its engines open their contexts inside
 * [givingWay].
 */
class StalkerwareMatcher(
    private val engine: ScanEngine,
    private val listAt: () -> Long?,
) {
    /** What one comparison said: for each hash given, whether it is in the list ([known]), and that list's date. */
    class Answer(
        val listAt: Long,
        val known: List<Boolean>,
    )

    private class Open(
        val listAt: Long,
        val session: ScanSession,
    )

    /**
     * Held for a whole comparison and while the malware list opens ([givingWay]). The file engine asks for it with its
     * own lock held, so the order is always that one first and this one after: nothing under this lock may call the
     * file engine or the scan queues, or the two would wait for each other. Never asked for on the main thread: it may
     * wait for a whole list to load.
     */
    private val lock = Any()
    private var open: Open? = null

    /**
     * Whether each of [hex] (SHA-256, lowercase hex) is in the list, in order. Null when they were not compared: no
     * list, a context refused, an engine that failed or answered another number of hashes, a value that is not a
     * SHA-256, or nothing to compare. Never «not in the list» for a hash that was not looked up; the next call tries
     * again. Throws nothing but cancellation.
     *
     * The date is read before the context is opened: a list that changes in between leaves the older one, which only
     * costs one more comparison.
     */
    suspend fun match(hex: List<String>): Answer? {
        if (hex.isEmpty() || !hex.all(SHA256_HEX::matches)) return null
        val hashes = hex.map { it.hexToByteArray() }
        return withContext(Dispatchers.IO) {
            val context = currentCoroutineContext()
            synchronized(lock) {
                // Cancelled while it waited: the context, which others use, stays as it is.
                context.ensureActive()
                answer(hashes) { context.ensureActive() }
            }
        }
    }

    /** The date of the list installed now; null without one, or if it cannot be read. */
    @Suppress("TooGenericExceptionCaught") // Not known is «no list»: nothing is compared, and nothing is said of it.
    fun installedAt(): Long? =
        try {
            listAt()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("second list: date unreadable", e)
            null
        }

    /** Closes the context, if there is one, once a comparison in progress ends. Blocks meanwhile; never throws. */
    fun release() {
        synchronized(lock) { closeLocked() }
    }

    /**
     * Runs [open], which opens a context with the malware list, with this one's closed and no comparison going on: none
     * can take the place left free before [open] has it. Blocks while a comparison ends, never on the main thread. The
     * caller may hold the file engine's lock; [open] takes no lock that somebody may hold while waiting for this one.
     */
    fun <T> givingWay(open: () -> T): T =
        synchronized(lock) {
            closeLocked()
            open()
        }

    /** The comparison, with [lock] held. Whatever stops it closes the context: the next one starts afresh. */
    @Suppress("TooGenericExceptionCaught") // Any failure is «not compared»; cancellation is rethrown.
    private fun answer(
        hashes: List<ByteArray>,
        ensureActive: () -> Unit,
    ): Answer? {
        var answer: Answer? = null
        try {
            val held = current()
            if (held != null) {
                val known = held.session.match(hashes)
                if (known.size != hashes.size) throw IOException("match result size")
                ensureActive()
                answer = Answer(held.listAt, known.toList())
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("second list: hashes not compared", e)
        } catch (e: LinkageError) {
            safeLog("second list: engine not linked", e)
        } finally {
            if (answer == null) closeLocked()
        }
        return answer
    }

    /** The context for the list of now, opened if needed; null without a list. */
    private fun current(): Open? {
        val at = listAt()
        val held = open?.takeIf { it.listAt == at }
        if (held != null || at == null) return held
        closeLocked()
        return Open(at, engine.open()).also { open = it }
    }

    private fun closeLocked() {
        val held = open
        open = null
        held?.session?.close()
    }

    private companion object {
        val SHA256_HEX = Regex("[0-9a-f]{64}")
    }
}
