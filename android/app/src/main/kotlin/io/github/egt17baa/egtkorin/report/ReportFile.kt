// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.Os
import io.github.egt17baa.egtkorin.files.BoundedCalls
import io.github.egt17baa.egtkorin.files.ForeignProviders
import io.github.egt17baa.egtkorin.files.syncOrPipe
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import java.io.FileOutputStream
import java.security.MessageDigest

/** How the save of a report ended. */
sealed interface Saved {
    /** Written and read back the same: [sha256] is that of the file, in lowercase hex. */
    data class Done(
        val sha256: String,
    ) : Saved

    /** Not saved; [leftBehind]: a file, empty, cut or whole, may be where the person chose. */
    data class Failed(
        val leftBehind: Boolean,
    ) : Saved
}

/**
 * Saves a report in the document that the person has just chosen, and nowhere else: no copy and no note of it stays in
 * EgtKorin. The document is another app's: every call goes through [providers], on the threads of [calls] and at most
 * [budgetMs] each.
 *
 * Only an empty document is written into, and only that one may be deleted: the picker lets the person choose a file
 * that they already had.
 */
class ReportFile(
    private val providers: ForeignProviders,
    private val calls: BoundedCalls = BoundedCalls(CALL_THREADS, "egtkorin-report"),
    private val budgetMs: Long = CALL_BUDGET_MS,
) {
    /** Once it begins it goes on to its end although the caller goes away: a report is not left half written. */
    suspend fun save(
        uri: Uri,
        bytes: ByteArray,
    ): Saved =
        withContext(NonCancellable) {
            // A write that nobody waits for any more may still change it once it was read back.
            val size = if (providers.inside(uri)) null else asked("size unread") { sizeOf(uri, it) }
            when {
                size != 0L -> {
                    Saved.Failed(leftBehind = size == null)
                }

                asked("not saved") { signal -> writtenWhole(uri, bytes, signal) } == true -> {
                    Saved.Done(MessageDigest.getInstance("SHA-256").digest(bytes).toHex())
                }

                else -> {
                    Saved.Failed(leftBehind = !deleted(uri))
                }
            }
        }

    /** The size that the provider gives the document; null if it gives none. */
    private fun sizeOf(
        uri: Uri,
        signal: CancellationSignal,
    ): Long? =
        providers.look(uri, arrayOf(OpenableColumns.SIZE), signal) { c ->
            val i = c.getColumnIndex(OpenableColumns.SIZE)
            if (i >= 0 && c.moveToFirst() && !c.isNull(i)) c.getLong(i) else null
        }

    /** Writes all, closes it (a provider may commit only then), and reads it again: true if it holds [bytes]. */
    private fun writtenWhole(
        uri: Uri,
        bytes: ByteArray,
        signal: CancellationSignal,
    ): Boolean {
        providers.write(uri, signal) { document ->
            // Not closed: it does not own the descriptor, and the door closes it.
            FileOutputStream(document.fileDescriptor).write(bytes)
            syncOrPipe { Os.fsync(document.fileDescriptor) }
        }
        // One byte more than it should have: longer is not the same either.
        val input = ParcelFileDescriptor.AutoCloseInputStream(providers.open(uri, signal))
        return input.use { it.readNBytes(bytes.size + 1) }.contentEquals(bytes)
    }

    /** Whether its provider answered that it is deleted. It is not asked while a write is still inside. */
    private suspend fun deleted(uri: Uri): Boolean {
        if (providers.inside(uri)) return false
        return asked("not deleted") { providers.delete(uri, it) } == true
    }

    /** [work] on a thread of [calls]; null, and logged as [failure], if it threw or did not answer in time. */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything.
    private suspend fun <T> asked(
        failure: String,
        work: (CancellationSignal) -> T?,
    ): T? =
        try {
            calls.call(budgetMs, work = work)
        } catch (e: Exception) {
            safeLog("report: $failure", e)
            null
        }

    private companion object {
        const val CALL_THREADS = 2
        const val CALL_BUDGET_MS = 30_000L
    }
}
