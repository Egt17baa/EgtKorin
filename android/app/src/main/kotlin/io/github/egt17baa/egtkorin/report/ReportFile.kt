// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.files.BoundedCalls
import io.github.egt17baa.egtkorin.files.ForeignProviders
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import java.io.FileDescriptor
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/** How the save of a report ended. */
sealed interface Saved {
    /** Written and read back the same: [sha256] is that of the file, in lowercase hex. */
    data class Done(
        val sha256: String,
    ) : Saved

    /**
     * Not saved, and nothing was written: the document had something in it, or nobody could tell. It may be a file that
     * the person already had: they are never told to delete it.
     */
    data object NotTouched : Saved

    /**
     * Not saved; [leftBehind]: a file, empty, cut or whole, may be where the person chose. False only when its provider
     * said that it is not there.
     */
    data class Failed(
        val leftBehind: Boolean,
    ) : Saved

    /** There was no report to save, or another one was going on: the document was not looked at. */
    data object NotMade : Saved

    /** The same, because the app is not installed any more. */
    data object AppGone : Saved
}

/**
 * Saves a report in the document that the person has just chosen, and nowhere else: no copy and no note of it stays in
 * EgtKorin, but for the last documents where one was left behind, in memory. The document is another app's: every call
 * goes through [providers], on the threads of [calls] and at most [budgetMs] each.
 *
 * The picker lets the person choose a file that they already had. So a document is written into only once it was read
 * and had not one byte, and it is deleted only if this very save opened it for writing and what it holds is a beginning
 * of the report. The log does not say that a report was asked for.
 *
 * One for the whole app: only the same one knows of its earlier saves.
 */
@Suppress("TooManyFunctions") // One per step of a save, and what is known of the earlier ones.
class ReportFile(
    private val providers: ForeignProviders,
    private val calls: BoundedCalls = BoundedCalls(CALL_THREADS, "egtkorin-document"),
    private val budgetMs: Long = CALL_BUDGET_MS,
    /** Sends to the disk what was written (a seam for the tests). */
    private val sync: (FileDescriptor) -> Unit = ::syncUnlessPipe,
) {
    /** The documents that a save writes in, reads back or takes back, once for each call that has not returned. */
    private val held = mutableListOf<String>()

    /** The last [LEFT_MAX] documents where a save that opened them may have left something, the oldest first. */
    private val left = LinkedHashSet<String>()

    /**
     * Once it begins it goes on to its end although the caller goes away: a report is not left half written. What it
     * answers is then lost, so **the caller must outlive the screen** (a scope of the app, never that of the screen):
     * nobody else can say later that a file was left behind.
     */
    suspend fun save(
        uri: Uri,
        bytes: ByteArray,
    ): Saved =
        withContext(NonCancellable) {
            val opened = AtomicBoolean()
            saved(uri, bytes, opened).also { remember(uri, it, opened.get()) }
        }

    private suspend fun saved(
        uri: Uri,
        bytes: ByteArray,
        opened: AtomicBoolean,
    ): Saved =
        when {
            // An earlier save may have written in it, or do it yet although nobody waits for it any more.
            isHeld(uri) -> {
                Saved.Failed(leftBehind = true)
            }

            // What it holds may be what an earlier save left.
            asked(@JvmSerializableLambda { isEmpty(uri, it) }) != true -> {
                notWritten(uri)
            }

            asked(
                @JvmSerializableLambda { signal -> holding(uri) { writtenWhole(uri, bytes, opened, signal) } },
            ) == true -> {
                Saved.Done(MessageDigest.getInstance("SHA-256").digest(bytes).toHex())
            }

            // Its write is still inside: whatever is there now may be something else in a moment.
            providers.inside(uri) -> {
                Saved.Failed(leftBehind = true)
            }

            else -> {
                asked(@JvmSerializableLambda { signal -> holding(uri) { takenBack(uri, bytes, opened.get(), signal) } })
                    ?: Saved.Failed(leftBehind = true)
            }
        }

    /** What is said of [uri], which this save did not open and is not empty: an earlier one may have left something. */
    private fun notWritten(uri: Uri): Saved {
        val isLeft = synchronized(left) { providers.document(uri) in left }
        return if (isLeft) Saved.Failed(leftBehind = true) else Saved.NotTouched
    }

    /** Puts [uri] in [left], or takes it out, after a save that ended as [saved] and had it open or not ([opened]). */
    private fun remember(
        uri: Uri,
        saved: Saved,
        opened: Boolean,
    ) = synchronized(left) {
        val document = providers.document(uri)
        val known = saved is Saved.Done || saved == Saved.Failed(leftBehind = false)
        if (known || opened) left -= document
        if (!known && opened) left += document
        if (left.size > LEFT_MAX) left -= left.first()
    }

    private fun isHeld(uri: Uri): Boolean {
        val document = providers.document(uri)
        return synchronized(held) { document in held } || providers.inside(uri)
    }

    /** Runs [step], which is [held] until it returns, on this very thread. */
    private inline fun <T> holding(
        uri: Uri,
        step: () -> T,
    ): T {
        val document = providers.document(uri)
        synchronized(held) { held += document }
        try {
            return step()
        } finally {
            synchronized(held) { held -= document }
        }
    }

    /** Whether the document has not one byte. The size it is given is believed only when it says that it has some. */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything.
    private fun isEmpty(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean {
        val size =
            try {
                sizeOf(uri, signal)
            } catch (e: Exception) {
                safeLog(NO_ANSWER, e)
                null
            }
        return (size == null || size <= 0) && beginning(uri, 1, signal).isEmpty()
    }

    /** The size that the provider gives the document; null if it gives none. */
    private fun sizeOf(
        uri: Uri,
        signal: CancellationSignal,
    ): Long? =
        providers.look(
            uri,
            arrayOf(OpenableColumns.SIZE),
            signal,
            read = @JvmSerializableLambda { c ->
                val i = c.getColumnIndex(OpenableColumns.SIZE)
                if (i >= 0 && c.moveToFirst() && !c.isNull(i)) c.getLong(i) else null
            },
        )

    /** The first bytes of the document, [max] at most. */
    private fun beginning(
        uri: Uri,
        max: Int,
        signal: CancellationSignal,
    ): ByteArray = ParcelFileDescriptor.AutoCloseInputStream(providers.open(uri, signal)).use { it.readNBytes(max) }

    /**
     * Writes all, closes it (a provider may commit only then), and reads it again: true if it holds [bytes]. [opened]
     * is set as soon as the document is open for writing, which may already have emptied it.
     */
    private fun writtenWhole(
        uri: Uri,
        bytes: ByteArray,
        opened: AtomicBoolean,
        signal: CancellationSignal,
    ): Boolean {
        providers.write(
            uri,
            signal,
            @JvmSerializableLambda { document ->
                opened.set(true)
                // The open may have taken longer than anybody waits: the person was told already that it is not saved.
                signal.throwIfCanceled()
                // Not closed: it does not own the descriptor, and the door closes it.
                FileOutputStream(document.fileDescriptor).write(bytes)
                sync(document.fileDescriptor)
            },
        )
        // One byte more than it should have: longer is not the same either.
        return beginning(uri, bytes.size + 1, signal).contentEquals(bytes)
    }

    /**
     * After a write that failed: deletes the document if this save opened it ([opened]) and it holds nothing or a
     * beginning of [bytes]. Whatever else it holds may be somebody's, and stays.
     */
    private fun takenBack(
        uri: Uri,
        bytes: ByteArray,
        opened: Boolean,
        signal: CancellationSignal,
    ): Saved {
        val there = beginning(uri, bytes.size + 1, signal)
        // It was empty and never open for writing: another, or an earlier save, has filled it meanwhile.
        if (!opened && there.isNotEmpty()) return notWritten(uri)
        val ours = opened && there.size <= bytes.size && there.contentEquals(bytes.copyOf(there.size))
        signal.throwIfCanceled()
        val gone = ours && providers.delete(uri, signal) && isGone(uri, signal)
        return Saved.Failed(leftBehind = !gone)
    }

    /**
     * Whether the document that its provider answered for is no longer there: only when it cannot be found. Any other
     * failure proves nothing, and is thrown: Android takes the permission away after a delete, done or not.
     */
    private fun isGone(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean =
        try {
            providers.open(uri, signal).close()
            false
        } catch (_: FileNotFoundException) {
            true
        }

    /**
     * [work] on a thread of [calls]; null if it threw (a provider may throw anything) or did not answer in time. Each
     * one, and what it gives to [providers] to run, is a class of this package ([JvmSerializableLambda]), never
     * serialised: failures are logged with their stack, where only the names of this package are left out.
     */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything.
    private suspend fun <T> asked(work: (CancellationSignal) -> T?): T? =
        try {
            calls.call(budgetMs, work = work)
        } catch (e: Exception) {
            safeLog(NO_ANSWER, e)
            null
        }

    private companion object {
        const val CALL_THREADS = 2

        /** What is logged of a document that a file is copied to: a line of another kind would say what was saved. */
        const val NO_ANSWER = "save as: document not looked at"
        const val LEFT_MAX = 16
        const val CALL_BUDGET_MS = 30_000L
    }
}

/** A pipe cannot be synced (`EINVAL`), and is let go. */
private fun syncUnlessPipe(descriptor: FileDescriptor) {
    try {
        Os.fsync(descriptor)
    } catch (e: ErrnoException) {
        if (e.errno != OsConstants.EINVAL) throw e
    }
}
