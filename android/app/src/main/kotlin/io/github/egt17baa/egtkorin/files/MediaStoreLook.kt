// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.database.Cursor
import android.os.Bundle
import android.os.CancellationSignal
import android.provider.MediaStore
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.TimeoutCancellationException
import java.io.File

/**
 * What MediaStore and the watched folders say at a moment: two that are equal have nothing between them that either
 * tells. MediaStore moves the [generation] of a row when it is added, changed, renamed or moved, whatever the date of
 * its file; a row less is told by [rows], and a name less or more that it does not list by the date of its folder.
 */
data class MediaStoreMark(
    /** Of the volume: with another one, the generations say nothing of each other. */
    val version: String,
    /** The newest of the rows under the folders; 0: none. */
    val generation: Long,
    val rows: Int,
    /** When each folder last changed, by its path; null: it is not there, or cannot be read. */
    val folders: Map<String, Long?>,
)

/** Asks MediaStore for what it lists under [folders], there or not, with one query that lists no folder. */
class MediaStoreLook(
    private val providers: ForeignProviders,
    private val folders: () -> List<File>,
    private val changedAt: (File) -> Long? = { LookGate.folderMtime(it) },
    private val calls: BoundedCalls = BoundedCalls(1, "media-look"),
) {
    /**
     * The mark of now, with the dates of [watched] too; null: not known, as its volume may not be there or it took too
     * long. Throws whatever its provider does.
     */
    suspend fun mark(watched: List<File>): MediaStoreMark? =
        try {
            calls.call(BUDGET_MS) { signal -> ask(watched, signal) }
        } catch (e: TimeoutCancellationException) {
            safeLog("file watch: MediaStore did not answer", e)
            null
        }

    private fun ask(
        watched: List<File>,
        signal: CancellationSignal,
    ): MediaStoreMark? {
        val asked = folders()
        // The dates first: what comes after them is told by the next mark.
        val dates = (asked + watched).distinct().associate { it.path to changedAt(it) }
        val version = providers.volumeVersion(FILES, VOLUME) ?: return null
        val columns = arrayOf(MediaStore.MediaColumns.GENERATION_MODIFIED)
        return providers.look(FILES, columns, signal, under(asked)) { rows ->
            MediaStoreMark(version, newest(rows), rows.count, dates)
        }
    }

    private fun newest(rows: Cursor): Long {
        var newest = 0L
        while (rows.moveToNext()) newest = maxOf(newest, rows.getLong(0))
        return newest
    }

    /** The rows under [folders] at any depth, those not finished and those in the bin too. */
    private fun under(folders: List<File>): Bundle {
        val data = MediaStore.MediaColumns.DATA
        // A range of the path, never a `LIKE`: `0` is the character after `/`.
        val ranges = folders.joinToString(" OR ") { "($data >= ? AND $data < ?)" }
        val ends = folders.flatMap { listOf("${it.path}/", "${it.path}0") }
        return Bundle().apply {
            putString(ContentResolver.QUERY_ARG_SQL_SELECTION, ranges)
            putStringArray(ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS, ends.toTypedArray())
            putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_INCLUDE)
            putInt(MediaStore.QUERY_ARG_MATCH_TRASHED, MediaStore.MATCH_INCLUDE)
        }
    }

    private companion object {
        /** A walk waits for the answer at most this long. */
        const val BUDGET_MS = 2_000L
        const val VOLUME = MediaStore.VOLUME_EXTERNAL_PRIMARY
        val FILES by lazy { MediaStore.Files.getContentUri(VOLUME) }
    }
}
