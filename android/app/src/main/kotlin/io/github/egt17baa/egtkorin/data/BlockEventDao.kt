// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow

/** How long block events are kept (spec Plan 4 §6.6): 7 days. */
const val BLOCK_EVENT_RETENTION_MS: Long = 7L * 24 * 60 * 60 * 1000

@Dao
interface BlockEventDao {
    @Insert
    suspend fun insertAll(e: List<BlockEventEntity>)

    /** The [limit] newest events, newest first. */
    @Query("SELECT * FROM block_events ORDER BY timeMs DESC, id DESC LIMIT :limit")
    fun recent(limit: Int): Flow<List<BlockEventEntity>>

    /**
     * Keeps the [keep] newest events (by id, the order they were stored in) and deletes the rest, oldest first; returns
     * how many went (general audit A-I5: the log has a row cap, not only an age limit).
     */
    @Query(
        "DELETE FROM block_events WHERE id <= " +
            "(SELECT id FROM block_events ORDER BY id DESC LIMIT 1 OFFSET :keep)",
    )
    suspend fun trimTo(keep: Int): Int

    /** Deletes the events strictly older than [cutoffMs] and returns how many went. */
    @Query("DELETE FROM block_events WHERE timeMs < :cutoffMs")
    suspend fun deleteOlderThan(cutoffMs: Long): Int

    /** Deletes the whole block log (the «Borrar registro» action) and returns how many events went. */
    @Query("DELETE FROM block_events")
    suspend fun deleteAll(): Int
}

/**
 * Deletes the events past [BLOCK_EVENT_RETENTION_MS]. Called once a day by [BlockLogWorker], at app start, by the daily
 * list update and by the filter, so the 7 days hold even when the filter is off and there is no network (CRY-010). A failure is passed to [log]
 * and gives null (cancellation is not swallowed).
 */
@Suppress("TooGenericExceptionCaught") // Database housekeeping must never crash a worker or the app start.
suspend fun BlockEventDao.purgeExpired(
    nowMs: Long,
    log: (String, Throwable?) -> Unit = ::safeLog,
): Int? =
    try {
        deleteOlderThan(nowMs - BLOCK_EVENT_RETENTION_MS)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("block log purge failed", e)
        null
    }
