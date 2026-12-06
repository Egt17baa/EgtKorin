// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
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

    /** Deletes the events strictly older than [cutoffMs] and returns how many went. */
    @Query("DELETE FROM block_events WHERE timeMs < :cutoffMs")
    suspend fun deleteOlderThan(cutoffMs: Long): Int
}
