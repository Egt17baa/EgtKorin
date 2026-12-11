// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface QuarantineDao {
    /** Newest first. */
    @Query("SELECT * FROM quarantine ORDER BY addedMs DESC, id")
    fun observeAll(): Flow<List<QuarantineEntity>>

    @Query("SELECT * FROM quarantine WHERE id = :id")
    suspend fun get(id: String): QuarantineEntity?

    /** The rows whose stored state is one of [states]. A state this version does not know matches none. */
    @Query("SELECT * FROM quarantine WHERE state IN (:states)")
    suspend fun inState(states: List<QuarantineState>): List<QuarantineEntity>

    /** Inserts or replaces the row of [e]'s id. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(e: QuarantineEntity)

    @Query("DELETE FROM quarantine WHERE id = :id")
    suspend fun delete(id: String)

    /** Records what was posted for [id] (null: nothing); no other column and no other row changes. */
    @Query("UPDATE quarantine SET alertedKind = :kind WHERE id = :id")
    suspend fun setAlerted(
        id: String,
        kind: String?,
    )
}
