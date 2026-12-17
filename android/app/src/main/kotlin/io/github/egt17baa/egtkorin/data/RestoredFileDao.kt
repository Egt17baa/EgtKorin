// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface RestoredFileDao {
    @Query("SELECT * FROM restored_files WHERE path = :path")
    suspend fun get(path: String): RestoredFileEntity?

    /** Records a restore; restoring to the same path again replaces the stored hash and date. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun put(e: RestoredFileEntity)

    @Query("DELETE FROM restored_files WHERE path = :path")
    suspend fun delete(path: String)

    /** Forgets the restores of [paths] (files whose absence was established, audit M1) and no other. */
    @Query("DELETE FROM restored_files WHERE path IN (:paths)")
    suspend fun delete(paths: List<String>)
}
