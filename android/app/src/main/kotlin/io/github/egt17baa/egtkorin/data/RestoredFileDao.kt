// SPDX-License-Identifier: Apache-2.0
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
}
