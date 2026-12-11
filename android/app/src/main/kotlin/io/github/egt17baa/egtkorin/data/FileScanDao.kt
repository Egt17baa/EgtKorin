// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface FileScanDao {
    @Query("SELECT * FROM file_scan_results ORDER BY path")
    fun observeAll(): Flow<List<FileScanResultEntity>>

    @Query("SELECT * FROM file_scan_results WHERE path = :path")
    fun observe(path: String): Flow<FileScanResultEntity?>

    @Query("SELECT * FROM file_scan_results WHERE path = :path")
    suspend fun get(path: String): FileScanResultEntity?

    @Query("SELECT * FROM file_scan_results")
    suspend fun all(): List<FileScanResultEntity>

    /**
     * The rows under [dir] at any depth (`dir/…`; a trailing `/` on [dir] is ignored, so `/` is every row). The
     * prefix is compared as text, not with `LIKE`: `_` and `%` in a folder name are plain characters, and the
     * comparison keeps case (`a_b/` never finds `aXb/` nor `A_B/`).
     */
    @Query(
        "SELECT * FROM file_scan_results " +
            "WHERE substr(path, 1, length(rtrim(:dir, '/')) + 1) = rtrim(:dir, '/') || '/'",
    )
    suspend fun under(dir: String): List<FileScanResultEntity>

    /** Inserts or replaces the row of [r]'s path. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(r: FileScanResultEntity)

    /** Deletes the rows of [paths] and no other. */
    @Query("DELETE FROM file_scan_results WHERE path IN (:paths)")
    suspend fun delete(paths: List<String>)

    /** Records what was posted for [path] (null: nothing); no other column and no other row changes. */
    @Query("UPDATE file_scan_results SET alertedKind = :kind WHERE path = :path")
    suspend fun setAlerted(
        path: String,
        kind: String?,
    )
}
