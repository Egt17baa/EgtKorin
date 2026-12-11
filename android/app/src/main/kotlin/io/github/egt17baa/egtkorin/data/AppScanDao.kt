// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface AppScanDao {
    @Query("SELECT * FROM app_scan_results ORDER BY label COLLATE NOCASE, packageName")
    fun observeAll(): Flow<List<AppScanResultEntity>>

    @Query("SELECT * FROM app_scan_results WHERE packageName = :packageName")
    fun observe(packageName: String): Flow<AppScanResultEntity?>

    @Query("SELECT * FROM app_scan_results WHERE packageName = :packageName")
    suspend fun get(packageName: String): AppScanResultEntity?

    @Query("SELECT * FROM app_scan_results")
    suspend fun all(): List<AppScanResultEntity>

    /** Inserts or replaces the row of [r]'s package. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(r: AppScanResultEntity)

    /** Deletes the rows of [packageNames] and no other. */
    @Query("DELETE FROM app_scan_results WHERE packageName IN (:packageNames)")
    suspend fun delete(packageNames: List<String>)

    /** Records what was posted for [packageName] (null: nothing); no other column and no other row changes. */
    @Query("UPDATE app_scan_results SET alertedKind = :kind WHERE packageName = :packageName")
    suspend fun setAlerted(
        packageName: String,
        kind: String?,
    )
}
