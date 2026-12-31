// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.TypeConverters
import androidx.room.Update
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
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

    /**
     * Writes the tracker step's result of [columns]' package: its trackers, tracker issues and status, and no other
     * column (Plan 5b: step 2 never changes the verdict, and never the alert mark). No row: nothing changes.
     */
    @Update(entity = AppScanResultEntity::class)
    suspend fun setTrackers(columns: AppTrackerColumns)

    /** Records what was posted for [packageName] (null: nothing); no other column and no other row changes. */
    @Query("UPDATE app_scan_results SET alertedKind = :kind WHERE packageName = :packageName")
    suspend fun setAlerted(
        packageName: String,
        kind: String?,
    )

    /**
     * Writes what the facts of [packageName] say of how far it can be used to watch, and no other column: neither the
     * verdict nor the alert mark. No row: nothing changes.
     */
    @Query(
        "UPDATE app_scan_results SET watchLevel = :level, watchState = :state, monitoringMark = :mark, " +
            "pairValues = :pairValues WHERE packageName = :packageName",
    )
    suspend fun setWatch(
        packageName: String,
        level: WatchLevel?,
        state: WatchState,
        mark: MonitoringMark?,
        @TypeConverters(PairValuesConverter::class) pairValues: List<String>?,
    )

    /**
     * Writes the comparison of [packageName] with the stalkerware list and the pair values it was made with, and no
     * other column. For a comparison that changes no alert. No row: nothing changes.
     */
    @Query(
        "UPDATE app_scan_results SET stalkerwareMatch = :match, stalkerwareListAtUnix = :listAt, " +
            "pairValues = :pairValues WHERE packageName = :packageName",
    )
    suspend fun setStalkerware(
        packageName: String,
        match: StalkerwareMatch?,
        listAt: Long?,
        @TypeConverters(PairValuesConverter::class) pairValues: List<String>?,
    )
}
