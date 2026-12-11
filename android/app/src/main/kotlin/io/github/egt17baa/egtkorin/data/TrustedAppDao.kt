// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface TrustedAppDao {
    @Query("SELECT * FROM trusted_apps ORDER BY packageName")
    fun observeAll(): Flow<List<TrustedAppEntity>>

    @Query("SELECT * FROM trusted_apps WHERE packageName = :packageName")
    suspend fun get(packageName: String): TrustedAppEntity?

    /** Trusts the app; trusting it again replaces the stored certificate and date. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun trust(e: TrustedAppEntity)

    @Query("DELETE FROM trusted_apps WHERE packageName = :packageName")
    suspend fun untrust(packageName: String)
}
