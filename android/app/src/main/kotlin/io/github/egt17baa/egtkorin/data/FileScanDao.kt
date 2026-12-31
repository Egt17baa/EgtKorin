// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
@Suppress("TooManyFunctions") // One query per question the file module asks of its rows.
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
     * prefix is a range of the primary key (`d/` ≤ path < `d0`, `0` being the character after `/`), so the query uses
     * its index and never `LIKE`: `_` and `%` in a folder name are plain characters. The comparison keeps case
     * (`a_b/` never finds `A_B/`) although shared storage and SD cards are case-insensitive: a path written in
     * another case is only missed here, which is safe for this query's callers (Task 4 review M1): a row not listed is
     * never forgotten, it is only looked at again.
     */
    @Query(
        "SELECT * FROM file_scan_results " +
            "WHERE path >= rtrim(:dir, '/') || '/' AND path < rtrim(:dir, '/') || '0'",
    )
    suspend fun under(dir: String): List<FileScanResultEntity>

    /**
     * The rows with a hash that were not compared with the `hashes` list of [at] (`generated_at`): compared with
     * another list, or with none. A new list is matched with them (Task 16 review C1).
     */
    @Query(
        "SELECT * FROM file_scan_results WHERE sha256 IS NOT NULL " +
            "AND (hashesListAtUnix IS NULL OR hashesListAtUnix != :at)",
    )
    suspend fun notComparedWith(at: Long): List<FileScanResultEntity>

    /**
     * The rows with no match analysed by another analyzer version than [version]: those of them
     * that would back a positive bring the full pass forward. A row with no analyzer (-1) is listed too.
     */
    @Query("SELECT * FROM file_scan_results WHERE verdict = 'NO_MATCH' AND analyzerVersion != :version")
    suspend fun noMatchOfOtherVersion(version: Int): List<FileScanResultEntity>

    /**
     * Records that [path]'s stored hash [sha256] was compared with the list of [at] and is not in it; only while the
     * row still has that hash. No other column (the mark included) and no other row changes.
     */
    @Query("UPDATE file_scan_results SET hashesListAtUnix = :at WHERE path = :path AND sha256 = :sha256")
    suspend fun setHashesListAt(
        path: String,
        sha256: String,
        at: Long,
    )

    /** [setHashesListAt] for each path and hash of [compared], in one write to the disk. */
    @Transaction
    suspend fun setHashesListAt(
        compared: List<Pair<String, String>>,
        at: Long,
    ) = compared.forEach { (path, sha256) -> setHashesListAt(path, sha256, at) }

    /**
     * The rows with a hash not compared with the stalkerware list of [at], or not wholly ([notComparedWith], of the
     * other list).
     */
    @Query(
        "SELECT * FROM file_scan_results WHERE sha256 IS NOT NULL " +
            "AND (stalkerwareListAtUnix IS NULL OR stalkerwareListAtUnix != :at)",
    )
    suspend fun notComparedWithStalkerware(at: Long): List<FileScanResultEntity>

    /** As [setHashesListAt], of the stalkerware list. */
    @Query("UPDATE file_scan_results SET stalkerwareListAtUnix = :at WHERE path = :path AND sha256 = :sha256")
    suspend fun setStalkerwareListAt(
        path: String,
        sha256: String,
        at: Long,
    )

    /** [setStalkerwareListAt] for each path and hash of [compared], in one write to the disk. */
    @Transaction
    suspend fun setStalkerwareListAt(
        compared: List<Pair<String, String>>,
        at: Long,
    ) = compared.forEach { (path, sha256) -> setStalkerwareListAt(path, sha256, at) }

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
