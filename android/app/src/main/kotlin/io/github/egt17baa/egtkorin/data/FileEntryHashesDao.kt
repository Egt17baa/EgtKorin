// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction

/**
 * The entry hashes of the containers (version 6, decisions-7 §6.3, route S; see [FileEntryHashesEntity]). An abstract
 * class so the checked [storeComplete] and [hashesOf] are final and the raw queries stay protected.
 */
@Dao
abstract class FileEntryHashesDao {
    /**
     * Stores the entry hashes of the container at [path] whose content hashes to [sha256]. Call it only with the
     * **complete** list: the analysis reported every entry (no `result_limit`, no cut walk). Stored only while the
     * result row of [path] exists with that [sha256] and says its list is complete ([EntryHashes.storable]: complete,
     * or a declared limit alone), and only if every hash is a SHA-256
     * in hex and there are at most [EntryHashes.MAX_HASHES] distinct ones; an empty list is a container with no entry.
     * True if stored. A refusal also deletes any list stored for [path] before, so an old list never stands in for
     * this one.
     */
    @Transaction
    open suspend fun storeComplete(
        path: String,
        sha256: String,
        entryHashes: Collection<String>,
    ): Boolean {
        val packed = EntryHashes.pack(entryHashes)
        if (packed == null || rowOf(path, sha256)?.let(EntryHashes::storable) != true) {
            delete(path)
            return false
        }
        insert(FileEntryHashesEntity(path, sha256, packed.size / EntryHashes.HASH_BYTES, packed))
        return true
    }

    /**
     * Writes [row] (replacing the path's row, which drops any list stored for it) and, in the same transaction, stores
     * [entryHashes] for it as [storeComplete] does; null stores none. The only way the file scan queue writes a row
     * (lane D step 0, concern 1): a row is never left with a list of another analysis. True if a list was stored.
     */
    @Transaction
    open suspend fun writeRow(
        row: FileScanResultEntity,
        entryHashes: Collection<String>?,
    ): Boolean {
        upsertRow(row)
        val sha = row.sha256
        return if (entryHashes != null && sha != null) storeComplete(row.path, sha, entryHashes) else false
    }

    /**
     * The stored entry hashes of [path] for the content [sha256] (32 bytes each, sorted, distinct; empty for a
     * container with no entry), or null when there is none to use: never stored, stored for other content, the result
     * row no longer has [sha256], or the cell does not decode. Null means: read the file.
     */
    suspend fun hashesOf(
        path: String,
        sha256: String,
    ): List<ByteArray>? = packed(path, sha256)?.let(EntryHashes::unpack)

    /** Deletes the list of [path] (the result row stays). Unknown paths do nothing. */
    @Query("DELETE FROM file_entry_hashes WHERE path = :path")
    abstract suspend fun delete(path: String)

    /** How many containers have a list, and the bytes of all lists. */
    @Query(
        "SELECT COUNT(*) AS containers, COALESCE(SUM(LENGTH(hashes)), 0) AS bytes FROM file_entry_hashes",
    )
    abstract suspend fun usage(): EntryHashesUsage

    @Query(
        "SELECT e.hashes FROM file_entry_hashes e JOIN file_scan_results f ON f.path = e.path " +
            "WHERE e.path = :path AND e.sha256 = :sha256 AND f.sha256 = :sha256",
    )
    protected abstract suspend fun packed(
        path: String,
        sha256: String,
    ): ByteArray?

    @Query("SELECT * FROM file_scan_results WHERE path = :path AND sha256 = :sha256")
    protected abstract suspend fun rowOf(
        path: String,
        sha256: String,
    ): FileScanResultEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    protected abstract suspend fun insert(e: FileEntryHashesEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    protected abstract suspend fun upsertRow(r: FileScanResultEntity)
}
