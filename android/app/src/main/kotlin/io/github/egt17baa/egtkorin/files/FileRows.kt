// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.data.FileEntryHashesDao
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.LargeFileProgressEntity

/**
 * Where the file scan queue writes a file's row and, for a container, the entry hashes of the analysis it holds
 * (route S), so a new list is matched with them without reading the file.
 */
interface FileRows {
    /**
     * Writes [row] and, in the same transaction, [entries] (the hex SHA-256 of every entry its analysis reported), kept
     * only when [row] says the list is complete (`EntryHashes.storable`); null keeps none. Any list stored for the path
     * before goes either way: a row never carries the list of another analysis. [progress]: where a large file that
     * waits for more pages is; without it the file waits for none.
     */
    suspend fun write(
        row: FileScanResultEntity,
        entries: Collection<String>?,
        progress: LargeFileProgressEntity? = null,
    )

    /** The entry hashes stored for [path] while its row has [sha256]; null: none (the file must be read). */
    suspend fun entriesOf(
        path: String,
        sha256: String,
    ): List<ByteArray>?

    /** Where the large file [path] is; null: it waits for no page. */
    suspend fun progressOf(path: String): LargeFileProgressEntity? = null

    /** Writes only where a large file is [now]; false, and nothing written: it is not where it [was] any more. */
    suspend fun setProgress(
        was: LargeFileProgressEntity,
        now: LargeFileProgressEntity,
    ): Boolean = false

    /** The large files that wait for a page, the ones already begun first. */
    suspend fun halfRead(): List<String> = emptyList()

    companion object {
        /** The rows and the entry hashes in Room ([FileEntryHashesDao.writeRow], one transaction). */
        fun of(entryHashes: FileEntryHashesDao): FileRows =
            object : FileRows {
                override suspend fun write(
                    row: FileScanResultEntity,
                    entries: Collection<String>?,
                    progress: LargeFileProgressEntity?,
                ) {
                    entryHashes.writeRow(row, entries, progress)
                }

                override suspend fun progressOf(path: String) = entryHashes.progressOf(path)

                override suspend fun setProgress(
                    was: LargeFileProgressEntity,
                    now: LargeFileProgressEntity,
                ) = entryHashes.setProgress(was, now)

                override suspend fun halfRead() = entryHashes.halfRead()

                override suspend fun entriesOf(
                    path: String,
                    sha256: String,
                ): List<ByteArray>? = entryHashes.hashesOf(path, sha256)
            }

        /** Rows only: no container is matched without a read (the behaviour before version 6). */
        fun rowsOnly(results: FileScanDao): FileRows =
            object : FileRows {
                override suspend fun write(
                    row: FileScanResultEntity,
                    entries: Collection<String>?,
                    progress: LargeFileProgressEntity?,
                ) = results.upsert(row)

                override suspend fun entriesOf(
                    path: String,
                    sha256: String,
                ): List<ByteArray>? = null
            }
    }
}
