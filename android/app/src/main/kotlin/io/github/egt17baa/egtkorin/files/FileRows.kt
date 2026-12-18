// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.data.FileEntryHashesDao
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity

/**
 * Where the file scan queue writes a file's row and, for a container, the entry hashes of the analysis it holds
 * (decisions-7 §6.3, route S), so a new list is matched with them without reading the file.
 */
interface FileRows {
    /**
     * Writes [row] and, in the same transaction, [entries] (the hex SHA-256 of every entry its analysis reported), kept
     * only when [row] says the list is complete (`EntryHashes.storable`); null keeps none. Any list stored for the path
     * before goes either way: a row never carries the list of another analysis.
     */
    suspend fun write(
        row: FileScanResultEntity,
        entries: Collection<String>?,
    )

    /** The entry hashes stored for [path] while its row has [sha256]; null: none (the file must be read). */
    suspend fun entriesOf(
        path: String,
        sha256: String,
    ): List<ByteArray>?

    companion object {
        /** The rows and the entry hashes in Room ([FileEntryHashesDao.writeRow], one transaction). */
        fun of(entryHashes: FileEntryHashesDao): FileRows =
            object : FileRows {
                override suspend fun write(
                    row: FileScanResultEntity,
                    entries: Collection<String>?,
                ) {
                    entryHashes.writeRow(row, entries)
                }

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
                ) = results.upsert(row)

                override suspend fun entriesOf(
                    path: String,
                    sha256: String,
                ): List<ByteArray>? = null
            }
    }
}
