// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.data.EntryHashes
import io.github.egt17baa.egtkorin.data.FileScanResultEntity

/**
 * [FileRows] over [FakeFileScanDao] with the rules of the Room table (`FileEntryHashesDao.writeRow`): a write of the
 * row drops its old list (the foreign key's cascade), the new list is kept only for a row whose list is complete
 * ([EntryHashes.storable]) and within [EntryHashes.MAX_HASHES], and it reads back only while the row has that hash.
 */
class FakeFileRows(
    private val results: FakeFileScanDao,
) : FileRows {
    /** path → (the content's hash, the packed list). */
    val lists = mutableMapOf<String, Pair<String, ByteArray>>()

    override suspend fun write(
        row: FileScanResultEntity,
        entries: Collection<String>?,
    ) {
        lists.remove(row.path)
        results.upsert(row)
        val sha = row.sha256 ?: return
        val packed = entries?.let(EntryHashes::pack) ?: return
        if (EntryHashes.storable(row)) lists[row.path] = sha to packed
    }

    override suspend fun entriesOf(
        path: String,
        sha256: String,
    ): List<ByteArray>? = storedFor(path, sha256)

    /** [entriesOf], outside a coroutine. */
    fun storedFor(
        path: String,
        sha256: String,
    ): List<ByteArray>? =
        lists[path]
            ?.takeIf { (sha, _) -> sha == sha256 && results.rows.value[path]?.sha256 == sha256 }
            ?.let { EntryHashes.unpack(it.second) }

    /** The bytes of every stored list. */
    fun bytes(): Long = lists.values.sumOf { it.second.size.toLong() }
}
