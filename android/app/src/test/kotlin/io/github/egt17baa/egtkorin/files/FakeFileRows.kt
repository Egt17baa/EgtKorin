// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.data.EntryHashes
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.LargeFileProgressEntity

/**
 * [FileRows] over [FakeFileScanDao] with the rules of the Room table (`FileEntryHashesDao.writeRow`): a write of the
 * row drops its old list (the foreign key's cascade), the new list is kept only for a row whose list is complete
 * ([EntryHashes.storable]) and within [EntryHashes.most], and it reads back only while the row has that hash.
 */
class FakeFileRows(
    private val results: FakeFileScanDao,
) : FileRows {
    /** path → (the content's hash, the packed list). */
    val lists = mutableMapOf<String, Pair<String, ByteArray>>()

    override suspend fun write(
        row: FileScanResultEntity,
        entries: Collection<String>?,
        progress: LargeFileProgressEntity?,
    ) {
        lists.remove(row.path)
        places.remove(row.path)
        results.upsert(row)
        if (progress != null) places[row.path] = progress
        val sha = row.sha256 ?: return
        val packed = entries?.let { EntryHashes.pack(it, EntryHashes.most(row)) } ?: return
        if (EntryHashes.storable(row)) lists[row.path] = sha to packed
    }

    /** path → where a large file is. */
    val places = mutableMapOf<String, LargeFileProgressEntity>()

    override suspend fun progressOf(path: String) = places[path]?.takeIf { path in results.rows.value }

    override suspend fun setProgress(
        was: LargeFileProgressEntity,
        now: LargeFileProgressEntity,
    ): Boolean {
        if (progressOf(was.path) != was) return false
        places[now.path] = now
        return true
    }

    override suspend fun halfRead(): List<String> =
        places.values
            .filter { it.path in results.rows.value }
            .sortedWith(compareByDescending<LargeFileProgressEntity> { it.spentMs }.thenBy { it.path })
            .map { it.path }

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
