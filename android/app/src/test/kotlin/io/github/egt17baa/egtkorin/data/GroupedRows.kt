// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import io.github.egt17baa.egtkorin.ui.files.StorageRootsNow
import io.github.egt17baa.egtkorin.ui.files.StoredFiles
import io.github.egt17baa.egtkorin.ui.files.fileRow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach

/** The groups of [rows] told in Kotlin, as the database tells them ([FileRowGroup.countedUnder]). */
internal fun groupsOf(
    rows: Collection<FileScanResultEntity>,
    roots: List<String>?,
): List<FileRowGroup> =
    rows.groupBy(::groupKey).map { (key, of) ->
        val here = of.filter { r -> roots == null || roots.any { under(r.path, it) } }
        key.copy(total = of.size, here = here.size, hereHashed = here.any { it.sha256 != null })
    }

/** The rows of [rows] with those columns, by path. */
internal fun rowsIn(
    rows: Collection<FileScanResultEntity>,
    cells: FileRowGroup.Cells,
    analyzerVersion: Int,
    hashesListAtUnix: Long?,
): List<FileScanResultEntity> =
    rows
        .filter { r ->
            cellsOf(r) == cells && r.analyzerVersion == analyzerVersion && r.hashesListAtUnix == hashesListAtUnix
        }.sortedBy { it.path }

internal fun under(
    path: String,
    root: String,
): Boolean = path == root || path.startsWith(root.trimEnd('/') + "/")

private fun groupKey(row: FileScanResultEntity) =
    FileRowGroup(
        verdict = row.verdict,
        status = row.status,
        issues = row.issues,
        apkReasons = row.apkReasons,
        analyzerVersion = row.analyzerVersion,
        hashesListAtUnix = row.hashesListAtUnix,
        cells = cellsOf(row),
        total = 0,
        here = 0,
        hereHashed = false,
    )

/** Any text that tells the cells apart: there is no database behind. */
private fun cellsOf(row: FileScanResultEntity): FileRowGroup.Cells {
    val (issues, reasons) = row.issues.toString() to row.apkReasons.toString()
    return FileRowGroup.Cells(row.verdict.name, row.status.name, issues, reasons)
}

/** [rows] as the module's state reads them. */
internal fun groupsFrom(rows: Flow<List<FileScanResultEntity>>): (StorageRootsNow?) -> Flow<List<FileRowGroup>> =
    { volumes -> rows.map { groupsOf(it, volumes?.roots) } }

/** [rows] as the list of results reads them. */
internal fun storedFiles(rows: Flow<List<FileScanResultEntity>>): StoredFiles {
    var last = emptyList<FileScanResultEntity>()
    return StoredFiles(rows.onEach { last = it }.map { groupsOf(it, null) }, { groupsOf(last, null) }) { group ->
        rowsIn(last, group.cells, group.analyzerVersion, group.hashesListAtUnix).map(::fileRow)
    }
}
