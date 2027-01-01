// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Embedded
import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteQuery
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.transform

/**
 * The rows of `file_scan_results` that no rule about the whole table tells apart: the same verdict, status, issues,
 * APK reasons, analyzer version and hash list, as stored. Their number does not grow with the table, and the database
 * counts them; what each group means is decided by the same Kotlin rules as for one row, over its [sample].
 */
data class FileRowGroup(
    val verdict: FileVerdict,
    val status: FileStatus,
    val issues: List<String>,
    val apkReasons: List<String>,
    val analyzerVersion: Int,
    val hashesListAtUnix: Long?,
    @Embedded val cells: Cells,
    /** How many rows there are. */
    val total: Int,
    /** How many of them are under one of the roots asked for. */
    val here: Int,
    /** Whether one of those under the roots has a hash. */
    val hereHashed: Boolean,
) {
    /** The columns that are read as something else than what is stored: a name not known is read as another. */
    data class Cells(
        val verdictCell: String,
        val statusCell: String,
        val issuesCell: String,
        val apkReasonsCell: String,
    )

    /**
     * A row of the group as the app reads it. Only the group's own columns mean
     * anything in it: the others say nothing of any row.
     */
    fun sample(): FileScanResultEntity =
        FileScanResultEntity(
            path = "",
            size = 0,
            mtimeMs = 0,
            sha256 = null,
            verdict = verdict,
            status = status,
            findings = emptyList(),
            issues = issues,
            entries = 0,
            analyzerVersion = analyzerVersion,
            hashesListAtUnix = hashesListAtUnix,
            scannedAtMs = 0,
            moveFailure = null,
            alertedKind = null,
            apkReasons = apkReasons,
        )

    companion object {
        private const val TABLE = "file_scan_results"
        private const val COLUMNS = "verdict, status, issues, apkReasons, analyzerVersion, hashesListAtUnix"

        /**
         * Every group, and how much of it is under [roots] (null: everywhere). A root is a range of the path, never a
         * `LIKE`: the same answer as `path == root || path.startsWith("$root/")`.
         */
        fun countedUnder(roots: List<String>?): SupportSQLiteQuery {
            val args = mutableListOf<String>()

            fun here(path: String): String =
                when {
                    roots == null -> {
                        "1"
                    }

                    roots.isEmpty() -> {
                        "0"
                    }

                    else -> {
                        roots.joinToString(" OR ", "(", ")") { root ->
                            val base = root.trimEnd('/')
                            args += listOf(root, "$base/", "${base}0")
                            "$path = ? OR ($path >= ? AND $path < ?)"
                        }
                    }
                }
            val one =
                "SELECT 1 FROM $TABLE r WHERE r.verdict = g.verdict AND r.status = g.status " +
                    "AND r.issues = g.issues AND r.apkReasons = g.apkReasons " +
                    "AND r.analyzerVersion = g.analyzerVersion AND r.hashesListAtUnix IS g.hashesListAtUnix " +
                    "AND r.sha256 IS NOT NULL AND ${here("r.path")}"
            val groups =
                "SELECT $COLUMNS, COUNT(*) AS total, SUM(${here("path")}) AS here FROM $TABLE GROUP BY $COLUMNS"
            val cells =
                "g.verdict AS verdictCell, g.status AS statusCell, g.issues AS issuesCell, " +
                    "g.apkReasons AS apkReasonsCell"
            val sql = "SELECT g.*, $cells, (g.here > 0 AND EXISTS ($one)) AS hereHashed FROM ($groups) g"
            return SimpleSQLiteQuery(sql, args.toTypedArray())
        }
    }
}

/** How often a screen counts the table again while rows are written one after another. */
private const val COUNT_EVERY_MS = 1_000L

/**
 * [FileScanDao.observeGroups] for a screen: at once, and then at most once a second however many rows are written. The
 * last write is always counted.
 */
fun FileScanDao.groupsForScreen(roots: List<String>?): Flow<List<FileRowGroup>> = observeGroups(roots).spaced()

/** Nothing is asked of the flow for a while after each value: what changes meanwhile comes as one. */
internal fun <T> Flow<T>.spaced(): Flow<T> =
    transform {
        emit(it)
        delay(COUNT_EVERY_MS)
    }
