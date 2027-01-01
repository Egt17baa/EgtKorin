// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.RawQuery
import androidx.room.Transaction
import androidx.sqlite.db.SupportSQLiteQuery
import kotlinx.coroutines.flow.Flow

@Dao
@Suppress("TooManyFunctions") // One query per question the file module asks of its rows.
interface FileScanDao {
    /** Every row. Not for the app's own work: the table may hold hundreds of thousands ([observeGroups], [ofGroup]). */
    @Query("SELECT * FROM file_scan_results ORDER BY path")
    fun observeAll(): Flow<List<FileScanResultEntity>>

    @Query("SELECT * FROM file_scan_results WHERE path = :path")
    fun observe(path: String): Flow<FileScanResultEntity?>

    @Query("SELECT * FROM file_scan_results WHERE path = :path")
    suspend fun get(path: String): FileScanResultEntity?

    /** Every row, as [observeAll]. */
    @Query("SELECT * FROM file_scan_results")
    suspend fun all(): List<FileScanResultEntity>

    /** What [FileRowGroup.query] answers, again after each write. */
    @RawQuery(observedEntities = [FileScanResultEntity::class])
    fun observeGroups(query: SupportSQLiteQuery): Flow<List<FileRowGroup>>

    /** The whole table counted by groups, with how much of each is under [roots] (null: everywhere). */
    fun observeGroups(roots: List<String>?): Flow<List<FileRowGroup>> = observeGroups(FileRowGroup.countedUnder(roots))

    @RawQuery
    suspend fun groups(query: SupportSQLiteQuery): List<FileRowGroup>

    /** As [observeGroups], once and wherever the files are. */
    suspend fun groups(): List<FileRowGroup> = groups(FileRowGroup.countedUnder(null))

    /** The next [limit] rows of a group after the path [after], by path. */
    @Query(PAGE_OF_GROUP)
    @Suppress("LongParameterList") // The columns of the index, in its order.
    suspend fun pageOfGroup(
        verdict: String,
        status: String,
        issues: String,
        apkReasons: String,
        analyzerVersion: Int,
        hashesListAtUnix: Long?,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity>

    /** What [keep] makes of each row of [group] (null: nothing kept), reading a page of them at a time. */
    suspend fun <T : Any> ofGroup(
        group: FileRowGroup,
        keep: suspend (FileScanResultEntity) -> T?,
    ): List<T> {
        val kept = ArrayList<T>()
        var after = ""
        while (true) {
            val page =
                with(group.cells) {
                    val (version, listAt) = group.analyzerVersion to group.hashesListAtUnix
                    pageOfGroup(
                        verdictCell,
                        statusCell,
                        issuesCell,
                        apkReasonsCell,
                        version,
                        listAt,
                        after,
                        ROWS_A_PAGE,
                    )
                }
            for (row in page) keep(row)?.let(kept::add)
            if (page.size < ROWS_A_PAGE) return kept
            after = page.last().path
        }
    }

    /** The rows of one of [verdicts], and those with an alert mark whatever their verdict. */
    @Query(MARKED_OR)
    suspend fun markedOr(verdicts: List<FileVerdict>): List<FileScanResultEntity>

    /** The ones of [paths] that have a row (one statement: some hundreds at a time). */
    @Query("SELECT path FROM file_scan_results WHERE path IN (:paths)")
    suspend fun withRow(paths: List<String>): List<String>

    /**
     * The rows under [dir] at any depth (`dir/…`; a trailing `/` on [dir] is ignored, so `/` is every row). The
     * prefix is a range of the primary key (`d/` ≤ path < `d0`, `0` being the character after `/`), so the query uses
     * its index and never `LIKE`: `_` and `%` in a folder name are plain characters. The comparison keeps case
     * (`a_b/` never finds `A_B/`) although shared storage and SD cards are case-insensitive: a path written in
     * another case is only missed here, which is safe for this query's callers (Task 4 review M1): a row not listed is
     * never forgotten, it is only looked at again. By path, the [limit] that come after [after] ([eachPage]).
     */
    @Query(
        "SELECT * FROM file_scan_results WHERE path >= rtrim(:dir, '/') || '/' " +
            "AND path < rtrim(:dir, '/') || '0' AND path > :after ORDER BY path LIMIT :limit",
    )
    suspend fun under(
        dir: String,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity>

    /**
     * The rows with a hash that were not compared with the `hashes` list of [at] (`generated_at`): compared with
     * another list, or with none. A new list is matched with them (Task 16 review C1). By path, the [limit] that come
     * after [after] ([eachPage]).
     */
    @Query("SELECT * FROM file_scan_results WHERE $OF_ANOTHER_LIST AND path > :after ORDER BY path LIMIT :limit")
    suspend fun notComparedWith(
        at: Long,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity>

    /** How many rows [notComparedWith] would give in all. */
    @Query("SELECT COUNT(*) FROM file_scan_results WHERE $OF_ANOTHER_LIST")
    suspend fun countNotComparedWith(at: Long): Int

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
     * other list). By path, the [limit] that come after [after] ([eachPage]).
     */
    @Query(
        "SELECT * FROM file_scan_results WHERE sha256 IS NOT NULL " +
            "AND (stalkerwareListAtUnix IS NULL OR stalkerwareListAtUnix != :at) " +
            "AND path > :after ORDER BY path LIMIT :limit",
    )
    suspend fun notComparedWithStalkerware(
        at: Long,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity>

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

    companion object {
        /** How many rows [ofGroup] and [eachPage] hold at once. */
        const val ROWS_A_PAGE = 500

        const val OF_ANOTHER_LIST = "sha256 IS NOT NULL AND (hashesListAtUnix IS NULL OR hashesListAtUnix != :at)"

        /** The columns of the index, in its order. */
        const val PAGE_OF_GROUP =
            "SELECT * FROM file_scan_results WHERE verdict = :verdict AND status = :status AND issues = :issues " +
                "AND apkReasons = :apkReasons AND analyzerVersion = :analyzerVersion " +
                "AND hashesListAtUnix IS :hashesListAtUnix AND path > :after ORDER BY path LIMIT :limit"

        /** A mark is any text: `>= ''` is «not null» said so that the index is used. */
        const val MARKED_OR = "SELECT * FROM file_scan_results WHERE alertedKind >= '' OR verdict IN (:verdicts)"
    }
}

/**
 * The rows that [read] gives after a path, [FileScanDao.ROWS_A_PAGE] at most, one page after another to [take] until it
 * says false; false then. A row that [take] writes is not read again.
 */
internal suspend fun eachPage(
    read: suspend (after: String, limit: Int) -> List<FileScanResultEntity>,
    take: suspend (List<FileScanResultEntity>) -> Boolean,
): Boolean {
    var after = ""
    while (true) {
        val page = read(after, FileScanDao.ROWS_A_PAGE)
        if (page.isNotEmpty() && !take(page)) return false
        if (page.size < FileScanDao.ROWS_A_PAGE) return true
        after = page.last().path
    }
}
