// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.PrimaryKey

/**
 * Where a large file, read in pages, is (version 10): a row here says that its file waits for more pages, and there is
 * none for any other. It goes with its result row, and when that row is written again without it.
 *
 * [cursor]: the page to read next, of the analyzer [analyzerVersion] (`""`: the first one, or the file is not even
 * hashed yet). [pages]: how many were read. [spentMs]: what the file has taken of its time, counted before each page is
 * asked for, so one that never ends is counted too. [deaths]: how many times what comes next was begun and did not end;
 * [killed]: whether Android ended every one of those. [restarts]: how many times it changed and was begun again.
 * [cuts]: how many times in a row its hash was left before its end, the last one at [cutAtMs] (a file of over 4 GiB).
 */
@Entity(
    tableName = "large_file_progress",
    foreignKeys = [
        ForeignKey(
            entity = FileScanResultEntity::class,
            parentColumns = ["path"],
            childColumns = ["path"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
)
data class LargeFileProgressEntity(
    @PrimaryKey val path: String,
    val analyzerVersion: Int,
    val cursor: String,
    val pages: Int,
    val spentMs: Long,
    val deaths: Int,
    val killed: Boolean,
    val restarts: Int,
    val cuts: Int = 0,
    val cutAtMs: Long = 0,
)
