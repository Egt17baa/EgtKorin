// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/** The verdict shown for a file. Only [KNOWN_MALWARE] comes from the hash list; [RISK] comes from the rules. */
enum class FileVerdict { KNOWN_MALWARE, RISK, NO_MATCH, UNSCANNED }

/** How far the analysis of one file got. [HASHED]: the hash verdict is stored, the structure not yet analysed. */
enum class FileStatus { COMPLETE, PARTIAL, FAILED, HASHED }

/**
 * Why a file that should have gone to quarantine stayed where it was. [OTHER]: a failure EgtKorin cannot name (an I/O
 * error, its own folder not created); its text names no cause (`files_move_failed_other`).
 */
enum class MoveFailure { SD_READ_ONLY, NO_PERMISSION, PROVIDER_REFUSED_DELETE, NO_SPACE, OTHER }

/**
 * One rule finding. [code]: `office_macro`, `embedded_apk`, `embedded_executable`, `pdf_javascript`,
 * `double_extension`, `misleading_name`, `apk_high_risk` or `stalkerware_list_match`. [path]: the entry inside the
 * file, or null for the file itself (or, of that last one, when the stored hashes do not say which). Stored as JSON
 * (see [ScanConverters]).
 */
data class FileFinding(
    val code: String,
    val path: String?,
)

/**
 * The last analysis of a file EgtKorin found by itself, one row per path (picked and shared files are never stored).
 * [alertedKind] is the `AlertKind` name already posted for this row, null if none (spec §5.2, point 3).
 */
@Entity(
    tableName = "file_scan_results",
    indices = [
        // The columns that a [FileRowGroup] is made of, in its order, and then the path: the groups are counted, and
        // the rows of one read by pages, without reading the table.
        Index(
            "verdict",
            "status",
            "issues",
            "apkReasons",
            "analyzerVersion",
            "hashesListAtUnix",
            "path",
            name = "file_scan_results_groups",
        ),
        Index("alertedKind", name = "file_scan_results_alerted"),
    ],
)
data class FileScanResultEntity(
    @PrimaryKey val path: String,
    val size: Long,
    val mtimeMs: Long,
    val sha256: String?,
    val verdict: FileVerdict,
    val status: FileStatus,
    val findings: List<FileFinding>,
    val issues: List<String>,
    /** How many inner hashes were compared with the list. */
    val entries: Int,
    val analyzerVersion: Int,
    /** `generated_at` of the hash list used; null if none was. */
    val hashesListAtUnix: Long?,
    val scannedAtMs: Long,
    val moveFailure: MoveFailure?,
    val alertedKind: String?,
    /**
     * How many reads in a row of this size and date could not hash the whole file (a short read, Tasks 27+28 round 4):
     * such a row is read again with a growing wait, and no more once the count reaches the queue's cap. For a known
     * match (which always has a hash, so the two counts never meet), how many moves of this content failed in a row:
     * the queue tries again on its own while it is at most `FileScanRules.MOVE_RETRIES` (final review I1). 0 for any
     * other row. Version 4.
     */
    @ColumnInfo(defaultValue = "0") val shortReads: Int = 0,
    /**
     * The identity of the file the row was read from (version 5, CRY-024): the opened descriptor's device, inode,
     * mtime and ctime (both in nanoseconds), kept on every row read from an opened file, a HASHED or racy one too
     * (review F-I1: «another file» is decided by it). Null only when it could not be read, and on a version-4 row.
     */
    val dev: Long? = null,
    val ino: Long? = null,
    val mtimeNs: Long? = null,
    val ctimeNs: Long? = null,
    /**
     * A top-level APK's risk as the app scorer gives it (audit verdict seam I2, spec §5.3: medium or low are seen only
     * on the file's sheet): the `RiskLevel` name, null for a file that is not an APK or was not analysed;
     * [apkReasons] the `RiskReason` names it found, [apkTrackers] the tracker ids of its code.
     */
    val apkRisk: String? = null,
    val apkReasons: List<String> = emptyList(),
    val apkTrackers: List<String> = emptyList(),
    /**
     * Whether a later pass may skip the file by its identity (version 5, review F-I1): true only when the file did not
     * change while it was read and was not written in the racy window before the read (`FileIdentities.skippable`).
     * False: the next pass reads it again, whatever its identity.
     */
    @ColumnInfo(defaultValue = "0") val skippable: Boolean = false,
    /**
     * `generated_at` of the stalkerware list the file was compared with (version 7): that of its match, or the one in
     * which none of its hashes is; null: not compared, or not wholly.
     */
    val stalkerwareListAtUnix: Long? = null,
)

/** Where a quarantined file came from: a path EgtKorin found, or a document the user picked or shared (no folder). */
enum class QuarantineOrigin { PATH, PICKED }

/** Why a file is in quarantine: a hash match, or a risk the user chose to move. Never a rule on its own. */
enum class QuarantineReason { KNOWN_MALWARE, RISK_BY_USER }

/** Where a quarantine row stands. Every state but [HELD] is an operation that start-up finishes or undoes. */
enum class QuarantineState { MOVING, HELD, RESTORING, DELETING }

/**
 * One file in quarantine, stored as `noBackupFilesDir/quarantine/<id>.q` ([storedName]). [originalDir] is null for a
 * [QuarantineOrigin.PICKED] file. While [QuarantineState.RESTORING], [restoreTarget] is the destination and
 * [restoreDev]/[restoreIno] the identity of the file created there, stored before the first byte is copied.
 */
@Entity(tableName = "quarantine")
data class QuarantineEntity(
    /** A random UUID. */
    @PrimaryKey val id: String,
    /** `"<id>.q"`. */
    val storedName: String,
    val originalName: String,
    val originalDir: String?,
    val origin: QuarantineOrigin,
    val addedMs: Long,
    val reason: QuarantineReason,
    val findings: List<FileFinding>,
    val sha256: String,
    val size: Long,
    val state: QuarantineState,
    val restoreTarget: String?,
    val restoreDev: Long?,
    val restoreIno: Long?,
    val alertedKind: String?,
)

/**
 * A file the user restored to [path]: it is never moved again on its own nor alerted, and it keeps the shield red.
 * [reason]: the quarantine reason of the row restored (audit I4): only a restored known match exempts a known match
 * at that path and hash; a file restored as a risk the user accepted is moved and alerted like any other once it is a
 * known match. Null for a restore of version 4 whose reason could not be told: it exempts no known match.
 * [dev], [ino], [size], [mtimeNs] and [ctimeNs]: the restored file's identity once written (AND-P12): the exemption
 * holds only while that same file is at [path]; another file there (deleted and dropped again) ends it. Null when
 * not read (a restore of version 4, a `stat` that failed): the file cannot be told apart, the exemption stays.
 */
@Entity(tableName = "restored_files")
data class RestoredFileEntity(
    @PrimaryKey val path: String,
    val sha256: String,
    val restoredMs: Long,
    val reason: QuarantineReason? = null,
    val dev: Long? = null,
    val ino: Long? = null,
    val size: Long? = null,
    val mtimeNs: Long? = null,
    val ctimeNs: Long? = null,
)
