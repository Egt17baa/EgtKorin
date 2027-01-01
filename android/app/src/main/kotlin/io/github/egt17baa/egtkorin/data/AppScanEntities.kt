// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.TypeConverters
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState

/** How far the scan of one app got. [HASHED]: the hash verdict is stored, the trackers are still pending. */
enum class ScanStatus { COMPLETE, PARTIAL, FAILED, HASHED }

/** The verdict shown for an app. [NOT_RATED]: system apps, only checked against the hash list. */
enum class AppVerdict { KNOWN_MALWARE, HIGH, MEDIUM, LOW, NOT_RATED, UNSCANNED }

/** Why a scan could not be completed. */
enum class ScanFailure {
    ENGINE_UNAVAILABLE,
    NO_HASH_LIST,
    PACKAGE_UNREADABLE,
    FILE_UNREADABLE,
    FILE_TOO_LARGE,
    TIME_LIMIT,
    ENGINE_ERROR,
}

/** One scanned file of an app. [name] is `base.apk` or the split's file name. */
data class ScannedFile(
    val name: String,
    val sha256: String?,
    val known: Boolean,
    val issue: String?,
)

/**
 * The last scan of an installed app, one row per package. Lists are stored as JSON (see [ScanConverters]), enums by
 * name and read tolerantly (see [EnumConverters]).
 */
@Entity(tableName = "app_scan_results")
data class AppScanResultEntity(
    @PrimaryKey val packageName: String,
    val label: String,
    val versionName: String?,
    val versionCode: Long,
    val lastUpdateTime: Long,
    /** The APK paths joined with '\n': a change means the app was reinstalled elsewhere. */
    val pathsKey: String,
    val files: List<ScannedFile>,
    val system: Boolean,
    val fullAnalysis: Boolean,
    val status: ScanStatus,
    val failure: ScanFailure?,
    val verdict: AppVerdict,
    /** `RiskReason.name` values. */
    val reasons: List<String>,
    val trackers: List<String>,
    val trackerIssues: List<String>,
    val signingDigest: String?,
    /** `generated_at` of the hash list used; null if none was. */
    val hashesListAtUnix: Long?,
    val scannedAtMs: Long,
    /** The `AlertKind` name already posted for this row; null if none (spec §5.2, point 3). */
    val alertedKind: String? = null,
    /** The install's `firstInstallTime` (audit I2): another one is a new install, alerted afresh; null if not known. */
    val firstInstallTime: Long? = null,
    /** The level that the facts give (version 7, like the rest below), never [WatchLevel.LISTED]; null: none. */
    val watchLevel: WatchLevel? = null,
    /** How sure [watchLevel] is: only `KNOWN` with no level says that the app has none. */
    @ColumnInfo(defaultValue = "PENDING") val watchState: WatchState = WatchState.PENDING,
    /** What the app declares about itself; null: not read. */
    val monitoringMark: MonitoringMark? = null,
    /**
     * The values of its package with each of its certificates (`PackageCertificate`); null: signers not read; empty:
     * cannot be compared.
     */
    @field:TypeConverters(PairValuesConverter::class) val pairValues: List<String>? = null,
    /** The comparison with the stalkerware list; null: not compared. */
    val stalkerwareMatch: StalkerwareMatch? = null,
    /** `generated_at` of the list of that comparison; null: not compared. */
    val stalkerwareListAtUnix: Long? = null,
    /** The analyzer version that gave [trackers] and [trackerIssues] (version 9); null: not known. */
    val trackersVersion: Int? = null,
)

/**
 * The columns the tracker step of an app scan (Plan 5b step 2) writes, and no other: the verdict, the files and the
 * alert mark of the row stay as stored ([AppScanDao.setTrackers]).
 */
data class AppTrackerColumns(
    val packageName: String,
    val trackers: List<String>,
    val trackerIssues: List<String>,
    val status: ScanStatus,
    val trackersVersion: Int? = null,
)

/** An app the user trusts: its findings are hidden while the signing certificate stays [signingDigest]. */
@Entity(tableName = "trusted_apps")
data class TrustedAppEntity(
    @PrimaryKey val packageName: String,
    val signingDigest: String,
    val addedMs: Long,
)
