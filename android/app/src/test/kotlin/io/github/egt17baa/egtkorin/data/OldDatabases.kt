// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import java.io.File

/**
 * Databases of earlier versions, created with the DDL Room 2.8.5 generated for version 1 and the DDL of the 1 to 2 and
 * 2 to 3 migrations (the schema is not exported, so it is written out here): opening one through [AppDatabase.build]
 * runs the migrations. Shared by [MigrationTest] and the alert sweep's first run after an upgrade (Plan 5b Task 5).
 */
internal object OldDatabases {
    /** Version [version] (1 to 5) as its DDL left it, with one block event and one exception. */
    fun create(
        context: Context,
        version: Int,
    ) {
        context.deleteDatabase(AppDatabase.NAME)
        val file: File = context.getDatabasePath(AppDatabase.NAME)
        file.parentFile?.mkdirs()
        val sqlite = SQLiteDatabase.openOrCreateDatabase(file, null)
        sqlite.use {
            it.execSQL(
                "CREATE TABLE IF NOT EXISTS `block_events` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                    "`timeMs` INTEGER NOT NULL, `domain` TEXT NOT NULL, `category` TEXT NOT NULL, " +
                    "`appUid` INTEGER, `appLabel` TEXT)",
            )
            it.execSQL("CREATE INDEX IF NOT EXISTS `index_block_events_timeMs` ON `block_events` (`timeMs`)")
            it.execSQL(
                "CREATE TABLE IF NOT EXISTS `allowed_domains` (`domain` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                    "PRIMARY KEY(`domain`))",
            )
            it.execSQL("CREATE TABLE IF NOT EXISTS room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)")
            // Room checks the identity hash only for the current version; a migrated database gets the new one.
            it.execSQL("INSERT OR REPLACE INTO room_master_table (id, identity_hash) VALUES (42, 'version-1-hash')")
            it.insert(
                "block_events",
                null,
                ContentValues().apply {
                    put("timeMs", 1_700_000_000_000L)
                    put("domain", "ads.example")
                    put("category", "ADS")
                    put("appUid", 10_123)
                    put("appLabel", "Browser")
                },
            )
            it.insert(
                "allowed_domains",
                null,
                ContentValues().apply {
                    put("domain", "keep.example")
                    put("addedMs", 7L)
                },
            )
            if (version >= 2) createVersion2Tables(it)
            if (version >= 3) createVersion3Tables(it)
            if (version >= 4) {
                it.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `shortReads` INTEGER NOT NULL DEFAULT 0")
            }
            if (version >= 5) createVersion5Columns(it)
            it.version = version
        }
    }

    /** The two tables of the 1 to 2 migration, as its DDL wrote them, with one trusted app. */
    private fun createVersion2Tables(sqlite: SQLiteDatabase) {
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `app_scan_results` (" +
                "`packageName` TEXT NOT NULL, `label` TEXT NOT NULL, `versionName` TEXT, " +
                "`versionCode` INTEGER NOT NULL, `lastUpdateTime` INTEGER NOT NULL, " +
                "`pathsKey` TEXT NOT NULL, `files` TEXT NOT NULL, `system` INTEGER NOT NULL, " +
                "`fullAnalysis` INTEGER NOT NULL, `status` TEXT NOT NULL, `failure` TEXT, " +
                "`verdict` TEXT NOT NULL, `reasons` TEXT NOT NULL, `trackers` TEXT NOT NULL, " +
                "`trackerIssues` TEXT NOT NULL, `signingDigest` TEXT, `hashesListAtUnix` INTEGER, " +
                "`scannedAtMs` INTEGER NOT NULL, PRIMARY KEY(`packageName`))",
        )
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `trusted_apps` (" +
                "`packageName` TEXT NOT NULL, `signingDigest` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                "PRIMARY KEY(`packageName`))",
        )
        sqlite.insert(
            "trusted_apps",
            null,
            ContentValues().apply {
                put("packageName", "t.app")
                put("signingDigest", "d")
                put("addedMs", 3L)
            },
        )
    }

    /** What the 2 to 3 migration added, as its DDL wrote it (no file, quarantine or restored row). */
    private fun createVersion3Tables(sqlite: SQLiteDatabase) {
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `alertedKind` TEXT")
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `file_scan_results` (" +
                "`path` TEXT NOT NULL, `size` INTEGER NOT NULL, `mtimeMs` INTEGER NOT NULL, `sha256` TEXT, " +
                "`verdict` TEXT NOT NULL, `status` TEXT NOT NULL, `findings` TEXT NOT NULL, " +
                "`issues` TEXT NOT NULL, `entries` INTEGER NOT NULL, `analyzerVersion` INTEGER NOT NULL, " +
                "`hashesListAtUnix` INTEGER, `scannedAtMs` INTEGER NOT NULL, `moveFailure` TEXT, " +
                "`alertedKind` TEXT, PRIMARY KEY(`path`))",
        )
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `quarantine` (" +
                "`id` TEXT NOT NULL, `storedName` TEXT NOT NULL, `originalName` TEXT NOT NULL, " +
                "`originalDir` TEXT, `origin` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                "`reason` TEXT NOT NULL, `findings` TEXT NOT NULL, `sha256` TEXT NOT NULL, " +
                "`size` INTEGER NOT NULL, `state` TEXT NOT NULL, `restoreTarget` TEXT, `restoreDev` INTEGER, " +
                "`restoreIno` INTEGER, `alertedKind` TEXT, PRIMARY KEY(`id`))",
        )
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `restored_files` (" +
                "`path` TEXT NOT NULL, `sha256` TEXT NOT NULL, `restoredMs` INTEGER NOT NULL, " +
                "PRIMARY KEY(`path`))",
        )
    }

    /** What the 4 to 5 migration added, as its DDL wrote it (the reason back-fill has no row to read here). */
    private fun createVersion5Columns(sqlite: SQLiteDatabase) {
        for (column in listOf("dev", "ino", "mtimeNs", "ctimeNs")) {
            sqlite.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `$column` INTEGER")
        }
        sqlite.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `apkRisk` TEXT")
        sqlite.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `apkReasons` TEXT NOT NULL DEFAULT '[]'")
        sqlite.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `apkTrackers` TEXT NOT NULL DEFAULT '[]'")
        sqlite.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `skippable` INTEGER NOT NULL DEFAULT 0")
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `firstInstallTime` INTEGER")
        sqlite.execSQL("ALTER TABLE `restored_files` ADD COLUMN `reason` TEXT")
        for (column in listOf("dev", "ino", "size", "mtimeNs", "ctimeNs")) {
            sqlite.execSQL("ALTER TABLE `restored_files` ADD COLUMN `$column` INTEGER")
        }
    }

    /**
     * One complete version-5 container row at [path] (a `.zip` analysed whole, 3 entries compared, identity read and
     * skippable, alerted as a risk), as the version-5 app wrote it.
     */
    fun insertVersion5Container(
        context: Context,
        path: String,
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.insertOrThrow(
                "file_scan_results",
                null,
                ContentValues().apply {
                    put("path", path)
                    put("size", 2_048L)
                    put("mtimeMs", 1_700_000_000_000L)
                    put("sha256", "cd".repeat(32))
                    put("verdict", "RISK")
                    put("status", "COMPLETE")
                    put("findings", "[{\"code\":\"embedded_apk\",\"path\":\"a/b.apk\"}]")
                    put("issues", "[]")
                    put("entries", 3)
                    put("analyzerVersion", 1)
                    put("hashesListAtUnix", 100L)
                    put("scannedAtMs", 9L)
                    putNull("moveFailure")
                    put("alertedKind", "RISK")
                    put("shortReads", 0)
                    put("dev", 1L)
                    put("ino", 2L)
                    put("mtimeNs", 3L)
                    put("ctimeNs", 4L)
                    putNull("apkRisk")
                    put("apkReasons", "[]")
                    put("apkTrackers", "[]")
                    put("skippable", 1)
                },
            )
        }
    }

    /** One more user exception (`allowed_domains`, every version: name and date), as the old app wrote it. */
    fun insertAllowed(
        context: Context,
        domain: String,
        addedMs: Long,
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.insertOrThrow(
                "allowed_domains",
                null,
                ContentValues().apply {
                    put("domain", domain)
                    put("addedMs", addedMs)
                },
            )
        }
    }

    /**
     * One complete version-4 file row at [path], alerted as a risk (`alertedKind` RISK), read [shortReads] times
     * short before, as the version-4 app wrote it. [verdict] and [listAtUnix] (its `hashesListAtUnix`) can be changed.
     */
    fun insertVersion4Risk(
        context: Context,
        path: String,
        verdict: String = "RISK",
        listAtUnix: Long = 100L,
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.insertOrThrow(
                "file_scan_results",
                null,
                ContentValues().apply {
                    put("path", path)
                    put("size", 1_024L)
                    put("mtimeMs", 1_700_000_000_000L)
                    put("sha256", "ab".repeat(32))
                    put("verdict", verdict)
                    put("status", "COMPLETE")
                    put("findings", "[]")
                    put("issues", "[]")
                    put("entries", 0)
                    put("analyzerVersion", 1)
                    put("hashesListAtUnix", listAtUnix)
                    put("scannedAtMs", 9L)
                    putNull("moveFailure")
                    put("alertedKind", "RISK")
                    put("shortReads", 0)
                },
            )
        }
    }

    /** One version-3 file row stored after a short read (no hash, `unreadable`), as the version-3 app wrote it. */
    fun insertVersion3ShortRead(
        context: Context,
        path: String,
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.insertOrThrow(
                "file_scan_results",
                null,
                ContentValues().apply {
                    put("path", path)
                    put("size", 1_024L)
                    put("mtimeMs", 1_700_000_000_000L)
                    putNull("sha256")
                    put("verdict", "UNSCANNED")
                    put("status", "FAILED")
                    put("findings", "[]")
                    put("issues", "[\"unreadable\"]")
                    put("entries", 0)
                    put("analyzerVersion", 1)
                    putNull("hashesListAtUnix")
                    put("scannedAtMs", 9L)
                    putNull("moveFailure")
                    putNull("alertedKind")
                },
            )
        }
    }

    /** One version-2 app row, as the version-2 app wrote it. */
    @Suppress("LongParameterList") // Each test names only what it changes.
    fun insertVersion2App(
        context: Context,
        packageName: String,
        verdict: String,
        status: String = "COMPLETE",
        trackerIssues: String = "[]",
        signingDigest: String? = null,
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.insertOrThrow(
                "app_scan_results",
                null,
                ContentValues().apply {
                    put("packageName", packageName)
                    put("label", packageName)
                    putNull("versionName")
                    put("versionCode", 1L)
                    put("lastUpdateTime", 5L)
                    put("pathsKey", "/data/app/$packageName/base.apk")
                    put("files", "[]")
                    put("system", 0)
                    put("fullAnalysis", 1)
                    put("status", status)
                    putNull("failure")
                    put("verdict", verdict)
                    put("reasons", "[]")
                    put("trackers", "[]")
                    put("trackerIssues", trackerIssues)
                    put("signingDigest", signingDigest)
                    put("hashesListAtUnix", 100L)
                    put("scannedAtMs", 9L)
                },
            )
        }
    }

    /** Sets the alert mark (`alertedKind`, version 3 on) of the app row [packageName]. */
    fun markApp(
        context: Context,
        packageName: String,
        kind: String,
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.execSQL("UPDATE app_scan_results SET alertedKind = ? WHERE packageName = ?", arrayOf(kind, packageName))
        }
    }

    /** One `restored_files` row (version 3 on: path, hash and date, no reason), as the version-4 app wrote it. */
    fun insertRestored(
        context: Context,
        path: String,
        sha256: String,
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.insertOrThrow(
                "restored_files",
                null,
                ContentValues().apply {
                    put("path", path)
                    put("sha256", sha256)
                    put("restoredMs", 3L)
                },
            )
        }
    }
}
