// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import java.io.File

/**
 * Databases of earlier versions, created with the DDL Room 2.8.5 generated for version 1 and the DDL of the 1 to 2 and
 * 2 to 3 migrations (the schema is not exported, so it is written out here): opening one through [AppDatabase.build]
 * runs the migrations. Shared by [MigrationTest] and the alert sweep's first run after an upgrade (Plan 5b Task 5).
 */
internal object OldDatabases {
    /** Version [version] (1 to 9) as its DDL left it, with one block event and one exception. */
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
            if (version >= 6) createVersion6Changes(it)
            if (version >= 7) createVersion7Columns(it)
            if (version >= 8) createVersion8Indices(it)
            if (version >= 9) it.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `trackersVersion` INTEGER")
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

    /** What the 6 to 7 migration added, as its DDL wrote it. */
    private fun createVersion7Columns(sqlite: SQLiteDatabase) {
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `watchLevel` TEXT")
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `watchState` TEXT NOT NULL DEFAULT 'PENDING'")
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `monitoringMark` TEXT")
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `pairValues` TEXT")
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `stalkerwareMatch` TEXT")
        sqlite.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `stalkerwareListAtUnix` INTEGER")
        sqlite.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `stalkerwareListAtUnix` INTEGER")
    }

    private fun createVersion8Indices(sqlite: SQLiteDatabase) {
        sqlite.execSQL(
            "CREATE INDEX IF NOT EXISTS `file_scan_results_groups` ON `file_scan_results` " +
                "(`verdict`, `status`, `issues`, `apkReasons`, `analyzerVersion`, `hashesListAtUnix`, `path`)",
        )
        sqlite.execSQL(
            "CREATE INDEX IF NOT EXISTS `file_scan_results_alerted` ON `file_scan_results` (`alertedKind`)",
        )
    }

    /** What the 5 to 6 migration added, as its DDL wrote it (the exception takes ads and trackers by default). */
    private fun createVersion6Changes(sqlite: SQLiteDatabase) {
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `file_entry_hashes` (" +
                "`path` TEXT NOT NULL, `sha256` TEXT NOT NULL, `entryCount` INTEGER NOT NULL, " +
                "`hashes` BLOB NOT NULL, PRIMARY KEY(`path`), " +
                "FOREIGN KEY(`path`) REFERENCES `file_scan_results`(`path`) " +
                "ON UPDATE NO ACTION ON DELETE CASCADE )",
        )
        sqlite.execSQL(
            "ALTER TABLE `allowed_domains` ADD COLUMN `categories` TEXT NOT NULL DEFAULT '[\"ADS\",\"TRACKERS\"]'",
        )
    }

    /** One row in every table of version 6 that [create] leaves empty, with every column set, nullable ones too. */
    fun fillVersion6(context: Context) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.execSQL(
                "INSERT INTO app_scan_results (packageName, label, versionName, versionCode, lastUpdateTime, " +
                    "pathsKey, files, system, fullAnalysis, status, failure, verdict, reasons, trackers, " +
                    "trackerIssues, signingDigest, hashesListAtUnix, scannedAtMs, alertedKind, firstInstallTime) " +
                    "VALUES ('com.example.x', 'X', '1.2', 12, 5, '/data/app/x/base.apk', " +
                    "'[{\"name\":\"base.apk\",\"sha256\":\"00ff\",\"known\":true,\"issue\":null}]', 1, 1, " +
                    "'PARTIAL', 'TIME_LIMIT', 'KNOWN_MALWARE', '[\"SMS\"]', '[\"admob\"]', '[\"time_limit\"]', " +
                    "'d1', 100, 9, 'KNOWN_MALWARE', 7)",
            )
            it.execSQL(
                "INSERT INTO file_scan_results (path, size, mtimeMs, sha256, verdict, status, findings, issues, " +
                    "entries, analyzerVersion, hashesListAtUnix, scannedAtMs, moveFailure, alertedKind, shortReads, " +
                    "dev, ino, mtimeNs, ctimeNs, apkRisk, apkReasons, apkTrackers, skippable) " +
                    "VALUES ('/s/a.apk', 10, 20, 'ab', 'RISK', 'PARTIAL', " +
                    "'[{\"code\":\"apk_high_risk\",\"path\":null}]', '[\"time_limit\"]', 3, 2, 100, 9, 'NO_SPACE', " +
                    "'RISK', 4, 1, 2, 3, 4, 'HIGH', '[\"SMS\"]', '[\"admob\"]', 1)",
            )
            it.execSQL("INSERT INTO file_entry_hashes VALUES ('/s/a.apk', 'ab', 1, x'${"01".repeat(32)}')")
            it.execSQL(
                "INSERT INTO quarantine (id, storedName, originalName, originalDir, origin, addedMs, reason, " +
                    "findings, sha256, size, state, restoreTarget, restoreDev, restoreIno, alertedKind) VALUES " +
                    "('q', 'q.q', 'a.apk', '/s', 'PATH', 5, 'KNOWN_MALWARE', '[]', 'ab', 10, 'RESTORING', '/s/b', " +
                    "1, 2, 'KNOWN_MALWARE')",
            )
            it.execSQL(
                "INSERT INTO restored_files (path, sha256, restoredMs, reason, dev, ino, size, mtimeNs, ctimeNs) " +
                    "VALUES ('/s/r', 'cd', 3, 'KNOWN_MALWARE', 1, 2, 3, 4, 5)",
            )
        }
    }

    /**
     * Every row of every table of the database on disk, as text: table, then column and value (a blob in hex). Read
     * with no Room, before and after a migration.
     */
    fun dump(context: Context): Map<String, List<Map<String, String?>>> {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        return sqlite.use { db ->
            TABLES.associateWith { table ->
                db.rawQuery("SELECT * FROM $table", null).use { cursor ->
                    generateSequence { cursor.takeIf { it.moveToNext() } }
                        .map { row ->
                            row.columnNames.withIndex().associate { (i, column) ->
                                val blob = row.getType(i) == Cursor.FIELD_TYPE_BLOB
                                column to if (blob) row.getBlob(i).toHexString() else row.getString(i)
                            }
                        }.toList()
                }
            }
        }
    }

    /** The indices of [table] that are not of its key, each with its columns in order. */
    fun indices(
        context: Context,
        table: String,
    ): Map<String, String> {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        val sql =
            "SELECT m.name, (SELECT group_concat(name) FROM pragma_index_info(m.name)) " +
                "FROM sqlite_master m WHERE m.type = 'index' AND m.tbl_name = ? AND m.sql IS NOT NULL"
        return sqlite.use { db ->
            db.rawQuery(sql, arrayOf(table)).use { c ->
                generateSequence { if (c.moveToNext()) c.getString(0) to c.getString(1) else null }.toMap()
            }
        }
    }

    private val TABLES =
        listOf(
            "block_events",
            "allowed_domains",
            "app_scan_results",
            "trusted_apps",
            "file_scan_results",
            "file_entry_hashes",
            "quarantine",
            "restored_files",
        )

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
