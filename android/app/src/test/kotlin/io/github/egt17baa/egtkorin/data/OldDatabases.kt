// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import java.io.File

/**
 * Databases of earlier versions, created with the DDL Room 2.8.5 generated for version 1 and the DDL of the 1 to 2
 * migration (the schema is not exported, so it is written out here): opening one through [AppDatabase.build] runs the
 * migrations. Shared by [MigrationTest] and the alert sweep's first run after an upgrade (Plan 5b Task 5).
 */
internal object OldDatabases {
    /** Version [version] (1 or 2) as the released DDL left it, with one block event and one exception. */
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
}
