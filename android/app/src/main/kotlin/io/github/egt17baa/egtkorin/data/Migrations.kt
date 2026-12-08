// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/**
 * Version 1 (block log and exceptions) to 2: adds the app scan results and the trusted apps. Written by hand
 * (the schema is not exported); the block log and the user's exceptions are never touched. The SQL is what
 * Room generates for the two entities, and Room validates it on open. Never use a destructive fallback: it
 * would delete the user's exceptions.
 */
val MIGRATION_1_2: Migration =
    object : Migration(1, 2) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS `app_scan_results` (" +
                    "`packageName` TEXT NOT NULL, `label` TEXT NOT NULL, `versionName` TEXT, " +
                    "`versionCode` INTEGER NOT NULL, `lastUpdateTime` INTEGER NOT NULL, " +
                    "`pathsKey` TEXT NOT NULL, `files` TEXT NOT NULL, `system` INTEGER NOT NULL, " +
                    "`fullAnalysis` INTEGER NOT NULL, `status` TEXT NOT NULL, `failure` TEXT, " +
                    "`verdict` TEXT NOT NULL, `reasons` TEXT NOT NULL, `trackers` TEXT NOT NULL, " +
                    "`trackerIssues` TEXT NOT NULL, `signingDigest` TEXT, `hashesListAtUnix` INTEGER, " +
                    "`scannedAtMs` INTEGER NOT NULL, PRIMARY KEY(`packageName`))",
            )
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS `trusted_apps` (" +
                    "`packageName` TEXT NOT NULL, `signingDigest` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                    "PRIMARY KEY(`packageName`))",
            )
        }
    }
