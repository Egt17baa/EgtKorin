// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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

/**
 * Version 2 to 3 (spec §5.2 point 3 and §5.6): the alert mark of the app results, and the file results, the quarantine
 * and the restored files. Written by hand like [MIGRATION_1_2]; the three tables use the DDL Room 2.8.5 generates for
 * their entities, and Room validates the result on open. Every existing row keeps every other column as it was: a
 * row's status, verdict and trackers (a `PARTIAL` row with its trackers pending stays so) are not touched.
 *
 * The mark is back-filled from the verdict: what version 2 merited, it had already alerted when
 * the verdict changed, so it counts as posted and the first alert sweep after the update does not post it again. The
 * same names as `AlertKind`: a hash match is `KNOWN_MALWARE`, a high score `HIGH_RISK`, anything else nothing.
 */
val MIGRATION_2_3: Migration =
    object : Migration(2, 3) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `alertedKind` TEXT")
            db.execSQL(
                "UPDATE `app_scan_results` SET `alertedKind` = CASE `verdict` " +
                    "WHEN 'KNOWN_MALWARE' THEN 'KNOWN_MALWARE' WHEN 'HIGH' THEN 'HIGH_RISK' END",
            )
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS `file_scan_results` (" +
                    "`path` TEXT NOT NULL, `size` INTEGER NOT NULL, `mtimeMs` INTEGER NOT NULL, `sha256` TEXT, " +
                    "`verdict` TEXT NOT NULL, `status` TEXT NOT NULL, `findings` TEXT NOT NULL, " +
                    "`issues` TEXT NOT NULL, `entries` INTEGER NOT NULL, `analyzerVersion` INTEGER NOT NULL, " +
                    "`hashesListAtUnix` INTEGER, `scannedAtMs` INTEGER NOT NULL, `moveFailure` TEXT, " +
                    "`alertedKind` TEXT, PRIMARY KEY(`path`))",
            )
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS `quarantine` (" +
                    "`id` TEXT NOT NULL, `storedName` TEXT NOT NULL, `originalName` TEXT NOT NULL, " +
                    "`originalDir` TEXT, `origin` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                    "`reason` TEXT NOT NULL, `findings` TEXT NOT NULL, `sha256` TEXT NOT NULL, " +
                    "`size` INTEGER NOT NULL, `state` TEXT NOT NULL, `restoreTarget` TEXT, `restoreDev` INTEGER, " +
                    "`restoreIno` INTEGER, `alertedKind` TEXT, PRIMARY KEY(`id`))",
            )
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS `restored_files` (" +
                    "`path` TEXT NOT NULL, `sha256` TEXT NOT NULL, `restoredMs` INTEGER NOT NULL, " +
                    "PRIMARY KEY(`path`))",
            )
        }
    }

/**
 * Version 3 to 4 (Tasks 27+28 round 4): the file results' short-read count, `shortReads`, 0 for every existing row.
 * A version-3 row stored after a short read (no hash, `unreadable`) then counts as never read short: it is read again
 * once, and counted from there. Every other column of every row is kept as it was.
 */
val MIGRATION_3_4: Migration =
    object : Migration(3, 4) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `shortReads` INTEGER NOT NULL DEFAULT 0")
        }
    }

/**
 * Version 4 to 5 (CRY-024): the file results' identity, `dev`, `ino`, `mtimeNs` and `ctimeNs`, nullable and null for
 * every existing row, so each version-4 row is read again once (never «unchanged» without them). Every other column of
 * every row is kept as it was: a restored path stays restored and an alert mark stays, so the read again neither moves
 * a restored file nor repeats an alert already posted. The app results' `firstInstallTime` (audit I2), null for every
 * existing row: such a row is of an install not known, so its app is scanned again once and its mark is carried. The
 * restored files' `reason` (audit I4), told from the result row of that path and hash (known match, only when matched
 * with a list older than the restore, review F-M2; or risk), else null, and their identity (AND-P12), null: such a
 * restore cannot be told apart from another file and keeps its exemption. The file results' APK risk, reasons and
 * trackers (audit verdict seam I2): none for every existing row, which is read again once (above) and gets them then.
 */
val MIGRATION_4_5: Migration =
    object : Migration(4, 5) {
        override fun migrate(db: SupportSQLiteDatabase) {
            for (column in listOf("dev", "ino", "mtimeNs", "ctimeNs")) {
                db.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `$column` INTEGER")
            }
            db.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `apkRisk` TEXT")
            db.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `apkReasons` TEXT NOT NULL DEFAULT '[]'")
            db.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `apkTrackers` TEXT NOT NULL DEFAULT '[]'")
            db.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `skippable` INTEGER NOT NULL DEFAULT 0")
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `firstInstallTime` INTEGER")
            db.execSQL("ALTER TABLE `restored_files` ADD COLUMN `reason` TEXT")
            for (column in listOf("dev", "ino", "size", "mtimeNs", "ctimeNs")) {
                db.execSQL("ALTER TABLE `restored_files` ADD COLUMN `$column` INTEGER")
            }
            // The reason of a version-4 restore, from the result row the restore wrote at that path and hash: a known
            // match or a risk. No such row: unknown (null), which exempts no known match. A known match matched with
            // a list newer than the restore may be a restored risk the old bug (I4) made a known match: unknown too
            // (review F-M2).
            db.execSQL(
                "UPDATE `restored_files` SET `reason` = (SELECT CASE " +
                    "WHEN f.`verdict` = 'KNOWN_MALWARE' AND f.`hashesListAtUnix` IS NOT NULL " +
                    "AND f.`hashesListAtUnix` * 1000 <= `restored_files`.`restoredMs` THEN 'KNOWN_MALWARE' " +
                    "WHEN f.`verdict` = 'RISK' THEN 'RISK_BY_USER' END " +
                    "FROM `file_scan_results` f WHERE f.`path` = `restored_files`.`path` " +
                    "AND lower(f.`sha256`) = lower(`restored_files`.`sha256`))",
            )
        }
    }

/**
 * Version 5 to 6 (lane D step 0), both schema changes of Plan 5b's last lane in one step:
 * - `file_entry_hashes` (route S): the entry hashes of a container whose analysis was complete, so a
 *   new list can be matched without reading the file. Created empty: no version-5 container has its entries stored, so
 *   each one waits for a read as in version 5 (nothing is rematched on hashes that were never kept).
 * - `allowed_domains.categories` (progress ruling «DNS exception categories»): the categories each exception lets
 *   through. Every version-5 exception gets ads and trackers, exactly what it let through then (`AllowEntry.user`):
 *   none becomes an exception for phishing or malware.
 * Every other column of every row is kept as it was. The DDL is what Room 2.8.5 generates for the entities (exported
 * from this version on in `app/schemas`), and Room validates it on open.
 */
val MIGRATION_5_6: Migration =
    object : Migration(5, 6) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS `file_entry_hashes` (" +
                    "`path` TEXT NOT NULL, `sha256` TEXT NOT NULL, `entryCount` INTEGER NOT NULL, " +
                    "`hashes` BLOB NOT NULL, PRIMARY KEY(`path`), " +
                    "FOREIGN KEY(`path`) REFERENCES `file_scan_results`(`path`) " +
                    "ON UPDATE NO ACTION ON DELETE CASCADE )",
            )
            db.execSQL(
                "ALTER TABLE `allowed_domains` ADD COLUMN `categories` TEXT NOT NULL " +
                    "DEFAULT $ALLOWED_DEFAULT_CATEGORIES_SQL",
            )
        }
    }

/**
 * Version 6 to 7: the watch level of the app results (`watchLevel`, `watchState`, `monitoringMark`), the values their
 * package and certificates give (`pairValues`), and the comparison of the app and the file results with the stalkerware
 * list (`stalkerwareMatch`, `stalkerwareListAtUnix`). No row has any of it yet: the state is `PENDING`, never worked
 * out, and the rest is null, not read or not compared, so nothing is claimed of an app until it is looked at again.
 * Every other column of every row is kept as it was.
 */
val MIGRATION_6_7: Migration =
    object : Migration(6, 7) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `watchLevel` TEXT")
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `watchState` TEXT NOT NULL DEFAULT 'PENDING'")
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `monitoringMark` TEXT")
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `pairValues` TEXT")
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `stalkerwareMatch` TEXT")
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `stalkerwareListAtUnix` INTEGER")
            db.execSQL("ALTER TABLE `file_scan_results` ADD COLUMN `stalkerwareListAtUnix` INTEGER")
        }
    }

/**
 * Version 7 to 8: two indices of the file results, by what the rows are counted by and by alert mark. No row and no
 * column changes.
 */
val MIGRATION_7_8: Migration =
    object : Migration(7, 8) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `file_scan_results_groups` ON `file_scan_results` " +
                    "(`verdict`, `status`, `issues`, `apkReasons`, `analyzerVersion`, `hashesListAtUnix`, `path`)",
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `file_scan_results_alerted` ON `file_scan_results` (`alertedKind`)",
            )
        }
    }

/**
 * Version 8 to 9: the analyzer version that gave each app its trackers (`trackersVersion`). No row knows it yet (null):
 * the trackers of each one are looked for again once. Every other column of every row is kept as it was.
 */
val MIGRATION_8_9: Migration =
    object : Migration(8, 9) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL("ALTER TABLE `app_scan_results` ADD COLUMN `trackersVersion` INTEGER")
        }
    }

/**
 * Version 9 to 10: where a large file that is read in pages is (`large_file_progress`). Created empty: no file was read
 * in pages before. Every row of every other table is kept as it was. The DDL is what Room 2.8.5 generates for the
 * entity, and Room validates it on open.
 */
val MIGRATION_9_10: Migration =
    object : Migration(9, 10) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS `large_file_progress` (" +
                    "`path` TEXT NOT NULL, `analyzerVersion` INTEGER NOT NULL, `cursor` TEXT NOT NULL, " +
                    "`pages` INTEGER NOT NULL, `spentMs` INTEGER NOT NULL, `deaths` INTEGER NOT NULL, " +
                    "`killed` INTEGER NOT NULL, `restarts` INTEGER NOT NULL, `cuts` INTEGER NOT NULL, " +
                    "`cutAtMs` INTEGER NOT NULL, PRIMARY KEY(`path`), " +
                    "FOREIGN KEY(`path`) REFERENCES `file_scan_results`(`path`) " +
                    "ON UPDATE NO ACTION ON DELETE CASCADE )",
            )
        }
    }
