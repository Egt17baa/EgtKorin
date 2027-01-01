// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import androidx.sqlite.db.SupportSQLiteDatabase

/**
 * Block log and user exceptions, in the app's internal storage (never in backups: see
 * `res/xml/data_extraction_rules.xml`). Each version step is a hand-written, tested migration ([MIGRATION_1_2],
 * [MIGRATION_2_3], [MIGRATION_3_4], [MIGRATION_4_5], [MIGRATION_5_6], [MIGRATION_6_7]), never a destructive
 * fallback; the schema is exported to `app/schemas` from version 6 on (versions 1 to 5 never were: the tests write
 * them out). Version 2 adds the app scan results and the trusted apps; version 3 the alert marks, the file results, the
 * quarantine and the restored files; version 4 the short-read count of the file results; version 5 their identity (dev,
 * inode, mtime and ctime) and the app results' `firstInstallTime`; version 6 the containers' entry hashes and each
 * exception's categories; version 7 the watch level of the app results and the comparison of both results with the
 * stalkerware list; version 8 two indices; version 9 the analyzer of each app's trackers; version 10 where a large
 * file read in pages is.
 */
@Database(
    entities =
        [
            BlockEventEntity::class,
            AllowedDomainEntity::class,
            AppScanResultEntity::class,
            TrustedAppEntity::class,
            FileScanResultEntity::class,
            QuarantineEntity::class,
            RestoredFileEntity::class,
            FileEntryHashesEntity::class,
            LargeFileProgressEntity::class,
        ],
    version = 10,
    exportSchema = true,
)
@TypeConverters(ScanConverters::class, EnumConverters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun blockEvents(): BlockEventDao

    abstract fun allowedDomains(): AllowedDomainDao

    abstract fun appScans(): AppScanDao

    abstract fun trustedApps(): TrustedAppDao

    abstract fun fileScans(): FileScanDao

    abstract fun listStamps(): ListStampsDao

    abstract fun quarantine(): QuarantineDao

    abstract fun restoredFiles(): RestoredFileDao

    abstract fun fileEntryHashes(): FileEntryHashesDao

    companion object {
        const val NAME = "egtkorin.db"

        fun build(context: Context): AppDatabase {
            val builder = Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, NAME)
            return builder
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5, MIGRATION_5_6, MIGRATION_6_7)
                .addMigrations(MIGRATION_7_8, MIGRATION_8_9, MIGRATION_9_10)
                .addCallback(WritesToTheDisk)
                .build()
        }

        /**
         * Every write is on the disk when it returns (`FULL`). A move writes its copy's row and only then has the
         * original deleted: with Android's own value for a write-ahead log, a power cut could undo that row, and
         * nothing would say where the copy is. Android keeps the statement and runs it on every connection that it
         * opens, after its own value; a `PRAGMA` run here once would be lost with its connection. If it fails, every
         * read and write throws: nothing is written without it.
         */
        private object WritesToTheDisk : Callback() {
            override fun onOpen(db: SupportSQLiteDatabase) {
                db.execPerConnectionSQL("PRAGMA synchronous=FULL", null)
            }
        }
    }
}
