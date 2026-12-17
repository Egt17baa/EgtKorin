// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters

/**
 * Block log and user exceptions, in the app's internal storage (never in backups: see
 * `res/xml/data_extraction_rules.xml`). No exported schema: each version step is a hand-written, tested migration
 * ([MIGRATION_1_2], [MIGRATION_2_3], [MIGRATION_3_4], [MIGRATION_4_5]), never a destructive fallback. Version 2 adds
 * the app scan results and the trusted apps; version 3 the alert marks, the file results, the quarantine and the
 * restored files; version 4 the short-read count of the file results; version 5 their identity (dev, inode, mtime and
 * ctime) and the app results' `firstInstallTime`.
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
        ],
    version = 5,
    exportSchema = false,
)
@TypeConverters(ScanConverters::class, EnumConverters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun blockEvents(): BlockEventDao

    abstract fun allowedDomains(): AllowedDomainDao

    abstract fun appScans(): AppScanDao

    abstract fun trustedApps(): TrustedAppDao

    abstract fun fileScans(): FileScanDao

    abstract fun quarantine(): QuarantineDao

    abstract fun restoredFiles(): RestoredFileDao

    companion object {
        const val NAME = "egtkorin.db"

        fun build(context: Context): AppDatabase {
            val builder = Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, NAME)
            return builder.addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5).build()
        }
    }
}
