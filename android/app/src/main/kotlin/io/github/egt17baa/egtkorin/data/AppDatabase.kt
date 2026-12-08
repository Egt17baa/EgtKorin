// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters

/**
 * Block log and user exceptions, in the app's internal storage (never in backups: see
 * `res/xml/data_extraction_rules.xml`). No exported schema: version 1 to 2 is the hand-written [MIGRATION_1_2].
 * Version 2 adds the app scan results and the trusted apps.
 */
@Database(
    entities =
        [
            BlockEventEntity::class,
            AllowedDomainEntity::class,
            AppScanResultEntity::class,
            TrustedAppEntity::class,
        ],
    version = 2,
    exportSchema = false,
)
@TypeConverters(ScanConverters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun blockEvents(): BlockEventDao

    abstract fun allowedDomains(): AllowedDomainDao

    abstract fun appScans(): AppScanDao

    abstract fun trustedApps(): TrustedAppDao

    companion object {
        const val NAME = "egtkorin.db"

        fun build(context: Context): AppDatabase {
            val builder = Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, NAME)
            return builder.addMigrations(MIGRATION_1_2).build()
        }
    }
}
