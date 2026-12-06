// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

/**
 * Block log and user exceptions, in the app's internal storage (never in backups: see
 * `res/xml/data_extraction_rules.xml`). No exported schema yet: version 1 needs no migration.
 */
@Database(entities = [BlockEventEntity::class, AllowedDomainEntity::class], version = 1, exportSchema = false)
abstract class AppDatabase : RoomDatabase() {
    abstract fun blockEvents(): BlockEventDao

    abstract fun allowedDomains(): AllowedDomainDao

    companion object {
        const val NAME = "egtkorin.db"

        fun build(context: Context): AppDatabase {
            val builder = Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, NAME)
            return builder.build()
        }
    }
}
