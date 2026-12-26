// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Every write of the app's database is on the disk when it returns: `PRAGMA synchronous` is 2 (FULL) on the connection
 * that writes, however it came to be opened. Robolectric opens its connections with 0 (OFF), so a 2 is the app's own.
 * What a device answers is `DatabaseSyncEndToEndTest`'s.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DatabaseSyncTest {
    private val context = RuntimeEnvironment.getApplication()
    private var db: AppDatabase? = null

    @Before
    fun none() {
        context.deleteDatabase(AppDatabase.NAME)
    }

    @After
    fun close() {
        db?.close()
        context.deleteDatabase(AppDatabase.NAME)
    }

    @Test
    fun `a_new_database_writes_to_the_disk`() = opened { assertEquals(FULL, synchronous(it)) }

    @Test
    fun `a_database_of_an_old_version_writes_to_the_disk - after its migrations`() {
        OldDatabases.create(context, 1)
        opened { assertEquals(FULL, synchronous(it)) }
    }

    /** Android opens its connections again, with a value of its own first: a `PRAGMA` run only once would be lost. */
    @Test
    fun `connections_that_are_opened_again_write_to_the_disk`() =
        opened { sqlite ->
            sqlite.disableWriteAheadLogging()
            assertFalse("the log is off: the connections were opened again", sqlite.isWriteAheadLoggingEnabled)
            assertEquals("without the log", FULL, synchronous(sqlite))

            assertTrue("the log is on again", sqlite.enableWriteAheadLogging())
            assertEquals(FULL, synchronous(sqlite))
            assertEquals("wal", pragma(sqlite, "journal_mode"))
        }

    /** The app's own database, as the app opens it, off the main thread. */
    private fun opened(check: (SupportSQLiteDatabase) -> Unit) =
        runBlocking(Dispatchers.IO) {
            check(
                AppDatabase
                    .build(context)
                    .also { db = it }
                    .openHelper.writableDatabase,
            )
        }

    private fun synchronous(sqlite: SupportSQLiteDatabase): Int = pragma(sqlite, "synchronous").toInt()

    /** Asked inside a transaction: of the connection that writes, never of one that only reads. */
    private fun pragma(
        sqlite: SupportSQLiteDatabase,
        name: String,
    ): String {
        sqlite.beginTransaction()
        try {
            return sqlite.query("PRAGMA $name").use {
                assertTrue("PRAGMA $name gave nothing", it.moveToFirst())
                it.getString(0)
            }
        } finally {
            sqlite.endTransaction()
        }
    }

    private companion object {
        /** `PRAGMA synchronous`: 0 OFF, 1 NORMAL, 2 FULL, 3 EXTRA. */
        const val FULL = 2
    }
}
