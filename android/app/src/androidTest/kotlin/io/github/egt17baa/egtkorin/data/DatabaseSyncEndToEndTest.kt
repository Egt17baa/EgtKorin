// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.os.Build
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.filter.E2e
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What a power cut may take from the app's own database, read on the device: `PRAGMA synchronous` on the connection
 * that writes. A move holds its copy, writes its row and only then has the original deleted. With 2 (FULL) that row
 * is on the disk when the write returns; with 1 (NORMAL) and a write-ahead log, the last writes may be undone by a
 * power cut, and the original would be gone with no row that says where its copy is.
 */
@RunWith(AndroidJUnit4::class)
class DatabaseSyncEndToEndTest {
    @Test
    fun a_write_is_on_the_disk_when_it_returns() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val db = (context.applicationContext as EgtKorinApplication).graph.db
        // Opened as the app opens it: the first query of its own does it.
        runBlocking { db.quarantine().get("not-an-id") }
        val helper = db.openHelper.writableDatabase
        // Inside a transaction, so that it is asked of the connection that writes, never of one that only reads.
        val (synchronous, journal) =
            db.runInTransaction<Pair<Int, String>> { number(helper, "synchronous") to text(helper, "journal_mode") }
        E2e.log("database synchronous=$synchronous journal_mode=$journal sdk=${Build.VERSION.SDK_INT}")
        assertEquals("PRAGMA synchronous of the connection that writes (journal $journal)", FULL, synchronous)
        E2e.log("$TEST passed a_write_is_on_the_disk_when_it_returns: synchronous=$synchronous journal_mode=$journal")
    }

    private fun number(
        db: SupportSQLiteDatabase,
        pragma: String,
    ): Int =
        db.query("PRAGMA $pragma").use {
            assertTrue("PRAGMA $pragma gave nothing", it.moveToFirst())
            it.getInt(0)
        }

    private fun text(
        db: SupportSQLiteDatabase,
        pragma: String,
    ): String =
        db.query("PRAGMA $pragma").use {
            assertTrue("PRAGMA $pragma gave nothing", it.moveToFirst())
            it.getString(0)
        }

    private companion object {
        const val TEST = "DatabaseSyncEndToEndTest"

        /** `PRAGMA synchronous`: 0 OFF, 1 NORMAL, 2 FULL, 3 EXTRA. */
        const val FULL = 2
    }
}
