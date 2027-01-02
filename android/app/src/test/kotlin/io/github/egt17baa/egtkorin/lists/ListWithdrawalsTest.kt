// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import androidx.room.Room
import androidx.room.withTransaction
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.fileRow
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.IOException

/** Lists withdrawn while a look is under way, over the real tables. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ListWithdrawalsTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private lateinit var db: AppDatabase
    private lateinit var withdrawals: ListWithdrawals

    @Before
    fun open() {
        val context = RuntimeEnvironment.getApplication()
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).allowMainThreadQueries().build()
        withdrawals = ListWithdrawals { write -> db.withTransaction(write) }
    }

    @After
    fun close() = db.close()

    private val clean = fileRow("/s/clean").copy(hashesListAtUnix = AT, stalkerwareListAtUnix = AT)

    private suspend fun write(
        since: Int,
        row: FileScanResultEntity,
    ) = withdrawals.write(since) { db.fileScans().upsert(row.without(it)) }

    private fun withdraw() = withdrawals.withdraw(AT, db.listStamps()::forget)

    /** The rule for a row still in memory is that of the tables, whatever its date, mark and list. */
    @Test
    fun a_row_not_written_yet_is_forgotten_as_a_stored_one() =
        runBlocking {
            val listed = listOf(FileFinding("stalkerware_list_match", null))
            val rows =
                listOf(null, 40L, AT - 1, AT, AT + 1_000_000).flatMapIndexed { i, date ->
                    val row = clean.copy(hashesListAtUnix = date, stalkerwareListAtUnix = date)
                    FileVerdict.entries.flatMap { verdict ->
                        listOf(emptyList(), listed).map { found ->
                            row.copy(path = "/$i/$verdict/${found.size}", verdict = verdict, findings = found)
                        }
                    }
                }
            rows.forEach { db.fileScans().upsert(it) }

            withdraw()

            for (row in rows) assertEquals(row.without(AT), db.fileScans().get(row.path))
        }

    @Test
    fun what_began_before_is_forgotten_and_what_begins_after_is_not() =
        runBlocking {
            val since = withdrawals.since
            withdraw()
            write(since, clean)
            assertNull(db.fileScans().get(clean.path)?.hashesListAtUnix)
            write(withdrawals.since, clean)
            assertEquals(clean, db.fileScans().get(clean.path))
        }

    /** A look that begins while the tables are being forgotten may have read what was there before. */
    @Test
    fun what_begins_during_the_withdrawal_counts_as_before_it() =
        runBlocking {
            var since = -1
            withdrawals.withdraw(AT) {
                since = withdrawals.since
                db.listStamps().forget(it)
            }
            write(since, clean)
            assertNull(db.fileScans().get(clean.path)?.hashesListAtUnix)
        }

    /** A write that saw no withdrawal ends before the tables are forgotten, and is forgotten with them. */
    @Test
    fun a_write_under_way_is_forgotten_with_the_rest() =
        runBlocking {
            val inside = CompletableDeferred<Unit>()
            val since = withdrawals.since
            val writing =
                async(Dispatchers.IO) {
                    withdrawals.write(since) { at ->
                        inside.complete(Unit)
                        delay(WAIT_MS)
                        db.fileScans().upsert(clean.without(at))
                    }
                }
            inside.await()
            val withdrawing = async(Dispatchers.IO) { withdraw() }
            writing.await()
            withdrawing.await()
            assertNull(db.fileScans().get(clean.path)?.hashesListAtUnix)
        }

    /** Not forgotten: what begins after may still have read a row with that date. */
    @Test
    fun a_withdrawal_that_fails_has_not_ended() =
        runBlocking {
            assertThrows(IOException::class.java) { withdrawals.withdraw(AT) { throw IOException("full") } }
            write(withdrawals.since, clean)
            assertNull(db.fileScans().get(clean.path)?.hashesListAtUnix)
            withdraw()
            write(withdrawals.since, clean)
            assertEquals(AT, db.fileScans().get(clean.path)?.hashesListAtUnix)
        }

    private companion object {
        const val AT = 1_798_857_359L
        const val WAIT_MS = 300L
    }
}
