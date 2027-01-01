// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private class RecordingDao(
    private val failure: Throwable? = null,
    private val removed: Int = 3,
) : BlockEventDao {
    var kept: LongRange? = null
    var cleared = 0

    override suspend fun insertAll(e: List<BlockEventEntity>) = Unit

    override fun recent(limit: Int): Flow<List<BlockEventEntity>> = emptyFlow()

    override suspend fun trimTo(keep: Int): Int = 0

    override suspend fun deleteOutside(
        fromMs: Long,
        toMs: Long,
    ): Int {
        failure?.let { throw it }
        kept = fromMs..toMs
        return removed
    }

    override suspend fun deleteAll(): Int {
        failure?.let { throw it }
        cleared++
        return removed
    }
}

/** CRY-010: the 7-day retention must not depend on the filter running. */
class BlockLogRetentionTest {
    private val now = 1_800_000_000_000L

    @Test
    fun purge_keeps_seven_days_and_one_ahead() {
        val dao = RecordingDao()

        val removed = runBlocking { dao.purgeExpired(now) }

        assertEquals(3, removed)
        val day = 24L * 60 * 60 * 1000
        assertEquals(now - 7 * day..now + day, dao.kept)
    }

    @Test
    fun a_failing_purge_is_logged_and_contained() {
        val logged = mutableListOf<String>()
        val dao = RecordingDao(failure = IllegalStateException("db closed"))

        val removed = runBlocking { dao.purgeExpired(now) { message, _ -> logged += message } }

        assertNull(removed)
        assertTrue(logged.isNotEmpty())
    }

    @Test
    fun cancellation_is_not_swallowed() {
        val dao = RecordingDao(failure = CancellationException("stop"))
        assertThrows(CancellationException::class.java) { runBlocking { dao.purgeExpired(now) } }
    }
}
