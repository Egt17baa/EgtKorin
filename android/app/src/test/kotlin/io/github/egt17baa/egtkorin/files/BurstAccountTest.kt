// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Row 8's check of Invariant 1 (`RealtimeMatrixTest.row08_burst_of_5000_files`), on recorded polls (director
 * decisions 7 §13.1 condition 1): a burst lost nothing with a batch in hand (no breach), one file lost with the
 * claim shown (breach), one file lost while a call that is not a drain batch holds the queue (breach once the queue
 * is quiet).
 */
class BurstAccountTest {
    private fun account() = BurstAccount(EXPECTED, CHECK_FROM_MS, PERSIST_MS, DRAIN_BATCH)

    /**
     * The queue drains [offered] files a batch of 64 at a time, as `FileScanQueue.drain` does: the batch leaves
     * `waiting` at once and gets its rows as its call goes, a quarter of it a second; the claim reads «Tiempo real»
     * once fewer than 100 wait (`FILES_DELAY_SHOWN`). Each batch's first poll falls between the take and the call's
     * first progress (the last call's progress still reads done, nothing in hand). Ends with [quietPolls] quiet polls.
     */
    private fun drain(
        offered: Int,
        quietPolls: Int = 12,
    ): List<BurstPoll> {
        val polls = mutableListOf<BurstPoll>()
        var t = 0L
        var reached = 0
        while (reached < offered) {
            val batch = minOf(DRAIN_BATCH, offered - reached)
            val waiting = offered - reached - batch
            val shown = waiting < SHOWN_BELOW
            polls += BurstPoll(t, shown, waiting, running = true, done = DRAIN_BATCH, total = DRAIN_BATCH, reached)
            t += SECOND
            for (quarter in 1..3) {
                val done = batch * quarter / 4
                polls += BurstPoll(t, shown, waiting, running = true, done = done, total = batch, reached + done)
                t += SECOND
            }
            reached += batch
        }
        repeat(quietPolls) {
            polls += BurstPoll(t, true, 0, running = false, done = 0, total = 0, reached)
            t += SECOND
        }
        return polls
    }

    /** (a) Today's false red (re-review I-3): a lossless burst, with a batch in hand on every poll, is no breach. */
    @Test
    fun lossless_burst_with_a_batch_in_hand_is_no_breach() {
        val account = account()
        drain(EXPECTED).forEach(account::poll)

        assertNull(account.breach)
        assertEquals(DRAIN_BATCH - DRAIN_BATCH / 4, account.maxInHand)
        assertEquals(0, account.nondrainPolls)
        assertTrue(account.claimDropped)
    }

    /** (b) One file the watch never offered, with «Tiempo real» shown: a breach. */
    @Test
    fun one_lost_file_with_the_claim_shown_is_a_breach() {
        val account = account()
        drain(EXPECTED - 1).forEach(account::poll)

        assertNotNull("one file lost and «Tiempo real» shown", account.breach)
        assertEquals(1, account.lastOutside)
    }

    /**
     * (c) One file lost while a call that is not a drain batch (the retry of 300 stored rows) holds the queue: its
     * `total - done` covers the lost file while it runs, so no breach then; once the queue is quiet, the file outside
     * is counted with no subtraction, and the breach is there.
     */
    @Test
    fun one_lost_file_under_a_call_that_is_not_a_batch_is_a_breach_once_quiet() {
        val account = account()
        var t = CHECK_FROM_MS
        val reached = EXPECTED - 1
        for (done in 0 until RETRY_TOTAL step RETRY_STEP) {
            account.poll(BurstPoll(t, true, 0, running = true, done = done, total = RETRY_TOTAL, reached = reached))
            t += SECOND
        }
        assertNull("covered while the call runs", account.breach)
        assertTrue(account.nondrainPolls > 0)
        assertEquals(RETRY_TOTAL, account.maxInHand)

        repeat(QUIET_POLLS) {
            account.poll(BurstPoll(t, true, 0, running = false, done = 0, total = 0, reached = reached))
            t += SECOND
        }

        assertNotNull("one file lost, the queue quiet, «Tiempo real» shown", account.breach)
    }

    /** A breach needs the claim: files outside while the Files tab says the watch is behind are no breach. */
    @Test
    fun files_outside_with_the_claim_not_shown_are_no_breach() {
        val account = account()
        var t = CHECK_FROM_MS
        repeat(QUIET_POLLS) {
            account.poll(BurstPoll(t, false, 0, running = false, done = 0, total = 0, reached = EXPECTED - 1))
            t += SECOND
        }

        assertNull(account.breach)
        assertTrue(account.claimDropped)
    }

    private companion object {
        const val EXPECTED = 5001
        const val SECOND = 1_000L
        const val CHECK_FROM_MS = 6_000L
        const val PERSIST_MS = 6_000L
        const val DRAIN_BATCH = 64
        const val SHOWN_BELOW = 100
        const val RETRY_TOTAL = 300
        const val RETRY_STEP = 10
        const val QUIET_POLLS = 12
    }
}
