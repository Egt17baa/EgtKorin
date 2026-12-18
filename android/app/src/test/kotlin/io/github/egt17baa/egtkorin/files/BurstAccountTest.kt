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
 * is quiet), and (§18.2) a row present for other bytes, the queue quiet, the claim shown (breach).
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
            account.poll(BurstPoll(t, true, 0, running = true, done = done, total = RETRY_TOTAL, whole = reached))
            t += SECOND
        }
        assertNull("covered while the call runs", account.breach)
        assertTrue(account.nondrainPolls > 0)
        assertEquals(RETRY_TOTAL, account.maxInHand)

        repeat(QUIET_POLLS) {
            account.poll(BurstPoll(t, true, 0, running = false, done = 0, total = 0, whole = reached))
            t += SECOND
        }

        assertNotNull("one file lost, the queue quiet, «Tiempo real» shown", account.breach)
        assertTrue(account.breach!!, "holder=none" in account.breach!!)
    }

    /**
     * (d) Director decisions 7 §18.2 (run 50203408560, 37.0 and 37.2: 226 of 5 001 rows `COMPLETE`, size 0, against
     * 32 bytes on disk, «Tiempo real» the whole run): every file has a row, but [STALE] of them are of other bytes
     * (another size). With the queue quiet and the claim shown, they are outside: a breach that names them. A row that
     * merely exists is not reached.
     */
    @Test
    fun rows_present_for_other_bytes_with_the_queue_quiet_and_the_claim_shown_are_a_breach() {
        val account = account()
        var t = CHECK_FROM_MS
        repeat(QUIET_POLLS) {
            val whole = EXPECTED - STALE
            account.poll(BurstPoll(t, true, 0, running = false, done = 0, total = 0, whole, present = EXPECTED))
            t += SECOND
        }

        val breach = checkNotNull(account.breach) { "$STALE rows of other bytes, the queue quiet, «Tiempo real» shown" }
        assertEquals(STALE, account.lastOutside)
        assertTrue(breach, "quiet=true" in breach)
        assertTrue(breach, "whole=${EXPECTED - STALE} present=$EXPECTED stale=$STALE" in breach)
    }

    /**
     * (d), the other side: the same rows of other bytes, each offered again and waiting in the queue (the watch saw the
     * change), are no breach while they wait, and none once they are analysed whole.
     */
    @Test
    fun rows_of_other_bytes_waiting_again_are_no_breach() {
        val account = account()
        var t = CHECK_FROM_MS
        repeat(QUIET_POLLS) {
            val poll =
                BurstPoll(
                    t,
                    true,
                    STALE,
                    running = false,
                    done = 0,
                    total = 0,
                    whole = EXPECTED - STALE,
                    present = EXPECTED,
                )
            account.poll(poll)
            t += SECOND
        }
        repeat(QUIET_POLLS) {
            account.poll(BurstPoll(t, true, 0, running = false, done = 0, total = 0, whole = EXPECTED))
            t += SECOND
        }

        assertNull(account.breach)
    }

    /**
     * Re-review 2 m1: a suspect that clears is forgotten. A slow drain with the claim shown: each batch's take→progress
     * gap leaves a full batch outside for one poll, with clean polls in between, and gaps [PERSIST_MS] and more apart.
     * Nothing is lost, so no breach (without the reset, two such gaps would read as one breach).
     */
    @Test
    fun transient_gaps_far_apart_with_clean_polls_between_are_no_breach() {
        val account = account()
        var t = CHECK_FROM_MS
        var reached = EXPECTED - 3 * DRAIN_BATCH
        repeat(3) {
            // The gap: the batch has left `waiting`, the progress still reads the last call done.
            val waiting = EXPECTED - reached - DRAIN_BATCH
            account.poll(BurstPoll(t, true, waiting, running = true, done = 0, total = 0, whole = reached))
            t += SECOND
            for (done in 0 until DRAIN_BATCH step SLOW_STEP) {
                account.poll(BurstPoll(t, true, waiting, running = true, done, DRAIN_BATCH, reached + done))
                t += SECOND
            }
            reached += DRAIN_BATCH
        }

        assertNull(account.breach)
        assertEquals(EXPECTED, reached)
    }

    /**
     * Re-review 2 m1: the debounce grace. Files still in the debouncer's quiet time are outside with the claim shown,
     * longer than [PERSIST_MS], but all before the check starts: no breach.
     */
    @Test
    fun files_outside_before_the_grace_ends_are_no_breach() {
        val account = BurstAccount(EXPECTED, LATE_CHECK_FROM_MS, PERSIST_MS, DRAIN_BATCH)
        var t = 0L
        while (t < LATE_CHECK_FROM_MS) {
            account.poll(BurstPoll(t, true, 0, running = false, done = 0, total = 0, whole = EXPECTED - 5))
            t += SECOND
        }
        repeat(QUIET_POLLS) {
            account.poll(BurstPoll(t, true, 0, running = false, done = 0, total = 0, whole = EXPECTED))
            t += SECOND
        }

        assertNull(account.breach)
    }

    /**
     * Re-review 2 m1: a falling count is files being reached, not lost: the suspect restarts at each fall. Files
     * outside fall by one a second for longer than [PERSIST_MS] and reach zero: no breach.
     */
    @Test
    fun a_count_that_keeps_falling_restarts_the_suspect() {
        val account = account()
        var t = CHECK_FROM_MS
        for (outside in FALLING_FROM downTo 0) {
            account.poll(BurstPoll(t, true, 0, running = false, done = 0, total = 0, whole = EXPECTED - outside))
            t += SECOND
        }

        assertNull(account.breach)
    }

    /**
     * Re-review 2 m2: a drain batch waits for the queue's lock behind another call (the 15-minute check, 300 paths)
     * whose `total - done` falls as it works: the batch is outside, and the breach (fail-closed) says who held the
     * queue, so it can be told apart from a loss.
     */
    @Test
    fun a_breach_under_another_call_names_the_holder() {
        val account = account()
        var t = CHECK_FROM_MS
        val reached = EXPECTED - DRAIN_BATCH
        for (done in RETRY_TOTAL - DRAIN_BATCH until RETRY_TOTAL) {
            account.poll(BurstPoll(t, true, 0, running = true, done = done, total = RETRY_TOTAL, whole = reached))
            t += SECOND
        }

        val breach = checkNotNull(account.breach)
        assertTrue(breach, "running=true" in breach)
        assertTrue(breach, "done/total=" in breach && "/$RETRY_TOTAL" in breach)
        assertTrue(breach, "holder=other-call" in breach)
    }

    /** A breach needs the claim: files outside while the Files tab says the watch is behind are no breach. */
    @Test
    fun files_outside_with_the_claim_not_shown_are_no_breach() {
        val account = account()
        var t = CHECK_FROM_MS
        repeat(QUIET_POLLS) {
            account.poll(BurstPoll(t, false, 0, running = false, done = 0, total = 0, whole = EXPECTED - 1))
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
        const val SLOW_STEP = 8
        const val LATE_CHECK_FROM_MS = 20_000L
        const val FALLING_FROM = 12
        const val STALE = 226
    }
}
