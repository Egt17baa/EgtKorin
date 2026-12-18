// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * One look at the burst of `RealtimeMatrixTest` row 8, read in this order: [waiting], then the progress ([running],
 * [done] of [total]), then the rows ([whole], [present]). A file moving on in between is then counted twice, never
 * missed.
 *
 * - [atMs]: the poll's monotonic time.
 * - [claimShown]: the Files tab reads «Tiempo real» (`RealtimeMatrixTest.Claim`).
 * - [waiting]: `FileScanQueue.waiting`, what the queue was offered and has not taken yet.
 * - [running], [done], [total]: `FileScanQueue.progress`, the call that holds the queue now.
 * - [whole]: the burst's files **analysed whole**, each counted once: a `COMPLETE` row with the size and the SHA-256
 *   of the bytes written, or a held quarantine row with the same (director decisions 7 §13.2, §18.2). A row of any
 *   other status, or of other bytes (run 50203408560: `COMPLETE`, size 0, against 32 bytes on disk), is not reached.
 * - [present]: the burst's files with a stored row of any status or held, whole or not. Only logged: the rows present
 *   but not whole are the ones a breach names (`stale=`).
 */
data class BurstPoll(
    val atMs: Long,
    val claimShown: Boolean,
    val waiting: Int,
    val running: Boolean,
    val done: Int,
    val total: Int,
    val whole: Int,
    val present: Int = whole,
)

/**
 * Row 8's check of Invariant 1 (director decisions 7 §13.1; re-review I-3): «Tiempo real» is never shown, past the
 * debounce grace, while a written file is neither analysed whole, nor waiting in the queue, nor in the queue's hand.
 * A file counts as reached only by its whole row ([BurstPoll.whole]): a row that merely exists, for other bytes, is
 * outside (§18.2; accounting case (d)).
 *
 * - **In hand** is `total - done` of the running call (`FileScanProgress.kt:6-8`). It is per call, not per batch
 *   (`FileScanQueue.kt:185-197`): a drain batch (at most [drainBatch]) or any other call, a recovery pass or the retry
 *   of stored rows, with a list of its own. Such a call could cover a lost file while it runs, so the polls that see
 *   one ([nondrainPolls], `total > drainBatch`) and the largest in-hand count ([maxInHand]) are logged.
 * - **Quiet**: nothing waiting and nothing running on two polls in a row. Then the files outside are counted with no
 *   subtraction at all.
 * - **A breach must persist**: `outside > 0` with the claim shown, on two polls at least [persistMs] apart, with the
 *   count not falling in between. A batch taken from `waiting` before its call publishes its progress is outside for
 *   a moment only; a lost file stays outside until a recovery finds it.
 * - Nothing counts before [checkFromMs]: the last files of the burst may still wait their quiet time in the debouncer.
 */
class BurstAccount(
    private val expected: Int,
    private val checkFromMs: Long,
    private val persistMs: Long,
    private val drainBatch: Int,
) {
    /** The first poll of the current run of polls with files outside and the claim shown. */
    private data class Suspect(
        val atMs: Long,
        val outside: Int,
    )

    private var suspect: Suspect? = null
    private var quietPolls = 0

    var maxInHand = 0
        private set
    var nondrainPolls = 0
        private set
    var claimDropped = false
        private set

    /** The first breach, with what it saw; null while there is none. */
    var breach: String? = null
        private set

    /** The files outside at the last poll (for the row's failure message). */
    var lastOutside = 0
        private set

    fun poll(p: BurstPoll) {
        val inHand = if (p.running) (p.total - p.done).coerceAtLeast(0) else 0
        maxInHand = maxOf(maxInHand, inHand)
        if (p.running && p.total > drainBatch) nondrainPolls++
        if (!p.claimShown) claimDropped = true
        quietPolls = if (p.waiting == 0 && !p.running) quietPolls + 1 else 0
        val quiet = quietPolls >= 2
        val outside = if (quiet) expected - p.whole else expected - p.whole - p.waiting - inHand
        lastOutside = outside
        if (p.claimShown && outside > 0 && p.atMs >= checkFromMs) {
            val seen =
                "quiet=$quiet waiting=${p.waiting} in_hand=$inHand whole=${p.whole} present=${p.present} " +
                    "stale=${p.present - p.whole} " +
                    "running=${p.running} done/total=${p.done}/${p.total} holder=${holder(p)}"
            suspect(p, outside, seen)
        } else {
            suspect = null
        }
    }

    /**
     * Who holds the queue at [p] (re-review 2 m2): `drain-batch` (a list of at most [drainBatch]), `other-call` (a
     * longer list: the 15-minute check, a recovery or the retry of stored rows; a drain batch may be waiting behind it
     * for the queue's lock, out of `waiting` and not yet in hand), or `none`.
     */
    private fun holder(p: BurstPoll): String =
        when {
            !p.running -> "none"
            p.total > drainBatch -> "other-call"
            else -> "drain-batch"
        }

    /** Files outside with the claim shown at [p]: a breach once that has lasted [persistMs] without falling. */
    private fun suspect(
        p: BurstPoll,
        outside: Int,
        seen: String,
    ) {
        val first = suspect
        if (first == null || outside < first.outside) {
            suspect = Suspect(p.atMs, outside)
        } else if (p.atMs - first.atMs >= persistMs && breach == null) {
            breach =
                "«Tiempo real» shown with $outside files neither analysed whole, nor waiting, nor in hand, " +
                "for ${p.atMs - first.atMs} ms ($seen)"
        }
    }

    /** What the row logs: the largest in-hand count, the polls under another call, whether the claim dropped. */
    fun notes(): String {
        val dropped = if (claimDropped) "yes" else "no"
        return "max_in_hand=$maxInHand nondrain_polls=$nondrainPolls claim_dropped=$dropped"
    }
}
