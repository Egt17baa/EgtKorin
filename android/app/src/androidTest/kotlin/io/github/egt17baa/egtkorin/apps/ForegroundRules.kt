// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import androidx.work.WorkInfo

private val RUNNING = WorkInfo.State.RUNNING.name

/**
 * What one `FULL` run recorded ([ForegroundTimeline]): the looks, the service samples, when each work was enqueued
 * (the latest «Analizar ahora» before it was first seen) and when the test saw the run end.
 */
internal data class RecordedTimeline(
    val polls: List<TimelinePoll>,
    val samples: List<ServiceSample>,
    val firstSeen: Map<String, Long>,
    val endSeenAtMs: Long?,
) {
    val endMs: Long get() = endSeenAtMs ?: (polls.lastOrNull()?.atMs ?: 0L)

    /**
     * The window of each work (director decisions 6 §5, §8). It opens at the later of two times: the stamp of the
     * first look that saw the work RUNNING, and the start of the work's own first FG3 sample (the first service sample
     * that starts at or after that look and says foreground with id 3; after a replacement, the first one after the gap
     * between works, see [replacementGapMs]). With no such sample it opens at that look, so the samples of a service
     * that never entered the foreground count against R1. It closes at the last look (stamped before its query) at
     * which the work is RUNNING. A work has a window only if a look saw its own id-3 notification (posted since the
     * work was first seen).
     *
     * The service's own state anchors the window, not the notification's post time: Android 12+ may defer a
     * foreground service's notification by about 10 s, and R6 bounds both delays. Sorted by start. All times are the
     * device's wall clock (`System.currentTimeMillis()`, and `StatusBarNotification.postTime`, which system_server
     * takes from the same clock).
     */
    fun windows(): List<WorkWindow> =
        polls
            .filter { it.atMs < endMs }
            .flatMap { poll -> poll.works.filter { it.state == WorkInfo.State.RUNNING.name }.map { it.id to poll } }
            .groupBy({ it.first }, { it.second })
            .mapNotNull { (id, running) ->
                val since = firstSeen[id] ?: return@mapNotNull null
                val own = running.filter { poll -> poll.notification.let { it != null && it.postTimeMs >= since } }
                val firstLook = own.firstOrNull() ?: return@mapNotNull null
                val firstPost = own.minOf { checkNotNull(it.notification).postTimeMs }
                val firstRunning = running.first().atMs
                val lastRunning = running.last().atMs
                // The work's own FG3: the earliest sample that starts inside the work (from its first RUNNING look),
                // whatever the order of [samples]. A sample still FG3 from a previous work, started before this one
                // ran, never anchors it, so R6's service bound is never vacuous (review of d46dd36, M2).
                val foreground = ownForegroundMs(firstRunning, lastRunning, firstPost)
                WorkWindow(
                    workId = id,
                    fromMs = maxOf(firstRunning, foreground ?: firstRunning),
                    toMs = lastRunning,
                    looksFromMs = firstLook.atMs,
                    firstRunningMs = firstRunning,
                    firstPostMs = firstPost,
                    firstForegroundMs = foreground,
                )
            }.sortedBy { it.fromMs }

    /**
     * Whether the work [workId] has its own foreground behind it (director decisions 6 §12): an own FG3 sample, found
     * by the rule of [windows], has started, and a later look, stamped at or after the start of that sample, saw the
     * work RUNNING. The replace test replaces a work only once this holds, so that the work's window always reaches
     * its own FG3 and opens there: a work replaced before it (stress 48802279252: the look that showed its
     * notification came 5-40 ms before the service's FG3 sample) has only its pre-foreground samples, which are not
     * a fault. False for a work not seen RUNNING, or not first seen (not in [firstSeen]).
     */
    fun ownForegroundSeen(workId: String): Boolean {
        val since = firstSeen[workId] ?: return false
        val running = polls.filter { poll -> poll.works.any { it.id == workId && it.state == RUNNING } }
        val firstRunning = running.firstOrNull()?.atMs ?: return false
        val firstPost =
            running
                .mapNotNull { poll -> poll.notification?.postTimeMs?.takeIf { it >= since } }
                .minOrNull() ?: Long.MAX_VALUE
        val foreground = ownForegroundMs(firstRunning, Long.MAX_VALUE, firstPost) ?: return false
        return running.any { it.atMs >= foreground }
    }

    /**
     * The work's own FG3: the earliest sample that starts inside the work (from its first RUNNING look to [lastRunning]),
     * whatever the order of [samples]. A sample still FG3 from a previous work, started before this one ran, never
     * anchors it, so R6's service bound is never vacuous (review of d46dd36, M2); after a replacement the first FG3
     * after the gap between works ([replacementGapMs]). Null: none.
     */
    private fun ownForegroundMs(
        firstRunning: Long,
        lastRunning: Long,
        firstPost: Long,
    ): Long? {
        val sorted = samples.sortedBy { it.startMs }
        val gapMs = replacementGapMs(sorted, firstRunning, firstPost)
        return sorted
            .filter { it.category == SCAN_FOREGROUND && it.startMs in firstRunning..lastRunning }
            .firstOrNull { gapMs == null || it.startMs > gapMs }
            ?.startMs
    }

    /**
     * The gap between a replaced work and the next (director decisions 6 §10, approved (a)): the service was still in
     * the foreground for the earlier work when this one was first seen RUNNING (the last sample that starts before that
     * look says FG3), and the first sample from that look that does not say FG3 starts before this work's own first
     * notification was posted, that is before this work asked for its foreground. That sample is the old work's
     * service stopping, not this work losing its own foreground: the window opens at the first FG3 after it, and R6
     * bounds how late that comes. A sample not FG3 from this work's own post on is this work's loss (R1): the old
     * work's stop taking the new work's foreground with it. Null: no such gap. [sorted]: the samples by start.
     */
    private fun replacementGapMs(
        sorted: List<ServiceSample>,
        firstRunning: Long,
        firstPost: Long,
    ): Long? {
        val inherited = sorted.lastOrNull { it.startMs < firstRunning }?.category == SCAN_FOREGROUND
        val off = sorted.firstOrNull { it.startMs >= firstRunning && it.category != SCAN_FOREGROUND }
        return off?.startMs?.takeIf { inherited && it < firstPost }
    }
}

/**
 * A work's window. [fromMs]..[toMs] bounds the service samples (R1). The looks that count for R2-R4 are those from
 * the first look that saw the work's own notification ([looksFromMs]) to [toMs], as before decisions 6 §5.
 * [firstForegroundMs]: the start of the work's first FG3 sample (null: none, as [RecordedTimeline.windows] gives it
 * for a service never foreground), which R6 bounds.
 */
internal data class WorkWindow(
    val workId: String,
    val fromMs: Long,
    val toMs: Long,
    val looksFromMs: Long = fromMs,
    val firstRunningMs: Long = fromMs,
    val firstPostMs: Long = fromMs,
    val firstForegroundMs: Long? = null,
) {
    fun holds(atMs: Long): Boolean = atMs in looksFromMs..toMs

    fun fits(sample: ServiceSample): Boolean = sample.startMs >= fromMs && sample.endMs <= toMs
}

/**
 * The five rules of director decisions 6 §3.2 for a `FULL` run's foreground, over a recorded timeline. Pure: the
 * self-test (`ForegroundRulesTest`) feeds it made-up timelines. Each violation starts with its rule (`R1`…`R5`).
 *
 * 1. Every service sample wholly inside a work's window says foreground with id 3, and there is at least one. One
 *    handover gap is allowed per window (decisions 6 §11, see [notForeground]).
 * 2. A notification with id 3 **and** `FLAG_FOREGROUND_SERVICE` is seen at least once inside a window.
 * 3. A plain id-3 notification only before the first flagged one, only while the service is already foreground (every
 *    sample that starts from its post time until the first flagged look says foreground with id 3, and there is at
 *    least one), and for at most [PLAIN_MAX_MS] from its first sighting (the measured plain window is 20-30 ms: the
 *    platform posts the plain update before the system's own foreground post, director decisions 6 §3.1).
 * 4. After the first flagged one, no plain id-3 notification until the work ends.
 * 5. No id-3 notification at the last look, which is at least [TAIL_MS] after the end.
 * 6. (Decisions 6 §8, replacing §5's single bound) Two bounds: the service is foreground with id 3 (its first FG3
 *    sample starts) at most [PROMPT_MS] after the first look that saw the work RUNNING, and the work's first id-3
 *    notification is posted at most [PROMPT_MS] after that. The window opens at the service's FG3, so a late
 *    foreground cannot hide before it, and a notification Android defers (about 10 s) is red here.
 */
internal object ForegroundRules {
    const val PLAIN_MAX_MS = 2_000L
    const val TAIL_MS = 5_000L
    const val PROMPT_MS = 2_000L

    /** Director decisions 6 §11: the one handover gap allowed inside a window lasts at most this long. */
    const val HANDOVER_MAX_MS = 100L

    /** Director decisions 6 §11: ... and comes at most this long after another FULL work ended CANCELLED. */
    const val HANDOVER_AFTER_CANCEL_MS = 2_000L
    private val CANCELLED = WorkInfo.State.CANCELLED.name
    private const val LISTED = 5

    fun check(timeline: RecordedTimeline): List<String> {
        val windows = timeline.windows()
        return buildList {
            if (windows.isEmpty()) add("R2: no id-3 notification seen while a FULL work ran (no window)")
            addAll(serviceRule(timeline, windows))
            if (windows.none { w -> timeline.polls.any { w.holds(it.atMs) && it.notifState == NotifState.FG } }) {
                add("R2: no id-3 notification with the foreground flag seen while a FULL work ran")
            }
            windows.forEach { addAll(plainRules(timeline, it)) }
            addAll(tailRule(timeline))
            windows.forEach { addAll(promptRule(it)) }
        }
    }

    private fun serviceRule(
        timeline: RecordedTimeline,
        windows: List<WorkWindow>,
    ): List<String> {
        val fitted = timeline.samples.filter { s -> windows.any { it.fits(s) } }
        // Per window, minus the one handover gap decisions 6 §11 allows; a sample in two windows counts once.
        val bad = windows.flatMap { notForeground(timeline, it) }.distinct().sortedBy { it.startMs }
        return when {
            fitted.isEmpty() -> {
                listOf("R1: no service sample inside a work's window")
            }

            bad.isEmpty() -> {
                emptyList()
            }

            else -> {
                listOf(
                    "R1: ${bad.size} of ${fitted.size} samples inside a window not $SCAN_FOREGROUND: " +
                        bad.take(LISTED).joinToString { "${it.category} at ${it.startMs}..${it.endMs}" },
                )
            }
        }
    }

    /**
     * The samples inside [window] that are not FG3, unless they are the one handover gap of director decisions 6 §11
     * (option (B)): a FULL work replacing another, the shared service leaves the foreground for a few ms (measured
     * 7-30). The gap is allowed only if all hold: it comes after the work's own FG3; its samples follow each other
     * (no FG3 between them: one gap, not two); it lasts at most [HANDOVER_MAX_MS] from the start of its first sample
     * to the end of its last (measured on the sampler's own samples, the instrument of the measured 7-30 ms: a true
     * loss may run up to about two sampler periods longer at its edges, unseen between samples; review §11 s3); the
     * next sample in the window says FG3 (and, the gap being the only one, so does every
     * sample to the window's end); and another FULL work ended CANCELLED at most [HANDOVER_AFTER_CANCEL_MS] before it
     * ([cancelledBefore]). Anything else is returned whole, for R1.
     */
    private fun notForeground(
        timeline: RecordedTimeline,
        window: WorkWindow,
    ): List<ServiceSample> {
        val inside = timeline.samples.filter { window.fits(it) }.sortedBy { it.startMs }
        val off = inside.filter { it.category != SCAN_FOREGROUND }
        if (off.isEmpty()) return off
        val first = inside.indexOf(off.first())
        val last = inside.indexOf(off.last())
        val foreground = window.firstForegroundMs
        val handover =
            foreground != null &&
                off.first().startMs > foreground &&
                last - first + 1 == off.size &&
                off.last().endMs - off.first().startMs <= HANDOVER_MAX_MS &&
                inside.getOrNull(last + 1)?.category == SCAN_FOREGROUND &&
                cancelledBefore(timeline, window.workId, off.first().startMs)
        return if (handover) emptyList() else off
    }

    /**
     * Whether a FULL work other than [workId] ended CANCELLED at most [HANDOVER_AFTER_CANCEL_MS] before [gapMs]: it was
     * seen RUNNING before it was seen CANCELLED (a replaced running work, not one cancelled while it waited; review
     * §11 s2), and its first CANCELLED look is stamped before the gap starts (the cancel is known to precede it; s1)
     * and at most the limit before it. A work seen CANCELLED from its first look never counts.
     */
    private fun cancelledBefore(
        timeline: RecordedTimeline,
        workId: String,
        gapMs: Long,
    ): Boolean {
        val polls = timeline.polls.sortedBy { it.atMs }
        val others = polls.flatMap { poll -> poll.works.map { it.id } }.toSet() - workId
        return others.any { id ->
            val seen = polls.filter { poll -> poll.works.any { it.id == id } }
            val cancelled = seen.indexOfFirst { poll -> poll.works.any { it.id == id && it.state == CANCELLED } }
            cancelled > 0 &&
                seen.take(cancelled).any { poll -> poll.works.any { it.id == id && it.state == RUNNING } } &&
                seen[cancelled].atMs < gapMs &&
                gapMs - seen[cancelled].atMs <= HANDOVER_AFTER_CANCEL_MS
        }
    }

    private fun plainRules(
        timeline: RecordedTimeline,
        window: WorkWindow,
    ): List<String> {
        val looks = timeline.polls.filter { window.holds(it.atMs) }
        val firstFlagged = looks.firstOrNull { it.notifState == NotifState.FG }
        val (before, after) = looks.partition { firstFlagged == null || it.atMs < firstFlagged.atMs }
        val plainBefore = before.filter { it.notifState == NotifState.PLAIN }
        val plainAfter = after.filter { it.notifState == NotifState.PLAIN }
        return buildList {
            if (plainAfter.isNotEmpty()) {
                val at = plainAfter.first().atMs
                add("R4: work ${window.workId}: plain id-3 notification after the flagged one at $at")
            }
            if (plainBefore.isNotEmpty()) {
                val first = plainBefore.first()
                val lastedMs = plainBefore.last().atMs - first.atMs
                if (lastedMs > PLAIN_MAX_MS) {
                    add("R3: work ${window.workId}: plain id-3 notification for ${lastedMs}ms (> $PLAIN_MAX_MS ms)")
                }
                val from = checkNotNull(first.notification).postTimeMs
                val until = firstFlagged?.atMs ?: window.toMs
                val during = timeline.samples.filter { it.startMs in from..until }
                if (during.isEmpty()) {
                    add("R3: work ${window.workId}: no service sample while the plain notification was shown")
                } else if (during.any { it.category != SCAN_FOREGROUND }) {
                    add(
                        "R3: work ${window.workId}: plain notification while the service was not foreground: " +
                            during.filter { it.category != SCAN_FOREGROUND }.take(LISTED).joinToString {
                                "${it.category} at ${it.startMs}..${it.endMs}"
                            },
                    )
                }
            }
        }
    }

    private fun promptRule(window: WorkWindow): List<String> {
        val foreground = window.firstForegroundMs ?: return emptyList() // Never FG3: R1 reports it.
        return buildList {
            val serviceLateMs = foreground - window.firstRunningMs
            if (serviceLateMs > PROMPT_MS) {
                val late = "service foreground (FG3) ${serviceLateMs}ms after RUNNING (> $PROMPT_MS ms)"
                add("R6: work ${window.workId}: $late")
            }
            val postLateMs = window.firstPostMs - maxOf(foreground, window.firstRunningMs)
            if (postLateMs > PROMPT_MS) {
                val late = "first id-3 notification posted ${postLateMs}ms after the service's foreground"
                add("R6: work ${window.workId}: $late (> $PROMPT_MS ms)")
            }
        }
    }

    private fun tailRule(timeline: RecordedTimeline): List<String> {
        val last = timeline.polls.lastOrNull()
        val end = timeline.endSeenAtMs
        return when {
            end == null || last == null -> {
                listOf("R5: the run's end was not seen")
            }

            last.atMs < end + TAIL_MS -> {
                listOf("R5: last look ${last.atMs - end}ms after the end (< $TAIL_MS ms)")
            }

            last.notification != null -> {
                listOf("R5: id-3 notification left ${last.atMs - end}ms after the end: ${last.notifState}")
            }

            else -> {
                emptyList()
            }
        }
    }
}
