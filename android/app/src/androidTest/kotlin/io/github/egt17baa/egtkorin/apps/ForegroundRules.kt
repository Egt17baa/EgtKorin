// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import androidx.work.WorkInfo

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
     * The window of each work (director decisions 6 §5): it opens at the later of the stamp of the first look that saw
     * the work RUNNING and the post time of its first id-3 notification (posted since the work was first seen), and
     * closes at the last look (stamped before its query) at which it is RUNNING. A look is stamped before its query,
     * and the first one can return a notification posted 60-90 ms after its stamp (API 26), so the stamp alone would
     * open the window before the work entered the foreground; R6 bounds how late that notification may come. Sorted
     * by start. All times are the device's wall clock (`System.currentTimeMillis()`, and
     * `StatusBarNotification.postTime`, which system_server takes from the same clock).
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
                WorkWindow(
                    workId = id,
                    fromMs = maxOf(firstRunning, firstPost),
                    toMs = running.last().atMs,
                    looksFromMs = firstLook.atMs,
                    firstRunningMs = firstRunning,
                    firstPostMs = firstPost,
                )
            }.sortedBy { it.fromMs }
}

/**
 * A work's window. [fromMs]..[toMs] bounds the service samples (R1). The looks that count for R2-R4 are those from
 * the first look that saw the work's own notification ([looksFromMs]) to [toMs], as before decisions 6 §5.
 */
internal data class WorkWindow(
    val workId: String,
    val fromMs: Long,
    val toMs: Long,
    val looksFromMs: Long = fromMs,
    val firstRunningMs: Long = fromMs,
    val firstPostMs: Long = fromMs,
) {
    fun holds(atMs: Long): Boolean = atMs in looksFromMs..toMs

    fun fits(sample: ServiceSample): Boolean = sample.startMs >= fromMs && sample.endMs <= toMs
}

/**
 * The five rules of director decisions 6 §3.2 for a `FULL` run's foreground, over a recorded timeline. Pure: the
 * self-test (`ForegroundRulesTest`) feeds it made-up timelines. Each violation starts with its rule (`R1`…`R5`).
 *
 * 1. Every service sample wholly inside a work's window says foreground with id 3, and there is at least one.
 * 2. A notification with id 3 **and** `FLAG_FOREGROUND_SERVICE` is seen at least once inside a window.
 * 3. A plain id-3 notification only before the first flagged one, only while the service is already foreground (every
 *    sample that starts from its post time until the first flagged look says foreground with id 3, and there is at
 *    least one), and for at most [PLAIN_MAX_MS] from its first sighting (the measured plain window is 20-30 ms: the
 *    platform posts the plain update before the system's own foreground post, director decisions 6 §3.1).
 * 4. After the first flagged one, no plain id-3 notification until the work ends.
 * 5. No id-3 notification at the last look, which is at least [TAIL_MS] after the end.
 * 6. (Decisions 6 §5) A work's first id-3 notification is posted at most [PROMPT_MS] after the first look that saw it
 *    RUNNING: the window opens at that post, so a late foreground cannot hide before it.
 */
internal object ForegroundRules {
    const val PLAIN_MAX_MS = 2_000L
    const val TAIL_MS = 5_000L
    const val PROMPT_MS = 2_000L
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
        val bad = fitted.filter { it.category != FOREGROUND }
        return when {
            fitted.isEmpty() -> {
                listOf("R1: no service sample inside a work's window")
            }

            bad.isEmpty() -> {
                emptyList()
            }

            else -> {
                listOf(
                    "R1: ${bad.size} of ${fitted.size} samples inside a window not $FOREGROUND: " +
                        bad.take(LISTED).joinToString { "${it.category} at ${it.startMs}..${it.endMs}" },
                )
            }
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
                } else if (during.any { it.category != FOREGROUND }) {
                    add(
                        "R3: work ${window.workId}: plain notification while the service was not foreground: " +
                            during.filter { it.category != FOREGROUND }.take(LISTED).joinToString {
                                "${it.category} at ${it.startMs}..${it.endMs}"
                            },
                    )
                }
            }
        }
    }

    private fun promptRule(window: WorkWindow): List<String> {
        val lateMs = window.firstPostMs - window.firstRunningMs
        return if (lateMs > PROMPT_MS) {
            val late = "first id-3 notification posted ${lateMs}ms after RUNNING (> $PROMPT_MS ms)"
            listOf("R6: work ${window.workId}: $late")
        } else {
            emptyList()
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

    private val FOREGROUND = "FG${AppScanWorker.NOTIFICATION_ID}"
}
