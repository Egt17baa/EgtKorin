// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.service.notification.StatusBarNotification
import androidx.work.WorkInfo
import io.github.egt17baa.egtkorin.filter.E2e
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

/**
 * The foreground state of the `FULL` runs of [AppScanWorkerEndToEndTest], as seen from outside the app (director
 * decisions 6 §2, Task 6d). Two sources, each with its own times:
 * - [poll], called by the test at each look (and [enqueued] at each later «Analizar ahora»): the state of **every**
 *   `FULL` work (the replaced ones too) and the notification with id [AppScanWorker.NOTIFICATION_ID] (its flags and
 *   post time, or its absence);
 * - a sampler thread, from [start] to [stop]: `dumpsys activity services <package>`, read for WorkManager's
 *   `SystemForegroundService` (there or not, in the foreground or not, with which id) and for the isolated analyzer
 *   (`FileAnalyzerService`: bound while its record is there). A sample counts from the start to the end of its call.
 *
 * Nothing here asserts: [violations] applies the five rules of director decisions 6 §3.2 ([ForegroundRules]),
 * [shape] classifies what was seen (readings (i), (ii), (iii) of director decisions 5 §1) and [lines] prints it, the
 * changes only, with times from [enqueueAtMs].
 */
internal class ForegroundTimeline(
    private val packageName: String,
    private val enqueueAtMs: Long,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val polls = mutableListOf<TimelinePoll>()
    private val samples = CopyOnWriteArrayList<ServiceSample>()
    private val firstSeen = mutableMapOf<String, Long>()
    private val enqueues = mutableListOf(enqueueAtMs)

    @Volatile private var rawShown: String? = null
    private var endSeenAtMs: Long? = null

    @Volatile private var sampling = false
    private var sampler: Thread? = null

    fun start() {
        sampling = true
        sampler =
            Thread({
                while (sampling) {
                    val from = clock()
                    val dump = runCatching { E2e.shell("dumpsys activity services $packageName") }.getOrElse { "$it" }
                    val sample = ServiceDumps.parse(dump, from, clock())
                    samples += sample
                    if (rawShown == null && sample.service != ServiceState.Absent) rawShown = ServiceDumps.excerpt(dump)
                    // A short rest bounds the sampler's load on the emulator (review m4); the gap stays far below
                    // the 20-30 ms plain window and the 50 ms looks.
                    Thread.sleep(SAMPLER_REST_MS)
                }
            }, "foreground-timeline").apply {
                isDaemon = true
                start()
            }
    }

    fun stop() {
        sampling = false
        sampler?.join(SAMPLER_JOIN_MS)
    }

    /**
     * One look of the test: every `FULL` work and the id-3 notification (tag null), or its absence. [atMs] is the
     * time taken **before** the work states were read (director decisions 6 §3.2): a look's state is never newer
     * than its stamp, so a window that ends at it cannot take in a sample from after the work ended.
     */
    fun poll(
        atMs: Long,
        works: List<WorkInfo>,
        notification: StatusBarNotification?,
    ) {
        val at = atMs
        val seen = works.map { WorkSeen(it.id.short(), it.state.name) }
        // A work first seen now was enqueued at the latest «Analizar ahora» before this look.
        val since = enqueues.lastOrNull { it <= at } ?: at
        for (work in seen) if (work.id !in firstSeen) firstSeen[work.id] = since
        val shown =
            notification?.let {
                val flags = it.notification.flags
                val state = if (flags and Notification.FLAG_FOREGROUND_SERVICE != 0) NotifState.FG else NotifState.PLAIN
                NotifSeen(state, flags, it.postTime)
            }
        polls += TimelinePoll(at, seen, shown)
    }

    /** The test calls «Analizar ahora» again (a new work is enqueued); the first one is [enqueueAtMs]. */
    fun enqueued() {
        enqueues += clock()
    }

    /** The test saw the run end (nothing RUNNING, BLOCKED or waiting for its first attempt). */
    fun ended() {
        endSeenAtMs = clock()
    }

    /** Whether the work's own FG3 was sampled and a later look saw it RUNNING ([RecordedTimeline]). */
    fun ownForegroundSeen(workId: UUID): Boolean = recorded().ownForegroundSeen(workId.short())

    fun recorded() = RecordedTimeline(polls.toList(), samples.toList(), firstSeen.toMap(), endSeenAtMs)

    fun shape(): ForegroundShape = ForegroundShapes.classify(recorded())

    /** The five rules' violations (empty: the run kept its foreground as ruled). */
    fun violations(): List<String> = ForegroundRules.check(recorded())

    /** The timeline, one entry per change, then the first raw dump with the service in it. */
    fun lines(): List<String> {
        val events = mutableListOf<Pair<Long, String>>()
        var lastPoll: String? = null
        polls.forEach { poll ->
            val text = poll.describe(enqueueAtMs)
            if (text != lastPoll) events += poll.atMs to "+${poll.atMs - enqueueAtMs}ms look $text"
            lastPoll = text
        }
        var lastSample: String? = null
        samples.forEach { sample ->
            val text = sample.describe()
            if (text != lastSample) {
                events +=
                    sample.startMs to "+${sample.startMs - enqueueAtMs}..${sample.endMs - enqueueAtMs}ms dumpsys $text"
            }
            lastSample = text
        }
        val end = endSeenAtMs?.let { listOf(it to "+${it - enqueueAtMs}ms end seen by the test") }.orEmpty()
        return (events + end).sortedBy { it.first }.map { it.second } +
            "samples=${samples.size} looks=${polls.size}" +
            listOfNotNull(rawShown?.let { "first dump with the service: $it" })
    }

    private companion object {
        const val SAMPLER_JOIN_MS = 10_000L
        const val SAMPLER_REST_MS = 10L
    }
}

internal fun UUID.short(): String = toString().take(8)

internal enum class NotifState { NONE, PLAIN, FG }

internal data class NotifSeen(
    val state: NotifState,
    val flags: Int,
    val postTimeMs: Long,
)

internal data class WorkSeen(
    val id: String,
    val state: String,
)

internal data class TimelinePoll(
    val atMs: Long,
    val works: List<WorkSeen>,
    val notification: NotifSeen?,
) {
    val notifState: NotifState get() = notification?.state ?: NotifState.NONE

    fun running(): Boolean = works.any { it.state == WorkInfo.State.RUNNING.name }

    fun describe(enqueueAtMs: Long): String {
        val id3 =
            notification?.let { "${it.state} 0x${Integer.toHexString(it.flags)} post+${it.postTimeMs - enqueueAtMs}" }
                ?: "NONE"
        return "works=${works.joinToString(",", "[", "]") { "${it.id}:${it.state}" }} id3=$id3"
    }
}

internal sealed interface ServiceState {
    data object Absent : ServiceState

    data class Present(
        val foreground: Boolean,
        val foregroundId: Int?,
    ) : ServiceState
}

/** A [ServiceSample.category] of the scan's service in the foreground with the scan's own id (3): the rules' «FG3». */
internal val SCAN_FOREGROUND: String = "FG${AppScanWorker.NOTIFICATION_ID}"

internal data class ServiceSample(
    val startMs: Long,
    val endMs: Long,
    val service: ServiceState,
    val analyzerBound: Boolean,
) {
    /** `FG3` (in the foreground with the scan's id), `FG<n>` (another id), `NOTFG`, `ABSENT`. */
    val category: String
        get() =
            when (val s = service) {
                ServiceState.Absent -> "ABSENT"
                is ServiceState.Present -> if (s.foreground) "FG${s.foregroundId ?: "?"}" else "NOTFG"
            }

    fun describe(): String = "service=$category analyzer=${if (analyzerBound) "bound" else "none"}"
}

/** Reads `dumpsys activity services <package>` (AOSP `ServiceRecord.dump`: `isForeground=… foregroundId=…`). */
internal object ServiceDumps {
    private const val FOREGROUND_SERVICE = "androidx.work.impl.foreground.SystemForegroundService"
    private const val ANALYZER = "analyzer.FileAnalyzerService"
    private const val EXCERPT_LINES = 14
    private val RECORD = Regex("""^\s*\* ServiceRecord\{\S+ \S+ ([^\s}]+)[^}]*\}""")
    private val FOREGROUND = Regex("""isForeground=(true|false)""")
    private val FOREGROUND_ID = Regex("""foregroundId=(\d+)""")

    fun parse(
        dump: String,
        startMs: Long,
        endMs: Long,
    ): ServiceSample {
        val records = records(dump)
        val service =
            records.entries.firstOrNull { it.key.endsWith(FOREGROUND_SERVICE) }?.value?.let { block ->
                val text = block.joinToString("\n")
                ServiceState.Present(
                    foreground = FOREGROUND.find(text)?.groupValues?.get(1) == "true",
                    foregroundId =
                        FOREGROUND_ID
                            .find(text)
                            ?.groupValues
                            ?.get(1)
                            ?.toIntOrNull(),
                )
            } ?: ServiceState.Absent
        val analyzer = records.keys.any { it.endsWith(ANALYZER) }
        return ServiceSample(startMs, endMs, service, analyzer)
    }

    /**
     * The first lines of WorkManager's service record and, wherever they are, its foreground lines, for the log (the
     * format is checked by eye on each API; on API 37 the foreground line comes after the first lines: review m6).
     */
    fun excerpt(dump: String): String {
        val record = records(dump).entries.firstOrNull { it.key.endsWith(FOREGROUND_SERVICE) }
        val block = record?.value.orEmpty()
        val later =
            block.drop(EXCERPT_LINES).filter { line ->
                FOREGROUND.containsMatchIn(line) || FOREGROUND_ID.containsMatchIn(line)
            }
        return (block.take(EXCERPT_LINES) + later).joinToString(" | ") { it.trim() }
    }

    /** Component name to the lines of its record (the header and what follows until the next record). */
    private fun records(dump: String): Map<String, List<String>> {
        val out = linkedMapOf<String, MutableList<String>>()
        var current: MutableList<String>? = null
        dump.lineSequence().forEach { line ->
            val name = RECORD.find(line)?.groupValues?.get(1)
            if (name != null) {
                current = mutableListOf(line).also { out[name] = it }
            } else {
                current?.add(line)
            }
        }
        return out
    }
}

/**
 * What one run looked like. [labels]: `ii` (a sample taken wholly while a work ran in the foreground window found the
 * service not in the foreground with id 3), `iii` (an id-3 notification still there at the last look, at least the
 * tail after the end), `i` (an id-3 notification without the foreground flag seen inside a window), `gap-plain` (one
 * without the flag between windows), `late-plain` (one without the flag after the end, gone by the last look),
 * `no-window` (no id-3 notification seen while a work ran), `svc-unsampled` (no sample fitted inside a window);
 * `ok` when none. A window of a work: from the first look at which it is RUNNING with an id-3 notification posted
 * since the work was enqueued (the latest «Analizar ahora» before it was first seen), to the last look at which it
 * is RUNNING.
 */
internal data class ForegroundShape(
    val labels: List<String>,
    val notifInWindows: String,
    val serviceInWindows: String,
    val notifInGaps: String,
    val notifAfterEnd: String,
) {
    val faults: Boolean get() = "ii" in labels || "iii" in labels

    override fun toString(): String =
        "class=${labels.joinToString("+")} id3=$notifInWindows svc=$serviceInWindows gap=$notifInGaps " +
            "after=$notifAfterEnd"
}

internal object ForegroundShapes {
    fun classify(timeline: RecordedTimeline): ForegroundShape {
        val polls = timeline.polls
        val samples = timeline.samples
        val end = timeline.endMs
        val windows = timeline.windows()
        val inWindow = { at: Long -> windows.any { it.holds(at) } }
        val firstFrom = windows.firstOrNull()?.looksFromMs ?: end
        val during = polls.filter { it.atMs < end && inWindow(it.atMs) }
        val gaps = polls.filter { it.atMs in firstFrom until end && !inWindow(it.atMs) }
        val after = polls.filter { it.atMs >= end }
        val fitted = samples.filter { s -> windows.any { it.within(s) } }
        return ForegroundShape(
            labels = labels(windows.isEmpty(), during, gaps, after, fitted),
            notifInWindows = runs(during.map { it.notifState.name }),
            serviceInWindows = runs(fitted.map { it.category }),
            notifInGaps = runs(gaps.map { it.notifState.name }),
            notifAfterEnd = runs(after.map { it.notifState.name }),
        )
    }

    private fun labels(
        noWindow: Boolean,
        during: List<TimelinePoll>,
        gaps: List<TimelinePoll>,
        after: List<TimelinePoll>,
        fitted: List<ServiceSample>,
    ): List<String> {
        val plain = { polls: List<TimelinePoll> -> polls.any { it.notifState == NotifState.PLAIN } }
        val left = after.lastOrNull()?.notification != null
        return listOfNotNull(
            "ii".takeIf { fitted.any { it.category != SCAN_FOREGROUND } },
            "iii".takeIf { left },
            "i".takeIf { plain(during) },
            "gap-plain".takeIf { plain(gaps) },
            "late-plain".takeIf { plain(after) && !left },
            "no-window".takeIf { noWindow },
            "svc-unsampled".takeIf { !noWindow && fitted.isEmpty() },
        ).ifEmpty { listOf("ok") }
    }

    /** `A>B>A`: the values in order, repeats folded; `-` when empty. */
    fun runs(values: List<String>): String =
        values
            .fold(mutableListOf<String>()) { acc, v -> acc.apply { if (lastOrNull() != v) add(v) } }
            .ifEmpty { listOf("-") }
            .joinToString(">")
}
