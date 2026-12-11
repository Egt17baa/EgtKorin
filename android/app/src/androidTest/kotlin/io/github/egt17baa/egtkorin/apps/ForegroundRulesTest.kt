// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The self-test of [ForegroundRules] (director decisions 6 §3.2): made-up timelines in the shape the e2e test records
 * (a look every 50 ms, back-to-back service samples, a 5 s tail). Red for every fault the rules exist for; green for
 * the four shapes measured red by the old assertion on API 26 (stress run 48708568628: class-11, -20, -22, -42) and for
 * `ok` (class-6 of the filter-active test, with its looks stamped before their query). Pure: it runs in every CI run
 * of the instrumented tests, and on the JVM.
 */
class ForegroundRulesTest {
    // ---- red ----

    @Test
    fun never_foreground_is_red() {
        val v = violations(service = { "ABSENT" }, notification = { at -> plain(60).takeIf { at >= 60 } })
        assertRules(v, "R1", "R2", "R3")
    }

    @Test
    fun foreground_lost_mid_run_is_red() {
        val v =
            violations(
                service = { at -> if (at in 4_000L..4_500L || at < 50) "ABSENT" else FG },
                notification = { at -> flagged(80).takeIf { at >= 80 } },
            )
        assertRules(v, "R1")
    }

    @Test
    fun no_flagged_notification_is_red() {
        val v =
            violations(
                runMs = 1_500,
                service = { at -> if (at < 50) "ABSENT" else FG },
                notification = { at -> plain(60).takeIf { at >= 60 } },
            )
        assertRules(v, "R2")
    }

    @Test
    fun plain_after_the_flagged_one_is_red() {
        val v =
            violations(
                service = { at -> if (at < 50) "ABSENT" else FG },
                notification = { at ->
                    when {
                        at < 80 -> null
                        at in 3_000L..3_100L -> plain(3_000)
                        else -> flagged(80)
                    }
                },
            )
        assertRules(v, "R4")
    }

    @Test
    fun plain_for_more_than_two_seconds_is_red() {
        val v =
            violations(
                service = { at -> if (at < 50) "ABSENT" else FG },
                notification = { at ->
                    when {
                        at < 62 -> null
                        at < 2_600 -> plain(62)
                        else -> flagged(2_600)
                    }
                },
            )
        assertRules(v, "R3")
    }

    @Test
    fun notification_left_after_the_end_is_red() {
        val v =
            violations(
                service = { at -> if (at < 50) "ABSENT" else FG },
                notification = { at -> flagged(80).takeIf { at >= 80 } },
                left = plain(RUN_MS + 100),
            )
        assertRules(v, "R5")
    }

    // ---- green ----

    @Test
    fun measured_class_11_is_green() = assertGreen(fgFrom = 52, plainPost = 62, flaggedPost = 80)

    @Test
    fun measured_class_20_is_green() = assertGreen(fgFrom = 51, plainPost = 68, flaggedPost = 99)

    @Test
    fun measured_class_22_is_green() = assertGreen(fgFrom = 54, plainPost = 61, flaggedPost = 83)

    @Test
    fun measured_class_42_is_green() = assertGreen(fgFrom = 56, plainPost = 63, flaggedPost = 87)

    /**
     * `ok`, from class-6 (filter-active, stress-26.log L1463-1487): NOTFG then FG3 at the start, the flagged
     * notification from its first sighting, and the service gone a few ms before the end is seen. Stamped before its
     * query, the last RUNNING look (9890) precedes the ABSENT sample (9914..9933), which no longer falls in the window.
     */
    @Test
    fun ok_is_green() {
        val v =
            violations(
                runMs = 9_900,
                service = { at ->
                    when {
                        at < 80 -> "ABSENT"
                        at < 101 -> "NOTFG"
                        at < 9_905 -> FG
                        else -> "ABSENT"
                    }
                },
                notification = { at -> flagged(145).takeIf { at in 145L until 9_905L } },
            )
        assertEquals(emptyList<String>(), v)
    }

    // ---- the made-up timelines ----

    private fun assertGreen(
        fgFrom: Long,
        plainPost: Long,
        flaggedPost: Long,
    ) {
        val v =
            violations(
                service = { at -> if (at < fgFrom) "ABSENT" else FG },
                notification = { at ->
                    when {
                        at < plainPost -> null
                        at < flaggedPost -> plain(plainPost)
                        else -> flagged(flaggedPost)
                    }
                },
            )
        assertEquals(emptyList<String>(), v)
    }

    private fun assertRules(
        violations: List<String>,
        vararg expected: String,
    ) {
        assertEquals("rules reported: $violations", expected.toSet(), violations.map { it.take(2) }.toSet())
        assertTrue(violations.isNotEmpty())
    }

    /**
     * One work `w1`, enqueued at 0, RUNNING from the look at 20 to the last look before [runMs], the end seen at the
     * first look after it, a 5 s tail. [service] gives the category read by a sample starting at a time, until
     * [runMs]; after it the service is ABSENT. [notification] gives what a look at a time sees while RUNNING; after
     * the end there is none, or [left] at the last look.
     */
    private fun violations(
        runMs: Long = RUN_MS,
        service: (Long) -> String,
        notification: (Long) -> NotifSeen?,
        left: NotifSeen? = null,
    ): List<String> {
        val polls = mutableListOf<TimelinePoll>()
        var at = FIRST_LOOK_MS
        while (at < runMs) {
            polls += TimelinePoll(at, listOf(WorkSeen("w1", "RUNNING")), notification(at))
            at += LOOK_MS
        }
        val end = at
        while (at < end + ForegroundRules.TAIL_MS) {
            polls += TimelinePoll(at, listOf(WorkSeen("w1", "SUCCEEDED")), null)
            at += LOOK_MS
        }
        polls += TimelinePoll(at, listOf(WorkSeen("w1", "SUCCEEDED")), left)
        val samples = mutableListOf<ServiceSample>()
        var s = 0L
        while (s < at) {
            val category = if (s < runMs) service(s) else "ABSENT"
            samples += ServiceSample(s, s + SAMPLE_MS, state(category), analyzerBound = false)
            s += SAMPLE_MS + REST_MS
        }
        return ForegroundRules.check(RecordedTimeline(polls, samples, mapOf("w1" to 0L), end))
    }

    private fun state(category: String): ServiceState =
        when (category) {
            "ABSENT" -> ServiceState.Absent
            "NOTFG" -> ServiceState.Present(foreground = false, foregroundId = null)
            else -> ServiceState.Present(foreground = true, foregroundId = category.removePrefix("FG").toInt())
        }

    private fun plain(postMs: Long) = NotifSeen(NotifState.PLAIN, PLAIN_FLAGS, postMs)

    private fun flagged(postMs: Long) = NotifSeen(NotifState.FG, FLAGGED_FLAGS, postMs)

    private companion object {
        const val FG = "FG3"
        const val RUN_MS = 9_000L
        const val FIRST_LOOK_MS = 20L
        const val LOOK_MS = 50L
        const val SAMPLE_MS = 15L
        const val REST_MS = 10L
        const val PLAIN_FLAGS = 0xa
        const val FLAGGED_FLAGS = 0x6a
    }
}
