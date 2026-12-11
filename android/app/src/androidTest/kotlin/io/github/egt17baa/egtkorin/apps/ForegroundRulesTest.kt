// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The self-test of [ForegroundRules] (director decisions 6 §3.2; review 2 m-b pins the 2 s limit, the 5 s tail, R1's
 * «at least one sample» and R3's «only while foreground»): made-up timelines in the shape the e2e test records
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
                        at < 2_150 -> plain(62)
                        else -> flagged(2_150)
                    }
                },
            )
        // Plain from the look at 70 to the look at 2120: 2050 ms, just over the limit.
        assertRules(v, "R3")
    }

    /**
     * Review 2 m-b: the limits, pinned from both sides by the 50 ms looks. Plain for exactly 2 s (looks 70..2070) is
     * green, and 2050 ms is red above: any limit outside 2000..2049 ms turns one of the two red.
     */
    @Test
    fun plain_for_exactly_two_seconds_is_green() {
        val v =
            violations(
                service = { at -> if (at < 50) "ABSENT" else FG },
                notification = { at ->
                    when {
                        at < 62 -> null
                        at < 2_100 -> plain(62)
                        else -> flagged(2_100)
                    }
                },
            )
        assertEquals(emptyList<String>(), v)
    }

    /**
     * Review 2 m-b: the tail against the ruled 5 s, written here as a literal. A last look 4950 ms after the end is
     * red, one at 5000 ms (every other test) is green; an end never seen is red.
     */
    @Test
    fun tail_shorter_than_five_seconds_is_red() {
        val service = { at: Long -> if (at < 50) "ABSENT" else FG }
        val notification = { at: Long -> flagged(80).takeIf { at >= 80 } }
        assertRules(violations(service = service, notification = notification, tailMs = 4_950), "R5")
        assertRules(violations(service = service, notification = notification, endSeen = false), "R5")
    }

    /** Review 2 m-b: R1's «at least one sample»: a run with no service sample at all is red on R1 alone. */
    @Test
    fun no_service_sample_is_red() {
        val v =
            violations(
                service = { FG },
                notification = { at -> flagged(80).takeIf { at >= 80 } },
                sampled = false,
            )
        assertRules(v, "R1")
    }

    /**
     * Review 2 m-b: R3's «only while the service is already foreground». A plain notification for one look (no
     * duration fault) while the service is still not foreground, then FG3 and the flagged one: R3. (Before decisions
     * 6 §8 the window opened at the post, and R1 also counted the NOTFG sample; it now opens at the first FG3 sample.)
     */
    @Test
    fun plain_while_the_service_is_not_foreground_is_red() {
        val v =
            violations(
                service = { at ->
                    when {
                        at < 50 -> "ABSENT"
                        at < 100 -> "NOTFG"
                        else -> FG
                    }
                },
                notification = { at ->
                    when {
                        at < 62 -> null
                        at < 100 -> plain(62)
                        else -> flagged(100)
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

    // ---- the window's start and R6 (director decisions 6 §5, re-anchored on the service by §8) ----

    /**
     * The first look (stamped at 20, before its query) returns a notification posted at 87; the service is NOTFG until
     * then. The window opens at the service's first FG3 sample (100, decisions 6 §8): the NOTFG samples before it do
     * not count.
     */
    @Test
    fun not_foreground_before_the_post_is_green() {
        val v =
            violations(
                service = { at -> if (at < 87) "NOTFG" else FG },
                notification = { flagged(87) },
            )
        assertEquals(emptyList<String>(), v)
    }

    /**
     * Decisions 6 §8: the window opens at the service's first FG3 sample (100), not at the notification's post (20).
     * The NOTFG samples before it do not count, wherever the post falls (red by R1 under §5, which opened the window
     * at the post). Logged mutation: the window's start set back to the post ⇒ this test red (R1).
     */
    @Test
    fun not_foreground_before_the_service_after_the_post_is_green() {
        val v =
            violations(
                service = { at -> if (at < 87) "NOTFG" else FG },
                notification = { flagged(20) },
            )
        assertEquals(emptyList<String>(), v)
    }

    /**
     * R6, first bound (§8): the service is foreground (first FG3 sample at 2025) 2005 ms after the first RUNNING look
     * (at 20); the notification follows 5 ms later. Logged mutation: the service bound removed ⇒ this test green.
     */
    @Test
    fun service_foreground_late_is_red() {
        val v =
            violations(
                service = { at -> if (at < 2_025) "ABSENT" else FG },
                notification = { at -> flagged(2_030).takeIf { at >= 2_030 } },
            )
        assertRules(v, "R6")
        assertTrue(v.single().contains("service foreground"))
    }

    /**
     * Review of d46dd36, M2: a FG3 sample that started before the work's first RUNNING look (5..20, look at 10: the
     * service still in the foreground for an earlier work) does not anchor the work. Its own FG3 comes at 2600,
     * 2590 ms after RUNNING: R6 (and the ABSENT samples before it are outside the window). Logged mutation: anchor on
     * any FG3 sample overlapping the first look ⇒ this test red by R1 instead of R6.
     */
    @Test
    fun foreground_left_from_an_earlier_work_does_not_anchor_the_window() {
        val v =
            measured(
                firstLookMs = 10,
                posts = listOf(10L to null, 2_620L to flagged(2_610)),
                lastRunningMs = 4_000,
                succeededMs = 4_050,
                endSeenMs = 4_060,
                notForeground = listOf(5L to FG, 31L to "ABSENT", 1_000L to "ABSENT", 2_000L to "ABSENT"),
                foreground = 2_600L..4_000L,
                absentFromMs = 4_030,
            )
        assertRules(v, "R6")
        assertTrue(v.single().contains("service foreground"))
    }

    /** R6, first bound pinned from below: FG3 from the sample at 2000, 1980 ms after RUNNING, is green. */
    @Test
    fun service_foreground_within_two_seconds_is_green() {
        val v =
            violations(
                service = { at -> if (at < 2_000) "ABSENT" else FG },
                notification = { at -> flagged(2_010).takeIf { at >= 2_010 } },
            )
        assertEquals(emptyList<String>(), v)
    }

    /**
     * R6, second bound (§8): the service is foreground from the sample at 50, and Android defers its notification by
     * about 10 s (the closing stress on 26000d9, 37.0 and 37.2: ≈10.1 s). Red by R6 alone. Logged mutation: the
     * notification bound removed ⇒ this test green.
     */
    @Test
    fun notification_ten_seconds_after_the_foreground_is_red() {
        val v =
            violations(
                runMs = 13_000,
                service = { at -> if (at < 50) "ABSENT" else FG },
                notification = { at -> flagged(10_100).takeIf { at >= 10_100 } },
            )
        assertRules(v, "R6")
        assertTrue(v.single().contains("after the service's foreground"))
    }

    /** R6, second bound pinned from both sides: posted 2000 ms after FG3 (sample at 50) is green, 2001 ms is red. */
    @Test
    fun notification_two_seconds_after_the_foreground_is_the_limit() {
        val service = { at: Long -> if (at < 50) "ABSENT" else FG }
        val green = violations(service = service, notification = { at -> flagged(2_050).takeIf { at >= 2_050 } })
        assertEquals(emptyList<String>(), green)
        val red = violations(service = service, notification = { at -> flagged(2_051).takeIf { at >= 2_051 } })
        assertRules(red, "R6")
    }

    @Test
    fun no_notification_at_all_is_red() {
        val v = violations(service = { FG }, notification = { null })
        assertRules(v, "R1", "R2")
    }

    /**
     * Push run 48719401178, API 26, `full_scan_runs_as_foreground_work_to_the_end` (offsets from the enqueue, job log
     * L1513-1529): first look +10 returns PLAIN posted +87, ABSENT samples +6, +31, +62, FG3 from +89 to +7188, last
     * RUNNING look +7170, ABSENT from +7223, SUCCEEDED +7242, end seen +7248. Red by R1 before §5, green now.
     */
    @Test
    fun measured_api_26_full_scan_is_green() {
        val v =
            measured(
                firstLookMs = 10,
                posts =
                    listOf(
                        10L to plain(87),
                        166L to flagged(115),
                        1_150L to flagged(1_129),
                        2_153L to flagged(2_141),
                        3_142L to flagged(3_141),
                        4_145L to flagged(4_149),
                        5_162L to flagged(5_155),
                        6_152L to flagged(6_163),
                        7_170L to flagged(7_174),
                    ),
                lastRunningMs = 7_170,
                succeededMs = 7_242,
                endSeenMs = 7_248,
                notForeground = listOf(6L to "ABSENT", 31L to "ABSENT", 62L to "ABSENT"),
                foreground = 89L..7_172L,
                absentFromMs = 7_223,
            )
        assertEquals(emptyList<String>(), v)
    }

    /**
     * Push run 48719401178, API 26, `full_scan_with_the_filter_active_…` (job log L1586-1603): first look +4 returns
     * FG posted +67, ABSENT +1 and +20, NOTFG +48, FG3 from +72 to +7296, last RUNNING look +7216, ABSENT from +7307,
     * SUCCEEDED +7275, end seen +7324. Red by R1 before §5, green now.
     */
    @Test
    fun measured_api_26_filter_active_is_green() {
        val v =
            measured(
                firstLookMs = 4,
                posts =
                    listOf(
                        4L to flagged(67),
                        196L to flagged(151),
                        1_194L to flagged(1_164),
                        2_177L to flagged(2_167),
                        3_212L to flagged(3_174),
                        4_197L to flagged(4_180),
                        5_188L to flagged(5_192),
                        6_192L to flagged(6_210),
                        7_216L to flagged(7_211),
                    ),
                lastRunningMs = 7_216,
                succeededMs = 7_275,
                endSeenMs = 7_324,
                notForeground = listOf(1L to "ABSENT", 20L to "ABSENT", 48L to "NOTFG"),
                foreground = 72L..7_286L,
                absentFromMs = 7_307,
            )
        assertEquals(emptyList<String>(), v)
    }

    // ---- a replaced work (director decisions 6 §10) ----

    /**
     * Green: the gap between works. `w1` runs (looks to 3020) and is replaced at 3025; `w2` is RUNNING from the look
     * at 3070 while the service is still in the foreground for `w1`; `w1`'s service stops (ABSENT 3100..3115, NOTFG
     * 3125..3140) before `w2` asks for its own foreground (posted 3150, FG3 from 3150). The gap lies strictly between
     * the two windows (closing stress on d46dd36: 10–20 ms samples ABSENT at the replacements). Logged mutation: the
     * gap check removed (the lingering FG3 at 3075 anchors `w2`) ⇒ this test red by R1.
     */
    @Test
    fun absent_between_a_replaced_work_and_the_next_is_green() {
        val timeline = replaced(w2PostMs = 3_150, service = gap(absentFromMs = 3_100, foregroundFromMs = 3_150))
        val windows = timeline.windows()
        assertEquals(listOf("w1", "w2"), windows.map { it.workId })
        val gap = timeline.samples.filter { it.category != FG && it.startMs in 3_000L..3_200L }
        assertTrue(gap.isNotEmpty())
        val between = gap.all { it.startMs > windows[0].toMs && it.endMs < windows[1].fromMs }
        assertTrue("gap $gap, windows $windows", between)
        assertEquals(emptyList<String>(), ForegroundRules.check(timeline))
    }

    /**
     * The §10 (a) timeline, green since director decisions 6 §11 (option (B)): `w2` asked for its foreground (posted
     * 3090), then `w1`'s stop takes it for one gap (ABSENT 3100..3115, NOTFG 3125..3140: 40 ms), FG3 again from 3150
     * to the end; `w1` was seen CANCELLED from the look at 3070. One handover gap after a cancelled sibling: allowed.
     * Under §10 this was red; §11 rules it a handover (Minor product behaviour), not a loss.
     */
    @Test
    fun handover_gap_after_a_cancelled_sibling_is_green() {
        val timeline = replaced(w2PostMs = 3_090, service = gap(absentFromMs = 3_100, foregroundFromMs = 3_150))
        val w2 = timeline.windows().single { it.workId == "w2" }
        assertTrue("the gap is inside w2's window: $w2", w2.fromMs < 3_100 && w2.toMs > 3_150)
        assertEquals(emptyList<String>(), ForegroundRules.check(timeline))
    }

    /**
     * §11, the 100 ms bound from both sides on the 25 ms sample grid: a gap of 90 ms (3100..3190) is green, one of
     * 140 ms (3100..3240, «150 ms ⇒ red») is red by R1. Logged mutation: the bound removed ⇒ the red one green.
     */
    @Test
    fun handover_gap_longer_than_100_ms_is_red() {
        val green = replaced(w2PostMs = 3_090, service = gap(absentFromMs = 3_100, foregroundFromMs = 3_200))
        assertEquals(emptyList<String>(), ForegroundRules.check(green))
        val v = ForegroundRules.check(replaced(w2PostMs = 3_090, service = gap(3_100, foregroundFromMs = 3_250)))
        assertRules(v, "R1")
        // ABSENT 3100..3115 and NOTFG 3125..3240: 6 samples, the first 5 listed.
        assertTrue(v.single(), v.single().startsWith("R1: 6 of ") && v.single().contains("ABSENT at 3100..3115"))
    }

    /**
     * §11: the same 40 ms gap, but `w1` ended SUCCEEDED, not CANCELLED: no cancelled sibling, so R1. Logged mutation:
     * the cancelled-sibling condition removed ⇒ this test green.
     */
    @Test
    fun handover_gap_without_a_cancelled_sibling_is_red() {
        val service = gap(absentFromMs = 3_100, foregroundFromMs = 3_150)
        val timeline = replaced(w2PostMs = 3_090, w1Ended = "SUCCEEDED", service = service)
        assertRules(ForegroundRules.check(timeline), "R1")
    }

    /**
     * §11: two gaps inside `w2`'s window (3100..3140, FG3 at 3150, then NOTFG 3175..3190), soon after `w1`'s
     * cancellation and within 100 ms from the first's start to the second's end: only one gap is allowed, so both are
     * red. Logged mutation: «one gap» not checked ⇒ this test green.
     */
    @Test
    fun two_handover_gaps_are_red() {
        val v =
            ForegroundRules.check(
                replaced(w2PostMs = 3_090) { at ->
                    if (at == 3_175L) "NOTFG" else gap(absentFromMs = 3_100, foregroundFromMs = 3_150)(at)
                },
            )
        assertRules(v, "R1")
        val listed = v.single()
        assertTrue(listed, listed.contains("ABSENT at 3100..3115") && listed.contains("NOTFG at 3175..3190"))
    }

    /**
     * Review §11 s1: the sibling's first CANCELLED look must be stamped before the gap starts. `w1` is still seen
     * RUNNING next to `w2` at the looks of 3070 and 3120, CANCELLED from 3170; `w2`'s gap (ABSENT 3150..3165, NOTFG
     * 3175..3190, FG3 from 3200) starts before that look, so the cancel is not known to precede it: R1. Logged
     * mutation: back to «the last look not CANCELLED before the gap» ⇒ this test green.
     */
    @Test
    fun handover_gap_before_the_cancel_is_seen_is_red() {
        val timeline =
            replaced(w2PostMs = 3_090, w1EndSeenFromMs = 3_150, service = gap(3_150, foregroundFromMs = 3_200))
        assertEquals(3_120L, timeline.windows().single { it.workId == "w1" }.toMs)
        val v = ForegroundRules.check(timeline)
        assertRules(v, "R1")
        assertTrue(v.single(), v.single().contains("ABSENT at 3150..3165"))
    }

    /**
     * Review §11 s2: the sibling must have been seen RUNNING before CANCELLED. `w1` is only ever ENQUEUED, then
     * CANCELLED from the look at 3070; the same 40 ms gap in `w2`'s window is then no handover: R1. Logged mutation:
     * the RUNNING check removed ⇒ this test green.
     */
    @Test
    fun handover_gap_after_a_sibling_cancelled_while_waiting_is_red() {
        val service = gap(absentFromMs = 3_100, foregroundFromMs = 3_150)
        val timeline = replaced(w2PostMs = 3_090, w1Before = "ENQUEUED", service = service)
        assertEquals(listOf("w2"), timeline.windows().map { it.workId })
        assertRules(ForegroundRules.check(timeline), "R1")
    }

    /**
     * §11: «foreground with id 3 in the next sample and to the end of the window». `w1` replaced at 8880 (seen
     * CANCELLED from the look at 8920), `w2` RUNNING from 8920 to its last look at 8970, posted 8900, FG3 at 8925,
     * then NOTFG 8950..8965 as the last sample of its window: short and right after the cancellation, but nothing
     * says FG3 after it, so R1. Logged mutation: the next-sample check removed ⇒ this test green.
     */
    @Test
    fun handover_gap_not_followed_by_the_foreground_is_red() {
        val timeline = replaced(w2PostMs = 8_900, replacedAtMs = 8_880) { at -> if (at == 8_950L) "NOTFG" else FG }
        val w2 = timeline.windows().single { it.workId == "w2" }
        assertEquals(8_925L to 8_970L, w2.fromMs to w2.toMs)
        val v = ForegroundRules.check(timeline)
        assertRules(v, "R1")
        assertTrue(v.single(), v.single().contains("NOTFG at 8950..8965"))
    }

    /**
     * Red, product fault (a), later in the run: `w2` foreground from 3150, then not foreground 6000..6040 while it is
     * still RUNNING. R1, wherever the gap before it fell; and not the §11 handover gap, being 2.9 s after `w1` was
     * seen CANCELLED (look at 3070), beyond its 2 s. Logged mutation: the 2 s bound removed ⇒ this test green.
     */
    @Test
    fun new_work_not_foreground_mid_run_is_red() {
        val v =
            ForegroundRules.check(
                replaced(w2PostMs = 3_150) { at ->
                    when {
                        at in 6_000L..6_040L -> "NOTFG"
                        else -> gap(absentFromMs = 3_100, foregroundFromMs = 3_150)(at)
                    }
                },
            )
        assertRules(v, "R1")
        assertTrue(v.single(), v.single().contains("NOTFG at 6000") && !v.single().contains("3100"))
    }

    /**
     * Red, product fault (b): after the gap, `w2`'s own foreground (FG3 from 5200, posted 5210) comes 2130 ms after its
     * first RUNNING look (3070). R6 alone: the gap stays out of R1, the delay does not. Logged mutation: the service
     * bound removed ⇒ this test green.
     */
    @Test
    fun replaced_work_foreground_late_is_red() {
        val v = ForegroundRules.check(replaced(w2PostMs = 5_210, service = gap(3_100, foregroundFromMs = 5_200)))
        assertRules(v, "R6")
        assertTrue(v.single(), v.single().startsWith("R6: work w2: service foreground (FG3) 2130ms after RUNNING"))
    }

    /**
     * The gap is only a replacement's: a work that started with the service not foreground (ABSENT at 0, no earlier
     * work's FG3), foreground from the sample at 25, then not foreground 1000..1040 before its notification, deferred
     * to 1500, is red by R1. Logged mutation: the gap taken without an inherited foreground ⇒ this test green.
     */
    @Test
    fun not_foreground_before_a_deferred_post_without_a_replacement_is_red() {
        val v =
            violations(
                service = { at ->
                    when {
                        at < 20 -> "ABSENT"
                        at in 1_000L..1_040L -> "NOTFG"
                        else -> FG
                    }
                },
                notification = { at -> flagged(1_500).takeIf { at >= 1_500 } },
            )
        assertRules(v, "R1")
    }

    // ---- ownForegroundSeen and no own foreground (director decisions 6 §12) ----

    /**
     * The first work of the chain, as stress 48802279252 recorded it on API 37.2: looks at +5 (no notification yet)
     * and +78 (flagged, posted +115, so stamped before the post), the service ABSENT at +1, +30, then FG3 sampled from
     * +83. The last look sees the work RUNNING before the FG3 sample starts: not ready. Logged mutation: the later
     * look not required ⇒ this test green.
     */
    @Test
    fun own_foreground_not_seen_when_the_look_comes_before_the_foreground_sample() {
        val timeline = firstWork(lastLookMs = 78)
        assertEquals(false, timeline.ownForegroundSeen("w1"))
        val window = timeline.windows().single()
        assertEquals(null, window.firstForegroundMs)
    }

    /** The same run, at the next look (+128, RUNNING): the FG3 sample (+83) is now followed by a look: ready. */
    @Test
    fun own_foreground_seen_at_the_next_look() {
        val timeline = firstWork(lastLookMs = 128)
        assertEquals(true, timeline.ownForegroundSeen("w1"))
        val window = timeline.windows().single()
        assertEquals(83L, window.firstForegroundMs)
        assertEquals(emptyList<String>(), ForegroundRules.check(timeline).filter { it.startsWith("R1") })
    }

    /** A look at the very start of the FG3 sample (stamped at or after it) counts. */
    @Test
    fun own_foreground_seen_by_a_look_at_the_start_of_the_sample() {
        assertEquals(true, firstWork(lastLookMs = 83).ownForegroundSeen("w1"))
        assertEquals(false, firstWork(lastLookMs = 82).ownForegroundSeen("w1"))
    }

    /** No look of that work, or an unknown work: not ready. */
    @Test
    fun own_foreground_not_seen_for_an_unknown_work() {
        assertEquals(false, firstWork(lastLookMs = 128).ownForegroundSeen("nope"))
    }

    /**
     * A middle work (API 34, `20249fdc`): first RUNNING look at 410, last look at 580 (flagged, posted 607), the
     * previous work's FG3 lingering until 400 and the service stopping for it (ABSENT 431..536, NOTFG 547..588), then
     * its own FG3 from 608. The look at 580 comes before it: not ready, however many samples are not FG3. A FG3 sample
     * at 420 is the old work's service lingering (the gap starts at 431), so it never anchors. At the next look (630)
     * it is ready.
     */
    @Test
    fun a_middle_work_is_ready_only_after_its_own_foreground_sample() {
        assertEquals(false, middleWork(lastLookMs = 580).ownForegroundSeen("w2"))
        assertEquals(true, middleWork(lastLookMs = 630).ownForegroundSeen("w2"))
        val ready = middleWork(lastLookMs = 630)
        assertEquals(608L, ready.windows().single { it.workId == "w2" }.firstForegroundMs)
    }

    // ---- the made-up timelines ----

    /**
     * Two works, as the replace test records them: `w1` enqueued at 0, RUNNING from the look at 20 with its flagged
     * notification (posted 80) to the look at 3020; replaced at [REPLACED_AT_MS] (`w1` CANCELLED from the next look);
     * `w2` RUNNING from the look at 3070 to the last look before [RUN_MS], seeing `w1`'s notification until its own
     * flagged one, posted at [w2PostMs]; then SUCCEEDED for the 5 s tail. [service] gives each sample's category (every
     * 25 ms from 0) until [RUN_MS], ABSENT after. [w1Before]: `w1`'s state before it ended (RUNNING, or ENQUEUED for a
     * work cancelled while it waited); [w1EndSeenFromMs]: the first look that sees `w1` as [w1Ended] (by default the
     * first after the replacement; later, `w1` is still seen as [w1Before] next to `w2` until then).
     */
    @Suppress("LongParameterList")
    private fun replaced(
        w2PostMs: Long,
        w1Ended: String = "CANCELLED",
        replacedAtMs: Long = REPLACED_AT_MS,
        w1Before: String = "RUNNING",
        w1EndSeenFromMs: Long = replacedAtMs,
        service: (Long) -> String,
    ): RecordedTimeline {
        val polls = mutableListOf<TimelinePoll>()
        var at = FIRST_LOOK_MS
        while (at < RUN_MS) {
            polls +=
                if (at < replacedAtMs) {
                    TimelinePoll(at, listOf(WorkSeen("w1", w1Before)), flagged(80))
                } else {
                    TimelinePoll(
                        at,
                        listOf(
                            WorkSeen("w1", if (at < w1EndSeenFromMs) w1Before else w1Ended),
                            WorkSeen("w2", "RUNNING"),
                        ),
                        if (at >= w2PostMs) flagged(w2PostMs) else flagged(80),
                    )
                }
            at += LOOK_MS
        }
        val end = at
        while (at <= end + RULED_TAIL_MS) {
            polls += TimelinePoll(at, listOf(WorkSeen("w1", w1Ended), WorkSeen("w2", "SUCCEEDED")), null)
            at += LOOK_MS
        }
        val samples =
            generateSequence(0L) { it + SAMPLE_MS + REST_MS }.takeWhile { it < at }.map { s ->
                ServiceSample(s, s + SAMPLE_MS, state(if (s < RUN_MS) service(s) else "ABSENT"), false)
            }
        return RecordedTimeline(polls, samples.toList(), mapOf("w1" to 0L, "w2" to replacedAtMs), end)
    }

    /**
     * The first work of a chain, as stress 48802279252 recorded it on API 37.2 (times relative to the enqueue): looks
     * at 5 (no notification yet) and 78 (flagged, posted 115: the look is stamped before the post), one more at each
     * 50 ms from 128 and at [lastLookMs]; the end seen 50 ms after it, then the 5 s tail. The service is ABSENT at 1
     * and 30 and from then every 25 ms until FG3 from [foregroundFromMs] (null: ABSENT throughout).
     */
    private fun firstWork(
        lastLookMs: Long,
        foregroundFromMs: Long? = 83,
    ): RecordedTimeline {
        val looks = (listOf(5L, 78L) + generateSequence(128L) { it + 50 }.takeWhile { it < lastLookMs } + lastLookMs)
        val running =
            looks.distinct().sorted().map { at ->
                TimelinePoll(at, listOf(WorkSeen("w1", "RUNNING")), flagged(115).takeIf { at >= 78 })
            }
        val end = lastLookMs + 50
        val tail = generateSequence(end) { it + LOOK_MS }.takeWhile { it <= end + RULED_TAIL_MS }
        val polls = running + tail.map { TimelinePoll(it, listOf(WorkSeen("w1", "SUCCEEDED")), null) }
        val before = listOf(1L, 30L) + generateSequence(55L) { it + 25 }.takeWhile { it < (foregroundFromMs ?: end) }
        val during = foregroundFromMs?.let { generateSequence(it) { s -> s + 25 }.takeWhile { s -> s < end } }
        val after = generateSequence(end) { it + 25 }.takeWhile { it <= end + RULED_TAIL_MS }
        val starts =
            before.map { it to "ABSENT" } + during.orEmpty().map { it to FG } + after.map { it to "ABSENT" }
        val samples = starts.map { (at, category) -> ServiceSample(at, at + SAMPLE_MS, state(category), false) }
        return RecordedTimeline(polls, samples, mapOf("w1" to 0L), end)
    }

    /**
     * A middle work of a chain (API 34, `20249fdc` of the same stress): `w1` RUNNING with its flagged notification
     * (posted 80) until 300 and FG3 until 400, `w2` first seen RUNNING at 410 (enqueued at 400, so `w1`'s
     * notification is not its own), the service FG3 at 420 (`w1`'s, lingering), ABSENT 431..536, NOTFG 547..588, FG3
     * from 608; `w2`'s own flagged notification posted 607, seen from the look at 580. Looks at 410, 480, 540, 580 and
     * [lastLookMs] (630 or 580).
     */
    private fun middleWork(lastLookMs: Long): RecordedTimeline {
        val first = (20L..300L step 50).map { TimelinePoll(it, listOf(WorkSeen("w1", "RUNNING")), flagged(80)) }
        val looks = (listOf(410L, 480L, 540L, 580L) + lastLookMs).distinct()
        val second =
            looks.map { at ->
                TimelinePoll(at, listOf(WorkSeen("w2", "RUNNING")), if (at >= 580) flagged(607) else flagged(80))
            }
        val end = lastLookMs + 50
        val tail = generateSequence(end) { it + LOOK_MS }.takeWhile { it <= end + RULED_TAIL_MS }
        val polls = first + second + tail.map { TimelinePoll(it, listOf(WorkSeen("w2", "SUCCEEDED")), null) }
        val starts =
            (0L..400L step 25).map { it to FG } +
                listOf(420L to FG) +
                (431L..509L step 26).map { it to "ABSENT" } +
                listOf(547L to "NOTFG", 573L to "NOTFG") +
                (608L..end step 25).map { it to FG } +
                listOf(end + 25 to "ABSENT")
        val samples = starts.map { (at, category) -> ServiceSample(at, at + SAMPLE_MS, state(category), false) }
        return RecordedTimeline(polls, samples, mapOf("w1" to 0L, "w2" to 400L), end)
    }

    /**
     * FG3 from 50 (`w1`'s service, still foreground when `w2` starts), one ABSENT sample at [absentFromMs], NOTFG until
     * [foregroundFromMs], FG3 again from it.
     */
    private fun gap(
        absentFromMs: Long,
        foregroundFromMs: Long,
    ): (Long) -> String =
        { at ->
            when {
                at < 50 -> "ABSENT"
                at < absentFromMs -> FG
                at < absentFromMs + 25 -> "ABSENT"
                at < foregroundFromMs -> "NOTFG"
                else -> FG
            }
        }

    /**
     * A measured timeline: looks every [LOOK_MS] from [firstLookMs] (plus each look of [posts]) RUNNING until
     * [lastRunningMs], each seeing the notification of the latest [posts] entry at or before it; SUCCEEDED from
     * [succeededMs] with no notification, until the tail after [endSeenMs]. Samples: [notForeground] (start, state),
     * then FG3 every sampler cycle over [foreground], then ABSENT from [absentFromMs].
     */
    @Suppress("LongParameterList")
    private fun measured(
        firstLookMs: Long,
        posts: List<Pair<Long, NotifSeen?>>,
        lastRunningMs: Long,
        succeededMs: Long,
        endSeenMs: Long,
        notForeground: List<Pair<Long, String>>,
        foreground: LongRange,
        absentFromMs: Long,
    ): List<String> {
        val running =
            (
                generateSequence(firstLookMs) { it + LOOK_MS }.takeWhile { it < lastRunningMs }.toList() +
                    posts.map { it.first } + lastRunningMs
            ).distinct().sorted()
        val polls =
            running.map { at ->
                TimelinePoll(at, listOf(WorkSeen("w1", "RUNNING")), posts.last { it.first <= at }.second)
            } +
                generateSequence(succeededMs) { it + LOOK_MS }.takeWhile { it < endSeenMs + RULED_TAIL_MS }.map {
                    TimelinePoll(it, listOf(WorkSeen("w1", "SUCCEEDED")), null)
                } + TimelinePoll(endSeenMs + RULED_TAIL_MS, listOf(WorkSeen("w1", "SUCCEEDED")), null)
        val cycle = SAMPLE_MS + REST_MS
        val samples =
            notForeground.map { (at, category) -> ServiceSample(at, at + SAMPLE_MS, state(category), false) } +
                foreground.step(cycle).map { ServiceSample(it, it + SAMPLE_MS, state(FG), false) } +
                generateSequence(absentFromMs) { it + cycle }.takeWhile { it < endSeenMs + RULED_TAIL_MS }.map {
                    ServiceSample(it, it + SAMPLE_MS, ServiceState.Absent, false)
                }
        return ForegroundRules.check(RecordedTimeline(polls, samples, mapOf("w1" to firstLookMs), endSeenMs))
    }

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
     * first look after it (unless not [endSeen]), a tail of [tailMs]. [service] gives the category read by a sample
     * starting at a time, until [runMs]; after it the service is ABSENT; no sample at all unless [sampled].
     * [notification] gives what a look at a time sees while RUNNING; after the end there is none, or [left] at the
     * last look.
     */
    @Suppress("LongParameterList")
    private fun violations(
        runMs: Long = RUN_MS,
        service: (Long) -> String,
        notification: (Long) -> NotifSeen?,
        left: NotifSeen? = null,
        tailMs: Long = RULED_TAIL_MS,
        endSeen: Boolean = true,
        sampled: Boolean = true,
    ): List<String> {
        val polls = mutableListOf<TimelinePoll>()
        var at = FIRST_LOOK_MS
        while (at < runMs) {
            polls += TimelinePoll(at, listOf(WorkSeen("w1", "RUNNING")), notification(at))
            at += LOOK_MS
        }
        val end = at
        while (at < end + tailMs) {
            polls += TimelinePoll(at, listOf(WorkSeen("w1", "SUCCEEDED")), null)
            at += LOOK_MS
        }
        polls += TimelinePoll(at, listOf(WorkSeen("w1", "SUCCEEDED")), left)
        val samples = mutableListOf<ServiceSample>()
        var s = 0L
        while (sampled && s < at) {
            val category = if (s < runMs) service(s) else "ABSENT"
            samples += ServiceSample(s, s + SAMPLE_MS, state(category), analyzerBound = false)
            s += SAMPLE_MS + REST_MS
        }
        return ForegroundRules.check(RecordedTimeline(polls, samples, mapOf("w1" to 0L), end.takeIf { endSeen }))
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
        const val REPLACED_AT_MS = 3_025L

        /** Director decisions 6 §3.2, rule 5; a literal, so that a change of [ForegroundRules.TAIL_MS] shows. */
        const val RULED_TAIL_MS = 5_000L
        const val FIRST_LOOK_MS = 20L
        const val LOOK_MS = 50L
        const val SAMPLE_MS = 15L
        const val REST_MS = 10L
        const val PLAIN_FLAGS = 0xa
        const val FLAGGED_FLAGS = 0x6a
    }
}
