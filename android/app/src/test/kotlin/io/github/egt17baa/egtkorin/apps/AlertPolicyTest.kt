// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Ruling 2 of Task 12: an alert only when what the row merits changes; never on a write that changes nothing. */
class AlertPolicyTest {
    private fun file(
        name: String,
        known: Boolean = false,
    ) = ScannedFile(name, name.padEnd(64, '0').take(64), known, null)

    @Suppress("LongParameterList") // Each test names only what it changes.
    private fun row(
        verdict: AppVerdict,
        files: List<ScannedFile> = listOf(file("a")),
        status: ScanStatus = ScanStatus.COMPLETE,
        signing: String? = "sig-1",
        reasons: List<String> = emptyList(),
        trackers: List<String> = emptyList(),
        hashesAt: Long? = 100,
        scannedAt: Long = 1,
        system: Boolean = false,
        fullAnalysis: Boolean = true,
    ) = AppScanResultEntity(
        packageName = "com.example",
        label = "Example",
        versionName = "1",
        versionCode = 1,
        lastUpdateTime = 1,
        pathsKey = "/data/app/base.apk",
        files = files,
        system = system,
        fullAnalysis = fullAnalysis,
        status = status,
        failure = if (status == ScanStatus.FAILED) ScanFailure.TIME_LIMIT else null,
        verdict = verdict,
        reasons = reasons,
        trackers = trackers,
        trackerIssues = emptyList(),
        signingDigest = signing,
        hashesListAtUnix = hashesAt,
        scannedAtMs = scannedAt,
    )

    private val malware = row(AppVerdict.KNOWN_MALWARE, files = listOf(file("a", known = true)))
    private val high = row(AppVerdict.HIGH, reasons = listOf("SMS", "OVERLAY"))

    // ---- the stalkerware list ----

    private fun listed(
        match: StalkerwareMatch = StalkerwareMatch.FILE,
        verdict: AppVerdict = AppVerdict.LOW,
        at: Long = 100,
    ) = row(verdict).copy(stalkerwareMatch = match, stalkerwareListAtUnix = at, pairValues = listOf("0a", "0b"))

    @Test
    fun list_match_alerts_even_if_trusted_and_low() {
        fun assertAlerts(
            now: AppScanResultEntity,
            trusted: Boolean,
        ) {
            val what = "${now.stalkerwareMatch} ${now.verdict} $trusted"
            val was = row(now.verdict)
            assertEquals(what, AlertKind.STALKERWARE_LIST, AlertPolicy.standing(now, trusted))
            for (before in listOf(null, was, was.copy(stalkerwareMatch = StalkerwareMatch.NONE))) {
                assertEquals(what, AlertKind.STALKERWARE_LIST, AlertPolicy.decide(before, now, trusted))
            }
        }
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            for (verdict in AppVerdict.entries - AppVerdict.KNOWN_MALWARE) {
                assertAlerts(listed(match, verdict), trusted = true)
                assertAlerts(listed(match, verdict), trusted = false)
            }
        }
        for (match in listOf(StalkerwareMatch.NONE, null)) {
            assertNull("$match", AlertPolicy.standing(row(AppVerdict.LOW).copy(stalkerwareMatch = match), false))
        }
    }

    @Test
    fun known_malware_wins_over_the_list() {
        val both = malware.copy(stalkerwareMatch = StalkerwareMatch.FILE)
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.standing(both, false))
        assertNull("already told", AlertPolicy.decide(malware, both, false))
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.decide(listed(), both, false))
        // The malware list drops it, the other one does not.
        assertEquals(AlertKind.STALKERWARE_LIST, AlertPolicy.decide(both, listed(), false))
    }

    @Test
    fun same_match_with_a_new_date_does_not_alert_again() {
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            val before = listed(match).copy(alertedKind = AlertKind.STALKERWARE_LIST.name)
            val now = listed(match, at = 200)
            assertNull(AlertPolicy.decide(before, now, false))
            assertNull("nor a higher risk", AlertPolicy.decide(before, listed(match, AppVerdict.HIGH, 200), false))
            assertEquals(before.alertedKind, AlertPolicy.carriedMark(before, now, false))
        }
    }

    @Test
    fun pair_that_becomes_file_does_not_alert_again() {
        assertNull(AlertPolicy.decide(listed(StalkerwareMatch.PAIR), listed(StalkerwareMatch.FILE), false))
        assertNull(AlertPolicy.decide(listed(StalkerwareMatch.FILE), listed(StalkerwareMatch.PAIR), false))
    }

    /** What the alert stands on is what is looked up in the list, in any order; never the date nor how it matched. */
    @Test
    fun list_evidence_is_the_values_looked_up() {
        fun of(row: AppScanResultEntity) = AlertPolicy.evidence(row, AlertKind.STALKERWARE_LIST)
        val two = listed().copy(files = listOf(file("a"), file("b")))
        assertEquals(of(two), of(two.copy(files = two.files.reversed(), pairValues = listOf("0b", "0a"))))
        assertEquals(of(two), of(two.copy(stalkerwareMatch = StalkerwareMatch.PAIR, stalkerwareListAtUnix = 7)))
        assertNotEquals(of(two), of(two.copy(files = listOf(file("a")))))
        assertNotEquals(of(two), of(two.copy(pairValues = listOf("0a"))))
    }

    // ---- known malware ----

    @Test
    fun malware_alerts_on_transition_only() {
        for (before in AppVerdict.entries - AppVerdict.KNOWN_MALWARE) {
            assertEquals("$before", AlertKind.KNOWN_MALWARE, AlertPolicy.decide(row(before), malware, false))
        }
        assertNull(AlertPolicy.decide(malware, malware, false))
        assertNull(AlertPolicy.decide(malware, malware.copy(scannedAtMs = 99), false))
    }

    @Test
    fun malware_ignores_trust() {
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.decide(row(AppVerdict.LOW), malware, true))
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.standing(malware, true))
        assertNull(AlertPolicy.decide(malware, malware, false))
        assertNull(AlertPolicy.decide(malware, malware, true))
    }

    @Test
    fun new_known_file_alerts_again() {
        val two = malware.copy(files = listOf(file("a", known = true), file("b", known = true)))
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.decide(malware, two, false))

        val other = malware.copy(files = listOf(file("c", known = true)))
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.decide(malware, other, true))
    }

    @Test
    fun shrinking_known_set_does_not_alert() {
        val two = malware.copy(files = listOf(file("a", known = true), file("b", known = true)))
        assertNull(AlertPolicy.decide(two, malware, false))
        // A file that stops being known while another stays known: the same set minus one.
        val oneKnown = malware.copy(files = listOf(file("a", known = true), file("b")))
        assertNull(AlertPolicy.decide(two, oneKnown, false))
    }

    @Test
    fun partial_known_malware_alerts() {
        val partial = malware.copy(status = ScanStatus.PARTIAL, fullAnalysis = false, system = true)
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.decide(null, partial, false))
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.decide(row(AppVerdict.NOT_RATED), partial, false))
    }

    // ---- high risk ----

    @Test
    fun high_alerts_on_transition_only() {
        for (before in AppVerdict.entries - AppVerdict.HIGH) {
            assertEquals("$before", AlertKind.HIGH_RISK, AlertPolicy.decide(row(before), high, false))
        }
        assertNull(AlertPolicy.decide(high, high, false))
    }

    @Test
    fun trusted_high_is_silent() {
        assertNull(AlertPolicy.decide(row(AppVerdict.MEDIUM), high, true))
        assertNull(AlertPolicy.decide(null, high, true))
        assertNull(AlertPolicy.standing(high, true))
    }

    @Test
    fun high_again_when_signer_changes() {
        val resigned = high.copy(signingDigest = "sig-2")
        assertEquals(AlertKind.HIGH_RISK, AlertPolicy.decide(high, resigned, false))
        // Trusted with the old signer, so untrusted with the new one: the scanner says false.
        assertNull(AlertPolicy.decide(high, resigned, true))
    }

    @Test
    fun unknown_signer_does_not_realert() {
        assertNull(AlertPolicy.decide(high, high.copy(signingDigest = null), false))
        assertNull(AlertPolicy.decide(high.copy(signingDigest = null), high, false))
        assertNull(AlertPolicy.decide(high.copy(signingDigest = null), high.copy(signingDigest = null), false))
    }

    @Test
    fun malware_to_high_alerts_high() {
        assertEquals(AlertKind.HIGH_RISK, AlertPolicy.decide(malware, high, false))
        assertNull(AlertPolicy.decide(malware, high, true))
    }

    // ---- never ----

    @Test
    fun medium_low_unscanned_and_trackers_never_alert() {
        val quiet =
            listOf(AppVerdict.MEDIUM, AppVerdict.LOW, AppVerdict.NOT_RATED, AppVerdict.UNSCANNED).map {
                row(it, trackers = listOf("Tracker A", "Tracker B"), reasons = listOf("SMS"))
            } + row(AppVerdict.UNSCANNED, status = ScanStatus.FAILED)
        for (current in quiet) {
            for (previous in listOf(null, malware, high, row(AppVerdict.LOW))) {
                for (trusted in listOf(false, true)) {
                    assertNull("${current.verdict}", AlertPolicy.decide(previous, current, trusted))
                }
            }
            assertNull(AlertPolicy.standing(current, false))
        }
    }

    @Test
    fun rewrite_with_same_verdict_never_alerts() {
        for (base in listOf(malware, high)) {
            val rewrites =
                listOf(
                    base.copy(hashesListAtUnix = 200),
                    base.copy(hashesListAtUnix = null),
                    base.copy(scannedAtMs = 77),
                    base.copy(reasons = listOf("CONTACTS", "CALLS", "SMS")),
                    base.copy(trackers = listOf("Tracker A")),
                    base.copy(versionCode = 2, status = ScanStatus.PARTIAL),
                )
            for (current in rewrites) {
                assertNull("${base.verdict} → $current", AlertPolicy.decide(base, current, false))
            }
        }
    }

    @Test
    fun first_result_alerts() {
        assertEquals(AlertKind.KNOWN_MALWARE, AlertPolicy.decide(null, malware, false))
        assertEquals(AlertKind.HIGH_RISK, AlertPolicy.decide(null, high, false))
    }

    @Test
    fun standing_follows_verdict_and_trust() {
        for (verdict in AppVerdict.entries) {
            for (trusted in listOf(false, true)) {
                val expected =
                    when {
                        verdict == AppVerdict.KNOWN_MALWARE -> AlertKind.KNOWN_MALWARE
                        verdict == AppVerdict.HIGH && !trusted -> AlertKind.HIGH_RISK
                        else -> null
                    }
                // Status, system and full analysis are not read: only the verdict and the trust.
                for (status in ScanStatus.entries) {
                    val current = row(verdict, status = status, system = trusted, fullAnalysis = !trusted)
                    assertEquals("$verdict $trusted $status", expected, AlertPolicy.standing(current, trusted))
                }
            }
        }
    }

    // ---- texts (pure parts) ----

    @Test
    fun clean_label_is_one_short_line() {
        assertEquals("Bank", AlertPolicy.label("  Ba‮nk ⁦ ", "com.example"))
        assertEquals("My Bank App", AlertPolicy.label("My\nBank\t\r\n  App", "com.example"))
        assertEquals("ab", AlertPolicy.label("a\u0000\u0007b‎‏", "com.example"))
        assertEquals("com.example", AlertPolicy.label(" ‮\n\t ", "com.example"))
        assertEquals("com.example", AlertPolicy.label("", "com.example"))

        val long = AlertPolicy.label("x".repeat(100), "com.example")
        assertEquals(40, long.codePointCount(0, long.length))
        assertTrue(long.endsWith("…"))
        // Characters, not UTF-16 units: an emoji counts once and is never cut in half.
        val emoji = AlertPolicy.label("😀".repeat(50), "com.example")
        assertEquals(40, emoji.codePointCount(0, emoji.length))
        assertTrue(emoji.dropLast(1).chunked(2).all { it == "😀" })
        assertEquals("y".repeat(40), AlertPolicy.label("y".repeat(40), "com.example"))
    }

    // ---- decided from what is stored (Plan 5b Task 5, spec §5.2 points 3–4) ----

    private fun AppScanResultEntity.marked(kind: String?) = copy(alertedKind = kind)

    @Test
    fun action_posts_what_is_merited_and_not_marked() {
        assertEquals(AlertAction.Post("KNOWN_MALWARE"), AlertPolicy.action(malware, false))
        assertEquals(AlertAction.Post("KNOWN_MALWARE"), AlertPolicy.action(malware, true))
        assertEquals(AlertAction.Post("HIGH_RISK"), AlertPolicy.action(high, false))
        // Marked with another kind (or one this version does not know): what is merited now is posted.
        assertEquals(AlertAction.Post("KNOWN_MALWARE"), AlertPolicy.action(malware.marked("HIGH_RISK"), false))
        assertEquals(AlertAction.Post("HIGH_RISK"), AlertPolicy.action(high.marked("KNOWN_MALWARE"), false))
        assertEquals(AlertAction.Post("HIGH_RISK"), AlertPolicy.action(high.marked("FUTURE_KIND"), false))
    }

    @Test
    fun action_is_none_when_the_mark_is_what_is_merited() {
        // A dismissed alert keeps its mark: it does not come back.
        assertEquals(AlertAction.None, AlertPolicy.action(malware.marked("KNOWN_MALWARE"), false))
        assertEquals(AlertAction.None, AlertPolicy.action(high.marked("HIGH_RISK"), false))
        for (verdict in AppVerdict.entries - AppVerdict.KNOWN_MALWARE - AppVerdict.HIGH) {
            assertEquals("$verdict", AlertAction.None, AlertPolicy.action(row(verdict), false))
        }
        assertEquals(AlertAction.None, AlertPolicy.action(high, true))
    }

    @Test
    fun action_retires_a_mark_no_longer_merited() {
        for (verdict in AppVerdict.entries - AppVerdict.KNOWN_MALWARE - AppVerdict.HIGH) {
            assertEquals("$verdict", AlertAction.Retire, AlertPolicy.action(row(verdict).marked("HIGH_RISK"), false))
            val malwareMark = row(verdict).marked("KNOWN_MALWARE")
            assertEquals("$verdict", AlertAction.Retire, AlertPolicy.action(malwareMark, false))
        }
        // A trusted high-risk app with a mark (Plan 5b [B2] back-fills one) is retired.
        assertEquals(AlertAction.Retire, AlertPolicy.action(high.marked("HIGH_RISK"), true))
    }

    /** What an app can be used for, or says of itself, is shown in its row and its sheet: it never alerts. */
    @Test
    fun levels_by_facts_never_alert() {
        for (verdict in listOf(AppVerdict.LOW, AppVerdict.MEDIUM, AppVerdict.NOT_RATED, AppVerdict.UNSCANNED)) {
            for (level in WatchLevel.entries - WatchLevel.LISTED) {
                for (state in WatchState.entries) {
                    val row = row(verdict).copy(watchLevel = level, watchState = state)
                    assertNull("$verdict/$level/$state", AlertPolicy.standing(row, false))
                    assertEquals("$verdict/$level/$state", AlertAction.None, AlertPolicy.action(row, false))
                }
            }
        }
    }

    @Test
    fun carried_mark_is_cleared_only_by_a_new_alert() {
        val markedMalware = malware.marked("KNOWN_MALWARE")
        val markedHigh = high.marked("HIGH_RISK")
        // First match, first high: nothing to carry.
        assertNull(AlertPolicy.carriedMark(null, malware, false))
        assertNull(AlertPolicy.carriedMark(row(AppVerdict.LOW).marked("HIGH_RISK"), malware, false))
        // A new known hash, a changed signer: cleared, so the alert is posted again.
        val two = malware.copy(files = listOf(file("a", known = true), file("b", known = true)))
        assertNull(AlertPolicy.carriedMark(markedMalware, two, false))
        assertNull(AlertPolicy.carriedMark(markedHigh, high.copy(signingDigest = "sig-2"), false))
        // Anything else carries the stored mark untouched (also a mark a sweep is about to retire).
        assertEquals("KNOWN_MALWARE", AlertPolicy.carriedMark(markedMalware, malware.copy(scannedAtMs = 9), false))
        assertEquals("HIGH_RISK", AlertPolicy.carriedMark(markedHigh, high.copy(hashesListAtUnix = 200), false))
        assertEquals("HIGH_RISK", AlertPolicy.carriedMark(markedHigh, row(AppVerdict.MEDIUM), false))
        assertEquals("HIGH_RISK", AlertPolicy.carriedMark(markedHigh, high, true))
        assertNull(AlertPolicy.carriedMark(high, high, false))
    }
}
