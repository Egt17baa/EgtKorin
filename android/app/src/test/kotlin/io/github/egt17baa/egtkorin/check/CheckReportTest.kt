// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.ui.ListsAgeState
import io.github.egt17baa.egtkorin.ui.check.CheckTexts
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Plan 5c Task 20: [CheckReportParser] never trusts the engine's report (Invariant 1): whatever it does not know, or
 * cannot read, is never «Sin coincidencias», and a «Precaución» of an incomplete check says so in its heading.
 */
class CheckReportTest {
    // --- report builders (the engine's JSON, docs/formats.md «Informe») ----------------------------------------

    private fun q(s: String) = "\"$s\""

    private fun list(items: List<String>) = items.joinToString(",", "[", "]")

    private fun signal(
        code: String,
        severity: String = "caution",
        part: String = "x.test",
    ) = """{"code":${q(code)},"severity":${q(severity)},"part":${q(part)}}"""

    @Suppress("LongParameterList") // One named argument per report field.
    private fun item(
        level: String = "nomatch",
        signals: List<String> = emptyList(),
        issues: List<String> = emptyList(),
        host: String = "x.test",
        text: String = "https://$host/a",
        source: String = "link",
        clean: String = """{"status":"unchanged","url":null,"removed":[]}""",
    ) = """{"text":${q(text)},"source":${q(source)},"level":${q(level)},"host":${q(host)},""" +
        """"host_unicode":${q(host)},"registrable":${q(host)},"signals":${list(signals)},""" +
        """"issues":${list(issues.map(::q))},"allowed_by_user":false,"clean":$clean}"""

    @Suppress("LongParameterList") // One named argument per report field.
    private fun report(
        level: String = "nomatch",
        complete: Boolean = true,
        issues: List<String> = emptyList(),
        more: Int = 0,
        qr: String = "null",
        signals: String = "[]",
        items: List<String> = listOf(item()),
        notes: List<String>? = null,
    ): String {
        val tail = notes?.let { ""","notes":${list(it.map(::q))}""" }.orEmpty()
        return """{"version":1,"level":${q(level)},"complete":$complete,"issues":${list(issues.map(::q))},""" +
            """"more":$more,"qr":$qr,"signals":$signals,"items":${list(items)}$tail}"""
    }

    /** A complete check with one shortener link: «Precaución» on its own, the base of every incomplete case. */
    private fun shortenerItem(issues: List<String> = emptyList()) =
        item(
            level = "caution",
            host = "corto.test",
            signals = listOf(signal("shortener", part = "corto.test")),
            issues = issues,
        )

    private fun parse(
        json: String,
        age: ListsAgeState = ListsAgeState.CURRENT,
    ): CheckOutcome {
        assertAgesAsReadOld(json)
        return CheckReportParser.parse(json, age)
    }

    /**
     * Over every report of this class: read with current lists and aged afterwards, it is the one read with old lists,
     * except that a doubt that was already there stays. Aged again, or back to current, nothing changes.
     */
    private fun assertAgesAsReadOld(json: String) {
        val current = CheckReportParser.parse(json, ListsAgeState.CURRENT)
        assertEquals(json, current, CheckReportParser.aged(current, ListsAgeState.CURRENT))
        for (age in ListsAgeState.entries - ListsAgeState.CURRENT) {
            val readOld = CheckReportParser.parse(json, age)
            val aged = CheckReportParser.aged(current, age)
            assertEquals("$age $json", readOld.copy(issues = (current.issues + readOld.issues).distinct()), aged)
            assertEquals("$age $json", 1, aged.issues.count { it == LISTS_OLD })
            for (later in ListsAgeState.entries) assertEquals(json, aged, CheckReportParser.aged(aged, later))
        }
    }

    // --- the baseline: what the engine says, when everything is known -----------------------------------------

    @Test
    fun complete_no_match_is_no_match() {
        val outcome = parse(report())
        assertEquals(CheckLevel.NO_MATCH, outcome.level)
        assertTrue(outcome.complete)
        assertEquals(CheckHeading.NO_MATCH, outcome.heading())
        assertEquals(CheckHeading.NO_MATCH, outcome.headingOf(outcome.links.single()))
        assertEquals("x.test", outcome.links.single().hostAscii)
    }

    @Test
    fun empty_text_is_nothing_found() {
        val outcome = parse(report(level = "empty", items = emptyList()))
        assertEquals(CheckLevel.NOTHING_FOUND, outcome.level)
        assertEquals(CheckHeading.NOTHING_FOUND, outcome.heading())
    }

    /** A doubt with no card to show it (a cut name, a part of a code nobody decoded): never «no hay enlaces». */
    @Test
    fun nothing_found_in_an_incomplete_check_is_unchecked() {
        for (issues in listOf(listOf("unparsable"), listOf("too_many_items"), listOf("time_limit"), emptyList())) {
            for (level in listOf("unchecked", "empty")) {
                val outcome = parse(report(level, complete = false, issues = issues, items = emptyList()))
                assertEquals("$level $issues", CheckLevel.UNCHECKED, outcome.level)
                assertEquals("$level $issues", CheckHeading.UNCHECKED, outcome.heading())
            }
        }
    }

    // --- lists age (Invariant 1: «las listas tienen edad CURRENT en el momento de mostrarlo») ------------------

    @Test
    fun stale_lists_turn_no_match_into_unchecked() {
        val outcome = parse(report(), ListsAgeState.OLD)
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        assertFalse(outcome.complete)
        assertTrue(LISTS_OLD in outcome.issues)
        assertEquals(CheckHeading.UNCHECKED, outcome.heading())
        assertEquals(CheckHeading.UNCHECKED, outcome.headingOf(outcome.links.single()))
    }

    @Test
    fun clock_skewed_lists_are_not_current() {
        for (age in listOf(ListsAgeState.CLOCK, ListsAgeState.UNKNOWN)) {
            val outcome = parse(report(), age)
            assertEquals("$age", CheckLevel.UNCHECKED, outcome.level)
            assertTrue("$age", LISTS_OLD in outcome.issues)
        }
    }

    @Test
    fun stale_lists_keep_danger_and_caution() {
        val danger = item(level = "danger", signals = listOf(signal("list_phishing", "danger")))
        assertEquals(CheckLevel.DANGER, parse(report("danger", items = listOf(danger)), ListsAgeState.OLD).level)
        val caution = parse(report("caution", items = listOf(shortenerItem())), ListsAgeState.OLD)
        assertEquals(CheckLevel.CAUTION, caution.level)
    }

    @Test
    fun a_result_that_ages_goes_up_and_keeps_the_rest() {
        val clean = """{"status":"cleaned","url":"https://x.test/a","removed":["utm_source"]}"""
        val items = listOf(item(clean = clean), shortenerItem())
        val json = report("caution", items = items, notes = listOf(NO_LIST_MALWARE))
        val current = parse(json).copy(kept = setOf("malware"))
        val aged = CheckReportParser.aged(current, ListsAgeState.OLD)
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, aged.heading())
        assertEquals(CheckHeading.UNCHECKED, aged.headingOf(aged.links[0]))
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, aged.headingOf(aged.links[1]))
        assertFalse(CheckTexts.showsCopyClean(aged, aged.links[0]))
        assertEquals(current.notes, aged.notes)
        assertEquals(current.kept, aged.kept)
        assertEquals(current.links[0].copy(level = CheckLevel.UNCHECKED), aged.links[0])
    }

    // --- codes the parser does not know never lower the level ---------------------------------------------------

    @Test
    fun unknown_level_is_unchecked() {
        val outcome = parse(report(level = "fine", items = listOf(item(level = "fine"))))
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        assertFalse(outcome.complete)
        assertEquals(CheckLevel.UNCHECKED, outcome.links.single().level)
        assertEquals(CheckHeading.UNCHECKED, outcome.headingOf(outcome.links.single()))
    }

    @Test
    fun unknown_severity_is_unchecked() {
        val odd = item(level = "nomatch", signals = listOf(signal("http", severity = "mild")))
        val outcome = parse(report(items = listOf(odd)))
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        assertFalse(outcome.complete)
        assertNotEquals(CheckHeading.NO_MATCH, outcome.headingOf(outcome.links.single()))
    }

    @Test
    fun unknown_signal_keeps_level() {
        val odd = item(level = "caution", signals = listOf(signal("brand_new_rule", "caution", "a.test")))
        val outcome = parse(report("caution", items = listOf(odd)))
        assertEquals(CheckLevel.CAUTION, outcome.level)
        assertTrue(outcome.complete)
        assertEquals(
            CheckSignal("brand_new_rule", Severity.CAUTION, "a.test"),
            outcome.links
                .single()
                .signals
                .single(),
        )
        val danger = item(level = "danger", signals = listOf(signal("brand_new_danger", "danger")))
        assertEquals(CheckLevel.DANGER, parse(report("danger", items = listOf(danger))).level)
    }

    @Test
    fun a_signal_never_sits_under_a_lower_level() {
        // An engine that said «nomatch» next to a caution signal is not believed: the signal decides.
        val odd = item(level = "nomatch", signals = listOf(signal("shortener")))
        val outcome = parse(report("nomatch", items = listOf(odd)))
        assertEquals(CheckLevel.CAUTION, outcome.level)
        assertEquals(CheckLevel.CAUTION, outcome.links.single().level)
    }

    @Test
    fun unknown_issue_counts_as_an_issue() {
        val outcome = parse(report(items = listOf(item(issues = listOf("brand_new_gap")))))
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        assertFalse(outcome.complete)
        assertEquals(listOf("brand_new_gap"), outcome.links.single().issues)
        val global = parse(report(issues = listOf("another_gap")))
        assertEquals(CheckLevel.UNCHECKED, global.level)
        assertTrue("another_gap" in global.issues)
    }

    @Test
    fun malformed_json_is_unchecked() {
        val bad =
            listOf(
                "",
                "{",
                "null",
                "[]",
                report().replace("\"version\":1", "\"version\":2"),
                report().replace("\"complete\":true", "\"complete\":\"yes\""),
                report().replace("\"more\":0", "\"more\":-1"),
                report().dropLast(1) + ",\"extra\":1}",
                report().replace("\"allowed_by_user\":false", "\"allowed_by_user\":false,\"allowed_by_user\":false"),
                report(items = listOf(item(source = "sms"))),
                report(items = listOf(item(clean = """{"status":"shiny","url":null,"removed":[]}"""))),
                report(qr = """{"kind":"hologram","fields":{},"signals":[],"redacted":false}"""),
            )
        for (json in bad) {
            val outcome = parse(json)
            assertEquals(json, CheckLevel.UNCHECKED, outcome.level)
            assertFalse(json, outcome.complete)
            assertTrue(json, (outcome.issues + outcome.links.flatMap { it.issues }).isNotEmpty())
        }
    }

    @Test
    fun unknown_codes_never_lower_a_danger() {
        val danger = item(level = "danger", host = "phish.test", signals = listOf(signal("list_phishing", "danger")))
        val odd =
            listOf(
                item(level = "fine"),
                item(signals = listOf(signal("http", "mild"))),
                item(source = "sms"),
                item(clean = """{"status":"shiny","url":null,"removed":[]}"""),
            )
        for (other in odd) {
            val outcome = parse(report("danger", items = listOf(danger, other)))
            assertEquals(other, CheckLevel.DANGER, outcome.level)
            assertEquals(other, CheckHeading.DANGER, outcome.headingOf(outcome.links[0]))
            assertEquals(other, CheckLevel.UNCHECKED, outcome.links[1].level)
            assertTrue(other, REPORT_UNREADABLE in outcome.links[1].issues)
        }
        val qr = """{"kind":"hologram","fields":{},"signals":[],"redacted":false}"""
        assertEquals(CheckLevel.DANGER, parse(report("danger", qr = qr, items = listOf(danger))).level)
        assertEquals(CheckLevel.DANGER, parse(report("strange", items = listOf(danger))).level)
    }

    @Test
    fun an_inconsistent_report_is_never_no_match() {
        // «nomatch» while claiming incomplete, with no items, or with more items than it shows.
        assertEquals(CheckLevel.UNCHECKED, parse(report(complete = false)).level)
        assertEquals(CheckLevel.UNCHECKED, parse(report(items = emptyList())).level)
        val more = parse(report(more = 3))
        assertEquals(CheckLevel.UNCHECKED, more.level)
        assertTrue("too_many_items" in more.issues)
        // Review I-1: «complete»:false naming no issue anywhere is not understood, and no link of it is «Sin
        // coincidencias» either, nor complete.
        val silent = parse(report(complete = false))
        assertEquals(listOf(CheckReportParser.REPORT_UNREADABLE), silent.issues)
        val twoLinks = parse(report(complete = false, items = listOf(item(), item(host = "y.test"))))
        for (outcome in listOf(silent, twoLinks, more)) {
            assertFalse(outcome.complete)
            for (link in outcome.links) {
                assertNotEquals(link.text, CheckHeading.NO_MATCH, outcome.headingOf(link))
                assertFalse(link.text, outcome.isCompleteFor(link))
            }
        }
    }

    /**
     * `https://1️⃣tienda.test y https://ph%zish.test`: the engine finds the first link badly written too, and says so
     * in the whole report, so its card is not «Sin coincidencias» next to the one that could not be read.
     */
    @Test
    fun a_doubt_about_how_the_text_is_written_reaches_every_card() {
        val outcome = parse(ODD_WRITING_REPORT)
        assertEquals(CheckHeading.UNCHECKED, outcome.heading())
        assertEquals(2, outcome.links.size)
        for (link in outcome.links) {
            assertEquals(link.text, CheckHeading.UNCHECKED, outcome.headingOf(link))
            assertFalse(link.text, outcome.isCompleteFor(link))
        }
    }

    /**
     * What the engine says when only its last net saw a listed name: a doubt of the whole report, with no card (`Entra
     * en phish.test-Oferta.Corre`) or beside one with no match (`https://tienda.test/phish.test?utm_source=x`), whose
     * clean link is not offered either. Nothing of either reads as clean.
     */
    @Test
    fun a_doubt_of_the_last_net_is_never_clean_with_or_without_a_card() {
        for ((json, cards) in listOf(NET_REPORT_WITHOUT_CARD to 0, NET_REPORT_WITH_CARD to 1)) {
            val outcome = parse(json)
            assertEquals(CheckLevel.UNCHECKED, outcome.level)
            assertFalse(outcome.complete)
            assertEquals(listOf("unparsable"), outcome.issues)
            assertEquals(CheckHeading.UNCHECKED, outcome.heading())
            assertEquals(cards, outcome.links.size)
            for (link in outcome.links) {
                assertTrue(link.issues.isEmpty())
                assertEquals(CheckTexts.CLEANED, link.cleanStatus)
                assertEquals(CheckLevel.UNCHECKED, link.level)
                assertEquals(CheckHeading.UNCHECKED, outcome.headingOf(link))
                assertFalse(outcome.isCompleteFor(link))
                assertFalse(CheckTexts.showsCopyClean(outcome, link))
            }
        }
    }

    // --- «Precaución» of an incomplete check is «No se pudo comprobar del todo» --------------------------

    @Test
    fun complete_caution_is_plain_caution() {
        val outcome = parse(report("caution", items = listOf(shortenerItem())))
        assertTrue(outcome.complete)
        assertEquals(CheckHeading.CAUTION, outcome.heading())
        assertEquals(CheckHeading.CAUTION, outcome.headingOf(outcome.links.single()))
    }

    @Test
    fun caution_with_each_missing_slot_is_caution_incomplete() {
        for (slot in SLOTS) {
            for (why in listOf("list_missing", "list_unreadable")) {
                val issue = "$why:$slot"
                val outcome = parse(report("caution", false, items = listOf(shortenerItem(listOf(issue)))))
                assertEquals(issue, CheckLevel.CAUTION, outcome.level)
                assertEquals(issue, CheckHeading.CAUTION_INCOMPLETE, outcome.heading())
                assertEquals(issue, CheckHeading.CAUTION_INCOMPLETE, outcome.headingOf(outcome.links.single()))
            }
        }
    }

    @Test
    fun caution_with_old_lists_is_caution_incomplete() {
        for (age in ListsAgeState.entries - ListsAgeState.CURRENT) {
            val outcome = parse(report("caution", items = listOf(shortenerItem())), age)
            assertFalse("$age", outcome.complete)
            assertEquals("$age", CheckHeading.CAUTION_INCOMPLETE, outcome.heading())
            assertEquals("$age", CheckHeading.CAUTION_INCOMPLETE, outcome.headingOf(outcome.links.single()))
        }
    }

    @Test
    fun caution_at_deadline_is_caution_incomplete() {
        val late = item(level = "unchecked", host = "tarde.test", issues = listOf("time_limit"))
        val outcome = parse(report("caution", false, listOf("time_limit"), items = listOf(shortenerItem(), late)))
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, outcome.heading())
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, outcome.headingOf(outcome.links.first()))
    }

    @Test
    fun caution_over_item_limit_is_caution_incomplete() {
        val json = report("caution", false, listOf("too_many_items"), more = 5, items = listOf(shortenerItem()))
        val outcome = parse(json)
        assertEquals(5, outcome.more)
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, outcome.heading())
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, outcome.headingOf(outcome.links.single()))
    }

    @Test
    fun cards_left_out_of_a_long_report_are_not_told_as_links_not_checked() {
        val long = report("caution", false, listOf("report_too_large"), more = 201, items = listOf(shortenerItem()))
        val cut = parse(long)
        assertEquals(listOf("report_too_large"), cut.issues)
        assertEquals(201, cut.more)
        assertFalse(cut.complete)
        val codes = listOf("too_many_items", "report_too_large")
        val both = parse(report("caution", false, codes, more = 201, items = listOf(shortenerItem())))
        assertEquals(codes, both.issues)
        assertFalse(both.complete)
    }

    @Test
    fun caution_link_with_own_issue_is_incomplete_per_link() {
        val gap = shortenerItem(listOf("list_missing:hosting"))
        val other = item("caution", host = "otro.test", signals = listOf(signal("shortener", part = "otro.test")))
        val outcome = parse(report("caution", false, items = listOf(gap, other)))
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, outcome.heading())
        assertFalse(outcome.isCompleteFor(outcome.links[0]))
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, outcome.headingOf(outcome.links[0]))
        assertTrue(outcome.isCompleteFor(outcome.links[1]))
        assertEquals(CheckHeading.CAUTION, outcome.headingOf(outcome.links[1]))
    }

    @Test
    fun danger_from_incomplete_check_stays_danger() {
        val danger =
            item(
                level = "danger",
                signals = listOf(signal("list_phishing", "danger"), signal("shortener")),
                issues = listOf("list_missing:malware"),
            )
        val outcome = parse(report("danger", false, listOf("time_limit"), items = listOf(danger)), ListsAgeState.OLD)
        assertEquals(CheckHeading.DANGER, outcome.heading())
        assertEquals(CheckHeading.DANGER, outcome.headingOf(outcome.links.single()))
    }

    // --- notes (amendment 66, FP-7) -----------------------------------------------------------------------------

    @Test
    fun known_note_is_kept_and_is_not_an_issue() {
        val outcome = parse(report(notes = listOf(NO_LIST_MALWARE)))
        assertEquals(listOf(NO_LIST_MALWARE), outcome.notes)
        assertEquals(CheckLevel.NO_MATCH, outcome.level)
        assertTrue(outcome.complete)
    }

    @Test
    fun unknown_note_counts_as_issue() {
        val outcome = parse(report(notes = listOf("no_list:everything")))
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        assertFalse(outcome.complete)
        assertTrue(outcome.notes.isEmpty())
        val danger = item(level = "danger", signals = listOf(signal("list_phishing", "danger")))
        assertEquals(CheckLevel.DANGER, parse(report("danger", items = listOf(danger), notes = listOf("zz"))).level)
    }

    // --- the QR (amendment 71) -----------------------------------------------------------------------

    /** Review of Task 22, C-1: the engine's own word on a raw content that may hold a wifi password. */
    @Test
    fun qr_redacted_is_read_and_required() {
        val redacted = """{"kind":"text","fields":{},"signals":[],"redacted":true}"""
        assertEquals(true, parse(report(level = "empty", qr = redacted, items = emptyList())).qr?.redacted)
        val plain = """{"kind":"text","fields":{},"signals":[],"redacted":false}"""
        assertEquals(false, parse(report(level = "empty", qr = plain, items = emptyList())).qr?.redacted)
        val broken =
            listOf(
                """{"kind":"text","fields":{},"signals":[]}""",
                """{"kind":"text","fields":{},"signals":[],"redacted":"false"}""",
                """{"kind":"text","fields":{},"signals":[],"redacted":null}""",
            )
        for (bad in broken) {
            val o = parse(report(level = "empty", qr = bad, items = emptyList()))
            assertEquals(bad, CheckLevel.UNCHECKED, o.level)
            assertFalse(bad, o.complete)
        }
    }

    @Test
    fun repeated_qr_fields_keep_every_value() {
        val qr = """{"kind":"contact","fields":{"name":["Ana"],"tel":["1","2"]},"signals":[],"redacted":false}"""
        val outcome = parse(report(level = "empty", qr = qr, items = emptyList()))
        assertEquals(
            QrInfo("contact", mapOf("name" to listOf("Ana"), "tel" to listOf("1", "2")), redacted = false),
            outcome.qr,
        )
        val notStrings =
            listOf(
                """{"kind":"tel","fields":{"tel":"1"},"signals":[],"redacted":false}""",
                """{"kind":"tel","fields":{"tel":[1]},"signals":[],"redacted":false}""",
                """{"kind":"tel","fields":{"tel":[null]},"signals":[],"redacted":false}""",
                """{"kind":"tel","fields":[],"signals":[],"redacted":false}""",
            )
        for (bad in notStrings) {
            val o = parse(report(level = "empty", qr = bad, items = emptyList()))
            assertEquals(bad, CheckLevel.UNCHECKED, o.level)
            assertFalse(bad, o.complete)
        }
    }

    @Test
    fun qr_signals_raise_the_level() {
        val premium = signal("qr_premium_number", part = "803")
        val qr = """{"kind":"tel","fields":{"tel":["803"]},"signals":[$premium],"redacted":false}"""
        val outcome = parse(report(level = "caution", qr = qr, items = emptyList()))
        assertEquals(CheckLevel.CAUTION, outcome.level)
        assertEquals(listOf(CheckSignal("qr_premium_number", Severity.CAUTION, "803")), outcome.qr?.signals)
        // An engine that forgot to raise the level for the QR's own signal is not believed.
        assertEquals(CheckLevel.CAUTION, parse(report(level = "empty", qr = qr, items = emptyList())).level)
    }

    /** A text that only asks to call a premium-rate number has no link, and is still a caution. */
    @Test
    fun a_signal_of_the_text_itself_is_a_caution() {
        val premium = signal("qr_premium_number", part = "+34806123456")
        val said = listOf(CheckSignal("qr_premium_number", Severity.CAUTION, "+34806123456"))
        val alone = parse(report(level = "caution", signals = list(listOf(premium)), items = emptyList()))
        assertEquals(CheckLevel.CAUTION, alone.level)
        assertTrue(alone.complete)
        assertEquals(said, alone.signals)
        // Never below it, whatever level the engine gives, with a link that says nothing or with old lists.
        for (level in listOf("empty", "nomatch", "unchecked")) {
            for (items in listOf(emptyList(), listOf(item()))) {
                val outcome = parse(report(level = level, signals = list(listOf(premium)), items = items))
                assertEquals("$level $items", CheckLevel.CAUTION, outcome.level)
            }
        }
        val old = parse(report(level = "caution", signals = list(listOf(premium))), ListsAgeState.OLD)
        assertEquals(CheckLevel.CAUTION to said, old.level to old.signals)
        val danger = item(level = "danger", signals = listOf(signal("list_phishing", "danger")))
        val worse = parse(report(level = "danger", signals = list(listOf(premium)), items = listOf(danger)))
        assertEquals(CheckLevel.DANGER, worse.level)
        val many = parse(report(level = "caution", signals = list(List(32) { premium })))
        assertEquals(32, many.signals.size)
    }

    @Test
    fun a_report_whose_text_signals_do_not_read_is_not_believed() {
        val premium = signal("qr_premium_number")
        val whole = report(level = "nomatch")
        val wrong =
            listOf(
                whole.replace(""""signals":[],"items"""", """"items""""),
                report(level = "nomatch", signals = "null"),
                report(level = "nomatch", signals = "{}"),
                report(level = "nomatch", signals = list(listOf(signal("shortener")))),
                report(level = "nomatch", signals = list(listOf(signal("new_code")))),
                report(level = "nomatch", signals = list(listOf(signal("qr_premium_number", severity = "new")))),
                report(level = "nomatch", signals = """["qr_premium_number"]"""),
                report(level = "nomatch", signals = """[{"code":"qr_premium_number","severity":"caution"}]"""),
                report(level = "nomatch", signals = list(listOf(premium.replace("}", ""","more":1}""")))),
                report(level = "nomatch", signals = list(List(33) { premium })),
            )
        assertEquals(CheckLevel.NO_MATCH, parse(whole).level)
        for (json in wrong) {
            val outcome = parse(json)
            assertEquals(json, CheckLevel.UNCHECKED, outcome.level)
            assertEquals(json, listOf(REPORT_UNREADABLE), outcome.issues)
            assertTrue(json, outcome.links.isEmpty())
        }
    }

    /** A code that holds a plain text: the signal is the code's, and its number is left out if it may be a password. */
    @Test
    fun a_code_with_a_text_that_asks_to_call_is_a_caution() {
        for ((part, redacted) in listOf("806123456" to false, "" to true)) {
            val premium = signal("qr_premium_number", part = part)
            val qr = """{"kind":"text","fields":{},"signals":[$premium],"redacted":$redacted}"""
            for (items in listOf(emptyList(), listOf(item()))) {
                val outcome = parse(report(level = "caution", qr = qr, items = items))
                assertEquals(CheckLevel.CAUTION, outcome.level)
                assertTrue(outcome.complete)
                assertEquals(listOf(CheckSignal("qr_premium_number", Severity.CAUTION, part)), outcome.qr?.signals)
            }
        }
    }

    @Test
    fun wifi_password_address_issue_is_never_no_match() {
        val qr = """{"kind":"wifi","fields":{"ssid":["Casa"]},"signals":[],"redacted":false}"""
        val link = item(host = "router.test")
        val issue = listOf("wifi_password_holds_address")
        val outcome = parse(report("unchecked", false, issue, qr = qr, items = listOf(link)))
        assertFalse(outcome.complete)
        assertTrue(outcome.heading() in setOf(CheckHeading.UNCHECKED, CheckHeading.CAUTION_INCOMPLETE))
        assertNotEquals(CheckHeading.NO_MATCH, outcome.headingOf(outcome.links.single()))
        // Even if the engine called it «nomatch».
        val lying = parse(report("nomatch", true, listOf("wifi_password_holds_address"), qr = qr, items = listOf(link)))
        assertEquals(CheckLevel.UNCHECKED, lying.level)
        assertFalse(lying.complete)
    }

    // --- message signals (amendment 73) and the SMS golden report (Task 10b) -------------------------------------

    @Test
    fun message_signal_codes_parse_as_caution() {
        for (code in listOf("brand_named_elsewhere", "brand_in_path", "asks_action")) {
            val link = item(level = "caution", signals = listOf(signal(code, "caution", "Paquetix")))
            val outcome = parse(report("caution", items = listOf(link)))
            assertEquals(
                code,
                CheckSignal(code, Severity.CAUTION, "Paquetix"),
                outcome.links
                    .single()
                    .signals
                    .single(),
            )
            assertEquals(code, CheckLevel.CAUTION, outcome.level)
            assertTrue(code, code in CheckReportParser.SIGNAL_CODES)
        }
    }

    @Test
    fun sms_golden_report_parses_to_caution() {
        val outcome = parse(SMS_GOLDEN_REPORT)
        assertEquals(CheckLevel.CAUTION, outcome.level)
        assertEquals(CheckHeading.CAUTION, outcome.heading())
        val link = outcome.links.single()
        assertEquals("corto.test", link.registrable)
        assertEquals(
            listOf(
                CheckSignal("shortener", Severity.CAUTION, "corto.test"),
                CheckSignal("brand_named_elsewhere", Severity.CAUTION, "Paquetix"),
                CheckSignal("brand_in_path", Severity.CAUTION, "pppaquetix"),
            ),
            link.signals,
        )
        assertEquals("unchanged", link.cleanStatus)
        // With old lists it is still «Precaución», never «Sin coincidencias», and it says it is incomplete.
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, parse(SMS_GOLDEN_REPORT, ListsAgeState.OLD).heading())
    }

    @Test
    fun cleaned_link_keeps_its_clean_url() {
        val clean = """{"status":"cleaned","url":"https://x.test/a","removed":["utm_source"]}"""
        val link = parse(report(items = listOf(item(clean = clean)))).links.single()
        assertEquals("https://x.test/a", link.cleanUrl)
        assertEquals(listOf("utm_source"), link.cleanRemoved)
        assertEquals("cleaned", link.cleanStatus)
    }

    // --- Every code the engine sends has a Kotlin mapping ------------------------------------------------

    @Test
    fun every_engine_code_has_a_kotlin_mapping() {
        val byField = ENGINE_CODES.groupBy({ it.first }, { it.second }).mapValues { it.value.toSet() }
        assertEquals(CheckReportParser.LEVEL_CODES, byField.getValue("level"))
        assertEquals(CheckReportParser.SEVERITY_CODES, byField.getValue("severity"))
        assertEquals(CheckReportParser.SIGNAL_CODES, byField.getValue("signals[].code"))
        assertEquals(CheckReportParser.ISSUE_CODES, byField.getValue("issues[]"))
        assertEquals(CheckReportParser.QR_KINDS, byField.getValue("qr.kind"))
        assertEquals(CheckReportParser.CLEAN_STATUSES, byField.getValue("clean.status"))
        assertEquals(CheckReportParser.SOURCES, byField.getValue("source"))
        // Each one also parses: a level, a severity, a kind, a status or a source the parser maps is never unchecked
        // by itself, and each issue keeps the outcome incomplete.
        for (code in byField.getValue("level") - "unchecked") {
            val items = if (code == "empty") emptyList() else listOf(item(level = code, signals = signalsFor(code)))
            val outcome = parse(report(code, items = items))
            assertNotEquals(code, CheckLevel.UNCHECKED, outcome.level)
        }
        for (code in byField.getValue("issues[]")) {
            val outcome = parse(report("unchecked", false, items = listOf(item("unchecked", issues = listOf(code)))))
            assertFalse(code, outcome.complete)
            assertTrue(code, REPORT_UNREADABLE !in outcome.issues)
        }
        for (code in byField.getValue("qr.kind")) {
            val qr = """{"kind":${q(code)},"fields":{},"signals":[],"redacted":false}"""
            assertEquals(code, CheckLevel.NOTHING_FOUND, parse(report("empty", qr = qr, items = emptyList())).level)
        }
        for (code in byField.getValue("clean.status")) {
            val clean = """{"status":${q(code)},"url":null,"removed":[]}"""
            assertEquals(code, CheckLevel.NO_MATCH, parse(report(items = listOf(item(clean = clean)))).level)
        }
        for (code in byField.getValue("source")) {
            assertEquals(code, CheckLevel.NO_MATCH, parse(report(items = listOf(item(source = code)))).level)
        }
    }

    private fun signalsFor(level: String): List<String> =
        when (level) {
            "danger" -> listOf(signal("list_phishing", "danger"))
            "caution" -> listOf(signal("shortener"))
            else -> emptyList()
        }

    private companion object {
        const val LISTS_OLD = "lists_old"
        const val REPORT_UNREADABLE = "report_unreadable"
        const val NO_LIST_MALWARE = "no_list:malware"
        val SLOTS = listOf("phishing", "malware", "shorteners", "hosting", "psl", "brands")

        /**
         * The engine's report for the SMS golden test of Task 10b (`core/crates/korin-core/tests/check_message.rs`,
         * `sms_golden_is_caution_with_brand_and_path`: «Paquetix» and `pppaquetix`), printed by the engine itself.
         */
        const val SMS_GOLDEN_REPORT =
            """{"version":1,"level":"caution","complete":true,"issues":[],"more":0,"qr":null,"signals":[],"items":[""" +
                """{"text":"https://corto.test/pppaquetix-ejemplo","source":"link","level":"caution",""" +
                """"host":"corto.test","host_unicode":"corto.test","registrable":"corto.test","signals":[""" +
                """{"code":"shortener","severity":"caution","part":"corto.test"},""" +
                """{"code":"brand_named_elsewhere","severity":"caution","part":"Paquetix"},""" +
                """{"code":"brand_in_path","severity":"caution","part":"pppaquetix"}],""" +
                """"issues":[],"allowed_by_user":false,"clean":{"status":"unchanged","url":null,"removed":[]}}]}"""

        /** The engine's report for `https://1️⃣tienda.test y https://ph%zish.test`, printed by the engine itself. */
        const val ODD_WRITING_REPORT =
            """{"version":1,"level":"unchecked","complete":false,"issues":["unparsable"],"more":0,"qr":null,""" +
                """"signals":[],"items":[{"text":"https://1️⃣tienda.test","source":"link","level":"nomatch",""" +
                """"host":"xn--1tienda-ef8c.test","host_unicode":"1⃣tienda.test",""" +
                """"registrable":"xn--1tienda-ef8c.test","signals":[],"issues":[],"allowed_by_user":false,""" +
                """"clean":{"status":"unchanged","url":null,"removed":[]}},""" +
                """{"text":"https://ph%zish.test","source":"link","level":"unchecked","host":null,""" +
                """"host_unicode":null,"registrable":null,"signals":[],"issues":["unparsable"],""" +
                """"allowed_by_user":false,"clean":{"status":"not_cleaned","url":null,"removed":[]}}],"notes":[]}"""

        /**
         * docs/formats.md, «Códigos del informe», copied row by row, plus `asks_action` (Task 10b commit 3,
         * amendment 73), which the plan names before its row lands in the table.
         */
        val ENGINE_CODES: List<Pair<String, String>> =
            listOf(
                "level" to "danger",
                "level" to "caution",
                "level" to "nomatch",
                "level" to "unchecked",
                "level" to "empty",
                "severity" to "danger",
                "severity" to "caution",
                "signals[].code" to "list_phishing",
                "signals[].code" to "list_malware",
                "signals[].code" to "scheme_dangerous",
                "signals[].code" to "scheme_unknown",
                "signals[].code" to "http",
                "signals[].code" to "ip_host",
                "signals[].code" to "userinfo",
                "signals[].code" to "port",
                "signals[].code" to "punycode",
                "signals[].code" to "mixed_script",
                "signals[].code" to "confusable_brand",
                "signals[].code" to "brand_in_domain",
                "signals[].code" to "shortener",
                "signals[].code" to "hosting",
                "signals[].code" to "user_content_host",
                "signals[].code" to "many_subdomains",
                "signals[].code" to "long_host",
                "signals[].code" to "qr_wifi_open",
                "signals[].code" to "qr_wifi_weak",
                "signals[].code" to "qr_premium_number",
                "signals[].code" to "brand_named_elsewhere",
                "signals[].code" to "brand_in_path",
                "signals[].code" to "asks_action",
                "issues[]" to "list_missing:phishing",
                "issues[]" to "list_missing:malware",
                "issues[]" to "list_missing:shorteners",
                "issues[]" to "list_missing:hosting",
                "issues[]" to "list_missing:psl",
                "issues[]" to "list_missing:brands",
                "issues[]" to "list_missing:params",
                "issues[]" to "list_unreadable:phishing",
                "issues[]" to "list_unreadable:malware",
                "issues[]" to "list_unreadable:shorteners",
                "issues[]" to "list_unreadable:hosting",
                "issues[]" to "list_unreadable:psl",
                "issues[]" to "list_unreadable:brands",
                "issues[]" to "list_unreadable:params",
                "issues[]" to "too_many_items",
                "issues[]" to "link_too_long",
                "issues[]" to "bad_host",
                "issues[]" to "unparsable",
                "issues[]" to "time_limit",
                "issues[]" to "bare_domains_not_searched",
                "issues[]" to "wifi_password_holds_address",
                "issues[]" to "text_too_long",
                "issues[]" to "report_too_large",
                "qr.kind" to "url",
                "qr.kind" to "wifi",
                "qr.kind" to "contact",
                "qr.kind" to "sms",
                "qr.kind" to "tel",
                "qr.kind" to "email",
                "qr.kind" to "geo",
                "qr.kind" to "payment",
                "qr.kind" to "text",
                "clean.status" to "cleaned",
                "clean.status" to "unchanged",
                "clean.status" to "not_cleaned",
                "clean.status" to "not_applicable",
                "source" to "link",
                "source" to "domain",
                "source" to "email",
            )
    }
}

/** The engine's own report for `Entra en phish.test-Oferta.Corre`, with `phish.test` listed, as it prints it. */
internal const val NET_REPORT_WITHOUT_CARD =
    """{"version":1,"level":"unchecked","complete":false,"issues":["unparsable"],"more":0,"qr":null,"signals":[],""" +
        """"items":[],"notes":[]}"""

/** The same for `https://tienda.test/phish.test?utm_source=x`. */
internal const val NET_REPORT_WITH_CARD =
    """{"version":1,"level":"unchecked","complete":false,"issues":["unparsable"],"more":0,"qr":null,"signals":[],""" +
        """"items":[{"text":"https://tienda.test/phish.test?utm_source=x","source":"link","level":"nomatch",""" +
        """"host":"tienda.test","host_unicode":"tienda.test","registrable":"tienda.test","signals":[],"issues":[],""" +
        """"allowed_by_user":false,"clean":{"status":"cleaned","url":"https://tienda.test/phish.test",""" +
        """"removed":["utm_source"]}}],"notes":[]}"""
