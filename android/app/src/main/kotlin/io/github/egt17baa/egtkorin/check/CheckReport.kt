// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.ui.ListsAgeState

/** The level of a check or of one link (spec §4; docs/formats.md, «Niveles»). The screen shows [CheckHeading]. */
enum class CheckLevel { DANGER, CAUTION, NO_MATCH, UNCHECKED, NOTHING_FOUND }

/** How serious one signal is: «Peligro» (only a list) or «Precaución». */
enum class Severity { DANGER, CAUTION }

/**
 * One signal of a link or of the QR: its engine [code] (kept even when this version has no text for it, which then
 * gets the generic text of its [severity]) and [part], the untrusted fragment it is about (at most 256 bytes).
 */
data class CheckSignal(
    val code: String,
    val severity: Severity,
    val part: String,
)

/**
 * One link or domain as the engine checked it. Every text field is untrusted (the attacker's text): the screen shows
 * it escaped and bidi-isolated, never as a link.
 */
data class CheckedLink(
    val text: String,
    val level: CheckLevel,
    val hostAscii: String?,
    val hostUnicode: String?,
    val registrable: String?,
    val signals: List<CheckSignal>,
    val issues: List<String>,
    val allowedByUser: Boolean,
    val cleanUrl: String?,
    val cleanRemoved: List<String>,
    val cleanStatus: String,
)

/**
 * What a QR code holds: its [kind] and its [fields], each with every value in the order the code gave them
 * (amendment 71), and the QR's own [signals] (`qr_wifi_open`, `qr_wifi_weak`, `qr_premium_number`; review of Task 10,
 * concern 1). A Wi-Fi password is never there. [redacted] is the engine's word that the raw content may hold one it
 * left out (docs/formats.md, «Informe», `qr.redacted`): then the raw content is never shown (review of Task 22, C-1).
 */
data class QrInfo(
    val kind: String,
    val fields: Map<String, List<String>>,
    val signals: List<CheckSignal> = emptyList(),
    val redacted: Boolean,
)

/**
 * A check as the app shows it. [complete] is true only if [issues] and every link's issues are empty. [notes] are the
 * engine's known notes (`no_list:malware`, amendment 66): they say something, never lower anything.
 */
data class CheckOutcome(
    val level: CheckLevel,
    val complete: Boolean,
    val issues: List<String>,
    val more: Int,
    val links: List<CheckedLink>,
    val qr: QrInfo?,
    val notes: List<String>,
    /** What the text itself says, apart from its links (a premium-rate number to call): any of them is a caution. */
    val signals: List<CheckSignal>,
    /**
     * The withheld kinds whose `list_missing` part was checked with the copy the phone kept (FP-7; counsel's opinion
     * on lot 5c, point 9 (b)): sent, and not `list_unreadable` in the engine's report. Their line is
     * `check_issue_list_kept`; their code stays in [issues] all the same.
     */
    val kept: Set<String> = emptySet(),
)

/** What a check gave: an [Outcome][Done], or why it could not run. */
sealed interface CheckResult {
    /**
     * A check's [outcome] and the [lists] it was checked with (null: none installed then). A «Peligro» names the
     * sources and date of [lists] only through [listsForSources] (review I-2), never of whatever is installed when it
     * is shown.
     */
    data class Done(
        val outcome: CheckOutcome,
        val lists: ActiveLists?,
    ) : CheckResult

    data class Refused(
        val why: Refusal,
    ) : CheckResult
}

/**
 * The generation whose manifest sources and date a sentence about this check may name (`listSourcesLine`,
 * `manifestSources`): [CheckResult.Done.lists] only while [installed] is that very generation (the same
 * `generated_at` and the same files), the rule of `HashSources.forMatchAt` (review M-4). Null when another generation
 * has been installed since, none is, or the check had none: the sentence then takes its form without sources
 * (`_no_sources`). Never the sources of a list the check did not use.
 */
fun CheckResult.Done.listsForSources(installed: ActiveLists?): ActiveLists? {
    val checked = lists ?: return null
    val sameDate = installed != null && checked.generatedAtUnix == installed.generatedAtUnix
    val same = sameDate && checked.files == installed?.files && checked.kept == installed?.kept
    return checked.takeIf { same }
}

/** Why a check did not run: never a result, never «Sin coincidencias». */
enum class Refusal { TOO_LONG, ENGINE_UNAVAILABLE, TIMED_OUT, FAILED }

/** What the screen writes as a heading (Task 22 shows only this, never [CheckLevel]). */
enum class CheckHeading { DANGER, CAUTION, CAUTION_INCOMPLETE, NO_MATCH, UNCHECKED, NOTHING_FOUND }

/** The result's heading: «Precaución» of an incomplete check says so; «Peligro» stays «Peligro». */
fun CheckOutcome.heading(): CheckHeading = headingFor(level, complete)

/** [link]'s heading, by its own issues and the result's. */
fun CheckOutcome.headingOf(link: CheckedLink): CheckHeading = headingFor(link.level, isCompleteFor(link))

/** Nothing is missing for [link]: neither the result's [CheckOutcome.issues] nor its own. */
fun CheckOutcome.isCompleteFor(link: CheckedLink): Boolean = issues.isEmpty() && link.issues.isEmpty()

private fun headingFor(
    level: CheckLevel,
    complete: Boolean,
): CheckHeading =
    when (level) {
        CheckLevel.DANGER -> CheckHeading.DANGER
        CheckLevel.CAUTION -> if (complete) CheckHeading.CAUTION else CheckHeading.CAUTION_INCOMPLETE
        CheckLevel.NO_MATCH -> if (complete) CheckHeading.NO_MATCH else CheckHeading.UNCHECKED
        CheckLevel.NOTHING_FOUND -> if (complete) CheckHeading.NOTHING_FOUND else CheckHeading.UNCHECKED
        CheckLevel.UNCHECKED -> CheckHeading.UNCHECKED
    }

/**
 * Reads the engine's report (docs/formats.md, «Informe») and never trusts it (Invariant 1). A report that does not
 * read (not JSON, a key, a type or a signal of the text itself out of its schema) is [CheckLevel.UNCHECKED] with
 * [REPORT_UNREADABLE], and nothing else but [LISTS_OLD] if it is due. A code this version does not know never lowers
 * anything: an unknown level counts as [CheckLevel.UNCHECKED], and an unknown severity, source, QR kind, clean status
 * or note adds [REPORT_UNREADABLE] where it is (the link, or the result), so a «Peligro» elsewhere stays; an unknown
 * signal code is kept with its severity; an unknown issue is an issue. The level is never lower than what the signals
 * and issues show, so an engine that said «nomatch» next to a signal or an issue is not believed. Lists whose age is
 * not [ListsAgeState.CURRENT] add [LISTS_OLD], which takes «Sin coincidencias» away (never «Peligro» or «Precaución»);
 * a result kept on the screen gets it later through [aged], by the same rule.
 */
object CheckReportParser {
    /** Kotlin's own issue: the report could not be read, or said something this version does not know. */
    const val REPORT_UNREADABLE = "report_unreadable"

    /** Kotlin's own issue: the lists the check used are not [ListsAgeState.CURRENT] now. */
    const val LISTS_OLD = "lists_old"

    /** Kotlin's own issue, before its kind: that list came out incomplete, and the check used what it has. */
    const val LIST_INCOMPLETE = "list_incomplete:"

    /** Kotlin's own issue: whether the lists of the check came out incomplete is not known. */
    const val LISTS_NOT_KNOWN = "lists_not_known_whole"

    /** The known note of amendment 66: the installed manifest names no `malware` list. */
    const val NO_LIST_MALWARE = "no_list:malware"

    internal val LEVELS: Map<String, CheckLevel> =
        mapOf(
            "danger" to CheckLevel.DANGER,
            "caution" to CheckLevel.CAUTION,
            "nomatch" to CheckLevel.NO_MATCH,
            "unchecked" to CheckLevel.UNCHECKED,
            "empty" to CheckLevel.NOTHING_FOUND,
        )
    internal val SEVERITIES: Map<String, Severity> = mapOf("danger" to Severity.DANGER, "caution" to Severity.CAUTION)

    // The codes of docs/formats.md, «Códigos del informe» (every_engine_code_has_a_kotlin_mapping).
    val LEVEL_CODES: Set<String> = LEVELS.keys
    val SEVERITY_CODES: Set<String> = SEVERITIES.keys
    val SIGNAL_CODES: Set<String> =
        setOf(
            "list_phishing",
            "list_malware",
            "scheme_dangerous",
            "scheme_unknown",
            "http",
            "ip_host",
            "userinfo",
            "port",
            "punycode",
            "mixed_script",
            "confusable_brand",
            "brand_in_domain",
            "shortener",
            "hosting",
            "user_content_host",
            "many_subdomains",
            "long_host",
            "qr_wifi_open",
            "qr_wifi_weak",
            "qr_premium_number",
            "brand_named_elsewhere",
            "brand_in_path",
            "asks_action",
        )
    private val SLOTS = listOf("phishing", "malware", "shorteners", "hosting", "psl", "brands", "params")
    val ISSUE_CODES: Set<String> =
        SLOTS.map { "list_missing:$it" }.toSet() + SLOTS.map { "list_unreadable:$it" } +
            setOf(
                "too_many_items",
                "link_too_long",
                "bad_host",
                "unparsable",
                "time_limit",
                "bare_domains_not_searched",
                "wifi_password_holds_address",
                "text_too_long",
                "report_too_large",
            )
    val QR_KINDS: Set<String> = setOf("url", "wifi", "contact", "sms", "tel", "email", "geo", "payment", "text")
    val CLEAN_STATUSES: Set<String> = setOf("cleaned", "unchanged", "not_cleaned", "not_applicable")
    val SOURCES: Set<String> = setOf("link", "domain", "email")
    internal val NOTES: Set<String> = setOf(NO_LIST_MALWARE)

    /** From the least to the most serious: a result only ever moves up this order. */
    private val ORDER =
        listOf(
            CheckLevel.NOTHING_FOUND,
            CheckLevel.NO_MATCH,
            CheckLevel.UNCHECKED,
            CheckLevel.CAUTION,
            CheckLevel.DANGER,
        )

    private val UNREADABLE =
        CheckOutcome(
            CheckLevel.UNCHECKED,
            false,
            listOf(REPORT_UNREADABLE),
            0,
            emptyList(),
            null,
            emptyList(),
            emptyList(),
        )

    /** [json] read with the lists' [age] at the moment it is shown. */
    fun parse(
        json: String,
        age: ListsAgeState,
    ): CheckOutcome = parse(json, age, emptyList())

    /**
     * [parse], with [missing]: issues the app knows of the check it ran (the lists it did not send), added unless the
     * report already has them, so that an engine that forgot one is never «Sin coincidencias».
     */
    internal fun parse(
        json: String,
        age: ListsAgeState,
        missing: List<String>,
    ): CheckOutcome {
        val raw = ReportReader.read(json) ?: return aged(UNREADABLE, age)
        return raised(raw, globalIssues(raw, age, missing))
    }

    /**
     * [outcome], read before, now that the lists it was checked with have [age]: not [ListsAgeState.CURRENT], it gets
     * [LISTS_OLD] and its levels go up as [parse] raises them. It only goes up: nothing here takes a doubt away.
     */
    fun aged(
        outcome: CheckOutcome,
        age: ListsAgeState,
    ): CheckOutcome {
        if (age == ListsAgeState.CURRENT) return outcome
        return raised(outcome, (outcome.issues + LISTS_OLD).distinct())
    }

    /** [read] with the result's issues [global]: each level raised to what the signals and the issues show. */
    private fun raised(
        read: CheckOutcome,
        global: List<String>,
    ): CheckOutcome {
        val links = read.links.map { it.copy(level = floor(it.level, it.signals, it.issues + global)) }
        val complete = read.complete && global.isEmpty() && links.all { it.issues.isEmpty() }
        val signals = read.signals + links.flatMap { it.signals } + read.qr?.signals.orEmpty()
        val shown = floor(read.level, signals, global + links.flatMap { it.issues })
        val level = consistent(links.fold(shown) { l, link -> worse(l, link.level) }, links.isNotEmpty(), complete)
        return read.copy(level = level, complete = complete, issues = global, links = links)
    }

    /**
     * The report's issues, the app's [missing] ones it lacks, `too_many_items` for `more`, and [LISTS_OLD]. With
     * `report_too_large`, `more` counts cards of links that were checked: the engine names the unchecked ones. A report
     * that says `complete: false` and yet names no issue anywhere is not understood (review I-1): it gets
     * [REPORT_UNREADABLE], so that no link of it is complete or «Sin coincidencias» either.
     */
    private fun globalIssues(
        raw: CheckOutcome,
        age: ListsAgeState,
        missing: List<String>,
    ): List<String> {
        val seen = raw.issues + raw.links.flatMap { it.issues }
        val issues = raw.issues + missing.filter { it !in seen }
        val more = listOf("too_many_items").takeIf { raw.more > 0 && "report_too_large" !in raw.issues }.orEmpty()
        val old = listOf(LISTS_OLD).takeIf { age != ListsAgeState.CURRENT }.orEmpty()
        val global = (issues + more + old).distinct()
        val silent = !raw.complete && global.isEmpty() && seen.isEmpty()
        return if (silent) listOf(REPORT_UNREADABLE) else global
    }

    /** «Sin coincidencias» only for a complete check of at least one link; «Nada que comprobar» only with none. */
    private fun consistent(
        level: CheckLevel,
        hasLinks: Boolean,
        complete: Boolean,
    ): CheckLevel =
        when {
            level == CheckLevel.NO_MATCH && (!hasLinks || !complete) -> CheckLevel.UNCHECKED
            level == CheckLevel.NOTHING_FOUND && (hasLinks || !complete) -> CheckLevel.UNCHECKED
            else -> level
        }

    private fun worse(
        a: CheckLevel,
        b: CheckLevel,
    ): CheckLevel = if (ORDER.indexOf(b) > ORDER.indexOf(a)) b else a

    /** [reported], raised to what [signals] and [issues] show (the engine's `level_of`), never lowered. */
    private fun floor(
        reported: CheckLevel,
        signals: List<CheckSignal>,
        issues: List<String>,
    ): CheckLevel {
        val shown =
            when {
                signals.any { it.severity == Severity.DANGER } -> CheckLevel.DANGER
                signals.isNotEmpty() -> CheckLevel.CAUTION
                issues.isNotEmpty() -> CheckLevel.UNCHECKED
                else -> CheckLevel.NOTHING_FOUND
            }
        return worse(reported, shown)
    }
}

/**
 * The strict reading of the report's JSON for [CheckReportParser], as the engine wrote it (nothing raised yet): null
 * if it does not read (not JSON, over 256 KiB, a key or a type out of its schema). An unknown level is
 * [CheckLevel.UNCHECKED]; an unknown severity, source, QR kind, clean status or note adds
 * [CheckReportParser.REPORT_UNREADABLE] where it is.
 */
@Suppress("TooManyFunctions") // One small reader per part of the report.
private object ReportReader {
    /** The engine's report is at most 256 KiB (`MAX_REPORT_BYTES`); a UTF-16 length never exceeds the UTF-8 one. */
    private const val MAX_REPORT_CHARS = 256 * 1024

    private val REPORT_KEYS = setOf("version", "level", "complete", "issues", "more", "qr", "signals", "items")

    /** What the engine says of a text itself, and how many times at most. */
    private val TEXT_SIGNALS = setOf("qr_premium_number")
    private const val MAX_TEXT_SIGNALS = 32
    private val ITEM_KEYS =
        setOf(
            "text",
            "source",
            "level",
            "host",
            "host_unicode",
            "registrable",
            "signals",
            "issues",
            "allowed_by_user",
            "clean",
        )

    fun read(json: String): CheckOutcome? =
        try {
            if (json.length > MAX_REPORT_CHARS) bad("report too large")
            report(obj(MiniJson.parse(json)))
        } catch (_: JsonException) {
            null
        }

    private fun bad(what: String): Nothing = throw JsonException(what)

    private fun report(o: Map<String, Any?>): CheckOutcome {
        if (o.keys - "notes" != REPORT_KEYS) bad("report keys")
        if (o["version"] != 1L) bad("version")
        val more = o["more"] as? Long ?: bad("more")
        if (more !in 0..Int.MAX_VALUE) bad("more")
        val notes = if ("notes" in o) strings(o["notes"]) else emptyList()
        val level = CheckReportParser.LEVELS[string(o["level"])]
        val qr = o["qr"]?.let(::qr)
        val doubtful = level == null || qr?.second == true || notes.any { it !in CheckReportParser.NOTES }
        val issues = strings(o["issues"])
        return CheckOutcome(
            level = level ?: CheckLevel.UNCHECKED,
            complete = o["complete"] as? Boolean ?: bad("complete"),
            issues = if (doubtful) issues + CheckReportParser.REPORT_UNREADABLE else issues,
            more = more.toInt(),
            links = list(o["items"]).map(::link),
            qr = qr?.first,
            notes = notes.filter { it in CheckReportParser.NOTES }.distinct(),
            signals = textSignals(o["signals"]),
        )
    }

    /** The text's own signals: one that this version does not know makes a report that it cannot read. */
    private fun textSignals(value: Any?): List<CheckSignal> {
        val signals = list(value)
        if (signals.size > MAX_TEXT_SIGNALS) bad("text signals")
        return signals.map { one -> signal(one)?.takeIf { it.code in TEXT_SIGNALS } ?: bad("text signal") }
    }

    private fun link(value: Any?): CheckedLink {
        val o = obj(value)
        if (o.keys != ITEM_KEYS) bad("item keys")
        val clean = obj(o["clean"])
        if (clean.keys != setOf("status", "url", "removed")) bad("clean keys")
        val status = string(clean["status"])
        val level = CheckReportParser.LEVELS[string(o["level"])]
        val signals = list(o["signals"]).map(::signal)
        val source = string(o["source"])
        val doubtful =
            level == null || source !in CheckReportParser.SOURCES || status !in CheckReportParser.CLEAN_STATUSES ||
                signals.any { it == null }
        val issues = strings(o["issues"])
        return CheckedLink(
            text = string(o["text"]),
            level = level ?: CheckLevel.UNCHECKED,
            hostAscii = o["host"]?.let(::string),
            hostUnicode = o["host_unicode"]?.let(::string),
            registrable = o["registrable"]?.let(::string),
            signals = signals.filterNotNull(),
            issues = if (doubtful) issues + CheckReportParser.REPORT_UNREADABLE else issues,
            allowedByUser = o["allowed_by_user"] as? Boolean ?: bad("allowed_by_user"),
            cleanUrl = clean["url"]?.let(::string),
            cleanRemoved = strings(clean["removed"]),
            cleanStatus = status,
        )
    }

    /** The QR, and whether something of it was not understood (its kind, a signal's severity). */
    private fun qr(value: Any?): Pair<QrInfo, Boolean> {
        val o = obj(value)
        if (o.keys != setOf("kind", "fields", "signals", "redacted")) bad("qr keys")
        val kind = string(o["kind"])
        val fields = obj(o["fields"]).mapValues { strings(it.value) }
        val signals = list(o["signals"]).map(::signal)
        val redacted = o["redacted"] as? Boolean ?: bad("redacted")
        val understood = kind in CheckReportParser.QR_KINDS && null !in signals
        return QrInfo(kind, fields, signals.filterNotNull(), redacted) to !understood
    }

    /** A signal, or null if its severity is unknown (its link or QR is then not understood: never lower). */
    private fun signal(value: Any?): CheckSignal? {
        val o = obj(value)
        if (o.keys != setOf("code", "severity", "part")) bad("signal keys")
        val code = string(o["code"])
        val part = string(o["part"])
        return CheckReportParser.SEVERITIES[string(o["severity"])]?.let { CheckSignal(code, it, part) }
    }

    @Suppress("UNCHECKED_CAST") // MiniJson gives objects as Map<String, Any?>.
    private fun obj(value: Any?): Map<String, Any?> = value as? Map<String, Any?> ?: bad("object expected")

    private fun list(value: Any?): List<Any?> = value as? List<Any?> ?: bad("array expected")

    private fun string(value: Any?): String = value as? String ?: bad("string expected")

    private fun strings(value: Any?): List<String> = list(value).map(::string)
}
