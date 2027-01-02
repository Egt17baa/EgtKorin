// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import androidx.annotation.StringRes
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckHeading
import io.github.egt17baa.egtkorin.check.CheckOutcome
import io.github.egt17baa.egtkorin.check.CheckReportParser
import io.github.egt17baa.egtkorin.check.CheckSignal
import io.github.egt17baa.egtkorin.check.CheckedLink
import io.github.egt17baa.egtkorin.check.QrInfo
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.Refusal
import io.github.egt17baa.egtkorin.check.Severity
import io.github.egt17baa.egtkorin.check.headingOf
import io.github.egt17baa.egtkorin.check.isCompleteFor
import io.github.egt17baa.egtkorin.scan.LiveQrResult

/**
 * What the check screen says for each code (Plan 5c Task 22): only the texts counsel read (Annex A of
 * docs/legal/dictamenes/2026-12-20-textos-del-comprobador.md), never a text of its own; and how it shows the
 * attacker's text.
 */
@Suppress("TooManyFunctions") // One mapping per kind of code the screen shows.
object CheckTexts {
    /**
     * «Copiar enlace limpio» beside a complete «Precaución»: counsel's ruling of Task 19, opinion of
     * 2026-12-20 §6 — `false`: next to «Precaución», «enlace limpio» can read as «the link is fine».
     */
    const val COPY_CLEAN_ON_CAUTION: Boolean = false

    /** The engine's clean status of a link whose tracking parameters were removed. */
    const val CLEANED = "cleaned"

    /** The engine's clean status of a link whose parameters could not be removed. */
    const val NOT_CLEANED = "not_cleaned"

    /**
     * Whether [link] of [outcome] offers «Copiar enlace limpio»: only a `cleaned` link whose own check is complete
     * ([isCompleteFor]) and whose heading is [CheckHeading.NO_MATCH], or a complete [CheckHeading.CAUTION] if
     * [onCaution] ([COPY_CLEAN_ON_CAUTION]). Never for «Peligro», «No se pudo comprobar del todo» or an incomplete
     * «Precaución».
     */
    fun showsCopyClean(
        outcome: CheckOutcome,
        link: CheckedLink,
        onCaution: Boolean = COPY_CLEAN_ON_CAUTION,
    ): Boolean {
        val heading = outcome.headingOf(link)
        val levelAllows = heading == CheckHeading.NO_MATCH || (onCaution && heading == CheckHeading.CAUTION)
        return link.cleanStatus == CLEANED && link.cleanUrl != null && outcome.isCompleteFor(link) && levelAllows
    }

    /** The fixed order of the signals on screen (amendment 73): the pattern is said first. */
    val SIGNAL_ORDER: List<String> =
        listOf(
            "list_phishing",
            "list_malware",
            "brand_named_elsewhere",
            "brand_in_domain",
            "confusable_brand",
            "brand_in_path",
            "asks_action",
        )

    /**
     * [signals] with those of [SIGNAL_ORDER] first, in that order; then the other known ones in the engine's order;
     * then the codes this version does not know, in the engine's order too.
     */
    fun ordered(signals: List<CheckSignal>): List<CheckSignal> {
        val rank = { s: CheckSignal ->
            when (s.code) {
                in SIGNAL_ORDER -> SIGNAL_ORDER.indexOf(s.code)
                in CheckReportParser.SIGNAL_CODES -> SIGNAL_ORDER.size
                else -> SIGNAL_ORDER.size + 1
            }
        }
        return signals.sortedBy(rank) // stable: the engine's order among equals
    }

    /**
     * [outcome]'s links with the gravest first, by the heading of each one's card: a card that says that nothing was
     * found never comes before that of the danger. In the engine's order among equals.
     */
    fun gravestFirst(outcome: CheckOutcome): List<CheckedLink> =
        outcome.links.sortedBy {
            when (outcome.headingOf(it)) {
                CheckHeading.DANGER -> 0
                CheckHeading.CAUTION, CheckHeading.CAUTION_INCOMPLETE -> 1
                CheckHeading.UNCHECKED -> 2
                CheckHeading.NO_MATCH, CheckHeading.NOTHING_FOUND -> 3
            }
        }

    /** The list kind a list signal names (`list_phishing` ⇒ `phishing`), or null for any other signal. */
    fun listKindOf(signal: CheckSignal): String? =
        when (signal.code) {
            "list_phishing" -> "phishing"
            "list_malware" -> "malware"
            else -> null
        }

    @StringRes
    fun headingText(heading: CheckHeading): Int =
        when (heading) {
            CheckHeading.DANGER -> R.string.check_level_danger
            CheckHeading.CAUTION -> R.string.check_level_caution
            CheckHeading.CAUTION_INCOMPLETE -> R.string.check_level_caution_incomplete
            CheckHeading.NO_MATCH -> R.string.check_level_no_match
            CheckHeading.UNCHECKED -> R.string.check_level_unchecked
            CheckHeading.NOTHING_FOUND -> R.string.check_level_nothing_found
        }

    @StringRes
    fun headingDetail(heading: CheckHeading): Int =
        when (heading) {
            CheckHeading.DANGER -> R.string.check_level_danger_detail
            CheckHeading.CAUTION -> R.string.check_level_caution_detail
            CheckHeading.CAUTION_INCOMPLETE -> R.string.check_level_caution_incomplete_detail
            CheckHeading.NO_MATCH -> R.string.check_level_no_match_detail
            CheckHeading.UNCHECKED -> R.string.check_level_unchecked_detail
            CheckHeading.NOTHING_FOUND -> R.string.check_level_nothing_found_detail
        }

    /** The two signals whose sentence names their `part` (`%1$s`); every other one says no part. */
    val SIGNALS_WITH_PART: Set<String> = setOf("brand_named_elsewhere", "brand_in_path")

    private val SIGNALS: Map<String, Int> =
        mapOf(
            "list_phishing" to R.string.check_signal_list_phishing,
            "list_malware" to R.string.check_signal_list_malware,
            "scheme_dangerous" to R.string.check_signal_scheme_dangerous,
            "scheme_unknown" to R.string.check_signal_scheme_unknown,
            "http" to R.string.check_signal_http,
            "ip_host" to R.string.check_signal_ip_host,
            "userinfo" to R.string.check_signal_userinfo,
            "port" to R.string.check_signal_port,
            "punycode" to R.string.check_signal_punycode,
            "mixed_script" to R.string.check_signal_mixed_script,
            "confusable_brand" to R.string.check_signal_confusable_brand,
            "brand_in_domain" to R.string.check_signal_brand_in_domain,
            "shortener" to R.string.check_signal_shortener,
            "hosting" to R.string.check_signal_hosting,
            "user_content_host" to R.string.check_signal_user_content_host,
            "many_subdomains" to R.string.check_signal_many_subdomains,
            "long_host" to R.string.check_signal_long_host,
            "qr_wifi_open" to R.string.check_signal_qr_wifi_open,
            "qr_wifi_weak" to R.string.check_signal_qr_wifi_weak,
            "qr_premium_number" to R.string.check_signal_qr_premium_number,
            "brand_named_elsewhere" to R.string.check_signal_brand_named_elsewhere,
            "brand_in_path" to R.string.check_signal_brand_in_path,
            // Always this one sentence; its part is never shown.
            "asks_action" to R.string.check_signal_asks_action,
        )

    /** A signal's sentence; a code this version has no text for gets the generic one of its severity. */
    @StringRes
    fun signalText(signal: CheckSignal): Int =
        SIGNALS[signal.code] ?: when (signal.severity) {
            Severity.DANGER -> R.string.check_signal_unknown_danger
            Severity.CAUTION -> R.string.check_signal_unknown_caution
        }

    private val ISSUES: Map<String, Int> =
        mapOf(
            "too_many_items" to R.string.check_issue_too_many_items,
            "link_too_long" to R.string.check_issue_link_too_long,
            "bad_host" to R.string.check_issue_bad_host,
            "unparsable" to R.string.check_issue_unparsable,
            "time_limit" to R.string.check_issue_time_limit,
            "bare_domains_not_searched" to R.string.check_issue_bare_domains_not_searched,
            "wifi_password_holds_address" to R.string.check_issue_wifi_password_holds_address,
            "text_too_long" to R.string.check_issue_text_too_long,
            "report_too_large" to R.string.check_issue_report_too_large,
            CheckReportParser.LISTS_OLD to R.string.check_lists_old,
            CheckReportParser.LISTS_NOT_KNOWN to R.string.check_issue_lists_not_known,
        )

    private val SLOTS: Map<String, Int> =
        mapOf(
            "phishing" to R.string.check_list_label_phishing,
            "malware" to R.string.check_list_label_malware,
            "shorteners" to R.string.check_list_label_shorteners,
            "hosting" to R.string.check_list_label_hosting,
            "psl" to R.string.check_list_label_psl,
            "brands" to R.string.check_list_label_brands,
            "params" to R.string.check_list_label_params,
        )

    /**
     * An issue's sentence: its text and, for a list's template, the list's label; unknown ⇒ the generic one. A missing
     * kind checked with the copy the phone kept ([kept], [CheckOutcome.kept]) says so (counsel's opinion on lot 5c,
     * point 9 (b)).
     */
    fun issueText(
        code: String,
        kept: Set<String> = emptySet(),
    ): Pair<Int, Int?> {
        val slot = code.substringAfter(':', "")
        val template =
            when {
                code.startsWith("list_missing:") && slot in kept -> R.string.check_issue_list_kept
                code.startsWith("list_missing:") -> R.string.check_issue_list_missing
                code.startsWith("list_unreadable:") -> R.string.check_issue_list_unreadable
                code.startsWith(CheckReportParser.LIST_INCOMPLETE) -> R.string.check_issue_list_incomplete
                else -> null
            }
        val label = SLOTS[slot]
        return when {
            template != null && label != null -> template to label
            template != null -> R.string.check_issue_unknown to null
            else -> (ISSUES[code] ?: R.string.check_issue_unknown) to null
        }
    }

    private val QR_KINDS: Map<String, Int> =
        mapOf(
            "url" to R.string.check_qr_kind_url,
            "wifi" to R.string.check_qr_kind_wifi,
            "contact" to R.string.check_qr_kind_contact,
            "sms" to R.string.check_qr_kind_sms,
            "tel" to R.string.check_qr_kind_tel,
            "email" to R.string.check_qr_kind_email,
            "geo" to R.string.check_qr_kind_geo,
            "payment" to R.string.check_qr_kind_payment,
            "text" to R.string.check_qr_kind_text,
        )

    @StringRes
    fun qrKind(kind: String): Int? = QR_KINDS[kind]

    private val QR_FIELDS: Map<String, Int> =
        mapOf(
            "ssid" to R.string.check_qr_field_ssid,
            "security" to R.string.check_qr_field_security,
            "hidden" to R.string.check_qr_field_hidden,
            "name" to R.string.check_qr_field_name,
            "tel" to R.string.check_qr_field_tel,
            "email" to R.string.check_qr_field_email,
            "url" to R.string.check_qr_field_url,
            "number" to R.string.check_qr_field_number,
            "message" to R.string.check_qr_field_message,
            "to" to R.string.check_qr_field_to,
            "subject" to R.string.check_qr_field_subject,
            "coordinates" to R.string.check_qr_field_coordinates,
            "query" to R.string.check_qr_field_query,
            "method" to R.string.check_qr_field_method,
            "recipient" to R.string.check_qr_field_recipient,
            "account" to R.string.check_qr_field_account,
        )

    /** A QR field's label; a field this version does not know is not shown (it has no read text). */
    @StringRes
    fun qrField(key: String): Int? = QR_FIELDS[key]

    /** A wifi security value that means «no password»: `nopass` or empty. */
    fun isOpenSecurity(value: String): Boolean = value.isBlank() || value.equals("nopass", ignoreCase = true)

    @StringRes
    fun refusal(why: Refusal): Int =
        when (why) {
            Refusal.TOO_LONG -> R.string.check_too_long
            Refusal.ENGINE_UNAVAILABLE -> R.string.check_refused_engine_unavailable
            Refusal.TIMED_OUT -> R.string.check_refused_timed_out
            Refusal.FAILED -> R.string.check_refused_failed
        }

    /** An image's QR that was not read (Task 21): its sentence; never a level. */
    @StringRes
    fun imageNotRead(read: QrRead): Int =
        when (read) {
            is QrRead.Text -> R.string.check_qr_unreadable

            // never shown: a text is checked
            QrRead.NoCode -> R.string.check_qr_no_code

            is QrRead.Choice, is QrRead.Several -> R.string.check_qr_several

            QrRead.Unreadable -> R.string.check_qr_unreadable

            QrRead.TooLarge -> R.string.check_qr_too_large

            QrRead.TimedOut -> R.string.check_qr_timed_out

            QrRead.Unavailable -> R.string.check_qr_unavailable

            QrRead.Busy -> R.string.check_qr_busy

            QrRead.BusyLarge -> R.string.check_qr_busy_large
        }

    /** Whether the photo tips follow an image that was not read: the code was not found or not decoded. */
    fun photoTipsFor(read: QrRead): Boolean = read in PHOTO_TIPS

    private val PHOTO_TIPS: Set<QrRead> = setOf(QrRead.NoCode, QrRead.Unreadable, QrRead.TimedOut)

    /** A live scan that gave no text (Task 21b): its sentence; never a level, never «Sin coincidencias». */
    @StringRes
    fun liveNotRead(result: LiveQrResult): Int =
        when (result) {
            is LiveQrResult.Text -> R.string.check_qr_not_read

            // never shown: a text is checked
            LiveQrResult.Cancelled -> R.string.check_qr_not_read

            LiveQrResult.NoPermission -> R.string.check_qr_no_camera_permission

            // No camera at all too: it says why, and offers the image.
            LiveQrResult.NoCamera, LiveQrResult.CameraError -> R.string.check_qr_camera_failed

            LiveQrResult.TooLarge -> R.string.check_qr_too_large
        }

    /**
     * Whether the raw content read from a QR is shown: only when the engine said what it is ([qr] is not null), it is
     * no wifi and the engine redacted nothing (`qr.redacted`, docs/formats.md, «Informe»). The screen never decides on
     * its own whether a content holds a wifi password: the `WIFI` marker is the engine's (review of Task 22, C-1).
     */
    fun showsRawContent(qr: QrInfo?): Boolean = qr != null && qr.kind != "wifi" && !qr.redacted

    /**
     * The attacker's [text] as the screen shows it (docs/formats.md, «Texto del atacante»): every control, format
     * (bidi controls, invisible characters) and line or paragraph separator written as `U+XXXX`, a line break kept
     * only if [keepLines], and the whole isolated in bidi (`U+2068 … U+2069`). Never a link, never markup.
     */
    fun untrusted(
        text: String,
        keepLines: Boolean = false,
    ): String =
        buildString {
            append(FSI)
            for (c in text) {
                when {
                    keepLines && c == '\n' -> append(c)
                    isHidden(c) -> append("U+%04X".format(c.code))
                    else -> append(c)
                }
            }
            append(PDI)
        }

    private fun isHidden(c: Char): Boolean {
        val type = Character.getType(c).toByte()
        return type == Character.CONTROL ||
            type == Character.FORMAT ||
            type == Character.LINE_SEPARATOR ||
            type == Character.PARAGRAPH_SEPARATOR
    }

    private const val FSI = '\u2068'
    private const val PDI = '\u2069'
}
