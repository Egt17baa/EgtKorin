// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import io.github.egt17baa.egtkorin.text.DisplayText
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/** One thing that was read for the report, or that could not be: the report says which. */
sealed interface Read<out V> {
    data class Value<V>(
        val value: V,
    ) : Read<V>

    data object Failed : Read<Nothing>
}

/** One APK file of the app: `base.apk` or `split_….apk`, without its path, and its SHA-256 in lowercase hex. */
data class ReportFileHash(
    val fileName: String,
    val sha256: Read<String>,
)

/** The list that has the app: the names of its sources and its date, both from the signed manifest. */
data class ReportList(
    val sources: List<String>,
    val listAtUnix: Long?,
)

/**
 * All that a report says, and nothing else: there is no field for an account, a phone number, an identifier of the
 * phone, the holder of a certificate or another app than the one that installed this one.
 */
data class ReportData(
    /** As the app gives it: [reportText] makes one line of it. */
    val label: Read<String>,
    val packageName: String,
    val version: Read<String>,
    val files: Read<List<ReportFileHash>>,
    /** The SHA-256 of each certificate, lowercase hex. */
    val certificates: Read<List<String>>,
    val firstInstall: Read<Long>,
    val lastUpdate: Read<Long>,
    /** The package that installed it; a value of null: Android names none. */
    val installer: Read<String?>,
    val granted: Read<List<String>>,
    /** What is on now. What could not be known is in [activeUnread], and takes nothing from here. */
    val active: Read<List<String>>,
    /** The sentences of the app's own page about its level; empty: not known. */
    val levelLines: List<String>,
    val reasons: List<String>,
    /** Null: no list has it. */
    val list: ReportList?,
    val phoneModel: String,
    val androidVersion: String,
    val appVersion: String,
    val madeAtMs: Long,
    val activeUnread: List<String> = emptyList(),
)

/**
 * Every fixed text of a report, in the language of the person. [ReportLine.HEAD] takes the version of EgtKorin (`%1$s`)
 * and the date and time (`%2$s`); [ReportLine.LIST], the sources (`%1$s`). The others are taken as they are.
 */
class ReportWords(
    val texts: Map<ReportLine, String>,
) {
    init {
        require(texts.keys.containsAll(ReportLine.entries)) { "a text of the report is missing" }
    }
}

/** The lines of a report, in their order; [NOT_READ] is what is said in the place of a value. */
enum class ReportLine {
    HEAD,
    NAME,
    PACKAGE,
    VERSION,
    FILE,
    CERTIFICATE,
    INSTALLED,
    UPDATED,
    INSTALLER,
    GRANTED,
    ACTIVE,
    LEVEL,
    REASONS,
    LIST,
    PHONE,
    SHARE_WARNING,
    NOT_READ,
}

/** The report as text, lines ended in `\n`, to be saved as UTF-8. Dates are of [zone], with its offset. */
fun reportText(
    data: ReportData,
    words: ReportWords,
    zone: ZoneId = ZoneId.systemDefault(),
): String = Report(words, zone).of(data)

@Suppress("TooManyFunctions") // One per kind of line, and how each value is written.
private class Report(
    private val words: ReportWords,
    zone: ZoneId,
) {
    private val dateTime = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss xxx", Locale.ROOT).withZone(zone)
    private val notRead = words.texts.getValue(ReportLine.NOT_READ)
    private val lines = mutableListOf<String>()

    fun of(data: ReportData): String {
        lines += filled(ReportLine.HEAD, clean(data.appVersion), date(data.madeAtMs))
        lines += ""
        facts(data)
        val levels = data.levelLines
        many(ReportLine.LEVEL, if (levels.isEmpty()) Read.Failed else Read.Value(levels))
        val unknown = levels.isEmpty() && data.reasons.isEmpty()
        many(ReportLine.REASONS, if (unknown) Read.Failed else Read.Value(data.reasons))
        data.list?.let { lines += filled(ReportLine.LIST, listed(it)) }
        line(ReportLine.PHONE, clean(data.phoneModel) + ", Android " + clean(data.androidVersion))
        lines += ""
        lines += words.texts.getValue(ReportLine.SHARE_WARNING)
        return lines.joinToString("") { it + "\n" }
    }

    private fun facts(data: ReportData) {
        line(ReportLine.NAME, data.label.said { clean(it, LABEL_MAX) })
        line(ReportLine.PACKAGE, clean(data.packageName))
        line(ReportLine.VERSION, data.version.said { clean(it) })
        many(ReportLine.FILE, data.files) { clean(it.fileName.substringAfterLast('/')) + " " + it.sha256.said(::hash) }
        many(ReportLine.CERTIFICATE, data.certificates, ::hash)
        line(ReportLine.INSTALLED, data.firstInstall.said(::date))
        line(ReportLine.UPDATED, data.lastUpdate.said(::date))
        line(ReportLine.INSTALLER, data.installer.said { it?.let(::clean) ?: NONE })
        many(ReportLine.GRANTED, data.granted)
        // Those that are on, and those not known: «none» or «not read» only when neither names one.
        val on = (data.active as? Read.Value)?.value.orEmpty()
        if (on.isNotEmpty() || data.activeUnread.isEmpty()) many(ReportLine.ACTIVE, data.active)
        data.activeUnread.forEach { line(ReportLine.ACTIVE, clean(it) + " " + notRead) }
    }

    private fun line(
        what: ReportLine,
        value: String,
    ) {
        lines += words.texts.getValue(what) + ": " + value
    }

    /** A line for each value, with its label on every one; one line too when there is none, or it was not read. */
    private fun <T> many(
        what: ReportLine,
        values: Read<List<T>>,
        say: (T) -> String = { clean(it.toString()) },
    ) = when (values) {
        is Read.Failed -> {
            line(what, notRead)
        }

        is Read.Value -> {
            values.value
                .map(say)
                .ifEmpty { listOf(NONE) }
                .forEach { line(what, it) }
        }
    }

    private fun <T> Read<T>.said(say: (T) -> String): String =
        when (this) {
            is Read.Failed -> notRead
            is Read.Value -> say(value)
        }

    /** A fixed text with its values, all put at once: one that looks like a place for another is left as it is. */
    private fun filled(
        what: ReportLine,
        vararg values: String,
    ): String =
        PLACE.replace(words.texts.getValue(what)) { m ->
            values.getOrElse(m.groupValues[1].toInt() - 1) { m.value }
        }

    private fun listed(list: ReportList): String {
        val sources = list.sources.joinToString(", ", transform = ::clean).ifEmpty { notRead }
        val day = list.listAtUnix?.let { Instant.ofEpochSecond(it).atOffset(ZoneOffset.UTC).toLocalDate() }
        return if (day == null) sources else "$sources ($day)"
    }

    private fun date(ms: Long): String = dateTime.format(Instant.ofEpochMilli(ms))

    /** Only a SHA-256: whatever else is in its place (the holder of a certificate) is not written. */
    private fun hash(text: String): String = if (SHA_256.matches(text)) text else notRead

    private fun clean(text: String): String = clean(text, VALUE_MAX)

    /** One line, without direction marks: a value cannot pass for a line of the report. */
    private fun clean(
        text: String,
        max: Int,
    ): String = DisplayText.clean(text, NONE, max)

    private companion object {
        /** Read, and there is none. */
        const val NONE = "—"

        const val LABEL_MAX = 120

        /** More than a package's name can have, and than a sentence of the app's page has. */
        const val VALUE_MAX = 1000

        val PLACE = Regex("%(\\d)\\\$s")
        val SHA_256 = Regex("[0-9a-f]{64}")
    }
}
