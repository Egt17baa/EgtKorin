// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.Manifest
import android.app.role.RoleManager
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

/**
 * One source of a list that has the app: its name, its licence (null: not read) and the date of the list (null: not
 * known), all from the signed manifest.
 */
data class ReportList(
    val source: String,
    val licence: String?,
    val listAtUnix: Long?,
)

/** The special accesses that a report looks at, all of them, by Android's own name for each. */
enum class ReportAccess(
    val technical: String,
) {
    ACCESSIBILITY(Manifest.permission.BIND_ACCESSIBILITY_SERVICE),
    DEVICE_ADMIN(Manifest.permission.BIND_DEVICE_ADMIN),
    NOTIFICATIONS(Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE),
    OVERLAY(Manifest.permission.SYSTEM_ALERT_WINDOW),
    SMS_APP(RoleManager.ROLE_SMS),
    KEYBOARD(Manifest.permission.BIND_INPUT_METHOD),
    AUTOFILL(Manifest.permission.BIND_AUTOFILL_SERVICE),
}

/** The stored analysis that a level comes from: which install of the app it looked at, as its row says, and when. */
data class ReportAnalysis(
    val versionCode: Long,
    /** Null: the row does not say. */
    val firstInstall: Long?,
    val lastUpdate: Long,
    val atMs: Long,
)

/**
 * All that a report says, and nothing else: there is no field for an account, a phone number, an identifier of the
 * phone or the holder of a certificate. Another app may be named all the same: the one that installed this one, or one
 * that defined a permission that this one has, with the name that it chose.
 */
data class ReportData(
    /** As the app gives it: [reportText] makes one line of it. */
    val label: Read<String>,
    val packageName: String,
    val versionCode: Read<Long>,
    /** A value of null: the app has none. */
    val versionName: Read<String?>,
    val files: Read<List<ReportFileHash>>,
    /** The SHA-256 of the oldest certificate of its signer, or of each of its signers; lowercase hex. */
    val certificates: Read<List<String>>,
    val firstInstall: Read<Long>,
    val lastUpdate: Read<Long>,
    /** The package that installed it; a value of null: Android names none. */
    val installer: Read<String?>,
    /** False: EgtKorin could not confirm that it was [installer]. */
    val installerConfirmed: Boolean,
    /** Those of dangerous protection. What Android did not say is in [grantedUnread]. */
    val granted: Read<List<String>>,
    /** Granted, and Android did not say of which protection. */
    val grantedUnread: List<String>,
    /** What is on now. What could not be known is in [activeUnread], and takes nothing from here. */
    val active: Read<List<ReportAccess>>,
    val activeUnread: List<ReportAccess>,
    /** It has a VPN service, on or not. */
    val declaresVpn: Read<Boolean>,
    /** The analysis that [level], [reasons] and [lists] come from; without it none of the three is written. */
    val analysedAt: Read<ReportAnalysis>,
    /** The sentences of the app's own page about its level; an empty list: analysed, and it has none. */
    val level: Read<List<String>>,
    /** An empty list: there is none, and no line says so. */
    val reasons: Read<List<String>>,
    /** Each source whose list has it; empty: none has. */
    val lists: List<ReportList>,
    /** An analysis of before, or the one made for this report, found it in a list. Said only when no level is given. */
    val earlierMatch: Boolean = false,
    /** The one of [analysedAt] does not say so, and another one found it in a list: said after the level. */
    val earlierMatchBeside: Boolean = false,
    val phoneModel: String,
    val androidVersion: String,
    val appVersion: String,
    val madeAtMs: Long,
)

/**
 * Every fixed text of a report, in the language of the person: [texts], and in [accesses] the name in words of each
 * access, the same that [ReportLine.ACTIVE_SCOPE] gives it. Three have places for values, and are refused without them:
 * [ReportLine.HEAD] (the version of EgtKorin, and the date and time), [ReportLine.LEVEL] (the date and time of the
 * analysis) and [ReportLine.LIST] (the source, its licence and the date of the list).
 */
class ReportWords(
    val texts: Map<ReportLine, String>,
    val accesses: Map<ReportAccess, String>,
) {
    init {
        require(texts.keys.containsAll(ReportLine.entries)) { "a text of the report is missing" }
        require(accesses.keys.containsAll(ReportAccess.entries)) { "the name of an access is missing" }
        for ((line, places) in PLACES) {
            require((1..places).all { "%$it\$s" in texts.getValue(line) }) { "a place is missing in $line" }
        }
    }

    private companion object {
        /** How many places each has: `%1$s`, `%2$s`... */
        val PLACES = mapOf(ReportLine.HEAD to 2, ReportLine.LEVEL to 1, ReportLine.LIST to 3)
    }
}

/** The fixed texts of a report, in the order of its lines. */
enum class ReportLine {
    HEAD,

    /** What the quotation marks mean. */
    HEAD_QUOTES,
    NAME,
    PACKAGE,
    VERSION,
    FILE,
    CERTIFICATE,
    INSTALLED,
    UPDATED,
    INSTALLER,

    /** The label in the place of [INSTALLER] for one that EgtKorin could not confirm. */
    INSTALLER_UNCONFIRMED,

    /** Which permissions are listed: a sentence, once, before them. */
    GRANTED_SCOPE,
    GRANTED,

    /** Behind the name of a permission that is granted and of which nobody could say whether it is dangerous. */
    GRANTED_CLASS_UNKNOWN,

    /** Which accesses are looked at: a sentence, once, before them. */
    ACTIVE_SCOPE,
    ACTIVE,

    /** A sentence, when it declares one. */
    DECLARES_VPN,

    /** The sentence in its place when it was looked at and it declares none. */
    NO_VPN,

    /** The sentence in its place when it is not known. */
    VPN_NOT_READ,
    LEVEL,

    /** The sentence in the place of level, reasons and lists without an analysis of now and of this install. */
    LEVEL_NOT_GIVEN,

    /** After it, or after what is given, when an earlier analysis did find the app in a list that it does not say. */
    EARLIER_MATCH,
    REASONS,
    LIST,
    PHONE,
    SHARE_WARNING,

    // In the place of a value, or behind it. Never between quotation marks: those are for what EgtKorin did not write.

    /** Read, and Android gives none. */
    NONE,

    /** The same of who installed it. */
    INSTALLER_NONE,
    NOT_READ,

    /** Behind a value that characters were taken out of. */
    NAME_CHANGED,

    /** Analysed, and without a level. */
    LEVEL_NONE,

    /** In the place of the date of a list. */
    LIST_DATE_UNKNOWN,
}

/**
 * Whether [analysis] was of the very install that [data] says: the same version, first install and last update. False
 * when one of them is not known.
 */
fun sameVersion(
    analysis: ReportAnalysis,
    data: ReportData,
): Boolean =
    data.versionCode == Read.Value(analysis.versionCode) &&
        data.firstInstall == Read.Value(analysis.firstInstall) &&
        data.lastUpdate == Read.Value(analysis.lastUpdate)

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
    private val none = words.texts.getValue(ReportLine.NONE)
    private val lines = mutableListOf<String>()

    fun of(data: ReportData): String {
        lines += filled(ReportLine.HEAD, plain(data.appVersion), date(data.madeAtMs) ?: notRead)
        sentence(ReportLine.HEAD_QUOTES)
        lines += ""
        facts(data)
        permissions(data)
        accesses(data)
        analysis(data)
        line(ReportLine.PHONE, plain(data.phoneModel) + ", Android " + plain(data.androidVersion))
        lines += ""
        sentence(ReportLine.SHARE_WARNING)
        return lines.joinToString("") { it + "\n" }
    }

    private fun facts(data: ReportData) {
        line(ReportLine.NAME, data.label.said { quoted(it, NAME_MAX) })
        line(ReportLine.PACKAGE, quoted(data.packageName))
        line(ReportLine.VERSION, version(data))
        many(ReportLine.FILE, data.files) { file ->
            val name = quoted(file.fileName.substringAfterLast('/'))
            (file.sha256 as? Read.Value)?.let { hash(it.value) }?.let { "$name $it" } ?: "$name: $notRead"
        }
        many(ReportLine.CERTIFICATE, data.certificates) { hash(it) ?: notRead }
        line(ReportLine.INSTALLED, data.firstInstall.said { date(it) ?: notRead })
        line(ReportLine.UPDATED, data.lastUpdate.said { date(it) ?: notRead })
        installer(data)
    }

    /** The number goes first: the name, which the app chooses, cannot push it out of the line. */
    private fun version(data: ReportData): String {
        if (data.versionCode is Read.Failed && data.versionName is Read.Failed) return notRead
        val number = data.versionCode.said { "$it" }
        return when (val name = data.versionName) {
            is Read.Failed -> "$number; $notRead"
            is Read.Value -> name.value?.let { "$number ${quoted(it, NAME_MAX)}" } ?: "$number; $none"
        }
    }

    private fun installer(data: ReportData) {
        val name = (data.installer as? Read.Value)?.value
        val label =
            if (name != null && !data.installerConfirmed) ReportLine.INSTALLER_UNCONFIRMED else ReportLine.INSTALLER
        line(label, data.installer.said { it?.let(::quoted) ?: words.texts.getValue(ReportLine.INSTALLER_NONE) })
    }

    private fun permissions(data: ReportData) {
        sentence(ReportLine.GRANTED_SCOPE)
        val unknown = words.texts.getValue(ReportLine.GRANTED_CLASS_UNKNOWN)
        known(ReportLine.GRANTED, data.granted, data.grantedUnread, " $unknown", ::quoted)
    }

    private fun accesses(data: ReportData) {
        sentence(ReportLine.ACTIVE_SCOPE)
        known(ReportLine.ACTIVE, data.active, data.activeUnread, ": $notRead") {
            "${words.accesses.getValue(it)} (${it.technical})"
        }
        when (data.declaresVpn) {
            is Read.Failed -> sentence(ReportLine.VPN_NOT_READ)
            is Read.Value -> sentence(if (data.declaresVpn.value) ReportLine.DECLARES_VPN else ReportLine.NO_VPN)
        }
    }

    /** Level, reasons and lists: all of the analysis of this very install and with its date, or none of them. */
    private fun analysis(data: ReportData) {
        val analysis = (data.analysedAt as? Read.Value)?.value?.takeIf { sameVersion(it, data) }
        val date = analysis?.let { date(it.atMs) }
        if (date == null) {
            sentence(ReportLine.LEVEL_NOT_GIVEN)
            if (data.earlierMatch) sentence(ReportLine.EARLIER_MATCH)
            return
        }
        val label = filled(ReportLine.LEVEL, date)
        val none = data.level.said { words.texts.getValue(ReportLine.LEVEL_NONE) }
        val levels = (data.level as? Read.Value)?.value.orEmpty().map(::plain)
        levels.ifEmpty { listOf(none) }.forEach { lines += "$label: $it" }
        when (data.reasons) {
            is Read.Failed -> line(ReportLine.REASONS, notRead)
            is Read.Value -> data.reasons.value.forEach { line(ReportLine.REASONS, plain(it)) }
        }
        data.lists.forEach { list ->
            val day = list.listAtUnix?.let(::day) ?: words.texts.getValue(ReportLine.LIST_DATE_UNKNOWN)
            lines += filled(ReportLine.LIST, plain(list.source), plain(list.licence.orEmpty()), day)
        }
        if (data.earlierMatchBeside) sentence(ReportLine.EARLIER_MATCH)
    }

    private fun sentence(what: ReportLine) {
        lines += words.texts.getValue(what)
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
        say: (T) -> String,
    ) = when (values) {
        is Read.Failed -> {
            line(what, notRead)
        }

        is Read.Value -> {
            values.value
                .map(say)
                .ifEmpty { listOf(none) }
                .forEach { line(what, it) }
        }
    }

    /**
     * [many], and those that could not be known, with [mark] behind: «none» or «not read» only when neither names one.
     */
    private fun <T> known(
        what: ReportLine,
        values: Read<List<T>>,
        unread: List<T>,
        mark: String,
        say: (T) -> String,
    ) {
        val some = (values as? Read.Value)?.value.orEmpty().isNotEmpty()
        if (some || unread.isEmpty()) many(what, values, say)
        unread.forEach { line(what, say(it) + mark) }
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

    /** The date and time; null when no clock says such a thing: before 1970, or after the year 9999. */
    private fun date(ms: Long): String? {
        val known = ms in 1..<DATE_END * MS_PER_S
        return if (known) dateTime.format(Instant.ofEpochMilli(ms)) else null
    }

    /** The day of a list, whose date is that of its manifest: the same on every phone. */
    private fun day(unix: Long): String? =
        if (unix in 1..<DATE_END) "${Instant.ofEpochSecond(unix).atOffset(ZoneOffset.UTC).toLocalDate()}" else null

    /** Only a SHA-256: whatever else is in its place (the holder of a certificate) is not written. */
    private fun hash(text: String): String? = text.takeIf(SHA_256::matches)

    private fun quoted(text: String): String = quoted(text, VALUE_MAX)

    /**
     * What EgtKorin did not write, between quotation marks that nothing in it can close: what goes outside them, a mark
     * that it was cut or changed too, is EgtKorin's.
     */
    private fun quoted(
        text: String,
        max: Int,
    ): String {
        val said = ForeignText.of(text, max)
        if (said.text.isEmpty() && !said.changed) return none
        val whole = "«" + said.text.replace(OPENING, "‹").replace(CLOSING, "›") + "»" + if (said.cut) ELLIPSIS else ""
        return if (said.changed) whole + " " + words.texts.getValue(ReportLine.NAME_CHANGED) else whole
    }

    /** What is not the app's (a sentence of its page, the phone), in one line all the same. */
    private fun plain(text: String): String {
        val said = ForeignText.of(text, VALUE_MAX)
        return said.text.ifEmpty { notRead } + if (said.cut) ELLIPSIS else ""
    }

    private companion object {
        /** Of the name of an app and that of its version. */
        const val NAME_MAX = 120

        /** More than a package's name can have, and than a sentence of the app's page has. */
        const val VALUE_MAX = 1000
        const val ELLIPSIS = "…"

        /** The first second of the year 10000. */
        const val DATE_END = 253_402_300_800L
        const val MS_PER_S = 1000L

        /** The quotation marks of the report, and those that look like them. */
        val OPENING = Regex("[«≪《⟪]")
        val CLOSING = Regex("[»≫》⟫]")

        val PLACE = Regex("%(\\d)\\\$s")
        val SHA_256 = Regex("[0-9a-f]{64}")
    }
}
