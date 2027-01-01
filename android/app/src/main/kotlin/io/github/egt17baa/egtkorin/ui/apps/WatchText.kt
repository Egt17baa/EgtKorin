// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.res.Resources
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.shownLevel
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.joinedSources
import io.github.egt17baa.egtkorin.ui.Formats

/** What is said of the level of an app: its [title], and one paragraph for each of [lines]. */
class WatchText(
    val title: Int,
    val lines: List<String>,
)

/**
 * The text of the level of [row], null without one. What the app declares of itself is said with any level. A match
 * names its [sources] only when it was made with the list they are of.
 */
fun watchText(
    res: Resources,
    row: AppScanResultEntity,
    sources: HashSources,
): WatchText? {
    val level = shownLevel(row)
    val title = watchTitle(level, row.monitoringMark)
    if (level == null || title == null) return null
    val declares = declaresText(level, row.monitoringMark)?.let(res::getString)
    val lines =
        when (level) {
            WatchLevel.DECLARED -> listOf(declares) + declaredEnd(row.monitoringMark).map(res::getString)
            WatchLevel.CAPABLE -> listOf(capableLine(res, row), declares)
            WatchLevel.HIDDEN_ACCESS -> listOf(hiddenLine(res, row), declares)
            WatchLevel.LISTED -> listedLines(res, row, sources) + declares
        }
    return WatchText(title, lines.filterNotNull())
}

/** The title of [level], null with none. An app of the first one says what it declares, [mark]. */
internal fun watchTitle(
    level: WatchLevel?,
    mark: MonitoringMark?,
): Int? =
    when (level) {
        WatchLevel.LISTED -> {
            R.string.apps_watch_listed_title
        }

        WatchLevel.HIDDEN_ACCESS -> {
            R.string.apps_watch_hidden_title
        }

        WatchLevel.CAPABLE -> {
            R.string.apps_watch_capable_title
        }

        WatchLevel.DECLARED -> {
            when (mark) {
                MonitoringMark.CHILD -> R.string.apps_watch_child_title
                MonitoringMark.ENTERPRISE -> R.string.apps_watch_enterprise_title
                MonitoringMark.OTHER, MonitoringMark.NONE, null -> R.string.apps_watch_other_title
            }
        }

        null -> {
            null
        }
    }

/** What the app says of itself, as its own words. A level that rests on it is never without that sentence. */
private fun declaresText(
    level: WatchLevel,
    mark: MonitoringMark?,
): Int? =
    when (mark) {
        MonitoringMark.CHILD -> {
            R.string.apps_watch_child_declares
        }

        MonitoringMark.ENTERPRISE -> {
            R.string.apps_watch_enterprise_declares
        }

        MonitoringMark.OTHER -> {
            R.string.apps_watch_other_declares
        }

        MonitoringMark.NONE, null -> {
            R.string.apps_watch_other_declares.takeIf { level == WatchLevel.DECLARED }
        }
    }

/** A child, somebody watched and a parent may all read the first one: each has a paragraph. */
private fun declaredEnd(mark: MonitoringMark?): List<Int> =
    if (mark == MonitoringMark.CHILD) {
        listOf(
            R.string.apps_watch_child_not_known,
            R.string.apps_watch_child_minor,
            R.string.apps_watch_child_adult,
            R.string.apps_watch_child_parent,
        )
    } else {
        listOf(R.string.apps_watch_ask_advice)
    }

private fun capableLine(
    res: Resources,
    row: AppScanResultEntity,
): String = withAccesses(res, row, R.string.apps_watch_capable_text, R.string.apps_watch_capable_earlier)

private fun hiddenLine(
    res: Resources,
    row: AppScanResultEntity,
): String = withAccesses(res, row, R.string.apps_watch_hidden_text, R.string.apps_watch_hidden_earlier)

/**
 * [text] with the accesses of [row]. With none read this time the level is one kept from before: then [earlier], which
 * says so and names none.
 */
private fun withAccesses(
    res: Resources,
    row: AppScanResultEntity,
    text: Int,
    earlier: Int,
): String {
    val names = accessNames(res, row.reasons)
    return if (names.isEmpty()) res.getString(earlier) else res.getString(text, joinedSources(res, names))
}

private fun listedLines(
    res: Resources,
    row: AppScanResultEntity,
    sources: HashSources,
): List<String> {
    val pair = row.stalkerwareMatch == StalkerwareMatch.PAIR
    val names = sources.forMatchAt(row.stalkerwareListAtUnix)
    val origin =
        listOfNotNull(
            names
                .takeIf { it.isNotEmpty() }
                ?.let { res.getString(R.string.files_listed_source, joinedSources(res, it)) },
            row.stalkerwareListAtUnix?.let { res.getString(R.string.files_listed_date, Formats.date(it)) },
        ).joinToString(" ")
    return listOf(
        res.getString(if (pair) R.string.apps_watch_listed_pair else R.string.apps_watch_listed_file),
        origin,
        res.getString(R.string.apps_watch_listed_may_be_wrong),
    ).filter { it.isNotEmpty() }
}

private val ACCESSES =
    listOf(
        RiskReason.ACCESSIBILITY_ACTIVE to R.string.apps_access_screen,
        RiskReason.NOTIFICATION_ACCESS_ACTIVE to R.string.apps_access_notifications,
        RiskReason.KEYBOARD_SELECTED to R.string.apps_access_keyboard,
        RiskReason.AUTOFILL_SELECTED to R.string.apps_access_autofill,
        RiskReason.SMS to R.string.apps_access_sms,
        RiskReason.CALLS to R.string.apps_access_calls,
        RiskReason.BACKGROUND_LOCATION to R.string.apps_access_location,
        RiskReason.MICROPHONE to R.string.apps_access_microphone,
        RiskReason.DECLARES_VPN to R.string.apps_access_vpn,
    )

/**
 * The accesses among [reasons] that can be used to watch, by their short name and always in the same order: only those
 * granted or active, and the VPN function that the level counts too. One only declared, asked for or not readable is
 * left out.
 */
fun accessNames(
    res: Resources,
    reasons: List<String>,
): List<String> = ACCESSES.filter { (reason) -> reason.name in reasons }.map { (_, name) -> res.getString(name) }

/**
 * What an app that is the keyboard or the autofill of the phone can see, as the row of [row] or the live [facts] say;
 * null when it is neither. A keyboard also sees what is filled in.
 */
internal fun typingWarning(
    row: AppScanResultEntity,
    facts: AppFacts?,
): Int? =
    when {
        RiskReason.KEYBOARD_SELECTED.name in row.reasons || facts?.keyboardSelected == true -> {
            R.string.apps_watch_reads_typing
        }

        RiskReason.AUTOFILL_SELECTED.name in row.reasons || facts?.autofillSelected == true -> {
            R.string.apps_watch_reads_filling
        }

        else -> {
            null
        }
    }
