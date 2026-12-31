// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.os.Bundle
import io.github.egt17baa.egtkorin.data.AppScanResultEntity

/**
 * How far an app can be used to watch the user of the phone; a higher ordinal wins. Stored by name (never [LISTED],
 * which is told from the comparison with the list, [StalkerwareMatch]).
 */
enum class WatchLevel {
    /** The app itself declares that it is a monitoring tool. */
    DECLARED,

    /** From no known store, with a strong access on and several delicate ones. */
    CAPABLE,

    /** High risk, from no known store, with no icon and with an access that can be used to watch. */
    HIDDEN_ACCESS,

    /** One of its files, or its package with its certificate, is in the list. */
    LISTED,
}

/** [PENDING]: never worked out. [UNKNOWN]: a fact that could not be read could change the level. */
enum class WatchState { PENDING, KNOWN, UNKNOWN }

/** The level that the facts of an app give (null: none), and how sure it is. */
data class Watch(
    val level: WatchLevel?,
    val state: WatchState,
)

/** What can be used to follow a person: what is said and written, and where the phone is. */
private val DELICATE = setOf(RiskReason.SMS, RiskReason.CALLS, RiskReason.BACKGROUND_LOCATION, RiskReason.MICROPHONE)

/** Accesses that show what is on the screen, what is typed or what arrives, whatever the permissions. */
private val STRONG =
    setOf(
        RiskReason.ACCESSIBILITY_ACTIVE,
        RiskReason.NOTIFICATION_ACCESS_ACTIVE,
        RiskReason.KEYBOARD_SELECTED,
        RiskReason.AUTOFILL_SELECTED,
    )
private const val DELICATE_FOR_CAPABLE = 2

/**
 * The level that [facts] give, never [WatchLevel.LISTED]; pure. It is worked out twice, with the facts that could not
 * be read ([RiskScorer.unknownSignalsOf], and what the app declares) absent and present: if they do not matter, it is
 * [WatchState.KNOWN]; if they do, the level of the known facts alone, [WatchState.UNKNOWN]. So only no level and
 * `KNOWN` together say that the app has none.
 *
 * [stored]: the level that the app had. It stays while only facts that could not be read take it away: a level is never
 * lowered by a read that failed.
 */
fun watchOf(
    facts: AppFacts,
    stored: WatchLevel? = null,
): Watch {
    val known = RiskScorer.signalsOf(facts)
    val declares = facts.monitoring != null && facts.monitoring != MonitoringMark.NONE
    val absent = levelOf(known, declares)
    val present = levelOf(known + RiskScorer.unknownSignalsOf(facts), declares || facts.monitoring == null)
    val held = stored.takeIf { rank(absent) < rank(it) && rank(it) <= rank(present) }
    return Watch(held ?: absent, if (absent == present) WatchState.KNOWN else WatchState.UNKNOWN)
}

private fun rank(level: WatchLevel?): Int = level?.ordinal ?: -1

/** One of the files of [row], or its package with its certificate, is in the list, whatever the list's date. */
fun isListed(row: AppScanResultEntity): Boolean =
    when (row.stalkerwareMatch) {
        StalkerwareMatch.FILE, StalkerwareMatch.PAIR -> true
        StalkerwareMatch.NONE, null -> false
    }

/** The level to show of the app of [row]: what it shares with the list goes above any that its facts give. */
fun shownLevel(row: AppScanResultEntity): WatchLevel? = if (isListed(row)) WatchLevel.LISTED else row.watchLevel

private fun levelOf(
    signals: Set<RiskReason>,
    declares: Boolean,
): WatchLevel? {
    val outside = RiskReason.UNKNOWN_SOURCE in signals
    val hidden = RiskReason.HIDDEN_FROM_LAUNCHER in signals
    val canWatch = signals.any { it in DELICATE || it in STRONG }
    val reads = RiskReason.ACCESSIBILITY_ACTIVE in signals || RiskReason.NOTIFICATION_ACCESS_ACTIVE in signals
    val several = signals.count { it in DELICATE || it == RiskReason.DECLARES_VPN } >= DELICATE_FOR_CAPABLE
    return when {
        outside && hidden && canWatch && RiskScorer.levelOf(signals) == RiskLevel.HIGH -> WatchLevel.HIDDEN_ACCESS
        outside && reads && several -> WatchLevel.CAPABLE
        declares -> WatchLevel.DECLARED
        else -> null
    }
}

/** What an app declares about itself in the metadata `isMonitoringTool`: [NONE] when it declares nothing. */
enum class MonitoringMark {
    NONE,
    CHILD,
    ENTERPRISE,

    /** Any other text: another purpose, or a known value badly written. */
    OTHER,
    ;

    companion object {
        const val KEY = "isMonitoringTool"

        /** What the [metaData] of an app declares: Android only gives there what is under `<application>`. */
        @Suppress("DEPRECATION") // Bundle.get: a badly written mark is not always a text.
        fun of(metaData: Bundle?): MonitoringMark = metaData?.get(KEY)?.toString()?.let(::of) ?: NONE

        /** The known values compared exactly as they are written; an empty one declares nothing. */
        fun of(value: String): MonitoringMark =
            when (value) {
                "" -> NONE
                "child_monitoring" -> CHILD
                "enterprise_management" -> ENTERPRISE
                else -> OTHER
            }
    }
}

/** What an app shares with the list: a [FILE], byte by byte; its package with its certificate ([PAIR]); or [NONE]. */
enum class StalkerwareMatch { FILE, PAIR, NONE }
