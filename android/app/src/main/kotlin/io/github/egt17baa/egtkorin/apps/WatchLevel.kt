// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.os.Bundle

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
