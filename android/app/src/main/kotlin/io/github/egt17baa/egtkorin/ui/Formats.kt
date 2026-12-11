// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.settings.FilterCategory
import java.time.DateTimeException
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

/** Dates and times in the phone's language and time zone; an impossible value is shown as a number, never thrown. */
object Formats {
    fun date(unixSeconds: Long): String = zoned(unixSeconds.toString(), DATE) { Instant.ofEpochSecond(unixSeconds) }

    fun dateTime(ms: Long): String = zoned(ms.toString(), DATE_TIME) { Instant.ofEpochMilli(ms) }

    fun time(ms: Long): String = zoned(ms.toString(), TIME) { Instant.ofEpochMilli(ms) }

    private val DATE = DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)
    private val DATE_TIME = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.SHORT)
    private val TIME = DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT)

    private inline fun zoned(
        fallback: String,
        formatter: DateTimeFormatter,
        instant: () -> Instant,
    ): String =
        try {
            formatter.withLocale(Locale.getDefault()).format(instant().atZone(ZoneId.systemDefault()))
        } catch (_: DateTimeException) {
            fallback
        } catch (_: ArithmeticException) {
            fallback
        }
}

fun categoryText(c: FilterCategory): Int =
    when (c) {
        FilterCategory.ADS -> R.string.category_ads
        FilterCategory.TRACKERS -> R.string.category_trackers
        FilterCategory.PHISHING -> R.string.category_phishing
        FilterCategory.MALWARE -> R.string.category_malware
    }
