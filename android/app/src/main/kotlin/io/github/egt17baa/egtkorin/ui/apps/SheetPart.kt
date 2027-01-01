// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.shownLevel
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict

/** The parts of the details of an app. */
enum class SheetPart {
    /** Its level: what it says of itself, what it could do, or its match with the list. */
    WATCH,

    /** Its match with known malware; that app has no [RISK]. */
    MALWARE,

    /** Its risk, or that it could not be told. */
    RISK,

    /** «Ver a quién llamar». */
    CONTACTS,

    /** «Mantener por ahora». */
    KEEP,

    /** «Guardar un informe»: while the app is there, what it is can still be kept. */
    REPORT,

    /** «Quiero quitarla»: to the assistant that helps to take the app away, after what helps and is not noticed. */
    ASSISTANT,

    /** What the app is and the trackers that it has. */
    FACTS,

    /** Every action, «Desinstalar» among them, where nothing asks for another order. */
    UNINSTALL,

    /** The other actions, after [ASSISTANT]. */
    REST,
}

/**
 * The parts of the details of [row], in their order. An app that may be watching somebody ([hiddenOrListed]) shows
 * first how to get help, and taking it away is the last of what it offers, since whoever put it there may notice.
 */
fun sheetOrder(row: AppScanResultEntity): List<SheetPart> {
    val level = shownLevel(row)
    val malware = row.verdict == AppVerdict.KNOWN_MALWARE
    // The list of apps used to watch somebody goes before the malware one; any other level, after it.
    val found =
        when {
            level == null -> listOf(if (malware) SheetPart.MALWARE else SheetPart.RISK)
            !malware -> listOf(SheetPart.WATCH)
            level == WatchLevel.LISTED -> listOf(SheetPart.WATCH, SheetPart.MALWARE)
            else -> listOf(SheetPart.MALWARE, SheetPart.WATCH)
        }
    val risk = listOf(SheetPart.RISK).filter { level != null && !malware }
    return if (hiddenOrListed(level)) {
        found + HELP_THEN_REMOVAL + risk + SheetPart.FACTS + SheetPart.REST
    } else {
        found + risk + SheetPart.FACTS + SheetPart.UNINSTALL
    }
}

/** What helps without being noticed, then the removal. */
internal val HELP_THEN_REMOVAL = listOf(SheetPart.CONTACTS, SheetPart.KEEP, SheetPart.REPORT, SheetPart.ASSISTANT)

/** The two levels that ask to be looked at now: with the edge and the icon, and with help before the removal. */
internal fun hiddenOrListed(level: WatchLevel?): Boolean =
    when (level) {
        WatchLevel.HIDDEN_ACCESS, WatchLevel.LISTED -> true
        WatchLevel.CAPABLE, WatchLevel.DECLARED, null -> false
    }
