// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.safeLog
import java.io.IOException

/** Who asks for the filter back. */
enum class ResumeCause(
    /** What it is for [BootLog]. */
    val entry: BootEntry,
) {
    /** The phone has just started. */
    BOOT(BootEntry.BROADCAST),

    /** The app was updated. */
    UPDATE(BootEntry.OTHER),

    /** The app is open. */
    APP(BootEntry.APP),

    /** A 15-minute check. */
    CHECK(BootEntry.OTHER),
}

/**
 * Whether the filter may ask Android for the VPN's place without taking it from another app. One that is connected is
 * seen ([otherVpn]); one that is still connecting is not, and when the phone starts both start at the same time. So
 * what the person chose last stands: if the filter gave way to another VPN ([gaveWay]), it asks for nothing when the
 * phone starts, nor do its checks until [BootLog.settled]; the app open, and the checks after that, do as always.
 */
internal class VpnTurn(
    private val otherVpn: () -> Boolean?,
    private val gaveWay: GaveWayStore,
    private val log: BootLog,
) {
    /** The first thing of each try. */
    suspend fun entered(cause: ResumeCause) {
        log.entered(cause.entry)
        // An update is the person's doing, or a store's: not the phone being turned on.
        if (cause == ResumeCause.UPDATE) log.notByItself()
    }

    /** Why the filter must not ask for the place now; null: it may. */
    suspend fun refusal(cause: ResumeCause): ResumeOutcome? =
        when (otherVpn()) {
            null -> ResumeOutcome.UNKNOWN
            true -> ResumeOutcome.OTHER_VPN.also { write(true) }
            false -> if (starting(cause)) afterGivingWay() else null
        }

    private suspend fun starting(cause: ResumeCause): Boolean =
        when (cause) {
            ResumeCause.BOOT -> true
            ResumeCause.CHECK -> !log.settled()
            ResumeCause.UPDATE, ResumeCause.APP -> false
        }

    private suspend fun afterGivingWay(): ResumeOutcome? =
        when (gaveWay.read()) {
            null -> ResumeOutcome.UNKNOWN
            true -> ResumeOutcome.GAVE_WAY
            false -> null
        }

    /** The filter runs, or the person turned it off. */
    suspend fun forget() = write(false)

    private suspend fun write(value: Boolean) {
        try {
            gaveWay.write(value)
        } catch (e: IOException) {
            safeLog("the other VPN's mark is not written", e)
        }
    }
}
