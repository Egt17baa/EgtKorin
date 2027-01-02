// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.safeLog
import java.io.IOException

/** Who asks for the filter back. */
enum class ResumeCause {
    /** The phone has just started. */
    BOOT,

    /** The app was updated. */
    UPDATE,

    /** The app is open. */
    APP,

    /** A 15-minute check. */
    CHECK,
}

/**
 * Whether the filter may ask Android for the VPN's place without taking it from another app. One that is connected is
 * seen ([otherVpn]); one that is still connecting is not, and when the phone starts both start at the same time. So
 * what the person chose last stands: if the filter gave way to another VPN ([gaveWay]), it asks for nothing when the
 * phone starts, nor do its checks for [WAIT_MS] more; the app open, and the checks after that, do as always. One for
 * the process. [sinceStartMs]: the time since the phone started.
 */
internal class VpnTurn(
    private val otherVpn: () -> Boolean?,
    private val gaveWay: GaveWayStore,
    private val sinceStartMs: () -> Long,
) {
    /** From the phone's start, since a check may come before [ResumeCause.BOOT]; then from that one. */
    @Volatile
    private var checksWaitUntilMs = WAIT_MS

    /** Why the filter must not ask for the place now; null: it may. */
    suspend fun refusal(cause: ResumeCause): ResumeOutcome? {
        if (cause == ResumeCause.BOOT) checksWaitUntilMs = sinceStartMs() + WAIT_MS
        return when (otherVpn()) {
            null -> ResumeOutcome.UNKNOWN
            true -> ResumeOutcome.OTHER_VPN.also { write(true) }
            false -> if (starting(cause)) afterGivingWay() else null
        }
    }

    private fun starting(cause: ResumeCause): Boolean =
        when (cause) {
            ResumeCause.BOOT -> true
            ResumeCause.CHECK -> sinceStartMs() < checksWaitUntilMs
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

    private companion object {
        const val WAIT_MS = 10 * 60_000L
    }
}
