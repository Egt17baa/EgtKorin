// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** [warnsBefore]: every button × every verdict and state. A new step, verdict or status needs its row here. */
class SafetyWarningTest {
    private val pkg = "com.example.app"

    /** Whether the button may open its screen at once for an app with nothing to warn of. */
    private val stepMayPass =
        mapOf(
            NoticeableStep.ADMIN_SETTINGS to false,
            NoticeableStep.ACCESSIBILITY_SETTINGS to false,
            NoticeableStep.UNINSTALL to true,
            NoticeableStep.APP_SETTINGS to true,
        )
    private val verdictMayPass =
        mapOf(
            AppVerdict.KNOWN_MALWARE to false,
            AppVerdict.HIGH to false,
            AppVerdict.MEDIUM to false,
            AppVerdict.LOW to true,
            AppVerdict.NOT_RATED to false,
            AppVerdict.UNSCANNED to false,
        )
    private val statusMayPass =
        mapOf(
            ScanStatus.COMPLETE to true,
            ScanStatus.PARTIAL to false,
            ScanStatus.FAILED to false,
            ScanStatus.HASHED to false,
        )

    private fun state(
        verdict: AppVerdict = AppVerdict.LOW,
        status: ScanStatus = ScanStatus.COMPLETE,
    ) = AppDetailState(
        packageName = pkg,
        loaded = true,
        row = scanRow(pkg, verdict, status),
        capabilities = ActiveCapabilities(emptySet(), emptySet(), emptySet()),
    )

    @Test
    fun every_step_verdict_and_status_has_its_row() {
        assertEquals(NoticeableStep.entries.toSet(), stepMayPass.keys)
        assertEquals(AppVerdict.entries.toSet(), verdictMayPass.keys)
        assertEquals(ScanStatus.entries.toSet(), statusMayPass.keys)
    }

    @Test
    fun only_a_complete_low_risk_skips_the_warning_and_never_on_the_accesses() {
        for ((step, stepPasses) in stepMayPass) {
            for ((verdict, verdictPasses) in verdictMayPass) {
                for ((status, statusPasses) in statusMayPass) {
                    val passes = stepPasses && verdictPasses && statusPasses
                    assertEquals("$step/$verdict/$status", !passes, warnsBefore(step, state(verdict, status)))
                }
            }
        }
    }

    @Test
    fun anything_unknown_or_unread_warns_before_every_step() {
        val low = state()
        val row = checkNotNull(low.row)
        val unknown =
            mapOf(
                "nothing read yet" to AppDetailState(),
                "no row" to low.copy(row = null),
                "the row could not be read again" to low.copy(unreadable = true),
                "the capabilities are not read" to low.copy(capabilities = null),
                "a capability is unknown" to low.copy(unknownCapabilities = listOf(AppCapability.ACCESSIBILITY)),
                "a stored fact is unknown" to low.copy(row = row.copy(reasons = listOf("?" + RiskReason.SMS.name))),
                "an unknown fact has no name here" to low.copy(row = row.copy(reasons = listOf("?GONE_REASON"))),
                "a failure is stored" to low.copy(row = row.copy(failure = ScanFailure.TIME_LIMIT)),
            )
        for ((case, state) in unknown) {
            for (step in NoticeableStep.entries) assertTrue("$case/$step", warnsBefore(step, state))
        }
    }

    @Test
    fun trust_does_not_skip_the_warning() {
        val trusted = state(AppVerdict.HIGH).copy(trustRow = trustOf(pkg))
        assertTrue(trusted.trusted)
        for (step in NoticeableStep.entries) assertTrue("$step", warnsBefore(step, trusted))
    }
}
