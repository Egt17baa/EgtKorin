// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the rows keep of the chosen apps, the mark and the signers, and of a reason whose fact is unknown now. */
class NewFactsRowTest {
    private val rows = ScanRows(hashesAt = 100, requiresFull = { true }, now = { 1 })
    private val scan = NativeScan(true, listOf(FileScan("0a".repeat(32), 1, false, null)), emptyList(), emptyList())

    private fun analysed(facts: AppFacts): AppScanResultEntity =
        checkNotNull(rows.scanned(facts, null, scan, null, full = true)).copy(status = ScanStatus.COMPLETE)

    @Test
    fun a_row_stores_the_mark_and_the_pair_values() {
        val values = listOf("0b".repeat(32))
        val marked = facts(monitoring = MonitoringMark.CHILD, pairValues = values)
        for (row in listOf(analysed(marked), rows.failed("a", null, marked, null, ScanFailure.TIME_LIMIT))) {
            assertEquals(MonitoringMark.CHILD, row.monitoringMark)
            assertEquals(values, row.pairValues)
        }
        val unread = analysed(facts(monitoring = null, pairValues = null))
        assertNull(unread.monitoringMark)
        assertNull(unread.pairValues)
    }

    /** A medium risk that rests on SMS stays while whether the app is the SMS app of the phone cannot be read. */
    @Test
    fun a_risk_resting_on_the_sms_app_is_held_while_it_is_unknown() {
        val sms = setOf(SensitivePermission.READ_SMS)
        val chosen = facts(notificationListenerEnabled = true, requested = sms, defaultSmsApp = true)
        val granted = facts(notificationListenerEnabled = true, granted = sms)
        val unread = facts(notificationListenerEnabled = true, requested = sms, defaultSmsApp = null)
        for (before in listOf(analysed(chosen), analysed(granted))) {
            assertEquals(AppVerdict.MEDIUM, before.verdict)
            val now = rescored(before, unread) as Rescored.Changed
            assertEquals(AppVerdict.MEDIUM, now.row.verdict)
            assertEquals(ScanStatus.PARTIAL, now.row.status)
            assertEquals(before.reasons + "?SMS", now.row.reasons)
        }
        val read = rescored(analysed(chosen), unread.copy(defaultSmsApp = false)) as Rescored.Changed
        assertEquals(AppVerdict.LOW, read.row.verdict)
    }

    /** Each of the other new reasons, lost to a read that failed, holds the stored level; read as off, it does not. */
    @Test
    fun a_new_reason_lost_to_a_failed_read_holds_the_level() {
        val off = facts(declaresKeyboard = true, declaresAutofill = true)
        val cases =
            mapOf(
                RiskReason.KEYBOARD_SELECTED to off.copy(keyboardSelected = null),
                RiskReason.AUTOFILL_SELECTED to off.copy(autofillSelected = null),
                RiskReason.DECLARES_VPN to off.copy(declaresVpn = null),
            )
        for ((reason, unread) in cases) {
            val before = analysed(off).copy(verdict = AppVerdict.HIGH, reasons = listOf(reason.name))
            assertTrue("$reason", rescored(before, unread) is Rescored.Held)
            assertEquals("$reason", AppVerdict.LOW, (rescored(before, off) as Rescored.Changed).row.verdict)
        }
        for (reason in listOf(RiskReason.MICROPHONE, RiskReason.PARENTAL_FROM_PLAY)) {
            val before = analysed(off).copy(verdict = AppVerdict.HIGH, reasons = listOf(reason.name))
            val unread = off.copy(monitoring = null, fromGooglePlay = null)
            assertTrue("$reason", rescored(before, unread) is Rescored.Changed)
        }
    }
}
