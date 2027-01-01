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

    private val listed =
        analysed(facts(monitoring = MonitoringMark.CHILD, pairValues = listOf("0b".repeat(32)))).copy(
            watchLevel = WatchLevel.CAPABLE,
            watchState = WatchState.KNOWN,
            stalkerwareMatch = StalkerwareMatch.PAIR,
            stalkerwareListAtUnix = 100,
            versionCode = 0,
            signingDigest = "00",
            firstInstallTime = 5,
        )

    private fun now(
        signer: String?,
        installed: Long?,
    ): AppFacts = facts().run { copy(signingDigest = signer, summary = summary.copy(firstInstallTime = installed)) }

    /** The row of a failure with the facts read, before the scan and in it. */
    private fun failures(
        stored: AppScanResultEntity,
        facts: AppFacts,
    ): List<AppScanResultEntity> =
        listOf(
            rows.failed("a", facts.summary, facts, stored, ScanFailure.TIME_LIMIT),
            checkNotNull(rows.scanned(facts, stored, null, ScanFailure.TIME_LIMIT, full = true)),
        ).onEach { assertEquals(ScanStatus.FAILED, it.status) }

    @Test
    fun a_failed_row_says_nothing_of_code_nobody_looked_at() {
        val unread = rows.failed("a", now("00", 5).summary, null, listed, ScanFailure.PACKAGE_UNREADABLE)
        assertNull(unread.monitoringMark)
        assertNull(unread.pairValues)
        for (row in failures(listed, now("00", 5)) + unread) {
            assertNull(row.watchLevel)
            assertEquals(WatchState.PENDING, row.watchState)
        }
        val none = listed.copy(stalkerwareMatch = StalkerwareMatch.NONE)
        val failed = failures(none, now("00", 5)) + rows.failed("a", null, null, none, ScanFailure.PACKAGE_UNREADABLE)
        for (row in failed) {
            assertNull(row.stalkerwareMatch)
            assertNull(row.stalkerwareListAtUnix)
        }
    }

    @Test
    fun a_failed_row_keeps_an_old_match_unless_it_is_known_to_be_another_app() {
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            val stored = listed.copy(stalkerwareMatch = match)
            val same = listOf(now("00", 5), now(null, 5), now("00", null), now(null, null))
            val kept =
                same.flatMap { failures(stored, it) } +
                    rows.failed("a", null, null, stored, ScanFailure.PACKAGE_UNREADABLE) +
                    rows.failed("a", now("00", 5).summary, null, stored, ScanFailure.PACKAGE_UNREADABLE)
            for (row in kept) {
                // A date is only of what was compared.
                val vouched = match == StalkerwareMatch.PAIR || row.versionCode == stored.versionCode
                assertEquals(match to 100L.takeIf { vouched }, row.stalkerwareMatch to row.stalkerwareListAtUnix)
            }
            assertEquals("both seen", 2, kept.map { it.versionCode }.toSet().size)

            val others = listOf(now("01", 5), now("00", 6), now("01", null), now(null, 6))
            val dropped =
                others.flatMap { failures(stored, it) } +
                    rows.failed("a", now("00", 6).summary, null, stored, ScanFailure.PACKAGE_UNREADABLE)
            for (row in dropped) assertEquals(null to null, row.stalkerwareMatch to row.stalkerwareListAtUnix)
        }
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
                RiskReason.DEFAULT_SMS_APP to
                    off.copy(requested = setOf(SensitivePermission.READ_SMS), defaultSmsApp = null),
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
