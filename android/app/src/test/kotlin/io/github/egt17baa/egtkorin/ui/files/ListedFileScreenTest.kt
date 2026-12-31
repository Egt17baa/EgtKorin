// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.compose.runtime.Composable
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.files.FileDecision
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.files.StalkerwareFileAnswer
import io.github.egt17baa.egtkorin.lists.Compared
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** Moving or deleting a file of the stalkerware list asks the warning first, every time; any other file does not. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w400dp-h4000dp")
class ListedFileScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val done = mutableListOf<String>()
    private val listed = listOf(FileFinding("stalkerware_list_match", null))
    private val other = listOf(FileFinding("office_macro", null))

    private fun text(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun tap(id: Int) = rule.onAllNodesWithText(text(id)).onLast().performClick()

    private fun warnings(n: Int) = rule.onAllNodesWithText(text(R.string.files_safety_first)).assertCountEquals(n)

    private fun show(content: @Composable () -> Unit) = rule.setContent { AuroraTheme { content() } }

    /** The answer counts only once the text has been there for a moment. */
    private fun read() {
        rule.mainClock.advanceTimeBy(READ_MS)
        rule.waitForIdle()
    }

    private fun warnedThenDone(
        ask: () -> Unit,
        goOn: Int,
    ) {
        ask()
        warnings(1)
        read()
        tap(R.string.files_safety_keep)
        warnings(0)
        assertEquals("left where it is", emptyList<String>(), done)
        ask()
        read()
        tap(R.string.contacts_see)
        warnings(0)
        assertEquals(listOf("contacts"), done)
        ask()
        read()
        tap(goOn)
        warnings(0)
        assertEquals(listOf("contacts", "done"), done)
    }

    private fun detail(findings: List<FileFinding>) {
        val row = storedRow("/sdcard/Download/a.docm", FileVerdict.RISK, FileStatus.COMPLETE).copy(findings = findings)
        val actions = FileDetailActions(onMove = { done += "done" }, onContacts = { done += "contacts" })
        show { FileDetailScreen(FileDetailState(row.path, true, row, analyzerVersion = 1), actions) }
    }

    private fun picked(
        findings: List<FileFinding>,
        canMove: Boolean = true,
        moved: Boolean = false,
        verdict: FileVerdict = FileVerdict.RISK,
        failure: MoveFailure? = null,
    ) {
        val decision = FileDecision(FileStatus.COMPLETE, verdict, findings, emptyList())
        val result = PickedResult(Uri.parse("content://docs/1"), "a.docm", null, decision, canMove)
        val actions = PickedResultActions(onMove = { done += "done" }, onContacts = { done += "contacts" })
        val gone = if (moved) setOf(result.uri) else emptySet()
        val said = failure?.let { mapOf(result.uri to MoveMessage("a.docm", FileMoveOutcome.NotMoved(it))) }.orEmpty()
        val state = PickedResultState(total = 1, analysed = 1, results = listOf(result), moved = gone, said = said)
        show { PickedResultScreen(state, actions) }
    }

    /** A known match whose move failed. */
    private fun failedMatch(findings: List<FileFinding>) {
        val row =
            storedRow("/sdcard/Download/a.apk", FileVerdict.KNOWN_MALWARE, moveFailure = MoveFailure.NO_SPACE)
                .copy(findings = findings)
        val actions = FileDetailActions(onMove = { done += "done" }, onContacts = { done += "contacts" })
        show { FileDetailScreen(FileDetailState(row.path, true, row, analyzerVersion = 1), actions) }
    }

    private fun held(
        listed: Boolean,
        notCompared: Boolean = false,
    ) {
        val item =
            QuarantineItem(
                id = "1",
                name = "a.docm",
                folder = "Download",
                origin = QuarantineOrigin.PATH,
                addedMs = 1,
                reason = QuarantineReason.RISK_BY_USER,
                listed = listed,
                notCompared = notCompared,
            )
        val actions = QuarantineActions(onDelete = { done += "done" }, onContacts = { done += "contacts" })
        show { QuarantineScreen(QuarantineScreenState(loaded = true, items = listOf(item)), actions) }
    }

    /** The button and its own confirmation. */
    private fun delete() {
        tap(R.string.quarantine_action_delete)
        tap(R.string.quarantine_action_delete)
    }

    @Test
    fun a_stored_file_is_moved_only_after_the_warning() {
        detail(listed)
        warnedThenDone({ tap(R.string.files_alert_quarantine) }, R.string.files_safety_move)
    }

    @Test
    fun a_known_match_of_the_list_is_moved_again_only_after_the_warning() {
        failedMatch(listed)
        warnedThenDone({ tap(R.string.files_action_retry_move) }, R.string.files_safety_move)
    }

    @Test
    fun another_known_match_is_moved_again_as_always() {
        failedMatch(emptyList())
        tap(R.string.files_action_retry_move)
        warnings(0)
        assertEquals(listOf("done"), done)
    }

    @Test
    fun a_picked_file_is_moved_only_after_the_warning() {
        picked(listed)
        warnedThenDone({ tap(R.string.files_alert_quarantine) }, R.string.files_safety_move)
    }

    @Test
    fun a_held_file_is_deleted_only_after_the_warning() {
        held(listed = true)
        warnedThenDone(::delete, R.string.files_safety_delete)
    }

    /** The same warning, which does not say that the file is in the list. */
    @Test
    fun a_held_file_that_the_list_has_not_answered_for_is_deleted_only_after_the_warning() {
        held(listed = false, notCompared = true)
        warnedThenDone(::delete, R.string.files_safety_delete)
    }

    /** A copy that nothing proves whole may lack what the list would know. */
    @Test
    fun a_picked_copy_not_known_to_be_whole_is_not_compared() {
        val hash = FileHash(true, "ab".repeat(32), 1, null, false, 0, nameRuleRan = true)
        val answer = StalkerwareFileAnswer(LIST_AT, own = false, entries = emptyList(), whole = true)
        val scan = FileScanOutcome(hash, null, null, emptyList(), null, answer)

        fun said(vararg issues: String): Compared {
            val decision = FileDecision(FileStatus.COMPLETE, FileVerdict.NO_MATCH, emptyList(), issues.toList())
            val result = PickedResult(Uri.parse("content://docs/1"), "a.apk", scan, decision, canMove = false)
            return ListedFile.compared(result, HashSources(LIST_AT), LIST_AT * 1_000)
        }
        assertEquals(Compared.NONE, said())
        assertEquals(Compared.NOT_COMPARED, said(ProviderGate.SIZE_UNCONFIRMED))
    }

    @Test
    fun a_picked_file_that_is_deleted_elsewhere_is_warned_of_on_its_card() {
        picked(listed, canMove = false)
        onItsCard(1)
        rule.onNodeWithText(text(R.string.files_safety_notice)).assertDoesNotExist()
        tap(R.string.contacts_see)
        warnings(0)
        assertEquals(listOf("contacts"), done)
        onItsCard(1)
    }

    /** What only the card of a file of the list that EgtKorin cannot move has. */
    private fun onItsCard(n: Int) {
        val own =
            listOf(
                R.string.files_picked_safety_notice,
                R.string.files_safety_evidence,
                R.string.files_safety_other_ways,
                R.string.contacts_see,
            )
        for (id in own) rule.onAllNodesWithText(text(id)).assertCountEquals(n)
    }

    @Test
    fun known_malware_of_the_list_that_is_deleted_elsewhere_is_warned_of_too() {
        picked(listed, canMove = false, verdict = FileVerdict.KNOWN_MALWARE)
        onItsCard(1)
    }

    @Test
    fun another_picked_file_that_is_deleted_elsewhere_has_no_warning() {
        picked(other, canMove = false)
        rule.onNodeWithText(text(R.string.files_picked_delete_from_source)).assertExists()
        onItsCard(0)
    }

    @Test
    fun a_picked_file_that_can_be_moved_is_not_warned_of_on_its_card() {
        picked(listed)
        onItsCard(0)
    }

    /** The app that it comes from let it be deleted when it was analysed, and not when it was moved. */
    @Test
    fun a_picked_file_whose_move_was_refused_by_its_app_is_warned_of_on_its_card() {
        picked(listed, failure = MoveFailure.PROVIDER_REFUSED_DELETE)
        onItsCard(1)
    }

    @Test
    fun a_picked_file_whose_move_failed_for_another_reason_is_not_warned_of_on_its_card() {
        picked(listed, failure = MoveFailure.NO_SPACE)
        onItsCard(0)
    }

    @Test
    fun another_picked_file_whose_move_was_refused_by_its_app_has_no_warning() {
        picked(other, failure = MoveFailure.PROVIDER_REFUSED_DELETE)
        onItsCard(0)
    }

    @Test
    fun a_picked_file_that_was_moved_is_not_warned_of_on_its_card() {
        picked(listed, canMove = false, moved = true)
        onItsCard(0)
    }

    @Test
    fun a_picked_file_that_the_person_moved_is_not_said_to_be_in_its_place() {
        picked(listed, moved = true)
        rule.onAllNodesWithText(text(R.string.files_listed_not_moved)).assertCountEquals(0)
    }

    @Test
    fun another_stored_file_moves_as_always() {
        detail(other)
        tap(R.string.files_alert_quarantine)
        warnings(0)
        assertEquals(listOf("done"), done)
    }

    @Test
    fun another_picked_file_moves_as_always() {
        picked(other)
        tap(R.string.files_alert_quarantine)
        warnings(0)
        assertEquals(listOf("done"), done)
    }

    @Test
    fun another_held_file_is_deleted_as_always() {
        held(listed = false)
        delete()
        warnings(0)
        assertEquals(listOf("done"), done)
    }

    private companion object {
        const val READ_MS = 1_000L
        const val LIST_AT = 1_700_000_000L
    }
}
