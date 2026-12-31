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
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.files.FileDecision
import io.github.egt17baa.egtkorin.files.PickedResult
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
    ) {
        val decision = FileDecision(FileStatus.COMPLETE, FileVerdict.RISK, findings, emptyList())
        val result = PickedResult(Uri.parse("content://docs/1"), "a.docm", null, decision, canMove)
        val actions = PickedResultActions(onMove = { done += "done" }, onContacts = { done += "contacts" })
        val gone = if (moved) setOf(result.uri) else emptySet()
        val state = PickedResultState(total = 1, analysed = 1, results = listOf(result), moved = gone)
        show { PickedResultScreen(state, actions) }
    }

    private fun held(listed: Boolean) {
        val item =
            QuarantineItem(
                id = "1",
                name = "a.docm",
                folder = "Download",
                origin = QuarantineOrigin.PATH,
                addedMs = 1,
                reason = QuarantineReason.RISK_BY_USER,
                listed = listed,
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
    fun a_picked_file_is_moved_only_after_the_warning() {
        picked(listed)
        warnedThenDone({ tap(R.string.files_alert_quarantine) }, R.string.files_safety_move)
    }

    @Test
    fun a_held_file_is_deleted_only_after_the_warning() {
        held(listed = true)
        warnedThenDone(::delete, R.string.files_safety_delete)
    }

    @Test
    fun a_picked_file_that_is_deleted_elsewhere_is_warned_of_on_its_card() {
        picked(listed, canMove = false)
        rule.onNodeWithText(text(R.string.files_safety_notice)).assertExists()
        rule.onNodeWithText(text(R.string.files_safety_evidence)).assertExists()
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
    }
}
