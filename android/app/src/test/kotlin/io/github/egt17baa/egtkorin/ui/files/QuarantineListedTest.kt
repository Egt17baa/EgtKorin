// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.IOException

/** What the quarantine knows of its files and the stalkerware list: compared when it is seen, and nothing else done. */
@OptIn(ExperimentalCoroutinesApi::class)
class QuarantineListedTest {
    private val rows = MutableStateFlow(listOf(row("a"), row("b")))

    /** The date of the installed list; null: none. */
    private val installed = MutableStateFlow<Long?>(null)
    private val inList = mutableSetOf<String>()
    private val asked = mutableListOf<List<String>>()
    private var released = 0
    private val acted = mutableListOf<String>()

    /** Set: what comes in the place of an answer. */
    private var answers: suspend (StalkerwareMatcher.Answer) -> StalkerwareMatcher.Answer? = { it }

    private fun row(
        id: String,
        findings: List<FileFinding> = emptyList(),
        sha256: String = hash(id),
    ) = QuarantineEntity(
        id = id,
        storedName = "$id.q",
        originalName = "$id.apk",
        originalDir = "/storage/emulated/0/Download",
        origin = QuarantineOrigin.PATH,
        addedMs = 1,
        reason = QuarantineReason.KNOWN_MALWARE,
        findings = findings,
        sha256 = sha256,
        size = 10,
        state = QuarantineState.HELD,
        restoreTarget = null,
        restoreDev = null,
        restoreIno = null,
        alertedKind = null,
    )

    private fun hash(id: String) = "%064x".format(id.first().code)

    private fun TestScope.model(lists: Flow<HashSources> = installed.map { HashSources(it) }) =
        QuarantineViewModel(
            QuarantineSources(
                rows = rows,
                restore = {
                    acted += "restore"
                    RestoreResult.NeedsSaveAs
                },
                delete = { acted.add("delete") },
                stalkerware = lists,
                stalkerwareMatch = { hashes ->
                    asked += hashes
                    installed.value?.let { at -> answers(StalkerwareMatcher.Answer(at, hashes.map { it in inList })) }
                },
                releaseStalkerware = { released++ },
            ),
            StandardTestDispatcher(testScheduler),
            RecordingLog(),
        )

    private fun install(
        at: Long,
        vararg ids: String,
    ) {
        inList.clear()
        inList += ids.map(::hash)
        installed.value = at
    }

    /** «listed», «not compared» or nothing, for each file in order. */
    private fun QuarantineViewModel.said(): String =
        state.value.items.joinToString("") {
            if (it.listed) {
                "L"
            } else if (it.notCompared) {
                "?"
            } else {
                "-"
            }
        }

    private fun held(block: TestScope.(QuarantineViewModel) -> Unit) =
        runTest {
            val vm = model()
            try {
                vm.show(null)
                testScheduler.advanceUntilIdle()
                block(vm)
                assertEquals("nothing is done to the files", emptyList<String>(), acted)
            } finally {
                vm.close()
            }
        }

    @Test
    fun what_was_found_when_it_was_moved_is_enough() {
        rows.value = listOf(row("a", listOf(FileFinding("stalkerware_list_match", "e1"))), row("b"))
        held { vm ->
            assertEquals("with no list", "L-", vm.said())
            assertEquals(0, asked.size)
        }
    }

    @Test
    fun a_list_that_comes_later_is_compared_with_what_is_held() =
        held { vm ->
            assertEquals("--", vm.said())
            install(5, "b")
            testScheduler.advanceUntilIdle()
            assertEquals("the screen was open", "-L", vm.said())
            assertEquals("one question for all", listOf(listOf(hash("a"), hash("b"))), asked)
            assertEquals(1, released)
        }

    @Test
    fun what_was_found_stays_whatever_a_newer_list_says() {
        rows.value = listOf(row("a", listOf(FileFinding("stalkerware_list_match", null))), row("b"))
        install(5, "b")
        held { vm ->
            assertEquals("LL", vm.said())
            install(6)
            testScheduler.advanceUntilIdle()
            assertEquals("L-", vm.said())
        }
    }

    @Test
    fun while_the_list_does_not_answer_the_file_is_not_compared() {
        install(5, "a")
        val answer = CompletableDeferred<Unit>()
        answers = {
            answer.await()
            it
        }
        held { vm ->
            assertEquals("the files are there already", "??", vm.said())
            answer.complete(Unit)
            testScheduler.advanceUntilIdle()
            assertEquals("L-", vm.said())
            // Another list: what the older one said does not stand for it.
            val second = CompletableDeferred<Unit>()
            answers = {
                second.await()
                it
            }
            install(6, "b")
            testScheduler.advanceUntilIdle()
            assertEquals("??", vm.said())
            second.complete(Unit)
            testScheduler.advanceUntilIdle()
            assertEquals("-L", vm.said())
        }
    }

    @Test
    fun without_an_answer_it_is_asked_again_when_the_screen_opens_again() {
        install(5, "a")
        answers = { null }
        held { vm ->
            assertEquals("??", vm.said())
            answers = { StalkerwareMatcher.Answer(4, it.known) }
            vm.show(null)
            testScheduler.advanceUntilIdle()
            assertEquals("the answer of another list", "??", vm.said())
            answers = { StalkerwareMatcher.Answer(it.listAt, it.known.take(1)) }
            vm.show(null)
            testScheduler.advanceUntilIdle()
            assertEquals("one that is short", "??", vm.said())
            answers = { throw IOException("broken") }
            vm.show(null)
            testScheduler.advanceUntilIdle()
            assertEquals("??", vm.said())
            answers = { it }
            vm.show(null)
            testScheduler.advanceUntilIdle()
            assertEquals("L-", vm.said())
            assertEquals("let go every time", asked.size, released)
        }
    }

    @Test
    fun only_what_is_new_is_asked_for() {
        install(5, "c")
        held { vm ->
            rows.value = listOf(row("b"), row("c"))
            testScheduler.advanceUntilIdle()
            assertEquals("-L", vm.said())
            vm.show(null)
            rows.value = listOf(row("c"))
            testScheduler.advanceUntilIdle()
            assertEquals("L", vm.said())
            assertEquals(listOf(listOf(hash("a"), hash("b")), listOf(hash("c"))), asked)
        }
    }

    /** Whether there is a list is not known: neither is whether the file is in it. */
    @Test
    fun a_list_that_cannot_be_read_leaves_the_files_not_compared() =
        runTest {
            var broken = true
            val vm = model(installed.map { if (broken) throw IOException("unreadable") else HashSources(it) })
            try {
                testScheduler.runCurrent()
                assertEquals("??", vm.said())
                broken = false
                testScheduler.advanceUntilIdle()
                assertEquals("there is none", "--", vm.said())
            } finally {
                vm.close()
            }
        }

    /** One hash that is not one does not leave the rest without an answer. */
    @Test
    fun a_row_with_no_hash_is_not_asked_for() {
        rows.value = listOf(row("a"), row("b", sha256 = "not a hash"))
        install(5, "a")
        held { vm ->
            assertEquals("L?", vm.said())
            assertEquals(listOf(listOf(hash("a"))), asked)
        }
    }
}
