// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.FakeDocumentCalls
import io.github.egt17baa.egtkorin.files.FileDecision
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileIdentity
import io.github.egt17baa.egtkorin.files.FilePage
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.FileSource
import io.github.egt17baa.egtkorin.files.LargeLook
import io.github.egt17baa.egtkorin.files.LargeLooks
import io.github.egt17baa.egtkorin.files.LargeRead
import io.github.egt17baa.egtkorin.files.LookEnd
import io.github.egt17baa.egtkorin.files.OpenedFile
import io.github.egt17baa.egtkorin.files.ParsedAnalysis
import io.github.egt17baa.egtkorin.files.PhoneFile
import io.github.egt17baa.egtkorin.files.PickedLarge
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/** What the card of a picked or shared file over 256 MiB says and offers, and its view model. */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w411dp-h4000dp")
class PickedLargeScreenTest {
    @get:Rule
    val rule = createComposeRule()

    @get:Rule
    val tmp = TemporaryFolder()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val uri = Uri.parse("content://provider/document/1")
    private val file = PhoneFile(FileIdentity(1, 2, 3, 4, 5, 6), "/storage/emulated/0/a.zip")

    private fun count(text: Int): Int {
        rule.waitForIdle()
        return rule.onAllNodesWithText(context.getString(text), substring = true).fetchSemanticsNodes().size
    }

    /** The button, and not the text that names it. */
    private fun buttons(): Int {
        rule.waitForIdle()
        return rule.onAllNodesWithText("Mirar ahora").fetchSemanticsNodes().size
    }

    private fun result(
        large: PickedLarge,
        issue: String,
        verdict: FileVerdict = FileVerdict.NO_MATCH,
        list: Boolean = true,
    ) = PickedResult(
        uri,
        "a.zip",
        FileScanOutcome(FileHash(list, "ab".repeat(32), 9, null, false, 0, true), null, null, emptyList(), null),
        FileDecision(FileStatus.PARTIAL, verdict, emptyList(), listOf(issue)),
        canMove = false,
        large = large,
    )

    private val waiting = result(PickedLarge(file, cursor = ""), "large_waiting")

    private fun state(
        result: PickedResult,
        look: LargeLook? = null,
    ) = PickedResultState(batch = 3, total = 1, analysed = 1, results = listOf(result), look = look)

    @Test
    fun one_that_can_be_looked_inside_offers_it() {
        var state by mutableStateOf(state(waiting))
        val looks = mutableListOf<Uri>()
        var cancels = 0
        rule.setContent {
            val actions = PickedResultActions(onLook = looks::add, onCancelLook = { cancels++ })
            AuroraTheme { PickedResultScreen(state, actions) }
        }
        assertEquals(1, count(R.string.files_verdict_partial))
        assertEquals(1, count(R.string.files_large_picked))
        assertEquals(1, count(R.string.files_large_look_now_battery))
        assertEquals(0, count(R.string.files_detail_not_seen))
        rule.onNodeWithText("Mirar ahora").performClick()
        assertEquals(listOf(uri), looks)

        val name = "picked 3 $uri"
        state = state(waiting, LargeLook(name, examined = 2))
        rule.onNodeWithText("2 archivos de dentro mirados").assertExists()
        rule.onNodeWithText("Cancelar").performClick()
        assertEquals(1, cancels)

        val whys =
            mapOf(
                LookEnd.CANCELLED to R.string.files_large_cancelled_picked,
                LookEnd.HOT to R.string.files_large_paused_heat,
                LookEnd.OTHER to null,
            )
        for ((end, why) in whys) {
            state = state(waiting, LargeLook(name, end = end))
            whys.values.filterNotNull().forEach { assertEquals("$end", if (it == why) 1 else 0, count(it)) }
            assertEquals("nobody tries again later", 0, count(R.string.files_large_paused_next))
            assertEquals(1, buttons())
        }
        state = state(waiting, LargeLook("picked 2 $uri"))
        assertEquals("of another batch", 1, buttons())
    }

    @Test
    fun one_that_cannot_says_why_and_offers_nothing() {
        val served = PickedLarge(null)
        var state by mutableStateOf(state(result(served, "structure_too_large")))
        rule.setContent { AuroraTheme { PickedResultScreen(state) } }
        assertEquals(1, count(R.string.files_large_picked_hash_only))
        assertEquals(0, count(R.string.files_detail_not_seen))
        assertEquals(0, buttons())

        // Not compared with a list: it does not say that it was.
        state = state(result(served, "structure_too_large", list = false))
        assertEquals(0, count(R.string.files_large_picked_hash_only))
        assertEquals(1, count(R.string.files_issue_structure_too_large))
        state = state(result(PickedLarge(file, cursor = ""), "large_waiting", list = false))
        assertEquals(0, count(R.string.files_large_picked))
        assertEquals(1, buttons())

        // Known malware waits for nothing.
        state = state(result(PickedLarge(file, cursor = "1"), "large_waiting", FileVerdict.KNOWN_MALWARE))
        assertEquals(0, count(R.string.files_large_picked))
        assertEquals(0, buttons())
        assertEquals(0, count(R.string.files_detail_not_seen))
    }

    // --- The view model ---

    private val calls = FakeDocumentCalls()

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile = error("not by its path")

            override fun identity(file: OpenedFile) = calls.identity(file.pfd)

            override suspend fun hash(file: OpenedFile): FileHash = error("never copied")

            override suspend fun hashRead(
                name: String,
                sha256: String,
                size: Long,
            ) = FileHash(true, sha256, size, null, false, 0, nameRuleRan = true)

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ) = FileScanOutcome(hash, null, null, emptyList(), null, waiting = "")

            override suspend fun page(
                file: OpenedFile,
                hash: FileHash,
                cursor: String,
                pageMs: Long,
                budgetMs: Long,
            ): FilePage {
                val analysis = ParsedAnalysis("zip", emptyList(), emptyList(), null, emptyList())
                return FilePage(FileScanOutcome(hash, analysis, null, emptyList(), null), null, changed = false)
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    @Test
    fun the_look_of_a_card_is_of_its_batch() =
        runTest {
            val dispatcher = StandardTestDispatcher(testScheduler)
            calls.documents[uri] = File(tmp.root, "doc").apply { writeText("x".repeat(100)) }
            val scans =
                PickedScans(
                    engine = engine,
                    gate = ProviderGate(calls, File(tmp.root, "picked"), copyCap = 16),
                    hold = { _, _, _, _, _ -> error("never held") },
                    markTold = {},
                    isDocumentUri = { false },
                    dispatcher = dispatcher,
                    emulated = { true },
                )
            val look = MutableStateFlow<LargeLook?>(null)
            val reads = mutableListOf<LargeRead>()
            var cancels = 0
            val looks =
                LargeLooks(look, cancel = { cancels++ }, read = { name, read ->
                    look.value = LargeLook(name)
                    reads += read
                })
            val lists = MutableStateFlow(HashSources(5))
            val vm = PickedResultViewModel(scans, dispatcher, RecordingLog(), lists, looks = looks)

            fun settle(done: () -> Boolean) {
                // The gate reads on its own threads.
                repeat(200) {
                    testScheduler.runCurrent()
                    if (done()) return
                    Thread.sleep(5)
                }
                error("never got there: ${vm.state.value}")
            }
            vm.look(uri)
            vm.scan(listOf(uri))
            settle { !vm.state.value.scanning }
            assertEquals(5L, vm.state.value.listShownAt)
            vm.cancelLook()
            vm.look(uri)
            settle { vm.state.value.look != null }
            vm.look(uri)
            assertEquals("once", 1, reads.size)
            assertEquals(0, cancels)
            assertTrue(
                vm.state.value
                    .lookAt(uri)
                    ?.running == true,
            )

            // Another list before its end: no date is said of what was compared.
            lists.value = HashSources(6)
            val done = mutableListOf<Boolean>()
            backgroundScope.launch { done += reads.single()({ true }, {}) }
            settle { done.isNotEmpty() }
            assertEquals(listOf(true), done)
            settle {
                vm.state.value.results
                    .single()
                    .decision
                    ?.status == FileStatus.COMPLETE
            }
            assertNull(vm.state.value.listShownAt)

            vm.scan(listOf(uri))
            assertEquals("its batch is gone", 1, cancels)
            settle { !vm.state.value.scanning }
            vm.close()
        }
}
