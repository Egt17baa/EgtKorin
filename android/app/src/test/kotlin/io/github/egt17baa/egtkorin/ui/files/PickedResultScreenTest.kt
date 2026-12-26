// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.DocumentCalls
import io.github.egt17baa.egtkorin.files.DocumentFacts
import io.github.egt17baa.egtkorin.files.DocumentMark
import io.github.egt17baa.egtkorin.files.FileDecision
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.MoveResult
import io.github.egt17baa.egtkorin.files.NoticeKind
import io.github.egt17baa.egtkorin.files.Notices
import io.github.egt17baa.egtkorin.files.OpenedFile
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.files.SaveAsOutcome
import io.github.egt17baa.egtkorin.files.toldOf
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * The one-off result screen of «Analizar archivo» and «Compartir» as the user sees it (Robolectric, Spanish), its view
 * model, and the quarantine's «Guardar como» in its view model (Plan 5b Task 24, spec §5.8).
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class PickedResultScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val calls = mutableListOf<String>()
    private val sha = "0123456789abcdef".repeat(4)
    private val id = "123e4567-e89b-12d3-a456-426614174000"
    private val log = RecordingLog()

    private fun hash(sha256: String? = sha) = FileHash(true, sha256, 1_024, null, sha256 != null, 0, nameRuleRan = true)

    @Suppress("LongParameterList") // Named defaults: each test sets only what it is about.
    private fun result(
        n: Int,
        verdict: FileVerdict?,
        canMove: Boolean = false,
        status: FileStatus = FileStatus.COMPLETE,
        findings: List<FileFinding> = emptyList(),
        issues: List<String> = emptyList(),
        name: String = "archivo$n.apk",
    ): PickedResult {
        val decision = verdict?.let { FileDecision(status, it, findings, issues) }
        val scan = verdict?.let { FileScanOutcome(hash(), null, null, emptyList(), null) }
        return PickedResult(Uri.parse("content://docs/$n"), name, scan, decision, canMove)
    }

    private fun show(state: PickedResultState) =
        rule.setContent {
            AuroraTheme {
                PickedResultScreen(
                    state,
                    PickedResultActions(onMove = { calls += "move:$it" }, onBack = { calls += "back" }),
                )
            }
        }

    private fun lazy(
        value: String,
        substring: Boolean = false,
    ): SemanticsNodeInteraction {
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(value, substring = substring))
        return rule.onNodeWithText(value, substring = substring)
    }

    private fun count(value: String) = rule.onAllNodesWithText(value, substring = true).fetchSemanticsNodes().size

    /**
     * Review NB-1: a picked APK with risk reasons shows its level only as a complete «Sin
     * coincidencias»; every other verdict and status lists the reasons under «Motivos» with no level, and the verdict's
     * title is the first heading after the screen's own. Over every value of both enums.
     */
    @Test
    fun a_picked_apk_shows_its_level_only_for_a_complete_no_match() {
        val pairs = FileVerdict.entries.flatMap { v -> FileStatus.entries.map { s -> v to s } }

        fun state(pair: Pair<FileVerdict, FileStatus>): PickedResultState {
            val base = result(1, pair.first, status = pair.second)
            val risk = Risk(RiskLevel.LOW, null, listOf(RiskReason.OVERLAY))
            return PickedResultState(results = listOf(base.copy(scan = base.scan?.copy(apkRisk = risk))))
        }
        var shown by mutableStateOf(state(pairs.first()))
        rule.setContent { AuroraTheme { PickedResultScreen(shown) } }
        val context = ApplicationProvider.getApplicationContext<Context>()
        for (pair in pairs) {
            shown = state(pair)
            rule.waitForIdle()
            val title = context.getString(FileTexts.verdictTitle(pair.first, pair.second, readEmpty = false))
            rule.assertApkLevelOnlyOnNoMatch(context, pair, context.getString(R.string.files_action_analyze), title)
        }
    }

    /**
     * D-4: a picked file read empty is titled «Leído vacío» and says once what was read and
     * to restart the phone before deleting it; never «Análisis parcial», never «Sin coincidencias», no «Lo que no se
     * pudo ver».
     */
    @Test
    fun a_picked_file_read_empty_says_what_was_read_and_to_restart_first() {
        val empty = result(1, FileVerdict.NO_MATCH, status = FileStatus.PARTIAL, issues = listOf("read_empty"))
        show(PickedResultState(total = 1, analysed = 1, results = listOf(empty)))

        val said =
            "EgtKorin leyó este archivo vacío (0 bytes), así que no pudo analizar nada de él y no sabe nada de " +
                "su contenido. Si debería tener contenido, reinicia el móvil antes de borrarlo, subirlo o compartirlo."
        lazy("Leído vacío")
        assertEquals("said once", 1, count(said))
        for (never in listOf("Análisis parcial", "Lo que no se pudo ver", "Sin coincidencias", "Mover a cuarentena")) {
            assertEquals(never, 0, count(never))
        }
    }

    @Test
    fun says_one_off_how_many_and_each_verdict_without_reassuring() {
        show(
            PickedResultState(
                total = 25,
                analysed = 20,
                results =
                    listOf(
                        result(1, FileVerdict.KNOWN_MALWARE, canMove = true),
                        result(2, FileVerdict.NO_MATCH),
                        result(
                            3,
                            FileVerdict.NO_MATCH,
                            status = FileStatus.PARTIAL,
                            issues = listOf("hash_only_format"),
                        ),
                        result(4, null, name = "roto‮kpa.pdf"),
                    ),
            ),
        )

        lazy("Este resultado es de una sola vez", substring = true)
        lazy("20 de 25 archivos analizados")
        lazy("Coincide con malware conocido")
        lazy("Sin coincidencias")
        lazy("Análisis parcial")
        lazy("Este formato solo se compara por su hash", substring = true)
        lazy("No se pudo analizar")
        lazy("EgtKorin solo reconoce archivos", substring = true)
        lazy("En un PDF, EgtKorin solo busca JavaScript fuera de las partes comprimidas del archivo.")
        assertEquals("a hostile name is cleaned", 0, count("‮"))
        for (word in listOf("seguro", "limpio", "virus", "malicioso")) assertEquals(word, 0, count(word))
    }

    @Test
    fun a_copy_nothing_proves_whole_is_partial_and_says_so() {
        // CRY-021: a pipe with no declared size.
        show(
            PickedResultState(
                total = 1,
                analysed = 1,
                results =
                    listOf(
                        result(
                            1,
                            FileVerdict.NO_MATCH,
                            status = FileStatus.PARTIAL,
                            issues = listOf(ProviderGate.SIZE_UNCONFIRMED),
                        ),
                    ),
            ),
        )

        lazy("Análisis parcial")
        lazy("No se pudo comprobar que el archivo llegó entero", substring = true)
        assertEquals("never «Sin coincidencias»", 0, count("Sin coincidencias"))
    }

    @Test
    fun move_offered_only_when_provider_supports_delete() {
        show(
            PickedResultState(
                total = 2,
                analysed = 2,
                results =
                    listOf(
                        result(1, FileVerdict.KNOWN_MALWARE, canMove = false),
                        result(
                            2,
                            FileVerdict.RISK,
                            canMove = true,
                            findings = listOf(FileFinding("office_macro", null)),
                        ),
                    ),
            ),
        )

        lazy("EgtKorin no puede borrar este archivo", substring = true)
        lazy("Contiene macros de Office", substring = true)
        lazy("Al restaurarlo tendrás que elegir dónde guardarlo.")
        assertEquals("one button: the risk's", 1, count("Mover a cuarentena"))
        lazy("Mover a cuarentena").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf("move:content://docs/2"), calls)
        assertEquals("all came: no count", 0, count("archivos analizados"))
    }

    @Test
    fun a_moved_file_says_so_and_a_failed_move_says_why() {
        val moved = result(1, FileVerdict.KNOWN_MALWARE)
        val failed = result(2, FileVerdict.RISK, canMove = true)
        show(
            PickedResultState(
                total = 1,
                analysed = 1,
                results = listOf(moved, failed),
                moved = setOf(moved.uri),
                rows = mapOf(moved.uri to "id"),
                said =
                    mapOf(
                        failed.uri to
                            MoveMessage(
                                FileTexts.messageName(failed.name),
                                FileMoveOutcome.NotMoved(MoveFailure.PROVIDER_REFUSED_DELETE),
                            ),
                    ),
            ),
        )
        lazy("«${FileTexts.messageName(moved.name)}» está ahora en la cuarentena.")
        val name = FileTexts.messageName(failed.name)
        lazy("No se pudo mover «$name»: EgtKorin no puede borrarlo de la app de la que viene.", substring = true)
        assertEquals("only the failed one's", 1, count("Mover a cuarentena"))
    }

    @Test
    fun a_moved_file_whose_provider_did_not_answer_says_to_delete_it_there() {
        val left = result(1, FileVerdict.KNOWN_MALWARE).copy(sourceLeft = true)
        val row = mapOf(left.uri to "id")
        show(PickedResultState(total = 1, analysed = 1, results = listOf(left), moved = setOf(left.uri), rows = row))
        lazy("está en la cuarentena, pero puede que siga también en la app de la que viene.", substring = true)
        assertEquals("one sentence, not two", 0, count("EgtKorin no puede borrar este archivo"))
        assertEquals(0, count("Mover a cuarentena"))
    }

    // --- The view models ---

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: io.github.egt17baa.egtkorin.files.FileSource.Path): OpenedFile {
                error("not used")
            }

            override suspend fun hash(file: OpenedFile): FileHash = error("not used")

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome = error("not used")

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    @Test
    fun picked_model_counts_what_came_and_refuses_what_accept_refuses() =
        runTest {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scans =
                PickedScans(
                    engine = engine,
                    gate = ProviderGate(NoCalls, File(System.getProperty("java.io.tmpdir"), "picked-unused")),
                    hold = { _, _, _, _, _ -> MoveResult.Changed },
                    markTold = {},
                    isDocumentUri = { false },
                    dispatcher = dispatcher,
                )
            val vm = PickedResultViewModel(scans, dispatcher, log)
            val uris = (1..3).map { Uri.parse("content://docs/$it") }

            vm.scan(uris, total = 5) { false }
            assertTrue(vm.state.value.scanning)
            testScheduler.advanceUntilIdle()

            assertEquals(0, vm.state.value.analysed)
            assertEquals(5, vm.state.value.total)
            assertTrue(
                vm.state.value.results
                    .isEmpty(),
            )
            vm.move(uris.first())
            testScheduler.advanceUntilIdle()
            assertTrue("nothing shown: nothing to move", vm.state.value.run { said.isEmpty() && late.isEmpty() })
            assertEquals(null, vm.state.value.moving)
            vm.close()
        }

    /**
     * Review M-4: the picked batch names the installed hash list's sources only while the generation installed when
     * it began is the installed one; another generation installed since, or an unknown one, names none.
     */
    @Test
    fun picked_batch_names_sources_only_of_the_generation_it_began_with() =
        runTest {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scans =
                PickedScans(
                    engine = engine,
                    gate = ProviderGate(NoCalls, File(System.getProperty("java.io.tmpdir"), "picked-unused")),
                    hold = { _, _, _, _, _ -> MoveResult.Changed },
                    markTold = {},
                    isDocumentUri = { false },
                    dispatcher = dispatcher,
                )
            val installed = MutableStateFlow(HashSources(PICKED_LIST_AT, listOf("ESET")))
            val vm = PickedResultViewModel(scans, dispatcher, log, installed)

            vm.scan(listOf(Uri.parse("content://docs/1"))) { false }
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("ESET"), vm.state.value.hashSources)

            installed.value = HashSources(PICKED_LIST_AT + 1, listOf("ESET"))
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<String>(), vm.state.value.hashSources)

            installed.value = HashSources(null, listOf("ESET"))
            vm.scan(listOf(Uri.parse("content://docs/2"))) { false }
            testScheduler.advanceUntilIdle()
            assertEquals(emptyList<String>(), vm.state.value.hashSources)
            vm.close()
        }

    private fun picked(rowId: String = id) =
        QuarantineEntity(
            id = rowId,
            storedName = "$rowId.q",
            originalName = "factura‮fdp.apk muy largo para la lista de la pantalla de cuarentena.apk",
            originalDir = null,
            origin = QuarantineOrigin.PICKED,
            addedMs = 1,
            reason = QuarantineReason.KNOWN_MALWARE,
            findings = emptyList(),
            sha256 = sha,
            size = 10,
            state = QuarantineState.HELD,
            restoreTarget = null,
            restoreDev = null,
            restoreIno = null,
            alertedKind = null,
        )

    /** The names kept to be told. */
    private val behind = mutableListOf<String>()

    @Test
    fun picked_restore_uses_create_document() =
        runTest {
            val document = Uri.parse("content://downloads/document/7")
            var outcome = SaveAsOutcome(RestoreResult.Restored(""), "factura.apk")
            val vm = pickedModel { outcome }
            testScheduler.advanceUntilIdle()
            assertEquals("a dead process's document is said at once", listOf("settle"), calls)
            assertEquals(listOf("medio.apk"), vm.state.value.notices.leftBehind.names)
            val item =
                vm.state.value.items
                    .single()
            assertTrue("the whole name for «Guardar como»", item.saveName.endsWith("cuarentena.apk"))
            assertTrue("no direction characters", '‮' !in item.saveName)

            vm.saveAs(id, document)
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("settle", "saveAs:$id:$document"), calls)
            assertEquals(
                QuarantineMessage.Restored(FileTexts.messageName("factura.apk")),
                vm.state.value.messages
                    .last(),
            )

            outcome =
                SaveAsOutcome(
                    RestoreResult.Kept(RestoreResult.Kept.HASH_MISMATCH),
                    "factura.apk",
                )
            behind += "factura.apk"
            vm.saveAs(id, document)
            testScheduler.advanceUntilIdle()
            val name = FileTexts.messageName(picked().originalName)
            assertTrue("the extension is kept: $name", name.endsWith(".apk\u2069"))
            assertEquals(
                QuarantineMessage.Kept(name, RestoreResult.Kept.HASH_MISMATCH),
                vm.state.value.messages
                    .last(),
            )
            val said = toldOf("medio.apk", "factura.apk")
            assertEquals(said, vm.state.value.notices.leftBehind)
            vm.closeNotices(NoticeKind.LEFT_BEHIND, said)
            testScheduler.advanceUntilIdle()
            assertEquals(Notices(), vm.state.value.notices)

            outcome = SaveAsOutcome(null, null)
            vm.saveAs(id, document)
            testScheduler.advanceUntilIdle()
            assertEquals(
                "a restore that threw: not known",
                QuarantineMessage.RestoreUnknown(name),
                vm.state.value.messages
                    .last(),
            )

            vm.delete(id)
            testScheduler.advanceUntilIdle()
            assertEquals("settled before a delete", listOf("settle", "delete:$id"), calls.takeLast(2))
            vm.close()
        }

    private fun TestScope.pickedModel(outcome: () -> SaveAsOutcome): QuarantineViewModel =
        QuarantineViewModel(
            QuarantineSources(
                rows = MutableStateFlow(listOf(picked())),
                restore = { error("a picked file has no folder") },
                delete = {
                    calls += "delete:$it"
                    true
                },
                saveAs = { held, into ->
                    calls += "saveAs:$held:$into"
                    outcome()
                },
                settle = {
                    calls += "settle"
                    if (calls.size == 1) behind += "medio.apk"
                },
                notices = { Notices(leftBehind = toldOf(*behind.toTypedArray())) },
                closeNotices = { _, told -> behind -= told.names.toSet() },
            ),
            StandardTestDispatcher(testScheduler),
            log,
        )
}

/** A provider that is never called: every URI of the test is refused before it gets that far. */
private object NoCalls : DocumentCalls {
    override fun facts(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentFacts = error("never called")

    override fun open(
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor = error("never called")

    override fun deletes(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean = error("never called")

    override fun mark(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentMark = error("never called")

    override fun delete(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean = error("never called")

    override fun inside(uri: Uri): Boolean = error("never called")

    override fun checkError(pfd: ParcelFileDescriptor) = Unit

    override fun regularFileSize(pfd: ParcelFileDescriptor): Long? = error("never called")
}

private const val PICKED_LIST_AT = 1_700_000_000L
