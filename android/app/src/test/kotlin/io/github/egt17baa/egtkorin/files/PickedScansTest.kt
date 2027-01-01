// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.core.ENGINE_ANALYZER_VERSION
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileNotFoundException
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * «Analizar archivo» and «Compartir» (Plan 5b Task 24, spec §5.8): one-off results over a fake engine, the real
 * [ProviderGate] over a fake provider whose calls may block for real (a latch, as a Binder call that never returns),
 * and the real quarantine with its fakes; then the real engine over real `ContentProvider`s through the real resolver.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One scene per test, over the same provider and quarantine.
class PickedScansTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val cutter = Cutter()
    private val fs = FakeQuarantineFs(cutter)
    private val dao = FakeQuarantineDao(cutter)
    private val restored = FakeRestoredFileDao(cutter)
    private val results = FakeFileScanDao(cutter)
    private var nextId = 0
    private val opened = CopyOnWriteArrayList<OpenedFile>()
    private val calls = FakeDocumentCalls()

    @After
    fun closeAll() {
        calls.hang.countDown()
        StallProvider.hang.countDown()
        opened.forEach { it.close() }
    }

    private val quarantine by lazy {
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = dao,
            restored = restored,
            fs = fs,
            results = results,
            sharedRoots = { listOf(tmp.root) },
            access = StorageAccess { true },
            notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
            saveAsUnsettled = { false },
            clock = { 1_000L },
            ids = { "id${++nextId}" },
            restoredSuffix = { "restaurado" },
        )
    }

    private val staging by lazy { File(tmp.root, "cache/picked") }
    private val gate by lazy { ProviderGate(calls, staging) }

    // --- A fake engine: it only ever sees the private copy; known hashes and findings are set per test ---

    private val known = mutableSetOf<String>()

    /** The stalkerware list, and how often it was let go. */
    private val listed = mutableSetOf<String>()
    private var secondListAt: Long? = null
    private val released = AtomicInteger()
    private var findings = emptyList<FileFinding>()
    private val scanning = AtomicInteger()
    private val mostScanning = AtomicInteger()
    private var scanDelayMs = 0L
    private val hashes = AtomicInteger()

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile = error("PickedScans opens nothing itself")

            override suspend fun hash(file: OpenedFile): FileHash {
                val copy = checkNotNull(file.temp) { "only the private copy is ever hashed" }
                assertTrue("the copy is private", copy.startsWith(staging))
                val bytes = copy.readBytes()
                val sha = sha(bytes)
                hashes.incrementAndGet()
                return FileHash(true, sha, bytes.size.toLong(), null, sha in known, 0, nameRuleRan = true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome {
                mostScanning.accumulateAndGet(scanning.incrementAndGet(), ::maxOf)
                try {
                    if (scanDelayMs > 0) delay(scanDelayMs)
                } finally {
                    scanning.decrementAndGet()
                }
                return FileScanOutcome(
                    hash,
                    ParsedAnalysis("other", findings, emptyList(), null, emptyList()),
                    null,
                    emptyList(),
                    null,
                    secondListAt?.let { StalkerwareFileAnswer(it, hash.sha256 in listed, emptyList(), whole = true) },
                )
            }

            override fun releaseStalkerware() {
                released.incrementAndGet()
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    private fun document(
        n: Int,
        content: String = "content $n",
    ): Uri {
        val uri = Uri.parse("content://provider/document/$n")
        calls.documents[uri] = File(tmp.root, "doc$n").apply { writeText(content) }
        return uri
    }

    private var isDocument: (Uri) -> Boolean = { true }
    private val marks = mutableListOf<String>()

    private fun scans(
        budgetMs: Long = PickedScans.FILE_BUDGET_MS,
        through: ProviderGate = gate,
    ) = PickedScans(
        engine,
        through,
        quarantine::moveAnswered,
        { id -> marks += id },
        { isDocument(it) },
        budgetMs,
        untell = { id -> marks -= id },
    )

    @Before
    fun resetProviders() {
        PipeProvider.modes.clear()
        FlagsProvider.fail = false
    }

    private fun assertNothingStored() {
        assertTrue("quarantine rows: ${dao.rows.value}", dao.rows.value.isEmpty())
        assertTrue("result rows: ${results.rows.value}", results.rows.value.isEmpty())
        assertTrue("restored rows: ${restored.rows}", restored.rows.isEmpty())
    }

    private fun assertNotRead(result: PickedResult) {
        assertNull("nothing read is ever a verdict", result.scan)
        assertEquals(FileVerdict.UNSCANNED, result.decision?.verdict)
        assertEquals("«No se pudo leer el archivo entero»", listOf("unreadable"), result.decision?.issues)
        assertFalse(result.canMove)
    }

    /** Waits (for real) until a provider call is blocked inside the fake provider. */
    private fun awaitBlocked() = assertTrue("a call blocked", calls.entered.tryAcquire(10, TimeUnit.SECONDS))

    /** Another capture, as the file queue's: a path moved to the quarantine, which takes its lock. */
    private suspend fun capture(): MoveResult {
        val f = File(tmp.root, "Download/capture.apk").apply { parentFile!!.mkdirs() }.also { it.writeText("capture") }
        val file =
            OpenedFile(
                ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY),
                FakeQuarantineFs.identityOf(f),
                f.name,
                null,
            ).also { opened += it }
        return quarantine.move(file, FileSource.Path(f), sha("capture"), QuarantineReason.KNOWN_MALWARE, emptyList())
    }

    // --- Tests ---

    @Test
    fun picked_match_not_moved_stored_or_counted() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans()

            assertEquals(1, scans.scan(listOf(uri)))

            val result = scans.shown().single()
            assertEquals(FileVerdict.KNOWN_MALWARE, result.decision?.verdict)
            assertEquals("evil.apk", result.name)
            assertTrue("offered, never done", result.canMove)
            assertTrue("the document is still there", uri in calls.documents)
            assertTrue("nothing deleted", calls.deletes.isEmpty())
            assertTrue("the private copy is gone", staging.listFiles().orEmpty().isEmpty())
            assertEquals("its room is free again", 0L, gate.inFlightBytes)
            assertNothingStored()
        }

    @Test
    fun picked_file_is_compared_too() =
        runBlocking {
            val match = document(1)
            secondListAt = 5
            listed += sha("content 1")
            val scans = scans()
            scans.scan(listOf(match, document(2)))

            val (first, second) = scans.shown()
            assertEquals(FileVerdict.RISK, first.decision?.verdict)
            assertEquals(listOf(FileFinding("stalkerware_list_match", null)), first.decision?.findings)
            assertEquals(5L, first.scan?.stalkerware?.stamp)
            assertEquals(FileVerdict.NO_MATCH, second.decision?.verdict)
            assertTrue("the document is still there", match in calls.documents)
            assertEquals("its list goes with the batch", 1, released.get())
            assertNothingStored()
        }

    /** A move asked on the card of one batch never acts on the next one's, also of the same document. */
    @Test
    fun a_move_of_an_earlier_batch_moves_nothing() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans()
            scans.scan(listOf(uri), batch = 1)
            scans.scan(listOf(uri), batch = 2)
            assertEquals(2, scans.results.value.id)

            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), scans.move(uri, batch = 1))

            assertTrue("the document is still there", uri in calls.documents)
            assertNothingStored()
        }

    @Test
    fun a_pipe_cut_short_with_no_declared_size_is_a_partial_analysis() =
        runBlocking {
            // CRY-021: the copy is a prefix of the document; nothing says so but the missing size.
            val uri = document(1, "the whole document, of which only a prefix arrives")
            calls.declaresSize = false
            calls.pipeEndsAfter = 9
            val scans = scans()

            scans.scan(listOf(uri))

            val result = scans.shown().single()
            assertEquals("the prefix was what was analysed", sha("the whole".toByteArray()), result.scan?.hash?.sha256)
            assertEquals("«Análisis parcial», never «Sin coincidencias»", FileStatus.PARTIAL, result.decision?.status)
            assertEquals(FileVerdict.NO_MATCH, result.decision?.verdict)
            assertEquals(listOf(ProviderGate.SIZE_UNCONFIRMED), result.decision?.issues)
            assertTrue("the private copy is gone", staging.listFiles().orEmpty().isEmpty())
            assertNothingStored()
        }

    @Test
    fun a_whole_pipe_with_no_declared_size_is_still_partial_and_a_match_still_counts() =
        runBlocking {
            val clean = document(1)
            val match = document(2)
            known += sha("content 2")
            calls.declaresSize = false
            calls.pipeEndsAfter = "content 1".length
            val scans = scans()

            scans.scan(listOf(clean, match))

            val (first, second) = scans.shown()
            assertEquals("nothing proves it arrived whole", FileStatus.PARTIAL, first.decision?.status)
            assertEquals(FileVerdict.NO_MATCH, first.decision?.verdict)
            assertEquals(listOf(ProviderGate.SIZE_UNCONFIRMED), first.decision?.issues)
            assertEquals("what was read is known malware", FileVerdict.KNOWN_MALWARE, second.decision?.verdict)
            assertEquals(FileStatus.PARTIAL, second.decision?.status)
            assertTrue("a match may still be moved", second.canMove)
        }

    @Test
    fun a_regular_file_with_no_declared_size_is_complete() =
        runBlocking {
            val uri = document(1)
            calls.declaresSize = false
            val scans = scans()

            scans.scan(listOf(uri))

            val result = scans.shown().single()
            assertEquals("its own size, read from the descriptor", FileStatus.COMPLETE, result.decision?.status)
            assertEquals(FileVerdict.NO_MATCH, result.decision?.verdict)
            assertTrue(result.decision!!.issues.isEmpty())
        }

    @Test
    fun move_offered_only_when_provider_supports_delete() =
        runBlocking {
            val match = document(1)
            val clean = document(2)
            known += sha("content 1")
            calls.deletable = { false }
            val refused = scans()
            refused.scan(listOf(match, clean))
            assertEquals(listOf(false, false), refused.shown().map { it.canMove })
            assertTrue("not offered: not moved", refused.move(match) is MoveResult.NotMoved)

            calls.deletable = { it == match }
            isDocument = { false }
            val notDocument = scans()
            notDocument.scan(listOf(match))
            assertFalse(
                "not a DocumentsProvider's document",
                notDocument
                    .shown()
                    .single()
                    .canMove,
            )

            isDocument = { true }
            val allowed = scans()
            allowed.scan(listOf(match, clean))
            assertEquals("only a match or a risk", listOf(true, false), allowed.shown().map { it.canMove })

            findings = listOf(FileFinding("office_macro", null))
            calls.deletable = { true }
            allowed.scan(listOf(clean))
            val risk = allowed.shown().single()
            assertEquals(FileVerdict.RISK, risk.decision?.verdict)
            assertTrue("a risk may be moved by the user", risk.canMove)
            assertNothingStored()
        }

    @Test
    fun provider_flags_are_read_from_the_document() =
        runBlocking {
            val context = ApplicationProvider.getApplicationContext<Context>()
            val device = AndroidDocumentCalls(context.contentResolver)
            FlagsProvider.flags = DocumentsContract.Document.FLAG_SUPPORTS_DELETE
            Robolectric.setupContentProvider(FlagsProvider::class.java, "flags")
            val uri = Uri.parse("content://flags/document/1")
            assertTrue(device.deletes(uri, CancellationSignal()))
            FlagsProvider.flags = DocumentsContract.Document.FLAG_SUPPORTS_WRITE
            assertFalse(device.deletes(uri, CancellationSignal()))
            FlagsProvider.flags = null
            val noFlags = device.deletes(uri, CancellationSignal())
            assertFalse("no FLAGS column: not a document that can be deleted", noFlags)
            FlagsProvider.fail = true
            val real = ProviderGate(device, staging)
            assertFalse("a provider that throws cannot delete", real.deletes(uri, 5_000))
        }

    @Test
    fun picked_move_uses_delete_document() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans()
            scans.scan(listOf(uri))

            val moved = scans.move(uri)

            assertTrue("moved: $moved", moved is MoveResult.Moved)
            assertEquals("the provider deleted the document", listOf(uri), calls.deletes)
            assertFalse(uri in calls.documents)
            val row =
                dao.rows.value.values
                    .single()
            assertEquals(QuarantineOrigin.PICKED, row.origin)
            assertNull("no folder", row.originalDir)
            assertEquals("evil.apk", row.originalName)
            assertEquals(QuarantineReason.KNOWN_MALWARE, row.reason)
            assertEquals(QuarantineState.HELD, row.state)
            assertEquals("the user moved it: no «movido» alert", listOf(row.id), marks)
            val shown = scans.shown().single()
            assertFalse("not offered twice", shown.canMove)
            assertFalse("its provider deleted it", shown.sourceLeft)
            assertTrue("no result row", results.rows.value.isEmpty())
            assertTrue("no private copy left", staging.listFiles().orEmpty().isEmpty())
        }

    /**
     * Anything but an answer of its provider keeps the copy, and the user is told that the document may still be there:
     * «there is none» is not proof of a delete either, as a provider may say it of a document that it has.
     */
    @Test
    fun a_delete_that_is_not_answered_keeps_the_copy() =
        runBlocking {
            val none = FileNotFoundException("made up")
            for (failure in listOf(null, none, IllegalArgumentException(none), SecurityException("made up"))) {
                val uri = document(1)
                known += sha("content 1")
                calls.deleteAnswer = false
                calls.deleteFailure = failure
                val scans = scans()
                scans.scan(listOf(uri))

                val moved = scans.move(uri)

                assertTrue("$failure: $moved", moved is MoveResult.Moved && moved.sourceLeft)
                val shown = scans.shown().single()
                assertTrue("$failure", shown.sourceLeft && !shown.canMove)
                val row =
                    dao.rows.value.values
                        .single()
                assertEquals("$failure", QuarantineState.HELD, row.state)
                assertEquals("content 1", quarantine.storedFile(row).readText())
                assertTrue(uri in calls.documents)
                dao.rows.value = emptyMap()
            }
        }

    /**
     * The quarantine throws while it takes the copy in: nobody knows, and the user is never told to delete the
     * document, which may be the only one left.
     */
    @Test
    fun a_quarantine_that_throws_is_not_known_and_the_document_is_not_spare() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = PickedScans(engine, gate, { _, _, _, _, _ -> error("made up") }, {}, { true })
            scans.scan(listOf(uri))

            assertNull(scans.move(uri))
            val shown = scans.shown().single()
            assertFalse(shown.sourceLeft)
            assertTrue("its card does not send the user to delete it", shown.canMove)
            assertTrue(uri in calls.documents)
            assertTrue("never asked to delete", calls.deletes.isEmpty())
        }

    /**
     * A delete, or a write of «Guardar como», that nobody waits for any more is still inside the document's provider:
     * what is read now may not be what is deleted later. Nothing is read, held or deleted until it has returned.
     */
    @Test
    fun a_document_with_a_call_left_inside_is_not_moved_until_it_returns() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans()
            scans.scan(listOf(uri))
            calls.opens.clear()
            calls.inside += uri

            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), scans.move(uri))
            assertTrue("not read, not deleted", calls.opens.isEmpty() && calls.deletes.isEmpty())
            assertTrue(uri in calls.documents)
            assertNothingStored()
            assertTrue("offered again", scans.shown().single().canMove)

            calls.inside.clear()
            assertTrue(scans.move(uri) is MoveResult.Moved)
            assertFalse(uri in calls.documents)
        }

    /** [uri] moved with a provider that says [marked] of it; its answer, and whether its delete was asked. */
    private suspend fun movedWith(marked: (DocumentMark, Int) -> DocumentMark): Pair<MoveResult?, Boolean> {
        val uri = document(1)
        known += sha("content 1")
        val scans = scans()
        scans.scan(listOf(uri))
        listOf(calls.opens, calls.deletes, calls.looks).forEach { it.clear() }
        calls.marked = marked
        val moved = scans.move(uri)
        assertEquals("looked at before it is opened", 0, calls.looks.first())
        assertEquals("read once", listOf(uri), calls.opens.toList())
        val row =
            dao.rows.value.values
                .single()
        assertEquals("the copy is held", "content 1", quarantine.storedFile(row).readText())
        assertEquals("$moved", calls.deletes.isEmpty(), uri in calls.documents)
        dao.rows.value = emptyMap()
        return moved to calls.deletes.isNotEmpty()
    }

    /** Somebody wrote in it since its copy was read: what is there now is held by nobody, and it is not deleted. */
    @Test
    fun a_document_that_changed_after_its_copy_is_not_deleted() =
        runBlocking {
            val changes: Map<String, (DocumentMark) -> DocumentMark> =
                mapOf(
                    "size" to { it.copy(size = 99) },
                    "date" to { it.copy(modifiedMs = 99) },
                    "date gone" to { it.copy(modifiedMs = null) },
                    "size gone" to { it.copy(size = null) },
                    "nothing said" to { throw SecurityException("made up") },
                )
            for ((what, change) in changes) {
                val (moved, asked) = movedWith { now, n -> if (n == 0) now else change(now) }
                assertFalse("$what: not asked", asked)
                assertTrue("$what: $moved", moved is MoveResult.Moved && moved.sourceLeft)
            }
            val (moved, asked) = movedWith { now, n -> if (n == 0) throw SecurityException("made up") else now }
            assertFalse("not known before: not asked", asked)
            assertTrue("$moved", moved is MoveResult.Moved && moved.sourceLeft)
        }

    /** What the provider never gave says nothing: the document is deleted as it always was. */
    @Test
    fun a_document_without_a_date_is_deleted() =
        runBlocking {
            val says: List<(DocumentMark, Int) -> DocumentMark> =
                listOf(
                    { now, _ -> now },
                    { now, _ -> now.copy(modifiedMs = null) },
                    { now, _ -> now.copy(size = null) },
                    { _, _ -> DocumentMark(null, null) },
                    { now, n -> if (n == 0) DocumentMark(null, null) else now },
                )
            for ((n, marked) in says.withIndex()) {
                val (moved, asked) = movedWith(marked)
                assertTrue("$n", asked)
                assertEquals("$n", false, (moved as MoveResult.Moved).sourceLeft)
            }
        }

    // --- The screen closes while a file is being moved ---

    /** A scanned match, to be moved by a caller that goes away. */
    private suspend fun shownMatch(): Pair<PickedScans, Uri> {
        val uri = document(1)
        known += sha("content 1")
        return scans().also { it.scan(listOf(uri)) } to uri
    }

    /** What nobody is shown: the copy is held, its document is gone, and the «movido» alert is left to say it. */
    @Test
    fun a_screen_that_closes_while_the_copy_is_being_held_still_deletes_the_document() =
        runBlocking {
            val (scans, uri) = shownMatch()
            cutter.pauseAt = "row HELD"
            val move = async(Dispatchers.Default) { scans.move(uri) }
            withTimeout(10_000) { cutter.paused.await() }
            move.cancelAndJoin()

            assertEquals("its provider was asked", listOf(uri), calls.deletes)
            assertFalse("not left in its app, untold", uri in calls.documents)
            val row =
                dao.rows.value.values
                    .single()
            assertEquals(QuarantineState.HELD, row.state)
            assertTrue("the alert of a moved file says it", marks.isEmpty())
            assertTrue("no private copy left", staging.listFiles().orEmpty().isEmpty())
        }

    /** Its provider's answer still counts: without one the alert does not say that the file was set apart. */
    @Test
    fun a_screen_that_closes_while_the_provider_is_asked_still_ends_the_move() =
        runBlocking {
            for (answer in listOf(true, false)) {
                val (scans, uri) = shownMatch()
                calls.deleteAnswer = answer
                calls.deleteHangs = true
                val move = async(Dispatchers.Default) { scans.move(uri) }
                awaitBlocked()
                move.cancel()
                assertFalse("not abandoned: $answer", move.isCompleted)
                calls.release()
                withTimeout(10_000) { move.join() }

                assertEquals("$answer", !answer, uri in calls.documents)
                val row =
                    dao.rows.value.values
                        .single()
                assertEquals("$answer", QuarantineState.HELD, row.state)
                assertEquals("the alert says it: $answer", if (answer) emptyList() else listOf(row.id), marks)
                dao.rows.value = emptyMap()
                marks.clear()
            }
        }

    /** Whether the document is still in its app is not known: no alert says that the file was set apart. */
    @Test
    fun a_screen_that_closes_before_a_provider_that_never_answers_leaves_no_alert_to_say_more() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans(budgetMs = 500)
            scans.scan(listOf(uri))
            calls.deleteHangs = true
            val move = async(Dispatchers.Default) { scans.move(uri) }
            awaitBlocked()
            move.cancel()
            withTimeout(10_000) { move.join() }

            val row =
                dao.rows.value.values
                    .single()
            assertEquals("the copy may be the only one", QuarantineState.HELD, row.state)
            assertEquals(listOf(row.id), marks)
        }

    /** Before the copy is held nothing has begun: neither while the document is read, nor in the wait for a turn. */
    @Test
    fun a_screen_that_closes_before_the_copy_is_held_moves_nothing() =
        runBlocking {
            val (scans, uri) = shownMatch()
            calls.openHangs = true
            val reading = async(Dispatchers.Default) { scans.move(uri) }
            awaitBlocked()
            reading.cancel()
            calls.openHangs = false
            calls.release()
            withTimeout(10_000) { reading.join() }
            assertTrue("never asked to delete", calls.deletes.isEmpty())
            assertNothingStored()

            // The quarantine is busy with a capture: the picked file waits for its turn, and is cancelled there.
            cutter.pauseAt = "row MOVING"
            cutter.pauseMs = 1_500
            val other = async(Dispatchers.Default) { capture() }
            withTimeout(10_000) { cutter.paused.await() }
            val waiting = async(Dispatchers.Default) { scans.move(uri) }
            assertTrue("it has read its document", waitUntil { calls.opens.size == 3 && hashes.get() == 2 })
            delay(200)
            waiting.cancelAndJoin()
            assertTrue(other.await() is MoveResult.Moved)
            assertTrue("never asked to delete", calls.deletes.isEmpty())
            assertTrue(uri in calls.documents)
            assertEquals("only the capture", 1, dao.rows.value.size)
        }

    @Test
    fun a_document_that_changed_after_its_scan_is_not_moved() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans()
            scans.scan(listOf(uri))
            calls.documents.getValue(uri).writeText("something else")

            assertEquals(MoveResult.Changed, scans.move(uri))
            assertTrue(uri in calls.documents)
            assertTrue("never asked to delete", calls.deletes.isEmpty())
            assertNothingStored()
        }

    @Test
    fun picked_risk_moves_as_risk_by_user_without_a_mark() =
        runBlocking {
            val uri = document(1)
            findings = listOf(FileFinding("pdf_javascript", null))
            val scans = scans()
            scans.scan(listOf(uri))

            assertTrue(scans.move(uri) is MoveResult.Moved)
            assertEquals(
                QuarantineReason.RISK_BY_USER,
                dao.rows.value.values
                    .single()
                    .reason,
            )
            assertTrue("a risk merits no alert anyway", marks.isEmpty())
        }

    @Test
    fun share_caps_at_20_and_only_content_is_opened() =
        runBlocking {
            val uris = (1..25).map { document(it) }
            val hostile = listOf(Uri.parse("file:///sdcard/Download/a.apk"), Uri.parse("http://example.com/a"))
            val scans = scans()

            assertEquals(MAX_SHARED, scans.scan(hostile + uris))

            assertEquals(uris.take(MAX_SHARED), scans.shown().map { it.uri })
            assertEquals("no other scheme is ever opened", uris.take(MAX_SHARED), calls.opens.toList())
            assertNothingStored()
        }

    @Test
    fun hostile_provider_failures_and_stalls_are_unscanned_results() =
        runBlocking {
            val uri = document(1)
            calls.openFailure = SecurityException("no grant")
            val scans = scans()
            scans.scan(listOf(uri))
            assertNotRead(scans.shown().single())

            // A provider whose open never returns (a thread blocked for real, not a suspension).
            calls.openFailure = null
            calls.openHangs = true
            val slow = scans(budgetMs = 300)
            val started = System.nanoTime()
            assertEquals(1, slow.scan(listOf(uri)))
            val tookMs = (System.nanoTime() - started) / 1_000_000
            assertNotRead(slow.shown().single())
            assertTrue("answered at its deadline, not when the provider is done: $tookMs ms", tookMs < 5_000)
            assertEquals("the provider is still blocked", 1L, calls.hang.count)
            assertTrue("on the gate's own threads", gate.busyThreads in 1..ProviderGate.MAX_THREADS)
            assertNothingStored()

            calls.hang.countDown()
            assertTrue("the abandoned call left no copy", waitUntil { staging.listFiles().orEmpty().isEmpty() })
            assertTrue("and no room taken", waitUntil { gate.inFlightBytes == 0L })
        }

    @Test
    fun a_provider_that_never_deletes_never_holds_the_quarantine() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans(budgetMs = 500)
            scans.scan(listOf(uri))
            calls.deleteHangs = true

            val move = async(Dispatchers.Default) { scans.move(uri) }
            awaitBlocked()
            // The provider holds its delete; the quarantine's lock is free: another capture goes through meanwhile.
            val other = withTimeout(10_000) { capture() }
            assertTrue("another capture is not held up: $other", other is MoveResult.Moved)
            assertTrue("the delete is still blocked", move.isActive)
            assertTrue("a recovery is not held up either", withTimeout(10_000) { quarantine.recover() } >= 0)

            val moved = withTimeout(10_000) { move.await() }
            assertTrue("its copy is held, and the answer says so: $moved", (moved as MoveResult.Moved).sourceLeft)
            val shown = scans.shown().single()
            assertTrue("the user is told to delete it from its app", shown.sourceLeft)
            assertFalse(shown.canMove)
            assertEquals(
                "both held, the picked one never given up for a delete that did not answer",
                2,
                dao.rows.value.values
                    .count { it.state == QuarantineState.HELD },
            )
        }

    @Test
    fun a_provider_that_stalls_the_copy_never_holds_the_quarantine() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans(budgetMs = 500)
            scans.scan(listOf(uri))
            calls.openHangs = true

            val move = async(Dispatchers.Default) { scans.move(uri) }
            awaitBlocked()
            val other = withTimeout(10_000) { capture() }
            assertTrue("another capture is not held up: $other", other is MoveResult.Moved)

            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), withTimeout(10_000) { move.await() })
            assertTrue("never asked to delete what was not held", calls.deletes.isEmpty())
            assertEquals("only the capture", 1, dao.rows.value.size)
        }

    @Test
    fun many_simultaneous_shares_are_bounded() =
        runBlocking {
            // Thirty shared files from ten «Compartir» screens at once, from a provider that never answers.
            calls.openHangs = true
            val shares = (1..10).map { n -> scans(budgetMs = 300) to (1..3).map { document(n * 10 + it) } }
            val started = System.nanoTime()
            val most = AtomicInteger()
            val watch =
                async(Dispatchers.Default) {
                    while (true) {
                        most.accumulateAndGet(gate.busyThreads, ::maxOf)
                        delay(5)
                    }
                }
            withTimeout(60_000) {
                shares.map { (scans, uris) -> async(Dispatchers.Default) { scans.scan(uris) } }.awaitAll()
            }
            watch.cancel()
            val tookS = (System.nanoTime() - started) / 1_000_000_000
            for ((scans, _) in shares) scans.shown().forEach(::assertNotRead)
            assertEquals(30, shares.sumOf { (scans, _) -> scans.shown().size })
            assertTrue("never more threads than the gate's: ${most.get()}", most.get() <= ProviderGate.MAX_THREADS)
            assertTrue("blocked calls are abandoned, not waited for: $tookS s", tookS < 30)
            assertTrue("no copy room taken", gate.inFlightBytes == 0L)

            // Once the provider answers, its threads come back and a legitimate share is analysed.
            calls.openHangs = false
            calls.hang.countDown()
            assertTrue(waitUntil { gate.busyThreads == 0 })
            val legit = scans()
            legit.scan(listOf(document(99)))
            assertEquals(
                FileVerdict.NO_MATCH,
                legit
                    .shown()
                    .single()
                    .decision
                    ?.verdict,
            )
            assertNothingStored()
        }

    @Test
    fun at_most_two_picked_files_are_analysed_at_a_time() =
        runBlocking {
            scanDelayMs = 100
            val shares = (1..6).map { n -> scans() to (1..2).map { document(n * 10 + it) } }

            withTimeout(60_000) {
                shares.map { (scans, uris) -> async(Dispatchers.Default) { scans.scan(uris) } }.awaitAll()
            }

            assertEquals("two at a time in the whole process, never more", 2, mostScanning.get())
            assertEquals(12, shares.sumOf { (scans, _) -> scans.shown().count { it.scan != null } })
        }

    @Test
    fun a_copy_past_the_room_left_is_not_read_whole() =
        runBlocking {
            val big = document(1, "x".repeat(64))
            val roomless = scans(through = ProviderGate(calls, staging, maxInFlightBytes = 32))
            roomless.scan(listOf(big))
            assertNotRead(roomless.shown().single())

            val fits = scans(through = ProviderGate(calls, staging, copyCap = 64, maxInFlightBytes = 64))
            fits.scan(listOf(big))
            assertEquals(
                FileVerdict.NO_MATCH,
                fits
                    .shown()
                    .single()
                    .decision
                    ?.verdict,
            )
            assertTrue("no copy left", staging.listFiles().orEmpty().isEmpty())
        }

    /** Polls [done] for up to 10 s (abandoned provider threads finish on their own time). */
    private suspend fun waitUntil(done: () -> Boolean): Boolean {
        repeat(1_000) {
            if (done()) return true
            delay(10)
        }
        return done()
    }

    // --- The real engine over a provider that hands out a pipe ---

    private val native =
        object : NoFilterNative() {
            override fun isEngineAvailable(): Boolean = true

            override fun nativeVerifyManifest(
                publicKeysHex: Array<String>,
                sig: ByteArray,
                manifest: ByteArray,
            ): String = error("not used")

            override fun nativeCheckListFile(
                sha256Hex: String,
                size: Long,
                bytes: ByteArray,
            ) {
                if (sha(bytes) != sha256Hex || bytes.size.toLong() != size) throw KorinException("content", "bad")
            }

            override fun nativeScanOpen(
                trackersJson: String,
                hashesPath: String?,
            ): Long = 1

            override fun nativeHashFd(
                scan: Long,
                fd: Int,
                budgetMs: Long,
            ): String {
                val bytes = bytesOf(fd)
                return """{"hashes":true,"sha256":"${sha(bytes)}","size":${bytes.size},"known":false,"issue":null}"""
            }

            override fun nativeNameFindings(name: String): Int = 0

            override fun nativeParseAnalysis(
                reply: ByteArray,
                kind: String,
            ): String = String(reply)

            override fun nativeMatchHashes(
                scan: Long,
                hashes: Array<ByteArray>,
            ): BooleanArray = BooleanArray(hashes.size)

            override fun nativeScanClose(scan: Long) = Unit
        }

    private val analysed = mutableListOf<ByteArray>()

    /** What a descriptor holds, read through `/proc` (the engine is handed only the private copy's descriptor). */
    private fun bytesOf(fd: Int): ByteArray = File("/proc/self/fd/$fd").readBytes()

    private val analyzer =
        object : Analyzer {
            override suspend fun analyzeFile(
                fd: ParcelFileDescriptor,
                budgetMs: Long,
            ): AnalyzerOutcome {
                analysed += bytesOf(fd.fd)
                val json =
                    """{"v":1,"kind":"file","analyzer":$ENGINE_ANALYZER_VERSION,""" +
                        """"format":"other","findings":[],"entries":[],"apk":null,"issues":[]}"""
                return AnalyzerOutcome.Reply(json.toByteArray())
            }

            override suspend fun analyzeAppFiles(
                fds: List<ParcelFileDescriptor>,
                budgetMs: Long,
                dexBudgetBytes: Long,
            ): AnalyzerOutcome = error("not used")

            override fun release() = Unit

            override fun releaseIfIdle() = Unit
        }

    /** The real engine; it opens nothing here (PickedScans hands it the private copy). */
    private fun realEngine(): NativeFileScanEngine =
        NativeFileScanEngine(
            native = native,
            trackersJson = { "{}" },
            hashesPath = { "/lists/hashes.khs" },
            analyzer = analyzer,
            trackerIds = { emptySet() },
            opening = AndroidFileOpening(),
            structureCap = 1024,
        )

    /** The real engine behind the real gate, over the real resolver. */
    private fun realScans(budgetMs: Long = PickedScans.FILE_BUDGET_MS): PickedScans {
        Robolectric.setupContentProvider(PipeProvider::class.java, "pipes")
        Robolectric.setupContentProvider(StallProvider::class.java, "stalls")
        val resolver = ApplicationProvider.getApplicationContext<Context>().contentResolver
        val device = ProviderGate(AndroidDocumentCalls(resolver), staging)
        return PickedScans(realEngine(), device, quarantine::moveAnswered, {}, { false }, budgetMs)
    }

    @Test
    fun pipe_provider_result_is_scanned() =
        runBlocking {
            PipeProvider.content = "shared through a pipe".toByteArray()
            PipeProvider.declared = PipeProvider.content.size.toLong()
            val scans = realScans()

            assertEquals(1, scans.scan(listOf(Uri.parse("content://pipes/shared"))))

            val result = scans.shown().single()
            assertEquals("shared.bin", result.name)
            assertEquals(sha(PipeProvider.content), result.scan?.hash?.sha256)
            assertEquals(FileStatus.COMPLETE, result.decision?.status)
            assertEquals(FileVerdict.NO_MATCH, result.decision?.verdict)
            assertEquals(
                "the copy of the pipe was analysed",
                listOf(PipeProvider.content.toList()),
                analysed.map { it.toList() },
            )
            assertEquals(listOf("r"), PipeProvider.modes)
            assertNothingStored()
        }

    @Test
    fun a_huge_declared_size_is_never_copied_nor_taken_for_the_file() =
        runBlocking {
            PipeProvider.content = "small".toByteArray()
            PipeProvider.declared = Long.MAX_VALUE
            val scans = realScans()

            scans.scan(listOf(Uri.parse("content://pipes/huge")))

            assertTrue("never analysed", analysed.isEmpty())
            assertNotRead(scans.shown().single())
            assertTrue("no copy left", staging.listFiles().orEmpty().isEmpty())
            assertNothingStored()
        }

    @Test
    fun a_real_provider_that_never_opens_is_not_read_in_time() =
        runBlocking {
            StallProvider.hang = CountDownLatch(1)
            StallProvider.entered.set(0)
            val scans = realScans(budgetMs = 300)
            val started = System.nanoTime()

            scans.scan(listOf(Uri.parse("content://stalls/never")))

            assertNotRead(scans.shown().single())
            assertTrue("in time", (System.nanoTime() - started) / 1_000_000 < 5_000)
            assertEquals("the provider is still blocked in its openFile", 1, StallProvider.entered.get())
            assertTrue("never analysed", analysed.isEmpty())
        }

    private fun sha(text: String): String = sha(text.toByteArray())

    private fun sha(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}

/** A provider that hands out its [content] through a pipe, with its name and [declared] size. */
class PipeProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val columns = projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        return MatrixCursor(columns).apply {
            addRow(
                columns.map {
                    when (it) {
                        OpenableColumns.DISPLAY_NAME -> "shared.bin"
                        OpenableColumns.SIZE -> declared
                        else -> null
                    }
                },
            )
        }
    }

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        modes += mode
        val (read, write) = ParcelFileDescriptor.createPipe()
        ParcelFileDescriptor.AutoCloseOutputStream(write).use { it.write(content) }
        return read
    }

    override fun getType(uri: Uri): String? = null

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = null

    override fun delete(
        uri: Uri,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    companion object {
        var content = ByteArray(0)
        var declared: Long? = null
        val modes = mutableListOf<String>()
    }
}

/** A provider whose document has the given `FLAGS` (null: no such column), or that throws. */
class FlagsProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        check(!fail) { "hostile provider" }
        val value = flags ?: return MatrixCursor(arrayOf("other")).apply { addRow(arrayOf<Any?>(1)) }
        return MatrixCursor(arrayOf(DocumentsContract.Document.COLUMN_FLAGS)).apply {
            addRow(arrayOf<Any?>(value))
        }
    }

    override fun getType(uri: Uri): String? = null

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = null

    override fun delete(
        uri: Uri,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    companion object {
        var flags: Int? = null
        var fail = false
    }
}

/** A provider whose `openFile` blocks for real (a Binder call that never returns) until [hang] is released. */
class StallProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        entered.incrementAndGet()
        hang.await()
        throw FileNotFoundException("never")
    }

    override fun getType(uri: Uri): String? = null

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = null

    override fun delete(
        uri: Uri,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    companion object {
        @Volatile
        var hang = CountDownLatch(1)
        val entered = AtomicInteger()
    }
}

/** Another app's provider, in memory: each document's bytes in a file; [open] and [delete] may block for real. */
class FakeDocumentCalls : DocumentCalls {
    val documents: MutableMap<Uri, File> = ConcurrentHashMap()
    val opens = CopyOnWriteArrayList<Uri>()
    val deletes = CopyOnWriteArrayList<Uri>()

    @Volatile
    var hang = CountDownLatch(1)

    /** The calls that block go on; a later one blocks again. */
    fun release() {
        val blocked = hang
        hang = CountDownLatch(1)
        blocked.countDown()
    }

    /** Released once each time a call starts blocking on [hang]. */
    val entered = java.util.concurrent.Semaphore(0)

    @Volatile
    var openFailure: Exception? = null

    @Volatile
    var openHangs = false

    @Volatile
    var deleteHangs = false

    @Volatile
    var deleteAnswer = true

    /** What [delete] throws in the place of an answer. */
    @Volatile
    var deleteFailure: Exception? = null

    @Volatile
    var deletable: (Uri) -> Boolean = { true }

    /** The name that the provider gives each document. */
    @Volatile
    var named: (Uri) -> String = { "evil.apk" }

    /** Whether [facts] gives the document's size (`OpenableColumns.SIZE`); a provider may leave it out. */
    @Volatile
    var declaresSize = true

    /**
     * Null: [open] gives the document's file. A number: an unreliable pipe (`createPipe`) that ends after that many of
     * its bytes, as when the app writing it loses its network and closes its end (CRY-021): a normal end of file.
     */
    @Volatile
    var pipeEndsAfter: Int? = null

    override fun facts(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentFacts = DocumentFacts(named(uri), if (declaresSize) documents[uri]?.length() else null)

    override fun open(
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor {
        opens += uri
        openFailure?.let { throw it }
        if (openHangs) {
            val here = hang
            entered.release()
            here.await()
        }
        val file = documents[uri] ?: throw FileNotFoundException("no document")
        val cut =
            pipeEndsAfter
                ?: return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).also { given[it] = file }
        val (read, write) = ParcelFileDescriptor.createPipe()
        // Small documents: the pipe's buffer holds them, so the writer ends before the copy starts.
        ParcelFileDescriptor.AutoCloseOutputStream(write).use { it.write(file.readBytes().copyOf(cut)) }
        return read
    }

    override fun deletes(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean = deletable(uri)

    /** What the provider says of a document, given what it holds and how many times it was asked before. */
    @Volatile
    var marked: (DocumentMark, Int) -> DocumentMark = { now, _ -> now }

    /** Each look at a document's size and date, with how many documents had been opened by then. */
    val looks = CopyOnWriteArrayList<Int>()

    override fun mark(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentMark {
        val file = documents[uri]
        looks += opens.size
        return marked(DocumentMark(file?.length(), file?.lastModified()), looks.size - 1)
    }

    /** The documents with a call that changes them left inside. */
    val inside = CopyOnWriteArrayList<Uri>()

    override fun inside(uri: Uri): Boolean = uri in inside

    override fun delete(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean {
        deletes += uri
        if (deleteHangs) {
            val here = hang
            entered.release()
            here.await()
        }
        deleteFailure?.let { throw it }
        return deleteAnswer && documents.remove(uri) != null
    }

    override fun checkError(pfd: ParcelFileDescriptor) = Unit

    // Robolectric's `createPipe` is backed by a file (its `fstat` says regular file): the fake says what a device says.
    override fun regularFileSize(pfd: ParcelFileDescriptor): Long? = if (pipeEndsAfter != null) null else pfd.statSize

    private val given: MutableMap<ParcelFileDescriptor, File> = ConcurrentHashMap()

    /** Whether the regular files are ones that their app serves as they are read. */
    @Volatile
    var served = false

    override fun phoneFile(pfd: ParcelFileDescriptor): PhoneFile? =
        given[pfd]?.takeUnless { served }?.let { PhoneFile(checkNotNull(FakeQuarantineFs.identityOf(it)), it.path) }

    /** The identity of the file behind [pfd] now. */
    fun identity(pfd: ParcelFileDescriptor): FileIdentity? = given[pfd]?.let(FakeQuarantineFs::identityOf)
}

/** The results of the last batch. */
private fun PickedScans.shown(): List<PickedResult> = results.value.files
