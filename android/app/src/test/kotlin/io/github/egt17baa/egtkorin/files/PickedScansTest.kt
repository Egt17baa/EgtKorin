// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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

/**
 * «Analizar archivo» and «Compartir» (Plan 5b Task 24, spec §5.8): one-off results over a fake engine and the real
 * quarantine with its fakes, and the real engine over a real `ContentProvider` that hands out a pipe.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PickedScansTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val cutter = Cutter()
    private val fs = FakeQuarantineFs(cutter)
    private val dao = FakeQuarantineDao(cutter)
    private val restored = FakeRestoredFileDao(cutter)
    private val results = FakeFileScanDao(cutter)
    private var nextId = 0
    private val opened = mutableListOf<OpenedFile>()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private val quarantine by lazy {
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = dao,
            restored = restored,
            fs = fs,
            results = results,
            analyzerVersion = { 1 },
            hashesListAt = { 1L },
            sharedRoots = { listOf(tmp.root) },
            clock = { 1_000L },
            ids = { "id${++nextId}" },
            restoredSuffix = { "restaurado" },
        )
    }

    // --- A fake engine: each document's bytes live in a file; known hashes and findings are set per test ---

    private val documents = mutableMapOf<Uri, File>()
    private val known = mutableSetOf<String>()
    private var findings = emptyList<FileFinding>()
    private val engineOpens = mutableListOf<FileSource>()
    private var openFailure: Exception? = null
    private var openDelayMs = 0L

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource): OpenedFile {
                engineOpens += source
                openFailure?.let { throw it }
                if (openDelayMs > 0) delay(openDelayMs)
                val uri = (source as FileSource.Picked).uri
                val file = documents[uri] ?: throw FileNotFoundException("no document")
                val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
                return OpenedFile(pfd, FakeQuarantineFs.identityOf(file), "evil.apk", null).also { opened += it }
            }

            override suspend fun hash(file: OpenedFile): FileHash {
                val bytes = documents.values.first { FakeQuarantineFs.identityOf(it) == file.identity }.readBytes()
                val sha = sha(bytes)
                return FileHash(true, sha, bytes.size.toLong(), null, sha in known, 0, nameRuleRan = true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome =
                FileScanOutcome(
                    hash,
                    ParsedAnalysis("other", findings, emptyList(), null, emptyList()),
                    null,
                    emptyList(),
                    null,
                )

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    private fun document(
        n: Int,
        content: String = "content $n",
    ): Uri {
        val uri = Uri.parse("content://provider/document/$n")
        documents[uri] = File(tmp.root, "doc$n").apply { writeText(content) }
        fs.documents += uri
        return uri
    }

    private var deletable: (Uri) -> Boolean = { true }
    private val marks = mutableListOf<String>()

    private fun scans(budgetMs: Long = PickedScans.FILE_BUDGET_MS) =
        PickedScans(
            engine,
            quarantine::move,
            { id -> marks += id },
            { deletable(it) },
            budgetMs,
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

    // --- Tests ---

    @Test
    fun picked_match_not_moved_stored_or_counted() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans()

            assertEquals(1, scans.scan(listOf(uri)))

            val result = scans.results.value.single()
            assertEquals(FileVerdict.KNOWN_MALWARE, result.decision?.verdict)
            assertEquals("evil.apk", result.name)
            assertTrue("offered, never done", result.canMove)
            assertTrue("the document is still there", uri in fs.documents)
            assertNothingStored()
        }

    @Test
    fun move_offered_only_when_provider_supports_delete() =
        runBlocking {
            val match = document(1)
            val clean = document(2)
            known += sha("content 1")
            deletable = { false }
            val refused = scans()
            refused.scan(listOf(match, clean))
            assertEquals(listOf(false, false), refused.results.value.map { it.canMove })
            assertTrue("not offered: not moved", refused.move(match) is MoveResult.NotMoved)

            deletable = { it == match }
            val allowed = scans()
            allowed.scan(listOf(match, clean))
            assertEquals("only a match or a risk", listOf(true, false), allowed.results.value.map { it.canMove })

            findings = listOf(FileFinding("office_macro", null))
            deletable = { true }
            allowed.scan(listOf(clean))
            assertEquals(
                FileVerdict.RISK,
                allowed.results.value
                    .single()
                    .decision
                    ?.verdict,
            )
            assertTrue(
                "a risk may be moved by the user",
                allowed.results.value
                    .single()
                    .canMove,
            )
            assertNothingStored()
        }

    @Test
    fun provider_flags_are_read_from_the_document() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        FlagsProvider.flags = DocumentsContract.Document.FLAG_SUPPORTS_DELETE
        Robolectric.setupContentProvider(FlagsProvider::class.java, "flags")
        val uri = Uri.parse("content://flags/document/1")
        assertTrue(PickedScans.providerDeletes(context.contentResolver, uri))
        FlagsProvider.flags = DocumentsContract.Document.FLAG_SUPPORTS_WRITE
        assertFalse(PickedScans.providerDeletes(context.contentResolver, uri))
        FlagsProvider.flags = null
        assertFalse(
            "no FLAGS column: not a document that can be deleted",
            PickedScans.providerDeletes(context.contentResolver, uri),
        )
        FlagsProvider.fail = true
        assertFalse("a provider that throws cannot delete", PickedScans.providerDeletes(context.contentResolver, uri))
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
            assertFalse("the provider deleted the document", uri in fs.documents)
            val row =
                dao.rows.value.values
                    .single()
            assertEquals(QuarantineOrigin.PICKED, row.origin)
            assertNull("no folder", row.originalDir)
            assertEquals("evil.apk", row.originalName)
            assertEquals(QuarantineReason.KNOWN_MALWARE, row.reason)
            assertEquals(QuarantineState.HELD, row.state)
            assertEquals("the user moved it: no «movido» alert", listOf(row.id), marks)
            assertFalse(
                "not offered twice",
                scans.results.value
                    .single()
                    .canMove,
            )
            assertTrue("no result row", results.rows.value.isEmpty())
        }

    @Test
    fun a_provider_that_refuses_the_delete_leaves_nothing_in_quarantine() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            fs.deleteDocumentSupported = false
            val scans = scans()
            scans.scan(listOf(uri))

            val moved = scans.move(uri)

            assertEquals(
                MoveResult.NotMoved(MoveFailure.PROVIDER_REFUSED_DELETE),
                moved,
            )
            assertNothingStored()
        }

    @Test
    fun a_document_that_changed_after_its_scan_is_not_moved() =
        runBlocking {
            val uri = document(1)
            known += sha("content 1")
            val scans = scans()
            scans.scan(listOf(uri))
            documents.getValue(uri).writeText("something else")

            assertEquals(MoveResult.Changed, scans.move(uri))
            assertTrue(uri in fs.documents)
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

            assertEquals(uris.take(MAX_SHARED), scans.results.value.map { it.uri })
            assertEquals(
                "no other scheme is ever opened",
                uris.take(MAX_SHARED).map { FileSource.Picked(it) },
                engineOpens,
            )
            assertNothingStored()
        }

    @Test
    fun hostile_provider_failures_and_stalls_are_unscanned_results() =
        runBlocking {
            val uri = document(1)
            openFailure = SecurityException("no grant")
            val scans = scans()
            scans.scan(listOf(uri))
            val refused = scans.results.value.single()
            assertNull(refused.decision)
            assertFalse(refused.canMove)

            openFailure = null
            openDelayMs = 5_000
            val slow = scans(budgetMs = 50)
            assertEquals(1, slow.scan(listOf(uri)))
            assertNull(
                "past the budget: «No se pudo analizar»",
                slow.results.value
                    .single()
                    .scan,
            )
            assertNothingStored()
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
                val bytes = contentOf.getValue(fd)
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
    private val contentOf = mutableMapOf<Int, ByteArray>()

    private val analyzer =
        object : Analyzer {
            override suspend fun analyzeFile(
                fd: ParcelFileDescriptor,
                budgetMs: Long,
            ): AnalyzerOutcome {
                analysed += contentOf.getValue(fd.fd)
                val json =
                    """{"v":1,"kind":"file","analyzer":1,"format":"other","findings":[],"entries":[],"apk":null,""" +
                        """"issues":[]}"""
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

    /** The device's opening through the real `ContentResolver`; a pipe is said to be one (the JVM has no `lseek`). */
    private fun realEngine(): NativeFileScanEngine {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val device = AndroidFileOpening(context.contentResolver)
        val opening =
            object : FileOpening by device {
                override fun openUri(uri: Uri): ParcelFileDescriptor {
                    val opened = device.openUri(uri)
                    contentOf[opened.fd] = PipeProvider.content
                    return opened
                }

                override fun openPath(file: File): ParcelFileDescriptor {
                    val opened = device.openPath(file)
                    contentOf[opened.fd] = file.readBytes()
                    return opened
                }

                override fun identity(pfd: ParcelFileDescriptor): FileIdentity? = null

                override fun seekable(pfd: ParcelFileDescriptor): Boolean = false

                override fun awaitReadable(
                    pfd: ParcelFileDescriptor,
                    timeoutMs: Int,
                ): Boolean = true

                override fun checkError(pfd: ParcelFileDescriptor) = Unit
            }
        return NativeFileScanEngine(
            native = native,
            trackersJson = { "{}" },
            hashesPath = { "/lists/hashes.khs" },
            analyzer = analyzer,
            cacheDir = tmp.newFolder("cache"),
            trackerIds = { emptySet() },
            opening = opening,
            structureCap = 1024,
        )
    }

    private fun pipeScans(): PickedScans {
        Robolectric.setupContentProvider(PipeProvider::class.java, "pipes")
        return PickedScans(realEngine(), quarantine::move, {}, { false })
    }

    @Test
    fun pipe_provider_result_is_scanned() =
        runBlocking {
            PipeProvider.content = "shared through a pipe".toByteArray()
            PipeProvider.declared = PipeProvider.content.size.toLong()
            val scans = pipeScans()

            assertEquals(1, scans.scan(listOf(Uri.parse("content://pipes/shared"))))

            val result = scans.results.value.single()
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
            val scans = pipeScans()

            scans.scan(listOf(Uri.parse("content://pipes/huge")))

            val result = scans.results.value.single()
            assertTrue("never analysed", analysed.isEmpty())
            assertNull("a pipe short of its declared size has no hash", result.scan?.hash?.sha256)
            assertEquals(FileVerdict.UNSCANNED, result.decision?.verdict)
            assertFalse(result.canMove)
            assertNotNull(result.decision)
            assertNothingStored()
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
