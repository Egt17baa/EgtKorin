// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.apps.TrackerSignatures
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.groupsFrom
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.files.FILES_CHECKED
import io.github.egt17baa.egtkorin.ui.files.FILES_CURSOR
import io.github.egt17baa.egtkorin.ui.files.FILES_NOW
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.files.FilesSources
import io.github.egt17baa.egtkorin.ui.files.filesModule
import io.github.egt17baa.egtkorin.ui.files.storedRow
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream

/**
 * F7: the ordinary files a person has in Descargas, scanned by the real
 * [NativeFileScanEngine] over the host build of the engine (`libkorin_jni.so`), with an analyzer that makes the very
 * call of the isolated one (`nativeAnalyzeFileFd` on a context without a hash list) in this process; then
 * [FileVerdicts] and the module ([filesModule]) on the stored row. The table says, for each file, what it comes out
 * as and whether it holds the module («parcial»).
 *
 * Plain JUnit, never Robolectric: the engine library belongs to the first class loader that loads it, as in
 * [io.github.egt17baa.egtkorin.core.KorinNativeHostTest]. The descriptor handed to the engine is a real one of this
 * process ([HostPfd]).
 *
 * The rule of the closing round (F7): an ordinary file that comes out FAILED or UNSCANNED is a stop, reported to the
 * review before any push; [no_ordinary_file_comes_out_failed_or_unscanned] says it apart from the table.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class FileCorpusHostTest {
    @get:Rule val tmp = TemporaryFolder()

    private var analyzerContext = 0L
    private lateinit var engine: NativeFileScanEngine
    private lateinit var corpus: FileCorpus

    @Before
    fun engine() {
        val dir = System.getProperty("korin.jni.libdir").orEmpty()
        val lib = File(dir, "libkorin_jni.so")
        if (dir.isEmpty() || !lib.isFile) fail("Host libkorin_jni.so not found at '$lib' (task buildHostKorinJni).")
        val loaded = NativeLoader().ensureLoaded()
        assertTrue("could not load korin_jni: ${loaded.exceptionOrNull()}", loaded.isSuccess)
        val signatures = TrackerSignatures { File("../../data/trackers.json").inputStream() }
        analyzerContext = KorinNative.nativeScanOpen(signatures.json(), null)
        val hashes = FileCorpus.unrelatedHashList(tmp.newFile("hashes.khs1"))
        engine =
            NativeFileScanEngine(
                native = KorinNative,
                trackersJson = signatures::json,
                hashesPath = { hashes.path },
                analyzer = InProcessAnalyzer(analyzerContext),
                trackerIds = { signatures.entries().keys },
                opening = HostOpening(),
                structureCap = NativeFileScanEngine.STRUCTURE_CAP,
            )
        corpus = FileCorpus(tmp.newFolder("Download"), lib)
    }

    @After
    fun close() {
        engine.releaseContext()
        if (analyzerContext != 0L) KorinNative.nativeScanClose(analyzerContext)
    }

    /** What one file comes out as: verdict, status, issues, and whether its row holds the module. */
    private data class Outcome(
        val verdict: FileVerdict,
        val status: FileStatus,
        val issues: List<String>,
        val holdsModule: Boolean,
    ) {
        override fun toString() = "$verdict $status $issues${if (holdsModule) " HOLDS" else ""}"
    }

    /** With the real engine: the pages of a container give, together, what one reading of it gives. */
    @Test
    fun the_pages_of_a_container_are_one_reading_of_it() =
        runBlocking {
            val zip = corpus.zipOf(3_000)
            engine.open(FileSource.Path(zip)).use { file ->
                val hash = engine.hash(file)
                val whole = checkNotNull(engine.analyze(file, hash).analysis)
                val entries = mutableListOf<Pair<String, String>>()
                var cursor = ""
                var pages = 0
                do {
                    val page = engine.page(file, hash, cursor, 1, 900_000)
                    assertEquals(null, page.scan.analyzerFailure)
                    entries += checkNotNull(page.scan.analysis).entries
                    pages++
                    cursor = page.next.orEmpty()
                } while (cursor.isNotEmpty())
                assertTrue("pages: $pages", pages > 1)
                assertEquals(3_000, entries.map { it.second }.distinct().size)
                // One reply of 256 KiB may leave some out; the pages leave none.
                assertTrue(entries.map { it.second }.containsAll(whole.entries.map { it.second }))
                assertEquals(hash, engine.hashLarge(file))
            }
        }

    /** With the real engine: what waits for its turn over 256 MiB has an end, in pages. */
    @Test
    fun a_file_over_the_structure_cap_is_read_to_its_end_in_pages() =
        runBlocking {
            engine.open(FileSource.Path(corpus.overStructureCap())).use { file ->
                val hash = engine.hash(file)
                var cursor = engine.analyze(file, hash).waiting
                assertTrue("it waits for its second page", !cursor.isNullOrEmpty())
                while (cursor != null) {
                    val page = engine.page(file, hash, cursor, LargeFileRules.PAGE_MS, 900_000)
                    assertEquals(emptyList<String>(), page.scan.analysis?.issues)
                    cursor = page.next
                }
            }
        }

    private fun corpusFiles(): List<Pair<String, () -> File>> =
        listOf(
            "APK with native libraries" to corpus::apkWithNativeLibs,
            "APK with a .gz asset" to corpus::apkWithGzipAsset,
            "PDF with compressed streams" to corpus::compressedPdf,
            ".docx" to corpus::docx,
            ".jpg" to corpus::jpeg,
            ".mp4" to corpus::mp4,
            "file over the structure cap (256 MiB, sparse)" to corpus::overStructureCap,
            ".tar.gz" to corpus::tarGz,
            "RAR header" to corpus::rar,
            "ZIP of 2 000 entries" to { corpus.zipOf(2_000) },
            "ZIP of 3 000 entries" to { corpus.zipOf(3_000) },
            "ZIP of 5 000 entries" to { corpus.zipOf(5_000) },
            "ZIP of 9 000 entries" to { corpus.zipOf(9_000) },
        )

    private fun scanAll(): Map<String, Outcome> = corpusFiles().associate { (what, make) -> what to outcomeOf(make()) }

    @Test
    fun the_ordinary_files_of_the_corpus_come_out_as_the_table_says() {
        val expected =
            linkedMapOf(
                "APK with native libraries" to complete,
                // The gzip inside is only hashed: a declared limit, listed «Análisis parcial», not holding the module.
                "APK with a .gz asset" to partial("hash_only_format", holds = false),
                "PDF with compressed streams" to complete,
                ".docx" to complete,
                ".jpg" to complete,
                ".mp4" to complete,
                // Over 256 MiB it is only looked at, and waits for its turn: until then it holds.
                "file over the structure cap (256 MiB, sparse)" to partial("large_waiting", holds = true),
                ".tar.gz" to partial("hash_only_format", holds = false),
                "RAR header" to partial("hash_only_format", holds = false),
                // A reply holds about 2 900 entry hashes (256 KiB); past that the result is cut, and the cut
                // (`result_limit`) is not a declared limit: the module stays «parcial» while the file is there.
                "ZIP of 2 000 entries" to complete,
                "ZIP of 3 000 entries" to partial("result_limit", holds = true),
                "ZIP of 5 000 entries" to partial("result_limit", holds = true),
                "ZIP of 9 000 entries" to partial("result_limit", holds = true),
            )
        assertEquals(table(expected), table(scanAll()))
    }

    @Test
    fun no_ordinary_file_comes_out_failed_or_unscanned() {
        val stops = scanAll().filterValues { it.status == FileStatus.FAILED || it.verdict == FileVerdict.UNSCANNED }
        assertEquals("F7 STOP: ordinary files FAILED or UNSCANNED", emptyMap<String, Outcome>(), stops)
    }

    private val complete = Outcome(FileVerdict.NO_MATCH, FileStatus.COMPLETE, emptyList(), holdsModule = false)

    private fun partial(
        issue: String,
        holds: Boolean,
    ) = Outcome(FileVerdict.NO_MATCH, FileStatus.PARTIAL, listOf(issue), holds)

    private fun table(rows: Map<String, Outcome>) = rows.entries.joinToString("\n") { (what, o) -> "$what: $o" }

    private fun outcomeOf(file: File): Outcome {
        val decision =
            runBlocking {
                engine.open(FileSource.Path(file)).use { opened -> FileVerdicts.decide(engine.scan(opened)) }
            }
        val hold = holdsModule(file, decision)
        return Outcome(decision.verdict, decision.status, decision.issues, hold)
    }

    /**
     * Whether the file's row, stored beside a complete «Sin coincidencias», keeps the module from protecting: the
     * module of the app ([filesModule]) on rows as the queue stores them (verdict, status, issues, the hash).
     */
    private fun holdsModule(
        file: File,
        decision: FileDecision,
    ): Boolean {
        var last: FilesModuleState? = null
        runTest {
            val rows =
                MutableStateFlow(
                    listOf(
                        storedRow("/storage/emulated/0/Download/otro.pdf"),
                        storedRow(file.path, decision.verdict, decision.status, sha256 = "cd".repeat(32))
                            .copy(issues = decision.issues, findings = decision.findings),
                    ),
                )
            backgroundScope.launch {
                filesModule(sources(rows), MutableSharedFlow(), RecordingLog()).collect { last = it }
            }
            runCurrent()
        }
        val state = checkNotNull(last) { "the module said nothing" }
        return !state.protects
    }

    private fun sources(rows: MutableStateFlow<List<io.github.egt17baa.egtkorin.data.FileScanResultEntity>>) =
        FilesSources(
            settings = MutableStateFlow(Settings(filesEnabled = true)),
            access = MutableStateFlow(true),
            cursor = MutableStateFlow(FILES_CURSOR),
            groups = groupsFrom(rows),
            quarantine = MutableStateFlow(QuarantineUsage.EMPTY),
            watch = MutableStateFlow(WatchMode.REALTIME),
            stoppedReason = MutableStateFlow(null),
            coverage = MutableStateFlow(WatchCoverage(listOf(File("/storage/emulated/0/Download")), emptyList())),
            progress = MutableStateFlow(FileScanProgress.IDLE),
            fullRunning = MutableStateFlow(false),
            analyzerUnstable = MutableStateFlow(false),
            hashListAt = MutableStateFlow(1_700_000_000),
            hashListWhole = MutableStateFlow(ListWhole.WHOLE),
            canPost = { true },
            periodicLast = MutableStateFlow(FILES_CHECKED),
            clock = MutableStateFlow(FILES_NOW),
            analyzerVersion = MutableStateFlow(1),
            volumes = MutableStateFlow(null),
        )

    /**
     * The isolated analyzer's call ([io.github.egt17baa.egtkorin.analyzer.AnalyzerEndpoint.analyzeFile]) made in this
     * process, on its own context (trackers, no hash list). An engine error is what the client reads then: nothing
     * analysed.
     */
    private class InProcessAnalyzer(
        private val context: Long,
    ) : Analyzer {
        override suspend fun analyzeFile(
            fd: ParcelFileDescriptor,
            budgetMs: Long,
        ): AnalyzerOutcome =
            try {
                AnalyzerOutcome.Reply(KorinNative.nativeAnalyzeFileFd(context, fd.fd, budgetMs))
            } catch (e: KorinException) {
                System.err.println("F7 corpus: analyzer call failed: ${e.message}")
                AnalyzerOutcome.Unavailable
            }

        override suspend fun analyzeFilePage(
            fd: ParcelFileDescriptor,
            cursor: String,
            pageMs: Long,
            budgetMs: Long,
        ): AnalyzerOutcome =
            try {
                AnalyzerOutcome.Reply(KorinNative.nativeAnalyzeFilePage(context, fd.fd, cursor, pageMs, budgetMs))
            } catch (e: KorinException) {
                System.err.println("F7 corpus: analyzer page failed: ${e.message}")
                AnalyzerOutcome.Unavailable
            }

        override suspend fun analyzeAppFiles(
            fds: List<ParcelFileDescriptor>,
            budgetMs: Long,
            dexBudgetBytes: Long,
        ): AnalyzerOutcome = AnalyzerOutcome.Unavailable

        override fun release() = Unit
    }

    /** Opens a path read-only as a [HostPfd]; its identity is the file's size and date (`fstat` is not reachable). */
    private class HostOpening : FileOpening {
        override fun openPath(file: File): ParcelFileDescriptor = HostPfd.open(file)

        override fun identity(pfd: ParcelFileDescriptor): FileIdentity? {
            val file = (pfd as HostPfd).file
            return FileIdentity(1, 1, file.length(), file.lastModified())
        }
    }
}

/**
 * A [ParcelFileDescriptor] over a real descriptor of this JVM: the unit tests' `android.jar` has no working one, so the
 * object is made without running a constructor and only [getFd], [getFileDescriptor] and [close] are used (by the
 * engine and the test).
 */
private class HostPfd private constructor(
    wrapped: ParcelFileDescriptor?,
) : ParcelFileDescriptor(wrapped) {
    lateinit var file: File
    private lateinit var stream: FileInputStream
    private var raw = -1

    override fun getFd(): Int = raw

    override fun getFileDescriptor(): FileDescriptor = stream.fd

    override fun close() = stream.close()

    companion object {
        private val fdField = FileDescriptor::class.java.getDeclaredField("fd").apply { isAccessible = true }
        private val unsafe =
            Class
                .forName("sun.misc.Unsafe")
                .getDeclaredField("theUnsafe")
                .apply { isAccessible = true }
                .get(null)
        private val allocate = unsafe.javaClass.getMethod("allocateInstance", Class::class.java)

        fun open(file: File): HostPfd {
            val pfd = allocate.invoke(unsafe, HostPfd::class.java) as HostPfd
            pfd.file = file
            pfd.stream = FileInputStream(file)
            pfd.raw = fdField.getInt(pfd.stream.fd)
            return pfd
        }
    }
}
