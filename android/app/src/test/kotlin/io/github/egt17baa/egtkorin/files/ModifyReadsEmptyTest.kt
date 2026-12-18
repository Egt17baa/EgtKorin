// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.MessageDigest

/**
 * Director decisions-7 §33.2, detection (b) step 1: a name with a `MODIFY` heard whose look reads size 0 is a
 * contradiction. It never ends «complete»: it ends as §19.1's failure row (no hash, `unreadable`, the existing
 * retries), and a later look that reads bytes settles it. A zero-byte file nobody wrote to (no `MODIFY` heard) is a
 * normal row.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ModifyReadsEmptyTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var root: File
    private val results = FakeFileScanDao(Cutter())
    private val restored = FakeRestoredFileDao(Cutter())
    /** The process's gate, as the queue reads it by default (the app passes nothing). */
    private val looks = LookGate.process
    private val opened = mutableListOf<OpenedFile>()
    private val pathOf = mutableMapOf<ParcelFileDescriptor, File>()

    @Before
    fun setUp() {
        root = tmp.newFolder("storage")
    }

    @After
    fun closeAll() = opened.forEach { it.close() }

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile {
                val f = source.file
                val pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
                pathOf[pfd] = f
                return OpenedFile(pfd, FakeQuarantineFs.identityOf(f), f.name, null).also { opened += it }
            }

            override fun identity(file: OpenedFile): FileIdentity? =
                FakeQuarantineFs.identityOf(pathOf.getValue(file.pfd))

            override suspend fun hash(file: OpenedFile): FileHash {
                val bytes = pathOf.getValue(file.pfd).readBytes()
                val hex = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                return FileHash(true, hex, bytes.size.toLong(), null, false, 0, true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome {
                val analysis = ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList())
                return FileScanOutcome(hash, analysis, null, emptyList(), null)
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean> = sha256s.map { false }
        }

    private val settings = MutableStateFlow(Settings(filesEnabled = true))

    private fun queue(): FileScanQueue {
        val cutter = Cutter()
        return FileScanQueue(
            engine = engine,
            results = results,
            quarantine =
                Quarantine(
                    dir = File(tmp.root, "nobackup/quarantine"),
                    dao = FakeQuarantineDao(cutter),
                    restored = restored,
                    fs = FakeQuarantineFs(cutter),
                    results = results,
                    sharedRoots = { listOf(root) },
                    clock = { NOW },
                    ids = { "id" },
                    restoredSuffix = { "restaurado" },
                ),
            restored = restored,
            alerts = { _, _ -> Published.POSTED },
            settings =
                object : SettingsRepository {
                    override val settings: Flow<Settings> = this@ModifyReadsEmptyTest.settings

                    override suspend fun update(transform: (Settings) -> Settings) {
                        this@ModifyReadsEmptyTest.settings.value = transform(this@ModifyReadsEmptyTest.settings.value)
                    }
                },
            access = StorageAccess { true },
            hashesListAt = { LIST_AT },
            analyzerVersion = { VERSION },
            clock = { NOW },
        )
    }

    private fun scan(f: File) = runBlocking { queue().scanPaths(listOf(f.path), ScanCause.WATCH) }

    @Test
    fun a_modify_heard_and_a_look_that_reads_zero_is_a_failure_row_never_complete() {
        val f = File(root, "Download/drop.com").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        looks.event(f.path, LookGate.Seen.CREATED)
        looks.event(f.path, LookGate.Seen.MODIFIED)

        scan(f)

        val row = results.rows.value.getValue(f.path)
        assertEquals(FileStatus.FAILED, row.status)
        assertEquals(listOf(FileScanRules.NOT_READ), row.issues)
        assertEquals(null, row.sha256)

        // A later look that reads bytes settles it.
        f.writeText("payload")
        scan(f)

        assertEquals(FileStatus.COMPLETE, results.rows.value.getValue(f.path).status)
        assertEquals(FileVerdict.NO_MATCH, results.rows.value.getValue(f.path).verdict)
    }

    @Test
    fun a_zero_byte_file_nobody_wrote_to_is_a_normal_row() {
        val f = File(root, "Download/.nomedia").apply { parentFile!!.mkdirs() }.apply { createNewFile() }

        scan(f)

        assertEquals(FileStatus.COMPLETE, results.rows.value.getValue(f.path).status)
    }

    /**
     * Director decisions-7 §35.1: a name created and closed with no `MODIFY` and no gap, whose close's look reads
     * bytes, breaks the premise on that device: counted ([LookGate.premiseBrokenUnder], read by the matrix per way of
     * writing).
     */
    @Test
    fun a_close_whose_look_reads_bytes_with_no_modify_and_no_gap_is_counted() {
        val dir = File(root, "Download/bare").apply { mkdirs() }
        val f = File(dir, "silent.bin").apply { writeText("payload") }
        looks.event(f.path, LookGate.Seen.CREATED)
        looks.event(f.path, LookGate.Seen.CLOSED)

        scan(f)

        assertEquals(1, looks.premiseBrokenUnder(dir.path))
        assertEquals(FileStatus.COMPLETE, results.rows.value.getValue(f.path).status)
    }

    @Test
    fun a_close_after_a_modify_or_an_empty_close_or_a_gap_breaks_nothing() {
        val dir = File(root, "Download/fine").apply { mkdirs() }
        val written = File(dir, "written.bin").apply { writeText("payload") }
        looks.event(written.path, LookGate.Seen.CREATED)
        looks.event(written.path, LookGate.Seen.MODIFIED)
        looks.event(written.path, LookGate.Seen.CLOSED)
        val empty = File(dir, "empty.bin").apply { createNewFile() }
        looks.event(empty.path, LookGate.Seen.CREATED)
        looks.event(empty.path, LookGate.Seen.CLOSED)
        val gap = File(dir, "gap.bin").apply { writeText("payload") }
        looks.event(gap.path, LookGate.Seen.CREATED)
        looks.forgetUnder(dir)
        looks.event(gap.path, LookGate.Seen.CLOSED)

        listOf(written, empty, gap).forEach(::scan)

        assertEquals(0, looks.premiseBrokenUnder(dir.path))
    }

    private companion object {
        const val NOW = 1_000_000L
        const val LIST_AT = 900L
        const val VERSION = 7
    }
}
