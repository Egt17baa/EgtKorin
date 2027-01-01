// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.MessageDigest

/**
 * A picked or shared file over the copy cap (16 bytes here): hashed as it is read and never copied; looked inside only
 * if it is asked for, and it is a normal file of the phone.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PickedLargeTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val calls = FakeDocumentCalls()
    private val staging by lazy { File(tmp.root, "cache/picked") }
    private val known = mutableSetOf<String>()
    private val emulated = mutableListOf<String>()

    /** What each page says, by its cursor. */
    private val pages = mutableMapOf<String, suspend () -> Page>()
    private val asked = mutableListOf<String>()
    private var media = false
    private var cap = 16L
    private var hashesAgain = 0

    /** What a card that keeps no good dates says of whatever it has. */
    private var frozen: FileIdentity? = null

    @Suppress("LongParameterList") // Each thing that a page may say, defaulted.
    private class Page(
        val entries: List<Pair<String, String>> = emptyList(),
        val next: String? = null,
        val issues: List<String> = emptyList(),
        val findings: List<FileFinding> = emptyList(),
        val failure: String? = null,
        val changed: Boolean = false,
        val listAt: Long? = 7,
    )

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile = error("not by its path")

            override fun identity(file: OpenedFile): FileIdentity? = frozen ?: calls.identity(file.pfd)

            override suspend fun hash(file: OpenedFile): FileHash {
                val bytes = checkNotNull(file.temp) { "only a copy is hashed here" }.readBytes()
                return hashRead(file.displayName, sha(bytes), bytes.size.toLong())
            }

            override suspend fun hashLarge(file: OpenedFile): FileHash {
                hashesAgain++
                val bytes = File(checkNotNull(calls.phoneFile(file.pfd)).path).readBytes()
                return hashRead(file.displayName, sha(bytes), bytes.size.toLong())
            }

            override suspend fun hashRead(
                name: String,
                sha256: String,
                size: Long,
            ) = FileHash(true, sha256, size, null, sha256 in known, 0, nameRuleRan = true)

            override suspend fun hashOnly(hash: FileHash) =
                FileScanOutcome(hash, parsed(Page(issues = listOf("structure_too_large"))), null, emptyList(), null)

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome {
                val page = Page(issues = if (file.temp == null) listOf("large_media_hash_only") else emptyList())
                val waits = file.temp == null && !media
                val said = parsed(page).takeUnless { waits }
                return FileScanOutcome(hash, said, null, emptyList(), null, waiting = "".takeIf { waits })
            }

            override suspend fun page(
                file: OpenedFile,
                hash: FileHash,
                cursor: String,
                pageMs: Long,
                budgetMs: Long,
            ): FilePage {
                asked += cursor
                val page = pages.getValue(cursor)()
                val inside = page.entries.filter { it.second in known }.map { it.first }
                val analysis = parsed(page).takeIf { page.failure == null }
                val second = page.listAt?.let { StalkerwareFileAnswer(it, own = false, emptyList(), whole = false) }
                val scan = FileScanOutcome(hash, analysis, page.failure, inside, null, second)
                return FilePage(scan, page.next, page.changed)
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    private fun parsed(page: Page) = ParsedAnalysis("zip", page.findings, page.entries, null, page.issues)

    private val scans by lazy {
        PickedScans(
            engine = engine,
            gate = ProviderGate(calls, staging, copyCap = cap),
            hold = { _, _, _, _, _ -> error("never held") },
            markTold = {},
            isDocumentUri = { true },
            emulated = { it in emulated },
            watchMs = 1,
        )
    }

    private fun document(content: String = "x".repeat(100)): Uri {
        val uri = Uri.parse("content://provider/document/1")
        val file = File(tmp.root, "doc").apply { writeText(content) }
        emulated += file.path
        calls.documents[uri] = file
        return uri
    }

    private fun shown() =
        scans.results.value.files
            .single()

    private fun scan(uri: Uri): PickedResult = runBlocking { scans.scan(listOf(uri), batch = 1) }.let { shown() }

    private fun look(
        uri: Uri,
        batch: Int = 1,
        allowed: () -> Boolean = { true },
        examined: (Int) -> Unit = {},
    ) = runBlocking { scans.look(uri, batch, allowed, examined) }

    private fun assertNoCopy() = assertEquals(emptyList<File>(), staging.listFiles().orEmpty().toList())

    private fun sha(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    @Test
    fun it_is_hashed_without_a_copy_and_waits_to_be_asked_for() {
        val uri = document()
        calls.deletable = { true }
        val result = scan(uri)
        assertEquals(sha("x".repeat(100).toByteArray()), result.scan?.hash?.sha256)
        assertEquals(FileStatus.PARTIAL, result.decision?.status)
        assertEquals(listOf("large_waiting"), result.decision?.issues)
        assertTrue(result.waits)
        assertEquals("nothing inside until it is asked for", emptyList<String>(), asked)
        assertEquals("once", 1, calls.opens.size)
        assertNoCopy()

        // As many bytes as the cap are copied, and scanned at once.
        assertNull(scan(document("x".repeat(16))).large)
        assertEquals(FileStatus.COMPLETE, shown().decision?.status)
    }

    /** Known malware, with its button for nothing: it is deleted from its app. */
    @Test
    fun a_known_one_is_said_at_once_and_is_not_moved() {
        known += sha("x".repeat(100).toByteArray())
        val result = scan(document())
        assertEquals(FileVerdict.KNOWN_MALWARE, result.decision?.verdict)
        assertFalse(result.waits)
        assertFalse(result.canMove)
        assertTrue(look(result.uri))
        assertEquals(emptyList<String>(), asked)
    }

    @Test
    fun one_that_is_not_a_normal_file_is_only_hashed() {
        val content = "0123456789".repeat(10)
        val uri = document(content)
        calls.served = true
        assertFalse(scan(uri).waits)
        calls.pipeEndsAfter = 100
        for (declared in listOf(true, false)) {
            calls.declaresSize = declared
            val result = scan(uri)
            assertEquals(sha(content.toByteArray()), result.scan?.hash?.sha256)
            val size = if (declared) emptyList() else listOf(ProviderGate.SIZE_UNCONFIRMED)
            assertEquals(listOf("structure_too_large") + size, result.decision?.issues)
            assertEquals(FileStatus.PARTIAL, result.decision?.status)
            assertNotNull(result.large)
            assertNull(result.large?.file)
            assertFalse(result.waits)
            assertNoCopy()
        }
        calls.declaresSize = true
        calls.pipeEndsAfter = 60
        assertEquals("cut short", FileVerdict.UNSCANNED, scan(uri).decision?.verdict)
    }

    /** Part of it was copied before it was known to be too large: its hash is of that part and of the rest. */
    @Test
    fun what_was_copied_of_a_pipe_counts_in_its_hash() {
        cap = 150_000
        val content = (1..50_000).joinToString("") { "%05d".format(it) }
        val uri = document(content)
        calls.pipeEndsAfter = content.length
        calls.declaresSize = false
        val result = scan(uri)
        assertEquals(sha(content.toByteArray()), result.scan?.hash?.sha256)
        assertEquals(content.length.toLong(), result.scan?.hash?.size)
        assertNoCopy()
    }

    /** A photo or a video has nothing more to look at. */
    @Test
    fun media_has_nothing_to_ask_for() {
        media = true
        val result = scan(document())
        assertFalse(result.waits)
        assertEquals(listOf("large_media_hash_only"), result.decision?.issues)
    }

    @Test
    fun asked_for_it_is_read_to_its_end() {
        val uri = scan(document()).uri
        pages[""] = { Page(listOf("a" to "1"), next = "1", findings = listOf(FileFinding("double_extension", "a"))) }
        pages["1"] = { Page(listOf("b" to "2", "c" to "3")) }
        val examined = mutableListOf<Int>()
        assertTrue(look(uri, examined = examined::add))
        assertEquals(listOf("", "1"), asked)
        assertEquals(listOf(1, 3), examined)
        val result = shown()
        assertEquals(FileStatus.COMPLETE, result.decision?.status)
        assertEquals(FileVerdict.RISK, result.decision?.verdict)
        assertEquals(emptyList<String>(), result.decision?.issues)
        assertEquals(true, result.scan?.stalkerware?.whole)
        assertFalse("nor can it be moved", result.canMove)
        assertEquals("its dates are enough", 0, hashesAgain)
        assertTrue("nothing is left", look(uri))
        assertEquals(2, asked.size)
        assertNoCopy()
    }

    /** Only the whole file, compared with one list, can be said not to be in it. */
    @Test
    fun two_stalkerware_lists_are_not_one() {
        val uri = scan(document()).uri
        pages[""] = { Page(next = "1") }
        pages["1"] = { Page(listAt = 8) }
        assertTrue(look(uri))
        assertEquals(FileStatus.COMPLETE, shown().decision?.status)
        assertNull(shown().scan?.stalkerware?.stamp)
    }

    @Test
    fun known_malware_inside_ends_it_at_once() {
        val uri = scan(document()).uri
        known += "9"
        pages[""] = { Page(listOf("a" to "9"), next = "1") }
        assertTrue(look(uri))
        assertEquals(listOf(""), asked)
        assertEquals(FileVerdict.KNOWN_MALWARE, shown().decision?.verdict)
    }

    /** Never a good result, and it goes on from its page. */
    @Test
    fun left_half_way_it_goes_on_from_there() {
        val uri = scan(document()).uri
        pages[""] = { Page(next = "1") }
        pages["1"] = { awaitCancellation() }
        var turns = 2
        assertFalse(look(uri, allowed = { turns-- > 0 }))
        assertEquals(listOf("", "1"), asked)
        assertEquals(FileStatus.PARTIAL, shown().decision?.status)
        assertTrue(shown().waits)
        pages["1"] = { Page() }
        assertTrue(look(uri, batch = 2))
        assertEquals("of another batch", 2, asked.size)
        assertTrue(look(uri))
        assertEquals(listOf("", "1", "1"), asked)
        assertEquals(FileStatus.COMPLETE, shown().decision?.status)
    }

    @Test
    fun a_page_that_fails_is_never_a_good_result() {
        val uri = document()
        for (issue in listOf("analyzer_timeout", "invalid_reply")) {
            scan(uri)
            pages[""] = { Page(failure = issue) }
            assertTrue(look(uri))
            assertEquals(listOf(issue), shown().decision?.issues)
            assertEquals(FileStatus.PARTIAL, shown().decision?.status)
        }
        scan(uri)
        pages[""] = { Page(failure = "analyzer_died") }
        assertFalse("the first time it can be asked for again", look(uri))
        assertTrue(shown().waits)
        assertTrue(look(uri))
        assertEquals(listOf("analyzer_died"), shown().decision?.issues)

        scan(uri)
        pages[""] = { Page(failure = "analyzer_unavailable") }
        assertFalse(look(uri))
        assertTrue(shown().waits)
    }

    @Test
    fun another_file_behind_the_same_address_is_not_it() {
        val uri = scan(document()).uri
        val file = calls.documents.getValue(uri)
        file.writeText("y".repeat(101))
        assertTrue(look(uri))
        assertEquals("nothing of it was read", emptyList<String>(), asked)
        assertEquals(listOf("changed"), shown().decision?.issues)

        scan(uri)
        pages[""] = {
            file.writeText("z".repeat(102))
            Page()
        }
        assertTrue(look(uri))
        assertEquals(listOf("changed"), shown().decision?.issues)

        scan(uri)
        pages[""] = { Page(changed = true) }
        assertTrue(look(uri))
        assertEquals(listOf("changed"), shown().decision?.issues)

        scan(uri)
        calls.documents.remove(uri)
        assertFalse("it cannot be opened now", look(uri))
        assertTrue(shown().waits)
    }

    /** Off an emulated volume the same dates may be of other bytes. */
    @Test
    fun off_an_emulated_volume_it_is_hashed_again_at_its_end() {
        val uri = document()
        emulated.clear()
        pages[""] = { Page() }
        scan(uri)
        assertTrue(look(uri))
        assertEquals(1, hashesAgain)
        assertEquals(FileStatus.COMPLETE, shown().decision?.status)

        val file = calls.documents.getValue(uri)
        scan(uri)
        frozen = shown().large?.file?.identity
        pages[""] = {
            file.writeText("y".repeat(100))
            Page()
        }
        assertTrue(look(uri))
        assertEquals(2, hashesAgain)
        assertEquals(listOf("changed"), shown().decision?.issues)
    }
}
