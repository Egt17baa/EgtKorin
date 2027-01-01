// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.OsConstants
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.ui.SAVE_AS
import io.github.egt17baa.egtkorin.ui.files.QuarantineMessage
import io.github.egt17baa.egtkorin.ui.files.QuarantineSources
import io.github.egt17baa.egtkorin.ui.files.QuarantineViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * «Guardar como» of a picked file (Plan 5b Task 24; Task 15 M-a and M-c): the document the user creates gets the held
 * file, a document that is not the restored file never stays looking like one (even when the process dies while it is
 * written), and a provider without mode `"rw"` still gets it through another one.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One scene per test, over the same provider.
class SaveAsRestoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val cutter = Cutter()
    private val fs = FakeQuarantineFs(cutter)
    private val dao = FakeQuarantineDao(cutter)
    private val restored = FakeRestoredFileDao(cutter)
    private val results = FakeFileScanDao(cutter)
    private val opened = mutableListOf<OpenedFile>()
    private val journal by lazy { File(tmp.root, "nobackup/saveas") }

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private var current: Quarantine? = null

    /** This process's quarantine (made once the temporary folder exists). */
    private val quarantine: Quarantine get() = current ?: newQuarantine().also { current = it }

    /** A process's quarantine; «Guardar como» documents get [SAVE_BUDGET_MS] to be written. */
    private fun newQuarantine(saveBudgetMs: Long = SAVE_BUDGET_MS) =
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = dao,
            restored = restored,
            fs = fs,
            results = results,
            sharedRoots = { listOf(tmp.root) },
            access = StorageAccess { true },
            notices = notices(),
            saveAsUnsettled = { saveAs().unsettled(it) },
            clock = { 1_000L },
            // The held picked file is ID; another capture taken meanwhile gets its own id.
            ids = { if (ID in dao.rows.value) "capture" else ID },
            restoredSuffix = { "restaurado" },
            saveBudgetMs = saveBudgetMs,
        )

    /** What is kept to be told, as any process reads it. */
    private fun notices() = QuarantineNotices(File(tmp.root, "nobackup/notices")) {}

    private fun told(): List<String> = notices().read().leftBehind.names

    /** The user closes the card: what is said from now on is new. */
    private fun close() = notices().close(NoticeKind.LEFT_BEHIND, notices().read().leftBehind)

    /** What settling tells, which stays told. */
    private fun settled(): List<String> {
        close()
        runBlocking { saveAs().settle() }
        return told()
    }

    /** The next process: its quarantine, whose start-up recovery runs first (`recoverQuarantine`). */
    private fun nextProcess() {
        current = newQuarantine()
        runBlocking { quarantine.recover() }
    }

    /** The provider side of «Guardar como»: what was deleted, and what can be. */
    private val documents =
        object : SaveAsDocuments {
            val deleted = mutableListOf<Uri>()
            var refuse = false

            @Volatile
            var hang: CountDownLatch? = null

            /** The door of the app, with what is still inside it. */
            var door: ForeignProviders? = null

            override fun inside(uri: Uri): Boolean = door?.inside(uri) ?: false

            override fun delete(
                uri: Uri,
                signal: CancellationSignal,
            ): Boolean {
                hang?.await()
                if (refuse) return false
                deleted += uri
                fs.documentFiles[uri]?.delete()
                return true
            }

            override fun name(
                uri: Uri,
                signal: CancellationSignal,
            ): String = "saved.apk"

            /** The provider does not say when a document was written. */
            var undated = false

            /** What the provider says that a document holds, if not its bytes: a pipe cut half way gives fewer. */
            var gives: ((ByteArray) -> ByteArray)? = null

            /** Runs once a document was read. */
            var afterRead: (File) -> Unit = {}

            override fun stamp(
                uri: Uri,
                signal: CancellationSignal,
            ): DocumentStamp? {
                val file = fs.documentFiles[uri]?.takeIf { it.exists() } ?: return null
                return DocumentStamp(file.length(), file.lastModified().takeUnless { undated })
            }

            override fun compare(
                uri: Uri,
                held: File,
                signal: CancellationSignal,
            ): Comparison {
                val file = fs.documentFiles.getValue(uri)
                val bytes = file.readBytes().let { gives?.invoke(it) ?: it }
                return compareWith(bytes.inputStream(), held).also { afterRead(file) }
            }
        }

    /** What the journal held each time its folder was synced (each mark must reach the disk). */
    private val folderSyncs = mutableListOf<List<String>>()

    private fun syncFolder(dir: File) {
        assertEquals(journal, dir)
        folderSyncs +=
            dir
                .listFiles()
                .orEmpty()
                .filter { it.isFile }
                .map { it.readText() }
    }

    /** A new process's «Guardar como»: the same journal, nothing remembered. */
    private fun saveAs(): SaveAsRestore {
        val q = quarantine
        return SaveAsRestore(
            journal,
            q::row,
            q::restoreTo,
            documents,
            q::storedFile,
            { name, uri -> notices().tell(NoticeKind.LEFT_BEHIND, name, uri.toString()) },
            callBudgetMs = SAVE_BUDGET_MS,
            lookBudgetMs = SAVE_BUDGET_MS,
            syncFolder = ::syncFolder,
        )
    }

    /** A held picked match, as «Mover a cuarentena» leaves it. */
    private fun heldPicked() =
        runBlocking {
            val bytes = File(tmp.root, "picked").apply { writeText(CONTENT) }
            val uri = Uri.parse("content://provider/document/picked")
            // Its private copy, as PickedScans hands it to the quarantine.
            val file =
                OpenedFile(
                    ParcelFileDescriptor.open(bytes, ParcelFileDescriptor.MODE_READ_ONLY),
                    FakeQuarantineFs.identityOf(bytes),
                    "evil.apk",
                    bytes,
                ).also { opened += it }
            val moved =
                quarantine.move(file, FileSource.Picked(uri), sha(CONTENT), QuarantineReason.KNOWN_MALWARE, emptyList())
            assertTrue("moved: $moved", moved is MoveResult.Moved)
            assertEquals(
                QuarantineOrigin.PICKED,
                dao.rows.value
                    .getValue(ID)
                    .origin,
            )
        }

    /** The empty document the user just created with «Guardar como». */
    private fun created(): Uri {
        val uri = Uri.parse("content://downloads/document/saved")
        fs.documentFiles[uri] = File(tmp.root, "saved.apk").apply { writeText("") }
        return uri
    }

    /**
     * A document that already has the user's bytes: the picker returned an existing file (DocumentsUI's
     * «¿Sobrescribir?» in `ACTION_CREATE_DOCUMENT`; audit DNH-M3, blocker B-7).
     */
    private fun existing(): Uri {
        val uri = Uri.parse("content://downloads/document/factura")
        fs.documentFiles[uri] = File(tmp.root, "factura.pdf").apply { writeText(USER_BYTES) }
        return uri
    }

    /** The user's document is there, with exactly its own bytes, and was never deleted. */
    private fun assertUntouched(document: Uri) {
        assertTrue("never deleted: ${documents.deleted}", document !in documents.deleted)
        assertEquals("its bytes unchanged", USER_BYTES, fs.documentFiles.getValue(document).readText())
    }

    @Test
    fun an_invalid_id_never_deletes_the_users_document() {
        val document = existing()
        val outcome = runBlocking { saveAs().restore("../escape", document) }
        assertEquals(RestoreResult.Kept(RestoreResult.Kept.NOT_HELD), outcome.result)
        assertUntouched(document)
        assertTrue(told().isEmpty())
    }

    @Test
    fun a_journal_not_written_never_deletes_the_users_document() {
        heldPicked()
        // The journal's folder cannot be made: a file has its name.
        journal.parentFile!!.mkdirs()
        journal.writeText("")
        val document = existing()

        val outcome = runBlocking { saveAs().restore(ID, document) }

        assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
        assertUntouched(document)
        assertTrue(told().isEmpty())
    }

    @Test
    fun a_file_no_longer_held_never_deletes_the_users_document() {
        val document = existing()
        val outcome = runBlocking { saveAs().restore(ID, document) }
        assertEquals(RestoreResult.Kept(RestoreResult.Kept.NOT_HELD), outcome.result)
        assertUntouched(document)
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun a_copy_that_no_longer_matches_never_deletes_the_users_document() {
        heldPicked()
        File(
            tmp.root,
            "nobackup/quarantine/" +
                dao.rows.value
                    .getValue(ID)
                    .storedName,
        ).writeText("changed")
        val document = existing()

        val outcome = runBlocking { saveAs().restore(ID, document) }

        assertEquals(RestoreResult.Kept(RestoreResult.Kept.HASH_MISMATCH), outcome.result)
        assertUntouched(document)
    }

    @Test
    fun settle_never_deletes_a_document_the_dead_restore_never_wrote() {
        heldPicked()
        val document = existing()
        // The process dies once the row is claimed: the document is recorded, nothing was written into it.
        cutter.cutAt = "row RESTORING"
        cutRestore(document)
        cutter.disarm()
        nextProcess()

        val left = settled()

        assertTrue(left.isEmpty())
        assertUntouched(document)
        assertEquals(
            QuarantineState.HELD,
            dao.rows.value
                .getValue(ID)
                .state,
        )
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun a_document_whose_open_fails_is_never_deleted() {
        heldPicked()
        // Empty by its size (the user's own 0-byte document, or the one the picker made): it is never opened.
        val document = created()
        fs.documentOpenFailure = true

        val outcome = runBlocking { saveAs().restore(ID, document) }

        assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
        assertTrue("never written into, so never deleted (Rule 1)", documents.deleted.isEmpty())
        assertTrue(fs.documentFiles.getValue(document).exists())
        assertTrue(told().isEmpty())
        assertHeld()
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun settle_never_deletes_a_document_the_dead_restore_was_only_opening() {
        heldPicked()
        val document = created()
        // The process dies while the document is being opened, before it is open.
        fs.documentOpenCut = true
        cutRestore(document)
        fs.documentOpenCut = false
        nextProcess()

        val left = settled()

        assertTrue(left.isEmpty())
        assertTrue("never written into, so never deleted (Rule 1)", documents.deleted.isEmpty())
        assertTrue(fs.documentFiles.getValue(document).exists())
        assertEquals(
            QuarantineState.HELD,
            dao.rows.value
                .getValue(ID)
                .state,
        )
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun every_journal_mark_is_synced_in_its_folder() {
        heldPicked()
        val document = created()
        fs.documentReadBack = { "0".repeat(64) }

        runBlocking { saveAs().restore(ID, document) }

        val entries = folderSyncs.map { it.single() }
        assertEquals(3, entries.size)
        assertTrue("recorded: ${entries[0]}", entries[0].startsWith("$document\n"))
        assertTrue("opening: ${entries[1]}", entries[1].startsWith("opening\n$document\n"))
        assertTrue("written: ${entries[2]}", entries[2].startsWith("written\n$document\n"))
    }

    @Test
    fun a_write_that_starts_after_the_restore_ended_is_refused() {
        val late = mutableListOf<DocumentWrite>()
        val document = created()
        val save =
            SaveAsRestore(
                journal,
                { null },
                { _, _, write ->
                    late += write
                    RestoreResult.Kept(RestoreResult.Kept.OTHER)
                },
                documents,
                { error("never looked at") },
                { _, _ -> error("nothing to tell") },
                callBudgetMs = SAVE_BUDGET_MS,
                syncFolder = ::syncFolder,
            )

        runBlocking { save.restore(ID, document) }
        // The provider's thread, abandoned past its deadline, reaches the write only now.
        val write = late.single()

        assertTrue("never opened late", runCatching { write.opening() }.isFailure)
        assertTrue("never written late", runCatching { write.opened() }.isFailure)
        write.closed(whole = true, CancellationSignal())
        assertTrue("no journal entry is made again", journal.listFiles().orEmpty().isEmpty())
        assertTrue(documents.deleted.isEmpty())
    }

    /**
     * A write, or a delete, that an earlier restore stopped waiting for is still inside the document's provider, and
     * may change it at any moment: nothing is written into it until that call has returned, by whichever of its URIs.
     */
    @Test
    fun a_document_with_a_call_left_inside_is_not_written_until_it_returns() =
        runBlocking {
            heldPicked()
            val document = created()
            val inATree = Uri.parse("content://downloads/tree/folder/document/saved")
            fs.documentFiles[inATree] = fs.documentFiles.getValue(document)
            for (leftBy in listOf("write", "delete")) {
                val hang = CountDownLatch(1)
                val door = hanging(hang)
                val calls = BoundedCalls(1, "test")
                val late =
                    runCatching {
                        calls.call(LEFT_MS) { signal ->
                            if (leftBy == "write") door.write(document, signal) {} else door.delete(document, signal)
                        }
                    }
                assertTrue("abandoned: $late", late.exceptionOrNull() is TimeoutCancellationException)
                documents.door = door

                for (uri in listOf(document, inATree)) {
                    val outcome = saveAs().restore(ID, uri)
                    assertEquals(leftBy, RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
                    assertEquals("$leftBy: nothing written", 0L, fs.documentFiles.getValue(uri).length())
                    assertTrue("$leftBy: not even recorded", folderSyncs.isEmpty())
                    assertTrue(documents.deleted.isEmpty() && told().isEmpty())
                    assertHeld()
                }

                hang.countDown()
                while (calls.busyThreads > 0) Thread.sleep(10)
            }
            assertEquals(RestoreResult.Restored(""), saveAs().restore(ID, document).result)
            assertEquals(CONTENT, fs.documentFiles.getValue(document).readText())
        }

    /** A door to a provider that answers nothing until [hang] is released. */
    private fun hanging(hang: CountDownLatch) =
        ForeignProviders({
            object : ProviderClient {
                override fun query(
                    uri: Uri,
                    columns: Array<String>,
                    filter: Bundle?,
                    signal: CancellationSignal,
                ): Cursor? = null

                override fun openTyped(
                    uri: Uri,
                    signal: CancellationSignal,
                ): AssetFileDescriptor? = null

                override fun openAsset(
                    uri: Uri,
                    mode: String,
                    signal: CancellationSignal,
                ): AssetFileDescriptor? {
                    hang.await()
                    return null
                }

                override fun call(
                    method: String,
                    extras: Bundle,
                ): Bundle? {
                    hang.await()
                    return null
                }

                override fun close() = Unit
            }
        })

    @Test
    fun a_document_with_content_is_refused_and_never_written() {
        heldPicked()
        val document = existing()

        val outcome = runBlocking { saveAs().restore(ID, document) }

        assertEquals(RestoreResult.Kept(RestoreResult.Kept.DOCUMENT_NOT_EMPTY), outcome.result)
        assertTrue("never opened for writing", fs.documentWrites.isEmpty())
        assertUntouched(document)
        assertTrue(told().isEmpty())
        assertHeld()
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun a_document_of_unknown_size_is_refused_and_never_written() {
        heldPicked()
        val document = created()
        fs.documentSizeUnknown += document

        val outcome = runBlocking { saveAs().restore(ID, document) }

        assertEquals(RestoreResult.Kept(RestoreResult.Kept.DOCUMENT_NOT_EMPTY), outcome.result)
        assertTrue("never opened for writing", fs.documentWrites.isEmpty())
        assertTrue("never deleted", documents.deleted.isEmpty())
        assertTrue(fs.documentFiles.getValue(document).exists())
        assertHeld()
    }

    /** An entry that can never be read does not keep its file from being deleted: it is told without a name, once. */
    @Test
    fun an_entry_that_cannot_be_read_is_told_without_a_name_and_its_file_can_be_deleted() {
        val document = cutWith(CONTENT)
        val entry = File(journal, ID)
        assertTrue(entry.delete())
        // A file that is there and whose reads fail.
        Files.createSymbolicLink(entry.toPath(), Path.of("/proc/self/mem"))
        assertThrows(IOException::class.java) { entry.readText() }

        runBlocking { saveAs().settle() }

        assertFalse(entry.exists())
        assertEquals("said, without its name", listOf(""), told())
        assertTrue(runBlocking { quarantine.delete(ID) })
        assertEquals("the document is never touched", CONTENT, textOf(document))
    }

    /** An entry that could not be taken away is taken up by the next settle of the same process. */
    @Test
    fun an_entry_that_could_not_be_taken_away_is_tried_again_by_the_next_settle() {
        val document = cutWith(CONTENT)
        val entry = File(journal, ID)
        val text = entry.readText()
        var stuck = true
        val q = quarantine
        val save =
            SaveAsRestore(
                journal,
                q::row,
                q::restoreTo,
                documents,
                q::storedFile,
                { name, uri ->
                    notices().tell(NoticeKind.LEFT_BEHIND, name, uri.toString())
                    // What is there now cannot be deleted: a folder with something in it.
                    if (stuck && entry.delete()) File(entry, "in the way").mkdirs()
                },
                syncFolder = {},
            )
        runBlocking { save.settle() }
        assertEquals("told, though its entry stays", listOf("saved.apk"), told())
        assertFalse(runBlocking { quarantine.delete(ID) })
        assertHeld()

        assertTrue(entry.deleteRecursively())
        entry.writeText(text)
        stuck = false
        runBlocking { save.settle() }
        assertFalse("not tried again in this process", entry.exists())
        assertEquals("said once", listOf("saved.apk"), told())
        assertTrue(runBlocking { quarantine.delete(ID) })
        assertEquals("the document is never touched", CONTENT, textOf(document))
    }

    /** The file is still held: its row `HELD` and its copy whole in the quarantine. */
    private fun assertHeld() {
        val row = dao.rows.value.getValue(ID)
        assertEquals(QuarantineState.HELD, row.state)
        assertEquals(CONTENT, File(tmp.root, "nobackup/quarantine/" + row.storedName).readText())
    }

    @Test
    fun picked_restore_uses_create_document() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val intent = SAVE_AS.createIntent(context, "evil.apk")
        assertEquals("never overwrites: a new document", Intent.ACTION_CREATE_DOCUMENT, intent.action)
        assertEquals("the provider's name", "evil.apk", intent.getStringExtra(Intent.EXTRA_TITLE))

        heldPicked()
        val document = created()
        val outcome = runBlocking { saveAs().restore(ID, document) }

        assertTrue("restored: $outcome", outcome.result is RestoreResult.Restored)
        assertEquals("saved.apk", outcome.savedName)
        assertTrue(told().isEmpty())
        assertEquals(CONTENT, fs.documentFiles.getValue(document).readText())
        assertNull("the copy left the quarantine", dao.rows.value[ID])
        assertTrue("never deleted", documents.deleted.isEmpty())
        assertTrue("journal settled", journal.listFiles().orEmpty().isEmpty())
        assertTrue("no path: no restored_files entry", restored.rows.isEmpty())
    }

    @Test
    fun a_kept_restore_deletes_its_document_or_says_it_is_there() {
        heldPicked()
        fs.documentWriteFailure = FsFailure.OTHER
        val document = created()

        val kept = runBlocking { saveAs().restore(ID, document) }
        assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), kept.result)
        assertEquals(listOf(document), documents.deleted)
        assertTrue(told().isEmpty())
        assertEquals(
            QuarantineState.HELD,
            dao.rows.value
                .getValue(ID)
                .state,
        )

        documents.refuse = true
        val again = runBlocking { saveAs().restore(ID, created()) }
        assertEquals("the user is told what to delete", listOf("saved.apk"), told())
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    /** Kills the process with [holds] in the document that it was writing; [once] the file is held. */
    private fun cutWith(
        holds: String,
        once: () -> Unit = {},
    ): Uri {
        heldPicked()
        once()
        val document = created()
        cutter.cutAt = "writeDocument"
        cutRestore(document)
        cutter.disarm()
        fs.documentFiles.getValue(document).writeText(holds)
        nextProcess()
        return document
    }

    /** Whole, cut, edited, shortened or empty: nobody finishes the restore nor deletes the document, and it is said. */
    @Test
    fun a_document_of_a_dead_process_stays_as_it_is_and_is_said() {
        for (holds in listOf(CONTENT, "", CONTENT.take(4), CONTENT.dropLast(1), "$CONTENT and more", THEIRS)) {
            val document = cutWith(holds)
            assertHeld()
            assertEquals(holds, listOf("saved.apk"), settled())
            assertTrue("said once", settled().isEmpty())
            assertTrue(documents.deleted.isEmpty())
            assertEquals(holds, textOf(document))
            assertHeld()
            assertTrue(journal.listFiles().orEmpty().isEmpty())
            dao.rows.value = emptyMap()
        }
    }

    /** An editor truncates the document to write it again, and the next process's screen passes right then. */
    @Test
    fun an_editor_that_truncates_and_then_writes_keeps_its_document() {
        val document = cutWith(CONTENT)
        fs.documentFiles.getValue(document).outputStream().use { editor ->
            runBlocking { saveAs().settle() }
            editor.write(THEIRS.toByteArray())
        }
        assertEquals(THEIRS, textOf(document))
        assertHeld()
    }

    /** Neither the live restore nor a later process forgets a document that could not be told: the next tells it. */
    @Test
    fun a_document_whose_notice_cannot_be_stored_is_said_by_the_next_settle() {
        val inTheWay = File(tmp.root, "nobackup/notices.tmp")
        heldPicked()
        documents.refuse = true
        fs.documentWriteFailure = FsFailure.OTHER
        assertTrue(inTheWay.mkdirs())
        val live = saveAs()
        val outcome = runBlocking { live.restore(ID, created()) }
        assertEquals("answered all the same", RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
        nextProcess()
        for (next in listOf(live, saveAs())) {
            runBlocking { next.settle() }
            assertTrue(told().isEmpty())
            assertEquals("its entry stays", listOf(ID), journal.list()?.toList())
        }
        assertTrue(inTheWay.delete())
        runBlocking { live.settle() }
        assertEquals(listOf("saved.apk"), told())
        assertEquals(emptyList<String>(), journal.list()?.toList())
    }

    /** «Borrar» settles first: the file is still held, so it is deleted, and what is outside stays and is said. */
    @Test
    fun a_delete_after_a_cut_restore_is_done_and_its_document_is_said() {
        val document = cutWith(CONTENT)
        val left = settled()
        assertEquals(listOf("saved.apk"), left)
        assertTrue(runBlocking { quarantine.delete(ID) })
        assertEquals(CONTENT, textOf(document))
        assertTrue(dao.rows.value.isEmpty())
    }

    /**
     * The notice of the document cannot be stored: the held file is not deleted, by the screen or by anybody else, nor
     * does its row go by any other way, until the notice is kept.
     */
    @Test
    fun a_file_whose_document_could_not_be_told_is_not_deleted_until_it_is() {
        val inTheWay = File(tmp.root, "nobackup/notices.tmp")
        val document = cutWith(CONTENT) { assertTrue(inTheWay.mkdirs()) }
        val save = saveAs()
        val sources =
            QuarantineSources(
                rows = dao.observeAll(),
                restore = quarantine::restore,
                delete = quarantine::delete,
                saveAs = save::restore,
                settle = save::settle,
                notices = notices()::read,
            )
        val vm = QuarantineViewModel(sources, Dispatchers.IO) { _, _ -> }

        fun delete(): QuarantineMessage =
            runBlocking {
                vm.delete(ID)
                withTimeout(WAIT_MS) { vm.state.first { !it.busy && it.said.isNotEmpty() } }.messages.single()
            }
        try {
            runBlocking { withTimeout(WAIT_MS) { vm.state.first { it.items.isNotEmpty() } } }
            val failed = delete()
            assertTrue("$failed", failed is QuarantineMessage.DeleteFailed)
            assertFalse("no other caller goes round it", runBlocking { quarantine.delete(ID) })
            assertEquals(RestoreResult.NeedsSaveAs, runBlocking { quarantine.restore(ID) })
            assertNull(runBlocking { save.restore(ID, Uri.parse("content://made.up.test/document/other")) }.result)
            runBlocking { quarantine.recover() }
            assertHeld()
            assertEquals(CONTENT, textOf(document))
            assertEquals("its entry stays", listOf(ID), journal.list()?.toList())

            assertTrue(inTheWay.delete())
            vm.dismissMessage(failed)
            val done = delete()
            assertTrue("$done", done is QuarantineMessage.Deleted)
            assertTrue(dao.rows.value.isEmpty())
            assertEquals(listOf("saved.apk"), told())
            assertEquals(CONTENT, textOf(document))
        } finally {
            vm.close()
        }
    }

    /** Two documents that their provider gives no name are two notices; the same one told again is still one. */
    @Test
    fun two_documents_without_a_name_are_both_said() {
        heldPicked()
        val row = dao.rows.value.getValue(ID)
        journal.mkdirs()
        repeat(2) {
            for (id in listOf("one", "two")) {
                dao.rows.value += id to row.copy(id = id)
                File(journal, id).writeText("written\ncontent://made.up.test/document/$id\n")
            }
            runBlocking { saveAs().settle() }
            assertEquals(listOf("", ""), told())
        }
    }

    /** The document that an earlier restore left is chosen again: never written over. Another one is restored into. */
    @Test
    fun a_restore_asked_again_never_overwrites_the_document_left_before() {
        val document = cutWith(CONTENT.take(4))
        val again = runBlocking { saveAs().restore(ID, document) }
        assertEquals(RestoreResult.Kept(RestoreResult.Kept.DOCUMENT_NOT_EMPTY), again.result)
        assertEquals("the earlier one is said", listOf("saved.apk"), told())
        assertEquals(CONTENT.take(4), textOf(document))
        assertHeld()
        val other = Uri.parse("content://downloads/document/other")
        fs.documentFiles[other] = File(tmp.root, "other.apk").apply { writeText("") }
        assertEquals(RestoreResult.Restored(""), runBlocking { saveAs().restore(ID, other) }.result)
        assertEquals(CONTENT, textOf(other))
    }

    /** Fails to close with every byte written, or to be read back once: it is not restored, whatever is read later. */
    @Test
    fun a_save_as_with_a_step_that_failed_is_never_finished() {
        heldPicked()
        val steps =
            listOf<Pair<String, () -> Unit>>(
                "close" to { fs.documentCloseFailure = FsFailure.OTHER },
                "read back" to { fs.documentReadBack = { "0".repeat(64) } },
                "commit" to { cutter.refuseWrites(2) },
            )
        for ((step, fail) in steps) {
            documents.deleted.clear()
            val document = created()
            fail()
            val outcome = runBlocking { saveAs().restore(ID, document) }
            fs.documentCloseFailure = null
            fs.documentReadBack = null
            cutter.refuseWrites(null)
            assertEquals(step, RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
            assertHeld()
            assertEquals("$step: it takes back what it wrote", listOf(document), documents.deleted)
            assertTrue(step, told().isEmpty())
            assertTrue(step, journal.listFiles().orEmpty().isEmpty())
        }
    }

    /** The commit was stored although it threw: the restore is done, and its document is never deleted. */
    @Test
    fun a_commit_that_threw_once_stored_is_a_restore() {
        heldPicked()
        val document = created()
        cutter.failAt = "row DELETING"
        assertEquals(RestoreResult.Restored(""), runBlocking { saveAs().restore(ID, document) }.result)
        assertTrue(documents.deleted.isEmpty())
        assertEquals(CONTENT, textOf(document))
        assertNull(dao.rows.value[ID])
    }

    /** The same, but the document is not what the call left, or cannot be told: it stays and is said. */
    @Test
    fun a_failed_save_as_leaves_what_it_cannot_tell_and_says_it() {
        heldPicked()
        val people =
            listOf<Pair<String, (File) -> Unit>>(
                "edits" to { it.writeText(THEIRS) },
                "adds" to { it.appendText(" and more") },
                "shortens" to { it.writeText(CONTENT.dropLast(1)) },
                "empties" to { it.writeText("") },
                "fewer bytes than its size" to { documents.gives = { bytes -> bytes.copyOf(4) } },
                "while it is looked at" to { documents.afterRead = { it.appendText(" and more") } },
                "no date" to {},
            )
        // The same before the restore looks at what its write left, for what is already seen then; or with no date.
        val early = people.take(4).map { (what, act) -> "$what, early" to act }
        for ((what, act) in people + early) {
            val document = created()
            val file = fs.documentFiles.getValue(document)
            documents.undated = what == "no date"
            if (what.endsWith("early")) fs.afterDocumentWrite = act
            fs.documentReadBack = {
                if (!what.endsWith("early")) act(file)
                "0".repeat(64)
            }
            val outcome = runBlocking { saveAs().restore(ID, document) }
            fs.documentReadBack = null
            fs.afterDocumentWrite = {}
            documents.undated = false
            documents.gives = null
            documents.afterRead = {}
            assertEquals(what, RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
            assertTrue(what, documents.deleted.isEmpty() && file.exists())
            assertEquals(what, listOf("saved.apk"), told())
            assertHeld()
        }
    }

    /** What the person does with the document between the failure and the recovery. */
    private enum class Person(
        val act: (File) -> Unit,
    ) {
        NOTHING({}),
        EDITS({ it.writeText(THEIRS) }),
        SHORTENS({ if (it.exists()) it.writeText(it.readText().dropLast(1)) }),
        EMPTIES({ if (it.exists()) it.writeText("") }),
    }

    /**
     * The store refuses each write of a «Guardar como», one by one, once or from then on; then the person does
     * something with the document or not; then the next recovery. There is always a whole copy, nothing outside is
     * touched by the recovery, and what was answered was true.
     */
    @Test
    fun a_save_as_whose_writes_are_refused_loses_nothing() {
        for (stays in listOf(false, true)) {
            for (person in Person.entries) {
                for (cut in listOf(false, true)) {
                    val refused = generateSequence(1) { it + 1 }.takeWhile { saveAsRefusing(it, stays, person, cut) }
                    assertTrue(refused.count() > 1)
                }
            }
        }
    }

    private fun textOf(document: Uri): String? {
        val file = fs.documentFiles.getValue(document)
        return file.takeIf { it.exists() }?.readText()
    }

    /** One of them, its write [n] refused and its document [cut] half way or not; false if it has no such write. */
    private fun saveAsRefusing(
        n: Int,
        stays: Boolean,
        person: Person,
        cut: Boolean,
    ): Boolean {
        close()
        dao.rows.value = emptyMap()
        current = null
        heldPicked()
        val document = created()
        fs.documentWrites.clear()
        val at = "write $n, stays $stays, document cut $cut, $person"
        fs.documentWriteFailure = FsFailure.OTHER.takeIf { cut }
        cutter.refuseWrites(n, stays)
        val outcome = runBlocking { saveAs().restore(ID, document) }
        val answer = outcome.result
        cutter.refuseWrites(null)
        if (answer is RestoreResult.Restored) assertEquals(at, CONTENT, textOf(document))
        if (answer is RestoreResult.Kept) assertHeld()
        assertTrue(at, told().isEmpty())

        person.act(fs.documentFiles.getValue(document))
        val now = textOf(document)
        runBlocking { quarantine.recover() }
        val left = settled()
        assertEquals("$at: nothing outside is touched", now, textOf(document))
        assertEquals(at, answer !is RestoreResult.Restored, ID in dao.rows.value)
        if (answer !is RestoreResult.Restored) assertHeld()
        // Not answered, with the document open for writing: what may be there is said now.
        val unsaid = answer == null && fs.documentWrites.isNotEmpty()
        assertEquals(at, if (unsaid) listOf("saved.apk") else emptyList<String>(), left)
        return cutter.refusedName != null
    }

    /** A recovery in the middle of a «Guardar como» does not touch its row, and the restore then ends well. */
    @Test
    fun a_recovery_in_the_middle_of_a_save_as_does_not_touch_it() =
        runBlocking {
            heldPicked()
            val document = created()
            val hang = CountDownLatch(1)
            fs.documentWriteHang = hang
            current = newQuarantine(saveBudgetMs = 60_000L)
            val save = async(Dispatchers.Default) { saveAs().restore(ID, document) }
            assertTrue("the write blocked", fs.documentWriteEntered.tryAcquire(10, TimeUnit.SECONDS))
            val row = dao.rows.value.getValue(ID)
            assertEquals(0, quarantine.recover())
            assertEquals("not said as unfinished", 0, quarantine.unfinished())
            val busy = RestoreResult.Kept(RestoreResult.Kept.OTHER)
            assertEquals("nor claimed twice", busy, quarantine.restoreTo(ID, document))
            assertFalse(quarantine.delete(ID))
            assertEquals(row, dao.rows.value.getValue(ID))
            hang.countDown()
            assertTrue(withTimeout(10_000) { save.await() }.result is RestoreResult.Restored)
            assertEquals(CONTENT, fs.documentFiles.getValue(document).readText())
            assertNull(dao.rows.value[ID])
        }

    @Test
    fun a_document_cut_mid_write_is_never_taken_for_a_restored_file() {
        heldPicked()
        val document = created()
        cutter.cutAt = "writeDocument"
        try {
            runBlocking { saveAs().restore(ID, document) }
            fail("the process should have died")
        } catch (_: Cut) {
            // The process died with the document written but not checked; not all of it had reached the provider.
        }
        cutter.disarm()
        fs.documentFiles.getValue(document).writeText(CONTENT.dropLast(1))
        assertEquals(
            "never committed: claimed, without a target",
            QuarantineState.RESTORING,
            dao.rows.value
                .getValue(ID)
                .state,
        )
        assertTrue("before the recovery: left for later", settled().isEmpty())
        assertTrue(documents.deleted.isEmpty())

        // The next process: its recovery returns the row to HELD; the document stays, and is said.
        nextProcess()
        val left = settled()

        assertEquals(listOf("saved.apk"), left)
        assertTrue("never deleted by another process", documents.deleted.isEmpty())
        assertEquals(CONTENT.dropLast(1), textOf(document))
        assertEquals(
            "the file is still held",
            QuarantineState.HELD,
            dao.rows.value
                .getValue(ID)
                .state,
        )
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun a_restore_committed_before_the_death_keeps_its_document() {
        heldPicked()
        val document = created()
        cutter.cutAt = "row DELETING"
        cutRestore(document)
        cutter.disarm()
        nextProcess()

        val left = settled()

        assertTrue(left.isEmpty())
        assertTrue("the restored file stays", documents.deleted.isEmpty())
        assertEquals(CONTENT, fs.documentFiles.getValue(document).readText())
        assertTrue(journal.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun a_failed_write_is_kept_and_its_partial_document_deleted() {
        heldPicked()
        fs.documentWriteFailure = FsFailure.NO_SPACE
        val document = created()

        val outcome = runBlocking { saveAs().restore(ID, document) }

        assertTrue(outcome.result is RestoreResult.Kept)
        assertEquals(listOf(document), documents.deleted)
        assertEquals(
            QuarantineState.HELD,
            dao.rows.value
                .getValue(ID)
                .state,
        )
    }

    @Test
    fun a_journal_id_is_never_a_path() {
        val document = created()
        val outcome = runBlocking { saveAs().restore("../escape", document) }
        assertEquals(RestoreResult.Kept(RestoreResult.Kept.NOT_HELD), outcome.result)
        assertFalse(File(tmp.root, "nobackup/escape").exists())
        assertTrue("never written into, so never deleted (audit DNH-M3)", documents.deleted.isEmpty())
    }

    @Test
    fun a_hung_document_provider_never_holds_the_quarantine() =
        runBlocking {
            heldPicked()
            val document = created()
            val hang = CountDownLatch(1)
            fs.documentWriteHang = hang
            try {
                val save = async(Dispatchers.Default) { saveAs().restore(ID, document) }
                assertTrue("the write blocked", fs.documentWriteEntered.tryAcquire(10, TimeUnit.SECONDS))

                // The quarantine's lock is free while the user's provider holds its write.
                val other = withTimeout(10_000) { capture() }
                assertTrue("another capture is not held up: $other", other is MoveResult.Moved)
                withTimeout(10_000) { quarantine.recover() }
                assertEquals(
                    "this process's own save is not a dead process's restore",
                    QuarantineState.RESTORING,
                    dao.rows.value
                        .getValue(ID)
                        .state,
                )
                assertTrue("the write is still blocked", save.isActive)

                val outcome = withTimeout(10_000) { save.await() }
                assertEquals(
                    "a write that did not answer is never a restore",
                    RestoreResult.Kept(RestoreResult.Kept.OTHER),
                    outcome.result,
                )
                assertEquals(
                    "the copy is held again",
                    QuarantineState.HELD,
                    dao.rows.value
                        .getValue(ID)
                        .state,
                )
                assertTrue("its provider may still write into it: it stays", documents.deleted.isEmpty())
                assertEquals("and is said", listOf("saved.apk"), told())
                assertTrue(journal.listFiles().orEmpty().isEmpty())
            } finally {
                hang.countDown()
            }
        }

    @Test
    fun a_document_whose_provider_never_deletes_it_is_reported_in_time() =
        runBlocking {
            heldPicked()
            fs.documentWriteFailure = FsFailure.OTHER
            val hang = CountDownLatch(1)
            documents.hang = hang
            try {
                val outcome = withTimeout(10_000) { saveAs().restore(ID, created()) }
                assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
                assertEquals("said, not waited for", listOf("saved.apk"), told())
            } finally {
                hang.countDown()
            }
        }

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

    @Test
    fun save_falls_back_to_another_mode_where_one_is_refused() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        Robolectric.setupContentProvider(NoTruncateProvider::class.java, "notruncate")
        NoTruncateProvider.target = File(tmp.root, "document.bin").apply { writeText("") }
        NoTruncateProvider.modes.clear()
        NoTruncateProvider.refused = setOf("rw")
        val from = File(tmp.root, "held.q").apply { writeText(CONTENT) }
        val uri = Uri.parse("content://notruncate/document/1")

        AndroidQuarantineFs(context.contentResolver).writeDocument(uri, from, CancellationSignal()) {}

        assertEquals(listOf("rw", "w"), NoTruncateProvider.modes)
        assertEquals(CONTENT, NoTruncateProvider.target.readText())
    }

    /** Another app wrote into the document after its size was asked: what it wrote is not touched. */
    @Test
    fun a_document_that_is_not_empty_once_open_is_not_written_into() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        Robolectric.setupContentProvider(NoTruncateProvider::class.java, "notruncate")
        NoTruncateProvider.target = File(tmp.root, "document.bin").apply { writeText(THEIRS) }
        NoTruncateProvider.modes.clear()
        NoTruncateProvider.refused = emptySet()
        val from = File(tmp.root, "held.q").apply { writeText(CONTENT) }
        val uri = Uri.parse("content://notruncate/document/1")
        var opened = false

        val thrown =
            runCatching {
                AndroidQuarantineFs(context.contentResolver)
                    .writeDocument(uri, from, CancellationSignal()) { opened = true }
            }

        assertTrue("$thrown", thrown.exceptionOrNull() is DocumentNotEmpty)
        assertFalse("never said to be written into", opened)
        assertEquals("opened without emptying it", THEIRS, NoTruncateProvider.target.readText())
        assertEquals(listOf("rw"), NoTruncateProvider.modes)
    }

    /** The restore says why, and leaves that document as it is. */
    @Test
    fun a_document_written_by_another_app_as_it_is_opened_is_kept() {
        heldPicked()
        val document = created()
        fs.beforeDocumentOpen = { it.writeText(THEIRS) }
        val outcome = runBlocking { saveAs().restore(ID, document) }
        assertEquals(RestoreResult.Kept(RestoreResult.Kept.DOCUMENT_NOT_EMPTY), outcome.result)
        assertEquals(THEIRS, textOf(document))
        assertTrue(documents.deleted.isEmpty())
        assertTrue("nothing of ours is there to be told", told().isEmpty())
    }

    /** A provider that never answers the open: the restore ends in time, and the document is not one it wrote into. */
    @Test
    fun a_provider_that_hangs_at_the_open_leaves_its_document_alone() =
        runBlocking {
            heldPicked()
            val document = created()
            val hang = CountDownLatch(1)
            fs.documentOpenHang = hang
            try {
                val save = async(Dispatchers.Default) { saveAs().restore(ID, document) }
                assertTrue("the open blocked", fs.documentOpenEntered.tryAcquire(10, TimeUnit.SECONDS))
                assertTrue(withTimeout(10_000) { capture() } is MoveResult.Moved)
                val outcome = withTimeout(10_000) { save.await() }
                assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
                assertEquals(
                    QuarantineState.HELD,
                    dao.rows.value
                        .getValue(ID)
                        .state,
                )
            } finally {
                hang.countDown()
            }
            assertTrue("never deleted", documents.deleted.isEmpty())
            assertTrue("nor told: nothing was written into it", told().isEmpty())
            assertEquals("", textOf(document))
            assertTrue(journal.listFiles().orEmpty().isEmpty())
        }

    @Test
    fun the_document_size_is_the_providers_and_unknown_is_null() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        Robolectric.setupContentProvider(NoTruncateProvider::class.java, "notruncate")
        val fs = AndroidQuarantineFs(context.contentResolver)
        val uri = Uri.parse("content://notruncate/document/1")

        NoTruncateProvider.size = 0L
        assertEquals(0L, fs.documentSize(uri, CancellationSignal()))
        NoTruncateProvider.size = 42L
        assertEquals(42L, fs.documentSize(uri, CancellationSignal()))
        NoTruncateProvider.size = null
        assertNull("no size given: unknown", fs.documentSize(uri, CancellationSignal()))
        NoTruncateProvider.noCursor = true
        assertNull("no answer: unknown", fs.documentSize(uri, CancellationSignal()))
        NoTruncateProvider.noCursor = false
    }

    /** Only what cannot be synced, a pipe, is let go: any other failure may have lost the bytes. */
    @Test
    fun only_a_descriptor_that_cannot_be_synced_is_accepted_unsynced() {
        syncOrPipe { throw ErrnoException("fsync", OsConstants.EINVAL) }
        for (errno in listOf(OsConstants.EIO, OsConstants.ENOSPC, OsConstants.EROFS)) {
            assertTrue("$errno", runCatching { syncOrPipe { throw ErrnoException("fsync", errno) } }.isFailure)
        }
    }

    private fun sha(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).joinToString("") { "%02x".format(it) }

    private companion object {
        const val ID = "123e4567-e89b-12d3-a456-426614174000"
        const val CONTENT = "the held file"
        const val THEIRS = "what they wrote"
        const val USER_BYTES = "the user's own invoice"
        const val SAVE_BUDGET_MS = 500L
        const val LEFT_MS = 200L
        const val WAIT_MS = 20_000L
    }

    /** Runs a restore that the [cutter] kills: the process dies wherever it is armed. */
    private fun cutRestore(document: Uri) {
        try {
            runBlocking { saveAs().restore(ID, document) }
            fail("the process should have died")
        } catch (_: Cut) {
            // The process died where the cutter was armed.
        }
    }
}

/** A provider that refuses the modes of [refused], as some do, and writes [target] on any other. */
class NoTruncateProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        modes += mode
        require(mode !in refused) { "Unsupported mode: $mode" }
        return ParcelFileDescriptor.open(target, ParcelFileDescriptor.MODE_WRITE_ONLY)
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? {
        if (noCursor) return null
        return MatrixCursor(arrayOf(OpenableColumns.SIZE)).apply { addRow(arrayOf<Any?>(size)) }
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
        lateinit var target: File
        val modes = mutableListOf<String>()
        var refused = emptySet<String>()

        /** The `OpenableColumns.SIZE` it gives (null: none); [noCursor]: no answer at all. */
        var size: Long? = 0L
        var noCursor = false
    }
}
