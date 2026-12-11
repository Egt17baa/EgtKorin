// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.ui.SAVE_AS
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
import java.security.MessageDigest

/**
 * «Guardar como» of a picked file (Plan 5b Task 24; Task 15 M-a and M-c): the document the user creates gets the held
 * file, a document that is not the restored file never stays looking like one (even when the process dies while it is
 * written), and a provider without mode `"wt"` still gets it through `"w"`.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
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
            ids = { ID },
            restoredSuffix = { "restaurado" },
        )
    }

    /** The provider side of «Guardar como»: what was deleted, and what can be. */
    private val documents =
        object : SaveAsDocuments {
            val deleted = mutableListOf<Uri>()
            var refuse = false

            override fun delete(uri: Uri): Boolean {
                if (refuse) return false
                deleted += uri
                fs.documentFiles[uri]?.delete()
                return true
            }

            override fun name(uri: Uri): String = "saved.apk"
        }

    /** A new process's «Guardar como»: the same journal, nothing remembered. */
    private fun saveAs() = SaveAsRestore(journal, quarantine::row, quarantine::restoreTo, documents)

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
        assertTrue(outcome.leftBehind.isEmpty())
        assertEquals(CONTENT, fs.documentFiles.getValue(document).readText())
        assertNull("the copy left the quarantine", dao.rows.value[ID])
        assertTrue("never deleted", documents.deleted.isEmpty())
        assertTrue("journal settled", journal.listFiles().orEmpty().isEmpty())
        assertTrue("no path: no restored_files entry", restored.rows.isEmpty())
    }

    @Test
    fun a_kept_restore_deletes_its_document_or_says_it_is_there() {
        heldPicked()
        fs.documentReadBack = { "0".repeat(64) }
        val document = created()

        val kept = runBlocking { saveAs().restore(ID, document) }
        assertEquals(RestoreResult.Kept(RestoreResult.Kept.HASH_MISMATCH), kept.result)
        assertEquals(listOf(document), documents.deleted)
        assertTrue(kept.leftBehind.isEmpty())
        assertEquals(
            QuarantineState.HELD,
            dao.rows.value
                .getValue(ID)
                .state,
        )

        documents.refuse = true
        val again = runBlocking { saveAs().restore(ID, created()) }
        assertEquals("the user is told what to delete", listOf("saved.apk"), again.leftBehind)
        assertTrue(journal.listFiles().orEmpty().isEmpty())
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
            // The process died with the document written but not checked.
        }
        cutter.disarm()
        assertEquals(
            "never committed",
            QuarantineState.HELD,
            dao.rows.value
                .getValue(ID)
                .state,
        )

        // The next process, before anything else: the document is not the restored file and goes.
        val left = runBlocking { saveAs().settle() }

        assertTrue(left.isEmpty())
        assertEquals(listOf(document), documents.deleted)
        assertFalse(fs.documentFiles.getValue(document).exists())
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
    fun a_cut_document_that_cannot_be_deleted_is_reported() {
        heldPicked()
        val document = created()
        cutter.cutAt = "writeDocument"
        cutRestore(document)
        cutter.disarm()
        documents.refuse = true

        assertEquals(listOf("saved.apk"), runBlocking { saveAs().settle() })
        assertTrue("reported once", runBlocking { saveAs().settle() }.isEmpty())
    }

    @Test
    fun a_restore_committed_before_the_death_keeps_its_document() {
        heldPicked()
        val document = created()
        cutter.cutAt = "row DELETING"
        cutRestore(document)
        cutter.disarm()

        val left = runBlocking { saveAs().settle() }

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
        assertEquals(listOf(document), documents.deleted)
    }

    @Test
    fun save_falls_back_to_mode_w_where_wt_is_refused() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        Robolectric.setupContentProvider(NoTruncateProvider::class.java, "notruncate")
        NoTruncateProvider.target = File(tmp.root, "document.bin").apply { writeText("") }
        NoTruncateProvider.modes.clear()
        val from = File(tmp.root, "held.q").apply { writeText(CONTENT) }
        val uri = Uri.parse("content://notruncate/document/1")

        AndroidQuarantineFs(context.contentResolver).writeDocument(uri, from)

        assertEquals(listOf("wt", "w"), NoTruncateProvider.modes)
        assertEquals(CONTENT, NoTruncateProvider.target.readText())
    }

    private fun sha(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).joinToString("") { "%02x".format(it) }

    private companion object {
        const val ID = "123e4567-e89b-12d3-a456-426614174000"
        const val CONTENT = "the held file"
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

/** A provider that refuses mode `"wt"`, as some do, and writes [target] on `"w"`. */
class NoTruncateProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        modes += mode
        require(mode != "wt") { "Unsupported mode: $mode" }
        return ParcelFileDescriptor.open(target, ParcelFileDescriptor.MODE_WRITE_ONLY)
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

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
    }
}
