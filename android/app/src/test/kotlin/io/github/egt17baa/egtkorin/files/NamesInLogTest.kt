// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Application
import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.io.IOException
import java.nio.file.NoSuchFileException
import java.security.MessageDigest

/**
 * No failure of a restore writes the person's file, its folder or its document to the device's log: the text of an
 * exception of `java.nio.file` is the whole path, and a provider may put anything in its own. The kind of failure is
 * still there.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class NamesInLogTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val cutter = Cutter()
    private val fs = FakeQuarantineFs(cutter)
    private val dao = FakeQuarantineDao(cutter)

    /** The store's file system, whose [failing] step fails as `java.nio.file` does. */
    private fun failing(failing: String) =
        object : QuarantineFs by fs {
            override fun sync(f: File) {
                if (failing == "sync" && MARK in f.name) {
                    throw QuarantineFsException(FsFailure.READ_ONLY, "sync failed", NoSuchFileException(f.path))
                }
                fs.sync(f)
            }

            override fun createExclusive(f: File) =
                fs.createExclusive(f).let { file ->
                    if (failing != "write") return@let file
                    val out =
                        object : java.io.FilterOutputStream(file.out) {
                            override fun write(
                                b: ByteArray,
                                off: Int,
                                len: Int,
                            ) = throw NoSuchFileException(f.path)
                        }
                    CreatedFile(out, file.identity)
                }
        }

    private fun quarantine(fs: QuarantineFs) =
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = dao,
            restored = FakeRestoredFileDao(cutter),
            fs = fs,
            results = FakeFileScanDao(cutter),
            sharedRoots = { listOf(tmp.root) },
            access = StorageAccess { true },
            notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
            saveAsUnsettled = { false },
            clock = { 1_000L },
            ids = { ID },
            restoredSuffix = { "restaurado" },
        )

    /** Holds a file, moved from its path, or picked. */
    private suspend fun hold(
        quarantine: Quarantine,
        picked: Boolean,
    ) {
        val file = File(tmp.root, "Download/$MARK.pdf").apply { parentFile!!.mkdirs() }.also { it.writeText(CONTENT) }
        val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        val opened = OpenedFile(pfd, FakeQuarantineFs.identityOf(file), file.name, file.takeIf { picked })
        val source = if (picked) FileSource.Picked(DOCUMENT) else FileSource.Path(file)
        opened.use {
            val moved = quarantine.move(it, source, sha(CONTENT), QuarantineReason.RISK_BY_USER, emptyList())
            assertTrue("$moved", moved is MoveResult.Moved)
        }
        ShadowLog.clear()
    }

    /** What was logged names nothing of the person's, and has [said]. */
    private fun assertLogged(vararg said: String) {
        val logged =
            ShadowLog.getLogs().filter { it.tag == "EgtKorin" }.map {
                it.msg + "\n" + it.throwable?.stackTraceToString().orEmpty()
            }
        logged.forEach { assertFalse(it, MARK in it) }
        for (text in said) assertTrue("$text in $logged", logged.any { text in it })
    }

    @Test
    fun a_restored_file_that_cannot_be_written_or_synced_is_not_named() =
        runBlocking {
            for (step in listOf("sync", "write")) {
                val quarantine = quarantine(failing(step))
                hold(quarantine, picked = false)

                assertTrue(step, quarantine.restore(ID) is RestoreResult.Kept)

                val kind = "NoSuchFileException"
                if (step == "sync") assertLogged("not synced", "READ_ONLY", kind) else assertLogged("not written", kind)
                assertEquals(
                    QuarantineState.HELD,
                    dao.rows.value
                        .getValue(ID)
                        .state,
                )
                dao.rows.value = emptyMap()
            }
        }

    @Test
    fun a_restored_file_that_cannot_be_compared_is_not_named() {
        val gone = File(tmp.root, "$MARK.pdf")
        ShadowLog.clear()
        assertEquals(Likeness.UNREADABLE, AndroidQuarantineFs.likenessOf(gone, gone))
        assertLogged("not compared", "FileNotFoundException")
    }

    @Test
    fun a_document_that_cannot_be_read_back_is_not_named() {
        Robolectric.setupContentProvider(TalkingProvider::class.java, DOCUMENT.authority)
        val resolver = ApplicationProvider.getApplicationContext<Application>().contentResolver
        ShadowLog.clear()
        assertNull(AndroidQuarantineFs(resolver).hashDocument(DOCUMENT, CancellationSignal()))
        assertLogged("not read back", "IllegalStateException")
    }

    @Test
    fun a_document_that_cannot_be_looked_at_is_not_named() =
        runBlocking {
            for (stampFails in listOf(true, false)) {
                val quarantine = quarantine(fs)
                hold(quarantine, picked = true)
                fs.documentFiles[DOCUMENT] = File(tmp.root, "document").apply { writeText("") }
                fs.documentReadBack = { "0".repeat(64) }

                val outcome = saveAs(quarantine, stampFails).restore(ID, DOCUMENT)

                assertTrue("${outcome.result}", outcome.result is RestoreResult.Kept)
                val said = if (stampFails) "did not say what it holds" else "not looked at"
                assertLogged(said, "IllegalStateException")
                dao.rows.value = emptyMap()
            }
        }

    /** «Guardar como» over a provider whose failures name the document: [stampFails], or reading it does. */
    private fun saveAs(
        quarantine: Quarantine,
        stampFails: Boolean,
    ) = SaveAsRestore(
        File(tmp.root, "nobackup/saveas"),
        quarantine::row,
        quarantine::restoreTo,
        object : SaveAsDocuments {
            override fun delete(
                uri: Uri,
                signal: CancellationSignal,
            ): Boolean = false

            override fun inside(uri: Uri): Boolean = false

            override fun name(
                uri: Uri,
                signal: CancellationSignal,
            ): String = "saved.apk"

            override fun stamp(
                uri: Uri,
                signal: CancellationSignal,
            ): DocumentStamp = if (stampFails) error("no $MARK") else DocumentStamp(1, 1)

            override fun compare(
                uri: Uri,
                held: File,
                signal: CancellationSignal,
            ): Comparison = throw IllegalStateException("no $MARK", IOException(MARK))
        },
        quarantine::storedFile,
        { _, _ -> },
        syncFolder = {},
    )

    private fun sha(s: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }

    /** A provider that names the document in what it throws. */
    class TalkingProvider : ContentProvider() {
        override fun onCreate(): Boolean = true

        override fun openFile(
            uri: Uri,
            mode: String,
        ): ParcelFileDescriptor = error("no $MARK")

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
    }

    private companion object {
        const val MARK = "nomina-de-prueba-7731"
        const val CONTENT = "held content"
        const val ID = "id1"
        val DOCUMENT: Uri = Uri.parse("content://talking/document/1")
    }
}
