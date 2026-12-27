// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.app.Application
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.files.BoundedCalls
import io.github.egt17baa.egtkorin.files.ForeignProviders
import io.github.egt17baa.egtkorin.files.ProviderClient
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch

/** A report is saved only when it was read back whole; else it is an error, and what may be left is said. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ReportFileTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val document by lazy { File(tmp.root, "document").apply { createNewFile() } }
    private val asked = CopyOnWriteArrayList<String>()

    /** What the provider does before it answers each call: «size», «write», «read» or «delete». */
    private var before: (String) -> Unit = {}
    private var size: () -> Long? = { document.length() }
    private var answersDelete = true

    private inner class Client : ProviderClient {
        private fun ask(what: String) {
            asked += what
            before(what)
        }

        override fun query(
            uri: Uri,
            columns: Array<String>,
            signal: CancellationSignal,
        ): Cursor {
            ask("size")
            return MatrixCursor(arrayOf(OpenableColumns.SIZE)).apply { addRow(arrayOf<Any?>(size())) }
        }

        override fun openTyped(
            uri: Uri,
            signal: CancellationSignal,
        ) = opened("read", ParcelFileDescriptor.MODE_READ_ONLY)

        override fun openAsset(
            uri: Uri,
            mode: String,
            signal: CancellationSignal,
        ) = opened("write", ParcelFileDescriptor.MODE_READ_WRITE or ParcelFileDescriptor.MODE_TRUNCATE)

        private fun opened(
            what: String,
            mode: Int,
        ): AssetFileDescriptor {
            ask(what)
            return AssetFileDescriptor(
                ParcelFileDescriptor.open(document, mode),
                0,
                AssetFileDescriptor.UNKNOWN_LENGTH,
            )
        }

        override fun call(
            method: String,
            extras: Bundle,
        ): Bundle? {
            ask("delete")
            if (!answersDelete) return null
            document.delete()
            return Bundle()
        }

        override fun close() = Unit
    }

    private val bytes = "Datos técnicos\nNombre: Made Up\n".toByteArray()

    private fun save(budgetMs: Long = 30_000): Saved =
        runBlocking { ReportFile(ForeignProviders({ Client() }), BoundedCalls(2, "test"), budgetMs).save(URI, bytes) }

    private fun fails(on: String) {
        before = { if (it == on) throw IOException("$URI $NAME") }
    }

    @Test
    fun saved_file_is_read_back_and_its_fingerprint_matches() {
        val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals(Saved.Done(sha), save())
        assertArrayEquals(bytes, document.readBytes())
        assertEquals(listOf("size", "write", "read"), asked.toList())
    }

    @Test
    fun short_write_is_an_error_without_fingerprint() {
        for (change in listOf<(ByteArray) -> ByteArray>(
            { it.copyOf(it.size - 1) },
            { it + 1 },
            { ByteArray(0) },
            { it.clone().apply { this[3] = 0 } },
        )) {
            document.writeBytes(ByteArray(0))
            before = { if (it == "read") document.writeBytes(change(document.readBytes())) }
            assertEquals(Saved.Failed(leftBehind = false), save())
            assertFalse(document.exists())
        }
    }

    @Test
    fun provider_that_throws_is_an_error() {
        for (step in listOf("write", "read")) {
            document.writeBytes(ByteArray(0))
            fails(step)
            assertEquals(step, Saved.Failed(leftBehind = false), save())
        }
        for (failure in listOf(SecurityException("x"), IllegalStateException("x"), NullPointerException("x"))) {
            document.writeBytes(ByteArray(0))
            before = { if (it == "write") throw failure }
            assertEquals("$failure", Saved.Failed(leftBehind = false), save())
        }
        val nobody = runBlocking { ReportFile(ForeignProviders({ null })).save(URI, bytes) }
        assertEquals("not known what is there", Saved.Failed(leftBehind = true), nobody)
    }

    @Test
    fun failed_write_tries_to_delete_and_says_if_something_is_left() {
        fails("read")
        assertEquals(Saved.Failed(leftBehind = false), save())
        assertEquals("delete", asked.last())

        document.writeBytes(ByteArray(0))
        answersDelete = false
        assertEquals("no answer", Saved.Failed(leftBehind = true), save())
        assertEquals("delete", asked.last())

        document.writeBytes(ByteArray(0))
        before = { if (it != "size" && it != "write") throw IOException() }
        assertEquals("it throws", Saved.Failed(leftBehind = true), save())
    }

    /** The picker lets the person choose a file of theirs: neither written into nor deleted. */
    @Test
    fun a_document_with_content_or_of_unknown_size_is_not_touched() {
        document.writeText("theirs")
        assertEquals(Saved.Failed(leftBehind = false), save())
        size = { null }
        assertEquals("it may be the one just made", Saved.Failed(leftBehind = true), save())
        assertEquals("theirs", document.readText())
        assertEquals(listOf("size", "size"), asked.toList())
    }

    /** A provider that does not answer: its write may still go on, so its document is not deleted under it. */
    @Test
    fun a_provider_that_hangs_is_an_error_in_time() {
        val hang = CountDownLatch(1)
        before = { if (it == "write") hang.await() }
        assertEquals(Saved.Failed(leftBehind = true), save(budgetMs = 200))
        assertFalse("delete" in asked)
        hang.countDown()
    }

    /** The screen goes away in the middle, at any step: the file is finished, never left empty or half written. */
    @Test
    fun a_save_that_began_is_finished_although_its_caller_goes_away() =
        runBlocking {
            for (step in listOf("size", "write", "read")) {
                document.writeBytes(ByteArray(0))
                asked.clear()
                val inside = CompletableDeferred<Unit>()
                val go = CountDownLatch(1)
                before = {
                    if (it == step) {
                        inside.complete(Unit)
                        go.await()
                    }
                }
                val file = ReportFile(ForeignProviders({ Client() }))
                val saving = launch(Dispatchers.Default) { file.save(URI, bytes) }
                inside.await()
                saving.cancel()
                go.countDown()
                saving.join()
                assertArrayEquals(step, bytes, document.readBytes())
                assertEquals(step, listOf("size", "write", "read"), asked.toList())
            }
        }

    @Test
    fun no_copy_is_kept() {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val folders = listOf(context.filesDir, context.cacheDir, context.noBackupFilesDir)

        fun all() = folders.flatMap { folder -> folder.walk().map { it.path to it.length() } }
        val before = all()
        assertTrue(save() is Saved.Done)
        assertEquals(before, all())
        document.writeBytes(ByteArray(0))
        fails("read")
        assertTrue(save() is Saved.Failed)
        assertEquals(before, all())
    }

    @Test
    fun a_name_or_uri_never_reaches_the_log() {
        for (step in listOf("size", "write", "read", "delete")) {
            document.writeBytes(ByteArray(0))
            ShadowLog.clear()
            before = { if (it == step || (step == "delete" && it == "read")) throw IOException("$URI $NAME") }
            assertTrue(save() is Saved.Failed)
            val log = ShadowLog.getLogs().joinToString("\n") { it.msg + it.throwable?.stackTraceToString().orEmpty() }
            assertTrue("$step: the failure is logged", "report" in log)
            assertFalse(log, NAME in log || "content://" in log || "Made Up" in log)
        }
    }

    private companion object {
        const val NAME = "com.example.madeup.txt"
        val URI: Uri = Uri.parse("content://com.example.provider/document/$NAME")
    }
}
