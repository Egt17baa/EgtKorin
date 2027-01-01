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
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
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
import java.io.DataInputStream
import java.io.File
import java.io.FileDescriptor
import java.io.FileNotFoundException
import java.io.IOException
import java.net.JarURLConnection
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** A report is saved only when it was read back whole; else it is an error, and what may be left is said. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ReportFileTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val document by lazy { File(tmp.root, "document").apply { createNewFile() } }
    private val asked = CopyOnWriteArrayList<String>()

    /** What the provider does before it answers each call: «size», «look», «write», «read» or «delete». */
    private var before: (String) -> Unit = {}
    private var size: () -> Long? = { document.length() }
    private var answersDelete = true
    private var deletes = true

    /** What it gives of the document: all of it, or a part. */
    private var length = AssetFileDescriptor.UNKNOWN_LENGTH

    private inner class Client : ProviderClient {
        private fun ask(what: String) {
            asked += what
            // The first look is told from the reading back: only that one comes after a write.
            before(if (what == "read" && "write" !in asked) "look" else what)
        }

        override fun query(
            uri: Uri,
            columns: Array<String>,
            filter: Bundle?,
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
                length,
            )
        }

        override fun call(
            method: String,
            extras: Bundle,
        ): Bundle? {
            ask("delete")
            if (!answersDelete) return null
            if (deletes) document.delete()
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

    /**
     * What is run inside a call to a provider, whose failures are logged, has a name of this package: R8 keeps it, and
     * the log leaves its lines out. A lambda without a class of its own would go to one of any name, and it can be made
     * in one class and run by another. So the package has none but those of [LAMBDAS], by name and with the reason of
     * each class: read as compiled. `scripts/check_r8_names.py` looks for the same ones in the release build.
     */
    @Test
    fun what_runs_inside_a_provider_call_keeps_a_name_of_the_report() {
        val own = checkNotNull(ReportFile::class.java.getResource("ReportFile.class"))
        val folder = ReportFile::class.java.packageName.replace('.', '/') + "/"
        // The app's classes come to the unit tests in a jar.
        val compiled =
            (own.openConnection() as JarURLConnection).apply { useCaches = false }.jarFile.use { jar ->
                val entries = jar.entries().toList().filter { it.name.startsWith(folder) && it.name.endsWith(".class") }
                entries.associate { entry ->
                    val name = entry.name.removePrefix(folder).removeSuffix(".class")
                    name to jar.getInputStream(entry).readBytes()
                }
            }
        val calling =
            compiled.filterValues { code ->
                val text = code.toString(Charsets.ISO_8859_1)
                PROVIDER_CALLS.any { it in text }
            }
        val callers = calling.keys.map(::outermost).toSet()
        assertEquals(setOf("ReportFile", "KeptDocuments", "ReportSaver"), callers)
        val lambdas = compiled.values.flatMap(::lambdasOf)
        val listed = LAMBDAS.readLines().filterNot { it.isBlank() || it[0] in "#+" }
        assertEquals(listed.sorted().joinToString("\n"), lambdas.sorted().joinToString("\n"))
    }

    private fun outermost(className: String) = className.substringBefore('$')

    /**
     * `Class.method` of each lambda of the class file [code] that is no class of its own: what the method handles of
     * its constants name, but for the JDK's. The number that Compose puts in some names is of where they are in the
     * file.
     */
    private fun lambdasOf(code: ByteArray): List<String> {
        val data = DataInputStream(code.inputStream())
        data.skipBytes(CLASS_HEADER)
        val size = data.readUnsignedShort()
        val texts = HashMap<Int, String>()
        val refs = HashMap<Int, List<Int>>()
        val handles = mutableListOf<Int>()
        var at = 1
        while (at < size) {
            val kind = data.readUnsignedByte()
            when (kind) {
                1 -> texts[at] = data.readUTF()
                7, 8, 16, 19, 20 -> refs[at] = listOf(data.readUnsignedShort())
                9, 10, 11, 12, 17, 18 -> refs[at] = listOf(data.readUnsignedShort(), data.readUnsignedShort())
                15 -> data.readUnsignedByte().also { handles += data.readUnsignedShort() }
                3, 4 -> data.readInt()
                5, 6 -> data.readLong().also { at++ }
                else -> error("constant $kind")
            }
            at++
        }

        fun text(ref: Int) = texts.getValue(refs.getValue(ref)[0])
        return handles
            .map { refs.getValue(it) }
            .map { (owner, name) -> text(owner) to text(name) }
            .filterNot { (owner, _) -> owner.startsWith("java/") }
            .map { (owner, name) -> owner.substringAfterLast('/') + "." + name.replace(COMPOSE_NUMBER, "_N_") }
    }

    @Test
    fun saved_file_is_read_back_and_its_fingerprint_matches() {
        val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals(Saved.Done(sha), save())
        assertArrayEquals(bytes, document.readBytes())
        assertEquals(listOf("size", "read", "write", "read"), asked.toList())
    }

    /** [change] when it is read back, and not when it is looked at after that. */
    private fun onceRead(change: () -> Unit) {
        var once = true
        before = {
            if (it == "read" && once) {
                once = false
                change()
            }
        }
    }

    /** Empties the document and forgets what was asked. */
    private fun again() {
        document.writeBytes(ByteArray(0))
        asked.clear()
    }

    @Test
    fun short_write_is_an_error_without_fingerprint() {
        for (change in listOf<(ByteArray) -> ByteArray>({ it.copyOf(it.size - 1) }, { ByteArray(0) })) {
            again()
            onceRead { document.writeBytes(change(document.readBytes())) }
            assertEquals(Saved.Failed(leftBehind = false), save())
            assertFalse("a beginning of ours is deleted", document.exists())
        }
    }

    /** What is there is not a beginning of the report: somebody else may have written it. It stays, and is told. */
    @Test
    fun what_is_not_ours_any_more_is_not_deleted() {
        for (change in listOf<(ByteArray) -> ByteArray>({ it + 1 }, { it + 0 }, { it.clone().apply { this[3] = 0 } })) {
            again()
            onceRead { document.writeBytes(change(document.readBytes())) }
            assertEquals(Saved.Failed(leftBehind = true), save())
            assertFalse("delete" in asked)
            assertTrue(document.length() > 0)
        }
    }

    @Test
    fun provider_that_throws_is_an_error() {
        // Never open for writing: it is not deleted, and the empty document may be there.
        for (failure in listOf(SecurityException("x"), IllegalStateException("x"), NullPointerException("x"))) {
            again()
            before = { if (it == "write") throw failure }
            assertEquals("$failure", Saved.Failed(leftBehind = true), save())
            assertFalse("delete" in asked)
            assertTrue(document.exists())
        }
        val nobody = runBlocking { ReportFile(ForeignProviders({ null })).save(URI, bytes) }
        assertEquals("nothing was done", Saved.NotTouched, nobody)
    }

    /** It could not be opened, and another filled it meanwhile: it is theirs. */
    @Test
    fun a_document_filled_by_another_is_not_deleted() {
        before = {
            if (it == "write") {
                document.writeText("theirs")
                throw SecurityException("x")
            }
        }
        assertEquals(Saved.NotTouched, save())
        assertEquals("theirs", document.readText())
        assertFalse("delete" in asked)
    }

    @Test
    fun failed_write_tries_to_delete_and_says_if_something_is_left() {
        fun failsOnce() {
            again()
            onceRead { throw IOException() }
        }
        failsOnce()
        assertEquals(Saved.Failed(leftBehind = false), save())
        assertEquals(listOf("size", "read", "write", "read", "read", "delete", "read"), asked.toList())

        failsOnce()
        answersDelete = false
        assertEquals("no answer", Saved.Failed(leftBehind = true), save())
        assertEquals("delete", asked.last())

        failsOnce()
        answersDelete = true
        deletes = false
        assertEquals("it answers and does not delete", Saved.Failed(leftBehind = true), save())
        assertEquals("looked at again", "read", asked.last())

        again()
        fails("read")
        assertEquals("it cannot be looked at", Saved.Failed(leftBehind = true), save())
        assertFalse("delete" in asked)
    }

    /** Whether it is gone is only known by the answer that says it: Android takes the permission away in any case. */
    @Test
    fun a_look_that_fails_after_the_delete_is_not_an_absence() {
        var reads = 0
        before = { if (it == "read" && ++reads != 2) throw IOException() }
        assertEquals(Saved.Failed(leftBehind = true), save())
        assertEquals(listOf("delete", "read"), asked.takeLast(2))
        val answers =
            listOf(
                SecurityException("not yours") to true,
                IllegalArgumentException("x") to true,
                FileNotFoundException("x") to false,
            )
        for ((answer, left) in answers) {
            again()
            deletes = !left
            reads = 0
            before = { if (it == "read" && ++reads != 2) throw if (reads == 1) IOException() else answer }
            assertEquals("$answer", Saved.Failed(left), save())
            assertEquals("$answer", listOf("delete", "read"), asked.takeLast(2))
            assertEquals("$answer", left, document.exists())
        }
    }

    /** A provider that, asked again, gives a part of the document has it. */
    @Test
    fun a_part_of_the_document_is_not_an_absence() {
        var reads = 0
        deletes = false
        before = {
            if (it == "read" && ++reads == 1) throw IOException()
            if (reads == 3) length = 3
        }
        assertEquals(Saved.Failed(leftBehind = true), save())
        assertEquals(listOf("delete", "read"), asked.takeLast(2))
    }

    /** A save in [uri] that opens it, writes all, cannot read it back and cannot delete it. */
    private fun leaves(
        file: ReportFile,
        uri: Uri,
    ) {
        again()
        deletes = false
        onceRead { throw IOException() }
        assertEquals(Saved.Failed(leftBehind = true), runBlocking { file.save(uri, bytes) })
        before = {}
        asked.clear()
    }

    /** That one ended, and what it wrote is there: «not touched» would be false of the document. */
    @Test
    fun a_document_where_a_save_left_something_is_not_said_to_be_untouched() {
        val file = ReportFile(ForeignProviders({ Client() }))

        fun save(uri: Uri = URI) = runBlocking { file.save(uri, bytes) }
        leaves(file, URI)
        assertEquals(Saved.Failed(leftBehind = true), save())
        assertFalse("write" in asked || "delete" in asked)
        assertEquals("another one", Saved.NotTouched, save(OTHER))
        fails("look")
        assertEquals("nobody can tell", Saved.Failed(leftBehind = true), save())
        before = {}
        // Empty, it is as good as any other. Once saved, or gone, what it holds is not of that one.
        again()
        assertTrue(save() is Saved.Done)
        assertEquals("saved well", Saved.NotTouched, save())
        leaves(file, URI)
        again()
        deletes = true
        onceRead { throw IOException() }
        assertEquals(Saved.Failed(leftBehind = false), save())
        document.writeText("theirs")
        assertEquals("gone", Saved.NotTouched, save())
    }

    /** It looks empty, cannot be opened, and then shows what the earlier save wrote. */
    @Test
    fun what_an_earlier_save_left_and_shows_late_is_not_said_to_be_untouched() {
        val file = ReportFile(ForeignProviders({ Client() }))
        leaves(file, URI)
        again()
        before = {
            if (it == "write") {
                document.writeBytes(bytes)
                throw IOException()
            }
        }
        assertEquals(Saved.Failed(leftBehind = true), runBlocking { file.save(URI, bytes) })
    }

    /** The same document may come by its own URI, by that of a folder, or with a user in its authority. */
    @Test
    fun a_document_is_known_by_any_of_its_uris() {
        val file = ReportFile(ForeignProviders({ Client() }))
        leaves(file, Uri.parse("content://com.example.provider/document/n1"))
        for (same in listOf("com.example.provider/tree/n/document/n1", "0@com.example.provider/document/n1")) {
            val saved = runBlocking { file.save(Uri.parse("content://$same"), bytes) }
            assertEquals(same, Saved.Failed(leftBehind = true), saved)
        }
    }

    /** Nobody has given up on the first save, which has written all and reads it back. */
    @Test
    fun a_document_that_another_save_is_reading_back_is_not_said_to_be_untouched() =
        runBlocking {
            val reading = CountDownLatch(1)
            val hang = CountDownLatch(1)
            val file = ReportFile(ForeignProviders({ Client() }), BoundedCalls(2, "test"))
            before = {
                if (it == "read") {
                    reading.countDown()
                    hang.await()
                }
            }
            val first = async(Dispatchers.IO) { file.save(URI, bytes) }
            assertTrue(withContext(Dispatchers.IO) { reading.await(10, TimeUnit.SECONDS) })
            assertEquals(Saved.Failed(leftBehind = true), file.save(URI, bytes))
            hang.countDown()
            assertTrue(first.await() is Saved.Done)
        }

    /** It was never open: whatever it holds later is not ours. */
    @Test
    fun a_document_that_could_not_be_opened_is_not_remembered() {
        val file = ReportFile(ForeignProviders({ Client() }))
        fails("write")
        assertEquals(Saved.Failed(leftBehind = true), runBlocking { file.save(URI, bytes) })
        document.writeText("theirs")
        assertEquals(Saved.NotTouched, runBlocking { file.save(URI, bytes) })
    }

    /** The last sixteen, and no more, are kept in mind. */
    @Test
    fun the_oldest_document_is_forgotten() {
        val file = ReportFile(ForeignProviders({ Client() }))
        val uris = (0..16).map { Uri.parse("content://com.example.provider/document/n$it") }
        uris.forEach { leaves(file, it) }
        assertEquals(Saved.NotTouched, runBlocking { file.save(uris.first(), bytes) })
        for (uri in uris.drop(1)) {
            assertEquals("$uri", Saved.Failed(leftBehind = true), runBlocking { file.save(uri, bytes) })
        }
    }

    /** The picker lets the person choose a file of theirs: not touched, whatever size it is given. */
    @Test
    fun a_document_with_content_is_not_touched() {
        for (said in listOf<Long?>(6, 0, null, -1)) {
            document.writeText("theirs")
            asked.clear()
            size = { said }
            assertEquals("$said", Saved.NotTouched, save())
            assertEquals("theirs", document.readText())
            assertEquals("$said", emptyList<String>(), asked - listOf("size", "read"))
        }
        again()
        size = { 6 }
        assertEquals("its provider says that it has something", Saved.NotTouched, save())
    }

    /** The read decides: a size that is not given, or that makes no sense, is no reason not to save. */
    @Test
    fun a_size_that_is_not_known_does_not_decide() {
        for (said in listOf<() -> Long?>({ null }, { -1 }, { throw IllegalStateException("x") })) {
            again()
            size = said
            assertTrue(save() is Saved.Done)
        }
        again()
        fails("look")
        assertEquals("nobody can tell", Saved.NotTouched, save())
        assertFalse("write" in asked || "delete" in asked)
    }

    /** A provider that does not answer: its write may still go on, so its document is not deleted under it. */
    @Test
    fun a_provider_that_hangs_is_an_error_in_time() {
        val hang = CountDownLatch(1)
        val providers = ForeignProviders({ Client() })
        before = { if (it == "write") hang.await() }
        val saved = runBlocking { ReportFile(providers, BoundedCalls(2, "test"), 200).save(URI, bytes) }
        assertEquals(Saved.Failed(leftBehind = true), saved)
        assertFalse("delete" in asked)
        // Another try, with that write still inside: it could change the document once it was read back.
        asked.clear()
        val other = runBlocking { ReportFile(providers, BoundedCalls(2, "test")).save(URI, bytes) }
        assertEquals("not «not touched»: that write may do it yet", Saved.Failed(leftBehind = true), other)
        assertEquals("nothing is asked", emptyList<String>(), asked.toList())
        // It opens now: the person was told already that it is not saved, and it writes nothing.
        hang.countDown()
        val end = System.nanoTime() + 10_000_000_000
        while (providers.inside(URI) && System.nanoTime() < end) Thread.sleep(5)
        assertFalse(providers.inside(URI))
        assertEquals(0L, document.length())
    }

    /** Its bytes are there and its provider does not let go: it is neither looked at nor deleted under it. */
    @Test
    fun a_write_that_hangs_once_open_leaves_its_document() {
        val hang = CountDownLatch(1)
        val file = ReportFile(ForeignProviders({ Client() }), budgetMs = 200) { hang.await() }
        assertEquals(Saved.Failed(leftBehind = true), runBlocking { file.save(URI, bytes) })
        assertEquals(listOf("size", "read", "write"), asked.toList())
        assertArrayEquals(bytes, document.readBytes())
        hang.countDown()
    }

    /**
     * The same document chosen again while the reading back of an earlier save has not returned: that one wrote in it.
     * Of any other document that is not true.
     */
    @Test
    fun a_document_with_an_earlier_save_inside_is_not_said_to_be_untouched() {
        val hang = CountDownLatch(1)
        val file = ReportFile(ForeignProviders({ Client() }), BoundedCalls(2, "test"), 200)
        before = { if (it == "read") hang.await() }
        assertEquals(Saved.Failed(leftBehind = true), runBlocking { file.save(URI, bytes) })
        assertArrayEquals(bytes, document.readBytes())
        asked.clear()
        assertEquals(Saved.Failed(leftBehind = true), runBlocking { file.save(URI, bytes) })
        assertEquals("nothing is asked", emptyList<String>(), asked.toList())
        assertEquals("another one", Saved.NotTouched, runBlocking { file.save(OTHER, bytes) })
        hang.countDown()
        before = {}
        // Once it has let go, nothing of that save is kept: the document is looked at as any other.
        val end = System.nanoTime() + 10_000_000_000
        document.writeBytes(ByteArray(0))
        while (runBlocking { file.save(URI, bytes) } !is Saved.Done && System.nanoTime() < end) Thread.sleep(5)
        assertArrayEquals(bytes, document.readBytes())
        assertEquals(Saved.NotTouched, runBlocking { file.save(URI, bytes) })
    }

    /** Either of the two steps that may be left behind is enough: the reading back, or the look before the delete. */
    @Test
    fun each_step_left_behind_holds_the_document() {
        for (stuck in 1..2) {
            again()
            deletes = false
            val hang = CountDownLatch(1)
            val file = ReportFile(ForeignProviders({ Client() }), BoundedCalls(2, "test"), 200)
            var reads = 0
            before = {
                if (it == "read" && ++reads == stuck) hang.await()
                if (it == "read" && reads == 1) throw IOException()
            }
            assertEquals("$stuck", Saved.Failed(leftBehind = true), runBlocking { file.save(URI, bytes) })
            assertEquals("$stuck", Saved.Failed(leftBehind = true), runBlocking { file.save(URI, bytes) })
            assertEquals("another one", Saved.NotTouched, runBlocking { file.save(OTHER, bytes) })
            hang.countDown()
        }
    }

    /** An earlier save that only looked wrote nothing: the document may be a file that the person had. */
    @Test
    fun a_document_that_was_only_looked_at_is_not_touched() {
        val hang = CountDownLatch(1)
        val file = ReportFile(ForeignProviders({ Client() }), BoundedCalls(2, "test"), 200)
        before = { if (it == "look") hang.await() }
        repeat(2) { assertEquals(Saved.NotTouched, runBlocking { file.save(URI, bytes) }) }
        hang.countDown()
    }

    /** «Saved» is said of what is on the disk: synced after the last byte, and an error if it cannot be. */
    @Test
    fun what_was_written_is_sent_to_the_disk() {
        val synced = mutableListOf<Long>()

        fun save(sync: (FileDescriptor) -> Unit): Saved {
            val file = ReportFile(ForeignProviders({ Client() }), sync = sync)
            return runBlocking { file.save(URI, bytes) }
        }
        assertTrue(save { synced += document.length() } is Saved.Done)
        assertEquals(listOf(bytes.size.toLong()), synced)
        again()
        assertEquals(Saved.Failed(leftBehind = false), save { throw IOException() })
    }

    /** The screen goes away in the middle, at any step: the file is finished, never left empty or half written. */
    @Test
    fun a_save_that_began_is_finished_although_its_caller_goes_away() =
        runBlocking {
            for (step in listOf("size", "look", "write", "read")) {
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
                assertEquals(step, listOf("size", "read", "write", "read"), asked.toList())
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
        again()
        fails("read")
        assertTrue(save() is Saved.Failed)
        assertEquals(before, all())
    }

    /** Neither what was saved and where, nor that a report was: not by a word, nor by the names of its classes. */
    @Test
    fun a_name_or_uri_never_reaches_the_log() {
        for (step in listOf("size", "look", "write", "read", "delete")) {
            again()
            ShadowLog.clear()
            var once = step == "delete"
            before = {
                if (it == step) throw IOException("$URI $NAME")
                if (it == "read" && once) throw IOException("$URI $NAME").also { once = false }
            }
            assertEquals(step, step == "size", save() is Saved.Done)
            val log = ShadowLog.getLogs().joinToString("\n") { it.msg + it.throwable?.stackTraceToString().orEmpty() }
            assertTrue("$step: the failure is logged", "save as: document not looked at" in log)
            assertFalse(log, NAME in log || "content://" in log || "Made Up" in log)
            assertFalse(log, log.contains("report", ignoreCase = true))
        }
    }

    /** Here the door to the provider logs the failure itself, with its stack. */
    @Test
    fun nor_when_the_door_logs_what_the_provider_threw() {
        ShadowLog.clear()

        fun refused() = IllegalArgumentException("$URI $NAME")
        before = { if (it == "write") throw refused() }
        assertEquals(Saved.Failed(leftBehind = true), save())
        val log = ShadowLog.getLogs().joinToString("\n") { it.msg + it.throwable?.stackTraceToString().orEmpty() }
        assertTrue(log, "mode rw refused" in log && "ForeignProviders" in log)
        assertFalse(log, NAME in log || log.contains("report", ignoreCase = true))
    }

    private companion object {
        const val NAME = "com.example.madeup.txt"
        val URI: Uri = Uri.parse("content://com.example.provider/document/$NAME")
        val OTHER: Uri = Uri.parse("content://com.example.provider/document/other")

        /** What a compiled class names if it calls a provider or may. */
        val PROVIDER_CALLS = listOf("egtkorin/files/ForeignProviders", "android/content/ContentResolver")

        /** The lambdas of the package that are no class of their own; `+`: named as one, and is not. */
        val LAMBDAS = File("../../scripts/report_lambdas.txt")
        val COMPOSE_NUMBER = Regex("(?<=get_lambda)_\\d+_")

        /** The mark and the version, before the constants. */
        const val CLASS_HEADER = 8
    }
}
