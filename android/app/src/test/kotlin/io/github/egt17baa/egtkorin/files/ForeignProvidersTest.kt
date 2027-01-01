// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.os.DeadObjectException
import android.os.OperationCanceledException
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * The door to another app's provider: a provider that dies, throws or gives nothing is a failure like any other, and
 * its client is closed once, after what it gave. That a client is unstable, so that Android does not end the app with
 * the provider, only a device shows (`ProviderDeathEndToEndTest`).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ForeignProvidersTest {
    @get:Rule
    val tmp = TemporaryFolder()

    /** What happened, in order: what was asked, and each close. */
    private val events = CopyOnWriteArrayList<String>()

    /** A provider's client, whose answer to each call is [answer]. */
    private inner class Client(
        private val answer: (String) -> Any?,
    ) : ProviderClient {
        override fun query(
            uri: Uri,
            columns: Array<String>,
            filter: Bundle?,
            signal: CancellationSignal,
        ): Cursor? = asked("query") as Cursor?

        override fun openTyped(
            uri: Uri,
            signal: CancellationSignal,
        ): AssetFileDescriptor? = asked("r") as AssetFileDescriptor?

        override fun openAsset(
            uri: Uri,
            mode: String,
            signal: CancellationSignal,
        ): AssetFileDescriptor? = asked(mode) as AssetFileDescriptor?

        override fun call(
            method: String,
            extras: Bundle,
        ): Bundle? = asked("call") as Bundle?

        override fun close() {
            events += CLIENT_CLOSED
        }

        private fun asked(what: String): Any? {
            events += what
            return answer(what)
        }
    }

    private fun door(answer: (String) -> Any?) = ForeignProviders({ Client(answer) })

    private val document by lazy { File(tmp.root, "document").apply { writeText("content") } }

    /** The document's descriptor, whose close is recorded. */
    private fun descriptor(): ParcelFileDescriptor =
        object : ParcelFileDescriptor(open(document, MODE_READ_WRITE)) {
            override fun close() {
                super.close()
                events += "descriptor closed"
            }
        }

    private fun whole() = AssetFileDescriptor(descriptor(), 0, AssetFileDescriptor.UNKNOWN_LENGTH)

    private fun row() =
        object : MatrixCursor(arrayOf(OpenableColumns.SIZE)) {
            override fun close() {
                super.close()
                events += "cursor closed"
            }
        }.apply { addRow(arrayOf<Any?>(7)) }

    private fun size(c: Cursor): Long = if (c.moveToFirst()) c.getLong(0) else -1

    /** Every call of the door, by its name. */
    private val calls: Map<String, (ForeignProviders) -> Any?> =
        mapOf(
            "read" to { it.open(DOCUMENT, CancellationSignal()) },
            "write" to { it.write(DOCUMENT, CancellationSignal()) {} },
            "query" to { it.look(DOCUMENT, arrayOf(OpenableColumns.SIZE), CancellationSignal(), read = ::size) },
            "delete" to { it.delete(DOCUMENT, CancellationSignal()) },
        )

    // --- What a provider may do ---

    @Test
    fun a_provider_that_dies_or_is_not_there_is_an_io_failure() {
        for ((name, call) in calls) {
            for (death in listOf(DeadObjectException(), RemoteException("made up"))) {
                events.clear()
                val thrown = runCatching { call(door { throw death }) }.exceptionOrNull()
                assertTrue("$name: $thrown", thrown is IOException && thrown !is FileNotFoundException)
                assertEquals("$name: asked once, and closed once", 2, events.size)
                assertEquals(CLIENT_CLOSED, events.last())
            }
            val none = runCatching { call(ForeignProviders({ null })) }.exceptionOrNull()
            assertTrue("$name: $none", none is IOException)
        }
    }

    @Test
    fun what_a_provider_throws_is_thrown_and_the_client_closed_once() {
        for ((name, call) in calls) {
            events.clear()
            val made = SecurityException("made up")
            assertSame(name, made, runCatching { call(door { throw made }) }.exceptionOrNull())
            assertEquals(name, 1, events.count { it == CLIENT_CLOSED })
        }
    }

    @Test
    fun a_provider_that_gives_nothing_gives_no_document() {
        for (name in listOf("read", "write")) {
            events.clear()
            val thrown = runCatching { calls.getValue(name)(door { null }) }.exceptionOrNull()
            assertTrue("$name: $thrown", thrown is IOException)
            assertEquals("$name: not asked again in another mode", 2, events.size)
            assertEquals(CLIENT_CLOSED, events.last())
        }
        assertNull("no cursor", calls.getValue("query")(door { null }))
    }

    /** An app that gives a part of a file in the place of a whole one: refused and closed, and no absence. */
    @Test
    fun a_part_of_a_file_is_refused_and_closed() {
        val parts = listOf(0L to 3L, 2L to 3L, 0L to 0L)
        for ((offset, length) in parts) {
            events.clear()
            val door = door { AssetFileDescriptor(descriptor(), offset, length) }
            val thrown = runCatching { door.open(DOCUMENT, CancellationSignal()) }.exceptionOrNull()
            assertTrue("$offset, $length: $thrown", thrown is IOException && thrown !is FileNotFoundException)
            assertEquals(listOf("r", "descriptor closed", CLIENT_CLOSED), events.toList())
            events.clear()
            val written = runCatching { door.write(DOCUMENT, CancellationSignal()) {} }.exceptionOrNull()
            assertTrue("$offset, $length: $written", written is IOException && written !is FileNotFoundException)
            assertEquals("no mode refused", listOf("rw", "descriptor closed", CLIENT_CLOSED), events.toList())
        }
    }

    // --- The mode to write ---

    @Suppress("ThrowsCount") // What the provider throws.
    @Test
    fun a_mode_that_is_refused_is_asked_as_another_of_the_same_client() {
        for (refusal in listOf(IllegalArgumentException(), UnsupportedOperationException(), FileNotFoundException())) {
            events.clear()
            var written = 0
            val door = door { mode -> if (mode == "rw") throw refusal else whole() }
            door.write(DOCUMENT, CancellationSignal()) { written++ }
            assertEquals(1, written)
            assertEquals(listOf("rw", "w", "descriptor closed", CLIENT_CLOSED), events.toList())
            // The one that empties the document is the last one asked, and only where no other is taken.
            events.clear()
            door { mode -> if (mode != "wt") throw refusal else whole() }.write(DOCUMENT, CancellationSignal()) {}
            assertEquals(listOf("rw", "w", "wt", "descriptor closed", CLIENT_CLOSED), events.toList())
            events.clear()
            val none = runCatching { door { throw refusal }.write(DOCUMENT, CancellationSignal()) {} }
            assertSame(refusal, none.exceptionOrNull())
            assertEquals(listOf("rw", "w", "wt", CLIENT_CLOSED), events.toList())
        }
    }

    @Test
    fun a_write_that_fails_closes_all_and_is_thrown() {
        val made = IOException("made up")
        val thrown = runCatching { door { whole() }.write(DOCUMENT, CancellationSignal()) { throw made } }
        assertSame(made, thrown.exceptionOrNull())
        assertEquals(listOf("rw", "descriptor closed", CLIENT_CLOSED), events.toList())
    }

    // --- What counts as deleted ---

    /** Only an answer says that the document is deleted; what comes in it is not looked at. */
    @Test
    fun a_document_is_deleted_only_if_its_provider_answered() {
        val none = FileNotFoundException("made up")
        val refused = SecurityException("made up")
        for (failure in listOf(null, DeadObjectException(), none, IllegalArgumentException(none), refused)) {
            val documents = AndroidSaveAsDocuments(door { if (failure == null) null else throw failure })
            assertFalse("$failure", documents.delete(DOCUMENT, CancellationSignal()))
        }
        val nobody = AndroidSaveAsDocuments(ForeignProviders({ null }))
        assertFalse("nobody there", nobody.delete(DOCUMENT, CancellationSignal()))
        assertTrue(AndroidSaveAsDocuments(door { Bundle() }).delete(DOCUMENT, CancellationSignal()))
    }

    /** The names of that call are hidden in Android: they are what `DocumentsContract.deleteDocument` sends. */
    @Test
    @Suppress("DEPRECATION") // getParcelable: the newer one is no better for a value that is only compared.
    fun a_delete_is_asked_as_android_asks_it() {
        Robolectric.setupContentProvider(RecordingProvider::class.java, "recording")
        val resolver = ApplicationProvider.getApplicationContext<Context>().contentResolver
        val uri = Uri.parse("content://recording/document/1")
        val asked = {
            RecordingProvider.calls.map { (method, argument, extras) ->
                Triple(method, argument, extras?.keySet()?.associateWith { extras.get(it) })
            }
        }
        RecordingProvider.calls.clear()
        assertTrue(DocumentsContract.deleteDocument(resolver, uri))
        val theirs = asked()
        RecordingProvider.calls.clear()
        assertTrue(ForeignProviders(resolver).delete(uri, CancellationSignal()))
        assertEquals(1, theirs.size)
        assertEquals(theirs, asked())
    }

    /** A value that is not given is none, never a zero. */
    @Test
    fun the_size_and_the_date_of_a_document_are_what_its_provider_gives() {
        val size = OpenableColumns.SIZE
        val date = DocumentsContract.Document.COLUMN_LAST_MODIFIED

        fun mark(cursor: MatrixCursor?) = AndroidDocumentCalls(door { cursor }).mark(DOCUMENT, CancellationSignal())
        assertEquals(DocumentMark(7, 9), mark(MatrixCursor(arrayOf(date, size)).apply { addRow(arrayOf(9, 7)) }))
        val undated = MatrixCursor(arrayOf(size, date)).apply { addRow(arrayOf<Any?>(7, null)) }
        assertEquals(DocumentMark(7, null), mark(undated))
        assertEquals(DocumentMark(null, 9), mark(MatrixCursor(arrayOf(date)).apply { addRow(arrayOf(9)) }))
        assertEquals("no row", DocumentMark(null, null), mark(MatrixCursor(arrayOf(size, date))))
        assertEquals("no cursor", DocumentMark(null, null), mark(null))
    }

    // --- What is left inside a provider ---

    /** A write, or a delete, whose caller stopped waiting is inside its provider until it returns, whatever it does. */
    @Test
    fun a_document_with_a_write_or_a_delete_inside_is_known_until_it_returns() =
        runBlocking {
            for (name in listOf("write", "delete")) {
                for (fails in listOf(false, true)) {
                    val hang = CountDownLatch(1)
                    val door =
                        door { what ->
                            hang.await()
                            if (fails) throw SecurityException("made up")
                            if (what == "call") Bundle() else whole()
                        }
                    val gate = ProviderGate(AndroidDocumentCalls(door), File(tmp.root, "staging"))
                    assertFalse(door.inside(DOCUMENT))
                    val late = runCatching { gate.call(SHORT_MS) { calls.getValue(name)(door) } }.exceptionOrNull()
                    assertTrue("$late", late is TimeoutCancellationException)

                    assertTrue(name, door.inside(DOCUMENT))
                    assertTrue("$name: in a folder's tree", door.inside(IN_A_TREE))
                    assertTrue("$name: of this user", door.inside(Uri.parse("content://0@provider/document/1")))
                    assertFalse(door.inside(Uri.parse("content://provider/document/2")))
                    assertFalse(door.inside(Uri.parse("content://other/document/1")))

                    hang.countDown()
                    waitFor { !door.inside(DOCUMENT) }
                    waitFor { gate.busyThreads == 0 }
                }
            }
        }

    /** Two of the same document: it is free when the last one returns. One that is no document goes by its URI. */
    @Test
    fun a_document_is_free_when_its_last_call_returns() {
        val image = Uri.parse("content://provider/images/1")
        val door = door { whole() }
        door.write(IN_A_TREE, CancellationSignal()) {
            door.write(DOCUMENT, CancellationSignal()) { assertTrue(door.inside(DOCUMENT)) }
            assertTrue(door.inside(DOCUMENT))
            assertFalse(door.inside(image))
        }
        assertFalse(door.inside(DOCUMENT))
        door.write(image, CancellationSignal()) { assertTrue(door.inside(image)) }
        assertFalse(door.inside(image))
    }

    /** Whoever stopped waiting before the call began has gone on: the provider is not asked at all. */
    @Test
    fun a_write_or_a_delete_that_was_cancelled_does_not_begin() {
        val cancelled = CancellationSignal().apply { cancel() }
        val door = door { whole() }
        assertTrue(runCatching { door.write(DOCUMENT, cancelled) {} }.exceptionOrNull() is OperationCanceledException)
        assertTrue(runCatching { door.delete(DOCUMENT, cancelled) }.exceptionOrNull() is OperationCanceledException)
        assertEquals(emptyList<String>(), events.toList())
        assertFalse(door.inside(DOCUMENT))
    }

    // --- The client lives as long as what it gave, and is closed once ---

    @Test
    fun the_client_is_closed_once_and_after_what_it_gave() {
        val pfd = door { whole() }.open(DOCUMENT, CancellationSignal())
        assertEquals("open while the descriptor is", listOf("r"), events.toList())
        ParcelFileDescriptor.AutoCloseInputStream(pfd).use { assertEquals("content", it.reader().readText()) }
        pfd.close()
        assertEquals(1, events.count { it == CLIENT_CLOSED })
        assertTrue("$events", events.indexOf("descriptor closed") in 1 until events.indexOf(CLIENT_CLOSED))

        events.clear()
        assertEquals(7L, calls.getValue("query")(door { row() }))
        assertEquals(listOf("query", "cursor closed", CLIENT_CLOSED), events.toList())
    }

    /** Its caller went away, or its time ended, while the provider had not answered: what it gives later is closed. */
    @Test
    fun a_descriptor_that_comes_too_late_is_closed_with_its_client() =
        runBlocking {
            for (cancelled in listOf(true, false)) {
                events.clear()
                val inside = CompletableDeferred<Unit>()
                val hang = CountDownLatch(1)
                val door =
                    door {
                        inside.complete(Unit)
                        hang.await()
                        whole()
                    }
                val gate = ProviderGate(AndroidDocumentCalls(door), File(tmp.root, "staging"))
                val open =
                    async(Dispatchers.Default) {
                        runCatching {
                            gate.call(if (cancelled) LONG_MS else SHORT_MS, discard = ParcelFileDescriptor::close) {
                                door.open(DOCUMENT, it)
                            }
                        }
                    }
                inside.await()
                if (cancelled) {
                    open.cancel()
                } else {
                    assertTrue(open.await().exceptionOrNull() is TimeoutCancellationException)
                }
                open.join()
                hang.countDown()
                waitFor { CLIENT_CLOSED in events }
                assertEquals(listOf("r", "descriptor closed", CLIENT_CLOSED), events.toList())
            }
        }

    /** The copy of a document is abandoned half way: the descriptor is closed under it, and its client once. */
    @Test
    fun a_copy_that_stalls_closes_its_client_once() =
        runBlocking {
            val (read, write) = ParcelFileDescriptor.createReliablePipe()
            val given = AssetFileDescriptor(read, 0, AssetFileDescriptor.UNKNOWN_LENGTH)
            val door = door { what -> if (what == "query") null else given }
            val calls =
                object : DocumentCalls by AndroidDocumentCalls(door) {
                    override fun regularFileSize(pfd: ParcelFileDescriptor): Long? {
                        // Abandoned here, with the document open.
                        val until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2 * SHORT_MS)
                        while (System.nanoTime() < until) Thread.sleep(POLL_MS)
                        return null
                    }
                }
            val gate = ProviderGate(calls, File(tmp.root, "staging"))
            assertTrue(runCatching { gate.stage(DOCUMENT, SHORT_MS) }.isFailure)
            waitFor { gate.busyThreads == 0 }
            assertEquals(listOf("query", CLIENT_CLOSED, "r", CLIENT_CLOSED), events.toList())
            write.close()
        }

    // --- Real providers, through the real resolver ---

    @Test
    fun a_provider_that_only_opens_assets_still_opens() {
        Robolectric.setupContentProvider(AssetProvider::class.java, "assets")
        AssetProvider.file = document
        val door = ForeignProviders(ApplicationProvider.getApplicationContext<Context>().contentResolver)
        val uri = Uri.parse("content://assets/document/1")

        val pfd = door.open(uri, CancellationSignal())
        assertEquals("content", ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.reader().readText() })
        document.writeText("")
        door.write(uri, CancellationSignal()) { p -> FileOutputStream(p.fileDescriptor).write("other".toByteArray()) }
        assertEquals("other", document.readText())
        val nobody = Uri.parse("content://nobody/document/1")
        assertTrue(runCatching { door.open(nobody, CancellationSignal()) }.exceptionOrNull() is IOException)
    }

    private fun waitFor(condition: () -> Boolean) {
        val until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(LONG_MS)
        while (!condition()) {
            check(System.nanoTime() < until) { "not in time: $events" }
            Thread.sleep(POLL_MS)
        }
    }

    private companion object {
        val DOCUMENT: Uri = Uri.parse("content://provider/document/1")
        val IN_A_TREE: Uri = Uri.parse("content://provider/tree/folder/document/1")
        const val CLIENT_CLOSED = "client closed"
        const val SHORT_MS = 300L
        const val LONG_MS = 10_000L
        const val POLL_MS = 10L
    }
}

/** What it is called with, each time. */
class RecordingProvider : NoProvider() {
    override fun call(
        method: String,
        arg: String?,
        extras: Bundle?,
    ): Bundle {
        calls += Triple(method, arg, extras)
        return Bundle()
    }

    companion object {
        val calls = CopyOnWriteArrayList<Triple<String, String?, Bundle?>>()
    }
}

/** A provider with `openAssetFile` alone, which gives the whole [file] in any mode. */
class AssetProvider : NoProvider() {
    override fun openAssetFile(
        uri: Uri,
        mode: String,
    ): AssetFileDescriptor {
        val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode))
        return AssetFileDescriptor(pfd, 0, AssetFileDescriptor.UNKNOWN_LENGTH)
    }

    companion object {
        lateinit var file: File
    }
}

/** A provider that has nothing. */
abstract class NoProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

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
