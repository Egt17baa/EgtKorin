// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.analyzer.QrAnalyzer
import io.github.egt17baa.egtkorin.analyzer.QrCall
import io.github.egt17baa.egtkorin.analyzer.QrReply
import io.github.egt17baa.egtkorin.files.ForeignProviders
import io.github.egt17baa.egtkorin.files.ProviderGate
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileNotFoundException
import java.util.Collections

/**
 * The app's side of a QR read (Plan 5c Task 21): it only opens the image read-only and hands the descriptor to the
 * isolated analyzer; the reply is untrusted. It never decodes an image itself.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QrReaderTest {
    private val app = ApplicationProvider.getApplicationContext<android.app.Application>()
    private val image = File.createTempFile("qrimage", ".png").apply { writeBytes(byteArrayOf(1, 2, 3)) }

    init {
        ImageProvider.file = image
        Robolectric.setupContentProvider(ImageProvider::class.java, AUTHORITY)
    }

    @After
    fun cleanUp() {
        image.delete()
    }

    /** The analyzer as [QrReader] sees it: it records each call and answers [answer]. */
    private class FakeAnalyzer(
        var answer: QrCall,
    ) : QrAnalyzer {
        val budgets: MutableList<Long> = Collections.synchronizedList(mutableListOf())
        val remaining: MutableList<Long> = Collections.synchronizedList(mutableListOf())
        val readBytes: MutableList<ByteArray> = Collections.synchronizedList(mutableListOf())

        override suspend fun decodeQr(
            fd: ParcelFileDescriptor,
            budgetMs: Long,
            remainingMs: () -> Long,
        ): QrCall {
            budgets += budgetMs
            remaining += remainingMs()
            readBytes += ParcelFileDescriptor.AutoCloseInputStream(fd.dup()).use { it.readBytes() }
            return answer
        }
    }

    private fun reader(
        analyzer: QrAnalyzer,
        own: (Uri) -> Boolean = { false },
    ): QrReader {
        val providers = ForeignProviders(app.contentResolver)
        return QrReader(analyzer, providers, ProviderGate(providers, app.cacheDir), own)
    }

    private val imageUri: Uri = Uri.parse("content://$AUTHORITY/image.png")

    private fun reply(vararg bytes: Int) =
        QrCall.Done(
            AnalyzerOutcome.Reply(ByteArray(bytes.size) { bytes[it].toByte() }),
        )

    @Test
    fun the_image_goes_to_the_analyzer_and_its_reply_is_parsed() =
        runBlocking {
            val analyzer = FakeAnalyzer(reply(0, 'h'.code, 'i'.code))

            assertEquals(QrRead.Text("hi"), reader(analyzer).read(imageUri))
            assertEquals(listOf(QR_BUDGET_MS), analyzer.budgets)
            val sent = analyzer.readBytes.single()
            assertTrue("the image's own bytes, read-only", sent.contentEquals(byteArrayOf(1, 2, 3)))
        }

    @Test
    fun analyzer_unavailable_never_decodes_in_app() =
        runBlocking {
            val analyzer = FakeAnalyzer(QrCall.Done(AnalyzerOutcome.Unavailable))

            assertSame(QrRead.Unavailable, reader(analyzer).read(imageUri))
            // And nothing of ZXing in the app's own code: it is named (imported or fully qualified) only in
            // `analyzer/QrImageDecoder.kt` (the isolated process) and in `scan/zxing/` (the camera capture, in its own
            // `:scan` process, Plan 5c Task 21b condition 9).
            val main = File("src/main/kotlin/io/github/egt17baa/egtkorin")
            val naming =
                main
                    .walkTopDown()
                    .filter { it.isFile && it.extension == "kt" }
                    .filter { it.readText().contains("com.google.zxing.") }
                    .map { it.relativeTo(main).invariantSeparatorsPath }
                    .toList()
            assertTrue(naming.toString(), "analyzer/QrImageDecoder.kt" in naming)
            assertEquals(listOf("analyzer/QrImageDecoder.kt"), naming.filterNot { it.startsWith("scan/zxing/") })
        }

    @Test
    fun outcomes_of_the_call_map_to_honest_reads() =
        runBlocking {
            val analyzer = FakeAnalyzer(QrCall.Busy)
            val reader = reader(analyzer)

            assertSame(QrRead.Busy, reader.read(imageUri))
            analyzer.answer = QrCall.BusyLarge
            assertSame(QrRead.BusyLarge, reader.read(imageUri))
            analyzer.answer = QrCall.Done(AnalyzerOutcome.TimedOut)
            assertSame(QrRead.TimedOut, reader.read(imageUri))
            analyzer.answer = QrCall.Done(AnalyzerOutcome.Died)
            assertSame("an image that kills the analyzer is unreadable", QrRead.Unreadable, reader.read(imageUri))
        }

    @Test
    fun own_provider_uri_is_refused() =
        runBlocking {
            val analyzer = FakeAnalyzer(reply(0, 'x'.code))
            val own = Uri.parse("content://${app.packageName}.androidx-startup/anything")

            assertSame(QrRead.Unreadable, reader(analyzer, ownProviderCheck(app)).read(own))
            assertTrue("never opened, never sent", analyzer.budgets.isEmpty())
            // A user id before the authority (`0@…`): the resolver strips it and would open the provider with
            // EgtKorin's rights, while the authority would match no own provider (Task 21 review M-4).
            val opened = mutableListOf<Uri>()
            val open: suspend (Uri, Long) -> ParcelFileDescriptor = { uri, _ ->
                opened += uri
                ParcelFileDescriptor.open(image, ParcelFileDescriptor.MODE_READ_ONLY)
            }
            for (prefixed in listOf("content://0@$AUTHORITY/image.png", "content://u:p@$AUTHORITY/image.png")) {
                assertSame(prefixed, QrRead.Unreadable, QrReader(analyzer, open, { false }).read(Uri.parse(prefixed)))
            }
            assertTrue("never opened, never sent: $opened", opened.isEmpty() && analyzer.budgets.isEmpty())
            // (Robolectric files a test's providers under this app's own package: an unknown authority stands in.)
            val other = Uri.parse("content://org.example.other/x")
            assertFalse("another app's provider is not refused", ownProviderCheck(app)(other))
        }

    @Test
    fun own_provider_check_runs_off_the_callers_thread() =
        runBlocking {
            // A package-manager Binder call: never on the caller's thread, which may be the main one (review M-5).
            val caller = Thread.currentThread()
            val threads = Collections.synchronizedList(mutableListOf<Thread>())
            val analyzer = FakeAnalyzer(reply(0, 'x'.code))
            val own: (Uri) -> Boolean = {
                threads += Thread.currentThread()
                false
            }

            assertEquals(QrRead.Text("x"), reader(analyzer, own).read(imageUri))
            assertTrue(threads.toString(), threads.single() !== caller)
        }

    @Test
    fun one_deadline_from_the_tap_covers_the_open_and_the_call() =
        runBlocking {
            // Task 21 review I-2: the 40 s bound is one deadline set when the read starts. The open waits at most
            // min(10 s, what is left); the analyzer gets what is left after it (and pays its queue, bind and version
            // check out of it, see AnalyzerClientTest).
            var now = 5_000_000L
            val timeouts = mutableListOf<Long>()
            val analyzer = FakeAnalyzer(reply(0, 'x'.code))
            val slowOpen: suspend (Uri, Long) -> ParcelFileDescriptor = { _, timeoutMs ->
                timeouts += timeoutMs
                now += timeoutMs // The provider took its whole time.
                ParcelFileDescriptor.open(image, ParcelFileDescriptor.MODE_READ_ONLY)
            }
            val reader = QrReader(analyzer, slowOpen, { false }, nowMs = { now })

            assertEquals(QrRead.Text("x"), reader.read(imageUri))
            assertEquals(listOf(QR_OPEN_BUDGET_MS), timeouts)
            assertEquals(listOf(QR_READ_BOUND_MS - QR_OPEN_BUDGET_MS), analyzer.remaining)
            assertEquals(listOf(QR_BUDGET_MS), analyzer.budgets)
        }

    @Test
    fun only_content_uris_are_read() =
        runBlocking {
            val analyzer = FakeAnalyzer(reply(0, 'x'.code))

            assertSame(QrRead.Unreadable, reader(analyzer).read(Uri.fromFile(image)))
            assertSame(QrRead.Unreadable, reader(analyzer).read(Uri.parse("content:///no-authority")))
            val missing = Uri.parse("content://$AUTHORITY/missing")
            assertSame("a provider that fails to open", QrRead.Unreadable, reader(analyzer).read(missing))
            assertTrue(analyzer.budgets.isEmpty())
        }

    @Test
    fun reply_parser_rejects_unknown_status_and_bad_utf8() {
        fun parse(vararg bytes: Int) = QrReplyParser.parse(ByteArray(bytes.size) { bytes[it].toByte() })

        assertEquals(QrRead.Text("ñ"), parse(0, 0xC3, 0xB1))
        assertSame(QrRead.NoCode, parse(1))
        assertEquals(QrRead.Several(2), parse(2, 2))
        assertEquals(QrRead.Several(255), parse(2, 255))
        assertSame(QrRead.Unreadable, parse(3))
        assertSame(QrRead.TooLarge, parse(4))
        assertSame(QrRead.TimedOut, parse(5))

        assertSame("empty", QrRead.Unreadable, parse())
        assertSame("unknown status", QrRead.Unreadable, parse(6))
        assertSame("unknown status", QrRead.Unreadable, parse(0xFF))
        assertSame("bad UTF-8", QrRead.Unreadable, parse(0, 0xC3))
        assertSame("bad UTF-8", QrRead.Unreadable, parse(0, 0xFF, 0x41))
        assertSame("overlong UTF-8", QrRead.Unreadable, parse(0, 0xC0, 0xAF))
        assertSame("no text", QrRead.Unreadable, parse(0))
        assertSame("several needs a count", QrRead.Unreadable, parse(2))
        assertSame("several is two or more", QrRead.Unreadable, parse(2, 1))
        assertSame("trailing bytes", QrRead.Unreadable, parse(1, 0))
        assertSame("trailing bytes", QrRead.Unreadable, parse(2, 3, 0))
        assertSame("trailing bytes", QrRead.Unreadable, parse(5, 5))

        val limit = ByteArray(1 + QrReply.MAX_TEXT_BYTES) { if (it == 0) 0 else 'a'.code.toByte() }
        assertEquals(QrRead.Text("a".repeat(QrReply.MAX_TEXT_BYTES)), QrReplyParser.parse(limit))
        assertSame("over 4 096 bytes", QrRead.Unreadable, QrReplyParser.parse(limit + 'a'.code.toByte()))
    }

    /** A reply with the codes [codes] of an image of [width] x [height], as the analyzer writes it. */
    private fun choice(
        vararg codes: Code,
        count: Int = codes.size,
        width: Int = 1_000,
        height: Int = 500,
    ): ByteArray =
        codes.fold(byteArrayOf(QrReply.CHOICE, count.toByte()) + two(width) + two(height)) { reply, code ->
            reply + two(code.x) + two(code.y) + two(code.side) + two(code.length) + code.text
        }

    private fun two(number: Int) = byteArrayOf((number shr 8).toByte(), number.toByte())

    private class Code(
        val text: ByteArray,
        val x: Int = 200,
        val y: Int = 100,
        val side: Int = 90,
        val length: Int = text.size,
    ) {
        constructor(text: String) : this(text.toByteArray())
    }

    @Test
    fun a_choice_of_codes_is_read_with_its_places() {
        val reply = choice(Code("uno"), Code("dos ñ".toByteArray(), x = 999, y = 499, side = 500))

        val read = QrReplyParser.parse(reply) as QrRead.Choice
        assertEquals(1_000 to 500, read.width to read.height)
        assertEquals(listOf("uno", "dos ñ"), read.codes.map { it.text })
        assertEquals(listOf(QrPlace(200, 100, 90), QrPlace(999, 499, 500)), read.codes.map { it.place })

        // The largest there is: ten codes at the limit, in an image at the limit.
        val full = ByteArray(QrReply.MAX_TEXT_BYTES) { 'a'.code.toByte() }
        val largest = choice(*Array(10) { Code(full) }, width = 2_048, height = 2_048)
        assertEquals(41_046, largest.size)
        assertEquals(10, (QrReplyParser.parse(largest) as QrRead.Choice).codes.size)
    }

    /** What the codes hold never goes where the object is written down, a log included. */
    @Test
    fun a_choice_written_down_has_no_text_of_a_code() {
        val read = QrReplyParser.parse(choice(Code("WIFI:P:secreto;;"), Code("otra clave")))

        assertFalse(read.toString(), "secreto" in read.toString() || "clave" in read.toString())
    }

    @Test
    fun a_choice_that_does_not_add_up_is_unreadable() {
        val one = Code("uno")
        val two = Code("dos")

        fun with(other: Code) = choice(one, other)
        val text = "dos".toByteArray()
        val hostile =
            mapOf(
                "only the status" to byteArrayOf(QrReply.CHOICE),
                "no codes" to choice(),
                "one code" to choice(one),
                "eleven codes" to choice(*Array(11) { one }),
                "more codes than it says" to choice(one, two, two, count = 2),
                "fewer codes than it says" to choice(one, two, count = 3),
                "no width" to choice(one, two, width = 0),
                "no height" to choice(one, two, height = 0),
                "too wide" to choice(one, two, width = 2_049),
                "too high" to choice(one, two, height = 2_049),
                "a centre past the right edge" to with(Code(text, x = 1_000)),
                "a centre past the bottom edge" to with(Code(text, y = 500)),
                "no side" to with(Code(text, side = 0)),
                "a side larger than the image" to with(Code(text, side = 501)),
                "no text" to with(Code("")),
                "a text over the limit" to with(Code(ByteArray(QrReply.MAX_TEXT_BYTES + 1) { 'a'.code.toByte() })),
                "broken UTF-8" to with(Code(byteArrayOf(0xC3.toByte()))),
                "overlong UTF-8" to with(Code(byteArrayOf(0xC0.toByte(), 0xAF.toByte()))),
                "a length past the end" to with(Code(text, length = 4)),
                "a length short of the end" to with(Code(text, length = 2)),
                "one byte too many" to choice(one, two) + 0,
            )
        for ((what, reply) in hostile) assertSame(what, QrRead.Unreadable, QrReplyParser.parse(reply))
        val whole = choice(one, two)
        for (size in 1 until whole.size) {
            assertSame("cut at $size", QrRead.Unreadable, QrReplyParser.parse(whole.copyOf(size)))
        }
    }

    @Test
    fun limits_are_the_specs() {
        assertEquals(5_000L, io.github.egt17baa.egtkorin.analyzer.QR_QUEUE_WAIT_MS)
        assertEquals(10_000L, QR_BUDGET_MS)
        assertEquals(10_000L, QR_OPEN_BUDGET_MS)
        assertEquals("from the tap to the result (I-2)", 40_000L, QR_READ_BOUND_MS)
        assertEquals(4_096, QrReply.MAX_TEXT_BYTES)
    }

    /** A provider of another app: [file] at any path but `missing`. */
    class ImageProvider : ContentProvider() {
        override fun onCreate() = true

        override fun openFile(
            uri: Uri,
            mode: String,
        ): ParcelFileDescriptor {
            if (uri.lastPathSegment == "missing") throw FileNotFoundException("missing")
            check(mode == "r") { "opened as $mode" }
            return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        }

        override fun query(
            uri: Uri,
            projection: Array<out String>?,
            selection: String?,
            selectionArgs: Array<out String>?,
            sortOrder: String?,
        ): Cursor? = null

        override fun getType(uri: Uri): String = "image/png"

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
            lateinit var file: File
        }
    }

    private companion object {
        const val AUTHORITY = "org.example.images"
    }
}
