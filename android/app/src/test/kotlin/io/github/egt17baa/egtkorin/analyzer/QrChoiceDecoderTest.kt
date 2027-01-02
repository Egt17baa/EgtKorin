// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.QrReplyParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream
import kotlin.math.hypot

/**
 * Several QR codes in one image: what is offered, where each one is and in which order. The reply is read with the
 * app's own [QrReplyParser], so each test crosses the whole format. Images made here with ZXing's own writer.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class QrChoiceDecoderTest {
    private val decoder = QrImageDecoder()

    private fun decode(bytes: ByteArray): ByteArray = decoder.decodeBytes(bytes, bytes.size, Long.MAX_VALUE)

    /** A code to draw: its text, its centre and its side (without the quiet zone), in the pixels of the image. */
    private class Drawn(
        val text: String,
        val x: Float,
        val y: Float,
        val side: Int,
    )

    /** The codes offered are [expected], in that order, each with its own text and place ([scale]: image to reply). */
    private fun assertOffered(
        expected: List<Drawn>,
        bytes: ByteArray,
        scale: Float = 1f,
    ) {
        val read = QrReplyParser.parse(decode(bytes))
        assertTrue("offered, not $read", read is QrRead.Choice)
        val codes = (read as QrRead.Choice).codes
        assertEquals("the texts, in order", expected.map { it.text }, codes.map { it.text })
        expected.zip(codes).forEach { (drawn, code) ->
            val off = hypot(drawn.x * scale - code.place.x, drawn.y * scale - code.place.y)
            assertTrue("${drawn.text} is $off px away", off < drawn.side * scale / 8)
            val ratio = code.place.side / (drawn.side * scale)
            assertTrue("${drawn.text}: side ${code.place.side}, ratio $ratio", ratio in 0.85f..1.15f)
        }
    }

    // ---- what is offered ----

    /** Codes of one size in line: ZXing also sees «symbols» made of the corners of several, which read to nothing. */
    @Test
    fun four_codes_in_a_square_are_offered() {
        val (image, drawn) = grid(4, columns = 2)

        assertOffered(drawn, png(image))
    }

    @Test
    fun two_and_ten_are_offered_eleven_are_not() {
        for ((count, columns) in listOf(2 to 1, 2 to 2, 10 to 2, 10 to 3)) {
            val (image, drawn) = grid(count, columns)
            assertOffered(drawn, png(image))
        }
        val (eleven, _) = grid(11, columns = 3)
        assertArrayEquals(byteArrayOf(QrReply.SEVERAL, 11), decode(png(eleven)))
    }

    /** Past ten places, the warning counts the different texts, not the places. */
    @Test
    fun past_ten_the_count_is_of_different_texts() {
        val (image, _) = grid(12, columns = 3) { "https://repetido-${it % 3}.example/" }

        assertArrayEquals(byteArrayOf(QrReply.SEVERAL, 3), decode(png(image)))
    }

    @Test
    fun two_read_and_one_damaged_offers_the_two() {
        val image = blank(1_500, 600)
        val first = image.code("https://uno.example/a", 40, 100)
        image.code("https://malo.example/x", 520, 100, alter = ::flipDataBlock)
        val second = image.code("https://dos.example/b", 1_000, 100)

        assertOffered(listOf(first, second), png(image))
    }

    @Test
    fun one_text_in_several_places_is_one_text() {
        val (image, _) = grid(2, columns = 2) { "https://mismo.example/" }

        assertEquals(QrRead.Text("https://mismo.example/"), QrReplyParser.parse(decode(png(image))))
    }

    /** Each place has its number, the same text or not. */
    @Test
    fun two_equal_codes_and_another_are_three_places() {
        val (image, drawn) = grid(3, columns = 3) { if (it == 1) "https://otro.example/" else "https://par.example/" }

        assertOffered(drawn, png(image))
    }

    @Test
    fun a_light_code_next_to_a_dark_one_is_offered_in_its_place() {
        val image = blank(1_000, 500)
        Canvas(image).drawRect(0f, 0f, 500f, 500f, Paint().apply { color = Color.BLACK })
        val light = image.code("https://claro.example/", 40, 60, inverted = true)
        val dark = image.code("https://oscuro.example/", 560, 60)

        // The light one is read in the second pass, and it is still the first from the left.
        assertOffered(listOf(light, dark), png(image))
    }

    /** What both passes read of one code is one code; the same text somewhere else is another. */
    @Test
    fun the_same_code_read_twice_is_one_place() {
        val once = QrSymbol("a", x = 100, y = 100, side = 80)
        val again = QrSymbol("a", x = 120, y = 110, side = 80)
        val far = QrSymbol("a", x = 140, y = 100, side = 80)
        val other = QrSymbol("b", x = 100, y = 100, side = 80)

        assertEquals(listOf(once), inReadingOrder(listOf(once, again)))
        assertEquals(listOf(once, far), inReadingOrder(listOf(once, far)))
        assertEquals(2, inReadingOrder(listOf(once, other)).size)
    }

    @Test
    fun rows_from_top_to_bottom_and_each_from_left_to_right() {
        fun at(
            x: Int,
            y: Int,
        ) = QrSymbol("$x,$y", x, y, side = 100)
        // Less than half a code apart in height: one row, whatever the order they were read in.
        val row = listOf(at(100, 149), at(300, 100), at(500, 130))
        val below = listOf(at(50, 151), at(400, 190))

        assertEquals(row + below, inReadingOrder((below + row).reversed()))
        assertEquals(row + below, inReadingOrder((row + below).sortedBy { it.x }))
    }

    @Test
    fun out_of_time_with_several_is_timed_out() {
        val (image, _) = grid(2, columns = 2)
        val bytes = png(image)

        val late = QrImageDecoder(nowMs = { 10_000L })
        assertArrayEquals(byteArrayOf(QrReply.TIMED_OUT), late.decodeBytes(bytes, bytes.size, 10_000L))
    }

    @Test
    fun one_text_over_the_limit_makes_the_image_too_large() {
        val long = "A".repeat(QrReply.MAX_TEXT_BYTES + 1)
        val image = blank(1_700, 900)
        image.code("https://corto.example/", 40, 40, scale = 6)
        image.code(long, 700, 40, scale = 4)

        assertArrayEquals(byteArrayOf(QrReply.TOO_LARGE), decode(png(image)))
    }

    // ---- number N is the code at place N ----

    @Test
    fun places_follow_a_tilted_image() {
        val (image, drawn) = grid(6, columns = 3)
        val turn = Matrix().apply { setRotate(TILT, image.width / 2f, image.height / 2f) }
        val tilted = blank(image.width, image.height)
        Canvas(tilted).drawBitmap(image, turn, Paint(Paint.FILTER_BITMAP_FLAG or Paint.ANTI_ALIAS_FLAG))

        assertOffered(drawn.map { it.through(turn) }, png(tilted))
    }

    /** An image over 2 048 pixels is made smaller before it is read: the places are those of the smaller one. */
    @Test
    fun places_follow_an_image_made_smaller() {
        val (small, drawn) = grid(6, columns = 3, scale = 14)
        val image = blank(3_000, 4_000)
        Canvas(image).drawBitmap(small, 300f, 900f, null)
        val moved = drawn.map { Drawn(it.text, it.x + 300, it.y + 900, it.side) }

        assertOffered(moved, png(image), scale = 2_048f / 4_000)
        val read = QrReplyParser.parse(decode(png(image))) as QrRead.Choice
        assertEquals(1_536 to 2_048, read.width to read.height)
    }

    /** A photo taken on its side, with the label that says so: the places are those of the image as it is seen. */
    @Test
    fun places_follow_the_orientation_label() {
        val (seen, drawn) = grid(6, columns = 3)
        val stored = Bitmap.createBitmap(seen.height, seen.width, Bitmap.Config.ARGB_8888)
        val back =
            Matrix().apply {
                setRotate(-90f)
                postTranslate(0f, seen.width.toFloat())
            }
        Canvas(stored).drawBitmap(seen, back, null)

        assertOffered(drawn, labelled(jpeg(stored), TURN_RIGHT))
    }

    // ---- images ----

    private fun blank(
        width: Int,
        height: Int,
    ): Bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.WHITE) }

    /** [count] codes of one size, in rows of [columns], each with its own text; and where each one is, in order. */
    private fun grid(
        count: Int,
        columns: Int,
        scale: Int = 5,
        text: (Int) -> String = { "https://codigo-${'a' + it}.example/" },
    ): Pair<Bitmap, List<Drawn>> {
        val step = (matrix(text(0)).width + 6) * scale
        val rows = (count + columns - 1) / columns
        val image = blank(columns * step + 40, rows * step + 40)
        val drawn =
            List(count) { image.code(text(it), 20 + it % columns * step, 20 + it / columns * step, scale = scale) }
        return image to drawn
    }

    private fun matrix(text: String): BitMatrix {
        val hints =
            mapOf(
                EncodeHintType.CHARACTER_SET to "UTF-8",
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
                EncodeHintType.MARGIN to QUIET,
            )
        return QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
    }

    /** Draws [text] with its quiet zone at [left], [top]. */
    @Suppress("LongParameterList") // Each a property of the code, most with the usual value.
    private fun Bitmap.code(
        text: String,
        left: Int,
        top: Int,
        scale: Int = 10,
        inverted: Boolean = false,
        alter: (BitMatrix) -> Unit = {},
    ): Drawn {
        val matrix = matrix(text).also(alter)
        val side = matrix.width * scale
        val dark = if (inverted) Color.WHITE else Color.BLACK
        val light = if (inverted) Color.BLACK else Color.WHITE
        val pixels = IntArray(side * side) { i -> if (matrix.get(i % side / scale, i / side / scale)) dark else light }
        setPixels(pixels, 0, side, left, top, side, side)
        return Drawn(text, left + side / 2f, top + side / 2f, side - 2 * QUIET * scale)
    }

    private fun Drawn.through(matrix: Matrix): Drawn {
        val at = floatArrayOf(x, y).also(matrix::mapPoints)
        return Drawn(text, at[0], at[1], side)
    }

    /** An 8 x 7 block of data modules of a version 2 code, flipped: past its error correction. */
    private fun flipDataBlock(matrix: BitMatrix) {
        assertEquals("a version 2 code", 25 + 2 * QUIET, matrix.width)
        for (y in 13 until 20) for (x in 12 until 20) matrix.flip(x, y)
    }

    private fun png(bitmap: Bitmap): ByteArray = compressed(bitmap, Bitmap.CompressFormat.PNG)

    private fun jpeg(bitmap: Bitmap): ByteArray = compressed(bitmap, Bitmap.CompressFormat.JPEG)

    private fun compressed(
        bitmap: Bitmap,
        format: Bitmap.CompressFormat,
    ): ByteArray = ByteArrayOutputStream().also { assertTrue(bitmap.compress(format, 95, it)) }.toByteArray()

    /** [jpeg] with an EXIF block that holds only [orientation], right after its first two bytes. */
    private fun labelled(
        jpeg: ByteArray,
        orientation: Int,
    ): ByteArray {
        // Big endian, one directory of one entry: tag 0x0112, type SHORT, one value.
        val tiff = intArrayOf(0x4D, 0x4D, 0, 42, 0, 0, 0, 8, 0, 1, 1, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0)
        val body = "Exif".toByteArray() + ByteArray(2) + ByteArray(tiff.size) { tiff[it].toByte() } + ByteArray(4)
        val head = byteArrayOf(0xFF.toByte(), 0xE1.toByte(), 0, (body.size + 2).toByte())
        return jpeg.copyOf(2) + head + body + jpeg.copyOfRange(2, jpeg.size)
    }

    private companion object {
        const val QUIET = 4
        const val TILT = 6f

        /** EXIF orientation 6: to be seen turned a quarter to the right. */
        const val TURN_RIGHT = 6
    }
}
