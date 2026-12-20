// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.os.ParcelFileDescriptor
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.CRC32
import java.util.zip.DeflaterOutputStream

/**
 * The QR of an image, read in `:analyzer` (Plan 5c Task 21): images the test makes with ZXing's own `QRCodeWriter`,
 * encoded by the system codecs (Robolectric's native graphics), and hostile ones (huge, truncated, not images).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class QrImageDecoderTest {
    private val files = mutableListOf<File>()
    private val opened = mutableListOf<ParcelFileDescriptor>()

    @After
    fun cleanUp() {
        opened.forEach { it.close() }
        files.forEach { it.delete() }
    }

    private val decoder = QrImageDecoder()

    private fun decode(bytes: ByteArray): ByteArray = decoder.decodeBytes(bytes, bytes.size, Long.MAX_VALUE)

    private fun text(reply: ByteArray): String {
        assertEquals("status of ${reply.toList().take(2)}", QrReply.TEXT, reply[0])
        return String(reply, 1, reply.size - 1, Charsets.UTF_8)
    }

    @Test
    fun screenshot_qr_is_read() {
        val payload = "https://ejemplo.es/acceso?id=42&ñ=sí"
        // A phone screenshot, taller than 2 048 (so it is scaled down): light background, some UI, the code inside.
        val shot = screen(1080, 2340, Color.rgb(245, 245, 245))
        Canvas(shot).apply {
            drawRect(0f, 0f, 1080f, 180f, paint(Color.rgb(30, 60, 120)))
            drawRect(60f, 1900f, 1020f, 2040f, paint(Color.rgb(200, 200, 200)))
            drawBitmap(qr(payload, scale = 10), 200f, 700f, null)
        }

        assertEquals(payload, text(decode(png(shot))))
    }

    @Test
    fun inverted_qr_screenshot_is_read() {
        // Dark mode: light modules on a black screen. The first pass (normal) cannot see it.
        val shot = screen(1080, 1600, Color.BLACK)
        Canvas(shot).drawBitmap(qr("https://oscuro.example/", scale = 10, inverted = true), 150f, 300f, null)

        assertEquals("https://oscuro.example/", text(decode(png(shot))))
    }

    @Test
    fun normal_and_inverted_qr_in_one_image_is_several() {
        val image =
            halves(qr("https://uno.example/", scale = 8), qr("https://dos.example/", scale = 8, inverted = true))

        assertArrayEquals(byteArrayOf(QrReply.SEVERAL, 2), decode(png(image)))
    }

    @Test
    fun same_payload_in_both_passes_is_one_text() {
        val same = "https://mismo.example/"
        val image = halves(qr(same, scale = 8), qr(same, scale = 8, inverted = true))

        assertEquals(same, text(decode(png(image))))
    }

    @Test
    fun budget_ending_before_second_pass_is_timed_out() {
        val bytes = png(onWhite(qr("https://lento.example/", scale = 8)))
        assertEquals("in time, it reads", "https://lento.example/", text(decode(bytes)))

        // The clock is read after each pass. Out of time after the first: never the first pass's text alone.
        val late = QrImageDecoder(nowMs = { 10_000L })
        assertArrayEquals(byteArrayOf(QrReply.TIMED_OUT), late.decodeBytes(bytes, bytes.size, 10_000L))
        // The second pass ends past the deadline: the same.
        val reads = AtomicInteger()
        val lateSecond = QrImageDecoder(nowMs = { if (reads.getAndIncrement() == 0) 0L else 10_000L })
        assertArrayEquals(byteArrayOf(QrReply.TIMED_OUT), lateSecond.decodeBytes(bytes, bytes.size, 10_000L))
    }

    @Test
    fun two_qr_codes_are_reported_not_guessed() {
        val image = screen(1400, 700, Color.WHITE)
        Canvas(image).apply {
            drawBitmap(qr("https://banco.example/", scale = 8), 40f, 120f, null)
            drawBitmap(qr("https://banco-falso.example/", scale = 8), 760f, 120f, null)
        }

        assertArrayEquals(byteArrayOf(QrReply.SEVERAL, 2), decode(png(image)))
    }

    @Test
    fun huge_dimensions_are_downscaled_not_oom() {
        val huge = blackPng(20_000, 20_000)

        val bitmap = decoder.decodeImage(huge, huge.size)
        val longer = maxOf(bitmap.width, bitmap.height)
        assertTrue("decoded at most 2 048 a side: ${bitmap.width} x ${bitmap.height}", longer <= 2_048)
        assertTrue("and not smaller than it needs to be", longer >= 1_024)
        assertArrayEquals("all black: no code", byteArrayOf(QrReply.NONE), decode(huge))
    }

    @Test
    fun truncated_png_is_unreadable() {
        val whole = png(onWhite(qr("https://cortado.example/", scale = 8)))

        assertArrayEquals(byteArrayOf(QrReply.UNREADABLE), decode(whole.copyOf(whole.size / 2)))
    }

    @Test
    fun not_an_image_is_unreadable() {
        val bytes = "esto no es una imagen, aunque lo diga el nombre.png".toByteArray()

        assertArrayEquals(byteArrayOf(QrReply.UNREADABLE), decode(bytes))
        assertArrayEquals(byteArrayOf(QrReply.UNREADABLE), decode(ByteArray(0)))
    }

    @Test
    fun file_over_32_mib_is_too_large() {
        val over = sparseFile(QrImageDecoder.MAX_IMAGE_BYTES + 1)
        val exactly = sparseFile(QrImageDecoder.MAX_IMAGE_BYTES)
        val image = File.createTempFile("qrimage", ".png").also { files += it }
        image.writeBytes(png(onWhite(qr("https://archivo.example/", scale = 6))))

        assertArrayEquals(byteArrayOf(QrReply.TOO_LARGE), decoder.decode(readOnly(over), 10_000))
        val atLimit = decoder.decode(readOnly(exactly), 10_000)
        assertArrayEquals("32 MiB is read (and is no image)", byteArrayOf(QrReply.UNREADABLE), atLimit)
        assertEquals("https://archivo.example/", text(decoder.decode(readOnly(image), 10_000)))
    }

    @Test
    fun payload_over_4096_bytes_is_too_large() {
        // Alphanumeric mode: a version 40 code holds up to 4 296 such characters, past the 4 096 bytes allowed.
        val atLimit = "A".repeat(QrImageDecoder.MAX_TEXT_BYTES)
        val over = "A".repeat(QrImageDecoder.MAX_TEXT_BYTES + 1)

        assertEquals(atLimit, text(decode(png(onWhite(qr(atLimit, scale = 4))))))
        assertArrayEquals(byteArrayOf(QrReply.TOO_LARGE), decode(png(onWhite(qr(over, scale = 4)))))
    }

    // ---- images ----

    private fun readOnly(file: File): ParcelFileDescriptor =
        ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).also { opened += it }

    private fun sparseFile(size: Int): File =
        File.createTempFile("qrimage", ".bin").also {
            files += it
            RandomAccessFile(it, "rw").use { raf -> raf.setLength(size.toLong()) }
        }

    private fun paint(color: Int) = Paint().apply { this.color = color }

    private fun screen(
        width: Int,
        height: Int,
        background: Int,
    ): Bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply { eraseColor(background) }

    private fun onWhite(code: Bitmap): Bitmap =
        screen(code.width + 80, code.height + 80, Color.WHITE).also { Canvas(it).drawBitmap(code, 40f, 40f, null) }

    /** A white left half with [left] and a black right half with [right] (an inverted code sits on black). */
    private fun halves(
        left: Bitmap,
        right: Bitmap,
    ): Bitmap {
        val half = maxOf(left.width, right.width) + 80
        val height = maxOf(left.height, right.height) + 80
        return screen(half * 2, height, Color.WHITE).also {
            Canvas(it).apply {
                drawRect(half.toFloat(), 0f, (half * 2).toFloat(), height.toFloat(), paint(Color.BLACK))
                drawBitmap(left, 40f, 40f, null)
                drawBitmap(right, half + 40f, 40f, null)
            }
        }
    }

    /** [text] as a QR code made by ZXing itself, [scale] pixels a module, with its 4-module quiet zone. */
    private fun qr(
        text: String,
        scale: Int,
        inverted: Boolean = false,
    ): Bitmap {
        val hints =
            mapOf(
                EncodeHintType.CHARACTER_SET to "UTF-8",
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
                EncodeHintType.MARGIN to 4,
            )
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        val dark = if (inverted) Color.WHITE else Color.BLACK
        val light = if (inverted) Color.BLACK else Color.WHITE
        val side = matrix.width * scale
        val pixels = IntArray(side * side) { i -> if (matrix.get(i % side / scale, i / side / scale)) dark else light }
        return Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888)
    }

    private fun png(bitmap: Bitmap): ByteArray =
        ByteArrayOutputStream().also { assertTrue(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }.toByteArray()

    /** A valid black 1-bit greyscale PNG of [width] x [height], small on disk (every row is zeros). */
    private fun blackPng(
        width: Int,
        height: Int,
    ): ByteArray {
        val idat = ByteArrayOutputStream()
        DeflaterOutputStream(idat).use { out ->
            val row = ByteArray(1 + (width + 7) / 8) // filter byte 0, then 1 bit per pixel, 0 = black
            repeat(height) { out.write(row) }
        }
        val png = ByteArrayOutputStream()
        val data = DataOutputStream(png)
        data.write(byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 13, 10, 26, 10))
        val header = ByteArrayOutputStream()
        DataOutputStream(header).apply {
            writeInt(width)
            writeInt(height)
            write(byteArrayOf(1, 0, 0, 0, 0)) // bit depth 1, greyscale, deflate, no filter method, no interlace
        }
        chunk(data, "IHDR", header.toByteArray())
        chunk(data, "IDAT", idat.toByteArray())
        chunk(data, "IEND", ByteArray(0))
        return png.toByteArray()
    }

    private fun chunk(
        out: DataOutputStream,
        type: String,
        body: ByteArray,
    ) {
        out.writeInt(body.size)
        val typeBytes = type.toByteArray(Charsets.US_ASCII)
        out.write(typeBytes)
        out.write(body)
        val crc = CRC32().apply {
            update(typeBytes)
            update(body)
        }
        out.writeInt(crc.value.toInt())
    }
}
