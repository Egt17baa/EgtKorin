// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan.zxing

import android.graphics.Bitmap
import android.graphics.Rect
import com.google.zxing.DecodeHintType
import com.google.zxing.common.BitMatrix
import com.journeyapps.barcodescanner.Decoder
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import io.github.egt17baa.egtkorin.analyzer.QrImageDecoder
import io.github.egt17baa.egtkorin.analyzer.QrReply
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream

/**
 * The decoder the capture activity mounts (Plan 5c Task 21b): read from the activity's own view after `onCreate`,
 * given NV21 frames of codes made by ZXing, cropped as the library's decoder thread crops them.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class LiveDecoderTest {
    private lateinit var activity: ScanCaptureActivity

    @Before
    fun capture() {
        ScanTesting.grantCamera()
        ScanTesting.addCamera()
        activity = ScanTesting.created().get()
    }

    private fun decoder(): Decoder =
        activity.captureView!!
            .decoderFactory
            .createDecoder(emptyMap<DecodeHintType, Any>())

    /** The activity's frame: the library's default framing rect (the activity sets neither a size nor a margin). */
    private fun crop(): Rect {
        val preview = activity.captureView!!.barcodeView
        assertNull(preview.framingRectSize)
        assertEquals(0.1, preview.marginFraction, 0.0)
        return ScanTesting.defaultFrame(preview.marginFraction)
    }

    private fun live(frame: ByteArray): String? = ScanTesting.readFrames(decoder(), frame, crop())

    @Test
    fun capture_view_reads_qr_normal_and_inverted_only() {
        val code = ScanTesting.qr("https://ejemplo.es/")
        assertEquals("https://ejemplo.es/", live(ScanTesting.frame(code, 6)))
        assertEquals("https://ejemplo.es/", live(ScanTesting.frame(code, 6, inverted = true)))

        val bars = ScanTesting.frame(ScanTesting.code128("EGTKORIN-123"), 4, rowScale = 200)
        assertNull(live(bars))
        // The control: a decoder with every format reads that same frame, so the frame is a readable Code 128.
        val everyFormat = DefaultDecoderFactory().createDecoder(emptyMap<DecodeHintType, Any>())
        assertEquals("EGTKORIN-123", ScanTesting.readFrames(everyFormat, bars, crop()))
    }

    @Test
    fun live_decoder_reads_only_inside_the_frame() {
        val code = ScanTesting.qr("fuera")
        val crop = crop()
        // Small enough to sit wholly in the margin left of the frame (3 pixels a module: without TRY_HARDER the
        // finder skips rows, and a code at 2 is missed even in the whole frame).
        val scale = 3
        assertEquals(true, code.width * scale < crop.left)
        val outside = ScanTesting.frame(code, scale, left = 0)

        assertNull(live(outside))
        // The controls: the whole frame reads it, and the same code inside the frame is read.
        val whole = Rect(0, 0, ScanTesting.WIDTH, ScanTesting.HEIGHT)
        assertEquals("fuera", ScanTesting.readFrames(decoder(), outside, whole))
        assertEquals("fuera", live(ScanTesting.frame(code, scale)))
    }

    @Test
    fun live_and_image_paths_read_the_same_codes() {
        val codes =
            listOf(
                "https://ejemplo.es/acceso?id=42&ñ=sí" to false,
                "Ñandú — 東京 — Привет — 🚀 texto UTF-8 de varios bytes" to false,
                "WIFI:T:WPA;S:MiRed;P:clave https://trampa.example/;;" to false,
                "A".repeat(QrImageDecoder.MAX_TEXT_BYTES) to false,
                "https://oscuro.example/" to true,
            )
        val image = QrImageDecoder()
        for ((payload, inverted) in codes) {
            val code = ScanTesting.qr(payload)
            val scale = if (code.width > 100) 4 else 6
            val reply = image.decodeBytes(png(code, inverted))
            assertEquals(payload.take(40), QrReply.TEXT, reply[0])
            val fromImage = String(reply, 1, reply.size - 1, Charsets.UTF_8)

            val fromCamera = live(ScanTesting.frame(code, scale, inverted = inverted))

            assertEquals(payload.take(40), payload, fromImage)
            assertEquals(payload.take(40), fromImage, fromCamera)
        }
    }

    private fun QrImageDecoder.decodeBytes(bytes: ByteArray): ByteArray = decodeBytes(bytes, bytes.size, Long.MAX_VALUE)

    /** The same code as an image file: 4 pixels a module on white (black when [inverted]), PNG. */
    private fun png(
        code: BitMatrix,
        inverted: Boolean,
    ): ByteArray {
        val scale = 4
        val side = code.width * scale
        val dark = if (inverted) WHITE else BLACK
        val light = if (inverted) BLACK else WHITE
        val pixels = IntArray(side * side) { i -> if (code.get(i % side / scale, i / side / scale)) dark else light }
        val bitmap = Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888)
        return ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
    }

    private companion object {
        const val WHITE = -0x1
        const val BLACK = -0x1000000
    }
}
