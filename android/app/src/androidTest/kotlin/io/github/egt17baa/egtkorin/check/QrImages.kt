// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.zip.CRC32
import java.util.zip.DeflaterOutputStream

/** Made-up images for the QR tests (Plan 5c Task 24), as `QrImageDecoderTest` makes them on the JVM. */
internal object QrImages {
    /** A phone's screenshot, [WIDTH] x [HEIGHT], with [payload] as a QR code of [scale] pixels a module. */
    fun screenshot(
        payload: String,
        scale: Int = 12,
    ): ByteArray {
        val hints =
            mapOf(
                EncodeHintType.CHARACTER_SET to "UTF-8",
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
                EncodeHintType.MARGIN to 4,
            )
        val matrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 0, 0, hints)
        val side = matrix.width * scale
        val pixels =
            IntArray(side * side) { i ->
                if (matrix.get(i % side / scale, i / side / scale)) Color.BLACK else Color.WHITE
            }
        val code = Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888)
        val shot = Bitmap.createBitmap(maxOf(WIDTH, side), maxOf(HEIGHT, side), Bitmap.Config.ARGB_8888)
        shot.eraseColor(Color.WHITE)
        Canvas(shot).drawBitmap(code, (shot.width - side) / 2f, (shot.height - side) / 2f, null)
        return ByteArrayOutputStream().also { shot.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
    }

    /** A valid black PNG of [side] x [side] pixels, one bit each: a few hundred KiB for 20 000 x 20 000. */
    fun huge(side: Int): ByteArray {
        val rows = ByteArrayOutputStream()
        DeflaterOutputStream(rows).use { out ->
            val row = ByteArray(1 + (side + 7) / 8)
            repeat(side) { out.write(row) }
        }
        val png = ByteArrayOutputStream()
        val data = DataOutputStream(png)
        data.write(SIGNATURE)
        val header = ByteArrayOutputStream()
        DataOutputStream(header).apply {
            writeInt(side)
            writeInt(side)
            write(byteArrayOf(1, 0, 0, 0, 0)) // one bit, greyscale, deflate, no filter method, no interlace
        }
        chunk(data, "IHDR", header.toByteArray())
        chunk(data, "IDAT", rows.toByteArray())
        chunk(data, "IEND", ByteArray(0))
        return png.toByteArray()
    }

    /** [png] followed by zeros up to [size] bytes: what follows the image's end is not part of it. */
    fun padded(
        png: ByteArray,
        size: Int,
    ): ByteArray = png.copyOf(size)

    private fun chunk(
        out: DataOutputStream,
        type: String,
        body: ByteArray,
    ) {
        out.writeInt(body.size)
        val name = type.toByteArray(Charsets.US_ASCII)
        out.write(name)
        out.write(body)
        out.writeInt(
            CRC32()
                .apply {
                    update(name)
                    update(body)
                }.value
                .toInt(),
        )
    }

    private const val WIDTH = 1080
    private const val HEIGHT = 2340
    private val SIGNATURE = byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10) // 0x89 P N G CR LF SUB LF
}
