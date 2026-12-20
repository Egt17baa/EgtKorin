// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.NotFoundException
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.detector.MultiDetector
import com.google.zxing.qrcode.decoder.Decoder
import io.github.egt17baa.egtkorin.safeLog
import java.io.FileInputStream
import java.nio.ByteBuffer

/**
 * The reply of `decodeQr` (IFileAnalyzer, ANALYZER_PROTOCOL 2): byte 0 is the status; only [TEXT] carries more, the
 * text as UTF-8 (at most [MAX_TEXT_BYTES]); [SEVERAL] carries one more byte, the number of distinct texts (at most
 * 255). The app does not trust it (`QrReplyParser`).
 */
object QrReply {
    const val TEXT: Byte = 0
    const val NONE: Byte = 1
    const val SEVERAL: Byte = 2
    const val UNREADABLE: Byte = 3
    const val TOO_LARGE: Byte = 4
    const val TIMED_OUT: Byte = 5

    /** The most a QR's text may hold (spec §5, «contenido del QR: como mucho 4 KiB»). */
    const val MAX_TEXT_BYTES = 4_096

    /** The highest count a [SEVERAL] reply can carry in its one byte. */
    const val MAX_COUNT = 255
}

/**
 * Reads the QR codes of one image, **only in the isolated `:analyzer`** (Plan 5c Task 21; spec §5, §8, §11 bis.6;
 * decisions-7 §64.2). ZXing never runs in the app's process, and no ZXing option here reaches the network or opens what
 * it reads.
 *
 * - The descriptor (read-only, opened by the app) is read whole into memory, at most [MAX_IMAGE_BYTES]; past that,
 *   [QrReply.TOO_LARGE] without decoding.
 * - Android decodes the image ([ImageDecoder]: software allocator, low-RAM policy, no partial image), scaled **while
 *   decoding** so that its longer side is at most [MAX_SIDE] (spec §5: before ZXing sees it).
 * - ZXing's two public steps of its multi-QR reader, [MultiDetector] then the QR [Decoder] for each symbol found
 *   (`TRY_HARDER`), in two passes within the one budget (C3): the image, then the image inverted (light codes on a dark
 *   screen). Its `QRCodeMultiReader` is not used: it drops every symbol it found but could not read, so a code ZXing
 *   sees and cannot read would look like no code at all (Task 21 review I-1, INVARIANT #1).
 * - Per pass: were finder patterns found, which symbols were detected, which of them read to a non-empty text. A
 *   symbol detected but not read, read to an empty text or part of a structured append (only part of the content)
 *   ⇒ [QrReply.UNREADABLE], even next to a code that was read: a partial read is never one clean text. With no text
 *   read, finder patterns found in either pass ⇒ [QrReply.UNREADABLE] too: [QrReply.NONE] only when neither pass
 *   found any. Otherwise the distinct texts of **both** passes are counted: one ⇒ [QrReply.TEXT], more ⇒
 *   [QrReply.SEVERAL] (never guessed).
 * - What stays unseen (docs/android.md, «QR de una imagen»): next to a code that is read, a second one whose finder
 *   patterns ZXing does not find, or finds but cannot sample into a grid (the detector drops those without a trace,
 *   which is also why a pass with patterns and no symbol does not override a text the other pass read), still gives
 *   the first one's text; Micro QR and rMQR are not read (ZXing has neither).
 * - The clock is read after each pass: the deadline reached after the first, or before the second ends ⇒
 *   [QrReply.TIMED_OUT], never the first pass's text alone.
 * - Any exception, and any [OutOfMemoryError], ⇒ [QrReply.UNREADABLE]: nothing here throws.
 */
class QrImageDecoder(
    private val nowMs: () -> Long = SystemClock::elapsedRealtime,
) {
    /** Reads [fd] (not closed here) and decodes it within [budgetMs] from now. */
    fun decode(
        fd: ParcelFileDescriptor,
        budgetMs: Long,
    ): ByteArray {
        val deadlineMs = nowMs() + budgetMs
        return safely {
            // Not closed: the descriptor is the caller's (a FileInputStream over a FileDescriptor would close it).
            val input = FileInputStream(fd.fileDescriptor)
            // Grows as the image does (most are a few hundred KiB), up to one byte past the limit to see it crossed.
            var buffer = ByteArray(INITIAL_BUFFER)
            var length = 0
            var ended = false
            while (!ended && length <= MAX_IMAGE_BYTES) {
                if (length == buffer.size) buffer = buffer.copyOf(minOf(buffer.size * 2, MAX_IMAGE_BYTES + 1))
                val n = input.read(buffer, length, buffer.size - length)
                if (n < 0) ended = true else length += n
            }
            if (length > MAX_IMAGE_BYTES) byteArrayOf(QrReply.TOO_LARGE) else decodeBytes(buffer, length, deadlineMs)
        }
    }

    /** Decodes the image in the first [length] bytes of [bytes]; [deadlineMs] is on [nowMs]'s clock. */
    internal fun decodeBytes(
        bytes: ByteArray,
        length: Int,
        deadlineMs: Long,
    ): ByteArray =
        safely {
            val bitmap = decodeImage(bytes, length)
            val width = bitmap.width
            val height = bitmap.height
            val pixels = IntArray(width * height)
            bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
            bitmap.recycle()
            val source: LuminanceSource = RGBLuminanceSource(width, height, pixels)
            val normal = pass(source)
            if (nowMs() >= deadlineMs) return@safely byteArrayOf(QrReply.TIMED_OUT)
            val inverted = pass(source.invert())
            if (nowMs() >= deadlineMs) return@safely byteArrayOf(QrReply.TIMED_OUT)
            reply(listOf(normal, inverted))
        }

    /** The image, decoded by Android in software, its longer side scaled to at most [MAX_SIDE]. */
    internal fun decodeImage(
        bytes: ByteArray,
        length: Int,
    ): Bitmap {
        val source = ImageDecoder.createSource(ByteBuffer.wrap(bytes, 0, length))
        return ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            decoder.memorySizePolicy = ImageDecoder.MEMORY_POLICY_LOW_RAM
            decoder.setOnPartialImageListener { false } // A truncated or corrupt image is an error, never half of it.
            val width = info.size.width
            val height = info.size.height
            val longer = maxOf(width, height)
            if (longer > MAX_SIDE) {
                val scaled = { side: Int -> (side.toLong() * MAX_SIDE / longer).toInt().coerceAtLeast(1) }
                decoder.setTargetSize(scaled(width), scaled(height))
            }
        }
    }

    /** What one pass saw: whether ZXing found finder patterns, whether a detected symbol failed, the texts it read. */
    private class Pass(
        val patterns: Boolean,
        val failed: Boolean,
        val texts: List<String>,
    )

    /** One pass over [source]: detect every symbol, then decode each one, counting the ones that do not read. */
    private fun pass(source: LuminanceSource): Pass {
        val symbols =
            try {
                MultiDetector(BinaryBitmap(HybridBinarizer(source)).blackMatrix).detectMulti(HINTS)
            } catch (_: NotFoundException) {
                return Pass(patterns = false, failed = false, texts = emptyList())
            }
        val texts = mutableListOf<String>()
        var failed = false
        for (symbol in symbols) {
            val decoded =
                try {
                    Decoder().decode(symbol.bits, HINTS)
                } catch (_: ReaderException) {
                    null
                }
            val text = decoded?.text
            when {
                decoded == null || text.isNullOrEmpty() || decoded.hasStructuredAppend() -> failed = true
                else -> texts += text
            }
        }
        return Pass(patterns = true, failed = failed, texts = texts)
    }

    private fun reply(passes: List<Pass>): ByteArray {
        val texts = passes.flatMap { it.texts }.distinct()
        return when {
            passes.any { it.failed } -> {
                byteArrayOf(QrReply.UNREADABLE)
            }

            texts.isEmpty() -> {
                // Finder patterns that gave no text are something ZXing saw and could not read, never «no code».
                byteArrayOf(if (passes.any { it.patterns }) QrReply.UNREADABLE else QrReply.NONE)
            }

            texts.size > 1 -> {
                byteArrayOf(QrReply.SEVERAL, minOf(texts.size, QrReply.MAX_COUNT).toByte())
            }

            else -> {
                val utf8 = texts.single().toByteArray(Charsets.UTF_8)
                if (utf8.size > MAX_TEXT_BYTES) byteArrayOf(QrReply.TOO_LARGE) else byteArrayOf(QrReply.TEXT) + utf8
            }
        }
    }

    /**
     * Runs [decode]; anything it throws, an out-of-memory included, is [QrReply.UNREADABLE]. Only the exception's
     * class is logged, never its message: nothing of what the image holds reaches a log (spec §5).
     */
    @Suppress("TooGenericExceptionCaught") // Whatever a hostile image does to the codecs or ZXing is «unreadable».
    private inline fun safely(decode: () -> ByteArray): ByteArray =
        try {
            decode()
        } catch (e: Exception) {
            safeLog("qr: image not read (${e.javaClass.simpleName})")
            byteArrayOf(QrReply.UNREADABLE)
        } catch (e: OutOfMemoryError) {
            safeLog("qr: image not read (${e.javaClass.simpleName})")
            byteArrayOf(QrReply.UNREADABLE)
        }

    companion object {
        /** The most of an image read from its descriptor (32 MiB). */
        const val MAX_IMAGE_BYTES = 32 * 1024 * 1024

        /** The longest side ZXing ever sees (spec §5). */
        const val MAX_SIDE = 2_048

        /** The most a QR's text may hold, as UTF-8. */
        const val MAX_TEXT_BYTES = QrReply.MAX_TEXT_BYTES

        private const val INITIAL_BUFFER = 256 * 1024

        private val HINTS: Map<DecodeHintType, Any> =
            mapOf(
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            )
    }
}
