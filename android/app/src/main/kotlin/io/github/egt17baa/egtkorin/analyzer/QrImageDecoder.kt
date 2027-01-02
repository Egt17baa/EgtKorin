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
import com.google.zxing.common.DetectorResult
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.detector.MultiDetector
import com.google.zxing.qrcode.decoder.Decoder
import io.github.egt17baa.egtkorin.safeLog
import java.io.FileInputStream
import java.nio.ByteBuffer
import kotlin.math.hypot
import kotlin.math.roundToInt

/**
 * The reply of `decodeQr` (IFileAnalyzer, ANALYZER_PROTOCOL 4): byte 0 is the status, and three carry more. [TEXT]: the
 * text as UTF-8 (at most [MAX_TEXT_BYTES]). [SEVERAL], for more than [MAX_CHOICE] codes: one byte, the number of
 * distinct texts (at most 255). [CHOICE]: one byte, the number of codes ([MIN_CHOICE] to [MAX_CHOICE]), the image's
 * width and height, and for each code its centre (x, y), its side, the length of its text and the text as UTF-8 (at
 * most [MAX_TEXT_BYTES]); every number but the count in two bytes, the high one first, and the measures in pixels of
 * the decoded image. The app does not trust it (`QrReplyParser`).
 */
object QrReply {
    const val TEXT: Byte = 0
    const val NONE: Byte = 1
    const val SEVERAL: Byte = 2
    const val UNREADABLE: Byte = 3
    const val TOO_LARGE: Byte = 4
    const val TIMED_OUT: Byte = 5
    const val CHOICE: Byte = 6

    /** The most a QR's text may hold (spec §5, «contenido del QR: como mucho 4 KiB»). */
    const val MAX_TEXT_BYTES = 4_096

    /** The fewest and the most codes a person is offered to choose among. */
    const val MIN_CHOICE = 2
    const val MAX_CHOICE = 10

    /** The longest side of the decoded image, in pixels. */
    const val MAX_SIDE = 2_048

    /** The highest count a [SEVERAL] reply can carry in its one byte. */
    const val MAX_COUNT = 255
}

/**
 * Reads the QR codes of one image, **only in the isolated `:analyzer`** (Plan 5c Task 21; spec §5, §8, §11 bis.6).
 * ZXing never runs in the app's process, and no ZXing option here reaches the network or opens what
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
 * - Per pass: were finder patterns found, which symbols were detected, which of them read to a non-empty text. One
 *   that is detected but not read, reads to an empty text or is part of a structured append (only part of the content)
 *   has failed. The distinct texts of **both** passes are counted:
 *   - two or more ⇒ the person chooses ([QrReply.CHOICE], never guessed), even if others failed: with several codes in
 *     line ZXing also detects «symbols» made of the corners of different ones, which cannot be told from a damaged
 *     code, so the app always says that there may be more. Over [QrReply.MAX_CHOICE] codes ⇒ [QrReply.SEVERAL].
 *   - one ⇒ [QrReply.TEXT], or [QrReply.UNREADABLE] if any symbol failed: a partial read is never one clean text.
 *   - none ⇒ [QrReply.UNREADABLE] if any symbol failed or either pass found finder patterns, else [QrReply.NONE].
 * - The result speaks of the codes that were read, not of all that the image has (docs/android.md, «QR de una
 *   imagen»). A pass with patterns and no symbol does not override a text the other pass read. Micro QR and rMQR are
 *   not read.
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
            // Not closed: the descriptor is the caller's.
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
            reply(listOf(normal, inverted), width, height)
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

    /** What one pass saw: whether ZXing found finder patterns, whether a detected symbol failed, the codes it read. */
    private class Pass(
        val patterns: Boolean,
        val failed: Boolean,
        val read: List<QrSymbol>,
    )

    /** One pass over [source]: detect every symbol, then decode each one, counting the ones that do not read. */
    private fun pass(source: LuminanceSource): Pass {
        val symbols =
            try {
                MultiDetector(BinaryBitmap(HybridBinarizer(source)).blackMatrix).detectMulti(HINTS)
            } catch (_: NotFoundException) {
                return Pass(patterns = false, failed = false, read = emptyList())
            }
        val read = mutableListOf<QrSymbol>()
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
                else -> read += symbolOf(text, symbol, source)
            }
        }
        return Pass(patterns = true, failed = failed, read = read)
    }

    /**
     * The place of [found] in [source]. Its first three points are the centres of its finder patterns (bottom left, top
     * left, top right): the middle of the two far ones is the code's, and each side between them is the code's less 7
     * modules.
     */
    private fun symbolOf(
        text: String,
        found: DetectorResult,
        source: LuminanceSource,
    ): QrSymbol {
        val (bottomLeft, topLeft, topRight) = found.points
        val between = listOf(bottomLeft, topRight).map { hypot(it.x - topLeft.x, it.y - topLeft.y) }.average()
        val modules = found.bits.width
        val side = (between * modules / (modules - FINDER_MODULES)).roundToInt()
        return QrSymbol(
            text = text,
            x = ((bottomLeft.x + topRight.x) / 2).toInt().coerceIn(0, source.width - 1),
            y = ((bottomLeft.y + topRight.y) / 2).toInt().coerceIn(0, source.height - 1),
            side = side.coerceIn(1, minOf(source.width, source.height)),
        )
    }

    private fun reply(
        passes: List<Pass>,
        width: Int,
        height: Int,
    ): ByteArray {
        val read = passes.flatMap { it.read }
        val texts = read.map { it.text }.distinct()
        return when {
            texts.size > 1 -> {
                val symbols = inReadingOrder(read)
                if (symbols.size > QrReply.MAX_CHOICE) {
                    byteArrayOf(QrReply.SEVERAL, minOf(texts.size, QrReply.MAX_COUNT).toByte())
                } else {
                    choiceReply(symbols, width, height)
                }
            }

            passes.any { it.failed } -> {
                byteArrayOf(QrReply.UNREADABLE)
            }

            texts.isEmpty() -> {
                // Finder patterns that gave no text are something ZXing saw and could not read, never «no code».
                byteArrayOf(if (passes.any { it.patterns }) QrReply.UNREADABLE else QrReply.NONE)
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
        const val MAX_SIDE = QrReply.MAX_SIDE

        /** The most a QR's text may hold, as UTF-8. */
        const val MAX_TEXT_BYTES = QrReply.MAX_TEXT_BYTES

        private const val INITIAL_BUFFER = 256 * 1024

        /** The side of a finder pattern, in modules. */
        private const val FINDER_MODULES = 7

        private val HINTS: Map<DecodeHintType, Any> =
            mapOf(
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            )
    }
}
