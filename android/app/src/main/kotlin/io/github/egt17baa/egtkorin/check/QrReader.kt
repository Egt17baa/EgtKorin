// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.content.ContentResolver
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.analyzer.QrAnalyzer
import io.github.egt17baa.egtkorin.analyzer.QrCall
import io.github.egt17baa.egtkorin.analyzer.QrReply
import io.github.egt17baa.egtkorin.files.ForeignProviders
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** What reading the QR of an image gave (Plan 5c Task 21). Only [Text] carries data, and it is untrusted. */
sealed interface QrRead {
    /** One code, whose text ([payload], at most 4 096 bytes of UTF-8) goes to the engine like any other input. */
    data class Text(
        val payload: String,
    ) : QrRead

    /** No QR code in the image. */
    data object NoCode : QrRead

    /**
     * From 2 to 10 codes ([codes], in the order of their numbers) of an image of [width] x [height] pixels: the person
     * chooses which one is checked, never guessed. What they hold is not in its text form.
     */
    data class Choice(
        val width: Int,
        val height: Int,
        val codes: List<QrCode>,
    ) : QrRead

    /** More codes than can be offered, [count] different ones: never guessed which one is meant. */
    data class Several(
        val count: Int,
    ) : QrRead

    /** The image could not be read (or the analyzer's reply was not valid): «No se ha podido leer el QR». */
    data object Unreadable : QrRead

    /** The image is over 32 MiB, or the code's text over 4 096 bytes. */
    data object TooLarge : QrRead

    /** The analyzer did not finish within the budget. */
    data object TimedOut : QrRead

    /** The isolated analyzer could not be used; the image is **never** decoded in the app instead. */
    data object Unavailable : QrRead

    /** Waited [io.github.egt17baa.egtkorin.analyzer.QR_QUEUE_WAIT_MS] behind a file analysis. */
    data object Busy : QrRead

    /** The same, and it is looking inside a large file: it may take minutes. */
    data object BusyLarge : QrRead
}

/** Where a code is in its image: its centre ([x], [y]) and its [side], in pixels. */
data class QrPlace(
    val x: Int,
    val y: Int,
    val side: Int,
)

/** One code of a [QrRead.Choice]: its [text], untrusted and maybe secret (a wifi's password), and its [place]. */
data class QrCode(
    val text: String,
    val place: QrPlace,
) {
    /** Without the text: what a code holds is never written down. */
    override fun toString() = "QrCode($place)"
}

/** The budget of one QR read in `:analyzer` (C3: both passes inside it). */
const val QR_BUDGET_MS = 10_000L

/** The most another app's provider may take to open the image (its own threads, [ProviderGate]). */
const val QR_OPEN_BUDGET_MS = 10_000L

/**
 * From the tap to the result, at most (Plan 5c Task 21; review I-2): one deadline, which the open, the queue behind a
 * file analysis, the bind, the version check and the decoding with the client's margin are all paid out of.
 */
const val QR_READ_BOUND_MS = 40_000L

/**
 * Reads the QR of an image picked or shared by the user (Plan 5c Task 21; spec §5). The app only opens it, read-only,
 * and hands the descriptor to the isolated analyzer ([QrAnalyzer]), which decodes it; the app never decodes an image
 * itself, not even when the analyzer is unavailable.
 *
 * - Only `content://` with an authority, never one of this app's own providers ([isOwnProvider]: never read with
 *   EgtKorin's own rights for someone else).
 * - One deadline, [QR_READ_BOUND_MS] from when the read starts (the tap): everything below is paid out of it.
 * - The provider is opened on [ProviderGate]'s own threads within [QR_OPEN_BUDGET_MS] (and never past the deadline): a
 *   provider that never answers is abandoned, never waited for.
 * - The URI checks ask the package manager (a Binder call): on [Dispatchers.IO], never on the caller's thread.
 * - The analyzer's reply is untrusted: [QrReplyParser].
 */
class QrReader internal constructor(
    private val analyzer: QrAnalyzer,
    private val open: suspend (Uri, Long) -> ParcelFileDescriptor,
    private val isOwnProvider: (Uri) -> Boolean,
    private val nowMs: () -> Long = SystemClock::elapsedRealtime,
) {
    constructor(
        analyzer: QrAnalyzer,
        providers: ForeignProviders,
        gate: ProviderGate,
        isOwnProvider: (Uri) -> Boolean,
    ) : this(
        analyzer,
        { uri, timeoutMs ->
            gate.call(timeoutMs, discard = { pfd: ParcelFileDescriptor -> pfd.close() }) { signal ->
                providers.open(uri, signal)
            }
        },
        isOwnProvider,
    )

    /** The QR of the image at [uri]; never throws for what the provider, the image or the analyzer does. */
    suspend fun read(uri: Uri): QrRead {
        val deadline = nowMs() + QR_READ_BOUND_MS
        val remainingMs = { deadline - nowMs() }
        val readable = withContext(Dispatchers.IO) { readable(uri) }
        val fd = if (readable) opened(uri, minOf(QR_OPEN_BUDGET_MS, remainingMs())) else null
        val call = fd?.use { analyzer.decodeQr(it, QR_BUDGET_MS, remainingMs) } ?: return QrRead.Unreadable
        return when (call) {
            QrCall.Busy -> {
                QrRead.Busy
            }

            QrCall.BusyLarge -> {
                QrRead.BusyLarge
            }

            is QrCall.Done -> {
                when (val outcome = call.outcome) {
                    is AnalyzerOutcome.Reply -> QrReplyParser.parse(outcome.bytes)

                    AnalyzerOutcome.TimedOut -> QrRead.TimedOut

                    // The image killed the analyzer: it was not read.
                    AnalyzerOutcome.Died -> QrRead.Unreadable

                    AnalyzerOutcome.Unavailable -> QrRead.Unavailable
                }
            }
        }
    }

    /**
     * `content://` with an authority, no user id before it (`0@…`: the resolver strips it, so the authority would
     * match no own provider and still open one; review M-4), and not one of this app's own providers.
     */
    private fun readable(uri: Uri): Boolean {
        val authority = uri.authority
        val content =
            uri.scheme == ContentResolver.SCHEME_CONTENT &&
                !authority.isNullOrEmpty() &&
                uri.userInfo == null &&
                '@' !in authority
        val own = content && isOwnProvider(uri)
        if (own) safeLog("qr: refused, one of this app's own providers")
        return content && !own
    }

    /** The image opened read-only, or null (logged, never with the URI) if its provider failed or was too slow. */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then the image is not readable.
    private suspend fun opened(
        uri: Uri,
        timeoutMs: Long,
    ): ParcelFileDescriptor? =
        try {
            open(uri, timeoutMs)
        } catch (e: TimeoutCancellationException) {
            safeLog("qr: the provider did not open the image in time", e)
            null
        } catch (e: CancellationException) {
            throw e // The caller's own cancellation, never «unreadable».
        } catch (e: IOException) {
            safeLog("qr: the provider did not open the image", e)
            null
        } catch (e: RuntimeException) {
            safeLog("qr: the provider refused the image", e)
            null
        }
}

/**
 * Validates the analyzer's reply to `decodeQr` (see [QrReply]); it is untrusted. An unknown status, a length that
 * does not match its status, a count below 2, a text that is empty, over 4 096 bytes or not valid UTF-8 ⇒
 * [QrRead.Unreadable]. So is a choice of fewer than 2 or more than 10 codes, of an image with a side of 0 or over
 * 2 048, or with a code whose centre is outside it or whose side is 0 or longer than the image's shorter one.
 */
object QrReplyParser {
    fun parse(reply: ByteArray): QrRead {
        if (reply.isEmpty()) return QrRead.Unreadable
        val status = reply[0]
        return when (status) {
            QrReply.TEXT -> text(reply)
            QrReply.SEVERAL -> several(reply)
            QrReply.CHOICE -> choice(reply)
            else -> STATUS_ONLY[status]?.takeIf { reply.size == 1 } ?: QrRead.Unreadable
        }
    }

    /** The statuses that are the whole reply, one byte. */
    private val STATUS_ONLY: Map<Byte, QrRead> =
        mapOf(
            QrReply.NONE to QrRead.NoCode,
            QrReply.UNREADABLE to QrRead.Unreadable,
            QrReply.TOO_LARGE to QrRead.TooLarge,
            QrReply.TIMED_OUT to QrRead.TimedOut,
        )

    private fun several(reply: ByteArray): QrRead {
        val count = if (reply.size == 2) reply[1].toInt() and BYTE_MASK else 0
        return if (count >= 2) QrRead.Several(count) else QrRead.Unreadable
    }

    private fun text(reply: ByteArray): QrRead {
        val text = text(ByteBuffer.wrap(reply, 1, reply.size - 1))
        return if (text == null) QrRead.Unreadable else QrRead.Text(text)
    }

    /** What is left of [bytes] as a code's text; null if it is empty, too long or not valid UTF-8. */
    private fun text(bytes: ByteBuffer): String? {
        if (bytes.remaining() !in 1..QrReply.MAX_TEXT_BYTES) return null
        val decoder =
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(bytes).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    private fun choice(reply: ByteArray): QrRead {
        if (reply.size <= CHOICE_HEAD_BYTES) return QrRead.Unreadable
        val bytes = ByteBuffer.wrap(reply, 1, reply.size - 1)
        val count = bytes.get().toInt() and BYTE_MASK
        val width = number(bytes)
        val height = number(bytes)
        val sides = 1..QrReply.MAX_SIDE
        val fits = count in QrReply.MIN_CHOICE..QrReply.MAX_CHOICE && width in sides && height in sides
        val codes = if (fits) List(count) { code(bytes, width, height) }.filterNotNull() else emptyList()
        val whole = fits && codes.size == count && !bytes.hasRemaining()
        return if (whole) QrRead.Choice(width, height, codes) else QrRead.Unreadable
    }

    /** The next code of [bytes], of an image of [width] x [height]; null if it does not add up. */
    private fun code(
        bytes: ByteBuffer,
        width: Int,
        height: Int,
    ): QrCode? {
        if (bytes.remaining() < CODE_HEAD_BYTES) return null
        val place = QrPlace(x = number(bytes), y = number(bytes), side = number(bytes))
        val length = number(bytes)
        val inside = place.x < width && place.y < height && place.side in 1..minOf(width, height)
        val start = bytes.position()
        val fits = inside && length <= bytes.remaining()
        if (fits) bytes.position(start + length)
        val text = if (fits) text(ByteBuffer.wrap(bytes.array(), start, length)) else null
        return text?.let { QrCode(it, place) }
    }

    /** A number of two bytes, never negative. */
    private fun number(bytes: ByteBuffer): Int = bytes.short.toInt() and SHORT_MASK

    private const val BYTE_MASK = 0xFF
    private const val SHORT_MASK = 0xFFFF

    /** Of a choice, after the status: the count, the width and the height. */
    private const val CHOICE_HEAD_BYTES = 5

    /** Of each code, before its text: its centre, its side and the text's length. */
    private const val CODE_HEAD_BYTES = 8
}

/**
 * Whether a URI's authority is one of this app's own providers (declared in its manifest, enabled or not): such a URI
 * is never read for someone else. Fails closed: if Android cannot say, it counts as own. A Binder call: off the main
 * thread.
 */
@Suppress("TooGenericExceptionCaught") // Whatever the package manager throws, the answer is «own» (refused).
fun ownProviderCheck(context: Context): (Uri) -> Boolean {
    val packageManager = context.packageManager
    val own = context.packageName
    return { uri ->
        try {
            val flags = PackageManager.GET_PROVIDERS.toLong() or PackageManager.MATCH_DISABLED_COMPONENTS.toLong()
            val providers = packageManager.getPackageInfo(own, PackageManager.PackageInfoFlags.of(flags)).providers
            val authorities = providers.orEmpty().flatMap { it.authority.orEmpty().split(';') }
            uri.authority.orEmpty() in authorities
        } catch (e: PackageManager.NameNotFoundException) {
            safeLog("qr: own providers unknown", e)
            true
        } catch (e: RuntimeException) {
            safeLog("qr: own providers unknown", e)
            true
        }
    }
}
