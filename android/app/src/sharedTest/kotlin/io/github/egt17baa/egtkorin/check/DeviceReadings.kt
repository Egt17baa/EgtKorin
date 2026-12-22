// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.sqrt

/*
 * How the link checker's emulator tests (Plan 5c Task 24) read what the device says. Pure, so that `DeviceReadingsTest`
 * proves on the JVM that each reading can give the bad answer too.
 */

/** What a recents thumbnail shows: [shows] a text, or null when it could not be told ([detail] says why). */
internal class ThumbnailLook(
    val shows: Boolean?,
    val detail: String,
) {
    override fun toString() = "shows_text=${shows?.let { if (it) "yes" else "no" } ?: "unread"} $detail"

    /** This look, if the [control] of the same run did show its text; otherwise nothing can be said: unread. */
    fun judgedBy(control: ThumbnailLook): ThumbnailLook {
        val readable = control.shows == true
        return if (readable) this else ThumbnailLook(null, "why=control ($this)")
    }
}

/** Whether a picture of a text is in another one, by the brightness of their pixels (0 to 255, one for one). */
internal object SamePicture {
    /** A text in black on white has a range of brightness of nearly 255; one under a dialog's shade, about half. */
    private const val MIN_RANGE = 40
    private const val MIN_CORRELATION = 0.5

    /** Whether [reference] has anything drawn in it: without that, no other picture can be compared with it. */
    fun hasContent(reference: IntArray): Boolean = range(reference) >= MIN_RANGE

    /** Whether [seen] shows what [reference] does, as bright or shaded: their pixels rise and fall together. */
    fun shows(
        reference: IntArray,
        seen: IntArray,
    ): Boolean {
        require(reference.size == seen.size) { "pictures of ${reference.size} and ${seen.size} pixels" }
        return hasContent(reference) && range(seen) >= MIN_RANGE && correlation(reference, seen) >= MIN_CORRELATION
    }

    private fun range(pixels: IntArray): Int = if (pixels.isEmpty()) 0 else pixels.max() - pixels.min()

    private fun correlation(
        a: IntArray,
        b: IntArray,
    ): Double {
        val meanA = a.average()
        val meanB = b.average()
        var both = 0.0
        var onlyA = 0.0
        var onlyB = 0.0
        for (i in a.indices) {
            val x = a[i] - meanA
            val y = b[i] - meanB
            both += x * y
            onlyA += x * x
            onlyB += y * y
        }
        return both / sqrt(onlyA * onlyB)
    }
}

/** Android's record of the names it was asked for (`dumpsys dnsresolver`, «DNS query log»: names masked, uid whole). */
internal object DnsQueryLog {
    /** The lines of [uid] in [dump]. Each carries its time and its pid, so two lookups are two lines. */
    fun linesOf(
        uid: Int,
        dump: String,
    ): Set<String> {
        val mine = Regex("\\buid=$uid\\b")
        return dump
            .lineSequence()
            .map(String::trim)
            .filter { "hostname=" in it && mine.containsMatchIn(it) }
            .toSet()
    }

    /** What [after] has and [before] had not. The log is bounded: lines that expired meanwhile do not count. */
    fun added(
        before: Set<String>,
        after: Set<String>,
    ): Set<String> = after - before
}

/** Which of a process's mappings are the code of one library, loaded from a file of its own or from inside the APK. */
internal object LibraryMappings {
    private const val TAIL = 65_557L
    private const val END_BYTES = 22
    private const val END_SIGNATURE = 0x06054b50
    private const val END_COUNT = 10
    private const val END_START = 16
    private const val ENTRY_BYTES = 46
    private const val ENTRY_SIZE = 20
    private const val ENTRY_NAME = 28
    private const val ENTRY_EXTRA = 30
    private const val ENTRY_COMMENT = 32
    private const val ENTRY_LOCAL = 42
    private const val LOCAL_BYTES = 30
    private const val LOCAL_NAME = 26
    private const val LOCAL_EXTRA = 28
    private const val SHORT = 0xFFFF
    private const val INT = 0xFFFFFFFFL
    private const val COLUMNS = 6
    private const val HEX = 16

    /** Where in the archive [apk] the bytes of each `lib/<abi>/[library]` are. */
    fun placesIn(
        apk: RandomAccessFile,
        library: String,
    ): List<LongRange> {
        val tail = apk.read(maxOf(0, apk.length() - TAIL), minOf(TAIL, apk.length()).toInt())
        val end = (tail.limit() - END_BYTES downTo 0).first { tail.getInt(it) == END_SIGNATURE }
        var at = tail.getInt(end + END_START).toLong() and INT
        val places = mutableListOf<LongRange>()
        repeat(tail.short(end + END_COUNT)) {
            val entry = apk.read(at, ENTRY_BYTES)
            val length = entry.short(ENTRY_NAME)
            val name = String(apk.read(at + ENTRY_BYTES, length).array(), Charsets.UTF_8)
            if (name.startsWith("lib/") && name.endsWith("/$library")) {
                val local = entry.getInt(ENTRY_LOCAL).toLong() and INT
                val header = apk.read(local, LOCAL_BYTES)
                val start = local + LOCAL_BYTES + header.short(LOCAL_NAME) + header.short(LOCAL_EXTRA)
                places += start until start + (entry.getInt(ENTRY_SIZE).toLong() and INT)
            }
            at += ENTRY_BYTES + length + entry.short(ENTRY_EXTRA) + entry.short(ENTRY_COMMENT)
        }
        return places
    }

    /** The lines of [maps] (`/proc/<pid>/maps`) that are executable code of [library], in the APK at [places]. */
    fun codeOf(
        library: String,
        places: List<LongRange>,
        maps: String,
    ): List<String> =
        maps.lines().filter { line ->
            val columns = line.trim().split(Regex("\\s+"), COLUMNS)
            columns.size == COLUMNS && 'x' in columns[1] && isOf(library, places, columns)
        }

    private fun isOf(
        library: String,
        places: List<LongRange>,
        columns: List<String>,
    ): Boolean {
        val path = columns.last()
        val offset = columns[2].toLong(HEX)
        return library in path || (path.endsWith("/base.apk") && places.any { offset in it })
    }

    private fun RandomAccessFile.read(
        from: Long,
        count: Int,
    ): ByteBuffer {
        val bytes = ByteArray(count)
        seek(from)
        readFully(bytes)
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    }

    private fun ByteBuffer.short(at: Int): Int = getShort(at).toInt() and SHORT
}
