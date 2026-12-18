// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.FileInputStream
import java.io.IOException

/**
 * Which offered files go first (audit D-1; review m6): those whose first bytes say they are a container or code that
 * can install or run (ZIP, which an APK is; ELF; DEX; a Windows executable; 7-Zip; RAR). The name promotes nothing:
 * anyone can name junk `.zip`. Only a hint for the order: every offered file is still scanned in full, and a flood of
 * real containers still shows as a delayed watch.
 */
object FilePriority {
    private val MAGICS: List<ByteArray> =
        listOf(
            byteArrayOf(0x50, 0x4b, 0x03, 0x04), // ZIP (APK, JAR)
            byteArrayOf(0x7f, 0x45, 0x4c, 0x46), // ELF
            byteArrayOf(0x64, 0x65, 0x78, 0x0a), // DEX
            byteArrayOf(0x4d, 0x5a), // MZ (Windows)
            byteArrayOf(0x37, 0x7a, 0xbc.toByte(), 0xaf.toByte()), // 7-Zip
            byteArrayOf(0x52, 0x61, 0x72, 0x21), // RAR
        )
    private const val SNIFF_BYTES = 4

    /** First bytes of a risky kind. A file that cannot be read is not urgent (its scan says why). It reads the file. */
    fun urgent(path: String): Boolean {
        val head = head(path) ?: return false
        return MAGICS.any { m -> head.size >= m.size && m.indices.all { head[it] == m[it] } }
    }

    /** The first [SNIFF_BYTES] bytes of [path] (fewer for a short file); null when it cannot be read. */
    private fun head(path: String): ByteArray? =
        try {
            // Decisions-7 §41.2 m-5 (R-106): an open by path is a lookup; traced before it is made (debug only).
            FileStamps.lookup("open", path)
            FileInputStream(path).use { input -> input.readNBytes(SNIFF_BYTES) }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
}

/**
 * The paths the watch offered, waiting for the queue (audit D-1): two lines, each in arrival order. An urgent path
 * ([urgent], [FilePriority.urgent]) goes before the bulk; each line has its own cap ([maxUrgent], [maxBulk]), so a
 * full bulk never refuses an urgent path, and a full urgent line hands a path to the bulk (review m6). A path already
 * waiting is taken again at once. What a pass did not reach goes back to the line it came from, without reading any
 * file ([putBack]). Not thread-safe: the queue guards it.
 */
class PendingPaths(
    private val maxBulk: Int = MAX_BULK,
    private val maxUrgent: Int = MAX_URGENT,
    private val urgent: (String) -> Boolean = FilePriority::urgent,
) {
    private val first = LinkedHashSet<String>()
    private val bulk = LinkedHashSet<String>()

    /** The urgent paths of the last [take], so [putBack] knows their line without reading them. */
    private val takenUrgent = HashSet<String>()

    val size: Int get() = first.size + bulk.size

    fun isEmpty(): Boolean = size == 0

    operator fun contains(path: String): Boolean = path in first || path in bulk

    /** Takes [path]; false when its line is full (the watch asks for a recovery scan instead). */
    fun add(path: String): Boolean = add(path, urgent(path))

    /** As [add], with its line already known ([isUrgent]: read before the caller's lock, it reads the file). */
    fun add(
        path: String,
        isUrgent: Boolean,
    ): Boolean =
        path in this ||
            (isUrgent && first.size < maxUrgent && first.add(path)) ||
            (bulk.size < maxBulk && bulk.add(path))

    /** At most [n] paths, urgent ones first, and no longer waiting. */
    fun take(n: Int): List<String> {
        val out = ArrayList<String>(n)
        takenUrgent.clear()
        for (line in listOf(first, bulk)) {
            val it = line.iterator()
            while (out.size < n && it.hasNext()) {
                val path = it.next()
                out += path
                if (line === first) takenUrgent += path
                it.remove()
            }
        }
        return out
    }

    /** Puts back what a pass did not reach, in front of its line. */
    fun putBack(paths: Collection<String>) {
        for (line in listOf(first, bulk)) {
            val back = paths.filter { p -> p !in this && (line === first) == (p in takenUrgent) }
            if (back.isNotEmpty()) {
                val rest = line.toList()
                line.clear()
                line += back
                line += rest
            }
        }
    }

    companion object {
        const val MAX_BULK = 10_000
        const val MAX_URGENT = 1_000
    }
}
