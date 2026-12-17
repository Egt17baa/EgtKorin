// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.PrimaryKey

/**
 * The SHA-256 of every entry of one container, as its last complete analysis reported them (version 6, decisions-7
 * §6.3, route S): a new hash list can be matched against them without reading the file again. One row per
 * [FileScanResultEntity] ([path], the same key), never loaded with the result rows.
 *
 * - Bound to the content: [sha256] is the container's own hash, the row's at the time of storing. It is read back only
 *   while the result row still has that hash ([FileEntryHashesDao.hashesOf]).
 * - Same lifetime as the row: the foreign key deletes it when the row is deleted, and when the row is written again
 *   (`FileScanDao.upsert` replaces the row), so a list never outlives the analysis that produced it. An update of
 *   the row in place (`setHashesListAt`, `setAlerted`) keeps it.
 * - Stored only for a complete list ([FileEntryHashesDao.storeComplete]) and at most [EntryHashes.MAX_HASHES] hashes
 *   (about 94 KB).
 *
 * [hashes]: the distinct entry hashes, 32 bytes each, sorted (unsigned bytes) and concatenated; [entryCount] how many.
 */
@Entity(
    tableName = "file_entry_hashes",
    foreignKeys = [
        ForeignKey(
            entity = FileScanResultEntity::class,
            parentColumns = ["path"],
            childColumns = ["path"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
)
class FileEntryHashesEntity(
    @PrimaryKey val path: String,
    val sha256: String,
    val entryCount: Int,
    val hashes: ByteArray,
)

/** How many containers have their entry hashes stored, and the bytes of those hashes (F7 measures the second). */
data class EntryHashesUsage(
    val containers: Int,
    val bytes: Long,
)

/** The packed form of [FileEntryHashesEntity.hashes]. */
object EntryHashes {
    /** Bytes of one SHA-256. */
    const val HASH_BYTES = 32

    /**
     * The most hashes one container may store: 3 000, 96 000 bytes. The analyzer's reply holds about 2 900 distinct
     * entry hashes (decisions-7 §6.3 and §6.5, «about 93 KB for the largest archive»); a longer list is not stored, so
     * that container waits for a read, as without this table.
     */
    const val MAX_HASHES = 3_000

    private const val HEX_CHARS = HASH_BYTES * 2
    private const val HEX_RADIX = 16
    private const val NIBBLE_BITS = 4

    /**
     * [hexHashes] (64 hex digits each, either case) as the packed, sorted, distinct bytes; null if one is not a
     * SHA-256 in hex or there are more than [MAX_HASHES] distinct ones.
     */
    fun pack(hexHashes: Collection<String>): ByteArray? {
        if (!hexHashes.all(::isHash)) return null
        val distinct = hexHashes.map(::decode).sortedWith(::compareUnsigned).distinctBy { it.asList() }
        return if (distinct.size > MAX_HASHES) {
            null
        } else {
            ByteArray(distinct.size * HASH_BYTES).also { out ->
                distinct.forEachIndexed { i, h -> h.copyInto(out, i * HASH_BYTES) }
            }
        }
    }

    /** [packed] as its hashes, in order; null if it is not whole hashes or holds more than [MAX_HASHES]. */
    fun unpack(packed: ByteArray): List<ByteArray>? {
        if (packed.size % HASH_BYTES != 0 || packed.size / HASH_BYTES > MAX_HASHES) return null
        return List(packed.size / HASH_BYTES) { i -> packed.copyOfRange(i * HASH_BYTES, (i + 1) * HASH_BYTES) }
    }

    /** 64 ASCII hex digits (a digit of another script, which [Character.digit] would take, is not one). */
    private fun isHash(hex: String): Boolean = hex.length == HEX_CHARS && hex.all(::isAsciiHex)

    private fun isAsciiHex(c: Char): Boolean = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

    private fun decode(hex: String): ByteArray =
        ByteArray(HASH_BYTES) { i ->
            val hi = Character.digit(hex[2 * i], HEX_RADIX)
            val lo = Character.digit(hex[2 * i + 1], HEX_RADIX)
            ((hi shl NIBBLE_BITS) or lo).toByte()
        }

    private fun compareUnsigned(
        a: ByteArray,
        b: ByteArray,
    ): Int {
        for (i in a.indices) {
            val c = a[i].toUByte().compareTo(b[i].toUByte())
            if (c != 0) return c
        }
        return 0
    }
}
