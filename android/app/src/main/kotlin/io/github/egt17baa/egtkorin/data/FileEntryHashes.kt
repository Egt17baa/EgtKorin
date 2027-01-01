// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.PrimaryKey

/**
 * The SHA-256 of every entry of one container, as its last complete analysis reported them (version 6,
 * route S): a new hash list can be matched against them without reading the file again. One row per
 * [FileScanResultEntity] ([path], the same key), never loaded with the result rows.
 *
 * - Bound to the content: [sha256] is the container's own hash, the row's at the time of storing. It is read back only
 *   while the result row still has that hash ([FileEntryHashesDao.hashesOf]).
 * - Same lifetime as the row: the foreign key deletes it when the row is deleted, and when the row is written again
 *   (`FileScanDao.upsert` replaces the row), so a list never outlives the analysis that produced it. An update of
 *   the row in place (`setHashesListAt`, `setAlerted`) keeps it.
 * - Stored only for a complete list ([FileEntryHashesDao.storeComplete]) and at most [EntryHashes.MAX_HASHES] hashes
 *   (about 94 KB). A file read in pages keeps the ones it has read, its row being partial or not, at most
 *   [EntryHashes.MAX_LARGE_HASHES] (320 KB).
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

/**
 * The first issue of a **declared limit** (amended ruling m6): the file's whole hash was computed
 * and compared, and the only thing not done is what the spec's «No objetivos» says the product never does: open this
 * format.
 */
const val HASH_ONLY_FORMAT = "hash_only_format"

/**
 * The issue of a **read of 0 bytes** (Rule A, the floor): through the mount EgtKorin cannot tell an
 * empty file from one Android hands over empty although it has content, so an empty read is a record of what
 * was read, never a result about the file. A declared limit: it does not hold the module and raises no alert; it
 * backs no positive. Alone on a row it is shown as «Leído vacío», counted apart and last, never among the failures
 * nor as «Análisis parcial» ([FileLimits.readEmpty]).
 */
const val READ_EMPTY = "read_empty"

/** [HASH_ONLY_FORMAT] of a photo, a video, sound or a font too large to be read at once: the same declared limit. */
const val LARGE_MEDIA_HASH_ONLY = "large_media_hash_only"

/** A large file whose own hash was compared, and that waits for its turn to be read inside, in pages. */
const val LARGE_WAITING = "large_waiting"

/** A file of over 4 GiB that waits for its turn even to be hashed: it was compared with nothing yet. */
const val LARGE_NOT_COMPARED = "large_not_compared"

/** The classes of «not fully read» of a stored row. */
object FileLimits {
    private val HASH_ONLY = setOf(HASH_ONLY_FORMAT, LARGE_MEDIA_HASH_ONLY)

    /** The declared limits: every other code, a code this app does not know included, is a failure. */
    private val DECLARED = HASH_ONLY + READ_EMPTY

    /** What a large file waits for. */
    val WAITING = setOf(LARGE_WAITING, LARGE_NOT_COMPARED)

    /**
     * Whether the file of [row] waits for its turn to be read in pages: its analysis goes on later. One already known
     * as malware waits for nothing.
     */
    fun waits(row: FileScanResultEntity): Boolean =
        row.verdict != FileVerdict.KNOWN_MALWARE && row.status == FileStatus.PARTIAL && row.issues.any { it in WAITING }

    /**
     * Whether [issues] is declared limits and nothing else: not empty, and every code is [HASH_ONLY_FORMAT],
     * [LARGE_MEDIA_HASH_ONLY] or [READ_EMPTY]. Such a row does not hold the module (a format only hashed is listed as
     * «Análisis parcial», a read of 0 bytes as «Leído vacío»: [readEmpty]). Any other code, a code this app does not
     * know included, is a failure.
     */
    fun declaredOnly(issues: List<String>): Boolean = issues.isNotEmpty() && issues.all { it in DECLARED }

    /**
     * Whether [issues] says the file's whole content was hashed and compared and only its format was not opened: not
     * empty, and every code is one of [HASH_ONLY]. Narrower than [declaredOnly]: a read of 0 bytes ([READ_EMPTY]) is
     * a declared limit, but it says nothing about the file.
     */
    fun comparedWhole(issues: List<String>): Boolean = issues.isNotEmpty() && issues.all { it in HASH_ONLY }

    /**
     * Whether [row] is a read of 0 bytes and nothing else: no match, not complete, and
     * [READ_EMPTY] its only issue. With any other code beside it the row is a failure, not a file read empty.
     */
    fun readEmpty(row: FileScanResultEntity): Boolean = readEmpty(row.verdict, row.status, row.issues)

    /** [readEmpty] of a decision not stored (a picked or shared file). */
    fun readEmpty(
        verdict: FileVerdict,
        status: FileStatus,
        issues: List<String>,
    ): Boolean =
        verdict == FileVerdict.NO_MATCH && status != FileStatus.COMPLETE &&
            issues.isNotEmpty() && issues.all { it == READ_EMPTY }

    /**
     * Whether [row] would back a positive: no match, and an analysis complete or cut only by a
     * format never opened ([comparedWhole]). Such a row backs it only at the current analyzer version; a failure row
     * never does, and neither does a read of 0 bytes ([READ_EMPTY]): nothing unknown backs a positive.
     */
    fun backsPositive(row: FileScanResultEntity): Boolean =
        row.verdict == FileVerdict.NO_MATCH && (row.status == FileStatus.COMPLETE || comparedWhole(row.issues))

    /**
     * Whether [row] knows no more than a read of 0 bytes and holds nothing, so such a read may always write over it
     * (Rule B): a no-match, complete or cut by declared limits alone. For any other row the
     * queue decides (`FileScanRules.yieldsToEmptyRead`): bad news never yields, the rest in three named cases.
     */
    fun yieldsToEmptyRead(row: FileScanResultEntity): Boolean =
        row.verdict == FileVerdict.NO_MATCH && (row.status == FileStatus.COMPLETE || declaredOnly(row.issues))
}

/** The packed form of [FileEntryHashesEntity.hashes]. */
@Suppress("TooManyFunctions") // What may be stored, and its packed form.
object EntryHashes {
    /** Bytes of one SHA-256. */
    const val HASH_BYTES = 32

    /**
     * The most hashes one container may store: 3 000, 96 000 bytes. The analyzer's reply holds about 2 900 distinct
     * entry hashes («about 93 KB for the largest archive»); a longer list is not stored, so
     * that container waits for a read, as without this table.
     */
    const val MAX_HASHES = 3_000

    /** The most hashes of a file over [LARGE_FILE_BYTES]: every entry that the analyzer reads of one, 320 000 bytes. */
    const val MAX_LARGE_HASHES = 10_000

    /** A file over this size (256 MiB) is read in pages. */
    const val LARGE_FILE_BYTES = 256L * 1024 * 1024

    private const val HEX_CHARS = HASH_BYTES * 2
    private const val HEX_RADIX = 16
    private const val NIBBLE_BITS = 4

    /**
     * [hexHashes] (64 hex digits each, either case) as the packed, sorted, distinct bytes; null if one is not a
     * SHA-256 in hex or there are more than [most] distinct ones.
     */
    fun pack(
        hexHashes: Collection<String>,
        most: Int = MAX_HASHES,
    ): ByteArray? {
        if (!hexHashes.all(::isHash)) return null
        val distinct = hexHashes.map(::decode).sortedWith(::compareUnsigned).distinctBy { it.asList() }
        return if (distinct.size > most) {
            null
        } else {
            ByteArray(distinct.size * HASH_BYTES).also { out ->
                distinct.forEachIndexed { i, h -> h.copyInto(out, i * HASH_BYTES) }
            }
        }
    }

    /** The most entry hashes that [row] may keep. */
    fun most(row: FileScanResultEntity): Int = if (isLarge(row)) MAX_LARGE_HASHES else MAX_HASHES

    /** Whether the file of [row] is one of those read in pages. */
    fun isLarge(row: FileScanResultEntity): Boolean = row.size > LARGE_FILE_BYTES

    /**
     * Whether [row] may keep entry hashes: all of them ([whole]), or, of a file read in pages, the ones it has read so
     * far. Those can only say that one of them is in a list, never that the file has nothing else: its row stays
     * partial.
     */
    fun storable(row: FileScanResultEntity): Boolean =
        whole(row) ||
            (isLarge(row) && row.sha256 != null && row.status in setOf(FileStatus.COMPLETE, FileStatus.PARTIAL))

    /**
     * Whether [row]'s analysis reported **every** entry, so its entry hashes say all of it (route S): a hash, and
     * either [FileStatus.COMPLETE] with no issue, or [FileStatus.PARTIAL] with a format never opened
     * alone ([FileLimits.comparedWhole]: an entry of a format only hashed is still hashed and listed). Anything else
     * (a cut walk, `result_limit`, a time or size limit, no list to match, a read of 0 bytes, an unknown code) is not.
     */
    fun whole(row: FileScanResultEntity): Boolean =
        row.sha256 != null &&
            when (row.status) {
                FileStatus.COMPLETE -> row.issues.isEmpty()
                FileStatus.PARTIAL -> FileLimits.comparedWhole(row.issues)
                FileStatus.FAILED, FileStatus.HASHED -> false
            }

    /** [hash] (32 bytes) as 64 lowercase hex digits, the form the engine matches. */
    fun hex(hash: ByteArray): String = hash.joinToString("") { "%02x".format(it.toInt() and BYTE_MASK) }

    private const val BYTE_MASK = 0xFF

    /** [packed] as its hashes, in order; null if it is not whole hashes or holds more than [MAX_LARGE_HASHES]. */
    fun unpack(packed: ByteArray): List<ByteArray>? {
        if (packed.size % HASH_BYTES != 0 || packed.size / HASH_BYTES > MAX_LARGE_HASHES) return null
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
