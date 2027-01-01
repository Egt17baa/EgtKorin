// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.File
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Random
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream

/**
 * The large ZIPs of [FileScanEndToEndTest], made on the device: what is a hole takes no disk, and nothing is held in
 * memory. The chain and the hostile one are those that the engine's own test of memory reads (`tests/alloc_caps.rs`).
 */
internal object LargeZips {
    const val MIB = 1024 * 1024
    const val ENTRIES = 10_000

    /** As many as the largest directory that is read may have, of the fewest bytes. */
    const val HOSTILE_RECORDS = 667_088

    /** The entry of [spread] that is not zeros: the last one of those that are read. */
    const val LAST = "e9999.bin"

    /** [total] bytes at most in [ENTRIES] stored entries of the same zeros, but the last: [last], called [LAST]. */
    fun spread(
        file: File,
        total: Long,
        last: ByteArray,
        locked: Boolean = false,
    ) {
        val each = (total - ENTRIES * RECORDS_BYTES - last.size - END_BYTES) / (ENTRIES - 1)
        val crc = crcOf { out -> copies(ByteArray(BLOCK), each, out) }
        RawZip(file).use { zip ->
            repeat(ENTRIES - 1) { zip.hole("e%04d.bin".format(it), each, crc) }
            zip.stored(LAST, last, locked)
        }
    }

    /** [total] bytes in entries of zeros, and at the end one that says [BOMB] bytes and takes a thousandth of them. */
    fun bomb(
        file: File,
        total: Long,
    ) {
        val each = total / (FEW - 1)
        val crc = crcOf { out -> copies(ByteArray(BLOCK), each, out) }
        val packed = File(file.path + ".z")
        val zeros = { out: OutputStream -> copies(ByteArray(BLOCK), BOMB, out) }
        try {
            packed.outputStream().use { out -> DeflaterOutputStream(out, Deflater(9, true), BLOCK).use(zeros) }
            RawZip(file).use { zip ->
                repeat(FEW - 1) { zip.hole("e%04d.bin".format(it), each, crc) }
                zip.deflated(LAST, packed, crcOf(zeros), BOMB)
            }
        } finally {
            packed.delete()
        }
    }

    /**
     * An archive of 64 MiB, in it one of 32 MiB, and in it an entry of 32 MiB; [wide]: with the directories of both as
     * large as they may be. [records]: how many empty ones the outer directory has besides.
     */
    fun chain(
        file: File,
        wide: Boolean,
        records: Int = 0,
    ) {
        val c = File(file.path + ".c")
        val middle = File(file.path + ".m")
        val top = File(file.path + ".t")
        try {
            val crc = crcOf(::deepest)
            val directory = if (wide) WIDE else 0
            c.outputStream().use { out -> DeflaterOutputStream(out, Deflater(1, true), BLOCK).use(::deepest) }
            val room = maxOf(0, directory - c.length().toInt())
            RawZip(middle).use { zip ->
                zip.deflated("c.bin", c, crc, DEEPEST.toLong())
                zip.filled("pad", WIDE - room - c.length())
                zip.widen(room, COMMENT)
            }
            RawZip(top).use { zip ->
                zip.stored("m.zip", middle)
                zip.filled("pad", HELD - directory - middle.length())
                zip.widen(directory, COMMENT)
            }
            RawZip(file).use { zip ->
                zip.stored("0.zip", top)
                zip.widen(records * SMALLEST + SMALLEST, 0)
            }
        } finally {
            listOf(c, middle, top).forEach { it.delete() }
        }
    }

    /** [DEEPEST] bytes that deflate well, but not so well that the engine takes them for a bomb. */
    private fun deepest(out: OutputStream) {
        val random = Random(1)
        val block = ByteArray(1024)
        val some = ByteArray(32)
        repeat(DEEPEST / block.size) {
            random.nextBytes(some)
            some.copyInto(block)
            out.write(block)
        }
    }

    private fun crcOf(write: (OutputStream) -> Unit): Long {
        val crc = CRC32()
        write(
            object : OutputStream() {
                override fun write(b: Int) = crc.update(b)

                override fun write(
                    b: ByteArray,
                    off: Int,
                    len: Int,
                ) = crc.update(b, off, len)
            },
        )
        return crc.value
    }

    private fun copies(
        block: ByteArray,
        total: Long,
        out: OutputStream,
    ) {
        var left = total
        while (left > 0) {
            val now = minOf(left, block.size.toLong()).toInt()
            out.write(block, 0, now)
            left -= now
        }
    }

    /** A ZIP written record by record; its directory waits in a file next to it. */
    private class RawZip(
        private val file: File,
    ) : Closeable {
        private val body = RandomAccessFile(file, "rw").also { it.setLength(0) }
        private val waiting = File(file.path + ".cd")
        private val directory = BufferedOutputStream(waiting.outputStream(), BLOCK)
        private var length = 0L
        private var records = 0L

        private val sink =
            object : OutputStream() {
                override fun write(b: Int) = body.write(b)

                override fun write(
                    b: ByteArray,
                    off: Int,
                    len: Int,
                ) = body.write(b, off, len)
            }

        fun hole(
            name: String,
            size: Long,
            crc: Long,
        ) = entry(name, crc, size, size) { body.seek(body.filePointer + size) }

        fun stored(
            name: String,
            bytes: ByteArray,
            locked: Boolean = false,
        ) {
            val size = bytes.size.toLong()
            entry(name, crcOf { it.write(bytes) }, size, size, flags = if (locked) 1 else 0) { body.write(bytes) }
        }

        fun stored(
            name: String,
            from: File,
        ) {
            val crc = crcOf { out -> from.inputStream().use { it.copyTo(out, BLOCK) } }
            entry(name, crc, from.length(), from.length()) { from.inputStream().use { it.copyTo(sink, BLOCK) } }
        }

        fun deflated(
            name: String,
            from: File,
            crc: Long,
            size: Long,
        ) = entry(name, crc, from.length(), size, method = 8) { from.inputStream().use { it.copyTo(sink, BLOCK) } }

        fun filled(
            name: String,
            size: Long,
        ) {
            val block = ByteArray(BLOCK) { 'x'.code.toByte() }
            entry(name, crcOf { copies(block, size, it) }, size, size) { copies(block, size, sink) }
        }

        /** Empty records up to [bytes] of directory, each with a name of its own and a comment of so many bytes. */
        fun widen(
            bytes: Int,
            comment: Int,
        ) {
            val noted = ByteArray(comment) { 'c'.code.toByte() }
            while (length + SMALLEST + comment <= bytes) {
                val n = records.toInt()
                val name = String(CharArray(4) { '0' + (n shr 6 * it and 0x3F) })
                record(name, 0, 0, 0, 0, 0, 0, noted)
            }
        }

        @Suppress("LongParameterList") // The fields of the format.
        private fun entry(
            name: String,
            crc: Long,
            packed: Long,
            size: Long,
            method: Int = 0,
            flags: Int = 0,
            data: () -> Unit,
        ) {
            val at = body.filePointer
            val head = little(LOCAL_BYTES).putInt(0x04034b50).putShort(20).putShort(flags.toShort())
            head.putShort(method.toShort()).putShort(0).putShort(DAY)
            listOf(crc, packed, size).forEach { head.putInt(it.toInt()) }
            head.putShort(name.length.toShort()).putShort(0)
            body.write(head.array())
            body.write(name.toByteArray())
            data()
            record(name, flags, method, crc, packed, size, at, ByteArray(0))
        }

        @Suppress("LongParameterList") // The fields of the format.
        private fun record(
            name: String,
            flags: Int,
            method: Int,
            crc: Long,
            packed: Long,
            size: Long,
            at: Long,
            comment: ByteArray,
        ) {
            val head =
                little(RECORD_BYTES)
                    .putInt(0x02014b50)
                    .putShort(20)
                    .putShort(20)
                    .putShort(flags.toShort())
            head.putShort(method.toShort()).putShort(0).putShort(DAY)
            listOf(crc, packed, size).forEach { head.putInt(it.toInt()) }
            listOf(name.length, 0, comment.size).forEach { head.putShort(it.toShort()) }
            head.putLong(0).putInt(at.toInt())
            directory.write(head.array())
            directory.write(name.toByteArray())
            directory.write(comment)
            length += RECORD_BYTES + name.length + comment.size
            records++
        }

        override fun close() {
            directory.close()
            body.use {
                val at = body.filePointer
                waiting.inputStream().use { it.copyTo(sink, BLOCK) }
                if (records > MANY) many(at, body.filePointer)
                val end = little(END).putInt(0x06054b50).putInt(0)
                repeat(2) { end.putShort(minOf(records, MANY + 1).toShort()) }
                end.putInt(if (records > MANY) -1 else length.toInt())
                end.putInt(if (records > MANY) -1 else at.toInt()).putShort(0)
                body.write(end.array())
            }
            waiting.delete()
        }

        /** The end of a ZIP of over 65 535 records. */
        private fun many(
            at: Long,
            here: Long,
        ) {
            val end =
                little(76)
                    .putInt(0x06064b50)
                    .putLong(44)
                    .putShort(45)
                    .putShort(45)
                    .putLong(0)
            listOf(records, records, length, at).forEach { end.putLong(it) }
            end
                .putInt(0x07064b50)
                .putInt(0)
                .putLong(here)
                .putInt(1)
            body.write(end.array())
        }

        private fun little(bytes: Int) = ByteBuffer.allocate(bytes).order(ByteOrder.LITTLE_ENDIAN)
    }

    private const val BLOCK = 64 * 1024
    private const val LOCAL_BYTES = 30
    private const val RECORD_BYTES = 46
    private const val END = 22
    private const val DAY: Short = 0x21
    private const val MANY = 65_534L

    /** A record with a name of four bytes. */
    private const val SMALLEST = RECORD_BYTES + 4

    /** Both records of an entry of [spread], and its name in each. */
    private const val RECORDS_BYTES = LOCAL_BYTES + RECORD_BYTES + 2L * LAST.length
    private const val END_BYTES = 4096L
    private const val DEEPEST = 32 * MIB - 4096
    private const val FEW = 100
    private const val BOMB = 64L * MIB
    private const val WIDE = 32 * MIB - 300_000
    private const val HELD = 64L * MIB - 400_000
    private const val COMMENT = 65_000
}
