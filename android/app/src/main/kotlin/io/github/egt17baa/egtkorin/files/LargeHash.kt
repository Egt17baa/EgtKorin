// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * The SHA-256 of a file of any size, read here in parts so that it can be left at any of them: the engine's own call
 * (`nativeHashLargeFd`) cannot be stopped once begun. As there, all of its bytes or no hash.
 */
internal object LargeHash {
    private const val PART_BYTES = 1024 * 1024
    private const val NANOS_PER_MS = 1_000_000L

    /** [sha256] in lowercase hex of [size] bytes; null: [budgetMs] passed before its end. */
    class Read(
        val sha256: String,
        val size: Long,
    )

    /**
     * Reads the regular file of [fd] from its start to its end, without moving its offset nor closing it. [alive] is
     * called before each part, and stops it by throwing. Any other file, as any read that fails, is an [IOException].
     */
    fun of(
        fd: FileDescriptor,
        budgetMs: Long,
        nanos: () -> Long = System::nanoTime,
        alive: () -> Unit,
    ): Read? {
        val digest = MessageDigest.getInstance("SHA-256")
        // Neither is closed: the descriptor is the caller's.
        val channel = FileInputStream(fd).channel
        val part = ByteBuffer.allocate(PART_BYTES)
        val start = nanos()
        var at = 0L
        while (true) {
            alive()
            if (nanos() - start >= budgetMs * NANOS_PER_MS) return null
            part.clear()
            val n = channel.read(part, at)
            if (n < 0) break
            at += n
            digest.update(part.array(), 0, n)
        }
        return Read(digest.digest().joinToString("") { "%02x".format(it) }, at)
    }
}
