// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The real engine, with its scan contexts counted: how many are open, the most there were at once and those it
 * refused. [onHashApp] and [onMatch] (told the list) run before those calls, to hold one while others come.
 */
internal class CountedScans : KorinNativeApi by KorinNative {
    private val live = mutableMapOf<Long, String?>()
    private val refusals = mutableListOf<String>()
    private var peak = 0

    @Volatile var onHashApp: () -> Unit = {}

    @Volatile var onMatch: (String?) -> Unit = {}

    val alive: Int get() = synchronized(live) { live.size }
    val most: Int get() = synchronized(live) { peak }
    val refused: List<String> get() = synchronized(live) { refusals.toList() }

    override fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long {
        val handle =
            try {
                KorinNative.nativeScanOpen(trackersJson, hashesPath)
            } catch (e: KorinException) {
                synchronized(live) { refusals += "${hashesPath?.let(::File)?.name}: ${e.message}" }
                throw e
            }
        synchronized(live) {
            live[handle] = hashesPath
            peak = maxOf(peak, live.size)
        }
        return handle
    }

    override fun nativeHashApp(
        scan: Long,
        paths: Array<String>,
        budgetMs: Long,
    ): String {
        onHashApp()
        return KorinNative.nativeHashApp(scan, paths, budgetMs)
    }

    override fun nativeMatchHashes(
        scan: Long,
        hashes: Array<ByteArray>,
    ): BooleanArray {
        onMatch(synchronized(live) { live[scan] })
        return KorinNative.nativeMatchHashes(scan, hashes)
    }

    /** Counted out before it is closed: one that opens in its place is never counted beside it. */
    override fun nativeScanClose(scan: Long) {
        synchronized(live) { live.remove(scan) }
        KorinNative.nativeScanClose(scan)
    }

    companion object {
        /** The contexts that the engine lets open at once in one process. */
        const val MAX = 4
        private const val HEADER = 12
        private const val SHA256_BYTES = 32

        /** How many contexts can be opened now: each one is opened, and all are closed again. */
        fun free(trackersJson: String): Int {
            val opened = mutableListOf<Long>()
            try {
                while (opened.size <= MAX) opened += KorinNative.nativeScanOpen(trackersJson, null)
            } catch (e: KorinException) {
                if ("too many scan contexts" !in e.message.orEmpty()) throw e
            } finally {
                opened.forEach(KorinNative::nativeScanClose)
            }
            return opened.size
        }

        /** Writes [hex] in [file] as a compiled list of hashes (KHS1, docs/formats.md): the kind of both lists. */
        fun writeList(
            file: File,
            vararg hex: String,
        ) {
            // The order of the hex text is that of the bytes without sign.
            val hashes = hex.distinct().sorted()
            val buffer = ByteBuffer.allocate(HEADER + SHA256_BYTES * hashes.size).order(ByteOrder.LITTLE_ENDIAN)
            buffer
                .put("KHS1".toByteArray(Charsets.US_ASCII))
                .putShort(1)
                .putShort(0)
                .putInt(hashes.size)
            hashes.forEach { buffer.put(it.hexToByteArray()) }
            file.writeBytes(buffer.array())
        }
    }
}
