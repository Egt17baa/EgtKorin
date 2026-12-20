// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.AppGraph
import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Director decisions-7 §38 item 1 (analysis of run 1ea358e, fact 1a): EICAR's hash in the app's own active `hashes`
 * list, for the tests whose oracle needs EgtKorin's queue to match it (T3 and the droppers), **from the test only**.
 *
 * The app's store ([AppGraph.listsStore]) gets a copy of its active generation in a new `gen-<token>` directory, with
 * the `hashes` list replaced by the same KHS1 hashes plus EICAR's, and its pointer is moved there with the same
 * `generated_at` and key fingerprint ([io.github.egt17baa.egtkorin.lists.ListsStore.repoint]); the file queue's engine
 * opens a new context when the list's path changes. Nothing in the product installs an unverified list: this lives in
 * the instrumentation APK only. [restore] puts the pointer back on the generation it was on (or, if an update run
 * removed it meanwhile, resets the store and installs the bundled snapshot again) and deletes the copy.
 */
class E2eEicarList(
    private val graph: AppGraph,
) {
    private var before: Before? = null
    private var installed: File? = null

    private data class Before(
        val generation: File,
        val generatedAtUnix: Long,
        val lists: List<String>,
        val keys: String,
    )

    /** Installs the list with EICAR; returns the count of hashes in it (the old ones and EICAR's). */
    fun install(eicarSha256: String): Int {
        runBlocking { graph.listsUpdater.installBundled() }
        val store = graph.listsStore
        val active = checkNotNull(store.active()) { "no active lists to add EICAR to" }
        val keys = checkNotNull(store.verifiedWithKeys()) { "the active lists carry no key fingerprint" }
        val oldDir =
            checkNotNull(
                active.files.values
                    .first()
                    .parentFile,
            )
        val root = checkNotNull(oldDir.parentFile)
        val old = Before(oldDir, active.generatedAtUnix, active.files.values.map { it.name }, keys)
        val gen = File(root, "gen-" + hex(ByteArray(TOKEN_BYTES).also { SecureRandom().nextBytes(it) }))
        check(gen.mkdir()) { "cannot create $gen" }
        installed = gen
        oldDir.listFiles().orEmpty().filter { it.isFile && it.name !in old.lists }.forEach {
            it.copyTo(File(gen, it.name))
        }
        val others =
            active.files
                .filterKeys { it != HASHES }
                .values
                .map { it.copyTo(File(gen, it.name)).name }
        val hashes =
            active.files[HASHES]
                ?.let(::readKhs1)
                .orEmpty()
                .toSortedSet()
        hashes += eicarSha256.lowercase()
        val bytes = khs1(hashes)
        val list = "$HASHES-${hex(MessageDigest.getInstance("SHA-256").digest(bytes)).take(PREFIX_HEX)}.khs"
        File(gen, list).writeBytes(bytes)
        before = old
        store.repoint(gen, old.generatedAtUnix, others + list, keys)
        val now = checkNotNull(store.active()?.files?.get(HASHES)) { "the list with EICAR is not active" }
        check(now.parentFile == gen) { "the store did not move to $gen" }
        return hashes.size
    }

    /** Back to the generation [install] found (or the bundled snapshot, if it is gone); the copy deleted. */
    fun restore() {
        val gen = installed ?: return
        val old = before
        installed = null
        before = null
        val store = graph.listsStore
        if (old != null && old.lists.all { File(old.generation, it).isFile }) {
            store.repoint(old.generation, old.generatedAtUnix, old.lists, old.keys)
        } else {
            store.reset()
            runBlocking { graph.listsUpdater.installBundled() }
        }
        gen.deleteRecursively()
    }

    private companion object {
        /** The kind of the hashes list (`HASHES_KIND`, read through `hashesFile`). */
        const val HASHES = "hashes"
        const val TOKEN_BYTES = 8
        const val PREFIX_HEX = 16
        const val KHS1_HEADER = 12
        const val SHA256_BYTES = 32
        const val HEX_RADIX = 16

        fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

        /** The hashes of a KHS1 list (docs/formats.md), as lowercase hex. */
        fun readKhs1(file: File): List<String> {
            val bytes = file.readBytes()
            val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            val magic = ByteArray(MAGIC.length).also { buffer.get(it) }
            check(String(magic, Charsets.US_ASCII) == MAGIC) { "not a KHS1 list: $file" }
            buffer.short
            buffer.short
            val count = buffer.int
            check(bytes.size == KHS1_HEADER + SHA256_BYTES * count) { "a KHS1 list of the wrong length: $file" }
            return (0 until count).map {
                hex(ByteArray(SHA256_BYTES).also { digest -> buffer.get(digest) })
            }
        }

        /** A KHS1 list of [hashes] (lowercase hex), strictly ascending (hex order is the bytes' unsigned order). */
        fun khs1(hashes: Set<String>): ByteArray {
            val sorted = hashes.sorted()
            val buffer = ByteBuffer.allocate(KHS1_HEADER + SHA256_BYTES * sorted.size).order(ByteOrder.LITTLE_ENDIAN)
            buffer
                .put(MAGIC.toByteArray(Charsets.US_ASCII))
                .putShort(1)
                .putShort(0)
                .putInt(sorted.size)
            sorted.forEach { h ->
                buffer.put(ByteArray(SHA256_BYTES) { i -> h.substring(2 * i, 2 * i + 2).toInt(HEX_RADIX).toByte() })
            }
            return buffer.array()
        }

        const val MAGIC = "KHS1"
    }
}
