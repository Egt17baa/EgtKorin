// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.SecureRandom

/** The installed generation of lists: its manifest's `generated_at` and one file per kind. */
data class ActiveLists(
    val generatedAtUnix: Long,
    /** Kind (`ads`, `trackers`, `phishing`, `malware`, `hashes`) to its verified file. */
    val files: Map<String, File>,
)

/** Called after a new generation of lists has been installed (Task 9 reloads the filter). */
fun interface OnListsChanged {
    fun onListsChanged(active: ActiveLists)
}

/**
 * Generations of verified lists on disk. A generation is a directory that is never modified once
 * committed; a pointer file names the active one and is the only thing that changes when switching.
 * Callers serialise all writes (one [ListsUpdater] per process does).
 */
interface ListsStore {
    /** The active generation, or null before any has been committed (or if its files are gone). */
    fun active(): ActiveLists?

    /**
     * A new, empty staging directory in the store (no-backup storage). Clears leftovers of interrupted
     * runs and every generation but the active one: this is the only place an old generation is deleted.
     */
    fun stageDir(): File

    /**
     * Makes the fully verified [stage] the active generation. [stage] holds `manifest.json`,
     * `manifest.sig` and one list per kind named `<kind>-<16 hex>.kfl` (`.khs` for `hashes`), nothing
     * else. Everything is flushed to disk before the pointer is replaced (atomic rename + fsync), so a
     * crash at any point leaves either the old or the new generation active. The previous generation
     * is kept on disk until the next [stageDir] (the next update run), so whoever still reads the old
     * [ActiveLists] files (Task 9's filter, until it reloads) never sees them vanish mid-switch. Throws
     * [IOException] (the previous generation then stays active).
     */
    fun commit(
        stage: File,
        generatedAtUnix: Long,
    )

    /**
     * `generated_at` recorded by the last [commit] (the anti-rollback floor), or null if nothing was ever
     * committed. Read from the pointer, so it stays even if the generation's files were lost ([active] is
     * then null and the same generation may be installed again, never an older one).
     */
    fun installedGeneratedAtUnix(): Long?
}

/** The list file names the store accepts, as `korin manifest check` enforces before signing. */
internal object ListFileNames {
    private val LIST = Regex("^(ads|trackers|phishing|malware|hashes)-[0-9a-f]{16}\\.(kfl|khs)$")
    const val MANIFEST = "manifest.json"
    const val SIGNATURE = "manifest.sig"
    private const val PREFIX_HEX = 16

    /** The kind of list file [name], or null if [name] is not a list file name. */
    fun kindOf(name: String): String? {
        val m = LIST.matchEntire(name) ?: return null
        val kind = m.groupValues[1]
        val ext = m.groupValues[2]
        return kind.takeIf { (it == "hashes") == (ext == "khs") }
    }

    /** The only name a list of [kind] with content hash [sha256Hex] may have. */
    fun expected(
        kind: String,
        sha256Hex: String,
    ): String = "$kind-${sha256Hex.take(PREFIX_HEX)}.${if (kind == "hashes") "khs" else "kfl"}"
}

/**
 * [ListsStore] in [root] (the app passes `noBackupFilesDir/lists`, so nothing here is ever backed up
 * or transferred: CRY-003). Layout: `gen-<random>/` generations, `stage-<random>/` staging
 * directories and the pointer file `active`.
 */
class FileListsStore(
    private val root: File,
) : ListsStore {
    private val random = SecureRandom()

    override fun active(): ActiveLists? {
        val pointer = readPointer() ?: return null
        val dir = File(root, pointer.generation)
        // decode() admits only list names with a kind, so orEmpty() never applies.
        val files = pointer.lists.associateBy({ ListFileNames.kindOf(it).orEmpty() }, { File(dir, it) })
        return if (files.values.all { it.isFile }) ActiveLists(pointer.generatedAtUnix, files) else null
    }

    override fun installedGeneratedAtUnix(): Long? = readPointer()?.generatedAtUnix

    @Synchronized
    override fun stageDir(): File {
        if (!root.isDirectory && !root.mkdirs()) fail("cannot create the lists directory")
        val keep = readPointer()?.generation
        root.listFiles()?.forEach {
            val stale = it.name.startsWith(STAGE_PREFIX) || (it.name.startsWith(GEN_PREFIX) && it.name != keep)
            if (stale) it.deleteRecursively()
        }
        val stage = File(root, STAGE_PREFIX + token())
        if (!stage.mkdir()) fail("cannot create a staging directory")
        return stage
    }

    @Synchronized
    override fun commit(
        stage: File,
        generatedAtUnix: Long,
    ) {
        val names = checkedStage(stage)
        val lists = names.filter { it != ListFileNames.MANIFEST && it != ListFileNames.SIGNATURE }
        names.forEach { syncFile(File(stage, it)) }
        val generation = File(root, GEN_PREFIX + token())
        move(stage, generation)
        syncDir(generation)
        syncDir(root)
        writePointer(Pointer(generation.name, generatedAtUnix, lists))
    }

    /** The names in [stage], which must be one of ours and hold exactly what [commit] documents. */
    private fun checkedStage(stage: File): List<String> {
        val ours = stage.parentFile?.canonicalFile == root.canonicalFile && stage.name.startsWith(STAGE_PREFIX)
        if (!ours) fail("not a staging directory of this store")
        val names = stage.list()?.sorted() ?: fail("cannot list the staging directory")
        val kinds =
            names
                .filter { it != ListFileNames.MANIFEST && it != ListFileNames.SIGNATURE }
                .map { ListFileNames.kindOf(it) ?: fail("unexpected file in stage: $it") }
        if (kinds.toSet().size != kinds.size) fail("two lists of the same kind in stage")
        if (ListFileNames.MANIFEST !in names || ListFileNames.SIGNATURE !in names) fail("stage without manifest")
        return names
    }

    private fun token(): String {
        val bytes = ByteArray(TOKEN_BYTES)
        random.nextBytes(bytes)
        return bytes.toHexString()
    }

    /** Replaces the pointer: temporary file, fsync, atomic rename, fsync of the directory. */
    private fun writePointer(pointer: Pointer) {
        val tmp = File(root, POINTER_TMP)
        FileOutputStream(tmp).use { out ->
            out.write(pointer.encode().toByteArray(Charsets.US_ASCII))
            out.fd.sync()
        }
        move(tmp, File(root, POINTER))
        syncDir(root)
    }

    private fun readPointer(): Pointer? {
        val bytes =
            try {
                File(root, POINTER).inputStream().use { readBounded(it, MAX_POINTER_BYTES) }
            } catch (_: IOException) {
                null // missing (nothing installed yet), unreadable or too long: no valid pointer
            }
        return bytes?.let { Pointer.decode(it.toString(Charsets.US_ASCII)) }
    }

    private data class Pointer(
        val generation: String,
        val generatedAtUnix: Long,
        val lists: List<String>,
    ) {
        fun encode(): String =
            buildString {
                append(MAGIC).append('\n')
                append("generation=").append(generation).append('\n')
                append("generated_at=").append(generatedAtUnix).append('\n')
                lists.forEach { append("list=").append(it).append('\n') }
            }

        companion object {
            private val GENERATION = Regex("^$GEN_PREFIX[0-9a-f]{${TOKEN_BYTES * 2}}$")

            private val KEYS = setOf("generation", "generated_at", "list")

            /** Strict: anything unexpected means "no valid pointer". */
            fun decode(text: String): Pointer? {
                val lines = text.split('\n').dropLastWhile { it.isEmpty() }
                val fields = lines.drop(1).map { it.substringBefore('=', "") to it.substringAfter('=', "") }
                val generation = fields.singleOrNull { it.first == "generation" }?.second
                val generatedAt = fields.singleOrNull { it.first == "generated_at" }?.second?.toLongOrNull()
                val lists = fields.filter { it.first == "list" }.map { it.second }
                val kinds = lists.map(ListFileNames::kindOf)
                val valid =
                    lines.firstOrNull() == MAGIC &&
                        fields.all { it.first in KEYS } &&
                        null !in kinds &&
                        kinds.toSet().size == kinds.size &&
                        GENERATION.matches(generation.orEmpty())
                return if (valid && generation != null && generatedAt != null) {
                    Pointer(generation, generatedAt, lists)
                } else {
                    null
                }
            }
        }
    }

    private companion object {
        const val GEN_PREFIX = "gen-"
        const val STAGE_PREFIX = "stage-"
        const val POINTER = "active"
        const val POINTER_TMP = "active.tmp"
        const val MAGIC = "egtkorin-lists 1"
        const val TOKEN_BYTES = 8
        const val MAX_POINTER_BYTES = 4096

        fun fail(message: String): Nothing = throw IOException(message)

        fun move(
            from: File,
            to: File,
        ) {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }

        fun syncFile(file: File) {
            FileChannel.open(file.toPath(), StandardOpenOption.WRITE).use { it.force(true) }
        }

        /** Best effort: not every file system lets a directory be opened for fsync. */
        fun syncDir(dir: File) {
            try {
                FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
            } catch (_: IOException) {
                // The rename itself is atomic; only its durability across a power cut depends on this.
            }
        }
    }
}
