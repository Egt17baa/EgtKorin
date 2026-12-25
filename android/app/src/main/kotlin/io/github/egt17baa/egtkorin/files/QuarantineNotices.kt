// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.URLDecoder
import java.net.URLEncoder

/** What a notice says of a file; [mark] names it in the store's file. */
enum class NoticeKind(
    val mark: String,
) {
    /** A restore that did not end may have left a copy outside. */
    LEFT_BEHIND("left-behind"),

    /** A move that did not end left the file in its place, seen there. */
    STILL_IN_PLACE("still-in-place"),
}

/** A file of a notice: the [name] that the card says, and the [key] that tells it from another one, never shown. */
data class NoticeFile(
    val name: String,
    val key: String = "",
)

/** The notices of one kind: the [files], and how many [more] there are without their name. */
data class Told(
    val files: List<NoticeFile> = emptyList(),
    val more: Int = 0,
) {
    val names: List<String> get() = files.map { it.name }
    val count: Int get() = files.size + more
}

/** Every notice that the user has not closed. */
data class Notices(
    val leftBehind: Told = Told(),
    val stillInPlace: Told = Told(),
)

/**
 * The notices of the quarantine, kept in [file] until the user closes them: written whole and synced before the row
 * that they come from changes, so a process that dies never takes one with it. One per line: the kind, the file's name
 * and its key (its path, or its document's URI), which no card shows and which alone says whether two are the same: it
 * is kept once. Past [MAX_NAMED] only their number goes up.
 *
 * A damaged file never stops anything: what can be read is said, and a line of a known kind whose name cannot be read
 * is counted. One that is there and cannot be read at all says nothing, closing a card leaves it alone, and the next
 * notice starts it over, with one more that has no name for what it may have said: refusing it would leave the
 * quarantine's rows half way for ever.
 */
class QuarantineNotices(
    private val file: File,
    private val syncFolder: (File) -> Unit = ::syncFolderBestEffort,
) {
    /** The files, their name and key encoded, and the number of the others, by kind. */
    private class Kept(
        val files: MutableList<Pair<NoticeKind, NoticeFile>> = mutableListOf(),
        val more: MutableMap<NoticeKind, Int> = mutableMapOf(),
    ) {
        fun count(
            kind: NoticeKind,
            n: Int,
        ) {
            more[kind] = ((more[kind] ?: 0).toLong() + n).coerceIn(0, Int.MAX_VALUE.toLong()).toInt()
        }
    }

    /**
     * Keeps that [kind] is to be said of the file [name], unless it is already to be said of the one with this [key].
     * Throws if it could not be stored: then nothing changed.
     */
    @Synchronized
    fun tell(
        kind: NoticeKind,
        name: String,
        key: String,
    ) {
        val kept =
            try {
                load()
            } catch (e: IOException) {
                safeLog("quarantine: notices unreadable, started over", e)
                Kept().apply { count(NoticeKind.LEFT_BEHIND, 1) }
            }
        val file = NoticeFile(URLEncoder.encode(name, UTF_8), URLEncoder.encode(key, UTF_8))
        if (kept.files.any { (k, f) -> k == kind && f.key == file.key }) return
        if (kept.files.size < MAX_NAMED) kept.files += kind to file else kept.count(kind, 1)
        store(kept)
    }

    /** What is to be said now. It never throws. */
    @Synchronized
    fun read(): Notices {
        val kept =
            try {
                load()
            } catch (e: IOException) {
                safeLog("quarantine: notices unreadable", e)
                Kept()
            }

        // The key stays as it is stored: it is only compared, so a damaged one hides no name.
        fun told(kind: NoticeKind) =
            Told(
                kept.files.filter { it.first == kind }.map { (_, f) ->
                    f.copy(name = URLDecoder.decode(f.name, UTF_8))
                },
                kept.more[kind] ?: 0,
            )
        return Notices(told(NoticeKind.LEFT_BEHIND), told(NoticeKind.STILL_IN_PLACE))
    }

    /**
     * The user closed the card of [kind] that said [told]: only that goes. Throws if it could not be stored, or if what
     * is kept cannot be read: then nothing goes.
     */
    @Synchronized
    fun close(
        kind: NoticeKind,
        told: Told,
    ) {
        val kept = load()
        kept.files -= told.files.map { kind to it.copy(name = URLEncoder.encode(it.name, UTF_8)) }.toSet()
        kept.count(kind, -told.more)
        store(kept)
    }

    /** What [file] holds: nothing if there is none. Throws if it is there and cannot be read. */
    private fun load(): Kept {
        val kept = Kept()
        val lines = if (file.exists()) file.readLines(Charsets.UTF_8) else emptyList()
        for (line in lines) {
            val kind = NoticeKind.entries.firstOrNull { line.startsWith(it.mark) } ?: continue
            val rest = line.removePrefix(kind.mark)
            val more =
                rest
                    .takeIf { it.startsWith(MORE) }
                    ?.drop(1)
                    ?.toIntOrNull()
                    ?.takeIf { it > 0 }
            // Without a key: a line of the first form, which had only the name.
            val named =
                rest
                    .takeIf { it.startsWith(NAMED) }
                    ?.drop(1)
                    ?.let { NoticeFile(it.substringBefore(NAMED), it.substringAfter(NAMED, "")) }
                    ?.takeIf { decodes(it.name) }
            when {
                more != null -> kept.count(kind, more)
                named == null -> kept.count(kind, 1)
                kind to named !in kept.files -> kept.files += kind to named
            }
        }
        return kept
    }

    private fun decodes(name: String): Boolean =
        try {
            URLEncoder.encode(URLDecoder.decode(name, UTF_8), UTF_8) == name
        } catch (_: IllegalArgumentException) {
            false
        }

    private fun store(kept: Kept) {
        val more = kept.more.filterValues { it > 0 }
        if (kept.files.isEmpty() && more.isEmpty()) {
            if (!file.delete() && file.exists()) throw IOException("notices not deleted")
            file.parentFile?.let(syncFolder)
            return
        }
        val lines =
            kept.files.map { (kind, f) -> kind.mark + NAMED + f.name + if (f.key.isEmpty()) "" else NAMED + f.key } +
                more.map { (kind, n) -> kind.mark + MORE + n }
        writeDurably(file, lines.joinToString("\n", postfix = "\n"), syncFolder)
    }

    internal companion object {
        const val MAX_NAMED = 100
        private const val NAMED = " "
        private const val MORE = "+"
        private const val UTF_8 = "UTF-8"
    }
}

/** What [writeDurably] adds to the name of a file still being written. */
internal const val DURABLE_TEMP = ".tmp"

/**
 * Writes [text] as the whole of [file]: under a temporary name, synced, renamed over it, its folder synced. A process
 * that dies leaves the old text or the new one. Throws if it could not.
 */
@Suppress("ThrowsCount") // One per step that has no exception of its own.
internal fun writeDurably(
    file: File,
    text: String,
    syncFolder: (File) -> Unit,
) {
    val dir = file.parentFile ?: throw IOException("no folder")
    if (!dir.isDirectory && !dir.mkdirs()) throw IOException("folder not made")
    val temp = File(dir, file.name + DURABLE_TEMP)
    FileOutputStream(temp).use { out ->
        out.write(text.toByteArray(Charsets.UTF_8))
        out.fd.sync()
    }
    if (!temp.renameTo(file)) {
        temp.delete()
        throw IOException("file not renamed")
    }
    syncFolder(dir)
}

/** Syncs [dir] so a rename in it survives a power cut; best effort, as `AndroidQuarantineFs`'s folder sync. */
internal fun syncFolderBestEffort(dir: File) {
    try {
        val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
        try {
            Os.fsync(fd)
        } finally {
            Os.close(fd)
        }
    } catch (e: ErrnoException) {
        safeLog("quarantine: folder not synced", e)
    }
}
