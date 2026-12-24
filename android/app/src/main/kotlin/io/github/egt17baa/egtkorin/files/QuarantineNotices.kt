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

/** The notices of one kind: the files' [names], and how many [more] there are without their name. */
data class Told(
    val names: List<String> = emptyList(),
    val more: Int = 0,
) {
    val count: Int get() = names.size + more
}

/** Every notice that the user has not closed. */
data class Notices(
    val leftBehind: Told = Told(),
    val stillInPlace: Told = Told(),
)

/**
 * The notices of the quarantine, kept in [file] until the user closes them: written whole and synced before the row
 * that they come from changes, so a process that dies never takes one with it. It holds only what the cards show: the
 * kind and the file's name, one per line, the same one once. Past [MAX_NAMED] only their number goes up.
 *
 * A damaged file never stops anything: what can be read is said, and a line of a known kind whose name cannot be read
 * is counted. One that cannot be read at all says nothing, and the next notice starts it over: refusing it would leave
 * the quarantine's rows half way for ever.
 */
class QuarantineNotices(
    private val file: File,
    private val syncFolder: (File) -> Unit = ::syncFolderBestEffort,
) {
    /** The names, encoded, and the number of the others, by kind. */
    private class Kept(
        val names: MutableList<Pair<NoticeKind, String>> = mutableListOf(),
        val more: MutableMap<NoticeKind, Int> = mutableMapOf(),
    ) {
        fun count(
            kind: NoticeKind,
            n: Int,
        ) {
            more[kind] = ((more[kind] ?: 0).toLong() + n).coerceIn(0, Int.MAX_VALUE.toLong()).toInt()
        }
    }

    /** Keeps that [kind] is to be said of the file [name]. Throws if it could not be stored: then nothing changed. */
    @Synchronized
    fun tell(
        kind: NoticeKind,
        name: String,
    ) {
        val kept = load()
        val notice = kind to URLEncoder.encode(name, UTF_8)
        if (notice in kept.names) return
        if (kept.names.size < MAX_NAMED) kept.names += notice else kept.count(kind, 1)
        store(kept)
    }

    /** What is to be said now. It never throws. */
    @Synchronized
    fun read(): Notices {
        val kept = load()

        fun told(kind: NoticeKind) =
            Told(
                kept.names.filter { it.first == kind }.map { URLDecoder.decode(it.second, UTF_8) },
                kept.more[kind] ?: 0,
            )
        return Notices(told(NoticeKind.LEFT_BEHIND), told(NoticeKind.STILL_IN_PLACE))
    }

    /** The user closed the card of [kind] that said [told]: only that goes. Throws if it could not be stored. */
    @Synchronized
    fun close(
        kind: NoticeKind,
        told: Told,
    ) {
        val kept = load()
        kept.names -= told.names.map { kind to URLEncoder.encode(it, UTF_8) }.toSet()
        kept.count(kind, -told.more)
        store(kept)
    }

    private fun load(): Kept {
        val kept = Kept()
        val lines =
            try {
                if (file.exists()) file.readLines(Charsets.UTF_8) else emptyList()
            } catch (e: IOException) {
                safeLog("quarantine: notices unreadable", e)
                emptyList()
            }
        for (line in lines) {
            val kind = NoticeKind.entries.firstOrNull { line.startsWith(it.mark) } ?: continue
            val rest = line.removePrefix(kind.mark)
            val more =
                rest
                    .takeIf { it.startsWith(MORE) }
                    ?.drop(1)
                    ?.toIntOrNull()
                    ?.takeIf { it > 0 }
            val name = rest.takeIf { it.startsWith(NAMED) }?.drop(1)?.takeIf(::decodes)
            when {
                more != null -> kept.count(kind, more)
                name == null -> kept.count(kind, 1)
                kind to name !in kept.names -> kept.names += kind to name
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
        if (kept.names.isEmpty() && more.isEmpty()) {
            if (!file.delete() && file.exists()) throw IOException("notices not deleted")
            file.parentFile?.let(syncFolder)
            return
        }
        val lines =
            kept.names.map { (kind, name) -> kind.mark + NAMED + name } +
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
