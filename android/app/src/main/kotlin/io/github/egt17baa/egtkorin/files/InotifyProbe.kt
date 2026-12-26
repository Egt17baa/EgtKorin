// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.system.ErrnoException
import android.system.Os
import io.github.egt17baa.egtkorin.safeLog
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.BasicFileAttributes

/**
 * Whether the system really watches a folder (audit C-3): `FileObserver.startWatching` does not throw when
 * `inotify_add_watch` fails (no such folder, the system's limit of watches), it only logs. The kernel lists every watch
 * of an inotify instance in `/proc/self/fdinfo/<fd>` (`inotify wd:… ino:<hex> …`): a folder is watched only when its
 * inode is listed there. Anything that cannot be read is «not watched» (the folder goes to the overflow and its
 * changes to the recovery scans and the 15-minute check), never «watched».
 */
object InotifyProbe {
    private val WATCH = Regex("""^inotify\s+wd:\S+\s+ino:([0-9a-fA-F]+)\b""")
    private const val INOTIFY = "anon_inode:inotify"
    private const val HEX = 16

    /** The inode in a Unix file key, `(dev=…,ino=…)`. */
    private val KEY_INO = Regex("""\bino=(\d+)""")

    /** Whether an inotify instance of this process watches [dir]'s inode now. */
    fun watching(dir: File): Boolean {
        val ino = inode(dir) ?: return false
        return descriptors().any { it?.contains(ino) == true }
    }

    /** [dir]'s inode: `stat`, or else the file key the platform's file system gives; null when neither can say. */
    @Suppress("ReturnCount") // Unreadable, read by stat, or read from the file key.
    private fun inode(dir: File): Long? {
        val stat =
            try {
                Os.stat(dir.path).st_ino
            } catch (e: ErrnoException) {
                safeLog("file watch: folder not readable for the check", e)
                return null
            }
        if (stat != 0L) return stat
        val key =
            try {
                Files.readAttributes(dir.toPath(), BasicFileAttributes::class.java).fileKey()?.toString()
            } catch (e: IOException) {
                safeLog("file watch: folder not readable for the check", e)
                null
            }
        return key?.let {
            KEY_INO
                .find(it)
                ?.groupValues
                ?.get(1)
                ?.toLongOrNull()
        }
    }

    /**
     * The inodes every inotify instance of this process watches, in one read of the process's descriptors
     * (each walk's cross-check); null when they could not all be read ([whole]).
     */
    fun processInodes(): Set<Long>? = whole(descriptors())

    /**
     * All the inodes of [each] descriptor; null when there is none, or when one could not be read: which folders it
     * watches is then not known.
     */
    internal fun whole(each: List<Set<Long>?>): Set<Long>? =
        each
            .filterNotNull()
            .takeIf { it.isNotEmpty() && it.size == each.size }
            ?.flatten()
            ?.toSet()

    /**
     * The inodes that each inotify instance of this process ([self], its `/proc` folder) watches; null for one that
     * could not be read.
     */
    internal fun descriptors(self: File = File("/proc/self")): List<Set<Long>?> =
        File(self, "fd").listFiles().orEmpty().filter { link(it) == INOTIFY }.map { fd ->
            try {
                watchedInodes(File(self, "fdinfo/${fd.name}").readText())
            } catch (e: IOException) {
                safeLog("file watch: inotify state unreadable", e)
                null
            }
        }

    private fun link(fd: File): String? =
        try {
            Files.readSymbolicLink(fd.toPath()).toString()
        } catch (_: IOException) {
            null // closed meanwhile
        } catch (_: UnsupportedOperationException) {
            null
        }

    /** The inodes an inotify instance's `fdinfo` lists as watched. */
    fun watchedInodes(fdinfo: String): Set<Long> =
        fdinfo
            .lineSequence()
            .mapNotNull {
                WATCH
                    .find(it.trim())
                    ?.groupValues
                    ?.get(1)
                    ?.toLongOrNull(HEX)
            }.toSet()
}
