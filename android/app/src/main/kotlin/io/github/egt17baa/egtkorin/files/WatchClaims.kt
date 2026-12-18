// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.system.ErrnoException
import android.system.Os
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.NotDirectoryException
import java.nio.file.attribute.BasicFileAttributes

/**
 * R-111 (director decisions-7 §30.2.2, §33.3): which observer of this process holds each folder's kernel watch. The
 * platform's `FileObserver` shares one inotify descriptor per process: a second observer of a folder (by any path to
 * it) takes the first one's delivery, and stopping either ends the kernel's watch, so the first goes deaf (facts run
 * ff1f9fd, five versions). So a folder is claimed here, under one lock for the whole process, **before** its observer
 * is created, by its identity (device and inode, [keyOf]); the loser of a race creates nothing. A claim is released
 * only after its observer was stopped. A claim whose holder's path is known to lead to another identity now (the
 * folder gone with no event heard, its inode reused) is stale and is taken over: its kernel watch ended with the
 * folder. A holder's path that cannot be read is unknown: the claim is refused, never taken over.
 */
class WatchClaims {
    /** A folder's identity: its device and inode, or (when they cannot be read) its path alone. */
    data class Key(
        val dev: Long,
        val ino: Long,
        val path: String? = null,
    )

    /**
     * What [claim] found: the folder is now [WON] by the caller, already held by it ([MINE]), or by another ([TAKEN]).
     */
    enum class Claim { WON, MINE, TAKEN }

    private class Holder(
        val owner: Any,
        val dir: File,
    )

    private val held = HashMap<Key, Holder>()

    /**
     * Claims [key] (the identity of [dir]) for [owner]. [keyNow] reads a folder's identity now (a lookup of a folder,
     * never of a file), to tell a stale holder: [GONE] when it is not there, null when it cannot be told.
     */
    fun claim(
        key: Key,
        owner: Any,
        dir: File,
        keyNow: (File) -> Key? = { keyOf(it) ?: goneOrNull(it) },
    ): Claim =
        synchronized(held) {
            val holder = held[key]
            when {
                holder == null -> {
                    held[key] = Holder(owner, dir)
                    Claim.WON
                }

                holder.owner == owner -> {
                    Claim.MINE
                }

                // Re-review m-2: a holder's identity that cannot be read is unknown, never «elsewhere»: TAKEN.
                holder.dir != dir && keyNow(holder.dir).let { it != null && it != key } -> {
                    held[key] = Holder(owner, dir)
                    Claim.WON
                }

                else -> {
                    Claim.TAKEN
                }
            }
        }

    /** [owner] stopped its observer of [key] (or never created one): the folder may be claimed again. */
    fun release(
        key: Key,
        owner: Any,
    ) {
        synchronized(held) { if (held[key]?.owner == owner) held.remove(key) }
    }

    /** How many folders are claimed (for the tests). */
    internal fun count(): Int = synchronized(held) { held.size }

    companion object {
        /** The process's claims: every run of the watch shares them (one inotify descriptor per process). */
        val process: WatchClaims by lazy { WatchClaims() }

        /** A holder's path that no longer exists (ENOENT, ENOTDIR): known to lead to no identity, so stale. */
        val GONE = Key(-1, -1, "\u0000gone")

        /**
         * [GONE] when [dir] is known not to be there now (its attributes, read without following a link, a lookup of
         * the folder, say no such file, or a path through something that is not a folder); null when that cannot be
         * told (unknown: never a takeover, re-review m-2).
         */
        fun goneOrNull(dir: File): Key? =
            try {
                Files.readAttributes(dir.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                null
            } catch (_: NoSuchFileException) {
                GONE
            } catch (_: NotDirectoryException) {
                GONE
            } catch (_: IOException) {
                null
            }

        private val FILE_KEY = Regex("""\(dev=([0-9a-fA-F]+),ino=(\d+)\)""")

        /**
         * [dir]'s identity by `stat` (a lookup of the folder), or else by the file key the platform's file system gives
         * (as [InotifyProbe] reads an inode); null when neither can say.
         */
        @Suppress("ReturnCount") // Unreadable, read by stat, or read from the file key.
        fun keyOf(dir: File): Key? {
            val st =
                try {
                    Os.stat(dir.path)
                } catch (_: ErrnoException) {
                    return null
                }
            if (st.st_ino != 0L) return Key(st.st_dev, st.st_ino)
            val key =
                try {
                    Files.readAttributes(dir.toPath(), BasicFileAttributes::class.java).fileKey()?.toString()
                } catch (_: IOException) {
                    null
                } ?: return null
            val m = FILE_KEY.find(key) ?: return null
            return Key(m.groupValues[1].toLong(HEX), m.groupValues[2].toLong())
        }

        private const val HEX = 16
    }
}
