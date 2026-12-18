// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.File
import java.nio.file.Files

/**
 * A fake of the platform's `FileObserver` as facts run ff1f9fd measured it on five versions (director decisions-7
 * §30.2, §33.3): one inotify descriptor per process; a folder (by its inode) has at most one kernel watch, with one
 * watch descriptor; an observer started on a folder already watched gets the same descriptor and takes delivery (the
 * newest owns it); stopping any observer removes the kernel watch of its descriptor, whoever owns it then, so every
 * observer of that folder goes deaf. A stop of a descriptor the kernel no longer has does nothing.
 */
class PlatformObservers(
    /** A folder's identity; its inode by default (null when it cannot be read: the start fails). */
    private val keyOf: (File) -> Long? = ::inodeOf,
) {
    /** One started observer: what it hears, and the descriptor it was given. */
    inner class Watch(
        val dir: File,
        val callback: (Int, String?) -> Unit,
        val key: Long,
        val wd: Int,
    ) : Stoppable {
        override fun stop() {
            val live = table[key]
            if (live != null && live.wd == wd) table.remove(key)
        }
    }

    private val table = HashMap<Long, Watch>()
    private var wds = 0

    /** How many observers were ever started (each a call of the factory). */
    var started = 0
        private set

    /** The factory as `FileWatcher` takes it. */
    fun factory(
        dir: File,
        callback: (Int, String?) -> Unit,
    ): Stoppable {
        val key = keyOf(dir) ?: error("no such folder: $dir")
        started++
        val wd = table[key]?.wd ?: ++wds
        return Watch(dir, callback, key, wd).also { table[key] = it }
    }

    /** The kernel's event on [dir] ([name] in it, or the folder itself), delivered to the owner of its watch. */
    fun fire(
        dir: File,
        mask: Int,
        name: String?,
    ) {
        keyOf(dir)?.let { table[it] }?.callback?.invoke(mask, name)
    }

    /** The event on a folder already gone, by the identity it had. */
    fun fireKey(
        key: Long,
        mask: Int,
        name: String?,
    ) {
        table[key]?.callback?.invoke(mask, name)
    }

    /** The inodes the kernel watches now (what `/proc/self/fdinfo` lists). */
    fun kernelInodes(): Set<Long> = table.keys.toSet()

    /** The observer that owns [dir]'s kernel watch now; null when it has none. */
    fun owner(dir: File): Stoppable? = keyOf(dir)?.let { table[it] }

    companion object {
        fun inodeOf(dir: File): Long? = runCatching { Files.getAttribute(dir.toPath(), "unix:ino") as Long }.getOrNull()
    }
}
