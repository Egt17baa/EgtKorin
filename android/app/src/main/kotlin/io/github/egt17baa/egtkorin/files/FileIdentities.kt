// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.system.StructStat
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import java.io.File

/**
 * The one decision «this stored row still names this file, unchanged» (CRY-024, AND-P03; primary-source research of
 * 2026-12-17 on `fstat` through FUSE). A file counts as unchanged only when inode, size, mtime and ctime are all equal,
 * the times in nanoseconds, and only on an **emulated** volume (primary shared storage: FUSE over ext4/f2fs,
 * where every write and every `utimensat` sets ctime to now and an app cannot set it back). The device's number is not
 * compared there: that storage is always the same one, and Android may number it otherwise at each boot. On any other
 * volume (an SD card or USB drive, vfat or exFAT, where ctime follows mtime or is lost on reload and inodes are not
 * persistent) and whenever the volume cannot be classified, nothing is skipped by its metadata. A missing value (a
 * version-4 row, an identity that could not be read) is never «unchanged».
 */
object FileIdentities {
    /**
     * Racy window: a file whose ctime or mtime is this close to (or after) the moment its read started may have been
     * written again within the same timestamp tick, so its row is stored as not skippable (git's «racily clean»).
     */
    const val RACY_WINDOW_NS = 2_000_000_000L
    private const val NS_PER_MS = 1_000_000L
    private const val MS_PER_S = 1_000L
    private const val NS_PER_S = 1_000_000_000L

    /** The identity of `fstat`/`stat` [st]: mtime in ms (the quarantine's formula) and both times in nanoseconds. */
    fun of(st: StructStat): FileIdentity =
        FileIdentity(
            dev = st.st_dev,
            ino = st.st_ino,
            size = st.st_size,
            mtimeMs = st.st_mtim.tv_sec * MS_PER_S + st.st_mtim.tv_nsec / NS_PER_MS,
            mtimeNs = st.st_mtim.tv_sec * NS_PER_S + st.st_mtim.tv_nsec,
            ctimeNs = st.st_ctim.tv_sec * NS_PER_S + st.st_ctim.tv_nsec,
        )

    /**
     * The identity a row may be skipped by later: [before] (the descriptor's `fstat` before the hash) only if it is
     * whole, [after] (the same descriptor's `fstat` once the file was read) is the same, and neither time falls in the
     * racy window of [readStartMs] (wall clock, when the read started). Else null: the next pass reads the file again.
     */
    fun skippable(
        before: FileIdentity?,
        after: FileIdentity?,
        readStartMs: Long,
    ): FileIdentity? {
        val edge = readStartMs * NS_PER_MS - RACY_WINDOW_NS
        return before?.takeIf { it == after && old(it.mtimeNs, edge) && old(it.ctimeNs, edge) }
    }

    /**
     * Whether a file read between [before] (its descriptor's `fstat` when opened) and [after] (the same descriptor's
     * once read) stayed the same file with the same content (audit verdict seam I3): both known and equal.
     */
    fun steady(
        before: FileIdentity?,
        after: FileIdentity?,
    ): Boolean = before != null && before == after

    /** A time known and before [edge]; an unknown one never is. */
    private fun old(
        ns: Long?,
        edge: Long,
    ): Boolean = ns != null && ns < edge

    /**
     * Whether [row] still names the file opened with [now]: the row may be skipped ([FileScanResultEntity.skippable],
     * review F-I1) and all five values are stored and equal, the device's only off an [emulated] volume (see the
     * object).
     */
    fun sameFile(
        row: FileScanResultEntity,
        now: FileIdentity?,
        emulated: Boolean,
    ): Boolean {
        val stored = listOf(row.ino, row.size, row.mtimeNs, row.ctimeNs)
        val read = now?.let { listOf(it.ino, it.size, it.mtimeNs, it.ctimeNs) }
        val known = row.skippable && read != null && row.dev != null && stored.none { it == null }
        return known && stored == read && (emulated || row.dev == now.dev)
    }

    /**
     * Whether the file opened with [now] is known to be another one than [row]'s (audit I3): the stored device, inode
     * and ctime all known, and one of them not the opened one's (the device's only off an [emulated] volume, as in
     * [sameFile]). A deleted file dropped again with the same bytes has another inode or ctime. Not known (a row or an
     * identity without them): false, the stored alert mark is kept.
     */
    fun anotherFile(
        row: FileScanResultEntity?,
        now: FileIdentity?,
        emulated: Boolean,
    ): Boolean = anotherFile(listOf(row?.dev, row?.ino, row?.ctimeNs), now, emulated)

    /** [anotherFile] for a stored device, inode and ctime, in this order ([stored]). */
    fun anotherFile(
        stored: List<Long?>,
        now: FileIdentity?,
        emulated: Boolean,
    ): Boolean {
        if (now == null || stored.any { it == null }) return false
        val (dev, ino, ctimeNs) = stored
        return ino != now.ino || ctimeNs != now.ctimeNs || (!emulated && dev != now.dev)
    }

    /**
     * Whether [file] is on an emulated volume, from [lookup] (`StorageManager.getStorageVolume(file)?.isEmulated`): a
     * volume not found (null) or a lookup that fails counts as not emulated (fail safe: its files are read again).
     */
    fun emulated(
        file: File,
        lookup: (File) -> Boolean?,
    ): Boolean = volume(file, lookup) == true

    /** [emulated], and null when it is not known which volume [file] is on. */
    @Suppress("TooGenericExceptionCaught") // Any failure: unknown.
    fun volume(
        file: File,
        lookup: (File) -> Boolean?,
    ): Boolean? =
        try {
            lookup(file)
        } catch (e: Exception) {
            io.github.egt17baa.egtkorin
                .safeLog("file scan: volume unknown, read again", e)
            null
        }
}
