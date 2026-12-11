// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import java.io.Closeable
import java.io.File

/**
 * What names a file's bytes: its device and inode, its size and its modification time in milliseconds
 * (`st_mtim.tv_sec * 1000 + tv_nsec / 1_000_000`). The descriptor's identity (`fstat`) and a path's (`stat`) are read
 * the same way, so equal identities mean the path still names the opened file, unchanged.
 */
data class FileIdentity(
    val dev: Long,
    val ino: Long,
    val size: Long,
    val mtimeMs: Long,
)

/**
 * A file opened read-only for scanning (Task 14 opens it): [pfd] is the descriptor that was hashed and analysed, and
 * the one the quarantine copies from; [identity] is its `fstat` when it was opened (null if it could not be read, or
 * for a pipe); [displayName] is the file's name, or the provider's for a picked document; [temp] is a copy in
 * `cacheDir` made for a pipe, deleted on [close]. [streamOnly]: [pfd] is a pipe opened again because it went past the
 * copy cap (256 MiB): it is hashed in order and never analysed (`structure_too_large`). [declaredSize]: the size a
 * provider declared for a picked document (`OpenableColumns.SIZE`), null if it gave none, and for a path.
 */
class OpenedFile(
    val pfd: ParcelFileDescriptor,
    val identity: FileIdentity?,
    val displayName: String,
    val temp: File?,
    val streamOnly: Boolean = false,
    val declaredSize: Long? = null,
) : Closeable {
    override fun close() {
        try {
            pfd.close()
        } finally {
            temp?.delete()
        }
    }
}
