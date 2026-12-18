// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import java.io.Closeable
import java.io.File

/**
 * What names a file's bytes: its device and inode, its size and its modification time in milliseconds
 * (`st_mtim.tv_sec * 1000 + tv_nsec / 1_000_000`), and its modification and status-change times in nanoseconds
 * ([mtimeNs], [ctimeNs]: null when not read, which never counts as unchanged, see [FileIdentities]). The descriptor's
 * identity (`fstat`) and a path's (`stat`) are read the same way ([FileIdentities.of]), so equal identities mean the
 * path still names the opened file, unchanged.
 */
data class FileIdentity(
    val dev: Long,
    val ino: Long,
    val size: Long,
    val mtimeMs: Long,
    val mtimeNs: Long? = null,
    val ctimeNs: Long? = null,
)

/** The identity in a debug trace line (row 8 of the real-time matrix): `s=size m=mtimeNs c=ctimeNs i=ino`. */
internal fun FileIdentity?.traced(): String {
    val id = this ?: return "none"
    return "s=${id.size} m=${id.mtimeNs} c=${id.ctimeNs} i=${id.ino}"
}

/**
 * A file opened read-only for scanning (Task 14 opens it): [pfd] is the descriptor that was hashed and analysed, and
 * the one the quarantine copies from; [identity] is its `fstat` when it was opened (null if it could not be read);
 * [displayName] is the file's name, or the provider's for a picked document; [temp] is the private copy of a picked
 * document (`ProviderGate.stage`), deleted on [close].
 */
class OpenedFile(
    val pfd: ParcelFileDescriptor,
    val identity: FileIdentity?,
    val displayName: String,
    val temp: File?,
) : Closeable {
    override fun close() {
        try {
            pfd.close()
        } finally {
            temp?.delete()
        }
    }
}
