// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.analyzer

import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog
import java.io.File

// Linux's access-mode bits; the same on every architecture Android runs on, and what `fdinfo` reports.
private const val LINUX_O_ACCMODE = 3L
private const val LINUX_O_RDONLY = 0L
private const val OCTAL = 8

/**
 * Whether [fd] was opened read-only (spec §5.1: the analyzer only ever gets read-only descriptors). Fails closed:
 * a descriptor that cannot be asked counts as not read-only, and nothing here throws.
 *
 * - API 30 and later: `fcntl(F_GETFL)` (`Os.fcntlInt` is public from API 30).
 * - API 26 to 29: the `flags:` field of `/proc/self/fdinfo/<fd>`, which every Linux kernel since 2.6.22 writes, and
 *   which a process may always read for its own descriptors.
 */
internal fun isReadOnlyDescriptor(fd: ParcelFileDescriptor): Boolean =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        failClosed {
            val flags = Os.fcntlInt(fd.fileDescriptor, OsConstants.F_GETFL, 0)
            (flags and OsConstants.O_ACCMODE) == OsConstants.O_RDONLY
        }
    } else {
        isReadOnlyByFdinfo(fd)
    }

/** The API 26 to 29 path of [isReadOnlyDescriptor]; [read] gives the `fdinfo` text of a descriptor number. */
internal fun isReadOnlyByFdinfo(
    fd: ParcelFileDescriptor,
    read: (Int) -> String = { File("/proc/self/fdinfo/$it").readText() },
): Boolean = failClosed { accessModeFromFdinfo(read(fd.fd)) == LINUX_O_RDONLY }

/**
 * The access mode (`flags & O_ACCMODE`) in the text of `/proc/<pid>/fdinfo/<fd>`: its `flags:` field, in octal. Null
 * when there is no such field or it is not a non-negative octal number.
 */
internal fun accessModeFromFdinfo(text: String): Long? =
    text
        .lineSequence()
        .firstOrNull { it.startsWith("flags:") }
        ?.removePrefix("flags:")
        ?.trim()
        ?.takeIf { it.isNotEmpty() && it.all { c -> c in '0'..'7' } }
        ?.toLongOrNull(OCTAL)
        ?.and(LINUX_O_ACCMODE)

/** Runs [check]; anything it throws (a closed descriptor, an unreadable file, a missing method) is "no". */
@Suppress("TooGenericExceptionCaught") // Fail closed: whatever goes wrong, the descriptor is not sent.
private inline fun failClosed(check: () -> Boolean): Boolean =
    try {
        check()
    } catch (e: Exception) {
        safeLog("analyzer: descriptor access mode unknown", e)
        false
    } catch (e: LinkageError) {
        safeLog("analyzer: descriptor access mode unknown", e)
        false
    }
