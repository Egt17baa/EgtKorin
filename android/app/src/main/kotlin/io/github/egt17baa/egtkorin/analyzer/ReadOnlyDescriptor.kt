// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog

/**
 * Whether [fd] was opened read-only (spec §5.1: the analyzer only ever gets read-only descriptors), asked with
 * `fcntl(F_GETFL)` (`Os.fcntlInt`, public API on every supported version). Fails closed: a descriptor that cannot be
 * asked counts as not read-only, and nothing here throws.
 */
internal fun isReadOnlyDescriptor(fd: ParcelFileDescriptor): Boolean =
    failClosed {
        val flags = Os.fcntlInt(fd.fileDescriptor, OsConstants.F_GETFL, 0)
        (flags and OsConstants.O_ACCMODE) == OsConstants.O_RDONLY
    }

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
