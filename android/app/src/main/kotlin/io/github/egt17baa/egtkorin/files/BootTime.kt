// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * When this boot of the phone started, by the wall clock (director decisions-7 §43.2, case 3): a row stamped before it
 * was stored in an earlier boot, and a stale view of the mount does not outlive a restart of the phone. Nothing is
 * stored: it is the wall clock now less the time since boot (`SystemClock.elapsedRealtime`, which counts sleep).
 *
 * A wall clock changed since a row was stored can only cost an alarm, never give a positive: set back, a row of an
 * earlier boot reads as this boot's and stays; set forward, a row of this boot reads as older and yields to the
 * neutral `read_empty` row, which Rule A keeps from ever being «Sin coincidencias».
 */
object BootTime {
    /** The wall time of this boot; null when [elapsedMs] is not a time since boot (negative). */
    fun wallMs(
        nowWallMs: Long,
        elapsedMs: Long,
    ): Long? = if (elapsedMs < 0) null else nowWallMs - elapsedMs
}
