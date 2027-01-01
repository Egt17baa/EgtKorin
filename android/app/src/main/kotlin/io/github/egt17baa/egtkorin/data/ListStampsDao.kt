// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Query
import androidx.room.Transaction

/**
 * The dates of the lists that the stored results were compared with, when the key that signed those lists is no longer
 * trusted. Every call does blocking work: off the main thread.
 */
@Dao
interface ListStampsDao {
    /**
     * No row is «compared with the list of now» any more: each waits for the next list, whatever its date, even the
     * revoked one's. What was bad news stays. A file that is a known match keeps a date, for a list older than that one
     * to take nothing back: its own, but never past [at], the date of the revoked lists or now if that is earlier (a
     * date in the future would keep the match for ever); and [at] if it had none.
     */
    @Transaction
    fun forget(at: Long) {
        forgetFiles()
        boundMatches(at)
        forgetListedFiles()
        forgetApps()
    }

    @Query("UPDATE file_scan_results SET hashesListAtUnix = NULL WHERE verdict != 'KNOWN_MALWARE'")
    fun forgetFiles()

    @Query(
        "UPDATE file_scan_results SET hashesListAtUnix = :at WHERE verdict = 'KNOWN_MALWARE' " +
            "AND (hashesListAtUnix IS NULL OR hashesListAtUnix > :at)",
    )
    fun boundMatches(at: Long)

    @Query("UPDATE file_scan_results SET stalkerwareListAtUnix = NULL")
    fun forgetListedFiles()

    @Query("UPDATE app_scan_results SET hashesListAtUnix = NULL, stalkerwareListAtUnix = NULL")
    fun forgetApps()
}
