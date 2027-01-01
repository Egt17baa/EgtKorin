// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Query
import androidx.room.Transaction
import io.github.egt17baa.egtkorin.core.AnalyzerCodes

/**
 * The dates of the lists that the stored results were compared with, when the key that signed those lists is no longer
 * trusted. Every call does blocking work: off the main thread.
 */
@Dao
interface ListStampsDao {
    /**
     * No row is «compared with the list of now» any more: each waits for the next list, whatever its date, even the
     * revoked one's. What was bad news stays, of a file or an app and of either list, and keeps a date, for a list
     * older than that one to take nothing back: its own, but never past [at], the date of the revoked lists or now if
     * that is earlier (a date in the future would keep the mark for ever); and [at] if it had none. Always a second
     * less, or a list of that very date would pass for compared. Telling it again changes nothing that [at] bounded.
     */
    @Transaction
    fun forget(at: Long) {
        forgetFiles()
        boundMatches(at)
        forgetFilesNotListed()
        boundListedFiles(at)
        forgetApps()
        boundAppMatches(at)
        forgetAppsNotListed()
        boundListedApps(at)
    }

    @Query("UPDATE file_scan_results SET hashesListAtUnix = NULL WHERE verdict != 'KNOWN_MALWARE'")
    fun forgetFiles()

    @Query(
        "UPDATE file_scan_results SET hashesListAtUnix = MIN(COALESCE(hashesListAtUnix, :at), :at) - 1 " +
            "WHERE verdict = 'KNOWN_MALWARE' AND hashesListAtUnix IS NOT :at - 1",
    )
    fun boundMatches(at: Long)

    @Query("UPDATE file_scan_results SET stalkerwareListAtUnix = NULL WHERE NOT $LISTED_FILE")
    fun forgetFilesNotListed()

    @Query(
        "UPDATE file_scan_results SET stalkerwareListAtUnix = MIN(COALESCE(stalkerwareListAtUnix, :at), :at) - 1 " +
            "WHERE $LISTED_FILE AND stalkerwareListAtUnix IS NOT :at - 1",
    )
    fun boundListedFiles(at: Long)

    @Query("UPDATE app_scan_results SET hashesListAtUnix = NULL WHERE verdict != 'KNOWN_MALWARE'")
    fun forgetApps()

    @Query(
        "UPDATE app_scan_results SET hashesListAtUnix = MIN(COALESCE(hashesListAtUnix, :at), :at) - 1 " +
            "WHERE verdict = 'KNOWN_MALWARE' AND hashesListAtUnix IS NOT :at - 1",
    )
    fun boundAppMatches(at: Long)

    @Query("UPDATE app_scan_results SET stalkerwareListAtUnix = NULL WHERE NOT $LISTED_APP")
    fun forgetAppsNotListed()

    @Query(
        "UPDATE app_scan_results SET stalkerwareListAtUnix = MIN(COALESCE(stalkerwareListAtUnix, :at), :at) - 1 " +
            "WHERE $LISTED_APP AND stalkerwareListAtUnix IS NOT :at - 1",
    )
    fun boundListedApps(at: Long)

    private companion object {
        /** A finding with that code; the quotes of a path are escaped, so no name can pass for one. */
        const val LISTED_FILE =
            "(instr(findings, '\"code\":\"${AnalyzerCodes.STALKERWARE_LIST_MATCH}\"') > 0)"
        const val LISTED_APP = "(stalkerwareMatch IS NOT NULL AND stalkerwareMatch IN ('FILE', 'PAIR'))"
    }
}
