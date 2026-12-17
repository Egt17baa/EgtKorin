// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Task 18: what is watched (spec Plan 5b §5.4, «Qué se vigila»). */
class WatchedFoldersTest {
    private val primary = File("/storage/emulated/0")
    private val download = File(primary, "Download")

    @Test
    fun downloads_watched_two_levels_deep() {
        assertEquals(listOf(WatchedRoot(download, 2)), WatchedFolders.roots(primary) { true })
        assertEquals(64, WatchedFolders.MAX_DIRS)
    }

    @Test
    fun missing_messaging_folder_not_watched() {
        val telegram = "Android/media/org.telegram.messenger/Telegram/Telegram Documents"
        val signal = "Signal/Documents"
        val existing = setOf(download, File(primary, signal))

        val roots = WatchedFolders.roots(primary, { it in existing }, listOf(telegram, signal))

        assertEquals(listOf(WatchedRoot(download, 2), WatchedRoot(File(primary, signal), 0)), roots)
        // Without Downloads (not there, or not readable), nothing of it is watched.
        assertEquals(emptyList<WatchedRoot>(), WatchedFolders.roots(primary, { false }, listOf(telegram)))
    }

    @Test
    fun only_folders_with_a_primary_source_are_watched() {
        // None of the candidate messaging folders has a primary source (docs/android.md, «Vigilancia»): an existing
        // one is not watched; the weekly scan covers it. Telegram and Signal save into Download/… (watched).
        val candidates =
            listOf(
                "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents",
                "WhatsApp/Media/WhatsApp Documents",
                "Telegram/Telegram Documents",
                "Android/media/org.telegram.messenger/Telegram/Telegram Documents",
            )
        val roots = WatchedFolders.roots(primary) { true }

        assertTrue(candidates.none { c -> roots.any { it.dir == File(primary, c) } })
        assertTrue(candidates.all { it in WatchedFolders.UNVERIFIED })
    }

    /**
     * Audit C-2: the watch always has `Download` as a root, there or not; one that is not there is shown as missing
     * (never as nothing to watch), and watched once it is there. A messaging folder only when it is there.
     */
    @Test
    fun the_watch_expects_download_even_when_it_is_not_there() {
        val signal = "Signal/Documents"

        assertEquals(listOf(WatchedRoot(download, 2)), WatchedFolders.expected(primary, { false }, listOf(signal)))
        assertEquals(
            listOf(WatchedRoot(download, 2), WatchedRoot(File(primary, signal), 0)),
            WatchedFolders.expected(primary, { true }, listOf(signal)),
        )
    }
}
