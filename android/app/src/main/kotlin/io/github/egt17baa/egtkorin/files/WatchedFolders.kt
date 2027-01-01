// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.File

/** A folder the watch covers, with its subfolders down to [maxDepth] levels (0: the folder alone). */
data class WatchedRoot(
    val dir: File,
    val maxDepth: Int,
)

/**
 * What is watched (spec Plan 5b §5.4, «Qué se vigila»): `Download` of the primary shared storage, two levels deep, and
 * the folders of [MESSAGING] that exist. A folder that does not exist, or cannot be read
 * ([roots]' `exists`), is not watched. At most [MAX_DIRS] folders: the rest go to the 15-minute check
 * ([WatchCoverage.overflow]).
 *
 * The [MESSAGING] folders are watched by path, as any folder that exists: nothing is claimed about where any app saves
 * (the screen lists the watched folders by path). Sources read on 2026-12-11 (docs/android.md, «Vigilancia»): Telegram
 * (DrKLO/Telegram `4a0740d`, `MediaController.saveFile`) and Signal (signalapp/Signal-Android `ad9eb06`,
 * `SaveAttachmentUtil`) save a document the user keeps into `Download/Telegram` and `Download/Signal`, which `Download`
 * already covers. The other paths have no primary source; the device list keeps a row to confirm them.
 */
object WatchedFolders {
    const val MAX_DIRS = 64

    /** How deep the watch goes under `Download`. */
    const val DOWNLOADS_DEPTH = 2

    private const val DOWNLOADS = "Download"

    /**
     * The folders under `Download` that the messaging apps with a primary source save into (Telegram, Signal; see
     * above): over [MAX_DIRS], they are watched before any other subfolder (audit C-3).
     */
    val KNOWN_SUBFOLDERS: List<String> = listOf("Telegram", "Signal")

    /**
     * Folders watched when they exist, relative to the primary storage (depth 0): the messaging candidates of the plan,
     * by path only.
     */
    val MESSAGING: List<String> =
        listOf(
            "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents",
            "WhatsApp/Media/WhatsApp Documents",
            "Telegram/Telegram Documents",
            "Android/media/org.telegram.messenger/Telegram/Telegram Documents",
            "Android/media/com.whatsapp.w4b/WhatsApp Business/Media/WhatsApp Business Documents",
        )

    /** The roots under [primary] (the primary shared storage) that [exists] says are there and readable. */
    fun roots(
        primary: File,
        exists: (File) -> Boolean,
    ): List<WatchedRoot> = roots(primary, exists, MESSAGING)

    /**
     * The root the watch requires (audit C-2): `Download`, there or not, so that its absence is seen as missing (never
     * as «nothing to watch»).
     */
    fun required(primary: File): List<WatchedRoot> = listOf(WatchedRoot(File(primary, DOWNLOADS), DOWNLOADS_DEPTH))

    /** Every folder that may be watched under [primary], there or not, without their subfolders. */
    fun possible(primary: File): List<File> = (required(primary) + messaging(primary) { true }).map { it.dir }

    /**
     * The messaging folders that [exists] says are there now: the watch reads them again at every walk (review NR3-1),
     * so one that appears is watched and one that is gone is no gap.
     */
    fun messaging(
        primary: File,
        exists: (File) -> Boolean,
    ): List<WatchedRoot> = messaging(primary, exists, MESSAGING)

    internal fun messaging(
        primary: File,
        exists: (File) -> Boolean,
        messaging: List<String>,
    ): List<WatchedRoot> = messaging.map { WatchedRoot(File(primary, it), 0) }.filter { exists(it.dir) }

    internal fun roots(
        primary: File,
        exists: (File) -> Boolean,
        messaging: List<String>,
    ): List<WatchedRoot> {
        val all =
            listOf(WatchedRoot(File(primary, DOWNLOADS), DOWNLOADS_DEPTH)) +
                messaging.map { WatchedRoot(File(primary, it), 0) }
        return all.filter { exists(it.dir) }
    }
}
