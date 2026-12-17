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
 * the messaging apps' folders of received files **only** when a primary source (the app's documentation or source
 * code) fixes their path ([MESSAGING]). A folder that does not exist, or cannot be read ([roots]' `exists`), is not
 * watched. At most [MAX_DIRS] folders: the rest go to the 15-minute check ([WatchCoverage.overflow]).
 *
 * Sources read on 2026-12-11 (docs/android.md, «Vigilancia»): Telegram (DrKLO/Telegram `4a0740d`,
 * `MediaController.saveFile`) and Signal (signalapp/Signal-Android `ad9eb06`, `SaveAttachmentUtil`) save a document
 * the user keeps into `Download/Telegram` and `Download/Signal`, which `Download` already covers; Telegram keeps what
 * it downloads in its own `Android/data` folder, which no other app can read since Android 11. WhatsApp has no
 * published source or documentation of its folders: its candidates are [UNVERIFIED], not watched, and the weekly full
 * scan covers them.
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

    /** Messaging folders with a primary source, relative to the primary storage (depth 0). None today, see above. */
    private val MESSAGING: List<String> = emptyList()

    /** The candidates of the plan without a primary source: never watched (the manual list of docs/android.md). */
    val UNVERIFIED: List<String> =
        listOf(
            "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents",
            "WhatsApp/Media/WhatsApp Documents",
            "Telegram/Telegram Documents",
            "Android/media/org.telegram.messenger/Telegram/Telegram Documents",
        )

    /** The roots under [primary] (the primary shared storage) that [exists] says are there and readable. */
    fun roots(
        primary: File,
        exists: (File) -> Boolean,
    ): List<WatchedRoot> = roots(primary, exists, MESSAGING)

    /**
     * The roots the watch expects (audit C-2): `Download` always, so that its absence is seen as missing (never as
     * «nothing to watch»), and the messaging folders that [exists] says are there.
     */
    fun expected(
        primary: File,
        exists: (File) -> Boolean,
    ): List<WatchedRoot> = expected(primary, exists, MESSAGING)

    internal fun expected(
        primary: File,
        exists: (File) -> Boolean,
        messaging: List<String>,
    ): List<WatchedRoot> =
        listOf(WatchedRoot(File(primary, DOWNLOADS), DOWNLOADS_DEPTH)) +
            messaging.map { WatchedRoot(File(primary, it), 0) }.filter { exists(it.dir) }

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
