// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.files.ByteNames

/** Where a folder is, as a file manager says it: the storage, then the [folders] from its root, each one clean. */
data class FolderPlace(
    @param:StringRes val storage: Int,
    val folders: List<String>,
    /** There were more folders before [folders]. */
    val cut: Boolean,
    /** The first of [folders] is the public one of downloads. */
    val inDownload: Boolean = false,
) {
    @Composable
    fun text(): String {
        val before = listOfNotNull(stringResource(storage), "…".takeIf { cut })
        // The person looks for it by the name that the phone gives it, not by the one on the disk.
        val download = folders.take(1).filter { inDownload }.map { stringResource(R.string.files_place_download, it) }
        return (before + download + folders.drop(download.size)).joinToString(SEPARATOR)
    }

    companion object {
        /** The most folders that are said: the last ones, which find the file. */
        const val MAX_FOLDERS = 8
        private const val DOWNLOAD = "Download"
        private const val SEPARATOR = " › "

        /** What could pass for [SEPARATOR] inside a name. */
        private val FORGED = Regex("[<>‹›«»❮❯❰❱〈〉⟨⟩〈〉《》⟪⟫˂˃＜＞/⁄∕\\\\→➔➤▶►▸]")

        /** The name of a card or a USB drive under `/storage`: the number of its file system. */
        private val VOLUME = Regex("[0-9A-Fa-f][0-9A-Fa-f-]{3,}")

        /**
         * The place of the folder [dir]; [phone] is the root of this user's own storage. Null when it is in neither
         * that nor a card: another user's storage is never said to be this one's.
         */
        fun of(
            dir: String?,
            phone: String?,
        ): FolderPlace? {
            val path = segments(dir)
            val own = segments(phone)
            val isOwn = own.isNotEmpty() && path.take(own.size) == own
            return when {
                "." in path || ".." in path -> null
                isOwn -> place(R.string.files_place_phone, path.drop(own.size))
                isCard(path) -> place(R.string.files_place_card, path.drop(2))
                else -> null
            }
        }

        private fun segments(path: String?) =
            path
                ?.takeIf { it.startsWith("/") }
                .orEmpty()
                .split('/')
                .filter { it != "" }

        private fun isCard(path: List<String>) = path.size >= 2 && path[0] == "storage" && VOLUME.matches(path[1])

        private fun place(
            @StringRes storage: Int,
            folders: List<String>,
        ): FolderPlace {
            val cut = folders.size > MAX_FOLDERS
            val inDownload = !cut && storage == R.string.files_place_phone && folders.firstOrNull() == DOWNLOAD
            return FolderPlace(storage, folders.takeLast(MAX_FOLDERS).map(::shown), cut, inDownload)
        }

        private fun shown(name: String) = FileTexts.messageName(ByteNames.shown(name).replace(FORGED, "_"))
    }
}
