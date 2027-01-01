// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import androidx.annotation.VisibleForTesting
import io.github.egt17baa.egtkorin.apps.AlertStore
import io.github.egt17baa.egtkorin.apps.AppAlertTags
import java.security.MessageDigest
import java.util.Base64

/**
 * Which notification is which file's: a random tag ([AppAlertTags.newId]) for each path with an alert, from its first
 * post until it is taken down. Nothing of the file can be worked out from the tag, and only this record (private,
 * outside backups and device transfer) says whose it is. What storage does not keep is held in memory ([AlertStore]).
 *
 * Reads take no lock. Writes come from the file alerts alone, one at a time.
 */
internal class FileAlertTags(
    context: Context,
) {
    private val store =
        AlertStore(MEMORY) { context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE) }

    fun get(path: String): String? = store.get(keyOf(path))?.takeIf(AppAlertTags::isTag)

    /** The tag of [path], a new one if it has none. */
    fun getOrCreate(path: String): String = get(path) ?: AppAlertTags.newId().also { store.put(keyOf(path), it) }

    /** The file that has the alert [tag]; null for any other text. */
    fun pathOf(tag: String): String? {
        if (!AppAlertTags.isTag(tag)) return null
        val key =
            store
                .all()
                .entries
                .firstOrNull { it.value == tag }
                ?.key
        return key?.let(::pathIn)
    }

    /** Every file with a tag. */
    fun paths(): Set<String> = store.all().keys.mapNotNullTo(HashSet(), ::pathIn)

    fun remove(path: String) = store.remove(keyOf(path))

    companion object {
        internal val MEMORY = AlertStore.Memory()
        private const val FILE = "file_alert_tags"
        private const val OLD_TAG_BYTES = 8
        private val OLD_TAG = Regex("f:[0-9a-f]{${2 * OLD_TAG_BYTES}}")

        /** The tag that an earlier version gave to the alert of [path]. Only to find and take down those alerts. */
        fun oldTag(path: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(path.toByteArray(Charsets.UTF_8))
            return "f:" + digest.take(OLD_TAG_BYTES).joinToString("") { "%02x".format(it) }
        }

        fun isOldTag(tag: String): Boolean = OLD_TAG.matches(tag)

        /** As a new process finds it: only what is on disk. */
        @VisibleForTesting
        internal fun forgetMemory() = MEMORY.forget()

        /** A name may hold any character, and the preferences are an XML file: the path is kept encoded. */
        private fun keyOf(path: String): String {
            val bytes = path.toByteArray(Charsets.UTF_8)
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        }

        private fun pathIn(key: String): String? =
            try {
                String(Base64.getUrlDecoder().decode(key), Charsets.UTF_8)
            } catch (_: IllegalArgumentException) {
                null
            }
    }
}
