// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import io.github.egt17baa.egtkorin.safeLog
import java.security.SecureRandom

/** The notification [tag] of one app's alert and the private [token] of what was last posted under it. */
internal data class AppAlertTag(
    val tag: String,
    val token: String,
)

/**
 * Which notification is which app's: one random [AppAlertTag.tag] for each app with an alert, from its first post until
 * the alert is taken down. An app that can read notifications gets the tag and, from it, nothing: it is not derived
 * from the package, and only this file (private, outside backups and device transfer) says whose it is.
 *
 * A record that storage does not keep is held in memory ([AlertStore]). When it is lost with the process, its alert is
 * a stray one: [AppAlerts.trimStrays] keeps no more of them than apps can still have.
 */
internal class AppAlertTags(
    context: Context,
) {
    private val store =
        AlertStore(MEMORY) { context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE) }

    fun get(packageName: String): AppAlertTag? = synchronized(LOCK) { store.get(packageName)?.let(::parse) }

    /** The app whose alert has [tag]; null for any other text. */
    fun packageOf(tag: String): String? =
        if (!isTag(tag)) {
            null
        } else {
            synchronized(LOCK) {
                store
                    .all()
                    .entries
                    .firstOrNull { parse(it.value)?.tag == tag }
                    ?.key
            }
        }

    fun put(
        packageName: String,
        record: AppAlertTag,
    ) = synchronized(LOCK) { store.put(packageName, record.tag + SEPARATOR + record.token) }

    fun remove(packageName: String) = synchronized(LOCK) { store.remove(packageName) }

    private fun parse(text: String): AppAlertTag? {
        val tag = text.substringBefore(SEPARATOR)
        val token = text.substringAfter(SEPARATOR, "")
        return AppAlertTag(tag, token).takeIf { isTag(tag) && token.isNotEmpty() }
    }

    companion object {
        internal val MEMORY = AlertStore.Memory()
        private val LOCK = Any()
        private const val FILE = "app_alert_tags"
        private const val SEPARATOR = "|"
        private const val ID_BYTES = 16
        private val ID = Regex("[0-9a-f]{${2 * ID_BYTES}}")
        private val random = SecureRandom()

        /** A new random identifier: 128 bits as hexadecimal text. */
        fun newId(): String = ByteArray(ID_BYTES).also(random::nextBytes).joinToString("") { "%02x".format(it) }

        /**
         * Whether [text] has the form of [newId]. No installed app's name has it: that needs a dot, or is "android".
         */
        fun isTag(text: String): Boolean = ID.matches(text)

        /** [AppAlertTags.packageOf], for an intent that names an alert; contained. */
        @Suppress("TooGenericExceptionCaught")
        fun packageOf(
            context: Context,
            tag: String,
        ): String? =
            try {
                AppAlertTags(context).packageOf(tag)
            } catch (e: RuntimeException) {
                safeLog("app alert: tag not resolved", e)
                null
            }
    }
}
