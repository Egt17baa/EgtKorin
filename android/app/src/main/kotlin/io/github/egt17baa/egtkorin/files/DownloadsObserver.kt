// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.provider.MediaStore
import io.github.egt17baa.egtkorin.safeLog

/**
 * The second trigger of the watch (spec Plan 5b §5.4): a change in the MediaStore's downloads or anywhere in its
 * external Files collection (director decisions-7 §12.3: a browser, a download manager or a messaging app that writes
 * through the provider, which `FileObserver` may not see) calls [onChange], which asks for a recovery scan of every
 * watched root. The change itself is not trusted for a path: the recovery scan lists the folders. [register] and
 * [unregister] can be called more than once; [onChange] is contained (logged).
 */
class DownloadsObserver(
    private val resolver: ContentResolver,
    private val handler: Handler,
    private val onChange: () -> Unit,
) {
    private var registered = false

    private val observer =
        object : ContentObserver(handler) {
            @Suppress("TooGenericExceptionCaught") // A failing callback must not take the observer's thread down.
            override fun onChange(
                selfChange: Boolean,
                uri: Uri?,
            ) {
                try {
                    this@DownloadsObserver.onChange()
                } catch (e: Exception) {
                    safeLog("file watch: downloads change failed", e)
                }
            }
        }

    @Synchronized
    fun register() {
        if (registered) return
        resolver.registerContentObserver(MediaStore.Downloads.EXTERNAL_CONTENT_URI, true, observer)
        resolver.registerContentObserver(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL), true, observer)
        registered = true
    }

    @Synchronized
    fun unregister() {
        if (!registered) return
        registered = false
        resolver.unregisterContentObserver(observer)
    }
}
