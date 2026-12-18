// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Environment
import android.provider.Settings
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.CopyOnWriteArrayList

/**
 * «Acceso a todos los archivos» (spec Plan 5b §5.9). Android 14 is the minimum (2026-12-11), so this is
 * `MANAGE_EXTERNAL_STORAGE` and nothing else: no READ_/WRITE_EXTERNAL_STORAGE and no legacy storage flag.
 * A Binder call (app ops): never on the main thread.
 */
fun interface StorageAccess {
    fun granted(): Boolean
}

/**
 * The real permission: `Environment.isExternalStorageManager()`, which reads this app's app op (and the permission
 * when the op is in its default mode). [context] is kept for the plan's signature; Android reads the process's app.
 */
class AndroidStorageAccess(
    @Suppress("UNUSED_PARAMETER", "UnusedPrivateProperty") context: Context,
) : StorageAccess {
    override fun granted(): Boolean = Environment.isExternalStorageManager()
}

/** The system screen where the user grants or withdraws the permission (resolved by `SystemIntents`, CRY-017). */
object StorageIntents {
    fun allFilesAccess(packageName: String): Intent =
        Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.fromParts("package", packageName, null))
}

/**
 * The app's one reader of the permission (spec §5.9, «Si se retira»): [check] runs when each file service starts,
 * on each pass and when the app opens (always off the main thread). [state] is `null` until a first read and when a
 * read fails: unknown, never shown as granted or as missing. A change from granted to anything else calls the
 * [onRevoked] listeners (the watch stops); nothing is posted, since it was the user who withdrew it.
 */
class StorageAccessMonitor(
    private val access: StorageAccess,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) {
    private val mutable = MutableStateFlow<Boolean?>(null)
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    val state: StateFlow<Boolean?> = mutable.asStateFlow()

    private val failedRead = MutableStateFlow(false)

    /** True while the last read failed (decisions-7 §30.1): [state] is then null because of a failure, not unread. */
    val unreadable: StateFlow<Boolean> = failedRead.asStateFlow()

    /** [listener] runs, on the checking thread, each time a granted access is lost or can no longer be read. */
    fun onRevoked(listener: () -> Unit) {
        listeners += listener
    }

    /** Reads the permission now; true only when it was read as granted. */
    @Suppress("TooGenericExceptionCaught") // An unreadable app op is an unknown, never a crash or a «granted».
    fun check(): Boolean {
        val now =
            try {
                access.granted()
            } catch (e: RuntimeException) {
                log("storage access unreadable", e)
                null
            }
        val before =
            synchronized(mutable) {
                failedRead.value = now == null
                mutable.value.also { mutable.value = now }
            }
        if (before == true && now != true) {
            listeners.forEach { listener ->
                try {
                    listener()
                } catch (e: RuntimeException) {
                    log("storage access: a revocation listener failed", e)
                }
            }
        }
        return now == true
    }
}
