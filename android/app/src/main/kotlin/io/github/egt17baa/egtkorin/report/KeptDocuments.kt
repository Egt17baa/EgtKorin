// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri

/**
 * The permission over the document of a report while it is saved. The one that the picker gives goes with the activity
 * that asked for it, and «Salir ya» closes that one. Android notes a permission that is kept until it is released, so
 * it is never for longer than the save. Nothing of it is logged.
 */
internal class KeptDocuments(
    private val resolver: ContentResolver,
) {
    /** A provider may not give it: then the save has what the picker gave, as long as it lasts. */
    fun keep(document: Uri) =
        try {
            resolver.takePersistableUriPermission(document, READ_AND_WRITE)
        } catch (_: SecurityException) {
            Unit
        }

    fun release(document: Uri) =
        try {
            resolver.releasePersistableUriPermission(document, READ_AND_WRITE)
        } catch (_: SecurityException) {
            Unit
        }

    /** Those of a save that the process did not live to end. Nothing else in the app keeps one. */
    fun releaseAll() = resolver.persistedUriPermissions.toList().forEach { release(it.uri) }

    private companion object {
        const val READ_AND_WRITE = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
    }
}
