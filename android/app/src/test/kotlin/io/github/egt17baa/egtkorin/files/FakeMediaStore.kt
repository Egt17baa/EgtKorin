// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.content.Intent
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.provider.MediaStore
import java.io.File

/** MediaStore as [MediaStoreLook] asks it: its rows by path, each with the generation of its last change. */
internal class FakeMediaStore : ProviderClient {
    private val rows = sortedMapOf<String, Long>(String.CASE_INSENSITIVE_ORDER)
    private var generation = 10L

    /** Of the volume; null: there is none with that name. */
    var version: String? = "one"

    /** What the query does in place of answering. */
    var broken: (() -> Cursor?)? = null

    /** The filter of each query. */
    val asked = mutableListOf<Bundle>()

    /** [path] added, changed, renamed to or moved to: nothing says its date. */
    fun put(path: File) {
        rows[path.path] = ++generation
    }

    fun remove(path: File) {
        checkNotNull(rows.remove(path.path)) { "$path is not listed" }
    }

    override fun query(
        uri: Uri,
        columns: Array<String>,
        filter: Bundle?,
        signal: CancellationSignal,
    ): Cursor? {
        check(uri == MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)) { "asked $uri" }
        check(columns.toList() == listOf(MediaStore.MediaColumns.GENERATION_MODIFIED)) { columns.joinToString() }
        asked += filter!!
        broken?.let { return it() }
        val ends = filter.getStringArray(ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS)!!.toList().chunked(2)
        val order = String.CASE_INSENSITIVE_ORDER
        return MatrixCursor(columns).apply {
            for ((path, moved) in rows) {
                if (ends.any { (from, to) -> order.compare(path, from) >= 0 && order.compare(path, to) < 0 }) {
                    addRow(arrayOf<Any>(moved))
                }
            }
        }
    }

    override fun call(
        method: String,
        extras: Bundle,
    ): Bundle? {
        check(method == "get_version") { "called $method" }
        check(extras.getString(Intent.EXTRA_TEXT) == MediaStore.VOLUME_EXTERNAL_PRIMARY)
        return Bundle().apply { putString(Intent.EXTRA_TEXT, version) }
    }

    override fun openTyped(
        uri: Uri,
        signal: CancellationSignal,
    ): AssetFileDescriptor? = error("opened $uri")

    override fun openAsset(
        uri: Uri,
        mode: String,
        signal: CancellationSignal,
    ): AssetFileDescriptor? = error("opened $uri")

    override fun close() = Unit
}
