// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Intent
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException

/**
 * «Another app's» documents for the emulator tests of «Analizar archivo» and «Compartir con EgtKorin» (spec Plan 5b
 * §5.8, Task 27; Task 24's device items). It lives in the test APK only (`src/androidTest/AndroidManifest.xml`), so it
 * runs in the test package's own process and uid: for the app it is a foreign provider. It is a plain exported
 * [ContentProvider] with the `DOCUMENTS_PROVIDER` filter (so `DocumentsContract.isDocumentUri` is true for its URIs)
 * that answers the few calls the app makes: `query` (`DISPLAY_NAME`, `SIZE`, `FLAGS`), `openFile` and
 * `DocumentsContract.deleteDocument` (`call("android:deleteDocument")`). A real `DocumentsProvider` would refuse the
 * app (its reads need `MANAGE_DOCUMENTS` unless granted by a picker); this one lets the tests reach each path.
 *
 * A document's id says how it behaves:
 * - `doc-…`: an ordinary document, deletable and writable;
 * - `nowt-…`: refuses mode `"wt"` (`FileNotFoundException`), as some providers do: the app must fall back to `"w"`;
 * - `ro-…`: says it can be deleted but refuses the delete with a `SecurityException` (a share granted read-only);
 * - `nodelete-…`: no `FLAG_SUPPORTS_DELETE`;
 * - `stuck-…`: its read never ends (a pipe nobody writes) until [METHOD_RELEASE].
 *
 * The test drives it with [call]: [METHOD_PUT] (bytes), [METHOD_CREATE] (empty), [METHOD_READ], [METHOD_EXISTS],
 * [METHOD_MODES] (the open modes asked of a document, in order), [METHOD_GRANT] (the provider grants the app read
 * access to a document, as a sharing app does), [METHOD_RELEASE] and [METHOD_RESET]. Test-only: never in the app.
 */
class TestDocumentsProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val id = idOf(uri)
        val file = fileOf(id)
        if (!file.exists() && !id.startsWith(STUCK)) throw FileNotFoundException("no document $id")
        val columns = projection ?: DEFAULT_COLUMNS
        val cursor = MatrixCursor(columns)
        val row =
            columns.map<String, Any?> { column ->
                when (column) {
                    OpenableColumns.DISPLAY_NAME, Document.COLUMN_DISPLAY_NAME -> nameOf(id)
                    OpenableColumns.SIZE, Document.COLUMN_SIZE -> if (id.startsWith(STUCK)) null else file.length()
                    Document.COLUMN_FLAGS -> flagsOf(id)
                    Document.COLUMN_DOCUMENT_ID -> id
                    Document.COLUMN_MIME_TYPE -> MIME
                    else -> null
                }
            }
        cursor.addRow(row.toTypedArray())
        return cursor
    }

    override fun getType(uri: Uri): String = MIME

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        val id = idOf(uri)
        synchronized(LOCK) { modes.getOrPut(id) { mutableListOf() } += mode }
        if (id.startsWith(STUCK) && mode == "r") {
            val (read, write) = ParcelFileDescriptor.createPipe()
            synchronized(LOCK) { stuck += write }
            return read
        }
        if (id.startsWith(NO_WT) && mode == "wt") throw FileNotFoundException("mode wt is not supported here")
        val file = fileOf(id)
        if (mode == "r" && !file.exists()) throw FileNotFoundException("no document $id")
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode))
    }

    @Suppress("CyclomaticComplexMethod", "ReturnCount") // One branch per test method; the delete answers null.
    override fun call(
        method: String,
        arg: String?,
        extras: Bundle?,
    ): Bundle? {
        val out = Bundle()
        when (method) {
            DELETE_DOCUMENT -> {
                @Suppress("DEPRECATION") // getParcelable(String, Class) needs API 33; this runs on 34+ anyway.
                val target = extras?.getParcelable<Uri>(EXTRA_URI)
                requireNotNull(target) { "no document URI" }
                val id = idOf(target)
                if (id.startsWith(READ_ONLY)) throw SecurityException("read-only grant: $id cannot be deleted")
                // As DocumentsProvider.call does with a FileNotFoundException (the only kinds a binder carries).
                check(fileOf(id).delete()) { "Failed call $method: no document $id" }
                return null
            }

            METHOD_PUT -> {
                val file = fileOf(checkNotNull(arg))
                file.parentFile?.mkdirs()
                file.writeBytes(extras?.getByteArray(EXTRA_BYTES) ?: ByteArray(0))
            }

            METHOD_CREATE -> {
                val file = fileOf(checkNotNull(arg))
                file.parentFile?.mkdirs()
                file.writeBytes(ByteArray(0))
            }

            METHOD_READ -> {
                val file = fileOf(checkNotNull(arg))
                if (file.exists()) out.putByteArray(EXTRA_BYTES, file.readBytes())
            }

            METHOD_EXISTS -> {
                out.putBoolean(EXTRA_EXISTS, fileOf(checkNotNull(arg)).exists())
            }

            METHOD_MODES -> {
                val list = synchronized(LOCK) { modes[checkNotNull(arg)].orEmpty().toList() }
                out.putStringArrayList(EXTRA_MODES, ArrayList(list))
            }

            METHOD_GRANT -> {
                val ctx = checkNotNull(context)
                val target = extras?.getString(EXTRA_PACKAGE) ?: error("no package")
                ctx.grantUriPermission(target, uriOf(checkNotNull(arg)), Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }

            METHOD_RELEASE -> {
                val pipes = synchronized(LOCK) { stuck.toList().also { stuck.clear() } }
                pipes.forEach { pipe ->
                    try {
                        pipe.close()
                    } catch (_: IOException) {
                        // Already closed: the reader gave up.
                    }
                }
                out.putInt(EXTRA_COUNT, pipes.size)
            }

            METHOD_RESET -> {
                docsDir().deleteRecursively()
                synchronized(LOCK) { modes.clear() }
            }

            else -> {
                return super.call(method, arg, extras)
            }
        }
        return out
    }

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = null

    override fun delete(
        uri: Uri,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    private fun docsDir(): File = File(checkNotNull(context).filesDir, "e2e-documents")

    private fun fileOf(id: String): File {
        require(ID.matches(id)) { "not a test document id: $id" }
        return File(docsDir(), id)
    }

    private fun flagsOf(id: String): Int =
        when {
            id.startsWith(NO_DELETE) -> Document.FLAG_SUPPORTS_WRITE
            else -> Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_WRITE
        }

    companion object {
        const val AUTHORITY = "io.github.egt17baa.egtkorin.test.documents"
        const val MIME = "application/octet-stream"
        const val DELETE_DOCUMENT = "android:deleteDocument"

        /** `DocumentsContract.EXTRA_URI` (hidden): the document `deleteDocument` names. */
        const val EXTRA_URI = "uri"
        const val METHOD_PUT = "e2e-put"
        const val METHOD_CREATE = "e2e-create"
        const val METHOD_READ = "e2e-read"
        const val METHOD_EXISTS = "e2e-exists"
        const val METHOD_MODES = "e2e-modes"
        const val METHOD_GRANT = "e2e-grant"
        const val METHOD_RELEASE = "e2e-release"
        const val METHOD_RESET = "e2e-reset"
        const val EXTRA_BYTES = "bytes"
        const val EXTRA_EXISTS = "exists"
        const val EXTRA_MODES = "modes"
        const val EXTRA_PACKAGE = "package"
        const val EXTRA_COUNT = "count"
        const val DOC = "doc-"
        const val NO_WT = "nowt-"
        const val READ_ONLY = "ro-"
        const val NO_DELETE = "nodelete-"
        const val STUCK = "stuck-"

        private val ID = Regex("[a-z0-9][a-z0-9.-]{0,63}")
        private val DEFAULT_COLUMNS =
            arrayOf(
                Document.COLUMN_DOCUMENT_ID,
                Document.COLUMN_DISPLAY_NAME,
                Document.COLUMN_SIZE,
                Document.COLUMN_FLAGS,
                Document.COLUMN_MIME_TYPE,
            )
        private val LOCK = Any()
        private val modes = mutableMapOf<String, MutableList<String>>()
        private val stuck = mutableListOf<ParcelFileDescriptor>()

        /** The document URI of [id] (`content://<authority>/document/<id>`). */
        fun uriOf(id: String): Uri = DocumentsContract.buildDocumentUri(AUTHORITY, id)

        /** The name a document shows: its id without the behaviour prefix. */
        fun nameOf(id: String): String = id.substringAfter('-')

        private fun idOf(uri: Uri): String = DocumentsContract.getDocumentId(uri)
    }
}
