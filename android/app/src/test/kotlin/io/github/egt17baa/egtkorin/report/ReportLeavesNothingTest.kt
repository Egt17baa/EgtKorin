// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import io.github.egt17baa.egtkorin.EgtKorinApplication
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File

/** The saver as the app builds it, with the database and the settings of the app: what a save leaves behind. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class ReportLeavesNothingTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val app get() = RuntimeEnvironment.getApplication() as EgtKorinApplication

    /** Every row of every table. */
    private fun rows(): Map<String, List<String>> {
        val db = app.graph.db.openHelper.readableDatabase

        fun all(query: String): List<String> =
            db.query(query).use { c ->
                buildList {
                    while (c.moveToNext()) add((0 until c.columnCount).joinToString("|") { "${c.getString(it)}" })
                }
            }
        return all("SELECT name FROM sqlite_master WHERE type = 'table'").associateWith { all("SELECT * FROM `$it`") }
    }

    /** What every file of the app holds, but for the database, which [rows] reads. */
    private fun files(context: Context): Map<String, String> =
        File(context.applicationInfo.dataDir)
            .walk()
            .filter { it.isFile && "/databases/" !in it.path }
            .associate { it.path to it.readBytes().toHexString() }

    @Test
    fun nothing_records_that_a_report_was_made() {
        val document = tmp.newFile()
        Documents.file = document
        Robolectric.buildContentProvider(Documents::class.java).create(AUTHORITY)
        val settings =
            runBlocking {
                app.graph.settings.settings
                    .first()
            }
        val before = rows()
        val files = files(app)
        ShadowLog.clear()

        val uri = Uri.parse("content://$AUTHORITY/1")
        app.graph.reports.save(app.packageName, uri)
        val end =
            runBlocking {
                withTimeout(WAIT_MS) {
                    app.graph.reports.state
                        .first { it.saving == null }
                }.ended.getValue(app.packageName)
            }
        assertTrue("$end", end.saved is Saved.Done)
        val text = document.readText()
        assertTrue(text, "«${app.packageName}»" in text)
        assertTrue(text, text.startsWith("Datos técnicos leídos por EgtKorin "))

        assertEquals("the database", before, rows())
        assertEquals(
            "the settings",
            settings,
            runBlocking {
                app.graph.settings.settings
                    .first()
            },
        )
        assertEquals("the files of the app", files, files(app))
        val logged = ShadowLog.getLogs().filter { it.tag == "EgtKorin" }
        val telling = listOf("report", "$uri", app.packageName)
        val told = logged.filter { line -> telling.any { it in line.msg.lowercase() } }
        assertEquals("the log", emptyList<Any>(), told)
    }

    /** A provider of documents with one, [file]. */
    class Documents : ContentProvider() {
        override fun onCreate() = true

        override fun query(
            uri: Uri,
            projection: Array<out String>?,
            selection: String?,
            selectionArgs: Array<out String>?,
            sortOrder: String?,
        ): Cursor = MatrixCursor(arrayOf(OpenableColumns.SIZE)).apply { addRow(arrayOf<Any>(file.length())) }

        override fun openFile(
            uri: Uri,
            mode: String,
        ): ParcelFileDescriptor = ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode))

        override fun getType(uri: Uri) = "text/plain"

        override fun insert(
            uri: Uri,
            values: ContentValues?,
        ): Uri? = null

        override fun delete(
            uri: Uri,
            selection: String?,
            selectionArgs: Array<out String>?,
        ) = 0

        override fun update(
            uri: Uri,
            values: ContentValues?,
            selection: String?,
            selectionArgs: Array<out String>?,
        ) = 0

        companion object {
            lateinit var file: File
        }
    }

    private companion object {
        const val AUTHORITY = "io.example.documents"
        const val WAIT_MS = 60_000L
    }
}
