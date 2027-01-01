// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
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
import org.robolectric.Shadows.shadowOf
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

    /** The app whose report is saved. */
    private var name = ""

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
        name = app.packageName
        val changed = changedBySaving()
        assertEquals("the database", emptySet<String>(), changed.keys)
    }

    /** With the analysis of apps on, its row is written again, as by «Volver a analizar», and nothing else is. */
    @Test
    fun with_the_analysis_on_only_its_row_is_written_again() {
        val apk = tmp.newFile("base.apk").apply { writeText("made up") }
        val info = PackageInfo().apply { packageName = OTHER_APP }
        info.applicationInfo =
            ApplicationInfo().apply {
                packageName = OTHER_APP
                sourceDir = apk.path
            }
        shadowOf(app.packageManager).installPackage(info)
        name = OTHER_APP

        fun analyse() = runBlocking { app.graph.appScanner.scanPackages(listOf(OTHER_APP), force = true) }
        runBlocking { app.graph.settings.update { it.copy(appScanEnabled = true) } }
        analyse()
        val again = changes { analyse() }
        val saved = changedBySaving()
        assertEquals("its row, by an analysis", mapOf("app_scan_results" to 1), again.mapValues { it.value.size })
        assertEquals("the same by a report", mapOf("app_scan_results" to 1), saved.mapValues { it.value.size })
    }

    /** What [step] changes of the database: of each table, the rows that were not there. */
    private fun changes(step: () -> Unit): Map<String, List<String>> {
        val before = rows()
        step()
        val new = rows().mapValues { (table, now) -> now - before[table].orEmpty().toSet() }
        return new.filterValues { it.isNotEmpty() }
    }

    private fun changedBySaving(): Map<String, List<String>> = changes(::saves)

    /** Saves a report, and nothing but the database may have changed. */
    private fun saves() {
        val document = tmp.newFile()
        Documents.file = document
        Robolectric.buildContentProvider(Documents::class.java).create(AUTHORITY)
        val settings =
            runBlocking {
                app.graph.settings.settings
                    .first()
            }
        val files = files(app)
        ShadowLog.clear()

        val uri = Uri.parse("content://$AUTHORITY/1")
        app.graph.reports.save(name, uri)
        val end =
            runBlocking {
                withTimeout(WAIT_MS) {
                    app.graph.reports.state
                        .first { it.saving == null }
                }.ended.getValue(name)
            }
        assertTrue("$end", end.saved is Saved.Done)
        val text = document.readText()
        assertTrue(text, "«$name»" in text)
        assertTrue(text, text.startsWith("Datos técnicos leídos por EgtKorin "))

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
        assertTrue("the permission goes with the activity", Documents.kept)
        assertEquals("none is left", emptyList<Any>(), app.contentResolver.persistedUriPermissions)
        val telling = listOf("report", "$uri", name)
        val told = logged.filter { line -> telling.any { it in line.msg.lowercase() } }
        assertEquals("the log", emptyList<Any>(), told)
    }

    /** A process that died while it saved: what Android keeps of it goes at the next start, before any screen. */
    @Test
    fun a_permission_left_by_a_dead_process_goes_at_the_start() {
        val documents = KeptDocuments(app.contentResolver)
        documents.keep(Uri.parse("content://$AUTHORITY/1"))
        documents.keep(Uri.parse("content://$AUTHORITY/2"))
        assertEquals(2, app.contentResolver.persistedUriPermissions.size)
        app.onCreate()
        assertEquals(emptyList<Any>(), app.contentResolver.persistedUriPermissions)
    }

    /** Some providers give none that lasts: the save goes on with the one it has. */
    @Test
    fun a_provider_that_keeps_no_permission_stops_nothing() {
        val none =
            object : ContentResolver(app) {
                override fun takePersistableUriPermission(
                    uri: Uri,
                    modeFlags: Int,
                ) = throw SecurityException()

                override fun releasePersistableUriPermission(
                    uri: Uri,
                    modeFlags: Int,
                ) = throw SecurityException()
            }
        ShadowLog.clear()
        KeptDocuments(none).apply { keep(Uri.EMPTY) }.release(Uri.EMPTY)
        assertEquals(emptyList<Any>(), ShadowLog.getLogs().filter { it.tag == "EgtKorin" })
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
        ): ParcelFileDescriptor {
            kept =
                RuntimeEnvironment
                    .getApplication()
                    .contentResolver.persistedUriPermissions
                    .any { it.uri == uri }
            return ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode))
        }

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

            /** The app had a permission over it that lasts when it was last opened. */
            var kept = false
        }
    }

    private companion object {
        const val AUTHORITY = "io.example.documents"
        const val OTHER_APP = "com.example.madeup"
        const val WAIT_MS = 60_000L
    }
}
