// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The app's own classes, as [AppGraph] puts them together, share one door ([ForeignProviders]): a delete or a write
 * that one of them left inside a provider is seen by the others, which then leave the document alone.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OneDoorTest {
    private val app = RuntimeEnvironment.getApplication()
    private val graph by lazy { AppGraph(app) }

    @Before
    fun provider() {
        SlowProvider.start(File(app.cacheDir, "document"))
        Robolectric.setupContentProvider(SlowProvider::class.java, SlowProvider.AUTHORITY)
    }

    @After
    fun close() {
        SlowProvider.go.countDown()
        graph.db.close()
        app.deleteDatabase(AppDatabase.NAME)
    }

    @Test
    fun `a_delete_left_inside_is_seen_by_save_as - nothing is written into its document`() =
        runBlocking {
            hold()
            val deletion = graph.providerGate.delete(DOCUMENT, SHORT_MS, DocumentMark(null, null))
            assertEquals("nobody waits for it any more", Deletion.UNKNOWN, deletion)
            assertTrue("it is inside", SlowProvider.entered.await(LONG_S, TimeUnit.SECONDS))

            val outcome = graph.saveAsRestore.restore(ID, DOCUMENT)

            assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), outcome.result)
            assertEquals("the document is not opened", emptyList<String>(), SlowProvider.modes.toList())
            assertEquals(QuarantineState.HELD, graph.quarantine.row(ID)?.state)
        }

    @Test
    fun `a_write_inside_is_seen_by_a_move - until it returns`() =
        runBlocking {
            hold()
            assertFalse("nothing is inside yet", graph.providerGate.inside(DOCUMENT))
            val saving = async(Dispatchers.IO) { graph.saveAsRestore.restore(ID, DOCUMENT) }
            try {
                assertTrue("it is inside", SlowProvider.entered.await(LONG_S, TimeUnit.SECONDS))
                assertTrue("the gate of a move sees it", graph.providerGate.inside(DOCUMENT))
            } finally {
                SlowProvider.go.countDown()
            }
            saving.await()
            assertFalse("it has returned", graph.providerGate.inside(DOCUMENT))
        }

    /** A picked file in the app's own quarantine. */
    private suspend fun hold() {
        val dir = File(app.noBackupFilesDir, "quarantine").apply { mkdirs() }
        File(dir, "$ID.q").writeText(CONTENT)
        val digest = MessageDigest.getInstance("SHA-256").digest(CONTENT.toByteArray())
        val row =
            QuarantineEntity(
                id = ID,
                storedName = "$ID.q",
                originalName = "made-up.bin",
                originalDir = null,
                origin = QuarantineOrigin.PICKED,
                addedMs = 1L,
                reason = QuarantineReason.KNOWN_MALWARE,
                findings = emptyList(),
                sha256 = digest.joinToString("") { "%02x".format(it) },
                size = CONTENT.length.toLong(),
                state = QuarantineState.HELD,
                restoreTarget = null,
                restoreDev = null,
                restoreIno = null,
                alertedKind = null,
            )
        graph.db.quarantine().upsert(row)
        assertTrue("the held file is where the quarantine keeps it", graph.quarantine.storedFile(row).isFile)
    }

    private companion object {
        const val ID = "held1"
        const val CONTENT = "a made-up file"
        const val SHORT_MS = 1_000L
        const val LONG_S = 20L
        val DOCUMENT: Uri = Uri.parse("content://${SlowProvider.AUTHORITY}/document/1")
    }
}

/** Another app's provider with one empty document: the first write or delete of it does not return until [go]. */
class SlowProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        modes += mode
        if (mode != "r") inside()
        return ParcelFileDescriptor.open(target, ParcelFileDescriptor.parseMode(mode))
    }

    override fun call(
        method: String,
        arg: String?,
        extras: Bundle?,
    ): Bundle {
        inside()
        return Bundle()
    }

    private fun inside() {
        if (first.compareAndSet(true, false)) {
            entered.countDown()
            go.await()
        }
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor = MatrixCursor(arrayOf(OpenableColumns.SIZE)).apply { addRow(arrayOf<Any?>(target.length())) }

    override fun getType(uri: Uri): String? = null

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

    companion object {
        const val AUTHORITY = "slow.provider.test"
        lateinit var target: File
        val modes = CopyOnWriteArrayList<String>()

        private val first = AtomicBoolean()

        @Volatile var entered = CountDownLatch(1)

        @Volatile var go = CountDownLatch(1)

        fun start(document: File) {
            target = document.apply { writeText("") }
            modes.clear()
            first.set(true)
            entered = CountDownLatch(1)
            go = CountDownLatch(1)
        }
    }
}
