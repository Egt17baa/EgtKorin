// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** A held quarantine row with every column set; tests change what they need with `copy`. */
internal fun quarantineRow(
    id: String,
    addedMs: Long = 1_000,
) = QuarantineEntity(
    id = id,
    storedName = "$id.q",
    originalName = "a.apk",
    originalDir = "/storage/emulated/0/Download",
    origin = QuarantineOrigin.PATH,
    addedMs = addedMs,
    reason = QuarantineReason.KNOWN_MALWARE,
    findings = emptyList(),
    sha256 = "cd".repeat(32),
    size = 2_048,
    state = QuarantineState.HELD,
    restoreTarget = null,
    restoreDev = null,
    restoreIno = null,
    alertedKind = null,
)

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QuarantineDaoTest {
    private lateinit var db: AppDatabase

    @Before
    fun open() {
        db =
            Room
                .inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java)
                .allowMainThreadQueries()
                .build()
    }

    @After
    fun close() = db.close()

    @Test
    fun `quarantine_rows_roundtrip - every field survives, newest first, delete removes one`() =
        runBlocking {
            val dao = db.quarantine()
            val picked =
                quarantineRow("p", addedMs = 2_000).copy(
                    originalName = "Ünï \"x\".pdf",
                    originalDir = null,
                    origin = QuarantineOrigin.PICKED,
                    reason = QuarantineReason.RISK_BY_USER,
                    findings = listOf(FileFinding("pdf_javascript", null), FileFinding("embedded_apk", "a/b.apk")),
                    state = QuarantineState.RESTORING,
                    restoreTarget = "/storage/emulated/0/Download/x (restaurado).pdf",
                    restoreDev = 64_768,
                    restoreIno = 1L shl 40,
                    alertedKind = "KNOWN_MALWARE",
                )
            dao.upsert(quarantineRow("h"))
            dao.upsert(picked)

            assertEquals(picked, dao.get("p"))
            assertNull(dao.get("missing"))
            assertEquals(listOf("p", "h"), dao.observeAll().first().map { it.id })

            dao.upsert(picked.copy(state = QuarantineState.HELD, restoreTarget = null))
            assertEquals(QuarantineState.HELD, dao.get("p")?.state)
            assertNull(dao.get("p")?.restoreTarget)

            dao.delete("p")
            dao.delete("missing")
            assertEquals(listOf("h"), dao.observeAll().first().map { it.id })
        }

    @Test
    fun `quarantine_in_state_filters - only rows in the named states, none for an empty list`() =
        runBlocking {
            val dao = db.quarantine()
            QuarantineState.entries.forEach { dao.upsert(quarantineRow(it.name).copy(state = it)) }

            assertEquals(
                listOf("DELETING", "MOVING", "RESTORING"),
                dao
                    .inState(listOf(QuarantineState.MOVING, QuarantineState.RESTORING, QuarantineState.DELETING))
                    .map { it.id }
                    .sorted(),
            )
            assertEquals(listOf("HELD"), dao.inState(listOf(QuarantineState.HELD)).map { it.id })
            assertEquals(emptyList<String>(), dao.inState(emptyList()).map { it.id })
        }

    @Test
    fun `restored_files_put_get_delete - put replaces by path`() =
        runBlocking {
            val dao = db.restoredFiles()
            dao.put(RestoredFileEntity("/s/a.apk", "ab".repeat(32), restoredMs = 1))
            dao.put(RestoredFileEntity("/s/b.apk", "cd".repeat(32), restoredMs = 2))
            dao.put(RestoredFileEntity("/s/a.apk", "ef".repeat(32), restoredMs = 3))

            assertEquals(RestoredFileEntity("/s/a.apk", "ef".repeat(32), 3), dao.get("/s/a.apk"))

            dao.delete("/s/a.apk")

            assertNull(dao.get("/s/a.apk"))
            assertEquals(RestoredFileEntity("/s/b.apk", "cd".repeat(32), 2), dao.get("/s/b.apk"))
        }
}
