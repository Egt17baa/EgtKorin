// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class EnumConvertersTest {
    private val c = EnumConverters()
    private val unknown = listOf("NOPE", "", "complete", " COMPLETE", "HELD ")

    @Test
    fun `every_value_roundtrips - each enum is stored as its name and read back`() {
        ScanStatus.entries.forEach { assertEquals(it, c.toScanStatus(c.fromScanStatus(it))) }
        AppVerdict.entries.forEach { assertEquals(it, c.toAppVerdict(c.fromAppVerdict(it))) }
        ScanFailure.entries.forEach { assertEquals(it, c.toScanFailure(c.fromScanFailure(it))) }
        FileVerdict.entries.forEach { assertEquals(it, c.toFileVerdict(c.fromFileVerdict(it))) }
        FileStatus.entries.forEach { assertEquals(it, c.toFileStatus(c.fromFileStatus(it))) }
        MoveFailure.entries.forEach { assertEquals(it, c.toMoveFailure(c.fromMoveFailure(it))) }
        QuarantineOrigin.entries.forEach { assertEquals(it, c.toQuarantineOrigin(c.fromQuarantineOrigin(it))) }
        QuarantineReason.entries.forEach { assertEquals(it, c.toQuarantineReason(c.fromQuarantineReason(it))) }
        QuarantineState.entries.forEach { assertEquals(it, c.toQuarantineState(c.fromQuarantineState(it))) }
        WatchLevel.entries.forEach { assertEquals(it, c.toWatchLevel(c.fromWatchLevel(it))) }
        WatchState.entries.forEach { assertEquals(it, c.toWatchState(c.fromWatchState(it))) }
        MonitoringMark.entries.forEach { assertEquals(it, c.toMonitoringMark(c.fromMonitoringMark(it))) }
        StalkerwareMatch.entries.forEach { assertEquals(it, c.toStalkerwareMatch(c.fromStalkerwareMatch(it))) }
        assertNull(c.toWatchLevel(c.fromWatchLevel(null)))
        assertNull(c.toMonitoringMark(c.fromMonitoringMark(null)))
        assertNull(c.toStalkerwareMatch(c.fromStalkerwareMatch(null)))
        assertEquals("HASHED", c.fromScanStatus(ScanStatus.HASHED))
        assertEquals("PROVIDER_REFUSED_DELETE", c.fromMoveFailure(MoveFailure.PROVIDER_REFUSED_DELETE))
        assertNull(c.fromScanFailure(null))
        assertNull(c.toScanFailure(null))
        assertNull(c.fromMoveFailure(null))
        assertNull(c.toMoveFailure(null))
    }

    @Test
    fun `unknown_value_reads_as_the_safe_default - never an exception`() {
        for (v in unknown) {
            assertEquals(v, ScanStatus.FAILED, c.toScanStatus(v))
            assertEquals(v, AppVerdict.UNSCANNED, c.toAppVerdict(v))
            assertNull(v, c.toScanFailure(v))
            assertEquals(v, FileVerdict.UNSCANNED, c.toFileVerdict(v))
            assertEquals(v, FileStatus.FAILED, c.toFileStatus(v))
            assertNull(v, c.toMoveFailure(v))
            assertEquals(v, QuarantineOrigin.PICKED, c.toQuarantineOrigin(v))
            assertEquals(v, QuarantineReason.RISK_BY_USER, c.toQuarantineReason(v))
            assertEquals(v, QuarantineState.HELD, c.toQuarantineState(v))
            assertNull(v, c.toWatchLevel(v))
            assertEquals(v, WatchState.PENDING, c.toWatchState(v))
            assertNull(v, c.toMonitoringMark(v))
            assertNull(v, c.toStalkerwareMatch(v))
        }
    }

    @Test
    fun `unknown_enum_values_read_tolerantly - one row per column with NOPE written by hand`() =
        runBlocking {
            val db =
                Room
                    .inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java)
                    .allowMainThreadQueries()
                    .build()
            try {
                storeOneNopePerColumn(db)

                val apps = db.appScans().all().associateBy { it.packageName }
                assertEquals(appRow("status").copy(status = ScanStatus.FAILED), apps["status"])
                assertEquals(appRow("verdict").copy(verdict = AppVerdict.UNSCANNED), apps["verdict"])
                assertEquals(appRow("failure").copy(failure = null), apps["failure"])
                assertEquals(appRow("watchLevel").copy(watchLevel = null), apps["watchLevel"])
                assertEquals(appRow("watchState").copy(watchState = WatchState.PENDING), apps["watchState"])
                assertEquals(appRow("monitoringMark").copy(monitoringMark = null), apps["monitoringMark"])
                assertEquals(appRow("stalkerwareMatch").copy(stalkerwareMatch = null), apps["stalkerwareMatch"])
                assertEquals("not a list of values: not compared", null, apps["pairValues"]?.pairValues)
                assertEquals(appRow("pairValues").copy(pairValues = null), apps["pairValues"])
                assertEquals(appRow("good"), apps["good"])
                assertEquals(
                    APP_COLUMNS.size + 1,
                    db
                        .appScans()
                        .observeAll()
                        .first()
                        .size,
                )

                val files = db.fileScans().all().associateBy { it.path }
                assertEquals(stuck("verdict").copy(verdict = FileVerdict.UNSCANNED), files["verdict"])
                assertEquals(stuck("status").copy(status = FileStatus.FAILED), files["status"])
                assertEquals(stuck("moveFailure").copy(moveFailure = null), files["moveFailure"])
                assertEquals(
                    3,
                    db
                        .fileScans()
                        .observeAll()
                        .first()
                        .size,
                )

                val q = db.quarantine()
                assertEquals(held("origin").copy(origin = QuarantineOrigin.PICKED), q.get("origin"))
                assertEquals(held("reason").copy(reason = QuarantineReason.RISK_BY_USER), q.get("reason"))
                assertEquals(held("state").copy(state = QuarantineState.HELD), q.get("state"))
                assertEquals(3, q.observeAll().first().size)
                // A state nobody knows is held for display only: recovery, which asks for the states it acts on,
                // never receives it.
                val recovering = listOf(QuarantineState.MOVING, QuarantineState.RESTORING, QuarantineState.DELETING)
                assertEquals(emptyList<String>(), q.inState(recovering).map { it.id })
            } finally {
                db.close()
            }
        }

    /** One row per enum column, keyed by the column's name, with `'NOPE'` written in that column; one good app row. */
    private suspend fun storeOneNopePerColumn(db: AppDatabase) {
        val sql = db.openHelper.writableDatabase
        APP_COLUMNS.forEach { db.appScans().upsert(appRow(it)) }
        db.appScans().upsert(appRow("good"))
        val fileColumns = listOf("verdict", "status", "moveFailure")
        fileColumns.forEach { db.fileScans().upsert(stuck(it)) }
        val quarantineColumns = listOf("origin", "reason", "state")
        quarantineColumns.forEach { db.quarantine().upsert(held(it)) }
        APP_COLUMNS.forEach { sql.execSQL("UPDATE app_scan_results SET $it = 'NOPE' WHERE packageName = '$it'") }
        fileColumns.forEach { sql.execSQL("UPDATE file_scan_results SET $it = 'NOPE' WHERE path = '$it'") }
        quarantineColumns.forEach { sql.execSQL("UPDATE quarantine SET $it = 'NOPE' WHERE id = '$it'") }
    }

    /** A file row whose nullable enum is set, so reading it as null is seen. */
    private fun stuck(path: String) = fileRow(path).copy(moveFailure = MoveFailure.NO_SPACE)

    /** A quarantine row whose origin is not the unknown-value default, so the default is seen. */
    private fun held(id: String) = quarantineRow(id).copy(origin = QuarantineOrigin.PATH)

    private fun appRow(pkg: String) =
        AppScanResultEntity(
            packageName = pkg,
            label = pkg,
            versionName = null,
            versionCode = 1,
            lastUpdateTime = 5,
            pathsKey = "/data/app/$pkg/base.apk",
            files = emptyList(),
            system = false,
            fullAnalysis = true,
            status = ScanStatus.COMPLETE,
            failure = ScanFailure.TIME_LIMIT,
            verdict = AppVerdict.HIGH,
            reasons = emptyList(),
            trackers = emptyList(),
            trackerIssues = emptyList(),
            signingDigest = null,
            hashesListAtUnix = 100,
            scannedAtMs = 9,
            watchLevel = WatchLevel.CAPABLE,
            watchState = WatchState.KNOWN,
            monitoringMark = MonitoringMark.OTHER,
            pairValues = listOf("0a".repeat(32)),
            stalkerwareMatch = StalkerwareMatch.PAIR,
            stalkerwareListAtUnix = 100,
        )

    @Test
    fun `pair_values_tell_none_from_not_read`() {
        val pairs = PairValuesConverter()
        val value = "0a".repeat(32)
        for (values in listOf(null, emptyList(), listOf(value, value.reversed()))) {
            assertEquals(values, pairs.jsonToPairValues(pairs.pairValuesToJson(values)))
        }
        for (cell in listOf("", "NOPE", "{}", "[\"NOPE\"]", "[\"${value.uppercase()}\"]", "[\"$value\",null]")) {
            assertNull(cell, pairs.jsonToPairValues(cell))
        }
    }

    private companion object {
        /** The app columns that read tolerantly: every enum, and the pair values. */
        val APP_COLUMNS =
            listOf(
                "status",
                "verdict",
                "failure",
                "watchLevel",
                "watchState",
                "monitoringMark",
                "stalkerwareMatch",
                "pairValues",
            )
    }
}
