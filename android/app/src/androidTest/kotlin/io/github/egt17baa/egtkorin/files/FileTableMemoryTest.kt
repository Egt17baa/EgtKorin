// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Notification
import android.content.Context
import android.os.Build
import android.os.Debug
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.apps.AlertPort
import io.github.egt17baa.egtkorin.apps.AlertSweeper
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.groupsForScreen
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.files.FilesSources
import io.github.egt17baa.egtkorin.ui.files.filesModule
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import kotlin.concurrent.thread

/**
 * The peak of memory of what reads the table of results, with 50 000 rows and with 200 000, on the device: the sweep
 * of the alerts, a pass with a new list of each kind, a pass with nothing new and the state shown at home. Each reads
 * groups, or a page of rows at a time, so four times the rows must not take more memory: a tenth more at most.
 *
 * Each size is measured [TIMES] times and its smallest peak counts: what the collector had not taken away yet is in
 * some of them, and rows held at once would be in all. Every figure is logged, with the Java heap's own.
 *
 * The table is in a database of this test's own, never the app's, and no notification is posted or withdrawn.
 */
@RunWith(AndroidJUnit4::class)
class FileTableMemoryTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var db: AppDatabase

    @Before
    fun open() {
        context.deleteDatabase(DATABASE)
        db = Room.databaseBuilder(context, AppDatabase::class.java, DATABASE).build()
    }

    @After
    fun close() {
        db.close()
        context.deleteDatabase(DATABASE)
    }

    @Test
    fun peak_with_200000_rows_is_that_of_50000() {
        fill(0, WARM_UP)
        everything(WARM_UP) // classes, statements and threads are there before the first measure
        fill(WARM_UP, FEW)
        val few = peaks { everything(FEW) }
        fill(FEW, MANY)
        val many = peaks { everything(MANY) }
        // What it would look like with the rows held at once: it must go over the bar, or the bar would see nothing.
        val held = peaks { runBlocking { assertEquals(FEW, rowsHeld(FEW)) } }
        val line = "fewKb=${few.kb} manyKb=${many.kb} heldKb=${held.kb} of few($few) many($many) held($held)"
        E2e.log("file table memory $line sdk=${Build.VERSION.SDK_INT}")
        assertTrue("too few samples to speak of a peak: $line", (few.all + many.all).all { it.samples >= MIN_SAMPLES })
        val bar = few.kb * (100 + PERCENT_MORE)
        assertTrue("$FEW rows held at once would pass too, so this proves nothing: $line", held.kb * 100 > bar)
        assertTrue(
            "the peak with $MANY rows is over ${100 + PERCENT_MORE} % of that with $FEW: $line",
            many.kb * 100 <= bar,
        )
        E2e.log("$TEST passed peak_with_200000_rows_is_that_of_50000: $line")
    }

    private class Peak(
        val kb: Long,
        val javaKb: Long,
        val samples: Int,
    )

    /** The measures of one size: the smallest peak is the size's. */
    private class Peaks(
        val all: List<Peak>,
    ) {
        val kb = all.minOf { it.kb }

        override fun toString() =
            "kb=${all.joinToString("/") { "${it.kb}" }} javaKb=${all.joinToString("/") { "${it.javaKb}" }} " +
                "samples=${all.joinToString("/") { "${it.samples}" }}"
    }

    private fun peaks(block: () -> Unit) = Peaks(List(TIMES) { peakOf(block) })

    /** The highest PSS of this process while [block] runs, read without rest from another thread. */
    private fun peakOf(block: () -> Unit): Peak {
        repeat(2) {
            Runtime.getRuntime().gc()
            SystemClock.sleep(SETTLE_MS)
        }
        var kb = 0L
        var javaKb = 0L
        var samples = 0
        var running = true
        val lock = Any()
        val sampler =
            thread(name = "table-memory") {
                while (synchronized(lock) { running }) {
                    val now = Debug.getPss()
                    val java = Runtime.getRuntime().run { totalMemory() - freeMemory() } / BYTES_A_KB
                    synchronized(lock) {
                        kb = maxOf(kb, now)
                        javaKb = maxOf(javaKb, java)
                        samples++
                    }
                    SystemClock.sleep(REST_MS)
                }
            }
        try {
            block()
        } finally {
            synchronized(lock) { running = false }
            sampler.join()
        }
        return Peak(kb, javaKb, samples)
    }

    private fun everything(rows: Int) =
        runBlocking(Dispatchers.Default) {
            AlertSweeper(listOf(ledger()), NoPort) { true }.sweep(SweepReason.APP_START)
            queue(LIST + 1).rematchStored()
            val dao = db.fileScans()
            assertEquals("compared with the new list", 0, dao.countNotComparedWith(LIST + 1))
            // As they were, for the next measure.
            db.openHelper.writableDatabase
                .execSQL("UPDATE file_scan_results SET hashesListAtUnix = $LIST, stalkerwareListAtUnix = NULL")
            queue(null).scanPaths(emptyList(), ScanCause.WATCH)
            val sources =
                FilesSources(
                    groups = { volumes -> dao.groupsForScreen(volumes?.roots) },
                    hashListAt = flowOf(LIST),
                    analyzerVersion = flowOf(VERSION),
                )
            val state = filesModule(sources, emptyFlow()) { what, e -> throw AssertionError(what, e) }
            state.first { it.risks == RISKS }
            assertEquals(rows, dao.groups().sumOf { it.total })
        }

    private suspend fun rowsHeld(limit: Int): Int = db.fileScans().under(DIR, "", limit).size

    private fun ledger(): FileAlertLedger {
        val alerts = FileAlerts(context, NoPort)
        return FileAlertLedger(db.fileScans(), db.quarantine(), db.restoredFiles(), alerts) { true }
    }

    /** With a list of each kind of [lists]; null: the one of the rows, and none of the other kind. */
    private fun queue(lists: Long?) =
        FileScanQueue(
            engine = NothingToRead(lists),
            results = db.fileScans(),
            quarantine = quarantine(),
            restored = db.restoredFiles(),
            alerts = { _, _ -> error("nothing to alert") },
            settings = On,
            access = { true },
            hashesListAt = { lists ?: LIST },
            analyzerVersion = { VERSION },
            clock = { SCANNED + 1 },
        )

    private fun quarantine(): Quarantine {
        val own = File(context.cacheDir, "table-memory")
        return Quarantine(
            dir = File(own, "quarantine"),
            dao = db.quarantine(),
            restored = db.restoredFiles(),
            fs = AndroidQuarantineFs(ForeignProviders(context.contentResolver), File(own, "quarantine")),
            results = db.fileScans(),
            sharedRoots = { emptyList() },
            access = { true },
            notices = QuarantineNotices(File(own, "notices")) {},
            saveAsUnsettled = { false },
            clock = { SCANNED },
            ids = { "id" },
            restoredSuffix = { "restored" },
        )
    }

    /** Mostly files with nothing to say; the [RISKS] with something to say are the same whatever the [total]. */
    private fun fill(
        from: Int,
        total: Int,
    ) = runBlocking {
        val dao = db.fileScans()
        if (from == 0) {
            repeat(RISKS) {
                val said = FileFinding("embedded_apk", null)
                val risk = row("$DIR/risk-$it.zip").copy(verdict = FileVerdict.RISK, findings = listOf(said))
                dao.upsert(risk.copy(alertedKind = FileAlertKind.RISK.name))
            }
        }
        val sql = db.openHelper.writableDatabase
        val columns =
            sql.query("PRAGMA table_info(file_scan_results)").use { c ->
                generateSequence { if (c.moveToNext()) c.getString(c.getColumnIndexOrThrow("name")) else null }.toList()
            }
        val others = columns.filter { it != "path" }.joinToString()
        dao.upsert(row(PATTERN))
        sql.execSQL(
            "INSERT INTO file_scan_results (path, $others) " +
                "WITH RECURSIVE n(i) AS (SELECT ${maxOf(from, RISKS)} UNION ALL " +
                "SELECT i + 1 FROM n WHERE i + 1 < $total) " +
                "SELECT '$DIR/d' || (i % 400) || '/file-' || i || '.bin', $others " +
                "FROM n, file_scan_results WHERE path = '$PATTERN'",
        )
        dao.delete(listOf(PATTERN))
    }

    private fun row(path: String) =
        FileScanResultEntity(
            path = path,
            size = 1_024,
            mtimeMs = 1_700_000_000_000,
            sha256 = "ab".repeat(32),
            verdict = FileVerdict.NO_MATCH,
            status = FileStatus.COMPLETE,
            findings = emptyList(),
            issues = emptyList(),
            entries = 0,
            analyzerVersion = VERSION,
            hashesListAtUnix = LIST,
            scannedAtMs = SCANNED,
            moveFailure = null,
            alertedKind = null,
        )

    private object NoPort : AlertPort {
        override fun notify(
            tag: String?,
            id: Int,
            notification: Notification,
        ) = Unit

        override fun cancel(
            tag: String?,
            id: Int,
        ) = Unit

        override fun active(): List<StatusBarNotification> = emptyList()
    }

    private object On : SettingsRepository {
        override val settings = flowOf(Settings(filesEnabled = true))

        override suspend fun update(transform: (Settings) -> Settings) = Unit
    }

    /** Knows no hash, and reads no file. */
    private class NothingToRead(
        private val lists: Long?,
    ) : FileScanEngine {
        override suspend fun open(source: FileSource.Path) = error("a file was read")

        override suspend fun hash(file: OpenedFile) = error("a file was hashed")

        override suspend fun analyze(
            file: OpenedFile,
            hash: FileHash,
        ) = error("a file was analysed")

        override suspend fun knownHashes(sha256s: List<String>) = sha256s.map { false }

        override fun stalkerwareListAt() = lists

        override suspend fun stalkerwareMatch(sha256s: List<String>): StalkerwareMatcher.Answer? =
            lists?.let { at -> StalkerwareMatcher.Answer(at, sha256s.map { false }) }
    }

    private companion object {
        const val TEST = "FileTableMemoryTest"
        const val DATABASE = "table-memory.db"
        const val DIR = "/storage/emulated/0/Documents"
        const val PATTERN = "$DIR/pattern"
        const val WARM_UP = 5_000
        const val FEW = 50_000
        const val MANY = 200_000
        const val PERCENT_MORE = 10
        const val RISKS = 6
        const val LIST = 100L
        const val VERSION = 1
        const val SCANNED = 9L
        const val REST_MS = 20L
        const val SETTLE_MS = 500L
        const val MIN_SAMPLES = 10
        const val TIMES = 3
        const val BYTES_A_KB = 1024
    }
}
