// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.database.Cursor
import android.database.CursorWrapper
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.SupportSQLiteQuery
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import io.github.egt17baa.egtkorin.apps.AlertSweeper
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.fileRow
import io.github.egt17baa.egtkorin.data.groupsForScreen
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.files.FilesSources
import io.github.egt17baa.egtkorin.ui.files.FilesViewModel
import io.github.egt17baa.egtkorin.ui.files.StoredFiles
import io.github.egt17baa.egtkorin.ui.files.filesModule
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.atomic.AtomicLong

/**
 * How many rows of `file_scan_results` each part of the app is handed, and how long it takes, by how many there are:
 * the sweep of the alerts, a pass of the queue with nothing new, the module's state at home and the list of results.
 * None is handed more for a larger table.
 * `EGTKORIN_TABLE_ROWS` (`50000,200000`) measures larger tables than the ones that every run looks at.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileTableCostTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val context = RuntimeEnvironment.getApplication()

    /** The rows that the database handed over since [cost] began. */
    private val handed = AtomicLong()
    private lateinit var db: AppDatabase

    @Before
    fun open() {
        FileAlertTags.forgetMemory()
        val file = File(tmp.root, "table.db")
        db =
            Room
                .databaseBuilder(context, AppDatabase::class.java, file.path)
                .openHelperFactory(CountingFactory(handed))
                .build()
    }

    @After
    fun close() {
        db.close()
        FileAlertTags.forgetMemory()
    }

    @Test
    fun cost_by_rows() {
        var there = 0
        for (total in sizes()) {
            fill(there, total)
            there = total
            sweep()
            log(total, "sweep", cost { sweep() })
            val queue = queue()
            log(total, "pass", cost { runBlocking { queue.scanPaths(emptyList(), ScanCause.WATCH) } })
            log(total, "home", cost { home() })
            log(total, "home_ten_writes", cost(::homeWithWrites))
            log(total, "list", cost(::list))
        }
    }

    /** Photos that arrive five a second outside the watched folders, as a phone that restores its gallery. */
    @Test
    fun cost_of_a_burst_of_photos() =
        runTest {
            val scope = CoroutineScope(backgroundScope.coroutineContext + SupervisorJob())
            val download = tmp.newFolder("Download")
            File(download, "kept.pdf").writeText("bytes")
            val resolver = context.contentResolver
            var walks = 0
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = { true },
                    queue = { true },
                    recovery = { offers ->
                        RecoveryScan(
                            roots = { listOf(WatchedRoot(download, 2)).also { walks++ } },
                            results = FakeFileScanDao(Cutter()),
                            restored = FakeRestoredFileDao(Cutter()),
                            queue = offers,
                            access = { true },
                            looks = quietLooks { testScheduler.currentTime },
                        )
                    },
                    resolver = resolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { _, _ -> Stoppable {} },
                    looks = quietLooks { testScheduler.currentTime },
                    elapsedMs = { testScheduler.currentTime },
                )
            host.start()
            advanceTimeBy(60_000)
            val before = walks
            for (i in 1..PHOTOS) {
                resolver.notifyChange(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL, i.toLong()), null)
                shadowOf(Looper.getMainLooper()).idle()
                advanceTimeBy(1_000L / PHOTOS_A_SECOND)
            }
            advanceTimeBy(60_000)
            println("file_table photos=$PHOTOS what=burst walks=${walks - before}")
            host.stop()
            scope.cancel()
        }

    private fun sizes() = System.getenv("EGTKORIN_TABLE_ROWS")?.split(",")?.map(String::toInt) ?: listOf(300, 3_000)

    private class Cost(
        val rows: Long,
        val ms: Long,
    )

    private fun cost(block: () -> Unit): Cost {
        handed.set(0)
        val start = System.nanoTime()
        block()
        return Cost(handed.get(), (System.nanoTime() - start) / 1_000_000)
    }

    private fun log(
        total: Int,
        what: String,
        cost: Cost,
    ) {
        println("file_table rows=$total what=$what handed=${cost.rows} ms=${cost.ms}")
        assertTrue("$what of $total rows was handed ${cost.rows}", cost.rows <= ENOUGH)
    }

    /** Mostly files with nothing to say; the ones with something to say are the same few whatever the [total]. */
    private fun fill(
        from: Int,
        total: Int,
    ) = runBlocking {
        val dao = db.fileScans()
        if (from == 0) SAID.forEach { dao.upsert(it) }
        val sql = db.openHelper.writableDatabase
        val columns =
            sql.query("PRAGMA table_info(file_scan_results)").use { c ->
                generateSequence { if (c.moveToNext()) c.getString(c.getColumnIndexOrThrow("name")) else null }.toList()
            }
        val others = columns.filter { it != "path" }.joinToString()
        dao.upsert(fileRow(PATTERN))
        sql.execSQL(
            "INSERT INTO file_scan_results (path, $others) " +
                "WITH RECURSIVE n(i) AS (SELECT ${maxOf(from, SAID.size)} UNION ALL " +
                "SELECT i + 1 FROM n WHERE i + 1 < $total) " +
                "SELECT '$DIR/d' || (i % 400) || '/file-' || i || '.bin', $others " +
                "FROM n, file_scan_results WHERE path = '$PATTERN'",
        )
        dao.delete(listOf(PATTERN))
    }

    private fun sweep() {
        val port = AppAlerts.managerPort(context)
        val alerts = FileAlerts(context, port)
        alerts.createChannel()
        val ledger = FileAlertLedger(db.fileScans(), db.quarantine(), db.restoredFiles(), alerts) { true }
        runBlocking { AlertSweeper(listOf(ledger), port) { true }.sweep(SweepReason.APP_START) }
    }

    private fun queue() =
        FileScanQueue(
            engine = NothingToRead,
            results = db.fileScans(),
            quarantine = quarantine(),
            restored = db.restoredFiles(),
            alerts = { _, _ -> error("nothing to alert") },
            settings = On,
            access = { true },
            hashesListAt = { LIST },
            analyzerVersion = { VERSION },
            clock = { SCANNED + 1_000 },
        )

    private fun quarantine() =
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = db.quarantine(),
            restored = db.restoredFiles(),
            fs = FakeQuarantineFs(Cutter()),
            results = db.fileScans(),
            sharedRoots = { listOf(tmp.root) },
            access = { true },
            notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
            saveAsUnsettled = { false },
            clock = { SCANNED },
            ids = { "id" },
            restoredSuffix = { "restored" },
        )

    private fun module() =
        filesModule(
            FilesSources(
                groups = { volumes -> db.fileScans().groupsForScreen(volumes?.roots) },
                hashListAt = flowOf(LIST),
                analyzerVersion = flowOf(VERSION),
            ),
            emptyFlow(),
        ) { what, e -> throw AssertionError(what, e) }

    private fun home() = runBlocking(Dispatchers.Default) { module().first { it.risks == RISKS } }

    /** Ten files stored one after another, as a pass does, with the screen in sight until it tells them all. */
    private fun homeWithWrites() =
        runBlocking(Dispatchers.Default) {
            val seen = MutableStateFlow(0)
            val screen = launch { module().collect { if (it.risks == RISKS) seen.value = it.unscanned } }
            seen.first { it == FAILED }
            val written = List(WRITES) { failed("$DIR/new-$it.bin") }
            written.forEach { db.fileScans().upsert(it) }
            seen.first { it == FAILED + WRITES }
            screen.cancel()
            db.fileScans().delete(written.map { it.path })
        }

    private fun list() =
        runBlocking(Dispatchers.Default) {
            val model = FilesViewModel(StoredFiles(db.fileScans()), flowOf(VERSION), flowOf(LIST), Dispatchers.Default)
            val state = model.state.first { it.loaded }
            check(state.rows.size == RISKS + FAILED) { "${state.rows}" }
            model.close()
        }

    private object On : SettingsRepository {
        override val settings = flowOf(Settings(filesEnabled = true))

        override suspend fun update(transform: (Settings) -> Settings) = Unit
    }

    private object NothingToRead : FileScanEngine {
        override suspend fun open(source: FileSource.Path) = error("read ${source.file}")

        override suspend fun hash(file: OpenedFile) = error("hashed")

        override suspend fun analyze(
            file: OpenedFile,
            hash: FileHash,
        ) = error("analysed")

        override suspend fun knownHashes(sha256s: List<String>) = sha256s.map { false }
    }

    private companion object {
        const val DIR = "/storage/emulated/0/Documents"
        const val PATTERN = "$DIR/pattern"
        const val LIST = 100L
        const val VERSION = 1
        const val SCANNED = 9L
        const val RISKS = 6
        const val FAILED = 2
        const val WRITES = 10
        const val PHOTOS = 5_000

        /** What any may be handed, whatever the size of the table: the groups, and the rows with something to say. */
        const val ENOUGH = 200L
        const val PHOTOS_A_SECOND = 5

        fun failed(path: String) =
            fileRow(path).copy(
                sha256 = null,
                verdict = FileVerdict.UNSCANNED,
                status = FileStatus.FAILED,
                issues = listOf("unreadable"),
            )

        private fun risk(i: Int) =
            fileRow("$DIR/risk-$i.docm").copy(
                verdict = FileVerdict.RISK,
                findings = listOf(FileFinding("office_macro", null)),
                // The first one is for the sweep to alert; the others were already.
                alertedKind = FileAlertKind.RISK.name.takeIf { i > 0 },
            )

        val SAID = List(RISKS, ::risk) + List(FAILED) { failed("$DIR/failed-$it.bin") }
    }
}

/** Counts in [handed] every row that a query of Room moves to. */
private class CountingFactory(
    private val handed: AtomicLong,
) : SupportSQLiteOpenHelper.Factory {
    override fun create(configuration: SupportSQLiteOpenHelper.Configuration): SupportSQLiteOpenHelper {
        val real = FrameworkSQLiteOpenHelperFactory().create(configuration)
        return object : SupportSQLiteOpenHelper by real {
            override val writableDatabase get() = counting(real.writableDatabase)
            override val readableDatabase get() = counting(real.readableDatabase)
        }
    }

    private fun counting(real: SupportSQLiteDatabase): SupportSQLiteDatabase =
        object : SupportSQLiteDatabase by real {
            override fun query(query: SupportSQLiteQuery): Cursor = counted(real.query(query))

            override fun query(
                query: SupportSQLiteQuery,
                cancellationSignal: CancellationSignal?,
            ): Cursor = counted(real.query(query, cancellationSignal))
        }

    private fun counted(real: Cursor): Cursor =
        object : CursorWrapper(real) {
            override fun moveToNext(): Boolean = super.moveToNext().also { if (it) handed.incrementAndGet() }
        }
}
