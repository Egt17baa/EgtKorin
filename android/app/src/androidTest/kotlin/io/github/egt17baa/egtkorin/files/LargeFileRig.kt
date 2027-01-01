// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.os.Debug
import android.os.SystemClock
import androidx.room.Room
import io.github.egt17baa.egtkorin.analyzer.AnalyzerHangProbe
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.LargeFileProgressEntity
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import java.io.Closeable
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** What happens to one page of a large file in a test. */
internal enum class PageFate { READ, ANALYZER_KILLED, APP_GONE }

/** The app's [real] engine, which also counts what is opened and lets a test end a page. */
internal class WatchedEngine(
    private val context: Context,
    private val real: FileScanEngine,
    /** The longest page that is asked for. */
    private val pageMs: Long = LargeFileRules.PAGE_MS,
) : FileScanEngine by real {
    val opened = AtomicInteger()

    /** The cursor of each page that was read whole, in order. */
    val read = CopyOnWriteArrayList<String>()

    /** The pages in which the analyzer died while it read them. */
    val died = AtomicInteger()

    /** The analyzer's highest peak after a page, in KiB. */
    val peakKb = AtomicInteger()

    @Volatile
    var fate: (cursor: String) -> PageFate = { PageFate.READ }

    /** Set once a page waits for an app that will not come back to it. */
    @Volatile
    var gone = false

    override suspend fun open(source: FileSource.Path): OpenedFile = real.open(source).also { opened.incrementAndGet() }

    override suspend fun page(
        file: OpenedFile,
        hash: FileHash,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): FilePage {
        val now = fate(cursor)
        if (now == PageFate.APP_GONE) {
            gone = true
            awaitCancellation()
        }
        val killer = if (now == PageFate.ANALYZER_KILLED) thread(name = "kill-analyzer") { killAnalyzer() } else null
        val page = real.page(file, hash, cursor, minOf(pageMs, this.pageMs), budgetMs)
        killer?.join()
        when (page.scan.analyzerFailure) {
            null -> {
                read += cursor
                analyzerPeakKb(context)?.let { kb -> peakKb.updateAndGet { maxOf(it, kb) } }
            }

            "analyzer_died" -> {
                died.incrementAndGet()
            }
        }
        return page
    }

    @Suppress("TooGenericExceptionCaught") // On a thread of its own: [died] is what the test asks for.
    private fun killAnalyzer() {
        try {
            val pid = awaitAnalyzer(context)
            SystemClock.sleep(IN_THE_PAGE_MS)
            E2e.declareFault("analyzer", E2e.FaultKind.KILL, 1, "a kill from outside while it reads a page")
            E2e.log("large page: kill said: ${E2e.shellWithErrors("su 0 kill -9 $pid").trim()}")
        } catch (e: Throwable) {
            E2e.log("large page: the analyzer was not killed: $e")
        }
    }

    private companion object {
        const val IN_THE_PAGE_MS = 300L
    }
}

/**
 * The app's queue and lane of large files over a database and a quarantine of this rig's own, called [name]: another
 * one of the same name finds what the first one had stored, as the app does when it starts again. Nothing is
 * announced, and there is no room to move anything.
 */
internal class LargeFileRig(
    private val context: Context,
    val name: String,
    private val engine: WatchedEngine,
    settings: SettingsRepository,
    private val listAt: Long,
) : Closeable {
    val db = Room.databaseBuilder(context, AppDatabase::class.java, "$name.db").build()
    private val rows = FileRows.of(db.fileEntryHashes())
    private val own = File(context.cacheDir, name)

    val queue =
        FileScanQueue(
            engine = engine,
            results = db.fileScans(),
            quarantine = quarantine(),
            restored = db.restoredFiles(),
            alerts = { _, _ -> Published.NOTHING },
            settings = settings,
            access = { true },
            hashesListAt = { listAt },
            analyzerVersion = KorinNative::nativeAnalyzerVersion,
            clock = System::currentTimeMillis,
            emulated = { true },
            rows = rows,
        )

    val lane =
        LargeFileLane(
            queue = queue,
            engine = engine,
            results = db.fileScans(),
            rows = rows,
            mayRun = { true },
            hashesListAt = { listAt },
            analyzerVersion = KorinNative::nativeAnalyzerVersion,
            clock = System::currentTimeMillis,
            elapsedMs = SystemClock::elapsedRealtime,
            emulated = { true },
        )

    fun row(file: File): FileScanResultEntity? = runBlocking { db.fileScans().get(file.path) }

    fun place(file: File): LargeFileProgressEntity? = runBlocking { rows.progressOf(file.path) }

    private fun quarantine() =
        Quarantine(
            dir = File(own, "quarantine"),
            dao = db.quarantine(),
            restored = db.restoredFiles(),
            fs =
                AndroidQuarantineFs(
                    ForeignProviders(context.contentResolver),
                    own = File(own, "quarantine"),
                    allocatable = { 0 },
                ),
            results = db.fileScans(),
            sharedRoots = { emptyList() },
            access = { true },
            notices = QuarantineNotices(File(own, "notices")) {},
            saveAsUnsettled = { false },
            clock = System::currentTimeMillis,
            ids = { "id" },
            restoredSuffix = { "restored" },
        )

    override fun close() = db.close()

    /** [close], and nothing of it is left. */
    fun delete() {
        close()
        delete(context, name)
    }

    companion object {
        fun delete(
            context: Context,
            name: String,
        ) {
            context.deleteDatabase("$name.db")
            File(context.cacheDir, name).deleteRecursively()
        }
    }
}

/** The pid of the analyzer, once there is one. */
internal fun awaitAnalyzer(context: Context): Int {
    var pid: Int? = null
    E2e.waitUntil("the analyzer's process", PROCESS_MS, pollMs = 50) {
        pid = AnalyzerHangProbe.analyzerProcesses(context).firstOrNull()?.pid
        pid != null
    }
    return checkNotNull(pid)
}

/** The most memory that the analyzer alive now has had (`VmHWM`), in KiB; null: there is none. */
internal fun analyzerPeakKb(context: Context): Int? =
    AnalyzerHangProbe.analyzerProcesses(context).firstOrNull()?.pid?.let { pid ->
        // An isolated process: on some images only root reads it.
        sequenceOf("cat", "su 0 cat").firstNotNullOfOrNull { cat ->
            PEAK
                .find(E2e.shell("$cat /proc/$pid/status"))
                ?.groupValues
                ?.get(1)
                ?.toInt()
        }
    }

/** The highest PSS of this process while [block] runs, in KiB. */
internal fun appPeakKb(block: () -> Unit): Long {
    repeat(2) {
        Runtime.getRuntime().gc()
        SystemClock.sleep(SETTLE_MS)
    }
    var peak = Debug.getPss()
    val lock = Any()
    var running = true
    val sampler =
        thread(name = "app-peak") {
            while (synchronized(lock) { running }) {
                val now = Debug.getPss()
                synchronized(lock) { peak = maxOf(peak, now) }
                SystemClock.sleep(SAMPLE_MS)
            }
        }
    try {
        block()
    } finally {
        synchronized(lock) { running = false }
        sampler.join()
    }
    return peak
}

private val PEAK = Regex("VmHWM:\\s*(\\d+) kB")
private const val PROCESS_MS = 60_000L
private const val SETTLE_MS = 300L
private const val SAMPLE_MS = 50L
