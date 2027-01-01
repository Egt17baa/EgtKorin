// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.app.Application
import android.content.Intent
import android.os.ParcelFileDescriptor
import android.os.Process
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.NoContext
import io.github.egt17baa.egtkorin.attached
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowProcess
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException

/** The isolated analyzer's side: who may call it, what it accepts, when it is unavailable, and its watchdog. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileAnalyzerServiceTest {
    private val files = mutableListOf<File>()

    @After
    fun cleanUp() {
        files.forEach { it.delete() }
        EgtKorinApplication.processNameCheck = Application::getProcessName
    }

    private fun pfd(): ParcelFileDescriptor {
        val f = File.createTempFile("analyzer", ".apk").also { files += it }
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    private fun ParcelFileDescriptor.isClosed(): Boolean =
        try {
            fd
            false
        } catch (_: IllegalStateException) {
            true
        }

    private fun endpoint(
        native: FakeAnalyzerNative = FakeAnalyzerNative(),
        caller: Int = APP_UID,
        trackers: () -> String = { TRACKERS },
        watchdog: AnalyzerWatchdog = AnalyzerWatchdog(kill = { error("no kill in this test") }),
        qr: (ParcelFileDescriptor, Long) -> ByteArray = { _, _ -> byteArrayOf(QrReply.NONE) },
    ) = AnalyzerEndpoint(
        native = native,
        engine = AnalyzerEngine(native) { ByteArrayInputStream(trackers().toByteArray()) },
        appUid = APP_UID,
        callingUid = { caller },
        watchdog = watchdog,
        qr = qr,
    )

    @Test
    fun `app_files_reach_the_engine - with the scan context, raw fds and budgets, and are closed after`() {
        val native = FakeAnalyzerNative()
        val service = endpoint(native)
        val fds = arrayOf<ParcelFileDescriptor?>(pfd(), pfd())
        val raw = fds.map { it!!.fd }

        assertEquals(ANALYZER_PROTOCOL, service.protocolVersion())
        val reply = service.analyzeAppFiles(fds, 90_000, 1234)

        assertArrayEquals(REPLY, reply)
        assertEquals(listOf(Triple(raw, 90_000L, 1234L)), native.analyses)
        assertEquals(listOf<String?>(null), native.openedWithHashes)
        assertEquals(TRACKERS, native.openedWithTrackers.single())
        assertTrue(fds.all { it!!.isClosed() })
    }

    @Test
    fun `service_rejects_foreign_uid - every call, and closes what it got`() {
        val native = FakeAnalyzerNative()
        val service = endpoint(native, caller = APP_UID + 1)
        val fd = pfd()
        val fds = arrayOf<ParcelFileDescriptor?>(pfd())

        assertThrows(SecurityException::class.java) { service.protocolVersion() }
        assertThrows(SecurityException::class.java) { service.analyzeAppFiles(fds, 1_000, 0) }
        assertThrows(SecurityException::class.java) { service.analyzeFile(fd, 1_000) }

        assertTrue(native.analyses.isEmpty() && native.fileAnalyses.isEmpty())
        assertTrue(fd.isClosed() && fds.single()!!.isClosed())
    }

    @Test
    fun `service_rejects_65_fds - 1 to 64, none null`() {
        val native = FakeAnalyzerNative()
        val service = endpoint(native)
        val many = Array<ParcelFileDescriptor?>(65) { pfd() }

        assertThrows(IllegalArgumentException::class.java) { service.analyzeAppFiles(many, 1_000, 0) }
        assertThrows(IllegalArgumentException::class.java) { service.analyzeAppFiles(arrayOf(), 1_000, 0) }
        assertThrows(IllegalArgumentException::class.java) { service.analyzeAppFiles(null, 1_000, 0) }
        assertThrows(IllegalArgumentException::class.java) { service.analyzeAppFiles(arrayOf(pfd(), null), 1_000, 0) }
        assertTrue(native.analyses.isEmpty())
        assertTrue(many.all { it!!.isClosed() })

        service.analyzeAppFiles(Array(64) { pfd() }, 1_000, 0)
        assertEquals(
            64,
            native.analyses
                .single()
                .first.size,
        )
    }

    @Test
    fun `service_rejects_budget_out_of_range - 1 to 600 000 ms, dex budget 0 to 512 MiB`() {
        val native = FakeAnalyzerNative()
        val service = endpoint(native)

        for (budget in listOf(0L, -1L, 600_001L, Long.MAX_VALUE)) {
            assertThrows(IllegalArgumentException::class.java) { service.analyzeAppFiles(arrayOf(pfd()), budget, 0) }
            assertThrows(IllegalArgumentException::class.java) { service.analyzeFile(pfd(), budget) }
        }
        for (dex in listOf(-1L, 512L * 1024 * 1024 + 1)) {
            assertThrows(IllegalArgumentException::class.java) { service.analyzeAppFiles(arrayOf(pfd()), 1_000, dex) }
        }
        assertTrue(native.analyses.isEmpty())

        service.analyzeAppFiles(arrayOf(pfd()), 1, 0)
        service.analyzeAppFiles(arrayOf(pfd()), 600_000, 512L * 1024 * 1024)
        assertEquals(listOf(1L, 600_000L), native.analyses.map { it.second })
    }

    @Test
    fun `service_unavailable_when_self_check_fails - no context is opened and every call throws`() {
        val native = FakeAnalyzerNative(sha256Works = false)
        val service = endpoint(native)

        assertThrows(IllegalStateException::class.java) { service.protocolVersion() }
        assertThrows(IllegalStateException::class.java) { service.analyzeAppFiles(arrayOf(pfd()), 1_000, 0) }
        assertTrue(native.openedWithTrackers.isEmpty())
        assertTrue(native.analyses.isEmpty())
    }

    @Test
    fun `service_unavailable_without_engine_or_trackers - the process stays up, every call throws`() {
        val noEngine = FakeAnalyzerNative(loaded = false)
        assertThrows(IllegalStateException::class.java) { endpoint(noEngine).protocolVersion() }
        assertTrue(noEngine.openedWithTrackers.isEmpty())

        val noAsset = FakeAnalyzerNative()
        val service = endpoint(noAsset, trackers = { throw IOException("no asset") })
        assertThrows(IllegalStateException::class.java) { service.protocolVersion() }
        assertThrows(IllegalStateException::class.java) { service.analyzeAppFiles(arrayOf(pfd()), 1_000, 0) }

        val refused = FakeAnalyzerNative(openFails = true)
        assertThrows(IllegalStateException::class.java) { endpoint(refused).protocolVersion() }
    }

    @Test
    fun `engine_error_is_an_illegal_state - an exception Binder carries`() {
        val native = FakeAnalyzerNative(analysisFails = true)

        val service = endpoint(native)

        val e = assertThrows(IllegalStateException::class.java) { service.analyzeAppFiles(arrayOf(pfd()), 1_000, 0) }
        assertTrue(e.message!!.contains("budget out of range"))
    }

    @Test
    fun `service_analyze_file_calls_native - S13, with the context, raw fd and budget, under the watchdog`() {
        var now = 0L
        var kills = 0
        val watchdog = AnalyzerWatchdog(nowMs = { now }, kill = { kills++ })
        val native = FakeAnalyzerNative(onAnalyze = { now += 1_000_000 })
        val service = endpoint(native, watchdog = watchdog)
        val fd = pfd()
        val raw = fd.fd

        val reply = service.analyzeFile(fd, 60_000)
        watchdog.check()

        assertArrayEquals(FILE_REPLY, reply)
        assertEquals(listOf(raw to 60_000L), native.fileAnalyses)
        assertTrue("the descriptor is closed after the call", fd.isClosed())
        assertEquals("a finished call is never killed", 0, kills)
        assertTrue(native.analyses.isEmpty())
    }

    @Test
    fun `qr_decode_reaches_the_decoder - with the descriptor and budget, closed after, never the engine`() {
        val native = FakeAnalyzerNative()
        val seen = mutableListOf<Pair<Int, Long>>()
        val decoder: (ParcelFileDescriptor, Long) -> ByteArray = { fd, budget ->
            seen += fd.fd to budget
            byteArrayOf(QrReply.NONE)
        }
        val service = endpoint(native, qr = decoder)
        val fd = pfd()
        val raw = fd.fd

        assertArrayEquals(byteArrayOf(QrReply.NONE), service.decodeQr(fd, 10_000))
        assertEquals(listOf(raw to 10_000L), seen)
        assertTrue("closed once the decoder is done", fd.isClosed())
        assertTrue(native.fileAnalyses.isEmpty() && native.analyses.isEmpty())
    }

    @Test
    fun `qr_decode_checks_caller_and_budget - and closes what it got`() {
        var calls = 0
        val decoder: (ParcelFileDescriptor, Long) -> ByteArray = { _, _ -> byteArrayOf(QrReply.NONE).also { calls++ } }
        val foreign = pfd()
        val stranger = endpoint(caller = APP_UID + 1, qr = decoder)
        assertThrows(SecurityException::class.java) { stranger.decodeQr(foreign, 10_000) }
        assertTrue(foreign.isClosed())
        for (budget in listOf(0L, -1L, 600_001L)) {
            val fd = pfd()
            assertThrows(IllegalArgumentException::class.java) { endpoint(qr = decoder).decodeQr(fd, budget) }
            assertTrue(fd.isClosed())
        }
        assertThrows(IllegalArgumentException::class.java) { endpoint(qr = decoder).decodeQr(null, 10_000) }
        assertEquals(0, calls)
    }

    @Test
    fun `qr_decode_never_throws_for_the_image - a decoder failure, an out-of-memory, is unreadable`() {
        val throwing = endpoint(qr = { _, _ -> error("zxing threw") })
        assertArrayEquals(byteArrayOf(QrReply.UNREADABLE), throwing.decodeQr(pfd(), 10_000))
        val oom = endpoint(qr = { _, _ -> throw OutOfMemoryError("huge") })
        assertArrayEquals(byteArrayOf(QrReply.UNREADABLE), oom.decodeQr(pfd(), 10_000))
    }

    @Test
    fun `qr_decode_answers_out_of_time_at_its_budget - and the watchdog keeps watching the decoder`() {
        val now =
            java.util.concurrent.atomic
                .AtomicLong()
        val kills =
            java.util.concurrent.atomic
                .AtomicInteger()
        val watchdog = AnalyzerWatchdog(nowMs = { now.get() }, kill = { kills.incrementAndGet() })
        val started = java.util.concurrent.CountDownLatch(1)
        val hang = java.util.concurrent.CountDownLatch(1)
        val done = java.util.concurrent.CountDownLatch(1)
        val service =
            endpoint(watchdog = watchdog, qr = { _, _ ->
                started.countDown()
                hang.await()
                done.countDown()
                byteArrayOf(QrReply.NONE)
            })
        val fd = pfd()

        val start = System.nanoTime()
        val reply = service.decodeQr(fd, 300)
        val tookMs = (System.nanoTime() - start) / 1_000_000

        assertArrayEquals(byteArrayOf(QrReply.TIMED_OUT), reply)
        assertTrue("at its budget, took $tookMs ms", tookMs in 300L..5_000L)
        assertTrue(started.await(1, java.util.concurrent.TimeUnit.SECONDS))
        assertFalse("the decoder still owns the descriptor", fd.isClosed())
        now.set(watchdog.limitMs(300))
        watchdog.check()
        assertEquals("a decoder still running past the limit kills the process", 1, kills.get())

        hang.countDown()
        assertTrue(done.await(5, java.util.concurrent.TimeUnit.SECONDS))
        val deadline = System.nanoTime() + 5_000_000_000L
        while (!fd.isClosed() && System.nanoTime() < deadline) Thread.sleep(5)
        assertTrue("closed by the decoder when it ends", fd.isClosed())
        watchdog.check()
        assertEquals("a finished decoder is never killed", 1, kills.get())
    }

    @Test
    fun `service_analyze_file_checks_before_the_engine - and engine errors are illegal states`() {
        val native = FakeAnalyzerNative()
        assertThrows(IllegalArgumentException::class.java) { endpoint(native).analyzeFile(null, 60_000) }
        val fd = pfd()
        assertThrows(IllegalArgumentException::class.java) { endpoint(native).analyzeFile(fd, 600_001) }
        assertTrue(fd.isClosed())
        assertTrue(native.fileAnalyses.isEmpty())

        val unavailable = FakeAnalyzerNative(sha256Works = false)
        assertThrows(IllegalStateException::class.java) { endpoint(unavailable).analyzeFile(pfd(), 60_000) }
        assertTrue(unavailable.fileAnalyses.isEmpty())

        val failing = FakeAnalyzerNative(analysisFails = true)
        val e = assertThrows(IllegalStateException::class.java) { endpoint(failing).analyzeFile(pfd(), 60_000) }
        assertTrue(e.message!!.contains("budget out of range"))
    }

    @Test
    fun `a_page_reaches_the_engine - with its cursor and both budgets, at low priority, and is closed after`() {
        val native = FakeAnalyzerNative()
        val service = endpoint(native)
        val fd = pfd()
        val raw = fd.fd

        assertArrayEquals(PAGE_REPLY, service.analyzeFilePage(fd, "7:abc", 3_000, 900_000))

        assertEquals(listOf(AskedPage(raw, "7:abc", 3_000, 900_000)), native.pages)
        assertEquals(listOf(Process.THREAD_PRIORITY_BACKGROUND), native.pagePriorities)
        assertEquals("only while it lasts", Process.THREAD_PRIORITY_DEFAULT, Process.getThreadPriority(0))
        assertTrue(fd.isClosed())
    }

    @Test
    fun `a_page_is_checked_before_the_engine - caller, descriptor, cursor and both budgets`() {
        val native = FakeAnalyzerNative()
        val foreign = pfd()
        assertThrows(SecurityException::class.java) {
            endpoint(native, caller = APP_UID + 1).analyzeFilePage(foreign, "", 3_000, 900_000)
        }
        assertTrue(foreign.isClosed())
        val service = endpoint(native)
        val bad =
            listOf<() -> ByteArray>(
                { service.analyzeFilePage(null, "", 3_000, 900_000) },
                { service.analyzeFilePage(pfd(), null, 3_000, 900_000) },
                { service.analyzeFilePage(pfd(), "c".repeat(401), 3_000, 900_000) },
                { service.analyzeFilePage(pfd(), "", 0, 900_000) },
                { service.analyzeFilePage(pfd(), "", 600_001, 900_000) },
                { service.analyzeFilePage(pfd(), "", 3_000, 0) },
                { service.analyzeFilePage(pfd(), "", 3_000, 900_001) },
            )
        bad.forEach { assertThrows(IllegalArgumentException::class.java) { it() } }
        assertTrue(native.pages.isEmpty())
        service.analyzeFilePage(pfd(), "c".repeat(400), 600_000, 900_000)
        assertEquals(1, native.pages.size)
    }

    @Test
    fun `watchdog_kills_only_after_client_margin - B1`() {
        var now = 5_000L
        var kills = 0
        val watchdog = AnalyzerWatchdog(nowMs = { now }, kill = { kills++ })
        val budget = 60_000L

        val call = watchdog.arm(budget)
        now += budget + ANALYZER_MARGIN_MS
        watchdog.check()
        assertEquals("the client gives up and unbinds first", 0, kills)
        now = 5_000L + budget + 30_000 - 1
        watchdog.check()
        assertEquals(0, kills)
        now = 5_000L + budget + 30_000
        watchdog.check()
        assertEquals(1, kills)

        watchdog.disarm(call)
        now += 1_000_000
        watchdog.check()
        assertEquals("a finished call is never killed", 1, kills)
    }

    @Test
    fun `watchdog_watches_the_engine_call - and forgets it when it returns`() {
        var now = 0L
        var kills = 0
        val watchdog = AnalyzerWatchdog(nowMs = { now }, kill = { kills++ })
        val native = FakeAnalyzerNative(onAnalyze = { now += 1_000_000 })

        endpoint(native, watchdog = watchdog).analyzeAppFiles(arrayOf(pfd()), 1_000, 0)
        watchdog.check()

        assertEquals(0, kills)
        assertEquals(1, native.analyses.size)
    }

    @Test
    fun `isolated_process_check_accepts_secondary_users - N16, through Process isIsolated`() {
        for (uid in listOf(1_099_005, 99_000, 99_999, 1_099_999)) { // 1_099_005: user 10, isolated app id 99005
            ShadowProcess.setUid(uid)
            assertTrue("$uid", isAnalyzerProcess())
        }
        for (uid in listOf(10_123, 1_010_123, 1_000, 100_000)) { // 10_123: an app's own uid; 1_000: system
            ShadowProcess.setUid(uid)
            assertFalse("$uid", isAnalyzerProcess())
        }
    }

    @Test
    fun `application_does_nothing_in_the_isolated_process - and the graph cannot be built there`() {
        var asked = 0
        EgtKorinApplication.processNameCheck = {
            asked++
            "io.github.egt17baa.egtkorin:analyzer:io.github.egt17baa.egtkorin.analyzer.FileAnalyzerService"
        }
        // Attached to a context that answers only the package name (Plan 5c Task 21b): any start-up work (the graph,
        // WorkManager, Room, assets, the alert sweep) needs more, and would be recorded or throw here. So onCreate
        // returning normally with nothing used means it did nothing; a task that adds start-up work keeps this test
        // green only by leaving every process but the main one out.
        val context = NoContext()
        val app = attached(context)

        app.onCreate()

        assertEquals("onCreate asked which process it is in", 1, asked)
        assertEquals(emptyList<String>(), context.used)
        val e = assertThrows(IllegalStateException::class.java) { app.graph }
        assertEquals("no app graph outside the app's main process", e.message)
    }

    @Test
    fun `service_binds_to_the_analyzer_interface`() {
        val service = Robolectric.buildService(FileAnalyzerService::class.java).create().get()

        assertNotNull(IFileAnalyzer.Stub.asInterface(service.onBind(Intent())))
    }

    private companion object {
        const val APP_UID = 10_123
        const val TRACKERS = """{"format":1,"license":"Apache-2.0","trackers":[]}"""
        val REPLY = byteArrayOf(42)
        val FILE_REPLY = byteArrayOf(43)
        val PAGE_REPLY = byteArrayOf(44)
    }
}

/**
 * The engine as the analyzer uses it. [sha256Works] false makes the self-check accept a wrong digest; [loaded] false is
 * a library that did not load; [openFails] and [analysisFails] make those calls throw as the engine does.
 */
private class FakeAnalyzerNative(
    private val loaded: Boolean = true,
    private val sha256Works: Boolean = true,
    private val openFails: Boolean = false,
    private val analysisFails: Boolean = false,
    private val onAnalyze: () -> Unit = {},
) : NoFilterNative() {
    val openedWithTrackers = mutableListOf<String>()
    val openedWithHashes = mutableListOf<String?>()
    val analyses = mutableListOf<Triple<List<Int>, Long, Long>>()
    val fileAnalyses = mutableListOf<Pair<Int, Long>>()
    val pages = mutableListOf<AskedPage>()
    val pagePriorities = mutableListOf<Int>()

    override fun isEngineAvailable(): Boolean = loaded

    override fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String = throw UnsupportedOperationException()

    override fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    ) {
        val right =
            java.security.MessageDigest
                .getInstance("SHA-256")
                .digest(bytes)
                .joinToString("") { "%02x".format(it) }
        if (sha256Works && sha256Hex != right) throw KorinException("sha256 mismatch")
    }

    override fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long {
        if (openFails) throw KorinException("invalid trackers: bad")
        openedWithTrackers += trackersJson
        openedWithHashes += hashesPath
        return 7
    }

    override fun nativeAnalyzeAppFds(
        scan: Long,
        fds: IntArray,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): ByteArray {
        check(scan == 7L)
        onAnalyze()
        if (analysisFails) throw KorinException("budget out of range")
        analyses += Triple(fds.toList(), budgetMs, dexBudgetBytes)
        return byteArrayOf(42)
    }

    override fun nativeAnalyzeFileFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): ByteArray {
        check(scan == 7L)
        onAnalyze()
        if (analysisFails) throw KorinException("budget out of range")
        fileAnalyses += fd to budgetMs
        return byteArrayOf(43)
    }

    override fun nativeAnalyzeFilePage(
        scan: Long,
        fd: Int,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): ByteArray {
        check(scan == 7L)
        pages += AskedPage(fd, cursor, pageMs, budgetMs)
        pagePriorities += Process.getThreadPriority(0)
        return byteArrayOf(44)
    }
}

/** One call of `nativeAnalyzeFilePage`. */
private data class AskedPage(
    val fd: Int,
    val cursor: String,
    val pageMs: Long,
    val budgetMs: Long,
)
