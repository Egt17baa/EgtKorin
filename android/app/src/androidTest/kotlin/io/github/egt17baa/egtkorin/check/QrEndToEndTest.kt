// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.content.ContentValues
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.provider.MediaStore
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.analyzer.AnalyzerHangProbe
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.analyzer.QrImageDecoder
import io.github.egt17baa.egtkorin.analyzer.ServiceAnalyzerBinder
import io.github.egt17baa.egtkorin.apps.MemInfo
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.ScanCause
import io.github.egt17baa.egtkorin.files.TestDocumentsProvider
import io.github.egt17baa.egtkorin.filter.E2e
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * The QR of an image on the emulator, end to end (Plan 5c Task 24 Steps 1 and 2): a screenshot chosen in the system's
 * photo picker, hostile images, `:analyzer` killed in the middle of a read, the file analysis right after it and at the
 * same time as it, and the memory of `:analyzer`. Images are made here; «another app» is the test APK's provider
 * ([TestDocumentsProvider], whose `stuck-` document never ends, so the decoder waits for as long as the test needs).
 * Each test logs `QrEndToEndTest passed <name>:`, and CI requires all of them.
 */
@RunWith(AndroidJUnit4::class)
@Suppress("TooManyFunctions") // One test per claim and the steps they share.
class QrEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val lists = E2eCheckLists(graph)
    private val ui by lazy { CheckUi(testName.methodName) }
    private val media = mutableListOf<Uri>()
    private val written = mutableListOf<File>()

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        lists.install()
    }

    @After
    fun tearDown() {
        try {
            ui.close()
            media.forEach { context.contentResolver.delete(it, null, null) }
            runBlocking { graph.db.fileScans().delete(written.map { it.path }) }
            written.forEach { it.delete() }
            documents(TestDocumentsProvider.METHOD_RELEASE)
            documents(TestDocumentsProvider.METHOD_RESET)
        } finally {
            lists.restore()
        }
    }

    // ---- Step 1 ----

    /** «Elegir imagen con QR», the system's photo picker, a screenshot with a listed link in its code: «Peligro». */
    @Test
    fun qr_screenshot_from_picker_is_read() {
        insertScreenshot(QrImages.screenshot(CheckEndToEndTest.LISTED))
        ui.flow("the screenshot chosen in the picker") {
            ui.openChecker()
            ui.click(R.string.check_pick_image)
            E2e.waitUntil("the photo picker", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
                ui.activePackage() != context.packageName && ui.activePackage().isNotEmpty()
            }
            pickNewest()
            val texts = ui.awaitAnswer()
            ui.assertHeading(R.string.check_level_danger, texts)
            assertTrue("what the code holds is shown: $texts", ui.string(R.string.check_content_read) in texts)
        }
        passed("danger for the code's link")
    }

    /**
     * Huge, cut short, not an image, and a code over 4 KiB: each ends in its own answer, exactly, never in a text and
     * never in a crash of the app (its process goes on, and CI's fault check reads the log); one through the share.
     */
    @Test
    fun hostile_images_never_crash() {
        val good = QrImages.screenshot(CheckEndToEndTest.LISTED)
        val pid = Process.myPid()
        val cases =
            mapOf(
                "huge" to QrImages.huge(HUGE_SIDE),
                "cut" to good.copyOf(good.size / 2),
                "not-an-image" to ByteArray(NOISE) { (it * 31 + it / 7).toByte() },
                "over-4-kib" to QrImages.screenshot("A".repeat(MAX_CHECK_QR_BYTES + 1), scale = 4),
            )
        val results = cases.map { (name, bytes) -> name to read(put("doc-$name", bytes)) }.toMap()
        // Decoded (scaled down, all black) and without a code: an image that was not opened gives another answer.
        assertEquals(QrRead.NoCode, results["huge"])
        assertEquals(QrRead.Unreadable, results["cut"])
        assertEquals(QrRead.Unreadable, results["not-an-image"])
        assertEquals(QrRead.TooLarge, results["over-4-kib"])
        assertEquals("the control is read", QrRead.Text(CheckEndToEndTest.LISTED), read(put("doc-good", good)))

        ui.flow("a hostile image shared") {
            E2e.wakeAndUnlock()
            val cut = put("doc-cut", good.copyOf(good.size / 2))
            grant("doc-cut")
            startActivity(
                "-a android.intent.action.SEND -t image/png " +
                    "--eu android.intent.extra.STREAM $cut -n ${CheckEndToEndTest.SHARE}",
            )
            ui.click(R.string.check_share_image_read_qr)
            ui.assertNoResult(ui.awaitAnswer(), R.string.check_qr_unreadable)
        }
        assertEquals("the same process", pid, Process.myPid())
        passed(results.entries.joinToString { "${it.key}=${it.value.javaClass.simpleName}" })
    }

    /** `:analyzer` killed (declared) while it reads an image: «no se ha podido leer», and the next image is read. */
    @Test
    fun analyzer_killed_mid_qr_is_unreadable_not_a_crash() {
        val pid = Process.myPid()
        assertEquals("the killed read", QrRead.Unreadable, readKilled())
        assertEquals("the same process", pid, Process.myPid())
        val next = read(put("doc-next", QrImages.screenshot(CheckEndToEndTest.LISTED)))
        assertEquals("the next image", QrRead.Text(CheckEndToEndTest.LISTED), next)
        passed("unreadable, and the next image read")
    }

    // ---- Step 2: the QR and the file analysis, one after the other ----

    /**
     * An image that kills `:analyzer`, then a file through the app's own queue: its row is complete with the right
     * verdict, and no other row is lost or changed (Room before and after).
     */
    @Test
    fun analyzer_killed_by_qr_next_file_analysis_is_complete() {
        assertTrue("«Acceso a todos los archivos»: appops MANAGE_EXTERNAL_STORAGE allow", graph.storageAccess.check())
        val before = runBlocking { graph.settings.stored.first() }
        val first = writeZip("egtkorin-e2e-qr-before.zip")
        val second = writeZip("egtkorin-e2e-qr-after.zip")
        // Without real time: only this test's own calls put these files in the queue.
        runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = false) } }
        try {
            // A read within the racy window of the file's last change is made again: wait it out.
            SystemClock.sleep(RACY_MS)
            scan(first)
            val rows = rows()
            assertComplete(first)
            assertEquals("the image that kills the analyzer", QrRead.Unreadable, readKilled())
            assertEquals("the kill changed no row", rows, rows())
            scan(second)
            assertComplete(second)
            assertEquals("the other rows as they were", rows, rows().filterKeys { it != second.path })
        } finally {
            runBlocking { graph.settings.update { before } }
        }
        passed("the next file complete, ${rows().size - 1} rows as they were")
    }

    /** A QR asked for while `:analyzer` works on a file: «ocupado» within 6 s, never a wait for the file's end. */
    @Test
    fun qr_behind_file_analysis_is_busy_within_bound() {
        val image = put("doc-behind", QrImages.screenshot(CheckEndToEndTest.LISTED))
        val slow = File(context.cacheDir, "e2e-slow.bin").apply { writeText(HANG_HOOK) }
        written += slow
        val fd = ParcelFileDescriptor.open(slow, ParcelFileDescriptor.MODE_READ_ONLY)
        awaitNoAnalyzer()
        var took = 0L
        runBlocking {
            val analysis = async(Dispatchers.IO) { fd.use { graph.analyzer.analyzeFile(it, SLOW_BUDGET_MS) } }
            try {
                awaitAnalyzer()
                val start = SystemClock.elapsedRealtime()
                val read = graph.qrReader.read(image)
                took = SystemClock.elapsedRealtime() - start
                assertTrue("the file analysis had ended: the test proves nothing", analysis.isActive)
                assertEquals("behind a file analysis", QrRead.Busy, read)
                assertTrue("busy after $took ms", took <= BUSY_MS)
            } finally {
                graph.analyzer.release() // ends the hanging call at once; the unbind ends the process
                val outcome = analysis.await()
                assertFalse("the hanging analysis replied", outcome is AnalyzerOutcome.Reply)
            }
        }
        assertEquals("then it is read", QrRead.Text(CheckEndToEndTest.LISTED), read(image))
        passed("busy_ms=$took, then read")
    }

    /**
     * The memory of `:analyzer` while it decodes an image of 20 000 x 20 000 and one of 32 MiB: its PSS, sampled as
     * often as `dumpsys meminfo` answers (every 100 ms at most), at most 128 MiB over its PSS at rest. The process is
     * kept alive by a binding of the test's own, so the rest and the reads are the same process. Each image must give
     * the answer of a whole decode: a read that ended early would measure the process at rest.
     */
    @Test
    fun analyzer_peak_memory_during_qr_decode_is_bounded() {
        val huge = put("doc-huge", QrImages.huge(HUGE_SIDE))
        val small = QrImages.screenshot(CheckEndToEndTest.LISTED)
        val full = putLarge("doc-full", QrImages.padded(small, QrImageDecoder.MAX_IMAGE_BYTES))
        awaitNoAnalyzer()
        val keeper = ServiceAnalyzerBinder(context)
        val bound = CountDownLatch(1)
        assertTrue("bound", keeper.bind({ _: IBinder -> bound.countDown() }, {}))
        try {
            assertTrue("connected", bound.await(CheckUi.STEP_MS, TimeUnit.MILLISECONDS))
            val pid = awaitAnalyzer()
            SystemClock.sleep(REST_MS)
            val rest = List(REST_SAMPLES) { pssKb(pid) }.filterNotNull().maxOrNull()
            assertNotNull("the analyzer's PSS at rest", rest)
            val report =
                listOf(
                    Triple("huge", huge, QrRead.NoCode),
                    Triple("32-mib", full, QrRead.Text(CheckEndToEndTest.LISTED)),
                ).joinToString { (name, uri, whole) ->
                    val (read, samples) = sampled(pid, uri)
                    assertTrue("$name: no sample while it was read", samples.isNotEmpty())
                    val over = samples.max() - checkNotNull(rest)
                    val line = "$name=${read.javaClass.simpleName} over_rest_kb=$over samples=${samples.size}"
                    E2e.log("$TEST analyzer memory $line sdk=${Build.VERSION.SDK_INT}")
                    assertEquals("$name was not decoded: nothing was measured", whole, read)
                    assertEquals("$name: the process that was measured", pid, awaitAnalyzer())
                    assertTrue("$line: over $MAX_OVER_REST_KB kB", over <= MAX_OVER_REST_KB)
                    line
                }
            passed("rest_kb=$rest $report")
        } finally {
            keeper.unbind()
        }
    }

    /**
     * The ordinary time of a phone's photo with a code, from the call to its text: first with `:analyzer` not started,
     * then with it up. Logged, with no limit of its own: a read that runs out of its budget is noted as `agotado`, and
     * the line is there however the reads end.
     */
    @Test
    fun ordinary_photo_time_is_measured() {
        val photo = putLarge("doc-photo", QrImages.photo(CheckEndToEndTest.LISTED))
        awaitNoAnalyzer()
        val times = mutableListOf<String>()
        try {
            repeat(PHOTO_READS) {
                val start = SystemClock.elapsedRealtime()
                val read = read(photo)
                val took = SystemClock.elapsedRealtime() - start
                times += if (read == QrRead.TimedOut) "agotado" else "$took"
                if (read != QrRead.TimedOut) {
                    assertEquals("the photo's code after $took ms", QrRead.Text(CheckEndToEndTest.LISTED), read)
                }
            }
        } finally {
            E2e.log("photo_qr_ms=${times.joinToString(",").ifEmpty { "none" }}")
        }
        passed("${times.size} reads")
    }

    // ---- steps ----

    private fun read(uri: Uri): QrRead = runBlocking { graph.qrReader.read(uri) }

    /** Reads an image that never ends and kills `:analyzer` (declared) once it is on it. */
    private fun readKilled(): QrRead {
        awaitNoAnalyzer()
        return runBlocking {
            val read = async(Dispatchers.IO) { graph.qrReader.read(TestDocumentsProvider.uriOf(STUCK)) }
            val pid = awaitAnalyzer()
            SystemClock.sleep(IN_THE_READ_MS)
            assertTrue("the read ended by itself", read.isActive)
            E2e.declareFault("analyzer", E2e.FaultKind.KILL, 1, "${testName.methodName}_kills_the_analyzer")
            val out = E2e.shellWithErrors("su 0 kill -9 $pid").trim()
            E2e.waitUntil("the analyzer gone", CheckUi.STEP_MS, diagnose = { "kill said: $out" }) {
                AnalyzerHangProbe.analyzerProcesses(context).none { it.pid == pid }
            }
            read.await()
        }
    }

    /** None left from an earlier call: the process seen next is the one of the call the test makes. */
    private fun awaitNoAnalyzer() {
        E2e.waitUntil("no analyzer process", CheckUi.STEP_MS) {
            graph.analyzer.releaseIfIdle()
            AnalyzerHangProbe.analyzerProcesses(context).isEmpty()
        }
    }

    private fun awaitAnalyzer(): Int {
        var pid: Int? = null
        E2e.waitUntil("the analyzer's process", CheckUi.STEP_MS) {
            pid = AnalyzerHangProbe.analyzerProcesses(context).firstOrNull()?.pid
            pid != null
        }
        return checkNotNull(pid)
    }

    private fun sampled(
        pid: Int,
        uri: Uri,
    ): Pair<QrRead, List<Long>> =
        runBlocking {
            val samples = mutableListOf<Long>()
            val read = async(Dispatchers.IO) { graph.qrReader.read(uri) }
            while (read.isActive) {
                val at = SystemClock.elapsedRealtime()
                pssKb(pid)?.let(samples::add)
                SystemClock.sleep((SAMPLE_MS - (SystemClock.elapsedRealtime() - at)).coerceAtLeast(0))
            }
            read.await() to samples
        }

    private fun pssKb(pid: Int): Long? = MemInfo.totalPssKb(E2e.shell("dumpsys meminfo $pid"))

    /** The newest image of the picker: the first large tile with a photo's description, then «Añadir» when it asks. */
    private fun pickNewest() {
        val width = context.resources.displayMetrics.widthPixels
        val image = { node: ScreenNode ->
            val tile = node.bounds.width() >= width / TILES && node.bounds.height() >= width / TILES
            // Only what can be tapped, itself or what holds it: a container may speak of photos too.
            val taps = node.info.isClickable || node.info.parent?.isClickable == true
            tile && taps && node.description?.let(PHOTO::containsMatchIn) == true
        }
        // The picker loads in parts, and a banner may come above the grid and move it: tapped once it stands still.
        ui.find("an image in the photo picker", wanted = image)
        val still = ui.awaitStill()
        val click = ui.click("an image in the photo picker", image)
        val confirmed = mutableListOf<String>()
        val report = { "${ui.diagnostics()}\n${pickerReport(still, click, confirmed, image)}" }
        E2e.waitUntil("back in the app", CheckUi.STEP_MS, pollMs = CONFIRM_POLL_MS, diagnose = report) {
            val back = ui.activePackage() == context.packageName
            if (!back) {
                ui.nodes().firstOrNull { node -> node.text?.let(CONFIRM::containsMatchIn) == true }?.let { button ->
                    E2e.shell("input tap ${button.bounds.centerX()} ${button.bounds.centerY()}")
                    confirmed += "«${button.text}» ${button.state}"
                }
            }
            back
        }
    }

    /**
     * What tells why the picker did not end: how the tile was clicked and its state before and after, whether the
     * screen was still, the confirming buttons (by text, each tapped; by description, never tapped) and the windows.
     */
    private fun pickerReport(
        still: Boolean,
        click: Click,
        confirmed: List<String>,
        image: (ScreenNode) -> Boolean,
    ): String {
        val nodes = ui.nodes()
        val tiles = nodes.filter(image).map { "«${it.description}» ${it.state}" }
        val described = nodes.filter { it.description?.let(CONFIRM::containsMatchIn) == true }
        return listOf(
            "still before the click: $still",
            "click: $click",
            "after: ${click.now()}",
            "images on screen now: $tiles",
            "confirming buttons tapped: ${confirmed.size}, the last ${confirmed.lastOrNull()}",
            "confirming buttons by description only, now: ${described.map { "«${it.description}» ${it.state}" }}",
            "windows: ${windows()}",
        ).joinToString("\n")
    }

    /** The window manager's list, front to back: the windows on screen, how many are not, and where the focus is. */
    private fun windows(): String {
        val dump = E2e.shellWithErrors("dumpsys window")
        val blocks = dump.split(WINDOW).drop(1)
        val shown = blocks.filter { "isOnScreen=true" in it }.map { it.lineSequence().first().trim() }
        val focus =
            dump
                .lineSequence()
                .map { it.trim() }
                .filter { FOCUS.containsMatchIn(it) }
                .distinct()
        return "on screen $shown, others ${blocks.size - shown.size}, focus ${focus.toList()}"
    }

    private fun insertScreenshot(png: ByteArray) {
        val values =
            ContentValues().apply {
                put(MediaStore.Images.Media.DISPLAY_NAME, "egtkorin-e2e-${System.nanoTime()}.png")
                put(MediaStore.Images.Media.MIME_TYPE, "image/png")
                put(MediaStore.Images.Media.RELATIVE_PATH, Environment.DIRECTORY_PICTURES + "/Screenshots")
            }
        val resolver = context.contentResolver
        val uri = checkNotNull(resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values))
        media += uri
        checkNotNull(resolver.openOutputStream(uri)).use { it.write(png) }
    }

    /** A harmless archive in `Download`: the analyzer opens it and finds nothing. */
    private fun writeZip(name: String): File {
        val bytes = ByteArrayOutputStream()
        ZipOutputStream(bytes).use { zip ->
            zip.putNextEntry(ZipEntry("nota.txt"))
            zip.write("nota de prueba $name".toByteArray())
            zip.closeEntry()
        }
        val folder = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        return File(folder, name).also {
            written += it
            it.writeBytes(bytes.toByteArray())
        }
    }

    private fun scan(file: File) = runBlocking { graph.fileQueue.scanPaths(listOf(file.path), ScanCause.WATCH) }

    private fun rows(): Map<String, FileScanResultEntity> {
        val all = runBlocking { graph.db.fileScans().all() }
        return all.associateBy { it.path }
    }

    private fun assertComplete(file: File) {
        val row = checkNotNull(rows()[file.path]) { "no row for ${file.name}" }
        assertEquals("$row", FileStatus.COMPLETE to FileVerdict.NO_MATCH, row.status to row.verdict)
        assertEquals("the hash of ${file.name}", sha256Hex(file.readBytes()), row.sha256?.lowercase())
    }

    private fun documents(
        method: String,
        id: String? = null,
        extras: Bundle.() -> Unit = {},
    ) {
        context.contentResolver.call(TestDocumentsProvider.AUTHORITY, method, id, Bundle().apply(extras))
    }

    private fun grant(id: String) =
        documents(TestDocumentsProvider.METHOD_GRANT, id) {
            putString(TestDocumentsProvider.EXTRA_PACKAGE, context.packageName)
        }

    private fun put(
        id: String,
        bytes: ByteArray,
    ): Uri {
        documents(TestDocumentsProvider.METHOD_PUT, id) { putByteArray(TestDocumentsProvider.EXTRA_BYTES, bytes) }
        return TestDocumentsProvider.uriOf(id)
    }

    /** [bytes] too many for one `call` (a Binder transaction): written through the document itself. */
    private fun putLarge(
        id: String,
        bytes: ByteArray,
    ): Uri {
        documents(TestDocumentsProvider.METHOD_CREATE, id)
        val uri = TestDocumentsProvider.uriOf(id)
        checkNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
        return uri
    }

    private fun passed(detail: String) {
        E2e.log("$TEST passed ${testName.methodName}: $detail${ui.note()} (API ${Build.VERSION.SDK_INT})")
    }

    private companion object {
        const val TEST = "QrEndToEndTest"
        const val STUCK = "stuck-qr"

        /** The debug engine's hook that never ends a file analysis (cargo feature `test-hooks`; file.rs). */
        const val HANG_HOOK = "egtkorin-test-hook:hang"
        const val HUGE_SIDE = 20_000
        const val NOISE = 64 * 1024
        const val SLOW_BUDGET_MS = 60_000L
        const val BUSY_MS = 6_000L
        const val IN_THE_READ_MS = 1_000L
        const val RACY_MS = 3_000L
        const val REST_MS = 2_000L
        const val REST_SAMPLES = 3
        const val SAMPLE_MS = 100L
        const val MAX_OVER_REST_KB = 128L * 1024
        const val PHOTO_READS = 5
        const val TILES = 5
        const val CONFIRM_POLL_MS = 700L
        val PHOTO = Regex("photo|image|screenshot|media item|foto|imagen", RegexOption.IGNORE_CASE)

        /** The start of one window in `dumpsys window`: `Window #3 Window{… u0 <title>}:`. */
        val WINDOW = Regex("(?m)^\\s*Window #\\d+ ")
        val FOCUS = Regex("^m(CurrentFocus|FocusedApp|FocusedWindow)=")
        val CONFIRM = Regex("^(add|done|select|añadir|listo)\\b", RegexOption.IGNORE_CASE)
    }
}
