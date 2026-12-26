// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProviderClient
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.DeadObjectException
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.provider.DocumentsContract
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.check.QR_BUDGET_MS
import io.github.egt17baa.egtkorin.check.QrImages
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FilterState
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith

/**
 * Another app dies while EgtKorin has one of its documents open, or is asking it to delete one: that is a failure
 * like any other, and the app's main process, with the DNS filter in it, goes on.
 *
 * Android ends every process that holds a stable reference to a provider whose process dies («depends on provider … in
 * dying proc»). The provider is the test APK's ([TestDocumentsProvider]), in a process of its own, which ends itself.
 * What the app reads or writes is a pipe whose other end this test keeps, so that the document is still open when the
 * system has done with the provider's death: without that, the end of the pipe and the death would race.
 *
 * On an app that takes stable references these tests end their own process, so there each one needs a run of its own:
 * the workflow's manual input `provider_death_at` does that. For it, this file and the provider's use nothing of the
 * app that is new with the door ([ForeignProviders]).
 */
@RunWith(AndroidJUnit4::class)
class ProviderDeathEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val list = E2eEicarList(graph)
    private val payload = ByteArray(PAYLOAD) { TEXT[it % TEXT.length].code.toByte() }
    private val heldIds = mutableListOf<String>()
    private val ends = mutableListOf<ParcelFileDescriptor>()
    private val pid = Process.myPid()
    private var scenario: ActivityScenario<MainActivity>? = null

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        ask(TestDocumentsProvider.METHOD_RESET)
        list.install(E2eSamples.sha256Of(payload))
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        scenario = ActivityScenario.launch(MainActivity::class.java)
        graph.filter.start()
        E2e.waitUntil("the filter active", STEP_MS) { graph.filterStatus.state.value is FilterState.Active }
        assertFilterAnswers(E2e.BLOCKED_NAMES.last())
    }

    @After
    fun tearDown() {
        try {
            ends.forEach { it.close() }
            runBlocking {
                heldIds.forEach { id ->
                    graph.quarantine.delete(id)
                    graph.fileAlerts.cancel(FileAlerts.quarantineTag(id))
                }
            }
            forgetNotices()
            graph.filter.stop()
            E2e.waitUntil("the filter off", STEP_MS) { graph.filterStatus.state.value == FilterState.Off }
        } finally {
            scenario?.close()
            list.restore()
            ask(TestDocumentsProvider.METHOD_RESET)
        }
    }

    /** «Analizar archivo»: the provider dies half way through the copy. The file was not read, and is never clean. */
    @Test
    fun dies_while_a_document_is_copied_to_be_analysed() {
        val id = "holdread-copied.bin"
        val uri = put(id, payload)
        val scans = pickedScans()

        dieWhileOpen(id) { scans.scan(listOf(uri)) }

        val result =
            scans.results.value.files
                .single()
        assertNull("nothing was analysed", result.scan)
        assertEquals("it could not be read", FileStatus.FAILED, result.decision?.status)
        assertEquals("no verdict", FileVerdict.UNSCANNED, result.decision?.verdict)
        assertFalse("nothing to move", result.canMove)
        assertAlive()
        passed("not read: ${result.decision?.issues}")
    }

    /** The QR of a picked image: the provider dies while the analyzer reads it. The image was not read. */
    @Test
    fun dies_while_the_qr_of_an_image_is_read() {
        val id = "holdread-code.png"
        val uri = put(id, QrImages.screenshot("https://example.test/provider-death"))

        val read = dieWhileOpen(id) { graph.qrReader.read(uri).also { assertInTime(it) } }

        assertEquals("the image was not read", QrRead.Unreadable, read)
        assertAlive()
        passed("unreadable")
    }

    /** The death has to fit in the time that the analyzer gives an image: a device too slow for it is told as that. */
    private fun assertInTime(read: QrRead) {
        if (read == QrRead.TimedOut) {
            fail(
                "NOT JUDGED, the device was too slow: the analyzer's $QR_BUDGET_MS ms ran out before the provider's " +
                    "death was over. It says nothing of what that death does to the app",
            )
        }
    }

    /** «Guardar como»: the provider dies in the middle of the write. Nothing is restored and the copy stays held. */
    @Test
    fun dies_while_a_held_copy_is_written_into_its_document() {
        val source = put("doc-to-hold.bin", payload)
        val scans = pickedScans()
        runBlocking { scans.scan(listOf(source)) }
        val held = moved(runBlocking { scans.move(source) }).id
        val id = "holdwrite-saved.bin"
        val target = put(id, ByteArray(0))

        val outcome = dieWhileOpen(id) { graph.saveAsRestore.restore(held, target) }

        assertTrue("not restored: $outcome", outcome.result is RestoreResult.Kept)
        assertHeldWhole(held)
        assertAlive()
        passed("kept: ${(outcome.result as RestoreResult.Kept).why}")
    }

    /** A move: the provider dies inside the delete. The copy stays, and the user is told that the document may too. */
    @Test
    fun dies_inside_the_delete_of_a_move() {
        val id = "diedelete-moved.bin"
        val uri = put(id, payload)
        val scans = pickedScans()
        runBlocking { scans.scan(listOf(uri)) }
        val provider = providerPid()

        val moved = moved(runBlocking { scans.move(uri) })
        awaitDead(provider)

        assertTrue("«puede seguir en su app»", moved.sourceLeft)
        assertTrue(
            "its card says it too",
            scans.results.value.files
                .single()
                .sourceLeft,
        )
        val told =
            graph.quarantine.notices
                .read()
                .originalMaybeLeft.files
        assertTrue("the notice is kept: $told", told.any { it.name == TestDocumentsProvider.nameOf(id) })
        assertHeldWhole(moved.id)
        assertTrue(
            "the document is still there",
            ask(TestDocumentsProvider.METHOD_EXISTS, id).getBoolean(TestDocumentsProvider.EXTRA_EXISTS),
        )
        assertAlive()
        passed("held ${moved.id}, sourceLeft and its notice")
    }

    // ---- the death ----

    /**
     * Runs [work], which opens the document [id], and ends the provider's process while it is open. Only when the
     * system has had time to end us with it is the other end of the pipe closed, so that [work] can go on.
     */
    private fun <T> dieWhileOpen(
        id: String,
        work: suspend () -> T,
    ): T =
        runBlocking {
            val working = async(Dispatchers.IO) { work() }
            var end: ParcelFileDescriptor? = null
            E2e.waitUntil("$id open", STEP_MS, diagnose = { "the work is active: ${working.isActive}" }) {
                end = held(id)
                end != null
            }
            val other = checkNotNull(end).also { ends += it }
            val provider = providerPid()
            assertOpen(working)
            assertNull("the provider answered its own end", call(TestDocumentsProvider.METHOD_DIE, retry = false))
            awaitDead(provider)
            assertOpen(working)
            other.close()
            working.await()
        }

    /** [working] has not ended: its document is open. If it has, its own failure is told, or what it gave. */
    private suspend fun assertOpen(working: Deferred<*>) {
        if (!working.isActive) fail("not open through the death, nothing is proved: ${working.await()}")
    }

    @Suppress("DEPRECATION") // getParcelable(String, Class) would need the class loader set too.
    private fun held(id: String): ParcelFileDescriptor? =
        ask(TestDocumentsProvider.METHOD_HOLD, id).getParcelable(TestDocumentsProvider.EXTRA_FD)

    private fun providerPid(): Int =
        ask(TestDocumentsProvider.METHOD_PID).getInt(TestDocumentsProvider.EXTRA_PID).also {
            assertTrue("the provider's process is another one: $it", it > 0 && it != pid)
        }

    /** Waits until the process [provider] is gone, and then as long as the system may take to end those with it. */
    private fun awaitDead(provider: Int) {
        E2e.waitUntil("the provider's process $provider gone", STEP_MS) {
            E2e.shell("ls -d /proc/$provider").isBlank()
        }
        SystemClock.sleep(SETTLE_MS)
    }

    /** The main process is the one that began, and its filter answers a name that nobody has asked it yet. */
    private fun assertAlive() {
        assertEquals("the same process", pid, Process.myPid())
        assertFilterAnswers(FRESH_NAME)
        val state = graph.filterStatus.state.value
        assertTrue("filter left Active: $state", state is FilterState.Active)
    }

    /** The blocked [name], asked by the shell from now on, gets the sinkhole, and this process stores its event. */
    private fun assertFilterAnswers(name: String) {
        val since = System.currentTimeMillis()
        var out = ""
        E2e.waitUntil("the filter's answer for $name", STEP_MS, pollMs = 500, diagnose = { "last answer:\n$out" }) {
            out = E2e.shellWithErrors("ping -c 1 -W 2 $name")
            SINKHOLE.containsMatchIn(out) && hasEvent(name, since)
        }
    }

    private fun hasEvent(
        name: String,
        since: Long,
    ): Boolean =
        runBlocking {
            graph.db
                .blockEvents()
                .recent(RECENT)
                .first()
        }.any { it.domain == name && it.timeMs >= since }

    // ---- the documents and the quarantine ----

    private fun pickedScans(): PickedScans =
        PickedScans(graph.fileScanEngine, graph.quarantine, graph.providerGate) {
            DocumentsContract.isDocumentUri(context, it)
        }

    private fun moved(result: MoveResult?): MoveResult.Moved {
        assertTrue("moved: $result", result is MoveResult.Moved)
        return (result as MoveResult.Moved).also { heldIds += it.id }
    }

    private fun assertHeldWhole(id: String) {
        val row = runBlocking { graph.quarantine.row(id) }
        assertNotNull("the copy is not in the quarantine any more", row)
        assertEquals(QuarantineState.HELD, row?.state)
        assertEquals("its hash", E2eSamples.sha256Of(payload), row?.sha256?.lowercase())
        assertEquals("its file", payload.size.toLong(), row?.let { graph.quarantine.storedFile(it).length() })
    }

    /** The notices of this class's documents, closed as the user closes them. */
    private fun forgetNotices() {
        val notices = graph.quarantine.notices
        notices.read().byKind().filter { (_, told) -> told.count > 0 }.forEach { (kind, told) ->
            val ours = told.files.filter { it.name in NAMES }
            if (ours.isNotEmpty()) notices.close(kind, Told(ours))
        }
    }

    private fun put(
        id: String,
        bytes: ByteArray,
    ): Uri {
        ask(TestDocumentsProvider.METHOD_PUT, id, Bundle().apply { putByteArray(EXTRA_BYTES, bytes) })
        return TestDocumentsProvider.uriOf(id)
    }

    private fun ask(
        method: String,
        arg: String? = null,
        extras: Bundle? = null,
    ): Bundle = checkNotNull(call(method, arg, extras, retry = true)) { "the test's provider did not answer $method" }

    /**
     * Calls the provider through an unstable client: this test must not be what ties the process to it. Null if it
     * died; with [retry] a provider that has just died is asked again, in its new process.
     */
    private fun call(
        method: String,
        arg: String? = null,
        extras: Bundle? = null,
        retry: Boolean,
    ): Bundle? {
        repeat(if (retry) ATTEMPTS else 1) {
            try {
                return client().use { client -> client.call(method, arg, extras) }
            } catch (e: DeadObjectException) {
                E2e.log("$TEST the provider died in $method: $e")
                SystemClock.sleep(RETRY_MS)
            }
        }
        return null
    }

    private fun client(): ContentProviderClient {
        val resolver = context.contentResolver
        return checkNotNull(resolver.acquireUnstableContentProviderClient(TestDocumentsProvider.AUTHORITY)) {
            "the test documents provider is not there"
        }
    }

    private fun passed(detail: String) {
        E2e.log("$TEST passed ${testName.methodName}: $detail; pid $pid (API ${Build.VERSION.SDK_INT})")
    }

    private companion object {
        const val TEST = "ProviderDeathEndToEndTest"
        const val EXTRA_BYTES = TestDocumentsProvider.EXTRA_BYTES

        /** More than a pipe holds (64 KiB), so that neither half of it, nor a write that nobody reads, ends alone. */
        const val PAYLOAD = 512 * 1024
        const val TEXT = "EgtKorin e2e: a harmless document of another app.\n"
        const val STEP_MS = 60_000L

        /** The system ends the processes tied to a provider as it handles its death: this is far more than it takes. */
        const val SETTLE_MS = 2_000L
        const val ATTEMPTS = 5
        const val RETRY_MS = 500L
        const val RECENT = 500

        /** Not a name that the system's own apps ask for, and not the one of the start. */
        const val FRESH_NAME = "auction.unityads.unity3d.com"
        val SINKHOLE = Regex("""\((0\.0\.0\.0|::|127\.0\.0\.1|::1)\)""")
        val NAMES = setOf("copied.bin", "code.png", "to-hold.bin", "saved.bin", "moved.bin")
    }
}
