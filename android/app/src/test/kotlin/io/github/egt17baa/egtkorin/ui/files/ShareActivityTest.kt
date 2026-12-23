// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.AndroidDocumentCalls
import io.github.egt17baa.egtkorin.files.DocumentCalls
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.FileSource
import io.github.egt17baa.egtkorin.files.MAX_SHARED
import io.github.egt17baa.egtkorin.files.OpenedFile
import io.github.egt17baa.egtkorin.files.ParsedAnalysis
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.PipeProvider
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.PICK
import io.github.egt17baa.egtkorin.ui.PICK_TYPES
import kotlinx.coroutines.flow.flowOf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.w3c.dom.Element
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import javax.xml.parsers.DocumentBuilderFactory

/**
 * «Compartir con EgtKorin» (Plan 5b Task 24, spec §5.8): the intent is hostile input; only the `content://` streams it
 * names are read, at most 20, read-only, without any storage permission; the screen shows the result itself and
 * never forwards the intent or starts anything. A plain `Application` (no app graph): the activity's test seams give it
 * a scan over the real `ContentResolver` and a provider that hands out a pipe.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ShareActivityTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()

    private fun content(n: Int) = Uri.parse("content://pipes/shared/$n")

    private fun send(stream: Uri?): Intent =
        Intent(Intent.ACTION_SEND).setType("*/*").apply { stream?.let { putExtra(Intent.EXTRA_STREAM, it) } }

    private fun sendMultiple(streams: List<Uri>): Intent =
        Intent(Intent.ACTION_SEND_MULTIPLE)
            .setType("*/*")
            .putParcelableArrayListExtra(Intent.EXTRA_STREAM, ArrayList(streams))

    // --- A scan over the real resolver: the gate opens each document read-only; the engine hashes its copy ---

    private val opens = CopyOnWriteArrayList<Uri>()

    /** The device's provider calls, recording what is opened. */
    private val documentCalls by lazy {
        val device = AndroidDocumentCalls(context.contentResolver)
        object : DocumentCalls by device {
            override fun open(
                uri: Uri,
                signal: CancellationSignal,
            ): ParcelFileDescriptor {
                opens += uri
                return device.open(uri, signal)
            }
        }
    }

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile = error("the gate opens, never the engine")

            override suspend fun hash(file: OpenedFile): FileHash {
                val bytes = FileInputStream(file.pfd.fileDescriptor).readBytes()
                val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                return FileHash(true, sha, bytes.size.toLong(), null, false, 0, nameRuleRan = true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome =
                FileScanOutcome(
                    hash,
                    ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList()),
                    null,
                    emptyList(),
                    null,
                )

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    private val readableAsked = mutableListOf<Uri>()

    @Before
    fun seams() {
        PipeProvider.content = "shared".toByteArray()
        PipeProvider.declared = null
        PipeProvider.modes.clear()
        Robolectric.setupContentProvider(PipeProvider::class.java, "pipes")
        ShareActivity.overrides =
            ShareActivity.Overrides(
                scans = {
                    PickedScans(
                        engine = engine,
                        gate = ProviderGate(documentCalls, File(it.cacheDir, "picked")),
                        hold = { _, _, _, _, _ -> error("never moved here") },
                        discard = { error("never moved here") },
                        markTold = {},
                        isDocumentUri = { false },
                    )
                },
                readable = { uri ->
                    readableAsked += uri
                    uri.authority == "pipes"
                },
            )
    }

    @After
    fun noSeams() {
        ShareActivity.overrides = null
    }

    /** Starts the share screen on [intent] and waits for its batch to end; returns the screen and its state. */
    private fun share(intent: Intent): Pair<ShareActivity, PickedResultState> {
        val activity = Robolectric.buildActivity(ShareActivity::class.java, intent).setup().get()
        val model = ViewModelProvider(activity)[PickedResultViewModel::class.java]
        val deadline = System.currentTimeMillis() + WAIT_MS
        while (model.state.value.scanning && System.currentTimeMillis() < deadline) Thread.sleep(10)
        shadowOf(activity.mainLooper).idle()
        return activity to model.state.value
    }

    private fun filesOf(intent: Intent): SharedFiles = (ShareIntake.read(intent) as SharedInput.Files).shared

    private fun assertNothingForwarded(activity: ShareActivity) {
        val app = shadowOf(context as Application)
        assertNull("no activity started", app.nextStartedActivity)
        assertNull("no activity started by the screen", shadowOf(activity).nextStartedActivity)
        assertNull("no service started", app.nextStartedService)
        assertTrue("no broadcast", app.broadcastIntents.isEmpty())
        assertTrue("no persisted grant", context.contentResolver.persistedUriPermissions.isEmpty())
    }

    // --- Tests ---

    @Test
    fun share_accepts_only_content_uris() {
        val streams =
            listOf(
                Uri.parse("file:///sdcard/Download/evil.apk"),
                Uri.parse("http://example.com/evil.apk"),
                Uri.parse("content:///no-authority"),
                // ContentResolver compares the scheme exactly: another case is another scheme.
                Uri.parse("CONTENT://pipes/shared/9"),
                Uri.parse("FILE:///sdcard/Download/evil.apk"),
                content(1),
                content(2),
            )
        val read = filesOf(sendMultiple(streams))
        assertEquals(listOf(content(1), content(2)), read.uris)
        assertEquals(streams.size, read.total)

        val (activity, state) = share(sendMultiple(streams + Uri.parse("content://other.app/doc")))

        assertEquals("only granted content streams are opened", listOf(content(1), content(2)), opens)
        assertEquals(listOf("r", "r"), PipeProvider.modes)
        assertEquals(2, state.analysed)
        assertEquals(8, state.total)
        assertEquals(
            FileVerdict.NO_MATCH,
            state.results
                .first()
                .decision
                ?.verdict,
        )
        assertNothingForwarded(activity)
    }

    /**
     * Task 23b: a known match on the share screen names the installed hash list's sources, as in the app: the batch
     * began with that generation installed (M-4).
     */
    @Test
    fun share_screen_carries_the_installed_hash_sources() {
        val seams = checkNotNull(ShareActivity.overrides)
        val known = HashSources(GENERATED_AT, listOf("ESET"))
        ShareActivity.overrides = ShareActivity.Overrides(seams.scans, seams.readable) { flowOf(known) }

        val (_, state) = share(send(content(1)))

        assertEquals(listOf("ESET"), state.hashSources)
    }

    @Test
    fun share_caps_at_20_and_says_how_many() {
        val streams = (1..25).map(::content)
        val read = filesOf(sendMultiple(streams))
        assertEquals(streams.take(MAX_SHARED), read.uris)
        assertEquals(25, read.total)

        val (_, state) = share(sendMultiple(streams))

        assertEquals(MAX_SHARED, state.analysed)
        assertEquals(25, state.total)
        assertEquals(streams.take(MAX_SHARED), opens)
        assertEquals("the grant of the rest is never even checked", streams.take(MAX_SHARED), readableAsked)
    }

    @Test
    fun share_never_forwards_the_intent() {
        val (activity, state) = share(send(content(1)))

        assertEquals(1, state.results.size)
        assertEquals(listOf(content(1)), opens)
        assertTrue("still showing its result", !activity.isFinishing)
        assertNothingForwarded(activity)
    }

    @Test
    fun a_malformed_or_hostile_share_opens_nothing() {
        val hostile =
            listOf(
                // No stream at all.
                send(null),
                // A file path: never opened with EgtKorin's own rights.
                send(Uri.parse("file:///data/data/io.github.egt17baa.egtkorin/databases/egtkorin.db")),
                // Another scheme.
                send(Uri.parse("http://example.com/evil.apk")),
                // A stream extra that is not a URI.
                Intent(Intent.ACTION_SEND).setType("*/*").putExtra(Intent.EXTRA_STREAM, "content://pipes/shared/1"),
                // An action this screen does not take.
                Intent(Intent.ACTION_VIEW, content(1)),
                // A content URI that was not granted.
                send(Uri.parse("content://not.granted/doc")),
            )
        for (intent in hostile) {
            val (activity, state) = share(intent)
            assertTrue("$intent opened nothing", opens.isEmpty())
            assertTrue(state.results.isEmpty())
            assertEquals(0, state.analysed)
            assertNothingForwarded(activity)
        }
    }

    @Test
    fun a_huge_share_is_counted_not_examined() {
        val streams = (1..HUGE).map(::content)
        val read = filesOf(sendMultiple(streams))
        assertEquals(MAX_SHARED, read.uris.size)
        assertEquals(HUGE, read.total)
    }

    @Test
    fun a_recreated_screen_does_not_scan_again() {
        val controller = Robolectric.buildActivity(ShareActivity::class.java, send(content(1))).setup()
        val model = ViewModelProvider(controller.get())[PickedResultViewModel::class.java]
        val deadline = System.currentTimeMillis() + WAIT_MS
        while (model.state.value.scanning && System.currentTimeMillis() < deadline) Thread.sleep(10)
        controller.recreate()
        Thread.sleep(50)
        assertEquals("the share is read once, not at every recreation", listOf(content(1)), opens)
    }

    @Test
    fun picker_and_share_need_no_storage_permission() {
        // The app holds no permission here: the share is read through the provider's grant alone.
        assertEquals(
            PackageManager.PERMISSION_DENIED,
            context.checkSelfPermission(Manifest.permission.MANAGE_EXTERNAL_STORAGE),
        )
        val (_, state) = share(send(content(1)))
        assertEquals(1, state.analysed)
        assertEquals(
            64,
            state.results
                .single()
                .scan
                ?.hash
                ?.sha256
                ?.length,
        )

        // «Analizar archivo»: the system picker, any type, several, nothing asked of the user but the choice.
        val pick = PICK.createIntent(context, PICK_TYPES)
        assertEquals(Intent.ACTION_OPEN_DOCUMENT, pick.action)
        assertEquals(listOf("*/*"), pick.getStringArrayExtra(Intent.EXTRA_MIME_TYPES)?.toList())
        assertTrue(pick.getBooleanExtra(Intent.EXTRA_ALLOW_MULTIPLE, false))

        // The share screen is exported with exactly SEND and SEND_MULTIPLE of any type, and no permission guards it.
        val activity = component("activity", ".ui.files.ShareActivity")
        assertEquals("true", activity.getAttribute("android:exported"))
        assertEquals("", activity.getAttribute("android:permission"))
        assertEquals("true", activity.getAttribute("android:excludeFromRecents"))
        val filters = activity.all("intent-filter")
        assertEquals(
            setOf(
                listOf("android.intent.action.SEND", "android.intent.category.DEFAULT", "*/*"),
                listOf("android.intent.action.SEND_MULTIPLE", "android.intent.category.DEFAULT", "*/*"),
            ),
            filters
                .map { f ->
                    f.all("action").map { it.getAttribute("android:name") } +
                        f.all("category").map { it.getAttribute("android:name") } +
                        f.all("data").map { it.getAttribute("android:mimeType") }
                }.toSet(),
        )
        assertTrue("no data element but the type", filters.flatMap { it.all("data") }.all { it.attributes.length == 1 })
    }

    private fun component(
        tag: String,
        name: String,
    ): Element {
        val file = File("src/main/AndroidManifest.xml") // Gradle runs unit tests in android/app
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        val manifest = factory.newDocumentBuilder().parse(file).documentElement
        return manifest.all(tag).single { it.getAttribute("android:name") == name }
    }

    private fun Element.all(tag: String): List<Element> {
        val nodes = getElementsByTagName(tag)
        return (0 until nodes.length).map { nodes.item(it) as Element }
    }

    private companion object {
        const val GENERATED_AT = 1_797_984_000L
        const val WAIT_MS = 5_000L
        const val HUGE = 10_000
    }
}
