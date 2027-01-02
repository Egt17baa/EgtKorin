// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.Process
import android.provider.DocumentsContract
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.files.LargeLooks
import io.github.egt17baa.egtkorin.files.MAX_SHARED
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.ui.Discreet
import io.github.egt17baa.egtkorin.ui.FollowVisible
import io.github.egt17baa.egtkorin.ui.check.CheckEntry
import io.github.egt17baa.egtkorin.ui.check.CheckEntryRoute
import io.github.egt17baa.egtkorin.ui.check.CheckViewModel
import io.github.egt17baa.egtkorin.ui.check.keepOutOfRecentsThumbnail
import io.github.egt17baa.egtkorin.ui.help.ContactsScreen
import io.github.egt17baa.egtkorin.ui.help.contactWords
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import io.github.egt17baa.egtkorin.ui.theme.enableDarkEdgeToEdge
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf

/** What a share brought: the first [MAX_SHARED] streams that may be opened ([uris]) out of the [total] it named. */
data class SharedFiles(
    val uris: List<Uri>,
    val total: Int,
)

/**
 * What a share brought (Plan 5c Task 23; spec §11 bis.1, one share target): files for the file analysis, a text for the
 * link checker, one image (the screen asks: «Analizar el archivo» or «Leer el QR»), or nothing usable.
 */
sealed interface SharedInput {
    data class Files(
        val shared: SharedFiles,
    ) : SharedInput

    /** `EXTRA_TEXT` as plain text (its spans dropped); untrusted, never cut here: the checker refuses one too long. */
    data class Text(
        val text: String,
    ) : SharedInput

    /** One `content://` stream the sender typed `image/…`: the user chooses what to do with it. */
    data class Image(
        val uri: Uri,
    ) : SharedInput

    data object Nothing : SharedInput
}

/**
 * Reads a share (`ACTION_SEND`, `ACTION_SEND_MULTIPLE`) as hostile input. Streams: only `EXTRA_STREAM`, only its first
 * [MAX_SHARED] entries (the rest only counted), only `content://` with an authority (never `file://` nor another
 * scheme); one stream typed `image/…` is an [SharedInput.Image], any other stream [SharedInput.Files] (as in Plan 5b).
 * `SEND` without a stream and with `EXTRA_TEXT` is a [SharedInput.Text], read as a `CharSequence` and kept as plain
 * text. Anything else in the intent is ignored, and an extra that does not read as expected counts as nothing.
 * Whether each URI may be read is checked later, off the main thread ([ShareActivity.readable], `QrReader`).
 */
object ShareIntake {
    @Suppress("TooGenericExceptionCaught") // A hostile extra may throw anything while it is read: nothing came.
    fun read(intent: Intent?): SharedInput =
        try {
            inputOf(intent)
        } catch (e: Exception) {
            safeLog("share: unreadable extras", e)
            SharedInput.Nothing
        }

    private fun inputOf(intent: Intent?): SharedInput =
        when (intent?.action) {
            Intent.ACTION_SEND -> {
                val stream = intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                if (stream != null) single(stream, intent.type) else textOf(intent)
            }

            Intent.ACTION_SEND_MULTIPLE -> {
                files(intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java).orEmpty())
            }

            else -> {
                SharedInput.Nothing
            }
        }

    private fun single(
        stream: Uri,
        type: String?,
    ): SharedInput {
        val image = Intent.normalizeMimeType(type)?.startsWith("image/") == true
        return if (image && PickedScans.isContent(stream)) SharedInput.Image(stream) else files(listOf(stream))
    }

    private fun textOf(intent: Intent): SharedInput =
        intent
            .getCharSequenceExtra(Intent.EXTRA_TEXT)
            ?.toString()
            ?.takeIf { it.isNotEmpty() }
            ?.let(SharedInput::Text)
            ?: SharedInput.Nothing

    private fun files(streams: List<Uri?>): SharedInput {
        if (streams.isEmpty()) return SharedInput.Nothing
        val accepted =
            streams
                .take(MAX_SHARED)
                .filterNotNull()
                .filter(PickedScans::isContent)
                .distinct()
        return SharedInput.Files(SharedFiles(accepted, streams.size))
    }
}

/** What the user chose for one shared image (spec §11 bis.1). */
enum class ImageChoice { ANALYZE_FILE, READ_QR }

/** What the share screen shows: the file results, the link checker, or the question about one image. */
internal sealed interface ShareMode {
    data object Files : ShareMode

    data object Check : ShareMode

    /** Who to call, from the file results: their warning, or the card of a file. */
    data object Contacts : ShareMode

    data class AskImage(
        val uri: Uri,
    ) : ShareMode
}

/** The share screen's mode, in memory only (after a process death the screen opens empty, on the file results). */
internal class ShareModeViewModel : ViewModel() {
    val mode = MutableStateFlow<ShareMode>(ShareMode.Files)
}

/**
 * «Compartir con EgtKorin» (spec Plan 5b §5.8; Plan 5c Task 23, §11 bis.1: the only share target, labelled
 * `check_share_label`), exported besides the launcher and «Comprobar con EgtKorin» (`android/expected-exported.txt`):
 * `SEND` and `SEND_MULTIPLE` of any type, nothing else. It treats the intent as hostile ([ShareIntake]):
 * - files: it analyses at most [MAX_SHARED] `content://` files it was granted to read (not this app's own
 *   providers), read-only, and shows the result itself;
 * - a text: the link checker (`CheckEntryRoute`); one over 65 536 bytes is refused, never cut;
 * - one image: it asks «Analizar el archivo» (as files) or «Leer el QR» (the image's QR in `:analyzer`, Task 21);
 *   the image is never a reason to open the camera.
 * The checker's «Escanear QR» asks for `CAMERA` and starts the camera only on its own tap, never from the share.
 *
 * It never forwards the intent or starts anything, never takes a persistable permission (the temporary grant ends
 * with this screen), and changes no setting, list, result or protection state: nothing is stored, and a move to the
 * quarantine happens only on a tap here. The share sheet starts it in the sharing app's task, where
 * `excludeFromRecents` does nothing: `keepOutOfRecentsThumbnail` keeps the screen out of that task's thumbnail. The
 * result of the files, whatever it says, is also kept for accessibility tools ([Discreet]), as in the app.
 */
class ShareActivity : ComponentActivity() {
    private val model by viewModels<PickedResultViewModel> {
        PickedResultViewModel.factory(
            { overrides?.scans?.invoke(this) ?: graphScans() },
            { overrides?.hashSources?.invoke() ?: (application as EgtKorinApplication).graph.knownMatchSources() },
            {
                overrides?.let { HeldFiles.ALWAYS }
                    ?: HeldFiles.of((application as EgtKorinApplication).graph.db.quarantine())
            },
            { overrides?.hashListWhole?.invoke() ?: (application as EgtKorinApplication).graph.hashListWhole() },
            { overrides?.stalkerware?.invoke() ?: (application as EgtKorinApplication).graph.stalkerwareSources() },
            { overrides?.let { LargeLooks() } ?: (application as EgtKorinApplication).graph.largeLooks() },
            { overrides?.clock?.invoke() ?: System.currentTimeMillis() },
        )
    }
    private val check by viewModels<CheckViewModel> { CheckEntry.factory(application) }
    private val share by viewModels<ShareModeViewModel>()
    private val liveScan = CheckEntry.liveScan()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        keepOutOfRecentsThumbnail()
        enableDarkEdgeToEdge()
        // A recreated screen already read its share (the view models kept the results). One share per screen: the
        // launch mode is standard, so a later share opens another screen and this one never reads a second intent.
        if (savedInstanceState == null) {
            when (val input = ShareIntake.read(intent)) {
                is SharedInput.Files -> scanFiles(input.shared.uris, input.shared.total)
                SharedInput.Nothing -> scanFiles(emptyList(), 0)
                is SharedInput.Text -> show(ShareMode.Check).also { check.checkShared(input.text) }
                is SharedInput.Image -> show(ShareMode.AskImage(input.uri))
            }
        }
        setContent {
            AuroraTheme {
                val mode by share.mode.collectAsStateWithLifecycle()
                when (val shown = mode) {
                    ShareMode.Files -> {
                        FollowVisible(model, model::visible)
                        val state by model.state.collectAsStateWithLifecycle()
                        val actions =
                            PickedResultActions(
                                model::move,
                                model::dismissMessage,
                                ::finish,
                                onSeen = model::seen,
                                onContacts = { show(ShareMode.Contacts) },
                                onLook = model::look,
                                onCancelLook = model::cancelLook,
                            )
                        // Without the button that leaves: this screen lives in the task of the app that shares.
                        Discreet { PickedResultScreen(state, actions) }
                    }

                    ShareMode.Contacts -> {
                        val back = { show(ShareMode.Files) }
                        BackHandler(onBack = back)
                        ContactsScreen(contactWords(LocalContext.current.resources), back)
                    }

                    ShareMode.Check -> {
                        CheckEntryRoute(check, liveScan, ::finish)
                    }

                    is ShareMode.AskImage -> {
                        ShareImageChoice(
                            onAnalyze = { chooseForImage(shown.uri, ImageChoice.ANALYZE_FILE) },
                            onReadQr = { chooseForImage(shown.uri, ImageChoice.READ_QR) },
                            onBack = ::finish,
                        )
                    }
                }
            }
        }
    }

    /** The answer to «¿Qué quieres hacer con esta imagen?»: the file analysis, or its QR read in `:analyzer`. */
    internal fun chooseForImage(
        uri: Uri,
        choice: ImageChoice,
    ) {
        when (choice) {
            ImageChoice.ANALYZE_FILE -> scanFiles(listOf(uri), 1)
            ImageChoice.READ_QR -> show(ShareMode.Check).also { check.checkImage(uri) }
        }
    }

    private fun scanFiles(
        uris: List<Uri>,
        total: Int,
    ) {
        show(ShareMode.Files)
        model.scan(uris, total, overrides?.readable ?: ::readable)
    }

    private fun show(mode: ShareMode) {
        share.mode.value = mode
    }

    private fun graphScans(): PickedScans {
        val graph = (application as EgtKorinApplication).graph
        return PickedScans(graph.fileScanEngine, graph.quarantine, graph.providerGate, graph::onEmulatedVolume) { uri ->
            DocumentsContract.isDocumentUri(this, uri)
        }
    }

    /**
     * Whether this app may read [uri] now, as the share granted it (`checkUriPermission` for this process), and [uri]
     * is not one of this app's own providers (never read with EgtKorin's own rights for someone else). Binder calls:
     * off the main thread.
     */
    @Suppress("TooGenericExceptionCaught") // Any failure is «not readable».
    private fun readable(uri: Uri): Boolean =
        try {
            val authority = uri.authority.orEmpty()
            val owner = packageManager.resolveContentProvider(authority, PackageManager.ComponentInfoFlags.of(0))
            val own = owner?.packageName == packageName
            val granted =
                !own &&
                    checkUriPermission(uri, Process.myPid(), Process.myUid(), Intent.FLAG_GRANT_READ_URI_PERMISSION) ==
                    PackageManager.PERMISSION_GRANTED
            // Never the URI itself (it names someone's file): only why it is not read.
            if (!granted) {
                safeLog(if (own) "share: refused, one of this app's own providers" else "share: refused, no grant")
            }
            granted
        } catch (e: Exception) {
            safeLog("share: permission unreadable", e)
            false
        }

    /** Test seams (Robolectric has no app graph or URI grants); null in the app. */
    internal class Overrides(
        val scans: (Context) -> PickedScans,
        val readable: (Uri) -> Boolean,
        /** Wall clock (ms) for the age of the list that the files were compared with. */
        val clock: () -> Long = System::currentTimeMillis,
        /** The installed hash list's sources, named by a known match's sentence (Task 23b). */
        val hashSources: () -> Flow<HashSources> = { flowOf(HashSources()) },
        val hashListWhole: () -> Flow<ListWhole> = { flowOf(ListWhole.NOT_KNOWN) },
        val stalkerware: () -> Flow<HashSources> = { flowOf(HashSources()) },
    )

    internal companion object {
        @Volatile
        internal var overrides: Overrides? = null
    }
}
