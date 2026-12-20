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
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.files.MAX_SHARED
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf

/** What a share brought: the first [MAX_SHARED] streams that may be opened ([uris]) out of the [total] it named. */
data class SharedFiles(
    val uris: List<Uri>,
    val total: Int,
)

/**
 * Reads a share (`ACTION_SEND`, `ACTION_SEND_MULTIPLE`) as hostile input: only `EXTRA_STREAM`, only its first
 * [MAX_SHARED] entries (the rest only counted), only `content://` with an authority (never `file://` nor another
 * scheme); anything else in the intent is ignored, and an extra that does not read as URIs counts as nothing. Whether
 * each URI may be read is checked later, off the main thread ([ShareActivity.readable]).
 */
object ShareIntake {
    @Suppress("TooGenericExceptionCaught") // A hostile extra may throw anything while it is read: nothing came.
    fun read(intent: Intent?): SharedFiles {
        val streams =
            try {
                streamsOf(intent)
            } catch (e: Exception) {
                safeLog("share: unreadable extras", e)
                emptyList()
            }
        val accepted =
            streams
                .take(MAX_SHARED)
                .filterNotNull()
                .filter(PickedScans::isContent)
                .distinct()
        return SharedFiles(accepted, streams.size)
    }

    private fun streamsOf(intent: Intent?): List<Uri?> =
        when (intent?.action) {
            Intent.ACTION_SEND -> {
                listOfNotNull(intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java))
            }

            Intent.ACTION_SEND_MULTIPLE -> {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java).orEmpty()
            }

            else -> {
                emptyList()
            }
        }
}

/**
 * «Compartir con EgtKorin» (spec Plan 5b §5.8), the app's only exported door besides the launcher
 * (`android/expected-exported.txt`): `SEND` and `SEND_MULTIPLE` of any type, nothing else. It treats the intent as
 * hostile ([ShareIntake]): it analyses at most [MAX_SHARED] `content://` files it was granted to read (not this app's
 * own providers), read-only, and shows the result itself. It never forwards the intent or starts anything, never
 * takes a persistable permission (the temporary grant ends with this screen), and changes no setting, list, result or
 * protection state: nothing is stored, and a move to the quarantine happens only on a tap here.
 */
class ShareActivity : ComponentActivity() {
    private val model by viewModels<PickedResultViewModel> {
        PickedResultViewModel.factory(
            { overrides?.scans?.invoke(this) ?: graphScans() },
            { overrides?.hashSources?.invoke() ?: (application as EgtKorinApplication).graph.knownMatchSources() },
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // A recreated screen already analysed its share (the view model kept the results). One share per screen: the
        // launch mode is standard, so a later share opens another screen and this one never reads a second intent.
        if (savedInstanceState == null) {
            val shared = ShareIntake.read(intent)
            val readable = overrides?.readable ?: ::readable
            model.scan(shared.uris, shared.total, readable)
        }
        setContent {
            AuroraTheme {
                val state by model.state.collectAsStateWithLifecycle()
                PickedResultScreen(state, PickedResultActions(model::move, model::dismissMessage, ::finish))
            }
        }
    }

    private fun graphScans(): PickedScans {
        val graph = (application as EgtKorinApplication).graph
        return PickedScans(graph.fileScanEngine, graph.quarantine, graph.providerGate) { uri ->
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
        /** The installed hash list's sources, named by a known match's sentence (Task 23b). */
        val hashSources: () -> Flow<HashSources> = { flowOf(HashSources()) },
    )

    internal companion object {
        @Volatile
        internal var overrides: Overrides? = null
    }
}
