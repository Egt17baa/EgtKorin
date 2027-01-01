// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.content.ActivityNotFoundException
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.files.FileScreenRequest
import io.github.egt17baa.egtkorin.files.FileScreenRequests
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.ui.files.FileDetailActions
import io.github.egt17baa.egtkorin.ui.files.FileDetailScreen
import io.github.egt17baa.egtkorin.ui.files.FileDetailViewModel
import io.github.egt17baa.egtkorin.ui.files.FilesListActions
import io.github.egt17baa.egtkorin.ui.files.FilesScreen
import io.github.egt17baa.egtkorin.ui.files.FilesViewModel
import io.github.egt17baa.egtkorin.ui.files.PickedResultActions
import io.github.egt17baa.egtkorin.ui.files.PickedResultScreen
import io.github.egt17baa.egtkorin.ui.files.PickedResultViewModel
import io.github.egt17baa.egtkorin.ui.files.QuarantineActions
import io.github.egt17baa.egtkorin.ui.files.QuarantineScreen
import io.github.egt17baa.egtkorin.ui.files.QuarantineViewModel

// The file screens' routes (spec Plan 5b §5.7, §5.8), shown by [AppContent].

/**
 * A file alert's tap (spec Plan 5b §5.7): the file's details, the results, or the quarantine with that held file
 * highlighted. Nothing is restored or deleted from here [N15]: the quarantine screen only highlights. Each request is
 * consumed; a path too long to carry opens the results instead.
 */
@Composable
internal fun FollowFileRequests(
    requests: FileScreenRequests,
    navigate: (Screen) -> Unit,
) {
    val current by rememberUpdatedState(navigate)
    LaunchedEffect(requests) {
        requests.pending.collect { request ->
            if (request != null) {
                current(fileScreen(request))
                requests.consume(request)
            }
        }
    }
}

/** The screen a file alert asks for. */
fun fileScreen(request: FileScreenRequest): Screen =
    when (request) {
        is FileScreenRequest.FileDetails -> {
            FileDetailArg.encode(request.path)?.let { Screen(Route.FileDetail, it) } ?: Screen(Route.Files)
        }

        FileScreenRequest.FilesList -> {
            Screen(Route.Files)
        }

        is FileScreenRequest.QuarantineItem -> {
            Screen(Route.Quarantine, request.id.takeIf(QuarantineArg::isId))
        }

        FileScreenRequest.QuarantineList -> {
            Screen(Route.Quarantine)
        }
    }

@Composable
internal fun FilesRoute(
    vm: FilesViewModel,
    navigate: (Screen) -> Unit,
    back: () -> Unit,
) {
    FollowVisible(vm, vm::visible)
    val state by vm.state.collectAsStateWithLifecycle()
    val open: (String) -> Unit = { path -> FileDetailArg.encode(path)?.let { navigate(Screen(Route.FileDetail, it)) } }
    FilesScreen(state, FilesListActions(onOpen = open, onBack = back))
}

@Composable
internal fun FileDetailRoute(
    vm: FileDetailViewModel,
    path: String,
    navigate: (Screen) -> Unit,
    back: () -> Unit,
) {
    FollowVisible(vm, vm::visible)
    val state by vm.state.collectAsStateWithLifecycle()
    // A rotation is not a second opening: what was said of this file stays.
    var opened by rememberSaveable(path) { mutableStateOf(false) }
    LaunchedEffect(vm, path) {
        if (!opened || vm.state.value.path != path) vm.show(path)
        opened = true
    }
    FileDetailScreen(
        state,
        FileDetailActions(
            onMove = vm::move,
            onOpenQuarantine = { id -> navigate(Screen(Route.Quarantine, id)) },
            onDismiss = vm::dismissMessage,
            onDismissLate = vm::dismissLate,
            onBack = back,
            onContacts = { navigate(Screen(Route.Contacts)) },
            onLook = vm::look,
            onCancelLook = vm::cancelLook,
        ),
    )
}

/**
 * [id]: the held file an alert asked for, highlighted only; no dialog opens by itself [N15]. A picked file's confirmed
 * «Restaurar» opens «Guardar como» ([SAVE_AS]) with its provider's name; the document the user creates goes to
 * `QuarantineViewModel.saveAs`, and a cancelled one restores nothing.
 */
@Composable
internal fun QuarantineRoute(
    vm: QuarantineViewModel,
    id: String?,
    contacts: () -> Unit = {},
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(vm, id) { vm.show(id) }
    var saving by rememberSaveable { mutableStateOf<String?>(null) }
    val saveAs =
        rememberLauncherForActivityResult(SAVE_AS) { document ->
            val held = saving
            saving = null
            if (held != null && document != null) vm.saveAs(held, document)
        }
    val actions =
        QuarantineActions(
            onRestore = vm::restore,
            onDelete = vm::delete,
            onKeepStuck = vm::keepStuck,
            onDeleteStuck = vm::deleteStuck,
            onDismiss = vm::dismissMessage,
            onBack = back,
            onSaveAs = { held, name ->
                saving = held
                if (!launched { saveAs.launch(name) }) saving = null
            },
            onCloseNotices = vm::closeNotices,
            onContacts = contacts,
        )
    QuarantineScreen(state, actions)
}

/**
 * «Analizar archivo» (spec Plan 5b §5.8): the system picker ([PICK], any type, several, no permission at all); the
 * documents chosen are scanned once by [picked] and their result opens. Nothing chosen: nothing happens.
 */
@Composable
internal fun rememberPickFiles(
    picked: () -> PickedResultViewModel,
    navigate: (Screen) -> Unit,
): () -> Unit {
    val current by rememberUpdatedState(navigate)
    val launcher =
        rememberLauncherForActivityResult(PICK) { uris ->
            if (uris.isNotEmpty()) {
                picked().scan(uris)
                current(Screen(Route.PickedResult))
            }
        }
    return { launched { launcher.launch(PICK_TYPES) } }
}

@Composable
internal fun PickedResultRoute(
    vm: PickedResultViewModel,
    contacts: () -> Unit = {},
    back: () -> Unit,
) {
    FollowVisible(vm, vm::visible)
    val state by vm.state.collectAsStateWithLifecycle()
    val actions =
        PickedResultActions(
            onMove = vm::move,
            onDismiss = vm::dismissMessage,
            onBack = back,
            onDismissLate = vm::dismissLate,
            onSeen = vm::seen,
            onContacts = contacts,
            onLook = vm::look,
            onCancelLook = vm::cancelLook,
        )
    PickedResultScreen(state, actions)
}

/**
 * «Guardar como» of a picked file (spec Plan 5b §5.6): `ACTION_CREATE_DOCUMENT`. The picker may still return an
 * existing document (the user confirms «¿Sobrescribir?»); EgtKorin never writes into one that has content (audit
 * DNH-M3).
 */
val SAVE_AS = ActivityResultContracts.CreateDocument("application/octet-stream")

/** «Analizar archivo»: `ACTION_OPEN_DOCUMENT` with [PICK_TYPES], several documents, read once. */
val PICK = ActivityResultContracts.OpenMultipleDocuments()

val PICK_TYPES = arrayOf("*/*")

/** Runs a launch; false (logged) when no app can answer it. */
private inline fun launched(launch: () -> Unit): Boolean =
    try {
        launch()
        true
    } catch (e: ActivityNotFoundException) {
        safeLog("files: no app for the system picker", e)
        false
    }
