// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.files.FileScreenRequest
import io.github.egt17baa.egtkorin.files.FileScreenRequests
import io.github.egt17baa.egtkorin.ui.files.FileDetailActions
import io.github.egt17baa.egtkorin.ui.files.FileDetailScreen
import io.github.egt17baa.egtkorin.ui.files.FileDetailViewModel
import io.github.egt17baa.egtkorin.ui.files.FilesListActions
import io.github.egt17baa.egtkorin.ui.files.FilesScreen
import io.github.egt17baa.egtkorin.ui.files.FilesViewModel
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
    val state by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(vm, path) { vm.show(path) }
    FileDetailScreen(
        state,
        FileDetailActions(
            onMove = vm::move,
            onOpenQuarantine = { id -> navigate(Screen(Route.Quarantine, id)) },
            onDismiss = vm::dismissMessage,
            onBack = back,
        ),
    )
}

/** [id]: the held file an alert asked for, highlighted only; no dialog opens by itself [N15]. */
@Composable
internal fun QuarantineRoute(
    vm: QuarantineViewModel,
    id: String?,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(vm, id) { vm.show(id) }
    QuarantineScreen(state, QuarantineActions(vm::restore, vm::delete, vm::dismissMessage, back))
}
