// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.files.MAX_SHARED
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * What the result of «Analizar archivo» or «Compartir» shows: the [results] so far, [scanning] while the batch runs,
 * how many files came ([total]) and how many were gone through ([analysed]; fewer when more than [MAX_SHARED] came
 * or some were refused, which the screen says), the file being moved ([moving]) and what the last move did.
 */
data class PickedResultState(
    val scanning: Boolean = false,
    val total: Int = 0,
    val analysed: Int = 0,
    val results: List<PickedResult> = emptyList(),
    val moving: Uri? = null,
    val outcome: FileMoveOutcome? = null,
    /** The files moved to the quarantine from this screen. */
    val moved: Set<Uri> = emptySet(),
)

class PickedResultActions(
    val onMove: (Uri) -> Unit = {},
    val onDismiss: () -> Unit = {},
    val onBack: () -> Unit = {},
)

/**
 * The one-off results of picked or shared files (spec Plan 5b §5.8) over [scans]: nothing is stored, nothing is
 * moved but through [move], on a tap. A new batch replaces the one shown (and stops it if it still runs).
 */
class PickedResultViewModel(
    private val scans: PickedScans,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("picked failed", e) })
    private val mutableState = MutableStateFlow(PickedResultState())
    val state: StateFlow<PickedResultState> = mutableState.asStateFlow()
    private var batch: Job? = null

    /** The batch shown: an earlier one that ends late changes nothing. */
    @Volatile
    private var generation = 0

    init {
        scope.launch { scans.results.collect { list -> mutableState.update { it.copy(results = list) } } }
    }

    /**
     * Scans the [uris] that [accept] lets through (checked here, off the main thread; at most [MAX_SHARED] are
     * analysed); [total] is how many files came, refused ones included, so that the screen can say how many were not
     * analysed.
     */
    fun scan(
        uris: List<Uri>,
        total: Int = uris.size,
        accept: (Uri) -> Boolean = { true },
    ) {
        batch?.cancel()
        val mine = ++generation
        mutableState.update {
            it.copy(scanning = true, total = total, analysed = 0, outcome = null, moving = null, moved = emptySet())
        }
        batch =
            scope.launch {
                val analysed =
                    try {
                        scans.scan(uris.filter(accept))
                    } catch (e: CancellationException) {
                        throw e
                    } catch (
                        @Suppress("TooGenericExceptionCaught") e: Exception,
                    ) {
                        log("picked: batch failed", e)
                        0
                    }
                if (mine == generation) mutableState.update { it.copy(scanning = false, analysed = analysed) }
            }
    }

    /** «Mover a cuarentena» of [uri], on a tap in the result screen. */
    @Suppress("TooGenericExceptionCaught") // Whatever fails is «not moved», shown.
    fun move(uri: Uri) {
        if (state.value.moving != null) return
        mutableState.update { it.copy(moving = uri, outcome = null) }
        scope.launch {
            val outcome =
                try {
                    FileDetailViewModel.outcomeOf(scans.move(uri))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("picked: move failed", e)
                    FileMoveOutcome.NotMoved(null)
                }
            mutableState.update {
                val moved = if (outcome is FileMoveOutcome.Moved) it.moved + uri else it.moved
                it.copy(moving = null, outcome = outcome, moved = moved)
            }
        }
    }

    fun dismissMessage() = mutableState.update { it.copy(outcome = null) }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(scans: () -> PickedScans): ViewModelProvider.Factory =
            viewModelFactory { initializer { PickedResultViewModel(scans()) } }
    }
}
