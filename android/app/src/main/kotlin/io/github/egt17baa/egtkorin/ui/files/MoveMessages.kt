// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.withResumed
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineDao
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.MoveResult
import io.github.egt17baa.egtkorin.files.NoticeRef
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import io.github.egt17baa.egtkorin.ui.MessageCard
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.onEach

/** What «Mover a cuarentena» did. */
sealed interface FileMoveOutcome {
    /**
     * In the quarantine as row [id]: «Ver en la cuarentena» opens it. [sourceLeft]: it may also still be in the app it
     * comes from.
     */
    data class Moved(
        val id: String,
        val sourceLeft: Boolean = false,
    ) : FileMoveOutcome

    /** Not moved, for [why]. */
    data class NotMoved(
        val why: MoveFailure,
    ) : FileMoveOutcome

    /** Not moved: another content, or no longer there. */
    data object Changed : FileMoveOutcome

    /** Nobody knows: no answer of the move itself, or it threw. Never said as «still in its place». */
    data object Unknown : FileMoveOutcome

    companion object {
        /** Null: the queue found no such row or file any more, and may have moved it itself before. */
        fun of(result: MoveResult?): FileMoveOutcome =
            when (result) {
                is MoveResult.Moved -> Moved(result.id, result.sourceLeft)
                is MoveResult.NotMoved -> NotMoved(result.why)
                MoveResult.Changed -> Changed
                null -> Unknown
            }
    }
}

/** [outcome] of the file that was called [name] ([FileTexts.messageName]) when its move was asked. */
data class MoveMessage(
    val name: String,
    val outcome: FileMoveOutcome,
    /** The quarantine's notice of the same answer, which goes once this message has been on the screen. */
    val notice: NoticeRef? = null,
)

/** All of it done; a file that may also still be in the app it comes from is left for the user to see to. */
internal val MoveMessage.isSuccess: Boolean get() = outcome is FileMoveOutcome.Moved && !outcome.sourceLeft

/** [message], said of [file]: whatever tells that file from any other, never its name alone. */
data class Said<out M>(
    val file: Any,
    val message: M,
)

/**
 * This list with [message] of [file] at its end, in the place of the older one of the same file. A success also takes
 * the place of the earlier successes; anything else stays until it is closed or its own file has a new answer.
 */
internal fun <M> List<Said<M>>.saying(
    file: Any,
    message: M,
    isSuccess: (M) -> Boolean,
): List<Said<M>> = without(file).filterNot { isSuccess(message) && isSuccess(it.message) } + Said(file, message)

/** This list without what was said of [file]. */
internal fun <M> List<Said<M>>.without(file: Any): List<Said<M>> = filterNot { it.file == file }

/** The row that [this] says is in the quarantine; null: it says so of none. */
internal val MoveMessage.heldAs: String? get() = (outcome as? FileMoveOutcome.Moved)?.id

/**
 * Whether a file said to be in the quarantine still is: [changes] tells that some row changed (Room: may throw), and
 * [isHeld] reads one row now, so an answer that comes before its change is not taken for a file that left.
 */
class HeldFiles(
    private val changes: Flow<Any?>,
    private val isHeld: suspend (String) -> Boolean,
) {
    /** At each change, calls [gone] with each of the rows [said] that is not held any more. */
    suspend fun follow(
        log: (String, Throwable?) -> Unit,
        said: () -> Set<String>,
        gone: (String) -> Unit,
    ) = changes
        .onEach { look(said(), gone) }
        .retryWithBackoff { e -> log("held files unreadable", e) }
        .collect()

    /** The same of row [id], now. If it cannot be read, what was said stays until the next change. */
    @Suppress("TooGenericExceptionCaught") // Whatever the store throws.
    suspend fun lookOnce(
        id: String,
        log: (String, Throwable?) -> Unit,
        gone: (String) -> Unit,
    ) = try {
        look(setOf(id), gone)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("held file unreadable", e)
    }

    private suspend fun look(
        said: Set<String>,
        gone: (String) -> Unit,
    ) = said.filterNot { isHeld(it) }.forEach(gone)

    companion object {
        /** Nothing ever leaves (tests). */
        val ALWAYS = HeldFiles(emptyFlow()) { true }

        fun of(dao: QuarantineDao) = HeldFiles(dao.observeAll()) { dao.get(it)?.state == QuarantineState.HELD }
    }
}

/** The sentence of [message], which names its file. */
@Composable
internal fun moveSentence(message: MoveMessage): String {
    val sentence = FileTexts.moveSentence(message.outcome)
    return stringResource(sentence, message.name)
}

/** The answers of files asked before and not shown now, each in a card of its own under its title until closed. */
internal fun LazyListScope.lateMoves(
    late: List<MoveMessage>,
    onDismiss: (MoveMessage) -> Unit,
    onSeen: (MoveMessage) -> Unit = {},
) = late.forEach { message ->
    item {
        val title = stringResource(R.string.files_late_move_title)
        Seen(message, { onSeen(message) }) {
            MessageCard(moveSentence(message), { onDismiss(message) }, title = title)
        }
    }
}

/**
 * Calls [onSeen] once [content], which says [what], has been in front of the user: the whole of it inside the
 * window, and the screen resumed. Composed below the fold, cut by an edge, or behind another app, it has not.
 */
@Composable
internal fun Seen(
    what: Any,
    onSeen: () -> Unit,
    content: @Composable () -> Unit,
) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val seen by rememberUpdatedState(onSeen)
    var visible by remember(what) { mutableStateOf(false) }
    LaunchedEffect(what, lifecycle, visible) {
        if (visible) lifecycle.withResumed { seen() }
    }
    val watch =
        Modifier.onGloballyPositioned { at ->
            // A pixel may go in the rounding.
            visible = at.size.height > 0 && at.boundsInWindow().height >= at.size.height - 1
        }
    Box(watch) { content() }
}

/** This list without [closed] itself: an equal message of another file stays. */
internal fun <M> List<Said<M>>.closing(closed: M): List<Said<M>> = filterNot { it.message === closed }
