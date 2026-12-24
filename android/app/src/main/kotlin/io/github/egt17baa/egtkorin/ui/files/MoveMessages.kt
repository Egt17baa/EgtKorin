// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.files.MoveResult
import io.github.egt17baa.egtkorin.ui.MessageCard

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
) = late.forEach { message ->
    item {
        val title = stringResource(R.string.files_late_move_title)
        MessageCard(moveSentence(message), { onDismiss(message) }, title = title)
    }
}

/** This list without [closed] itself: an equal message of another file stays. */
internal fun <M> List<Said<M>>.closing(closed: M): List<Said<M>> = filterNot { it.message === closed }
