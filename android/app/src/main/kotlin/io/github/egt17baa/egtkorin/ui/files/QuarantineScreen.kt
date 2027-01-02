// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small composable or text per part of the screen.

package io.github.egt17baa.egtkorin.ui.files

import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.referentialEqualityPolicy
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.files.NoticeKind
import io.github.egt17baa.egtkorin.files.Told
import io.github.egt17baa.egtkorin.ui.ConfirmedButton
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/**
 * The quarantine (spec Plan 5b §5.6, §5.8): each held file with its name, original folder, date and reason, and
 * «Restaurar» and «Borrar», both [ConfirmedButton]s (obscured touches refused, CRY-020; a confirmation every time:
 * `quarantine_confirm_restore_match` for a match, `quarantine_confirm_restore` otherwise, and
 * `quarantine_confirm_delete` for every delete, legal opinion C4). Nothing is restored or deleted but by a confirmed
 * tap here [N15], and a file of the stalkerware list is not deleted without the warning after it: an alert only
 * highlights its row and brings it into sight. The honest limit is always there, first in the list. It says that it is
 * empty only when there is no row at all: one left half way is not listed, and is counted instead; a move that cannot
 * end by itself is shown under that count, with what the person can do with its copy ([StuckRow]).
 */
@Composable
fun QuarantineScreen(
    state: QuarantineScreenState,
    actions: QuarantineActions = QuarantineActions(),
) {
    // Held here: a row out of sight is not composed.
    var warned by rememberSaveable { mutableStateOf<String?>(null) }
    // Set below, before any card is drawn: it needs to know how many there are.
    lateinit var onRow: QuarantineActions
    val cards = cardsAbove(state, actions) { onRow }
    val row = state.items.indexOfFirst { it.id == state.highlight }
    val list = rememberLazyListState()
    val leave = followAlert(list, state, if (row < 0) null else cards.size + row)
    val awaitAnswer = followAnswer(list, state)
    val delete = { id: String ->
        leave()
        awaitAnswer(id)
        if (state.stuck.any { it.id == id }) actions.onDeleteStuck(id) else actions.onDelete(id)
    }
    (state.items + state.stuck).firstOrNull { it.id == warned && !state.busy }?.let { item ->
        FileSafetyWarning(FileStep.DELETE, { warned = null }, actions.onContacts) { delete(item.id) }
    }
    onRow =
        QuarantineActions(
            onRestore = { id ->
                leave()
                awaitAnswer(id)
                actions.onRestore(id)
            },
            onDelete = { id ->
                val warns = (state.items + state.stuck).any { it.id == id && it.warnsBeforeDelete }
                if (warns) warned = id else delete(id)
            },
            onSaveAs = { id, name ->
                leave()
                awaitAnswer(id)
                actions.onSaveAs(id, name)
            },
            onKeepStuck = { id ->
                leave()
                awaitAnswer(id)
                actions.onKeepStuck(id)
            },
        )
    SubScreen(stringResource(R.string.files_action_quarantine_open), actions.onBack, listState = list) {
        cards.forEach { card -> item { card() } }
        items(state.items, key = { it.id }) { item ->
            QuarantineRow(item, highlighted = item.id == state.highlight, enabled = !state.busy, onRow)
        }
    }
}

/**
 * What is said above the rows, in order: one entry of the list each, so that a row's place in it can be told. The
 * messages come after [CARDS_ABOVE_MESSAGES] of them.
 */
private fun cardsAbove(
    state: QuarantineScreenState,
    actions: QuarantineActions,
    onStuck: () -> QuarantineActions,
): List<@Composable () -> Unit> =
    buildList {
        add { NoticeCard(stringResource(R.string.quarantine_honest_limit)) }
        state.messages.forEach { message ->
            add { MessageCard(messageText(message), { actions.onDismiss(message) }, title = messageTitle(message)) }
        }
        for ((kind, told) in state.notices.byKind()) {
            if (told.count > 0) {
                add { MessageCard(noticeText(noticeOf(kind), told), { actions.onCloseNotices(kind, told) }) }
            }
        }
        if (state.unreadable) add { NoticeCard(stringResource(R.string.quarantine_unreadable)) }
        if (state.unfinished > 0) add { NoticeCard(unfinishedText(state.unfinished)) }
        state.stuck.forEach { item -> add { StuckRow(item, enabled = !state.busy, onStuck()) } }
        if (state.loaded && !state.unreadable && state.isEmpty) {
            add { NoticeCard(stringResource(R.string.quarantine_empty)) }
        }
    }

/**
 * Keeps the alert's row, at [index] of [list] (null: no alert, or its row is not there), in sight: it goes there when
 * the row comes, and again at each change of [state], because a card that comes above pushes the row down. It stops for
 * good, until an alert of another file, when the person scrolls (by any means; this never counts as one:
 * `requestScrollToItem` is not a scroll in progress) or calls what is returned: they confirmed something, and its
 * answer is a card above, which going back to the row would hide.
 */
@Composable
private fun followAlert(
    list: LazyListState,
    state: QuarantineScreenState,
    index: Int?,
): () -> Unit {
    // The alert's file whose row the person left. Saved: a rotation does not take them back.
    var left by rememberSaveable { mutableStateOf<String?>(null) }
    val highlight by rememberUpdatedState(state.highlight)
    val leave = { highlight?.let { left = it } ?: Unit }
    LaunchedEffect(list) {
        snapshotFlow { list.isScrollInProgress }.collect { scrolling -> if (scrolling) leave() }
    }
    LaunchedEffect(state) {
        if (index != null && left != state.highlight) {
            left = null
            list.requestScrollToItem(index)
        }
    }
    return leave
}

/**
 * Brings the answer to what the person confirmed into sight, once: it is a card above every row, and a failure that is
 * not seen would pass for done. To be called with the file's id when they confirm; the answer is the first new one of
 * that file. No other answer moves the list.
 */
@Composable
private fun followAnswer(
    list: LazyListState,
    state: QuarantineScreenState,
): (String) -> Unit {
    var asked by rememberSaveable { mutableStateOf<String?>(null) }
    var olderWords by rememberSaveable { mutableStateOf<String?>(null) }
    // The same words can be said twice: which answer it is tells the new one, not what it says. It cannot be saved:
    // when the screen is made again, the answer there is now is the older one if it says the same ([olderWords]).
    var older by remember {
        val there = state.said.firstOrNull { it.file == asked && it.message.toString() == olderWords }
        mutableStateOf(there, referentialEqualityPolicy())
    }
    LaunchedEffect(state) {
        val at = state.said.indexOfFirst { it.file == asked }
        if (at >= 0 && state.said[at] !== older) {
            asked = null
            older = null
            list.requestScrollToItem(CARDS_ABOVE_MESSAGES + at)
        }
    }
    return { id ->
        asked = id
        older = state.said.firstOrNull { it.file == id }
        olderWords = older?.message?.toString()
    }
}

/** The honest limit. */
private const val CARDS_ABOVE_MESSAGES = 1

@Composable
private fun QuarantineRow(
    item: QuarantineItem,
    highlighted: Boolean,
    enabled: Boolean,
    actions: QuarantineActions,
) {
    val colors = LocalAuroraColors.current
    val text = colors.onGlass(GlassLevel.Medium)
    val body = MaterialTheme.typography.bodyMedium
    val shape = RoundedCornerShape(24.dp)
    val frame = if (highlighted) Modifier.border(2.dp, colors.seed, shape) else Modifier
    Column(
        Modifier
            .fillMaxWidth()
            .glass(GlassLevel.Medium)
            .then(frame)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        if (highlighted) Text(stringResource(R.string.quarantine_from_alert), color = text, style = body)
        Text(item.name, color = text, style = MaterialTheme.typography.titleMedium)
        val folder =
            item.folder?.let { stringResource(R.string.quarantine_item_folder, it) }
                ?: stringResource(R.string.quarantine_item_picked)
        Text(folder, color = text, style = body)
        Text(stringResource(R.string.quarantine_item_date, Formats.dateTime(item.addedMs)), color = text, style = body)
        Text(stringResource(FileTexts.quarantineReason(item.reason)), color = text, style = body)
        if (item.copyGone) Text(stringResource(R.string.quarantine_copy_gone), color = text, style = body)
        if (item.damaged) Text(stringResource(R.string.quarantine_copy_damaged), color = text, style = body)
        if (enabled) Buttons(item, actions)
    }
}

/**
 * A move that did not end and that EgtKorin cannot end by itself: nobody knows whether the original is still where it
 * was. The person keeps the copy, which is then held as any other, or deletes it; each asks first, and says so.
 */
@Composable
private fun StuckRow(
    item: QuarantineItem,
    enabled: Boolean,
    actions: QuarantineActions,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val body = MaterialTheme.typography.bodyMedium
    Column(
        Modifier.fillMaxWidth().glass(GlassLevel.Medium).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(item.name, color = text, style = MaterialTheme.typography.titleMedium)
        item.folder?.let {
            Text(stringResource(R.string.quarantine_item_folder, it), color = text, style = body)
        }
        Text(stringResource(R.string.quarantine_stuck), color = text, style = body)
        if (enabled) {
            val keep = stringResource(R.string.quarantine_action_keep_copy)
            ConfirmedButton(
                label = keep,
                title = stringResource(R.string.quarantine_confirm_keep_copy_title),
                text = naming(item, stringResource(R.string.quarantine_confirm_keep_copy)),
                confirmLabel = keep,
                onConfirm = { actions.onKeepStuck(item.id) },
            )
            DeleteButton(
                item,
                R.string.quarantine_confirm_delete_stuck_title,
                R.string.quarantine_confirm_delete_stuck,
                actions,
            )
        }
    }
}

/**
 * «Restaurar» (to its folder; a picked file, which has none, through «Guardar como»: the confirmation says the user
 * chooses where) and «Borrar»; only this one of a file whose copy is gone or damaged. While a call is in flight no
 * button is shown, so no second confirmation can be asked.
 */
@Composable
private fun Buttons(
    item: QuarantineItem,
    actions: QuarantineActions,
) {
    if (!item.copyGone && !item.damaged) RestoreButton(item, actions)
    DeleteButton(item, R.string.quarantine_confirm_delete_title, R.string.quarantine_confirm_delete, actions)
}

@Composable
private fun RestoreButton(
    item: QuarantineItem,
    actions: QuarantineActions,
) {
    val restore = stringResource(R.string.quarantine_action_restore)
    ConfirmedButton(
        label = restore,
        title = stringResource(R.string.quarantine_confirm_restore_title),
        text = naming(item, stringResource(restoreConfirmation(item))),
        confirmLabel = restore,
        onConfirm = {
            if (item.origin == QuarantineOrigin.PICKED) {
                actions.onSaveAs(item.id, item.saveName)
            } else {
                actions.onRestore(item.id)
            }
        },
    )
}

/** Every delete asks with the same words, and with the same advice after them: none tells what a file is held for. */
@Composable
private fun DeleteButton(
    item: QuarantineItem,
    @StringRes title: Int,
    @StringRes confirmation: Int,
    actions: QuarantineActions,
) {
    val delete = stringResource(R.string.quarantine_action_delete)
    val question = stringResource(confirmation) + "\n\n" + stringResource(R.string.quarantine_delete_evidence)
    ConfirmedButton(
        label = delete,
        title = stringResource(title),
        text = naming(item, question),
        confirmLabel = delete,
        onConfirm = { actions.onDelete(item.id) },
    )
}

/**
 * The [question]'s text under the name of its file, on a line of its own between the quotes that it cannot close. As
 * the messages say it ([QuarantineItem.messageName]) and not as the row does: a long one keeps its extension, and its
 * direction does not reach the question. In the text's own slot, which scrolls: the buttons stay in sight, and TalkBack
 * reads the name with the text.
 */
private fun naming(
    item: QuarantineItem,
    question: String,
): String = "«${item.messageName}»\n\n$question"

/** Legal opinion C4: a match from a path, a match picked or shared, a risk picked or shared, or a risk. */
fun restoreConfirmation(item: QuarantineItem): Int {
    val picked = item.origin == QuarantineOrigin.PICKED
    return when {
        item.reason == QuarantineReason.KNOWN_MALWARE && picked -> R.string.quarantine_confirm_restore_match_picked
        item.reason == QuarantineReason.KNOWN_MALWARE -> R.string.quarantine_confirm_restore_match
        picked -> R.string.files_picked_restore_may_not_return
        else -> R.string.quarantine_confirm_restore
    }
}

/** Files that are not in the list and whose operation did not end: how many, never where they are. */
@Composable
private fun unfinishedText(n: Int): String = pluralStringResource(R.plurals.quarantine_unfinished, n, n)

@PluralsRes
private fun noticeOf(kind: NoticeKind): Int =
    when (kind) {
        NoticeKind.LEFT_BEHIND -> R.plurals.quarantine_save_as_left_behind
        NoticeKind.STILL_IN_PLACE -> R.plurals.quarantine_move_still_in_place
        NoticeKind.ORIGINAL_MAYBE_LEFT -> R.plurals.quarantine_original_maybe_left
        NoticeKind.NOT_MOVED -> R.plurals.quarantine_not_moved_after_close
    }

/**
 * [text] of [told]: files or documents that a restore may have left outside, which the user deletes (Task 15 M-a), or
 * files whose move did not end, where they were when EgtKorin looked, or documents that a move asked for may have left
 * in their app, or did not move. How many, and the names, between the quotes
 * that they cannot close; «…» stands for those past the notices' bound, or whose name could not be read.
 */
@Composable
private fun noticeText(
    @PluralsRes text: Int,
    told: Told,
): String {
    val named = told.names.map { "«" + FileTexts.messageName(it) + "»" }
    val names = named + if (told.more > 0) listOf("…") else emptyList()
    return pluralStringResource(text, told.count, told.count, names.joinToString(", "))
}

/** The name, and where it is now if that is known. */
@Composable
private fun restoredText(message: QuarantineMessage.Restored): String =
    message.place?.let { stringResource(R.string.quarantine_restored_in, message.name, it.text()) }
        ?: stringResource(R.string.quarantine_restored, message.name)

@Composable
private fun messageText(message: QuarantineMessage): String =
    when (message) {
        is QuarantineMessage.Restored -> {
            restoredText(message)
        }

        is QuarantineMessage.Kept -> {
            stringResource(FileTexts.keptText(message.why))
        }

        is QuarantineMessage.Deleted -> {
            stringResource(R.string.quarantine_deleted_named, message.name)
        }

        is QuarantineMessage.DeleteFailed -> {
            stringResource(R.string.quarantine_delete_failed_named, message.name)
        }

        is QuarantineMessage.DeleteUnknown -> {
            stringResource(R.string.quarantine_delete_unknown_named, message.name)
        }

        is QuarantineMessage.RestoreUnknown -> {
            stringResource(R.string.quarantine_restore_unknown_named, message.name)
        }

        is QuarantineMessage.CopyKept -> {
            stringResource(R.string.quarantine_copy_kept, message.name)
        }

        is QuarantineMessage.DamagedCopyKept -> {
            stringResource(R.string.quarantine_damaged_copy_kept, message.name)
        }

        is QuarantineMessage.DeletedInPlace -> {
            stringResource(R.string.quarantine_deleted_in_place, message.name)
        }

        is QuarantineMessage.OnlyCopy -> {
            stringResource(R.string.quarantine_only_copy, message.name)
        }

        is QuarantineMessage.NotHeld -> {
            stringResource(R.string.quarantine_not_held, message.name)
        }

        is QuarantineMessage.KeepUnknown -> {
            stringResource(R.string.quarantine_keep_unknown, message.name)
        }

        is QuarantineMessage.NeedsSaveAs -> {
            stringResource(R.string.files_picked_restore_may_not_return)
        }
    }

/** The file's name, for the sentences that do not say it: between the quotes that it cannot close. */
private fun messageTitle(message: QuarantineMessage): String? =
    when (message) {
        is QuarantineMessage.Kept -> "«${message.name}»"

        is QuarantineMessage.NeedsSaveAs -> "«${message.name}»"

        is QuarantineMessage.Restored,
        is QuarantineMessage.Deleted,
        is QuarantineMessage.DeleteFailed,
        is QuarantineMessage.DeleteUnknown,
        is QuarantineMessage.RestoreUnknown,
        is QuarantineMessage.CopyKept,
        is QuarantineMessage.DamagedCopyKept,
        is QuarantineMessage.DeletedInPlace,
        is QuarantineMessage.OnlyCopy,
        is QuarantineMessage.NotHeld,
        is QuarantineMessage.KeepUnknown,
        -> null
    }
