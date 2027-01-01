// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.allow

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.categoryText
import io.github.egt17baa.egtkorin.ui.rememberObscuredGuard
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** The user's exceptions with «Quitar», and a field to add one (spec Plan 4 §6.5). */
@Composable
fun AllowListScreen(
    state: AllowListState,
    modifier: Modifier = Modifier,
    actions: AllowListActions = AllowListActions(),
) {
    SubScreen(stringResource(R.string.open_allow_list), actions.onBack, modifier) {
        item { AddDomain(actions.onAdd) }
        state.message?.let { message ->
            item { MessageCard(messageText(message), actions.onDismissMessage) }
        }
        when {
            state.failed -> item { NoticeCard(stringResource(R.string.load_failed)) }
            !state.loading && state.domains.isEmpty() -> item { NoticeCard(stringResource(R.string.allow_empty)) }
            else -> items(state.domains, key = { it }) { DomainRow(it, state, actions.onRemove) }
        }
    }
}

@Composable
private fun AddDomain(onAdd: (String) -> Unit) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    var input by rememberSaveable { mutableStateOf("") }
    // Adding an exception lets a domain through the filter: refused under another app's window (review andc I3).
    val guard = rememberObscuredGuard()
    val submit = {
        guard.clear()
        onAdd(input)
        input = ""
    }
    GlassCard {
        Text(stringResource(R.string.allow_hint), color = text, style = MaterialTheme.typography.bodyMedium)
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = { Text(stringResource(R.string.allow_input)) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { submit() }),
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = submit,
            enabled = input.isNotBlank(),
            modifier = guard.modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
        ) {
            Text(stringResource(R.string.action_add))
        }
        if (guard.blocked) ObscuredTouchNote(text)
    }
}

@Composable
private fun DomainRow(
    domain: String,
    state: AllowListState,
    onRemove: (String) -> Unit,
) {
    val notApplying = domain in state.notApplying
    val covers = state.covers[domain]
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    val description = stringResource(R.string.remove_description, domain)
    GlassCard {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(domain, color = text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            OutlinedButton(
                onClick = { onRemove(domain) },
                modifier = Modifier.heightIn(min = MIN_TOUCH).semantics { contentDescription = description },
            ) {
                Text(stringResource(R.string.action_remove), color = text)
            }
        }
        if (covers != null) {
            // Granted phishing or malware from its block (confirmed): what it lets through, by name, never «ads only».
            val names = covers.sorted().map { stringResource(categoryText(it)) }.joinToString(", ")
            val covered = stringResource(R.string.allow_covers, names)
            Text(covered, color = text, style = MaterialTheme.typography.bodyMedium)
        }
        // Never «allowed» (engine review I5): a plain exception covers ads and trackers only. While the block log
        // cannot be read, no exception is known to apply, and one that covers more says so in words of its own.
        val applies =
            when {
                notApplying -> R.string.allow_not_applying
                covers == null -> R.string.allow_may_not_apply
                state.logUnreadable -> R.string.allow_covers_not_checked
                else -> null
            }
        applies?.let { Text(stringResource(it), color = text, style = MaterialTheme.typography.bodyMedium) }
    }
}

/** The text of an [AllowMessage] (shared with the log screen). */
@Composable
fun messageText(message: AllowMessage): String =
    when (message) {
        is AllowMessage.Added -> stringResource(R.string.msg_added, message.domain)
        is AllowMessage.Removed -> stringResource(R.string.msg_removed, message.domain)
        AllowMessage.Invalid -> stringResource(R.string.msg_invalid)
        AllowMessage.Full -> stringResource(R.string.msg_full)
        AllowMessage.Failed -> stringResource(R.string.msg_failed)
        AllowMessage.Cleared -> stringResource(R.string.msg_log_cleared)
    }
