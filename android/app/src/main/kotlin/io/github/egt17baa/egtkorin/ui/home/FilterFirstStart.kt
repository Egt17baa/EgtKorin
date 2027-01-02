// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.rememberObscuredGuard
import io.github.egt17baa.egtkorin.ui.settings.upstreamText

/**
 * The filter's switch of [actions], with its «on» behind [FilterFirstStartDialog] until it has been accepted. Turning
 * it off is direct.
 */
@Composable
fun askingFilterNotice(
    state: HomeState,
    actions: HomeActions,
): (Boolean) -> Unit {
    var asking by rememberSaveable { mutableStateOf(false) }
    if (asking) {
        FilterFirstStartDialog(
            state.settings.upstream.takeIf { state.upstreamKnown },
            privateDnsServerSet = state.privateDnsServerSet,
            onConfirm = {
                asking = false
                actions.onFilterNoticeAccepted()
                actions.onToggle(true)
            },
            onDismiss = { asking = false },
        )
    }
    return { on -> if (on && !state.settings.filterNoticeAccepted) asking = true else actions.onToggle(on) }
}

/**
 * Before the filter is turned on for the first time, and before Android asks for the VPN: what the filter sees, and
 * that what it lets through goes to [upstream] without encryption (null: the chosen one could not be read).
 * With a private DNS server set on the phone ([privateDnsServerSet]) that comes first: the filter will see nothing.
 * Only the first button goes on, and neither takes a touch through another app's window. The text scrolls: the
 * buttons stay in sight with the largest letter.
 */
@Composable
private fun FilterFirstStartDialog(
    upstream: Upstream?,
    privateDnsServerSet: Boolean,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    val guard = rememberObscuredGuard()
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            TextButton(onClick = onConfirm, modifier = guard.modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.filter_first_start_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = guard.modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.filter_first_start_cancel))
            }
        },
        title = { Text(stringResource(R.string.filter_first_start_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (privateDnsServerSet) Text(stringResource(R.string.private_dns_server_set))
                Text(
                    if (upstream == null) {
                        stringResource(R.string.filter_first_start_text_unknown_dns)
                    } else {
                        stringResource(R.string.filter_first_start_text, stringResource(upstreamText(upstream)))
                    },
                )
                if (guard.blocked) ObscuredTouchNote(Color.Unspecified)
            }
        },
    )
}
