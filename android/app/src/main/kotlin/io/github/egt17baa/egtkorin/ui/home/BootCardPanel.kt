// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.BootCard
import io.github.egt17baa.egtkorin.ui.FoldedText
import io.github.egt17baa.egtkorin.ui.FoldingText
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/**
 * That the protection may not start by itself, or did not, and where to allow it. Its button goes to this app's page
 * in Android's settings and never to those of the VPN, where «Desconectar» may be the only thing at hand.
 */
@Composable
internal fun BootCardPanel(
    card: BootCard,
    onAppSettings: () -> Unit,
    onUnderstood: () -> Unit,
) {
    val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    val text =
        when (card) {
            BootCard.UNSEEN -> FoldedText.BOOT_UNSEEN
            BootCard.FILTER_FAILED -> FoldedText.BOOT_FILTER_FAILED
            BootCard.WATCH_FAILED -> FoldedText.BOOT_WATCH_FAILED
        }
    Column(
        Modifier.fillMaxWidth().glass(GlassLevel.Subtle).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        FoldingText(text, color)
        OutlinedButton(onClick = onAppSettings, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.action_open_in_android_settings), color = color)
        }
        if (card == BootCard.UNSEEN) {
            TextButton(onClick = onUnderstood, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.action_understood), color = color)
            }
        }
    }
}
