// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.help

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.DiscreetScreen
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.LinkCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** What these screens do not hide, so that nobody counts on more than they do. */
@Composable
fun StillVisibleScreen(onBack: () -> Unit) {
    DiscreetScreen {
        SubScreen(stringResource(R.string.still_visible_title), onBack) {
            listOf(R.string.still_visible_limits, R.string.still_visible_list).forEach { text ->
                item {
                    GlassCard {
                        Text(
                            stringResource(text),
                            color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            }
        }
    }
}

/** The way to [StillVisibleScreen] from each of the discreet screens. */
@Composable
fun StillVisibleLink(onOpen: () -> Unit) = LinkCard(stringResource(R.string.still_visible_title), onClick = onOpen)
