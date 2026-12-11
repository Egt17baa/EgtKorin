// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** The whole `NOTICE` by sections, as it is: selectable, not summarised (the licences of the code and of the data). */
@Composable
fun LicensesScreen(
    state: LicensesState,
    modifier: Modifier = Modifier,
    actions: LicensesActions = LicensesActions(),
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    SubScreen(stringResource(R.string.licenses_title), actions.onBack, modifier) {
        item { Text(stringResource(R.string.licenses_intro), color = LocalAuroraColors.current.onBase) }
        if (state.failed) item { NoticeCard(stringResource(R.string.licenses_unreadable)) }
        state.sections.forEach { section ->
            item {
                GlassCard {
                    if (section.title.isNotEmpty()) {
                        Text(
                            section.title,
                            color = text,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.semantics { heading() },
                        )
                    }
                    SelectionContainer {
                        Text(section.body, color = text, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
    }
}

/** The licences screen over its view model. */
@Composable
fun LicensesRoute(
    vm: LicensesViewModel,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    LicensesScreen(state, actions = LicensesActions(back))
}
