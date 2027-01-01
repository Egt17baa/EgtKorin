// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.files.LargeLook
import io.github.egt17baa.egtkorin.files.LookEnd
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.apps.DetailButton
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/** «Mirar ahora» under the details of the file shown, if it can be looked at. */
internal fun LazyListScope.largeLook(
    state: FileDetailState,
    actions: FileDetailActions,
) {
    if (state.canLook) item { LargeLookCard(state.lookHere, actions.onLook, actions.onCancelLook) }
}

/**
 * «Mirar ahora» of a large file, with what it costs said before the tap; while it runs, how many files inside it has
 * gone through (the total is not known) and «Cancelar»; left before its end, why.
 */
@Composable
internal fun LargeLookCard(
    look: LargeLook?,
    onLook: () -> Unit,
    onCancel: () -> Unit,
) {
    val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    val body = MaterialTheme.typography.bodyMedium
    val told = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
    GlassCard {
        if (look?.running == true) {
            val title = stringResource(R.string.files_large_progress_title)
            Text(title, color = color, style = MaterialTheme.typography.titleMedium, modifier = told)
            if (look.examined > 0) {
                val done = pluralStringResource(R.plurals.files_large_progress_text, look.examined, look.examined)
                Text(done, color = color, style = body)
            }
            DetailButton(stringResource(R.string.files_full_cancel), onClick = onCancel)
        } else {
            look?.end?.let(::endTexts).orEmpty().forEach { text ->
                Text(stringResource(text), color = color, style = body, modifier = told)
            }
            Text(stringResource(R.string.files_large_look_now_battery), color = color, style = body)
            DetailButton(stringResource(R.string.files_large_look_now), onClick = onLook)
        }
    }
}

/** What is said of a stored file that was left: with no reason known, none is given. */
private fun endTexts(end: LookEnd): List<Int> =
    when (end) {
        LookEnd.CANCELLED -> listOf(R.string.files_large_cancelled)
        LookEnd.UNPLUGGED -> listOf(R.string.files_large_paused_unplugged, R.string.files_large_paused_next)
        LookEnd.HOT -> listOf(R.string.files_large_paused_heat, R.string.files_large_paused_next)
        LookEnd.SAVER -> listOf(R.string.files_large_paused_saver, R.string.files_large_paused_next)
        LookEnd.OTHER -> listOf(R.string.files_large_paused_next)
    }
