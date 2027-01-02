// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.semantics.collapse
import androidx.compose.ui.semantics.expand
import androidx.compose.ui.semantics.semantics
import io.github.egt17baa.egtkorin.R

/**
 * [text], short with «Más detalles», or whole in its place with «Menos detalles». Short at first; what the person chose
 * outlives a rotation and being scrolled away, not leaving the screen. In a list, [key] is the row's own. Nothing that
 * can be done is in here: the buttons of its card are always in sight.
 */
@Composable
fun FoldingText(
    text: FoldedText,
    color: Color,
    modifier: Modifier = Modifier,
    key: Any? = null,
) {
    var open by rememberSaveable(text, key) { mutableStateOf(false) }
    val toggle = {
        open = !open
        true
    }
    Column(modifier) {
        Text(
            stringResource(if (open) text.full else text.short),
            color = color,
            style = MaterialTheme.typography.bodyMedium,
        )
        TextButton(
            onClick = { toggle() },
            modifier =
                Modifier.semantics {
                    // A screen reader says which of the two it is, and offers the other.
                    if (open) collapse(action = toggle) else expand(action = toggle)
                },
        ) {
            Text(stringResource(if (open) R.string.details_less else R.string.details_more), color = color)
        }
    }
}
