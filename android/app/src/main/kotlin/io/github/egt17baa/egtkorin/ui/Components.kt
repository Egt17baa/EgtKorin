// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/** Minimum touch target (spec v1 §7: ≥ 48 dp). */
val MIN_TOUCH = 48.dp

/** The title of a [GlassCard] of a settings screen, a heading. */
@Composable
fun SectionTitle(title: String) {
    Text(
        title,
        color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle),
        style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.semantics { heading() },
    )
}

/** A secondary screen: a back button, a heading and a lazy list of [content], inside the safe drawing area. */
@Composable
fun SubScreen(
    title: String,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
    content: LazyListScope.() -> Unit,
) {
    val colors = LocalAuroraColors.current
    Column(modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = onBack, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text("‹ " + stringResource(R.string.navigate_back), color = colors.onBase)
            }
        }
        Text(
            title,
            color = colors.onBase,
            style = MaterialTheme.typography.headlineMedium,
            modifier = Modifier.padding(horizontal = 16.dp).heightIn(min = MIN_TOUCH).semantics { heading() },
        )
        LazyColumn(
            Modifier.fillMaxSize(),
            state = listState,
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            content = content,
        )
    }
}

/** A glass card with a column of content. */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    level: GlassLevel = GlassLevel.Subtle,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier.fillMaxWidth().glass(level).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        content = content,
    )
}

/** A short message (announced by TalkBack as it appears), under [title] if any, with a button that closes it. */
@Composable
fun MessageCard(
    text: String,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    title: String? = null,
) {
    val color = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    GlassCard(modifier, GlassLevel.Medium) {
        title?.let {
            val heading = Modifier.semantics { heading() }
            Text(it, color = color, style = MaterialTheme.typography.titleMedium, modifier = heading)
        }
        Text(
            text,
            color = color,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
        TextButton(onClick = onDismiss, modifier = Modifier.heightIn(min = MIN_TOUCH).align(Alignment.End)) {
            Text(stringResource(R.string.action_dismiss), color = color)
        }
    }
}

/** Plain text on a glass card (empty states, errors). */
@Composable
fun NoticeCard(
    text: String,
    modifier: Modifier = Modifier,
) {
    GlassCard(modifier) {
        val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
        Text(text, color = color, style = MaterialTheme.typography.bodyMedium)
    }
}

/** A glass row that opens another screen (one ≥ 56 dp target, announced as a button). */
@Composable
fun LinkCard(
    label: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    Box(
        modifier
            .fillMaxWidth()
            .glass(GlassLevel.Medium)
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = 56.dp)
            .padding(16.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        Text("$label  ›", color = text, style = MaterialTheme.typography.titleMedium)
    }
}

/** «Listas del <fecha>», or that they are still being prepared ([installedAtUnix] null). */
@Composable
fun listsDateText(installedAtUnix: Long?): String =
    installedAtUnix
        ?.let { stringResource(R.string.lists_date, Formats.date(it)) }
        ?: stringResource(R.string.lists_not_installed)

/** A button label's colour: [color] when enabled; dimmed to Material's disabled alpha (0.38) when not. */
fun buttonLabelColor(
    color: Color,
    enabled: Boolean,
): Color = if (enabled) color else color.copy(alpha = DISABLED_ALPHA)

/** Material 3's opacity for disabled content. */
private const val DISABLED_ALPHA = 0.38f
