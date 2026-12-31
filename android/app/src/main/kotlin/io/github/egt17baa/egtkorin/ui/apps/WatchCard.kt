// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/**
 * The card of the level of an app: [title] as a heading, then [content]. With [amber] (only the two levels of
 * [hiddenOrListed]) it has the edge and the icon, which add nothing to what the title says.
 */
@Composable
fun WatchCard(
    title: String,
    amber: Boolean,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        Modifier.fillMaxWidth().watchGlass(GlassLevel.Medium, amber).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(ICON_GAP)) {
            if (amber) Lifebuoy()
            Heading(title)
        }
        content()
    }
}

/** The glass of a card or of a row, with the edge of the colour when [amber]. */
@Composable
internal fun Modifier.watchGlass(
    level: GlassLevel,
    amber: Boolean,
): Modifier {
    if (!amber) return glass(level)
    val edge = BorderStroke(EDGE, LocalAuroraColors.current.watch)
    return testTag("watch-amber").glass(level, edge = edge)
}

/** Not read aloud: the title beside it already says it. */
@Composable
internal fun Lifebuoy() {
    Icon(
        painterResource(R.drawable.ic_lifebuoy),
        contentDescription = null,
        tint = LocalAuroraColors.current.watch,
        modifier = Modifier.size(24.dp).testTag("watch-lifebuoy"),
    )
}

internal val ICON_GAP = 12.dp
private val EDGE = 2.dp
