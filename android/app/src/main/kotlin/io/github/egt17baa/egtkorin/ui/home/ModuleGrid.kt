// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

/** Two-column grid of module cards (a plain Row/Column grid: only four items, and the page scrolls). */
@Composable
fun ModuleGrid(
    modules: List<ModuleCard>,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        modules.chunked(2).forEach { row ->
            Row(
                Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                row.forEach { ModuleTile(it, Modifier.weight(1f).fillMaxHeight()) }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun ModuleTile(
    card: ModuleCard,
    modifier: Modifier = Modifier,
) {
    val colors = LocalAuroraColors.current
    val level = GlassLevel.Subtle
    val text = colors.onGlass(level)
    val name = stringResource(moduleName(card.kind))
    val statusRes =
        if (card.status == ModuleStatus.Active) R.string.module_status_active else R.string.module_status_not_active
    val status = stringResource(statusRes)
    val count = card.count?.toString() ?: stringResource(R.string.module_count_none)
    val description = stringResource(R.string.module_description, name, "$status, $count")
    Column(
        modifier
            .glass(level)
            .heightIn(min = 48.dp)
            .padding(16.dp)
            .semantics(mergeDescendants = true) { contentDescription = description },
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(name, color = text, style = MaterialTheme.typography.titleMedium)
        Text(status, color = text, style = MaterialTheme.typography.bodyMedium)
        Text(
            card.count?.toString() ?: stringResource(R.string.module_count_placeholder),
            color = text,
            style = MaterialTheme.typography.labelMedium,
        )
    }
}

private fun moduleName(kind: ModuleKind): Int =
    when (kind) {
        ModuleKind.Antivirus -> R.string.module_antivirus
        ModuleKind.Antiphishing -> R.string.module_antiphishing
        ModuleKind.Ads -> R.string.module_ads
        ModuleKind.Trackers -> R.string.module_trackers
    }
