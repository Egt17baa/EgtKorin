// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

private enum class Tab(
    val label: Int,
) {
    Home(R.string.tab_home),
    Network(R.string.tab_network),
    Apps(R.string.tab_apps),
    Advanced(R.string.tab_advanced),
}

/** Stateless home screen: header, shield, scan button, module grid and the glass bottom bar. */
@Composable
fun HomeScreen(
    state: HomeState,
    modifier: Modifier = Modifier,
) {
    var selected by rememberSaveable { mutableIntStateOf(Tab.Home.ordinal) }
    val tab = Tab.entries[selected]
    Box(modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = BAR_CLEARANCE),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Header()
            when (tab) {
                Tab.Home -> HomeContent(state)
                else -> ComingSoon()
            }
        }
        BottomBar(tab, { selected = it.ordinal }, Modifier.align(Alignment.BottomCenter))
    }
}

private val BAR_CLEARANCE = 96.dp

@Composable
private fun Header() {
    Text(
        stringResource(R.string.app_name),
        color = LocalAuroraColors.current.onBase,
        style = MaterialTheme.typography.headlineMedium,
        modifier = Modifier.heightIn(min = 48.dp).semantics { heading() },
    )
}

@Composable
private fun HomeContent(state: HomeState) {
    val colors = LocalAuroraColors.current
    ShieldCard(state)
    Column(
        Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        // Disabled until Plan 4 brings the scanner; the explanation sits beside it so it is read as one unit.
        Button(
            onClick = {},
            enabled = false,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            colors =
                ButtonDefaults.buttonColors(
                    disabledContainerColor = colors.seed.copy(alpha = 0.25f),
                    disabledContentColor = colors.onBase,
                ),
        ) {
            Text(stringResource(R.string.scan_now), style = MaterialTheme.typography.labelLarge)
        }
        Text(
            stringResource(R.string.available_soon),
            color = colors.onBase,
            style = MaterialTheme.typography.labelMedium,
        )
    }
    ModuleGrid(state.modules)
}

@Composable
private fun ComingSoon() {
    val colors = LocalAuroraColors.current
    val level = GlassLevel.Medium
    val text = colors.onGlass(level)
    Column(
        Modifier.fillMaxWidth().glass(level).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            stringResource(R.string.coming_soon),
            color = text,
            style = MaterialTheme.typography.headlineMedium,
            textAlign = TextAlign.Center,
        )
        Text(
            stringResource(R.string.coming_soon_detail),
            color = text,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun BottomBar(
    selected: Tab,
    onSelect: (Tab) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalAuroraColors.current
    val level = GlassLevel.Strong
    val text = colors.onGlass(level)
    Row(
        modifier
            .fillMaxWidth()
            .padding(8.dp)
            .glass(level, RoundedCornerShape(28.dp))
            .padding(4.dp),
        horizontalArrangement = Arrangement.SpaceEvenly,
    ) {
        Tab.entries.forEach { tab ->
            val isSelected = tab == selected
            Box(
                Modifier
                    .weight(1f)
                    .heightIn(min = 56.dp)
                    .glassSelection(isSelected, colors.seed)
                    .selectable(selected = isSelected, role = Role.Tab, onClick = { onSelect(tab) })
                    .padding(horizontal = 4.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    stringResource(tab.label),
                    color = text,
                    style = MaterialTheme.typography.labelLarge,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

private fun Modifier.glassSelection(
    selected: Boolean,
    seed: Color,
): Modifier =
    if (selected) {
        this.then(Modifier.background(seed.copy(alpha = 0.30f), RoundedCornerShape(22.dp)))
    } else {
        this
    }
