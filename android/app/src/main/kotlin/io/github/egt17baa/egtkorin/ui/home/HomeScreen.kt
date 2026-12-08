// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.TextButton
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
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.Route
import io.github.egt17baa.egtkorin.ui.listsDateText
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

/** Everything the home screen can ask for. */
class HomeActions(
    /** The protection switch (the activity asks for the VPN and notification permissions first). */
    val onToggle: (Boolean) -> Unit = {},
    val onCategory: (FilterCategory, Boolean) -> Unit = { _, _ -> },
    /** Pause for this many ms; negative: until resumed. */
    val onPause: (Long) -> Unit = {},
    val onResume: () -> Unit = {},
    val onOpen: (Route) -> Unit = {},
    val onNotificationSettings: () -> Unit = {},
)

/** Hints from the permission flow ([ProtectionSwitch]). */
data class HomeNotice(
    val vpnDenied: Boolean = false,
    val alertsHidden: Boolean = false,
)

/** Stateless home screen: header, shield and switch, lists, scan button, module grid and the glass bottom bar. */
@Composable
fun HomeScreen(
    state: HomeState,
    modifier: Modifier = Modifier,
    actions: HomeActions = HomeActions(),
    notice: HomeNotice = HomeNotice(),
) {
    var selected by rememberSaveable { mutableIntStateOf(Tab.Home.ordinal) }
    val tab = Tab.entries[selected]
    // The bar sits below the scrolling area, never on top of it: a node scrolled into view (a test's
    // performScrollTo, TalkBack or the keyboard bringing it into view) is never hidden under the bar.
    Column(modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
        Column(
            Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Header { actions.onOpen(Route.Settings) }
            when (tab) {
                Tab.Home -> {
                    HomeContent(state, actions, notice)
                }

                Tab.Network -> {
                    LinkCard(stringResource(R.string.open_log)) { actions.onOpen(Route.Log) }
                    LinkCard(stringResource(R.string.open_allow_list)) { actions.onOpen(Route.AllowList) }
                }

                Tab.Apps -> {
                    ComingSoon()
                }

                Tab.Advanced -> {
                    LinkCard(stringResource(R.string.open_settings)) { actions.onOpen(Route.Settings) }
                }
            }
        }
        BottomBar(tab, { selected = it.ordinal })
    }
}

@Composable
private fun Header(onSettings: () -> Unit) {
    val colors = LocalAuroraColors.current
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(
            stringResource(R.string.app_name),
            color = colors.onBase,
            style = MaterialTheme.typography.headlineMedium,
            modifier = Modifier.weight(1f).heightIn(min = MIN_TOUCH).semantics { heading() },
        )
        TextButton(onClick = onSettings, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.open_settings), color = colors.onBase)
        }
    }
}

@Composable
private fun HomeContent(
    state: HomeState,
    actions: HomeActions,
    notice: HomeNotice,
) {
    ShieldCard(state, actions = actions, notice = notice)
    ListsAgeCard(state)
    ScanButton()
    ModuleGrid(state.modules, onToggle = actions.onCategory)
}

@Composable
private fun ListsAgeCard(state: HomeState) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    Column(
        Modifier.fillMaxWidth().glass(GlassLevel.Subtle).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(listsDateText(state.listsInstalledAtUnix), color = text, style = MaterialTheme.typography.bodyMedium)
        if (state.listsStale) {
            Text(stringResource(R.string.lists_stale), color = text, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun ScanButton() {
    val colors = LocalAuroraColors.current
    Column(
        Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        // Disabled until Plan 5 brings the scanner; the explanation sits beside it so it is read as one unit.
        Button(
            onClick = {},
            enabled = false,
            modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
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
}

/** A glass row that opens another screen. */
@Composable
private fun LinkCard(
    label: String,
    onClick: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    Box(
        Modifier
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
