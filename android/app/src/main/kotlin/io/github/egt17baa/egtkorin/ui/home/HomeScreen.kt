// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.layout.Measurable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.Discreet
import io.github.egt17baa.egtkorin.ui.LeaveButton
import io.github.egt17baa.egtkorin.ui.LinkCard
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.Route
import io.github.egt17baa.egtkorin.ui.apps.AppScanPanel
import io.github.egt17baa.egtkorin.ui.apps.AppsModuleCard
import io.github.egt17baa.egtkorin.ui.apps.AppsTabActions
import io.github.egt17baa.egtkorin.ui.apps.ScanPanelActions
import io.github.egt17baa.egtkorin.ui.files.FilesConsentDialog
import io.github.egt17baa.egtkorin.ui.files.FilesFullScanOffer
import io.github.egt17baa.egtkorin.ui.files.FilesModuleCard
import io.github.egt17baa.egtkorin.ui.files.FilesTabActions
import io.github.egt17baa.egtkorin.ui.files.FilesTabState
import io.github.egt17baa.egtkorin.ui.listsDateText
import io.github.egt17baa.egtkorin.ui.settings.LegalPage
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass

private enum class Tab(
    val label: Int,
) {
    Home(R.string.tab_home),
    Network(R.string.tab_network),
    Apps(R.string.tab_apps),
    Files(R.string.files_tab),
    Advanced(R.string.tab_advanced),
}

/** Everything the home screen can ask for. */
@Suppress("LongParameterList") // One callback per thing the screen can ask for, each a no-op by default.
class HomeActions(
    /** The protection switch (the activity asks for the VPN and notification permissions first). */
    val onToggle: (Boolean) -> Unit = {},
    /** The notice before the first start of the filter was accepted: called before [onToggle]. */
    val onFilterNoticeAccepted: () -> Unit = {},
    /** A document about the app, in the browser: only when the person taps it. */
    val onLegalPage: (LegalPage) -> Unit = {},
    /** A module card's switch: a filter category, or the app scanner for [ModuleKind.Antivirus]. */
    val onModule: (ModuleKind, Boolean) -> Unit = { _, _ -> },
    /** «Analizar ahora», «Pausar», «Reanudar» and the failure message of the app scanner. */
    val scan: ScanPanelActions = ScanPanelActions(),
    /** Pause for this many ms; negative: until resumed. */
    val onPause: (Long) -> Unit = {},
    val onResume: () -> Unit = {},
    val onOpen: (Route) -> Unit = {},
    val onNotificationSettings: () -> Unit = {},
    /** The phone's network settings, where private DNS is. */
    val onNetworkSettings: () -> Unit = {},
    /** This app's page in Android's settings. */
    val onAppSettings: () -> Unit = {},
    /** «Entendido» of the card about starting by itself. */
    val onBootUnderstood: () -> Unit = {},
    /** The Files tab (Task 23); its switch, like the module tile, goes through [onModule] after the consent. */
    val files: FilesTabActions = FilesTabActions(),
)

/** Hints from the permission flow ([ProtectionSwitch]). */
data class HomeNotice(
    val vpnDenied: Boolean = false,
    val alertsHidden: Boolean = false,
)

/**
 * Stateless home screen: header, shield and switch, lists, the app scanner's state and button, module grid, and the
 * glass bottom bar. The Apps tab is the app scanner ([AppsModuleCard]). That tab is [Discreet], and so is home while it
 * says that there is something to review in the apps: a tool that reads the screen must not learn it there.
 */
@Composable
fun HomeScreen(
    state: HomeState,
    modifier: Modifier = Modifier,
    actions: HomeActions = HomeActions(),
    notice: HomeNotice = HomeNotice(),
) {
    var selected by rememberSaveable { mutableIntStateOf(Tab.Home.ordinal) }
    val tab = Tab.entries[selected]
    // Legal opinion C3: the file module is switched on (tile or tab) only after `files_access_explainer`;
    // switching it off is direct.
    var consent by rememberSaveable { mutableStateOf(false) }
    val consented = withConsents(actions, askingFilterNotice(state, actions)) { consent = true }
    if (consent) {
        FilesConsentDialog(
            onConfirm = {
                consent = false
                actions.onModule(ModuleKind.Files, true)
            },
            onDismiss = { consent = false },
        )
    }
    // One place for both tabs, so that what is kept stays so from one to the other. On home, by what there is to look
    // at and not by the shield, which says other things for a moment.
    Discreet(on = tab == Tab.Apps || (tab == Tab.Home && state.apps.reviewNeeded)) {
        // The bar sits below the scrolling area, never on top of it: a node scrolled into view (a test's
        // performScrollTo, TalkBack or the keyboard bringing it into view) is never hidden under the bar.
        Column(modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
            // Above what scrolls: always in sight, and the first that a screen reader finds.
            if (tab == Tab.Apps) {
                val leave = Modifier.align(Alignment.End).padding(horizontal = 8.dp)
                LeaveButton(stringResource(R.string.action_leave_now), leave)
            }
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
                        HomeContent(state, consented, notice)
                    }

                    Tab.Network -> {
                        LinkCard(stringResource(R.string.open_log)) { actions.onOpen(Route.Log) }
                        LinkCard(stringResource(R.string.open_allow_list)) { actions.onOpen(Route.AllowList) }
                    }

                    Tab.Apps -> {
                        AppsTab(state, actions)
                    }

                    Tab.Files -> {
                        FilesModuleCard(filesTab(state), consented.files)
                    }

                    Tab.Advanced -> {
                        LinkCard(stringResource(R.string.open_settings)) { actions.onOpen(Route.Settings) }
                    }
                }
            }
            BottomBar(tab, { selected = it.ordinal })
        }
    }
}

@Composable
private fun AppsTab(
    state: HomeState,
    actions: HomeActions,
) {
    val tabActions =
        AppsTabActions(
            scan = actions.scan,
            onOpenList = { actions.onOpen(Route.Apps) },
            onOpenSettings = { actions.onOpen(Route.AppScanSettings) },
            onNotificationSettings = actions.onNotificationSettings,
            onStillVisible = { actions.onOpen(Route.StillVisible) },
        )
    AppsModuleCard(state.apps, state.appScanBusy, state.appScanFailed, tabActions, state.nowMs)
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
    state.bootCard?.let { BootCardPanel(it, actions.onAppSettings, actions.onBootUnderstood) }
    // From the first start, and not only in the settings, where they stay: until the filter's notice is accepted.
    if (state.firstStart) {
        for (page in LegalPage.entries) LinkCard(stringResource(page.label)) { actions.onLegalPage(page) }
    }
    FilesFullScanOffer(filesTab(state), actions.files)
    ListsAgeCard(state)
    AppScanPanel(state.apps, state.appScanBusy, state.appScanFailed, actions.scan, level = GlassLevel.Subtle)
    ModuleGrid(
        state.modules,
        apps = state.apps,
        appScanBusy = state.appScanBusy,
        files = state.files,
        filesBusy = state.filesBusy,
        onToggle = actions.onModule,
    )
    // Under the grid: each tile is a whole switch, with no room for a sentence.
    Text(
        stringResource(R.string.ads_trackers_side_effects),
        color = LocalAuroraColors.current.onBase,
        style = MaterialTheme.typography.bodyMedium,
    )
    // Plan 5c Task 22: beside the Antiphishing module (a switch), the checker is a screen of its own.
    LinkCard(stringResource(R.string.check_title)) { actions.onOpen(Route.Check) }
}

private fun filesTab(state: HomeState): FilesTabState {
    val failed = state.filesFailed != null
    val listsOld = ListsAge.isOldList(state.files.hashListAt, state.nowMs)
    return FilesTabState(state.files, state.filesBusy, failed, state.filesJustEnabled, listsOld)
}

/** [actions] with [onToggle], and the file module's «on» (tile and tab switch) asking for consent first with [ask]. */
private fun withConsents(
    actions: HomeActions,
    onToggle: (Boolean) -> Unit,
    ask: () -> Unit,
): HomeActions {
    val onModule: (ModuleKind, Boolean) -> Unit = { kind, on ->
        if (kind == ModuleKind.Files && on) ask() else actions.onModule(kind, on)
    }
    val f = actions.files
    return HomeActions(
        onToggle = onToggle,
        onFilterNoticeAccepted = actions.onFilterNoticeAccepted,
        onLegalPage = actions.onLegalPage,
        onModule = onModule,
        scan = actions.scan,
        onPause = actions.onPause,
        onResume = actions.onResume,
        onOpen = actions.onOpen,
        onNotificationSettings = actions.onNotificationSettings,
        onNetworkSettings = actions.onNetworkSettings,
        onAppSettings = actions.onAppSettings,
        onBootUnderstood = actions.onBootUnderstood,
        files =
            FilesTabActions(
                onEnabled = { onModule(ModuleKind.Files, it) },
                onRealtime = f.onRealtime,
                onGrantAccess = f.onGrantAccess,
                onFullScan = f.onFullScan,
                onCancelFullScan = f.onCancelFullScan,
                onDismissOffer = f.onDismissOffer,
                onDismissMessage = f.onDismissMessage,
                onOpenResults = { actions.onOpen(Route.Files) },
                onOpenQuarantine = { actions.onOpen(Route.Quarantine) },
                onNotificationSettings = actions.onNotificationSettings,
                onAnalyzeFile = f.onAnalyzeFile,
            ),
    )
}

@Composable
private fun ListsAgeCard(state: HomeState) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    Column(
        Modifier.fillMaxWidth().glass(GlassLevel.Subtle).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(listsDateText(state.listsShownAtUnix), color = text, style = MaterialTheme.typography.bodyMedium)
        if (state.listsStale) {
            Text(stringResource(R.string.lists_stale), color = text, style = MaterialTheme.typography.bodyMedium)
        }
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
    TabRows(
        modifier
            .fillMaxWidth()
            .padding(8.dp)
            .glass(level, RoundedCornerShape(28.dp))
            .padding(4.dp),
    ) {
        Tab.entries.forEach { tab ->
            val isSelected = tab == selected
            Box(
                Modifier
                    .widthIn(min = MIN_TOUCH)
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
                    maxLines = 1,
                    softWrap = false,
                )
            }
        }
    }
}

/**
 * The tabs in as few rows as their whole words need: each takes the width of its own and an equal part of what is left.
 * Equal widths broke the longest word on a phone.
 */
@Composable
private fun TabRows(
    modifier: Modifier = Modifier,
    tabs: @Composable () -> Unit,
) = Layout(tabs, modifier) { measurables, constraints ->
    val full = constraints.maxWidth
    val rows = mutableListOf<MutableList<Pair<Measurable, Int>>>()
    for (tab in measurables) {
        val width = tab.maxIntrinsicWidth(Constraints.Infinity).coerceAtMost(full)
        val fits = rows.lastOrNull()?.let { row -> row.sumOf { it.second } + width <= full } ?: false
        if (!fits) rows += mutableListOf<Pair<Measurable, Int>>()
        rows.last() += tab to width
    }
    val placed =
        rows.map { row ->
            val spare = (full - row.sumOf { it.second }) / row.size
            row.map { (tab, width) -> tab.measure(Constraints.fixedWidth(width + spare)) }
        }
    layout(full, placed.sumOf { row -> row.maxOf { it.height } }) {
        var y = 0
        for (row in placed) {
            var x = 0
            for (tab in row) {
                tab.placeRelative(x, y)
                x += tab.width
            }
            y += row.maxOf { it.height }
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
