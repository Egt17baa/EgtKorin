// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppDetailRequests
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.ui.allow.AllowListActions
import io.github.egt17baa.egtkorin.ui.allow.AllowListScreen
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsActions
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsScreen
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsViewModel
import io.github.egt17baa.egtkorin.ui.apps.ScanPanelActions
import io.github.egt17baa.egtkorin.ui.home.HomeActions
import io.github.egt17baa.egtkorin.ui.home.HomeNotice
import io.github.egt17baa.egtkorin.ui.home.HomeScreen
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.home.ProtectionSwitch
import io.github.egt17baa.egtkorin.ui.home.SwitchNotice
import io.github.egt17baa.egtkorin.ui.log.LogActions
import io.github.egt17baa.egtkorin.ui.log.LogScreen
import io.github.egt17baa.egtkorin.ui.log.LogViewModel
import io.github.egt17baa.egtkorin.ui.settings.SettingsActions
import io.github.egt17baa.egtkorin.ui.settings.SettingsScreen
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.launch

/**
 * The whole app UI: the Aurora theme around the screens and the navigation between them. [detailRequests] is the app
 * alerts' «Ver detalles» (decisions D7): each request opens that app's details and is consumed.
 */
@Composable
fun AppContent(
    models: ScreenModels,
    protection: ProtectionSwitch,
    openNotificationSettings: () -> Unit,
    detailRequests: AppDetailRequests,
) {
    AuroraTheme {
        AppNavigation { screen, navigate, back ->
            FollowDetailRequests(detailRequests, navigate)
            when (screen.route) {
                Route.Home -> HomeRoute(models.home(), protection, navigate, openNotificationSettings)
                Route.Log -> LogRoute(models.log(), back)
                Route.AllowList -> AllowListRoute(models.allowList(), back)
                Route.Settings -> SettingsRoute(models.settings(), back)
                Route.AppScanSettings -> AppScanSettingsRoute(models.appScanSettings(), protection, back)
                Route.Apps, Route.AppDetail -> PendingRoute(screen.arg, back)
            }
        }
    }
}

/**
 * A request already pending when the UI starts is still there (a `StateFlow`); one that is not a package is dropped.
 */
@Composable
private fun FollowDetailRequests(
    requests: AppDetailRequests,
    navigate: (Screen) -> Unit,
) {
    val current by rememberUpdatedState(navigate)
    LaunchedEffect(requests) {
        requests.pending.collect { name ->
            if (name != null) {
                if (AppIntents.isPackageName(name)) current(Screen(Route.AppDetail, name))
                requests.consume(name)
            }
        }
    }
}

@Composable
private fun HomeRoute(
    vm: HomeViewModel,
    protection: ProtectionSwitch,
    navigate: (Screen) -> Unit,
    openNotificationSettings: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    val notice by protection.notice.collectAsStateWithLifecycle()
    val missing by protection.notificationsMissing.collectAsStateWithLifecycle()
    val ask = rememberPermissionAsk(protection)
    val actions =
        HomeActions(
            onToggle = protection::toggle,
            onModule = { kind, on -> vm.setModule(kind, on, ask) },
            scan = ScanPanelActions(vm::scanNow, vm::pauseScan, vm::dismissScanMessage),
            onPause = vm::pause,
            onResume = vm::resume,
            onOpen = { navigate(Screen(it)) },
            onNotificationSettings = openNotificationSettings,
        )
    val hints =
        HomeNotice(
            vpnDenied = notice == SwitchNotice.VPN_DENIED,
            alertsHidden = missing && state.settings.filterEnabled,
        )
    HomeScreen(state, actions = actions, notice = hints)
}

/**
 * Decisions D8: the notification permission, asked once the app scanner's setting is written. The view model calls
 * this on its own thread; the request itself runs on the main thread, while this screen is shown.
 */
@Composable
private fun rememberPermissionAsk(protection: ProtectionSwitch): () -> Unit {
    val main = rememberCoroutineScope()
    return {
        main.launch { protection.askNotificationsIfNeeded() }
    }
}

@Composable
private fun AppScanSettingsRoute(
    vm: AppScanSettingsViewModel,
    protection: ProtectionSwitch,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    val ask = rememberPermissionAsk(protection)
    LaunchedEffect(vm) { vm.refresh() }
    AppScanSettingsScreen(
        state,
        actions =
            AppScanSettingsActions(
                onEnabled = { vm.setEnabled(it, ask) },
                onScanSystemApps = vm::setScanSystemApps,
                scan = ScanPanelActions(vm::scanNow, vm::pause, vm::dismiss),
                onBack = back,
            ),
    )
}

/** The app list and the details arrive in the next commit of Task 13; until then a titled screen with «Atrás». */
@Composable
private fun PendingRoute(
    title: String?,
    back: () -> Unit,
) {
    SubScreen(title ?: stringResource(R.string.apps_open_list), back) {}
}

@Composable
private fun LogRoute(
    vm: LogViewModel,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    LogScreen(state, actions = LogActions(vm::setFilter, vm::allow, vm::dismissMessage, back, vm::clear))
}

@Composable
private fun AllowListRoute(
    vm: AllowListViewModel,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    AllowListScreen(state, actions = AllowListActions(vm::add, vm::remove, vm::dismissMessage, back))
}

@Composable
private fun SettingsRoute(
    vm: SettingsViewModel,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    // A message from an earlier visit is not news any more.
    LaunchedEffect(vm) { vm.clearRequest() }
    SettingsScreen(state, actions = SettingsActions(vm::setUpstream, vm::setUpdateOnlyUnmetered, vm::updateNow, back))
}
