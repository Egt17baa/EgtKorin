// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.ui.allow.AllowListActions
import io.github.egt17baa.egtkorin.ui.allow.AllowListScreen
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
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

/** The whole app UI: the Aurora theme around the four screens and the navigation between them. */
@Composable
fun AppContent(
    models: ScreenModels,
    protection: ProtectionSwitch,
    openNotificationSettings: () -> Unit,
) {
    AuroraTheme {
        AppNavigation { route, navigate, back ->
            when (route) {
                Route.Home -> HomeRoute(models.home(), protection, navigate, openNotificationSettings)
                Route.Log -> LogRoute(models.log(), back)
                Route.AllowList -> AllowListRoute(models.allowList(), back)
                Route.Settings -> SettingsRoute(models.settings(), back)
            }
        }
    }
}

@Composable
private fun HomeRoute(
    vm: HomeViewModel,
    protection: ProtectionSwitch,
    navigate: (Route) -> Unit,
    openNotificationSettings: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    val notice by protection.notice.collectAsStateWithLifecycle()
    val missing by protection.notificationsMissing.collectAsStateWithLifecycle()
    val actions =
        HomeActions(
            onToggle = protection::toggle,
            onCategory = vm::setCategory,
            onPause = vm::pause,
            onResume = vm::resume,
            onOpen = navigate,
            onNotificationSettings = openNotificationSettings,
        )
    val hints =
        HomeNotice(
            vpnDenied = notice == SwitchNotice.VPN_DENIED,
            alertsHidden = missing && state.settings.filterEnabled,
        )
    HomeScreen(state, actions = actions, notice = hints)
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
