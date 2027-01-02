// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.BuildConfig
import io.github.egt17baa.egtkorin.apps.AppDetailRequests
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.files.FileScreenRequests
import io.github.egt17baa.egtkorin.files.StorageIntents
import io.github.egt17baa.egtkorin.report.ForgetReports
import io.github.egt17baa.egtkorin.report.ReportRoute
import io.github.egt17baa.egtkorin.ui.allow.AllowListActions
import io.github.egt17baa.egtkorin.ui.allow.AllowListScreen
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppDetailActions
import io.github.egt17baa.egtkorin.ui.apps.AppDetailScreen
import io.github.egt17baa.egtkorin.ui.apps.AppDetailViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppListActions
import io.github.egt17baa.egtkorin.ui.apps.AppListScreen
import io.github.egt17baa.egtkorin.ui.apps.AppListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsActions
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsScreen
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsViewModel
import io.github.egt17baa.egtkorin.ui.apps.RemovalActions
import io.github.egt17baa.egtkorin.ui.apps.RemovalRoute
import io.github.egt17baa.egtkorin.ui.apps.ScanPanelActions
import io.github.egt17baa.egtkorin.ui.check.LeavableCheckRoute
import io.github.egt17baa.egtkorin.ui.check.RecentsImage
import io.github.egt17baa.egtkorin.ui.files.FilesTabActions
import io.github.egt17baa.egtkorin.ui.help.ContactsScreen
import io.github.egt17baa.egtkorin.ui.help.StillVisibleScreen
import io.github.egt17baa.egtkorin.ui.help.contactWords
import io.github.egt17baa.egtkorin.ui.home.HomeActions
import io.github.egt17baa.egtkorin.ui.home.HomeNotice
import io.github.egt17baa.egtkorin.ui.home.HomeScreen
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.home.ProtectionSwitch
import io.github.egt17baa.egtkorin.ui.home.SwitchNotice
import io.github.egt17baa.egtkorin.ui.log.LogActions
import io.github.egt17baa.egtkorin.ui.log.LogScreen
import io.github.egt17baa.egtkorin.ui.log.LogViewModel
import io.github.egt17baa.egtkorin.ui.settings.LicensesRoute
import io.github.egt17baa.egtkorin.ui.settings.SettingsActions
import io.github.egt17baa.egtkorin.ui.settings.SettingsScreen
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel
import io.github.egt17baa.egtkorin.ui.settings.legalPageUrl
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.launch

/**
 * The whole app UI: the Aurora theme around the screens and the navigation between them. [detailRequests] is the app
 * alerts' «Ver detalles» (decisions D7): each request opens that app's details and is consumed. [systemScreens] opens
 * a system screen (uninstall, settings) through `SystemScreens` (CRY-017) and, while one was not found, shows
 * `system_screen_not_found` until dismissed. [browser] opens a page that the person taps, and says when it could not.
 */
@Suppress("LongParameterList", "CyclomaticComplexMethod", "LongMethod") // The activity's inputs; one branch per route.
@Composable
fun AppContent(
    models: ScreenModels,
    protection: ProtectionSwitch,
    openNotificationSettings: () -> Unit,
    detailRequests: AppDetailRequests,
    systemScreens: SystemScreenUi,
    fileRequests: FileScreenRequests = FileScreenRequests(),
    browser: SystemScreenUi = SystemScreenUi({}),
) {
    val launch = systemScreens.open
    AuroraTheme {
        val missing by systemScreens.missing.collectAsStateWithLifecycle()
        val refused by systemScreens.refused.collectAsStateWithLifecycle()
        if (missing) SystemScreenNotFound(systemScreens.dismiss)
        if (refused) SystemScreenRefused(systemScreens.dismiss)
        val noBrowser by browser.refused.collectAsStateWithLifecycle()
        if (noBrowser) BrowserNotOpened(browser.dismiss)
        AppNavigation(open = { ForgetReports(models.reports, it) }) { screen, navigate, back ->
            FollowDetailRequests(detailRequests, navigate)
            FollowFileRequests(fileRequests, navigate)
            RecentsImage(checker = screen.route == Route.Check)
            when (screen.route) {
                Route.Home -> {
                    val pick = rememberPickFiles(models.picked, navigate)
                    HomeRoute(models.home(), protection, navigate, openNotificationSettings, launch, browser.open, pick)
                }

                Route.Log -> {
                    LogRoute(models.log(), back)
                }

                Route.AllowList -> {
                    AllowListRoute(models.allowList(), back)
                }

                Route.Settings -> {
                    SettingsRoute(models.settings(), browser.open, navigate, back)
                }

                Route.Licenses -> {
                    LicensesRoute(models.licenses(), back)
                }

                Route.AppScanSettings -> {
                    AppScanSettingsRoute(models.appScanSettings(), protection, back)
                }

                Route.Apps -> {
                    DiscreetScreen { AppListRoute(models.appList(), navigate, back) }
                }

                Route.AppDetail -> {
                    screen.arg?.let { name ->
                        DiscreetScreen { AppDetailRoute(models.appDetail(), name, launch, navigate, back) }
                    }
                }

                Route.Files -> {
                    FilesRoute(models.files(), navigate, back)
                }

                Route.FileDetail -> {
                    val path = screen.arg?.let(FileDetailArg::decode)
                    path?.let { DiscreetScreen { FileDetailRoute(models.fileDetail(), it, navigate, back) } }
                }

                Route.Quarantine -> {
                    QuarantineRoute(models.quarantine(), screen.arg, { navigate(Screen(Route.Contacts)) }, back)
                }

                Route.PickedResult -> {
                    DiscreetScreen {
                        PickedResultRoute(models.picked(), { navigate(Screen(Route.Contacts)) }, back)
                    }
                }

                Route.Check -> {
                    LeavableCheckRoute(models.check(), models.liveQrScan(), back)
                }

                Route.RemovalAssistant -> {
                    val contacts = { navigate(Screen(Route.Contacts)) }
                    val visible = { navigate(Screen(Route.StillVisible)) }
                    screen.arg?.let { name ->
                        val report = { navigate(Screen(Route.Report, name)) }
                        val actions = RemovalActions(back, contacts, visible, launch = launch, onReport = report)
                        RemovalRoute(models.removal(), name, actions)
                    }
                }

                Route.Contacts -> {
                    ContactsScreen(contactWords(LocalContext.current.resources), back)
                }

                Route.StillVisible -> {
                    StillVisibleScreen(back)
                }

                Route.Report -> {
                    val visible = { navigate(Screen(Route.StillVisible)) }
                    screen.arg?.let { ReportRoute(models.reports(), it, back, visible) }
                }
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

@Suppress("LongParameterList") // The tab's controls: the activity's inputs and the picker of «Analizar archivo».
@Composable
private fun HomeRoute(
    vm: HomeViewModel,
    protection: ProtectionSwitch,
    navigate: (Screen) -> Unit,
    openNotificationSettings: () -> Unit,
    launch: (Intent) -> Unit,
    browse: (Intent) -> Unit,
    analyzeFile: () -> Unit,
) {
    val context = LocalContext.current
    val packageName = context.packageName
    val state by vm.state.collectAsStateWithLifecycle()
    val notice by protection.notice.collectAsStateWithLifecycle()
    val missing by protection.notificationsMissing.collectAsStateWithLifecycle()
    val ask = rememberPermissionAsk(protection)
    val actions =
        HomeActions(
            onToggle = protection::toggle,
            onFilterNoticeAccepted = vm::acceptFilterNotice,
            onLegalPage = { browse(browserIntent(legalPageUrl(BuildConfig.VERSION_NAME, it))) },
            onModule = { kind, on -> vm.setModule(kind, on, ask) },
            scan = ScanPanelActions(vm::scanNow, vm::pauseScan, vm::dismissScanMessage),
            onPause = vm::pause,
            onResume = vm::resume,
            onOpen = { navigate(Screen(it)) },
            onNotificationSettings = openNotificationSettings,
            onNetworkSettings = { launch(Intent(Settings.ACTION_WIRELESS_SETTINGS)) },
            onAppSettings = { launch(AppIntents.ownSettings(context)) },
            onBootUnderstood = vm::bootUnderstood,
            files =
                FilesTabActions(
                    onRealtime = vm::setRealtimeWatch,
                    onGrantAccess = { launch(StorageIntents.allFilesAccess(packageName)) },
                    onFullScan = vm::scanFilesNow,
                    onCancelFullScan = vm::cancelFullFileScan,
                    onDismissOffer = vm::dismissFilesOffer,
                    onDismissMessage = vm::dismissFilesMessage,
                    onAnalyzeFile = analyzeFile,
                ),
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

@Composable
private fun AppListRoute(
    vm: AppListViewModel,
    navigate: (Screen) -> Unit,
    back: () -> Unit,
) {
    FollowVisible(vm, vm::visible)
    val state by vm.state.collectAsStateWithLifecycle()
    val open = { name: String -> navigate(Screen(Route.AppDetail, name)) }
    AppListScreen(state, AppListActions(open, back) { navigate(Screen(Route.StillVisible)) })
}

/**
 * Decisions D6: the details follow [packageName]; when the screen comes back to the front (the uninstall dialog, the
 * system settings) the view model scans the app again, unforced. The first resume of this screen is the arrival
 * itself; a request that replaces the package shown is not one, so the next resume refreshes the new package.
 */
@Composable
private fun AppDetailRoute(
    vm: AppDetailViewModel,
    packageName: String,
    launch: (Intent) -> Unit,
    navigate: (Screen) -> Unit,
    back: () -> Unit,
) {
    FollowVisible(vm, vm::visible)
    val state by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(vm, packageName) { vm.show(packageName) }
    var resumed by remember { mutableStateOf(false) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        if (resumed) vm.refresh()
        resumed = true
    }
    AppDetailScreen(
        state,
        packageName,
        AppDetailActions(
            onTrust = vm::trust,
            onUntrust = vm::untrust,
            onRescan = vm::rescan,
            onDismiss = vm::dismissMessage,
            onBack = back,
            launch = launch,
            onContacts = { navigate(Screen(Route.Contacts)) },
            onStillVisible = { navigate(Screen(Route.StillVisible)) },
            onReport = { navigate(Screen(Route.Report, packageName)) },
            onRemove = { navigate(Screen(Route.RemovalAssistant, packageName)) },
        ),
    )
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
    browse: (Intent) -> Unit,
    navigate: (Screen) -> Unit,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    // A message from an earlier visit is not news any more.
    LaunchedEffect(vm) { vm.clearRequest() }
    val actions =
        SettingsActions(
            onUpstream = vm::setUpstream,
            onUpdateOnlyUnmetered = vm::setUpdateOnlyUnmetered,
            onUpdateNow = vm::updateNow,
            onLicenses = { navigate(Screen(Route.Licenses)) },
            onLegalPage = { browse(browserIntent(legalPageUrl(BuildConfig.VERSION_NAME, it))) },
            onBack = back,
        )
    SettingsScreen(state, actions = actions)
}
