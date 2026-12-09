// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.lifecycle.lifecycleScope
import io.github.egt17baa.egtkorin.apps.AlertRequestHandler
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.apps.AppScanScheduler
import io.github.egt17baa.egtkorin.filter.safeLog
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.lists.UpdateScheduler
import io.github.egt17baa.egtkorin.ui.AppContent
import io.github.egt17baa.egtkorin.ui.ScreenModels
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
import io.github.egt17baa.egtkorin.ui.home.HomeSources
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.home.PermissionGate
import io.github.egt17baa.egtkorin.ui.home.ProtectionSwitch
import io.github.egt17baa.egtkorin.ui.home.SwitchMemory
import io.github.egt17baa.egtkorin.ui.log.LogViewModel
import io.github.egt17baa.egtkorin.ui.settings.ListsStatus
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * The only activity: the four screens, plus the permissions behind the protection switch ([PermissionGate]): VPN
 * consent through `VpnService.prepare`, and POST_NOTIFICATIONS on Android 13+ when protection is turned on. It also
 * receives the app alerts' requests ([AppIntents.requestOf], Task 12) and hands them to [AlertRequestHandler]; it
 * does not navigate (the Apps tab collects `AppGraph.appDetailRequests`, Task 13).
 */
class MainActivity :
    ComponentActivity(),
    PermissionGate {
    private val graph: AppGraph get() = (application as EgtKorinApplication).graph

    private val home by viewModels<HomeViewModel> {
        HomeViewModel.factory(graph.nativeLoader) {
            HomeSources(
                filter = graph.filter,
                settings = graph.settings.settings,
                listsChanged = combine(graph.listsUpdater.lastResult, graph.listsUpdater.installs) { r, n -> r to n },
                listsInstalledAtUnix = graph.listsStore::installedGeneratedAtUnix,
                clock = System::currentTimeMillis,
            )
        }
    }
    private val log by viewModels<LogViewModel> {
        LogViewModel.factory(
            events = { graph.db.blockEvents().recent(LogViewModel.MAX_ITEMS) },
            allowed = { graph.db.allowedDomains().all() },
            allow = { graph.filter.allow(it) },
            clear = { graph.db.blockEvents().deleteAll() },
        )
    }
    private val allowList by viewModels<AllowListViewModel> {
        AllowListViewModel.factory(
            allowed = { graph.db.allowedDomains().all() },
            add = { graph.filter.allow(it) },
            remove = { graph.db.allowedDomains().remove(it) },
        )
    }
    private val settings by viewModels<SettingsViewModel> {
        SettingsViewModel.factory({ graph.settings }, { AppListsStatus(graph) }, { graph.filter.operatorFallback })
    }

    private val switchMemory by viewModels<SwitchMemory>()
    private val alertRequests by lazy {
        AlertRequestHandler(
            row = { graph.db.appScans().get(it) },
            activeAdmins = { graph.installedApps.capabilities().deviceAdmins },
            startUninstall = ::startActivity,
            showDetails = graph.appDetailRequests::request,
        )
    }
    private lateinit var protection: ProtectionSwitch
    private val vpnConsent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            protection.onVpnResult(it.resultCode == RESULT_OK)
        }
    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { protection.onNotificationsResult(it) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        graph.startListsMaintenance()
        protection =
            ProtectionSwitch(
                Build.VERSION.SDK_INT,
                this,
                start = { home.start() },
                stop = { home.stop() },
                memory = switchMemory,
            )
        enableEdgeToEdge()
        val models = ScreenModels({ home }, { log }, { allowList }, { settings })
        setContent { AppContent(models, protection, ::openNotificationSettings) }
        // A recreated activity already handled its intent.
        if (savedInstanceState == null) handleAlert(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleAlert(intent)
    }

    /** An app alert's request, if [intent] is a well-formed one (anyone can send this exported activity intents). */
    private fun handleAlert(intent: Intent?) {
        AppIntents.requestOf(intent)?.let { request -> lifecycleScope.launch { alertRequests.handle(request) } }
    }

    override fun onResume() {
        super.onResume()
        // The user may come back from the system settings (notifications) or after an update in the background.
        protection.refresh()
        home.refresh()
        // Spec Plan 5a §11 bis: a reconcile at every app open (with the module off the queue does nothing).
        try {
            AppScanScheduler.reconcileSoon(graph.appContext)
        } catch (e: IllegalStateException) {
            safeLog("app scan: reconcile not scheduled", e)
        }
    }

    override fun requestVpnIfNeeded(): Boolean {
        val consent = graph.filter.prepareIntent() ?: return true
        vpnConsent.launch(consent)
        return false
    }

    override fun notificationsGranted(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    override fun requestNotifications() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun openNotificationSettings() {
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
        try {
            startActivity(intent)
        } catch (e: ActivityNotFoundException) {
            safeLog("no notification settings screen", e)
        }
    }
}

/** The settings screen's view of the app's single list updater and store. */
private class AppListsStatus(
    private val graph: AppGraph,
) : ListsStatus {
    override val lastResult: StateFlow<Pair<Long, UpdateResult>?> get() = graph.listsUpdater.lastResult

    override val installs: Flow<Any?> get() = graph.listsUpdater.installs

    override fun installedGeneratedAtUnix(): Long? = graph.listsStore.installedGeneratedAtUnix()

    override fun updateNow() = UpdateScheduler.runNow(graph.appContext)
}
