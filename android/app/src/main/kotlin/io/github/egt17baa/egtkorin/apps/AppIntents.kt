// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.PendingIntent
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * The intents of the app alerts (Task 12). The alerts deliver [ACTION_APP_DETAILS] and [ACTION_APP_UNINSTALL] to
 * `MainActivity` with the package in [EXTRA_PACKAGE] and in `data = package:<name>`; `MainActivity` is exported, so
 * [requestOf] trusts neither until they agree, and [UninstallFlow] decides what an uninstall request may do. The
 * system intents built here are implicit: they are only ever launched through `SystemScreens`, which resolves each to
 * a system app's explicit component (CRY-017).
 */
@Suppress("TooManyFunctions") // Every intent of the alerts and of the details screen, built in one place.
object AppIntents {
    const val ACTION_APP_DETAILS = "io.github.egt17baa.egtkorin.apps.DETAILS"
    const val ACTION_APP_UNINSTALL = "io.github.egt17baa.egtkorin.apps.UNINSTALL"
    const val EXTRA_PACKAGE = "io.github.egt17baa.egtkorin.apps.PACKAGE"

    private const val MAX_PACKAGE_NAME = 255
    private const val ACTIVITY_FLAGS =
        Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
    private val PACKAGE_NAME = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*$")

    /** A well-formed Android package name ("android" included), at most 255 characters. */
    fun isPackageName(name: String): Boolean = name.length <= MAX_PACKAGE_NAME && PACKAGE_NAME.matches(name)

    /** The system's uninstall dialog for [packageName] (needs `REQUEST_DELETE_PACKAGES` from targetSdk 28). */
    fun uninstall(packageName: String): Intent = Intent(Intent.ACTION_DELETE, packageUri(packageName))

    /** The system's «App info» screen of [packageName]. */
    fun appSettings(packageName: String): Intent {
        val action = Settings.ACTION_APPLICATION_DETAILS_SETTINGS
        return Intent(action, packageUri(packageName))
    }

    /** The accessibility settings, where the user turns a service off. */
    fun accessibilitySettings(): Intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)

    /** The security settings: there is no public action for the list of device admin apps. */
    fun deviceAdminSettings(): Intent = Intent(Settings.ACTION_SECURITY_SETTINGS)

    /** This app's notification settings («Avisos» hints). */
    fun notificationSettings(packageName: String): Intent =
        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)

    /**
     * A notification's plain tap (the filter's notifications, the high risk summary, the full scan's notification) and
     * the VPN's configure intent: `MainActivity` with no action. With [ACTIVITY_FLAGS] an open `MainActivity` gets
     * `onNewIntent` (which ignores an intent with no alert action) and no second instance is stacked. The system keys a
     * `PendingIntent` on request code and `Intent.filterEquals`, not on the Intent's flags, and `FLAG_UPDATE_CURRENT`
     * replaces only extras: so this is the only builder of that record (CRY-019, `AppIntentsTest`).
     */
    fun openApp(context: Context): PendingIntent =
        PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java).addFlags(ACTIVITY_FLAGS),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    /** «Ver detalles» and the alert's tap: `MainActivity` asked to show [packageName]'s details. */
    fun openDetails(
        context: Context,
        packageName: String,
    ): PendingIntent = activity(context, ACTION_APP_DETAILS, packageName)

    /** «Desinstalar» (known malware only): `MainActivity` asked to uninstall [packageName], see [UninstallFlow]. */
    fun uninstallFromAlert(
        context: Context,
        packageName: String,
    ): PendingIntent = activity(context, ACTION_APP_UNINSTALL, packageName)

    /**
     * Null unless [intent] is one of ours, well formed, and not relaunched from the recents list (reopening from
     * recents must not raise the uninstall dialog again). Well formed: one of the two actions, a valid package name in
     * [EXTRA_PACKAGE] and `data` exactly `package:<that name>`.
     */
    fun requestOf(intent: Intent?): AlertRequest? {
        val uninstall =
            when (intent?.action) {
                ACTION_APP_DETAILS -> false
                ACTION_APP_UNINSTALL -> true
                else -> null
            }
        val name = intent?.let(::packageExtra)
        val wellFormed =
            uninstall != null &&
                name != null &&
                isPackageName(name) &&
                intent.dataString == "$PACKAGE_SCHEME:$name" &&
                intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0
        return if (wellFormed) AlertRequest(name, uninstall) else null
    }

    /**
     * Explicit, immutable, request code 0; distinct per package and action through `data` and the action
     * (`Intent.filterEquals`). The running activity gets `onNewIntent` instead of a second copy.
     */
    private fun activity(
        context: Context,
        action: String,
        packageName: String,
    ): PendingIntent = alertActivity(context, action, packageUri(packageName)) { putExtra(EXTRA_PACKAGE, packageName) }

    /**
     * An alert's request to `MainActivity` (the app alerts' and, Plan 5b Task 17, the file alerts'): explicit,
     * immutable, request code 0, [action] and [data] set, [extras] added, reusing a running activity. Two alerts share
     * a record only with the same [action] and [data] (`Intent.filterEquals`): each caller makes them distinct.
     */
    internal fun alertActivity(
        context: Context,
        action: String,
        data: Uri,
        extras: Intent.() -> Intent,
    ): PendingIntent {
        val intent =
            Intent(context, MainActivity::class.java)
                .setAction(action)
                .setData(data)
                .extras()
                .addFlags(ACTIVITY_FLAGS)
        return PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }
}

private const val PACKAGE_SCHEME = "package"

private fun packageUri(packageName: String): Uri = Uri.fromParts(PACKAGE_SCHEME, packageName, null)

/** Extras from another app may not unparcel (`BadParcelableException` and the like); such an intent is no request. */
@Suppress("TooGenericExceptionCaught") // BadParcelableException and other unparcelling failures.
private fun packageExtra(intent: Intent): String? =
    try {
        intent.getStringExtra(AppIntents.EXTRA_PACKAGE)
    } catch (e: RuntimeException) {
        safeLog("app alert: unreadable intent extras", e)
        null
    }

/** What an alert asked `MainActivity` for: [packageName]'s details, after the uninstall dialog if [uninstall]. */
data class AlertRequest(
    val packageName: String,
    val uninstall: Boolean,
)

/** The app whose details an alert asked for. Task 13 collects [pending], navigates and calls [consume]. */
class AppDetailRequests {
    private val state = MutableStateFlow<String?>(null)

    val pending: StateFlow<String?> = state.asStateFlow()

    fun request(packageName: String) {
        state.value = packageName
    }

    /** Clears the request only if it is still [packageName] (a newer one stays). */
    fun consume(packageName: String) {
        state.compareAndSet(packageName, null)
    }
}

/** What an uninstall request leads to. */
enum class UninstallStep { DETAILS_ONLY, SYSTEM_DIALOG_THEN_DETAILS }

/**
 * Whether an uninstall request may open the system dialog. `MainActivity` is exported, so any app can send the
 * request: the dialog opens only for an app EgtKorin itself rated as a match with known malware (the only alert that
 * offers «Desinstalar»), and never for an active device admin (Android refuses it; the details screen explains why).
 * A forged request can do no more than open a details screen. Nothing is ever uninstalled without the system's dialog.
 */
object UninstallFlow {
    /** [activeAdmins] null: unknown (the dialog still opens; Android itself refuses an admin). */
    fun decide(
        row: AppScanResultEntity?,
        activeAdmins: Set<String>?,
    ): UninstallStep =
        when {
            row == null || row.verdict != AppVerdict.KNOWN_MALWARE -> UninstallStep.DETAILS_ONLY
            activeAdmins != null && row.packageName in activeAdmins -> UninstallStep.DETAILS_ONLY
            else -> UninstallStep.SYSTEM_DIALOG_THEN_DETAILS
        }
}

/**
 * Carries out an [AlertRequest] for `MainActivity`. Details: [showDetails] only. Uninstall: the stored row and the
 * active admins are read on [io] (a failing read counts as unknown: no row, or no admin list), [UninstallFlow]
 * decides, and then, on the caller's thread, the system dialog may start before the details are shown. A dialog that
 * cannot start is logged and the details are still shown.
 */
class AlertRequestHandler(
    private val row: suspend (String) -> AppScanResultEntity?,
    private val activeAdmins: () -> Set<String>?,
    private val startUninstall: (Intent) -> Unit,
    private val showDetails: (String) -> Unit,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    suspend fun handle(request: AlertRequest) {
        val name = request.packageName
        if (request.uninstall) {
            val step =
                withContext(io) {
                    UninstallFlow.decide(read("row") { row(name) }, read("admins") { activeAdmins() })
                }
            if (step == UninstallStep.SYSTEM_DIALOG_THEN_DETAILS) startDialog(name)
        }
        showDetails(name)
    }

    private fun startDialog(name: String) {
        try {
            startUninstall(AppIntents.uninstall(name))
        } catch (e: ActivityNotFoundException) {
            safeLog("app alert: no uninstall dialog", e)
        } catch (e: SecurityException) {
            safeLog("app alert: uninstall dialog refused", e)
        }
    }

    @Suppress("TooGenericExceptionCaught") // A failing read is an unknown, never a crash of the activity.
    private suspend fun <T> read(
        what: String,
        block: suspend () -> T?,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app alert: $what unreadable", e)
            null
        }
}
