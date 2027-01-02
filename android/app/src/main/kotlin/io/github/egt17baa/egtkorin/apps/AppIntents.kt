// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The intents of the app alerts (Task 12). The alerts deliver [ACTION_APP_DETAILS] to `MainActivity` with the alert's
 * random tag ([AppAlertTags]) in [EXTRA_ALERT_TAG] and in `data = egtkorin-alert:<tag>`, never the package: whoever
 * can read notifications can send their intents and be handed what they carried. `MainActivity` is exported, so
 * [requestOf] trusts neither until they agree and the tag is one of this phone's alerts. No alert offers «Desinstalar»:
 * removing an app that watches someone can be noticed by whoever installed it, so the system's uninstall dialog opens
 * only from the details screen, with its safety warning (`warnsBefore`). The alerts of an earlier version keep working:
 * their tap opens the details too, and nothing else ([ACTION_APP_UNINSTALL] included). The system intents
 * built here are implicit: they are only ever launched through `SystemScreens`, which resolves each to a system app's
 * explicit component (CRY-017).
 */
@Suppress("TooManyFunctions") // Every intent of the alerts and of the details screen, built in one place.
object AppIntents {
    const val ACTION_APP_DETAILS = "io.github.egt17baa.egtkorin.apps.DETAILS"
    const val ACTION_APP_UNINSTALL = "io.github.egt17baa.egtkorin.apps.UNINSTALL"
    const val EXTRA_PACKAGE = "io.github.egt17baa.egtkorin.apps.PACKAGE"
    const val EXTRA_ALERT_TAG = "io.github.egt17baa.egtkorin.apps.ALERT_TAG"
    const val EXTRA_ALERT_TOKEN = "io.github.egt17baa.egtkorin.apps.ALERT_TOKEN"

    private const val MAX_PACKAGE_NAME = 255
    private const val ACTIVITY_FLAGS =
        Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
    private val PACKAGE_NAME = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*$")

    /** A well-formed Android package name ("android" included), at most 255 characters. */
    fun isPackageName(name: String): Boolean = name.length <= MAX_PACKAGE_NAME && PACKAGE_NAME.matches(name)

    /**
     * The system's uninstall dialog for [packageName] (needs `REQUEST_DELETE_PACKAGES` from targetSdk 28). Launched
     * only by the details screen's «Desinstalar» (`SafetyButton`), with its safety warning. Nothing else
     * uninstalls or asks to (`AppIntentsTest`).
     */
    fun uninstall(packageName: String): Intent = Intent(Intent.ACTION_DELETE, packageUri(packageName))

    /** The system's «App info» screen of [packageName]. */
    fun appSettings(packageName: String): Intent {
        val action = Settings.ACTION_APPLICATION_DETAILS_SETTINGS
        return Intent(action, packageUri(packageName))
    }

    /** This app's own «App info» screen: it takes no name, so it opens nobody else's without the safety warning. */
    fun ownSettings(context: Context): Intent = appSettings(context.packageName)

    /** The accessibility settings, where the user turns a service off. */
    fun accessibilitySettings(): Intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)

    /** The security settings: there is no public action for the list of device admin apps. */
    fun deviceAdminSettings(): Intent = Intent(Settings.ACTION_SECURITY_SETTINGS)

    /**
     * The screen of the access to the notifications that [listener] has on, where the user turns it off; without one,
     * the list of every app with that access.
     */
    fun notificationAccess(listener: ComponentName?): Intent =
        if (listener == null) {
            Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
        } else {
            Intent(Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS)
                .putExtra(Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME, listener.flattenToString())
        }

    /** The list of keyboards, where the user turns one off. */
    fun inputMethods(): Intent = Intent(Settings.ACTION_INPUT_METHOD_SETTINGS)

    /** The list of autofill services, where the user chooses another. Android asks for the package that opens it. */
    fun autofillServices(ownPackage: String): Intent {
        val action = Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE
        return Intent(action, packageUri(ownPackage))
    }

    /** This app's notification settings («Avisos» hints). */
    fun notificationSettings(packageName: String): Intent =
        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)

    /**
     * A notification's plain tap (the filter's notifications, the app alerts' summary, the full scan's notification)
     * and the VPN's configure intent: `MainActivity` with no action. With [ACTIVITY_FLAGS] an open `MainActivity` gets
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

    /**
     * «Ver detalles» and the alert's tap: `MainActivity` asked to show the details of the app whose alert has [tag].
     * [postId] is the alert's ([EXTRA_ALERT_TOKEN]): opening it confirms that the alert was shown (re-review andc N1).
     * Explicit, immutable, request code 0; distinct per alert through `data` (`Intent.filterEquals`).
     */
    fun openDetails(
        context: Context,
        tag: String,
        postId: String? = null,
    ): PendingIntent =
        alertActivity(context, ACTION_APP_DETAILS, alertUri(tag)) {
            putExtra(EXTRA_ALERT_TAG, tag).apply { postId?.let { putExtra(EXTRA_ALERT_TOKEN, it) } }
        }

    /** Whether [intent] says it is an alert's tap, whatever else it carries: it is trusted for nothing. */
    fun isAlertTap(intent: Intent?): Boolean = intent?.action in setOf(ACTION_APP_DETAILS, ACTION_APP_UNINSTALL)

    /** The `data` of the intents of the alert [tag]. */
    internal fun alertUri(tag: String): Uri = Uri.fromParts(ALERT_SCHEME, tag, null)

    /**
     * Null unless [intent] is one of ours, well formed, and not relaunched from the recents list. Well formed: either
     * [ACTION_APP_DETAILS] with an alert's tag in [EXTRA_ALERT_TAG], `data` exactly `egtkorin-alert:<that tag>` and an
     * app for it in [packageOf] (the stored tags); or, with no tag, one of the two actions, a valid package
     * name in [EXTRA_PACKAGE] and `data` exactly `package:<that name>`. Either asks for the details only.
     */
    fun requestOf(
        intent: Intent?,
        packageOf: (tag: String) -> String? = { null },
    ): AlertRequest? {
        val relaunched = (intent?.flags ?: 0) and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
        if (intent == null || !isAlertTap(intent) || relaunched) return null
        val tag = textExtra(intent, EXTRA_ALERT_TAG)
        val name =
            if (tag != null) {
                tag
                    .takeIf { intent.action == ACTION_APP_DETAILS && AppAlertTags.isTag(it) }
                    ?.takeIf { intent.dataString == "$ALERT_SCHEME:$it" }
                    ?.let(packageOf)
            } else {
                textExtra(intent, EXTRA_PACKAGE)?.takeIf { intent.dataString == "$PACKAGE_SCHEME:$it" }
            }
        return name?.takeIf(::isPackageName)?.let { AlertRequest(it, tokenExtra(intent)) }
    }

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
private const val ALERT_SCHEME = "egtkorin-alert"

private fun packageUri(packageName: String): Uri = Uri.fromParts(PACKAGE_SCHEME, packageName, null)

/** The alert token of [intent], bounded; null when absent or unreadable. */
private fun tokenExtra(intent: Intent): String? =
    textExtra(intent, AppIntents.EXTRA_ALERT_TOKEN)?.takeIf { it.length <= PendingAlerts.MAX_TOKEN }

/** Extras from another app may not unparcel (`BadParcelableException` and the like); such an intent is no request. */
@Suppress("TooGenericExceptionCaught") // BadParcelableException and other unparcelling failures.
private fun textExtra(
    intent: Intent,
    key: String,
): String? =
    try {
        intent.getStringExtra(key)
    } catch (e: RuntimeException) {
        safeLog("app alert: unreadable intent extras", e)
        null
    }

/**
 * What an alert asked `MainActivity` for: [packageName]'s details. Never an uninstall (Task 29, legal opinion C1).
 * [token]: the alert's, if it carried one (it only confirms that alert as shown; a wrong one changes nothing).
 */
data class AlertRequest(
    val packageName: String,
    val token: String? = null,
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

    /** Whatever was asked for is not wanted any more. */
    fun clear() {
        state.value = null
    }
}

/**
 * Carries out an [AlertRequest] for `MainActivity`: [showDetails] only. No request from an alert, a forged one or one
 * an earlier version's alert ([AppIntents.ACTION_APP_UNINSTALL]), ever opens the uninstall dialog.
 */
class AlertRequestHandler(
    private val showDetails: (String) -> Unit,
) {
    fun handle(request: AlertRequest) = showDetails(request.packageName)
}
