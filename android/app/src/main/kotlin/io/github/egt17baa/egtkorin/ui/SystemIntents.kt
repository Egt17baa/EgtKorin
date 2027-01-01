// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * CRY-017 (spec Plan 5b §6): an implicit system intent (`ACTION_DELETE`, the settings the app details open, «Acceso a
 * todos los archivos», the notification settings) could be answered by any app that declares the same filter. Each
 * one is resolved here to an activity of a system app and launched with that explicit component; with none, nothing
 * is launched.
 */
object SystemIntents {
    private const val ANDROID = "android"

    /**
     * [intent] with the explicit component of a system app's activity, or null. Only activities that take an implicit
     * start (`MATCH_DEFAULT_ONLY`: their filter has `CATEGORY_DEFAULT`) and that other apps may start (exported) are
     * candidates, so the chosen one can really be opened. One candidate: that one. Several: Android's own default if
     * it is one of them and not the chooser, otherwise the first by package and class name. A `PackageManager`
     * (Binder) call: never on the main thread.
     */
    fun resolve(
        pm: PackageManager,
        intent: Intent,
    ): Intent? {
        val flags =
            PackageManager.ResolveInfoFlags.of(
                (PackageManager.MATCH_SYSTEM_ONLY or PackageManager.MATCH_DEFAULT_ONLY).toLong(),
            )
        val candidates =
            pm
                .queryIntentActivities(intent, flags)
                .mapNotNull { it.activityInfo }
                .filter(::isSystem) // MATCH_SYSTEM_ONLY already does this; checked again, the flag is the defence
                .filter { it.exported } // one EgtKorin may not start would only fail at startActivity
                .sortedWith(compareBy({ it.packageName }, { it.name }))
        val chosen =
            when (candidates.size) {
                0 -> {
                    null
                }

                1 -> {
                    candidates.single()
                }

                else -> {
                    val default = pm.resolveActivity(intent, flags)?.activityInfo
                    candidates.firstOrNull { default != null && !isChooser(default) && it.same(default) }
                        ?: candidates.first()
                }
            }
        return chosen?.let { Intent(intent).setComponent(ComponentName(it.packageName, it.name)) }
    }

    private fun isSystem(info: ActivityInfo): Boolean {
        val flags = info.applicationInfo?.flags ?: return false
        return flags and ApplicationInfo.FLAG_SYSTEM != 0
    }

    /** Android's «Open with» screens live in the framework package. */
    private fun isChooser(info: ActivityInfo): Boolean =
        info.packageName == ANDROID && (info.name.endsWith("ResolverActivity") || info.name.endsWith("ChooserActivity"))

    private fun ActivityInfo.same(other: ActivityInfo): Boolean = packageName == other.packageName && name == other.name
}

/**
 * Opens system screens for the UI: [resolve] (normally [SystemIntents.resolve]) runs on [io], [start] on [scope]'s
 * thread (the main thread in the activity). A screen with no system app sets [notFound], and the UI says
 * `system_screen_not_found`; a start Android refuses is logged and sets [refused], and the UI says
 * `system_screen_refused` (Task 21: the user is told, not only the log). The log does not say which screen it was: some
 * are opened only by who is removing an app.
 */
class SystemScreens(
    private val resolve: (Intent) -> Intent?,
    private val start: (Intent) -> Unit,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) {
    private val missing = MutableStateFlow(false)
    private val refusedState = MutableStateFlow(false)

    val notFound: StateFlow<Boolean> = missing.asStateFlow()

    /** Android refused to start the resolved screen; nothing was opened. */
    val refused: StateFlow<Boolean> = refusedState.asStateFlow()

    /** [open], [notFound], [refused] and their dismissal, for `AppContent`. */
    val ui: SystemScreenUi = SystemScreenUi(::open, notFound, ::dismiss, refused)

    fun open(intent: Intent) {
        scope.launch {
            val explicit = withContext(io) { contained(intent) }
            if (explicit == null) {
                missing.value = true
                return@launch
            }
            missing.value = false
            refusedState.value = false
            try {
                start(explicit)
            } catch (e: ActivityNotFoundException) {
                log("system screen vanished", e)
                refusedState.value = true
            } catch (e: SecurityException) {
                log("system screen refused", e)
                refusedState.value = true
            }
        }
    }

    fun dismiss() {
        missing.value = false
        refusedState.value = false
    }

    @Suppress("TooGenericExceptionCaught") // A failing PackageManager is «not found», never a crash.
    private fun contained(intent: Intent): Intent? =
        try {
            resolve(intent)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("system screen unresolved", e)
            null
        }
}

/**
 * What the UI needs of [SystemScreens]: [open] a system screen; whether one was [missing] or its start [refused];
 * [dismiss] that.
 */
class SystemScreenUi(
    val open: (Intent) -> Unit,
    val missing: StateFlow<Boolean> = MutableStateFlow(false),
    val dismiss: () -> Unit = {},
    val refused: StateFlow<Boolean> = MutableStateFlow(false),
)

/**
 * [url] for a browser: the selector asks for an app that opens any address, so neither another app that says it opens
 * those of that site nor one of the system in particular is chosen ([SystemIntents] is for Android's own screens). It
 * takes nothing but the address, and it is launched only when the person taps the link.
 */
fun browserIntent(url: String): Intent =
    Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
        selector =
            Intent(Intent.ACTION_VIEW, Uri.fromParts("http", "", null)).addCategory(Intent.CATEGORY_BROWSABLE)
    }

/** The browser could not be opened; shown over any screen until dismissed. */
@Composable
fun BrowserNotOpened(onDismiss: () -> Unit) = SystemScreenMessage(R.string.browser_not_opened, onDismiss)

/** `system_screen_not_found`, shown over any screen until dismissed. */
@Composable
fun SystemScreenNotFound(onDismiss: () -> Unit) = SystemScreenMessage(R.string.system_screen_not_found, onDismiss)

/** `system_screen_refused`: Android would not open the screen; shown over any screen until dismissed. */
@Composable
fun SystemScreenRefused(onDismiss: () -> Unit) = SystemScreenMessage(R.string.system_screen_refused, onDismiss)

/** [Discreet], as it may be over a screen that is. */
@Composable
private fun SystemScreenMessage(
    text: Int,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.action_dismiss))
            }
        },
        text = { Discreet { Text(stringResource(text)) } },
    )
}
