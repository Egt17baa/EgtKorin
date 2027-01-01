// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.report.ReportSaver
import io.github.egt17baa.egtkorin.scan.LiveQrScan
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppDetailViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsViewModel
import io.github.egt17baa.egtkorin.ui.apps.RemovalViewModel
import io.github.egt17baa.egtkorin.ui.check.CheckViewModel
import io.github.egt17baa.egtkorin.ui.files.FileDetailViewModel
import io.github.egt17baa.egtkorin.ui.files.FilesViewModel
import io.github.egt17baa.egtkorin.ui.files.PickedResultViewModel
import io.github.egt17baa.egtkorin.ui.files.QuarantineViewModel
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.log.LogViewModel
import io.github.egt17baa.egtkorin.ui.settings.LicensesViewModel
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.util.Base64

/**
 * The app's screens. [Apps] is the app list (the Apps tab is a tab of [Home]); [AppDetail] needs a package. [Files] is
 * the file results (the Files tab is a tab of [Home]); [FileDetail] needs a path ([FileDetailArg]); [Quarantine] may
 * name the held file an alert asked for ([QuarantineArg]). [PickedResult] is the one-off result of «Analizar archivo»
 * (spec Plan 5b §5.8): held by its view model only, so after a process death it opens empty. [Check] is «Comprobar
 * enlace, mensaje o QR» (Plan 5c Task 22), in memory only too. [RemovalAssistant] helps to remove one app, is
 * opened from its details only and needs its package, as [Report], which saves what EgtKorin reads of that app; [Contacts] is who to call, and [StillVisible]
 * what the screens about apps do not hide.
 */
enum class Route {
    Home,
    Log,
    AllowList,
    Settings,
    Apps,
    AppDetail,
    AppScanSettings,
    Licenses,
    Files,
    FileDetail,
    Quarantine,
    PickedResult,
    Check,
    RemovalAssistant,
    Contacts,
    StillVisible,
    Report,
}

/**
 * One screen on the stack: a [route] and, for [Route.AppDetail], [Route.RemovalAssistant] and [Route.Report] the
 * package, for [Route.FileDetail] the path in Base64 URL without padding, for [Route.Quarantine] the id of the file to
 * highlight ([arg]).
 */
data class Screen(
    val route: Route,
    val arg: String? = null,
)

/**
 * The screens the user went through, [Route.Home] always at the bottom. Immutable; saved as text so it survives
 * rotation and process death. A small navigator of our own: navigation-compose is not a dependency (spec Plan 4 §6.5
 * leaves the choice open; no new dependency for a handful of screens).
 */
data class BackStack(
    val screens: List<Screen> = listOf(Screen(Route.Home)),
) {
    val current: Screen get() = screens.last()

    val canGoBack: Boolean get() = screens.size > 1

    /**
     * [screen] on top. The current screen again changes nothing; a details screen whose package or path is not valid
     * changes nothing; a details screen (or the quarantine) on top of one of its kind replaces it (two alerts do not
     * stack two screens). An argument on any other route is dropped; a quarantine id that is not one is dropped too
     * (the list opens, saying nothing).
     */
    fun push(screen: Screen): BackStack {
        val next = valid(screen) ?: return this
        return when {
            next == current -> this
            next.route == current.route && next.route in REPLACED -> BackStack(screens.dropLast(1) + next)
            else -> BackStack(screens + next)
        }
    }

    fun pop(): BackStack = if (canGoBack) BackStack(screens.dropLast(1)) else this

    /** "Route" or "Route:arg" per screen, joined by ","; neither can occur in a valid package name. */
    fun encode(): String = screens.joinToString(",") { s -> s.arg?.let { "${s.route.name}:$it" } ?: s.route.name }

    companion object {
        /**
         * Reads [encode]'s text: unknown routes are dropped, a details screen without a valid package is dropped, an
         * argument on any other route is dropped, and Home is put back at the bottom.
         */
        fun decode(text: String): BackStack {
            val screens =
                text.split(',').mapNotNull { part ->
                    val name = part.substringBefore(':')
                    val arg = if (':' in part) part.substringAfter(':') else null
                    Route.entries.firstOrNull { it.name == name }?.let { valid(Screen(it, arg)) }
                }
            return BackStack(listOf(Screen(Route.Home)) + screens.dropWhile { it.route == Route.Home })
        }

        /** The screens a new one of the same kind replaces. */
        private val REPLACED =
            setOf(Route.AppDetail, Route.FileDetail, Route.Quarantine, Route.RemovalAssistant, Route.Report)

        /**
         * [screen] as it may be shown: null for a details screen without a valid package or path, the quarantine
         * without an id that is not one, no argument elsewhere.
         */
        private fun valid(screen: Screen): Screen? =
            when (screen.route) {
                Route.AppDetail, Route.RemovalAssistant, Route.Report -> {
                    screen.takeIf { it.arg != null && AppIntents.isPackageName(it.arg) }
                }

                Route.FileDetail -> {
                    screen.takeIf { it.arg != null && FileDetailArg.decode(it.arg) != null }
                }

                Route.Quarantine -> {
                    Screen(Route.Quarantine, screen.arg?.takeIf(QuarantineArg::isId))
                }

                else -> {
                    Screen(screen.route)
                }
            }
    }
}

/**
 * A file's path as a [Screen.arg] of [Route.FileDetail]: its UTF-8 bytes in Base64 URL without padding (no `,` nor
 * `:`, the stack's separators), at most [MAX_PATH_BYTES] bytes once decoded. Anything else decodes to null and is never
 * stacked.
 */
object FileDetailArg {
    const val MAX_PATH_BYTES = 4096

    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val ALPHABET = Regex("[A-Za-z0-9_-]+")

    /** Null for an empty path or one over [MAX_PATH_BYTES] bytes. */
    fun encode(path: String): String? {
        val bytes = path.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty() || bytes.size > MAX_PATH_BYTES) return null
        return encoder.encodeToString(bytes)
    }

    /** The path, or null when [arg] is not exactly what [encode] writes for a path. */
    @Suppress("ReturnCount") // One early null per check the argument fails.
    fun decode(arg: String): String? {
        if (!ALPHABET.matches(arg)) return null
        val bytes =
            try {
                Base64.getUrlDecoder().decode(arg)
            } catch (_: IllegalArgumentException) {
                return null
            }
        if (bytes.isEmpty() || bytes.size > MAX_PATH_BYTES) return null
        val path =
            try {
                Charsets.UTF_8
                    .newDecoder()
                    .decode(ByteBuffer.wrap(bytes))
                    .toString()
            } catch (_: CharacterCodingException) {
                return null
            }
        // One spelling only: what encode writes for this path.
        return path.takeIf { encode(it) == arg }
    }
}

/** A quarantine row's id as a [Screen.arg] of [Route.Quarantine]: a UUID, as the quarantine writes them. */
object QuarantineArg {
    private val UUID = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

    fun isId(arg: String): Boolean = UUID.matches(arg)
}

/**
 * Shows the current screen through [screen]; the system back gesture pops the stack (and leaves the app at Home).
 * [open] is given all the screens of the stack, the current one and those under it.
 */
@Composable
fun AppNavigation(
    open: @Composable (List<Screen>) -> Unit = {},
    screen: @Composable (screen: Screen, navigate: (Screen) -> Unit, back: () -> Unit) -> Unit,
) {
    var saved by rememberSaveable { mutableStateOf(BackStack().encode()) }
    val stack = BackStack.decode(saved)
    val back = { saved = BackStack.decode(saved).pop().encode() }
    BackHandler(enabled = stack.canGoBack, onBack = back)
    open(stack.screens)
    screen(stack.current, { next -> saved = BackStack.decode(saved).push(next).encode() }, back)
}

/** The screens' view models, created only when their screen is first shown. */
@Suppress("LongParameterList") // One view model per screen, created on first use.
class ScreenModels(
    val home: () -> HomeViewModel,
    val log: () -> LogViewModel,
    val allowList: () -> AllowListViewModel,
    val settings: () -> SettingsViewModel,
    val appScanSettings: () -> AppScanSettingsViewModel,
    val appList: () -> AppListViewModel,
    val appDetail: () -> AppDetailViewModel,
    val licenses: () -> LicensesViewModel,
    val files: () -> FilesViewModel = { error("no files screen") },
    val fileDetail: () -> FileDetailViewModel = { error("no file details screen") },
    val quarantine: () -> QuarantineViewModel = { error("no quarantine screen") },
    val picked: () -> PickedResultViewModel = { error("no picked result screen") },
    val check: () -> CheckViewModel = { error("no check screen") },
    /** The live camera scan (Plan 5c Task 21b), started only by the check screen's «Escanear QR». */
    val liveQrScan: () -> LiveQrScan = { error("no live scan") },
    val removal: () -> RemovalViewModel = { error("no removal assistant") },
    val reports: () -> ReportSaver = { error("no report screen") },
)
