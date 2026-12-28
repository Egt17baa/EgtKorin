// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.apps.RiskReason.ACCESSIBILITY_ACTIVE
import io.github.egt17baa.egtkorin.apps.RiskReason.ACCESSIBILITY_DECLARED
import io.github.egt17baa.egtkorin.apps.RiskReason.AUTOFILL_SELECTED
import io.github.egt17baa.egtkorin.apps.RiskReason.BACKGROUND_LOCATION
import io.github.egt17baa.egtkorin.apps.RiskReason.CALLS
import io.github.egt17baa.egtkorin.apps.RiskReason.CAMERA_OR_MIC
import io.github.egt17baa.egtkorin.apps.RiskReason.CONTACTS
import io.github.egt17baa.egtkorin.apps.RiskReason.DECLARES_VPN
import io.github.egt17baa.egtkorin.apps.RiskReason.DEFAULT_SMS_APP
import io.github.egt17baa.egtkorin.apps.RiskReason.DEVICE_ADMIN_ACTIVE
import io.github.egt17baa.egtkorin.apps.RiskReason.DEVICE_ADMIN_DECLARED
import io.github.egt17baa.egtkorin.apps.RiskReason.HIDDEN_FROM_LAUNCHER
import io.github.egt17baa.egtkorin.apps.RiskReason.INSTALLS_APPS
import io.github.egt17baa.egtkorin.apps.RiskReason.KEYBOARD_SELECTED
import io.github.egt17baa.egtkorin.apps.RiskReason.MICROPHONE
import io.github.egt17baa.egtkorin.apps.RiskReason.NOTIFICATION_ACCESS_ACTIVE
import io.github.egt17baa.egtkorin.apps.RiskReason.NOTIFICATION_ACCESS_DECLARED
import io.github.egt17baa.egtkorin.apps.RiskReason.OVERLAY
import io.github.egt17baa.egtkorin.apps.RiskReason.PARENTAL_FROM_PLAY
import io.github.egt17baa.egtkorin.apps.RiskReason.PHONE_STATE
import io.github.egt17baa.egtkorin.apps.RiskReason.SEES_ALL_APPS
import io.github.egt17baa.egtkorin.apps.RiskReason.SMS
import io.github.egt17baa.egtkorin.apps.RiskReason.UNKNOWN_SOURCE
import io.github.egt17baa.egtkorin.apps.SensitivePermission.ACCESS_BACKGROUND_LOCATION
import io.github.egt17baa.egtkorin.apps.SensitivePermission.ANSWER_PHONE_CALLS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.CALL_PHONE
import io.github.egt17baa.egtkorin.apps.SensitivePermission.CAMERA
import io.github.egt17baa.egtkorin.apps.SensitivePermission.PROCESS_OUTGOING_CALLS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.QUERY_ALL_PACKAGES
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_CALL_LOG
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_CONTACTS
import io.github.egt17baa.egtkorin.apps.SensitivePermission.READ_PHONE_STATE
import io.github.egt17baa.egtkorin.apps.SensitivePermission.RECORD_AUDIO
import io.github.egt17baa.egtkorin.apps.SensitivePermission.REQUEST_INSTALL_PACKAGES
import io.github.egt17baa.egtkorin.apps.SensitivePermission.SYSTEM_ALERT_WINDOW
import io.github.egt17baa.egtkorin.apps.SensitivePermission.WRITE_CALL_LOG

enum class RiskLevel { LOW, MEDIUM, HIGH }

/**
 * Why an app may be delicate, each but [PARENTAL_FROM_PLAY] with a plain text
 * `apps_reason_<name in lower case>` (es and en). The names are stored and their order is the one shown: a new one
 * goes at the end. `*_ACTIVE`: the capability is on right now; `*_DECLARED`: the app asks for it, but it is off or
 * Android would not say.
 */
enum class RiskReason {
    ACCESSIBILITY_ACTIVE,
    DEVICE_ADMIN_ACTIVE,
    NOTIFICATION_ACCESS_ACTIVE,
    OVERLAY,
    SMS,
    INSTALLS_APPS,
    HIDDEN_FROM_LAUNCHER,
    UNKNOWN_SOURCE,
    CALLS,
    CONTACTS,
    BACKGROUND_LOCATION,
    CAMERA_OR_MIC,
    PHONE_STATE,
    SEES_ALL_APPS,
    ACCESSIBILITY_DECLARED,
    DEVICE_ADMIN_DECLARED,
    NOTIFICATION_ACCESS_DECLARED,
    KEYBOARD_SELECTED,
    AUTOFILL_SELECTED,
    DEFAULT_SMS_APP,
    DECLARES_VPN,
    MICROPHONE,

    /** Declares itself a parental control app, comes from Google Play and shows its icon. It has no text. */
    PARENTAL_FROM_PLAY,
}

/**
 * The risk of one app. [rule]: the rule that decided ("P1", "H1"…"M5"), null for [RiskLevel.LOW]. [reasons]: every
 * signal found, those of the rule first, then the rest in [RiskReason] order. [unknown]: signals whose fact is unknown
 * ([RiskScorer.scoreApkFile], and [RiskScorer.scoreInstalled] when one could raise the level); they never count in
 * the score and are never in [reasons], so nothing claims them, and the result is never shown as complete.
 * [undetermined] ([RiskScorer.scoreInstalled] only): the level differs with the unknown facts
 * counted absent and present, so there is no level; [level] and [rule] are then those of the known facts alone, never
 * stored or shown ([Verdicts.decide] gives NOT_RATED).
 */
data class Risk(
    val level: RiskLevel,
    val rule: String?,
    val reasons: List<RiskReason>,
    val unknown: List<RiskReason> = emptyList(),
    val undetermined: Boolean = false,
)

/**
 * The risk score (spec Plan 5a §5): pure, from the facts only. The first rule whose combination holds decides; none
 * gives LOW. A fact that is unknown never counts as present, but for the overlay ([unknownSignalsOf]). Trackers never
 * add to the score (spec §11 bis).
 */
object RiskScorer {
    /** All of [all], and at least one of [anyOf] when it is not empty. */
    private class Rule(
        val id: String,
        val level: RiskLevel,
        val all: List<RiskReason>,
        val anyOf: List<RiskReason> = emptyList(),
    ) {
        fun matches(signals: Set<RiskReason>): Boolean {
            val oneOfHolds = anyOf.isEmpty() || anyOf.any { it in signals }
            return oneOfHolds && signals.containsAll(all)
        }

        /** The rule's own signals: [all] in the rule's order, then the [anyOf] present, in enum order. */
        fun reasons(signals: Set<RiskReason>): List<RiskReason> = all + anyOf.filter { it in signals }.sorted()
    }

    private val PERSONAL_DATA = listOf(SMS, CALLS, CONTACTS, BACKGROUND_LOCATION, CAMERA_OR_MIC)

    private val RULES =
        listOf(
            // Before H1: the only rule that lowers another. Never below medium, and only on facts that were read.
            Rule("P1", RiskLevel.MEDIUM, listOf(PARENTAL_FROM_PLAY, ACCESSIBILITY_ACTIVE, OVERLAY, SMS)),
            Rule("H1", RiskLevel.HIGH, listOf(ACCESSIBILITY_ACTIVE, OVERLAY, SMS)),
            Rule("H2", RiskLevel.HIGH, listOf(DEVICE_ADMIN_ACTIVE, UNKNOWN_SOURCE)),
            Rule("H3", RiskLevel.HIGH, listOf(INSTALLS_APPS, HIDDEN_FROM_LAUNCHER, UNKNOWN_SOURCE)),
            Rule(
                "H4",
                RiskLevel.HIGH,
                listOf(ACCESSIBILITY_ACTIVE, UNKNOWN_SOURCE),
                anyOf = listOf(SMS, NOTIFICATION_ACCESS_ACTIVE),
            ),
            Rule(
                "H5",
                RiskLevel.HIGH,
                listOf(HIDDEN_FROM_LAUNCHER, UNKNOWN_SOURCE),
                anyOf = listOf(KEYBOARD_SELECTED, AUTOFILL_SELECTED),
            ),
            Rule(
                "H6",
                RiskLevel.HIGH,
                listOf(ACCESSIBILITY_ACTIVE, UNKNOWN_SOURCE, HIDDEN_FROM_LAUNCHER),
                anyOf = listOf(CALLS, BACKGROUND_LOCATION, MICROPHONE),
            ),
            Rule("M1", RiskLevel.MEDIUM, listOf(ACCESSIBILITY_ACTIVE, UNKNOWN_SOURCE)),
            Rule("M2", RiskLevel.MEDIUM, listOf(NOTIFICATION_ACCESS_ACTIVE, SMS)),
            Rule("M3", RiskLevel.MEDIUM, listOf(OVERLAY, UNKNOWN_SOURCE)),
            Rule("M4", RiskLevel.MEDIUM, listOf(DEVICE_ADMIN_ACTIVE)),
            Rule(
                "M5",
                RiskLevel.MEDIUM,
                listOf(HIDDEN_FROM_LAUNCHER, UNKNOWN_SOURCE),
                anyOf = PERSONAL_DATA + DECLARES_VPN,
            ),
        )

    private val CALL_PERMISSIONS =
        setOf(READ_CALL_LOG, WRITE_CALL_LOG, CALL_PHONE, ANSWER_PHONE_CALLS, PROCESS_OUTGOING_CALLS)

    fun score(f: AppFacts): Risk = riskOf(signalsOf(f))

    private fun riskOf(signals: Set<RiskReason>): Risk {
        val rule = RULES.firstOrNull { it.matches(signals) } ?: return Risk(RiskLevel.LOW, null, signals.sorted())
        val first = rule.reasons(signals)
        return Risk(rule.level, rule.id, first + signals.sorted().filter { it !in first })
    }

    /** The level that [signals] give. */
    internal fun levelOf(signals: Set<RiskReason>): RiskLevel {
        val rule = RULES.firstOrNull { it.matches(signals) }
        return rule?.level ?: RiskLevel.LOW
    }

    /**
     * The risk of an installed app (general audit A-I3; the two-score rule): scored with every
     * unknown fact absent and with every one present ([unknownSignalsOf]). The same level both ways: the unknown does
     * not matter, and [score] stands, complete. Different levels: [Risk.undetermined], with [Risk.unknown] listing
     * those signals and [Risk.reasons] the known ones only; not knowing never gives a level, a lower one or an alert.
     */
    fun scoreInstalled(f: AppFacts): Risk {
        val unknown = unknownSignalsOf(f)
        // An overlay AppOps would not tell about counts as asked for ([signalsOf]): known, never one of the unknown.
        val known = signalsOf(f)
        val same = levelOf(known) == levelOf(known + unknown)
        return if (same) score(f) else riskOf(known).copy(unknown = unknown.sorted(), undetermined = true)
    }

    /**
     * The signals whose fact is unknown: a capability the app declares whose state could not be read (one it does not
     * declare cannot be on), an unreadable installer, a launcher that could not be read. Not the overlay (review C1):
     * a mode that neither allows nor denies, or a read that failed: asking for it counts as present, as it always did.
     * The SMS app of the phone, not read, leaves [SMS] unknown only for an app that asks for an SMS permission and has
     * none. [PARENTAL_FROM_PLAY] is never one: what it needs and was not read leaves the risk as it is without it.
     */
    internal fun unknownSignalsOf(f: AppFacts): Set<RiskReason> =
        buildSet {
            if (f.accessibilityEnabled == null && f.declaresAccessibilityService) add(ACCESSIBILITY_ACTIVE)
            if (f.deviceAdminActive == null && f.declaresDeviceAdmin) add(DEVICE_ADMIN_ACTIVE)
            if (f.notificationListenerEnabled == null && f.declaresNotificationListener) {
                add(NOTIFICATION_ACCESS_ACTIVE)
            }
            if (f.origin == InstallOrigin.UNREADABLE) add(UNKNOWN_SOURCE)
            if (f.hiddenFromLauncher == null) add(HIDDEN_FROM_LAUNCHER)
            if (f.keyboardUnknown) add(KEYBOARD_SELECTED)
            if (f.autofillUnknown) add(AUTOFILL_SELECTED)
            if (f.smsUnknown) add(SMS)
        }

    /**
     * The risk of an APK file that is not installed (spec Plan 5b §5.3, «APK sin instalar»; reviews I9c and Task 11
     * I1): the same rules on the facts the manifest gives, and an unknown fact never counts, as for an app. A launcher
     * the manifest leaves to the device (`hiddenFromLauncher == null`) is neither hidden nor shown: it is listed in
     * [Risk.unknown], and the reply's `launcher_unknown` issue (required by the engine's validator) makes the file's
     * result partial, never complete. It never adds to the score, so it never makes `apk_high_risk`.
     */
    fun scoreApkFile(f: AppFacts): Risk {
        val risk = score(f)
        return if (f.hiddenFromLauncher == null) risk.copy(unknown = listOf(HIDDEN_FROM_LAUNCHER)) else risk
    }

    /** The signals that the known facts give. */
    internal fun signalsOf(f: AppFacts): Set<RiskReason> {
        fun granted(any: Set<SensitivePermission>) = any.any { it in f.granted }

        return buildSet {
            capability(
                f.accessibilityEnabled,
                f.declaresAccessibilityService,
                ACCESSIBILITY_ACTIVE,
                ACCESSIBILITY_DECLARED,
            )
            capability(f.deviceAdminActive, f.declaresDeviceAdmin, DEVICE_ADMIN_ACTIVE, DEVICE_ADMIN_DECLARED)
            capability(
                f.notificationListenerEnabled,
                f.declaresNotificationListener,
                NOTIFICATION_ACCESS_ACTIVE,
                NOTIFICATION_ACCESS_DECLARED,
            )
            // Unknown (a mode that neither allows nor denies, or a read that failed): then asking for it counts.
            if (f.overlayAllowed ?: (SYSTEM_ALERT_WINDOW in f.requested)) add(OVERLAY)
            if (granted(SensitivePermission.FOR_SMS)) add(SMS)
            if (REQUEST_INSTALL_PACKAGES in f.requested) add(INSTALLS_APPS)
            if (f.hiddenFromLauncher == true) add(HIDDEN_FROM_LAUNCHER)
            // Only a read that found no known store: an unreadable installer (UNREADABLE) accuses nobody.
            if (f.origin == InstallOrigin.UNKNOWN) add(UNKNOWN_SOURCE)
            if (granted(CALL_PERMISSIONS)) add(CALLS)
            if (READ_CONTACTS in f.granted) add(CONTACTS)
            if (ACCESS_BACKGROUND_LOCATION in f.granted) add(BACKGROUND_LOCATION)
            if (granted(setOf(CAMERA, RECORD_AUDIO))) add(CAMERA_OR_MIC)
            if (READ_PHONE_STATE in f.granted) add(PHONE_STATE)
            if (QUERY_ALL_PACKAGES in f.requested) add(SEES_ALL_APPS)
            addChosenAndDeclared(f)
        }
    }

    /** The apps chosen for a role of the phone, what an app declares, and the microphone on its own. */
    private fun MutableSet<RiskReason>.addChosenAndDeclared(f: AppFacts) {
        if (f.keyboardSelected == true) add(KEYBOARD_SELECTED)
        if (f.autofillSelected == true) add(AUTOFILL_SELECTED)
        // The SMS app of the phone reads and sends them whatever its permissions say.
        if (f.defaultSmsApp == true) addAll(listOf(SMS, DEFAULT_SMS_APP))
        if (f.declaresVpn == true) add(DECLARES_VPN)
        if (RECORD_AUDIO in f.granted) add(MICROPHONE)
        // The three read and true; the declaration alone changes nothing.
        val declaredForChildren = f.monitoring == MonitoringMark.CHILD
        if (declaredForChildren && f.fromGooglePlay == true && f.hiddenFromLauncher == false) add(PARENTAL_FROM_PLAY)
    }

    /** Active only when Android says so; declared when the app asks for it and it is off or unknown. */
    private fun MutableSet<RiskReason>.capability(
        active: Boolean?,
        declared: Boolean,
        activeReason: RiskReason,
        declaredReason: RiskReason,
    ) {
        if (active == true) {
            add(activeReason)
        } else if (declared) {
            add(declaredReason)
        }
    }
}

/** How an unknown signal is stored among a row's `reasons`: never a [RiskReason] name, so nothing reads it as one. */
private const val UNKNOWN_MARK = "?"

/** The `reasons` a row stores for [risk]: its reasons' names, then each unknown signal marked as unknown. */
internal fun storedReasons(risk: Risk): List<String> {
    val unknown = risk.unknown.map { UNKNOWN_MARK + it.name }
    return risk.reasons.map { it.name } + unknown
}

/**
 * A held row's stored [reasons] (verdict reasons kept as they are) with its unknown marks replaced by [unknown]: a
 * verdict kept from before still shows what is unknown now, so the row cannot be read as complete.
 */
internal fun withUnknownMarks(
    reasons: List<String>,
    unknown: List<RiskReason>,
): List<String> = reasons.filterNot { it.startsWith(UNKNOWN_MARK) } + unknown.map { UNKNOWN_MARK + it.name }

/** Whether a row's stored [reasons] mark anything as unknown, a name that this version does not know included. */
internal fun hasUnknownMark(reasons: List<String>): Boolean = reasons.any { it.startsWith(UNKNOWN_MARK) }

/** The unknown signals among a row's stored `reasons` ([storedReasons]); an unknown mark's name is skipped. */
internal fun unknownFacts(stored: List<String>): List<RiskReason> =
    stored
        .filter { it.startsWith(UNKNOWN_MARK) }
        .mapNotNull { mark -> RiskReason.entries.firstOrNull { it.name == mark.removePrefix(UNKNOWN_MARK) } }
