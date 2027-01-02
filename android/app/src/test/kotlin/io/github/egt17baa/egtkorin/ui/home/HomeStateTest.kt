// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.files.QuarantineUsage
import io.github.egt17baa.egtkorin.files.WatchCoordinator
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.filter.DefaultNetwork
import io.github.egt17baa.egtkorin.filter.ENGINE_UNAVAILABLE_REASON
import io.github.egt17baa.egtkorin.filter.EngineConfig
import io.github.egt17baa.egtkorin.filter.FilterInputs
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.filter.StrictPrivateDns
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.FilterCategory.ADS
import io.github.egt17baa.egtkorin.settings.FilterCategory.MALWARE
import io.github.egt17baa.egtkorin.settings.FilterCategory.PHISHING
import io.github.egt17baa.egtkorin.settings.FilterCategory.TRACKERS
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.DAY_MS
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.apps.AppsModuleState
import io.github.egt17baa.egtkorin.ui.apps.LIST_AT
import io.github.egt17baa.egtkorin.ui.apps.PROTECTING
import io.github.egt17baa.egtkorin.ui.apps.SpyStamp
import io.github.egt17baa.egtkorin.ui.files.FILES_PROTECTING
import io.github.egt17baa.egtkorin.ui.files.FilesGap
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.files.filesCardText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

@Suppress("LargeClass") // One test per rule of the shield and the cards.
class HomeStateTest {
    private val all = FilterCategory.entries.toSet()

    private fun state(
        filter: FilterState,
        bypass: StrictPrivateDns = StrictPrivateDns.NO,
        categories: Set<FilterCategory> = all,
        apps: AppsModuleState = PROTECTING,
        files: FilesModuleState = FilesModuleState(),
    ) = HomeState(
        engine = EngineStatus.Ready("1"),
        listsInstalledAtUnix = (NOW - DAY_MS) / 1000,
        listsLoadedAtUnix = (NOW - DAY_MS) / 1000,
        listsIncomplete = emptySet(),
        nowMs = NOW,
        checking = false,
        filter = filter,
        privateDnsBypass = bypass,
        settings =
            Settings(
                filterEnabled = true,
                categories = categories,
                appScanEnabled = apps.enabled,
                filesEnabled = files.enabled,
            ),
        apps = apps,
        files = files,
    )

    private fun switchedOff(apps: AppsModuleState = PROTECTING) =
        state(FilterState.Off, apps = apps).let { it.copy(settings = it.settings.copy(filterEnabled = false)) }

    private val filtering = FilterState.Active(emptySet())

    private companion object {
        const val NOW = 1_800_000_000_000L
    }

    @Test
    fun `shield_protected_only_when_dangerous_categories_on - ads and trackers do not matter`() {
        assertEquals(Shield.Protected(), state(FilterState.Active(emptySet())).shield)
        val noAds = state(FilterState.Active(setOf(ADS, TRACKERS)), categories = setOf(PHISHING, MALWARE))
        assertEquals(Shield.Protected(), noAds.shield)

        val notProtected =
            listOf(
                state(FilterState.Active(setOf(MALWARE))),
                state(FilterState.Active(setOf(PHISHING))),
                state(FilterState.Off),
                state(FilterState.Starting),
                state(FilterState.Paused(Settings.PAUSED_UNTIL_REENABLED)),
                state(FilterState.Fallback),
                state(FilterState.Error("x")),
                state(FilterState.Active(emptySet())).copy(checking = true),
                state(FilterState.Active(emptySet()), bypass = StrictPrivateDns.YES),
            )
        notProtected.forEach { assertFalse(it.toString(), it.shield is Shield.Protected) }
    }

    @Test
    fun `shield_warns_when_phishing_off - the user switched it off`() {
        val s = state(FilterState.Active(setOf(PHISHING)), categories = all - PHISHING)

        assertEquals(Shield.Partial(disabled = setOf(PHISHING), notReady = emptySet()), s.shield)
        val alsoOff = state(FilterState.Active(setOf(PHISHING)), categories = all - PHISHING, apps = AppsModuleState())
        assertEquals(Shield.Partial(setOf(PHISHING), emptySet(), AppsGap.OFF), alsoOff.shield)
    }

    @Test
    fun `lists not installed yet are not ready, not switched off`() {
        val s = state(FilterState.Active(setOf(PHISHING, MALWARE, ADS)))

        assertEquals(Shield.Partial(disabled = emptySet(), notReady = setOf(PHISHING, MALWARE)), s.shield)
    }

    @Test
    fun `shield_shows_private_dns_warning - strict private DNS is never Protected`() {
        assertEquals(Shield.PrivateDns, state(FilterState.Active(emptySet()), bypass = StrictPrivateDns.YES).shield)
    }

    /** The phone's own setting is enough, whatever the filter's service has heard. */
    @Test
    fun `a private DNS server set on the phone is never Protected`() {
        for (heard in StrictPrivateDns.entries) {
            val set = state(FilterState.Active(emptySet()), bypass = heard).copy(privateDnsServerSet = true)
            assertEquals(Shield.PrivateDns, set.shield)
            val filterCards = set.modules.filter { it.kind.category != null }
            assertTrue("$filterCards", filterCards.none { it.status == ModuleStatus.Active })
        }
    }

    /** Private DNS that could not be read may be strict: nothing then claims that the filter sees the DNS. */
    @Test
    fun `private DNS not known is an unknown shield while filtering, and no filter card is Active`() {
        val unread = state(filtering, bypass = StrictPrivateDns.UNKNOWN)

        assertEquals(Shield.Unknown, unread.shield)
        val filterCards = unread.modules.filter { it.kind.category != null }
        assertTrue(filterCards.toString(), filterCards.all { it.status == ModuleStatus.NotActive && it.enabled })
        // What matches the malware list stays above it.
        val threat = state(filtering, bypass = StrictPrivateDns.UNKNOWN, apps = PROTECTING.copy(knownMalware = 2))
        assertEquals(Shield.Threat(2), threat.shield)
        // While the filter does not filter, its own state says it all: nothing unknown for a moment at the start.
        val others = listOf(FilterState.Off, FilterState.Starting, FilterState.Paused(42), FilterState.Fallback)
        for (f in others) assertEquals(state(f).shield, state(f, bypass = StrictPrivateDns.UNKNOWN).shield)
    }

    @Test
    fun `filter states map to their shields`() {
        // «Off» is for a switch that is off: with it on, nothing filters and the shield says so.
        assertEquals(Shield.Off, switchedOff().shield)
        assertEquals(Shield.NotRunning, state(FilterState.Off).shield)
        assertEquals(Shield.Starting, state(FilterState.Starting).shield)
        assertEquals(Shield.Paused(42), state(FilterState.Paused(42)).shield)
        assertEquals(Shield.Fallback, state(FilterState.Fallback).shield)
        assertEquals(Shield.Error(engineUnavailable = false), state(FilterState.Error("vpn unavailable")).shield)
        val engine = state(FilterState.Error(ENGINE_UNAVAILABLE_REASON))
        assertEquals(Shield.Error(engineUnavailable = true), engine.shield)
        assertEquals(Shield.Checking, state(FilterState.Off).copy(checking = true).shield)
        val noEngine = state(FilterState.Off).copy(engine = EngineStatus.Unavailable)
        assertEquals(Shield.Unavailable, noEngine.shield)
    }

    @Test
    fun `an unknown filter state never looks protected - the shield is Unknown and no module is Active`() {
        val running = state(FilterState.Active(emptySet()))
        for (s in listOf(running.copy(filterFailed = true), running.copy(settingsFailed = true, filterFailed = true))) {
            assertEquals(Shield.Unknown, s.shield)
            assertFalse("Unknown says it already", s.settingsUnreadable)
            assertTrue(s.modules.all { it.status == ModuleStatus.NotActive })
        }
        assertEquals(Shield.Checking, running.copy(checking = true, settingsFailed = true).shield)
    }

    // Spec 5b §6 M11: only the settings failed, the filter state is known: the shield shows it (never Unknown),
    // with the note; the module cards, whose switches are the settings, still claim nothing.
    @Test
    fun `settings_unreadable_shows_real_filter_state_with_note - not Unknown when the filter state is known`() {
        val cases =
            listOf(
                state(FilterState.Fallback) to Shield.Fallback,
                state(FilterState.Error("filter failed")) to Shield.Error(engineUnavailable = false),
                switchedOff() to Shield.Off,
                state(FilterState.Off) to Shield.NotRunning,
                state(FilterState.Retrying) to Shield.Retrying,
                state(filtering) to Shield.Protected(),
            )
        for ((known, shield) in cases) {
            val s = known.copy(settingsFailed = true)
            assertEquals(shield, s.shield)
            assertTrue("the note", s.settingsUnreadable)
            assertFalse(known.settingsUnreadable)
            assertTrue(s.modules.all { it.status == ModuleStatus.NotActive })
        }
        val unreadableApps = state(filtering, apps = PROTECTING.copy(unreadable = true)).copy(settingsFailed = true)
        assertEquals(Shield.Unknown, unreadableApps.shield)
    }

    @Test
    fun `modules follow the settings and the running filter`() {
        val s = state(FilterState.Active(setOf(ADS, MALWARE)), categories = all - ADS)
        val byCategory = s.modules.associateBy { it.kind.category }

        assertEquals(ModuleKind.entries, s.modules.map { it.kind })
        assertEquals(ModuleStatus.NotActive, byCategory.getValue(ADS).status)
        assertFalse(byCategory.getValue(ADS).enabled)
        assertEquals(ModuleStatus.NotReady, byCategory.getValue(MALWARE).status)
        assertTrue(byCategory.getValue(MALWARE).enabled)
        assertEquals(ModuleStatus.Active, byCategory.getValue(PHISHING).status)
        val filterModules = state(FilterState.Off).modules.filter { it.kind.category != null }
        assertTrue(filterModules.all { it.status == ModuleStatus.NotActive && it.enabled })
    }

    /** General audit A-I8: with strict private DNS the filter sees nothing, so no filter card says «Activo». */
    @Test
    fun `strict private DNS leaves no filter card Active`() {
        val bypassed = state(filtering, bypass = StrictPrivateDns.YES)

        assertEquals(Shield.PrivateDns, bypassed.shield)
        val filterCards = bypassed.modules.filter { it.kind.category != null }
        assertTrue(filterCards.toString(), filterCards.none { it.status == ModuleStatus.Active })
        assertTrue(filterCards.all { it.enabled })
        // Control: without the bypass the same cards are Active.
        val direct = state(filtering).modules.filter { it.kind.category != null }
        assertTrue(direct.all { it.status == ModuleStatus.Active })
    }

    @Test
    fun `lists_older_than_7_days_shows_warning - on the home state`() {
        val now = 1_800_000_000_000L
        val base = state(FilterState.Off).copy(nowMs = now)

        assertTrue(base.copy(listsInstalledAtUnix = (now - 8 * DAY_MS) / 1000).listsStale)
        assertFalse(base.copy(listsInstalledAtUnix = (now - 6 * DAY_MS) / 1000).listsStale)
        assertFalse(base.copy(listsInstalledAtUnix = null).listsStale)
    }

    /** General audit A-I1: lists older than 7 days, or of an unknown date, never back «Protección activa». */
    @Test
    fun `stale or undated lists make the shield partial, never protected`() {
        val stale = state(filtering).copy(listsInstalledAtUnix = (NOW - 8 * DAY_MS) / 1000)
        assertEquals(Shield.Partial(emptySet(), emptySet(), lists = ListsGap.STALE), stale.shield)

        val undated = state(filtering).copy(listsInstalledAtUnix = null)
        assertEquals(Shield.Partial(emptySet(), emptySet(), lists = ListsGap.UNKNOWN_AGE), undated.shield)
        assertTrue(ListsAge.isStale(null, NOW))

        // Lists not installed at all: «se están preparando» already says it; no date line on top.
        val none = state(FilterState.Active(setOf(PHISHING, MALWARE))).copy(listsInstalledAtUnix = null)
        assertEquals(Shield.Partial(emptySet(), setOf(PHISHING, MALWARE)), none.shield)

        // Control: six days old is still current.
        assertEquals(Shield.Protected(), state(filtering).copy(listsInstalledAtUnix = (NOW - 6 * DAY_MS) / 1000).shield)
    }

    /** After a reload that failed the engine goes on with the lists of before: they too must be current. */
    @Test
    fun `lists loaded in the engine that are not current make the shield partial, however new the installed ones`() {
        val today = NOW / 1000
        val gaps =
            mapOf(
                today - 8 * DAY_MS / 1000 to ListsGap.STALE,
                null to ListsGap.UNKNOWN_AGE,
                today + 30 * DAY_MS / 1000 to ListsGap.CLOCK,
            )
        for ((loaded, gap) in gaps) {
            val home = state(filtering, files = FILES_PROTECTING).copy(listsLoadedAtUnix = loaded)
            assertEquals("$loaded", Shield.Partial(emptySet(), emptySet(), lists = gap), home.shield)
            // The cards that rest on the filter's lists; the others rest on the installed ones.
            val notCurrent = home.modules.filter { it.status == ModuleStatus.ListsNotCurrent }.map { it.kind.category }
            assertEquals("$loaded", setOf<FilterCategory?>(PHISHING, MALWARE), notCurrent.toSet())
        }
        // Loaded today, but the installed ones are old: still partial.
        val old = today - 8 * DAY_MS / 1000
        val installedOld = state(filtering).copy(listsInstalledAtUnix = old, listsLoadedAtUnix = today)
        assertEquals(Shield.Partial(emptySet(), emptySet(), lists = ListsGap.STALE), installedOld.shield)
        // The filter does not filter: nothing is claimed for what it had loaded.
        assertFalse(state(FilterState.Off).copy(listsLoadedAtUnix = old).listsStale)
    }

    private val wholes =
        mapOf(
            ListWhole.INCOMPLETE to (AppsGap.LIST_INCOMPLETE to FilesGap.LIST_INCOMPLETE),
            ListWhole.NOT_KNOWN to (AppsGap.LIST_NOT_KNOWN to FilesGap.LIST_NOT_KNOWN),
        )

    /** All the rest is well: with the apps on, with the files on, and with both. */
    private fun assertPartialWith(whole: ListWhole) {
        val (appsGap, filesGap) = wholes.getValue(whole)
        val apps = PROTECTING.copy(hashListWhole = whole)
        val files = FILES_PROTECTING.copy(hashListWhole = whole)
        assertEquals(Shield.Partial(emptySet(), emptySet(), appsGap), state(filtering, apps = apps).shield)
        val onlyFiles = Shield.Partial(emptySet(), emptySet(), filesGap = filesGap)
        assertEquals(onlyFiles, state(filtering, files = files).shield)
        val both = Shield.Partial(emptySet(), emptySet(), appsGap, filesGap)
        assertEquals(both, state(filtering, apps = apps, files = files).shield)
    }

    @Test
    fun incomplete_hashes_is_partial_never_protected() = assertPartialWith(ListWhole.INCOMPLETE)

    @Test
    fun not_known_if_incomplete_is_not_protected() {
        assertPartialWith(ListWhole.NOT_KNOWN)
        val unread = state(filtering).copy(listsIncomplete = null)
        assertEquals(Shield.Partial(emptySet(), emptySet(), notKnownWhole = setOf(PHISHING, MALWARE)), unread.shield)
        // Nobody asked for it, or there is none: said already, once.
        val off = state(FilterState.Active(setOf(PHISHING)), categories = all - PHISHING).copy(listsIncomplete = null)
        assertEquals(Shield.Partial(setOf(PHISHING), emptySet(), notKnownWhole = setOf(MALWARE)), off.shield)
        assertFalse("the default is the fail-safe state", HomeState().listsIncomplete != null)
    }

    @Test
    fun a_match_still_wins() {
        for (whole in wholes.keys) {
            val apps = PROTECTING.copy(hashListWhole = whole, knownMalware = 1)
            val files = FILES_PROTECTING.copy(hashListWhole = whole, threats = 2)
            val home = state(filtering, apps = apps, files = files).copy(listsIncomplete = setOf("phishing", "hashes"))
            assertEquals(Shield.Threat(1, 2), home.shield)
        }
    }

    @Test
    fun incomplete_phishing_is_partial_with_its_category() {
        for (category in DANGEROUS) {
            val home = state(filtering).copy(listsIncomplete = setOf(category.name.lowercase()))
            assertEquals(Shield.Partial(emptySet(), emptySet(), incomplete = setOf(category)), home.shield)
        }
        // One that does not filter has its own words.
        val missing = state(FilterState.Active(setOf(PHISHING))).copy(listsIncomplete = setOf("phishing"))
        assertEquals(Shield.Partial(emptySet(), setOf(PHISHING)), missing.shield)
        val noList = FilterState.Active(emptySet(), noList = setOf(MALWARE))
        val absent = state(noList).copy(listsIncomplete = setOf("malware"))
        assertEquals(Shield.Protected(setOf(MALWARE)), absent.shield)
    }

    @Test
    fun incomplete_ads_or_tracking_do_not_touch_the_shield() {
        val home = state(filtering).copy(listsIncomplete = setOf("ads", "trackers", "psl", "shorteners", "hosting"))
        assertEquals(Shield.Protected(), home.shield)
    }

    /** The home card's date is that of the lists the shield speaks of; Ajustes keeps the installed ones. */
    @Test
    fun `the lists card shows the loaded date only when it is not current`() {
        val today = NOW / 1000
        val old = today - 8 * DAY_MS / 1000
        val lagging = state(filtering).copy(listsInstalledAtUnix = today, listsLoadedAtUnix = old)
        assertEquals(old, lagging.listsShownAtUnix)
        assertTrue(lagging.listsStale)
        assertEquals(today, lagging.copy(filter = FilterState.Off).listsShownAtUnix)
        assertEquals(today, lagging.copy(listsLoadedAtUnix = today - 60).listsShownAtUnix)
        assertEquals("no date to show", today, lagging.copy(listsLoadedAtUnix = null).listsShownAtUnix)
    }

    /**
     * Review S-I1: lists dated more than 48 h after the phone's clock (a clock set back: every newer list is refused
     * as CLOCK_SKEW) have no age that can be known: never current, and the shield says the clock looks wrong.
     */
    @Test
    fun `lists dated after the clock make the shield partial and blame the clock`() {
        val ahead = state(filtering).copy(listsInstalledAtUnix = NOW / 1000 + 30 * DAY_MS / 1000)
        assertEquals(Shield.Partial(emptySet(), emptySet(), lists = ListsGap.CLOCK), ahead.shield)
        assertTrue(ListsAge.isStale(ahead.listsInstalledAtUnix, NOW))
        // Within 48 h ahead (clocks differ a little): still current.
        val near = state(filtering).copy(listsInstalledAtUnix = NOW / 1000 + 3_600)
        assertEquals(Shield.Protected(), near.shield)
    }

    /**
     * Review S-m2: before the first read of the lists' date, or of a module's hash list, the shield is still checking:
     * no «no se ha podido leer la fecha» and no «no hay lista» for a moment, and never protected.
     */
    @Test
    fun `lists or hash lists not read yet keep the shield checking`() {
        val pending =
            listOf(
                state(filtering).copy(listsRead = false, listsInstalledAtUnix = null),
                state(filtering, apps = PROTECTING.copy(hashListRead = false, hashListAt = null)),
                state(filtering, files = FILES_PROTECTING.copy(hashListRead = false, hashListAt = null)),
            )
        for (home in pending) assertEquals(home.toString(), Shield.Checking, home.shield)
        // A module switched off waits for nothing.
        val off = state(filtering, files = FilesModuleState(hashListRead = false))
        assertEquals(Shield.Protected(), off.shield)
    }

    /**
     * Review S-I5: lists more than 7 days old, of an unknown date or dated after the clock never back «Activo» on
     * the cards that rest on them: «Webs de malware», «Antiphishing», «Antivirus» and «Archivos». Ads and trackers
     * keep following the filter.
     */
    @Test
    fun `old, undated or future lists leave no dangerous card Active`() {
        val filters = ModuleKind.entries.filter { it.category in DANGEROUS }
        val resting = setOf(ModuleKind.Antivirus, ModuleKind.Files) + filters
        assertEquals(4, resting.size)
        val dates = listOf((NOW - 8 * DAY_MS) / 1000, null, NOW / 1000 + 30 * DAY_MS / 1000)
        for (date in dates) {
            val home = state(filtering, files = FILES_PROTECTING).copy(listsInstalledAtUnix = date)
            val cards = home.modules.associateBy { it.kind }
            for (kind in resting) assertEquals("$date $kind", ModuleStatus.ListsNotCurrent, cards.getValue(kind).status)
            val others = home.modules.filter { it.kind !in resting }
            assertTrue(others.all { it.status == ModuleStatus.Active })
        }
        // Control: the same state with lists of yesterday has every card Active.
        val current = state(filtering, files = FILES_PROTECTING)
        assertTrue(current.modules.toString(), current.modules.all { it.status == ModuleStatus.Active })
    }

    @Test
    fun `a restart wait is Retrying - unfiltered, never protected, no module active`() {
        val home = state(FilterState.Retrying)

        assertEquals(Shield.Retrying, home.shield)
        assertFalse(home.shield is Shield.Protected)
        assertTrue(home.modules.filter { it.kind.category != null }.none { it.status == ModuleStatus.Active })
    }

    @Test
    fun shield_protected_requires_app_scanner() {
        assertEquals(Shield.Protected(), state(filtering).shield)

        val gaps =
            mapOf(
                AppsModuleState() to AppsGap.OFF,
                PROTECTING.copy(initialDone = false) to AppsGap.FIRST_SCAN_PENDING,
                PROTECTING.copy(initialDone = false, paused = true) to AppsGap.FIRST_SCAN_PAUSED,
                // Alerts off, or not read yet, is a gap of its own.
                PROTECTING.copy(notificationsAllowed = false) to AppsGap.NOTIFICATIONS_OFF,
                // Review m1: not read yet, or its read failed, is said as not known, never as «off».
                PROTECTING.copy(notificationsAllowed = null) to AppsGap.NOTIFICATIONS_UNREAD,
            )
        for ((apps, gap) in gaps) {
            val expected = Shield.Partial(emptySet(), emptySet(), gap)
            assertEquals(apps.toString(), expected, state(filtering, apps = apps).shield)
        }
        val both = state(FilterState.Active(setOf(MALWARE)), apps = AppsModuleState())
        assertEquals(Shield.Partial(emptySet(), setOf(MALWARE), AppsGap.OFF), both.shield)
    }

    /**
     * General audit A-I2: an app that could not be analysed (FAILED, including every app failing at once for want of a
     * hash list or of the engine) was never compared with the list: the first scan does not back the claim.
     */
    @Test
    fun an_app_that_could_not_be_analysed_never_backs_protected() {
        val failing = PROTECTING.copy(failed = 1)

        val expected = Shield.Partial(emptySet(), emptySet(), AppsGap.SOME_UNSCANNED)
        assertEquals(expected, state(filtering, apps = failing).shield)
        assertFalse(failing.protects)
    }

    /**
     * Review S-I2: with no verified hash list, or with rows not yet matched with the list installed now, no app was
     * compared with the list of now: neither the shield nor the Antivirus card claims it.
     */
    @Test
    fun the_app_scanner_backs_the_claim_only_with_rows_matched_against_the_list_of_now() {
        val cases =
            mapOf(
                PROTECTING.copy(hashListAt = null) to AppsGap.NO_HASH_LIST,
                PROTECTING.copy(rowListTimes = setOf(LIST_AT, LIST_AT - 1)) to AppsGap.NOT_REMATCHED,
                PROTECTING.copy(rowListTimes = setOf(null)) to AppsGap.NOT_REMATCHED,
            )
        for ((apps, gap) in cases) {
            assertFalse(apps.toString(), apps.protects)
            val home = state(filtering, apps = apps)
            assertEquals(Shield.Partial(emptySet(), emptySet(), gap), home.shield)
            assertEquals(ModuleStatus.NotReady, home.modules.single { it.kind == ModuleKind.Antivirus }.status)
        }
        assertTrue(PROTECTING.copy(rowListTimes = setOf(LIST_AT)).protects)
    }

    /** GAN-M3 / A-M3: the Antivirus card says «Activo» only once the app scanner backs the claim. */
    @Test
    fun antivirus_card_is_active_only_once_the_first_scan_is_done_without_failures() {
        fun card(apps: AppsModuleState): ModuleCard {
            val home = state(filtering, apps = apps)
            return home.modules.first { it.kind == ModuleKind.Antivirus }
        }

        assertEquals(ModuleStatus.Active, card(PROTECTING).status)
        for (apps in listOf(PROTECTING.copy(initialDone = false), PROTECTING.copy(failed = 2))) {
            val c = card(apps)
            assertTrue(c.enabled)
            assertEquals(apps.toString(), ModuleStatus.NotReady, c.status)
        }
    }

    @Test
    fun shield_threat_when_known_malware() {
        val found = PROTECTING.copy(knownMalware = 2)
        val whateverTheFilterDoes =
            listOf(
                state(filtering, apps = found),
                state(FilterState.Off, apps = found),
                state(FilterState.Error("x"), apps = found),
                state(FilterState.Paused(42), apps = found),
                state(filtering, bypass = StrictPrivateDns.YES, apps = found),
                state(FilterState.Active(setOf(PHISHING)), categories = all - PHISHING, apps = found),
                state(filtering, apps = found.copy(initialDone = false)),
                state(filtering, apps = found).copy(engine = EngineStatus.Unavailable),
            )
        whateverTheFilterDoes.forEach { assertEquals(it.toString(), Shield.Threat(2), it.shield) }

        assertEquals(Shield.Checking, state(filtering, apps = found).copy(checking = true).shield)
        assertEquals(Shield.Unknown, state(filtering, apps = found).copy(filterFailed = true).shield)
    }

    @Test
    fun no_threat_with_the_module_off() {
        val off = AppsModuleState(enabled = false, initialDone = true, knownMalware = 1)

        assertEquals(Shield.Partial(emptySet(), emptySet(), AppsGap.OFF), state(filtering, apps = off).shield)
        assertEquals(Shield.NotRunning, state(FilterState.Off, apps = off).shield)
    }

    @Test
    fun unreadable_apps_state_is_unknown_never_protected() {
        val unreadable = PROTECTING.copy(unreadable = true)

        assertEquals(Shield.Unknown, state(filtering, apps = unreadable).shield)
        assertEquals(Shield.Unknown, state(filtering, apps = unreadable.copy(knownMalware = 1)).shield)
        assertTrue(state(filtering, apps = unreadable).failed)
    }

    @Test
    fun antivirus_card_follows_the_app_scanner_and_malware_sites_the_filter() {
        val s = state(FilterState.Active(setOf(MALWARE)), apps = AppsModuleState())
        val byKind = s.modules.associateBy { it.kind }

        assertEquals(null, ModuleKind.Antivirus.category)
        assertEquals(MALWARE, ModuleKind.MalwareSites.category)
        assertFalse(byKind.getValue(ModuleKind.Antivirus).enabled)
        assertEquals(ModuleStatus.NotActive, byKind.getValue(ModuleKind.Antivirus).status)
        assertEquals(ModuleStatus.NotReady, byKind.getValue(ModuleKind.MalwareSites).status)

        val on = state(FilterState.Off).modules.first { it.kind == ModuleKind.Antivirus }
        assertTrue(on.enabled)
        assertEquals(ModuleStatus.Active, on.status)
    }

    /** Every shield the Plan 5a home state can show (the table of the tests above). */
    private fun plan5aStates(): List<HomeState> {
        val found = PROTECTING.copy(knownMalware = 2)
        return listOf(
            state(filtering),
            state(FilterState.Active(setOf(ADS, TRACKERS)), categories = setOf(PHISHING, MALWARE)),
            state(FilterState.Active(setOf(MALWARE))),
            state(FilterState.Active(setOf(PHISHING)), categories = all - PHISHING),
            state(FilterState.Off),
            state(FilterState.Starting),
            state(FilterState.Retrying),
            state(FilterState.Paused(42)),
            state(FilterState.Paused(Settings.PAUSED_UNTIL_REENABLED)),
            state(FilterState.Fallback),
            state(FilterState.Error("x")),
            state(FilterState.Error(ENGINE_UNAVAILABLE_REASON)),
            state(filtering).copy(checking = true),
            state(filtering).copy(engine = EngineStatus.Unavailable),
            state(filtering, bypass = StrictPrivateDns.YES),
            state(filtering).copy(filterFailed = true),
            state(filtering).copy(settingsFailed = true),
            state(filtering, apps = AppsModuleState()),
            state(filtering, apps = PROTECTING.copy(initialDone = false)),
            state(filtering, apps = PROTECTING.copy(initialDone = false, paused = true)),
            state(filtering, apps = PROTECTING.copy(unreadable = true)),
            state(filtering, apps = found),
            state(FilterState.Off, apps = found),
        )
    }

    // Spec Plan 5b §5.10 [B4]: off, the module counts for nothing, whatever its rows, access or reads say.
    @Test
    fun files_off_shield_equals_plan_5a_for_every_state() {
        val offButFull =
            listOf(
                FilesModuleState(),
                // Read as off (settingRead), with the other stored sources unreadable: still off [B4].
                FilesModuleState(threats = 3, risks = 2, unreadable = true, settingRead = true),
                FilesModuleState(accessUnknown = true, initialFullDone = false),
                FILES_PROTECTING.copy(enabled = false, threats = 1, access = false),
            )
        for (base in plan5aStates()) {
            for (off in offButFull) {
                val withFiles = base.copy(files = off)
                assertEquals("$base / $off", base.shield, withFiles.shield)
                assertEquals(base.failed, withFiles.failed)
                assertEquals(base.settingsUnreadable, withFiles.settingsUnreadable)
                val others = { h: HomeState -> h.modules.filter { it.kind != ModuleKind.Files } }
                assertEquals(others(base), others(withFiles))
            }
        }
    }

    @Test
    fun files_on_without_access_is_partial() {
        val s = state(filtering, files = FILES_PROTECTING.copy(access = false))
        assertEquals(Shield.Partial(emptySet(), emptySet(), null, FilesGap.NO_ACCESS), s.shield)
    }

    /** A known match says more than the missing access: the shield is red, and the card still says what is missing. */
    @Test
    fun a_known_match_without_access_is_red_and_its_card_says_no_access() {
        val s = state(filtering, files = FILES_PROTECTING.copy(access = false, threats = 1))
        assertEquals(Shield.Threat(0, 1), s.shield)
        assertEquals(FilesGap.NO_ACCESS, s.files.gap)
        assertEquals(ModuleStatus.NotReady, s.modules.single { it.kind == ModuleKind.Files }.status)
    }

    /**
     * Ruling m6 as amended: a file whose partial analysis is a failure keeps the shield partial
     * and the Files card not «Activo»; a declared limit alone (counted in `partial`, not in `partialFailures`) does
     * not.
     */
    @Test
    fun a_partial_analysis_is_partial() {
        val s = state(filtering, files = FILES_PROTECTING.copy(partial = 1, partialFailures = 1))
        assertEquals(Shield.Partial(emptySet(), emptySet(), null, FilesGap.SOME_UNANALYSED), s.shield)
        assertEquals(ModuleStatus.NotReady, s.modules.single { it.kind == ModuleKind.Files }.status)

        val declared = state(filtering, files = FILES_PROTECTING.copy(partial = 1))
        assertEquals(Shield.Protected(), declared.shield)
        assertEquals(
            state(filtering, files = FILES_PROTECTING).modules.single { it.kind == ModuleKind.Files }.status,
            declared.modules.single { it.kind == ModuleKind.Files }.status,
        )
    }

    /** Audit C-6: with file alerts not shown, a risk found in a file reaches no one; the module backs no claim. */
    @Test
    fun files_without_alerts_is_partial() {
        val s = state(filtering, files = FILES_PROTECTING.copy(notificationsAllowed = false))
        assertEquals(Shield.Partial(emptySet(), emptySet(), null, FilesGap.NOTIFICATIONS_OFF), s.shield)
    }

    @Test
    fun first_full_pending_is_partial() {
        val s = state(filtering, files = FILES_PROTECTING.copy(initialFullDone = false))
        assertEquals(Shield.Partial(emptySet(), emptySet(), null, FilesGap.FIRST_FULL_SCAN_PENDING), s.shield)
        // Task 20: a pass that did not go through everything is still pending, however often it ran.
        val truncated = FILES_PROTECTING.copy(initialFullDone = false, lastFullDoneMs = 9, fullTruncated = true)
        assertEquals(
            Shield.Partial(emptySet(), emptySet(), null, FilesGap.FIRST_FULL_SCAN_PENDING),
            state(filtering, files = truncated).shield,
        )
        val noAccess = FILES_PROTECTING.copy(access = false)
        val both = state(FilterState.Active(setOf(MALWARE)), apps = AppsModuleState(), files = noAccess)
        assertEquals(Shield.Partial(emptySet(), setOf(MALWARE), AppsGap.OFF, FilesGap.NO_ACCESS), both.shield)
    }

    @Test
    fun periodic_counts_as_protection() {
        assertEquals(Shield.Protected(), state(filtering, files = FILES_PROTECTING).shield)
        val periodic = FILES_PROTECTING.copy(watch = WatchMode.PERIODIC)
        assertEquals(Shield.Protected(), state(filtering, files = periodic).shield)
    }

    @Test
    fun stopped_watch_still_protects_and_card_says_stopped() {
        val stopped =
            FILES_PROTECTING.copy(watch = WatchMode.STOPPED, watchStoppedReason = WatchCoordinator.START_REFUSED)
        val s = state(filtering, files = stopped)

        assertEquals(Shield.Protected(), s.shield)
        val card = s.modules.single { it.kind == ModuleKind.Files }
        assertTrue(card.enabled)
        assertEquals(ModuleStatus.Active, card.status)
        assertEquals(R.string.files_watch_stopped_periodic_on, filesCardText(s.files))
    }

    @Test
    fun restored_or_not_moved_match_is_threat() {
        val found = FILES_PROTECTING.copy(threats = 2)
        val whateverTheFilterDoes =
            listOf(
                state(filtering, files = found),
                state(FilterState.Off, files = found),
                state(filtering, bypass = StrictPrivateDns.YES, files = found),
                state(filtering, files = found.copy(initialFullDone = false, access = false)),
            )
        whateverTheFilterDoes.forEach { assertEquals(it.toString(), Shield.Threat(0, 2), it.shield) }
        val both = state(filtering, apps = PROTECTING.copy(knownMalware = 2), files = found)
        assertEquals(Shield.Threat(2, 2), both.shield)
        assertEquals(4, Shield.Threat(2, 2).count)
        // Off, its rows count for nothing.
        assertEquals(Shield.Protected(), state(filtering, files = found.copy(enabled = false)).shield)
    }

    @Test
    fun quarantined_is_not_threat() {
        val held = FILES_PROTECTING.copy(threats = 0, quarantine = QuarantineUsage(3, 1000))
        assertEquals(Shield.Protected(), state(filtering, files = held).shield)
    }

    /** Item 15: the files card says «Activo» only once the module backs the claim. */
    @Test
    fun files_card_is_active_only_when_the_module_protects() {
        fun card(files: FilesModuleState): ModuleCard {
            val home = state(filtering, files = files)
            return home.modules.single { it.kind == ModuleKind.Files }
        }

        assertEquals(ModuleStatus.Active, card(FILES_PROTECTING).status)
        val notYet =
            listOf(
                FILES_PROTECTING.copy(initialFullDone = false),
                FILES_PROTECTING.copy(access = false),
                FILES_PROTECTING.copy(hashListAt = null),
                FILES_PROTECTING.copy(analyzerUnstable = true),
                FILES_PROTECTING.copy(hashed = 1),
            )
        for (files in notYet) assertEquals(files.toString(), ModuleStatus.NotReady, card(files).status)
    }

    // Item 6: unknown access, or an unreadable state, with the module on is never «Estás protegido».
    @Test
    fun unknown_files_state_is_unknown_never_protected() {
        for (files in listOf(FILES_PROTECTING.copy(accessUnknown = true), FILES_PROTECTING.copy(unreadable = true))) {
            val s = state(filtering, files = files)
            assertEquals(Shield.Unknown, s.shield)
            assertTrue(s.failed)
            assertEquals(ModuleStatus.NotActive, s.modules.single { it.kind == ModuleKind.Files }.status)
        }
    }

    // Review I1: a failed read that leaves unknown whether the module is on is never the Plan 5a shield.
    @Test
    fun unread_setting_with_a_failed_read_is_unknown_never_protected() {
        for (base in plan5aStates()) {
            val s = base.copy(files = FilesModuleState(settingRead = false, unreadable = true))
            assertFalse("$base", s.shield is Shield.Protected)
        }
        val s = state(filtering, files = FilesModuleState(settingRead = false, unreadable = true))
        assertEquals(Shield.Unknown, s.shield)
        assertTrue(s.failed)
        val pending = state(filtering, files = FilesModuleState(settingRead = false))
        assertEquals("not read yet: the shield waits", Shield.Checking, pending.shield)
    }

    // Task 19 concern 1: the card follows the setting, not the watch mode (which reads PERIODIC when off).
    @Test
    fun files_card_follows_the_setting_not_the_watch() {
        val off = state(filtering, files = FilesModuleState(watch = WatchMode.PERIODIC))
        val card = off.modules.single { it.kind == ModuleKind.Files }
        assertFalse(card.enabled)
        assertEquals(ModuleStatus.NotActive, card.status)
        assertEquals(null, ModuleKind.Files.category)
        val noAccess = state(filtering, files = FILES_PROTECTING.copy(access = false))
        assertTrue(noAccess.modules.single { it.kind == ModuleKind.Files }.enabled)
    }

    // --- FP-7: a category without a list is said, never shown as protected (Q4 «Decirlo y seguir») -----------------

    /** The filter's state for [lists] as [io.github.egt17baa.egtkorin.filter.FilterRunner] publishes it. */
    private fun filterFor(
        lists: ActiveLists?,
        categories: Set<FilterCategory> = all,
    ): FilterState.Active {
        val inputs = FilterInputs(Settings(categories = categories), emptyList(), lists, DefaultNetwork(), emptyList())
        return FilterState.Active(EngineConfig.missing(inputs), EngineConfig.noList(inputs))
    }

    /** A generation with a file for each of [files], whose manifest names [named] and withholds [withheld]. */
    private fun generation(
        files: Set<String>,
        named: Set<String> = files,
        withheld: Set<String> = emptySet(),
    ) = ActiveLists(1, files.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") }, named, withheld)

    private val withoutMalware = setOf("ads", "trackers", "phishing", "hashes")

    private fun HomeState.card(kind: ModuleKind) = modules.single { it.kind == kind }

    /**
     * The installed manifest does not name `malware`, the filter is on, the lists are current: the malware sites card
     * is «Sin lista disponible», never «Activo»; the shield is «Protección activa» and carries the category (the line
     * itself is in HomeScreenTest).
     */
    @Test
    fun category_without_a_list_is_not_shown_as_protecting() {
        val s = state(filterFor(generation(withoutMalware)))
        assertEquals(ModuleStatus.NoList, s.card(ModuleKind.MalwareSites).status)
        assertNotEquals(ModuleStatus.Active, s.card(ModuleKind.MalwareSites).status)
        assertEquals(ModuleStatus.Active, s.card(ModuleKind.Antiphishing).status)
        assertEquals(Shield.Protected(setOf(MALWARE)), s.shield)
        // With the list named and loaded there is nothing to say.
        val full = state(filterFor(generation(withoutMalware + "malware")))
        assertEquals(ModuleStatus.Active, full.card(ModuleKind.MalwareSites).status)
        assertEquals(Shield.Protected(), full.shield)
    }

    /** With everything else complete the shield is Protected and always carries the category: never without it. */
    @Test
    fun protected_with_absent_malware_always_carries_the_line() {
        val absent = filterFor(generation(withoutMalware))
        assertEquals(setOf(MALWARE), absent.noList)
        assertEquals(emptySet<FilterCategory>(), absent.missing)
        val shield = state(absent).shield
        assertTrue(shield is Shield.Protected)
        assertEquals(setOf(MALWARE), (shield as Shield.Protected).noList)
        // Partial for another reason (an app scanner gap) still carries it.
        val partial = state(absent, apps = AppsModuleState()).shield
        assertTrue("$partial", partial is Shield.Partial && partial.noList == setOf(MALWARE))
        // Switched off by the user: a partial shield for that, and still no list to speak of.
        val off = state(filterFor(generation(withoutMalware), all - MALWARE), categories = all - MALWARE)
        assertEquals(ModuleStatus.NotActive, off.card(ModuleKind.MalwareSites).status)
        val offShield = off.shield
        assertTrue("$offShield", offShield is Shield.Partial && offShield.disabled == setOf(MALWARE))
    }

    /**
     * The manifest names `malware` but the engine refused the file ([io.github.egt17baa.egtkorin.filter.FilterRunner]
     * leaves it out of `files`, never out of `named`): a fault, «Protección parcial», never scope.
     */
    @Test
    fun kind_named_but_unreadable_is_a_fault_not_scope() {
        val refused = generation(withoutMalware, named = withoutMalware + "malware")
        val filter = filterFor(refused)
        assertEquals(setOf(MALWARE), filter.missing)
        assertEquals(emptySet<FilterCategory>(), filter.noList)
        val s = state(filter)
        assertEquals(Shield.Partial(emptySet(), setOf(MALWARE)), s.shield)
        assertEquals(ModuleStatus.NotReady, s.card(ModuleKind.MalwareSites).status)
    }

    /**
     * The channel withheld `malware` in this publication: a fault, with or without the copy the phone kept (which the
     * filter goes on using), never scope and never «Activo».
     */
    @Test
    fun withheld_kind_is_a_fault_not_scope() {
        val noCopy = generation(withoutMalware, named = withoutMalware, withheld = setOf("malware"))
        val kept = generation(withoutMalware + "malware", named = withoutMalware, withheld = setOf("malware"))
        for (lists in listOf(noCopy, kept)) {
            val filter = filterFor(lists)
            assertEquals("$lists", setOf(MALWARE), filter.missing)
            assertEquals("$lists", emptySet<FilterCategory>(), filter.noList)
            val s = state(filter)
            assertEquals("$lists", Shield.Partial(emptySet(), setOf(MALWARE)), s.shield)
            assertEquals("$lists", ModuleStatus.NotReady, s.card(ModuleKind.MalwareSites).status)
        }
        // The kept copy still reaches the filter.
        val inputs = FilterInputs(Settings(categories = all), emptyList(), kept, DefaultNetwork(), emptyList())
        assertTrue(EngineConfig.json(inputs, NOW).contains("\"kind\":\"malware\""))
    }

    /** Only `malware` may be outside a generation's scope: a manifest without `phishing` is a gap, as before. */
    @Test
    fun phishing_is_never_in_scope() {
        val noPhishing = setOf("ads", "trackers", "malware", "hashes")
        val filter = filterFor(generation(noPhishing))
        assertEquals(setOf(PHISHING), filter.missing)
        assertEquals(emptySet<FilterCategory>(), filter.noList)
        assertEquals(Shield.Partial(emptySet(), setOf(PHISHING)), state(filter).shield)
        // Nor ads or trackers; and neither phishing nor malware absent at once makes malware scope alone.
        val neither = filterFor(generation(setOf("ads", "trackers", "hashes")))
        assertEquals(setOf(PHISHING), neither.missing)
        assertEquals(setOf(MALWARE), neither.noList)
        assertTrue(state(neither).shield is Shield.Partial)
    }

    /** No generation installed: both categories are being prepared, as before; nothing is scope. */
    @Test
    fun no_lists_yet_still_says_preparing() {
        val filter = filterFor(null)
        assertEquals(all, filter.missing)
        assertEquals(emptySet<FilterCategory>(), filter.noList)
        val s = state(filter)
        assertEquals(Shield.Partial(emptySet(), setOf(PHISHING, MALWARE)), s.shield)
        assertEquals(ModuleStatus.NotReady, s.card(ModuleKind.MalwareSites).status)
        // An [ActiveLists] whose scope is not known (null) is never scope either.
        val unknown = ActiveLists(1, generation(withoutMalware).files)
        assertEquals(emptySet<FilterCategory>(), filterFor(unknown).noList)
        assertEquals(setOf(MALWARE), filterFor(unknown).missing)
    }

    private val toReview = PROTECTING.copy(toReview = true)

    /** Every shield, by the state that gives it, with [apps] unless the state is one of them. */
    private fun everyShield(apps: AppsModuleState): Map<String, HomeState> {
        val noPhishing = state(FilterState.Active(setOf(PHISHING)), categories = all - PHISHING, apps = apps)
        val noEngine = FilterState.Error(ENGINE_UNAVAILABLE_REASON)
        return mapOf(
            "protected" to state(filtering, apps = apps),
            "checking" to state(filtering, apps = apps).copy(checking = true),
            "unknown" to state(filtering, apps = apps).copy(filterFailed = true),
            "malware in apps" to state(filtering, apps = apps.copy(knownMalware = 1)),
            "malware in files" to state(filtering, apps = apps, files = FILES_PROTECTING.copy(threats = 1)),
            "partial" to noPhishing,
            "private dns" to state(filtering, bypass = StrictPrivateDns.YES, apps = apps),
            "off" to switchedOff(apps),
            "not running" to state(FilterState.Off, apps = apps),
            "starting" to state(FilterState.Starting, apps = apps),
            "retrying" to state(FilterState.Retrying, apps = apps),
            "paused" to state(FilterState.Paused(42), apps = apps),
            "fallback" to state(FilterState.Fallback, apps = apps),
            "error" to state(FilterState.Error("x"), apps = apps),
            "error, no engine" to state(noEngine, apps = apps),
            "unavailable" to state(filtering, apps = apps).copy(engine = EngineStatus.Unavailable),
        )
    }

    /** The sentence is about the apps, not about the filter: it changes no shield but the one that says all is well. */
    @Test
    fun something_to_review_is_said_beside_every_shield_but_these() {
        val butThese = setOf("protected", "checking", "unknown", "malware in apps", "malware in files")
        val plain = everyShield(PROTECTING)
        val kinds = Shield::class.java.declaredClasses.filter { Shield::class.java.isAssignableFrom(it) }
        val seen = (plain.values + state(filtering, apps = toReview)).map { it.shield.javaClass }.toSet()
        assertEquals("every shield is here", kinds.toSet(), seen)
        for ((case, home) in everyShield(toReview)) {
            assertEquals(case, case !in butThese, home.reviewBeside)
            val expected = if (case == "protected") Shield.Review() else plain.getValue(case).shield
            assertEquals(case, expected, home.shield)
            assertEquals("$case: the cards do not change", plain.getValue(case).modules, home.modules)
        }
        for ((case, home) in plain) assertFalse("$case: nothing to review", home.reviewBeside)
        for ((case, home) in everyShield(toReview.copy(enabled = false))) {
            assertFalse("$case: module off", home.reviewBeside || home.shield is Shield.Review)
        }
        val noList = state(FilterState.Active(emptySet(), setOf(MALWARE)), apps = toReview)
        assertEquals(Shield.Review(setOf(MALWARE)), noList.shield)
    }

    @Test
    fun an_app_not_compared_with_the_second_list_does_not_change_home() {
        val stamps = setOf(SpyStamp(null, null))
        for (list in listOf(null, StalkerwareList(), StalkerwareList(LIST_AT, whole = ListWhole.INCOMPLETE))) {
            val apps = PROTECTING.copy(spyStamps = stamps, spyList = list, declared = 3)
            assertEquals("$list", Shield.Protected(), state(filtering, apps = apps).shield)
        }
    }
}
