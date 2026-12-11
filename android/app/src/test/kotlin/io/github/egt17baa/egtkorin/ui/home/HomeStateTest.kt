// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.filter.ENGINE_UNAVAILABLE_REASON
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.FilterCategory.ADS
import io.github.egt17baa.egtkorin.settings.FilterCategory.MALWARE
import io.github.egt17baa.egtkorin.settings.FilterCategory.PHISHING
import io.github.egt17baa.egtkorin.settings.FilterCategory.TRACKERS
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.DAY_MS
import io.github.egt17baa.egtkorin.ui.apps.AppsModuleState
import io.github.egt17baa.egtkorin.ui.apps.PROTECTING
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HomeStateTest {
    private val all = FilterCategory.entries.toSet()

    private fun state(
        filter: FilterState,
        bypass: Boolean = false,
        categories: Set<FilterCategory> = all,
        apps: AppsModuleState = PROTECTING,
    ) = HomeState(
        engine = EngineStatus.Ready("1"),
        checking = false,
        filter = filter,
        privateDnsBypass = bypass,
        settings = Settings(filterEnabled = true, categories = categories, appScanEnabled = apps.enabled),
        apps = apps,
    )

    private val filtering = FilterState.Active(emptySet())

    @Test
    fun `shield_protected_only_when_dangerous_categories_on - ads and trackers do not matter`() {
        assertEquals(Shield.Protected, state(FilterState.Active(emptySet())).shield)
        val noAds = state(FilterState.Active(setOf(ADS, TRACKERS)), categories = setOf(PHISHING, MALWARE))
        assertEquals(Shield.Protected, noAds.shield)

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
                state(FilterState.Active(emptySet()), bypass = true),
            )
        notProtected.forEach { assertNotEquals(it.toString(), Shield.Protected, it.shield) }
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
        assertEquals(Shield.PrivateDns, state(FilterState.Active(emptySet()), bypass = true).shield)
    }

    @Test
    fun `filter states map to their shields`() {
        assertEquals(Shield.Off, state(FilterState.Off).shield)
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
                state(FilterState.Off) to Shield.Off,
                state(FilterState.Retrying) to Shield.Retrying,
                state(filtering) to Shield.Protected,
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

    @Test
    fun `lists_older_than_7_days_shows_warning - on the home state`() {
        val now = 1_800_000_000_000L
        val base = state(FilterState.Off).copy(nowMs = now)

        assertTrue(base.copy(listsInstalledAtUnix = (now - 8 * DAY_MS) / 1000).listsStale)
        assertFalse(base.copy(listsInstalledAtUnix = (now - 6 * DAY_MS) / 1000).listsStale)
        assertFalse(base.copy(listsInstalledAtUnix = null).listsStale)
    }

    @Test
    fun `a restart wait is Retrying - unfiltered, never protected, no module active`() {
        val home = state(FilterState.Retrying)

        assertEquals(Shield.Retrying, home.shield)
        assertNotEquals(Shield.Protected, home.shield)
        assertTrue(home.modules.filter { it.kind.category != null }.none { it.status == ModuleStatus.Active })
    }

    @Test
    fun shield_protected_requires_app_scanner() {
        assertEquals(Shield.Protected, state(filtering).shield)

        val gaps =
            mapOf(
                AppsModuleState() to AppsGap.OFF,
                PROTECTING.copy(initialDone = false) to AppsGap.FIRST_SCAN_PENDING,
                PROTECTING.copy(initialDone = false, paused = true) to AppsGap.FIRST_SCAN_PAUSED,
            )
        for ((apps, gap) in gaps) {
            val expected = Shield.Partial(emptySet(), emptySet(), gap)
            assertEquals(apps.toString(), expected, state(filtering, apps = apps).shield)
        }
        val both = state(FilterState.Active(setOf(MALWARE)), apps = AppsModuleState())
        assertEquals(Shield.Partial(emptySet(), setOf(MALWARE), AppsGap.OFF), both.shield)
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
                state(filtering, bypass = true, apps = found),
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
        assertEquals(Shield.Off, state(FilterState.Off, apps = off).shield)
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
}
