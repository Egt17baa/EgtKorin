// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.ui.apps.appRow
import io.github.egt17baa.egtkorin.ui.apps.verdictTitle
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Decisions-7 §9.2 (two-score rule) through the scanner: on a first scan, a fact whose read failed and whose presence
 * would raise the level leaves the app undetermined: no level stored or shown, listed, no alert, not complete, and its
 * facts are read again by the next pass; where it would not raise the level, the level stands. The hold is unchanged.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerUndeterminedTest : AppScannerFixture() {
    private val sideloaded = InstallOrigin.UNKNOWN
    private val installs = SensitivePermission.REQUEST_INSTALL_PACKAGES

    /** Package name -> its facts, with the one fact unknown when [unknown], and known (as [known]) otherwise. */
    private fun raising(known: Boolean?): Map<String, AppFacts> {
        val base = appFacts("x")

        fun named(
            name: String,
            f: AppFacts,
        ) = f.copy(summary = f.summary.copy(packageName = name, apkPaths = listOf("/data/app/$name/base.apk")))
        return mapOf(
            // H1 with accessibility on.
            "accessibility" to named("accessibility", base.copy(accessibilityEnabled = known)),
            // M4 with the admin on.
            "admin" to
                named(
                    "admin",
                    base.copy(accessibilityEnabled = false, declaresDeviceAdmin = true, deviceAdminActive = known),
                ),
            // M2 with notification access on (SMS granted).
            "listener" to
                named(
                    "listener",
                    base.copy(
                        accessibilityEnabled = false,
                        declaresNotificationListener = true,
                        notificationListenerEnabled = known,
                    ),
                ),
            // H3 with no icon (installs apps, sideloaded).
            "launcher" to
                named(
                    "launcher",
                    base.copy(
                        accessibilityEnabled = false,
                        overlayAllowed = false,
                        requested = base.requested + installs,
                        origin = sideloaded,
                        installerPackage = null,
                        hiddenFromLauncher = known,
                    ),
                ),
            // H2 over M4 with an unknown source.
            "source" to
                named(
                    "source",
                    base.copy(
                        accessibilityEnabled = false,
                        declaresDeviceAdmin = true,
                        deviceAdminActive = true,
                        origin = if (known == true) sideloaded else InstallOrigin.UNREADABLE,
                    ),
                ),
        )
    }

    @Test
    fun first_scan_with_an_unknown_fact_that_would_raise_the_level_stores_no_level() =
        runTest {
            answer = policyAnswer()
            val cases = raising(known = null)
            cases.values.forEach { apps.install(it) }
            val s = scanner(this)

            s.scanPackages(cases.keys)

            cases.keys.forEach { name ->
                val r = results.rows.getValue(name)
                assertEquals(name, AppVerdict.NOT_RATED, r.verdict)
                assertTrue(name, r.fullAnalysis)
                assertTrue(name, undetermined(r))
                assertTrue(name, r.status != ScanStatus.COMPLETE && r.status != ScanStatus.FAILED)
                assertTrue(name, unknownFacts(r.reasons).isNotEmpty())
                assertNull(name, AlertPolicy.standing(r, trusted = false))
                assertNull(name, AlertPolicy.decide(null, r, trusted = false))
                assertEquals(name, R.string.apps_risk_undetermined, verdictTitle(appRow(r, null)))
                assertNull(name, r.alertedKind)
            }
        }

    @Test
    fun the_next_pass_reads_the_facts_again_and_rates_the_app() =
        runTest {
            answer = policyAnswer()
            raising(known = null).values.forEach { apps.install(it) }
            val s = scanner(this)
            s.scanPackages(raising(known = null).keys)
            val known = raising(known = true)
            known.values.forEach { apps.install(it) }

            s.reconcile()

            known.keys.forEach { name ->
                val r = results.rows.getValue(name)
                assertTrue(name, r.verdict in setOf(AppVerdict.HIGH, AppVerdict.MEDIUM))
                assertTrue(name, unknownFacts(r.reasons).isEmpty())
            }
        }

    @Test
    fun first_scan_with_an_unknown_fact_that_would_not_raise_the_level_keeps_the_level() =
        runTest {
            val base = appFacts("x").copy(accessibilityEnabled = false, overlayAllowed = false)
            val cases =
                mapOf(
                    "accessibility" to
                        base.copy(requested = emptySet(), granted = emptySet(), accessibilityEnabled = null),
                    "admin" to
                        appFacts("x", accessibility = true).copy(declaresDeviceAdmin = true, deviceAdminActive = null),
                    "listener" to
                        base.copy(
                            granted = emptySet(),
                            declaresNotificationListener = true,
                            notificationListenerEnabled = null,
                        ),
                    "overlay" to base.copy(overlayAllowed = null),
                    "launcher" to base.copy(hiddenFromLauncher = null),
                    "source" to base.copy(origin = InstallOrigin.UNREADABLE),
                ).mapValues { (name, f) ->
                    f.copy(summary = f.summary.copy(packageName = name, apkPaths = listOf("/data/app/$name/base.apk")))
                }
            cases.values.forEach { apps.install(it) }

            scanner(this).scanPackages(cases.keys)

            cases.forEach { (name, f) ->
                val r = results.rows.getValue(name)
                val level = RiskScorer.score(f).level
                assertEquals(name, level.name, r.verdict.name)
                assertEquals(name, ScanStatus.COMPLETE, r.status)
                assertTrue(name, unknownFacts(r.reasons).isEmpty())
            }
        }

    @Test
    fun the_hold_keeps_a_stored_higher_verdict_over_an_undetermined_one() =
        runTest {
            answer = policyAnswer()
            val known = raising(known = true)
            known.values.forEach { apps.install(it) }
            val s = scanner(this)
            s.scanPackages(known.keys)
            val before = known.keys.associateWith { results.rows.getValue(it) }
            before.forEach { (name, r) -> assertTrue(name, r.verdict in setOf(AppVerdict.HIGH, AppVerdict.MEDIUM)) }
            raising(known = null).values.forEach { apps.install(it) }

            s.rescore()

            before.forEach { (name, r) ->
                val now = results.rows.getValue(name)
                assertEquals(name, r.verdict, now.verdict)
                assertEquals(name, ScanStatus.PARTIAL, now.status)
                assertTrue(name, unknownFacts(now.reasons).isNotEmpty())
            }
        }

    /**
     * Review C1, through the scanner: on a real device AppOps does not tell about another app (`overlayAllowed` null),
     * and an overlay asked for counts as present. The H1 profile is HIGH, complete, alerted; a sideloaded app that
     * only asks for the overlay is MEDIUM (M3), complete. Neither is undetermined.
     */
    @Test
    fun an_overlay_asked_for_and_unread_counts_as_present() =
        runTest {
            answer = policyAnswer()
            val h1 = appFacts("h1", accessibility = true).copy(overlayAllowed = null)
            val m3 =
                appFacts("m3").copy(
                    requested = setOf(SensitivePermission.SYSTEM_ALERT_WINDOW),
                    granted = emptySet(),
                    declaresAccessibilityService = false,
                    overlayAllowed = null,
                    origin = sideloaded,
                    installerPackage = null,
                )
            apps.install(h1)
            apps.install(m3)

            scanner(this).scanPackages(listOf("h1", "m3"))

            val high = results.rows.getValue("h1")
            assertEquals(AppVerdict.HIGH, high.verdict)
            assertEquals(ScanStatus.COMPLETE, high.status)
            assertEquals(AlertKind.HIGH_RISK.name, high.alertedKind)
            assertTrue(alerts.any { it.current.packageName == "h1" && it.current.verdict == AppVerdict.HIGH })
            val medium = results.rows.getValue("m3")
            assertEquals(AppVerdict.MEDIUM, medium.verdict)
            assertEquals(ScanStatus.COMPLETE, medium.status)
            listOf(high, medium).forEach {
                assertTrue(unknownFacts(it.reasons).isEmpty())
                assertFalse(undetermined(it))
            }
        }

    /**
     * Review I1, decisions-7 §9.2 rulings 2 and 3: a MEDIUM (M2) whose facts become unread, with LOW and HIGH (H1)
     * both possible, keeps its level (never lowered by not knowing) but counts as an app that could not be analysed.
     */
    @Test
    fun a_held_medium_with_unknown_marks_counts_as_not_analysed() =
        runTest {
            val m2 = appFacts("m").copy(declaresNotificationListener = true, notificationListenerEnabled = true)
            apps.install(m2)
            val s = scanner(this)
            s.scanPackages(listOf("m"))
            assertEquals(AppVerdict.MEDIUM, results.rows.getValue("m").verdict)
            assertFalse(notAnalysed(results.rows.getValue("m")))
            apps.install(m2.copy(notificationListenerEnabled = null, accessibilityEnabled = null))

            s.rescore()

            val r = results.rows.getValue("m")
            assertEquals(AppVerdict.MEDIUM, r.verdict)
            assertEquals(ScanStatus.PARTIAL, r.status)
            assertTrue(unknownFacts(r.reasons).isNotEmpty())
            assertTrue(notAnalysed(r))
        }

    @Test
    fun a_stored_low_is_not_kept_as_a_level_when_an_unknown_fact_could_raise_it() =
        runTest {
            val quiet = appFacts("a", accessibility = true).copy(requested = emptySet(), granted = emptySet())
            apps.install(quiet.copy(overlayAllowed = false))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
            apps.install(appFacts("a", accessibility = null))

            s.rescore()

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.NOT_RATED, r.verdict)
            assertTrue(undetermined(r))
            assertEquals(ScanStatus.PARTIAL, r.status)
            assertEquals(0, s.rescore())
        }
}
