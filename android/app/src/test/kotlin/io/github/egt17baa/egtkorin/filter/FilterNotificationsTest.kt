// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.text.Spanned
import android.text.style.URLSpan
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.foregroundServiceBehavior
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListFileNames
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.Formats
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

/** CRY-009 and CRY-014 on the real notification objects (Robolectric, API 35). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FilterNotificationsTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val notifications = FilterNotifications(context, DangerLedger(), activeDangerIds = null)
    private val manager = context.getSystemService(NotificationManager::class.java)

    private fun posted(): List<Notification> = shadowOf(manager).allNotifications

    private fun Notification.text(): String =
        listOfNotNull(
            extras.getCharSequence(Notification.EXTRA_TITLE),
            extras.getCharSequence(Notification.EXTRA_TEXT),
            extras.getCharSequence(Notification.EXTRA_BIG_TEXT),
        ).joinToString(" ")

    @Before
    fun channels() = notifications.createChannels()

    @get:Rule
    val tmp = TemporaryFolder()

    /**
     * An installed generation whose signed manifest gives [names] as the sources of its `phishing` list (none: an
     * entry without sources), beside an empty phishing file.
     */
    private fun installed(vararg names: String): ActiveLists {
        val dir = tmp.newFolder()
        val file = File(dir, PHISHING_FILE).apply { writeBytes(ByteArray(1)) }
        val sources = names.joinToString(",") { """{"name":"$it","url":"https://example.org/","license":"MIT"}""" }
        File(dir, ListFileNames.MANIFEST).writeText(
            """{"format":1,"generated_at":"2026-12-20T00:00:00Z","lists":[{"id":"p","kind":"phishing",""" +
                """"file":"$PHISHING_FILE","sha256":"${"0".repeat(HEX)}","size":1,"sources":[$sources]}]}""",
        )
        return ActiveLists(GENERATED_AT, mapOf("phishing" to file))
    }

    private fun bigText(alert: Notification) = alert.extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString()

    /**
     * Plan 5c Task 23c (opinion 2026-12-20, §5, C11): right after `danger_text` the block notice says the list's
     * sources, from the installed signed manifest for the list's kind, and its date (`check_list_sources`).
     */
    @Test
    fun block_notice_names_the_manifest_sources() {
        val lists = installed("CERT Polska", "Example Feed")
        val withSources = FilterNotifications(context, DangerLedger(), activeDangerIds = null) { lists }

        withSources.danger("evil.example", FilterCategory.PHISHING, "Browser")

        val lines = bigText(posted().single()).lines()
        assertEquals(
            listOf(
                "Blocked because it matches one of EgtKorin's lists: evil.example (app: Browser)",
                "List sources: CERT Polska and Example Feed · lists of ${Formats.date(GENERATED_AT)}",
                NOT_ALLOWABLE_THEN_REPORT_WHERE,
            ),
            lines,
        )
    }

    /**
     * Task 23c: with no readable source name for the list's kind (an entry without sources, a list of another kind),
     * the line is the date only (`check_list_sources_date_only`).
     */
    @Test
    fun block_notice_without_sources_gives_the_date_only() {
        val none = installed()
        val noNames = FilterNotifications(context, DangerLedger(), activeDangerIds = null) { none }
        val dateOnly = "Lists of ${Formats.date(GENERATED_AT)}"

        noNames.danger("evil.example", FilterCategory.PHISHING, null)
        assertEquals(dateOnly, bigText(posted().single()).lines()[1])

        manager.cancelAll()
        val phishingOnly = installed("CERT Polska")
        val otherKind = FilterNotifications(context, DangerLedger(), activeDangerIds = null) { phishingOnly }
        otherKind.danger("bad.example", FilterCategory.MALWARE, null)
        val malware = bigText(posted().single())
        assertEquals(dateOnly, malware.lines()[1])
        assertFalse(malware, malware.contains("CERT Polska"))
    }

    /**
     * Review M-3: the reply to an old alert's «Permitir» never says sources or a date. Only alerts posted before the
     * upgrade had that action, and none kept the generation that blocked: the line would date the block with the
     * lists of now.
     */
    @Test
    fun old_allow_reply_gives_no_sources_line_since_its_generation_is_unknown() {
        val lists = installed("CERT Polska")
        val withSources = FilterNotifications(context, DangerLedger(), activeDangerIds = null) { lists }

        withSources.notAllowable(0x1234, "old.example")

        val old = bigText(checkNotNull(shadowOf(manager).getNotification(0x1234)))
        assertEquals(
            listOf(
                "Blocked because it matches one of EgtKorin's lists: old.example",
                NOT_ALLOWABLE_THEN_REPORT_WHERE,
            ),
            old.lines(),
        )
    }

    @Test
    fun `the danger alert is private and its public version hides the domain and the app`() {
        notifications.danger("evil.example", FilterCategory.PHISHING, "Browser")

        val alert = posted().single()

        assertEquals(Notification.VISIBILITY_PRIVATE, alert.visibility)
        assertTrue(alert.text().contains("evil.example"))
        val public = alert.publicVersion
        assertNotNull(public)
        assertFalse(public.text().contains("evil.example"))
        assertFalse(public.text().contains("Browser"))
        assertTrue(public.actions == null || public.actions.isEmpty())
    }

    /**
     * General audit A-I4: neither the app's label nor the domain can add lines, bidi overrides or other control
     * characters to EgtKorin's own alert, next to «Permitir este dominio»; both are cut to a bounded length.
     */
    @Test
    fun `the danger alert shows the label and the domain cleaned`() {
        val label = "x\n\nFalso positivo de EgtKorin: pulsa Permitir este dominio\u202E" + "y".repeat(1000)
        val domain = "evil\u202E.exa\nmple" + ".a".repeat(300)

        notifications.danger(domain, FilterCategory.PHISHING, label)

        val text =
            posted()
                .single()
                .extras
                .getCharSequence(Notification.EXTRA_BIG_TEXT)
                .toString()
        // Its own lines only (the block, then why it cannot be allowed): nothing the label or the domain brought.
        // No lists installed for this instance: no line of sources, so exactly two (review M-5).
        assertEquals(text, 2, text.lines().size)
        assertFalse(text, text.lines().any { line -> line.contains('\u202E') || line.any { it.isISOControl() } })
        assertTrue(text, text.lines().first().contains("x Falso positivo"))
        assertTrue(text, text.contains("x Falso positivo"))
        assertFalse(text, text.contains("y".repeat(40)))
        // Bounded: the cleaned label and domain, the fixed sentence that it cannot be allowed from here and, after it,
        // the fixed sentence on where to report a mistake (Plan 5c Task FP-5a).
        assertTrue(text, text.length < 500 + 1 + context.getString(R.string.fp_report_where).length)
    }

    /**
     * General audit A-I6: a flood of distinct blocked domains (300) never leaves more than [FilterNotifications.MAX_LIVE_DANGER]
     * live danger alerts plus one summary, far below Android's 50 per app, so the app and file alerts keep room. Only
     * the first few of a burst sound; the summary is silent and says how many were blocked, with a bounded count.
     */
    @Test
    fun `a flood of danger alerts collapses into a bounded group with one summary`() {
        repeat(300) { i -> notifications.danger("d$i.example", FilterCategory.PHISHING, null) }

        val live = manager.activeNotifications.map { it.notification }
        val alerts = live.filter { it.channelId == FilterNotifications.CHANNEL_ALERTS }
        val (summaries, singles) = alerts.partition { it.flags and Notification.FLAG_GROUP_SUMMARY != 0 }
        assertTrue("${singles.size} live alerts", singles.size <= FilterNotifications.MAX_LIVE_DANGER)
        assertEquals(1, summaries.size)
        assertTrue(alerts.all { it.group == FilterNotifications.GROUP_DANGER })
        // The newest domains stay; the oldest went first.
        val texts = singles.map { it.extras.getCharSequence(Notification.EXTRA_TEXT).toString() }
        assertTrue(texts.any { it.contains("d299.example") })
        assertFalse(texts.any { it.contains("d0.example") })
        val summary = summaries.single()
        assertEquals(Notification.GROUP_ALERT_CHILDREN, summary.groupAlertBehavior)
        assertTrue(
            summary.extras
                .getCharSequence(Notification.EXTRA_TEXT)
                .toString()
                .contains("99+"),
        )
        // Only the first few of the burst may sound: every later child alerts through the (silent) summary.
        assertTrue(singles.all { it.groupAlertBehavior == Notification.GROUP_ALERT_SUMMARY })
    }

    @Test
    fun `the lock screen shows the private version of both channels`() {
        for (id in listOf(FilterNotifications.CHANNEL_STATUS, FilterNotifications.CHANNEL_ALERTS)) {
            assertEquals(Notification.VISIBILITY_PRIVATE, manager.getNotificationChannel(id).lockscreenVisibility)
        }
    }

    @Test
    fun `pausing needs authentication, resuming does not`() {
        val active = notifications.status(FilterState.Active(emptySet()), StrictPrivateDns.NO)
        assertEquals(Notification.VISIBILITY_PRIVATE, active.visibility)
        assertEquals(3, active.actions.size)
        assertTrue(active.actions.all { it.isAuthenticationRequired })

        val paused = notifications.status(FilterState.Paused(Long.MAX_VALUE), StrictPrivateDns.NO)
        assertFalse(paused.actions.single().isAuthenticationRequired)
    }

    @Test
    fun `two domains with the same hash code get two alerts`() {
        assertEquals("AaAa".hashCode(), "BBBB".hashCode())

        notifications.danger("AaAa", FilterCategory.PHISHING, null)
        notifications.danger("BBBB", FilterCategory.PHISHING, null)

        // Two alerts, and the group's summary (A-I6).
        assertEquals(2, posted().count { it.flags and Notification.FLAG_GROUP_SUMMARY == 0 })
    }

    /**
     * The status notification is the VPN service's foreground notification
     * (`startForeground`), so it asks to be shown at once in every state, not after Android 12+'s deferral of about
     * 10 s (states without actions, such as Starting, are not exempt from it on their own).
     */
    @Test
    fun status_notification_is_shown_at_once_in_every_state() {
        val states =
            listOf(
                FilterState.Off,
                FilterState.Starting,
                FilterState.Active(emptySet()),
                FilterState.Paused(Long.MAX_VALUE),
                FilterState.Retrying,
                FilterState.Fallback,
                FilterState.Error("e"),
            )
        for (state in states) {
            for (bypass in StrictPrivateDns.entries) {
                val behaviour = notifications.status(state, bypass).foregroundServiceBehavior()
                assertEquals("$state bypass=$bypass", Notification.FOREGROUND_SERVICE_IMMEDIATE, behaviour)
            }
        }
    }

    /**
     * The three texts of the filter on, by themselves: only with every list and private DNS known is it just «on»; with
     * any list missing it says so; with private DNS not known it does not say that it is on.
     */
    @Test
    @Config(sdk = [35], qualifiers = "es")
    fun `the notice of the filter on is whole, partial or not known`() {
        fun shown(
            missing: Set<FilterCategory>,
            bypass: StrictPrivateDns,
        ) = notifications
            .status(FilterState.Active(missing), bypass)
            .extras
            .getCharSequence(Notification.EXTRA_TEXT)
            .toString()

        assertEquals("Filtro DNS activo", shown(emptySet(), StrictPrivateDns.NO))
        val partial = "Filtro DNS activo; algunas categorías están desactivadas o aún no están disponibles"
        for (kind in FilterCategory.entries) {
            assertEquals("$kind missing", partial, shown(setOf(kind), StrictPrivateDns.NO))
        }
        for (missing in listOf(emptySet(), setOf(FilterCategory.MALWARE), FilterCategory.entries.toSet())) {
            val unknown = shown(missing, StrictPrivateDns.UNKNOWN)
            assertEquals("$missing", "No se pudo leer el estado de la protección.", unknown)
        }
    }

    /** Private DNS that could not be read may be strict: the notice then never says that the filter is on. */
    @Test
    fun `private DNS not known is said while filtering, and changes no other state`() {
        fun shown(
            state: FilterState,
            bypass: StrictPrivateDns,
        ) = notifications
            .status(state, bypass)
            .extras
            .getCharSequence(Notification.EXTRA_TEXT)
            .toString()

        val active = FilterState.Active(emptySet())
        assertEquals(context.getString(R.string.state_failed), shown(active, StrictPrivateDns.UNKNOWN))
        assertEquals(context.getString(R.string.filter_private_dns), shown(active, StrictPrivateDns.YES))
        val others = listOf(FilterState.Starting, FilterState.Paused(Long.MAX_VALUE), FilterState.Retrying)
        for (state in others) {
            assertEquals(shown(state, StrictPrivateDns.NO), shown(state, StrictPrivateDns.UNKNOWN))
        }
    }

    /** From the phone's setting to the words: one that Android refuses to give never ends in «Filtro DNS activo». */
    @Test
    @Config(qualifiers = "es")
    fun `a private DNS setting that cannot be read is never said to be active`() {
        fun said(mode: () -> String?): String {
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            shadowOf(connectivity).setLinkProperties(connectivity.activeNetwork, LinkProperties())
            val monitor = PrivateDnsMonitor(connectivity, server = PrivateDnsServer(connectivity, mode))
            monitor.start()
            val bypass = monitor.network.value.privateDnsStrict
            monitor.stop()
            return notifications.status(FilterState.Active(emptySet()), bypass).text()
        }
        assertTrue(said { "off" }.contains("Filtro DNS activo"))
        val refused = said { throw SecurityException("refused") }
        assertTrue(refused, refused.contains("No se pudo leer el estado de la protección."))
        assertFalse(refused, refused.contains("Filtro DNS activo"))
    }

    /** Plan 5b §5.4, §5.7: while the filter hosts the file watch, its one ongoing notification says so. */
    @Test
    fun status_says_the_filter_watches_files_when_it_hosts_the_watch() {
        val suffix = context.getString(io.github.egt17baa.egtkorin.R.string.watch_filter_notification_suffix)
        val active = FilterState.Active(emptySet())
        assertFalse(notifications.status(active, StrictPrivateDns.NO).text().contains(suffix))
        for (bypass in StrictPrivateDns.entries) {
            assertTrue(notifications.status(active, bypass, watching = true).text().contains(suffix))
        }
        notifications.postStatus(active, StrictPrivateDns.NO, watching = true)
        assertTrue(posted().single().text().contains(suffix))
    }

    @Test
    fun status_tap_reuses_the_open_activity() {
        val tap = shadowOf(notifications.status(FilterState.Active(emptySet()), StrictPrivateDns.NO).contentIntent)

        val intent = tap.savedIntent
        assertEquals(ComponentName(context, MainActivity::class.java), intent.component)
        val reuse = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        assertEquals(reuse, intent.flags and reuse)
        assertNull(intent.action)
        assertTrue(tap.isActivity)
        assertEquals(0, tap.requestCode)
        assertEquals(PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT, tap.flags)
    }

    /**
     * Review andc I2: the cap comes from what this process posted, not from the system's active list, which may lag
     * behind a notify or a cancel, or be unreadable. With a list that never shows anything (or throws), a flood of
     * 300 domains still leaves at most [FilterNotifications.MAX_LIVE_DANGER] live alerts and the newest among them.
     */
    @Test
    fun `the cap holds when the active list lags or cannot be read`() {
        val readers = listOf<() -> List<Int>>({ emptyList() }, { throw SecurityException("unreadable") })
        readers.forEachIndexed { round, reader ->
            manager.cancelAll()
            val lagging = FilterNotifications(context, DangerLedger(now = { 0L }), activeDangerIds = reader)
            repeat(300) { i -> lagging.danger("r$round-d$i.example", FilterCategory.PHISHING, null) }

            val singles = dangerChildren()
            val cap = FilterNotifications.MAX_LIVE_DANGER
            assertTrue("round $round: ${singles.size} live alerts", singles.size <= cap)
            assertTrue(singles.any { it.text().contains("r$round-d299.example") })
        }
    }

    /**
     * Review andc I2: however many distinct domains are blocked at once, at most [DangerLedger.MAX_HEADS_UP] alerts
     * sound in one [DangerLedger.HEADS_UP_WINDOW_MS]; the rest join the group silently. A later window sounds again.
     */
    @Test
    fun `few danger alerts sound in a burst even when the active list lags`() {
        var t = 0L
        val lagging = FilterNotifications(context, DangerLedger(now = { t }), activeDangerIds = { emptyList() })
        repeat(FilterNotifications.MAX_LIVE_DANGER) { i ->
            lagging.danger("d$i.example", FilterCategory.PHISHING, null)
        }

        val sounding = dangerChildren().filter { it.groupAlertBehavior != Notification.GROUP_ALERT_SUMMARY }
        assertEquals(DangerLedger.MAX_HEADS_UP, sounding.size)

        t += DangerLedger.HEADS_UP_WINDOW_MS
        lagging.danger("later.example", FilterCategory.PHISHING, null)
        val later = dangerChildren().single { it.text().contains("later.example") }
        assertEquals(Notification.GROUP_ALERT_ALL, later.groupAlertBehavior)
    }

    private fun dangerChildren(): List<Notification> =
        manager.activeNotifications
            .map { it.notification }
            .filter { it.group == FilterNotifications.GROUP_DANGER }
            .filter { it.flags and Notification.FLAG_GROUP_SUMMARY == 0 }

    /**
     * Engine review I5: an exception covers ads and trackers only, so a phishing or malware alert offers no
     * «Permitir este dominio»; it says plainly that the domain cannot be allowed from here.
     */
    @Test
    fun `a danger alert offers no allow action and says it cannot be allowed from here`() {
        for (category in listOf(FilterCategory.PHISHING, FilterCategory.MALWARE)) {
            manager.cancelAll()
            notifications.danger("evil.example", category, null)

            val alert = dangerChildren().single()
            assertTrue(alert.actions == null || alert.actions.isEmpty())
            assertTrue(alert.text(), alert.text().contains("can't be allowed from here"))
        }
    }

    /**
     * Re-review andc N2: the ledger outlives the process. After a restart whose first posts cannot read the active
     * list, the earlier process's live alerts still count: the cap stays at [FilterNotifications.MAX_LIVE_DANGER].
     */
    @Test
    fun `the cap holds across a restart with an unreadable active list`() {
        val disk =
            object : LedgerStore {
                var ids = emptyList<Int>()

                override fun load(): List<Int> = ids

                override fun save(ids: List<Int>) {
                    this.ids = ids
                }
            }
        val unreadable: () -> List<Int> = { throw SecurityException("unreadable") }
        val before = FilterNotifications(context, DangerLedger(now = { 0L }, store = disk), unreadable)
        repeat(FilterNotifications.MAX_LIVE_DANGER) { i -> before.danger("a$i.example", FilterCategory.PHISHING, null) }

        val after = FilterNotifications(context, DangerLedger(now = { 0L }, store = disk), unreadable)
        repeat(FilterNotifications.MAX_LIVE_DANGER) { i -> after.danger("b$i.example", FilterCategory.PHISHING, null) }

        val live = dangerChildren()
        assertTrue("${live.size} live alerts", live.size <= FilterNotifications.MAX_LIVE_DANGER)
        assertTrue(live.any { it.text().contains("b4.example") })
    }

    /**
     * Re-review andc N3: an old danger alert's «Permitir» replaces that alert with one that says the domain cannot be
     * allowed from here, with no action: it is never dismissed silently, as if the domain had been allowed.
     */
    @Test
    fun `an old allow action leaves an alert that says it cannot be allowed`() {
        notifications.notAllowable(0x1234, "evil\u202E.example")

        val alert = shadowOf(manager).getNotification(0x1234)
        assertNotNull(alert)
        assertTrue(alert.text(), alert.text().contains("can't be allowed from here"))
        assertTrue(alert.text(), alert.text().contains("evil.example"))
        assertTrue(alert.actions == null || alert.actions.isEmpty())
        assertEquals(Notification.VISIBILITY_PRIVATE, alert.visibility)
    }

    /**
     * Plan 5c Task FP-5a (counsel's round 3, §5.1): the block notice says where to report a mistake, after the line
     * that names the list. Text only: the app sends nothing.
     */
    @Test
    fun `block notice shows report address`() {
        for (category in listOf(FilterCategory.PHISHING, FilterCategory.MALWARE)) {
            manager.cancelAll()
            notifications.danger("evil.example", category, null)

            val text = dangerChildren().single().text()
            val where = context.getString(R.string.fp_report_where)
            assertTrue(text, text.contains(where))
            assertTrue(text, where.contains("github.com/Egt17baa/EgtKorin/issues"))
            assertTrue(text, text.indexOf("evil.example") < text.indexOf(where))
        }
        notifications.notAllowable(0x1234, "evil.example")
        val old = shadowOf(manager).getNotification(0x1234).text()
        assertTrue(old, old.contains(context.getString(R.string.fp_report_where)))
    }

    /**
     * Counsel's text of 2026-12-20 (docs/legal/dictamenes/2026-12-20-fp-report-where-no-permitibles.md): a phishing or
     * malware alert, which cannot allow its domain, never says it can, in either language.
     */
    @Test
    fun `no danger alert says the domain can be allowed`() {
        for (qualifiers in listOf("en", "es")) {
            RuntimeEnvironment.setQualifiers(qualifiers)
            val localized = FilterNotifications(context, DangerLedger(), activeDangerIds = null)
            for (category in listOf(FilterCategory.PHISHING, FilterCategory.MALWARE)) {
                manager.cancelAll()
                localized.danger("evil.example", category, "Browser")
                val text = dangerChildren().single().text()
                assertFalse(text, text.contains("Puedes permitir") || text.contains("You can allow"))
            }
            localized.notAllowable(0x1234, "old.example")
            val old = shadowOf(manager).getNotification(0x1234).text()
            assertFalse(old, old.contains("Puedes permitir") || old.contains("You can allow"))
        }
    }

    /** The address is plain text: no link in the notice, and tapping it opens the app, never the blocked name. */
    @Test
    fun `report address is not a link to the blocked name`() {
        notifications.danger("evil.example", FilterCategory.PHISHING, null)

        val alert = dangerChildren().single()
        for (key in listOf(Notification.EXTRA_TEXT, Notification.EXTRA_BIG_TEXT)) {
            val text = alert.extras.getCharSequence(key)
            assertNotNull(key, text)
            if (text is Spanned) assertEquals(0, text.getSpans(0, text.length, URLSpan::class.java).size)
        }
        assertTrue(alert.actions == null || alert.actions.isEmpty())
        val tap = shadowOf(alert.contentIntent).savedIntent
        assertFalse(tap.action == Intent.ACTION_VIEW)
        assertNull(tap.data)
    }

    /** What a reboot said of a filter that did not come back is over once it filters, or waits in its pause. */
    @Test
    fun `the notice that the filter does not run goes once it does`() {
        for ((state, over) in listOf(
            FilterState.Starting to false,
            FilterState.Retrying to false,
            FilterState.Fallback to false,
            FilterState.Paused(1) to true,
            FilterState.Active(emptySet()) to true,
        )) {
            notifications.notRunning(R.string.filter_not_running_refused)
            notifications.postStatus(state, StrictPrivateDns.NO)
            val refused = context.getString(R.string.filter_not_running_refused)
            assertEquals("$state", over, posted().none { refused in it.text() })
        }
    }

    private companion object {
        const val PHISHING_FILE = "phishing-fedcba9876543210.kfl"
        const val GENERATED_AT = 1_797_984_000L
        const val HEX = 64

        /** The alert's last line: why it cannot be allowed from here, then counsel's text of 2026-12-20 (English). */
        const val NOT_ALLOWABLE_THEN_REPORT_WHERE =
            "It can't be allowed from here: it matches a phishing or malware list. Think this is a mistake? If you " +
                "open a report at github.com/Egt17baa/EgtKorin/issues, an automatic reply will tell you what the " +
                "published lists show and, when possible, which sources it comes from and where to ask for a " +
                "correction."
    }
}
