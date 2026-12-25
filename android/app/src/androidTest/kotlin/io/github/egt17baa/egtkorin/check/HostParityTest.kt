// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.os.Build
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.filter.E2e
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * The host the engine reads in a link against the one Chromium opens: `new URL(x).hostname` in a `WebView` of this test
 * APK (the app has none), with no network, for each web link of `host_corpus.tsv` and [HostCorpus.MUTATIONS] mutations
 * of them from a fixed seed ([HostCorpus]). A difference is told with the link, the two hosts and the version; it is
 * not fixed in place. Every link where Chromium opens a host that no card shows is in a class of that kind
 * ([HostParity.notShown]) or is a difference, and the app must never say that one is clean, nor of any link that
 * Chromium opens that there are no links ([assertNeverClean]; the exceptions, by exact link, are in [AppAnswer]). The
 * corpus has only names under `.example` and `.test`, so a link may be logged: it is one of them, or a random mutation
 * of one.
 */
@RunWith(AndroidJUnit4::class)
class HostParityTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    @Test
    fun engine_host_equals_chromium_url_parser() {
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        val corpus = argument("e2eHostCorpus", "host_corpus.tsv on the device")
        val rows = HostCorpus.parse(shellBytes("cat $corpus").toString(Charsets.UTF_8))
        val bases = rows.map { it.link }.filter(HostCorpus::isWeb)
        assertTrue("the corpus has web links: ${bases.size} of ${rows.size}", bases.size >= MIN_BASES)
        val links = bases + HostCorpus.mutations(bases, HostCorpus.MUTATIONS, HostCorpus.SEED)
        E2e.log("HostParityTest seed=${HostCorpus.SEED} corpus=${bases.size} mutations=${HostCorpus.MUTATIONS}")

        val chromium = chromiumHosts(links)
        assertEquals("an answer for each link", links.size, chromium.size)
        val version = WebView.getCurrentWebViewPackage()?.versionName
        // Every class, with its zero too.
        val counts = HostParity.entries.associateWithTo(sortedMapOf()) { 0 }
        val different = mutableListOf<String>()
        val hidden = mutableListOf<String>()
        val opened = mutableListOf<Opened>()
        val check = KorinNative.nativeCheckOpen(CheckConfig.of(null, emptyList(), emptyList(), null, null, 0).json)
        try {
            links.zip(chromium).forEach { (link, theirs) ->
                val report = JSONObject(KorinNative.nativeCheckText(check, link, CHECK_BUDGET_MS))
                val items = report.getJSONArray("items")
                val first = items.optJSONObject(0)
                val ours = first?.textOrNull("host")
                val issues = first?.getJSONArray("issues")?.let { all -> List(all.length(), all::getString) }.orEmpty()
                val count = items.length() + report.getInt("more")
                val hosts = List(items.length(), items::getJSONObject).mapNotNull { it.textOrNull("host") }
                val parity = HostParity.of(link, count, first?.textOrNull("text"), ours, hosts, issues, theirs)
                counts.merge(parity, 1, Int::plus)
                if (theirs != null) opened += Opened(link, parity, theirs)
                if (parity == HostParity.HOST_NOT_SHOWN) hidden += "${JSONObject.quote(link)}: Chromium $theirs"
                if (parity == HostParity.DIFFERENT) different += "${JSONObject.quote(link)}: $ours, Chromium $theirs"
            }
        } finally {
            KorinNative.nativeCheckClose(check)
        }
        E2e.log("HostParityTest counts=$counts webview=$version")
        different.forEach { E2e.log("HostParityTest different $it") }
        hidden.forEach { E2e.log("HostParityTest host_not_shown $it") }
        assertTrue("too few compared: $counts", counts.getOrDefault(HostParity.SAME, 0) >= MIN_COMPARED)
        // Both are looked at before either fails: a clean one is the worse news.
        assertNeverClean(opened + openedWithOtherBrackets())
        assertEquals("differences: to the director, with these links: $different", 0, different.size)
        E2e.log(
            "HostParityTest passed engine_host_equals_chromium_url_parser: $counts webview=$version " +
                "(API ${Build.VERSION.SDK_INT})",
        )
    }

    /** Those of [AppAnswer.BRACKET_LINKS] that this Chromium opens, all of an IPv6; its host, or none, is logged. */
    private fun openedWithOtherBrackets(): List<Opened> {
        val links = AppAnswer.BRACKET_LINKS
        val hosts = chromiumHosts(links)
        assertEquals("an answer for each link", links.size, hosts.size)
        return links.zip(hosts).mapNotNull { (link, host) ->
            E2e.log("HostParityTest other_brackets ${JSONObject.quote(link)}: Chromium ${host ?: "opens nothing"}")
            host?.let { Opened(link, HostParity.NO_HOST_READ, it) }
        }
    }

    /** A [link] that Chromium opens at [host], and its class. */
    private class Opened(
        val link: String,
        val parity: HostParity,
        val host: String,
    )

    /**
     * With current lists, where a link can be «Sin coincidencias» (the control says so), neither the result of any of
     * [links] whose host no card shows nor a card of it is, and the result of none of [links] is that there are no
     * links to check ([AppAnswer], with its two exceptions, both counted and named in the log). In
     * [HostParity.HOST_NOT_SHOWN] the cards are of other hosts, each true of its own, so there only the result counts,
     * and those with such a card are named in the log with its host. And where its class names an issue
     * ([HostParity.said]), the link is a card with no host that says it. The report of [AppAnswer.IPV6_LINK], if this
     * Chromium opens it, is not complete.
     */
    private fun assertNeverClean(links: List<Opened>) {
        val graph = (instrumentation.targetContext.applicationContext as EgtKorinApplication).graph
        val lists = E2eCheckLists(graph)
        val told = AppAnswer.entries.associateWith { mutableListOf<String>() }
        val notSaid = mutableListOf<String>()
        val nothingFound = mutableListOf<String>()
        val ipv6Complete = mutableListOf<Boolean>()
        lists.install()
        try {
            val control = outcomeOf(graph, CLEAN)
            assertEquals("the control", listOf(CheckHeading.NO_MATCH), control.links.map(control::headingOf))
            for (opened in links) {
                val (link, parity) = opened.link to opened.parity
                val outcome = outcomeOf(graph, link)
                val cards = outcome.links.map { AppAnswer.Card(it.hostAscii, outcome.headingOf(it)) }
                val cleanHosts = cards.filter { it.heading == CheckHeading.NO_MATCH }.map { it.host }
                val named = "$parity ${JSONObject.quote(link)}: Chromium ${opened.host}, clean cards $cleanHosts"
                told.getValue(AppAnswer.of(link, parity, opened.host, outcome.heading(), cards)) += named
                if (outcome.heading() == CheckHeading.NOTHING_FOUND) nothingFound += named
                if (link == AppAnswer.IPV6_LINK) ipv6Complete += outcome.complete
                val own = outcome.links.filter { it.text == link }
                val said = own.size == 1 && own.all { it.hostAscii == null && parity.said in it.issues }
                val noLevel = outcome.links.none { it.level == CheckLevel.NO_MATCH }
                if (parity.said != null && !(said && noLevel)) notSaid += named
            }
        } finally {
            lists.restore()
        }
        val clean = told.getValue(AppAnswer.CLEAN)
        val spaced = told.getValue(AppAnswer.SPACE_IN_THE_NAME)
        E2e.log(
            "HostParityTest not_shown=${links.count { it.parity.notShown }} opened=${links.size} clean=${clean.size} " +
                "space_in_the_name=${spaced.size} no_links=${nothingFound.size} " +
                "only_a_dot=${told.getValue(AppAnswer.ONLY_A_DOT).size} ipv6_complete=$ipv6Complete",
        )
        clean.forEach { E2e.log("HostParityTest clean $it") }
        spaced.forEach { E2e.log("HostParityTest space_in_the_name $it") }
        told.getValue(AppAnswer.OTHER_HOST_CLEAN).forEach { E2e.log("HostParityTest other_host_clean $it") }
        nothingFound.forEach { E2e.log("HostParityTest no_links $it") }
        assertEquals("clean, and a browser opens it", emptyList<String>(), clean)
        assertEquals("read, or not said that it was not", emptyList<String>(), notSaid)
        assertTrue("an address that Chromium opens was not read, and the report is complete", true !in ipv6Complete)
    }

    private fun outcomeOf(
        graph: AppGraph,
        text: String,
    ): CheckOutcome {
        val result = runBlocking { graph.linkChecker.checkText(text) }
        assertTrue("no result for ${JSONObject.quote(text)}: $result", result is CheckResult.Done)
        return (result as CheckResult.Done).outcome
    }

    /** Chromium's host of each of [links], or null where `new URL` throws or gives an empty one. */
    private fun chromiumHosts(links: List<String>): List<String?> {
        val ready = CompletableFuture<Unit>()
        lateinit var view: WebView
        onMain {
            view = WebView(instrumentation.targetContext)
            @Suppress("SetJavaScriptEnabled") // Only this test's own script, on an empty page and with no network.
            view.settings.javaScriptEnabled = true
            view.settings.blockNetworkLoads = true
            view.webViewClient =
                object : WebViewClient() {
                    override fun onPageFinished(
                        page: WebView,
                        url: String?,
                    ) {
                        ready.complete(Unit)
                    }
                }
            view.loadDataWithBaseURL(null, "<html></html>", "text/html", "utf-8", null)
        }
        try {
            ready.get(WAIT_S, TimeUnit.SECONDS)
            return links.chunked(BATCH).flatMap { batch -> evaluated(view, batch) }
        } finally {
            onMain { view.destroy() }
        }
    }

    private fun evaluated(
        view: WebView,
        batch: List<String>,
    ): List<String?> {
        val answer = CompletableFuture<String>()
        val script =
            "JSON.stringify(${JSONArray(batch)}.map(x => " +
                "{ try { return new URL(x).hostname } catch (e) { return null } }))"
        onMain { view.evaluateJavascript(script) { answer.complete(it) } }
        val hosts = JSONArray(JSONTokener(answer.get(WAIT_S, TimeUnit.SECONDS)).nextValue() as String)
        return List(hosts.length()) { i ->
            if (hosts.isNull(i)) null else hosts.getString(i).takeIf(String::isNotEmpty)
        }
    }

    private fun onMain(block: () -> Unit) = instrumentation.runOnMainSync(block)

    private fun JSONObject.textOrNull(key: String): String? = if (isNull(key)) null else getString(key)

    private companion object {
        /** In no list. */
        const val CLEAN = "https://sitio-cualquiera.test/pagina"
        const val MIN_BASES = 40

        /** 857 of 2 056 with this seed when it was written (the rest are not one link, or no DNS name). */
        const val MIN_COMPARED = 600
        const val BATCH = 200
        const val WAIT_S = 60L
    }
}
