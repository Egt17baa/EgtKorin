// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.os.Build
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.filter.E2e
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
 * The host the engine reads in a link against the one Chromium opens (Plan 5c Task 24 Step 3; director §63.5.2, R-129):
 * `new URL(x).hostname` in a `WebView` of this test APK (the app has none), with no network, for each web link of
 * `host_corpus.tsv` and [MUTATIONS] mutations of them from a fixed seed ([HostCorpus]). A difference is Important and
 * goes to the director with the link, the two hosts and the version; it is not fixed in place. The corpus has only
 * names under `.example` and `.test`, so a link may be logged: it is one of them, or a random mutation of one.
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
        val links = bases + HostCorpus.mutations(bases, MUTATIONS, SEED)
        E2e.log("HostParityTest seed=$SEED corpus=${bases.size} mutations=$MUTATIONS")

        val chromium = chromiumHosts(links)
        assertEquals("an answer for each link", links.size, chromium.size)
        val counts = sortedMapOf<HostParity, Int>()
        val different = mutableListOf<String>()
        val check = KorinNative.nativeCheckOpen(CheckConfig.of(null, emptyList(), emptyList(), null, null, 0).json)
        try {
            links.zip(chromium).forEach { (link, theirs) ->
                val report = JSONObject(KorinNative.nativeCheckText(check, link, CHECK_BUDGET_MS))
                val items = report.getJSONArray("items")
                val first = items.optJSONObject(0)
                val ours = first?.textOrNull("host")
                val issues = first?.getJSONArray("issues")?.let { all -> List(all.length(), all::getString) }.orEmpty()
                val count = items.length() + report.getInt("more")
                val parity = HostParity.of(link, count, first?.textOrNull("text"), ours, issues, theirs)
                counts.merge(parity, 1, Int::plus)
                if (parity == HostParity.DIFFERENT) different += "${JSONObject.quote(link)}: $ours, Chromium $theirs"
            }
        } finally {
            KorinNative.nativeCheckClose(check)
        }
        E2e.log("HostParityTest counts=$counts webview=${WebView.getCurrentWebViewPackage()?.versionName}")
        different.forEach { E2e.log("HostParityTest different $it") }
        assertTrue("too few compared: $counts", counts.getOrDefault(HostParity.SAME, 0) >= MIN_COMPARED)
        assertEquals("differences: to the director, with these links: $different", 0, different.size)
        E2e.log(
            "HostParityTest passed engine_host_equals_chromium_url_parser: $counts (API ${Build.VERSION.SDK_INT})",
        )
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
        const val SEED = 20_261_219L
        const val MUTATIONS = 2_000
        const val MIN_BASES = 40

        /** 857 of 2 056 with this seed when it was written (the rest are not one link, or no DNS name). */
        const val MIN_COMPARED = 600
        const val BATCH = 200
        const val WAIT_S = 60L
    }
}
