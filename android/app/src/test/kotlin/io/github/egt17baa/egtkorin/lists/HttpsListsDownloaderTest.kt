// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI

class HttpsListsDownloaderTest {
    private val server = FakeReleaseServer()

    @After
    fun tearDown() = server.close()

    @Test
    fun release_policy_is_the_fixed_https_url_and_the_closed_list_of_hosts() {
        val policy = UrlPolicy.RELEASE
        assertEquals("https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/", policy.base)
        assertTrue(policy.allowsRedirect(URI("https://objects.githubusercontent.com/x?sig=1")))
        assertTrue(policy.allowsRedirect(URI("https://release-assets.githubusercontent.com/x")))
        assertTrue(policy.allowsRedirect(URI("https://Release-Assets.githubusercontent.com:443/x")))
        val refused =
            listOf(
                "http://release-assets.githubusercontent.com/x",
                "https://release-assets.githubusercontent.com:8443/x",
                "https://user@release-assets.githubusercontent.com/x",
                "https://evil.example/x",
                "https://release-assets.githubusercontent.com.evil.example/x",
                "https://github.com/other/repo/releases/download/x",
                "ftp://objects.githubusercontent.com/x",
            )
        for (u in refused) assertFalse(u, policy.allowsRedirect(URI(u)))
    }

    @Test
    fun downloads_a_file_within_its_limit() {
        server.files = mapOf("a.kfl" to "hello".toByteArray())
        val out = ByteArrayOutputStream()
        server.downloader().download("a.kfl", 5, out)
        assertArrayEquals("hello".toByteArray(), out.toByteArray())
    }

    @Test
    fun one_byte_over_the_limit_is_too_large() {
        server.files = mapOf("a.kfl" to "hello!".toByteArray())
        assertThrows(TooLargeException::class.java) {
            server.downloader().download("a.kfl", 5, ByteArrayOutputStream())
        }
    }

    @Test
    fun http_errors_and_redirect_loops_are_io_errors() {
        assertThrows(IOException::class.java) { server.downloader().download("missing", 5, ByteArrayOutputStream()) }
        server.on("/lists-current/loop") { exchange ->
            exchange.responseHeaders.add("Location", "/lists-current/loop")
            exchange.sendResponseHeaders(302, -1)
        }
        assertThrows(IOException::class.java) { server.downloader().download("loop", 5, ByteArrayOutputStream()) }
    }

    @Test
    fun redirect_to_another_port_is_refused_without_contacting_it() {
        server.on("/lists-current/a.kfl") { exchange ->
            exchange.responseHeaders.add("Location", "http://127.0.0.1:1/a.kfl")
            exchange.sendResponseHeaders(301, -1)
        }
        assertThrows(ForeignRedirectException::class.java) {
            server.downloader().download("a.kfl", 5, ByteArrayOutputStream())
        }
    }

    @Test
    fun a_server_that_drips_slowly_hits_the_per_file_deadline() {
        server.on("/lists-current/slow.kfl") { exchange ->
            exchange.sendResponseHeaders(200, 0) // chunked: no length announced
            repeat(DRIP_BYTES) {
                exchange.responseBody.write('x'.code)
                exchange.responseBody.flush()
                Thread.sleep(DRIP_PAUSE_MS) // well inside the 60 s read timeout, so only the deadline stops it
            }
        }
        val started = System.nanoTime()
        val e =
            assertThrows(IOException::class.java) {
                server.downloader(deadlineMs = 300).download("slow.kfl", 1000, ByteArrayOutputStream())
            }
        assertFalse(e is TooLargeException)
        assertTrue((System.nanoTime() - started) / 1_000_000 < DRIP_BYTES * DRIP_PAUSE_MS)
    }

    @Test
    fun names_with_paths_are_refused() {
        for (name in listOf("../x", "a/b", ".hidden", "")) {
            assertThrows(name, IllegalArgumentException::class.java) {
                server.downloader().download(name, 5, ByteArrayOutputStream())
            }
        }
        assertTrue(server.requests.isEmpty())
    }

    private companion object {
        const val DRIP_BYTES = 40
        const val DRIP_PAUSE_MS = 50L
    }
}
