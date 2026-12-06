// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URISyntaxException
import java.net.URL

/** The body is longer than allowed: the download is aborted without reading the rest. */
class TooLargeException(
    message: String,
) : IOException(message)

/** A redirect pointed outside the closed list of hosts: it is never followed. */
class ForeignRedirectException(
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

/** Downloads files of the `lists-current` release. */
fun interface ListsDownloader {
    /**
     * Writes the release file [name] to [out], at most [maxBytes] bytes. Throws [TooLargeException] as
     * soon as the server announces or sends more (never reading past `maxBytes + 1`), and
     * [IOException] on any other failure. Blocking: call it off the main thread.
     */
    fun download(
        name: String,
        maxBytes: Long,
        out: OutputStream,
    )
}

/** Where [HttpsListsDownloader] may go. Production uses [UrlPolicy.RELEASE] only. */
internal class UrlPolicy(
    val base: String,
    private val redirectHosts: Set<String>,
    private val scheme: String = "https",
    private val ports: Set<Int> = setOf(-1, HTTPS_PORT),
) {
    /** True if a redirect may be followed to [uri]. */
    fun allowsRedirect(uri: URI): Boolean =
        uri.scheme.equals(scheme, ignoreCase = true) &&
            uri.rawUserInfo == null &&
            uri.host?.lowercase() in redirectHosts &&
            uri.port in ports

    companion object {
        private const val HTTPS_PORT = 443

        /** The release named by spec §6.2 and the hosts GitHub serves its assets from (closed list). */
        val RELEASE =
            UrlPolicy(
                base = "https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/",
                redirectHosts = setOf("objects.githubusercontent.com", "release-assets.githubusercontent.com"),
            )
    }
}

/**
 * [ListsDownloader] over the platform HTTP client (no new dependency, spec §6.2): HTTPS only, the fixed
 * release URL, redirects followed by hand and only to the hosts of [UrlPolicy.RELEASE], no caches,
 * no compression, 15 s to connect and 60 s per read.
 */
class HttpsListsDownloader internal constructor(
    private val policy: UrlPolicy,
) : ListsDownloader {
    constructor() : this(UrlPolicy.RELEASE)

    override fun download(
        name: String,
        maxBytes: Long,
        out: OutputStream,
    ) {
        require(SAFE_NAME.matches(name)) { "invalid release file name" }
        var url = URI(policy.base + name).toURL()
        var redirects = 0
        while (true) {
            url = fetch(url, name, maxBytes, out) ?: return
            redirects++
            if (redirects > MAX_REDIRECTS) fail("too many redirects for $name")
        }
    }

    /** Writes the body of [url] to [out] and returns null, or returns the (allowed) redirect target. */
    private fun fetch(
        url: URL,
        name: String,
        maxBytes: Long,
        out: OutputStream,
    ): URL? {
        val connection = open(url)
        try {
            val code = connection.responseCode
            if (code in REDIRECTS) return redirectTarget(url, connection.getHeaderField("Location"))
            if (code != HttpURLConnection.HTTP_OK) fail("HTTP $code for $name")
            if (connection.getHeaderFieldLong("Content-Length", -1) > maxBytes) tooLarge(name, maxBytes)
            connection.inputStream.use { copyBounded(it, out, maxBytes, name) }
            return null
        } finally {
            connection.disconnect()
        }
    }

    private fun open(url: URL): HttpURLConnection {
        val connection = url.openConnection() as HttpURLConnection
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.setRequestProperty("Accept-Encoding", "identity")
        connection.setRequestProperty("User-Agent", USER_AGENT)
        return connection
    }

    private fun redirectTarget(
        from: URL,
        location: String?,
    ): URL {
        if (location.isNullOrEmpty()) fail("redirect without Location")
        val target =
            try {
                from.toURI().resolve(location)
            } catch (e: URISyntaxException) {
                throw ForeignRedirectException("malformed redirect", e)
            } catch (e: IllegalArgumentException) {
                throw ForeignRedirectException("malformed redirect", e)
            }
        return if (policy.allowsRedirect(target)) target.toURL() else refuse(target)
    }

    private fun refuse(target: URI): Nothing = throw ForeignRedirectException("redirect to ${target.host} refused")

    private companion object {
        const val CONNECT_TIMEOUT_MS = 15_000
        const val READ_TIMEOUT_MS = 60_000
        const val MAX_REDIRECTS = 5
        const val USER_AGENT = "EgtKorin"
        const val BUFFER_BYTES = 64 * 1024
        val REDIRECTS = setOf(301, 302, 303, 307, 308)
        val SAFE_NAME = Regex("^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$")

        fun fail(message: String): Nothing = throw IOException(message)

        fun tooLarge(
            name: String,
            maxBytes: Long,
        ): Nothing = throw TooLargeException("$name: larger than $maxBytes bytes")

        fun copyBounded(
            input: InputStream,
            out: OutputStream,
            maxBytes: Long,
            name: String,
        ) {
            val buffer = ByteArray(BUFFER_BYTES)
            var total = 0L
            while (true) {
                // Never ask for more than one byte beyond the limit.
                val want = minOf(buffer.size.toLong(), maxBytes + 1 - total).toInt()
                val n = input.read(buffer, 0, want)
                if (n < 0) return
                total += n
                if (total > maxBytes) tooLarge(name, maxBytes)
                out.write(buffer, 0, n)
            }
        }
    }
}
