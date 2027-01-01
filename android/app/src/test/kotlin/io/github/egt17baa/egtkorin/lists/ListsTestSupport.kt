// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.core.NoFilterNative
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException
import java.time.Instant
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger

private const val CONTEXT = "EgtKorin manifest v1\u0000"

internal fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

/** A list file with fabricated content (never real list data); its name follows the publisher's rule. */
internal class TestList(
    val kind: String,
    val bytes: ByteArray,
) {
    val sha256 = sha256Hex(bytes)
    val file = ListFileNames.expected(kind, sha256)
}

internal fun testList(
    kind: String,
    text: String,
): TestList = TestList(kind, "${magicOf(kind)} ".toByteArray() + text.toByteArray())

/** The magic a list of [kind] starts with: `KHS1` for both of hashes, `KPS1` for the public suffixes, else `KFL2`. */
internal fun magicOf(kind: String): String =
    when (kind) {
        "hashes", STALKERWARE_KIND -> "KHS1"
        "psl" -> "KPS1"
        else -> "KFL2"
    }

/** The list kinds the engine knows (docs/formats.md, «Manifiesto firmado»); any other is ignored whole. */
internal val ENGINE_KINDS =
    setOf("ads", "trackers", "phishing", "malware", "hashes", "shorteners", "hosting", "psl", STALKERWARE_KIND)

/** Signs manifests with a throwaway Ed25519 key (JDK), in the exact format the engine verifies. */
internal class TestSigner {
    val keys: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    fun sign(manifest: ByteArray): ByteArray =
        Signature.getInstance("Ed25519").run {
            initSign(keys.private)
            update(CONTEXT.toByteArray(Charsets.US_ASCII))
            update(manifest)
            sign()
        }
}

/** A published release: `manifest.json`, `manifest.sig` and the lists, as the server serves them. */
@Suppress("LongParameterList") // One per part of a manifest that a test may change.
internal class TestRelease(
    val generatedAt: String,
    val lists: List<TestList>,
    signer: TestSigner,
    sizeOverride: Map<String, Long> = emptyMap(),
    /** Raw JSON objects appended to `lists` as they are (entries of a kind this version does not know). */
    extraEntries: List<String> = emptyList(),
    /** The kinds the channel withheld (FP-3, FP-7): written as `withheld` only when not empty, as `korin` does. */
    withheld: List<String> = emptyList(),
    /** The kinds of [lists] that came out incomplete: written only when not empty, as `korin` does. */
    incomplete: List<String> = emptyList(),
    /** The kinds of [lists] of an earlier publication, with its date: written only when not empty, as `korin` does. */
    carried: Map<String, String> = emptyMap(),
) {
    val manifest: ByteArray =
        buildString {
            append("""{"format":1,"generated_at":"$generatedAt","lists":[""")
            lists.forEachIndexed { i, l ->
                if (i > 0) append(',')
                append("""{"id":"${l.kind}","kind":"${l.kind}","file":"${l.file}","sha256":"${l.sha256}",""")
                append(""""size":${sizeOverride[l.file] ?: l.bytes.size},""")
                append(""""sources":[{"name":"Test","url":"https://example.org/x","license":"MIT"}]}""")
            }
            extraEntries.forEach { append(',').append(it) }
            append("]")
            if (withheld.isNotEmpty()) {
                append(",\"withheld\":").append(withheld.joinToString(",", "[", "]") { "\"$it\"" })
            }
            if (incomplete.isNotEmpty()) {
                append(",\"incomplete\":").append(incomplete.joinToString(",", "[", "]") { "\"$it\"" })
            }
            if (carried.isNotEmpty()) {
                val entries = carried.map { (kind, at) -> """{"kind":"$kind","generated_at":"$at"}""" }
                append(",\"carried\":").append(entries.joinToString(",", "[", "]"))
            }
            append("}")
        }.toByteArray()
    var sig: ByteArray = signer.sign(manifest)

    val generatedAtUnix: Long get() = Instant.parse(generatedAt).epochSecond

    fun files(): Map<String, ByteArray> =
        mapOf(ListFileNames.MANIFEST to manifest, ListFileNames.SIGNATURE to sig) +
            lists.associate { it.file to it.bytes }
}

/**
 * [io.github.egt17baa.egtkorin.core.KorinNativeApi] double with the engine's semantics: Ed25519 over the
 * context prefix and the manifest bytes (with [signer]'s key standing in for the app's keys, which must
 * be the ones passed), the same info JSON, exact size and SHA-256, and a list that "loads" only if it
 * starts with its format's magic (`KFL2`, or `KHS1` for hashes).
 */
internal open class FakeEngine(
    private val signer: TestSigner,
    private val expectedKeys: List<String> = ListsKeys.PUBLIC_KEYS_HEX,
) : NoFilterNative() {
    val validated: MutableList<String> = Collections.synchronizedList(mutableListOf())

    /** Every load, as (kind, path), in order: what [validated] records, with the kind it was loaded as. */
    val loads: MutableList<Pair<String, String>> = Collections.synchronizedList(mutableListOf())
    val checkedHashes: MutableList<String> = Collections.synchronizedList(mutableListOf())

    /** How many manifests the engine was asked to verify. */
    val verifications = AtomicInteger()

    /** Calls of the list check by bytes ([nativeCheckListFile]) and by path ([nativeCheckListFileAt]). */
    val bytesChecks = AtomicInteger()
    val pathChecks = AtomicInteger()

    /** Files the engine cannot open: [nativeCheckListFileAt] answers `cannot read list …` for them. */
    @Volatile
    var unreadable: (File) -> Boolean = { false }

    /** Files whose read fails after the open: [nativeCheckListFileAt] answers the engine's `read error: …`. */
    @Volatile
    var failsPartway: (File) -> Boolean = { false }

    override fun isEngineAvailable() = true

    override fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String {
        verifications.incrementAndGet()
        if (manifest.size > 1 shl 20) refuse("manifest larger than 1 MiB", KorinErrorKind.LIMIT)
        if (sig.size != 64) refuse("signature must be 64 bytes")
        if (publicKeysHex.toList() != expectedKeys) refuse("unexpected key set", KorinErrorKind.ARGUMENT)
        if (!verifies(signer.keys.public, sig, manifest)) refuse("bad signature")
        return info(manifest.decodeToString())
    }

    override fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    ) {
        bytesChecks.incrementAndGet()
        checkBytes(sha256Hex, size, bytes)
    }

    /** As the engine: the file is read here, by its path, with the message of a file it cannot open. */
    override fun nativeCheckListFileAt(
        sha256Hex: String,
        size: Long,
        path: String,
    ) {
        pathChecks.incrementAndGet()
        val file = File(path)
        val bytes =
            try {
                if (unreadable(file)) throw IOException("Permission denied")
                file.readBytes()
            } catch (e: IOException) {
                refuse("cannot read list \"$path\": ${e.message}", KorinErrorKind.IO)
            }
        if (failsPartway(file)) refuse("read error: Input/output error (os error 5)", KorinErrorKind.IO)
        checkBytes(sha256Hex, size, bytes)
    }

    private fun checkBytes(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    ) {
        if (bytes.size.toLong() != size) refuse("file size does not match manifest")
        if (sha256Hex(bytes) != sha256Hex) refuse("file hash does not match manifest")
        checkedHashes += sha256Hex
    }

    override fun nativeValidateListFile(
        kind: String,
        path: String,
    ) {
        val bytes =
            try {
                File(path).readBytes()
            } catch (_: IOException) {
                refuse("cannot read list", KorinErrorKind.IO)
            }
        if (kind !in ENGINE_KINDS) refuse("unknown list kind", KorinErrorKind.ARGUMENT)
        if (!bytes.decodeToString().startsWith(magicOf(kind))) refuse("invalid list")
        validated += path
        loads += kind to path
    }

    /** As the engine: the message and its kind (docs/formats.md, «Errores»). */
    private fun refuse(
        message: String,
        kind: KorinErrorKind = KorinErrorKind.CONTENT,
    ): Nothing = throw KorinException(message, kind)

    private fun verifies(
        key: PublicKey,
        sig: ByteArray,
        manifest: ByteArray,
    ): Boolean =
        try {
            Signature.getInstance("Ed25519").run {
                initVerify(key)
                update(CONTEXT.toByteArray(Charsets.US_ASCII))
                update(manifest)
                verify(sig)
            }
        } catch (_: SignatureException) {
            false // e.g. "Invalid point": the engine reports any such signature as bad too
        }

    private fun info(json: String): String {
        val root = MiniJson.parse(json) as Map<*, *>
        val unix = Instant.parse(root["generated_at"] as String).epochSecond
        // As the engine: an entry of a kind it does not know is left out of `lists` and only counted.
        val entries = (root["lists"] as List<*>).map { it as Map<*, *> }
        val (known, unknown) = entries.partition { it["kind"] in ENGINE_KINDS }
        val lists =
            known.joinToString(",") { l ->
                """{"id":"${l["id"]}","kind":"${l["kind"]}","file":"${l["file"]}","sha256":"${l["sha256"]}",""" +
                    """"size":${l["size"]},"sources":[{"name":"Test","url":"https://example.org/x","license":"MIT"}]}"""
            }
        // As the engine (FP-7): the known withheld kinds, always written; then the incomplete ones, the same.
        val counted = """"ignored":${unknown.size},"withheld":${kinds(root["withheld"])}"""
        val carried =
            (root["carried"] as? List<*>).orEmpty().map { it as Map<*, *> }.joinToString(",", "[", "]") {
                val at = Instant.parse(it["generated_at"] as String).epochSecond
                """{"kind":"${it["kind"]}","generated_at_unix":$at}"""
            }
        val marks = """"incomplete":${kinds(root["incomplete"])},"carried":$carried"""
        return """{"generated_at_unix":$unix,"lists":[$lists],$counted,$marks}"""
    }

    private fun kinds(raw: Any?): String =
        (raw as? List<*>)
            .orEmpty()
            .filter { it in ENGINE_KINDS }
            .joinToString(",", "[", "]") { "\"$it\"" }
}

/** A local HTTP server for `/lists-current/<file>`; records every requested path. */
internal class FakeReleaseServer : AutoCloseable {
    @Volatile
    var files: Map<String, ByteArray> = emptyMap()

    /** Per-path handlers that replace the default one (redirects, endless bodies...); see [on]. */
    private val special: MutableMap<String, (HttpExchange) -> Unit> = Collections.synchronizedMap(mutableMapOf())
    val requests: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)

    init {
        server.createContext("/") { exchange ->
            try {
                serve(exchange)
            } catch (_: IOException) {
                // The client went away (an aborted download): nothing to do.
            } finally {
                exchange.close()
            }
        }
        server.start()
    }

    private fun serve(exchange: HttpExchange) {
        val path = exchange.requestURI.path
        requests += path
        val handler = special[path]
        val body = files[path.removePrefix("/lists-current/")]
        when {
            handler != null -> {
                handler(exchange)
            }

            body == null -> {
                exchange.sendResponseHeaders(404, -1)
            }

            else -> {
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.write(body)
            }
        }
    }

    /** Serves [path] with [handler] instead of the files. */
    fun on(
        path: String,
        handler: (HttpExchange) -> Unit,
    ) {
        special[path] = handler
    }

    val port: Int get() = server.address.port
    val base: String get() = "http://127.0.0.1:$port/lists-current/"

    fun requested(name: String): Boolean = "/lists-current/$name" in requests

    /** A downloader limited to this server, with redirects allowed to 127.0.0.1 on [redirectPorts]. */
    fun downloader(
        redirectPorts: Set<Int> = setOf(port),
        deadlineMs: Long = DEFAULT_DEADLINE_MS,
    ): HttpsListsDownloader {
        val policy = UrlPolicy(base, setOf("127.0.0.1"), scheme = "http", ports = redirectPorts)
        return HttpsListsDownloader(policy, deadlineMs)
    }

    override fun close() = server.stop(0)

    private companion object {
        const val DEFAULT_DEADLINE_MS = 5L * 60 * 1000
    }
}

/** With nobody to tell of lists that are dropped. */
internal fun ListsStore.revalidate(
    native: KorinNativeApi,
    publicKeys: List<String>,
    read: (File, Int) -> ByteArray = ::readFileBounded,
) = revalidate(native, publicKeys, { }, read)

/** With nobody to tell of lists that are dropped. */
internal fun ListsStore.recoverPointer(
    native: KorinNativeApi,
    publicKeys: List<String>,
    read: (File, Int) -> ByteArray = ::readFileBounded,
) = recoverPointer(native, publicKeys, { }, read)
