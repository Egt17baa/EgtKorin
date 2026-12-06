// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import java.io.IOException
import java.time.Instant

private class MissingAssetException(
    what: String,
) : Exception(what)

/**
 * Verifies the snapshot of threat lists bundled in the APK: the manifest signature (native Ed25519
 * check against the public key built from `data/keys/lists.pub`) and the size and SHA-256 of every
 * list file the signed manifest names. [verify] reads and hashes all lists, so call it off the main
 * thread. It never throws.
 */
class BundledLists(
    private val assets: AssetSource,
    private val native: KorinNativeApi,
) {
    // The catch of RuntimeException is deliberate: verify() promises never to throw.
    @Suppress("TooGenericExceptionCaught")
    fun verify(): SnapshotState =
        try {
            if (native.isEngineAvailable()) check() else SnapshotState.EngineUnavailable
        } catch (_: UnsatisfiedLinkError) {
            SnapshotState.EngineUnavailable
        } catch (e: KorinException) {
            SnapshotState.Invalid(e.message.orEmpty().ifEmpty { "verification failed" })
        } catch (e: MissingAssetException) {
            SnapshotState.Invalid("bundled snapshot is missing ${e.message}")
        } catch (e: IOException) {
            SnapshotState.Invalid("cannot read the bundled snapshot: ${e.message}")
        } catch (e: JsonException) {
            SnapshotState.Invalid("malformed manifest data: ${e.message}")
        } catch (e: OutOfMemoryError) {
            SnapshotState.Invalid("not enough memory to verify the snapshot: ${e.message}")
        } catch (e: RuntimeException) {
            // Last resort so that verify() never throws (e.g. DateTimeException from an absurd timestamp).
            SnapshotState.Invalid("unexpected failure: ${e::class.java.simpleName}")
        }

    private fun check(): SnapshotState {
        val publicHex = assets.readPublicKeyHex() ?: throw MissingAssetException("public key")
        val manifest = read(MANIFEST, MAX_MANIFEST_BYTES)
        val sig = read(SIGNATURE, SIGNATURE_BYTES)
        val info = parseManifestInfo(native.nativeVerifyManifest(arrayOf(publicHex), sig, manifest))
        for (list in info.lists) {
            if (list.size !in 0..MAX_LIST_BYTES) throw IOException("list ${list.file} has an invalid size")
            native.nativeCheckListFile(list.sha256, list.size, read(list.file, list.size.toInt()))
        }
        return info
    }

    private fun read(
        name: String,
        maxBytes: Int,
    ): ByteArray = assets.readListAsset(name, maxBytes) ?: throw MissingAssetException(name)

    private fun parseManifestInfo(json: String): SnapshotState.Verified {
        val root = MiniJson.parse(json).asObject("manifest info")
        val unix = root["generated_at_unix"] as? Long ?: throw JsonException("generated_at_unix")
        val lists = (root["lists"] as? List<*> ?: throw JsonException("lists")).map(::parseList)
        return SnapshotState.Verified(Instant.ofEpochSecond(unix), lists)
    }

    private fun parseList(raw: Any?): ListInfo {
        val o = raw.asObject("list")
        val sources =
            (o["sources"] as? List<*> ?: throw JsonException("sources")).map {
                val s = it.asObject("source")
                ListSource(s.string("name"), s.string("url"), s.string("license"))
            }
        return ListInfo(
            o.string("id"),
            o.string("kind"),
            o.string("file"),
            o.string("sha256"),
            o["size"] as? Long ?: throw JsonException("size"),
            sources,
        )
    }

    private fun Any?.asObject(what: String): Map<*, *> {
        val map = this as? Map<*, *>
        return map ?: throw JsonException("$what is not an object")
    }

    private fun Map<*, *>.string(key: String): String = this[key] as? String ?: throw JsonException(key)

    private companion object {
        const val MANIFEST = "manifest.json"
        const val SIGNATURE = "manifest.sig"
        const val MAX_MANIFEST_BYTES = 1 shl 20
        const val SIGNATURE_BYTES = 64

        // The bundled lists total about 3 MB; 64 MiB leaves ample headroom yet bounds memory on small devices.
        const val MAX_LIST_BYTES = 64L shl 20
    }
}
