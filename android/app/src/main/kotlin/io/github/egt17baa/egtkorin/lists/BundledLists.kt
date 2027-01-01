// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import java.io.File
import java.io.IOException
import java.time.Instant

private class MissingAssetException(
    what: String,
) : Exception(what)

/** Outcome of [BundledLists.installInto]. */
sealed interface BundledInstall {
    /** The snapshot verified and is now the active generation. */
    data class Installed(
        val generatedAtUnix: Long,
    ) : BundledInstall

    /** The snapshot verified, but the store already holds the same or a newer generation. */
    data object NotNewer : BundledInstall

    /** The snapshot could not be verified or installed ([SnapshotState.Invalid] or engine unavailable). */
    data class Failed(
        val state: SnapshotState,
    ) : BundledInstall
}

/**
 * Verifies the snapshot of threat lists bundled in the APK: the manifest signature (native Ed25519
 * check against the app's keys, [ListsKeys.PUBLIC_KEYS_HEX], generated from `data/keys/`) and the size
 * and SHA-256 of every list file the signed manifest names. [installInto] also makes it the first
 * generation of a [ListsStore]. Both read and hash all lists, so call them off the main thread. They
 * never throw.
 */
class BundledLists(
    private val assets: AssetSource,
    private val native: KorinNativeApi,
    private val publicKeys: List<String> = ListsKeys.PUBLIC_KEYS_HEX,
) {
    fun verify(): SnapshotState =
        guarded {
            val info = verifySignature().info
            info.lists.forEach { checkedList(it) }
            info
        }

    /**
     * Installs the snapshot as the active generation of [store] unless [store] already holds the same
     * or a newer one (anti-rollback: the larger of bundled and downloaded wins). Every list is size-
     * and hash-checked and then loaded once by the engine before [ListsStore.commit].
     * [onRevoked] is told before lists of a key that is no longer trusted go.
     */
    fun installInto(
        store: ListsStore,
        onRevoked: OnListsRevoked,
    ): BundledInstall {
        var outcome: BundledInstall = BundledInstall.NotNewer
        val state =
            guarded {
                val signed = verifySignature()
                val generatedAt = signed.info.generatedAt.epochSecond
                // Lists installed with a key that is no longer trusted go first, with their floor (CRY-007).
                store.revalidate(native, publicKeys, onRevoked)
                val installed = store.installedGeneratedAtUnix()
                // Same generation again only if its files were lost; never below the floor in the pointer.
                val lost = installed == generatedAt && store.active() == null
                if (installed == null || installed < generatedAt || lost) {
                    stageAndCommit(store, signed, generatedAt)
                    outcome = BundledInstall.Installed(generatedAt)
                }
                signed.info
            }
        return if (state is SnapshotState.Verified) outcome else BundledInstall.Failed(state)
    }

    /**
     * Installs the snapshot if its `generated_at` is at least [floorUnix], whatever the store's pointer holds:
     * the recovery of an unreadable pointer whose newest signed generation lost a list (re-review N2). The
     * commit replaces the pointer atomically; nothing is deleted first, so a failure leaves the store as it was.
     */
    internal fun installAtLeast(
        store: ListsStore,
        floorUnix: Long,
    ): BundledInstall {
        var outcome: BundledInstall = BundledInstall.NotNewer
        val state =
            guarded {
                val signed = verifySignature()
                val generatedAt = signed.info.generatedAt.epochSecond
                if (generatedAt >= floorUnix) {
                    stageAndCommit(store, signed, generatedAt)
                    outcome = BundledInstall.Installed(generatedAt)
                }
                signed.info
            }
        return if (state is SnapshotState.Verified) outcome else BundledInstall.Failed(state)
    }

    private fun stageAndCommit(
        store: ListsStore,
        signed: Signed,
        generatedAt: Long,
    ) {
        // FP-7: read before stageDir(), which is where the generations but the active one are deleted.
        val active = store.active()
        val stage = store.stageDir()
        var committed = false
        try {
            File(stage, MANIFEST).writeBytes(signed.manifest)
            File(stage, SIGNATURE).writeBytes(signed.sig)
            for (list in signed.info.lists) {
                if (list.file != ListFileNames.expected(list.kind, list.sha256)) {
                    throw IOException("list ${list.file} is not named after its kind and hash")
                }
                File(stage, list.file).writeBytes(checkedList(list))
            }
            // The engine loads every list exactly as the filter would before anything is switched.
            for (list in signed.info.lists) {
                native.nativeValidateListFile(list.kind, File(stage, list.file).absolutePath)
            }
            val withheld = signed.info.withheld
            keepWithheldCopies(active, withheld, stage, native, publicKeys)
            val named =
                signed.info.lists
                    .map { it.kind }
                    .toSet()
            val keys = ListsKeys.fingerprint(publicKeys)
            val (incomplete, carried) = signed.info.incomplete to signed.info.carried
            store.commit(stage, generatedAt, keys, named, withheld, incomplete, carried)
            committed = true
        } finally {
            if (!committed) stage.deleteRecursively()
        }
    }

    // The catch of RuntimeException is deliberate: verify() and installInto() promise never to throw.
    @Suppress("TooGenericExceptionCaught")
    private fun guarded(block: () -> SnapshotState): SnapshotState =
        try {
            if (native.isEngineAvailable()) block() else SnapshotState.EngineUnavailable
        } catch (_: UnsatisfiedLinkError) {
            SnapshotState.EngineUnavailable
        } catch (e: KorinException) {
            // Only a verdict on the snapshot (content, a limit) makes it Invalid; any other failure says nothing.
            val reason = e.message.orEmpty().ifEmpty { "verification failed" }
            if (e.kind.judgesInput) SnapshotState.Invalid(reason) else SnapshotState.Unchecked(reason)
        } catch (e: MissingAssetException) {
            SnapshotState.Invalid("bundled snapshot is missing ${e.message}")
        } catch (e: IOException) {
            SnapshotState.Invalid("cannot read or install the bundled snapshot: ${e.message}")
        } catch (e: JsonException) {
            SnapshotState.Invalid("malformed manifest data: ${e.message}")
        } catch (e: OutOfMemoryError) {
            SnapshotState.Invalid("not enough memory to verify the snapshot: ${e.message}")
        } catch (e: RuntimeException) {
            // Last resort so that verify() never throws (e.g. DateTimeException from an absurd timestamp).
            SnapshotState.Invalid("unexpected failure: ${e::class.java.simpleName}")
        }

    private class Signed(
        val manifest: ByteArray,
        val sig: ByteArray,
        val info: SnapshotState.Verified,
    )

    private fun verifySignature(): Signed {
        val manifest = read(MANIFEST, MAX_MANIFEST_BYTES)
        val sig = read(SIGNATURE, SIGNATURE_BYTES)
        val info = ManifestInfoJson.parse(native.nativeVerifyManifest(publicKeys.toTypedArray(), sig, manifest))
        return Signed(manifest, sig, info)
    }

    /** The bytes of [list], after the engine checked their size and SHA-256 against the signed manifest. */
    private fun checkedList(list: ListInfo): ByteArray {
        if (list.size !in 0..MAX_LIST_BYTES) throw IOException("list ${list.file} has an invalid size")
        val bytes = read(list.file, list.size.toInt())
        native.nativeCheckListFile(list.sha256, list.size, bytes)
        return bytes
    }

    private fun read(
        name: String,
        maxBytes: Int,
    ): ByteArray = assets.readListAsset(name, maxBytes) ?: throw MissingAssetException(name)

    private companion object {
        const val MANIFEST = "manifest.json"
        const val SIGNATURE = "manifest.sig"
        const val MAX_MANIFEST_BYTES = 1 shl 20
        const val SIGNATURE_BYTES = 64

        // The bundled lists total about 3 MB; 64 MiB leaves ample headroom yet bounds memory on small devices.
        const val MAX_LIST_BYTES = 64L shl 20
    }
}

/** Reads the JSON that `nativeVerifyManifest` returns into a [SnapshotState.Verified]. */
private object ManifestInfoJson {
    fun parse(json: String): SnapshotState.Verified {
        val root = MiniJson.parse(json).asObject("manifest info")
        val unix = root["generated_at_unix"] as? Long ?: throw JsonException("generated_at_unix")
        // An entry of a kind this version does not know is left out whole: the engine already does.
        val lists =
            (root["lists"] as? List<*> ?: throw JsonException("lists"))
                .filter { it.asObject("list").string("kind") in ListFileNames.KINDS }
                .map(::parseList)
        val withheld = parseWithheld(root["withheld"], lists)
        val listed = lists.map { it.kind }.toSet()
        val incomplete = incompleteKinds(root, listed)
        val carried = carriedKinds(root, listed, unix)
        return SnapshotState.Verified(Instant.ofEpochSecond(unix), lists, withheld, incomplete, carried)
    }

    /** FP-7: the known kinds the channel withheld; the engine already dropped any it does not know. */
    private fun parseWithheld(
        raw: Any?,
        lists: List<ListInfo>,
    ): Set<String> {
        // As SignedManifest (FP-7 fix round 1, m-2): names only, each once, never also listed.
        val names = (raw as? List<*>).orEmpty().map { it as? String ?: throw JsonException("withheld") }
        val withheld = names.filter { it in ListFileNames.KINDS }.toSet()
        val notList = raw != null && raw !is List<*>
        val bad = notList || names.toSet().size != names.size || lists.any { it.kind in withheld }
        if (bad) throw JsonException("withheld: not a list of names, a kind twice, or both listed and withheld")
        return withheld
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
}
