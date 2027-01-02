// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.FilterOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import kotlin.time.Duration.Companion.minutes

/** Outcome of one update attempt. */
sealed interface UpdateResult {
    /** The published manifest is the installed one. */
    data object UpToDate : UpdateResult

    data class Updated(
        val generatedAtUnix: Long,
    ) : UpdateResult

    /** Nothing changed: the previous generation stays active. */
    data class Failed(
        val reason: UpdateFailure,
    ) : UpdateResult
}

enum class UpdateFailure(
    /** Worth another attempt soon (the worker retries with backoff); false: wait for the next period. */
    val transient: Boolean = false,
) {
    /** Download failed (no network, HTTP error). */
    NETWORK(transient = true),

    /**
     * A redirect went outside the closed list of hosts (GitHub moved its CDN, or something in the path is
     * forcing a redirect). Permanent until the app is updated: never retried (CRY-015).
     */
    REDIRECT_REFUSED,

    /**
     * The server's certificate chain contains an eMudhra/emSign CA, which the app never trusts, or does not
     * validate (final review I4). Not retried soon: it is the network path, not a hiccup.
     */
    UNTRUSTED_CERTIFICATE,

    /** The manifest signature does not verify with any of the app's keys. */
    BAD_SIGNATURE,

    /** The published manifest is older than the installed one. */
    ROLLBACK,

    /** The manifest is more than 48 h ahead of the phone's clock: the clock is probably wrong. */
    CLOCK_SKEW,

    /** A list (or the manifest content) is malformed, has the wrong size or hash, or does not load. */
    BAD_FILE,

    /** A file is larger than its limit. */
    TOO_LARGE,

    /** The lists could not be written to storage, or an unexpected local error stopped the run. */
    STORAGE(transient = true),

    /** The native engine could not be loaded, so nothing can be verified (nothing is downloaded). */
    ENGINE_UNAVAILABLE,
}

/** Ends a run with [reason]; the previous generation stays active. */
private class UpdateAbort(
    val reason: UpdateFailure,
) : Exception(reason.name)

/** A local file error, so that it is reported as STORAGE and not as NETWORK. */
private class StorageException(
    cause: IOException,
) : IOException(cause)

/**
 * Downloads, verifies and installs the published lists (spec §6.2). A run: `manifest.json` (≤ 1 MiB)
 * and `manifest.sig` (64 bytes); signature against [publicKeys] (native); anti-rollback
 * (strictly newer than the installed generation; equal is up to date) and at most 48 h ahead of
 * [clock]; every list size- and SHA-256-checked (native) and loaded once by the engine, all in a fresh
 * staging directory; only then [ListsStore.commit] switches the pointer and [onListsChanged] is told.
 * A list already active with the same name and hash is reused instead of downloaded. Any failure
 * leaves the previous generation active. The «Precaución» kinds ([CAUTION_KINDS]) go through every step like the
 * others; an entry of a kind this version does not know is skipped whole ([SignedManifest.ignored]).
 *
 * [clock] is in milliseconds since the epoch. Runs are serialised and do their blocking work on
 * [Dispatchers.IO]; [bundled], if given, is installed first whenever it is newer than what is on disk
 * (first start, or an app update with a newer snapshot). [onListsChanged] is called after every switch,
 * outside the result: if it throws, the update still counts as done. [onRevoked] is called before the lists of a key
 * that is no longer trusted are dropped.
 */
@Suppress(
    "LongParameterList", // dependencies injected by hand (spec §8.6), one parameter each, all but three optional
    "TooManyFunctions", // the recovery of an unreadable pointer is a few small private steps (CRY-008, N2)
)
class ListsUpdater(
    private val store: ListsStore,
    http: ListsDownloader,
    private val native: KorinNativeApi,
    private val clock: () -> Long,
    private val bundled: BundledLists? = null,
    private val onListsChanged: OnListsChanged = OnListsChanged { },
    private val publicKeys: List<String> = ListsKeys.PUBLIC_KEYS_HEX,
    private val onRevoked: OnListsRevoked = OnListsRevoked { },
) {
    private val mutex = Mutex()

    private val usual = http

    /** What the run under way downloads with (guarded by [mutex]). */
    private var http = usual

    /** [onRevoked], its failure as the storage's: whatever it is, the lists are not dropped. */
    @Suppress("TooGenericExceptionCaught")
    private val revoked =
        OnListsRevoked { at ->
            try {
                onRevoked.onListsRevoked(at)
            } catch (e: Exception) {
                throw IOException("results of the revoked lists not forgotten", e)
            }
        }

    private val last = MutableStateFlow<Pair<Long, UpdateResult>?>(null)

    /** Time ([clock] ms) and outcome of the last [runOnce] in this process, for the settings screen. */
    val lastResult: StateFlow<Pair<Long, UpdateResult>?> = last.asStateFlow()

    private val switches = MutableStateFlow(0L)

    /**
     * Counts the changes of the active lists in this process (the bundled snapshot, a download, a recovered
     * pointer or a reset), so the screens re-read the installed lists' date: [lastResult] alone misses the
     * bundled install at first start.
     */
    val installs: StateFlow<Long> = switches.asStateFlow()

    private val notReady = MutableStateFlow(false)

    /** What [installBundled] said in [lastResult] when it could do nothing, to take it back once it can. */
    private var unsettled: Pair<Long, UpdateResult>? = null

    /** Set once an unreadable pointer was rebuilt or reset in this process (guarded by [mutex]). */
    private var pointerRecovered = false

    /**
     * Installs the bundled snapshot if it is newer than the active generation; null without [bundled]. If the store
     * lets nothing be settled, [lastResult] says it until a later call can.
     */
    suspend fun installBundled(): BundledInstall? =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val before = inUse()
                val ready = readiness()
                val told = tellVerified(before)
                val outcome =
                    when (ready) {
                        Readiness.Ready -> bundled?.installInto(store, revoked)
                        is Readiness.Blocked -> bundledAtLeast(ready.floorUnix)
                        Readiness.NotReady -> null
                    }
                saySettled(ready == Readiness.Ready || outcome is BundledInstall.Installed)
                notifyIfChanged(told)
                outcome
            }
        }

    private fun saySettled(settled: Boolean) {
        if (!settled) {
            unsettled = clock() to UpdateResult.Failed(UpdateFailure.STORAGE)
            last.value = unsettled
        } else if (unsettled != null) {
            last.compareAndSet(unsettled, null)
            unsettled = null
        }
    }

    /**
     * While a storage failure leaves the lists without being verified, tries again in this process and with no network:
     * after 1, 2, 4… minutes, and every 60 from then on. It never ends: it waits for the next failure.
     */
    suspend fun retryWhileNotReady(): Nothing {
        while (true) {
            notReady.first { it }
            var minutes = 1L
            while (notReady.value) {
                delay(minutes.minutes)
                if (notReady.value) installBundled()
                minutes = minOf(minutes * 2, LAST_RETRY_MINUTES)
            }
        }
    }

    /**
     * One update attempt, downloading with [over] if given. Never throws (except for cancellation): a failure is
     * [UpdateResult.Failed].
     */
    suspend fun runOnce(over: ListsDownloader? = null): UpdateResult =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                http = over ?: usual
                val before = inUse()
                val ready = readiness()
                val told = tellVerified(before)
                val result =
                    when (ready) {
                        Readiness.Ready -> {
                            bundled?.installInto(store, revoked)
                            attempt()
                        }

                        is Readiness.Blocked -> {
                            heal(ready.floorUnix)
                        }

                        Readiness.NotReady -> {
                            UpdateResult.Failed(UpdateFailure.STORAGE)
                        }
                    }
                last.value = clock() to result
                notifyIfChanged(told)
                result
            }
        }

    /** The installed lists, and those of them that count ([trusted]): a change of either is told. */
    private data class InUse(
        val active: ActiveLists?,
        val trusted: ActiveLists?,
    )

    private fun inUse() = InUse(store.active(), store.trusted(publicKeys))

    /** Whether a run may change the store, after the key-set check and, if needed, the pointer recovery. */
    private sealed interface Readiness {
        data object Ready : Readiness

        /** The pointer is unreadable and only lists at least [floorUnix] may replace it (re-review N2). */
        data class Blocked(
            val floorUnix: Long,
        ) : Readiness

        /** A storage failure: nothing may change. */
        data object NotReady : Readiness
    }

    /**
     * Drops lists installed with a key that is no longer trusted (CRY-007); if the pointer or the
     * generation cannot be read nothing is touched and the run is a storage failure (CRY-008, M1). An
     * unreadable pointer is rebuilt once per process ([recoverPointer], final review I7), never below the
     * anti-rollback floor (re-review N2).
     */
    private fun readiness(): Readiness {
        val ready =
            try {
                store.revalidate(native, publicKeys, onRevoked = revoked)
                Readiness.Ready
            } catch (_: IOException) {
                recover()
            }
        notReady.value = ready == Readiness.NotReady
        return ready
    }

    private fun recover(): Readiness {
        if (pointerRecovered || !store.pointerUnreadable()) return Readiness.NotReady
        val outcome =
            try {
                store.recoverPointer(native, publicKeys, onRevoked = revoked)
            } catch (_: IOException) {
                PointerRecovery.Inconclusive
            }
        if (outcome != PointerRecovery.Inconclusive) safeLog("lists pointer was unreadable: $outcome")
        return when (outcome) {
            is PointerRecovery.Repointed, PointerRecovery.Reset -> {
                pointerRecovered = true
                if (revalidates()) Readiness.Ready else Readiness.NotReady
            }

            is PointerRecovery.Blocked -> {
                Readiness.Blocked(outcome.floorUnix)
            }

            PointerRecovery.Inconclusive -> {
                Readiness.NotReady
            }
        }
    }

    private fun revalidates(): Boolean =
        try {
            store.revalidate(native, publicKeys, onRevoked = revoked)
            true
        } catch (_: IOException) {
            false
        }

    /**
     * A blocked store (re-review N2) is replaced only by lists at least [floorUnix]: the bundled snapshot if
     * it is that new, else a download that is; any other outcome is a storage failure and nothing changes.
     */
    private fun heal(floorUnix: Long): UpdateResult {
        if (bundledAtLeast(floorUnix) is BundledInstall.Installed) return attempt()
        val result = attempt { floorUnix }
        if (result is UpdateResult.Updated) pointerRecovered = true
        return if (result is UpdateResult.Updated) result else UpdateResult.Failed(UpdateFailure.STORAGE)
    }

    private fun bundledAtLeast(floorUnix: Long): BundledInstall? =
        bundled?.installAtLeast(store, floorUnix)?.also {
            if (it is BundledInstall.Installed) pointerRecovered = true
        }

    // Deliberately broad: whatever goes wrong, the previous generation stays active and the run ends
    // with a result, so the worker and the settings screen always learn what happened.
    private fun attempt(floor: () -> Long? = { local { store.installedGeneratedAtUnix() } }): UpdateResult =
        try {
            update(floor)
        } catch (e: UpdateAbort) {
            UpdateResult.Failed(e.reason)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            UpdateResult.Failed(UpdateFailure.STORAGE)
        } catch (_: OutOfMemoryError) {
            UpdateResult.Failed(UpdateFailure.STORAGE)
        }

    /**
     * What [readiness] learnt of the lists installed (which came out incomplete, once an update of the app looks at
     * it) or took away is shown now, not after the snapshot or the download that follow, which may take long. Lists
     * that count from now on, where there were none, are told to [onListsChanged] now too: the filter waits for them.
     * Any other change is told once, at the end ([notifyIfChanged]). Returns what that one is to compare with.
     */
    private fun tellVerified(before: InUse): InUse {
        val now = inUse()
        if (before.trusted == null && now.trusted != null) {
            notifyIfChanged(before)
            return now
        }
        if (now != before) switches.value += 1
        return before
    }

    /**
     * Tells [onListsChanged] if the active lists are not [before] any more: a new generation, a recovered
     * pointer, or none left after a reset (final review I3 a: the filter must drop revoked lists even when
     * nothing replaces them). Its own failure must not undo or hide a committed switch.
     */
    private fun notifyIfChanged(before: InUse) {
        val now = inUse()
        if (now == before) return
        switches.value += 1
        try {
            onListsChanged.onListsChanged(now.trusted)
        } catch (_: Exception) {
            // The listener (the filter, Task 9) handles and reports its own reload errors.
        }
    }

    /** [floor]: the anti-rollback floor, from the pointer or, for a blocked store, from the recovery (N2). */
    private fun update(floor: () -> Long?): UpdateResult {
        // Also loads the library: every native call below needs it.
        if (!native.isEngineAvailable()) abort(UpdateFailure.ENGINE_UNAVAILABLE)
        val manifestBytes = http.downloadBytes(ListFileNames.MANIFEST, MAX_MANIFEST_BYTES)
        val sig = http.downloadBytes(ListFileNames.SIGNATURE, SIGNATURE_BYTES.toLong())
        if (sig.size != SIGNATURE_BYTES) abort(UpdateFailure.BAD_SIGNATURE)
        val info =
            try {
                native.nativeVerifyManifest(publicKeys.toTypedArray(), sig, manifestBytes)
            } catch (e: KorinException) {
                // Fixed engine message (docs/formats.md): the signature verified but the signed JSON did not parse.
                abort(if (e.message == INVALID_JSON) UpdateFailure.BAD_FILE else UpdateFailure.BAD_SIGNATURE)
            }
        val manifest = signedManifest(info)
        val installed = floor()
        val now = clock() / MILLIS
        // The same generation is downloaded again only if its files were lost (the floor stays in the pointer).
        val intact = store.active() != null
        return when {
            installed != null && manifest.generatedAtUnix == installed && intact -> UpdateResult.UpToDate
            installed != null && manifest.generatedAtUnix < installed -> abort(UpdateFailure.ROLLBACK)
            manifest.generatedAtUnix > now + MAX_FUTURE_SECONDS -> abort(UpdateFailure.CLOCK_SKEW)
            manifest.lists.any { it.size > MAX_LIST_BYTES } -> abort(UpdateFailure.TOO_LARGE)
            else -> install(manifest, manifestBytes, sig)
        }
    }

    /**
     * The verified manifest's [info] as the app reads it; malformed or unacceptable is a bad file. A kind this
     * version does not know is never downloaded, loaded or installed: only its count is logged.
     */
    private fun signedManifest(info: String): SignedManifest {
        val manifest =
            try {
                SignedManifest.parse(info)
            } catch (_: JsonException) {
                abort(UpdateFailure.BAD_FILE)
            }
        if (manifest.ignored > 0) safeLog("lists manifest: ${manifest.ignored} list(s) of an unknown kind ignored")
        return manifest
    }

    private fun install(
        manifest: SignedManifest,
        manifestBytes: ByteArray,
        sig: ByteArray,
    ): UpdateResult {
        // FP-7: the active generation is read before stageDir(), which deletes every other generation.
        val active = store.active()
        val stage = local { store.stageDir() }
        var committed = false
        try {
            fill(stage, active, manifest, manifestBytes, sig)
            val keys = ListsKeys.fingerprint(publicKeys)
            val at = manifest.generatedAtUnix
            local {
                val (incomplete, carried) = manifest.incomplete to manifest.carried
                store.commit(stage, at, keys, manifest.named, manifest.withheld, incomplete, carried)
            }
            committed = true
        } finally {
            if (!committed) stage.deleteRecursively()
        }
        return UpdateResult.Updated(manifest.generatedAtUnix)
    }

    /**
     * Puts the manifest, its signature and every verified list in [stage], and the [active] generation's copy of each
     * kind the manifest withheld ([keepWithheldCopies], FP-7).
     */
    private fun fill(
        stage: File,
        active: ActiveLists?,
        manifest: SignedManifest,
        manifestBytes: ByteArray,
        sig: ByteArray,
    ) {
        val byName =
            active
                ?.files
                .orEmpty()
                .values
                .associateBy { it.name }
        local { File(stage, ListFileNames.MANIFEST).writeBytes(manifestBytes) }
        local { File(stage, ListFileNames.SIGNATURE).writeBytes(sig) }
        for (list in manifest.lists) {
            val dest = File(stage, list.file)
            val source = byName[list.file]
            if (source == null || !reuse(source, dest, list)) http.downloadTo(list, dest)
            // Size and SHA-256 of what is now in the stage, however it got there, read by the engine from its path.
            local { engine { native.checkListAt(list, dest) } }
        }
        // The engine loads every list exactly as the filter would before anything is switched.
        for (list in manifest.lists) {
            engine { native.nativeValidateListFile(list.kind, File(stage, list.file).absolutePath) }
        }
        local { keepWithheldCopies(active, manifest.withheld, stage, native, publicKeys) }
    }

    /** Links (or copies) an active file into the stage if it still has the signed size and hash. */
    private fun reuse(
        source: File,
        dest: File,
        list: SignedList,
    ): Boolean {
        val intact =
            source.length() == list.size &&
                try {
                    native.checkListAt(list, source)
                    true
                } catch (_: KorinException) {
                    false
                } catch (_: IOException) {
                    false // unreadable: download it again
                }
        if (intact) {
            local {
                try {
                    Files.createLink(dest.toPath(), source.toPath())
                } catch (_: UnsupportedOperationException) {
                    source.copyTo(dest)
                } catch (_: IOException) {
                    source.copyTo(dest)
                }
            }
        }
        return intact
    }

    private companion object {
        const val MAX_MANIFEST_BYTES = 1L shl 20
        const val SIGNATURE_BYTES = 64
        const val MAX_LIST_BYTES = 64L shl 20
        const val MILLIS = 1000L
        const val MAX_FUTURE_SECONDS = 48L * 60 * 60
        const val INVALID_JSON = "invalid manifest JSON"
        const val LAST_RETRY_MINUTES = 60L
    }
}

private fun abort(reason: UpdateFailure): Nothing = throw UpdateAbort(reason)

/**
 * FP-7 (T-WITHHELD-1, «may keep using the copy it downloaded for up to 7 days»): for each kind in [withheld] the
 * [active] generation has a file for, named by its own signed manifest ([ActiveLists.files]) or kept already
 * ([ActiveLists.kept]), that file goes into [stage] under its own name (hard-linked, or copied), together with the
 * signed manifest and signature that named it as [ListFileNames.keptManifest] and [ListFileNames.keptSignature].
 *
 * Fix round 1, I-1: the copy is then verified in [stage] as if it were new: that manifest's signature with
 * [publicKeys] (the keys of now), its entry for the kind with the copy's name, and the copy's signed size and SHA-256;
 * then the engine loads it. A copy that fails any of these is dropped with its manifest (fail closed: the kind then
 * has no file, a fault as before). The kind stays withheld: a fault on every screen, never scope and never «Activo».
 * Throws [IOException] if the stage cannot be written or a check could not run (storage), and the engine's
 * [KorinException] if the load failed for a reason that is not a verdict on the list (Task 26's rule): the caller then
 * installs nothing.
 */
internal fun keepWithheldCopies(
    active: ActiveLists?,
    withheld: Set<String>,
    stage: File,
    native: KorinNativeApi,
    publicKeys: List<String>,
) {
    for ((kind, source) in keptSources(active, withheld)) {
        val dest = File(stage, source.list.name)
        val manifest = File(stage, ListFileNames.keptManifest(kind))
        val sig = File(stage, ListFileNames.keptSignature(kind))
        linkOrCopy(source.list, dest)
        source.manifest.copyTo(manifest)
        source.signature.copyTo(sig)
        val keep = keptCopyVerifies(native, publicKeys, kind, dest) && loads(native, kind, dest)
        val dropped = keep || listOf(dest, manifest, sig).all(File::delete)
        if (!dropped) throw IOException("cannot drop a kept list that does not verify")
    }
}

/** A list to keep, and the signed manifest and signature that named it. */
private class KeptSource(
    val list: File,
    val manifest: File,
    val signature: File,
)

/**
 * The [withheld] kinds [active] has a file for, each with the manifest that named it: the generation's own for a list
 * it names, the kept one for a copy it kept. A kind without all three files is not kept.
 */
private fun keptSources(
    active: ActiveLists?,
    withheld: Set<String>,
): List<Pair<String, KeptSource>> =
    withheld.mapNotNull { kind ->
        val named = active?.files?.get(kind)
        val kept = active?.kept?.get(kind)
        val source =
            when {
                named != null -> {
                    val dir = named.parentFile
                    KeptSource(named, File(dir, ListFileNames.MANIFEST), File(dir, ListFileNames.SIGNATURE))
                }

                kept != null -> {
                    val dir = kept.parentFile
                    KeptSource(
                        kept,
                        File(dir, ListFileNames.keptManifest(kind)),
                        File(dir, ListFileNames.keptSignature(kind)),
                    )
                }

                else -> {
                    null
                }
            }
        val present = source?.let { listOf(it.list, it.manifest, it.signature).all(File::isFile) } == true
        if (present && ListFileNames.kindOf(source.list.name) == kind) kind to source else null
    }

private fun linkOrCopy(
    source: File,
    dest: File,
) {
    try {
        Files.createLink(dest.toPath(), source.toPath())
    } catch (_: UnsupportedOperationException) {
        source.copyTo(dest)
    } catch (_: IOException) {
        source.copyTo(dest)
    }
}

/** Whether the engine loads [file] as [kind]; rethrows a failure that is not a verdict on the list. */
private fun loads(
    native: KorinNativeApi,
    kind: String,
    file: File,
): Boolean =
    try {
        native.nativeValidateListFile(kind, file.absolutePath)
        true
    } catch (e: KorinException) {
        if (!e.kind.judgesInput) throw e // not a verdict on the list: the run fails, nothing changes
        false
    }

private inline fun <T> network(block: () -> T): T =
    try {
        block()
    } catch (_: TooLargeException) {
        abort(UpdateFailure.TOO_LARGE)
    } catch (_: StorageException) {
        abort(UpdateFailure.STORAGE)
    } catch (e: UntrustedCertificateException) {
        safeLog("lists download: certificate not trusted", e)
        abort(UpdateFailure.UNTRUSTED_CERTIFICATE)
    } catch (e: ForeignRedirectException) {
        // The closed list of hosts may need an update.
        safeLog("lists download: redirect refused", e)
        abort(UpdateFailure.REDIRECT_REFUSED)
    } catch (_: IOException) {
        abort(UpdateFailure.NETWORK)
    }

private inline fun <T> local(block: () -> T): T =
    try {
        block()
    } catch (_: IOException) {
        abort(UpdateFailure.STORAGE)
    }

/**
 * The load step of a list ([checkListAt] and `nativeValidateListFile`), spec 5b §6 [S19]: the engine's kind decides.
 * Only a verdict on the list itself ([KorinErrorKind.judgesInput]: its size, hash or content, or a limit) is a bad
 * file; any other failure (storage, memory, a bad argument, a panic, an unknown code) says nothing about the list and
 * is a storage failure, worth another attempt soon (Task 26's rule, carried in Task 19).
 */
private inline fun engine(block: () -> Unit) {
    try {
        block()
    } catch (e: KorinException) {
        abort(if (e.kind.judgesInput) UpdateFailure.BAD_FILE else UpdateFailure.STORAGE)
    }
}

/** Downloads [list] into [dest]; a write error of [dest] is a storage failure, not a network one. */
private fun ListsDownloader.downloadTo(
    list: SignedList,
    dest: File,
) {
    val out = local { FileOutputStream(dest) }
    network { LocalErrors(out).use { download(list.file, list.size, it) } }
}

/** Downloads [name] (at most [maxBytes]) into memory. */
private fun ListsDownloader.downloadBytes(
    name: String,
    maxBytes: Long,
): ByteArray {
    val out = ByteArrayOutputStream()
    network { download(name, maxBytes, out) }
    return out.toByteArray()
}

/** Marks write errors of the destination file as local, whatever the downloader does with them. */
private class LocalErrors(
    out: OutputStream,
) : FilterOutputStream(out) {
    override fun write(
        b: ByteArray,
        off: Int,
        len: Int,
    ) = local { out.write(b, off, len) }

    override fun write(b: Int) = local { out.write(b) }

    override fun flush() = local { out.flush() }

    override fun close() = local { out.close() }

    private inline fun local(block: () -> Unit) {
        try {
            block()
        } catch (e: IOException) {
            throw StorageException(e)
        }
    }
}
