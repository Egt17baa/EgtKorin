// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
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

enum class UpdateFailure {
    /** Download failed (no network, HTTP error, refused redirect). */
    NETWORK,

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

    /** The lists could not be written to storage. */
    STORAGE,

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
 * and `manifest.sig` (64 bytes); signature against [ListsKeys.PUBLIC_KEYS_HEX] (native); anti-rollback
 * (strictly newer than the installed generation; equal is up to date) and at most 48 h ahead of
 * [clock]; every list size- and SHA-256-checked (native) and loaded once by the engine, all in a fresh
 * staging directory; only then [ListsStore.commit] switches the pointer and [onListsChanged] is told.
 * A list already active with the same name and hash is reused instead of downloaded. Any failure
 * leaves the previous generation active.
 *
 * [clock] is in milliseconds since the epoch. Runs are serialised; [bundled], if given, is installed
 * first whenever it is newer than what is on disk (first start, or an app update with a newer snapshot).
 */
class ListsUpdater(
    private val store: ListsStore,
    private val http: ListsDownloader,
    private val native: KorinNativeApi,
    private val clock: () -> Long,
    private val bundled: BundledLists? = null,
    private val onListsChanged: OnListsChanged = OnListsChanged { },
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val mutex = Mutex()
    private val last = MutableStateFlow<Pair<Long, UpdateResult>?>(null)

    /** Time ([clock] ms) and outcome of the last [runOnce] in this process, for the settings screen. */
    val lastResult: StateFlow<Pair<Long, UpdateResult>?> = last.asStateFlow()

    /** Installs the bundled snapshot if it is newer than the active generation; null without [bundled]. */
    suspend fun installBundled(): BundledInstall? =
        withContext(dispatcher) {
            mutex.withLock { installBundledLocked() }
        }

    /** One update attempt. Never throws for a failed update: see [UpdateResult.Failed]. */
    suspend fun runOnce(): UpdateResult =
        withContext(dispatcher) {
            mutex.withLock {
                installBundledLocked()
                val result =
                    try {
                        update()
                    } catch (e: UpdateAbort) {
                        UpdateResult.Failed(e.reason)
                    }
                last.value = clock() to result
                result
            }
        }

    private fun installBundledLocked(): BundledInstall? {
        val outcome = bundled?.installInto(store)
        if (outcome is BundledInstall.Installed) store.active()?.let(onListsChanged::onListsChanged)
        return outcome
    }

    private fun update(): UpdateResult {
        // Also loads the library: every native call below needs it.
        if (!native.isEngineAvailable()) abort(UpdateFailure.ENGINE_UNAVAILABLE)
        val manifestBytes = download(ListFileNames.MANIFEST, MAX_MANIFEST_BYTES)
        val sig = download(ListFileNames.SIGNATURE, SIGNATURE_BYTES.toLong())
        if (sig.size != SIGNATURE_BYTES) abort(UpdateFailure.BAD_SIGNATURE)
        val info =
            try {
                native.nativeVerifyManifest(ListsKeys.PUBLIC_KEYS_HEX.toTypedArray(), sig, manifestBytes)
            } catch (_: KorinException) {
                abort(UpdateFailure.BAD_SIGNATURE)
            }
        val manifest =
            try {
                SignedManifest.parse(info)
            } catch (_: JsonException) {
                abort(UpdateFailure.BAD_FILE)
            }
        val installed = store.installedGeneratedAtUnix()
        val now = clock() / MILLIS
        return when {
            installed != null && manifest.generatedAtUnix == installed -> UpdateResult.UpToDate
            installed != null && manifest.generatedAtUnix < installed -> abort(UpdateFailure.ROLLBACK)
            manifest.generatedAtUnix > now + MAX_FUTURE_SECONDS -> abort(UpdateFailure.CLOCK_SKEW)
            manifest.lists.any { it.size > MAX_LIST_BYTES } -> abort(UpdateFailure.TOO_LARGE)
            else -> install(manifest, manifestBytes, sig)
        }
    }

    private fun install(
        manifest: SignedManifest,
        manifestBytes: ByteArray,
        sig: ByteArray,
    ): UpdateResult {
        val stage = local { store.stageDir() }
        try {
            fill(stage, manifest, manifestBytes, sig)
            local { store.commit(stage, manifest.generatedAtUnix) }
        } catch (e: UpdateAbort) {
            stage.deleteRecursively()
            throw e
        }
        store.active()?.let(onListsChanged::onListsChanged)
        return UpdateResult.Updated(manifest.generatedAtUnix)
    }

    /** Puts the manifest, its signature and every verified list in [stage]. */
    private fun fill(
        stage: File,
        manifest: SignedManifest,
        manifestBytes: ByteArray,
        sig: ByteArray,
    ) {
        val activeFiles = store.active()?.files?.values.orEmpty()
        val active = activeFiles.associateBy { it.name }
        local { File(stage, ListFileNames.MANIFEST).writeBytes(manifestBytes) }
        local { File(stage, ListFileNames.SIGNATURE).writeBytes(sig) }
        for (list in manifest.lists) {
            val dest = File(stage, list.file)
            val source = active[list.file]
            if (source == null || !reuse(source, dest, list)) downloadTo(list, dest)
            // Size and SHA-256 of what is now in the stage, however it got there.
            val bytes = read(dest, list.size)
            engine { native.nativeCheckListFile(list.sha256, list.size, bytes) }
        }
        // The engine loads every list exactly as the filter would before anything is switched.
        for (list in manifest.lists) {
            engine { native.nativeValidateListFile(list.kind, File(stage, list.file).absolutePath) }
        }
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
                    native.nativeCheckListFile(list.sha256, list.size, read(source, list.size))
                    true
                } catch (_: KorinException) {
                    false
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

    private fun downloadTo(
        list: SignedList,
        dest: File,
    ) {
        val out = local { FileOutputStream(dest) }
        network { LocalErrors(out).use { http.download(list.file, list.size, it) } }
    }

    private fun download(
        name: String,
        maxBytes: Long,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        network { http.download(name, maxBytes, out) }
        return out.toByteArray()
    }

    private fun read(
        file: File,
        maxBytes: Long,
    ): ByteArray = local { file.inputStream().use { readBounded(it, maxBytes.toInt()) } }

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

    private companion object {
        const val MAX_MANIFEST_BYTES = 1L shl 20
        const val SIGNATURE_BYTES = 64
        const val MAX_LIST_BYTES = 64L shl 20
        const val MILLIS = 1000L
        const val MAX_FUTURE_SECONDS = 48L * 60 * 60
    }
}

private fun abort(reason: UpdateFailure): Nothing = throw UpdateAbort(reason)

private inline fun <T> network(block: () -> T): T =
    try {
        block()
    } catch (_: TooLargeException) {
        abort(UpdateFailure.TOO_LARGE)
    } catch (_: StorageException) {
        abort(UpdateFailure.STORAGE)
    } catch (_: IOException) {
        abort(UpdateFailure.NETWORK)
    }

private inline fun <T> local(block: () -> T): T =
    try {
        block()
    } catch (_: IOException) {
        abort(UpdateFailure.STORAGE)
    }

/** An engine refusal of a list (size, hash or content) is a bad file. */
private inline fun engine(block: () -> Unit) {
    try {
        block()
    } catch (_: KorinException) {
        abort(UpdateFailure.BAD_FILE)
    }
}
