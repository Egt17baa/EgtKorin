// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentProviderClient
import android.content.ContentResolver
import android.content.Intent
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.provider.DocumentsContract
import io.github.egt17baa.egtkorin.safeLog
import java.io.FileNotFoundException
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/** The calls that the door makes to one provider, through a client that is closed once (a seam for the tests). */
interface ProviderClient : AutoCloseable {
    /** The rows of [uri] that [filter] asks for (the `QUERY_ARG_…` of `ContentResolver`); null: all of them. */
    fun query(
        uri: Uri,
        columns: Array<String>,
        filter: Bundle?,
        signal: CancellationSignal,
    ): Cursor?

    /** To read [uri], whatever its type. */
    fun openTyped(
        uri: Uri,
        signal: CancellationSignal,
    ): AssetFileDescriptor?

    /** To write [uri] in [mode]. */
    fun openAsset(
        uri: Uri,
        mode: String,
        signal: CancellationSignal,
    ): AssetFileDescriptor?

    fun call(
        method: String,
        extras: Bundle,
    ): Bundle?
}

/** [ProviderClient] on the device. */
private class DeviceClient(
    private val client: ContentProviderClient,
) : ProviderClient {
    override fun query(
        uri: Uri,
        columns: Array<String>,
        filter: Bundle?,
        signal: CancellationSignal,
    ): Cursor? = client.query(uri, columns, filter, signal)

    override fun openTyped(
        uri: Uri,
        signal: CancellationSignal,
    ): AssetFileDescriptor? = client.openTypedAssetFile(uri, "*/*", null, signal)

    override fun openAsset(
        uri: Uri,
        mode: String,
        signal: CancellationSignal,
    ): AssetFileDescriptor? = client.openAssetFile(uri, mode, signal)

    override fun call(
        method: String,
        extras: Bundle,
    ): Bundle? = client.call(method, null, extras)

    override fun close() = client.close()
}

/**
 * The only door to another app's provider: no other code of the app calls one (`ForeignProvidersGuardTest`).
 *
 * Android ends every process that holds a **stable** reference to a provider whose process dies, and the calls of
 * `ContentResolver` take one: a descriptor and a cursor keep it until they are closed, and a call for as long as it
 * lasts. The app's main process, with the DNS filter in it, would go with any app that dies while its document is read.
 * So every call goes through an **unstable** client, and a provider that dies is a failure like any other: a dead or
 * absent provider, or one that gives nothing, is an [IOException]. It is not asked a second time by another way.
 *
 * A client lives as long as what it gave, and is closed once, after it: Android keeps the provider's process important
 * while we use it, and it may still be writing its pipe.
 *
 * These are blocking calls that the calling thread cannot interrupt: only ever on the threads of a [BoundedCalls].
 */
@Suppress("TooManyFunctions") // One per thing that is asked of a provider, and the steps they share.
class ForeignProviders internal constructor(
    /** An unstable client of the provider of this URI; null if there is none. */
    private val acquire: (Uri) -> ProviderClient?,
) {
    /** The documents with a write or a delete inside their provider, once for each. */
    private val inside = mutableListOf<String>()

    constructor(resolver: ContentResolver) :
        this({ uri -> resolver.acquireUnstableContentProviderClient(uri)?.let(::DeviceClient) })

    /** Queries [uri]: what [read] takes from its [columns]; null if its provider gives no cursor. */
    fun <T> look(
        uri: Uri,
        columns: Array<String>,
        signal: CancellationSignal,
        filter: Bundle? = null,
        read: (Cursor) -> T,
    ): T? = answered { client(uri).use { client -> client.query(uri, columns, filter, signal)?.use(read) } }

    /**
     * The version of the volume [name] of MediaStore, whose provider answers [uri], with the call that
     * `MediaStore.getVersion` sends; null if it does not say.
     */
    fun volumeVersion(
        uri: Uri,
        name: String,
    ): String? {
        val extras = Bundle().apply { putString(Intent.EXTRA_TEXT, name) }
        return answered { client(uri).use { it.call(GET_VERSION, extras) } }?.getString(Intent.EXTRA_TEXT)
    }

    /** [uri] opened read-only. Closing the descriptor closes the client too. */
    fun open(
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor {
        val client = client(uri)
        var given = false
        try {
            val whole = answered { whole(client.openTyped(uri, signal)) }
            return HeldDescriptor(whole, client).also { given = true }
        } finally {
            if (!given) client.close()
        }
    }

    /**
     * Opens [uri] for writing, gives it to [write] and closes it: a failure of the close is thrown (a provider may
     * commit only then). The mode is the first of [WRITE_MODES] that the provider does not refuse with
     * `IllegalArgumentException`, `UnsupportedOperationException` or `FileNotFoundException`.
     */
    fun write(
        uri: Uri,
        signal: CancellationSignal,
        write: (ParcelFileDescriptor) -> Unit,
    ) = within(uri, signal) { client(uri).use { client -> openToWrite(client, uri, signal).use(write) } }

    private fun openToWrite(
        client: ProviderClient,
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor {
        for (mode in WRITE_MODES.dropLast(1)) {
            val refused =
                try {
                    return answered { whole(client.openAsset(uri, mode, signal)) }
                } catch (e: IllegalArgumentException) {
                    e
                } catch (e: UnsupportedOperationException) {
                    e
                } catch (e: FileNotFoundException) {
                    e
                }
            safeLog("provider: mode $mode refused, trying another", refused)
        }
        return answered { whole(client.openAsset(uri, WRITE_MODES.last(), signal)) }
    }

    /**
     * Asks the provider of [uri] to delete it, with the call that `DocumentsContract.deleteDocument` sends. True only
     * if the provider answered, which that method does not say: a provider that does not know the call gives null. One
     * that answers and does not delete is believed.
     */
    fun delete(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean {
        val extras = Bundle().apply { putParcelable(EXTRA_URI, uri) }
        val reply =
            within(uri, signal) { answered { client(uri).use { client -> client.call(DELETE_DOCUMENT, extras) } } }
        return reply != null
    }

    /**
     * Whether a write or a delete of [uri] is still inside its provider, although nobody waits for it any more: it may
     * change the document at any moment. Not known: the calls of a process that died, and what a provider does with
     * the document after it has answered.
     */
    fun inside(uri: Uri): Boolean = synchronized(inside) { document(uri) in inside }

    /**
     * Runs [call], which changes [uri], as one that is [inside] its provider until it returns, on this very thread. It
     * does not begin once [signal] was cancelled: whoever stopped waiting may have asked already.
     */
    private inline fun <T> within(
        uri: Uri,
        signal: CancellationSignal,
        call: () -> T,
    ): T {
        val document = document(uri)
        synchronized(inside) { inside += document }
        try {
            signal.throwIfCanceled()
            return call()
        } finally {
            synchronized(inside) { inside -= document }
        }
    }

    /** What tells one document from another: its URI in a folder's tree and its own one are the same document. */
    fun document(uri: Uri): String =
        try {
            // An authority may name its user («0@»); a document's id may have any character.
            uri.authority.orEmpty().substringAfterLast('@') + "\n" + DocumentsContract.getDocumentId(uri)
        } catch (_: IllegalArgumentException) {
            uri.toString()
        }

    private fun client(uri: Uri): ProviderClient = acquire(uri) ?: throw IOException("no provider")

    /** Runs [call]; a provider that died is an [IOException], never a [RemoteException] that nobody expects. */
    private inline fun <T> answered(call: () -> T): T =
        try {
            call()
        } catch (e: RemoteException) {
            throw IOException("the provider died", e)
        }

    /**
     * The descriptor of a whole file. A part of one (an offset, or a length that is known) is refused and closed: a
     * plain [IOException], for the document is there, and no mode was refused.
     */
    private fun whole(given: AssetFileDescriptor?): ParcelFileDescriptor {
        if (given == null) throw IOException("no descriptor")
        if (given.startOffset == 0L && given.declaredLength < 0) return given.parcelFileDescriptor
        try {
            given.close()
        } catch (e: IOException) {
            safeLog("provider: a part of a file not closed", e)
        }
        throw IOException("not a whole file")
    }

    /** [whole] with the [client] that gave it, closed right after it, once, whoever closes it and however often. */
    private class HeldDescriptor(
        whole: ParcelFileDescriptor,
        private val client: ProviderClient,
    ) : ParcelFileDescriptor(whole) {
        private val closed = AtomicBoolean()

        override fun close() {
            try {
                super.close()
            } finally {
                if (closed.compareAndSet(false, true)) client.close()
            }
        }
    }

    internal companion object {
        /** `DocumentsContract.METHOD_DELETE_DOCUMENT` and `EXTRA_URI`, which are hidden. */
        const val DELETE_DOCUMENT = "android:deleteDocument"
        const val EXTRA_URI = "uri"

        /**
         * How a document is opened for writing, in this order: `"rw"` never empties it, `"w"` does not on Android but
         * may in some provider, and `"wt"` does, for a provider that takes no other.
         */
        private val WRITE_MODES = listOf("rw", "w", "wt")

        /** `MediaStore.GET_VERSION_CALL`, which is hidden. */
        const val GET_VERSION = "get_version"
    }
}
