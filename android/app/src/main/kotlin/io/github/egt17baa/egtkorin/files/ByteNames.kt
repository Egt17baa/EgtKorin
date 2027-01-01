// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.safeLog
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Files whose name is not text (bytes that are not UTF-8: Android 14 and 15 let any app make one). No path of text
 * names them, so the app gives them a path of its own: the folder's, and instead of the name [MARK] and its bytes in
 * hexadecimal. It is longer than any name can be, so it is never the path of another file: whoever does not know of
 * it cannot open it. It sorts after every name of its folder. What is under a folder of these is named the same way.
 *
 * They are read and analysed like any other file. They are never moved: the quarantine could not put them back.
 */
@Suppress("TooManyFunctions") // The one place that knows the form of these paths.
object ByteNames {
    /** How they are listed and opened; tests give their own. */
    @Volatile
    var reader: ByteNameReader = NativeByteNames(KorinNative::nativeListNames, KorinNative::nativeOpenName)

    /** More than 255 bytes, and than 255 units: no file system has such a name. */
    private val MARK = String(Character.toChars(Character.MAX_CODE_POINT)).repeat(128)
    private val HEX = Regex("([0-9a-f]{2}){1,255}")

    /** The name that the app gives to the one of [hex]. */
    fun named(hex: String): String = MARK + hex

    /** The bytes of [name], in hexadecimal, if the app gave it. */
    private fun bytesOf(name: String): String? {
        val rest = name.removePrefix(MARK)
        return rest.takeIf { it.length < name.length && HEX.matches(it) }
    }

    /** Whether [hex] is the bytes of a name. */
    internal fun bytes(hex: String): Boolean = HEX.matches(hex)

    /** Whether something in [path] is named by its bytes. */
    fun holds(path: String): Boolean = MARK in path

    /** [name] as it may be shown: as text, with U+FFFD where it is not. */
    fun shown(name: String): String =
        bytesOf(name)?.let { hex -> String(hex.chunked(2) { it.toString().toInt(HEXADECIMAL).toByte() }.toByteArray()) }
            ?: name

    /** The last folder of [path] that has a path of text. */
    fun textFolder(path: String): File {
        var folder = File(path)
        while (holds(folder.path)) folder = folder.parentFile ?: break
        return folder
    }

    /**
     * What is in [dir]: of a folder of text, only what is not ([NamedByBytes]); of any other, everything. Null: it
     * could not be read.
     */
    fun list(dir: File): NamesRead? = attempt("list") { reader.list(textFolder(dir.path), steps(dir), holds(dir.path)) }

    /** The names of all that is in [dir], a folder of text only if [child] is not; null: not known, or not all. */
    internal fun names(
        dir: File,
        child: String,
        ofText: (File) -> List<String>?,
    ): List<String>? =
        if (bytesOf(child) == null && !holds(dir.path)) {
            ofText(dir)
        } else {
            list(dir)?.takeIf { it.complete }?.entries?.map { it.name }
        }

    /** Opens the file at [file], which [holds]; throws [IOException] if it cannot. */
    fun open(file: File): ParcelFileDescriptor =
        attempt("open") { reader.open(textFolder(file.path), steps(file)) } ?: throw IOException("not opened")

    /** What the file at [file] is now, asked to its descriptor; null: it cannot be opened. */
    fun identity(file: File): FileIdentity? =
        attempt("stat") {
            reader.open(textFolder(file.path), steps(file)).use { FileIdentities.of(Os.fstat(it.fileDescriptor)) }
        }

    /** The names below the last folder of text, by their bytes in hexadecimal. */
    private fun steps(file: File): List<String> {
        val folder = textFolder(file.path)
        return generateSequence(file) { it.parentFile }
            .takeWhile { it != folder }
            .map { bytesOf(it.name) ?: hexOf(it.name) }
            .toList()
            .reversed()
    }

    private fun hexOf(name: String): String = name.toByteArray().joinToString("") { "%02x".format(it) }

    /** The name of [hex] in a path: itself if it is text. */
    internal fun nameOf(hex: String): String {
        val bytes = hex.chunked(2) { it.toString().toInt(HEXADECIMAL).toByte() }.toByteArray()
        return try {
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            named(hex)
        }
    }

    @Suppress("TooGenericExceptionCaught") // The engine, the system or what it answered: it is not read.
    private fun <T> attempt(
        what: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: Exception) {
            safeLog("names by bytes: $what failed", e)
            null
        } catch (e: LinkageError) {
            safeLog("names by bytes: $what failed", e)
            null
        }

    private const val HEXADECIMAL = 16
}

/** An entry of a folder by its bytes: its [name] in a path ([ByteNames]), and what it is. */
data class NamedByBytes(
    val name: String,
    val kind: Kind,
) {
    enum class Kind { FILE, FOLDER, OTHER }
}

/** What a folder has; not [complete]: there may be more. */
data class NamesRead(
    val entries: List<NamedByBytes>,
    val complete: Boolean,
)

/** Lists and opens by bytes, from [folder], which has a path of text, down the names of `steps`, in hexadecimal. */
interface ByteNameReader {
    /** What is in the folder that [steps] lead to: with [all], everything; else, only what is not text. */
    fun list(
        folder: File,
        steps: List<String>,
        all: Boolean,
    ): NamesRead

    /** The file that [steps] lead to. */
    fun open(
        folder: File,
        steps: List<String>,
    ): ParcelFileDescriptor
}

/** [ByteNameReader] of the engine. Each folder is opened from the one before, and never through a link. */
internal class NativeByteNames(
    private val listNames: (dir: Int, all: Boolean, budgetMs: Long) -> String,
    private val openName: (dir: Int, name: String, folder: Boolean) -> Int,
    private val openFolder: (File) -> ParcelFileDescriptor = ::folder,
    private val adopt: (Int) -> ParcelFileDescriptor = ParcelFileDescriptor::adoptFd,
) : ByteNameReader {
    override fun list(
        folder: File,
        steps: List<String>,
        all: Boolean,
    ): NamesRead =
        under(folder, steps).use { dir ->
            read(listNames(dir.fd, all, BUDGET_MS))
        }

    override fun open(
        folder: File,
        steps: List<String>,
    ): ParcelFileDescriptor {
        val last = steps.last()
        return under(folder, steps.dropLast(1)).use { dir -> adopt(openName(dir.fd, last, false)) }
    }

    private fun under(
        folder: File,
        steps: List<String>,
    ): ParcelFileDescriptor {
        val first = openFolder(folder)
        return steps.fold(first) { dir, step -> dir.use { adopt(openName(it.fd, step, true)) } }
    }

    private fun kind(said: Any?): NamedByBytes.Kind =
        when (said) {
            "file" -> NamedByBytes.Kind.FILE
            "dir" -> NamedByBytes.Kind.FOLDER
            "other" -> NamedByBytes.Kind.OTHER
            else -> throw IOException("an unknown kind of entry")
        }

    /** The engine's answer; anything else than its form is a failure. */
    private fun read(json: String): NamesRead {
        val root = MiniJson.parse(json) as? Map<*, *>
        val entries = (root?.get("entries") as? List<*>)?.map(::entry) ?: throw IOException("names: entries")
        val complete = root["complete"] as? Boolean ?: throw IOException("names: complete")
        return NamesRead(entries, complete)
    }

    private fun entry(value: Any?): NamedByBytes {
        val entry = value as? Map<*, *>
        val hex = (entry?.get("name") as? String)?.takeIf(ByteNames::bytes) ?: throw IOException("names: name")
        return NamedByBytes(ByteNames.nameOf(hex), kind(entry["kind"]))
    }

    private companion object {
        const val BUDGET_MS = 30_000L

        /** Without following it if it is a link, nor waiting for it if it is a pipe; only a folder can be listed. */
        fun folder(dir: File): ParcelFileDescriptor {
            val careful = OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK or OsConstants.O_CLOEXEC
            val flags = OsConstants.O_RDONLY or careful
            val fd =
                try {
                    Os.open(dir.path, flags, 0)
                } catch (e: ErrnoException) {
                    throw IOException("a folder was not opened", e)
                }
            return try {
                ParcelFileDescriptor.dup(fd)
            } finally {
                Os.close(fd)
            }
        }
    }
}
