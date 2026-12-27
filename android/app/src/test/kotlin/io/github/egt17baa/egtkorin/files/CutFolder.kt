// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.File
import java.io.IOException
import java.net.URI
import java.nio.channels.SeekableByteChannel
import java.nio.file.AccessMode
import java.nio.file.CopyOption
import java.nio.file.DirectoryIteratorException
import java.nio.file.DirectoryStream
import java.nio.file.FileStore
import java.nio.file.FileSystem
import java.nio.file.LinkOption
import java.nio.file.OpenOption
import java.nio.file.Path
import java.nio.file.PathMatcher
import java.nio.file.WatchService
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileAttribute
import java.nio.file.attribute.FileAttributeView
import java.nio.file.attribute.UserPrincipalLookupService
import java.nio.file.spi.FileSystemProvider

/**
 * A folder whose storage fails once its [first] name was read, as a card that is pulled out: [list] gives what it read
 * and says nothing, as Java's does, and the stream of `Files.newDirectoryStream` throws.
 */
class CutFolder(
    private val first: String,
) : File("/cut") {
    override fun list(): Array<String> = arrayOf(first)

    override fun toPath(): Path = Folder(super.toPath())

    private inner class Folder(
        private val real: Path,
    ) : Path by real {
        override fun getFileSystem(): FileSystem = CutFileSystem(CutProvider(real.resolve(first)))
    }
}

/** Gives [first] and then fails. */
private class CutStream(
    private val first: Path,
) : DirectoryStream<Path> {
    override fun iterator(): MutableIterator<Path> =
        object : MutableIterator<Path> {
            private var read = false

            override fun hasNext(): Boolean = if (read) throw DirectoryIteratorException(IOException("EIO")) else true

            override fun next(): Path = first.also { read = true }

            override fun remove() = unused()
        }

    override fun close() = Unit
}

private fun unused(): Nothing = throw UnsupportedOperationException("only a stream of names")

/** Only its [provider] is asked for. */
private class CutFileSystem(
    private val provider: FileSystemProvider,
) : FileSystem() {
    override fun provider(): FileSystemProvider = provider

    override fun close() = Unit

    override fun isOpen(): Boolean = true

    override fun isReadOnly(): Boolean = true

    override fun getSeparator(): String = "/"

    override fun getRootDirectories(): Iterable<Path> = unused()

    override fun getFileStores(): Iterable<FileStore> = unused()

    override fun supportedFileAttributeViews(): Set<String> = unused()

    override fun getPath(
        first: String,
        vararg more: String,
    ): Path = unused()

    override fun getPathMatcher(syntaxAndPattern: String): PathMatcher = unused()

    override fun getUserPrincipalLookupService(): UserPrincipalLookupService = unused()

    override fun newWatchService(): WatchService = unused()
}

/** Only [newDirectoryStream] answers. */
@Suppress("TooManyFunctions") // Every one that the class asks for.
private class CutProvider(
    private val first: Path,
) : FileSystemProvider() {
    override fun newDirectoryStream(
        dir: Path,
        filter: DirectoryStream.Filter<in Path>,
    ): DirectoryStream<Path> = CutStream(first)

    override fun getScheme(): String = "cut"

    override fun newFileSystem(
        uri: URI,
        env: Map<String, *>,
    ): FileSystem = unused()

    override fun getFileSystem(uri: URI): FileSystem = unused()

    override fun getPath(uri: URI): Path = unused()

    override fun newByteChannel(
        path: Path,
        options: Set<OpenOption>,
        vararg attrs: FileAttribute<*>,
    ): SeekableByteChannel = unused()

    override fun createDirectory(
        dir: Path,
        vararg attrs: FileAttribute<*>,
    ) = unused()

    override fun delete(path: Path) = unused()

    override fun copy(
        source: Path,
        target: Path,
        vararg options: CopyOption,
    ) = unused()

    override fun move(
        source: Path,
        target: Path,
        vararg options: CopyOption,
    ) = unused()

    override fun isSameFile(
        path: Path,
        path2: Path,
    ): Boolean = unused()

    override fun isHidden(path: Path): Boolean = unused()

    override fun getFileStore(path: Path): FileStore = unused()

    override fun checkAccess(
        path: Path,
        vararg modes: AccessMode,
    ) = unused()

    override fun <V : FileAttributeView> getFileAttributeView(
        path: Path,
        type: Class<V>,
        vararg options: LinkOption,
    ): V = unused()

    override fun <A : BasicFileAttributes> readAttributes(
        path: Path,
        type: Class<A>,
        vararg options: LinkOption,
    ): A = unused()

    override fun readAttributes(
        path: Path,
        attributes: String,
        vararg options: LinkOption,
    ): Map<String, Any> = unused()

    override fun setAttribute(
        path: Path,
        attribute: String,
        value: Any,
        vararg options: LinkOption,
    ) = unused()
}
