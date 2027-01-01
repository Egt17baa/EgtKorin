// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * One door for the calls to another app's provider ([ForeignProviders]): a call by any other way may hold a stable
 * reference, and then Android ends EgtKorin's process when that provider's process dies. It reads the code as text, so
 * it knows only the names of [CALLS], and those of [CHANGES] when they are asked of a resolver. What is not a
 * provider's is in [ALLOWED], a line at a time, with its reason.
 */
class ForeignProvidersGuardTest {
    private val root = File("src/main/kotlin/io/github/egt17baa/egtkorin")

    /**
     * [text] without its comments, on the same lines. The texts are read first, so that one with the start of a comment
     * in it does not hide the code after it; they stay, because a template has code inside.
     */
    private fun code(text: String): String =
        TEXT_OR_COMMENT.replace(text) { m ->
            if (m.value.startsWith("/")) " " + m.value.filter { it == '\n' } else m.value
        }

    /** The lines of [text] that call a provider. */
    private fun calls(text: String): List<String> {
        val code = code(text)
        val lines = text.lines()
        val resolvers = RESOLVER.findAll(code).map { m -> m.groupValues.drop(1).first { it.isNotEmpty() } }
        val names = (resolvers + "\\w*[rR]esolver").distinct().joinToString("|")
        val changes = Regex("""\b(?:$names)(?:\(\))?\s*(?:!!\s*)?(?:\?\.|\.|::)\s*(?:$CHANGES)\b""")
        return (CALLS.findAll(code) + changes.findAll(code))
            .map { m -> code.substring(0, m.range.last + 1).count { it == '\n' } }
            .distinct()
            .map { lines[it].trim() }
            .toList()
    }

    @Test
    fun only_the_door_calls_a_provider() {
        val sources = root.walk().filter { it.extension == "kt" || it.extension == "java" }.toList()
        assertTrue("the sources are read: ${sources.size}", sources.size > MIN_FILES)
        val found =
            sources
                .filter { it != File(root, DOOR) }
                .flatMap { file -> calls(file.readText()).map { file.relativeTo(root).path to it } }
        assertEquals("call it through $DOOR", emptyList<Any>(), found - ALLOWED.keys)
        assertEquals("an exception that is no more", emptySet<Any>(), ALLOWED.keys - found.toSet())
    }

    /** The door itself never takes a stable reference, nor asks the resolver to open, query or call. */
    @Test
    fun the_door_takes_only_unstable_clients() {
        val door = File(root, DOOR)
        assertTrue("$DOOR is there", door.isFile)
        val code = code(door.readText())
        val ofResolver = Regex("""\bresolver\s*(?:\?\.|\.|::)\s*(\w+)""").findAll(code).map { it.groupValues[1] }
        assertEquals(listOf("acquireUnstableContentProviderClient"), ofResolver.toList())
        val stable = Regex("""\bacquire(?:ContentProviderClient|Provider)\b""").findAll(code).map { it.value }
        assertEquals(emptyList<String>(), stable.toList())
    }

    @Test
    fun each_way_to_call_a_provider_is_seen() {
        val ways =
            listOf(
                "resolver.openFileDescriptor(uri, \"r\")",
                "resolver.openInputStream(uri)",
                "resolver.openOutputStream(uri)",
                "resolver.openAssetFileDescriptor(uri, \"r\")",
                "resolver.openTypedAssetFileDescriptor(uri, \"*/*\", null)",
                "resolver.openFile(uri, \"r\", null)",
                "resolver.acquireContentProviderClient(uri)",
                "resolver.acquireUnstableContentProviderClient(uri)",
                "resolver.loadThumbnail(uri, size, null)",
                "DocumentsContract.deleteDocument(resolver, uri)",
                "DocumentsContract.getDocumentThumbnail(resolver, uri, size, null)",
                "resolver.query(uri, null, null, null, null)",
                "resolver\n    ?.query(uri, null, null, null, null)",
                "val ask = resolver::query",
                "resolver.call(uri, \"x\", null, null)",
                "val slashes = \"//\"; resolver.query(uri, null, null, null, null)",
                "val inside = \"\${resolver.getType(uri)}\"",
                "ContentResolver.wrap(client)",
                "resolver.insert(uri, values)",
                "context.contentResolver.update(uri, values, null)",
                "context.contentResolver\n    ?.delete(uri, null, null)",
                "context.getContentResolver().refresh(uri, null, null)",
                "resolver.bulkInsert(uri, rows)",
                "resolver.applyBatch(authority, operations)",
                "val other: ContentResolver = given; other.delete(uri, null, null)",
                "val other = context.contentResolver; other.insert(uri, values)",
                "resolver.getStreamTypes(uri, \"*/*\")",
                "ImageDecoder.createSource(resolver, uri)",
                "player.setDataSource(context, uri)",
            )
        assertEquals("not seen", emptyList<String>(), ways.filter { calls("fun f() {\n    $it\n}").isEmpty() })
        val none = "/** `resolver.query(x)` */ // resolver.call(x)\nCharacter.getType(c)"
        assertEquals(emptyList<String>(), calls(none))
        assertEquals(emptyList<String>(), calls("DocumentsContract.isDocumentUri(context, uri)"))
        assertEquals("a file's, a row's", emptyList<String>(), calls("file.delete(); dao.insert(row)"))
    }

    private companion object {
        const val DOOR = "files/ForeignProviders.kt"
        const val MIN_FILES = 50

        val TEXT_OR_COMMENT =
            Regex(
                "\"\"\".*?\"\"\"|\"(?:\\\\.|[^\"\\\\\n])*\"|'(?:\\\\.|[^'\\\\\n])+'|/\\*.*?\\*/|//[^\n]*",
                RegexOption.DOT_MATCHES_ALL,
            )

        val CALLS =
            Regex(
                """\b(?:open(?:File|Asset(?:File)?|TypedAsset(?:File)?|AssetFile|TypedAssetFile)(?:Descriptor)?""" +
                    """|open(?:Input|Output)Stream|acquire(?:Unstable)?ContentProviderClient|loadThumbnail""" +
                    """|(?:delete|create|rename|copy|move|remove)Document|getDocument(?:Thumbnail|Metadata)""" +
                    """|findDocumentPath|createWebLinkIntent|ejectRoot""" +
                    """|getStreamTypes|createSource|setDataSource)\b""" +
                    """|(?:\.|::)\s*(?:query|call)\b|(?<!\bCharacter)\.getType\(|\bContentResolver\.wrap\b""",
            )

        /** Names that files, rows and lists have too: a provider's only when a resolver is asked. */
        const val CHANGES = "insert|bulkInsert|update|delete|refresh|applyBatch"

        /** A name that a file gives to a resolver, by its type or by where it comes from. */
        val RESOLVER = Regex("""\b(\w+)\s*:\s*ContentResolver\b|\bval\s+(\w+)\s*=\s*[\w.]*\bcontentResolver\b""")

        private const val IN_MEMORY = "val source = ImageDecoder.createSource(ByteBuffer.wrap(bytes, 0, length))"
        private const val OWN_THREADS = "BoundedCalls: the app's own threads, whose work goes through the door"

        /** Each line, exactly, that has one of these names and calls no provider: file and line, and why. */
        val ALLOWED: Map<Pair<String, String>, String> =
            listOf(
                "files/ProviderGate.kt" to "): T = bounded.call(budgetMs, onAbandon, discard, work)",
                "files/SaveAsRestore.kt" to "calls.call(lookBudgetMs) { signal ->",
                "files/SaveAsRestore.kt" to "calls.call(callBudgetMs) { signal -> documents.name(uri, signal) }",
                "files/Quarantine.kt" to
                    "foreign.call(saveBudgetMs) { signal -> fs.writeIntoEmpty(document, stored(row), signal, write) }",
                "check/QrReader.kt" to
                    "gate.call(timeoutMs, discard = { pfd: ParcelFileDescriptor -> pfd.close() }) { signal ->",
                "report/ReportFile.kt" to "calls.call(budgetMs, work = work)",
                "files/MediaStoreLook.kt" to "calls.call(BUDGET_MS) { signal -> ask(watched, signal) }",
            ).associateWith { OWN_THREADS } +
                mapOf(
                    ("analyzer/QrImageDecoder.kt" to IN_MEMORY) to "bytes already read, in the analyzer: no URI",
                )
    }
}
