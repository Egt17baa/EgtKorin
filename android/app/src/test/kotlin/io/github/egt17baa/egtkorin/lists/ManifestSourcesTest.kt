// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.Formats
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Plan 5c Task 23b: a known match names the sources the installed signed manifest gives for its `hashes`
 * list, and only those; with none known, the sentence has no parenthesis. Never a fixed list of names.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ManifestSourcesTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    private val hashesFile = "hashes-0123456789abcdef.khs"
    private val phishingFile = "phishing-fedcba9876543210.kfl"

    private fun source(name: String) = """{"name":"$name","url":"https://example.org/$name","license":"MIT"}"""

    private fun entry(
        kind: String,
        file: String,
        vararg names: String,
    ) = """{"id":"$kind","kind":"$kind","file":"$file","sha256":"${"0".repeat(HEX)}","size":1,""" +
        """"sources":[${names.joinToString(",") { source(it) }}]}"""

    /** A generation directory with [manifest] and an empty file for each list of [files]; its [ActiveLists]. */
    private fun generation(
        manifest: String,
        files: Map<String, String> = mapOf(HASHES_KIND to hashesFile),
    ): ActiveLists {
        val dir = tmp.newFolder()
        File(dir, ListFileNames.MANIFEST).writeText(manifest)
        val written = files.mapValues { (_, name) -> File(dir, name).apply { writeBytes(ByteArray(1)) } }
        return ActiveLists(GENERATED_AT, written)
    }

    private fun manifest(vararg entries: String) =
        """{"format":1,"generated_at":"2026-12-20T00:00:00Z","lists":[${entries.joinToString(",")}]}"""

    private fun sentence(names: List<String>) =
        knownMatchSentence(
            context.resources,
            R.string.files_known_match_sentence,
            R.string.files_known_match_sentence_no_sources,
            names,
        )

    @Test
    fun manifest_sources_reads_any_kind() {
        val lists =
            generation(
                manifest(
                    entry("phishing", phishingFile, "CERT Polska"),
                    entry(HASHES_KIND, hashesFile, "ESET", "Echap"),
                ),
                mapOf("phishing" to phishingFile, HASHES_KIND to hashesFile),
            )

        assertEquals(listOf("CERT Polska"), manifestSources(lists, "phishing"))
        assertEquals(listOf("ESET", "Echap"), manifestSources(lists, HASHES_KIND))
        assertEquals(listOf("ESET", "Echap"), knownMatchSources(lists))
        assertEquals(emptyList<String>(), manifestSources(lists, "malware"))
    }

    @Test
    fun manifest_sources_are_empty_when_nothing_is_known() {
        assertEquals(emptyList<String>(), knownMatchSources(null))
        // No manifest beside the lists.
        val bare = generation(manifest(entry(HASHES_KIND, hashesFile, "ESET")))
        File(bare.files.getValue(HASHES_KIND).parentFile, ListFileNames.MANIFEST).delete()
        assertEquals(emptyList<String>(), knownMatchSources(bare))
        // Not JSON, no sources, a source without a name, an entry for another file, two entries of the kind.
        val cases =
            listOf(
                "not json",
                manifest(entry(HASHES_KIND, hashesFile)),
                manifest(entry(HASHES_KIND, hashesFile, "ESET").replace(""""name":"ESET",""", "")),
                manifest(entry(HASHES_KIND, "hashes-ffffffffffffffff.khs", "ESET")),
                manifest(entry(HASHES_KIND, hashesFile, "ESET"), entry(HASHES_KIND, hashesFile, "Echap")),
                manifest(entry(HASHES_KIND, hashesFile, " ")),
            )
        cases.forEach { assertEquals(it, emptyList<String>(), knownMatchSources(generation(it))) }
    }

    /** The licence is that of each source; one that cannot be read does not take the name with it. */
    @Test
    fun licensed_sources_give_each_name_with_its_licence() {
        val both = manifest(entry(HASHES_KIND, hashesFile, "ESET", "Echap"))
        assertEquals(
            listOf(LicensedSource("ESET", "MIT"), LicensedSource("Echap", "MIT")),
            licensedSources(generation(both), HASHES_KIND),
        )
        for (license in listOf("", ""","license":"  """", ""","license":7""")) {
            val one = both.replaceFirst(""","license":"MIT"""", license)
            assertEquals(
                license,
                listOf(LicensedSource("ESET", null), LicensedSource("Echap", "MIT")),
                licensedSources(generation(one), HASHES_KIND),
            )
        }
        val nameless = both.replaceFirst(""""name":"ESET"""", """"name":"  """")
        assertNotEquals(both, nameless)
        val none = licensedSources(generation(nameless), HASHES_KIND)
        assertEquals("one without a name", emptyList<LicensedSource>(), none)
        assertEquals(emptyList<LicensedSource>(), licensedSources(generation(both), STALKERWARE_KIND))
        assertEquals(emptyList<LicensedSource>(), licensedSources(null, HASHES_KIND))
    }

    @Test
    fun known_match_sentence_names_only_manifest_sources() {
        val lists = generation(manifest(entry(HASHES_KIND, hashesFile, "ESET")))

        val text = sentence(knownMatchSources(lists))
        assertEquals("This file matches a sample in the known-malware list (list sources: ESET)", text)
        assertFalse(text, "Talos" in text || "Echap" in text)
    }

    @Test
    @Config(qualifiers = "es")
    fun known_match_sentence_joins_names_the_way_of_the_language() {
        assertEquals(
            "Este archivo coincide con una muestra de la lista de malware conocido " +
                "(fuentes de la lista: ESET, Cisco Talos y Echap)",
            sentence(listOf("ESET", "Cisco Talos", "Echap")),
        )
    }

    /** Task 23c: the sources line joins the names of the list's kind with the language's «y», then the date. */
    @Test
    @Config(qualifiers = "es")
    fun list_sources_line_joins_the_way_of_the_language() {
        val installed =
            generation(
                manifest(entry("phishing", phishingFile, "CERT Polska", "Otra Fuente")),
                mapOf("phishing" to phishingFile),
            )
        val date = Formats.date(GENERATED_AT)
        val res = context.resources

        assertEquals(
            "Fuentes de la lista: CERT Polska y Otra Fuente · listas del $date",
            listSourcesLine(res, installed, "phishing"),
        )
        assertEquals("Listas del $date", listSourcesLine(res, installed, "malware"))
        assertEquals("Listas del $date", listSourcesLine(res, installed, null))
        assertEquals(null, listSourcesLine(res, null, "phishing"))
        // Review of Task 22, M-1: the same line from names and a date of another generation (the check's own).
        assertEquals(
            "Fuentes de la lista: CERT Polska y Otra Fuente · listas del $date",
            sourcesLine(res, listOf("CERT Polska", "Otra Fuente"), GENERATED_AT),
        )
        assertEquals("Listas del $date", sourcesLine(res, emptyList(), GENERATED_AT))
    }

    /**
     * FP-7 round 2: a «Peligro» from the copy kept for a withheld kind names the sources and the date
     * of the signed manifest kept with that copy (`kept-<kind>.manifest.json`), never those of the active generation,
     * whose manifest here gives other sources and another date. No readable date for the copy: no line at all.
     */
    @Test
    @Config(qualifiers = "es")
    fun kept_copy_line_takes_the_sources_and_date_of_its_own_manifest() {
        val malwareFile = "malware-0123456789abcdef.kfl"
        val installed =
            generation(
                manifest(
                    entry("phishing", phishingFile, "CERT Polska"),
                    entry("malware", malwareFile, "Fuente Activa"),
                ),
                mapOf("phishing" to phishingFile),
            )
        val dir = installed.files.getValue("phishing").parentFile
        val copy = File(dir, malwareFile).apply { writeBytes(ByteArray(1)) }
        val keptEntry = entry("malware", malwareFile, "URLhaus")
        File(dir, ListFileNames.keptManifest("malware")).writeText(
            """{"format":1,"generated_at":"2026-11-30T00:00:00Z","lists":[$keptEntry]}""",
        )
        val keptAt = GENERATED_AT - 20 * 24 * 3600
        val lists =
            installed.copy(
                named = setOf("phishing"),
                withheld = setOf("malware"),
                kept = mapOf("malware" to copy),
                keptAt = mapOf("malware" to keptAt),
            )
        val res = context.resources

        assertEquals(ListOrigin(listOf("URLhaus"), keptAt), listOrigin(lists, "malware"))
        assertEquals(
            "Fuentes de la lista: URLhaus · listas del ${Formats.date(keptAt)}",
            listSourcesLine(res, lists, "malware"),
        )
        // The active generation's own lists keep its sources and date.
        assertEquals(ListOrigin(listOf("CERT Polska"), GENERATED_AT), listOrigin(lists, "phishing"))
        // The kept copy's manifest unreadable: only its date; no date: no line (never the active generation's).
        File(dir, ListFileNames.keptManifest("malware")).writeText("not json")
        assertEquals("Listas del ${Formats.date(keptAt)}", listSourcesLine(res, lists, "malware"))
        assertEquals(null, listSourcesLine(res, lists.copy(keptAt = emptyMap()), "malware"))
        assertEquals(null, listOrigin(lists.copy(keptAt = emptyMap()), "malware"))
    }

    /**
     * FP-7 round 3 (review m-r2-1): a withheld kind whose kept copy is no longer loaded (dropped,
     * stale or never there) takes neither the active generation's sources nor its date: no line at all.
     */
    @Test
    @Config(qualifiers = "es")
    fun withheld_kind_without_its_copy_names_no_date() {
        val installed =
            generation(
                manifest(
                    entry("phishing", phishingFile, "CERT Polska"),
                    entry("malware", "malware-0123456789abcdef.kfl", "Fuente Activa"),
                ),
                mapOf("phishing" to phishingFile),
            )
        val lists = installed.copy(named = setOf("phishing"), withheld = setOf("malware"))

        assertEquals(null, listOrigin(lists, "malware"))
        assertEquals(null, listSourcesLine(context.resources, lists, "malware"))
        assertEquals(ListOrigin(listOf("CERT Polska"), GENERATED_AT), listOrigin(lists, "phishing"))
    }

    /** Review M-4: the sources go only to a match of the installed generation; another or unknown: none. */
    @Test
    fun hash_sources_name_only_a_match_of_the_installed_generation() {
        val installed = generation(manifest(entry(HASHES_KIND, hashesFile, "ESET")))
        val known = hashSources(installed)

        assertEquals(HashSources(GENERATED_AT, listOf("ESET")), known)
        assertEquals(listOf("ESET"), known.forMatchAt(GENERATED_AT))
        assertEquals(emptyList<String>(), known.forMatchAt(GENERATED_AT - 1))
        assertEquals(emptyList<String>(), known.forMatchAt(null))
        assertEquals(HashSources(), hashSources(null))
        assertEquals(emptyList<String>(), HashSources(null, listOf("ESET")).forMatchAt(null))
    }

    /** That there never was such a list is only known from a manifest that neither names it nor says it withheld it. */
    @Test
    fun a_list_never_published_is_told_from_one_that_is_missing() {
        val none = ActiveLists(GENERATED_AT, emptyMap(), named = setOf("hashes"), withheld = setOf("malware"))
        assertEquals(StalkerwareList(unpublished = true), stalkerwareList(none))
        val missing =
            mapOf(
                "nothing installed" to null,
                "refused by the engine" to none.copy(named = setOf("hashes", STALKERWARE_KIND)),
                "withheld" to none.copy(withheld = setOf(STALKERWARE_KIND)),
                "names not known" to none.copy(named = null),
                "withheld not known" to none.copy(withheld = null),
            )
        for ((case, lists) in missing) assertEquals(case, StalkerwareList(), stalkerwareList(lists))
        val installed = none.copy(files = mapOf(STALKERWARE_KIND to File("x.khs")), named = setOf(STALKERWARE_KIND))
        assertEquals(StalkerwareList(GENERATED_AT), stalkerwareList(installed))
        val marks =
            mapOf(
                emptySet<String>() to ListWhole.WHOLE,
                setOf(HASHES_KIND) to ListWhole.WHOLE,
                setOf(STALKERWARE_KIND) to ListWhole.INCOMPLETE,
            )
        for ((incomplete, whole) in marks) {
            val marked = installed.copy(incomplete = incomplete)
            assertEquals(StalkerwareList(GENERATED_AT, whole = whole), stalkerwareList(marked))
            assertEquals("no list, nothing whole", StalkerwareList(), stalkerwareList(marked.copy(files = emptyMap())))
        }
    }

    /** The `stalkerware` list is only what the signed manifest names: a kept copy has no file and no date here. */
    @Test
    fun kept_copy_of_the_list_is_never_used() {
        val file = "stalkerware-0123456789abcdef.khs"
        val json = manifest(entry(STALKERWARE_KIND, file, "Fuente Uno"), entry(HASHES_KIND, hashesFile, "Otra"))
        val named = generation(json, mapOf(STALKERWARE_KIND to file, HASHES_KIND to hashesFile))
        assertEquals(file, named.stalkerwareFile()?.name)
        assertEquals(GENERATED_AT, named.stalkerwareListAt())
        assertEquals(HashSources(GENERATED_AT, listOf("Fuente Uno")), stalkerwareSources(named))

        val copy = named.files.getValue(STALKERWARE_KIND)
        val withheld =
            named.copy(
                files = named.files - STALKERWARE_KIND,
                withheld = setOf(STALKERWARE_KIND),
                kept = mapOf(STALKERWARE_KIND to copy),
                keptAt = mapOf(STALKERWARE_KIND to GENERATED_AT),
            )
        for (none in listOf(withheld, withheld.copy(kept = emptyMap()), null)) {
            assertEquals(null, none.stalkerwareFile())
            assertEquals(null, none.stalkerwareListAt())
            assertEquals(HashSources(), stalkerwareSources(none))
        }
    }

    @Test
    fun english_joins_with_and_and_no_comma_before_it() {
        assertEquals("ESET", joinSourceNames(listOf("ESET"), spanish = false))
        assertEquals("ESET and Echap", joinSourceNames(listOf("ESET", "Echap"), spanish = false))
        assertEquals("ESET, Cisco Talos and Echap", joinSourceNames(listOf("ESET", "Cisco Talos", "Echap"), false))
        assertEquals("ESET, Cisco Talos y Echap", joinSourceNames(listOf("ESET", "Cisco Talos", "Echap"), true))
    }

    @Test
    fun known_match_sentence_without_sources_has_no_parenthesis() {
        val none = generation(manifest(entry(HASHES_KIND, hashesFile)))

        val text = sentence(knownMatchSources(none))
        assertEquals("This file matches a sample in the known-malware list", text)
        assertFalse(text, "(" in text)
        assertEquals("This file matches a sample in the known-malware list", sentence(knownMatchSources(null)))
    }

    @Test
    fun known_match_sentence_uses_installed_not_bundled_manifest() {
        // The bundled snapshot names three sources; the generation installed now, one. Only the installed one counts.
        val bundled = generation(manifest(entry(HASHES_KIND, hashesFile, "ESET", "Cisco Talos", "Echap")))
        val installed = generation(manifest(entry(HASHES_KIND, hashesFile, "ESET")))

        assertEquals(listOf("ESET", "Cisco Talos", "Echap"), knownMatchSources(bundled))
        assertEquals(listOf("ESET"), knownMatchSources(installed))
        assertEquals(
            "This file matches a sample in the known-malware list (list sources: ESET)",
            sentence(knownMatchSources(installed)),
        )
    }

    @Test
    fun no_string_hardcodes_hash_source_names() {
        for (dir in listOf("values", "values-es")) {
            val file = File("src/main/res/$dir/strings.xml")
            val factory = DocumentBuilderFactory.newInstance()
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            val strings =
                factory
                    .newDocumentBuilder()
                    .parse(file)
                    .documentElement
                    .getElementsByTagName("string")
            val values = (0 until strings.length).map { strings.item(it) as Element }
            assertTrue(dir, values.size > MIN_STRINGS)
            values.forEach { s ->
                val text = s.textContent
                assertFalse("$dir/${s.getAttribute("name")}: $text", "Talos" in text || "Echap" in text)
            }
        }
    }

    private companion object {
        const val GENERATED_AT = 1_766_188_800L
        const val HEX = 64
        const val MIN_STRINGS = 500
    }
}
