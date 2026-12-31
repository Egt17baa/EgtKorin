// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.check.loadHostEngine
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.files.FileCorpus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.File

/**
 * The installed apps against a list of the kind `stalkerware` as its compiler writes it, with the real engine (the host
 * build of `libkorin_jni.so`): what the app computes of an app is what the list holds.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class StalkerwareListHostTest : AppScannerFixture() {
    @get:Rule val tmp = TemporaryFolder()

    private lateinit var list: File
    private lateinit var matcher: StalkerwareMatcher

    @Before
    fun openBothLists() {
        loadHostEngine()
        list = tmp.newFile("stalkerware.khs").apply { writeBytes(LIST_KHS.hexToByteArray()) }
        val malware = FileCorpus.unrelatedHashList(tmp.newFile("hashes.khs"))
        val signatures = TrackerSignatures { ByteArrayInputStream(File("../../data/trackers.json").readBytes()) }
        matcher = StalkerwareMatcher(NativeScanEngine(KorinNative, signatures) { list }) { LIST_AT }
        engineOverride = NativeScanEngine(KorinNative, signatures, matcher::givingWay) { malware }
        second = matcher
    }

    private fun app(
        name: String,
        content: String,
        certificate: String,
    ): AppFacts {
        val apk = tmp.newFile("$name.apk").apply { writeText(content) }
        val value = checkNotNull(PackageCertificate.value(name, certificate.toByteArray()))
        return appFacts(name, paths = listOf(apk.absolutePath)).copy(pairValues = listOf(value))
    }

    @Test
    fun each_class_of_app_gets_its_own_words() =
        runTest {
            val sameFile = "com.example.renamed"
            val declares = "com.example.declares"
            val sameCertificate = "com.example.neighbour"
            apps.install(app(PAIR_PACKAGE, "another version\n", "egtkorin test certificate 1"))
            apps.install(app(sameFile, FILE_CONTENT, "egtkorin test certificate 2"))
            val child = app(declares, "a parental control\n", "egtkorin test certificate 2")
            apps.install(child.copy(monitoring = MonitoringMark.CHILD))
            apps.install(app(sameCertificate, "a neighbour\n", "egtkorin test certificate 1"))
            scanner(this).scanAll(force = true)

            fun match(name: String) = results.rows.getValue(name).stalkerwareMatch
            val listed = mapOf(PAIR_PACKAGE to StalkerwareMatch.PAIR, sameFile to StalkerwareMatch.FILE)
            for ((name, match) in listed) {
                assertEquals(name, match, match(name))
                val row = results.rows.getValue(name)
                assertEquals(name, LIST_AT, row.stalkerwareListAtUnix)
                assertEquals(name, WatchLevel.LISTED, shownLevel(row))
                assertEquals("$name: the verdict is not this list's", AppVerdict.LOW, row.verdict)
            }
            for (name in listOf(declares, sameCertificate)) assertEquals(name, StalkerwareMatch.NONE, match(name))
            assertEquals(WatchLevel.DECLARED, shownLevel(results.rows.getValue(declares)))
            assertNull(shownLevel(results.rows.getValue(sameCertificate)))
        }

    /** The same package signed by another, which is what a package name alone would be. */
    @Test
    fun the_same_package_with_another_certificate_is_not_in_the_list() =
        runTest {
            apps.install(app(PAIR_PACKAGE, "another version\n", "egtkorin test certificate 2"))
            scanner(this).scanAll(force = true)
            assertEquals(StalkerwareMatch.NONE, results.rows.getValue(PAIR_PACKAGE).stalkerwareMatch)
        }

    /** A damaged list is refused by the engine: nothing was compared, and the malware list is opened all the same. */
    @Test
    fun a_damaged_list_compares_nothing() =
        runTest {
            list.writeBytes(LIST_KHS.hexToByteArray().dropLast(1).toByteArray())
            apps.install(app(PAIR_PACKAGE, FILE_CONTENT, "egtkorin test certificate 1"))
            scanner(this).scanAll(force = true)
            val row = results.rows.getValue(PAIR_PACKAGE)
            assertNull(row.stalkerwareMatch)
            assertNull(row.stalkerwareListAtUnix)
            assertEquals(AppVerdict.LOW, row.verdict)
            assertNull(runBlocking { matcher.match(row.files.mapNotNull { it.sha256 }) })
        }

    private companion object {
        const val LIST_AT = 1_700_000_000L
        const val FILE_CONTENT = "made-up app file\n"

        /** The package of the vectors of docs/formats.md («Lista `stalkerware`»). */
        const val PAIR_PACKAGE = "com.example.vector"

        /**
         * What `korin hashes compile` writes for two values: the first pair of those vectors ([PAIR_PACKAGE] signed
         * with `egtkorin test certificate 1`) and the SHA-256 of [FILE_CONTENT].
         */
        const val LIST_KHS =
            "4b4853310100000002000000" +
                "21d5e6f5ac30ab78a7422ad96032e0b49bd2f3234d8554210dcab6102ebde43c" +
                "c487887ebb29329b3b39163ab4443f763bedf2bd0e2d323566f6da9087bfef30"
    }
}
