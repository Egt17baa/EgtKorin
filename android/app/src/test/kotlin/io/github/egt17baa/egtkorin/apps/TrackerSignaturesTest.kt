// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException

class TrackerSignaturesTest {
    private val sample =
        """{"format":1,"license":"Apache-2.0","trackers":[""" +
            """{"id":"admob","name":"Google AdMob","category":"ads","prefixes":["Lcom/google/android/gms/ads/"]},""" +
            """{"id":"sentry","name":"Sentry","category":"crash","prefixes":["Lio/sentry/"]}]}"""

    @Test
    fun `asset_is_read_once_and_bounded - one open serves every call, the text is the asset's`() {
        var opens = 0
        val signatures =
            TrackerSignatures {
                opens++
                ByteArrayInputStream(sample.toByteArray())
            }

        val first = signatures.json()
        assertEquals(sample, first)
        assertSame(first, signatures.json())
        signatures.names()
        assertEquals(1, opens)
    }

    @Test
    fun `asset_is_read_once_and_bounded - exactly 1 MiB passes and one byte more is refused`() {
        val limit = 1 shl 20
        val exact = ByteArray(limit) { 'a'.code.toByte() }
        assertEquals(limit, TrackerSignatures { ByteArrayInputStream(exact) }.json().length)

        val over = ByteArray(limit + 1) { 'a'.code.toByte() }
        assertThrows(IOException::class.java) { TrackerSignatures { ByteArrayInputStream(over) }.json() }
    }

    @Test
    fun `missing_asset_throws - the open failure reaches the caller as an IOException`() {
        val signatures = TrackerSignatures { throw FileNotFoundException("trackers.json") }

        assertThrows(IOException::class.java) { signatures.json() }
        assertThrows(IOException::class.java) { signatures.names() }
    }

    @Test
    fun `names_maps_ids - id to display name`() {
        val names = TrackerSignatures { ByteArrayInputStream(sample.toByteArray()) }.names()

        assertEquals(mapOf("admob" to "Google AdMob", "sentry" to "Sentry"), names)
    }

    @Test
    fun `names_maps_ids - a document without a trackers array is refused`() {
        val signatures = TrackerSignatures { ByteArrayInputStream("""{"format":1}""".toByteArray()) }

        assertThrows(IOException::class.java) { signatures.names() }
    }

    @Test
    fun `entries_maps_ids_to_name_and_category - for the details' tracker lines`() {
        val entries = TrackerSignatures { ByteArrayInputStream(sample.toByteArray()) }.entries()

        assertEquals(
            mapOf("admob" to TrackerInfo("Google AdMob", "ads"), "sentry" to TrackerInfo("Sentry", "crash")),
            entries,
        )
    }

    @Test
    fun `entries_maps_ids_to_name_and_category - a tracker without a category is refused`() {
        val doc = """{"trackers":[{"id":"x","name":"X","prefixes":[]}]}"""

        val signatures = TrackerSignatures { ByteArrayInputStream(doc.toByteArray()) }
        assertThrows(IOException::class.java) { signatures.entries() }
    }

    @Test
    fun `entries_maps_ids_to_name_and_category - the shipped document has a text for every category`() {
        // Gradle runs unit tests in the module directory (android/app).
        val shipped = File("../../data/trackers.json")
        val entries = TrackerSignatures { shipped.inputStream() }.entries()

        assertTrue(entries.isNotEmpty())
        assertEquals(setOf("ads", "analytics", "crash", "marketing"), entries.values.map { it.category }.toSet())
    }
}
