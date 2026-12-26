// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import com.google.zxing.BarcodeFormat
import com.google.zxing.Result
import com.google.zxing.client.result.AddressBookParsedResult
import com.google.zxing.client.result.CalendarParsedResult
import com.google.zxing.client.result.EmailAddressParsedResult
import com.google.zxing.client.result.GeoParsedResult
import com.google.zxing.client.result.ParsedResult
import com.google.zxing.client.result.ResultParser
import com.google.zxing.client.result.SMSParsedResult
import com.google.zxing.client.result.TelParsedResult
import com.google.zxing.client.result.TextParsedResult
import com.google.zxing.client.result.URIParsedResult
import com.google.zxing.client.result.WifiParsedResult
import io.github.egt17baa.egtkorin.core.KorinNative
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.text.Normalizer

/**
 * ZXing's own parsers against the real engine (the host build of `libkorin_jni.so`, as KorinNativeHostTest). A phone's
 * reader opens what `ResultParser` gives for a QR. If one of those values holds a name of a danger list, the report
 * for the same text is «Peligro» or is not complete: never a good result about something else.
 *
 * The cards are in `src/test/resources/check/zxing-cards.tsv`, with what ZXing gives for each, so a new version of
 * ZXing that reads one in another way is seen here too.
 */
class ZxingCardsHostTest {
    @get:Rule val tmp = TemporaryFolder()

    @Before
    fun libraryLoads() = loadHostEngine()

    /** A row of the file: [value] is what ZXing gives in [field] for the QR [text]. */
    private data class Card(
        val shape: String,
        val field: String,
        val text: String,
        val value: String,
    )

    private val cards: List<Card> =
        checkNotNull(javaClass.getResource("/check/zxing-cards.tsv"))
            .readText()
            .lines()
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map { line ->
                val columns = line.split('\t')
                require(columns.size == COLUMNS) { "not $COLUMNS columns: $line" }
                Card(columns[0], columns[1], unescape(columns[2]), unescape(columns[3]))
            }

    private val ordinary = cards.filter { it.shape == ORDINARY }
    private val listed = cards - ordinary.toSet()

    private fun reports(cards: List<Card>): List<Pair<Card, CheckOutcome>> {
        val lists = smallLists(tmp, LISTED_KFL)
        val checker = LinkChecker(KorinNative, { lists }, { emptyList() }, ShippedAssets, System::currentTimeMillis)
        return runBlocking { cards.map { it to (checker.checkQr(it.text) as CheckResult.Done).outcome } }
    }

    @Test
    fun zxing_gives_the_value_of_each_row() {
        val changed = cards.filter { it.value !in zxingValues(it.text)[it.field].orEmpty() }
        assertEquals("", changed.joinToString("\n") { "${escape(it.text)} -> ${shown(it)}" })
    }

    @Test
    fun zxing_reads_a_listed_name_in_every_row_that_is_not_ordinary() {
        val without = listed.filterNot { holdsListedName(it.text) }
        assertEquals("", without.joinToString("\n") { "${escape(it.text)} -> ${shown(it)}" })
        assertTrue("only ${listed.size} rows", listed.size >= MIN_LISTED)
        val fields = listed.map { it.field }.toSet()
        assertTrue("only $fields", fields.size >= MIN_FIELDS)
        assertEquals(emptyList<Card>(), ordinary.filter { holdsListedName(it.text) })
    }

    @Test
    fun a_card_where_zxing_reads_a_listed_name_is_danger_or_not_complete() {
        val good =
            reports(cards.filter { holdsListedName(it.text) })
                .filter { (_, outcome) -> outcome.heading() != CheckHeading.DANGER && outcome.complete }
        assertEquals("", good.joinToString("\n") { (card, outcome) -> told(card, outcome) })
    }

    /** Without this, an engine that never completes a check would pass the test above. */
    @Test
    fun an_ordinary_card_is_complete_and_not_danger() {
        assertTrue("only ${ordinary.size} rows", ordinary.size >= MIN_ORDINARY)
        val wrong =
            reports(ordinary)
                .filterNot { (_, outcome) -> outcome.complete && outcome.heading() != CheckHeading.DANGER }
        assertEquals("", wrong.joinToString("\n") { (card, outcome) -> told(card, outcome) })
    }

    private fun told(
        card: Card,
        outcome: CheckOutcome,
    ) = "${escape(card.text)} -> ${shown(card)}: ${outcome.heading()}, complete ${outcome.complete}, " +
        "${outcome.issues} ${outcome.links.map { it.hostAscii to it.issues }}"

    private fun shown(card: Card) = escape(zxingValues(card.text).toString())

    /** Every value that ZXing gives for the QR [text], by its field. */
    private fun zxingValues(text: String): Map<String, List<String>> =
        fieldsOf(ResultParser.parseResult(Result(text, null, null, BarcodeFormat.QR_CODE)))
            .mapValues { (_, value) -> if (value is Array<*>) value.toList() else listOf(value) }
            .mapValues { (_, values) -> values.filterIsInstance<String>() }
            .filterValues { it.isNotEmpty() }

    private fun fieldsOf(read: ParsedResult): Map<String, Any?> =
        when (read) {
            is AddressBookParsedResult -> {
                contactFields(read)
            }

            is CalendarParsedResult -> {
                mapOf(
                    "summary" to read.summary,
                    "location" to read.location,
                    "organizer" to read.organizer,
                    "attendees" to read.attendees,
                    "description" to read.description,
                )
            }

            is EmailAddressParsedResult -> {
                mapOf(
                    "tos" to read.tos,
                    "ccs" to read.cCs,
                    "bccs" to read.bcCs,
                    "subject" to read.subject,
                    "body" to read.body,
                )
            }

            is SMSParsedResult -> {
                mapOf("numbers" to read.numbers, "subject" to read.subject, "body" to read.body)
            }

            is WifiParsedResult -> {
                mapOf(
                    "ssid" to read.ssid,
                    "password" to read.password,
                    "security" to read.networkEncryption,
                    "identity" to read.identity,
                    "anonymous" to read.anonymousIdentity,
                    "eap" to read.eapMethod,
                    "phase2" to read.phase2Method,
                )
            }

            is URIParsedResult -> {
                mapOf("uri" to read.uri, "title" to read.title)
            }

            is TelParsedResult -> {
                mapOf("number" to read.number)
            }

            is GeoParsedResult -> {
                mapOf("query" to read.query)
            }

            is TextParsedResult -> {
                mapOf("text" to read.text)
            }

            else -> {
                mapOf("other" to read.displayResult)
            }
        }

    private fun contactFields(read: AddressBookParsedResult): Map<String, Any?> {
        val types = listOfNotNull(read.phoneTypes, read.emailTypes, read.addressTypes).flatMap { it.asList() }
        return mapOf(
            "names" to read.names,
            "nicknames" to read.nicknames,
            "pronunciation" to read.pronunciation,
            "tel" to read.phoneNumbers,
            "types" to types.toTypedArray(),
            "emails" to read.emails,
            "im" to read.instantMessenger,
            "note" to read.note,
            "addresses" to read.addresses,
            "org" to read.org,
            "title" to read.title,
            "urls" to read.urLs,
            "geo" to read.geo,
        )
    }

    /** A value of ZXing holds a listed name: as it is, or as a browser reads it (with no breaks and no escapes). */
    private fun holdsListedName(text: String): Boolean =
        zxingValues(text).any { (field, values) ->
            values.any { value ->
                val readings = if (field in ADDRESSES) listOf(value, opened(value)) else listOf(value)
                readings.any { LISTED.containsMatchIn(Normalizer.normalize(it, Normalizer.Form.NFKC)) }
            }
        }

    private fun opened(address: String): String =
        address.replace(BREAK, "").replace(ESCAPE) {
            it.groupValues[1]
                .toInt(HEX)
                .toChar()
                .toString()
        }

    /** The escapes of the file: `\n`, `\r`, `\t`, `\\` and `\uXXXX`. */
    private fun unescape(written: String): String =
        ROW_ESCAPE.replace(written) { found ->
            val sign = found.groupValues[1]
            when (sign) {
                "n" -> {
                    "\n"
                }

                "r" -> {
                    "\r"
                }

                "t" -> {
                    "\t"
                }

                "\\" -> {
                    "\\"
                }

                else -> {
                    require(sign.length > 1) { "unknown escape in: $written" }
                    sign
                        .drop(1)
                        .toInt(HEX)
                        .toChar()
                        .toString()
                }
            }
        }

    private fun escape(text: String): String =
        text
            .map { sign ->
                when (sign) {
                    '\n' -> "\\n"
                    '\r' -> "\\r"
                    '\t' -> "\\t"
                    '\\' -> "\\\\"
                    in ' '..'~' -> sign.toString()
                    else -> "\\u%04x".format(sign.code)
                }
            }.joinToString("")

    private companion object {
        const val ORDINARY = "ordinary"
        const val MIN_LISTED = 200
        const val MIN_FIELDS = 25
        const val MIN_ORDINARY = 20
        const val HEX = 16
        const val COLUMNS = 4

        /**
         * The listed names. `@3232235777` is here because no list names an address: a browser that is given
         * `https://banco.test@3232235777/` opens that one, and the report may not be good about `banco.test`.
         */
        val LISTED =
            Regex(
                "(?<![a-z0-9-])(?:phish|otro|banco)\\.test(?![a-z0-9-])(?!\\.[a-z0-9])|@3232235777(?![0-9.])",
                RegexOption.IGNORE_CASE,
            )

        /** The fields of ZXing that a phone opens as an address. */
        val ADDRESSES = setOf("uri", "urls")
        val BREAK = Regex("[\t\n\r]")
        val ESCAPE = Regex("%([2-7][0-9A-Fa-f])")
        val ROW_ESCAPE = Regex("""\\(u[0-9a-f]{4}|.)""")

        /** KFL2 (docs/formats.md) of `||phish.test^`, `||otro.test^` and `||banco.test^`, with the key `07…07`. */
        const val LISTED_KFL =
            "4b464c320200000003000000070707070707070707070707070707070200000000000000" +
                "d395f36c222989877756715cbc39c0945f97ef6b0703bbfc"
    }
}
