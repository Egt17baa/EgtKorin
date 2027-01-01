// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.lists.UrlPolicy
import io.github.egt17baa.egtkorin.settings.Upstream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * The privacy policy says all that the app asks for, keeps and sends, in both languages: a permission, a table of the
 * database or an outgoing DNS that is added has to be written in it, and named here, or these tests fail.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class PrivacyPolicyTest {
    private val root: File =
        generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "NOTICE").isFile }
    private val policy = File(root, LegalPage.PRIVACY.path).readText()

    /** The Spanish text and the English one. */
    private val languages =
        policy.split("\n---\n").also { assertEquals("two languages", 2, it.size) }

    /** Words of the policy for one thing, in Spanish and in English. */
    private class Said(
        vararg val words: String,
    )

    /** Each of [things] that [said] does not know, or whose words do not begin a [line] of each language. */
    private fun notSaid(
        things: Collection<String>,
        said: Map<String, Said>,
        line: (String) -> String,
    ): List<String> =
        things.filter { thing ->
            val words = said[thing]?.words ?: return@filter true
            languages.indices.any { i -> languages[i].lines().none { it.startsWith(line(words[i])) } }
        }

    private fun permissionsNotSaid(permissions: Collection<String>) = notSaid(permissions, PERMISSIONS) { "| $it" }

    private fun tablesNotSaid(tables: Collection<String>) = notSaid(tables - IN_A_ROW, TABLES) { "| $it" }

    private fun resolversNotSaid(resolvers: Collection<String>) = notSaid(resolvers, RESOLVERS) { "  - **$it**" }

    @Test
    fun every_permission_has_its_row() {
        val asked =
            File(root, "android/expected-permissions.txt")
                .readLines()
                .mapNotNull { Regex("uses-permission: name='([^']+)'").matchEntire(it)?.groupValues?.get(1) }
        // AndroidX's own, for the receivers of this app: no person is asked for it and it gives access to nothing.
        val said = asked.filterNot { it.endsWith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION") }
        assertEquals("read", asked.size - 1, said.size)
        assertEquals("not in the policy", emptyList<String>(), permissionsNotSaid(said))
        assertEquals("no longer asked for", PERMISSIONS.keys, said.toSet())
        assertEquals("seen", listOf("a.new.PERMISSION"), permissionsNotSaid(said + "a.new.PERMISSION"))
    }

    @Test
    fun every_table_of_the_database_is_said() {
        val schema =
            File(root, "android/app/schemas")
                .walk()
                .filter { it.extension == "json" }
                .maxBy { it.nameWithoutExtension.toInt() }
        val tables = Regex("\"tableName\": \"([^\"]+)\"").findAll(schema.readText()).map { it.groupValues[1] }.toSet()
        assertEquals("not in the policy", emptyList<String>(), tablesNotSaid(tables))
        // What a file has inside goes in the row of the results of the files.
        for ((i, words) in listOf("el SHA-256 de lo que lleva dentro", "the SHA-256 of what is inside").withIndex()) {
            val row = languages[i].lines().single { it.startsWith("| ${TABLES.getValue(FILES).words[i]}") }
            assertTrue("$words: $row", words in row)
        }
        // And where the reading of a large one was left, in that of the scans.
        for ((i, words) in listOf("por dónde iba un análisis", "how far an analysis had got").withIndex()) {
            val row = languages[i].lines().single { it.startsWith("| ${TABLES.getValue(PROGRESS).words[i]}") }
            assertTrue("$words: $row", words in row)
        }
        assertEquals("no longer there", TABLES.keys + IN_A_ROW, tables)
        assertEquals("seen", listOf("new_table"), tablesNotSaid(tables + "new_table"))
    }

    @Test
    fun every_outgoing_dns_is_said() {
        val resolvers = Upstream.entries.map { it.name }
        assertEquals("not in the policy", emptyList<String>(), resolversNotSaid(resolvers))
        assertEquals("no longer there", RESOLVERS.keys, resolvers.toSet())
        assertEquals("seen", listOf("NEW"), resolversNotSaid(resolvers + "NEW"))
    }

    /** The one address that the app downloads from, and where it may be sent from there: all of GitHub's. */
    @Test
    fun every_server_of_the_lists_is_said() {
        val release = UrlPolicy.RELEASE
        assertEquals("https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/", release.base)
        val downloads = setOf("objects.githubusercontent.com", "release-assets.githubusercontent.com")
        assertEquals("not GitHub's download servers", downloads, release.redirectHosts)
        val servers = listOf("github.com y sus servidores de descarga", "github.com and its download servers")
        for ((i, said) in servers.withIndex()) {
            val begins = listOf("- **La descarga de las listas.**", "- **The download of the lists.**")[i]
            assertTrue(said, languages[i].lines().any { it.startsWith(begins) && said in it })
        }
    }

    @Test
    fun the_camera_is_said_as_in_the_app() = assertSaid(R.string.check_camera_privacy, 0)

    @Test
    @Config(qualifiers = "en")
    fun the_camera_is_said_as_in_the_app_in_english() = assertSaid(R.string.check_camera_privacy, 1)

    private fun assertSaid(
        id: Int,
        language: Int,
    ) {
        // English has its own quotation marks in the policy.
        val app = text(id).replace('«', '“').replace('»', '”')
        assertTrue(app, app in languages[language].replace('«', '“').replace('»', '”'))
    }

    private fun text(id: Int): String = RuntimeEnvironment.getApplication().getString(id)

    /** What the checker does with a link and with what is checked: the sentence of each has other words around it. */
    @Test
    fun the_checker_promises_the_same() = assertPromises(0, "no abre el enlace ni lo consulta en internet", "no guarda")

    @Test
    @Config(qualifiers = "en")
    fun the_checker_promises_the_same_in_english() {
        assertPromises(1, "does not open the link or look it up on", "not (keep|store or send) what you check")
    }

    private fun assertPromises(
        language: Int,
        vararg promises: String,
    ) {
        val app = text(R.string.check_honest_limit)
        val said = languages[language].lines().single { it.startsWith(CHECKER[language]) }
        for (promise in promises) {
            for (place in listOf(app, said)) assertTrue("$promise: $place", Regex(promise).containsMatchIn(place))
        }
    }

    private companion object {
        const val FILES = "file_scan_results"
        const val PROGRESS = "large_file_progress"

        /** Kept in the row of another table. */
        val IN_A_ROW = setOf("file_entry_hashes")
        val CHECKER = listOf("**El comprobador y la cámara.**", "**The checker and the camera.**")
        val NETWORK = Said("Internet y estado de la red |", "Internet and network state |")
        val SERVICE =
            Said(
                "Servicio en primer plano, mantener el móvil despierto y arranque |",
                "Foreground service, keeping the phone awake and start at boot |",
            )
        val PERMISSIONS =
            mapOf(
                "INTERNET" to NETWORK,
                "ACCESS_NETWORK_STATE" to NETWORK,
                "FOREGROUND_SERVICE" to SERVICE,
                "FOREGROUND_SERVICE_SPECIAL_USE" to SERVICE,
                "WAKE_LOCK" to SERVICE,
                "RECEIVE_BOOT_COMPLETED" to SERVICE,
                "POST_NOTIFICATIONS" to Said("Notificaciones |", "Notifications |"),
                "QUERY_ALL_PACKAGES" to Said("Ver todas las apps instaladas |", "See all installed apps |"),
                "REQUEST_DELETE_PACKAGES" to Said("Pedir la desinstalación de apps |", "Request app uninstall |"),
                "MANAGE_EXTERNAL_STORAGE" to Said("Acceso a todos los archivos (", "All files access ("),
                "CAMERA" to Said("Cámara (", "Camera ("),
            ).mapKeys { (name, _) -> "android.permission.$name" }
        val TABLES =
            mapOf(
                "block_events" to Said("Registro de bloqueos:", "Block log:"),
                "allowed_domains" to Said("Tus excepciones del filtro", "Your filter exceptions"),
                "app_scan_results" to Said("Resultados del análisis de apps:", "App scan results:"),
                "trusted_apps" to Said("Las apps que marcas como de confianza:", "The apps you mark as trusted:"),
                FILES to Said("Resultados del antimalware de archivos", "File antimalware results"),
                "quarantine" to Said("Cuarentena:", "Quarantine:"),
                "restored_files" to Said("Lo que restauras:", "What you restore:"),
                PROGRESS to Said("Datos de funcionamiento:", "Operating data:"),
            )
        val RESOLVERS =
            mapOf(
                Upstream.QUAD9 to Said("Quad9", "Quad9"),
                Upstream.CLOUDFLARE to Said("Cloudflare", "Cloudflare"),
                Upstream.OPERATOR to Said("Operador", "Carrier"),
            ).mapKeys { it.key.name }
    }
}
