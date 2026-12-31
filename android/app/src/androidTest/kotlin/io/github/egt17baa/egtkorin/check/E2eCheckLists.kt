// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListsKeys
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.ListsAgeState
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant

/** The instrumentation argument [name], which CI passes ([what] says what it is); fails without it. */
internal fun argument(
    name: String,
    what: String,
): String {
    val value = InstrumentationRegistry.getArguments().getString(name)
    if (value.isNullOrEmpty()) fail("run with `-e $name <$what>` (docs/android.md, «Pruebas en el emulador»)")
    return value.orEmpty()
}

/** The bytes [command] writes, run as the shell user (which reads `/data/local/tmp`; the app may not). */
internal fun shellBytes(command: String): ByteArray {
    val out = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
    return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes() }
}

internal fun hexOf(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

internal fun sha256Hex(bytes: ByteArray): String = hexOf(MessageDigest.getInstance("SHA-256").digest(bytes))

/**
 * The lists of the link checker's tests (Plan 5c Task 24): the ones CI made in this
 * run (`scripts/make_test_lists.py`), signed with its throwaway key and bundled in this APK, and a made-up public
 * suffix list added here. The suffix list cannot come in the APK: the build refuses copyleft lists
 * (`--refuse-copyleft`) and PSL data is always MPL-2.0. As `E2eEicarList` does, [install] copies the active
 * generation into a new one of the app's own store and moves the pointer there; [restore] moves it back and deletes the
 * copy. Test APK only: nothing in the product installs an unverified list, and no clock is faked.
 */
internal class E2eCheckLists(
    private val graph: AppGraph,
) {
    private var installed: File? = null
    private var before: ActiveLists? = null

    /** Installs them dated [ageDays] days before they were made (0: as they are). */
    fun install(ageDays: Long = 0) {
        restore()
        runBlocking { graph.listsUpdater.installBundled() }
        val store = graph.listsStore
        val active = checkNotNull(store.active()) { "no active lists" }
        val keys = checkNotNull(store.verifiedWithKeys()) { "the active lists carry no key fingerprint" }
        val oldDir = directoryOf(active)
        val gen = File(checkNotNull(oldDir.parentFile), "gen-" + hexOf(randomBytes()))
        check(gen.mkdir()) { "cannot create the test generation" }
        installed = gen
        before = active
        oldDir
            .listFiles()
            .orEmpty()
            .filter { it.isFile }
            .forEach { it.copyTo(File(gen, it.name)) }
        val psl = PSL.toByteArray(Charsets.US_ASCII)
        val pslName = "psl-${sha256Hex(psl).take(PREFIX_HEX)}.kps"
        File(gen, pslName).writeBytes(psl)
        val names = active.files.filterKeys { it != "psl" }.map { it.value.name } + pslName
        val generatedAt = active.generatedAtUnix - ageDays * SECONDS_PER_DAY
        val named = active.named.orEmpty() + active.files.keys + "psl"
        store.repoint(gen, generatedAt, names, keys, named, active.withheld.orEmpty(), active.incomplete)
        check(
            store
                .active()
                ?.files
                ?.get("psl")
                ?.parentFile == gen,
        ) { "the store did not move to the test generation" }
    }

    /** Back to the generation [install] found, or the bundled lists if it is gone. */
    fun restore() {
        val gen = installed ?: return
        val old = checkNotNull(before)
        installed = null
        before = null
        val store = graph.listsStore
        val keys = store.verifiedWithKeys()
        if (keys != null && old.files.values.all { it.isFile }) {
            val names = old.files.values.map { it.name }
            val withheld = old.withheld.orEmpty()
            store.repoint(directoryOf(old), old.generatedAtUnix, names, keys, old.named, withheld, old.incomplete)
        } else {
            store.reset()
            runBlocking { graph.listsUpdater.installBundled() }
        }
        gen.deleteRecursively()
    }

    /**
     * Called before any claim of «Sin coincidencias» or a plain «Precaución». The installed lists are the ones
     * CI made in this run (verified with its throwaway key, the only one of this APK) and current; if not, the failure
     * says which. Without it a test could pass with the published lists, or go red only because days went by.
     */
    fun assertTestListsCurrent() {
        val key = argument(KEY_ARGUMENT, "the public key the test lists are signed with")
        val why = "not the test lists of this run"
        assertEquals("$why: the APK trusts other keys", listOf(key), ListsKeys.PUBLIC_KEYS_HEX.toList())
        val store = graph.listsStore
        val fingerprint = ListsKeys.fingerprint(ListsKeys.PUBLIC_KEYS_HEX)
        assertEquals("$why: the installed ones were verified with other keys", fingerprint, store.verifiedWithKeys())
        val at = store.active()?.generatedAtUnix
        assertEquals(
            "the test lists are not up to date (made ${at?.let(Instant::ofEpochSecond)}): not a fault of the checker",
            ListsAgeState.CURRENT,
            ListsAge.state(at, System.currentTimeMillis()),
        )
    }

    private fun directoryOf(lists: ActiveLists): File =
        checkNotNull(
            lists.files.values
                .first()
                .parentFile,
        )

    private fun randomBytes(): ByteArray = ByteArray(TOKEN_BYTES).also { SecureRandom().nextBytes(it) }

    private companion object {
        const val KEY_ARGUMENT = "e2eListsKey"
        const val TOKEN_BYTES = 8
        const val PREFIX_HEX = 16
        const val SECONDS_PER_DAY = 86_400L

        /** KPS1 (docs/formats.md): sorted by bytes. Made up but for the suffixes the tests' texts need. */
        const val PSL = "KPS1\nco.uk\ncom\nes\nio\ntest\nuk\n"
    }
}

/** The lists of real size (`scripts/make_big_test_lists.py`), copied from the folder CI pushed to the device. */
internal class E2eBigLists(
    private val target: File,
) {
    fun load(): ActiveLists {
        val dir = argument(ARGUMENT, "folder of make_big_test_lists.py on the device")
        target.deleteRecursively()
        check(target.mkdirs()) { "cannot create $target" }
        val manifest = JSONObject(shellBytes("cat $dir/manifest.json").toString(Charsets.UTF_8))
        val lists = manifest.getJSONArray("lists")
        val files =
            (0 until lists.length()).associate { i ->
                val list = lists.getJSONObject(i)
                val file = File(target, list.getString("file"))
                val bytes = shellBytes("cat $dir/${file.name}")
                assertEquals("list ${list.getString("kind")} whole", list.getString("sha256"), sha256Hex(bytes))
                file.writeBytes(bytes)
                list.getString("kind") to file
            }
        val at = Instant.parse(manifest.getString("generated_at")).epochSecond
        return ActiveLists(at, files, files.keys, emptySet(), incomplete = emptySet())
    }

    fun delete() {
        target.deleteRecursively()
    }

    private companion object {
        const val ARGUMENT = "e2eBigLists"
    }
}
