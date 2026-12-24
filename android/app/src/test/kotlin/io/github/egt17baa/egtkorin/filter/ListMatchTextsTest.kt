// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.R
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * What a block says of a name that matches a danger list, whole and in both languages: it matches a list (never «is
 * in it» nor «is dangerous»), and a permission leaves its subdomains and the name with or without `www.` as they were.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ListMatchTextsTest {
    private fun assertTexts(expected: Map<Int, String>) {
        val context = RuntimeEnvironment.getApplication()
        for ((id, text) in expected) {
            val name = context.resources.getResourceEntryName(id)
            assertEquals(name, text, context.resources.getString(id, "x.test"))
        }
    }

    @Test
    @Config(qualifiers = "es")
    fun the_texts_in_spanish() =
        assertTexts(
            mapOf(
                R.string.danger_title_phishing to
                    "Web bloqueada: coincide con una lista de phishing",
                R.string.danger_title_malware to
                    "Web bloqueada: coincide con una lista de malware conocido",
                R.string.danger_text to
                    "Bloqueada porque coincide con una lista de EgtKorin: x.test",
                R.string.danger_not_allowable to
                    "No se puede permitir desde aquí: coincide con una lista de phishing o malware.",
                R.string.danger_summary to
                    "Webs bloqueadas porque coinciden con una lista de EgtKorin: x.test",
                R.string.allow_not_applying to
                    "No se aplica: el dominio coincide con una lista de malware o phishing.",
                R.string.allow_danger_text_phishing to
                    "x.test coincide con una lista de phishing: puede ser una página falsa hecha para robarte " +
                    "contraseñas, datos o dinero. Si lo permites, EgtKorin dejará de bloquearlo como phishing " +
                    "en todas tus apps; sus subdominios, y el mismo nombre con o sin «www.», pueden seguir " +
                    "bloqueados. Puedes quitar el permiso en Excepciones.",
                R.string.allow_danger_text_malware to
                    "x.test coincide con una lista de malware conocido: puede servir programas o archivos " +
                    "dañinos. Si lo permites, EgtKorin dejará de bloquearlo como malware en todas tus apps; " +
                    "sus subdominios, y el mismo nombre con o sin «www.», pueden seguir bloqueados. Puedes " +
                    "quitar el permiso en Excepciones.",
            ),
        )

    @Test
    @Config(qualifiers = "en")
    fun the_texts_in_english() =
        assertTexts(
            mapOf(
                R.string.danger_title_phishing to
                    "Site blocked: it matches a phishing list",
                R.string.danger_title_malware to
                    "Site blocked: it matches a known-malware list",
                R.string.danger_text to
                    "Blocked because it matches one of EgtKorin's lists: x.test",
                R.string.danger_not_allowable to
                    "It can't be allowed from here: it matches a phishing or malware list.",
                R.string.danger_summary to
                    "Sites blocked because they match one of EgtKorin's lists: x.test",
                R.string.allow_not_applying to
                    "Does not apply: the domain matches a malware or phishing list.",
                R.string.allow_danger_text_phishing to
                    "x.test matches a phishing list: it may be a fake page made to steal your passwords, data " +
                    "or money. If you allow it, EgtKorin will stop blocking it as phishing in all your apps; " +
                    "its subdomains, and the same name with or without «www.», may still be blocked. You can " +
                    "remove the permission in Exceptions.",
                R.string.allow_danger_text_malware to
                    "x.test matches a known-malware list: it may serve harmful programs or files. If you " +
                    "allow it, EgtKorin will stop blocking it as malware in all your apps; its subdomains, " +
                    "and the same name with or without «www.», may still be blocked. You can remove the " +
                    "permission in Exceptions.",
            ),
        )
}
