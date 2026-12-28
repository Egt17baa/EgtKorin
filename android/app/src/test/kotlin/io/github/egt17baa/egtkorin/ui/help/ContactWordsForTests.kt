// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.help

/** The texts of the screen, whole. */
internal object ContactWordsForTests {
    val ES =
        ContactWords(
            mapOf(
                ContactLine.TITLE to "A quién llamar",
                ContactLine.EMERGENCY to "Emergencias: 112",
                ContactLine.VIOLENCE to
                    "016: violencia contra las mujeres. Gratuito y confidencial, 24 horas por teléfono. También " +
                    "atiende a personas de su entorno.",
                ContactLine.VIOLENCE_TEXT_PHONE to "Teléfono de texto del 016: 900 116 016",
                ContactLine.VIOLENCE_WHATSAPP to "WhatsApp del 016: 600 000 016 (solo mensajes)",
                ContactLine.VIOLENCE_WRITTEN to
                    "016 por escrito, 24 horas. Correo: 016-online@igualdad.gob.es. Chat: en la web " +
                    "violenciagenero.igualdad.gob.es, en «Chat online 016».",
                ContactLine.POLICE to "Policía Nacional: 091 · Guardia Civil: 062",
                ContactLine.CYBERSECURITY to
                    "017, de INCIBE: dudas de ciberseguridad, todos los días de 8:00 a 23:00. Gratuito y " +
                    "confidencial. No es un teléfono de emergencias.",
                ContactLine.MINORS to
                    "Si eres menor: ANAR, 900 20 20 10. Gratuito y confidencial, 24 horas.",
                ContactLine.NOT_VIOLENCE to
                    "El 016 atiende la violencia contra las mujeres. Si no es tu caso, tu seguridad importa igual. " +
                    "En peligro inmediato, llama al 112. Para denunciar o preguntar, puedes ir a una comisaría o a " +
                    "un puesto de la Guardia Civil, o llamar al 091 o al 062. Si eres menor, llama a ANAR, " +
                    "900 20 20 10. Para dudas sobre el móvil, el 017.",
                ContactLine.MORE to "Más recursos",
                ContactLine.MINORS_FAMILIES to "ANAR para familias y centros escolares: 600 50 51 52",
                ContactLine.VICTIMS_SERVICE to
                    "ATENPRO: servicio para víctimas de violencia contra las mujeres. Tiene requisitos: pregunta en " +
                    "los servicios sociales de tu ayuntamiento. No es un número de emergencias.",
                ContactLine.FOOTER to
                    "Contactos de España, comprobados el %1\$s. Las llamadas, los mensajes, los correos y las webs " +
                    "que visites pueden quedar en el móvil desde el que lo hagas. Si puedes, usa otro.",
                ContactLine.LEAVE to "Salir ya",
            ),
        )

    val EN =
        ContactWords(
            mapOf(
                ContactLine.TITLE to "Who to call",
                ContactLine.EMERGENCY to "Emergencies: 112",
                ContactLine.VIOLENCE to
                    "016: violence against women. Free and confidential, 24 hours by phone. It also helps people " +
                    "close to a victim.",
                ContactLine.VIOLENCE_TEXT_PHONE to "Text telephone of 016: 900 116 016",
                ContactLine.VIOLENCE_WHATSAPP to "WhatsApp of 016: 600 000 016 (messages only)",
                ContactLine.VIOLENCE_WRITTEN to
                    "016 in writing, 24 hours. Email: 016-online@igualdad.gob.es. Chat: on the website " +
                    "violenciagenero.igualdad.gob.es, at “Chat online 016”.",
                ContactLine.POLICE to "National Police: 091 · Civil Guard: 062",
                ContactLine.CYBERSECURITY to
                    "017, run by INCIBE: cybersecurity questions, every day from 8:00 to 23:00. Free and " +
                    "confidential. It is not an emergency number.",
                ContactLine.MINORS to
                    "If you are under 18: ANAR, 900 20 20 10. Free and confidential, 24 hours.",
                ContactLine.NOT_VIOLENCE to
                    "016 helps with violence against women. If that is not your case, your safety matters just as " +
                    "much. In immediate danger, call 112. To report something or ask, you can go to a police " +
                    "station or a Civil Guard post, or call 091 or 062. If you are under 18, call ANAR, " +
                    "900 20 20 10. For questions about the phone, 017.",
                ContactLine.MORE to "More resources",
                ContactLine.MINORS_FAMILIES to "ANAR for families and schools: 600 50 51 52",
                ContactLine.VICTIMS_SERVICE to
                    "ATENPRO: a service for victims of violence against women. It has requirements: ask at the " +
                    "social services of your town council. It is not an emergency number.",
                ContactLine.FOOTER to
                    "Contacts for Spain, checked on %1\$s. Calls, messages, emails and the websites you visit may " +
                    "stay on the phone you use. If you can, use another one.",
                ContactLine.LEAVE to "Leave now",
            ),
        )
}
