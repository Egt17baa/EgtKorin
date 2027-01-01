// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

/** Counsel's texts, whole. */
internal object ReportWordsForTests {
    val ES =
        ReportWords(
            mapOf(
                ReportLine.HEAD to
                    "Datos técnicos leídos por EgtKorin %1\$s el %2\$s (según el reloj del móvil). El nivel, sus " +
                    "motivos y la lista, si se indican, son los que EgtKorin tenía guardados tras su último " +
                    "análisis, que lleva su propia fecha. Si en ese análisis Android no dejó leer algo, el nivel " +
                    "y los motivos pueden venir, en todo o en parte, de uno anterior. Los demás datos de la app " +
                    "se han leído al hacer este archivo. Este archivo no dice quién puso la app en el móvil ni " +
                    "afirma que alguien haya vigilado a nadie. No es un informe pericial. Lo que no se pudo leer " +
                    "se indica.",
                ReportLine.HEAD_QUOTES to
                    "Lo que va entre «» no lo escribe EgtKorin: lo eligió quien hizo la app o lo da Android, y " +
                    "puede no ser cierto. Si era muy largo, está cortado y acaba en puntos suspensivos; si llevaba " +
                    "comillas de ese tipo, se han cambiado.",
                ReportLine.NAME to "Nombre de la app",
                ReportLine.PACKAGE to "Nombre de paquete",
                ReportLine.VERSION to "Versión (número y nombre)",
                ReportLine.FILE to "Archivo de la app y su SHA-256",
                ReportLine.CERTIFICATE to
                    "SHA-256 del certificado más antiguo de quien firma la app (puede no ser el actual)",
                ReportLine.INSTALLED to "Fecha de instalación (según Android)",
                ReportLine.UPDATED to "Última instalación o actualización (según Android)",
                ReportLine.INSTALLER to "Tienda o app que la instaló (según Android)",
                ReportLine.INSTALLER_UNCONFIRMED to
                    "Tienda o app que la instaló, según Android, sin que EgtKorin lo haya podido confirmar",
                ReportLine.GRANTED_SCOPE to
                    "Permisos: se indican los que Android da por concedidos entre los que él mismo clasifica como " +
                    "“dangerous” (dan acceso a datos o funciones delicadas). Los demás no se indican. Que un " +
                    "permiso esté concedido no dice que la app lo haya usado.",
                ReportLine.GRANTED to "Permiso concedido (según Android)",
                ReportLine.GRANTED_CLASS_UNKNOWN to
                    "(EgtKorin no ha podido saber de qué clase es; se indica por si Android lo clasifica como " +
                    "“dangerous”)",
                ReportLine.ACTIVE_SCOPE to
                    "Accesos especiales: solo se miran estos siete: accesibilidad, administradora del dispositivo, " +
                    "leer las notificaciones, mostrarse sobre otras apps, ser la app de SMS, ser el teclado y ser " +
                    "el servicio de autorrelleno. Otros no se miran, como el acceso a todos los archivos, ver el " +
                    "uso de otras apps o instalar apps.",
                ReportLine.ACTIVE to "Acceso especial activado (según Android)",
                ReportLine.DECLARES_VPN to
                    "La app declara una función de VPN. Este informe no dice si está en marcha.",
                ReportLine.NO_VPN to
                    "EgtKorin ha mirado si la app declara una función de VPN y no la ha encontrado. Eso no " +
                    "garantiza nada sobre la app.",
                ReportLine.VPN_NOT_READ to "EgtKorin no ha podido leer si la app declara una función de VPN.",
                ReportLine.LEVEL to
                    "Nivel en EgtKorin tras su análisis del %1\$s",
                ReportLine.LEVEL_NOT_GIVEN to
                    "Nivel, motivos y listas: no se indican. EgtKorin no ha podido confirmar un análisis hecho " +
                    "para este informe y que sea de la app tal como está instalada ahora. Puede pasar, por " +
                    "ejemplo, si el antivirus de apps está desactivado, si el análisis no terminó a tiempo o si " +
                    "la app cambió mientras tanto. Que no se indiquen no dice nada, ni bueno ni malo, sobre la " +
                    "app.",
                ReportLine.EARLIER_MATCH to
                    "Un análisis anterior sí encontró una coincidencia con una lista. Puede ser de otra versión o " +
                    "de otra instalación de la app.",
                ReportLine.REASONS to
                    "Motivo (de ese análisis o de uno anterior)",
                ReportLine.LIST to
                    "Datos de la lista: %1\$s, licencia %2\$s, modificados por EgtKorin. Fecha de la lista: %3\$s.",
                ReportLine.PHONE to "Modelo del móvil y versión de Android",
                ReportLine.SHARE_WARNING to
                    "Comparte este archivo solo con quien te ayude. Publicarlo puede ponerte en riesgo o causarte " +
                    "problemas legales.",
                ReportLine.NONE to "Android no indica ninguno",
                ReportLine.INSTALLER_NONE to "Android no indica cuál",
                ReportLine.NOT_READ to "EgtKorin no lo ha podido leer",
                ReportLine.NAME_CHANGED to "(EgtKorin ha quitado caracteres que no se ven o que deforman el texto)",
                ReportLine.LEVEL_NONE to "ninguno; eso no garantiza nada sobre la app",
                ReportLine.LIST_DATE_UNKNOWN to "no se conoce",
            ),
            mapOf(
                ReportAccess.ACCESSIBILITY to "accesibilidad",
                ReportAccess.DEVICE_ADMIN to "administradora del dispositivo",
                ReportAccess.NOTIFICATIONS to "leer las notificaciones",
                ReportAccess.OVERLAY to "mostrarse sobre otras apps",
                ReportAccess.SMS_APP to "ser la app de SMS",
                ReportAccess.KEYBOARD to "ser el teclado",
                ReportAccess.AUTOFILL to "ser el servicio de autorrelleno",
            ),
        )

    val EN =
        ReportWords(
            mapOf(
                ReportLine.HEAD to
                    "Technical data read by EgtKorin %1\$s on %2\$s (according to the clock of the phone). The " +
                    "level, its reasons and the list, if given, are those EgtKorin had stored after its last " +
                    "analysis, which has its own date. If Android did not let it read something in that analysis, " +
                    "the level and the reasons may come, in whole or in part, from an earlier one. The other data " +
                    "about the app was read when this file was made. This file does not say who put the app on " +
                    "the phone, and it does not state that anyone has watched anyone. It is not an expert report. " +
                    "What could not be read is marked.",
                ReportLine.HEAD_QUOTES to
                    "What is between «» was not written by EgtKorin: whoever made the app chose it, or Android " +
                    "gives it, and it may not be true. If it was very long, it has been cut and ends in an " +
                    "ellipsis; if it had quotation marks of that kind, they have been changed.",
                ReportLine.NAME to "App name",
                ReportLine.PACKAGE to "Package name",
                ReportLine.VERSION to "Version (number and name)",
                ReportLine.FILE to "App file and its SHA-256",
                ReportLine.CERTIFICATE to
                    "SHA-256 of the oldest certificate of the app signer (it may not be the current one)",
                ReportLine.INSTALLED to "Installation date (according to Android)",
                ReportLine.UPDATED to "Last installation or update (according to Android)",
                ReportLine.INSTALLER to "Store or app that installed it (according to Android)",
                ReportLine.INSTALLER_UNCONFIRMED to
                    "Store or app that installed it, according to Android, which EgtKorin could not confirm",
                ReportLine.GRANTED_SCOPE to
                    "Permissions: this lists the ones Android gives as granted among those that Android itself " +
                    "classes as “dangerous” (they give access to sensitive data or functions). The others are not " +
                    "listed. A granted permission does not mean that the app has used it.",
                ReportLine.GRANTED to "Granted permission (according to Android)",
                ReportLine.GRANTED_CLASS_UNKNOWN to
                    "(EgtKorin could not find out its class; it is listed in case Android classes it as " +
                    "“dangerous”)",
                ReportLine.ACTIVE_SCOPE to
                    "Special access: only these seven are checked: accessibility, device administrator, reading " +
                    "notifications, showing over other apps, being the SMS app, being the keyboard and being the " +
                    "autofill service. Others are not checked, such as access to all files, seeing the use of " +
                    "other apps or installing apps.",
                ReportLine.ACTIVE to "Special access switched on (according to Android)",
                ReportLine.DECLARES_VPN to
                    "The app declares a VPN function. This report does not say whether it is running.",
                ReportLine.NO_VPN to
                    "EgtKorin checked whether the app declares a VPN function and did not find one. That " +
                    "guarantees nothing about the app.",
                ReportLine.VPN_NOT_READ to "EgtKorin could not read whether the app declares a VPN function.",
                ReportLine.LEVEL to
                    "Level in EgtKorin after its analysis of %1\$s",
                ReportLine.LEVEL_NOT_GIVEN to
                    "Level, reasons and lists: not given. EgtKorin could not confirm an analysis made for this " +
                    "report and of the app as it is installed now. This can happen, for example, if the app " +
                    "antivirus is off, if the analysis did not finish in time or if the app changed meanwhile. " +
                    "That they are not given says nothing, good or bad, about the app.",
                ReportLine.EARLIER_MATCH to
                    "An earlier analysis did find a match with a list. It may be of another version or another " +
                    "installation of the app.",
                ReportLine.REASONS to
                    "Reason (from that analysis or an earlier one)",
                ReportLine.LIST to "List data: %1\$s, licence %2\$s, modified by EgtKorin. List date: %3\$s.",
                ReportLine.PHONE to "Phone model and Android version",
                ReportLine.SHARE_WARNING to
                    "Share this file only with whoever is helping you. Publishing it may put you at risk or cause " +
                    "you legal problems.",
                ReportLine.NONE to "Android gives none",
                ReportLine.INSTALLER_NONE to "Android does not say which",
                ReportLine.NOT_READ to "EgtKorin could not read it",
                ReportLine.NAME_CHANGED to
                    "(EgtKorin has removed characters that cannot be seen or that distort the text)",
                ReportLine.LEVEL_NONE to "none; that guarantees nothing about the app",
                ReportLine.LIST_DATE_UNKNOWN to "not known",
            ),
            mapOf(
                ReportAccess.ACCESSIBILITY to "accessibility",
                ReportAccess.DEVICE_ADMIN to "device administrator",
                ReportAccess.NOTIFICATIONS to "reading notifications",
                ReportAccess.OVERLAY to "showing over other apps",
                ReportAccess.SMS_APP to "being the SMS app",
                ReportAccess.KEYBOARD to "being the keyboard",
                ReportAccess.AUTOFILL to "being the autofill service",
            ),
        )
}
