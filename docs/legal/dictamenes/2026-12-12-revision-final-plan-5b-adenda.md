<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Adenda a la revisión legal final del Plan 5b: textos de la ola de correcciones de la Tarea 29

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de un abogado
  colegiado.
- **Fecha de referencia:** 2026-12-12. Rama `claude/android-antimalware-app-mzchz4`, commits `4824193`, `8d13285`
  y `b0ce593` (paquete `task-29-android-review-package.diff`).
- **Destinatario:** Egt17baa, titular de EgtKorin (GPL-3.0-only, gratuito, sin ánimo de lucro, publicado en GitHub).
- **Regla del titular:** «no quiero que me demanden». Ante la duda, la redacción más prudente o el rechazo.
- **Antecedentes:** dictamen `2026-12-12-revision-final-plan-5b.md` (C1, I1, I2, I3; lo llamo «el dictamen»);
  decisiones del director 6, §18; informe del implementador `task-29-android-report.md`; informe de fuentes
  primarias sobre *stalkerware* (scratchpad de la sesión, 2026-12-12).
- **Método:** se han leído los valores actuales de cada clave en `values/strings.xml` y `values-es/strings.xml`, el
  diff de esos ficheros, `AppAlerts.kt`, `AppDetailScreen.kt` (diff), la ficha de Echap en
  `docs/legal/fuentes-de-datos.md` (diff), `release.yml`, `lists.yml`, `scripts/fetch_snapshot.py` y
  `scripts/check_spdx_headers.py`. Los textos del informe coinciden con los recursos. No se ha visto nada en pantalla.
  «Verificado» significa contrastado hoy en la fuente oficial citada.

## 1. Veredicto

**FAVORABLE CON CONDICIONES.** Recuento: **0 Críticos, 2 Importantes, 5 Menores.**

- C1 (i) está bien resuelto en lo esencial: la notificación ya no ofrece «Desinstalar», la ficha de la app pide una
  elección clara antes del diálogo del sistema y nada se desinstala solo. Es lo que pide la Coalition Against
  Stalkerware («a clear choice whether to remove the stalkerware or not»).
- I1 e I2 están aplicados con el texto exacto del dictamen; los cuatro textos extra de vigilancia son correctos.
- La condición abierta de I3 está bien redactada y es más estricta que la del dictamen, como manda el §18.
- **Condición para cerrar la Tarea 29:** sustituir `apps_uninstall_safety` (ES y EN) por el texto del §3 (resuelve
  I-A e I-B y los Menores M1 a M3) y ajustar las pruebas que fijan frases del texto actual
  (`AppDetailScreenTest`, `AppStringsTest`: hoy buscan «cambia tus contraseñas» y «también desaparecen las pruebas»).
  Con ese cambio, el veredicto pasa a **FAVORABLE** sin nueva lectura. Los Menores M4 y M5 pueden ir al lote final.

## 2. Verificación de los datos de contacto

| Dato del texto | Fuente oficial consultada hoy | Resultado |
|---|---|---|
| 016: gratuito, confidencial, 24 horas; atiende «todas las formas de violencia contra las mujeres» | Ministerio de Igualdad, `violenciagenero.igualdad.gob.es/informacion-3/recursos/telefono016/` | **Verificado.** «Gratuito.», «Confidencial.», «Atención en 53 idiomas por teléfono (24 horas)»; correo y chat también 24 h. |
| WhatsApp 600 000 016, solo mensajes | Misma página | **Verificado:** «este número solo admite WhatsApp, no admite llamadas de teléfono». **La página no da horario del WhatsApp** (ver M1). |
| La llamada puede quedar en el registro del teléfono | Misma página | **Verificado por contraste:** algunos fabricantes (BQ, Huawei, LG, Samsung, ZTE) evitan que la llamada quede en el registro, solo en ciertos modelos comprados en España. «Puede quedar» es exacto; prometer lo contrario no lo sería. |
| «No aparece en la factura» (omitido) | Misma página | **No consta.** La palabra «factura» no aparece. La omisión es correcta. |
| 112 en una emergencia | Misma página («Derivación de llamadas de emergencia al 112») e Igualdad, «Qué hacer» (`…/informacion-3/quehacer/`: «teléfono gratuito de asistencia inmediata 112») | **Verificado** para España. |
| 017 de INCIBE, 8:00 a 23:00 | INCIBE, FAQ de «Tu Ayuda en Ciberseguridad» (`incibe.es/linea-de-ayuda-en-ciberseguridad/faq`) | **Verificado:** «de 8:00 a 23:00 durante todos los días del año (incluidos sábados, domingos y festivos)»; «gratuita, confidencial y personalizada». **Pero** la misma FAQ dice que el servicio «no hace las funciones de un soporte técnico de tus dispositivos» y que no es «canal de denuncia, sino de asesoramiento» (ver I-A). La página principal de la línea no respondió hoy (tiempo agotado); el horario coincide en la FAQ y en el resultado de búsqueda. |
| Enlace CAS para víctimas | `stopstalkerware.org/information-for-survivors/` | **404 hoy** (comprobado con `curl`). El contenido está en `/stalkerware-detection-removal-and-prevention/` (200). La app no enlaza nada: correcto. |

## 3. Tabla de textos

«OK» = se aprueba tal cual. «Cambiar» = el texto exacto de sustitución va en las columnas ES y EN.

| Clave | Veredicto | Texto de sustitución ES | Texto de sustitución EN |
|---|---|---|---|
| `apps_uninstall_safety_title` («Antes de eliminar» / «Before you remove it») | OK | — | — |
| `apps_uninstall_safety` | **Cambiar** (I-A, I-B, M1, M2, M3) | Esta app coincide con la lista de malware conocido. Algunas apps de ese tipo sirven para vigilar a una persona sin que lo sepa. Si crees que alguien la instaló para vigilarte, ten en cuenta que esa persona puede notar que la desinstalas. En una emergencia, llama al 112 o al número de emergencias de tu país. Si temes por tu seguridad, antes de desinstalarla pide ayuda desde otro dispositivo de confianza y, con esa ayuda, decide cómo cambiar tus contraseñas. Desinstalarla puede borrar pruebas: si piensas denunciarlo, pide consejo antes sobre cómo guardarlas (por ejemplo, capturas de pantalla y el nombre de la app). En España, el 016 atiende a víctimas de violencia contra las mujeres: es gratuito y confidencial, y por teléfono funciona las 24 horas. También atiende por WhatsApp en el 600 000 016 (solo mensajes). Las llamadas y los mensajes pueden quedar en el móvil desde el que los hagas. Para dudas de ciberseguridad, está el 017 de INCIBE, todos los días de 8:00 a 23:00. | This app matches the known-malware list. Some apps of that kind are used to watch a person without their knowledge. If you think someone installed it to watch you, bear in mind that they may notice that you uninstall it. In an emergency, call your local emergency number (112 in the EU). If you fear for your safety, before you uninstall it, ask for help from another device you trust and, with that help, decide how to change your passwords. Uninstalling it may erase evidence: if you are thinking of reporting it, first ask for advice on how to keep the evidence (for example, screenshots and the app's name). In Spain, 016 helps victims of violence against women: it is free and confidential, and its phone line is open 24 hours. It also answers on WhatsApp at 600 000 016 (messages only). Calls and messages may stay on the phone you use to make them. For cybersecurity questions, there is INCIBE's 017, every day from 8:00 to 23:00. |
| `apps_uninstall_safety_confirm` («Desinstalar de todos modos» / «Uninstall anyway») | OK | — | — |
| `apps_uninstall_safety_cancel` («Cancelar» / «Cancel») | OK | — | — |
| `apps_alert_uninstall` (eliminada) | OK (su retirada es C1 (i)) | — | — |
| `shield_protected` («Protección activa» / «Protection on») | OK (I1) | — | — |
| `shield_detail_protected` | OK (I1, texto exacto del dictamen) | — | — |
| `files_honest_limit` | OK (I2, texto exacto del dictamen) | — | — |
| `files_card_realtime` («Activado: Descargas en tiempo real») | OK (I2) | — | — |
| `files_card_periodic` («Activado: Descargas cada 15 minutos») | OK (I2) | — | — |
| `files_watch_realtime` («Vigilancia de Descargas en tiempo real») | OK (I2) | — | — |
| `files_watch_periodic` («Revisión de Descargas cada 15 minutos» / «Downloads checked every 15 minutes») | OK (extra) | — | — |
| `files_watch_stopped` («Vigilancia de Descargas en tiempo real detenida») | OK (extra) | — | — |
| `files_watch_stopped_periodic_on` | OK (extra) | — | — |
| `files_watch_stopped_periodic_on_no_cause` | OK (extra; sigue sin nombrar causa, como aprobó el dictamen) | — | — |
| `files_issue_size_unconfirmed` («No se pudo comprobar que el archivo llegó entero» / «It could not be confirmed that the whole file arrived») | OK (CRY-021; nunca dice «sin coincidencias» ni «completo») | — | — |
| Ficha de Echap, condición abierta nueva (`fuentes-de-datos.md`) | OK, con M4 | Ver M4 | — |

Comprobaciones transversales sobre todos los textos nuevos o cambiados:

- **Ninguno** dice «seguro», «limpio», «sin peligro» ni «safe» de un resultado. «Protección activa» describe un
  estado del filtro, no un resultado, y va con «Ninguna protección lo detecta todo».
- **Ninguna promesa de protección** más allá de lo hecho: la vigilancia nombra siempre Descargas y su periodicidad.
- **Sin riesgo de difamación:** el diálogo atribuye la coincidencia a «la lista de malware conocido» y la frase sobre
  vigilancia es genérica («algunas apps de ese tipo»). No se llama *stalkerware* a ninguna app concreta (se mantiene
  el §5.2 del dictamen; art. 9 LCD por su contenido).
- **Sin texto copiado:** no hay frases de la CAS ni de INCIBE (INCIBE prohíbe la transformación de sus contenidos;
  la CAS no tiene licencia abierta). Las ideas (riesgo de que el agresor lo note, pérdida de pruebas, pedir ayuda
  desde otro dispositivo) no son objeto de propiedad intelectual. Números y horarios son datos.
- **Consumo y RGPD:** ningún texto nuevo trata datos personales ni promete un servicio. «Protección activa» cierra
  el riesgo de práctica engañosa de I1.
- **ES y EN:** son equivalentes, salvo lo que corrige el §3 (el EN ya decía «your local emergency number»; el ES
  no).

## 4. Hallazgos

### Importantes

**I-A. El 017 se presenta como «ayuda técnica», y el propio INCIBE dice que no lo es.** El texto dice «Para ayuda
técnica, está el 017 de INCIBE» / «For technical help». La FAQ oficial dice que el servicio «no hace las funciones
de un soporte técnico de tus dispositivos» y que es de asesoramiento. Una víctima puede llamar esperando que le
quiten la app y no encontrar esa ayuda; además describiríamos mal un servicio público. Sustitución: «Para dudas de
ciberseguridad, está el 017 de INCIBE, todos los días de 8:00 a 23:00» / «For cybersecurity questions, there is
INCIBE's 017, every day from 8:00 to 23:00» (incluido en el §3).

**I-B. La frase de las pruebas manda actuar en el móvil vigilado antes de pedir consejo, y dice demasiado.**
«Al desinstalarla también desaparecen las pruebas: si quizá quieras denunciarlo, guárdalas antes (por ejemplo,
capturas de pantalla…) y pide consejo»:

- Pide hacer capturas en un móvil que quizá está vigilado y solo después pedir consejo. La CAS aconseja hacer el
  plan de seguridad con un servicio de apoyo y desde un dispositivo más seguro; una captura puede verla la app espía
  y alertar al agresor, que es justo el riesgo que el diálogo quiere evitar.
- «Desaparecen las pruebas» es absoluto: desinstalar borra la app y sus datos, pero puede haber pruebas en otros
  sitios. «Puede borrar pruebas» es exacto.
- «Si quizá quieras» no es correcto en español.

Sustitución: «Desinstalarla puede borrar pruebas: si piensas denunciarlo, pide consejo antes sobre cómo guardarlas
(por ejemplo, capturas de pantalla y el nombre de la app).» (y su EN en el §3).

### Menores

**M1. El horario del WhatsApp del 016 no está verificado.** «Funciona las 24 horas, también por WhatsApp en el
600 000 016» da a entender que el WhatsApp es 24 h. La web oficial da 24 h para teléfono, correo y chat, pero no
dice el horario del WhatsApp. El §3 separa las dos frases («por teléfono funciona las 24 horas. También atiende por
WhatsApp…»).

**M2. Emergencias y rastro en el móvil.**

- El ES dice «llama al 112». El recurso `values-es` lo leen también hispanohablantes fuera de la UE, donde el 112 no
  siempre es el número de emergencias. El EN ya lo resolvía. ES nuevo: «llama al 112 o al número de emergencias de
  tu país».
- El 112 pasa al principio de las referencias: en peligro, lo primero que debe leerse es el número de emergencia.
- «La llamada puede quedar en el registro del teléfono» no cubre los mensajes de WhatsApp, que el texto ofrece justo
  antes. Nuevo: «Las llamadas y los mensajes pueden quedar en el móvil desde el que los hagas».

**M3. «Cambia tus contraseñas» como instrucción directa.** Cambiar contraseñas también puede notarlo el agresor
(la CAS advierte de que «making significant changes may be detected»). Además, en la frase actual no queda claro si
«desde otro dispositivo de confianza» se refiere también a pedir ayuda. Nuevo: «pide ayuda desde otro dispositivo de
confianza y, con esa ayuda, decide cómo cambiar tus contraseñas».

**M4. Ficha de Echap: dos precisiones.**

- La condición dice que Echap no se publica «ni en una release del APK», pero la comprobación solo falla en `main` y
  en un PR a `main`. La afirmación es cierta por construcción: el APK solo incluye la instantánea `lists-current`
  firmada, y esa firma solo existe en ejecuciones de `lists.yml` en `main` (`fetch_snapshot.py`, `lists.yml`).
  Conviene decirlo en la ficha, añadiendo al final de la condición: «La release del APK queda cubierta porque solo
  incluye la instantánea `lists-current`, que solo se firma y publica desde `main`.»
- La ficha dice que «la Tarea 29 del Plan 5b copia esta lista a `pendientes-plan-5b.md`», pero ese fichero no existe.
  O se crea, o se cambia la frase a la ubicación real del registro de pendientes.
- Opcional: en la nota del enlace 404, añadir que el contenido para víctimas está hoy en
  `stopstalkerware.org/stalkerware-detection-removal-and-prevention/` (comprobado el 2026-12-12), sin enlazarlo en
  la app.

**M5. Lo que el dictamen pedía y pasa al plan (ii).** Ver §5 (desviaciones 4 y 6). Se registra para que el diseño
del plan (ii) lo incluya: la línea fija con la nota de seguridad en la ficha de la app, la etiqueta que distinga el
*stalkerware* del malware ordinario (CAS) y el aviso discreto (Opción B del dictamen). Mientras los datos de Echap no
se publiquen, no bloquea.

## 5. Desviaciones del implementador respecto del dictamen

| # | Desviación | ¿Aceptable? | Motivo |
|---|---|---|---|
| 1 | Título «Antes de eliminar» / «Before you remove it» en vez de «Antes de desinstalar» | **Sí** | Lo fija el §18. Es neutro, no presiona y no afirma nada de la app. La diferencia con el botón «Desinstalar» no confunde. |
| 2 | Botones «Desinstalar de todos modos» / «Cancelar» en vez de «Desinstalar» / «Ahora no» | **Sí, y mejor** | «De todos modos» deja claro que se ha leído el aviso y que es una decisión de la persona (la «elección clara» de la CAS). «Cancelar» es neutro: «Ahora no» sugería que debe hacerse luego. |
| 3 | Omitida la frase «no aparece en la factura» del 016 | **Sí, obligado** | La web oficial no lo dice hoy. Ante la duda, no se promete. |
| 4 | Sin la línea con enlace a la nota de seguridad en la ficha | **Sí, de forma provisional** | La nota no existe y no hay enlaces externos (CAS da 404). El diálogo ya lleva el aviso. Pasa al plan (ii) (M5). Solo es aceptable porque Echap sigue sin publicarse. |
| 5 | Cuatro textos extra de vigilancia (`files_watch_periodic`, `files_watch_stopped`, `files_watch_stopped_periodic_on`, `files_watch_stopped_periodic_on_no_cause`) | **Sí** | Aplican el criterio de I2 (nombrar Descargas) a todos los estados. Son exactos y coherentes en ES y EN. |
| 6 | La comprobación de Echap bloquea también la publicación programada de todas las listas desde `main` | **Sí** desde el punto de vista legal | Es el «ante la duda, rechazar» y lo que dice el §18 («nothing reaches main»). Consecuencia práctica para el titular: mientras siga abierta, no se puede fusionar nada a `main` ni publicar listas. La alternativa (sacar Echap de `data/sources.json` para `main`) sería igual de válida legalmente. Es una decisión de calendario del titular, ligada a la confirmación pendiente del §18 C.2. |
| 7 | Sin texto copiado de CAS ni de INCIBE; sin etiqueta «stalkerware» por app | **Sí** | Es lo que pedía el dictamen. |

## 6. La condición abierta de Echap (I3)

**Correctamente redactada.**

- Dice qué queda prohibido (publicar datos de Echap en el APK y en las listas) y hasta cuándo (cierre del plan C1
  (ii)). Es más estricta que el I3 del dictamen, que solo exigía la Opción A; lo manda el §18.
- Cita sus fuentes (dictamen, I3; §18) y dice que C1 (i) ya está hecho.
- Nombra a sus dueños: el titular decide y sitúa el plan; el plan lo implementa y lo cierra con su *commit*.
- Dice qué la fija (`EchapVictimSafetyGate`) y cuándo falla (`main` y PR a `main`). Según el informe, la prueba se
  ha comprobado en los dos sentidos.
- Recoge la nota del 404.

Solo faltan las precisiones de M4. La confirmación del titular del §18 C.2 (que Echap espere al plan (ii) y no solo
al (i)) sigue pendiente; la condición ya implementa la opción más prudente.

## 7. Lo que no se ha podido verificar

- Nada se ha visto en pantalla. El diálogo es largo (unas 9 líneas en un móvil); no se ha comprobado que se
  desplace bien ni que los botones queden visibles.
- La página principal de la línea 017 de INCIBE no respondió hoy. El horario y el alcance se han verificado en su FAQ
  oficial.
- No se ha verificado el horario del canal de WhatsApp del 016 (la web no lo da).
- No se ha comprobado que `lists-current` publicado hoy no contenga ya datos de Echap. Se deduce de que las listas
  solo se publican desde `main` y Echap se añadió en esta rama, pero no se ha mirado la release.
- No se ha comprobado que las apps de *stalkerware* de la lista lean notificaciones o hagan capturas de la pantalla
  (base del riesgo de I-B y de M5). Es un riesgo razonable según la CAS, no un hecho probado.
- No se han releído hoy el art. 9 LCD, los arts. 5 y 7 LCD ni el art. 1902 CC. Se citan por su contenido.
- **Debe confirmar un abogado colegiado en España, y conviene que lo lea una entidad de apoyo a víctimas:** el texto
  final de `apps_uninstall_safety`. Es la verificación que este despacho no puede hacer.
- Esta adenda es un borrador profesional para revisión por el abogado responsable y no sustituye la firma de un
  colegiado.
