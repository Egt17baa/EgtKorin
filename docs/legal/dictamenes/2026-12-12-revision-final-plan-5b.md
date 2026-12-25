# Revisión legal final del Plan 5b (Tarea 29): textos, «Licencias», Echap, víctimas de *stalkerware* y privacidad

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de un abogado
  colegiado.
- **Fecha de referencia:** 2026-12-12. Código revisado: `96e1f4b` (rama `claude/android-antimalware-app-mzchz4`).
- **Destinatario:** Egt17baa, titular de EgtKorin. EgtKorin tiene licencia GPL-3.0-only y sus listas propias son
  Apache-2.0. Se publica en GitHub, no en Google Play. Es gratuito, sin ánimo de lucro, sin publicidad y sin
  donaciones. El titular está en España.
- **Regla del titular:** «tampoco quiero que me demanden». Ante la duda, la redacción más prudente o el rechazo.
- **Antecedentes:**
  - `2026-12-11-textos-del-antimalware-de-archivos.md` (dictamen anterior; lo llamo «dictamen de textos»).
  - `2026-12-10-ampliacion-licencias-de-datos.md`, §4.1.
  - `2026-12-11-cambio-a-gpl-3.0-only.md`.
  - `docs/legal/fuentes-de-datos.md`, §4 y §9 (ficha de Echap).
  - un documento privado (lo que otras tareas dejaron para
    esta revisión).
- **Método:** se han leído los recursos de cadenas `values{,-es}/strings.xml` (diferencia `7ebbb02..96e1f4b`) y el código
  que los muestra (`FilesModuleState.kt`, `FilesModuleCard.kt`, `QuarantineScreen.kt`, `SaveAsRestore.kt`,
  `AppDetailScreen.kt`, `AppAlerts.kt`, `AlertPolicy.kt`, `WatchedFolders.kt`, `WatchPlan.kt`, `FileScanScheduler.kt`,
  `FileScanWorker.kt`, `FullScanCursor.kt`, `LicensesScreen.kt`, `FileScanEntities.kt`, el manifiesto y
  `data_extraction_rules.xml`). También se han leído `README.md`, `NOTICE`, `SECURITY.md`, `data/sources.json`,
  `scripts/publish_lists.py`, `.github/workflows/release.yml` y `android.yml`. No se ha ejecutado nada en un
  dispositivo. «Leído» significa que se estableció leyendo el texto o el código. «Verificado» significa que se contrastó
  con la fuente citada.

> **Nota de corrección (2026-12-25).** En el §4, los textos propuestos en I2 (`files_honest_limit`) y M3 (`quarantine_save_as_left_behind`) están sustituidos. Vale el de `strings.xml`; el motivo está en la nota de `2026-12-19-lote-legal-final.md`.

## 1. Conclusión y veredicto por bloque

| Bloque | Veredicto |
|---|---|
| 1. Textos de cara al usuario del Plan 5b | **Favorable con cambios.** Hay dos Importantes (I1 «Estás protegido», I2 alcance y periodicidad de la vigilancia) y diez Menores (M1 a M10). Ningún texto llama malware a un archivo o a una app como hecho. «Sin coincidencias» nunca dice «seguro» ni «limpio». «No se pudo analizar» y «Análisis parcial» son claros. |
| 2. Pantalla «Licencias» y textos en el APK | **Favorable, sin cambios.** |
| 3. Atribución de Echap y su ficha | **Favorable con cambios.** La atribución cumple CC BY 4.0 §3(a). A la ficha le falta la condición abierta de seguridad de víctimas (I3) y hay dos matices en el cauce de rectificación (M11). |
| 4. Seguridad de víctimas de *stalkerware* | **Crítico (C1). Bloquea cualquier release del APK con datos de Echap** hasta que el titular elija una opción del §5 y esté implementada. |
| 5. Privacidad | **Favorable con un cambio menor** (M12: una línea en el `README.md`). |
| 6. Pendientes traídos de otras tareas | Resueltos en este dictamen (§7). |

**Recuento:** 1 Crítico, 3 Importantes y 12 Menores.

## 2. Hechos relevantes (leídos)

1. **Vigilancia.** La vigilancia en tiempo real (`FileObserver`) y la revisión de 15 minutos cubren **solo `Download`**,
   con dos niveles de subcarpetas y un máximo de 64 carpetas (`WatchedFolders`). Ver `FileScanMode.PERIODIC` («a
   recovery scan of the watched folders»). Ninguna carpeta de mensajería se vigila. El resto del almacenamiento se
   revisa solo con el análisis completo: el semanal, que exige que el móvil se esté cargando y esté inactivo
   (`enableWeekly`), o el que pide el usuario.
2. **«Tiempo real»** solo aparece en los SDK medidos por la CI (34 a 37, es decir, Android 14 a 17;
   `RealtimeSupport.MEASURED_SDKS`). La latencia medida es de 6,0 a 6,5 s. En otro SDK, el modo es «Revisión cada 15
   minutos».
3. **La revisión de 15 minutos** es un `PeriodicWorkRequest` de 15 minutos sin restricciones: es el mínimo de Android.
   Android puede diferirla (Doze, modo de ahorro). Esto es comportamiento documentado de WorkManager. **No se ha
   contrastado hoy con la documentación de Android.**
4. **`files_watch_stopped_periodic_on_no_cause`** solo se muestra con el modo `STOPPED`, y el coordinador nunca
   informa `STOPPED` sin tener la revisión de 15 minutos en cola (`WatchPlan.kt`, `docs/android.md`). Es cierto.
5. **Avisos de apps.** El aviso de coincidencia de una app lleva el nombre de la app, el paquete, la frase fija y los
   botones «Desinstalar» y «Ver detalles» (`AppAlerts.post`). La pantalla de bloqueo solo muestra
   `apps_alert_public`. Confiar en una app no oculta nunca una coincidencia (`AlertPolicy`, línea 28).
6. **Listas.** KHS1 y la lista DNS **no guardan la fuente de cada entrada**: EgtKorin no sabe si una coincidencia viene
   de Echap. Los dominios de Echap (C2 de *stalkerware*) se bloquean en el filtro DNS **sin que el usuario decida
   nada**. El aviso de bloqueo ofrece «Permitir este dominio».
7. **El escudo** dice «Estás protegido» / «You are protected» (`shield_protected`) y «El filtro DNS bloquea phishing y
   malware» (`shield_detail_protected`). Estos textos son anteriores al Plan 5b y ningún dictamen los ha leído.

## 3. Normativa y verificación

| Cita | Fuente y fecha | Resultado |
|---|---|---|
| CC BY 4.0, §3(a)(1) a (3) | creativecommons.org, leído el 2026-12-11 (dictamen de textos) | Se mantiene la verificación. No se ha vuelto a leer hoy. |
| Coalition Against Stalkerware, «Information for tech companies» | `https://stopstalkerware.org/information-for-tech-companies/`, abierto el 2026-12-12 | **Verificado.** Literal: «Because the removal of stalkerware can be detected by the person who installed it, it is important for the device owner to be given a clear choice whether to remove the stalkerware or not.» Recomienda «Clearly notify users about the kind of threat found on the device that distinguishes it from ordinary malware…», «Give the user a clear choice whether to remove the stalkerware or not» y, si la detección ocurre al instalar, «Do not allow the stalkerware to be added to any safe list». |
| CAS, página para víctimas | `https://stopstalkerware.org/information-for-survivors/` | **No verificado: devuelve 404 hoy.** El enlace que citan la ficha de Echap y el dictamen de textos está roto. Razón añadida para no ponerlo en la app. |
| FTC, «Stalkerware: What To Know» | `https://consumer.ftc.gov/articles/stalkerware-what-know`, abierto el 2026-12-12 | **Verificado.** «may escalate their abuse if they suspect you’re cutting off their access to your phone»; «before you remove stalkerware, reach out to a domestic violence advocate»; usar el dispositivo de otra persona. |
| NNEDV Safety Net (techsafety.org) | Solo resultado de búsqueda, no abierto | Coincide con la FTC (escalada al retirar; plan de seguridad). **Referencia por confirmar.** |
| Servicio 016 (Ministerio de Igualdad) | La Moncloa, «Teléfono 016: ¿qué es y cómo funciona?» (2026), abierto el 2026-12-12 | **Verificado.** Atiende a «víctimas de todas las formas de violencia contra las mujeres». Es gratuito, confidencial y funciona 24 horas. WhatsApp 600 000 016. «Las llamadas al 016 no quedan registradas en la factura, pero sí pueden hacerlo en el teléfono.» |
| Art. 197 CP; art. 1902 CC; arts. 5 y 7 LCD; arts. 18 y 20 TRLGDCU; art. 9 LCD (denigración) | — | No se han vuelto a leer hoy. Se citan por su contenido general. **Pendiente de verificar el literal vigente.** |
| Directiva (UE) 2024/2853 (responsabilidad por productos defectuosos), exclusión del software libre fuera de una actividad comercial | — | **Pendiente de verificar** el artículo exacto y el estado de la transposición española (el plazo era diciembre de 2026). |
| RGPD, art. 2.2.c) (exención doméstica) | — | Se cita por su contenido. Sin verificación hoy. |

## 4. Textos que deben cambiar

En las columnas de propuesta, «—» significa que no cambia. La clave nueva se indica con «(nueva)».

| # | Clave | Texto actual (es) | Problema | Propuesta es | Propuesta en | Gravedad |
|---|---|---|---|---|---|---|
| C1 | `apps_alert_uninstall` (acción de la notificación) y `apps_action_uninstall` | «Desinstalar», sin aviso previo | Retirar *stalkerware* puede alertar al agresor (CAS, FTC). La notificación ofrece desinstalar con un toque, sin información. Ver §5. | Según la opción que elija el titular (§5). | Según §5. | **Crítico** |
| I1 | `shield_protected` | Estás protegido | Afirma una protección total que ninguna app da. Contradice el anti-objetivo «Afirmar una protección que no existe». Hay riesgo de práctica engañosa si algo pasa (arts. 5 y 7 LCD, por su contenido) y de reclamación de consumo. | Protección activa | Protection on | **Importante** |
| I1 | `shield_detail_protected` | El filtro DNS bloquea phishing y malware. | Dice que bloquea «el» phishing y «el» malware. Solo bloquea lo que está en las listas. | El filtro bloquea las webs que figuran en las listas de phishing y malware de EgtKorin. Ninguna protección lo detecta todo. | The filter blocks the sites that are in EgtKorin's phishing and malware lists. No protection detects everything. | **Importante** |
| I2 | `files_honest_limit` | EgtKorin solo reconoce archivos que ya están en su lista … solo se comparan por su hash. | No dice que la vigilancia solo cubre Descargas, ni que la revisión de 15 minutos puede retrasarse. Un usuario puede creer que todo el móvil se vigila en tiempo real. | EgtKorin solo reconoce archivos que ya están en su lista de malware conocido y aplica unas reglas de riesgo. Un archivo nuevo puede ser peligroso aunque aquí no aparezca. La vigilancia, en tiempo real o cada 15 minutos, solo cubre la carpeta Descargas; Android puede retrasar la revisión cada 15 minutos. El resto de tus archivos se revisa en el análisis completo: el semanal, que Android hace mientras el móvil se carga y no se usa, o el que pidas. No puede ver dentro de las carpetas privadas de otras apps, y algunos formatos (RAR, 7z, tar, gzip y documentos de Office antiguos) solo se comparan por su hash. | EgtKorin only recognises files that are already in its known-malware list and applies a few risk rules. A new file can be dangerous even if it does not show up here. Watching, in real time or every 15 minutes, only covers the Downloads folder; Android may delay the 15-minute check. Your other files are checked by the full scan: the weekly one, which Android runs while the phone is charging and not in use, or the one you ask for. It cannot see inside the private folders of other apps, and some formats (RAR, 7z, tar, gzip and old Office documents) are only compared by their hash. | **Importante** |
| I2 | `files_card_realtime` | Activado: vigilancia en tiempo real | En la tarjeta del inicio no dice el alcance. | Activado: Descargas en tiempo real | On: Downloads in real time | **Importante** |
| I2 | `files_card_periodic` | Activado: revisión cada 15 minutos | Igual. | Activado: Descargas cada 15 minutos | On: Downloads every 15 minutes | **Importante** |
| I2 | `files_watch_realtime` (interruptor y estado) | Vigilancia en tiempo real | Igual. En un SDK no medido el interruptor promete algo que no se dará (es el residuo aparcado «real-time switch shown on every SDK»). | Vigilancia de Descargas en tiempo real | Real-time watching of Downloads | **Importante** |
| I2 | Condición C11 (nueva) | — | `files_honest_limit` debe verse en la pestaña Archivos junto al estado de la vigilancia, no solo junto a los resultados (C2). Si el SDK no está en `MEASURED_SDKS`, el interruptor de tiempo real no se muestra o se muestra desactivado con `files_watch_periodic`. | — | — | **Importante** |
| I3 | Ficha de Echap, «Condiciones abiertas» (`fuentes-de-datos.md` §9) | No figura | Falta la condición de seguridad de víctimas (m5 de la Tarea 12). | Añadir: «Seguridad de víctimas de *stalkerware*: ninguna release del APK con datos de Echap hasta que el titular elija una opción del dictamen `2026-12-12-revision-final-plan-5b.md` §5 y esté implementada. Dueño: titular (decisión) y Plan 6 (implementación).» Añadir también la nota de que el enlace `stopstalkerware.org/information-for-survivors/` da 404 (2026-12-12). | — | **Importante** |
| M1 | `apps_trust_confirm` (nueva), en lugar de `apps_trusted_note` en el diálogo de «Confío en esta app» | Confías en esta app: no recibirás avisos de riesgo sobre ella. … | Antes de confirmar dice «Confías», como si ya estuviera hecho. | Si confías en esta app, EgtKorin dejará de avisarte de su riesgo. Si coincide con malware conocido, lo seguirá indicando. Si la app pasa a estar firmada con otro certificado, la confianza dejará de contar. | If you trust this app, EgtKorin will stop alerting you about its risk. If it matches known malware, EgtKorin will still show it. If the app gets signed with another certificate, the trust will no longer count. | Menor |
| M2 | `files_access_explainer` | … y para devolver a su carpeta lo que restaures. … | Puede leerse como si cubriera los archivos elegidos o compartidos, que se restauran con «Guardar como». | … para mover a ella un archivo con riesgo cuando tú se lo pides; y para devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. … (el resto, igual) | … to move a risky file there when you ask it to; and to put back in its folder what you restore of what it moved from your folders. … (the rest, unchanged) | Menor |
| M3 | `quarantine_save_as_left_behind` | Una restauración no terminó y no se pudo borrar el archivo incompleto que dejó: %1$s. No es tu archivo restaurado: bórralo de la carpeta donde lo guardaste. | No dice que el archivo sigue en la cuarentena. No advierte de que la copia parcial puede contener parte de un archivo marcado. Además, el texto va en singular aunque `%1$s` puede llevar varios nombres. | Una restauración no terminó; el archivo sigue en la cuarentena. Quedó en la carpeta que elegiste una copia incompleta que EgtKorin no pudo borrar: %1$s. No la abras: bórrala desde esa carpeta. | A restore did not finish; the file is still in the quarantine. An incomplete copy that EgtKorin could not delete was left in the folder you chose: %1$s. Do not open it: delete it from that folder. | Menor |
| M4 | Plurales: `files_full_progress_text`, `files_picked_count`, `files_full_last`, `files_full_last_found`, `files_folders_overflow`, `files_quarantine_usage`, `files_results_no_match_count`, `apps_alert_high_summary` | «%1$d archivos…», «Otras %1$d carpetas…», «%1$d apps…» | Con 1 dan «1 archivos», «Otras 1 carpetas», «1 apps». No es un problema legal, pero da poca credibilidad a una pantalla de seguridad. | Pasarlos a `<plurals>` (one / many / other en es; one / other en en), con el mismo texto y la forma singular («%1$d archivo revisado», «Otra carpeta solo se revisa cada 15 minutos», «%1$d app con riesgo alto»…). `files_alert_risk_summary` ya está bien. | Same in English («%1$d file examined», «1 more folder is only checked every 15 minutes», «%1$d app with high risk»…). | Menor |
| M5 | `files_no_access_only_analyze` | Sin acceso a todos los archivos solo funciona «Analizar archivo»: no se vigila nada ni se hace el análisis completo. | Omite «Compartir con EgtKorin», que también funciona. En inglés cita «Analyze a file», que no es el rótulo («Analyse file»), y usa comillas latinas. | Sin el permiso «Acceso a todos los archivos» solo funcionan «Analizar archivo» y «Compartir con EgtKorin»: no se vigila nada ni se hace el análisis completo. | Without the “All files access” permission only “Analyse file” and “Share with EgtKorin” work: nothing is watched and no full scan runs. | Menor |
| M6 | `files_folders_overflow` | Otras %1$d carpetas solo se revisan con el análisis periódico. | «Análisis periódico» se confunde con el análisis completo semanal. Las carpetas de exceso van a la revisión de 15 minutos. | Otras %1$d carpetas solo se revisan cada 15 minutos. (plural, M4) | %1$d more folders are only checked every 15 minutes. (plural, M4) | Menor |
| M7 | `watch_filter_notification_suffix` | También revisa los archivos nuevos | No dice de dónde. `watch_notification_text` ya nombra solo Descargas. | También revisa los archivos nuevos de Descargas | It also examines new files in Downloads | Menor |
| M8 | `files_full_last_found` | Encontró %1$d archivos para revisar. | Es ambiguo. El contador suma coincidencias y riesgos (`FullScanCursor.found`). | Encontró %1$d archivos con coincidencia o riesgo. (plural, M4) | It found %1$d files with a match or a risk. (plural, M4) | Menor |
| M9 | Inglés: `files_analyzer_unstable` («analyzer») frente a `files_issue_analyzer_*` («analyser»); `quarantine_restored` («Restored as «%1$s».»); `files_detail_list` (es «Lista de hashes del: %1$s») | — | Ortografía y comillas mezcladas; en español, «del:» sobra. | es: «Lista de hashes del %1$s» | en: «analyser» en todo; «Restored as “%1$s”.» | Menor |
| M10 | `shield_detail_off` | Activa el interruptor para bloquear las webs peligrosas. | Califica las webs; el criterio es «figura en una lista». | Activa el interruptor para bloquear las webs de las listas de phishing y malware. | Turn on the switch to block the sites in the phishing and malware lists. | Menor |
| M11 | `fuentes-de-datos.md` §4.7 (cauce «App marcada por error») y §4.2 | «Además, te indicaremos qué fuente lo incluye…»; «plantilla «Dominio bloqueado por error»» | KHS1 no guarda la fuente de cada entrada: «te indicaremos» es una promesa que quizá no se pueda cumplir (habría que buscar el hash en las fuentes a mano). La plantilla de *issue* que cita el §4.2 no existe (`.github/` solo tiene `workflows/`). | «Además, si podemos comprobar qué fuente lo incluye (ESET `malware-ioc`, Cisco Talos IOCs o Echap `stalkerware-indicators`), te lo indicaremos para que puedas pedir allí la corrección.» La plantilla pasa a condición abierta del Plan 6. **Ojo:** `test_fuentes_claims_channels_name_echap` fija la frase; hay que cambiar la prueba a la vez. | — | Menor |
| M12 | `README.md` (sección nueva «Privacidad»; texto en §6) | No existe | El permiso «Acceso a todos los archivos» es amplio. Conviene explicarlo también fuera de la app. | Texto del §6. | Texto del §6. | Menor |
| — | Dictamen de textos, tabla del §4, línea 214 (`watch_notification_text`) | «…de Descargas y de las carpetas de mensajería» | El texto aprobado ya no es el vigente. | **Este dictamen lo sustituye:** el texto aprobado es «Revisando los archivos nuevos de Descargas» / «Examining new files in Downloads», que ya está en los recursos. No hace falta editar el dictamen anterior. Basta con esta remisión. | — | (sin hallazgo) |

### Textos revisados que se aprueban sin cambio

- **Nuevos de la Tarea 22:**
  - `files_watch_stopped_periodic_on_no_cause`. Es cierto (hecho 4) y no nombra causa.
  - `files_access_unknown`, `files_state_unreadable`, `files_full_incomplete_*` y `files_full_first_not_counted`.
  - `files_shield_threat`, `files_shield_threat_detail` y `shield_threat_apps_and_files`. Atribuyen la coincidencia a
    la lista y no llaman malware al archivo.
- **Nuevos de la Tarea 23:**
  - `files_consent_confirm`, `files_watch_now`, `files_folders_watched` (solo con `REALTIME`; lista carpetas reales),
    `files_full_never`, `files_full_waiting` y `files_full_offer` («el módulo no cuenta como protección»: es honesto).
  - `files_analyzer_unstable`, `files_notifications_missing` y `files_results_*`.
  - `files_detail_*`. La ficha muestra carpeta y SHA-256, como pide la condición C1.
  - `quarantine_*`. Entre ellos, `quarantine_reason_known_match`: «Coincide con malware conocido de la lista de
    hashes» atribuye la coincidencia a la lista. Los `quarantine_kept_*` dicen siempre que el archivo sigue en la
    cuarentena, y `quarantine_kept_other` no nombra causa (cierra la regla de la adenda A6).
- **Otros:**
  - `files_action_grant_access`: rótulo neutro.
  - `files_alert_risk_summary`, plural nuevo: correcto en las dos lenguas.
  - `system_screen_refused`, `obscured_touch_rejected`, `settings_update_status_until_close` y `settings_no_update`
    (carry de la Tarea 26, concern 4): exactos y sin promesa.
  - `licenses_*`: §4 del bloque 2.
- **Criterios comprobados en todo el conjunto:**
  - Ninguna clave usa «virus», «malicioso», «limpio», «seguro» ni «sin peligro» para un archivo o una app. «Malware
    conocido» aparece siempre como coincidencia con una lista. «Riesgo» lleva siempre su nota de estimación.
  - El inglés traduce fielmente, salvo M5 y M9.

## 5. Seguridad de víctimas de *stalkerware* (C1): opciones para el titular

### 5.1 El problema

Con los datos de Echap, EgtKorin puede detectar en el móvil de una víctima de violencia de pareja una app instalada
para vigilarla. Hay tres momentos de riesgo:

1. **El aviso.** Una notificación puede verla quien tenga el móvil en la mano. Y muchas apps de *stalkerware* leen las
   notificaciones del móvil. Esto último **no se ha verificado** para las apps concretas de la lista; es un riesgo
   razonable, no un hecho probado. Si la app espía lee el aviso, el agresor sabe que ha sido detectada.
2. **«Desinstalar».** Retirar la app corta el envío de datos y el agresor puede notarlo. La CAS y la FTC advierten del
   riesgo de escalada y recomiendan dar a la persona una **elección clara** y hacer antes un plan de seguridad.
3. **El filtro DNS** bloquea por su cuenta los dominios C2 de Echap. Esto también corta el envío de datos, sin que la
   persona haya decidido. Lo mitiga «Permitir este dominio», que es la elección clara a posteriori.

Límite técnico: EgtKorin **no sabe** si una coincidencia viene de Echap (hecho 6). Cualquier medida para la coincidencia
de una app se aplica a **todas** las coincidencias, sean de ESET, de Cisco Talos o de Echap.

### 5.2 Análisis jurídico

- **Responsabilidad civil (art. 1902 CC, por su contenido).** Si un agresor actúa contra la víctima, quien comete un
  delito doloso es él. Esa conducta rompe en gran medida el nexo causal con EgtKorin, y el riesgo de que prospere una
  demanda contra el titular es **bajo**. Pero no es nulo si el diseño ignora un riesgo conocido y documentado (CAS y
  FTC lo publican) y hay una alternativa sencilla. El impacto sería **muy alto**: daño físico a una persona y daño
  reputacional. Con la regla del titular, la medida razonable es adoptar la práctica reconocida.
- **Responsabilidad por productos.** La nueva Directiva (UE) 2024/2853 incluye el software, pero excluye, según mi
  lectura, el software libre que se desarrolla o suministra fuera de una actividad comercial. EgtKorin encaja en esa
  exclusión: es gratuito, sin anuncios y sin donaciones. **Pendiente de verificar** el artículo y la transposición
  española. No cambia la recomendación.
- **Deber de diligencia del sector.** Las guías no obligan por ley, pero fijan el estándar con el que un tercero (un
  juez o la prensa) medirá la conducta. La CAS pide tres cosas: identificar el tipo de amenaza de forma distinta al
  malware ordinario, dar una elección clara sobre la desinstalación y no permitir una lista segura en el momento de la
  instalación. Estado de EgtKorin:
  - **Lista segura: cumple.** La confianza nunca oculta una coincidencia.
  - **Identificación del tipo: no la puede cumplir** sin cambiar el formato de las listas (hecho 6).
  - **Elección clara: la cumple a medias.** Android pide confirmar la desinstalación, pero sin información sobre este
    riesgo.
- **Difamación y denigración (art. 9 LCD, por su contenido).** Decir «*stalkerware*» de una app concreta solo sería
  defendible si viene atribuido a la lista de Echap y la entrada es de Echap. Hoy no se puede saber, así que **no debe
  decirse** (se mantiene el §5.1 del dictamen de textos). Un aviso genérico de seguridad («algunas de esas apps
  sirven para vigilar…») no afirma nada de la app concreta.
- **Números de ayuda.** El 016 está verificado (hecho del §3). Atiende a las víctimas de violencia contra las mujeres;
  no es un servicio para cualquier víctima, y el texto debe decirlo. Un número de otro país no se ha verificado, así que
  en inglés solo se cita el de España y un genérico «emergency services». El 112 es el número europeo de emergencias
  (conocido; no verificado hoy en fuente).

### 5.3 Opciones

**Opción A — «Elección informada» (recomendada; mínimo antes de cualquier release con Echap).**

- **Notificación.** Se quita el botón «Desinstalar» de la notificación de coincidencia de una app. Quedan «Ver
  detalles» y el texto actual.
- **Ficha de la app.** Si la app es una coincidencia, «Desinstalar» abre primero un diálogo con el texto de abajo. Los
  botones son «Desinstalar» y «Ahora no». El diálogo rechaza los toques con la ventana tapada (CRY-020).
- **Misma ficha.** Bajo la frase de la coincidencia se añade una línea fija con un enlace a la nota de seguridad.
- **Filtro.** Sigue igual: bloquea, y «Permitir este dominio» se mantiene.
- **Sin enlaces externos en la app** (el de la CAS da 404).

Textos nuevos:

- `apps_uninstall_safety_title`: «Antes de desinstalar» / «Before you uninstall»
- `apps_uninstall_safety` (es): «Esta app coincide con la lista de malware conocido. Algunas apps de ese tipo sirven
  para vigilar a una persona sin que lo sepa. Si crees que alguien la instaló para vigilarte, ten en cuenta que esa
  persona puede notar que la desinstalas. Si temes por tu seguridad, antes de hacerlo pide ayuda desde un dispositivo
  de confianza. En España, el 016 atiende a víctimas de violencia contra las mujeres: es gratuito y funciona las 24
  horas, y la llamada puede quedar en el registro del teléfono. En una emergencia, llama al 112.»
- `apps_uninstall_safety` (en): «This app matches the known-malware list. Some apps of that kind are used to watch a
  person without their knowledge. If you think someone installed it to watch you, bear in mind that they may notice
  that you uninstall it. If you fear for your safety, ask for help from a device you trust before you do it. In
  Spain, 016 helps victims of violence against women: it is free and open 24 hours, and the call may stay in the
  phone's call log. In an emergency, call your local emergency number (112 in the EU).»
- `apps_uninstall_safety_later`: «Ahora no» / «Not now»

Ventajas: sigue la práctica de la CAS (elección clara), cambia poco el código y no afirma nada de la app. Inconvenientes:
la notificación puede seguir llegando a una app espía que lea notificaciones, y el filtro sigue cortando el C2 sin
preguntar.

**Opción B — Opción A con «avisos discretos».**

- Todo lo de A.
- Además, la notificación de coincidencia de una app **no lleva el nombre ni el paquete**, tampoco en la vista
  privada. Título: `apps_alert_public` («Aviso de EgtKorin sobre una app»). Texto nuevo `apps_alert_discreet`:
  «Abre EgtKorin para ver los detalles.» / «Open EgtKorin to see the details.»
- Los detalles solo se ven dentro de la app.

Ventajas: una app espía que lea notificaciones no sabe qué app se ha detectado. Inconvenientes: el aviso de un malware
ordinario es menos claro y algunos usuarios no abrirán la app. Como afecta a todas las coincidencias, la utilidad baja
un poco. La notificación sigue revelando que EgtKorin «ha visto algo».

**Opción C — Tratamiento propio del *stalkerware* (cambio de spec; Plan 6) y, mientras tanto, sin Echap en el APK.**

- Las listas guardan una marca de categoría por entrada: un bit en KHS1 y en la lista DNS para las entradas de Echap.
  Así, una coincidencia de Echap tiene su propio flujo, como pide la CAS:
  - El texto la identifica como «coincide con la lista de *stalkerware* de Echap», atribuido a la lista.
  - Pantalla de seguridad (texto de A), elección clara y opción de no desinstalar.
  - En el filtro, se pregunta antes de bloquear el C2 o se avisa de que se bloquea.
- Hasta entonces, Echap sale de la instantánea del APK. Puede seguir en las listas de la release, o se suspende del
  todo. Es «ante la duda, rechazar».

Ventajas: es lo más completo y lo que mejor encaja con el estándar del sector. Inconvenientes: cambio de formato y de
spec; además, «*stalkerware*» nombrado en pantalla añade algo de riesgo de queja de los fabricantes, que mitiga la
atribución a Echap.

### 5.4 Recomendación

**Opción A como mínimo antes de cualquier release del APK con datos de Echap**, con el texto exacto del §5.3, y la
**Opción C como objetivo del Plan 6**. Si el titular prefiere no publicar nada hasta tener C, la vía más prudente es C
con Echap fuera del APK. La Opción B solo la recomiendo si el titular acepta que los avisos de cualquier malware sean
menos claros.

Sea cual sea la opción, la ficha de Echap debe registrar la decisión (I3). Una **organización de apoyo a víctimas**
(por ejemplo, una entidad especializada en violencia digital) debería leer el texto de A antes de publicarlo. No es
requisito legal, pero es la verificación que yo no puedo hacer.

## 6. Privacidad (bloque 5)

**Qué guarda y qué muestra** (leído en `FileScanEntities.kt`):

- **`file_scan_results`:** una fila por cada archivo que EgtKorin encuentra por sí solo. Guarda la ruta, el tamaño, la
  fecha, el SHA-256, el veredicto, los hallazgos (con la ruta interna de la entrada) y los motivos. La fila se borra
  cuando el archivo desaparece (`RecoveryScan`, `FullScanRunner`).
- **`quarantine`:** guarda el nombre y la carpeta originales, el SHA-256 y la copia del archivo en `noBackupFilesDir`.
- **`restored_files`:** guarda la ruta y el SHA-256.
- **Archivos elegidos o compartidos:** nunca se guardan (`files_picked_not_stored` es exacto).
- **Copias de seguridad:** todo queda excluido de la copia en la nube y de la transferencia entre dispositivos
  (`allowBackup="false"` y `data_extraction_rules.xml`, todos los dominios).
- **Registros:** `safeLog` escribe solo en logcat, nunca en un registro guardado ni compartido.

**Nada sale del móvil.** El analizador corre en un proceso aislado (`isolatedProcess="true"`, `:analyzer`), sin red.
El permiso `INTERNET` sirve para descargar listas. Ninguna parte del código leído envía rutas, hashes ni resultados.
«Ningún archivo, nombre ni resultado sale de él» es exacto.

**Calificación.** Las rutas y los nombres de archivos del usuario pueden ser datos personales (un nombre como
«nómina_Juan.pdf»). Pero el tratamiento ocurre solo en el móvil y el titular del proyecto no recibe nada. El titular no
es responsable de ese tratamiento: no decide sobre datos que nunca le llegan. El uso que hace la persona de su propio
móvil entra en la exención doméstica (art. 2.2.c RGPD, por su contenido). No hace falta política de privacidad por
esta función, pero sí conviene ser transparente.

**`README.md`: sí, una línea (M12).** El permiso «Acceso a todos los archivos» es el más amplio de Android. Explicarlo
también fuera de la app reduce el riesgo de que alguien acuse a EgtKorin de algo que no hace. Texto propuesto para una
sección nueva «Privacidad», después de «Límites conocidos del antivirus de apps»:

> **Privacidad.** EgtKorin analiza en tu móvil y no envía nada: ningún archivo, nombre, ruta, hash ni resultado sale de
> él. Solo se conecta a internet para descargar sus listas. El antimalware de archivos llega apagado. Si lo activas,
> pide el permiso de Android «Acceso a todos los archivos» y lo usa solo para leer tus archivos, para mover a su
> cuarentena un archivo que coincida con la lista de malware conocido (o uno con riesgo, si tú se lo pides) y para
> devolver a su carpeta lo que restaures. Guarda en el móvil la ruta, el SHA-256 y el resultado de cada archivo que
> revisa; esos datos no entran en las copias de seguridad de Android y se borran al desinstalar EgtKorin. Puedes
> retirar el permiso cuando quieras en los ajustes de Android.

## 7. Bloque 2: «Licencias» y textos en el APK

**§4.1 del dictamen del 2026-12-10.** Exige que el APK lleve `NOTICE` completo y que la pantalla «Licencias» lo
muestre, para BSD, ISC y CC-BY. **Cumple:**

- `LicensesScreen` muestra `NOTICE` entero (cabecera y resto) con texto seleccionable.
- La pantalla muestra también la versión y el enlace al código fuente de esa versión.
- Muestra el texto completo de la GPL v3, la Apache-2.0 y las licencias de terceros de Rust y de Android, que se
  despliegan a petición.
- `copyNotice` copia `NOTICE`, `LICENSE`, `LICENSES/Apache-2.0.txt`, `third-party-rust.txt` y
  `third-party-android.txt` como *assets*. La CI los compara byte a byte con `cmp` (`android.yml`, líneas 366 a 380).
- `check_notice_covers.py` comprueba que `NOTICE` cubre la instantánea de listas del APK.

`licenses_intro` dice «sin ninguna garantía, en la medida en que lo permita la ley aplicable (secciones 15 y 16)»: es
correcto. El `README.md` cita las secciones 15 a 17; las dos referencias son compatibles. `licenses_*_title` y
`licenses_show` / `licenses_hide` son rótulos neutros. **No verificado:** el contenido de un APK real compilado (solo se
ha leído la tarea de Gradle y la comprobación de la CI).

## 8. Bloque 3: atribución de Echap

- **`NOTICE`** (líneas 173 a 180). Contiene:
  - el autor («by Echap (maintained by Julien Voisin and Tek)»);
  - la URI;
  - la licencia y su enlace;
  - la exención de garantías y la cita «there is no guarantee that it is accurate»;
  - la indicación de modificación;
  - la frase de no aval.

  Cumple CC BY 4.0 §3(a)(1)(A) a (C). Es igual a la ficha.
- **`README.md`.** «Echap stalkerware-indicators (CC BY 4.0), modificada; ver `NOTICE`». Cumple el §3(a)(2) porque
  remite a un recurso que contiene la información.
- **Notas de la release de listas** (`publish_lists.release_body`). Enlazan `NOTICE` (adjunto como `NOTICE.txt`) y,
  si hay una fuente CC-BY-4.0, añaden «Lists are modified versions of the listed sources…; see NOTICE». Esto cumple la
  condición (b) de la ficha.
- **Notas de la release del APK** (`release.yml`, línea 561). Remiten a `NOTICE.txt`, que va adjunto. Es suficiente
  (§3(a)(2)).
- **Manifiesto** (`data/sources.json`). Los `name`, `license` y `legal` coinciden con la ficha.
- **Condición (d) [7c-S5].** Los textos finales coinciden con la «(d) cerrada»:
  - `apps_known_malware_match` y `files_known_match_sentence` nombran a Echap como fuente de la lista.
  - `danger_title_*` y `danger_text` atribuyen el bloqueo a «una lista».
  - No se nombra el *stalkerware* ni a ninguna persona, y no se enlaza el recurso para víctimas.

  **Cumple.**
- **Corrección de una entrada errónea [7c-G5].** La ficha lo dice («Riesgo de una entrada errónea»): se corrige con
  `data/never-block.txt` (dominios), `data/hashes-allow.txt` (hashes) y el cauce del §4.7, que cubre apps y archivos.
  Además, se remite al reclamante a Echap (*issues* o `contact AT echap.eu.org`). **Cumple**, con los matices de M11.
- **Condiciones abiertas de la ficha**, con su dueño:
  1. (f) Salvedad sobre datos de terceros en el aviso legal futuro. Dueño: el plan que redacte el aviso legal
     (Plan 6).
  2. (g) Revisión semestral el 2027-06-10. Dueño: el titular (§4.3).
  3. Ninguna release desde un *commit* anterior a la Tarea 7c. Dueño: el procedimiento de release del Plan 6.
  4. **Nueva (I3):** seguridad de víctimas, la decisión del §5. Dueño: el titular (decisión) y el Plan 6
     (implementación). Bloquea la release del APK con Echap.
  5. **Nueva (M11):** plantilla de *issue* «Dominio bloqueado por error» / «App o archivo marcado por error». Dueño:
     el Plan 6.
  6. **Nueva:** enlace de la CAS roto (404). Si en el futuro se quiere enlazar un recurso, se busca de nuevo. Dueño: el
     Plan 6.

## 9. Pendientes traídos (`t29-carried.txt`)

| Carry | Resultado |
|---|---|
| m5 de la Tarea 12: víctimas de *stalkerware* | §5 (C1) e I3. |
| m7 de la Tarea 12: plurales | M4. |
| Tarea 12, re-revisión: «devolver a su carpeta lo que restaures» | M2. |
| Tarea 21: «Confío en esta app»; `files_action_grant_access` | M1; el rótulo se aprueba. |
| Tarea 15, I2 y A6: `files_move_failed_other`; `Kept.OTHER` | Se aprueba; `quarantine_kept_other` cumple la regla. |
| Tareas 17 y 18, concern 1: singular de `files_alert_risk_summary` | Se aprueba. |
| Tarea 26, concern 4: `settings_update_status_until_close`, `settings_no_update` | Se aprueban. |
| Tareas 22 y 23: unos 60 textos nuevos | §4. |
| Tareas 27 y 28: notificación de vigilancia solo con Descargas; línea 214 del dictamen de textos | Se aprueba; la línea queda sustituida por este dictamen (§4, última fila). |
| Tarea 25, m3: «sin fuente primaria encontrada» (`docs/android.md`, líneas 1865 y 1868) | Es documentación técnica, no un texto de cara al usuario ni una afirmación sobre terceros. No es un riesgo legal. Recomiendo «no se encontró fuente primaria en la búsqueda del 2026-12-xx» al rehacer la búsqueda en el Plan 6. Sin gravedad. |
| Spec §5.8 frente a §5.6 (adenda A3) | Sigue mandando el §5.6. La spec es del director. |

## 10. Lo que no se ha podido verificar y dónde debe confirmar un abogado colegiado

- Nada se ha visto en pantalla (maquetación, recortes, orden real de los textos).
- No se ha comprobado que las apps de *stalkerware* de la lista lean las notificaciones.
- No se ha leído la página para víctimas de la CAS (404) ni la guía de NNEDV.
- No se han releído hoy el art. 197 CP, el art. 1902 CC, los arts. 5, 7 y 9 LCD ni los arts. 18 y 20 TRLGDCU.
- No se han verificado el artículo de exclusión de la Directiva (UE) 2024/2853 ni su transposición.
- **Debe confirmar un abogado colegiado en España:**
  1. El análisis de responsabilidad del §5.2, sobre todo si la Opción A basta como diligencia.
  2. El uso del 016 y del 112 en el texto; conviene que lo lea también una entidad de apoyo a víctimas.
  3. Que la exención doméstica y la falta de condición de responsable del titular (§6) se sostienen.
  4. La redacción «Protección activa» frente a la normativa de consumo, si algún día EgtKorin deja de ser gratuito.
- Este dictamen es un borrador profesional para revisión por el abogado responsable y no sustituye la firma de un
  colegiado.
