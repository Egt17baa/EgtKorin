<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Adenda F4 del Plan 5b: textos añadidos o cambiados desde la última revisión legal

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de un abogado
  colegiado.
- **Fecha de referencia:** 2026-12-19.
- **Destinatario:** Egt17baa, titular de EgtKorin (antimalware para Android, gratuito, sin ánimo de lucro, sin
  anuncios ni donaciones, GPL-3.0-only, usuarios en España y la UE).
- **Regla del titular:** «no quiero que me demanden». Ante la duda, la redacción más prudente.
- **Línea base:** la última revisión legal es la adenda `docs/legal/dictamenes/2026-12-12-revision-final-plan-5b-adenda.md`
  (commit `d833e06`, 2026-12-12; código revisado hasta `b0ce593`). No hay ninguna revisión legal posterior: el
  registro de progreso lo confirma (todas las cadenas nuevas desde entonces se marcaron «→ lawyer» o «lawyer F4»).
- **Alcance:** `git diff d833e06..093ad8b` de `values/strings.xml` y `values-es/strings.xml`: **60 claves nuevas o
  cambiadas** (las mismas 60 en los dos idiomas), más **4 textos existentes con un uso nuevo** (la notificación del
  servicio de vigilancia y el «detenida» al arrancar): `watch_notification_text`, `files_access_unknown`,
  `files_watch_stopped_periodic_on_no_cause` y `files_watch_stopped`. En total, **64 textos**. Además, **3 límites
  declarados** (caso 3 del reloj de pared, RT-L5 y R-116).
- **Método:** se han leído el diff de los dos ficheros de cadenas; el código que elige cada texto (`FileTexts.kt`,
  `FilesModuleState.kt`, `FilesModuleCard.kt`, `FilesScreen.kt`, `FileDetailScreen.kt`, `FilesViewModel.kt`,
  `FileWatchService.kt`, `AppDetailScreen.kt`, `FileEntryHashes.kt`, `FileVerdicts.kt`); `docs/android.md`
  (vigilancia, reglas A y B, límites); `docs/formats.md` (`result_limit`); `docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md`
  §9 (RT-L1 a RT-L6); las decisiones del director 7 (§17, §23, §28, §43); el registro de riesgos (R-116); y los
  informes `p1-report.md`, `lane2-round2-report.md` y `review-lane2-round2.md`. No se ha visto nada en pantalla ni
  en un móvil.

## 1. Veredicto

**FAVORABLE CON CONDICIONES.** Recuento: **0 Críticos, 1 Importante, 6 Menores.**

- **Condición para cerrar el 5b (I-1):** cambiar `files_issue_read_empty` (ES y EN) por el texto del §4. Hoy el
  texto termina con «No tienes que hacer nada.» sin decir que EgtKorin no sabe nada del contenido. El propio límite
  declarado dice que un archivo leído vacío puede tener contenido que Android no entregó. Además, el mismo texto
  sale bajo «Lo que no se pudo ver» en una fila «Análisis parcial» cuando la lectura vacía va con otro fallo. Con el
  cambio y sus pruebas, el veredicto pasa a **FAVORABLE** sin otra lectura.
- **Menores M-1 a M-4 (textos):** se recomienda hacerlos en la misma ronda (son baratos). Ninguno bloquea.
- **Menores M-5 y M-6 (documentación):** RT-L5 se contradice en un párrafo, y R-116 no está escrito en
  `docs/android.md`. Van con la lista de límites del titular en el cierre.
- **Los otros 58 textos están bien.** Ninguno promete protección total. Ninguno da por limpio algo que no se
  analizó. El español y el inglés dicen lo mismo, salvo M-4 (solo inglés).

## 2. Marco jurídico (resumen)

Las normas se citan por su contenido. **No se ha releído hoy ningún literal ni se ha verificado ninguna fecha. El
literal vigente está pendiente de verificar**, como en los dictámenes del 2026-12-11 y del 2026-12-12.

| Norma | Aplicación a estos textos |
|---|---|
| Arts. 5 y 7 Ley 3/1991 de Competencia Desleal (actos de engaño y omisiones engañosas); Directiva 2005/29/CE (UCPD), arts. 6 y 7 | Exigen un «comerciante» o un acto en el mercado. Un proyecto gratuito, sin ánimo de lucro, sin anuncios ni datos que cobrar queda probablemente fuera. Pero el criterio del despacho sigue siendo el mismo: escribir como si se aplicaran, porque su vara (no inducir a error, ni por acción ni por omisión, sobre las características principales del producto) es la que usaría un juez civil para valorar la diligencia. |
| Arts. 18 y 20 TRLGDCU (información veraz y clara) | Igual: es dudoso que haya relación de consumo sin precio ni datos (la Directiva (UE) 2019/770 no se aplica sin precio ni datos personales). Se usa como criterio de claridad. |
| Art. 1902 CC (responsabilidad extracontractual) | Es la vía real de una demanda. Un texto que tranquiliza sobre un archivo no analizado, y que lleva al usuario a no actuar, es el riesgo típico. La exención de garantía de la GPL (secciones 15 y 16) no cubre el dolo ni, probablemente, la culpa grave (art. 1102 CC, por su contenido). |
| Directiva (UE) 2024/2853 (productos defectuosos) | Incluye el software, pero según el dictamen anterior excluye el software libre desarrollado o suministrado fuera de una actividad comercial. **Pendiente de verificar** el artículo exacto y la transposición española. |
| Reglamento (UE) 2022/2065 (DSA) | **No aplica.** EgtKorin no es un servicio intermediario: no aloja ni transmite contenidos de terceros para el público. El filtro DNS es local y el usuario lo elige. |
| Art. 9 LCD (denigración) | Solo afecta a los textos que nombran listas, dominios o SDK de terceros. Todos atribuyen el dato a una lista o dicen que es una estimación (ver §3). |

## 3. Falsos positivos y falsos negativos

- **Falsos positivos (denigración, daño a terceros):** los textos nuevos de webs (`danger_*`, `allow_danger_*`)
  dicen «está en una lista de…» y «puede ser…». No afirman que el dominio sea fraudulento. `files_no_match_apk_note`
  y `files_detail_apk_trackers_note` dicen que es una estimación y que encontrar un SDK no indica qué datos se
  envían. Es la línea de los dictámenes anteriores. Bien.
- **Falsos negativos (el riesgo mayor de un antimalware):** la regla A («una lectura de 0 bytes nunca es “Sin
  coincidencias”»), `files_detail_pending_again`, `files_gap_analyzer_updated`, la línea de la tarjeta «Sin
  coincidencias en lo analizado · …» y todos los `*_gap_*` y `*_shield_*` nuevos van en la buena dirección: dicen
  lo que no se sabe en lugar de callarlo. La única grieta es I-1, que tranquiliza sobre lo que no se analizó.
- **Decisión del usuario contra el aviso:** `allow_danger_*` explica el riesgo, el alcance («en todas tus apps») y
  cómo deshacerlo, y pide confirmar con «Permitir de todos modos». Es lo que hace falta para que la decisión sea
  informada y la responsabilidad pase al usuario. Bien.

## 4. Hallazgos que piden un cambio

### I-1 (Importante, condición de cierre): `files_issue_read_empty`

| | Texto |
|---|---|
| ES hoy | EgtKorin leyó este archivo vacío (0 bytes), así que no pudo analizar nada de él. No tienes que hacer nada. |
| EN hoy | EgtKorin read this file as empty (0 bytes), so it could not analyse anything in it. You do not need to do anything. |
| **ES propuesto** | **EgtKorin leyó este archivo vacío (0 bytes), así que no pudo analizar nada de él y no sabe nada de su contenido. No tienes que hacer nada por esto.** |
| **EN propuesto** | **EgtKorin read this file as empty (0 bytes), so it could not analyse anything in it and knows nothing about its content. You do not need to do anything about this.** |

**Motivo.**
1. **Un archivo no analizado no se puede dar por bueno.** `docs/android.md` declara que un archivo que Android
   entrega vacío teniendo contenido «se muestra como “leído vacío”, no como limpio, y no avisa» (R-106). Un usuario
   medio lee «No tienes que hacer nada» como «está bien». Es una afirmación tranquilizadora sobre un contenido que
   nadie ha mirado. Es la omisión engañosa del art. 7 LCD (por su contenido) y el supuesto típico de una reclamación
   por el art. 1902 CC si ese archivo resulta ser dañino.
2. **El texto sale también en filas de fallo.** `FileVerdicts.hashIssuesOf` añade `read_empty` junto a otros
   códigos (`engine_unavailable`, `no_hash_list`, `result_limit`…). Entonces la fila es «Análisis parcial»,
   retiene el módulo, y `FileTexts.issueLine` pone este mismo texto bajo «Lo que no se pudo ver». Un «No tienes que
   hacer nada» absoluto, en medio de la lista de lo que falló, contradice el título.
3. **El cambio respeta lo que dictaminó el director (§43.4):** el texto sigue sin pedir nada al usuario y no sugiere
   borrar (la prueba que busca «borra», «elimina», «delete» y «remove» sigue pasando). «Por esto» limita la frase a
   la lectura vacía, así que también es verdad en una fila de fallo. «No sabe nada de su contenido» quita la lectura
   de «es inofensivo» sin alarmar a quien tiene archivos `.nomedia`, que es lo que el director quería evitar.
4. Hay pruebas que fijan el texto actual (`p1-report.md` F-5 y F-6). Hay que actualizarlas, y también la cita del
   texto en `docs/android.md` (§ «Una lectura de 0 bytes nunca es un resultado»).

### M-1 (Menor): `files_access_unknown`, por su uso nuevo en la notificación del servicio

| | Texto |
|---|---|
| ES hoy | EgtKorin no pudo leer si tiene el permiso «Acceso a todos los archivos»; se vuelve a intentar. |
| EN hoy | EgtKorin could not read whether it has the “All files access” permission; it will try again. |
| **ES propuesto** | **EgtKorin no pudo leer si tiene el permiso «Acceso a todos los archivos»; mientras tanto no vigila Descargas en tiempo real. Se vuelve a intentar.** |
| **EN propuesto** | **EgtKorin could not read whether it has the “All files access” permission; meanwhile it is not watching Downloads in real time. It will try again.** |

**Motivo.** El dictamen del 2026-12-12 aprobó este texto para la tarjeta. Ahora también sale en la notificación
fija, bajo el título «Vigilancia de archivos». Según `lane2-round2-report.md` (estados 1 y 2), en ese estado no hay
ningún vigilante. Una notificación fija titulada «Vigilancia de archivos» que no dice que no vigila se puede leer
como «vigila, con un pequeño fallo». Es una omisión sobre una característica principal del producto. **Condición del
cambio:** que una prueba confirme que en todos los estados en que se muestra este texto (tarjeta y notificación) no
corre ningún vigilante. Si no se puede confirmar, hay que usar «mientras tanto puede que no vigile Descargas en tiempo
real» / «meanwhile it may not be watching Downloads in real time».

### M-2 (Menor): `files_issue_result_limit`

| | Texto |
|---|---|
| ES hoy | El resultado no cabía entero: se muestra resumido y puede faltar parte del contenido analizado |
| EN hoy | The result did not fit whole: it is shown summarised and part of what was analysed may be missing |
| **ES propuesto** | **El resultado no cabía entero: se ha resumido y puede que parte del contenido no se haya comprobado** |
| **EN propuesto** | **The result did not fit whole: it was summarised, and part of the content may not have been checked** |

**Motivo.** Según `docs/formats.md` («El codificador»), lo que no cabe se deja fuera de la respuesta, también
hashes de entradas que la app ya no compara con su lista. «Se muestra resumido» sugiere que solo se ha recortado lo
que se ve, cuando puede haber contenido sin comprobar. El título («Análisis parcial») ya es correcto. El cambio hace
que la razón coincida con él. «Puede que» cubre el caso en que solo se acortó una ruta y no falta nada.

### M-3 (Menor, claridad): `files_no_match_apk_note`

| | Texto |
|---|---|
| ES hoy | EgtKorin no ha encontrado este archivo en su lista de malware conocido. Es un APK: abajo están los motivos que sus reglas señalan según lo que declara. Es una estimación: no indica que el archivo cause ningún daño y no garantiza nada sobre él. |
| EN hoy | EgtKorin did not find this file in its known-malware list. It is an APK: the reasons its rules point out, from what it declares, are below. It is an estimate: it does not mean that the file causes any harm, and it guarantees nothing about it. |
| **ES propuesto** | **EgtKorin no ha encontrado este archivo en su lista de malware conocido. Es un APK: abajo están los motivos que sus reglas señalan a partir de lo que el propio APK declara, como los permisos que pide. Es una estimación: no indica que el archivo cause ningún daño y no garantiza nada sobre él.** |
| **EN propuesto** | **EgtKorin did not find this file in its known-malware list. It is an APK: below are the reasons its rules point out from what the APK itself declares, such as the permissions it asks for. It is an estimate: it does not mean that the file causes any harm, and it guarantees nothing about it.** |

**Motivo.** En «según lo que declara» no se sabe quién declara (¿EgtKorin?, ¿el usuario?). El inglés «from what it
declares», metido entre comas, se entiende todavía peor. El fondo está bien: no promete nada y no acusa. Antes de
publicar, el implementador debe confirmar que los motivos del APK salen del manifiesto (permisos y componentes). Si
alguno no sale de ahí, hay que quitar «como los permisos que pide».

### M-4 (Menor, solo inglés): `files_detail_apk_title`

| | Texto |
|---|---|
| ES | APK sin instalar: %1$s (bien) |
| EN hoy | Uninstalled APK: %1$s |
| **EN propuesto** | **APK not installed: %1$s** |

**Motivo.** En inglés «uninstalled» se entiende sobre todo como «desinstalado», es decir, algo que estuvo instalado
y se quitó. El español dice «sin instalar». `files_reason_apk_no_store` ya usa «that is not installed». Así los dos
idiomas dicen lo mismo.

### M-5 (Menor, documentación): RT-L5 en `docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md` §9

El párrafo «El límite, dicho por su efecto» dice que una app puede mantener «Tiempo real» a la vista **hasta 15
minutos** mientras un archivo está sin leer. Dos párrafos después dice: «Mientras exista, Archivos lee parcial y no
muestra “Tiempo real”». Leído por el titular, que tiene que aceptar o rechazar el límite, las dos frases se
contradicen.

**Propuesto** (sustituye a la frase «Mientras exista…»): «Una vez contado como “no leído” (en el siguiente listado,
como mucho 15 minutos después), y mientras siga ahí, Archivos lee parcial y no muestra “Tiempo real”; cualquier app
puede provocarlo.»

**Valoración del límite:** es aceptable como límite declarado. Es una afirmación positiva («Tiempo real») que puede
ser falsa durante un rato acotado, solo en Android 14 y 15, y ningún archivo se da por limpio por ello. Pero **una app
puede provocarlo a propósito**, así que debe quedar escrito que el titular lo acepta en el cierre, y la lectura por
bytes debe seguir siendo puerta de publicación del Plan 6, como ya está previsto.

### M-6 (Menor, documentación): R-116 no está escrito en `docs/android.md`

El registro de riesgos lo llama «límite a declarar», pero no aparece ni en `docs/android.md` ni en la lista de límites
de `pendientes-plan-5b.md`. **Texto propuesto** para `docs/android.md` (vigilancia) y para la lista del titular:

> **Límite declarado (R-116):** si Android cierra EgtKorin, nada vigila Descargas hasta que Android vuelve a arrancar
> el servicio de vigilancia. Suele tardar segundos (en la CI, 1 s; 11 s en Android 14), pero Android puede
> retrasarlo más. Mientras tanto, la notificación «Revisando los archivos nuevos de Descargas» puede seguir a la
> vista. Lo que llegue en ese intervalo se analiza cuando vuelve la vigilancia o en la revisión de cada 15 minutos.
> En la CI hubo una vez (API 35) en que el servicio no volvió en 180 s. No se ha reproducido y se desconoce la causa.

**Motivo:** durante ese intervalo la notificación dice algo («Revisando…») que no es verdad. Es breve y la causa es de
Android, pero debe estar declarado y aceptado por el titular. **Recomendación antes de la primera publicación
(no bloquea el 5b):** añadir a `files_honest_limit` una frase corta del tipo «Si Android cierra EgtKorin, la
vigilancia se para hasta que Android la vuelve a arrancar» / «If Android closes EgtKorin, watching stops until
Android starts it again», o resolver en el Plan 6 (R-110) el texto de la notificación cuando no hay vigilante.

## 5. Revisión texto por texto

«OK» significa: no promete protección total; no da por seguro nada que no se analizó; sin exposición apreciable de
consumo ni de competencia desleal; claro para quien no es técnico; el español y el inglés dicen lo mismo.

### 5.1 Webs, listas y excepciones (filtro DNS)

| Clave | Resultado | Motivo |
|---|---|---|
| `danger_not_allowable` | OK | Atribuye el bloqueo a una lista; no acusa. |
| `danger_summary` | OK | Ídem. |
| `lists_stale` (cambiado) | OK | Quita «se actualizan solas», que podía no cumplirse. Más prudente. |
| `shield_lists_stale` | OK | Malas noticias, dichas con verdad. |
| `shield_lists_age_unknown` | OK | No da las listas por buenas sin saber su edad. |
| `shield_lists_clock` | OK | Ídem. |
| `module_status_lists_not_current` | OK | |
| `allow_hint` (cambiado) | OK | Corrige la promesa anterior («nunca se bloquean»), que ya no era verdad. Largo pero claro. |
| `allow_not_applying` | OK | |
| `allow_may_not_apply` | OK | |
| `allow_covers` | OK | Avisa de que los subdominios pueden seguir bloqueados. |
| `allow_danger_title` | OK | |
| `allow_danger_text_phishing` | OK | «Puede ser»: no denigra. Dice el alcance y cómo deshacerlo: el consentimiento es informado. |
| `allow_danger_text_malware` | OK | Ídem. |
| `allow_danger_confirm` | OK | |
| `filter_limits_title` | OK | |
| `filter_limits` | OK | Buena transparencia: dice lo que el filtro no ve (DNS cifrado propio, DNS fijo, TCP). |
| `filter_limits_private_dns` | OK | Dato relevante de privacidad: las consultas salen sin cifrar al DNS elegido. Es bueno decirlo. (Estilo, no jurídico: el inglés usa «» y en el resto de textos ingleses se usa “ ”.) |
| `update_no_newer_old` | OK | |
| `update_no_newer_unknown_age` | OK | |
| `update_no_newer_clock` | OK | |

### 5.2 Antivirus de apps

| Clave | Resultado | Motivo |
|---|---|---|
| `apps_risk_undetermined` | OK | No convierte lo desconocido en «riesgo bajo» (decisiones 7 §9). |
| `apps_shield_some_unscanned` | OK | |
| `apps_shield_no_hash_list` | OK | |
| `apps_shield_not_rematched` | OK | |
| `apps_shield_notifications_off` | OK | Dice la consecuencia («no se avisaría»). |
| `apps_shield_notifications_unread` | OK | |
| `apps_partial_facts` | OK | |
| `apps_detail_title` | OK | Un título fijo en lugar de la etiqueta del autor de la app: evita que un tercero ponga el titular. |
| `apps_label_named` | OK | Presenta la etiqueta como un nombre, no como una afirmación. |
| `apps_settings_safety_confirm` | OK | Antes de abrir los ajustes de la app se muestra el diálogo de seguridad (`apps_uninstall_safety`), que ya aprobó el dictamen del 2026-12-12. Esto cierra el punto aparcado «Abrir ajustes llega a desinstalar sin aviso». Nota: el diálogo habla de «desinstalarla», y en los ajustes también se puede forzar la detención o desactivar la app, cosa que el agresor puede notar igual. Para el plan (ii), no ahora. |

### 5.3 Antimalware de archivos: resultados y fichas

| Clave | Resultado | Motivo |
|---|---|---|
| `files_no_match_apk_note` | **Cambio (M-3)** | Claridad: «según lo que declara». |
| `files_verdict_read_empty` («Leído vacío» / «Read as empty») | OK | Como título no dice «limpio» ni «Sin coincidencias». Habla de la lectura y no afirma que el archivo esté vacío. |
| `files_issue_read_empty` | **Cambio (I-1)** | Tranquiliza sobre lo que no se analizó; sale también en filas de fallo. |
| `files_issue_result_limit` (cambiado) | **Cambio (M-2)** | «Se muestra resumido» se queda corto. |
| `files_action_retry_move` | OK | |
| `files_honest_limit` (cambiado) | OK | Añade las carpetas de mensajería «si existen», sin prometer dónde guarda cada app. Ver la recomendación de M-6 antes de publicar. |
| `files_results_read_empty_count` (plural) | OK | Línea contada que abre la lista. No sugiere borrar. |
| `files_results_read_empty_open` («Lista abierta») | OK | Estado para TalkBack; EN «List open», equivalente. |
| `files_results_read_empty_closed` («Lista cerrada») | OK | Ídem. |
| `files_full_no_match_read_empty` (plural, tarjeta) | OK | «En lo analizado» limita el alcance y el recuento dice cuántos no se analizaron. Cumple la regla A en la tarjeta. Mejora opcional, no necesaria una vez hecho I-1: «… · %d archivos leídos vacíos, sin analizar». |
| `files_gap_analyzer_updated` | OK | Usado como hueco del escudo y como aviso en los resultados. Es verdad, no dice que haya fallado nada y no da por buenos los resultados antiguos. |
| `files_detail_pending_again` | OK | Usado como título de la ficha, en la fila de la lista y en TalkBack. Solo sustituye a un «Sin coincidencias» de otra versión (`FileTexts.pendingAgain`). Nunca tapa un riesgo ni una coincidencia, y un APK con motivos sigue en la lista con sus motivos (§23.6). Bien. |
| `files_detail_apk_title` | **Cambio (M-4, solo EN)** | «Uninstalled» se entiende como «desinstalado». |
| `files_detail_apk_trackers_note` | OK | No acusa al SDK ni a la app de enviar datos. |

### 5.4 Antimalware de archivos: estado, tarjeta, huecos y notificación

| Clave | Resultado | Motivo |
|---|---|---|
| `files_watch_partial` | OK | |
| `files_watch_delayed` (plural) | OK | |
| `files_watch_behind` | OK | |
| `files_watch_periodic_overdue` | OK | «No consta» es exacto: no afirma que no se hiciera. |
| `files_card_partial` | OK | |
| `files_card_delayed` | OK | |
| `files_card_periodic_overdue` | OK | |
| `files_gap_no_hash_list` | OK | |
| `files_gap_not_rematched` | OK | |
| `files_gap_analyzer` | OK | |
| `files_gap_some_unanalysed` | OK | |
| `files_gap_weekly_overdue` | OK | |
| `files_gap_periodic_overdue` | OK | |
| `files_gap_notifications_off` | OK | Dice la consecuencia. |
| `files_gap_watch_delayed` | OK | |
| `watch_notification_text` (uso nuevo: solo mientras se vigila `Download`) | OK | Describe una actividad, no promete un resultado. El director lo mantiene (§28) y deja la redacción con retraso para el Plan 6 (R-110). El intervalo de R-116, en que puede seguir a la vista sin vigilante, se declara en M-6. |
| `files_access_unknown` (uso nuevo en la notificación) | **Cambio (M-1)** | En la notificación fija no dice que no se vigila. |
| `files_watch_stopped_periodic_on_no_cause` (uso nuevo en la notificación) | OK | «Sigue activa» solo se muestra con `periodicOn == true` (informe del carril 2). No nombra causa, como aprobó el dictamen del 2026-12-11. |
| `files_watch_stopped` y el «detenida» al arrancar | OK | Al arrancar, durante el instante antes de que empiece a vigilar, la notificación dice «…detenida». Es verdad en ese instante y es una mala noticia, no una promesa: no hay riesgo jurídico. En la tarjeta (`UNSCHEDULED` o revisión atrasada) no afirma que la revisión de 15 minutos siga. **Opcional (experiencia de uso, no jurídico):** durante el arranque, mostrar solo el título, que no necesita texto nuevo, para no alarmar en cada arranque. |

## 6. Límites declarados

| Límite | Dónde | Resultado | Motivo |
|---|---|---|---|
| Caso 3 del reloj de pared (§43.2) | `docs/android.md`, «Límite declarado (§43.2, caso 3)» | OK | Está bien explicado. El efecto solo va hacia la prudencia de un lado: se puede perder una alarma («No se pudo analizar» pasa a «Leído vacío»), nunca sale un positivo. Con I-1 hecho, «Leído vacío» ya no tranquiliza, así que lo que se pierde es poco. Debe ir en la lista de límites que el titular acepta en el cierre. |
| RT-L5 (nombres que no son UTF-8 y el «gemelo») | `pendientes-plan-5b.md` §9 (no está en `docs/android.md`) | **Cambio (M-5)** | Se contradice («hasta 15 minutos» frente a «no muestra Tiempo real»). Es aceptable como límite si el titular lo acepta por escrito y sigue la puerta del Plan 6. |
| R-116 (nada vigila después de que Android cierre la app, hasta que reinicia el servicio) | Solo en el registro de riesgos | **Cambio (M-6)** | Falta escribirlo en `docs/android.md` y en la lista del titular. Se propone el texto. |

## 7. Arrastre de la revisión anterior

- **M7 del dictamen del 2026-12-12 sigue sin hacer:** `watch_filter_notification_suffix` dice todavía «También revisa
  los archivos nuevos» / «It also examines new files». La propuesta era «También revisa los archivos nuevos de
  Descargas» / «It also examines new files in Downloads». No es de esta adenda y no cuenta en el recuento, pero hay que
  hacerlo con esta ronda o dejarlo en el lote final.

## 8. Lo que no se ha hecho

- No se ha visto ningún texto en pantalla ni con TalkBack. La claridad se ha juzgado leyendo.
- No se han releído hoy los literales de la LCD, el TRLGDCU, el CC, la UCPD, la DSA ni la Directiva (UE) 2024/2853. Se
  citan por su contenido. **Pendiente de verificar** el literal vigente y la transposición de la Directiva 2024/2853.
- No se han ejecutado pruebas. Las afirmaciones sobre cuándo se muestra cada texto salen de leer el código en
  `093ad8b` y los informes citados.
- No se ha editado ninguna cadena ni se ha hecho ningún commit (revisión de solo lectura).
