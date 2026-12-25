<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Dictamen del lote legal final (Plan 5b → V1): 49 textos, documentos legales y los 24 límites declarados

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de un abogado
  colegiado.
- **Fecha de referencia:** 2026-12-19.
- **Destinatario:** Egt17baa, titular de EgtKorin (antimalware para Android, gratuito, sin ánimo de lucro, sin
  anuncios ni donaciones, GPL-3.0-only, usuarios en España y la UE). Copia a la dirección del proyecto.
- **Regla del titular:** «no quiero que me demanden». Ante la duda, la redacción más prudente.
- **Objeto:** `paquete-abogado-textos.md` (código `c9fcf0d`), 49 elementos: 18 textos de la app agrupados por
  pantalla (§1 a §7 del paquete), 2 ratificaciones (§8), 3 documentos legales (§9), la pregunta transversal de los
  límites (§10.0), los 24 límites y la línea M-2 (§10.1 a §10.24).
- **Prioridad del director**: M10 («webs peligrosas») y M1 (diálogo de confianza)
  encabezan el lote; el límite 20 usa la palabra vigente del escudo, «Protección activa».
- **Antecedentes propios:** `docs/legal/dictamenes/2026-12-12-revision-final-plan-5b.md` (y su adenda) y
  `abogado-f4-adenda.md` (2026-12-19).
- **Método:** se han leído el paquete, mis dos dictámenes anteriores, `limites-para-el-titular.md`, la decisión del proyecto,
  `docs/android.md` (vigilancia, límites, túnel DNS, almacenamiento), `README.md`, `NOTICE`,
  `SECURITY.md`, `docs/release-gate.toml`, el manifiesto, `data_extraction_rules.xml` y las cadenas y el código que
  se citan en cada punto (`ObscuredTouch.kt`, `Trust.kt`, `AlertPolicy.kt`, `Settings.kt`, `VpnConfig.kt`,
  `Entities.kt`, `FileDetailScreen.kt`). No se ha visto nada en pantalla ni en un móvil, no se ha ejecutado ninguna
  prueba y no se ha editado nada.

> **Nota de corrección (2026-12-25).** Dos textos de este dictamen han cambiado; vale el de `strings.xml`:
> - §5.3.1 (y B-7, §2), `quarantine_save_as_left_behind`. Decía como hechos que el archivo «sigue en la cuarentena», que «quedó una copia incompleta» y «bórrala». El aviso se da también cuando EgtKorin no ha podido comprobar qué hay en el destino, y sigue a la vista aunque después se borre el archivo de la cuarentena. Ahora dice que puede haber quedado una copia, quizá incompleta, y pide no borrar un archivo propio.
> - §5.2.1, `files_honest_limit`. Se precisa qué se mira de los archivos muy grandes y se añade que la vigilancia y el análisis completo no miran los que tienen un nombre temporal de descarga mientras lo conserven, ni los de la papelera de Android.
>
> La condición B-7 (no destruir un documento que ya existía) no cambia.

## 1. Veredicto y recuento

**FAVORABLE CON CAMBIOS.** De los 49 elementos:

| Resultado | N.º | Elementos |
|---|---|---|
| **OK como está** | **6** | 1.4 (AND-N4), 2.5 (se retira la mejora opcional), 6.2 (AND-P19: el texto ya existe y se muestra), 6.3 (nada ahora), 8.1, 8.2 |
| **Cambio** (texto final dado aquí) | **42** | 1.1, 1.2, 1.3, 1.5, 2.1, 2.2, 2.4, 2.6, 3.1, 4.1, 5.1, 6.1, 7.1, 9.1, 9.2, 9.3, 10.0, los 24 límites y la línea M-2 |
| **Falta información para decidir** | **1** | 2.3 (M6: no se ha vuelto a comprobar qué hace el código con las carpetas que sobran) |

Ningún texto de la app llama malware a un archivo, a una app o a una web como hecho, y ninguno dice «seguro» o
«limpio». Lo que queda son tres tipos de problema: (a) textos que tranquilizan más de lo que el producto puede
sostener (M10, el resto de clase B en pantalla); (b) textos inexactos sobre lo que hace la app (M1, M3, M5, LEG-M3,
`files_issue_manifest` y, sobre todo, la frase del README «solo se conecta a internet para descargar sus listas»,
que no es verdad con el filtro DNS); y (c) documentos que no existen (aviso legal, política de privacidad, página de
límites para el usuario).

## 2. Lo que debe bloquear la V1

| # | Bloqueo | Por qué | Cierra |
|---|---|---|---|
| B-1 | **Política de privacidad publicada y README «Privacidad» corregido** (§6.2). | La frase «Solo se conecta a internet para descargar sus listas» es falsa con el filtro activado: las consultas DNS no bloqueadas salen, sin cifrar, al DNS de salida (Quad9 por defecto). Es una afirmación inexacta sobre datos personales (nombres de webs visitadas). Ya es puerta (`PLAN3-PRIVACY`, `CRY-013`). | Documento del §6.2 en el repositorio, enlazado desde el README y la app. |
| B-2 | **Aviso del DNS en claro en el primer arranque del filtro** (§5.7, CRY-013). | El usuario debe saberlo **antes** de que pase, no solo en Ajustes. Ya es puerta (`CRY-013`). | Diálogo del §5.7 implementado y probado. |
| B-3 | **Aviso legal publicado** (§6.1, LEG-01). | Lleva la salvedad (f) de Echap (condición de licencia) y la exención de garantía en español con la salvaguarda de los derechos que la ley no permite excluir. La exención de la GPL, en inglés y sin esa salvaguarda, protege poco frente a un usuario en España. | Documento del §6.1, enlazado desde el README y la app. |
| B-4 | **Los 24 límites (y M-2) escritos para el usuario, en español e inglés** (§7), y **la clase B también en pantalla** (`files_honest_limit`, §5.2.1). | Es la condición con la que el titular los aceptó («la V1 sale con ellos escritos»). Para la clase B (una palabra buena sobre algo no vuelto a mirar) el despacho no considera suficiente un documento: debe estar junto al estado que se muestra. | Página de límites (§7.2) y `files_honest_limit` del §5.2.1. |
| B-5 | **Límites aceptados solo para el cierre del 5b (6, 18, 19, 21, 22, 23, 24) y la línea M-2: arreglados o medidos como seguros**; el 7 con su puerta R-108; el 15 con la evidencia de R-105; el 14 con la medida de D1. | Es lo que el titular aceptó: el 5b se cierra con ellos abiertos, la V1 no. El 21 es además el único con un posible fallo que tumba el filtro y la vigilancia (memoria sin medir). | Fila de cierre de cada uno, con su evidencia. |
| B-6 | **Clase C: D1 sin ningún archivo atascado y la prueba de «Guardar como» ejecutada en verde.** | Es la única forma conocida en que EgtKorin podría dejar inservible (vacío hasta reiniciar) un archivo de otra app. El titular lo aceptó «con D1». Un archivo atascado en D1, o una prueba de «Guardar como» no ejecutada, deja el límite sin la condición que lo hacía aceptable. | Informe de D1 y la prueba en verde. Si D1 encuentra uno, vuelve al titular y a este despacho: no se publica con un texto solo en la documentación. |
| B-7 | **DNH-M3 arreglado: «Guardar como» no puede destruir un documento que ya existía**, y `quarantine_save_as_left_behind` con el texto del §5.3.1. | Una restauración fallida que borra un documento del usuario es un daño a sus datos causado por la app (art. 1902 CC), y el texto actual no lo dice. Ya está previsto «antes de la V1»; el despacho lo marca como bloqueo. | Arreglo con prueba; texto del §5.3.1. |
| B-8 | **El lote de textos de este dictamen aplicado**, empezando por M10 y M1. | Lo ordenó el director («antes del PR de V1»). Jurídicamente pesan M10 (califica webs de terceros y promete más de lo que hace), M1 (dice «Confías» antes de confirmar), LEG-M3 y `files_issue_manifest` (afirmaciones inexactas). | Commit del lote y pruebas que fijan los textos. |

No bloquean: la Directiva (UE) 2024/2853, el Reglamento de Ciberresiliencia, la DSA y el Reglamento de IA (§3), con
la condición de que el proyecto siga sin actividad comercial.

## 3. Marco jurídico

Las normas se citan por su contenido. Lo que no se ha contrastado hoy con fuente oficial va marcado.

| Norma | Aplicación | Estado de la verificación |
|---|---|---|
| Arts. 5, 7 y 9 Ley 3/1991 de Competencia Desleal; arts. 6 y 7 Directiva 2005/29/CE (UCPD) | Exigen un comerciante o un acto en el mercado; un proyecto gratuito, sin anuncios, sin donaciones y sin datos que cobrar queda probablemente fuera. El despacho escribe como si se aplicaran: no inducir a error, por acción u omisión, sobre las características principales (arts. 5 y 7), ni desacreditar a un tercero (art. 9: webs, SDK, apps de terceros). | Literal no releído hoy. |
| Arts. 18, 20, 60 y 86 TRLGDCU | Dudosa relación de consumo sin precio ni datos (la Directiva (UE) 2019/770 no se aplica sin precio ni datos personales). Se usan como vara de claridad y para no redactar una exención que un juez declare abusiva (art. 86: no se puede excluir la responsabilidad por daños personales ni por dolo o culpa grave). | Literal no releído hoy. |
| Arts. 1101, 1102 y 1902 CC | La vía real de una demanda: un texto que tranquiliza sobre algo no analizado y lleva a no actuar, o una función que daña archivos del usuario. La exención de garantía de la GPL (secciones 15 a 17) no cubre el dolo (art. 1102) y probablemente tampoco la culpa grave. | Por su contenido. |
| Directiva (UE) 2024/2853 (productos defectuosos) | Incluye el software. Según mi lectura excluye el software libre desarrollado o suministrado fuera de una actividad comercial (art. 2.2, **literal por confirmar**). El plazo de transposición venció el 9 de diciembre de 2026 y, según la prensa jurídica de esta semana, España aún no la ha transpuesto. No tiene efecto directo entre particulares, pero un juez puede interpretar el derecho interno conforme a ella. No cambia nada si el proyecto sigue sin actividad comercial. | Plazo y estado de la transposición: **contrastados con comentarios de despachos** (Pérez-Llorca, diciembre de 2026), no con el BOE. Artículo exacto: por confirmar. |
| Reglamento (UE) 2024/2847 (Ciberresiliencia, CRA) | Las obligaciones de notificación (art. 14) se aplican desde el 11 de septiembre de 2026; el resto, desde el 11 de diciembre de 2027. El software libre que no se comercializa queda fuera. EgtKorin encaja mientras siga sin precio, sin anuncios, sin datos que se moneticen y sin donaciones. **Si algún día acepta donaciones o un patrocinio, hay que revisarlo antes.** | Fechas: **contrastadas con comentarios de despachos y la hoja de ENISA**, no con el DOUE. Exclusión del software libre: por su contenido; las guías de la Comisión (julio de 2026) tratan el punto y no se han leído. |
| Reglamento (UE) 2022/2065 (DSA) | No aplica: EgtKorin no aloja ni transmite contenidos de terceros para el público. | Sin cambios desde la adenda F4. |
| Reglamento (UE) 2024/1689 (IA) | No aplica: las reglas de riesgo son deterministas, escritas a mano, sin aprendizaje ni inferencia en el sentido del art. 3.1. | Por su contenido; las directrices de la Comisión sobre la definición de sistema de IA no se han releído hoy. |
| RGPD y LOPDGDD | El titular no recibe ningún dato: no es responsable del tratamiento que la persona hace en su móvil (art. 2.2.c, exención doméstica, para el usuario). Dos flujos salen del móvil sin pasar por el titular: la descarga de listas (GitHub ve la IP) y las consultas DNS reenviadas al proveedor elegido (Quad9, Cloudflare o el operador), que es responsable de lo que recibe. El titular elige el proveedor por defecto (Quad9). Por prudencia, la política se redacta con el contenido del art. 13 RGPD. | Por su contenido. Sedes de los proveedores (Quad9 en Suiza, Cloudflare en EE. UU.): **por confirmar** contra sus políticas antes de publicar. |
| Art. 10 LSSI | Exige identificar al prestador que realiza una actividad económica. Probablemente no aplica a un proyecto gratuito sin anuncios. El aviso legal identifica al titular por su seudónimo y un medio de contacto. Si hubiera actividad económica, habría que dar nombre, domicilio, correo y NIF. | Por su contenido. |

## 4. Cabeza del lote: M10 y M1

### 4.1 M10, `shield_detail_off` (paquete §5.1) — **Cambio**

| | Texto final |
|---|---|
| ES | Activa el interruptor para bloquear las webs que figuran en las listas de phishing y malware de EgtKorin. |
| EN | Turn on the switch to block the sites that are in EgtKorin's phishing and malware lists. |

**Motivo.** «Webs peligrosas» hace dos cosas que el despacho evita: califica como peligrosa la web de un tercero
(art. 9 LCD, por su contenido) y promete bloquear «las» webs peligrosas, cuando solo bloquea las que están en unas
listas. Se alinea con `shield_detail_protected` ya aprobado («El filtro bloquea las webs que figuran en las listas
de phishing y malware de EgtKorin. Ninguna protección lo detecta todo.»), para que el escudo diga lo mismo apagado y
encendido. Mejora sobre la propuesta del 2026-12-12: añade «que figuran» y «de EgtKorin», igual que el texto
aprobado.

**Comprobación para el implementador:** si el usuario puede desactivar las categorías de phishing o de malware, y
el escudo sigue mostrando este texto, debe mostrarse con ellas activas o con un texto que no las nombre. No es un
riesgo jurídico apreciable (el texto describe el interruptor), pero conviene no prometer una categoría apagada.

### 4.2 M1, diálogo de «Confío en esta app» (paquete §6.1) — **Cambio**

Clave nueva `apps_trust_confirm`, solo en el diálogo; `apps_trusted_note` se queda en la ficha de una app de
confianza.

| | Texto final |
|---|---|
| ES | Si confías en esta app, EgtKorin dejará de avisarte de su riesgo. Si coincide con malware conocido, te lo seguirá indicando. Si la app pasa a estar firmada con otro certificado, la confianza dejará de contar. Puedes quitarla cuando quieras con «Ya no confío». |
| EN | If you trust this app, EgtKorin will stop alerting you about its risk. If it matches known malware, EgtKorin will still tell you. If the app gets signed with another certificate, the trust will no longer count. You can remove it at any time with “I no longer trust it”. |

**Motivo.** Hoy el diálogo dice «Confías en esta app» antes de que la persona confirme: describe como hecho una
decisión que aún no ha tomado. Es el momento en que el usuario rebaja su protección, y por eso debe leer las
consecuencias en condicional, con el límite (la coincidencia con malware conocido sigue, `AlertPolicy.kt:30`), la
regla del certificado (`Trust.kt:11-14`) y cómo deshacerlo (`apps_action_untrust`, «Ya no confío», existe). Así la
decisión es informada y la responsabilidad de la elección pasa al usuario.

**Nota para el implementador:** el texto cita los rótulos reales de `apps_action_untrust` («Ya no confío» / «I no
longer trust it»). Si el rótulo cambia, cambia también esta cita.

## 5. Textos de la app, por pantalla

### 5.1 Archivos: ficha y resultado de «Analizar archivo»

#### 5.1.1 LEG-M3, `files_no_match_apk_note` (paquete §1.1) — **Cambio**

| | Texto final |
|---|---|
| ES | EgtKorin no ha encontrado este archivo en su lista de malware conocido. Es un APK: abajo están los motivos que señalan sus reglas, a partir de lo que el propio APK declara (como los permisos que pide) y de que, al no estar instalado, no se sabe de qué tienda procede. Es una estimación: no indica que el archivo cause ningún daño y no garantiza nada sobre él. |
| EN | EgtKorin did not find this file in its known-malware list. It is an APK: below are the reasons its rules point out, from what the APK itself declares (such as the permissions it asks for) and from the fact that, as it is not installed, it is not known which store it came from. It is an estimate: it does not mean that the file causes any harm, and it guarantees nothing about it. |

**Motivo.** El hecho nuevo lo cambia: un motivo (`UNKNOWN_SOURCE`, `files_reason_apk_no_store`) sale siempre y no
viene del manifiesto. El texto debe ser verdad para los dos orígenes, y mi propuesta de F4 ya no lo era. La
redacción describe el origen del segundo motivo con las mismas palabras que el propio motivo («no puede saber de qué
tienda procede»), así que no se contradicen. «No se sabe» no acusa a la tienda ni al autor.

#### 5.1.2 LEG-G2, singular de la ficha (paquete §1.2) — **Cambio**

| Clave nueva | ES | EN |
|---|---|---|
| `files_detail_not_rematched` | Este archivo aún no se ha comparado con la lista de malware conocido instalada | This file has not yet been compared with the installed known-malware list |
| `files_detail_no_hash_list` (recomendado) | No hay instalada una lista verificada de malware conocido con la que comparar este archivo | No verified known-malware list is installed to compare this file with |

**Motivo.** El plural en una ficha de un solo archivo resta credibilidad y puede hacer creer que hay más archivos
afectados. No es un riesgo jurídico. El segundo es recomendable por coherencia, no necesario: el plural actual es
verdad.

#### 5.1.3 `files_issue_manifest` (paquete §1.3) — **Cambio**

| | Texto final |
|---|---|
| ES | No se pudo leer entero o de forma fiable el manifiesto del APK (donde declara sus permisos y componentes) |
| EN | The APK's manifest (where it declares its permissions and components) could not be read in full or reliably |

**Motivo.** El código `manifest` sale en dos casos: no se pudo leer, o se leyó de una forma que el motor no puede
garantizar. La propuesta del director («no se pudo leer por completo») es verdad en el primero, pero en el segundo
el manifiesto quizá sí se leyó entero. «Entero o de forma fiable» cubre los dos. «Fiable» se refiere a la lectura de
EgtKorin, no al archivo: no adivina la causa ni acusa («manipulado», «ofuscado»), que es lo que pedía el director.
Sobra «de la app»: el manifiesto es del APK. El paréntesis explica a quien no es técnico qué es un manifiesto.

#### 5.1.4 AND-N4, `files_issue_result_limit` (paquete §1.4) — **OK**

M-2 ya dice «puede que parte del contenido no se haya comprobado», que cubre lo que pedía AND-N4. La fila puede
pasar a «Cerrado».

#### 5.1.5 M9, ortografía y comillas (paquete §1.5) — **Cambio** (sin carga jurídica)

| Clave | ES final | EN final |
|---|---|---|
| `files_detail_list` | Lista de hashes del %1$s | Hash list of %1$s |
| `files_analyzer_unstable` | (igual) | The file analyser stopped several times in a row. … (el resto, igual) |
| `quarantine_restored` | (igual) | Restored as “%1$s”. |

`%1$s` es una fecha (`FileDetailScreen.kt:135`), así que «del 10 dic 2026» es correcto. El inglés de la app usa la
ortografía británica («analyse», «recognises»): se mantiene en todas las claves.

### 5.2 Archivos: tarjeta del módulo y lista de resultados

#### 5.2.1 `files_honest_limit` (paquete §2.1) — **Cambio** (condición de B-4)

| | Texto final |
|---|---|
| ES | EgtKorin solo reconoce archivos que ya están en su lista de malware conocido y aplica unas reglas de riesgo. Un archivo nuevo puede ser peligroso aunque aquí no aparezca. La vigilancia, en tiempo real o cada 15 minutos, solo cubre la carpeta Descargas y, si existen en el móvil, unas pocas carpetas de documentos de mensajería; Android puede retrasar la revisión cada 15 minutos. Incluso con «Tiempo real», en algunos casos poco frecuentes un archivo nuevo o cambiado espera hasta esa revisión; y si Android cierra EgtKorin, nada vigila hasta que Android lo vuelve a arrancar, aunque su notificación siga a la vista. El resto de tus archivos se revisa en el análisis completo: el semanal, que Android hace mientras el móvil se carga y no se usa, o el que pidas. No puede ver dentro de las carpetas privadas de otras apps. Algunos formatos (RAR, 7z, tar, gzip y documentos de Office antiguos) y los archivos de más de 256 MB solo se comparan por su hash. |
| EN | EgtKorin only recognises files that are already in its known-malware list and applies a few risk rules. A new file can be dangerous even if it does not show up here. Watching, in real time or every 15 minutes, only covers the Downloads folder and, if they exist on the phone, a few messaging document folders; Android may delay the 15-minute check. Even with “Real time”, in a few uncommon cases a new or changed file waits until that check; and if Android closes EgtKorin, nothing is watched until Android starts it again, even if its notification is still showing. Your other files are checked by the full scan: the weekly one, which Android runs while the phone is charging and not in use, or the one you ask for. It cannot see inside the private folders of other apps. Some formats (RAR, 7z, tar, gzip and old Office documents) and files larger than 256 MB are only compared by their hash. |

**Motivo.**
1. **Sí, sigo recomendando la frase de F4 M-6, y ahora más:** el titular aceptó el 14 como excepción a su propia
   regla. Una palabra buena que puede ser falsa (la notificación «Revisando…») se compensa mejor junto al estado que
   en un documento que casi nadie lee.
2. **Los otros tres de clase B (1, 7 y 15)** tienen el mismo efecto: «Tiempo real» sobre un archivo no vuelto a
   mirar, como mucho hasta la revisión de 15 minutos. Una sola frase («en algunos casos poco frecuentes…») los
   declara sin tecnicismos. Es la condición del despacho para que la aceptación de la clase B valga ante un tercero
   (B-4).
3. **El 24** (más de 256 MB) se añade a la frase de los formatos porque el usuario verá «Análisis parcial» en un
   vídeo y debe poder entender por qué. Se dice «MB» y no «MiB»: el tope real (256 MiB ≈ 268 MB) es mayor, así que
   el texto, si se equivoca, lo hace del lado prudente. **[NOTA: ajustar si el Plan 6 cambia el tope o el
   tratamiento de los formatos que EgtKorin nunca abre.]**
4. **No se añaden aquí** el 19 ni la clase C: el primero ya se explica en su fila con `files_issue_result_limit`;
   el segundo va en la página de límites (§7.1, respuesta 3).

#### 5.2.2 M5, `files_no_access_only_analyze` (paquete §2.2) — **Cambio**

| | Texto final |
|---|---|
| ES | Sin el permiso «Acceso a todos los archivos» solo puedes analizar los archivos que elijas con «Analizar archivo» o que compartas con EgtKorin: no se vigila nada ni se hace el análisis completo. |
| EN | Without the “All files access” permission you can only analyse the files you choose with “Analyse file” or share with EgtKorin: nothing is watched and no full scan runs. |

**Motivo.** Se mantiene el fondo de la propuesta, con un ajuste: en el menú «Compartir» de Android, EgtKorin
aparece con el rótulo «Analizar archivo» (`AndroidManifest.xml`, `ShareActivity`, `android:label`), no como
«Compartir con EgtKorin». Por eso se describe la acción («compartas con EgtKorin») y no un rótulo que el usuario no
verá. El inglés usa el rótulo real («Analyse file») y comillas inglesas.

#### 5.2.3 M6, `files_folders_overflow` (paquete §2.3) — **Falta información**

**Qué falta:** el paquete dice que no se ha vuelto a comprobar qué hace hoy el código con las carpetas que pasan
del máximo vigilado en tiempo real (hay vigilancia de mensajería y un repaso propio cada 15 minutos desde el
2026-12-17). El texto depende de ese hecho:

| Si el código… | ES | EN |
|---|---|---|
| las revisa en la revisión de 15 minutos | Otras %1$d carpetas solo se revisan cada 15 minutos. (plural: «Otra carpeta solo se revisa cada 15 minutos.») | %1$d more folders are only checked every 15 minutes. (one: «1 more folder is only checked every 15 minutes.») |
| solo las revisa el análisis completo | Otras %1$d carpetas solo se revisan en el análisis completo. (plural: «Otra carpeta solo se revisa en el análisis completo.») | %1$d more folders are only checked by the full scan. (one: «1 more folder is only checked by the full scan.») |

El implementador elige la fila con `file:line` y una prueba. Cualquiera de las dos sustituye a «análisis
periódico», que se confunde con el semanal.

#### 5.2.4 M8, `files_full_last_found` (paquete §2.4) — **Cambio**

| | Texto final (plural) |
|---|---|
| ES | one: Encontró %1$d archivo con coincidencia o riesgo. · other: Encontró %1$d archivos con coincidencia o riesgo. |
| EN | one: It found %1$d file with a match or a risk. · other: It found %1$d files with a match or a risk. |

Se mantiene: el contador suma coincidencias y riesgos (`FullScanCursor.found`); «para revisar» no dice qué son.

#### 5.2.5 `files_full_no_match_read_empty` (paquete §2.5) — **OK**

Retiro la mejora opcional de F4. Con I-1 hecho, la ficha de cada archivo leído vacío ya dice que EgtKorin «no sabe
nada de su contenido», y «en lo analizado» limita bien el alcance de la tarjeta.

#### 5.2.6 M2, `files_access_explainer` y README (paquete §2.6) — **Cambio**

| | Fragmento final (el resto del texto, igual) |
|---|---|
| ES | …para mover a ella un archivo con riesgo cuando tú se lo pides; y para devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. … |
| EN | …to move a risky file there when you ask it to; and to put back in its folder what you restore of what it moved from your folders. … |

**Sí, también en el README:** el texto completo corregido está en el §6.2.3. Un documento público que describe un
permiso tan amplio debe decir lo mismo que la app.

### 5.3 Cuarentena

#### 5.3.1 M3, `quarantine_save_as_left_behind` (paquete §3.1) — **Cambio** (con B-7)

Pasa a `<plurals>` con el número de restauraciones como primer argumento:

| | Texto final |
|---|---|
| ES one | Una restauración no terminó y el archivo sigue en la cuarentena. En la carpeta que elegiste quedó una copia incompleta que EgtKorin no pudo borrar: %2$s. No la abras: bórrala desde esa carpeta. |
| ES other | %1$d restauraciones no terminaron y esos archivos siguen en la cuarentena. En las carpetas que elegiste quedaron copias incompletas que EgtKorin no pudo borrar: %2$s. No las abras: bórralas desde esas carpetas. |
| EN one | A restore did not finish and the file is still in the quarantine. An incomplete copy that EgtKorin could not delete was left in the folder you chose: %2$s. Do not open it: delete it from that folder. |
| EN other | %1$d restores did not finish and those files are still in the quarantine. Incomplete copies that EgtKorin could not delete were left in the folders you chose: %2$s. Do not open them: delete them from those folders. |

**Motivo.** Se mantiene la propuesta del 2026-12-12 (dice que el archivo sigue a salvo en la cuarentena y advierte
de que la copia parcial puede contener parte de un archivo marcado) y se resuelve el plural.

**Sobre DNH-M3 (el documento sobrescrito):** el texto anterior supone que el arreglo previsto antes de la V1 impide
que «Guardar como» destruya un documento que ya existía (por ejemplo, escribiendo primero en un documento nuevo y
sustituyendo solo al terminar bien). **Eso es un bloqueo de la V1 (B-7)**, no un problema de texto: ningún texto
hace aceptable que una restauración fallida borre un documento del usuario. Si, aun con el arreglo, queda algún caso
en que el documento elegido para sustituir puede quedar perdido, se añade al final, solo en ese caso:

| | Frase añadida (solo si el arreglo no lo evita del todo) |
|---|---|
| ES | Si elegiste sustituir un documento que ya existía, puede que ese documento se haya perdido. |
| EN | If you chose to replace a document that already existed, that document may have been lost. |

…y debe volver a este despacho antes de publicarse.

### 5.4 Varias pantallas

#### 5.4.1 M4, plurales (paquete §4.1) — **Cambio** (sin carga jurídica)

Se confirma: los ocho pasan a `<plurals>` con el mismo texto y su forma singular (one/many/other en español,
one/other en inglés). `files_full_last_found` lleva el texto del §5.2.4 y `files_folders_overflow` el del §5.2.3.
Formas singulares: «%1$d archivo revisado», «%1$d de %2$d archivo analizado» (el singular solo afecta al total),
«Último análisis completo: %1$s, %2$d archivo examinado.», «%1$d archivo, %2$s», «%1$d archivo sin coincidencias no
se muestra en la lista.», «%1$d app con riesgo alto»; en inglés, igual («%1$d file examined», «%1$d app with high
risk»…).

### 5.5 Inicio (escudo)

M10: ver §4.1.

### 5.6 Apps instaladas

- **M1:** ver §4.2.
- **AND-P19, toque tapado (paquete §6.2) — OK.** El texto ya existe y está aprobado (dictamen del 2026-12-12):
  `obscured_touch_rejected`, «Otra app está mostrando algo encima de EgtKorin, así que este botón no responde. Cierra
  esa ventana o burbuja e inténtalo de nuevo.» / «Another app is showing something over EgtKorin, so this button
  does not respond. Close that window or bubble and try again.». No acusa a la app que dibuja encima y dice cómo
  seguir. Según el código leído (`ui/ObscuredTouch.kt`, `ConfirmedButton` y `ObscuredTouchNote`, commits `82936d3` y
  `ff0f1a5`), se muestra bajo el botón y dentro del diálogo cuando se rechaza un toque. La coordinación debe
  comprobarlo en los cuatro botones con una prueba y cerrar la fila; si alguno no lo muestra, es un fallo de código,
  no de texto.
- **`apps_settings_safety_confirm` y `apps_uninstall_safety` (paquete §6.3) — OK por ahora.** Nada que hacer en este
  lote. Recomiendo que tenga su propia fila en la lista de pendientes del plan (ii), para que no dependa de II-01.

### 5.7 Filtro DNS: primer arranque y Ajustes (paquete §7.1, RAC-M7 / CRY-013) — **Cambio** (B-2)

**Respuestas:** (1) el primer arranque necesita su propio texto, en un diálogo **antes** del diálogo de VPN de
Android, porque en ese momento la persona aún puede decidir; (2) sí, debe nombrar el DNS de salida, como argumento
(el que esté elegido, Quad9 por defecto), porque quién recibe las consultas es el dato que importa.

Claves nuevas:

| Clave | ES | EN |
|---|---|---|
| `filter_first_start_title` | Antes de activar el filtro | Before you turn on the filter |
| `filter_first_start_text` | El filtro usa la función VPN de Android solo para recibir las consultas DNS, las que hace el móvil para encontrar cada web o servicio; el resto de tu tráfico no pasa por EgtKorin. Mientras esté activado, Android deja de usar «DNS privado: Automático» y envía esas consultas a EgtKorin. EgtKorin bloquea las que están en sus listas y reenvía las demás, sin cifrar, al DNS de salida elegido (ahora, %1$s). Ese servicio las recibe junto con la dirección IP de tu red, y, como van sin cifrar, también puede verlas quien controle la red que usas, por ejemplo la wifi. Puedes cambiar el DNS de salida en Ajustes, donde también está lo que el filtro no cubre. | The filter uses Android's VPN feature only to receive DNS queries, the ones the phone makes to find each site or service; the rest of your traffic does not go through EgtKorin. While it is on, Android stops using “Private DNS: Automatic” and sends those queries to EgtKorin. EgtKorin blocks the ones in its lists and forwards the rest, unencrypted, to the chosen outgoing DNS (now, %1$s). That service receives them together with your network's IP address and, as they are unencrypted, whoever controls the network you use, such as the Wi-Fi, can also see them. You can change the outgoing DNS in Settings, where you can also see what the filter does not cover. |
| `filter_first_start_confirm` | Activar el filtro | Turn on the filter |
| `filter_first_start_cancel` | Ahora no | Not now |

- `%1$s` es el rótulo del DNS elegido (`upstream_quad9`, `upstream_cloudflare`, `upstream_operator`).
- Se muestra la primera vez que se activa el filtro y, mientras no se haya aceptado, cada vez que se intente. Los
  botones rechazan los toques tapados (CRY-020). Al confirmar se abre el diálogo de VPN de Android.
- **Hechos comprobados en el código:** el túnel solo enruta la dirección del DNS virtual (`VpnConfig.kt:68-71`,
  `docs/android.md` «Túnel solo-DNS»), y el filtro reenvía solo las consultas permitidas (`Settings.kt`, KDoc de
  `Upstream`). Si cambia cualquiera de los dos, cambia el texto.
- **Ajustes, `filter_limits_private_dns` (estilo):** en inglés, «» pasa a “ ”: «…instead of using “Private DNS:
  Automatic”…». El español no cambia.
- **Política de privacidad:** el mismo hecho va en el §6.2.

### 5.8 Para ratificar (paquete §8)

- **8.1 D-apps — OK, ratificado.** Los 12 textos siguen igual que en F4 (§5.1 y §5.2). Sobre DAP-N6: mostrar el
  texto ya aprobado `allow_may_not_apply` mientras no se puede leer el registro es lo correcto; no hace falta texto
  nuevo. Recomiendo hacerlo antes de la V1 (hoy no engaña sobre la protección, pero sí sobre lo que hace la
  excepción).
- **8.2 D-files — OK, ratificado.** Pueden perder la marca «para el abogado».

## 6. Documentos legales fuera de la app

Los tres documentos van en `docs/legal/` (español) con su versión inglesa en el mismo fichero, a continuación. Se
enlazan desde el README y desde la app (Ajustes, junto a «Licencias», con enlace al fichero de la etiqueta de la
versión). Las notas **[NOTA: …]** son decisiones pendientes y no se publican.

### 6.1 LEG-01: aviso legal (`docs/legal/aviso-legal.md`) — **Cambio** (documento nuevo, B-3)

**Dónde:** en los dos sitios. El README enlaza en su sección «Licencia»; la app, en Ajustes.

> **Aviso legal de EgtKorin**
>
> *Versión de [fecha]. Se aplica a EgtKorin desde la versión [vX.Y.Z].*
>
> **1. Quién lo publica.** EgtKorin lo publica Egt17baa, su titular, en https://github.com/Egt17baa/EgtKorin. Para
> cualquier consulta, abre una incidencia en el repositorio (es pública: no pongas datos personales). Para una
> vulnerabilidad, usa el aviso privado que explica `SECURITY.md`.
>
> **2. Qué es EgtKorin.** Un programa gratuito y sin ánimo de lucro para Android: sin publicidad, sin donaciones,
> sin cuentas y sin recoger datos de quien lo usa (ver la política de privacidad). No se vende ni se presta como
> servicio.
>
> **3. Lo que EgtKorin no promete.** EgtKorin compara apps, archivos y webs con unas listas y aplica unas reglas de
> riesgo. Solo reconoce lo que figura en esas listas o lo que esas reglas señalan. **Ninguna protección lo detecta
> todo:** una app, un archivo o una web pueden ser dañinos aunque EgtKorin no diga nada, y lo que EgtKorin señala
> puede no serlo. «Protección activa» quiere decir que sus módulos están funcionando, no que el móvil esté a salvo.
> Lo que EgtKorin no ve, o ve con retraso, está en **[Límites conocidos](../limites-conocidos.md)**. No sustituye a
> las actualizaciones de Android ni a tu propio cuidado.
>
> **4. Datos de terceros.** Las listas incluyen datos de terceros (entre ellos, ESET, Cisco Talos y Echap, y varias
> listas de dominios), acreditados en `NOTICE` y en `docs/legal/fuentes-de-datos.md`. **Los datos de terceros
> incluidos en las listas se rigen por sus propias licencias, indicadas en `NOTICE`; nada de este aviso limita los
> derechos que esas licencias conceden.** Que una app, un archivo o una web figure en una lista quiere decir solo
> eso: que figura en esa lista. Si crees que algo está en una lista por error, el cauce está en
> `docs/legal/fuentes-de-datos.md`.
>
> **5. Licencia.** EgtKorin es software libre con licencia GNU GPL versión 3 únicamente (GPL-3.0-only), con los
> términos adicionales de su sección 7 que figuran en `NOTICE`. Los datos propios del proyecto tienen licencia
> Apache-2.0. Nada de este aviso limita los derechos que te dan esas licencias.
>
> **6. Sin garantía.** EgtKorin se ofrece «tal cual», sin garantía de ningún tipo, en los términos de las secciones
> 15 a 17 de la GPL. **Esto no se aplica cuando la ley no permita excluir o limitar la responsabilidad**, por
> ejemplo por dolo o culpa grave o por daños a las personas, **ni limita los derechos que la ley te reconoce y que no
> se pueden excluir.**
>
> **7. Nombre.** «EgtKorin» y «Egt17baa» no se pueden usar para presentar una versión modificada como si fuera la
> original (términos adicionales de `NOTICE`, letras c a e).
>
> **8. Cambios.** Este aviso puede cambiar. Cada versión lleva su fecha y se guarda en el historial del repositorio.

> **EgtKorin legal notice**
>
> *Version of [date]. It applies to EgtKorin from version [vX.Y.Z].*
>
> **1. Who publishes it.** EgtKorin is published by Egt17baa, its owner, at https://github.com/Egt17baa/EgtKorin.
> For any question, open an issue in the repository (issues are public: do not include personal data). For a
> vulnerability, use the private report described in `SECURITY.md`.
>
> **2. What EgtKorin is.** A free, non-profit program for Android: no advertising, no donations, no accounts and no
> data collected from its users (see the privacy policy). It is not sold or provided as a service.
>
> **3. What EgtKorin does not promise.** EgtKorin compares apps, files and sites with some lists and applies some
> risk rules. It only recognises what is in those lists or what those rules point out. **No protection detects
> everything:** an app, a file or a site can be harmful even if EgtKorin says nothing, and what EgtKorin points out
> may not be. “Protection on” means its modules are working, not that the phone is safe. What EgtKorin does not see,
> or sees late, is in **[Known limits](../limites-conocidos.md)**. It does not replace Android's updates or your own
> care.
>
> **4. Third-party data.** The lists include third-party data (among them ESET, Cisco Talos and Echap, and several
> domain lists), credited in `NOTICE` and in `docs/legal/fuentes-de-datos.md`. **The third-party data included in
> the lists is governed by its own licences, listed in `NOTICE`; nothing in this notice limits the rights those
> licences grant.** That an app, a file or a site is on a list means only that: it is on that list. If you think
> something is on a list by mistake, the way to report it is in `docs/legal/fuentes-de-datos.md`.
>
> **5. Licence.** EgtKorin is free software under the GNU GPL version 3 only (GPL-3.0-only), with the additional terms
> under its section 7 set out in `NOTICE`. The project's own data is licensed under Apache-2.0. Nothing in this
> notice limits the rights those licences give you.
>
> **6. No warranty.** EgtKorin is provided “as is”, without warranty of any kind, under sections 15 to 17 of the GPL.
> **This does not apply where the law does not allow liability to be excluded or limited**, for example for wilful
> misconduct, gross negligence or personal injury, **and it does not limit the rights the law gives you that cannot
> be excluded.**
>
> **7. Names.** “EgtKorin” and “Egt17baa” may not be used to present a modified version as the original (additional
> terms in `NOTICE`, letters c to e).
>
> **8. Changes.** This notice may change. Each version carries its date and is kept in the repository's history.

**Notas para el titular:**
- **[NOTA: no se incluye cláusula de ley aplicable ni de tribunales.]** Frente a un consumidor no le privaría de la
  protección de su país (art. 6 Reglamento Roma I, por su contenido) y podría considerarse abusiva. Sin ella, rigen
  las reglas generales.
- **[NOTA: identificación.]** El seudónimo basta mientras no haya actividad económica (art. 10 LSSI). Si un día hay
  donaciones, patrocinio o cualquier ingreso, hay que revisar este aviso, la LSSI y el Reglamento de Ciberresiliencia
  antes.
- La frase «“Protección activa” quiere decir…» es la defensa más útil del documento frente a una reclamación por un
  malware no detectado.

### 6.2 Política de privacidad (`docs/legal/privacidad.md`) — **Cambio** (documento nuevo, B-1)

#### 6.2.1 Texto en español

> **Política de privacidad de EgtKorin**
>
> *Versión de [fecha]. Se aplica a EgtKorin desde la versión [vX.Y.Z].*
>
> **1. En pocas palabras.** EgtKorin funciona en tu móvil. Su titular no recibe ningún dato tuyo: no hay cuentas,
> analítica, informes de fallos ni publicidad. Solo dos cosas salen del móvil: la descarga de las listas de EgtKorin
> y, si activas el filtro de webs, las consultas DNS que EgtKorin no bloquea, que reenvía, sin cifrar, al DNS de
> salida que elijas.
>
> **2. Quién está detrás.** EgtKorin lo publica Egt17baa (ver el aviso legal). Como no recibe ningún dato de quien
> usa la app, no trata datos personales tuyos a través de ella. Esta política explica qué hace la app en tu móvil y
> qué sale de él, para que decidas con conocimiento.
>
> **3. Qué guarda EgtKorin en tu móvil.**
>
> | Qué | Para qué | Cuánto tiempo |
> |---|---|---|
> | Tus ajustes | Funcionar como has elegido | Hasta que los cambies |
> | Registro de bloqueos: la web bloqueada, por qué lista, la hora y, si Android lo dice, qué app la pidió | Que veas qué se ha bloqueado y puedas permitirlo | 7 días |
> | Tus excepciones del filtro | No bloquear lo que has permitido | Hasta que las quites |
> | Resultados del análisis de apps: las apps instaladas, sus permisos y capacidades, los rastreadores encontrados y su nivel de riesgo, y las apps en las que confías | Avisarte y mostrarte cada app | Mientras la app siga instalada |
> | Resultados del antimalware de archivos (si lo activas): ruta, tamaño, fecha, SHA-256 y resultado de cada archivo revisado | No volver a analizar lo que no ha cambiado y mostrarte el estado | Mientras el archivo exista |
> | Cuarentena: la copia apartada de cada archivo, su nombre y carpeta originales y su SHA-256; y la ruta y el SHA-256 de lo que restauras | Poder restaurarlo o borrarlo | Hasta que lo restaures o lo borres |
> | Las listas descargadas | Comparar | Hasta la siguiente actualización |
>
> Un archivo que eliges con «Analizar archivo» o compartes con EgtKorin se analiza una vez y no se guarda. Nada de lo
> anterior entra en las copias de seguridad de Android ni en la transferencia a otro móvil. Todo se borra si
> desinstalas EgtKorin o borras sus datos en los ajustes de Android, **también los archivos que estén en la
> cuarentena**: restaura antes lo que quieras conservar.
>
> **4. Qué sale de tu móvil.**
>
> - **La descarga de las listas.** EgtKorin descarga sus listas de GitHub (github.com y sus servidores de descarga),
>   de forma automática y, si no cambias el ajuste, solo con wifi. Como en cualquier descarga, GitHub ve la dirección
>   IP de tu red y datos técnicos de la conexión. No se envía nada sobre ti, tus apps ni tus archivos. Lo que GitHub
>   hace con esos datos se rige por su propia política de privacidad.
> - **Las consultas DNS, si activas el filtro de webs.** El filtro usa la función VPN de Android solo para recibir las
>   consultas DNS (las que hace el móvil para encontrar cada web o servicio); el resto de tu tráfico no pasa por
>   EgtKorin. Mientras esté activado, Android deja de usar «DNS privado: Automático». EgtKorin bloquea en el móvil las
>   consultas que están en sus listas y reenvía las demás, **sin cifrar**, al DNS de salida que elijas en Ajustes:
>   - **Quad9** (la opción de fábrica), un servicio de una fundación con sede en Suiza;
>   - **Cloudflare**, un servicio de una empresa de Estados Unidos;
>   - **Operador**, el DNS de la red a la que estés conectado.
>
>   Ese servicio recibe el nombre de cada web o servicio que se consulta, junto con la dirección IP de tu red, y lo
>   trata según su propia política de privacidad, que te recomendamos leer. Como las consultas van sin cifrar,
>   también puede verlas quien controle la red que usas (por ejemplo, la wifi). Si no activas el filtro, EgtKorin no
>   toca tus consultas DNS.
> - **Nada más.** EgtKorin no envía archivos, nombres, rutas, hashes, resultados, la lista de tus apps ni ningún
>   identificador. El analizador de archivos funciona en un proceso aislado y sin acceso a internet.
>
> **5. Permisos que pide y para qué.**
>
> | Permiso | Para qué |
> |---|---|
> | Internet y estado de la red | Descargar las listas (solo con wifi, si así lo eliges) y reenviar las consultas DNS del filtro. |
> | VPN (se pide al activar el filtro) | Recibir solo las consultas DNS del móvil. |
> | Notificaciones | Avisarte de una coincidencia o un riesgo y mostrar que el filtro o la vigilancia están en marcha. |
> | Servicio en primer plano y arranque | Mantener el filtro y la vigilancia en marcha, también tras reiniciar el móvil. |
> | Ver todas las apps instaladas | Analizar las apps del móvil. La lista no sale del móvil. |
> | Pedir la desinstalación de apps | Abrir el diálogo de desinstalación de Android cuando tú lo pides. No desinstala nada sin que lo confirmes allí. |
> | Acceso a todos los archivos (solo si activas el antimalware de archivos) | Leer tus archivos; mover a la cuarentena, por su cuenta, uno que coincida con la lista de malware conocido; mover a ella un archivo con riesgo cuando tú se lo pides; y devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. Nunca borra un archivo tuyo sin que lo confirmes. |
>
> **6. Tus opciones.** Puedes apagar el filtro y cada módulo, cambiar el DNS de salida, quitar los permisos en los
> ajustes de Android, borrar los datos de EgtKorin o desinstalarlo. Como el titular no tiene ningún dato tuyo, no
> puede darte acceso a ellos, corregirlos ni borrarlos: no los tiene. Para las consultas DNS que recibió un
> proveedor, dirígete a ese proveedor. Si crees que se tratan tus datos de forma contraria a la ley, puedes reclamar
> ante la Agencia Española de Protección de Datos (www.aepd.es) o ante la autoridad de protección de datos de tu
> país.
>
> **7. Menores.** EgtKorin no pide la edad ni recoge datos de nadie. Lo anterior vale igual para cualquier persona.
>
> **8. Cambios.** Si EgtKorin cambia lo que guarda o lo que envía, esta política se actualiza antes de publicar esa
> versión. Cada versión lleva su fecha y queda en el historial del repositorio.
>
> **9. Contacto.** Una incidencia en https://github.com/Egt17baa/EgtKorin (es pública: no pongas datos personales).

#### 6.2.2 Texto en inglés

> **EgtKorin privacy policy**
>
> *Version of [date]. It applies to EgtKorin from version [vX.Y.Z].*
>
> **1. In short.** EgtKorin works on your phone. Its owner receives no data about you: there are no accounts,
> analytics, crash reports or advertising. Only two things leave the phone: the download of EgtKorin's lists and, if
> you turn on the site filter, the DNS queries EgtKorin does not block, which it forwards, unencrypted, to the
> outgoing DNS you choose.
>
> **2. Who is behind it.** EgtKorin is published by Egt17baa (see the legal notice). As the owner receives no data
> from the people who use the app, the owner does not process your personal data through it. This policy explains
> what the app does on your phone and what leaves it, so that you can decide knowingly.
>
> **3. What EgtKorin keeps on your phone.**
>
> | What | What for | How long |
> |---|---|---|
> | Your settings | To work as you chose | Until you change them |
> | Block log: the blocked site, which list, the time and, if Android tells, which app asked for it | So that you can see what was blocked and allow it | 7 days |
> | Your filter exceptions | Not to block what you allowed | Until you remove them |
> | App scan results: the installed apps, their permissions and capabilities, the trackers found and their risk level, and the apps you trust | To alert you and show you each app | While the app stays installed |
> | File antimalware results (if you turn it on): path, size, date, SHA-256 and result of each file checked | Not to analyse again what has not changed, and to show you the status | While the file exists |
> | Quarantine: the set-aside copy of each file, its original name and folder and its SHA-256; and the path and SHA-256 of what you restore | So that you can restore or delete it | Until you restore or delete it |
> | The downloaded lists | To compare | Until the next update |
>
> A file you choose with “Analyse file” or share with EgtKorin is analysed once and not kept. None of the above goes
> into Android backups or into a transfer to another phone. Everything is deleted if you uninstall EgtKorin or clear
> its data in Android's settings, **including the files in the quarantine**: restore first anything you want to
> keep.
>
> **4. What leaves your phone.**
>
> - **The download of the lists.** EgtKorin downloads its lists from GitHub (github.com and its download servers),
>   automatically and, unless you change the setting, only on Wi-Fi. As with any download, GitHub sees your
>   network's IP address and technical details of the connection. Nothing about you, your apps or your files is
>   sent. What GitHub does with that data is governed by its own privacy policy.
> - **DNS queries, if you turn on the site filter.** The filter uses Android's VPN feature only to receive DNS
>   queries (the ones the phone makes to find each site or service); the rest of your traffic does not go through
>   EgtKorin. While it is on, Android stops using “Private DNS: Automatic”. EgtKorin blocks on the phone the queries
>   that are in its lists and forwards the rest, **unencrypted**, to the outgoing DNS you choose in Settings:
>   - **Quad9** (the default), a service of a foundation based in Switzerland;
>   - **Cloudflare**, a service of a company based in the United States;
>   - **Carrier**, the DNS of the network you are connected to.
>
>   That service receives the name of each site or service queried, together with your network's IP address, and
>   handles it under its own privacy policy, which we recommend you read. As the queries are unencrypted, whoever
>   controls the network you use (such as the Wi-Fi) can also see them. If you do not turn on the filter, EgtKorin
>   does not touch your DNS queries.
> - **Nothing else.** EgtKorin does not send files, names, paths, hashes, results, the list of your apps or any
>   identifier. The file analyser runs in an isolated process with no internet access.
>
> **5. Permissions it asks for, and why.**
>
> | Permission | What for |
> |---|---|
> | Internet and network state | To download the lists (only on Wi-Fi, if you choose so) and to forward the filter's DNS queries. |
> | VPN (asked when you turn on the filter) | To receive only the phone's DNS queries. |
> | Notifications | To alert you to a match or a risk and to show that the filter or the watching is running. |
> | Foreground service and start at boot | To keep the filter and the watching running, also after the phone restarts. |
> | See all installed apps | To analyse the phone's apps. The list does not leave the phone. |
> | Request app uninstall | To open Android's uninstall dialog when you ask. Nothing is uninstalled unless you confirm there. |
> | All files access (only if you turn on the file antimalware) | To read your files; to move to the quarantine, by itself, one that matches the known-malware list; to move a risky file there when you ask it to; and to put back in its folder what you restore of what it moved from your folders. It never deletes a file of yours without your confirmation. |
>
> **6. Your choices.** You can turn off the filter and each module, change the outgoing DNS, withdraw the permissions
> in Android's settings, clear EgtKorin's data or uninstall it. As the owner holds no data about you, the owner
> cannot give you access to it, correct it or delete it: there is none. For the DNS queries a provider received,
> contact that provider. If you think your data is processed unlawfully, you can complain to the Spanish Data
> Protection Agency (www.aepd.es) or to the data protection authority of your country.
>
> **7. Children.** EgtKorin does not ask for anyone's age or collect anyone's data. The above applies equally to
> everyone.
>
> **8. Changes.** If EgtKorin changes what it keeps or sends, this policy is updated before that version is
> published. Each version carries its date and stays in the repository's history.
>
> **9. Contact.** An issue at https://github.com/Egt17baa/EgtKorin (issues are public: do not include personal data).

**Notas para el titular y el implementador:**
- **[NOTA: comprobar antes de publicar]** la sede de Quad9 y de Cloudflare contra sus políticas vigentes, que la
  actualización de listas es automática y por defecto solo con wifi (`updateOnlyUnmetered = true`), y que el
  registro de bloqueos guarda exactamente esos campos (`BlockEventEntity`: hora, dominio, categoría, UID y etiqueta).
  El análisis de apps guarda más campos de los que se listan; si alguno añade una categoría de dato distinta (por
  ejemplo, algo que no sea de la app), debe añadirse.
- **[NOTA: no se cita «Responsable del tratamiento».]** No lo hay por parte del titular. Si un día la app envía algo
  al titular (informes de fallos, telemetría, un servidor propio), hace falta otra política, con toda la
  información del art. 13 RGPD, antes de publicar esa versión.
- **Elección de Quad9 por defecto:** es una decisión de diseño del titular sobre datos que él no recibe. Decirla y
  permitir cambiarla es lo prudente. Se recomienda que el diálogo del §5.7 sea el primer sitio donde la persona lo
  lee.

#### 6.2.3 README, sección «Privacidad» (sustituye al texto actual)

> EgtKorin analiza en tu móvil y su titular no recibe ningún dato tuyo: ningún archivo, nombre, ruta, hash,
> resultado ni lista de apps sale del móvil. Solo se conecta a internet para dos cosas: descargar sus listas desde
> GitHub y, si activas el filtro de webs, reenviar las consultas DNS que no bloquea al DNS de salida que elijas en
> Ajustes (Quad9, si no lo cambias). Esas consultas salen sin cifrar. El antimalware de archivos llega apagado. Si lo
> activas, pide el permiso de Android «Acceso a todos los archivos» y lo usa solo para leer tus archivos; para mover
> a su cuarentena un archivo que coincida con la lista de malware conocido (o uno con riesgo, si tú se lo pides); y
> para devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. Guarda en el móvil la ruta, el
> SHA-256 y el resultado de cada archivo que revisa; esos datos no entran en las copias de seguridad de Android y se
> borran al desinstalar EgtKorin. Puedes retirar el permiso cuando quieras en los ajustes de Android. Todo el detalle
> está en la [política de privacidad](docs/legal/privacidad.md).

**Motivo (B-1):** la frase actual «Solo se conecta a internet para descargar sus listas» es inexacta: con el filtro
activado, EgtKorin también envía consultas DNS a un tercero. En un documento de privacidad es la clase de error que
una reclamación aprovecha. Además se aplica M2 (§5.2.6).

### 6.3 P6-02, `docs/legal/fuentes-de-datos.md` (paquete §9.3) — **Cambio**

- **`:511-512`, se mantiene M11:** «Además, si podemos comprobar qué fuente lo incluye (ESET `malware-ioc`, Cisco
  Talos IOCs o Echap `stalkerware-indicators`), te lo indicaremos para que puedas pedir allí la corrección.» La
  prueba `test_fuentes_claims_channels_name_echap` se cambia en el mismo commit.
- **Plantilla «Dominio bloqueado por error»** (`.github/ISSUE_TEMPLATE/dominio-bloqueado.md`, Plan 6). Texto:

> **Dominio bloqueado por error / Domain blocked by mistake**
>
> Esta incidencia es pública. No pongas datos personales ni capturas con información privada. / This issue is
> public. Do not include personal data or screenshots with private information.
>
> - Dominio / Domain:
> - Categoría con la que se bloquea (la que muestra el registro de bloqueos) / Category it is blocked as (as shown in
>   the block log):
> - Por qué crees que es un error / Why you think it is a mistake:
> - ¿Eres responsable de ese dominio? (sí / no) / Are you responsible for that domain? (yes / no)
>
> EgtKorin no decide qué dominios están en las listas de terceros. Si el dominio viene de una de ellas, te
> indicaremos, si podemos comprobarlo, a qué fuente pedir la corrección. / EgtKorin does not decide which domains are
> in third-party lists. If the domain comes from one of them, we will tell you, if we can check it, which source to
> ask for the correction.

**Motivo.** No promete lo que KHS1 y la lista DNS no permiten saber (la fuente de cada entrada), y avisa de que la
incidencia es pública, para no invitar a publicar datos personales.

## 7. Los 24 límites declarados

### 7.1 Pregunta transversal (paquete §10.0) — **Cambio**

1. **Dónde.** En tres capas, cada una con su función:
   - **`docs/android.md` (técnico, en español):** cada límite con la marca «Límite declarado», su número, la
     respuesta del titular con fecha, el tipo de aceptación y su puerta. Es el registro de lo
     aceptado. Debe estar al cierre del 5b.
   - **Una página para el usuario, `docs/limites-conocidos.md`, en español y en inglés:** los textos del §7.2, sin la
     línea «Estado». Se enlaza desde el README (la sección actual «Límites conocidos del antivirus de apps» pasa a
     «Límites conocidos» y enlaza la página), desde el aviso legal (§6.1, punto 3) y desde la app (Ajustes, junto a
     «Licencias»). Es la que vale como información clara al usuario. Debe estar en la V1 (B-4).
   - **En pantalla:** `files_honest_limit` (§5.2.1) y los textos que cada límite ya muestra.
2. **Inglés:** sí, en la página para el usuario, en el aviso legal y en la política. La app tiene inglés y los
   usuarios están en toda la UE. `docs/android.md` puede seguir solo en español.
3. **Qué va en pantalla y no solo en la documentación:**
   - **Clase B (1, 7, 14, 15): sí**, resumida en `files_honest_limit` (§5.2.1). Es la condición del despacho para
     esa excepción.
   - **Clase C (2, 3, 8, 9, 10 y M-2): no, mientras D1 no encuentre ningún archivo atascado y la prueba de «Guardar
     como» salga en verde.** El efecto no se ha visto con el arreglo, se resuelve al reiniciar y la causa es un fallo
     de Android que cualquier app puede provocar. La página del usuario incluye un consejo práctico («reinicia el
     móvil antes de borrar, subir o compartir un archivo que se vea vacío»). **Si D1 encuentra uno, no basta la
     documentación:** vuelve al titular y a este despacho (B-6).
   - **16 (formatos solo por hash):** ya está en `files_honest_limit`; la página dice además que «Protección
     activa» puede mostrarse con esos archivos presentes.
   - El resto, en la página.
4. **Terminología:** el límite 20 usa «Protección activa» (y, para lo contrario, «Protección parcial»). Ningún texto
   de la documentación debe usar «Estás protegido».

### 7.2 Textos de los límites

Cada límite lleva: el texto para el usuario (español e inglés), que va a la página `docs/limites-conocidos.md` y,
con la misma redacción o la técnica actual, a `docs/android.md`; y una línea **Estado**, que va **solo** a
`docs/android.md`. Para los aceptados solo para el cierre, el texto describe el estado actual: si el Plan 6 lo
arregla, se quita de la página; si lo mide como seguro, se reescribe con la medida y vuelve a este despacho.

**Introducción de la página**

> **ES.** Ninguna protección lo detecta todo. Esta página dice, sin tecnicismos, lo que EgtKorin no ve, lo que ve con
> retraso y lo que puede avisar de más. Casi todo lo de esta lista son avisos que pueden ser innecesarios; algunos
> casos, señalados, pueden dejar a la vista un mensaje tranquilizador («Tiempo real», la notificación de vigilancia o
> un «Sin coincidencias» anterior) durante un tiempo limitado sobre algo que EgtKorin aún no ha vuelto a mirar.
>
> **EN.** No protection detects everything. This page says, in plain words, what EgtKorin does not see, what it sees
> late and what it may warn about needlessly. Almost everything on this list is a warning that may be unnecessary;
> a few cases, marked, may leave a reassuring message (“Real time”, the watching notification or an earlier “No
> matches”) on screen for a limited time about something EgtKorin has not looked at again yet.

**Fallo de Android que comparten los límites 2, 3, 8, 9, 10 y M-2** (va una vez, antes del límite 2)

> **ES. Un fallo de Android que puede afectar a archivos de otras apps.** En pruebas se ha visto que, si una app
> consulta un archivo justo entre el momento en que otra app lo crea y el momento en que empieza a escribirlo,
> Android puede mostrar ese archivo vacío a todas las apps hasta que se reinicia el móvil; los datos siguen
> guardados. Cualquier app puede provocarlo, también EgtKorin. EgtKorin evita mirar un archivo en ese momento cuando
> sabe que se acaba de crear, pero hay casos en que no puede saberlo (los de abajo). En las pruebas con esa
> protección no se ha visto ningún archivo afectado por EgtKorin, pero no se puede descartar. **Si una app muestra
> vacío un archivo que acabas de descargar o guardar, reinicia el móvil antes de borrarlo, subirlo o compartirlo.**
>
> **EN. An Android fault that can affect other apps' files.** Tests have shown that, if an app queries a file just
> between the moment another app creates it and the moment it starts writing it, Android may show that file as
> empty to every app until the phone restarts; the data is still stored. Any app can cause it, EgtKorin included.
> EgtKorin avoids looking at a file at that moment when it knows the file has just been created, but there are cases
> in which it cannot know (the ones below). In tests with that safeguard no file has been seen affected by
> EgtKorin, but it cannot be ruled out. **If an app shows as empty a file you have just downloaded or saved, restart
> the phone before you delete, upload or share it.**
>
> [NOTA: ajustar tras D1 y la prueba de «Guardar como». Si D1 encuentra un archivo atascado, este texto no basta
> (B-6).]

---

**Límite 1. Cambios que Android no avisa** *(clase B)*

> **ES.** Algunas apps modifican un archivo de una forma que Android no avisa (escritura «por memoria»). Si lo hacen
> con un archivo que EgtKorin ya había analizado, EgtKorin no lo vuelve a leer hasta la siguiente revisión de 15
> minutos, o hasta el siguiente análisis completo si la app no llega a cerrar el archivo. Mientras tanto, el archivo
> conserva su resultado anterior (por ejemplo, «Sin coincidencias») y Archivos puede seguir diciendo «Tiempo real».
> Las apps habituales no guardan así sus descargas.
>
> **EN.** Some apps change a file in a way Android does not report (a “memory-mapped” write). If they do it to a
> file EgtKorin had already analysed, EgtKorin does not read it again until the next 15-minute check, or until the
> next full scan if the app never closes the file. Meanwhile the file keeps its earlier result (for example, “No
> matches”) and Files may still say “Real time”. Common apps do not save their downloads this way.

**Estado:** aceptado por el titular el 2026-12-19 para la V1, como excepción a su propia regla (clase B). Sin fecha
de arreglo.

**Límite 2. Archivos creados que siguen abiertos y vacíos** *(clase C)*

> **ES.** Para no estorbar a la app que lo está escribiendo (ver el fallo de Android de arriba), EgtKorin no mira un
> archivo recién creado mientras siga abierto y vacío. Si la app lo deja así mucho tiempo, solo lo mira el análisis
> completo. Cuando la app lo cierra, EgtKorin lo analiza.
>
> **EN.** So as not to get in the way of the app writing it (see the Android fault above), EgtKorin does not look at
> a newly created file while it is still open and empty. If the app leaves it like that for a long time, only the
> full scan looks at it. When the app closes it, EgtKorin analyses it.

**Estado:** aceptado por el titular el 2026-12-19 para la V1, con la condición de D1 (ningún archivo atascado en su
móvil) (clase C). Sin fecha de arreglo.

**Límite 3. Más de 4 096 archivos a medio crear** *(clase C)*

> **ES.** Tras una interrupción de la vigilancia, EgtKorin recuerda hasta 4 096 archivos que estaban abiertos y
> vacíos. Si hay más, mira los más antiguos una vez antes de tiempo (ver el fallo de Android de arriba). Archivos dice
> «con retraso» hasta la siguiente revisión.
>
> **EN.** After a break in watching, EgtKorin remembers up to 4,096 files that were open and empty. If there are
> more, it looks at the oldest ones once too early (see the Android fault above). Files says “delayed” until the
> next check.

**Estado:** aceptado por el titular el 2026-12-19 para la V1, con la condición de D1 (clase C). Sin fecha de arreglo.

**Límite 4. Un archivo vacío que llega con otro nombre** *(clase A)*

> **ES.** Muchos navegadores descargan con un nombre provisional y luego lo cambian. Si el archivo resultante se lee
> vacío, EgtKorin no sabe si está vacío de verdad o si Android lo entrega vacío por error, y lo marca «No se pudo
> analizar»; Archivos puede decir «Análisis parcial» hasta que el archivo tenga contenido o lo borres. Es un aviso que
> puede ser innecesario; no da nada por bueno.
>
> **EN.** Many browsers download under a temporary name and then rename the file. If the resulting file reads as
> empty, EgtKorin cannot tell whether it is really empty or Android is handing it over empty by mistake, and marks it
> “Could not be analysed”; Files may say “Partial analysis” until the file has content or you delete it. It is a
> warning that may be unnecessary; it never treats anything as fine.

**Estado:** aceptado por el titular el 2026-12-19 para la V1. El Plan 6 decide si lee esos archivos por MediaStore.

**Límite 5. Muchísimos archivos sin reiniciar EgtKorin** *(clase A)*

> **ES.** Si, sin que EgtKorin se reinicie, se escriben o mueven más de unos 70 000 archivos, EgtKorin deja de
> distinguir los archivos vacíos que vio crear y marca «No se pudo analizar» los que se leen vacíos; Archivos dice
> «Análisis parcial». Una app podría provocarlo a propósito. Se corrige al reiniciar el móvil. Solo produce avisos de
> más, nunca un resultado bueno falso.
>
> **EN.** If more than about 70,000 files are written or moved without EgtKorin restarting, EgtKorin can no longer
> tell apart the empty files it saw being created and marks the ones that read as empty “Could not be analysed”;
> Files says “Partial analysis”. An app could cause this on purpose. Restarting the phone clears it. It only causes
> extra warnings, never a false good result.

**Estado:** aceptado por el titular el 2026-12-19 para la V1. Sin fecha de arreglo. *(Respuesta a la pregunta del
paquete: sí, se dice que otra app puede provocarlo; es verdad y solo produce malas noticias.)*

**Límite 6. Nombres de archivo no válidos en Android 14 y 15** *(clase A)*

> **ES.** En Android 14 y 15 una app puede crear un archivo con un nombre que no es texto válido. EgtKorin no puede
> abrirlo ni analizarlo. Mientras exista, Archivos dice «Análisis parcial» y no muestra «Tiempo real». Cualquier app
> puede provocarlo. En Android 16 y posteriores el sistema no permite esos nombres.
>
> **EN.** On Android 14 and 15 an app can create a file whose name is not valid text. EgtKorin cannot open or analyse
> it. While it exists, Files says “Partial analysis” and does not show “Real time”. Any app can cause this. On
> Android 16 and later the system does not allow such names.

**Estado:** aceptado por el titular el 2026-12-19 **solo para el cierre del 5b**. Puerta de publicación del Plan 6
(R-108): lectura por bytes y un texto en pantalla que nombre la carpeta (ese texto vendrá a este despacho). Si se
arregla, sale de la página.

**Límite 7. Nombres «gemelos» en Android 14 y 15** *(clase B)*

> **ES.** Una app hecha a propósito puede crear en Android 14 y 15 dos archivos cuyos nombres Android entrega
> iguales. Durante 15 minutos como mucho (hasta la siguiente revisión), Archivos puede seguir diciendo «Tiempo real»
> aunque uno de los dos no se haya leído; después dice «Análisis parcial» mientras exista. Ningún archivo se da por
> bueno por ello.
>
> **EN.** On Android 14 and 15 an app made for this purpose can create two files whose names Android hands over as
> identical. For at most 15 minutes (until the next check), Files may still say “Real time” although one of them has
> not been read; after that it says “Partial analysis” while it exists. No file is treated as fine because of this.

**Estado:** aceptado por el titular el 2026-12-19 como excepción a su propia regla (clase B), **pero conserva la
puerta de publicación del Plan 6 (R-108)**: en la práctica no se publica la V1 sin la lectura por bytes, que lo
elimina. Si el titular levantara esa puerta, este texto va a la página. Es el único de clase B que una app puede
provocar a propósito.

**Límite 8. Los primeros instantes de una carpeta nueva** *(clase C)*

> **ES.** Si una app crea una carpeta y, en el mismo instante, un archivo dentro, y tarda más de 3 segundos en
> empezar a escribirlo, EgtKorin puede mirarlo una vez estando vacío (ver el fallo de Android de arriba). Después lo
> vuelve a leer entero cuando se escribe.
>
> **EN.** If an app creates a folder and, at the same moment, a file inside it, and takes more than 3 seconds to
> start writing it, EgtKorin may look at it once while it is empty (see the Android fault above). It reads it again
> in full once it is written.

**Estado:** aceptado por el titular el 2026-12-19 para la V1, con la condición de D1 (clase C). Sin fecha de arreglo.

**Límite 9. Al arrancar EgtKorin** *(clase C)*

> **ES.** Si EgtKorin arranca, o Android lo vuelve a arrancar, mientras otra app tiene un archivo abierto y todavía
> vacío, EgtKorin no sabe que está a medias y puede mirarlo una vez (ver el fallo de Android de arriba).
>
> **EN.** If EgtKorin starts, or Android restarts it, while another app has a file open and still empty, EgtKorin
> does not know it is half-done and may look at it once (see the Android fault above).

**Estado:** aceptado por el titular el 2026-12-19 para la V1, con la condición de D1 (clase C). Sin fecha de arreglo.

**Límite 10. Archivos que se cierran vacíos y se escriben después** *(clase C)*

> **ES.** Algunas apps crean un archivo, lo cierran vacío y lo escriben más tarde. EgtKorin mira cada archivo al
> cerrarse, así que puede mirarlo vacío (ver el fallo de Android de arriba). Lo vuelve a leer cuando la app lo
> escribe y lo cierra.
>
> **EN.** Some apps create a file, close it empty and write it later. EgtKorin looks at every file when it is closed,
> so it may look at it while empty (see the Android fault above). It reads it again when the app writes and closes
> it.

**Estado:** aceptado por el titular el 2026-12-19 para la V1, con la condición de D1 (clase C). Sin fecha de arreglo.

**Límite 11. Archivos que Android entrega vacíos** *(clase A)*

> **ES.** Por el fallo de Android de arriba, que cualquier app puede provocar, un archivo con contenido puede leerse
> vacío. Si EgtKorin no vio cómo se escribía, no puede saber que es un error: lo muestra como «Leído vacío», nunca
> como limpio, y no avisa. Mientras tanto no sabe nada de su contenido. Lo analiza cuando Android lo entrega entero:
> en la siguiente revisión de 15 minutos si está en una carpeta vigilada, o en el siguiente análisis completo si no.
>
> **EN.** Because of the Android fault above, which any app can cause, a file with content may read as empty. If
> EgtKorin did not see it being written, it cannot know this is a mistake: it shows it as “Read as empty”, never as
> clean, and does not alert. Meanwhile it knows nothing about its content. It analyses it when Android hands it over
> whole: at the next 15-minute check if it is in a watched folder, or at the next full scan if not.

**Estado:** aceptado por el titular el 2026-12-19 para la V1. Ya escrito en `docs/android.md`; se añade la línea de
estado. El Plan 6 decide si lee por MediaStore.

**Límite 12. Archivos que se vacían después de escribirse** *(clase A)*

> **ES.** Si una app vacía un archivo que ya tenía contenido, EgtKorin no puede distinguirlo de un fallo de Android:
> muestra «No se pudo analizar» y la protección de archivos queda «parcial» hasta que el archivo tenga contenido, lo
> borres o reinicies el móvil.
>
> **EN.** If an app empties a file that already had content, EgtKorin cannot tell this apart from an Android fault:
> it shows “Could not be analysed” and the file protection stays “partial” until the file has content, you delete it
> or you restart the phone.

**Estado:** aceptado por el titular el 2026-12-19. **[NOTA: la pregunta original decía «en el
5b»; la lista del titular lo cuenta entre los de la V1. Confirmar con el titular en el informe de cierre, con una
línea.]** Es una mala noticia que puede ser falsa: no hay riesgo jurídico en aceptarlo para la V1.

**Límite 13. El reloj del móvil se adelanta** *(clase A)*

> **ES.** Si el reloj del móvil se adelanta (por ejemplo, un móvil que arranca con la hora mal y la corrige por la
> red), un archivo leído vacío marcado «No se pudo analizar» puede pasar a «Leído vacío». Nunca pasa a limpio. Si el
> reloj se atrasa, la marca dura más.
>
> **EN.** If the phone's clock jumps forward (for example, a phone that starts with the wrong time and corrects it
> from the network), a file read as empty and marked “Could not be analysed” may change to “Read as empty”. It never
> becomes clean. If the clock goes back, the mark lasts longer.

**Estado:** aceptado por el titular el 2026-12-19 para la V1. Ya escrito en `docs/android.md`; se añade la línea de
estado.

**Límite 14. Si Android cierra EgtKorin** *(clase B)*

> **ES.** Android puede cerrar EgtKorin en segundo plano, por ejemplo por falta de memoria. Hasta que Android vuelve a
> arrancar el servicio de vigilancia, nada vigila Descargas ni las carpetas de mensajería, aunque la notificación
> «Revisando los archivos nuevos de Descargas» siga a la vista. En las pruebas tardó entre 1 y 11 segundos; una vez,
> en Android 15, no volvió en 3 minutos y no se sabe por qué. Lo que llegue en ese tiempo se analiza cuando vuelve la
> vigilancia o en la siguiente revisión de 15 minutos.
>
> **EN.** Android may close EgtKorin in the background, for example when memory is short. Until Android starts the
> watching service again, nothing watches Downloads or the messaging folders, even if the notification “Examining new
> files in Downloads” is still showing. In tests it took between 1 and 11 seconds; once, on Android 15, it did not
> come back within 3 minutes and the reason is unknown. Whatever arrives meanwhile is analysed when watching resumes
> or at the next 15-minute check.

**Estado:** aceptado por el titular el 2026-12-19 para la V1 como excepción a su propia regla (clase B), si en D1 el
servicio vuelve en segundos. **[NOTA: sustituir las cifras por las de D1 si son peores.]** Ya escrito en
`docs/android.md` (F4 M-6); se amplía a las carpetas de mensajería y se añade la línea de estado.

**Límite 15. Ráfagas de miles de archivos** *(clase B)*

> **ES.** Android avisa a EgtKorin de cada archivo nuevo mediante una cola. Si llegan miles de archivos de golpe, la
> cola puede desbordarse sin que Android lo diga. EgtKorin suele notarlo y lo muestra («con retraso»), pero en algún
> caso puede no notarlo: entonces Archivos sigue diciendo «Tiempo real» hasta la siguiente revisión de 15 minutos,
> sin haber mirado algún archivo. Si esa revisión no se hace, Archivos lo dice.
>
> **EN.** Android tells EgtKorin about each new file through a queue. If thousands of files arrive at once, the queue
> may overflow without Android saying so. EgtKorin usually notices and shows it (“delayed”), but in some cases it may
> not: then Files keeps saying “Real time” until the next 15-minute check, without having looked at some file. If
> that check does not happen, Files says so.

**Estado:** aceptado por el titular el 2026-12-19 para la V1 como excepción a su propia regla (clase B), **cuando
R-105 tenga su evidencia de cierre**. Mientras no la tenga, no vale como aceptado.

**Límite 16. Formatos que solo se comparan por su huella** *(clase A)*

> **ES.** EgtKorin no abre por dentro algunos formatos (RAR, 7z, tar, gzip, documentos de Office antiguos y algunos
> APK): solo compara su huella (SHA-256) con la lista de malware conocido. Esos archivos salen «Análisis parcial»
> («Este formato solo se compara por su hash»), nunca «Sin coincidencias». Para que la protección no se quede en
> «parcial» para siempre (casi todos los móviles tienen alguno), ese motivo por sí solo no cambia el estado general:
> **el escudo puede decir «Protección activa» aunque tengas archivos así**, cuyo contenido no se ha examinado.
>
> **EN.** EgtKorin does not open some formats (RAR, 7z, tar, gzip, old Office documents and some APKs): it only
> compares their fingerprint (SHA-256) with the known-malware list. Those files show “Partial analysis” (“This
> format is only compared by its hash”), never “No matches”. So that the protection does not stay “partial” for
> ever (almost every phone has some), that reason on its own does not change the overall status: **the shield may
> say “Protection on” even if you have such files**, whose content has not been examined.

**Estado:** aceptado por el titular el 2026-12-19 para la V1. Es una decisión de diseño que el
titular puede revocar. *(La frase en negrita es necesaria: sin ella, la página callaría una palabra buena del
escudo sobre contenido no examinado.)*

**Límite 17. Cómo se ha probado la cadena completa** *(límite de las pruebas)*

> **ES.** El recorrido completo de un archivo real (llega a Descargas, se analiza entero, coincide con la lista y va
> a la cuarentena con su aviso) se ha probado en dos mitades que se unen en un mismo punto del código, no de una sola
> vez. No cambia lo que hace la app.
>
> **EN.** The full path of a real file (it arrives in Downloads, is analysed in full, matches the list and goes to
> the quarantine with its alert) has been tested in two halves joined at one point in the code, not in one go. It
> does not change what the app does.

**Estado:** aceptado por el titular el 2026-12-19 para la V1. *(Respuesta a la pregunta del paquete: no es
obligatorio declarar al usuario un límite de las pruebas, pero el titular lo aceptó como «escrito» y una línea
honesta no perjudica.)*

**Límite 18. Lo que no cubre la vigilancia**

> **ES.** La vigilancia (en tiempo real o cada 15 minutos) cubre Descargas y, si existen, unas pocas carpetas de
> mensajería; la pantalla de Archivos las lista. Un archivo nuevo en cualquier otra carpeta, o en una tarjeta SD,
> solo se analiza en el siguiente análisis completo: el semanal, que Android hace mientras el móvil se carga y no se
> usa, o el que pidas. Si el móvil casi nunca está cargando sin usarse, puede pasar más de una semana. Puedes
> analizar un archivo cuando quieras con «Analizar archivo».
>
> **EN.** Watching (in real time or every 15 minutes) covers Downloads and, if they exist, a few messaging folders;
> the Files screen lists them. A new file in any other folder, or on an SD card, is only analysed at the next full
> scan: the weekly one, which Android runs while the phone is charging and not in use, or the one you ask for. If the
> phone is hardly ever charging while unused, it may take more than a week. You can analyse a file at any time with
> “Analyse file”.

**Estado:** aceptado por el titular el 2026-12-19 **solo para el cierre del 5b**; el Plan 6 lo resuelve (diseño y
batería medida) antes de la V1. *(Respuesta a la pregunta del paquete: en pantalla basta `files_honest_limit`; la
página añade lo de «más de una semana», que la pantalla no dice.)*

**Límite 19. ZIP y APK con muchos archivos dentro** *(clase A)*

> **ES.** Si un ZIP o un APK contiene más de unos 2 900 archivos, EgtKorin no puede comparar todas sus huellas con la
> lista (compara primero los que más importan, como los programas) y lo marca «Análisis parcial»; la protección de
> archivos queda «parcial» mientras esté.
>
> **EN.** If a ZIP or an APK contains more than about 2,900 files, EgtKorin cannot compare all their fingerprints with
> the list (it compares the ones that matter most first, such as programs) and marks it “Partial analysis”; the file
> protection stays “partial” while it is there.

**Estado:** aceptado por el titular el 2026-12-19 **solo para el cierre del 5b** (según la prueba F7); se arregla
en el Plan 6 antes del PR de V1.

**Límite 20. Datos que el móvil no deja leer** *(apps)*

> **ES.** Para calcular el riesgo de una app, EgtKorin lee algunos datos del sistema, como si tiene acceso a tus
> notificaciones. Si el móvil no deja leer alguno y el nivel dependería de él, la app queda «Riesgo sin determinar»
> y cuenta como no analizada. Si el móvil nunca deja leerlo (depende del fabricante), la app se queda así y el escudo
> no llega a mostrar «Protección activa».
>
> **EN.** To work out an app's risk, EgtKorin reads some system data, such as whether it has access to your
> notifications. If the phone does not allow one of them to be read and the level would depend on it, the app stays
> at “Risk not determined” and counts as not analysed. If the phone never allows it (it depends on the maker), the
> app stays like that and the shield does not reach “Protection on”.

**Estado:** aceptado por el titular el 2026-12-19 para la V1. Usa la palabra vigente del escudo, «Protección activa»;
el fondo aceptado no cambia. Es una mala noticia, nunca un positivo.

**Límite 21. Consumo con muchos archivos** *(coste)*

> **ES.** Tras un análisis completo en un móvil con muchos archivos, cada revisión carga todos los resultados
> guardados (hasta 200 000), lo que gasta batería y memoria. No se ha medido si, cerca de ese máximo, EgtKorin puede
> quedarse sin memoria; si pasara, el filtro de webs y la vigilancia se pararían hasta que Android los vuelva a
> arrancar.
>
> **EN.** After a full scan on a phone with many files, each check loads all the stored results (up to 200,000),
> which uses battery and memory. It has not been measured whether, near that maximum, EgtKorin can run out of
> memory; if it did, the site filter and the watching would stop until Android starts them again.

**Estado:** aceptado por el titular el 2026-12-19 **solo para el cierre del 5b**. Puerta: arreglado o medido como
seguro **antes de D1 y antes del PR de V1**. **Si la medida muestra que el proceso se queda sin memoria, bloquea la
V1 con independencia del texto**: un fallo repetible que tumba el filtro no se cubre declarándolo.

**Límite 22. Consumo con fotos y vídeos nuevos** *(coste)*

> **ES.** Cada foto o vídeo nuevo, de la cámara o de una sincronización, hace que EgtKorin repase las carpetas
> vigiladas, cada 3 segundos mientras dura la ráfaga, aunque no tenga que ver con ellas. Gasta batería; no da
> resultados falsos.
>
> **EN.** Every new photo or video, from the camera or a sync, makes EgtKorin go over the watched folders again,
> every 3 seconds while the burst lasts, even if it has nothing to do with them. It uses battery; it does not give
> false results.

**Estado:** aceptado por el titular el 2026-12-19 **solo para el cierre del 5b**. Puerta: arreglado o medido antes de
D1 y del PR de V1.

**Límite 23. Avisos de «Riesgo» sobre documentos corrientes** *(clase A)*

> **ES.** Las reglas de EgtKorin señalan como «Riesgo», con un aviso, algunos contenidos que también usan muchos
> documentos legítimos: formularios PDF con JavaScript (como muchos formularios oficiales), documentos de Office con
> macros y paquetes `.xapk` o `.apks`. «Riesgo» es una estimación: no quiere decir que el archivo cause daño.
> EgtKorin no mueve estos archivos por su cuenta; si los mueves a la cuarentena, puedes restaurarlos.
>
> **EN.** EgtKorin's rules flag as “Risk”, with an alert, some content that many legitimate documents also use: PDF
> forms with JavaScript (like many official forms), Office documents with macros and `.xapk` or `.apks` packages.
> “Risk” is an estimate: it does not mean the file causes harm. EgtKorin does not move these files by itself; if you
> move them to the quarantine, you can restore them.

**Estado:** aceptado por el titular el 2026-12-19 **solo para el cierre del 5b**; el Plan 6 decide antes de la V1 si
avisan en silencio. *(Respuesta a la pregunta del paquete: el aviso actual es prudente — «merece atención…», «No se
ha movido nada: decides tú», y la ficha dice que es una estimación —, y no nombra a ningún tercero, así que no hay
denigración. Para reducir el daño práctico (apartar un formulario que se necesita), recomiendo que el Plan 6 añada a
`files_finding_pdf_javascript` «Muchos formularios legítimos lo usan.» / «Many legitimate forms use it.» y a
`files_finding_office_macro` «Muchas plantillas y hojas de cálculo legítimas las usan.» / «Many legitimate templates
and spreadsheets use them.». Esos textos vendrán a este despacho con el Plan 6.)*

**Límite 24. Archivos de más de 256 MB** *(clase A)*

> **ES.** En los archivos de más de 256 MiB (unos 268 MB), EgtKorin no lee el contenido; solo compara su huella con
> la lista. Esos archivos, por ejemplo un vídeo largo, salen «Análisis parcial» y la protección de archivos queda
> «parcial» mientras estén.
>
> **EN.** For files larger than 256 MiB (about 268 MB), EgtKorin does not read the content; it only compares the
> fingerprint with the list. Those files, such as a long video, show “Partial analysis” and the file protection
> stays “partial” while they are there.

**Estado:** aceptado por el titular el 2026-12-19 **solo para el cierre del 5b**; se resuelve en el Plan 6 con el 19,
antes del PR de V1. El diseño previsto (perdonar solo los formatos que EgtKorin nunca abre, como un vídeo) cambia el
texto: el nuevo vendrá a este despacho. Un contenedor grande (ZIP, APK, PDF, Office) debe seguir sin darse por bueno.

**Línea M-2 (sin número). Reaperturas de archivos ya conocidos** *(clase C)*

> **ES.** Cuando EgtKorin vuelve a abrir un archivo que ya tenía apuntado (un reintento, una nueva comparación con
> una lista actualizada o «Mover a cuarentena» desde un aviso), no comprueba antes si ese archivo se acaba de crear
> de nuevo con el mismo nombre; esa apertura podría caer en el mal momento del fallo de Android de arriba.
>
> **EN.** When EgtKorin reopens a file it had already noted (a retry, a new comparison with an updated list or “Move
> to quarantine” from an alert), it does not first check whether that file has just been created again under the
> same name; that opening could fall at the wrong moment of the Android fault above.

**Estado:** aceptado por el titular el 2026-12-19 con la condición de D1, **solo para el cierre del 5b**: se arregla
en el Plan 6 antes del PR de V1 (DNH-M2). Si se arregla, sale de la página; en `docs/android.md`
queda como límite cerrado con su commit.

## 8. Lo que no se ha hecho

- No se ha visto ningún texto en pantalla ni con TalkBack. La claridad se ha juzgado leyendo.
- No se han releído hoy los literales de la LCD, el TRLGDCU, el CC, la UCPD, la LSSI, el RGPD, la DSA ni el
  Reglamento de IA. **Pendiente de verificar** el artículo de la Directiva (UE) 2024/2853 que excluye el software libre
  y su transposición española, y el alcance exacto del Reglamento (UE) 2024/2847 para el software libre (guías de la
  Comisión de julio de 2026, no leídas). Las fechas citadas salen de comentarios de despachos y de una hoja de ENISA,
  no del DOUE ni del BOE.
- No se han contrastado las políticas de Quad9, Cloudflare ni GitHub.
- No se ha comprobado en código lo que pide el §5.2.3 (M6) ni que `obscured_touch_rejected` se muestre en los cuatro
  botones (§5.6); se dice lo que se leyó.
- No se ha editado ninguna cadena ni documento, ni se ha hecho ningún commit.

## Fuentes consultadas hoy

- Pérez-Llorca, «Productos defectuosos en la era digital: claves de la Directiva 2024/2853 antes de su
  transposición»: https://www.perezllorca.com/es/actualidad/articulo/productos-defectuosos-en-la-era-digital-claves-de-la-directiva-2024-2853-antes-de-su-transposicion/
- EUR-Lex, resumen «Responsabilidad por productos defectuosos»: https://eur-lex.europa.eu/ES/legal-content/summary/defective-products-liability.html
- ENISA, hoja informativa de la plataforma única de notificación del CRA: https://www.enisa.europa.eu/sites/default/files/2026-07/ENISA_CRA_SRP_Factsheet_v1.0_0.pdf
- Eversheds Sutherland, «EU Cyber Resilience Act: Single Reporting Platform Goes Live»: https://www.eversheds-sutherland.com/en/spain/insights/cyber-resilience-act-september-2026
- Linux Foundation, «How OSPOs Are Preparing Organizations for the EU Cyber Resilience Act»: https://www.linuxfoundation.org/blog/how-ospos-are-preparing-organizations-for-the-eu-cyber-resilience-act
