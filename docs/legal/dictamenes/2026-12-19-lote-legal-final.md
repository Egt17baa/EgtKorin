<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Dictamen del lote legal final (Plan 5b → V1): 49 textos, documentos legales y los 24 límites declarados

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de un abogado
  colegiado.
- **Fecha de referencia:** 2026-12-19.
- **Modificado el 2026-12-26:** §1 (c), §2 (B-4), §5.2.1 (motivo 4), §6.1, §7.1 y §7.2. El resto es el texto del 2026-12-19.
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
> - Desde el 2026-12-26, §5.1.1 (`files_no_match_apk_note`) y §5.2.1 (`files_honest_limit`): dicen además que EgtKorin no mira lo que un archivo guarda dentro en un formato que no conoce, y el segundo, que tener archivos así no cambia por sí solo el estado del escudo.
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
que no es verdad con el filtro DNS); y (c) documentos que no existen (aviso legal y política de privacidad). La
página de límites que se pedía aquí no se hará: cada límite se dice en la pantalla de la app donde importa (§7.2).

## 2. Lo que debe bloquear la V1

| # | Bloqueo | Por qué | Cierra |
|---|---|---|---|
| B-1 | **Política de privacidad publicada y README «Privacidad» corregido** (§6.2). | La frase «Solo se conecta a internet para descargar sus listas» es falsa con el filtro activado: las consultas DNS no bloqueadas salen, sin cifrar, al DNS de salida (Quad9 por defecto). Es una afirmación inexacta sobre datos personales (nombres de webs visitadas). Ya es puerta (`PLAN3-PRIVACY`, `CRY-013`). | Documento del §6.2 en el repositorio, enlazado desde el README y la app. |
| B-2 | **Aviso del DNS en claro en el primer arranque del filtro** (§5.7, CRY-013). | El usuario debe saberlo **antes** de que pase, no solo en Ajustes. Ya es puerta (`CRY-013`). | Diálogo del §5.7 implementado y probado. |
| B-3 | **Aviso legal publicado** (§6.1, LEG-01). | Lleva la salvedad (f) de Echap (condición de licencia) y la exención de garantía en español con la salvaguarda de los derechos que la ley no permite excluir. La exención de la GPL, en inglés y sin esa salvaguarda, protege poco frente a un usuario en España. | Documento del §6.1, enlazado desde el README y la app. |
| B-4 | **Los límites que pueden dañar a una persona, dichos en la app, en español e inglés, junto al resultado al que afectan.** | Es la condición con la que el titular los aceptó («la V1 sale con ellos escritos»). Para la clase B (una palabra buena sobre algo no vuelto a mirar) el despacho no considera suficiente un documento: debe estar junto al estado que se muestra. | Las cadenas de la app. |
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

**Nota (2026-12-26).** Leído el texto de la Directiva (UE) 2024/2853 que publica el BOE (DOUE-L-2024-81701) y su
corrección de errores (DOUE-L-2026-80661, de 7 de mayo de 2026). El art. 2.2 excluye el software libre desarrollado o
suministrado fuera de una actividad comercial. Con la corrección, el art. 2.1 se aplica a los productos introducidos en
el mercado o puestos en servicio después del 8 de diciembre de 2026. Las conclusiones no cambian.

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
   de la segunda, cada límite se dice en la pantalla de la app donde importa (§7.2).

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
> Lo que EgtKorin no ve, o ve con retraso, lo dice la propia app en cada pantalla. No sustituye a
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
> or sees late, is stated in the app itself, on each screen. It does not replace Android's updates or your own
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

1. **Dónde.** En dos capas, cada una con su función:
   - **`docs/android.md` (técnico, en español):** cada límite con la marca «Límite declarado», su número, la
     respuesta del titular con fecha, el tipo de aceptación y su puerta. Es el registro de lo
     aceptado. Debe estar al cierre del 5b.
   - **En pantalla:** `files_honest_limit` (§5.2.1) y los textos que cada límite ya muestra.
2. **Inglés:** sí, en el aviso legal y en la política. La app tiene inglés y los
   usuarios están en toda la UE. `docs/android.md` puede seguir solo en español.
3. **Qué va en pantalla y no solo en la documentación:**
   - **Clase B (1, 7, 14, 15): sí**, resumida en `files_honest_limit` (§5.2.1). Es la condición del despacho para
     esa excepción.
   - **Clase C (2, 3, 8, 9, 10 y M-2): sí**, por su efecto y con el consejo de reiniciar. Si D1 encuentra un archivo
     atascado, no basta el texto (B-6).
   - **16 (formatos solo por hash):** ya está en `files_honest_limit`.
4. **Terminología:** el límite 20 usa «Protección activa» (y, para lo contrario, «Protección parcial»). Ningún texto
   de la documentación debe usar «Estás protegido».

### 7.2 Textos de los límites

*Resumido el 2026-12-26. Los textos de este apartado eran para una página que no se hará: cada límite se dice en la
pantalla de la app donde importa. El registro de los límites, con la respuesta del titular y su puerta, está en
`docs/android.md`, «Límites declarados del Plan 5b».*

Lo que la persona tiene que saber, por su efecto:
- EgtKorin puede tardar en volver a mirar un archivo que ha cambiado, y mientras tanto se ve el resultado anterior.
- Un archivo de otra app puede verse vacío sin estarlo: hay que reiniciar el móvil antes de borrarlo, subirlo o
  compartirlo.
- Algunos archivos salen «No se pudo analizar» o «Análisis parcial» sin ser peligrosos.
- De algunos formatos y de los archivos muy grandes no se mira lo que llevan dentro.
- «Riesgo» es una estimación, y muchos documentos legítimos tienen lo que esas reglas señalan.

Las condiciones del §2 (B-5 y B-6) no cambian.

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
