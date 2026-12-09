# Textos, avisos y fuentes del antivirus de apps (Plan 5a)

- **Emisor:** abogado digital del proyecto (borrador profesional; no sustituye la firma de un
  abogado colegiado).
- **Fecha de referencia del análisis:** 2026-12-09. Código revisado: `07b9451` (base del plan:
  `b0a3915`).
- **Destinatario:** Egt17baa, titular de EgtKorin (Apache-2.0; GitHub y F-Droid; app gratuita).
- **Antecedentes:**
  - `docs/superpowers/specs/2026-12-08-plan-5a-antivirus-de-apps-design.md`, §4 (solo una
    coincidencia exacta de hash dice «malware», con texto factual), §8 («Textos legales») y §11 bis.
  - `docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md`, condición 10 (interfaz neutra).
  - `docs/legal/fuentes-de-datos.md`, fichas `eset-malware-ioc` y `talos-iocs`.
  - Orden del usuario: «no quiero que me demanden»; ante la duda, se rechaza. Dependencias
    directas solo Apache-2.0 o MIT.
- **Pregunta:** ¿pueden publicarse tal como están los textos visibles, avisos, fuentes y licencias
  que el Plan 5a añadió o cambió, y qué hay que corregir?
- **Alcance y método:** `git diff b0a3915..07b9451`. Índice: tablas de textos de los informes de
  las Tareas 12 y 13. Fuente: `android/app/src/main/res/values-es/strings.xml` y
  `values/strings.xml` (los `apps_*` ocupan las líneas 134 a 254 en ambos), `apps/AppAlerts.kt`,
  `apps/AlertPolicy.kt`, `ui/apps/AppDetailScreen.kt`, `ui/apps/AppTexts.kt`, `NOTICE`,
  `docs/legal/`, `android/gradle/libs.versions.toml` y `android/e2e-target/`. Todo se **ha
  leído**. No se ha ejecutado nada en un dispositivo. Las normas españolas se han leído hoy en
  boe.es (§3). Lo que no se pudo abrir se marca como **no verificado**.

## 1. Conclusión

**Favorable con cambios.** No hay ningún hallazgo **Crítico**. Los textos ya tienen una base
prudente: los motivos describen capacidades y no acusan; el aviso en la pantalla de bloqueo es
genérico; lo heurístico se llama «riesgo»; y la frase de una coincidencia es factual. Antes de
cerrar el plan deben corregirse **tres hallazgos Importantes**:

1. **I1.** «Malware conocido» como título del aviso y como veredicto se lee como una calificación
   propia de EgtKorin sobre una app identificada. Debe decir «coincidencia» (pregunta 1).
2. **I2.** La app solo se identifica por su etiqueta, que es un texto que elige el tercero. Si
   una app falsa usa el nombre de una marca conocida, el aviso parece acusar a esa marca. Hay que
   mostrar también el nombre del paquete (pregunta 4).
3. **I3.** No existe ningún canal publicado para que el desarrollador de una app marcada por error
   pida la rectificación.

Hay además **nueve hallazgos Menores** (§5). Ninguno impide publicar, pero se recomiendan para
cumplir la regla «ante la duda». Los puntos del BOE que quedaron abiertos en la Tarea 4 se han
verificado (pregunta 6, §3). Ambos piden una corrección menor de la cita en el dictamen del
2026-12-08.

## 2. Hechos

1. **Qué es una coincidencia.** La lista `hashes` reúne SHA-256 de archivos enteros tomados de
   ESET `malware-ioc` (BSD-2-Clause, excepción nominativa del usuario) y de Cisco Talos IOCs (CC0).
   Se publica en formato KHS1, que no guarda metadatos: **no se sabe de cuál de las dos fuentes
   viene cada hash** (diseño, §11 bis). Basta que coincida un archivo, el APK base o un *split*,
   para que el veredicto sea `KNOWN_MALWARE`.
2. **Aviso de malware** (`AppAlerts.kt:135-143`):
   - título: `apps_alert_malware_title` («Malware conocido: <etiqueta>»);
   - cuerpo: la frase fija `apps_known_malware_match`;
   - acciones: «Desinstalar» y «Ver detalles».
3. **Aviso de riesgo alto** (`AppAlerts.kt:146-150`, `164-169`): «Riesgo alto: <etiqueta>» y, en el
   cuerpo, los dos primeros motivos.
4. **Pantalla de bloqueo.** La versión pública solo dice «EgtKorin» y «Aviso de EgtKorin sobre una
   app» (`AppAlerts.kt:201-210`).
5. **Etiqueta.** Es el `label` que el autor de la app pone en su manifiesto. `AlertPolicy.label`
   la limpia: quita los caracteres de control, la deja en una línea y la corta en 40 puntos de
   código (`AlertPolicy.kt:63-71`). **Ni el aviso ni la ficha muestran el nombre del paquete**. La
   ficha usa la etiqueta como título (`AppDetailScreen.kt:46`) y en «Acerca de» solo muestra la
   versión y la fecha (`AppDetailScreen.kt:120-133`).
6. **Motivos «declarados».** `*_DECLARED` significa que el manifiesto declara un servicio o un
   receptor protegido por `BIND_ACCESSIBILITY_SERVICE`, `BIND_NOTIFICATION_LISTENER_SERVICE` o
   `BIND_DEVICE_ADMIN` (`InstalledApps.kt:158-160`). El motivo se da cuando esa función está
   apagada **o cuando Android no informa de su estado** (`RiskScorer.kt:42`, `159-168`).
7. **APK de prueba.** El objetivo de las pruebas E2E es un APK fabricado por el proyecto, sin
   código de terceros (`android/e2e-target/`). No hay malware real en el repositorio.
8. **Datos.** Todo el análisis es local; no sale nada del móvil (diseño, §3).

## 3. Normativa y verificación en fuente (pregunta 6)

Leídas hoy, 2026-12-09, en el texto consolidado de boe.es:

| Cita | Fuente | Resultado |
|---|---|---|
| **Art. 37 Ley 17/2001, de Marcas** | `https://www.boe.es/buscar/act.php?id=BOE-A-2001-23093` («Última actualización publicada el 28/07/2022»; redacción del art. 37 según el art. 1.19 del RDL 23/2018, en vigor desde el 14/01/2019) | **Verificado.** El límite que interesa es el **art. 37.1.c)**: el titular no puede prohibir el uso de su marca «a efectos de designar productos o servicios como correspondientes al titular de esa marca o de hacer referencia a los mismos». El **art. 37.2** lo condiciona a que el uso sea «conforme a las prácticas leales en materia industrial o comercial». |
| **Art. 133 TRLPI (RDL 1/1996)** | `https://www.boe.es/buscar/act.php?id=BOE-A-1996-8930` («Última actualización publicada el 30/03/2022»; redacción del art. 133 según el art. 6.3 de la Ley 5/1998, en vigor desde el 01/04/1998) | **Verificado.** El **art. 133.1** protege la inversión sustancial en la «obtención, verificación o presentación» del contenido y permite prohibir la extracción o reutilización de la totalidad o de una parte sustancial. La extracción o reutilización **repetida o sistemática de partes no sustanciales** está en el **art. 133.2**, no en el 133.1. |
| Arts. 12.2, 96.4 y 100.3 TRLPI | mismo texto consolidado | Verificados. Coinciden con el uso que les da el dictamen del 2026-12-08. |
| Arts. 2, 3, 5 y 9 Ley 3/1991, de Competencia Desleal | `https://www.boe.es/buscar/act.php?id=BOE-A-1991-628` («Última actualización publicada el 27/12/2025») | Verificados. Art. 9: no es denigración la manifestación «exacta, verdadera y pertinente». Art. 2: la ley se aplica a actos «en el mercado y con fines concurrenciales». Art. 3.1: se aplica también a «cualesquiera otras personas físicas o jurídicas que participen en el mercado». |
| Art. 7.5 Directiva 96/9/CE; art. 14 Reglamento (UE) 2017/1001 | EUR-Lex | **No verificado.** EUR-Lex devolvió hoy HTTP 202 sin contenido (desafío anti-robots) y no se pudo leer el texto. Se mantienen como estaban, sin repetirlos de memoria. |

**Aplicabilidad de la LCD a un proyecto gratuito.** La aplicabilidad de la LCD a un proyecto
gratuito y sin ánimo de lucro es dudosa (art. 2.1). Aun así, se usa el art. 9 como **criterio de
prudencia**, porque protege lo mismo que una reclamación por vía civil general: exactitud, verdad
y pertinencia. No se ha analizado la vía de la Ley Orgánica 1/1982 (honor), que solo protege de
forma limitada a las personas jurídicas. **Referencia por confirmar** si llegara una reclamación.

**Fuera de alcance.** No se analizan el RGPD (no se trata ningún dato fuera del dispositivo) ni el
Reglamento de IA (la puntuación es una tabla fija de reglas escritas por el proyecto, `RiskScorer.kt:98`
y siguientes). No se verificaron hoy las directrices de la Comisión sobre la definición de
«sistema de IA».

## 4. Respuestas a las preguntas del director

**P1. ¿«Malware conocido: <app>» se lee como una acusación?** Sí, en parte. Detrás de los dos
puntos va un nombre, y la frase atribuye esa calificación a la app nombrada como un juicio propio
de EgtKorin. El cuerpo ya es factual, pero el título es lo que se lee primero, y a veces lo único
que se lee. Si la lista se equivoca (la ficha `talos-iocs` prevé `data/hashes-allow.txt`
precisamente porque los IOC pueden incluir binarios legítimos), EgtKorin habrá **afirmado** algo
inexacto en lugar de **informar** de una coincidencia. Hay que cambiarlo (hallazgo I1):
«Coincidencia con malware conocido: <app>».

**P2. ¿«Riesgo alto: <app>» necesita un calificativo?** En el título, no. Es una valoración, no
una afirmación de hecho. El cuerpo siempre da los motivos (o, si faltan, el mismo nivel), y cada
motivo describe una capacidad verificable. Un calificativo alargaría un título que el sistema
recorta. Sí se recomienda una nota fija en la ficha que diga que el nivel es una estimación y no
indica mal uso (M3).

**P3. «Atención: hay apps con malware conocido» frente a «…que coinciden con la lista de malware
conocido».** El texto del escudo no nombra ninguna app, así que ningún tercero se puede reconocer
en él y el riesgo jurídico es mínimo. Aun así, se recomienda la segunda forma por coherencia con
P1. La línea de detalle (`apps_shield_threat_detail`) ya dice «coinciden» (M1).

**P4. La etiqueta que se muestra junto a nuestro veredicto la ha elegido el tercero.** Tiene dos
consecuencias:
- **Suplantación.** Una app falsa puede llamarse como una marca conocida, por ejemplo la de un
  banco. El aviso diría «Malware conocido: <marca>» y no mostraría nada más para distinguirla. Un
  lector entendería que se señala a la app auténtica. El titular de la marca podría alegar
  denigración o daño a su crédito, aunque la frase sea cierta respecto del archivo analizado. Este
  es el motivo de **I2**: mostrar el nombre del paquete en el aviso y en la ficha. Con I1 se
  refuerza aún más.
- **Reproducir el nombre.** Mostrar la etiqueta para identificar la app es un uso referencial
  (art. 37.1.c LM, verificado). No es uso de la marca para los propios productos. EgtKorin no hace
  suyo un texto ajeno: la limpieza de `AlertPolicy.label` ya evita que se inyecten varias líneas o
  textos largos. No hay más consecuencias.

**P5. La línea de rastreadores, su nota, `apps_trusted_note`, el «Pide…» y los textos en inglés de
la Tarea 8.**
- `apps_tracker_line` («SDK de %1$s (%2$s)» / «%1$s SDK (%2$s)», l. 237) **cumple** la condición 10:
  es la forma «incluye el SDK de *X* (categoría)», sin calificar ni a la app ni al fabricante.
  `apps_trackers_note` (l. 238) **cumple** el §4.4.4 del dictamen del 2026-12-08: dice que no
  indica qué datos se envían ni si se envía alguno, y que no cambia el riesgo. Si falta la firma,
  se muestra el `id` propio (`AppTexts.kt:106`), sin categoría, lo que es neutro. **Sin hallazgo.**
- `apps_trusted_note` (l. 235): promete «se te avisará igualmente», y el aviso depende de que las
  notificaciones estén permitidas (F4). Ver M6.
- «Pide…» (l. 151-153): ver M4. «Pide» no es exacto (la app no pide nada; su manifiesto declara
  un componente), y «sin tenerla activa ahora» se afirma también cuando el estado es desconocido.
- Los textos en inglés de la Tarea 8 traducen fielmente los españoles. Tienen los mismos dos
  matices (M4 y M5) y ningún problema propio.

**P6. Puntos del BOE.** Verificados en boe.es hoy (§3). Hay que corregir la cita del dictamen del
2026-12-08 (M7): art. 37 LM → **art. 37.1.c) y 37.2 LM**, con la literalidad «designar… o hacer
referencia»; art. 133.1 TRLPI (l. 99) → **art. 133.2 TRLPI**. Las citas UE quedan **no
verificadas**, porque EUR-Lex no se pudo leer.

## 5. Hallazgos

Las líneas de `strings.xml` coinciden en `values-es/` y en `values/`. «Leído» significa que se
estableció leyendo el código o los textos. «Verificado» significa que se contrastó con una fuente
externa citada.

### Importantes

**I1. «Malware conocido» como título y como veredicto.**
- **Dónde:**
  - `strings.xml:160` (`apps_alert_malware_title`), `:202` (`apps_verdict_known_malware`, encabezado
    de la ficha y etiqueta de la lista, `AppDetailScreen.kt:86`, `AppTexts.kt:113`) y `:182`
    (`apps_count_known_malware`);
  - descripción de los textos en `docs/android.md`.
- **Qué podría reclamar un tercero:** el desarrollador de una app cuyo archivo esté en la lista por
  error, o el titular de una marca suplantada (I2), podría decir que EgtKorin afirma por su cuenta
  que su app «es malware». Esa afirmación sería inexacta, porque lo único cierto es que un hash
  coincide. Es el supuesto del art. 9 LCD (verificado) y de una acción de daños. A eso se suma el
  botón «Desinstalar» en el mismo aviso. Probabilidad baja; impacto medio (pérdida de usuarios
  del tercero).
- **Cómo se estableció:** leído (textos y `AppAlerts.kt:141`), contrastado con el art. 9 LCD en
  boe.es.
- **Texto recomendado:**

| Nombre | es | en |
|---|---|---|
| `apps_alert_malware_title` | Coincidencia con malware conocido: %1$s | Known-malware match: %1$s |
| `apps_verdict_known_malware` | Coincide con malware conocido | Matches known malware |
| `apps_count_known_malware` | Coincidencias con malware conocido: %1$d | Known-malware matches: %1$d |

  Afecta a `AppStringsTest` (lista de textos que pueden decir «malware») y a la descripción de
  `docs/android.md`. Lo decide el director (§3 de director-decisions-8).

**I2. La app solo se identifica por su etiqueta, que elige el tercero.**
- **Dónde:** `AppAlerts.kt:135-143` (título y cuerpo del aviso); `AppDetailScreen.kt:46` (título
  de la ficha) y `:120-133` (`AboutCard`, sin paquete).
- **Qué podría reclamar un tercero:** el titular de una marca cuya etiqueta usa una app falsa vería
  su nombre comercial junto a «malware conocido» o «riesgo alto», sin nada que distinga la app
  falsa de la auténtica. Podría reclamar por denigración o daño a su crédito, y alegar que el uso
  de su marca no es «conforme a las prácticas leales» (art. 37.2 LM, verificado). Probabilidad
  baja; impacto medio.
- **Cómo se estableció:** leído.
- **Recomendación:** mostrar el nombre del paquete, que es un dato técnico e identifica la app que
  se ha analizado de verdad. No añade ningún permiso, dependencia ni función JNI; es un texto nuevo
  y una línea más en el cuerpo y en la ficha.

| Nombre (nuevo) | es | en |
|---|---|---|
| `apps_detail_package` | Paquete: %1$s | Package: %1$s |

  Esta línea va en `AboutCard` y como segunda línea del cuerpo del aviso de malware, después de
  `apps_known_malware_match`. El nombre del paquete solo puede contener `[A-Za-z0-9_.]`, así que
  no necesita limpieza. En el aviso de riesgo alto es opcional: el cuerpo ya lleva dos motivos.

**I3. Ningún canal de rectificación para una app marcada por error.**
- **Dónde:**
  - `docs/legal/fuentes-de-datos.md:426-432`: el canal de reclamación cubre solo «Dominio
    bloqueado por error» y deja la plantilla pendiente;
  - no existe `.github/ISSUE_TEMPLATE/`;
  - `README.md` y `SECURITY.md` no mencionan cómo pedir la rectificación de una coincidencia;
  - el mecanismo técnico sí existe (`data/hashes-allow.txt`, `docs/formats.md:229`).
- **Qué podría reclamar un tercero:** un desarrollador afectado no tendría forma de pedir la
  corrección. Ante un requerimiento, el proyecto no podría demostrar que ofrecía un cauce rápido, y
  ese cauce es la mitigación principal frente a una reclamación por denigración. El dictamen del
  2026-12-08 ya lo exigió para los rastreadores (condición 9).
- **Cómo se estableció:** leído (búsqueda en `docs/`, `README.md`, `SECURITY.md` y `.github/`).
- **Texto recomendado** (sección nueva de `docs/legal/fuentes-de-datos.md` §4 y enlace en
  `README.md`; no es un texto de la app):

  > **App marcada por error.** Si desarrollas una app que EgtKorin muestra como coincidencia con
  > malware conocido y crees que es un error, abre un *issue* en el repositorio con el nombre del
  > paquete, la versión y el SHA-256 que muestra la ficha. Si se confirma que el archivo es
  > legítimo, su hash se añade a `data/hashes-allow.txt` y deja de coincidir desde la siguiente
  > publicación de las listas. Además, te indicaremos qué fuente lo incluye (ESET `malware-ioc` o
  > Cisco Talos IOCs) para que puedas pedir allí la corrección.

### Menores

**M1. Escudo** (`strings.xml:190`, `apps_shield_threat`). Lo que podría reclamarse es mínimo,
porque no nombra ninguna app. Se cambia por coherencia con I1. Leído.
- es: «Atención: hay apps que coinciden con la lista de malware conocido»
- en: «Attention: some apps match the known-malware list»

**M2. Atribución conjunta de las fuentes** (`strings.xml:161`, `apps_known_malware_match`;
`docs/legal/fuentes-de-datos.md:787`).
- **Qué podría reclamarse:** «(fuentes: ESET y Cisco Talos)» puede leerse como que **las dos**
  catalogaron ese archivo, cuando KHS1 no sabe de cuál viene (§2.1). ESET o Cisco podrían
  objetar que se les atribuye una clasificación concreta que no hicieron. Además, la condición
  (b) de la ficha `talos-iocs` exige el mensaje «figura en Cisco Talos IOCs», que hoy no se
  puede cumplir. Leído.
- **Cambios recomendados:**
  - es: «Uno de sus archivos coincide con una muestra de la lista de malware conocido (fuentes de
    la lista: ESET y Cisco Talos)»;
  - en: «One of its files matches a sample in the known-malware list (list sources: ESET and
    Cisco Talos)»;
  - actualizar la condición (b) de la ficha para que diga que la frase de la app nombra las
    fuentes de la lista, no la de cada hash, porque KHS1 no guarda la procedencia.
- **Marcas:** nombrar a ESET y a Cisco Talos como fuentes es un uso referencial (art. 37.1.c LM,
  verificado). Sin logotipos, y con la cláusula de no aval que ya figura en `NOTICE`.

**M3. Nivel de riesgo sin explicación.** En `strings.xml:134-136` (`apps_risk_*`) y en la ficha
falta una frase que diga qué es el nivel. Lo que podría reclamarse: el desarrollador de una app
legítima con «Riesgo alto» puede alegar que se insinúa un mal uso. Y un usuario puede tomar
«Riesgo bajo» como una garantía. Leído. Texto nuevo para el `VerdictCard` cuando el veredicto es
un nivel:
- es: «El nivel de riesgo es una estimación de EgtKorin según los permisos, el estado y el origen
  de la app. No indica que la app haga un mal uso de ellos.»
- en: «The risk level is EgtKorin's estimate from the app's permissions, settings and origin. It
  does not mean that the app misuses them.»

**M4. «Pide…»** (`strings.xml:151-153`).
- **Qué podría reclamarse:** «pide» atribuye a la app una conducta que no consta. Además, «sin
  tenerla activa ahora» se afirma también cuando Android no informa del estado (§2.6), y entonces
  la frase puede ser falsa. Leído.
- **Textos recomendados:**

| Nombre | es | en |
|---|---|---|
| `apps_reason_accessibility_declared` | Incluye un servicio de accesibilidad (leer la pantalla y pulsar por ti); EgtKorin no lo ve activo ahora | Includes an accessibility service (reading the screen and tapping for you); EgtKorin does not see it switched on now |
| `apps_reason_device_admin_declared` | Puede hacerse administradora del dispositivo; EgtKorin no la ve activa ahora | Can be made a device admin app; EgtKorin does not see it active now |
| `apps_reason_notification_access_declared` | Incluye un acceso a tus notificaciones; EgtKorin no lo ve activo ahora | Includes access to your notifications; EgtKorin does not see it switched on now |

**M5. Capacidad absoluta del administrador del dispositivo** (`strings.xml:138`). Lo que podría
reclamarse: «puede bloquear o borrar el móvil» no es cierto para todos los administradores, porque
depende de las políticas que declara cada app. Leído (no se ha contrastado con la documentación de
Android en esta tarea).
- es: «Es administradora del dispositivo: según lo que declare, puede bloquear el móvil o borrar
  sus datos, y hay que retirarla antes de desinstalarla»
- en: «Is a device admin app: depending on what it declares, it can lock the phone or erase its
  data, and its admin rights must be removed before it can be uninstalled»

**M6. `apps_trusted_note`** (`strings.xml:235`).
- **Qué podría reclamarse:** el usuario (no un tercero) podría alegar que se le prometió un aviso
  que no llegó: sin permiso de notificaciones no se avisa (F4) y, con el módulo apagado, no se
  analiza. Leído.
- **Textos recomendados:**
  - es: «Confías en esta app: no recibirás avisos de riesgo sobre ella. Si coincide con malware
    conocido, EgtKorin lo seguirá indicando.»
  - en: «You trust this app: you will get no risk alerts about it. If it matches known malware,
    EgtKorin will still show it.»

**M7. Citas del dictamen del 2026-12-08** (`docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md:56-57`,
`:99`, `:124`). Verificado en boe.es (§3).
- **Cambios:**
  - «art. 37 LM» → «art. 37.1.c) y 37.2 LM»;
  - la paráfrasis «designar o mencionar» → «designar… o hacer referencia a los mismos»;
  - «art. 133.1 TRLPI» (extracción repetida de partes no sustanciales) → «art. 133.2 TRLPI»;
  - las citas UE, «no verificadas hoy».
- **Alcance:** no cambia la conclusión de aquel dictamen. Se puede corregir como fe de erratas
  datada, sin reescribir el análisis.

**M8. Licencia de ktlint mal indicada** (`android/gradle/libs.versions.toml:17`).
- **Qué dice y qué es:** el comentario dice «Apache-2.0 (Pinterest ktlint engine)». La licencia
  de ktlint es **MIT** («Copyright 2019-2026 Pinterest, Inc.»). Verificado en
  `https://raw.githubusercontent.com/pinterest/ktlint/master/LICENSE` (2026-12-09).
- **Riesgo:** ninguno. Es una herramienta de compilación que no entra en el APK, y la MIT está
  permitida. Es solo una inexactitud documental. Corregir el comentario.
- **Otras licencias:** las demás novedades de licencia del plan están bien declaradas. Son
  `hybrid-array` y `const-oid` en `NOTICE` (MIT OR Apache-2.0, transitivas), `sha2` 0.11 y el
  cambio de *features* de `rustix`. La auditoría de dependencias (17a-3) las revisa en detalle.

**M9. «Fuera de una tienda conocida»** (`strings.xml:144`). Lo que podría reclamarse: el operador
de una tienda que no esté en la lista podría entender que se le tacha de desconocida o poco fiable.
Leído. Riesgo muy bajo.
- es: «Se instaló fuera de las tiendas que EgtKorin reconoce»
- en: «Was installed outside the stores EgtKorin recognises»

### Revisado sin hallazgo

- **Motivos activos** (`:137`, `:139-150`): describen capacidades sin acusar. «Puede» funciona como
  verbo modal.
- **Estados, errores y fallos** (`apps_state_*`, `apps_failure_*`): no presentan como limpia
  ninguna app sin analizar.
- **Root:** `apps_root_*` dice «parece», y no hay ningún texto que diga «no está rooteado».
- **Desinstalación:** `apps_uninstall_note` («EgtKorin no desinstala nada por su cuenta») y las
  acciones de la ficha.
- **Pantalla de bloqueo:** la versión pública es genérica (§2.4).
- **Textos en inglés** del resto del plan.
- **APK de E2E:** propio y sin prefijos de terceros (§2.7).
- **Rastreadores:** la ficha `trackers-json` de `fuentes-de-datos.md` y `data/trackers.json`, ya
  dictaminados el 2026-12-08.
- **Rastreadores sin efecto en el riesgo** (condición 10): se cumple.

## 6. Riesgos residuales

| Riesgo | Probabilidad | Impacto | Mitigación |
|---|---|---|---|
| Hash legítimo en ESET o Talos, mostrado como coincidencia con «Desinstalar» | baja | medio | I1, I3 y `data/hashes-allow.txt` |
| App falsa con el nombre de una marca | baja | medio | I2 y I1 |
| Queja de un desarrollador por «Riesgo alto» | baja | bajo | Motivos exactos, M3, «Confío en esta app» |
| Atribución a ESET o Cisco de una clasificación concreta | muy baja | bajo | M2 y cláusula de no aval en `NOTICE` |
| Citas UE sin releer hoy | — | bajo | Releer en EUR-Lex antes de usar este dictamen fuera del proyecto |

## 7. Límites

Este dictamen es una opinión profesional para el proyecto, con los límites que indica. No sustituye
el asesoramiento firmado por un abogado colegiado. No se ha comprobado nada en un dispositivo ni en
un emulador: el aspecto real de los avisos (longitud del título, recortes) queda para las pruebas
manuales de `docs/android.md`. Las citas de normas de la UE no se han podido releer hoy (§3).

## Anexo — textos definitivos (2026-12-09)

- **Código revisado:** `244f97b` (HEAD de `claude/android-antimalware-app-mzchz4`). Los archivos se han
  leído con `git show 244f97b:<ruta>`. No se ha ejecutado nada en un dispositivo ni se ha consultado
  ninguna fuente externa: este anexo no la necesita, porque las citas del BOE ya se verificaron en el §3.
- **Alcance:**
  1. los textos definitivos de `values-es/strings.xml` y `values/strings.xml` frente a I1, I2 y
     M1 a M6;
  2. el texto del director que sustituye a M9 (`director-decisions-8.md`, «17c-C — Texts», C1);
  3. la línea del paquete;
  4. una declaración para los usuarios sobre el residuo de la regla del instalador (§1 del «17b
     ruling»);
  5. el canal de rectificación y la fe de erratas (`1b91f83`), y `docs/legal/fuentes-de-datos.md`.

### A.1 Conclusión

**Favorable.** Los textos de la app coinciden letra por letra con los recomendados, en los dos
idiomas. El texto del director para M9 es mejor que el que propuse, porque el mío habría dicho
algo falso con la regla nueva del instalador. La línea del paquete está donde se pidió y no pasa
por el limpiador de etiquetas. El canal de rectificación y la fe de erratas están bien.

No hay ningún hallazgo Crítico ni Importante. Hay **dos Menores** en `fuentes-de-datos.md` (A.6), que
no afectan a la app, y una **observación** sin gravedad sobre la redacción interna del director
(A.5).

### A.2 Textos definitivos frente al dictamen

En los dos archivos, cada texto está en la misma línea.

| Hallazgo | Nombre (línea) | es (definitivo) | en (definitivo) | Resultado |
|---|---|---|---|---|
| I1 | `apps_alert_malware_title` (160) | Coincidencia con malware conocido: %1$s | Known-malware match: %1$s | Conforme |
| I1 | `apps_count_known_malware` (182) | Coincidencias con malware conocido: %1$d | Known-malware matches: %1$d | Conforme |
| I1 | `apps_verdict_known_malware` (202) | Coincide con malware conocido | Matches known malware | Conforme |
| M1 | `apps_shield_threat` (190) | Atención: hay apps que coinciden con la lista de malware conocido | Attention: some apps match the known-malware list | Conforme |
| M2 | `apps_known_malware_match` (161) | Uno de sus archivos coincide con una muestra de la lista de malware conocido (fuentes de la lista: ESET y Cisco Talos) | One of its files matches a sample in the known-malware list (list sources: ESET and Cisco Talos) | Conforme |
| M3 | `apps_detail_risk_note` (230, nuevo) | El nivel de riesgo es una estimación de EgtKorin según los permisos, el estado y el origen de la app. No indica que la app haga un mal uso de ellos. | The risk level is EgtKorin's estimate from the app's permissions, settings and origin. It does not mean that the app misuses them. | Conforme |
| M4 | `apps_reason_accessibility_declared` (151) | Incluye un servicio de accesibilidad (leer la pantalla y pulsar por ti); EgtKorin no lo ve activo ahora | Includes an accessibility service (reading the screen and tapping for you); EgtKorin does not see it switched on now | Conforme |
| M4 | `apps_reason_device_admin_declared` (152) | Puede hacerse administradora del dispositivo; EgtKorin no la ve activa ahora | Can be made a device admin app; EgtKorin does not see it active now | Conforme |
| M4 | `apps_reason_notification_access_declared` (153) | Incluye un acceso a tus notificaciones; EgtKorin no lo ve activo ahora | Includes access to your notifications; EgtKorin does not see it switched on now | Conforme |
| M5 | `apps_reason_device_admin_active` (138) | Es administradora del dispositivo: según lo que declare, puede bloquear el móvil o borrar sus datos, y hay que retirarla antes de desinstalarla | Is a device admin app: depending on what it declares, it can lock the phone or erase its data, and its admin rights must be removed before it can be uninstalled | Conforme |
| M6 | `apps_trusted_note` (237) | Confías en esta app: no recibirás avisos de riesgo sobre ella. Si coincide con malware conocido, EgtKorin lo seguirá indicando. | You trust this app: you will get no risk alerts about it. If it matches known malware, EgtKorin will still show it. | Conforme |

**Uso del texto M3.** La nota solo aparece cuando el veredicto es un nivel
(`AppDetailScreen.kt:107-110`: `gravity(...) in LEVELS`). No aparece con una coincidencia ni con
«no se pudo analizar», que es lo que se pidió.

**Resto del archivo.** Fuera de los nombres permitidos, ningún `apps_*` usa la palabra «malware»
como calificación. Las demás apariciones de «malware» en `strings.xml` (l. 13, 53, 80 y 91) son del
filtro DNS (Plan 4) y quedan fuera de este alcance.

Todo lo anterior se ha comprobado leyendo los archivos.

### A.3 El texto que sustituye a M9

- **Texto:** `apps_reason_unknown_source` (l. 144):
  - es: «EgtKorin no ha podido comprobar que la instalara una tienda que reconoce»;
  - en: «EgtKorin could not confirm that a store it recognises installed it».
- **Valoración: conforme, y mejor que mi texto.** Con la regla del instalador de 17c-B, una app que
  F-Droid instaló de verdad puede salir como «origen desconocido» (por ejemplo, en API 26–29 o con
  un cliente sin certificado fijado). Mi texto, «Se instaló fuera de las tiendas que EgtKorin
  reconoce», habría afirmado un hecho falso sobre esa app. El del director solo dice lo que
  EgtKorin no ha podido comprobar, y eso es cierto en todos los casos. No califica ni a la app, ni
  a su desarrollador, ni a ninguna tienda.
- **Cómo se estableció:** leído (`strings.xml:144`, y la regla de `director-decisions-8.md`, «17b
  ruling», §1).

### A.4 La línea del paquete

- **Texto:** `apps_detail_package` (l. 232): «Paquete: %1$s» / «Package: %1$s». Es el texto que
  recomendé en I2.
- **En el aviso:** `AppAlerts.kt:142` y `:167-171` (`malwareBody`). Es la segunda línea del cuerpo
  del aviso de coincidencia, justo después de `apps_known_malware_match`. Así se pidió.
- **En la ficha:** `AppDetailScreen.kt:137-138`. Es una línea de `AboutCard` con `row.packageName`,
  que llega «as the system gives it» y no pasa por `AlertPolicy.label`. Es lo correcto: el
  identificador debe ser el del sistema, no un texto recortado.
- **Valoración: conforme.** Con esto I2 queda resuelto en lo que pidió el dictamen. Las etiquetas
  con caracteres de relleno invisibles o con letras parecidas pasan al Plan 5b (decisión del
  director). Eso es seguridad y no cambia la valoración jurídica: el nombre del paquete ya
  distingue la app analizada de la auténtica.
- **Pendiente:** queda para la lista manual el aspecto en un dispositivo, es decir, el título más
  largo y la línea visible al desplegar el aviso. **No comprobado aquí.**
- **Cómo se estableció:** leído.

### A.5 Declaración para los usuarios: límites del origen de las apps

Este texto puede ir en `README.md` o en una página de ayuda enlazada desde él. Recoge el coste
aceptado en el §1 del «17b ruling» y la descripción de `docs/android.md:1316-1331` sin prometer
más de lo que se hace:

> **Origen de las apps: qué comprueba EgtKorin y qué no.** Cuando puede, EgtKorin comprueba qué
> tienda instaló cada app. Esa comprobación tiene límites:
>
> - **En Android 8, 9 y 10**, el sistema no guarda quién pidió de verdad la instalación. Por eso,
>   una app instalada por otra app a la que ya diste permiso para instalar apps puede figurar como
>   instalada por Google Play si Google Play está en el móvil. En esas versiones, el origen que
>   muestra EgtKorin no es una garantía.
> - **Algunas apps legítimas aparecen con el motivo «EgtKorin no ha podido comprobar que la
>   instalara una tienda que reconoce».** Les pasa a las apps instaladas desde F-Droid en Android
>   8 a 10, desde los clientes de F-Droid cuyo certificado EgtKorin no comprueba (como Neo Store,
>   Droid-ify o F-Droid Basic), desde Amazon fuera de los dispositivos Fire, desde Google Play en
>   un sistema donde Play no viene de fábrica, y desde una tienda que instale a través del diálogo
>   de instalación del sistema. Ese motivo **no significa** que la app sea peligrosa ni que la
>   tienda no sea de fiar. Solo significa que EgtKorin no ha podido confirmarlo.
> - **El origen, por sí solo, no cambia el nivel de riesgo.** Solo cuenta junto con otras
>   señales, como la accesibilidad activa. La coincidencia con malware conocido **no depende** del
>   origen.

**Observación, sin gravedad.** El §1 del «17b ruling» dice «Android 8 and 9 (API 26–29)», pero
API 26–29 corresponde a Android 8, 8.1, 9 y 10. `docs/android.md:1320` dice «Android 8 a 10», que es
lo correcto, y la declaración de arriba sigue ese documento. El texto del director es interno y
no se publica, así que no hace falta corregirlo para esto. Se señala para que nadie copie la cifra
equivocada.

La declaración no hace ninguna promesa nueva. Afirma solo lo que dicen la regla y
`docs/android.md`. La frase «Ese motivo no significa…» protege frente a la queja de una tienda o
de un desarrollador.

### A.6 Documentos legales cambiados después del dictamen

**Canal de rectificación** (`docs/legal/fuentes-de-datos.md:461-473`; `README.md:8-9`): **conforme.**
- Reproduce literalmente el texto de I3, indica el repositorio de *issues* y el mecanismo técnico
  (`data/hashes-allow.txt`), y el `README.md` enlaza el apartado.
- Lo que pide al reclamante (paquete, versión y SHA-256) aparece ahora en la ficha: el paquete
  (A.4), la versión y el SHA-256 de cada archivo que coincide (`apps_detail_known_file`).
- **No comprobado:** que el ancla `#4-riesgos-residuales-y-gestión-de-reclamaciones` resuelva en
  GitHub. El encabezado de la l. 419 la genera, pero no se ha abierto en el navegador.

**Fe de erratas** (`docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md`, sección «Fe de
erratas (2026-12-09)»): **conforme.**
- Está fechada, dice quién la motiva y cita la literalidad del art. 37.1.c) y 37.2 LM y del art.
  133.2 TRLPI tal como se verificó en el BOE (§3).
- Mantiene «no verificadas» las citas de la UE y no reescribe el análisis.

**Registro de ESET** (`fuentes-de-datos.md:590-592`): **conforme** en lo que cambió. Ya habla de
«coincidencia» y de las «fuentes de la lista». Lo mismo vale para la condición (b) de `talos-iocs`
(l. 802-804).

**Menor A-M1. La introducción de la §6 aún dice «malware»** (`fuentes-de-datos.md:527-528`).
- **Qué dice hoy:** «solo una coincidencia exacta con una base de malware se presenta como
  «malware»».
- **Por qué cambiarlo:** ya no describe lo que hace la app (I1), y contradice el registro de ESET de
  la misma sección. Ningún tercero podría basar una reclamación en él, porque es un documento
  interno de criterio. Pero un documento legal del proyecto no debe describir la conducta que el
  dictamen retiró.
- **Debe cambiarse.** Texto recomendado:
  > Criterios adicionales, por el §4 del diseño (solo una coincidencia exacta de SHA-256 con una
  > lista de malware conocido se muestra, y como «coincidencia con malware conocido», nunca como
  > una afirmación de que la app es malware): …
- **Cómo se estableció:** leído.

**Menor A-M2. El registro de ESET describe una mitigación que la app no tiene**
(`fuentes-de-datos.md:592-593`).
- **Qué dice hoy:** la mitigación (b) dice «el usuario puede marcar el fichero o la app como
  permitidos».
- **Qué hace la app:** con una coincidencia no se ofrece «Confío en esta app» (`canTrust` exige
  `rated`, `AppDetailViewModel.kt:97`), y una confianza ya guardada se ignora
  (`docs/android.md:1269-1270`, y el diseño, §11 bis: «Malware conocido nunca respeta la
  confianza»). En el Plan 5a tampoco existe ningún permiso por archivo.
- **Por qué cambiarlo:** si llegara una reclamación, el proyecto alegaría una mitigación que no
  existe. Eso debilita la defensa de diligencia.
- **Texto recomendado para (b):**
  > (b) el desarrollador afectado puede pedir la rectificación por el cauce del §4.7 («App marcada
  > por error»); confirmado el error, el hash se añade a `data/hashes-allow.txt`;
- **Cómo se estableció:** leído (código y documentos en `244f97b`).

### A.7 Límites

Este anexo completa el dictamen y tiene sus mismos límites. Es una opinión profesional para el
proyecto y no sustituye el asesoramiento firmado por un abogado colegiado. No se ha comprobado
nada en un dispositivo.
