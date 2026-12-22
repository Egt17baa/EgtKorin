<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Plan 5c — Comprobador de enlaces, mensajes y QR, y ampliación de fuentes · Plan de implementación

> **Para agentes:** SUB-SKILL OBLIGATORIA: `superpowers:subagent-driven-development` (elegida por el usuario como
> método permanente, con director). Pasos con casillas (`- [ ]`).

**Objetivo:** que cualquiera pueda pegar, escribir, compartir o seleccionar un enlace o un mensaje, o elegir la imagen
de un QR o escanearlo con la cámara, y EgtKorin le diga dentro del móvil, sin red y sin abrir nunca el enlace, si coincide con una lista de
phishing o de malware («Peligro»), si tiene señales de engaño («Precaución») o si no hay coincidencias, con el dominio
real resaltado, el límite honesto siempre a la vista y una copia del enlace sin rastreadores; y ampliar el canal de
listas con las fuentes aprobadas (licencia por lista, oferta de fuente, lectores nuevos y vigilante de licencias).

**Arquitectura:** todo lo que lee datos hostiles vive en un módulo nuevo `korin_core::check` (URL, IDNA, Public
Suffix List, confusables, extracción, analizadores, agregador, limpieza y contenido del QR), con límites, plazo y un
objetivo de fuzz por analizador. Cada comprobación abre un contexto nativo con las listas instaladas en ese momento,
comprueba y lo cierra (nada viejo se reutiliza). La imagen del QR se decodifica en el proceso aislado `:analyzer` del
5b (códecs del sistema + ZXing), que devuelve solo el texto leído, no fiable. **Enmienda 71:** el QR de la cámara se
lee en un proceso propio, `:scan` (ordinario, con el permiso de cámara y **solo** la actividad de captura de
`zxing-android-embedded`), que devuelve un solo texto por el resultado de la actividad a través de la puerta
`LiveQrScan`; ni `:analyzer` ni el proceso principal tocan la cámara (Tarea 21b). Kotlin mueve bytes, aplica la edad de
las listas y pinta; nada se guarda. Las listas de «Precaución» llegan por el canal firmado como tres tipos nuevos
(`shorteners`, `hosting`, `psl`) que el filtro DNS nunca carga.

**Tecnología:** Rust 1.100.1 (`korin-core`, `korin-jni`, `korin-cli`, `core/fuzz`), Kotlin 2.5 + Compose, AGP 9.5.3
(AIDL), GitHub Actions, Python 3.12 (biblioteca estándar). **Tres dependencias nuevas:** el crate `idna` y
`com.google.zxing:core`, aprobadas por el usuario el 2026-12-09, y `com.journeyapps:zxing-android-embedded` **4.3.0**,
aprobada por decisión del titular del 2026-12-20 (enmienda 71, Tarea 21b). Ninguna otra.

**Spec:** `docs/superpowers/specs/2026-12-09-plan-5c-comprobador-de-phishing-design.md` (la autoridad; §13.4, el
sanitizador, la aprobó el titular el 2026-12-18; §13.5, el QR con la cámara, el 2026-12-20), que concreta la spec v1
(§5, §8.3). Fuentes: los dictámenes del 2026-12-10 (ShadowWhisperer UrlShortener, Dynamic y Free; ET; Wikidata) y del
2026-12-11 (las trece, con su decisión del titular del 2026-12-11), no publicados (`docs/legal/fuentes-de-datos.md`
§10.7); sus condiciones están en ese documento (§4.1, §4.2, §4.8, §10.1 y §11). Reglas de datos:
`docs/legal/fuentes-de-datos.md`. Invariante y lista
adversarial: `.superpowers/director/arquitectura.md`. Deuda con casa en el 5c:
`docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md` (5C-01, 5C-02, CORE-P06, CORE-P08, CORE-P09, CORE-P28;
CORE-P05 ya está cerrada). Riesgos: `.superpowers/director/registro-de-riesgos.md` (R-20 a R-24, R-127 a R-137). Nueva
C0.2 y veredicto de ScamSniffer, NetAPI y AdGuard: dictamen del abogado del 2026-12-20. Lista de popularidad (CrUX),
reglas 1 a 7, canal de avisos y apps de monitorización: segundo dictamen del 2026-12-20. **Enmienda 69 (§76): esos dos
dictámenes y el de Tranco no se suben nunca**; su parte pública está en `docs/legal/fuentes-de-datos.md` §10 (Tarea 1)
y el texto entero solo en `.superpowers/director/` (ignorado por git). La tercera ronda se retiró del árbol el
2026-12-22 y tampoco se publica (§10.7 del mismo documento). Quien ejecute una tarea lee también la sección de la spec y
del dictamen que cita.

**Enmienda del 2026-12-20 (vinculante):** dictamen del director `decisions-7.md` §63 sobre este plan (1f375ae) y la
respuesta del titular **O2** «Sí, retenerla» (una fuente cuya licencia no se puede comprobar durante 14 días seguidos
se retiene hasta revisarla, con el suelo por tipo del §63.3).

**Enmienda 64 (2026-12-20, vinculante):** dictamen del director `decisions-7.md` §64 sobre la enmienda c948d3d, el
dictamen del abogado sobre C0.2 y cuatro órdenes del titular que **sustituyen a la respuesta O1** («Dejarlas fuera de la
V1»), literales:
- «Sí, pídeselo al abogado solo para ScamSniffer, para netapi y Adguard, siempre y cuando sean compatibles con Gplv3
  only y no vayan a demandarme o cosas así»;
- «que el director haga un análisis minucioso, para los webs populares y no tan populares pero que sean legítimas se
  queden fuera, solo las scams, ads maliciosas, phishing, etc entren para que EgtKorin lo analice y salte una alarma»;
- «Vamos a intentar que no haya falso positivo, lo más veraz posible»;
- «NetAPI fuera definitivamente».

Resultado: ScamSniffer **fuera** de la V1; AdGuard **dentro** (las ocho secciones, solo `ads`/`trackers`, §5.3 del
dictamen); NetAPI **fuera para siempre**, como fuente de amenazas y como lista de popularidad (su Top 1M); y un **control de
falsos positivos** en el canal (Tareas FP-1 a FP-6, §64.6): **la precisión va antes que la cobertura** en toda lista
de peligro. Las Notas al director dicen dónde quedó cada punto.

**Enmienda 65 (2026-12-20, vinculante):** dictámenes del director `decisions-7.md` §65 (segundo dictamen del abogado,
apps de monitorización, canal de avisos totalmente automático, lectura de la enmienda 64) y §66 (medición FP-0,
retirada de la lista `malware` publicada, fallo fuente por fuente, prevención). Decisiones del titular del 2026-12-20,
literales:
- «NetAPI fuera definitivamente»;
- «Nada de IA entonces»;
- «Ya tenemos en la V3 lo de la IA»;
- «Retira ya la lista de malware publicada»;
- «También quiero que no vuelva a pasar esto».

Resultado: **sin IA** en el canal de avisos ni en ninguna parte del 5c (la IA sigue siendo solo la hipótesis de la
V3); el canal de avisos es **totalmente automático** y **ningún aviso retira nada** (FP-5a a FP-5d); de las fuentes
de peligro queda solo `cert-polska` (`confirmed`); `shadowwhisperer-malware`, `shadowwhisperer-scam`,
`infinitytec-scams`, `durablenapkin-scam` y `nocoin` salen de la V1 y `echap-stalkerware-domains` sale de `malware`
(Tarea FP-R); CrUX es la lista de popularidad propuesta (espera al titular, Q1); y la prevención del §66.3 (Tareas
FP-2 a FP-4 y FP-6). `lists.yml` sigue **desactivado** hasta que el control esté en el mismo commit que lo reactive
(elemento de la puerta de salida, FP-6). La retirada en `main` (§66.1) la lleva el coordinador fuera de este plan.

**Enmienda 66 (2026-12-20, vinculante):** dictámenes del director `decisions-7.md` §69 (tercera ronda del abogado, no
publicada: `docs/legal/fuentes-de-datos.md` §10.7; FP-0b; categoría sin lista; enmienda 65 aceptada con la guarda de (i)
y la condición de (j)) y §70 (PR #4, las respuestas del titular). Respuestas y orden del titular del 2026-12-20,
literales:
- sobre la vía de las reclamaciones formales: «No quiero meterme en líos, y menos en lios legales, si tienes que echar
  atrás hazlo» (orden permanente: de dos caminos, el de menos exposición legal; lo que no compensa se deja sin
  volver a preguntar);
- P1 (correo solo para reclamaciones formales, sin nombre real): «Sí»; la dirección: «seguridad.egt17baa@gmail.com»;
- Q1 (CrUX como lista de popularidad): «Sí»;
- Q4 (la V1 sale sin lista de malware o con una mínima): «Decirlo y seguir».

Resultado: el canal de avisos de la V1 cubre **solo dominios**; la vía formal es **una constante**
(`FORMAL_ROUTE`, FP-5a); FP-5a, FP-7 y FP-2 Paso 6 dejan de esperar; `malware` es la única categoría que puede
faltar por no nombrarla el manifiesto firmado instalado, y entonces se dice en la misma pantalla (FP-7, Tareas 20 y
22); nuevas Tareas 0c (traer `main` tras el PR #4) y 0d (`EngineSmokeTest` sin contar listas). Las Notas al director
dicen dónde quedó cada punto.

**Enmienda 67 (2026-12-20, vinculante):** dictamen del director `decisions-7.md` §72 (enmienda 66 aprobada con cuatro
cambios): todo lector del manifiesto acepta `withheld` (FP-3, FP-5b, FP-7); las retenciones se dividen por motivo y
una sospecha sobre los datos de hoy que dejaría un tipo bajo su suelo **hace fallar la compilación** en vez de dejar
el tipo fuera (FP-3); un conjunto revisado que cambia arriba **ya no retiene** la fuente: una marca por entrada
revisada (FP-2, Tarea 16; revoca la decisión (e)); el merge de `main` se comprueba antes de guardarse y se revisa por
su `--stat` (Tarea 0c).

**Enmienda 68 (2026-12-20, vinculante):** dictamen del director `decisions-7.md` §73.3 (enmienda 67 aprobada con tres
correcciones de una línea): la marca cubre la entrada y su línea (FP-2); las seis webs de desinformación de uBlock no
llevan marca ni línea de la regla 7 (Tarea 16; sustituye al §66.2); el anexo de la revisión una a una no se sube
(Tarea 16); y una frase en el manual (FP-5d).

**Enmienda 69 (2026-12-20, vinculante):** dictámenes del director `decisions-7.md` §75.3 y §76.
`dictamen-c02-tres-fuentes.md`, `dictamen-c02-ronda2.md` y `dictamen-residuo-tranco.md` **no se suben nunca, ni
enteros ni tachados** (nombran a terceros con un juicio); la tercera ronda se retiró del árbol el 2026-12-22. Lo que
el público necesita va a `docs/legal/fuentes-de-datos.md`: **§10** (C0.2 literal, condiciones de CrUX, regla de las
apps de monitorización sin nombrar vendedores, veredictos con totales, condiciones de Tranco y una nota con los
dictámenes no publicados y su SHA-256), **§11** (fichas de las fuentes nuevas) y **§12** (método de los datos
propios). **Correspondencia en todo el plan:** una cita «dictamen del abogado §x», «dictamen de C0.2 §x» o
«segundo dictamen §x» se **lee** en `.superpowers/director/dictamen-c02-tres-fuentes.md` o
`.superpowers/director/dictamen-c02-ronda2.md` (solo una sesión privada) y lo que se **escribe** en el repositorio
remite a la sección de `fuentes-de-datos.md` que se nombra junto a la cita (§10 si no se nombra otra). Nuevas reglas
fijas en las Restricciones globales.

**Enmienda 70 (2026-12-20, vinculante):** dictamen del director `decisions-7.md` §80 sobre la revisión del abogado de
`fuentes-de-datos.md` (`.superpowers/director/dictamen-revision-fuentes-2026-12-20.md`: **privada, no se sube nunca**,
§76; del repositorio y de este plan solo pueden salir los textos de sustitución de su columna «Corrección», y el de
M-17 sin nombres). Decisiones del titular del 2026-12-20, literales:
- D1 (uBlock `badware` en la V1): «Fuera de la V1»;
- D2 (secciones `*_firstparty` de AdGuard): «Fuera de la V1» (sustituye al «AdGuard dentro, las ocho» del §64);
- D4 (revisión de los avisos que siguen listados): «Cada mes»;
- D5 (reclamación formal del titular de un dominio): «Retirar primero»;
- D3 (totales de las fuentes excluidas sin adjetivos) y D6 (la lista final en texto en el paquete de fuente):
  adoptadas como recomendó el abogado.

Resultado: `malware` **no tiene ninguna fuente en la V1** (ausente por el manifiesto, FP-7;
`MALWARE_WITHDRAWAL_NOTE` sigue tal cual; el «subir los dos en el commit que traiga `malware`» del §78.3 no aplica a
la V1); **la revisión una a una no se construye**: ni `data/revisadas/`, ni marcas, ni `review_pending`,
`marks_unused`, `over_reviewed_cap` o `c02b_basis.via = "one-by-one"`, y la regla 6 pierde esa excepción (revoca el
§72.3 y el §73.3: enmienda 67 punto 3 y enmienda 68); AdGuard entra con **cinco** secciones y `subdomains_only` no se
construye; FP-R, **aún sin hacer**, es la siguiente tarea de datos y además reescribe el paso Echap de `lists.yml` y
limpia `NOTICE`, `README.md` y `norwegianlist`; la Tarea 13 añade la lista final en texto al paquete de fuente, nunca
para un tipo de peligro; **lo que la CI imprime o sube es publicación** (R-143); una línea de la regla 7 por
reclamación formal vale contra toda fuente y no caduca (R-136); la revisión de los avisos que siguen listados es
**mensual**; nuevas **Tarea 1b** (correcciones de `fuentes-de-datos.md`, dos commits; puede empezar ya) y **Tarea
23b** (la frase de coincidencia nombra las fuentes del manifiesto, R-144). Tarea 0d-bis **hecha** (6bc26e9, 4ecfcfe).
**Correcciones del director, §81 (aprobada con ocho):** el commit 2 de la Tarea 1b se sube cuando exista; `check_echap`
conserva las comprobaciones de hoy que valen para `hashes`; la referencia pública de una línea por reclamación formal
es neutra (`retirada:`) (Enmienda 73, §94.5: la misma forma para toda retirada del proyecto.); un hash truncado no es anonimato; **nueva Tarea 0e** (un flujo de listas solo de prueba en la
rama, antes de FP-R); el commit 1 de la Tarea 1b saca del árbol el dictamen del 2026-12-06; la Tarea 25 pasa el §76 por
todos los dictámenes publicados; las fuentes de `hosting` llevan `growth_alarm`.
Las Notas al director dicen dónde quedó cada punto.

**Enmienda 71 (2026-12-20, vinculante):** dictámenes del director `decisions-7.md` §87 (el QR con la cámara en directo),
§82.2 (dos condiciones de la Tarea 0e), §85 (la pasada del §76 más ancha), §86.3 (qué significa `fuzz-smoke`) y §88
(primera ejecución de la Tarea 0e aceptada; puerta Rust local; m2 de FP-R). Decisiones del titular del 2026-12-20,
literales:
- Decisión del titular del 2026-12-20, leer el QR con la cámara pidiendo permiso al usuario (revoca el «solo foto o captura, sin
  cámara» del 2026-12-09: spec §3, §4, §8, §9, §10; línea de Permisos de las Restricciones globales, Tarea 21 Paso 3);
- sobre la dependencia `com.journeyapps:zxing-android-embedded`: «Sí, añádela»;
- «La última versión de zxing-android-embedded sin vulnerabilidades» (comprobado el 2026-12-20: la 4.3.0, de
  2021-10-25, es la última de Maven Central; OSV no conoce ninguna vulnerabilidad de ella ni de `com.google.zxing:core`;
  su POM trae `core` 3.4.1, que se **fuerza** al pin de C4).

Resultado: **nueva Tarea 21b** (después de la 21 y antes de la 22; implementa Opus, esfuerzo alto; revisa Opus,
esfuerzo alto): la lectura en directo vive en un proceso propio, `:scan`, con las nueve condiciones del §87.2, cada
una con su prueba; la dependencia fijada por hash, su `core` forzado al pin de C4 y una **comprobación previa con
informe al director antes de escribir código**; `check_apk_manifest` fija `CAMERA` a propósito. Cambian además la
línea de Permisos de las Restricciones globales, la Tarea 19 (textos del permiso, dos frases de caída y una de
privacidad), la Tarea 21 Paso 3, la Tarea 22 (botón «Escanear QR» y permiso al tocar), la Tarea 23 (una prueba), la
Tarea 24 (cámara en el emulador y qué filas la tienen) y la Tarea 25 (puerta de la V1, D1, lista R). **Pliegues:**
las dos condiciones del §82.2 quedan **registradas y hechas** en la Tarea 0e, cuya primera ejecución aceptó el
director (§88.1: R-146 cerrado); la pasada del §76 de la Tarea 25 Paso 3 cubre todo `docs/`, `README.md` y `NOTICE`
(§85.4); **`fuzz-smoke` solo corre con el disparo manual de `core`, nunca en un push** (`core.yml:267`; §86.3,
R-150), y todo paso o fila del plan que lo nombra se lee así; la **regla m2** (§88.4) entra en FP-7 y en FP-6 Paso 5;
la **puerta Rust local** (§88.2) entra en las Restricciones globales; la pregunta abierta de la merma y el suelo sin
`--previous` (§88.1) entra en la lista de FP-6; y la subida que lleve FP-R lee las líneas por fuente de la prueba en
seco (§88.1). **Dos decisiones del coordinador en la revisión de la Tarea 9** (`review-t9.md`): la contraseña wifi
(`P`) se quita de **toda** la salida de `classify_qr`, en cualquier forma que lleve una marca `WIFI` (Tarea 9), y
`fields` puede repetir claves, así que el JSON de la Tarea 10 escribe listas y la Tarea 20 lee
`Map<String, List<String>>`. El diff de esta enmienda va al director antes del merge; las Tareas 9 a 20 no esperan.
**Correcciones del director, §89 (aprobada con tres):** (1) la spec y el plan públicos no describen la otra app del
titular: sus palabras quedan solo en este bloque (y en el §10 de la spec), en lo demás «decisión del titular del
2026-12-20», y el material de referencia va al prompt privado de la Tarea 21b (la puerta se llama `LiveQrScan`); (2)
una contraseña wifi quitada que contiene una dirección da el problema sin contenido `wifi_password_holds_address` y el
resultado nunca es el limpio (Tareas 9, 10, 19, 20, 22); (3) cámara por fila: 34, 35 y 37.2 `emulated`, 37.0
`virtualscene`, 36 `none`, en su propio commit (Tarea 24 Paso 0b). Decisiones (s)–(w) confirmadas; (x) aceptada.
Las Notas al director dicen dónde quedó cada punto.

**Enmienda 72 (2026-12-20, vinculante):** dictamen del director `decisions-7.md` §90, a la orden del titular del
2026-12-20 de agilizar el proceso agrupando tareas. Cambian **solo** el párrafo «Orden de ejecución y dependencias» y
el Plan de subidas; **ninguna tarea cambia de contenido**. Resultado: cuatro carriles en paralelo, R (Rust), S
(scripts, datos, CI y documentos), C (Android) y L (abogado, sin código), cada uno con su orden de tareas; la **Tarea
12 pasa detrás de FP-3**; la Tarea 11 la lleva el carril R, con un segundo commit de la app en el carril C; la ruta
crítica; las dependencias del plan, ninguna saltable; los lotes aceptados y rechazados; tres guardas para los carriles
en paralelo (puerta local completa sobre la cabeza integrada antes de cada subida, un titular por fichero común,
revisión contra la cabeza donde aterriza); y la política de subidas: **una subida lleva todo lo revisado en todos los
carriles en ese momento** y solo se hace cuando una tarea necesita evidencia que solo da la CI, o en un hito. El
diff de esta enmienda va al director; lo que no es ambiguo empieza ya (R: 10; S: 13; C: 21 y el Paso 0 de la 21b; L).
**Correcciones del director, §91 y §92 (aprobada con tres; la Tarea 21b cambia por orden del director):** (1) las
filas 3 a 5 del Plan de subidas se leen **elemento a elemento**: cada elemento, en la primera subida que lleve la
tarea que lo produce; una fila se cumple cuando se leyeron todos; cada subida se lee además con lo que corre siempre;
(2) **un commit cuya subida espera una lectura del abogado no se integra en `plan-5c`**: él y lo construido encima se
quedan en la rama del carril hasta que la lectura exista, y el carril L lee primero los textos que paran las subidas
del carril C (los de FP-7 y los de la cámara); (3) el carril C no tiene Gradle local, así que Gradle, lint,
`check_apk_manifest`, licensee y `reproducible` son evidencia solo de CI y una razón más de subida. §91.2:
`fuzz-smoke` aceptado en 87ea57d para seis objetivos del 5c; se deben `check_qr` y `jni_check`; los objetivos
corridos se comparan con los `[[bin]]` de `core/fuzz/Cargo.toml`. §92: el Paso 0 de la 21b, **aceptado** (una sola
pieza nueva, la aprobada; hashes fijados); el **diseño A** aprobado con siete condiciones, cada una con su prueba; dos
`-dontwarn` exactos de R8; la `CaptureActivity` del AAR y sus cuatro `uses-feature` fuera, con el conjunto exacto de
`uses-feature` fijado en `check_apk_manifest.py`; **dependencia nueva: la Tarea 21 (pin de `core` de C4) y la lectura
del carril L de los textos de la cámara antes de la 21b**, en lugar de «19 antes de 21b»; dos defectos más en la
primera matriz que lleve la 21b y dos elementos más en D1.
Las Notas al director dicen dónde quedó cada punto.

**Enmienda 73 (2026-12-20, vinculante):** dictámenes del director `decisions-7.md` §93 (señales del mensaje para las
estafas por SMS) y §94 (fichero del carril L del abogado). Orden del titular del 2026-12-20; se cita solo
(§95.1): «tenemos que estar preparados para el phishing y las estafas más que nunca, total prioridad en eso por
favor».
Resultado: **el nivel sigue siendo «Precaución»; ninguna heurística ni combinación de heurísticas da «Peligro»**; lo
que cambia es que el resultado **dice el patrón en palabras, primero**, y nunca «Sin coincidencias» para esta forma.
**Nueva Tarea 10b «Señales del mensaje»**, en un **carril nuevo R2** (solo `core/crates/korin-core/src/check/` y sus
pruebas), con tres señales `Caution` nuevas, `brand_named_elsewhere`, `brand_in_path` y `asks_action` (la última se
construye al final y sale de la V1 si no pasa la puerta); la **Tarea 14** en dos commits, con `marcas.json` ampliado
(nombres como se escriben en un mensaje; marcas en español primero); **acortadores imprescindibles** (`tr.ee` entre
ellos) en la puerta de salida de FP-4; **la prueba de oro con la redacción del SMS del titular** en motor, datos y
emulador (marca y acortador inventados, §95.1: la dirección real no va a ningún fichero); dos **corpus fabricados** del
carril S; un objetivo de fuzz nuevo, `check_message`; cambios en las Tareas 19, 20, 22 (orden fijo de las señales en
pantalla), 23b y 24; `et-open-phishing` se mide primero en la Tarea 15 y los carriles S y L estudian, sin bloquear
nada, fuentes de phishing con cobertura española (§93.4, R-154). Del §94: «Webs de malware» en lugar de «Sitios de
malware»; un solo código `hosting` con un texto conjunto; «Peligro» dice fuente y fecha (`check_list_sources`, lector
de la 23b); `lists_phishing_scope` con una prueba que fija las fuentes de phishing; la nota técnica de T7; y el punto
(5), **pendiente del abogado** (para la subida de FP-5c y FP-5d, no para los carriles). La ruta crítica no cambia.
**Correcciones del director, §95:** (1) **ningún fichero comprometido escribe el nombre de una entidad real dentro de
un mensaje de estafa fabricado** (§95.1): los corpus y la prueba de oro del motor usan marcas inventadas con ficheros
de marcas de prueba; la prueba de oro sobre los datos reales la mueve `marcas.json` (para cada marca, la redacción del
titular con su nombre y un parecido de su `token` en un acortador de prueba nunca da `NoMatch`), y una aserción
comprueba, por sus ids, que el fichero tiene las marcas de una lista neutra (§96: `MUST_HAVE_BRANDS`); tampoco hay nombres de entidades en
nombres de prueba, comentarios ni mensajes de commit; (2) la frase de `brand_in_path` **vuelve al abogado** (tiene
que ser cierta para la coincidencia exacta, la de letras confundibles y la de letras repetidas) y no se copia hasta
su relectura; (3) **regla 7 (§95.4, sustituye a la caducidad):** una sola forma `retirada:<AAAA-MM-DD>-<n>` para toda
línea, ninguna caduca sola, la compilación cuenta `retirada_relisted` (solo el total en la CI) y `retirada_lines`;
un total de `retirada_relisted` mayor que cero hace mirar los nombres en **7 días** (§96; sesión semanal de FP-5d; por defecto, una
línea ordinaria que vuelve a listar una fuente nueva **se quita** salvo que la sesión escriba por qué se queda; una de
reclamación formal se queda y va a su estudio con el abogado); el vigilante de FP-5b gana ese caso con un texto fijo;
el ensayo de admisión de una fuente lista en local los nombres de la regla 7 que volvería a listar; ningún texto
público promete los 7 días; límite en la lista R; el texto (d) cambia las referencias de FP-1, así que esta enmienda
se integra **antes de que empiece FP-1**; (4) **§95.5:** nada entra; `et-open-phishing` se mide primero; el carril S
cuenta en privado las direcciones de los avisos de INCIBE por mes y cuántas siguen vivas a la semana; el titular **ha
decidido pedir a INCIBE autorización escrita** (la redacta el abogado, sale del buzón del proyecto; solo vale escrita y
cubriendo la redistribución en la lista pública firmada y en la app, y la revocación): pendiente, no bloquea nada.
**Correcciones 2 del director, §96 (73 aprobada; 72, 73 y sus correcciones se integran juntas antes de FP-1):** (1)
ningún texto comprometido empareja una entidad o un servicio real con el ejemplo de estafa del titular:
`must_have_brands_are_in_marcas` sobre `MUST_HAVE_BRANDS`, una lista neutra de ids (Tarea 14); `tr.ee` sigue en los
acortadores imprescindibles, sin razón al lado; (2) `watchdog_relisted` lee `source-counts.json` por `read_release`
(campos nuevos `retirada_relisted`, `retirada_lines` y `retirada_relisted_since`), nunca resúmenes de ejecución; (3)
el disparo es **total > 0**, no una subida; (4) cada fila de estafa del corpus lleva los códigos nuevos esperados;
(5) un host de la lista de acortadores nunca es oficial, y la Tarea 14 rechaza un dominio oficial que esté en las
listas de acortadores o de alojamiento; (6) nombres en mayúsculas: un `names_cased` todo en mayúsculas casa solo con
una palabra toda en mayúsculas, y un nombre de ≤ 4 letras tiene que ser `names_cased` en mayúsculas; (7) **una sola
frase** para `asks_action` (`check_signal_asks_action`); (8) los corpus del carril S van justo después del commit 1
de la Tarea 14; (9) un vector de oro más, con una letra repetida en medio del `token`. Carril L: la frase de
`brand_in_path` queda **aceptada** (§12 del carril L) y se copia byte a byte; (a″) de la mirada semanal: «una razón
escrita que el proyecto guarda en privado», sin buzón; INCIBE: una sola petición, ninguna consulta más ahora.
Las Notas al director dicen dónde quedó cada punto.

## Restricciones globales (Global Constraints)

- **Invariante 1 (titular, 2026-12-17), literal:** «Ningún resultado desconocido, antiguo, incompleto o no
  verificable puede convertirse en un resultado de seguridad positivo.» En el comprobador, los positivos son «Sin
  coincidencias», un nivel más bajo, la falta de aviso y «limpio». **«Sin coincidencias» solo sale si** hay al menos un
  enlace o dominio, cada uno pasó por todos los analizadores sin ningún problema (`issues` vacío), estaban cargadas las
  cinco listas (`phishing`, `malware`, `shorteners`, `hosting`, `psl`) y `marcas.json` (**salvo, enmienda 66,
  §70.3:** `malware` puede faltar **solo** porque el manifiesto firmado instalado no la nombra; entonces el informe
  lleva la nota `no_list:malware` y **todo** resultado, también «Peligro» y «Precaución», muestra la línea «Sin lista
  disponible: Webs de malware» (enmienda 73, §94.1: la clave publicada `module_malware_sites`); una lista nombrada e
  ilegible, o retenida por el canal, sigue siendo un fallo; FP-7),
  las listas tienen edad `ListsAgeState.CURRENT` en el momento de mostrarlo, no se llegó a ningún límite y no venció el
  plazo. Cualquier otra cosa es «No se pudo comprobar del todo» (`UNCHECKED`) con su motivo. Un acortador nunca es
  «Sin coincidencias» (es «Precaución»). Un código desconocido en el informe del motor (nivel, gravedad, problema)
  nunca baja el nivel: ver Tarea 20. **«Precaución» de una comprobación incompleta (§63.2):** un nivel más bajo que el
  real también es un positivo; una «Precaución» cuya comprobación no es completa (cualquier problema global o del
  enlace, listas no `CURRENT`, plazo, límite) lleva «No se pudo comprobar del todo» en su propio encabezado, en el
  resultado y en cada enlace; nunca se muestra como «Precaución» a secas (Tarea 20, `CheckHeading`). «Peligro» de una
  comprobación incompleta sigue siendo «Peligro».
- **Nunca abre, visita, descarga ni resuelve** lo analizado: ni el motor ni la app hacen red para comprobar; sin
  botón «Abrir enlace»; sin servicios externos; telemetría cero. El enlace del cauce de rectificación es del proyecto,
  nunca el analizado.
- **Nada se guarda:** ni Room, ni DataStore, ni ficheros, ni `SavedStateHandle`/`rememberSaveable` con lo analizado,
  ni logs (el texto, el QR y los dominios nunca van a `safeLog` ni a una excepción), ni el portapapeles salvo el toque
  en «Copiar enlace limpio» (con `ClipDescription.EXTRA_IS_SENSITIVE = true`). Tras una muerte del proceso la pantalla
  abre vacía. **Cámara (enmienda 71, §87.2.7):** sin pitido, sin imagen del código guardada, ningún fotograma escrito
  ni enviado, la ventana de captura con `FLAG_SECURE` y fuera de Recientes (la miniatura de Recientes sería un
  fotograma en disco), ningún servicio en primer plano de tipo `camera`; la cámara vive solo mientras se ve la
  actividad de captura (Tarea 21b).
- **Textos (spec §4, §11 bis.3):** niveles «Peligro», «Precaución», «Sin coincidencias», más «No se pudo comprobar del
  todo» y «No hay enlaces que comprobar». Solo una lista da «Peligro», dicho como «coincide con una lista de…», nunca
  como afirmación propia. Ningún texto `check_*` dice `virus`, `malicioso/malicious`, `limpio/clean`, `seguro/safe`,
  `sin peligro`, «es (una) estafa», «is a scam», «es phishing», «is phishing», «es fraude», «is fraud»; **única
  excepción**, la clave `check_copy_clean_link` («Copiar enlace limpio» / «Copy clean link», aprobada por el titular,
  §13.4). Sin «Permitir» en el comprobador. Español e inglés; todos salen de la Tarea 19 (puerta legal) y el abogado
  los relee en la Tarea 25.
- **Límites (`CheckLimits`, Rust; Kotlin los aplica antes y el motor otra vez):** texto ≤ **65 536** bytes UTF-8
  (más ⇒ error `limit` explicado, no se recorta); ≤ **20** enlaces o dominios distintos (el resto se cuenta en `more`
  y el resultado es incompleto); enlace ≤ **4 096** bytes; etiqueta ≤ **63** bytes, nombre ≤ **253** (ASCII, tras
  IDNA); contenido del QR ≤ **4 096** bytes; `part` de una señal ≤ **256** bytes; ≤ **32** señales por enlace; informe
  ≤ **256 KiB**; `configJson` ≤ **1 MiB**; `marcas.json` ≤ **256 KiB** y ≤ **500** marcas; parámetros ≤ **64 KiB** y
  ≤ **1 000** líneas; KPS1 ≤ **2 MiB** y ≤ **50 000** reglas; ≤ **4** contextos de comprobación abiertos. Plazo:
  **3 000 ms** por comprobación en el motor (la app espera 3 000 + 2 000 ms). Imagen: fichero ≤ **32 MiB**,
  decodificada a ≤ **2 048 × 2 048** en la propia lectura; QR: **10 000 ms** en `:analyzer` (la app espera eso más
  `ANALYZER_MARGIN_MS` y después desenlaza, como en el 5b). **QR de la cámara (enmienda 71, §87.2.4):** el texto
  leído ≤ **4 096** bytes UTF-8, comprobado otra vez en el proceso principal al recibirlo; más ⇒ `TooLarge` («no se ha
  leído»), **nunca** un texto recortado que se analice (Tarea 21b). Umbrales: `many_subdomains` con **≥ 4** etiquetas a la
  izquierda del dominio registrable; `long_host` con host ASCII de **> 80** bytes; un token de marca tiene **≥ 4**
  caracteres.
- **Licencias de código:** directas solo Apache-2.0 o MIT; indirectas, además, BSD-2/3, ISC, Zlib, 0BSD o Unicode-3.0.
  Aprobadas: `idna` (Tarea 2), `com.google.zxing:core` (Tarea 21) y, por decisión del titular del 2026-12-20 (
  enmienda 71), `com.journeyapps:zxing-android-embedded` **4.3.0** (Tarea 21b), cada una con versión fijada por hash y
  en la vigilancia de vulnerabilidades (`dependencies.yml`, que lee `verification-metadata.xml`). El `core` 3.4.1 que
  trae el POM de 4.3.0 se **fuerza** al pin de C4 (`strictly`, Tarea 21b); ninguna otra pieza que resuelva esa
  dependencia entra sin pasar por el director (§87.3). **No aprobados y prohibidos sin decisión del usuario:** `url`, `publicsuffix`/`psl`/`addr` (además
  el dictamen §4.4 exige uno nominativo: datos MPL dentro de un crate), `unicode-normalization`, `unicode-script`,
  `regex`, cualquier crate YAML, `hickory-dns` (es de la V2), cualquier canario o SIEM local. Usar un crate indirecto
  (p. ej. `icu_*`) directamente lo convierte en directo: prohibido. Una candidata se anota «necesita aprobación del
  usuario» y su tarea no empieza. `cargo deny check` (workspace y `core/fuzz`) y licensee en verde.
- **Datos:** criterios de `docs/legal/fuentes-de-datos.md` y de la decisión 6. Los datos propios de `data/` siguen
  **Apache-2.0** y nunca reciben una entrada de una fuente copyleft. Ninguna fuente entra en `data/sources.json` antes
  de su tarea y de su ficha (Tarea 1). La PSL se descarga **solo** de `https://publicsuffix.org/list/public_suffix_list.dat`
  y nunca entra por un crate. Las listas de «Precaución» (acortadores, alojamientos, PSL, marcas, parámetros) **nunca**
  van al filtro DNS; `Dynamic`, `Free` y la lista propia de alojamientos solo se aplican a **subdominios**. Muestras:
  solo dominios y QR fabricados por el proyecto (dominios de `example.*`, `*.test`, `*.invalid`); nunca malware real.
- **El filtro DNS no cambia de comportamiento:** las pruebas de `dns_engine`, `filter`, `tunnel` y los objetivos de
  fuzz `dns_engine`/`kfl_load` pasan sin tocarlos; lo que el 5c añade a `DomainSet` y `DnsEngine` son métodos nuevos o
  envoltorios de la lógica existente.
- **Permisos (enmienda 71, §87; sustituye a «ninguno nuevo (ni cámara, ni almacenamiento, ni red nueva)»):** uno
  nuevo, **`CAMERA`**, que pide la pantalla del proceso principal **solo al tocar «Escanear QR»**, con los textos
  propios de la Tarea 19 (decisión del titular del 2026-12-20), y que usa solo
  `ScanCaptureActivity` en el proceso `:scan` (Tarea 21b); `uses-feature` de `android.hardware.camera`,
  `android.hardware.camera.autofocus` y `android.hardware.camera.any` declarados todos `required="false"` (sin
  ellos, `CAMERA` implica una cámara obligatoria); ni almacenamiento ni red nueva. `android/expected-permissions.txt`
  gana la línea de `CAMERA` a propósito (Tarea 21b). **Procesos:** el principal (todo el grafo de la app), `:analyzer`
  (aislado, solo `FileAnalyzerService`) y `:scan` (solo `ScanCaptureActivity`); ningún otro, y ningún otro componente
  en `:scan` (Tarea 21b, `check_apk_manifest.py`). **Componentes exportados:** solo los de
  `android/expected-exported.txt`; el 5c añade una línea (`ProcessTextActivity`, Tarea 23) y cambia la de
  `ShareActivity` solo si cambian sus filtros; `ScanCaptureActivity` **no** está exportada y no entra en esa lista. Un intent que llega es hostil: sin acción automática, sin reenviar, sin
  `setResult` con texto, sin URI que no sea `content://` con permiso temporal.
- `unsafe` **solo** en `core/crates/korin-jni`, con `// SAFETY:`; `#![forbid(unsafe_code)]` sigue en `korin-core` y
  `korin-cli`. **Ningún pánico cruza JNI** (`entry`, `ThrowKorinAndDefault`). **Nada bloquea el hilo principal**
  (llamadas nativas, Binder, decodificación, `ContentResolver`) y cada devolución de llamada contiene sus excepciones
  (`safeLog`, sin datos del usuario).
- **Cabeceras:** todo fichero nuevo empieza con `// SPDX-License-Identifier: GPL-3.0-only` y
  `// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.` (en el estilo de comentario
  de su lenguaje). Excepciones, cada una en `EXCEPTIONS` de `scripts/check_spdx_headers.py`: los datos propios nuevos de
  texto de `data/` llevan `SPDX-License-Identifier: Apache-2.0` (`data/marcas.json`, que no admite comentarios, declara
  su licencia en `NOTICE` y en su registro); el `confusables.txt` copiado de Unicode va sin modificar (`None`).
- **Fuentes (§64.3; las órdenes del titular del 2026-12-20 sustituyen a O1):** ninguna fuente nueva entra en
  `data/sources.json` antes de que la §10 de `fuentes-de-datos.md` (C0.2 literal del dictamen del 2026-12-20) esté en
  el repositorio (Tarea 1; enmienda 69), y
  ninguna fuente nueva de peligro antes del ensayo con datos reales de FP-6. **ScamSniffer** (`scamsniffer-domains`):
  **fuera de la V1**, también con el control de falsos positivos (35 entradas entre los 100 000 sitios más visitados y
  423 retiradas de proyectos legítimos pequeños, dictamen §4.1); sin lector `json-array`. **AdGuard (enmienda 70,
  D2 «Fuera de la V1»; sustituye al §64.3):** **cinco** secciones de servidores (`adguard-base-adservers`,
  `adguard-mobile-adservers`, `adguard-spanish-adservers`, `adguard-tracking-servers`, `adguard-mobile-tracking`)
  entran, **solo** en `ads` y `trackers`, con el §5.3 del dictamen; las tres `adguard-*-firstparty` quedan **fuera de
  la V1** (`OUT_OF_V1_SOURCES`, Tarea 15). **NetAPI** (`netapi-compromised`): **fuera
  definitivamente** (titular, 2026-12-20: «NetAPI fuera definitivamente»): ni fuente, ni lector, ni tipo del
  comprobador, ni su Top 1M como lista de popularidad; O3 ya no se pregunta. **uBlock badware** (`ublock-badware`):
  **fuera de la V1** (enmienda 70, D1 «Fuera de la V1»; `OUT_OF_V1_SOURCES`, FP-R); volver exigiría una fuente medida
  para `malware`, un texto del tipo que atribuya la entrada a la lista y un dictamen. La entrada
  `echap-stalkerware-websites` la añade el Plan (ii), no el 5c (§63.1 nota 1); allí no se activa sin el control o una
  revisión una a una del campo `websites` exacto, y allí se decide «Riesgo» o `malware`.
- **C0.2.b mecánico (§64.3):** cada fuente de tipo de peligro (`phishing`, `malware`)
  lleva en `data/sources.json` su base de C0.2.b (`c02b_basis`) y su naturaleza (`confidence`); una sin ellas se
  rechaza (prueba, FP-2 y FP-6).
- **Control de falsos positivos (§64.6; órdenes del titular del 2026-12-20):** vive **entero en la compilación del
  canal** (`korin-cli` y `scripts/`): la app y su motor no cambian (salvo el texto del aviso, FP-5a, la categoría
  sin lista, FP-7, y el campo `withheld` del manifiesto, FP-3), el filtro y el comprobador leen las mismas listas
  limpias y la instantánea del APK lo hereda. Reglas 1 a 7 en ese orden sobre **toda** fuente de peligro, antigua o
  nueva; una entrada quitada **no da nada** (ni alarma ni «Precaución») y queda en el informe de la compilación; las
  comprobaciones son de **fallo cerrado** (la compilación falla, no se publica nada y siguen las listas anteriores);
  quitar cualquiera de las reglas pone una prueba en rojo. Llega a las listas publicadas solo cuando cambia `main`
  (PR de la V1); antes, manda R-132. **Grupo (c)** (todas las fuentes de `ads`, `trackers` y `shorteners`): fuera
  sufijos públicos y dominios genéricos de plataformas, y alarma de crecimiento que retiene la fuente (FP-1, FP-3);
  sin secciones de solo subdominios (enmienda 70: `subdomains_only` no se construye).
- **Fuentes de peligro de la V1 (§66.2, enmienda 65):** `cert-polska` (`phishing`, `confirmed`) es la única que se
  queda. **Fuera de la V1:** `shadowwhisperer-malware`, `shadowwhisperer-scam`, `infinitytec-scams`,
  `durablenapkin-scam` y `nocoin` (unos 41 000 nombres; Q2 del titular puede cambiarlo, y entonces vuelve como otra
  enmienda). `echap-stalkerware-domains` **sale de `malware`** y de toda lista hasta que exista el tipo neutro «App de
  vigilancia del móvil» (Plan (ii), Q3); una fuente de apps de monitorización nunca va a un tipo de peligro (Tarea
  FP-R). `malware` **no tiene ninguna fuente en la V1** (enmienda 70, D1) y **una categoría sin lista nunca se
  muestra como protegida** (Tarea FP-7). Ninguna fuente de peligro nueva se activa hasta que la
  regla 5 tenga entrada (CrUX, **aprobada por el titular, Q1 «Sí»**, FP-2 Paso 6). **Medición de admisión (§69.2):**
  CrUX y, para los nombres que no son webs, una segunda referencia; hasta la línea del abogado sobre Tranco, **ninguna
  fuente de peligro nueva entra con una medición solo de CrUX** (`et-open-phishing` se mide con CrUX y Tranco, seis
  condiciones, Tarea 15; `ublock-badware` está fuera de la V1, enmienda 70).
- **Vía formal (§69.1, §70.4; P1 «Sí»):** las reclamaciones formales y los derechos de protección de datos van a
  **`seguridad.egt17baa@gmail.com`**, que vive en **una sola constante** (`FORMAL_ROUTE`, FP-5a); ningún fichero
  publicado lleva el marcador `<via-formal>` ni otra dirección (`formal_route_placeholder_is_not_published`).
  **Enmienda 70 (D5 «Retirar primero», I-6):** ante una reclamación formal (qué cuenta como tal lo escribe el abogado:
  quién reclama, qué dominio, con qué base; FP-5d) el dominio **sale** de las listas de peligro en la publicación
  siguiente, con una línea de la regla 7 (FP-5c; referencia neutra `retirada:<AAAA-MM-DD>-<n>`, la misma para toda
  retirada del proyecto, §81.3.3 y §94.5), y el caso se estudia
  después; lo que no llega a reclamación formal recibe la respuesta fija que remite al formulario. Coste aceptado
  (§80.1): el dueño de una web peligrosa puede sacarla con una reclamación formal de verdad.
- **Lo que la CI imprime o sube es publicación (enmienda 70, §80.2.5, R-143):** el repositorio es público y
  cualquiera con cuenta lee los registros y baja los artefactos de Actions. `fp-report.tsv` y todo volcado de
  entradas se escriben **fuera de `out/`** y **nunca** se suben (`lists-unsigned` sube `out/` entero); lo que la CI
  imprime, resume o sube del control de falsos positivos son **totales y códigos de regla**, y un nombre solo aparece
  como los 12 primeros hex de su SHA-256. **Límite, dicho tal cual (§81.3.4):** un hash truncado **no es
  anonimato**; quien tenga las listas de origen puede recalcularlo. Su fin es que ningún lector ni ningún buscador
  encuentre un nombre en la salida del proyecto. El informe por nombre existe solo en una ejecución local. Pruebas
  `no_upload_artifact_path_holds_fp_report_or_dumps` y `ci_output_of_fp_control_names_no_domain` (FP-3).
- **Sin IA (titular, 2026-12-20: «Nada de IA entonces»; «Ya tenemos en la V3 lo de la IA»):** ninguna tarea del 5c
  usa un modelo de IA, una clave de un servicio de IA ni un modelo local; el canal de avisos son reglas fijas.
- **Prevención (§66.3; titular: «También quiero que no vuelva a pasar esto»):** (1) ninguna lista de peligro se
  publica desde `main` sin sus fuentes medidas, y `lists.yml` sigue **desactivado** hasta que el commit que lo
  reactive (el PR de la V1) contenga el control (elemento de la puerta de salida, FP-6 Paso 5); (2) fallo cerrado en
  toda vía de publicación, también la de recuperación (`bootstrap`), FP-4; (3) vectores de regresión y canarios sobre
  la salida real antes de subir, **nunca** una lista fija de nombres que no se pueden listar, FP-4; (4) ninguna fuente
  sin medición (`cross_check_sources.py --measure`, `definition_sha256` en `c02b_basis`), FP-2 y FP-4; (5) más de 3
  reglas de sufijo sobre un sufijo público, una plataforma o un nombre popular de una fuente en una compilación ⇒
  alarma, FP-3; (6) la release viva se comprueba al empezar cada ejecución, **sin** borrado automático y **sin**
  interruptor de apagado, FP-4.
- **Vigilante de licencias (O2, §63.3, §64.1):** una fuente cuya licencia no se puede comprobar (fallo de red) durante
  más de **`HOLD_AFTER_DAYS = 14`** días seguidos (fijo; sin ronda del abogado) se **retiene** hasta revisarla. **Esto
  sustituye, para este caso, «avisa sin detener nada» de la spec §13.2** (decisión del titular O2, 2026-12-20; el
  motivo es legal, no el Invariante 1). Un tipo de peligro nunca se publica vacío ni mermado por retenciones (del
  vigilante, del control de falsos positivos o del grupo (c)): por debajo de su suelo, una retención de **permiso o
  caducidad** deja el tipo fuera (nombrado en `withheld`), y una de **sospecha sobre los datos de hoy** hace **fallar
  la compilación** sin publicar nada, para que los móviles conserven las listas de ayer (enmienda 67, §72.2; FP-3,
  Tarea 18).
- **Commits:** mensaje en inglés **sin ninguna línea de atribución** (ni `Co-Authored-By` ni `Claude-Session`). Nunca
  reescribir lo subido. Quien implementa **nunca hace push**; lo hace el controlador. **Ninguna PR**: la PR a `main` es
  lo último de la V1, tras el Plan 6. Las listas solo se publican desde `main`. **Regla del §70.1:** una subida que
  publica texto sobre terceros (una fuente, una web, una persona) **espera la lectura del abogado** de ese texto
  cuando hay una pendiente; la revisión de ese texto pregunta «¿nombra a alguien a quien no necesita nombrar?».
  **Precisión del §75.3:** la regla cubre el texto en el que **el proyecto mismo dice algo de un tercero nombrado**
  (un juicio, una clasificación, el resultado de una medición); una entrada de lista citada como tal con su fuente,
  una marca usada como vector de prueba y una plataforma nombrada como ejemplo quedan fuera.
- **Dictámenes (§76, regla fija):** antes de subir cualquier dictamen, su revisor contesta «¿nombra a un tercero con
  un juicio?»; si sí, el dictamen **no se sube** y solo sus conclusiones van a los documentos públicos
  (`fuentes-de-datos.md`). No hay versiones tachadas.
- **Verificación Rust:** `cd core && cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings &&
  cargo test --all-features && cargo test`, `cargo deny check` (también `--manifest-path core/fuzz/Cargo.toml`) y, si se
  toca `korin-jni`, `cargo test -p korin-jni --features jvm-test`. Cada objetivo de fuzz nuevo entra en
  `core/fuzz/Cargo.toml` **y** en el bucle de `fuzz-smoke` de `.github/workflows/core.yml` (la lista se escribe a
  mano). **Puerta Rust local (enmienda 71, §88.2; todo prompt de una tarea Rust la lleva), además de lo anterior:** la
  comprobación con los ganchos de prueba (`cd core && cargo check --locked --all-targets -p korin-core -p korin-jni
  --features test-hooks`, `core.yml:74-75`), los dos cronómetros en release (`detect_100_sigs_65535_names_under_50ms`
  y `text_of_64_kib_runs_under_200_ms`, `core.yml:79-95`, cada uno con «1 passed»), las licencias directas
  (`python3 scripts/check_direct_licenses.py`), `cd core/fuzz && RUSTFLAGS='--cfg fuzzing' cargo +$NIGHTLY check --locked
  --bins` y `cd core/fuzz && cargo +$NIGHTLY fmt --check` (el nightly fechado de `core.yml`). **Una tarea que toca un
  `Cargo.toml` o un fichero de bloqueo** corre además en local `cargo deny check` y los textos de licencias de
  terceros (`core.yml:169-178`), **o su informe dice que no pudo**. Lo demás queda solo para la CI (un `core` rojo
  cuesta una subida de retraso, no una matriz; `core.yml` no cambia).
- **`fuzz-smoke` (enmienda 71, §86.3, R-150):** **nunca corre en un push** (`core.yml:267`, `if: github.event_name !=
  'push'`); solo con el disparo manual de `core` (`workflow_dispatch`, `fuzz_seconds`, por defecto 60), el programado
  y una PR. **Toda fila o paso de este plan que dice «`fuzz-smoke` verde» significa una ejecución manual de `core` en
  esa cabeza**, leída así (enmienda 72, §91.2): **los objetivos corridos son exactamente los `[[bin]]` de
  `core/fuzz/Cargo.toml` en esa cabeza**, no solo los nombres que lista el plan (el bucle de `core.yml` se escribe a
  mano: un bin que falta en la ejecución es el defecto); **defecto = un cierre, un plazo vencido, una falta de memoria
  o un objetivo que falta**; el trabajo `advisories` de esa ejecución da sus ids (los de R-139 son conocidos; uno
  nuevo no). Ningún paso puede dar `fuzz-smoke` por visto en un push. **§91.2:** aceptados en 87ea57d (ejecución
  manual 50617225323: 27 objetivos corridos = los 27 bins) `check_url`, `psl_load`, `check_confusables`,
  `check_extract`, `check_data` y `check_clean`; **se deben** `check_qr` (Tarea 9), `jni_check` (Tarea 10) y, enmienda
  73, `check_message` (Tarea 10b), cada uno en la ejecución manual de `core` de la primera cabeza subida que lo lleve.
- **Verificación Kotlin:** sin Gradle local (Maven Central responde 429). En local: `kotlinc` + JUnit contra
  `android.jar`, ktlint 1.8.0 y detekt 1.23.8 (scripts en el scratchpad). En CI: `./gradlew :app:assembleDebug
  :app:assembleRelease :app:testDebugUnitTest :app:lintDebug detekt ktlintCheck :app:licensee`, Robolectric y los
  emuladores. El informe separa lo verificado en local de lo que queda para CI. Si se tocan permisos, manifiesto,
  `data/` o `scripts/`: `python3 -m unittest discover -s scripts`.
- Checks obligatorios con el mismo nombre (los del conjunto de reglas de `main`; en la rama, `fuzz-smoke` es la
  ejecución manual de arriba): `core`, `scripts`, `fuzz-smoke`, `build`, `reproducible`,
  `emulator (34, google_apis)`, `emulator (37.0, google_apis)`, `emulator (37.2, google_apis_ps16k)`. minSdk 34,
  targetSdk 37. Distribución por GitHub, compatible con F-Droid.
- **Cinco versiones de emulador (§63.5.5):** toda prueba de emulador de este plan y toda lista de comprobación del
  plan cuenta las cinco filas de la matriz de `android.yml`: **34, 35, 36, 37.0 y 37.2** (`emulator (35, google_apis)`
  y `emulator (36, google_apis)` además de las tres obligatorias). Un rojo en cualquiera de las cinco se juzga.
- **Revisión:** cada prompt de revisión lleva la lista adversarial de `arquitectura.md` (preguntas 0 a 6) y el
  revisor contesta cada una con sí/no y `fichero:línea`. Un informe que afirma un comportamiento lo hace con
  `fichero:línea` y la prueba que lo muestra. **Menores (§63.6, §60.3):** un Menor solo se descarta si es un fallo
  raro **y** está fuera de las cuatro clases (puede dañar datos, un archivo infectado o cambiado sin verse, algo
  peligroso que parece limpio, explotable); cualquier otro se arregla o se aparca con fila. **Pregunta fija de toda
  revisión de una tarea que toca una fuente de datos (§66.3.4, R-82):** «¿qué contienen los datos, medidos contra
  nombres legítimos conocidos, y dónde está el informe?»; sin informe de `cross_check_sources.py --measure` (o la
  medición de FP-0 citada), la tarea no se aprueba.
- **R-04 (§63.6):** una tarea que añade un valor de enum del motor que cruza JNI lleva su prueba Kotlin (Tareas 10 y
  20: `every_engine_code_has_a_kotlin_mapping`).
- **Coste de CI (§63.6):** se sube según el «Plan de subidas» (al final), con el menor número de ejecuciones de la
  matriz; un push solo de documentos cancela por id su ejecución de `android`.

## Puntos de revisión (Review Focus)

Entradas que la spec no nombra y que más morderán a quien use el comprobador; cada una con su prueba en la tarea dueña.

1. **El host que abriría el navegador no es el que se lee a simple vista** (`https://paypal.com\@ejemplo.test`,
   `https://paypal.com@ejemplo.test`, `http://0x7f.1/`, `http://%70aypal.example/`, `https://ejemplo.test。com`,
   `HTTPS://WWW.PayPal.com.ejemplo.test`, punto final, tabulador o salto de línea dentro del enlace): el dominio
   resaltado y el que se busca en las listas son exactamente los que un navegador conforme a WHATWG abriría. →
   Tarea 2, `host_matches_whatwg_for_fixed_corpus`.
2. **Enlaces envueltos en puntuación o marcado al compartir un correo o un chat** (`(https://x.example/a)`,
   `<https://x.example>`, `[texto](https://x.example)`, `«https://x.example»`, `https://x.example.` al final de una
   frase, `https://x.example/a,b` dentro de la ruta): los límites del enlace son correctos y nunca se pierde el host
   real. → Tarea 5, `wrapped_links_keep_their_host`.
3. **Un móvil cuyas listas no traen los tipos nuevos** (la instantánea del APK es anterior a la primera publicación
   del 5c, primera instalación sin red, una actualización fallida): cada resultado es «No se pudo comprobar del todo»
   con «Faltan listas: actualízalas», nunca «Sin coincidencias». → Tarea 20,
   `snapshot_without_caution_kinds_is_never_no_match`.
4. **Un texto compartido enorme o raro** (un hilo de correo de 200 KiB, 500 enlaces, caracteres invisibles, texto que
   no es UTF-8 válido al pasar por JNI): error explicado o resultado parcial, sin ANR ni cierre. → Tarea 23,
   `huge_shared_text_is_refused_off_main_thread`; Tarea 5, `five_hundred_links_keep_twenty_and_count_the_rest`.
5. **Capturas reales de QR** (en modo oscuro, es decir, invertido; un QR pequeño en una foto grande; dos QR en la misma
   imagen): se lee, o se explica qué hacer. → Tarea 21, `inverted_qr_screenshot_is_read`,
   `two_qr_codes_are_reported_not_guessed`.
6. **Una página que cualquiera publica bajo el host propio de una plataforma grande** (`https://sites.google.com/view/…`,
   formularios y documentos compartidos, ficheros en bruto de un alojamiento de código; §63.5.1, R-128): la regla de
   alojamientos solo mira subdominios, la de marcas solo el host, y `google.com`, `github.com`, `microsoft.com` y
   `apple.com` están en nunca bloquear; sin más, sale «Sin coincidencias» con `google.com` resaltado. Debe salir
   «Precaución» con «en este sitio cualquiera puede publicar páginas», nunca «Sin coincidencias». → Tarea 7,
   `page_on_user_content_host_is_caution_never_no_match`; Tarea 11, `exact_hosting_entry_survives_never_block_parent`.
7. **Una web legítima, o un subdominio suyo, dentro de una lista de peligro** (`login.empresa-conocida.com` en una
   lista comunitaria; `www.ayuntamiento.gob.es` hackeado; `sites.google.com`; `Empresa.COM.`; su forma punycode): la
   compilación la quita y la anota, y nada de lo publicado la nombra (R-132, §64.6). → FP-1,
   `subdomain_of_single_owner_name_is_removed` y `names_compared_normalised`; FP-4,
   `danger_list_with_a_protected_name_fails_the_build`.
8. **Un móvil con listas que no traen `malware`** (la V1 sale sin lista de dominios de malware, §66.2, §80.1; R-137): la categoría
   nunca sale como protegida ni como «se están preparando» cuando la generación instalada simplemente no la trae; y
   una lista nombrada que no carga, o retenida por el canal, nunca se confunde con «sin lista» (enmienda 66, §70.3). →
   FP-7, `category_without_a_list_is_not_shown_as_protecting`, `kind_named_but_unreadable_is_a_fault_not_scope`,
   `withheld_kind_is_a_fault_not_scope`.
9. **La cámara cambia entre el toque y la lectura** (enmienda 71: otra app tiene la cámara abierta; el permiso se
   retira en Ajustes con la pantalla de captura abierta o entre la concesión y la apertura; el móvil se gira o se
   bloquea a mitad; `:scan` muere por falta de memoria): nunca un resultado, nunca un cierre del proceso principal,
   nunca un diálogo de permiso pedido desde `:scan`, y la pantalla ofrece elegir una imagen. → Tarea 21b,
   `capture_without_permission_returns_no_permission_without_asking`, `camera_error_maps_to_camera_error_never_text`;
   Tarea 22, `camera_error_falls_back_to_picker`; Tarea 24, `camera_held_by_another_app_falls_back_to_picker`,
   `killing_scan_process_mid_scan_keeps_protection_up`.

## Notas al director: cómo quedó cada una (dictamen `decisions-7.md` §63, 2026-12-19; titular O2 y órdenes del 2026-12-20; dictámenes §64, §65, §66, §68.2, §69 y §70)

Las diez notas de la tabla del §63.1, con su resolución y dónde está en el plan.

1. **Echap `ioc.yaml`** (§63.1 nota 1): `packages` y `certificates` van al Plan (ii); **además, la entrada
   `echap-stalkerware-websites` de `data/sources.json` la añade el Plan (ii)** (el tipo `malware` alimenta el filtro
   DNS y cortar la conexión de un stalkerware en el móvil de una víctima es la pregunta de R-30). El 5c construye solo
   el lector `echap-websites` (Tarea 12) y la ficha (Tarea 1). → Tareas 1, 12, 13, 16.
2. **C0.2** (§63.1 nota 2, R-127): C0 es común a **las trece** fuentes y su premisa («la resta de dominios populares
   que ya aplica el canal») es falsa. La Tarea 1 empieza con la adenda del abogado que vuelve a dictar C0.2 sobre el
   hecho cierto; **ninguna fuente nueva entra en `data/sources.json` antes**. **O1 ya no rige:** el titular pidió el
   dictamen («Sí, pídeselo al abogado solo para ScamSniffer, para netapi y Adguard, siempre y cuando sean compatibles
   con Gplv3 only y no vayan a demandarme o cosas así»). Dictamen recibido (2026-12-20) y aceptado por el director
   para todas las fuentes (§64.3): ScamSniffer fuera, AdGuard dentro. **Titular (2026-12-20): «NetAPI fuera
   definitivamente»** (también su Top 1M como lista de popularidad; O3 no se pregunta). → Tarea 1 Paso 0 (el dictamen
   sin cambios), Tareas 15–17, FP-1 a FP-6, Restricciones globales.
3. **Textos por tipo** (§63.1 nota 3): acordado, con la regla: una fuente cuya condición de redacción no puede cumplir
   el texto de su tipo no entra en ese tipo. El abogado lo comprueba también contra los **textos existentes del
   filtro** (aviso de bloqueo, registro: `danger_title_phishing`, `danger_title_malware`, `danger_summary`,
   `allow_danger_text_phishing`, `allow_danger_text_malware`, `shield_detail_protected`), no solo `check_*`; el caso a
   decidir era uBlock badware («Riesgo, no malware») dentro de `malware` (**fuera de la V1, enmienda 70**). → Tarea 1
   Paso 0, Tarea 19.
4. **«Permitir»** (§63.1 nota 4): manda la spec. El abogado escribe en la ficha de `shadowwhisperer-urlshortener` que la
   condición (b) trata del bloqueo; los acortadores nunca llegan al filtro (`engine_config_never_contains_caution_kinds`,
   Tarea 11). → Tarea 1 Paso 1.
5. **Vigilante de licencias** (§63.1 nota 5, §63.3, R-131): «retener la fuente» acordado. **Titular, O2 (2026-12-20):
   «Sí, retenerla»**. Esto contradice la spec §13.2 («avisa sin detener nada», petición del propio titular) y la
   sustituye para este caso; el motivo es legal (una comprobación de licencia no es un resultado de seguridad). Con
   suelo por tipo (un tipo de peligro nunca se publica vacío ni mermado: por debajo, no se publica), notas de la
   versión e incidencia que nombran cada fuente retenida, `licence-check.json` ausente, ilegible o con fecha futura =
   nunca comprobada; **`HOLD_AFTER_DAYS = 14`, fijo** (§64.1, sin ronda del abogado). → FP-3 (suelo y retención),
   Tarea 18, Restricciones globales.
6. **QR en `:analyzer`** (§63.1 nota 6, §63.4): sin veto. `AnalyzerClient` hace una llamada cada vez (`Mutex`,
   `AnalyzerClient.kt:48`, campo `mutex` en `:78`): un QR espera detrás de un análisis de archivo y retrasa los
   análisis de archivos hasta 10 000 + `ANALYZER_MARGIN_MS` (15 000) ms. Espera acotada (`QR_QUEUE_WAIT_MS`), dos
   pruebas, `ANALYZER_PROTOCOL` 2 sin cambiar `ANALYZER_VERSION` (4), memoria medida en la Tarea 24. → Tareas 21, 24.
7. **«Copiar enlace limpio»** (§63.1 nota 7): solo cuando la comprobación **de ese enlace** es completa. El abogado
   dictamina en la Tarea 19 si «limpio» puede ir junto a un enlace «Precaución»; en la duda, solo en «Sin
   coincidencias». → Tareas 19, 22.
8. **Licencia por lista** (§63.1 nota 8): acordado. Además, el paquete de fuente de la instantánea **que va dentro de
   un APK** sigue disponible con la release de ese APK (el APK publicado sigue transmitiendo su instantánea); el abogado
   lo confirma en la Tarea 13; elemento de `release-gate.toml`; la pantalla «Licencias» nombra la licencia de cada
   lista incluida. → Tareas 13, 25.
9. **Primera publicación** (§63.1 nota 9): acordado; se le dice al titular en palabras llanas: en un móvil real el
   comprobador dice «No se pudo comprobar del todo» hasta las primeras listas publicadas desde `main` (V1). La
   instantánea de prueba de la Tarea 24 entra por una vía solo de pruebas (§38.5). → Tareas 24, 25.
10. **Clave de NetAPI** (§63.1 nota 10): sin objeto: NetAPI está fuera definitivamente (titular, 2026-12-20). Una
    clave o cuenta de cualquier fuente siempre para al titular. → Tarea 0.

**Requisitos nuevos del §63 (A–H)** y su sitio: **A** «Precaución» incompleta (§63.2) → Restricciones globales, Tareas
19, 20, 22. **B** sitios exactos de contenido de usuario (§63.5.1, R-128) → Punto de revisión 6, Tareas 6, 7, 11, 14,
19. **C** host frente al lector de Chromium (§63.5.2, R-129) → Tarea 24. **D** listas de tamaño real (§63.5.3, R-130) →
Tareas 10, 24. **E** cruce de la Tarea 17 (§63.5.4) → Tareas 15, 17. **F** cinco versiones (§63.5.5) → Restricciones
globales, Tarea 24, Plan de subidas. **G** fronteras del token de marca (§63.5.6) → Tareas 7, 14. **H** proceso (§63.6:
Menores, coste de CI, primera matriz con `nonutf8-nd`, o-3, R-04) → Restricciones globales, Tarea 0b, Plan de subidas.
**Límite 12 para la V1** (titular, 2026-12-19; R-101) → Tarea 0b.

**Dictamen §64 (enmienda 64)** y su sitio:
- **§64.1** puntos abiertos: Tarea 0b confirmada; un rojo de la Subida 1 se depura con sus artefactos y va al
  director, **sin segunda ejecución de la matriz sin su palabra** → Plan de subidas. `ANALYZER_REPLY_VERSION = 1` y el
  mapa A–H, confirmados (sin cambios). `HOLD_AFTER_DAYS = 14` fijo → Tarea 18. Coste: además el **pico absoluto de
  memoria nativa** en MiB sobre el reposo; **más de 96 MiB va al director** con las cifras → Tarea 24 Paso 4. D1 gana
  **una comprobación cronometrada** con las listas reales en el móvil del titular → Tarea 25 Paso 4.
- **§64.2** Tarea 21: **C1** (R-134, Importante) ningún resultado de una lectura de QR toca `unavailableStreak` ni
  `pausedUntil`; **C2** `releaseIfIdle()` al acabar la lectura; **C3** dos pasadas de ZXing en el mismo plazo,
  `Several` contado entre las dos; **C4** ZXing **3.5.4** por defecto; **C5** una fuente que la CI no puede descargar
  no entra (Tareas 16 y 17).
- **§64.3** dictamen del abogado: al repositorio **sin cambios** (Tarea 1 Paso 0; **sustituido por el §76, enmienda
  69: no se sube, sus conclusiones van a la §10 de `fuentes-de-datos.md`**); C0.2
  nueva en `fuentes-de-datos.md` (Tarea 1); ScamSniffer fuera (Tareas 1, 12, 15); AdGuard dentro (Tareas 1, 17, FP-1,
  FP-3, FP-4); NetAPI: el §64.3 preveía una «Tarea 12b» condicional; **no se escribe**, porque el titular la dejó
  fuera definitivamente (2026-12-20); base de C0.2.b como campo con su prueba (FP-2, FP-6); uBlock badware
  (**fuera de la V1, enmienda 70**); Echap `websites` sigue en el Plan (ii) (Restricciones globales). AdGuard:
  **cinco** secciones (enmienda 70, D2).
- **§64.4** grupo (c) para **toda** fuente de `ads`, `trackers` y `shorteners` → FP-1 (sufijos, plataformas; solo
  subdominios **retirado**, enmienda 70), FP-3 (alarma de crecimiento); Tareas FP-1 a FP-6 después de la 14 y antes de las 15–17.
- **§64.6** control de falsos positivos (órdenes del titular del 2026-12-20, citadas en la cabecera y en FP): reglas 1
  a 4 y 7 → FP-1; regla 5 (popularidad), regla 6 (naturaleza, corroboración, fuente parada) y comprobaciones de fallo
  cerrado → FP-2; informe y alarma de fuente → FP-3; puerta de salida → FP-4; canal de avisos de error → FP-5;
  documentos, valores del §65, ensayo real y puerta de la V1 → FP-6. **FP-0** (medición sin cambios en el
  repositorio) no es tarea de este plan: la hace el analista y la falla el director en el §65.
- **En espera (superado por la enmienda 65: ver «Qué espera a quién» abajo):** la **identidad de la lista de
  popularidad** es un parámetro (`--popularity`, `--popularity-format`)
  hasta que el titular la elija tras la segunda ronda del abogado; esperan esa decisión el paso de la fuente real de
  FP-2 y la puerta de la V1 de FP-6; la NetAPI Top 1M ya no es candidata. Esperan el §65 (fallo del director con las cifras de FP-0) los
  valores de `confidence`, `copies`, alarmas y edades (FP-6). Esperan al abogado (2.ª ronda) los textos y los días del
  canal de avisos (FP-5); los días los acepta el titular.

**Decisiones del planificador de la enmienda 64** (el §65.4 las lee): (a), (b), (c), (f), (g) y (h) **acordadas**;
(e) **acordada con su coste**; (d) **cambiada por el director**.
(a) mientras no haya lista de popularidad, la compilación con `--popularity-pending` solo vale en `--dry-run` y nunca
se publica (FP-2); (b) la comprobación de salida de FP-4 es una **segunda implementación en Python**, independiente de
la de Rust, con vectores compartidos; (c) los dominios oficiales de `marcas.json` protegen `ads`/`trackers` en la
compilación con la semántica de hoy de nunca bloquear (exacto y padres), **sin** copiarlos a `never-block.txt` (lo que
cubriría en tiempo de ejecución todos sus subdominios contra anuncios y rastreo, `engine.rs:212-232`); **(d), como la
cambió el director (§65.4):** «no se puede preguntar la fecha hoy» no es «la fuente no tiene fecha»: si la consulta
falla, la compilación usa la fecha anotada en la release anterior (`source-counts.json`, campo `upstream_changed_at`)
y, sin ella, **falla** (no se publica nada); solo una fuente que de verdad no tiene fecha (ni API de commits ni
`Last-Modified`) se retiene (FP-2); (e) **revocada por el director (§72.3, enmienda 67)**, y su sustituto (marcas
por entrada) **retirado con el §72.3 por la enmienda 70** (D1: no hay conjunto revisado en la V1); (f) sin
cuentas por fuente de la release anterior, la alarma de crecimiento solo aplica el tope absoluto y las notas lo dicen;
(g) la entrada `publicsuffix-list` pasa de la Tarea 15 a FP-1 y `cross_check_sources.py` de la Tarea 15 a FP-4 (las
dos se necesitan antes); (h) el `--hold` y el suelo por tipo pasan de la Tarea 18 a FP-3 (la alarma de fuente los usa
antes).

**Dictámenes §65 y §66 (enmienda 65)** y su sitio:
- **§65 titular:** «NetAPI fuera definitivamente» → cabecera, Restricciones globales; sin Tarea 12b ni O3.
- **§65.1** apps de monitorización: (1) `echap-stalkerware-domains` fuera de `malware`, primer commit de datos del
  carril B, `monitoring_source_is_not_in_a_danger_kind` → **Tarea FP-R**; (2) hashes de Echap sin las muestras de las
  apps del fichero de *watchware* de Echap, de Traccar y de Bark; fichero ilegible ⇒ fuente de hashes retenida →
  **FP-3** (necesita `--hold`); (3) tipo neutro → Plan (ii), **Q3**.
- **§65.2** CrUX: normalización origen → host → dominio registrable, las dos pruebas del §3.2 del abogado, 60 días
  desde el último día del mes del dato, canario, SHA-256 y mes en el informe, atribución, vigilancia de la licencia
  que falla cerrada, `rank` = tramo de CrUX, sin segunda lista ni reserva, regla 5 en 1 000 000 → **FP-2** (Paso 6
  espera **Q1**), Tarea 18; las cifras de 100 000–1 000 000 y de los últimos 12 meses → `--measure` (FP-4); regla 6:
  **una fuente retenida no corrobora nada** → FP-2.
- **§65.3** canal de avisos totalmente automático, sin poder de retirada y **sin IA** → **FP-5a** (formulario,
  `config.yml`, frase del §4.3 en la app), **FP-5b** (flujo, lector, mirada diaria, pruebas hostiles), **FP-5c**
  (cuarto campo de la regla 7 y su caducidad), **FP-5d** (manual de operación); los dos dictámenes, sin cambios (**sustituido por el §76, enmienda 69**) →
  Tarea 1 Paso 0; §4.4 del abogado → Tarea 1 Paso 4; primer ejercicio real tras el PR de la V1 → FP-6 Paso 5.
- **§65.4** (d) cambiada → FP-2 y arriba; (e) con su coste → FP-6 Paso 3.
- **§66.1** retirada en `main` (PR de un elemento, publicación manual de recuperación): **fuera de este plan**, la
  lleva el coordinador con el sí del titular (Q0, «Sí, cambio pequeño ahora»). La rama la sigue en FP-R.
- **§66.2** fuentes fuera de la V1 y sus fichas → FP-R y Tarea 1 Paso 1 (solo totales de FP-0, nunca su apéndice);
  `cert-polska` `confirmed` → FP-2 (valor provisional) y FP-6; categoría sin lista → **FP-7**
  (`category_without_a_list_is_not_shown_as_protecting`, con lo que hace hoy la app, `fichero:línea`); regla 1b →
  FP-1 (`ip_literal_entry_is_dropped_and_counted`); fichero de multiinquilino solo de compilación → FP-1
  (`tenant_of_listed_platform_is_its_own_registrable`, `tenancy_file_is_never_an_app_asset`); revisión una a una =
  confirmación y las 6 webs de desinformación de uBlock: **retiradas por la enmienda 70** (D1, uBlock fuera de la V1;
  FP-2 prueba `one_by_one_basis_is_refused`); regla 5 nunca en `ads`/`trackers` → FP-2
  (`popularity_rule_never_applies_to_ads_or_trackers`); FP-0b → el analista, no es tarea; sus cifras van a FP-6.
- **§66.3** prevención: (1) → FP-6 Paso 5 (puerta de salida); (2) `recovery_publish_still_runs_the_fp_gate` → FP-4;
  (3) vectores (los 90 de FP-0) y canarios → FP-4; (4) `cross_check_sources.py --measure` → FP-4,
  `danger_source_changed_without_new_measurement` → FP-2, pregunta fija de revisión → Restricciones globales; (5) más
  de 3 reglas de sufijo → FP-3; (6) release viva al empezar cada ejecución → FP-4.
- **§68.2** (fusible de 7 días, llegado mientras se escribía esta enmienda): la Tarea 24 no depende de ninguna
  publicación y el producto **no** tiene forma de falsear la hora; listas de prueba generadas y firmadas en la misma
  ejecución, aserción previa de «listas de prueba y al día», `old_lists_never_show_no_match_end_to_end` → **Tarea 24**
  (Pasos 0 y 2b). **§68.4** «listas publicadas como mucho 6 días antes de compilar la release» → Tarea 25 Paso 4
  (elemento de la puerta de la V1, Plan 6).

**Dictámenes §69 y §70 (enmienda 66)** y su sitio:
- **Titular (2026-12-20), literales:** «No quiero meterme en líos, y menos en lios legales, si tienes que echar atrás
  hazlo»; P1 «Sí»; «seguridad.egt17baa@gmail.com»; Q1 «Sí»; Q4 «Decirlo y seguir» → cabecera. Q2 y Q3 cerradas por el
  director sin preguntar (§69.1): las cinco listas de voluntarios siguen fuera (FP-R) y el tipo neutro «App de
  vigilancia del móvil» no se construye en ningún plan salvo que el titular lo pida.
- **§69.1** ronda 3 del abogado aceptada (C1–C8, nueve textos): copia sin cambios → Tarea 1 Paso 0; formulario sin
  texto libre y cabecera literal (C1, C3, C7) → FP-5a; título fijo, bloqueo al cerrar, etiqueta para la revisión
  semestral, T9 (C3–C6) → FP-5b, FP-5d. **Hashes: el canal de la V1 cubre solo dominios** y el §4.7 de
  `fuentes-de-datos.md` pierde la promesa de confirmación humana → Tarea 1 Paso 4 (texto del director, que el abogado
  lee en la Tarea 19). **Vía formal: una constante** y `formal_route_placeholder_is_not_published` → Restricciones
  globales, FP-5a; inclinación a retirar ante una reclamación formal → Restricciones globales, FP-5d.
- **§69.2** FP-0b: el residuo de R-133 con su redacción («lo que impide que se repita… no es la regla 5») → FP-6 Paso
  2; segunda referencia para nombres que no son webs y la línea del abogado sobre Tranco → Restricciones globales,
  Tarea 15; `storage.googleapis.com` en el fichero de multiinquilino, **sin líneas comodín** → FP-1 Paso 1b; coste de
  la regla 5 en `cert-polska` (unas 60–100 de 131 162) → FP-6 Paso 2; canarios de popularidad con suelo del **90 %**
  → FP-2; `fp0_regression.tsv` con **nombre y regla esperada** (más la columna de lo que hizo CrUX 2026-11), sin
  dónde estaba listado, leído por el abogado en la Tarea 19 → FP-4, Tarea 19.
- **§69.3** hotfix: fuera de este plan (coordinador); el §6.3 del abogado y las otras cuatro fichas → Tarea 1; §6.2,
  §6.4 y §6.5 en la rama → Tarea 1 Paso 1, FP-R Paso 3b.
- **§69.4 y §70.3 (Q4 «Decirlo y seguir»)** → Restricciones globales (Invariante 1), Punto de revisión 8, **FP-7**
  (escudo, tarjeta, motor, cuatro de las seis pruebas y la representación de cada caso con `fichero:línea`), Tarea 20
  (la ranura llega al motor, notas del informe), Tarea 22 (`no_list_note_is_shown_under_every_heading`), FP-3 (el
  campo `withheld` del manifiesto). Texto (k): «Sin lista disponible: %1$s» / «No list available: %1$s». Con FP-7
  hecha, la comprobación 14 de D1 puede pasar con las listas de `main` (§70.3.5; R-138). README y texto de la tienda:
  cobertura mínima de dominios de malware en la V1 (**enmienda 70: sin lista de dominios de malware**) → FP-6 Paso 2. **`EngineSmokeTest` sin contar listas** → **Tarea
  0d**.
- **§69.5** enmienda 65 aceptada: (i) con la guarda del mes futuro → FP-2; (j) con la comprobación del SHA-256 y T9 →
  FP-5b; (k) → FP-7; (l) **retirada** (resuelta por Q4, abajo).
- **§70.1** regla nueva (una subida con texto sobre terceros espera la lectura pendiente del abogado) → Restricciones
  globales (Commits), Plan de subidas; traer `main` tras el merge del PR #4 → **Tarea 0c**, antes de FP-R.
- **§70.2** `core` rojo de `main` (R-139): ninguna tarea; la rama ya tiene `serde_json` 1.0.157 y `serde` 1.0.230.
- **§70.4** CrUX aprobada: FP-2 Paso 6 sigue; `et-open-phishing` espera la línea de Tranco (dada, §77) → Tarea 15
  (`ublock-badware`: fuera de la V1, enmienda 70); `FORMAL_ROUTE = "seguridad.egt17baa@gmail.com"`, FP-5a desbloqueada → FP-5a; elemento de la puerta de
  la V1 «un mensaje de prueba a la dirección y el titular dice que lo vio» → FP-6 Paso 5.

**Dictamen §72 (enmienda 67)** y su sitio: las cuatro decisiones del planificador de la enmienda 66 ((m), `withheld`,
`ActiveLists.named`, la cabecera literal) **aceptadas**. (1) `withheld` en todo lector, una prueba cada uno → FP-3
(`korin`, `fetch_snapshot.py`, `publish_lists.py`, `check_notice_covers.py`), FP-7 (`SignedManifest.kt`), FP-5b
(`read_release`). (2) `HoldClass` permiso/sospecha, fallo cerrado por sospecha →
FP-3, Restricciones globales (Vigilante). (3) **retirado por la enmienda 70** (§80.1, D1: uBlock fuera de la V1; las
marcas, `review_pending` y `over_reviewed_cap` no se construyen). (4) Tarea 0c Pasos 2–5. Pequeño: la frase de `phishing` de
`MALWARE_WITHDRAWAL_NOTE` → FP-R Paso 3b.

**Dictamen §73.3 (enmienda 68):** **retirado entero por la enmienda 70** (§80.1, D1); quedan sin sitio la marca, las
seis webs de desinformación, el anexo y la frase de uBlock del manual (FP-5d).

**Dictámenes §75.3 y §76 (enmienda 69)** y su sitio: los tres dictámenes no publicados, la ronda 3 byte a byte y
`fuentes-de-datos.md` §10–§12 → Tarea 1 Paso 0 y Ficheros, cabecera (Spec y Correspondencia); citas del «segundo
dictamen» y del dictamen de C0.2 → remiten a la §10 (Tarea 1, FP-R, FP-1 a FP-5d, Tareas 15–17, orden y Plan de
subidas); regla de los dictámenes y precisión del §70.1 → Restricciones globales; notas del implementador de la Tarea 1
→ Tarea 15 (errata de ET), Tarea 13 Paso 3b (tres textos de `LICENSES/` en los activos), Tareas 16 y 17 (descargas de
Zscaler y jcoscia en la CI), Tarea 4 (versión y SHA-256 de confusables), Tarea 16 (número y fecha de la revisión de
uBlock: **retirado, enmienda 70**).

**Dictamen §80 (enmienda 70)** y su sitio:
- **Titular (2026-12-20), literales:** D1 «Fuera de la V1»; D2 «Fuera de la V1»; D4 «Cada mes»; D5 «Retirar
  primero»; D3 y D6 como recomendó el abogado → cabecera. La revisión del abogado es privada para siempre (§76): su
  título y SHA-256 van a la §10.7 de `fuentes-de-datos.md` y a `unpublished_opinions_are_not_in_the_repository`
  (Tarea 1b); ningún texto del plan cita su columna «Problema».
- **§80.1** D1 retira el §72.3 y el §73.3 (y la frase del §66.2 «revisión una a una = confirmación») → Restricciones
  globales, FP-2, FP-3, FP-5d, FP-6, Tarea 16, `check_spdx_headers.py` sin `data/revisadas/`; D2 → Restricciones
  globales, Tareas 15 y 17, FP-1 (`subdomains_only` no se construye: no tiene otro usuario); `malware` sin fuente,
  `MALWARE_WITHDRAWAL_NOTE` sin cambios, §78.3 nulo para la V1 → cabecera, FP-6, Punto de revisión 8; coste de D5 →
  Restricciones globales (Vía formal), FP-5d.
- **§80.2** (1) → Tarea 16, FP-2, FP-3, FP-5d, FP-6 Paso 3, FP-R (`OUT_OF_V1_SOURCES`); (2) → Tareas 15 Paso 1 y 17,
  FP-1, FP-3 (tope del grupo para cinco, valor del director en FP-6), orden; (3) → **FP-R** (paso Echap con
  `scripts/check_echap.py` y sus dos pruebas, `NOTICE`/`README.md`, `norwegianlist`, §4.3 y ficha en el mismo
  commit), Tarea 13 (frase corregida); (4) → **Tarea 13** (`entries-<kind>.txt`, tres pruebas, §10.8, R-145), FP-4
  (`--dump-entries` reescrito); (5) → Restricciones globales, **FP-3** (dos pruebas), FP-4, FP-6 Paso 3; (6) →
  **FP-5c** (línea de reclamación formal sin caducidad, referencia sin nombre, cuenta en el resumen), **FP-5d**
  (retirar primero; definición del abogado; respuesta fija), FP-1 (formato de la referencia); (7) → FP-5b (relación
  mensual, relectura, vigilante de 45 días), FP-5c, FP-5d (sesión sin poder en el flujo, registro fechado), Tarea 1b
  (§4.2), FP-6 Paso 5 (puerta); (8) → **FP-1** (`NOTICE` con comodines, tres filas del §12); (9) → FP-2 Paso 6
  (fichero más reciente y declaración de licencia de Google), Tarea 15 Paso 2 (base jurídica y sexta condición),
  Tarea 1b (§10.2, §10.6); (10) → **Tarea 19**; (11) → **Tarea 23b**; (12) → **Tarea 14**.
- **§80.3** → **Tarea 1b** (dos commits; lo que no entra en ella, en su tarea de código). La pregunta al abogado sobre
  `main` (las frases viejas de I-5 y M-15) ya tiene respuesta en la adenda de su revisión privada (recomienda esperar
  al PR de la V1, con retirada el mismo día si alguien protesta y, en ese PR, sacar del árbol el dictamen del
  2026-12-06 con su fila en la §10.7): **la decide el director**; el plan no la coloca hasta entonces.
- **§80.4** → orden y Arranque: Tareas 6–10 no esperan; la Tarea 1b puede empezar; FP-R, 11–18, FP-1 a FP-6, 19 y
  23b esperan al merge de esta enmienda.
- **§80.5** puerta de la V1: arranque de la revisión mensual sin el titular y las dos pruebas de R-143 en verde →
  FP-6 Paso 5; paquetes de fuente en cada release del APK (R-145) → Tarea 25 Paso 4 (ya estaba, §63.1 nota 8).
- **§80.6** lo dice el director al titular; ninguna tarea.
- **Nota pendiente (coordinador):** la Tarea 0d-bis está **hecha** (6bc26e9, 4ecfcfe): `FilterEndToEndTest` espera
  exactamente los tipos que nombra el manifiesto instalado verificado. FP-7 **no** la lista como trabajo propio; al
  cambiar `FilterState` la mantiene correcta (FP-7 Paso 3b).

**Dictamen §81 (correcciones a la enmienda 70)** y su sitio: (n), (o), (p), (q) y (r) **acordadas**; (o) con
`growth_alarm` en las fuentes de `hosting` (valor del director en FP-6) → Tarea 15, FP-3 (corrección 8); (p): la
Tarea 1b escribe el SHA-256 del fichero en el momento del commit (hoy `e471e0ba…6cade`) y **desde ese commit el
fichero privado queda congelado** (una adenda posterior es otro fichero privado con su fila) → Tarea 1b; (q): el
abogado coteja el art. 9 de la Ley 3/1991 con el texto oficial al escribir la frase y lo dice en su informe → Tarea
1b. Correcciones: (1) commit 2 de la Tarea 1b sin esperar a la Tarea 19 → Tarea 1b, tabla, Plan de subidas; (2)
`check_echap` con las comprobaciones que valen para `hashes`, nombre verdadero del paso y prueba estática contra el
§4.3 → FP-R; (3) `retirada:<AAAA-MM-DD>-<n>` y `no_lapse_lines` → FP-1, FP-5c, FP-5d, Restricciones globales, Tarea
19 (Enmienda 73, §94.5: la misma forma para toda retirada del proyecto.); (4) un hash truncado no es anonimato → Restricciones globales, FP-3; (5) **Tarea 0e** (R-146) → nueva tarea, cada
paso «en CI» de prueba de listas, orden, Plan de subidas, FP-6 Paso 5; (6) dictamen del 2026-12-06 fuera del árbol →
Tarea 1b commit 1; (7) pasada del §76 por personas y proyectos → Tarea 25 Paso 3; (8) → Tarea 15, FP-3. §81.5
(`main`, «Sí, así» del titular; el parche del coordinador): fuera de este plan.

**Dictamen §87 (enmienda 71, el QR con la cámara)** y su sitio:
- **Decisión del titular del 2026-12-20** (sus palabras, solo en el bloque «Enmienda 71» de la cabecera y en el §10
  de la spec) → cabecera, spec §1, §3, §4, §8, §9, §10 y §13.5 (historia conservada).
- **§87.1** `:scan` (ni `:analyzer` ni el principal; si la biblioteca no puede, vuelve al director) → Tarea 21b,
  Arquitectura, Restricciones globales (Procesos).
- **§87.2**, cada condición con sus pruebas (los nombres, en la Tarea 21b y donde se dice):
  (1) solo el principal construye el grafo → Tarea 21b `graph_is_built_only_in_the_main_process`,
  `scan_process_starts_nothing_on_create`; Tarea 24 `scan_process_holds_nothing_of_the_graph`;
  (2) matar `:scan` → Tarea 24 `killing_scan_process_mid_scan_keeps_protection_up`;
  (3) puerta estrecha → Tarea 21b `journeyapps_imported_only_in_the_scan_zxing_package`,
  `scan_capture_activity_named_only_in_its_package`, `capture_activity_is_not_exported_and_runs_in_scan`; Tarea 22
  `live_scan_is_launched_only_by_the_scan_button`; Tarea 23 `no_system_entry_starts_live_scan`;
  (4) texto no fiable, 4 096 bytes, la misma vía → Tarea 21b `live_payload_over_4096_bytes_is_too_large_never_cut`;
  Tarea 22 `live_text_goes_to_check_qr_like_image_text`, `live_result_shows_the_content_read`,
  `no_open_link_action_anywhere`;
  (5) Invariante 1 → Tarea 21b `every_result_code_maps_to_exactly_one_live_result`; Tarea 22
  `every_non_text_live_result_is_not_read_never_a_result`;
  (6) la misma lectura → Tarea 21b (enmienda 72, §92.2: en la vista de la actividad) `launch_intent_is_explicit_with_no_extras`,
  `hostile_launch_extras_do_not_change_the_wiring`, `capture_view_reads_qr_normal_and_inverted_only`,
  `live_decoder_reads_only_inside_the_frame`, `live_and_image_paths_read_the_same_codes`; límite de dos códigos →
  Tarea 25 Paso 4 (lista R);
  (7) nada se guarda → Tarea 21b `live_scan_asks_for_no_image_and_no_beep`, `only_text_and_format_cross_to_main`,
  `result_image_path_is_ignored`,
  `capture_window_is_secure_and_not_in_recents`, `no_camera_foreground_service_type`; Tarea 24
  `live_scan_leaves_no_file_behind`, `camera_is_released_when_capture_leaves_the_screen`;
  (8) permiso al tocar, botón solo con cámara, caída a imagen → Tarea 21b
  `capture_without_permission_returns_no_permission_without_asking`, `camera_features_are_never_required`; Tarea 22
  `scan_button_absent_without_camera_feature`, `scan_tap_asks_camera_permission_before_the_scanner`,
  `denied_permission_falls_back_to_picker`, `permanently_denied_falls_back_without_asking_again`,
  `camera_error_falls_back_to_picker`; Tarea 24 `camera_granted_reaches_the_capture_screen_in_scan`,
  `camera_denied_falls_back_to_picker`, `camera_denied_for_good_falls_back_to_picker`,
  `no_camera_row_never_gives_a_result`;
  (9) la vía de la imagen no cambia → Tarea 21b `zxing_imported_only_in_analyzer_and_scan_zxing`, las pruebas de la
  Tarea 21 sin tocar y verdes, y ningún cambio bajo `analyzer/` en el diff de la 21b.
- **§87.3** dependencia fijada por hash, `core` forzado, comprobación previa al director, `check_apk_manifest`,
  vigilancia y puerta de OSV → Tarea 21b Paso 0 y Pasos 1–4, Tarea 25 Paso 4 (`release-gate.toml`).
- **§87.4** emulador (qué filas tienen cámara), fotogramas fabricados, un intento con la escena virtual, D1 →
  Tarea 24 Pasos 0b y 1c, Tarea 21b, Tarea 25 Paso 4.
- **§87.5** textos (Tarea 19), `docs/android.md` y `README.md` (Tarea 21b Paso 3b, con las frases que cambian), toda
  frase «no pide cámara» del repositorio (la enmienda 71 cambia las de la spec y del plan; no hay otra en
  `docs/`, `README.md`, `NOTICE` ni en los textos de la app: búsqueda del 2026-12-20, la repite el revisor de la 21b),
  Plan 6 (declaraciones de datos de la tienda) → Tarea 25 Paso 4; antivirus de apps que se deja fuera
  (`apps/AppScanner.kt:380, :538`) → lista R, Tarea 25 Paso 4.
- **Fuera de este plan:** el pliegue al director del diff de la enmienda (lo lleva el coordinador).

**Dictamen §90 (enmienda 72, carriles en paralelo)** y su sitio: §90.1 (carriles R, S, C y L, su orden, la Tarea
11 repartida, la 12 detrás de FP-3, 24 y 25 al final y solas; ruta crítica) → «Orden de ejecución y dependencias»;
§90.2 (dependencias) → el mismo párrafo, con las del orden anterior que siguen pendientes; §90.3 (lotes) → el mismo
párrafo; §90.4 (guardas) → el mismo párrafo y el Plan de subidas (puerta local en la cabeza integrada); §90.5
(subidas) → Plan de subidas. Ninguna tarea cambia. **Fuera de este plan:** la lista de quién tiene cada fichero común
y la integración de los carriles en `plan-5c` (las lleva el coordinador); el pliegue del diff al director.

**Dictámenes §91 y §92 (correcciones de la enmienda 72)** y su sitio: §91.1 (1) lectura elemento a elemento y lo
que cada subida lee siempre, (2) lo que espera al abogado no se integra, (3) evidencia solo de CI del carril C →
Plan de subidas; (2) también → orden (carril L lee primero los textos de FP-7 y de la cámara); §91.2 → Restricciones
globales (`fuzz-smoke`: bins, seis aceptados, `check_qr` y `jni_check` debidos); §91.3 → ninguna tarea (titulares
aceptados; el último commit aparte de la Tarea 13 es la forma «va el último» del §90.4(2); **el tope de AdGuard es del
director en FP-6: hasta entonces ningún código ni documento lleva un número**; el título «fixup! …» de 8211f6a, sin
acción). §92.1 → Tarea 21b Paso 0 (hecho; hashes; defecto de verificación) y Tarea 25 (lista R, R-151); §92.2 (1)–(7)
→ Tarea 21b (Interfaces y Paso 1, una prueba por condición); §92.3 → Tarea 21b (R8, manifiesto, licensee) y
`check_apk_manifest.py`; §92.4 → orden (dependencia nueva), Tarea 19 (confirma la identidad de los textos de la
cámara), Plan de subidas (defectos de la primera matriz con la 21b), Tarea 21b Paso 4 y Tarea 25 Paso 4 (D1).

**Dictámenes §93 y §94 (enmienda 73)** y su sitio: §93.1 (nivel «Precaución», tres señales, coincidencia, datos) →
spec §2.3, §3 y §10; **Tarea 10b** (señales, `fold_for_match`, `item_spans`, orden de los commits); Tarea 14 (dos
commits, `names`/`names_cased`, marcas en español primero, `tr.ee`); FP-4 (`MUST_HAVE_SHORTENERS`); §93.2 (prueba de
oro en tres capas, corpus del carril S, 10 + 10 del revisor, fuzz `check_message`, `asks_action` separable) → Tareas
10b, 14 y 24, Restricciones globales (`fuzz-smoke`), Tarea 25 Paso 1; límites aceptados → Tarea 25 Paso 4 (lista R);
§93.3 (carril R2, dependencias, carril L) → orden, Tareas 19, 20, 22 y 24, `docs/formats.md` (Tarea 10b, el último);
§93.4 → Tarea 15 (ET primero) y orden (estudio de los carriles S y L, R-154). §94.1 → Restricciones globales, FP-7,
Tarea 22 (literal «Webs de malware»; la prueba de FP-7 formatea el recurso); §94.2 → Tarea 19 (un texto `hosting`
conjunto; el motor no se parte); §94.3 → Tareas 19, 22 y 23b (`check_list_sources`, `check_list_sources_date_only`,
`manifestSources`); §94.4 → Tareas 19, 22 y FP-7 (`lists_phishing_scope`, `phishing_scope_text_pins_phishing_sources`);
§94.5 → FP-5c, FP-5d y «Qué espera a quién» (**pendiente del abogado**); nota técnica de T7 → FP-5b y FP-6 Paso 5;
recomendaciones al titular (respuesta automática; «retirar primero» solo en las listas de peligro) → fuera de este
plan (las lleva el coordinador). **La dirección real del SMS del titular no está en ningún fichero**: la prueba de oro
usa una marca y un acortador inventados (§95.1).

**Dictamen §95 (correcciones de la enmienda 73)** y su sitio: §95.1 (ningún nombre de entidad real en un mensaje de
estafa fabricado; la frase del titular, solo su última parte) → cabecera, spec §2.3 y §10, Tareas 10b, 14 y 24; §95.2
(`brand_in_path` devuelta al abogado) → Tareas 10b y 19; §95.3 (organismos públicos, salud, ferrocarril, aeropuertos
y metros, con las nueve condiciones del abogado) → Tarea 14; §95.4 (regla 7) → FP-1 (texto (d)), FP-4 (`measure`),
FP-5b (vigilante), FP-5c (texto (e) ajustado), FP-5d (mirada de 7 días, texto (f), (j) para `fuentes-de-datos.md`
§4.2), Tarea 15 (ensayo de admisión), Tarea 19 (texto (g)), Tarea 25 (lista R), notas de historia (h) e (i); §95.5 →
Tarea 15 y «Qué espera a quién». Los textos (a) y (e) del abogado, ajustados para no prometer los 7 días, vuelven a
su lectura; las pistas del abogado para su segunda pasada (centros de ciberseguridad vasco y del sector público,
fuentes públicas de CIRCL) están sin comprobar.

**Dictamen §96 (correcciones 2 de la enmienda 73)** y su sitio: (1) → Tareas 10b (`must_have_brands_are_in_marcas`)
y 14 (`MUST_HAVE_BRANDS`), cabecera y FP-4 (sin razón junto a `tr.ee`); (2) → FP-5b (`read_release`,
`watchdog_relisted`) y FP-5c (`source-counts.json`); (3) → FP-5b, FP-5c y FP-5d; (4) → Tarea 10b (columna `expected`);
(5) → Tareas 10b y 14; (6) → Tarea 10b (lector y coincidencia) y Tarea 14; (7) → Tareas 10b, 19 y 22; (8) → orden;
(9) → Tarea 10b. §96.2: (a), (c), (e) confirmadas; (b) y (d) corregidas arriba. §96.3: `brand_in_path` aceptada →
Tareas 10b y 19; (a′), R6′ y R8 aceptados; (a″) → FP-5d; (e′) y R9 los vuelve a redactar el abogado con el disparo
«total > 0»; INCIBE → Tarea 15. §96.4 sigue abierto (humo de fuzz debido, excepciones de los corpus, valores de FP-6,
cuarta matriz sin leer).

**Dictámenes §82.2, §85, §86.3 y §88 (pliegues de la enmienda 71)** y su sitio: §82.2 (sin `upload-artifact`; «como
`lists.yml`» = todo paso y bandera) → **Tarea 0e, registrado y hecho**; §85.4 → Tarea 25 Paso 3; §85.1–§85.3 (el commit
de `progress.md`, hecho en 4ade6ba) → ninguna tarea; §86.3 → Restricciones globales (`fuzz-smoke`), Plan de subidas,
Tarea 25 Paso 1; §86.4 → fuera del plan (lo lleva el coordinador); §88.1 → Tarea 0e (R-146 cerrado), FP-R Paso 4 y
Plan de subidas (líneas por fuente), FP-6 Paso 5 (pregunta abierta de la merma y el suelo); §88.2 → Restricciones
globales (puerta Rust local); §88.3 → ninguna (m5 aceptado); §88.4 → FP-7 y FP-6 Paso 5 (regla m2). **Revisión de
la Tarea 9 (decisiones del coordinador, `review-t9.md`):** contraseña wifi en toda la salida → Tarea 9
(`wifi_password_redacted_in_every_form`, `text_after_wifi_terminator_stays_wifi_and_goes_to_links`); campos repetidos
→ Tareas 9, 10 y 20 (`repeated_qr_fields_keep_every_value` en cada una).

**Decisiones del planificador en la enmienda 71, para el director:** (s) **`TooLarge` y no recorte:** el §87.2.4 dice
«cut at 4 096 bytes»; el plan lo lee como el límite de la vía de la imagen (`payload_over_4096_bytes_is_too_large`):
más de 4 096 bytes ⇒ `TooLarge`, nunca un texto recortado y analizado (un QR recortado podría perder justo el
dominio y salir «Sin coincidencias», Invariante 1). (t) **Caída a la imagen sin abrir el selector solo:** la pantalla dice
la frase de caída y deja a la vista «Elegir imagen con QR»; no abre el selector por sí misma (ninguna acción
automática). (u) **Tres `uses-feature`**, no solo `camera.any`: sin declarar `android.hardware.camera` y `.autofocus` como no obligatorias, `CAMERA` las implica obligatorias y un
móvil sin cámara no podría instalar la APK desde una tienda que filtre. (v) **`FLAG_SECURE` y fuera de Recientes** en
la actividad de captura, por el §87.2.7. (w) **El permiso lo comprueba también `:scan`**
antes de abrir la cámara: sin él devuelve `NoPermission` sin pedirlo (la biblioteca lo pediría desde `:scan`, contra
el §87.2.8). (x) **Error de cámara distinguible** con un `CaptureManager` propio que sustituye el diálogo de la
biblioteca; si la 4.3.0 no lo permite (Paso 0 lo dice), el error llega como `Cancelled` («no se ha leído», sin frase
de caída) y se anota. (y) **Cámara en el emulador** fijada por fila con una clave de matriz (Tarea 24 Paso 0b); **corregida
por el §89.4:** 34, 35 y 37.2 `emulated` (34 y 35 llevan la puerta del §61.1), 37.0 `virtualscene` (el intento del
§87.4), 36 `none` (la fila sin cámara); la opción entra en **su propio commit**. (z) **§89.3 (contraseña wifi que
parece una dirección):** la «señal sin contenido» es un problema nuevo del motor, `IssueCode::WifiPasswordHoldsAddress`
(código `wifi_password_holds_address`, sin `part` ni texto): un problema hace `complete` falso y el nivel nunca es
`NoMatch` (`Unchecked`, «No se pudo comprobar del todo»; con una «Precaución», `CAUTION_INCOMPLETE`; «Peligro» sigue
«Peligro»), que es el nivel existente que dice «no comprobado del todo». Tareas 9, 10, 19, 20 (R-04) y 22.
**Confirmadas por el director (§89.1):** (s), (t), (u), (v), (w); (x) aceptada tal cual (si el gancho de la 4.3.0 no
existe, el informe del Paso 0 lo dice y el director decide qué afirma `camera_held_by_another_app…`).

**Qué espera a quién (enmienda 66; FP-2, FP-3, Tarea 16 y 0c ya no esperan a los cambios del §72):**

| Espera | Qué | Lo demás de la tarea |
|---|---|---|
| **Merge del PR #4 en `main`** (titular, «Squash and merge») | Tarea 0c; FP-R empieza después de ella | — |
| **Merge de la enmienda 70** (§80.4) | FP-R, 11–18, FP-1 a FP-6, 19 y 23b | Tareas 6–10 y la Tarea 1b no esperan |
| **Tarea 0e, primera ejecución** (§81.3.5) | todo paso de prueba de listas en CI, FP-R Paso 4 el primero | — |
| **Abogado, línea sobre Tranco** (§69.2) | **dada** (§73.2, §77; sexta condición, enmienda 70): `et-open-phishing` se mide con ella (Tarea 15) | — |
| **Abogado, lecturas pendientes** (Tarea 19) | la **subida** de `fp0_regression.tsv` (FP-4), del §4.7 nuevo (Tarea 1), de los textos nuevos de FP-7, de la definición de reclamación formal y los textos de la revisión mensual (FP-5b, FP-5d) y de las frases de la Tarea 23b (regla del §70.1) | el commit local no espera |
| **Abogado** (§80.2.6) | la definición de «reclamación formal» (FP-5d) | el resto de FP-5d no espera |
| **Director** | valores de FP-6 (alarmas con FP-0b; tope del grupo `adguard` para cinco secciones); las adiciones registrables a nunca bloquear (FP-4); una segunda compilación del APK para `old_lists_never_show_no_match_end_to_end` si hiciera falta (Tarea 24) | — |
| **Titular** | elemento de la puerta de la V1: dice que vio el mensaje de prueba (FP-6 Paso 5) | — |
| **Director, comprobación previa de la dependencia** (enmienda 71, §87.3) | todo el código de la Tarea 21b (su Paso 0 va antes y se para); **hecha y aceptada (§92.1)** | el resto del plan no espera |
| **Abogado, §94.5 y §95.4** (contestado; falta su relectura de los textos (a) y (e), ajustados sin plazo público) | la **subida** de FP-5c y de FP-5d | los carriles no esperan |
| **INCIBE, autorización escrita** (§95.5, §96.3; el titular decidió pedirla; la redacta el abogado y sale del buzón del proyecto; con el silencio no entra nada; se vuelve a mirar solo si INCIBE la niega o no contesta en 30 días) | que una fuente de INCIBE entre en una lista (nada entra hoy) | nada espera |
| **Carril L, tres frases de las señales del mensaje y redacción del método de los datos de marcas** (§93.3) | toda subida que las lleve (Tareas 10b, 14 y 19; §91.1(2)) | el trabajo local no espera |
| **Director, excepciones de los corpus y de los 10 + 10 del revisor** (§93.2) | el cierre de la Tarea 10b; el corte de `asks_action` si no pasa la puerta | `brand_named_elsewhere` y `brand_in_path` no esperan a `asks_action` |
| **Carril L, lectura de los textos de la cámara** (§92.4) | la integración en `plan-5c` y la subida de la 21b (§91.1(2)) | el trabajo de la 21b en la rama del carril no espera |
| **Director, diff de la enmienda 71** | el merge de la enmienda | las Tareas 9 a 20 no esperan |
| **Director, diff de la enmienda 72** (§90) | el merge de la enmienda | los carriles no esperan: R 10, S 13, C 21 y el Paso 0 de la 21b, L |
| **Abogado** (Tarea 19, enmienda 71) | la **subida** de los textos del permiso, las dos frases de caída y la de privacidad (`README.md`) | el commit local no espera |

Q1, Q2, Q3, Q4, P1 y la ronda 3 del abogado ya no esperan: contestadas o cerradas (arriba).

**Preguntas al director (decisiones del planificador; (i), (j) y (k) acordadas en el §69.5, (l) retirada):**
(i) el mes del dato de CrUX: la compilación lista `data/global/` del volcado por la API de GitHub, toma el
`AAAAMM.csv.gz` más reciente y descarga **ese** fichero (no `current.csv.gz`, que no lleva fecha); listado ilegible ⇒
falla cerrada; **guarda del §69.5: un mes del dato posterior al mes en curso ⇒ falla cerrada** (FP-2); (j) el flujo
de avisos responde «qué lista y qué fuente» buscando el nombre en las listas publicadas con un lector KFL2 en Python
(biblioteca estándar, vectores generados por `korin-cli`) y nombrando las fuentes de ese tipo según
`list-licences.json` de la release; no se publica ningún índice nuevo nombre → fuente; **condición del §69.5: el
lector comprueba el SHA-256 de cada lista contra el manifiesto; un desajuste o un formato desconocido ⇒ T9** (FP-5b);
(k) texto «Sin lista disponible: %1$s» / «No list available: %1$s» (FP-7); (l) **retirada:** el titular contestó Q4
«Decirlo y seguir»; la regla del §70.3 sustituye el conflicto (FP-7, Tareas 20 y 22). **Nueva (m), para el director:**
T9 del abogado dice «no se descarga o no verifica su firma»; el lector en Python con la biblioteca estándar no
verifica Ed25519, así que el plan toma `manifest.json` de la release de `main` y compara los SHA-256 (condición del
§69.5) sin verificar la firma; si el director quiere también la firma, es la herramienta `korin` compilada en el
flujo (más superficie) u otra enmienda.
**Decisiones del planificador en la enmienda 70, para el director:** (n) «semestral» pasa a mensual en todo lo que
es la revisión de los avisos que siguen listados (`sigue-listado`, regla 7); la revisión **semestral de licencias y
README** de las fuentes (§4.3 y las condiciones (g) de las fichas) y la de las fuentes de *hashes* del §4.7 («cada
seis meses») **no cambian**, porque D4 trata solo de los avisos; los nueve textos T ya dicen «revisión periódica» y no
cambian. (o) «`hosting` en el grupo (c)» (M-14) se lee como la clasificación legal del §10.5 (C0.2.c), que la Tarea
19 anota; en la compilación `hosting` **sigue sin pasar** por las reglas del grupo (c) (la regla de apex de plataforma
quitaría las propias entradas de la lista); si el director quiere su alarma de crecimiento, es un valor de FP-6. (p)
El SHA-256 de la revisión privada que da el §80 (53196738…ca788) **no** casa con el fichero de hoy
(`e471e0ba…6cade`, probablemente por la adenda añadida después); la Tarea 1b escribe el del fichero en el momento
del commit y lo dice en su informe; el director confirma. (q) M-17 en su forma sin nombres es la que el propio
abogado da en el §5 de su revisión (frase española intacta, la de EE. UU. sin los pleitos). (r) La relación mensual
de FP-5b nombra los avisos por **número**, sin dominios, y el registro fechado de la revisión da solo cuentas.

**Arranque (§69.5, §70; enmienda 66):** pueden empezar, además de lo ya abierto (0, 0b, 2–14, 21), la Tarea 0d,
Tarea 1, FP-1 a FP-5d, FP-7 y FP-2 Paso 6. La Tarea 0c espera el merge del PR #4 y FP-R va después de ella. Siguen
esperando lo que dice la tabla, FP-6 Pasos 1–4 (valores del director tras FP-0b) y las Tareas 15 a 18 detrás de FP-1
a FP-4. **Enmienda 70 (§80.4; sustituye a lo anterior donde choque):** hechas 0, 0b, 0c, 0d, 0d-bis y 1; siguen
abiertas 2–10 y 21, y la **Tarea 1b** puede empezar ya (su commit 1 va en la siguiente subida); **FP-R es la
siguiente tarea de datos**, y FP-R, 11–18, FP-1 a FP-6, 19 y 23b esperan al merge de esta enmienda. **§81:** la
Tarea 0e va antes de FP-R. **Enmienda 71:** la Tarea 0e está hecha (a3f5f79..03f7dff) y su primera ejecución
aceptada (§88.1, R-146 cerrado); la **21b** va entre la 21 y la 22 y su Paso 0 espera la palabra del director.
**Enmienda 72 (§90; sustituye a lo anterior donde choque):** el arranque y el orden son los de los carriles del
párrafo «Orden de ejecución y dependencias»; empiezan ya R: 10; S: 13; C: 21 y el Paso 0 de la 21b; L.

---

### Task 0: Auditoría previa (dependencias, ganchos y fuentes sin confirmar)

**Spec:** §8, §10, §13.1. Skills: `desarrollo-movil-senior`, `doctor-rust-phd:doctor-rust`,
`abogado-digital:propiedad-intelectual-ia`.

**Ficheros:** crear `docs/superpowers/handoff/sdd-plan-5c/auditoria-previa.md`.

**Interfaces:** ninguna de código. Produce: versiones fijadas de `idna` y de `com.google.zxing:core`, el árbol de
indirectas de `idna`, y la lista de candidatas «necesita aprobación del usuario» (se espera vacía).

- [ ] **Paso 1: `idna`.** Última versión estable (crates.io y el repositorio servo/rust-url); `cargo tree -e normal`
  de una prueba en el scratchpad con `idna` y su `idna_adapter` por defecto; licencia de cada indirecta contra la lista
  de indirectas permitidas y `core/deny.toml`; tamaño que añade a `libkorin_jni.so` (arm64, release). Se anota.
- [ ] **Paso 2: ZXing.** Última `com.google.zxing:core` estable en dos fuentes (`maven-metadata.xml` de Maven Central y
  las releases de zxing/zxing); confirmar Apache-2.0, ninguna dependencia transitiva, y que `DecodeHintType.ALSO_INVERTED`
  y `QRCodeMultiReader` existen en esa versión. Se anota; la entrada de `verification-metadata.xml` la genera la CI.
- [ ] **Paso 3: Photo Picker.** Confirmar que `ActivityResultContracts.PickVisualMedia` está en `activity-compose`
  1.13.0 (ya dependencia): sin artefacto nuevo.
- [ ] **Paso 4: Fuentes sin formato confirmado.** Para Zscaler `threatlabz/iocs` y jcoscia, leer la descarga
  documentada y anotar URL exacta, formato y si pide cuenta o clave. **Una que pida cuenta, clave o registro se para**
  («necesita decisión del titular»: una clave sería un secreto del canal). NetAPI queda fuera definitivamente
  (titular, 2026-12-20; §63.1 nota 10, sin objeto): si ya se anotó, se deja como dato, sin consecuencia.
- [ ] **Paso 5: Commit** `chore: plan 5c pre-flight (idna, zxing, picker, unconfirmed source formats)`.

---

### Task 0b: Base del 5c — cierre del 5b en la rama, límite 12 para la V1 y deuda o-3 del arnés

**Por qué aquí:** el límite 12 aceptado para la V1 va en el **primer commit de documentos del 5c** (§63, titular
2026-12-19T23:55Z), y o-3 (ORD-4405) va con el **primer commit del arnés del 5c** (§63.6). `plan-5c` sale de `c9fcf0d`
y no contiene el cierre del 5b (`7d4eecd`, rama `fin4`: `informe-cierre.md`, el arreglo del arnés `5e6f728`, la fila
ORD-4405 con o-3). Skills: `desarrollo-movil-senior`.

**Ficheros:** `docs/android.md` (punto 12 de «Límites declarados del Plan 5b», línea 2580 en `7d4eecd`),
`docs/superpowers/handoff/sdd-plan-5b/informe-cierre.md` (§10 y la línea del límite 12 de §6 y §13),
`scripts/realtime_matrix.sh` (comprobación de cabecera perdida del caso no UTF-8, `:1201` en `7d4eecd`),
`scripts/test_realtime_matrix_h42.py`, `docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md` (fila ORD-4405).

- [ ] **Paso 1: Traer el cierre del 5b** (controlador): `git merge --no-ff fin4` en `plan-5c` (lleva `7d4eecd`). Se
  espera sin conflictos (el 5c solo ha añadido `docs/superpowers/plans/` y `.superpowers/`); un conflicto se para y
  va al director. Las tareas abiertas en otros worktrees (Tarea 0) se integran después sobre esta base.
- [ ] **Paso 2: Límite 12 para la V1 (primer commit de documentos del 5c).** En `docs/android.md`, punto 12: «solo
  para el cierre del 5b, hasta que el titular lo confirme para la V1 (…)» pasa a «Aceptado para la V1 por el titular
  el 2026-12-19 (decisiones 7 §63; registro R-101). Sin otra condición; el Plan 6 (lectura por MediaStore) distingue
  los dos casos.». En `informe-cierre.md` §10: la pregunta queda con su respuesta («Respuesta del titular,
  2026-12-19: sí, también para la V1»); en §6 (tabla de clases, columna de aceptación) y §13 (puertas) el 12 deja de
  figurar «hasta que usted responda». Verificar `python3 -m unittest discover -s scripts` (`test_docs_lists`). Commit
  `docs: limit 12 accepted for V1 (owner, decisions-7 §63)`.
- [ ] **Paso 3: o-3, prueba que falla** en `scripts/test_realtime_matrix_h42.py`:
  `nonutf8_first_run_without_its_header_is_log_lost` (traza fabricada en la que falta la primera línea `case=` de la
  **primera** de las dos ejecuciones del caso no UTF-8 y está la de la segunda ⇒ la fila es `result=fail … log_lost` y
  su `jni=` no se cita), y `nonutf8_both_headers_present_is_judged` (control: las dos cabeceras ⇒ se juzga).
- [ ] **Paso 4: Verla fallar** (`python3 -m unittest discover -s scripts -p 'test_realtime_matrix_h42.py'`).
- [ ] **Paso 5: Arreglo de o-3:** la comprobación de cabecera perdida cubre las dos ejecuciones: cada ejecución deja
  su propia marca de inicio con `run=<1|2>` donde hoy se escribe la línea `rt8 look case=nonutf8 config=both dir=…`, y
  el script busca la de cada una; falta una ⇒ `log_lost=yes`. Solo arnés: ningún cambio en `android/app/src/main`.
- [ ] **Paso 6: Verificar** `python3 -m unittest discover -s scripts`; en la fila ORD-4405 de los pendientes del 5b, o-3
  pasa a cerrado con el commit y la prueba (o-1 y o-2 siguen en el Plan 6).
- [ ] **Paso 7: Commit** (el primer commit del arnés del 5c) `test(harness): lost-header check covers both nonutf8
  runs (o-3, ORD-4405)`. Va en la Subida 1 (ver «Plan de subidas»): su matriz debe mostrar `nonutf8-nd` verde desde la
  CI en 34 o en 35 (§61.1; un rojo reabre R-108).

---

### Task 0c: Traer `main` a la rama tras el PR #4

**Por qué (§70.1):** el PR #4 (retirada de `shadowwhisperer-malware` en `main`, ficha con el §6.2 del abogado) se
fusiona con «Squash and merge»; la rama lleva sus propios cambios de la misma fuente y ficha (FP-R, Tarea 1). Se trae
`main` **antes de FP-R** para que no choquen en el PR de la V1. **EN ESPERA** del merge del PR #4 (lo hace el
titular). Implementa el controlador. Skills: ninguna.

- [ ] **Paso 1: Comprobar** que `origin/main` tiene el commit del squash y que su diff no nombra ningún sitio
  (`git show --stat` y `git show` del commit; ninguno de los cuatro nombres del §70.1); si lo nombra, para y va al
  director.
- [ ] **Paso 2: Fusionar sin guardar todavía** (enmienda 67, §72.4: un merge limpio puede estar mal; el commit de
  `main` cambia una cuenta de fuentes y los tipos esperados de una prueba que en la rama difieren):
  `git merge --no-ff --no-commit origin/main` en `plan-5c`. Conflictos esperados solo en `data/sources.json`,
  `NOTICE`, `README.md`, la ficha de `shadowwhisperer-malware` de `docs/legal/fuentes-de-datos.md`,
  `scripts/test_data_files.py`, `scripts/test_fetch_sources.py` y `core/crates/korin-cli/tests/cli.rs`: se resuelven
  **quedándose con la retirada y con el texto del §6.2 del abogado**; cualquier otro conflicto, o uno en `Cargo.lock`,
  para y va al director (la rama conserva `serde_json` 1.0.157 y `serde` 1.0.230; §70.2).
- [ ] **Paso 3: Verificar antes de guardar el merge:** `python3 -m unittest discover -s scripts` y `cd core && cargo
  test` dan los mismos resultados que antes del merge (lista de pruebas y su estado, guardada antes del Paso 2). Si
  una prueba cambia (p. ej. la cuenta de fuentes de `test_fetch_sources.py` o los tipos esperados de
  `real_data_files_are_accepted` en `cli.rs`), el ajuste va **dentro del commit del merge** y se nombra en su mensaje;
  nada se arregla en un commit posterior.
- [ ] **Paso 4: Commit** del merge: `merge: main after PR #4 (malware list withdrawal) into plan-5c`, con una línea por
  ajuste del Paso 3 (fichero y por qué), o «no adjustments».
- [ ] **Paso 5: Revisión del merge:** `git diff HEAD^1 HEAD --stat` (lo que el merge trajo a la rama). **Defecto:**
  cualquier fichero fuera de `data/sources.json`, `NOTICE`, `README.md`, `docs/legal/fuentes-de-datos.md`,
  `scripts/test_data_files.py`, `scripts/test_fetch_sources.py` y `core/crates/korin-cli/tests/cli.rs`; en particular
  un flujo de `.github/workflows/`, `Cargo.lock`, `android/` o `core/**/src`. Un defecto va al director antes de
  subir nada.

---

### Task 0d: `EngineSmokeTest` sin contar listas

**Por qué (§69.4):** `android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/EngineSmokeTest.kt:42` compara
con `EXPECTED_LISTS = 5` (`:101`); tras la retirada la instantánea trae cuatro y la prueba queda en rojo. Una prueba
atada a un número está atada a una publicación. Arreglo de la rama, tarea propia y pequeña. Skills:
`desarrollo-movil-senior`.

**Ficheros:** `android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/EngineSmokeTest.kt`.

- [ ] **Paso 1: Cambiar la aserción** de `engineLoadsAndVerifiesTheBundledSnapshot`: con `SnapshotState.Verified`,
  los tipos de `state.lists` son **exactamente** los que nombra el manifiesto incluido (`SignedManifest.parse` del JSON
  de `nativeVerifyManifest`), **cada** lista nombrada pasa `nativeValidateListFile(kind, ruta)` (copiada antes a
  `cacheDir`) y `"phishing"` está entre ellos; se borra `EXPECTED_LISTS`.
- [ ] **Paso 2: Verificar** ktlint y detekt en local; la prueba de emulador corre en la CI (Subida 2), en las cinco
  versiones.
- [ ] **Paso 3: Commit** `test(android): engine smoke test checks every bundled list, not a count`.

---

### Task 0e: Un flujo de listas solo de prueba que pueda correr (R-146)

**Por qué (§81.3.5):** `lists.yml` está `disabled_manually` (API, 2026-12-20), y eso apaga también su disparador de
*push* en todas las ramas: las pruebas en seco salían de él (`lists.yml:7-14`). Desde la retirada no ha corrido
ninguna, y los pasos «`lists.yml --dry-run` en CI» del plan no pueden correr tal como están (el Paso 4 de FP-R el
primero). Reactivar `lists.yml` volvería a armar la publicación diaria de `main` sin el control: **no**. Va **antes de
FP-R**. Implementa el controlador o un implementador de CI (opus, medium). Skills: `desarrollo-movil-senior`.

**Estado (enmienda 71): hecha** (a3f5f79, 77bfd97, 678cdb9, 03f7dff) y **su primera ejecución aceptada** (ejecución
50617163431 en 87ea57d: un *push* arranca `lists-dry-run.yml` con `lists.yml` desactivado, sus pasos son los de la
prueba en seco de `lists.yml`, **0 artefactos**, el registro no imprime ningún dominio; §88.1, **R-146 cerrado**).
**Las dos condiciones del §82.2, registradas y hechas** (estaban en el prompt de la tarea y las comprobó su revisor;
ningún trabajo nuevo):
1. **`lists-dry-run.yml` no tiene ningún paso `upload-artifact`**, y una prueba estática lo dice:
   `test_dry_run_workflow_uploads_no_artifact` (`scripts/test_lists_workflow.py:404`, a3f5f79; prohíbe además
   `upload-pages-artifact`, subidas a una release, `actions/cache` y toda acción). La prueba del Paso 1 solo prohibía
   `fp-report` y volcados; un `out/` subido sería publicar una lista de peligro sin control (R-143). **Defecto (para
   el revisor, al leer el registro de la primera ejecución): un dominio de una fuente de peligro impreso**; leído por
   el director en la ejecución de arriba: ninguno.
2. **«Compila como `lists.yml`» significa todo paso que la compilación de `lists.yml` corre en una prueba en seco**
   («check data files» a «NOTICE covers the built lists», la firma de usar y tirar y la publicación en seco; así
   también el paso Echap, la puerta de FP-4 cuando llegue y las banderas, como `--popularity-pending`: hoy no está
   en ninguno de los dos; mientras exista, está en los dos, y sale de ambos en FP-2 Paso 6), no solo los de compilar: lo fija
   `test_dry_run_workflow_builds_like_lists_yml` (`:429`, paso a paso, con las únicas diferencias en `OVERRIDES` y los
   pasos que faltan solo los de `NOT_IN_A_DRY_RUN`, `:21-27`) con `REQUIRED_DRY_STEPS` (`:184-186`), y
   `test_dry_run_workflow_settings_match_lists_yml` (`:455`, 77bfd97) para lo que rodea a los pasos. **Defecto: un
   paso o una bandera que la prueba en seco de `lists.yml` tiene y `lists-dry-run.yml` no.**

**Ficheros:** crear `.github/workflows/lists-dry-run.yml`; el fichero de pasos compartido si se elige esa vía (p. ej.
`.github/actions/lists-build/action.yml`, acción compuesta local) y `.github/workflows/lists.yml` para usarlo; pruebas
en `scripts/test_lists_workflow.py` (o la prueba de flujos existente).

- [ ] **Paso 1: Pruebas que fallan** (estáticas): `dry_run_workflow_has_no_secret_and_reads_only` (sin `secrets.`,
  `permissions: {contents: read}` y nada más), `dry_run_workflow_has_no_sign_or_publish_job` (ningún paso de firma con
  la clave real, de `publish_lists.py` ni de subida a una release), `dry_run_workflow_builds_like_lists_yml` (los dos
  usan el mismo fichero de pasos de compilación, o la prueba compara sus pasos de compilación y falla si divergen),
  `dry_run_workflow_uploads_and_prints_nothing_named` (R-143: ningún artefacto ni registro con `fp-report` ni volcados).
- [ ] **Paso 2: Escribir** el flujo: disparadores `push` sobre las mismas rutas que `lists.yml` (y el propio fichero) y
  `workflow_dispatch` (este solo funciona cuando el fichero esté en la rama por defecto; en la rama manda el *push*);
  solo compilación y prueba en seco, con la clave de usar y tirar que ya usa la prueba en seco de hoy; los pasos de
  compilación **los mismos que `lists.yml` por construcción** (fichero compartido) **o** por la prueba que falla si
  divergen.
- [ ] **Paso 3: Comprobar [pista del director]** que un fichero de pasos compartido sigue corriendo con `lists.yml`
  desactivado: lo prueba la primera subida; si no, los pasos de compilación pasan a un tercer fichero que no dependa
  de `lists.yml`.
- [x] **Paso 4: Primera ejecución**, verde o roja leída, **antes** de que el Paso 4 de FP-R se apoye en ella (hecho:
  50617163431, §88.1). Desde
  aquí, todo paso del plan que dice «`lists.yml --dry-run` en CI» se lee como **«`lists-dry-run.yml` en CI»**; en el
  PR de la V1, la prueba de que «el control corrió en la cabeza de la V1» sale de este flujo.
- [ ] **Paso 5: Commit** `ci(lists): dry-run-only lists workflow for the working branch (no secrets, no publish)`.

---

### Task 1: Registro legal de las fuentes, excepción de confusables y enmiendas del diseño

**Spec:** §6, §10 (confusables), §13.1, §13.3; dictamen de ampliación §3.1–§3.20, §5, §6, §10 y su decisión; dictamen
de revisión por licencia, fichas `shadowwhisperer-*`, `et-open-phishing`, `wikidata-p856`. Skills:
`abogado-digital:despacho-digital`, `abogado-digital:propiedad-intelectual-ia` (implementa el abogado, opus).
**Enmienda 70 (§80.3):** la Tarea 1 está **hecha y cerrada**; lo que el §80 cambia en `fuentes-de-datos.md` lo hace
la Tarea 1b o la tarea dueña del código que el texto describe.

**Ficheros:** el dictamen de la tercera ronda (Paso 0; retirado del árbol el 2026-12-22, `fuentes-de-datos.md` §10.7),
`docs/legal/fuentes-de-datos.md` (§1.1, §2, §4.2, **§10** conclusiones de los dictámenes no publicados, **§11** fichas
nuevas, **§12** método de los datos propios, fichas de las fuentes fuera de la V1, ficha
`unit42-timely-threat-intel`), `scripts/test_docs_lists.py`,
`docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md` (§1, §3.1, §4, §8.4, texto literal del dictamen §3.20),
`NOTICE`, crear `LICENSES/MPL-2.0.txt`, `LICENSES/CC-BY-SA-4.0.txt`, `LICENSES/Unicode-3.0.txt`.

**Interfaces (Produces):** la §10 de `fuentes-de-datos.md` (C0.2 del 2026-12-20 literal y el veredicto por fuente,
enmienda 69) y una ficha por id en la §11, con el
`id` que usará `data/sources.json`: `shadowwhisperer-urlshortener`, `shadowwhisperer-dynamic`, `shadowwhisperer-free`,
`peterdavehello-shorteners`, `publicsuffix-list`, `et-open-phishing`, `ublock-badware`, `echap-stalkerware-websites`
(su entrada la añade el Plan (ii)), `zscaler-iocs`, `easylist`, `easyprivacy`, `adguard-base-adservers`,
`adguard-mobile-adservers`, `adguard-spanish-adservers`, `adguard-tracking-servers`, `adguard-mobile-tracking`,
`adguard-base-adservers-firstparty`, `adguard-spanish-adservers-firstparty`, `adguard-tracking-servers-firstparty`,
`notrack-trackers`, `jcoscia-evasive-ads`, `perflyst-smarttv`; y `unicode-confusables` (excepción nominativa
Unicode-3.0, solo `confusables.txt`). `scamsniffer-domains` queda registrada como **«fuera de la V1»** con el porqué
(dictamen §4.1) y lo que la traería de vuelta (§5.4); `netapi-compromised` como **«fuera definitivamente
(titular, 2026-12-20: «NetAPI fuera definitivamente»), aunque el abogado la admitía con el §5.2»**, y el dictamen anota
que su Top 1M tampoco se usa como lista de popularidad; ninguna de las dos con URL de descarga activa ni entrada. Cada
ficha da URL de descarga exacta, URL y fecha de la licencia, `kind`, atribución literal para `NOTICE`, frase de
modificación, regla de retirada, `attribution_url` cuando el host no es GitHub, y el texto neutro del dictamen.

- [ ] **Paso 0 (enmienda 69, §76; sustituye al Paso 0 de las enmiendas 64 a 66):** (a) el dictamen de la tercera ronda
  se añadió sin cambios y se retiró del árbol el 2026-12-22 (título y SHA-256: `docs/legal/fuentes-de-datos.md` §10.7). (b)
  `dictamen-c02-tres-fuentes.md`, `dictamen-c02-ronda2.md` y `dictamen-residuo-tranco.md` **no se suben**. Su parte
  pública va a `fuentes-de-datos.md` **§10**: el texto de C0.2 (§6 del primer dictamen) literal, que sustituye al del
  dictamen del 11-12 y vale para **todas** las fuentes; el veredicto de cada fuente con totales, en la redacción del
  abogado cuando la dio; la lista de popularidad (CrUX) y sus condiciones, con su atribución literal; la regla de que
  una app de monitorización legal nunca va a un tipo de peligro, **sin nombrar vendedores**; las cinco condiciones de
  Tranco para una medición de admisión fuera de línea; y una nota con los dictámenes no publicados por fecha, título y
  SHA-256 (`386a2cef72dbbc8d910d750b6ec1092699cf3f7ad98578b77a3b8079fabacd74` C0.2 tres fuentes,
  `24749d0f6aa85da92e109bc758f41263e7b1a838f3826a29178f4728cd5094fc` ronda 2,
  `260b2775020e9d04d8c58a817229bab88ea75f9f3c498c9c261befca852620c0` residuo y Tranco) y la frase «análisis interno que
  nombra a terceros; sus conclusiones y condiciones están en este documento» (el abogado la lee en la Tarea 19). Toda
  ficha o campo `legal` que apuntaba a uno de ellos apunta a su sección de `fuentes-de-datos.md`. (c) El implementador
  lista las citas del plan que aún esperan esos ficheros (las de la cabecera, este paso y las del «segundo
  dictamen») y comprueba que cada una remite a la sección pública o al dictamen privado (Correspondencia de la
  enmienda 69). La lectura de los textos por tipo de la nota 3 del §63.1 sigue en la Tarea 19. **Ninguna fuente nueva
  entra en `data/sources.json` antes de este commit** (las Tareas 15–17 y FP-1 lo citan). Prueba
  `unpublished_opinions_are_not_in_the_repository` (por patrón de nombre, en `scripts/test_docs_lists.py`): **hecha**
  por el implementador de la Tarea 1. Commit `docs(legal): counsel's round 3 unchanged; conclusions of the unpublished
  opinions in fuentes-de-datos (director §76)`.

- [ ] **Paso 1: Fichas.** Pegar las del dictamen de revisión (cuatro) y redactar las del dictamen de ampliación con
  sus condiciones, más las filas del §2. Echap: la ficha de `echap-stalkerware-websites` cubre **solo** `websites`
  (los campos `packages` y `certificates` van al Plan (ii), y la entrada de `data/sources.json` también: nota 1).
  `shadowwhisperer-urlshortener`: el abogado escribe que la condición (b) («siempre con Permitir») trata del bloqueo y
  que los acortadores nunca llegan al filtro (`engine_config_never_contains_caution_kinds`, Tarea 11; nota 4). Las
  ocho fichas de AdGuard llevan las condiciones del §5.3 del dictamen (en la §10; enmienda 69) (solo `ads`/`trackers`; texto «coincide con una lista de
  servidores de anuncios o de rastreo (AdGuard Filters)»; en las `*_firstparty`, fuera los dominios registrables según
  la PSL; tope; remisión a los *issues* de AdguardFilters). `ublock-badware`: solo reglas puras sin `$doc`, revisión
  una a una con fecha y número (la hace la Tarea 16), retenida por encima de 2 000. `echap-stalkerware-websites`: el
  Plan (ii) no la activa sin el control de falsos positivos o una revisión una a una del campo `websites` exacto, y
  allí se decide «Riesgo» o `malware` (§64.3 (a)).
  **Enmienda 65 (§66.2, §65.1):** las fichas de `shadowwhisperer-malware`, `shadowwhisperer-scam`,
  `infinitytec-scams`, `durablenapkin-scam` y `nocoin` pasan a **«fuera de la V1»** con el motivo del §66.2 y **solo
  los totales** de FP-0 (`.superpowers/director/fp0-medicion.md` §2.2 y §4: coincidencias entre los 100 000 primeros,
  legítimas, dudosas, corroboración, edad; **la enmienda 66 lo sustituye abajo**: sin «dudosas» y sin cifras en las
  cuatro que nunca se publicaron); **nunca** su apéndice A ni ningún nombre de él calificado de malicioso
  (es una estimación). `echap-stalkerware-domains`: «fuera de toda lista hasta el tipo neutro del Plan (ii)», con el
  regla de las apps de monitorización de la §10 de `fuentes-de-datos.md` (segundo dictamen §5, privado).
  `echap-stalkerware-hashes`: la regla de *watchware*, Traccar y Bark (FP-3). `cert-polska`:
  `confirmed`, con los totales de FP-0 (503 coincidencias, 0 legítimas). La ficha de CrUX la escribe FP-2 Paso 6.
  **Enmienda 66 (§69.3, ronda 3 §6.2):** el veredicto de la ficha `shadowwhisperer-malware` (§3) es, literal (los
  totales comprobados contra `fp0-medicion.md`: 372, 37 y 99,7 %; si la Tarea 0c ya trajo este texto de `main`, se
  conserva):

  > - **Veredicto (2026-12-20): retirada.** El 2026-12-20 una medición propia del proyecto (FP-0) comparó los
  >   dominios de esta lista con listas públicas de las webs más visitadas. De los 372 que aparecían entre las 100 000
  >   primeras, el proyecto consideró 37 webs conocidas y legítimas; casi todas sus entradas (99,7 %) no las confirma
  >   ninguna otra fuente, y la lista no fecha sus entradas. Con el criterio del proyecto de evitar falsos positivos,
  >   la fuente sale de `data/sources.json` y de la V1, y la lista publicada se retiró ese día. La medición no valora
  >   la lista para otros usos ni ningún dominio concreto.

  Fila de la tabla del §2: veredicto «**retirada** (2026-12-20)». Las fichas de `shadowwhisperer-scam`,
  `infinitytec-scams`, `durablenapkin-scam` y `nocoin` llevan la línea «fuera de la V1 (2026-12-20) por el criterio
  de evitar falsos positivos; medición FP-0», **sin cifras por dominio** y sin hablar de «retirada» (nunca se
  publicaron). Ninguna ficha dice «dudosos» ni nombra un dominio de la medición (§6.1 del abogado).
- [ ] **Paso 2: Excepción de confusables.** Ficha `unicode-confusables`: decisión del usuario del 2026-12-09, solo la
  tabla oficial, versión fijada (la de la Tarea 4), aviso de licencia copiado a `NOTICE` y `LICENSES/Unicode-3.0.txt`.
- [ ] **Paso 3: Datos propios del 5c.** Una sección con el método de `data/marcas.json`, `data/acortadores.txt`,
  `data/alojamientos.txt`, `data/no-precaucion.txt` y `data/parametros-de-rastreo.txt`: cada entrada se comprueba en la
  web del propio titular o fabricante (URL y fecha); Wikidata P856 solo como pista (condiciones (a)–(e)); nada se copia
  de ClearURLs, AdGuard URL Tracking ni otra lista ajena.
- [ ] **Paso 4: Enmiendas.** §1.1 de `fuentes-de-datos.md` (EasyList levantada el 2026-12-11; AdGuard con la salvedad
  literal) y los cuatro cambios literales del diseño v1 del dictamen §3.20, con fecha. Ficha de Unit 42: el motivo
  vigente es el del dictamen §3.10 (calidad, binarios legítimos, posibles datos personales), no «GPL» (spec §13.3).
  **§4.4 del segundo dictamen (privado; lo público es este §4.2):** el §4.2 de `fuentes-de-datos.md` deja de mandar una retirada a `data/never-block.txt`;
  la herramienta propia es `data/falsos-positivos.txt` (regla 7, FP-5c), que **no** responde a avisos (§65.3.5), y
  `never-block.txt` queda para hosts del sistema, de la app y de marcas; la plantilla P6-02 y el registro los escribe
  FP-5d.
  **Enmienda 66 (ronda 3 §5.2, §6.3; §69.1):** (a) el punto 2 del §4.2 de `fuentes-de-datos.md` pasa a ser, literal,
  con `<via-formal>` sustituido por `seguridad.egt17baa@gmail.com` (única sustitución; la comprueba
  `formal_route_placeholder_is_not_published`, FP-5a):

  > 2. **Canal de reclamación.** Quien considere que un dominio figura por error en las listas abre un *issue* en
  >    `https://github.com/Egt17baa/EgtKorin/issues` con la plantilla «Falso positivo»
  >    (`.github/ISSUE_TEMPLATE/falso-positivo.yml`). Titular del proyecto: **Egt17baa**; no se publica nombre real
  >    ni dirección. El aviso lo atiende un proceso automático, sin intervención humana y sin IA, con textos fijos
  >    (dictamen de la tercera ronda de C0.2): dice si el dominio figura en las listas, en cuál y de qué fuente, y
  >    dónde pedir la corrección a la fuente; vuelve a comprobarlo en cada publicación durante un máximo de 14 días y
  >    cierra el aviso. **Ningún aviso retira por sí solo un dominio.** Un dominio sale de las listas de peligro por
  >    las reglas fijas del control de falsos positivos o porque su fuente lo retira. Los dominios avisados que siguen
  >    listados al cierre se revisan en la revisión semestral (§4.3); en ella, o ante una reclamación formal, el
  >    proyecto puede añadir el dominio a `data/falsos-positivos.txt`, con dictamen previo. `data/never-block.txt`
  >    queda para los *hosts* del sistema, de la app y de las marcas. Las reclamaciones formales y el ejercicio de
  >    derechos de protección de datos van por `<via-formal>`. Vías de corrección de las fuentes: CERT Polska,
  >    objeción ante la UKE (art. 21 de la ley polaca de 28-7-2023); las demás, sus *issues* de GitHub.

  En `falsos-positivos.txt` solo van dominio, fecha, fuentes que lo listaban y referencia (sin datos personales).
  (b) Criterio nuevo en el §1, literal:

  > **Medición del contenido.** Una fuente de dominios de peligro no se aprueba solo por su licencia. Antes de
  > activarla, o si cambia su URL, formato o categoría, se mide su contenido contra listas de webs conocidas y se
  > revisa una a una cada coincidencia entre las 100 000 primeras; la ficha guarda la fecha y el resultado. Sin esa
  > medición, la fuente no entra. (Causa del 2026-12-20: las fuentes se aprobaron por su licencia y nadie midió lo que
  > contenían.)

  (c) **§4.7 (apps marcadas por error), texto del director (§69.1: el canal de la V1 cubre solo dominios; sin la
  promesa de confirmación humana); lo lee el abogado en la Tarea 19 y su subida espera esa lectura (§70.1):**

  > **App marcada por error.** Si desarrollas o distribuyes una app o un archivo que EgtKorin muestra como coincidencia
  > con una fuente de malware conocido y crees que es un error, pide la corrección a la fuente que nombra la
  > coincidencia (ESET `malware-ioc`, Cisco Talos IOCs o Echap `stalkerware-indicators`): cuando la fuente lo retira,
  > deja de coincidir desde la publicación siguiente. El canal automático de avisos cubre solo dominios: un aviso
  > sobre una app no recibe respuesta automática. El proyecto revisa sus fuentes de *hashes* cada seis meses. Una
  > reclamación formal va por seguridad.egt17baa@gmail.com.

  Prueba en `scripts/test_docs_lists.py`: `hash_section_promises_no_human_confirmation` (el §4.7 no contiene
  «si se confirma» ni `hashes-allow.txt` como promesa a quien avisa).
- [ ] **Paso 5: Textos de atribución y modificación.** En la ficha correspondiente, la frase de modificación de cada
  licencia de salida (CC-BY-SA-4.0, GPL-3.0-only, MPL-2.0), que usará `publish_lists.py` (Tarea 13), y el texto de cada
  lista compilada para la pantalla «Licencias». Añadir a `NOTICE` las atribuciones y avisos (MIT de Perflyst y Zscaler,
  BSD de ET con su errata, MPL de la PSL).
- [ ] **Paso 6: Verificar** `python3 -m unittest discover -s scripts` (`test_docs_lists`, `test_third_party_licenses`).
- [ ] **Paso 7: Commit** `docs(legal): plan 5c source records, confusables exception and design amendments`.

---

### Task 1b: Correcciones de `fuentes-de-datos.md` tras la revisión del abogado (dos commits)

**Por qué (§80.3):** revisión del abogado de `fuentes-de-datos.md` (0 críticos, 6 importantes, 18 menores; privada,
§76: `.superpowers/director/dictamen-revision-fuentes-2026-12-20.md`) y decisiones D1–D6 del titular. Carril de
documentos; **puede empezar ya**. Se copian **solo** los textos de sustitución entre comillas de su columna
«Corrección»; **nunca** su columna «Problema» ni su anexo, ni en el documento, ni en un mensaje de commit, ni en un
informe. Donde la revisión da un número de línea, el implementador busca el texto (las líneas son de `4b58757`).
Implementa el abogado (opus, medium). Skills: `abogado-digital:despacho-digital`.

**Ficheros:** `docs/legal/fuentes-de-datos.md`, `scripts/test_docs_lists.py`.

- [ ] **Paso 1: Commit 1 (va en la siguiente subida, sea cual sea; puede subir en cuanto esté revisado, como subida
  solo de documentos con su `android` cancelado por id, §81.5; I-5, M-15 y el dictamen del 2026-12-06).** Texto sobre
  terceros nombrados que ya es público: se corrige hacia delante, sin reescribir historia. Son textos del propio
  abogado: no esperan otra lectura (§70.1).
  - **Dictamen del 2026-12-06 fuera del árbol (§81.4, corrección 6):** `git rm
    docs/legal/dictamenes/2026-12-06-phishing-database-reverificacion.md` (sin versión tachada; la historia no se
    reescribe); la §10.7 gana la fila del abogado, literal: «2026-12-06 · Reverificación: Phishing.Database como
    fuente de EgtKorin · retirado del árbol el AAAA-MM-DD (§76; publicado antes de la regla) · SHA-256
    `4ad489bb0d4112782256f3d8ebfdce17796d9d06cb42062fbb05d7170365186c`» (con la fecha del commit); la referencia de
    la ficha `phishing-database` pasa a ser «(dictamen no publicado, §10.7)»; y `unpublished_opinions_are_not_in_the_repository`
    gana ese SHA-256 y su título (rojo antes de añadirlo), para que no vuelva. Las menciones en los dos documentos
    viejos de plan y relevo y en el dictamen del 2026-12-10 se quedan como historia, salvo que una prueba pida otra
    cosa. `main` lo recibe con el PR de la V1.
  - Ficha `phishing-database` (I-5): el punto «Indicio indirecto…» y la frase «el solape sugiere fuentes con
    condiciones restrictivas y» se sustituyen por:
    > **Análisis:** el §8.4 condiciona esta fuente a que se confirme que sus orígenes no imponen condiciones
    > restrictivas. No se puede confirmar, porque los orígenes no se declaran, y una recopilación solo puede licenciar
    > lo que es suyo (*nemo dat*). [El análisis anterior, que citaba un estudio de terceros, se retira el 2026-12-20:
    > no era necesario para el veredicto.]

    y en su «Re-verificación (2026-12-06)» se quita «PhishStats (cl. 5) y OpenPhish prohíben redistribuir;».
  - Ficha `adguard-filters`, «Procedencia» (I-5): la frase del riesgo residual pasa a ser «Riesgo residual, común a
    toda lista comunitaria: que una entrada concreta proceda de otra lista sin declararlo; se acepta con retirada
    inmediata ante cualquier reclamación.»
  - `scamsniffer-domains`, fila del §10.5 y ficha (M-15, D3): se quedan los totales y la última frase pasa a ser «Con
    el criterio del §1.5 (precisión antes que cobertura), no se admite en la V1.»
  - Ficha `blocklistproject` (M-15): «**Análisis:** su README declara que sincroniza listas de terceros, entre ellas
    una excluida por el §8.4; con el criterio del §1.1 (*nemo dat*), no se admite.»
  - Commit `docs(legal): neutral wording on third-party sources and the 2026-12-06 opinion out of the tree (counsel's
    re-review I-5, M-15; director §81.4)`.
- [ ] **Paso 2: Commit 2.** Cada punto con el texto de la revisión, literal:
  - **I-1 (D1):** fila del §2 de `ublock-badware`: veredicto «**fuera de la V1** (2026-12-20)»; al final de su ficha:
    «**Veredicto (2026-12-20): fuera de la V1.** Por prudencia: su admisión dependía de una revisión propia del
    proyecto, entrada por entrada, y la categoría `malware` quedó retirada el 2026-12-20. Volver exigiría una fuente
    medida para esa categoría, un tipo cuyo texto atribuya la entrada a la lista, y un dictamen.»; fila del §10.5:
    «`ublock-badware` | **fuera de la V1** | Admisión por revisión propia; categoría retirada.»; se quita del §10.8
    el texto «Malware (`malware`)». (La línea de uBlock de `NOTICE`: FP-R.)
  - **I-2 (D2):** las tres filas del §2 de las `adguard-*-firstparty` con veredicto «**fuera de la V1** (2026-12-20,
    decisión del titular)»; al final de cada una de sus tres fichas: «**Veredicto (2026-12-20): fuera de la V1**
    (decisión del titular). Sus entradas son subdominios de webs de empresas legítimas, y la V1 prioriza no bloquear
    webs legítimas. Volver exigiría una decisión del titular y un dictamen.»; en la ficha común `adguard-filters`,
    «ocho» → «cinco» (`adguard-base-adservers`, `adguard-mobile-adservers`, `adguard-spanish-adservers`,
    `adguard-tracking-servers`, `adguard-mobile-tracking`), fuera los recuentos de las tres y la condición 2 del
    2026-12-20, y el tope de grupo a la escala de las cinco (unas 4 240 reglas puras el 2026-12-11); en el §10.5:
    «`adguard-*` (cinco secciones de servidores) | admitidas con condiciones | … Las tres secciones `*_firstparty`
    quedan fuera de la V1 (titular).»; y lo mismo en el §10.8 si nombra las `*_firstparty`. El guion de C0.2.c del
    §10.1 **se conserva literal** (es texto del dictamen) con la nota «[En la V1 no entra ninguna sección
    `*_firstparty`.]». `NOTICE` no cambia.
  - **I-6 (D5), §4.2:** la frase «en ella, o ante una reclamación formal, el proyecto puede añadir el dominio a
    `data/falsos-positivos.txt`, con dictamen previo» se sustituye por «Ante una reclamación formal del titular del
    dominio por la vía de abajo, el proyecto retira el dominio de las listas de peligro (regla 7,
    `data/falsos-positivos.txt`) en la publicación siguiente, y después estudia el caso con su abogado. Una retirada
    así no es una valoración del dominio.»; y lo mismo donde el §10.4 diga lo contrario.
  - **D4, mensual:** toda mención de la revisión de los avisos que siguen listados (§4.2 punto 2 y el §4.3 donde la
    nombre) pasa de «semestral» a «mensual»; la revisión semestral de licencias y README **no** cambia (decisión (n)
    de las Notas).
  - **M-1** (línea 3): «**Proyecto:** EgtKorin. Código bajo GPL-3.0-only (con los términos adicionales del art. 7 en
    `NOTICE`) desde el 2026-12-11; versiones anteriores, Apache-2.0. Datos propios de `data/`: Apache-2.0. Titular y
    desarrollador: el seudónimo **Egt17baa**.»; la nota entre corchetes de debajo se borra o queda como historia.
  - **M-2** (línea 8): «**Fechas de referencia:** cada ficha da la fecha de sus consultas; la versión vigente del
    documento es la del 2026-12-20.»
  - **M-3** (§2, «Resultado por tipo de lista»): «**Resultado por tipo de lista (2026-12-20):** `ads`, `trackers` y
    `hashes` tienen fuentes aprobadas; `phishing`, solo `cert-polska`; `malware` no tiene ninguna fuente en la V1
    (retirada del 2026-12-20; la app lo indica).»
  - **M-4** (ficha `urlhaus`, al final del «Análisis»): «[2026-12-11: el código pasa a GPL-3.0-only; el análisis no
    cambia.]»
  - **M-5** (al principio del §1.1, recuadro): «**Texto vigente (2026-12-20):** se admiten datos con licencia MIT,
    Apache-2.0, BSD-2/3-Clause, ISC, CC0-1.0, Unlicense, CC-BY-4.0, CC-BY-SA-4.0, GPL-3.0(-only/-or-later),
    LGPL-3.0 y MPL-2.0, con las condiciones del §10.8 para la licencia de salida; más las excepciones nominativas de
    CERT Polska, ESET, AdGuard cname-trackers y Unicode confusables. Siguen excluidas las que incorporan una fuente
    excluida, las NC/ND y CC-BY-SA-3.0 o anteriores. Lo que sigue es historia.»
  - **M-7** (§10.2): condición 1, «**Descarga:** el fichero `AAAAMM.csv.gz` más reciente de
    `https://github.com/zakird/crux-top-lists/tree/main/data/global`, en Actions y sin clave…»; primer guion, tras
    «CC BY 4.0, declarada por Google»: «(«CrUX datasets by Google are licensed under a Creative Commons Attribution
    4.0 International License», `https://developer.chrome.com/docs/crux/methodology`, leída el 2026-12-20). Si otra
    página describe otra licencia, manda la de Google.»
  - **M-8** (§10.6): «**Base jurídica:** excepción de minería de textos y datos (art. 4 Directiva (UE) 2019/790; art.
    67 RDL 24/2021), que cubre también el derecho *sui generis*. f) Antes de cada medición se comprueba que
    `tranco-list.eu` no ha publicado una reserva de derechos para la minería (condiciones, *robots.txt* o
    metadatos); si la hay, no se usa.» (La Tarea 15 la aplica.)
  - **M-9a** (§10.8, lista de phishing): «Lista de phishing: datos de la Lista de advertencias de CERT Polska
    (política de uso de datos de NASK-PIB) y, si entra, de Emerging Threats Open (BSD-3-Clause), con sus avisos en
    NOTICE. Es una versión modificada de sus fuentes.»; mientras ET no entre, solo la parte de CERT Polska.
  - **M-10** (ficha `adguard-filters`, «Licencia»): «Licencia:
    `https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE`, texto íntegro de la GPLv3 sin declaración de
    versión (comprobado el 2026-12-20). Los ficheros de sección no llevan cabecera de licencia; los cubre el
    `LICENSE` del repositorio. Por GPLv3 §14 se elige la versión 3: `GPL-3.0-only`.»
  - **M-12** (ficha `wikidata-p856`): (e) «Atribución de cortesía en `docs/legal/datos-propios-comprobador.md`
    ("dominios localizados con ayuda de Wikidata (CC0) y verificados en la web de cada titular").»; (a) «…con un
    *User-Agent* del proyecto que dé como contacto la URL del repositorio, nunca datos del titular…».
  - **M-13** (nuevo §4.8): «**Datos personales en las listas.** Un dominio puede ser dato personal (art. 4.1 RGPD).
    Base: interés legítimo en la seguridad de las redes y de la información (art. 6.1.f y considerando 49 RGPD).
    Información: este documento y el README (art. 14.5.b). Minimización: solo nombres de dominio, sin comentarios,
    clasificaciones por empresa ni nombres de personas (PSL, NoTrack, Echap). Derechos (arts. 15 a 21): por
    seguridad.egt17baa@gmail.com; una oposición se resuelve retirando el dominio (regla 7).» (Su párrafo del canal:
    FP-5d.)
  - **M-17, sin nombres** (§10.3, párrafo «Regla»; la forma que da el propio abogado en el §5 de su revisión):
    «…art. 1902 CC; si se apreciara finalidad concurrencial, también art. 9 de la Ley 3/1991 de Competencia Desleal
    (denigración). En EE. UU., la protección legal de los filtros de software no ampara una clasificación con motivo
    competitivo, y EgtKorin no compite con nadie.» **(q), §81.2:** el abogado coteja el art. 9 de la Ley 3/1991 con
    el texto oficial al escribir la frase y lo dice en su informe; la Tarea 19 la relee en su contexto.
  - **§10.7, cuarta fila:** «2026-12-20 · Revisión del "Dictamen sobre las fuentes de datos de EgtKorin" · SHA-256
    `<sha256 del fichero privado en el momento del commit>`» (hoy `e471e0ba…6cade`; §81.2 (p)). **Desde este
    commit el fichero privado queda congelado:** una adenda posterior es un fichero privado nuevo con su propia fila
    (la prueba encuentra una copia por contenido; un fichero que siguiera cambiando vaciaría la guarda).
- [ ] **Paso 3: Prueba:** `unpublished_opinions_are_not_in_the_repository` gana el título y el SHA-256 de la cuarta
  revisión (rojo antes de añadirla); siguen verdes `formal_route_placeholder_is_not_published` (el §4.8 usa la
  dirección) y `hash_section_promises_no_human_confirmation`.
- [ ] **Paso 4: Verificar** `python3 -m unittest discover -s scripts`; el revisor busca en el diff cualquier frase de
  la columna «Problema» (defecto: una).
- [ ] **Paso 5: Commit 2** `docs(legal): fuentes-de-datos after counsel's re-review (I-1, I-2, I-6, monthly review,
  minors)`. **Se sube cuando exista** (§81.3.1): el §4.8 y M-17 son textos del propio abogado y no nombran a terceros;
  el §70.1 no los retiene; la Tarea 19 los relee en contexto.

**No es de la Tarea 1b** (el texto que describe código cambia con su código): I-3 y M-6 (FP-R), I-4 y M-9b (Tarea 13),
M-11 (FP-1), el párrafo del canal de M-13 y el manual de D5 (FP-5d), M-14 (Tarea 19), M-18 (Tarea 23b). **`main`
conserva las frases viejas de I-5 y M-15 hasta el PR de la V1** (decisión del director pendiente, Notas §80.3).

---

### Task 2: `check::url` — enlace y host acotados, IDNA

**Spec:** §2.3 (señales de URL), §5 (límites), §8 (`idna`). Skills: Doctor Rust (`doctor-rust`,
`seguridad-cripto-rust`).

**Ficheros:** `core/crates/korin-core/Cargo.toml` (`idna`), `core/Cargo.lock`, `core/fuzz/Cargo.lock`,
`core/crates/korin-core/src/lib.rs`, crear `core/crates/korin-core/src/check/{mod.rs,limits.rs,url.rs}`, test
`core/crates/korin-core/tests/check_url.rs`, fuzz `core/fuzz/fuzz_targets/check_url.rs`, `LICENSES/third-party-rust.txt`
(regenerado).

**Interfaces (Produces):**
```rust
pub struct CheckLimits { pub text_bytes: usize, pub items: usize, pub link_bytes: usize, pub qr_bytes: usize,
                         pub part_bytes: usize, pub signals_per_item: usize }   // Default: 65_536, 20, 4096, 4096, 256, 32
pub enum DangerousScheme { Javascript, Data, Intent, File }
pub enum Scheme { Http, Https, Dangerous(DangerousScheme), Other(String /* lowercase, ≤ 32 bytes */) }
pub enum HostKind { Domain, Ipv4(std::net::Ipv4Addr), Ipv6(std::net::Ipv6Addr) }
pub struct Host { pub ascii: String /* lowercase, punycode, no trailing dot */, pub unicode: String,
                  pub kind: HostKind, pub typed_xn: bool /* a label was typed as xn-- */ }
pub struct ParsedUrl { pub scheme: Scheme, pub userinfo: bool, pub host: Option<Host>,
                       pub port: Option<u16> /* only an explicit non-default port */,
                       pub query: Option<std::ops::Range<usize>> /* byte range in `input` */, pub input: String }
pub enum UrlError { TooLong, Unparsable, BadHost }
pub fn parse_url(input: &str, limits: &CheckLimits) -> Result<ParsedUrl, UrlError>
pub fn parse_host(raw: &str) -> Result<Host, UrlError>
```
Parser propio que sigue el URL Standard de WHATWG para lo que decide el host: quita espacios y controles C0 de los
extremos y todo tabulador o salto de línea interior; en `http`/`https` la `\` vale como `/`; userinfo es lo anterior
a la **última** `@` de la autoridad; el host se decodifica por porcentaje, se pasa por `idna::domain_to_ascii` (sabor
URL de UTS-46) y luego por los límites 63/253; IPv4 con 1 a 4 partes en decimal, `0x` u octal con `0` inicial; IPv6
entre corchetes. Una autoridad que WHATWG rechaza es `Unparsable`; un nombre que no cumple los límites, `BadHost`. El
crate `url` no está aprobado.

- [ ] **Paso 1: Pruebas que fallan:** `host_matches_whatwg_for_fixed_corpus` (tabla de pares entrada → `host.ascii`, que
  incluye cada caso del Punto de revisión 1: `https://paypal.com\@ejemplo.test` ⇒ `paypal.com` con ruta;
  `https://paypal.com@ejemplo.test` ⇒ `ejemplo.test` y `userinfo`; `http://0x7f.1/` ⇒ `Ipv4(127.0.0.1)`;
  `http://%70aypal.example/` ⇒ `paypal.example`; `https://ejemplo.test。com` ⇒ `ejemplo.test.com`; mayúsculas y punto
  final), `idn_host_has_ascii_and_unicode_forms` (`https://bücher.example` ⇒ `xn--bcher-kva.example`),
  `typed_xn_is_recorded`, `default_port_is_not_a_port` (`https://x.example:443` ⇒ `None`; `:8443` ⇒ `Some`),
  `dangerous_schemes_have_no_host`, `over_4096_bytes_is_too_long`, `label_of_64_bytes_is_bad_host`,
  `name_of_254_bytes_is_bad_host`, `invalid_ipv4_number_is_unparsable` (`http://1.2.3.999/`), `query_range_is_exact`.
- [ ] **Paso 2: Verlas fallar:** `cd core && cargo test -p korin-core --test check_url` ⇒ no compila.
- [ ] **Paso 3: Implementar**; añadir `idna` con la versión de la Tarea 0 y regenerar `third-party-rust.txt`
  (`core/about.toml`). Fuzz `check_url`: nunca pánico; si `Ok`, `host.ascii` cumple `domain::normalize` o es una IP.
- [ ] **Paso 4: Verificar** las puertas Rust y `cargo deny check`.
- [ ] **Paso 5: Commit** `feat(core): bounded WHATWG-style URL and host parsing for the link checker`.

---

### Task 3: Public Suffix List en el motor (formato KPS1)

**Spec:** §13.1 (PSL); dictamen de ampliación §3.4, §4.3, §4.4. Skills: Doctor Rust (`doctor-rust`, `rendimiento`).

**Ficheros:** crear `core/crates/korin-core/src/check/psl.rs`, test `core/crates/korin-core/tests/check_psl.rs`, fuzz
`core/fuzz/fuzz_targets/psl_load.rs`; `docs/formats.md` (sección «KPS1: sufijos públicos»).

**Interfaces (Produces):**
```rust
pub struct PublicSuffixes { /* rules: exact, wildcard, exception */ }
pub enum PslError { BadMagic, BadRule { line: usize }, NotSorted, TooLarge, TooManyRules }
impl PublicSuffixes {
    pub fn from_kps1(bytes: &[u8]) -> Result<PublicSuffixes, PslError>;
    pub fn registrable<'a>(&self, host_ascii: &'a str) -> Option<&'a str>;  // eTLD+1; None if host is a suffix
    pub fn is_known_suffix(&self, name: &str) -> bool;                     // `name` matches a rule (not only `*`)
}
pub fn kps1_from_psl_dat(text: &str) -> Result<Vec<u8>, PslError>;        // used by `korin build` (Task 11)
```
KPS1: UTF-8 sin BOM; primera línea `KPS1`; después una regla por línea en ASCII (las reglas Unicode pasan por
`check::url::parse_host`), formas `nombre`, `*.nombre` y `!nombre`, ordenadas por bytes y únicas; sin comentarios ni
líneas vacías; ≤ 2 MiB y ≤ 50 000 reglas; una línea mala invalida el fichero entero. `kps1_from_psl_dat` lee las
secciones ICANN y PRIVATE, quita comentarios (llevan nombres y correos; `docs/legal/fuentes-de-datos.md` §4.8) y rechaza
una regla que no normaliza. `registrable` sigue el algoritmo de publicsuffix.org (regla prevaleciente; regla por defecto
`*`).

- [ ] **Paso 1: Pruebas que fallan:** `registrable_follows_psl_algorithm` (vectores propios escritos desde el
  algoritmo publicado, sin copiar `test_psl.txt`, sobre un KPS1 de prueba: `www.example.co.uk` ⇒ `example.co.uk`, `x.github.io` ⇒ `x.github.io`, regla comodín y excepción), `suffix_itself_has_no_registrable`,
  `comments_are_dropped_and_rules_sorted`, `unicode_rule_becomes_punycode`, `unsorted_kps1_is_rejected`,
  `over_50000_rules_is_rejected`, `bad_line_rejects_the_whole_file`.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_psl`.
- [ ] **Paso 3: Implementar** y documentar KPS1 en `docs/formats.md` (incluida la licencia MPL-2.0 del contenido y
  dónde se publica su forma fuente, Tarea 13). Fuzz `psl_load` (`from_kps1` y `registrable` sobre la entrada).
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): KPS1 public suffix rules and registrable domains`.

---

### Task 4: Confusables y mezcla de alfabetos

**Spec:** §2.3 (letras que se confunden, mezcla de alfabetos), §10 (excepción Unicode-3.0), §12 (empaquetado: lo
decide esta tarea). Skills: Doctor Rust (`doctor-rust`, `rendimiento`).

**Ficheros:** crear `core/crates/korin-core/data/confusables.txt` (copia sin modificar de
`https://www.unicode.org/Public/security/latest/confusables.txt`), `core/crates/korin-core/src/check/{confusables.rs,
scripts.rs}`, test `core/crates/korin-core/tests/check_confusables.rs`, fuzz `core/fuzz/fuzz_targets/check_confusables.rs`;
`scripts/check_spdx_headers.py` (`EXCEPTIONS`, `None`); `docs/formats.md`.

**Interfaces (Produces):**
```rust
pub const CONFUSABLES_VERSION: &str;           // the file's `# Version:` value
pub const CONFUSABLES_SHA256: &str;            // of the vendored file, also in the ficha `unicode-confusables`
// Amendment 69 (Task 1 implementer's note): this task writes the version and the SHA-256 into that ficha of
// fuentes-de-datos.md §11; Task 1 leaves them pending.
pub fn skeleton(s: &str) -> String;            // fold, then confusables prototype, then ASCII lowercase
pub enum ScriptClass { Common, Latin, Greek, Cyrillic, Armenian, Hebrew, Arabic, Devanagari, Thai, Georgian,
                       Hangul, Han, Hiragana, Katakana, Bopomofo, Other }
pub fn script_of(c: char) -> ScriptClass;      // own coarse table of Unicode block ranges
pub fn is_mixed_script(label: &str) -> bool;
```
La tabla entra con `include_str!` y se analiza una vez (`std::sync::LazyLock`); nada se descarga. No hay datos de
normalización (no se añade crate): `skeleton` primero pliega con una tabla propia las letras latinas con diacrítico
de U+00C0–U+017F a su base, y después aplica el prototipo de `confusables.txt`; la limitación (otros diacríticos no se
pliegan) se documenta. `script_of` es una tabla propia de rangos de bloques (datos de hecho, no `Scripts.txt`, que
necesitaría otra excepción). Mezcla: ≥ 2 clases distintas de `Common`, salvo las combinaciones permitidas de UTS #39
«Highly Restrictive» (`{Latin, Han, Hiragana, Katakana}`, `{Latin, Han, Bopomofo}`, `{Latin, Han, Hangul}` y sus
subconjuntos); `Other` mezclado con cualquier otra clase es mezcla.

- [ ] **Paso 1: Pruebas que fallan:** `cyrillic_lookalike_skeleton_is_latin` (`раураl` ⇒ `paypal`),
  `accented_latin_folds` (`paypál` ⇒ `paypal`), `mixed_latin_cyrillic_label_is_mixed` (`pаypal`),
  `all_cyrillic_label_is_not_mixed`, `japanese_with_latin_is_allowed`, `digits_and_hyphen_are_common`,
  `vendored_file_matches_version_and_sha256`.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_confusables`.
- [ ] **Paso 3: Implementar**; la versión y el SHA-256 van también a la ficha `unicode-confusables` (Tarea 1). Fuzz
  `check_confusables`.
- [ ] **Paso 4: Verificar** las puertas Rust y `python3 scripts/check_spdx_headers.py`.
- [ ] **Paso 5: Commit** `feat(core): confusable skeletons and mixed-script labels for the link checker`.

---

### Task 5: Extracción de enlaces y dominios del texto

**Spec:** §2.2, §5 (límites). Skills: Doctor Rust (`doctor-rust`, `rendimiento`).

**Ficheros:** crear `core/crates/korin-core/src/check/extract.rs`, test `core/crates/korin-core/tests/check_extract.rs`,
fuzz `core/fuzz/fuzz_targets/check_extract.rs`.

**Interfaces:**
- Consumes: `PublicSuffixes::is_known_suffix` (Tarea 3), `CheckLimits` (Tarea 2).
- Produces:
```rust
pub enum ItemSource { Link, Domain, Email }
pub struct RawItem { pub text: String, pub source: ItemSource }
pub struct Extracted { pub items: Vec<RawItem> /* ≤ limits.items, distinct, in text order */,
                       pub more: usize /* distinct items left out */, pub bare_domains_searched: bool }
pub fn extract(text: &str, psl: Option<&PublicSuffixes>, limits: &CheckLimits) -> Extracted
```
Reglas fijas: un enlace empieza por `http://`, `https://` (sin distinguir mayúsculas), `www.` (se trata como `http`)
o uno de los esquemas peligrosos de la spec (`javascript:`, `data:`, `intent:`, `file:`); termina en espacio Unicode,
en `<>"'«»“”` o al final del texto; luego se quitan de su final `.,;:!?` y un `)`/`]`/`}` sin pareja dentro del enlace.
Los puntos `。．｡` cuentan como punto. Un correo `local@dominio` da su dominio (`Email`). Un dominio suelto (`Domain`)
es `etiqueta(.etiqueta)+` con un sufijo que `is_known_suffix` reconoce y al menos una etiqueta más; sin PSL no se
buscan (`bare_domains_searched = false`). Dos apariciones iguales cuentan una vez.

- [ ] **Paso 1: Pruebas que fallan:** `wrapped_links_keep_their_host` (cada forma del Punto de revisión 2),
  `www_prefix_is_a_link`, `dangerous_schemes_are_items`, `ideographic_full_stop_is_a_dot`,
  `email_gives_its_domain`, `bare_domain_needs_a_known_suffix` (`factura.pdf` no es dominio; `ejemplo.co.uk` sí),
  `without_psl_bare_domains_are_not_searched`, `five_hundred_links_keep_twenty_and_count_the_rest` (`items.len() == 20`,
  `more == 480`), `duplicates_count_once`, `text_of_64_kib_runs_under_200_ms` (en `--release`, con 2 000 candidatos).
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_extract`.
- [ ] **Paso 3: Implementar** (un solo recorrido, sin expresiones regulares). Fuzz `check_extract`: nunca pánico,
  `items.len() <= 20`, cada `text` ≤ 4 096 bytes o marcado para `TooLong` en la Tarea 10.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): link, domain and email extraction with hard limits`.

---

### Task 6: Contexto de listas del comprobador y datos propios

**Spec:** §2.3 (coincidencia con lista), §6, §7 («reutiliza el `DomainSet`»), §11 bis.2, §11 bis.3. Skills: Doctor
Rust (`doctor-rust`, `sistema-de-tipos`).

**Ficheros:** `core/crates/korin-core/src/filter.rs`, `core/crates/korin-core/src/dns/engine.rs`, crear
`core/crates/korin-core/src/check/{lists.rs,data.rs}`, tests `core/crates/korin-core/tests/check_lists.rs` y las de
`dns_engine.rs`/`filter.rs` sin cambios; fuzz `core/fuzz/fuzz_targets/check_data.rs`; `docs/formats.md` (formatos de
`marcas.json` y de parámetros).

**Interfaces (Produces):**
```rust
impl DomainSet {
    pub fn matches_proper_parent(&self, q: &str) -> Option<u8>;  // only parents with ≥ 2 labels, either kind
    pub fn matches_exact_entry(&self, q: &str) -> bool;           // `q` itself is an Exact entry (§63.5.1)
}
impl DnsEngine {
    pub fn blocking_entry(&self, name: &str) -> Option<(Category, u8)>; // first category in PRIORITY not overridden
    pub fn allow_depth_for(&self, name: &str, cat: Category) -> Option<u8>;
}
pub struct Brand { pub id: String, pub tokens: Vec<String>, pub domains: Vec<String> }
pub fn parse_brands(json: &str) -> Result<Vec<Brand>, CheckDataError>;          // ≤ 256 KiB, ≤ 500 brands
pub struct TrackingParams { /* exact names + `prefix*` */ }
impl TrackingParams { pub fn matches(&self, name: &str) -> bool; }               // ASCII case-insensitive
pub fn parse_tracking_params(text: &str) -> Result<TrackingParams, CheckDataError>; // ≤ 64 KiB, ≤ 1000 lines
pub enum ListSlot { Phishing, Malware, Shorteners, Hosting, Psl, Brands, Params }   // code(): snake_case
pub struct CheckLists { /* danger: DnsEngine (phishing + malware, never-block allow), user: DnsEngine (no sets,
                           user allow), shorteners, hosting: Option<DomainSet>, psl: Option<PublicSuffixes>,
                           brands: Option<Vec<Brand>>, params: Option<TrackingParams> */
                        pub missing: Vec<(ListSlot, MissingWhy)> }
pub enum MissingWhy { NotGiven, Unreadable }
```
`DnsEngine::decide` pasa a llamar a `blocking_entry` (mismo comportamiento: lo fijan las pruebas y el fuzz del filtro,
que no se tocan). La coincidencia de «Peligro» es `danger.blocking_entry(host)`: las mismas reglas que el filtro
(§11 bis.2), con la lista de nunca bloquear como allow de todas las categorías, como hace `EngineConfig`. «Tú permitiste
este dominio» es `user.allow_depth_for(host, cat) >= depth` (la regla de phishing y malware del filtro); no cambia el
nivel. `marcas.json`: `{"version":1,"brands":[{"id":"…","tokens":["…"],"domains":["…"]}]}`, `deny_unknown_fields`,
tokens ASCII en minúscula de ≥ 4 caracteres, dominios normalizados. Parámetros: una línea por nombre (`fbclid`) o
prefijo (`utm_*`), `#` comenta. Un dato que no valida se trata como ausente (`Unreadable`), nunca como vacío.

**Qué cubre nunca bloquear (§63.5.1; lo fija esta tarea con `fichero:línea` de la base, y el implementador lo
re-verifica y lo copia a `docs/formats.md`, «Comprobador»):**
- **En la compilación** (`core/crates/korin-cli/src/build.rs:999-1015`, `apply_never_block`, llamada en `:1051` para
  todo tipo de dominios): quita la entrada **igual** a un nombre protegido y la entrada de **sufijo** que es padre
  propio de uno (`proper_parents`, `:991-994`). **No** quita un subdominio de un nombre protegido: una entrada
  `x.google.com` de una fuente se queda. Los tipos de «Precaución» no pasan por ella (Tarea 11).
- **En el filtro y en el contexto `danger`** (`core/crates/korin-core/src/dns/engine.rs:212-219`, `allow_depth`, y
  `:223-243`, `decide`): cada nombre de nunca bloquear se envía como permiso de todas las categorías
  (`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/EngineConfig.kt:65`, primero en `:129`) y casa con
  su nombre y **todos sus subdominios**; contra `ads`/`trackers` siempre gana (`engine.rs:233`), contra
  `phishing`/`malware` solo si tiene al menos tantas etiquetas como la entrada que bloquea (`engine.rs:232`): `google.com`
  no tapa una entrada de phishing `sites.google.com`.
- Por tanto nunca bloquear **no da «Peligro» ni lo quita** en un subdominio más profundo listado, y **no dice nada** de
  una página bajo un host de una plataforma grande: eso es la sección de sitios exactos de alojamientos (Tareas 7, 11
  y 14).

- [ ] **Paso 1: Pruebas que fallan:** `proper_parent_never_matches_self` (`duckdns.org` no; `x.duckdns.org` sí),
  `danger_uses_filter_rules` (entrada exacta no alcanza subdominios; sufijo sí), `never_block_overrides_like_the_filter`,
  `user_allow_does_not_hide_danger` (sigue `Phishing`, y `allow_depth_for` lo marca), `plain_user_allow_is_not_for_phishing`,
  `brands_reject_short_token`, `brands_reject_unknown_field`, `params_prefix_and_exact`, `unreadable_list_is_missing_not_empty`,
  `never_block_parent_does_not_hide_deeper_danger_entry` (`google.com` en nunca bloquear, phishing exacto
  `sites.google.com` ⇒ `blocking_entry == Some((Phishing, 3))`), `never_block_covers_subdomains_always_for_ads_by_depth_for_danger`,
  `exact_entry_is_not_matched_by_proper_parent_rule_of_its_own_name` (`matches_exact_entry("sites.google.com")` sí,
  `matches_proper_parent("sites.google.com")` no), y las pruebas existentes de `dns_engine` y `filter` sin cambios.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_lists`.
- [ ] **Paso 3: Implementar.** Fuzz `check_data` (`parse_brands`, `parse_tracking_params`).
- [ ] **Paso 4: Verificar** las puertas Rust; `cargo test -p korin-core --test dns_engine --test filter` sin diff en esos
  ficheros de prueba.
- [ ] **Paso 5: Commit** `feat(core): link checker list context with the DNS filter's own matching rules`.

---

### Task 7: Analizadores y agregador

**Spec:** §2.3, §2.4, §3, §4, §7 (contrato de analizador), §11 bis.3, §12 (lista de señales: la fija esta tarea).
Skills: Doctor Rust (`doctor-rust`, `sistema-de-tipos`).

**Ficheros:** crear `core/crates/korin-core/src/check/{signals.rs,verdict.rs}`, test
`core/crates/korin-core/tests/check_signals.rs`.

**Interfaces:**
- Consumes: `ParsedUrl`/`Host` (T2), `PublicSuffixes` (T3), `skeleton`/`is_mixed_script` (T4), `CheckLists` (T6).
- Produces:
```rust
pub enum Severity { Danger, Caution }
pub enum SignalCode { ListPhishing, ListMalware, SchemeDangerous, SchemeUnknown, Http, IpHost, Userinfo, Port,
    Punycode, MixedScript, ConfusableBrand, BrandInDomain, Shortener, Hosting, UserContentHost, ManySubdomains,
    LongHost, QrWifiOpen, QrWifiWeak, QrPremiumNumber }
impl SignalCode { pub fn code(self) -> &'static str; pub fn severity(self) -> Severity; } // snake_case; fixed severity
pub struct Signal { pub code: SignalCode, pub part: String /* ≤ part_bytes */ }
pub enum IssueCode { ListMissing(ListSlot), ListUnreadable(ListSlot), TooManyItems, LinkTooLong, BadHost,
    Unparsable, TimeLimit, BareDomainsNotSearched }                     // code(): "list_missing:phishing", …
pub struct Findings { pub signals: Vec<Signal>, pub issues: Vec<IssueCode> }
pub struct CheckedItem { pub url: ParsedUrl, pub registrable: Option<String> }
pub trait Analyzer: Send + Sync {
    fn id(&self) -> &'static str;
    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings);
}
pub fn analyzers() -> &'static [&'static dyn Analyzer];
pub enum Level { Danger, Caution, NoMatch, Unchecked, Empty }        // code(): "danger", "caution", "nomatch", …
pub fn level_of(signals: &[Signal], issues: &[IssueCode], items: usize) -> Level;
```
Gravedad fija: `ListPhishing` y `ListMalware` son `Danger`; todas las demás, `Caution`. Analizadores (uno por familia):
listas (`danger`), esquema (`SchemeDangerous`, `SchemeUnknown`, `Http`), dirección (`IpHost`, `Userinfo`, `Port`,
`LongHost`, `ManySubdomains`), letras (`Punycode` si `typed_xn`, `MixedScript` por etiqueta), marca (`BrandInDomain`
si un token aparece en el host en ASCII y el host no es ni cuelga de un dominio oficial de esa marca;
`ConfusableBrand` si solo aparece tras `skeleton`), acortador (`shorteners.matches_normalized`) y alojamiento
(`Hosting` con `hosting.matches_proper_parent`; **`UserContentHost` con `hosting.matches_exact_entry(host)`**: el host
es exactamente uno de la sección de sitios exactos de la Tarea 14, p. ej. `sites.google.com`; §63.5.1, R-128). Las
dos reglas de alojamiento corren aunque el host cuelgue de un nombre de nunca bloquear (la lista de nunca bloquear
solo cuenta para `danger`).
**Frontera del token de marca (§63.5.6):** un token casa solo con una **etiqueta entera** del host o con una **parte
entre guiones** de una etiqueta (la etiqueta partida por `-`), nunca como subcadena suelta: con el token `ejemplo`,
`ejemplo.cuenta.test` y `ejemplo-login.test` dan señal; `contraejemplos.test` y `ejemplos.test` no. `ConfusableBrand`
aplica la misma frontera sobre `skeleton` de cada etiqueta (y de cada parte entre guiones). **Un analizador que necesita una lista ausente añade `ListMissing`/`ListUnreadable`
de esa lista y no calla.** `level_of`: algún `Danger` ⇒ `Danger`; si no, algún `Caution` ⇒ `Caution`; si no, algún
problema ⇒ `Unchecked`; si no, sin elementos ⇒ `Empty`; si no, `NoMatch`. El registrable resaltado es
`psl.registrable(host)`; sin PSL es el host entero y el problema `ListMissing(Psl)`.

- [ ] **Paso 1: Pruebas que fallan:** una por código con su caso mínimo (p. ej. `userinfo_signal_on_at_before_host`,
  `brand_on_foreign_domain` con la marca de prueba `ejemplo` y dominio oficial `ejemplo.test`,
  `brand_official_subdomain_is_silent`, `hosting_only_on_subdomains`, `shortener_is_caution_never_no_match`);
  `page_on_user_content_host_is_caution_never_no_match` (Punto de revisión 6: `hosting` con la entrada exacta
  `sites.google.com`, `google.com` en nunca bloquear, `https://sites.google.com/view/x` ⇒ `Caution` con
  `user_content_host` y registrable `google.com`; `https://www.google.com/` ⇒ sin `user_content_host`);
  `brand_token_needs_label_or_hyphen_boundary` (los cuatro casos de la frontera), `confusable_brand_uses_the_same_boundary`;
  `each_missing_slot_prevents_no_match` (propiedad con proptest: para cada `ListSlot` ausente y cualquier enlace,
  `level_of != NoMatch`), `danger_wins_over_caution`, `issue_without_signal_is_unchecked`, `zero_items_is_empty`,
  `analyzer_contract_adding_one_touches_no_other` (un analizador de prueba registrado aparte solo añade sus señales).
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_signals`.
- [ ] **Paso 3: Implementar** y documentar en `docs/formats.md` cada código con su gravedad.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): link checker analyzers and the level aggregator`.

---

### Task 8: Limpieza del enlace (sanitizador)

**Spec:** §13.4 (punto 1), §4. Skills: Doctor Rust (`doctor-rust`).

**Ficheros:** crear `core/crates/korin-core/src/check/clean.rs`, test `core/crates/korin-core/tests/check_clean.rs`,
fuzz `core/fuzz/fuzz_targets/check_clean.rs`.

**Interfaces:**
- Consumes: `ParsedUrl::query` (T2), `TrackingParams` (T6).
- Produces:
```rust
pub enum CleanOutcome { Cleaned { url: String, removed: Vec<String> }, Unchanged, NotCleaned, NotApplicable }
pub fn clean_url(url: &ParsedUrl, params: Option<&TrackingParams>, limits: &CheckLimits) -> CleanOutcome
```
Solo `http`/`https` con host (si no, `NotApplicable`). Se cortan de la cadena original los segmentos `nombre=valor`
del query cuyo nombre (decodificado por porcentaje para comparar) está en la lista, con su `&`; el resto, el
fragmento, el host y la codificación quedan **byte a byte**. Sin lista, con un `%` mal formado en un nombre, con `;`
como separador o con un query que no se puede partir sin ambigüedad ⇒ `NotCleaned` («no se ha podido limpiar»); la lista
ausente no añade nada a `issues` (limpiar no es un resultado de seguridad).
Limpiar nunca toca el nivel (el informe lo lleva aparte).

- [ ] **Paso 1: Pruebas que fallan:** `utm_and_fbclid_removed_rest_byte_identical`, `prefix_rule_matches_case_insensitive`,
  `fragment_and_encoding_untouched`, `no_tracking_params_is_unchanged`, `bad_percent_in_name_is_not_cleaned`,
  `semicolon_separator_is_not_cleaned`, `missing_list_is_not_cleaned`, `cleaning_never_changes_the_level` (mismo
  `level_of` con y sin limpieza), `non_http_is_not_applicable`.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_clean`.
- [ ] **Paso 3: Implementar.** Fuzz `check_clean`: el resultado `Cleaned` vuelve a dar el mismo `host.ascii` con
  `parse_url` y es más corto que la entrada.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): tracking parameter removal that never changes the verdict`.

---

### Task 9: Contenido de un QR ya leído

**Spec:** §2.3 (QR que no es un enlace), §5. Skills: Doctor Rust (`doctor-rust`).

**Ficheros:** crear `core/crates/korin-core/src/check/qr.rs`, test `core/crates/korin-core/tests/check_qr.rs`, fuzz
`core/fuzz/fuzz_targets/check_qr.rs`.

**Interfaces (Produces):**
```rust
pub enum QrKind { Url, Wifi, Contact, Sms, Tel, Email, Geo, Payment, Text }   // code(): snake_case
pub struct QrSummary { pub kind: QrKind, pub fields: Vec<(&'static str, String)> /* each value ≤ part_bytes */,
                       pub signals: Vec<Signal>, pub issues: Vec<IssueCode> /* enmienda 71, §89.3 */,
                       pub text_for_links: String }
pub enum QrError { TooLarge }
pub fn classify_qr(payload: &str, psl: Option<&PublicSuffixes>, limits: &CheckLimits) -> Result<QrSummary, QrError>
// IssueCode (T7) gains WifiPasswordHoldsAddress, code() "wifi_password_holds_address": no part, no content
```
Formas: `WIFI:` (campos `S`, `T`, `H` con escapes `\;` `\,` `\:` `\\`; **la contraseña `P` nunca se devuelve**;
`T:nopass` o sin `T` ⇒ `QrWifiOpen`; `T:WEP` ⇒ `QrWifiWeak`), `MECARD:` y `BEGIN:VCARD` (`Contact`; solo nombre,
teléfonos, correos y URL; sus URL y dominios van a `text_for_links`), `SMSTO:`/`sms:` y `tel:` (número normalizado;
`QrPremiumNumber` solo para números españoles de tarificación adicional conocidos sin red: `803`, `806`, `807`, `905`
y `118xx`, con prefijo `+34` o `0034` opcional; la fuente, el plan de numeración de la CNMC, con URL y fecha en un
comentario), `mailto:` (`Email`), `geo:` (`Geo`), `bitcoin:`, `ethereum:` y el QR SEPA `BCD` (`Payment`: solo dice
qué es y el destinatario), `http(s)://` (`Url`); cualquier otra cosa es `Text` y entera va a `text_for_links`,
**sin el segmento `P` de cualquier marca `WIFI`** (enmienda 71, decisión del coordinador en la revisión de la Tarea 9,
`review-t9.md`).
**La contraseña wifi, en toda la salida (enmienda 71):** la regla de `P` cubre **toda** la salida de `classify_qr`
(`fields`, `signals[].part` y `text_for_links`) sea cual sea la forma que lleve una marca `WIFI` (campos de vCard o
MECARD, cuerpo de un SMS, `mailto:`, `geo:`, `Text`): de cada valor se quita el segmento `P`. Lo que va detrás del `;;`
de un `WIFI:` válido sigue siendo `Wifi`, y esa cola va a `text_for_links` (también sin `P`). **Campos repetidos:**
`fields` puede repetir clave (`tel`, `email`, `url`, `number`, `to`; hasta **5** valores por clave, en su orden).
**Una contraseña quitada no es un escondite (§89.3; una regla para toda forma, también el `WIFI:` de primer
nivel):** cada valor `P` quitado se pasa, **sin devolverlo**, por `extract` (T5) con la misma `psl`; si da algún
elemento (enlace, dominio o correo), o si `bare_domains_searched` es falso y el valor tiene la forma
`etiqueta(.etiqueta)+` (sin PSL no se sabe: lado seguro), `issues` gana **`IssueCode::WifiPasswordHoldsAddress`** una
vez, sin `part` y sin texto. Un problema deja la comprobación incompleta, así que el resultado **nunca** es el limpio:
`Unchecked` («No se pudo comprobar del todo»), o `CAUTION_INCOMPLETE` si hay una «Precaución»; «Peligro» sigue
«Peligro» (decisión (z)). Una contraseña real con forma de dirección da ese aviso: dirección segura y raro. La
contraseña sigue sin devolverse nunca; el objetivo de fuzz `check_qr` mantiene «`P` nunca en la salida».

- [ ] **Paso 1: Pruebas que fallan:** `wifi_open_network_is_caution`, `wifi_password_never_returned`,
  `wifi_escapes_are_read`, `premium_806_with_plus34_is_caution`, `ordinary_mobile_number_is_not_premium`,
  `vcard_urls_go_to_links`, `sepa_payment_names_recipient`, `over_4096_bytes_is_too_large`, `plain_text_is_text`;
  enmienda 71: `wifi_password_redacted_in_every_form` (una marca `WIFI:…;P:secreto;;` dentro de un campo de vCard, de
  MECARD, del cuerpo de un SMS, de un `mailto:`, de un `geo:` y de un `Text`: «secreto» no aparece en ningún `fields`,
  `signals[].part` ni `text_for_links`), `text_after_wifi_terminator_stays_wifi_and_goes_to_links` (la cola tras `;;`
  llega a `text_for_links`, sin `P`, y el tipo sigue `Wifi`), `repeated_qr_fields_keep_every_value` (cinco `TEL` en
  una vCard ⇒ cinco valores de `tel` en orden; el sexto no entra); §89.3: `link_hidden_in_wifi_password_is_never_clean`
  (`WIFI:S:net;T:WPA;P:https://evil.example/login;;` dentro de un `Text`, de un campo de vCard, de MECARD, del cuerpo
  de un SMS, de un `mailto:`, de un `geo:` y como `WIFI:` de primer nivel: `issues == [WifiPasswordHoldsAddress]`,
  «evil.example» en ninguna parte de la salida; y por `check_qr` (T10) el nivel nunca es `nomatch`; un `P` sin forma de
  dirección ⇒ sin el problema).
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_qr`.
- [ ] **Paso 3: Implementar.** Fuzz `check_qr`.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): classify decoded QR payloads and flag open wifi and premium numbers`.

---

### Task 10: Comprobación completa, informe y JNI

**Spec:** §5, §7 (JNI), §11 bis.1 (tipo de error del 5b); pendientes CORE-P06, CORE-P08, CORE-P09. Skills: Doctor
Rust (`doctor-rust`, `unsafe-ffi`, `rust-movil`).

**Ficheros:** crear `core/crates/korin-core/src/check/run.rs`, `core/crates/korin-jni/src/{api.rs,lib.rs}`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/core/{KorinNativeApi.kt,KorinNative.kt}`, tests
`core/crates/korin-core/tests/check_run.rs`, `core/crates/korin-jni/src/api.rs` (pruebas), fuzz
`core/fuzz/fuzz_targets/jni_check.rs`; `docs/formats.md` («Comprobador»: configuración, informe y errores).

**Interfaces:**
- Consumes: todo lo de T2–T9.
- Produces:
```rust
pub struct CheckReport { /* level, complete, issues, more, qr, items */ }
impl CheckReport { pub fn to_json(&self) -> String; }               // ≤ 256 KiB
pub fn check_text(lists: &CheckLists, text: &str, deadline: std::time::Instant, limits: &CheckLimits) -> CheckReport;
pub fn check_qr(lists: &CheckLists, payload: &str, deadline: std::time::Instant, limits: &CheckLimits)
    -> Result<CheckReport, QrError>;
// korin-jni
pub fn check_open(config_json: &str) -> Result<i64, ApiError>;        // ≤ 4 contexts
pub fn check_text(id: i64, text: &str, budget_ms: i64) -> Result<String, ApiError>;
pub fn check_qr(id: i64, payload: &str, budget_ms: i64) -> Result<String, ApiError>;
pub fn check_close(id: i64) -> Result<(), ApiError>;
```
```kotlin
fun nativeCheckOpen(configJson: String): Long
fun nativeCheckText(check: Long, text: String, budgetMs: Long): String
fun nativeCheckQr(check: Long, payload: String, budgetMs: Long): String
fun nativeCheckClose(check: Long)
```
`configJson`: `{"lists":{"phishing":p,"malware":p,"shorteners":p,"hosting":p,"psl":p},"brands":"<texto>"|null,
"params":"<texto>"|null,"allow":[{"domain":…,"categories":[…]}],"never_block":["…"]}` (rutas absolutas o `null`,
`deny_unknown_fields`); una lista que no carga se registra en `missing`, no hace fallar la apertura. Informe:
`{"version":1,"level":…,"complete":b,"issues":[…],"more":n,"qr":null|{"kind":…,"fields":{"<clave>":["…",…]}},"items":[{"text":…,
"source":"link|domain|email","level":…,"host":…|null,"host_unicode":…|null,"registrable":…|null,"signals":[{"code":…,
"severity":…,"part":…}],"issues":[…],"allowed_by_user":b,"clean":{"status":"cleaned|unchanged|not_cleaned|not_applicable",
"url":…|null,"removed":[…]}}]}`. `complete` es `issues` (global y de cada elemento) vacío. El plazo se mira antes de
cada elemento; los que quedan van con `TimeLimit` y se cuentan. Errores (kinds del 5b): texto > 65 536 bytes o QR >
4 096 ⇒ `limit`; `budgetMs` fuera de 1..=600 000 ⇒ `limit`; asa desconocida ⇒ `argument`; configuración mala ⇒
`content`. **`issues` de un QR (enmienda 71, §89.3):** los `QrSummary.issues` van a los `issues` globales del informe con su
código (`wifi_password_holds_address`), sin parte ni texto; entran en la tabla de códigos de `docs/formats.md` (R-04).
**`qr.fields` (enmienda 71):** un objeto cuyas claves son las de `QrSummary.fields` y cuyos valores son
**listas** de cadenas, en su orden (una clave puede repetirse hasta 5 veces, Tarea 9); nunca una cadena suelta.
**CORE-P06:** los `_ => ErrorKind::Content` sobre enums exhaustivos de `api.rs` pasan a `match`
exhaustivos. **CORE-P08:** nota en la doc de `PartialEq<str>` de `ApiError`. **CORE-P09:** `allow has more than
10000 entries` sale como `limit`.
**Plazo y apertura (§63.5.3):** el plazo de **3 000 ms** del motor **no** incluye `check_open`: el `deadline` se fija al
entrar en `check_text`/`check_qr`. La espera de la app (3 000 + 2 000 ms, Tarea 20) cubre apertura, comprobación y
cierre; la apertura con listas de tamaño real tiene su propia cota (≤ 2 000 ms, Tarea 24). Se documenta así en
`docs/formats.md`. **R-04:** cada código del informe que cruza JNI (`level`, `severity`, `signals[].code`,
`issues[]`, `qr.kind`, `clean.status`) queda en una tabla de `docs/formats.md`; Rust `codes_match_formats_md` (todo
`code()` está en la tabla y nada más) en esta tarea, y la prueba Kotlin `every_engine_code_has_a_kotlin_mapping`
(misma tabla frente a `CheckReportParser`) en la Tarea 20.

- [ ] **Paso 1: Pruebas que fallan:** `phishing_list_hit_is_danger_with_registrable`, `allowed_by_user_keeps_danger`,
  `missing_list_report_is_incomplete_never_nomatch`, `time_limit_marks_remaining_items`,
  `more_than_twenty_is_incomplete`, `text_over_limit_is_limit_error`, `report_json_round_trips_schema` (cada clave del
  esquema, nada más), `qr_wifi_report_has_no_password`, `five_contexts_is_limit`, `close_twice_is_ok`,
  `panic_in_check_becomes_internal_exception` (JVM, `--features jvm-test`),
  `lone_surrogate_text_is_an_error_not_a_panic` (JVM: cadena Java con un sustituto suelto), `allow_over_10000_is_limit`
  (CORE-P09), `codes_match_formats_md`, `deadline_starts_after_open` (una apertura lenta de prueba no consume el plazo de la comprobación),
  `repeated_qr_fields_keep_every_value` (enmienda 71: una vCard con dos `tel` y dos `email` ⇒ `"tel":[a,b]`,
  `"email":[c,d]` en el JSON, en orden), `wifi_password_address_is_a_report_issue` (§89.3: el informe lleva
  `"issues":["wifi_password_holds_address"]`, `complete` falso, nivel distinto de `nomatch`, y el JSON entero no
  contiene el valor de `P`).
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_run` y `cargo test -p korin-jni`.
- [ ] **Paso 3: Implementar.** Fuzz `jni_check` (configuración + texto a través de `api::check_*`).
- [ ] **Paso 4: Verificar** las puertas Rust y `cargo test -p korin-jni --features jvm-test`.
- [ ] **Paso 5: Commit** `feat(core,jni): link checker entry points with the coded error type`.

---

### Task 10b: Señales del mensaje (enmienda 73, carril R2)

**Por qué:** orden del titular del 2026-12-20 («total prioridad» a las estafas por SMS) y dictamen §93 del director.
Su ejemplo: un SMS que empieza por el nombre de una paquetería, dice «Incidencia en la entrega de su paquete por falta
de datos. Actualice para poder realizar el reenvio:» y enlaza a un acortador con una ruta que es ese nombre con letras
repetidas. **Ningún fichero comprometido escribe el nombre de una entidad real dentro de un mensaje de estafa
fabricado** (§95.1): ni las pruebas, ni sus nombres, ni sus comentarios, ni los mensajes de commit. Hoy da
como mucho «Precaución» por el acortador solo, y «Sin coincidencias» sin esa lista. **Spec:** §2.3, §3 (enmendados),
§4. **Implementa Opus, esfuerzo alto; revisa Opus, esfuerzo alto** (la entrada es texto que escribe un desconocido).
Skills: Doctor Rust (`doctor-rust`, `sistema-de-tipos`, `rendimiento`).
**Carril R2, un implementador:** solo `core/crates/korin-core/src/check/` y sus pruebas (`core/crates/korin-core/tests/`).
`docs/formats.md`, `core/fuzz/Cargo.toml` y el bucle de `core.yml` siguen con sus titulares: los cambios de R2 en
ellos van **los últimos** (§90.4(2)). **El nivel sigue siendo «Precaución»: ninguna señal de esta tarea es `Danger` y
ninguna combinación de señales da «Peligro»** (una tienda que escribe «tu pedido lo trae <paquetería>: https://bit.ly/…» tiene
la misma forma que la estafa; llamar estafa a una dirección por una regla es el anti-objetivo legal).

**Frases (§95.2, §96.3):** las tres están leídas: `check_signal_brand_named_elsewhere`, `check_signal_brand_in_path`
(**aceptada** en el §12 del carril L: cierta para la coincidencia exacta, la de letras confundibles y la de letras
repetidas; se copia **byte a byte**; una cuarta clase de coincidencia la devuelve al abogado) y **una sola**
`check_signal_asks_action` para las cuatro clases (§96.1.7; un cambio de las clases la devuelve).
**Tres commits, en este orden:**
1. **Commit 1, el lector (`data.rs` solo; puede empezar ya; aterriza antes del fichero de la Tarea 14):**
   `feat(core): brand names as written in a message in marcas.json`.
2. **Commit 2 (tras integrarse la Tarea 10, que crea `run.rs`, y el commit 1 de la Tarea 14):**
   `brand_named_elsewhere` y `brand_in_path`: `feat(core): message signals brand_named_elsewhere and brand_in_path`.
3. **Commit 3, el último y separable (tras el commit 2 de la Tarea 14):** `asks_action`:
   `feat(core): message signal asks_action (closed set of four asks)`. **Si `asks_action` no pasa la puerta de los
   corpus, el director lo corta de la V1** y este commit no se integra: con él se van la variante `AsksAction`, el
   conjunto de peticiones, la condición «hay una petición» de `brand_named_elsewhere` y el texto `check_signal_asks_action`.

**Ficheros:** commit 1: `core/crates/korin-core/src/check/data.rs`, `core/crates/korin-core/tests/check_lists.rs`
(pruebas nuevas del lector). Commits 2 y 3: crear `core/crates/korin-core/src/check/message.rs`;
`core/crates/korin-core/src/check/{mod.rs,signals.rs,extract.rs,run.rs}`; crear
`core/crates/korin-core/tests/check_message.rs` y `core/crates/korin-core/tests/check_message_corpus.rs`; crear
`core/crates/korin-core/tests/data/sms_golden.txt` (la plantilla de la prueba de oro) y
`core/crates/korin-core/tests/data/marcas-prueba.json`; crear `core/fuzz/fuzz_targets/check_message.rs`, y, los
últimos, `core/fuzz/Cargo.toml` (`[[bin]] check_message`), `.github/workflows/core.yml` (el bucle de `fuzz-smoke` y
un tercer cronómetro en release, `message_of_64_kib_with_real_brands_runs_under_200_ms`, con «1 passed» como los dos
de hoy) y `docs/formats.md` («Comprobador»: los tres códigos, su gravedad `caution`, el significado de `part` y los
campos nuevos de `marcas.json`). **Los corpus** (`core/crates/korin-core/tests/data/sms_corpus_legit.tsv`,
`sms_corpus_scam.tsv`, `sms_corpus_marcas.json`, `sms_corpus_lists.txt` y `sms_corpus_exceptions.tsv`) **los escribe el carril S**, no quien
implementa esta tarea, en su propio commit `test(core): fabricated SMS corpora for the message signals`.

**Interfaces:**
- Consumes: `extract`/`RawItem`/`ItemSource` (T5), `skeleton` (T4), `CheckLists`/`Brand`/`ListSlot` (T6),
  `SignalCode`/`Signal`/`Findings`/`CheckedItem` (T7), `check_text` (T10).
- Produces:
```rust
// data.rs (commit 1): two optional fields; old files still parse
pub struct Brand { pub id: String, pub tokens: Vec<String>, pub domains: Vec<String>,
                   pub names: Vec<String>,          // matched in any case
                   pub names_cased: Vec<String> }   // also common words or places: matched only as written
pub const MAX_BRAND_NAMES: usize = 16;              // per list, per brand
pub const MAX_BRAND_NAME_BYTES: usize = 64;
pub const MAX_BRAND_NAME_WORDS: usize = 4;
pub const MIN_BRAND_NAME_CHARS: usize = 3;          // letters and digits, not counting spaces or punctuation
// extract.rs (commit 2)
pub fn item_spans(text: &str, psl: Option<&PublicSuffixes>, limits: &CheckLimits) -> Vec<std::ops::Range<usize>>;
// message.rs (commit 2; AskClass and asks in commit 3)
pub fn fold_for_match(s: &str) -> String;
pub struct MessageContext { /* folded words, named brands with their first occurrence, sender brands, asks */ }
pub fn message_context(text: &str, spans: &[std::ops::Range<usize>], lists: &CheckLists) -> MessageContext;
pub trait MessageAnalyzer: Send + Sync {
    fn id(&self) -> &'static str;
    fn analyze(&self, msg: &MessageContext, item: &CheckedItem, lists: &CheckLists, out: &mut Findings);
}
pub fn message_analyzers() -> &'static [&'static dyn MessageAnalyzer];
pub enum AskClass { HealthCard, Delivery, Account, Money }   // code(): "health_card", "delivery", "account", "money"
// signals.rs: SignalCode gains, appended at the end, BrandNamedElsewhere, BrandInPath (commit 2) and AsksAction
// (commit 3); code(): "brand_named_elsewhere", "brand_in_path", "asks_action"; severity(): Caution, all three
```
**Lector (commit 1):** `names` y `names_cased` con `#[serde(default)]` (un `marcas.json` sin ellos sigue valiendo).
Cada nombre: de 1 a `MAX_BRAND_NAME_WORDS` palabras separadas por **un** espacio, sin espacio al principio ni al final;
solo letras (Unicode alfabéticas), dígitos, espacio, `-`, `'`, `.` y `&`; como mucho `MAX_BRAND_NAME_BYTES` bytes y al
menos `MIN_BRAND_NAME_CHARS` letras o dígitos; cada lista con como mucho `MAX_BRAND_NAMES`; **un nombre de
`names_cased` empieza por mayúscula**; **§96.1.6:** un nombre de **≤ 4 letras o dígitos** tiene que ir en
`names_cased` y todo en mayúsculas (una sigla que también es una palabra corriente o una abreviatura al principio de
una frase), si no el fichero se rechaza; ningún nombre se repite en la marca, entre las dos listas, comparando en
minúsculas. Cualquier desviación rechaza el fichero entero (como hoy). **Una marca sin `names` ni `names_cased` no se
reconoce en el texto de un mensaje** (sus `tokens` siguen sirviendo solo para el host).
**`item_spans`:** los intervalos en bytes de **todos** los enlaces, dominios y correos escritos en el texto (también
los que pasan de `CheckLimits::items`), con el mismo escáner que `extract`, en orden y sin solaparse.
**`fold_for_match`:** minúsculas, acentos y diacríticos latinos quitados (`á`→`a`, `ñ`→`n`, `ü`→`u`, …, tabla fija en
el fichero), caracteres de ancho cero quitados (los mismos que `extract`: `U+00AD`, `U+200B`–`U+200D`, `U+2060`,
`U+FEFF`, selectores de variación), `skeleton` y otra vez minúsculas. Se aplica **a los dos lados**: al texto y a cada
nombre y palabra de las listas al cargar.
**Contexto del mensaje (`message_context`), una sola pasada:** el texto con los intervalos de `item_spans` cambiados
por un espacio; las palabras son las secuencias máximas de letras y dígitos, cada una con su trozo original y su forma
plegada; un nombre de `n` palabras casa con `n` palabras seguidas cuyas formas plegadas son las suyas (**palabras
enteras**, nunca una subcadena). Un nombre de `names_cased` casa además solo si el trozo original de su primera palabra
empieza por mayúscula o tiene todas sus letras en mayúscula; **un `names_cased` escrito todo en mayúsculas casa solo
con palabras todas en mayúsculas** (§96.1.6). Un índice de la primera palabra plegada a los nombres
candidatos mantiene la pasada lineal. **Posición de remitente:** la primera línea no vacía, recortada, es
exactamente un nombre de la marca, o la primera línea tiene `:` y las palabras antes del primer `:` son como mucho 4 y
una de ellas abre un nombre de la marca. **Oficial de una marca nombrada:** el host es igual a uno de los `domains` de
una marca nombrada en el mensaje o cuelga de él, **y** no es de las listas de acortadores, alojamiento ni contenido de
usuario (`shorteners.matches_normalized(host)`, §96.1.5, `hosting.matches_proper_parent(host)` o
`hosting.matches_exact_entry(host)` ⇒ nunca oficial, sea cual sea su padre).
Sin `marcas.json` (o ilegible), los analizadores añaden `ListMissing(Brands)`/`ListUnreadable(Brands)`, como el
analizador de marca, y nunca callan.
**Dónde corren:** en `check_text` (`run.rs`), después de los analizadores de cada elemento, sobre cada elemento cuya
fuente es `Link` o `Domain` y que tiene host (nunca `Email`); `check_qr` no los corre. Solo **añaden** señales (contrato
de analizador de la Tarea 7); como mucho una señal de cada código por elemento.
**Las tres señales** (todas `Caution`, todas por elemento):
1. **`brand_named_elsewhere`:** el mensaje nombra una marca de `marcas.json`; el host del elemento **no** es oficial
   de **ninguna** marca nombrada en el mensaje; y al menos una de: (a) una marca nombrada está en posición de
   remitente, (b) el host está en las listas de acortadores (`shorteners.matches_normalized`), de alojamiento o de
   contenido de usuario, (c) (solo con el commit 3) hay una petición de `asks_action` en el mensaje. `part` = el
   trozo original de la **primera** aparición en el texto de un nombre de marca (la de remitente, si la hay).
   «Mira este artículo sobre Ejemplo https://periodico.test/…» calla.
2. **`brand_in_path`:** solo si el host está en las listas de acortadores, alojamiento o contenido de usuario. La ruta
   (sin consulta ni fragmento) se parte por `/`, cada trozo por `.`, y cada pieza y sus partes entre guiones (como la
   frontera de la Tarea 7) se comparan en minúsculas ASCII con **todos** los `tokens` de todas las marcas: igual; o
   igual tras `skeleton`; o igual tras **quitar letras repetidas seguidas** a los dos lados (`pppaquetix` → `paquetix`).
   `part` = la pieza de la ruta como está escrita. Nunca en otros hosts.
3. **`asks_action` (commit 3):** el mensaje tiene al menos un elemento enlace cuyo host no es oficial de una marca
   nombrada en él, y una **frase** (el texto partido por `.`, `!`, `?`, `¿`, `¡` y saltos de línea) contiene una palabra
   de la columna A y una de la columna B de la **misma** clase (palabras enteras, formas plegadas; las de varias
   palabras, seguidas). Se emite en cada elemento enlace cuyo host no es oficial de una marca nombrada. Nunca sin
   enlace; las palabras de urgencia solas no son señal. `part` = el `code()` de la **primera** clase que casa en el
   orden `health_card`, `delivery`, `account`, `money`. Conjunto **cerrado, en español, compilado en el motor** (sin
   canal de datos, sin activo, sin campo de JNI), exactamente:
   - `HealthCard`: A `tarjeta sanitaria`; B `caduca`, `caducada`, `caducado`, `renovar`, `renueve`, `actualizar`,
     `actualice`.
   - `Delivery`: A `paquete`, `paquetes`, `envio`, `envios`, `pedido`, `pedidos`, `entrega`; B `incidencia`,
     `incidencias`, `no entregado`, `no entregada`, `retenido`, `retenida`, `aduana`, `aduanas`, `tasas`,
     `falta de datos`, `direccion incompleta`, `direccion incorrecta`, `direccion erronea`.
   - `Account`: A `cuenta`, `tarjeta`, `acceso`, `banca`; B `bloqueada`, `bloqueado`, `suspendida`, `suspendido`,
     `desactivada`, `desactivado`, `no autorizado`, `no autorizada`, `caduca`, `caducada`.
   - `Money`: A `multa`, `sancion`, `deuda`, `impago`, `reembolso`, `devolucion`; B `pendiente`, `pendientes`, `pagar`,
     `pague`, `abone`, `tramitar`, `reclamar`.

**Prueba de oro (§93.2, §95.1), la redacción del SMS del titular como plantilla:**
`core/crates/korin-core/tests/data/sms_golden.txt` contiene exactamente estas dos líneas (con salto de línea final);
`{marca}` y `{parecido}` son marcadores que rellena cada prueba:
```
{marca}
Incidencia en la entrega de su paquete por falta de datos. Actualice para poder realizar el reenvio: https://corto.test/{parecido}-ejemplo
```
`corto.test` es un acortador de prueba (en la lista `shorteners` de cada prueba que lo usa). **La dirección real del
SMS no se escribe en ningún fichero** (es una página de un tercero que puede cambiar de manos y nada la necesita).
`marcas-prueba.json` (solo marcas inventadas): `paquetix` (`tokens` `["paquetix"]`, `names` `["Paquetix"]`,
`domains` `["paquetix.test"]`) y `ejemplo` (`tokens` `["ejemplo"]`, `names_cased` `["Ejemplo"]`, `domains`
`["ejemplo.test"]`). **El parecido de un `token`** (`lookalike(token)`, en la prueba): el token con su primera letra
escrita tres veces (`paquetix` ⇒ `pppaquetix`); **el parecido de en medio** (`lookalike_middle(token)`, §96.1.9): la
letra de la posición `len/2` (contando desde 0) escrita tres veces (`paquetix` ⇒ `paqueeetix`).

- [ ] **Paso 1: Pruebas que fallan.**
  - Commit 1 (`check_lists.rs`): `brands_without_names_still_parse`, `brands_accept_names_and_names_cased`,
    `brands_reject_name_too_short`, `brands_reject_name_with_bad_char`, `brands_reject_name_with_five_words`,
    `brands_reject_names_cased_lowercase_start`, `brands_reject_repeated_name_across_lists`,
    `brands_reject_more_than_16_names`; §96.1.6: `brands_reject_short_name_outside_names_cased` (`EJM` en `names` ⇒
    rechazo), `brands_reject_short_name_not_all_capitals` (`Ejm` en `names_cased` ⇒ rechazo; `EJM` ⇒ vale).
  - Commit 2 (`check_message.rs`): `item_spans_cover_every_link_domain_and_email` (también más allá de 20),
    `fold_for_match_strips_case_accents_and_zero_width` (`ＰＡＱＵＥＴＩＸ`, `Páquetix`, `Paque\u{200B}tix` ⇒ `paquetix`),
    `brand_named_in_sender_line_with_foreign_link` (⇒ `brand_named_elsewhere`, `part` = el nombre como está),
    `brand_named_before_colon_with_foreign_link`, `brand_named_with_shortener_link`,
    `article_about_a_brand_with_news_link_is_silent` (Ejemplo nombrada en mitad, enlace a `periodico.test` ⇒ nada),
    `official_link_of_a_named_brand_is_silent` (Paquetix nombrada, `https://www.paquetix.test/…` ⇒ nada),
    `hosting_host_under_official_domain_is_never_official`, `shortener_host_is_never_official` (§96.1.5: un host de
    `shorteners` bajo un dominio oficial de una marca nombrada ⇒ no es oficial), `names_cased_needs_capital_or_all_caps`
    (`Ejemplo`/`EJEMPLO` casan; `ejemplo` no), `names_cased_all_capitals_matches_only_all_capitals` (§96.1.6: `EJM`
    casa con «EJM» y no con «Ejm» ni «ejm»), `name_matches_whole_words_only` (`paquetixs` no casa), `brand_without_names_is_not_matched_in_text`,
    `brand_in_path_on_shortener` (`https://corto.test/pppaquetix-ejemplo` ⇒ `part` `pppaquetix`), `brand_in_path_after_skeleton`,
    `brand_in_path_never_on_other_hosts` (`https://periodico.test/paquetix` ⇒ nada), `email_item_gets_no_message_signal`,
    `missing_brands_is_an_issue_never_silence` (sin `marcas.json` ⇒ `list_missing:brands`, nivel distinto de
    `nomatch`), `message_signals_are_caution_never_danger` (y `level_of` con solo ellas ⇒ `Caution`),
    `message_analyzers_only_append` (las señales y problemas de antes, iguales e igual de ordenados),
    `sms_golden_is_caution_with_brand_and_path` (plantilla con `Paquetix`/`pppaquetix`, `marcas-prueba.json` y
    `corto.test` en `shorteners`: nivel `Caution`, el elemento lleva `shortener`, `brand_named_elsewhere` con `part`
    `Paquetix` y `brand_in_path` con `part` `pppaquetix`),
    `sms_golden_middle_letter_repeated_gives_brand_in_path` (§96.1.9: la plantilla con `Paquetix`/`paqueeetix`;
    **defecto: `nomatch` o sin `brand_in_path`**),
    `sms_golden_without_the_shortener_in_lists_is_still_caution` (`shorteners` cargada sin `corto.test`: `brand_named_elsewhere`
    por la posición de remitente; nunca `nomatch`); `message_of_64_kib_with_real_brands_runs_under_200_ms`
    (`#[ignore]`, release, con el `data/marcas.json` real por `include_str!`, 64 KiB de texto con nombres y enlaces).
  - Commit 2 (`check_message_corpus.rs`): **la prueba de oro sobre los datos reales la mueve `marcas.json`** (§95.1):
    `sms_golden_never_no_match_for_any_real_brand` (para **cada** marca de `data/marcas.json`, la plantilla con
    `{marca}` = su primer nombre de `names` o `names_cased` —o su primer `token` si no tiene ninguno— y `{parecido}` =
    `lookalike` de su primer `token`, con `corto.test` en `shorteners`: nivel distinto de `nomatch`, y con
    `brand_in_path`; si la marca tiene nombres, también `brand_named_elsewhere`; **defecto: «Sin coincidencias»** en
    una sola marca); `must_have_brands_are_in_marcas` (§96.1.1: cada id de `MUST_HAVE_BRANDS`, la lista neutra de la
    Tarea 14, está en `data/marcas.json` con `names` o `names_cased` no vacío; ninguna frase de estafa lleva un nombre). Los corpus, con `sms_corpus_marcas.json` (marcas inventadas del carril S) y las listas de
    `sms_corpus_lists.txt`: `legit_corpus_gives_no_message_signal`
    (0 señales de los códigos nuevos en todos los elementos), `scam_corpus_is_never_no_match` (ningún mensaje con
    nivel `nomatch`), `scam_corpus_rows_carry_their_expected_codes` (§96.1.4: cada código de la columna `expected` está
    en algún elemento del mensaje; en el commit 2, los de las filas con `brand_named_elsewhere` o `brand_in_path`; en el
    commit 3, todos), `corpus_exceptions_each_name_a_director_ruling` (cada fila de `sms_corpus_exceptions.tsv`
    lleva `director §<n>`; sin ella, roja), `corpus_sizes_meet_the_floor` (≥ 60 legítimos y ≥ 40 de estafa, ≥ 5 por
    clase).
  - Commit 3: `asks_action_delivery_pair_in_one_sentence`, `asks_action_each_class_has_its_case`,
    `asks_action_words_in_different_sentences_are_silent`, `asks_action_never_without_a_link`,
    `asks_action_silent_when_every_link_is_official_of_a_named_brand`, `urgency_words_alone_are_not_a_signal`
    («urgente», «último aviso», «24 horas» ⇒ nada), `asks_action_part_is_the_first_class_in_order`,
    `brand_named_elsewhere_by_ask_alone` (marca nombrada en mitad, enlace extranjero, petición ⇒ señal); y
    `sms_golden_is_caution_with_brand_and_path` y `sms_golden_never_no_match_for_any_real_brand` pasan a exigir
    también `asks_action` con `part` `delivery`; las pruebas de los corpus, otra vez en verde.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_lists --test check_message --test check_message_corpus`.
- [ ] **Paso 3: Implementar.** Fuzz `check_message` (texto arbitrario y un `marcas.json` arbitrario que pasa
  `parse_brands`, o el de prueba): nunca un pánico; **ninguna señal nueva sin elemento enlace o dominio**; **ninguna
  en un elemento cuyo host es oficial de una marca nombrada**; todo `part` ≤ `CheckLimits::part_bytes`.
- [ ] **Paso 4: Verificar** la puerta Rust local (Restricciones globales) con el tercer cronómetro; **la puerta de los
  corpus** (§93.2): 0 señales nuevas en los legítimos y ningún `nomatch` en los de estafa. **Cada excepción se lista
  y va al director**, que la acepta como límite escrito (fila en `sms_corpus_exceptions.tsv` con su `§`) o estrecha la
  regla. **El revisor (Opus, esfuerzo alto) añade en la revisión diez mensajes legítimos y diez de estafa que el
  implementador no ha visto**, los pasa con el mismo arnés y da el resultado en su informe; un fallo o un acierto de
  más ahí va al director; después el carril S los añade a los corpus. La puerta corre en el commit 2 (con las dos
  señales) y otra vez en el commit 3.
- [ ] **Paso 5: Commits** (los tres de arriba; el del carril S con los corpus, aparte).

**Corpus fabricados (carril S, §93.2):** `sms_corpus_legit.tsv` y `sms_corpus_scam.tsv`, cabecera exacta
`id\tclass\ttext` en los legítimos y **`id\tclass\texpected\ttext` en los de estafa** (§96.1.4: `expected` = los
códigos nuevos que el mensaje tiene que dar, uno o más de `brand_named_elsewhere`, `brand_in_path` y `asks_action`,
separados por comas, nunca vacío; los escribe el carril S antes de que exista el motor; si `asks_action` se corta, sus
filas pasan a límites listados con el fallo del director), una fila por mensaje, el salto de línea del mensaje
escrito `\n`, sin tabuladores dentro del texto.
**Legítimos, ≥ 60** (clases `tracking`: seguimiento con el enlace oficial; `shop`: una tienda que nombra una
paquetería y enlaza a sí misma; `signup`: confirmaciones de alta; `appointment`: recordatorios de cita; `otp`: códigos
de un solo uso; `article`: un amigo que comparte un artículo sobre una marca; `warning`: un aviso público de una
estafa; `invoice`: «su factura está disponible» de una empresa de suministros). **De estafa, ≥ 40**, con las formas de
los avisos públicos (clases `delivery`, `bank`, `tax_refund`, `traffic_fine`, `health_card`, `subscription`).
**Solo nombres inventados** (§95.1): las marcas, en `sms_corpus_marcas.json` (formato de `marcas.json`, ids, nombres y
dominios inventados, dominios bajo `.test`); en los legítimos, los enlaces oficiales son los de esas marcas; todo lo
demás, inventado bajo `.test`, o un host de `sms_corpus_lists.txt` (líneas `shorteners <host>`, `hosting <host>`,
`user_content <host>`, hosts `.test`). **Ningún nombre ni dirección de una entidad real**, y nunca la del SMS del
titular. Los 10 + 10 del revisor siguen la misma regla.
`sms_corpus_exceptions.tsv`: cabecera `id\treason\truling`, vacía al empezar.

---

### Task 11: Tres tipos de lista nuevos en el canal y en la app

**Spec:** §6, §11 bis.4 (canal firmado, versiones antiguas ignoran el tipo nuevo); dictamen de revisión, condiciones
(c) de `shadowwhisperer-urlshortener` y (d) de `shadowwhisperer-free`; pendiente CORE-P28. Skills: Doctor Rust,
`desarrollo-movil-senior`.

**Ficheros:** `core/crates/korin-core/src/manifest.rs`, `core/crates/korin-cli/src/{build.rs,main.rs}`,
`core/crates/korin-jni/src/api.rs` (`validate_list_file`, `ManifestInfo`), `scripts/{publish_lists.py,
fetch_snapshot.py,fetch_sources.py}`, `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/lists/{ListsStore.kt,
SignedManifest.kt,ListsUpdater.kt,BundledLists.kt}`, `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/
EngineConfig.kt`, `.github/workflows/lists.yml`, `docs/formats.md`; tests en `core/crates/korin-core/tests/manifest.rs`,
`core/crates/korin-cli` (pruebas de `build.rs`), `scripts/test_publish_lists.py`, `scripts/test_fetch_snapshot.py`,
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/lists/` y `…/filter/`.

**Interfaces:**
- Consumes: `kps1_from_psl_dat`/`PublicSuffixes::from_kps1` (T3).
- Produces: `ListKind::{Shorteners, Hosting, Psl}`; ficheros `shorteners-<16 hex>.kfl`, `hosting-<16 hex>.kfl`,
  `psl-<16 hex>.kps`; formato de fuente `psl`; `nativeValidateListFile` acepta `shorteners`, `hosting` (KFL2) y `psl`
  (KPS1); `ManifestInfo` lleva solo los tipos conocidos y `"ignored": n`; Kotlin `CAUTION_KINDS = setOf("shorteners",
  "hosting", "psl")` y `ActiveLists.files` con esas claves; `korin build --own shorteners=<fichero> --own
  hosting=<fichero> --own-exact hosting=<fichero> --caution-exclude <fichero>` (`--own-exact`: cada línea entra como
  entrada **exacta** del tipo; §63.5.1).

**Compatibilidad hacia delante:** un tipo desconocido en un manifiesto firmado no invalida la firma ni el manifiesto:
el motor lo cuenta en `ignored` y la app no lo descarga ni lo instala (nunca cuenta como lista instalada). Las
entradas propias (`data/acortadores.txt`, `data/alojamientos.txt`) entran en su tipo como fuente
`{"name":"EgtKorin (lista propia)","license":"Apache-2.0"}` y tienen preferencia; `data/no-precaucion.txt` (`<tipo>
<dominio>` por línea) quita de `shorteners`/`hosting` lo que una fuente ajena trae por error. Los tipos de
«Precaución» no pasan por la lista de nunca bloquear (no bloquean nada) y **nunca** entran en el `configJson` del
filtro. La sección de sitios exactos (`data/alojamientos-exactos.txt`, Tarea 14) entra en `hosting` como entradas
`Exact` y `data/no-precaucion.txt` no la toca.

- [ ] **Paso 1: Pruebas que fallan:** Rust `manifest_with_unknown_kind_verifies_and_ignores_it`,
  `psl_format_builds_kps1`, `own_shorteners_are_kept_and_excluded_names_dropped`, `caution_kinds_skip_never_block`,
  `csv_comment_rows_are_counted` (CORE-P28: una fila CSV con `#` cuenta en `skipped`),
  `exact_hosting_entry_survives_never_block_parent` (Punto de revisión 6: `--own-exact hosting` con
  `sites.google.com` y `google.com` en nunca bloquear ⇒ el KFL de `hosting` la tiene como `Exact`); Python
  `file_re_accepts_caution_kinds`, `snapshot_with_caution_kinds_verifies`; Kotlin
  `unknown_kind_is_skipped_not_installed`, `caution_kinds_are_validated_by_engine`,
  `engine_config_never_contains_caution_kinds`, `snapshot_without_caution_kinds_still_installs`.
- [ ] **Paso 2: Verlas fallar** (Rust, `python3 -m unittest discover -s scripts`, JUnit local).
- [ ] **Paso 3: Implementar**; `lists.yml` pasa `--own` y `--caution-exclude` a `korin build`. Fuzz: `manifest_verify`
  y `build_sources` con semillas de los tipos nuevos.
- [ ] **Paso 4: Verificar** las puertas Rust, Kotlin local y scripts.
- [ ] **Paso 5: Commit** `feat(lists): shorteners, hosting and psl list kinds, ignored by older apps`.

---

### Task 12: Lectores de los formatos nuevos de fuente

**Spec:** §13.1 («los lectores de los formatos nuevos»); dictamen de ampliación §6.5, §3.1, §3.14, §3.15; ficha
`et-open-phishing` (a)–(d). Skills: Doctor Rust (`doctor-rust`).

**Ficheros:** `core/crates/korin-cli/src/build.rs` (o un módulo nuevo `core/crates/korin-cli/src/formats.rs`),
`scripts/fetch_sources.py` (formatos admitidos), `docs/formats.md` («Reglas de las listas de origen»); pruebas de
`korin-cli` y `scripts/test_fetch_sources.py`; fuzz `build_sources` (semillas).

**Interfaces (Produces):** formatos de fuente `echap-websites`, `suricata-et`, `hashes-text` (sin crates nuevos). El
formato `json-array` (solo ScamSniffer) **no se construye**: ScamSniffer queda fuera de la V1 (§64.3). Tampoco el de
NetAPI (fuera definitivamente, titular 2026-12-20). AdGuard y uBlock usan el lector `adblock` que ya existe, sin
cambios: aquí solo se fijan con pruebas su comportamiento con las líneas `!#include` y con `$doc`.
`echap-websites` se construye y se prueba aquí, pero **ninguna entrada de `data/sources.json` lo usa en el 5c**: la
añade el Plan (ii) (§63.1 nota 1).

Reglas: `echap-websites` = lectura por
líneas de `ioc.yaml` que toma solo los elementos `- <dominio>` bajo una clave `websites:` y descarta todo campo de
texto libre (no es un analizador YAML general). `suricata-et`: solo `sid` en 2000000–2099999; sin `reference:url`, o
solo hacia `proofpoint.com` o `emergingthreats.net`; `msg` sin `Observed by`, `@`, `h/t`, `compromised` ni
`legitimate`; `updated_at` (`AAAA_MM_DD`) dentro de los 18 meses anteriores a la fecha de compilación (sin fecha ⇒
fuera); y solo dos formas: `dns.query; content:"<n>"; … bsize:<len(n)>;` o `tls.sni; content:"<n>"; … bsize:<len(n)>;`
⇒ entrada exacta, y `dns.query; dotprefix; content:".<n>"; … endswith;` (o `tls.sni`) ⇒ entrada de sufijo; cualquier
otra regla se cuenta en `skipped`. `hashes-text`: una línea aporta un hash solo si, recortada y sin `- `, `* ` ni `,`
finales, es exactamente un token de 64 hexadecimales; una línea que contiene `legit` (sin distinguir mayúsculas) se
descarta.

- [ ] **Paso 1: Pruebas que fallan** con ficheros fabricados: `echap_websites_ignores_packages_and_free_text`, `et_rule_out_of_sid_range_is_skipped`,
  `et_third_party_reference_is_skipped`, `et_rule_older_than_18_months_is_skipped`, `et_bsize_rule_is_exact`,
  `et_dotprefix_endswith_rule_is_suffix`, `et_partial_content_is_skipped`, `hashes_text_needs_a_whole_token`,
  `hashes_text_drops_legit_lines`; y del lector `adblock` existente (§64.3; pasan ya o el lector se corrige):
  `adblock_include_lines_are_not_expanded` (`!#include x.txt` ⇒ ninguna entrada, nada se descarga),
  `adblock_doc_rules_are_skipped_and_counted` (`||a.example^$doc` ⇒ fuera y contada en `skipped`).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** y documentar cada formato.
- [ ] **Paso 4: Verificar** las puertas Rust y scripts; `cd core/fuzz && cargo +nightly check --bins`.
- [ ] **Paso 5: Commit** `feat(cli): echap-websites, suricata-et and hashes-text source readers`.

---

### Task 13: Licencia por lista compilada y oferta de fuente

**Spec:** §13.1 («sistema de listas con licencia por lista», «oferta de código fuente»); dictamen de ampliación §5,
§6.1–§6.4; decisión 6. Skills: `desarrollo-movil-senior`; `abogado-digital:propiedad-intelectual-ia` revisa.

**Ficheros:** `scripts/{check_notice_covers.py,publish_lists.py,fetch_sources.py,fetch_snapshot.py,
test_data_files.py}`, `data/sources.json` (campo nuevo), `.github/workflows/lists.yml`, `android/app/build.gradle.kts`
(copia de `list-licences.json` y, enmienda 69, de tres textos de `LICENSES/`), `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/ui/settings/{LicensesScreen.kt,
LegalTexts.kt}`, `docs/formats.md` («sources.json», «Publicación»); pruebas `scripts/test_check_notice_covers.py`,
`scripts/test_publish_lists.py`, `scripts/test_fetch_sources.py`, `scripts/test_fetch_snapshot.py`,
`scripts/test_data_files.py`, `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/settings/LicensesScreenTest.kt`.

**Interfaces (Produces):**
```python
def output_licence(source_licences: set[str], kind: str) -> str   # publish_lists.py
MODIFICATION_SENTENCES: dict[str, str]                            # texts from Task 1, keyed by licence
def source_bundle(kind: str, inputs: list[Path], build_info: dict) -> bytes   # deterministic tar.gz
```
Campo opcional `attribution_url` (https) en `data/sources.json`, **obligatorio** si el host de `url` no es
`github.com` ni `raw.githubusercontent.com`; `check_notice_covers.py` lo usa en vez de derivar la URL y no relaja
nada. `ATTRIBUTION_LICENCES` añade `CC-BY-SA-4.0`, `GPL-3.0-only`, `GPL-3.0-or-later`, `MPL-2.0`; `looks_like_cc_by`
reconoce `CC-BY-SA-*` y rechaza `CC-BY-SA-3.0` o anteriores, `NC` y `ND`. `output_licence` sigue la tabla del §5:
solo permisivas ⇒ `Apache-2.0`; algún GPL ⇒ `GPL-3.0-only`; `CC-BY-SA-4.0` sin GPL ⇒ `CC-BY-SA-4.0`; `MPL-2.0` solo en
`psl` (en otro tipo ⇒ error). La licencia por lista va en las notas de la release y en el asset de fuente, **no** en
el manifiesto firmado (su formato no cambia). Para cada lista con licencia copyleft, `publish_lists.py` adjunta
`source-<kind>-<16 hex>.tar.gz` con **`entries-<kind>.txt`** (enmienda 70, D6, I-4: la lista final en texto, una
entrada por línea, ordenada, con su forma exacta o de sufijo; es su forma preferida para modificarla y no necesita
CrUX), los ficheros descargados de sus fuentes copyleft y `BUILD.json` (por fuente: `id`, `url`, `sha256`, `size`,
`fetched_at`; versión de `korin` y commit de los scripts y de los datos propios usados), ordenado, con `mtime` 0 y
gzip sin fecha; los assets de fuente viejos se retiran como las listas viejas. `lists.yml` falla si una lista copyleft
no tiene su asset. **Solo para un tipo cuya licencia de salida es copyleft:** `entries-phishing.txt` o el texto de
otro tipo de peligro **nunca** es un asset de la release mientras ese tipo sea permisivo. **Dónde se cumple «el
paquete sigue mientras el APK siga publicado»:** que cada release del APK lo adjunte es un elemento de la puerta de la
V1 (Tarea 25 Paso 4); que **no se borre** después no lo hace cumplir nada del 5c (las releases del APK son del Plan
6): fila del Plan 6 (R-145) en los pendientes de la Tarea 25. El paso «Echap in both lists» lo **reescribe FP-R**
(enmienda 70, §80.2.3: una sola fuente de Echap, de tipo `hashes`); esta tarea no lo toca. **En este commit**, el
§10.8 de `fuentes-de-datos.md` cambia con el texto de I-4, literal: «La "fuente adjunta" de cada lista copyleft es,
en el mismo *release*: (1) la lista final en texto, una entrada por línea, que es su forma preferida para
modificarla; (2) las entradas descargadas de sus fuentes copyleft (o su URL y SHA-256 fijados); (3) `BUILD.json` con
la versión de `korin` y el *commit* de los *scripts* y de los datos propios usados. La lista de popularidad no forma
parte de la fuente: solo quita entradas, y la lista final ya refleja su efecto (GPLv3 §6(d); CC BY-SA 4.0 §3(b);
MPL-2.0 §3.2).»; y con el de M-9b: «solo datos permisivos → la selección y compilación del proyecto se publican bajo
Apache-2.0, sin perjuicio de los avisos de cada fuente (MIT y BSD: aviso; CC BY 4.0, §3(a)(4): licencia del
adaptador compatible), que van en NOTICE.»
**La instantánea que va dentro de un APK (§63.1 nota 8):** un APK publicado sigue transmitiendo su instantánea aunque
la release de listas retire sus assets viejos. `publish_lists.py` publica además `list-licences.json` (por tipo: fichero
de la lista, licencia SPDX de salida, nombre y SHA-256 del asset de fuente o `null`; no va firmado: es información
legal, no un resultado de seguridad); `scripts/fetch_snapshot.py` lo descarga, comprueba que cada fichero de lista que
nombra es el del manifiesto firmado y que cada `source-<kind>-<16 hex>.tar.gz` de las listas copyleft de la
instantánea casa con su SHA-256, y los deja **junto a** la instantánea (no
dentro del APK) para que la release del APK los adjunte; `android/app/build.gradle.kts` copia `list-licences.json` a
los activos, y la pantalla «Licencias» (`ui/settings/LicensesScreen.kt`, `LegalTexts.kt`) nombra la licencia de cada
lista incluida; sin el fichero dice «Licencia de la lista: ver la release» (no es un resultado de seguridad). El
abogado ya confirmó (revisión privada del 2026-12-20, I-4) que adjuntar el paquete a cada release del APK cumple la
oferta de fuente, con la condición de que no se borre mientras el APK siga publicado; lo público es el §10.8.

- [ ] **Paso 1: Pruebas que fallan:** `non_github_source_without_attribution_url_fails`,
  `cc_by_sa_3_is_rejected`, `nc_and_nd_are_rejected`, `output_licence_table` (cada fila del §5),
  `mpl_outside_psl_is_an_error`, `copyleft_list_gets_source_bundle`, `source_bundle_is_reproducible` (dos llamadas,
  mismos bytes), `release_body_names_each_list_licence`, `stale_source_assets_are_removed`,
  `psl_source_url_is_exactly_publicsuffix_org`, `list_licences_asset_names_each_kind`,
  `snapshot_fetch_keeps_source_bundles_of_its_copyleft_lists` (y rechaza uno cuyo SHA-256 no casa); enmienda 70:
  `bundle_entries_text_equals_compiled_list` (el texto son las entradas de la lista compilada),
  `bundle_exists_only_for_copyleft_output_licence`, `no_danger_kind_entries_text_is_a_release_asset`; Kotlin
  `licenses_screen_names_each_bundled_list_licence`, `licenses_screen_without_list_licences_points_to_release`.
- [ ] **Paso 2: Verlas fallar:** `python3 -m unittest discover -s scripts` y JUnit local.
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 3b (enmienda 69, nota del implementador de la Tarea 1):** `android/app/build.gradle.kts` (tarea que
  copia `NOTICE` y `LICENSES/` a los activos, hoy solo Apache-2.0 y los dos ficheros de terceros) copia también
  `LICENSES/MPL-2.0.txt`, `LICENSES/CC-BY-SA-4.0.txt` y `LICENSES/Unicode-3.0.txt`, y la pantalla «Licencias» los
  muestra; prueba `licence_texts_of_bundled_data_are_app_assets` (los tres en los activos del APK de depuración, CI).
- [ ] **Paso 4: Verificar** `python3 -m unittest discover -s scripts`, Kotlin local y, en CI, una ejecución de
  `lists-dry-run.yml` en CI (Tarea 0e).
- [ ] **Paso 5: Commit** `feat(lists): per-list output licence and corresponding source assets`.

---

### Task 14: Datos propios del comprobador

**Spec:** §11 bis.4, §11 bis.5, §13.4 (lista propia de parámetros); fichas de la Tarea 1 (método). Skills:
`desarrollo-movil-senior`; investigación con herramientas web (opus); el abogado lee el resultado.

**Ficheros:** crear `data/marcas.json`, `data/acortadores.txt`, `data/alojamientos.txt`,
`data/alojamientos-exactos.txt`, `data/no-precaucion.txt`, `data/parametros-de-rastreo.txt`; `.github/workflows/lists.yml`
(`--own-exact hosting=data/alojamientos-exactos.txt`); test `core/crates/korin-core/tests/check_brands_data.rs`;
`scripts/check_spdx_headers.py` (`EXCEPTIONS`: `Apache-2.0` para los cinco de texto; `marcas.json` no admite cabecera y su licencia va en `NOTICE` y en el registro), `scripts/test_data_files.py`,
`android/app/build.gradle.kts` (dos tareas de copia, byte a byte, como `trackers.json`: activos `marcas.json` y
`parametros-de-rastreo.txt`); crear `docs/legal/datos-propios-comprobador.md` (URL y fecha de cada entrada).

**Interfaces (Produces):** los activos `marcas.json` y `parametros-de-rastreo.txt`, que lee la Tarea 20; los ficheros
`--own`/`--caution-exclude` de la Tarea 11.

**Enmienda 73 (§93.1): dos commits.** **Commit 1** (lo único que espera FP-1): todo lo de esta tarea con las unas 40
marcas de abajo, **cada una con el campo nuevo** `names` (y `names_cased` cuando el nombre es también una palabra
corriente o un lugar), según el lector del commit 1 de la Tarea 10b (que aterriza antes; un nombre de ≤ 4 letras, solo en `names_cased` y
en mayúsculas); entre ellas, las de `MUST_HAVE_BRANDS = ("correos", "seur", "mrw", "dhl", "bbva", "santander",
"caixabank")`, cada una con `names` o `names_cased` no vacío (lo comprueban `must_have_brands_have_names` aquí y
`must_have_brands_are_in_marcas` en la 10b); **ningún dominio oficial puede estar en `data/acortadores.txt`,
`data/alojamientos.txt` ni `data/alojamientos-exactos.txt`** (§96.1.5, prueba `brand_domain_is_not_a_shortener_or_hosting_entry`); `data/acortadores.txt` con los **diez imprescindibles** de FP-4 (`bit.ly`, `tinyurl.com`, `t.co`,
`goo.gl`, `ow.ly`, `is.gd`, `cutt.ly`, `rebrand.ly`, `t.ly`, `tr.ee`), cada uno con su página del proveedor (uno sin
ella va al director, no se deja fuera en silencio). **Commit 2, la ampliación:** marcas **en español primero**, cada
una con dominios oficiales comprobados en su propia web como ya exige esta tarea: paqueterías, bancos, Agencia
Tributaria, Seguridad Social, DGT, servicio de empleo, compañías de electricidad, gas y telecomunicaciones, operadores
de ferrocarril y de aeropuertos, los metros de las grandes ciudades, los servicios de salud autonómicos y los cuerpos
de seguridad del Estado que publican avisos. **Organismos públicos, salud, ferrocarril, aeropuertos y metros
(§95.3, aceptados con las nueve condiciones del abogado):** solo nombres y dominios oficiales; cada dominio comprobado
en la web de la propia entidad, con página y fecha (**un dominio «oficial» equivocado calla la señal en la dirección
de otro**: esta es la que protege a la persona); las palabras corrientes y los lugares solo en `names_cased`; un
criterio general escrito una vez en `docs/legal/datos-propios-comprobador.md`, nunca una razón por entidad; el
descargo en ese registro y en `NOTICE`; ninguna persona física; una petición de salir se estudia sin retirada previa
(el titular: «Solo listas de peligro»); la app nunca habla en nombre de una entidad. Pruebas:
`every_brand_domain_has_a_checked_page_and_date`, `no_brand_is_a_natural_person` (el campo `kind` del registro, uno
de `empresa`/`organismo`, nunca otro), `common_word_names_only_in_names_cased` (los nombres que son palabras de
`scripts/testdata/palabras_corrientes.txt` o lugares de `scripts/testdata/lugares.txt` solo en `names_cased`),
`brand_register_has_the_general_criterion_and_disclaimer`, `notice_has_the_brand_disclaimer`; y en `data/acortadores.txt`, los acortadores que tengan página del proveedor (regla de esta tarea). Commit 2:
`feat(data): Spanish-first brand list with names as written in messages`.
Contenido: unas **40** marcas (los bancos y servicios más suplantados en España, más correo, paquetería, redes
sociales y tiendas globales), cada una con tokens y solo dominios oficiales comprobados en su propia web; los
acortadores principales (p. ej. `bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `cutt.ly`, `rebrand.ly`,
`t.ly`) y alojamientos (p. ej. `github.io`, `netlify.app`, `vercel.app`, `pages.dev`, `web.app`, `firebaseapp.com`),
cada uno con la página del proveedor y fecha; parámetros solo si la documentación del propio fabricante los describe
(`utm_*`, `fbclid`, `gclid`, `dclid`, `gbraid`, `wbraid`, `msclkid`, `mc_cid`, `mc_eid`, `igshid`, `yclid`, `ttclid`,
`twclid`, `li_fat_id`, …).
**Sitios exactos de contenido de usuario (`data/alojamientos-exactos.txt`, §63.5.1, R-128):** un host por línea donde
cualquiera puede publicar páginas bajo una ruta del host propio de una plataforma grande, cada uno con la página del
propio proveedor que lo muestra (URL y fecha) en `datos-propios-comprobador.md`; candidatos a comprobar:
`sites.google.com`, `docs.google.com`, `drive.google.com`, `forms.gle`, `script.google.com`, `storage.googleapis.com`,
`raw.githubusercontent.com`, `gist.github.com`, `gist.githubusercontent.com`, `forms.office.com`, `onedrive.live.com`,
`1drv.ms`. Uno sin página propia que lo pruebe no entra; un host que también es la web principal de la marca (p. ej.
`dropbox.com`) no entra (daría «Precaución» en la web oficial); los que publican por subdominio (`*.sharepoint.com`,
`*.wixsite.com`, `*.notion.site`) van a `data/alojamientos.txt`.

- [ ] **Paso 1: Pruebas que fallan** (`test_data_files.py`): `brands_validate_with_core_rules` (mismas reglas que
  `parse_brands`), `every_brand_entry_has_a_checked_source`, `no_brand_domain_is_in_a_bundled_danger_list`,
  `own_lists_are_normalised_domains`, `params_have_vendor_sources`, `own_data_has_apache_header`,
  `every_exact_hosting_entry_has_a_provider_page`; Rust `no_official_brand_domain_raises_a_brand_signal`
  (`check_brands_data.rs`, con el `data/marcas.json` real por `include_str!`: para cada marca y cada dominio oficial,
  `https://<dominio>/` y `https://www.<dominio>/` ⇒ ni `brand_in_domain` ni `confusable_brand` de ninguna marca;
  §63.5.6); enmienda 73: `brands_names_follow_core_rules` (las reglas de `names`/`names_cased` del lector de la Tarea
  10b, copiadas), `must_have_shorteners_are_in_own_list` (los diez de `MUST_HAVE_SHORTENERS` de FP-4 en
  `data/acortadores.txt`, cada uno con su página).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Escribir los datos** y el registro de fuentes de cada entrada. **Enmienda 70 (M-12a):** si un script
  consulta Wikidata, su *User-Agent* da como contacto la URL del repositorio, **nunca** datos del titular.
- [ ] **Paso 4: Verificar** `python3 -m unittest discover -s scripts`; el abogado lee `datos-propios-comprobador.md`
  y las marcas (uso referencial, ningún logotipo).
- [ ] **Paso 5: Commits** `feat(data): own brand, shortener, hosting and tracking parameter lists (Apache-2.0)` (commit 1)
  y `feat(data): Spanish-first brand list with names as written in messages` (commit 2).

---

### Control de falsos positivos (Tareas FP-1 a FP-6; dictamen §64.6)

**Órdenes del titular (2026-12-20), literales:** «que el director haga un análisis minucioso, para los webs populares
y no tan populares pero que sean legítimas se queden fuera, solo las scams, ads maliciosas, phishing, etc entren para
que EgtKorin lo analice y salte una alarma»; «Vamos a intentar que no haya falso positivo, lo más veraz posible». En
toda lista de peligro, fuente antigua o nueva, **la precisión va antes que la cobertura**.

**Común a FP-1 a FP-6.** Todo en la compilación del canal (`korin-cli`, `scripts/`, `lists.yml`); `korin-core`, el
motor y la app no cambian (salvo el texto de FP-5a y la categoría sin lista de FP-7). Tipos de peligro: `phishing`,
`malware`; grupo (c): `ads`, `trackers`, `shorteners`; `hashes`, `psl`, `hosting` y `exclude` no pasan por el control.
Definiciones (`E` una entrada ya normalizada, ASCII, minúsculas, sin punto final): `R(E)` = su dominio registrable
según la PSL (secciones ICANN y PRIVATE) **más** el conjunto `hosting` de la misma compilación (propio de la Tarea 14
y, desde la Tarea 15, ShadowWhisperer Dynamic y Free) **más** `data/plataformas-multiusuario.txt` (solo de
compilación, FP-1; §66.2), todos tratados como sufijos; «cadena» = `E` y sus padres hasta `R(E)`,
nunca más arriba. Reglas en este orden; una entrada sale por la **primera** que la toca, y esa es la que se anota.
Una entrada quitada **no da nada** (ni alarma ni «Precaución»): no se convierte en otro tipo. Cada regla tiene una
prueba en la que solo esa regla quita la entrada (quitar la regla la pone en rojo). FP-0 (la medición del analista)
no es tarea de este plan; sus cifras llegan con el fallo del director (§65), que da los valores de FP-6.
**Enmienda 65:** FP-0 está hecha y fallada (§66; solo sus totales entran en el repositorio). Se añaden la Tarea FP-R
(retiradas de fuentes, primer commit de datos del carril B), FP-5 pasa a ser FP-5a a FP-5d (§65.3) y la Tarea FP-7
(categoría sin lista, app). Nada de este bloque usa IA («Nada de IA entonces»).
**Enmienda 66:** dos excepciones más a «el motor y la app no cambian»: el manifiesto firmado gana el campo opcional
`withheld` (FP-3, `korin-core/src/manifest.rs`) y FP-7 toca el contexto del comprobador (`korin-core::check`) para
distinguir «la lista no viene en el manifiesto» de «falta».

---

### Task FP-R: Fuentes fuera de la V1 y Echap fuera de `malware`

**Spec:** decisions-7 §66.2 (tabla), §65.1 punto 1; regla de las apps de monitorización (`fuentes-de-datos.md` §10; segundo
dictamen §5, privado); R-132, R-135, R-137; **§80.2.3 (I-3, M-6)**. **Primer commit de
datos del carril B** (antes de la Tarea 1; no espera a Q2 ni a Q3; **después de la Tarea 0c**, §70.1). **Enmienda 70
(§80.2.3, §80.4):** aún **no está hecha** (`data/sources.json` tiene las seis entradas) aunque el orden la ponía antes
de la Tarea 1: es **la siguiente tarea de datos** y espera al merge de esta enmienda.
Skills: `desarrollo-movil-senior`.

**Ficheros:** `data/sources.json` (salen `shadowwhisperer-malware`, `shadowwhisperer-scam`, `infinitytec-scams`,
`durablenapkin-scam`, `nocoin` y `echap-stalkerware-domains`), lo que en `scripts/`, `docs/` y las pruebas los nombre
como activos (`grep -rn` de los seis ids; las fichas las cambia la Tarea 1 Paso 1), `scripts/test_data_files.py`;
enmienda 70: `.github/workflows/lists.yml` (paso «Echap in both lists», que pasa a «Echap hashes source»), crear `scripts/check_echap.py` y
`scripts/test_check_echap.py`, `NOTICE`, `README.md`, `docs/legal/fuentes-de-datos.md` (§4.3 y ficha `norwegianlist`,
**en el mismo commit** que el paso y la entrada).

**Interfaces (Produces):** `OUT_OF_V1_SOURCES` (en `scripts/test_data_files.py`): `netapi-compromised`,
`scamsniffer-domains`, los cinco de arriba y `ublock-badware` (enmienda 70, D1; la Tarea 15 añade las tres
`adguard-*-firstparty`); `MONITORING_SOURCES`: `echap-stalkerware-domains`, `echap-stalkerware-websites`. Tras esta
tarea `phishing` = `cert-polska` y `malware` **no tiene fuentes en la V1**; la compilación sin fuentes de un tipo no lo
construye (`build.rs:1432-1445`). `def check_echap(sources, manifest, build_out, notes) -> list[str]`
(`scripts/check_echap.py`; la llama el paso de `lists.yml`, que deja de llevar el código en línea): exactamente **una**
fuente de Echap (encontrada por el prefijo de su URL, como hoy), de tipo `hashes`; una de Echap en cualquier otro
tipo, o ninguna, es un error (falla cerrada, sin publicar datos de Echap). **§81.3.2:** se quedan todas las
comprobaciones de hoy que valen para la fuente `hashes`: el manifiesto nombra la fuente de Echap en la lista `hashes`
bajo `CC-BY-4.0`; sus entradas son más de 0; el aviso por filas saltadas del CSV (aviso, no fallo); y
`CC_BY_SENTENCE` en las notas. Solo se van el requisito de `malware` y la comprobación de plataformas desnudas
(`appspot.com`, `firebaseio.com`) del fichero de dominios. El paso cambia a un nombre **verdadero**, «Echap hashes
source», y el §4.3 de `fuentes-de-datos.md` lo nombra igual que `lists.yml` (dentro de la frase del abogado se permite
cambiar el nombre del paso). Si el
PR de un elemento del §66.1 ya llegó a la rama por un merge de `main`, `shadowwhisperer-malware` ya no está: la prueba
es la misma.

- [ ] **Paso 1: Pruebas que fallan:** `monitoring_source_is_not_in_a_danger_kind` (ningún id de
  `MONITORING_SOURCES` en `phishing` ni `malware`), `no_out_of_v1_source_in_sources_json` (pasa aquí desde la Tarea 15;
  ningún id de `OUT_OF_V1_SOURCES` ni `echap-stalkerware-websites`); enmienda 70: `echap_in_a_danger_kind_fails`,
  `echap_hashes_missing_fails` (y una fuente de Echap `hashes` sola pasa), `lists_yml_echap_step_calls_check_echap`;
  §81.3.2: `echap_source_missing_from_manifest_or_not_cc_by_fails`, `echap_zero_entries_fails`,
  `echap_skipped_rows_only_warn`, `notes_without_cc_by_sentence_fail`,
  `fdd_names_the_echap_step_as_lists_yml_does` (estática: el nombre del paso en `lists.yml` aparece en el §4.3),
  `notice_and_readme_have_no_out_of_v1_attribution` (ni ShadowWhisperer Malware ni Scam, durablenapkin, infinitytec,
  Snota418, NoCoin o uBlock, ni sus copyrights en la lista del aviso MIT), `echap_notice_line_names_samples_csv_only`,
  `norwegianlist_is_gone`.
- [ ] **Paso 2: Verlas fallar** (`python3 -m unittest discover -s scripts`).
- [ ] **Paso 3: Quitar** las seis entradas y sus menciones como activas. **Enmienda 70 (M-6):** también
  `norwegianlist`, después de que un `grep -rn norwegianlist` pruebe que nada más la resta (hoy solo
  `durablenapkin-scam`, que sale aquí; `EXCLUDE_ONLY` y las pruebas que la nombran se actualizan).
- [ ] **Paso 3b (enmienda 66; ronda 3 §6.4 y §6.5):** (1) `NOTICE` y `README.md` pierden la atribución de
  ShadowWhisperer **Malware** (y de **Scam**, si figura) en este mismo commit; la de ShadowWhisperer Ads y Tracking se
  queda (si la Tarea 0c ya la quitó, nada que hacer). **Enmienda 70 (M-6, I-1, I-3), literal del abogado:** «`NOTICE`
  y `README.md` pierden las atribuciones de ShadowWhisperer Malware y Scam, durablenapkin, infinitytec, Snota418 y
  NoCoin, con sus copyrights en la lista del aviso MIT; la línea de Echap nombra solo `samples.csv (SHA256 column)`;
  `norwegianlist` sale de `data/sources.json`.»; y también la línea de uBlock de la sección del Plan 5c de `NOTICE`
  (o no se añade). (2) `scripts/publish_lists.py` gana
  `MALWARE_WITHDRAWAL_NOTE`, el texto del §6.4 del abogado **literal** (los dos párrafos, ES y EN):

  > **Retirada de la lista `malware` (2026-12-20).** Esta publicación ya no incluye la lista de la categoría
  > `malware`, que procedía solo de ShadowWhisperer BlockLists (Malware). Una medición del proyecto encontró en ella
  > dominios de webs conocidas que el proyecto considera legítimas, y EgtKorin prioriza no marcar webs por error. La
  > retirada no supone ninguna valoración de ningún dominio concreto. Se mantiene la lista de `phishing` (CERT
  > Polska Warning List), en la que la misma medición no encontró webs legítimas. Mientras no haya una fuente medida
  > para esa categoría, la app indica que no tiene lista de dominios de malware.
  >
  > **Withdrawal of the `malware` list (2026-12-20).** This publication no longer includes the `malware` category
  > list, which came only from ShadowWhisperer BlockLists (Malware). A measurement by the project found in it domains
  > of well-known websites that the project considers legitimate, and EgtKorin gives priority to not flagging
  > websites by mistake. The withdrawal is not an assessment of any particular domain. The `phishing` list (CERT
  > Polska Warning List) remains; the same measurement found no legitimate websites in it. Until there is a measured
  > source for that category, the app shows that it has no malware domain list.

  Va en las notas de toda publicación cuyo manifiesto no tiene `malware`, y en ninguna otra. La frase de `phishing`
  nombra **solo** a CERT Polska: si `et-open-phishing` está activa en la publicación, la frase se ajusta y **el abogado
  la vuelve a leer** antes de publicar (su nota del §6.4; §72); prueba
  `withdrawal_note_phishing_sentence_matches_active_sources` (con otra fuente activa de `phishing` y el texto sin
  ajustar, la publicación falla). Pruebas
  `release_notes_carry_withdrawal_note_while_malware_is_absent`, `withdrawal_note_absent_when_malware_is_published`,
  `notice_has_no_shadowwhisperer_malware_attribution`. Si FP-R ya está hecha, este paso es un commit propio:
  `docs(lists): withdrawal note and attributions after the malware list removal`.
- [ ] **Paso 3c (enmienda 70, I-3, M-6; mismo commit que el paso de `lists.yml` y `norwegianlist`):** en el §4.3 de
  `fuentes-de-datos.md`, «**Echap** (`echap-stalkerware-hashes`, CC-BY-4.0) entra en esta revisión… las entradas
  salen de `data/sources.json`…» pasa a ser, literal: «Si cambia la licencia o el README pasa a declarar fuentes
  ajenas, `echap-stalkerware-hashes` sale de `data/sources.json` (suspensión; condición (g) de su ficha, §9). La
  suspensión exige editar también el paso «Echap hashes source» de `.github/workflows/lists.yml`, que exige esa
  entrada y falla si falta; hasta que se edite, la publicación de las listas se detiene (falla cerrada, sin publicar
  datos de Echap).» (con el nombre nuevo del paso en lugar de «Echap in both lists», §81.3.2); en «Retirada del crédito» se quita « / «stalkerware-indicators (C2 domains)»»; la ficha
  `norwegianlist` gana «**Veredicto (2026-12-20):** sale con `durablenapkin-scam` (FP-R); sin fuente de la que
  restar, no tiene uso.».
- [ ] **Paso 4: Verificar** scripts; `lists-dry-run.yml` en CI (Tarea 0e, su primera ejecución ya hecha):
  `phishing` solo con `cert-polska`, sin `malware`. **Enmienda 71 (§88.1):** el informe de la subida que lleve FP-R da
  la ejecución de `lists-dry-run.yml` con sus **líneas por fuente y por tipo**; **defecto = una línea de una fuente
  fuera de la V1 (`OUT_OF_V1_SOURCES`) o una línea de `malware`.** (La primera ejecución, en 87ea57d, antes de FP-R,
  compiló `malware` con 1 241 entradas de dos fuentes fuera de la V1, sin guardarlas en ningún sitio; tras FP-R eso es
  defecto.)
- [ ] **Paso 5: Commit** `feat(lists): five volunteer danger sources out of V1, Echap domains out of malware, Echap
  step for hashes only`.

---

### Task FP-1: Dominio registrable con la PSL real; reglas 1, 1b, 2 a 4 y 7; multiinquilino; grupo (c) estático

**Spec:** decisions-7 §64.6 (reglas 1–4, 7; FP-1), §64.3 (AdGuard: PSL real), §66.2 (regla 1b, fichero de
multiinquilino), §65.3.5 (formato de la regla 7); dictamen del abogado §5.3.2, §5.3.4, §6 C0.2.c (públicos en `fuentes-de-datos.md`
§10). Skills: Doctor Rust
(`doctor-rust`).

**Ficheros:** crear `core/crates/korin-cli/src/fp.rs`; `core/crates/korin-cli/src/{build.rs,main.rs}`; crear
`data/sufijos-restringidos.txt`, `data/falsos-positivos.txt` y `data/plataformas-multiusuario.txt` (propios,
Apache-2.0, cabecera SPDX; `EXCEPTIONS` de `scripts/check_spdx_headers.py`); `data/sources.json` (entrada
`publicsuffix-list`, que **pasa aquí desde la Tarea 15**:
`psl`, `MPL-2.0`, `max_bytes` 1 MiB, URL solo `https://publicsuffix.org/list/public_suffix_list.dat`; **sin** campo
`subdomains_only`: enmienda 70, D2, no tiene usuario); `scripts/fetch_sources.py` (campos admitidos), `docs/formats.md` («Control de falsos positivos»);
**enmienda 70 (M-11):** `NOTICE` (la frase de los datos propios pasa, en este commit, que crea el primer fichero
nuevo, a «The project's own data files (data/lists/*.txt, data/*.txt, data/marcas.json and data/trackers.json, all
written by the project) are licensed under the Apache License, Version 2.0…»; sin `data/revisadas/`) y el §12 de
`fuentes-de-datos.md` (tres filas: `sufijos-restringidos.txt`, `falsos-positivos.txt` y
`plataformas-multiusuario.txt` con la nota «solo de compilación»);
crear `scripts/testdata/fp_vectors.tsv` (vectores compartidos con FP-4); pruebas en `korin-cli` y
`scripts/test_data_files.py`.

**Interfaces:**
- Consumes: `PublicSuffixes`, `kps1_from_psl_dat` (T3); formato `psl` (T11); `data/marcas.json`,
  `data/alojamientos.txt`, `data/alojamientos-exactos.txt` (T14); `data/never-block.txt` (existente).
- Produces:
```rust
pub enum FpRule { SuffixOrPlatform /* "1" */, IpLiteral /* "1b" */, ExactUserContent /* "2" */,
                  Protected /* "3" */, Restricted /* "4" */, Popular /* "5" */, Confidence /* "6" */,
                  FalsePositive /* "7" */ }                                  // 5 y 6: FP-2; el informe usa la etiqueta
pub enum GroupCRule { SuffixOrPlatform, BrandOfficial }   // amendment 70: no RegistrableInSubdomainsOnly
pub struct FpContext { /* psl, hosting, tenancy, never_block, brand_official, exact_user_content, restricted,
                          false_positives */ }
pub fn registrable(ctx: &FpContext, name: &str) -> Option<String>;          // R(E); None if `name` is a suffix
pub fn chain<'a>(name: &'a str, registrable: &str) -> Vec<&'a str>;          // E .. R(E)
pub fn danger_rule(ctx: &FpContext, entry: &Entry) -> Option<FpRule>;
pub fn group_c_rule(ctx: &FpContext, src: &SourceSpec, entry: &Entry) -> Option<GroupCRule>;
```
  `korin build --restricted <fichero> --false-positives <fichero> --exact-user-content <fichero> --brands <marcas.json>
  --tenancy <data/plataformas-multiusuario.txt>`;
  la PSL sale del fichero descargado de la fuente `publicsuffix-list` de la misma compilación. **Sin PSL legible y con
  alguna fuente de peligro o del grupo (c): la compilación falla** (`fp_psl_missing`).

Reglas de peligro: (1) `E` es un sufijo público o el apex de una plataforma de `hosting` o del fichero de
multiinquilino (`pages.dev`, `web.app`); **(1b) `E` es una dirección IP literal** (IPv4 con puntos, cualquier forma
que `normalize` acepte con todas las etiquetas numéricas, o IPv6): fuera y contada (las direcciones se reasignan;
§66.2; uBlock trae `23.109.87.170`); (2) `E` está en `data/alojamientos-exactos.txt` (el comprobador conserva su propia
«Precaución» para esos hosts,
§63.5.1); (3) un nombre de la cadena está en nunca bloquear o es un dominio oficial de `marcas.json` (da a los nombres
protegidos la cobertura de subdominios que `build.rs:999` no da); una entrada de sufijo padre de un nombre protegido
sale como hoy; (4) `R(E)` está bajo un sufijo restringido; (7) `E` es o está bajo un nombre de
`data/falsos-positivos.txt`. `data/sufijos-restringidos.txt`: una regla por línea, `tld:<label>` (`gov`, `edu`, `mil`,
`int`) o `cc2:<label>` (`gov`, `gob`, `edu`, `ac` como segunda etiqueta bajo cualquier TLD de dos letras).
`data/falsos-positivos.txt` (§65.3.5; herramienta propia del proyecto, **nunca** respuesta a un aviso):
`<nombre>\t<AAAA-MM-DD>\t<referencia>\t<ids de las fuentes que lo listaban, separados por comas>`; **enmienda 73
(§95.4, texto (d) del abogado):** `referencia` es siempre `retirada:<AAAA-MM-DD>-<n>`, forma fija y neutra, la misma
para toda retirada que decide el proyecto sea cual sea su motivo (§81.3.3, §94.5: ningún texto público dice el motivo
de una línea; el motivo y el enlace al caso viven solo en el buzón de la vía formal) (nunca un número de aviso como
motivo); cabecera del fichero, literal (texto (c)):
`# Regla 7: retiradas que decide el proyecto. Una línea: nombre, fecha, referencia y fuentes que lo listaban.` /
`# La referencia tiene siempre la forma retirada:<AAAA-MM-DD>-<n> y no dice el motivo. Una línea no es una` /
`# valoración del dominio. Sin datos personales.` (tres líneas); una línea que es un sufijo público, sin fecha, sin referencia o sin el cuarto campo invalida el fichero. El
cuarto campo (que **no** hace caducar la línea, enmienda 73) y la negativa sobre plataformas y nombres protegidos son
de FP-5c.
`data/plataformas-multiusuario.txt` (§66.2; **solo de compilación, nunca un activo de la app**: no cambia la
«Precaución» de alojamientos del comprobador): `<apex>\t<URL de la página propia de la plataforma>\t<AAAA-MM-DD>`, una
plataforma cuyos subdominios son de clientes distintos; cada línea es el nombre **más estrecho** cuyos hijos son
inquilinos (p. ej. no `windows.net` si los inquilinos viven bajo `blob.core.windows.net`). Se suma a la PSL y a
`hosting` al calcular `R(E)` (así `x.firebaseio.com` es su propio `R(E)` y la regla 5 no lo quita por el puesto de
`firebaseio.com`); FP-0 midió que conserva unas 600 entradas de inquilinos de CERT.
Grupo (c): fuera la entrada que es un sufijo público o el apex de una plataforma de `hosting`; y los
dominios oficiales de `marcas.json` quitan de `ads`/`trackers` la entrada igual y la de sufijo padre (la semántica de
hoy de nunca bloquear, **sin** subdominios y sin copiarlos a `never-block.txt`; decisión (c) de las Notas).

- [ ] **Paso 1: Pruebas que fallan** (una regla sola por prueba): `exact_protected_name_is_removed`,
  `subdomain_of_single_owner_name_is_removed` (`login.marca.example` con `marca.example` oficial),
  `entry_under_platform_suffix_is_kept` (`evil.pages.dev` con `pages.dev` en `hosting` y `google.com` en nunca
  bloquear ⇒ se queda), `public_suffix_or_platform_apex_is_removed`, `suffix_entry_parent_of_protected_name_is_removed`,
  `restricted_suffix_entry_is_removed` (`x.gov`, `ayto.gob.es`, `uni.ac.uk` fuera; `gob.example` y `ac.example` se
  quedan), `exact_user_content_host_is_removed_from_danger_lists` (`sites.google.com`),
  `false_positive_name_and_subdomains_are_removed`, `false_positive_line_that_is_a_suffix_is_rejected`,
  `names_compared_normalised` (`Empresa.COM.`, mayúsculas, punto final y la forma Unicode frente a `xn--`),
  `first_matching_rule_is_the_one_reported`, `missing_psl_fails_closed`; grupo (c):
  `group_c_drops_public_suffix_and_platform_apex`, `registrable_uses_psl_not_label_count` (enmienda 70, sustituye a
  la prueba de `subdomains_only`: `R(x.github.io)` = `x.github.io` y `R(a.empresa.com.es)` = `empresa.com.es`; la
  aproximación de dos etiquetas fallaría las dos), `brand_official_removes_exact_and_parent_not_subdomain_in_ads`,
  `danger_rules_never_touch_hashes_or_caution_kinds`; `ip_literal_entry_is_dropped_and_counted` (§66.2: IPv4, IPv6 y
  una forma numérica rara; el resumen la cuenta como `1b`), `tenant_of_listed_platform_is_its_own_registrable` (§66.2:
  `x.firebaseio.com` con `firebaseio.com` en el fichero ⇒ `R` = `x.firebaseio.com`; sin la línea, `firebaseio.com`),
  `false_positive_line_without_sources_field_is_rejected`; `fp_vectors_tsv_agrees` (Rust lee
  `scripts/testdata/fp_vectors.tsv`:
  entrada, tipo, regla esperada); Python `own_fp_files_validate` (también el fichero de multiinquilino: tres campos,
  URL `https://`, fecha), `publicsuffix_source_url_is_exact` y `tenancy_file_is_never_an_app_asset` (§66.2: ni en la
  copia de activos de `android/app/build.gradle.kts` ni en `src/main/assets`, y ningún código de la app lo nombra);
  enmienda 70: `notice_own_data_sentence_covers_every_own_data_file` (cada fichero propio de `data/` casa con un
  patrón de la frase) y `subdomains_only_is_an_unknown_field`.
- [ ] **Paso 1b: Fichero de multiinquilino, línea a línea.** Partida: el conjunto del director
  `.superpowers/director/fp0-plataformas-medidas.txt`, **SIN VETAR** (lo midió el analista; no es una lista aprobada).
  Cada candidato entra solo si la **página propia de la plataforma** (documentación, condiciones o página de
  producto, nunca una lista ajena) muestra que reparte subdominios a clientes distintos; URL y fecha en la línea. En la
  duda, fuera (una línea mala saca de la regla 5 los subdominios de una empresa). No son plataformas, por lo que se ve
  en el propio conjunto: dominios de instituciones (`*.ac.id`, `*.go.id`) y nombres genéricos sin página que lo pruebe.
  El informe lista los candidatos descartados con el motivo; el revisor comprueba 20 líneas al azar contra su URL.
  **Enmienda 66 (§69.2):** entra `storage.googleapis.com` (conserva las unas 440 entradas de cubos de CERT; una línea
  puede ser un nombre bajo un sufijo de la PSL), con su prueba como toda línea; `inmotionhosting.com` y los parecidos
  se prueban o se quitan. **Sin líneas comodín en la V1** (los nombres de fragmento como `z01.azurefd.net` cuestan
  unas 10 entradas; coste aceptado). Prueba Python `tenancy_file_has_no_wildcard_line` (ninguna línea con `*`).
- [ ] **Paso 2: Verlas fallar** (`cargo test -p korin-cli`, `python3 -m unittest discover -s scripts`).
- [ ] **Paso 3: Implementar** `fp.rs` y su llamada en `build.rs` después de leer las fuentes y antes de la unión;
  cada quitada se cuenta por fuente y regla (el informe lo escribe FP-3). `lists.yml` pasa los ficheros nuevos.
- [ ] **Paso 4: Verificar** las puertas Rust y scripts; `lists-dry-run.yml` en CI (Tarea 0e).
- [ ] **Paso 5: Commit** `feat(cli): false-positive control rules 1-4, 1b and 7, tenancy set, real-PSL registrable
  domains, group (c) drops` (con `NOTICE` y el §12, enmienda 70).

---

### Task FP-2: Popularidad (regla 5), naturaleza de la fuente (regla 6), fuente parada y fallo cerrado

**Spec:** §64.6 (reglas 5, 6, umbrales; FP-2), §64.3 (base de C0.2.b como campo), §65.2 (CrUX), §65.4 (decisión (d)
cambiada), §66.2 (regla 5 nunca en `ads`/`trackers`; «revisión una a una = confirmación» **retirada**, enmienda 70),
§66.3.4 (medición ligada a la
definición); segundo dictamen §2.4 y §3.2 (condiciones de CrUX en `fuentes-de-datos.md` §10). Skills: Doctor Rust, `desarrollo-movil-senior` (scripts).

**Ficheros:** `core/crates/korin-cli/src/{fp.rs,build.rs,main.rs}`, `scripts/fetch_sources.py`,
`scripts/publish_lists.py`, `data/sources.json` (valores provisionales, abajo), `docs/formats.md`; pruebas en
`korin-cli`, `scripts/test_fetch_sources.py`, `scripts/test_publish_lists.py`, `scripts/test_data_files.py`.

**Interfaces (Produces):**
- `korin build --popularity <fichero> --popularity-format crux-csv --popularity-top 1000000 --popularity-expected
  1000000 --popularity-month <AAAA-MM> --popularity-max-age-days 60 --popularity-canaries <fichero>` o, en su lugar,
  `--popularity-pending`. **Lista propuesta (§65.2, segundo dictamen §2.4; `fuentes-de-datos.md` §10): CrUX, primer millón, del volcado mensual
  `zakird/crux-top-lists`; aprobada por el titular (Q1 «Sí», 2026-12-20)**; hasta FP-2 Paso 6 la regla 5 no tiene
  entrada y no se activa ninguna fuente de peligro nueva. Sin segunda lista ni reserva en la V1 (Majestic solo por fallo del director
  y palabra del titular); NetAPI Top 1M nunca («NetAPI fuera definitivamente»). **`crux-csv`:** cada fila
  `origen,tramo`; del origen se toma el host (sin esquema ni puerto, minúsculas, punycode, sin punto final) y al
  conjunto popular se añaden **el host y su `R(host)`** (PSL + `hosting` + multiinquilino): `https://www.bark.us`
  protege `bark.us`; `https://algo.pages.dev` protege solo `algo.pages.dev`, nunca `pages.dev`. `rank` del informe =
  el tramo de CrUX. **Frescura:** 60 días contados desde el **último día del mes del dato** (no 45); el mes sale del
  nombre del fichero descargado (decisión (i) de las Notas), nunca de la fecha de descarga; **un mes posterior al mes
  en curso falla cerrado** (guarda del §69.5: un fichero con nombre de futuro pasaría la frescura para siempre).
  **Canarios (§69.2):** un conjunto fijo (`--popularity-canaries`, comprometido en `scripts/testdata/` con su porqué)
  elegido **entre los nombres que FP-0b encontró presentes** (los 11 de nunca bloquear y las 30 marcas), **nunca**
  servidores de API; con **menos del 90 %** de ellos presentes ⇒ falla cerrada. El fichero de popularidad **nunca**
  en el repositorio, en un artefacto ni en una release (como mucho, la caché de Actions); el informe anota su SHA-256 y
  su mes y lleva la atribución literal del §2.4.6 del segundo dictamen, copiada en la §10 de `fuentes-de-datos.md`.
- Campos de `data/sources.json` para las fuentes de peligro:
```json
"confidence": "confirmed" | "community" | "heuristic",
"copies": ["<id>", "..."],
"c02b_basis": {"via": "source-filter" | "channel", "date": "AAAA-MM-DD", "ref": "<ficha o dictamen>",
               "definition_sha256": "<64 hex>", "measured": "<ruta del informe de --measure o sección de FP-0>"},
"max_entry_age_days": 540
```
  **Enmienda 70 (D1; retira el §72.3 y el §73.3):** sin `via: "one-by-one"`, `count` ni `marks`; no hay
  `data/revisadas/`, marcas, `review_pending` ni `marks_unused`: una base `one-by-one` es un error de configuración.
  `copies` es simétrica a efectos de corroboración.
  `max_entry_age_days` solo en formatos con fecha por entrada (hoy `suricata-et`); en otro, error de configuración.
  **`definition_sha256` (§66.3.4):** SHA-256 de la definición de la fuente (el objeto JSON canónico de su entrada en
  `data/sources.json` sin `c02b_basis`: `url`, `format`, `kind`, `archive`, `members` y demás); si cambia la
  definición sin una medición nueva, la prueba falla.
```python
STALE_SOURCE_DAYS = 180
def validate_source(entry: dict) -> list[str]          # fetch_sources.py; non-empty ⇒ the build stops
def upstream_changed_at(entry: dict, fetch, previous: dict[str, date]) -> date | None | Literal["no_date"]
    # GitHub/Codeberg commits API for the path, else Last-Modified; on a failed lookup the date recorded for this id in
    # the previous release's source-counts.json (`previous`); None ⇒ the build fails (nothing published);
    # "no_date" only for a source that truly has neither API nor Last-Modified (decision (d) as changed in §65.4)
def holds(sources, fetched, today) -> dict[str, str]   # id -> "stale" | "no_date"; consumed by FP-3's --hold
```
Regla 5: un nombre de la cadena está entre los primeros `--popularity-top` (1 000 000) ⇒ fuera, para **toda** fuente
de peligro y **nunca** para `ads` ni `trackers` (§66.2: les quitaría un 36 %). Una página real bajo una plataforma se
queda por construcción (la cadena acaba en `R(E)`). Regla 6:
`confirmed` entra sola (enmienda 70: sin la excepción de la revisión una a una; la regla queda más estricta);
`community` solo si otra fuente de un tipo de peligro que no está en su relación
`copies` **y no está retenida** la lista también (mismo nombre, o una entrada de sufijo que la cubre; §65.4: una fuente
retenida no corrobora nada); sola, **fuera** (las otras opciones del titular,
«solo Precaución» o «bloqueo como hoy», necesitarían otra enmienda); `heuristic` en un tipo DNS es un error de
configuración. Fuente parada: sin cambios en origen durante más de 180 días ⇒ retenida; fecha que no se puede consultar
hoy ⇒ la
de la release anterior, y sin ella la compilación **falla**; fuente sin fecha posible ⇒ retenida (`no_date`; decisión
(d) cambiada, §65.4). `publish_lists.py` escribe `upstream_changed_at` de cada fuente en `source-counts.json`. **Fallo
cerrado:** fichero de popularidad ausente, con mes ilegible, con más de 60 días desde el final de su mes, con menos del
90 % de `--popularity-expected`, con menos del 90 % de los canarios o con un mes del dato futuro ⇒ la
compilación falla (`popularity_unusable <motivo>`); el control
nunca se salta. `--popularity-pending` (decisión (a) de las Notas): la compilación corre sin la regla 5, el
informe lo dice y escribe `"publishable": false`, y `publish_lists.py` **nunca** publica una compilación así.
**Valores tras el §66 (FP-R ya quitó seis):** `cert-polska` recibe `confidence: "confirmed"` y `c02b_basis: {"via":
"channel", "date": <día del commit>, "ref": "decisions-7 §66.2; FP-0", "measured": "fp0-medicion.md §2–§4 (totales)",
"definition_sha256": …}`; FP-6 completa los valores del director (alarmas).

- [ ] **Paso 1: Pruebas que fallan** (§64.6): `name_within_first_million_is_removed`,
  `community_entry_alone_is_not_listed`, `community_entry_with_independent_second_source_is_listed`,
  `copying_source_is_not_a_second_source`, `heuristic_source_never_in_a_dns_kind`, `stale_source_is_held`,
  `popularity_missing_old_or_short_fails_closed` (tres casos); además
  `real_phishing_under_popular_platform_is_kept` (`evil.pages.dev` con `pages.dev` en el puesto 50),
  `unknown_upstream_date_holds_source`, `entry_older_than_max_age_is_dropped`,
  `danger_source_without_c02b_basis_is_refused`, `danger_source_without_confidence_is_refused`,
  `one_by_one_basis_is_refused` (enmienda 70), `popularity_pending_build_is_never_published`; enmienda 65:
  `crux_www_origin_protects_registrable_domain` y `crux_platform_origin_does_not_protect_platform_apex` (las dos del
  §3.2 del segundo dictamen, recogidas en la §10: `evil.pages.dev` no queda protegido por `https://algo.pages.dev`),
  `popularity_age_counts_from_end_of_data_month` (mes 2026-11: vale el 2027-01-29, falla el 2027-01-31),
  `popularity_with_under_90_percent_of_canaries_fails_closed` (enmienda 66: 89 % falla, 90 % pasa; sustituye a
  `popularity_without_a_canary_fails_closed`), `popularity_month_in_the_future_fails_closed` (guarda de (i): con hoy
  2026-12-20, `202701.csv.gz` falla y `202611.csv.gz` pasa), `popularity_rank_is_the_crux_bucket`,
  `build_report_has_popularity_sha256_month_and_attribution`, `popularity_rule_never_applies_to_ads_or_trackers`,
  `held_source_corroborates_nothing` (enmienda 70: sin las pruebas de la revisión una a una ni de las marcas);
  `failed_date_lookup_uses_previous_release_date`, `failed_date_lookup_without_previous_date_fails_the_build`,
  `source_without_any_date_is_held` (estas tres sustituyen a `unknown_upstream_date_holds_source`), Python
  `danger_source_changed_without_new_measurement` (§66.3.4: se cambia la `url` de `cert-polska` en una copia de
  `sources.json` sin tocar `c02b_basis` ⇒ rojo).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** con ficheros de popularidad fabricados en las pruebas; valores provisionales en
  `data/sources.json`; `lists.yml` y `lists-dry-run.yml` usan `--popularity-pending` en la prueba en seco.
- [ ] **Paso 4: Verificar** las puertas Rust y scripts; `lists-dry-run.yml` en CI (Tarea 0e).
- [ ] **Paso 5: Commit** `feat(cli): popularity, source confidence, stale-source hold and fail-closed checks`.
- [ ] **Paso 6 (Q1 contestada: «Sí», 2026-12-20; ya no espera):** entrada `crux-top-1m` (`kind` propio que nunca se
  publica, `crux-csv`, `CC-BY-4.0`), ficha en la §11 de `fuentes-de-datos.md` que remite a las condiciones de la §10
  (las escribió la Tarea 1; el §2.4 del dictamen no se copia entero), atribución en `NOTICE`,
  huella de la línea de licencia de la página de metodología de Google en el vigilante (Tarea 18) **que falla cerrada**:
  sin poder comprobarla 14 días, la compilación falla (la regla 5 nunca se desactiva; segundo dictamen §2.4.7, en la §10). La
  descarga lista `data/global/` y baja el `AAAAMM.csv.gz` más reciente (decisión (i)); `lists.yml` deja
  `--popularity-pending`. **Enmienda 70 (M-7):** la ficha, `NOTICE` y la huella del vigilante citan la declaración de
  Google: «CrUX datasets by Google are licensed under a Creative Commons Attribution 4.0 International License»
  (`https://developer.chrome.com/docs/crux/methodology`, leída el 2026-12-20); si otra página describe otra
  licencia, manda la de Google (§10.2, Tarea 1b). Pruebas `popularity_source_is_never_a_published_kind`,
  `popularity_file_is_never_an_artifact_or_asset`, `crux_licence_unverifiable_fails_closed`. Commit
  `feat(lists): CrUX popularity list for the false-positive control`.

---

### Task FP-3: Informe de quitadas, retención con suelo por tipo, alarma de fuente y de crecimiento

**Spec:** §64.6 (informe, alarma de fuente, FP-3), §64.3 (AdGuard: retención por crecimiento por la lógica del suelo),
§63.3 (suelo); §80.2.5 (R-143, salida de la CI); §65.1 punto 2 (hashes de Echap), §65.3.1 (crecimiento de una fuente de
peligro), §66.3.5 (reglas de sufijo); dictamen del abogado §5.3.5, §6 C0.2.c (públicos en la §10). **El `--hold` y el suelo por tipo
pasan aquí desde la Tarea 18** (decisión (h) de las Notas); la Tarea 18 los consume. Skills: Doctor Rust,
`desarrollo-movil-senior`.

**Ficheros:** `core/crates/korin-cli/src/{build.rs,fp.rs,main.rs}`, `core/crates/korin-core/src/manifest.rs`
(enmienda 66: `withheld`), `scripts/publish_lists.py` (notas de la versión,
asset `source-counts.json`), `.github/workflows/lists.yml` (`--hold` desde `holds()` de FP-2; `fp-report.tsv`
**fuera de `out/`**, nunca subido ni impreso: enmienda 70, R-143), `data/sources.json` (`growth_alarm` de cada fuente del
grupo (c), también las seis de `ads`/`trackers` ya activas), `docs/formats.md`; pruebas en `korin-cli`,
`scripts/test_publish_lists.py`, `scripts/test_data_files.py`; enmienda 67: `scripts/{fetch_snapshot.py,
check_notice_covers.py}` y sus pruebas `scripts/test_{fetch_snapshot,check_notice_covers}.py`,
`core/crates/korin-cli/tests/cli.rs`.

**Interfaces (Produces):**
```rust
// korin build: --hold <id>:<reason> (repeatable; reason: licence|gone|unverified|stale|stale_unknown|exclude_unreadable).
// The build itself also holds: alarm (fp_alarm passed), growth (growth_alarm passed),
// suffix_rules (more than 3 suffix rules removed by rule 1 or 5). (Amendment 70: no `over_reviewed_cap`.)
pub enum HoldClass { Permission, Suspicion }   // amendment 67, director §72.2
pub fn hold_class(reason: &str) -> HoldClass;
// Permission | decay: licence, gone, unverified, stale, stale_unknown.
// Suspicion about today's data: alarm, growth, suffix_rules, exclude_unreadable.
// A held source is not built into its kind, is reported as `held <id> <reason>` (not as a missing source to
// `check_previous_sources`, build.rs:1323-1340), and its floor still counts in its kind's floor:
// floor(kind) = max( Σ over every source of the kind in sources.json of max(min_entries, --source-min-entries),
//                    ceil(--min-ratio × entries of that kind in --previous) ).
// A kind still at or above floor(kind) without its held sources is published without them, whatever the class.
// Under the floor (or every source held):
//   - all holds of the kind Permission ⇒ left out of the manifest and named in `withheld`
//     ("kind_withheld <kind> held=<ids> entries=<n> floor=<m>"; owner's O2);
//   - any Suspicion hold ⇒ the build FAILS CLOSED ("suspicious_hold_guts_kind <kind> <id>:<reason>"): nothing is
//     published, phones keep yesterday's lists of every kind, the run is red and the run's issue (§63.3) names the
//     source. Never published empty or gutted. Without any hold, today's fail-closed checks (build.rs:1323-1375)
//     are unchanged.
```
**Tipo retenido en el manifiesto (enmienda 66, §70.3.2):** un tipo que la compilación deja fuera por
`kind_withheld` se **nombra** en el manifiesto firmado: `Manifest` (`core/crates/korin-core/src/manifest.rs:21-31`)
gana `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub withheld: Vec<ListKind>`; un tipo a la vez en
`lists` y en `withheld` hace inválido el manifiesto (`korin manifest check` lo rechaza antes de firmar). Así la app
distingue «retenido en esta publicación» (fallo) de «esta generación no trae ese tipo» (FP-7). Pruebas
`withheld_kind_is_named_in_the_signed_manifest`, `manifest_with_kind_both_listed_and_withheld_is_invalid`; el
objetivo de fuzz del manifiesto sigue pasando.
**Todo lector del manifiesto acepta `withheld` (enmienda 67, §72.1),** cada uno con su prueba; defecto: un lector que
rechaza ese manifiesto o lo trata como error. En esta tarea: `korin` (`manifest verify`, `manifest check` y `lists
build --previous`; los tres leen `Manifest`) → `korin_verify_check_and_previous_accept_withheld` (`cli.rs`);
`scripts/fetch_snapshot.py` → `fetch_snapshot_accepts_withheld_manifest`; `scripts/publish_lists.py` →
`publish_lists_accepts_withheld_manifest` (también `release_state` y el borrado de activos viejos, que no borran
nada por un tipo retenido); `scripts/check_notice_covers.py` → `check_notice_covers_accepts_withheld_manifest`. Los
otros dos: `SignedManifest.kt` (FP-7, `signed_manifest_accepts_withheld`) y el lector de FP-5b
(`read_release_accepts_withheld_manifest`).
`fp-report.tsv`: `source\tname\trule\trank\tmatched` (`rank` solo regla 5; `matched` = el nombre de la cadena o la
línea que la quitó), ordenado; más un resumen por fuente (entradas, quitadas por regla, quitadas entre los 10 000
primeros, proporción quitada). Campos: `"fp_alarm": {"max_removed_top10k": n, "max_removed_share": x}` (fuentes de
peligro; valores del §65 en FP-6) y `"growth_alarm": {"group": "<g>", "max_entries": n, "max_growth": 0.5}` (grupo
(c) **y también de peligro**, §65.3.1: un envenenamiento por la lista de origen se nota como crecimiento; `group` suma
varias fuentes: las **cinco** de AdGuard (enmienda 70) con el `max_entries` que da el director en FP-6 (medido para
cinco; unas 4 240 reglas puras el 2026-12-11) y `max_growth` 0,5, dictamen §5.3.5; el resto,
`max_growth` 0,5 y `max_entries` = 2 × las entradas medidas el día del commit; valores de peligro en FP-6).
**Reglas de sufijo (§66.3.5):** más de 3 reglas de sufijo de una fuente en una compilación quitadas por la regla 1 o
la 5 (sufijo público, plataforma o nombre popular) ⇒ alarma de la fuente (retenida, motivo `suffix_rules`): es la
marca de una lista descuidada. **Hashes de Echap (§65.1 punto 2, hasta que el abogado dictamine su texto):**
`echap-stalkerware-hashes` gana `"exclude_apps": {"column": "<columna del nombre de la app en samples.csv>",
"names_from": "<URL de watchware.yaml de Echap>", "names_also": ["Traccar", "Bark"]}`; `fetch_sources.py` baja
`watchware.yaml` y saca los nombres con un lector de líneas fijo (sin crate ni módulo YAML; el formato se comprueba
en el fichero real en el Paso 1, y si no hay columna de app en `samples.csv` la tarea para y va al director); la
compilación quita toda fila cuya app (sin distinguir mayúsculas) esté en esos nombres y cuenta las quitadas por app en
el informe (FP-0 las cuenta); fichero ilegible o con cero nombres ⇒ `--hold
echap-stalkerware-hashes:exclude_unreadable`. El crecimiento se mide frente
a `source-counts.json` de la release anterior; ausente o ilegible ⇒ solo el tope absoluto, y las notas lo dicen
(decisión (f)).
**Salida de la CI (enmienda 70, §80.2.5, R-143):** `fp-report.tsv` se escribe fuera de `out/` (`fp-local/`) y la CI
**no lo sube ni lo imprime**; el resumen de la ejecución, los registros y las notas de la release dan del control
**totales por fuente y por regla**, y donde haga falta señalar un nombre, los 12 primeros hex de su SHA-256 (que
no es anonimato: quien tenga las listas de origen lo recalcula; §81.3.4). El
informe por nombre se lee solo en una ejecución local de `korin build`.

- [ ] **Paso 1: Pruebas que fallan, las del suelo primero y en rojo antes de cualquier código de `--hold`**:
  `every_source_of_a_kind_held_leaves_the_kind_out` (holds de permiso), `held_source_keeps_its_min_entries_in_the_kind_floor`,
  `kind_at_floor_with_a_hold_is_published`, `held_source_is_not_built`; enmienda 67 (§72.2):
  `suspicious_download_that_guts_a_kind_fails_the_build_and_publishes_nothing` (`cert-polska` sola en `phishing`
  con `alarm` ⇒ salida distinta de cero, ningún manifiesto ni lista escritos, `publish_lists.py` no sube nada),
  `permission_hold_that_guts_a_kind_withholds_it` (la misma fuente con `licence` ⇒ `phishing` en `withheld`, el resto
  publicado), `suspicious_hold_above_floor_publishes_kind_without_the_source`; después (§64.6)
  `every_removed_entry_is_reported_with_its_rule`, `source_over_alarm_limit_is_held_and_named`; y
  `group_c_source_over_growth_alarm_is_held`, `adguard_group_over_its_cap_is_held` (enmienda 70),
  `hosting_source_over_growth_alarm_is_held` y `hosting_skips_group_c_build_rules` (§81.3.8),
  `missing_previous_counts_applies_only_the_cap`,
  `release_notes_name_each_held_source_and_withheld_kind` (cada motivo); enmienda 70 (R-143):
  `no_upload_artifact_path_holds_fp_report_or_dumps` (estática sobre `.github/workflows/`: ningún `path` de
  `actions/upload-artifact` contiene `fp-report`, el directorio de volcados de FP-4 ni un directorio que los
  contenga), `ci_output_of_fp_control_names_no_domain` (una compilación sobre los vectores de `fp_vectors.tsv` y
  `fp0_regression.tsv`: ninguno de sus nombres en stdout, stderr ni el resumen; sustituye a
  `fp_report_is_an_artifact_not_a_release_asset`); Python `every_group_c_source_has_growth_alarm`; enmienda 65:
  `danger_source_over_growth_limit_is_held`,
  `more_than_three_suffix_rules_on_suffix_platform_or_popular_name_raise_the_alarm`
  (3 no, 4 sí), `echap_hashes_drop_watchware_traccar_and_bark_samples`, `echap_hashes_held_when_watchware_unreadable`,
  `watchware_reader_reads_names_of_fabricated_file`; enmienda 66: las dos del manifiesto de arriba.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** las puertas Rust y scripts; `lists-dry-run.yml` en CI (Tarea 0e) con los totales del informe en
  el resumen (sin nombres; R-143).
- [ ] **Paso 5: Commit** `feat(cli): removed-entry report, holds with a per-kind floor (withheld or fail closed by
  reason), source and growth alarms`.

---

### Task FP-4: Puerta de salida, prevención y ampliación de nunca bloquear

**Spec:** §64.6 (umbrales, FP-4), §64.3 (adiciones a `never-block.txt`), §63.5.4 (cruce), **§66.3 puntos 2, 3, 4 y 6**,
§65.2 (iii); dictamen del abogado §5.3.3, §6 C0.2.a (públicos en la §10). **`scripts/cross_check_sources.py` pasa aquí desde la Tarea 15**
(decisión (g)). Skills:
`desarrollo-movil-senior`.

**Ficheros:** crear `scripts/cross_check_sources.py`, `scripts/test_cross_check_sources.py`;
`scripts/testdata/fp_vectors.tsv` (de FP-1); `core/crates/korin-cli/src/{build.rs,main.rs}` (`--dump-entries <dir>`:
entradas finales de cada tipo de peligro en texto ordenado, **fuera de `out/`**, solo para la puerta, nunca subido como
artefacto ni impreso, R-143; enmienda 70: no contradice el `entries-<kind>.txt` de la Tarea 13, que es la lista final
de un tipo **copyleft** como fuente adjunta y nunca existe para un tipo de peligro permisivo);
`.github/workflows/lists.yml` (paso de puerta después de compilar, también en la prueba en seco (y en `lists-dry-run.yml`, Tarea 0e) y con `bootstrap`; paso de
la release viva al empezar); `data/never-block.txt`; crear `scripts/testdata/fp0_regression.tsv` (vectores) y
`scripts/testdata/fp_canaries.txt` (canarios fijos), `scripts/check_live_release.py` y su prueba.

**Interfaces (Produces, para FP-6 y las Tareas 15–17):**
```python
PROTECTED_SETS = ("never-block", "brand-official", "app-and-system")
def cross(entries_by_source: dict[str, set[str]], never_block: set[str], brand_official: set[str],
          app_and_system: set[str]) -> list[tuple[str, str, str]]   # (source id, name, set) — a name equal to or under a protected one
APP_AND_SYSTEM_HOSTS: tuple[str, ...]   # hosts the app's list updater fetches from + Android connectivity/NTP/update hosts, each with a source comment
def output_gate(dump_dir: Path, psl_dat: bytes, hosting: set[str], never_block: set[str], brand_official: set[str],
                exact_user_content: set[str], restricted: list[str], false_positives: set[str],
                popularity: list[str] | None) -> list[tuple[str, str, int]]   # (kind, name, rule) still matching 1, 1b, 2-5 or 7
def measure(source_id: str, entries: set[str], popularity: list[str], popularity_union: list[list[str]] | None,
            ctx) -> dict   # `--measure <id>` (§66.3.4): hits per rule (1, 1b, 2–5, 7); hits at 10 000 / 100 000 /
                           # 1 000 000; own-name hits in the first 100 000 (listed for one-by-one review); what lies
                           # between 100 000 and 1 000 000; what rule 5 would remove with the union of the last 12
                           # monthly files (`--popularity-union`, §65.2 (iii)); enmienda 73 (§95.4): the rule-7 names
                           # of data/falsos-positivos.txt the source would re-list; writes a TSV + summary outside data/
def canaries(day_popularity: set[str]) -> set[str]   # fp_canaries.txt (never-block, brand, institutional, suffix and
                           # platform samples) ∪ the names of fp0_regression.tsv present in that day's popularity file
def check_live_release(release_dir: Path, references) -> list[tuple[str, str, str]]   # (kind, name, why)
MUST_HAVE_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly",
                        "t.ly", "tr.ee")   # enmienda 73, §93.1
def must_have_shorteners_missing(compiled_shorteners: set[str]) -> list[str]   # names of the set not in the list
```
**Acortadores imprescindibles (enmienda 73, §93.1; el espejo de los canarios):** la puerta de salida falla, y no se
publica nada, si a la lista `shorteners` compilada le falta uno de `MUST_HAVE_SHORTENERS`; imprime el nombre que falta (un acortador no es un nombre del control de falsos positivos).
**Vectores (§66.3.3a; enmienda 66, §69.2):** `fp0_regression.tsv` = los 90 nombres legítimos de FP-0 (los 37 del §0.1
y los 53 del §0.3 de `fp0-medicion.md`; **nunca** su apéndice A) con **solo** tres columnas,
`name\texpected_rule\tcrux_2026_11`: el nombre, la regla que debe quitarlo con un fichero de popularidad fabricado
(la prueba le pone una fuente fabricada), y lo que hizo la CrUX real de 2026-11 (`1`, `5` o `none`), para que el
límite de R-133 siga a la vista. **Ninguna columna ni comentario dice dónde estaba listado** un nombre. Los leen la
prueba de Rust y `output_gate`; el abogado lee el fichero en la Tarea 19 y **su subida espera esa lectura** (§70.1).
**Canarios (§66.3.3b):** sobre la salida real,
antes de subir: un canario en una lista de peligro es un fallo del control ⇒ la compilación falla y no se sube nada.
**Nunca** una lista fija de nombres que «no se pueden listar» (sería la lista prohibida del §64.6 y una forma de parar
toda publicación desde fuera). **Recuperación (§66.3.2):** `bootstrap` solo se salta las comprobaciones contra el
manifiesto anterior, **nunca** el control ni esta puerta. **Release viva (§66.3.6):** al empezar cada ejecución,
`check_live_release.py` baja la `lists-current` publicada y la compara con las referencias del día (nunca bloquear,
marcas, PSL, multiinquilino, popularidad si la hay, canarios); un acierto va al resumen de la ejecución y a las notas de
la release **como tipo, regla y SHA-256 truncado, nunca el nombre** (enmienda 70, R-143), y la misma ejecución
sustituye las listas. **Sin** borrado automático de activos publicados y **sin** un
flujo con poder de apagar otros: un interruptor nuevo es una cosa nueva que atacar.
`output_gate` es una **segunda implementación**, en Python y sin usar `korin-cli` (decisión (b)), del algoritmo de la
PSL y de las reglas 1, 1b, 2–5 y 7; cualquier resultado ⇒ salida 1, la compilación falla y no se publica nada (lo
que imprime: tipo, regla y SHA-256 truncado; igual los canarios; R-143). `measure` corre solo en local. Con
`--popularity-pending`, la regla 5 no se comprueba y el informe lo dice. **Nunca bloquear:** se añaden
`APP_AND_SYSTEM_HOSTS`; cada adición es el host **más estrecho** que cubre la necesidad, justificado en un comentario
en la línea anterior del propio fichero; una adición que es un dominio registrable lleva `# director §<n>` (va al
director: en tiempo de ejecución cubre todos sus subdominios contra anuncios y rastreo, `engine.rs:212-232`); tope de
64 KiB.

- [ ] **Paso 1: Pruebas que fallan:** `danger_list_with_a_protected_name_fails_the_build` (§64.6),
  `output_gate_catches_rule_1`, `…_rule_2`, `…_rule_3`, `…_rule_4`, `…_rule_5`, `…_rule_7`,
  `output_gate_agrees_with_fp_vectors`, `output_gate_without_popularity_says_rule_5_unchecked`,
  `cross_reports_never_block_brand_and_app_hosts`, `cross_reports_subdomain_of_protected_name`,
  `never_block_has_app_and_system_hosts`, `every_never_block_addition_is_justified`,
  `registrable_never_block_addition_has_director_mark`, `lists_yml_runs_output_gate_in_dry_run_too`; enmienda 65:
  `recovery_publish_still_runs_the_fp_gate` (con `bootstrap`, una lista con un nombre protegido falla igual),
  `fp0_regression_vectors_each_removed_by_its_rule`, `fp0_regression_has_names_and_expected_rule_only` (enmienda 66:
  cabecera exacta de tres columnas, sin `#`), `canary_in_a_danger_list_fails_the_build_and_uploads_nothing`,
  `canaries_include_fp0_names_in_that_days_popularity_file`, `measure_reports_hits_per_rule_and_top_bucket`,
  `measure_reports_100k_to_1m_and_twelve_month_union`, `live_release_hit_goes_to_summary_and_release_notes`,
  `live_release_check_never_deletes_assets` (estática: el paso no llama a ningún borrado ni a `gh workflow disable`),
  `output_gate_catches_rule_1b`; enmienda 73: `missing_must_have_shortener_fails_the_build_and_publishes_nothing`,
  `must_have_shorteners_include_tr_ee`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; las adiciones registrables a nunca bloquear van al director antes del commit.
- [ ] **Paso 4: Verificar** scripts y Rust; `lists-dry-run.yml` en CI (Tarea 0e) con la puerta en verde.
- [ ] **Paso 5: Commit** `ci(lists): output gate for the false-positive control and never-block additions`.

---

### Canal de avisos de falso positivo (Tareas FP-5a a FP-5d; §65.3)

**Titular (2026-12-20), literales:** «No quiero tener problemas con eso porque algún programa malicioso puede hacer de
las suyas…»; «todo en automático que yo no tenga que hacer nada»; «Nada de IA entonces». **Fallo (§65.3): cero trabajo
del titular, reglas fijas, sin IA.** **Principio: un aviso señala un nombre; no decide nada y nada de lo que dice es
prueba.** Ningún aviso, ni ningún número de avisos, retira una entrada, ni a mano ni por máquina; una entrada sale de
una lista de peligro solo por motivos que quien avisa no controla (reglas 1 a 6 cada día; la fuente la retira y la
compilación siguiente la sigue). Mientras, el usuario tiene «Permitir este dominio». Solo se atienden peticiones de
**quitar**; una petición de añadir se cierra con un texto fijo. Ningún paso de estas tareas usa un modelo de IA, una
clave ni un servicio externo (R-136). **Enmienda 66 (§69.1):** la ronda 3 del abogado (no publicada:
`docs/legal/fuentes-de-datos.md` §10.7) da el canal por defendible con **C1 a C8** y **nueve textos fijos** (T1 a T9,
`docs/legal/textos-avisos.md`), sin revisión humana de los casos listados; ya no espera
nada. **El canal de la V1 cubre solo dominios** (para apps: §4.7 de `fuentes-de-datos.md`, Tarea 1 Paso 4). Los
textos se copian literales (§4.1 del abogado: solo los marcadores `<dominio>`, `<lista>`, `<fuente>`, `<via-fuente>`,
`<fecha>` y `<via-formal>`, rellenados por el flujo con datos propios); un cambio de fondo vuelve al abogado.

### Task FP-5a: Formulario, `config.yml`, la vía formal y la frase de la app

**Spec:** §65.3 puntos 1, 3 y 7; **ronda 3 del abogado §4.2 (formulario), §5.1 (frase), C1, C3, C7**; §69.1, §70.4.
Skills: `desarrollo-movil-senior`. **Ya no espera** (enmienda 66: textos de la ronda 3 y dirección del titular).

**Ficheros:** crear `.github/ISSUE_TEMPLATE/falso-positivo.yml` y `.github/ISSUE_TEMPLATE/config.yml`
(`blank_issues_enabled: false`); `scripts/fp_triage.py` (solo la constante, si FP-5b aún no existe);
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/Notifications.kt` y
`res/values{,-es}/strings.xml` (`fp_report_where`); `scripts/test_data_files.py`; prueba en
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/filter/NotificationsTest.kt` (o la existente del aviso).

**Interfaces (Produces):**
- `FORMAL_ROUTE = "seguridad.egt17baa@gmail.com"` en `scripts/fp_triage.py`: **la única fuente** de la vía formal
  (P1 «Sí»; dirección del titular, 2026-12-20). Todo fichero publicado que la necesita (el formulario, los textos T4 a
  T8 de `docs/legal/textos-avisos.md`, `docs/legal/fuentes-de-datos.md` §4.2 y §4.7, `docs/legal/falsos-positivos.md`)
  la escribe igual, y la prueba lo comprueba.
- El formulario del §4.2 de la ronda 3, **literal**: título de la plantilla, cabecera ES y EN (con `<via-formal>` =
  `FORMAL_ROUTE`) y **cuatro campos, ninguno de texto libre salvo el dominio** (dominio, `input`; «¿Dónde lo ves?»,
  `dropdown`; «¿Qué pides?», `dropdown`; la casilla de «Entiendo que…»). Se suprimen los campos de la ronda 2
  (categoría, «por qué», relación).
- `fp_report_where` = la frase del §5.1 de la ronda 3, **literal** (sustituye a la de la ronda 2): ES «¿Crees que es un
  error? Puedes permitir este dominio. Si abres un aviso en github.com/Egt17baa/EgtKorin/issues, una respuesta
  automática te dirá de qué fuente viene y dónde pedir la corrección.»; EN «Think this is a mistake? You can allow
  this domain. If you open a report at github.com/Egt17baa/EgtKorin/issues, an automatic reply will tell you which
  source it comes from and where to ask for a correction.». Solo texto (la app no envía nada); va en el aviso de
  bloqueo y en el comprobador después de «figura en la lista X (fuente, fecha)»; la Tarea 22 la muestra en «Peligro»
  junto a `check_rectify`.

- [ ] **Paso 1: Pruebas que fallan:** `issue_form_has_no_free_text_field_but_domain` (solo el campo de dominio es
  `input`; ningún `textarea`), `blank_issues_are_disabled`, `issue_form_header_is_counsels_round3_text` (cabecera ES y
  EN iguales al §4.2 con la vía formal puesta), **`formal_route_placeholder_is_not_published`** (ningún fichero de
  `.github/`, `docs/legal/` (salvo las copias sin cambios de `docs/legal/dictamenes/`) ni `res/values*/` contiene
  `<via-formal>`; toda dirección de correo que aparece en ellos es
  `FORMAL_ROUTE`), `block_notice_shows_report_address`, `report_address_is_not_a_link_to_the_blocked_name`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** scripts, Kotlin local; CI.
- [ ] **Paso 5: Commit** `feat: false-positive report form (no free text), formal route constant and the report
      sentence in the block notice`.

### Task FP-5b: El flujo automático, su lector y la mirada diaria

**Spec:** §65.3 puntos 1 a 4 y 7; R-136. Skills: `desarrollo-movil-senior`, `auditoria-seguridad:auditoria-seguridad`
(el flujo lee texto de un desconocido).
**Enmienda 73 (nota técnica del §94):** que el flujo pueda comentar T7 en un aviso **cerrado y bloqueado** con un
token `issues: write` es una [pista]; se prueba en el primer ejercicio del canal de FP-6 (Paso 5 (3)) sobre un aviso
de prueba; **defecto: una negativa**. Hasta verlo, el texto R2 de la relación mensual (la segunda viñeta) **no
promete** la respuesta en el aviso: termina en «…desde la relación anterior: `<m>`.».

**Ficheros:** crear `.github/workflows/fp-triage.yml`, `scripts/fp_triage.py`, `scripts/test_fp_triage.py`,
`scripts/testdata/kfl2_lookup.tsv` (vectores generados por `korin-cli`), `docs/legal/textos-avisos.md` (los **nueve**
textos del §4.3 de la ronda 3, T1 a T9, ES y EN, literales; enmienda 66).

**Interfaces (Produces):**
```python
TEXTS = ("malformed", "duplicate", "over_limit", "add_request", "not_listed", "listed_facts", "left_lists",
         "still_listed_closed", "lists_unreadable")   # T1..T9 of counsel's round 3, read from docs/legal/textos-avisos.md
MAX_PER_ACCOUNT_24H = 3; MAX_OPEN = 20; LOOK_DAYS = 14
def parse_report(event: dict) -> Report | Refusal   # reads $GITHUB_EVENT_PATH only; takes the name ONCE
def normalise(name: str) -> str | None              # IDNA/punycode, lowercase, no trailing dot; homoglyphs → their
                                                    # punycode form; None ⇒ malformed
def kfl_contains(kfl: bytes, name: str) -> bool     # KFL2 lookup (docs/formats.md), exact and suffix, stdlib only
def read_release(release_dir) -> dict[str, bytes] | Unreadable   # (j): manifest.json + each list + (enmienda 73,
                                                    # §96.1.2) source-counts.json's retirada_relisted, retirada_lines
                                                    # and retirada_relisted_since; SHA-256 of every
                                                    # list against the manifest; mismatch, missing file, unreadable
                                                    # manifest or a list that is not KFL2 ⇒ Unreadable ⇒ T9
def triage(report, lists_dir, licences: dict, open_issues, now) -> Action   # reply text id + facts + close?
def daily_look(issue, first_comment: str, lists_dir, licences, now) -> Action   # reads the workflow's own first
                                                    # comment (checked by author), never the issue body
```
Al abrir: mal formado, duplicado, por encima del límite, petición de añadir o nombre que no está en las listas
actuales ⇒ texto fijo y **cerrado al momento** (esto es también la respuesta pública a un aviso falso para desacreditar
el proyecto). Nombre listado ⇒ el flujo escribe en su **primer comentario** el nombre normalizado y los hechos (qué
lista; qué fuente, según `list-licences.json` de la release, decisión (j); dónde pedir la corrección a esa fuente;
«Permitir este dominio»), y mira otra vez tras cada publicación durante 14 días: si salió, T7 (con la fecha de la
publicación) y cerrado; a los 14 días, cerrado con los mismos hechos. **Inundación:** más de 3 avisos de una
cuenta en 24 h, o más de 20 abiertos ⇒ cerrado con texto fijo; la palanca del titular, si alguna vez la quiere, es el
límite de interacción de GitHub (FP-5d). Ningún texto acusa, promete ni cita a quien avisa. **El flujo es un blanco:**
`permissions: {issues: write}` y nada más (ni `contents: write` ni otro), sin secretos, acciones fijadas por SHA, un
checkout solo de la rama por defecto del proyecto (nunca nada del aviso), el aviso leído del fichero del evento y nunca
interpolado (`${{ github.event.issue.* }}`) en un `run:`; disparadores `issues: [opened]` y `schedule` diario después
de la hora de `lists.yml`; ejecutor estándar, menos de un minuto (`timeout-minutes: 2`).

**Enmienda 66 (ronda 3 C3 a C6, §69.1, §69.5 (j)):** el flujo pone el título fijo «Aviso de falso positivo:
`<dominio>`» (C3) y **bloquea la conversación al cerrar** (motivo `resolved`, C4); un aviso cerrado con T8 recibe la
etiqueta `sigue-listado`, de la que sale la relación de la revisión **mensual** (C5, FP-5d; enmienda 70, D4 «Cada
mes»). **Falla cerrada (C6):** si
`read_release` no puede leer la publicación vigente (descarga fallida, un SHA-256 que no casa con el manifiesto, un
formato desconocido), la respuesta es **T9** y nunca dice «figura» ni «no figura»; el aviso queda abierto y, si a
los 14 días sigue sin poder leerla, se cierra con el segundo párrafo de T9. Las miradas son «en cada publicación»
(no «compilación diaria»: `lists.yml` puede estar parado); T8 cubre también 14 días sin ninguna publicación.
**Enmienda 70 (§80.2.7), parte determinista de la revisión mensual, en el mismo flujo:** el disparo diario, el día 1
de cada mes, construye la **relación** de avisos con `sigue-listado` (por **número**, sin dominios) y relee cada uno
contra la publicación vigente con los textos fijos: si el dominio salió, T7 en ese aviso y sale de la relación; si
sigue, se queda. Sin juicio y sin retirar nada. Publica la relación en un *issue* de seguimiento fijo (título fijo).
**Vigilante:** con avisos en la relación y sin registro de revisión de los últimos **45 días**
(`docs/legal/revision-mensual.md`, una línea fechada por revisión, con cuentas y sin nombres; lo escribe la sesión de
FP-5d por un commit normal), el flujo lo dice con un texto fijo en ese *issue* (lo lee el abogado en la Tarea 19).
```python
def monthly_relation(labelled: list, release, now) -> Relation   # issue numbers still listed; T7 for those that left
def watchdog(relation: Relation, last_record: date | None, now) -> Action | None   # fixed text after 45 days
def watchdog_relisted(release: dict | Unreadable, last_look: date | None, now) -> Action | None
    # enmienda 73 (§95.4, §96.1.2-3): total > 0 and 7 days since the later of retirada_relisted_since and the last
    # look ⇒ fixed text (count only); unreadable ⇒ the fixed «could not read» text, never silence
```
**Vigilante de `retirada_relisted` (enmienda 73, §95.4, §96.1.2–3):** **nunca lee resúmenes de ejecución** (no se
leen con el permiso del flujo, `issues: write` y nada más, que no se amplía). Lee `retirada_relisted` y
`retirada_relisted_since` del `source-counts.json` de la publicación vigente, por `read_release`, y la fecha de la
última mirada de la sesión de FP-5d (la última línea de `docs/legal/revision-mensual.md` con `retirada_relisted <n>`).
Si el total es **> 0** y han pasado **7 días** desde la más tardía de `retirada_relisted_since` y esa mirada, publica en
el *issue* de seguimiento un **texto fijo** con la cuenta sola (sin nombres ni dominios; lo redacta el abogado y lo
lee en la Tarea 19). Publicación ilegible ⇒ el texto fijo de «no se pudo leer», nunca silencio. Pruebas:
`watchdog_relisted_posts_after_7_days_without_a_look`, `watchdog_relisted_silent_on_zero_or_recent_look`,
`watchdog_relisted_text_has_the_count_only`, `watchdog_relisted_unreadable_release_posts_could_not_read`,
`read_release_reads_retirada_fields`.

- [ ] **Paso 1: Pruebas que fallan**, con entradas hostiles (§65.4): `shell_characters_in_report_are_inert`
  (`$(id)`, comillas, saltos de línea, `;`), `one_mib_body_is_refused_as_malformed`, `homoglyph_name_is_normalised`,
  `body_edited_after_first_look_changes_nothing` (la mirada siguiente lee el primer comentario),
  `every_report_ends_closed_by_the_workflow`, `no_reply_contains_reporter_text`,
  `add_request_is_closed_with_fixed_text`,
  `name_not_in_lists_is_closed_at_once`, `flood_over_three_per_account_or_twenty_open_is_closed`,
  `listed_name_gets_facts_and_daily_look_for_14_days`, `left_lists_is_closed_with_build_date`,
  `first_comment_from_another_author_is_ignored`, `kfl_contains_agrees_with_korin_cli_vectors`; enmienda 66:
  `issue_title_is_fixed_with_normalised_name`, `closed_report_is_locked_as_resolved`,
  `still_listed_close_adds_review_label`, `list_sha256_mismatch_replies_t9`, `unknown_list_format_replies_t9`,
  `unreadable_release_replies_t9_never_listed_or_not` (C6), `read_release_accepts_withheld_manifest` (enmienda 67:
  un manifiesto con `withheld` se lee y se responde con las listas que la publicación trae; no es T9), `t9_closes_after_14_days_with_second_paragraph`,
  `nine_texts_match_counsels_round3` (lee `textos-avisos.md` y el dictamen copiado); enmienda 70:
  `monthly_relation_lists_still_listed_reports_by_number`, `monthly_reread_left_lists_gets_t7`,
  `watchdog_posts_fixed_text_after_45_days_without_record`, `watchdog_silent_with_recent_record_or_empty_relation`,
  `relation_names_no_domain`; estática
  `fp_triage_workflow_writes_only_issues_and_never_interpolates_issue_text` (permisos, sin `secrets.`, sin
  `github.event.issue` en `run:`, acciones por SHA), `fp_triage_uses_no_ai_and_no_secret`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** con los nueve textos de la ronda 3 (`no_pending_lawyer_text_in_triage_texts` sigue
  prohibiendo `PENDIENTE-ABOGADO`).
- [ ] **Paso 4: Verificar** scripts; el flujo **no** puede ejercitarse antes del PR de la V1 (los flujos de
  incidencias corren solo desde `main`): primer ejercicio real tras el merge (FP-6 Paso 5).
- [ ] **Paso 5: Commit** `ci: automatic false-positive triage (no removal power, no secrets, fixed texts)`.

### Task FP-5c: Regla 7, cuarto campo y cuenta de las que vuelven a listarse

**Spec:** §65.3 puntos 5 y 6; §80.2.6 (D5, I-6; R-136). Skills: Doctor Rust.
**Enmienda 73 (§94.5, §95.4; sustituye a la caducidad y a la distinción de la enmienda 70):** toda línea de la regla 7
lleva `retirada:<AAAA-MM-DD>-<n>`, vale contra **toda** fuente, presente o futura, y **no caduca**. Si una fuente que no
está en el cuarto campo lista el nombre en una compilación posterior, la línea se mantiene y la compilación lo cuenta
(`retirada_relisted <n>`; en la CI solo el total, R-143; el nombre solo en local), para la mirada de 7 días de FP-5d.
La compilación cuenta las líneas (`retirada_lines <n>`, sin nombres). **§96.1.2–3:** las dos cuentas y
`retirada_relisted_since` (fecha de la primera compilación de la racha actual, sin cortes, con total > 0; se arrastra
del `source-counts.json` anterior, que la compilación ya lee; `null` con total 0) van a `source-counts.json` (solo
totales y la fecha). Una línea que nombra un sufijo público, una
plataforma o un nombre protegido invalida el fichero, como antes. (Texto (e) del abogado con «revisión mensual»
cambiado por la mirada de FP-5d; el abogado lo relee: **la subida de esta tarea espera esa relectura**, los carriles
no.) Lo que sigue de esta tarea se lee con esto donde choque.

**Ficheros:** `core/crates/korin-cli/src/fp.rs`, `scripts/test_data_files.py`, `docs/formats.md`.

**Interfaces:** formato de FP-1 (`<nombre>\t<fecha>\t<referencia>\t<fuentes>`), con la regla de arriba. La línea se
usa en la mirada de FP-5d, en la revisión mensual o ante una reclamación formal, **nunca** como respuesta a un aviso;
**nunca** lleva el nombre de quien reclama ni la palabra «reclamación». *Hasta la enmienda 73: una línea ordinaria
caducaba (`override_lapsed`) cuando la listaba una fuente fuera de su cuarto campo, y solo las de reclamación formal no
caducaban (`no_lapse_lines`).* El abogado confirma la forma en la lectura de la Tarea 19.

- [ ] **Paso 1: Pruebas que fallan** (enmienda 73, §95.4): `rule7_line_holds_against_a_new_source`,
  `new_source_listing_a_rule7_name_is_counted_as_relisted`, `relisted_names_never_in_ci_output`,
  `reference_has_the_fixed_form` (solo `retirada:<AAAA-MM-DD>-<n>`; cualquier otra, incluida `revision-mensual:…` o
  una sección, invalida el fichero), `run_summary_counts_rule7_lines`, `override_on_platform_or_protected_name_is_refused`
  (sin cambios); §96.1.3: `relisted_since_is_carried_while_total_is_positive` (y vuelve a `null` con total 0). No se
  escribe ninguna prueba que compare el total con el de la compilación anterior. Salen `override_lapses_when_a_new_source_lists_the_name` y
  `ordinary_line_still_lapses_beside_a_formal_claim_line`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** las puertas Rust y scripts.
- [ ] **Paso 5: Commit** `feat(cli): rule-7 lines use one neutral reference and never lapse; a new source listing them
  is counted`. Todo commit que añade o quita una línea: `data(fp): regla 7, retirada:<AAAA-MM-DD>-<n>`, sin motivo.

### Task FP-5d: Manual de operación del canal

**Spec:** §65.3 puntos 3, 5, 6 y 7; segundo dictamen §4.4 (privado; lo público es el §4.2 de `fuentes-de-datos.md`)
y ronda 3; §80.2.6 y §80.2.7 (D4, D5; M-13). Skills: `abogado-digital:despacho-digital`.
**Enmienda 73 (§94.5, §95.4):** la correspondencia referencia ↔ mensaje vive solo en el buzón y el registro público no
da cuentas por causa (como mucho, el total de líneas de la regla 7). **Mirada de 7 días:** la sesión del proyecto de
FP-5d corre **cada semana** (programada; **§96.1.3: si `retirada_relisted` es 0, termina**; si es > 0, mira en local
**todos** los nombres que vuelven a listarse, aunque el total no haya cambiado) y, **por defecto**, una línea ordinaria
que vuelve a listar una fuente nueva **se quita**, salvo que la sesión deje **una razón escrita que el proyecto guarda
en privado** (§96.3 (a″); no en el buzón); una línea
de reclamación formal se queda y la nueva lista va a su estudio con el abogado (coste aceptado: una línea así que una
fuente sigue listando cuesta una línea de registro por semana). Deja una línea fechada en
`docs/legal/revision-mensual.md` con `retirada_relisted <n>` (la cuenta que miró, sin nombres), que lee el vigilante de
FP-5b. **El plazo de 7 días vive solo en este manual y en el vigilante: ningún texto público lo promete** (una promesa
es una afirmación que puede volverse falsa); la frase pública dice que la compilación lo cuenta y el proyecto lo
vuelve a mirar. Textos del abogado: (a) «Líneas de la regla 7» y (b) «Registro» en `docs/legal/falsos-positivos.md`,
literales una vez releídos sin plazo público; y, **en este commit**, el texto (j) en `docs/legal/fuentes-de-datos.md`
§4.2: tras «solo van dominio, fecha, fuentes que lo listaban y referencia, sin datos personales», añadir «; la
referencia es la misma para toda retirada y no dice su motivo» (prueba `fuentes_4_2_says_one_reference_form` en
`scripts/test_docs_lists.py`). **La subida de esta tarea espera la relectura del abogado de (a) y (e).**

**Ficheros:** crear `docs/legal/falsos-positivos.md`; `scripts/test_docs_lists.py`.

Contenido: el principio del §65.3; qué hace el flujo y qué no (sin retirada, sin IA); la palanca de inundación
(límite de interacción de GitHub, cómo activarlo); la **reclamación legal formal** (lo único que llega al titular en
persona: abogado primero, una sesión prepara la línea de la regla 7); la revisión semestral; el registro de casos
(aviso, fechas, regla, fuente; sin datos personales); la plantilla P6-02 con los textos de la ronda 3. **Enmienda 66:**
la vía formal es el buzón `FORMAL_ROUTE` (seguridad.egt17baa@gmail.com): lo único que hace el titular es abrir una
sesión cuando llega algo; ante una reclamación seria, lo primero es **retirar** el nombre (regla 7), no discutir,
y lo decide una sesión con el abogado (§69.1; «si tienes que echar atrás hazlo»); la revisión semestral la lleva una
sesión del proyecto con la relación de avisos con la etiqueta `sigue-listado` (C5) y deja constancia de que se hizo;
las apps marcadas por error no pasan por el canal (§4.7). (La frase de uBlock de la enmienda 68: **retirada**,
enmienda 70.)
**Enmienda 70 (sustituye a lo anterior donde choque):** (1) **D5 «Retirar primero»:** ante una reclamación formal, el
dominio sale en la **publicación siguiente** (una línea de la regla 7 de FP-5c, como toda retirada que decide el
proyecto; el motivo y el enlace al mensaje solo en el buzón, nunca en el repositorio) y el caso se
estudia **después**; **el abogado escribe qué cuenta como reclamación formal** (quién reclama, qué dominio, con qué
base) y el manual lo copia literal; lo que no llega a eso recibe una respuesta fija que remite al formulario (texto
del abogado). Sin esa definición el buzón sería un botón de retirada (R-136); FP-5d no se cierra sin ella. Coste
aceptado, dicho tal cual: el dueño de una web peligrosa puede sacarla con una reclamación formal de verdad. (2)
**Revisión mensual (D4 «Cada mes»):** la «revisión semestral» de arriba es **mensual**; la parte de juicio es una
sesión del proyecto con el abogado, a partir de la relación de FP-5b; **nunca** escribe en un aviso ni tiene poder en
el flujo; su única salida es una línea de la regla 7 por un commit y una revisión normales, y una línea fechada en
`docs/legal/revision-mensual.md`. Qué arranca esa sesión sin el titular es un elemento de la puerta de la V1 (FP-6
Paso 5). (3) **Datos personales (M-13, párrafo del canal):** responsable, el seudónimo Egt17baa, con contacto en la
vía formal; finalidad, responder al aviso y limitar abusos; base, art. 6.1.f RGPD; conservación, el aviso queda
público en GitHub, que es responsable independiente de su plataforma; derechos, por la vía formal.

- [ ] **Paso 1: Prueba que falla:** `fp_runbook_names_no_removal_power_and_legal_demand_path` (enmienda 66: nombra
  `FORMAL_ROUTE`, la retirada ante una reclamación formal y la etiqueta `sigue-listado`); enmienda 70:
  `fp_runbook_has_counsels_formal_claim_definition`, `fp_runbook_review_is_monthly`,
  `fp_runbook_has_data_protection_paragraph`.
- [ ] **Paso 2: Escribir** el manual.
- [ ] **Paso 3: Verificar** scripts.
- [ ] **Paso 4: Commit** `docs(legal): false-positive channel runbook`.

---

### Task FP-6: Valores del director, documentos, ensayo con datos reales y puerta de la V1

**Spec:** §64.6 (FP-6, puerta de la V1), §64.3 (base de C0.2.b de cada fuente de peligro), §66.2 (valores), §66.3.1
(puerta), §65.3 (primer ejercicio del canal); R-132, R-133, R-137. **EN ESPERA:** de los valores del director tras
FP-0b (alarmas) para los Pasos 1–4; el Paso 5 ya no espera a Q1 (contestada «Sí»), sino a FP-2 Paso 6
hecho. Skills: `abogado-digital:despacho-digital`,
`desarrollo-movil-senior`.

**Ficheros:** `data/sources.json` (valores del director en las fuentes de peligro que quedan tras FP-R, hoy
`cert-polska` `confirmed`: `fp_alarm`, `growth_alarm`, `c02b_basis` completo), `docs/legal/fuentes-de-datos.md`
(sección «Control de falsos positivos»: método, reglas 1, 1b, 2–7 con lo que cuesta cada una en cobertura según FP-0
**en totales** (nunca su apéndice), las cinco fuentes fuera de la V1 y lo que cuesta (unos 41 000 nombres; `malware`
**sin ninguna fuente** en la V1, R-137, dicho tal cual; enmienda 70), el residuo de R-133 dicho tal cual, la base de C0.2.b de cada fuente de
peligro; **enmienda 66 (§69.2):** que CrUX no ve 46 de los 90 nombres legítimos de FP-0 y 39 no los quita ninguna
regla, que **lo que impide que se repita lo del 2026-12-20 es que las fuentes de voluntarios están fuera, la regla 6
y la medición antes de admitir, no la regla 5** (ningún documento puede decir otra cosa), y el coste aceptado de la
regla 5 en `cert-polska`: unas 60 a 100 entradas de 131 162),
`README.md` (y el texto de la tienda, Plan 6): la V1 **no tiene lista de dominios de malware**; el análisis de
archivos y de apps no cambia (§69.4, §80.1, R-137; lista F del 5c: «no malware-domain list», no «mínima»),
`docs/release-gate.toml`, `scripts/test_data_files.py`, `scripts/test_docs_lists.py`.

- [ ] **Paso 1: Prueba que falla:** `every_danger_source_has_c02b_basis_and_confidence` (sobre el `data/sources.json`
  real: ninguna base provisional de FP-2), `release_gate_has_false_positive_control_item`.
- [ ] **Paso 2: Escribir** los valores del §65 y la sección de `fuentes-de-datos.md`.
- [ ] **Paso 3: Ensayo con datos reales:** `lists-dry-run.yml` en CI (Tarea 0e); el resumen por fuente (totales, de la CI) y el
  `fp-report.tsv` (por nombre, **de una ejecución local**: R-143, enmienda 70) van al director **antes de activar
  ninguna fuente nueva de peligro** (Tarea 15 `et-open-phishing`; `ublock-badware` está fuera de la V1); el director
  da también el tope del grupo `adguard` para cinco secciones (Tarea 17).
- [ ] **Paso 4: Commit** `docs(legal): false-positive control method, per-source values and V1 gate`.
- [ ] **Paso 5: puerta de la V1** en `release-gate.toml`, siete elementos abiertos hasta cumplirse y una pregunta
  abierta (enmienda 71 añade (7) y la pregunta):
  (1) el control corre en la cabeza de la V1 **sin** `--popularity-pending` (la prueba sale de `lists-dry-run.yml`,
  Tarea 0e, §81.3.5) y el informe del ensayo da **0** en la puerta de salida; (2) **`lists.yml` sigue desactivado hasta que el commit que lo reactiva contiene el
  control** (§66.3.1; titular: «También quiero que no vuelva a pasar esto»): el titular lo activa solo tras el merge
  del PR de la V1, y la primera ejecución tras activarlo da 0 en la puerta y en los canarios; (3) **después del merge**,
  el proyecto abre un aviso de prueba y el flujo de FP-5b lo contesta y lo cierra solo (los flujos de incidencias corren
  solo desde `main`), y **enmienda 73:** el flujo comenta T7 en ese aviso ya cerrado y bloqueado (defecto: una negativa;
  hasta verlo, R2 no promete la respuesta en el aviso, FP-5b); (4) **vía formal (§70.4)**, en el mismo primer ejercicio: el proyecto manda **un mensaje de
  prueba** a `FORMAL_ROUTE` y **el titular dice que lo vio**; defecto: no llegó al buzón que lee; (5) **arranque de
  la revisión mensual sin el titular (§80.5):** una sesión del proyecto programada, aprobada una vez por el titular
  en el PR de la V1, o el aviso del vigilante de FP-5b si no corre; (6) **las dos pruebas de R-143**
  (`no_upload_artifact_path_holds_fp_report_or_dumps`, `ci_output_of_fp_control_names_no_domain`) en verde en la
  cabeza de la V1; (7) **regla m2 (§88.4):** **ninguna publicación lleva la frase de la nota de retirada «la app
  indica que no tiene lista de dominios de malware»** (`MALWARE_WITHDRAWAL_NOTE`, 7c845c3) desde una cabeza en la que
  la prueba de FP-7 `category_without_a_list_is_not_shown_as_protecting` no esté en verde (la frase solo es cierta con
  FP-7 en la app); el director lo comprueba **antes de dar su palabra para cualquier publicación manual**, también
  antes de la V1. Hoy no puede publicarse: las listas solo salen de `main`, `main` no tiene esa nota y `lists.yml` está
  desactivado. **Pregunta abierta (§88.1):** ninguna prueba en seco ejercita las comprobaciones de merma y de suelo
  contra la última publicación (la prueba en seco compila **sin `--previous`**: el manifiesto publicado no tiene un
  `build.out` utilizable), así que la primera publicación real tras la V1 es su primera ejecución; queda escrita en la
  lista hasta que el director la cierre. (Paquetes de fuente en cada release del APK, R-145: Tarea 25 Paso 4.) Pruebas
  `release_gate_has_lists_yml_enable_item`, `release_gate_has_first_report_exercise_item`,
  `release_gate_has_formal_route_test_message_item`, `release_gate_has_monthly_review_start_item`,
  `release_gate_has_ci_output_tests_item`; enmienda 71: `release_gate_has_withdrawal_note_needs_fp7_item` (el
  elemento nombra la frase y la prueba de FP-7) y `release_gate_has_shrink_floor_open_question`.

---

### Task FP-7: Una categoría sin lista se dice, nunca sale como protegida (Q4 «Decirlo y seguir»)

**Spec:** §66.2 («A kind with no list must say so»), **§69.4 y §70.3 (regla del titular, Q4 «Decirlo y seguir»)**,
Invariante 1, R-137, R-138. Skills: `desarrollo-movil-senior`, Doctor Rust (motor). Textos releídos por el abogado en
la Tarea 19. **Ya no espera.**

**Regla (§70.3):** un tipo de lista que el **manifiesto firmado instalado no nombra** queda fuera de lo que esta
versión comprueba; no es un hueco. (1) **Solo `malware`** puede faltar así: `phishing` ausente es un hueco como hoy, y
para el comprobador `shorteners`, `hosting` y `psl` ausentes son `list_missing` como hoy. (2) **Ausente no es
fallido:** un tipo nombrado cuyo fichero falta o no se lee es un fallo como hoy; un tipo **retenido** por el canal en
esa publicación también, nunca alcance. (3) **Escudo:** la categoría no impide «Protección activa»; entonces Inicio
lleva **siempre** la línea «Sin lista disponible: Webs de malware» (enmienda 73, §94.1) y la tarjeta dice lo mismo y **nunca** es
«Activo». (4) **Comprobador:** el motor recibe para `malware` «ausente por el manifiesto» aparte de «falta»; lo
informa como **nota**, no como problema; «Sin coincidencias» puede salir; **todo** resultado (también «Peligro» y
«Precaución») muestra la línea (Tareas 20 y 22).

**Cómo se representa cada caso** (rutas de la app relativas a
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/`):
- **Ausente por el manifiesto:** `ActiveLists` (`lists/ListsStore.kt:15-19`) gana `named: Set<String>` (los tipos que
  nombra el manifiesto de la generación; se guarda en el puntero en `commit` y lo lee `active()`, `:141-147`; un
  puntero antiguo sin el campo ⇒ `named = files.keys`) y `withheld: Set<String>`. Alcance = la generación existe,
  `"malware" !in named` y `"malware" !in withheld`. Se calcula sobre `named`, **nunca** sobre `files`: `usable()`
  (`filter/FilterRunner.kt:326-340`) quita de `files` las listas que el motor rechazó, y entonces una lista nombrada
  que no carga se parecería a una no nombrada.
- **Nombrada e ilegible:** al instalar, el actualizador aborta antes de cambiar de generación
  (`lists/ListsUpdater.kt:346-356`) y sigue la anterior; en disco, un fichero nombrado que falta deja `active()` en
  `null` (`ListsStore.kt:146`); al cargar, `usable()`/`unusable` (`FilterRunner.kt:114-115, :326-340`) la quitan y
  `EngineConfig.missing` (`filter/EngineConfig.kt:111-115`) la cuenta como falta ⇒ `Shield.Partial` como hoy
  (`ui/home/HomeState.kt:264-282`); en el comprobador, `MissingWhy::Unreadable` ⇒ `list_unreadable:malware`.
- **Retenida por el canal:** el manifiesto la nombra en `withheld` (FP-3); `SignedManifest`
  (`lists/SignedManifest.kt:14-17`) gana `withheld: Set<String>` (y rechaza un tipo a la vez en `lists` y en
  `withheld`) ⇒ `ActiveLists.withheld` ⇒ falta, como un tipo nombrado e ilegible.

**Ficheros:** `lists/{SignedManifest.kt,ListsStore.kt,ListsUpdater.kt}` (el puntero guarda `named` y `withheld`),
`filter/EngineConfig.kt` (`missing` sin la categoría en alcance; nuevo `noList(inputs): Set<FilterCategory>`, solo
`MALWARE`), `filter/FilterRunner.kt` (`FilterState.Active(missing, noList)`), `ui/home/HomeState.kt`
(`Shield.Protected` y `Shield.Partial` ganan `noList: Set<FilterCategory>`; `ModuleStatus.NoList`), `ui/home/ShieldTexts.kt`,
`res/values{,-es}/strings.xml` (`shield_detail_no_list`: ES **«Sin lista disponible: %1$s»**, EN **«No list
available: %1$s»**, decisión (k) del §69.4, no «en esta versión»); motor:
`core/crates/korin-core/src/check/{lists.rs,run.rs}` (`MissingWhy::AbsentByManifest`; `configJson` gana
`"absent_by_manifest": ["malware"]`, y cualquier otro valor deja ese tipo como `NotGiven`; el informe gana
`"notes": ["no_list:malware"]`), `docs/formats.md`; pruebas en
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/home/HomeStateTest.kt` (o la existente),
`…/lists/ListsStoreTest.kt` y `core/crates/korin-core/tests/check_run.rs`; enmienda 70:
`android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/filter/FilterEndToEndTest.kt` (Paso 3b).

- [ ] **Paso 1: Pruebas que fallan:** `category_without_a_list_is_not_shown_as_protecting` (mismo nombre; generación
  instalada cuyo manifiesto no nombra `malware`, filtro activo, listas al día: la tarjeta de `module_malware_sites` es
  `NoList`, nunca `Active`, y en Inicio está la línea **formateada desde los recursos**,
  `getString(R.string.shield_detail_no_list, getString(R.string.module_malware_sites))` (hoy «Sin lista disponible: Webs
  de malware»; enmienda 73, §94.1: la prueba no repite el literal); y `shield_detail_shows_phishing_scope` (§94.4: el
  detalle del escudo muestra `lists_phishing_scope`),
  `protected_with_absent_malware_always_carries_the_line` (con todo lo demás completo el escudo es `Protected` **y**
  lleva la línea; sin la línea la prueba falla), `kind_named_but_unreadable_is_a_fault_not_scope` (manifiesto que nombra
  `malware`, fichero rechazado por el motor ⇒ `Partial`, nunca `noList`; en el motor, ruta dada e ilegible ⇒
  `list_unreadable:malware`, nunca la nota), `withheld_kind_is_a_fault_not_scope` (`withheld = {malware}` ⇒ `Partial`,
  nunca `noList`), `phishing_is_never_in_scope` (manifiesto sin `phishing` ⇒ `Partial` como hoy),
  `no_lists_yet_still_says_preparing` (sin generación: `shield_detail_not_ready` como hoy),
  `old_pointer_without_named_reads_files_keys`, `signed_manifest_accepts_withheld` (enmienda 67, §72.1: un
  manifiesto con `withheld` se lee, nunca es `JsonException`); motor: `malware_absent_by_manifest_allows_no_match_with_note`
  (enlace sin señales, las demás listas cargadas ⇒ `no_match`, `complete`, `notes == ["no_list:malware"]`,
  `issues` vacío), `phishing_absent_by_manifest_is_still_unchecked` (`"absent_by_manifest": ["phishing"]` ⇒
  `list_missing:phishing`, nunca `no_match`).
- [ ] **Paso 2: Verlas fallar** (Kotlin local; `cargo test -p korin-core --test check_run`).
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 3b (enmienda 70; nota del coordinador):** la Tarea 0d-bis está **hecha** (6bc26e9, 4ecfcfe): la espera de
  `FilterEndToEndTest` ya espera exactamente los tipos que nombra el manifiesto instalado verificado
  (`state.missing == expectedMissing(installedKinds())`, con la guarda ⊆ `{MALWARE}` y su prueba de control). FP-7
  **no** la reescribe como trabajo propio; al cambiar `FilterState` **la mantiene correcta**: con
  `Active(missing, noList)`, un tipo que el manifiesto no nombra pasa de `missing` a `noList`, así que la espera pasa a
  ser `Active && missing.isEmpty() && noList == expected` (mismo cálculo, misma guarda, misma prueba de control; el
  comentario que nombra a FP-7 se actualiza). Defecto: la espera de la 0d-bis sin tocar (se agotaría el tiempo con
  `missing` vacío).
- [ ] **Paso 4: Verificar** las puertas Rust y Kotlin local (también `compileDebugAndroidTestKotlin` si hay Gradle en
  la CI); CI (Robolectric y `FilterEndToEndTest` en las cinco versiones).
- [ ] **Paso 5: Commit** `fix(app): a list the installed manifest does not name is said on screen, never protected`.

**Regla m2 (enmienda 71, §88.4):** la nota de retirada de FP-R (`MALWARE_WITHDRAWAL_NOTE`) dice «la app indica que no
tiene lista de dominios de malware», que solo es cierto cuando esta tarea está en la app. **Ninguna publicación lleva
esa frase desde una cabeza en la que `category_without_a_list_is_not_shown_as_protecting` no esté en verde**; es un
elemento de la puerta de la V1 (FP-6 Paso 5, (7)) y una comprobación del director antes de cualquier publicación
manual. El informe de esta tarea da la ejecución de CI en la que esa prueba pasa (Robolectric) con su cabeza.

---

### Task 15: Fuentes del comprobador

**Spec:** §6, §13.1; fichas `shadowwhisperer-urlshortener`, `-dynamic`, `-free`, `peterdavehello-shorteners`,
`publicsuffix-list`, `et-open-phishing` (Tarea 1). Skills: `desarrollo-movil-senior`; abogado para la condición (i) de
ET.

**Ficheros:** `data/sources.json`, `NOTICE` (si la Tarea 1 no lo dejó completo), `scripts/test_data_files.py`,
`scripts/test_cross_check_sources.py`.

**Interfaces:**
- Consumes: la §10 de `fuentes-de-datos.md` en el repositorio (Tarea 1 Paso 0; sin ella no se añade nada), tipos y formatos de
  T11–T12, `attribution_url` y licencias de T13, datos propios de T14; `cross`, `PROTECTED_SETS`,
  `APP_AND_SYSTEM_HOSTS` y `output_gate` (FP-4, antes aquí); campos y reglas de FP-1 a FP-3; el ensayo de FP-6.
- Produces: cinco entradas nuevas en `data/sources.json` (`publicsuffix-list` ya entró en FP-1): tres `domains` de
  ShadowWhisperer (`shorteners`, `hosting`, `hosting`), `peterdavehello-shorteners` (`shorteners`, `CC-BY-SA-4.0`) y
  `et-open-phishing` (`phishing`, `suricata-et`, `BSD-3-Clause`), cada una con `min_entries` y `max_skipped_ratio`
  medidos; las de `shorteners` con `growth_alarm` (grupo (c), FP-3) y **también las dos de `hosting`** (§81.2 (o),
  corrección 8: una lista de alojamientos que crece sin límite pone «Precaución» en sitios corrientes; `hosting` no
  pasa las reglas de compilación del grupo (c); valor del director en FP-6); `et-open-phishing` con `confidence`,
  `c02b_basis`, `fp_alarm` y `max_entry_age_days` que diga el director, y **solo después del informe del ensayo de
  FP-6** (§64.6: ninguna fuente nueva de peligro antes).

- [ ] **Paso 1: Prueba que falla:** `checker_sources_present_with_fichas` (cada id tiene su ficha y su `legal`),
  `every_hosting_source_has_growth_alarm` (§81.3.8), y que
  `shorteners`/`hosting`/`psl` no tienen fuentes de otro tipo; `cross_reports_never_block_brand_and_app_hosts` y
  `cross_reports_subdomain_of_protected_name` (`test_cross_check_sources.py`, de FP-4, siguen verdes);
  `no_out_of_v1_source_in_sources_json` (ahora de FP-R) sigue verde; las tres `adguard-*-firstparty` **entran** en
  `OUT_OF_V1_SOURCES` (enmienda 70, D2; sustituye al §64.3), y la prueba las cubre.
**Enmienda 73 (§93.4):** la lista de phishing de la V1 está centrada en Polonia; para una persona en España ahí está el
hueco real. Sin tocar el §64.6 (ninguna fuente nueva de peligro antes del ensayo de FP-6): **la medición de
`et-open-phishing` va la primera en esta tarea** (Paso 2, antes que las fuentes de acortadores y alojamientos). Y los
carriles S y L empiezan ya un **estudio que no bloquea nada** de fuentes de phishing con cobertura española, entre las
fichas que ya tiene `fuentes-de-datos.md` y cualquier otra con licencia que permita redistribuir: licencia,
condiciones, pruebas de falsos positivos por el método de FP-0 y cobertura medida **en privado** contra las direcciones
de avisos públicos (nunca en el repositorio, R-143). La tabla va al director, que decide en FP-6 (R-154).
**§95.5 (primera pasada aceptada; nada entra):** hoy ninguna fuente libre con cobertura española probada puede
redistribuirse; `et-open-phishing` se mide primero y el §64.6 sigue. **INCIBE:** el carril S cuenta **en privado**
cuántas direcciones traen sus avisos por mes y cuántas siguen vivas una semana después (solo totales, fuera del
repositorio). El titular **ha decidido pedir a INCIBE autorización escrita**: la petición la redacta el abogado, sale
del buzón del proyecto y no nombra a ninguna persona salvo que INCIBE lo exija (entonces vuelve al titular); una
autorización **solo cuenta si es escrita y cubre la redistribución en la lista pública firmada y en la app, y qué
pasa si se revoca**; con el silencio no entra nada. Pendiente; no bloquea nada. **§96.3: ninguna consulta más
ahora** (el centro vasco no publica indicadores y CIRCL no se centra en España); se vuelve a mirar solo si INCIBE la
niega o no contesta en 30 días. La capa española de la V1 son las señales del §93 y `lists_phishing_scope` dice el resto.
**Ensayo de admisión (§95.4):** al admitir una fuente (esta tarea y cualquier otra después), su informe de ensayo
lista **en local** los nombres de la regla 7 que volvería a listar (`measure`, FP-4), y se miran antes de activarla.
- [ ] **Paso 2: Ejecutar `korin build` en local** sobre las descargas reales (scratchpad) y anotar `entries`/`skipped`
  por fuente, **empezando por la medición de `et-open-phishing`**. Para ET: la lista de dominios con su `sid` va al abogado (condición (i)) y se mide el solapamiento con
  las otras fuentes de phishing; la fuente no se añade hasta su visto bueno. **Enmienda 69 (nota del implementador de
  la Tarea 1):** la licencia de ET trae una errata y `check_notice_covers.py` busca la redacción correcta de la
  BSD-3; al activar `et-open-phishing` esta tarea **adapta la comprobación** (una excepción nominativa para ese texto,
  con su prueba `et_licence_typo_is_accepted_only_for_et`) **sin alterar el texto de ET** en `NOTICE`. `cross_check_sources.py` sobre
  `et-open-phishing`: un cruce no vacío va al director antes de seguir. **Enmienda 65:** `et-open-phishing` es una
  fuente de peligro nueva: espera a FP-2 Paso 6 (Q1 «Sí») y a su medición
  `cross_check_sources.py --measure et-open-phishing` con CrUX y con Tranco como segunda referencia (§69.2, §70.4:
  no entra con una medición solo de CrUX), con cada coincidencia de nombre propio entre los 100 000 primeros
  revisada una a una; el informe va a la ficha (fecha y resultado) y su ruta a `c02b_basis.measured` (§66.3.4).
  **La línea del abogado sobre Tranco ya está dada (director §73.2, §77): sí, con cinco condiciones, y una sexta de
  la enmienda 70 (M-8)** (`fuentes-de-datos.md` §10.6). **Base jurídica:** la excepción de minería de textos y datos
  (art. 4 Directiva (UE) 2019/790; art. 67 RDL 24/2021), que cubre también el derecho *sui generis*:
  a) solo en local, en la máquina de quien mide; nunca en GitHub Actions, en el repositorio, en un artefacto ni en
     una publicación;
  b) no se publica ni se sube la lista Tranco ni ningún extracto o subconjunto: **lo que se escriba en el
     repositorio (la ficha, `c02b_basis.measured` o cualquier otro fichero) da solo totales y la conclusión, nunca
     un nombre que coincida con Tranco**; antes de cualquier *push*, revisar que ningún fichero de la medición
     lleve nombres de Tranco;
  c) copia temporal: se anota el identificador permanente de la lista Tranco usada y se borra el fichero al
     terminar la medición;
  d) solo como referencia adicional para decidir, nunca como regla del producto ni del canal: ninguna entrada sale
     ni entra en las listas publicadas por estar o no en Tranco; la compilación sigue usando solo CrUX;
  e) uso no comercial; si EgtKorin empieza a tener ingresos, se revisa esta condición antes de la siguiente
     medición;
  f) **antes de cada medición** se comprueba que `tranco-list.eu` no ha publicado una reserva de derechos para la
     minería legible por máquina (condiciones, *robots.txt* o metadatos); si la hay, Tranco **no se usa**, y
     `et-open-phishing`, que no entra con una medición solo de CrUX, espera.
- [ ] **Paso 3: Añadir** las entradas.
- [ ] **Paso 4: Verificar** scripts y, en CI, `lists-dry-run.yml` (Tarea 0e) con las fuentes de ese momento (la cuenta
  sale de `data/sources.json`, no de un número fijo; enmienda 70): verde, licencias por lista correctas y asset de fuente de `shorteners` (CC-BY-SA) y `psl` (MPL).
- [ ] **Paso 5: Commit** `feat(lists): shortener, hosting, public suffix and ET phishing sources`.

---

### Task 16: Fuentes de amenazas

**Spec:** §13.1; ficha `zscaler-iocs`; decisions-7 §64.2 C5, §80.2.1. Skills: `desarrollo-movil-senior`; abogado para la
primera salida de Zscaler. **Enmienda 70 (D1 «Fuera de la V1»):** `ublock-badware` **no entra** (`OUT_OF_V1_SOURCES`,
FP-R); se van con ella su revisión una a una (antiguo Paso 2b), sus marcas, su anexo y sus puertas (FP-2 Paso 6 y su
medición), y la salida de reserva del §72.3 deja de hacer falta. `malware` queda sin fuente en la V1.

**Ficheros:** `data/sources.json`, `scripts/test_data_files.py`.

**Interfaces (Produces):** `zscaler-iocs` (`hashes`, `hashes-text`, archivo `zip` con `members` limitados a los
ficheros de campaña que fija la ficha). **No entran:** `ublock-badware` (fuera de la V1), `netapi-compromised` (fuera
definitivamente), `scamsniffer-domains` (fuera de la V1) y `echap-stalkerware-websites` (la añade el Plan (ii));
`lists.yml` (paso Echap) no se toca aquí (lo reescribe FP-R). **C5 (§64.2):** una fuente cuya descarga no puede hacer
la CI **no entra** (sin espejo ni copia manual).

- [ ] **Paso 1: Puerta.** La §10 de `fuentes-de-datos.md` está en el repositorio; el informe del ensayo de FP-6 está con el
  director; **descarga real de Zscaler (el `zip`) desde la CI** en `lists-dry-run.yml` (Tarea 0e; también nota del
  implementador de la Tarea 1, enmienda 69); si falla, Zscaler no se añade y va al director.
- [ ] **Paso 2: Prueba que falla:** `threat_sources_present_with_fichas` (solo `zscaler-iocs`);
  `no_out_of_v1_source_in_sources_json` sigue verde (con `ublock-badware`).
- [ ] **Paso 3: Medir** (`korin build` local): `entries`/`skipped`. Zscaler: el abogado lee la lista de hashes
  extraída con el fichero de origen de cada uno.
- [ ] **Paso 4: Añadir** la entrada; verificar scripts y `lists-dry-run.yml` en CI (Tarea 0e).
- [ ] **Paso 5: Commit** `feat(lists): Zscaler hashes source`.

---

### Task 17: Fuentes de anuncios y rastreo

**Spec:** §13.1; fichas `easylist`, `easyprivacy`, las **cinco** `adguard-*` de servidores (enmienda 70, D2), `notrack-trackers`,
`jcoscia-evasive-ads`, `perflyst-smarttv`; conclusiones del dictamen de C0.2 en la §10 de `fuentes-de-datos.md` (§5.3, §6 C0.2.c); decisions-7 §64.2 C5,
§64.3, §64.4 (grupo (c)). Skills: `desarrollo-movil-senior`.

**Ficheros:** `data/sources.json`, `data/never-block.txt` (solo si la medición lo exige), `scripts/test_data_files.py`;
consume `scripts/cross_check_sources.py` (FP-4) y el grupo (c) de FP-1 y FP-3.

**Interfaces (Produces):** EasyList (`ads`) y EasyPrivacy (`trackers`) con `adblock` (descarta toda regla con `$`,
ruta o `@@`), **cinco** secciones AdGuard de servidores del §3.20 del dictamen del 11-12 (`adguard-base-adservers`,
`adguard-mobile-adservers`, `adguard-spanish-adservers` en `ads`; `adguard-tracking-servers`,
`adguard-mobile-tracking` en `trackers`; nunca en `phishing`, `malware` ni «Precaución»; las tres `*_firstparty`
**fuera de la V1**, enmienda 70, D2; las cinco con `growth_alarm` del grupo `adguard`: el tope que da el director en
FP-6, medido para cinco (unas 4 240 reglas puras el 2026-12-11), y +50 %; las líneas `!#include` no se expanden;
`adguard-cname-trackers` sigue aparte), `notrack-trackers` (`trackers`, `domains`: el comentario `#Empresa` se descarta
por la regla existente), `jcoscia-evasive-ads` (`ads`), `perflyst-smarttv` (`trackers`); cada una con su
`growth_alarm` (grupo (c), FP-3). «Permitir este dominio» sigue visible en el aviso de bloqueo de `ads` y `trackers`
(se cita la prueba del 5b que lo fija; si no hay, `allow_action_visible_on_ads_and_trackers_block`). **C5 (§64.2):**
jcoscia (Codeberg) entra solo si la CI la descarga; sin espejo ni copia manual.

- [ ] **Paso 1: Puerta.** La §10 de `fuentes-de-datos.md` está en el repositorio; FP-1 y FP-3 hechos; **descarga real de jcoscia desde Codeberg en la CI** (también nota del
  implementador de la Tarea 1, enmienda 69)
  (`lists-dry-run.yml`, Tarea 0e); si falla, jcoscia no se añade y va al director.
- [ ] **Paso 2: Prueba que falla:** `ads_tracker_sources_present_with_fichas`;
  `adguard_five_server_sections_only` (enmienda 70: las cinco, todas solo en `ads`/`trackers` y en el grupo
  `adguard`; ninguna `*_firstparty`).
- [ ] **Paso 3: Medir y cruzar (§63.5.4; `cross_check_sources.py` de FP-4):** `entries`/`skipped` por fuente y
  `scripts/cross_check_sources.py` de las entradas **nuevas** de `ads` y `trackers` contra nunca bloquear, los dominios
  oficiales de `data/marcas.json` y `APP_AND_SYSTEM_HOSTS`; **un cruce no vacío va al director** antes de seguir (no se
  resuelve en sitio). Revisar que SmartTV no bloquea actualizaciones de firmware (lo que lo haga va a
  `never-block.txt` con las reglas de FP-4: el host más estrecho, justificado en el fichero, y uno registrable va al
  director). Anotar las entradas totales de `ads` y `trackers`
  ampliados: son la entrada de la medición del filtro de la Tarea 24.
- [ ] **Paso 4: Añadir** las entradas; `lists-dry-run.yml` en CI (Tarea 0e), verde, con `ads` y `trackers` en GPL-3.0-only y
  su asset de fuente.
- [ ] **Paso 5: Commit** `feat(lists): EasyList, EasyPrivacy, five AdGuard server sections, NoTrack, jcoscia and SmartTV`.

---

### Task 18: Vigilante de licencias de las fuentes

**Spec:** §13.2 **con la decisión del titular O2 (2026-12-20), que la sustituye en un caso**; dictamen del director
§63.3, §64.1 (días fijos); pendiente 5C-01; riesgos R-20 y R-131. Skills: `desarrollo-movil-senior` (CI); el abogado
aprueba las huellas iniciales.

**Ficheros:** crear `scripts/licence_watch.py`, `scripts/test_licence_watch.py`, `docs/legal/huellas-de-licencias.json`,
`.github/workflows/licence-watch.yml`; `.github/workflows/lists.yml` (paso de puerta), `scripts/fetch_sources.py`,
`scripts/publish_lists.py` (asset `licence-check.json`, notas de la versión), `scripts/test_publish_lists.py`,
`docs/legal/fuentes-de-datos.md` (sección del vigilante, con los 14 días), `README.md` (cómo recibir los avisos). El
`--hold` y el suelo por tipo de `korin build` los construye FP-3 (antes estaban aquí); esta tarea les pasa los motivos
`licence`, `gone` y `unverified`.

**Interfaces (Produces):**
```python
HOLD_AFTER_DAYS = 14                                              # fixed by the director (§64.1); no lawyer round
def fingerprint(doc: bytes, extract: str | dict) -> str          # "whole" or {"start": "...", "end": "..."}
def last_verified(check_json: bytes | None, today: date) -> dict[str, date | None]  # None = never verified
def check(sources, prints, fetch, today, last_verified) -> Report  # changed, missing, unreachable, held (each with id and why)
```
Consumes (FP-3): `korin build --hold <id>:<reason>`, el suelo por tipo y `kind_withheld`, sin cambios.
`huellas-de-licencias.json`: `{"version":1,"sources":{"<id>":[{"url":…,"extract":"whole"|{"start":…,"end":…},
"sha256":…,"approved":"AAAA-MM-DD","by":"<dictamen>"}]}}`; toda fuente de `data/sources.json` tiene al menos una huella
(prueba). Semanal (`schedule` y `workflow_dispatch`): una huella cambiada o un documento desaparecido (404/410) ⇒ job
rojo y una incidencia abierta o actualizada (`gh`, `issues: write` solo en ese job, acciones fijadas por SHA). En
`lists.yml`, cada día, antes de compilar: una fuente cambiada o desaparecida se **retiene** (`--hold`) y su incidencia
queda abierta hasta que el abogado aprueba la huella nueva en un commit.
**Fallo de red (O2, §63.3):** un fallo de red tras tres intentos no cuenta como cambio y solo avisa mientras la última
comprobación buena de esa fuente tenga **≤ `HOLD_AFTER_DAYS`** días; pasado ese plazo la fuente **se retiene hasta que
se revise** (incidencia abierta; la retención acaba con una comprobación buena o con el visto del abogado en un
commit). **Esto sustituye, para este caso, «avisa sin detener nada» de la spec §13.2 (decisión del titular O2,
2026-12-20); el motivo es legal (una comprobación de licencia no es un resultado de seguridad).** La última comprobación
buena sale del `licence-check.json` de la release anterior; ese fichero **ausente, ilegible, con JSON que no valida o
con una fecha posterior a hoy** ⇒ cada fuente cuenta como **nunca comprobada** (sin días de gracia).
**Suelo por tipo (§63.3.1):** ninguna retención publica un tipo vacío o mermado: con `--hold`, el `min_entries` de la
fuente retenida sigue en el suelo de su tipo; por debajo del suelo, o con todas sus fuentes retenidas, el tipo **no
se publica** (falta en el manifiesto nuevo; la app dice que falta esa lista, nunca «Sin coincidencias»).
**Avisos (§63.3.2):** las notas de la versión y la incidencia nombran **cada** fuente retenida (id, motivo: cambiada,
desaparecida o sin comprobar desde `AAAA-MM-DD`/nunca) y cada tipo no publicado.
**CrUX (§65.2, enmienda 65):** la huella de su licencia (línea de la página de metodología de Google) es la única
que **no retiene**: sin poder comprobarla durante 14 días, la compilación **falla** (la regla 5 nunca se desactiva;
segundo dictamen §2.4.7, en la §10); prueba `crux_licence_unverifiable_fails_closed` (de FP-2 Paso 6, que la entrada añade).
**Días (§64.1):** `HOLD_AFTER_DAYS = 14`, fijo: es el número de la pregunta que contestó el titular y el que usa el
dictamen (§2.6, §5.2.6); se escribe en la sección del vigilante de `fuentes-de-datos.md`.

- [ ] **Paso 1: Pruebas que fallan** con un servidor local (`127.0.0.1`, como `test_fetch_sources.py`); las del suelo
  (`every_source_of_a_kind_held_leaves_the_kind_out`, `held_source_keeps_its_min_entries_in_the_kind_floor`,
  `kind_at_floor_with_a_hold_is_published`) ya están en FP-3 y siguen verdes; Python `hold_after_days_is_14`,
  `changed_licence_turns_red_and_holds_source` (la
  autoprueba de R-20), `gone_document_is_a_change`, `network_failure_within_days_is_a_warning`,
  `network_failure_after_days_holds_until_reviewed`, `missing_licence_check_counts_as_never_verified`,
  `unreadable_licence_check_counts_as_never_verified`, `future_dated_licence_check_counts_as_never_verified`,
  `release_notes_name_each_held_source_and_withheld_kind`, `issue_names_each_held_source`,
  `section_extract_ignores_rest_of_readme`, `every_source_has_a_fingerprint`, `licence_hold_reaches_korin_build`; Kotlin (si
  ninguna prueba del 5b lo fija ya, citarla por nombre si existe) `manifest_without_a_kind_leaves_it_missing_not_empty`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; huellas iniciales de las fuentes existentes y nuevas, aprobadas por el abogado.
- [ ] **Paso 4: Verificar** las puertas Rust, scripts; una ejecución manual del flujo semanal en CI.
- [ ] **Paso 5: Commit** `ci: weekly licence watch with fail-closed holds and a per-kind floor on the lists build`.

---

### Task 19: Textos del comprobador y lectura del abogado (puerta)

**Spec:** §2.4, §2.5, §4, §7 (textos), §11 bis.3 (Peligro, rectificación, «Tú permitiste…»), §11 bis.6 (consejos de
foto), §13.4 (botón y «no se ha podido limpiar»); textos neutros de cada ficha. Skills:
`abogado-digital:despacho-digital` (el abogado redacta y aprueba), `desarrollo-movil-senior`.

**Ficheros:** `android/app/src/main/res/values/strings.xml`, `android/app/src/main/res/values-es/strings.xml`, crear
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/check/CheckStringsTest.kt`, crear
`docs/legal/dictamenes/2026-12-xx-textos-del-comprobador.md` (fecha del día).

**Interfaces (Produces):** claves `check_*`: un texto por nivel, por cada `SignalCode` (`check_signal_<code>`), por cada
`IssueCode` (`check_issue_<code>`), por cada `QrKind` y por cada lectura del QR de la Tarea 21; `check_signal_unknown_danger`
y `check_signal_unknown_caution` (genéricos); `check_honest_limit`; `check_rectify` (cauce de rectificación adaptado a
dominios); `check_allowed_by_user`; `check_copy_clean_link`; `check_not_cleaned`; `check_lists_missing`;
`check_lists_old`; `check_qr_photo_tips`; `check_too_long`; `check_share_label` (etiqueta neutra del único destino de
«Compartir», que ya no es solo «Analizar archivo»); `check_process_text_label` («Comprobar con EgtKorin»).
Añadidos por el §63: `check_level_caution_incomplete` (encabezado de una «Precaución» de comprobación incompleta: lleva
literalmente «No se pudo comprobar del todo», §63.2); `check_signal_user_content_host` («en este sitio cualquiera puede
publicar páginas», o la redacción del abogado con ese sentido, §63.5.1); `check_qr_busy` (lectura del QR que esperó
demasiado detrás de un análisis de archivos: «No se pudo leer el QR ahora; inténtalo en un momento», Tarea 21).
Añadido por el §64.6: el abogado relee `fp_report_where` (FP-5a) y su lugar junto a `check_rectify`. Añadido por la
enmienda 65: también `shield_detail_no_list` (FP-7) y su lugar en el escudo y la tarjeta. **Añadido por la enmienda 66**
(§69.1, §69.2, §70.3.5): el abogado lee `shield_detail_no_list` («Sin lista disponible: %1$s») también como línea
bajo **todo** resultado del comprobador; el §4.7 nuevo de `fuentes-de-datos.md` (Tarea 1 Paso 4); y
`scripts/testdata/fp0_regression.tsv` (FP-4). Hasta su lectura, la **subida** de esos textos espera (§70.1);
`fp_report_where` (§5.1) y los nueve textos del canal ya son suyos y no se releen. **Añadido por la enmienda 70
(§80.2.10, M-14):** el texto de un enlace bajo un servicio de DNS dinámico es el neutro del abogado, «el enlace usa un
subdominio de un servicio de DNS dinámico, donde cualquiera puede crear nombres» (el de Free ya es neutro); con él,
`hosting` queda en el grupo c del §10.5 de `fuentes-de-datos.md` (clasificación legal; se anota en este commit;
decisión (o) de las Notas). Esta lectura cubre también la definición de reclamación formal y la respuesta fija (FP-5d),
la forma neutra `retirada:<AAAA-MM-DD>-<n>` de toda línea de la regla 7 (§94.5) (FP-5c, §81.3.3),
los textos de la revisión mensual (el del vigilante, FP-5b; el manual, FP-5d), el §4.8 nuevo y la cita de ley de M-17
(Tarea 1b), y las dos formas de las frases de la Tarea 23b.
**Añadido por la enmienda 71 (§87.5):** los textos de la cámara, que el abogado lee: `check_qr_scan` («Escanear
QR»), `check_qr_scan_prompt` (la línea de la pantalla de captura: dónde poner el código),
`check_camera_rationale` (solo cuando Android pide explicar antes de volver a preguntar), las **dos frases de caída**
`check_qr_no_camera_permission` y `check_qr_camera_failed` (la idea: sin permiso de cámara, o si la cámara no se
abre, que el usuario elija una imagen con el código; la redacción es del abogado), `check_qr_not_read` (cancelado, sin cámara o demasiado grande: «no se ha leído», nunca un nivel) y **una
frase de privacidad**, `check_camera_privacy` (lo que ve la cámara se usa en memoria para leer el código; no se
guarda ni se envía), que va también, tal cual, a «Privacidad» de `README.md` (Tarea 21b Paso 3b). Para el Plan 6
queda una fila: las declaraciones de datos de la tienda (Tarea 25 Paso 4).
**Enmienda 72 (§92.4):** estos textos de la cámara los lee antes el carril L, desde los borradores del plan, y la
Tarea 21b los commitea byte a byte tal como L los dio; aquí la Tarea 19 **confirma su identidad** (cada cadena de
`strings.xml` igual byte a byte a la leída) en vez de leerlos otra vez; una cadena cambiada después de la lectura
vuelve a estar sin leer.
**Enmienda 73 (§93.3, §94):** (a) las tres señales del mensaje, en el estilo de `check_signal_brand_in_domain` («una
marca conocida», «que conoce EgtKorin», «esto no indica que la marca tenga relación»): `check_signal_brand_named_elsewhere`
y `check_signal_brand_in_path`; y, para `asks_action`, **una sola** frase, `check_signal_asks_action`, la que leyó el
abogado (§96.1.7: dice qué pide el mensaje y qué hacer en su lugar, y no nombra a nadie; el `part` de la clase queda
en el motor para las pruebas y no se muestra; cuatro frases serían textos nuevos); `every_code_has_a_text` las cubre.
Las lee antes el carril L; aquí se confirma la identidad, como con la cámara. **§96.3:** `check_signal_brand_in_path`
está **aceptada** (§12 del carril L) y se copia byte a byte. (b) **§94.2:** un solo
código `hosting`, con el texto conjunto del carril L (alojamiento gratuito o DNS dinámico; cierto para las dos fichas
y neutro); el motor no se parte. (c) **§94.3:** «Peligro» dice fuente y fecha (`fuentes-de-datos.md` §4.1):
`check_list_sources` («Fuentes de la lista: %1$s · listas del %2$s») y `check_list_sources_date_only` («Listas del
%1$s»), con las fuentes del lector de la Tarea 23b; sin fuentes legibles, la forma solo con fecha; nunca una fuente
inventada. (d) **§94.4:** `lists_phishing_scope` (la lista de phishing de hoy viene de una fuente centrada en Polonia),
bajo el límite honesto y en el detalle del escudo; como solo es cierta mientras las fuentes sean las que son, **una
prueba fija el conjunto de ids de fuentes de phishing junto al texto**: un comentario
`<!-- phishing_sources: cert-polska -->` justo antes de `lists_phishing_scope` en `values-es/strings.xml` y en
`values/strings.xml`, y `phishing_scope_text_pins_phishing_sources` en `scripts/test_data_files.py` (los ids con
`kind` `phishing` de `data/sources.json` iguales al conjunto del comentario); un cambio de fuentes es rojo hasta que el
abogado relee el texto y el comentario cambia.
**Añadido por el §89.3:** `check_issue_wifi_password_holds_address` (la idea: «este código lleva una contraseña de wifi
que parece contener una dirección; EgtKorin no la muestra y no la ha comprobado»), que entra en `every_code_has_a_text`.
**Textos por tipo (§63.1 nota 3):** un texto de `check_signal_list_phishing`/`check_signal_list_malware` cierto para
todas las fuentes de su tipo; el abogado comprueba en su dictamen, fuente por fuente, que el texto del tipo **y los
textos existentes del filtro** (`danger_title_phishing`, `danger_title_malware`, `danger_summary`,
`allow_danger_text_phishing`, `allow_danger_text_malware`, `shield_detail_protected`, registro de bloqueos) cumplen su
condición de redacción; una fuente que no la cumple sale de ese tipo (vuelve a la Tarea 16/17 y se quita).
**«Copiar enlace limpio» junto a «Precaución» (§63.1 nota 7):** el abogado dictamina si la palabra «limpio» puede ir
junto a un enlace «Precaución» completo; el resultado queda en `CheckTexts.COPY_CLEAN_ON_CAUTION` (Tarea 22) con la
cita del dictamen; **en la duda, `false`** (solo en «Sin coincidencias»).

- [ ] **Paso 1: Prueba que falla:** `CheckStringsTest`: `check_strings_never_accuse_or_reassure` (expresión de las
  Restricciones globales; solo `check_copy_clean_link` exenta), `every_code_has_a_text` (contra las listas de códigos
  del motor, copiadas en la prueba desde `docs/formats.md`), `every_check_string_in_both_languages`,
  `honest_limit_present`, `caution_incomplete_heading_says_not_fully_checked` (el valor en español contiene «No se pudo
  comprobar del todo»), `user_content_host_text_present`; enmienda 71: `camera_texts_present_in_both_languages` (las
  siete claves de la cámara) y `camera_fallback_texts_offer_an_image` (las dos frases de caída nombran elegir una
  imagen); enmienda 73: `message_signal_texts_name_no_brand` (ninguna de las tres frases de las señales del mensaje
  contiene un `token` ni un nombre de `marcas.json`), `list_sources_texts_present` y `phishing_scope_text_present`, y
  en `scripts/test_data_files.py`, `phishing_scope_text_pins_phishing_sources`.
- [ ] **Paso 2: Verla fallar.**
- [ ] **Paso 3: El abogado redacta** y deja su dictamen; los textos se escriben tal cual.
- [ ] **Paso 4: Verificar** JUnit local y en CI.
- [ ] **Paso 5: Commit** `feat(android): link checker texts reviewed by counsel`.

---

### Task 20: `LinkChecker` — la comprobación en Kotlin

**Spec:** §5 (sin persistencia), §7 (Kotlin), §11 bis.3 (funciona aunque el antiphishing esté apagado). Skills:
`desarrollo-movil-senior`, `seguridad-criptografia-movil`.

**Ficheros:** crear `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/check/{LinkChecker.kt,CheckReport.kt}`,
`AppGraph.kt`; test `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/check/{LinkCheckerTest.kt,
CheckReportTest.kt}`.

**Interfaces:**
- Consumes: `nativeCheck*` (T10), `ActiveLists`/`CAUTION_KINDS` (T11), activos (T14), `ListsAge` (existente),
  `AllowedDomainDao` y `data/never-block.txt` (existentes, como `EngineConfig`).
- Produces:
```kotlin
enum class CheckLevel { DANGER, CAUTION, NO_MATCH, UNCHECKED, NOTHING_FOUND }
enum class Severity { DANGER, CAUTION }
data class CheckSignal(val code: String, val severity: Severity, val part: String)
data class CheckedLink(val text: String, val level: CheckLevel, val hostAscii: String?, val hostUnicode: String?,
    val registrable: String?, val signals: List<CheckSignal>, val issues: List<String>, val allowedByUser: Boolean,
    val cleanUrl: String?, val cleanRemoved: List<String>, val cleanStatus: String)
data class QrInfo(val kind: String, val fields: Map<String, List<String>>)   // enmienda 71: values in order (T10)
data class CheckOutcome(val level: CheckLevel, val complete: Boolean, val issues: List<String>, val more: Int,
    val links: List<CheckedLink>, val qr: QrInfo?, val notes: List<String>)   // notes: enmienda 66, «no_list:malware»
sealed interface CheckResult {
    data class Done(val outcome: CheckOutcome) : CheckResult
    data class Refused(val why: Refusal) : CheckResult
}
enum class Refusal { TOO_LONG, ENGINE_UNAVAILABLE, TIMED_OUT, FAILED }
class LinkChecker(/* native, lists store, allowlist source, assets, clock, dispatcher */) {
    suspend fun checkText(text: String): CheckResult
    suspend fun checkQr(payload: String): CheckResult
}
object CheckReportParser { fun parse(json: String, age: ListsAgeState): CheckOutcome }
enum class CheckHeading { DANGER, CAUTION, CAUTION_INCOMPLETE, NO_MATCH, UNCHECKED, NOTHING_FOUND }
fun CheckOutcome.heading(): CheckHeading                     // the result's heading
fun CheckOutcome.headingOf(link: CheckedLink): CheckHeading  // each link's heading
fun CheckOutcome.isCompleteFor(link: CheckedLink): Boolean   // outcome.issues and link.issues both empty
```
Cada llamada abre un contexto con las listas, la lista de permitidos y los activos **de ese momento**, comprueba y lo
cierra en `finally` (nada se reutiliza entre comprobaciones). En `Dispatchers.Default`, con espera de 3 000 + 2 000 ms.
`CheckReportParser`, que nunca confía en el informe: nivel desconocido, gravedad desconocida, JSON que no se lee ⇒
`UNCHECKED`; un `code` de señal desconocido con gravedad conocida se conserva (texto genérico de su gravedad); un
problema desconocido cuenta como problema; edad de listas distinta de `CURRENT` ⇒ problema `lists_old` y `NO_MATCH`
pasa a `UNCHECKED` (los niveles `DANGER`/`CAUTION` se mantienen). El texto nunca va a un log.
**Sin lista por el manifiesto (enmienda 66, §70.3):** `LinkChecker` pone `"absent_by_manifest": ["malware"]` en
`configJson` solo cuando `ActiveLists` existe, `"malware" !in named` y `"malware" !in withheld` (FP-7); si no, la ruta o
`null` como hoy. `CheckReportParser` lee `notes`; una nota desconocida cuenta como problema (nunca baja el nivel).
**Encabezado (§63.2):** `CAUTION` con `complete == false` ⇒ `CAUTION_INCOMPLETE` en `heading()`; un enlace `CAUTION`
con `!isCompleteFor(link)` ⇒ `CAUTION_INCOMPLETE` en `headingOf(link)`; `DANGER` sigue `DANGER` aunque falte algo; la
pantalla (Tarea 22) pinta solo `CheckHeading`, nunca `CheckLevel` directamente.

- [ ] **Paso 1: Pruebas que fallan:** `snapshot_without_caution_kinds_is_never_no_match` (Punto de revisión 3),
  `stale_lists_turn_no_match_into_unchecked`, `clock_skewed_lists_are_not_current`, `unknown_level_is_unchecked`,
  `unknown_severity_is_unchecked`, `unknown_signal_keeps_level`, `malformed_json_is_unchecked`,
  `context_is_closed_even_when_check_throws`, `lists_changed_between_checks_are_used` (segunda comprobación con otra
  generación ve la lista nueva), `works_with_antiphishing_switched_off`, `check_never_logs_input` (Robolectric
  `ShadowLog`: ninguna entrada contiene la marca del texto), `over_65536_bytes_is_refused_before_native`,
  `every_engine_code_has_a_kotlin_mapping` (R-04: la tabla de códigos de `docs/formats.md`, copiada en la prueba,
  frente a `CheckReportParser`); **§63.2**, todas con un acortador (señal de «Precaución») presente:
  `caution_with_each_missing_slot_is_caution_incomplete` (cada `ListSlot` ausente), `caution_with_old_lists_is_caution_incomplete`
  (cada `ListsAgeState` distinta de `CURRENT`), `caution_at_deadline_is_caution_incomplete` (`time_limit`),
  `caution_over_item_limit_is_caution_incomplete` (`too_many_items`), `caution_link_with_own_issue_is_incomplete_per_link`,
  `danger_from_incomplete_check_stays_danger`, `complete_caution_is_plain_caution`; enmienda 66:
  `absent_malware_is_sent_as_absent_only_when_not_named_nor_withheld`, `unknown_note_counts_as_issue`; enmienda 71:
  `repeated_qr_fields_keep_every_value` (`"fields":{"tel":["1","2"]}` ⇒ `QrInfo.fields["tel"] == listOf("1", "2")`;
  un valor de `fields` que no es una lista de cadenas ⇒ `UNCHECKED`, como todo JSON que no se lee),
  `wifi_password_address_issue_is_never_no_match` (§89.3: un informe con ese problema ⇒ `complete == false`, encabezado
  `UNCHECKED` o `CAUTION_INCOMPLETE`, nunca `NO_MATCH`; el código está en `every_engine_code_has_a_kotlin_mapping`);
  enmienda 73: `message_signal_codes_parse_as_caution` (`brand_named_elsewhere`, `brand_in_path` y `asks_action` con
  gravedad `caution` ⇒ `CheckSignal` con su `part`; están en `every_engine_code_has_a_kotlin_mapping`),
  `sms_golden_report_parses_to_caution` (el informe JSON del motor para la prueba de oro de la Tarea 10b, copiado en la
  prueba, ⇒ `CAUTION`, nunca `NO_MATCH`).
- [ ] **Paso 2: Verlas fallar** (JUnit local con un doble de `KorinNativeApi`).
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** Kotlin local; CI.
- [ ] **Paso 5: Commit** `feat(android): per-check native context with fail-closed report parsing`.

---

### Task 21: Lectura del QR en el proceso aislado (ZXing)

**Spec:** §5 (imagen, ZXing, límites, excepciones), §8 (ZXing), §11 bis.6; decisions-7 §64.2 (C1–C4); R-134. Skills:
`desarrollo-movil-senior`, `seguridad-criptografia-movil`.

**Ficheros:** `android/gradle/libs.versions.toml`, `android/app/build.gradle.kts` (ZXing `core` **3.5.4**, C4),
`android/app/src/main/aidl/io/github/egt17baa/egtkorin/analyzer/IFileAnalyzer.aidl`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/analyzer/{FileAnalyzerService.kt,AnalyzerProcess.kt,
AnalyzerClient.kt}`, crear `…/analyzer/QrImageDecoder.kt`, `…/check/QrReader.kt`; `LICENSES/third-party-android.txt`
(regenerado); tests `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/analyzer/QrImageDecoderTest.kt` (Robolectric,
imágenes fabricadas con ZXing `QRCodeWriter`, `@GraphicsMode(NATIVE)`), `…/check/QrReaderTest.kt`,
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/analyzer/AnalyzerClientTest.kt`,
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/core/KorinNativeHostTest.kt` (usa `ANALYZER_REPLY_VERSION`).

**Interfaces:**
- Consumes: `AnalyzerClient` y su vigilante (5b), `ProviderGate` (5b).
- Produces:
```aidl
byte[] decodeQr(in ParcelFileDescriptor fd, long budgetMs);   // ANALYZER_PROTOCOL 2
```
```kotlin
sealed interface QrRead {
    data class Text(val payload: String) : QrRead
    data object NoCode : QrRead
    data class Several(val count: Int) : QrRead
    data object Unreadable : QrRead
    data object TooLarge : QrRead
    data object TimedOut : QrRead
    data object Unavailable : QrRead
    data object Busy : QrRead          // waited QR_QUEUE_WAIT_MS behind a file analysis (§63.4)
}
const val QR_QUEUE_WAIT_MS = 5_000L     // AnalyzerClient: how long a QR read waits for the call lock
const val ANALYZER_REPLY_VERSION = 1    // = korin_core::scan::reply::PROTOCOL_VERSION (reply.rs:29); unchanged
class QrReader(/* analyzer client, content resolver, provider gate */) { suspend fun read(uri: Uri): QrRead }
object QrReplyParser { fun parse(reply: ByteArray): QrRead }
```
En `:analyzer`: lee el descriptor (solo lectura, abierto por la app) hasta 32 MiB a un `ByteBuffer`;
`ImageDecoder.decodeBitmap` con `ALLOCATOR_SOFTWARE`, `MEMORY_POLICY_LOW_RAM`, `setTargetSize` calculado en
`OnHeaderDecodedListener` para que el lado mayor sea ≤ 2 048 y `setOnPartialImageListener { false }`; luego
`QRCodeMultiReader` con `TRY_HARDER`, solo `QR_CODE`, en **dos pasadas dentro del mismo plazo de 10 000 ms (C3)**:
`BinaryBitmap(HybridBinarizer(source))` y después `BinaryBitmap(HybridBinarizer(source.invert()))`
(`ALSO_INVERTED` no se usa: `QRCodeMultiReader` lo ignora, auditoría de la Tarea 0 §2). `Several` cuenta los textos
**distintos** de las **dos** pasadas (el mismo texto en las dos cuenta una vez); si el plazo se acaba antes de terminar
la segunda pasada, la respuesta es `5` (plazo), nunca el texto de la primera sola. Respuesta: byte 0 = estado (`0` texto, `1`
ninguno, `2` varios + byte 1 = número, `3` ilegible, `4` demasiado grande, `5` plazo), y solo con `0`, el texto UTF-8
≤ 4 096 bytes. Toda excepción y `OutOfMemoryError` ⇒ `3`. En la app la respuesta no es fiable: `QrReplyParser` ⇒
`Unreadable` ante un estado desconocido, una longitud fuera de rango o UTF-8 inválido. Si el analizador no está
disponible ⇒ `Unavailable`; **nunca** se decodifica en el proceso de la app. Una imagen con varios QR distintos no
se adivina: `Several`.
**Llamadas en serie (§63.4):** `AnalyzerClient` hace **una llamada cada vez** (`Mutex`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/analyzer/AnalyzerClient.kt:48`, campo `mutex` en `:78`). Por
tanto un QR espera detrás de un análisis de archivo en curso (hasta 60 000 + 15 000 ms el de un archivo,
`FileScanEngine.ANALYZE_BUDGET_MS`; hasta 90 000 + 15 000 ms el de una app, `AppBudget.TIME_MS`), y un QR retrasa los
análisis de archivos hasta **10 000 + `ANALYZER_MARGIN_MS` (15 000) = 25 000 ms**. Para que la pantalla no espere eso,
`AnalyzerClient.decodeQr(fd, budgetMs, queueWaitMs = QR_QUEUE_WAIT_MS)` intenta tomar el `Mutex` como mucho
`QR_QUEUE_WAIT_MS`; si no lo consigue devuelve sin enlazar y `QrReader` da `Busy` (texto `check_qr_busy`, «no se pudo
leer»). **Cota de una lectura del QR desde el toque:** ≤ 5 000 (cola) + 10 000 (`CONNECT_TIMEOUT_MS`) + 10 000 (plazo)
+ 15 000 (margen) = **40 000 ms**; detrás de un análisis largo, `Busy` en ≤ **5 000 ms** (+ 1 000 ms de holgura en la
prueba). `Busy` no cuenta para la racha de `Unavailable` (`UNAVAILABLE_STREAK`) que pausa el analizador para los
archivos.
**C1 (§64.2, R-134, Importante; alguien de fuera puede provocarlo):** `count()` (`AnalyzerClient.kt:290-297`) suma
todo `Unavailable`, también una excepción del servicio, y tres seguidos paran todo análisis de archivos 10 minutos
(`UNAVAILABLE_PAUSE_MS`). **Ningún resultado de una lectura de QR cambia `unavailableStreak` ni `pausedUntil`, en
ningún sentido** (ni lo sube un fallo ni lo baja un éxito): el camino de `decodeQr` no llama a `count()`. Durante una
pausa, una lectura de QR devuelve `Unavailable` («no se pudo leer») **al momento**, sin enlazar, y no la alarga.
**C2 (§64.2):** un `Reply` mantiene el enlace (`:175-179`) y el único `releaseIfIdle()` de `src/main` está en
`FileScanEngine.kt:499`; `AnalyzerClient.decodeQr` llama a `releaseIfIdle()` al acabar la lectura (en `finally`,
después de soltar el `Mutex`, con cualquier resultado), para que `:analyzer` no quede vivo (batería, R-119/R-120).
**C4 (§64.2):** ZXing **3.5.4** (2025-11-11) por defecto, fijada por hash. 3.6.0 solo si los commits
`zxing-3.5.4..zxing-3.6.0` bajo `core/` arreglan un fallo del decodificador (caída, cuelgue, memoria): ese caso va al
director con el commit. Sobre la versión elegida se comprueba de nuevo: Apache-2.0, ninguna dependencia transitiva,
`QRCodeMultiReader` y `LuminanceSource.invert()` pública; se anota en el informe.
**Protocolo y versión (§63.4, R-99, R-100):** `ANALYZER_PROTOCOL` (`AnalyzerProcess.kt:11`, la versión de la interfaz
Binder que comprueba `protocolVersion()`) pasa de 1 a **2**; `ANALYZER_VERSION` del motor
(`core/crates/korin-core/src/scan/reply.rs:62`, hoy **4**) **no cambia**, así que ningún archivo guardado se vuelve a
leer. Hoy el `"v"` de las respuestas (`PROTOCOL_VERSION = 1`, `reply.rs:29`, comprobado en `reply.rs:822`) coincide
por casualidad con `ANALYZER_PROTOCOL` y `KorinNativeHostTest.kt:152-161` los confunde: la respuesta **no** cambia de
formato, así que esa prueba pasa a usar `ANALYZER_REPLY_VERSION` y `reply.rs` no se toca.

- [ ] **Paso 0 (C1, rojo primero, antes de tocar `AnalyzerClient`):** en `AnalyzerClientTest`, con el `FakeBinder`,
  `three_failing_qr_reads_do_not_pause_file_analysis` (tres `decodeQr` cuyo servicio lanza ⇒ `unavailableStreak` y
  `pausedUntil` iguales que antes; el siguiente `analyzeFile` enlaza y devuelve `Reply`) y
  `qr_read_during_pause_does_not_extend_it` (pausa provocada por tres `analyzeFile` `Unavailable`; un `decodeQr` en la
  pausa ⇒ `Unavailable` sin enlazar, `pausedUntil` igual; al acabar la pausa original el análisis de archivos vuelve);
  además `successful_qr_read_does_not_reset_file_streak`. Verlas fallar contra el código de la Tarea 21 escrito sin C1
  (o contra un `decodeQr` provisional que pase por `count()`) y anotar el rojo en el informe.
- [ ] **Paso 1: Pruebas que fallan:** `screenshot_qr_is_read`, `inverted_qr_screenshot_is_read` (imagen invertida
  fabricada por la propia prueba; se ve **fallar con la primera pasada sola** antes de añadir la segunda, C3),
  `normal_and_inverted_qr_in_one_image_is_several` (C3), `same_payload_in_both_passes_is_one_text`,
  `budget_ending_before_second_pass_is_timed_out`, `two_qr_codes_are_reported_not_guessed`, `huge_dimensions_are_downscaled_not_oom` (cabecera de 20 000 × 20 000),
  `truncated_png_is_unreadable`, `not_an_image_is_unreadable`, `file_over_32_mib_is_too_large`,
  `payload_over_4096_bytes_is_too_large`, `reply_parser_rejects_unknown_status_and_bad_utf8`,
  `analyzer_unavailable_never_decodes_in_app`, `own_provider_uri_is_refused`; **§63.4** (`AnalyzerClientTest`, con el
  `FakeBinder` existente): `qr_read_queued_behind_long_file_analysis_is_busy_within_bound` (un `analyzeFile` que no
  vuelve; `decodeQr` acaba en ≤ 6 000 ms de reloj de prueba con `Busy`, sin enlazar, y el análisis sigue),
  `file_analysis_after_qr_kills_analyzer_is_complete` (el `decodeQr` acaba en `Died`; el siguiente `analyzeFile`
  enlaza de nuevo y devuelve `Reply`), `busy_qr_does_not_count_towards_unavailable_pause`,
  `qr_read_releases_idle_analyzer` (C2: tras cada resultado de `decodeQr`, sin análisis de archivo pendiente, el
  `FakeBinder` queda desenlazado; con uno pendiente, no);
  `analyzer_protocol_2_keeps_analyzer_version_4` (JVM: `nativeAnalyzerVersion() == 4` y `ANALYZER_PROTOCOL == 2`),
  `reply_version_stays_1` (`ANALYZER_REPLY_VERSION == 1` y el motor sigue aceptando `"v":1`).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; ZXing solo en `implementation` del módulo `app`, sin ninguna clase de red; en
  `:analyzer` (`QrImageDecoder`) ninguna clase de cámara. **Enmienda 71 (§87):** la cámara existe en la app, pero solo
  en el proceso `:scan` y solo por la Tarea 21b; esta vía de la imagen no la conoce, no cambia con ella y sigue siendo
  la única que decodifica una imagen (`analyzer_unavailable_never_decodes_in_app`). La versión de `core` que fija esta
  tarea (C4) es la que la 21b fuerza sobre el `core` transitivo de `zxing-android-embedded`. *(Hasta la enmienda 71
  decía «sin ninguna clase de red ni de cámara».)*
- [ ] **Paso 4: Verificar** Kotlin local; en CI, licensee, verificación de dependencias (`verification-metadata.xml`
  con el hash de 3.5.4) y `reproducible`.
- [ ] **Paso 5: Commit** `feat(android): read QR images in the isolated analyzer with ZXing core`.

---

### Task 21b: El QR con la cámara, en su propio proceso `:scan` (enmienda 71)

**Por qué:** decisión del titular del 2026-12-20 (sus palabras, en el bloque «Enmienda 71» de la cabecera).
Dictamen del director `decisions-7.md` §87 (vinculante entero; esta tarea lo lleva) y §89. **Spec:** §13.5 (y §1, §3,
§4, §8, §9, §10 enmendados). Material de referencia que no se publica: el prompt privado de la tarea (nunca en el
repositorio). **Implementa Opus, esfuerzo alto; revisa Opus, esfuerzo alto.**
Después de la Tarea 21 y antes de la 22. **Enmienda 72 (§92.4):** empieza tras la Tarea 21 (pin de `core` de C4) y
la lectura del carril L de los textos de la cámara, no tras la 19; commitea esas cadenas byte a byte tal como las dio
L; la Tarea 19 confirma su identidad; hasta que la lectura exista, la 21b se queda en la rama del carril (§91.1(2)).
**Diseño A del §92.2** (actividad propia sobre `android.app.Activity`; el diseño B, rechazado). Skills: `desarrollo-movil-senior`, `seguridad-criptografia-movil`,
`auditoria-seguridad-movil` (el revisor).

**Ficheros:** `android/gradle/libs.versions.toml` (`zxingEmbedded = "4.3.0"`, módulo
`com.journeyapps:zxing-android-embedded`), `android/app/build.gradle.kts` (`implementation(libs.zxing.embedded)` y
una restricción `strictly` de `com.google.zxing:core` a la versión de la Tarea 21), `android/gradle/verification-metadata.xml`
(**solo** los dos ficheros del §92.1: AAR
`4ab03353127c34e55cbb80fbc9a34031decbcfb1ec5e8f991944d2d494621a33`, POM
`c4dd09974335c21efee7ca29183ecae5ef7e26b48265a605c653a3efce47f29b`), `android/app/proguard-rules.pro` (los dos
`-dontwarn` del §92.3), `android/app/src/main/res/values{,-es}/strings.xml` (los textos de la cámara, byte a byte
como los dio el carril L), `android/app/src/main/AndroidManifest.xml`,
`android/expected-permissions.txt` (línea `uses-permission: name='android.permission.CAMERA'`),
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/EgtKorinApplication.kt`; crear
`…/scan/LiveQrScan.kt` (la puerta; **sin** ningún import de `com.journeyapps` ni de `com.google.zxing`) y
`…/scan/zxing/{ZxingLiveQrScan.kt,ScanCaptureActivity.kt,ScanCaptureManager.kt}` (el **único** paquete que importa
`com.journeyapps`); `scripts/check_apk_manifest.py`, `scripts/test_check_apk_manifest.py`, crear
`scripts/test_scan_door.py`; `scripts/e2e_faults.py` y su prueba (`:scan`, etiqueta `scan`);
`LICENSES/third-party-android.txt` (regenerado con `scripts/third_party_licenses.py android`), `NOTICE` (`:96`, la
línea de bibliotecas de la APK gana ZXing Android Embedded con su URL), `docs/android.md`, `README.md`; pruebas
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/EgtKorinApplicationTest.kt` (crear; o junto a
`analyzer/FileAnalyzerServiceTest.kt`, que ya cambia `analyzerProcessCheck`), `…/test/…/scan/LiveQrResultTest.kt`,
`…/test/…/scan/zxing/{ZxingLiveQrScanTest.kt,LiveDecoderTest.kt,ScanCaptureActivityTest.kt}` (Robolectric).
**Nada** bajo `analyzer/` cambia (condición 9).

**Interfaces:**
- Consumes: `QrImageDecoder` y su pin de `core` (T21; solo en la prueba de paridad, por su API de prueba);
  `LinkChecker.checkQr` (T20) lo usa la Tarea 22, no esta.
- Produces:
```kotlin
// scan/LiveQrScan.kt — the narrow door; no com.journeyapps, no com.google.zxing import
sealed interface LiveQrResult {
    data class Text(val payload: String) : LiveQrResult      // ≤ LIVE_QR_MAX_BYTES UTF-8, untrusted
    data object Cancelled : LiveQrResult
    data object NoPermission : LiveQrResult
    data object NoCamera : LiveQrResult
    data object CameraError : LiveQrResult
    data object TooLarge : LiveQrResult
}
const val LIVE_QR_MAX_BYTES = 4_096                           // the image path's limit, applied again here
interface LiveQrScan { val contract: ActivityResultContract<Unit, LiveQrResult> }
fun liveQrResultOf(resultCode: Int, contents: String?, formatName: String?, missingPermission: Boolean): LiveQrResult
// scan/zxing/
class ZxingLiveQrScan : LiveQrScan                      // explicit intent to ScanCaptureActivity, no extras; no ScanOptions/ScanContract
class ScanCaptureActivity : android.app.Activity() {          // android:process=":scan", exported=false; drives DecoratedBarcodeView
    companion object { const val RESULT_NO_PERMISSION: Int; const val RESULT_NO_CAMERA: Int; const val RESULT_CAMERA_ERROR: Int }
}                                                             // RESULT_FIRST_USER + 1, + 2, + 3
class ScanCaptureManager(activity: Activity, view: DecoratedBarcodeView) : CaptureManager(activity, view)
    // overrides returnResult (text + format name only) and displayFrameworkBugMessageAndExit (⇒ RESULT_CAMERA_ERROR)
```
`liveQrResultOf` (pura, en la JVM): `RESULT_NO_PERMISSION` o `missingPermission` ⇒ `NoPermission`; `RESULT_NO_CAMERA`
⇒ `NoCamera`; `RESULT_CAMERA_ERROR` ⇒ `CameraError`; `RESULT_OK` con `contents` no nulo y `formatName == "QR_CODE"`
⇒ `Text` si sus bytes UTF-8 son ≤ 4 096, si no `TooLarge` (**nunca** un texto recortado: decisión (s)); `RESULT_OK`
con otro formato o sin texto ⇒ `CameraError`; `RESULT_CANCELED` y cualquier otro código ⇒ `Cancelled`. Una ruta de
imagen en el resultado (`SCAN_RESULT_IMAGE_PATH`) se ignora siempre.
`ZxingLiveQrScan.contract` (diseño A, §92.2): `createIntent` = un intent **explícito** a `ScanCaptureActivity`
**sin extras**; `parseResult` propio, por `liveQrResultOf`, **total**: `RESULT_OK` con intent nulo ⇒ `CameraError`;
`ScanIntentResult` no se usa (lanza en esa fila). **(1) Los extras del intent que la arranca nunca se leen** (el
manager de la biblioteca solo aplica formatos y tipo de lectura si la acción es la SCAN de la biblioteca, y por
defecto el pitido y el diálogo de permiso están activos; `TIMEOUT`, linterna, id de cámara e imagen son extras): las
opciones las construye **la actividad, dentro de `scan/zxing/`**: solo `QR_CODE`, `MIXED_SCAN` (normal e invertido),
sin pitido, sin imagen, sin plazo, orientación bloqueada, el recuadro (`framing rect`) por defecto de la biblioteca,
que recorta el fotograma antes de decodificar, y la línea de estado del proyecto.
`ScanCaptureActivity`: **(5) orden en `onCreate`:** `FLAG_SECURE`, `super.onCreate`, las dos comprobaciones previas y
solo entonces la vista de la biblioteca (`DecoratedBarcodeView`) y el `ScanCaptureManager`; `filterTouchesWhenObscured`.
Sin `CAMERA` concedido ⇒ `RESULT_NO_PERMISSION` y `finish()` **sin pedirlo** (decisión (w)); sin ninguna cámara
(`CameraManager.cameraIdList` vacío) ⇒ `RESULT_NO_CAMERA`; en esos dos caminos **no se crea ningún objeto de la
biblioteca**. **(3) Solo el texto y el nombre del formato cruzan al proceso principal:** `ScanCaptureManager`
sustituye `returnResult` (sin bytes crudos ni segmentos; `getBarcodeImagePath` nunca se alcanza, así que ningún
fotograma puede escribirse en disco, sean cuales sean las banderas) y `displayFrameworkBugMessageAndExit` (conserva la
guarda de la biblioteca) ⇒ `RESULT_CAMERA_ERROR` y `finish()` (decisión (x)). **(4) Ningún diálogo ni texto de la
biblioteca en pantalla:** la línea de estado es la cadena del proyecto `check_qr_scan_prompt` (uno de los textos de
la cámara que lee el abogado) y ningún `AlertDialog` aparece en un error de cámara; el AAR trae sus cadenas en 33
idiomas y ninguna puede ser lo que lee la persona. **(7)** La cabecera del fichero dice que su estructura deriva de la
`CaptureActivity` de la biblioteca (Apache-2.0, autores de ZXing y JourneyApps) y qué cambia; `NOTICE`, como dice el
plan. La cámara se abre en `onResume` y se suelta en `onPause` (comportamiento de `CaptureManager`, que la prueba de
emulador comprueba).
**Manifiesto:** `<uses-permission android:name="android.permission.CAMERA" />`; `<uses-feature>` de
`android.hardware.camera`, `android.hardware.camera.autofocus` y `android.hardware.camera.any`, los tres
`android:required="false"` (decisión (u)); `ScanCaptureActivity` con `android:process=":scan"`, `exported="false"`, sin
`intent-filter`, `excludeFromRecents="true"`, `stateNotNeeded="true"`, `screenOrientation="fullSensor"`, tema
`@style/zxing_CaptureTheme`, y un comentario como los del 5b («la única actividad de `:scan`; la arranca solo el
botón de la pantalla del comprobador»); **(§92.3)** la `com.journeyapps.barcodescanner.CaptureActivity` que trae el
AAR se quita con `tools:node="remove"` (obligatorio; **`check_apk_manifest.py` falla si está en la APK**), y también
los cuatro `uses-feature` de más del AAR; `check_apk_manifest.py` fija el **conjunto exacto** de `uses-feature`: los
tres de la decisión (u), todos `required="false"` (`camera` y `camera.autofocus` siguen declarados `false`, porque el
permiso `CAMERA` los implica obligatorios si no); un `uses-feature` que traiga una biblioteca más tarde falla hasta
que se revise, como los permisos.
**R8 (§92.3):** en `proguard-rules.pro`, `-dontwarn androidx.fragment.app.Fragment` y `-dontwarn
androidx.fragment.app.FragmentActivity`, **las dos clases exactas**, ya (sin Gradle local, esperar al rojo cuesta una
subida), con un comentario; **ningún `-keep` de la biblioteca y ninguna dependencia `androidx.fragment`** (el titular
no la aprobó). Otra clase ausente de la misma forma (nombrada solo desde el `IntentIntegrator`, que no se usa) la
decide el coordinador; cualquier otra cosa va al director. **licensee:** si no reconoce el nombre de licencia del POM,
`allowDependency("com.journeyapps", "zxing-android-embedded", "4.3.0")` con un comentario (no `allowUrl`).
**Solo el proceso principal (§87.2.1, en positivo):** `EgtKorinApplication` sustituye `inAnalyzer`
(`EgtKorinApplication.kt:15, :18, :24`) por `inMainProcess = processNameCheck() == packageName` (con
`Application.getProcessName()`; minSdk 34): en cualquier otro proceso (`:analyzer`, `:analyzer:<clase>`, `:scan` o
uno nuevo) `onCreate` vuelve sin hacer nada (ni `TestHooks.install`, ni `sweepAlerts`, ni `recoverQuarantine`) y `graph`
lanza. Hoy `:scan` (mismo UID, no aislado) construiría el grafo y lanzaría la pasada de alertas y la recuperación de la
cuarentena (`:25-29`): es el riesgo real de un segundo proceso. `analyzerProcessCheck` y su uso en
`FileAnalyzerServiceTest` pasan a `processNameCheck`.

- [x] **Paso 0: hecho y aceptado (§92.1, `task-21b-step0-report.md`).** El POM declara solo `com.google.zxing:core`
  3.4.1 (forzado al pin de C4 por la Tarea 21); sin biblioteca nativa; Apache-2.0; OSV vacío para las dos piezas el
  2026-12-20; resultado solo por los extras de `setResult`. Hashes fijados arriba (Ficheros). **Defecto: la CI
  resuelve otro hash, o `verification-metadata.xml` gana cualquier componente distinto de esos dos ficheros
  (`androidx.fragment` incluido).** Firmas GPG no comprobadas: el estándar del proyecto es el hash. Para la lista R
  (R-151): la última versión de la biblioteca es de 2021-10 y usa la API antigua de cámara (`android.hardware.Camera`)
  con targetSdk 37; si un Android futuro la quita, el resultado es «error de cámara» y la persona elige una imagen.
  Lo que pedía el paso: **Comprobación previa, antes de cualquier código; informe al director y parar (§87.3).** Sin Gradle
  local: bajar de Maven Central el POM, el `.module` (si existe) y el AAR de 4.3.0, con su SHA-256 (también el
  `.sha1`/`.md5` publicados). Informe: (a) **las dependencias que declara** (POM y `.module`; el coordinador dio
  `core` 3.4.1): **cualquier cosa que no sea `com.google.zxing:core` ni un `androidx.*` que ya esté en el grafo de la
  release se para y va al director** (el titular aprobó esta pieza, no otras); (b) el `AndroidManifest.xml` del AAR,
  entero (permisos, `uses-feature` y su `required`, actividades, `screenOrientation`, proveedores), y qué se quita;
  (c) **ninguna biblioteca nativa** (`jni/` ausente del AAR; páginas de 16 KB); (d) licencia del POM y todo
  `LICENSE`/`NOTICE` del AAR (Apache-2.0); (e) **[pista del director, de memoria]** usa la API antigua
  `android.hardware.Camera` (las clases de `classes.jar` lo dicen); (f) que `CaptureManager` deja sustituir el diálogo
  de error (`displayFrameworkBugMessageAndExit` u otro punto, con su visibilidad) y que `Intents.Scan.MIXED_SCAN` y
  `ScanOptions.setBarcodeImageEnabled` existen; (g) OSV de las dos piezas el día del informe. **Si la biblioteca no
  puede devolver un texto por el resultado de una actividad en otro proceso, vuelve al director; no se pasa al
  proceso principal** (§87.1).
- [ ] **Paso 1: Pruebas que fallan** (cada condición del §87.2 con la suya; Robolectric salvo las de `scripts/`):
  - (1) `graph_is_built_only_in_the_main_process` (con el nombre del proceso `<paquete>:scan`,
    `<paquete>:analyzer` y `<paquete>:analyzer:<paquete>.analyzer.FileAnalyzerService`, `graph` lanza; con
    `<paquete>`, no), `scan_process_starts_nothing_on_create` (en `<paquete>:scan`, `onCreate` no instala
    `TestHooks`, no lanza `sweepAlerts` ni `recoverQuarantine`, no crea la base de datos: `getDatabasePath` sin
    ficheros nuevos).
  - (3) `journeyapps_imported_only_in_the_scan_zxing_package` (`scripts/test_scan_door.py`: recorre
    `android/app/src/main/kotlin`; un `import com.journeyapps` fuera de `scan/zxing/` es rojo),
    `scan_capture_activity_named_only_in_its_package` (ningún fichero de `android/app/src/main` fuera de `scan/zxing/` y
    del manifiesto nombra `ScanCaptureActivity`; el resto de la app solo conoce `LiveQrScan` y crea un
    `ZxingLiveQrScan`; las pruebas pueden nombrarla), `capture_activity_is_not_exported_and_runs_in_scan` (`check_apk_manifest.py`, sobre el
    `xmltree` de la APK: la única actividad con `android:process` es `ScanCaptureActivity`, en `:scan`, no
    exportada, sin `intent-filter`), `scan_process_holds_only_the_capture_activity` (ningún servicio, receptor ni
    proveedor en `:scan`; en `:analyzer` solo `FileAnalyzerService`, aislado; ningún otro valor de `android:process`).
  - (4) `live_payload_over_4096_bytes_is_too_large_never_cut` (4 096 bytes ⇒ `Text` igual; 4 097 ⇒ `TooLarge`; un
    carácter de 3 bytes que cruza el límite ⇒ `TooLarge`, nunca un `Text` más corto).
  - (5) `every_result_code_maps_to_exactly_one_live_result` (tabla: cada código de resultado × contenido nulo o no ×
    formato × `missingPermission` ⇒ un solo `LiveQrResult`; ninguno distinto de `Text` lleva texto; **§92.2.6:** la
    fila «`RESULT_OK` con intent nulo ⇒ `CameraError`», por el `parseResult` propio),
    `camera_error_maps_to_camera_error_never_text`.
  - (6) **Diseño A (§92.2.1, §92.2.2): el cableado se prueba en la vista de la propia actividad, después de
    `onCreate`, nunca en extras del intent ni en una fábrica que construye la prueba.** **Defecto: una prueba que
    seguiría pasando si la actividad ignorara las opciones.** `launch_intent_is_explicit_with_no_extras` (el intent de
    `createIntent` nombra `ScanCaptureActivity` y no lleva extras), `hostile_launch_extras_do_not_change_the_wiring`
    (arrancada con extras hostiles —imagen activa, todos los formatos, un plazo, sin acción— el cableado es el mismo:
    mismo decodificador, sin pitido, sin imagen, sin plazo), `capture_view_reads_qr_normal_and_inverted_only` (el
    decodificador que tiene el `BarcodeView` de la actividad lee un QR fabricado con `QRCodeWriter` en fotogramas
    NV21, normal e invertido, y **no** lee un código fabricado de otro formato, p. ej. Code 128; si Robolectric no
    puede inflar la vista, el informe lo dice y la comprobación pasa a una fila de emulador con cámara en la Tarea
    24, **no se quita**), `live_decoder_reads_only_inside_the_frame` (el QR fuera del recorte del fotograma ⇒ nada),
    `live_and_image_paths_read_the_same_codes` (**paridad**: los mismos códigos fabricados —enlace, texto UTF-8 de
    varios bytes, wifi, 4 096 bytes, invertido— dan el mismo texto por `QrImageDecoder` (T21) y por el decodificador
    que monta la actividad; prueba también que la pareja biblioteca + `core` forzado lee),
    `zxing_core_resolved_only_at_the_c4_pin` (`scripts/test_scan_door.py`: en `verification-metadata.xml`,
    `com.google.zxing:core` solo con la versión de C4, nunca 3.4.1; `com.journeyapps:zxing-android-embedded` solo
    4.3.0, con los dos hashes del §92.1 y ningún otro componente nuevo, `androidx.fragment` incluido).
  - (7) `live_scan_asks_for_no_image_and_no_beep` (en la actividad tras `onCreate`, no en extras: pitido apagado y
    ninguna imagen pedida), `only_text_and_format_cross_to_main` (§92.2.3: el intent de `returnResult` lleva solo el
    texto y el nombre del formato; ni bytes crudos, ni segmentos, ni ruta de imagen; `getBarcodeImagePath` nunca se
    llama), `result_image_path_is_ignored` (un resultado con `SCAN_RESULT_IMAGE_PATH` da el mismo `LiveQrResult` que sin él;
    `LiveQrResult` no tiene campo de imagen), `capture_window_is_secure_and_not_in_recents` (`FLAG_SECURE` en la
    ventana; `excludeFromRecents` en el manifiesto), `no_camera_foreground_service_type` (`check_apk_manifest.py`:
    ningún `foregroundServiceType` contiene `camera`).
  - (8) `capture_without_permission_returns_no_permission_without_asking` (`ScanCaptureActivity` sin `CAMERA` ⇒
    `RESULT_NO_PERMISSION`, terminada, y `ShadowActivity.lastRequestedPermission` nulo),
    `capture_without_any_camera_returns_no_camera`, `no_library_object_on_refusal_paths` (§92.2.5: en los caminos sin
    permiso y sin cámara no hay `DecoratedBarcodeView` ni `ScanCaptureManager`, y `FLAG_SECURE` ya está puesto),
    `camera_features_are_never_required`
    (`check_apk_manifest.py`: con `CAMERA` en la APK, cada uno de `android.hardware.camera`,
    `android.hardware.camera.autofocus` y `android.hardware.camera.any` está declarado `required="false"`, y ningún
    `uses-feature` de la APK es obligatorio), `uses_feature_set_is_pinned_exactly` (§92.3: un `uses-feature` de más,
    aunque sea `required="false"`, es rojo hasta que se revise), `library_capture_activity_absent_from_apk` (§92.3:
    `com.journeyapps.barcodescanner.CaptureActivity` en la APK es rojo), `camera_is_pinned_on_purpose` (quitar la
    línea de `CAMERA` de la APK falsa o del fichero esperado es rojo).
  - **Diseño A, pantalla (§92.2.3, §92.2.4, §92.2.7) y R8 (§92.3):** `camera_error_shows_no_library_dialog`
    (`displayFrameworkBugMessageAndExit` ⇒ `RESULT_CAMERA_ERROR`, actividad terminada, ningún `AlertDialog`:
    `ShadowAlertDialog.getLatestAlertDialog()` nulo), `capture_screen_shows_only_project_texts` (la línea de estado es
    `check_qr_scan_prompt`; ningún texto visible es una cadena `zxing_*` del AAR, en ningún idioma),
    `scan_capture_activity_states_its_derivation` (`scripts/test_scan_door.py`: la cabecera de
    `ScanCaptureActivity.kt` nombra la `CaptureActivity` de la biblioteca, Apache-2.0, los autores de ZXing y
    JourneyApps, y el cambio), `r8_dontwarn_is_exactly_the_two_fragment_classes` (`scripts/test_scan_door.py`: en
    `proguard-rules.pro` los dos `-dontwarn` exactos con su comentario, ningún `-keep` que nombre `com.journeyapps`;
    ninguna dependencia `androidx.fragment` en `libs.versions.toml` ni en `build.gradle.kts`).
  - (9) `zxing_imported_only_in_analyzer_and_scan_zxing` (`scripts/test_scan_door.py`: `import com.google.zxing` solo en
    `analyzer/` y `scan/zxing/`); las pruebas de la Tarea 21 **sin tocar** y verdes.
  - `check_apk_manifest`: `test_fails_on_permission_and_manifest_problems_together`
    (`scripts/test_check_apk_manifest.py:310-315`) deja de usar `CAMERA`, que ahora está fijado, y pasa a
    `android.permission.RECORD_AUDIO` (un permiso que EgtKorin nunca tiene).
  - `e2e_faults`: `scan_process_faults_are_labelled_scan` (una línea de cierre de `<paquete>:scan` se etiqueta
    `scan`; una muerte declarada `e2e-declared-fault process=scan kind=kill` se acepta).
- [ ] **Paso 2: Verlas fallar** (JUnit/Robolectric local con `kotlinc` donde se pueda; `python3 -m unittest discover -s
  scripts`); las de Robolectric que necesitan el AAR, en CI.
- [ ] **Paso 3: Implementar** lo de Interfaces. `scripts/check_apk_manifest.py`: los procesos y componentes fijados
  (arriba), el conjunto exacto de `uses-feature` (los tres de cámara, no obligatorios), la `CaptureActivity` del AAR
  ausente, ningún tipo `camera` de servicio en primer plano. Las cadenas de la cámara, byte a byte como las dio el
  carril L (§92.4).
- [ ] **Paso 3b: Documentos, en este commit** (las frases que cambian):
  - `docs/android.md`, «Permisos» (`:609-634`): la frase «La APK final … lleva exactamente estos permisos» sigue; la
    tabla gana la fila `CAMERA` | app (y `zxing-android-embedded`) | «El QR con la cámara del comprobador (Plan 5c,
    enmienda 71): se pide solo al tocar «Escanear QR»; lo usa solo la actividad de captura, en el proceso `:scan`; lo
    que ve la cámara se usa en memoria para leer el código y no se guarda ni se envía. Los `uses-feature` de cámara son
    no obligatorios: un móvil sin cámara instala la app y no ve el botón.» (con el texto de privacidad del abogado,
    Tarea 19); un párrafo nuevo **«Procesos»** tras la tabla de componentes: el principal (todo), `:analyzer` (aislado,
    archivos e imágenes) y `:scan` (solo la captura; ni base de datos, ni servicios, ni motor; matarlo no toca la
    protección), con lo que lo prueba (Tarea 24).
  - `docs/android.md`, «Seguridad: sin puerta de gestión» (`:658-680`): tras «Desde fuera solo se pueden abrir … de
    sus pantallas», una frase: la actividad de captura de la cámara **no** está exportada, solo la abre el botón
    «Escanear QR» y devuelve un texto que pasa por el comprobador como cualquier otro.
  - `docs/android.md`, «Fallos» (`:1256-1257`): «de los procesos de la propia app, el paquete (`main`) y `:analyzer`
    (`analyzer`; …)» pasa a nombrar también `:scan` (`scan`).
  - `README.md`, «Privacidad» (`:47-60`): tras «Solo se conecta a internet para dos cosas: …», la frase de privacidad
    del abogado (`check_camera_privacy`, Tarea 19) sobre la cámara: se pide solo al tocar «Escanear QR», y lo que ve
    se usa en memoria para leer el código, sin guardarse ni enviarse. La lista de lo que «la app no envía» no cambia.
  - Búsqueda final, en el informe: `grep -rni 'cámara\|camera'` en `docs/`, `README.md`, `NOTICE` y
    `android/app/src/main/res/`: ninguna frase dice que EgtKorin no pide la cámara o que el QR solo se lee de una
    imagen (las de la spec y del plan ya las cambió la enmienda 71). **Defecto: una que quede.**
- [ ] **Paso 4: Verificar** Kotlin local, ktlint y detekt; `python3 -m unittest discover -s scripts`; en CI, licensee
  (Apache-2.0), verificación de dependencias (`verification-metadata.xml` con los hashes de 4.3.0, sin 3.4.1),
  `check_apk_manifest.py` sobre las dos APK, `reproducible` y las pruebas de Robolectric. **El informe da el delta de
  dependencias resuelto en CI** (las entradas nuevas de `verification-metadata.xml`): solo
  `com.journeyapps:zxing-android-embedded:4.3.0`, con los hashes del §92.1; otra cosa se para y va al director. Los
  dos defectos del §92.4 de la primera matriz que lleve esta tarea (un cierre al abrir la captura en una fila con
  cámara; una fila con cámara en la que la cámara sigue abierta tras salir) están en el Plan de subidas.
- [ ] **Paso 5: Commit** `feat(android): live camera QR scan in its own :scan process behind a narrow door`.

---

### Task 22: Pantalla «Comprobar enlace, mensaje o QR»

**Spec:** §2.1, §2.4, §2.5, §7 (pantalla), §11 bis.3, §11 bis.6, §12 (tema Aurora y cristal), §13.4. Skills:
`desarrollo-movil-senior`, `impeccable:impeccable` para el diseño visual.

**Ficheros:** `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/ui/Navigation.kt` (`Route.Check`),
`…/ui/AppContent.kt`, `…/ui/home/HomeScreen.kt` (entrada), crear `…/ui/check/{CheckScreen.kt,CheckViewModel.kt,
CheckTexts.kt}`; tests `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/check/{CheckScreenTest.kt,
CheckViewModelTest.kt}`.

**Interfaces:**
- Consumes: `LinkChecker` (T20), `QrReader` (T21), `LiveQrScan`/`LiveQrResult` (T21b), textos (T19).
- Produces: `Route.Check`; `@Composable fun CheckScreen(state: CheckUiState, actions: CheckActions)`;
  `class CheckViewModel(checker: LinkChecker, qr: QrReader) : ViewModel` con `fun checkText(text: String)`,
  `fun checkImage(uri: Uri)`, `fun copyClean(link: CheckedLink)`, **enmienda 71:** `fun onLiveScan(result:
  LiveQrResult)` y `fun onCameraPermission(granted: Boolean, askAgainAllowed: Boolean)`; `CheckUiState` solo en memoria (sin
  `SavedStateHandle`); `object CheckTexts { const val COPY_CLEAN_ON_CAUTION: Boolean /* counsel's ruling, Task 19;
  false in doubt */; fun showsCopyClean(outcome: CheckOutcome, link: CheckedLink): Boolean }`.

Entrada: un botón «Comprobar enlace, mensaje o QR» en Inicio, junto al módulo Antiphishing (el módulo es un
interruptor; la pantalla es una ruta propia). Pantalla: campo de texto (≤ 65 536 bytes), «Pegar» (lee el portapapeles
solo con ese toque), «Elegir imagen con QR» (`PickVisualMedia(ImageOnly)`), resultado con nivel, motivos, **dominio
registrable resaltado en ASCII** y su forma Unicode al lado si difiere, límite honesto siempre visible, «Tú permitiste
este dominio en el filtro» cuando toca, cauce de rectificación en «Peligro», «Análisis parcial» con sus motivos cuando
`complete` es falso, consejos de foto si el QR no se lee. El encabezado del resultado y el de cada enlace salen de
`CheckHeading` (Tarea 20): una «Precaución» incompleta se pinta con `check_level_caution_incomplete` («No se pudo
comprobar del todo» en el propio encabezado), nunca como «Precaución» a secas (§63.2). **«Copiar enlace limpio» (§63.1
nota 7):** solo en enlaces `cleaned` cuya comprobación **propia** es completa (`isCompleteFor(link)`) y cuyo
encabezado es `NO_MATCH`, o `CAUTION` (completa) **solo si** `CheckTexts.COPY_CLEAN_ON_CAUTION` (dictamen de la Tarea
19; por defecto `false`). Nunca en `DANGER`, `UNCHECKED`, `CAUTION_INCOMPLETE` ni en un enlace con problemas. Nunca un
botón «Abrir enlace» ni un texto pulsable con el enlace analizado.
**Orden fijo de las señales en pantalla (enmienda 73, §93.3):** `CheckTexts.SIGNAL_ORDER = listOf("list_phishing",
"list_malware", "brand_named_elsewhere", "brand_in_domain", "confusable_brand", "brand_in_path", "asks_action")` y
`fun CheckTexts.ordered(signals: List<CheckSignal>): List<CheckSignal>`: primero las de `SIGNAL_ORDER` en ese orden,
después el resto en el orden del motor (estable; un código desconocido, al final). Así el patrón se dice primero. La
frase de `asks_action` es siempre `check_signal_asks_action` (§96.1.7); su `part` no se muestra. **«Peligro» con fuente y fecha (§94.3):** bajo la señal de lista, `check_list_sources`
con los nombres de `manifestSources(installed, "phishing")` (o `"malware"`) de la Tarea 23b y la fecha de
`generated_at` del manifiesto instalado; sin fuentes, `check_list_sources_date_only`; «Peligro» se muestra igual.
**Alcance de la lista (§94.4):** `lists_phishing_scope` bajo el límite honesto, siempre.
**«Escanear QR» (enmienda 71, §87.2.3, §87.2.4, §87.2.5, §87.2.8):** el botón existe solo si
`PackageManager.hasSystemFeature(FEATURE_CAMERA_ANY)`. Al tocarlo, la pantalla (proceso principal) comprueba `CAMERA`:
concedido ⇒ lanza `LiveQrScan.contract`; no concedido ⇒ `ActivityResultContracts.RequestPermission()` (el diálogo
del sistema, según la decisión del titular del 2026-12-20; `check_camera_rationale` solo si Android pide explicar), y
con la concesión lanza el escáner. Negado, negado para siempre (`shouldShowRequestPermissionRationale` falso tras la
negativa: no se vuelve a preguntar en bucle), `NoPermission` o `CameraError` ⇒ la frase de caída
(`check_qr_no_camera_permission` o `check_qr_camera_failed`) y «Elegir imagen con QR» a la vista; **no** se abre el
selector solo (decisión (t)). `LiveQrResult.Text(p)` ⇒ `checker.checkQr(p)`, **la misma** llamada y el mismo estado
de resultado que `QrRead.Text(p)`, y el resultado enseña siempre el contenido leído (texto, nunca pulsable);
`Cancelled`, `NoCamera`, `TooLarge` ⇒ `check_qr_not_read` (o el texto de «demasiado grande» de la Tarea 21), **nunca**
un nivel ni nada que se lea como «Sin coincidencias». El escáner solo se lanza desde el `onClick` de ese botón.

- [ ] **Paso 1: Pruebas que fallan** (Robolectric/Compose): `danger_shows_list_wording_and_rectify`,
  `no_match_always_shows_honest_limit`, `unchecked_names_its_reasons`, `registrable_is_highlighted_in_ascii`,
  `no_open_link_action_anywhere` (ningún nodo con acción de clic contiene el texto analizado salvo el campo),
  `copy_clean_hidden_on_danger_and_unchecked`, `copy_clean_hidden_when_that_link_check_is_incomplete` (enlace
  `NO_MATCH` imposible con problemas: se fuerza un informe con un problema global y otro del enlace ⇒ sin botón),
  `copy_clean_on_caution_follows_counsel_flag` (con `COPY_CLEAN_ON_CAUTION` `false` ⇒ oculto; con `true` ⇒ visible solo
  si completa), `caution_incomplete_heading_is_never_plain_caution` (el nodo del encabezado contiene «No se pudo
  comprobar del todo»), `copy_clean_marks_clip_sensitive`, `paste_reads_clipboard_only_on_tap`,
  `state_is_not_saved` (recrear la actividad con proceso muerto ⇒ pantalla vacía), `nothing_written_to_room_or_files`
  (Room y `filesDir` iguales antes y después); enmienda 66 (§70.3.4): `no_list_note_is_shown_under_every_heading` (con la nota
  `no_list:malware`, la línea formateada desde los recursos —hoy «Sin lista disponible: Webs de malware», §94.1— está bajo el encabezado de `DANGER`, `CAUTION`,
  `CAUTION_INCOMPLETE`, `NO_MATCH` y `UNCHECKED`); **enmienda 71:** `scan_button_absent_without_camera_feature`,
  `scan_tap_asks_camera_permission_before_the_scanner` (sin permiso: se pide `CAMERA` y no se arranca ninguna
  actividad; con la concesión, la siguiente actividad arrancada es `ScanCaptureActivity`),
  `live_scan_is_launched_only_by_the_scan_button` (sin tocar, ningún intent a `ScanCaptureActivity`; ningún otro nodo
  ni acción lo lanza), `denied_permission_falls_back_to_picker` (frase de caída y botón de imagen visibles, ningún
  resultado), `permanently_denied_falls_back_without_asking_again` (segunda pulsación tras negar para siempre: no se
  pide el permiso otra vez; frase de caída), `camera_error_falls_back_to_picker`,
  `live_text_goes_to_check_qr_like_image_text` (`Text(p)` llama a `checkQr` con `p` exacto y da el mismo
  `CheckUiState` que `QrRead.Text(p)`), `live_result_shows_the_content_read`,
  `every_non_text_live_result_is_not_read_never_a_result` (`Cancelled`, `NoPermission`, `NoCamera`, `CameraError`,
  `TooLarge`: `checkQr` nunca se llama, ningún encabezado de nivel, ningún nodo con «Sin coincidencias»); y
  `no_open_link_action_anywhere` cubre también un resultado en directo; §89.3: `wifi_password_address_issue_is_shown`
  (un resultado con `wifi_password_holds_address` enseña la frase de `check_issue_wifi_password_holds_address` entre
  los motivos del análisis parcial, por la vía de la imagen y por la de la cámara, y ningún nodo contiene la
  contraseña); enmienda 73: `signals_are_shown_in_the_fixed_order` (señales del motor en el orden `shortener`,
  `asks_action`, `brand_in_path`, `brand_named_elsewhere`, `list_phishing` ⇒ en pantalla `list_phishing`,
  `brand_named_elsewhere`, `brand_in_path`, `asks_action`, `shortener`), `asks_action_shows_one_sentence_whatever_its_part`,
  `danger_shows_list_sources_and_date`, `danger_without_sources_shows_date_only_and_still_danger`,
  `honest_limit_carries_phishing_scope`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** con los componentes de cristal existentes y accesibilidad (objetivos ≥ 48 dp, el nivel
  anunciado por TalkBack).
- [ ] **Paso 4: Verificar** Kotlin local; CI.
- [ ] **Paso 5: Commit** `feat(android): check screen for links, messages and QR images`.

---

### Task 23: Entradas del sistema: compartir y «Comprobar con EgtKorin»

**Spec:** §2.1, §5 (entradas exportadas), §7 (actividad de entrada), §11 bis.1 (un solo destino de compartir; una
imagen pregunta). Skills: `desarrollo-movil-senior`, `seguridad-criptografia-movil`.

**Ficheros:** `android/app/src/main/AndroidManifest.xml`, `android/expected-exported.txt`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/ui/files/ShareActivity.kt` (`ShareIntake`), crear
`…/ui/check/ProcessTextActivity.kt`, `docs/android.md` («Seguridad»); tests
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/files/ShareIntakeTest.kt`,
`…/ui/check/ProcessTextActivityTest.kt`, `scripts/test_check_apk_manifest.py`.

**Interfaces:**
- Consumes: `CheckScreen`/`CheckViewModel` (T22).
- Produces:
```kotlin
sealed interface SharedInput {
    data class Files(val shared: SharedFiles) : SharedInput
    data class Text(val text: String) : SharedInput
    data class Image(val uri: Uri) : SharedInput   // the screen asks: «Analizar el archivo» or «Leer el QR»
    data object Nothing : SharedInput
}
object ShareIntake { fun read(intent: Intent?): SharedInput }
```
`SEND` con `EXTRA_STREAM` de imagen única ⇒ `Image`; con otros streams ⇒ `Files` (como hoy); sin stream y con
`EXTRA_TEXT` ⇒ `Text`; un texto de más de 65 536 bytes no se recorta: se muestra `check_too_long`. `ProcessTextActivity`:
exportada, `PROCESS_TEXT` con `mimeType="text/plain"`, etiqueta «Comprobar con EgtKorin», `excludeFromRecents`,
`taskAffinity=""`; `ShareActivity` pasa a la etiqueta `check_share_label`. Lee `EXTRA_PROCESS_TEXT` como `CharSequence` no fiable y **nunca** llama a `setResult` con texto
(ignora `EXTRA_PROCESS_TEXT_READONLY`: siempre solo lectura). Ninguna de las dos reenvía nada ni arranca otra cosa.

- [ ] **Paso 1: Pruebas que fallan:** `text_share_goes_to_checker`, `single_image_share_asks`,
  `files_share_unchanged`, `huge_shared_text_is_refused_off_main_thread` (Punto de revisión 4: 200 KiB ⇒
  `check_too_long`, sin trabajo en el hilo principal: `StrictMode` en la prueba), `hostile_extras_are_nothing`,
  `process_text_never_sets_a_result`, `process_text_reads_charsequence_spans_as_plain_text`,
  y en `test_check_apk_manifest.py` la línea nueva de `ProcessTextActivity`; **enmienda 71 (§87.2.3):**
  `no_system_entry_starts_live_scan` (`ShareActivity` y `ProcessTextActivity` con texto, una imagen, varios ficheros,
  extras hostiles y un `EXTRA_PROCESS_TEXT` con `WIFI:`: ninguna arranca `ScanCaptureActivity` ni pide `CAMERA`
  —`ShadowApplication.nextStartedActivity` y permisos pedidos—; una imagen compartida va a «Leer el QR» de la Tarea
  21, nunca a la cámara).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; `expected-exported.txt` con la línea nueva comentada como las demás (revisión de
  seguridad).
- [ ] **Paso 4: Verificar** Kotlin local y `python3 -m unittest discover -s scripts`; CI (`check_apk_manifest.py`).
- [ ] **Paso 5: Commit** `feat(android): share text and selected text into the link checker`.

---

### Task 23b: La frase de coincidencia nombra las fuentes del manifiesto (R-144)

**Por qué (§80.2.11, M-18):** `apps_known_malware_match` y `files_known_match_sentence` dicen «fuentes de la lista:
ESET, Cisco Talos y Echap» (texto fijo; `res/values{,-es}/strings.xml:182, :307`), y la lista `hashes` publicada solo
nombra a ESET: la app atribuye una coincidencia a fuentes que la lista no contiene. Carril Android, antes de la Tarea
24. Skills: `desarrollo-movil-senior`.

**Ficheros:** `android/app/src/main/res/values{,-es}/strings.xml`, `ui/files/FileTexts.kt:121`,
`ui/apps/AppDetailScreen.kt:104`, `apps/AppAlerts.kt:342` (rutas relativas a
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/`), el lector de las fuentes del manifiesto instalado
(`lists/BundledLists.kt:197-208` y `SnapshotState.sources` ya leen `sources` de cada lista; el actualizador guarda las
del manifiesto instalado verificado); `docs/legal/fuentes-de-datos.md` (ficha `talos-iocs` (b) y §9 (d), **en este
commit**: «la app nombra las fuentes que el manifiesto firmado da para la lista `hashes`»); pruebas en
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/files/FileTextsTest.kt` (o la existente) y la de alertas
de apps.

**Enmienda 73 (§94.3):** el lector se escribe **una vez**, por tipo, y lo usa también la Tarea 22 para «Peligro»:
`fun manifestSources(installed: ActiveLists?, kind: String): List<String>` (los `name` de las `sources` de la lista
`kind` del manifiesto firmado instalado y verificado, en su orden; vacío si no hay) y `knownMatchSources(installed) =
manifestSources(installed, "hashes")`; prueba `manifest_sources_reads_any_kind` (`phishing` y `hashes`). Por eso la
23b va antes de la 22.
**Interfaces (Produces):** `fun knownMatchSources(installed: ActiveLists?): List<String>`: los `name` de las
`sources` de la lista `hashes` del manifiesto firmado **instalado y verificado**, en su orden; nada más. Las dos frases
pasan a tener dos formas: con fuentes, «… (fuentes de la lista: %1$s)» / «… (list sources: %1$s)», con los nombres
unidos por la forma de lista del idioma; **sin fuentes conocidas** (sin manifiesto instalado, lista `hashes` sin
`sources`), la frase **sin el paréntesis**; nunca una lista fija. Los nombres vienen del manifiesto firmado (datos
del canal, no del usuario). Textos: Tarea 19.

- [ ] **Paso 1: Pruebas que fallan:** `known_match_sentence_names_only_manifest_sources` (manifiesto con ESET solo: la
  frase nombra ESET y no contiene «Talos» ni «Echap»), `known_match_sentence_without_sources_has_no_parenthesis`,
  `known_match_sentence_uses_installed_not_bundled_manifest` (instalado con ESET, incluido con tres: ESET),
  `no_string_hardcodes_hash_source_names` (ningún valor de `strings.xml` nombra «Talos» ni «Echap»).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** en los tres sitios (ficheros, ficha de app y alerta de app).
- [ ] **Paso 4: Verificar** Kotlin local, ktlint y detekt; CI.
- [ ] **Paso 5: Commit** `fix(app): known-match sentence names the installed manifest's hash sources`.

---

### Task 24: Emulador: el comprobador de punta a punta

**Spec:** §4, §5, §11 bis.3, **§13.5** (enmienda 71); riesgos R-22 (cero red), R-23, R-129, R-130; dictamen §63.4,
§63.5.2, §63.5.3, §63.5.5, **§68.2** (fusible de 7 días: ninguna dependencia de una publicación, sin reloj falso en el
producto), **§87.4**. Skills:
`desarrollo-movil-senior`, `android-qa-libre:probar-android`.

**Ficheros:** crear `android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/check/{CheckEndToEndTest.kt,
QrEndToEndTest.kt,HostParityTest.kt,CheckCostTest.kt,OldListsEndToEndTest.kt,LiveScanEndToEndTest.kt}` (el último,
enmienda 71),
`…/androidTest/…/filter/FilterCostTest.kt`, una carpeta de listas de prueba con `phishing-ejemplo.test` y los tres
tipos nuevos, **generada en la misma ejecución de CI** (§68.2), firmada con la clave de prueba y con `generated_at` =
la hora de esa ejecución, pasada por `-PlistsSnapshotDir` (la vía **solo de pruebas** del §38.5); **nunca** una carpeta
comprometida con fecha fija ni la `lists-current` real, y **ningún** reloj falso ni ajuste de «ahora» en el producto
(haría pasar listas viejas por actuales, Invariante 1); `scripts/make_big_test_lists.py` (+
`scripts/test_make_big_test_lists.py`), `.github/workflows/android.yml`
(pasar la carpeta y las listas grandes; las cinco filas de la matriz; enmienda 71: la clave `camera` y el póster
fabricado del Paso 0b); `core/crates/korin-core/tests/data/host_corpus.tsv`
(la tabla fija de la Tarea 2, exportada para compartirla).

**Interfaces:** ninguna nueva en el producto (la app no gana WebView ni dependencia; la cámara es de la Tarea 21b). Solo pruebas:
`make_big_test_lists.py --entries <n> --out <dir>` escribe listas sintéticas (`d<i>.big.test`) de `phishing` y
`malware`, y `ads`/`trackers` del tamaño de la Tarea 17, compiladas con `korin lists compile` y firmadas con la clave de
prueba; `n = ceil(1.5 × máx(entries de cada tipo en el manifiesto de la release de listas más reciente y en la ejecución
en seco de la Tarea 17))`, anotado en el informe.

- [ ] **Paso 0: Aserción previa (§68.2).** Toda prueba de esta tarea que afirma «Sin coincidencias» o una
  «Precaución» a secas afirma **antes** que las listas instaladas son las de prueba (huella de la clave de prueba) y
  están al día (`ListsAgeState.CURRENT`), y si no, falla con un mensaje que lo dice
  (`assertTestListsCurrent()` en un ayudante común). **Defecto:** una prueba que pasaría con la instantánea real, o
  que se pone roja solo porque pasaron días.
- [ ] **Paso 0b: Qué filas tienen cámara (enmienda 71, §87.4).** **Hoy ninguna fila la fija:** las tres arrancadas
  del emulador (`android.yml:1774-1781`, `:1799`, `:1872`) usan `reactivecircus/android-emulator-runner` v2.38.0 sin
  `emulator-options` ni perfil de dispositivo, así que si hay cámara depende de los valores por defecto del AVD que
  crea `avdmanager` [pista, sin comprobar: cámara trasera `emulated`, sin delantera]. El plan no se apoya en eso y la
  **fija por fila** con una clave de matriz `camera`, solo en la arrancada de la prueba de humo (`:1774-1781`, donde
  corren las pruebas instrumentadas; las otras dos no cambian), con `emulator-options` = las opciones por defecto de la
  acción en ese SHA (`-no-window -gpu swiftshader_indirect -no-snapshot -noaudio -no-boot-anim`, comprobadas en su
  `action.yml` y copiadas) más `-camera-back <camera> -camera-front none`. **Por fila (§89.4):** **34, 35 y 37.2 `emulated`**
  (34 y 35 llevan la puerta del §61.1, así que reciben la opción sencilla); **37.0 `virtualscene`** (con
  `-virtualscene-poster wall=<png de un QR fabricado>`, para el intento de abajo); **36 `none`** (la fila sin cámara).
  **La opción de cámara entra en su propio commit** (solo `android.yml`, `ci(android): camera per emulator row`, antes
  del commit de las pruebas de esta tarea), y su primera matriz se lee contra la anterior: **defecto = una fila que
  llega a menos comprobaciones, o 34/35 que pierden el pase real de `nonutf8-nd`.** Antes de las pruebas, cada fila imprime `camera=<valor> has_camera_any=<pm has-feature
  android.hardware.camera.any> devices=<n de dumpsys media.camera>`. **Defecto, al director: una fila con cámara
  (`devices ≥ 1`) en la que la pantalla de captura no la abre** (la API antigua de cámara en 37.x es una [pista]).
- [ ] **Paso 1: Pruebas** (en las **cinco** versiones: 34, 35, 36, 37.0 y 37.2): `listed_domain_is_danger_end_to_end`,
  `shared_text_from_another_app_is_checked` (`am start` con `SEND`), `process_text_from_a_text_field`,
  `qr_screenshot_from_picker_is_read`, `hostile_images_never_crash` (enorme, truncada, no imagen, QR > 4 KiB),
  `checker_makes_no_dns_query` (con el resolvedor de prueba `scripts/e2e_dns_stub.py` del filtro activo: tras comprobar
  un dominio único, el stub no lo ha visto), `nothing_persisted_after_check` (Room, `filesDir`, `cacheDir` y logcat sin
  el dominio), `analyzer_killed_mid_qr_is_unreadable_not_a_crash`, `memory_of_one_check_is_bounded` (pico medido con
  `nativeHeapTakePeakBytes`, anotado); **enmienda 73:** `sms_golden_shows_caution_with_the_pattern_first` (la plantilla
  de `core/crates/korin-core/tests/data/sms_golden.txt`, copiada en la prueba y rellenada, pegada en el campo, con el
  `marcas.json` real de la app y la lista `shorteners` de prueba con `corto.test`: encabezado «Precaución» completo y la
  **primera** frase de señal es la de `brand_named_elsewhere` con ese nombre; **defecto: «Sin coincidencias»**). La
  plantilla se rellena en tiempo de ejecución con la **primera marca con `names` del `marcas.json` de la app** y el
  `lookalike` de su primer `token` (§95.1: ningún nombre de entidad en el código de la prueba). La carpeta de listas
  de prueba gana `corto.test` en `shorteners`; `golden_sms_is_identical_everywhere` (`scripts/test_data_files.py`:
  la plantilla de la prueba Kotlin es igual byte a byte a `sms_golden.txt`).
- [ ] **Paso 1b: El lado viejo, de punta a punta (§68.2):** `old_lists_never_show_no_match_end_to_end`: las listas se
  vuelven a apuntar a un `generated_at` de hace **8 días** con `ListsStore.repoint`, como hace `E2eEicarList`
  (`androidTest/…/files/E2eEicarList.kt`), y un enlace limpio muestra «No se pudo comprobar del todo», nunca «Sin
  coincidencias»; restaura al acabar. Es lo que caza un comprobador cableado a un «al día» constante. **Si no puede
  hacerse sin una segunda compilación del APK, va al director antes de quitarla.**
- [ ] **Paso 1c: La cámara de punta a punta (enmienda 71, §87.2, §87.4), `LiveScanEndToEndTest`**, con UiAutomator:
  `camera_granted_reaches_the_capture_screen_in_scan` (`pm grant`; tocar «Escanear QR» ⇒ la actividad de captura
  arriba y su proceso es `<paquete>:scan`, `ps -A -o PID,NAME`, distinto del principal; en las filas con cámara),
  `camera_denied_falls_back_to_picker` («No permitir» en el diálogo del sistema ⇒ frase de caída, botón de imagen, sin
  resultado), `camera_denied_for_good_falls_back_to_picker` (`pm revoke` + `pm set-permission-flags <paquete>
  android.permission.CAMERA user-fixed`: el toque no enseña diálogo, frase de caída), `no_camera_row_never_gives_a_result`
  (fila 36: o el botón no está —sin `camera.any`— o el toque acaba en `NoCamera`/`CameraError` con la frase de caída;
  se anota cuál), `scan_process_holds_nothing_of_the_graph` (con la captura arriba: en `/proc/<pid de :scan>/fd`, leído
  con `run-as`, ningún fichero bajo `databases/` ni `files/`; `libkorin_jni.so` no está en `/proc/<pid>/maps`;
  `dumpsys activity services <paquete>` sin ningún servicio en `:scan`; **defecto = algo del grafo vivo en `:scan`**),
  `killing_scan_process_mid_scan_keeps_protection_up` (filtro activo y vigilancia en marcha; con la captura arriba,
  `Process.killProcess(<pid de :scan>)` desde la prueba, declarado como `e2e-declared-fault process=scan kind=kill
  count=1`: el pid del principal no cambia, `FilterState` sigue `Active`, `FileWatchService` sigue en marcha, la VPN
  sigue arriba, y la pantalla queda sin resultado con `check_qr_not_read`), `camera_held_by_another_app_falls_back_to_picker`
  (la app de prueba `e2e-writer` o una actividad de prueba abre la cámara antes: `CameraError`, frase de caída, ningún
  cierre del principal), `live_scan_leaves_no_file_behind` (`cacheDir`, `filesDir` y el almacenamiento compartido de
  la app iguales antes y después de un escaneo cancelado), `camera_is_released_when_capture_leaves_the_screen` (Inicio
  con la captura arriba ⇒ en ≤ 2 s `dumpsys media.camera` no lista ningún cliente del paquete), y **un intento, no
  exigido**, `virtual_scene_qr_attempt` (fila 37.0: el póster fabricado de un enlace `https://phishing-ejemplo.test/`
  leído en directo da «Peligro»; el resultado se anota `read|not_read` y nunca pone la fila en rojo). La decodificación
  se prueba con fotogramas fabricados en la Tarea 21b; **el camino óptico solo se prueba en un móvil real** (D1, Tarea
  25 Paso 4) y hasta entonces se dice «sin probar».
- [ ] **Paso 2: QR y análisis de archivos en serie (§63.4):** `analyzer_killed_by_qr_next_file_analysis_is_complete`
  (una imagen que mata `:analyzer`, después un archivo de prueba por la cola real: su fila llega a completa con su
  resultado correcto, ninguna fila de archivo se pierde ni queda completa por error: filas de Room antes y después),
  `qr_behind_file_analysis_is_busy_within_bound` (`Busy` en ≤ 6 000 ms), y
  `analyzer_peak_memory_during_qr_decode_is_bounded` (imagen de 20 000 × 20 000 en cabecera y una de 32 MiB: pico de
  PSS de `:analyzer` muestreado con `dumpsys meminfo <pid>` cada 100 ms ≤ **128 MiB** sobre su reposo; anotado por
  versión).
- [ ] **Paso 3: Host frente al lector de Chromium (§63.5.2, R-129):** `HostParityTest.engine_host_equals_chromium_url_parser`:
  en el APK de pruebas, un `WebView` con `loadDataWithBaseURL(null, "<html></html>", …)` y sin red evalúa
  `new URL(x).hostname` (`evaluateJavascript`) para cada `x` de `host_corpus.tsv` más **2 000 mutaciones con semilla
  fija** (inserción de `\`, `@`, `%xx`, `。`, tabulador, salto de línea, mayúsculas, punto final, dígitos `0x`/octales;
  la semilla se imprime); solo `http`/`https`. Se compara con `items[0].host` del informe de `nativeCheckText` cuando el
  motor da un único elemento cuyo `text` es `x` (los demás se cuentan e imprimen, no se comparan); los dos rechazan ⇒
  igual; IPv6 se compara sin corchetes. **0 diferencias.** Una diferencia es **Importante** y va al director con el
  `x`, los dos hosts y la versión; no se arregla en sitio.
- [ ] **Paso 4: Listas de tamaño real (§63.5.3, R-130):** `CheckCostTest.open_and_one_check_with_big_lists_are_bounded`
  (listas de `n` entradas): `check_open` ≤ **2 000 ms**, la comprobación (el plazo de 3 000 ms no incluye la apertura,
  Tarea 10) termina sin `time_limit` y en ≤ **3 000 ms**, apertura + comprobación + cierre ≤ **5 000 ms** (la espera de
  la app), y el pico de memoria nativa (`Debug.getNativeHeapAllocatedSize` muestreado) ≤ **3 × bytes de las listas
  cargadas + 32 MiB**; mediana de 5 repeticiones, cada valor anotado por versión. **Además (§64.1):** la prueba anota
  el **pico absoluto** de memoria nativa en MiB sobre el reposo; **un pico de más de 96 MiB va al director** con las
  cifras aunque la cota pase (la cota «3 × bytes + 32 MiB» no tiene techo).
  `FilterCostTest.filter_load_with_enlarged_ads_and_trackers_is_bounded`: carga del motor del filtro con `ads` y
  `trackers` del tamaño medido en la Tarea 17 (y `phishing`/`malware` de tamaño `n`): ≤ **5 000 ms** hasta el primer
  `decide` y pico de memoria nativa ≤ **3 × bytes de las listas + 32 MiB**, con el mismo pico absoluto anotado y la
  misma regla de los 96 MiB. Una cota superada **no se afloja en sitio**:
  va al director con las cifras.
- [ ] **Paso 5: Ejecutar** en CI (cinco versiones); un rojo se trata con `superpowers:systematic-debugging` antes de
  tocar nada.
- [ ] **Paso 6: Commit** `test(android): link checker end to end, old lists, host parity, cost with real-size lists, live camera scan`.

---

### Task 25: Revisión final de seguridad y legal, fuzz largo, tabla del invariante y pendientes

**Spec:** §5 (auditorías), toda; `arquitectura.md` (listas F y R, tabla del invariante); pendientes 5C-02 y R-24.
Skills: `auditoria-seguridad:auditoria-seguridad`, `ingeniero-movil-senior:auditoria-seguridad-movil`,
`doctor-rust-phd:revisar-codigo-rust`, `abogado-digital:despacho-digital`.

**Ficheros:** crear `docs/superpowers/plans/2026-12-19-pendientes-plan-5c.md`, `docs/legal/dictamenes/` (adenda del
abogado), `docs/release-gate.toml`, `docs/android.md` («Comprobaciones manuales pendientes»),
`docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md` (filas 5C-01, 5C-02, CORE-P06, P08, P09, P28 cerradas con
su evidencia), `scripts/test_docs_lists.py`.

- [ ] **Paso 1: Fuzz largo** de los objetivos nuevos (`check_url`, `psl_load`, `check_confusables`, `check_extract`,
  `check_data`, `check_clean`, `check_qr`, `jni_check`, `check_message`) y de `build_sources` y `manifest_verify` con `fuzz_seconds` 600:
  **un disparo manual de `core`** (`workflow_dispatch`) en la cabeza de la tarea, porque `fuzz-smoke` nunca corre en
  un push (enmienda 71, §86.3); leído con la regla de las Restricciones globales (cada objetivo corrido; defecto = un
  cierre, un plazo vencido, una falta de memoria o un objetivo que falta) y los ids de `advisories`.
- [ ] **Paso 2: Tabla del invariante:** cada sitio que produce un positivo (`Level::NoMatch` en `level_of`,
  `CheckReport.complete`, `CheckReportParser`, `CheckHeading` (una «Precaución» incompleta nunca a secas, §63.2), el
  texto «Sin coincidencias» en `CheckScreen`, `CleanOutcome::Cleaned` y la condición de «Copiar enlace limpio», la
  puerta del vigilante, el suelo por tipo con fuentes retenidas (§63.3), el verde de `lists.yml` con fuentes retenidas,
  `UserContentHost` frente a nunca bloquear (§63.5.1), la puerta de salida de FP-4 y `--popularity-pending` nunca
  publicado (§64.6), y, enmienda 71, `liveQrResultOf` y `CheckViewModel.onLiveScan` (un resultado en directo que no es
  `Text` nunca llega a un nivel), y la regla m2 de la nota de retirada) → por qué sus entradas son conocidas, actuales, completas y
  verificadas → la prueba que lo fija.
- [ ] **Paso 3: Lectura legal** de todos los textos `check_*`, de las fichas y de `NOTICE`; **antes del PR de la V1
  (§81.3.7; ampliado por la enmienda 71, §85.4)** el abogado pasa el §76 por **todo `docs/`** (dictámenes, handoffs,
  planes y specs, no solo `docs/legal/dictamenes/`), por **`README.md`** y por **`NOTICE`**, buscando **personas,
  proyectos y servicios** nombrados con un juicio, no solo webs, y también una fuente nombrada junto a un motivo o una
  palabra de juicio (la forma de `sdd-plan-3/progress.md:102, :105`, ya corregida en 4ade6ba); lo que no pasa sale del
  árbol (un dictamen, como el del 2026-12-06, con su fila en la §10.7 y en
  `unpublished_opinions_are_not_in_the_repository`) o se cambia a un puntero a la ficha (cualquier otro fichero); la
  pantalla «Licencias» muestra las atribuciones nuevas (también ZXing Android Embedded, Tarea 21b).
- [ ] **Paso 4: Pendientes:** fichero nuevo con una fila por cosa aparcada y su casa; 5C-02 re-comprobado (ninguna fila
  de las tablas de clasificación del 5b nombra el comprobador, o se cierra cada una); `release-gate.toml` gana el
  elemento «la instantánea del APK contiene `shorteners`, `hosting` y `psl`» (abierto hasta la primera publicación
  desde `main`) y el elemento «cada release del APK adjunta el `list-licences.json` y los paquetes de fuente
  (`source-<kind>-<16 hex>.tar.gz`) de las listas copyleft de su instantánea» (§63.1 nota 8; §80.5, R-145), y los
  pendientes ganan la fila del Plan 6 «el paquete no se borra mientras ese APK siga publicado» (R-145, enmienda 70); la lista manual del
  móvil: QR de fotos reales, «Compartir» desde WhatsApp, Gmail y el navegador, «Comprobar con EgtKorin» en Chrome y
  en Mensajes; y **D1 (§64.1): una comprobación cronometrada** de un enlace con las listas reales en el móvil del
  titular (defecto: más de 5 s, o «No se pudo comprobar del todo» con un dominio de prueba que está en la lista).
  **Enmienda 71 (§87):** D1 gana tres elementos de la cámara en el móvil del titular: **un QR de enlace fabricado leído
  en directo** (da el resultado de su dominio y enseña el enlace leído), **un QR de wifi fabricado leído en directo**
  (`Wifi`, sin la contraseña en pantalla) y **la caída al negar el permiso** (frase de caída y «Elegir imagen con QR»);
  hasta D1 el camino óptico se dice **sin probar** (también en el informe al titular). **Enmienda 72 (§92.4):** D1
  gana dos elementos más: **la pantalla de captura enseña solo los textos del proyecto** y **el indicador de cámara se
  apaga al salir**; la lista R dice además, por el §92.1 (R-151), que la biblioteca usa la API antigua de cámara con
  targetSdk 37 y que, si un Android futuro la quita, el resultado es «error de cámara» y la persona elige una imagen. `release-gate.toml` gana
  **«OSV vuelto a mirar para `com.journeyapps:zxing-android-embedded` 4.3.0 y `com.google.zxing:core` (el pin de C4)
  en la cabeza de la V1»** (§87.3; prueba `release_gate_has_camera_dependency_osv_item`). La lista R del 5c (en el
  fichero de pendientes, «Límites aceptados») gana, dichas tal cual: con dos códigos en el recuadro la cámara lee uno y
  la imagen dice «varios»; el camino óptico sin probar hasta D1; `zxing-android-embedded` no tiene versiones desde
  2021 (vigilada por `dependencies.yml`); la API antigua de cámara en 37.x si el Paso 0b de la Tarea 24 la ve; y que el
  antivirus de apps señala la cámara en otras apps y **se deja fuera a sí mismo** (`apps/AppScanner.kt:380, :538`), así
  que no dice nada del permiso de cámara de EgtKorin. Los pendientes ganan la fila del Plan 6 «declaraciones de datos de
  la tienda para la cámara (lo que ve se usa en memoria, no se guarda ni se envía), con el abogado».
  **Enmienda 73 (§93.2), lista R, dichas tal cual:** una dirección nueva sin marca nombrada y sin ninguna de las cuatro
  peticiones sigue dando «Sin coincidencias» (con el límite honesto al lado); solo español en la V1; las estafas sin
  enlace (el «familiar con un número nuevo») quedan fuera; un mensaje legítimo de un banco que no nombra al banco y
  habla de una tarjeta bloqueada da «Precaución» incluso en la web del propio banco; y, si el director la cortó,
  `asks_action` no está en la V1. **§95.4:** un dominio retirado como falso positivo que después lista otra fuente
  sigue fuera hasta 7 días; y la misma forma de referencia no impide toda inferencia (fechas, un aviso público previo):
  lo garantizado es que ningún texto público dice la causa de una línea.
  `release-gate.toml` gana también los elementos del control de falsos positivos (FP-6 Paso 5) y, por el **§68.4**,
  «listas publicadas como mucho **6 días** antes de compilar la release» (Plan 6; hoy la compilación no pone edad
  máxima a las listas que mete en el APK). En el informe al titular, en palabras llanas (§63.1 nota 9): «en un móvil
  real el comprobador dirá "No
  se pudo comprobar del todo" hasta las primeras listas publicadas desde `main` (V1)», y «la lista de webs de Echap
  entra con el Plan (ii)».
- [ ] **Paso 5:** CI en verde en las cinco versiones (34, 35, 36, 37.0, 37.2), o cada rojo juzgado por el director.
- [ ] **Paso 6: Commit** `fix: plan 5c security and legal review findings`.

---

Después de la Tarea 25: revisión final de la rama, una ola de correcciones y re-revisión; el director escribe las
listas F y R (funcionamiento y resistencia) con su evidencia. **Sin menú de ramas ni PR.**

**Orden de ejecución y dependencias (enmienda 72, §90; sustituye al orden en serie, al «Arranque» de las enmiendas
66 y 70 y a los dos carriles A y B).** Hechas: 0, 0b, 0c, 0d, 0d-bis, 0e, 1, FP-R y 2–8; la 9 y la 1b terminan su
ronda en su sitio. Lo que queda va en **cuatro carriles en paralelo**, cada uno en su propio worktree y con **un solo
implementador a la vez** por carril:
- **R (Rust: `korin-core`, `korin-jni`, `korin-cli`):** 10 → 11 (su commit Rust) → FP-1 → FP-2 → FP-3 → FP-5c → 12.
  FP-1, FP-2, FP-3 y FP-5c escriben `korin-cli/src/{fp,build,main}.rs` (FP-3 también `korin-core/src/manifest.rs`),
  los mismos ficheros que la 11 y la 12; por eso van en R. **La 12 pasa detrás de FP-3:** solo la necesitan 15 a 17,
  y todo lo de la app espera a FP-3 (a través de FP-7).
- **S (scripts, datos, CI y documentos; nada de Rust):** 13 → 14 commit 1 **ya**, tras el commit 1 de la 10b (FP-1
  necesita la 13 y ese commit) → **los corpus de la 10b justo después** (§96.1.8: paran el commit 2 de la 10b) → el
  commit 2 de la 14, y el estudio de fuentes
  con cobertura española (§93.4, con L; no bloquea nada) → FP-5a → FP-5b →
  FP-4 (tras FP-3) → 18 (tras 11 y FP-3) → FP-6 → 15, 16, 17 → FP-5d cuando exista la definición del abogado.
- **C (Android):** 21 **ya**; el Paso 0 de la 21b (hecho y aceptado, §92.1); el commit de la app de la Tarea 11;
  **21b** (tras la 21 y la lectura del carril L de los textos de la cámara; la hace mientras espera a FP-3, §92.4);
  FP-7 (tras FP-3); 19 + 23b; 20; 22; 23.
- **R2 (enmienda 73; solo `core/crates/korin-core/src/check/` y sus pruebas):** 10b commit 1 (lector de `data.rs`)
  **ya** → 10b commit 2 (tras integrarse la 10 y el commit 1 de la 14) → 10b commit 3, `asks_action` (tras el commit 2
  de la 14). Las Tareas 11, FP-1 a FP-3, FP-5c y 12 escriben `manifest.rs`, `korin-cli` y `korin-jni`, no `check/`,
  así que R2 corre al lado de R. Sus cambios en `docs/formats.md`, `core/fuzz/Cargo.toml` y el bucle de `core.yml` van
  los últimos.
- **L (abogado, sin código), ya:** la definición de «reclamación formal», la respuesta fija y los textos de la
  revisión mensual; todo texto que leerá la Tarea 19 (los del comprobador, los de la cámara, la frase de la contraseña
  wifi del §89.3, los de FP-7 y los de la 23b), para que la 19 sea corta cuando le toque. **La Tarea 19 está en la
  ruta crítica.** **Primero** (§91.1(2)), desde los borradores del plan, los textos que paran las subidas del carril
  C: los de FP-7 y los de la cámara; una cadena cambiada después de la lectura vuelve a estar sin leer.
  **Enmienda 73:** también las tres frases de las señales del mensaje y la redacción del método de los datos de
  marcas, antes de toda subida que las lleve, y si la lista de marcas puede nombrar organismos públicos y servicios
  de salud como nombra empresas; con S, el estudio del §93.4.
- **Tarea 11:** la lleva el carril R; su parte de la app es un segundo commit del carril C; **una sola revisión sobre
  los dos**; se cierra con la búsqueda de toda cuenta de listas y toda espera de «todas las listas» en las pruebas de
  dispositivo y en los scripts (la lección del §78.5).
- **24 y 25, al final y solas.**

**Ruta crítica:** 10 → 11 → FP-1 → FP-2 → FP-3 → FP-7 → 19 → 20 → 22 → 23 → 24 → 25 (13 y 14 hechas antes de FP-1;
21 y 21b a su lado). La velocidad sale de que el carril R nunca esté parado y la Tarea 19 esté preparada, no del
número de carriles. **Arranque:** R: 10; S: 13; C: 21 y el Paso 0 de la 21b; L. **Enmienda 73:** la ruta crítica no
cambia; R2 empieza con el commit 1 de la 10b.

**Dependencias (todas del plan; ninguna se salta, §90.2):** 3, 11, 13 y 14 antes de FP-1 (PSL, tipo `psl`, licencia
`MPL-2.0` solo en `psl`, `marcas.json` y alojamientos); FP-1 antes de FP-5c (formato de la regla 7); FP-1 a FP-4
antes de 15–17 (`cross_check_sources.py`, grupo (c)); 11 antes de 12 y 18 (`build.rs`); FP-3 antes de FP-7 (campo
`withheld`) y de 18 (`--hold`, suelo); FP-6 Paso 3 antes de la fuente nueva de peligro de 15 y antes de 16; FP-5a y
FP-7 antes de 19 (`fp_report_where`, `shield_detail_no_list`); FP-7 antes de 20 y 22 (`absent_by_manifest`,
`notes`); 10, 11, 14 y 19 antes de 20; **21 (pin de `core` de C4; `QrImageDecoder` para la paridad) y la lectura
del carril L de los textos de la cámara antes de 21b** (§92.4; sustituye a «19 antes de 21b»: la 21b commitea esas
cadenas byte a byte tal como las dio L, la 19 confirma su identidad y, por el §91.1(2), la 21b se queda en la rama
del carril hasta que la lectura exista), y su Paso 0 (informe al director, hecho) antes de cualquier código suyo;
19, 20, 21 y 21b antes de 22; 22
antes de 23; 19 antes de 23b; 15, 17, 21b, 23 y 23b antes de 24 (17: tamaño de `ads`/`trackers`); FP-5d no se cierra
sin la definición de reclamación formal del abogado. **§95.4:** la enmienda 73 se integra antes de que empiece FP-1
(el texto (d) cambia sus referencias). **Enmienda 73 (§93.3, §94.3):** 10 antes del analizador de la 10b
(commits 2 y 3); el commit 1 de la 10b antes de la 14; el commit 1 de la 14 antes de FP-1, como antes; el commit 1
de la 14 y los corpus antes del commit 2 de la 10b; el commit 2 de la 14 antes del commit 3 de la 10b; la 10b antes
de 19 (textos), 20 (códigos) y 24; 23b antes de 22 (lector de fuentes); el carril L lee las tres frases y la
redacción del método de las marcas antes de toda subida que las lleve (§91.1(2)); FP-5c y FP-5d no se suben sin la
relectura del abogado de los textos (a) y (e) (§95.4). Del orden anterior siguen además: 1b antes de 19 (el abogado
lee el §4.8 y la cita de M-17); FP-5a antes de 22; 10 antes de 11 (los dos tocan `korin-jni`); toda entrada nueva de
`data/sources.json` después de la Tarea 1 (hecha).

**Lotes (§90.3).** **Aceptados:** 15 + 16 + 17 (un implementador, **tres commits**, una revisión; se para a esperar
los valores del director antes de la fuente de peligro y antes del tope de AdGuard); 19 + 23b (textos, dos
commits); FP-5a + FP-5d si la definición del abogado está, si no FP-5a sola; 13 y después 14 por el mismo
implementador, **cada una con su revisión** (la 13 lleva la oferta de fuente, R-145). **Rechazados:** 12 + 13
(carriles distintos; la 12 escribe `build.rs`); FP-5a a FP-5d como una sola (la 5c es Rust y necesita FP-1; **la 5b
lee texto público de avisos dentro de un flujo, así que va sola y con revisión Opus, esfuerzo alto**: la inyección
es su punto de revisión); 22 + 23 + 23b bajo una sola revisión (22 y 23 con el mismo implementador, sí, pero **la 23
es la superficie exportada: su propio commit y su propia revisión de esfuerzo alto**; la 23b va con la 19). Dentro
de todo lote, un elemento por commit.

**Guardas de los carriles en paralelo (§90.4):** (1) **la puerta local completa corre sobre la cabeza integrada
antes de cada subida**, no solo por carril; (2) **un fichero que escriben dos carriles tiene un solo titular a la
vez** (`NOTICE`, `docs/formats.md`, `data/sources.json`, `strings.xml`, `AndroidManifest.xml`, `android.yml`,
`fuentes-de-datos.md`, `scripts/test_data_files.py`, `scripts/test_docs_lists.py`): el coordinador lleva la lista
de quién tiene qué; la otra tarea espera o su cambio va el último (el m1 de FP-R fue esto); (3) una revisión lee el
diff contra la cabeza donde va a aterrizar; un carril que se rebasa sobre el commit de otro vuelve a correr su puerta.
*Hasta la enmienda 72: en serie por defecto (0 → … → 11 → 12 → 13 → … → 25), con dos carriles posibles, A (motor)
y B (datos).*

## Plan de subidas (§63.6: el menor número de ejecuciones de la matriz)

Push solo lo hace el controlador. Cada subida arranca `core`, `scripts`/listas y `android` (cinco versiones); una
subida que **no** toca `android/`, `core/` ni un activo que la app copia (`data/never-block.txt`, `data/marcas.json`,
`data/parametros-de-rastreo.txt`) cancela por id su ejecución de `android` y lo dice en el registro.
**Enmienda 72 (§90.5; sustituye a lo anterior donde choque):** **no hay una subida por lote de carril. Una subida
lleva todo lo revisado en todos los carriles en ese momento** (integrado en `plan-5c`) y se hace solo cuando una
tarea necesita evidencia que solo da la CI (la prueba de listas en seco para FP-1 a FP-4 y FP-6; las pruebas con el
AAR para la 21b; el emulador para la 24) o en un hito. Antes de cada subida, **la puerta local completa sobre la
cabeza integrada** (§90.4). La ejecución de `android` se cancela por id **solo** con la regla de arriba (nada bajo
`android/`, `core/` ni un activo que la app copia); si no, corre y se lee con la lista del §84.3. Las Subidas 3 a 5
de la tabla ya no fijan qué lleva cada subida: dicen qué puerta se lee en la primera subida que lleve cada tarea
(FP-1 a FP-7 y 15–18: la de la fila 3; 19–24, 21b y 23b: la de la fila 4; 25: la de la fila 5).
**Correcciones del director (§91.1, §92.4):** (1) **la puerta de una fila es una lista, y cada elemento se lee en
la primera subida que lleve la tarea que lo produce** (la puerta de salida de FP-4, con FP-4; las pruebas de la Tarea
24, con la 24; el delta de dependencias, con la 21b); el registro de la subida dice qué elementos leyó y cuáles debe
aún la fila; una fila se cumple solo cuando se leyeron todos. Cada subida se lee además con lo que corre siempre:
`core` verde con todos sus pasos corridos, `scripts`, `build`, `reproducible`, `lists-dry-run`, la matriz por el
§84.3 cuando corre y la ejecución manual de `core` cuando toca `core/`. (2) **«Todo lo revisado» no incluye lo que
espera una lectura del abogado** (regla del §70.1 y §75.3; las dos filas «Abogado» de «Qué espera a quién»): un
commit cuya subida espera esa lectura **no se integra en `plan-5c`**; él y lo construido encima se quedan en la rama
del carril hasta que la lectura exista. Antes de cada subida el coordinador compara los commits desde la última
cabeza subida con esa tabla y escribe el resultado en el registro. (3) **El carril C no tiene Gradle local:** la
compilación con Gradle, lint, `check_apk_manifest`, licensee y `reproducible` son evidencia solo de CI para toda
tarea de C que toque el manifiesto, los recursos, los ficheros de Gradle o los metadatos de dependencias, y son una
razón más de subida. No una subida por tarea: el coordinador propone una subida cuando una de esas tareas está
revisada y los otros carriles tienen trabajo revisado; el director la autoriza con sus definiciones de defecto, como
hasta ahora. El registro de cada subida da el rango de commits por carril (así un rojo se puede atribuir). **§92.4:**
la primera matriz que lleve la 21b tiene, además de los defectos de la Tarea 24, estos dos: **un cierre al abrir la
pantalla de captura en cualquier fila con cámara** (la biblioteca registra un receptor de batería en tiempo de
ejecución y usa la API antigua de cámara, las dos con targetSdk 37; las cuatro filas con cámara lo prueban) y **una
fila con cámara en la que la cámara sigue abierta después de salir**.

| Subida | Contenido | Matriz | Puerta |
|---|---|---|---|
| 1 | merge de `fin4` (Tarea 0b Paso 1), límite 12 (0b Paso 2), o-3 (0b Pasos 3–7), Tareas 0, 2, 3, 4, 5 (solo motor) | sí (la **primera** del 5c) | **`nonutf8-nd` verde desde la CI en 34 o en 35** (§61.1; un rojo reabre R-108); `core` y `fuzz-smoke` verdes; el resto de filas juzgadas como en el 5b (R-126). **Un rojo (§64.1):** se depura con los artefactos de la ejecución y va al director; **ninguna segunda ejecución de la matriz sin su palabra** (5e6f728 y o-3 ven la CI por primera vez) |
| 2 | Tareas 0c (merge de `main` tras el PR #4), 0d (`EngineSmokeTest`), FP-R, 1, 6–14 (fuentes fuera de la V1, la ronda 3 y la §10 de `fuentes-de-datos.md`, motor, JNI, tipos nuevos, lectores, licencia por lista, datos propios) | sí | `core`, `scripts`, `fuzz-smoke`, `build`, `reproducible` y las cinco versiones (o rojos juzgados) |
| 3 | Tareas FP-1 a FP-7 (lo que no espera; FP-5a a FP-5d) y 15–18 (control de falsos positivos, fuentes y vigilante: `korin-cli`, `data/`, `scripts/`, flujos) | **sí** (FP-5a y FP-7 tocan `android/`) | `core`, `scripts`, `lists-dry-run.yml` (Tarea 0e) verde con la puerta de salida de FP-4, flujo semanal manual; informe del ensayo de FP-6 al director |
| 4 | Tareas 19–24, 21b y 23b (textos, app, QR, cámara en `:scan`, pantalla, entradas, frase de coincidencia, emulador) | sí | las cinco versiones con las pruebas de la Tarea 24 (incluidas paridad de host, costes y la cámara: Paso 0b con la línea `camera=… devices=…` de cada fila, Paso 1c; **defecto: una fila con cámara en la que la captura no la abre**); `check_apk_manifest.py` con `CAMERA` fijado; delta de dependencias solo `zxing-android-embedded` 4.3.0 |
| 5 | Tarea 25 y la ola de correcciones | sí | CI final en las cinco versiones; lista F/R del director |

Una subida solo de documentos entre medias (p. ej. una adenda del abogado suelta) cancela por id su `android`.
**Regla del §70.1 (enmienda 66):** una subida que lleva texto sobre terceros con una lectura del abogado pendiente
(`fp0_regression.tsv`, el §4.7 nuevo, los textos nuevos de FP-7) espera esa lectura (Tarea 19); si la subida no puede
esperar, ese commit se queda fuera de ella.
**Enmienda 70:** el commit 1 de la Tarea 1b va en la **siguiente** subida, sea cual sea (§80.3; puede ser una subida
solo de documentos en cuanto esté revisado, §81.5), y su commit 2 se sube **cuando exista** (§81.3.1: no espera a la
Tarea 19). Ninguna subida lleva un artefacto o un registro con nombres del control de falsos positivos (R-143).
**§81.3.5:** la Tarea 0e va en la primera subida que la tenga lista, antes de la que lleve FP-R; desde entonces la
puerta «prueba de listas en seco verde» de las Subidas 2 y 3 la da `lists-dry-run.yml` (`lists.yml` sigue
desactivado).
**Enmienda 71 (§86.3, R-150): `fuzz-smoke` en esta tabla es una ejecución manual de `core`**, no la del push: un
push nunca lo corre (`core.yml:267`). Las puertas «`core` y `fuzz-smoke` verdes» de las Subidas 1 y 2 **no se
cumplieron** en las subidas ya hechas (ningún objetivo de fuzz del 5c ha tenido humo en la CI); tras la cuarta subida
(Tareas 6, 7, 8, 0e y de5adfb) va **un disparo manual de `core`** en esa cabeza con `fuzz_seconds` 60, leído con la
regla de las Restricciones globales, y desde ahí cada subida que toque `core/` lleva el suyo antes de darse por
verde. `core` de la subida, en cambio, sí corre en el push y tiene que salir verde con **todos** sus pasos corridos
(§86.2: un rojo temprano esconde el resto del trabajo; se informa qué no corrió). **§88.1:** la subida que lleve FP-R
da la ejecución de `lists-dry-run.yml` con sus líneas por fuente y por tipo; una línea de una fuente fuera de la V1 o
una de `malware` es defecto (FP-R Paso 4). **§88.4:** ninguna publicación manual lleva la frase de la nota de retirada
sin la prueba de FP-7 en verde en su cabeza (FP-6 Paso 5, (7)). **§89.4:** el commit de la cámara por fila
(Tarea 24 Paso 0b) va solo en su subida o como primer commit de la Subida 4, y su primera matriz se lee contra la
anterior: una fila que llega a menos comprobaciones, o 34/35 sin el pase real de `nonutf8-nd`, es defecto.

## Autorrevisión

- **Cobertura:** §2.1 entradas → T22, T23; §2.2 extracción y 20 → T5, T10; §2.3 lista → T6, T7; señales de engaño →
  T4, T7; QR no enlace → T9; QR con la cámara (§2.1, enmienda 71) → T21b, T22; §2.4 niveles, motivos, dominio real → T7, T19, T22; §2.5 límite honesto → T19, T22; §2.6
  analizadores → T7 (`analyzer_contract_…`); §3 no objetivos → restricciones, T22 (sin abrir), T24 (sin red), T21b y
  T24 Paso 1c (la cámara solo tras el toque y solo con la captura a la vista; *hasta la enmienda 71: «T21 (sin
  cámara)»*); §4 anti-objetivos → restricciones, T19, T22, T24; §5 seguridad → T2–T10 (motor, fuzz), T21 (imagen), T23
  (entradas), T20/T22/T24 (sin persistencia); §6 fuentes → T1, T11, T14–T17; §7 Rust → T2–T10, Kotlin → T20–T23; §8
  dependencias → T0, T2, T21, T21b (Paso 0); §10 confusables → T1, T4; §11 bis.1 → T10, T23; §11 bis.2 → T6; §11 bis.3 → T6, T10,
  T19, T22; §11 bis.4 → T11, T14; §11 bis.5 → T14; §11 bis.6 → T19, T21, T22; §12 → T4 (confusables), T10 (formato),
  T7 (señales), T22 (visual); §13.1 → T1, T11–T17 (menos NetAPI y ScamSniffer, fuera, y la entrada de Echap
  `websites`, Plan (ii));
  §13.2 → T18 (con la sustitución de O2); §13.3 → T1; §13.4 → T6, T8, T14, T19, T22; §13.5 (enmienda 71) → T19,
  T21b, T22, T23, T24 (Pasos 0b y 1c), T25 (Pasos 3 y 4). Deuda: 5C-01 → T18; 5C-02 → T25;
  CORE-P06/P08/P09 → T10; CORE-P28 → T11; límite 12 y o-3 (ORD-4405) → T0b. No entra (sin decisión): el dictamen
  opcional de Unit 42 (§13.3) y el punto 2 y 3 de §13.4 (Plan 6/V2 y V3).
- **Dictamen §63:** notas 1–10 y requisitos A–H, cada uno en la tarea que dicen las Notas al director; R-127 → T1
  Paso 0, T15–T17; R-128 → T6, T7, T11, T14, T19; R-129 → T24 Paso 3; R-130 → T10, T24 Paso 4; R-131 → FP-3, T18.
- **Dictamen §64:** §64.1 → T18, T24 Paso 4, T25 Paso 4, Plan de subidas; §64.2 C1–C4 → T21, C5 → T16, T17; §64.3 →
  T1, T12, T15–T17, FP-1–FP-4, FP-6; §64.4 grupo (c) → FP-1, FP-3, T15, T17; §64.6 → FP-1 a FP-6. R-132 → FP-1–FP-6;
  R-133 → FP-5, FP-6 (residuo declarado); R-134 → T21 Paso 0. NetAPI: ninguna tarea (titular, «NetAPI fuera
  definitivamente»).
- **Dictámenes §65, §66 y §68 (enmienda 65):** §65.1 → FP-R, FP-3, Tarea 1; §65.2 → FP-2, FP-4 (`--measure`), T18;
  §65.3 → FP-5a–FP-5d, T1 Paso 0 y 4, FP-6 Paso 5; §65.4 → Notas (d), (e), FP-2, FP-6; §66.2 → FP-R, T1 Paso 1, FP-1,
  FP-2, FP-6, FP-7, T16; §66.3 (1)–(6) → FP-6, FP-4, FP-4, FP-2/FP-4, FP-3, FP-4; §68.2 → T24 Pasos 0 y 1b; §68.4 →
  T25 Paso 4. R-135 → FP-R, FP-3; R-136 → FP-5b; R-137 → FP-7, FP-6. Sin IA en ninguna tarea («Nada de IA
  entonces»).
- **Dictámenes §69 y §70 (enmienda 66):** §69.1 → T1 Pasos 0 y 4, FP-5a, FP-5b, FP-5d, Restricciones globales;
  §69.2 → FP-1 Paso 1b, FP-2, FP-4, FP-6, T15; §69.3 → T1 Paso 1, FP-R Paso 3b; §69.4 → FP-7, T0d, FP-6; §69.5 →
  FP-2 ((i)), FP-5b ((j)), FP-7 ((k)), Notas ((l) retirada); §70.1 → T0c, Restricciones globales, Plan de subidas;
  §70.2 → ninguna tarea (R-139); §70.3 → FP-3, FP-7, T20, T22, Restricciones globales, Punto de revisión 8; §70.4 →
  FP-2 Paso 6, T15, T16, FP-5a, FP-6 Paso 5. R-133 → FP-6 Paso 2; R-136 → FP-5a, FP-5b, FP-5d, FP-6; R-137 y R-138 →
  FP-7; R-135 → ninguna (tipo neutro cerrado).
- **Dictamen §72 (enmienda 67):** (1) → FP-3, FP-5b, FP-7; (2) → FP-3, Restricciones globales; (3) → FP-2, T16,
  FP-3, FP-6, Notas (e) (**(3) retirado, enmienda 70**); (4) → T0c; nota de `phishing` → FP-R Paso 3b. Tipos:
  `HoldClass`/`hold_class` (FP-3) en T18.
- **Dictamen §80 (enmienda 70):** (1) → T16, FP-2, FP-3, FP-5d, FP-6, FP-R; (2) → T15, T17, FP-1, FP-3; (3) → FP-R,
  T13; (4) → T13, FP-4; (5) → FP-3, FP-4, FP-6, Restricciones globales; (6) → FP-5c, FP-5d, FP-1; (7) → FP-5b, FP-5c,
  FP-5d, T1b, FP-6; (8) → FP-1; (9) → FP-2, T15, T1b; (10) → T19; (11) → T23b; (12) → T14; §80.3 → T1b; §80.5 →
  FP-6 Paso 5, T25 Paso 4. R-143 → FP-3, FP-4, FP-6; R-144 → T23b; R-145 → T13, T25 (y fila del Plan 6); R-136 →
  FP-5c, FP-5d. Retirados con el §72.3 y el §73.3: `c02b_basis.marks`, `review_pending`, `marks_unused`,
  `over_reviewed_cap`, `subdomains_only`, `RegistrableInSubdomainsOnly`. Tipos nuevos: `check_echap` (FP-R) en
  `lists.yml`; `monthly_relation`/`watchdog` (FP-5b) en FP-5d; `knownMatchSources` (T23b).
- **Tipos (enmienda 66):** `FORMAL_ROUTE` (FP-5a) en FP-5b, FP-5d, T1; `Manifest.withheld` (FP-3) en FP-7;
  `ActiveLists.named`/`withheld` (FP-7) en T20; `MissingWhy::AbsentByManifest`, `notes` (FP-7) en T20, T22;
  `read_release` (FP-5b).
- **Tipos:** `registrable`/`chain`/`danger_rule`/`group_c_rule` (FP-1) en FP-2, FP-3; `holds()` (FP-2) en FP-3, T18;
  `--hold`/suelo (FP-3) en T18; `cross`/`output_gate`/`APP_AND_SYSTEM_HOSTS` (FP-4) en FP-6, T15–T17; `fp_report_where`
  (FP-5a) en T19, T22; `shield_detail_no_list`/`ModuleStatus.NoList` (FP-7) en T19; `kfl_contains` (FP-5b) con los
  vectores de `korin-cli`; formato de cuatro campos de la regla 7 (FP-1) en FP-5c; `DomainSet::matches_exact_entry`
  (T6) en T7; `SignalCode::UserContentHost` (T7) en T19, T20;
  `cross` (T15) en T16, T17; `CheckHeading`/`isCompleteFor` (T20) en T22; `QrRead.Busy`/`QR_QUEUE_WAIT_MS` (T21) en
  T19, T22, T24; `CheckTexts.COPY_CLEAN_ON_CAUTION` (T22, valor del dictamen de T19);
  `CheckLimits`/`ParsedUrl`/`Host` (T2) en T5, T7, T8, T10; `PublicSuffixes` (T3) en T5, T6, T7, T11;
  `skeleton`/`is_mixed_script` (T4) en T7; `CheckLists`/`ListSlot`/`TrackingParams`/`Brand` (T6) en T7–T10;
  `SignalCode`/`IssueCode`/`Level` (T7) en T9, T10, T19; `CleanOutcome` (T8) en T10; `QrSummary` (T9) en T10;
  `nativeCheck*` (T10) en T20; `CAUTION_KINDS` (T11) en T20; `QrRead` (T21) en T22; `CheckResult`/`CheckOutcome`
  (T20) en T22; `SharedInput` (T23) usa `SharedFiles` existente.
- **Puntos de revisión:** cada uno con su prueba en la tarea dueña (T2 y T24, T5, T20, T23/T5, T21, T7/T11, FP-1/FP-4,
  FP-7, y el 9, enmienda 71: T21b/T22/T24).
- **Dictamen §81:** (1) → T1b, Plan de subidas; (2) → FP-R; (3) → FP-1, FP-5c, FP-5d, T19; (4) → Restricciones
  globales, FP-3; (5) → **T0e** (R-146), FP-R, FP-1–FP-4, FP-6, T13, T16, T17, orden, Plan de subidas; (6) → T1b; (7)
  → T25; (8) → T15, FP-3; (p), (q) → T1b.
- **Tarea 1b (enmienda 70):** solo textos de la columna «Corrección»; el revisor busca la columna «Problema» en el
  diff; `unpublished_opinions_are_not_in_the_repository` con la cuarta revisión.
- **Dictamen §87 (enmienda 71):** §87.1 → T21b; §87.2 (1)–(9) → las pruebas que nombran las Notas al director, en
  T21b, T22, T23 y T24; §87.3 → T21b Paso 0 y Paso 4, Restricciones globales (Licencias), T25 Paso 4; §87.4 → T24
  Pasos 0b y 1c, T21b (fotogramas y paridad), T25 Paso 4 (D1); §87.5 → T19, T21b Paso 3b, T25 Pasos 3 y 4, orden,
  Plan de subidas. **Pliegues:** §82.2 → T0e (hecho); §85.4 → T25 Paso 3; §86.3 → Restricciones globales, Plan de
  subidas, T25 Paso 1; §88.1 → T0e, FP-R Paso 4, FP-6 Paso 5, Plan de subidas; §88.2 → Restricciones globales; §88.4 →
  FP-7, FP-6 Paso 5; revisión de la Tarea 9 (coordinador) → T9 (contraseña wifi en toda la salida; campos repetidos),
  T10 y T20 (`fields` como listas).
- **Dictamen §90 (enmienda 72):** §90.1, §90.2, §90.3 y §90.4 → orden; §90.4 (1) y §90.5 → Plan de subidas; ninguna
  tarea cambia de contenido.
- **Dictámenes §93 y §94 (enmienda 73):** §93.1 → spec §2.3, §3, §10, T10b, T14, FP-4; §93.2 → T10b, T14, T24,
  T25; §93.3 → orden, T19, T20, T22, T24; §93.4 → T15, orden; §94.1 → Restricciones globales, FP-7, T22; §94.2,
  §94.3, §94.4 → T19, T22, T23b, FP-7; §94.5 → FP-5c, FP-5d (pendiente del abogado); nota de T7 → FP-5b, FP-6. Tipos
  nuevos: `Brand.names`/`names_cased`, `item_spans`, `fold_for_match`, `MessageContext`, `MessageAnalyzer`,
  `AskClass`, `SignalCode::{BrandNamedElsewhere, BrandInPath, AsksAction}` (T10b) en T19, T20, T22;
  `manifestSources` (T23b) en T22; `MUST_HAVE_SHORTENERS` (FP-4) en T14. **§95:** §95.1 → cabecera, spec, T10b,
  T14, T24; §95.2 → T10b, T19; §95.3 → T14; §95.4 → FP-1, FP-4, FP-5b, FP-5c, FP-5d, T15, T19, T25, notas de
  historia; §95.5 → T15. Tipos: `watchdog_relisted` (FP-5b) lee `retirada_relisted` (FP-5c) y la línea de FP-5d.
  **§96:** (1) T10b, T14, FP-4; (2)–(3) FP-5b, FP-5c, FP-5d; (4)–(6), (9) T10b (y T14 en (5)–(6)); (7) T10b, T19,
  T22; (8) orden. `read_release` (FP-5b) lee `retirada_relisted`, `retirada_lines` y `retirada_relisted_since` que
  escribe FP-5c en `source-counts.json`; `MUST_HAVE_BRANDS` (T14) en T10b.
- **Dictámenes §91 y §92 (correcciones de la enmienda 72):** §91.1 → Plan de subidas (y orden, carril L); §91.2 →
  Restricciones globales; §92.1 → T21b Paso 0, T25; §92.2 (1)–(7) → T21b, una prueba por condición; §92.3 → T21b
  (R8, manifiesto, licensee); §92.4 → orden, T19, Plan de subidas, T21b, T25 Paso 4. La 21b cambia por orden del
  director.
- **Tipos (enmienda 71):** `IssueCode::WifiPasswordHoldsAddress` (T9, §89.3) en T10, T19, T20, T22; `classify_qr` con
  `psl` (T9) en T10; `LiveQrResult`/`LiveQrScan`/`LIVE_QR_MAX_BYTES`/`liveQrResultOf` (T21b) en T22;
  `ScanCaptureActivity` y sus `RESULT_*` (T21b) en T22 (prueba), T23 (prueba), T24; `processNameCheck` (T21b) en
  `FileAnalyzerServiceTest`; `QrInfo.fields: Map<String, List<String>>` (T20) del JSON de T10 (`"fields"` con listas)
  y de `QrSummary.fields` (T9, claves repetidas hasta 5).
- **Proporción:** firmas, reglas, valores y nombres de prueba; ningún cuerpo de función.
