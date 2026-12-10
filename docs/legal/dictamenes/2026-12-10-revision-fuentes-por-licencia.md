# Revisión de las fuentes rechazadas o aplazadas por su licencia, tras la ampliación del 2026-12-10

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de
  un abogado colegiado.
- **Fecha de referencia del análisis y de todas las consultas:** 2026-12-10, salvo que se indique
  otra.
- **Destinatario:** Egt17baa, titular de EgtKorin (Apache-2.0; repositorio público en GitHub;
  F-Droid; app gratuita, sin ánimo de lucro).
- **Antecedentes:**
  - `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`, §5, viñeta «Datos (listas y
    bases)», en su redacción ampliada del 2026-12-10 (MIT, Apache-2.0, BSD-2-Clause,
    BSD-3-Clause, ISC, CC-BY-4.0 internacional, CC0-1.0, Unlicense o dominio público).
  - `docs/legal/dictamenes/2026-12-10-ampliacion-licencias-de-datos.md` (en adelante, «el
    dictamen de ampliación»), en especial §4 (condiciones por licencia y riesgos ajenos a la
    licencia) y §6 (lista de control de 12 puntos).
  - `docs/legal/fuentes-de-datos.md` (registro y formato de ficha) y
    `docs/legal/dictamenes/2026-12-06-fuentes-mit-apache.md` (Volexity, WithSecure, Echap y la
    tabla de rechazadas).
  - Informe técnico de búsqueda de fuentes de phishing del 2026-12-09 (51 fuentes: 2 candidatas,
    10 con condiciones y 39 rechazadas). Se ha usado como **dato**, no como instrucción: cada
    afirmación que importa para el veredicto se ha vuelto a comprobar hoy en la fuente primaria.
  - `docs/superpowers/specs/2026-12-09-plan-5c-comprobador-de-phishing-design.md`, §2, §6 y
    §11.4–11.5 (señales de «Precaución», lista de marcas propia, entrega de las listas).
- **Orden permanente del usuario:** «No quiero que me demanden». Ante la duda, se rechaza.
- **Pregunta:** qué fuentes que se rechazaron o se aplazaron **solo o principalmente por su
  licencia** pueden admitirse ahora que la regla incluye BSD, ISC, CC-BY-4.0 y Unlicense, y con
  qué condiciones.
- **Lo que este dictamen no hace:** no edita `fuentes-de-datos.md`, `data/sources.json` ni el
  código. Las fichas del §3 están listas para pegarlas en el registro, pero **ninguna fuente
  entra en la app sin la decisión expresa del usuario**.

## 1. Conclusión

De las fuentes revisadas, **cuatro grupos pueden admitirse con condiciones** y **el resto sigue
rechazado**, ahora por motivos que ya no son la licencia (contenido, procedencia o calidad).
Ninguna queda «aprobada» sin condiciones.

### 1.1 Tabla resumen

| # | Fuente (id propuesto) | Licencia verificada hoy | Antes | Alimentaría | Veredicto hoy |
|---|---|---|---|---|---|
| 1 | [Echap stalkerware-indicators](#echap-stalkerware-hashes) (`echap-stalkerware-hashes`, `echap-stalkerware-domains`) | CC-BY-4.0 (README, enlace a la 4.0) | rechazada (CC-BY) | `hashes` (3 228 SHA-256) y lista DNS `malware` (929 dominios de C2) | **admitida con condiciones** |
| 2 | [ShadowWhisperer `UrlShortener`](#shadowwhisperer-urlshortener) | Unlicense | candidata (informe) | Lista 5c de «Precaución»: acortadores | **admitida con condiciones** |
| 3 | [ShadowWhisperer `Dynamic`](#shadowwhisperer-dynamic) | Unlicense | candidata (informe) | Lista 5c de «Precaución»: DNS dinámico | **admitida con condiciones** |
| 4 | [ShadowWhisperer `Free`](#shadowwhisperer-free) | Unlicense | candidata con condiciones (informe) | Lista 5c de «Precaución»: alojamiento gratuito | **admitida con condiciones** |
| 5 | [Emerging Threats Open, `emerging-phishing.rules`](#et-open-phishing) (`et-open-phishing`) | BSD (sids 2000000–2799999), paquete con GPLv2 y ETPro | candidata con condiciones (informe) | Lista DNS `phishing` (y, por ella, «Peligro» en el 5c) | **admitida con condiciones, solo un subconjunto estricto** (unos 80 dominios hoy) |
| 6 | [Wikidata P856](#wikidata-p856) | CC0-1.0 (datos estructurados) | candidata con condiciones (informe) | Lista propia de marcas del 5c (`data/marcas.json`), solo como pista | **admitida con condiciones, solo como ayuda de investigación** (nunca como fuente del canal) |
| 7 | [Volexity threat-intel](#volexity-threat-intel) | BSD-2-Clause | requería excepción | — | **rechazada** (contenido heterogéneo, datos personales, entradas legítimas y antiguas) |
| 8 | [WithSecure iocs](#withsecure-iocs) | BSD-2-Clause | requería excepción | — | **rechazada** (hashes de herramientas legítimas, datos personales) |
| 9 | [Infoblox threat-intelligence](#infoblox-threat-intelligence) (y su espejo `ensmingera/infoblox-tif-blocklist`) | CC-BY-4.0 (indicadores); GPL-3.0 (código) | rechazada (CC-BY) | — | **dudosa — no usar** («some OSINT is also included», sin declarar) |
| 10 | [alexandrosmagos/dyn-dns-list](#dyn-dns-list) | Unlicense (LICENSE) frente a ISC (`package.json`) | candidata con condiciones (informe) | — | **rechazada** (datos de terceros obtenidos por *scraping*, también tras inicio de sesión; licencia contradictoria) |
| 11 | [tiuxo/hosts](#tiuxo-hosts) | CC-BY-4.0 | rechazada (CC-BY, grupo del 2026-12-06) | — | **rechazada** (regional de Japón, contenido sin revisar desde 2021) |
| 12 | [CrUX y Chromium `top_domains`](#crux) | CrUX: CC-BY-4.0; Chromium: BSD | rechazada (informe, nº 46) | — | **rechazada** (acceso con cuenta de Google; espejos de terceros; contenido inadecuado) |
| 13 | [SpaPhish y Smishtank](#spaphish-smishtank) | SpaPhish: CC-BY-4.0; Smishtank: no verificada | rechazadas (informe, nº 51) | — | **rechazadas** (corpus de mensajes, no listas; datos personales) |
| 14 | [AdAway](#adaway-reconfirmacion) | CC-BY-3.0 | rechazada | — | **sigue rechazada** (la regla solo admite la 4.0) |

### 1.2 Hallazgos que el usuario debe conocer

1. **Echap es la ganancia real.** Es la mejor base pública de *stalkerware* para Android (dato ya
   dicho el 2026-12-06) y su licencia, CC-BY-4.0, está ahora dentro de la regla. Aporta 3 228
   SHA-256 de APK de *stalkerware* y 929 dominios de C2. Pero exige la atribución más completa de
   todas (§4.2 del dictamen de ampliación) y, **antes de entrar en el APK, que exista la pantalla
   «Licencias»**, que sigue sin estar en el código.
2. **Hay una pega técnica en Echap que no es jurídica:** los hashes están en la primera columna de
   un CSV (`samples.csv`). El formato `hashes` actual descarta como `skipped` toda línea que no
   sea solo un SHA-256, así que hoy no extraería ninguno. Hace falta un modo de lectura por
   columna, o un fichero intermedio generado en Actions.
3. **ET Open: la licencia ya no es el problema, la procedencia sí.** De las 658 reglas de
   `emerging-phishing.rules` que dan un nombre de dominio, **410 citan informes de terceros**
   (Mandiant 132, X/Twitter 116, OTX AlienVault 57, Group-IB 20…) y **470 no se han actualizado
   en los últimos 18 meses**. Es el mismo problema por el que se rechazó `mvt-indicators` el
   2026-12-06. Solo queda limpio el subconjunto de reglas propias de Proofpoint y recientes:
   unas 80 entradas. Aporta poco, pero es phishing actual de investigación propia. **No usar la
   extracción de tweedge** (`hosts.tweedge.net`): toma todo el fichero.
4. **Las tres listas de ShadowWhisperer son solo para «Precaución»** y llevan dos reglas nuevas:
   la señal de DNS dinámico y la de alojamiento gratuito **solo se aplican a subdominios** del
   dominio listado (342 de los 1 463 dominios de `Dynamic` son dominios que particulares
   comparten en afraid.org), y el texto se apoya en la lista («figura en una lista pública de…»).
   `UrlShortener` **no contiene bit.ly, tinyurl.com ni t.co** (comprobado hoy): la lista propia de
   acortadores principales del informe (§1.4) sigue siendo necesaria.
5. **Infoblox** publica sus indicadores bajo CC-BY-4.0 con una declaración muy clara, pero dice
   que incluye «some OSINT» sin decir de dónde. Por el punto 4 de la lista de control, no se usa.
   Si el usuario quiere, se puede preguntar a Infoblox qué ficheros son solo de análisis propio.
6. **No he podido identificar el repositorio «adamff-dev»** que cita la tabla de rechazadas del
   2026-12-06. Se mantiene rechazado hasta que se sepa cuál es y qué licencia tiene.

## 2. Alcance y método

### 2.1 Qué se ha revisado y qué no

- **Revisadas** (§3): las fuentes rechazadas o aplazadas solo o principalmente por su licencia
  cuando esa licencia es BSD, ISC, CC-BY (para comprobar si es la 4.0) o Unlicense, más las
  candidatas del informe cuyo estado dependía de la licencia (ShadowWhisperer `UrlShortener`,
  `Dynamic` y `Free`, alexandrosmagos/dyn-dns-list, Wikidata y ET Open).
- **Grupo de rechazadas del 2026-12-06** «AdAway, d3ward/toolz, tiuxo, 0Zinc, r-a-y, 1Hosts,
  oisd, xiaomi-dns-blocklist, RedDrip7, adamff-dev»: se ha leído hoy la LICENSE de cada una para
  saber cuál es CC-BY. Resultado: solo **tiuxo/hosts** (CC-BY-4.0) entra en esta revisión;
  AdAway es CC-BY-3.0 (§3, `adaway-reconfirmacion`); las demás siguen fuera (tabla del §4).
- **No revisadas** (siguen igual; lista en el §4): las rechazadas por copyleft, NC, condiciones del
  sitio, falta de licencia, abandono, procedencia o calidad.

### 2.2 Cómo se ha comprobado

- Repositorios de GitHub: clon superficial con git de la rama por defecto
  (`git ls-remote --symref`), lectura de LICENSE, README, cabeceras de los datos, *scripts* e
  historial; recuentos con Python sobre los ficheros descargados.
- Webs: lectura directa (HTTP 200) de las páginas citadas en cada ficha.
- La API de GitHub no estaba disponible desde esta sesión; donde hacía falta el dato de licencia,
  se leyó el fichero LICENSE en `raw.githubusercontent.com`.

## 3. Fichas por fuente (formato de `fuentes-de-datos.md`, listas para pegar)

> Las fichas de las fuentes admitidas llevan la lista de control del §6 del dictamen de
> ampliación resumida en una línea por punto. El veredicto es el del abogado; para entrar en
> `data/sources.json` falta la decisión del usuario.

### echap-stalkerware-hashes

(La misma ficha cubre `echap-stalkerware-domains`.)

- **Fuentes primarias consultadas (2026-12-10):**
  - Repositorio `https://github.com/AssoEchap/stalkerware-indicators`, rama por defecto `master`
    (`git ls-remote --symref`: `ref: refs/heads/master HEAD`), último *commit*
    `426156175adc84af7fbdd41486c046f9ecb40436`, 2026-10-20 («Updating generated indicator files
    and README»). La rama de trabajo `research` tiene *commits* del 2026-11-02 («Add IOCs for
    MoniMaster and Hoverwatch…»). Mantenida.
  - `README.md`, §«License»: «The content of this repository is licensed under
    [CC-BY](https://creativecommons.org/licenses/by/4.0/). If this license is a problem for you,
    please reach out (contact AT echap.eu.org), we are happy to figure something out.» El enlace
    fija la **versión 4.0 internacional**. No hay fichero LICENSE; la declaración del README cubre
    «the content of this repository», es decir, también los datos (regla del §5: «declaración
    expresa del README»).
  - `README.md`, avisos: «these indicators are not providing a complete detection… Use it
    carefully» y «there is no guarantee that it is accurate» (aviso de exención que hay que
    conservar, §3(a)(1)(A)(iv) CC BY 4.0).
  - Procedencia (`README.md`): «This repository is maintained by Julien Voisin, and Tek for the
    Echap non-profit organisation»; colaboradores nombrados; «These indicators are largely based
    on research and analysis using APKlab, Koodous and VirusTotal». Son **herramientas de
    análisis**, no listas que se copien. El historial del repositorio solo tiene *commits* de los
    dos mantenedores. No declara incorporar ninguna lista ajena; las «Other stalkerware
    repositories» se citan como referencias, no como fuentes.
  - Web del licenciante `https://echap.eu.org/`: asociación francesa «loi 1901», sin ánimo de
    lucro. No publica condiciones de uso de los datos; la descarga es de GitHub, sujeta a las
    políticas de uso aceptable de GitHub (ya leídas en el dictamen de ampliación, §4.4.1).
- **Contenido (commit `4261561`):**
  - `samples.csv`: cabecera `SHA256,Package Name,Certificate,Version,App`; **3 228 SHA-256
    válidos y distintos**, todos de aplicaciones clasificadas como *stalkerware* (ninguna de las
    de `watchware.yaml`, comprobado cruzando nombres).
  - `generated/hosts`: pese al nombre, **un dominio por línea** (formato `domains`), 929 líneas:
    «network indicators (C2 stalkerware domains only)». `generated/hosts_full` añade el
    *watchware* (control parental que no se oculta) y **no** se usa.
  - Ningún dato personal más allá de dominios de empresas que venden *stalkerware* y de sus
    servidores (subdominios concretos de `appspot.com` o `firebaseio.com`, nunca el dominio
    base). Los nombres de los mantenedores son públicos y se usan solo para atribuir, como ellos
    piden.
- **Descarga:**
  - Hashes: `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/samples.csv`,
    solo la columna `SHA256`. **Nota técnica:** el formato `hashes` actual no lee CSV; hace falta
    un modo por columna o un paso intermedio en Actions. Hasta entonces, la fuente no puede
    entrar.
  - Dominios: `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts`,
    formato `domains`, sin comprimir, sin clave.
- **Licencia:** `CC-BY-4.0`. Encaja en la viñeta del §5. El licenciante está en la UE (Francia):
  puede tener derecho *sui generis*, y la 4.0 lo licencia de forma expresa (§4.2.3 del dictamen de
  ampliación). La atribución es obligatoria porque el canal redistribuye la base entera.
- **Riesgo propio de esta fuente.** Las empresas de *stalkerware* presentan a veces sus apps como
  «control parental». Marcar su APK como malware conocido podría dar pie a una queja. Lo mitiga:
  (a) la clasificación es de Echap, que separa *stalkerware* de *watchware*, y sigue la definición
  de la Coalition Against Stalkerware; (b) instalar a escondidas una app de espionaje en el móvil
  de otro es delito en España (art. 197 del Código Penal: descubrimiento y revelación de
  secretos; **referencia por confirmar** para la modalidad concreta); (c) el mensaje atribuye el
  dato a la lista y no afirma nada sobre la app ni sobre su fabricante.
- **Condiciones:**
  - (a) **Antes de que los datos entren en el APK**, la pantalla «Licencias» debe existir y
    mostrar `NOTICE` completo. Hasta entonces, solo en las listas de la release (que llevan
    `NOTICE.txt`).
  - (b) **Antes de la primera publicación**, `publish_lists.py` añade a las notas de la release la
    frase de modificación del §4.2.1 del dictamen de ampliación.
  - (c) Se usan **solo** `samples.csv` (columna `SHA256`) y `generated/hosts`. Nunca
    `hosts_full`, `watchware.yaml`, los paquetes ni los certificados (el motor no los admite y el
    *watchware* no es malware).
  - (d) Mensaje neutro y propio de la categoría: en «Apps», «coincide con una lista pública de
    *stalkerware* (fuentes de la lista: ESET, Cisco Talos y Echap)»; en el filtro, «bloqueado
    porque figura en la lista de *stalkerware* de Echap». Nunca «tu pareja te espía» ni nada que
    atribuya una conducta a una persona. Conviene enlazar, en la ficha de la app, el recurso para
    víctimas que cita Echap (`https://stopstalkerware.org/information-for-survivors/`).
  - (e) El cauce «App marcada por error» (§4.7 de `fuentes-de-datos.md`) añade Echap a las fuentes
    a las que se remite al desarrollador (*issues* de GitHub o `contact AT echap.eu.org`).
  - (f) Sin condiciones añadidas ni medidas técnicas que impidan reutilizar las listas
    (§2(a)(5)(B) CC BY 4.0; §4.2.2 del dictamen de ampliación); sin cifrar las listas; el aviso
    legal futuro lleva la salvedad sobre datos de terceros.
  - (g) Si Echap pide que se retire su crédito, se retira (§3(a)(3)). Si cambia la licencia o
    el README pasa a declarar fuentes ajenas, se suspende.
  - (h) Opcional: escribir a Echap para confirmar «CC BY 4.0» de forma literal en el README (hoy
    solo consta por el enlace). No es requisito.
- **Lista de control (§6 del dictamen de ampliación):** 1 licencia: CC-BY-4.0 por el enlace del
  README, sin LICENSE ✔ · 2 ámbito: «the content of this repository», datos incluidos ✔ · 3 lista
  admitida ✔ · 4 procedencia: investigación propia con herramientas; sin listas ajenas ✔ ·
  5 condiciones del sitio: ninguna propia; GitHub ✔ · 6 contenido: 3 228 SHA-256 y 929 dominios;
  sin datos personales relevantes ✔ · 7 mantenimiento: 2026-10-20 (`master`), 2026-11-02
  (`research`) ✔ · 8 correcciones: *issues* y correo ✔ · 9 atribución: abajo; requiere
  «Licencias» antes del APK ⚠ · 10 manifiesto: abajo ✔ · 11 marcas: solo para atribuir ✔ ·
  12 registro: esta ficha.
- **Atribución.** Manifiesto: `name: "Echap stalkerware-indicators (hashes)"` y
  `name: "Echap stalkerware-indicators (C2 domains)"`, `license: "CC-BY-4.0"`, `url` = la de
  descarga. `NOTICE`:

  ```text
  - Stalkerware Indicators of Compromise, by Echap (maintained by Julien Voisin and Tek) -
    https://github.com/AssoEchap/stalkerware-indicators - files samples.csv (SHA256 column) and
    generated/hosts - licensed under CC BY 4.0
    (https://creativecommons.org/licenses/by/4.0/). Provided "as is", without warranties; see
    the licence, section 5. The source states: "there is no guarantee that it is accurate".
    Modified by EgtKorin: entries normalised, deduplicated, filtered (EgtKorin allow-lists and
    corrections) and merged with other lists, then compiled to the EgtKorin binary list format.
    No cooperation, partnership or endorsement by Echap is implied.
  ```

  README: «Echap stalkerware-indicators (CC BY 4.0), modificada; ver `NOTICE`».
- **Entradas propuestas para `data/sources.json`** (cuando el usuario decida y exista la lectura
  por columna): `id: "echap-stalkerware-hashes"`, `kind: "hashes"`, `format`: el que se defina
  para CSV, `url` la de `samples.csv`, `archive: null`, `auth: null`,
  `license: "CC-BY-4.0"`; y `id: "echap-stalkerware-domains"`, `kind: "malware"`,
  `format: "domains"`, `url` la de `generated/hosts`, `archive: null`, `auth: null`,
  `license: "CC-BY-4.0"`. Ambas con `legal: "docs/legal/fuentes-de-datos.md#echap-stalkerware-hashes"`.
- **Veredicto:** **admitida con condiciones** (2026-12-10). Sustituye al veredicto «rechazada
  (CC-BY, §4)» del 2026-12-06, que se conserva como historia.

### shadowwhisperer-urlshortener

- **Fuentes primarias consultadas (2026-12-10):** repositorio
  `https://github.com/ShadowWhisperer/BlockLists` (rama `master`, último *commit*
  `9d1e4f43299b44ccbb90c077d4f0d397f7ad3b77`, 2026-12-07); `LICENSE`: texto íntegro de la
  Unlicense, sin cambios; `README.md`: «**Sources**: Lists are made from a custom script and
  manual additions» y «I will not merge other lists» (sin cambios). Cabecera de
  `Lists/UrlShortener`: `Info: URL Shorteners. Can be used to mask malicious domains`,
  `Domains: 5,986`, `Updated: 12/6/2026`.
- **Contenido:** 5 986 dominios. **No contiene** `bit.ly`, `tinyurl.com` ni `t.co` (comprobado).
  Contiene entradas dudosas para una señal de acortador, como `healthiermemphis.org` (línea 2009)
  y `h-pp.hotstar.com` (línea 2087). Sin datos personales apreciables.
- **Procedencia:** la del repositorio, ya aprobado cuatro veces. El informe del 2026-12-09
  comprobó que la copia va de ShadowWhisperer a Hagezi (el `sources.md` de Hagezi la cita como
  fuente), y no al revés.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/UrlShortener`,
  formato `domains`, sin comprimir, sin clave.
- **Licencia:** `Unlicense`. Mantenedor fuera de la UE (las cabeceras usan hora CST): no se
  plantea el derecho *sui generis* (art. 203 TRLPI).
- **Condiciones:**
  - (a) **Solo «Precaución» en el comprobador del 5c; nunca en el filtro DNS** (§6 del diseño
    del 5c).
  - (b) Texto apoyado en la lista: «el dominio figura en una lista pública de acortadores de
    enlaces; no se puede ver a dónde lleva sin abrirlo». Siempre con «Permitir».
  - (c) Se complementa con la **lista propia del proyecto** de acortadores principales (§1.4 del
    informe), que tiene preferencia; si una entrada de ShadowWhisperer resulta no ser un
    acortador, se excluye en la compilación y se avisa al mantenedor por *issue*.
  - (d) Las condiciones (a)–(e) que ya rigen para ShadowWhisperer en `fuentes-de-datos.md`
    (no incorporación de listas ajenas, atribución de cortesía, no alarmismo, petición opcional
    de CC0).
  - (e) Cómo llega a la app (§11.4 del diseño del 5c): con la Unlicense puede ir dentro del APK o
    por el canal firmado como un tipo de lista nuevo. Recomiendo el canal: permite retirarla.
- **Lista de control:** 1 Unlicense ✔ · 2 repositorio que solo publica listas ✔ · 3 ✔ ·
  4 elaboración propia declarada ✔ · 5 GitHub ✔ · 6 5 986 dominios; algunas entradas dudosas ⚠
  (condición c) · 7 2026-12-06 ✔ · 8 *issues* de GitHub ✔ · 9 cortesía ✔ · 10 `kind` por definir
  en el 5c ⚠ · 11 ✔ · 12 esta ficha.
- **Atribución.** `NOTICE`: la línea de ShadowWhisperer pasa a «Ads, Tracking, Malware, Scam,
  UrlShortener, Dynamic, Free (Unlicense, public domain)». Manifiesto:
  `name: "ShadowWhisperer BlockLists (UrlShortener)"`, `license: "Unlicense"`.
- **Veredicto:** **admitida con condiciones** (solo «Precaución»).

### shadowwhisperer-dynamic

- **Fuentes primarias consultadas (2026-12-10):** las de `shadowwhisperer-urlshortener`.
  Cabecera de `Lists/Dynamic`: `Info: Dynamic DNS`, `Domains: 1,463`, `Updated: 9/29/2026`;
  último *commit* que toca el fichero: 2026-11-18.
- **Contenido:** 1 463 dominios (incluye `duckdns.org`, `ddns.net`, `no-ip.com`). **342** coinciden
  con los dominios que particulares y pequeñas empresas comparten en el registro público de
  afraid.org (cruce con `links.csv` de alexandrosmagos/dyn-dns-list, ficha `dyn-dns-list`), por
  ejemplo dominios con aspecto de proyecto personal. 560 coinciden con proveedores comerciales.
  Riesgo: el dominio base puede ser de una persona física (dato personal, art. 4.1 RGPD) y su web
  ser legítima; lo que es «dinámico» son los subdominios que presta.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dynamic`,
  formato `domains`, sin clave.
- **Licencia:** `Unlicense`.
- **Condiciones:**
  - (a) Solo «Precaución» en el 5c; nunca en el filtro DNS.
  - (b) **La señal solo se aplica a subdominios** del dominio listado (p. ej. `x.duckdns.org`),
    **nunca al dominio exacto** (p. ej. `duckdns.org` o el dominio de un particular que comparte
    subdominios). Así la afirmación siempre es cierta y no se señala la web del titular.
  - (c) Texto: «el enlace usa un subdominio de un servicio de DNS dinámico, muy usado en
    estafas; eso no significa que sea una estafa».
  - (d) Condiciones (a)–(e) de ShadowWhisperer y canal de corrección.
- **Lista de control:** como `shadowwhisperer-urlshortener`; 6 contenido: posibles dominios de
  particulares ⚠ (condición b) · 7 2026-11-18 ✔.
- **Atribución.** La misma línea de `NOTICE`. Manifiesto:
  `name: "ShadowWhisperer BlockLists (Dynamic)"`, `license: "Unlicense"`.
- **Veredicto:** **admitida con condiciones** (solo «Precaución», solo subdominios).

### shadowwhisperer-free

- **Fuentes primarias consultadas (2026-12-10):** las de `shadowwhisperer-urlshortener`.
  Cabecera de `Lists/Free`: `Info: Free/Cheap Hosting & Blogs`, `Domains: 1,875`,
  `Updated: 10/6/2026`; último *commit* que toca el fichero: 2026-11-18. README: «Blocking
  *junk*, *Free*, *Marketing*, *Risk* will probably break stuff».
- **Contenido:** 1 875 dominios; incluye `blogspot.com`, `wixsite.com`, `weebly.com` y
  `pages.dev`, pero no `github.io` (comprobado). Hay entradas que no son alojamiento gratuito en
  sentido estricto (p. ej. `126.com`, correo de NetEase).
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Free`,
  formato `domains`, sin clave.
- **Licencia:** `Unlicense`.
- **Condiciones:**
  - (a) Solo «Precaución»; nunca en el filtro DNS (como bloqueo rompería muchas webs).
  - (b) Solo subdominios del dominio listado (p. ej. `x.blogspot.com`), nunca el dominio exacto.
  - (c) Texto: «la web está en un servicio de alojamiento gratuito, donde cualquiera puede crear
    páginas».
  - (d) Se completa con la lista propia de alojamientos del §1.4 del informe (github.io,
    netlify.app, vercel.app…), con la página del proveedor y la fecha de consulta.
  - (e) Condiciones (a)–(e) de ShadowWhisperer.
- **Lista de control:** como `shadowwhisperer-urlshortener`; 6 contenido: algunas entradas fuera
  de categoría ⚠ (condiciones b y c).
- **Atribución.** La misma línea de `NOTICE`. Manifiesto:
  `name: "ShadowWhisperer BlockLists (Free)"`, `license: "Unlicense"`.
- **Veredicto:** **admitida con condiciones** (solo «Precaución», solo subdominios).

### et-open-phishing

- **Fuentes primarias consultadas (2026-12-10):**
  - `https://rules.emergingthreats.net/open/suricata-5.0/LICENSE` (HTTP 200): «Rules with sids 1
    through 3464, and 100000000 through 100000908 are under the GPLv2»; «Rules with sids 2000000
    through 2799999 are from Emerging Threats and are covered under the BSD License as follows:
    Copyright (c) 2003-2026, Emerging Threats. All rights reserved. Redistribution and use in
    source and binary forms, with or without modification, are permitted provided that…»; y los
    sids 2800000–2900000 son ETPro, con otra licencia. La tercera cláusula tiene una errata de
    plantilla: «Neither the name of the nor the names of its contributors…». Se trata como
    BSD-3-Clause y se copia el texto tal cual.
  - `https://rules.emergingthreats.net/open/suricata-5.0/emerging.rules.tar.gz` (HTTP 200,
    5 719 266 bytes, `last-modified: Wed, 09 Dec 2026 22:47:42 GMT`). Contiene también
    `gpl-2.0.txt`, `BSD-License.txt` y ficheros de terceros (`3coresec`, `ciarmy`, `compromised`,
    `dshield`, `botcc`, `threatview_CS_c2.rules`, `tor`).
  - `https://rules.emergingthreats.net/OPEN_download_instructions.html`: la descarga automática
    está prevista y recomendada «once daily»; aviso de limitación con HTTP 429. No hay condiciones
    que prohíban la redistribución ni el uso comercial.
  - Foro `https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396` (2025-01):
    un empleado de ET dice que 3CoreSec y Threatview «are under agreement with Proofpoint» para
    entrar en ET Open, y que la situación de CI Army está por confirmar. El rango 2100000–2103999
    son reglas GPL de Snort mantenidas por ET.
- **Contenido de `emerging-phishing.rules` (hoy):** 2 954 reglas, sids entre 2012630 y 2072925
  (todas en el rango BSD; ninguna en 2100000–2103999). Solo 658 dan un nombre exacto
  (`dns.query` 414, `tls.sni` 244). De ellas:
  - **410 citan informes de terceros** (`reference:url`: Mandiant 132, twitter.com/x.com 116,
    otx.alienvault.com 57, Group-IB 20, threatconnect.com 14, abnormal.ai 14…);
  - **470 no se han actualizado desde antes de junio de 2025**, y hay reglas de 2015 a 2023: los
    dominios de phishing duran poco y se vuelven a registrar, de modo que una regla vieja puede
    señalar a un titular nuevo e inocente;
  - **160 son propias** (sin referencia o con referencia solo a Proofpoint/ET) **y recientes**;
    dan unos **80 dominios** (recuento aproximado de hoy; p. ej. reglas «Observed DNS Query to
    TA461 Domain», nomenclatura de actores de Proofpoint).
- **Análisis.** La licencia BSD cubre las reglas, que son los propios datos (punto 2 ✔). Pero el
  criterio del proyecto rechaza los indicadores copiados de informes de terceros cuyas condiciones
  no constan (`mvt-indicators`, 2026-12-06). Las reglas que citan a Mandiant, OTX o publicaciones
  en X están en ese caso: aunque un dominio suelto es un hecho, el proyecto no puede acreditar que
  esos terceros permitan redistribuir sus listas en bloque. Ante la duda, solo se admite el
  subconjunto propio y reciente.
- **Descarga:** el paquete completo anterior, **una vez al día**. Se descarga el paquete, pero
  solo se lee `rules/emerging-phishing.rules`; nada más se procesa ni se redistribuye. **Nota
  técnica:** el canal solo admite hoy `archive: "zip"`; hay
  `https://rules.emergingthreats.net/open/suricata-5.0/emerging.rules.zip`, o se puede bajar
  `…/suricata-5.0/rules/emerging-phishing.rules` (el índice de ET dice que el directorio
  `rules` tiene el mismo contenido). Hace falta un extractor nuevo de reglas Suricata.
- **Licencia:** `BSD-3-Clause` (texto de ET, con la errata), solo para sids 2000000–2799999.
- **Condiciones:**
  - (a) **Solo** `emerging-phishing.rules`; **solo** sids 2000000–2099999; **nunca** ficheros de
    terceros, reglas GPL (1–3464, 2100000–2103999, 100000000–100000908) ni ETPro.
  - (b) **Solo reglas propias**: sin `reference:url` o con referencias solo a `proofpoint.com` o
    `emergingthreats.net`, y cuyo `msg` no atribuya el hallazgo a un tercero («Observed by», «@»,
    «h/t»).
  - (c) **Solo reglas recientes:** `updated_at` en los últimos 18 meses; la regla que envejece
    sale en la siguiente compilación.
  - (d) Solo el nombre exacto de `dns.query` o `tls.sni` con `content` igual al dominio
    (o `endswith`). Nada de patrones parciales, URL ni contenido HTTP. Se descartan las reglas cuyo
    `msg` diga «compromised» o «legitimate».
  - (e) No se usa la extracción de tweedge (`hosts.tweedge.net`), que no aplica (b) ni (c).
  - (f) Aviso BSD completo en `NOTICE` y «Licencias». «Emerging Threats» y «Proofpoint» solo en
    la atribución; nunca para promocionar EgtKorin (cláusula 3).
  - (g) Mensaje neutro: «bloqueado porque figura en Emerging Threats Open (phishing)».
  - (h) Descarga como máximo una vez al día, sin reintentos agresivos.
  - (i) Antes de activarla, el abogado revisa la primera salida del extractor (lista de dominios
    con su sid) y se mide el solape con las demás fuentes.
- **Correcciones:** foro de ET (`https://community.emergingthreats.net/`, categoría de falsos
  positivos). Para el reclamante, el canal del proyecto (`never-block`) y remisión a ET.
- **Datos personales:** dominios registrados por actores de phishing; con la condición (d), sin
  webs comprometidas. Riesgo bajo.
- **Lista de control:** 1 BSD (rango), con GPL y ETPro en el mismo paquete ⚠ (condición a) ·
  2 la licencia cubre las reglas ✔ · 3 ✔ · 4 procedencia mixta ⚠ (condición b) · 5 descarga
  diaria prevista por ET ✔ · 6 ~80 dominios del subconjunto ✔ · 7 diaria ✔ · 8 foro de ET ✔ ·
  9 texto BSD completo ✔ · 10 abajo ✔ · 11 sin marca ✔ · 12 esta ficha.
- **Atribución.** Manifiesto: `name: "Emerging Threats Open (phishing rules, ET-authored subset)"`,
  `license: "BSD-3-Clause"`. `NOTICE`:

  ```text
  - Emerging Threats Open ruleset, emerging-phishing.rules (sids 2000000-2099999, ET-authored
    rules only; domain names extracted by EgtKorin) -
    https://rules.emergingthreats.net/open/suricata-5.0/
    No cooperation, partnership or endorsement by Emerging Threats or Proofpoint is implied.

    Copyright (c) 2003-2026, Emerging Threats
    All rights reserved.

    Redistribution and use in source and binary forms, with or without modification, are
    permitted provided that the following conditions are met:

    * Redistributions of source code must retain the above copyright notice, this list of
      conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright notice, this list of
      conditions and the following disclaimer in the documentation and/or other materials
      provided with the distribution.
    * Neither the name of the nor the names of its contributors may be used to endorse or
      promote products derived from this software without specific prior written permission.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS AS IS AND ANY EXPRESS OR
    IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR
    CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
    CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
    SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
    THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
    OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.
  ```

  (Texto copiado del LICENSE de ET del 2026-12-10, incluida la errata; si ET la corrige, se
  actualiza.)
- **Veredicto:** **admitida con condiciones, solo el subconjunto (a)–(d)**. El fichero completo y
  la extracción de tweedge: **dudosas — no usar**. Valor práctico bajo (unos 80 dominios).

### wikidata-p856

- **Fuentes primarias consultadas (2026-12-10):**
  `https://www.wikidata.org/wiki/Wikidata:Licensing` (fuente leída en wikitexto): «All
  structured data (i.e. the main, Property, Lexeme, and EntitySchema namespaces) is released into
  the public domain under Creative Commons Zero»; y «When any Wikidata user makes a contribution…
  that user applies a CC0 license to their contribution… irrespective of whether the user has any
  claim of ownership to the data they contribute». Manual del servicio de consultas
  (`https://www.mediawiki.org/wiki/Wikidata_Query_Service/User_Manual`): 60 s por consulta y HTTP
  429 si se superan los límites. La política de *User-Agent* de Wikimedia se ha trasladado a
  `foundation.wikimedia.org` (no releída hoy; la conocida exige un *User-Agent* identificativo).
- **Qué aportaría:** pistas de dominios oficiales (P856) de bancos, operadores, administraciones y
  empresas de paquetería para la **lista propia de marcas** del 5c (`data/marcas.json`,
  Apache-2.0, §11.5 del diseño del 5c). No es una fuente del canal ni se consulta desde la app.
- **Riesgos:** (a) calidad: el informe del 2026-12-09 vio fundaciones, entidades extinguidas y
  webs que no son la banca; (b) vandalismo; (c) el aporte puede venir de bases ajenas (la propia
  página lo admite), pero se usa solo como pista y cada dominio se comprueba en la web del titular,
  así que no se extrae una parte sustancial de nada; (d) marcas: uso referencial (art. 37.1.c) y
  37.2 Ley 17/2001; dictamen de ampliación §4.4.4).
- **Condiciones:**
  - (a) Solo como **ayuda de investigación**: consulta manual y moderada, con *User-Agent*
    genérico del proyecto (sin datos del titular) y sin automatizar desde la app ni desde el canal.
  - (b) Cada dominio que pase a `data/marcas.json` se **verifica en la web oficial del titular**,
    con URL y fecha, como en `docs/legal/firmas-de-rastreadores.md`. El dato final es del
    proyecto.
  - (c) Solo organizaciones, nunca personas físicas (excluir instancias de Q5).
  - (d) Solo nombres de dominio; sin logotipos, colores ni descripciones.
  - (e) Atribución de cortesía en la cabecera de `data/marcas.json` («dominios localizados con
    ayuda de Wikidata (CC0) y verificados en la web de cada titular»). No hace falta en `NOTICE`,
    porque no se redistribuye ninguna base de Wikidata.
- **Veredicto:** **admitida con condiciones**, solo como ayuda para redactar la lista propia.

### volexity-threat-intel

- **Fuentes primarias consultadas (2026-12-10):** `https://github.com/volexity/threat-intel`
  (rama `main`, último *commit* `683296427d8c7f08938ce6c587f618c938cf4c54`, 2026-10-13);
  `LICENSE.txt`: «Copyright 2022 by Volexity, Inc. The 2-Clause BSD License…»; `README.md`: IOC
  por publicación del blog; «All rules provided are subject to the 2-Clause BSD License».
- **Contenido (recuento de hoy):** 48 CSV con 10 cabeceras distintas; 576 `hostname`, 513 `file`
  (nombres de fichero, no hashes), 278 IP, 55 URL, 47 SHA-256, 53 SHA-1, 53 MD5, y además
  `emailwhois` y `emailsender` (**direcciones de correo: datos personales**). 33 filas mencionan
  webs «compromised» o grupos de Telegram «legitimate». Hay dominios desde 2014.
- **Análisis:** la BSD-2 ya está en la regla y el LICENSE está en la raíz de un repositorio que hoy
  publica sobre todo IOC; el README solo nombra «rules», lo que deja una duda menor sobre el punto
  2. El obstáculo es el contenido: mezcla de tipos, datos personales, entradas legítimas o
  comprometidas y dominios antiguos que pueden haber cambiado de titular. Los 47 SHA-256 no se han
  verificado uno a uno como muestras maliciosas.
- **Veredicto:** **rechazada** como fuente del canal (ya no por la licencia). Con aviso BSD-2,
  podría usarse algún hash concreto revisado a mano en una lista propia.

### withsecure-iocs

- **Fuentes primarias consultadas (2026-12-10):** `https://github.com/WithSecureLabs/iocs` (rama
  `master`, último *commit* `1a8384468dd292c6d2c5114c32e42dc0da1f5ae1`, 2026-08-27); `LICENSE`:
  «BSD 2-Clause License, Copyright (c) [2022], [WithSecure Oyj]»; `README.md`: «Contains
  indicators of compromise (IOCs) from published reports and investigations».
- **Contenido:** 14 CSV con formatos distintos; 2 026 `file_sha256` y 127 `sha256`, 458 dominios,
  y también correos electrónicos y nombres de usuario (**datos personales**). Incluye hashes de
  **herramientas legítimas** usadas por los atacantes (SoftEther VPN, GoToHTTP, CnCrypt Protect,
  FScan) y de instaladores marcados «clean» (campaña TamperedChef).
- **Análisis:** licencia admitida, pero meter esos hashes en la lista `hashes` haría que la app
  marcara como «malware conocido» programas legítimos (riesgo de denigración, dictamen de
  ampliación §4.4.3).
- **Veredicto:** **rechazada** como fuente del canal (ya no por la licencia).

### infoblox-threat-intelligence

- **Fuentes primarias consultadas (2026-12-10):** `https://github.com/infobloxopen/threat-intelligence`
  (último *commit* `1d403b628a4d8a68fc11550fabedeaba65507aef`, 2026-12-01; publicaciones
  mensuales); `LICENSE`: texto íntegro de «Attribution 4.0 International»; `README.md`: «This
  material is being provided by Infoblox under the Creative Commons CC BY 4.0 license… to use it
  for both commercial and non-commercial security purposes»; el código de `sample-code` va bajo
  GPL-3.0+.
- **Contenido:** `indicators/combined.csv`: 25 224 dominios y 2 IP de los últimos doce meses
  (2025-12-01 a 2026-11-29); 22 696 «malicious» y 2 510 «suspicious»; 2 875 subdominios de
  `pages.dev`. El esquema prevé también `email`.
- **Análisis:** la licencia de los indicadores es clara y está admitida. Pero el README dice:
  «The majority of the content is based on Infoblox internal analytics… **though some OSINT is
  also included**», sin decir qué ni de dónde. Es una incorporación sin declarar (punto 4 de la
  lista de control): el proyecto no puede saber si parte de esos dominios viene de fuentes que el
  registro rechaza (abuse.ch, PhishTank, OpenPhish…). Además, las entradas «suspicious» no están
  confirmadas. El espejo `ensmingera/infoblox-tif-blocklist` (MIT) no cambia nada: no puede dar
  más derechos de los que tiene (*nemo dat*).
- **Veredicto:** **dudosa — no usar** (ya no por la licencia). Se reconsideraría si Infoblox
  declarara qué ficheros son solo de análisis propio; entonces, solo los «malicious» de esos
  ficheros, con atribución CC-BY-4.0 completa. Preguntarlo es decisión del usuario.

### dyn-dns-list

- **Fuentes primarias consultadas (2026-12-10):** `https://github.com/alexandrosmagos/dyn-dns-list`
  (último *commit* `740163f1158f99703453d8d8ed65d9d06f9c5e91`, 2026-12-10, «chore: update
  dynamic DNS lists»); `LICENSE`: Unlicense; `scripts/package.json`: `"license": "ISC"`;
  `README.md`: «a GitHub Actions workflow that systematically scrapes dynamic DNS provider
  websites» y «The project uses Puppeteer for scraping websites that either require login or are
  behind cloudflare»; `scripts/scrapers/cloudns.js` inicia sesión con usuario y contraseña y
  detecta un hCaptcha. `links.csv`: 39 506 dominios; 38 885 de afraid.org.
- **Análisis:** (a) los datos no son del mantenedor: se extraen de las webs de 13 proveedores,
  en algún caso **tras iniciar sesión** y saltando la protección de Cloudflare, sin que conste que
  las condiciones de esos proveedores lo permitan (no pude leer las de afraid.org: `/tos/` da
  404). Falla la condición (b) de la Unlicense del dictamen de ampliación (§4.3.4) y el punto 4
  de la lista de control; (b) el repositorio es mixto (código y datos) y declara dos licencias
  distintas (Unlicense y ISC): duda sobre el punto 2; (c) los 38 885 dominios de afraid.org son en
  gran parte de particulares (dato personal).
- **Veredicto:** **rechazada**. Para la señal de DNS dinámico bastan `shadowwhisperer-dynamic` y,
  si se quiere, una lista propia de los dominios base de los proveedores comerciales, tomada de su
  documentación.

### tiuxo-hosts

- **Fuentes primarias consultadas (2026-12-10):** `https://github.com/tiuxo/hosts` (rama
  `master`); `LICENSE`: «Attribution 4.0 International» (CC-BY-4.0); `README.md`: «Categorized
  hosts files… meant to be used as a regional component of a more comprehensive hosts list»
  (japonesa). Historial: último *commit* 2025-11-08 («remove gravity.com»); el anterior,
  2021-06-08. Ficheros: `ads` (1 729 entradas), `porn` (369), `social` (4).
- **Análisis:** licencia admitida. Pero es una lista regional de Japón, sin revisión de contenido
  desde 2021 (un solo cambio en cuatro años y medio): en listas de anuncios, los dominios caducan
  y se reasignan (riesgo de falsos positivos). Aporta casi nada a un usuario de España.
- **Veredicto:** **rechazada** (calidad y pertinencia, ya no por la licencia).

### crux

- **Fuentes primarias consultadas (2026-12-10):** `https://developer.chrome.com/docs/crux/methodology`:
  «CrUX datasets by Google are licensed under a Creative Commons Attribution 4.0 International
  License»; los datos completos se obtienen en BigQuery o por API. El caché
  `https://github.com/zakird/crux-top-lists` («a cache of that public data») no tiene LICENSE en
  la rama `main`. La lista de Chromium `top_domains` deriva de CrUX 2023-09 (informe del
  2026-12-09; no releída hoy).
- **Análisis:** la licencia ya cabe, pero (a) el acceso oficial exige cuenta o clave de Google
  (criterio (e) del dictamen de ampliación, §4.4.1); (b) el caché es un tercero sin licencia
  propia declarada; (c) el contenido incluye webs de adultos y piratería, inadecuadas como
  referencia de «dominio conocido»; (d) ninguna de las tres salidas (hashes, DNS, «Precaución»)
  lo necesita.
- **Veredicto:** **rechazada**.

### spaphish-smishtank

- **Fuentes consultadas (2026-12-10):** búsqueda web; ficha de Mendeley Data de SpaPhish
  (`https://data.mendeley.com/datasets/hz2d6gz7pc/5`): CC BY 4.0, 1 395 correos en español
  «anonimizados». Smishtank: no se ha leído hoy una licencia primaria.
- **Análisis:** son corpus de mensajes para investigación, no listas de dominios ni de hashes; los
  mensajes reales pueden conservar datos personales pese a la anonimización. Sirven, como mucho,
  de inspiración para pruebas internas que no se publiquen.
- **Veredicto:** **rechazadas** como fuentes de datos (no pertinentes; datos personales).

### adaway-reconfirmacion

- **Fuente primaria consultada (2026-12-10):** `https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt`,
  cabecera: «License: CC Attribution 3.0 (http://creativecommons.org/licenses/by/3.0/)».
- **Veredicto:** **sigue rechazada**. La regla solo admite CC-BY-4.0 (dictamen de ampliación,
  §4.2.4). Solo podría entrar con decisión nominativa del usuario o si AdAway publica bajo 4.0 o
  CC0.

## 4. Fuentes que no cambian

Rechazadas o condicionadas por motivos ajenos a la licencia ampliada. No se han revisado de nuevo.

| Fuente | Motivo que sigue vigente |
|---|---|
| d3ward/toolz | CC BY-NC-SA 4.0 (LICENSE leída hoy) |
| 0Zinc/easylists-for-pihole | CC BY-SA 4.0 (LICENSE leída hoy) |
| r-a-y/mobile-hosts, sjhgvr/oisd, RedDrip7/APT_Digital_Weapon | GPL-3.0 (LICENSE leída hoy) |
| badmojr/1Hosts | MPL-2.0 (LICENSE leída hoy) |
| unknownFalleN/xiaomi-dns-blocklist | LGPL-3.0 (LICENSE leída hoy) |
| «adamff-dev» | **No identificado**: sin repositorio localizable hoy; sigue rechazada |
| elliotwutingfeng/GlobalAntiScamOrg-blocklist | BSD-3, pero copia datos de un tercero |
| Dogino/Discord-Phishing-URLs, ShadowWhisperer Typo, Cryptocurrency y `Top_Level`, nickspaargaren/no-google | Unlicense; abandono o no pertinencia |
| PhishIndex «Malicious Domains» (nº 22) | Incluye Destroylist y PhishTank, además de URLAbuse |
| Turquía USOM y Ucrania EMA (nº 23 y 24) | Código BSD/MIT; datos sin licencia |
| Tranco, Majestic, Umbrella, Cloudflare Radar (nº 44 y 45) | Orígenes CC BY 3.0, BY-SA o BY-NC |
| MISP warninglists (nº 14), iam-py-test (nº 17), TweetFeed, reflect4 | CC0, pero orígenes ajenos o no pertinentes |
| PeterDaveHello/url-shorteners, Red Flag Domains, DNSBunker, y demás copyleft o NC | Excluidas por la regla |
| Unicode UTS #39 (nº 6) | `Unicode-3.0` no está en la lista ampliada: sigue necesitando excepción nominativa |
| PhishIndex pequeñas, ThioJoe, IPFS, mthcht TLD, dnstwist (nº 5, 9–12) | MIT/Apache: su estado no dependía de la ampliación |
| Resto de rechazadas del 2026-12-04, del 2026-12-06 y del informe | Sin licencia, condiciones del sitio, abandono, procedencia o calidad |

## 5. Cambios que hará quien aplique la decisión (no los hago yo)

1. **`fuentes-de-datos.md`:** pegar las fichas del §3 que el usuario apruebe; añadir sus filas a
   la tabla del §2; marcar como sustituidos los veredictos antiguos de Echap, Volexity y WithSecure
   (§7 del dictamen del 2026-12-06), y añadir Echap y ET al canal de reclamación del §4.2 y Echap
   al cauce «App marcada por error» del §4.7.
2. **Pantalla «Licencias»:** requisito previo para que Echap (CC-BY) y ET (BSD) entren en el APK.
3. **`publish_lists.py`:** frase de modificación en las notas de la release antes de la primera
   publicación con Echap.
4. **Técnico:** lectura por columna de CSV (Echap), extractor de reglas Suricata con los filtros
   de la ficha `et-open-phishing`, y el tipo de lista de «Precaución» del 5c con la regla de solo
   subdominios para `Dynamic` y `Free`.
5. **Textos de la app:** los mensajes de las condiciones de cada ficha. Los revisa el abogado
   antes de publicar.
6. **Revisión semestral:** añadir las fuentes nuevas.

## 6. Riesgos residuales

| Riesgo | Probabilidad | Impacto | Mitigación |
|---|---|---|---|
| Atribución CC-BY de Echap incompleta (sin nota de modificación) | Media | Medio (terminación corregible en 30 días) | Texto de `NOTICE` fijado; frase en la release; §6 CC BY 4.0 |
| Queja de un fabricante de *stalkerware* | Baja | Medio | Clasificación de Echap, mensaje atribuido y neutro, cauce de corrección |
| Regla de ET que cambia de procedencia o envejece | Media | Bajo | Filtros (b) y (c) en cada compilación; revisión de la primera salida |
| Señal de «Precaución» sobre una web legítima (entrada errónea en ShadowWhisperer) | Media | Bajo | Solo «Precaución», texto atribuido, solo subdominios, «Permitir», exclusión y aviso al mantenedor |
| Dominio de un particular en `Dynamic` | Media | Bajo | Nunca se señala el dominio exacto |
| Cambio de licencia o de condiciones de una fuente | Baja | Medio | Revisión semestral; suspensión inmediata |

## 7. Límites

- Recuentos y comprobaciones de hoy sobre clones superficiales (hasta 50 *commits*); las fechas de
  último cambio por fichero son las que muestra ese historial.
- **No verificado hoy:** las condiciones de afraid.org (404) y de los demás proveedores de DNS
  dinámico; la política de *User-Agent* de Wikimedia en su nueva ubicación; la licencia primaria
  de Smishtank; la identidad de «adamff-dev»; la lista `top_domains` de Chromium. La API de GitHub
  no estaba disponible en esta sesión.
- El recuento de unos 80 dominios de ET es aproximado (extracción sencilla de `content`); el
  número real saldrá del extractor de la condición (i).
- La referencia al art. 197 del Código Penal para el *stalkerware* está **por confirmar** en su
  modalidad concreta; no se ha releído hoy en el BOE.
- Para fuentes de fuera de la UE (ET/Proofpoint, ShadowWhisperer, Infoblox), la ley aplicable a la
  licencia puede ser extranjera; si surge un conflicto, conviene un abogado de esa jurisdicción.

## Decisión del usuario (2026-12-10)

El usuario aprueba añadir las cuatro fuentes admitidas con condiciones, cada una con las condiciones y la
atribución de su ficha:

- **Echap stalkerware-indicators** (CC-BY-4.0): `hashes` y lista DNS de malware. Entra en el Plan 5b, después de
  la pantalla «Licencias» (Tarea 7b) y con el modo de lectura por columna del CSV.
- **ShadowWhisperer UrlShortener, Dynamic y Free** (Unlicense): solo «Precaución» del comprobador (Plan 5c).
- **Emerging Threats, subconjunto de `emerging-phishing.rules`** (BSD): solo las reglas propias recientes de ET
  (sids 2000000–2099999); lista de phishing y «Peligro» del comprobador (Plan 5c).
- **Wikidata P856** (CC0): solo ayuda para la lista propia de marcas (`data/marcas.json`, Plan 5c), con cada
  dominio verificado en la web oficial.

Ninguna entra en `data/sources.json` ni en la app hasta su tarea, con su ficha copiada en `fuentes-de-datos.md`.
