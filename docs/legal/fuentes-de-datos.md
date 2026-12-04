# Dictamen sobre las fuentes de datos de EgtKorin

- **Proyecto:** EgtKorin (Apache-2.0). Titular y desarrollador: el seudónimo **Egt17baa**.
- **Emisor:** abogado digital del proyecto (borrador profesional; no sustituye la firma de un
  abogado colegiado en la jurisdicción correspondiente).
- **Fecha de referencia del análisis y de todas las consultas:** 4 de diciembre de 2026.
- **Alcance:** fuentes candidatas para `data/sources.json` (Plan 2, canal de listas firmadas) y
  fuentes citadas en el diseño (§4, §5, §8.4 y §10 de
  `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`).

## 1. Criterio aplicado

1. **Política del proyecto (§5 del diseño, aprobada por el usuario).** Los datos solo pueden
   tener licencia MIT, Apache-2.0, CC0 o dominio público, o ser creados por el proyecto
   (Apache-2.0). Se excluyen siempre StevenBlack (unificada), EasyList, AdGuard, Hagezi,
   Disconnect, DuckDuckGo Tracker Radar, Phishing Army, OpenPhish y cualquier fuente
   GPL/LGPL/AGPL/MPL/CC-BY/CC-BY-SA/NC (§4 y §8.4). Una fuente que **incorpora** una excluida
   queda también excluida: su licencia no puede conceder sobre los datos ajenos más derechos de
   los que tiene (*nemo dat quod non habet*).
2. **Por qué importa la licencia aunque un dominio suelto no sea obra.** Un nombre de dominio o
   un hash son datos, no obras originales en el sentido del art. 10 TRLPI. Pero una lista
   completa es una base de datos cuya obtención exige inversión sustancial, protegida por el
   derecho *sui generis* del fabricante (art. 7 Directiva 96/9/CE; arts. 133 a 137 TRLPI) frente
   a la extracción o reutilización de partes sustanciales, que es exactamente lo que hace el
   canal diario. Además, las condiciones de uso aceptadas para descargar son un **contrato**
   que vincula con independencia de la propiedad intelectual. Por eso se exige una licencia
   expresa compatible y se leen también los términos de acceso.
3. **Dedicaciones al dominio público.** La *Unlicense* tiene dos piezas: (a) una concesión
   amplia en su primer párrafo («Anyone is free to copy, modify, publish, use, compile, sell, or
   distribute this software… for any purpose, commercial or non-commercial, and by any means»),
   y (b) una dedicación al dominio público de «any and all copyright interest in the software»
   «in jurisdictions that recognize copyright laws». **No contiene una cláusula expresa de
   licencia subsidiaria** para los ordenamientos que no admiten la renuncia, a diferencia de
   CC0-1.0 (cuya cláusula 3 sí la tiene, y cuya cláusula 1 nombra expresamente los derechos
   *sui generis* sobre bases de datos). Aun así se declara «released into the public domain»,
   por lo que se trata como «dominio público» a efectos del §5; la concesión del primer párrafo
   opera, en la práctica, como licencia permisiva. Riesgo residual en §4.6.
4. **Verificación.** Cada veredicto se basa en las páginas primarias leídas hoy (URL y fecha en
   cada ficha). Donde no se pudo leer la fuente, se dice. No se ha resuelto nada de memoria.

## 2. Tabla de veredictos

Formato: `hosts`, `domains`, `adblock` o `hashes` según `docs/formats.md`; ninguna fuente
aprobada viene comprimida (`archive: null`) ni necesita clave (`auth: null`).

| `id` | Nombre (manifiesto) | `kind` | URL de descarga exacta | Formato | Licencia (SPDX) | Acceso | Veredicto |
|---|---|---|---|---|---|---|---|
| [`shadowwhisperer-ads`](#shadowwhisperer-ads) | ShadowWhisperer BlockLists (Ads) | ads | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Ads` | domains | Unlicense | libre, sin registro | **aprobada con condiciones** |
| [`shadowwhisperer-tracking`](#shadowwhisperer-tracking) | ShadowWhisperer BlockLists (Tracking) | trackers | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Tracking` | domains | Unlicense | libre, sin registro | **aprobada con condiciones** |
| [`shadowwhisperer-malware`](#shadowwhisperer-malware) | ShadowWhisperer BlockLists (Malware) | malware | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware` | domains | Unlicense | libre, sin registro | **aprobada con condiciones** |
| [`anudeep-adservers`](#anudeep-adservers) | Anudeep's Blacklist (adservers) | ads | `https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt` | hosts | MIT | libre, sin registro | **aprobada con condiciones** |
| [`perflyst-android-tracking`](#perflyst-android-tracking) | Perflyst PiHoleBlocklist (Android Tracking) | trackers | `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt` | domains | MIT | libre, sin registro | **aprobada con condiciones** |
| [`perflyst-session-replay`](#perflyst-session-replay) | Perflyst PiHoleBlocklist (Session Replay) | trackers | `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SessionReplay.txt` | domains | MIT | libre, sin registro | **aprobada con condiciones** |
| [`cert-polska`](#cert-polska) | CERT Polska – Lista ostrzeżeń | phishing | `https://hole.cert.pl/domains/v2/domains.txt` | domains | licencia propia (no SPDX) | libre, sin registro | **rechazada mientras el usuario no amplíe el §5** (recomendada) |
| [`urlhaus`](#urlhaus) | URLhaus (abuse.ch) | malware | — | — | sin licencia libre | Auth-Key | **rechazada** |
| [`malwarebazaar`](#malwarebazaar) | MalwareBazaar (abuse.ch) | hashes | — | — | sin licencia libre | Auth-Key | **rechazada** |
| [`phishing-database`](#phishing-database) | Phishing.Database | phishing | — | — | MIT (repositorio); orígenes no declarados | libre | **rechazada** (no verificable) |
| [`blocklistproject`](#blocklistproject) | The Block List Project | — | — | — | Unlicense, pero incorpora Hagezi | libre | **rechazada** |
| [`lightswitch05`](#lightswitch05) | Developer Dan's Hosts | — | — | — | Apache-2.0 | libre | **rechazada** (abandonada) |
| [`peter-lowe`](#peter-lowe) | Peter Lowe's Ad and tracking server list | — | — | — | sin licencia | libre | **rechazada** |
| [`adaway`](#adaway) | AdAway default blocklist | — | — | — | CC-BY-3.0 | libre | **rechazada** |
| [`windowsspyblocker`](#windowsspyblocker) | WindowsSpyBlocker | — | — | — | MIT | libre | **rechazada** (no pertinente) |
| [`exodus-privacy`](#exodus-privacy) | εxodus Privacy (base de rastreadores) | — | — | — | ODbL-1.0 / DbCL-1.0 | API | **rechazada** |
| [`phishtank`](#phishtank) | PhishTank | — | — | — | no consta | clave de aplicación | **rechazada** |
| [`virusshare`](#virusshare) | VirusShare | — | — | — | no consta | solo por invitación | **rechazada** |
| [`feodotracker`](#feodotracker) | Feodo Tracker (abuse.ch) | — | — | — | CC0 | libre | **rechazada** (no pertinente: solo IP) |

**Resultado por tipo de lista:** `ads` y `trackers` y `malware` tienen fuentes aprobadas;
**`phishing` y `hashes` no tienen ninguna** (ver §5, decisiones del usuario).

## 3. Fichas por fuente

### shadowwhisperer-ads

- **Fuente primaria consultada (2026-12-04):**
  - Licencia: `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/LICENSE` —
    texto íntegro de la *Unlicense* («This is free and unencumbered software released into the
    public domain… for any purpose, commercial or non-commercial»).
  - Procedencia: `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/README.md`
    — «**Sources**: Lists are made from a custom script and manual additions» y «I will not
    merge other lists».
  - Fichero: cabecera `File: Ads`, `Domains: 30,259`, `Updated: 12/3/2026`; 30 259 líneas, todas
    nombres de dominio válidos, comentarios con `#`. Último *commit* del repositorio:
    2026-12-03.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Ads`,
  formato `domains`, sin comprimir, sin clave, sin límites publicados.
- **Licencia:** `Unlicense` (dedicación al dominio público más concesión amplia «for any
  purpose»). Encaja en el §5; riesgo residual sobre derechos *sui generis* en §4.6.
- **Condiciones:** (a) el README declara que no incorpora listas ajenas; si eso cambia (aviso en
  el README o cabeceras que citen otras listas), la fuente se suspende hasta nueva revisión;
  (b) lista agresiva: pasa siempre por `data/never-block.txt`; (c) atribución de cortesía (la
  Unlicense no la exige); (d) **no alarmismo (§4) en las tres listas de ShadowWhisperer**
  (`ads`, `trackers`, `malware`): incluyen dominios de PUP, soporte remoto, estafas y
  rastreo agresivo (Tracking tiene 134 479 entradas); la app nunca afirma que un sitio «es
  malware» o «es un rastreador», solo que «está bloqueado porque figura en la lista X»; (e)
  pedir al mantenedor, de forma opcional, una declaración expresa o un aviso CC0 que cubra
  también los derechos *sui generis* (§4.6).
- **Atribución.** Manifiesto: `name: "ShadowWhisperer BlockLists (Ads)"`,
  `license: "Unlicense"`, `url` = la de descarga. `NOTICE`:
  `- ShadowWhisperer BlockLists: Ads, Tracking, Malware (Unlicense, public domain) - https://github.com/ShadowWhisperer/BlockLists`
- **Veredicto:** aprobada con condiciones.

### shadowwhisperer-tracking

- **Fuente primaria consultada (2026-12-04):** las mismas que `shadowwhisperer-ads`; fichero con
  cabecera `File: Tracking`, `Info: Analytics, Diagnostics, Metrics, Public IP, Location`,
  `Domains: 134,479`; 134 479 dominios válidos.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Tracking`,
  `domains`, sin comprimir, sin clave. Tamaño actual ≈ 2,9 MB.
- **Licencia, condiciones y `NOTICE`:** idénticas a `shadowwhisperer-ads`. Manifiesto:
  `name: "ShadowWhisperer BlockLists (Tracking)"`, `license: "Unlicense"`.
- **Veredicto:** aprobada con condiciones.

### shadowwhisperer-malware

- **Fuente primaria consultada (2026-12-04):** las mismas; cabecera `File: Malware`,
  `Info: Malicious Sites, PUPs, Malware, Brower Hijackers, Phishing Sites`, `Domains: 29,587`;
  29 587 dominios válidos.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware`,
  `domains`, sin comprimir, sin clave.
- **Licencia, condiciones y `NOTICE`:** idénticas. Manifiesto:
  `name: "ShadowWhisperer BlockLists (Malware)"`, `license: "Unlicense"`.
- **Condición adicional:** se cataloga como `malware` (mezcla malware, PUP, secuestradores de
  navegador, soporte remoto, estafas y phishing). Rige la condición (d) de
  `shadowwhisperer-ads`: la notificación dice «web bloqueada por estar en la lista X», no que el
  sitio «es malware».
- **Veredicto:** aprobada con condiciones.

### anudeep-adservers

- **Fuente primaria consultada (2026-12-04):**
  - Licencia: `https://raw.githubusercontent.com/anudeepND/blacklist/master/LICENSE` — MIT,
    «Copyright (c) 2018 Anudeep ND» seguido de una dirección de correo personal del autor, que
    este dictamen no reproduce (la MIT solo exige el aviso de copyright y el de permiso; no hace
    falta difundir datos personales de terceros).
  - Procedencia: `https://raw.githubusercontent.com/anudeepND/blacklist/master/README.md` —
    «I collect these domains from my Pi-Hole and I test them for a few days before adding to the
    list».
  - Fichero: cabecera `Licence: https://github.com/anudeepND/blacklist/blob/master/LICENSE`,
    `Domain count: 42,531`, entradas `0.0.0.0 nombre`. Último *commit*: 2025-12-27 (aunque la
    cabecera dice «Updated daily»).
- **Descarga:** `https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt`,
  formato `hosts`, sin comprimir, sin clave.
- **Licencia:** `MIT`. Encaja en el §5. La MIT exige conservar el aviso de copyright y de
  permiso en «copies or substantial portions»: el canal redistribuye una parte sustancial
  (compilada), luego el aviso debe ir en `NOTICE` y en la pantalla «Licencias» de la app.
- **Condiciones:** (a) aviso MIT completo en `NOTICE`; (b) vigilar la frescura (casi un año sin
  *commit*): si pasa de 18 meses sin actualizar, retirarla; (c) la procedencia es la
  observación propia del autor. Riesgo residual: un Pi-hole suele funcionar con listas de
  terceros (su configuración por defecto incluye StevenBlack, excluida aquí), y el revisor midió
  un 9 % de solape con StevenBlack. **A juicio de este despacho** (no es doctrina consolidada ni
  hay jurisprudencia que lo resuelva), un dominio que el autor observa y comprueba en su propio
  tráfico es un dato fáctico que no hereda la licencia de la lista que lo hizo visible, y un
  solape del 9 % no supone extracción de una parte sustancial de otra base de datos (art. 7.1
  Directiva 96/9/CE); el riesgo se considera bajo y se revisa cada seis meses.
- **Atribución.** Manifiesto: `name: "Anudeep's Blacklist (adservers)"`, `license: "MIT"`.
  `NOTICE`: `- Anudeep's Blacklist, adservers.txt (MIT) - Copyright (c) 2018 Anudeep ND - https://github.com/anudeepND/blacklist`
  seguido del texto de permiso MIT.
- **Veredicto:** aprobada con condiciones.

### perflyst-android-tracking

- **Fuente primaria consultada (2026-12-04):**
  - Licencia: `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/LICENSE` — MIT,
    «Copyright (c) 2018 Perflyst».
  - README: `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/README.md` —
    «a public collection of domains that anyone can help to expand».
  - Fichero: «Created with: LineageOS 14.1, Android 6 on Huawei, Android 8 OnePlus, iPhone 6»
    (observación propia); 80 dominios válidos. Último *commit*: 2026-09-09.
- **Descarga:** `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt`
  (también publicada en `https://perflyst.github.io/PiHoleBlocklist/android-tracking.txt`; se usa
  la de `raw.githubusercontent.com` para no añadir un host), formato `domains`, sin clave.
- **Licencia:** `MIT`.
- **Condiciones:** aviso MIT completo en `NOTICE`; incluye subdominios de Facebook/Instagram que
  pueden afectar a esas apps: se documenta en la app y el usuario puede permitirlos.
- **Atribución.** Manifiesto: `name: "Perflyst PiHoleBlocklist (Android Tracking)"`,
  `license: "MIT"`. `NOTICE`:
  `- Perflyst PiHoleBlocklist: android-tracking.txt, SessionReplay.txt (MIT) - Copyright (c) 2018 Perflyst - https://github.com/Perflyst/PiHoleBlocklist`
  seguido del texto de permiso MIT.
- **Veredicto:** aprobada con condiciones.

### perflyst-session-replay

- **Fuente primaria consultada (2026-12-04):** la misma licencia y README que la anterior;
  fichero de 24 dominios válidos de servicios de grabación de sesión (Hotjar, FullStory…).
- **Descarga:** `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SessionReplay.txt`,
  `domains`, sin clave.
- **Licencia, condiciones y `NOTICE`:** idénticas a `perflyst-android-tracking`. Manifiesto:
  `name: "Perflyst PiHoleBlocklist (Session Replay)"`, `license: "MIT"`.
- **Veredicto:** aprobada con condiciones.

### cert-polska

- **Fuente primaria consultada (2026-12-04):** `https://cert.pl/en/warning-list/`, apartado
  «Data usage policy»:
  - «The Warning List may be used by any user for any purpose, including commercial purposes,
    without any representation or warranty as to its completeness, accuracy or the malicious
    nature of the domains included in the List.»
  - «Attribution of the data source is not required. Where the source is identified, such
    attribution must not imply any cooperation, partnership, endorsement, certification or
    support by NASK-PIB or the CERT Polska team…»
  - Prohibición de usar nombres y logotipos de NASK-PIB/CERT Polska de forma que induzca a error.
  - Base legal: art. 20 de la ley polaca de 28 de julio de 2023 de lucha contra el abuso en las
    comunicaciones electrónicas; reclamación del titular del dominio ante la UKE (art. 21).
  - Fichero `https://hole.cert.pl/domains/v2/domains.txt`: 200 OK, `last-modified` de hoy,
    127 078 dominios válidos, uno por línea.
- **Análisis:** permite cualquier uso, incluso comercial, sin atribución. Es funcionalmente tan
  permisiva como CC0, pero **no es** MIT, Apache-2.0, CC0 ni una dedicación al dominio público:
  es una licencia propia. El §5 es una lista cerrada; ampliarla es decisión del usuario.
  Tampoco dice nada expreso sobre la redistribución, aunque «any purpose» la comprende.
- **Si el usuario la aprueba:** `id: "cert-polska"`, `kind: "phishing"`, `format: "domains"`,
  URL anterior, `archive: null`, `auth: null`; manifiesto
  `name: "CERT Polska Warning List (NASK-PIB)"`, `license: "LicenseRef-CERT-Polska-Warning-List"`;
  `NOTICE`: `- CERT Polska Warning List (NASK-PIB), used under its data usage policy; no endorsement by NASK-PIB or CERT Polska is implied - https://cert.pl/en/warning-list/`.
  Sin logotipos. Lista centrada en estafas dirigidas a Polonia: útil pero parcial.
- **Veredicto:** rechazada mientras el usuario no amplíe el §5; recomendada como excepción.

### urlhaus

- **Fuentes primarias consultadas (2026-12-04):**
  - `https://abuse.ch/terms-of-use/` («Effective Date: 4th November 2025; Last Updated: 21st
    October 2026»).
  - `https://urlhaus.abuse.ch/api/`, `https://urlhaus.abuse.ch/faq/`.
  - `https://abuse.ch/terms-and-conditions/` (condiciones del sitio).
  - `https://abusech-docs.spamhaus.com/` (especificación OpenAPI de las exportaciones).
  - Prueba de la URL antigua `https://urlhaus.abuse.ch/downloads/hostfile/`: **410 Gone**,
    «Since 21 October 2026, abuse.ch file exports need an Auth-Key».
- **Hallazgos:**
  1. **URLhaus ya no es CC0.** Las condiciones solo declaran CC0 para Feodo Tracker, SSL
     Blacklist y YARAify (cláusula 3.4). URLhaus, MalwareBazaar y ThreatFox se ofrecen «free of
     charge, subject to the fair use principles», a usuarios autenticados y «for not-for-profit
     purposes» (cláusula 3.1); el uso con fines comerciales «may require a paid subscription»
     gestionada por Spamhaus (cláusula 4.1). Spamhaus es «the primary licensee of the abuse.ch
     datasets» (cláusula 1).
  2. La cláusula 7.3 prohíbe «copy, adapt, alter, translate, modify or make derivative works
     based on the Platforms and/or any other of our or Spamhaus' intellectual property, without
     the express consent of abuse.ch and/or Spamhaus», y el uso de los datos para entrenar IA.
  3. Las condiciones del sitio (cláusula 8.1) reservan todos los derechos, (8.3) prohíben el uso
     comercial sin licencia y (6.2–6.3) prohíben la minería de textos y datos, como reserva
     expresa del art. 4.3 de la Directiva (UE) 2019/790.
  4. Ley aplicable: inglesa, con jurisdicción exclusiva de los tribunales ingleses (cláusula 9).
- **Análisis:** el canal haría exactamente lo prohibido: transformar el *hostfile* (compilarlo a
  KFL2, filtrarlo, combinarlo) y redistribuirlo públicamente en GitHub Releases y en la APK, a
  terceros indeterminados (algunos usarán la app en un entorno comercial, y el código es
  Apache-2.0). No hay licencia libre ni consentimiento expreso. No cumple el §5.
- **Datos técnicos (por si el usuario obtuviera permiso escrito):** la exportación comunitaria es
  `https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH-KEY>/hostfile.txt` (formato `hosts`, sin
  comprimir). **La clave va en la ruta de la URL, no en una cabecera `Auth-Key`**, según la API
  de URLhaus y la especificación de Spamhaus («On the v2 forms above, put the key in the path»).
  **Para Task 4:** el esquema puede conservar `auth: "abusech"` sin que ninguna fuente lo use;
  si algún día se usa, la URL que contiene la clave **nunca** se escribe en registros, salidas
  de error, excepciones ni artefactos (se registra solo el `id` de la fuente), porque la propia
  Spamhaus advierte que una clave en la URL queda en los registros de todo proxy.
  Límite: cada exportación «full» solo puede servirse 4 veces su tamaño por cuenta y día UTC;
  después, `429` con `Retry-After`.
- **Veredicto:** rechazada. Solo podría reconsiderarse con una autorización escrita de abuse.ch y
  Spamhaus para redistribuir datos derivados en un proyecto Apache-2.0 **y** una excepción
  expresa del usuario al §5 (no sería CC0).

### malwarebazaar

- **Fuentes primarias consultadas (2026-12-04):** `https://abuse.ch/terms-of-use/`,
  `https://bazaar.abuse.ch/api/`, `https://bazaar.abuse.ch/faq/` («Can I use data from
  MalwareBazaar commercially? Use of the API by companies, networks, or individuals with
  commercial or for-profit needs may require a paid subscription…»),
  `https://bazaar.abuse.ch/export/`, `https://abusech-docs.spamhaus.com/`.
- **Análisis:** mismas condiciones que URLhaus (cláusulas 3.1, 4.1 y 7.3); ninguna página
  menciona CC0 para MalwareBazaar. No cumple el §5.
- **Datos técnicos (solo informativos):** `https://mb-api.abuse.ch/v2/files/exports/<AUTH-KEY>/sha256_full.txt.zip`
  (zip, actualizado cada hora) o `…/sha256_recent.txt` (últimas 48 h, cada 5 minutos). La página
  de exportación menciona un parámetro `auth-key` pero su ejemplo y la especificación ponen la
  clave en la ruta. Mismo límite diario de las exportaciones «full».
- **Veredicto:** rechazada. La lista `hashes` queda solo con datos propios del proyecto hasta
  encontrar una fuente CC0 o MIT (ver §5).

### phishing-database

- **Fuentes primarias consultadas (2026-12-04):**
  - `https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/LICENSE` (MIT,
    «Copyright (c) 2018-2025 Mitchell Krog… Nissar Chababy… Phishing.Database Contributors»);
    el repositorio se sirve ahora también como `Phishing-Database/Phishing.Database`.
  - README actual (versión `V.2026-10-02.17`) y README del 2024-12-18 (historial del
    repositorio, consultado con git): ninguno enumera las fuentes de origen.
  - `https://raw.githubusercontent.com/Phishing-Database/phishing/master/README.md`: habla de
    «any time one of our sources lists a link» sin nombrarlas.
  - `https://phish.co.za/` y las descargas `https://phish.co.za/latest/…`: **503** hoy; no se
    pudieron leer sus condiciones.
  - Indicio indirecto (búsqueda web; no fuente primaria): un análisis de Bolster AI cifra en un
    92,68 % el solape con PhishStats. Las condiciones de PhishStats (`https://phishstats.info/terms`,
    cláusula 5) prohíben «Share, resell, or redistribute raw PhishStats data feeds without our
    written permission».
- **Análisis:** el §8.4 condiciona esta fuente a «que se confirme que sus fuentes no imponen
  condiciones restrictivas». No se puede confirmar: los orígenes no se declaran, el solape
  sugiere fuentes con condiciones restrictivas y el autor de una recopilación no puede
  relicenciar en MIT datos ajenos (*nemo dat*). El README tampoco se ha actualizado desde el
  2026-10-02 y el servidor de descargas no responde.
- **Veredicto:** rechazada (no verificable). Se reconsideraría si los mantenedores publican la
  lista de orígenes y sus licencias (pregunta posible vía un *issue* de GitHub firmado por
  Egt17baa, sin datos personales).

### blocklistproject

- **Fuentes primarias consultadas (2026-12-04):** `https://raw.githubusercontent.com/blocklistproject/Lists/master/LICENSE`
  (Unlicense) y `…/README.md`: «Upstream Source Monitoring — Automatically sync with trusted
  upstream blocklists… **Current Sources:** ShadowWhisperer, zachlagden, Hagezi, and more.»
- **Análisis:** incorpora Hagezi (excluida por el §8.4) y otras sin identificar; la Unlicense del
  recopilador no cubre esos datos.
- **Veredicto:** rechazada.

### lightswitch05

- **Fuentes primarias consultadas (2026-12-04):** `https://raw.githubusercontent.com/lightswitch05/hosts/master/LICENSE`
  (Apache-2.0); `https://www.github.developerdan.com/hosts/lists/ads-and-tracking-extended.txt`
  (cabecera «Released: 2023-11-17», «Licensed under the Apache License, Version 2.0»). Último
  *commit* del repositorio: 2023-11-17.
- **Análisis:** licencia compatible, pero lleva tres años sin actualizarse: una lista de
  publicidad caducada acumula dominios reasignados (riesgo de falsos positivos, §4).
- **Veredicto:** rechazada por abandono, no por licencia. Si vuelve a mantenerse, sería aprobable.

### peter-lowe

- **Fuentes primarias consultadas (2026-12-04):** `https://pgl.yoyo.org/adservers/` («Feel free to
  combine this list with yours or lists from other sites and put it up on the web, though!»),
  `https://pgl.yoyo.org/adservers/policy.php` y la cabecera del formato `hosts`. Ninguna declara
  licencia.
- **Análisis:** permiso informal, no una licencia MIT/Apache/CC0/dominio público; sin licencia,
  los derechos quedan reservados.
- **Veredicto:** rechazada.

### adaway

- **Fuente primaria consultada (2026-12-04):** `https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt`,
  cabecera: «License: CC Attribution 3.0».
- **Veredicto:** rechazada (CC-BY, excluida por el §4).

### windowsspyblocker

- **Fuente primaria consultada (2026-12-04):** `https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/LICENSE`
  (MIT) y `…/data/hosts/spy.txt` («License: MIT», «Updated: 2022-05-16»).
- **Análisis:** licencia compatible, pero la lista es de telemetría de Windows (irrelevante en
  Android) y sus datos no se actualizan desde 2022.
- **Veredicto:** rechazada (no pertinente).

### exodus-privacy

- **Fuente primaria consultada (2026-12-04):** `https://raw.githubusercontent.com/Exodus-Privacy/exodus/master/README.md`:
  «The εxodus database and API results are made available under the Open Database License…
  Any rights in individual contents of the database are licensed under the Database Contents
  License». El código es AGPL-3.0. (La página `https://reports.exodus-privacy.eu.org/en/info/`
  devolvió 503/404.)
- **Análisis:** la ODbL tiene cláusula de compartir igual sobre bases de datos derivadas, análoga a
  CC-BY-SA: excluida por el §4. **Consecuencia práctica:** `data/trackers.json` (Apache-2.0, del
  Plan 1) no puede copiar firmas ni descripciones de εxodus; cada firma debe salir de
  documentación pública del SDK o de análisis propio. Recomiendo que Task 2 lo deje dicho en la
  cabecera de las listas propias.
- **Veredicto:** rechazada.

### phishtank

- **Fuente primaria consultada (2026-12-04):** `https://phishtank.org/developer_info.php`: no
  declara licencia; remite a condiciones de Cisco no incluidas en la página; exige clave de
  aplicación para descargas automáticas.
- **Veredicto:** rechazada (no consta licencia compatible).

### virusshare

- **Fuente primaria consultada (2026-12-04):** `https://virusshare.com/about`: «access to the site
  is granted by invitation only»; prohíbe *scripts* de descarga; sin licencia de las listas de
  hashes.
- **Veredicto:** rechazada.

### feodotracker

- **Fuentes primarias consultadas (2026-12-04):** `https://abuse.ch/terms-of-use/` (cláusula 3.4:
  CC0 «for both commercial and non-commercial purposes») y `https://feodotracker.abuse.ch/blocklist/`.
- **Análisis:** licencia compatible, pero solo publica **direcciones IP** de servidores C2 (y
  reglas IDS). El filtro de EgtKorin es por nombre DNS y la lista `hashes` es de SHA-256 de
  ficheros: no hay dónde usarla. Lo mismo vale para SSL Blacklist (huellas SHA-1 de
  certificados) y YARAify (reglas YARA).
- **Veredicto:** rechazada (no pertinente). Si una versión futura filtra por IP, es aprobable.

## 4. Riesgos residuales y gestión de reclamaciones

1. **Falsos positivos y reputación de terceros.** Una lista de terceros puede incluir un dominio
   legítimo. Bloquearlo sin más no es una afirmación pública, pero la app sí comunica (avisos de
   phishing/malware). Para evitar afirmaciones lesivas (§4 y §10.5 del diseño): el aviso dice
   «bloqueado porque figura en la lista *X* (fuente, fecha)» y nunca «este sitio es malware»;
   se ofrece siempre «Permitir este dominio».
2. **Canal de reclamación.** Quien considere que su dominio se bloquea por error abre un *issue*
   en `https://github.com/Egt17baa/EgtKorin/issues` (plantilla «Dominio bloqueado por error»).
   Titular del proyecto: **Egt17baa**; no se publica nombre real, correo ni dirección. Respuesta
   prevista: (a) si el dominio procede de una lista propia, se retira tras comprobarlo; (b) si
   procede de una fuente de terceros, se añade a `data/never-block.txt` en la siguiente
   compilación y se remite al reclamante al canal de la fuente (ShadowWhisperer, Anudeep y
   Perflyst: *issues* de GitHub; CERT Polska: objeción ante la UKE, art. 21 de la ley polaca).
   El texto de la plantilla y de `SECURITY.md` lo redactará el abogado digital en su tarea.
3. **Cambios de licencia de las fuentes.** Las licencias se revisan en cada nueva fuente y, al
   menos, cada seis meses. Si una fuente cambia a una licencia no permitida, sale de
   `data/sources.json` y la siguiente compilación la elimina. Los datos ya publicados bajo la
   licencia anterior siguen amparados por ella (la Unlicense se declara «in perpetuity» y la MIT
   no prevé revocación), pero no se descargan más. La revisión semestral incluye el riesgo del
   §4.6.
4. **Procedencia no auditable al 100 %.** ShadowWhisperer y Anudeep declaran que sus listas son
   propias; no es verificable línea a línea. El riesgo es bajo (datos fácticos sueltos no son
   obras) y se mitiga con la revisión periódica y con el canal de reclamación.
6. **Unlicense, derechos *sui generis* y derechos morales.** La Unlicense dedica el «copyright
   interest» en el «software»; no menciona el derecho *sui generis* del fabricante de bases de
   datos (art. 7 Directiva 96/9/CE; arts. 133 a 137 TRLPI), que es el derecho relevante para una
   lista (§1.2). Además, en España los derechos morales son irrenunciables e inalienables
   (art. 14 TRLPI), de modo que la renuncia no puede ser total. Valoración: la concesión «for any
   purpose… by any means» del primer párrafo y el carácter fáctico de una lista de dominios
   cubren el uso previsto (descargar, compilar y redistribuir), y los derechos morales tienen
   aquí un alcance mínimo (se respeta la paternidad con la atribución de cortesía). No he
   encontrado jurisprudencia ni doctrina españolas sobre la Unlicense; para datos, la práctica
   recomienda CC0 o PDDL precisamente por esto. **Condición:** la aprobación se mantiene; el
   riesgo se revisa cada seis meses (§4.3) y, de forma opcional, se pide a ShadowWhisperer una
   declaración expresa que cubra los derechos sobre bases de datos o un aviso CC0.
5. **abuse.ch.** Si el proyecto ya creó una cuenta en abuse.ch, el uso no comercial con
   autenticación no está prohibido, pero **la redistribución de derivados sí**, sin
   consentimiento expreso; no debe publicarse ningún dato de URLhaus ni de MalwareBazaar.
   El secreto `ABUSECH_AUTH_KEY` no es necesario.

## 5. Conclusión

**Fuentes aprobadas para Task 2 (`data/sources.json`):**

| `id` | `kind` | `format` | `archive` | `auth` | `license` |
|---|---|---|---|---|---|
| `shadowwhisperer-ads` | ads | domains | null | null | Unlicense |
| `anudeep-adservers` | ads | hosts | null | null | MIT |
| `shadowwhisperer-tracking` | trackers | domains | null | null | Unlicense |
| `perflyst-android-tracking` | trackers | domains | null | null | MIT |
| `perflyst-session-replay` | trackers | domains | null | null | MIT |
| `shadowwhisperer-malware` | malware | domains | null | null | Unlicense |

Cada entrada enlaza a `docs/legal/fuentes-de-datos.md#<id>`.

**Sin fuente aprobada:** `phishing` y `hashes`. Ninguna fuente usa `auth: "abusech"`.

**Decisiones que corresponden al usuario:**

1. **Corrección del §8.4 del diseño:** URLhaus y MalwareBazaar ya no son CC0 (condiciones de
   abuse.ch actualizadas el 21 de octubre de 2026). Quedan rechazadas. Opciones: aceptarlo, o
   pedir por escrito a abuse.ch/Spamhaus (`https://www.spamhaus.com/abuse-ch/#contact-us`)
   permiso para redistribuir derivados en un proyecto Apache-2.0, sabiendo que, aun con permiso,
   haría falta una excepción al §5.
2. **CERT Polska:** ¿se amplía el §5 para admitir licencias propias que permitan «cualquier uso,
   incluso comercial» sin compartir igual (caso de CERT Polska)? Es la única fuente de phishing
   viable encontrada hoy.
3. **Phishing.Database:** rechazada por no poder verificar sus orígenes. ¿Se pregunta a los
   mantenedores con un *issue* público firmado por Egt17baa?
4. **Lista `hashes`:** sin fuente externa compatible; queda solo con los hashes propios del
   proyecto. Confirmar que la v1 se publica así.
