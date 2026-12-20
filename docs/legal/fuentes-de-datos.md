# Dictamen sobre las fuentes de datos de EgtKorin

- **Proyecto:** EgtKorin (Apache-2.0). Titular y desarrollador: el seudónimo **Egt17baa**.
  *[Nota 2026-12-11, decisión del titular: código GPL-3.0-only desde el 2026-12-11; datos propios Apache-2.0
  (`LICENSES/Apache-2.0.txt`). Dictamen: `dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`.]*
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
   GPL/LGPL/AGPL/MPL/CC-BY/CC-BY-SA/NC (§4 y §8.4). **Excepción nominativa** (decisión del
   usuario de 2026-12-04, recogida en el §5 y el §11 del diseño): la licencia propia de la
   Lista de advertencias de CERT Polska (`cert-polska`). **Segunda excepción nominativa**
   (decisión del usuario de 2026-12-04, respuesta «Si»): los datos de ESET `malware-ioc` bajo
   BSD-2-Clause (`eset-malware-ioc`). Las excepciones no se extienden a otras fuentes ni a otras
   licencias, aunque sean parecidas: cada una necesita su propia decisión del usuario.
   **Ampliación del 2026-12-10 (decisión del usuario):** se admiten también BSD-2-Clause,
   BSD-3-Clause, ISC, CC-BY-4.0 (solo la versión internacional 4.0) y Unlicense, con la
   atribución que exija cada una; CC-BY deja de estar excluida solo en su versión 4.0. Texto
   vigente: §5 del diseño v1; condiciones y lista de control: dictamen
   `dictamenes/2026-12-10-ampliacion-licencias-de-datos.md`. Lo anterior de este punto se
   conserva como historia; donde contradiga la ampliación, manda la ampliación.
   **Adenda del 2026-12-11 (decisión 6 del titular):** con el código ya GPL-3.0-only, se admiten
   también CC-BY-SA-4.0, GPL-3.0-only, GPL-3.0-or-later, LGPL-3.0 y MPL-2.0, con las condiciones del
   dictamen `dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`, §6 (y el §5 del diseño). Condición
   previa: `publish_lists.py` adjunta la fuente de cada lista compilada; hasta entonces ninguna de esas
   fuentes entra en `data/sources.json`, y cada una necesita además la aprobación del titular.
   Una fuente que **incorpora** una excluida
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

Formato: `hosts`, `domains`, `adblock` o `hashes` según `docs/formats.md`. Ninguna fuente
aprobada necesita clave (`auth: null`); todas vienen sin comprimir (`archive: null`) salvo
`eset-malware-ioc` (zip del repositorio con `members: "*/samples.sha256"`, §6) y `talos-iocs`
(zip del repositorio con `members: "*.txt"`, §7). Las filas de 2026-12-06 proceden del dictamen
`docs/legal/dictamenes/2026-12-06-fuentes-mit-apache.md` y de la decisión del usuario de ese día
(fichas en §7). `norwegianlist` no es una fuente publicada: se descarga **solo para restarla**
de `durablenapkin-scam` (`kind: "exclude"`) y nunca se redistribuye. Las filas de 2026-12-10 proceden del dictamen
`docs/legal/dictamenes/2026-12-10-revision-fuentes-por-licencia.md` y de la decisión del usuario de ese día (ficha en
§9); `echap-stalkerware-hashes` lee solo la columna `SHA256` de un CSV (formato `hashes-csv`, `docs/formats.md`).

| `id` | Nombre (manifiesto) | `kind` | URL de descarga exacta | Formato | Licencia (SPDX) | Acceso | Veredicto |
|---|---|---|---|---|---|---|---|
| [`shadowwhisperer-ads`](#shadowwhisperer-ads) | ShadowWhisperer BlockLists (Ads) | ads | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Ads` | domains | Unlicense | libre, sin registro | **aprobada con condiciones** |
| [`shadowwhisperer-tracking`](#shadowwhisperer-tracking) | ShadowWhisperer BlockLists (Tracking) | trackers | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Tracking` | domains | Unlicense | libre, sin registro | **aprobada con condiciones** |
| [`shadowwhisperer-malware`](#shadowwhisperer-malware) | ShadowWhisperer BlockLists (Malware) | malware | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware` | domains | Unlicense | libre, sin registro | **retirada** (2026-12-20) |
| [`eset-malware-ioc`](#eset-malware-ioc) | ESET malware-ioc | hashes | `https://github.com/eset/malware-ioc/archive/refs/heads/master.zip` | hashes (zip, `members: "*/samples.sha256"`) | BSD-2-Clause (excepción nominativa del usuario) | libre, sin registro | **aprobada** |
| [`anudeep-adservers`](#anudeep-adservers) | Anudeep's Blacklist (adservers) | ads | `https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt` | hosts | MIT | libre, sin registro | **aprobada con condiciones** |
| [`perflyst-android-tracking`](#perflyst-android-tracking) | Perflyst PiHoleBlocklist (Android Tracking) | trackers | `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt` | domains | MIT | libre, sin registro | **aprobada con condiciones** |
| [`perflyst-session-replay`](#perflyst-session-replay) | Perflyst PiHoleBlocklist (Session Replay) | trackers | `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SessionReplay.txt` | domains | MIT | libre, sin registro | **aprobada con condiciones** |
| [`cert-polska`](#cert-polska) | CERT Polska Warning List (NASK-PIB) | phishing | `https://hole.cert.pl/domains/v2/domains.txt` | domains | `LicenseRef-CERT-Polska-Warning-List` (licencia propia; excepción nominativa del usuario) | libre, sin registro | **aprobada** |
| [`durablenapkin-scam`](#durablenapkin-scam) | Scam Blocklist (durablenapkin) | phishing | `https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt` | hosts (`exclude: ["norwegianlist"]`) | MIT | libre, sin registro | **aprobada con condiciones** (2026-12-06) |
| [`infinitytec-scams`](#infinitytec-scams) | infinitytec blocklists (scams-and-phishing) | phishing | `https://raw.githubusercontent.com/infinitytec/blocklists/master/scams-and-phishing.txt` | adblock | MIT | libre, sin registro | **aprobada con condiciones** (2026-12-06) |
| [`shadowwhisperer-scam`](#shadowwhisperer-scam) | ShadowWhisperer BlockLists (Scam) | phishing | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam` | domains | Unlicense | libre, sin registro | **aprobada con condiciones** (2026-12-06) |
| [`nocoin`](#nocoin) | NoCoin Filter List (hoshsadiq) | malware | `https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt` | hosts | MIT | libre, sin registro | **aprobada con condiciones** (2026-12-06) |
| [`talos-iocs`](#talos-iocs) | Cisco Talos IOCs | hashes | `https://github.com/Cisco-Talos/IOCs/archive/refs/heads/main.zip` | hashes (zip, `members: "*.txt"`) | CC0-1.0 | libre, sin registro | **aprobada con condiciones** (2026-12-06) |
| [`echap-stalkerware-hashes`](#echap-stalkerware-hashes) | Echap stalkerware-indicators (hashes) | hashes | `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/samples.csv` | hashes-csv (`column: "SHA256"`) | CC-BY-4.0 | libre, sin registro | **aprobada con condiciones** (2026-12-10) |
| [`echap-stalkerware-domains`](#echap-stalkerware-domains) | Echap stalkerware-indicators (C2 domains) | malware | `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts` | domains | CC-BY-4.0 | libre, sin registro | **aprobada con condiciones** (2026-12-10) |
| [`adguard-cname-trackers`](#adguard-cname-trackers) | AdGuard CNAME disguised trackers list | trackers | `https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt` | domains | MIT (excepción nominativa del usuario) | libre, sin registro | **aprobada** (excepción, 2026-12-06) |
| [`norwegianlist`](#norwegianlist) | Dandelion Sprout's Nordic filters (NorwegianList) | exclude | `https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt` | adblock | `LicenseRef-Dandelicence` (Dandelicence 1.4) | libre, sin registro | **solo para restar**; nunca se publica |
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

**Resultado por tipo de lista:** los cinco tipos (`ads`, `trackers`, `phishing`, `malware` y
`hashes`) tienen fuentes aprobadas; las de `hashes` son `eset-malware-ioc`, `talos-iocs` y
`echap-stalkerware-hashes` (ver §6).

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
  `- ShadowWhisperer BlockLists: Ads, Tracking, Scam (Unlicense, public domain) - https://github.com/ShadowWhisperer/BlockLists`
  (`Scam` se añadió el 2026-12-06, §7; `Malware` se quitó el 2026-12-20, ver
  [`shadowwhisperer-malware`](#shadowwhisperer-malware))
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
- **Veredicto (2026-12-20): retirada.** El 2026-12-20 una medición propia del proyecto (FP-0)
  comparó los dominios de esta lista con listas públicas de las webs más visitadas. De los 372 que
  aparecían entre las 100 000 primeras, el proyecto consideró 37 webs conocidas y legítimas; casi
  todas sus entradas (99,7 %) no las confirma ninguna otra fuente, y la lista no fecha sus entradas.
  Con el criterio del proyecto de evitar falsos positivos, la fuente sale de `data/sources.json` y
  de la V1, y la lista publicada se retiró ese día. La medición no valora la lista para otros usos
  ni ningún dominio concreto.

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
  terceros (el instalador de Pi-hole ofrece por defecto la lista unificada de StevenBlack,
  excluida aquí: `https://raw.githubusercontent.com/pi-hole/pi-hole/master/automated%20install/basic-install.sh`,
  consultado el 2026-12-04), y el revisor midió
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
  es una licencia propia. No dice nada expreso sobre la redistribución, aunque «any purpose» la
  comprende. Tampoco tiene cláusula de compartir igual.
- **Decisión del usuario (2026-12-04):** se amplía el §5 con una excepción nominativa para esta
  licencia (ver §1.1 de este dictamen y §5 y §11 del diseño). Con ello la fuente encaja en la
  política.
- **Entrada para `data/sources.json`:** `id: "cert-polska"`, `kind: "phishing"`,
  `format: "domains"`, `url: "https://hole.cert.pl/domains/v2/domains.txt"`, `archive: null`,
  `auth: null`, `name: "CERT Polska Warning List (NASK-PIB)"`,
  `license: "LicenseRef-CERT-Polska-Warning-List"`,
  `legal: "docs/legal/fuentes-de-datos.md#cert-polska"`. Tamaño actual ≈ 2,7 MB
  (`content-length: 2675902`).
- **Atribución.** No es obligatoria, pero se pone para que la app muestre fuente y licencia
  (§8.4 del diseño). `NOTICE`:
  `- CERT Polska Warning List (NASK-PIB), used under its data usage policy (https://cert.pl/en/warning-list/). No cooperation, partnership, endorsement, certification or support by NASK-PIB or CERT Polska is implied.`
- **Condiciones:** (a) sin logotipos ni nombres de NASK-PIB/CERT Polska fuera de la atribución
  anterior; la app y la web nunca presentan a CERT Polska como socio o avalista; (b) no
  alarmismo (§4): «bloqueado porque figura en la Lista de advertencias de CERT Polska»; (c) si
  cambia la «Data usage policy», la fuente se suspende hasta nueva revisión; (d) la lista se
  centra en estafas dirigidas a usuarios de Polonia: protección útil pero parcial, y así se
  dice en la app.
- **Veredicto:** aprobada (por excepción nominativa del usuario).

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
- **Veredicto:** rechazada. El usuario decidió el 2026-12-04 no pedir permiso a abuse.ch ni a
  Spamhaus: URLhaus queda fuera.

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
- **Veredicto:** rechazada. El usuario decidió el 2026-12-04 no pedir permiso: MalwareBazaar
  queda fuera. Ver §6 para la búsqueda de alternativas.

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
- **Veredicto:** rechazada (no verificable). El usuario decidió el 2026-12-04 no abrir un
  *issue* a los mantenedores. Solo se reconsideraría si ellos publican por su cuenta los orígenes
  y sus licencias.
- **Re-verificación (2026-12-06, a petición del usuario):** sigue rechazada: orígenes aún no
  declarados; PhishStats (cl. 5) y OpenPhish prohíben redistribuir; sin actualizaciones desde el
  2026-10-02; phish.co.za sigue en 503. Dictamen: `dictamenes/2026-12-06-phishing-database-reverificacion.md`.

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
   Perflyst: *issues* de GitHub; CERT Polska: objeción ante la UKE, art. 21 de la ley polaca; Echap: *issues* de
   GitHub o `contact AT echap.eu.org`).
   El texto de la plantilla y de `SECURITY.md` lo redactará el abogado digital en su tarea.
3. **Cambios de licencia de las fuentes.** Las licencias se revisan en cada nueva fuente y, al
   menos, cada seis meses. Si una fuente cambia a una licencia no permitida, sale de
   `data/sources.json` y la siguiente compilación la elimina. Los datos ya publicados bajo la
   licencia anterior siguen amparados por ella (la Unlicense se declara «in perpetuity» y la MIT
   no prevé revocación), pero no se descargan más. La revisión semestral incluye el riesgo del
   §4.6.

   **Echap** (`echap-stalkerware-hashes` y `echap-stalkerware-domains`, CC-BY-4.0) entra en esta revisión; la
   próxima, el **2027-06-10**. Se leen la línea de licencia de su `README.md` (§«License») y su párrafo de fuentes
   («These indicators are largely based on…»). Si cambia la licencia o el README pasa a declarar fuentes ajenas, las
   dos entradas salen de `data/sources.json` (suspensión; condición (g) de su ficha, §9). **La suspensión exige editar
   también el paso «Echap in both lists» de `.github/workflows/lists.yml`**, que exige las dos entradas de Echap y
   falla si faltan; hasta que se edite, la publicación de las listas se detiene (falla cerrada, sin publicar datos de
   Echap). Con la suspensión se retiran sus nombres de `NOTICE` y del `README.md` en la siguiente publicación, como en
   la retirada del crédito (abajo).

   **Peticiones de los autores de una fuente** (crédito, licencia, dejar de usarla): por un *issue* con la plantilla
   «Licencia o crédito de una fuente de datos» (`.github/ISSUE_TEMPLATE/licencia-o-credito.yml`), o por el canal
   que la fuente prefiera; la plantilla «Dominio bloqueado por error» del §4.2 sigue pendiente (P6-02).

   **Retirada del crédito a petición** (condición (g) de la ficha de Echap; §3(a)(3) CC BY 4.0). Si Echap pide que se
   retire su crédito, en la siguiente publicación se quita su nombre de `NOTICE`, del `README.md`, del `name` del
   manifiesto (que pasa a «stalkerware-indicators (hashes)» / «stalkerware-indicators (C2 domains)») y de su fila del
   §2, del §4.2 y del §4.7; y de `apps_known_malware_match` (y `files_known_match_sentence`) en la siguiente versión
   de la app, en la medida razonablemente posible. Se conservan la licencia y la indicación de que se modificó la fuente
   (§3(a)(1)(B) y (C) CC BY 4.0, verificados el 2026-12-11); la URL de la fuente solo se conserva si Echap no pide
   retirarla también (§3(a)(1)(A)(v)), y la petición se registra en la ficha. Con la retirada cambian las pruebas literales `test_notice_attributions`, `test_readme_credits_echap`,
   `NoticeTest` y `AppStringsTest`; la CI no depende del nombre (identifica a Echap por el prefijo de su URL de
   descarga).
4. **Procedencia no auditable al 100 %.** ShadowWhisperer y Anudeep declaran que sus listas son
   propias; no es verificable línea a línea. El riesgo es bajo (datos fácticos sueltos no son
   obras) y se mitiga con la revisión periódica y con el canal de reclamación.
5. **abuse.ch.** Si el proyecto ya creó una cuenta en abuse.ch, el uso no comercial con
   autenticación no está prohibido, pero **la redistribución de derivados sí**, sin
   consentimiento expreso; no debe publicarse ningún dato de URLhaus ni de MalwareBazaar.
   **Ninguna fuente aprobada necesita clave de acceso: el secreto de repositorio
   `ABUSECH_AUTH_KEY` no es necesario y no debe crearse** (Task 7, paso 4, queda sin ese
   secreto). Todas las entradas de `data/sources.json` llevan `auth: null`.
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
7. **App marcada por error** (dictamen de 2026-12-09, I3). Es el cauce de rectificación del desarrollador de una app
   que la pestaña «Apps» muestra como coincidencia con malware conocido (el §4.2 cubre los dominios bloqueados;
   `README.md` enlaza este apartado):

   > **App marcada por error.** Si desarrollas o distribuyes una app o un archivo que EgtKorin muestra como
   > coincidencia con malware conocido y crees que es un error, abre un *issue* en el repositorio con el nombre del
   > paquete o del archivo, la versión y el SHA-256 que muestra la ficha. No adjuntes el archivo. Si se confirma que
   > el archivo es legítimo, su hash se añade a `data/hashes-allow.txt` y deja de coincidir desde la siguiente
   > publicación de las listas. Además, te indicaremos qué fuente lo incluye (ESET `malware-ioc`, Cisco Talos IOCs o
   > Echap `stalkerware-indicators`) para que puedas pedir allí la corrección.

   El repositorio es `https://github.com/Egt17baa/EgtKorin/issues` (§4.2). El mecanismo técnico es
   `data/hashes-allow.txt` (`docs/formats.md`, «Hashes permitidos»).

## 5. Conclusión

**Fuentes aprobadas para Task 2 (`data/sources.json`):**

| `id` | `kind` | `format` | `archive` | `auth` | `license` | URL |
|---|---|---|---|---|---|---|
| `shadowwhisperer-ads` | ads | domains | null | null | Unlicense | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Ads` |
| `anudeep-adservers` | ads | hosts | null | null | MIT | `https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt` |
| `shadowwhisperer-tracking` | trackers | domains | null | null | Unlicense | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Tracking` |
| `perflyst-android-tracking` | trackers | domains | null | null | MIT | `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt` |
| `perflyst-session-replay` | trackers | domains | null | null | MIT | `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SessionReplay.txt` |
| `cert-polska` | phishing | domains | null | null | LicenseRef-CERT-Polska-Warning-List | `https://hole.cert.pl/domains/v2/domains.txt` |
| `eset-malware-ioc` | hashes | hashes | zip (`members: "*/samples.sha256"`) | null | BSD-2-Clause | `https://github.com/eset/malware-ioc/archive/refs/heads/master.zip` |
| `adguard-cname-trackers` | trackers | domains | null | null | MIT | `https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt` |
| `durablenapkin-scam` | phishing | hosts | null | null | MIT | `https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt` |
| `infinitytec-scams` | phishing | adblock | null | null | MIT | `https://raw.githubusercontent.com/infinitytec/blocklists/master/scams-and-phishing.txt` |
| `shadowwhisperer-scam` | phishing | domains | null | null | Unlicense | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam` |
| `nocoin` | malware | hosts | null | null | MIT | `https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt` |
| `talos-iocs` | hashes | hashes | zip (`members: "*.txt"`) | null | CC0-1.0 | `https://github.com/Cisco-Talos/IOCs/archive/refs/heads/main.zip` |
| `echap-stalkerware-hashes` | hashes | hashes-csv (`column: "SHA256"`) | null | null | CC-BY-4.0 | `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/samples.csv` |
| `echap-stalkerware-domains` | malware | domains | null | null | CC-BY-4.0 | `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts` |

**Fuente solo de exclusión** (se descarga para restarla de `durablenapkin-scam`; `kind: "exclude"`,
nunca entra en el manifiesto ni en `NOTICE`):

| `id` | `kind` | `format` | `archive` | `auth` | `license` | URL |
|---|---|---|---|---|---|---|
| `norwegianlist` | exclude | adblock | null | null | LicenseRef-Dandelicence | `https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt` |

Cada entrada enlaza a `docs/legal/fuentes-de-datos.md#<id>`.

Ninguna fuente usa `auth: "abusech"` y el secreto `ABUSECH_AUTH_KEY` no es necesario.

**Decisiones del usuario aplicadas (2026-12-04):**

1. URLhaus y MalwareBazaar quedan fuera; no se pide permiso a abuse.ch/Spamhaus.
2. Excepción nominativa al §5 para la licencia de CERT Polska; `cert-polska` aprobada para
   `phishing`.
3. Phishing.Database sigue rechazada; no se abre *issue*.
4. Hashes: segunda búsqueda (§6) y, a su resultado, excepción nominativa al §5 para ESET
   `malware-ioc` (BSD-2-Clause), aprobada como fuente de `hashes` (respuesta «Si»). El plan se
   ha enmendado para admitir zip con varios miembros (`members`).

**Decisiones del usuario aplicadas (2026-12-06):** se aprueban las fuentes del dictamen
`docs/legal/dictamenes/2026-12-06-fuentes-mit-apache.md` (§7 de este documento) y la excepción
nominativa AdGuard cname-trackers, limitada a `combined_disguised_trackers_justdomains.txt`
(§2.4 y §7 del diseño `docs/superpowers/specs/2026-12-06-plan-4-filtro-dns-y-actualizador-design.md`).
Phishing.Database sigue rechazada.

## 6. Fuentes de hashes

Segunda búsqueda (2026-12-04) de listas de hashes de ficheros de malware con licencia MIT,
Apache-2.0, CC0 o dominio público, o claramente equivalente (señalada para decisión del usuario,
como CERT Polska). Criterios adicionales, por el §4 del diseño (solo una coincidencia exacta de
SHA-256 con una lista de malware conocido se muestra, y como «coincidencia con malware conocido», nunca como
una afirmación de que la app es malware): (a) la fuente debe afirmar que los hashes son
de **muestras maliciosas**, no de cualquier fichero analizado; (b) SHA-256; (c) actualización
viva; (d) descarga automatizable sin clave.

| `id` | Licencia | Veredicto |
|---|---|---|
| [`eset-malware-ioc`](#eset-malware-ioc) | BSD-2-Clause | **aprobada** (excepción nominativa, decisión del usuario 2026-12-04) |
| [`talos-iocs`](#talos-iocs) | CC0-1.0 | **aprobada con condiciones** (decisión del usuario 2026-12-06; ficha en §7) |
| [`echap-stalkerware-hashes`](#echap-stalkerware-hashes) | CC-BY-4.0 | **aprobada con condiciones** (decisión del usuario 2026-12-10; ficha en §9) |
| [`unit42-iocs`](#unit42-iocs) | MIT | **rechazada** como fuente del canal |
| [`unit42-timely-threat-intel`](#unit42-timely-threat-intel) | GPL-3.0 | **rechazada** |
| [`yaraify`](#yaraify) | CC0 | **rechazada** (no pertinente) |
| [`malshare`](#malshare) | licencia propia restrictiva | **rechazada** |
| [`cisa-advisories`](#cisa-advisories) | obra del Gobierno de EE. UU. | **rechazada** como fuente del canal |
| `malwarebazaar`, `virusshare` | ver §3 | **rechazadas** |

**Conclusión:** ninguna fuente de hashes cumplía la lista cerrada del §5. El usuario aprobó el
2026-12-04 una excepción nominativa para ESET `malware-ioc`, que pasa a ser la fuente de
`hashes`. Las demás siguen rechazadas.

### eset-malware-ioc

- **Fuentes primarias consultadas (2026-12-04)** (repositorio `https://github.com/eset/malware-ioc`,
  leído con git; rama por defecto `master` según `git ls-remote --symref` (`ref: refs/heads/master
  HEAD`); último *commit* `1889c1d8eecdf4cf2b4e936a380d5d8ceceda281`, 2026-12-01, actividad
  continua 2023–2026):
  - `LICENSE` (BSD-2-Clause; texto íntegro abajo, en el aviso de `NOTICE`).
  - `README.adoc`: «`samples.md5`, `samples.sha1` and `samples.sha256` files are newline separated
    list of hexadecimal digests of malware samples», «If you've found false positives give us
    the details in an issue report» y «These are licensed under the permissive BSD two-clause
    license».
  - Formato de descarga: documentación de GitHub, `https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives`
    (la URL de archivo de una rama es `https://github.com/OWNER/REPO/archive/refs/heads/BRANCH.tar.gz`
    y «You can use either `.zip` or `.tar.gz`»). Los archivos se generan bajo demanda; el
    contenido sigue a la rama.
- **Decisión del usuario (2026-12-04, respuesta «Si»):** excepción nominativa al §5 para estos
  datos bajo BSD-2-Clause (§1.1; §5 y §11 del diseño).
- **Análisis jurídico:** la BSD-2-Clause es permisiva, sin compartir igual ni restricción de uso;
  exige (1) conservar el aviso, las condiciones y la exención en la redistribución en forma
  fuente y (2) reproducirlos en la documentación u otros materiales que acompañen la
  distribución en forma binaria. Las listas KHS1 compiladas y la APK son «forma binaria»; las
  publicaciones del canal y el repositorio son la documentación que las acompaña. Mostrar el
  aviso completo en la pantalla «Licencias» de la app (y tenerlo en `NOTICE`) cumple la
  condición 2. Sin logotipos ni nombre de ESET fuera de la atribución; nunca se presenta a ESET
  como socio o avalista (la cláusula de no aval de la BSD-3 no existe en la BSD-2, pero el
  §10.5 del diseño lo exige igualmente).
- **Comprobación del contenido (commit `1889c1d`):** 152 ficheros `samples.sha256` (8 de ellos
  en subcarpetas de dos niveles, p. ej. `UAC-0099/MATCHBOIL/samples.sha256`); 6 187 líneas con un
  SHA-256 válido (6 158 distintos), todas en ficheros que el README de ESET define como
  «digests of malware samples»; incluye campañas de *spyware* Android (`aridspy/`, `dazzlespy/`,
  `promptspy/`…). No contiene el SHA-256 del fichero vacío. (La cifra de 6 178 de la primera
  versión de este dictamen procedía de un recuento que concatenaba los ficheros sin separador;
  ver la nota de calidad.)
- **Nota de calidad de datos:** 359 hashes en mayúsculas; 1 línea con un espacio final
  (`backdoordiplomacy`); 1 línea vacía (`xdspy`); 9 ficheros sin salto de línea final. Si los
  miembros se concatenan sin separador, el último hash de un fichero y el primero del siguiente
  forman una línea de 128 caracteres hexadecimales; otras variantes mal formadas (p. ej. 65
  caracteres hexadecimales) son posibles en el futuro. Tratamiento: el fetcher concatena los
  miembros **separados por salto de línea** (plan enmendado), y `korin` (`parse_hash_lines` en
  `core/crates/korin-core/src/hashset.rs`) recorta espacios, ignora las líneas vacías, acepta
  mayúsculas y cuenta como `skipped` cualquier línea que no sea exactamente 64 caracteres
  hexadecimales (128, 65, etc.), sin abortar.
- **Riesgo residual:** que entre un hash de un fichero legítimo (p. ej. un binario legítimo
  abusado en una campaña). Mitigación: (a) solo una coincidencia **exacta** de SHA-256 se
  presenta, y como una coincidencia con la lista de malware conocido, no como una afirmación sobre la app ni sobre
  el hash: la app nombra las fuentes de la lista («fuentes de la lista: ESET, Cisco Talos y Echap»), no la de cada hash,
  porque KHS1 no guarda la procedencia (dictamen de 2026-12-09, I1 y M2); (b) el
  desarrollador afectado puede pedir la rectificación por el cauce del §4.7 («App marcada
  por error»); confirmado el error, el hash se añade a `data/hashes-allow.txt`; (c) los falsos positivos se
  comunican a ESET por su canal (*issues* de GitHub) y, mientras, el proyecto puede excluir el
  hash en su compilación; (d) revisión semestral de la licencia y del README.
- **Entrada exacta para `data/sources.json`:**
  `id: "eset-malware-ioc"`, `kind: "hashes"`, `format: "hashes"`,
  `url: "https://github.com/eset/malware-ioc/archive/refs/heads/master.zip"`,
  `archive: "zip"`, `members: "*/samples.sha256"`, `auth: null`,
  `name: "ESET malware-ioc"`, `license: "BSD-2-Clause"`,
  `legal: "docs/legal/fuentes-de-datos.md#eset-malware-ioc"`.
  Notas técnicas: (1) GitHub redirige esa URL a `codeload.github.com`, que el fetcher debe
  seguir; (2) los miembros del zip llevan el prefijo `malware-ioc-master/`, de modo que el
  patrón debe tener semántica `fnmatch` (el `*` atraviesa `/`), para casar también los 8
  ficheros de dos niveles; con semántica de *glob* por segmentos no casaría ninguno; (3) desde
  esta sesión no se pudo descargar el zip (el proxy de la sesión deniega `github.com/…/archive`
  y `codeload.github.com` para este repositorio); la prueba real queda para el flujo de Actions.
  El texto concatenado ocupa unos 0,4 MB.
- **Texto exacto para `NOTICE`:**

  ```text
  - ESET malware-ioc (BSD-2-Clause), samples.sha256 files - https://github.com/eset/malware-ioc

  Copyright (c) 2014-2018 ESET spol. s r.o.
  All rights reserved.

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions are met:

  1. Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

  2. Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
  DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
  FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
  DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
  SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
  CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
  OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
  OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
  ```

  El mismo texto se muestra en la pantalla «Licencias» de la app, lo que cumple la condición 2.
- **Veredicto:** aprobada (excepción nominal, decisión del usuario 2026-12-04).

### unit42-iocs

- **Fuentes primarias consultadas (2026-12-04):** `https://github.com/pan-unit42/iocs` (git):
  `LICENSE` MIT «Copyright (c) 2018 Palo Alto Networks»; `README.md`: «indicators related to
  Unit 42 Public Reports». Último *commit*: 2025-08-17.
- **Análisis:** licencia compatible. Pero son 332 ficheros heterogéneos (txt, json, csv, php…)
  que mezclan dominios, URL, IP y hashes; varios informes describen binarios **legítimos**
  usados en *side-loading* junto a los maliciosos (p. ej. ficheros `TA551/*-IOCs-for-IcedID.txt`
  mencionan «legitimate»), y extraer cualquier cadena de 64 hex podría marcar como malware un
  binario legítimo (§4). Sin actividad desde agosto de 2025.
- **Veredicto:** rechazada como fuente del canal. La licencia permitiría, con aviso MIT, usar
  hashes concretos revisados a mano en una lista propia del proyecto.

### unit42-timely-threat-intel

- **Fuente primaria consultada (2026-12-04):** `https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel`
  (git): `LICENSE` = GNU GPL v3.
- **Veredicto:** rechazada (GPL, excluida por el §4).

### yaraify

- **Fuentes primarias consultadas (2026-12-04):** `https://abuse.ch/terms-of-use/` (cláusula 3.4,
  CC0), `https://yaraify.abuse.ch/api/` y `https://yaraify.abuse.ch/faq/`.
- **Análisis:** licencia CC0, pero YARAify es un servicio de análisis de ficheros con reglas YARA:
  solo ofrece consultas por API con clave, sin exportación de hashes de malware, y los ficheros
  enviados no son necesariamente maliciosos. Recolectar hashes por API sería además el uso
  automático masivo que limita la cláusula 7.3.
- **Veredicto:** rechazada (no pertinente).

### malshare

- **Fuentes primarias consultadas (2026-12-04):** `https://malshare.com/about.php` («Not all files
  in our system are malicious») y `https://malshare.com/tos.php`: licencia de uso que prohíbe
  «reuse site for distribution to third parties», exige notificar el uso comercial y es
  revocable.
- **Veredicto:** rechazada.

### cisa-advisories

- **Fuentes primarias consultadas (2026-12-04):** `https://cisa.gov/intellectual-property-policy`
  (solo trata marcas) y `https://www.cisa.gov/privacy-policy` (sin declaración de copyright).
  Por búsqueda web: la política de enlaces de CISA califica el sitio de «public domain website»,
  y su guía de código abierto dice que las obras del Gobierno federal no son protegibles en
  EE. UU. y que CISA renuncia con CC0 fuera de EE. UU. **para su código**. No he leído una
  declaración equivalente para los avisos.
- **Análisis:** los avisos de CISA son obras del Gobierno federal (17 U.S.C. § 105), de dominio
  público en EE. UU.; fuera de EE. UU. no consta una renuncia para los avisos, y muchos son
  conjuntos con agencias extranjeras (no son obra federal en su totalidad). Además, los IOC van
  aviso por aviso (STIX/PDF), sin una lista consolidada de hashes.
- **Veredicto:** rechazada como fuente del canal (estatus fuera de EE. UU. no confirmado, sin
  fichero consolidado).

## 7. Fuentes añadidas el 2026-12-06 (Plan 4)

Fichas resumidas del dictamen `docs/legal/dictamenes/2026-12-06-fuentes-mit-apache.md` (fuentes
primarias, recuentos y análisis completos allí; consultas del 2026-12-06). Las aprobó el usuario
el 2026-12-06, con la excepción nominativa de AdGuard cname-trackers (§5). En todas rige el
mensaje neutro del §4 del diseño: la app solo dice que un dominio o un fichero «figura en la lista
X», nunca que «es» una estafa o malware, y siempre ofrece «Permitir».

### durablenapkin-scam

- **Fuentes primarias:** `https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/LICENSE`
  (MIT, «Copyright (c) 2019 durablenapkin»); cabecera de `hosts.txt`: `# License: MIT
  (https://mit-license.org/)`, la licencia cubre los datos. README: curación manual; entre sus
  recursos cita la NorwegianList (ver abajo).
- **Descarga:** `https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt`,
  formato `hosts`, sin comprimir, sin clave. `kind: "phishing"`, `license: "MIT"`.
- **Condiciones:**
  - (a) **Imprescindible:** en la compilación se **restan** todos los dominios presentes en la
    NorwegianList (`exclude: ["norwegianlist"]` en `data/sources.json`; `docs/formats.md`,
    «Compilación de listas»). Se resta solo de esta fuente, antes de unirla a `phishing`; **no**
    se usa `data/never-block.txt`, que desbloquearía esos dominios también en las demás listas.
    Si la NorwegianList no se descarga o no aporta ninguna entrada, la compilación falla: nunca
    se publica durablenapkin sin la resta.
  - (b) Aviso MIT completo en `NOTICE` y en la pantalla «Licencias».
  - (c) Mensaje neutro: «bloqueado porque figura en Scam Blocklist (durablenapkin)».
  - (d) Si el README pasa a declarar que incorpora listas ajenas, la fuente se suspende.
- **Atribución.** Manifiesto: `name: "Scam Blocklist (durablenapkin)"`, `license: "MIT"`.
  `NOTICE`: `- Scam Blocklist (durablenapkin), hosts.txt (MIT) - Copyright (c) 2019 durablenapkin - https://github.com/durablenapkin/scamblocklist`.
- **Veredicto:** aprobada con condiciones (la condición (a) es requisito para dejar de ser dudosa).

#### norwegianlist

- **Qué es:** `https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt`,
  licencia Dandelicence 1.4 (`https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LICENSE.md`),
  que no es MIT, Apache ni CC0: **fuera del §5**, rechazada como fuente publicada (dictamen de
  2026-12-06, §0.4).
- **Uso permitido aquí:** solo **restar** sus dominios de `durablenapkin-scam` (condición (a)
  de arriba). En `data/sources.json` lleva `kind: "exclude"`: `fetch_sources.py` la descarga en
  Actions, `korin lists build` la lee solo para la resta y **nunca** la publica: no genera lista,
  no figura en `sources` de ninguna lista del manifiesto, no se sube a la publicación y no va en
  `NOTICE` (no se redistribuye nada de ella). `korin manifest check` y `publish_lists.py` solo
  admiten los cinco `kind` publicados, así que `exclude` no puede llegar a publicarse.
- **Lectura para la resta:** sus reglas de tiendas falsas llevan opciones (`||dominio^$doc,…`),
  que una lista publicada descartaría. Para restar se ignoran las opciones, y `||dominio^` cubre
  también los subdominios (`www.dominio`). Medido el 2026-12-06: 14 dominios base de
  durablenapkin coinciden, todos en reglas con `$doc`.
- **Veredicto:** solo para restar; nunca se publica.

### infinitytec-scams

- **Fuentes primarias:** `https://raw.githubusercontent.com/infinitytec/blocklists/master/LICENSE`
  (MIT, «Copyright (c) 2025 infinitytec»); cabecera de `scams-and-phishing.txt`: «Released under
  the MIT license» y «Some additional sources», entre ellas
  `https://github.com/Snota418/Youtube-spam-host-list` (MIT, «Copyright (c) 2022 Snota418»; 771 de
  sus 834 dominios están en infinitytec). Las demás son periodistas e investigadores que publican
  hechos.
- **Descarga:** `https://raw.githubusercontent.com/infinitytec/blocklists/master/scams-and-phishing.txt`,
  formato `adblock` (`||dominio^` sin opciones), sin comprimir, sin clave. `kind: "phishing"`.
- **Condiciones:** (a) aviso MIT de infinitytec **y** de Snota418 en `NOTICE` y en «Licencias»;
  (b) el ámbito incluye «fake news … to a limited extent»: la app nunca afirma que el sitio sea
  una estafa; (c) revisión semestral de la cabecera; si aparece una lista de licencia no
  compatible, se suspende; (d) solo `scams-and-phishing.txt`, nunca `medicalpseudoscience`,
  `mlm`, `clickbait` ni `ai-slop`.
- **Atribución.** Manifiesto: `name: "infinitytec blocklists (scams-and-phishing)"`,
  `license: "MIT"`. `NOTICE`: infinitytec y Snota418 con sus avisos de copyright y el texto MIT.
- **Veredicto:** aprobada con condiciones.

### shadowwhisperer-scam

- **Fuentes primarias:** las de `shadowwhisperer-ads` (§3): Unlicense; «Lists are made from a
  custom script and manual additions» y «I will not merge other lists». Cabecera de `Lists/Scam`:
  «Fake freight, gift cards, products, support, pet sales, news, etc *Not directly malware».
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam`,
  formato `domains`, sin comprimir, sin clave. `kind: "phishing"`, `license: "Unlicense"`.
- **Condiciones:** las (a)–(e) de `shadowwhisperer-ads`; mensaje neutro, porque el ámbito incluye
  «news».
- **Atribución.** Manifiesto: `name: "ShadowWhisperer BlockLists (Scam)"`. `NOTICE`: la línea de
  ShadowWhisperer pasa a «Ads, Tracking, Malware, Scam».
- **Veredicto:** aprobada con condiciones (Unlicense, ya dentro del §5; no es MIT/Apache).

### nocoin

- **Fuentes primarias:** `https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/LICENSE`
  (MIT, «Copyright (c) 2017 Hosh»); cabecera de `hosts.txt`: `License: https://mit-license.org/`.
  Lista comunitaria; no declara incorporar otras listas. Último *commit* que toca `hosts.txt`:
  2026-09-12.
- **Descarga:** `https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt`,
  formato `hosts`, sin comprimir, sin clave. `kind: "malware"` (no hay `kind` de minería).
- **Condiciones:** (a) solo `hosts.txt`; (b) aviso MIT; (c) mensaje neutro («minería en
  navegador»); (d) retirarla si `hosts.txt` pasa de 18 meses sin *commits*.
- **Atribución.** Manifiesto: `name: "NoCoin Filter List (hoshsadiq)"`, `license: "MIT"`.
  `NOTICE`: `- NoCoin Filter List, hosts.txt (MIT) - Copyright (c) 2017 Hosh - https://github.com/hoshsadiq/adblock-nocoin-list`.
- **Veredicto:** aprobada con condiciones (valor práctico bajo).

### talos-iocs

- **Fuentes primarias:** `https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/LICENSE` (texto
  íntegro de CC0 1.0 Universal, con renuncia a los derechos *sui generis* y licencia subsidiaria);
  README: IOC de la investigación propia publicada en el blog de Talos, «to add to your
  blocklists».
- **Descarga:** `https://github.com/Cisco-Talos/IOCs/archive/refs/heads/main.zip`,
  `archive: "zip"`, `members: "*.txt"` (`*` atraviesa `/`: el zip lleva el prefijo
  `IOCs-main/<año>/<mes>/`). Desde la sesión de Claude el proxy devuelve 403; la descarga se
  prueba en Actions. `kind: "hashes"`, `format: "hashes"`, `license: "CC0-1.0"`.
- **Condiciones:**
  - (a) **Solo `hashes`.** Los `.txt` mezclan SHA-256 con IP, URL y dominios de webs legítimas
    comprometidas: con `format: "hashes"` solo se extraen SHA-256 (las demás líneas se descartan
    y cuentan como `skipped`); **nunca** se extraen dominios ni URL.
    Como la mayoría de líneas no son SHA-256, su entrada en `data/sources.json` fija `max_skipped_ratio: 0.9` con `min_entries: 4500` (decisión 7, §14; `docs/formats.md`).
  - (b) Solo coincidencia exacta, y la app nombra las **fuentes de la lista** («fuentes de la lista: ESET,
    Cisco Talos y Echap»), no la de cada hash: KHS1 no guarda de qué fuente viene cada uno, así que no puede decir
    «figura en Cisco Talos IOCs» de un hash concreto (dictamen de 2026-12-09, M2). Sin logotipos ni
    marca de Cisco/Talos fuera de la atribución, y sin presentarlos como socios.
  - (c) Exclusión manual de hashes que resulten ser de binarios legítimos: se añaden a
    `data/hashes-allow.txt` (un SHA-256 en minúsculas por línea, con un comentario que diga el
    fichero y el motivo), que `korin lists build --hashes-allow` resta de la lista `hashes` tras
    unir todas las fuentes (`docs/formats.md`, «Compilación de listas»).
  - (d) Atribución de cortesía en `NOTICE` (CC0 no la exige).
- **Atribución.** Manifiesto: `name: "Cisco Talos IOCs"`. `NOTICE`:
  `- Cisco Talos IOCs, SHA-256 hashes from the .txt files (CC0-1.0, public domain dedication; attribution given as a courtesy) - https://github.com/Cisco-Talos/IOCs`
  seguido de `No cooperation, partnership or endorsement by Cisco or Talos is implied.`
- **Veredicto:** aprobada con condiciones (CC0, ya dentro del §5).

### adguard-cname-trackers

- **Fuentes primarias:** `https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/LICENSE`
  (MIT, «Copyright 2021 Adguard Software Ltd»); los datos salen de la API propia de AdGuard DNS.
  Rama por defecto `master` (`git ls-remote --symref`, 2026-12-06); el fichero está en
  `data/combined_disguised_trackers_justdomains.txt` (HTTP 200, 9 424 530 bytes, 293 936
  dominios).
- **Decisión del usuario (2026-12-06):** excepción nominativa que levanta, **solo para esta
  fuente**, el principio «no copiar listas de AdGuard» (§1 y §3.1 del diseño v1); las dudas del
  dictamen (LICENSE que habla de «the Software», ficheros de datos sin cabecera de licencia)
  quedan asumidas por esa decisión.
- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt`,
  formato `domains`, sin comprimir, sin clave. `kind: "trackers"`, `license: "MIT"`.
- **Condiciones:** (a) **solo** `combined_disguised_trackers_justdomains.txt`; **nunca**
  `clickthroughs`, `microsites` ni `mail_trackers` (rompen la navegación y los enlaces de
  correo); (b) aviso MIT completo («Copyright 2021 Adguard Software Ltd») en `NOTICE` y en
  «Licencias»; (c) sin marca de AdGuard fuera de la atribución; (d) pasa por
  `data/never-block.txt` como todas.
- **Atribución.** Manifiesto: `name: "AdGuard CNAME disguised trackers list"`, `license: "MIT"`.
  `NOTICE`:
  `- AdGuard CNAME disguised trackers list, combined_disguised_trackers_justdomains.txt (MIT) - Copyright 2021 Adguard Software Ltd - https://github.com/AdguardTeam/cname-trackers`
  seguido de `No cooperation, partnership or endorsement by Adguard Software Ltd is implied.` y
  del texto de permiso MIT.
- **Veredicto:** aprobada (excepción nominativa del usuario, 2026-12-06).

## 8. Datos propios: firmas de rastreadores (Plan 5a)

### trackers-json

- **Qué es:** `data/trackers.json` (formato 1, `docs/formats.md`), lista de prefijos de paquete de
  SDK de publicidad, analítica, marketing y errores. No es una fuente de `data/sources.json`: no se
  descarga de nadie. Viaja en el repositorio y como *asset* del APK.
- **Dictamen:** `docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md` (2026-12-08),
  **favorable con condiciones**. Los prefijos son datos técnicos públicos que el proyecto redacta
  desde la documentación de cada fabricante; la lista es una base propia.
- **Procedencia:** `docs/legal/firmas-de-rastreadores.md`, con la página del fabricante y la fecha
  de consulta de **cada** `id` (63 firmas a 2026-12-08, tras la revisión del mismo día), el aviso sobre marcas, el canal de
  rectificación y los SDK omitidos. `scripts/test_data_files.py` comprueba que no falte ningún `id`.
- **Condiciones:** (a) prohibido consultar o extraer εxodus Privacy (ficha `exodus-privacy`) o
  cualquier otra base o lista de rastreadores de terceros; (b) solo el identificador, sin texto ni
  código de la documentación; (c) prefijos específicos del producto de rastreo, nunca de
  plataforma, y sin solaparse entre firmas (pruebas de `core/crates/korin-core/tests/trackers.rs`);
  (d) categoría según la descripción del propio fabricante; (e) interfaz neutra: «incluye el SDK
  *X*», sin calificar a la app ni al fabricante y sin efecto en la puntuación de riesgo.
- **Licencia:** Apache-2.0 (campo `license` del fichero). **`NOTICE` no cambia:** no incorpora
  datos ni textos de terceros.
- **Veredicto:** aprobada (datos propios del proyecto).

## 9. Fuentes añadidas el 2026-12-10 (Plan 5b)

Ficha copiada del dictamen `docs/legal/dictamenes/2026-12-10-revision-fuentes-por-licencia.md` (§3, *commit*
`1833997`, 2026-12-10), con la decisión del usuario del mismo día («Decisión del usuario (2026-12-10)» de ese
dictamen): Echap entra en el Plan 5b, Tarea 7c, después de la pantalla «Licencias» (Tarea 7b) y con la lectura por
columna del CSV (`format: "hashes-csv"`, `column: "SHA256"`). Las notas añadidas a la ficha copiada son la de (h)
cerrada, la lista «Condiciones abiertas» y la del riesgo de una entrada errónea.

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
  - **(d) cerrada** (dictamen `docs/legal/dictamenes/2026-12-11-textos-del-antimalware-de-archivos.md`, §5.1).
    Como las listas no guardan la fuente de cada entrada, no hay mensaje por fuente ni por categoría: en «Apps» y en
    «Archivos» vale la frase conjunta («fuentes de la lista: ESET, Cisco Talos y Echap») y, en el filtro, un título
    neutro que atribuye el bloqueo a «una lista» de su categoría («de phishing» o «de malware conocido»), sin
    nombrar la fuente ni el *stalkerware*. No se enlaza el recurso para víctimas en la
    ficha de la app ni del archivo. Nunca se nombra una conducta ni a una persona.
  - (e) El cauce «App marcada por error» (§4.7 de `fuentes-de-datos.md`) añade Echap a las fuentes
    a las que se remite al desarrollador (*issues* de GitHub o `contact AT echap.eu.org`).
  - (f) Sin condiciones añadidas ni medidas técnicas que impidan reutilizar las listas
    (§2(a)(5)(B) CC BY 4.0; §4.2.2 del dictamen de ampliación); sin cifrar las listas; el aviso
    legal futuro lleva la salvedad sobre datos de terceros.
  - (g) Si Echap pide que se retire su crédito, se retira (§3(a)(3)). Si cambia la licencia o
    el README pasa a declarar fuentes ajenas, se suspende.
  - (h) Opcional: escribir a Echap para confirmar «CC BY 4.0» de forma literal en el README (hoy
    solo consta por el enlace). No es requisito.
  - **(h) cerrada.** El usuario decidió el 2026-12-10 no escribir a Echap: el enlace del README a la CC BY 4.0 basta según el dictamen.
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
- Seguridad de las víctimas: abierta
  (Línea marcador, la de arriba, con este formato exacto: un guion, un espacio, el texto fijo y `abierta` o
  `cerrada` tras los dos puntos, sola en su línea y una sola vez en todo este fichero; ninguna otra línea del
  fichero puede contener ese texto fijo. La lee `scripts/test_data_files.py` (`EchapVictimSafetyGate`): «abierta»
  hace fallar el test en `main` y en un pull request a `main`; «cerrada» lo deja pasar. Si no está la línea, está
  reformulada o está repetida, el test falla en todas partes. La condición de la lista lleva el id
  `[ECHAP-VICTIMAS]`: con «abierta» debe estar en la lista; con «cerrada», en ninguna. El commit de cierre del plan
  C1 (ii) cambia «abierta» por «cerrada» y quita la condición de la lista.)
- **Condiciones abiertas** (cada una con su dueño; la lista está copiada, una a una, en el fichero de
  pendientes del Plan 5b, `docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md`, y
  `scripts/test_docs_lists.py` comprueba que cada condición está allí):
  - (f) el aviso legal futuro lleva la salvedad sobre datos de terceros — plan que redacte el aviso legal.
  - (g) revisión semestral de la licencia y de las fuentes del README — próxima el 2027-06-10 (§4.3).
  - Ninguna release de la app se compila desde un commit anterior a la Tarea 7c una vez publicada Echap —
    procedimiento de release del Plan 6 (ver `docs/android.md`, «Publicar»).
  - [ECHAP-VICTIMAS] Seguridad de víctimas de *stalkerware*: los datos de Echap siguen sin publicarse (ni en una release del APK ni
    en las listas, que solo se publican desde `main`) hasta que esté hecho el plan de protección contra apps espía
    (C1 (ii) del dictamen `docs/legal/dictamenes/2026-12-12-revision-final-plan-5b.md`, su I3; decisiones del
    director 6 §18). La parte mínima, C1 (i), ya está (Tarea 29 del Plan 5b: sin «Desinstalar» en el aviso,
    «Antes de eliminar» antes del diálogo del sistema, nada automático). Dueño: el titular (la decisión y el lugar
    del plan) y ese plan (la implementación); su commit de cierre quita esta condición de la lista. Mientras siga
    aquí, `scripts/test_data_files.py` (`EchapVictimSafetyGate`) falla en `main` y en un pull request a `main`.
    La release del APK queda cubierta porque solo incluye la instantánea `lists-current`, que solo se firma y publica
    desde `main` (`lists.yml`, `scripts/fetch_snapshot.py`).
    Nota: el enlace `stopstalkerware.org/information-for-survivors/` que cita esta ficha da 404 (2026-12-12); el
    contenido para víctimas está hoy en `stopstalkerware.org/stalkerware-detection-removal-and-prevention/`
    (comprobado el 2026-12-12 por la adenda del dictamen). Ninguno de los dos se enlaza en la app.
- **Riesgo de una entrada errónea** (un dominio, una app o un archivo legítimos): es el de las fuentes ESET o Cisco Talos, con el
  matiz propio de Echap descrito arriba («Riesgo propio de esta fuente»: empresas que presentan sus apps como «control
  parental»). Se cubre igual: `data/never-block.txt` al compilar, las exclusiones de `data/hashes-allow.txt` y el cauce
  del §4.7, que cubre también los archivos (dictamen del 2026-12-11, §5.4).
- **Veredicto:** **admitida con condiciones** (2026-12-10). Sustituye al veredicto «rechazada
  (CC-BY, §4)» del 2026-12-06, que se conserva como historia.

### echap-stalkerware-domains

Entrada de dominios de la misma fuente: la ficha [`echap-stalkerware-hashes`](#echap-stalkerware-hashes) la cubre
entera (descarga `generated/hosts`, `format: "domains"`, `kind: "malware"`, `license: "CC-BY-4.0"`, la misma
atribución en `NOTICE`); su `legal` es `docs/legal/fuentes-de-datos.md#echap-stalkerware-domains`. **Aprobada con
condiciones** (decisión del usuario 2026-12-10).
