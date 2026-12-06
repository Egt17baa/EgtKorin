# Búsqueda de nuevas fuentes de datos MIT / Apache-2.0 para EgtKorin

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de
  un abogado colegiado.
- **Fecha de todas las consultas:** 2026-12-06, salvo que se indique otra.
- **Destinatario:** Egt17baa, titular de EgtKorin (Apache-2.0/MIT; GitHub y F-Droid). Las listas
  se descargan, compilan, firman y redistribuyen en GitHub Releases y dentro del APK.
- **Órdenes del usuario aplicadas:**
  - «Llenar lo máximo posible de bases de datos MIT y Apache v2 que sí se puedan» (2026-12-06).
  - «Tampoco quiero que me demanden por coger algo que no es posible cogerlo» (2026-12-06). Si
    hay **cualquier duda razonable** (licencia ambigua, orígenes no declarados o declarados solo
    en parte, datos de terceros con condiciones sin verificar, términos del sitio que limiten la
    redistribución, o una LICENSE que solo cubra el código), la fuente se clasifica como
    «rechazada» o «dudosa — no usar». Solo es «apta» lo que se demuestra con fuentes primarias.
  - Siguen vigentes: abuse.ch fuera; Phishing.Database rechazada; nada con orígenes no declarados
    ni que agregue fuentes con condiciones restrictivas (*nemo dat*); la «huella digital» sigue
    descartada.
- **No se repite** el estudio de las fuentes ya decididas en `docs/legal/fuentes-de-datos.md`.

## 0. Tabla resumen

Columna «Encaje en `kind`»: el motor actual (`docs/formats.md`, `scripts/fetch_sources.py`) solo
admite `ads`, `trackers`, `phishing`, `malware` (dominios KFL2, formatos `hosts`, `domains` y
`adblock` `||nombre^`) y `hashes` (SHA-256, KHS1). No admite URL completas, IP, números de
teléfono, nombres de paquete ni certificados.

### 0.1 Aptas

| Fuente | Categoría | Licencia | Encaje en `kind` | Volumen (2026-12-06) | Veredicto |
|---|---|---|---|---|---|
| [durablenapkin/scamblocklist](#durablenapkin-scamblocklist) | estafas (tiendas falsas, falso soporte) | **MIT** | `phishing`, formato `hosts` | 2 189 entradas `hosts` (942 dominios base) | **apta con condiciones**: hay que restar los dominios que también estén en la NorwegianList |
| [infinitytec scams-and-phishing](#infinitytec-scams-and-phishing) | phishing y estafas | **MIT** (incluye Snota418, MIT) | `phishing`, formato `adblock` | 5 131 reglas `\|\|dominio^` | **apta con condiciones** |
| [hoshsadiq/adblock-nocoin-list](#hoshsadiq-nocoin) | criptominería en navegador | **MIT** | `malware`, formato `hosts` | 312 dominios | **apta con condiciones** (aporta poco) |
| [ShadowWhisperer Scam](#shadowwhisperer-scam) | estafas | Unlicense (dominio público; **ya cabe en el §5**) | `phishing`, formato `domains` | 6 185 dominios | **apta con condiciones** (no es MIT/Apache, pero no necesita excepción) |
| [Cisco Talos IOCs](#cisco-talos-iocs) | hashes de malware | CC0-1.0 (**ya cabe en el §5**) | `hashes` (zip, `members: "*.txt"`) | 7 073 SHA-256 distintos | **apta con condiciones** (no es MIT/Apache, pero no necesita excepción) |
| [ShadowWhisperer Typo](#shadowwhisperer-typo) (opcional) | typosquatting | Unlicense (ya cabe en el §5) | `phishing`, formato `domains` | 73 943 dominios, «mostly dead» | **apta con condiciones**, aporta poco |

### 0.2 Requieren excepción o decisión del usuario

| Fuente | Licencia | Motivo |
|---|---|---|
| [AdGuard cname-trackers](#adguard-cname-trackers) | MIT | **Dudosa, no usar sin decisión expresa.** Choca con el principio «no copiar listas de AdGuard» (§1 y §3.1 del diseño). Además, la LICENSE habla de «Software» y los ficheros de datos no tienen cabecera de licencia. |
| [Volexity threat-intel](#volexity-y-withsecure) | BSD-2-Clause | Necesitaría una excepción nominativa (como ESET). IOC heterogéneos (CSV por informe). No se recomienda hoy. |
| [WithSecure iocs](#volexity-y-withsecure) | BSD-2-Clause | Igual que Volexity. Además es pequeña: 14 CSV. |
| [Echap stalkerware-indicators](#echap-stalkerware-indicators) | CC-BY-4.0 | Excluida por el §4. El README ofrece «figure something out». Solo se podría usar con un permiso escrito **y** una excepción del usuario. |

### 0.3 Dudosas — no usar

| Fuente | Licencia | Motivo |
|---|---|---|
| [polkadot-js/phishing](#polkadot-js-phishing) | Apache-2.0 | Su CI copia entradas de MetaMask (licencia DBAD) y de CryptoScamDB (sin licencia). También recibe envíos del bot comercial de ChainPatrol. |
| [chainapsis/phishing-block-list](#chainapsis-phishing-block-list) | Apache-2.0 | Se sincroniza a diario con Cosmoshield («All rights reserved», sin términos de datos). Bot PhishFry sin identificar. |
| [MetaMask/eth-phishing-detect](#metamask) | DBAD 1.2 (no estándar) | Licencia ambigua. Herramientas de ChainPatrol. |
| [mvt-project/mvt-indicators](#mvt-indicators) | MIT | Los indicadores proceden de informes de terceros (Amnesty, Kaspersky, Lookout…) cuyas condiciones no constan. Además es un índice que apunta a STIX externos. |
| [spmedia Crypto-Scam feed](#spmedia) | MIT | Origen no declarado («Updated daily via 🤖»). |
| [SysAdminDoc/CallShield](#callshield) | MIT | Números de la FCC y la FTC (fuera de EE. UU., el estatus de estos datos no consta) y denuncias de la comunidad. Son **datos personales** (RGPD). El motor no admite números. |

### 0.4 Rechazadas

| Fuente | Licencia | Motivo |
|---|---|---|
| phishdestroy/destroylist | MIT | «30+ Parsers», «Community Feeds», enriquecida con VirusTotal y GSB: orígenes no declarados |
| amitambekar510/Malicious-Hash-Threat-List (y su copia skelersecurity) | MIT solo en una insignia; sin fichero LICENSE | Datos de MalwareBazaar (abuse.ch) y VirusTotal |
| stamparm/maltrail → stamparm/trails | MIT (código); datos con la «Maltrail Trails Community Data License 1.0» | Prohíbe integrar los datos en un producto para terceros sin permiso escrito |
| stamparm/blackbook | sin LICENSE | Sin licencia; último commit 2025-06 |
| drb-ra/C2IntelFeeds | CC BY-NC-SA 4.0 | NC y compartir igual |
| montysecurity/C2-Tracker | sin LICENSE | Sin licencia; solo IP |
| scamsniffer/scam-database, jarelllama/Scam-Blocklist, phishfort-lists | GPL-3.0 | Excluidas por el §4 |
| DandelionSprout/adfilt (NorwegianList) | Dandelicence (no estándar) | Fuera del §5 |
| Discord-AntiScam/scam-links | sin LICENSE | Sin licencia |
| nikolaischunk/discord-phishing-links | MIT | Abandonada (último commit 2024-03-24) |
| Dogino/Discord-Phishing-URLs | Unlicense | Abandonada (2024-10-24) |
| CryptoScamDB/blacklist | sin LICENSE | Sin licencia; abandonada (2022) |
| elliotwutingfeng/GlobalAntiScamOrg-blocklist | BSD-3 | Copia datos de un tercero (Global Anti-Scam Org) |
| elliotwutingfeng/Inversion-DNSBL-Blocklists | CC BY-NC-SA 4.0 | NC |
| 0xDanielLopez/TweetFeed | CC0 | Agrega publicaciones de terceros en X/Twitter |
| davidonzo/Threat-Intel (DigitalSide) | MIT | Abandonada (2024-10-18) |
| anudeepND CoinMiner.txt | MIT | «Discontinued»; último cambio en 2021 |
| AdroitAdorKhan/antipopads-re | MIT (datos); CC BY-NC-SA (código) | Sin actualizar desde 2025-03 (más de 18 meses) |
| jerryn70/GoodbyeAds | MIT | Agrega fuentes CC BY-NC-ND, GPL y «All Rights Reserved» (su `Docs/Sources.md`) |
| FadeMind/hosts.extras | MIT | Espejos y datos «based on BadHosts content» de licencia no verificada |
| bigdargon/hostsVN | MIT | Origen no declarado |
| hectorm/hmirror | MIT | Espejo de listas de terceros |
| mitchellkrogza Badd-Boyz-Hosts / Big-List-of-Hacked-Malware-Web-Sites | MIT | Abandonadas (2023 / 2022) |
| Spam404/lists, nextdns/blocklists, zimperium/IOC, sophoslabs/IoCs, AssoEchap (sin LICENSE en la raíz) | sin licencia libre | Sin licencia (Zimperium: «for threat intel and defensive use only») |
| ShadowWhisperer Cryptocurrency | Unlicense | No pertinente: bloquea webs legítimas (coinbase.com, binance.com, bitcoin.org, metamask.io…). Sería alarmismo (§4) |
| nickspaargaren/no-google | Unlicense | No pertinente (bloquea servicios de Google) |
| castle/disposable-phone-numbers | MIT | No pertinente (números virtuales, no spam) |
| AdAway, d3ward/toolz, tiuxo, 0Zinc, r-a-y, 1Hosts, oisd, xiaomi-dns-blocklist, RedDrip7, adamff-dev | CC-BY / NC / SA / GPL / LGPL / MPL | Excluidas por el §4 |
| mandiant/iocs | Apache-2.0 | Abandonada (2016) |
| mstfknn/android-malware-sample-library, AndroMalPack, ashishb/android-malware | sin LICENSE | Sin licencia; abandonadas o con muestras vivas |

### 0.5 Recuento de aptas por categoría

- **Phishing:** 1 MIT (infinitytec).
- **Estafas:** 2 MIT (durablenapkin, infinitytec, que también cubre estafas) y 1 Unlicense
  (ShadowWhisperer Scam).
- **Malware (dominios):** 0 nuevas. Siguen las aprobadas.
- **Hashes:** 0 MIT/Apache y 1 CC0 (Talos).
- **Apps Android / stalkerware (paquetes, certificados):** 0.
- **Spam (dominios o números):** 0.
- **Rastreadores y anuncios:** 0 sin decisión del usuario (AdGuard cname-trackers es dudosa).
- **Criptominería:** 1 MIT (hoshsadiq).
- **DNS de C2:** 0.

## 1. Método

1. **Licencia.** Se lee el fichero LICENSE de la rama por defecto (`git ls-remote --symref` y
   `https://raw.githubusercontent.com/<repo>/<rama>/<fichero>`). También se lee la cabecera del
   fichero de datos y el README.
2. **Origen.** Se lee el README, los *scripts* y flujos de CI que alimentan la lista, y el
   historial de autores (`git log`). Donde el README cita recursos de terceros, se mide el
   **solapamiento real** con la lista citada (`comm -12` sobre dominios normalizados).
3. **Mantenimiento.** Fecha del último commit, con un clon superficial
   (`git clone --depth 1 --filter=blob:none`). El criterio es el que ya usa
   `fuentes-de-datos.md`: más de 18 meses sin cambios equivale a abandonada.
4. **Descarga.** `curl` a la URL estable (HTTP 200 y tamaño). La API de GitHub devuelve 403 en
   esta sesión. Los zips de `github.com/…/archive` también dan 403 a través del proxy, igual que
   pasó con ESET.
5. **Duda razonable → no apta** (orden del usuario).

**Límite.** No se han leído los cuerpos de *issues* ni de PR (no hay API). Los recuentos son del
2026-12-06.

## 2. Fichas de las aptas

### durablenapkin-scamblocklist

- **Fuentes primarias (2026-12-06):**
  - `https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/LICENSE`: MIT,
    «Copyright (c) 2019 durablenapkin».
  - Cabecera de `hosts.txt`: `# License: MIT (https://mit-license.org/)`, `# Domains: 2189`. La
    licencia cubre expresamente **los datos**.
  - README: curación manual, «Nightly updates with dead/invalid domains removed». En
    «Resources» cita Trustpilot, r/Scams, búsquedas de Google, la página del regulador noruego
    `forbrukertilsynet.no/netthandel/falske-nettbutikker` «and by extension»
    `DandelionSprout/adfilt/NorwegianList.txt`.
  - Último commit: **2026-12-05**.
- **Comprobación de la NorwegianList** (la condición del dictamen de hoy):
  - La NorwegianList tiene la licencia **Dandelicence 1.4**, que no es MIT, Apache ni CC0. Leída
    en `https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LICENSE.md`. Permite
    redistribuir y usar «with or without commercial purpose», pero impone condiciones propias
    (§1 conservar la licencia si la copia es casi literal; §4 atender peticiones de retirada; §7
    disponibilidad en 100 países).
  - **Solapamiento medido:** de los 417 dominios de la NorwegianList en reglas `||dominio`, **14
    están en `hosts.txt`** (que tiene 942 dominios base) y 15 en `raw.txt` (4 984). Ejemplos:
    `norgefotball.com`, `nofotballshop.com`, `norgeshoes.com`. Eso es menos del 1,5 %. **No hay
    incorporación en bloque.**
  - La página de Forbrukertilsynet ya no publica ninguna lista (WebFetch de hoy: solo dos
    ejemplos) ni condiciones de reutilización.
  - Control de independencia: el solapamiento con Phishing Army extendida (146 647 dominios) es
    de 1 dominio, y con la lista `scams` de jarelllama (GPL, 468 729) es de 59.
- **Análisis.** Los recursos citados son mayoritariamente fuentes de **hechos** (reseñas,
  foros, búsquedas), no bases de datos extraídas. La única base con condiciones propias (la
  NorwegianList) aporta como mucho 14 entradas: no es una parte sustancial (art. 7 Dir.
  96/9/CE). Aun así, por la orden de «duda razonable», esas 14 entradas no se usan.
- **Condiciones:**
  - **(a) Imprescindible:** en la compilación se **restan** todos los dominios presentes en la
    NorwegianList. Se puede hacer descargándola en Actions solo para restar (no se redistribuye)
    o con una lista fija de exclusión por fuente. **No** se usa `data/never-block.txt`, porque
    desbloquearía esos dominios también para las demás listas. Hace falta un campo de exclusión
    por fuente en `sources.json` o un paso en `fetch_sources.py`.
  - (b) Aviso MIT completo en `NOTICE` y en la pantalla «Licencias».
  - (c) Mensaje neutro (§4): «bloqueado porque figura en Scam Blocklist (durablenapkin)».
  - (d) Si el README pasa a declarar que incorpora listas ajenas, se suspende.
- **Entrada propuesta:** `id: "durablenapkin-scam"`, `kind: "phishing"`, `format: "hosts"`,
  `url: "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt"`
  (HTTP 200, 60 331 bytes), `license: "MIT"`.
- **Veredicto:** apta con condiciones. La condición (a) es requisito para dejar de ser dudosa.

### infinitytec-scams-and-phishing

- **Fuentes primarias (2026-12-06):**
  - `https://raw.githubusercontent.com/infinitytec/blocklists/master/LICENSE`: MIT, «Copyright
    (c) 2025 infinitytec».
  - Cabecera de `scams-and-phishing.txt`: «List maintained by infinitytec. Released under the MIT
    license.» y «Some additional sources:». Cita a Jim Browning, Lead Stories,
    `github.com/Snota418/Youtube-spam-host-list`, Computer Clan, Ars Technica, Fox News,
    Malwarebytes, cybernews.com, Troy Hunt, Atomic Shrimp, Scott Manley, Smarter Every Day,
    VX-Underground, Julmik647, Rapid7, Scammer Payback y varias cuentas de X. Son periodistas e
    investigadores que publican **hechos**, más una lista.
  - La única lista incorporada es **Snota418/Youtube-spam-host-list**, con LICENSE MIT
    («Copyright (c) 2022 Snota418»; último commit 2025-07-05). Medido: 771 de sus 834 dominios
    están en infinitytec.
  - Último commit: **2026-12-02**. Actividad desde 2021-12.
  - Formato: 5 131 reglas `||dominio^` sin opciones `$`, compatibles con el formato `adblock`
    del motor. HTTP 200, 102 431 bytes.
- **Control de independencia:** solapa 1 dominio con Phishing Army extendida y 33 con jarelllama
  `scams`.
- **Análisis.** La palabra «some» indica que esas fuentes son adicionales al trabajo propio del
  mantenedor. Lo único que es base de datos (Snota418) es MIT y está verificado. El solapamiento
  despreciable con los grandes agregadores restringidos no permite inferir que haya fuentes
  ocultas. Riesgo de licencia: bajo.
- **Condiciones:**
  - (a) Aviso MIT de infinitytec **y** de Snota418 en `NOTICE` y en «Licencias» (copia de una
    «substantial portion» de Snota418).
  - (b) El ámbito declarado incluye «fake news and misleading information to a limited extent»:
    la app nunca afirma que el sitio sea una estafa (§4 y §10.5). Solo dice «figura en la lista
    X», con «Permitir este dominio».
  - (c) Revisión semestral de la cabecera. Si aparece una lista de licencia no compatible, se
    suspende.
  - (d) Por prudencia, se usa solo `scams-and-phishing.txt`, no `medicalpseudoscience`, `mlm`,
    `clickbait` ni `ai-slop`. Son opiniones editoriales con mayor riesgo de afirmaciones lesivas.
- **Entrada propuesta:** `id: "infinitytec-scams"`, `kind: "phishing"`, `format: "adblock"`,
  `url: "https://raw.githubusercontent.com/infinitytec/blocklists/master/scams-and-phishing.txt"`,
  `license: "MIT"`.
- **Veredicto:** apta con condiciones.

### hoshsadiq-nocoin

- **Fuentes primarias (2026-12-06):**
  - `https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/LICENSE`: MIT,
    «Copyright (c) 2017 Hosh».
  - Cabeceras de `hosts.txt` y `nocoin.txt`: `License: https://mit-license.org/`. Cubre los
    datos.
  - README: lista comunitaria («raise an Issue or Pull request»). No declara incorporar otras
    listas.
  - Historial: commits de Hosh, smed79, abpvn y un *patch* de DandelionSprout (#461, 2023). Las
    aportaciones por PR quedan bajo la licencia del repositorio (Condiciones de GitHub, D.6,
    «inbound = outbound»).
  - Último commit: 2026-09-12, y ese commit («Remove fastspot.go again (fixes #476)») toca
    `hosts.txt` (`git log -- hosts.txt`). La cabecera, en cambio, sigue diciendo «Last modified:
    05 March 2025». `nocoin.txt` dice «20 May 2026».
  - `hosts.txt`: 312 dominios, ninguna IP, HTTP 200, 8 150 bytes. `nocoin.txt` contiene muchas
    reglas `$third-party` que el motor descarta.
- **Condiciones:**
  - (a) Usar `hosts.txt`.
  - (b) Aviso MIT.
  - (c) Va en `kind: "malware"` (no existe `kind` de minería) con mensaje neutro («minería en
    navegador»).
  - (d) Retirarla si `hosts.txt` pasa de 18 meses sin commits. El último es del 2026-09-12. El
    minado en navegador casi ha desaparecido, así que aporta poco.
- **Veredicto:** apta con condiciones. Su valor práctico es bajo.

### shadowwhisperer-scam

- **Fuentes primarias (2026-12-06):**
  - Las mismas que `shadowwhisperer-*` en `fuentes-de-datos.md`: LICENSE Unlicense; README
    «Lists are made from a custom script and manual additions» y «I will not merge other lists».
    Último commit: 2026-12-04.
  - Cabecera de `Lists/Scam`: «Info: Fake freight, gift cards, products, support, pet sales, news,
    etc *Not directly malware», «Domains: 6,185», «Updated: 11/17/2026».
- **Análisis.** El repositorio ya está dictaminado. La Unlicense se trata como dominio público y
  **ya cabe en el §5 sin excepción** (criterio 3 de `fuentes-de-datos.md`, con su riesgo
  residual §4.6). No es MIT ni Apache.
- **Condiciones:** las (a)–(e) de `shadowwhisperer-ads`. Mensaje neutro, porque el ámbito
  incluye «news».
- **Entrada propuesta:** `id: "shadowwhisperer-scam"`, `kind: "phishing"`, `format: "domains"`,
  `url: "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam"`
  (HTTP 200, 112 358 bytes), `license: "Unlicense"`.
- **Veredicto:** apta con condiciones.

### shadowwhisperer-typo

- Mismo repositorio y licencia. Cabecera: «Typosquatting / Misspelling of Websites», 73 943
  dominios. El README advierte: «Contains mostly dead domains. Avoid on low-end devices».
- **Veredicto:** apta con condiciones, pero **opcional**: ocupa unos 0,6 MB en KFL2 y aporta
  poco.

### cisco-talos-iocs

- **Fuentes primarias (2026-12-06):**
  - `https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/LICENSE`: texto íntegro de **CC0
    1.0 Universal**. Incluye renuncia a los derechos *sui generis* sobre bases de datos
    («database rights … Directive 96/9/EC») y licencia subsidiaria (cláusula 3).
  - README: «indicators of compromise (IOCs) associated with the research published on our blog
    … Download these IOC files … to add to your blocklists». El origen es la investigación
    propia de Talos.
  - Último commit: **2026-12-03**. 306 ficheros: 154 `.txt` y 142 `.json` (STIX).
- **Contenido medido:**
  - 7 073 SHA-256 distintos en los `.txt`.
  - 9 312 líneas son un hash solo. 190 líneas mezclan hash y texto; el parser actual las
    descarta porque no son CSV.
  - Ningún `.txt` contiene «legitimate», «benign» ni «clean».
  - Los `.txt` también contienen IP, URL y dominios de **webs legítimas comprometidas** (p. ej.
    `shallowfordpresbyterian.org/wp-includes/...`).
- **Análisis.** CC0 está **expresamente admitida por el §5**: no hace falta excepción. Es la
  dedicación más sólida, porque cubre también el derecho *sui generis*. El riesgo no es de
  licencia sino de falsos positivos (§4).
- **Condiciones:**
  - (a) Solo para `hashes`. **Nunca** se extraen dominios ni URL, porque bloquearía webs
    legítimas comprometidas.
  - (b) Solo coincidencia exacta, con mensaje «figura en Cisco Talos IOCs». Sin logotipos ni
    marca de Cisco/Talos fuera de la atribución, y sin presentarlos como socios.
  - (c) Exclusión manual de hashes que resulten ser de binarios legítimos.
  - (d) Descarga: `https://github.com/Cisco-Talos/IOCs/archive/refs/heads/main.zip`,
    `archive: "zip"`, `members: "*.txt"` (semántica `fnmatch`). En esta sesión el proxy
    devuelve 403, como con ESET; la prueba queda para Actions.
  - (e) Atribución de cortesía en `NOTICE` (CC0 no la exige).
- **Veredicto:** apta con condiciones (CC0, ya dentro del §5).

## 3. Fichas de las que requieren excepción o decisión

### adguard-cname-trackers

- **Fuentes primarias (2026-12-06):** `https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/LICENSE`
  (MIT, «Copyright 2021 Adguard Software Ltd»). README y `script/src/fetch-trackers.js`: los
  datos salen de la API propia `https://urlfilter.adtidy.org/v1/findCloaked` (AdGuard DNS).
  Último commit: 2026-11-30. `combined_disguised_trackers_justdomains.txt`: 293 936 dominios,
  9,4 MB. También hay `ads` (15 045), `clickthroughs` (39 995), `microsites` (23 429) y
  `mail_trackers` (365 764).
- **Dudas:**
  - (1) El diseño fija como principio del usuario «No copiar a nadie: ni código, ni reglas, ni
    listas … de otros productos (AdGuard…)» (§1) y «Nada se copia de AdGuard» (§3.1). El
    dictamen de fuentes excluye «AdGuard» por su nombre.
  - (2) La LICENSE habla de «the Software» y las cabeceras de datos no mencionan licencia.
  - (3) Es muy agresiva: `clickthroughs` y `microsites` rompen navegación, y `mail_trackers`
    rompe enlaces de correo.
- **Veredicto:** dudosa — no usar, salvo decisión expresa del usuario que levante su propio
  principio. En ese caso, solo `combined_disguised_trackers_justdomains.txt`.

### volexity-y-withsecure

- `https://github.com/volexity/threat-intel`: LICENSE «The 2-Clause BSD License», «Copyright 2022
  by Volexity, Inc.». Último commit 2026-10-13. 114 ficheros (48 CSV, 27 `.yar`), IOC por
  publicación.
- `https://github.com/WithSecureLabs/iocs`: LICENSE BSD-2-Clause, «Copyright (c) [2022],
  [WithSecure Oyj]». Último commit 2026-08-27. 32 ficheros (14 CSV).
- **Análisis.** La BSD-2 queda fuera de la lista cerrada del §5 para datos: necesitaría una
  excepción nominativa como la de ESET. Además, los CSV son heterogéneos (mezclan red, rutas y
  hashes) y no se ha verificado fichero por fichero que todos los hashes sean de muestras
  maliciosas.
- **Veredicto:** requieren excepción. No se recomienda pedirla ahora porque aportan poco frente a
  ESET y Talos.

### echap-stalkerware-indicators

- `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/README.md`,
  §«License»: «licensed under CC-BY … If this license is a problem for you, please reach out …
  we are happy to figure something out». No hay fichero LICENSE. Último commit 2026-10-20.
  Contenido: `ioc.yaml` con paquetes, certificados, dominios y hashes de *stalkerware*. Es la
  mejor base pública de esta categoría.
- **Veredicto:** rechazada (CC-BY, §4). La única vía es un **permiso escrito** de Echap con
  términos compatibles, más una excepción nominativa del usuario. Además, el motor no admite
  hoy paquetes ni certificados.

## 4. Fichas de las dudosas

### polkadot-js-phishing

- LICENSE Apache-2.0 y `package.json` `"license": "Apache-2.0"`. `all.json`: 54 863 dominios
  `deny`. Último commit 2026-09-23.
- `packages/phishing/src/crosscheck.spec.ts`: un CI horario falla y abre un *issue* si faltan
  entradas de `MetaMask/eth-phishing-detect` (licencia DBAD) o de `CryptoScamDB/blacklist` (sin
  licencia) que contengan «polka» o «kusa». Es decir, **incorpora datos de terceros**.
  `CONTRIBUTORS` muestra 86 commits de «ChainPatrol Bot — Add phishing domains from ChainPatrol»
  (servicio comercial, condiciones no verificadas).
- **Veredicto:** dudosa — no usar (incorpora datos de terceros con licencia ambigua o sin
  licencia).

### chainapsis-phishing-block-list

- LICENSE Apache-2.0. `block-list.txt`: 1 362 líneas (algunas en Unicode). Último commit
  2026-12-06.
- README: «Reports to cosmoshield are synced with this repository once a day». En
  `https://cosmoshield.org` solo consta «© 2021 - 2024 Interbloc LLC, All rights reserved», sin
  términos para los datos (`/terms`: 403). Hay commits de un bot «PhishFry» (`phishfry.com`:
  503).
- **Veredicto:** dudosa — no usar.

### metamask

- LICENSE «DON'T BE A DICK PUBLIC LICENSE» v1.2: no estándar, con condiciones vagas (1b, 2).
  README: herramienta de terceros de ChainPatrol. Último commit 2026-12-05.
- **Veredicto:** dudosa — no usar (licencia fuera del §5 y ambigua).

### mvt-indicators

- LICENSE MIT («Copyright (c) 2022 MVT»). README: «indicators … gathered from published
  research» y «include the source of these indicators». Último commit 2026-08-27. Carpetas por
  campaña con `domains.txt`, `package_names.txt` y `sha256.txt`, que reproducen indicadores de
  informes de terceros. `indicators.yaml` enlaza STIX alojados por otros (Amnesty…).
- **Veredicto:** dudosa — no usar. La licencia MIT del índice no acredita que los informes de
  origen se puedan redistribuir en bloque.

### spmedia

- LICENSE MIT («Copyright (c) 2024 Edmond Major III»). Último commit 2026-12-05. El README no
  dice de dónde salen los dominios («Updated daily via 🤖»).
- **Veredicto:** dudosa — no usar.

### callshield

- LICENSE MIT. README: «Sources include FCC consumer complaints …, FTC Do Not Call complaints,
  numbers the maintainer reviewed by hand, and community reports». Último commit 2026-12-05.
- **Dudas:**
  - (1) Datos del Gobierno de EE. UU.: el mismo problema que CISA, sin renuncia verificada
    fuera de EE. UU.
  - (2) Los números de teléfono de personas físicas (a menudo suplantados) son **datos
    personales**. Redistribuirlos exige una base jurídica del RGPD y una evaluación propia.
  - (3) El motor no tiene `kind` para números, y el antispam es para una versión posterior
    (§11).
- **Veredicto:** dudosa — no usar.

## 5. Conclusión sobre las dos alternativas de estafas del dictamen de hoy

1. **ShadowWhisperer Scam:** **apta con condiciones**. Unlicense, origen propio declarado y
   mismo repositorio ya aprobado. Cabe en el §5 sin excepción, aunque no es MIT/Apache.
2. **durablenapkin/scamblocklist:** **apta con condiciones** (MIT). La NorwegianList
   (Dandelicence) **no** se incorpora en bloque: solo coinciden 14 de sus 417 dominios
   (menos del 1,5 % de durablenapkin). Por la orden de duda razonable, esos dominios se
   **restan** en la compilación. Sin esa resta, sería «dudosa».

## 6. Categorías sin fuente apta y siguiente paso

- **Paquetes y certificados de apps Android, y stalkerware:** no hay fuente MIT/Apache verificable.
  Las opciones son una lista propia del proyecto (Apache-2.0) a partir de informes públicos,
  revisada a mano (hechos sueltos, no extracción sustancial), o pedir permiso a Echap (§3).
- **DNS de C2:** no hay ninguna (maltrail/trails ahora es restrictiva y C2IntelFeeds es NC).
- **Spam (números):** ninguna, y además plantea problemas de RGPD.
- **URL completas:** el motor solo filtra por dominio. Hoy no se puede aprovechar ninguna lista
  de URL.
- **Recordatorio técnico:** hay que añadir la exclusión por fuente (para durablenapkin) y
  `members: "*.txt"` para Talos en `sources.json` y `fetch_sources.py`. Las nuevas entradas
  necesitan su ficha en `docs/legal/fuentes-de-datos.md` antes de entrar en el manifiesto (§8.4:
  ninguna lista entra sin el visto bueno del abogado digital).
