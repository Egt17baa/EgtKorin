# Dictamen sobre las fuentes de datos de EgtKorin

- **Proyecto:** EgtKorin. Código bajo GPL-3.0-only (con los términos adicionales del art. 7 en
  `NOTICE`) desde el 2026-12-11; versiones anteriores, Apache-2.0. Datos propios de `data/`: Apache-2.0. Titular y
  desarrollador: el seudónimo **Egt17baa**.
- **Emisor:** abogado digital del proyecto (borrador profesional; no sustituye la firma de un
  abogado colegiado en la jurisdicción correspondiente).
- **Fechas de referencia:** cada ficha da la fecha de sus consultas; la versión vigente del
  documento es la del 2026-12-20.
- **Alcance:** fuentes candidatas para `data/sources.json` (Plan 2, canal de listas firmadas) y
  fuentes citadas en el diseño (§4, §5, §8.4 y §10 de
  `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`).
  *[Ampliación del 2026-12-20 (Plan 5c): nueva C0.2, lista de popularidad, apps de monitorización, veredictos del
  dictamen de C0.2 y licencias de salida en el §10; fichas de las fuentes del Plan 5c en el §11.]*

## 1. Criterio aplicado

1. **Política del proyecto (§5 del diseño, aprobada por el usuario).**

   > **Texto vigente (2026-12-20):** se admiten datos con licencia MIT, Apache-2.0, BSD-2/3-Clause, ISC, CC0-1.0,
   > Unlicense, CC-BY-4.0, CC-BY-SA-4.0, GPL-3.0(-only/-or-later), LGPL-3.0 y MPL-2.0, con las condiciones del §10.8
   > para la licencia de salida; más las excepciones nominativas de CERT Polska, ESET, AdGuard cname-trackers y
   > Unicode confusables. Siguen excluidas las que incorporan una fuente excluida, las NC/ND y CC-BY-SA-3.0 o
   > anteriores. Lo que sigue es historia.

   Los datos solo pueden
   tener licencia MIT, Apache-2.0, CC0 o dominio público, o ser creados por el proyecto
   (Apache-2.0). Se excluyen siempre StevenBlack (unificada), EasyList, AdGuard, Hagezi,
   Disconnect, DuckDuckGo Tracker Radar, Phishing Army, OpenPhish y cualquier fuente
   GPL/LGPL/AGPL/MPL/CC-BY/CC-BY-SA/NC (§4 y §8.4).
   *[Modificaciones del 2026-12-11 (decisión del titular; dictamen no publicado, §10.7). EasyList: el titular levanta su
   exclusión nominativa para EasyList y EasyPrivacy, solo reglas `||dominio^` tomadas por la rama GPL-3.0-or-later
   (condiciones: fichas `easylist` y `easyprivacy`, §11). AdGuard: salvo las listas de datos admitidas por decisión del
   titular de 2026-12-11 (condiciones: ficha `adguard-filters`, §11).]*
   **Excepción nominativa** (decisión del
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
5. **Medición del contenido.** Una fuente de dominios de peligro no se aprueba solo por su licencia. Antes de
   activarla, o si cambia su URL, formato o categoría, se mide su contenido contra listas de webs conocidas y se
   revisa una a una cada coincidencia entre las 100 000 primeras; la ficha guarda la fecha y el resultado. Sin esa
   medición, la fuente no entra. (Causa del 2026-12-20: las fuentes se aprobaron por su licencia y nadie midió lo que
   contenían.)
   *[Criterio del 2026-12-20: dictamen no publicado (§10.7) y orden del titular «También quiero que no vuelva a pasar
   esto». La medición la escribe `cross_check_sources.py --measure` (Plan 5c); las fichas dan solo totales, nunca
   nombres de dominio calificados.]*
6. **Dominios populares (C0.2).** Desde el 2026-12-20 rige la C0.2 del §10.1, que sustituye a la del dictamen del
   2026-12-11 y vale para **todas** las fuentes, antiguas y nuevas. La lista de popularidad y sus condiciones están en
   el §10.2.
7. **Apps de monitorización.** Una app de monitorización que se anuncia abiertamente nunca entra en un tipo de
   peligro: §10.3.
8. **Requisitos de una fuente de `phishing` (2027-01-01).** Además de lo anterior, una fuente nueva tiene que cumplirlos
   todos:
   1. La propia fuente dice, en un campo de cada entrada o al definir la lista, que se trata de phishing o de
      suplantación. No basta el título de un informe ni lo que deduzca el proyecto.
   2. Después del control del §10.9 no queda ninguna web auténtica entre las 100 000 más visitadas, mirando una a una las
      coincidencias.
   3. Se lee entera si tiene hasta 2 000 nombres; si tiene más, 500 elegidos al azar y todos los que estén en el primer
      millón de la lista de popularidad.
   4. Cada entrada lleva fecha y caduca a los 365 días como mucho, o la fuente las caduca ella misma.
   5. **Webs ajenas comprometidas.** La fuente afirma que el sitio entero es de quien comete la estafa; o tiene un campo
      que separa las webs ajenas; o estas son como mucho el 1 % y caducan a los 30 días.
   6. La licencia no deja dudas y se sabe dónde pedir una corrección.

   No se decide nombre a nombre a ojo: si una parte de la fuente no cumple, no entra esa fuente. Las fuentes admitidas
   antes se revisan con estos requisitos en su revisión semestral. Que una fuente no los cumpla no es una valoración de
   ella ni de quienes la mantienen.

## 2. Tabla de veredictos

Formato: `hosts`, `domains`, `adblock` o `hashes` según `docs/formats.md`. Ninguna fuente
aprobada necesita clave (`auth: null`); todas vienen sin comprimir (`archive: null`) salvo
`eset-malware-ioc` (zip del repositorio con `members: "*/samples.sha256"`, §6) y `talos-iocs`
(zip del repositorio con `members: "*.txt"`, §7). Las filas de 2026-12-06 proceden del dictamen
de ese día (no publicado, §10.7) y de la decisión del usuario de ese día
(fichas en §7). `norwegianlist` nunca fue una fuente publicada: se descargaba **solo para restarla**
de `durablenapkin-scam` (`kind: "exclude"`) y nunca se redistribuyó; salió de `data/sources.json` con
`durablenapkin-scam` el 2026-12-20 (tarea FP-R del Plan 5c; ficha `norwegianlist`). Las filas de 2026-12-10 proceden del dictamen
de ese día (no publicado, §10.7) y de la decisión del usuario de ese día (ficha en
§9). `echap-stalkerware-hashes` salió de `data/sources.json` el 2026-12-28: solo puede volver en su lista propia
(`kind: "stalkerware"`, `docs/formats.md`), nunca en `hashes`.
Las filas de 2026-12-20 (desde `shadowwhisperer-urlshortener`) proceden de los dictámenes del 2026-12-10 y del
2026-12-11 y de las decisiones del titular y del proyecto del 2026-12-20 (fichas en §11; C0.2 y veredictos en §10).
De ellas, las admitidas tienen ya su entrada en `data/sources.json` (comprobado el 2026-12-24), con su fila del §5; las
que quedan fuera de la V1 no la tienen, ni `unicode-confusables`, que es un dato del motor. Una fuente de peligro solo
entra tras su medición (§1.5). Formatos y tipos nuevos (`psl`, `suricata-et`, `hashes-text`,
`echap-websites`, `crux-csv`; `shorteners`, `hosting`, `psl`, `popularity`) los define el Plan 5c en `docs/formats.md`.
`crux-top-1m` (tarea FP-2 del Plan 5c, paso 6) es la lista de popularidad de la regla 5: su tipo propio, `popularity`,
nunca se compila ni se publica (ficha en §11, condiciones en §10.2).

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
| [`durablenapkin-scam`](#durablenapkin-scam) | Scam Blocklist (durablenapkin) | phishing | `https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt` | hosts (`exclude: ["norwegianlist"]`) | MIT | libre, sin registro | **fuera de la V1** (2026-12-20) |
| [`infinitytec-scams`](#infinitytec-scams) | infinitytec blocklists (scams-and-phishing) | phishing | `https://raw.githubusercontent.com/infinitytec/blocklists/master/scams-and-phishing.txt` | adblock | MIT | libre, sin registro | **fuera de la V1** (2026-12-20) |
| [`shadowwhisperer-scam`](#shadowwhisperer-scam) | ShadowWhisperer BlockLists (Scam) | phishing | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam` | domains | Unlicense | libre, sin registro | **fuera de la V1** (2026-12-20) |
| [`nocoin`](#nocoin) | NoCoin Filter List (hoshsadiq) | malware | `https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt` | hosts | MIT | libre, sin registro | **fuera de la V1** (2026-12-20) |
| [`talos-iocs`](#talos-iocs) | Cisco Talos IOCs | hashes | `https://github.com/Cisco-Talos/IOCs/archive/refs/heads/main.zip` | hashes (zip, `members: "*.txt"`) | CC0-1.0 | libre, sin registro | **aprobada con condiciones** (2026-12-06) |
| [`echap-stalkerware-hashes`](#echap-stalkerware-hashes) | Echap stalkerware-indicators | stalkerware | `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/426156175adc84af7fbdd41486c046f9ecb40436/samples.csv` | hashes-csv (`column: "SHA256"`, `pair_columns`) | CC-BY-4.0 | libre, sin registro | **aprobada con condiciones** (2026-12-10); hoy sin entrada en `data/sources.json` (su ficha, §9) |
| [`echap-stalkerware-domains`](#echap-stalkerware-domains) | Echap stalkerware-indicators (C2 domains) | malware | `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts` | domains | CC-BY-4.0 | libre, sin registro | **fuera de toda lista** (2026-12-20; §10.3) |
| [`adguard-cname-trackers`](#adguard-cname-trackers) | AdGuard CNAME disguised trackers list | trackers | `https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt` | domains | MIT (excepción nominativa del usuario) | libre, sin registro | **aprobada** (excepción, 2026-12-06) |
| [`norwegianlist`](#norwegianlist) | Dandelion Sprout's Nordic filters (NorwegianList) | exclude | `https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt` | adblock | `LicenseRef-Dandelicence` (Dandelicence 1.4) | libre, sin registro | **sin uso** (2026-12-20; sale con `durablenapkin-scam`); nunca se publicó |
| [`urlhaus`](#urlhaus) | URLhaus (abuse.ch) | malware | — | — | sin licencia libre | Auth-Key | **rechazada** |
| [`malwarebazaar`](#malwarebazaar) | MalwareBazaar (abuse.ch) | hashes | — | — | sin licencia libre | Auth-Key | **rechazada** |
| [`phishing-database`](#phishing-database) | Phishing.Database | phishing | — | — | MIT (repositorio) | libre | **rechazada** |
| [`blocklistproject`](#blocklistproject) | The Block List Project | — | — | — | Unlicense, pero incorpora Hagezi | libre | **rechazada** |
| [`lightswitch05`](#lightswitch05) | Developer Dan's Hosts | — | — | — | Apache-2.0 | libre | **rechazada** |
| [`peter-lowe`](#peter-lowe) | Peter Lowe's Ad and tracking server list | — | — | — | sin licencia | libre | **rechazada** |
| [`adaway`](#adaway) | AdAway default blocklist | — | — | — | CC-BY-3.0 | libre | **rechazada** |
| [`windowsspyblocker`](#windowsspyblocker) | WindowsSpyBlocker | — | — | — | MIT | libre | **rechazada** (no pertinente) |
| [`exodus-privacy`](#exodus-privacy) | εxodus Privacy (base de rastreadores) | — | — | — | ODbL-1.0 / DbCL-1.0 | API | **rechazada** |
| [`phishtank`](#phishtank) | PhishTank | — | — | — | no consta | clave de aplicación | **rechazada** |
| [`virusshare`](#virusshare) | VirusShare | — | — | — | no consta | solo por invitación | **rechazada** |
| [`feodotracker`](#feodotracker) | Feodo Tracker (abuse.ch) | — | — | — | CC0 | libre | **rechazada** (no pertinente: solo IP) |
| [`shadowwhisperer-urlshortener`](#shadowwhisperer-urlshortener) | ShadowWhisperer BlockLists (UrlShortener) | shorteners | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/UrlShortener` | domains | Unlicense | libre, sin registro | **admitida con condiciones** (solo «Precaución») |
| [`shadowwhisperer-dynamic`](#shadowwhisperer-dynamic) | ShadowWhisperer BlockLists (Dynamic) | hosting | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dynamic` | domains | Unlicense | libre, sin registro | **admitida con condiciones** (solo «Precaución», solo subdominios) |
| [`shadowwhisperer-free`](#shadowwhisperer-free) | ShadowWhisperer BlockLists (Free) | hosting | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Free` | domains | Unlicense | libre, sin registro | **admitida con condiciones** (solo «Precaución», solo subdominios) |
| [`peterdavehello-shorteners`](#peterdavehello-shorteners) | PeterDaveHello url-shorteners | shorteners | `https://raw.githubusercontent.com/PeterDaveHello/url-shorteners/master/list` | domains | CC-BY-SA-4.0 | libre, sin registro | **admitida con condiciones** (solo «Precaución») |
| [`publicsuffix-list`](#publicsuffix-list) | Public Suffix List (Mozilla Foundation) | psl | `https://publicsuffix.org/list/public_suffix_list.dat` | psl | MPL-2.0 | libre, sin registro | **admitida con condiciones** (fichero separado) |
| [`crux-top-1m`](#crux-top-1m) | Chrome UX Report (CrUX) top 1M origins (Google) | popularity | `https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/` (el `AAAAMM.csv.gz` más reciente) | crux-csv | CC-BY-4.0 | libre, sin registro | **admitida con condiciones** (2026-12-20; solo regla 5, nunca publicada; §10.2) |
| [`et-open-phishing`](#et-open-phishing) | Emerging Threats Open (phishing rules, ET-authored subset) | phishing | `https://rules.emergingthreats.net/open/suricata-5.0/rules/emerging-phishing.rules` | suricata-et | BSD-3-Clause | libre, sin registro | **no entra en la V1** (2026-12-20) |
| [`ublock-badware`](#ublock-badware) | uBlock Origin uAssets (Badware risks) | malware | `https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt` | adblock | GPL-3.0-only | libre, sin registro | **fuera de la V1** (2026-12-20) |
| [`echap-stalkerware-websites`](#echap-stalkerware-websites) | Echap stalkerware-indicators (websites) | — | `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml` (solo `websites`) | echap-websites | CC-BY-4.0 | libre, sin registro | **no activable** en la V1 (§10.3); sin entrada |
| [`zscaler-iocs`](#zscaler-iocs) | Zscaler ThreatLabz IOCs | hashes | `https://github.com/threatlabz/iocs/archive/refs/heads/main.zip` | hashes-text (zip, `members: "*/*.txt"`) | MIT | libre, sin registro | **no entra en la V1** (2026-12-20) |
| [`easylist`](#easylist) | EasyList | ads | `https://easylist.to/easylist/easylist.txt` | adblock | GPL-3.0-or-later (rama GPL de la doble licencia) | libre, sin registro | **admitida con condiciones** (2026-12-11) |
| [`easyprivacy`](#easyprivacy) | EasyPrivacy | trackers | `https://easylist.to/easylist/easyprivacy.txt` | adblock | GPL-3.0-or-later (rama GPL de la doble licencia) | libre, sin registro | **admitida con condiciones** (2026-12-11) |
| [`adguard-base-adservers`](#adguard-base-adservers) | AdGuard Filters (Base, adservers) | ads | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers.txt` | adblock | GPL-3.0-only | libre, sin registro | **admitida con condiciones** (§11, `adguard-filters`) |
| [`adguard-base-adservers-firstparty`](#adguard-base-adservers-firstparty) | AdGuard Filters (Base, adservers first-party) | ads | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers_firstparty.txt` | adblock | GPL-3.0-only | libre, sin registro | **fuera de la V1** (2026-12-20, decisión del titular) |
| [`adguard-mobile-adservers`](#adguard-mobile-adservers) | AdGuard Filters (Mobile, adservers) | ads | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt` | adblock | GPL-3.0-only | libre, sin registro | **admitida con condiciones** (§11, `adguard-filters`) |
| [`adguard-spanish-adservers`](#adguard-spanish-adservers) | AdGuard Filters (Spanish/Portuguese, adservers) | ads | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpanishFilter/sections/adservers.txt` | adblock | GPL-3.0-only | libre, sin registro | **admitida con condiciones** (§11, `adguard-filters`) |
| [`adguard-spanish-adservers-firstparty`](#adguard-spanish-adservers-firstparty) | AdGuard Filters (Spanish/Portuguese, adservers first-party) | ads | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpanishFilter/sections/adservers_firstparty.txt` | adblock | GPL-3.0-only | libre, sin registro | **fuera de la V1** (2026-12-20, decisión del titular) |
| [`adguard-tracking-servers`](#adguard-tracking-servers) | AdGuard Filters (Tracking Protection, tracking servers) | trackers | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/tracking_servers.txt` | adblock | GPL-3.0-only | libre, sin registro | **admitida con condiciones** (§11, `adguard-filters`) |
| [`adguard-tracking-servers-firstparty`](#adguard-tracking-servers-firstparty) | AdGuard Filters (Tracking Protection, tracking servers first-party) | trackers | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/tracking_servers_firstparty.txt` | adblock | GPL-3.0-only | libre, sin registro | **fuera de la V1** (2026-12-20, decisión del titular) |
| [`adguard-mobile-tracking`](#adguard-mobile-tracking) | AdGuard Filters (Tracking Protection, mobile) | trackers | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/mobile.txt` | adblock | GPL-3.0-only | libre, sin registro | **admitida con condiciones** (§11, `adguard-filters`) |
| [`notrack-trackers`](#notrack-trackers) | NoTrack Tracker Blocklist (QuidsUp) | trackers | `https://gitlab.com/quidsup/notrack-blocklists/-/raw/master/notrack-blocklist.txt` | domains (comentario por línea) | GPL-3.0-only | libre, sin registro | **admitida con condiciones** (2026-12-11) |
| [`jcoscia-evasive-ads`](#jcoscia-evasive-ads) | evasive-ads-blocklist (jcoscia, Adcash) | ads | `https://codeberg.org/jcoscia/evasive-ads-blocklist/raw/branch/main/adcash.txt` | domains | CC0-1.0 | libre, sin registro | **no entra en la V1** (2026-12-20) |
| [`perflyst-smarttv`](#perflyst-smarttv) | Perflyst PiHoleBlocklist (SmartTV) | trackers | `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt` | domains | MIT | libre, sin registro | **no entra en la V1** (2026-12-20) |
| [`unicode-confusables`](#unicode-confusables) | Unicode confusables.txt (UTS #39) | — | `https://www.unicode.org/Public/security/latest/confusables.txt` (versión fijada, ver ficha) | — | Unicode-3.0 (excepción nominativa del usuario) | libre, sin registro | **aprobada** (excepción, 2026-12-09); dato del motor, no del canal |
| [`scamsniffer-domains`](#scamsniffer-domains) | ScamSniffer scam-database | — | — | — | GPL-3.0 | — | **fuera de la V1** (2026-12-20) |
| [`netapi-compromised`](#netapi-compromised) | NetAPI (dominios comprometidos) | — | — | — | CC-BY-4.0 | — | **no se usa** (2026-12-20) |

**Resultado por tipo de lista (2026-12-20):** `ads`, `trackers` y `hashes` tienen fuentes aprobadas; `phishing`,
solo `cert-polska`; `malware` no tiene ninguna fuente en la V1 (retirada del 2026-12-20; la app lo indica).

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
  `- ShadowWhisperer BlockLists: Ads, Tracking (Unlicense, public domain) - https://github.com/ShadowWhisperer/BlockLists`
  (`Scam` se añadió el 2026-12-06, §7, y se quitó el 2026-12-20 al quedar fuera de la V1, ver
  [`shadowwhisperer-scam`](#shadowwhisperer-scam); `Malware` se quitó el 2026-12-20, ver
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
- **Veredicto (2026-12-20): retirada.** Por decisión del proyecto sobre su propio producto, la
  fuente sale de `data/sources.json` y de la V1, y la lista publicada se retiró ese día. Esa
  decisión no valora la lista, a quien la mantiene ni ningún dominio concreto.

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
- **Condiciones:** aviso MIT completo en `NOTICE`; puede bloquear nombres que alguna app o web necesita para funcionar:
  la app lo dice con una frase general, sin nombrar a ninguna empresa (`ads_trackers_side_effects`), y el usuario puede
  permitir el dominio desde el registro (condición sustituida por el abogado el 2026-12-24).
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
  - **Exención de responsabilidad (leída el 2026-12-20; la cubre la huella del vigilante de licencias):** la «Data
    usage policy» dice además: «User uses the List and decides whether to block a domain at their own risk. To the
    fullest extent permitted by applicable law, NASK-PIB, including CERT Polska, shall not be liable for any
    consequences arising from the use of the List, including, in particular, any consequences of blocking domains on
    the basis thereof.» No limita el uso ni añade condiciones. La decisión de bloquear un dominio o de avisar de él es
    de EgtKorin; ningún texto de EgtKorin presenta a NASK-PIB ni a CERT Polska como responsables de un bloqueo. Por eso
    se mantienen los textos neutros, la opción «Permitir este dominio», el canal de avisos y la retirada del §4.2.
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
- **Medición y confianza (2026-12-20): `confirmed`; se mantiene.** La medición propia FP-0 del 2026-12-20 comparó la
  lista con listas públicas de las webs más visitadas: **503 coincidencias entre los 100 000 primeros, 0 legítimas**
  (casi todas son subdominios de clientes de plataformas de alojamiento compartido, que el control de falsos
  positivos trata aparte). Las entradas llevan fecha y caducan a los seis meses aproximadamente. Decisión del
  proyecto del 2026-12-20. La medición no valora ningún dominio concreto. El control de falsos positivos del §10 se
  le aplica igual que a toda fuente de peligro.
  Coste de la regla de popularidad (§10.9): la estimación previa era de unas 60 a 100 entradas de más de 131 000; el
  ensayo del 2026-12-20, con el fichero de plataformas de la V1, mide 374 de 130 972, casi todas subdominios de
  clientes de plataformas de alojamiento compartido. Con las plataformas añadidas el 2026-12-24, el ensayo de ese día
  mide **141** de 130 991 (§10.9). Que el control quite una entrada no significa que la fuente se
  haya equivocado: la regla 5 quita también entradas de peligro alojadas bajo dominios populares (coste aceptado,
  §10.2).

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
  [2026-12-11: el código pasa a GPL-3.0-only; el análisis no cambia.]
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
- **Análisis:** el §8.4 condiciona esta fuente a que se confirme que sus orígenes no imponen
  condiciones restrictivas. No se puede confirmar, porque los orígenes no se declaran, y una
  recopilación solo puede licenciar lo que es suyo (*nemo dat*).
- **Veredicto:** rechazada. El usuario decidió el 2026-12-04 no abrir un
  *issue* a los mantenedores. Solo se reconsideraría si ellos publican por su cuenta los orígenes
  y sus licencias.
- **Re-verificación (2026-12-06, a petición del usuario):** sigue rechazada: orígenes aún no
  declarados (dictamen no publicado, §10.7).

### blocklistproject

- **Fuentes primarias consultadas (2026-12-04):** `https://raw.githubusercontent.com/blocklistproject/Lists/master/LICENSE`
  (Unlicense) y `…/README.md`: «Upstream Source Monitoring — Automatically sync with trusted
  upstream blocklists… **Current Sources:** ShadowWhisperer, zachlagden, Hagezi, and more.»
- **Análisis:** su README declara que sincroniza listas de terceros, entre ellas una excluida por el §8.4; con el
  criterio del §1.1 (*nemo dat*), no se admite.
- **Veredicto:** rechazada.

### lightswitch05

- **Fuentes primarias consultadas (2026-12-04):** `https://raw.githubusercontent.com/lightswitch05/hosts/master/LICENSE`
  (Apache-2.0); `https://www.github.developerdan.com/hosts/lists/ads-and-tracking-extended.txt`
  (cabecera «Released: 2023-11-17», «Licensed under the Apache License, Version 2.0»). Último
  *commit* del repositorio: 2023-11-17.
- **Análisis:** licencia compatible.
- **Veredicto:** rechazada. No se usa en el proyecto.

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
- **Análisis:** licencia compatible; la lista es de telemetría de Windows.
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
   «bloqueado porque coincide con la lista *X* (fuente, fecha)» *[2026-12-24: antes, «figura en»]* y nunca «este sitio es malware»;
   se ofrece siempre «Permitir este dominio». Ningún texto de la app afirma de una empresa que «es fraude» o que «es
   malware», y los textos de la interfaz los lee antes el abogado.
2. **Canal de reclamación.** Quien considere que un dominio figura por error en las listas abre un *issue* en
   `https://github.com/Egt17baa/EgtKorin/issues` con la plantilla «Falso positivo»
   (`.github/ISSUE_TEMPLATE/falso-positivo.yml`). Titular del proyecto: **Egt17baa**; no se publica nombre real
   ni dirección. El aviso lo atiende un proceso automático, sin intervención humana y sin IA, con textos fijos
   (dictamen de la tercera ronda de C0.2): dice si el dominio figura en las listas, en cuál y, cuando sea posible, de
   qué fuentes, y dónde pedirles la corrección; vuelve a comprobarlo en cada publicación durante un máximo de 14 días y
   cierra el aviso. **Ningún aviso retira por sí solo un dominio.** Un dominio sale de las listas de peligro por
   las reglas fijas del control de falsos positivos o porque su fuente lo retira. Los dominios avisados que siguen
   listados al cierre se revisan en la revisión mensual. Ante una reclamación formal del titular del dominio por la
   vía de abajo, el proyecto retira el dominio de las listas de peligro (regla 7, `data/falsos-positivos.txt`) en la
   publicación siguiente, y después estudia el caso con su abogado. Una retirada así no es una valoración del
   dominio. `data/never-block.txt`
   queda para los *hosts* del sistema, de la app y de las marcas. Las reclamaciones formales y el ejercicio de
   derechos de protección de datos van por seguridad.egt17baa@gmail.com. Vías de corrección de las fuentes: CERT Polska,
   objeción ante la UKE (art. 21 de la ley polaca de 28-7-2023); las demás, sus *issues* de GitHub.
   *[Texto del 2026-12-20 (dictamen no publicado, §10.7); sustituye al anterior, que mandaba las retiradas a
   `data/never-block.txt` (§10.4). Echap, además de sus *issues* de GitHub, atiende en
   `contact AT echap.eu.org`. En `data/falsos-positivos.txt` solo van dominio, fecha, fuentes que lo listaban y
   referencia, sin datos personales; la referencia es la misma para toda retirada y no dice su motivo; ese fichero
   no responde a avisos y el proceso automático nunca lo toca: lo edita el proyecto ante una reclamación formal sobre
   un dominio de una lista de peligro (la única retirada que va antes del estudio), ante una oposición al tratamiento
   de un dominio que identifica a quien la ejerce (§4.8), cuando revisa los nombres retirados que una fuente vuelve a
   listar (`falsos-positivos.md`, apartado 4) y en la revisión mensual. Retirada previa ante una reclamación formal y
   revisión mensual: revisión del abogado del 2026-12-20, §10.7; nombres vueltos a listar y oposición:
   `falsos-positivos.md`, apartados 2.C, 3 y 4.]*
3. **Cambios de licencia de las fuentes.** Las licencias se revisan en cada nueva fuente y, al
   menos, cada seis meses. Si una fuente cambia a una licencia no permitida, sale de
   `data/sources.json` y la siguiente compilación la elimina. Los datos ya publicados bajo la
   licencia anterior siguen amparados por ella (la Unlicense se declara «in perpetuity» y la MIT
   no prevé revocación), pero no se descargan más. La revisión semestral incluye el riesgo del
   §4.6.

   **Vigilante de licencias (Plan 5c, tarea 18; spec §13.2 con la decisión O2 del titular del
   2026-12-20).** Entre revisiones, cada fuente de `data/sources.json` tiene al menos una huella en
   `docs/legal/huellas-de-licencias.json`: el SHA-256 de su documento de licencia, entero o de la sección entre dos
   marcas literales (así no cuenta lo demás de un README o de una página). Las huellas iniciales y cada huella nueva
   las aprueba el abogado (`approved`, `by`; las iniciales, el 2026-12-20); si una huella espera su aprobación, o si
   falta el título de la incidencia (texto del abogado, fijado el 2026-12-20), ninguna ejecución publica las listas.
   - **Dos veces por semana** (`.github/workflows/licence-watch.yml`, `scripts/licence_watch.py`): una huella cambiada o un
     documento desaparecido (HTTP 404 o 410) ponen la ejecución en rojo y abren o actualizan la incidencia del
     vigilante, que no nombra ninguna fuente.
   - **Cada día, antes de compilar** (`lists.yml`): esa fuente se **retiene** (`korin lists build --hold`) y la
     incidencia sigue abierta hasta que el abogado aprueba la huella nueva en un *commit*.
   - **Fallo de red.** Tras tres intentos no cuenta como cambio y solo avisa mientras la última comprobación buena de
     esa fuente tenga **14 días** o menos (`HOLD_AFTER_DAYS = 14`, fijo: el número de la pregunta que contestó el
     titular y el del dictamen, §2.6 y §5.2.6). El aviso es un `::warning::` del registro y una línea del resumen,
     solo con totales. Pasado ese plazo la fuente se retiene hasta que se revise; la retención acaba con una
     comprobación buena o con el visto del abogado en un *commit* (una aprobación de esa misma huella con fecha
     posterior a la última comprobación buena; solo cuenta si hay un estado válido). Esto sustituye,
     para este caso, el «avisa sin detener nada» de la spec §13.2; el motivo es legal (una comprobación de licencia no
     es un resultado de seguridad).
   - **Estado de las comprobaciones.** La fecha de la última comprobación buena de cada fuente
     (`licence-check.json`) **no se publica**: va en la caché de GitHub Actions, que no es un fichero de la release
     (tampoco es secreta: la puede leer cualquier flujo de este repositorio, también el de una propuesta de cambio cuya
     ejecución se aprueba). La compilación diaria y el vigilante, dos veces por semana,
     la restauran (la clave más reciente con el prefijo `licence-state-`), comprueban y guardan una clave nueva; solo
     los flujos de la rama por defecto la guardan, y ningún flujo de `pull_request` la toca. Un estado ausente,
     ilegible, con JSON que no valida o con una fecha posterior a hoy hace que cada fuente cuente como nunca
     comprobada, sin días de gracia: si ese día la comprobación falla tras tres intentos, la fuente se retiene ese día.
     Cada ejecución dice, solo como total, cuántas fuentes estaban nunca comprobadas al empezar.
     Condiciones de la caché (dictamen del lote 5c final, 2026-12-20, punto 2.3): (1) antes de habilitar `lists.yml`,
     el ajuste de GitHub para los flujos de propuestas de cambio desde forks de colaboradores externos exige la
     aprobación para todos («Require approval for all outside collaborators», la opción más estricta) y se comprueba
     por la API: es el elemento `FP6-FORK-APPROVAL` de la puerta de la V1 ([`docs/release-gate.toml`](../release-gate.toml));
     (2) quien mantiene el proyecto no aprueba la ejecución de una propuesta de cambio ajena que toque
     `.github/workflows/` o `scripts/` sin haber leído esos cambios; (3) la caché no guarda nada más que esa fecha por
     fuente: ni motivos, ni ids de retención, ni informes, y ningún flujo de `pull_request` restaura ni guarda la clave
     (lo fija una prueba).
   - **Suelo por tipo (§63.3.1).** Ninguna retención publica un tipo vacío: por debajo de su suelo, o con todas sus
     fuentes retenidas, el tipo no se publica y la app dice que falta esa lista, nunca «Sin coincidencias». Con
     una fuente retenida por permiso o por caducidad y lo demás por encima del suelo, la lista **sí se publica sin esa
     fuente**, aunque quede en menos de la mitad; retenida por sospecha, solo si queda al menos la mitad. Si es una lista de
     peligro (`phishing`, `malware` o `hashes`) y le falta más de una de cada diez entradas de la última vez que salió
     entera, o tiene dos o más fuentes retenidas, o no se sabe cuánto le falta, el manifiesto firmado y las notas de la publicación
     dicen que ha salido incompleta, sin decir cuánto ni por qué, y la app tiene que darla por parcial. Si le falta menos,
     sale sin esa marca, y las notas dicen igualmente qué fuente no se ha usado.
   - **Qué es público.** Las notas de la versión, el registro y el resumen de Actions de la compilación nombran cada
     fuente retenida y cada tipo no publicado con los textos neutros del abogado (T-HOLD-* y
     T-WITHHELD-1), iguales para todo motivo; la descarga de las fuentes no nombra ninguna retención. El vigilante
     imprime solo totales y su incidencia no nombra ninguna fuente. El motivo de cada retención solo está en
     ficheros de la ejecución que no se imprimen ni se suben, y en una ejecución local con `--details`; el estado de
     la caché guarda solo una fecha por fuente. El informe de compilación publicado lleva además los recuentos de cada
     fuente y de la última lista entera. Son totales: no dicen el motivo ni son una valoración de ninguna fuente.

   **Echap** (`echap-stalkerware-hashes`, CC-BY-4.0) entra en esta revisión; la
   próxima, el **2027-06-10**, también mientras no esté en `data/sources.json`. Se leen la línea de licencia de su `README.md` (§«License») y su párrafo de fuentes
   («These indicators are largely based on…»). Si cambia la licencia o el README pasa a declarar fuentes ajenas,
   `echap-stalkerware-hashes` sale de `data/sources.json` (suspensión; condición (g) de su ficha, §9). El paso «Echap
   source» de `.github/workflows/lists.yml` admite que no haya ninguna fuente de Echap, y entonces exige que el
   manifiesto no nombre ninguna: las demás listas se publican, sin datos de Echap. Con la suspensión se retiran sus
   nombres de `NOTICE` y del `README.md` en la siguiente publicación, como en
   la retirada del crédito (abajo).

   **Peticiones de los autores de una fuente** (crédito, licencia, dejar de usarla): por un *issue* con la plantilla
   «Licencia o crédito de una fuente de datos» (`.github/ISSUE_TEMPLATE/licencia-o-credito.yml`), o por el canal
   que la fuente prefiera. La plantilla «Falso positivo» del §4.2 la escribe el Plan 5c (FP-5a); la plantilla P6-02 y
   el registro de avisos, también el Plan 5c (FP-5d).

   **Retirada del crédito a petición** (condición (g) de la ficha de Echap; §3(a)(3) CC BY 4.0). Si Echap pide que se
   retire su crédito, en la siguiente publicación se quita su nombre de `NOTICE`, del `README.md`, del `name` del
   manifiesto (que pasa a «stalkerware-indicators») y de su fila del
   §2, del §4.2 y del §4.7; y de `apps_known_malware_match` (y `files_known_match_sentence`) en la siguiente versión
   de la app, en la medida razonablemente posible. Se conservan la licencia y la indicación de que se modificó la fuente
   (§3(a)(1)(B) y (C) CC BY 4.0, verificados el 2026-12-11); la URL de la fuente solo se conserva si Echap no pide
   retirarla también (§3(a)(1)(A)(v)), y la petición se registra en la ficha. Con la retirada cambian las pruebas literales `test_notice_attributions`,
   `test_notice_and_readme_name_echap_only_if_it_is_a_source` y `AppStringsTest`; la CI no depende del nombre
   (identifica a Echap por el repositorio de su URL de descarga).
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
7. **App marcada por error** (dictamen de 2026-12-09, I3; texto del proyecto del 2026-12-20). Es el cauce de
   rectificación del desarrollador de una app que la pestaña «Apps» muestra como coincidencia con malware conocido o con
   una lista pública de apps espía (el §4.2 cubre los dominios; `README.md` enlaza este apartado):

   > **App marcada por error.** Si desarrollas o distribuyes una app o un archivo que EgtKorin muestra como
   > coincidencia con una fuente de malware conocido o con una lista pública de apps espía y crees que es un error,
   > pide la corrección a la fuente que nombra la coincidencia (ESET `malware-ioc`, Cisco Talos IOCs o Echap
   > `stalkerware-indicators`). Cuando la fuente lo retira, deja de coincidir: con ESET y Cisco Talos, desde la
   > publicación siguiente; con Echap, cuando el proyecto revisa los cambios de esa fuente, una vez al mes y en cada
   > versión de la app. Si es urgente o la fuente no responde, escribe a seguridad.egt17baa@gmail.com y el proyecto lo
   > mirará sin esperar a esa revisión. El canal automático de avisos cubre solo dominios: un aviso sobre una app no
   > recibe respuesta automática. El proyecto revisa sus fuentes de *hashes* cada seis meses. Una reclamación formal
   > va por seguridad.egt17baa@gmail.com.
   >
   > Si lo que crees erróneo es el nivel de riesgo, un acceso o que la app aparezca como app de control parental o de
   > supervisión, eso no viene de una lista: lo calcula o lo lee EgtKorin. Escribe a seguridad.egt17baa@gmail.com con
   > el nombre de paquete, la versión y lo que crees que está mal. Si es un error, se corregirá en una versión
   > posterior.
   >
   > **App flagged by mistake.** If you develop or distribute an app or a file that EgtKorin shows as a match with a
   > source of known malware or with a public list of spy apps, and you think it is a mistake, ask the source named in
   > the match for the correction (ESET `malware-ioc`, Cisco Talos IOCs or Echap `stalkerware-indicators`). Once the
   > source removes it, it stops matching: with ESET and Cisco Talos, from the next publication; with Echap, when the
   > project reviews the changes of that source, once a month and with each version of the app. If it is urgent or the
   > source does not answer, write to seguridad.egt17baa@gmail.com and the project will look at it without waiting for
   > that review. The automatic channel covers only domains: a report about an app gets no automatic reply. The
   > project reviews its *hash* sources every six months. A formal complaint goes to seguridad.egt17baa@gmail.com.
   >
   > If what you believe is wrong is the risk level, an access, or the app being shown as a parental control or
   > monitoring app, that does not come from a list: EgtKorin calculates it or reads it. Write to
   > seguridad.egt17baa@gmail.com with the package name, the version and what you believe is wrong. If it is an error,
   > it will be corrected in a later version.
8. **Datos personales en las listas.** Un dominio puede ser dato personal (art. 4.1 RGPD). Base: interés legítimo en la
   seguridad de las redes y de la información (art. 6.1.f y considerando 49 RGPD). Información: este documento y el
   README (art. 14.5.b). Minimización: en la app y en las listas compiladas solo se guarda el nombre de dominio, el
   *hash* o el nombre de paquete; nunca rutas, parámetros, comentarios, correos, nombres de personas, clasificaciones
   por empresa ni textos de terceros (PSL, NoTrack, Echap). Los avisos y la fuente adjunta que exige la licencia de una
   fuente (§10.8) se publican como esa licencia manda. Derechos (arts. 15 a 21): por seguridad.egt17baa@gmail.com; una
   oposición se resuelve retirando el dominio (regla 7).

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
| `talos-iocs` | hashes | hashes | zip (`members: "*.txt"`) | null | CC0-1.0 | `https://github.com/Cisco-Talos/IOCs/archive/refs/heads/main.zip` |
| `publicsuffix-list` | psl | psl | null | null | MPL-2.0 | `https://publicsuffix.org/list/public_suffix_list.dat` |
| `crux-top-1m` | popularity | crux-csv | null | null | CC-BY-4.0 | `https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/` |
| `shadowwhisperer-urlshortener` | shorteners | domains | null | null | Unlicense | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/UrlShortener` |
| `peterdavehello-shorteners` | shorteners | domains | null | null | CC-BY-SA-4.0 | `https://raw.githubusercontent.com/PeterDaveHello/url-shorteners/master/list` |
| `shadowwhisperer-dynamic` | hosting | domains | null | null | Unlicense | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dynamic` |
| `shadowwhisperer-free` | hosting | domains | null | null | Unlicense | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Free` |
| `easylist` | ads | adblock | null | null | GPL-3.0-or-later | `https://easylist.to/easylist/easylist.txt` |
| `easyprivacy` | trackers | adblock | null | null | GPL-3.0-or-later | `https://easylist.to/easylist/easyprivacy.txt` |
| `adguard-base-adservers` | ads | adblock | null | null | GPL-3.0-only | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers.txt` |
| `adguard-mobile-adservers` | ads | adblock | null | null | GPL-3.0-only | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt` |
| `adguard-spanish-adservers` | ads | adblock | null | null | GPL-3.0-only | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpanishFilter/sections/adservers.txt` |
| `adguard-tracking-servers` | trackers | adblock | null | null | GPL-3.0-only | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/tracking_servers.txt` |
| `adguard-mobile-tracking` | trackers | adblock | null | null | GPL-3.0-only | `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/mobile.txt` |
| `notrack-trackers` | trackers | domains | null | null | GPL-3.0-only | `https://gitlab.com/quidsup/notrack-blocklists/-/raw/master/notrack-blocklist.txt` |

*[2026-12-20: `durablenapkin-scam`, `infinitytec-scams`, `shadowwhisperer-scam` y `nocoin` quedan **fuera de la V1**
y `echap-stalkerware-domains` **fuera de toda lista** (§10.5). La tarea FP-R del Plan 5c quitó sus filas de esta tabla
junto con sus entradas de `data/sources.json`, que es lo que la tabla describe, y con ellas la de `norwegianlist`,
la única fuente solo de exclusión (se descargaba para restarla de `durablenapkin-scam`; ficha `norwegianlist`).
Las fuentes del Plan 5c (§11) entran en esta tabla con la tarea que añade cada entrada.]*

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

**Decisiones del usuario aplicadas (2026-12-06):** se aprueban las fuentes del dictamen del
2026-12-06 (no publicado, §10.7; fichas en el §7 de este documento) y la excepción nominativa
AdGuard cname-trackers, limitada a `combined_disguised_trackers_justdomains.txt` (§2.4 y §7 del
diseño `docs/superpowers/specs/2026-12-06-plan-4-filtro-dns-y-actualizador-design.md`).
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
| [`echap-stalkerware-hashes`](#echap-stalkerware-hashes) | CC-BY-4.0 | **aprobada con condiciones** (decisión del usuario 2026-12-10; ficha en §9), solo en su lista propia, nunca en `hashes`; hoy sin entrada en `data/sources.json` |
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
  el hash: la app nombra las fuentes de la lista («fuentes de la lista: ESET y Cisco Talos IOCs»), no la de cada hash,
  porque KHS1 no guarda la procedencia (dictamen de 2026-12-09, I1 y M2); (b) el
  desarrollador afectado puede pedir la rectificación por el cauce del §4.7 («App marcada
  por error»), que remite a la fuente; si ESET retira el hash, deja de coincidir desde la publicación siguiente, y el
  proyecto, en su revisión semestral, puede añadir a `data/hashes-allow.txt` un hash que resulte ser de un binario
  legítimo (sin promesa de confirmación a quien avisa: §4.7, texto del 2026-12-20); (c) los falsos positivos se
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
- **Análisis:** licencia compatible.
- **Veredicto:** no se usa como fuente del canal.

### unit42-timely-threat-intel

- **Fuente primaria consultada (2026-12-04):** `https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel`
  (git): `LICENSE` = GNU GPL v3.
- **Veredicto:** rechazada. *[2026-12-11: la licencia ya no es obstáculo (decisión 6 del cambio a
  GPL-3.0-only); el veredicto no cambia y no valora la fuente.]*

### yaraify

- **Fuentes primarias consultadas (2026-12-04):** `https://abuse.ch/terms-of-use/` (cláusula 3.4,
  CC0), `https://yaraify.abuse.ch/api/` y `https://yaraify.abuse.ch/faq/`.
- **Análisis:** licencia CC0; el servicio ofrece consultas por API con clave, sin exportación de
  *hashes*.
- **Veredicto:** rechazada (no pertinente).

### malshare

- **Fuentes primarias consultadas (2026-12-04):** `https://malshare.com/about.php` y
  `https://malshare.com/tos.php`: licencia de uso que prohíbe «reuse site for distribution to third
  parties», exige notificar el uso comercial y es revocable.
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

Fichas resumidas del dictamen del 2026-12-06 (no publicado, §10.7; consultas del 2026-12-06): dan la
licencia, las condiciones, la atribución y el veredicto de cada fuente. Las aprobó el usuario
el 2026-12-06, con la excepción nominativa de AdGuard cname-trackers (§5). En todas rige el
mensaje neutro del §4 del diseño: la app solo dice que un dominio o un fichero «coincide con la lista
X», nunca que «es» una estafa o malware, y siempre ofrece «Permitir». *[2026-12-24: antes, «figura en la lista X»;
una coincidencia puede ser con el mismo nombre con o sin `www.`.]*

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
- **Veredicto:** aprobada con condiciones.
- **Veredicto (2026-12-20): fuera de la V1.** Decisión del proyecto sobre su propio producto; no valora la fuente, a
  quien la mantiene ni sus datos. La entrada sale de `data/sources.json` en el Plan 5c (tarea FP-R), y con ella su fila
  del §5 y su línea de `NOTICE`. El veredicto
  anterior se conserva arriba como historia. Volver a la lista exigiría una nueva medición (§1.5), el control de
  falsos positivos del §10 y un dictamen.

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
- **Veredicto (2026-12-20):** sale con `durablenapkin-scam` (FP-R); sin fuente de la que restar, no tiene uso.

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
- **Veredicto (2026-12-20): fuera de la V1.** Decisión del proyecto sobre su propio producto; no valora la fuente, a
  quien la mantiene ni sus datos. La entrada sale de `data/sources.json` en el Plan 5c (tarea FP-R), y con ella su fila
  del §5 y su línea de `NOTICE`. El veredicto
  anterior se conserva arriba como historia. Volver a la lista exigiría una nueva medición (§1.5), el control de
  falsos positivos del §10 y un dictamen.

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
- **Veredicto (2026-12-20): fuera de la V1.** Decisión del proyecto sobre su propio producto; no valora la fuente, a
  quien la mantiene ni sus datos. La entrada sale de `data/sources.json` en el Plan 5c (tarea FP-R), y con ella su fila
  del §5 y la palabra «Scam» de la línea de ShadowWhisperer en `NOTICE`. El veredicto
  anterior se conserva arriba como historia. Volver a la lista exigiría una nueva medición (§1.5), el control de
  falsos positivos del §10 y un dictamen.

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
- **Veredicto:** aprobada con condiciones.
- **Veredicto (2026-12-20): fuera de la V1.** Decisión del proyecto sobre su propio producto; no valora la fuente, a
  quien la mantiene ni sus datos. La entrada sale de `data/sources.json` en el Plan 5c (tarea FP-R), y con ella su fila
  del §5 y su línea de `NOTICE`. El veredicto
  anterior se conserva arriba como historia. Volver a la lista exigiría una nueva medición (§1.5), el control de
  falsos positivos del §10 y un dictamen.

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
    Como la mayoría de líneas no son SHA-256, su entrada en `data/sources.json` fija `max_skipped_ratio: 0.9` con `min_entries: 4500` (decisión 7; `docs/formats.md`).
  - (b) Solo coincidencia exacta, y la app nombra las **fuentes de la lista** («fuentes de la lista: ESET
    y Cisco Talos IOCs»), no la de cada hash: KHS1 no guarda de qué fuente viene cada uno, así que no puede decir
    «figura en Cisco Talos IOCs» de un hash concreto (dictamen de 2026-12-09, M2). Sin logotipos ni
    marca de Cisco/Talos fuera de la atribución, y sin presentarlos como socios.
    Desde la Tarea 23b del Plan 5c (R-144), la app nombra las fuentes que el manifiesto firmado da para la lista
    `hashes`: los `name` de las `sources` de esa lista en el manifiesto instalado y verificado, en su orden; sin
    fuentes legibles, la frase va sin el paréntesis. Nunca una lista fija de nombres.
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
  `clickthroughs`, `microsites` ni `mail_trackers`; (b) aviso MIT completo («Copyright 2021
  Adguard Software Ltd») en `NOTICE` y en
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

Ficha copiada del dictamen del 2026-12-10 (no publicado, §10.7; su §3), con la decisión del usuario del mismo día
(«Decisión del usuario (2026-12-10)» de ese dictamen): Echap entra en el Plan 5b, Tarea 7c, después de la pantalla
«Licencias» (Tarea 7b) y con la lectura por
columna del CSV (`format: "hashes-csv"`, `column: "SHA256"`). Las notas añadidas a la ficha copiada son la de (h)
cerrada, la lista «Condiciones abiertas» y la del riesgo de una entrada errónea.

### echap-stalkerware-hashes

(La misma ficha cubre `echap-stalkerware-domains`.)

- **Fuentes primarias consultadas (2026-12-10):**
  - Repositorio `https://github.com/AssoEchap/stalkerware-indicators`, rama por defecto `master`
    (`git ls-remote --symref`: `ref: refs/heads/master HEAD`), último *commit*
    `426156175adc84af7fbdd41486c046f9ecb40436`, 2026-10-20 («Updating generated indicator files
    and README»). La rama de trabajo `research` tiene *commits* del 2026-11-02, que añaden
    indicadores nuevos. Mantenida.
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
  - Hashes: `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/426156175adc84af7fbdd41486c046f9ecb40436/samples.csv`,
    las columnas de la condición (c) (formato `hashes-csv`, con `column`, `pair_columns` y
    `exclude_apps`; `docs/formats.md`).
  - Dominios: `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts`,
    formato `domains`, sin comprimir, sin clave.
- **Copia fija.** `samples.csv` se descarga siempre del *commit* `426156175adc84af7fbdd41486c046f9ecb40436`, mirado por el
  proyecto el `2027-01-01` (SHA-256 del archivo: `15012b7c5746d90d3bcf49638569dc01eba5faff00ec64c7c803cbc79a54352f`).
  Nada que la fuente añada o retire después entra en la lista hasta que el proyecto lo revisa y cambia el *commit*. La
  revisión se hace una vez al mes y en cada versión de la app, y antes si llega una queja o una corrección.
  `watchware.yaml` se lee de la rama `master`: lo que la fuente pasa a ese archivo deja de publicarse en la compilación
  siguiente.
- **Fecha.** La fecha de la lista en la app es la de su publicación, no la de esta revisión.
- **Nombres.** Solo entran las apps cuyo nombre ha revisado el proyecto (`reviewed_names`). Las de `names_also` quedan
  fuera, también sus archivos y paquetes cuando aparecen bajo otro nombre.
- **Fixed copy.** `samples.csv` is always downloaded from commit `426156175adc84af7fbdd41486c046f9ecb40436`, reviewed by the
  project on `2027-01-01` (SHA-256 of the file: `15012b7c5746d90d3bcf49638569dc01eba5faff00ec64c7c803cbc79a54352f`).
  Nothing the source adds or removes afterwards enters the list until the project reviews it and changes the commit. The
  review is done once a month and with each version of the app, and earlier if a complaint or a correction arrives.
  `watchware.yaml` is read from the `master` branch: what the source moves to that file is no longer published from the
  next build.
- **Date.** The date of the list in the app is that of its publication, not of this review.
- **Names.** Only apps whose name the project has reviewed are included (`reviewed_names`). Those in `names_also` are
  left out, along with their files and packages when they appear under another name.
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
  - (c) De `samples.csv` se usan las columnas `SHA256`, `Package Name` y `Certificate`; `App` se lee solo para
    excluir. Paquete y certificado se usan solo juntos y de la misma fila, nunca uno sin el otro. Van en una lista
    propia de apps espía, nunca en `hashes` ni en ningún tipo de peligro. Antes de compilar se quitan, tanto de las
    huellas como de las parejas, las apps que `watchware.yaml` también lista, Traccar, Bark y Findmykids. De una fila
    firmada con una clave pública de prueba se usa solo la huella del archivo, nunca la pareja. Si `watchware.yaml` no
    puede leerse, la lista no se publica. No se usan `hosts`, `hosts_full` ni `websites`.
  - (d) La app dice que coincide con «una lista pública de apps espía (*stalkerware*)», distingue el archivo idéntico
    de la pareja de paquete y certificado, y toma la fuente y la fecha del manifiesto firmado. Nunca afirma que la app
    sea espía o malware, ni atribuye una conducta a nadie. Textos: dictamen del 2026-12-27.
  - **Textos de las demás listas** (la condición (d) anterior, cerrada; dictamen
    `docs/legal/dictamenes/2026-12-11-textos-del-antimalware-de-archivos.md`, §5.1). Valen para `hashes` y para el
    filtro, no para la lista propia de apps espía.
    Como las listas no guardan la fuente de cada entrada, no hay mensaje por fuente ni por categoría: en «Apps» y en
    «Archivos» vale la frase conjunta con las fuentes de la lista y, en el filtro, un título neutro que atribuye el
    bloqueo a «una lista» de su categoría («de phishing» o «de malware conocido»), sin nombrar la fuente ni el
    *stalkerware*. No se enlaza el recurso para víctimas en la ficha de la app ni del archivo. Nunca se nombra una
    conducta ni a una persona.
    Desde la Tarea 23b del Plan 5c, la app nombra las fuentes que el manifiesto firmado da para la lista `hashes`:
    los `name` de las `sources` de esa lista en el manifiesto instalado y verificado, en su orden; sin fuentes
    legibles, la frase va sin el paréntesis. Nunca una lista fija de nombres.
    Desde la Tarea 23c, el aviso del filtro lleva, después de su texto y no en el título, la línea «Fuentes de la
    lista: … · listas del …» con las fuentes que el manifiesto firmado da para la lista de su tipo, o «Listas del …»
    si no hay fuentes legibles (dictamen `dictamenes/2026-12-20-textos-del-comprobador.md`, §5). Los datos de Echap
    no llegan al filtro: `echap-stalkerware-domains` está fuera de toda lista (§10.3).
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
- **Atribución.** Manifiesto: `name: "Echap stalkerware-indicators"`, `license: "CC-BY-4.0"`, `url` = la de
  descarga. `NOTICE` y el README la llevan solo mientras la fuente esté en `data/sources.json` (hoy no está): vuelve
  a ellos en el mismo cambio que la fuente. `NOTICE`:

  ```text
  - Stalkerware Indicators of Compromise, by Echap (maintained by Julien Voisin and Tek) -
    https://github.com/AssoEchap/stalkerware-indicators - file samples.csv (columns SHA256,
    Package Name and Certificate; column App and file watchware.yaml used only to exclude apps) -
    licensed under CC BY 4.0
    (https://creativecommons.org/licenses/by/4.0/). Provided "as is", without warranties; see
    the licence, section 5. The source states: "there is no guarantee that it is accurate".
    Modified by EgtKorin: entries normalised, deduplicated and filtered; each package name and
    certificate pair converted to a SHA-256 value; compiled to the EgtKorin binary list format as
    a separate list. No cooperation, partnership or endorsement by Echap is implied.
  ```

  *[2026-12-20, tarea FP-R del Plan 5c: `generated/hosts` está fuera de toda lista (ficha
  `echap-stalkerware-domains`).]*

  README: «Echap stalkerware-indicators (CC BY 4.0), modificada; ver `NOTICE`».
- **Entrada para `data/sources.json`** (hoy no está; entra cuando se cierre la condición de las víctimas):
  `id: "echap-stalkerware-hashes"`, `kind: "stalkerware"`, `format: "hashes-csv"`, `column: "SHA256"`,
  `pair_columns: {"package": "Package Name", "certificate": "Certificate"}`, `url` la de `samples.csv` (con el *commit* de la copia fija),
  `archive: null`, `auth: null`, `license: "CC-BY-4.0"`, `growth_alarm` con su límite medido, `reviewed_names`, y
  `exclude_apps` con `column: "App"`, `names_from` la de `watchware.yaml`, `names_also`, `min_names` y `min_packages`
  (dos tercios de los nombres y los paquetes de la última copia revisada). `reviewed_names` y `names_also` llevan el
  SHA-256 de cada nombre, nunca el nombre;
  `legal: "docs/legal/fuentes-de-datos.md#echap-stalkerware-hashes"`. Con ella vuelven sus huellas de licencia a
  `docs/legal/huellas-de-licencias.json`. `scripts/test_data_files.py` (`echap_source_error`) no admite otra.
- Seguridad de las víctimas: abierta
  (Línea marcador, la de arriba, con este formato exacto: un guion, un espacio, el texto fijo y `abierta` o
  `cerrada` tras los dos puntos, sola en su línea y una sola vez en todo este fichero; ninguna otra línea del
  fichero puede contener ese texto fijo. La lee `scripts/test_data_files.py` (`EchapVictimSafetyGate`): con
  «abierta», el test falla, en cualquier rama, si `data/sources.json` tiene una fuente de Echap; con «cerrada», la deja
  pasar. Si no está la línea, está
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
    (C1 (ii) del dictamen `docs/legal/dictamenes/2026-12-12-revision-final-plan-5b.md`, su I3).
    La parte mínima, C1 (i), ya está (Tarea 29 del Plan 5b: sin «Desinstalar» en el aviso,
    «Antes de eliminar» antes del diálogo del sistema, nada automático). Dueño: el titular (la decisión y el lugar
    del plan) y ese plan (la implementación); su commit de cierre quita esta condición de la lista. Mientras siga
    aquí, `scripts/test_data_files.py` (`EchapVictimSafetyGate`) falla, en cualquier rama, si `data/sources.json` tiene
    una fuente de Echap; hoy no tiene ninguna, y nada de Echap se publica.
    La release del APK queda cubierta porque solo incluye la instantánea `lists-current`, que solo se firma y publica
    desde `main` (`lists.yml`, `scripts/fetch_snapshot.py`).
    Nota: el enlace `stopstalkerware.org/information-for-survivors/` que cita esta ficha da 404 (2026-12-12); el
    contenido para víctimas está hoy en `stopstalkerware.org/stalkerware-detection-removal-and-prevention/`
    (comprobado el 2026-12-12 por la adenda del dictamen). Ninguno de los dos se enlaza en la app.
- **Riesgo de una entrada errónea** (un dominio, una app o un archivo legítimos): es el de las fuentes ESET o Cisco Talos, con el
  matiz propio de Echap descrito arriba («Riesgo propio de esta fuente»: empresas que presentan sus apps como «control
  parental»). Se cubre igual: el control de falsos positivos y `data/falsos-positivos.txt` (§4.2) para los dominios,
  las exclusiones de `data/hashes-allow.txt` en la revisión semestral y el cauce del §4.7, que remite a la fuente
  (dictamen del 2026-12-11, §5.4; textos del 2026-12-20).
- **Veredicto:** **admitida con condiciones** (2026-12-10). Sustituye al veredicto «rechazada
  (CC-BY, §4)» del 2026-12-06, que se conserva como historia.
- **Apps de monitorización (2026-12-20).** Se aplica la regla del §10.3. Hasta que el abogado dictamine el texto de
  esta fuente, la compilación descarta las muestras de toda app que el fichero de *watchware* de la propia Echap
  lista también, y las de las apps de monitorización que se anuncian abiertamente con usos lícitos que el control
  de falsos positivos identifica por su nombre de paquete (Plan 5c, tarea FP-3); si el fichero de *watchware* no
  puede leerse, la fuente se retiene. Coste aceptado: esos APK no se señalan.
- **`watchware.yaml` (2026-12-20; Plan 5c, tarea FP-3).** Fichero del mismo repositorio de Echap y bajo la misma licencia (CC-BY-4.0): `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/watchware.yaml`. Se usa **solo como filtro**: se leen los nombres de sus apps para descartar sus muestras de `samples.csv`. Ningún dato suyo se publica, se compila en una lista ni entra en el APK; por eso no añade obligación de atribución propia (las condiciones del §3 de CC BY 4.0 se activan al compartir) y la atribución de Echap en `NOTICE` no cambia. Si no puede leerse, la fuente se retiene (párrafo anterior). Precisa la condición (c): `watchware.yaml` sigue sin usarse como dato.
- **Lo que cambia desde entonces en ese filtro** (texto del proyecto, 2026-12-28). De `watchware.yaml` se leen también los
  paquetes, para lo mismo: quitar filas. El bloque de `NOTICE` que cita esta ficha sí nombra ese fichero, como el que
  dice qué se quita.

### echap-stalkerware-domains

Entrada de dominios de la misma fuente: la ficha [`echap-stalkerware-hashes`](#echap-stalkerware-hashes) la cubre
entera (descarga `generated/hosts`, `format: "domains"`, `kind: "malware"`, `license: "CC-BY-4.0"`, la misma
atribución en `NOTICE`); su `legal` es `docs/legal/fuentes-de-datos.md#echap-stalkerware-domains`. **Aprobada con
condiciones** (decisión del usuario 2026-12-10).

- **Veredicto (2026-12-20): fuera de toda lista.** Decisión del proyecto sobre su propio producto; no valora la fuente
  ni ninguna app. Ningún dominio de esta fuente se publica en la V1.

## 10. Dominios populares, falsos positivos y apps de monitorización (2026-12-20)

Este apartado recoge lo que el público necesita de los dictámenes del 2026-12-20 sobre C0.2: el texto nuevo de C0.2,
el veredicto de cada fuente con sus totales, la lista de popularidad y sus condiciones, la regla de las apps de
monitorización y la medición fuera de línea. Esos dictámenes no se publican (§10.7); sus conclusiones y condiciones
están aquí. El dictamen de la tercera ronda tampoco se publica (§10.7).

### 10.1 C0.2 (texto literal del dictamen del 2026-12-20)

Sustituye a la C0.2 del dictamen del 2026-12-11 y vale para **todas** las fuentes, antiguas y nuevas (decisión del
proyecto del 2026-12-20). Texto literal:

> **C0.2. Dominios populares, «nunca bloquear» y plataformas.**
>
> a) Toda fuente pasa por la lista de «nunca bloquear» (`data/never-block.txt`). Esa lista protege solo los
> nombres exactos y sus dominios padre, **no sus subdominios**, y no sustituye en ningún caso a un control
> de dominios populares. Antes de activar cualquier fuente, la lista de «nunca bloquear» incluye:
> - los *hosts* que necesitan la app, el canal de listas y el sistema;
> - cuando exista `data/marcas.json`, los dominios oficiales de esas marcas.
>
> b) **Fuentes que afirman peligro** (tipos `phishing` y `malware`, el «Riesgo», la «Precaución» con texto de
> estafa, y el *stalkerware*): ninguna entrada puede figurar entre los 100 000 dominios más populares. Esto se
> garantiza de una de dos maneras:
> 1. la propia fuente los excluye con un filtro documentado, y una medición anotada en su ficha (fecha y
>    resultado) confirma 0 coincidencias; la medición se repite en cada revisión semestral, o en cada
>    compilación si el canal puede hacerlo;
> 2. el canal aplica una resta de dominios populares (`kind: "exclude"` sobre una lista de popularidad con
>    licencia admitida).
>
> **Mientras el canal no tenga esa resta, solo entran fuentes de este grupo que cumplan el punto 1, o que
> tengan menos de 2 000 entradas revisadas una a una antes de activarlas**, con la revisión anotada en la
> ficha y repetida en cada revisión semestral.
>
> c) **Fuentes de anuncios y de rastreo** (`ads` y `trackers`) y la de acortadores («Precaución» sin texto de
> estafa): no se les aplica la resta de populares, porque sus entradas son populares por naturaleza. Sí se
> les aplica:
> - se descartan los sufijos públicos y los dominios genéricos de plataformas;
> - en las secciones pensadas para subdominios (`*_firstparty`), se descarta toda entrada que sea un dominio
>   registrable; [En la V1 no entra ninguna sección `*_firstparty`.]
> - hay una alarma de crecimiento (tope) que retiene la fuente hasta su revisión.
>
> d) En todas, el bloqueo es reversible por el usuario («Permitir este dominio»), y se aplican el canal y la
> retirada de C0.3.

Nota: la «C0.3» que citan la letra d) de arriba y las condiciones de `adguard-filters` (§11) es hoy el canal y la
retirada del §4.2. La retirada inmediata de una sección de AdGuard ante una reclamación de su titular (ficha
`adguard-filters`) sigue en pie.

Frase clave del dictamen: ninguna fuente que diga de un sitio que es peligroso (phishing, malware, estafa,
*stalkerware* o «Riesgo») entra en una lista publicada si contiene dominios populares, salvo que la propia fuente
los excluya con un filtro documentado, verificado por medición, o que el canal aplique una resta de dominios
populares; la lista de «nunca bloquear» no sustituye a esa resta.

**Cómo se cumple en la V1 (decisión del proyecto del 2026-12-20, después del dictamen).** El canal aplica a toda
fuente de peligro un control de falsos positivos en la compilación, con reglas fijas por orden: sufijos públicos y
dominios de plataformas; *hosts* exactos de contenido de usuarios; nombres de «nunca bloquear» y de marcas, con sus
subdominios; sufijos restringidos de instituciones; popularidad (regla 5: un nombre de la cadena hasta el dominio
registrable dentro del primer **1 000 000** de la lista del §10.2, más que los 100 000 que pide C0.2.b); naturaleza
de la fuente (`confidence`: `confirmed`, `community` o `heuristic`), y `data/falsos-positivos.txt` (regla 7). Una
entrada retirada no se convierte en ninguna otra señal. No hay lista de «mantener pese a la popularidad» ni opción
para saltarse la regla 5. Si falta la lista de popularidad, está caducada o es corta, la compilación falla y no se
publica nada. El método completo y sus límites los escribe el Plan 5c (tarea FP-6) en este documento. Una revisión
una a una cuenta como confirmación de las entradas revisadas.

**Límite declarado.** La lista de popularidad solo ve webs: no ve nombres que no son webs (servidores de API, de
operadores o de infraestructura) ni webs pequeñas. La protección principal es
medir cada fuente antes de admitirla (§1.5) y la regla de naturaleza de la fuente (regla 6, §10.9), no la regla 5.

### 10.2 Lista de popularidad: Chrome UX Report (CrUX)

- **Elección (dictamen del 2026-12-20; aprobada por el titular el 2026-12-20, respuesta «Sí»):** el tramo de
  1 000 000 de orígenes del Chrome UX Report (CrUX) de Google, en el volcado mensual público
  `zakird/crux-top-lists`. Licencia: CC BY 4.0, declarada por Google («CrUX datasets by Google are licensed under a
  Creative Commons Attribution 4.0 International License», `https://developer.chrome.com/docs/crux/methodology`,
  leída el 2026-12-20). Si otra página describe otra licencia, manda la de Google. CC BY 4.0 licencia también el
  derecho *sui generis*
  (CC BY 4.0, §1(m) y §4). Mide cargas de página reales. El volcado no lleva fichero de licencia propio; quien lo vuelca
  no añade derechos que pueda oponer en la UE (un listado de orígenes por tramos no es original, art. 10 TRLPI; dato de
  residencia fuera de la UE pendiente de confirmar).
- **Otras listas de popularidad:** no se usan en la V1. Tranco, solo para medir fuera de línea (§10.6).
- **Condiciones de uso** (todas obligatorias):
  1. **Descarga:** el fichero `AAAAMM.csv.gz` más reciente de
     `https://github.com/zakird/crux-top-lists/tree/main/data/global`, en Actions y sin clave. El informe de la
     compilación anota el SHA-256 del fichero y el mes del dato.
  2. **Nunca en el repositorio, en un artefacto ni en una publicación.** Como mucho, en la caché de Actions.
     *[Precisión del 2026-12-20: se admiten solo, como vectores de prueba del código fuente, resultados sueltos sobre
     nombres elegidos por el proyecto (si estaban en CrUX de un mes, o qué regla los quitó con él), sin puesto ni tramo y
     sin pasar de 150 nombres en total; hoy, `scripts/testdata/popularidad-canarios.txt` y la columna `crux_2026_11` de
     `scripts/testdata/fp0_regression.tsv`. Es una parte no sustancial (art. 8.1 Directiva 96/9/CE; art. 134.1 TRLPI) y
     lleva la atribución de `NOTICE`. Nunca el fichero de CrUX, ni una parte con puestos o tramos.]*
     *[Precisión del 2026-12-20 (lote de cierre del 5c, punto 3): CrUX sirve también, fuera de línea, para encontrar en
     las fuentes de `ads` y `trackers` entradas cuyo nombre exacto es una web que la gente visita a propósito. Lo único
     que queda en el repositorio es la decisión del proyecto de poner un nombre en `data/excepciones-anuncios-rastreo.txt`,
     que no guarda ningún dato de CrUX (ni puesto, ni tramo, ni qué nombres estaban en CrUX). Los recuentos se quedan
     fuera del repositorio, y ningún texto ni mensaje nuevo dice qué nombres del fichero salieron de ese recuento.]*
  3. **Normalización (requisito de la regla 5).** De cada origen se toma el *host*: sin esquema ni puerto, en
     minúsculas, en punycode y sin punto final. Al conjunto se añaden el *host* y su dominio registrable, según la
     PSL completa (secciones ICANN y privada) más la lista `hosting`. Así, el origen `https://www.example.org`
     protege `example.org`, y el origen `https://algo.pages.dev` protege solo `algo.pages.dev`, nunca `pages.dev`.
     Pruebas: `crux_www_origin_protects_registrable_domain` y una que compruebe que un subdominio de una plataforma
     no queda protegido por la plataforma.
  4. **Frescura:** 60 días contados desde el último día del mes del dato (decisión del proyecto; el volcado se
     publica el segundo martes de cada mes y `current.csv.gz` no lleva fecha: el mes se lee del último fichero
     `AAAAMM.csv.gz`). Más antiguo: la compilación falla cerrada.
  5. **Tamaño y contenido:** con menos del 90 % de 1 000 000 de orígenes, la compilación falla; y falla también si
     el fichero no contiene un conjunto fijo de nombres conocidos (canarios elegidos entre nombres de «nunca
     bloquear» y de marcas presentes en la lista; nunca servidores de API).
  6. **Atribución**, por cortesía y porque el informe comparte fragmentos. Va en `NOTICE` (cuando la regla 5 entre
     en la compilación, Plan 5c, tarea FP-2) y en la cabecera del informe: «Chrome UX Report (CrUX) by Google,
     licensed under CC BY 4.0 (https://developer.chrome.com/docs/crux/), top 1M origins via
     https://github.com/zakird/crux-top-lists; used only to exclude popular sites from EgtKorin's lists;
     the dataset itself is not redistributed».
  7. **Revisión semestral** de la línea de licencia de la página de metodología de Google, con el vigilante de
     licencias. Si durante 14 días no puede comprobarse, la regla 5 no se desactiva: la compilación falla cerrada.
  8. **Sin vía de escape:** ni lista de «mantener pese a la popularidad» ni opción para saltarse la regla 5.
  9. **Informe de retiradas:** solo nombre, fuente, regla y tramo; nunca la lista de popularidad entera.
- **Base C0.2.b de las fuentes que dependen de la resta:** «resta del canal (reglas 1 a 7), lista CrUX, fecha», en
  el campo `confidence` y la base de su entrada de `data/sources.json`.
- **Coste aceptado:** los sitios de estafa que de verdad tienen muchas visitas también están en CrUX y dejan de
  alarmar. La ficha formal de CrUX como entrada `kind: "popularity"` (un tipo propio que nunca se publica) la escribe la tarea FP-2 del Plan 5c con estas
  condiciones enteras.

### 10.3 Apps de monitorización

**Regla (dictamen del 2026-12-20, aceptado entero por el proyecto):** una app de monitorización que se anuncia
abiertamente, con usos lícitos (control parental, localización familiar, rastreo de flotas o de dispositivos
propios, incluido el software libre de uso general), **nunca entra en un tipo de peligro** (`phishing`, `malware`,
«Riesgo»). Motivo: `malware` es una afirmación de hecho sobre el software (dice que es código malicioso), y la
categoría la elige el proyecto, no la fuente; para esas apps la afirmación no se puede probar, porque el mal uso es
una cualidad del uso, no del código. El riesgo está en la etiqueta, no en el bloqueo reversible en el dispositivo
del usuario. En el derecho español (en otras jurisdicciones, figuras análogas): intromisión en el honor de una
persona jurídica, art. 7.7 LO 1/1982; daños, art. 1902 CC; si se apreciara finalidad concurrencial, también art. 9
de la Ley 3/1991 de Competencia Desleal (denigración). En EE. UU., la protección legal de los filtros de software no
ampara una clasificación con motivo competitivo, y EgtKorin no compite con nadie.

Lo que se deduce:
1. **Fuera siempre:** las webs de los vendedores de estas apps (campo `websites` de Echap) y su dominio principal,
   con o sin `www.`, aunque la fuente los ponga también como servidores de control.
2. **Fuera del todo:** el software libre de uso general que una fuente incluye por una variante de su cliente, y
   toda app que la fuente clasifica a la vez como *stalkerware* y como *watchware* (si la fuente duda, queda fuera).
3. Los servidores propios de las apps que la fuente clasifica **solo** como *stalkerware* podrían admitirse en una
   categoría aparte y neutra, nunca en `malware`, con un texto que no nombra a la empresa ni dice *stalkerware*,
   espía ni malware. Esa categoría **no se construye** en ningún plan salvo decisión del titular (proyecto,
   2026-12-20). Hasta entonces, ningún dominio de esas fuentes se publica (`echap-stalkerware-domains`, §9, y
   `echap-stalkerware-websites`, §11).
4. **Hashes de APK** (`echap-stalkerware-hashes`): no se publican dentro de la lista `hashes`, porque el texto de esa
   lista dice «malware conocido». Solo podrán publicarse en una lista propia de apps espía, con los textos del dictamen
   del 2026-12-27 y sin las apps que excluye su ficha (§9). Hasta entonces la fuente sigue retenida.

Prueba del Plan 5c: `monitoring_source_is_not_in_a_danger_kind`.

### 10.4 Avisos de falsos positivos y retiradas

- El canal de avisos es automático y no tiene poder de retirar: el texto vigente es el del §4.2, y los textos fijos, los
  de `docs/legal/textos-avisos.md`. Ningún aviso retira por sí solo un dominio.
- **Dónde se anota una retirada propia:** en `data/falsos-positivos.txt` (regla 7), que retira el nombre y sus
  subdominios de las listas de peligro; solo dominio, fecha, fuentes que lo listaban y referencia, sin datos
  personales. `data/never-block.txt` queda para los *hosts* del sistema, de la app y de las marcas.
- **Registro de cada caso** (issue, fecha del aviso, fecha de la decisión, regla y fuente) y plantilla P6-02: los
  escribe el Plan 5c (FP-5d).

### 10.5 Veredictos del 2026-12-20 por fuente

Los totales proceden de mediciones del abogado y de la medición propia FP-0 del proyecto, todas del 2026-12-20
salvo que se indique otra fecha; son estimaciones del día. Ninguna valora un dominio concreto, y los nombres
medidos no se publican.

| Fuente | Veredicto | Nota |
|---|---|---|
| `scamsniffer-domains` | **no entra en la V1** | — |
| `netapi-compromised` | **no se usa** | — |
| `adguard-*` (cinco secciones de servidores) | **admitidas con condiciones** | Licencia GPL-3.0 compatible. Listas de anuncios y de rastreo (grupo c). Las tres secciones `*_firstparty` quedan fuera de la V1 (titular). |
| `ublock-badware` | **fuera de la V1** | — |
| `echap-stalkerware-websites` | **no activable** | §10.3.1. |
| `easylist`, `easyprivacy`, `notrack-trackers` | se activan con C0.2.c | Grupo c. |
| `jcoscia-evasive-ads` | **no entra en la V1** | — |
| `perflyst-smarttv` | **no entra en la V1** | — |
| `peterdavehello-shorteners`, `shadowwhisperer-urlshortener` | se activan con C0.2.c | Acortadores, «Precaución» sin texto de estafa: el texto («es un acortador de enlaces») es cierto y neutro. |
| `publicsuffix-list` | no aplica | No es lista de bloqueo; no contiene dominios. |
| `zscaler-iocs` | **no entra en la V1** | — |
| `cert-polska` | **`confirmed`; se mantiene** | FP-0: 503 coincidencias entre los 100 000 primeros, 0 legítimas; entradas fechadas, caducan a unos seis meses. |
| `shadowwhisperer-malware` | **retirada** | Veredicto literal en su ficha (§3). |
| `shadowwhisperer-scam`, `infinitytec-scams`, `durablenapkin-scam`, `nocoin` | **fuera de la V1** | Decisión del proyecto sobre su propio producto; no valora la fuente ni sus datos. |
| `echap-stalkerware-domains` | **fuera de toda lista** | §10.3. |
| `et-open-phishing` | **no entra en la V1** | — |

`shadowwhisperer-urlshortener`, `-dynamic` y `-free`: **grupo c** de C0.2. Ningún texto de `shorteners` ni de
`hosting` menciona estafas. El de `hosting` es «El enlace usa un subdominio de un servicio de alojamiento gratuito o
de DNS dinámico, donde cualquiera puede crear páginas o nombres.» y sustituye a los textos de la condición (c) de
`shadowwhisperer-dynamic` y `shadowwhisperer-free`. Siguen sus condiciones (a) (solo «Precaución», nunca en el
filtro) y (b) (solo subdominios del dominio listado, nunca el dominio exacto). Dictamen
`dictamenes/2026-12-20-textos-del-comprobador.md`, §4.3 y §4.4.

### 10.6 Medición de admisión con Tranco, fuera de línea

Una medición de admisión (§1.5) puede usar la lista Tranco como segunda referencia, para los nombres que no son
webs, solo con estas seis condiciones (nota jurídica del 2026-12-20 y revisión del abogado del 2026-12-20):

a) **Solo en local**, en la máquina de quien mide; nunca en GitHub Actions, en el repositorio, en un artefacto ni en
   una publicación.
b) **No se publica ni se sube** la lista Tranco ni ningún extracto o subconjunto. Lo que se escriba en el
   repositorio da solo **totales y la conclusión**, nunca los nombres que coinciden con Tranco.
c) **Copia temporal:** se guarda el identificador permanente de la lista usada (para reproducir la medición) y se
   borra el fichero al terminar.
d) **Solo como referencia adicional para decidir**, nunca como regla del producto ni del canal: una entrada no sale
   ni entra en las listas publicadas por estar o no en Tranco. La compilación usa solo CrUX (§10.2).
e) **Uso no comercial.** Si EgtKorin empieza a tener ingresos, se revisa esta condición antes de la siguiente
   medición.
f) Antes de cada medición se comprueba que `tranco-list.eu` no ha publicado una reserva de derechos para la minería
   (condiciones, *robots.txt* o metadatos); si la hay, no se usa.

**Base jurídica:** excepción de minería de textos y datos (art. 4 Directiva (UE) 2019/790; art. 67 RDL 24/2021), que
cubre también el derecho *sui generis*.

### 10.7 Dictámenes no publicados

Análisis interno que nombra a terceros; sus conclusiones y condiciones están en este documento.

| Fecha | Título | SHA-256 |
|---|---|---|
| 2026-12-20 | Dictamen: nueva redacción de C0.2 y veredicto sobre ScamSniffer, NetAPI y AdGuard | `386a2cef72dbbc8d910d750b6ec1092699cf3f7ad98578b77a3b8079fabacd74` |
| 2026-12-20 | Dictamen, segunda ronda de C0.2: lista de popularidad, reglas 1 a 7 de §64.6, canal de falsos positivos y apps de monitorización | `24749d0f6aa85da92e109bc758f41263e7b1a838f3826a29178f4728cd5094fc` |
| 2026-12-20 | Nota jurídica: residuo del PR #4 y uso de Tranco en una medición propia fuera de línea | `260b2775020e9d04d8c58a817229bab88ea75f9f3c498c9c261befca852620c0` |
| 2026-12-06 | Reverificación: Phishing.Database como fuente de EgtKorin · retirado del árbol el 2026-12-20 (§76; publicado antes de la regla) | `4ad489bb0d4112782256f3d8ebfdce17796d9d06cb42062fbb05d7170365186c` |
| 2026-12-20 | Revisión del "Dictamen sobre las fuentes de datos de EgtKorin" | `e471e0baed189de53251e7437971def6d366f844b2364dce7847376ec1c6cade` |
| 2026-12-06 | Fuentes de datos con licencia MIT y Apache-2.0 · retirado del árbol el 2026-12-22 (§76) | `f96d85f8dde117ab2a0a4f3a29aab19e471bc73743714741332ade36e1943b48` |
| 2026-12-10 | Revisión de fuentes por licencia · retirado del árbol el 2026-12-22 (§76) | `1c64f6d944e2bad06dfea51d938c801a5447a68af2719a3c7bc652fe612923c9` |
| 2026-12-11 | Ampliación de fuentes de datos · retirado del árbol el 2026-12-22 (§76) | `6c3c270122dc126e43164530202c181bdf455f61a9dcc0e76e7bc291e3e86d32` |
| 2026-12-20 | Tercera ronda de C0.2: canal automático de avisos · retirado del árbol el 2026-12-22 (§76) | `5f4b9a6e15d26468ca417b798d76898997fd38846be646cda2ef8d758515a710` |
| 2026-12-11 | Búsqueda de anterioridades del nombre del proyecto · retirado del árbol el 2026-12-22 (§76) | `6869a92e8c25c6606c6bea857109e0fb8bea2a3392d12ec93bb0b4afd4cf686e` |

### 10.8 Licencias de salida, frases de modificación y pantalla «Licencias»


Licencia de cada lista compilada, según sus fuentes (dictamen del 2026-12-11, no publicado, §10.7):
solo datos permisivos → la selección y compilación del proyecto se publican bajo Apache-2.0, sin perjuicio de los
avisos de cada fuente (MIT y BSD: aviso; CC BY 4.0, §3(a)(4): licencia del adaptador compatible), que van en NOTICE.
CC-BY-SA-4.0 y nada GPL → CC-BY-SA-4.0 con la fuente adjunta; algún dato GPL-3.0 o GPL-3.0-or-later → GPL-3.0-only
con la fuente adjunta; PSL → fichero separado bajo MPL-2.0, nunca fusionado. Los datos propios de `data/` siguen
siendo Apache-2.0 y no reciben ninguna entrada de una fuente copyleft. La «fuente adjunta» de cada lista copyleft es,
en el mismo *release*: (1) la lista final en texto, una entrada por línea, que es su forma preferida para
modificarla; (2) las entradas descargadas de sus fuentes copyleft (o su URL y SHA-256 fijados); (3) `BUILD.json` con
la versión de `korin` y el *commit* de los *scripts* y de los datos propios usados. La lista de popularidad no forma
parte de la fuente: solo quita entradas, y la lista final ya refleja su efecto (GPLv3 §6(d); CC BY-SA 4.0 §3(b);
MPL-2.0 §3.2).


**Frases de modificación** (las escribe `publish_lists.py` en las notas del *release* y en el campo `modification` de
`BUILD.json`, dentro de la fuente adjunta; Plan 5c, tarea 13; `AAAA-MM-DD` es la fecha de la publicación):

- **CC-BY-SA-4.0:** «Lists are modified versions of the listed sources (normalised, deduplicated, filtered and
  merged) by EgtKorin, published on AAAA-MM-DD; see NOTICE. Lists that include CC BY-SA 4.0 data are licensed under
  CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/); their source (the list as text, the downloaded
  files of its copyleft sources, and BUILD.json, which gives the commit of https://github.com/Egt17baa/EgtKorin that
  holds the build scripts and the project's own data) is attached to this release.» (§3(a)(1)(B) y §3(b) CC BY-SA
  4.0: indicar la modificación y aplicar la misma licencia; no se añaden medidas tecnológicas, §2(a)(5)(C). La
  licencia no exige fuente; se adjunta igualmente.)
- **GPL-3.0-only:** «Lists are modified versions of the listed sources (normalised, deduplicated, filtered and
  merged) by EgtKorin, published on AAAA-MM-DD; see NOTICE. Lists that include GPL data are licensed under the GNU
  General Public License, version 3 only (https://www.gnu.org/licenses/gpl-3.0.html); their Corresponding Source
  (the list as text, the downloaded files of its copyleft sources, and BUILD.json, which gives the commit of
  https://github.com/Egt17baa/EgtKorin that holds the build scripts and the project's own data) is attached to this
  release.» (GPLv3 §5(a): aviso de modificación con fecha; §1: la lista en texto es la forma preferida para
  modificarla; §6(d): la fuente en el mismo lugar, y los *scripts* en el repositorio público con instrucciones claras
  de dónde están, que son esta frase y el *commit* de `BUILD.json`.)
- **MPL-2.0:** «This file is the Public Suffix List (https://publicsuffix.org/), Mozilla Foundation and
  contributors, licensed under the Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/). Modified by EgtKorin
  on AAAA-MM-DD: the comment lines of the list body (section notes and contributors' names and e-mail addresses)
  were removed and the list was converted to the EgtKorin format; the licence notice at the top of the original file
  is kept unchanged in this file. Its Source Code Form is attached to this release.» (MPL-2.0 §3.2(a): informar de
  cómo obtener la forma fuente; §3.4: no se quitan ni se alteran los avisos de licencia. Se quitan solo los
  comentarios del cuerpo de la lista, condición 4 de la ficha `publicsuffix-list`; la cabecera de licencia MPL-2.0 se
  conserva.)
- Si una lista solo tiene datos permisivos, sigue la frase de hoy (`CC_BY_SENTENCE` cuando hay una fuente
  CC-BY-4.0).

**Pantalla «Licencias».** Ninguna frase se escribe a mano para cada lista: una frase fija que nombra fuentes deja de
ser verdad en cuanto una fuente entra o sale. La tarjeta «Licencias de las listas incluidas» (`LicensesScreen.kt`)
muestra:

1. **Una línea por cada lista incluida en la app**, calculada a partir de `list-licences.json`:
   - lista no copyleft: «Lista de <tipo>: <licencia>» (`licenses_list`);
   - lista copyleft: «Lista de <tipo>: <licencia> (su fuente se adjunta a la publicación de esta versión de
     EgtKorin)» (`licenses_list_with_source`). En una compilación que no es una versión publicada `X.Y.Z` (una APK de
     prueba o local): «Lista de <tipo>: <licencia> (su fuente se adjuntó a la publicación de las listas de EgtKorin)»
     (`licenses_list_with_lists_source`). En pasado: esa publicación solo conserva las listas recientes y sus fuentes.

   La licencia es el identificador SPDX que sale de la tabla del primer párrafo. La compilación (`fetch_snapshot`) la
   recalcula a partir del manifiesto firmado y falla si no coincide. La app solo acepta Apache-2.0, GPL-3.0-only,
   CC-BY-SA-4.0 y MPL-2.0; la última, solo para `psl`. Además, la app exige que una lista lleve fuente si y solo si es
   copyleft.

   Los tipos son: anuncios, rastreadores, phishing, webs de malware, hashes de malware conocido, acortadores de
   enlaces, alojamientos y DNS dinámico, y sufijos públicos (`licenses_kind_*`). Un tipo desconocido se muestra con su
   código.
2. **Debajo, una sola vez, la nota `licenses_lists_note`:** «La licencia indicada es la de cada lista compilada. Los
   datos de cada fuente mantienen sus propias condiciones y avisos, que están en NOTICE.»
3. **El enlace a la publicación de esta versión:** «Publicación de esta versión: <URL>» (`licenses_lists_release`).
   En cualquier otra compilación, «Publicación de las listas: <URL>. Solo conserva las listas recientes y sus fuentes.»
   (`licenses_lists_current`), con la dirección de `lists-current`. Sale cuando hay alguna lista copyleft o la licencia
   no se pudo verificar.
4. **Si falta `list-licences.json` o no pasa la comprobación:** «No se puede verificar la licencia de las listas
   incluidas. Consulta la publicación de esta versión de EgtKorin.» (`licenses_lists_unverified`); fuera de una versión
   publicada, «[…] Consulta la publicación de las listas de EgtKorin.» (`licenses_lists_unverified_elsewhere`). Nunca se
   muestra una licencia supuesta.

**Dónde está ahora lo que decían los textos anteriores por lista:**

| Lo que decía el texto anterior | Dónde está ahora |
|---|---|
| Nombre, autor, licencia y URL de cada fuente | En `NOTICE`, que la pantalla muestra entero en la misma pantalla (`licenses_intro`) y que va adjunto al *release* de listas como `NOTICE.txt`. `test_notice_attributions` exige una línea en `NOTICE` por cada fuente de `data/sources.json`. |
| «Es una versión modificada de sus fuentes» | En la línea de cada fuente de `NOTICE` que lo exige («modified by EgtKorin» y qué se cambió) y en la frase de modificación de su licencia en el *release*. |
| Licencia de la lista | La línea calculada del punto 1. |
| «la fuente está en la publicación de las listas» | `licenses_list_with_source` y el enlace `licenses_lists_release`. En el propio *release*, la frase de modificación y la línea «source attached as source-<tipo>-<16 hex>.tar.gz» de sus notas. |
| Condiciones de NASK-PIB y que no hay colaboración | La línea de CERT Polska en `NOTICE` y la ficha `cert-polska`. |
| Public Suffix List bajo MPL-2.0, en fichero aparte | `licenses_mpl_title`, la línea de la PSL en `NOTICE` y la frase MPL-2.0. |
| Fuentes de la lista de hashes si entra Zscaler | La ficha `zscaler-iocs`: la frase de coincidencia de la app cambia en la misma tarea en que entre. |

La revisión de la Tarea 19 confirma que cada fuente de cada lista incluida en la app tiene su línea en `NOTICE`.

**Puertas.** Sin ellas no se publica.

- **C1.** El *commit* que da `BUILD.json` es el que se usó para compilar. Tiene que poder obtenerse en
  https://github.com/Egt17baa/EgtKorin mientras siga publicado cualquier *release*, de listas o de la app, que lleve
  esa lista. La historia ya subida nunca se reescribe ni se borra. Si ese *commit* dejara de poder obtenerse, los
  *scripts* tendrían que ir dentro de la fuente adjunta (GPLv3 §6(d)).
- **C2.** Ninguna versión de la app incluye una lista copyleft hasta que `release.yml` adjunte la fuente de esa lista
  al *release* de la app (Plan 5c, tarea 25, paso 4; Plan 6). Sin eso, `licenses_list_with_source` diría algo falso y
  faltaría la fuente que exigen GPLv3 §6(d) y MPL-2.0 §3.2(a). El *release* de listas ya adjunta la suya.

### 10.9 Control de falsos positivos (Plan 5c, tarea FP-6)

Método completo del control que anuncia el §10.1, sus valores por fuente y sus límites. Todas las cifras son
**totales**; ninguna valora un dominio concreto y los nombres medidos no se publican.

**Dónde corre.** Entero en la compilación del canal de listas (`korin lists build` y `scripts/`). La app y su motor no
cambian: el filtro de webs y el comprobador de enlaces leen las mismas listas ya limpias, y la instantánea de listas
del APK sale de la misma compilación. Se aplica a **toda** fuente de peligro (tipos `phishing` y `malware`), antigua
o nueva. Una entrada quitada **no da nada**: ni alarma ni «Precaución»; solo queda en el informe de la compilación.
Toda comprobación es de **fallo cerrado**: si algo falla, no se publica nada y los móviles conservan las listas
anteriores. Lo que la CI imprime o resume son totales y códigos de regla; el informe por nombre solo existe en una
ejecución local y nunca se sube.

**Reglas, en este orden.** Cada entrada sale por la primera regla que la alcanza. Coste medido en la medición FP-0
del 2026-12-20 sobre las siete fuentes de peligro activas aquel día (173 120 entradas; referencia de popularidad,
Tranco fuera de línea, §10.6) y, para la regla 5, con CrUX (§10.2):

| Regla | Qué quita | Coste en cobertura (totales) |
|---|---|---|
| 1 | Sufijos públicos (PSL), dominios de las plataformas de `hosting` y de `data/plataformas-multiusuario.txt` (fichero solo de compilación, nunca de la app), y reglas de sufijo sobre ellos | 14 de 173 120 (0,01 %); 0 en `cert-polska` |
| 1b | Entradas que son una dirección IP (las direcciones se reasignan); se quitan y se cuentan | no medida aparte en FP-0; 0 en el ensayo de hoy |
| 2 | *Hosts* exactos de contenido de usuarios (`data/alojamientos-exactos.txt`) | 0 en las fuentes activas |
| 3 | Nombres de «nunca bloquear» y dominios oficiales de marcas (`data/marcas.json`), con sus subdominios | 0 en las fuentes activas (la parte de marcas no se midió en FP-0); 0 en el ensayo de hoy |
| 4 | Sufijos restringidos de instituciones (`data/sufijos-restringidos.txt`) | 11 de 173 120; 6 en `cert-polska` |
| 5 | Popularidad: un nombre de la cadena hasta el dominio registrable dentro del primer 1 000 000 de CrUX. Las plataformas de `data/plataformas-multiusuario.txt` se suman a la PSL, así que en el subdominio de un cliente la cadena se corta antes del ápice de la plataforma: la popularidad de la plataforma no lo quita | con Tranco, 3 034 de 173 120 (1,75 %), entre el 0,5 % y el 25 % según la fuente; en `cert-polska` con CrUX, ver abajo |
| 6 | Naturaleza de la fuente (`confidence`): una entrada de una fuente `community` solo entra si otra fuente independiente, no retenida, la lista; `heuristic` nunca entra en una lista DNS | en las fuentes `community` medidas en FP-0 dejaría entre el 0,3 % y el 6,5 % de cada una (entre el 93,5 % y el 99,7 % de sus entradas sin corroborar); 0 en una fuente `confirmed` |
| 7 | Las líneas de `data/falsos-positivos.txt` (retiradas propias, §10.4), con sus subdominios | 0 líneas hoy |

En las fuentes de anuncios, rastreo y acortadores (grupo c de C0.2) no se aplica la regla 5 (sus entradas son
populares por naturaleza: cortaría más de un tercio); se quitan los sufijos públicos y las plataformas, y los
dominios oficiales de marcas, y tienen alarma de crecimiento.

**Alarmas, por fuente.** Una alarma **retiene** la fuente en esa compilación (no entra nada de ella) hasta su
revisión:
- `fp_alarm` (fuentes de peligro): más entradas quitadas entre los 10 000 primeros de la lista de popularidad que
  `max_removed_top10k`, o una parte quitada mayor que `max_removed_share` (cuentan las entradas que quita cualquier
  regla, también las retiradas de la regla 7);
- más de 3 reglas de sufijo de una fuente sobre un sufijo público, una plataforma o un nombre popular en una misma
  compilación;
- `growth_alarm`: las fuentes de un grupo juntas pasan de `max_entries` entradas, o de `1 + max_growth` veces las
  que tenían en la publicación anterior.

Un tipo de peligro nunca se publica vacío, pero **sí puede publicarse sin una de sus fuentes**. Si lo que queda llega a su
suelo (con una retención por sospecha, también a la mitad de la última vez que salió entero), sale; cuando le falta una parte importante, o no se sabe cuánto le falta, el manifiesto firmado lo nombra en el
campo `incomplete` y la app lo tiene que dar por parcial. Por debajo de su suelo, una retención por permiso o por
caducidad deja el tipo fuera (nombrado en el campo `withheld` del manifiesto) y las demás listas se publican; una
retención por sospecha sobre los datos de hoy hace fallar la compilación, y ese día no se publica nada. Una fuente que ya
no estaba en la publicación anterior y hoy trae datos insuficientes o sospechosos sigue fuera, como una retenida por
permiso, y no detiene las demás listas. Una fuente recién añadida que no se puede usar sí lo detiene todo, porque es un
error del proyecto que hay que corregir. La lista de sufijos públicos y la de popularidad son controles de todas las
demás: con una de ellas retenida no se publica nada.

Dos excepciones (texto del proyecto, 2026-12-28). La lista de apps espía es un tipo aparte: un fallo del día en los datos
de su fuente, por el motivo que sea y aunque la fuente sea nueva, solo deja fuera esa lista, entera. Y una fuente de
cualquier otra lista, salvo esos dos controles, cuya dirección no responde lo detiene todo solo los tres primeros días desde la última publicación;
después se retiene y las demás listas se publican (`docs/formats.md`).

**Valores de la V1 por fuente de peligro** (decisión del proyecto del 2026-12-20, en `data/sources.json`):

| Fuente | `confidence` | `growth_alarm` | `fp_alarm` |
|---|---|---|---|
| `cert-polska` | `confirmed` | grupo propio; `max_entries` **262 148** (el doble de las 131 074 entradas del 2026-12-20); `max_growth` **0,5** | `max_removed_top10k` **10**; `max_removed_share` **0,006** |

Los dos valores de `fp_alarm` salen del ensayo con datos reales (tarea FP-6, paso 3) con esta fórmula:
`max_removed_top10k` = máx(10; 2 × medido + 5) y `max_removed_share` = máx(0,005; 2 × medido, redondeado al alza a
la milésima).

**Ensayo con datos reales (2026-12-20).** CrUX del mes 2026-11 (999 999 orígenes válidos, 13 de 13 canarios), PSL
y `cert-polska` del día. Fue una ejecución local, no una ejecución del flujo en GitHub Actions, con las mismas
opciones de compilación que el flujo de las listas, sin `--popularity-pending` y solo con las fuentes que intervienen
(la de peligro, la PSL y CrUX):
- `cert-polska`: **130 972** entradas; quitadas **380** (regla 4: 6; regla 5: 374), es decir, el **0,29 %**;
  **1** de ellas entre los 10 000 primeros. Publica 130 592.
- Puerta de salida sobre las listas compiladas, con el mismo fichero y el mismo corte: **0** problemas.
- Coste de la regla 5 en `cert-polska`: la estimación previa era de unas 60 a 100 entradas de 131 162, calculada con
  un fichero de plataformas multiusuario de unas 135 líneas sin revisar. El fichero de la V1 solo tiene las líneas con
  prueba, y el ensayo mide **374**. Casi todas son subdominios de clientes de plataformas de alojamiento compartido que
  ese fichero no recogía ese día: la regla 5 los quita porque la plataforma es popular.

**Ensayo repetido (2026-12-24).** Las mismas opciones, también en local, con las copias de `cert-polska` y de la PSL del
2026-12-22 y CrUX del mes 2026-11 (999 999 orígenes válidos, 13 de 13 canarios), tras añadir cuatro líneas a
`data/plataformas-multiusuario.txt`:
- `cert-polska`: **130 991** entradas; quitadas **147** (regla 4: 6; regla 5: 141), es decir, el **0,11 %**; **1** de
  ellas entre los 10 000 primeros. Publica 130 844.
- Con los mismos datos y sin esas cuatro líneas, la regla 5 quitaba 266: las cuatro devuelven 125 entradas a la lista.
- Puerta de salida, con el mismo fichero y el mismo corte: **0** problemas.
- Los valores de `fp_alarm` no cambian: siguen siendo los del ensayo del 2026-12-20.

Que el control quite una entrada no significa que la fuente se haya equivocado ni es una valoración de la fuente o de
sus datos: las reglas quitan también entradas correctas para no arriesgar un falso positivo (§10.2, coste aceptado).

**Base de C0.2.b de cada fuente de peligro** (campo `c02b_basis` de `data/sources.json`):
- `cert-polska`: vía 2 de C0.2.b (el canal aplica la resta de populares: `via: channel`), 2026-12-20. Mediciones:
  FP-0 (503 coincidencias entre los 100 000 primeros, 0 legítimas; §10.5), FP-0b (la misma lista contra CrUX) y el
  ensayo de arriba. `definition_sha256` fija la definición medida; si cambian la URL, el formato, el tipo o las
  alarmas sin una medición nueva, una prueba falla.

**Fuentes fuera de la V1.** Por decisión del proyecto sobre su propio producto, no entran en la V1
`shadowwhisperer-malware`, `shadowwhisperer-scam`, `infinitytec-scams`, `durablenapkin-scam` y `nocoin`. Esa decisión no
valora esas fuentes, a quienes las mantienen ni ninguna entrada concreta. **El tipo `malware` no tiene ninguna fuente en
la V1: la V1 no tiene lista de dominios de malware**. El análisis de archivos y de apps no cambia. Tampoco entran en la
V1 `jcoscia-evasive-ads` ni `perflyst-smarttv`, que no son fuentes de peligro; eso no valora esas fuentes ni sus datos.

**Límite declarado (residuo).** Lo que ningún control quita: una web legítima poco conocida que nombra una fuente
confirmada, o dos listas que comparten el mismo error, o una entrada vieja de una lista sin fechas (dominio caducado
y vuelto a registrar por alguien legítimo). CrUX solo ve webs: de los 90 nombres legítimos que encontró FP-0, **CrUX
no ve 46, y a 39 no los quita ninguna regla** (nombres de operadoras y de infraestructura, servidores de API,
plataformas, webs pequeñas). La regla 5 protege webs conocidas y nada más. **La protección principal es medir cada
fuente antes de admitirla y la regla 6, no la regla 5.** Para lo que se escapa queda el canal de avisos y la
retirada del §4.2 y del §10.4.

## 11. Fuentes del Plan 5c

Fichas de las fuentes aprobadas por el titular el 2026-12-10 (dictamen no publicado, §10.7; cuatro fichas pegadas de su
§3) y el 2026-12-11 (dictamen no publicado, §10.7; con su §5, su §6 y la decisión del titular), con los veredictos
del 2026-12-20 (§10). Las fichas pegadas se reproducen como las escribió el abogado, salvo lo marcado entre
corchetes: se quitan los nombres de entradas concretas que el dictamen ponía como ejemplo de entradas que quizá no
pertenecen a la lista (el criterio del proyecto es no nombrar un sitio con un juicio), el canal del reclamante pasa a ser el
del §4.2, y se añaden datos comprobados y notas del 2026-12-20. Una fuente de esta sección tiene entrada en
`data/sources.json` desde la tarea del Plan 5c que la activa; las que no entran en la V1 no la tienen. Una fuente de
peligro necesita además su medición (§1.5) y su base C0.2.b (§10.1).

**Elementos comunes a todas las fichas de esta sección.** (1) Regla de retirada general: si la fuente cambia a una
licencia no admitida, cambia sus condiciones o declara incorporar listas ajenas, sale de `data/sources.json` y la
siguiente compilación la elimina (§4.3; C0.7 del dictamen del 2026-12-11); revisión semestral, la próxima el
2027-06-10; descarga como máximo una vez al día y solo desde Actions. (2) Frase de modificación: la de la licencia de
salida de la lista compilada (§10.8). (3) `attribution_url`: el campo de la entrada que da la página que `NOTICE`
cita cuando el *host* de descarga no es GitHub (`check_notice_covers.py` no deriva otros *hosts*; dictamen del
2026-12-11, §6.1); en GitHub no hace falta. (4) Atribución en `NOTICE`: en la sección «Data sources approved for Plan
5c», que rige desde la primera publicación que incluya cada fuente. (5) Contenido mínimo de toda ficha, también de las
de otras secciones: URL de descarga exacta, URL y fecha de la licencia, texto de atribución, tipo de lista (`kind`) y
regla de retirada.

### shadowwhisperer-urlshortener

- **Fuentes primarias consultadas (2026-12-10):** repositorio
  `https://github.com/ShadowWhisperer/BlockLists` (rama `master`, último *commit*
  `9d1e4f43299b44ccbb90c077d4f0d397f7ad3b77`, 2026-12-07); `LICENSE`: texto íntegro de la
  Unlicense, sin cambios; `README.md`: «**Sources**: Lists are made from a custom script and
  manual additions» y «I will not merge other lists» (sin cambios). Cabecera de
  `Lists/UrlShortener`: `Info: URL Shorteners. Can be used to mask malicious domains`,
  `Domains: 5,986`, `Updated: 12/6/2026`.
- **Contenido:** 5 986 dominios. **No contiene** `bit.ly`, `tinyurl.com` ni `t.co` (comprobado).
  Contiene entradas que quizá no son acortadores *[redacción ajustada y ejemplos del dictamen omitidos]*. Sin datos
  personales apreciables.
- **Procedencia:** la del repositorio, ya aprobado cuatro veces. El informe del 2026-12-09
  comprobó que la copia va de ShadowWhisperer a Hagezi (el `sources.md` de Hagezi la cita como
  fuente), y no al revés.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/UrlShortener`,
  formato `domains`, sin comprimir, sin clave. *[Comprobada el 2026-12-20: HTTP 200.]*
- **Licencia:** `Unlicense`. Mantenedor fuera de la UE (las cabeceras usan hora CST): no se
  plantea el derecho *sui generis* (art. 203 TRLPI). *[URL de la licencia:
  `https://github.com/ShadowWhisperer/BlockLists/blob/master/LICENSE`, leída el 2026-12-10.]*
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
- **Nota 4 (2026-12-20), del abogado:** la condición (b) dice «siempre con Permitir» porque trata del bloqueo; los
  acortadores nunca llegan al filtro DNS (la configuración del motor nunca contiene los tipos de «Precaución»: prueba
  `engine_config_never_contains_caution_kinds`, Plan 5c, tarea 11), de modo que en el comprobador no hay nada que
  permitir y la condición se cumple sin botón: la señal no bloquea.
- **Lista de control:** 1 Unlicense ✔ · 2 repositorio que solo publica listas ✔ · 3 ✔ ·
  4 elaboración propia declarada ✔ · 5 GitHub ✔ · 6 5 986 dominios; algunas entradas quizá fuera de categoría ⚠
  (condición c) · 7 2026-12-06 ✔ · 8 *issues* de GitHub ✔ · 9 cortesía ✔ · 10 `kind` por definir
  en el 5c ⚠ · 11 ✔ · 12 esta ficha. *[10: `kind: "shorteners"` (Plan 5c).]*
- **Atribución.** `NOTICE`: la línea de ShadowWhisperer pasa a «Ads, Tracking, Malware, Scam,
  UrlShortener, Dynamic, Free (Unlicense, public domain)». Manifiesto:
  `name: "ShadowWhisperer BlockLists (UrlShortener)"`, `license: "Unlicense"`.
  *[2026-12-20: «Malware» ya no figura (retirada) y «Scam» sale con FP-R; las tres listas nuevas tienen su propia
  línea en la sección del Plan 5c de `NOTICE`:
  `- ShadowWhisperer BlockLists: UrlShortener, Dynamic, Free (Unlicense, public domain) - https://github.com/ShadowWhisperer/BlockLists`.]*
- **Veredicto:** **admitida con condiciones** (solo «Precaución»).

### shadowwhisperer-dynamic

- **Fuentes primarias consultadas (2026-12-10):** las de `shadowwhisperer-urlshortener`.
  Cabecera de `Lists/Dynamic`: `Info: Dynamic DNS`, `Domains: 1,463`, `Updated: 9/29/2026`;
  último *commit* que toca el fichero: 2026-11-18.
- **Contenido:** 1 463 dominios (incluye `duckdns.org`, `ddns.net`, `no-ip.com`). **342** coinciden
  con los dominios que particulares y pequeñas empresas comparten en el registro público de
  afraid.org (recuento del 2026-12-10), por ejemplo dominios con aspecto de proyecto personal. 560
  coinciden con proveedores comerciales.
  Riesgo: el dominio base puede ser de una persona física (dato personal, art. 4.1 RGPD) y su web
  ser legítima; lo que es «dinámico» son los subdominios que presta.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dynamic`,
  formato `domains`, sin clave. *[Comprobada el 2026-12-20: HTTP 200.]*
- **Licencia:** `Unlicense`. *[La de `shadowwhisperer-urlshortener`.]*
- **Condiciones:**
  - (a) Solo «Precaución» en el 5c; nunca en el filtro DNS.
  - (b) **La señal solo se aplica a subdominios** del dominio listado (p. ej. `x.duckdns.org`),
    **nunca al dominio exacto** (p. ej. `duckdns.org` o el dominio de un particular que comparte
    subdominios). Así la afirmación siempre es cierta y no se señala la web del titular.
  - (c) Texto: «el enlace usa un subdominio de un servicio de DNS dinámico, muy usado en
    estafas; eso no significa que sea una estafa».
  - (d) Condiciones (a)–(e) de ShadowWhisperer y canal de corrección.
- **Nota (2026-12-20):** el texto de (c) queda sustituido por el texto neutro del tipo `hosting` (§10.5), sin
  mención de estafas; grupo c de C0.2. La señal describe el servicio y nunca se aplica al dominio listado.
  `kind: "hosting"`.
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
  sentido estricto *[ejemplo del dictamen omitido]*.
- **Descarga:** `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Free`,
  formato `domains`, sin clave. *[Comprobada el 2026-12-20: HTTP 200.]*
- **Licencia:** `Unlicense`. *[La de `shadowwhisperer-urlshortener`.]*
- **Condiciones:**
  - (a) Solo «Precaución»; nunca en el filtro DNS (como bloqueo rompería muchas webs).
  - (b) Solo subdominios del dominio listado (p. ej. `x.blogspot.com`), nunca el dominio exacto.
  - (c) Texto: «la web está en un servicio de alojamiento gratuito, donde cualquiera puede crear
    páginas».
  - (d) Se completa con la lista propia de alojamientos del §1.4 del informe (github.io,
    netlify.app, vercel.app…), con la página del proveedor y la fecha de consulta.
  - (e) Condiciones (a)–(e) de ShadowWhisperer.
- **Nota (2026-12-20):** `kind: "hosting"`; grupo de C0.2 como en `shadowwhisperer-dynamic`.
- **Lista de control:** como `shadowwhisperer-urlshortener`; 6 contenido: algunas entradas fuera
  de categoría ⚠ (condiciones b y c).
- **Atribución.** La misma línea de `NOTICE`. Manifiesto:
  `name: "ShadowWhisperer BlockLists (Free)"`, `license: "Unlicense"`.
- **Veredicto:** **admitida con condiciones** (solo «Precaución», solo subdominios).

### peterdavehello-shorteners

- **Fuentes primarias (2026-12-11; comprobadas de nuevo el 2026-12-20):** repositorio
  `https://github.com/PeterDaveHello/url-shorteners` (rama `master`): `LICENSE` y `README.md` declaran CC BY-SA 4.0
  International («This project is licensed under a Creative Commons Attribution-ShareAlike 4.0 International
  License(CC-BY-SA-4.0)»). Lista propia del autor, con un fichero `inactive` para retirar acortadores muertos. El
  README dice «use these lists at your own risk».
- **Descarga:** `https://raw.githubusercontent.com/PeterDaveHello/url-shorteners/master/list`, formato `domains`
  (líneas de comentario con `#`), sin comprimir, sin clave. `kind: "shorteners"`.
- **Licencia:** `CC-BY-SA-4.0`; texto oficial en `LICENSES/CC-BY-SA-4.0.txt`.
- **Condiciones** (dictamen del 2026-12-11, §3.5): (a) solo «Precaución» (acortador), nunca bloqueo ni «Riesgo»;
  (b) compartir igual: la lista compilada que la incluya se publica como CC-BY-SA-4.0 o, si se combina con datos GPL,
  como GPL-3.0-only (compatibilidad unidireccional BY-SA 4.0 → GPLv3), con la fuente adjunta; (c) sin medidas
  tecnológicas que restrinjan el uso (BY-SA 4.0 §2(a)(5)(C)); (d) grupo c de C0.2 (§10.1).
- **Texto neutro:** «es un acortador de enlaces».
- **Retirada:** la general; además, si el README deja de declarar CC BY-SA 4.0, se suspende.
- **Atribución.** Manifiesto: `name: "PeterDaveHello url-shorteners"`, `license: "CC-BY-SA-4.0"`. `NOTICE`:
  `- URL Shorteners, by Peter Dave Hello (CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/; modified by EgtKorin) - https://github.com/PeterDaveHello/url-shorteners`
  (atribución del dictamen: «URL Shorteners, Peter Dave Hello, https://github.com/PeterDaveHello/url-shorteners,
  CC BY-SA 4.0, modificada»).
- **Veredicto:** **admitida con condiciones** (solo «Precaución»).

### publicsuffix-list

- **Fuentes primarias (2026-12-11):** `https://publicsuffix.org/list/public_suffix_list.dat`: cabecera MPL-2.0
  **sin** el aviso «Incompatible With Secondary Licenses» (compatible con GPLv3 por la MPL §3.3); el fichero pide
  «Please pull this list from, and only from https://publicsuffix.org/list/public_suffix_list.dat»; licencia del
  repositorio en `https://github.com/publicsuffix/list/blob/main/LICENSE`. Los comentarios contienen nombres y correos
  de personas.
- **Descarga:** `https://publicsuffix.org/list/public_suffix_list.dat`, formato `psl`, sin clave, solo desde
  publicsuffix.org (condición del propio proyecto PSL); recomendado semanal. `kind: "psl"`.
  `attribution_url: "https://publicsuffix.org/"`.
- **Licencia:** `MPL-2.0`; texto oficial en `LICENSES/MPL-2.0.txt`.
- **Condiciones** (dictamen del 2026-12-11, §3.4 y §4.3–§4.4): (1) descarga solo desde publicsuffix.org; (2) fichero
  separado (MPL §3.2), nunca fusionado con otra lista; (3) si se transforma (formato binario o recortado), el
  fichero transformado es «Modification» (MPL §1.10) y se publica también su forma fuente bajo MPL-2.0, con el mismo
  adjunto de `publish_lists.py`; (4) no se meten en la app ni se muestran los comentarios (nombres y correos): se
  quitan al transformar los comentarios del cuerpo de la lista, y se conserva sin cambios la cabecera de licencia
  MPL-2.0 (MPL §3.4); (5) prohibido obtener la PSL a través de un *crate* que la incruste sin un dictamen nominativo:
  las comprobaciones de licencias de las dependencias no ven datos MPL dentro de un *crate* con otra licencia.
- **Uso:** no es lista de bloqueo: da el dominio registrable para el motor y para el control de falsos positivos.
  C0.2: no aplica.
- **Retirada:** la general; además, si la cabecera pasa a declarar «Incompatible With Secondary Licenses», se
  suspende hasta un dictamen.
- **Atribución.** Manifiesto: `name: "Public Suffix List (Mozilla Foundation)"`, `license: "MPL-2.0"`. `NOTICE`,
  literal del dictamen: «Public Suffix List, Mozilla Foundation and contributors, MPL-2.0, https://publicsuffix.org/»,
  con el texto de la MPL en `LICENSES/MPL-2.0.txt`.
- **Veredicto:** **admitida con condiciones**.

### crux-top-1m

- **Qué es y por qué:** la lista de popularidad de la regla 5 del control de falsos positivos (§10.2: elección,
  condiciones 1 a 9 y coste aceptado; aquí no se copian). Aprobada por el titular el 2026-12-20 (respuesta «Sí» a
  la pregunta Q1). No es una lista de bloqueo ni entra en ninguna: solo quita de las listas de peligro los nombres
  populares.
- **Fuentes primarias (2026-12-20):** la página de metodología de Google,
  `https://developer.chrome.com/docs/crux/methodology`, sección «License»: «CrUX datasets by Google are licensed
  under a Creative Commons Attribution 4.0 International License» (enmienda 70, M-7; si otra página describe otra
  licencia, manda esta, §10.2). El volcado mensual `https://github.com/zakird/crux-top-lists`, carpeta
  `data/global/`: un `AAAAMM.csv.gz` por mes y `current.csv.gz`, sin fecha; cabecera `origin,rank` y una fila por
  origen con su tramo (1 000, 5 000, 10 000, 50 000, 100 000, 500 000, 1 000 000). El volcado no lleva fichero de
  licencia propio (§10.2).
- **Entrada de `data/sources.json`:** `kind: "popularity"`, un tipo propio que nunca se compila, nunca se publica y
  nunca va al manifiesto (no `kind: "exclude"`, que resta una fuente de otra; así lo pide la tarea FP-2 del Plan 5c,
  paso 6, y así lo dice la última frase del §10.2); `format: "crux-csv"`; `url`: la carpeta
  `https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/`; `archive: null` (el `.gz` lo
  descomprime la descarga); `max_bytes`: 128 MiB, comprimido y descomprimido; `attribution_url`: la página de
  metodología.
- **Descarga (condición 1):** `scripts/fetch_sources.py`, en Actions y sin clave (el *token* de la ejecución solo
  para listar la carpeta en la API de GitHub): lista `data/global/`, toma el `AAAAMM.csv.gz` más reciente (el mes
  sale del nombre, nunca de la fecha de descarga; decisión (i) del Plan 5c), lo descomprime y lo deja en la carpeta
  temporal de descargas de la ejecución. `korin lists build --popularity` anota su SHA-256 y su mes en el informe y
  falla cerrada en los casos de las condiciones 4 y 5 y con un mes posterior al mes en curso (`docs/formats.md`,
  «Popularidad»).
- **Nunca en el repositorio, en un artefacto ni en una publicación (condición 2):** el fichero vive solo en la
  carpeta temporal de la ejecución, fuera de las carpetas que se suben; tampoco va a la caché de Actions. Lo que la
  ejecución imprime son totales (filas, mes, SHA-256), nunca una fila. Salvo los vectores de prueba de la precisión
  de la condición 2 (§10.2).
- **Canarios (condición 5):** `scripts/testdata/popularidad-canarios.txt`, elegidos entre los nombres que la
  medición FP-0b encontró en CrUX de 2026-11 (de «nunca bloquear» y de la muestra de marcas; nunca servidores de
  API), con su porqué en la cabecera.
- **Vigilancia de la licencia (condición 7):** huella de la sección «License» de la página de metodología en
  `docs/legal/huellas-de-licencias.json` (tarea 18), aprobada por el abogado el 2026-12-20 como las demás. Si la
  línea cambia, la página desaparece o no puede comprobarse en 14 días, la retención de esta fuente **hace fallar la
  compilación** (`popularity_unusable held`): la regla 5 nunca se desactiva y no se publica nada; los móviles
  conservan las listas anteriores.
- **Licencia:** `CC-BY-4.0`, la declarada por Google (arriba); también licencia el derecho *sui generis* (§10.2).
- **Atribución (condición 6):** en `NOTICE` (sección «Data sources approved for Plan 5c») y en el informe de cada
  compilación (`popularity-attribution`), con el texto literal del §10.2, condición 6; `NOTICE` cita además la
  declaración de Google.
- **Retirada:** la general de esta sección; si la licencia de Google deja de ser CC BY 4.0, la compilación falla
  (arriba) hasta un dictamen.
- **Veredicto:** **admitida con condiciones** (2026-12-20), solo como lista de popularidad de la regla 5.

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
- **Contenido (2026-12-10):** 2 954 reglas, todas en el rango BSD; 658 dan un nombre exacto. Las
  condiciones de abajo fijan el subconjunto que el proyecto estudió.
- **Análisis.** La licencia BSD cubre las reglas, que son los propios datos.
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
  - (e) No se usa ninguna extracción hecha por terceros: solo el fichero de ET.
  - (f) Aviso BSD completo en `NOTICE` y «Licencias». «Emerging Threats» y «Proofpoint» solo en
    la atribución; nunca para promocionar EgtKorin (cláusula 3).
  - (g) Mensaje neutro: «bloqueado porque figura en Emerging Threats Open (phishing)».
  - (h) Descarga como máximo una vez al día, sin reintentos agresivos.
  - (i) Antes de activarla, el abogado revisa la primera salida del extractor (lista de dominios
    con su sid) y se mide el solape con las demás fuentes.
- **Correcciones:** foro de ET (`https://community.emergingthreats.net/`, categoría de falsos
  positivos). Para el reclamante, el canal del proyecto *[el del §4.2; antes `never-block`]* y remisión a ET.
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
- **Notas (2026-12-20):**
  - **Descarga elegida:** `https://rules.emergingthreats.net/open/suricata-5.0/rules/emerging-phishing.rules`
    (fichero suelto, sin comprimir, sin clave; HTTP 200 el 2026-12-20), formato nuevo `suricata-et` con extractor
    propio que aplica (a)–(d). `kind: "phishing"`. `attribution_url: "https://rules.emergingthreats.net/open/suricata-5.0/"`.
    URL de la licencia: `https://rules.emergingthreats.net/open/suricata-5.0/LICENSE` (leída el 2026-12-10).
  - **C0.2:** grupo b. Antes de activarla, medición de admisión (§1.5) con CrUX y, para los nombres que no son webs,
    con la referencia fuera de línea del §10.6, además de la revisión de la condición (i). Sin esa medición no entra.
  - **Retirada:** la general; además, la regla que pasa de 18 meses sin actualizar sale en la siguiente compilación
    (condición (c)), y si ET cambia la licencia del rango 2000000–2799999, la fuente se suspende.
  - **Errata de la licencia:** el texto se copia tal cual, con su errata; la comprobación de `NOTICE`
    (`check_notice_covers.py`) busca hoy la frase BSD-3 sin errata, y la tarea que active la fuente la adapta sin
    alterar el texto de ET.
- **Veredicto:** **2026-12-20: no entra en la V1.**

### ublock-badware

- **Fuentes primarias (2026-12-11; licencia comprobada de nuevo el 2026-12-20):**
  `https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE` (texto íntegro de la GPLv3, sin declaración de
  versión); `filters/badware.txt`: cada entrada cita su informe o *issue*; no hay `!#include` de listas ajenas, solo
  bloques `!#if` de entorno. Son entradas propias de los colaboradores de uAssets, no un agregador.
- **Descarga:** `https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt`, formato
  `adblock`, sin comprimir, sin clave. `kind: "malware"` (la lectura del texto por tipo la hace el abogado en el Plan
  5c, tarea 19, que saca la fuente de su tipo si no cumple; el dictamen del 2026-12-11 recomendaba «Riesgo»).
- **Licencia:** `GPL-3.0-only`: por GPLv3 §14, a falta de declaración de versión se puede elegir cualquier versión
  publicada, y se elige la 3. Salida GPL-3.0-only con la fuente adjunta.
- **Subconjunto (decisión del proyecto del 2026-12-20, sobre el dictamen del 2026-12-11, §3.11, y la C0.2.b):**
  - solo reglas puras `||dominio^` **sin** `$doc` ni ningún otro modificador (57 el 2026-12-11); las reglas con
    `$doc` (2 196 reglas de host el 2026-12-20) se descartan y se cuentan;
  - se excluyen todas las reglas con ruta: convertidas en un bloqueo DNS bloquearían todo el *host*;
  - se descarta, no se convierte, cualquier otro modificador;
  - **revisión una a una** de cada regla admitida antes de activarla (vía de menos de 2 000 entradas de C0.2.b),
    repetida en cada revisión semestral; una regla revisada queda marcada por la huella de la regla y de la entrada
    que se deriva de ella, y si cambia, vuelve a esperar revisión; solo entran las reglas revisadas, y una revisión
    una a una cuenta como confirmación;
  - solo entran las reglas que la revisión confirma como estafa, anuncio malicioso o *phishing*; las demás no se
    marcan y no entran;
  - **retención:** por encima de 2 000 reglas puras, la fuente se retiene hasta una revisión.
- **Revisión (la hace el Plan 5c, tarea 16):** aquí se anotan solo el **número** de reglas admitidas, la **fecha** y
  el **método**. El anexo de la revisión (cada dominio con su motivo) no se publica: es una afirmación del proyecto
  sobre sitios con nombre. *Pendiente de la tarea 16.*
- **Texto neutro:** el del tipo en que quede tras la tarea 19, atribuido a la lista («figura en una lista de…»).
- **Retirada:** la general; además, si `badware.txt` empieza a incluir listas ajenas (`!#include`), se suspende.
- **Atribución.** Manifiesto: `name: "uBlock Origin uAssets (Badware risks)"`, `license: "GPL-3.0-only"`. `NOTICE`:
  `- uBlock Origin uAssets, filters/badware.txt, by the uBlock Origin contributors (GPL-3.0; modified by EgtKorin: reviewed host rules only) - https://github.com/uBlockOrigin/uAssets`
  (atribución del dictamen: «uBlock Origin uAssets, colaboradores de uBlock Origin,
  https://github.com/uBlockOrigin/uAssets, GPL-3.0, modificada»).
- *[Historia]* **Veredicto:** **admitida con condiciones** (solo reglas revisadas una a una).

**Veredicto (2026-12-20): fuera de la V1.** Decisión del titular; no valora la fuente. Volver exigiría un dictamen.

### echap-stalkerware-websites

- **Fuente:** `https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml`, la misma fuente y
  licencia que `echap-stalkerware-hashes` (§9: CC-BY-4.0, revisión semestral, retirada del crédito a petición).
  Formato nuevo `echap-websites`. Esta ficha cubre **solo** el campo `websites`; los campos `packages` y
  `certificates`, y su entrada de `data/sources.json`, son del Plan (ii).
- **Veredicto (2026-12-20): no activable en la V1; sin entrada.** Volver exigiría un dictamen nuevo que la concilie con
  el §10.3, y el control de falsos positivos o una revisión una a una del campo `websites` exacto; nunca como `malware`
  para las webs de apps de monitorización que se anuncian abiertamente.
- **Atribución:** la de Echap en `NOTICE` (§9), si algún día entra.

### zscaler-iocs

- **Fuentes primarias (2026-12-11; licencia comprobada de nuevo el 2026-12-20):**
  `https://github.com/threatlabz/iocs/blob/main/LICENSE`: MIT, «Copyright (c) 2022 Zscaler ThreatLabz». Repositorio de
  IOC de campañas, en ficheros de texto sin formato uniforme (109 ficheros `.txt` en la rama `main`, último *commit*
  `8c01e81`, 2026-10-29).
- **Descarga:** `https://github.com/threatlabz/iocs/archive/refs/heads/main.zip`, `archive: "zip"`,
  `members: "*/*.txt"`, formato nuevo `hashes-text` (extracción por expresión regular de SHA-256, con prueba).
  `kind: "hashes"`.
- **Licencia:** `MIT`; aviso íntegro en `NOTICE` si entra.
- **Condiciones** (dictamen del 2026-12-11, §3.15): (a) solo SHA-256 de los ficheros de IOC de campañas; (b) se
  excluyen las URL de GitHub, de Google Play y de alojamientos legítimos y cualquier dominio de servicio compartido;
  (c) los nombres de paquete sacados de enlaces de Play solo entrarían tras una revisión manual (¿sigue publicada?,
  ¿es del atacante o una app legítima suplantada?): no se extraen en el Plan 5c; (d) las exclusiones de
  `data/hashes-allow.txt` en la revisión semestral; (e) C0.2: no aplica (no contiene dominios).
- **Texto neutro:** el de la lista de *hashes* («coincide con la lista de malware conocido»); al entrar, la frase de
  fuentes pasa a nombrar también a Zscaler ThreatLabz y su prueba cambia en la misma tarea.
- **Retirada:** la general.
- **Atribución.** Manifiesto: `name: "Zscaler ThreatLabz IOCs"`, `license: "MIT"`. `NOTICE`:
  `- Zscaler ThreatLabz IOCs, SHA-256 hashes from the .txt files (MIT) - Copyright (c) 2022 Zscaler ThreatLabz - https://github.com/threatlabz/iocs`,
  con el texto MIT.
- **Veredicto:** **admitida con condiciones** (solo SHA-256). **2026-12-20: no entra en la V1.**

### easylist

- **Fuentes primarias (2026-12-11):** `https://easylist.to/pages/licence.html`: «dual licensed under the GNU General
  Public License version 3 of the License, or (at your option) any later version, and Creative Commons
  Attribution-ShareAlike 3.0 Unported, or (at your option) any later version. You may use and/or modify the files as
  permitted by either licence». La licencia es disyuntiva: se toma **solo la rama GPL-3.0-or-later**, y por «or any
  later version» se elige la versión 3; la rama CC-BY-SA-3.0 no se usa, así que su exclusión no se activa.
- **Exclusión nominativa levantada:** por el titular el 2026-12-11 (decisión al pie del dictamen de ampliación; §1.1
  y diseño v1).
- **Descarga:** `https://easylist.to/easylist/easylist.txt`, formato `adblock`, sin clave, solo desde easylist.to,
  respetando `! Expires` y la protección de Cloudflare (una descarga diaria como máximo, agente de usuario genérico);
  sin espejos de terceros. `kind: "ads"`. `attribution_url: "https://easylist.to/"`.
- **Licencia:** `GPL-3.0-or-later` (rama elegida); salida GPL-3.0-only con la fuente adjunta.
- **Condiciones** (dictamen del 2026-12-11, §3.3 y §3.8): solo reglas puras `||dominio^`, sin modificadores, rutas,
  excepciones `@@` ni reglas cosméticas (unas 49 000 el 2026-12-11); se descarta, no se convierte, cualquier regla con
  modificador; C0.2 grupo c (§10.1); «EasyList» solo en la atribución, nunca en la promoción.
- **Texto neutro:** «coincide con una lista de servidores de anuncios (EasyList)».
- **Retirada:** la general; además, si la página de licencia deja de ofrecer la rama GPL, se suspende.
- **Atribución.** Manifiesto: `name: "EasyList"`, `license: "GPL-3.0-or-later"`. `NOTICE`:
  `- EasyList and EasyPrivacy, by The EasyList authors (https://easylist.to/), used under the GPL-3.0-or-later branch of their dual licence (domain rules only; modified by EgtKorin) - https://easylist.to/`
  (texto de la propia página: «The EasyList authors (https://easylist.to/)»).
- **Veredicto:** **admitida con condiciones** (2026-12-11).

### easyprivacy

- **Fuentes primarias, licencia, exclusión levantada, condiciones, retirada y atribución:** las de `easylist`.
- **Descarga:** `https://easylist.to/easylist/easyprivacy.txt`, formato `adblock`, sin clave. `kind: "trackers"`.
  `attribution_url: "https://easylist.to/"`. Reglas puras `||dominio^`: unas 43 600 el 2026-12-11.
- **Texto neutro:** «coincide con una lista de servidores de rastreo (EasyPrivacy)».
- **Manifiesto:** `name: "EasyPrivacy"`, `license: "GPL-3.0-or-later"`.
- **Veredicto:** **admitida con condiciones** (2026-12-11).

### adguard-filters

Condiciones comunes de las cinco fichas `adguard-*` admitidas (`adguard-base-adservers`, `adguard-mobile-adservers`,
`adguard-spanish-adservers`, `adguard-tracking-servers`, `adguard-mobile-tracking`); forman parte, enteras, de cada
una de ellas. No es una fuente ni una entrada.

- **Decisión del titular (2026-12-11), en sus palabras:** «AdGuard pero si es compatible con nuestra licencia y está
  disponible algo de AdGuard si podríamos poner algo que este compatible». Relaja el principio «Nada se copia de
  AdGuard» **solo para listas de datos**; el código, el motor de reglas, la sintaxis propia y el diseño de AdGuard
  siguen sin copiarse (diseño v1, §3.1, modificación del 2026-12-11).
- **Licencia:** `https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE`, texto íntegro de la GPLv3 sin
  declaración de versión (comprobado el 2026-12-20). Los ficheros de sección no llevan cabecera de licencia; los
  cubre el `LICENSE` del repositorio. Por GPLv3 §14 se elige la versión 3: `GPL-3.0-only`.
- **Procedencia:** las secciones de servidores solo tienen `!#include` de la lista MIT `cname-trackers` ya aprobada
  (no se expanden: son comentarios para el compilador) y ninguna mención de EasyList ni de otras listas. Rechazados:
  los filtros compilados Base y Tracking Protection (incluyen EasyList o EasyPrivacy), el AdGuard DNS filter
  (agregador), Annoyances y URL Tracking. Riesgo residual, común a toda lista comunitaria: que una entrada concreta
  proceda de otra lista sin declararlo; se acepta con retirada inmediata ante cualquier reclamación.
- **Condiciones del dictamen del 2026-12-11, §3.20, que se mantienen todas:**
  1. solo los cinco ficheros exactos de la rama `master` (reglas puras contadas el 2026-12-11: Base `adservers` 687,
     Mobile `adservers` 881, Spanish `adservers` 49, Spyware `tracking_servers` 1 500, Spyware `mobile` 1 122);
  2. solo reglas `||dominio^` sin `$` ni ruta; se descartan, no se convierten, `$third-party`, `$domain=`, `@@`, las
     reglas cosméticas y de *scriptlet*, las líneas `!#include` y los comentarios;
  3. atribución en `NOTICE` y en «Licencias» (abajo); la marca «AdGuard» solo ahí, nunca en el nombre, la promoción
     ni las capturas de EgtKorin, y sin sugerir afiliación;
  4. oferta de fuente: las listas `ads` y `trackers` que incluyan estas entradas se publican como GPL-3.0-only,
     `publish_lists.py` adjunta los ficheros descargados (o su URL y *commit* fijados) y el *script*, y la app enlaza
     el *release* con la fuente;
  5. descarga una vez al día como máximo y desde Actions;
  6. falsos positivos: C0.2 y C0.3, y remisión a los *issues* de AdguardFilters cuando el error sea de origen; en las
     secciones `*_firstparty` (hoy fuera de la V1), «nunca bloquear» se aplica con especial cuidado;
  7. las entradas nunca se copian a `data/` propio;
  8. `cname-trackers` sigue siendo una fuente aparte; no se duplica a través de los `!#include`.
- **Condiciones del dictamen del 2026-12-20 (§5.3), enteras:**
  1. **Uso:** solo en las listas `ads` y `trackers`; nunca en `phishing`, `malware` ni «Precaución». Texto: «coincide
     con una lista de servidores de anuncios o de rastreo (AdGuard Filters)».
  2. *[Sin objeto desde el 2026-12-20: las tres secciones `*_firstparty` quedan fuera de la V1 (decisión del
     titular). Se conserva el número para no mover las referencias a las condiciones 3 a 7.]*
  3. **Ampliación de `never-block.txt`** antes de activarla: los *hosts* que necesitan Android y la app
     (actualizaciones del sistema, Play Services y FCM si la app los usa, hora NTP, el canal de listas) y, cuando
     exista `marcas.json`, los dominios oficiales de las marcas. Cada adición se justifica en un comentario del propio
     fichero, es el *host* más estrecho que sirve y respeta el tope de 64 KiB; un dominio registrable pasa por el
     abogado.
  4. **Plataformas y sufijos:** se descarta toda entrada que sea un sufijo público o el dominio genérico de una
     plataforma de alojamiento; los subdominios concretos se conservan.
  5. **Tope:** una alarma, no un corte. Si el total de las cinco secciones crece más de un 50 % entre dos
     compilaciones, o pasa del tope que fija el proyecto en FP-6 a la escala de las cinco (unas 4 240 reglas puras el
     2026-12-11), la compilación avisa y la fuente se retiene hasta una revisión (por la lógica de suelos de la
     tarea 18; las fuentes retenidas se nombran).
  6. **Reversibilidad:** «Permitir este dominio» siempre visible en el aviso de bloqueo de `ads` y `trackers`.
  7. **Canal:** C0.3, con remisión a los *issues* de AdguardFilters cuando el error venga de la fuente.
- **Retirada:** la general y, además, retirada inmediata de la sección ante cualquier reclamación de su titular.
- **Atribución.** `NOTICE` (una línea para las cinco):
  `- AdGuard Filters (ad server and tracking server sections), by AdGuard Software Ltd and contributors (GPL-3.0; modified by EgtKorin: domain rules only, normalised and deduplicated) - https://github.com/AdguardTeam/AdguardFilters`,
  seguida de «No cooperation, partnership or endorsement by AdGuard Software Ltd is implied.». Texto del dictamen
  para «Licencias»: «AdGuard Filters (secciones de servidores de anuncios y de rastreo), AdGuard Software Ltd y
  colaboradores, https://github.com/AdguardTeam/AdguardFilters, GPL-3.0, modificada (solo reglas de dominio,
  normalizadas y deduplicadas)».

### adguard-base-adservers

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "ads"`. Reglas puras `||dominio^` el 2026-12-11: 687.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20).
- **Manifiesto:** `name: "AdGuard Filters (Base, adservers)"`, `license: "GPL-3.0-only"`.
- **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

### adguard-base-adservers-firstparty

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers_firstparty.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "ads"`. Reglas puras `||dominio^` el 2026-12-11: 315.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20). **Sección `*_firstparty`:** se descarta toda entrada que sea un dominio registrable según la PSL (condición 2 del 2026-12-20, hoy sin objeto).
- **Manifiesto:** `name: "AdGuard Filters (Base, adservers first-party)"`, `license: "GPL-3.0-only"`.
- *[Historia]* **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

**Veredicto (2026-12-20): fuera de la V1** (decisión del titular). Volver exigiría una decisión del titular y un dictamen.

### adguard-mobile-adservers

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "ads"`. Reglas puras `||dominio^` el 2026-12-11: 881.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20).
- **Manifiesto:** `name: "AdGuard Filters (Mobile, adservers)"`, `license: "GPL-3.0-only"`.
- **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

### adguard-spanish-adservers

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpanishFilter/sections/adservers.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "ads"`. Reglas puras `||dominio^` el 2026-12-11: 49.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20).
- **Manifiesto:** `name: "AdGuard Filters (Spanish/Portuguese, adservers)"`, `license: "GPL-3.0-only"`.
- **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

### adguard-spanish-adservers-firstparty

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpanishFilter/sections/adservers_firstparty.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "ads"`. Reglas puras `||dominio^` el 2026-12-11: 9.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20). **Sección `*_firstparty`:** se descarta toda entrada que sea un dominio registrable según la PSL (condición 2 del 2026-12-20, hoy sin objeto).
- **Manifiesto:** `name: "AdGuard Filters (Spanish/Portuguese, adservers first-party)"`, `license: "GPL-3.0-only"`.
- *[Historia]* **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

**Veredicto (2026-12-20): fuera de la V1** (decisión del titular). Volver exigiría una decisión del titular y un dictamen.

### adguard-tracking-servers

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/tracking_servers.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "trackers"`. Reglas puras `||dominio^` el 2026-12-11: 1 500.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20).
- **Manifiesto:** `name: "AdGuard Filters (Tracking Protection, tracking servers)"`, `license: "GPL-3.0-only"`.
- **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

### adguard-tracking-servers-firstparty

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/tracking_servers_firstparty.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "trackers"`. Reglas puras `||dominio^` el 2026-12-11: 6 112.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20). **Sección `*_firstparty`:** se descarta toda entrada que sea un dominio registrable según la PSL (condición 2 del 2026-12-20, hoy sin objeto).
- **Manifiesto:** `name: "AdGuard Filters (Tracking Protection, tracking servers first-party)"`, `license: "GPL-3.0-only"`.
- *[Historia]* **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

**Veredicto (2026-12-20): fuera de la V1** (decisión del titular). Volver exigiría una decisión del titular y un dictamen.

### adguard-mobile-tracking

- **Descarga:** `https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/mobile.txt` (HTTP 200 el 2026-12-20), formato `adblock`, sin comprimir, sin clave.
  `kind: "trackers"`. Reglas puras `||dominio^` el 2026-12-11: 1 122.
- **Licencia:** `GPL-3.0-only` (URL y fecha en [`adguard-filters`](#adguard-filters)).
- **Condiciones, texto neutro, retirada y atribución:** las de [`adguard-filters`](#adguard-filters), enteras (§3.20
  del dictamen del 2026-12-11 y §5.3 del dictamen del 2026-12-20).
- **Manifiesto:** `name: "AdGuard Filters (Tracking Protection, mobile)"`, `license: "GPL-3.0-only"`.
- **Veredicto:** **admitida con condiciones** (2026-12-11; confirmada el 2026-12-20).

### notrack-trackers

- **Fuentes primarias (2026-12-11):** cabecera «License: GNU General Public License v3.0» de
  `notrack-blocklist.txt` y `LICENSE` GPLv3 en `https://gitlab.com/quidsup/notrack-blocklists`. Lista propia del
  autor, clasificada por empresa: 15 214 dominios, actualizada el 2026-10-22.
- **Descarga:** `https://gitlab.com/quidsup/notrack-blocklists/-/raw/master/notrack-blocklist.txt`, formato
  `domains` con un comentario `#Empresa - Tracker` por línea, sin clave. `kind: "trackers"`.
  `attribution_url: "https://gitlab.com/quidsup/notrack-blocklists"`. Solo este fichero; `notrack-malware.txt` no se
  ha evaluado y queda fuera.
- **Licencia:** `GPL-3.0-only`; salida GPL-3.0-only con la fuente adjunta.
- **Condiciones** (dictamen del 2026-12-11, §3.13): el lector quita el comentario de cada línea y **no** muestra la
  clasificación por empresa en la app; se queda solo el dominio (§4.8); C0.2 grupo c.
- **Texto neutro:** «coincide con una lista de servidores de rastreo (NoTrack)».
- **Retirada:** la general; además, si pasa 18 meses sin actualizarse, la fuente se suspende.
- **Atribución.** Manifiesto: `name: "NoTrack Tracker Blocklist (QuidsUp)"`, `license: "GPL-3.0-only"`. `NOTICE`:
  `- NoTrack Tracker Blocklist, by QuidsUp (GPL-3.0; modified by EgtKorin: domains only, company labels removed) - https://gitlab.com/quidsup/notrack-blocklists`
  (atribución del dictamen: «NoTrack Tracker Blocklist, QuidsUp, https://gitlab.com/quidsup/notrack-blocklists,
  GPL-3.0, modificada»).
- **Veredicto:** **admitida con condiciones** (2026-12-11).

### jcoscia-evasive-ads

- **Fuentes primarias (2026-12-11; repositorio visto de nuevo el 2026-12-20):**
  `https://codeberg.org/jcoscia/evasive-ads-blocklist/src/branch/main/LICENSE`: CC0 1.0. El README dice que la lista
  es automática, con salvaguardas de las *warninglists* de MISP.
- **Descarga:** `https://codeberg.org/jcoscia/evasive-ads-blocklist/raw/branch/main/adcash.txt` (rama `main`, un
  dominio por línea), sin clave, una vez al día como máximo. `kind: "ads"`.
  `attribution_url: "https://codeberg.org/jcoscia/evasive-ads-blocklist"`.
- **Licencia:** `CC0-1.0`.
- **Condiciones** (dictamen del 2026-12-11, §3.7): atribución de cortesía (CC0 no la exige); los dominios son
  efímeros: las entradas que desaparecen de la fuente salen en la compilación siguiente; C0.2 grupo c.
- **Texto neutro:** «coincide con una lista de servidores de anuncios».
- **Retirada:** la general.
- **Atribución.** Manifiesto: `name: "evasive-ads-blocklist (jcoscia, Adcash)"`, `license: "CC0-1.0"`. `NOTICE`:
  `- evasive-ads-blocklist, adcash.txt, by jcoscia (CC0-1.0, public domain dedication; attribution given as a courtesy) - https://codeberg.org/jcoscia/evasive-ads-blocklist`.
- **Veredicto:** **admitida con condiciones** (2026-12-11). **2026-12-20: no entra en la V1.**

### perflyst-smarttv

- **Fuentes primarias (2026-12-11; comprobada de nuevo el 2026-12-20):**
  `https://github.com/Perflyst/PiHoleBlocklist/blob/master/LICENSE`: MIT, «Copyright (c) 2018 Perflyst». Mismo
  repositorio que las dos fuentes Perflyst ya aprobadas (§3).
- **Descarga:** `https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt`, formato `domains`,
  sin clave. `kind: "trackers"`.
- **Licencia:** `MIT`; aviso MIT en `NOTICE`, como el de las otras dos.
- **Condiciones** (dictamen del 2026-12-11, §3.6): revisar que no bloquee dominios de actualización de *firmware* ni
  de servicio esencial del televisor (si se bloquean, el televisor queda sin parches); esos dominios van a «nunca
  bloquear»; C0.2 grupo c.
- **Texto neutro:** «coincide con una lista de servidores de rastreo».
- **Retirada:** la general.
- **Atribución.** Manifiesto: `name: "Perflyst PiHoleBlocklist (SmartTV)"`, `license: "MIT"`. `NOTICE`:
  `- Perflyst PiHoleBlocklist: SmartTV.txt (MIT) - Copyright (c) 2018 Perflyst - https://github.com/Perflyst/PiHoleBlocklist`.
- **Veredicto:** **admitida con condiciones** (2026-12-11). **2026-12-20: no entra en la V1.**

### scamsniffer-domains

- **Licencia:** GPL-3.0 (`https://github.com/scamsniffer/scam-database`, LICENSE y README, comprobados el 2026-12-11
  y de nuevo el 2026-12-20): compatible. El README no vinculante para coautores, resuelto a favor: los datos son de
  quien los licencia.
- **Veredicto (2026-12-20): no entra en la V1.** Decisión del proyecto sobre su propio producto; no valora la fuente, a
  quien la mantiene ni sus datos. Volver exigiría un dictamen.
- **Sin URL de descarga activa, sin entrada y sin lector:** la prueba del manifiesto sigue rechazando su `id`.

### netapi-compromised

- **Veredicto (2026-12-20): no se usa**, ni como fuente ni como lista de popularidad. Decisión del titular; no valora el
  servicio.
- **Sin URL de descarga activa ni entrada.**

### unicode-confusables

- **Decisión del usuario (2026-12-09):** excepción nominativa Unicode-3.0 **solo** para la tabla oficial
  `confusables.txt` del Consorcio Unicode (UTS #39), revisada por el abogado y anotada aquí; hay que copiar el aviso de
  licencia y fijar la versión (diseño del Plan 5c, §10).
- **Fuente:** `https://www.unicode.org/Public/security/latest/confusables.txt`. Leída el 2026-12-20: «Version:
  18.0.0», «Date: 2026-08-06».
- **Licencia:** `Unicode-3.0` (UNICODE LICENSE V3, `https://www.unicode.org/license.txt`, leída el 2026-12-20,
  «Copyright © 1991-2026 Unicode, Inc.»). Permite usar, copiar, modificar, publicar y distribuir los *Data Files*
  siempre que el aviso de copyright y permiso acompañe a las copias o figure en la documentación asociada. Texto
  oficial en `LICENSES/Unicode-3.0.txt`; aviso en `NOTICE`. Licencia permisiva, compatible con GPLv3.
- **Uso:** dato del motor (`core/crates/korin-core/data/confusables.txt`), dentro del APK, copia sin modificar
  (cabecera SPDX `None` en `scripts/check_spdx_headers.py`); no es fuente del canal ni tiene entrada en
  `data/sources.json`. Solo esta tabla: `Scripts.txt` u otros ficheros de Unicode necesitarían otra excepción.
- **Versión fijada:** `18.0.0` (`CONFUSABLES_VERSION`), con SHA-256
  `6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92` (`CONFUSABLES_SHA256`), fijadas por el
  Plan 5c, tarea 4.
- **Condiciones:** el nombre del Consorcio Unicode no se usa para promocionar EgtKorin (última cláusula de la
  licencia); la tabla se actualiza solo con una nueva versión fijada y su SHA-256.
- **Atribución.** `NOTICE`: el aviso de copyright y permiso de la licencia, entero, en la sección del Plan 5c.
- **Veredicto:** **aprobada** (excepción nominativa del usuario, 2026-12-09).

## 12. Datos propios del Plan 5c

Ficheros del proyecto (Apache-2.0, como el resto de `data/`; nunca reciben entradas de una fuente copyleft ni de
ninguna lista ajena):

| Fichero | Contenido |
|---|---|
| `data/marcas.json` | dominios oficiales de marcas que se suelen suplantar (bancos, operadores, administraciones, paquetería) |
| `data/acortadores.txt` | acortadores de enlaces principales; preferencia sobre las listas de terceros |
| `data/acortadores-exactos.txt` | acortadores de enlaces que solo cuentan con su nombre exacto: la página propia del proveedor lo muestra como acortador público y sus subdominios llevan enlaces del propio proveedor, que no son enlaces acortados de cualquiera |
| `data/alojamientos.txt` | servicios de alojamiento gratuito y de DNS dinámico (la señal se aplica solo a subdominios) |
| `data/alojamientos-exactos.txt` | *hosts* exactos de contenido de usuarios (regla 2 del control, §10.1) |
| `data/no-precaucion.txt` | entradas (`<tipo> <dominio>`) que una fuente ajena trae por error a `shorteners` o `hosting` y se quitan |
| `data/parametros-de-rastreo.txt` | parámetros de rastreo que la limpieza del enlace quita antes de abrirlo |
| `data/sufijos-restringidos.txt` | sufijos de instituciones (`gov`, `edu`, `mil`, `int`; `gov.`, `gob.`, `edu.`, `ac.` bajo un código de país) cuyas entradas salen de las listas de peligro (regla 4 del control de falsos positivos); solo de compilación |
| `data/falsos-positivos.txt` | retiradas que decide el proyecto (regla 7): nombre, fecha, referencia neutra `retirada:<AAAA-MM-DD>-<n>` y fuentes que lo listaban; una línea no es una valoración del dominio; solo de compilación |
| `data/plataformas-multiusuario.txt` | plataformas cuyos subdominios son de clientes distintos, con la página propia de la plataforma y la fecha; se suman a la PSL al calcular el dominio registrable; **solo de compilación**, nunca un activo de la app |
| `data/excepciones-anuncios-rastreo.txt` | nombres exactos que salen solo de `ads` y `trackers`: se quita la entrada de ese nombre exacto y no las más específicas; nunca toca las listas de peligro ni las de precaución; un nombre por línea, sin motivo; una línea no es una valoración del dominio ni de su titular, ni implica ninguna relación entre ese titular y EgtKorin; **solo de compilación**, nunca un activo de la app |

**Criterio de entrada y descargo (`data/marcas.json`):** figuran entidades, públicas o privadas, a las que suelen
nombrar los mensajes sobre los que avisan las autoridades de ciberseguridad o las propias entidades; no se escribe
ninguna razón por entidad. Los nombres y dominios de `data/marcas.json` se usan solo para reconocer cuándo un mensaje
nombra a una entidad con un enlace que no es suyo. Figurar en él no implica aval ni valoración de la entidad, ni
ninguna relación entre ella y EgtKorin.

**Método (vale para todos):**

1. **Cada entrada se comprueba en la web del propio titular o fabricante** (la marca, el servicio o el proveedor)
   o, para un dominio de marca, en un registro público de infraestructura que controla el titular o en un registro o
   boletín oficial: página consultada (URL) y fecha de consulta, por entrada o por grupo, en el propio fichero o en su
   registro, como en
   `docs/legal/firmas-de-rastreadores.md`; el registro por entrada es `docs/legal/datos-propios-comprobador.md`
   (Plan 5c). Sin esa comprobación, la entrada no entra. El dato final es del proyecto.
2. **Wikidata P856 solo como pista**, con las condiciones (a)–(e) de la ficha `wikidata-p856` (abajo): consulta manual
   y moderada, verificación en la web oficial, solo organizaciones, solo nombres de dominio, atribución de cortesía en
   la cabecera de `data/marcas.json`.
3. **Nada se copia** de ClearURLs, de AdGuard URL Tracking ni de ninguna otra lista ajena, ni siquiera de una fuente
   aprobada para el canal: una lista ajena puede servir para saber qué buscar, nunca como origen de una entrada.
4. **Solo datos de hecho**: nombres de dominio o de parámetros; sin logotipos, colores ni descripciones de terceros.
   Las marcas se nombran solo como marcas protegidas (uso referencial, art. 37.1.c) y 37.2 Ley 17/2001).
5. **Licencia y cabecera:** `SPDX-License-Identifier: Apache-2.0` en los ficheros de texto; `data/marcas.json`, que
   no admite comentarios, declara su licencia en `NOTICE` y en su registro (Plan 5c).
6. **Corrección:** por el canal del §4.2; una entrada errónea se corrige en la compilación siguiente.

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
  - (a) Solo como **ayuda de investigación**: consulta manual y moderada, con un *User-Agent* del proyecto que dé
    como contacto la URL del repositorio, nunca datos del titular, y sin automatizar desde la app ni desde el canal.
  - (b) Cada dominio que pase a `data/marcas.json` se **verifica en la web oficial del titular**,
    con URL y fecha, como en `docs/legal/firmas-de-rastreadores.md`. El dato final es del
    proyecto.
  - (c) Solo organizaciones, nunca personas físicas (excluir instancias de Q5).
  - (d) Solo nombres de dominio; sin logotipos, colores ni descripciones.
  - (e) Atribución de cortesía en `docs/legal/datos-propios-comprobador.md` ("dominios localizados con ayuda de
    Wikidata (CC0) y verificados en la web de cada titular"). No hace falta en `NOTICE`,
    porque no se redistribuye ninguna base de Wikidata.
- **Veredicto:** **admitida con condiciones**, solo como ayuda para redactar la lista propia.
