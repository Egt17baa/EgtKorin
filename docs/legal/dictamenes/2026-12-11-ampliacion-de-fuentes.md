<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Dictamen: ampliación de fuentes de datos (lista corta de 20 candidatas)

- **Fecha:** 11 de diciembre de 2026
- **Destinatario:** titular del proyecto EgtKorin (Egt17baa)
- **Autor:** asesoría jurídica digital del proyecto (asistente de IA; ver «Límites»)
- **Objeto:** veredicto, fuente por fuente, sobre las 20 candidatas de la lista corta del informe de
  investigación de fuentes del 11 de diciembre de 2026, conforme a la política de datos aprobada por el
  titular (decisión 6 del dictamen `2026-12-11-cambio-a-gpl-3.0-only.md`) y a la regla permanente
  «no quiero que me demanden»: **en caso de duda, se rechaza**.
- **Ley aplicable:** derecho español y de la UE (TRLPI, en particular el derecho *sui generis* sobre bases
  de datos de los arts. 133 a 137; Ley 3/1991 de Competencia Desleal; RGPD), más los textos de las
  licencias, que se interpretan como contratos de licencia.

## 1. Conclusión

De las 20 candidatas:

- **12 se admiten con condiciones**, más la n.º 20 (AdGuard), que se admite **solo en parte** tras la
  decisión expresa del titular de 11-12-2026 (§3.20):
  - Echap `ioc.yaml`.
  - NetAPI (dominios comprometidos).
  - EasyPrivacy y EasyList, solo reglas de dominio y solo si el titular levanta antes la exclusión
    nominativa de «EasyList» del diseño.
  - Public Suffix List.
  - PeterDaveHello url-shorteners.
  - Perflyst `SmartTV.txt`.
  - jcoscia evasive-ads.
  - uBlock `badware.txt`.
  - NoTrack.
  - ScamSniffer.
  - Zscaler ThreatLabz.
  - AdGuard: solo las secciones propias de servidores de anuncios y de rastreo del repositorio
    AdguardFilters (Base, Mobile Ads, Tracking Protection y Spanish/Portuguese), nunca los filtros
    compilados ni el AdGuard DNS filter.
- **7 se rechazan:**
  - KADomains.
  - Unit 42.
  - HaGeZi `native.*`.
  - UT1.
  - Frogeye.
  - UAD-ng.
  - LibChecker-Rules.

Ninguna admisión obliga a cambiar `scripts/check_direct_licenses.py`, `cargo-deny` ni `licensee`, porque
los datos no son dependencias de código. La única excepción es que alguien quiera meter la Public Suffix
List mediante un *crate* (ver §4.4). En cambio, **sí hay que cambiar el canal de listas** (§6) antes de
publicar la primera lista que incluya datos CC-BY-SA-4.0, GPL o MPL. Esa era ya la condición previa de la
decisión 6.

Cada fuente admitida necesita además:
- su ficha en `docs/legal/fuentes-de-datos.md`;
- su entrada en `data/sources.json`;
- la aprobación nominativa del titular. Este dictamen **no** sustituye esa aprobación: la decisión 6
  exige aprobar cada fuente nueva.

## 2. Marco aplicable (política aprobada, decisión 6)

- **Admitidas sin más:** MIT, Apache-2.0, BSD-2/3, ISC, CC-BY-4.0, CC0, Unlicense y dominio público, con
  la cita que pida cada una.
- **Admitidas desde el 11-12-2026, con condiciones:** CC-BY-SA-4.0, GPL-3.0-only, GPL-3.0-or-later,
  LGPL-3.0 y MPL-2.0. Las condiciones son:
  1. fichero de datos separado;
  2. atribución;
  3. alcance del «compartir igual» limitado a la lista compilada que incluya esos datos;
  4. **`publish_lists.py` adjunta la fuente de cada lista compilada**: entradas descargadas, *script* y
     versión.
- **Siempre excluidas:**
  - GPL-2.0-only.
  - AGPL.
  - ODbL.
  - NC.
  - ND.
  - CC-BY-SA-3.0 o anteriores.
  - Términos de uso restrictivos.
  - Fuentes cuya procedencia no se pueda verificar (*nemo dat quod non habet*: nadie puede licenciar lo
    que no es suyo).
- **Siguen vigentes las exclusiones nominativas del diseño:**
  - Fuentes:
    - `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`, §4 (antiobjetivo), §8.4 (fila
      «Excluidas») y el principio «Nada se copia de AdGuard» (§1 y §3.1);
    - `docs/legal/fuentes-de-datos.md` §1.1.
  - Están nombradas StevenBlack, EasyList, AdGuard, Hagezi, Disconnect, DuckDuckGo Tracker Radar,
    Phishing Army y OpenPhish.
  - La única excepción vigente es `AdguardTeam/cname-trackers` (MIT), decidida el 06-12-2026.
  - El cambio a GPL-3.0-only eliminó el obstáculo de **licencia** de algunas de ellas, pero **no** el
    nominativo. Ese lo levanta solo el titular, de forma expresa y fechada.

## 3. Veredictos

Leyenda: **AC** = admitida con condiciones; **R** = rechazada.

| # | Fuente | Licencia verificada | Veredicto |
|---|---|---|---|
| 1 | Echap `ioc.yaml` | CC-BY-4.0 | AC |
| 2 | NetAPI dominios comprometidos (`sinkholes=0`) | CC-BY-4.0 (ToS §4.3) | AC |
| 3 | EasyPrivacy (solo `\|\|dominio^`) | GPL-3.0-or-later **o** CC-BY-SA-3.0+ | AC, previo levantamiento de la exclusión «EasyList» |
| 4 | Public Suffix List | MPL-2.0 | AC |
| 5 | PeterDaveHello url-shorteners | CC-BY-SA-4.0 | AC |
| 6 | Perflyst `SmartTV.txt` | MIT | AC |
| 7 | jcoscia evasive-ads (Adcash) | CC0-1.0 | AC |
| 8 | EasyList (solo `\|\|dominio^`) | igual que 3 | AC, previo levantamiento de la exclusión «EasyList» |
| 9 | KADomains | CC-BY-SA-4.0 (procedencia dudosa) | R |
| 10 | Unit 42 timely-threat-intel | GPL-3.0 | R |
| 11 | uBlock `badware.txt` | GPL-3.0 | AC |
| 12 | HaGeZi `native.*` | GPL-3.0 (agregador) | R |
| 13 | NoTrack tracker blocklist | GPL-3.0 | AC |
| 14 | ScamSniffer `domains.json` | GPL-3.0 | AC |
| 15 | Zscaler ThreatLabz IOCs | MIT | AC |
| 16 | UT1 `bank`, `shortener` y `dynamic-dns` | contradictoria (BY-SA 4.0 / BY-NC-SA) | R |
| 17 | Frogeye first-party trackers | MIT (código); datos de terceros | R |
| 18 | UAD-ng `uad_lists.json` | GPL-3.0 | R |
| 19 | LibChecker-Rules | Apache-2.0 | R (para el uso propuesto) |
| 20 | AdGuard (por lista; ver §3.20) | GPL-3.0 | AC solo las secciones propias de servidores; R el resto |

**Condiciones comunes a todas las AC (C0)**, además de las particulares de cada una:
1. Ficha en `fuentes-de-datos.md` con:
   - la URL de descarga exacta;
   - la URL y la fecha de la licencia;
   - el texto de atribución;
   - el tipo de lista (`kind`);
   - la regla de retirada.
2. Paso por la lista de «nunca bloquear» y por la resta de dominios populares que ya aplica el canal.
3. Canal de falsos positivos: el *issue* del repositorio. Retirada de la entrada en la siguiente
   compilación cuando se confirme el falso positivo.
4. Solo se guarda el **dominio, el *hash* o el nombre de paquete**. Nunca:
   - rutas;
   - parámetros;
   - comentarios;
   - correos;
   - nombres de personas;
   - textos de terceros.
   Así se cumple la minimización del RGPD (art. 5.1.c).
5. Textos de interfaz neutros, revisados por esta asesoría. Ningún texto afirma de una empresa que
   «es fraude» o que «es malware».
6. Descarga como máximo una vez al día, salvo que la fuente indique menos.
7. Si la licencia o los términos de la fuente cambian, se suspende la fuente (se retira de
   `data/sources.json`) hasta un nuevo dictamen.

### 3.1 Echap `ioc.yaml`: ADMITIDA CON CONDICIONES

- **Evidencia:**
  - El README de AssoEchap/stalkerware-indicators dice: «The content of this repository is licensed
    under CC-BY… there is no guarantee that it is accurate».
  - La licencia cubre todo el repositorio, `ioc.yaml` incluido.
  - Es la misma fuente ya aprobada para *hashes* y dominios.
- **Subconjunto:** solo los campos `packages` (nombres de paquete), `certificates` (huellas de
  certificado) y `websites` (webs del vendedor). Se excluye `watchware` y cualquier campo de texto libre.
- **Atribución:** la misma ficha y el mismo texto Echap vigentes, con la frase de modificación.
- **Falsos positivos y textos:**
  - La coincidencia de **certificado** es exacta y puede mostrarse como *stalkerware* conocido.
  - La coincidencia de **solo nombre de paquete** se muestra como «Riesgo», no como detección: el nombre
    se puede suplantar o reutilizar.
  - Las webs del vendedor se tratan como dominios de la lista `malware`, con texto neutro («figura en
    una lista de *stalkerware*»).
- **CI:** el paso «Echap in both lists» de `.github/workflows/lists.yml` exige **exactamente una** fuente
  Echap de *hashes* y una de `malware`. Una tercera fuente Echap (paquetes o certificados) lo haría
  fallar. Hay que ampliar ese paso a propósito, no relajarlo.
- **Formato:** el canal necesita un formato YAML nuevo en `fetch_sources.py`, con su prueba.

### 3.2 NetAPI, dominios comprometidos (`sinkholes=0`): ADMITIDA CON CONDICIONES

- **Evidencia:** las condiciones de servicio de https://netapi.com/tos, vigentes desde el 25-11-2026 y
  sometidas a la ley de Chipre:
  - **§4.3:** los datos abiertos, «the compromised domains lists… in every published format», están bajo
    CC BY 4.0. Se permite el uso comercial y la redistribución «as long as you credit NetAPI with a link
    to the page of the dataset (or to netapi.com)».
  - **§4.2:** las restricciones afectan solo a los datos de pago.
  - **§5(f), (g) e (i):** el acceso automatizado solo se permite por la API oficial o por las descargas
    documentadas, dentro de los límites del plan, sin *scraping* y sin sobrecarga.
- **Subconjunto:** solo dominios, del *dataset* de dominios comprometidos con `sinkholes=0`, desde la
  descarga o la API gratuita documentada. Nunca se guardan URL completas: llevan rutas y pueden llevar
  datos personales.
- **Atribución (CC BY 4.0 y §4.3):** «Compromised domains: NetAPI (https://netapi.com/), CC BY 4.0,
  modificada (normalizada, filtrada y deduplicada)», con enlace a la página del *dataset*.
- **Límite de frecuencia:** una descarga diaria como máximo y desde el *runner* de Actions, nunca desde
  la app. Se respeta cualquier límite que indique la documentación.
- **Falsos positivos:**
  - Unos datos del 46 % proceden de CERT Polska, ya aprobada, y muchas entradas son **sitios legítimos
    hackeados**.
  - Por eso el texto es «figura como sitio comprometido», no «sitio malicioso».
  - Se aplican las condiciones C0.2 y C0.3.
  - Recomiendo además una prueba previa que mida el solapamiento con CERT Polska y la tasa de dominios
    populares, antes de activarla para todos los usuarios.
- **Términos nuevos:** se revisan cada seis meses. Si cambian (en especial §4.3 o §5), se suspende la
  fuente.
- **CI:** `check_notice_covers.py` solo sabe derivar URL de GitHub (`repo_url`). NetAPI no es GitHub, así
  que hace falta un campo de URL de atribución explícito (§6).

### 3.3 y 3.8 EasyPrivacy y EasyList: ADMITIDAS CON CONDICIONES (previo levantamiento de la exclusión nominativa)

**Sobre la doble licencia.** La página https://easylist.to/pages/licence.html dice: «dual licensed under
the GNU General Public License version 3 of the License, or (at your option) any later version, and
Creative Commons Attribution-ShareAlike 3.0 Unported, or (at your option) any later version. You may use
and/or modify the files as permitted by either licence».

La frase «as permitted by either licence» hace la licencia **disyuntiva**: el licenciatario elige. Por
tanto **sí** podemos tomarlas solo bajo GPL-3.0-or-later. Además:
- La rama «or any later version» deja elegir la versión 3, de modo que el resultado puede distribuirse
  como GPL-3.0-only.
- La rama CC-BY-SA-3.0+ también permitiría llegar a BY-SA 4.0 y de ahí a GPLv3, pero no hace falta
  usarla.
- La exclusión de CC-BY-SA-3.0 de nuestra política no se activa, porque no usamos esa rama.

**Atribución.** El texto de la propia página es «The EasyList authors (https://easylist.to/)».

**Obstáculo nominativo.** «EasyList» aparece expresamente en el antiobjetivo §4 y en la tabla §8.4 del
diseño, y en `fuentes-de-datos.md` §1.1. Hasta que el titular lo levante por escrito y con fecha, el
veredicto práctico es «no». Si lo levanta:

- **Subconjunto:** solo reglas puras `||dominio^`, sin modificadores (`$...`), sin rutas, sin excepciones
  `@@` y sin reglas cosméticas. Según la medición del 11-12-2026, son unas 43 600 en EasyPrivacy y unas
  49 000 en EasyList. Hay que descartar, no convertir, cualquier regla con modificador. Convertir
  `||x^$third-party` en un bloqueo total cambia su significado y aumenta los falsos positivos.
- **Tipos de lista:** EasyPrivacy alimenta `trackers` y EasyList alimenta `ads`.
- **Licencia de salida:** cada lista compilada que incluya estas entradas se publica como
  **GPL-3.0-only**, con la fuente (entradas descargadas y *script*) adjunta por `publish_lists.py`.
- **Descarga:** solo desde `easylist.to`, respetando `! Expires` y la protección de Cloudflare: una
  descarga diaria como máximo y con agente de usuario genérico. No se usan espejos de terceros
  (`0Zinc/easylists-for-pihole` y similares), porque añaden un eslabón de procedencia.
- **Riesgo de marca:** se cita «EasyList» solo en la atribución, nunca en la promoción.

### 3.4 Public Suffix List: ADMITIDA CON CONDICIONES

- **Evidencia:**
  - El fichero https://publicsuffix.org/list/public_suffix_list.dat lleva la cabecera MPL-2.0 **sin** el
    aviso «Incompatible With Secondary Licenses». La MPL-2.0 es compatible con GPLv3 por su §3.3 (lista
    de la FSF).
  - El fichero pide: «Please pull this list from, and only from
    https://publicsuffix.org/list/public_suffix_list.dat».
  - Los comentarios contienen nombres y correos de personas.
- **Condiciones:**
  1. **Descarga solo desde publicsuffix.org** (es una condición del propio proyecto PSL), como máximo una
     vez al día. Lo recomendable es semanal: la lista cambia poco.
  2. **Fichero separado** (MPL §3.2, distribución en forma no fuente). Se copia sin modificar como
     *asset* o como lista propia, con su cabecera de licencia. NOTICE incluye: «Public Suffix List,
     Mozilla Foundation and contributors, MPL-2.0, https://publicsuffix.org/», con el texto de la MPL en
     `LICENSES/MPL-2.0.txt`.
  3. Si se **transforma** (por ejemplo, a un formato binario o recortado), el fichero transformado es
     «Modification» (MPL §1.10) y se publica también su forma fuente bajo MPL-2.0, junto a la lista. Esto
     se hace con el mismo adjunto de `publish_lists.py`.
  4. **No** se meten en la app, ni se muestran, los comentarios (nombres y correos). Basta quitarlos en
     el paso de transformación (C0.4).
  5. **Prohibido** obtener la PSL a través de un *crate* que la incruste (`publicsuffix`, `psl`, `addr`,
     etc.) sin un dictamen nominativo. Ver el §4.4: ni `check_direct_licenses.py` ni `cargo-deny`
     verían datos MPL dentro de un *crate* MIT o Apache.

### 3.5 PeterDaveHello url-shorteners: ADMITIDA CON CONDICIONES

- **Evidencia:**
  - LICENSE y README: CC BY-SA 4.0 International.
  - Es una lista propia del autor, con un fichero `inactive` para retirar acortadores muertos.
  - El README dice «use these lists at your own risk».
- **Uso:** solo como nivel «Precaución» (acortador), nunca como bloqueo ni como «Riesgo».
- **Atribución:** «URL Shorteners, Peter Dave Hello, https://github.com/PeterDaveHello/url-shorteners,
  CC BY-SA 4.0, modificada».
- **Compartir igual:** la lista compilada que la incluya se publica como CC-BY-SA-4.0 o, si se combina
  con datos GPL, como GPL-3.0-only (compatibilidad unidireccional BY-SA 4.0 → GPLv3). La fuente va
  adjunta. No se aplican medidas tecnológicas que restrinjan el uso (BY-SA 4.0 §2.a.5.C).

### 3.6 Perflyst `SmartTV.txt`: ADMITIDA CON CONDICIONES

- **Evidencia:** MIT, «Copyright (c) 2018 Perflyst». Es el mismo repositorio ya aprobado.
- **Condiciones:**
  - Aviso MIT (copyright y permiso) en NOTICE, igual que para el fichero ya aprobado.
  - Tipo `trackers`.
  - Revisar que no bloquee dominios de actualización de firmware ni de servicio esencial del televisor.
    Si se bloquean, el televisor queda sin parches de seguridad. Esos dominios van a «nunca bloquear».
  - Valor bajo para una app Android, porque protege el dispositivo y no el televisor. El titular puede
    prescindir de ella.

### 3.7 jcoscia evasive-ads (Adcash): ADMITIDA CON CONDICIONES

- **Evidencia:**
  - LICENSE en https://codeberg.org/jcoscia/evasive-ads-blocklist: CC0 1.0.
  - El README dice que es automática, con salvaguardas de las *warninglists* de MISP.
- **Condiciones:**
  - Descarga desde Codeberg una vez al día como máximo.
  - Atribución de cortesía: CC0 no la exige, pero la recomiendo.
  - Tipo `ads`.
  - Los dominios son efímeros: retirada automática de las entradas que desaparezcan de la fuente.
- **CI:** Codeberg no es GitHub. CC0 no activa `ATTRIBUTION_LICENCES`, pero si el canal valida URL de
  GitHub hay que admitir `codeberg.org` de forma explícita (§6).

### 3.9 KADomains: RECHAZADA

Motivo: **la variante propuesta ya no existe** y la principal arrastra riesgos que no podemos controlar.
- `KADhosts_without_controversies.txt` está obsoleta: es un fichero de 5 líneas que dice que KADhosts ya
  no contiene sitios controvertidos.
- La lista principal (CC-BY-SA-4.0, 61 903 líneas) tiene secciones como `podejrzane_inne_oszustwa`
  («sospechosos / otras estafas») con **empresas reales** (por ejemplo, `4life.com`). Calificar en la app
  como estafa a una empresa identificable expone al proyecto a reclamaciones por denigración (art. 9 LCD)
  y por vulneración del honor de la persona jurídica.
- Declara que incorpora datos de la KNF (supervisor financiero polaco) y de legalniewsieci.pl, con
  **términos no verificados** (*nemo dat*).
- Si el titular quiere cobertura polaca de estafas, ya tiene CERT Polska, aprobada.

### 3.10 Unit 42 timely-threat-intel: RECHAZADA

Motivo:
- Los ficheros son notas sin estructura que acompañan publicaciones en redes sociales («provided "as
  is"»).
- Mezclan **binarios legítimos** abusados (por ejemplo, ejecutables firmados usados para cargar
  *malware* por la puerta lateral) con *malware*, y pueden incluir datos personales (correos, cuentas).
- Una extracción automática marcaría ficheros legítimos como «malware conocido», que es la peor
  afirmación posible frente a un tercero.
- Una extracción manual a datos propios Apache mezclaría datos GPL en `data/`, contra la opción A
  (decisión 2).
- **Procedencia:** no agrega listas de terceros. El problema es la calidad y la estructura, no la
  licencia.

### 3.11 uBlock `badware.txt`: ADMITIDA CON CONDICIONES

- **Evidencia:**
  - LICENSE GPL-3.0 en uBlockOrigin/uAssets.
  - **Procedencia:** cada entrada de `badware.txt` cita su informe o *issue*. No hay `!#include` de
    listas ajenas: solo bloques `!#if` de entorno. Son entradas propias de los colaboradores de uAssets,
    no un agregador.
- **Subconjunto:**
  - Solo reglas de host **sin ruta**. Son 57 `||dominio^` puros, más las `||dominio^$doc` cuyo patrón
    sea un host completo.
  - **Se excluyen todas las reglas con ruta** (por ejemplo, `||sites.google.com/view/...|$doc`): al
    convertirlas en un bloqueo DNS bloquearían todo el host legítimo.
  - Se descarta, no se convierte, cualquier otro modificador.
- **Uso:** nivel «Riesgo» (`badware` incluye PUP y *scareware*), no «malware».
- **Atribución:** «uBlock Origin uAssets, colaboradores de uBlock Origin,
  https://github.com/uBlockOrigin/uAssets, GPL-3.0, modificada».
- **Licencia de salida:** GPL-3.0-only con la fuente adjunta. Como el LICENSE es el texto GPLv3 sin
  declaración de versión, por GPLv3 §14 se puede elegir cualquier versión publicada, y elegimos la 3.

### 3.12 HaGeZi `native.*`: RECHAZADA

Motivo:
- Su `sources.md` reconoce: «I checked the license each source states for itself, not what a source
  uses internally. For combined lists and aggregators, that means only their own license was checked».
- Entre sus fuentes hay listas **AGPL** (excluidas) y datos sin licencia («No license stated», por
  ejemplo Cisco Umbrella).
- Dice que nada se copia «one to one», pero **no hay procedencia por entrada** en `native.*`.
- No podemos demostrar que una entrada concreta no viene de una fuente excluida (*nemo dat*).
- «Hagezi» es además una exclusión nominativa del diseño.

### 3.13 NoTrack tracker blocklist: ADMITIDA CON CONDICIONES

- **Evidencia:**
  - Cabecera «License: GNU General Public License v3.0» y LICENSE GPLv3 en
    gitlab.com/quidsup/notrack-blocklists.
  - Es una lista propia del autor, clasificada por empresa: 15 214 dominios, actualizada el 22-10-2026.
- **Condiciones:**
  - El analizador quita el comentario `#Empresa - Tracker` de cada línea y **no** muestra la
    clasificación por empresa en la app. Se queda solo el dominio (C0.4).
  - Tipo `trackers`.
  - Atribución: «NoTrack Tracker Blocklist, QuidsUp, https://gitlab.com/quidsup/notrack-blocklists,
    GPL-3.0, modificada».
  - Salida GPL-3.0-only con la fuente adjunta.
  - Regla de retirada: si pasa 18 meses sin actualizarse, se suspende la fuente.
  - Solo `notrack-blocklist.txt`. `notrack-malware.txt` no se ha evaluado y queda fuera.
- **CI:** URL de GitLab (§6).

### 3.14 ScamSniffer `domains.json`: ADMITIDA CON CONDICIONES

- **Evidencia:**
  - LICENSE GPL-3.0.
  - A la pregunta de si se puede usar la lista, el README responde: «Yes, under GPL-3.0… The public list
    is published with a 7-day delay».
  - Tiene una API de pago en tiempo real, que **no** se usa.
- **Condiciones:**
  - Solo `blacklist/domains.json` del repositorio público, que es un *array* JSON. Hace falta un formato
    JSON en `fetch_sources.py`.
  - Se acepta el retraso de 7 días.
  - Texto neutro: «figura en una lista de webs de estafa con criptomonedas».
  - Se aplican C0.2 y C0.3, y además se remite al canal de falsos positivos de ScamSniffer (*issues*).
    Unos 358 000 dominios: conviene medir antes cuántos caen en la lista de dominios populares.
  - Atribución: «ScamSniffer scam-database, https://github.com/scamsniffer/scam-database, GPL-3.0,
    modificada».
  - Salida GPL-3.0-only con la fuente adjunta.
  - Si el README dejara de afirmar que la lista está bajo GPL-3.0, se suspende la fuente.

### 3.15 Zscaler ThreatLabz IOCs: ADMITIDA CON CONDICIONES

- **Evidencia:** MIT, «Copyright (c) 2022 Zscaler ThreatLabz».
- **Subconjunto:**
  - Solo SHA-256 de los ficheros de IOC de campañas.
  - Se **excluyen** las URL de GitHub, de Google Play y de alojamientos legítimos, y cualquier dominio de
    servicio compartido.
  - Los nombres de paquete sacados de enlaces de Play solo entran tras una revisión manual: ¿la app sigue
    publicada? ¿Es del atacante o es una app legítima suplantada?
- **Atribución:** aviso MIT íntegro en NOTICE.
- **Formato:** los ficheros no tienen un formato uniforme. Hace falta una extracción por expresión
  regular de SHA-256 con prueba, o una lista curada a mano que se guarda como fichero MIT de terceros,
  separado de `data/` propio.

### 3.16 UT1 `bank`, `shortener` y `dynamic-dns`: RECHAZADA

Motivo:
- La licencia es **contradictoria**: el enlace visible `rel="license"` apunta a CC BY-SA 4.0, pero el RDF
  incrustado en la misma página declara `by-nc-sa/4.0/fr` y `by-nc-sa/2.0/fr` (NC, excluida).
- La propia colección integra fuentes de licencia NC.
- En caso de duda se rechaza.

### 3.17 Frogeye first-party trackers: RECHAZADA

Motivo:
- La cabecera de la lista solo enlaza la licencia del **código** (MIT, eulaurarien).
- Sus agradecimientos dicen que los rastreadores los encontraron colaboradores de NextDNS y de AdGuard, y
  que la lista se genera a partir de la Cisco Umbrella Popularity List.
- Procedencia de terceros sin licencia verificada (*nemo dat*).
- Es redundante con `AdguardTeam/cname-trackers`, ya aprobada.

### 3.18 UAD-ng `uad_lists.json`: RECHAZADA

Motivo:
- La licencia GPL-3.0 sería aceptable, pero el contenido son **descripciones y recomendaciones de
  colaboradores** («recommended / advanced / expert / unsafe») sobre apps de fabricantes concretos.
- Mostrarlas en la app como información es afirmar hechos sobre terceros sin poder verificarlos.
- No aporta detección.
- La relación entre riesgo y valor no justifica admitirla. Si el titular la quiere más adelante, solo
  como enlace externo, no como datos incorporados.

### 3.19 LibChecker-Rules: RECHAZADA (para el uso propuesto)

Motivo:
- Se propone como «base para la curación propia de `trackers.json`».
- El dictamen `2026-12-08-firmas-de-rastreadores.md` (§4.2, puntos 3 y 4) funda la titularidad propia y
  la licencia Apache de `trackers.json` en un **método**: no abrir ninguna base o lista de terceros y
  verificar cada prefijo en la documentación del fabricante.
- Usar LibChecker como base rompe esa defensa de creación independiente y contamina la base propia.
- **Alternativa admisible**, con un dictamen nuevo: incorporarla como **fuente de terceros separada**
  (Apache-2.0, con su NOTICE), nunca mezclada con `trackers.json`. Habría que revisar entrada a entrada
  la veracidad de las categorías (art. 9 LCD).

### 3.20 AdGuard: ADMITIDAS CON CONDICIONES solo las secciones propias de servidores; RECHAZADO el resto

**Decisión del titular (11-12-2026), en sus palabras:** «AdGuard pero si es compatible con nuestra
licencia y está disponible algo de AdGuard si podríamos poner algo que este compatible».

- Esto relaja el principio «Nada se copia de AdGuard» **solo para listas de datos**.
- El código, el motor de reglas, la sintaxis propia y el diseño de AdGuard siguen sin copiarse.
- Con esa decisión, la exclusión nominativa deja de ser obstáculo para las listas de datos de AdGuard
  que pasen el análisis siguiente.

**Licencia.**
- Cada filtro compilado lleva la cabecera `! License:
  https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE`.
- Ese LICENSE es el texto íntegro de la GPLv3, sin declaración de versión. Por GPLv3 §14 se puede elegir
  la versión 3, y la salida es GPL-3.0-only.
- El repositorio AdGuardSDNSFilter tiene su propio LICENSE, también GPLv3.

**Procedencia, verificada el 11-12-2026 en las plantillas de compilación
(`AdguardTeam/FiltersRegistry/filters/filter_*/template.txt`) y en las secciones:**

| Filtro compilado | ¿Incluye listas de terceros? | Consecuencia |
|---|---|---|
| Base (id 2) | **Sí:** su descripción dice «EasyList + AdGuard English filter», y la plantilla hace `@include` de `easylist-downloads.adblockplus.org/easylist.txt` | No se usa el compilado. EasyList solo entraría por su propia decisión (§3.8) |
| Tracking Protection (id 3, carpeta `SpywareFilter`) | **Sí:** la plantilla incluye partes de EasyPrivacy (`easyprivacy_trackingservers_admiral.txt` y `easyprivacy_specific_uBO.txt`) y `cname-trackers` | No se usa el compilado |
| Mobile Ads (id 11) | No en la plantilla | Se usa la sección de servidores |
| Spanish/Portuguese (id 9) | No en la plantilla | Se usan las secciones de servidores |
| Secciones `*/sections/adservers*.txt`, `tracking_servers*.txt` y `SpywareFilter/sections/mobile.txt` | Solo `!#include` de `adguardteam.github.io/cname-trackers`: 16 en la sección `adservers` de Base y 41 en `tracking_servers`. Es la lista MIT de AdGuard ya aprobada. No hay ninguna mención de EasyList ni de otras listas | Admisibles. Las líneas `!#include` **no se expanden**: son comentarios para el compilador |
| AdGuard DNS filter (AdGuardSDNSFilter) | **Sí, y mucho:** su `configuration.json` mezcla las secciones AdGuard con EasyList, EasyPrivacy, ABPindo, AdblockID, hostsVN, hufilter, Persian Blocker, filterslists-KO y Frellwits, entre otras, cada una con su licencia, sin verificar | **RECHAZADO** (*nemo dat*; agregador) |
| Annoyances (id 14) | Reglas cosméticas y de avisos de *cookies*; 266 reglas de dominio, casi todas con `$domain=` | **RECHAZADO**: no sirve para DNS, y bloquear gestores de consentimiento por DNS rompe webs |
| URL Tracking (id 17) | Solo `$removeparam`; 0 reglas de dominio | **RECHAZADO**: no aplicable a DNS |

**Riesgo residual.**
- El CONTRIBUTING de AdGuardFilters pide no añadir reglas que ya estén en EasyList. Eso sugiere que las
  secciones propias no copian EasyList, pero no lo prueba entrada a entrada.
- Es el mismo riesgo residual aceptado para uBlock (§3.11): repositorio de un titular identificable, que
  licencia en bloque bajo GPLv3, y sin *includes* de terceros.
- Es aceptable, en mi opinión, con la condición de retirada inmediata ante cualquier reclamación.

**Condiciones de las listas admitidas.**
1. **Ficheros exactos** (rama `master`, servidos por `https://adguardteam.github.io/AdguardFilters/...`
   o por `raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/...`). Reglas puras
   `||dominio^`, sin modificadores, contadas el 11-12-2026:

   | Fichero | Tipo | Reglas puras |
   |---|---|---|
   | `BaseFilter/sections/adservers.txt` | `ads` | 687 |
   | `BaseFilter/sections/adservers_firstparty.txt` | `ads` | 315 |
   | `MobileFilter/sections/adservers.txt` | `ads` | 881 |
   | `SpanishFilter/sections/adservers.txt` | `ads` | 49 |
   | `SpanishFilter/sections/adservers_firstparty.txt` | `ads` | 9 |
   | `SpywareFilter/sections/tracking_servers.txt` | `trackers` | 1 500 |
   | `SpywareFilter/sections/tracking_servers_firstparty.txt` | `trackers` | 6 112 |
   | `SpywareFilter/sections/mobile.txt` | `trackers` | 1 122 |

   `BaseFilter/sections/cryptominers.txt` (5 reglas puras) es opcional y de poco valor.
2. **Solo** reglas `||dominio^` sin `$` ni ruta. Se **descartan**, no se convierten:
   - `$third-party`;
   - `$domain=`;
   - `@@`;
   - reglas cosméticas y de *scriptlet*;
   - las líneas `!#include` y los comentarios («hints»).
   Convertir `$third-party` en un bloqueo total cambia el sentido de la regla. Es lo que hace el AdGuard
   DNS filter, y por eso tampoco se copia su método.
3. **Atribución** en NOTICE y en la pantalla «Licencias»: «AdGuard Filters (secciones de servidores de
   anuncios y de rastreo), AdGuard Software Ltd y colaboradores, https://github.com/AdguardTeam/AdguardFilters,
   GPL-3.0, modificada (solo reglas de dominio, normalizadas y deduplicadas)». La marca «AdGuard» se usa
   solo ahí: nunca en el nombre, la promoción ni las capturas de EgtKorin, y sin sugerir afiliación.
4. **Oferta de fuente:**
   - las listas `ads` y `trackers` que incluyan estas entradas se publican como **GPL-3.0-only**;
   - `publish_lists.py` adjunta los ficheros descargados (o su URL y *commit* fijados) y el *script*;
   - la app enlaza el *release* con la fuente.
5. **Descarga:** una vez al día como máximo y desde Actions. La cabecera `Expires` de los compilados es
   de 10 días.
6. **Falsos positivos:**
   - Las secciones `*_firstparty` bloquean subdominios de webs legítimas; se aplica la lista de «nunca
     bloquear» con especial cuidado.
   - Se aplican C0.2 y C0.3.
   - Remisión al canal de AdGuard (*issues* de AdguardFilters) cuando el error sea de origen.
7. Las entradas nunca se copian a `data/` propio (Apache-2.0, decisión 2).
8. Se mantiene la excepción `cname-trackers` (MIT) como fuente separada; no se duplica a través de los
   `!#include`.

**Modificación del diseño v1.** Propongo que el implementador la haga con el texto literal siguiente,
para que conste que es decisión del titular:

- En `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`, §3.1, después de «Nada se copia de
  AdGuard ni de otros productos: código y reglas propios, con las licencias de §5.», añadir:

  > **Modificación del titular (2026-12-11):** para **listas de datos** se admiten las de AdGuard cuya
  > licencia sea compatible con la licencia del proyecto (GPL-3.0-only) y que superen el dictamen del
  > abogado digital; hoy, solo las secciones de servidores de anuncios y de rastreo de
  > `AdguardTeam/AdguardFilters` enumeradas en `docs/legal/dictamenes/2026-12-11-ampliacion-de-fuentes.md`
  > §3.20. Sigue prohibido copiar código, motor de reglas, sintaxis propia o diseño de AdGuard. Palabras
  > del titular: «AdGuard pero si es compatible con nuestra licencia y está disponible algo de AdGuard si
  > podríamos poner algo que este compatible».

- En §1 («No copiar a nadie»), añadir al final de la viñeta: «(listas de datos de AdGuard: ver la
  modificación del titular de 2026-12-11 en §3.1)».
- En §4, primera viñeta, añadir: «Modificación del titular (2026-12-11): la exclusión de AdGuard y la de
  componentes GPL/CC-BY-SA/MPL no rigen para las **listas de datos** admitidas por la decisión 6 del
  dictamen `2026-12-11-cambio-a-gpl-3.0-only.md` y por el dictamen
  `2026-12-11-ampliacion-de-fuentes.md`; sigue rigiendo para el código».
- En §8.4, fila «Excluidas», quitar «AdGuard» y añadir una fila: «Admitidas por decisión del titular
  (2026-12-11) | Secciones de servidores de AdguardFilters (§3.20 del dictamen de ampliación) | GPL-3.0
  | Solo reglas de dominio; salida GPL-3.0-only con fuente adjunta». No borrar el texto anterior en la
  lista de decisiones (líneas de la excepción de 2026-12-06): añadir debajo una entrada fechada.
- En `docs/legal/fuentes-de-datos.md` §1.1, en la frase «Se excluyen siempre StevenBlack (unificada),
  EasyList, AdGuard, Hagezi…», añadir: «AdGuard: salvo las listas de datos admitidas por decisión del
  titular de 2026-12-11 (dictamen `2026-12-11-ampliacion-de-fuentes.md` §3.20)». Además, una ficha por
  cada fichero admitido.
- Mientras no se haga esta modificación, ninguna lista AdGuard nueva puede entrar en
  `data/sources.json`.

## 4. Puntos sobre los que se pidió pronunciamiento expreso

### 4.1 EasyList y EasyPrivacy: ¿solo bajo GPL-3.0-or-later?

Sí. La licencia es disyuntiva («as permitted by either licence»): basta con cumplir una de las dos. Se
eligen la rama GPL-3.0-or-later y la versión 3, y la salida es GPL-3.0-only. No se usa la rama
CC-BY-SA-3.0, que nuestra política excluye. **Obstáculo pendiente:** la exclusión nominativa «EasyList»
del diseño, que solo levanta el titular.

### 4.2 AdGuard frente al principio de diseño

El principio sigue en el diseño (§1 y §3.1) y en la tabla de excluidas (§8.4). El titular lo ha relajado
de forma expresa el 11-12-2026, **solo para listas de datos** compatibles con GPL-3.0-only.

- **Se admiten:** las secciones propias de servidores de AdguardFilters, que no incluyen listas de
  terceros.
- **Se rechazan:**
  - los filtros compilados Base y Tracking Protection, porque incorporan EasyList y EasyPrivacy;
  - el AdGuard DNS filter, porque agrega una docena de listas ajenas;
  - Annoyances y URL Tracking, porque no sirven para DNS.

La modificación del diseño, con su texto literal, está en el §3.20.

### 4.3 Public Suffix List (MPL-2.0) en el motor

- Admisible como **fichero de datos separado**, descargado solo de publicsuffix.org, distribuido sin
  modificar o con la forma fuente de la versión transformada, aviso MPL en NOTICE y sin comentarios
  personales.
- El motor (código) no queda afectado por la MPL. La MPL es de alcance por fichero (§1.5 y §3.3) y el
  motor ya es GPL-3.0-only.

### 4.4 La PSL dentro de un *crate*

- Si se usa un *crate* que la incruste, los datos MPL entrarían en el binario bajo una etiqueta MIT o
  Apache.
- Ni `check_direct_licenses.py` (que solo admite `MIT` y `Apache-2.0` directas) ni `cargo-deny` lo
  verían.
- Por eso exijo un dictamen nominativo antes de añadir cualquier *crate* de ese tipo.

### 4.5 Procedencia GPL de Unit 42, uBlock y HaGeZi `native.*`

| Fuente | ¿Agrega listas de terceros? | Conclusión |
|---|---|---|
| Unit 42 | No; son notas propias | Se rechaza por calidad y por los binarios legítimos que incluye, no por procedencia |
| uBlock `badware.txt` | No; cada entrada cita su informe y no hay *includes* | Se admite con condiciones |
| HaGeZi `native.*` | Sí, con licencias internas sin verificar, incluidas AGPL y datos sin licencia | Se rechaza |

### 4.6 Condiciones de NetAPI

Las del §3.2:
- solo dominios;
- `sinkholes=0`;
- descarga o API documentadas;
- una vez al día como máximo;
- atribución con enlace a la página del *dataset*;
- texto «sitio comprometido»;
- revisión semestral de las condiciones (ley de Chipre; versión de 25-11-2026).

### 4.7 Variante de KADomains

La variante «sin controversias» está obsoleta (es un fichero vacío de 5 líneas). La principal contiene
empresas reales bajo «sospechosos». Se rechaza.

## 5. Licencia de las listas compiladas

| Lista compilada | Si incluye… | Se publica como |
|---|---|---|
| Cualquiera | solo datos permisivos (MIT, Apache, BSD, ISC, CC0, CC-BY-4.0) | como hoy (Apache-2.0 la compilación, con atribuciones) |
| `ads`, `trackers`, `malware`, «Precaución» | CC-BY-SA-4.0 y nada GPL | CC-BY-SA-4.0 + fuente adjunta |
| Ídem | algún dato GPL-3.0 o GPL-3.0-or-later (con o sin BY-SA 4.0) | **GPL-3.0-only** + fuente adjunta |
| PSL | MPL-2.0 | fichero separado bajo MPL-2.0, nunca fusionado con otra lista |

- Los datos propios de `data/` siguen siendo Apache-2.0 (decisión 2). No se copia en ellos ninguna
  entrada de una fuente copyleft.
- El campo `license` del manifiesto pasa a ser **por lista** y lo calcula `publish_lists.py` a partir de
  las licencias de sus fuentes, según la tabla.

## 6. Efecto en las comprobaciones de CI

**No cambian:**
- `scripts/check_direct_licenses.py` (`USABLE = {"MIT","Apache-2.0"}` se refiere a dependencias de
  código de terceros);
- `core/deny.toml`;
- la lista permitida de `licensee` en `android/app/build.gradle.kts`.

Los datos no son dependencias. La salvedad es la del §4.4: un *crate* que incruste la PSL.

**Cambian**, antes de activar la primera fuente CC-BY-SA, GPL o MPL; es la condición previa de la
decisión 6:
1. `scripts/check_notice_covers.py`:
   - `ATTRIBUTION_LICENCES` pasa de `{"CC-BY-4.0"}` a `{"CC-BY-4.0", "CC-BY-SA-4.0", "GPL-3.0-only",
     "GPL-3.0-or-later", "MPL-2.0"}`. El MIT ya se cubre con su aviso.
   - Filtro de reglas ABP también para las secciones de AdGuard (§3.20): descartar `$`, rutas, `@@` y
     `!#include`.
   - `repo_url` solo sabe derivar URL de GitHub. Hace falta un campo explícito de URL de atribución en
     `data/sources.json` para las fuentes de netapi.com, easylist.to, publicsuffix.org, gitlab.com y
     codeberg.org. **No** se debe relajar la comprobación.
   - `looks_like_cc_by` debe reconocer también `CC-BY-SA-*` y tratar como error `CC-BY-SA-3.0` o
     anteriores.
2. `scripts/publish_lists.py`:
   - licencia por lista compilada (tabla §5);
   - una frase de modificación por licencia, no solo `CC_BY_SENTENCE`;
   - **adjuntar la fuente** de cada lista compilada (entradas descargadas o su URL y *hash* fijados, más
     la versión del *script*) en el mismo *release*. Es la «Corresponding Source» de GPLv3 §6(d) y el
     equivalente de BY-SA 4.0 y MPL §3.2.
3. `.github/workflows/lists.yml`:
   - las comprobaciones de las líneas 269 a 290 (CC-BY-4.0 y la frase) deben ampliarse a las nuevas
     licencias y comprobar que existen los adjuntos de fuente;
   - el paso «Echap in both lists» debe admitir de forma explícita las fuentes Echap nuevas (§3.1).
4. `scripts/test_data_files.py`: detección de las nuevas licencias y prueba de rechazo de
   CC-BY-SA-3.0, NC y ND.
5. `scripts/fetch_sources.py`:
   - formatos nuevos: YAML (Echap), JSON (ScamSniffer), PSL y «dominio + comentario» (NoTrack);
   - filtro de reglas ABP con descarte de modificadores y rutas (EasyList, EasyPrivacy y uBlock).
6. `core/crates/korin-core/src/scan/trackers.rs:107` y `core/crates/korin-cli/src/build.rs:23`
   (`OWN_LICENSE = "Apache-2.0"`) se refieren a los datos **propios** y **no** cambian, salvo que se
   meta una lista de terceros en el mismo fichero. No debe hacerse (§5).

## 7. Riesgos residuales

| Riesgo | Prob. | Impacto | Medida |
|---|---|---|---|
| Falso positivo sobre un sitio legítimo comprometido o una empresa real | media | medio (denigración, art. 9 LCD) | Textos neutros, nunca bloquear, dominios populares, canal de retirada |
| Incumplir la oferta de fuente GPL o BY-SA de una lista compilada | baja con CI | medio (terminación, GPLv3 §8) | Adjuntos obligatorios comprobados en CI; GPLv3 §8 permite subsanar en 30 días |
| Cambio de licencia o términos de una fuente | media | bajo | Suspensión inmediata (C0.7) y revisión semestral |
| Bloquear dominios de actualización (Smart TV, sistema) | baja | medio | «Nunca bloquear» |
| Carga a servidores de terceros (EasyList con Cloudflare, NetAPI, PSL) | baja | bajo | Una descarga diaria como máximo, solo desde Actions |

## 8. Fuentes primarias consultadas (11-12-2026)

- EasyList: https://easylist.to/pages/licence.html; https://easylist.to/easylist/easylist.txt;
  https://easylist.to/easylist/easyprivacy.txt
- Public Suffix List: https://publicsuffix.org/list/public_suffix_list.dat;
  https://github.com/publicsuffix/list/blob/main/LICENSE
- PeterDaveHello: https://github.com/PeterDaveHello/url-shorteners (LICENSE, README y `list`)
- Perflyst: https://github.com/Perflyst/PiHoleBlocklist/blob/master/LICENSE; `SmartTV.txt`
- jcoscia: https://codeberg.org/jcoscia/evasive-ads-blocklist/src/branch/main/LICENSE y README
- KADhosts: https://github.com/FiltersHeroes/KADhosts/blob/master/LICENSE; README; `KADomains.txt`;
  variante «without controversies»
- Unit 42: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel (LICENSE y README)
- uBlock: https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE; `filters/badware.txt`
- HaGeZi: https://github.com/hagezi/dns-blocklists/blob/main/LICENSE; `sources.md`
- NoTrack: https://gitlab.com/quidsup/notrack-blocklists/-/raw/master/notrack-blocklist.txt y LICENSE
- ScamSniffer: https://github.com/scamsniffer/scam-database/blob/main/LICENSE y README
- Zscaler: https://github.com/threatlabz/iocs (LICENSE y README)
- Frogeye: https://git.frogeye.fr/geoffrey/eulaurarien/src/branch/master/LICENSE; cabecera de
  https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt
- UAD-ng: LICENSE en
  https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation
- LibChecker: https://github.com/LibChecker/LibChecker-Rules/blob/v4/LICENSE
- AdGuard:
  - https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE y CONTRIBUTING.md;
  - cabeceras de https://filters.adtidy.org/extension/chromium/filters/{2,3,9,11,14,17}.txt;
  - plantillas https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_{2_Base,3_Spyware,9_Spanish,11_Mobile}/template.txt;
  - secciones `*/sections/*.txt` de AdguardFilters;
  - https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/configuration.json y su LICENSE;
  - cabecera de https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
- Echap: README de https://github.com/AssoEchap/stalkerware-indicators
- UT1: página índice de las listas de la Universidad Toulouse Capitole (enlace de licencia y RDF)
- NetAPI: https://netapi.com/tos (versión de 25-11-2026)
- Compatibilidades: https://www.gnu.org/licenses/license-list.html (FSF);
  https://creativecommons.org/share-your-work/licensing-considerations/compatible-licenses (CC), ya
  citadas en el dictamen de cambio a GPL-3.0-only.

## 9. Límites

- Las comprobaciones son de la fecha indicada; licencias y términos pueden cambiar.
- Los recuentos de entradas son mediciones aproximadas del día.
- Las condiciones de NetAPI se rigen por la ley de Chipre, que esta asesoría no ha analizado más allá
  del texto.
- No se ha verificado que el README de ScamSniffer sea vinculante para todos los coautores de los datos.
  Se confía en la declaración del titular del repositorio.
- Este dictamen lo redacta un asistente de IA con función de asesoría. No sustituye a un abogado
  colegiado si surge una reclamación concreta.

## 10. Decisiones del titular

1. Aprobar, una por una, las 12 fuentes admitidas con condiciones, o descartar las de poco valor
   (Perflyst SmartTV).
2. Decidir si levanta, por escrito y con fecha, la exclusión nominativa de «EasyList» del diseño (§4 y
   §8.4) y de `fuentes-de-datos.md` §1.1. Sin eso, EasyList y EasyPrivacy quedan fuera.
3. Confirmar la modificación del diseño sobre AdGuard (texto literal en §3.20) y la lista exacta de
   secciones AdGuard admitidas. Confirmar que se mantiene la exclusión de HaGeZi.
4. Ordenar los cambios del canal de listas (§6) **antes** de activar cualquier fuente CC-BY-SA, GPL o
   MPL.
5. Decidir si NetAPI pasa por una prueba de solapamiento y de falsos positivos antes de su activación
   general.

## Decisión del titular (2026-12-11)

El titular aprueba las trece fuentes admitidas con condiciones, cada una con las condiciones de este dictamen: Echap `ioc.yaml`, NetAPI (dominios comprometidos, `sinkholes=0`), uBlock `badware.txt`, ScamSniffer `domains.json`, EasyList y EasyPrivacy (solo `||dominio^`, por la rama GPL-3.0-or-later; el titular levanta su exclusión nominativa), NoTrack, jcoscia evasive-ads, AdGuard (solo las secciones propias de servidores enumeradas en §3.20; el titular enmienda el diseño v1 para listas de datos, nunca código), Perflyst SmartTV, Zscaler ThreatLabz (solo SHA-256), Public Suffix List y PeterDaveHello url-shorteners (solo «Precaución»). Quedan rechazadas KADomains, Unit 42, HaGeZi `native.*`, UT1, Frogeye, UAD-ng y LibChecker-Rules.
