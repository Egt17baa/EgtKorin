# Ampliación de la regla de licencias de datos: BSD-2, BSD-3, ISC, Unlicense y CC-BY-4.0

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de
  un abogado colegiado.
- **Fecha de referencia del análisis y de todas las consultas:** 2026-12-10.
- **Destinatario:** Egt17baa, titular de EgtKorin (Apache-2.0; repositorio público en GitHub;
  F-Droid; app gratuita, sin ánimo de lucro).
- **Antecedentes:**
  - `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`, §5, viñeta «Datos (listas y
    bases)»: hoy solo admite MIT, Apache-2.0, CC0, dominio público o datos propios, más dos
    excepciones nominativas (licencia propia de CERT Polska; ESET `malware-ioc` bajo
    BSD-2-Clause).
  - `docs/legal/fuentes-de-datos.md` (§1, criterio; §3 y §7, fichas; §4, riesgos y canal de
    reclamación), y los dictámenes del 2026-12-06 sobre fuentes MIT y Apache (no publicado,
    `docs/legal/fuentes-de-datos.md` §10.7; Volexity y WithSecure BSD-2, Echap CC-BY),
    `2026-12-06-phishing-database-reverificacion.md`,
    `2026-12-08-firmas-de-rastreadores.md` (derecho *sui generis*, marcas, veracidad) y
    `2026-12-09-textos-del-antivirus-de-apps.md` (textos neutros, cauce «App marcada por error»).
  - `docs/superpowers/specs/2026-12-09-plan-5c-comprobador-de-phishing-design.md`, §6 y §11.5
    (lista de marcas propia).
  - `docs/formats.md`, «Manifiesto firmado» y publicación de la release (`NOTICE.txt` como
    *asset*).
- **Decisión del usuario (2026-12-10):** ampliar la regla para admitir también fuentes bajo
  BSD-2-Clause, BSD-3-Clause, ISC, Unlicense y CC-BY-4.0, con crédito de cada fuente en `NOTICE`
  y `README.md`. El copyleft (GPL, CC-BY-SA, MPL) sigue fuera.
- **Orden permanente del usuario:** «No quiero que me demanden». Ante la duda, la opción más
  prudente.
- **Pregunta:** qué exige cada licencia cuando los datos se descargan, transforman y redistribuyen
  por el canal firmado; particularidades de CC-BY-4.0 y de la Unlicense; riesgos que no dependen
  de la licencia; veredicto por licencia; texto nuevo de la viñeta; lista de control por fuente.
- **Lo que este dictamen no hace:** no aprueba ninguna fuente concreta, no edita el diseño y no
  cambia `fuentes-de-datos.md`. Cada fuente sigue necesitando su ficha y su veredicto.

## 1. Conclusión

**Favorable con condiciones.** Las cinco licencias pueden entrar en la regla general sin
contaminar el código ni los datos del proyecto, porque ninguna tiene compartir igual. Pero
**ninguna aprueba una fuente por sí sola**: cada una necesita su ficha en `fuentes-de-datos.md`.

| Licencia | Veredicto | Condición clave |
|---|---|---|
| BSD-2-Clause | **Aceptar con condiciones** | Texto completo (copyright, condiciones y exención) en `NOTICE` y en la pantalla «Licencias» |
| BSD-3-Clause | **Aceptar con condiciones** | Lo mismo que la BSD-2, y no usar el nombre del titular para promocionar EgtKorin (cláusula 3) |
| ISC | **Aceptar con condiciones** | El aviso de copyright y de permiso debe acompañar a **todas** las copias: `NOTICE.txt` en cada release y `NOTICE` dentro del APK, además de la pantalla «Licencias» |
| Unlicense | **Aceptar con condiciones** (ya admitida hoy como «dominio público») | Debe cubrir de forma expresa los datos; el mantenedor debe ser el autor de la lista; atribución de cortesía; preferir CC0 si hay alternativa equivalente |
| CC-BY-4.0 (internacional) | **Aceptar con condiciones** (la más exigente) | Atribución completa, **indicar que los datos se han modificado**, enlace a la licencia, sin aval implícito, sin condiciones ni medidas que restrinjan a los destinatarios, y retirada del crédito si el licenciante lo pide |
| CC-BY-3.0 (*unported*, adaptadas a un país) y anteriores | **No entran en la regla general.** Solo con decisión nominativa del usuario | La versión *unported* no licencia el derecho *sui generis*; no hay rehabilitación automática si se incumple |
| GPL, LGPL, AGPL, MPL, EPL, CC-BY-SA, ODbL, NC, ND | **Siguen fuera** | Sin cambios |

Hallazgos que el usuario debe conocer:

1. **Cita equivocada en la pregunta.** La cláusula «No downstream restrictions» de CC-BY-4.0 es el
   **§2(a)(5)(B)**, no el §2(a)(5)(C). El §2(a)(5) solo tiene los apartados A y B. Verificado en
   el texto oficial (anclas `s2a5A_offer` y `s2a5B_no_restrictions`). Se analiza en §4.2.2.
2. **Firmar las listas y guardarlas en el almacenamiento privado de la app no infringe el
   §2(a)(5)(B)**, siempre que las mismas listas sigan siendo públicas y descargables sin cifrar en
   GitHub Releases (§4.2.2).
3. **El diseño del Plan 5c ya habla de «MIT, Apache-2.0, BSD, ISC, CC0, Unlicense o dominio
   público»** (§6 de su diseño), aunque el §5 del diseño v1 todavía no lo permitía. La viñeta
   nueva corrige esa discrepancia. CC-BY-4.0 no figura en el 5c; tras la decisión de hoy, también
   cabe allí.
4. **Hay que retocar `fuentes-de-datos.md` §1.1**, que todavía dice que se excluye «cualquier
   fuente … CC-BY». No lo edito yo; lo hará quien aplique la decisión. Las fuentes rechazadas solo
   por la licencia pueden volver a estudiarse: Echap `stalkerware-indicators` (CC-BY, versión sin
   confirmar), Volexity y WithSecure (BSD-2). AdAway sigue fuera: su cabecera dice «CC Attribution
   3.0» (§4.2.4).
5. **La pantalla «Licencias» de la app** es obligatoria según el §8.2 del diseño v1, pero no la he
   encontrado en el código de `android/app/src/main`. Para BSD, ISC y CC-BY es **condición** que
   exista antes de publicar un APK que lleve datos con esas licencias (§4.1).

## 2. Hechos y premisas

1. **Flujo de los datos** (`docs/formats.md`; §8.4 del diseño v1):
   - un flujo de GitHub Actions descarga cada fuente una vez al día;
   - **transforma** los datos: normaliza los dominios, deduplica, resta `never-block` y
     `hashes-allow`, resta la NorwegianList de `durablenapkin-scam`, combina varias fuentes en
     una lista por categoría y la compila a los formatos binarios KFL2 o KHS1;
   - **firma** el manifiesto (Ed25519) y **publica** en GitHub Releases las listas, el manifiesto
     y `NOTICE.txt`. Las notas de la release dicen que las listas derivan de fuentes de terceros,
     cada una con su licencia, y enlazan `NOTICE` y `fuentes-de-datos.md`;
   - el manifiesto lleva, por lista, `sources: [{name, url, license}]`. La app lo usa para mostrar
     la fuente y la licencia;
   - el APK lleva una instantánea de las listas. La app descarga las nuevas solo de GitHub, las
     verifica y las guarda en su almacenamiento privado;
   - el repositorio no guarda los datos de terceros descargados.
2. **Calificación jurídica.** Publicar las listas compiladas y el APK es **distribuir** y
   **poner a disposición del público** («Share», en la terminología de CC) una parte sustancial
   de cada base de datos de origen. Los ficheros KFL2/KHS1 y el APK son una «forma binaria» en el
   sentido de las licencias BSD.
3. **Ánimo de lucro.** El proyecto no tiene ánimo de lucro. Pero publica bajo Apache-2.0 y no
   puede impedir que terceros usen las listas con fines comerciales. Por eso nunca sirve una fuente
   que prohíba el uso comercial, aunque el proyecto no lo tenga (criterio ya aplicado a abuse.ch).
4. **Hipótesis asumidas.** El titular reside en España. Las fuentes pueden estar en cualquier
   país. No hay contrato firmado con ninguna fuente: solo licencias públicas y condiciones de uso
   de sus webs.

## 3. Normativa y verificación en fuente

**Textos de licencia leídos hoy (2026-12-10), en su fuente primaria:**

| Texto | URL | Qué se verificó |
|---|---|---|
| CC BY 4.0, texto legal (txt y html) | `https://creativecommons.org/licenses/by/4.0/legalcode.txt` y `…/legalcode.en` | §1(a), (c), (d) y (j); §2(a)(4), §2(a)(5)(A) y (B), §2(a)(6), §2(b); §3(a)(1)–(4); §4; §6(a)–(b) |
| CC BY 3.0 *unported* | `https://creativecommons.org/licenses/by/3.0/legalcode.txt` | §4(a) (medidas tecnológicas y condiciones adicionales), §4(b) (crédito), §4(c) |
| CC BY 3.0 España | `https://creativecommons.org/licenses/by/3.0/es/legalcode.es` | renuncia expresa al derecho *sui generis* y no aplicación de §4.a y §4.b a lo protegido solo por ese derecho |
| FAQ de Creative Commons | `https://creativecommons.org/faq/` | *sui generis* en 3.0 frente a 4.0; DRM y sitios con contraseña; terminación y rehabilitación en 30 días; indicar modificaciones; datos fácticos |
| BSD-2-Clause, BSD-3-Clause, ISC, Unlicense | `https://raw.githubusercontent.com/spdx/license-list-data/main/text/<id>.txt` | texto canónico SPDX |
| Unlicense en la OSI | `https://opensource.org/license/unlicense` | aprobada el 12 de junio de 2020 |
| Unlicense según la FSF | `https://www.gnu.org/licenses/license-list.html#Unlicense` | «dedicated to the public domain to the fullest extent permitted by law, and also comes with an additional lax license that helps cover any cases where the dedication is inadequate» |
| Políticas de uso aceptable de GitHub | `https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies` | §4 («excessive automated bulk activity») y §9 (uso excesivo) |

**Normas españolas leídas hoy en boe.es:**

- Real Decreto Legislativo 1/1996 (TRLPI), texto consolidado `BOE-A-1996-8930`: art. 12 (bases
  de datos como obra); art. 14 (derechos morales «irrenunciables e inalienables»); art. 43
  (transmisión *inter vivos*); arts. 133 a 137 (derecho *sui generis*: objeto, usuario
  legítimo, excepciones, quince años, salvaguarda del derecho contractual y de la protección de
  datos); art. 196 (medidas tecnológicas eficaces; en la numeración vigente tras la Ley 2/2019);
  art. 203 (beneficiarios del derecho *sui generis*: fabricantes nacionales o residentes en la UE).
- Ley 17/2001, de Marcas, texto consolidado `BOE-A-2001-23093`: art. 34.2 (uso «en el tráfico
  económico») y art. 37.1.c) y 37.2 (uso referencial conforme a las prácticas leales; redacción
  del RDL 23/2018).

**Normas citadas sin releer hoy su texto íntegro** (citas de uso habitual en dictámenes anteriores
del proyecto; vigencia no reverificada hoy): Directiva 96/9/CE (bases de datos), arts. 7 y 11;
Directiva 2001/29/CE, art. 6; Reglamento (UE) 2016/679 (RGPD), arts. 2.2.c), 4.1, 6.1.f), 10, 14.5.b)
y 21 y considerando 49; LO 1/1982 (honor); Ley 3/1991 de Competencia Desleal, arts. 2 y 9;
Reglamento (UE) 2017/1001, art. 14; Código Civil, arts. 1255 y 1902; Reglamento (CE) 593/2008
(Roma I), art. 4.

**Jurisprudencia citada (solo la que consta):**

- TJUE, 9-11-2004, C-203/02, *British Horseracing Board*: el derecho *sui generis* protege la
  inversión en obtener, verificar o presentar los datos, no la inversión en crearlos.
- TJUE, 19-12-2013, C-202/12, *Innoweb*, y 3-6-2021, C-762/19, *CV-Online*: extracción y
  reutilización por agregadores y motores de búsqueda especializados.
- TJUE, 15-1-2015, C-30/14, *Ryanair v PR Aviation*, ECLI:EU:C:2015:10: si una base de datos no
  está protegida ni por derecho de autor ni por derecho *sui generis*, la Directiva 96/9/CE no
  impide que su titular limite su uso por contrato (condiciones de la web). ECLI comprobado solo
  en fuente secundaria: **por confirmar en CURIA**.
- TJUE, 19-10-2016, C-582/14, *Breyer*, y 6-11-2003, C-101/01, *Lindqvist*: datos personales
  identificables indirectamente; la publicación en internet no es una actividad doméstica.

**No he encontrado jurisprudencia española ni del TJUE sobre la Unlicense ni sobre la aplicación
de una licencia CC a listas de bloqueo.** Lo que se dice sobre ellas es criterio de este despacho.

## 4. Análisis

### 4.1 Qué exige cada licencia y dónde va el aviso

**Premisa común.** Las licencias BSD, ISC y Unlicense hablan de «software». Aplicadas a una lista
de dominios o de hashes, la primera duda es si cubren los datos. El criterio del proyecto (dudas
sobre AdGuard, 2026-12-06) es exigir que la licencia **conste aplicada a los propios datos**: el
LICENSE de un repositorio que solo publica datos, la cabecera del fichero o una declaración del
README (como el «These are licensed under the permissive BSD two-clause license» de ESET). Si el
LICENSE solo cubre los *scripts* de un repositorio mixto, la fuente es dudosa y no se usa.

**Transformaciones.** Normalizar, deduplicar, restar listas, combinar y compilar a binario no
cambia la licencia de los datos. Ninguna de estas licencias prohíbe modificar. Solo CC-BY-4.0
obliga a **decir** que se ha modificado (§4.2.1). La lista combinada es una base de datos del
proyecto (Apache-2.0, para la parte propia) que **contiene** datos de terceros, que siguen bajo su
licencia. Eso ya dice `NOTICE`.

| Licencia | Qué exige al redistribuir (forma binaria: KFL2/KHS1 y APK) | Dónde debe estar |
|---|---|---|
| **BSD-2-Clause** | Cláusula 2: «reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution». Es el **texto completo**, no basta un enlace. | `NOTICE` (repositorio, `NOTICE.txt` de la release y dentro del APK) y pantalla «Licencias». README: crédito breve (nombre, licencia, enlace). Ficha en `fuentes-de-datos.md`. Manifiesto: `license: "BSD-2-Clause"`. |
| **BSD-3-Clause** | Lo mismo que BSD-2, y además la cláusula 3: no usar el nombre del titular ni de los colaboradores «to endorse or promote products derived from this software without specific prior written permission». | Igual que BSD-2. Además, el nombre del titular solo aparece en la atribución, nunca en la web, la ficha de F-Droid, las capturas ni la promoción de EgtKorin, y con la frase de no aval que ya usa `NOTICE`. |
| **ISC** | «provided that the above copyright notice and this permission notice appear in all copies». Es la fórmula más estricta: **todas las copias**. No exige reproducir la exención de garantía, pero es prudente hacerlo. | Igual que BSD-2. Como un fichero KFL2 no admite texto, la condición se cumple porque cada release publica `NOTICE.txt` junto a las listas, el APK lleva `NOTICE` dentro y la app lo muestra. Si algún día se publica una lista sin release (por ejemplo, en otro espejo), tiene que ir acompañada de `NOTICE.txt`. |
| **Unlicense** | Nada. La atribución es de cortesía. | `NOTICE` y README como cortesía (ya se hace con ShadowWhisperer). Ficha en `fuentes-de-datos.md`. Manifiesto: `license: "Unlicense"`. |
| **CC-BY-4.0** | §3(a)(1): (A) conservar, si el licenciante los aporta, el nombre del creador (o el seudónimo que pida), el aviso de copyright, el aviso de la licencia, el aviso de la exención de garantías y el URI del material; (B) **indicar que se ha modificado** y conservar las indicaciones de modificaciones anteriores; (C) indicar que el material está bajo CC BY 4.0 y dar el texto o el enlace de la licencia. El §3(a)(2) permite cumplir «in any reasonable manner based on the medium», incluso con un enlace a una página que contenga esa información. | `NOTICE` (con la nota de modificación, §4.2.1), pantalla «Licencias», README, ficha en `fuentes-de-datos.md`, manifiesto (`license: "CC-BY-4.0"`, `url` de la fuente) y **notas de la release** (frase de modificación, §4.2.1). |

**Sobre la pantalla de la app.** Para BSD e ISC, la «documentación u otros materiales» que
acompañan al APK son `NOTICE` dentro del APK y la pantalla «Licencias». Para CC-BY, la pantalla es
el sitio más razonable para el usuario final. Por eso, **antes de publicar un APK con datos BSD,
ISC o CC-BY, la pantalla «Licencias» debe existir y mostrar `NOTICE` completo** (§8.2 del diseño
v1). Hasta entonces, esas fuentes pueden ir en las listas de la release (que llevan `NOTICE.txt`),
pero no en la instantánea del APK.

**Datos que descargue la app directamente de la fuente**, sin pasar por el canal (posible en el
Plan 5c): la app no redistribuye, así que la atribución no es obligatoria para BSD ni para ISC, ni
para CC-BY. Aun así, se mantiene en la pantalla «Licencias» y en `NOTICE` por coherencia, y por
el §8.4 del diseño (mostrar fuente y licencia).

### 4.2 CC-BY-4.0

#### 4.2.1 Indicar los cambios

- **Qué dice.** §3(a)(1)(B): «indicate if You modified the Licensed Material and retain an
  indication of any previous modifications». A diferencia de la 3.0, en la 4.0 se exige aunque no
  haya obra derivada. La FAQ de CC dice que los cambios triviales (una errata, el tamaño de letra)
  no hace falta indicarlos. Convertir el formato (§2(a)(4)) no produce material adaptado.
- **Aplicación.** Restar dominios (`never-block`, correcciones, NorwegianList) y combinar con otras
  listas **no** es trivial: cambia el contenido. **Criterio prudente: indicar siempre la
  modificación.**
- **Texto propuesto para `NOTICE`**, detrás del crédito de cada fuente CC-BY-4.0:

  ```text
  - <Nombre de la fuente> by <creador o seudónimo que pida>, <aviso de copyright si lo hay> -
    <URI del material> - licensed under CC BY 4.0
    (https://creativecommons.org/licenses/by/4.0/). Provided "as is", without warranties; see the
    licence, section 5.
    Modified by EgtKorin: entries normalised, deduplicated, filtered (EgtKorin allow-lists and
    corrections) and merged with other lists, then compiled to the EgtKorin binary list format.
    No cooperation, partnership or endorsement by <licenciante> is implied.
  ```

- **Notas de la release.** Cuando entre la primera fuente CC-BY, `publish_lists.py` debe añadir a
  las notas una frase como «Lists are modified versions of the listed sources (normalised,
  deduplicated, filtered and merged); see NOTICE». Así, quien descargue solo la release ve la
  modificación (§3(a)(2): enlace a un recurso con la información).
- **Si la fuente ya trae indicaciones de modificaciones anteriores** (por ejemplo, «based on X»),
  se copian en `NOTICE`.

#### 4.2.2 Sin restricciones a los destinatarios ni medidas tecnológicas: §2(a)(5)(B)

- **Texto exacto** (§2(a)(5)(B), no (C)): «You may not offer or impose any additional or different
  terms or conditions on, or apply any Effective Technological Measures to, the Licensed Material
  if doing so restricts exercise of the Licensed Rights by any recipient of the Licensed
  Material». Las «Effective Technological Measures» son las que no se pueden eludir sin autoridad
  según las leyes que aplican el art. 11 del Tratado OMPI sobre Derecho de Autor (§1(d)). En
  España: art. 196 TRLPI (art. 6 Directiva 2001/29/CE).
- **La firma Ed25519 no es una medida tecnológica restrictiva.** Firmar no cifra ni impide copiar,
  modificar ni redistribuir. Solo permite comprobar quién publicó el fichero y que no ha cambiado.
  No controla el acceso a la obra ni impide ningún acto (art. 196.3 TRLPI). Cualquiera puede
  descargar el manifiesto y las listas, leerlos, modificarlos y redistribuirlos sin la clave.
- **El almacenamiento privado de la app tampoco infringe la cláusula**, por tres razones: (a) el
  proyecto no aplica la restricción «al material» para impedir su reutilización: es el aislamiento
  normal de Android para todas las apps; (b) las **mismas** listas están siempre en GitHub
  Releases, públicas y sin cifrar, y el material de origen sigue en su URL, de modo que ningún
  destinatario pierde la posibilidad de ejercer los derechos; (c) la FAQ de CC dice que limitar
  quién accede no está prohibido mientras no se impida a los destinatarios autorizados ejercer los
  derechos, y que convertir el material a un formato difícil de usar o propio de una plataforma
  tampoco lo está. Lo mismo vale para el formato binario KFL2, cuya clave SipHash cambia en cada
  compilación: es una optimización, no una protección.
- **Condiciones para que siga siendo así:**
  1. Las listas que lleven datos CC-BY se publican **siempre** sin cifrar y sin necesidad de
     registro en un sitio público (hoy, GitHub Releases), junto con `NOTICE.txt`.
  2. La app **nunca** cifra las listas para impedir su extracción, ni aplica a la APK ninguna
     medida que impida copiar los ficheros con fines de reutilización. Si algún día se distribuye
     por una tienda que impone DRM a los ficheros (F-Droid no lo hace), habrá que revisarlo antes.
  3. **Sin condiciones añadidas.** El futuro «Aviso legal / Condiciones de uso» (§8.7 del diseño
     v1, Plan 6) y cualquier texto del proyecto no pueden prohibir copiar, extraer ni
     redistribuir las listas. Deben incluir una salvedad: «Los datos de terceros incluidos en las
     listas se rigen por sus propias licencias, indicadas en `NOTICE`; nada de este aviso limita
     los derechos que esas licencias conceden». La exención de garantías del proyecto no
     restringe ningún derecho y es compatible.
  4. La licencia Apache-2.0 del proyecto («Adapter's License») cubre solo la aportación propia y no
     impide a nadie cumplir CC-BY (§3(a)(4)). Para que no haya dudas, `NOTICE` y el README dicen
     que los datos de terceros conservan su licencia.

#### 4.2.3 El derecho *sui generis* en la UE

- **Qué es.** El fabricante de una base de datos con inversión sustancial en la obtención,
  verificación o presentación de su contenido puede prohibir la extracción y reutilización de la
  totalidad o de una parte sustancial (art. 7 Directiva 96/9/CE; art. 133 TRLPI), durante quince
  años que se renuevan con cada modificación sustancial (art. 136 TRLPI). Solo lo tienen los
  fabricantes nacionales o residentes en la UE (art. 203 TRLPI; art. 11 Directiva 96/9/CE). La
  inversión en **crear** los datos no cuenta (C-203/02, *BHB*). Una lista de phishing mantenida
  por investigadores que verifican cada dominio sí suele tener inversión en verificación.
- **CC-BY-4.0 lo licencia de forma expresa.** El §1(c) incluye los «Sui Generis Database Rights»
  en los derechos licenciados. El §4(a) autoriza a «extract, reuse, reproduce, and Share all or a
  substantial portion of the contents of the database». El §4(c) exige cumplir las condiciones de
  atribución del §3(a) si se comparte «all or a substantial portion». El canal diario extrae y
  publica la lista entera: **la atribución es obligatoria**, aunque cada dominio suelto sea un
  dato sin protección.
- **§4(b).** Si se incluye una parte sustancial en una base de datos sobre la que el proyecto tiene
  derecho *sui generis* (la lista combinada), esa base (no sus contenidos) es «Adapted Material».
  No tiene compartir igual: basta con cumplir el §3(a) y con que la licencia del proyecto no impida
  a otros cumplirlo.
- **Cuando la base no está protegida** (fabricante fuera de la UE, o inversión solo en crear los
  datos), los datos fácticos pueden no tener ningún derecho de exclusiva. Aun así, **se cumple la
  licencia igual**: (a) no siempre se puede saber dónde reside el fabricante ni cómo se hizo la
  lista; (b) la licencia y las condiciones de la web pueden obligar por contrato
  (C-30/14, *Ryanair*); (c) atribuir cuesta muy poco.

#### 4.2.4 Versión 3.0, *unported* y versiones adaptadas a un país

| Aspecto | CC BY 4.0 | CC BY 3.0 *unported* | CC BY 3.0 adaptada a un país de la UE (p. ej. España) |
|---|---|---|---|
| Derecho *sui generis* | Licenciado expresamente (§4) | **No licenciado.** La FAQ de CC dice que «a licensee may need separate permission» si solo entra en juego ese derecho | El licenciante **renuncia** a él (CC BY 3.0 ES, cl. 3, verificado) |
| Indicar cambios | Siempre (§3(a)(1)(B)) | Solo en obras derivadas («adaptations», §4(b)(iv)) | Igual que la 3.0 |
| Medidas tecnológicas y condiciones añadidas | Prohibidas si restringen (§2(a)(5)(B)) | Prohibidas (§4(a)) | Igual |
| Incumplimiento | Rehabilitación automática si se corrige en 30 días desde que se descubre (§6(b)) | **Sin rehabilitación automática**: hace falta permiso expreso del licenciante | Igual que la 3.0 |
| Ley y tribunales | No fija | No fija | Algunas adaptaciones fijan ley o tribunales (FAQ de CC) |
| Derechos morales | No licenciados; renuncia limitada (§2(b)(1)) | Cláusula de integridad (§4(c)) | Reserva de los derechos morales irrenunciables |

**Criterio.** La regla general solo admite **CC BY 4.0 internacional** (o sus traducciones
oficiales, que CC declara equivalentes). Una fuente bajo 3.0 *unported* o anterior **se rechaza**:
en la UE el canal diario explota justo el derecho que esa versión no licencia, y un error de
atribución haría perder la licencia sin poder corregirlo. Una adaptación de la UE a la 3.0 es
técnicamente mejor (renuncia al derecho *sui generis*), pero añade diferencias nacionales y sigue
sin rehabilitación automática: **solo con decisión nominativa del usuario**, tras leer esa
adaptación concreta. En ambos casos la mejor salida es pedir al mantenedor que publique bajo
CC BY 4.0 o CC0. Por eso **AdAway (CC Attribution 3.0) sigue rechazada.**

#### 4.2.5 Otras cláusulas de CC-BY-4.0 que hay que tener presentes

- **§2(a)(6), sin aval:** nunca se presenta al licenciante como socio o avalista. Esto ya se cumple
  con la frase de no aval que usa `NOTICE`.
- **§3(a)(3):** si el licenciante pide que se retire su crédito, se retira «to the extent reasonably
  practicable». Se gestiona por el canal de *issues*.
- **§2(b)(2):** la licencia no cubre marcas. El nombre del licenciante solo se usa para atribuir
  (§4.4.4).
- **§6:** si se descubre un incumplimiento (por ejemplo, una release sin la nota de modificación),
  hay **30 días** para corregirlo y recuperar la licencia de forma automática. Procedimiento: el
  mismo día se abre un *issue*, se corrige `NOTICE` o las notas y se republica.

### 4.3 La Unlicense en España y en la UE

1. **La dedicación al dominio público no surte efecto en España.** Los derechos morales son
   «irrenunciables e inalienables» (art. 14 TRLPI). La obra solo pasa al dominio público cuando se
   extinguen los derechos de explotación (art. 41 TRLPI), no por la voluntad del autor. El segundo
   párrafo de la Unlicense («dedicate any and all copyright interest … to the public domain»)
   funciona, como mucho, como una promesa de no ejercer los derechos.
2. **No tiene una cláusula subsidiaria expresa** como la de CC0-1.0 (cl. 3), que dice qué pasa si
   la renuncia no es válida. Pero su **primer párrafo es una concesión autónoma**: «Anyone is free
   to copy, modify, publish, use, compile, sell, or distribute this software … for any purpose,
   commercial or non-commercial, and by any means». La FSF la lee así: «an additional lax license
   that helps cover any cases where the dedication is inadequate». En Derecho español vale como
   una licencia no exclusiva, gratuita y general (art. 1255 CC). Ese primer párrafo hace el papel
   de cláusula subsidiaria, aunque de forma menos completa que CC0. La OSI la aprobó en 2020.
3. **Zonas grises:**
   - **Plazo y territorio (art. 43.2 TRLPI).** Sin mención, una cesión se limita a cinco años y al
     país donde se hace. La concesión del primer párrafo no fija plazo, aunque la frase de la
     dedicación dice «in perpetuity». **A juicio de este despacho**, el art. 43 está pensado para
     cesiones negociadas y no encaja con una licencia pública dirigida a «anyone» y «by any means».
     Además, la ley del contrato de licencia será normalmente la de la residencia del licenciante
     (art. 4 Roma I), no la española. Riesgo bajo, pero no resuelto por los tribunales. El mismo
     argumento vale para MIT, BSD e ISC.
   - **Derecho *sui generis*.** La Unlicense habla de «copyright interest» y de «software». No
     menciona el derecho del fabricante de bases de datos. La concesión «copy … distribute … by any
     means» abarca, por su sentido, la extracción y reutilización, pero no lo dice. Solo importa si
     el mantenedor reside en la UE (art. 203 TRLPI) y la lista tiene inversión sustancial en
     verificación. Ya está señalado como riesgo residual en `fuentes-de-datos.md` §4.6.
4. **Veredicto: aceptable, con condiciones.**
   - (a) La Unlicense debe constar aplicada a los propios datos.
   - (b) El mantenedor debe declarar que la lista es suya y que no incorpora listas ajenas.
   - (c) Atribución de cortesía en `NOTICE` y en el README. Respeta la paternidad (art. 14.3.º
     TRLPI) y reduce aún más el riesgo moral.
   - (d) Si hay una alternativa equivalente bajo CC0, se prefiere CC0.
   - (e) Si el mantenedor reside en la UE y la lista es grande, se le pide de forma opcional una
     declaración CC0 o una frase que cubra los derechos sobre bases de datos.
   - (f) La revisión semestral (`fuentes-de-datos.md` §4.3) incluye este punto.

### 4.4 Riesgos que no dependen de la licencia

#### 4.4.1 Condiciones de uso del sitio

- **Las condiciones obligan como contrato**, aunque la licencia sea libre, y aunque los datos no
  tengan ningún derecho de exclusiva (C-30/14, *Ryanair*; art. 137 TRLPI). Es lo que pasó con
  abuse.ch: el sitio impone autenticación, uso no comercial y prohibición de obras derivadas, y
  reserva la minería de datos.
- **Criterio:** se rechaza la fuente si las condiciones del sitio desde el que se descarga:
  - (a) prohíben la descarga automatizada, los *scripts* o el *scraping*;
  - (b) limitan el uso comercial o exigen una suscripción para él (el proyecto no puede impedir
    el uso comercial que hagan terceros con su salida Apache-2.0);
  - (c) prohíben redistribuir u obras derivadas;
  - (d) reservan la minería de textos y datos (art. 4.3 Directiva (UE) 2019/790);
  - (e) exigen una cuenta o una clave;
  - (f) contradicen la licencia declarada en el repositorio.
  Si la licencia dice una cosa y las condiciones otra, manda la más restrictiva.
- **GitHub.** Descargar un fichero *raw* una vez al día por fuente no es la «excessive automated
  bulk activity» de las políticas de uso aceptable de GitHub (§4 y §9). Se mantiene esa
  frecuencia y no se añaden reintentos agresivos.

#### 4.4.2 Datos personales dentro de las listas

- **Un dominio puede ser un dato personal** si identifica, directa o indirectamente, a una persona
  física: `nombreapellido.es`, un blog personal, o un subdominio con un nombre (art. 4.1 RGPD;
  C-582/14, *Breyer*). Las URL completas son aún más arriesgadas, porque las rutas y los
  parámetros pueden llevar correos o identificadores.
- **El proyecto es responsable del tratamiento de lo que publica.** Publicar la lista en internet
  no es una actividad doméstica (art. 2.2.c) RGPD; C-101/01, *Lindqvist*).
- **Base jurídica:** interés legítimo (art. 6.1.f) RGPD). El considerando 49 cita de forma expresa
  la seguridad de las redes y de la información, incluido impedir la distribución de código
  malicioso.
- **Información:** esfuerzo desproporcionado para avisar a cada titular (art. 14.5.b) RGPD), con
  información pública en la política de privacidad (Plan 6). **Oposición** (art. 21 RGPD) por el
  canal de reclamación.
- **Zona gris (art. 10 RGPD).** Aparecer en una lista de phishing podría leerse como un dato
  relativo a infracciones. Se mitiga con la redacción neutra («figura en la lista X»), que no
  atribuye un delito a nadie, y con la corrección rápida.
- **Condiciones:**
  - solo dominios o hashes: nunca URL con ruta o parámetros, WHOIS, correos, nombres ni teléfonos
    (la CallShield ya se rechazó por esto);
  - una petición de oposición de una persona física se atiende añadiendo el dominio a
    `never-block` en la siguiente compilación, si no hay un motivo de seguridad claro y actual;
  - la ficha de la fuente anota si la lista contiene, por su naturaleza, dominios de particulares.

#### 4.4.3 Difamación: un dominio legítimo listado como phishing

- **Riesgo.** El titular de un dominio legítimo puede alegar intromisión en su honor (LO 1/1982,
  art. 7.7, imputación de hechos que lesionan la dignidad o la reputación), con indemnización
  (art. 9.3 LO 1/1982), o responsabilidad extracontractual (art. 1902 CC). La jurisprudencia
  constitucional reconoce el honor de las personas jurídicas en su dimensión de reputación
  (referencia exacta por confirmar). La vía de la competencia desleal (art. 9 LCD, denigración)
  exige un acto en el mercado con fines concurrenciales (art. 2 LCD), lo que es dudoso en un
  proyecto sin ánimo de lucro, pero no imposible si el proyecto creciera.
- **Qué mitiga y por qué** (textos ya fijados en los dictámenes de 2026-12-04 y 2026-12-09 y en el
  diseño del Plan 5c):
  1. **Afirmación verdadera y atribuida.** «Bloqueado porque figura en la lista X (fuente, fecha)»
     o «coincide con una lista de phishing denunciado» es un hecho cierto y comprobable sobre la
     lista, no una afirmación propia sobre el sitio. Se acerca a la doctrina del «reportaje
     neutral» (referencia por confirmar), aunque no es exactamente un medio de comunicación.
  2. **Límite honesto** siempre visible: la app solo conoce lo que dicen sus listas y puede
     equivocarse. Reduce la impresión de que EgtKorin «certifica» que un sitio es fraudulento.
  3. **Heurísticas como «Precaución»**, nunca «phishing» (anti-objetivo del Plan 5c §4).
  4. **«Permitir este dominio»** siempre disponible.
  5. **Canal de corrección** (`fuentes-de-datos.md` §4.2 y §4.7): el dominio se añade a
     `never-block` en la siguiente compilación y se remite al reclamante a la fuente. Es lo que más
     reduce la indemnización: corregir rápido demuestra diligencia y corta el daño.
  6. **Diligencia en la elección de la fuente:** se prefieren las mantenidas, con su propio canal
     de corrección y con una tasa de error razonable. Las abandonadas se retiran (18 meses).
- **Condición nueva para fuentes de phishing:** la ficha anota cómo pide la fuente las
  correcciones. Si no tiene ningún canal, la fuente es dudosa.

#### 4.4.4 Marcas en la lista de marcas del comprobador (Plan 5c)

- **La lista la escribe el proyecto** (Apache-2.0): nombres de marcas y sus dominios oficiales. No
  entra en esta ampliación, porque no es una fuente de terceros. Si algún día se toma de terceros,
  pasa por la lista de control del §6.
- **Uso referencial permitido.** El art. 37.1.c) LM y el art. 14 del Reglamento (UE) 2017/1001
  permiten usar la marca «a efectos de designar productos o servicios como correspondientes al
  titular de esa marca o de hacer referencia a los mismos», si es conforme a las prácticas leales
  (art. 37.2 LM). Detectar «paypal» en un dominio que no es de PayPal y decirlo es exactamente
  referirse a la marca de su titular. Además, un proyecto gratuito y sin ánimo de lucro difícilmente
  usa la marca «en el tráfico económico» (art. 34.2 LM), aunque no conviene contar con ello.
- **Prácticas leales (condiciones):**
  - (a) solo el nombre en texto plano: sin logotipos, colores ni tipografías;
  - (b) la señal dice «el dominio contiene el nombre de una marca conocida pero no es uno de sus
    dominios conocidos», nunca que la marca esté implicada ni que avale nada (Plan 5c §4);
  - (c) los dominios oficiales se verifican en la web del propio titular, con URL y fecha, como en
    las firmas de rastreadores;
  - (d) ninguna marca en el nombre, el icono, la ficha de F-Droid ni la promoción de EgtKorin;
  - (e) si un titular pide salir de la lista o corregir sus dominios, se atiende por el canal de
    *issues*.

## 5. Veredicto y texto nuevo de la viñeta

### 5.1 Veredicto por licencia

- **BSD-2-Clause: aceptar con condiciones** (texto completo en `NOTICE` y en «Licencias»; la
  licencia debe cubrir los datos). La excepción nominativa de ESET pasa a estar cubierta por la
  regla general, pero su ficha y sus condiciones no cambian.
- **BSD-3-Clause: aceptar con condiciones** (lo de la BSD-2, más no usar el nombre del titular
  para promocionar).
- **ISC: aceptar con condiciones** (aviso en todas las copias: `NOTICE.txt` en cada release y
  `NOTICE` en el APK).
- **Unlicense: aceptar con condiciones** (§4.3.4).
- **CC-BY-4.0: aceptar con condiciones** (§4.2): solo la versión internacional 4.0, con
  atribución completa, indicación de cambios, enlace a la licencia, sin aval, sin condiciones ni
  medidas añadidas y retirada del crédito si se pide. **CC-BY-3.0 y anteriores, *unported* o
  adaptadas a un país: no**, salvo decisión nominativa.

### 5.2 Texto exacto para sustituir la viñeta «Datos (listas y bases)» del §5

```markdown
  - **Datos (listas y bases)**: solo datos creados por el proyecto (Apache-2.0) o
    datos de terceros cuya licencia, aplicada a los propios datos (LICENSE del
    repositorio o sitio que solo los publica, cabecera del fichero o declaración
    expresa del README), sea una de estas: MIT, Apache-2.0, BSD-2-Clause,
    BSD-3-Clause, ISC, CC-BY-4.0 (solo la versión internacional 4.0; no la 3.0
    ni anteriores, ni versiones adaptadas a un país), CC0-1.0, Unlicense o
    dominio público (ampliación decidida por el usuario el 2026-12-10). **Siguen
    excluidas** las licencias con copyleft o compartir igual y las que limitan el
    uso: GPL, LGPL, AGPL, MPL, EPL, CC-BY-SA, ODbL, y cualquier cláusula NC
    (no comercial) o ND (sin obras derivadas). **Una licencia admitida no aprueba
    ninguna fuente**: antes de entrar en `data/sources.json` o en la app, cada
    fuente necesita su propia ficha en `docs/legal/fuentes-de-datos.md` con la
    comprobación registrada (fecha, URL de la licencia y de las condiciones de
    uso del sitio, procedencia de los datos, mantenimiento, canal de
    correcciones y veredicto del abogado), y se rechaza si las condiciones del
    sitio prohíben la descarga automatizada, el uso comercial o la
    redistribución, o si incorpora datos de una fuente no admitida. La
    atribución que exija cada licencia va en `NOTICE` (también como
    `NOTICE.txt` en cada release y dentro del APK), en la pantalla «Licencias» y
    en `README.md`; con CC-BY-4.0, además, se indica que los datos se han
    modificado y no se imponen condiciones ni medidas técnicas que impidan a los
    destinatarios ejercer los derechos de la licencia. **Excepción nominativa**
    (decisión del usuario, 2026-12-04): la licencia propia de la Lista de
    advertencias de CERT Polska (cualquier uso, incluso comercial; sin
    compartir igual). Los datos de ESET `malware-ioc` (BSD-2-Clause), excepción
    nominativa del 2026-12-04, quedan cubiertos por la regla general desde el
    2026-12-10, con su ficha y condiciones. Cualquier otra licencia o fuente
    fuera de esta lista necesita su propia decisión del usuario. Dictámenes:
    `docs/legal/fuentes-de-datos.md` y
    `docs/legal/dictamenes/2026-12-10-ampliacion-licencias-de-datos.md`.
```

**Cambios relacionados que hará quien aplique la decisión** (no los hago yo):

1. `fuentes-de-datos.md` §1.1: sustituir la lista cerrada y la exclusión de «CC-BY» por una
   remisión a la viñeta nueva y a este dictamen.
2. §8.4 del diseño v1 (tabla de fuentes): la fila «Excluidas» no cambia. StevenBlack sigue fuera
   porque incorpora fuentes CC BY-NC-SA.
3. Diseño del Plan 5c §6: añadir CC-BY-4.0 a la lista de licencias, con remisión a la viñeta.
4. `publish_lists.py`: frase de modificación en las notas de la release cuando entre la primera
   fuente CC-BY (§4.2.1).
5. Aviso legal (Plan 6): salvedad sobre los datos de terceros (§4.2.2, condición 3).

## 6. Lista de control para cada fuente nueva

Se rellena en la ficha de `fuentes-de-datos.md`, con la URL y la fecha de cada comprobación. Si
cualquier punto queda en duda, la fuente es **dudosa — no usar**.

1. **Licencia.** Leer LICENSE, la cabecera del fichero y el README en la rama por defecto
   (`git ls-remote --symref`). Anotar el identificador SPDX exacto y la **versión** (CC: 4.0
   internacional).
2. **Ámbito.** Comprobar que la licencia cubre los **datos**, no solo el código.
3. **Lista admitida.** Comprobar que la licencia está en la viñeta del §5. Si no lo está, se
   rechaza o se pide una decisión nominativa al usuario.
4. **Procedencia.** Comprobar que el mantenedor declara que los datos son suyos y qué fuentes
   usa. Leer los *scripts* y la CI que alimentan la lista. Medir el solapamiento con cualquier
   lista citada (*nemo dat*). Si incorpora una fuente no admitida o sin declarar, se rechaza.
5. **Condiciones del sitio.** Leer las condiciones de uso de la web desde la que se descarga.
   Rechazar si prohíben la descarga automatizada, el uso comercial o la redistribución, si exigen
   cuenta o clave, o si reservan la minería de datos.
6. **Contenido.** Comprobar que el contenido encaja en un `kind` y un `format`, que las entradas
   son de verdad maliciosas o de la categoría declarada, y que no hay datos personales más allá
   del dominio. Hacer un recuento.
7. **Mantenimiento.** Último *commit*. Si pasan 18 meses sin actualizar, la fuente se retira.
8. **Correcciones.** Anotar el canal de correcciones de la fuente (necesario para phishing y
   malware).
9. **Atribución.** Redactar la línea de `NOTICE`: texto completo para BSD e ISC; crédito, enlace a
   la licencia, nota de modificación y frase de no aval para CC-BY. Añadir el crédito breve al
   README. Comprobar que la pantalla «Licencias» lo muestra antes de que los datos entren en el
   APK.
10. **Manifiesto y `sources.json`.** Rellenar `name`, `url` y `license` (SPDX) con un `legal` que
    enlace a la ficha.
11. **Marcas.** Usar el nombre de la fuente solo para atribuir: sin logotipos y sin aval.
12. **Registro.** Escribir la ficha con el veredicto («aprobada», «aprobada con condiciones»,
    «dudosa — no usar» o «rechazada») y la fecha, y añadirla a la revisión semestral.

## 7. Riesgos residuales

| Riesgo | Probabilidad | Impacto | Mitigación |
|---|---|---|---|
| Atribución CC-BY incompleta (falta la nota de modificación en una release) | Media | Medio: terminación de la licencia, corregible en 30 días | Plantilla de `NOTICE` (§4.2.1), comprobación en la lista de control y procedimiento de 30 días |
| Licencia BSD/ISC/Unlicense que en realidad solo cubre el código | Baja | Medio | Punto 2 de la lista de control |
| Unlicense: dedicación ineficaz en España y art. 43 TRLPI | Baja | Bajo | Concesión autónoma del primer párrafo; preferir CC0; revisión semestral |
| Condiciones del sitio que cambian después de aprobar la fuente | Media | Medio | Revisión semestral; suspensión inmediata si cambian |
| Dominio legítimo listado por error | Media | Medio | Textos neutros, límite honesto, «Permitir», canal de corrección |
| Datos personales en listas | Baja | Medio | Solo dominios; oposición atendida por el canal |
| Marca en la lista de marcas | Baja | Bajo | Uso referencial con prácticas leales |

## 8. Límites

- Basado en los textos de licencia y en las normas leídos hoy (§3). Las normas marcadas como no
  releídas y las dos referencias «por confirmar» deben comprobarse antes de citar este dictamen
  fuera del proyecto.
- No he evaluado ninguna fuente concreta. La pantalla «Licencias» no se ha visto funcionar en un
  dispositivo.
- Para fuentes de fuera de la UE, la ley aplicable a la licencia o a las condiciones del sitio
  puede ser extranjera (p. ej., la inglesa en abuse.ch). Si una fuente fija una jurisdicción
  extranjera y hay conflicto, conviene consultar a un abogado de esa jurisdicción.
