<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Dictamen sobre los textos del comprobador de enlaces, mensajes y QR (Plan 5c)

- **Fecha de referencia:** 20 de diciembre de 2026.
- **Destinatario:** titular de EgtKorin (Egt17baa), por medio del director del proyecto.
- **Autor:** asesoría jurídica digital del proyecto (asistente de IA; ver §11, «Límites»).
- **Encargo:** lectura de los textos del comprobador (Plan 5c, tarea 19), por decisión del proyecto. Esta es la forma
  publicable de la lectura; los textos son los del borrador de trabajo del abogado, copiados letra a letra.
- **Antecedentes:** `docs/legal/fuentes-de-datos.md` (§4 y fichas `cert-polska`, `et-open-phishing`,
  `ublock-badware`, `shadowwhisperer-urlshortener`, `shadowwhisperer-dynamic`, `shadowwhisperer-free`,
  `peterdavehello-shorteners`, `publicsuffix-list`, `eset-malware-ioc`, `talos-iocs`, `echap-stalkerware-hashes`;
  §10.1, §10.5 y §10.8); dictamen de la tercera ronda de C0.2 (no publicado, `docs/legal/fuentes-de-datos.md` §10.7; en
  adelante, «la ronda 3»), sobre todo su §5.1; `docs/formats.md` (señales, problemas, niveles, QR);
  `android/app/src/main/res/values-es/strings.xml` y
  `values/strings.xml` (textos del filtro y de «Licencias» que ya están en el repositorio).
- **Criterio permanente del proyecto:** en la duda, la opción más prudente.
- **Ley aplicable:** derecho español y de la UE. Ley Orgánica 1/1982 (honor); Ley 3/1991, de Competencia Desleal
  (LCD), arts. 5 y 9; Ley 17/2001, de Marcas, art. 37, y Reglamento (UE) 2017/1001 (marca de la UE), art. 14;
  Reglamento (UE) 2016/679 (RGPD), arts. 5 y 25; y las licencias y condiciones de uso de cada fuente, tal como las
  recogen sus fichas.

> **Nota de corrección (2026-12-24).** EgtKorin trata un nombre de dominio y ese mismo nombre con un solo `www.` delante
> como un único sitio en las listas de peligro. Por eso los textos dejan de decir que un dominio «figura en» una lista y
> dicen que «coincide con» ella. Cambian con esta fecha:
> - Anexo A, `check_rectify`. Antes decía: «Si la fuente retira el dominio, EgtKorin deja de incluirlo en la siguiente
>   publicación de sus listas» / «If the source removes the domain, EgtKorin stops including it in the next publication
>   of its lists». La fila se cambió ese mismo día sin esta nota, que lo deja dicho.
> - §4 y §5: las citas de los textos del filtro y la forma en que se describen.
> - §5: se atribuía también a `check_level_danger_detail` la frase sobre la retirada, que solo está en `check_rectify`.
>
> Las conclusiones del dictamen no cambian.

> **Nota de cambio (2026-12-26).** El abogado añade cuatro textos y cambia uno, para decir en la pantalla lo que el
> resultado no alcanza o lo que no se ha podido abrir. Cambian con esta fecha, solo en el Anexo A:
> - `check_limit_messages` y `check_limit_site`, nuevos: van siempre en la pantalla, en una tarjeta propia justo debajo
>   de la del límite honesto.
> - `check_qr_one_read`, nuevo: debajo de «Contenido leído».
> - `check_app_not_opened`, nuevo: al lado del resultado, cuando la app elegida para un texto seleccionado no se ha
>   abierto.
> - `check_qr_wifi_password_hidden`. Antes decía: «La contraseña de la red no se muestra.» / «The network password is
>   not shown.». Lo que la app asegura es que no enseña entero el contenido del código, y eso dice ahora.
>
> Las conclusiones del dictamen no cambian.

> **Nota de cambio (2026-12-31).** El abogado añade tres textos al Anexo A:
> - `check_issue_list_incomplete`: entre lo no comprobado, cuando el manifiesto firmado marca como incompleta una de las
>   listas usadas.
> - `check_issue_lists_not_known`: entre lo no comprobado, cuando no se sabe si las listas usadas llevan esa marca.
> - `licenses_kind_stalkerware`: el nombre de ese tipo de lista en «Licencias».
>
> El §4.6 cuenta `echap-stalkerware-hashes` entre las fuentes de la lista de malware conocido. Ya no puede estar en ella:
> solo puede publicarse en una lista propia de apps espía. Este dictamen no trata los textos de coincidencia con esa
> lista.
>
> Las conclusiones del dictamen no cambian.

> **Nota de cambio (2027-01-01).** El abogado añade cuatro textos al Anexo A y cambia otro:
> - `check_qr_busy_large`: cuando no se ha podido leer un QR porque EgtKorin está mirando dentro de un archivo grande.
>   `check_qr_busy` no cambia.
> - `lists_phishing_scope`: dice en qué se centra sobre todo la lista, sin decir de cuántas fuentes viene. Es cierta
>   mientras la fuente centrada en Polonia aporte la gran mayoría de la lista; si entra otra fuente grande, la frase
>   cambia antes, con una versión nueva de la app. El comentario con los ids de las fuentes sigue delante de ella.
> - `licenses_list_with_lists_source`, `licenses_lists_current` y `licenses_lists_unverified_elsewhere`: lo que dice
>   «Licencias» en una compilación que no es una versión publicada, que no adjunta ninguna fuente. Las de la versión
>   publicada no cambian.
>
> Las conclusiones del dictamen no cambian.

## 1. Conclusión

1. **Los textos del Anexo A pueden publicarse tal como están**, con las condiciones del §9. Describen lo que hace
   la app y lo que dice cada lista; ninguno llama a una web estafa, fraude, *phishing* o malware como afirmación
   propia de EgtKorin; ninguno la llama segura, y ninguno juzga a una fuente, empresa u organismo con nombre.
2. **Textos por tipo de lista (§4).** Para cada tipo, el texto de la señal, la línea de fuentes y fecha de
   «Peligro» y los textos del filtro cumplen las condiciones de redacción de cada fuente del tipo, con
   tres matices:
   - **`phishing` / `cert-polska`, condición (d)**: la ficha exige decir en la app que la lista se centra en estafas
     dirigidas a usuarios de Polonia. Ningún texto de la app lo dice todavía; no se ha publicado ninguna versión de
     la app, y la primera lleva `lists_phishing_scope`, que es condición de publicación (§9, C1).
   - **`phishing` / `et-open-phishing`**: no está activa; sus condiciones de texto se cumplen, pero la activación
     sigue dependiendo de su medición y de la revisión que pide su ficha.
   - **`hosting`**: un solo texto para las dos fichas (alojamiento gratuito y DNS dinámico), sin mención de estafas.
     Con él, el tipo queda en el **grupo c** de C0.2 (§4.4).
3. **`malware` no tiene fuente de webs en esta versión.** Sus textos existen pero no se muestran; cualquier fuente
   futura del tipo necesita un dictamen nuevo (§4.2).
4. **«Copiar enlace limpio» junto a «Precaución»: no.** `CheckTexts.COPY_CLEAN_ON_CAUTION = false`. El botón solo
   aparece en un resultado «Sin coincidencias» completo (§6).
5. **«Peligro» dice fuente y fecha** con `check_list_sources` (o `check_list_sources_date_only` si no hay nombres de
   fuente legibles), y va seguido del cauce de rectificación (`check_rectify` y `fp_report_where`). La frase de la
   ronda 3 no cambia; su sitio, después de `check_rectify`, es correcto. Donde se muestre el aviso del filtro, le sigue
   la misma línea de fuentes y fecha (§5).

## 2. Objeto, alcance y hechos de los que parto

**Objeto.** Los textos visibles del comprobador (pantalla, niveles, señales, problemas, rechazos, QR, cámara,
señales del mensaje), los que el comprobador comparte con el filtro, las frases de coincidencia de archivos y apps
que nombran las fuentes de la lista, las etiquetas de la pantalla «Licencias» y los textos públicos del procedimiento
de nombres retirados vueltos a listar (§8). En total, **153 claves** de la app (Anexo A), en español y en inglés.

**Hechos (del diseño del Plan 5c y de `docs/formats.md`):**
- El comprobador trabaja en el móvil, sin red: no abre el enlace ni lo consulta en internet, y no guarda lo que se
  comprueba.
- Da uno de estos encabezados: «Peligro» (solo si el enlace coincide con una lista de peligro), «Precaución»
  (señales que conviene mirar), «Sin coincidencias», «No se pudo comprobar del todo» y «No hay enlaces que
  comprobar». Un resultado incompleto nunca se presenta como «Sin coincidencias».
- Las listas llegan por el canal firmado del proyecto. En esta versión: `phishing` (fuente `cert-polska`; la ficha
  `et-open-phishing` espera su medición), acortadores (`shorteners`), alojamientos y DNS dinámico (`hosting`),
  sufijos públicos (`psl`) y los datos propios de marcas (`marcas.json`) y de *hosts* de contenido de usuarios. No
  hay lista de webs de malware.
- No se ha publicado ninguna versión de la app: las publicaciones del repositorio solo contienen listas
  (comprobación del proyecto del 20-12-2026).
- Las señales de acortador y de alojamiento son siempre «Precaución» y nunca llegan al filtro DNS; la de alojamiento
  se aplica solo a subdominios del dominio listado.

**Método.** He leído cada texto contra la condición de redacción de cada ficha, contra el §4 de
`fuentes-de-datos.md` y contra las reglas del §3. No he probado la app en un dispositivo. Las pruebas automáticas que
mantienen ciertos los textos (§9) las escribe y ejecuta la tarea 19 y las que cita.

## 3. Criterios de redacción aplicados

1. **Atribución, no afirmación.** Lo que viene de una lista se dice como coincidencia con una lista de terceros
   («coincide con una entrada de la lista de phishing que usa EgtKorin…»), nunca como juicio propio sobre la web.
   Es el núcleo de la defensa frente a una intromisión en el honor (LO 1/1982) y frente a la denigración (art. 9
   LCD, si se entendiera aplicable a un proyecto sin ánimo de lucro, lo que es dudoso).
2. **Ni acusar ni tranquilizar.** Ningún texto del comprobador lleva «virus», «malicioso», «limpio» (salvo el botón
   del §6), «seguro», «sin peligro», «es (una) estafa», «es phishing», «es fraude» ni sus equivalentes en inglés.
   «Sin coincidencias» se explica siempre como lo que es: no coincide con las listas y no tiene las señales que se
   buscan, lo que no quiere decir que sea de fiar.
3. **Nadie con nombre es juzgado.** Ningún texto valora a una fuente, empresa u organismo. Los nombres de fuentes
   solo aparecen como atribución, tomados del manifiesto firmado de las listas instaladas. Los textos de marca no
   nombran a la marca: dicen que la dirección contiene o se parece a un nombre conocido y que eso no indica relación
   con ella (uso referencial: art. 37 Ley 17/2001; art. 14.1.c) Reglamento (UE) 2017/1001).
4. **Ningún mensaje de ejemplo con entidades reales**, y ningún texto dice que una empresa u organismo haya sufrido
   un ataque o una fuga de datos, ni que se le esté suplantando ahora.
5. **Fallar es decirlo.** Un fallo (lista ausente, ilegible o antigua, cámara sin permiso, QR ilegible, tiempo
   agotado) se dice con lo que no se ha comprobado, y nunca da un nivel. Un resultado demasiado largo para mostrarlo
   entero (`check_issue_report_too_large`) es otro caso: los enlaces que no se muestran sí se comprobaron y cuentan
   para el nivel (se conservan primero los de «Peligro», después los de «Precaución»), pero un «Sin coincidencias»
   pasa a «No se pudo comprobar del todo». La frase dice que algunos enlaces no se muestran; no dice que no se hayan
   comprobado ni da a entender que los ocultos estén bien.
6. **Privacidad cierta.** Cada afirmación de privacidad (no se guarda, no se envía, la cámara solo mientras se ve la
   pantalla de captura) describe un comportamiento que fija una prueba (arts. 5.1.a, 5.1.c y 25 RGPD).
7. **Español y comillas «».** El español es el texto de referencia; el inglés es su traducción, con comillas «» como
   el resto de la app. El apóstrofo de algunos textos ingleses se escribe en el XML como `\'`; eso no es un cambio de
   texto.

## 4. Textos por tipo de lista, fuente por fuente

Textos del tipo que se leen en cada caso: la señal (`check_signal_list_<tipo>`, `check_signal_shortener`,
`check_signal_hosting`), la línea de «Peligro» (`check_level_danger_detail`, `check_list_sources`,
`check_list_sources_date_only`, `check_rectify`, `fp_report_where`) y, para los tipos de peligro, los textos del
filtro que ya están en el repositorio: `danger_title_phishing` («Web bloqueada: coincide con una lista de phishing»),
`danger_title_malware` («Web bloqueada: coincide con una lista de malware conocido»), `danger_text` («Bloqueada porque
coincide con una lista de EgtKorin: %1$s»), `danger_summary` («Webs bloqueadas porque coinciden con una lista de
EgtKorin: %1$s»), `allow_danger_text_phishing`, `allow_danger_text_malware`, `shield_detail_protected` y la categoría del
registro de bloqueos (`category_phishing`, «Phishing»; `category_malware`, «Malware»).

### 4.1 `phishing`

**Texto del tipo:** «Esta dirección coincide con una entrada de la lista de phishing que usa EgtKorin, que se forma
con fuentes públicas de terceros.» Es cierto para cualquier fuente del tipo: no nombra a ninguna, no dice que la web
sea *phishing* y dice de dónde viene el dato.

**`cert-polska`** (política de uso de datos de la fuente; condiciones (a) a (d) de su ficha):

| Condición | Qué exige | Cómo se cumple |
|---|---|---|
| Política de uso | Atribución no obligatoria; si se identifica la fuente, sin dar a entender cooperación, asociación, respaldo, certificación o apoyo | La fuente se nombra solo como atribución de una coincidencia («Fuentes de la lista: %1$s · listas del %2$s»), con el `name` del manifiesto. Ningún texto la presenta como socio ni avalista. `NOTICE` dice expresamente que no hay tal relación. |
| (a) | Sin logotipos ni nombres de la fuente fuera de la atribución | Ningún texto usa el nombre fuera de esa línea, de «Licencias» y de `NOTICE`. No hay logotipos. |
| (b) | Sin alarmismo: «bloqueado porque figura en la lista…» | Todos los textos del tipo, del comprobador y del filtro, usan la forma «coincide con una lista». `allow_danger_text_phishing` dice que la web «puede ser» una página falsa: es la descripción de lo que la lista recoge, en condicional y junto a la atribución, no una afirmación sobre la web. Donde se muestra el aviso del filtro, le sigue la línea de fuentes y fecha (§5), igual que en el comprobador. |
| (c) | Si cambia la política, la fuente se suspende | No es de texto; no le afecta esta lectura. |
| (d) | Decir en la app que la lista se centra en estafas dirigidas a usuarios de Polonia | Ningún texto de la app lo dice todavía, ni en el comprobador ni en el filtro. No se ha publicado ninguna versión de la app, y la primera lleva `lists_phishing_scope`, bajo el límite honesto del resultado y en el detalle del escudo: es condición de publicación (§9, C1). Es una condición de la ficha del proyecto, no de la política de la fuente. |

`lists_phishing_scope` solo es cierto mientras `cert-polska` sea la única fuente de `phishing`. Por eso va con un
comentario que fija el conjunto de fuentes del tipo y una prueba que lo compara con `data/sources.json` (§9, C2).

**`et-open-phishing`** (no activa; condiciones (f) y (g) de su ficha):
- (f) «Emerging Threats» y «Proofpoint» solo en la atribución, nunca para promocionar EgtKorin (cláusula 3 de su
  licencia BSD): el nombre solo aparecería en `check_list_sources`, en «Licencias» y en `NOTICE`. Se cumple.
- (g) Mensaje neutro, «bloqueado porque figura en Emerging Threats Open (phishing)»: el texto del tipo y los del
  filtro dicen «coincide con», igual de neutro. Se cumple.
- Al entrar, `lists_phishing_scope` deja de ser cierto y cambia (§9, C2).
- Esta lectura no la activa: siguen pendientes su medición de admisión y la revisión de la primera salida del
  extractor que pide su ficha.

**Textos del filtro.** `danger_title_phishing`, `danger_text`, `danger_summary` y `allow_danger_text_phishing` dicen
que la web coincide con una lista; `shield_detail_protected` y `category_phishing` nombran la lista o su tipo: ciertos
para las dos fuentes. `shield_detail_protected` habla de «las listas de phishing y malware»: sin lista de webs de malware
debe ir acompañado de `shield_detail_no_list` (§9, C6).

### 4.2 `malware` (webs)

- **Sin fuente en esta versión.** `ublock-badware` está fuera de la V1 (decisión del titular; no valora la fuente).
  `check_signal_list_malware`, `danger_title_malware`, `allow_danger_text_malware` y `category_malware` no se muestran.
- La app dice que falta la lista: `shield_detail_no_list` («Sin lista disponible: Webs de malware») y
  `module_status_no_list`, en lugar de «Activo».
- **Para una fuente futura:** el texto del tipo («coincide con una entrada de la lista de malware conocido que usa
  EgtKorin, que se forma con fuentes públicas de terceros») es atributivo y valdría, pero la fuente necesita su
  medición, su ficha y un dictamen que compare sus condiciones con estos textos.

### 4.3 Acortadores (`shorteners`)

**Texto del tipo:** «El dominio figura en una lista de acortadores de enlaces: no se puede ver a dónde lleva sin
abrirlo.»

| Fuente | Condición de texto | Cómo se cumple |
|---|---|---|
| `shadowwhisperer-urlshortener` (Unlicense) | (a) Solo «Precaución», nunca en el filtro; (b) «el dominio figura en una lista pública de acortadores de enlaces; no se puede ver a dónde lleva sin abrirlo» | Mismo sentido, con atribución a la lista. La señal no bloquea, así que no hay nada que permitir (nota 4 de la ficha). |
| `peterdavehello-shorteners` (CC BY-SA 4.0) | (a) Solo «Precaución»; texto neutro «es un acortador de enlaces»; (b) y (c) son condiciones de la licencia de la lista compilada | El texto del tipo es más prudente que el de la ficha: atribuye a la lista en vez de afirmar. Las condiciones de licencia se cumplen en «Licencias» (§7) y en la publicación de las listas. |

Ningún texto del tipo menciona estafas: el tipo sigue en el grupo c de C0.2.

### 4.4 Alojamientos y DNS dinámico (`hosting`)

**Texto del tipo:** «El enlace usa un subdominio de un servicio de alojamiento gratuito o de DNS dinámico, donde
cualquiera puede crear páginas o nombres.»

| Fuente | Condición de texto de la ficha | Cómo se cumple |
|---|---|---|
| `shadowwhisperer-dynamic` | (a) Solo «Precaución»; (b) solo subdominios, nunca el dominio exacto; (c) texto que mencionaba estafas | El texto del tipo **sustituye** al de (c) por uno neutro, cierto para un DNS dinámico. (b) sigue siendo condición: con ella, el texto nunca se dice del dominio de un particular. |
| `shadowwhisperer-free` | (a) Solo «Precaución»; (b) solo subdominios; (c) «la web está en un servicio de alojamiento gratuito, donde cualquiera puede crear páginas» | Mismo sentido. |

**Grupo de C0.2.** Las fichas dejaban el grupo de `hosting` a esta lectura porque el texto de
`shadowwhisperer-dynamic` mencionaba estafas. Con el texto del tipo, ninguna frase de `hosting` lo hace: **`hosting`
queda en el grupo c** (§10.1 de `fuentes-de-datos.md`). Se anota en el §10.5 de ese documento al incorporar estos
textos (§9, C4).

**`check_signal_user_content_host`** («Esta dirección es de un servicio donde cualquiera puede publicar páginas. Que
el dominio sea conocido no dice quién ha hecho esta página.») sale de datos propios del proyecto, no de una fuente.
Describe el servicio sin valorarlo.

### 4.5 Sufijos públicos y marcas

- **`publicsuffix-list`** (MPL-2.0): no produce ninguna señal; solo aparece como etiqueta de una lista ausente o
  ilegible («sufijos de dominio (como .es o .co.uk)») y en «Licencias». Sin condiciones de texto.
- **Marcas (`marcas.json`, datos propios):** `check_signal_confusable_brand`, `check_signal_brand_in_domain`,
  `check_signal_brand_named_elsewhere` y `check_signal_brand_in_path` no llevan el nombre de ninguna marca en la
  plantilla; dicen «que conoce EgtKorin» (la lista puede estar incompleta) y niegan expresamente la relación de la
  marca, empresa u organismo con el enlace o el mensaje. En las dos últimas, `%1$s` es lo que está escrito en el
  mensaje o en la dirección, tal cual, como dato. `check_signal_brand_in_path` es cierto para las tres formas de
  coincidencia del motor (igual, igual tras unificar letras que se confunden, igual tras juntar letras repetidas),
  porque dice que la parte «se escribe igual que el nombre … o se le parece mucho».
- **`check_signal_asks_action`** dice qué pide el mensaje y qué hacer en su lugar, reconoce que también la usan
  mensajes reales y no nombra a nadie.

### 4.6 *Hashes* de archivos y apps (frases de coincidencia)

`apps_known_malware_match` y `files_known_match_sentence` nombran las fuentes de la lista con los `name` del
manifiesto firmado instalado; sin fuentes legibles, se usan las formas `_no_sources`, sin paréntesis, y nunca una
lista fija de nombres.
- **`eset-malware-ioc`** (BSD-2-Clause), **`talos-iocs`** (CC0-1.0) y **`echap-stalkerware-hashes`** (CC BY 4.0):
  la frase solo nombra fuentes que la lista contiene de verdad (atribución veraz). Las licencias exigen el aviso en
  `NOTICE` (BSD, CC BY), que no cambia.
- Si Echap pide que se retire su crédito (CC BY 4.0, §3(a)(3); condición (g) de su ficha), basta con cambiar el
  `name` del manifiesto: el cambio llega a la app sin una versión nueva.

## 5. Fuente y fecha en «Peligro», y cauce de rectificación

- `fuentes-de-datos.md` §4.1 pide que el aviso diga «coincide con la lista *X* (fuente, fecha)». En el comprobador lo
  hacen `check_list_sources` («Fuentes de la lista: %1$s · listas del %2$s») y, sin nombres de fuente legibles,
  `check_list_sources_date_only` («Listas del %1$s»). Los nombres salen del manifiesto firmado instalado; nunca se
  inventan ni se fijan en el código.
- **En el aviso del filtro** rige lo mismo (tarea 23c del Plan 5c): donde se muestre `danger_text` («Bloqueada porque
  coincide con una lista de EgtKorin: %1$s»), le sigue la línea `check_list_sources` o, sin nombres de fuente legibles,
  `check_list_sources_date_only`, con las fuentes del tipo de la lista según el manifiesto firmado instalado. No es
  un texto nuevo. **Confirmo el lugar:** inmediatamente después de `danger_text` y antes de `fp_report_where`, que es
  el orden que pide la ronda 3, §5.1 («después de "figura en la lista X (fuente, fecha)"»). Así, el aviso y el
  comprobador dicen lo mismo y en el mismo orden, y el §4.1 de `fuentes-de-datos.md` se cumple en los dos.
- `check_level_danger_detail` y `check_rectify` dicen que EgtKorin no ha valorado la web. Solo `check_rectify` dice,
  además, que si la fuente retira la entrada que coincide, EgtKorin deja de incluirla en la siguiente publicación de sus
  listas. Es el cauce de rectificación adaptado a dominios.
- `fp_report_where` es la frase de la ronda 3, §5.1, sin cambios. Va después de `check_rectify`. «Puedes permitir
  este dominio» sigue siendo cierto aunque la pantalla del comprobador no tenga botón «Permitir»: se hace en el
  filtro, en «Excepciones».
- `check_allowed_by_user` dice que el usuario permitió el dominio en el filtro sin bajar el nivel del resultado.

## 6. «Copiar enlace limpio» junto a «Precaución»

**Pregunta.** ¿Puede ofrecerse el botón «Copiar enlace limpio» (texto aprobado por el titular) en un resultado
«Precaución» completo, o solo en «Sin coincidencias»?

**Análisis.** «Limpio» se refiere a los parámetros de rastreo, y `check_clean_explainer` lo dice («Quitarlos no
hace el enlace más fiable ni cambia el resultado»). Pero junto a «Precaución», en una lectura rápida, «enlace
limpio» puede entenderse como «el enlace está bien», justo lo contrario de lo que dice el nivel. Ninguna norma
prohíbe la palabra en sí; el riesgo es de veracidad y de buena fe (un texto que lleva a confiar en un enlace que la
propia app señala), y la regla del proyecto es que ningún texto del comprobador tranquilice.

**Dictamen.** **`CheckTexts.COPY_CLEAN_ON_CAUTION = false`.** El botón solo aparece en un resultado «Sin
coincidencias» completo; nunca en «Precaución» (completa o incompleta), «Peligro», «No se pudo comprobar del todo»
ni «No hay enlaces que comprobar». Hay duda razonable, y en la duda, `false`. La constante cita este párrafo.

## 7. Pantalla «Licencias»

- **Aceptadas sin cambios:** `licenses_list`, `licenses_list_with_source`, `licenses_lists_unverified`,
  `licenses_lists_release`, `licenses_kind_ads`, `licenses_kind_trackers`, `licenses_kind_phishing`,
  `licenses_kind_shorteners`, `licenses_kind_psl`.
- **Corregidas:** `licenses_kind_malware` («webs de malware», como `module_malware_sites`), `licenses_kind_hashes`
  («hashes de malware conocido») y `licenses_kind_hosting` («alojamientos y DNS dinámico»).
- **Nueva:** `licenses_lists_note`. Una línea como «Lista de phishing: Apache-2.0» podría leerse como que los datos
  de la fuente tienen esa licencia; la nota dice que la licencia es la de la lista compilada y que los datos de cada
  fuente mantienen sus propias condiciones y avisos, en `NOTICE`. Evita atribuir a un tercero una licencia que no
  dio.
- **Condición de publicación (§9, C5):** `licenses_list_with_source` solo es cierta si la fuente de una lista
  copyleft (GPLv3 §6(d); CC BY-SA 4.0 §3(b)) se adjunta a la publicación de esa versión de la app. Hoy las listas
  publicadas son permisivas.

## 8. Textos del procedimiento de nombres retirados vueltos a listar

No son textos de la app, pero esta lectura los cubre. Ninguno promete un plazo a terceros, ninguno dice el motivo de
una retirada y ninguno da un nombre: solo fechas y cuentas.

**`docs/legal/falsos-positivos.md`, «Líneas de la regla 7»:**

> **Líneas de la regla 7.** Toda retirada que decide el proyecto sin un aviso público, sea cual sea su motivo, se
> anota en `data/falsos-positivos.txt` con la misma forma de referencia, `retirada:<AAAA-MM-DD>-<n>` (la fecha del día
> en que se escribe y un número de orden de ese día). Una línea vale contra toda fuente, presente o futura, hasta que
> el proyecto la quita. Ningún texto público dice el motivo de una línea, y una retirada no es una valoración del
> dominio. Si una fuente que no listaba un nombre retirado lo lista después, la compilación lo cuenta y el proyecto
> vuelve a estudiar esa línea.

**`docs/legal/falsos-positivos.md`, procedimiento:**

> **Nombres vueltos a listar.** Una sesión del proyecto programada cada semana mira el recuento
> `retirada_relisted` de la última publicación. Si es cero, termina. Si es mayor que cero, revisa en local todos los
> nombres vueltos a listar: por defecto quita su línea de la regla 7, y la mantiene solo si hay una razón escrita que
> el proyecto guarda en privado; entonces la nueva inclusión se estudia con el abogado. En los dos casos deja
> constancia en `docs/legal/revision-mensual.md` con una línea de cuentas, sin nombres. Si el recuento sigue mayor
> que cero y pasan 7 días sin constancia, el proceso automático lo dice en el aviso de seguimiento.
>
> Antes de activar una fuente nueva, el informe de su ensayo da, en local, los nombres de la regla 7 que volvería a
> listar, y se miran antes de activarla.

**Cabecera de `docs/legal/revision-mensual.md`:**

> # Revisiones de los avisos que siguen listados y de los nombres vueltos a listar
>
> Registro de las revisiones descritas en `docs/legal/falsos-positivos.md`. Una línea por revisión, con fechas y
> cuentas. No lleva ningún dominio, ningún número de aviso ni ningún dato personal, ni el motivo de ninguna línea de
> la regla 7. Una línea no valora ninguna web.

**Línea de constancia (forma fija):**

> `- <AAAA-MM-DD> · nombres vueltos a listar: <n> · revisados: <n>`

**Aviso de seguimiento, 7 días sin constancia** (`<n>` = `retirada_relisted` de la publicación vigente):

> Hay `<n>` nombres retirados que una fuente ha vuelto a listar y no consta su revisión reciente en
> `docs/legal/revision-mensual.md`. Respuesta automática de EgtKorin.
>
> There are `<n>` withdrawn names that a source has listed again, and no recent review of them is recorded in
> `docs/legal/revision-mensual.md`. Automatic reply from EgtKorin.

**Aviso de seguimiento, publicación ilegible** (nunca silencio):

> El proceso automático no ha podido leer los recuentos de la publicación vigente de las listas, así que no puede
> decir si hay nombres retirados vueltos a listar. Se volverá a intentar automáticamente. Respuesta automática de
> EgtKorin.
>
> The automatic process could not read the counts of the current publication of the lists, so it cannot say whether
> any withdrawn names have been listed again. It will try again automatically. Automatic reply from EgtKorin.

**Razón jurídica.** Los 7 días son la programación de una tarea del proyecto y del aviso que hace visible el
retraso, no un compromiso con terceros (una promesa incumplida sería una afirmación falsa del proyecto). No decir el
motivo de una línea ni dar nombres es minimización (art. 5.1.c RGPD).

## 9. Condiciones (todas necesarias para el §1)

- **C1. `lists_phishing_scope` en la app.** Ninguna versión de la app se publica sin `lists_phishing_scope` bajo el
  límite honesto del resultado y en el detalle del escudo, y una prueba comprueba que está en esos dos sitios. Cumple
  la condición (d) de `cert-polska`.
- **C2. El texto de alcance sigue a las fuentes.** Comentario `<!-- phishing_sources: cert-polska -->` justo antes de
  `lists_phishing_scope` en los dos `strings.xml`, y una prueba que compara ese conjunto con los ids de tipo
  `phishing` de `data/sources.json`. Un cambio de fuentes deja la prueba en rojo hasta que el abogado relea el texto.
- **C3. Letra a letra.** Los textos se copian tal como están en el Anexo A. Cualquier cambio posterior, de una letra
  o de un signo, deja ese texto sin leer. Una prueba comprueba que no hay palabras de acusación ni de tranquilidad en
  los textos del comprobador (solo `check_copy_clean_link` exenta) y que todo código del motor tiene su texto.
- **C4. `hosting` en el grupo c**, con estas condiciones: el texto es el del tipo; la señal solo se aplica a
  subdominios del dominio listado y nunca llega al filtro. Se anota en el §10.5 de `fuentes-de-datos.md`.
- **C5. «Licencias».** Ninguna versión lleva una lista copyleft hasta que su fuente se adjunte a la publicación de
  la app. Recomiendo que la compilación de publicación falle si no se adjunta.
- **C6. Sin lista de webs de malware,** `shield_detail_no_list` acompaña siempre a `shield_detail_protected` en el
  escudo y va bajo todo resultado del comprobador; la tarjeta nunca dice «Activo» sin lista. Solo para el caso de que
  el manifiesto no nombre `malware`; una lista nombrada e ilegible usa los textos de fallo.
- **C7. Privacidad.** Los textos de la cámara (`check_camera_rationale`, `check_camera_privacy`) y el límite honesto
  solo son ciertos mientras pasen las pruebas que fijan ese comportamiento: cámara solo en la pantalla de captura y
  solo mientras se ve, sin imagen guardada del código, pantalla protegida y fuera de Recientes; el comprobador no usa
  la red ni escribe lo comprobado. Si una de esas pruebas se quita o falla, esos textos vuelven al abogado. En la
  pantalla de captura no se muestra ningún texto de la biblioteca de lectura.
- **C8. Nunca un nivel tras un fallo.** Las frases de caída de la cámara y de lectura del QR, los rechazos y
  `check_qr_not_read` se muestran sin encabezado de nivel.
- **C9. Señales del mensaje.** Si el motor añade otra forma de coincidencia para `brand_in_path` (por ejemplo,
  subcadena) o cambia las clases de petición de `asks_action`, la frase correspondiente vuelve al abogado.
- **C10. «Copiar enlace limpio»:** `COPY_CLEAN_ON_CAUTION = false` (§6).
- **C11. Fuente y fecha en el aviso del filtro** (§5): la línea `check_list_sources` / `check_list_sources_date_only`
  sigue a `danger_text` dondequiera que se muestre, con una prueba para cada forma.
- **C12. El Anexo A es la referencia.** Una prueba automática compara cada clave del Anexo A con los dos
  `strings.xml`, letra a letra. Un texto que cambie después de esta lectura queda en rojo hasta que el abogado
  cambie el Anexo.

## 10. Qué está verificado y qué no

**Verificado hoy (20-12-2026), en solo lectura:** las fichas y secciones citadas de `fuentes-de-datos.md`;
`data/sources.json` (la única fuente de tipo `phishing` es `cert-polska`; no hay fuente de webs de malware); los
textos del filtro y de «Licencias» citados en el §4 y el §7, en los dos `strings.xml`; los códigos de señales,
problemas y tipos de QR de `docs/formats.md`.

**No verificado:**
- Las condiciones de uso de cada fuente se toman de sus fichas (con sus fechas de consulta); no las he vuelto a leer
  hoy en la fuente.
- Las normas citadas no se han contrastado hoy en BOE ni en EUR-Lex; son normas estables, pero conviene una lectura
  literal antes de citarlas entre comillas fuera de este dictamen. La aplicación de la LCD a un proyecto sin ánimo de
  lucro es criterio del despacho (zona gris).
- El comportamiento de la app: lo fijan las pruebas del §9, que no he ejecutado.

## 11. Límites

- Redacta este dictamen un asistente de IA con función de asesoría. No sustituye a un abogado colegiado si llega una
  reclamación concreta.
- No modifica el repositorio: los textos los incorpora el proyecto en la tarea 19 y en las que esta cita.
- Los textos del Anexo A y del §8 son fijos: cualquier cambio vuelve al abogado.

## Anexo A. Textos leídos (español e inglés)

Este anexo es la referencia con la que una prueba automática compara los dos `strings.xml`. Formato fijo: cada fila
de tabla es `` | `clave` | español | inglés | ``; una clave por fila y una sola vez en todo el anexo; el español va a
`values-es/strings.xml` y el inglés a `values/strings.xml`. Cada celda es el valor exacto del recurso tal como lo
devuelve Android, es decir, el de `strings.xml` desescapado: en el XML, el apóstrofo se escribe `\'` y aquí `'`;
ningún texto lleva otro carácter escapado. `%1$s`, `%2$s` y `%1$d` son los datos que pone la app y se escriben
igual en las dos partes. Las celdas no llevan espacios al principio ni al final.

### A.1 Entrada y pantalla

| Clave | Español | Inglés |
|---|---|---|
| `check_title` | Comprobar enlace, mensaje o QR | Check a link, message or QR |
| `check_input_hint` | Pega o escribe un enlace o un mensaje | Paste or type a link or a message |
| `check_app_not_opened` | No se ha podido abrir la app elegida. Inténtalo de nuevo. | The app you chose could not be opened. Try again. |
| `check_paste` | Pegar | Paste |
| `check_pick_image` | Elegir imagen con QR | Choose an image with a QR code |
| `check_run` | Comprobar | Check |
| `check_process_text_label` | Comprobar con EgtKorin | Check with EgtKorin |
| `check_share_label` | Comprobar o analizar con EgtKorin | Check or analyse with EgtKorin |
| `check_share_image_question` | ¿Qué quieres hacer con esta imagen? | What do you want to do with this image? |
| `check_share_image_analyze` | Analizar el archivo | Analyse the file |
| `check_share_image_read_qr` | Leer el QR | Read the QR code |

### A.2 Encabezados del resultado y su línea

| Clave | Español | Inglés |
|---|---|---|
| `check_level_danger` | Peligro | Danger |
| `check_level_danger_detail` | Coincide con una lista de peligro de terceros. EgtKorin no ha valorado la web. | It matches a third-party danger list. EgtKorin has not assessed the website. |
| `check_level_caution` | Precaución | Caution |
| `check_level_caution_detail` | Tiene señales que conviene mirar antes de abrirlo. | It has signs worth looking at before you open it. |
| `check_level_caution_incomplete` | Precaución · No se pudo comprobar del todo | Caution · Could not be fully checked |
| `check_level_caution_incomplete_detail` | Tiene señales que conviene mirar, y además parte de la comprobación no se ha podido hacer. | It has signs worth looking at, and part of the check could not be done. |
| `check_level_no_match` | Sin coincidencias | No matches |
| `check_level_no_match_detail` | No coincide con las listas de EgtKorin y no tiene las señales que busca. Eso no quiere decir que sea de fiar. | It does not match EgtKorin's lists and has none of the signs it looks for. That does not mean it can be trusted. |
| `check_level_unchecked` | No se pudo comprobar del todo | Could not be fully checked |
| `check_level_unchecked_detail` | Parte de la comprobación no se ha podido hacer. Mira los motivos. | Part of the check could not be done. See the reasons. |
| `check_level_nothing_found` | No hay enlaces que comprobar | There are no links to check |
| `check_level_nothing_found_detail` | No se ha encontrado ningún enlace ni dominio en lo que has dado. | No link or domain was found in what you gave. |

### A.3 Bloques comunes del resultado

| Clave | Español | Inglés |
|---|---|---|
| `check_honest_limit` | EgtKorin solo reconoce los enlaces que ya figuran en sus listas y unas pocas señales de engaño. Un enlace nuevo puede ser peligroso aunque aquí no aparezca nada. EgtKorin no abre el enlace ni lo consulta en internet: lo comprueba en tu móvil, y no guarda lo que compruebas. | EgtKorin only recognises links that are already in its lists and a few signs of deception. A new link can be dangerous even if nothing shows up here. EgtKorin does not open the link or look it up online: it checks it on your phone, and it does not keep what you check. |
| `lists_phishing_scope` | La lista de phishing se centra sobre todo en estafas dirigidas a usuarios de Polonia, así que reconoce menos de las que circulan en otros países. | The phishing list focuses mainly on scams aimed at users in Poland, so it recognises fewer of those that circulate in other countries. |
| `check_limit_messages` | En un mensaje, EgtKorin solo entiende las peticiones escritas en español, y un mensaje sin enlaces también puede ser una estafa. | In a message, EgtKorin only understands requests written in Spanish, and a message without links can also be a scam. |
| `check_limit_site` | El sitio que se abre puede no ser el que ves aquí, y EgtKorin puede no reconocer uno de sus listas si está escrito de otra forma: antes de escribir una contraseña o pagar, mira la dirección en el navegador. | The site that opens may not be the one you see here, and EgtKorin may miss one from its lists if it is written another way: before typing a password or paying, check the address in the browser. |
| `check_list_sources` | Fuentes de la lista: %1$s · listas del %2$s | List sources: %1$s · lists of %2$s |
| `check_list_sources_date_only` | Listas del %1$s | Lists of %1$s |
| `check_allowed_by_user` | Tú permitiste este dominio en el filtro, así que el filtro no lo bloquea. El resultado de esta comprobación no cambia. | You allowed this domain in the filter, so the filter does not block it. The result of this check does not change. |
| `check_rectify` | Este resultado repite el dato de una lista de terceros; EgtKorin no ha valorado la web. Si la fuente retira la entrada que coincide, EgtKorin deja de incluirla en la siguiente publicación de sus listas. | This result repeats the data of a third-party list; EgtKorin has not assessed the website. If the source removes the matching entry, EgtKorin stops including it in the next publication of its lists. |
| `fp_report_where` | ¿Crees que es un error? Si abres un aviso en github.com/Egt17baa/EgtKorin/issues, una respuesta automática te dirá lo que consta en las listas publicadas y, cuando sea posible, de qué fuentes viene y dónde pedir la corrección. | Think this is a mistake? If you open a report at github.com/Egt17baa/EgtKorin/issues, an automatic reply will tell you what the published lists show and, when possible, which sources it comes from and where to ask for a correction. |
| `check_copy_clean_link` | Copiar enlace limpio | Copy clean link |
| `check_clean_explainer` | Copia el enlace sin sus parámetros de rastreo (%1$s). Quitarlos no hace el enlace más fiable ni cambia el resultado. | Copies the link without its tracking parameters (%1$s). Removing them does not make the link more trustworthy or change the result. |
| `check_copied` | Enlace copiado | Link copied |
| `check_not_cleaned` | No se han podido quitar los parámetros de rastreo de este enlace. | The tracking parameters could not be removed from this link. |
| `check_partial_heading` | Qué no se ha podido comprobar | What could not be checked |
| `check_real_domain` | Dominio real: %1$s | Real domain: %1$s |
| `check_unicode_form` | Se ve como: %1$s | Shown as: %1$s |
| `check_content_read` | Contenido leído | Content read |
| `check_qr_one_read` | Mira si es el código que querías comprobar: si hay más de uno, EgtKorin puede leer solo uno. | Check that this is the code you wanted: if there is more than one, EgtKorin may read only one. |

### A.4 Señales de los enlaces y del QR

| Clave | Español | Inglés |
|---|---|---|
| `check_signal_list_phishing` | Esta dirección coincide con una entrada de la lista de phishing que usa EgtKorin, que se forma con fuentes públicas de terceros. | This address matches an entry in the phishing list EgtKorin uses, which is built from public third-party sources. |
| `check_signal_list_malware` | Esta dirección coincide con una entrada de la lista de malware conocido que usa EgtKorin, que se forma con fuentes públicas de terceros. | This address matches an entry in the known-malware list EgtKorin uses, which is built from public third-party sources. |
| `check_signal_scheme_dangerous` | No es un enlace web: es de un tipo (como «javascript:», «data:», «intent:» o «file:») que puede ejecutar código, abrir otra app o abrir un archivo del móvil. | It is not a web link: it is a kind (such as «javascript:», «data:», «intent:» or «file:») that can run code, open another app or open a file on the phone. |
| `check_signal_scheme_unknown` | No es un enlace web normal (http o https) y puede abrir otra app. | It is not a normal web link (http or https) and may open another app. |
| `check_signal_http` | El enlace usa http, sin cifrar: lo que escribas en esa página puede verse por el camino. | The link uses http, without encryption: what you type on that page can be seen on the way. |
| `check_signal_ip_host` | El enlace lleva a una dirección IP (números) en lugar de un nombre, así que no se ve de quién es. | The link goes to an IP address (numbers) instead of a name, so you cannot see whose it is. |
| `check_signal_userinfo` | Lo que va antes de la «@» no es el destino: el enlace lleva a lo que va después. | What comes before the «@» is not the destination: the link goes to what comes after it. |
| `check_signal_port` | El enlace indica un puerto poco habitual (el número tras «:» en la dirección). | The link names an unusual port (the number after «:» in the address). |
| `check_signal_punycode` | La dirección está escrita en forma codificada (empieza por «xn--»). Así se escriben las letras no latinas, y también se usa para imitar otras direcciones. | The address is written in encoded form (it starts with «xn--»). That is how non-Latin letters are written, and it is also used to imitate other addresses. |
| `check_signal_mixed_script` | Una parte de la dirección mezcla letras de alfabetos distintos (por ejemplo, latinas y cirílicas) que pueden parecer iguales a la vista. | Part of the address mixes letters from different alphabets (for example, Latin and Cyrillic) that can look the same. |
| `check_signal_confusable_brand` | La dirección se parece al nombre de una marca conocida, con letras que se confunden entre sí, y no es uno de los dominios oficiales de esa marca que conoce EgtKorin. Esto no indica que la marca tenga relación con este enlace. | The address looks like the name of a well-known brand, using letters that are easily confused, and it is not one of that brand's official domains known to EgtKorin. This does not mean the brand is linked to this link. |
| `check_signal_brand_in_domain` | La dirección contiene el nombre de una marca conocida, pero no es uno de los dominios oficiales de esa marca que conoce EgtKorin. Esto no indica que la marca tenga relación con este enlace. | The address contains the name of a well-known brand, but it is not one of that brand's official domains known to EgtKorin. This does not mean the brand is linked to this link. |
| `check_signal_shortener` | El dominio figura en una lista de acortadores de enlaces: no se puede ver a dónde lleva sin abrirlo. | The domain is in a list of link shorteners: you cannot see where it leads without opening it. |
| `check_signal_hosting` | El enlace usa un subdominio de un servicio de alojamiento gratuito o de DNS dinámico, donde cualquiera puede crear páginas o nombres. | The link uses a subdomain of a free hosting or dynamic DNS service, where anyone can create pages or names. |
| `check_signal_user_content_host` | Esta dirección es de un servicio donde cualquiera puede publicar páginas. Que el dominio sea conocido no dice quién ha hecho esta página. | This address belongs to a service where anyone can publish pages. A well-known domain does not tell you who made this page. |
| `check_signal_many_subdomains` | La dirección tiene muchas partes antes del dominio real, lo que puede ocultar a dónde lleva. | The address has many parts before the real domain, which can hide where it leads. |
| `check_signal_long_host` | La dirección es muy larga, lo que dificulta ver a dónde lleva. | The address is very long, which makes it hard to see where it leads. |
| `check_signal_qr_wifi_open` | Es una red wifi abierta, sin contraseña: otras personas cerca pueden ver lo que envías sin cifrar. | It is an open wifi network, with no password: people nearby can see what you send without encryption. |
| `check_signal_qr_wifi_weak` | La red wifi usa WEP, un cifrado antiguo que se rompe con facilidad. | The wifi network uses WEP, an old encryption that is easily broken. |
| `check_signal_qr_premium_number` | El número parece de tarificación especial (empieza por 803, 806, 807, 905 o 118): una llamada o un SMS a él puede costar mucho más de lo normal. | The number looks like a premium-rate number (it starts with 803, 806, 807, 905 or 118): a call or a text to it may cost much more than usual. |
| `check_signal_unknown_danger` | EgtKorin ha encontrado un motivo de peligro que esta versión de la app no sabe describir. Actualiza la app para ver el detalle. | EgtKorin found a danger reason that this version of the app cannot describe. Update the app to see the details. |
| `check_signal_unknown_caution` | EgtKorin ha encontrado una señal que esta versión de la app no sabe describir. Actualiza la app para ver el detalle. | EgtKorin found a sign that this version of the app cannot describe. Update the app to see the details. |

### A.5 Señales del mensaje

| Clave | Español | Inglés |
|---|---|---|
| `check_signal_brand_named_elsewhere` | El mensaje nombra «%1$s», pero este enlace no lleva a ninguna de sus direcciones oficiales que conoce EgtKorin. Esto no indica que esa empresa u organismo tenga relación con el mensaje. Si esperas algo suyo, entra en su web o en su app por tu cuenta, sin usar este enlace. | The message names «%1$s», but this link does not go to any of its official addresses known to EgtKorin. This does not mean that company or body has anything to do with the message. If you are expecting something from them, go to their website or app yourself, without using this link. |
| `check_signal_asks_action` | El mensaje pide hacer algo con un envío, una cuenta o tarjeta, un pago pendiente o la tarjeta sanitaria, y trae un enlace para hacerlo. Es una forma habitual de los mensajes que se hacen pasar por empresas u organismos, aunque también la usan mensajes reales. No uses el enlace: si crees que puede ser cierto, entra en la web o la app oficial escribiendo tú la dirección, o llama al teléfono que ya conoces. | The message asks you to do something about a delivery, an account or card, a pending payment or a health card, and includes a link to do it. It is a common form of messages that pretend to be companies or public bodies, although real messages use it too. Do not use the link: if you think it may be true, go to the official website or app by typing the address yourself, or call the phone number you already know. |
| `check_signal_brand_in_path` | El enlace es de un acortador o de un servicio donde cualquiera puede crear páginas, y su dirección incluye «%1$s», que se escribe igual que el nombre de una empresa u organismo conocido o se le parece mucho. Esa parte la eligió quien creó el enlace, y no indica que el enlace sea de esa empresa u organismo. | The link belongs to a shortener or to a service where anyone can create pages, and its address includes «%1$s», which is written the same as, or very like, the name of a well-known company or body. Whoever created the link chose that part, and it does not mean the link belongs to that company or body. |

### A.6 Problemas y etiquetas de las listas

| Clave | Español | Inglés |
|---|---|---|
| `check_issue_list_missing` | Falta la lista de %1$s: esa parte no se ha comprobado. | The %1$s list is missing: that part has not been checked. |
| `check_issue_list_unreadable` | La lista de %1$s no se ha podido leer: esa parte no se ha comprobado. | The %1$s list could not be read: that part has not been checked. |
| `check_issue_list_kept` | La última publicación de listas no incluye la de %1$s: esa parte se ha comprobado con la copia anterior que tenía este móvil, que puede no estar al día. | The latest list publication does not include the %1$s list: that part was checked against the previous copy on this phone, which may not be up to date. |
| `check_issue_list_incomplete` | La lista de %1$s salió incompleta: esa parte se ha comprobado solo con lo que trae. | The %1$s list was published incomplete: that part was checked only with what it contains. |
| `check_issue_lists_not_known` | No se pudo comprobar si las listas instaladas salieron incompletas. | Could not check whether the installed lists were published incomplete. |
| `check_list_label_phishing` | phishing | phishing |
| `check_list_label_malware` | malware | malware |
| `check_list_label_shorteners` | acortadores de enlaces | link shorteners |
| `check_list_label_hosting` | alojamientos gratuitos y DNS dinámico | free hosting and dynamic DNS |
| `check_list_label_psl` | sufijos de dominio (como .es o .co.uk) | domain suffixes (such as .es or .co.uk) |
| `check_list_label_brands` | marcas | brands |
| `check_list_label_params` | parámetros de rastreo | tracking parameters |
| `check_issue_too_many_items` | Había más de 20 enlaces o dominios: solo se han comprobado los 20 primeros. | There were more than 20 links or domains: only the first 20 were checked. |
| `check_issue_link_too_long` | Un enlace es demasiado largo y no se ha comprobado. | A link is too long and was not checked. |
| `check_issue_bad_host` | Un enlace lleva una dirección que no es un nombre de dominio válido y no se ha podido comprobar. | A link has an address that is not a valid domain name and could not be checked. |
| `check_issue_unparsable` | Un enlace está mal formado y no se ha podido comprobar. | A link is malformed and could not be checked. |
| `check_issue_time_limit` | La comprobación tardó más de lo permitido y se detuvo: no se ha comprobado todo. | The check took longer than allowed and was stopped: not everything was checked. |
| `check_issue_bare_domains_not_searched` | No se han buscado los nombres de dominio sueltos del texto (los que no empiezan por http), porque falta una lista. | Domain names standing alone in the text (those not starting with http) were not searched, because a list is missing. |
| `check_issue_wifi_password_holds_address` | Este código lleva una contraseña de wifi que parece contener una dirección (un enlace, un dominio o un correo). EgtKorin no la muestra y no la ha comprobado. | This code has a wifi password that seems to contain an address (a link, a domain or an e-mail). EgtKorin does not show it and has not checked it. |
| `check_issue_text_too_long` | El texto es demasiado largo y no se ha leído: no se ha comprobado. | The text is too long and was not read: it has not been checked. |
| `check_issue_report_too_large` | El resultado es demasiado largo para mostrarlo entero: algunos enlaces no se muestran aquí. Se han comprobado y cuentan para el nivel del resultado, pero aquí no puedes ver su detalle. | The result is too long to show in full: some links are not shown here. They were checked and count towards the result's level, but you cannot see their details here. |
| `check_issue_unknown` | Algo no se ha podido comprobar, por un motivo que esta versión de la app no sabe describir. | Something could not be checked, for a reason this version of the app cannot describe. |
| `check_lists_missing` | Las listas de EgtKorin aún no están en este móvil, así que no se ha podido comprobar todo. Puedes intentar actualizarlas en Ajustes. | EgtKorin's lists are not on this phone yet, so not everything could be checked. You can try to update them in Settings. |
| `check_lists_old` | Las listas tienen más de 7 días o no se ha podido leer su fecha, así que el resultado puede no estar al día. Puedes intentar actualizarlas en Ajustes. | The lists are more than 7 days old or their date could not be read, so the result may not be up to date. You can try to update them in Settings. |

### A.7 Rechazos

| Clave | Español | Inglés |
|---|---|---|
| `check_too_long` | El texto es demasiado largo para comprobarlo de una vez. Pega solo el enlace o la parte del mensaje que te preocupa. | The text is too long to check at once. Paste only the link or the part of the message you are worried about. |
| `check_refused_engine_unavailable` | El motor de comprobación no está disponible en este móvil. No se ha comprobado nada. | The checking engine is not available on this phone. Nothing has been checked. |
| `check_refused_timed_out` | La comprobación tardó demasiado y se detuvo. No se ha comprobado nada. Inténtalo de nuevo. | The check took too long and was stopped. Nothing has been checked. Try again. |
| `check_refused_failed` | No se ha podido hacer la comprobación. No se ha comprobado nada. | The check could not be done. Nothing has been checked. |

### A.8 QR: qué contiene

| Clave | Español | Inglés |
|---|---|---|
| `check_qr_contains` | Este QR contiene: %1$s | This QR code contains: %1$s |
| `check_qr_kind_url` | un enlace | a link |
| `check_qr_kind_wifi` | una red wifi | a wifi network |
| `check_qr_kind_contact` | un contacto | a contact |
| `check_qr_kind_sms` | un SMS | a text message (SMS) |
| `check_qr_kind_tel` | una llamada de teléfono | a phone call |
| `check_qr_kind_email` | un correo electrónico | an e-mail |
| `check_qr_kind_geo` | una ubicación | a location |
| `check_qr_kind_payment` | un pago | a payment |
| `check_qr_kind_text` | un texto | text |
| `check_qr_payment_note` | EgtKorin solo dice qué contiene este código de pago; no comprueba a quién pertenece la cuenta. | EgtKorin only says what this payment code contains; it does not check who owns the account. |
| `check_qr_wifi_password_hidden` | EgtKorin no muestra entero el contenido de este código, porque puede llevar la contraseña de la red. | EgtKorin does not show the full content of this code, because it may hold the network password. |
| `check_qr_security_none` | Sin contraseña (abierta) | No password (open) |
| `check_qr_field_ssid` | Nombre de la red | Network name |
| `check_qr_field_security` | Cifrado | Encryption |
| `check_qr_field_hidden` | Red oculta | Hidden network |
| `check_qr_field_name` | Nombre | Name |
| `check_qr_field_tel` | Teléfono | Phone |
| `check_qr_field_email` | Correo | E-mail |
| `check_qr_field_url` | Enlace | Link |
| `check_qr_field_number` | Número | Number |
| `check_qr_field_message` | Mensaje | Message |
| `check_qr_field_to` | Para | To |
| `check_qr_field_subject` | Asunto | Subject |
| `check_qr_field_coordinates` | Coordenadas | Coordinates |
| `check_qr_field_query` | Búsqueda | Search |
| `check_qr_field_method` | Medio de pago | Payment method |
| `check_qr_field_recipient` | Destinatario | Recipient |
| `check_qr_field_account` | Cuenta (IBAN) | Account (IBAN) |

### A.9 QR: lecturas y caídas

| Clave | Español | Inglés |
|---|---|---|
| `check_qr_no_code` | No se ha encontrado ningún código QR en la imagen. | No QR code was found in the image. |
| `check_qr_several` | La imagen tiene %1$d códigos QR distintos. Recórtala para que quede solo uno y vuelve a intentarlo. | The image has %1$d different QR codes. Crop it so only one is left and try again. |
| `check_qr_unreadable` | No se ha podido leer el QR de esta imagen. | The QR code in this image could not be read. |
| `check_qr_too_large` | La imagen o el contenido del QR es demasiado grande. No se ha leído. | The image or the QR content is too large. It was not read. |
| `check_qr_timed_out` | Leer el QR tardó demasiado y se detuvo. Prueba con otra imagen o recórtala. | Reading the QR code took too long and was stopped. Try another image or crop it. |
| `check_qr_unavailable` | Ahora no se puede leer el QR. Inténtalo en un momento. | The QR code cannot be read right now. Try again in a moment. |
| `check_qr_busy` | No se ha podido leer el QR ahora porque EgtKorin está analizando un archivo. Inténtalo en un momento. | The QR code could not be read now because EgtKorin is analysing a file. Try again in a moment. |
| `check_qr_busy_large` | No se ha podido leer el QR ahora porque EgtKorin está mirando dentro de un archivo grande. Puede tardar unos minutos. Inténtalo más tarde. | The QR code could not be read now because EgtKorin is looking inside a large file. It may take a few minutes. Try again later. |
| `check_qr_photo_tips` | Para que se lea mejor: usa una captura de pantalla si puedes; si es una foto, que el código salga entero, recto, enfocado y con buena luz, sin reflejos. | To read it better: use a screenshot if you can; if it is a photo, make sure the code is whole, straight, in focus and well lit, without reflections. |

### A.10 Cámara

| Clave | Español | Inglés |
|---|---|---|
| `check_qr_scan` | Escanear QR | Scan QR code |
| `check_qr_scan_prompt` | Pon el código QR dentro del recuadro | Place the QR code inside the frame |
| `check_camera_rationale` | Para leer un código QR con la cámara, EgtKorin necesita permiso para usarla. Solo la abre cuando tocas «Escanear QR» y mientras ves la pantalla de captura. Lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía. Si prefieres no dar el permiso, puedes elegir una imagen con el código. | To read a QR code with the camera, EgtKorin needs permission to use it. It only opens it when you tap «Scan QR code» and while you see the capture screen. What the camera sees is used in memory to read the code; it is not stored or sent. If you prefer not to give permission, you can choose an image with the code. |
| `check_qr_no_camera_permission` | Sin permiso para usar la cámara no se puede escanear. Puedes elegir una imagen con el código (una captura o una foto). Si cambias de idea, puedes dar el permiso en los ajustes de Android. | Without permission to use the camera it cannot scan. You can choose an image with the code (a screenshot or a photo). If you change your mind, you can give permission in Android settings. |
| `check_qr_camera_failed` | No se ha podido abrir la cámara. Puedes elegir una imagen con el código (una captura o una foto). | The camera could not be opened. You can choose an image with the code (a screenshot or a photo). |
| `check_qr_not_read` | No se ha leído ningún código. | No code was read. |
| `check_camera_privacy` | EgtKorin solo usa la cámara cuando tocas «Escanear QR» y mientras ves la pantalla de captura. Lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía. | EgtKorin only uses the camera when you tap «Scan QR code» and while you see the capture screen. What the camera sees is used in memory to read the code; it is not stored or sent. |
| `check_camera_rationale_continue` | Continuar | Continue |
| `check_camera_rationale_not_now` | Ahora no | Not now |

### A.11 Sin lista de webs de malware

| Clave | Español | Inglés |
|---|---|---|
| `shield_detail_no_list` | Sin lista disponible: %1$s | No list available: %1$s |
| `module_status_no_list` | Sin lista disponible | No list available |
| `shield_detail_no_list_explainer` | Las listas instaladas no traen ahora una lista de webs de malware: EgtKorin no bloquea ni señala webs por ese motivo. La lista de phishing sigue funcionando. | The installed lists do not include a malware sites list right now: EgtKorin does not block or flag websites for that reason. The phishing list keeps working. |

### A.12 Frases de coincidencia de archivos y apps

| Clave | Español | Inglés |
|---|---|---|
| `apps_known_malware_match` | Uno de sus archivos coincide con una muestra de la lista de malware conocido (fuentes de la lista: %1$s) | One of its files matches a sample in the known-malware list (list sources: %1$s) |
| `apps_known_malware_match_no_sources` | Uno de sus archivos coincide con una muestra de la lista de malware conocido | One of its files matches a sample in the known-malware list |
| `files_known_match_sentence` | Este archivo coincide con una muestra de la lista de malware conocido (fuentes de la lista: %1$s) | This file matches a sample in the known-malware list (list sources: %1$s) |
| `files_known_match_sentence_no_sources` | Este archivo coincide con una muestra de la lista de malware conocido | This file matches a sample in the known-malware list |

### A.13 Pantalla «Licencias»

| Clave | Español | Inglés |
|---|---|---|
| `licenses_list` | Lista de %1$s: %2$s | %1$s list: %2$s |
| `licenses_list_with_source` | Lista de %1$s: %2$s (su fuente se adjunta a la publicación de esta versión de EgtKorin) | %1$s list: %2$s (its source is attached to the release of this EgtKorin version) |
| `licenses_lists_unverified` | No se puede verificar la licencia de las listas incluidas. Consulta la publicación de esta versión de EgtKorin. | The licence of the bundled lists cannot be verified. See the release of this EgtKorin version. |
| `licenses_lists_release` | Publicación de esta versión: %1$s | Release of this version: %1$s |
| `licenses_list_with_lists_source` | Lista de %1$s: %2$s (su fuente se adjuntó a la publicación de las listas de EgtKorin) | %1$s list: %2$s (its source was attached to the release of EgtKorin's lists) |
| `licenses_lists_unverified_elsewhere` | No se puede verificar la licencia de las listas incluidas. Consulta la publicación de las listas de EgtKorin. | The licence of the bundled lists cannot be verified. See the release of EgtKorin's lists. |
| `licenses_lists_current` | Publicación de las listas: %1$s. Solo conserva las listas recientes y sus fuentes. | Release of the lists: %1$s. It keeps only recent lists and their sources. |
| `licenses_kind_ads` | anuncios | Ads |
| `licenses_kind_trackers` | rastreadores | Trackers |
| `licenses_kind_phishing` | phishing | Phishing |
| `licenses_kind_shorteners` | acortadores de enlaces | Link shorteners |
| `licenses_kind_psl` | sufijos públicos | Public suffixes |
| `licenses_kind_malware` | webs de malware | Malware sites |
| `licenses_kind_hashes` | hashes de malware conocido | Known malware hashes |
| `licenses_kind_hosting` | alojamientos y DNS dinámico | Hosting and dynamic DNS |
| `licenses_kind_stalkerware` | apps espía (stalkerware) | spy apps (stalkerware) |
| `licenses_lists_note` | La licencia indicada es la de cada lista compilada. Los datos de cada fuente mantienen sus propias condiciones y avisos, que están en NOTICE. | The licence shown is that of each compiled list. The data from each source keeps its own terms and notices, which are in NOTICE. |
