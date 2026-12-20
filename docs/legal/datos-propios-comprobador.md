<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Registro de los datos propios del comprobador (Plan 5c)

- **Qué es:** el registro por entrada de los datos que el proyecto escribe para el comprobador de enlaces, mensajes y
  QR: `data/marcas.json`, `data/acortadores.txt`, `data/acortadores-exactos.txt`, `data/alojamientos.txt`,
  `data/alojamientos-exactos.txt`, `data/no-precaucion.txt` y `data/parametros-de-rastreo.txt`. Para cada entrada, la página consultada (URL) y la
  fecha de consulta, como pide el método del §12 de `docs/legal/fuentes-de-datos.md`.
- **Licencia:** los siete ficheros son datos propios del proyecto bajo la licencia Apache-2.0
  (`LICENSES/Apache-2.0.txt`), no bajo la GPL. Los seis de texto llevan la cabecera
  `SPDX-License-Identifier: Apache-2.0`; `data/marcas.json`, que no admite comentarios, declara su licencia aquí y en
  `NOTICE`.
- **Criterio de entrada y descargo (`data/marcas.json`):** figuran entidades, públicas o privadas, a las que suelen
  nombrar los mensajes sobre los que avisan las autoridades de ciberseguridad o las propias entidades; no se escribe
  ninguna razón por entidad. Los nombres y dominios de `data/marcas.json` se usan solo para reconocer cuándo un
  mensaje nombra a una entidad con un enlace que no es suyo. Figurar en él no implica aval ni valoración de la
  entidad, ni ninguna relación entre ella y EgtKorin.
- **Prueba automática:** `scripts/test_data_files.py` (`CheckerOwnData`) comprueba que cada marca y dominio de
  `data/marcas.json` y cada entrada de los ficheros de texto tienen aquí su fila con página `https://` y fecha, y que
  los ficheros siguen las reglas del motor; `core/crates/korin-core/tests/check_brands_data.rs` comprueba que ningún
  dominio oficial da una señal de marca.

## Método

1. **Cada entrada se comprueba en la web del propio titular** (la marca, el servicio o el proveedor). Sin esa
   comprobación, la entrada no entra. El dato final es del proyecto.
   - **Dominio oficial de una marca:** el dominio sirve la web de la propia marca (página de inicio, acceso a la
     cuenta o web corporativa, con la marca en el título), o redirige a esa web, o la publica el propio titular en
     una página suya que lista sus sitios. Cuando la página de inicio pide una verificación anti-bots y no hay otra
     página legible, se acepta una **verificación indirecta**: el dominio sirve en `/.well-known/security.txt` una
     línea que nombra al titular, que la fila cita literal. Cada dominio verificado así se contrasta además con la
     pasada de cobertura (R-156).
   - **Acortador sin página legible en directo:** la fila dice exactamente lo que se vio (el título de la página del
     proveedor en los resultados de un buscador, con la fecha), y se reintenta en directo en la primera revisión
     mensual.
   - **Acortador, alojamiento o sitio exacto:** una página del propio proveedor que muestra el nombre como
     acortador, como dominio de subdominios gratuitos o como host donde cualquiera publica páginas o ficheros.
   - **Parámetro de rastreo:** la documentación del propio fabricante que lo describe como identificador de campaña
     o de clic añadido a los enlaces.
2. **No se ha consultado Wikidata** para esta versión: cada dominio se tomó de la web del titular.
3. **Nada se copia de listas ajenas**: ni de ClearURLs, ni de AdGuard URL Tracking, ni de ninguna otra lista de
   acortadores, alojamientos, marcas o parámetros, ni siquiera de una fuente aprobada para el canal.
4. **Solo datos de hecho**: nombres de dominio, nombres de parámetros y los nombres con los que se escribe una marca
   en un mensaje; sin logotipos, colores ni descripciones. Las marcas se nombran solo para decir qué marca puede
   suplantarse (uso referencial, art. 37.1.c) y 37.2 de la Ley 17/2001); ninguna marca ha participado en esta lista
   ni la respalda.
5. **Nombres (`names`, `names_cased`):** un nombre que, plegado, es una palabra corriente o un lugar
   (`scripts/testdata/palabras_corrientes.txt`, `scripts/testdata/lugares.txt`) va solo en `names_cased`, escrito
   como se escribe normalmente (`Correos`, `Santander`), y casa solo escrito así; en mayúsculas solo las siglas que
   también son palabras (`ING`). Con su segunda palabra es libre y va en `names` («Banco Santander»). Los demás nombres
   van en `names`, se escriban como se escriban (`SEUR`, `Temu`, `eBay`). Dos marcas no comparten ningún nombre
   plegado.
6. **Homónimos (`homonyms`):** un dominio de **otro titular con el mismo nombre** que una marca (un ayuntamiento, un
   periódico o el servicio postal de otro país). Se comprueba en la web de ese otro titular como un dominio oficial, y
   su fila dice solo qué se vio. Bajo un homónimo, esa marca no da señal por el nombre del dominio; un homónimo nunca es
   oficial, no calla ninguna otra señal ni ninguna otra marca, y figurar como homónimo no es ninguna valoración de
   nadie.
7. **Corrección:** por el canal del §4.2 de `docs/legal/fuentes-de-datos.md`; una entrada errónea se corrige en la
   versión siguiente.

## Marcas (`data/marcas.json`)

| Marca (`id`) | Dominio oficial | Página consultada | Fecha | Qué muestra |
|---|---|---|---|---|
| `correos` | `correos.es` | <https://www.correos.es/es/es/particulares> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `correos` | `correos.com` | <https://www.correos.com/> | 2026-12-20 | web corporativa del grupo (sala de prensa, transparencia), enlaza a correos.es |
| `correos-express` | `correosexpress.es` | <https://www.correosexpress.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `correos-express` | `correosexpress.com` | <https://www.correosexpress.com/> | 2026-12-20 | redirige a www.correosexpress.es |
| `seur` | `seur.com` | <https://www.seur.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título; «Copyright © SEUR» |
| `mrw` | `mrw.es` | <https://www.mrw.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `dhl` | `dhl.com` | <https://www.dhl.com/es-es/home.html> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `dhl` | `dhl.es` | <https://www.dhl.es/> | 2026-12-20 | redirige a www.dhl.com/es-es/home.html (comprobado de nuevo en la ronda de revisión) |
| `dhl` | `dhlparcel.es` | <https://dhlparcel.es/> | 2026-12-20 | por https redirige a www.dhl.com/es-es/ecommerce/home.html («Home - DHL eCommerce - España») |
| `gls` | `gls-group.com` | <https://gls-group.com/> | 2026-12-20 | página de inicio servida por el dominio, título «GLS: Parcels to people.» |
| `gls` | `gls-spain.es` | <https://www.gls-spain.es/es/> | 2026-12-20 | redirige a gls-group.com/ES/es/index/, título «GLS» |
| `gls` | `gls-group.eu` | <https://www.gls-group.eu/> | 2026-12-20 | redirige a gls-group.eu, título «GLS: Parcels to people.» |
| `fedex` | `fedex.com` | <https://www.fedex.com/global/choose-location.html> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `amazon` | `amazon.es` | <https://sell.amazon.com/global-selling> | 2026-12-20 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.com` | <https://sell.amazon.com/global-selling> | 2026-12-20 | página «Global Selling \| Sell on Amazon» servida por sell.amazon.com, con «© 2026, Amazon.com Services LLC» |
| `amazon` | `amazon.de` | <https://sell.amazon.com/global-selling> | 2026-12-20 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.fr` | <https://sell.amazon.com/global-selling> | 2026-12-20 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.it` | <https://sell.amazon.com/global-selling> | 2026-12-20 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.co.uk` | <https://sell.amazon.com/global-selling> | 2026-12-20 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `shein` | `shein.com` | <https://www.shein.com/> | 2026-12-20 | redirige a us.shein.com, tienda con la marca en el título |
| `temu` | `temu.com` | <https://www.temu.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `ebay` | `ebay.es` | <https://www.ebay.es/help/home> | 2026-12-20 | página de ayuda servida por el dominio, título «Atención al cliente de eBay», pie «Copyright © 1995-2026 eBay Inc. Todos los derechos reservados.» |
| `ebay` | `ebay.com` | <https://pages.ebay.com/securitycenter/> | 2026-12-20 | página servida por pages.ebay.com, título «eBay Security Center - Homepage \| eBay.com» (el inicio de www.ebay.com pide verificación anti-bots) |
| `wallapop` | `wallapop.com` | <https://www.wallapop.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `vinted` | `vinted.es` | <https://www.vinted.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `vinted` | `vinted.com` | <https://www.vinted.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `bbva` | `bbva.es` | <https://www.bbva.es/personas.html> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `bbva` | `bbva.com` | <https://www.bbva.com/en/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `santander` | `bancosantander.es` | <https://www.bancosantander.es/particulares/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `santander` | `santander.com` | <https://www.santander.com/es/home> | 2026-12-20 | web corporativa del grupo, con la marca en el título |
| `caixabank` | `caixabank.es` | <https://www.caixabank.es/index_es.html> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título; datos estructurados con el nombre legal CaixaBank, S.A. |
| `caixabank` | `caixabank.com` | <https://www.caixabank.com/home_es.html> | 2026-12-20 | portal corporativo, con la marca en el título |
| `caixabank` | `caixabank.cat` | <https://www.caixabank.cat/index_ca.html> | 2026-12-20 | página de inicio en catalán, título «CaixaBank - Particulars, Empreses \| CaixaBank» |
| `caixabank` | `lacaixa.es` | <https://lacaixa.es/> | 2026-12-20 | redirige (301) a www.caixabank.cat/index_ca.html |
| `sabadell` | `bancsabadell.com` | <https://www.bancsabadell.com/bsnacional/es/> | 2026-12-20 | página de inicio de la banca del titular |
| `sabadell` | `bancosabadell.com` | <https://bancosabadell.com/> | 2026-12-20 | redirige a www.bancsabadell.com/bsnacional/es/ |
| `unicaja` | `unicajabanco.es` | <https://www.unicajabanco.es/es/particulares> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `unicaja` | `unicaja.es` | <https://www.unicaja.es/> | 2026-12-20 | redirige a www.unicajabanco.es/es/particulares |
| `unicaja` | `unicajabanco.com` | <https://www.unicajabanco.com/es> | 2026-12-20 | web corporativa, título «Unicaja - Web Corporativa» |
| `kutxabank` | `kutxabank.es` | <https://portal.kutxabank.es/> | 2026-12-20 | selector de idioma del portal, con la marca en el título |
| `abanca` | `abanca.com` | <https://www.abanca.com/es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `abanca` | `abanca.es` | <https://www.abanca.es/> | 2026-12-20 | redirige a www.abanca.com (a su página «pagina-no-disponible» desde la red de la consulta) |
| `ibercaja` | `ibercaja.es` | <https://www.ibercaja.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `ibercaja` | `ibercaja.com` | <https://www.ibercaja.com/> | 2026-12-20 | web corporativa, título «Inicio - Web Corporativa \| Ibercaja Banco» |
| `openbank` | `openbank.es` | <https://www.openbank.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `openbank` | `openbank.com` | <https://openbank.com/> | 2026-12-20 | redirige a www.openbank.us |
| `openbank` | `openbank.us` | <https://www.openbank.us/> | 2026-12-20 | página de inicio, título «Online Banking \| Openbank by Santander» |
| `ing` | `ing.es` | <https://www.ing.es/> | 2026-12-20 | página de inicio servida por el dominio, título «ING ▷ Banco Online sin Comisiones \| do your thing» |
| `ing` | `ingdirect.es` | <https://www.ingdirect.es/> | 2026-12-20 | redirige a www.ing.es |
| `ing` | `ing.com` | <https://www.ing.com/> | 2026-12-20 | redirige a ing.com, título «ING global company website \| ING» |
| `cajamar` | `cajamar.es` | <https://www.cajamar.es/es/comun/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `cajamar` | `cajamar.com` | <https://cajamar.com/> | 2026-12-20 | redirige a www.cajamar.es/es/comun/ |
| `bizum` | `bizum.com` | <https://bizum.com/es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `bizum` | `bizum.es` | <https://bizum.es/> | 2026-12-20 | redirige a bizum.com/es/ |
| `paypal` | `paypal.com` | <https://www.paypal.com/es/home> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `paypal` | `paypal.es` | <https://paypal.es/> | 2026-12-20 | redirige a www.paypal.com/es/home |
| `revolut` | `revolut.com` | <https://www.revolut.com/.well-known/security.txt> | 2026-12-20 | verificación indirecta (la página de inicio pide verificación anti-bots): security.txt servido por el dominio, línea «Contact: security@revolut.com» |
| `apple` | `apple.com` | <https://www.apple.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `apple` | `icloud.com` | <https://www.icloud.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `apple` | `apple.es` | <https://www.apple.es/> | 2026-12-20 | redirige a www.apple.com/es/, título «Apple (España)» |
| `microsoft` | `microsoft.com` | <https://www.microsoft.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `microsoft` | `live.com` | <https://outlook.live.com/mail/> | 2026-12-20 | live.com redirige a outlook.live.com, acceso a Outlook |
| `microsoft` | `outlook.com` | <https://outlook.com/> | 2026-12-20 | redirige a outlook.live.com/mail/ |
| `microsoft` | `hotmail.com` | <https://hotmail.com/> | 2026-12-20 | redirige a outlook.live.com/mail/ |
| `microsoft` | `office.com` | <https://office.com/> | 2026-12-20 | redirige a m365.cloud.microsoft (Microsoft 365) |
| `microsoft` | `microsoft365.com` | <https://microsoft365.com/> | 2026-12-20 | redirige a m365.cloud.microsoft (Microsoft 365) |
| `microsoft` | `cloud.microsoft` | <https://m365.cloud.microsoft/> | 2026-12-20 | destino de office.com y microsoft365.com, inicio de sesión de Microsoft 365 |
| `microsoft` | `microsoftonline.com` | <https://login.microsoftonline.com/> | 2026-12-20 | inicio de sesión de cuentas de Microsoft, con retorno a office.com |
| `microsoft` | `office365.com` | <https://outlook.office365.com/> | 2026-12-20 | outlook.office365.com redirige a outlook.cloud.microsoft/mail/ («Outlook») |
| `google` | `google.com` | <https://www.google.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `google` | `google.es` | <https://google.es/> | 2026-12-20 | redirige a www.google.com |
| `google` | `gmail.com` | <https://gmail.com/> | 2026-12-20 | redirige al inicio de sesión de Gmail en accounts.google.com |
| `netflix` | `netflix.com` | <https://www.netflix.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `spotify` | `spotify.com` | <https://spotify.com/> | 2026-12-20 | redirige a open.spotify.com, reproductor web con la marca en el título |
| `facebook` | `facebook.com` | <https://www.facebook.com/> | 2026-12-20 | página de acceso «Facebook - log in or sign up» |
| `instagram` | `instagram.com` | <https://www.instagram.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `whatsapp` | `whatsapp.com` | <https://www.whatsapp.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título; «© WhatsApp LLC» |
| `tiktok` | `tiktok.com` | <https://www.tiktok.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `x` | `x.com` | <https://x.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `x` | `twitter.com` | <https://twitter.com/> | 2026-12-20 | redirige a x.com |
| `linkedin` | `linkedin.com` | <https://www.linkedin.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `telegram` | `telegram.org` | <https://telegram.org/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `booking` | `booking.com` | <https://www.booking.com/.well-known/security.txt> | 2026-12-20 | verificación indirecta (la página de inicio pide verificación anti-bots): security.txt servido por el dominio, línea «Contact: mailto:appsecurity@booking.com» |
| `airbnb` | `airbnb.es` | <https://www.airbnb.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `airbnb` | `airbnb.com` | <https://www.airbnb.com/> | 2026-12-20 | redirige a es.airbnb.com |
| `dropbox` | `dropbox.com` | <https://www.dropbox.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `docusign` | `docusign.com` | <https://www.docusign.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título |
| `docusign` | `docusign.net` | <https://www.docusign.net/> | 2026-12-20 | página de acceso «Docusign Account Login», donde se firman los documentos |

## Homónimos (`homonyms` de `data/marcas.json`)

Dominios de otro titular con el mismo nombre que una marca (punto 6 del método). La fila dice solo qué se vio.

| Marca (`id`) | Homónimo | Página consultada | Fecha | Qué muestra |
|---|---|---|---|---|
| `correos` | `correos.cl` | <https://www.correos.cl/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Home - Correos», con «Correos de Chile» en la descripción |
| `correos` | `correos.go.cr` | <https://correos.go.cr/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Inicio \| Correos de Costa Rica» |
| `correos` | `correos.gob.gt` | <https://www.correos.gob.gt/> | 2026-12-20 | otro titular con el mismo nombre: redirige a correos.gob.gt, título «CORREOS GUATEMALA – CORREOS GUATEMALA» |
| `santander` | `santander.es` | <https://www.santander.es/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Portal Ayuntamiento Santander» |
| `sabadell` | `sabadell.cat` | <https://www.sabadell.cat/> | 2026-12-20 | otro titular con el mismo nombre: redirige a web.sabadell.cat, título «Ajuntament de Sabadell \| Inici» |
| `telegram` | `telegram.hr` | <https://www.telegram.hr/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Telegram - najnovije vijesti, komentari, eseji i analize» |
| `telegram` | `telegram.com` | <https://www.telegram.com/.well-known/security.txt> | 2026-12-20 | otro titular con el mismo nombre, verificación indirecta: el inicio da «Access Restricted» desde aquí; el `security.txt` del dominio dice «Contact: https://www.gannett.com/responsible-disclosure-program/» |

## Acortadores (`data/acortadores.txt`)

| Acortador | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `bit.ly` | <https://dev.bitly.com/docs/tutorials/shorten-customize-links/> | 2026-12-20 | Bitly: «the resulting short link will default to bit.ly» |
| `tinyurl.com` | <https://tinyurl.com/> | 2026-12-20 | página del servicio, título «URL Shortener, Branded Short Links & Analytics \| TinyURL» |
| `t.co` | <https://help.x.com/en/using-x/url-shortener> | 2026-12-20 | título de la página del proveedor visto en los resultados de un buscador el 2026-12-20: «About X's link service (http://t.co)»; la página no se pudo abrir en directo (403); se reintenta en directo en la primera revisión mensual |
| `ow.ly` | <https://hootsuite.com/pages/owly> | 2026-12-20 | Hootsuite: «Ow.ly is Hootsuite's built-in URL shortener» |
| `is.gd` | <https://is.gd/developers.php> | 2026-12-20 | is.gd: sección de desarrolladores de sus acortadores is.gd y v.gd |
| `v.gd` | <https://is.gd/developers.php> | 2026-12-20 | is.gd: v.gd e is.gd comparten servicio y API |
| `cutt.ly` | <https://cutt.ly/> | 2026-12-20 | página del servicio Cuttly («Cuttly - URL Shortener») |
| `rebrand.ly` | <https://support.rebrandly.com/en/articles/758665-why-can-t-i-use-rebrand-ly-in-more-than-one-workspace> | 2026-12-20 | Rebrandly: «The rebrand.ly domain is the free, shared domain…» |
| `t.ly` | <https://t.ly/blog/worlds-shortest-url-shortener-t-ly> | 2026-12-20 | título de la página del proveedor visto en los resultados de un buscador el 2026-12-20: «Why T.LY is the World's Shortest URL Shortener»; la página no se pudo abrir en directo (verificación anti-bots); se reintenta en directo en la primera revisión mensual |
| `tr.ee` | <https://linktr.ee/help/en/articles/8133719-how-to-shorten-and-share-links-with-tr-ee-links> | 2026-12-20 | Linktree: «Create a tr.ee short link…» |

## Acortadores exactos (`data/acortadores-exactos.txt`)

Acortadores cuyos subdominios llevan enlaces propios del proveedor: cuentan como acortador solo con el nombre exacto.

| Acortador | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `goo.gl` | <https://developers.googleblog.com/en/google-url-shortener-links-will-no-longer-be-available/> | 2026-12-20 | Google: los enlaces del acortador tenían la forma «https://goo.gl/*», y «goo.gl links generated via Google apps (such as Maps sharing) will continue to function» |

## Alojamientos (`data/alojamientos.txt`)

| Alojamiento (sufijo) | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `github.io` | <https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages> | 2026-12-20 | GitHub Pages: sitios en <owner>.github.io |
| `netlify.app` | <https://docs.netlify.com/manage/domains/get-started-with-domains/> | 2026-12-20 | Netlify: cada sitio en site-name.netlify.app |
| `vercel.app` | <https://vercel.com/docs/domains/working-with-domains> | 2026-12-20 | Vercel: dominio asignado que termina en .vercel.app |
| `pages.dev` | <https://developers.cloudflare.com/pages/configuration/custom-domains/> | 2026-12-20 | Cloudflare Pages: subdominio *.pages.dev |
| `workers.dev` | <https://developers.cloudflare.com/workers/configuration/routing/workers-dev/> | 2026-12-20 | Cloudflare Workers: <subdominio>.workers.dev |
| `web.app` | <https://firebase.google.com/docs/hosting> | 2026-12-20 | Firebase Hosting: subdominios sin coste en web.app y firebaseapp.com |
| `firebaseapp.com` | <https://firebase.google.com/docs/hosting> | 2026-12-20 | Firebase Hosting: subdominios sin coste en web.app y firebaseapp.com |
| `appspot.com` | <https://cloud.google.com/appengine/docs/standard/how-requests-are-routed> | 2026-12-20 | App Engine: aplicaciones en *.appspot.com |
| `blogspot.com` | <https://support.google.com/blogger/answer/1233387> | 2026-12-20 | Blogger: dirección «blogspot.com» de cada blog |
| `wixsite.com` | <https://support.wix.com/en/article/keeping-the-free-wix-url> | 2026-12-20 | Wix: URL gratuita accountname.wixsite.com/siteaddress |
| `notion.site` | <https://www.notion.com/help/public-pages-and-web-publishing> | 2026-12-20 | Notion: páginas publicadas en un dominio notion.site |
| `herokuapp.com` | <https://devcenter.heroku.com/articles/custom-domains> | 2026-12-20 | Heroku: APPNAME-IDENTIFIER.herokuapp.com |
| `onrender.com` | <https://render.com/docs/web-services> | 2026-12-20 | Render: subdominio onrender.com de cada servicio |
| `azurewebsites.net` | <https://learn.microsoft.com/en-us/azure/app-service/overview-custom-domains> | 2026-12-20 | Azure App Service: myapp-00000.westus.azurewebsites.net |
| `sharepoint.com` | <https://learn.microsoft.com/en-us/sharepoint/change-your-sharepoint-domain-name> | 2026-12-20 | SharePoint: contoso.sharepoint.com por organización |
| `ngrok-free.app` | <https://ngrok.com/docs/universal-gateway/domains/> | 2026-12-20 | ngrok: ngrok-free.app, usado por las cuentas gratuitas |
| `ngrok-free.dev` | <https://ngrok.com/docs/universal-gateway/domains/> | 2026-12-20 | ngrok: ngrok-free.dev, usado por las cuentas gratuitas |
| `duckdns.org` | <https://www.duckdns.org/about.jsp> | 2026-12-20 | Duck DNS: DNS dinámico gratuito en subdominios de duckdns.org |

## Sitios exactos (`data/alojamientos-exactos.txt`)

| Host exacto | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `sites.google.com` | <https://support.google.com/a/users/answer/9310269?hl=en> | 2026-12-20 | Google Sites: dirección sites.google.com/domain/sitename |
| `docs.google.com` | <https://support.google.com/docs/answer/183965?hl=en> | 2026-12-20 | Docs Editors: publicar un archivo de Docs y enviar la URL a cualquiera |
| `drive.google.com` | <https://support.google.com/drive/answer/2494822?hl=en> | 2026-12-20 | Drive: compartir con «Anyone with the link» |
| `script.google.com` | <https://developers.google.com/apps-script/guides/web?hl=en> | 2026-12-20 | Apps Script: aplicaciones web en https://script.google.com/.../exec |
| `storage.googleapis.com` | <https://docs.cloud.google.com/storage/docs/request-endpoints?hl=en> | 2026-12-20 | Cloud Storage: storage.googleapis.com/BUCKET_NAME/OBJECT_NAME, anónimo para objetos públicos |
| `raw.githubusercontent.com` | <https://docs.github.com/en/rest/repos/contents> | 2026-12-20 | GitHub: download_url https://raw.githubusercontent.com/<propietario>/<repo>/… |
| `gist.github.com` | <https://docs.github.com/en/get-started/writing-on-github/editing-and-sharing-content-with-gists/creating-gists> | 2026-12-20 | GitHub Gist: gists en gist.github.com |
| `gist.githubusercontent.com` | <https://docs.github.com/en/rest/gists/gists> | 2026-12-20 | GitHub: raw_url https://gist.githubusercontent.com/<usuario>/… |
| `1drv.ms` | <https://support.microsoft.com/en-us/office/share-onedrive-files-and-folders-9fcc2f7d-de0c-4cec-93b0-a82024800c07> | 2026-12-20 | OneDrive: «https://1drv.ms is the shortened URL for OneDrive» |

## Exclusiones de «Precaución» (`data/no-precaucion.txt`)

Sin entradas: el comprobador no usa todavía ninguna fuente ajena de acortadores o alojamientos.

## Parámetros de rastreo (`data/parametros-de-rastreo.txt`)

| Parámetro | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `utm_*` | <https://support.google.com/analytics/answer/10917952?hl=en> | 2026-12-20 | Google Analytics: parámetros de campaña utm_source, utm_medium, utm_campaign… |
| `gclid` | <https://support.google.com/google-ads/answer/9744275?hl=en> | 2026-12-20 | Google Ads: Google Click Identifier (GCLID) |
| `gbraid` | <https://developers.google.com/google-ads/api/docs/conversions/upload-clicks> | 2026-12-20 | Google Ads API: identificadores de clic gclid / gbraid / wbraid |
| `wbraid` | <https://developers.google.com/google-ads/api/docs/conversions/upload-clicks> | 2026-12-20 | Google Ads API: identificadores de clic gclid / gbraid / wbraid |
| `dclid` | <https://support.google.com/campaignmanager/answer/9182069?hl=en> | 2026-12-20 | Campaign Manager 360: DCLID añadido al final de la URL de destino |
| `srsltid` | <https://support.google.com/merchants/answer/11127659?hl=en> | 2026-12-20 | Merchant Center: www.example.com/?srsltid=… |
| `fbclid` | <https://developers.facebook.com/docs/marketing-api/conversions-api/parameters/fbp-and-fbc/> | 2026-12-20 | Meta: parámetro de consulta fbclid de la URL |
| `msclkid` | <https://learn.microsoft.com/en-us/advertising/campaign-management-service/accountproperty> | 2026-12-20 | Microsoft Advertising: autoetiquetado del parámetro MSCLKID |
| `mc_cid` | <https://mailchimp.com/developer/marketing/docs/e-commerce/> | 2026-12-20 | Mailchimp: «Campaign ID tracking parameter» |
| `mc_eid` | <https://mailchimp.com/developer/marketing/docs/e-commerce/> | 2026-12-20 | Mailchimp: «Email ID tracking parameter» |
| `yclid` | <https://yandex.com/support/direct/en/statistics/url-tags> | 2026-12-20 | Yandex Direct: etiqueta yclid |
| `ttclid` | <https://ads.tiktok.com/help/article/tiktok-click-id?lang=en> | 2026-12-20 | TikTok: «TikTok Click ID (TTCLID) is a tracking parameter appended to a landing page URL» |
| `twclid` | <https://docs.x.com/x-ads-api/measurement/web-conversions> | 2026-12-20 | X Ads: Click ID (twclid) |
| `li_fat_id` | <https://learn.microsoft.com/en-us/linkedin/marketing/conversions/enabling-first-party-cookies> | 2026-12-20 | LinkedIn: li_fat_id de las URL de destino de los anuncios |


