<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Registro de los datos propios del comprobador (Plan 5c)

- **Qué es:** el registro por entrada de los datos que el proyecto escribe para el comprobador de enlaces, mensajes y
  QR: `data/marcas.json`, `data/acortadores.txt`, `data/acortadores-exactos.txt`, `data/alojamientos.txt`,
  `data/alojamientos-exactos.txt`, `data/no-precaucion.txt` y `data/parametros-de-rastreo.txt`. Para cada entrada,
  la página consultada (URL) y la fecha de consulta, como pide el método del §12 de `docs/legal/fuentes-de-datos.md`.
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
     línea que nombra al titular, que la fila cita literal. Cada dominio verificado así se contrasta además con una
     pasada de cobertura sobre la lista de popularidad, antes de la versión 1.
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
5. **Tokens y nombres.** Un token de 3 letras (`dhl`, `mrw`, `gls`, `dgt`) solo casa como una parte entera y exacta del
   nombre del servidor, nunca por parecido. Un nombre que, plegado, es una palabra corriente o un lugar
   (`scripts/testdata/palabras_corrientes.txt`, `scripts/testdata/lugares.txt`) va solo en `names_cased`, escrito
   como se escribe normalmente (`Correos`, `Santander`), y casa solo escrito así; en mayúsculas solo las siglas que
   también son palabras (`ING`, `UPS`, `ONCE`, `DIA`). Un nombre de `names_cased` solo cuenta como remitente cuando es
   todo el texto antes de los dos puntos o toda la primera línea («Correos:» sí; «Correos electrónicos:» no). Con su
   segunda palabra, un nombre es libre y va en `names` («Banco Santander»). Los demás nombres van en `names`, se
   escriban como se escriban (`SEUR`, `Temu`, `eBay`). Dos marcas no comparten ningún nombre plegado.
6. **Homónimos (`homonyms`):** un dominio **de otro titular con el mismo nombre, o del propio titular para páginas
   de sus usuarios** (un ayuntamiento, un periódico o el servicio postal de otro país; `paypal.me`, `t.me`). Se
   comprueba en la web de ese titular como un dominio oficial, y su fila dice de cuál de los dos se trata y solo qué
   se vio. Bajo un homónimo, esa marca no da señal por el nombre del dominio; un homónimo nunca es
   oficial, no calla ninguna otra señal ni ninguna otra marca, y figurar como homónimo no es ninguna valoración de
   nadie.
7. **Corrección:** por el canal del §4.2 de `docs/legal/fuentes-de-datos.md`; una entrada errónea se corrige en la
   versión siguiente.
8. **Entidades (`data/marcas.json`):** el criterio de entrada es el de la cabecera, el mismo para todas. Solo
   entidades (`empresa` u `organismo`, tabla «Entidades»), nunca personas físicas. Solo sus nombres y sus dominios
   oficiales, en texto; ningún logotipo, emblema, escudo, color ni icono, ni aquí ni en la app, que nunca habla en
   nombre de una entidad. Cuando un titular publica su propia lista de webs, sus dominios entran con esa página como
   fuente: para Google, los de su lista de dominios de búsqueda de los países de la Unión Europea y del Espacio
   Económico Europeo, Suiza, el Reino Unido, Andorra, Gibraltar, Marruecos y los de habla hispana (el lector admite
   64 dominios por marca). Un servicio que forma parte de una administración figura con el dominio registrable de
   esa administración (`gencat.cat`, `comunidad.madrid`), salvo que ese dominio aloje páginas de terceros.
9. **Petición de una entidad para salir de la lista:** por la vía formal del punto 7; se estudia, sin retirada
   previa, porque esta lista no es una lista de peligro: protege a la entidad y a quien recibe sus mensajes.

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
| `ing` | `ing.es` | <https://www.ing.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («ING ▷ …») |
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
| `google` | `google.at` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.at» |
| `google` | `google.be` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.be» |
| `google` | `google.bg` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.bg» |
| `google` | `google.hr` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.hr» |
| `google` | `google.com.cy` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.cy» |
| `google` | `google.cz` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.cz» |
| `google` | `google.dk` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.dk» |
| `google` | `google.ee` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.ee» |
| `google` | `google.fi` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.fi» |
| `google` | `google.fr` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.fr» |
| `google` | `google.de` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.de» |
| `google` | `google.gr` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.gr» |
| `google` | `google.hu` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.hu» |
| `google` | `google.ie` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.ie» |
| `google` | `google.it` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.it» |
| `google` | `google.lv` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.lv» |
| `google` | `google.lt` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.lt» |
| `google` | `google.lu` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.lu» |
| `google` | `google.com.mt` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.mt» |
| `google` | `google.nl` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.nl» |
| `google` | `google.pl` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.pl» |
| `google` | `google.pt` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.pt» |
| `google` | `google.ro` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.ro» |
| `google` | `google.sk` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.sk» |
| `google` | `google.si` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.si» |
| `google` | `google.se` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.se» |
| `google` | `google.is` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.is» |
| `google` | `google.li` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.li» |
| `google` | `google.no` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.no» |
| `google` | `google.ch` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.ch» |
| `google` | `google.co.uk` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.co.uk» |
| `google` | `google.cat` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.cat» |
| `google` | `google.ad` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.ad» |
| `google` | `google.com.gi` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.gi» |
| `google` | `google.co.ma` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.co.ma» |
| `google` | `google.com.ar` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.ar» |
| `google` | `google.com.bo` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.bo» |
| `google` | `google.cl` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.cl» |
| `google` | `google.com.co` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.co» |
| `google` | `google.co.cr` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.co.cr» |
| `google` | `google.com.cu` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.cu» |
| `google` | `google.com.do` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.do» |
| `google` | `google.com.ec` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.ec» |
| `google` | `google.com.sv` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.sv» |
| `google` | `google.com.gt` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.gt» |
| `google` | `google.hn` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.hn» |
| `google` | `google.com.mx` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.mx» |
| `google` | `google.com.ni` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.ni» |
| `google` | `google.com.pa` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.pa» |
| `google` | `google.com.py` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.py» |
| `google` | `google.com.pe` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.pe» |
| `google` | `google.com.pr` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.pr» |
| `google` | `google.com.uy` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.com.uy» |
| `google` | `google.co.ve` | <https://www.google.com/supported_domains> | 2026-12-20 | lista de dominios del titular servida por google.com; incluye «.google.co.ve» |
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
| `ctt-express` | `cttexpress.com` | <https://www.cttexpress.com/> | 2026-12-20 | página de inicio servida por el dominio, título «CTT Express \| Empresa de Paquetería y Mensajería» |
| `zeleris` | `zeleris.com` | <https://www.zeleris.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Zeleris \| …») |
| `tipsa` | `tip-sa.com` | <https://www.tip-sa.com/> | 2026-12-20 | redirige a www.tip-sa.com/es, título «Transporte mensajería y paquetería urgente TIPSA» |
| `paack` | `paack.co` | <https://www.paack.co/> | 2026-12-20 | página de inicio servida por el dominio, título «Business Courier & Parcel Delivery Service \| Paack» |
| `packlink` | `packlink.es` | <https://www.packlink.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Comparador de envío de paquetes por mensajería - Packlink» |
| `caja-rural` | `grupocajarural.es` | <https://www.grupocajarural.es/> | 2026-12-20 | redirige a www.grupocajarural.es/es, título «Grupo Caja Rural \| Grupo Caja Rural» |
| `caja-rural` | `ruralvia.com` | <https://www.ruralvia.com/> | 2026-12-20 | redirige a www.grupocajarural.es/es, título «Grupo Caja Rural \| Grupo Caja Rural» |
| `caja-rural` | `cajarural.com` | <https://www.cajarural.com/> | 2026-12-20 | redirige a www.grupocajarural.es/es, título «Grupo Caja Rural \| Grupo Caja Rural» |
| `laboral-kutxa` | `laboralkutxa.com` | <https://www.laboralkutxa.com/> | 2026-12-20 | página de inicio servida por el dominio, título «Laboral Kutxa» |
| `banca-march` | `bancamarch.es` | <https://www.bancamarch.es/> | 2026-12-20 | redirige a www.bancamarch.es/es/, con la marca en el título («… - Banca March») |
| `cetelem` | `cetelem.es` | <https://www.cetelem.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Préstamos, tarjetas y seguros con Banco Cetelem S.A.U» |
| `cofidis` | `cofidis.es` | <https://www.cofidis.es/> | 2026-12-20 | redirige a /es/index.html, con la marca en el título («… \| Cofidis») |
| `myinvestor` | `myinvestor.es` | <https://myinvestor.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en las palabras clave («myinvestor, …») |
| `pibank` | `pibank.es` | <https://www.pibank.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Pibank España, …») |
| `mediolanum` | `bancomediolanum.es` | <https://www.bancomediolanum.es/> | 2026-12-20 | redirige a /es/, título «Home - Banco Mediolanum» |
| `mediolanum` | `mediolanum.es` | <https://www.mediolanum.es/> | 2026-12-20 | redirige a www.bancomediolanum.es y de ahí a /es/, título «Home - Banco Mediolanum» |
| `deutsche-bank` | `deutsche-bank.es` | <https://www.deutsche-bank.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Servicios financieros para particulares y empresas – Deutsche Bank» |
| `self-bank` | `selfbank.es` | <https://www.selfbank.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Self Bank \| …») |
| `agencia-tributaria` | `agenciatributaria.gob.es` | <https://www.agenciatributaria.gob.es/> | 2026-12-20 | redirige a sede.agenciatributaria.gob.es, título «Agencia Tributaria: Inicio» |
| `agencia-tributaria` | `agenciatributaria.es` | <https://www.agenciatributaria.es/> | 2026-12-20 | redirige a sede.agenciatributaria.gob.es, título «Agencia Tributaria: Inicio» |
| `seguridad-social` | `seg-social.gob.es` | <https://sede.seg-social.gob.es/> | 2026-12-20 | redirige a /wps/portal/sede/sede/Inicio, servido por sede.seg-social.gob.es, con «Sede electrónica de la Seguridad Social» en la página |
| `seguridad-social` | `seg-social.es` | <https://sede.seg-social.gob.es/wps/portal/sede/sede/Inicio> | 2026-12-20 | la sede electrónica del titular (sede.seg-social.gob.es) enlaza a «https://www.seg-social.es/» como su portal; el inicio de www.seg-social.es pide una verificación anti-bots desde aquí |
| `dgt` | `dgt.es` | <https://www.dgt.es/> | 2026-12-20 | redirige a www.dgt.es/inicio/, título «DGT - Inicio» |
| `dgt` | `dgt.gob.es` | <https://sede.dgt.gob.es/> | 2026-12-20 | servido por sede.dgt.gob.es, título «Sede Electrónica DGT - Sede Electrónica de la DGT.» |
| `sepe` | `sepe.es` | <https://www.sepe.es/> | 2026-12-20 | redirige a /HomeSepe, título «Servicio Publico de Empleo Estatal SEPE» |
| `sepe` | `sepe.gob.es` | <https://sede.sepe.gob.es/> | 2026-12-20 | servido por sede.sepe.gob.es, con «Sede Electrónica del SEPE - Servicio Público de Empleo Estatal» en la página |
| `incibe` | `incibe.es` | <https://www.incibe.es/ciudadania> | 2026-12-20 | página servida por el dominio, título «Ciudadanía \| INCIBE» |
| `policia-nacional` | `policia.es` | <https://www.policia.es/> | 2026-12-20 | redirige a /_es/index.php, título «Portal web de la Policía Nacional - España» |
| `guardia-civil` | `guardiacivil.es` | <https://www.guardiacivil.es/> | 2026-12-20 | redirige a web.guardiacivil.es/es, con el encabezado «Portal Web de la Guardia Civil» |
| `mossos` | `gencat.cat` | <https://mossos.gencat.cat/> | 2026-12-20 | servido bajo gencat.cat, dominio de la Generalitat de Catalunya (en <https://gencat.cat/>, título «Inici. Generalitat de Catalunya»); redirige a /ca/inici, título «Inici. Mossos d'Esquadra» |
| `endesa` | `endesa.com` | <https://www.endesa.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Endesa: …») |
| `naturgy` | `naturgy.es` | <https://www.naturgy.es/> | 2026-12-20 | redirige a www.naturgy.es/hogar, con la marca en el título («… \| Naturgy») |
| `naturgy` | `naturgy.com` | <https://www.naturgy.com/> | 2026-12-20 | página de inicio servida por el dominio, título «Inicio - Naturgy» |
| `repsol` | `repsol.es` | <https://www.repsol.es/> | 2026-12-20 | redirige a www.repsol.es/particulares/, título «Repsol: soluciones de energía, luz, gas, movilidad y solar» |
| `repsol` | `repsol.com` | <https://www.repsol.com/> | 2026-12-20 | redirige a /es/index.cshtml, con la marca en el título («Repsol, …») |
| `totalenergies` | `totalenergies.es` | <https://www.totalenergies.es/> | 2026-12-20 | redirige a /es/hogares, con la marca en el título («TotalEnergies - …») |
| `holaluz` | `holaluz.com` | <https://www.holaluz.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («… - Holaluz») |
| `octopus-energy` | `octopusenergy.es` | <https://octopusenergy.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Octopus Energy: … \| Octopus Energy») |
| `energia-xxi` | `energiaxxi.com` | <https://www.energiaxxi.com/> | 2026-12-20 | página de inicio servida por el dominio, título «Energía XXI» |
| `movistar` | `movistar.es` | <https://www.movistar.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Movistar: …») |
| `movistar` | `telefonica.es` | <https://www.telefonica.es/> | 2026-12-20 | redirige a /es/, con la marca en el título («Telefónica: …») |
| `movistar` | `telefonica.com` | <https://www.telefonica.com/> | 2026-12-20 | redirige a /es/, con la marca en el título («Telefónica: …») |
| `movistar` | `movistar.com` | <https://www.movistar.com/> | 2026-12-20 | redirige a www.telefonica.com/es/nosotros/marcas/movistar/, título «Movistar - Telefónica» |
| `vodafone` | `vodafone.es` | <https://www.vodafone.es/> | 2026-12-20 | redirige a /c/particulares/es/, título «Vodafone España \| Fibra, 5G, telefonía móvil y TV» |
| `vodafone` | `vodafone.com` | <https://www.vodafone.com/> | 2026-12-20 | página de inicio servida por el dominio, título «Vodafone» |
| `orange` | `orange.es` | <https://www.orange.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Orange: …») |
| `orange` | `orange.com` | <https://www.orange.com/> | 2026-12-20 | redirige a /en, título «Homepage \| Corporate Website of Orange» |
| `yoigo` | `yoigo.com` | <https://www.yoigo.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Yoigo® …») |
| `masmovil` | `masmovil.es` | <https://www.masmovil.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («MASMOVIL: …») |
| `digi` | `digimobil.es` | <https://www.digimobil.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («DIGI \| …») |
| `pepephone` | `pepephone.com` | <https://www.pepephone.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Pepephone: …») |
| `jazztel` | `jazztel.com` | <https://www.jazztel.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Jazztel: …») |
| `lowi` | `lowi.es` | <https://www.lowi.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Lowi \| …») |
| `simyo` | `simyo.es` | <https://www.simyo.es/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («… \| simyo») |
| `euskaltel` | `euskaltel.com` | <https://www.euskaltel.com/> | 2026-12-20 | página de inicio servida por el dominio, con la marca en el título («Euskaltel: …») |
| `renfe` | `renfe.com` | <https://www.renfe.com/es/es> | 2026-12-20 | página servida por el dominio, con la marca en el título («Renfe \| …»), «© Renfe - Todos los derechos reservados» |
| `adif` | `adif.es` | <https://www.adif.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Administrador de Infraestructuras Ferroviarias - Adif» |
| `ouigo` | `ouigo.com` | <https://www.ouigo.com/es> | 2026-12-20 | redirige a /es/, con la marca en el título («… \| Ouigo») |
| `euskotren` | `euskotren.eus` | <https://www.euskotren.eus/> | 2026-12-20 | redirige a euskotren.euskadi.eus/hasiera/, título «Hasiera \| Euskotren» |
| `euskotren` | `euskotren.euskadi.eus` | <https://euskotren.euskadi.eus/> | 2026-12-20 | redirige a /hasiera/, título «Hasiera \| Euskotren» |
| `aena` | `aena.es` | <https://www.aena.es/> | 2026-12-20 | redirige a /es/pasajeros/pasajeros.html, título «Información para nuestros pasajeros \| Aena» |
| `metro-de-madrid` | `metromadrid.es` | <https://www.metromadrid.es/> | 2026-12-20 | redirige a /es, título «Página principal \| Metro de Madrid» |
| `tmb` | `tmb.cat` | <https://www.tmb.cat/> | 2026-12-20 | página de inicio servida por el dominio, título «TMB – metro bus Barcelona \| Transports Metropolitans de Barcelona» |
| `metro-bilbao` | `metrobilbao.eus` | <https://www.metrobilbao.eus/> | 2026-12-20 | redirige a /es, título «Metro Bilbao» |
| `metrovalencia` | `metrovalencia.es` | <https://www.metrovalencia.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Home - Metrovalencia» |
| `metrovalencia` | `fgv.es` | <https://www.fgv.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Home - FGV» |
| `metro-de-sevilla` | `metro-sevilla.es` | <https://www.metro-sevilla.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Metro de Sevilla» |
| `metro-de-malaga` | `metromalaga.es` | <https://www.metromalaga.es/> | 2026-12-20 | redirige a metromalaga.es, título «Metro de Málaga - Metro de Málaga» |
| `sermas` | `comunidad.madrid` | <https://www.comunidad.madrid/salud> | 2026-12-20 | página «Salud \| Comunidad de Madrid» servida por el dominio, con los servicios «ofrecidos por el Servicio Madrileño de Salud» |
| `sas` | `juntadeandalucia.es` | <https://sspa.juntadeandalucia.es/> | 2026-12-20 | servido bajo juntadeandalucia.es, dominio de la Junta de Andalucía (en <https://www.juntadeandalucia.es/>, título «Junta de Andalucía - Portal oficial»); título «Página inicial \| Servicio Andaluz de Salud - Junta de Andalucia» |
| `catsalut` | `gencat.cat` | <https://catsalut.gencat.cat/> | 2026-12-20 | servido bajo gencat.cat, dominio de la Generalitat de Catalunya (en <https://gencat.cat/>, título «Inici. Generalitat de Catalunya»); redirige a /ca/inici/, título «Inici. CatSalut. Servei Català de la Salut» |
| `gva-sanitat` | `gva.es` | <https://www.san.gva.es/> | 2026-12-20 | servido bajo gva.es, dominio de la Generalitat Valenciana (en <https://www.gva.es/>, redirige a /va/, título «Inici - Portal web de la Generalitat Valenciana - Generalitat Valenciana»); redirige a www.san.gva.es/va/web/sanidad, título «Inici - Sanitat - Conselleria de Sanitat» |
| `sergas` | `sergas.es` | <https://www.sergas.es/> | 2026-12-20 | redirige a www.sergas.gal, título «Inicio - Consellería de Sanidade - Servizo Galego de Saúde» |
| `sergas` | `sergas.gal` | <https://www.sergas.gal/> | 2026-12-20 | página de inicio servida por el dominio, título «Inicio - Consellería de Sanidade - Servizo Galego de Saúde» |
| `osakidetza` | `euskadi.eus` | <https://osakidetza.euskadi.eus/> | 2026-12-20 | servido bajo euskadi.eus, dominio del Gobierno Vasco (en <https://www.euskadi.eus/>, redirige a /hasiera/, título «Euskadi.eus - Eusko Jaurlaritzaren informazioa, tramiteak eta zerbitzuak»); redirige a /ataria/, título «Osakidetza - Hasiera» |
| `sacyl` | `saludcastillayleon.es` | <https://www.saludcastillayleon.es/> | 2026-12-20 | redirige a /es; en la página, el enlace de la cabecera «SACYL - Sanidad» y el texto «SACYL pone a disposición de los usuarios este servicio…»; descripción «Página principal - Portal de Salud de la Junta de Castilla y León» |
| `sescam` | `castillalamancha.es` | <https://sanidad.castillalamancha.es/> | 2026-12-20 | servido bajo castillalamancha.es, dominio del Gobierno de Castilla-La Mancha (en <https://www.castillalamancha.es/>, título «Homepage \| Gobierno de Castilla-La Mancha»); título «Servicio de Salud de Castilla-La Mancha» |
| `sescam` | `jccm.es` | <https://sescam.jccm.es/> | 2026-12-20 | servido bajo jccm.es, dominio de la Junta de Comunidades de Castilla-La Mancha (en <https://www.jccm.es/>, título «Página de inicio \| Sede Electrónica de la Junta de Comunidades de Castilla-La Mancha»); redirige a sanidad.castillalamancha.es, título «Servicio de Salud de Castilla-La Mancha» |
| `murciasalud` | `murciasalud.es` | <https://www.murciasalud.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Home - murciasalud», con «Servicio Murciano de Salud» en la cabecera |
| `ib-salut` | `ibsalut.es` | <https://www.ibsalut.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Inici - IB-SALUT \| Servei de Salut de les Illes Balears» |
| `scsalud` | `scsalud.es` | <https://www.scsalud.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Salud Cantabria», logotipo con el texto «Servicio Cántabro de Salud» |
| `rioja-salud` | `riojasalud.es` | <https://www.riojasalud.es/> | 2026-12-20 | página de inicio servida por el dominio, título «Portada riojasalud.es - Rioja Salud» |
| `salud-aragon` | `saludinforma.es` | <https://www.saludinforma.es/> | 2026-12-20 | redirige a /portalsi/web/salud/inicio, título «SaludInforma - Inicio», pie «© Gobierno de Aragón. Departamento de Sanidad. 2026» |

## Entidades (`kind` de cada marca de `data/marcas.json`)

Cada marca es una entidad: `empresa` (una sociedad, pública o privada) u `organismo` (una administración pública
o un organismo suyo). Nunca una persona física.

| Marca (`id`) | Tipo |
|---|---|
| `correos` | empresa |
| `correos-express` | empresa |
| `seur` | empresa |
| `mrw` | empresa |
| `dhl` | empresa |
| `gls` | empresa |
| `fedex` | empresa |
| `amazon` | empresa |
| `shein` | empresa |
| `temu` | empresa |
| `ebay` | empresa |
| `wallapop` | empresa |
| `vinted` | empresa |
| `bbva` | empresa |
| `santander` | empresa |
| `caixabank` | empresa |
| `sabadell` | empresa |
| `unicaja` | empresa |
| `kutxabank` | empresa |
| `abanca` | empresa |
| `ibercaja` | empresa |
| `openbank` | empresa |
| `ing` | empresa |
| `cajamar` | empresa |
| `bizum` | empresa |
| `paypal` | empresa |
| `revolut` | empresa |
| `apple` | empresa |
| `microsoft` | empresa |
| `google` | empresa |
| `netflix` | empresa |
| `spotify` | empresa |
| `facebook` | empresa |
| `instagram` | empresa |
| `whatsapp` | empresa |
| `tiktok` | empresa |
| `x` | empresa |
| `linkedin` | empresa |
| `telegram` | empresa |
| `booking` | empresa |
| `airbnb` | empresa |
| `dropbox` | empresa |
| `docusign` | empresa |
| `ctt-express` | empresa |
| `zeleris` | empresa |
| `tipsa` | empresa |
| `paack` | empresa |
| `packlink` | empresa |
| `caja-rural` | empresa |
| `laboral-kutxa` | empresa |
| `banca-march` | empresa |
| `cetelem` | empresa |
| `cofidis` | empresa |
| `myinvestor` | empresa |
| `pibank` | empresa |
| `mediolanum` | empresa |
| `deutsche-bank` | empresa |
| `self-bank` | empresa |
| `agencia-tributaria` | organismo |
| `seguridad-social` | organismo |
| `dgt` | organismo |
| `sepe` | organismo |
| `incibe` | empresa |
| `policia-nacional` | organismo |
| `guardia-civil` | organismo |
| `mossos` | organismo |
| `endesa` | empresa |
| `naturgy` | empresa |
| `repsol` | empresa |
| `totalenergies` | empresa |
| `holaluz` | empresa |
| `octopus-energy` | empresa |
| `energia-xxi` | empresa |
| `movistar` | empresa |
| `vodafone` | empresa |
| `orange` | empresa |
| `yoigo` | empresa |
| `masmovil` | empresa |
| `digi` | empresa |
| `pepephone` | empresa |
| `jazztel` | empresa |
| `lowi` | empresa |
| `simyo` | empresa |
| `euskaltel` | empresa |
| `renfe` | empresa |
| `adif` | organismo |
| `ouigo` | empresa |
| `euskotren` | empresa |
| `aena` | empresa |
| `metro-de-madrid` | empresa |
| `tmb` | empresa |
| `metro-bilbao` | empresa |
| `metrovalencia` | empresa |
| `metro-de-sevilla` | empresa |
| `metro-de-malaga` | empresa |
| `sermas` | organismo |
| `sas` | organismo |
| `catsalut` | organismo |
| `gva-sanitat` | organismo |
| `sergas` | organismo |
| `osakidetza` | organismo |
| `sacyl` | organismo |
| `sescam` | organismo |
| `murciasalud` | organismo |
| `ib-salut` | organismo |
| `scsalud` | organismo |
| `rioja-salud` | organismo |
| `salud-aragon` | organismo |

## Homónimos (`homonyms` de `data/marcas.json`)

Dominios de otro titular con el mismo nombre, o del propio titular para páginas de sus usuarios (punto 6 del
método). La fila dice solo qué se vio.

| Marca (`id`) | Homónimo | Página consultada | Fecha | Qué muestra |
|---|---|---|---|---|
| `correos` | `correos.cl` | <https://www.correos.cl/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Home - Correos», con «Correos de Chile» en la descripción |
| `correos` | `correos.go.cr` | <https://correos.go.cr/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Inicio \| Correos de Costa Rica» |
| `correos` | `correos.gob.gt` | <https://www.correos.gob.gt/> | 2026-12-20 | otro titular con el mismo nombre: redirige a correos.gob.gt, título «CORREOS GUATEMALA – CORREOS GUATEMALA» |
| `santander` | `santander.es` | <https://www.santander.es/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Portal Ayuntamiento Santander» |
| `sabadell` | `sabadell.cat` | <https://www.sabadell.cat/> | 2026-12-20 | otro titular con el mismo nombre: redirige a web.sabadell.cat, título «Ajuntament de Sabadell \| Inici» |
| `telegram` | `telegram.hr` | <https://www.telegram.hr/> | 2026-12-20 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Telegram - najnovije vijesti, komentari, eseji i analize» |
| `telegram` | `telegram.com` | <https://www.telegram.com/.well-known/security.txt> | 2026-12-20 | otro titular con el mismo nombre, verificación indirecta: el inicio da «Access Restricted» desde aquí; el `security.txt` del dominio dice «Contact: https://www.gannett.com/responsible-disclosure-program/» |
| `paypal` | `paypal.me` | <https://www.paypal.com/paypalme/> | 2026-12-20 | dominio del propio titular para páginas de sus usuarios: paypal.me redirige a www.paypal.me y de ahí a www.paypal.com/paypalme/, título «PayPal.Me», con «Get your very own PayPal.Me link» y enlaces de ejemplo «paypal.me/…» |
| `telegram` | `t.me` | <https://telegram.org/faq?setln=es> | 2026-12-20 | dominio del propio titular para páginas de sus usuarios: t.me redirige a telegram.org («Telegram Messenger»); las preguntas frecuentes del titular dicen «puedes darle a las personas un enlace como t.me/username o username.t.me» |
| `telegram` | `telegram.me` | <https://telegram.org/faq?setln=es> | 2026-12-20 | dominio del propio titular para páginas de sus usuarios: telegram.me redirige a telegram.org («Telegram Messenger»); en las preguntas frecuentes del titular, el enlace del texto «t.me/username» apunta a https://telegram.me/username; https://telegram.me/telegram sirve «Telegram: View @telegram» |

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
| `paypal.me` | <https://www.paypal.com/paypalme/> | 2026-12-20 | PayPal.Me: «Get your very own PayPal.Me link», enlaces de ejemplo «paypal.me/…» |
| `t.me` | <https://telegram.org/faq?setln=es> | 2026-12-20 | Telegram: «puedes darle a las personas un enlace como t.me/username» |
| `telegram.me` | <https://telegram.org/faq?setln=es> | 2026-12-20 | Telegram: el enlace del texto «t.me/username» apunta a https://telegram.me/username |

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


