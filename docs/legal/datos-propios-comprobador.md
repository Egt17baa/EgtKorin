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

1. **Cada entrada se comprueba con una prueba que depende del propio titular** (la marca, el servicio o el
   proveedor) **o de una autoridad pública**: una página del titular o, para un dominio de marca, uno de los registros
   públicos que se describen abajo. Sin esa comprobación, la entrada no entra. El dato final es del proyecto.
   - **Dominio oficial de una marca:** la fila dice cuál de estas pruebas se vio:
     - el dominio sirve la web de la propia marca;
     - una página o dirección del titular, bajo un dominio ya oficial, lleva al dominio: lo lista o lo enlaza como sitio
       del titular, redirige a él, o carga o declara direcciones que están bajo él;
     - un **registro público de infraestructura que controla el titular**: la zona del dominio la
       responden servidores de nombres que están bajo un dominio oficial de la marca, o los mismos servidores propios del
       titular que responden un dominio oficial; o un certificado de los registros públicos de certificados, emitido
       para el titular o con un dominio oficial como nombre principal, cubre a la vez un dominio oficial y el dominio.
       No valen los servidores ni los certificados que un proveedor comparte entre clientes. La fila dice qué registro es.
       No basta con que el registro del dominio delegue en los servidores del titular: tienen que responder por la zona,
       porque quien registra un dominio elige a qué servidores apunta. Si el dominio no tiene web propia, la página de la fila
       es la del titular, y la prueba es la respuesta de los servidores en la fecha indicada;
     - un **registro o boletín oficial** de una autoridad pública que nombra a la entidad y da el dominio, o una
       dirección bajo él, como su sitio. La fila dice qué registro es, enlaza a la página consultada y da la fecha. No
       vale un directorio privado, ni un registro donde cualquiera escribe el dato sin que la autoridad lo publique
       como suyo;
     - **verificación indirecta**, cuando la página de inicio pide una verificación anti-bots y no hay otra página
       legible: el dominio sirve en `/.well-known/security.txt` una línea que nombra al titular, que la fila cita
       literal. Cada dominio verificado así se contrasta además con una pasada de cobertura sobre la lista de
       popularidad, antes de la versión 1.

     Que el dominio redirija **hacia** la web de la marca es una prueba más débil, porque puede hacerlo cualquiera que
     tenga el dominio. Sostiene algunas de las primeras filas, que lo dicen, y no basta para añadir una fila nueva.
     Esas filas se han vuelto a mirar en busca de otra prueba. Las que siguen sin ella se quedan, porque nada de lo
     leído las contradice y quitarlas haría que los enlaces auténticos de esa entidad salieran con una advertencia.
     Que el dominio sirva, por https y sin redirección a otro dominio, el mismo **fichero de asociación de
     aplicaciones** (`/.well-known/assetlinks.json` o `apple-app-site-association`) que un dominio oficial **no basta
     por sí solo**: es un fichero público que cualquiera puede copiar. Solo se acepta junto con uno de los registros
     públicos de infraestructura de arriba, y la fila dice los dos.
   - **Acortador sin página legible en directo:** la fila dice exactamente lo que se vio (el título de la página del
     proveedor en los resultados de un buscador, con la fecha), y se reintenta en directo en la primera revisión
     mensual.
   - **Acortador, alojamiento o sitio exacto:** una página del propio proveedor que muestra el nombre como
     acortador, como dominio de subdominios gratuitos o como host donde cualquiera publica páginas o ficheros.
   - **Parámetro de rastreo:** la documentación del propio fabricante que lo describe como identificador de campaña
     o de clic añadido a los enlaces.
2. **No se ha consultado Wikidata** para esta versión: cada dominio se comprobó como dice el punto 1.
3. **Nada se copia de listas ajenas**: ni de ClearURLs, ni de AdGuard URL Tracking, ni de ninguna otra lista de
   acortadores, alojamientos, marcas o parámetros, ni siquiera de una fuente aprobada para el canal.
4. **Solo datos de hecho**: nombres de dominio, nombres de parámetros y los nombres con los que se escribe una marca
   en un mensaje; sin logotipos, colores ni descripciones. Las marcas se nombran solo para decir qué marca puede
   suplantarse (uso referencial, art. 37.1.c) y 37.2 de la Ley 17/2001); ninguna marca ha participado en esta lista
   ni la respalda.
5. **Tokens y nombres.** Las reglas son las mismas para todas las entidades y miran solo cómo es el nombre, no de
   quién es. Un token corto casa solo como una parte entera del nombre del servidor. Un nombre que, plegado, es una
   palabra corriente o un lugar (`scripts/testdata/palabras_corrientes.txt`, `scripts/testdata/lugares.txt`) va solo en
   `names_cased`, escrito como se escribe normalmente; los demás van en `names`. La regla del remitente está en
   `docs/formats.md`. Dos marcas no comparten ningún nombre plegado.
6. **Homónimos (`homonyms`):** un dominio que no figura como oficial y es de uno de estos
   cuatro tipos: **de otro titular con el mismo nombre** (un ayuntamiento, un periódico, el servicio postal de otro
   país); **del propio titular para páginas de sus usuarios** (`paypal.me`, `t.me`); **del propio titular para enlaces
   cortos** (`apple.news`); o un **nombre bajo un registro reservado a un Estado** (`.mil`), caso en el que la fila no
   afirma quién es el titular. Se comprueba en la web de ese titular como un dominio oficial o, en el cuarto tipo, en la
   página pública del registro. La fila dice de qué tipo se trata y solo qué se vio. Un nombre que figura en una fuente
   de acortadores o de alojamientos, o en los ficheros propios de acortadores y alojamientos, nunca es dominio oficial,
   salvo que sea un sitio propio del titular cuya función no es alojar páginas, ficheros ni enlaces cortos de otros; en
   ese caso su fila lo dice. Bajo un homónimo, esa marca no da señal por el nombre del
   dominio; un homónimo nunca es oficial, no calla ninguna otra señal ni ninguna otra marca, y figurar como homónimo no
   es ninguna valoración de nadie.
7. **Corrección:** por el canal del §4.2 de `docs/legal/fuentes-de-datos.md`; una entrada errónea se corrige en la
   versión siguiente.
8. **Entidades (`data/marcas.json`):** el criterio de entrada es el de la cabecera, el mismo para todas. Solo
   entidades (`empresa` u `organismo`, tabla «Entidades»), nunca personas físicas. Solo sus nombres y sus dominios
   oficiales, en texto; ningún logotipo, emblema, escudo, color ni icono, ni aquí ni en la app, que nunca habla en
   nombre de una entidad. Cuando un titular publica su propia lista de webs, sus dominios entran con esa página como
   fuente: para Google, todos los de su lista de dominios de búsqueda (`www.google.com/supported_domains`; el
   lector admite 256 dominios por marca). Un servicio que forma parte de una administración figura con el dominio registrable de
   esa administración (`gencat.cat`, `comunidad.madrid`), salvo que ese dominio aloje páginas de terceros.
9. **Petición de una entidad para salir de la lista:** por la vía formal del punto 7; se estudia, sin retirada
   previa, porque esta lista no es una lista de peligro: protege a la entidad y a quien recibe sus mensajes.

## Marcas (`data/marcas.json`)

| Marca (`id`) | Dominio oficial | Página consultada | Fecha | Qué muestra |
|---|---|---|---|---|
| `correos` | `correos.es` | <https://www.correos.es/es/es/particulares> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `correos` | `correos.com` | <https://www.correos.com/> | 2026-12-22 | web corporativa del grupo (sala de prensa, transparencia), enlaza a correos.es |
| `correos` | `correosaduanas.es` | <https://www.correos.es/es/es/herramientas/correos-aduanas> | 2026-12-24 | la página del titular en www.correos.es, título «Realiza tus gestiones aduaneras con Correos Aduanas», enlaza a www.correosaduanas.es |
| `correos-express` | `correosexpress.es` | <https://www.correosexpress.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `correos-express` | `correosexpress.com` | <https://www.correosexpress.es/> | 2026-12-22 | la página de inicio del titular en www.correosexpress.es declara la dirección https://s.correosexpress.com; además, www.correosexpress.com redirige a www.correosexpress.es |
| `seur` | `seur.com` | <https://crt.sh/?id=28963574363> | 2027-01-01 | un certificado de los registros públicos (crt.sh, n.º 28963574363), emitido para «GEOPOST ESPAÑA SL», cubre seur.com; es un certificado de marca verificada, con el logotipo «SEUR» y la marca de la Unión Europea n.º 005511985 |
| `mrw` | `mrw.es` | <https://www.mrw.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `dhl` | `dhl.com` | <https://www.dhl.com/es-es/home.html> | 2026-12-22 | página de inicio servida por el dominio, título «Página de inicio - Logística global y envíos internacionales España»; declara «DHL» como nombre del sitio (`og:site_name`) |
| `dhl` | `dhl.es` | <https://www.dhl.com/es-es/home.html> | 2026-12-22 | la página del titular en www.dhl.com enlaza a clientesparcel.dhl.es; además, www.dhl.es redirige a www.dhl.com/es-es/home.html |
| `dhl` | `dhlparcel.es` | <https://crt.sh/?id=29671424312> | 2027-01-01 | un certificado de los registros públicos (crt.sh, n.º 29671424312), emitido para «Deutsche Post AG», cubre dhlparcel.es y dhl.com |
| `dhl` | `dhl.co.uk` | <https://www.dhl.com/gb-en/ecommerce/uk/international-parcel-delivery/international-shipping-faqs.html> | 2026-12-22 | la página del titular en www.dhl.com enlaza a parcel.dhl.co.uk |
| `dhl` | `dhl.de` | <https://www.dhl.com/es-es/ecommerce/home.html> | 2026-12-22 | la página del titular en www.dhl.com enlaza a www.dhl.de |
| `dhl` | `dhl.pl` | <https://www.dhl.com/pl-pl/ecommerce/dla-ciebie.html> | 2026-12-22 | la página del titular en www.dhl.com enlaza a narzedzia.dhl.pl |
| `dhl` | `dhl.ru` | <https://www.dhl.com/ru-ru/home.html> | 2026-12-22 | la dirección del titular para el país redirige a www.logistics.dhl.ru |
| `dhl` | `dhlecommerce.co.uk` | <https://www.dhl.com/gb-en/ecommerce/uk.html> | 2026-12-22 | la página del titular en www.dhl.com enlaza a track.dhlecommerce.co.uk |
| `dhl` | `dhlparcel.co.uk` | <https://www.dhl.com/gb-en/home.html> | 2026-12-22 | la página del titular en www.dhl.com enlaza a www.dhlparcel.co.uk |
| `gls` | `gls-group.com` | <https://gls-group.com/> | 2026-12-22 | página de inicio servida por el dominio, título «GLS: Parcels to people.» |
| `gls` | `gls-spain.es` | <https://gls-group.com/ES/es/index/> | 2026-12-22 | la página del titular en gls-group.com declara la dirección https://www.gls-spain.es; además, www.gls-spain.es/es/ redirige a gls-group.com/ES/es/index/, título «GLS» |
| `gls` | `gls-group.eu` | <https://www.gls-group.eu/> | 2026-12-22 | redirige a gls-group.eu, título «GLS: Parcels to people.» |
| `fedex` | `fedex.com` | <https://www.fedex.com/global/choose-location.html> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `amazon` | `amazon.es` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.com` | <https://sell.amazon.com/global-selling> | 2026-12-22 | página «Global Selling \| Sell on Amazon» servida por sell.amazon.com, con «© 2026, Amazon.com Services LLC» |
| `amazon` | `amazon.de` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.fr` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.it` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `amazon` | `amazon.co.uk` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com («© 2026, Amazon.com Services LLC») lista sus tiendas: «Amazon.co.uk Amazon.de Amazon.es Amazon.fr Amazon.it» |
| `shein` | `shein.com` | <https://www.shein.com/> | 2026-12-22 | redirige a us.shein.com, tienda con la marca en el título |
| `temu` | `temu.com` | <https://www.temu.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `ebay` | `ebay.es` | <https://www.ebay.es/help/home> | 2026-12-22 | página de ayuda servida por el dominio, título «Atención al cliente de eBay», pie «Copyright © 1995-2026 eBay Inc. Todos los derechos reservados.» |
| `ebay` | `ebay.com` | <https://pages.ebay.com/securitycenter/> | 2026-12-22 | página servida por pages.ebay.com, título «eBay Security Center - Homepage \| eBay.com» |
| `ebay` | `ebay.at` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.at |
| `ebay` | `ebay.be` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye benl.ebay.be |
| `ebay` | `ebay.ca` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.ca |
| `ebay` | `ebay.ch` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.ch |
| `ebay` | `ebay.co.uk` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.co.uk |
| `ebay` | `ebay.com.au` | <https://developer.ebay.com/api-docs/buy/static/ref-marketplace-supported.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.com.au |
| `ebay` | `ebay.com.hk` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.com.hk |
| `ebay` | `ebay.com.my` | <https://developer.ebay.com/develop/api/sell/account_api_v1> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye www.ebay.com.my |
| `ebay` | `ebay.com.sg` | <https://developer.ebay.com/develop/api/sell/account_api_v1> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye www.ebay.com.sg |
| `ebay` | `ebay.de` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.de |
| `ebay` | `ebay.fr` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.fr |
| `ebay` | `ebay.ie` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.ie |
| `ebay` | `ebay.in` | <https://www.ebay.in/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que ebay.es; además, la zona la responden los servidores de nombres propios del titular (ns01 a ns04.ebaydns.com), los mismos que responden ebay.com |
| `ebay` | `ebay.it` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.it |
| `ebay` | `ebay.nl` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.nl |
| `ebay` | `ebay.pl` | <https://developer.ebay.com/api-docs/commerce/taxonomy/static/supportedmarketplaces.html> | 2026-12-22 | la documentación del titular en developer.ebay.com lista sus sitios por país; incluye ebay.pl |
| `wallapop` | `wallapop.com` | <https://www.wallapop.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `vinted` | `vinted.es` | <https://www.vinted.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `vinted` | `vinted.com` | <https://www.vinted.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `vinted` | `vinted.at` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.at como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.be` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.be como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.co.uk` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.co.uk como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.com.au` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.com.au como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.cz` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.cz como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.de` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.de como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.dk` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.dk como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.ee` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.ee como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.fi` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.fi como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.fr` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.fr como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.gr` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.gr como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.hr` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.hr como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.hu` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.hu como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.ie` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.ie como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.it` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.it como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.lt` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.lt como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.lu` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.lu como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.lv` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.lv como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.net` | <https://www.vinted.es/> | 2026-12-22 | dirección técnica: la página de inicio del titular carga de images1.vinted.net las imágenes de los anuncios |
| `vinted` | `vinted.nl` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.nl como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.pl` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.pl como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.pt` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.pt como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.ro` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.ro como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.se` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.se como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.si` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.si como su edición de ese país (enlace alternativo por idioma) |
| `vinted` | `vinted.sk` | <https://www.vinted.es/> | 2026-12-22 | la página de inicio del titular da www.vinted.sk como su edición de ese país (enlace alternativo por idioma) |
| `bbva` | `bbva.es` | <https://www.bbva.com/en/contact/> | 2027-01-01 | la página del titular en www.bbva.com enlaza a www.bbva.es |
| `bbva` | `bbva.com` | <https://www.bbva.com/en/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `bbva` | `bbva.com.ar` | <https://www.bbva.com/en/contact/> | 2026-12-22 | la página de contacto del titular en www.bbva.com da www.bbva.com.ar como el sitio de ese país |
| `bbva` | `bbva.com.co` | <https://www.bbva.com/en/contact/> | 2026-12-22 | la página de contacto del titular en www.bbva.com da www.bbva.com.co como el sitio de ese país |
| `bbva` | `bbva.com.uy` | <https://www.bbva.com/en/contact/> | 2026-12-22 | la página de contacto del titular en www.bbva.com da www.bbva.com.uy como el sitio de ese país |
| `bbva` | `bbva.it` | <https://www.bbva.com/en/contact/> | 2026-12-22 | la página de contacto del titular en www.bbva.com da www.bbva.it como el sitio de ese país |
| `bbva` | `bbva.mx` | <https://www.bbva.com/en/contact/> | 2026-12-22 | la página de contacto del titular en www.bbva.com da www.bbva.mx como el sitio de ese país |
| `bbva` | `bbva.pe` | <https://www.bbva.com/en/contact/> | 2026-12-22 | la página de contacto del titular en www.bbva.com da www.bbva.pe como el sitio de ese país |
| `bbva` | `bbva.pt` | <https://www.bbva.com/en/contact/> | 2026-12-22 | la página de contacto del titular en www.bbva.com da www.bbva.pt como el sitio de ese país |
| `santander` | `bancosantander.es` | <https://www.bancosantander.es/particulares/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `santander` | `santander.com` | <https://www.santander.com/es/home> | 2026-12-22 | web corporativa del grupo, con la marca en el título |
| `caixabank` | `caixabank.es` | <https://www.caixabank.es/index_es.html> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título; datos estructurados con el nombre legal CaixaBank, S.A. |
| `caixabank` | `caixabank.com` | <https://www.caixabank.com/home_es.html> | 2026-12-22 | portal corporativo, con la marca en el título |
| `caixabank` | `caixabank.cat` | <https://www.caixabank.cat/index_ca.html> | 2026-12-22 | página de inicio en catalán, título «CaixaBank - Particulars, Empreses \| CaixaBank» |
| `caixabank` | `lacaixa.es` | <https://lacaixa.es/> | 2026-12-22 | la zona la responden, entre otros, ns1 y ns2.lacaixa.com, los mismos que responden caixabank.es y caixabank.com; además, redirige (301) a www.caixabank.cat/index_ca.html |
| `caixabank` | `caixabankfactura.com` | <https://www.caixabankfactura.com/> | 2026-12-24 | la zona la responden ns1 y ns2.lacaixa.com, los mismos que responden caixabank.com; sirve una página con «CaixaBank» y «CaixaBankFactura» en el título |
| `caixabank` | `caixabankfactura.es` | <https://www.caixabankfactura.es/> | 2026-12-24 | la zona la responden ns1 y ns2.lacaixa.com, los mismos que responden caixabank.es; sirve la misma página que caixabankfactura.com |
| `caixabank` | `caixabankfactura.cat` | <https://www.caixabankfactura.cat/> | 2026-12-24 | la zona la responden ns1 y ns2.lacaixa.com, los mismos que responden caixabank.com; sirve una página con «CaixaBank» en el título |
| `caixabank` | `caixabankfactura.net` | <https://www.caixabankfactura.net/> | 2026-12-24 | la zona la responden ns1 y ns2.lacaixa.com, los mismos que responden caixabank.com; sirve una página con «CaixaBank» en el título |
| `sabadell` | `bancsabadell.com` | <https://www.bancsabadell.com/bsnacional/es/> | 2026-12-22 | página de inicio de la banca del titular |
| `sabadell` | `bancosabadell.com` | <https://crt.sh/?id=29186546849> | 2027-01-01 | un certificado de los registros públicos (crt.sh, n.º 29186546849), emitido para «BANCO DE SABADELL SA», cubre blog.bancosabadell.com y blog.bancsabadell.com |
| `unicaja` | `unicajabanco.es` | <https://www.unicajabanco.es/es/particulares> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `unicaja` | `unicaja.es` | <https://www.unicajabanco.es/es/particulares> | 2026-12-22 | la página de inicio del titular en www.unicajabanco.es enlaza a store.unicaja.es; además, www.unicaja.es redirige a www.unicajabanco.es/es/particulares |
| `unicaja` | `unicajabanco.com` | <https://www.unicajabanco.com/es> | 2026-12-22 | web corporativa, título «Unicaja - Web Corporativa» |
| `kutxabank` | `kutxabank.es` | <https://crt.sh/?id=24593817924> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 24593817924), emitido para «KUTXABANK SOCIEDAD ANONIMA», cubre kutxabank.es y www.kutxabank.es |
| `abanca` | `abanca.com` | <https://www.abanca.com/es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `abanca` | `abanca.es` | <https://crt.sh/?q=abanca.es> | 2027-01-01 | un certificado de los registros públicos (crt.sh, n.º 24484930869, caducado el 2026-05-19), con chat.abanca.com como nombre principal, cubre abanca.es y www.abanca.es; además, www.abanca.es redirige a www.abanca.com |
| `ibercaja` | `ibercaja.es` | <https://www.ibercaja.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `ibercaja` | `ibercaja.com` | <https://www.ibercaja.com/> | 2026-12-22 | web corporativa, título «Inicio - Web Corporativa \| Ibercaja Banco» |
| `openbank` | `openbank.es` | <https://www.openbank.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `openbank` | `openbank.com` | <https://www.openbank.es/> | 2026-12-22 | la página de inicio del titular en www.openbank.es da www.openbank.com como dirección alternativa por idioma; además, openbank.com redirige a www.openbank.us |
| `openbank` | `openbank.us` | <https://www.openbank.us/> | 2026-12-22 | página de inicio, título «Online Banking \| Openbank by Santander» |
| `ing` | `ing.es` | <https://www.ing.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («ING ▷ …») |
| `ing` | `ingdirect.es` | <https://www.ing.es/> | 2026-12-22 | la página de inicio del titular en www.ing.es declara la dirección https://cookies.resources.ingdirect.es/; además, www.ingdirect.es redirige a www.ing.es |
| `ing` | `ing.com` | <https://www.ing.com/> | 2026-12-22 | redirige a ing.com, título «ING global company website \| ING» |
| `cajamar` | `cajamar.es` | <https://www.cajamar.es/es/comun/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `cajamar` | `cajamar.com` | <https://crt.sh/?id=25596856277> | 2026-12-22 | un certificado de los registros públicos con nombre principal www.cajamar.es cubre cajamar.com (crt.sh, n.º 25596856277); además, cajamar.com redirige a www.cajamar.es/es/comun/ |
| `bizum` | `bizum.com` | <https://bizum.com/es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `bizum` | `bizum.es` | <https://bizum.es/> | 2026-12-22 | redirige a bizum.com/es/; el 2027-01-01 se buscó otra prueba y no se encontró |
| `redsys` | `redsys.es` | <https://redsys.es/aviso-legal> | 2026-12-24 | el aviso legal servido por el dominio nombra al titular, «REDSYS SERVICIOS DE PROCESAMIENTO, S.L.»; declara «Redsys» como nombre del sitio (`og:site_name`) |
| `paypal` | `paypal.com` | <https://www.paypal.com/es/home> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `paypal` | `paypal.es` | <https://paypal.es/> | 2026-12-22 | la zona la responden, entre otros, ns1-pchnet y ns2-pchnet.paypal.com; además, redirige a www.paypal.com/es/home |
| `paypal` | `paypal.cn` | <https://www.paypal.com/c2/home> | 2026-12-22 | la página del titular en www.paypal.com enlaza a www.paypal.cn |
| `revolut` | `revolut.com` | <https://www.revolut.com/.well-known/security.txt> | 2026-12-22 | verificación indirecta (la página de inicio pide verificación anti-bots): security.txt servido por el dominio, línea «Contact: security@revolut.com» |
| `apple` | `apple.com` | <https://www.apple.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `apple` | `icloud.com` | <https://www.icloud.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `apple` | `apple.es` | <https://www.apple.es/> | 2026-12-22 | la zona la responden a, b, c y d.ns.apple.com; además, redirige a www.apple.com/es/, título «Apple (España)» |
| `microsoft` | `microsoft.com` | <https://crt.sh/?id=29841646390> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 29841646390), emitido para «Microsoft Corporation», cubre portal.microsoft.com y www.office.com |
| `microsoft` | `live.com` | <https://crt.sh/?id=28777841057> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 28777841057), emitido para «Microsoft Corporation», cubre live.com y premium.outlook.com |
| `microsoft` | `outlook.com` | <https://crt.sh/?id=27506432061> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 27506432061), emitido para «Microsoft Corporation», cubre outlook.com y *.live.com |
| `microsoft` | `hotmail.com` | <https://crt.sh/?id=27506432061> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 27506432061), emitido para «Microsoft Corporation», cubre hotmail.com y *.live.com |
| `microsoft` | `office.com` | <https://crt.sh/?id=29841646390> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 29841646390), emitido para «Microsoft Corporation», cubre www.office.com y admin.microsoft.com |
| `microsoft` | `microsoft365.com` | <https://crt.sh/?id=29841646390> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 29841646390), emitido para «Microsoft Corporation», cubre microsoft365.com y admin.microsoft.com |
| `microsoft` | `cloud.microsoft` | <https://crt.sh/?id=29841646390> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 29841646390), emitido para «Microsoft Corporation», cubre admin.cloud.microsoft y www.office.com |
| `microsoft` | `microsoftonline.com` | <https://crt.sh/?id=29841646390> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 29841646390), emitido para «Microsoft Corporation», cubre portal.microsoftonline.com y www.office.com |
| `microsoft` | `office365.com` | <https://crt.sh/?id=27506432061> | 2026-12-22 | un certificado de los registros públicos (crt.sh, n.º 27506432061), emitido para «Microsoft Corporation», cubre office365.com y *.live.com |
| `google` | `google.com` | <https://www.google.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `google` | `google.es` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.es» |
| `google` | `gmail.com` | <https://gmail.com/> | 2026-12-22 | la zona la responden ns1 a ns4.google.com; además, redirige al inicio de sesión de Gmail en accounts.google.com |
| `google` | `google.at` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.at» |
| `google` | `google.be` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.be» |
| `google` | `google.bg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.bg» |
| `google` | `google.hr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.hr» |
| `google` | `google.com.cy` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.cy» |
| `google` | `google.cz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cz» |
| `google` | `google.dk` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.dk» |
| `google` | `google.ee` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ee» |
| `google` | `google.fi` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.fi» |
| `google` | `google.fr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.fr» |
| `google` | `google.de` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.de» |
| `google` | `google.gr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.gr» |
| `google` | `google.hu` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.hu» |
| `google` | `google.ie` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ie» |
| `google` | `google.it` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.it» |
| `google` | `google.lv` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.lv» |
| `google` | `google.lt` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.lt» |
| `google` | `google.lu` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.lu» |
| `google` | `google.com.mt` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.mt» |
| `google` | `google.nl` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.nl» |
| `google` | `google.pl` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.pl» |
| `google` | `google.pt` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.pt» |
| `google` | `google.ro` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ro» |
| `google` | `google.sk` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.sk» |
| `google` | `google.si` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.si» |
| `google` | `google.se` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.se» |
| `google` | `google.is` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.is» |
| `google` | `google.li` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.li» |
| `google` | `google.no` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.no» |
| `google` | `google.ch` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ch» |
| `google` | `google.co.uk` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.uk» |
| `google` | `google.cat` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cat» |
| `google` | `google.ad` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ad» |
| `google` | `google.com.gi` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.gi» |
| `google` | `google.co.ma` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.ma» |
| `google` | `google.com.ar` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ar» |
| `google` | `google.com.bo` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.bo» |
| `google` | `google.cl` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cl» |
| `google` | `google.com.co` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.co» |
| `google` | `google.co.cr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.cr» |
| `google` | `google.com.cu` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.cu» |
| `google` | `google.com.do` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.do» |
| `google` | `google.com.ec` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ec» |
| `google` | `google.com.sv` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.sv» |
| `google` | `google.com.gt` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.gt» |
| `google` | `google.hn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.hn» |
| `google` | `google.com.mx` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.mx» |
| `google` | `google.com.ni` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ni» |
| `google` | `google.com.pa` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.pa» |
| `google` | `google.com.py` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.py» |
| `google` | `google.com.pe` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.pe» |
| `google` | `google.com.pr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.pr» |
| `google` | `google.com.uy` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.uy» |
| `google` | `google.co.ve` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.ve» |
| `netflix` | `netflix.com` | <https://www.netflix.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `spotify` | `spotify.com` | <https://spotify.com/> | 2026-12-22 | redirige a open.spotify.com, reproductor web con la marca en el título |
| `facebook` | `facebook.com` | <https://www.facebook.com/> | 2026-12-22 | página de acceso «Facebook - log in or sign up» |
| `facebook` | `facebooksupport.com` | <https://www.facebook.com/> | 2026-12-24 | la zona de facebooksupport.com la responden a, b, c y d.ns.facebook.com, los mismos que responden facebook.com |
| `facebook` | `supportfacebook.com` | <https://www.facebook.com/> | 2026-12-24 | la zona de supportfacebook.com la responden a, b, c y d.ns.facebook.com, los mismos que responden facebook.com |
| `facebook` | `facebooksupport.net` | <https://facebooksupport.net/> | 2026-12-24 | la zona la responden a, b, c y d.ns.facebook.com, los mismos que responden facebook.com; además, redirige a www.facebook.com/help |
| `facebook` | `facebooksupport.org` | <https://www.facebook.com/> | 2026-12-24 | la zona de facebooksupport.org la responden a, b, c y d.ns.facebook.com, los mismos que responden facebook.com |
| `instagram` | `instagram.com` | <https://www.instagram.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `whatsapp` | `whatsapp.com` | <https://www.whatsapp.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título; «© WhatsApp LLC» |
| `tiktok` | `tiktok.com` | <https://www.tiktok.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `x` | `x.com` | <https://x.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `x` | `twitter.com` | <https://x.com/> | 2026-12-22 | la cabecera de la página del titular en x.com declara direcciones bajo twitter.com y solo deja que la muestren x.com y twitter.com; además, twitter.com redirige a x.com |
| `linkedin` | `linkedin.com` | <https://www.linkedin.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `linkedin` | `linkedin.cn` | <https://www.linkedin.cn/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que www.linkedin.com; además, un certificado de los registros públicos con nombre principal www.linkedin.com cubre linkedin.cn (crt.sh, n.º 28910652854), y los dos dominios tienen los mismos servidores de nombres |
| `telegram` | `telegram.org` | <https://telegram.org/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `booking` | `booking.com` | <https://www.booking.com/.well-known/security.txt> | 2026-12-22 | verificación indirecta (la página de inicio pide verificación anti-bots): security.txt servido por el dominio, línea «Contact: mailto:appsecurity@booking.com» |
| `airbnb` | `airbnb.es` | <https://www.airbnb.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `airbnb` | `airbnb.com` | <https://www.airbnb.com/> | 2026-12-22 | página de inicio servida por el dominio, título «Airbnb: Vacation Rentals, Cabins, Beach Houses, Unique Homes & Experiences» |
| `dropbox` | `dropbox.com` | <https://www.dropbox.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `dropbox` | `dropbox.jobs` | <https://jobs.dropbox.com/> | 2026-12-22 | la dirección de empleo del titular en jobs.dropbox.com redirige a www.dropbox.jobs |
| `docusign` | `docusign.com` | <https://www.docusign.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título |
| `docusign` | `docusign.net` | <https://www.docusign.net/> | 2026-12-22 | página de acceso «Docusign Account Login», donde se firman los documentos |
| `ctt-express` | `cttexpress.com` | <https://www.cttexpress.com/> | 2026-12-22 | página de inicio servida por el dominio, título «CTT Express \| Empresa de Paquetería y Mensajería» |
| `zeleris` | `zeleris.com` | <https://www.zeleris.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Zeleris \| …») |
| `tipsa` | `tip-sa.com` | <https://www.tip-sa.com/> | 2026-12-22 | redirige a www.tip-sa.com/es, título «Transporte mensajería y paquetería urgente TIPSA» |
| `paack` | `paack.co` | <https://www.paack.co/> | 2026-12-22 | página de inicio servida por el dominio, título «Business Courier & Parcel Delivery Service \| Paack» |
| `packlink` | `packlink.es` | <https://www.packlink.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Comparador de envío de paquetes por mensajería - Packlink» |
| `caja-rural` | `grupocajarural.es` | <https://www.grupocajarural.es/> | 2026-12-22 | redirige a www.grupocajarural.es/es, título «Grupo Caja Rural \| Grupo Caja Rural» |
| `caja-rural` | `ruralvia.com` | <https://www.grupocajarural.es/> | 2026-12-22 | la página de inicio del titular en www.grupocajarural.es enlaza a bancadigital.ruralvia.com |
| `caja-rural` | `cajarural.com` | <https://www.grupocajarural.es/> | 2026-12-22 | la página del titular en www.grupocajarural.es enlaza a www.cajarural.com («RuralConfirming») |
| `laboral-kutxa` | `laboralkutxa.com` | <https://www.laboralkutxa.com/> | 2026-12-22 | página de inicio servida por el dominio, título «Laboral Kutxa» |
| `banca-march` | `bancamarch.es` | <https://www.bancamarch.es/> | 2026-12-22 | redirige a www.bancamarch.es/es/, con la marca en el título («… - Banca March») |
| `cetelem` | `cetelem.es` | <https://www.cetelem.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Préstamos, tarjetas y seguros con Banco Cetelem S.A.U» |
| `cofidis` | `cofidis.es` | <https://www.cofidis.es/> | 2026-12-22 | redirige a /es/index.html, con la marca en el título («… \| Cofidis») |
| `myinvestor` | `myinvestor.es` | <https://myinvestor.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en las palabras clave («myinvestor, …») |
| `pibank` | `pibank.es` | <https://www.pibank.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Pibank España, …») |
| `mediolanum` | `bancomediolanum.es` | <https://www.bancomediolanum.es/> | 2026-12-22 | redirige a /es/, título «Home - Banco Mediolanum» |
| `mediolanum` | `mediolanum.es` | <https://www.mediolanum.es/> | 2026-12-22 | la zona la responden dns01 y dns02.mediolanum.es, los mismos que responden bancomediolanum.es; además, redirige a www.bancomediolanum.es y de ahí a /es/, título «Home - Banco Mediolanum» |
| `deutsche-bank` | `deutsche-bank.es` | <https://www.deutsche-bank.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Servicios financieros para particulares y empresas – Deutsche Bank» |
| `self-bank` | `selfbank.es` | <https://www.selfbank.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Self Bank \| …») |
| `agencia-tributaria` | `agenciatributaria.gob.es` | <https://www.agenciatributaria.gob.es/> | 2026-12-22 | redirige a sede.agenciatributaria.gob.es, título «Agencia Tributaria: Inicio» |
| `agencia-tributaria` | `agenciatributaria.es` | <https://www.agenciatributaria.gob.es/> | 2026-12-22 | la página del titular en sede.agenciatributaria.gob.es, título «Agencia Tributaria: Inicio», enlaza a www.agenciatributaria.es; además, www.agenciatributaria.es redirige a ella |
| `seguridad-social` | `seg-social.gob.es` | <https://sede.seg-social.gob.es/> | 2026-12-22 | redirige a /wps/portal/sede/sede/Inicio, servido por sede.seg-social.gob.es, con «Sede electrónica de la Seguridad Social» en la página |
| `seguridad-social` | `seg-social.es` | <https://sede.seg-social.gob.es/wps/portal/sede/sede/Inicio> | 2026-12-22 | la sede electrónica del titular (sede.seg-social.gob.es) enlaza a «https://www.seg-social.es/» como su portal; el inicio de www.seg-social.es pide una verificación anti-bots desde aquí |
| `dgt` | `dgt.es` | <https://www.dgt.es/> | 2026-12-24 | redirige a www.dgt.es/inicio/, título «DGT - Inicio»; la página muestra «Descubre la APP de miDGT» |
| `dgt` | `dgt.gob.es` | <https://www.dgt.es/> | 2026-12-22 | la página del titular en www.dgt.es, título «DGT - Inicio», enlaza a sede.dgt.gob.es como «SEDE Electrónica» |
| `sepe` | `sepe.es` | <https://www.sepe.es/> | 2026-12-22 | redirige a /HomeSepe, título «Servicio Publico de Empleo Estatal SEPE» |
| `sepe` | `sepe.gob.es` | <https://sede.sepe.gob.es/> | 2026-12-22 | servido por sede.sepe.gob.es, con «Sede Electrónica del SEPE - Servicio Público de Empleo Estatal» en la página |
| `incibe` | `incibe.es` | <https://www.incibe.es/ciudadania> | 2026-12-22 | página servida por el dominio, título «Ciudadanía \| INCIBE» |
| `policia-nacional` | `policia.es` | <https://www.policia.es/> | 2026-12-22 | redirige a /_es/index.php, título «Portal web de la Policía Nacional - España» |
| `guardia-civil` | `guardiacivil.es` | <https://www.guardiacivil.es/> | 2026-12-22 | redirige a web.guardiacivil.es/es, con el encabezado «Portal Web de la Guardia Civil» |
| `mossos` | `gencat.cat` | <https://mossos.gencat.cat/> | 2026-12-22 | servido bajo gencat.cat, dominio de la Generalitat de Catalunya (en <https://gencat.cat/>, título «Inici. Generalitat de Catalunya»); redirige a /ca/inici, título «Inici. Mossos d'Esquadra» |
| `endesa` | `endesa.com` | <https://www.endesa.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Endesa: …») |
| `endesa` | `endesa.es` | <https://www.endesa.com/content/endesa-com/es/politica-cookies> | 2026-12-22 | la página del titular en www.endesa.com enlaza a citaprevia.endesa.es |
| `endesa` | `endesa.pt` | <https://www.endesa.com/content/endesa-com/es/politica-cookies> | 2026-12-22 | la página del titular en www.endesa.com enlaza a www.endesa.pt |
| `endesa` | `endesaclientes.com` | <https://www.endesa.com/> | 2026-12-24 | la página del titular en www.endesa.com enlaza a www.endesaclientes.com |
| `endesa` | `endesaclientes.pt` | <https://www.endesa.pt/> | 2026-12-24 | la página del titular en www.endesa.pt enlaza a www.endesaclientes.pt |
| `endesa` | `endesacliente.es` | <https://www.endesa.com/> | 2026-12-24 | la zona de endesacliente.es la responden bdnsibal y cdnsibal.endesa.es, los mismos que responden endesa.es; sin web en la fecha |
| `endesa` | `endesaclientes.es` | <https://endesaclientes.es/> | 2026-12-24 | la zona la responden bdnsibal y cdnsibal.endesa.es, los mismos que responden endesa.es; además, redirige a www.endesa.com |
| `endesa` | `endesamovil.es` | <https://endesamovil.es/> | 2026-12-24 | la zona la responden bdnsibal y cdnsibal.endesa.es, los mismos que responden endesa.es; además, redirige a www.endesa.com |
| `endesa` | `endesapagos.es` | <https://endesapagos.es/> | 2026-12-24 | la zona la responden bdnsibal y cdnsibal.endesa.es, los mismos que responden endesa.es; además, redirige a www.endesa.com |
| `endesa` | `endesacliente.net` | <https://www.endesa.com/> | 2026-12-24 | la zona de endesacliente.net la responden bdnsibal y cdnsibal.endesa.es, los mismos que responden endesa.es; sin web en la fecha |
| `endesa` | `endesaclientes.net` | <https://www.endesa.com/> | 2026-12-24 | la zona de endesaclientes.net la responden bdnsibal y cdnsibal.endesa.es, los mismos que responden endesa.es; sin web en la fecha |
| `endesa` | `endesaclientes.org` | <https://www.endesa.com/> | 2026-12-24 | la zona de endesaclientes.org la responden bdnsibal y cdnsibal.endesa.es, los mismos que responden endesa.es; sin web en la fecha |
| `naturgy` | `naturgy.es` | <https://www.naturgy.es/> | 2026-12-22 | redirige a www.naturgy.es/hogar, con la marca en el título («… \| Naturgy») |
| `naturgy` | `naturgy.com` | <https://www.naturgy.com/> | 2026-12-22 | página de inicio servida por el dominio, título «Inicio - Naturgy» |
| `naturgy` | `naturgy.com.ar` | <https://www.naturgy.com/conocenos-naturgy/presencia-internacional/america/> | 2026-12-22 | la página del titular en www.naturgy.com sobre su presencia en América enlaza a www.naturgy.com.ar como su sitio en ese país |
| `naturgy` | `naturgy.com.br` | <https://www.naturgy.com/conocenos-naturgy/presencia-internacional/america/> | 2026-12-22 | la página del titular en www.naturgy.com sobre su presencia en América enlaza a www.naturgy.com.br como su sitio en ese país |
| `naturgy` | `naturgy.com.mx` | <https://www.naturgy.com/conocenos-naturgy/presencia-internacional/america/> | 2026-12-22 | la página del titular en www.naturgy.com sobre su presencia en América enlaza a www.naturgy.com.mx como su sitio en ese país |
| `naturgy` | `naturgy.com.pa` | <https://www.naturgy.com/conocenos-naturgy/presencia-internacional/america/> | 2026-12-22 | la página del titular en www.naturgy.com sobre su presencia en América enlaza a www.naturgy.com.pa como su sitio en ese país |
| `repsol` | `repsol.es` | <https://www.repsol.es/> | 2026-12-22 | redirige a www.repsol.es/particulares/, título «Repsol: soluciones de energía, luz, gas, movilidad y solar» |
| `repsol` | `repsol.com` | <https://www.repsol.com/> | 2026-12-22 | redirige a /es/index.cshtml, con la marca en el título («Repsol, …») |
| `repsol` | `repsol.com.mx` | <https://www.repsol.com/en/about-us/our-operations/customer/index.cshtml> | 2026-12-22 | la página del titular en www.repsol.com enlaza a www.repsol.com.mx |
| `repsol` | `repsol.pe` | <https://www.repsol.com/en/about-us/our-operations/customer/index.cshtml> | 2026-12-22 | la página del titular en www.repsol.com enlaza a www.repsol.pe |
| `repsol` | `repsol.pt` | <https://www.repsol.com/en/about-us/our-operations/customer/index.cshtml> | 2026-12-22 | la página del titular en www.repsol.com enlaza a www.repsol.pt |
| `totalenergies` | `totalenergies.es` | <https://www.totalenergies.es/> | 2026-12-22 | redirige a /es/hogares, con la marca en el título («TotalEnergies - …») |
| `holaluz` | `holaluz.com` | <https://www.holaluz.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («… - Holaluz») |
| `octopus-energy` | `octopusenergy.es` | <https://octopusenergy.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Octopus Energy: … \| Octopus Energy») |
| `energia-xxi` | `energiaxxi.com` | <https://www.energiaxxi.com/> | 2026-12-22 | página de inicio servida por el dominio, título «Energía XXI» |
| `movistar` | `movistar.es` | <https://www.movistar.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Movistar: …») |
| `movistar` | `telefonica.es` | <https://www.telefonica.es/> | 2026-12-22 | redirige a /es/, con la marca en el título («Telefónica: …») |
| `movistar` | `telefonica.com` | <https://www.telefonica.com/> | 2026-12-22 | redirige a /es/, con la marca en el título («Telefónica: …») |
| `movistar` | `movistar.com` | <https://www.movistar.com/> | 2026-12-22 | la zona la responden dns1 y dns2.movistar.es, los mismos que responden telefonica.com; además, redirige a www.telefonica.com/es/nosotros/marcas/movistar/, título «Movistar - Telefónica» |
| `vodafone` | `vodafone.es` | <https://www.vodafone.es/> | 2026-12-22 | redirige a /c/particulares/es/, título «Vodafone España \| Fibra, 5G, telefonía móvil y TV» |
| `vodafone` | `vodafone.com` | <https://www.vodafone.com/> | 2026-12-22 | página de inicio servida por el dominio, título «Vodafone» |
| `orange` | `orange.es` | <https://www.orange.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Orange: …») |
| `orange` | `orange.com` | <https://newsroom.orange.com/?lang=fra> | 2027-01-01 | sala de prensa del grupo servida bajo el dominio, con la marca en el título («Newsroom Groupe Orange») |
| `yoigo` | `yoigo.com` | <https://www.yoigo.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Yoigo® …») |
| `masmovil` | `masmovil.es` | <https://www.masmovil.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («MASMOVIL: …») |
| `digi` | `digimobil.es` | <https://www.digimobil.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («DIGI \| …») |
| `pepephone` | `pepephone.com` | <https://www.pepephone.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Pepephone: …») |
| `jazztel` | `jazztel.com` | <https://www.jazztel.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Jazztel: …») |
| `lowi` | `lowi.es` | <https://www.lowi.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Lowi \| …») |
| `simyo` | `simyo.es` | <https://www.simyo.es/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («… \| simyo») |
| `euskaltel` | `euskaltel.com` | <https://www.euskaltel.com/> | 2026-12-22 | página de inicio servida por el dominio, con la marca en el título («Euskaltel: …») |
| `euskaltel` | `euskaltel.es` | <https://www.euskaltel.com/empresas/grandes-empresas/5g> | 2026-12-22 | la página del titular en www.euskaltel.com enlaza a euskaltel.es |
| `renfe` | `renfe.com` | <https://www.renfe.com/es/es> | 2026-12-22 | página servida por el dominio, con la marca en el título («Renfe \| …»), «© Renfe - Todos los derechos reservados» |
| `adif` | `adif.es` | <https://www.adif.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Administrador de Infraestructuras Ferroviarias - Adif» |
| `ouigo` | `ouigo.com` | <https://www.ouigo.com/es> | 2026-12-22 | redirige a /es/, con la marca en el título («… \| Ouigo») |
| `euskotren` | `euskotren.eus` | <https://euskotren.euskadi.eus/> | 2026-12-22 | la página del titular en euskotren.euskadi.eus da direcciones de correo bajo euskotren.eus; además, www.euskotren.eus redirige a ella |
| `euskotren` | `euskotren.euskadi.eus` | <https://euskotren.euskadi.eus/> | 2026-12-22 | redirige a /hasiera/, título «Hasiera \| Euskotren» |
| `aena` | `aena.es` | <https://www.aena.es/> | 2026-12-22 | redirige a /es/pasajeros/pasajeros.html, título «Información para nuestros pasajeros \| Aena» |
| `metro-de-madrid` | `metromadrid.es` | <https://www.metromadrid.es/> | 2026-12-22 | redirige a /es, título «Página principal \| Metro de Madrid» |
| `tmb` | `tmb.cat` | <https://www.tmb.cat/> | 2026-12-22 | página de inicio servida por el dominio, título «TMB – metro bus Barcelona \| Transports Metropolitans de Barcelona» |
| `metro-bilbao` | `metrobilbao.eus` | <https://www.metrobilbao.eus/> | 2026-12-22 | página de inicio servida por el dominio, título «Metro Bilbao» |
| `metrovalencia` | `metrovalencia.es` | <https://www.metrovalencia.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Home - Metrovalencia» |
| `metrovalencia` | `fgv.es` | <https://www.fgv.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Home - FGV» |
| `metro-de-sevilla` | `metro-sevilla.es` | <https://www.metro-sevilla.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Metro de Sevilla» |
| `metro-de-malaga` | `metromalaga.es` | <https://www.metromalaga.es/> | 2026-12-22 | redirige a metromalaga.es, título «Metro de Málaga - Metro de Málaga» |
| `sermas` | `comunidad.madrid` | <https://www.comunidad.madrid/salud> | 2026-12-22 | página «Salud \| Comunidad de Madrid» servida por el dominio, con los servicios «ofrecidos por el Servicio Madrileño de Salud» |
| `sas` | `juntadeandalucia.es` | <https://www.juntadeandalucia.es/> | 2026-12-22 | dominio de la Junta de Andalucía, título «Junta de Andalucía - Portal oficial»; la página enlaza a www.sspa.juntadeandalucia.es/servicioandaluzdesalud/, del Servicio Andaluz de Salud |
| `catsalut` | `gencat.cat` | <https://catsalut.gencat.cat/> | 2026-12-22 | servido bajo gencat.cat, dominio de la Generalitat de Catalunya (en <https://gencat.cat/>, título «Inici. Generalitat de Catalunya»); redirige a /ca/inici/, título «Inici. CatSalut. Servei Català de la Salut» |
| `gva-sanitat` | `gva.es` | <https://www.san.gva.es/> | 2026-12-22 | servido bajo gva.es, dominio de la Generalitat Valenciana (en <https://www.gva.es/>, redirige a /va/, título «Inici - Portal web de la Generalitat Valenciana - Generalitat Valenciana»); redirige a www.san.gva.es/va/web/sanidad, título «Inici - Sanitat - Conselleria de Sanitat» |
| `sergas` | `sergas.es` | <https://www.sergas.gal/Aviso-legal> | 2026-12-22 | la página del titular en www.sergas.gal declara direcciones bajo sergas.es (xenomagalicia.sergas.es); además, www.sergas.es redirige a www.sergas.gal |
| `sergas` | `sergas.gal` | <https://www.sergas.gal/> | 2026-12-22 | página de inicio servida por el dominio, título «Inicio - Consellería de Sanidade - Servizo Galego de Saúde» |
| `osakidetza` | `euskadi.eus` | <https://osakidetza.euskadi.eus/> | 2026-12-22 | servido bajo euskadi.eus, dominio del Gobierno Vasco (en <https://www.euskadi.eus/>, redirige a /hasiera/, título «Euskadi.eus - Eusko Jaurlaritzaren informazioa, tramiteak eta zerbitzuak»); redirige a /ataria/, título «Osakidetza - Hasiera» |
| `sacyl` | `saludcastillayleon.es` | <https://www.saludcastillayleon.es/> | 2026-12-22 | redirige a /es; en la página, el enlace de la cabecera «SACYL - Sanidad» y el texto «SACYL pone a disposición de los usuarios este servicio…»; descripción «Página principal - Portal de Salud de la Junta de Castilla y León» |
| `sescam` | `castillalamancha.es` | <https://sanidad.castillalamancha.es/> | 2026-12-22 | servido bajo castillalamancha.es, dominio del Gobierno de Castilla-La Mancha (en <https://www.castillalamancha.es/>, título «Homepage \| Gobierno de Castilla-La Mancha»); título «Servicio de Salud de Castilla-La Mancha» |
| `sescam` | `jccm.es` | <https://sescam.jccm.es/> | 2026-12-22 | servido bajo jccm.es, dominio de la Junta de Comunidades de Castilla-La Mancha (en <https://www.jccm.es/>, título «Página de inicio \| Sede Electrónica de la Junta de Comunidades de Castilla-La Mancha»); redirige a sanidad.castillalamancha.es, título «Servicio de Salud de Castilla-La Mancha»; la zona la responden ns1 y ns2.jccm.es, los mismos que responden castillalamancha.es |
| `murciasalud` | `murciasalud.es` | <https://www.murciasalud.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Home - murciasalud», con «Servicio Murciano de Salud» en la cabecera |
| `ib-salut` | `ibsalut.es` | <https://www.ibsalut.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Inici - IB-SALUT \| Servei de Salut de les Illes Balears» |
| `scsalud` | `scsalud.es` | <https://www.scsalud.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Salud Cantabria», logotipo con el texto «Servicio Cántabro de Salud» |
| `rioja-salud` | `riojasalud.es` | <https://www.riojasalud.es/> | 2026-12-22 | página de inicio servida por el dominio, título «Portada riojasalud.es - Rioja Salud» |
| `salud-aragon` | `saludinforma.es` | <https://www.saludinforma.es/> | 2026-12-22 | redirige a /portalsi/web/salud/inicio, título «SaludInforma - Inicio», pie «© Gobierno de Aragón. Departamento de Sanidad. 2026» |
| `abanca` | `abanca.pt` | <https://www.abanca.com/es/> | 2026-12-22 | la página del titular en www.abanca.com contiene la dirección https://www.abanca.pt/ |
| `airbnb` | `airbnb.ae` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.ae/ |
| `airbnb` | `airbnb.at` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.at/ |
| `airbnb` | `airbnb.be` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://fr.airbnb.be/ |
| `airbnb` | `airbnb.ca` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://fr.airbnb.ca/ |
| `airbnb` | `airbnb.cat` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.cat/ |
| `airbnb` | `airbnb.ch` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://fr.airbnb.ch/ |
| `airbnb` | `airbnb.cl` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.cl/ |
| `airbnb` | `airbnb.co.cr` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.co.cr/ |
| `airbnb` | `airbnb.co.id` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.co.id/ |
| `airbnb` | `airbnb.co.in` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://hi.airbnb.co.in/ |
| `airbnb` | `airbnb.co.kr` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.co.kr/ |
| `airbnb` | `airbnb.co.nz` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.co.nz/ |
| `airbnb` | `airbnb.co.uk` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.co.uk/ |
| `airbnb` | `airbnb.co.ve` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.co.ve/ |
| `airbnb` | `airbnb.co.za` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.co.za/ |
| `airbnb` | `airbnb.com.ar` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.ar/ |
| `airbnb` | `airbnb.com.au` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.au/ |
| `airbnb` | `airbnb.com.bo` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.bo/ |
| `airbnb` | `airbnb.com.br` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.br/ |
| `airbnb` | `airbnb.com.co` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.co/ |
| `airbnb` | `airbnb.com.ec` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.ec/ |
| `airbnb` | `airbnb.com.gt` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.gt/ |
| `airbnb` | `airbnb.com.hk` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.hk/ |
| `airbnb` | `airbnb.com.hn` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.hn/ |
| `airbnb` | `airbnb.com.mt` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://mt.airbnb.com.mt/ |
| `airbnb` | `airbnb.com.my` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.my/ |
| `airbnb` | `airbnb.com.pa` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.pa/ |
| `airbnb` | `airbnb.com.pe` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.pe/ |
| `airbnb` | `airbnb.com.py` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.py/ |
| `airbnb` | `airbnb.com.ro` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.ro/ |
| `airbnb` | `airbnb.com.sg` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.sg/ |
| `airbnb` | `airbnb.com.sv` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.sv/ |
| `airbnb` | `airbnb.com.tr` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.tr/ |
| `airbnb` | `airbnb.com.tw` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.tw/ |
| `airbnb` | `airbnb.com.ua` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.ua/ |
| `airbnb` | `airbnb.com.vn` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.com.vn/ |
| `airbnb` | `airbnb.cz` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.cz/ |
| `airbnb` | `airbnb.de` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.de/ |
| `airbnb` | `airbnb.dk` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.dk/ |
| `airbnb` | `airbnb.fi` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.fi/ |
| `airbnb` | `airbnb.fr` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.fr/ |
| `airbnb` | `airbnb.gr` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.gr/ |
| `airbnb` | `airbnb.gy` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.gy/ |
| `airbnb` | `airbnb.hu` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.hu/ |
| `airbnb` | `airbnb.ie` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://ga.airbnb.ie/ |
| `airbnb` | `airbnb.it` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.it/ |
| `airbnb` | `airbnb.jp` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.jp/ |
| `airbnb` | `airbnb.mx` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.mx/ |
| `airbnb` | `airbnb.nl` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.nl/ |
| `airbnb` | `airbnb.no` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.no/ |
| `airbnb` | `airbnb.pl` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.pl/ |
| `airbnb` | `airbnb.pt` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.pt/ |
| `airbnb` | `airbnb.rs` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.rs/ |
| `airbnb` | `airbnb.ru` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.ru/ |
| `airbnb` | `airbnb.se` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.se/ |
| `airbnb` | `airbnb.si` | <https://www.airbnb.com/> | 2026-12-22 | la página del titular en www.airbnb.com contiene la dirección https://www.airbnb.si/ |
| `airbnb` | `airbnb.cn` | <https://airbnb.cn/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que airbnb.com; además, un certificado de los registros públicos (crt.sh, n.º 29676635163) cubre airbnb.com y airbnb.cn |
| `amazon` | `amazon.ae` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.ae/ |
| `amazon` | `amazon.ca` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.ca/ |
| `amazon` | `amazon.co.jp` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.co.jp/ |
| `amazon` | `amazon.co.za` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://sellercentral.amazon.co.za/ |
| `amazon` | `amazon.com.au` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.com.au/ |
| `amazon` | `amazon.com.br` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.com.br/ |
| `amazon` | `amazon.com.mx` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.com.mx/ |
| `amazon` | `amazon.com.tr` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.com.tr/ |
| `amazon` | `amazon.eg` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.eg/ |
| `amazon` | `amazon.ie` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://sellercentral.amazon.ie/ |
| `amazon` | `amazon.in` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.in/ |
| `amazon` | `amazon.nl` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.nl/ |
| `amazon` | `amazon.pl` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://sell.amazon.pl/ |
| `amazon` | `amazon.sa` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.sa/ |
| `amazon` | `amazon.se` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com contiene la dirección https://amazon.se/, la tienda del titular para Suecia; es un sitio propio del titular cuya función no es alojar páginas de otros; el nombre figura también en una fuente de alojamientos, lo que no es ninguna valoración del sitio ni de la fuente |
| `amazon` | `media-amazon.com` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com carga recursos de m.media-amazon.com |
| `amazon` | `amazon.com.be` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com enlaza a sell.amazon.com.be |
| `amazon` | `amazon.eu` | <https://pay.amazon.com/> | 2026-12-22 | la página del titular en pay.amazon.com enlaza a pay.amazon.eu como su sitio para otros países |
| `amazon` | `amazon.jobs` | <https://aws.amazon.com/> | 2026-12-22 | la página del titular en aws.amazon.com enlaza a www.amazon.jobs |
| `amazon` | `amazon.science` | <https://developer.amazon.com/> | 2026-12-22 | la página del titular en developer.amazon.com enlaza a www.amazon.science |
| `amazon` | `amazon.sg` | <https://sell.amazon.com/global-selling> | 2026-12-22 | la página del titular en sell.amazon.com lista sus tiendas; incluye «Amazon.sg» |
| `apple` | `apple.com.cn` | <https://www.apple.com/> | 2026-12-22 | la página del titular en www.apple.com contiene la dirección https://www.apple.com.cn/ |
| `apple` | `icloud.com.cn` | <https://www.icloud.com/> | 2026-12-22 | la página de inicio del titular en www.icloud.com da www.icloud.com.cn como su edición «zh-cn» (enlace alternativo por idioma) |
| `correos-express` | `correosexpress.pt` | <https://www.correosexpress.es/> | 2026-12-22 | la página del titular en www.correosexpress.es contiene la dirección https://www.correosexpress.pt/ |
| `deutsche-bank` | `deutschebank-dbdirect.com` | <https://www.deutsche-bank.es/> | 2026-12-22 | la página de inicio del titular enlaza a www.deutschebank-dbdirect.com |
| `digi` | `digimobil.it` | <https://www.digimobil.es/> | 2026-12-22 | la página del titular en www.digimobil.es contiene la dirección https://www.digimobil.it/ |
| `gls` | `gls.dk` | <https://gls-group.com/DK/en/home/> | 2026-12-22 | la página del titular en gls-group.com contiene la dirección https://afhent.gls.dk/ |
| `gls` | `gls-pakete.de` | <https://gls-group.com/> | 2026-12-22 | la página de inicio del titular en gls-group.com enlaza a www.gls-pakete.de |
| `gls` | `gls.nl` | <https://gls-group.eu/NL/nl/home/> | 2026-12-22 | la página del titular en gls-group.eu enlaza a offerte.gls.nl |
| `google` | `google.org` | <https://about.google/> | 2026-12-22 | la página del titular en about.google contiene la dirección https://www.google.org/ (a esa página enlaza la página de inicio en www.google.com) |
| `google` | `google.ae` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ae» |
| `google` | `google.com.af` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.af» |
| `google` | `google.com.ag` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ag» |
| `google` | `google.al` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.al» |
| `google` | `google.am` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.am» |
| `google` | `google.co.ao` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.ao» |
| `google` | `google.as` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.as» |
| `google` | `google.com.au` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.au» |
| `google` | `google.az` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.az» |
| `google` | `google.ba` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ba» |
| `google` | `google.com.bd` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.bd» |
| `google` | `google.bf` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.bf» |
| `google` | `google.com.bh` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.bh» |
| `google` | `google.bi` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.bi» |
| `google` | `google.bj` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.bj» |
| `google` | `google.com.bn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.bn» |
| `google` | `google.com.br` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.br» |
| `google` | `google.bs` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.bs» |
| `google` | `google.bt` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.bt» |
| `google` | `google.co.bw` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.bw» |
| `google` | `google.by` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.by» |
| `google` | `google.com.bz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.bz» |
| `google` | `google.ca` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ca» |
| `google` | `google.cd` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cd» |
| `google` | `google.cf` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cf» |
| `google` | `google.cg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cg» |
| `google` | `google.ci` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ci» |
| `google` | `google.co.ck` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.ck» |
| `google` | `google.cm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cm» |
| `google` | `google.cn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cn» |
| `google` | `google.cv` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.cv» |
| `google` | `google.dj` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.dj» |
| `google` | `google.dm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.dm» |
| `google` | `google.dz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.dz» |
| `google` | `google.com.eg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.eg» |
| `google` | `google.com.et` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.et» |
| `google` | `google.com.fj` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.fj» |
| `google` | `google.fm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.fm» |
| `google` | `google.ga` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ga» |
| `google` | `google.ge` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ge» |
| `google` | `google.gg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.gg» |
| `google` | `google.com.gh` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.gh» |
| `google` | `google.gl` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.gl» |
| `google` | `google.gm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.gm» |
| `google` | `google.gy` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.gy» |
| `google` | `google.com.hk` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.hk» |
| `google` | `google.ht` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ht» |
| `google` | `google.co.id` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.id» |
| `google` | `google.co.il` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.il» |
| `google` | `google.im` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.im» |
| `google` | `google.co.in` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.in» |
| `google` | `google.iq` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.iq» |
| `google` | `google.je` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.je» |
| `google` | `google.com.jm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.jm» |
| `google` | `google.jo` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.jo» |
| `google` | `google.co.jp` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.jp» |
| `google` | `google.co.ke` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.ke» |
| `google` | `google.com.kh` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.kh» |
| `google` | `google.ki` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ki» |
| `google` | `google.kg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.kg» |
| `google` | `google.co.kr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.kr» |
| `google` | `google.com.kw` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.kw» |
| `google` | `google.kz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.kz» |
| `google` | `google.la` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.la» |
| `google` | `google.com.lb` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.lb» |
| `google` | `google.lk` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.lk» |
| `google` | `google.co.ls` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.ls» |
| `google` | `google.com.ly` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ly» |
| `google` | `google.md` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.md» |
| `google` | `google.me` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.me» |
| `google` | `google.mg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.mg» |
| `google` | `google.mk` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.mk» |
| `google` | `google.ml` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ml» |
| `google` | `google.com.mm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.mm» |
| `google` | `google.mn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.mn» |
| `google` | `google.mu` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.mu» |
| `google` | `google.mv` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.mv» |
| `google` | `google.mw` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.mw» |
| `google` | `google.com.my` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.my» |
| `google` | `google.co.mz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.mz» |
| `google` | `google.com.na` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.na» |
| `google` | `google.com.ng` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ng» |
| `google` | `google.ne` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ne» |
| `google` | `google.com.np` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.np» |
| `google` | `google.nr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.nr» |
| `google` | `google.nu` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.nu» |
| `google` | `google.co.nz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.nz» |
| `google` | `google.com.om` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.om» |
| `google` | `google.com.pg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.pg» |
| `google` | `google.com.ph` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ph» |
| `google` | `google.com.pk` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.pk» |
| `google` | `google.pn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.pn» |
| `google` | `google.ps` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ps» |
| `google` | `google.com.qa` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.qa» |
| `google` | `google.ru` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ru» |
| `google` | `google.rw` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.rw» |
| `google` | `google.com.sa` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.sa» |
| `google` | `google.com.sb` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.sb» |
| `google` | `google.sc` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.sc» |
| `google` | `google.com.sg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.sg» |
| `google` | `google.sh` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.sh» |
| `google` | `google.com.sl` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.sl» |
| `google` | `google.sn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.sn» |
| `google` | `google.so` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.so» |
| `google` | `google.sm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.sm» |
| `google` | `google.sr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.sr» |
| `google` | `google.st` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.st» |
| `google` | `google.td` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.td» |
| `google` | `google.tg` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.tg» |
| `google` | `google.co.th` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.th» |
| `google` | `google.com.tj` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.tj» |
| `google` | `google.tl` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.tl» |
| `google` | `google.tm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.tm» |
| `google` | `google.tn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.tn» |
| `google` | `google.to` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.to» |
| `google` | `google.com.tr` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.tr» |
| `google` | `google.tt` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.tt» |
| `google` | `google.com.tw` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.tw» |
| `google` | `google.co.tz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.tz» |
| `google` | `google.com.ua` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.ua» |
| `google` | `google.co.ug` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.ug» |
| `google` | `google.co.uz` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.uz» |
| `google` | `google.com.vc` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.vc» |
| `google` | `google.co.vi` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.vi» |
| `google` | `google.com.vn` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.com.vn» |
| `google` | `google.vu` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.vu» |
| `google` | `google.ws` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.ws» |
| `google` | `google.rs` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.rs» |
| `google` | `google.co.za` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.za» |
| `google` | `google.co.zm` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.zm» |
| `google` | `google.co.zw` | <https://www.google.com/supported_domains> | 2026-12-22 | lista de dominios del titular servida por google.com; incluye «.google.co.zw» |
| `google` | `google.com.ai` | <https://www.google.com.ai/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que google.com; además, la zona la responden ns1 a ns4.google.com y un certificado de los registros públicos (crt.sh, n.º 30064010450) cubre google.com y google.com.ai |
| `google` | `google.com.nf` | <https://www.google.com.nf/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que google.com; además, la zona la responden ns1 a ns4.google.com y un certificado de los registros públicos (crt.sh, n.º 30064010450) cubre google.com y google.com.nf |
| `google` | `google.com.tn` | <https://www.google.com.tn/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que google.com; además, la zona la responden ns1 a ns4.google.com y un certificado de los registros públicos (crt.sh, n.º 30064010450) cubre google.com y google.com.tn |
| `google` | `google.dev` | <https://developers.google.com/> | 2026-12-22 | la página del titular en developers.google.com enlaza a ai.google.dev |
| `google` | `google.gp` | <https://www.google.gp/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que google.com; además, la zona la responden ns1 a ns4.google.com y un certificado de los registros públicos (crt.sh, n.º 30064010450) cubre google.com y google.gp |
| `google` | `google.ng` | <https://google.ng/.well-known/assetlinks.json> | 2026-12-22 | verificación indirecta: el dominio sirve el mismo fichero de asociación de aplicaciones (assetlinks.json, con la misma declaración) que google.com; además, la zona la responden ns1 a ns4.google.com y un certificado de los registros públicos (crt.sh, n.º 30064010450) cubre google.com y google.ng |
| `google` | `google.play` | <https://play.google.com/console/about/> | 2026-12-22 | la dirección del titular en play.google.com redirige a google.play/business/ |
| `guardia-civil` | `guardiacivil.sede.gob.es` | <https://web.guardiacivil.es/es/index.html> | 2026-12-22 | la página de inicio del titular enlaza a guardiacivil.sede.gob.es |
| `masmovil` | `masmovil.com` | <https://www.masmovil.es/> | 2026-12-22 | la página del titular en www.masmovil.es contiene la dirección https://api-digital.prod.k8s.masmovil.com/ |
| `metro-de-madrid` | `metromadrid.net` | <https://www.metromadrid.es/es> | 2026-12-22 | la página del titular en www.metromadrid.es contiene la dirección https://andencentral.metromadrid.net/ |
| `microsoft` | `microsoft.us` | <https://learn.microsoft.com/en-us/microsoft-365/networking/microsoft-365-u-s-government-gcc-high-endpoints> | 2026-12-22 | la lista de nombres de Microsoft 365 GCC High que publica el titular en learn.microsoft.com incluye «gov.teams.microsoft.us» |
| `microsoft` | `microsoftonline.us` | <https://learn.microsoft.com/en-us/entra/identity-platform/authentication-national-cloud> | 2026-12-22 | la página del titular en learn.microsoft.com contiene la dirección https://login.microsoftonline.us/ |
| `microsoft` | `office365.us` | <https://learn.microsoft.com/en-us/microsoft-365/networking/microsoft-365-u-s-government-gcc-high-endpoints> | 2026-12-22 | la lista de nombres de Microsoft 365 GCC High que publica el titular en learn.microsoft.com incluye «outlook.office365.us» |
| `microsoft` | `microsoft.design` | <https://www.microsoft.com/design> | 2026-12-22 | la dirección del titular en www.microsoft.com redirige a microsoft.design |
| `movistar` | `telefonica.com.br` | <https://www.telefonica.com/en/contact-us/> | 2026-12-22 | la página del titular en www.telefonica.com contiene la dirección https://ri.telefonica.com.br/ |
| `movistar` | `telefonica.de` | <https://www.telefonica.com/en/> | 2026-12-22 | la página del titular en www.telefonica.com contiene la dirección https://www.telefonica.de/ |
| `movistar` | `movistar.com.ve` | <https://www.telefonica.com/es/nosotros/marcas/movistar/> | 2026-12-22 | la página del titular en www.telefonica.com lista los sitios de Movistar por país; incluye www.movistar.com.ve |
| `netflix` | `netflix.shop` | <https://www.netflix.com/> | 2026-12-22 | la página del titular en www.netflix.com contiene la dirección https://netflix.shop/ |
| `netflix` | `netflix.net` | <https://jobs.netflix.com/> | 2026-12-22 | la página del titular en jobs.netflix.com enlaza a explore.jobs.netflix.net |
| `netflix` | `accountnetflix.com` | <https://accountnetflix.com/> | 2026-12-24 | la zona la responden servidores bajo netflix.net, dominio oficial (r1 a r6.ns.netflix.net); además, redirige a www.netflix.com |
| `octopus-energy` | `octopusenergy.co.jp` | <https://octopusenergy.es/> | 2026-12-22 | la página del titular en octopusenergy.es contiene la dirección https://octopusenergy.co.jp/ |
| `octopus-energy` | `octopusenergy.com` | <https://octopusenergy.es/> | 2026-12-22 | la página del titular en octopusenergy.es contiene la dirección https://octopusenergy.com/ |
| `octopus-energy` | `octopusenergy.de` | <https://octopusenergy.es/> | 2026-12-22 | la página del titular en octopusenergy.es contiene la dirección https://octopusenergy.de/ |
| `octopus-energy` | `octopusenergy.fr` | <https://octopusenergy.es/> | 2026-12-22 | la página del titular en octopusenergy.es contiene la dirección https://octopusenergy.fr/ |
| `octopus-energy` | `octopusenergy.it` | <https://octopusenergy.es/> | 2026-12-22 | la página del titular en octopusenergy.es contiene la dirección https://octopusenergy.it/ |
| `openbank` | `openbank.de` | <https://www.openbank.es/> | 2026-12-22 | la página del titular en www.openbank.es contiene la dirección https://www.openbank.de/ |
| `openbank` | `openbank.mx` | <https://www.openbank.es/> | 2026-12-22 | la página del titular en www.openbank.es contiene la dirección https://www.openbank.mx/ |
| `orange` | `orange.be` | <https://orange.jobs/gb/en/europe/belgium> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a corporate.orange.be |
| `orange` | `orange.co.bw` | <https://orange.jobs/gb/en/africa-middle-east/botswana> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange.co.bw |
| `orange` | `orange.eg` | <https://orange.jobs/gb/en/africa-middle-east/egypt> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange.eg |
| `orange` | `orange.fr` | <https://techinsights.orange.com/en> | 2026-12-22 | la página del titular en techinsights.orange.com declara www.orange.fr entre sus direcciones |
| `orange` | `orange.jo` | <https://orange.jobs/gb/en/africa-middle-east/jordan> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a orange.jo |
| `orange` | `orange.jobs` | <https://newsroom.orange.com/> | 2026-12-22 | la página del titular en newsroom.orange.com enlaza a orange.jobs |
| `orange` | `orange.ma` | <https://orange.jobs/gb/en/africa-middle-east/morocco> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a corporate.orange.ma |
| `orange` | `orange.md` | <https://orange.jobs/gb/en/europe/moldova> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange.md |
| `orange` | `orange.mg` | <https://orange.jobs/gb/en/africa-middle-east/madagascar> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange.mg |
| `orange` | `orange.pl` | <https://orange.jobs/gb/en/europe/poland> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange.pl |
| `orange` | `orange.ro` | <https://orange.jobs/gb/en/europe/romania> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange.ro |
| `orange` | `orange.tn` | <https://orange.jobs/gb/en/africa-middle-east/tunisia> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange.tn |
| `orange` | `orange-bissau.com` | <https://orange.jobs/gb/en/africa-middle-east/guinea-bissau> | 2026-12-22 | la página del titular en orange.jobs sobre ese país enlaza a www.orange-bissau.com |
| `orange` | `orange-business.com` | <https://newsroom.orange.com/> | 2026-12-22 | la página del titular en newsroom.orange.com enlaza a www.orange-business.com |
| `osakidetza` | `osakidetza.eus` | <https://www.osakidetza.euskadi.eus/ataria/> | 2026-12-22 | la página del titular en www.osakidetza.euskadi.eus contiene la dirección https://osasuneskola.osakidetza.eus/ |
| `paack` | `paack.app` | <https://paack.co/> | 2026-12-22 | la página del titular en paack.co contiene la dirección https://mydeliveries.paack.app/ |
| `packlink` | `packlink.com` | <https://www.packlink.es/> | 2026-12-22 | la página del titular en www.packlink.es contiene la dirección https://api.packlink.com/ |
| `packlink` | `packlink.de` | <https://www.packlink.es/> | 2026-12-22 | la página del titular en www.packlink.es contiene la dirección https://pro.packlink.de/ |
| `packlink` | `packlink.fr` | <https://www.packlink.es/> | 2026-12-22 | la página del titular en www.packlink.es contiene la dirección https://pro.packlink.fr/ |
| `packlink` | `packlink.it` | <https://www.packlink.es/> | 2026-12-22 | la página del titular en www.packlink.es contiene la dirección https://pro.packlink.it/ |
| `renfe` | `renfe.es` | <https://www.renfe.com/es/es> | 2026-12-22 | la página del titular en www.renfe.com contiene la dirección https://wsrestcorp.renfe.es/ |
| `santander` | `santander.be` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.be/ |
| `santander` | `santander.cl` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://banco.santander.cl/ |
| `santander` | `santander.co.uk` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.co.uk/ |
| `santander` | `santander.com.ar` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.com.ar/ |
| `santander` | `santander.com.br` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.com.br/ |
| `santander` | `santander.com.co` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.com.co/ |
| `santander` | `santander.com.mx` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.com.mx/ |
| `santander` | `santander.com.pe` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.com.pe/ |
| `santander` | `santander.com.uy` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.com.uy/ |
| `santander` | `santander.de` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.de/ |
| `santander` | `santander.pt` | <https://www.santander.com/en/home> | 2026-12-22 | la página del titular en www.santander.com contiene la dirección https://www.santander.pt/ |
| `sepe` | `sepe.ibpms.redsara.es` | <https://www.sepe.es/HomeSepe/> | 2026-12-22 | la página de inicio del titular enlaza a sepe.ibpms.redsara.es |
| `shein` | `shein.co.uk` | <https://us.shein.com/> | 2026-12-22 | la página del titular en us.shein.com contiene la dirección https://www.shein.co.uk/ |
| `shein` | `shein.com.co` | <https://us.shein.com/> | 2026-12-22 | la página del titular en us.shein.com contiene la dirección https://www.shein.com.co/ |
| `shein` | `shein.com.mx` | <https://us.shein.com/> | 2026-12-22 | la página del titular en us.shein.com contiene la dirección https://www.shein.com.mx/ |
| `shein` | `shein.com.vn` | <https://us.shein.com/> | 2026-12-22 | la página del titular en us.shein.com contiene la dirección https://www.shein.com.vn/ |
| `shein` | `shein.se` | <https://us.shein.com/> | 2026-12-22 | la página del titular en us.shein.com contiene la dirección https://www.shein.se/ |
| `shein` | `shein.tw` | <https://us.shein.com/> | 2026-12-22 | la página del titular en us.shein.com contiene la dirección https://www.shein.tw/ |
| `tipsa` | `tipsa-dinapaq.com` | <https://www.tip-sa.com/es> | 2026-12-22 | la página de inicio del titular enlaza a apps.tipsa-dinapaq.com |
| `vodafone` | `vodafone.al` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.al/ |
| `vodafone` | `vodafone.co.uk` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.co.uk/ |
| `vodafone` | `vodafone.com.eg` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://web.vodafone.com.eg/ |
| `vodafone` | `vodafone.com.tr` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.com.tr/ |
| `vodafone` | `vodafone.cz` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.cz/ |
| `vodafone` | `vodafone.de` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.de/ |
| `vodafone` | `vodafone.gr` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.gr/ |
| `vodafone` | `vodafone.ie` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.ie/ |
| `vodafone` | `vodafone.nl` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.nl/ |
| `vodafone` | `vodafone.pt` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.pt/ |
| `vodafone` | `vodafone.ro` | <https://www.vodafone.com/> | 2026-12-22 | la página del titular en www.vodafone.com contiene la dirección https://www.vodafone.ro/ |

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
| `redsys` | empresa |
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

Dominios de otro titular con el mismo nombre, del propio titular para páginas de sus usuarios o para enlaces cortos, o
nombres bajo un registro reservado a un Estado (punto 6 del método). La fila dice solo qué se vio.

| Marca (`id`) | Homónimo | Página consultada | Fecha | Qué muestra |
|---|---|---|---|---|
| `correos` | `correos.cl` | <https://www.correos.cl/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Home - Correos», con «Correos de Chile» en la descripción |
| `correos` | `correos.go.cr` | <https://correos.go.cr/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Inicio \| Correos de Costa Rica» |
| `correos` | `correos.gob.gt` | <https://www.correos.gob.gt/> | 2026-12-22 | otro titular con el mismo nombre: redirige a correos.gob.gt, título «CORREOS GUATEMALA – CORREOS GUATEMALA» |
| `santander` | `santander.es` | <https://www.santander.es/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Portal Ayuntamiento Santander» |
| `sabadell` | `sabadell.cat` | <https://www.sabadell.cat/> | 2026-12-22 | otro titular con el mismo nombre: redirige a web.sabadell.cat, título «Ajuntament de Sabadell \| Inici» |
| `telegram` | `telegram.hr` | <https://www.telegram.hr/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Telegram - najnovije vijesti, komentari, eseji i analize» |
| `telegram` | `telegram.com` | <https://www.telegram.com/.well-known/security.txt> | 2026-12-22 | otro titular con el mismo nombre, verificación indirecta: el inicio da «Access Restricted» desde aquí; el `security.txt` del dominio dice «Contact: https://www.gannett.com/responsible-disclosure-program/» |
| `paypal` | `paypal.me` | <https://www.paypal.com/paypalme/> | 2026-12-22 | dominio del propio titular para páginas de sus usuarios: paypal.me redirige a www.paypal.me y de ahí a www.paypal.com/paypalme/, título «PayPal.Me», con «Get your very own PayPal.Me link» y enlaces de ejemplo «paypal.me/…» |
| `telegram` | `t.me` | <https://telegram.org/faq?setln=es> | 2026-12-22 | dominio del propio titular para páginas de sus usuarios: t.me redirige a telegram.org («Telegram Messenger»); las preguntas frecuentes del titular dicen «puedes darle a las personas un enlace como t.me/username o username.t.me» |
| `telegram` | `telegram.me` | <https://telegram.org/faq?setln=es> | 2026-12-22 | dominio del propio titular para páginas de sus usuarios: telegram.me redirige a telegram.org («Telegram Messenger»); en las preguntas frecuentes del titular, el enlace del texto «t.me/username» apunta a https://telegram.me/username; https://telegram.me/telegram sirve «Telegram: View @telegram» |
| `agencia-tributaria` | `agenciatributaria.carm.es` | <https://agenciatributaria.carm.es/> | 2026-12-22 | otro titular con el mismo nombre: página servida por el host, título «Inicio - Agencia Tributaria Región de Murcia» |
| `agencia-tributaria` | `agenciatributaria.madrid.es` | <https://agenciatributaria.madrid.es/> | 2026-12-22 | otro titular con el mismo nombre: página servida por el host, título «En portada - Portal del Contribuyente del Ayuntamiento de Madrid» |
| `cajamar` | `cajamar.sp.gov.br` | <https://cajamar.sp.gov.br/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Prefeitura de Cajamar – Site oficial da Prefeitura de Cajamar» |
| `correos` | `correos.gob.bo` | <https://correos.gob.bo/> | 2026-12-22 | otro titular con el mismo nombre: dominio bajo gob.bo; la página servida es una tienda filatélica con códigos de catálogo «BO.AGBC-…» |
| `dgt` | `dgt.gov.in` | <https://dgt.gov.in/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «… DIRECTORATE GENERAL OF TRAINING» |
| `dgt` | `dgt.nhs.uk` | <https://www.dgt.nhs.uk/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Home :: Dartford and Gravesham NHS Trust» |
| `dgt` | `dgt.mef.gov.it` | <https://www.dgt.mef.gov.it/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Home - Dipartimento della Giustizia Tributaria» |
| `gls` | `gls.de` | <https://blog.gls.de/> | 2026-12-22 | otro titular con el mismo nombre: página servida bajo el dominio, título «Startseite - GLS Bank Magazin» |
| `orange` | `orange.edu.au` | <https://www.orange.edu.au/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «… - Orange College» |
| `orange` | `orange.k12.nj.us` | <https://orange.k12.nj.us/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Orange Public Schools - Home» |
| `policia-nacional` | `policianacional.gob.hn` | <https://policianacional.gob.hn/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Inicio \| POLICIA NACIONAL DE HONDURAS» |
| `policia-nacional` | `policianacional.gov.py` | <https://policianacional.gov.py/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Policía Nacional – Paraguay» |
| `sabadell` | `ies-sabadell.cat` | <https://agora.xtec.cat/ies-sabadell/> | 2026-12-22 | otro titular con el mismo nombre: frontal.ies-sabadell.cat redirige a agora.xtec.cat/ies-sabadell/, título «Institut Sabadell – ESO, Batxillerat i Cicles Formatius» |
| `santander` | `santander.edu.mx` | <https://santander.edu.mx/> | 2026-12-22 | otro titular con el mismo nombre: redirige a unisant.edu.mx, título «Universidad Santander - …» |
| `santander` | `santander.gov.co` | <https://santander.gov.co/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Sede Electrónica de la Gobernación de Santander» |
| `santander` | `ayto-santander.es` | <https://sede.ayto-santander.es/> | 2026-12-22 | otro titular con el mismo nombre: sede.ayto-santander.es sirve «Ayuntamiento de Santander»; www.ayto-santander.es redirige a santander.es |
| `sepe` | `sepe.gov.ao` | <https://sepe.gov.ao/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «SEPE - Portal dos Serviços Públicos Electrónicos do Governo de Angola.» |
| `simyo` | `simyo.nl` | <https://www.simyo.nl/> | 2026-12-22 | otro titular con el mismo nombre: página de inicio servida por el dominio, título «Sim Only, Prepaid & Telefoons op het beste KPN netwerk - Simyo» |
| `telegram` | `telegram.dog` | <https://core.telegram.org/api/links> | 2026-12-22 | dominio del propio titular para páginas de sus usuarios: la documentación del titular dice «Where t.me can also be telegram.me, telegram.dog…»; telegram.dog sirve «Telegram Messenger» |
| `apple` | `apple.news` | <https://www.apple.com/apple-news/> | 2026-12-22 | dominio del propio titular para enlaces cortos: la página del titular en apple.com enlaza a direcciones «apple.news/…» |
| `docusign` | `docusign.mil` | <https://www.iana.org/domains/root/db/mil.html> | 2026-12-22 | nombre bajo un registro reservado a un Estado: según IANA, el registro .mil lo gestiona el «DoD Network Information Center»; el dominio sirve una página de acceso con el título «Docusign Account Login \| Sign in to Docusign»; la fila no afirma quién es el titular del nombre |

**Dominios sin fila.** Un dominio que se llama como una marca, pero cuya página no nombra a su titular, no entra en
esta tabla: sin esa prueba no se dice de quién es.

## Acortadores (`data/acortadores.txt`)

| Acortador | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `bit.ly` | <https://dev.bitly.com/docs/tutorials/shorten-customize-links/> | 2026-12-22 | Bitly: «the resulting short link will default to bit.ly» |
| `tinyurl.com` | <https://tinyurl.com/> | 2026-12-22 | página del servicio, título «URL Shortener, Branded Short Links & Analytics \| TinyURL» |
| `t.co` | <https://help.x.com/en/using-x/url-shortener> | 2026-12-20 | título de la página del proveedor visto en los resultados de un buscador el 2026-12-20: «About X's link service (http://t.co)»; la página no se pudo abrir en directo (403); se reintenta en directo en la primera revisión mensual |
| `ow.ly` | <https://hootsuite.com/pages/owly> | 2026-12-22 | Hootsuite: «Ow.ly is Hootsuite's built-in URL shortener» |
| `is.gd` | <https://is.gd/developers.php> | 2026-12-22 | is.gd: sección de desarrolladores de sus acortadores is.gd y v.gd |
| `v.gd` | <https://is.gd/developers.php> | 2026-12-22 | is.gd: v.gd e is.gd comparten servicio y API |
| `cutt.ly` | <https://cutt.ly/> | 2026-12-22 | página del servicio Cuttly («Cuttly - URL Shortener») |
| `rebrand.ly` | <https://support.rebrandly.com/en/articles/758665-why-can-t-i-use-rebrand-ly-in-more-than-one-workspace> | 2026-12-22 | Rebrandly: «The rebrand.ly domain is the free, shared domain…» |
| `t.ly` | <https://t.ly/blog/worlds-shortest-url-shortener-t-ly> | 2026-12-20 | título de la página del proveedor visto en los resultados de un buscador el 2026-12-20: «Why T.LY is the World's Shortest URL Shortener»; la página no se pudo abrir en directo (verificación anti-bots); se reintenta en directo en la primera revisión mensual |
| `tr.ee` | <https://linktr.ee/help/en/articles/8133719-how-to-shorten-and-share-links-with-tr-ee-links> | 2026-12-22 | Linktree: «Create a tr.ee short link…» |

## Acortadores exactos (`data/acortadores-exactos.txt`)

Acortadores cuyos subdominios llevan enlaces propios del proveedor: cuentan como acortador solo con el nombre exacto.

| Acortador | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `goo.gl` | <https://developers.googleblog.com/en/google-url-shortener-links-will-no-longer-be-available/> | 2026-12-22 | Google: los enlaces del acortador tenían la forma «https://goo.gl/*», y «goo.gl links generated via Google apps (such as Maps sharing) will continue to function» |

## Alojamientos (`data/alojamientos.txt`)

| Alojamiento (sufijo) | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `github.io` | <https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages> | 2026-12-22 | GitHub Pages: sitios en <owner>.github.io |
| `netlify.app` | <https://docs.netlify.com/manage/domains/get-started-with-domains/> | 2026-12-22 | Netlify: cada sitio en site-name.netlify.app |
| `vercel.app` | <https://vercel.com/docs/domains/working-with-domains> | 2026-12-22 | Vercel: dominio asignado que termina en .vercel.app |
| `pages.dev` | <https://developers.cloudflare.com/pages/configuration/custom-domains/> | 2026-12-22 | Cloudflare Pages: subdominio *.pages.dev |
| `workers.dev` | <https://developers.cloudflare.com/workers/configuration/routing/workers-dev/> | 2026-12-22 | Cloudflare Workers: <subdominio>.workers.dev |
| `web.app` | <https://firebase.google.com/docs/hosting> | 2026-12-22 | Firebase Hosting: subdominios sin coste en web.app y firebaseapp.com |
| `firebaseapp.com` | <https://firebase.google.com/docs/hosting> | 2026-12-22 | Firebase Hosting: subdominios sin coste en web.app y firebaseapp.com |
| `appspot.com` | <https://cloud.google.com/appengine/docs/standard/how-requests-are-routed> | 2026-12-22 | App Engine: aplicaciones en *.appspot.com |
| `blogspot.com` | <https://support.google.com/blogger/answer/1233387> | 2026-12-22 | Blogger: dirección «blogspot.com» de cada blog |
| `wixsite.com` | <https://support.wix.com/en/article/keeping-the-free-wix-url> | 2026-12-22 | Wix: URL gratuita accountname.wixsite.com/siteaddress |
| `notion.site` | <https://www.notion.com/help/public-pages-and-web-publishing> | 2026-12-22 | Notion: páginas publicadas en un dominio notion.site |
| `herokuapp.com` | <https://devcenter.heroku.com/articles/custom-domains> | 2026-12-22 | Heroku: APPNAME-IDENTIFIER.herokuapp.com |
| `onrender.com` | <https://render.com/docs/web-services> | 2026-12-22 | Render: subdominio onrender.com de cada servicio |
| `azurewebsites.net` | <https://learn.microsoft.com/en-us/azure/app-service/overview-custom-domains> | 2026-12-20 | Azure App Service: myapp-00000.westus.azurewebsites.net |
| `sharepoint.com` | <https://learn.microsoft.com/en-us/sharepoint/change-your-sharepoint-domain-name> | 2026-12-20 | SharePoint: contoso.sharepoint.com por organización |
| `ngrok-free.app` | <https://ngrok.com/docs/universal-gateway/domains/> | 2026-12-22 | ngrok: ngrok-free.app, usado por las cuentas gratuitas |
| `ngrok-free.dev` | <https://ngrok.com/docs/universal-gateway/domains/> | 2026-12-22 | ngrok: ngrok-free.dev, usado por las cuentas gratuitas |
| `duckdns.org` | <https://www.duckdns.org/about.jsp> | 2026-12-22 | Duck DNS: DNS dinámico gratuito en subdominios de duckdns.org |

## Sitios exactos (`data/alojamientos-exactos.txt`)

| Host exacto | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `sites.google.com` | <https://support.google.com/a/users/answer/9310269?hl=en> | 2026-12-22 | Google Sites: dirección sites.google.com/domain/sitename |
| `docs.google.com` | <https://support.google.com/docs/answer/183965?hl=en> | 2026-12-22 | Docs Editors: publicar un archivo de Docs y enviar la URL a cualquiera |
| `drive.google.com` | <https://support.google.com/drive/answer/2494822?hl=en> | 2026-12-22 | Drive: compartir con «Anyone with the link» |
| `script.google.com` | <https://developers.google.com/apps-script/guides/web?hl=en> | 2026-12-22 | Apps Script: aplicaciones web en https://script.google.com/.../exec |
| `storage.googleapis.com` | <https://docs.cloud.google.com/storage/docs/request-endpoints?hl=en> | 2026-12-22 | Cloud Storage: storage.googleapis.com/BUCKET_NAME/OBJECT_NAME, anónimo para objetos públicos |
| `raw.githubusercontent.com` | <https://docs.github.com/en/rest/repos/contents> | 2026-12-22 | GitHub: download_url https://raw.githubusercontent.com/<propietario>/<repo>/… |
| `gist.github.com` | <https://docs.github.com/en/get-started/writing-on-github/editing-and-sharing-content-with-gists/creating-gists> | 2026-12-22 | GitHub Gist: gists en gist.github.com |
| `gist.githubusercontent.com` | <https://docs.github.com/en/rest/gists/gists> | 2026-12-22 | GitHub: raw_url https://gist.githubusercontent.com/<usuario>/… |
| `1drv.ms` | <https://support.microsoft.com/en-us/office/share-onedrive-files-and-folders-9fcc2f7d-de0c-4cec-93b0-a82024800c07> | 2026-12-20 | OneDrive: «https://1drv.ms is the shortened URL for OneDrive» |
| `paypal.me` | <https://www.paypal.com/paypalme/> | 2026-12-22 | PayPal.Me: «Get your very own PayPal.Me link», enlaces de ejemplo «paypal.me/…» |
| `t.me` | <https://telegram.org/faq?setln=es> | 2026-12-22 | Telegram: «puedes darle a las personas un enlace como t.me/username» |
| `telegram.me` | <https://telegram.org/faq?setln=es> | 2026-12-22 | Telegram: el enlace del texto «t.me/username» apunta a https://telegram.me/username |
| `telegram.dog` | <https://core.telegram.org/api/links> | 2026-12-22 | Telegram: «Where t.me can also be telegram.me, telegram.dog…» |

## Exclusiones de «Precaución» (`data/no-precaucion.txt`)

Sin entradas.

## Parámetros de rastreo (`data/parametros-de-rastreo.txt`)

| Parámetro | Página consultada | Fecha | Qué muestra |
|---|---|---|---|
| `utm_*` | <https://support.google.com/analytics/answer/10917952?hl=en> | 2026-12-22 | Google Analytics: parámetros de campaña utm_source, utm_medium, utm_campaign… |
| `gclid` | <https://support.google.com/google-ads/answer/9744275?hl=en> | 2026-12-22 | Google Ads: Google Click Identifier (GCLID) |
| `gbraid` | <https://developers.google.com/google-ads/api/docs/conversions/upload-clicks> | 2026-12-22 | Google Ads API: identificadores de clic gclid / gbraid / wbraid |
| `wbraid` | <https://developers.google.com/google-ads/api/docs/conversions/upload-clicks> | 2026-12-22 | Google Ads API: identificadores de clic gclid / gbraid / wbraid |
| `dclid` | <https://support.google.com/campaignmanager/answer/9182069?hl=en> | 2026-12-22 | Campaign Manager 360: DCLID añadido al final de la URL de destino |
| `srsltid` | <https://support.google.com/merchants/answer/11127659?hl=en> | 2026-12-22 | Merchant Center: www.example.com/?srsltid=… |
| `fbclid` | <https://developers.facebook.com/docs/marketing-api/conversions-api/parameters/fbp-and-fbc/> | 2026-12-22 | Meta: parámetro de consulta fbclid de la URL |
| `msclkid` | <https://learn.microsoft.com/en-us/advertising/campaign-management-service/accountproperty> | 2026-12-20 | Microsoft Advertising: autoetiquetado del parámetro MSCLKID |
| `mc_cid` | <https://mailchimp.com/developer/marketing/docs/e-commerce/> | 2026-12-22 | Mailchimp: «Campaign ID tracking parameter» |
| `mc_eid` | <https://mailchimp.com/developer/marketing/docs/e-commerce/> | 2026-12-22 | Mailchimp: «Email ID tracking parameter» |
| `yclid` | <https://yandex.com/support/direct/en/statistics/url-tags> | 2026-12-22 | Yandex Direct: etiqueta yclid |
| `ttclid` | <https://ads.tiktok.com/help/article/tiktok-click-id?lang=en> | 2026-12-22 | TikTok: «TikTok Click ID (TTCLID) is a tracking parameter appended to a landing page URL» |
| `twclid` | <https://docs.x.com/x-ads-api/measurement/web-conversions> | 2026-12-22 | X Ads: Click ID (twclid) |
| `li_fat_id` | <https://learn.microsoft.com/en-us/linkedin/marketing/conversions/enabling-first-party-cookies> | 2026-12-20 | LinkedIn: li_fat_id de las URL de destino de los anuncios |


