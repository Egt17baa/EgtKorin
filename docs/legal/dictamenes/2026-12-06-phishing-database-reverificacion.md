# Reverificación: Phishing.Database como fuente de EgtKorin

- **Emisor:** abogado digital del proyecto (borrador profesional; no sustituye la firma de un
  abogado colegiado).
- **Fecha de las consultas:** 2026-12-06. Todas las URL citadas se leyeron en esta fecha,
  salvo indicación en contra.
- **Destinatario:** Egt17baa, titular de EgtKorin (Apache-2.0/MIT; GitHub y F-Droid). Las
  listas se redistribuyen firmadas en GitHub Releases y dentro del APK.
- **Antecedente:** `docs/legal/fuentes-de-datos.md`, ficha `### phishing-database` (rechazada el
  2026-12-04 por no verificable), y §8.4 de
  `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`, que exige «que se confirme que sus
  fuentes no imponen condiciones restrictivas».

## 1. Veredicto

**Sigue rechazada.** Nada ha cambiado desde el 2026-12-04 que permita confirmar el origen de los
datos. Además, ahora consta que **el repositorio principal no se actualiza desde el
2026-10-02** y que el servidor de descargas sigue caído. La fuente no es apta ni en lo jurídico
(origen no verificable) ni en lo técnico (datos con dos meses de antigüedad).

## 2. Hechos verificados (fuente primaria)

| # | Hecho | Fuente y fecha |
|---|---|---|
| H1 | La LICENSE sigue siendo MIT: «Copyright (c) 2018-2025 Mitchell Krog…, Nissar Chababy…, Phishing.Database Contributors». Cubre «this software and associated documentation files». No menciona datos de terceros. | `https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/LICENSE` (2026-12-06) |
| H2 | El README sigue en la versión **V.2026-10-02.17**, la misma del dictamen anterior. La sección «File Sources» solo enumera **ficheros de salida** y su descarga oficial en `phish.co.za`; no nombra los orígenes. Solo dice que el proyecto es «official data vendor for VirusTotal», que es un destino de los datos, no un origen. | `https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/README.md` (2026-12-06) |
| H3 | El último commit del repositorio principal es del **2026-10-02 17:30:28 +0200** («Update Feeds [skip ci]»). No hay commits posteriores: los feeds llevan unos dos meses sin actualizarse en GitHub. | `git clone --depth 5 https://github.com/Phishing-Database/phishing.database`, `git log` (2026-12-06) |
| H4 | `phish.co.za`, `www.phish.co.za`, `http://phish.co.za/` y `https://phish.co.za/latest/ALL-phishing-domains.lst` devuelven **503** («No server is available to handle this request»). Siguen sin poder leerse condiciones propias en ese dominio. | curl (2026-12-06) |
| H5 | El repositorio comunitario `Phishing-Database/phishing` (adiciones, falsos positivos y *bypasses*) **no tiene fichero LICENSE** (404). Su README sigue hablando de «any time one of our sources lists a link» sin nombrar esas fuentes. Su única fuente externa declarada es `PeterDaveHello/url-shorteners`, que solo se usa como **lista de falsos positivos**, no como origen de phishing. Tiene commits recientes (el último es del 2026-12-03, #1395), pero solo con adiciones manuales sueltas. | `https://raw.githubusercontent.com/Phishing-Database/phishing/master/README.md`; `…/master/LICENSE` (404); clon superficial y `git log` (2026-12-06) |
| H6 | En ninguno de los dos clones aparece mención alguna a OpenPhish, PhishTank ni PhishStats (`grep -ri`). Tampoco hay fichero SOURCES ni documentación de orígenes. La plantilla de PR del repositorio comunitario tiene un apartado «Related external source», pero es para que el contribuyente aporte pruebas de cada entrada, no una lista de feeds. | clones de ambos repositorios (2026-12-06) |
| H7 | En la lista de *issues* del repositorio principal (búsqueda «sources») solo aparecen peticiones de falsos positivos (#2353 a #2399, del 26-10-2026 al 03-12-2026). Ningún título nombra fuentes ni licencias. **Límite:** solo se leyeron títulos. La API de GitHub no está disponible en esta sesión, así que no se leyeron los cuerpos ni las discusiones. | `https://github.com/Phishing-Database/Phishing.Database/issues?q=is%3Aissue+sources` (2026-12-06) |
| H8 | Condiciones de PhishStats («Last updated: June 2026»). La cláusula 5 sigue prohibiendo «Share, resell, or redistribute raw PhishStats data feeds without our written permission» y también «Scrape, harvest, or bulk-download data beyond your tier's quotas». La cláusula 10 reivindica «the compilation and presentation of phishing intelligence data» y concede solo una licencia «limited, non-exclusive, non-transferable, revocable». | `https://phishstats.info/terms` (2026-12-06) |
| H9 | Condiciones de OpenPhish: «solely for your personal use», «not to use any part of the Services for any commercial purposes», «not to license, sell, rent, lease, transfer, assign, distribute, display, disclose». | `https://openphish.com/terms.html` (2026-12-06) |
| H10 | PhishTank no publica en su página de desarrolladores ninguna licencia de redistribución. Remite a los «Terms of Use» de Cisco y pide una clave de aplicación para la descarga automatizada. | `https://phishtank.org/developer_info.php` (2026-12-06) |

## 3. Indicios (no verificados en fuente primaria)

- **I1. Solape del 92,68 % con PhishStats** (Bolster AI, «Compare the Top 8 Open Source Phishing
  Threat Intel Feeds»). `https://bolster.ai/blog/phishing-threat-intelligence` devuelve **403**
  hoy, tanto por curl como por el navegador automatizado, así que no se pudo releer. La cifra
  solo consta en el extracto del buscador (2026-12-06). Sigue siendo un indicio y no prueba que
  PhishStats sea un origen directo. El solape también podría deberse a que ambos se nutren de
  terceros comunes.
- **I2.** Un resultado de búsqueda apunta a que los dominios de Phishing.Database suelen
  aparecer también en PhishTank y OpenPhish, sin afirmar que sean entradas directas.

## 4. Análisis jurídico

1. **Qué protege la licencia MIT.** Cada URL o dominio suelto no es obra. Pero la recopilación
   completa puede ser una base de datos protegida por el derecho *sui generis* del fabricante
   (art. 7 Directiva 96/9/CE; arts. 133 a 137 TRLPI) si su obtención exigió una inversión
   sustancial. Ese derecho es del fabricante de **cada** base de origen: PhishStats lo reivindica
   expresamente en su cláusula 10 (H8). La licencia MIT de Krog y Chababy solo vale para lo que
   es suyo. Lo que proceda de feeds ajenos no queda relicenciado (*nemo dat quod non habet*;
   criterio 1 de `fuentes-de-datos.md`).
2. **Carga de la prueba en el §8.4.** La condición del diseño es positiva: hay que
   **confirmar** que los orígenes no imponen condiciones restrictivas. Hoy sigue sin poder
   confirmarse (H2, H5, H6, H7). Las fuentes de phishing «gratuitas» más conocidas tienen
   condiciones restrictivas (H8, H9, H10), y el indicio I1 apunta precisamente a una de ellas.
3. **Riesgo para Egt17baa como redistribuidor.** EgtKorin no se limitaría a enlazar la lista:
   la extraería y reutilizaría entera (descarga diaria, compilación, publicación firmada en
   Releases e inclusión en el APK distribuido por F-Droid). Ese es el acto que el art. 133 TRLPI
   reserva al fabricante. Además, las condiciones de PhishStats y OpenPhish prohíben
   expresamente redistribuir. Si se probara que una parte sustancial procede de ellas, el
   riesgo sería:
   - requerimiento de retirada y obligación de purgar las listas ya publicadas, incluidas las
     instantáneas del APK y de F-Droid (difícil de revertir);
   - posible reclamación civil (arts. 138 y ss. TRLPI);
   - daño reputacional para un proyecto que presume de licencias limpias.

   **Probabilidad:** baja a media. **Impacto:** medio, por la dificultad de retirar datos ya
   distribuidos. Como el proyecto es gratuito, el daño económico reclamable sería limitado,
   pero las vías de cese y retirada siguen abiertas.
4. **Riesgo técnico añadido.** H3 y H4 muestran que el canal de distribución no funciona: datos
   congelados desde el 2026-10-02 y servidor oficial caído. Una lista de phishing de hace dos
   meses aporta poca protección. A eso se suma el volumen de *issues* de falsos positivos (H7).
   Bloquear un dominio legítimo con la etiqueta «phishing» expone al proyecto a quejas por
   afirmaciones lesivas (§4 y §10.5 del diseño).
5. **¿Valen condiciones para hacerla apta?** No hay ninguna razonable que dependa de EgtKorin.
   Usar solo las adiciones manuales del repositorio comunitario `Phishing-Database/phishing`
   tampoco sirve, porque ese repositorio carece de licencia (H5): sin licencia, rigen todos los
   derechos reservados.

## 5. Qué haría cambiar el veredicto

Solo una publicación de los propios mantenedores, en el README, en un fichero SOURCES o en un
*issue* de un mantenedor, que cumpla todo esto:

- (a) enumere los orígenes de los datos;
- (b) que todos esos orígenes tengan licencia compatible con la política del §5 (MIT,
  Apache-2.0, CC0 o dominio público) o un permiso escrito de redistribución;
- (c) que el repositorio vuelva a actualizarse.

Se mantiene la decisión del usuario del 2026-12-04 de no abrir un *issue*.

## 6. Alternativas con licencia permisiva verificable (no evaluadas en `fuentes-de-datos.md`)

No son feeds de phishing en sentido estricto, sino de **estafas** (tiendas falsas, falso
soporte técnico, etc.). Pueden complementar a `cert-polska`, pero no sustituyen a un feed de
phishing de credenciales.

1. **ShadowWhisperer BlockLists, lista `Scam`** (`https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam`,
   6 194 líneas el 2026-12-06):
   - LICENSE: Unlicense, del mismo repositorio que ya está aprobado para `ads`, `trackers` y
     `malware`.
   - El README declara: «Lists are made from a custom script and manual additions» y «I will not
     merge other lists».
   - Último commit: 2026-12-04.
   - Es la candidata más limpia: el origen es propio y declarado, y la fuente ya está
     dictaminada. Basta con una ficha nueva que verifique la lista y su ámbito.

   **Recordatorio:** la lista `Malware` del mismo repositorio, ya aprobada, incluye «Phishing»
   en su ámbito declarado.
2. **durablenapkin/scamblocklist** (`https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt`):
   - LICENSE: MIT («Copyright (c) 2019 durablenapkin»).
   - Curación manual. Último commit: 2026-12-05.
   - **Condición antes de aprobarla:** su README cita como recurso la lista del regulador
     noruego (Forbrukertilsynet) «and by extension» la `NorwegianList` de DandelionSprout, que
     tiene licencia propia. Habría que confirmar que no incorpora esa lista en bloque. Si lo
     hace, aplicaría la regla de exclusión por incorporación.

## 7. Límites de este dictamen

- No se pudieron leer los cuerpos de los *issues* ni las discusiones (API de GitHub no
  disponible en la sesión).
- No se pudo releer el artículo de Bolster AI (403).
- No se pudo leer `phish.co.za` (503).

Ninguno de estos límites favorece la aprobación: la carga de confirmar el origen sigue sin
cumplirse.
