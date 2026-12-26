<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Pendientes del Plan 5c

Lo que el Plan 5c (comprobador de enlaces, mensajes y QR, y control de falsos positivos) deja para después. Una fila
por entrada: id estable, qué es, de dónde viene y **su casa**, el plan o el momento que la recoge.
Los informes que se citan son papeles de trabajo y no están en el árbol.

Casas posibles: **V1** (se cierra antes del PR a `main`; las que llevan un id de `docs/release-gate.toml` las comprueba
además `release.yml` antes de firmar), **D1** (comprobación en el móvil del titular, antes de la V1), **Plan (ii)**
(«protección contra apps espía»), **Plan 6** (release y endurecimiento) y **titular** (acción o decisión suya).

## 1. Antes de la V1

| Id | Qué | Origen | Casa |
|---|---|---|---|
| 5CP-01 | La instantánea de listas del APK contiene los tipos `shorteners`, `hosting` y `psl`. Hasta la primera publicación desde `main`, en un móvil real el comprobador dice «No se pudo comprobar del todo» | Tarea 25, paso 4 | V1 (puerta `P5C-SNAPSHOT-KINDS`) |
| 5CP-02 | Cada release del APK adjunta el `list-licences.json` y los paquetes de fuente de las listas copyleft de su instantánea | Tarea 13 | V1 (puerta `P5C-SOURCE-OFFER`) |
| 5CP-03 | Los avisos de seguridad de las dos bibliotecas del lector de QR, vueltos a mirar en la cabeza de la V1 | Tarea 21b | V1 (puerta `P5C-QR-LIBS-OSV`) |
| 5CP-04 | Las listas de la instantánea se publicaron como mucho 6 días antes de compilar la release | Tarea 24 | V1 (puerta `P5C-LISTS-AGE`) |
| 5CP-05 | Lectura legal final de los textos públicos: `docs/`, `README.md`, `NOTICE` y los textos de la app. Incluye las listas de nombres de fabricantes de SDK y de tiendas reconocidas | Tarea 25, paso 3 | V1 |
| 5CP-06 | Textos de la vía formal: qué se entiende por «abogado» en las respuestas, los artículos del RGPD contrastados con el texto oficial y el papel del servicio de asistente que lee el buzón | lectura legal del 2026-12-22 | V1 |
| 5CP-07 | Filas del registro de dominios oficiales cuya prueba se quedó en una redirección o no se pudo leer: una pasada única y acotada, que se para sola ante la primera negativa de cada sitio | registro de marcas | V1 |
| 5CP-08 | Los nombres exigidos por la protección de `main` coinciden con la matriz actual de emuladores (34, 35, 36, 37.0 y 37.2) | Tarea 24 | V1 |
| 5CP-09 | Avisos por permisos poderosos: faltan «app de SMS predeterminada» y «declara un servicio de VPN». Solo combinados con otras señales, como «Precaución» y con su motivo | petición del titular, 2026-12-20 | Plan (ii) |
| 5CP-10 | El resultado de un archivo de un formato que EgtKorin no conoce dice qué se ha comparado de él; con el de los archivos de más de 256 MiB, en un solo diseño. Antes se mide con archivos corrientes: ninguno puede pasar de completo a parcial | R-123; decisión del proyecto, 2026-12-26 | V1 |
| 5CP-11 | La regla de la doble extensión reconoce más nombres, sin avisos nuevos en los nombres corrientes | REN-M1; decisión del proyecto, 2026-12-26 | V1 |
| 5CP-12 | Una prueba común de la frontera entre el motor, la app y la pantalla: se pone roja si el motor añade un estado que la app no conoce | cierre del Plan 5b | V1 |
| 5CP-13 | La matriz del tiempo real termina en verde por sí sola en las cinco versiones cuando no hay ningún fallo | cierre del Plan 5b | V1 |
| 5CP-14 | La prueba de estrés, repetida en la versión candidata a V1, y el pico de memoria del análisis de archivos, medido | cierre del Plan 5b | V1 |
| 5CP-15 | La comprobación de que el código no abre ningún socket que escuche reconoce más formas de escribirlo, con una prueba por cada una. Hoy la app no abre ninguno | auditoría Android del Plan 5b (CRY-026) | V1 |
| 5CP-16 | `release.yml` repite en el APK que publica la comprobación de que no lleva los ganchos de prueba de la app, que hoy hace `android.yml` | auditoría Android del Plan 5b (CRY-027) | V1 |

## 2. Después de la V1 o sin prisa

| Id | Qué | Origen | Casa |
|---|---|---|---|
| 5CP-20 | El paquete de fuente de una lista copyleft no se borra mientras siga publicado un APK que la lleva | Tarea 13 | Plan 6 |
| 5CP-21 | Declaraciones de datos de la tienda para la cámara: lo que ve se usa en memoria, no se guarda ni se envía | Tarea 21b | Plan 6 |
| 5CP-22 | Archivos ZIP de hasta 4 GiB analizados por dentro, sin acaparar la memoria, el procesador ni la batería: de uno en uno, los grandes con el móvil cargando, sin repetir un archivo que no ha cambiado, y medido en un móvil real | decisión del titular, 2026-12-22 | Plan 6 |
| 5CP-23 | `AnalyzerClientTest.qr_read_releases_idle_analyzer` falló una vez de 2 562 con la máquina muy cargada. Espera 300 ms fijos; la causa no está demostrada | puerta local, 2026-12-22 | Plan 6 |
| 5CP-24 | Una prueba de que `lists.yml` pasa `data/hashes-allow.txt` a la compilación de las listas | revisión de la Tarea 2 del Plan 4 | Plan 6 |

## 3. En el móvil del titular (D1)

Los pasos están en `docs/android.md`, «Comprobaciones manuales pendientes», grupo «Comprobador de enlaces, mensajes y
QR». Hasta que se hagan, **la lectura de un QR con la cámara está sin probar**: los emuladores no tienen un código
delante.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| 5CP-30 | En el móvil: reloj atrasado y tareas periódicas; atributos ilegibles del manifiesto de un APK; avisos descartados por Android; el texto «las listas ya estaban al día» | lectura de los límites, 2026-12-26 | D1 |

## 4. Límites aceptados

Dichos tal cual; ninguno convierte algo no comprobado en un resultado bueno.

- Una dirección nueva, sin marca conocida y sin ninguna de las señales del mensaje, da «Sin coincidencias». El límite se
  dice al lado del resultado.
- Las señales del mensaje solo entienden español en la V1.
- Una estafa sin enlace (el «familiar con un número nuevo») queda fuera.
- Un mensaje legítimo que habla de una tarjeta bloqueada y no nombra al banco puede dar «Precaución», también con la
  web del propio banco.
- Con dos códigos en el recuadro, la cámara lee uno; una imagen con dos dice «varios».
- La biblioteca de la cámara no publica versiones desde 2021 y usa la API antigua de cámara, también con targetSdk 37.
  Sus avisos de seguridad se vigilan en `dependencies.yml`. Si un Android futuro quita esa API, sale un error de cámara
  y se puede elegir una imagen.
- El antivirus de apps no se analiza a sí mismo, así que no dice nada del permiso de cámara de EgtKorin.
- Un dominio retirado como falso positivo que después nombra otra fuente sigue fuera de la lista hasta 7 días.
- Todas las retiradas llevan la misma forma de referencia, pero eso no impide toda inferencia (por las fechas o por un
  aviso público anterior). Lo que se garantiza es que ningún texto público dice la causa de una retirada.
- Una web legítima poco conocida que una fuente nombra por error sigue saliendo como peligro hasta que se corrige. Para
  eso están el canal de avisos y «Permitir este dominio».
- La V1 sale sin lista de webs de malware, y la app lo dice.
