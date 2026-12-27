<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Pendientes del Plan 5c

Lo que el Plan 5c (comprobador de enlaces, mensajes y QR, y control de falsos positivos) deja para después. Una fila
por entrada: id estable, qué es, de dónde viene y **su casa**, el plan o el momento que la recoge.
Los informes que se citan son papeles de trabajo y no están en el árbol. Los números de tarea y de paso, aquí y en los
comentarios del código, son los de los planes de ejecución (1, 2, 3, 4, 5a, 5b y 5c), que salieron del árbol al cerrar
el Plan 5c y siguen en el historial de git.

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
| 5CP-10 | El resultado de un archivo de un formato que EgtKorin no conoce dice qué se ha comparado de él; con el de los archivos de más de 256 MiB, en un solo diseño. Antes se mide con archivos corrientes: ninguno puede pasar de completo a parcial | R-123; decisión del proyecto, 2026-12-26 | V1 |
| 5CP-11 | La regla de la doble extensión reconoce más nombres, sin avisos nuevos en los nombres corrientes | REN-M1; decisión del proyecto, 2026-12-26 | V1 |
| 5CP-12 | Una prueba común de la frontera entre el motor, la app y la pantalla: se pone roja si el motor añade un estado que la app no conoce | cierre del Plan 5b | V1 |
| 5CP-13 | La matriz del tiempo real termina en verde por sí sola en las cinco versiones cuando no hay ningún fallo | cierre del Plan 5b | V1 |
| 5CP-14 | La prueba de estrés, repetida en la versión candidata a V1, y el pico de memoria del análisis de archivos, medido | cierre del Plan 5b | V1 |
| 5CP-15 | La comprobación de que el código no abre ningún socket que escuche reconoce más formas de escribirlo, con una prueba por cada una. Hoy la app no abre ninguno | auditoría Android del Plan 5b (CRY-026) | V1 |
| 5CP-16 | `release.yml` repite en el APK que publica la comprobación de que no lleva los ganchos de prueba de la app, que hoy hace `android.yml` | auditoría Android del Plan 5b (CRY-027) | V1 |
| 5CP-17 | El fuzz largo (`core.yml` a mano, 600 s por objetivo), repetido en la cabeza de la V1 si `core/` cambia. El último, el 2026-12-26, terminó en verde en todos sus objetivos | Tarea 25, paso 1 | V1 |
| 5CP-18 | La publicación de listas sin la clave de firma termina en error en este repositorio y en `main`, y en aviso en una copia; la frase final dice cuántas clases se retuvieron. Con su prueba | lectura de cierre del Plan 5c | V1 |
| 5CP-19 | Una lista de peligro que sale incompleta lo dice en el manifiesto firmado, y la app la da por parcial: ni el escudo ni el comprobador dicen que todo está bien. Un problema en una lista no impide publicar las demás. Excepción: la lista de sufijos públicos y la de popularidad son controles, no fuentes de una lista; sin ellas no se publica nada. El texto lo lee el abogado. Tiene que entrar antes de la primera versión de la app: una versión sin ese campo rechazaría el manifiesto | lectura de cierre del Plan 5c | V1, antes del PR |
| 5CP-28 | Una operación de la cuarentena que no puede terminar sola tiene salida: espera a una tarjeta que ya no vuelve, a un archivo que no se puede leer (también si falta el permiso) o a una ruta que ahora ocupa otra cosa. La persona puede quedarse con la copia o borrarla, y se le dice que el original puede seguir donde estaba. Mientras tanto, la pantalla ya dice que hay una operación sin terminar | repaso de cierre del Plan 5c | V1 |
| 5CP-29 | Los avisos de un archivo cuentan cómo acabó su movimiento: «Mover a cuarentena» desde un aviso contesta también cuando no se movió o no se pudo confirmar (hoy el aviso se queda como estaba), y al terminar una operación pendiente se retira el «no se pudo mover» anterior | repaso de cierre del Plan 5c | V1 |
| 5CP-48 | Si el almacenamiento interno falla al guardar la copia de un movimiento, el movimiento se para antes de borrar el original, como ya pasa al borrar. Y una fila cuya copia ya se ha borrado no ofrece restaurarla | repaso de cierre del Plan 5c | V1 |

### Puerta de la V1 del control de falsos positivos

El texto completo de cada elemento está en `docs/release-gate.toml`. Las que dicen «tras el merge» no pueden hacerse
antes: los flujos de incidencias y de listas corren desde `main`. Se cierran antes de la primera etiqueta `v*`.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| 5CP-40 | El ensayo de las listas, en la cabeza de la V1 y con la lista de popularidad puesta, da 0 problemas en la puerta de salida | Tarea FP-6, paso 5 (1) | V1 (puerta `FP6-CONTROL`) |
| 5CP-41 | `lists.yml` sigue desactivado hasta que `main` lleva el control; lo activa el titular, y su primera ejecución da 0 en la puerta de salida y en los canarios | Tarea FP-6, paso 5 (2) | V1 (puerta `FP6-LISTS-YML`), tras el merge |
| 5CP-42 | Primer ejercicio del canal de avisos: el flujo contesta y cierra solo un aviso de prueba, y puede comentar en él ya cerrado y bloqueado | Tarea FP-6, paso 5 (3) | V1 (puerta `FP6-FIRST-REPORT`), tras el merge |
| 5CP-43 | Mensaje de prueba a la vía formal: el titular lo ve y la respuesta automática es la escrita | Tarea FP-6, paso 5 (4) | V1 (puerta `FP6-FORMAL-ROUTE`), tras el merge |
| 5CP-44 | La revisión mensual de los avisos arranca sin que el titular tenga que hacer nada | Tarea FP-6, paso 5 (5), y revisión de la Tarea FP-5d | V1 (puerta `FP6-MONTHLY-REVIEW`) |
| 5CP-45 | Las dos pruebas de que la salida de la CI no nombra ningún dominio, en verde en la cabeza de la V1 | Tarea FP-6, paso 5 (6) | V1 (puerta `FP6-CI-OUTPUT-TESTS`) |
| 5CP-46 | Ninguna publicación dice «y la app lo indica» desde una cabeza en la que no esté en verde la prueba de que la app lo indica | Tarea FP-6, paso 5 (7) | V1 (puerta `FP6-WITHDRAWAL-NOTE`) |
| 5CP-47 | Pregunta abierta: las comprobaciones de merma y de suelo contra la última publicación no corren en ningún ensayo; la primera publicación real tras la V1 es su primera ejecución | Tarea FP-6, paso 5 | V1 (puerta `FP6-SHRINK-FLOOR`) |

## 2. Después de la V1 o sin prisa

| Id | Qué | Origen | Casa |
|---|---|---|---|
| 5CP-20 | El paquete de fuente de una lista copyleft no se borra mientras siga publicado un APK que la lleva | Tarea 13 | Plan 6 |
| 5CP-21 | Declaraciones de datos de la tienda para la cámara: lo que ve se usa en memoria, no se guarda ni se envía | Tarea 21b | Plan 6 |
| 5CP-22 | Archivos ZIP de hasta 4 GiB analizados por dentro, sin acaparar la memoria, el procesador ni la batería: de uno en uno, los grandes con el móvil cargando, sin repetir un archivo que no ha cambiado, y medido en un móvil real | decisión del titular, 2026-12-22 | Plan 6 |
| 5CP-23 | `AnalyzerClientTest.qr_read_releases_idle_analyzer` falló una vez de 2 562 con la máquina muy cargada. Espera 300 ms fijos; la causa no está demostrada | puerta local, 2026-12-22 | Plan 6 |
| 5CP-24 | Una prueba de que `lists.yml` pasa `data/hashes-allow.txt` a la compilación de las listas | revisión de la Tarea 2 del Plan 4 | Plan 6 |
| 5CP-25 | El texto con el que se presente la app fuera del repositorio dice, como el README, que la V1 no tiene lista de dominios de malware | Tarea FP-6 | Plan 6 |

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
- La lectura con la cámara depende de una biblioteca externa, fijada en una versión. Sus avisos de seguridad se vigilan
  en `dependencies.yml`. Si deja de funcionar en un Android futuro, sale un error de cámara y se puede elegir una
  imagen.
- El antivirus de apps no se analiza a sí mismo, así que no dice nada del permiso de cámara de EgtKorin.
- Un dominio retirado como falso positivo que después nombra otra fuente sigue fuera de la lista hasta 7 días.
- Todas las retiradas llevan la misma forma de referencia, pero eso no impide toda inferencia (por las fechas o por un
  aviso público anterior). Lo que se garantiza es que ningún texto público dice la causa de una retirada.
- Una web legítima poco conocida que una fuente nombra por error sigue saliendo como peligro hasta que se corrige. Para
  eso están el canal de avisos y «Permitir este dominio».
- La V1 sale sin lista de webs de malware, y la app lo dice.
