# Informe de cierre del Plan 5b

**Para:** el titular. **Estado:** informe final del 2026-12-19, con el resultado de la última ejecución de la CI
(**50535931966**, sobre el commit `6cc2cd6`, el código de cierre) y los dictámenes del director (decisiones 7, §59 a
§61). La tabla con todas las pruebas está en `tabla-cierre.md`, en esta misma carpeta.

**Cuándo queda cerrado el 5b** (decisiones 7 §61.4): cuando se haga **un único envío** con los cambios de
documentación y el arreglo del guion de prueba (apartado 4.2), las comprobaciones `core` y `lists` salgan en verde
sobre ese envío sin que cambie nada de la app, del motor ni de las listas, y no quede ningún fallo Importante abierto.
Entonces el director responde con una línea. Este informe ya no tiene huecos.

---

## 1. En pocas palabras

- El Plan 5b añade a EgtKorin el **antimalware de archivos**: mira los archivos que llegan al móvil, los compara con
  listas de malware conocido, analiza por dentro los que pueden esconder algo, y aparta a la **cuarentena** lo que
  coincide, con un aviso.
- Se probó en el emulador en **las cinco versiones de Android** que soportamos (14, 15, 16, 17.0 y 17.2) y con
  cientos de pruebas en el ordenador. En las dos últimas ejecuciones completas (commits `c9fcf0d` y `6cc2cd6`, el de
  cierre) **no hubo ni un fallo del producto**: los rojos fueron del banco de pruebas o del propio Android del
  emulador, y el director los revisó uno a uno.
- **Dicho claro:** en la CI, todas las pruebas de emulador de la ejecución de cierre terminaron en «failure» (rojo),
  sin ningún fallo del producto. Esos rojos se juzgaron a mano, fila a fila. Antes de la V1, la prueba de las cinco
  versiones tiene que terminar en verde por sí sola (riesgo R-126, apartado 13).
- **La regla número 1 se cumple** en todo lo medido: de 187 190 resultados guardados en las pruebas de la ejecución
  de cierre, **ninguno** dijo «completo» sobre un archivo que se leyó vacío (lo mismo en la ejecución anterior).
- Quedan **24 límites** que usted aceptó el 2026-12-19, escritos en `docs/android.md`, y unas puertas que hay que
  pasar antes de publicar la V1 (apartado 8).

## 2. Qué entrega el Plan 5b

1. **Vigilancia en tiempo real** de la carpeta Descargas y de las de mensajería: cuando una app escribe, mueve o cambia
   un archivo, EgtKorin lo lee en segundos. La tarjeta dice «Tiempo real» solo mientras eso está comprobado; si la
   vigilancia se corta, lo dice.
2. **Revisión cada 15 minutos y pasada completa semanal** de todo el almacenamiento, para lo que la vigilancia no ve.
3. **Comparación con listas de malware conocido** (por la huella SHA-256 del archivo y de lo que lleva dentro).
4. **Análisis por dentro** de APK, ZIP, PDF y documentos de Office, hecho por el motor en Rust dentro de un **proceso
   aislado**: sin permisos, sin red y sin acceso a sus datos. Si un archivo malicioso lo hace caer o lo cuelga, solo
   cae ese proceso; el filtro, la vigilancia y la cuarentena siguen.
5. **Cuarentena con aviso**: lo que coincide con la lista se aparta y avisa con sonido; se puede borrar (solo después
   de tocar y confirmar) o restaurar. Restaurar con «Guardar como» **ya no puede borrar ni sobrescribir un documento
   suyo que ya existía** (arreglo B-7 de este mismo día).
6. **Archivos elegidos o compartidos** con EgtKorin: se analizan al momento y nunca se dicen «limpios» si no se
   pudieron leer enteros.
7. **Resultados honestos**: «Sin coincidencias» solo cuando el archivo se leyó entero, con el analizador y la lista
   actuales. Lo que no se pudo leer o quedó a medias se dice («No se pudo analizar», «Análisis parcial», «Leído
   vacío»), y la protección baja a «parcial» cuando corresponde.
8. **Solo Android 14 en adelante** (su orden del 2026-12-11).

## 3. La regla número 1 y su tabla

Su regla, para todos los planes: **«Ningún resultado desconocido, antiguo, incompleto o no verificable puede
convertirse en un resultado de seguridad positivo.»**

Un revisor independiente buscó **cada sitio** de la app que puede dar una buena noticia y comprobó qué lo protege
(`r14-invariantes.md`). Encontró dos huecos; los dos se arreglaron y se revisaron.

| Buena noticia que da la app | Qué impide que salga sin motivo | Prueba principal | En el emulador |
|---|---|---|---|
| Un archivo «completo, sin coincidencias» | Solo si se leyó entero, con el analizador y la lista actuales; una lectura de 0 bytes nunca es «completo» | `FileVerdictsTest.a_read_of_zero_bytes_is_never_complete`, `EmptyReadFloorTest` | 0 de 187 190 filas «completo» con tamaño 0, en las cinco versiones (`c9fcf0d` y `6cc2cd6`); cada fila «completo» coincide en tamaño y huella con el archivo real |
| «Sin coincidencias» de un archivo elegido o compartido | Tamaño sin confirmar ⇒ parcial | `PickedScansTest` | — (solo en el ordenador) |
| «Sin cambios, no hace falta volver a leerlo» | Mismo dispositivo, inodo, tamaño, fecha y ctime (su fallo original) | `FileScanQueueTest.same_size_and_restored_mtime_with_a_new_ctime_is_read_again` | `FileIdentitiesDeviceTest` 2 de 2 en las cinco |
| El recuento «Sin coincidencias» de la pestaña | Lo comparado con una lista anterior va aparte (hueco GAP-2, arreglado) | `FilesViewModelsTest.a_no_match_compared_with_an_older_hash_list_is_counted_apart_never_no_match` | — |
| La palabra «Sin coincidencias» de la tarjeta | Solo con el pase completo a la versión actual | `FilesCardFullScanTest` | — |
| «Tiempo real» | Solo con la vigilancia comprobada, sin cortes ni pérdidas | `FilesModuleStateTest`, `WatchCoordinatorTest` | matriz de tiempo real: 14 filas verdes en las cinco |
| «Protección activa» (el escudo) | Lista de hashes, analizador y todos los archivos analizados | `FilesModuleStateTest.protects_needs_the_hash_list_the_analyzer_and_every_file_analysed` | la revisión de 15 min corrió 3 veces en 46 min de reposo en 34 y 37.2 sin que la tarjeta dijera «atrasada» |
| Silencio (sin aviso, o aviso retirado) | Una relectura fallida nunca borra un «Riesgo» (hueco GAP-1, arreglado) | `FileScanQueueTest.gap1_*` | caída del analizador probada en las cinco |
| Pase contado como hecho | Solo si corrió entero | `FileScanWorkerTest`, `FullScanRunnerTest` | — |
| Archivo restaurado exento | Solo ese archivo, esa huella; se vuelve a leer una vez | `FileScanQueueTest.restored_*` | restauración probada en las cinco |
| Nivel de riesgo de un APK | Solo en «completo, sin coincidencias» | `FilesViewModelsTest`, `FilesScreensTest` | — |
| Recomparación con una lista nueva sin releer | Solo con la lista de entradas completa | `FileScanQueueTest.route_s_*` | — |

Recuento del revisor (a `093ad8b`): 96 combinaciones; 36 probadas también en el emulador, 45 solo en el ordenador, 12
son límites que usted aceptó, 3 eran los dos huecos (ya arreglados).

## 4. Funciona y resiste fallos (las dos cosas, como usted ordenó)

### 4.1 Funciona

| Qué | Prueba | Resultado |
|---|---|---|
| Un archivo con malware en Descargas va a la cuarentena y avisa con sonido | `FileScanEndToEndTest.eicar_in_downloads_is_moved_and_alerts_with_sound` | verde en las cinco (`c9fcf0d` y `6cc2cd6`) |
| Un archivo que otra app mantiene abierto también acaba en la cuarentena con aviso | casos t3, dropper_late, dropper_append, held_empty (archivo de prueba EICAR) | **EICAR retenido 20 de 20** (los cuatro casos en las cinco versiones), en `c9fcf0d` y otra vez en `6cc2cd6` |
| La vigilancia ve las escrituras directas, por renombrado, por MediaStore y por el gestor de descargas | matriz de tiempo real, filas 1 a 12 | verde en las cinco (`c9fcf0d`); en `6cc2cd6` pasa la configuración que se publica |
| Restaurar con el nombre ocupado; «Guardar como» | `restore_with_taken_name_uses_restaurado_suffix`, `picked_move_and_save_as_restore` | verde en las cinco (`c9fcf0d`); con el arreglo B-7 (`6cc2cd6`), **verde en las cinco** |
| «Guardar como» mientras otra app escribe el archivo | prueba `save-as` del banco de pruebas | 120 lecturas de EgtKorin dentro de la ventana peligrosa en cada versión, **sin ningún daño**: los 360 archivos de cada versión acaban con sus bytes correctos (en 37.2 «no juzgado», porque el control de esa versión no se pudo demostrar) |
| El «carné» de cada archivo (dispositivo, inodo, tamaño, fechas) se lee bien en un móvil | `FileIdentitiesDeviceTest` | **2 de 2 en las cinco** (`6cc2cd6`) |
| Archivos corrientes (prueba F7, motor real) | `FileCorpusHostTest` (tabla en el apartado 9, frase 14) | verde |
| Listas: el flujo se construye con las fuentes reales | flujo de listas, prueba en seco | verde en `c9fcf0d` y en `6cc2cd6` |

### 4.2 Resiste fallos

| Fallo provocado | Qué hace EgtKorin | Resultado |
|---|---|---|
| Archivos hostiles al motor (fuzz largo, R1) | No cae: **21 de 21** objetivos, 601 s cada uno, 0 caídas (ejecución 50514325950) | verde; el motor no cambió hasta `6cc2cd6` |
| El analizador muere o se cuelga | El archivo queda «No se pudo analizar» con su huella; la vigilancia sigue | verde en las cinco |
| Android mata EgtKorin a mitad de un movimiento o entre escribir y avisar | Al volver, termina el movimiento y avisa | verde en las cinco |
| Android mata EgtKorin (fila 9) | El servicio vuelve y el archivo escrito mientras tanto se analiza (visto a los 5–7 s) | verde en las cinco |
| Reinicio del móvil | La vigilancia arranca sola | verde en las cinco |
| Sin espacio, solo lectura, error de disco al mover | Reintenta, con límite | verde (ordenador) |
| Le quitan el permiso de archivos | La pantalla y el escudo lo dicen | verde en las cinco |
| Reloj del móvil un año adelante o atrás | Las tareas periódicas se vuelven a programar | verde (ordenador) |
| Una app deja un archivo «atascado» vacío para todo el sistema | Nunca dice «completo» sobre uno | `6cc2cd6`: 102, 140 y 148 atascados en 34, 35 y 36, **ninguno «completo»**, tampoco después de reiniciar; en 37.0 y 37.2 «no juzgado» (ese Android los «cura» solo o el control no consiguió atascar ninguno, causas ya conocidas) |
| Nombres de archivo raros (no UTF-8) en Android 14 y 15 | El nombre se marca como dudoso; nunca «Tiempo real» con él sin leer | **Cerrado para el 5b releyendo la ejecución** (abajo); en 36, 37.0 y 37.2 no hay nada que juzgar (ese Android no deja escribir el nombre) |

**El caso de los nombres raros (R-108), dicho tal cual.** En la CI salió **rojo en 34 y 35 solo por un defecto del
guion de prueba**: el guion buscaba el «gemelo» (un segundo archivo con un nombre casi igual que la prueba crea a
propósito) **en la carpeta equivocada**, porque la prueba lo cambió de carpeta en una ronda anterior y el guion no se
actualizó. El director releyó sin conexión las trazas de esa misma ejecución, con la carpeta correcta, y en las dos
versiones:
- la línea que dice que el archivo **llegó y se miró** aparece **antes** de la primera línea «sin leer»;
- **«Tiempo real» nunca se mostró** mientras ese nombre existía sin leer;
- la **pasada completa no se dio por terminada** con él (quedan **7 entradas sin leer**, contadas);
- era **el mismo proceso** al principio y al final, en las dos ejecuciones del caso: **no hubo ninguna caída**;
- **no hubo ninguna línea de error JNI y el proceso no murió.** Esto no demuestra que no haya ningún mal uso de JNI:
  la comprobación estricta de JNI (CheckJNI) está apagada en la versión que se publica.

El arreglo va en el guion (no en la app), con una prueba nueva que se pone roja si la prueba y el guion vuelven a usar
carpetas distintas. **Condición que queda:** en la primera ejecución de la matriz del Plan 5c, este caso tiene que
salir **verde en la CI en 34 o en 35**; si sale rojo, R-108 se vuelve a abrir y va al director.

## 5. Lo que no tiene prueba todavía, y lo que se decidió (decisiones 7 §59)

1. **Prueba de esfuerzo («estrés»).** La prueba de estrés de la CI repite 50 veces el análisis de **apps** en segundo
   plano (`AppScanWorkerEndToEndTest`). Ese código no ha cambiado desde la última vez que se hizo (2026-12-12, sobre
   `718b14b`), así que el cierre no la repite. La carga de la cola de **archivos** la demuestra la prueba de los
   emuladores: 37 438 archivos por versión, en cinco versiones, con la comprobación de fallos activada. Lo que no hay,
   dicho tal cual: ni una tasa de fallos medida sobre el código final ni una cifra de memoria del análisis de
   archivos. Antes de la V1 se hará una prueba de estrés sobre el candidato a V1 y se medirá el pico de memoria de la
   app y del proceso de análisis.

   **Memoria medida gratis en la ejecución de cierre** (análisis de **apps**, pico de memoria, en kB):
   - **Android 14 (34):** app **120 205**, analizador **28 720**. El 12 de diciembre, en la misma versión: 169 901 y
     29 606. Está por debajo.
   - **Android 15 (35):** app **169 991**, analizador **35 868**. **No hay cifra del 12 de diciembre en esta misma
     versión** para comparar (aquel día no se midió en 35). Frente al pico más alto de aquel día en cualquier versión
     (187 926 y 35 881) está por debajo o igual, pero esa comparación es más débil que la pedida.
   - Todas las formas del trabajo en primer plano salieron **correctas** (`class=ok`). Nada que señalar.
2. **Una prueba común que recorra de punta a punta la «costura» motor → app → pantalla** para cada código de error.
   Hoy un código que la app no conoce acaba en fallo (lado seguro), pero ninguna prueba se pone roja si el motor añade
   uno nuevo. Va al Plan 6, antes de la V1; mientras tanto, toda tarea que añada un código nuevo lleva su prueba del
   lado de la app.
3. **Los dictámenes del abogado de estos días** (la adenda de los textos nuevos, el lote legal final, el texto de B-7
   y la nota del README) se copian sin cambios a `docs/legal/dictamenes/` en el cambio de documentación del cierre.

Además, 15 filas de la lista de pendientes siguen marcadas «se corrige en el 5b» aunque los arreglos están hechos (al
menos 8 comprobados): hay que pasarlas a «Cerrado» con su prueba.

## 6. Los 24 límites que usted aceptó, por clase

Están escritos uno a uno en **[`docs/android.md`, «Límites declarados del Plan 5b»](../../../docs/android.md#límites-declarados-del-plan-5b-aceptados-por-el-titular-el-2026-12-19)**,
con su respuesta y la fecha (2026-12-19). Ninguno da un «Sin coincidencias» nuevo sobre algo sin leer.

| Clase | Qué significa | Límites | Su respuesta |
|---|---|---|---|
| **A — malas noticias que pueden ser falsas** | EgtKorin dice «parcial» o «No se pudo analizar» de más | 4, 5, 6, 11, 12, 13, 16, 19, 23, 24 | «Aceptar» (6, 19, 23, 24 solo para el cierre; 12 también para la V1, apartado 10) |
| **B — una palabra buena que sigue a la vista un tiempo acotado** | «Tiempo real», la notificación o un «Sin coincidencias» anterior, sobre algo no vuelto a mirar | 1, 7, 14, 15 | «Aceptar», sabiendo que son excepciones a su regla (7 solo para el cierre) |
| **C — EgtKorin podría dejar vacío el archivo de otra app** | Por mirarlo en mal momento (R-106) | 2, 3, 8, 9, 10 y la línea M-2 | «Aceptar con D1»: valen si en su móvil no aparece ningún archivo atascado |
| **Coste** | Batería y CPU | 21, 22 | «Aceptar para el cierre»; se arreglan o se miden **antes de D1** |
| **Límites de las pruebas o del alcance** | | 17, 18, 20 | 17 y 20 «Aceptar»; 18 solo para el cierre |

**Solo para el cierre** (se arreglan o se miden como seguros antes de la V1): 6, 7, 18, 19, 21, 22, 23, 24 y la línea
M-2. El límite 15 ya tiene la prueba que pedía (la cola del sistema es de 16 384 avisos en las cinco versiones).

**El límite 20 se escribe con la palabra actual del escudo, «Protección activa»** (la lista que usted leyó decía
«Estás protegido», el texto anterior). Lo que usted aceptó no cambia (decisiones 7 §55.5).

## 7. Qué pasa a los planes siguientes

- **Plan 5c** (lo siguiente): fuentes de listas ampliadas y el vigilante automático de licencias (5C-01).
- **Plan (ii)**, «protección contra apps espía»: el resto del diseño (II-01) y cerrar la puerta de Echap (II-02). Por
  defecto va después del 5c y antes del Plan 6; los datos de Echap no se publican hasta entonces.
- **Plan 6** (release y endurecimiento), entre otros: primera tarea, el coste de los límites 21 y 22 (antes de D1);
  leer por MediaStore los archivos «leídos vacíos» (R-101 paso 2); leer por sus bytes los nombres raros de Android 14
  y 15 (límites 6 y 7, condición de publicación); el tiempo real fuera de Descargas y mensajería (límite 18); las
  respuestas grandes del analizador (límites 19 y 24); qué avisos de «Riesgo» por contenido corriente suenan
  (límite 23); las apps tras una actualización (R-100) y el nombre que no se puede sellar (R-104), ambos puertas de
  release; la deuda del banco de pruebas (apartado 9, frase extra); los Menores aparcados.
- **V1** (la PR a `main` es lo último): las puertas B-1 a B-8 y **D1**, las comprobaciones en su móvil por USB.
- **V2**: DNS cifrado (R-900), con el cortafuegos.

## 8. Puertas de la V1 (dictamen del lote legal final)

| Puerta | Qué pide | Estado |
|---|---|---|
| B-1 | Política de privacidad publicada y la frase del README corregida | **La frase del README, hecha** (`ba6816c`, comprobada contra el código); la política de privacidad, pendiente (V1). `main` no tiene esa frase |
| B-2 | Aviso del DNS sin cifrar al encender el filtro por primera vez | Pendiente (V1) |
| B-3 | Aviso legal publicado | Pendiente (V1) |
| B-4 | Los 24 límites escritos para el usuario, en español e inglés, y la clase B también en pantalla | Pendiente (V1). Hoy están en `docs/android.md`, en español y con redacción técnica |
| B-5 | Límites solo para el cierre arreglados o medidos | Pendiente (Plan 6). El 15 ya tiene su prueba |
| B-6 | Clase C: D1 sin ningún archivo atascado y «Guardar como» probado en verde | «Guardar como» en verde en el emulador (34, 35, 36 y 37.0, en `c9fcf0d` y en `6cc2cd6`; 37.2 «no juzgado»); D1 pendiente |
| B-7 | «Guardar como» no puede destruir un documento que ya existía | **Hecho y probado** (rama `b7-saveas`, revisado sin Importantes, en `6cc2cd6`): las pruebas de la cuarentena en el emulador **en verde en las cinco versiones**, y las pruebas del ordenador (también las nuevas de B-7) en verde en el trabajo `build` |
| B-8 | El lote de textos del abogado aplicado (M10 y M1 primero) | Pendiente (V1); cada texto tiene su fila |

## 9. Las frases que se le deben (tabla de órdenes, elementos 9 a 21)

9. **(decisiones 1, B2)** Ninguna versión con el esquema 2 de la base de datos se llegó a publicar. Por eso se aceptó
   que, si en ese esquema una app con aviso se encontró sin permiso de notificaciones, su aviso quede como enviado y
   no salga al dar el permiso: no le puede pasar a nadie. Desde el esquema 3 su decisión 7 se cumple entera.
10. **(decisiones 5, §2, Menor 8)** Para las apps, si el analizador falla tres veces seguidas en una pasada, el resto
    de esa pasada solo hace el primer paso y deja el segundo pendiente para la siguiente; una versión nueva del
    analizador los vuelve a intentar. Es una decisión del director sobre un punto que la especificación no cubría;
    usted puede cambiarla.
11. **(decisiones 6, §4)** La comprobación de fallos del emulador es más estricta: cualquier caída o error que no
    esté declarado de antemano pone la prueba en rojo, y también si falta uno declarado.
12. **(decisiones 6, §17)** Se arregló un fallo de producto: una lectura incompleta ya no se guarda nunca como
    resultado limpio. Para ello la base de datos pasó a la versión 4 sin dictamen previo; se aceptó después porque no
    había ninguna versión publicada y la migración tiene su prueba.
13. **(decisiones 6, §19.4.6)** Las otras frases de aquella lista: EgtKorin funciona solo en **Android 14 o
    posterior**, y se quitó el código de las versiones 8 a 13; los nombres de las comprobaciones obligatorias de
    `main` (34, 35, 36, 37.0 y 37.2) se fijan en el Plan 6 (P6-04; hoy las de 35 y 36 no son obligatorias); el plan
    (ii) va después del 5c y antes del Plan 6, y los datos de Echap no se publican hasta cerrarlo; el correo a Echap
    no se envía (usted dijo que no).
14. **(decisiones 7, §3)** Este informe, con las tablas F3, F7 y R15:
    - **F3** (cada caso de la especificación → su prueba → resultado): `eicar_in_downloads_is_moved_and_alerts_with_sound`,
      `restore_with_taken_name_uses_restaurado_suffix`, `delete_from_alert_opens_quarantine_and_deletes_only_after_tap_and_confirm`,
      `docx_with_macro_alerts_risk_and_is_not_moved`, `picked_match_not_moved_nor_counted`,
      `module_off_install_and_5a_database_change_nothing`, `no_realtime_shows_periodic_and_no_second_notification`,
      `weekly_pass_runs_interrupted_and_resumes`, `without_access_screen_and_shield_say_so`: **verdes en las cinco
      versiones** en `c9fcf0d`, y **otra vez verdes en las cinco** sobre `6cc2cd6`.
    - **F7** (archivos corrientes por el motor real):

      | Archivo | Resultado | ¿Baja la protección a «parcial»? |
      |---|---|---|
      | APK con bibliotecas nativas | completo, sin coincidencias | no |
      | APK con un `.gz` dentro | parcial («solo se compara por su huella») | no |
      | PDF con secciones comprimidas | completo | no |
      | `.docx`, `.jpg`, `.mp4` | completo | no |
      | archivo de más de 256 MiB | parcial (límite 24) | sí |
      | `.tar.gz`, RAR | parcial («solo por su huella», límite 16) | no |
      | ZIP de 3 000, 5 000 y 9 000 entradas | parcial (límite 19) | sí |

    - **R15** (matriz de tiempo real): las 14 filas (1 a 12, 3b y 11b) **verdes en las cinco versiones** en `c9fcf0d`.
      En `6cc2cd6`, la configuración que se publica (los dos avisos del sistema a la vez) pasa también; las columnas
      de diagnóstico con un solo aviso salen igual que en `c9fcf0d` (ya conocidas, no son un fallo).
15. **(decisiones 7, §5.2, b2)** Decisión del director que sigue en vigor: un archivo de un formato que el motor nunca
    abre por dentro (`.gz`, `.rar`, `.doc` antiguo) sale «Análisis parcial», nunca «Sin coincidencias», pero **no
    baja el escudo**: si lo bajara, casi todos los móviles estarían siempre en «parcial» y un corte de verdad no se
    vería. Usted lo aceptó como límite 16 y puede revertirlo.
16. **(decisiones 7, §13.2.3)** Ninguna prueba sigue un archivo real desde que llega hasta la cuarentena de una sola
    vez: está probado por separado que llega a la cola y se analiza entero, y que una coincidencia va a la cuarentena
    con su aviso (límite 17, aceptado).
17. **(decisiones 7, §17.3)** Ninguna versión que cambie el analizador, o las reglas de puntuación de una ya publicada,
    sale con R-99 o R-100 abiertos. En la práctica los dos se cierran antes de la PR de la V1 (R-99 ya está hecho en
    el 5b; R-100 es del Plan 6).
18. **(decisiones 7, §20.3)** El motor no cambió entre el commit probado con el fuzz largo y el de cierre:
    `git diff --stat c9fcf0d 6cc2cd6 -- core` sale **vacío**.
19. **(decisiones 7, §43.6, m-4)** Subir la versión del analizador también hace releer las apps instaladas (R-100,
    Plan 6). Es solo un coste.
20. **(decisiones 7, §48.5)** **No probado en dispositivo** (solo en el ordenador): K-1 (reloj atrasado un año y las
    tareas periódicas), F1 (atributos ilegibles del manifiesto de un APK), A-I6 (Android descarta avisos sin decirlo)
    y GCI-I4 (el texto «las listas ya estaban al día»). Ninguno bloquea.
21. **(decisiones 7, §55.5)** El límite 20 se escribe con «Protección activa» (apartado 6).

**Frase extra (decisiones 7, §44.5 y §60.2):** queda una deuda pequeña del banco de pruebas, o-1, o-2 y o-3: la
espera de las pruebas de archivos atascados no espera a las carpetas aún diferidas; una línea del registro no está
fijada por una prueba; y la comprobación de que el registro no perdió su principio no cubre la primera de las dos
ejecuciones del caso de nombres no UTF-8. Ninguna de las tres puede poner una fila en verde por error.

**«Guardar como» (decisiones 7, §60):**
- Queda una ventana mínima entre comprobar que el documento elegido está vacío y abrirlo. Es rara, pero puede dañar
  datos, así que tiene su fila (B7-M3): antes de la V1 se prueba en un móvil abrir sin truncar y comprobar el tamaño
  ya abierto; si ningún proveedor lo permite, se le preguntará a usted como límite. No bloquea el cierre: el documento
  es el destino vacío que usted acaba de elegir, y no se ha encontrado ninguna forma de perder un archivo que ya tenía.
- Tras una restauración rechazada puede quedar en la carpeta el documento vacío que creó el selector; se decide qué
  hacer con él en la misma comprobación en el móvil (fila B7-M2).
- Falta una prueba para un proveedor que se cuelga al abrir (fila B7-N1, Plan 6).
- Las anotaciones de restauración de antes del arreglo no llevan la marca nueva; no afecta a nadie, porque ninguna
  versión publicada tiene el registro antiguo y las comprobaciones en el móvil empiezan con una instalación limpia.

**Su orden de hoy:** los Menores muy raros no se apuntan, salvo que se puedan explotar, puedan borrar o dañar sus
datos, dejen cambiar o infectar un archivo sin que se note, o hagan parecer limpio algo peligroso. Se aplica desde hoy
(decisiones 7 §58.1). Tampoco hay una sección «Uso junto a Clavero» en la documentación pública, como usted pidió. El nombre de Clavero
aparece, sin cambios, en `docs/claves.md` (donde se guarda la contraseña de la clave de prueba), en un comentario de
`data/never-block.txt`, en dos comentarios de pruebas de «Guardar como» (`LookOracleTest.kt:163`,
`scripts/test_save_as.py:4`) y en planes, diseños y traspasos anteriores. No se quita nada.

## 10. Una pregunta para usted

**¿El límite 12 (un archivo que se vacía después de escribirlo queda «parcial»), que aceptó para el cierre del 5b,
cuenta también como aceptado para la V1?** (Recomendado: sí.)

Respuesta del titular, 2026-12-19: sí, también para la V1 (decisiones 7 §63; registro R-101).

## 11. Lo probado al cierre (ejecución 50535931966, `6cc2cd6`)

- **Ningún fallo del producto en ninguna de las cinco versiones.** Las pruebas básicas del emulador (smoke) pasaron
  en las cinco; las pruebas de la cuarentena, también las de B-7, en las cinco; el trabajo `build`, con todas las
  pruebas del ordenador (también las de B-7), en verde.
- **187 190 filas** de resultados contadas, **0 filas «completo» de tamaño 0**; la comprobación `complete-empty`
  pasa en las cinco.
- **EICAR retenido 20 de 20.**
- **«Guardar como»:** 120 lecturas dentro de la ventana peligrosa en cada versión, **sin ningún daño**.
- **`FileIdentitiesDeviceTest` 2 de 2 en las cinco versiones.**
- **R1** (fuzz largo del motor): **21 de 21 en verde**, y el motor no cambió desde entonces.
- **R-108** (nombres raros): cerrado para el 5b releyendo la ejecución (apartado 4.2).
- **Las tres «caídas del proceso»** que aparecen en cada versión son las que las propias pruebas provocan a propósito
  (matar la app en un momento elegido); las tres terminaron como se esperaba. No son fallos.
- **Rojos de 36, 37.0 y 37.2:** ninguno del producto. Son causas ya conocidas: una prueba que se sabe de antemano que
  sale roja, columnas de diagnóstico, y en 37.0 y 37.2 casos que ese Android cura solo o donde el control no consiguió
  provocar el problema (37.2). Por la regla del director quedan «no juzgados». Lo que sí se puede juzgar se juzgó en
  34, 35 y 36.
- **Todas las pruebas de emulador terminaron en «failure» en la CI sin ningún fallo del producto**; los rojos se
  juzgaron a mano, fila a fila. Antes de la V1 la matriz tiene que terminar en verde por sí sola en las cinco
  versiones (R-126).
- **Los tres puntos del apartado 5** ya están dictaminados (decisiones 7 §59): el estrés no se repite para el cierre
  y queda como puerta de la V1; la prueba común de la «costura» va al Plan 6, antes de la V1; los dictámenes del
  abogado se copian sin cambios al repositorio.

## 12. Lo que no está probado al cierre

- La **tasa de fallos de la prueba de estrés** sobre el código de cierre (no se repitió; apartado 5.1).
- La **memoria del análisis de archivos** (solo se midió la del análisis de apps).
- **K-1, F1, A-I6 y GCI-I4** en un dispositivo (solo en el ordenador; apartado 9, frase 20).
- **Un móvil real** (D1): todo se probó en el emulador.

## 13. Puertas que siguen abiertas después del cierre

- **D1**, las comprobaciones en su móvil por USB, antes de instalar el APK en un móvil real y antes de la PR de la V1.
  La clase C de límites vale solo si D1 no encuentra ningún archivo atascado.
- **R-119 y R-120** (coste en batería y CPU, límites 21 y 22): arreglados o medidos antes de D1.
- **Los límites solo para el cierre** (6, 7, 18, 19, 23, 24 y la línea M-2).
- **La prueba de estrés** sobre el candidato a V1.
- **R-04**: la prueba común de la «costura» motor → app → pantalla.
- **R-126**: la matriz de las cinco versiones termina en verde por sí sola.
- **B7-M2 y B7-M3**: las comprobaciones de «Guardar como» en un móvil (apartado 9).
- **El caso de nombres raros** (R-108) en verde en la CI en 34 o 35 en la primera ejecución del Plan 5c.
- **Las puertas del abogado B-2 a B-6 y B-8** (apartado 8).
- **R-99 y R-100**: ninguna versión que cambie el analizador sale con ellos abiertos.
- **A m-2**: no se publica ninguna retirada de claves mientras siga abierto.

**La PR a `main` sigue siendo el último paso de la V1.**
