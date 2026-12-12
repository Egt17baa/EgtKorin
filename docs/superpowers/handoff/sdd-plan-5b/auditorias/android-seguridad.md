# Tarea 29 — Auditoría de seguridad Android (Plan 5b: antimalware de archivos)

- Fecha: 2026-12-12. Revisor: auditor de seguridad Android (método de `auditoria-cripto-android` fases 3, 4 y 7, y de
  `auditoria-seguridad-movil`). Solo lectura: los únicos ficheros escritos son este informe y `dependencias.md`.
- Árbol revisado: `96e1f4b` (HEAD de la rama). Rango del plan: `1f7269a..96e1f4b` (`1f7269a` = plan aprobado, base de la
  Tarea 0).
- Alcance: `AndroidManifest.xml` (main y debug), `expected-exported.txt`, `expected-permissions.txt`, `analyzer/` completo
  (`IFileAnalyzer.aidl`, `FileAnalyzerService`, `AnalyzerClient`, `AnalyzerWatchdog`, `ReadOnlyDescriptor`,
  `AnalyzerProcess`), `EgtKorinApplication`, `MainActivity`, `files/` (`Quarantine`, `QuarantineFs`, `SaveAsRestore`,
  `ProviderGate`, `BoundedCalls`, `PickedScans`, `FileIntents`, `FileActionReceiver`, `FileAlerts`, `FileScanQueue` en
  sus reglas de «sin cambios» y lecturas cortas, `FileScanEngine` en la validación de respuestas, `FileVerdicts`,
  `FileWatchService`, `WatchCoordinator`, `FileScanWorker`, `OpenedFile`), `filter/BootReceiver`,
  `ui/files/ShareActivity`, `ui/files/{FileDetailScreen,PickedResultScreen,QuarantineScreen}`, `ui/ObscuredTouch`,
  `ui/SystemIntents`, `data/{Migrations,AppDatabase,FileScanEntities}`, `res/xml/{data_extraction_rules,full_backup_content}`,
  las tres variantes de `TestHooks`, `E2eAppScanReceiver` (solo su manifiesto y su alcance), `scripts/check_apk_manifest.py`,
  `scripts/check_no_listeners.py`, y los pasos de puertas de `android.yml` y `release.yml`.
- Fuentes externas (solo públicas; ninguna petición lleva datos del proyecto): código de AOSP en `android.googlesource.com`,
  rama `main`: `UriGrantsManagerService.java`, `ActivityManagerService.java` y, de `MediaProvider`, `AndroidManifest.xml`
  y `MediaProvider.java`.
- Numeración: sigue la del Plan 5a (CRY-016..020). Este informe empieza en CRY-021.

## Resumen

| Severidad | Nº | IDs |
|---|---|---|
| Crítico | 0 | — |
| Importante | 1 | CRY-021 |
| Menor | 7 | CRY-022, CRY-023, CRY-024, CRY-025, CRY-026, CRY-027, CRY-028 |

Lo que el plan añadió está bien cerrado en lo que más importa. El analizador corre en un proceso aislado sin permisos,
sin red y sin datos de la app; comprueba el uid de quien llama, valida cada argumento, cierra sus copias de los
descriptores en todos los caminos y tiene doble plazo (el cliente desvincula primero y el perro guardián mata el proceso
15 s después). Toda respuesta se valida dos veces (`nativeParseAnalysis` y un lector estricto en Kotlin) y una
respuesta que no pasa nunca cuenta como limpia. La cuarentena está en `noBackupFilesDir`, fuera de copias y de
transferencias, y cada paso deja estado en Room para recuperarse sin perder ni duplicar archivos. Ninguna intención
restaura ni borra nada (N15). Los `PendingIntent` son explícitos e inmutables. El único componente exportado nuevo,
`ShareActivity`, solo lee URIs `content://` con una concesión real. En el APK de release y en el de prueba no hay
rastro de los ganchos de prueba, ni en el DEX ni en `libkorin_jni.so`, y los componentes exportados son exactamente los
revisados.

El único hallazgo Importante es el riesgo residual que el director ya conocía. Un documento compartido o elegido que
llega por una tubería no fiable, sin tamaño declarado, y que se corta antes de tiempo se analiza como si fuera el
archivo entero, y puede salir «Sin coincidencias». Eso va contra la regla del dueño («nunca mostrar como limpio lo que
no se leyó entero»), y arreglarlo es barato: ese caso pasa a «análisis parcial».

Una sospecha que descarté tras comprobarla en AOSP: pensé que `checkUriPermission` en `ShareActivity` podía conceder
acceso por los propios derechos de EgtKorin, y que así otra app le haría leer, con «Acceso a todos los archivos», URIs
de MediaStore que ella misma no puede leer. No es así: `Context.checkUriPermission` solo mira la tabla de concesiones
(detalle en «Qué se verificó»).

---

## Hallazgos

### CRY-021 — Un documento elegido o compartido que llega cortado, sin tamaño declarado, sale «Sin coincidencias»

- **Severidad:** Importante. **Estado:** Confirmado por lectura del código. No se ejecutó en ningún dispositivo. Es el
  riesgo residual que se arrastró desde la Tarea 14 (ruling «undetectable truncation = documented residual risk»).
- **MASVS:** MASVS-CODE-4 (validación de entradas no fiables), MASVS-PLATFORM-1 (datos de otra app).
- **Ficheros:** `files/ProviderGate.kt:199-206` (la copia solo se rechaza por tamaño cuando `facts.declaredSize != null`,
  `:203`); `files/PickedScans.kt:229-233` (el resultado se decide sobre esa copia); `files/FileVerdicts.kt` (sin
  `issues`, el resultado es `COMPLETE` / `NO_MATCH`); `docs/android.md:2091-2094` (riesgo residual documentado).

Escenario de fallo, sin atacante: una app de nube o de mensajería implementa `openFile` con `createPipe()` (no
`createReliablePipe()`) y no rellena `OpenableColumns.SIZE`. Mientras EgtKorin copia, se corta la red: el hilo que
escribe cierra su extremo y EgtKorin ve un EOF normal. `checkError()` no dice nada, porque una tubería no fiable no
transmite el error. La copia es un prefijo del APK. Su SHA-256 no está en la lista y el análisis estructural de un ZIP
cortado puede no encontrar nada. La pantalla dice «Sin coincidencias» sobre un archivo que no se leyó entero; el usuario
lo abre desde esa app, que lo vuelve a descargar entero, y lo instala.

Con un proveedor hostil pasa lo mismo, a propósito. El impacto ahí es menor: la app que lo sirve ya tiene el archivo.

La ruta por archivo (cola, vigilancia, análisis completo) no tiene este problema: el hash se compara con el `fstat` de
apertura (`92eda15`) y una lectura corta se guarda como `unreadable` con reintentos acotados (`1771397`).

Arreglo propuesto («en caso de duda, rechazar»): en `ProviderGate.stage`, si el descriptor no es un archivo regular
(`Os.fstat(...).st_mode` sin `S_ISREG`, o `statSize < 0`) y el proveedor no declaró tamaño, marcar la copia como de
tamaño no confirmado. `FileVerdicts` lo convierte en `PARTIAL` con un código propio de la app (p. ej. `size_unconfirmed`)
y la pantalla dice «No se pudo comprobar que el archivo llegó entero». Una coincidencia de hash sigue valiendo, porque
lo leído es exactamente malware conocido. Test: un `DocumentCalls` falso que devuelve una tubería cortada sin `SIZE`
nunca da `COMPLETE`/`NO_MATCH`. El texto nuevo necesita la revisión legal de cadenas.

### CRY-022 — «Mover a cuarentena» de la ficha de un archivo no rechaza toques bajo una superposición

- **Severidad:** Menor. **Estado:** Confirmado por lectura.
- **MASVS:** MASVS-PLATFORM-3 (UI segura frente a superposiciones), relacionado con CRY-020.
- **Ficheros:** `ui/files/FileDetailScreen.kt:135-151` (`OutlinedButton` sin `rejectObscuredTouches`); se llega desde la
  `MainActivity` exportada con `ACTION_FILE_DETAILS` y una ruta (`files/FileIntents.kt:111`, `:136-142`) si esa ruta tiene
  fila guardada.

Escenario: una app con permiso de superposición conoce o adivina la ruta de un riesgo guardado (p. ej. un APK que ella
misma descargó en `Download/`). Abre `MainActivity` con `ACTION_FILE_DETAILS` y `data`/`EXTRA_PATH` bien formados, dibuja
encima una ventana engañosa y consigue que el usuario toque «Mover a cuarentena». El archivo pasa a la cuarentena sin
que el usuario lo quisiera. El impacto es bajo: es la dirección protectora y se puede restaurar. Pero es la única
acción de archivos que no tiene la misma protección que su gemela de `PickedResultScreen.kt:160-176`, y la regla del
dueño es que otra app no pueda dirigir a EgtKorin.

Arreglo: usar `Modifier.rejectObscuredTouches { blocked = true }` y `ObscuredTouchNote` como en `PickedResultScreen`.
Test en `FilesScreensTest` con un `MotionEvent` marcado `FLAG_WINDOW_IS_OBSCURED`.

### CRY-023 — Un servicio de escucha de notificaciones puede disparar «Mover a cuarentena» sin el usuario

- **Severidad:** Menor. **Estado:** Confirmado por lectura (comportamiento documentado de Android: un
  `NotificationListenerService` recibe los `PendingIntent` de las acciones y puede llamar a `send()`).
- **MASVS:** MASVS-PLATFORM-1.
- **Ficheros:** `files/FileAlerts.kt:188` (acción en el aviso de riesgo); `files/FileIntents.kt:87-99` (`PendingIntent`
  explícito e inmutable hacia `FileActionReceiver`); `files/FileActionReceiver.kt:41-56`.

Escenario: una app a la que el usuario dio «Acceso a notificaciones» lee el aviso de riesgo y envía su acción. El
receptor comprueba fila, veredicto y hash (S21) y mueve el archivo. No hay confirmación en pantalla. Es la dirección
protectora y no afecta a N15 (restaurar y borrar solo abren la pantalla), pero es una acción de EgtKorin que otra app
puede provocar.

Arreglo (decisión del director): aceptarlo y documentarlo en `docs/android.md` («Seguridad»), o hacer que la acción abra
la ficha del archivo con el botón protegido (CRY-022). No pido cambio de código si se documenta.

### CRY-024 — «Sin cambios» se decide por tamaño y fecha: el dueño de un archivo puede cambiar su contenido sin que se vuelva a leer

- **Severidad:** Menor. **Estado:** Confirmado por lectura; no ejecutado.
- **MASVS:** MASVS-CODE-4, MASVS-RESILIENCE.
- **Ficheros:** `files/FileScanQueue.kt:697-708` (`unchanged`: compara `size` y `mtimeMs`, `:702`), `:445`;
  `files/OpenedFile.kt:14-19` (`FileIdentity` ya trae `dev` e `ino`, pero no `ctime`).

Escenario: una app maliciosa ya instalada descarga en `Download/` un archivo inocuo. EgtKorin lo analiza y lo guarda como
«Sin coincidencias». Después la app sobrescribe el contenido con un APK de malware conocido del mismo tamaño y devuelve
la fecha de modificación con `utimensat`, que el dueño del archivo puede hacer. En la siguiente pasada (vigilancia,
revisión de 15 minutos o análisis completo) la fila cuenta como «sin cambios» y el archivo no se vuelve a leer. La
recomprobación con una lista nueva usa el hash guardado, no el archivo, así que el malware no aparece nunca. El atacante
ya está en el teléfono, y por eso es Menor; aun así, es justo el truco con el que un instalador malicioso dejaría su
carga sin que EgtKorin la vea.

Arreglo: añadir `st_ctim` (que el espacio de usuario no puede fijar y que cambia con cualquier escritura o `utimensat`)
y el inodo a la identidad comparada. Columna nueva con `MIGRATION_4_5` y valor por defecto `-1`: una fila antigua no es
«sin cambios» y se lee una vez. Test: misma ruta, mismo tamaño y misma fecha con otro `ctime` ⇒ se lee otra vez.

### CRY-025 — Con el servicio rechazado y sin poder programar la revisión de 15 minutos, la tarjeta dice «Revisión cada 15 minutos» y el escudo sigue protegido

- **Severidad:** Menor. **Estado:** Confirmado por lectura; requiere que falle `WorkManager.enqueue`, que es raro.
- **MASVS:** MASVS-CODE (estado de seguridad falso).
- **Ficheros:** `files/WatchCoordinator.kt:254-265` (`publishMode`: `STOPPED` solo si `periodicOn == true`; en otro caso
  publica `PERIODIC`), `:268-274` (`followPeriodic`: si falla, `periodicOn = null`); `ui/files/FilesModuleState.kt:100`
  (`protects` no mira la vigilancia).

Escenario: el sistema rechaza el inicio en primer plano de `FileWatchService` (`serviceRefused`) y, a la vez,
`periodic.enable()` lanza una excepción (base de datos de WorkManager llena o corrupta). `publishMode` no da `STOPPED`
(exige `periodicOn == true`) y publica `PERIODIC`. La tarjeta dice «Revisión cada 15 minutos» y el escudo sigue en
«Estás protegido», pero no corre ni la vigilancia ni la revisión. Es justo el estado silencioso de «protegido» que el
plan quería evitar (S14).

Arreglo: publicar `PERIODIC` solo con `periodicOn == true`. Si no, un modo o motivo propio («No se pudo programar la
revisión») que haga `stateUnknown` o abra una brecha en el escudo. Test en `WatchCoordinatorTest` con un `PeriodicCheck`
que lanza.

### CRY-026 — Los 4 residuos de la puerta «sin sockets que escuchan» siguen abiertos

- **Severidad:** Menor. **Estado:** Confirmado por ejecución (`scan_text` de `scripts/check_no_listeners.py` con las
  cuatro muestras de la re-revisión del guard; las cuatro salen «MISSED»).
- **MASVS:** MASVS-NETWORK / MASVS-PLATFORM (puerta de CI, no código del APK).
- **Ficheros:** `scripts/check_no_listeners.py:65` (cadenas `br#"…"#` de Rust), el vaciado de cadenas Kotlin (las
  plantillas `"${ServerSocket(0).localPort}"` se blanquean), `REGISTER_RECEIVER` (`RECEIVER_NOT_EXPORTED or
  RECEIVER_EXPORTED` pasa) y `DATAGRAM` por línea (`DatagramSocket(\n port)` no se ve).

Hoy no esconden nada: `python3 scripts/check_no_listeners.py` da «ok: 226 source files, no listening socket», y a mano
solo hay un `registerReceiver` (`PackageChangeReceiver.kt:52`, `RECEIVER_NOT_EXPORTED`) y el `UdpSocket::bind` cliente
del túnel (Plan 4). Arreglos: los de `guard-rereview-1.md`: tratar `${…}` como código, aceptar el prefijo `b` en las
cadenas crudas, exigir que el argumento de banderas sea exactamente `RECEIVER_NOT_EXPORTED` (o rechazar cualquier
llamada que contenga `RECEIVER_EXPORTED`) y usar `call_text` para `DatagramSocket`. Con un test por caso.

### CRY-027 — `release.yml` no repite en el APK que publica la puerta de marcadores de ganchos del DEX

- **Severidad:** Menor (defensa en profundidad). **Estado:** Confirmado por lectura.
- **MASVS:** MASVS-CODE-2/3 (configuración de compilación, código de prueba en producción).
- **Ficheros:** `.github/workflows/android.yml:313-341` («app test hooks only in the debug DEX») y `:1819-1836` (prueba);
  `.github/workflows/release.yml:133-161` (recompila el APK y solo comprueba la variante del motor y las features de
  cargo, `:149-160`).

`release.yml` compila su propio APK y no vuelve a buscar en su DEX `test-hooks`, `app-scan-hold`, `foreground entered`,
`E2eAppScanReceiver`, `boot watch: ` ni `boot receiver: `. Hoy no hace falta, porque los conjuntos de fuentes lo
garantizan (`src/release` y `src/prueba` tienen su `TestHooks` vacío, `src/debug` no entra en release y `prueba` hace
`initWith(release)`). Lo comprobé en los APK locales: 0 marcadores en release y en prueba, y todos presentes en debug.
Pero el artefacto que se firma y se publica es el único que no pasa esa puerta. Arreglo: copiar el paso a `release.yml`
sobre `app-release-unsigned.apk`, con el mismo control de ceguera sobre un APK debug o con la lista fija.

### CRY-028 — Rutas de archivos del usuario pueden llegar a logcat a través del texto de las excepciones

- **Severidad:** Menor. **Estado:** Confirmado por lectura. Las `FileSystemException` de NIO llevan la ruta en
  `getMessage()`. No medido en un dispositivo.
- **MASVS:** MASVS-STORAGE-2 / MASVS-PRIVACY.
- **Ficheros:** `SafeLog.kt:9-17` (registra el `Throwable` entero); p. ej. `files/FullScanWalker.kt:210` y `:250`
  (`Files.newDirectoryStream` / `readAttributes`), `files/QuarantineFs.kt:143-146` (crear el archivo restaurado).

Los mensajes propios evitan con cuidado la ruta o la URI (`ShareActivity.kt:124`), pero la excepción adjunta puede
contener `/storage/emulated/0/Download/<nombre>`. En Android 14+ logcat solo lo leen la propia app, el sistema y adb.
El riesgo es bajo, pero incoherente con la política de no registrar nombres de archivos. Arreglo: en release, registrar
solo la clase de la excepción y el `errno` (o pasar el mensaje por un filtro que quite rutas absolutas).

---

## Qué se verificó (con evidencia) y qué no

### Proceso aislado y contrato (punto 1)
- Manifiesto: `FileAnalyzerService` `exported=false`, `isolatedProcess=true`, `process=":analyzer"`, sin filtro
  (`AndroidManifest.xml:109-113`). `EgtKorinApplication.onCreate` no hace nada en el proceso aislado y el grafo lanza
  si se pide allí (`EgtKorinApplication.kt:15-24`). Los proveedores (`InitializationProvider`) no corren en procesos
  aislados.
- `AnalyzerEndpoint` (`FileAnalyzerService.kt:108-190`): uid de quien llama = `applicationInfo.uid` (si no,
  `SecurityException`); 1 a 64 descriptores no nulos; presupuesto 1..600 000 ms; DEX 0..512 MiB; los descriptores
  recibidos se cierran en `finally` en todos los caminos; los fallos nativos se convierten en
  `IllegalStateException`, que Binder sí transporta. El motor recibe el fd prestado (`BorrowedFd::borrow_raw`,
  `korin-jni/src/lib.rs:689`, `:715`): no hay doble cierre.
- Cliente (`AnalyzerClient.kt`): una llamada a la vez; cada llamada Binder en su propio hilo; espera presupuesto +
  15 s y desvincula; versión de protocolo comprobada por vinculación; descriptores no de solo lectura rechazados antes
  de vincular (`fcntl(F_GETFL)`, falla cerrado); cualquier `Throwable` del hilo (OOM al deshacer una respuesta incluido)
  es `Unavailable`, nunca un cierre de la app; tres fallos seguidos ⇒ pausa de 10 min sin bucle de vinculación.
- Perro guardián (`AnalyzerWatchdog.kt`): mata el propio proceso en presupuesto + 15 s + 15 s, siempre después del
  cliente. Con el último servicio desvinculado, AMS mata el proceso aislado (no se reutiliza).
- Respuestas: `nativeParseAnalysis` + `FileReplyJson` estricto + ids de rastreador contra las firmas de la app
  (`FileScanEngine.kt:592-623`); una respuesta inválida es `invalid_reply` y nunca limpia.
- Lo que alcanza el proceso aislado: solo los descriptores de solo lectura que recibe. No puede escribir, ni hacer
  `fchmod` (otro uid), ni reabrir por `/proc/self/fd` un archivo privado de la app.

### Descriptores (punto 2)
- Abiertos con `MODE_READ_ONLY` (`FileScanEngine.kt:147`, `AppTrackerAnalyzer.kt:142`, `ProviderGate.kt:117`) o `"r"`
  en proveedores (`ProviderGate.kt:83`). Se cierran con `use`/`finally` (`OpenedFile.close`, `OpenedApks.close`,
  `ProviderGate.stage` en todos los caminos, también si se abandona). La cuarentena copia con `pread` desde 0, sin mover
  el offset que comparte con el analizador (S5). No se pasa ninguna ruta al analizador: no hay recorrido de rutas.

### Cuarentena (punto 3)
- `noBackupFilesDir/quarantine`; `allowBackup=false` y `data_extraction_rules.xml` / `full_backup_content.xml` excluyen
  todos los dominios en copia en la nube y en transferencia entre dispositivos. Base de datos y diario de «Guardar como»
  también en almacenamiento privado.
- Mover: fila `MOVING` → copia por `pread` → `fsync` → hash de la copia = hash analizado → `rename` atómico → el original
  se borra solo si `stat(ruta)` = `fstat` de apertura (dev, ino, tamaño, fecha) → `HELD`. Si una app hostil cambia el
  archivo durante el movimiento, el hash de la copia no coincide (`Changed`) o la identidad no coincide (no se borra).
  Queda una ventana entre `stat` y `remove`, pero solo la puede usar quien ya puede borrar ese archivo (su dueño u otra
  app con acceso a todos los archivos): no gana nada.
- Restaurar: carpeta absoluta, sin `.`/`..`, canónica dentro de los volúmenes compartidos; nombre nuevo con
  `O_CREAT|O_EXCL` (nunca sobrescribe; con `O_EXCL` tampoco sigue un enlace); dev/inode guardados antes del primer byte;
  solo se deshace lo que es «nuestro». FUSE de almacenamiento compartido no implementa `symlink` ni `link`, y las
  tarjetas SD son vfat: los ataques de enlaces simbólicos y enlaces duros no se pueden montar desde otra app.
- «Guardar como»: `ACTION_CREATE_DOCUMENT` (lo atiende DocumentsUI), escritura y relectura fuera del cerrojo con plazo,
  y la copia solo se borra si el documento se lee entero con el mismo hash. Diario para el caso de que el proceso muera.

### `ShareActivity` (punto 4)
- Solo `EXTRA_STREAM`, como mucho 20, solo `content://` con autoridad; nunca reenvía ni guarda nada; sin permisos
  persistentes; sus propios proveedores rechazados; cada llamada al proveedor en `ProviderGate` (4 hilos, 2 análisis,
  256 MiB por copia, 512 MiB en total, plazos, abandono con `CancellationSignal`).
- Diputado confundido: **descartado**. `Context.checkUriPermission(uri, pid, uid, …)` llega a
  `ActivityManagerService.checkUriPermission(..., isFullAccessForContentUri=false)` y de ahí a
  `UriGrantsManagerService.checkUriPermissionLocked`, que solo mira concesiones explícitas (`mGrantedUriPermissions`),
  no los permisos propios de la app (eso es `checkContentUriPermissionFull`). Una URI de MediaStore sin concesión da
  `DENIED`. Y una concesión hacia MediaProvider (`forceUriPermissions=true`) nunca se salta la comprobación del que
  concede. Fuente: AOSP `main`, leído hoy; no ejecutado en un dispositivo.
- «Mover a cuarentena» desde un compartido: solo documentos de un `DocumentsProvider` con `FLAG_SUPPORTS_DELETE`; el
  borrado usa la concesión de quien compartió (EgtKorin no tiene `MANAGE_DOCUMENTS`).

### Receptor, `PendingIntent`, `MainActivity` (punto 5)
- Todos los `PendingIntent` nuevos: explícitos, `FLAG_IMMUTABLE | FLAG_UPDATE_CURRENT`, distintos por `data`
  (`FileIntents.kt:52`, `AppIntents.kt:139-144`); la cancelación de WorkManager usa su propio `PendingIntent`.
- N15 se cumple: `RESTORE`/`DELETE`/`QUARANTINE_DETAILS` solo resaltan la fila si el id es un UUID, coincide con su
  `data` y nombra una fila `HELD`; no se abre ningún diálogo solo (`FileRoutes.kt:107`, `QuarantineViewModel.kt:87-151`);
  restaurar y borrar exigen `ConfirmedButton` con toques ocultos rechazados (`QuarantineScreen.kt:96-121`).
  `FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY` se ignora. El receptor de mover no está exportado y vuelve a comprobar fila,
  veredicto y hash (S21). Ver CRY-022 y CRY-023.

### Permisos, `SystemIntents`, superposiciones (punto 6)
- Permisos del APK de release y de prueba idénticos a `expected-permissions.txt` (comprobado con
  `check_apk_manifest.py` y `aapt2` 37.0.0 sobre los dos APK locales: `ok`). `MANAGE_EXTERNAL_STORAGE` con explicación
  previa y pantalla resuelta a una app de sistema; no hay `READ/WRITE_EXTERNAL_STORAGE` ni `requestLegacyExternalStorage`.
  Servicios en primer plano `specialUse` con su `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`; `BootReceiver` no exportado.
- `SystemIntents.resolve`: `MATCH_SYSTEM_ONLY | MATCH_DEFAULT_ONLY`, `FLAG_SYSTEM` comprobado otra vez, solo
  exportadas, componente explícito; sin candidata no se abre nada.
- `rejectObscuredTouches` consume los eventos con `FLAG_WINDOW_IS_OBSCURED`/`PARTIALLY_OBSCURED` (y los que no tienen
  `MotionEvent`); se usa en `ConfirmedButton` (botón y confirmación), conceder acceso, mover en resultados elegidos y
  el interruptor del módulo. Excepción: CRY-022. Superposición real: no probada en un dispositivo (lista manual de la
  Tarea 27+28).

### Ganchos de prueba y puertas de CI (punto 7)
- APK locales (compilados a las 00:38-00:40 sobre `f605dac`; el único cambio de código posterior es una línea de traza
  de debug en `AppGraph.kt:446`): release y prueba sin ninguno de `test-hooks`, `app-scan-hold`, `foreground entered`,
  `E2eAppScanReceiver`, `boot watch: `, `boot receiver: `, `EgtKorinE2E`, ni `egtkorin-test-hook` en
  `lib/arm64-v8a/libkorin_jni.so`; el APK debug sí los tiene (las puertas no están ciegas). Manifiesto fusionado de
  release sin `E2eAppScanReceiver`; en debug está protegido con `DUMP` (solo el shell).
- `expected-exported.txt`: lanzador + `ShareActivity` (filtros fijados) + los tres de bibliotecas con `BIND_JOB_SERVICE`
  / `DUMP`; ningún proveedor exportado. Puertas en `android.yml` (release y prueba) y en `release.yml` (firmado y
  prueba en seco). Ver CRY-027.

### Cola y base de datos (punto 8)
- `MIGRATION_3_4` solo añade `shortReads INTEGER NOT NULL DEFAULT 0` (con `@ColumnInfo(defaultValue = "0")` en la
  entidad), probado en `MigrationTest.kt:183`; sin `fallbackToDestructiveMigration` (`AppDatabase.kt:52-53`).
- `92eda15`: un hash cuya longitud no coincide con el `fstat` de apertura se descarta (`unreadable`); un análisis
  `unreadable` sin nada encontrado no cuenta como lectura. `1771397`: lecturas cortas reintentadas en la siguiente pasada
  y tras 15 min, 1 h, 4 h y 16 h, como mucho 6, y siempre «No se pudo analizar» hasta entonces. Ver CRY-024.

### Vigilancia, arranque, trabajo semanal (punto 9)
- `FileWatchService`: si `startForeground` falla, avisa al coordinador (`STOPPED` con la revisión de 15 min puesta) y
  se para; se vuelve a intentar al abrir la app. `BootReceiver`: `goAsync` y espera acotada. `specialUse` no está entre
  los tipos que Android 15 prohíbe desde `BOOT_COMPLETED`. El trabajo semanal nunca pide primer plano; el manual sigue
  sin notificación si se lo niegan. Ver CRY-025.

### Sockets y componentes exportados (punto 10)
- `python3 scripts/check_no_listeners.py`: `ok: 226 source files, no listening socket`. Ningún exportado fuera de la
  lista (`check_apk_manifest.py` sobre release y prueba). Ver CRY-026.

### Criptografía (fase 4)
- El plan no añade criptografía de claves: SHA-256 (`MessageDigest`) solo para identidad e integridad de copias,
  comparado con `equals(ignoreCase)` sobre hashes públicos (no son secretos: no hace falta tiempo constante). Sin
  Keystore, sin BouncyCastle en el APK, sin `Random` para nada de seguridad (los ids de cuarentena son
  `UUID.randomUUID()`, `SecureRandom`). Sin hallazgos.

### No verificado
- Nada se ejecutó en un dispositivo ni en un emulador: ni la superposición real, ni el diputado confundido (solo
  lectura de AOSP), ni el corte de tubería de CRY-021.
- No se compiló con Gradle: los APK revisados son los de `app/build/outputs` (base `f605dac`, ver arriba), no un build de
  `96e1f4b`.
- No se leyó entero `E2eAppScanReceiver.kt` (solo debug, protegido con `DUMP`).

## Arrastrados de la Tarea 29 (los de seguridad)
- Residuos del guard (4): siguen abiertos → CRY-026.
- Truncado indetectable: → CRY-021 (propongo cerrarlo en lugar de dejarlo como residual).
- `FileReply::fit` (Tarea 11): sigue igual (`core/crates/korin-core/src/scan/reply.rs:498-503`: `apk = None` en la rama
  de último recurso). Es inalcanzable y falla cerrado (el validador rechaza `format apk` sin `apk`). Le toca al auditor de
  Rust.
- CRY-017 y la superposición real (Tarea 27+28): fuera de lo que se puede comprobar aquí; ver «No verificado».

## Riesgos residuales que acepto como diseño
- Un analizador comprometido (un fallo del parser que ejecute código en `:analyzer`) puede devolver una respuesta válida
  y «limpia»: esconder entradas de un archivo comprimido o hallazgos. El hash del archivo completo se calcula en la app y
  no le afecta. Es el límite de cualquier aislamiento; la validación impide que pase a más.
- El analizador comparte el offset del descriptor con la app (descripción de archivo compartida); la app copia y hashea
  con `pread`.

## Plan de arreglo
1. CRY-021 (antes de cerrar el plan): tamaño no confirmado ⇒ `PARTIAL`, con test y texto revisado.
2. CRY-022 y CRY-025: cambios pequeños con un test cada uno.
3. CRY-024: identidad con `ctime` e inodo (migración 4→5).
4. CRY-026 y CRY-027: puertas de CI.
5. CRY-023 y CRY-028: documentar o limpiar el registro.
