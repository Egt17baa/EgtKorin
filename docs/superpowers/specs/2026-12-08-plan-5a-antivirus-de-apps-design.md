# Plan 5a — Antivirus de apps · Documento de diseño

Fecha: 2026-12-08. Autoridad superior: `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`
(en adelante «la spec v1»), en especial §8.1. Este documento la concreta para el Plan 5a y no la
contradice salvo donde lo dice expresamente.

## 1. Intención y porqué

La spec v1 tiene dos escáneres. El usuario decidió (2026-12-08) **partir el Plan 5** en dos:

- **5a, antivirus de apps** (este documento): no necesita permisos de almacenamiento.
- **5b, antimalware de archivos**, que viene después: permiso de acceso a todos los archivos,
  cuarentena y vigilancia de Descargas.

El 5a convierte el módulo «Apps» de la pantalla de inicio, que hoy dice «Disponible pronto», en un
antivirus real. Debe:

- decir qué apps instaladas coinciden con **malware conocido**;
- dar una **puntuación de riesgo** explicada en lenguaje llano, sin decir nunca «virus» por una
  heurística;
- listar los **rastreadores** que lleva cada app;
- **avisar al momento** cuando aparece algo grave.

El usuario insiste en dos cosas: que **no falle**, con prevención antes que remedio, y que **no le
demanden**. Esto último obliga a que los textos sobre apps de terceros sean prudentes y a que todas
las fuentes de datos tengan licencia limpia.

El motor de análisis en Rust ya existe desde el Plan 1 (`korin-core/src/scan`):

- lectura acotada de ZIP/APK;
- AXML y DEX;
- detección de rastreadores por prefijo de paquete (`TrackerDb`);
- conjunto de hashes KHS1;
- reglas;
- objetivos de fuzzing.

**No está expuesto por JNI** ni lo usa la app. La lista firmada `hashes` (ESET `malware-ioc`, más
los IOC de Cisco Talos) ya se descarga, se verifica y se instala con el actualizador del Plan 4.

## 2. Objetivos

1. **Análisis de cada app instalada**, más las que se instalen o actualicen:
   - **SHA-256** del APK base y de cada split (`ApplicationInfo.sourceDir` y `splitSourceDirs`), en
     Rust, comparado con la lista `hashes` ⇒ **«Malware conocido»**;
   - **puntuación de riesgo** bajo, medio o alto, con la lista de motivos (§5);
   - **rastreadores incluidos**: Rust lee los DEX y los compara con `data/trackers.json`.
2. **Apps del sistema** (decisión del usuario, 2026-12-08):
   - las apps de fábrica (`FLAG_SYSTEM` o `FLAG_UPDATED_SYSTEM_APP`) **solo** se comparan con la
     lista de malware conocido, sin puntuación de riesgo ni rastreadores;
   - van en un apartado aparte, «Apps del sistema».
   - **Excepción:**
     - si el móvil **parece rooteado** (§6), las apps del sistema reciben el análisis completo, igual
       que las demás;
     - además hay un ajuste manual, «Analizar también las apps del sistema», desactivado por
       defecto, para quien no se fíe del fabricante o tenga un root escondido.
3. **Avisos** (decisión del usuario, 2026-12-08: «avísame al momento con una notificación»):
   - **Malware conocido**: notificación inmediata con la acción **«Desinstalar»**, que abre el
     diálogo del sistema (`Intent.ACTION_DELETE`). Nada se desinstala sin que el usuario lo
     confirme; Android tampoco lo permite.
   - **Riesgo alto**: notificación inmediata con los motivos.
   - **Riesgo medio o bajo y rastreadores**: sin notificación; se ven solo en la app.
   - **«Confío en esta app»** silencia los avisos de riesgo de esa app, nunca los de malware
     conocido (spec v1 §8.1).
4. **Cuándo se analiza**:
   - **Primera activación** del módulo: análisis de todas las apps con progreso visible. Puede
     tardar minutos, porque hay que leer los DEX.
   - **Instalación o actualización**:
     - con el servicio VPN activo: receptor dinámico de `PACKAGE_ADDED` y `PACKAGE_REPLACED`,
       análisis inmediato;
     - con el servicio apagado: WorkManager cada 15 min y la apertura de la app, ambos con
       `PackageManager.getChangedPackages(seq)` (spec v1 §8.1).
   - **Lista `hashes` nueva**: se vuelven a comparar **los hashes ya guardados** de todas las apps,
     sin releer los APK. Si alguna pasa a «Malware conocido», se avisa.
   - Una app que **ya no existe** se borra de los resultados.
5. **Pantallas**:
   - módulo «Apps» en la pantalla de inicio con su estado real;
   - **lista de apps** ordenada por gravedad, con el apartado «Apps del sistema»;
   - **ficha de cada app**: veredicto, motivos, rastreadores, versión analizada, y las acciones
     «Desinstalar», «Abrir ajustes de la app» y «Confío en esta app»;
   - **ajustes del módulo**: activar o desactivar, «Analizar también las apps del sistema»,
     «Analizar ahora».
   - El escudo dice «Estás protegido» solo si todos los módulos de la v1 están activos (spec v1
     §8.1). Mientras falte el 5b, el escudo **no cuenta** el módulo de archivos como requisito; se
     mantiene el criterio del Plan 4.
6. **Ampliar `data/trackers.json`**: hoy tiene 11 firmas. La lista la escribe el proyecto bajo
   Apache-2.0, porque Exodus Privacy está **rechazada** (ODbL; `docs/legal/fuentes-de-datos.md`).
   Las nuevas firmas son prefijos de paquete públicos de SDK conocidos, redactados por el proyecto
   y no copiados de bases ajenas. El abogado digital revisa el criterio antes de ampliarla.
7. **Deuda del motor aplazada al Plan 5** (`docs/superpowers/plans/2026-12-08-pendientes-plan-4.md`):
   - Rust: M2, M5, M7, M8 (fuzzing de `Forwarder`) y M10 de la auditoría Rust;
   - «M8» de la revisión final: soltar el motor viejo fuera del bloqueo;
   - `nativeCheckListFile` por ruta;
   - N4;
   - menores A–E de `PrivateDnsMonitor`;
   - la parte de M11 que toca a la caché de etiquetas de `EventPump`, que es el mismo problema que
     tendrá la lista de apps.
   - M6 sigue **aceptado** y no se toca.

> **Nota (2026-12-10): los textos de una coincidencia cambiaron.** En este documento (§2, §4, §8 y §11 bis) el
> veredicto se llama «Malware conocido» y la frase fija termina en «(fuentes: ESET y Cisco Talos)». El código dice
> «Coincide con malware conocido» (veredicto), «Coincidencia con malware conocido: <app>» (título del aviso) y
> «(fuentes de la lista: ESET y Cisco Talos)» (`values-es/strings.xml`: `apps_verdict_known_malware`,
> `apps_alert_malware_title`, `apps_known_malware_match`). Lo decidió la ronda 17c-C (`56d879e`,
> `director-decisions-8.md`, dictamen legal de 2026-12-09). El resto de este documento no se reescribe.

## 3. No objetivos

- **Archivos**, cuarentena, permiso de almacenamiento, APK sin instalar y comprimidos: van en el
  Plan 5b.
- **Comprobación de certificados de firma**: fuera de la v1 (spec v1 §3, §8.1).
- **Desinstalación automática o silenciosa**: Android no la permite a una app normal, y no se
  buscan atajos (administrador del dispositivo, accesibilidad).
- **Enviar nada fuera del móvil**: ni la lista de apps, ni hashes, ni resultados. Todo es local.
- **Detectar el root con garantías**: es imposible frente a herramientas que lo esconden (§6).
- **Publicar una versión**: sigue siendo el Plan 6. El usuario instalará solo la APK final de
  release.

## 4. Anti-objetivos (fracaso aunque «funcione»)

- **Decir «virus» o «malware» por una heurística.** Solo una coincidencia exacta de hash dice
  «Malware conocido». Además, el texto de una coincidencia es factual: «coincide con una muestra de
  la lista de malware conocido de ESET», no «esta app es maliciosa». Así se cumple el entregable 5
  de spec v1 §10.
- **Llenar la pantalla de «riesgo alto»** con apps de fábrica o apps legítimas muy usadas, como
  teclados o gestores de contraseñas con accesibilidad. Los motivos deben explicar por qué un
  permiso es delicado y no acusar. La puntuación se calibra con un conjunto de casos de prueba
  (§5).
- **Dar por limpia una app que no se pudo analizar.** Por ejemplo: APK ilegible, límite superado o
  error del motor. Eso se muestra como **«No se pudo analizar»**, con el motivo (pendientes del
  Plan 3: «Un análisis incompleto nunca se muestra como limpio»).
- **Agotar la batería o bloquear el móvil.** Debe haber:
  - análisis en segundo plano, cancelable y con límites;
  - nada pesado en el hilo principal;
  - el análisis inicial completo con progreso, que se puede pausar.
- **Que un APK hostil tumbe la app.** Todo lo que lee bytes de APK se hace en Rust, con límites, sin
  pánicos que crucen JNI, con objetivos de fuzzing y con errores en lugar de cierres.
- **Afirmar «tu móvil no está rooteado».**

## 5. Puntuación de riesgo

### Dónde vive

Decisión del usuario, 2026-12-08: el enfoque A.

- **En Kotlin** van la puntuación y los datos de Android: `PackageManager`,
  `AccessibilityManager`, `DevicePolicyManager`, `NotificationManager`, `AppOpsManager` e
  instalador de origen.
- **En Rust** van el hash y los rastreadores.

### Datos de entrada

La función de puntuación es **pura** y recibe un objeto de hechos (`AppFacts`). En el Plan 5b
recibirá los mismos hechos desde el manifiesto AXML de un APK sin instalar, rellenados por Rust;
los hechos que solo existen en una app instalada quedarán marcados como desconocidos.

Hechos de partida (el plan concreta la lista):

- **Permisos pedidos y concedidos**: SMS (leer, recibir, enviar), registro y gestión de llamadas,
  contactos, ubicación en segundo plano, cámara o micrófono, `SYSTEM_ALERT_WINDOW`,
  `REQUEST_INSTALL_PACKAGES`, `BIND_ACCESSIBILITY_SERVICE` (declara un servicio),
  `BIND_NOTIFICATION_LISTENER_SERVICE`, `BIND_DEVICE_ADMIN`, `QUERY_ALL_PACKAGES`,
  `READ_PHONE_STATE`.
- **Capacidades activas ahora mismo**: servicio de accesibilidad **activado**, administrador del
  dispositivo **activo**, acceso a notificaciones **concedido** y superposición **concedida**. Pesan
  más que solo pedirlas.
- **Origen**: tienda conocida, o desconocido o instalada a mano
  (`InstallSourceInfo.installingPackageName`, Android 11+, o `getInstallerPackageName` antes).
- **Oculta del lanzador**: sin actividad `LAUNCHER` y no es una app del sistema.

### Reglas

Las reglas son **combinaciones**, como pide la spec v1. Ejemplos de dirección, que el plan
calibra:

- **Alto**:
  - accesibilidad activa + superposición + SMS;
  - administrador del dispositivo activo + origen desconocido;
  - instala paquetes + oculta del lanzador + origen desconocido.
- **Medio**:
  - accesibilidad activa + origen desconocido;
  - acceso a notificaciones + SMS;
  - superposición + origen desconocido.
- **Bajo**: el resto.

Cada motivo tiene un texto en lenguaje llano, en es y en, que explica qué permite ese permiso. Por
ejemplo: «Puede leer lo que aparece en pantalla y pulsar por ti (accesibilidad)».

### Pruebas

Tests JVM con un **conjunto de casos de calibración**: perfiles típicos de teclado, gestor de
contraseñas, lanzador, app bancaria, instalador alternativo como F-Droid, y troyano bancario de
manual. Los perfiles legítimos no deben salir con riesgo alto salvo que lo justifiquen.

## 6. Detección de root

Es una heurística en Kotlin, sin dependencias nuevas y sin ejecutar `su`. Ejecutar `su` dispararía
el aviso del gestor de root y podría quedarse esperando.

Señales:

- existe un binario `su` en las rutas habituales (`/system/bin`, `/system/xbin`, `/sbin`,
  `/vendor/bin`, `/su/bin`, `/data/local/xbin`, `/data/local/bin`);
- hay instalado un gestor de root conocido (Magisk, KernelSU, APatch, SuperSU). Esto se ve gracias
  a `QUERY_ALL_PACKAGES`;
- `Build.TAGS` contiene `test-keys`;
- `ro.debuggable=1` o `ro.secure=0`, leídos con la API pública que haya o, si no, como señal
  opcional.

Resultado:

- Si hay señales, el estado es «**Tu móvil parece estar rooteado**», con la señal encontrada.
- Si no hay ninguna, no se dice nada; nunca «no está rooteado».
- Con root aparente, las apps del sistema reciben el análisis completo (§2.2).
- La comprobación se repite en cada análisis, porque es barata.

## 7. Arquitectura

### Rust

Nueva API JNI de análisis en `korin-jni`, con la misma disciplina que la del filtro: sin pánicos que
crucen JNI, con errores tipados y con `unsafe` solo en la frontera.

- `nativeScanApp(paths: Array<String>, …)`:
  - recibe las rutas del APK base y de sus splits;
  - devuelve, para cada archivo, el SHA-256 y si coincide con `hashes`, y los rastreadores
    encontrados en todos los DEX;
  - informa también de errores parciales, como un DEX ilegible o un límite superado, para que
    Kotlin muestre «No se pudo analizar» o «análisis incompleto».
- Los límites se aplican **en Rust** y salen de las constantes de `scan::Limits`:
  - tamaño por archivo;
  - entradas del ZIP;
  - tamaño descomprimido de cada DEX;
  - ratio;
  - tiempo.
  Se lee **desde la ruta**, sin copiar el APK entero a la memoria de Java (pendiente del Plan 3:
  «Limitar el tamaño de fichero en la frontera JNI»).
- `nativeMatchHashes(hashes: Array<ByteArray>)` vuelve a comparar los hashes guardados con una
  lista `hashes` nueva, sin releer los APK.
- La base de rastreadores (`trackers.json`) viaja en los assets de la APK. Se carga una vez y se
  valida al cargarla: formato y licencia obligatoria (`docs/formats.md`).
- Fuzzing: el objetivo nuevo `jni_scan_app` (o una ampliación de `zip_walk` y `dex`) cubre el
  camino completo con bytes arbitrarios.

### Kotlin

Paquete nuevo `apps/`:

- **`InstalledApps`**: enumera las apps con `PackageManager` (`getInstalledPackages` con
  `GET_PERMISSIONS`) y lee los hechos de §5.
- **`AppScanner`**: orquesta, con una sola cola en serie y cancelable. Por cada app:
  1. hechos;
  2. llamada nativa;
  3. puntuación;
  4. guardado en Room;
  5. aviso.
  - Se salta las apps cuyo `lastUpdateTime`, `longVersionCode` y rutas no hayan cambiado desde el
    último análisis.
- **`RiskScorer`**: la función pura de §5.
- **`RootSignals`**: §6.
- **`PackageChangeReceiver`**: el receptor dinámico, registrado por el servicio VPN.
- **`AppScanWorker`**: un trabajo periódico de WorkManager (15 min) con `getChangedPackages`, más
  el análisis inicial y el de «Analizar ahora».
- **Room**: entidades `AppScanResult` y `TrustedApp`, con una migración a la nueva versión. M9 sigue
  en el Plan 6, pero **este cambio de esquema ya necesita migración**: el plan decide entre exportar
  el esquema aquí o escribir la migración a mano con test.
  `AppScanResult` guarda:
  - paquete, versión y `lastUpdateTime`;
  - hashes por archivo;
  - veredicto y motivos;
  - rastreadores;
  - si es del sistema;
  - estado del análisis;
  - fecha.
- **Notificaciones**: un canal nuevo, «Avisos de apps», de importancia alta. Acciones:
  - «Desinstalar» (`ACTION_DELETE`);
  - «Ver detalles» (abre la ficha).
  Si falta `POST_NOTIFICATIONS`, la app lo muestra en la pantalla del módulo, como ya hace el
  Plan 4.
- **Manifiesto**:
  - se añade `QUERY_ALL_PACKAGES`, que es necesario en Android 11+ para ver todas las apps. La
    publicación es solo en GitHub, sin Google Play. Se documenta en la política de privacidad
    (Plan 6): la lista de apps no sale del móvil;
  - los permisos de la variante de depuración siguen igual que en el Plan 4.

## 8. Restricciones

Se heredan de la spec v1 §5 y del Plan 4:

- **Licencias**: dependencias directas Apache-2.0 o MIT. No se prevén dependencias nuevas;
  cualquiera necesitaría aprobación del usuario.
- **Fuentes de datos**: solo `hashes` (ya aprobada) y `trackers.json` (propia). Ante la duda, se
  rechaza.
- **Commits** sin líneas de atribución. No se toca lo ya subido. No se crea PR sin que el usuario
  la pida.
- **Muestras de prueba**: solo APK fabricados por el proyecto y la cadena EICAR. **Nunca malware
  real** en el repositorio.
- **CI**: el pipeline actual (core, lists, android con emuladores 26, 37.0 y 37.2-16k) debe seguir
  en verde, y se añaden pruebas instrumentadas del escáner. El emulador instala un APK de prueba
  fabricado, cuyo hash se inyecta en una lista `hashes` de prueba, y comprueba el aviso de
  «Malware conocido» de principio a fin.
- **Textos legales**: los textos nuevos sobre apps de terceros (veredictos, motivos y
  notificaciones) pasan por el abogado digital antes de cerrar el plan.

## 9. Enfoques considerados

- **A. Kotlin saca los hechos de Android y puntúa; Rust hace el hash y los rastreadores.**
  Elegido por el usuario el 2026-12-08:
  - Android es la fuente oficial de los permisos;
  - solo Android sabe lo que está **activo** ahora;
  - deja menos superficie de Rust procesando datos hostiles;
  - la puntuación se prueba con tests JVM, como pide la spec v1 §9.
  - Coste: el 5b tendrá que rellenar los mismos hechos desde AXML.
- **B. Rust lo hace todo desde el APK.**
  - A favor: es uniforme con el 5b.
  - En contra: no ve el estado activo y suma superficie de análisis.
  - Descartado.
- **C. Kotlin reúne los hechos y Rust puntúa.**
  - A favor: una sola puntuación.
  - En contra: la interfaz JNI se complica y la puntuación, que irá cambiando, queda en la parte
    más rígida.
  - Descartado.

## 10. Decidido por el usuario (2026-12-08)

- Partir el Plan 5 en 5a (apps) y 5b (archivos), empezando por las apps.
- Apps del sistema: solo malware conocido, en un apartado aparte. **Si el móvil está rooteado, se
  analizan todas por igual.**
- Avisos al momento con notificación para malware conocido y riesgo alto.
- Enfoque A.
- Los pendientes del motor del Plan 4 van en el 5a.
- **Tarjetas del inicio:** la tarjeta «Antivirus» pasa a ser el escáner de apps (su interruptor y su
  estado); el bloqueo de webs de malware por DNS se mueve a una tarjeta nueva «Webs de malware». «Estás
  protegido» exige el escáner de apps activo, y con malware conocido presente el escudo pasa al estado
  Threat.
- **Origen conocido**:
  - Google Play;
  - F-Droid y sus clientes (Neo Store, Droid-ify);
  - las tiendas de fabricante: Samsung Galaxy Store, Huawei AppGallery, Xiaomi GetApps y Amazon
    Appstore.
  - **Origen desconocido**: lo instalado desde un navegador, un gestor de archivos o un ordenador
    (adb), y lo que no tiene instalador registrado.
  - El plan fija los nombres de paquete exactos de cada instalador, verificados en fuentes
    primarias.

## 11. Decisiones mías (revisables)

- El ajuste manual «Analizar también las apps del sistema», desactivado por defecto.
- Sin notificación para riesgo medio o bajo ni para rastreadores.
- Análisis inicial completo al activar el módulo, con progreso, que se puede pausar.
- Al llegar una lista `hashes` nueva se compara solo con los hashes guardados.
- Heurística de root sin ejecutar `su` y sin dependencias nuevas.
- Mientras falte el 5b, el escudo no exige el módulo de archivos.

## 11 bis. Precisiones tras la comprobación del constructor (2026-12-08)

**Respondido por el proyecto:**

- **Qué contiene `hashes`.** Solo SHA-256 de **archivos enteros**: los `samples.sha256` de ESET y
  los IOC de Talos, en formato KHS1 (`docs/formats.md`). KHS1 son hashes **sin metadatos**: no hay
  familia ni nombre de muestra. Por tanto:
  - basta un SHA-256 por archivo, del APK base y de cada split;
  - una coincidencia en **cualquiera** de ellos, base o split, da «Malware conocido»;
  - no hay cambio de formato de listas.
  - El texto es genérico y factual: «Uno de sus archivos coincide con una muestra de la lista de
    malware conocido (fuentes: ESET y Cisco Talos)». Se indica qué archivo (base o split) y su hash
    en la ficha. Nunca se nombra una familia que no tenemos.

**Decisiones mías (revisables):**

- **«Desinstalar»**:
  - La acción de la notificación es un `PendingIntent` a una actividad propia (o a la ficha), que
    lanza `ACTION_DELETE`.
  - Si la app es **administrador del dispositivo activo**, Android no deja desinstalarla. La ficha
    lo explica y ofrece un botón a los ajustes de administradores del dispositivo, para retirarlo
    primero.
  - Si es un **servicio de accesibilidad activo**, se ofrece también el acceso a sus ajustes.
  - No se automatiza nada.
- **Cambios con la VPN apagada**:
  - El número de secuencia de `getChangedPackages` se guarda en DataStore.
  - Si devuelve `null` (reinicio o secuencia vieja), se hace una **reconciliación completa**:
    comparar la lista instalada con Room. Así se analiza lo nuevo o cambiado y se borra lo
    desinstalado.
  - Además, una reconciliación completa al día y en cada apertura de la app. Es barata, porque
    solo compara versiones y fechas y no relee los APK.
- **Análisis inicial y «Analizar ahora»**:
  - Se ejecutan como trabajo de WorkManager de larga duración, con notificación de progreso en
    primer plano (`setForeground`) y el tipo de servicio en primer plano que exija Android 14+ (el
    plan lo elige y lo justifica).
  - **Se reanuda solo**: cada app se guarda al terminar y las ya analizadas sin cambios se saltan.
    Un cierre o un reinicio no pierde lo hecho. «Pausar» cancela el trabajo, y «Reanudar» lo vuelve
    a encolar.
- **«Confío en esta app»**:
  - Se guarda por paquete **y certificado de firma**: el digest de `signingInfo`, que es solo un
    identificador, no una comprobación de certificados en el sentido de la spec.
  - Una actualización firmada por el mismo desarrollador conserva la confianza. Si el paquete
    reaparece con otra firma, la confianza se pierde y se vuelve a avisar.
  - Malware conocido **nunca** respeta la confianza, tampoco en resultados guardados.
- **EgtKorin no se analiza a sí misma.** Las apps de prueba de la CI son APK fabricados por el
  proyecto, que el emulador instala y analiza como cualquier otra.
- **Alcance**: el usuario y perfil actuales. El perfil de trabajo y otros usuarios quedan fuera.
  Si `PackageManager` no deja leer una app (falta un archivo, permiso), esa app sale como «No se
  pudo analizar», nunca como limpia.
- **Rastreadores**: solo se muestran y **no** suben la puntuación de riesgo. La meta de
  `trackers.json` son unas 60–100 firmas de los SDK de publicidad, analítica, marketing y errores
  más extendidos. Las redacta el proyecto, y el abogado digital revisa el criterio antes de
  añadirlas.

## 12. Queda para quien construye

- La lista exacta de hechos, reglas y umbrales de §5, calibrada con los casos de prueba.
- La forma exacta de la API JNI de análisis: tipos de retorno y formato, compacto o JSON.
- Los límites concretos de análisis por app (tamaño, DEX y tiempo) y el comportamiento al
  superarlos.
- El diseño visual de la lista y de la ficha dentro del estilo Aurora/cristal existente.
- El orden de las tareas y cómo intercalar la deuda del motor (§2.7) sin bloquear el escáner.
- Si conviene exportar el esquema de Room ya en este plan (adelantando M9) o escribir la migración
  a mano.
