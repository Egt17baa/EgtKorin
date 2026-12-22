# Plan 4 — Filtro DNS y actualizador de listas · Documento de diseño

Fecha: 2026-12-06. Autoridad superior: `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`
(en adelante «la spec v1»); este documento la concreta para el Plan 4 y no la contradice salvo donde
lo dice expresamente.

## 1. Intención y porqué

El usuario quiere **usar EgtKorin en su propio móvil, a diario, con todo**: que el interruptor de la
pantalla de inicio active de verdad el filtro DNS en todo el teléfono (anuncios, rastreadores,
phishing y malware), que las listas se mantengan al día solas y que pueda manejarlo sin ayuda
(pausa, avisos, excepciones, registro). Es el primer plan en el que la app **hace algo útil** para
una persona; los Planes 1–3 construyeron el motor, el canal de listas firmadas y el esqueleto.

Instalación (decidida por el usuario): **APK de prueba descargada de GitHub Actions**. No hay
etiqueta `v*` ni versión publicada en este plan (eso sigue siendo el Plan 6, con DEP-001 antes).

## 2. Objetivos

1. **Actualizador de listas** (spec v1 §8.4): descarga diaria del manifiesto firmado y de las listas
   desde la release `lists-current`, verificación completa y cambio atómico; si algo falla se
   conservan las anteriores.
2. **Filtro DNS** (spec v1 §8.3): VPN local solo-DNS; bloqueo de `ads`, `trackers`, `phishing` y
   `malware`; reenvío del resto al DNS de salida elegido.
3. **Uso diario completo** (usuario, 2026-12-06: «Quiero poder usarlo en mi móvil, con todo»):
   - interruptor real en la pantalla de inicio (con el permiso de VPN de Android);
   - notificación permanente con **pausa** (15 min, 1 h, hasta reactivar) y pausa también en la app;
   - notificación al bloquear **phishing o malware** («Hemos bloqueado una web peligrosa: dominio»)
     con acción **«Permitir este dominio»**; anuncios y rastreadores en silencio;
     *Nota (2026-12-11, Tarea 26 del Plan 5b):* los textos actuales salen de la Tarea 12 (dictamen
     `docs/legal/dictamenes/2026-12-11-textos-del-antimalware-de-archivos.md`, I1): título «Web bloqueada: figura en
     una lista de phishing» o «… de malware conocido» y cuerpo «Bloqueada porque figura en una lista de EgtKorin:
     dominio»; la frase de arriba ya no se usa;
   - **registro** de bloqueos con la app que hizo la consulta (Android 10+) y «Permitir» desde ahí;
   - **excepciones**: lista de dominios permitidos, que se pueden quitar;
   - **ajustes**: DNS de salida (Quad9, Cloudflare, el del operador), actualización (solo Wi-Fi /
     siempre, «actualizar ahora»), antigüedad de las listas y aviso si están viejas;
   - **aviso de DNS privado estricto** (se salta el filtro);
   - **arranque con el móvil** si el filtro estaba activo.
4. **Fuentes nuevas aprobadas** (usuario, 2026-12-06; dictamen no publicado,
   `docs/legal/fuentes-de-datos.md` §10.7) incorporadas al flujo diario, cada una con ficha en
   `docs/legal/fuentes-de-datos.md` y aviso en `NOTICE`: durablenapkin scamblocklist
   (restando NorwegianList), infinitytec scams-and-phishing (+ aviso Snota418), ShadowWhisperer Scam,
   Cisco Talos IOCs (solo hashes), hoshsadiq nocoin y la excepción con nombre AdGuard cname-trackers
   (solo `combined_disguised_trackers_justdomains.txt`).
5. **APK de prueba instalable encima de la anterior** (ver §6.7).
6. **CI fiable**: que las descargas de Maven Central (429) no tumben los checks obligatorios al azar.

## 3. No objetivos

- DNS cifrado hacia el resolvedor (DoH/DoT): fuera, como dice la spec v1.
- DNS sobre TCP del lado del cliente (ver §6.3, limitación documentada).
- Antivirus de apps y antimalware de archivos (Plan 5).
- Interfaz completa, textos legales, política de privacidad y primera versión publicada (Plan 6).
- Túnel completo y cortafuegos por app (v2).
- Descarga incremental (deltas) de listas.

## 4. Anti-objetivos (fracaso aunque «funcione»)

- **Que el motor falle** (orden del usuario): un pánico, cuelgue o cierre del hilo del filtro deja
  al móvil sin DNS, es decir, **sin internet**. Inaceptable; ver §6.4.
- Que salga del móvil cualquier dato distinto de las consultas DNS del propio usuario (hacia su
  resolvedor) y de las descargas de GitHub. Cero telemetría, cero analítica, cero informes de
  fallos remotos.
- Que la app diga «Estás protegido» cuando el filtro no está filtrando (VPN caída, listas sin
  cargar, DNS privado estricto activo sin avisar).
- Que unas listas no verificadas, más antiguas o a medio descargar lleguen a usarse.
- Notificaciones molestas: avisar de cada anuncio, o del mismo dominio peligroso en bucle.
- Consumo de batería apreciable con el filtro activo.
- Incorporar una fuente o dependencia sin el visto bueno de licencia (abogado digital).

## 5. Restricciones

Todas las órdenes permanentes del traspaso siguen vigentes (español; Doctor Rust para todo el Rust;
plugins del usuario; commits sin `Co-Authored-By` y sin reescribir lo subido; sin PR salvo petición;
secretos solo en el gestor de contraseñas del titular y GitHub; «no quiero que el motor falle»; política de licencias: directas
Apache-2.0/MIT, indirectas también BSD-2/3, ISC, Zlib, 0BSD, Unicode-3.0; JUnit solo en pruebas).

Técnicas:
- minSdk 26, targetSdk 37, páginas de 16 KB, ABIs `arm64-v8a`, `armeabi-v7a`, `x86_64`.
- Dependencias Gradle verificadas por sha256 (`verification-metadata.xml`, regenerado en GitHub).
- Rust procesa todo dato hostil y el camino caliente; Kotlin, las API de Android y la interfaz.
- Sin `INTERNET` hasta ahora: este plan la añade, junto con los permisos que pida la VPN y las
  notificaciones; el conjunto exacto se fija en CI (ver §6.8).

## 6. Diseño

### 6.1 Enfoques considerados (decidido por el usuario: A)

| | Enfoque | A favor | En contra |
|---|---|---|---|
| **A** | **El motor Rust lleva el bucle del filtro.** Kotlin crea la VPN y entrega el descriptor del túnel; un hilo Rust lee paquetes, decide, responde bloqueos y reenvía al resolvedor; Kotlin solo recoge eventos. | Cumple la spec (Rust en datos hostiles y camino caliente); sin JNI por paquete; reutiliza `korin-core::dns`. | Hilo nativo de larga vida: exige pruebas y robustez fuertes. |
| B | Kotlin lee el túnel y llama a Rust por paquete. | JNI más simple. | JNI por consulta (batería, latencia); Kotlin toca paquetes crudos. |
| C | Rust contesta bloqueos, Kotlin reenvía permitidos. | — | Doble cruce JNI y lógica partida. |

Actualizador: WorkManager (única opción sensata; spec v1 §8).

### 6.2 Actualizador de listas

- **Trabajo periódico** de WorkManager cada 24 h; restricciones por defecto: red **sin medir**
  (Wi-Fi) y batería no baja; ajuste «siempre» quita la de red sin medir. «Actualizar ahora» lanza un
  trabajo único con red conectada.
- **Origen fijo**: `https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/<fichero>`,
  solo HTTPS, redirecciones solo a hosts de GitHub para descargas de releases; cliente HTTP de la
  plataforma (sin dependencia nueva), tiempos de espera y **tamaños máximos**: manifiesto 1 MiB, firma
  64 bytes, cada lista ≤ 64 MiB **y** el `size` del manifiesto.
- **Verificación** (en Rust, vía JNI ya existente o ampliada):
  1. firma del manifiesto contra **un conjunto** de claves públicas incluidas en la app (pendiente
     «varias claves»: hoy solo hay una; el formato admite más para la rotación de `docs/claves.md`);
  2. anti-rollback: `generated_at` estrictamente más reciente que el instalado y **no más de 48 h en
     el futuro** respecto al reloj del móvil;
  3. cada fichero: `size` y SHA-256 (`nativeCheckListFile`) y carga de prueba en el motor antes de
     aceptarlo.
- **Cambio atómico**: se descarga a un directorio de generación nuevo dentro de `noBackupFilesDir`;
  solo cuando todo verifica se cambia un puntero (fichero escrito con escritura atómica + `fsync`) y
  se avisa al filtro para recargar (§6.3); la generación anterior se conserva hasta que la nueva
  carga bien y luego se borra. Los ficheros ya presentes con el mismo nombre y hash **no se vuelven
  a descargar**.
- **Primer arranque**: se usa la instantánea incluida en la APK (Plan 3, `BundledLists`) como
  generación inicial.
- **Estado anti-rollback** (`generated_at` instalado) en `noBackupFilesDir` (CRY-003).
- **Antigüedad**: la app muestra la fecha de las listas; aviso si superan **7 días** (umbral: mi
  decisión, revisable).
- **Nombres estables de las listas** (pendiente de Optimización del Plan 2): hoy cada compilación
  cambia el nombre de todos los `.kfl` (clave SipHash aleatoria) y el móvil volvería a descargarlo
  todo cada día (con AdGuard, unos 10 MB más). El Plan 4 hace que **una lista cuyo contenido no ha
  cambiado conserve nombre y bytes**, sin perder la resistencia a HashDoS. Cómo (clave derivada del
  contenido, o reutilizar el fichero anterior si el contenido normalizado no cambia) lo decide el
  Doctor Rust y queda documentado en `docs/formats.md`.

### 6.3 Filtro DNS (enfoque A)

- **VPN local solo-DNS**: `VpnService.Builder` con una dirección privada propia para la interfaz y
  una **dirección DNS virtual** (IPv4 y, si es viable, IPv6 ULA) que se declara como servidor DNS y
  es **la única ruta** del túnel. El resto del tráfico no entra en la VPN. Las direcciones concretas
  las elige quien construye, documentadas y sin colisionar con rangos habituales de Wi-Fi doméstica.
- **Hilo Rust del filtro** (`korin-jni` + un módulo nuevo en `korin-core` o crate propio, a decidir
  por el Doctor Rust):
  - recibe el **descriptor del túnel** (propiedad transferida; lo cierra Rust al parar), la
    configuración (resolvedor, modo de bloqueo) y las rutas de las listas activas;
  - bucle de lectura de paquetes con `korin-core::dns` (`parse_query`, `DnsEngine::decide_packet`,
    `block_response`, `wrap_upstream_ctx`, `servfail_ctx`);
  - **bloqueo**: respuesta inmediata `0.0.0.0` / `::` (por defecto; NXDOMAIN configurable más
    adelante), sin esperar al resolvedor;
  - **reenvío**: UDP al resolvedor elegido con sockets **no bloqueantes**, tabla de consultas
    pendientes **acotada**, tiempo de espera (≈ 3 s) y SERVFAIL al cliente si vence; una consulta
    lenta nunca retrasa a las demás ni a los bloqueos. Como el túnel solo enruta la dirección DNS
    virtual, el tráfico hacia el resolvedor no vuelve a entrar en la VPN; aun así quien construye
    comprueba si hace falta `VpnService.protect()` en algún caso y lo documenta;
  - **parada limpia** por señal (p. ej. `eventfd`/tubería) sin matar el proceso;
  - **recarga en caliente** de listas y excepciones sin cortar el túnel (intercambio atómico del
    motor, p. ej. `Arc` intercambiable);
  - **eventos** en una cola **acotada** (p. ej. 1024; si se llena se descartan los más antiguos y se
    cuenta cuántos): instante, dominio, categoría, dirección/puerto de origen. Kotlin los recoge con
    una llamada JNI periódica (≈ 1 s con el filtro activo); **Rust nunca llama a la JVM** desde su
    hilo.
- **Atribución por app** (Kotlin): `ConnectivityManager.getConnectionOwnerUid` con los datos del
  evento (Android 10+; en 8–9 se muestra «app desconocida»). Es de mejor esfuerzo.
- **Excepciones**: dominios permitidos por el usuario + `data/never-block.txt`; se pasan al motor
  como allowlist (`DnsEngine::set_allowlist`) y se recargan en caliente.
- **Respuestas grandes / TCP**: se pide al resolvedor con EDNS0 y el MTU del túnel se fija para no
  truncar respuestas normales; DNS sobre TCP del cliente hacia la dirección virtual **no se atiende**
  en este plan (limitación documentada en la app, como el DoH de terceros).
- **DNS privado estricto**: si `LinkProperties` indica DNS privado con nombre de servidor activo, la
  app avisa en la pantalla de inicio y en la notificación de que el filtro no se aplica.
- **Pausa**: no cierra el túnel. El hilo Rust pasa a modo **paso directo** (reenvía todo sin
  filtrar) hasta que vence la pausa o se reanuda. Así la pausa funciona igual con la «VPN siempre
  activa» del sistema y con «Bloquear conexiones sin VPN». (Decisión mía.)
- **Arranque**: receptor de `BOOT_COMPLETED` que reactiva el filtro si estaba activo; compatible
  con la «VPN siempre activa» del sistema. Si otra VPN toma el control (`onRevoke`), el filtro se
  marca apagado y la app lo dice.

### 6.4 «Que el motor no falle» en el filtro

- Todo punto de entrada JNI nuevo con `catch_unwind` y el mismo régimen que el Plan 3
  (`panic = "unwind"` obligatorio, `KorinException`, nada de pánico hacia la JVM).
- El bucle del filtro **captura los pánicos por paquete** (un paquete hostil se descarta, el bucle
  sigue) y el estado del hilo es consultable desde Kotlin.
- Si aun así el hilo termina de forma anómala, Kotlin lo **relanza** (hasta 3 veces en 10 min); si
  sigue fallando, **cierra la VPN** (para devolver internet) y notifica «La protección se ha
  detenido por un error». Nunca deja el túnel abierto sin nadie atendiéndolo. (Decisión mía,
  revisable.)
- **Con «Bloquear conexiones sin VPN» del sistema** (detectable con `VpnService.isLockdownEnabled`,
  Android 10+), cerrar la VPN no devuelve internet. **Decisión del usuario (opción b):** en ese modo,
  tras los 3 reintentos fallidos, se mantiene el túnel y se pasa a **paso directo de reserva** (todo
  se reenvía sin filtrar) y se avisa «La protección está detenida por un error; tienes internet sin
  filtrar». La reserva es una pieza **independiente del hilo del filtro** (no comparte el estado que
  ha fallado), mínima y también en Rust; su forma exacta la decide el Doctor Rust. El escudo muestra
  el estado de error, nunca «Estás protegido».
- Pruebas obligatorias (Doctor Rust): propiedades y fuzzing del bucle con paquetes IP/UDP/DNS
  arbitrarios (incluidos truncados, fragmentados, IPv6, compresión DNS en bucle), cola de eventos
  llena, resolvedor que no responde, recarga durante tráfico; sin pánicos ni bloqueos.

### 6.5 Interfaz (dentro del estilo Aurora del Plan 3)

- **Inicio**: el escudo refleja el estado real (activo / en pausa / apagado / error / DNS privado);
  interruptor general; antigüedad de listas.
- **Interruptores por categoría** (decisión del usuario): anuncios, rastreadores, phishing y malware
  se activan y desactivan por separado desde las tarjetas de módulo. Por defecto, todo activo. Se
  pasan al hilo Rust y se recargan en caliente. Si phishing o malware están desactivados, el escudo
  **no** dice «Estás protegido» y avisa de qué falta; desactivar anuncios o rastreadores no cambia
  el escudo.
- **Registro**: bloqueos recientes (dominio, categoría, app, hora), filtro por categoría,
  «Permitir este dominio».
- **Excepciones**: lista con «Quitar».
- **Ajustes**: DNS de salida, actualización (Wi-Fi/siempre, actualizar ahora, última actualización
  y resultado).
- **Notificaciones**: canal permanente (prioridad baja) con «Pausar 15 min / 1 h / Hasta
  reactivar» y «Reanudar»; canal de avisos de peligro (prioridad alta) con «Permitir este dominio»,
  **como mucho un aviso por dominio cada 10 minutos**; permiso `POST_NOTIFICATIONS` pedido en
  contexto en Android 13+.
- Textos en **español e inglés**; accesibilidad y contraste como en el Plan 3.
- Navegación entre pantallas con la biblioteca de navegación de Compose u otra opción Apache-2.0
  (a decidir por quien construye, con visto bueno de licencia).

### 6.6 Datos y almacenamiento

- **Room**: eventos de bloqueo (**se borran solos a los 7 días**; decisión mía) y excepciones.
- **DataStore**: ajustes (filtro activo, pausa hasta, DNS de salida, modo de actualización).
- Listas: generaciones en `noBackupFilesDir` (§6.2).
- **Nada de esto entra en copias de seguridad ni en transferencias entre dispositivos**: se
  completan las reglas de extracción con secciones `<cloud-backup>` y `<device-transfer>` que
  excluyen todo, con prueba que falle si faltan (CRY-003).
- Inyección de dependencias manual (spec v1 §8.6 lo permite; sin Hilt).

### 6.7 APK de prueba

- Hoy cada compilación de prueba se firma con una clave de depuración distinta por runner, así que
  Android no deja instalar una encima de la anterior: el usuario tendría que desinstalar y perdería
  ajustes, excepciones y registro.
- Se añade una **variante de prueba** con:
  - identificador propio (`io.github.egt17baa.egtkorin.prueba`) y nombre visible «EgtKorin
    (prueba)», para que **nunca** pueda sustituir a la app publicada;
  - **clave de firma de prueba fija**, generada por el usuario y guardada en el gestor de contraseñas del titular y como secreto
    de GitHub en un entorno `prueba` restringido a `main` (mismo esquema que `release` y `lists`).
    Solo se firma en ejecuciones de `main`; en las ramas se sigue usando la clave de depuración
    efímera. (Decisión mía, revisable.)
- La variante «prueba» sale del tipo de compilación **release** (R8, no depurable): es la que el
  usuario usa a diario y la que pasa las comprobaciones de R8/JNI, permisos y prueba de extremo a
  extremo (firmada en CI con la clave efímera en las ramas). Si falta el secreto del entorno
  `prueba` en `main`, el job avisa y no sube APK firmada; no rompe el CI. (Decisión mía.)
- **Sin puertas traseras de prueba**: ninguna clave de prueba ni vía de carga de listas sin
  verificar entra en ninguna APK; las pruebas usan la instantánea real verificada.
- El artefacto se conserva **30 días** y lleva en el nombre el commit.
- `docs/android.md` explica cómo descargarlo e instalarlo desde el móvil.

### 6.8 CI y calidad

- **Primera tarea del plan: CI fiable.** Investigar con método por qué artefactos de Robolectric
  (`android-all-instrumented`, `nativeruntime-dist-compat`) y algún plugin se descargan de Maven
  Central pese a la caché de Gradle y los 7 reintentos (tres fallos 429 el 2026-12-06) y corregir la
  causa (no reintentar a ciegas).
- **Prueba de extremo a extremo en emulador** (API 26, 37.0 y 37.2 con 16 KB): conceder el permiso
  de VPN por `appops`, activar el filtro, resolver un dominio que esté en la instantánea real
  incluida en la APK (p. ej. de la lista propia `data/lists/ads.txt`) y comprobar
  `0.0.0.0`; resolver un dominio permitido y comprobar respuesta real o, si el emulador no tiene
  red, SERVFAIL controlado; parar el filtro y comprobar que el sistema vuelve a resolver.
- **Permisos fijados**: `aapt2 dump permissions` sobre la APK de release con la lista exacta
  esperada (sustituye la comprobación «sin `INTERNET`» de Final M4) y `allowBackup=false`.
- Las pruebas de la app se ejecutan en CI como hasta ahora (unitarias, Robolectric, lint, detekt,
  licencias).

### 6.9 Fuentes nuevas

- Cada fuente entra en `data/sources.json` y su compilación se prueba en Actions (el proxy de
  Claude no llega a todas, p. ej. Talos).
- Capacidades nuevas del flujo de listas, si hacen falta:
  - **restar una lista de otra** (durablenapkin − NorwegianList);
  - **zip con varios miembros por patrón** (Talos, `members: "*.txt"`), solo hashes.
- **Impacto de tamaño**: medir la APK (instantánea incluida) y el manifiesto con AdGuard; si la APK
  crece de forma desproporcionada, se informa al usuario antes de decidir.
- Validación previa a la firma en el job `sign` (8b-review Minor 2): `korin` comprueba estructura,
  `format`, nombres y `generated_at` no futuro antes de firmar.

### 6.10 Pendientes que absorbe el Plan 4

De `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`:
- Requisitos de la app: varias claves públicas, `generated_at` futuro, antigüedad de listas,
  instantánea verificada.
- Optimización: nombres estables de `.kfl` (§6.2).
- CRY-003 (copias de seguridad), CRY-004 (anclar la instantánea de la APK), 8b-review Minor 2.
  CRY-004: `android/lists-snapshot.lock` se actualiza con un commit normal en la rama de trabajo
  (nunca un flujo que escriba en `main`); la instantánea envejece entre actualizaciones y el
  actualizador la renueva en el móvil. (Decisión mía.)
- RUST-M1, M3, M4, M7 (la interfaz JNI crece y conviene dejarla firme).
- Final M1 (prueba + `Log.w`), M3 (una sola instancia de `NativeLoader`), M4 (permisos, §6.8),
  M5 (entradas hostiles en el dispositivo), Final fix 2 Minor (volcar `getconf`/`smaps`).
- 8b-review Minor 5 (fijar emulador/imágenes) solo si la tarea de CI fiable lo necesita.

El resto de pendientes sigue para el Plan 5 o 6 (DEP-001 antes de la primera versión).

## 7. Decidido por el usuario (2026-12-06)

- Plan 4 = filtro usable a diario «con todo» (§2.3).
- Instalación por APK de prueba de GitHub Actions (§6.7), sin versión `v*`.
- Enfoque A: el motor Rust lleva el bucle del filtro (§6.1).
- Fuentes aprobadas y excepción AdGuard (§2.4); Phishing.Database sigue rechazada.
- Interruptores por categoría (§6.5).
- Con «Bloquear conexiones sin VPN», ante fallo repetido: paso directo de reserva con aviso (§6.4,
  opción b).
- Versión futura para Windows 11 en la hoja de ruta (spec v1 §3.1); el Plan 4 no ata el bucle del
  filtro a Android más de lo necesario, para poder reutilizarlo.

## 8. Decisiones mías (revisables)

- DNS de salida por defecto **Quad9** (sin filtros comerciales; bloquea malware por su cuenta).
- Bloqueo con `0.0.0.0` / `::` por defecto.
- Registro solo en el móvil, borrado a los 7 días, fuera de copias de seguridad.
- El filtro se reactiva al encender el móvil si estaba activo.
- Aviso de listas viejas a los 7 días.
- Como mucho un aviso de peligro por dominio cada 10 minutos.
- Ante fallo repetido del hilo: 3 reintentos en 10 min y después cerrar la VPN y avisar.
- Variante «prueba» con clave fija en entorno `prueba` solo en `main`.
- Inyección manual de dependencias; cliente HTTP de la plataforma.
- Pausa = paso directo dentro del túnel, no cerrar la VPN.
- APK «prueba» desde el tipo release; pruebas solo con la instantánea real, sin puertas traseras.
- `lists-snapshot.lock` actualizado por commit normal, sin flujos que escriban en `main`.

## 9. Queda para quien construye

- Direcciones de la interfaz y del DNS virtual; MTU; IPv6 sí/no en el túnel.
- Estructura del hilo y del bucle Rust (un hilo con sondeo o varios), formato de la cola de
  eventos y de la interfaz JNI nueva (mínima, tipos simples, documentada en `docs/formats.md`).
- Esquema de Room, claves de DataStore, nombres de canales de notificación.
- Mecanismo de nombres estables de listas (con el Doctor Rust).
- Diseño visual exacto de Registro, Excepciones y Ajustes dentro del estilo Aurora.
- Orden de las tareas, salvo que la de **CI fiable va primero**.
