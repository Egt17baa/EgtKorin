# Pendientes del Plan 4 (revisión de seguridad de la Tarea 12)

Hallazgos de las auditorías de la Tarea 12 (cripto, dependencias y Rust) que
**no** se corrigen en la ronda de arreglos, con su motivo y el plan que los recoge. Los que sí se corrigieron
(CRY-007, 008, 009, 010, 012, 014, 015; I1, M1, M3, M4, M9 de Rust) no figuran aquí. Una línea por hallazgo:
ID, qué es, motivo del aplazamiento, plan de destino. Los informes que se citan son papeles de trabajo y no están en
el árbol.

## Estado tras el Plan 5a

Lo que figura abajo como «Plan 5» se repartió así. El Plan 5 son ahora el 5a, el 5b y el 5c; lo que el 5a cerró lleva
su commit, y lo que queda tiene un plan en `docs/superpowers/plans/2026-12-09-pendientes-plan-5a.md`.

**Cerrado en el Plan 5a:**

- **Rust M2, M5, M7, M8 y M10 de la auditoría, y M8 de la revisión final** (el motor sustituido se libera fuera del
  bloqueo del registro): Tarea 14, `81ab0cf` y su ronda de arreglos `0deca83` (tope de 16 sockets retirados, reintento
  sin OPT, pruebas de caracterización de los nombres fuera de `[a-z0-9-_.]`, el objetivo `forwarder_ops`, el bucle sin
  reservas por turno y las frases de `docs/formats.md`).
- **M7 de la revisión final** (el actualizador cargaba cada lista entera en el montón de Java): 15c-1, `e6e23f6`
  (comprobación de las listas por ruta, sin pasar por el montón de Java).
- **N4** (`Starting` se volvía a mostrar en cada recarga sin devolución de llamada de red): 15c-2, `298af56`.
- **Rondas 2 y 3, `PrivateDnsMonitor`** (orden de publicación, `start()`, coste, pruebas y documentación): 15c-3,
  `0ce14c6`. Sigue abierto «Dos redes físicas del mismo transporte» (una heurística, sin API pública de redes
  subyacentes).
- **M11, caché de etiquetas de `EventPump`**: `EgtKorinVpnService` olvida las etiquetas al cambiar un paquete
  (`forgetLabels`, Plan 5a, Tarea 11, `d96f964`).

**Con plan:**

- **M9** (Room sin esquema exportado): el primer cambio de esquema ya ocurrió en el Plan 5a (`AppDatabase` versión 2,
  `exportSchema = false`, migración escrita a mano `MIGRATION_1_2`, `eed3202`);
  la especificación y el plan lo decidieron así a sabiendas (especificación §12 y el plan). El esquema sigue sin
  exportarse: **Plan 6**, junto a `exportSchema`.
- **Comprobación manual de M10** («siempre activa» y el bloqueo sin VPN, en un móvil): **Plan 6**.

**Cerrado en el Plan 5b:**

- **Restos de M10 de la revisión final:** la marca `revoked` y el arranque de «VPN siempre activa», y la prueba con
  hilos de verdad (`RestartRaceTest`, `restart_race_with_real_threads`), en `0d1f556` y `43f1fa0`; el relanzamiento,
  en `ab6725e`.
- **Restos de M11:** el aviso de DNS privado estricto se quita al perder la red, el fallo de los ajustes tiene su
  propio estado (`HomeState.settingsUnreadable`) y la redacción «en este proceso» ya no está (`ProcessWordingTest`), en
  `0d1f556`.

## Plan 5 (motor)

- **M2** — `core/crates/korin-core/src/tunnel/upstream.rs` (`alloc_slot`, `send_on`): los sockets retirados de un
  resolvedor hostil crecen hasta ~516 descriptores (tope práctico = `pending`, 512) y un ICMP «puerto inalcanzable»
  hace fallar las consultas en vuelo de ese socket. Acotado, sin escalada y solo a ~17 000 consultas/s locales; limitar
  los slots retirados (p. ej. 16) y documentar el tope. Plan 5.
- **M5** — `tunnel/edns.rs`: sin reintento sin EDNS ante FORMERR/NOTIMP de un resolvedor LAN anticuado. Raro (Bionic
  envía OPT por su cuenta; no aplica con Quad9/Cloudflare); el reintento sin OPT cabe sobre el reintento de I1. Plan 5.
- **M6** — respuestas > 512 B a clientes sin EDNS (hasta 1232 B sin TC): **aceptado** (decisión del plan: el túnel no
  atiende DNS sobre TCP). Solo se revisa si aparece un cliente real que lo rechace. Sin fecha.
- **M7** — `domain.rs`, `packet.rs`: nombres con bytes fuera de `[a-z0-9-_.]` reciben REFUSED (fail-closed, coherente con las
  listas); el filtro no mira los CNAME de la respuesta (limitación de diseño). Sin impacto de seguridad; tratarlo si
  llegan quejas de «un dominio no resuelve». Plan 5.
- **M8** — fuzzing del estado de `Forwarder`: objetivo `forwarder_ops` (feature `test-tuning` + función `pub` oculta)
  con la secuencia `{forward, reply, expire, set_upstreams, fail_slot}` y los invariantes de `order/pending/inflight`.
  Hoy lo cubren `tests/tunnel.rs` y `tunnel_props.rs`; el objetivo exige tocar la visibilidad del motor. Plan 5.
- **M10** — endurecimientos menores: `is_instance_of` (o nota) en `JObjectArray<JString>`, reutilizar los `Vec` del bucle
  caliente y soltar el motor viejo fuera del hilo del filtro, y documentar que `UPSTREAM_SOCKET_QUERIES` solo cuenta
  envíos correctos. Sin riesgo de seguridad. Plan 5.

## Plan 6 (publicación)

- **CRY-011** — `data/keys/*.pub` (cualquier `.pub` es firmante de confianza) y `lists.pub` único en el build:
  `CODEOWNERS` para `data/keys/**`, `scripts/check_apk_cert.py` y `.github/workflows/**`, comprobación cruzada del conjunto
  de claves de `data/keys` con `README.md` / `docs/claves.md`, y que `fetch_snapshot.py` acepte todas las claves
  (`--public` repetible) para no bloquear el build entre los pasos 3 y 5 de la rotación (§1.8). Necesita decidir el
  propietario de la revisión y tocar `fetch_snapshot.py`, Gradle y `android.yml`. Plan 6, antes de la primera versión.
- **CRY-013** — el DNS de salida va en claro (UDP/53) y el modo «DNS privado: Automático» pasa a no usarse al activar el
  filtro: texto explícito en el primer arranque del filtro, en Ajustes y en la política de privacidad (la redacta el
  abogado digital; titular Egt17baa). Limitación ya documentada en la spec v1 (§8.3: DoT/DoH en una versión posterior). Plan 6.
- **DEP-12-02 = DEP-001 (Plan 3)** — `android/gradle/verification-metadata.xml` con `verify-signatures=false` (sha256 TOFU):
  activar la verificación de firmas PGP con `trusted-keys` curadas o contrastar cada diff con una segunda fuente.
  **Obligatorio antes de la primera `v*`.** Plan 6. Decidido el 2027-01-01: ver DEP-001.
- Resto de la lista heredada del Plan 3 (`docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`, «Para el Plan 4+») sigue vigente.

## Cerrados o decididos sin cambio de código

- **DEP-12-03** — `guava 33.2.1-jre` (GHSA-xxph-c9ww-hj94): **solo classpath de compilación, no está en la APK.**
  Evidencia: el `.module` de `androidx.room:room-compiler-processing:2.8.5` en Google Maven declara
  `com.google.guava:guava requires 33.2.1-jre`, y llega por `ksp(libs.androidx.room.compiler)`; los `.module` de
  `room-runtime` y `room-runtime-android` 2.8.5 no declaran ninguna dependencia de `com.google.guava`; WorkManager solo
  trae `listenablefuture` (sin código); las configuraciones `ksp*` no extienden `releaseRuntimeClasspath`. No se pudo
  ejecutar `:app:dependencies` aquí (Maven Central 429); si se quiere la prueba en CI, añadir esa llamada con
  `--configuration releaseRuntimeClasspath` y fallar si aparece `com.google.guava:guava`. Riesgo práctico nulo (el
  procesador no deserializa datos no confiables). Se actualizará solo al subir Room/KSP.
- **DEP-12-01** — `libfuzzer-sys` (NCSA) en `core/fuzz`: decisión del usuario, aceptado solo para el crate de fuzzing,
  que no se distribuye (spec v1 §5).
- **DEP-12-04, 05, 06** — dependencias antiguas solo de build y duplicados normales de Gradle sin avisos en OSV; falta el
  chequeo automático de que `junit` no entra en `releaseRuntimeClasspath` (ya anotado como DEP-005 del Plan 3).

## Límites conocidos de esta ronda (Android)

- **CRY-009 en Android 8–11**: la plataforma no tiene `setAuthenticationRequired`; el receptor ignora «Permitir este
  dominio» con el teclado bloqueado y la alerta se queda (se abre en la app). No hay pantalla de confirmación propia, y
  las acciones de pausa de esas versiones no piden desbloqueo (la versión privada de la notificación oculta las
  acciones en pantallas de bloqueo seguras). Valorar una pantalla de confirmación en el Plan 6.
- **CRY-008**: ~~un puntero corrupto de forma permanente deja las actualizaciones en `STORAGE`~~. **Corregido en la
  ronda final (I7) y en la de seguimiento (N2)**: `recoverPointer` vuelve a verificar cada `gen-*` y nunca baja el
  suelo (el `generated_at` más reciente con manifiesto firmado válido): si la generación íntegra más reciente no lo
  alcanza, solo la repara una instantánea o una descarga al menos igual de reciente; si una generación no se puede
  leer, no se toca nada (`STORAGE`). Detalle exacto en `docs/android.md`. Límite que queda: hasta esa reparación el
  filtro no tiene listas instaladas (se ve como «Parcial»).
- **CRY-012**: la comprobación del motor compara secciones con la compilación normal y la `heap-stats` dentro del mismo
  job `build`; `test-tuning` se vigila con `cargo tree` (la característica solo entra por la auto-dependencia de
  desarrollo, que no participa en `cargo ndk build -p korin-jni`). Los pasos nuevos de `release.yml` solo se
  ejercitan en una ejecución real del flujo (ensayo con push a rama).

## Revisión final del Plan 4

Corregidos en la ronda final: I1, I2, I3, I4, I5 (prueba en el emulador; la verifica CI), I7, M1, M2, M3, M4, M5, M6.
Aplazados, con su motivo y destino:

- **I6** — la APK R8 (release/prueba), la única que instalará el usuario, nunca se ejecuta en un dispositivo. Motivo:
  necesita un job nuevo en `android.yml` que instale la APK prueba firmada con la clave efímera de rama, abra
  `MainActivity`, conceda la VPN con `appops`, encienda el filtro y compruebe en logcat que no hay `FATAL EXCEPTION`
  y que llega a `Active`; se aplazó por decisión del proyecto. **Plan 6, PUERTA OBLIGATORIA: antes de que el usuario instale
  cualquier APK.**
- **M7** — el actualizador carga cada lista entera en el montón de Java (`ListsUpdater`, hasta 64 MiB por copia). Motivo:
  la solución es un `nativeCheckListFile` por ruta, que cambia la API JNI del motor. Plan 5.
- **M8** — el motor sustituido se libera con el bloqueo del registro tomado (`korin-jni/src/api.rs`, `update`). Motivo:
  latencia, no seguridad; va con M10 de la auditoría Rust. Plan 5.
- **M9** — Room sin esquema exportado ni estrategia de migración (`data/AppDatabase.kt`). Motivo: sin efecto en la
  versión 1; el primer cambio de esquema ya ocurrió en el Plan 5a, con migración a mano y sin exportar el esquema
  (ver «Estado tras el Plan 5a»). Plan 6, junto a `exportSchema`.
- **M10** — restos de la re-revisión 2 de la Tarea 11: la marca `revoked` descarta un arranque posterior de «VPN siempre
  activa»; al modelo de `RestartRaceTest` le falta concurrencia real (la cola serie de I1 reduce lo que puede
  intercalarse, pero el modelo sigue siendo de un hilo); el relanzamiento depende del desvinculado. Motivo: pulido, sin
  riesgo de seguridad. **Cerrado en el Plan 5b** (`0d1f556`, `43f1fa0`, `ab6725e`); la comprobación manual de «siempre
  activa» y del bloqueo sin VPN en un móvil va en el
  Plan 6.
- **M11** — cosméticos de las Tareas 9 y 10: caché de etiquetas sin invalidar al actualizarse una app (`EventPump`),
  aviso de DNS privado estricto que se queda viejo sin red (`PrivateDnsMonitor`), `Unknown` en lugar de
  `Fallback`/`Error` cuando solo fallan los ajustes, redacción «en este proceso». Motivo: pulido. **Cerrado:** la caché
  en el Plan 5a (`d96f964`) y el resto en el Plan 5b (`0d1f556`).
- **Registro (7)** — ensayo de `release.yml` con push a una rama antes de la primera etiqueta `v*` (los pasos nuevos
  solo se ejercitan en una ejecución real del flujo). Motivo: exige crear una rama y ejecutar el flujo de publicación,
  fuera de esta ronda. Plan 6, antes de la primera `v*`.

## Ronda de seguimiento (`final-rereview.md`, 2026-12-08)

Corregidos: N1, N2, N3, N5, N6, N7, y los dos fallos de CI de 45215a2 (cola serie con el ámbito cancelado antes de
arrancar; «Operador» en Android 17, confirmado en la CI de 02762e3 en los emuladores 37.0 y 37.2). Aplazados:

- **N4** — en un dispositivo que nunca informa de la red VPN, cada recarga (categoría, cambio de red, listas) vuelve a
  mostrar `Starting` unos 2 s y vuelve a publicar la notificación (`FilterRunner.markApplied` → `publishWhenRouted`).
  Motivo: solo cosmético y solo en dispositivos sin la devolución de llamada; el arreglo (esperar solo en la primera
  publicación tras un arranque o reinicio) toca la máquina de estados de M3. Plan 5.
- **Modo estricto (opcional)** — fallar cerrado (sin DNS) durante las esperas de reinicio en vez del puente sin
  filtrar, como opción para quien usa «Bloquear conexiones sin VPN». Motivo: la política por defecto decidida por el
  usuario el 2026-12-08 es disponibilidad acotada y visible (`docs/android.md`, «Política ante fallos del motor»);
  el modo estricto necesita ajuste, texto e interfaz. Plan 6.


## Rondas de seguimiento 2 y 3 (`followup2-rereview.md`, `followup3-rereview.md`, 2026-12-08)

Corregidos: aviso de DNS privado estricto en Android 17 (la red por defecto que ve la app es su propia VPN), lectura
de `getOwnerUid` solo desde Android 11 (antes se llamaba en Android 10: riesgo de cierre), y el DNS de «Operador» que
se quedaba con el de la red anterior tras pasar de Wi-Fi a datos bajo la VPN. Aplazados al Plan 5 (menores, se
corrigen solos con el siguiente evento de red):

- **Orden de publicación** — `PrivateDnsMonitor` asigna el valor publicado fuera del cerrojo del rastreador; la lectura
  inicial de `start()` y una devolución de llamada pueden publicar en orden inverso. Arreglo: que el rastreador sea el
  único dueño del valor.
- **`start()`** — si `registerNetworkCallback` de las redes físicas falla, se salta la lectura inicial (bloques
  `contained` separados).
- **Coste** — cada evento de red física recorre `allNetworks` aunque la red por defecto sea física; comprobar antes el
  estado del rastreador.
- **Tests** — falta uno en el que compartir transporte gane a «validada», uno del rastreador con valor previo vacío, y
  la conexión de las devoluciones de llamada solo se prueba en el emulador.
- **Dos redes físicas del mismo transporte** — se elige la validada; heurística sin API pública de redes subyacentes.
- **Docs** — mencionar que el cambio de capacidades de la red por defecto también recalcula.
