# Pendientes del Plan 4 (revisión de seguridad de la Tarea 12)

Hallazgos de las auditorías de la Tarea 12 (`docs/superpowers/handoff/sdd-plan-4/auditorias/task-12-audit-*.md`) que
**no** se corrigen en la ronda de arreglos, con su motivo y el plan que los recoge. Los que sí se corrigieron
(CRY-007, 008, 009, 010, 012, 014, 015; I1, M1, M3, M4, M9 de Rust) no figuran aquí. Una línea por hallazgo:
ID, qué es, motivo del aplazamiento, plan de destino.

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
  **Obligatorio antes de la primera `v*`.** Plan 6.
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
- **CRY-008**: un puntero corrupto de forma permanente (no ocurre con el renombrado atómico y `fsync`) deja las
  actualizaciones en `STORAGE` hasta que el usuario borre los datos de la app; no se reinstala sola la instantánea para no
  reabrir el suelo anti-retroceso.
- **CRY-012**: la comprobación del motor compara secciones con la compilación normal y la `heap-stats` dentro del mismo
  job `build`; `test-tuning` se vigila con `cargo tree` (la característica solo entra por la auto-dependencia de
  desarrollo, que no participa en `cargo ndk build -p korin-jni`). Los pasos nuevos de `release.yml` solo se
  ejercitan en una ejecución real del flujo (ensayo con push a rama).
