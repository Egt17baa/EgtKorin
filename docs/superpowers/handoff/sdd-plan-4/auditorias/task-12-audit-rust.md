# Tarea 12 (Plan 4) — Auditoría Rust del túnel DNS, el motor y el puente JNI

Revisor: Doctor Rust PhD. Skills invocadas: `doctor-rust-phd:revisar-codigo-rust`, `doctor-rust-phd:unsafe-ffi`.
Modo: solo lectura (ningún fichero versionado modificado; compilaciones y fuzzing con `CARGO_TARGET_DIR`,
corpus y artefactos en `/tmp/claude-0/s/283620078314/scratchpad/t12/`).
Alcance: rango `f08445d..HEAD` (rama `claude/android-antimalware-app-mzchz4`), concretamente
`korin-core/src/tunnel/*` (config, edns, events, loop_, mod, passthrough, upstream), `korin-core/src/dns/*`,
`domain.rs`, `filter.rs` (carga KFL2), `manifest.rs`, y `korin-jni/src/{lib,api,heap}.rs`.

## Resumen

El código es sólido. `korin-core` y `korin-cli` son `#![forbid(unsafe_code)]`; en `korin-jni` el único
`unsafe` está acotado y cada uso lleva `// SAFETY:` correcto: los `#[unsafe(no_mangle)]` de los 12 puntos de entrada (13 con `jvm-test`), las dos
llamadas JNI crudas de medida (`GetStringLength`/`GetStringUTFLength`), `OwnedFd::from_raw_fd` y el
`unsafe impl GlobalAlloc` de `heap.rs`. Todos los puntos de entrada pasan por `entry()` (catch_unwind de `jni`
más el manejo de la política `ThrowKorinAndDefault`), y `#[cfg(panic = "abort")] compile_error!` protege el
invariante `panic = "unwind"` (cerraba el I2 de la Tarea 8). No encuentro UB, doble cierre ni fuga de descriptores, ni
desbordes o cortes fuera de rango alcanzables con paquetes hostiles, ni asignaciones sin tope guiadas por el
atacante en el camino de paquetes. El fuzzing ampliado (10 min x 5 objetivos, ~132 M ejecuciones en total) no produjo
ningún fallo.

El único hallazgo que merece prioridad es de disponibilidad en modo Operador (I1): no hay conmutación a
otro resolvedor cuando el primero no contesta.

Cuenta: **Crítico 0 · Importante 1 · Menor 10.**

## Resultado de herramientas

| Comprobación | Resultado |
|---|---|
| `cd core && cargo clippy --all-targets --all-features -- -D warnings` (toolchain 1.97) | Limpio, 0 avisos. |
| `cd core && cargo test --all-features` | Todo verde: cli 72; korin-core: lib 24, archive 15, axml 19, dns_engine 33, dns_packet 28, dns_response 20, exhaustion 34, filter 28, hashset 22, lists 12, manifest 19, scan 25, trackers 20, tunnel 26, tunnel_props 1; korin-jni: lib 1, alloc_caps 1, api 36, jvm 15 (JVM real), props 11. 0 fallos. |
| `cargo-fuzz` 0.13.x (binario del scratchpad) con `nightly` local (`cargo 1.102.0-nightly 2026-11-27`), ASan + libFuzzer, perfil release de `cargo fuzz build` | Compila y corre. CI fija `nightly-2026-12-06`; local es una nightly algo anterior (misma familia, sin diferencia de comportamiento relevante). |
| Miri | No aplicado: no hay `unsafe` propio con lógica (solo FFI JNI, que Miri no ejecuta, y el contador de `heap.rs`, que es un reenvío trivial a `System`). |

### Fuzzing ampliado (Plan 4: más de los 60 s del smoke)

Los 5 objetivos corrieron en paralelo (4 vCPU), 601 s cada uno (`-max_total_time=600`), con el corpus semilla de
`core/fuzz/corpus` donde existía. Binarios: `…/t12/target/x86_64-unknown-linux-gnu/release/<objetivo>`.

| Objetivo | Ejecuciones | Cobertura final (cov / ft / corpus) | Fallos |
|---|---|---|---|
| `tunnel_packet` | 10 232 498 | 783 / 1502 / 267 entradas (55 KB) | 0 |
| `jni_filter_config` | 12 746 572 | 1488 / 4844 / 1907 (99 KB) | 0 |
| `dns_parse` | 97 005 788 | 75 / 75 / 19 (saturado desde el primer minuto) | 0 |
| `dns_engine` | 11 054 701 | 289 / 298 / 23 | 0 |
| `jni_verify_manifest` | 1 021 723 | 1915 / 3837 / 910 (85 KB) | 0 |

Sin fallos ni timeouts: no hay reproductor que informar (`art/*` vacíos). `dns_parse` y `dns_engine` saturan
la cobertura muy pronto (parser pequeño y estricto). `jni_verify_manifest` es lento (1,7 k ejec/s, firma Ed25519 +
SHA-512 + serde) y es el que más ganaría con una ejecución más larga o un diccionario de manifiestos válidos. Nota: el
RSS subió a ~500 MB por proceso (cuarentena de ASan, no crecimiento del programa; el límite de libFuzzer, 2 GB, no
se alcanzó).

Limitación de la cobertura: ningún objetivo ejercita el estado de `Forwarder` (ver M8).

## Verificaciones positivas (sin hallazgo)

- **Paquetes hostiles** (`dns/packet.rs`): toda lectura va con `get`/`first_chunk`; las sumas `pos + 2`, `40 + payload`,
  `ihl + 8` están acotadas por la longitud real (64 bit); IPv4 exige `ihl>=20`, `total` entre `ihl+8` y `len`,
  rechaza fragmentos; IPv6 solo `next header = UDP`; `udp_len` entre 20 y lo disponible; nombre sin
  compresión, ≤255 bytes codificados, ≤63 por etiqueta, ASCII. Cualquier cosa inusual es `None`/REFUSED. Sin pánico posible.
- **EDNS0** (`tunnel/edns.rs`): `with_opt` solo si AN/NS/AR = 0; `strip_opt` limita nombres a 128 pasos, comprueba
  `end <= len`, rechaza OPT repetido, fuera de adicionales, con propietario no raíz o RCODE extendido; el bucle
  `an+ns` (hasta 131 070 iteraciones) termina en cuanto el registro se sale de la respuesta; `reply.len() - (end-start)` no
  puede desbordar (`end <= len`). Los reencuadres de la respuesta pasan después por `same_question` y `build_packet`.
- **Respuestas del upstream** (`dns/response.rs::wrap`): ID, QR, QDCOUNT=1 y pregunta idéntica (sin distinguir
  mayúsculas, DNS 0x20) o SERVFAIL; `build_packet` falla si la longitud no cabe en 16 bits. Un resolvedor malicioso
  puede dar contenido arbitrario, pero no corrupción de memoria ni gasto no acotado.
- **Rotación de sockets, tope de 512** (`upstream.rs`): `pending` ≤ 512 (expulsa el más antiguo con SERVFAIL),
  `order` se poda a `2*max+64`, IDs desde SipHash con clave aleatoria y 64 intentos, puerto de origen efímero nuevo cada
  100 consultas o 5 min, socket conectado (el kernel filtra otros orígenes). Invariantes documentadas coherentes con el
  catch_unwind del bucle; `order` se inserta antes que `pending`.
- **Cola de eventos** (`events.rs`): 1024, descarta y cuenta, drenaje acotado por `max.min(1024)`; JSON de eventos con
  dominio ya normalizado.
- **Respuestas de bloqueo**: `0.0.0.0`/`::` (A/AAAA, otros tipos NOERROR vacío) o NXDOMAIN; eco de pregunta con su
  mayúscula original; ID/opcode/RD/CD; TTL 300.
- **Ciclo de vida de hilos** (`loop_.rs`): `stop` + `eventfd` + `join` en `Drop`; el bucle solo bloquea en `poll`
  (≤1 min, o hasta el siguiente vencimiento); `guard` por paquete/ráfaga/barrido, con recuperación (`evict_oldest`,
  `fail_slot`) para no girar en vacío; `thread_main` captura todo y fija `Failed`. Escrituras al tun no bloqueantes.
- **Orden de bloqueos**: registro → {`update`, `events`}; el hilo del filtro nunca toma el registro; `filter_stop` hace
  `join` fuera del bloqueo; `filter_update` carga las listas fuera del bloqueo. No hay inversión posible.
- **Descriptor del tun** (`lib.rs:456-467`, `api.rs` registro): `take_tun_fd` es lo primero que ocurre dentro del
  cuerpo, antes de leer ningún argumento; `fd<0` se rechaza sin cerrar nada; cada error posterior suelta el `OwnedFd`
  (cierra una vez); en `spawn`, si falla `ioctl_fionbio`, `eventfd`, `Forwarder::new` o `thread::spawn` el `OwnedFd`
  se suelta; en éxito el hilo es el único dueño. `register` fallido suelta el handle (para el hilo y cierra el fd).
- **Configuración** (`api.rs`): `deny_unknown_fields` en las 3 estructuras; claves exactas
  `upstream/block_mode/categories/paused/lists/allow`; `bounded_vec` corta en el elemento 17 (upstream, lists) y
  10 001 (allow) sin acumular; 1 MiB comprobado en `GetStringLength` antes de copiar y otra vez en `parse_*`;
  `serde_json` limita la recursión a 128; rutas absolutas ≤4096; categoría duplicada rechazada. Mensajes de error
  recortados a 200 caracteres.
- **`nativeFilterUpdate`**: carga lo anterior fuera del bloqueo, revalida el id, y publica con `update`
  (todo-o-nada); un error deja el motor previo.
- **Códigos de estado**: 0/1/2 (`None` = parado = 1); ids monótonos nunca reutilizados: id desconocido es error y
  parado es idempotente.
- **`nativeVerifyManifest`**: orden manifiesto (≤1 MiB) → firma (64) → claves (1..8, 64 B cada una); la clave inválida se
  informa aunque otra verifique; JSON del manifiesto no llega a la UI.
- **`heap.rs`**: `unsafe impl GlobalAlloc` sano (reenvío 1:1 a `System`, contadores atómicos relajados, no asigna ni
  toca la memoria; `realloc` con fallo no cambia contadores). Solo bajo `heap-stats` y `target_os = "android"`.

## Hallazgos

### I1 — Sin conmutación por tiempo agotado entre resolvedores (Importante)

`upstream.rs:239-248` (`forward`) y doc de `config.rs:299`: las consultas van al primer resolvedor; los siguientes se
prueban **solo si el envío falla**. Un resolvedor que acepta el datagrama pero no contesta (router con DNS colgado,
resolvedor LAN caído, o uno malicioso que descarta) no provoca fallo de `send`.

Escenario: modo Operador, la red DHCP anuncia `192.168.1.1` (colgado) y `8.8.8.8`. Sin la app, el stub de Android
reintenta con el segundo servidor tras el tiempo de espera. Con el filtro, todas las consultas permitidas esperan 3 s y reciben SERVFAIL
(`expire`); el cliente solo conoce la dirección virtual del túnel y no tiene otra a la que recurrir. La navegación
queda inutilizable mientras el primer resolvedor siga caído, aunque haya un segundo anunciado. Un resolvedor LAN
malicioso consigue el mismo efecto sin ningún privilegio especial.

Corrección sugerida: al vencer una consulta, reintentarla una vez por el siguiente resolvedor de la lista (guardar
el `payload` o el `DnsQuery`/ctx y un contador de intentos en `Pending`) antes del SERVFAIL; o, más barato, marcar
un resolvedor como "sospechoso" tras N vencimientos seguidos sin ninguna respuesta y preferir el siguiente durante
unos segundos. Añadir una prueba en `tests/tunnel.rs` con dos resolvedores falsos, el primero mudo.

### M1 — `filter_update` devuelve `Ok` aunque la actualización no se aplique (Menor)

`loop_.rs:122-135` y `:295-307`; `api.rs:691-700`. Sobre un handle cuyo hilo ya acabó (`Failed`/`Stopped` sin
`nativeFilterStop`) `update` publica en el buzón, hace `wake` y devuelve `Ok`; nadie lo recoge y el motor nuevo
queda retenido hasta el `stop`. Si `handler.apply` entra en pánico (`let _ = guard(...)`, línea 306) la
actualización se pierde en silencio, y el JNI ya devolvió éxito. Resultado: la app cree que las listas nuevas o la
categoría activada están en vigor cuando siguen las anteriores (fallo "abierto" para una categoría recién activada).
Corrección: que `update` compruebe `status() == Running` y devuelva error en otro caso; opcionalmente un contador
de "actualizaciones aplicadas" que la app pueda leer, o fijar `FAILED` si `apply` falla.

### M2 — Crecimiento de sockets retirados bajo un upstream hostil (Menor)

`upstream.rs:130-197` (`alloc_slot`, `current`). Un slot retirado solo libera su socket cuando su `inflight`
llega a 0. Un resolvedor que contesta a 99 de cada 100 consultas deja 1 pendiente por socket durante 3 s; cada
100 consultas se abre otro. El tope práctico es el de `pending` (512): como mucho ~516 sockets (descriptores) vivos,
y solo con ~17 000 consultas/s locales. Está acotado pero no documentado, y el límite de descriptores por
proceso de Android antiguo es 1024. Además `send_on` con error duro (`:284`) hace `fail_slot` de todas las
consultas en vuelo de ese socket: un ICMP "puerto inalcanzable" de un host LAN hostil basta para devolver
SERVFAIL a las 100 consultas pendientes (equivalente a descartarlas; sin escalada). Corrección: limitar el número de
slots retirados (p. ej. 16) y, al llegar, fallar el slot más antiguo; documentar el tope.

### M3 — Validación de `upstream` permisiva (Menor)

`config.rs:344-364`. Solo rechaza no especificada, multicast y puerto ≠ 53. Admite `255.255.255.255`
(difusión: `send` falla con EACCES → `fail_slot` en cada consulta), `127.x`, `169.254.x`, y la propia dirección del
túnel (solo Kotlin la excluye, `VpnConfig.kt:83`). Un bucle hacia la dirección virtual haría que el filtro se
reenvíe a sí mismo (el socket del filtro está exento por `addDisallowedApplication`, así que en la práctica el
paquete se perdería en la red, no formaría un bucle). Corrección de defensa en profundidad: rechazar
difusión y `is_loopback`; el filtro podría recibir la dirección del túnel y rechazarla también.

### M4 — Carga de listas: pico de memoria y abortos por falta de memoria (Menor)

`config.rs:385` (`Vec::with_capacity(hint)` con hint ≤ 64 MiB), `filter.rs:213-217` (segunda copia
`Vec<u64>` desde los bytes), `api.rs:511` (`read_bounded` sin capacidad previa: la duplicación por `read_to_end`
llega a ~2x). Una lista firmada y válida en el tope de 64 MiB produce un pico de ~128 MiB por lista y hasta
~320 MiB con cuatro; durante `nativeFilterUpdate` conviven el motor viejo y el nuevo. En armeabi-v7a o con poca
RAM un `malloc` fallido **aborta** el proceso (el catch_unwind no lo cubre; ya lo dice la doc de `lib.rs`).
Las listas reales (pocos MB) no lo alcanzan. Corrección: `try_reserve_exact` en `read_list` y en `from_bytes`
(convertir en `TunnelError::ListIo`), y un tope agregado por motor (suma de las listas ≤ 128 MiB, p. ej.).

### M5 — Sin reintento sin EDNS ante FORMERR/NOTIMP (Menor, ya diferido)

`tunnel/edns.rs:47-56`; ya anotado en `progress.md` (Tarea 4). Un resolvedor LAN anticuado que responde FORMERR al
OPT añadido deja sin respuesta útil a los clientes sin EDNS. Bionic envía OPT por su cuenta, así que el efecto es
raro; no aplica con Quad9/Cloudflare. Si se implementa I1, el reintento puede cubrir ambos casos (segunda
tentativa sin OPT).

### M6 — Decisión de respuestas >512 B a clientes sin EDNS (Menor, documentado y aceptado)

`edns.rs` y `response.rs:198-200`. Sin cambios (decisión del plan). Dato a favor de la verificación en dispositivo
(Tarea 9): el túnel usa MTU ≥1280 y se envían ≤1232 B de carga útil; una respuesta mayor de un upstream hostil (hasta
65 507 B) se pasa tal cual y la pila la deja o la tira, solo afecta a esa consulta.

### M7 — Nombres con caracteres fuera de `[a-z0-9-_.]` reciben REFUSED (Menor)

`domain.rs:13-18` y `packet.rs:330-345`. Es fail-closed y consecuente con las listas, pero una consulta legítima con
bytes poco habituales (p. ej. `*`, `!`, o UTF-8 sin punycode) no llega al resolvedor. Sin impacto de seguridad;
conviene saberlo si aparecen quejas de "algún dominio no resuelve". También: el filtro examina solo la pregunta, no
los CNAME de la respuesta (cloaking de CNAME no se filtra): limitación de diseño, no del código.

### M8 — Hueco de cobertura de fuzzing sobre el estado del `Forwarder` (Menor)

`core/fuzz/fuzz_targets/tunnel_packet.rs` ejercita `classify`, `upstream_query`, `upstream_answer` y `servfail_ctx`
(sin hilos ni sockets), pero no `Forwarder::{forward,on_reply,expire,evict_oldest,fail_slot,set_upstreams,current}`,
que es donde viven los invariantes de rotación y de `order/pending/inflight` y el recuento `inflight` que puede
quedar desfasado tras un unwind (anotado en `progress.md`). Hoy solo lo cubren `tests/tunnel.rs` y
`tunnel_props.rs`. Propuesta: un objetivo `forwarder_ops` (feature `test-tuning` + función `pub` oculta) que lea una
secuencia de operaciones `{forward(pkt), reply(bytes), expire(dt), set_upstreams(...), fail_slot(i)}` y compruebe tras
cada una: `pending.len() <= max`, cada `Pending` tiene su par en `order`, y la suma de `inflight` por slot = `pending.len()`.
Con sockets reales sería ruidoso; basta una abstracción mínima del socket o `UdpSocket` a `127.0.0.1` con puerto efímero.

### M9 — `heap-stats`: sin barrera de compilación en release (Menor)

`lib.rs:98-100`, `heap.rs`, `Cargo.toml:19`. Hoy solo el APK de depuración activa la feature, pero nada la impide en
una compilación release/prueba (un contador global en cada `alloc` y `dealloc`). `shrank` puede desbordar hacia abajo si una
asignación anterior al contador se libera después (solo envuelve el contador; es estadística). Corrección:
`#[cfg(all(feature = "heap-stats", not(debug_assertions), not(test)))] compile_error!(...)` o comprobarlo en Gradle;
usar `saturating`-style (`fetch_update`) en `shrank` si se quiere evitar cifras absurdas.

### M10 — Detalles de endurecimiento menores (Menor)

- `lib.rs:365-374`: el tipo `JObjectArray<JString>` lo declara el código de Kotlin; `get_element` no comprueba que cada
  elemento sea realmente un `String` y `GetStringLength` sobre otro tipo sería UB. Solo alcanzable por reflexión en el
  mismo proceso (no es frontera de seguridad); basta una nota en la doc de seguridad o un `is_instance_of`.
- `loop_.rs:341-344`: dos `Vec` nuevos por vuelta del bucle y respuestas de hasta 64 KiB copiadas varias veces
  (`strip_opt` → `to_vec` → `build_packet`); no es un problema con ≤512 consultas, pero reutilizar los vectores quitaría
  asignaciones en el hilo caliente. Soltar el motor viejo en el hilo del filtro (`apply`, línea 460) puede retrasar el
  bucle unos ms con listas de 64 MiB (se podría devolver al hilo llamante).
- `UPSTREAM_SOCKET_QUERIES = 100` cuenta solo envíos correctos y la caducidad de 5 min se evalúa en `forward`: un
  socket sin tráfico no rota, lo cual es correcto, pero la doc podría decirlo.

## Plan de ejecuciones largas de fuzzing en CI (si se quiere repetir)

El job `fuzz-smoke` (`.github/workflows/core.yml:94-117`) usa `-max_total_time=60` fijo. Propuesta mínima: añadir
una entrada a `workflow_dispatch` y usarla.

```yaml
on:
  workflow_dispatch:
    inputs:
      fuzz_seconds:
        description: "Segundos por objetivo del fuzz (60 = smoke)"
        default: "60"
...
      - name: fuzz smoke
        env:
          FUZZ_SECONDS: ${{ github.event.inputs.fuzz_seconds || '60' }}
        run: |
          cd core/fuzz
          for t in dns_parse dns_engine ... tunnel_packet; do
            cargo "+$NIGHTLY" fuzz run "$t" -- -max_total_time="$FUZZ_SECONDS"
          done
```

Con 600 s y 13 objetivos son ~2,2 h de job (el límite de GitHub es 6 h; mejor una matriz por objetivo con
`strategy.matrix.target` y subir `core/fuzz/artifacts` con `actions/upload-artifact` si el job falla). Para el
cron semanal ya existente (`17 3 * * 1`) se podría usar 300 s.

## Orden de corrección sugerido

1. I1 (conmutación por tiempo agotado, con prueba de dos resolvedores).
2. M1 (que `update` informe de un filtro caído) y M4 (reservas fallibles).
3. M8 (objetivo de fuzz del `Forwarder`) y M2 (tope de slots retirados).
4. El resto, a conveniencia (M3, M9, M10).
