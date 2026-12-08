# Tarea 12 — Auditoría criptográfica y de seguridad (Plan 4: actualizador de listas, firmas y filtro DNS/VPN)

- Fecha: 2026-12-08. Revisor: `revisor-cripto` (fase 4 de `auditoria-cripto-android`). Solo lectura: no se ha modificado ningún fichero rastreado.
- Árbol revisado: `34c0b39` (HEAD), rango `f08445d..HEAD`, rama `claude/android-antimalware-app-mzchz4`.
- Alcance: `lists/` (`ListsDownloader`, `ListsUpdater`, `ListsStore`, `SignedManifest`, `ListsKeys`, `BundledLists`,
  `UpdateWorker`, `AndroidAssetSource`), verificación JNI (`korin-jni/src/api.rs::verify_manifest`, `manifest.rs`,
  `korin manifest check`), `scripts/fetch_snapshot.py`, `android/lists-snapshot.lock`, `scripts/check_apk_manifest.py`,
  `.github/workflows/{release,lists,android}.yml`, `docs/claves.md`; `filter/` completo (`EgtKorinVpnService`, `FilterRunner`,
  `FilterController`, `NotificationActionReceiver`, `BootReceiver`, `PrivateDnsMonitor`, `EventPump`, `Notifications`,
  `EngineConfig`, `VpnConfig`, `AllowListPolicy`), `data/`, `AndroidManifest.xml` (+ `src/debug`), `res/xml/*`,
  `android/app/build.gradle.kts`, `core/crates/korin-jni/Cargo.toml` y `korin-core/Cargo.toml` (features de prueba).
- Contexto leído, no auditado a fondo (lo cubre la revisión Rust): bucle DNS en `korin-core/src/tunnel/*`, `dns/response.rs`.
- Numeración: continúa la del informe de la Tarea 8 (CRY-001..006); los hallazgos de este informe empiezan en CRY-007.
  Los CRY-001, 002, 003, 004 y 005 de la Tarea 8 quedan comprobados como cerrados (ver «Seguimiento»).

## Resumen

| Severidad | Nº | IDs |
|---|---|---|
| Critical | 0 | — |
| Important | 1 | CRY-007 |
| Minor | 8 | CRY-008, CRY-009, CRY-010, CRY-011, CRY-012, CRY-013, CRY-014, CRY-015 |

La cadena de verificación es sólida: firma Ed25519 con separación de dominio sobre los mismos bytes que luego se
instalan, suelo anti-retroceso y techo de 48 h en el móvil y en el build, generación atómica con puntero escrito el último
y `fsync`, nombres de fichero fijados por patrón en tres sitios, HTTPS con redirecciones manuales a una lista cerrada, y
límites de tamaño aplicados mientras se lee. La superficie del VPN está bien cerrada (nada exportado, todos los
`PendingIntent` inmutables y explícitos, JSON del motor con escape y valores ya normalizados). El único hallazgo
Important es de **composición**: el estado instalado no lleva el conjunto de claves con el que se verificó, de modo que
la revocación de una clave (el control de recuperación que documenta `docs/claves.md` §1.9) no retira las listas ya
instaladas con ella.

---

## Hallazgos

### CRY-007 — Revocar una clave de listas no retira las listas ya instaladas con ella, y su `generated_at` puede bloquear al manifiesto nuevo hasta 48 h

- **Severidad:** Important (el único control de recuperación documentado no actúa sobre lo ya instalado). **Estado:** Confirmado (por lectura de código; el escenario exige una clave comprometida previa).
- **CVSS 3.1:** 5.0 — `CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:H/A:L` (PR:H = posesión de la clave de listas; el valor numérico es bajo porque la precondición es el compromiso de la clave, se clasifica Important por la función del control).
- **MASVS:** MASVS-CRYPTO-2 (gestión y revocación de claves), MASVS-STORAGE-1.
- **Ficheros:** `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/lists/ListsStore.kt:173-181` (`Pointer`/`encode`), `:219` (`MAGIC`),
  `lists/ListsUpdater.kt:176-186`, `lists/BundledLists.kt:56-66`, `lists/ListsKeys.kt:12`.

Evidencia:

```kotlin
// ListsUpdater.kt:176-183
val installed = store.installedGeneratedAtUnix()
...
installed != null && manifest.generatedAtUnix == installed && intact -> UpdateResult.UpToDate
installed != null && manifest.generatedAtUnix < installed -> abort(UpdateFailure.ROLLBACK)
manifest.generatedAtUnix > now + MAX_FUTURE_SECONDS -> abort(UpdateFailure.CLOCK_SKEW)
// BundledLists.kt:63
if (installed == null || installed < generatedAt || lost) {
```

El puntero solo guarda `generation`, `generated_at` y los nombres de lista (`MAGIC="egtkorin-lists 1"`); ni el identificador de
la clave, ni el conjunto de claves de confianza, ni nada que permita volver a verificar. Nadie reverifica lo instalado:
`nativeVerifyManifest` solo se llama en `ListsUpdater.kt:165` (manifiesto recién descargado) y `BundledLists.kt:130` (asset de la APK).

Por qué es un problema (escenario concreto, `docs/claves.md` §1.9):

1. Con la clave robada, el atacante publica en `lists-current` un manifiesto con listas malignas (p. ej. sin una familia de
   malware) y `generated_at = ahora + 47 h` (pasa el techo de 48 h, `ListsUpdater.kt:183`). Los móviles lo instalan y el puntero
   guarda ese suelo.
2. El propietario publica la app que revoca la clave (§1.9 paso 4: se retira el `.pub` de `data/keys`, y `ListsKeys` solo
   contiene la nueva). Al actualizarse, la app **no toca** las generaciones instaladas: siguen activas las listas del atacante.
3. `BundledLists.installInto` no las sustituye (la instantánea de la APK es anterior a `ahora + 47 h`: `installed < generatedAt` es falso)
   y el manifiesto legítimo, firmado con la clave nueva y fechado «ahora», se rechaza con `ROLLBACK` (`:182`) hasta que pase
   el reloj por el suelo envenenado. Ventana de hasta 47 h (más el periodo de 24 h del `UpdateWorker`) con listas del atacante activas; con
   `generated_at` normal, hasta el siguiente ciclo, pero igualmente sin retirar nada.
4. El texto de §1.9 paso 7 («poder recuperarse de ese estado con la versión nueva que revoca la clave») no se cumple: la
   versión nueva no sabe que el estado instalado se verificó con una clave retirada.

Corrección: guardar en el puntero una huella del conjunto de claves con el que se verificó y reverificar al arrancar si cambia.

```kotlin
// ListsKeys.kt
object ListsKeys {
    val PUBLIC_KEYS_HEX: List<String> = BuildConfig.LISTS_PUBLIC_KEYS_HEX.split(',')

    /** SHA-256 (hex) of the sorted key set: stored next to what was verified with it. */
    val FINGERPRINT: String by lazy {
        val d = java.security.MessageDigest.getInstance("SHA-256")
        d.update(PUBLIC_KEYS_HEX.sorted().joinToString("\n").toByteArray(Charsets.US_ASCII))
        d.digest().joinToString("") { "%02x".format(it) }
    }
}

// ListsStore.kt: Pointer gana `keys: String?` (línea `keys=<64 hex>`; MAGIC "egtkorin-lists 2").
// El lector acepta "egtkorin-lists 1" (keys = null) y "egtkorin-lists 2". commit() recibe ListsKeys.FINGERPRINT.
interface ListsStore {
    /** Fingerprint of the key set the active generation was verified with, or null (pointer v1 / none). */
    fun verifiedWithKeys(): String?
    /** Deletes the pointer and every generation: the next install starts from the bundled snapshot. */
    fun reset()
}

// ListsUpdater.kt, dentro del mutex, antes de bundled.installInto(store) (runOnce) y en installBundled():
private fun revalidateAgainstCurrentKeys() {
    val active = store.active() ?: return
    if (store.verifiedWithKeys() == ListsKeys.FINGERPRINT) return
    val dir = active.files.values.first().parentFile ?: return
    val ok = try {
        native.nativeVerifyManifest(
            ListsKeys.PUBLIC_KEYS_HEX.toTypedArray(),
            File(dir, ListFileNames.SIGNATURE).readBytes(),
            File(dir, ListFileNames.MANIFEST).readBytes(),
        )
        true
    } catch (_: KorinException) {
        false
    }
    if (ok) store.rewritePointerKeys(ListsKeys.FINGERPRINT) else store.reset() // reset: suelo y listas vuelven a la APK
}
```

Plan de migración de datos: el puntero v1 no tiene `keys`; el lector nuevo lo trata como «desconocido» y hace **una**
reverificación en el primer arranque tras actualizar (manifiesto y firma ya están guardados en la generación, `ListsUpdater.kt:215-216`).
Si verifica con las claves actuales se reescribe el puntero como v2 (mismo `generation`/`generated_at`/`list`), sin descargar nada.
Si no verifica, `reset()` borra puntero y generaciones y `installBundled()` instala la instantánea de la APK (suelo = su `generated_at`).
Una app antigua que lea un puntero v2 lo ve como «sin puntero válido» (decode estricto) y reinstala la instantánea: no hay pérdida de seguridad.
Añadir tests: puntero v1 + clave retirada ⇒ reset; puntero v1 + clave vigente ⇒ reescritura a v2; v2 con otra huella ⇒ reverificación.

---

### CRY-008 — Un fallo de lectura del puntero abre el suelo anti-retroceso y `stageDir()` borra la generación activa

- **Severidad:** Minor. **Estado:** Confirmado (fallo de robustez; el disparador es un error de E/S, no un atacante de red).
- **CVSS 3.1:** 3.7 — `CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:L`
- **MASVS:** MASVS-STORAGE-1, MASVS-RESILIENCE.
- **Ficheros:** `lists/ListsStore.kt:107-109`, `:163-169`; `lists/BundledLists.kt:63`.

```kotlin
// ListsStore.kt:107-109
val keep = readPointer()?.generation
...(it.name.startsWith(GEN_PREFIX) && it.name != keep)
// :168
null // missing (nothing installed yet), unreadable or too long: no valid pointer
```

Por qué: `readPointer()` no distingue «no existe» (primera ejecución) de «existe pero no se puede leer / está corrupto» (EIO, `EMFILE`, 
disco lleno que trunque `active.tmp` antes del renombrado en otra versión). Con puntero ilegible: (a) `installedGeneratedAtUnix()` devuelve
`null`, así que `BundledLists.installInto` (`:63`) sustituye el estado por la instantánea de la APK, que puede tener meses, y el suelo
baja a su fecha (un manifiesto antiguo repetido por un atacante de red volvería a aceptarse hasta la siguiente descarga); (b) `stageDir()`
calcula `keep = null` y `deleteRecursively()` **todas** las generaciones, incluida la activa; si esa ejecución falla después (red caída,
firma mala) el puntero (si vuelve a leerse) apunta a un directorio inexistente, `active()` es `null` y el filtro se queda sin listas
(sin bloqueo) hasta la siguiente actualización correcta. Es fallo abierto de un estado de seguridad por un error transitorio.

Corrección: distinguir ausencia de ilegibilidad y conservar lo que existe.

```kotlin
private sealed interface PointerRead { data object Missing : PointerRead; data object Unreadable : PointerRead; data class Ok(val p: Pointer) : PointerRead }
// stageDir(): si es Unreadable, no borrar ningún gen-* (solo stage-*).
// installedGeneratedAtUnix(): si es Unreadable, lanzar IOException ⇒ UpdateFailure.STORAGE en lugar de «sin suelo».
// BundledLists.installInto: con Unreadable no instalar (Failed(Invalid("pointer unreadable"))).
```

Migración: ninguna (mismo formato).

---

### CRY-009 — Acciones sensibles accesibles desde la pantalla de bloqueo, y dominio + app visibles en ella

- **Severidad:** Minor. **Estado:** Confirmado.
- **CVSS 3.1:** 2.4 — `CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`
- **MASVS:** MASVS-PLATFORM-1, MASVS-PRIVACY-1.
- **Ficheros:** `filter/Notifications.kt:81-82`, `:161-166` (acciones de pausa/reanudar sin autenticación), `:114` y `:180-182` (`setAuthenticationRequired` solo en API ≥ 31), `:62` (canal de alertas sin `lockscreenVisibility`).

```kotlin
// Notifications.kt:81-82
is FilterState.Active -> pauseActions().forEach(builder::addAction)   // action(title, intent)  -> authenticationRequired = false
// :180
if (authenticationRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) builder.setAuthenticationRequired(true)
```

Por qué:
- «Pausar 15 min / 1 h / hasta reactivar» (`NotificationActionReceiver.ACTION_PAUSE`) se ejecuta con el móvil bloqueado en todas las APIs: quien tenga el
  móvil en la mano un momento puede dejar la protección en pausa «hasta reactivar» (`UNTIL_REENABLED`), que no caduca. Solo «Permitir este dominio» pide
  desbloqueo (`:114`), y el comentario del código lo justifica para «desactivar» una defensa; la pausa indefinida es el mismo efecto sobre todos los dominios.
- En API 26-30 `setAuthenticationRequired` no existe: «Permitir este dominio» (que añade un dominio de phishing/malware a la lista de excepciones) también se ejecuta bloqueado.
- La alerta de peligro lleva el dominio bloqueado y el nombre de la app en `setContentText/BigTextStyle` sin `setVisibility(VISIBILITY_PRIVATE)` ni `setPublicVersion`; con el ajuste de pantalla bloqueada «mostrar todo»
  cualquiera ve qué app contactó con qué dominio de malware.

Corrección:

```kotlin
// alertBuilder(): .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(
//     Notification.Builder(ctx, CHANNEL_ALERTS).setSmallIcon(R.drawable.ic_notification)
//         .setContentTitle(ctx.getString(R.string.app_name)).build())
// createChannels(): alerts.lockscreenVisibility = Notification.VISIBILITY_PRIVATE; status.lockscreenVisibility = Notification.VISIBILITY_PRIVATE
// pauseActions(): action(title, intent, authenticationRequired = true)   // al menos la pausa indefinida
// action(): en API < 31 no incluir «Permitir este dominio» si KeyguardManager.isKeyguardLocked (y llevar al usuario a la app).
```

Migración: ninguna.

---

### CRY-010 — La retención de 7 días del registro de bloqueos solo se aplica mientras el filtro está en marcha, y no hay borrado manual

- **Severidad:** Minor. **Estado:** Confirmado.
- **CVSS 3.1:** 2.4 — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N`
- **MASVS:** MASVS-PRIVACY-3 (minimización/retención), MASVS-STORAGE-1.
- **Ficheros:** `filter/EventPump.kt:92`, `:106-110`; `data/BlockEventDao.kt` (sin `DELETE` global); única llamada a `deleteOlderThan`: `EventPump.kt:109`.

```kotlin
// EventPump.kt:92 (pump) -> purgeIfDue(nowMs) -> dao.deleteOlderThan(nowMs - BLOCK_EVENT_RETENTION_MS)
```

Por qué: `EventPump.pump` solo corre dentro de `EgtKorinVpnService.pumpEvents`. Si el usuario apaga el filtro (o el VPN lo
revoca otra app) y no lo vuelve a encender, las filas con dominio, UID y nombre de app siguen en `egtkorin.db` (y
`LogViewModel` las muestra) más de 7 días, sin límite. La promesa de «7 días» (spec §6.6, `Entities.kt:9`) es falsa en ese caso, y no hay botón de borrar
el registro. El dato queda protegido por el sandbox y excluido de copias, así que es privacidad, no fuga.

Corrección: purgar también al abrir la app y desde el `UpdateWorker`, y ofrecer «Borrar registro».

```kotlin
// BlockEventDao
@Query("DELETE FROM block_events") suspend fun deleteAll(): Int
// AppGraph.startListsMaintenance(): background.launch { db.blockEvents().deleteOlderThan(System.currentTimeMillis() - BLOCK_EVENT_RETENTION_MS) }
// UpdateWorker.doWork(): misma línea (corre cada 24 h aunque el filtro esté apagado).
// LogScreen: acción «Borrar registro» -> deleteAll()
```

Migración: ninguna (sin cambio de esquema).

---

### CRY-011 — El build verifica el snapshot con una sola clave (`lists.pub`) y la app confía en todas las de `data/keys/*.pub`; añadir una clave no tiene ningún control

- **Severidad:** Minor. **Estado:** Confirmado.
- **CVSS 3.1:** 2.5 — `CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:L/A:N`
- **MASVS:** MASVS-CRYPTO-2, MASVS-CODE.
- **Ficheros:** `android/app/build.gradle.kts:57-71` (todas las `.pub` a `BuildConfig`), `:286` y `:351`, `:390` (`fetch_snapshot.py --public data/keys/lists.pub`); `README.md:11` (solo publica `lists.pub`); no existe `CODEOWNERS`.

Por qué:
- `listsPublicKeysHex` toma **cualquier** `data/keys/*.pub` (1..8) y lo compila como firmante de confianza de todos los móviles. El README y los
  checks solo mencionan `lists.pub`: un `data/keys/otra.pub` añadido en un PR no rompe ningún check (la tarea `fetchListsSnapshot` sigue verificando con `lists.pub`) y pasa a ser un
  firmante válido en la siguiente APK. La Tarea 8 (CRY-005) propuso un `CODEOWNERS` y un check cruzado con el README; ninguno existe.
- Asimetría operativa en la rotación planificada (`docs/claves.md` §1.8): entre el paso 3 (commit con `lists.pub` nueva) y el 5 (primera publicación) el
  `lists-current` publicado está firmado con la clave antigua, y `fetchListsSnapshot` (solo `lists.pub`) falla: ninguna APK ni CI de rama se puede construir en esa ventana. Falla cerrado, pero la guía no lo advierte.

Corrección:

```python
# fetch_snapshot.py: --public repetible (o --public-dir data/keys); _verify_manifest prueba cada clave y exige que alguna verifique.
# build.gradle.kts: pasar todas las .pub (listsPublicKeysHex ya está calculado) en lugar de lists.pub.
# CI (android.yml, job build): fallar si el conjunto de claves de data/keys difiere de la lista fijada en README.md
#   (grep -F de cada hex) o de docs/claves.md; añadir .github/CODEOWNERS con data/keys/**, scripts/check_apk_cert.py, .github/workflows/**.
```

Migración: ninguna.

---

### CRY-012 — Las puertas de artefacto (permisos, componentes exportados, `allowBackup`) no están en `release.yml`, y ninguna comprueba que el `.so` no lleve `heap-stats` ni `test-tuning`

- **Severidad:** Minor (defensa en profundidad: hoy el aislamiento por source set y por resolver 3 es correcto). **Estado:** Confirmado.
- **CVSS 3.1:** 3.1 — `CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N`
- **MASVS:** MASVS-CODE-4, MASVS-RESILIENCE-4.
- **Ficheros:** `.github/workflows/android.yml:245` y `:697` (`check_apk_manifest.py`), `.github/workflows/release.yml:243-281` y `:403` (solo `check_apk_native.sh`),
  `android/app/build.gradle.kts:48-50`, `:124-133`, `:217-225`; `core/crates/korin-jni/Cargo.toml:17-20`, `core/crates/korin-core/Cargo.toml` (feature `test-tuning`).

Por qué:
- `scripts/check_apk_manifest.py` (permisos fijados en `expected-permissions.txt`, que además impide que `ACCESS_LOCAL_NETWORK` del manifiesto debug llegue a release o prueba) solo se ejecuta en `android.yml` sobre
  el commit, no sobre la APK firmada que publica `release.yml`. Un `v*` colocado sobre un commit cuyo `android.yml` falló publica igualmente (el control de `publish` solo comprueba que la
  etiqueta no se movió).
- La separación de `heap-stats` descansa en que `buildRustLibsHeapStats` escribe en otro directorio y solo el source set `debug` lo recoge (`:124-127`); `test-tuning`
  (puertos de resolvedor arbitrarios y tiempos cortos) solo se activa por la auto-dependencia de desarrollo de `korin-core`, que con `resolver = "3"` no entra en `cargo build -p korin-jni`. Ambas cosas son correctas hoy, pero
  nada comprueba el resultado: un cambio de `sourceSets` o un `--all-features` pondría el asignador contador o los atajos de prueba en el `.so` de release sin que falle ningún check
  (los métodos JNI `nativeHeapLiveBytes/TakePeakBytes` siempre existen y devuelven -1, `lib.rs:606-657`, así que ni siquiera la tabla de símbolos delata la diferencia).

Corrección:

```yaml
# release.yml, job verify-signed (y su gemelo dry-run), tras check_apk_native.sh:
- name: manifest gate and test-only code (signed APK)
  run: |
    python3 scripts/check_apk_manifest.py --aapt2 "$aapt2" --expected android/expected-permissions.txt \
      --package io.github.egt17baa.egtkorin "$RUNNER_TEMP"/signed/*.apk
    unzip -p "$RUNNER_TEMP"/signed/*.apk lib/arm64-v8a/libkorin_jni.so > "$RUNNER_TEMP/k.so"
    if strings -a "$RUNNER_TEMP/k.so" | grep -q 'heap::Counting\|korin_heap_stats'; then echo "::error::heap-stats in release"; exit 1; fi
# core: exportar una constante `pub static BUILD_FLAGS: &str` o un símbolo solo bajo cfg(feature = "heap-stats"/"test-tuning") para que el grep sea fiable.
```

Migración: ninguna.

---

### CRY-013 — El DNS de salida va en claro (UDP/53) y la app solo avisa del DNS privado *estricto*: activar el filtro rebaja el DNS cifrado automático y la interfaz no lo dice

- **Severidad:** Minor (limitación documentada en la especificación, `...v1-design.md:272` y `:283`, sin aviso al usuario en la app). **Estado:** Confirmado.
- **CVSS 3.1:** 3.1 — `CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N`
- **MASVS:** MASVS-NETWORK-1.
- **Ficheros:** `filter/EngineConfig.kt:139-140` (resolvedores `:53`), `filter/PrivateDnsMonitor.kt:30` (`privateDnsStrict = privateDnsActive && !privateDnsServerName.isNullOrEmpty()`), `core/crates/korin-core/src/tunnel/config.rs:139` (el motor exige puerto 53).

Por qué: con «DNS privado: Automático» y un resolvedor de red que soporte DoT (por ejemplo, el router o la Wi-Fi apuntan a 8.8.8.8/1.1.1.1), Android ya consulta con DoT.
Al activar el VPN, el sistema consulta a `10.111.222.1` (sin DoT, texto plano) y el motor reenvía a Quad9/Cloudflare/operador por UDP/53 sin cifrar: un
observador en la Wi-Fi ve todos los dominios y quien esté en la ruta puede falsificar respuestas (las comprobaciones de ID, pregunta y socket conectado de `wrap()` frenan solo al atacante fuera de la ruta). El monitor solo
detecta DNS privado *estricto*; el modo automático no genera aviso porque en la práctica no «se salta» el filtro, pero sí cambia la confidencialidad.

Corrección (sin cambiar el motor): texto explícito en el primer arranque del filtro y en Ajustes («Tus consultas DNS salen sin cifrar hacia <resolvedor>; si ya usabas DNS privado automático, ahora no lo estás usando»).
Cuando el motor soporte DoT/DoH (spec §8.3, versión posterior), `EngineConfig.upstreams` pasará a emitir `tls://host` y `validate_upstream` deberá admitir 853. Migración: ninguna.

---

### CRY-014 — El identificador de notificación y el `requestCode` de «Permitir este dominio» son 16 bits del `hashCode`: dos dominios bloqueados pueden pisarse

- **Severidad:** Minor. **Estado:** Confirmado.
- **CVSS 3.1:** 2.0 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L`
- **MASVS:** MASVS-PLATFORM-1.
- **Ficheros:** `filter/Notifications.kt:205` (`dangerId`), `filter/NotificationActionReceiver.kt:93` (`broadcast(ctx, notificationId, i)` con `FLAG_UPDATE_CURRENT`, `:58`).

```kotlin
fun dangerId(domain: String): Int = DANGER_ID_BASE + (domain.hashCode() and DANGER_ID_MASK)  // 65 536 valores
```

Por qué: dos dominios con el mismo `id` comparten notificación y `PendingIntent` (los extras no cuentan en `filterEquals`, y `FLAG_UPDATE_CURRENT` reescribe los del primero con los del segundo).
El resultado es coherente (la notificación mostrada coincide con el dominio que se permitirá, no hay confusión de dominio), pero la alerta de peligro del primero desaparece al llegar la del segundo y el usuario no se entera
de que se bloqueó el primero (queda solo en el registro). `String.hashCode` es predecible: una página con dos dominios de phishing de la lista puede elegirlos para suprimir una de las alertas. Con 100 dominios distintos en la ventana
la probabilidad de alguna colisión ronda el 7 %.

Corrección: id único con contador (`AtomicInteger`) + mapa dominio→id acotado (ya existe el límite de 256 en `DangerAlertGate`), o `Notification.setGroup`. Migración: ninguna.

---

### CRY-015 — Una redirección rechazada o un cambio de host de la CDN de GitHub se informa como `NETWORK` y se reintenta sin fin

- **Severidad:** Minor. **Estado:** Confirmado.
- **CVSS 3.1:** 3.1 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L`
- **MASVS:** MASVS-NETWORK-1, MASVS-RESILIENCE.
- **Ficheros:** `lists/ListsDownloader.kt:18-21`, `:55-59` (`redirectHosts` cerrada), `:127-143`; `lists/ListsUpdater.kt:274-283` (`network {}`), `lists/UpdateWorker.kt:91-93`.

```kotlin
// ListsUpdater.kt:281
} catch (_: IOException) { abort(UpdateFailure.NETWORK) }   // ForeignRedirectException es un IOException
// UpdateWorker.kt:91
if (result.reason == UpdateFailure.NETWORK || result.reason == UpdateFailure.STORAGE) Result.retry()
```

Por qué: la lista cerrada (`objects.githubusercontent.com`, `release-assets.githubusercontent.com`) es una buena defensa, pero si GitHub sirve los assets desde otro host
(ya ocurrió con la CDN de releases en el pasado) cada actualización falla como «sin red» y `WorkManager` reintenta con retroceso; el usuario ve un error de red genérico y la
única señal real es el aviso de listas antiguas a los 7 días. Tampoco se distingue de una MITM que fuerza una redirección (que debería quedar como evento de seguridad, no de red).

Corrección: `ForeignRedirectException` ⇒ nuevo `UpdateFailure.REDIRECT_REFUSED` (sin `retry`, con texto propio en Ajustes) y registrar en `safeLog` el host rechazado (es un host, no un dominio del usuario).
Migración: ninguna (enum solo en memoria).

---

## Seguimiento de la Tarea 8 (comprobado en este árbol)

| ID | Estado | Evidencia |
|---|---|---|
| CRY-001 (`lists.yml` firma desde cualquier rama) | Cerrado | `lists.yml:309` `environment: lists`, y `if:` con `github.ref == 'refs/heads/main'` en `sign` y `publish`; `docs/claves.md:8,63-65` |
| CRY-002 (`APK_*` sin entorno) | Cerrado en código | `release.yml:160` `environment: release`; falta confirmar en GitHub la regla de etiquetas `v*` (configuración, no verificable aquí) |
| CRY-003 (`data_extraction_rules` vacío) | Cerrado | `res/xml/data_extraction_rules.xml:8-31` con `cloud-backup` y `device-transfer`; `DataExtractionRulesTest` |
| CRY-004 (snapshot sin ancla) | Cerrado, con la regla pedida | `fetch_snapshot.py:191-207` (`_check_pin`), `android/lists-snapshot.lock`; `release.yml:460-470` escribe SHA-256 y `generated_at` del `manifest.json` de la APK firmada en las notas |
| CRY-005 (ancla como recurso `raw`, sin CODEOWNERS) | Parcial | Clave como `BuildConfig` (`ListsKeys.kt:12`), no resoluble en ejecución; CODEOWNERS y check cruzado con README siguen sin existir ⇒ CRY-011 |
| CRY-006 (acciones `@v4` sin fijar) | Cerrado | `lists.yml` usa SHA completos (`upload-artifact@cf430e0…`, `download-artifact@9000827…`) |

---

## Verificado y correcto (resumen razonado)

**Actualizador de listas**
- **Firma:** `nativeVerifyManifest(claves, sig, bytes)` verifica `MANIFEST_SIGNING_CONTEXT || bytes` con Ed25519 (`manifest.rs:172-190`) y parsea después los mismos bytes. En Kotlin se descarga una vez
  (`ListsUpdater.kt:160-165`) y los **mismos** `ByteArray` de manifiesto y firma se escriben en la generación (`:215-216`): sin TOCTOU entre verificar e instalar.
  Multiclave 1..8 con clave malformada = error (`api.rs:177-190`); firma de longitud ≠ 64 rechazada en Kotlin (`:162`) y en Rust.
- **Anti-retroceso y reloj (móvil):** `generated_at < instalado` ⇒ `ROLLBACK`; `== instalado` ⇒ `UpToDate` solo si la generación está íntegra (`intact`); `> ahora + 48 h` ⇒ `CLOCK_SKEW` (`:181-183`). Un reloj atrasado más de 48 h
  hace fallar las actualizaciones (cierra en falso, `Result.failure()` no reintenta; se recupera solo al corregirse el reloj). El suelo vive en el puntero, que está en `noBackupFilesDir` (`AppGraph.kt:73`) y fuera de backups.
- **Congelación:** `ListsAge.STALE_AFTER_SECONDS = 7 d` avisa en Inicio y en Ajustes (`HomeScreen.kt:148`, `SettingsScreen.kt:121`); un atacante que bloquee o repita manifiestos antiguos solo consigue el aviso.
- **Nombres y rutas:** nombre de lista = `<kind>-<16 hex del sha256>.<kfl|khs>` exigido en `SignedManifest.parseList` (`:50-51`), en `ListFileNames.kindOf` (`ListsStore.kt`), en `BundledLists.stageAndCommit` (`:219`) y en `HttpsListsDownloader` (`SAFE_NAME`, `:167`);
  `checkedStage` rechaza cualquier otro fichero en el stage. No hay `/`, `..` ni nombres ocultos.
- **Descargas:** HTTPS fijo (`UrlPolicy.RELEASE`), `instanceFollowRedirects = false`, redirecciones a mano (máx. 5) solo a `https`, sin `userInfo`, puerto 443 y dos hosts (`:45-49`); `Accept-Encoding: identity`, sin caché; límite por fichero enforzado
  **mientras se lee** (`copyBounded`, nunca pide más de `max+1`) y por `Content-Length`; plazo total de 5 min por fichero. Descarga parcial ⇒ el stage se borra (`install` `finally`). Tamaño y SHA-256 se
  comprueban sobre lo que hay en el stage, venga de la red o reutilizado (`:222-223`), y el motor carga cada lista antes de cambiar nada (`:226-228`).
- **Cambio atómico:** `commit` hace `fsync` de cada fichero, `move(stage→gen)` atómico, `fsync` de directorios y escribe el puntero el último (`tmp` + `fsync` + `ATOMIC_MOVE` + `fsync` del directorio, `ListsStore.kt:118-127`, `:153-160`);
  la generación anterior se conserva hasta la siguiente ejecución (`stageDir`) y el puntero decodifica en modo estricto. Los enlaces duros de `reuse()` apuntan a ficheros que nunca se modifican.
- **Mapeo de errores:** `UpdateAbort`, `local{}`/`network{}`/`engine{}` separan `STORAGE`, `NETWORK`, `TOO_LARGE`, `BAD_FILE`, `BAD_SIGNATURE` (por mensaje fijo `invalid manifest JSON`, `docs/formats.md`); cualquier otra excepción, incluido `OutOfMemoryError`, acaba en `Failed(STORAGE)` sin tocar lo activo.
  `onListsChanged` no puede deshacer ni ocultar una conmutación ya hecha (`:146-155`).
- **Build (`fetch_snapshot.py`):** regla CRY-004 correcta: `generated_at ≤ ahora + 48 h`; `< suelo` ⇒ error; `== suelo` ⇒ mismo SHA-256 (`:196-207`); formato exacto por regex antes de `strptime`; lock parseado en modo estricto (solo dos claves, ASCII, ≤ 4 KiB);
  `--write-lock` nunca baja el suelo y escribe de forma atómica con `fsync`; la verificación de firma ocurre antes de leer el JSON (`:301-303`); la estructura se revalida (`_entries`, `FILE_RE`, `RESERVED`, tamaño ≤ 64 MiB); salida solo tras pasar todo (`_publish`).
- **`korin manifest check`** (`main.rs:433-486`) rechaza `exclude`, ids ≠ kind, nombres que no casan con el hash y `generated_at` futuro, y se ejecuta antes de firmar tanto en el ensayo como en el job `sign` (`lists.yml` líneas añadidas).
- **Reutilización de ficheros previos en `lists.yml`:** solo nombres que cumplen `^(ads|trackers|phishing|malware)-[0-9a-f]{16}\.kfl$`, que casan con su sha256, ≤ 64 MiB y subidos con ese tamaño; `korin` vuelve a comprobar tamaño y hash; fallo = aviso, nunca firma ni publicación de datos sin verificar.
- **Notas de la release** (`release.yml:460-470`): lee `assets/lists/manifest.json` de la APK **firmada**, valida con regex el SHA-256 (64 hex) y `generated_at` antes de usarlos, `set -euo pipefail` hace fallar el paso si Python falla, y el texto sale por `printf '%s'` (sin inyección). La indentación del `python3 -c` multilínea queda en columna 0 tras quitar la sangría del bloque YAML.

**Firmas de las variantes y secretos de CI**
- `prueba-sign-main` solo en `push` a `main` (`android.yml:716`), con `environment: prueba`; es el único job que referencia `PRUEBA_*`. Solo se pasa a un paso previo un booleano por secreto (`secrets.X != ''`), nunca su valor (`:737-740`).
  Keystore con `umask 077` en `$RUNNER_TEMP`, contraseñas por `env:` (`-storepass:env`, `--ks-pass env:`), borrado con `if: always()`. Tras firmar comprueba que la APK verifica con la huella del certificado de prueba **y** que la puerta de la clave de release la rechaza (`:802-815`), de modo que un keystore de release pegado en `PRUEBA_*` falla.
- `prueba-sign-throwaway` en el resto de eventos: clave EC creada en el job, contraseña de `openssl rand` enmascarada con `::add-mask::`, validez 30 días, sin ningún secreto, mismas comprobaciones (`:830-904`). Los PR de forks no reciben secretos.
- La variante `prueba` hereda R8 y claves de `release`, `applicationIdSuffix=".prueba"` y no es depurable; el job comprueba por `aapt2 dump badging` paquete, `application-debuggable` ausente y nombre visible en todos los idiomas (`:663-692`), y pasa `check_apk_manifest.py` (permisos fijados, `allowBackup=false`, ningún componente exportado fuera de la lista revisada).
- `release.yml`: `sign` es el único job con `APK_*` (`environment: release`), `publish` sin secretos, acciones fijadas por SHA, `--verify-tag`, `gh release create` no reemplaza releases.

**Superficie del VPN**
- Manifiesto: `EgtKorinVpnService` `exported=false` con `BIND_VPN_SERVICE` (el sistema lo enlaza igualmente), `foregroundServiceType="specialUse"` con `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` y permiso `FOREGROUND_SERVICE_SPECIAL_USE`; `NotificationActionReceiver` y `BootReceiver` `exported=false`
  (los broadcasts de sistema llegan igualmente). Único componente propio exportado: `MainActivity` (launcher), que no lee extras del intent. `allowBackup=false` + reglas de extracción con `cloud-backup` y `device-transfer`.
- `PendingIntent`: todos `FLAG_IMMUTABLE` y con componente explícito (`NotificationActionReceiver.kt:58`, `Notifications.kt:191`, `EgtKorinVpnService.kt:226`); extras fijados por la app. Un tercero no puede inyectar acción ni dominio.
- `BootReceiver` solo actúa con `BOOT_COMPLETED`/`MY_PACKAGE_REPLACED`, con `filterEnabled` y consentimiento VPN vigente (`VpnService.prepare(app) == null`); ambos eventos están exentos de la restricción de FGS desde segundo plano y `specialUse` no está en la lista bloqueada de arranque de Android 15.
- «Permitir este dominio»: `setAuthenticationRequired(true)` en API ≥ 31 (límites de la rama < 31 y de la pausa en CRY-009); el dominio pasa por `DomainNames.normalize` y por `AllowedDomainDao.addIfFits` dentro de una transacción (`FilterController.kt:63-70`, `AllowedDomainDao.kt:43-51`), única vía de escritura (comprobado: pantallas y notificación usan `FilterCommands.allow`; `MainActivity` solo lee y borra).
  Topes: `MAX_ENTRIES = 10 000 − 256` y `MAX_BYTES = 768 KiB − 96 KiB`, coherentes con `EngineConfig.allow` (`take(MAX_ALLOW)` + `takeWhile` por bytes) y con `usage()` en SQL (`LENGTH+3`).
- **JSON del motor:** todo valor textual pasa por `quote()` (escapa `"`, `\` y controles < 0x20); los dominios de `allow` ya son `[a-z0-9-_.]` (≤ 253), las rutas de listas salen de `noBackupFilesDir/lists/gen-<hex>/…` y los resolvedores son constantes o `InetAddress.hostAddress` (sin `%scope`). No hay inyección. El lado Rust usa `deny_unknown_fields`, `bounded_vec` (16 / `MAX_ALLOW_ENTRIES`), 1..4 resolvedores unicast en el puerto 53 y rutas absolutas ≤ `MAX_PATH_BYTES`.
- **DNS de salida:** Quad9 `9.9.9.9`, `149.112.112.112`, `2620:fe::fe`; Cloudflare `1.1.1.1`, `1.0.0.1`, `2606:4700:4700::1111` (`EngineConfig.kt:139-140`, exactamente las listas de la especificación). «Operador» filtra dirección del túnel, no especificada, loopback, link-local y multicast, máx. 4, y cae a Quad9 con indicador visible (`operatorFallback`).
- **Sinkhole:** `block_mode:"zero"` ⇒ `A → 0.0.0.0`, `AAAA → ::`, **cualquier otro tipo (HTTPS/SVCB, TXT…) ⇒ NODATA sin respuesta** (`response.rs:163-172`), así que no se filtran `ipv4hint` de registros HTTPS de un dominio bloqueado. TTL 300 s: una excepción recién añadida puede tardar hasta 5 min en verse en cachés de cliente (usabilidad, no seguridad).
- **DNS privado:** `privateDnsStrict = isPrivateDnsActive && serverName != null` (API ≥ 28) activa `privateDnsBypass`, que cambia el escudo y la notificación de estado; el modo automático cae en claro hacia el DNS del VPN, así que no salta el filtro (ver CRY-013 para su efecto sobre la confidencialidad).
- **Ruta de fallo:** el túnel solo enruta las dos direcciones DNS virtuales (`VpnConfig.applyTo`), la app se excluye a sí misma (`addDisallowedApplication`) y no hay bucle; un fallo repetido cierra el túnel (DNS vuelve al sistema, con alerta) o, con «Bloquear conexiones sin VPN», pasa a pass-through con notificación (`FilterRunner.kt:230-237`): nunca queda el túnel abierto sin lector.
- **Datos guardados:** `block_events` (dominio, categoría, UID, nombre de app; sin IP ni consulta permitida), `allowed_domains` y ajustes en DataStore, todo excluido de nube y D2D; listas y suelo en `noBackupFilesDir`. Los logs (`safeLog`) llevan mensajes del motor (rutas, nunca dominios consultados).

**Artefactos de depuración**
- `ACCESS_LOCAL_NETWORK` solo en `src/debug/AndroidManifest.xml`; `android/expected-permissions.txt` fija el volcado exacto de permisos de release y prueba, y `check_apk_manifest.py` falla ante cualquiera nuevo (`android.yml:245`, `:697`).
- `heap-stats`: el `.so` con el asignador contador se genera con `--features heap-stats` en otro directorio y solo lo añade `sourceSets["debug"]` (`build.gradle.kts:124-133`); release y prueba usan `generatedJniLibs` (sin features). `#[global_allocator]` solo con `cfg(all(feature = "heap-stats", target_os = "android"))`.
- `jvm-test` (`nativeForcePanic`) está prohibida en Android por `compile_error!` (`lib.rs:84-88`); `test-tuning` de `korin-core` solo entra por su auto-dependencia de desarrollo, que con `resolver = "3"` no afecta a `cargo ndk build -p korin-jni`. (Falta la comprobación sobre el artefacto: CRY-012.)

---

## Observaciones sin severidad

- **«Operador» con DNS privado en API 37 (verificación pendiente en dispositivo).** La documentación de Android indica que el tráfico al servidor DNS de la propia red local (puerto 53) queda exento de la protección de red local, y la release no declara `ACCESS_LOCAL_NETWORK`.
  Todas las pruebas en emulador usan la APK debug, que sí lo declara y se lo concede (`E2e.kt:61-117`), así que la ausencia de EPERM en release con un router `192.168.x.x` como resolvedor no está probada (ya consta en `.superpowers/.../task-11-rereview-1.md:71`). Si fallara, «Operador» daría SERVFAIL en Android 17 con Wi-Fi doméstica.
- `ListsUpdater` trata «mismo `generated_at`» como `UpToDate` sin comparar contenido; la regla de «mismo `generated_at` ⇒ mismo SHA-256» solo existe en el build (`_check_pin`). Sin riesgo mientras el único firmante sea el flujo `lists.yml`, que estampa la fecha con `date -u` y publica una vez por ejecución.
- `BundledLists.installInto` no aplica el techo de 48 h (el de la APK lo garantiza el build con `_check_pin`); asimetría aceptable porque la instantánea ya está firmada por el paquete.
- `fetch_snapshot.py:_allowed` admite `http://127.0.0.1` también como destino de redirección en uso normal (existe para las pruebas con `--base-url`); el contenido se verifica de todos modos, pero conviene limitarlo a `--base-url` explícito.
- `verify` de hash en el stage se hace sobre los bytes en memoria; el motor releerá luego el fichero por ruta (`nativeValidateListFile` y el arranque del filtro) sin repetir el hash. Solo un proceso con el mismo UID podría intercalar un cambio, y ese atacante ya controla la app.
- La APK de release no es reproducible a partir de la etiqueta sola (el suelo del lock no fija el snapshot); las notas ahora registran SHA-256 y `generated_at`, pero un tercero necesita que esos ficheros sigan accesibles. Para reconstruirla, guardar el `manifest.json` y las listas como assets de la release de la app.

---

## Checklist completo (fase 4 + composición + alcance de la tarea)

| # | Punto | Estado |
|---|---|---|
| 1 | Claves en Android Keystore, no en código/recursos/prefs | No aplica (solo claves públicas; `BuildConfig.LISTS_PUBLIC_KEYS_HEX`, legítimo) |
| 2 | StrongBox con fallback | No aplica |
| 3 | `setUserAuthenticationRequired` / invalidación biométrica | No aplica a claves; autenticación de acciones de notificación: Hallazgo Confirmado (CRY-009) |
| 4 | Propósito mínimo / `setRandomizedEncryptionRequired` | No aplica |
| 5 | Claves BC fuera del Keystore envueltas | No aplica (no hay BouncyCastle) |
| 6 | Rotación y versión de clave junto al dato | Hallazgo Confirmado (CRY-007: el estado instalado no lleva la clave/huella con la que se verificó); la rotación planificada se comprobó en `docs/claves.md` §1.8 y en `build.gradle.kts` (1..8 claves) |
| 7 | Algoritmos prohibidos (ECB, DES, RC4, MD5, SHA-1, RSA PKCS1) | OK (Ed25519, SHA-256; el SHA-1 de Google solo como TOFU documentado en el SDK) |
| 8 | Preferidos (AES-GCM, ChaCha20-Poly1305, Ed25519) | OK (Ed25519 para firmas) |
| 9 | CBC sin MAC | No aplica |
| 10 | AES-GCM: IV 12 B único, IV del Keystore, tag 128, AAD | No aplica |
| 11 | `AEADBadTagException` tratada | No aplica |
| 12 | Aleatoriedad solo `SecureRandom` | OK (`SecureRandom` para el token de generación, `ListsStore.kt`; puertos de origen aleatorios del kernel y `getrandom` en el motor) |
| 13 | Derivación de claves (Argon2id/PBKDF2), sal | No aplica |
| 14 | Resultado de `verify()` comprobado | OK (excepción `KorinException` ⇒ `BAD_SIGNATURE`/`BAD_FILE`, nunca se instala) |
| 15 | ECDH / validación de curva | No aplica (Ed25519 rechaza claves débiles/no canónicas, `ed25519-compact`) |
| 16 | Comparación en tiempo constante | OK / no necesaria (hashes y huellas públicos) |
| 17 | BouncyCastle: proveedor, versión, mezcla con Keystore | No aplica |
| 18 | Higiene de memoria de secretos | No aplica en la app; en CI el secreto vive en variable de shell y fichero `0600`, se borra con `if: always()` |
| 19 | Qué se firma, separación de dominio, canonicalización | OK (`"EgtKorin manifest v1\0"` + bytes exactos; sin canonicalización) |
| 20 | Longitudes/tamaños (firma 64, manifiesto ≤ 1 MiB, lista ≤ 64 MiB, `Content-Length`) | OK (móvil, JNI, build) |
| 21 | Parseo de hex de clave y hashes | OK (`is_lower_hex`, `[0-9a-f]{64}` en Gradle y en `fetch_snapshot.py`) |
| 22 | Nombres de fichero / path traversal | OK (patrón por tipo y hash en cuatro sitios; `SAFE_NAME`; `checkedStage`) |
| 23 | Anclas de confianza y procedencia | Hallazgo Confirmado menor (CRY-011); resto OK |
| 24 | Puntos TOFU | OK documentados (`docs/claves.md`, `sdk-versions.properties`); clave de listas en `BuildConfig` |
| 25 | Anti-retroceso en dispositivo | OK (`ROLLBACK`, suelo en puntero); Hallazgos CRY-007 (revocación) y CRY-008 (fallo abierto si el puntero es ilegible) |
| 26 | Techo de fecha / reloj atrasado | OK (`CLOCK_SKEW` ≤ 48 h; reloj atrasado falla cerrado) |
| 27 | Anti-retroceso y techo en el build (regla CRY-004) | OK (`_check_pin`, lock con SHA-256, notas de release) |
| 28 | Generación atómica, puntero el último, `fsync` | OK |
| 29 | TOCTOU entre verificar e instalar | OK (mismos bytes; enlaces duros inmutables); ver observación sobre releer por ruta |
| 30 | Fallo cerrado; nunca «protegido» en error | OK en el actualizador; fallo abierto del estado por error de E/S (CRY-008) |
| 31 | Fallback silencioso a datos sin verificar | OK (no existe; el stage solo se promueve tras verificar y cargar cada lista) |
| 32 | HTTPS solamente, redirecciones, sin caché, tamaños | OK; diagnóstico de redirección rechazada: Hallazgo Confirmado (CRY-015) |
| 33 | Descargas parciales | OK (stage se borra; tamaño exacto y hash antes de promover) |
| 34 | Mapeo de errores a `UpdateFailure` | OK salvo CRY-015 |
| 35 | Secretos en CI: no impresos, ficheros `0600`, borrado | OK (`release.yml`, `lists.yml`, `android.yml` prueba) |
| 36 | Entornos de GitHub y ramas/etiquetas | OK en código (`lists`, `release`, `prueba`); la restricción por rama/etiqueta del entorno es configuración de GitHub, no verificable aquí |
| 37 | Clave de prueba distinta de la de release, comprobado en CI | OK |
| 38 | Acciones fijadas por SHA en jobs con secretos o escritura | OK |
| 39 | Componentes exportados / permisos / `PendingIntent` | OK (`FLAG_IMMUTABLE`, explícitos, `exported=false`) |
| 40 | FGS `specialUse` y arranque en segundo plano | OK |
| 41 | Acciones desde la pantalla de bloqueo | Hallazgo Confirmado (CRY-009) |
| 42 | Topes de la lista de excepciones en la única vía de escritura | OK |
| 43 | JSON del motor: inyección | OK |
| 44 | Elección de DNS (Quad9/Cloudflare/Operador) y sinkhole `0.0.0.0`/`::` | OK; transporte en claro: Hallazgo Confirmado (CRY-013) |
| 45 | Detección de DNS privado | OK (estricto); automático sin aviso (CRY-013) |
| 46 | Datos guardados, retención 7 días, backups excluidos | Retención: Hallazgo Confirmado (CRY-010); backups y D2D OK |
| 47 | Registro de dominios (privacidad) | OK (no se registran dominios en logcat; la alerta sí los muestra en pantalla bloqueada: CRY-009) |
| 48 | Notificaciones: colisiones de identificador | Hallazgo Confirmado (CRY-014) |
| 49 | Artefactos solo de depuración fuera de release/prueba | OK hoy (`ACCESS_LOCAL_NETWORK`, `heap-stats`, `jvm-test`, `test-tuning`); sin comprobación sobre el artefacto firmado: Hallazgo Confirmado (CRY-012) |
| 50 | Composición: IV que se reinicia / misma clave cifrar+MAC / claves BC sin envolver | No aplica |
| 51 | Composición: texto firmado sin versión de esquema | OK (`v1` en el contexto, `format: 1`, puntero `egtkorin-lists 1`) |
| 52 | Composición: estado sin la clave/versión con que se verificó | Hallazgo Confirmado (CRY-007) |
| 53 | Composición: fallback silencioso a almacenamiento en claro si falla el Keystore | No aplica (no hay Keystore) |
