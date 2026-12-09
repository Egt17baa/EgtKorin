# Tarea 17a-2 — Auditoría de seguridad Android (Plan 5a: antivirus de apps instaladas)

- Fecha: 2026-12-09. Revisor: `revisor-cripto` (fases 3 y 4 de `auditoria-cripto-android`, con el alcance de
  `director-decisions-8.md` §1 y §2 «17a-2»). Solo lectura: el único fichero escrito es este informe.
- Árbol revisado: `07b9451` (HEAD). Rango: `git diff b0a3915..07b9451 -- android` (`b0a3915` = commit anterior a la Tarea 1).
- Alcance: `AndroidManifest.xml`, `expected-permissions.txt`, `MainActivity.kt`, `apps/` completo (`AppIntents`, `AppAlerts`,
  `AlertPolicy`, `InstalledApps`, `KnownStores`, `SigningDigest`, `PackageChangeReceiver`, `PackageEvent`, `Rescore`, `RiskScorer`,
  `AppFacts`, `AppScanner` en las partes de escritura y re-puntuación, `AppScanWorker` en su notificación, `ScanRows`, `Trust`),
  `ui/apps/AppDetailScreen.kt`, `ui/apps/AppDetailViewModel.kt` (confiar / dejar de confiar), `data/AppScanEntities.kt`,
  `res/xml/{data_extraction_rules,full_backup_content}.xml`, `filter/{Notifications,NotificationActionReceiver,BootReceiver,EgtKorinVpnService}.kt`
  en lo que cambió o de lo que depende lo nuevo, `SafeLog.kt`, `scripts/build_e2e_target.sh`, `android/e2e-target/`, y los jobs
  `emulator` de `.github/workflows/android.yml` y los de subida de artefactos de `android.yml` y `release.yml`.
- Fuentes externas consultadas (solo públicas, solo nombres de paquete públicos en las peticiones): código fuente de AOSP en
  `android.googlesource.com` (etiquetas citadas en cada punto), boletines de seguridad de `source.android.com`, y búsqueda de código
  en GitHub restringida a las organizaciones `HMS-Core`, `XiaoMi` y `MiCode`.
- Numeración: continúa la de los informes de las Tareas 8 y 12 del Plan 4 (CRY-001..015); los hallazgos de este informe empiezan en CRY-016.

## Resumen

| Severidad | Nº | IDs |
|---|---|---|
| Critical | 0 | — |
| Important | 1 | CRY-016 |
| Minor | 4 | CRY-017, CRY-018, CRY-019, CRY-020 |

La superficie nueva está bien cerrada en lo que el plan pidió: ningún componente exportado nuevo (el `SystemForegroundService`
de WorkManager se fusiona con su `exported=false` y la puerta `check_apk_manifest.py` no cambió su lista), el receptor dinámico
se registra `RECEIVER_NOT_EXPORTED`, todos los `PendingIntent` son explícitos e inmutables, las dos acciones de `MainActivity`
validan acción, extra y `data` y no permiten más que abrir una ficha o el diálogo del sistema para una app que EgtKorin ya
marcó como malware conocido, la base de datos (incluidas `app_scan_results` y `trusted_apps`) y los DataStore quedan fuera de
copias en la nube y de transferencias entre dispositivos, y la APK objetivo de la Tarea 16 no puede llegar a ningún artefacto.

El único hallazgo Important es el que el director arrastró: **el origen de una app se decide por el nombre del instalador, y ese
nombre se puede falsificar por dos vías**. La primera, la ya conocida (un instalador que lleva el nombre de una tienda ausente).
La segunda la encontré al leer AOSP: en Android 8 a 12 (y en las primeras versiones de 13), cualquier app que pueda instalar
apps elige el nombre del instalador a través del instalador de paquetes del sistema, **incluso el de una Play Store presente y
de sistema**. La regla candidata («la tienda de un fabricante solo cuenta si el instalador es app de sistema») no cierra esta
segunda vía; doy la regla que escribiría y lo que cuesta.

---

## Hallazgos

### CRY-016 — El origen «tienda conocida» depende de un nombre de instalador falsificable; en Android 8–12 incluso con la tienda real presente

- **Severidad:** Important. **Estado:** Confirmado por lectura (código de la app y código fuente de AOSP); no ejecutado en ningún dispositivo.
- **CVSS 3.1:** 3.3 — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` (UI:R = el usuario confirma la instalación del dropper y la de
  la carga). El valor numérico es bajo porque mide un bypass de detección y no un acceso a datos; se clasifica Important porque
  anula la señal en la que se apoyan seis de las nueve reglas de riesgo.
- **MASVS:** MASVS-PLATFORM (confianza en datos de otra app), MASVS-RESILIENCE.
- **Ficheros:** `apps/InstalledApps.kt:151` (lectura), `:166-171` (decisión), `:242-248` (`installerOf`); `apps/KnownStores.kt:25-26`;
  `apps/RiskScorer.kt:100-112` (reglas que necesitan `UNKNOWN_SOURCE`), `:149`.

Evidencia (app):

```kotlin
// InstalledApps.kt:151, :166-171
val installer = read("installer") { Box(pm.installerOf(name)) }
...
origin =
    when {
        summary.system -> InstallOrigin.KNOWN_STORE
        installer == null -> InstallOrigin.UNREADABLE
        else -> KnownStores.originOf(installer.value)
    },
// InstalledApps.kt:242-248
getInstallSourceInfo(packageName).installingPackageName   // API 30+
getInstallerPackageName(packageName)                      // API 26-29
// KnownStores.kt:25-26
if (installer != null && installer in INSTALLERS) InstallOrigin.KNOWN_STORE else InstallOrigin.UNKNOWN
```

Qué consigue el atacante: que su app no tenga `UNKNOWN_SOURCE`. Sin esa razón no se alcanzan H2, H3, H4, M1, M3 ni M5
(`RiskScorer.kt:100-112`). Un troyano bancario típico (accesibilidad activa + SMS, sin superposición concedida) pasa de **HIGH por
H4 con alerta** a **M2 o LOW sin alerta**. El malware conocido por hash no se ve afectado (no depende del origen).

Tres vías, de la más a la menos importante:

1. **Extra `EXTRA_INSTALLER_PACKAGE_NAME` a través del instalador de paquetes del sistema (encontrada aquí).** El dropper (con
   `REQUEST_INSTALL_PACKAGES` concedido por el usuario) lanza `ACTION_INSTALL_PACKAGE` con `EXTRA_INSTALLER_PACKAGE_NAME =
   "com.android.vending"`. En AOSP:
   - `packages/PackageInstaller/.../InstallStart.java` copia el intent entero (`Intent nextActivity = new Intent(intent);`,
     leído en `android-10.0.0_r47` y `android-11.0.0_r1`) y no contiene ninguna comprobación del extra en `android-10.0.0_r47`,
     `android-11.0.0_r1`, `_r46`, `_r48`, `android-security-11.0.0_r75`, `android-12.0.0_r1`, `_r34`, `android-12.1.0_r27`,
     `android-security-12.0.0_r50` ni `android-13.0.0_r1`.
   - `InstallInstalling.java:139-140` (`android-10.0.0_r47`, `android-11.0.0_r1`, `_r48`, `android-12.0.0_r1`; `:143-144` en `android-13.0.0_r1`):
     `params.setInstallerPackageName(getIntent().getStringExtra(Intent.EXTRA_INSTALLER_PACKAGE_NAME));`
   - `PackageInstallerService.createSessionInternal` solo exige que el nombre pedido sea del llamador cuando el llamador **no**
     tiene `INSTALL_PACKAGES`; el instalador de paquetes del sistema sí lo tiene (`android-10.0.0_r47` líneas 485-489;
     `android-11.0.0_r1` líneas 519-540, que guarda el nombre pedido como `installingPackageName` y el instalador del sistema como
     `initiatingPackageName`). En Android 10 el cliente `PackageInstaller.createSession` usa `params.installerPackageName` como
     instalador (`core/java/android/content/pm/PackageInstaller.java:363-372`).
   - La corrección existe en `android-13.0.0_r50`, `android-13.0.0_r83` y `android-14.0.0_r1` (`InstallStart.java:135-146`: si el
     nombre no es el del llamador y este no tiene `INSTALL_PACKAGES`, «Invalid EXTRA_INSTALLER_PACKAGE_NAME», se quita el extra;
     marcador SafetyNet `236687884`). No la encontré en los boletines públicos de 2022-07 a 2023-10, así que no sé si los
     fabricantes la llevaron a 10–12 por parche de seguridad (**no comprobado**).
   - Consecuencia: en un teléfono con Android 8–12 **con la Play Store de sistema instalada**, la app instalada así figura como
     instalada por Play. La regla candidata (instalador = app de sistema) no lo impide: Play es app de sistema.
2. **Un dropper que lleva el nombre de paquete de una tienda ausente** (decisions-1, inquietud 3). Instalado él mismo desde fuera
   (y por tanto `UNKNOWN`), instala la carga con la API de sesiones; el instalador registrado es su propio nombre. Afecta a todas las
   versiones. Es lo normal, no la excepción: F-Droid y sus clientes faltan en casi todos los teléfonos, Amazon fuera de Fire, Galaxy
   Store fuera de Samsung, AppGallery fuera de Huawei, GetApps fuera de Xiaomi, y Play en ROMs sin Google. Desde `android-14.0.0_r1`
   (`PackageInstallerService.java:923-929`) el sistema exige que el instalador pedido esté instalado, lo que el dropper cumple.
3. **`adb shell pm install -i <nombre>`.** El shell puede fijar cualquier instalador (`android-11.0.0_r1`, comentario «adb installs can
   override the installingPackageName, but not the initiatingPackageName»). Exige depuración USB y acceso físico; se cita por
   completitud.

**Regla que escribiría (respuesta a la pregunta 1 del director):**

```kotlin
// InstalledApps: leer también la fuente que registra el sistema (API 30+, misma llamada getInstallSourceInfo que ya se hace).
// Sin permiso nuevo, sin dependencia nueva, sin función JNI nueva.
internal data class InstallSource(
    val installer: String?,            // installingPackageName / getInstallerPackageName
    val initiator: String?,            // API 30+: initiatingPackageName (lo fija el sistema con el uid que llamó)
    val initiatorSigner: String?,      // API 30+: SHA-256 de initiatingPackageSigningInfo (registrado al instalar)
    val installerIsSystem: Boolean?,   // FLAG_SYSTEM | FLAG_UPDATED_SYSTEM_APP del paquete instalador, si existe
)

fun originOf(s: InstallSource, sdk: Int): InstallOrigin {
    val name = s.installer ?: return InstallOrigin.UNKNOWN
    if (name !in KnownStores.INSTALLERS) return InstallOrigin.UNKNOWN
    if (sdk >= 30 && s.initiator != name) return InstallOrigin.UNKNOWN          // cierra las vías 1 y 3 en API 30+
    if (s.installerIsSystem == true) return InstallOrigin.KNOWN_STORE            // cierra la vía 2 para tiendas de fábrica
    val pin = KnownStores.SIGNERS[name]                                          // SHA-256 de fuente primaria, por tienda
    return if (sdk >= 30 && pin != null && s.initiatorSigner in pin) InstallOrigin.KNOWN_STORE else InstallOrigin.UNKNOWN
}
```

- En API 26–29 no hay ningún dato que el sistema registre por su cuenta: con esta regla, allí solo cuenta una tienda que sea app de
  sistema, y la vía 1 queda abierta (riesgo residual que hay que decir al usuario). En API 30–32 (y 33 sin el parche) la vía 1 se
  cierra con `initiator != installer`.
- **Coste en falsos «origen desconocido»:**
  - F-Droid y sus clientes (y Amazon fuera de Fire, Play en ROMs sin Google): siempre en API 26–29; en API 30+ salvo que se fije
    su certificado (`KnownStores.SIGNERS`, que exige una fuente primaria por tienda y mantenimiento si rotan claves). La regla
    candidata del director, sin la vía del certificado, los deja **siempre** en `UNKNOWN`.
  - Tiendas que instalen delegando en el diálogo del instalador de paquetes del sistema: su `initiatingPackageName` sería el del
    instalador del sistema y caerían a `UNKNOWN`. **No comprobado** qué tiendas lo hacen (F-Droid ha usado ambos métodos según la
    versión); exige un dispositivo con cada tienda.
  - Lo que cuesta un falso `UNKNOWN`: solo cambia el veredicto combinado con otra señal. Una app de F-Droid con accesibilidad
    activa pasa a MEDIUM (M1); con accesibilidad + SMS o acceso a notificaciones, a HIGH (H4); con administrador activo, a HIGH (H2);
    con superposición, a MEDIUM (M3). El resto no cambia.
- Si el director no quiere fijar certificados: la regla sin la penúltima línea (solo sistema + `initiator == installer`) es la más
  barata que cierra algo en API 30+; F-Droid y clientes pasan a `UNKNOWN` en todos los teléfonos donde no sean de sistema.

Plan de datos: no hay columna de origen (decisions-1, fila 9); la razón `UNKNOWN_SOURCE` vive en `reasons`. El cambio sube
veredictos, que la re-puntuación de cada `reconcile` escribe sola (la retención solo frena bajadas); no hace falta migración.

### CRY-017 — Las intenciones del sistema que lanza la ficha (y la del diálogo de desinstalación) son implícitas: otra app puede declararse para ellas

- **Severidad:** Minor. **Estado:** Sospechoso (lectura; no comprobado en un dispositivo con una segunda app que declare el filtro).
- **CVSS 3.1:** 2.5 — `CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`.
- **MASVS:** MASVS-PLATFORM-1.
- **Ficheros:** `apps/AppIntents.kt:41` (`ACTION_DELETE`), `:44-47` (`ACTION_APPLICATION_DETAILS_SETTINGS`), `:50`
  (`ACTION_ACCESSIBILITY_SETTINGS`), `:53` (`ACTION_SECURITY_SETTINGS`); se lanzan en `ui/apps/AppDetailScreen.kt:173`, `:179`, `:182`,
  `:184` y, la de desinstalar, en `AppIntents.kt:211` (desde una alerta); `MainActivity.kt:211` (`ACTION_APP_NOTIFICATION_SETTINGS`).

```kotlin
// AppIntents.kt:41
fun uninstall(packageName: String): Intent = Intent(Intent.ACTION_DELETE, packageUri(packageName))
```

Qué puede hacer un atacante: la app señalada (ya instalada) declara una actividad con `<action android:name="android.intent.action.DELETE"/>`
y `<data android:scheme="package"/>` (o con `ACCESSIBILITY_SETTINGS`). Al pulsar «Desinstalar» o «Ajustes de accesibilidad», Android
ofrece un selector con el instalador del sistema y la actividad del atacante, que puede llamarse «Desinstalar» y simular el borrado o
una pantalla de accesibilidad donde «apagar» no apaga nada. El usuario cree haber actuado. La ficha lo delataría después (la fila
sigue y el próximo análisis la vuelve a mostrar), por eso Minor. La prueba de emulador
`uninstall_intent_resolves_to_system_dialog` (`AppScanEndToEndTest.kt:165-189`) comprueba que hoy resuelve a una app de sistema y no a
un selector, pero en un emulador limpio, sin competidor.

Corrección (sin permiso nuevo, sin dependencia; `MATCH_SYSTEM_ONLY` existe desde API 24):

```kotlin
/** [intent] fijado a la actividad de sistema que lo atiende; null si solo lo atiende una app de terceros. */
fun systemOnly(pm: PackageManager, intent: Intent): Intent? {
    val match = pm.queryIntentActivities(intent, PackageManager.MATCH_SYSTEM_ONLY or PackageManager.MATCH_DEFAULT_ONLY)
        .firstOrNull() ?: return null
    return Intent(intent).setClassName(match.activityInfo.packageName, match.activityInfo.name)
}
```

Y que `launchContained` / `AlertRequestHandler.startDialog` usen `systemOnly(...)` (si es null: registrar y quedarse en la ficha, que
es lo que ya se hace con `ActivityNotFoundException`). Sin cambio de datos.

### CRY-018 — La etiqueta de la app (texto del autor) puede ser invisible o imitar otra app, y EgtKorin nunca muestra el nombre de paquete

- **Severidad:** Minor. **Estado:** Confirmado. La regla de limpieza se **ejecutó** replicada en `jshell` (Java 21) sobre entradas
  hostiles (no se ejecutó el código Kotlin de la app); el resto, por lectura.
- **CVSS 3.1:** 3.3 — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`.
- **MASVS:** MASVS-PLATFORM-3 (interfaz), MASVS-CODE-4 (validación de entrada).
- **Ficheros:** `apps/AlertPolicy.kt:63-71`, `:100-113`; título de la alerta `apps/AppAlerts.kt:135`, `:141`, `:148`; título de la ficha
  `ui/apps/AppDetailScreen.kt:46`; fila de la lista `ui/apps/AppListViewModel.kt:90`.

```kotlin
// AlertPolicy.kt:67, :113
val clean = oneLine(label).ifBlank { oneLine(packageName) }
private val HIDDEN = setOf(Character.CONTROL.toInt(), Character.FORMAT.toInt())
```

Resultado de la réplica (entrada → salida, ¿cae al nombre de paquete?):

| Entrada | Salida | Cae al paquete |
|---|---|---|
| `U+3164` (HANGUL FILLER, categoría Lo) | `U+3164` (se ve vacío) | No |
| `U+115F U+1160` (fillers, Lo) | igual | No |
| `U+2800 U+2800` (BRAILLE BLANK, So) | igual | No |
| `U+202E` + `gnp.exe` | `gnp.exe` (override quitado) | — |
| `Go U+200B ogle` | `Google` | — |
| `U+0413 oogle Play Services` (Г cirílica) | `Гoogle Play Services` | — |

Qué puede hacer un atacante: una app que coincide con la lista de malware conocido, o de riesgo alto, puede llamarse «Servicios de
Google Play» con una letra cirílica, «Ajustes», «EgtKorin», o tener una etiqueta que se ve vacía. La alerta dice «Malware conocido: »
seguido de nada o de un nombre de confianza, y ni la alerta, ni la ficha, ni la lista muestran el nombre de paquete en ningún sitio
(comprobado: `AppDetailScreen.kt:46` usa la etiqueta como título y `AboutCard` solo versión y fecha). El objetivo es que el usuario lo
tome por un falso positivo y no desinstale. El diálogo del sistema sí desinstala el paquete correcto: el daño es de engaño, no de acción.

Respuesta a la pregunta 5 del director:
- **Bidi y controles:** la regla quita Cc y Cf, que incluye overrides (`U+202A-202E`), aislados (`U+2066-2069`), marcas
  (`U+200E/F`, `U+061C`), anchos cero y etiquetas `U+E00xx`. Suficiente para eso. Aun así, una etiqueta RTL sin aislar puede
  reordenar lo que la rodea en otras plantillas; `android.text.BidiFormatter.unicodeWrap` (clase del framework, no dependencia) lo cierra.
- **40 puntos de código:** suficiente como límite de longitud; no protege contra imitación ni contra rellenos invisibles (tabla).
- **Nombres de fichero del match:** **son suficientes**, y no hace falta mostrar solo el hash. El nombre sale de la ruta que da
  `PackageManager` (`ScanRows.kt:62`): `base.apk` o `split_<nombre>.apk`, y AOSP solo acepta nombres de split con `[A-Za-z0-9_.]`
  (`PackageParser.validateName`, `android-10.0.0_r47` líneas 1636-1664 y 1698; nombre de fichero en `PackageInstallerSession.java:1614`).
  El hash se muestra entero (`apps_detail_known_file`), que es lo que permite verificar.

Corrección (sin permiso ni dependencia nuevos):

```kotlin
// AlertPolicy.label: una etiqueta sin ningún carácter visible cae al nombre de paquete.
private val FILLERS = setOf(0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800)
private fun visible(cp: Int) = cp !in FILLERS && (Character.isLetterOrDigit(cp) || Character.getType(cp) in SYMBOLS_AND_PUNCT)
val clean = oneLine(label).takeIf { s -> s.codePoints().anyMatch(::visible) } ?: oneLine(packageName)

// AppDetailScreen: el nombre de paquete (que el sistema valida, ASCII) bajo el título, siempre.
// AppAlerts.post: .setSubText(name) en la versión privada (la pública no cambia: CRY-009 sigue cumplido).
```

Sin cambio de datos (la etiqueta guardada es la cruda; la limpieza es de presentación).

### CRY-019 — Las banderas de `AppIntents.openApp` se pueden perder: comparte `PendingIntent` con el de la notificación del análisis y con el de configuración del VPN

- **Severidad:** Minor (funcional; ningún efecto de seguridad más allá de apilar una segunda actividad). **Estado:** Confirmado por
  lectura del código de la app y de AOSP (`android-14.0.0_r1`); no ejecutado.
- **CVSS 3.1:** no aplica (sin impacto de C/I/A).
- **MASVS:** MASVS-PLATFORM-1 (higiene de `PendingIntent`).
- **Ficheros:** `apps/AppIntents.kt:60-66`; `apps/AppScanWorker.kt:171-172`; `filter/EgtKorinVpnService.kt:280-281`.

```kotlin
// AppIntents.kt:60-66
PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java).addFlags(ACTIVITY_FLAGS),
    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
// AppScanWorker.kt:171-172
val app = Intent(context, MainActivity::class.java)
val open = PendingIntent.getActivity(context, 0, app, PendingIntent.FLAG_IMMUTABLE)
// EgtKorinVpnService.kt:280-281
PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
```

Por qué: el sistema identifica un `PendingIntent` por paquete, `requestCode`, `Intent.filterEquals` (acción, datos, tipo, componente,
categorías; **no las banderas del Intent**) y las banderas del `PendingIntent` tras quitar `NO_CREATE`, `CANCEL_CURRENT` y
`UPDATE_CURRENT` (`PendingIntentController.java:132-136`, `PendingIntentRecord.Key.equals`, en `android-14.0.0_r1`). Los tres coinciden.
`FLAG_UPDATE_CURRENT` solo sustituye los extras (`replaceExtras`, `PendingIntentController.java:144-146`). El que se cree primero, mientras
siga vivo, fija las banderas: si la notificación del análisis completo (o el túnel) existía antes, el toque del resumen de riesgo alto
o de las notificaciones del filtro abre `MainActivity` sin `CLEAR_TOP | SINGLE_TOP` y se apila una segunda instancia: lo que 15b-5 quiso
evitar. La prueba `notification_tap_reuses_the_open_activity` pasa cuando no hay otro registro previo.

Corrección: usar `AppIntents.openApp(context)` en `AppScanWorker.kt:172` y en `EgtKorinVpnService.kt:281` (una línea cada una), de modo
que el registro tenga siempre las mismas banderas. Sin cambio de datos.

### CRY-020 — «Confío en esta app» es un toque, sin confirmación ni defensa contra superposiciones, y una app puede abrir su propia ficha

- **Severidad:** Minor. **Estado:** Sospechoso (lectura; no se probó una superposición real).
- **CVSS 3.1:** 2.5 — `CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N` (AC:H por la superposición creíble que exige).
- **MASVS:** MASVS-PLATFORM-3 (tapjacking).
- **Ficheros:** `ui/apps/AppDetailViewModel.kt:187-196`; `ui/apps/AppDetailScreen.kt:166`; `apps/AppIntents.kt:85-100` (la acción
  `DETAILS` que cualquier app puede enviar: `MainActivity.kt:158-161`); no hay `filterTouchesWhenObscured` ni equivalente en la app
  (búsqueda de `obscured`, `HIDE_OVERLAY`: sin resultados).

Qué puede hacer un atacante: una app de riesgo alto con superposición concedida (es razón `OVERLAY`, y `SYSTEM_ALERT_WINDOW` la exime de
las restricciones de arranque de actividades en segundo plano) envía `io.github.egt17baa.egtkorin.apps.DETAILS` con su propio paquete,
y pinta una superposición **parcial** que tapa el veredicto con un texto falso («análisis terminado: pulsa Confío para cerrar») y deja
libre el botón. El bloqueo de toques no fiables de Android 12 no actúa si el toque no atraviesa la superposición. Un toque y su alerta se
cancela, deja de contar en «riesgo alto» y sus alertas siguientes quedan silenciadas mientras no cambie de firmante. El malware conocido
no se puede silenciar así (`AlertPolicy.kt:27`): por eso Minor. «Ya no confío» lo deshace.

Corrección:
- Un diálogo de confirmación que diga la consecuencia («No volverás a recibir avisos de riesgo de <paquete>»), con el nombre de paquete
  (CRY-018). Sin permiso nuevo.
- Rechazar el toque en «Confío» y en el diálogo si el evento llega con `MotionEvent.FLAG_WINDOW_IS_OBSCURED` o
  `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` (API 29+), con `Modifier.pointerInteropFilter`. Sin permiso nuevo.
- Alternativa más fuerte en API 31+: `window.setHideOverlayWindows(true)` en `MainActivity`. **Exige un permiso nuevo**,
  `android.permission.HIDE_OVERLAY_WINDOWS` (nivel normal), que cambiaría `expected-permissions.txt`.

Sin cambio de datos.

---

## Preguntas que arrastró el director

| # | Pregunta | Respuesta |
|---|---|---|
| 1 | Suplantación del nombre del instalador | Real y más amplia de lo previsto: CRY-016 (Important). La regla candidata cierra solo la vía 2 para tiendas de fábrica y no cierra la vía 1 (Android 8–12 con la tienda real). Regla propuesta y coste en CRY-016. Decide el director (decisions-8 §3). |
| 2 | Fuentes primarias de Huawei y Xiaomi | `com.huawei.appmarket`: código publicado por Huawei en la organización `HMS-Core` de GitHub, `hms-flutter-plugin/flutter-hms-ar/android/src/main/java/com/huawei/hms/plugin/ar/core/util/AREngineAvailability.java` (`HUAWEI_MARKET_NAME = "com.huawei.appmarket"`, con la acción `com.huawei.appmarket.intent.action.AppDetail`); lo mismo en `hms-react-native-plugin` y `hms-xamarin-bindings`. `com.xiaomi.market`: código en organizaciones de Xiaomi, `XiaoMi/MobileBench/app_list.py` (`"package": "com.xiaomi.market"`), `XiaoMi/mobilevlm` (`am start … -n com.xiaomi.market/…`) y `MiCode/patchrom_mx/MiuiHome/res/xml/default_workspace.xml` (favorito de MIUI con `launcher:packageName="com.xiaomi.market"`). Son código del fabricante, no documentación de producto; que esas organizaciones sean de Huawei y Xiaomi **no lo pude verificar aquí** (la API de organizaciones de GitHub está cerrada en esta sesión). `com.xiaomi.mipicks`: **ninguna fuente primaria** (búsqueda en `XiaoMi` y `MiCode` sin resultados; `global.developer.mi.com` y `dev.mi.com` sirven una SPA sin contenido legible). ⇒ `mipicks` es desviación abierta de spec §10; los otros dos, a juicio del director si el código del fabricante cuenta como fuente primaria. Los nombres se quedan (un nombre erróneo no casa con nada), con la salvedad de CRY-016: un nombre de tienda que no está en el teléfono es justo el que un dropper puede llevar. |
| 3 | Acciones de `MainActivity`, extra, `REQUEST_DELETE_PACKAGES`, los cuatro intents de la ficha | `requestOf` exige acción exacta, extra legible (`BadParcelable` contenido), nombre de paquete válido ≤ 255, `data == "package:<nombre>"` y no relanzado desde recientes (`AppIntents.kt:85-100`); el reinicio por configuración no lo repite (`MainActivity.kt:149`). Otra app puede: abrir la ficha de cualquier paquete (o la de «no instalada»), en bucle si quiere (molestia, nada más); y abrir el diálogo **del sistema** de desinstalar solo para una app que EgtKorin ya guarda como `KNOWN_MALWARE` y que no es administrador activo (`UninstallFlow.decide`, `AppIntents.kt:173-181`). No puede confiar, dejar de confiar, reanalizar ni desinstalar nada. Un efecto lateral sí: abrir la ficha de sí misma para CRY-020. `REQUEST_DELETE_PACKAGES` es permiso normal y solo permite pedir el diálogo del sistema; nada se desinstala sin confirmar allí; está en `expected-permissions.txt`. Los cuatro intents de la ficha (desinstalar, información de la app, accesibilidad, seguridad) llevan solo el paquete en `data`, ningún extra sensible, y se lanzan contenidos (`launchContained`); su defecto es ser implícitos: CRY-017. |
| 4 | `AppIntents.openApp` tras 15b-5 | En sí cumple: componente explícito (`MainActivity`), `FLAG_IMMUTABLE`, sin acción, `NEW_TASK | CLEAR_TOP | SINGLE_TOP`, `requestCode` 0 (`AppIntents.kt:60-66`); lo usan el resumen de riesgo alto y las dos notificaciones del filtro. Pero dos `PendingIntent` anteriores con la misma clave pueden imponerle sus banderas vacías: CRY-019. |
| 5 | Nombres de fichero saneados y etiqueta | Nombres de fichero: suficiente (ASCII por construcción en AOSP; hash entero visible); no hace falta mostrar solo el hash. Etiqueta: suficiente contra bidi y controles; no contra rellenos invisibles ni imitaciones, y falta el nombre de paquete como ancla: CRY-018. |
| 6 | D9 (sin alerta al quitar la confianza) y F4/D8 (sin alerta sin permiso de notificaciones) | **Costes aceptables, no defectos de seguridad.** D9: el usuario está en la ficha, ve «Riesgo alto» y sus razones; la app vuelve a contar en Inicio y en Apps al instante; ninguna información queda oculta. F4: sin permiso, Android descarta la notificación; el escudo (Amenaza), la pestaña Apps y la pista basada en `canPost()` (`AppsModuleState.kt:44`, `:122`) lo muestran al abrir la app, y la pista existe precisamente para que el usuario sepa que no habrá avisos en segundo plano. El riesgo residual (un malware conocido detectado en segundo plano en un Android 13+ sin permiso no avisa hasta abrir la app) debe ir al informe final al usuario, como ya está previsto. |
| 7 | La retención (15b-1) | **No**: la retención no puede mantener un veredicto bajo. Solo actúa cuando el nuevo veredicto es de nivel igual o menor (`Rescore.kt:93`) y conserva el guardado, que es el mayor; un veredicto mayor se escribe siempre. De los seis hechos (`Rescore.kt:97-109`), ninguna app de terceros puede volver **ilegible** ninguno: accesibilidad (`AccessibilityManager`), administradores (`DevicePolicyManager`) y oyentes de notificaciones (ajuste seguro que escribe el sistema) son listas globales del sistema, y una entrada mal formada se descarta sola (`mapNotNull`); la superposición falla (`SecurityException` de AppOps) por política de la versión, no por la app, y entonces cuenta «la pide»; el lanzador es `queryIntentActivities` sobre `ParceledListSlice`; el instalador se lee del sistema. Lo que sí puede influir una app es el **valor** de dos: `hiddenFromLauncher` (activar o desactivar su alias del lanzador; lo recoge la re-puntuación de cada `reconcile`, `AppScanner.kt:109-117`, `:530-547`) y el origen (CRY-016, que la re-puntuación no corrige). Queda, ya aceptado en decisions-1 inquietud 5, el primer análisis con un hecho ilegible: puntúa como ausente y no hay fila previa que retener. |
| 8 | Clave efímera, `scripts/build_e2e_target.sh`, APK objetivo | Confirmado que no alcanzan ningún artefacto de release: la APK se construye solo en el job `emulator` de `android.yml` (`:500-501`) en `$RUNNER_TEMP/e2e-target`, se instala con `adb` (`:555`) y **ninguna** subida de artefactos la incluye (`android.yml:291`, `:769`, `:890`, `:972` y `release.yml:162`, `:253`, `:397` suben solo `app-debug`, `app-prueba*` y `app-release*`); `release.yml` no la menciona. Gradle no la ve (`android/e2e-target` está fuera de `app/`, ningún `sourceSet` la añade). La clave: EC P-256, validez 1 día, almacén PKCS12 bajo `umask 077` en un `mktemp -d` que borra `trap … EXIT`, contraseña aleatoria pasada por variable de entorno (`-storepass:env`, `--ks-pass env:`) y `unset` después. El hash se inyecta en una lista propia de la prueba (`AppScanEndToEndTest.kt:318`), con un `AppScanner` construido en la prueba: el código de `main` no tiene ningún gancho de inyección. |

---

## Verificado y correcto (resumen razonado)

- **Permisos nuevos:** solo `QUERY_ALL_PACKAGES` y `REQUEST_DELETE_PACKAGES` (`AndroidManifest.xml:23-29`), ambos fijados en
  `expected-permissions.txt:16-17`. `INTERNET` sigue siendo solo del actualizador de listas: el único código de red de la app es
  `lists/ListsDownloader.kt` (búsqueda de `HttpURLConnection`, `URL(`, `Socket(`, `openConnection`), así que la lista de apps no sale
  del teléfono por ningún camino de código.
- **Componentes:** nada exportado nuevo; `SystemForegroundService` con `tools:node="merge"` y tipo `specialUse` + subtipo; la lista
  permitida de `check_apk_manifest.py:26-35` no cambió, de modo que si la fusión lo exportara, CI fallaría (la ejecución de la puerta no
  se hizo aquí).
- **Receptor dinámico:** `ContextCompat.registerReceiver(..., RECEIVER_NOT_EXPORTED)` (`PackageChangeReceiver.kt:51`); en API < 33 lo
  protege el permiso de firma `${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`, que está en `expected-permissions.txt`. Solo
  `PACKAGE_ADDED/REPLACED/FULLY_REMOVED` con esquema `package` (difusiones protegidas del sistema); `onReceive` no hace E/S y contiene sus
  excepciones; se registra y se quita con el servicio VPN (`EgtKorinVpnService.kt:228`, `:234`).
- **`PendingIntent`:** todos `FLAG_IMMUTABLE` y con componente explícito (`AppIntents.kt:60-66`, `:106-123`, `AppScanWorker.kt:172`,
  `EgtKorinVpnService.kt:281`, `NotificationActionReceiver.kt:68`, `:115`). «Ver detalles» y «Desinstalar» se distinguen por acción y
  `data` (`filterEquals`), no se pisan entre paquetes. Las acciones de las alertas exigen desbloqueo en API 31+
  (`AppAlerts.kt:223`), y la versión pública de la pantalla de bloqueo no dice etiqueta, paquete, razón ni acción (`AppAlerts.kt:205-211`);
  canal con `VISIBILITY_PRIVATE` (`:68`).
- **Notificación del análisis:** nunca nombra una app (`AppScanWorker.kt:160-163`).
- **Copias de seguridad:** `allowBackup=false` y exclusión de todos los dominios en `cloud-backup`, `device-transfer` y
  `full-backup-content`; `app_scan_results` y `trusted_apps` viven en la misma base de Room (dominio `database`), el cursor de análisis en
  su DataStore (dominio `file`), las listas en `noBackupFilesDir`. Nada nuevo sale del dispositivo.
- **Huella del firmante:** SHA-256 del certificado **más antiguo** del linaje en API 28+ con un firmante (`SigningDigest.kt`), que un
  atacante no puede reclamar sin la clave antigua (el linaje v3 exige la firma de cada clave anterior); varios firmantes: todos,
  ordenados; API 26–27: `GET_SIGNATURES` (el fallo «Fake ID» es de 4.x, por debajo de `minSdk` 26). Formato hexadecimal correcto para
  bytes negativos (`"%02x".format(Byte)` suma 2⁸). La confianza exige fila, firmante conocido y el mismo (`Trust.kt`); un firmante nulo
  nunca se confía ni se ofrece confiar (`AppDetailViewModel.kt:97`, `:191`).
- **Registro (`safeLog`):** solo `logcat` (no persistido ni compartido); los mensajes interpolan acciones, modos o fallos, no etiquetas.
  Las excepciones pueden llevar un nombre de paquete; desde API 16 otra app no lee el `logcat` ajeno. Correcto para lo que contiene.
- **Retención y alertas:** el malware conocido nunca entra en la retención ni se silencia por confianza (`Rescore.kt:12-13`,
  `AlertPolicy.kt:27`).

---

## No comprobado (sin dispositivo, sin emulador, sin Gradle)

- Ninguna de las tres vías de CRY-016 se ejecutó; tampoco si los fabricantes aplicaron la corrección `236687884` a Android 10–12 por
  parche, ni qué tiendas instalan con su propio `initiatingPackageName` (F-Droid y clientes, Amazon, Galaxy Store, AppGallery, GetApps).
- Que `ACTION_DELETE` y los ajustes muestren un selector cuando otra app declara el mismo filtro (CRY-017).
- Una superposición real sobre la ficha y la presencia de `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` en el toque (CRY-020).
- El orden real de creación de los tres `PendingIntent` de CRY-019 en un teléfono, y la segunda instancia apilada.
- El manifiesto fusionado (`SystemForegroundService`) y la puerta `check_apk_manifest.py` sobre la APK (los ejecuta CI).
- Que `Settings.Secure "enabled_notification_listeners"` sea legible con `targetSdk` 37 en un dispositivo real; si no lo fuera,
  `NOTIFICATION_ACCESS_ACTIVE` no contaría nunca (H4 y M2 dependen de ella).
- La titularidad de las organizaciones de GitHub citadas en la pregunta 2.
- Visibilidad en pantalla de bloqueo en capas de fabricante; arm64 (nunca ejecutado).

---

## Checklist completo (fases 3 y 4 + composición + alcance de 17a-2)

| # | Punto | Estado |
|---|---|---|
| 1 | Claves en Android Keystore, no en código/recursos/prefs | No aplica (el plan no añade claves; la clave de la APK objetivo es efímera de CI: OK) |
| 2 | StrongBox con fallback | No aplica |
| 3 | `setUserAuthenticationRequired` / invalidación biométrica | No aplica a claves; acciones de alerta con desbloqueo (API 31+): OK |
| 4 | Propósito mínimo / aleatorización | No aplica |
| 5 | Claves BC envueltas | No aplica (no hay BouncyCastle en la app; el de las restricciones de Gradle es de herramientas de build, lo cubre 17a-3) |
| 6 | Rotación y versión de clave junto al dato | No aplica; la huella del firmante tolera rotación v3 (OK) |
| 7 | Algoritmos prohibidos | OK (SHA-256 para huellas) |
| 8 | Algoritmos preferidos | OK |
| 9 | CBC sin MAC | No aplica |
| 10 | AES-GCM (IV, tag, AAD) | No aplica |
| 11 | `AEADBadTagException` | No aplica |
| 12 | Aleatoriedad | No aplica en la app; contraseña de la clave efímera de `/dev/urandom` (OK) |
| 13 | Derivación de claves | No aplica |
| 14 | Resultado de `verify()` | No aplica (la huella no es verificación: así lo dice `SigningDigest.kt`) |
| 15 | ECDH | No aplica |
| 16 | Comparación en tiempo constante | No necesaria (huellas públicas) |
| 17 | BouncyCastle en Android | No aplica |
| 18 | Higiene de memoria de secretos | No aplica |
| 19 | Permisos nuevos justificados y fijados | OK (`QUERY_ALL_PACKAGES`, `REQUEST_DELETE_PACKAGES`) |
| 20 | Componentes exportados | OK (ninguno nuevo; puerta de CI sin cambios) |
| 21 | Receptor dinámico | OK (`RECEIVER_NOT_EXPORTED`, difusiones protegidas) |
| 22 | `PendingIntent` explícitos e inmutables | OK; colisión de clave con efecto funcional: Hallazgo Confirmado (CRY-019) |
| 23 | Intents implícitos | Hallazgo Sospechoso (CRY-017) |
| 24 | Entradas de una actividad exportada (acciones, extras, `data`) | OK (`requestOf`, `UninstallFlow`) |
| 25 | Tapjacking / superposiciones en acciones sensibles | Hallazgo Sospechoso (CRY-020) |
| 26 | Texto de terceros mostrado como propio (etiqueta, versión, ficheros) | Hallazgo Confirmado (CRY-018); ficheros: OK |
| 27 | Notificaciones en pantalla de bloqueo | OK (privada + versión pública genérica; acciones con desbloqueo) |
| 28 | Copias de seguridad / transferencia D2D de Room y DataStore nuevos | OK |
| 29 | Datos sensibles en almacenamiento externo, caché o portapapeles | OK (ninguno) |
| 30 | `FLAG_SECURE` | No aplica (lista de apps y veredictos; sin secretos) |
| 31 | Red: la lista de apps no sale del teléfono | OK (único código de red: `ListsDownloader`) |
| 32 | Registro | OK |
| 33 | Confianza en datos de otra app (nombre del instalador) | Hallazgo Confirmado (CRY-016) |
| 34 | Huella del firmante (confianza, cambio de firmante) | OK |
| 35 | Retención frente a hechos ilegibles | OK (pregunta 7) |
| 36 | Artefactos de prueba fuera de la release (Tarea 16) | OK (pregunta 8) |
| 37 | Composición: IV que se reinicia / misma clave cifrar+MAC / claves BC sin envolver | No aplica |
| 38 | Composición: dato persistido sin versión de esquema | OK (Room con migración escrita a mano `MIGRATION_1_2`) |
| 39 | Composición: fallback silencioso a datos sin verificar | OK en la app; el origen sin verificar es CRY-016 |
| 40 | Composición: fallback a claro si falla el Keystore | No aplica |
