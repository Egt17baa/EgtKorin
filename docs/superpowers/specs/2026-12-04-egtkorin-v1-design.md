# EgtKorin v1 — Documento de diseño

Fecha: 2026-12-04 · Estado: borrador para aprobación

## 1. Intención y porqué

EgtKorin es una app Android de seguridad "todo en uno" (antimalware,
antiphishing, bloqueo de anuncios y rastreadores; más adelante cortafuegos,
antispam y más) **100 % de código abierto y con licencias permisivas
(Apache-2.0 o MIT)**: código propio, librerías, algoritmos y bases de datos.

Es para **cualquier persona** (familia, mayores): abrir, ver "Estás
protegido", pulsar "Analizar ahora". Para quien quiera más, hay un **modo
avanzado opcional**.

Se distribuye por **GitHub y F-Droid**, sin Google Play. Eso permite usar
permisos que Play restringe y obliga a no incluir nada propietario.

## 2. Objetivos de la v1

1. **Antivirus de apps**: analiza todas las apps instaladas y cada app nueva
   o actualizada, y explica lo que encuentra en lenguaje llano.
2. **Antiphishing**: bloquea dominios de phishing y malware conocidos en
   todo el móvil.
3. **Bloqueo de anuncios y rastreadores**: bloquea dominios de publicidad y
   rastreo en todo el móvil, y señala los rastreadores incluidos dentro de
   cada app instalada.
4. **Diseño Aurora oscuro** con colores elegidos por el usuario y menús de
   cristal translúcido (ver §7).
5. **Cero telemetría**: la app solo sale a internet para descargar las bases
   de datos y para reenviar las consultas DNS del propio usuario.

## 3. No objetivos (para versiones siguientes)

- Cortafuegos por app (bloquear internet a una app).
- Antispam de llamadas y SMS.
- Análisis de archivos descargados o de todo el almacenamiento.
- Funciones con root.
- Análisis en la nube o envío de muestras.
- iOS u otras plataformas.

## 4. Anti-objetivos (fracaso aunque "funcione")

- **Incluir cualquier componente GPL/LGPL/AGPL/MPL/CC-BY-SA/no comercial**,
  ya sea código o datos. Esto incluye código copiado de NetGuard, DNS66,
  personalDNSfilter, ClamAV, EasyList, AdGuard, Hagezi y Disconnect.
- **Falsos positivos alarmistas**: decirle a alguien que su app del banco es
  un virus. Solo una coincidencia exacta (hash o certificado en una base de
  malware) se presenta como "malware". Las heurísticas se presentan como
  "riesgo" con explicación y sin borrar nada automáticamente.
- **Romper internet**: si el filtro falla, el usuario debe poder recuperar la
  conexión con un toque (pausar la protección) y la app debe evitar dejar
  el móvil sin DNS.
- **Gastar batería** de forma perceptible.
- **Recoger datos** del usuario.

## 5. Restricciones

- Lenguajes: **Kotlin** (interfaz y plataforma Android) y **Rust** (motor).
- Interfaz: **Jetpack Compose** + Material 3.
- Licencias: todo Apache-2.0, MIT, o equivalentes permisivos sin
  obligaciones de copyleft (BSD-2/3, ISC, Zlib, Unicode, CC0, dominio público)
  **solo tras aprobación explícita del usuario**, caso por caso. Mientras no
  se apruebe, solo Apache-2.0, MIT y CC0/dominio público (CC0 para datos).
- Sin Google Play Services, Firebase, ni SDK propietarios (requisito F-Droid).
- Compilación reproducible apta para F-Droid (incluida la parte Rust).
- Sin root.
- Android mínimo: **8.0 (API 26)**; objetivo: la API estable más reciente.
- Plugins/agentes: se usan los existentes (ingeniero móvil senior, auditor
  Android cripto, doctor Rust PhD, ingeniero web PhD para la web del
  proyecto si se hace, abogado digital, superpowers). **Cualquier plugin
  nuevo lo aprueba el usuario antes de crearse.**

## 6. Enfoques considerados

| Enfoque | Descripción | Coste / riesgo |
|---|---|---|
| A · Todo Kotlin | Interfaz y motores en Kotlin | Más simple; rendimiento limitado para el futuro cortafuegos de paquetes completos |
| **B · Kotlin + Rust (elegido)** | Interfaz y plataforma en Kotlin; motor de filtrado y análisis en Rust | Dos lenguajes y compilación más compleja; más rendimiento y menos batería; motor listo para el cortafuegos |
| C · Kotlin + C/C++ (NDK) | Motor en C/C++ | Descartado: sin seguridad de memoria procesando datos hostiles |

**Elegido: B**, por decisión del usuario.

**Puente Kotlin ↔ Rust**: crate **`jni`** (MIT/Apache-2.0) con una interfaz
pequeña escrita a mano. **No UniFFI**: su librería de ejecución es MPL-2.0 y
requiere JNA, lo que rompe la restricción de licencias.

## 7. Diseño visual (decidido con maquetas)

Maquetas: https://claude.ai/artifact/LzoThhPvTNSCCZjNChoC4T (estilo A y
pantalla "Elegir colores").

- **Estilo Aurora oscuro**: fondo azul noche (#070b1a aprox.) con 2–3 manchas
  de color difuminadas (degradados radiales) teñidas con el color elegido.
- **Cristal**: tarjetas, barra inferior, menús, diálogos y hojas inferiores
  en cristal esmerilado translúcido. Desenfoque del fondo con **Haze**
  (Apache-2.0) en Android 12+; en versiones anteriores, translucidez sin
  desenfoque.
- **Intensidad del cristal regulable** por el usuario: de casi transparente
  a cristal marcado (control deslizante o tres niveles).
- **Color libre**: selector con rueda de color (implementación propia, sin
  librerías GPL) + paleta rápida + opción "colores del fondo de pantalla"
  (Material You, Android 12+). El color tiñe manchas, degradados de botones
  y el brillo del escudo.
- **Fondos**: Aurora oscuro (por defecto), Claro y Negro (AMOLED).
- **Contraste garantizado**: el texto ajusta su color automáticamente para
  cumplir WCAG 4.5:1 sobre cualquier color elegido.
- **Pantalla de inicio**: cabecera EgtKorin + ajustes; tarjeta de cristal con
  escudo, estado ("Estás protegido" / "Atención" / "Protección en pausa"),
  último análisis y botón "Analizar ahora"; cuadrícula de tarjetas por
  módulo (en v1: Antivirus, Antiphishing, Anuncios, Rastreadores) con estado
  y una cifra; barra inferior de cristal: Inicio, Red, Apps, Avanzado.
- **Modo avanzado**: oculto por defecto; muestra registro de consultas DNS
  bloqueadas/permitidas, gestión de listas, DNS de salida y excepciones.
- Idiomas: español e inglés.
- Accesibilidad: TalkBack, objetivos táctiles ≥ 48 dp, respeto a
  "reducir animaciones" y tamaño de fuente del sistema.

## 8. Arquitectura

```
┌──────────────────────── App Android (Kotlin) ────────────────────────┐
│ UI Compose (Aurora/cristal)   ViewModels    Ajustes (DataStore)      │
│ Escáner de apps (PackageManager, receptor de instalaciones)          │
│ Servicio VPN local (VpnService)  ·  Actualizador de listas (WorkMgr) │
│ Base de datos Room (resultados, eventos, excepciones)                │
└───────────────┬──────────────────────────────────────────────────────┘
                │ JNI (crate `jni`, interfaz mínima)
┌───────────────▼──────────────── Núcleo Rust (libkorin.so) ───────────┐
│ dns: parseo IP/UDP/DNS, respuestas de bloqueo                         │
│ filtro: motor de dominios (coincidencia exacta y por sufijo)          │
│ listas: compilador de listas (hosts / dominios) a formato binario     │
│ apk: hash SHA-256, lectura ZIP/DEX, firmas de rastreadores            │
│ riesgo: datos para la puntuación heurística                           │
└──────────────────────────────────────────────────────────────────────┘
```

Principio: **Rust hace todo lo que procesa datos hostiles o va en el camino
caliente** (paquetes, listas descargadas, APKs). **Kotlin hace todo lo que es
API de Android** e interfaz.

### 8.1 Antivirus de apps

Para cada app instalada (y para cada instalación/actualización):

1. **Hash del APK** (base + splits) con SHA-256 en Rust → se compara con el
   conjunto de hashes Android de **MalwareBazaar** (abuse.ch, CC0).
   Coincidencia ⇒ **"Malware conocido"**.
2. **Certificado de firma** (huella SHA-256) → se compara con una lista de
   certificados de malware (de las mismas fuentes CC0 si existe, o mantenida
   por el proyecto). Coincidencia ⇒ "Malware conocido".
3. **Heurística de riesgo** (nunca dice "virus"): combinaciones peligrosas
   de permisos y capacidades (servicio de accesibilidad + superposición +
   SMS; administrador de dispositivo; instalación de paquetes; acceso a
   notificaciones), origen de instalación (desconocido vs. tienda) y app
   oculta del lanzador. Resultado: riesgo bajo / medio / alto con la lista
   de motivos en lenguaje llano.
4. **Rastreadores incluidos**: Rust lee los DEX del APK y busca prefijos de
   paquetes de SDK de rastreo/publicidad conocidos. La lista de firmas de
   rastreadores se **crea y mantiene en el proyecto bajo Apache-2.0** salvo
   que el abogado digital confirme una fuente externa compatible (la base de
   Exodus Privacy queda pendiente de verificar; ver §10).

Acciones ofrecidas: desinstalar (diálogo del sistema), abrir ajustes de la
app, marcar como "confío en esta app" (silencia avisos heurísticos, nunca
los de malware conocido).

Detección de apps nuevas: mientras la VPN está activa (servicio en primer
plano) se registra un receptor dinámico de `PACKAGE_ADDED/REPLACED`; además,
un trabajo periódico usa `PackageManager.getChangedPackages()` para no perder
cambios ocurridos con la protección apagada.

### 8.2 Filtro DNS (antiphishing + anuncios + rastreadores)

- **VPN local solo-DNS**: `VpnService` declara un servidor DNS virtual
  (dirección privada propia) y enruta **solo esa dirección** por el túnel.
  El resto del tráfico no pasa por la VPN (menos batería, menos riesgo).
- Kotlin establece el túnel y entrega el descriptor del túnel al núcleo Rust,
  que en su propio hilo lee paquetes, parsea la consulta DNS y decide:
  - **Bloqueada** ⇒ responde `0.0.0.0`/`::` (o NXDOMAIN, configurable).
  - **Permitida** ⇒ reenvía al DNS de salida elegido y devuelve la respuesta.
- DNS de salida por defecto: un resolvedor público sin filtros comerciales
  elegido por el usuario (lista: Quad9, Cloudflare, el del operador).
  DNS cifrado (DoH/DoT) queda para una versión posterior salvo que el plan lo
  absorba sin riesgo.
- Atribución por app en el registro avanzado:
  `ConnectivityManager.getConnectionOwnerUid` (Android 10+).
- Pausa de un toque desde la notificación permanente y desde la app.
- Excepciones: "Permitir este dominio" desde el registro y desde la
  notificación de bloqueo de phishing.
- Notificación al bloquear phishing/malware ("Hemos bloqueado una web
  peligrosa: dominio"). Anuncios y rastreadores se bloquean en silencio.

**Limitaciones conocidas (se documentan en la app):** apps/navegadores con
DNS cifrado propio (DoH) o "DNS privado" estricto del sistema pueden saltarse
el filtro; la app detecta el DNS privado estricto y avisa. Las **cookies** de
otras apps no se pueden borrar ni bloquear: se bloquean los dominios de
rastreo, con lo que esas cookies no llegan a cargarse.

### 8.3 Listas (bases de datos)

| Uso | Fuente | Licencia | Estado |
|---|---|---|---|
| Anuncios + rastreo | StevenBlack/hosts (lista base unificada) | MIT | Usar |
| Phishing | Phishing.Database (mitchellkrogza) | MIT | Verificar |
| Malware/phishing URL | URLhaus (abuse.ch) | CC0 | Usar |
| Hashes de malware Android | MalwareBazaar (abuse.ch) | CC0 | Usar |
| Firmas de rastreadores en apps | Propia del proyecto | Apache-2.0 | Crear |
| Excluidas | EasyList, AdGuard, Hagezi, Disconnect, DuckDuckGo Tracker Radar, Phishing Army, OpenPhish | GPL / CC-BY-SA / NC / restrictivas | No usar |

- Descarga por HTTPS con WorkManager (por defecto: diaria, solo Wi-Fi,
  configurable). Se valida el contenido (tamaño máximo, formato), Rust lo
  compila a un formato binario compacto y se cambia de forma atómica; si
  algo falla se mantiene la lista anterior.
- La APK incluye una instantánea inicial de las listas para que funcione
  sin conexión desde el primer arranque.
- Cada lista muestra en la app su fuente, licencia y fecha.
- **Ninguna lista se incorpora sin el visto bueno del abogado digital**
  sobre su licencia y condiciones de uso.

### 8.4 Datos y almacenamiento

- **Room** (Apache-2.0, sobre SQLite de dominio público): resultados de
  análisis, eventos de bloqueo (con rotación/caducidad), excepciones, apps
  de confianza.
- **DataStore** (Apache-2.0): ajustes y tema.
- Listas compiladas: archivos binarios en almacenamiento interno de la app.
- Copias de seguridad desactivadas para datos sensibles (registro DNS).

### 8.5 Dependencias previstas (todas a verificar en el plan)

Kotlin: AndroidX/Jetpack Compose, Material 3, Room, DataStore, WorkManager,
Hilt (o inyección manual), Kotlin Coroutines, Haze — Apache-2.0.
Rust: `jni`, `sha2`, `zip` (o lector propio), crates de parseo propios o
MIT/Apache — se permite solo MIT, Apache-2.0 o dual MIT/Apache.
Herramientas (no se distribuyen): Gradle, cargo-ndk, detekt, ktlint,
cargo-deny, clippy.

## 9. Calidad ("que no haya errores")

- **TDD**: pruebas primero en ambos lados.
  - Rust: pruebas unitarias del parser DNS, motor de dominios, compilador de
    listas y lector APK/DEX; **fuzzing** (cargo-fuzz) del parser DNS, del
    compilador de listas y del lector APK.
  - Kotlin: pruebas unitarias de ViewModels, puntuación de riesgo y
    actualizador; pruebas de interfaz Compose de las pantallas principales.
- **CI en GitHub Actions**: compilación Kotlin + Rust, pruebas, Android
  Lint, detekt, ktlint, clippy, rustfmt, `cargo deny` (licencias y
  vulnerabilidades), informe de licencias Gradle que **falla si aparece una
  licencia no permitida**.
- **Agentes**: revisión de código tras cada bloque de trabajo; el auditor
  Android cripto (dependencias, almacenamiento, MASVS) y el doctor Rust
  (unsafe, FFI, rendimiento) revisan sus partes; auditoría de seguridad
  completa antes de publicar.
- `unsafe` en Rust: solo en la frontera JNI, documentado y revisado.

## 10. Legal (abogado digital)

Presente en todo el proyecto. Entregables de la v1:

1. Verificación de licencia y condiciones de uso de **cada lista** y **cada
   dependencia** antes de incorporarla (incluye Phishing.Database, base de
   rastreadores de Exodus Privacy, StevenBlack, abuse.ch).
2. `LICENSE` (Apache-2.0, ya existe), `NOTICE` y atribuciones de terceros
   visibles en la app ("Licencias").
3. Política de privacidad (RGPD/LOPDGDD): sin datos personales fuera del
   dispositivo; qué se descarga y de dónde.
4. Revisión de Cyber Resilience Act / NIS2 aplicables a un proyecto de código
   abierto sin ánimo de lucro, y `SECURITY.md` con política de divulgación
   de vulnerabilidades.
5. Textos de la app que hablan de "malware"/"riesgo" (evitar afirmaciones
   difamatorias sobre apps de terceros).

## 11. Decidido por el usuario

- Distribución GitHub + F-Droid, sin restricciones de Play.
- Público general con modo avanzado opcional.
- Estilo Aurora oscuro, selector de color libre, menús entre cristal y
  transparente.
- v1 = antivirus de apps + antiphishing + bloqueo de anuncios y
  rastreadores. Cortafuegos, antispam y demás, después.
- Enfoque B: Kotlin + Compose para la app, Rust para el motor.
- Licencias Apache-2.0/MIT en todo; abogado digital presente; agentes de
  revisión en cada fase.

## 12. Decisiones mías (revisables)

- Puente `jni` en lugar de UniFFI (por licencias).
- VPN solo-DNS en v1; el túnel de paquetes completos llega con el
  cortafuegos.
- minSdk 26, español + inglés.
- Fondos Claro y Negro como opciones; contraste automático; Haze para el
  desenfoque.
- Lista de firmas de rastreadores propia (Apache-2.0).
- Política de "malware" solo con coincidencia exacta; heurística = "riesgo".

## 13. Queda para quien construye

- Nombre del paquete Android, estructura de módulos Gradle y de crates.
- Formato binario de las listas y estructura del motor de dominios.
- Detalle de la puntuación heurística (pesos), dentro de §8.1.
- Diseño exacto de la interfaz JNI (mínima, con tipos simples).
- Animaciones y microinteracciones dentro del estilo Aurora.
