# EgtKorin v1 — Documento de diseño

Fecha: 2026-12-04 · Estado: borrador v2 para aprobación

## 1. Intención y porqué

EgtKorin es una app Android de seguridad "todo en uno" (antimalware,
antiphishing, bloqueo de anuncios y rastreadores; más adelante cortafuegos,
antispam y más) **100 % de código abierto y con licencias permisivas
(Apache-2.0 o MIT)**: código propio, librerías, algoritmos y bases de datos.

> **Nota 2026-12-11 (decisión del titular):** el código propio pasa a **GPL-3.0-only** (licencia libre con
> copyleft); las librerías siguen siendo permisivas (MIT, Apache-2.0 y las indirectas del §5) y los datos propios
> siguen con Apache-2.0. Dictamen: `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`. Texto original conservado.

Es para **cualquier persona** (familia, mayores): abrir, ver "Estás
protegido", pulsar "Analizar ahora". Para quien quiera más, hay un **modo
avanzado opcional**.

Se distribuye por **GitHub y F-Droid**, sin Google Play. Eso permite usar
permisos que Play restringe y obliga a no incluir nada propietario.

**Principios del proyecto (decididos por el usuario, 2026-12-04), para
todas las versiones:**

- **No copiar a nadie**: ni código, ni reglas, ni listas, ni diseño de otros
  productos (AdGuard, NetGuard, Blokada, etc.). Todo es propio o procede de
  fuentes con licencia permitida (§5) y aprobadas por el abogado digital
  (listas de datos de AdGuard: ver la modificación del titular de 2026-12-11 en §3.1).
- **Gratis**: sin precio, sin suscripciones, sin compras dentro de la app y
  sin funciones de pago.
- **Código abierto**: todo el código y los datos propios bajo Apache-2.0.
  > **Nota 2026-12-11 (decisión del titular):** el código, bajo GPL-3.0-only desde el 2026-12-11 (lo publicado
  > antes sigue disponible con Apache-2.0, etiqueta `apache-2.0-final`); los datos propios, bajo Apache-2.0.
  > Texto original conservado.
- **Sin ánimo de lucro**: sin publicidad, sin venta ni cesión de datos, sin
  patrocinios que condicionen el producto. Titular: el seudónimo Egt17baa.

## 2. Objetivos de la v1

1. **Antivirus de apps**: analiza todas las apps instaladas y cada app nueva
   o actualizada, y explica lo que encuentra en lenguaje llano.
2. **Antimalware de archivos**: analiza APKs sin instalar, documentos,
   PDFs y comprimidos bajo demanda y vigila la carpeta Descargas en tiempo
   real (ver §8.2).
3. **Antiphishing**: bloquea dominios de phishing y malware conocidos en
   todo el móvil.
4. **Bloqueo de anuncios y rastreadores**: bloquea dominios de publicidad y
   rastreo en todo el móvil, y señala los rastreadores incluidos dentro de
   cada app instalada.
5. **Diseño Aurora oscuro** con colores elegidos por el usuario y menús de
   cristal translúcido (ver §7).
6. **Cero telemetría**: la app solo sale a internet para descargar las bases
   de datos (desde GitHub, ver §8.4) y para reenviar las consultas DNS del
   propio usuario. Ningún archivo ni dato del usuario sale del móvil.

## 3. No objetivos (para versiones siguientes)

- Cortafuegos por app (bloquear internet a una app).
- Antispam de llamadas y SMS.
- Lista de certificados de firma de malware (sin fuente CC0 y con riesgo
  de acusar a apps legítimas por certificados filtrados).
- Funciones con root.
- Análisis en la nube o envío de muestras.
- iOS u otras plataformas.

### 3.1 Hoja de ruta (decidida por el usuario, 2026-12-04)

Cada versión tendrá su propio diseño, revisión legal (abogado digital) y de
seguridad. Nada se copia de AdGuard ni de otros productos: código y reglas
propios, con las licencias de §5.

> **Modificación del titular (2026-12-11):** para **listas de datos** se admiten las de AdGuard cuya
> licencia sea compatible con la licencia del proyecto (GPL-3.0-only) y que superen el dictamen del
> abogado digital; hoy, solo las secciones de servidores de anuncios y de rastreo de
> `AdguardTeam/AdguardFilters` enumeradas en `docs/legal/fuentes-de-datos.md` §11 (ficha
> `adguard-filters`). Sigue prohibido copiar código, motor de reglas, sintaxis propia o diseño de AdGuard. Palabras
> del titular: «AdGuard pero si es compatible con nuestra licencia y está disponible algo de AdGuard si
> podríamos poner algo que este compatible».

| Versión | Alcance |
|---|---|
| v1 | Lo de este documento: filtro DNS (anuncios, rastreadores, phishing, malware), antivirus de apps y antimalware de archivos. |
| v2 | VPN de túnel completo (pila de red en el motor Rust) y **cortafuegos por app**; base técnica para lo siguiente. |
| v3 | **Extensión de navegador propia** para Firefox (Android y escritorio) y Chrome de escritorio (Manifest V3; también Edge/Brave de escritorio con cambios mínimos): bloqueo por dirección completa y ocultación de huecos de anuncios con reglas propias, usando las listas firmadas. Chrome para Android no admite extensiones. Opcional en modo avanzado: descifrado HTTPS solo para navegadores, con avisos claros y auditoría de seguridad previa. |
| Windows 11 | **Versión de escritorio para Windows 11** (usuario, 2026-12-06), después de la v1 de Android, con su propio diseño y revisiones legal y de seguridad. Reutiliza `korin-core` (motor DNS, listas firmadas, hashes). Propuesta inicial, a confirmar en su diseño: filtro como **servidor DNS local** (127.0.0.1) en un servicio de Windows al que apunta el DNS del sistema, sin controladores de red de licencia LGPL/GPL (p. ej. WinDivert); interfaz con Tauri (MIT/Apache) en estilo Aurora; instalador y firma de código por decidir. |

## 4. Anti-objetivos (fracaso aunque "funcione")

- **Incluir cualquier componente GPL/LGPL/AGPL/MPL/CC-BY-SA/no comercial**,
  ya sea código o datos. Esto incluye código copiado de NetGuard, DNS66,
  personalDNSfilter, ClamAV, EasyList, AdGuard, Hagezi y Disconnect.
  Modificación del titular (2026-12-11): la exclusión de AdGuard y la de
  componentes GPL/CC-BY-SA/MPL no rigen para las **listas de datos** admitidas
  por la decisión 6 del dictamen `2026-12-11-cambio-a-gpl-3.0-only.md` y con las
  condiciones de `docs/legal/fuentes-de-datos.md` §11; sigue rigiendo para el código.
  *[El mismo día el titular levantó también, por escrito, la exclusión nominativa de EasyList para las listas de
  datos EasyList y EasyPrivacy, solo reglas `||dominio^` por la rama GPL-3.0-or-later (decisión al pie de ese
  dictamen; `docs/legal/fuentes-de-datos.md` §1.1).]*
  > **Nota 2026-12-11 (decisión del titular):** este anti-objetivo se refiere a **componentes de terceros** y sigue
  > vigente aunque el código propio sea GPL-3.0-only: el proyecto no admite dependencias con copyleft sin decisión
  > nominativa (dictamen `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`, §4.3). Para los datos, manda la ampliación del §5.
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
- Licencias (aprobado por el usuario):
  - **Código propio**: Apache-2.0.
    > **Nota 2026-12-11 (decisión del titular):** código propio **GPL-3.0-only** (cabecera
    > `SPDX-License-Identifier: GPL-3.0-only` y la línea «Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL
    > v3, section 7): see NOTICE.»); términos adicionales (b) a (e) del §7 de la GPLv3 en `NOTICE`. Los datos
    > propios (`data/`) siguen con Apache-2.0. Dictamen: `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`. Texto original conservado.
  - **Dependencias directas**: solo Apache-2.0 o MIT (o dual MIT/Apache).
    Una disyunción SPDX (`A OR B`) que incluye MIT o Apache-2.0 se usa bajo esa
    licencia y así se anota en `NOTICE` («used under MIT or Apache-2.0»).
  - **Dependencias indirectas o solo de compilación**: además se permiten
    BSD-2/3, ISC, Zlib, 0BSD y Unicode-3.0 (permisivas sin copyleft), con
    atribución en `NOTICE`. Ninguna otra sin aprobación del usuario.
  - **Datos (listas y bases)**: solo datos creados por el proyecto (Apache-2.0)
    o datos de terceros cuya licencia, aplicada a los propios datos (LICENSE del
    repositorio o sitio que solo los publica, cabecera del fichero o declaración
    expresa del README), sea una de estas: MIT, Apache-2.0, BSD-2-Clause,
    BSD-3-Clause, ISC, CC-BY-4.0 (solo la versión internacional 4.0; no la 3.0
    ni anteriores, ni versiones adaptadas a un país), CC0-1.0, Unlicense o
    dominio público (ampliación decidida por el usuario el 2026-12-10).
    **Siguen excluidas** las licencias con copyleft o compartir igual y las que
    limitan el uso: GPL, LGPL, AGPL, MPL, EPL, CC-BY-SA, ODbL, y cualquier
    cláusula NC (no comercial) o ND (sin obras derivadas). **Una licencia
    admitida no aprueba ninguna fuente**: antes de entrar en `data/sources.json`
    o en la app, cada fuente necesita su propia ficha en
    `docs/legal/fuentes-de-datos.md` con la comprobación registrada (fecha, URL
    de la licencia y de las condiciones de uso del sitio, procedencia de los
    datos, mantenimiento, canal de correcciones y veredicto del abogado), y se
    rechaza si las condiciones del sitio prohíben la descarga automatizada, el
    uso comercial o la redistribución, o si incorpora datos de una fuente no
    admitida. La atribución que exija cada licencia va en `NOTICE` (también
    como `NOTICE.txt` en cada release y dentro del APK), en la pantalla
    «Licencias» y en `README.md`; con CC-BY-4.0, además, se indica que los
    datos se han modificado y no se imponen condiciones ni medidas técnicas que
    impidan a los destinatarios ejercer los derechos de la licencia.
    **Excepción nominativa** (decisión del usuario, 2026-12-04): la licencia
    propia de la Lista de advertencias de CERT Polska (cualquier uso, incluso
    comercial; sin compartir igual). Los datos de ESET `malware-ioc`
    (BSD-2-Clause), excepción nominativa del 2026-12-04, quedan cubiertos por
    la regla general desde el 2026-12-10, con su ficha y condiciones.
    Cualquier otra licencia o fuente fuera de esta lista necesita su propia
    decisión del usuario. Dictámenes: `docs/legal/fuentes-de-datos.md` y
    `docs/legal/dictamenes/2026-12-10-ampliacion-licencias-de-datos.md`.
    **Ampliación del 2026-12-11 (decisión del titular, tras el cambio del código a
    GPL-3.0-only):** se admiten también CC-BY-SA-4.0 (solo la versión internacional
    4.0), GPL-3.0-only, GPL-3.0-or-later, LGPL-3.0 y MPL-2.0 sin el aviso
    «Incompatible With Secondary Licenses», con estas condiciones: (1) los datos se
    distribuyen solo como listas compiladas separadas, nunca dentro del código ni de
    `trackers.json`; (2) toda lista compilada que los incluya se licencia en su
    conjunto con GPL-3.0-only (o con CC-BY-SA-4.0 si solo hay datos CC-BY-SA y
    permisivos), y así consta en el manifiesto, en `NOTICE` y en las notas de la
    release; (3) cada release de esas listas adjunta su fuente (los ficheros de
    entrada tal como se descargaron) y, en MPL-2.0, el fichero original con su
    licencia; (4) la atribución y los avisos que exija cada licencia van en
    `NOTICE`, en la pantalla «Licencias» y en `README.md`. Ninguna de estas fuentes
    entra en `data/sources.json` hasta que `publish_lists.py` cumpla (2) y (3), y
    cada fuente nueva necesita además la aprobación del titular. **Siguen
    excluidas:** GPL-2.0-only, AGPL, ODbL, EPL, CDDL, CC-BY-SA-3.0 o anteriores y
    versiones adaptadas a un país, cualquier cláusula NC o ND, las licencias propias
    con obligaciones añadidas y las condiciones de uso que prohíban la descarga
    automatizada, el uso comercial o la redistribución. Cada fuente sigue
    necesitando su ficha y el veredicto del abogado. Dictamen:
    `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`, §6.
  - **Excepción nominativa de herramientas de prueba** (decisión del usuario,
    2026-12-04): JUnit 4 (EPL-1.0) solo como dependencia de pruebas
    (`testImplementation`); nunca entra en la APK ni se redistribuye.
    No se extiende a otras dependencias ni licencias.
  - **Excepción nominativa de herramientas de fuzzing** (decisión del usuario,
    2026-12-08): `libfuzzer-sys` («(MIT OR Apache-2.0) AND NCSA»; NCSA es la
    licencia permisiva de LLVM) solo como dependencia del crate de fuzzing
    `core/fuzz` (`publish = false`), que se compila y ejecuta solo en la CI;
    nunca entra en la APK, en la `.so` ni se redistribuye. No se extiende a
    otras dependencias ni licencias.
- Sin Google Play Services, Firebase, ni SDK propietarios (requisito F-Droid).
- Compilación reproducible apta para F-Droid (incluida la parte Rust).
- Sin root.
- Android mínimo: **8.0 (API 26)**; objetivo: la API estable más reciente.
  > **Nota 2026-12-11 (decisión del usuario):** por orden del usuario, Android 14 (API 34) en adelante; Android 8 a 13
  > ya no se admiten. Texto original conservado.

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
   conjunto de hashes de la lista firmada `hashes` (hoy **ESET
   `malware-ioc`**, BSD-2-Clause, excepción nominativa del §5; ver §8.4, §11
   y `docs/legal/fuentes-de-datos.md#eset-malware-ioc`).
   Coincidencia ⇒ **"Malware conocido"**.
2. **Heurística de riesgo** (nunca dice "virus"): combinaciones peligrosas
   de permisos y capacidades (servicio de accesibilidad + superposición +
   SMS; administrador de dispositivo; instalación de paquetes; acceso a
   notificaciones), origen de instalación (desconocido vs. tienda) y app
   oculta del lanzador. Resultado: riesgo bajo / medio / alto con la lista
   de motivos en lenguaje llano.
3. **Rastreadores incluidos**: Rust lee los DEX del APK y busca prefijos de
   paquetes de SDK de rastreo/publicidad conocidos. La lista de firmas de
   rastreadores se **crea y mantiene en el proyecto bajo Apache-2.0** salvo
   que el abogado digital confirme una fuente externa compatible (la base de
   Exodus Privacy queda pendiente de verificar; ver §10).

Acciones ofrecidas: desinstalar (diálogo del sistema), abrir ajustes de la
app, marcar como "confío en esta app" (silencia avisos heurísticos, nunca
los de malware conocido). (La comprobación de certificados de firma queda
fuera de la v1.)

Detección de apps nuevas: mientras la VPN está activa (servicio en primer
plano) se registra un receptor dinámico de `PACKAGE_ADDED/REPLACED` y el
análisis es inmediato. Con la VPN apagada (pausada o porque el usuario usa
otra VPN) **no hay servicio en primer plano adicional**: un trabajo
periódico (WorkManager, cada 15 min, el mínimo de Android) y la apertura de
la app usan `PackageManager.getChangedPackages()` para analizar lo nuevo.
La pantalla de inicio muestra el estado de cada módulo por separado; el
escudo dice "Estás protegido" solo si todos los módulos de la v1 están
activos, y si no, "Protección parcial" con lo que falta.

### 8.2 Antimalware de archivos

- **Permisos**: "Acceso a todos los archivos" (`MANAGE_EXTERNAL_STORAGE`,
  Android 11+) o `READ/WRITE_EXTERNAL_STORAGE` (Android 8–10) *[nota 2026-12-11, decisión del usuario: Android 14+ es el mínimo; la rama de Android 8–10 ya no aplica]*. Se pide con
  una explicación clara; sin él, solo funciona el análisis de archivos
  elegidos a mano.
- **Formas de analizar**:
  - "Analizar archivo": selector del sistema (SAF) y "Compartir con
    EgtKorin" desde otras apps.
  - "Análisis completo": todo el almacenamiento compartido, en segundo
    plano, con progreso y cancelable.
  - **Tiempo real en Descargas** (y carpetas de medios de mensajería si
    existen): `FileObserver` mientras el servicio está activo; si no, el
    trabajo periódico analiza lo nuevo desde el último análisis (por fecha
    de modificación).
- **Detección (en Rust)**:
  1. SHA-256 del archivo contra el conjunto de hashes de la lista firmada
     `hashes` (hoy **ESET `malware-ioc`**, BSD-2-Clause, excepción nominativa
     del §5; ver §8.4) ⇒ "Malware conocido".
  2. **APK sin instalar**: mismo análisis que las apps instaladas (manifiesto
     binario AXML, permisos, rastreadores en DEX) además del hash.
  3. **Comprimidos y contenedores** (ZIP, APK, documentos Office modernos):
     se inspeccionan las entradas y se calcula su hash, con **límites
     estrictos** de profundidad, número de entradas, tamaño descomprimido y
     ratio de compresión (protección contra bombas ZIP).
  4. **Reglas propias** del proyecto (Apache-2.0), sencillas y declarativas:
     doble extensión engañosa (`factura.pdf.apk`), macros en documentos
     Office (`vbaProject.bin`), APK o ejecutables escondidos dentro de
     documentos/comprimidos, JavaScript en PDF. Resultado: "riesgo", nunca
     "malware".
- **Cuarentena**: el archivo se mueve al almacenamiento interno privado de
  la app (fuera del alcance de otras apps), con opción de restaurar o
  borrar. Nada se borra sin confirmación.
- **Límites de recursos**: tamaño máximo por archivo analizado completo
  (por encima, solo hash), análisis completo solo con batería suficiente o
  cargando (configurable), tiempo máximo por archivo.

### 8.3 Filtro DNS (antiphishing + anuncios + rastreadores)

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
  *Nota (2026-12-11, Tarea 26):* los textos actuales salen de la Tarea 12 (dictamen
  `docs/legal/dictamenes/2026-12-11-textos-del-antimalware-de-archivos.md`, I1): el título nombra la lista
  («Web bloqueada: figura en una lista de phishing» o «… de malware conocido») y el cuerpo es «Bloqueada porque
  figura en una lista de EgtKorin: dominio». La frase de arriba ya no se usa.

**Limitaciones conocidas (se documentan en la app):** apps/navegadores con
DNS cifrado propio (DoH) o "DNS privado" estricto del sistema pueden saltarse
el filtro; la app detecta el DNS privado estricto y avisa. Las **cookies** de
otras apps no se pueden borrar ni bloquear: se bloquean los dominios de
rastreo, con lo que esas cookies no llegan a cargarse.

### 8.4 Listas (bases de datos) y su canal de distribución

Estado tras el dictamen del abogado digital (`docs/legal/fuentes-de-datos.md`,
2026-12-04):

| Uso | Fuente | Licencia | Estado |
|---|---|---|---|
| Anuncios | Lista propia del proyecto + ShadowWhisperer BlockLists (Ads) + Anudeep's Blacklist (adservers) | Apache-2.0 + Unlicense + MIT | Aprobadas |
| Rastreo | Lista propia del proyecto + ShadowWhisperer BlockLists (Tracking) + Perflyst PiHoleBlocklist (Android Tracking, Session Replay) | Apache-2.0 + Unlicense + MIT | Aprobadas |
| Phishing | CERT Polska Warning List (NASK-PIB) | Licencia propia (excepción nominativa del §5) | Aprobada |
| Phishing | Phishing.Database (mitchellkrogza) | MIT del repositorio; orígenes no declarados | Rechazada (no verificable) |
| Malware (dominios) | ShadowWhisperer BlockLists (Malware) | Unlicense | Aprobada |
| Malware/phishing URL | URLhaus (abuse.ch) | Ya no es CC0: uso libre solo sin ánimo de lucro, sin obras derivadas sin consentimiento (condiciones de abuse.ch actualizadas el 21-10-2026) | Rechazada (2026-12-04) |
| Hashes de malware (apps y archivos) | MalwareBazaar (abuse.ch) | Igual que URLhaus | Rechazada (2026-12-04) |
| Hashes de malware (apps y archivos) | ESET malware-ioc (ficheros `samples.sha256` del zip del repositorio) | BSD-2-Clause (excepción nominativa del §5) | Aprobada (2026-12-04) |
| Firmas de rastreadores en apps | Propia del proyecto | Apache-2.0 | Crear |
| Reglas de archivos | Propias del proyecto | Apache-2.0 | Crear |
| Excluidas | StevenBlack unificada (incluye fuentes CC-BY y CC BY-NC-SA), Hagezi, Disconnect, DuckDuckGo Tracker Radar, Phishing Army, OpenPhish | CC-BY / NC / GPL / CC-BY-SA / restrictivas | No usar |
| Admitidas por decisión del titular (2026-12-11) | Secciones de servidores de AdguardFilters (`docs/legal/fuentes-de-datos.md` §11, ficha `adguard-filters`) | GPL-3.0 | Solo reglas de dominio; salida GPL-3.0-only con fuente adjunta |
| Admitidas por decisión del titular (2026-12-11) | EasyList y EasyPrivacy (`docs/legal/fuentes-de-datos.md` §11, fichas `easylist` y `easyprivacy`; exclusión nominativa levantada) | GPL-3.0-or-later (rama GPL de su doble licencia) | Solo reglas `\|\|dominio^`; salida GPL-3.0-only con fuente adjunta |

*[Estado del 2026-12-20 (`docs/legal/fuentes-de-datos.md` §10): la lista de malware de ShadowWhisperer se retiró el
2026-12-20 y está fuera de la V1, como las cuatro listas de phishing y de minería añadidas el 2026-12-06 (durablenapkin,
infinitytec, ShadowWhisperer Scam y NoCoin); los dominios de Echap quedan fuera de toda lista; CERT Polska se
mantiene. Las fuentes nuevas del Plan 5c y sus condiciones, en el §11 de ese documento. El texto anterior de esta
tabla se conserva como historia.]*

**Canal de distribución (aprobado por el usuario):**

- Un **flujo de GitHub Actions en `Egt17baa/EgtKorin`** se ejecuta a diario:
  descarga las fuentes (ninguna fuente aprobada necesita clave de acceso;
  el secreto `ABUSECH_AUTH_KEY` no es necesario; cualquier clave futura iría
  como secreto del repositorio y **nunca en la app**),
  filtra, deduplica, aplica la lista de licencias permitidas, compila las
  listas al formato binario del motor y las **firma** (Ed25519).
- Publica el resultado en **GitHub Releases** con un manifiesto (versión,
  fecha, hash y tamaño de cada lista, fuentes y licencias).
- La app solo contacta con GitHub: descarga el manifiesto, verifica la
  **firma con la clave pública incluida en la app**, descarga las listas,
  verifica sus hashes y las cambia de forma atómica. Si algo falla, mantiene
  las anteriores. Por defecto: diaria, solo Wi-Fi, configurable.
- **La clave privada de firma pertenece al usuario** (secreto del
  repositorio); el plan incluye cómo generarla, guardarla y rotarla.
- La herramienta que compila las listas es el mismo código Rust del motor
  (binario de línea de comandos en el mismo workspace), para que el formato
  sea idéntico en el servidor y en el móvil.
- La APK incluye una instantánea inicial de las listas para que funcione
  sin conexión desde el primer arranque.
- Cada lista muestra en la app su fuente, licencia y fecha.
- **Ninguna lista se incorpora sin el visto bueno del abogado digital**
  sobre su licencia y condiciones de uso.

### 8.5 Datos y almacenamiento

- **Room** (Apache-2.0, sobre SQLite de dominio público): resultados de
  análisis de apps y archivos, cuarentena, eventos de bloqueo (con
  rotación/caducidad), excepciones, apps de confianza.
- **DataStore** (Apache-2.0): ajustes y tema.
- Listas compiladas: archivos binarios en almacenamiento interno de la app.
- Copias de seguridad desactivadas para datos sensibles (registro DNS).

### 8.6 Dependencias previstas (todas a verificar en el plan)

Kotlin: AndroidX/Jetpack Compose, Material 3, Room, DataStore, WorkManager,
Hilt (o inyección manual), Kotlin Coroutines, Haze — Apache-2.0.
Rust: `jni`, `sha2`, `ed25519-dalek` (o equivalente MIT/Apache),
`zip` (o lector propio), crates de parseo propios o MIT/Apache.
Política de licencias: la de §5 (directas MIT/Apache; indirectas también
BSD/ISC/Zlib/0BSD/Unicode-3.0). Nota: DataStore incluye protobuf-lite
(BSD-3) como dependencia interna, permitido por esa política.
Herramientas (no se distribuyen): Gradle, cargo-ndk, detekt, ktlint,
cargo-deny, clippy.

## 9. Calidad ("que no haya errores")

- **TDD**: pruebas primero en ambos lados.
  - Rust: pruebas unitarias del parser DNS, motor de dominios, compilador de
    listas, verificación de firmas, lector APK/AXML/DEX, inspector de
    comprimidos y reglas de archivos; **fuzzing** (cargo-fuzz) del parser
    DNS, del compilador de listas, del lector APK y del inspector de
    comprimidos.
  - Muestras de prueba: solo archivos inofensivos creados por el proyecto
    (p. ej. el archivo de prueba EICAR y APK/ZIP fabricados para los tests);
    **nunca malware real en el repositorio**.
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

1. Verificación de licencia y condiciones de uso de **cada fuente de datos**
   y **cada dependencia** antes de incorporarla (incluye las fuentes de la
   lista propia de anuncios/rastreo, Phishing.Database, base de rastreadores
   de Exodus Privacy y las condiciones de acceso de abuse.ch; resultado del
   dictamen de 2026-12-04: URLhaus y MalwareBazaar rechazadas, ver §8.4 y §11).
2. `LICENSE` (Apache-2.0, ya existe), `NOTICE` y atribuciones de terceros
   visibles en la app ("Licencias").
   > **Nota 2026-12-11 (decisión del titular):** `LICENSE` es ahora el texto literal de la GNU GPL v3
   > (GPL-3.0-only); el de Apache-2.0 está en `LICENSES/Apache-2.0.txt` (datos propios y librerías Apache). La APK
   > lleva `LICENSE`, `NOTICE` y los textos completos de las licencias de terceros (`LICENSES/`), y la pantalla
   > «Licencias» los muestra. Texto original conservado.
3. Política de privacidad (RGPD/LOPDGDD): sin datos personales fuera del
   dispositivo; qué se descarga y de dónde.
   **La redacta el plugin abogado digital** cuando haga falta (antes de la
   primera publicación de la app en GitHub). Titular y desarrollador:
   el seudónimo **Egt17baa** (sin nombre real ni datos personales en la
   política, la app ni el repositorio).
4. Revisión de Cyber Resilience Act / NIS2 aplicables a un proyecto de código
   abierto sin ánimo de lucro, y `SECURITY.md` con política de divulgación
   de vulnerabilidades.
5. Textos de la app que hablan de "malware"/"riesgo" (evitar afirmaciones
   difamatorias sobre apps de terceros).
6. Permiso de acceso a todos los archivos y cuarentena: explicación al
   usuario y tratamiento de datos (todo local).
7. **Aviso legal y exención de responsabilidad** (pedido por el usuario,
   2026-12-06; lo redacta el abogado digital en el Plan 6). Sin auditoría
   externa, así que hay que dejar claro:
   - Proyecto de **código abierto (Apache-2.0)**, hecho por un particular
     (seudónimo Egt17baa), **sin ánimo de lucro**: sin publicidad, sin
     donaciones, sin pagos, sin venta de datos, sin auditoría externa.
   - Se ofrece **«tal cual», sin garantías**: no garantiza detectar todo el
     malware ni bloquear todo el phishing; puede dar falsos positivos o
     negativos y bloquear dominios legítimos; el usuario puede desactivarla.
   - **Limitación de responsabilidad** en la medida máxima que permita la ley
     (base: cláusulas 7 y 8 de Apache-2.0).
     > **Nota 2026-12-11 (decisión del titular):** el proyecto es GPL-3.0-only; la base pasa a ser §15 a §17 de
     > la GPLv3 (dictamen `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`, §7.1). Texto original conservado.
   - Dónde va: **no en la política de privacidad** (esa solo trata datos), sino
     en un documento propio «Aviso legal / Condiciones de uso» enlazado desde
     la app (pantalla «Acerca de/Legal», primer arranque) y el README, junto a
     la política de privacidad.
   - Límites que el texto debe respetar (España/UE): no se puede excluir la
     responsabilidad por dolo (art. 1102 CC) ni, frente a consumidores, la
     que la ley no permite limitar (TRLGDCU arts. 82-86); por eso la fórmula
     es «en la medida máxima permitida por la ley», sin prometer exclusión
     total. A favor del proyecto: al ser software libre suministrado fuera de
     una actividad comercial, queda fuera de la nueva Directiva (UE)
     2024/2853 de responsabilidad por productos defectuosos (art. 2.2) y del
     Reglamento (UE) 2024/2847 (CRA); mantener ese carácter no comercial (sin
     ingresos ligados al proyecto) es lo que conserva esas exclusiones.
     Fechas de aplicación y transposición española: pendiente de verificar
     al redactar.
8. **LSSI (Ley 34/2002), art. 10 — datos del titular** (análisis
   2026-12-06, a raíz de la observación del usuario): el art. 10 solo obliga
   al «prestador de servicios de la sociedad de la información». Según el
   Anexo, letra a), los servicios no remunerados por el destinatario solo lo
   son «en la medida en que constituyan una actividad económica para el
   prestador» (criterio del TJUE, asunto C-484/14, *Mc Fadden*: un servicio
   gratuito cuenta cuando sirve a una actividad económica, p. ej. publicidad
   de un negocio). Un particular que publica software libre sin anuncios,
   compras, donaciones, patrocinios ni negocio vinculado no presta una
   actividad económica: **no le aplica el art. 10** y puede publicar con el
   seudónimo Egt17baa, sin nombre, domicilio ni NIF. Vale igual para
   EgtKorin y para Clavero.
   - Lo que lo cambiaría: cualquier ingreso o beneficio ligado al proyecto
     (donaciones, GitHub Sponsors, anuncios, versión de pago, usarlo para
     captar clientes de un negocio). Antes de añadir algo así, revisar de
     nuevo LSSI, Directiva 2024/2853 y CRA.
   - El seudónimo no exime de responsabilidad: ante una reclamación
     judicial, un juez puede pedir a GitHub la identidad del titular.
   - El RGPD sigue aplicando a lo que se trate, pero EgtKorin no saca datos
     personales del móvil (§10.3), así que el proyecto no trata datos de los
     usuarios.

## 11. Decidido por el usuario

- Distribución GitHub + F-Droid, sin restricciones de Play.
- Plan 6 (usuario, 2026-12-06): la primera publicación es solo en **GitHub**.
  La app sigue siendo **compatible con F-Droid** (sin nada propietario,
  compilación reproducible, metadatos listos), pero **no se envía a F-Droid**
  en el Plan 6; eso queda para más adelante, si el usuario lo decide.
- Público general con modo avanzado opcional.
- Estilo Aurora oscuro, selector de color libre, menús entre cristal y
  transparente.
- v1 = antivirus de apps + **antimalware de archivos** + antiphishing +
  bloqueo de anuncios y rastreadores. Cortafuegos, antispam y demás, después.
- Lista de anuncios/rastreadores propia, solo de fuentes permisivas
  verificadas (StevenBlack unificada descartada).
- Listas generadas, firmadas y publicadas desde GitHub (Actions + Releases);
  clave de firma del usuario.
- Política de licencias de §5 (BSD/ISC/Zlib/0BSD/Unicode-3.0 solo en
  dependencias indirectas o de compilación).
- Fuentes de datos tras el dictamen legal (2026-12-04): URLhaus y
  MalwareBazaar quedan fuera (sin pedir permiso a abuse.ch/Spamhaus);
  excepción nominativa del §5 para la licencia de CERT Polska, aprobada para
  phishing; Phishing.Database sigue rechazada (sin abrir *issue*); hashes:
  tras una segunda búsqueda, excepción nominativa del §5 para ESET
  `malware-ioc` (BSD-2-Clause), aprobada como fuente de `hashes` (respuesta
  «Si», 2026-12-04).
- Excepción nominativa del §5 para JUnit 4 (EPL-1.0), solo en pruebas y fuera
  de la APK (2026-12-04).
- Excepción nominativa del §5 para `libfuzzer-sys` (NCSA junto a MIT/Apache-2.0),
  solo en el crate de fuzzing `core/fuzz` y fuera de la APK (2026-12-08).
- Excepción nominativa del usuario (2026-12-06) a su principio «nada se copia de
  AdGuard» (§1, §3.1), solo para la lista de datos `AdguardTeam/cname-trackers`
  (MIT, datos propios de AdGuard DNS), y solo el fichero
  `combined_disguised_trackers_justdomains.txt` (rastreadores camuflados por CNAME,
  `kind` `trackers`). No se copia ningún otro código, regla ni lista de AdGuard.
  Dictamen no publicado: `docs/legal/fuentes-de-datos.md` §10.7 (condiciones, en su §7).
- Modificación del titular (2026-12-11) del principio «nada se copia de AdGuard»
  (§1, §3.1, §4, §8.4), solo para **listas de datos**: se admiten las secciones de
  servidores de anuncios y de rastreo de `AdguardTeam/AdguardFilters` enumeradas en
  `docs/legal/fuentes-de-datos.md` §11 (ficha `adguard-filters`), bajo GPL-3.0 y con
  sus condiciones; sigue prohibido copiar código, motor de reglas,
  sintaxis propia o diseño de AdGuard. El mismo día, el titular levantó la exclusión
  nominativa de EasyList para EasyList y EasyPrivacy (solo `||dominio^`, rama
  GPL-3.0-or-later). Registro: `docs/legal/fuentes-de-datos.md` §1.1 y §11.
- Enfoque B: Kotlin + Compose para la app, Rust para el motor.
- Licencias Apache-2.0/MIT en todo; abogado digital presente; agentes de
  revisión en cada fase.

## 12. Decisiones mías (revisables)

- Puente `jni` en lugar de UniFFI (por licencias).
- VPN solo-DNS en v1; el túnel de paquetes completos llega con el
  cortafuegos.
- minSdk 26, español + inglés. *[Nota 2026-12-11, decisión del usuario: minSdk 34 (Android 14 en adelante).]*
- Fondos Claro y Negro como opciones; contraste automático; Haze para el
  desenfoque.
- Lista de firmas de rastreadores y reglas de archivos propias (Apache-2.0).
- Sin comprobación de certificados de malware en v1.
- Con la VPN apagada, análisis de apps/archivos nuevos cada 15 min y al
  abrir la app, sin notificación permanente adicional.
- Cuarentena en almacenamiento interno de la app, sin cifrar (el
  almacenamiento interno ya es privado y el dispositivo lo cifra).
- Firma de listas con Ed25519.
- Política de "malware" solo con coincidencia exacta; heurística = "riesgo".

## 13. Queda para quien construye

- Nombre del paquete Android, estructura de módulos Gradle y de crates.
- Formato binario de las listas y estructura del motor de dominios.
- Detalle de la puntuación heurística (pesos), dentro de §8.1.
- Diseño exacto de la interfaz JNI (mínima, con tipos simples).
- Animaciones y microinteracciones dentro del estilo Aurora.
