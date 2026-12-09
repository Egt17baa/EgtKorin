# Pendientes del Plan 5a (cierre de la Tarea 17)

Hallazgos de las auditorías de la Tarea 17 (`docs/superpowers/handoff/sdd-plan-5a/auditorias/`: `rust.md`,
`android-seguridad.md`, `dependencias.md`, y el dictamen
`docs/legal/dictamenes/2026-12-09-textos-del-antivirus-de-apps.md`) y de las revisiones de la ronda de arreglos 17c
que **no** se corrigen en el Plan 5a. Decisión del titular: todo plan, paso y comprobación se hace antes de la V1 y la
PR a `main` es lo último; por eso «pendiente» aquí no significa «quizá», sino «en el Plan 5b o en el 6, antes de la
V1». Una línea por entrada: qué es, su informe de origen, su coste mientras siga abierto y el plan que la recoge.

## Plan 5b

- **El veredicto por hash debe sobrevivir a un fallo del análisis de rastreadores.** Hoy una sola llamada
  `nativeScanApp` devuelve las dos cosas, así que un fallo del análisis de rastreadores pierde también el veredicto
  por hash. 17c-A (A1, A2) cierra las dos formas conocidas de provocarlo (directorio central sin tope y reservas
  grandes que abortan), no la clase. Informe: `rust.md` (I1, M3) y `director-decisions-8.md`. Coste abierto: una forma
  de fallo aún no conocida puede dar «No se pudo analizar» en una app cuyo hash sí coincide. **Primera tarea del Plan
  5b**, con un diseño del director.
- **Rust M1: campo extra «Unicode Path» del ZIP.** El lector y el recorrido del Plan 4 comparten el código; se arregla
  juntos. Informe: `rust.md` (M1). Coste abierto: un informe de rastreadores que un autor puede vaciar y que sigue
  diciendo «completo» (el reempaquetado con R8 ya hace lo mismo). No da un veredicto de malware erróneo.
- **CRY-017: intents implícitos del sistema** (`ACTION_DELETE` y los ajustes que lanza la ficha). Informe:
  `android-seguridad.md`. Estado: sospechoso (solo lectura). Coste abierto: otra app que declare el mismo filtro
  podría recibir el intent. Necesita una segunda app en un dispositivo para comprobarse (ver «Comprobaciones manuales
  pendientes» en `docs/android.md`); arreglarlo cambia lo que hace un toque y no hay dispositivo para verlo.
- **CRY-020: toque sobre «Confío en esta app» con una superposición.** Informe: `android-seguridad.md`. Estado:
  sospechoso (solo lectura). Coste abierto: una app de riesgo alto con superposición concedida podría conseguir que el
  usuario pulse «Confío». Se comprueba con una superposición real (lista manual); el arreglo, una defensa de toque
  oculto o una confirmación, cambia la interfaz.
- **Resto de CRY-018: caracteres invisibles y parecidos en la etiqueta de la app.** El nombre del paquete ya se
  muestra (17c, C2); queda la etiqueta que elige el autor (rellenos invisibles, letras parecidas). Informe:
  `android-seguridad.md` (CRY-018) y dictamen I2. Coste abierto: una app con etiqueta engañosa se ve como otra, aunque
  el paquete aparece justo debajo.
- **Fijar el certificado de las tiendas que 17c-B deja sin fijar** (Neo Store, Droid-ify, F-Droid Basic, Amazon y las
  tiendas de fabricante), cada una con una fuente primaria y su fecha. Informe: `task-17cB-review.md` (M1). Coste
  abierto: esas tiendas salen como origen desconocido en API 26–29 y las que no son apps del sistema, también en 30+.
  Hoy solo está fijado `org.fdroid.fdroid`.
- **Un tipo de error a través de JNI** para las comprobaciones y cargas de listas (E/S o contenido), de modo que
  Kotlin deje de reconocer los prefijos `cannot read list` y `read error`. Informe: cierre de 15c. Coste abierto: un
  cambio de texto del motor puede cambiar de rama sin que lo vea ningún compilador.
- **Columnas enum de Room**: una fila con un valor desconocido lanza una excepción al leerla (revisión de la Tarea 10,
  punto 3). Informe: `director-decisions-6.md`. Coste abierto: bajo, porque solo esta app escribe esas celdas y
  Android no permite bajar de versión; un arreglo correcto necesita tres conversores y una regla del escáner.
- **Filas de 15e**, si la lista de «Comprobaciones manuales pendientes» muestra alguna. Informe: `director-
  decisions-6.md` (15e). Coste abierto: el de cada fila que la lista manual muestre.
- **Redacción de `docs/formats.md`, «Tope de la búsqueda del directorio»:** dice que el peor archivo que se deja abrir
  tarda «unos 0,1 s»; con rangos que no se solapan se midieron 152–197 ms. Informe: `task-17cA-rereview.md`. Coste
  abierto: una cifra imprecisa en la documentación; el comportamiento es correcto.

## Plan 6 (publicación)

- **DEP-5a-04: `verify-signatures=false`** en `android/gradle/verification-metadata.xml` (los pins son TOFU). Ya
  estaba decidido como obligatorio antes de la primera `v*` (DEP-12-02 y DEP-001). Informe: `dependencias.md`. Coste
  abierto: un pin nuevo se fía de la primera descarga; en el Plan 5a los 76 pins nuevos se contrastaron con una
  segunda fuente.
- **DEP-5a-06: `EmbarkStudios/cargo-deny-action` descarga `cargo-deny` sin comprobar ningún hash** (y hace `apk add`
  sin fijar versiones). Arreglo opcional: instalar con `cargo install --locked --version`, como ya se hace con
  cargo-fuzz. Informe: `dependencias.md`. Coste abierto: un asset de release sustituido ejecutaría código en el job
  (permisos `contents: read`, sin secretos) y podría dar `advisories ok` en falso.
- **El job `core-arm64`, si se hubiera retirado** (A4): está y es verde, así que no hay trabajo.
- **`armeabi-v7a` (armv7, 32 bits) nunca se ejecutó.** Informe: `rust.md` (pregunta 4) y el cierre de 17c-A
  (`director-decisions-8.md`, A4). Coste abierto: un fallo propio de 32 bits (las reservas de M3 son el caso conocido)
  solo aparecería en un móvil.
- **Un móvil arm64 real.** Informe: `rust.md` (pregunta 4) y el cierre de 17c-A (`director-decisions-8.md`, A4). El
  job `core-arm64` es Linux, no Android: no ejecuta el motor dentro de una app ni con el cargador de Android. Coste
  abierto: «arm64 en Android» sigue sin haberse ejecutado nunca.

## Lista de la revisión final

Se mantiene en `.superpowers/sdd/2026-12-08-plan-5a-antivirus-de-apps/progress.md` (líneas «final review list»): los
puntos que la revisión final debe releer y las líneas de `docs/android.md` que pasan del ancho (un solo commit de
reflujo del fichero, al final).

## No verificado

Lo que el informe final dice que no se comprobó:

- Las citas de la UE de los dictámenes (EUR-Lex no se pudo leer el 2026-12-09).
- Los nombres de instalador de Huawei AppGallery y Xiaomi GetApps: `com.xiaomi.mipicks` no tiene fuente primaria y los
  otros dos tienen código del fabricante en GitHub cuya organización no se verificó. Desviación abierta de la
  especificación §10; después de 17c-B solo cuentan si el instalador es una app del sistema.
- Las adaptaciones (*back-ports*) de AOSP de la corrección del instalador (`236687884`) a Android 10–12: no verificadas.
- Todo lo que figura en «Comprobaciones manuales pendientes» de `docs/android.md`.
