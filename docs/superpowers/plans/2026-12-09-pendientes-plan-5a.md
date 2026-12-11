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
  abierto: esas tiendas salen como origen desconocido en API 26–29 y las que no son apps del sistema, también en 30+. *(API 26–29: ya no aplica, Android 14+, 2026-12-11.)*
  Hoy solo está fijado `org.fdroid.fdroid`.
- **Un tipo de error a través de JNI** para las comprobaciones y cargas de listas (E/S o contenido), de modo que
  Kotlin deje de reconocer los prefijos `cannot read list` y `read error`. Informe: cierre de 15c. Coste abierto: un
  cambio de texto del motor puede cambiar de rama sin que lo vea ningún compilador. Va en la misma entrada, porque es
  el mismo arreglo:
  - **El mensaje de la memoria agotada al cargar la lista de hashes.** Si no se puede reservar memoria para la copia,
    el motor da `TooLarge` y a través de JNI sale como `invalid list …: set has more than u32::MAX hashes`
    (`docs/formats.md`, «KHS1: conjunto de hashes SHA-256 de malware»); el texto dice una causa que no fue. Informe:
    `director-decisions-8.md` (17c-A M1). Lo que queda tras B2 (`d964b2d`): ese fallo al abrir ya no se guarda contra
    ninguna app; queda el texto engañoso.
  - **El paso de carga del actualizador** (`ListsUpdater`) convierte una lista ilegible en `BAD_FILE` (final review
    lista #14, `final-review-R5.md`), y falta el accesorio de recuperación con el tamaño correcto y un hash erróneo
    (lista #15). Coste abierto: una lista ilegible se cuenta como un fichero malo, y la rama de recuperación
    descrita no se prueba con un caso así.
- **Columnas enum de Room**: una fila con un valor desconocido lanza una excepción al leerla (revisión de la Tarea 10,
  punto 3). Informe: `director-decisions-6.md`. Coste abierto: bajo, porque solo esta app escribe esas celdas y
  Android no permite bajar de versión; un arreglo correcto necesita tres conversores y una regla del escáner.
- **Filas de 15e**, si la lista de «Comprobaciones manuales pendientes» muestra alguna. Informe:
  `director-decisions-6.md` (15e). Coste abierto: el de cada fila que la lista manual muestre.
- **Redacción de `docs/formats.md`, «Tope de la búsqueda del directorio»:** dice que el peor archivo que se deja abrir
  tarda «unos 0,1 s»; con rangos que no se solapan se midieron 152–197 ms. Informe: `task-17cA-rereview.md`. Coste
  abierto: una cifra imprecisa en la documentación; el comportamiento es correcto.

- **Los archivos ZIP anidados de `walk_zip` comparten la búsqueda del localizador ZIP64 de la biblioteca `zip`.** El
  análisis de una app rechaza antes de abrirlo un archivo con el localizador desplazado (`docs/formats.md`, «ZIP64 con
  el localizador desplazado»); el recorrido de ZIP anidados de `korin scan`, en memoria y acotado por el tamaño de la
  entrada, sí hace esa búsqueda. Informe: `progress.md` (Tarea 1, «walk_zip nested») y `director-decisions-1.md`
  (otras preocupaciones, 4). Coste abierto: tiempo y memoria de esa búsqueda, acotados solo por el tamaño de la
  entrada anidada.
- **Un plazo para una app entera.** Hoy el motor aplica 90 s y 512 MiB de DEX por llamada de análisis, y una app
  usa una llamada por cada 64 archivos: unos 4 × 90 s y 4 × 512 MiB para una app con 256 archivos. Informe:
  `director-decisions-4.md` («reconsiderar … para el Plan 5b, que toca los límites del análisis») y
  `final-review-R5.md` (F1b). Coste abierto: una app hostil con 256 archivos retiene la cola unos 6 minutos en cada
  reintento diario, y «Pausar» espera como mucho una llamada; se dirá en el informe de cierre al usuario.
- **Capacidades desconocidas, mostradas en la ficha.** Cuando falla la lectura de una capacidad (accesibilidad,
  administrador de dispositivo, acceso a notificaciones), el análisis la trata como apagada y la pantalla no dice
  nada («capacidades desconocidas ⇒ ningún bloque», `docs/android.md`). Propuesta: una línea neutra en la ficha, del
  tipo «EgtKorin no pudo leer…». Es un texto nuevo: **necesita la lectura del abogado digital** antes de escribirse.
  Informe: `director-decisions-1.md` (otras preocupaciones, 5) y `final-review-R5.md` (F1d, lista #4). Coste abierto:
  al usuario no se le dice que un dato no se pudo leer; el veredicto está protegido por la retención (nunca baja ni se
  reescribe por un dato que no se pudo leer).
- **Proceso muerto entre la escritura de la fila y el aviso** (cierra la misma clase que «El veredicto por hash debe
  sobrevivir…», con **un solo diseño**: «un veredicto debe llegar al usuario aunque el proceso muera»). El arreglo de
  la cancelación (B1, `34e02f0`) hace que «escribir la fila y avisar al sumidero» llegue al final si el trabajo se
  cancela, pero no si se mata el proceso entre las dos cosas: la fila dice «malware conocido» o «riesgo alto», nunca se
  publicó el aviso, y `AlertPolicy` solo avisa al cambiar, así que no avisará jamás; lo mismo al borrar deja un aviso
  de una app que ya no está. Necesita una marca guardada de «avisado», es decir, un cambio del esquema de Room.
  Informe: `director-decisions-10.md` («A related gap I record now»). Coste abierto: la ficha y el escudo siguen
  mostrando el veredicto, pero ese aviso concreto no llega.
- **`lists.yml` depende de Python 3.12 para fallar cuando no corre ninguna prueba.** El paso
  `python3 -m unittest scripts/test_data_files.py` falla sin pruebas solo porque `unittest` de Python 3.12 o posterior
  sale con el código 5 («NO TESTS RAN»); el Python del ejecutor no está fijado. Arreglo: exigir `Ran [1-9]` en la
  salida o fijar Python. Informe: `task-WD-review.md` (las preocupaciones del implementador, punto 3) y
  `task-WD-report.md`. Coste abierto: ninguno con la imagen actual de `ubuntu-latest`.
- **Restos de la revisión de la ronda del trabajador (W-C), `task-WC-review.md`:**
  - **N2**: la primera prueba de `AppScanWorkerEndToEndTest` espera a que acabe el `FULL` propio del módulo, pero no
    comprueba que terminó en `SUCCEEDED`; si ese `FULL` falla, la prueba pasa igual. Arreglo opcional: exigir
    `SUCCEEDED` o `CANCELLED` en los `FULL` anteriores. Coste abierto: un fallo de la primera pasada pasaría
    inadvertido (la pasada bajo prueba sí se exige).
  - **M2**: la limpieza de la prueba cancela los avisos de la pasada real sin esperar a que la cancelación surta
    efecto (`AppScanWorkerEndToEndTest`, final). Coste abierto: un aviso que aparezca tarde podría quedar listado si
    una imagen futura da riesgo alto a apps del sistema y se reordenan las clases; hoy ninguna prueba lo mira.
  - **M3**: el tope de 2700 s de esa clase no cabe en el trabajo de 90 minutos (`android.yml`, `timeout-minutes: 90`)
    y el emulador queda con estado nuevo para la ejecución principal (filas de Room, `initialScanDoneMs`,
    `ACTIVATE_VPN` en «permitir», una app objetivo reinstalada). Medido: 17, 35 y 55 s; un tope de unos 900 s dejaría
    margen. Coste abierto: un trabajo colgado acaba cancelado sin `check_run` ni diagnósticos de logcat, y la
    ejecución principal depende de un estado que nadie documenta como precondición (hoy está en verde en las tres
    imágenes).
- **Dependencias: ktlint-gradle 15.0.0 en la auditoría previa del Plan 5b.** Disparador fijo (`docs/android.md`,
  «Revisiones pendientes (disparadores)»): a partir del 2026-12-22 se actualiza el plugin y se quita el ajuste del motor
  si ya no hace falta. Informe: `director-decisions-2.md` (se aplazó hasta esa fecha) y `final-review-R5.md` (lista #6).
  Coste abierto: se queda en 14.2.0 hasta entonces.

## Plan 6 (publicación)

- **DEP-5a-04: `verify-signatures=false`** en `android/gradle/verification-metadata.xml` (los pins son TOFU). Ya
  estaba decidido como obligatorio antes de la primera `v*` (DEP-12-02 y DEP-001). Informe: `dependencias.md`. Coste
  abierto: un pin nuevo se fía de la primera descarga; en el Plan 5a los 76 pins nuevos se contrastaron con una
  segunda fuente. **Es una de las dos preguntas que el cierre del Plan 5a deja al usuario para el Plan
  6:** si quiere activar esta verificación de firmas (más protección, más mantenimiento; esta entrada ya la daba por
  obligatoria antes de la primera `v*`). La otra: el analizador YAML y la revisión obligatoria de `.github/`, abajo.
  **Respondida el 2026-12-10: sí, se activa en el Plan 6**, antes de la primera `v*`.
- **DEP-5a-06: `EmbarkStudios/cargo-deny-action` descarga `cargo-deny` sin comprobar ningún hash** (y hace `apk add`
  sin fijar versiones). Arreglo opcional: instalar con `cargo install --locked --version`, como ya se hace con
  cargo-fuzz. Informe: `dependencias.md`. Coste abierto: un asset de release sustituido ejecutaría código en el job
  (permisos `contents: read`, sin secretos) y podría dar `advisories ok` en falso.
- **Leer los ficheros de flujo de trabajo con un analizador YAML de verdad** (decisión del usuario; **respondida el
  2026-12-10: solo la revisión obligatoria de `.github/` en la rama por defecto, sin analizador YAML ni dependencia
  nueva**; el límite sigue documentado y sus dos pruebas de fallo esperado se quedan). El script
  `scripts/gradle-advisories.py` lee las claves `uses` como texto: una clave a la que solo se llega por un ancla, un
  alias o una clave explícita en un mapa de flujo, p. ej. `{*k:actions/checkout@v4}`, no se lee, y la ejecución sale
  en verde. Opciones: un analizador YAML como dependencia fijada del script, o un linter que ya lo tenga; y exigir
  revisión obligatoria sobre `.github/` en la rama por defecto, que es el control real contra un cambio hostil y no
  cuesta código. Informe: `task-WD-review.md` (N1 de la re-revisión) y `director-decisions-10.md` («W-D re-review, N1»).
  Aceptado como Minor; los dos tests marcados como fallos esperados pasan a «éxito inesperado» el día que un
  analizador sustituya al lector. Coste abierto: una acción escondida a propósito tras una indirección de YAML no se
  comprueba (sus fijaciones ni sus avisos); ya ocurría antes del Plan 5a con cada forma que el script no leía, ahora
  las formas honestas fallan cerradas y el límite está dicho en `docs/android.md`. **No comprobado:** cómo lee el
  analizador propio de GitHub la forma de clave explícita.
- **El job `core-arm64`, si se hubiera retirado** (A4): está y es verde, así que no hay trabajo.
- **`armeabi-v7a` (armv7, 32 bits) nunca se ejecutó.** Informe: `rust.md` (pregunta 4) y el cierre de 17c-A
  (`director-decisions-8.md`, A4). Coste abierto: un fallo propio de 32 bits (las reservas de M3 son el caso conocido)
  solo aparecería en un móvil.
- **Un móvil arm64 real.** Informe: `rust.md` (pregunta 4) y el cierre de 17c-A (`director-decisions-8.md`, A4). El
  job `core-arm64` es Linux, no Android: no ejecuta el motor dentro de una app ni con el cargador de Android. Coste
  abierto: «arm64 en Android» sigue sin haberse ejecutado nunca. En ese móvil hay que **medir también el rendimiento del
  SHA-256** (hashes por segundo): se debía antes de cualquier versión y nunca se ha medido (`director-decisions-2.md`,
  punto 4; `final-review-R5.md`, F1e).

## Lista de la revisión final

Quedó cerrada en la ola de correcciones de la revisión final del Plan 5a: cada punto se corrigió, está en este fichero
con su plan o se descartó con su motivo (`director-decisions-10.md`, §2). Ya no vive en `progress.md`. Las líneas de
`docs/android.md` que pasaban del ancho se reflujaron en un solo commit (`docs(android): reflow prose to the line
width`).

## No verificado

Lo que el informe final dice que no se comprobó:

- Las citas de la UE de los dictámenes (EUR-Lex no se pudo leer el 2026-12-09).
- Los nombres de instalador de Huawei AppGallery y Xiaomi GetApps: `com.xiaomi.mipicks` no tiene fuente primaria y los
  otros dos tienen código del fabricante en GitHub cuya organización no se verificó. Desviación abierta de la
  especificación §10; después de 17c-B solo cuentan si el instalador es una app del sistema.
- Las adaptaciones (*back-ports*) de AOSP de la corrección del instalador (`236687884`) a Android 10–12: no verificadas. *(Ya no aplica, Android 14+, 2026-12-11.)*
- Todo lo que figura en «Comprobaciones manuales pendientes» de `docs/android.md`.
