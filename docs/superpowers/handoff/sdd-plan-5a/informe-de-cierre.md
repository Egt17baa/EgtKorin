# Plan 5a, antivirus de apps instaladas: informe de cierre

Fecha: 2026-12-10. Rama `claude/android-antimalware-app-mzchz4`; último commit del plan: `51feb11`.

Este informe junta todo lo que el Plan 5a te debe contar: lo que no se ha comprobado, cómo se comporta la app en
los casos raros, lo que arregló la revisión final y las decisiones que se tomaron sin preguntarte. Las fuentes
son el registro de trabajo (`progress.md`, copiado en esta carpeta), las decisiones del director y la lista de
pendientes. Lo que queda abierto no se repite aquí: está, con su coste y el plan que lo recoge, en
`docs/superpowers/plans/2026-12-09-pendientes-plan-5a.md`.

## Lo primero que debes saber

1. **Nada del Plan 5a se ha comprobado en un dispositivo.** Todo se ha verificado en la CI: compilación, pruebas,
   Lint y tres emuladores x86_64 (Android 8.0, Android 17 y Android 17 con páginas de memoria de 16 KB). La lista
   de lo que hay que comprobar en un móvil real (batería, pantallas, origen de cada tienda, memoria, etc.) está en
   `docs/android.md`, sección «Comprobaciones manuales pendientes». Esa lista es tuya: puedes hacerla tú o
   encargarla al agente `tester-android` del complemento `android-qa-libre`.
2. **El servidor `maestro` del complemento `android-qa-libre` no se pudo conectar en esta sesión** («Executable
   not found in $PATH»). Ese complemento no se usó en el Plan 5a.
3. **arm64 se ha ejecutado en Linux en la CI, nunca en Android.** El motor nunca ha funcionado dentro de la app en
   un móvil arm64. armv7 (32 bits) no se ha ejecutado nunca. Antes de publicar falta un móvil arm64 real, y en él
   hay que medir también la velocidad del SHA-256.
4. **Orden acordado:** 5a → 5b → 5c → Plan 6, y después la PR a `main`, que es lo último. No se abre ninguna PR
   hasta entonces.

## Origen de las apps (qué tienda las instaló)

5. En **Android 8, 9 y 10** el sistema no guarda quién pidió de verdad la instalación. Una app instalada por otra
   a la que ya diste permiso para instalar apps puede figurar como instalada por Google Play si Play está en el
   móvil. Aceptado.
6. Pueden salir como «EgtKorin no ha podido comprobar que la instalara una tienda que reconoce» apps legítimas
   instaladas desde:
   - F-Droid y sus clientes en Android 8 a 10;
   - Neo Store, Droid-ify y F-Droid Basic (su certificado no está fijado);
   - Amazon fuera de los Fire;
   - Play en un sistema donde no viene de fábrica;
   - cualquier tienda que instale mediante el diálogo del sistema.

   Ese motivo no acusa a nadie. El origen por sí solo nunca cambia el nivel de riesgo: solo cuenta combinado con
   otras señales. Aceptado.
7. Tras actualizar el móvil de Android 10 a 11 o posterior, las apps instaladas antes pueden salir con origen no
   comprobado hasta que se actualicen. No está comprobado en un dispositivo.
8. **Desviación abierta de la especificación (§10):** los nombres de instalador de Huawei AppGallery y Xiaomi
   GetApps no tienen fuente primaria. Solo cuentan si el instalador es una app del sistema, así que un nombre falso
   no gana nada.
9. La coincidencia con malware conocido **no depende** del origen.

## Avisos y pantalla

10. Riesgo alto:
    - en una misma ejecución en segundo plano solo suena el primer aviso; los demás se muestran a la vez, en
      silencio, con un resumen que nunca suena;
    - una app instalada mientras tanto **sí** suena.

    El malware conocido suena siempre, cada uno.
11. Si falta el permiso de notificaciones, lo encontrado mientras tanto no se publica después al concederlo. El
    escudo y la pestaña Apps sí lo muestran. Si la app se reinicia justo al activar el antivirus, puede no pedirse
    el permiso: la pestaña Apps sigue mostrando la pista, y apagar y encender el módulo lo pide otra vez.
12. «Pausar» está en la app, no en la notificación. La pausa no caduca y no hay recordatorio. «Analizar ahora» con
    una pasada en marcha la reinicia desde lo ya guardado, y el contador vuelve a empezar. Durante la primera
    pasada, una app instalada se analiza cuando la pasada termina. Con el filtro apagado, las apps nuevas se
    detectan en 15 minutos como mucho, no al instante.
13. «Ya no confío» no publica ningún aviso: ya estás viendo la ficha.
14. El escudo rojo («hay apps que coinciden con la lista de malware conocido») exige el antivirus de apps activo.
    Si lo apagas con una app así instalada, el escudo deja de estar rojo, y la lista muestra los resultados
    guardados como posiblemente anticuados.
15. Las apps del sistema con malware conocido o riesgo alto aparecen junto a las demás (marcadas «Sistema»), no
    en su apartado.
16. El aviso de root solo se muestra con el módulo activo, y tras la primera pasada de cada arranque de la app.
    Puede verse un instante «Protección parcial» al abrir la app, antes de leer el estado real. No se ha podido
    comprobar; está en la lista manual. Nunca se muestra «Estás protegido» por error.
17. Los nombres de archivo de una coincidencia se muestran limpios y acortados (40 caracteres), con el SHA-256
    completo. Los avisos muestran también el nombre del paquete.
18. Todos los textos dicen «coincide con malware conocido», nunca «es malware». Un desarrollador que crea que su
    app está marcada por error tiene publicado cómo pedir la corrección (README, «App marcada por error»).
19. Un aviso que se retira en el mismo momento en que aparece (porque confías en la app o la desinstalas justo
    entonces) puede verse un instante y luego se va; nunca se queda. En los emuladores se midió: como mucho 97 ms
    después de retirarlo. No se ha visto en un móvil; está en la lista manual.
20. Si el sistema mata la app justo entre guardar el resultado de un análisis y publicar su aviso, ese aviso no
    llega nunca (la ficha y el escudo sí muestran el resultado); al revés, al borrar una app puede quedar su aviso.
    Arreglarlo necesita un cambio de la base de datos: va al Plan 5b.

## Análisis

21. El nivel de una app no baja ni se reescribe por no poder leer un dato (accesibilidad, administrador,
    origen…). Se conservan los motivos guardados, también en un nivel bajo y al volver a analizar. Resto aceptado:
    tras una subida con un motivo perdido, puede quedar un nivel de menos hasta que el dato vuelva a leerse.
22. Cuando no se puede leer si una capacidad está activa, la ficha no lo dice: se trata como apagada. Decirlo en
    la ficha necesita un texto nuevo, que antes debe leer el abogado: va al Plan 5b.
23. Los límites del motor van por llamada, y cada llamada analiza como mucho 64 archivos de la app. Una llamada
    termina a los 90 s más o menos (como mucho se añade la lectura de un DEX): los archivos de esa llamada que a
    esa hora aún no tienen hash, también el que se estaba leyendo, salen sin hash y marcados como «fuera de
    plazo» (`time_limit`). Una app con 65 a 256 archivos puede usar hasta 4 × 90 s. Una app hostil con 256
    archivos puede retener la cola unos 6 minutos en cada reintento diario, y «Pausar» espera como mucho una
    llamada. Un plazo para la app entera va al Plan 5b.
24. El motor comprueba su propio SHA-256 antes de cada lote. Si falla, la app dice «No se pudo analizar» y nunca da
    un resultado.
25. Se analiza como incompleto (con su hash comprobado igualmente) un APK cuyo directorio ZIP haya que buscar más
    de 256 KiB o que tenga más de 32 MiB de directorio.
26. La primera prueba larga de fuzzing (datos aleatorios contra el motor) no tenía el caso inicial que llega al
    tope; la segunda sí. Las dos terminaron limpias. La revisión final solo cambió en el motor pruebas,
    comentarios, formato y un ajuste del instalador de Rust en la CI, así que la segunda prueba sigue valiendo.
27. Dos diferencias con la especificación: hay una nueva puntuación que usa solo los datos que da Android, sin
    volver a leer los APK; y la regla del número de arranque restringe la de «sin respuesta del sistema ⇒ revisar
    todas las apps» (§11 bis, revisable).

## Filtro DNS (Tarea 14)

28. Con 16 conexiones retiradas a resolvedores que ya no se usan, las consultas pendientes de la más antigua
    reciben un error (SERVFAIL). Solo pasa con un resolvedor que deja de contestar y muchísimas consultas.
29. Un resolvedor que rechaza EDNS cuesta un viaje más por consulta. La respuesta llega sin el registro extra que
    añade el filtro, también si llega tarde o de otro resolvedor.
30. Un motor sustituido se libera hasta un segundo más tarde, nunca en el hilo del filtro.
31. Siguen aceptados dos límites de la auditoría del Plan 4: una respuesta de más de 512 bytes a un cliente sin
    EDNS pasa tal cual (M6), y un error grave al enviar hace fallar todas las consultas en curso de esa conexión
    (la mitad de M2; está documentado, no cambiado).
32. Proceso: una instrucción del director para el filtro (la «D», el reintento sin EDNS) estaba mal: dejaba llegar
    al móvil un registro que debía quitarse. Se implementó así y la revisión lo corrigió en la primera ronda, antes
    de publicar nada.
33. El toque en el aviso de peligro del filtro reutiliza la ventana abierta de la app.
34. Si una orden del filtro se abandona a los 5 s, no hay mensaje de «no se aplicó». La pantalla sigue mostrando el
    estado real.

## Dependencias y calidad

35. Nada dentro de la app ni del motor tiene vulnerabilidades conocidas. Hay **cuatro** avisos exceptuados hasta el
    2027-03-08, todos en herramientas de compilación: tres de logback (que llega a través de ktlint) y uno de
    `kotlin-gradle-plugin` 2.2.10, que no es la versión en uso. Se han confirmado desde GitHub en la comprobación
    de avisos, la última vez al cerrar la revisión final (las mismas cuatro).
36. Se actualizaron:
    - el compilador de Rust (1.100.1) y la biblioteca de hash, que trae dos crates indirectos de los mismos autores
      y quita tres; el director decidió que eso no cuenta como «dependencias nuevas», y si no estás de acuerdo ese
      cambio se revierte;
    - el formateador (ktlint 1.8.0);
    - siete bibliotecas de compilación de AGP, forzadas antes de la próxima versión estable de Google.

    Hay una comprobación semanal de avisos y una auditoría de versiones antes de cada plan y de cada publicación.
37. **La comprobación de avisos no ve una acción escondida mediante anclas o alias de YAML.** El script lee los
    ficheros de flujo de la CI como texto: cualquier forma que escribe una persona sin intención de esconder nada
    se lee o hace fallar la comprobación, pero una acción escondida a propósito con anclas o alias de YAML no se
    comprueba. Contra eso, la defensa real es que una persona revise todo cambio en `.github/`; está dicho en
    `docs/android.md`, «Avisos de seguridad semanales». Lo que falta va a la pregunta del final.
38. Proceso:
    - el primer commit de la Tarea 13 no se escribió con la prueba primero (20 de 22 mutaciones detectadas);
    - `AppScanner.kt` tiene hoy 655 líneas y sigue con supresiones de detekt (por ejemplo, «demasiadas
      funciones»), cada una con su motivo escrito al lado;
    - detekt rechaza ahora los imports sin usar.

## No verificado

39. Las citas de la UE de los dictámenes (EUR-Lex no respondió); los nombres de instalador de Huawei y Xiaomi; las
    adaptaciones de AOSP de la corrección del instalador a Android 10–12; cómo lee el propio GitHub una acción
    escrita como clave explícita de YAML; y todo lo de «Comprobaciones manuales pendientes».

## Pendientes

40. Todo lo que queda abierto está en `docs/superpowers/plans/2026-12-09-pendientes-plan-5a.md`, con su origen, su
    coste mientras siga abierto y el plan que lo recoge: el Plan 5b o el Plan 6, siempre antes de la V1. La lista
    de la revisión final quedó cerrada: cada punto se arregló, pasó a ese fichero o se descartó con su motivo.

No se incluyen a propósito:
- la ventana de 15c I1, porque nunca se publicó; si lo preguntas: entre `a6a43f0` y 15c-6, un fallo de lectura de
  una lista podía culpar a la descarga;
- los avisos alternativos de la Tarea 13 (fallbacks C y D), porque la primera ronda de arreglos los quitó.

## Lo que arregló la revisión final

Cinco revisores leyeron el plan entero y el director ordenó una ola de arreglos. Cada bloque se revisó y se cerró
por separado.

- **W-A, motor:** una prueba que fallaba 1 de cada 10 veces ya no falla (y otra hermana con el mismo problema);
  una prueba nueva para un archivo que cambia entre el hash y la lectura del DEX; el formato de las pruebas de
  fuzzing, comprobado en la CI; y la frase del plazo de 90 s corregida en la documentación. Commits `13c71b2`,
  `4351175`, `1dd15bc`, `cd11d43`, `60d8b4e`, `7d8f02e`.
- **W-B, escáner de apps:** cancelar un análisis ya no pierde el aviso de una fila escrita; un fallo al abrir el
  motor ya no se guarda contra ninguna app y se reintenta en la siguiente pasada; una comprobación de root que no
  contesta conserva la última respuesta (antes podía reanalizar todas las apps del sistema y repetir avisos); y
  se quitaron supresiones que no hacían nada. Commits `34e02f0`, `d964b2d`, `3f5970b`, `504239d`.
- **W-C, el trabajador en los emuladores:** cada prueba de extremo a extremo empieza sin avisos de la anterior y
  mide cuánto tarda en irse uno retirado (como mucho 97 ms, siempre se fue); y una pasada completa se ejecuta
  como trabajo en primer plano en los tres emuladores, también con el filtro encendido, sin que se cierre la app.
  Commits `1274700`, `48efa72`, `44825b5`, `207350c`, `43090d5`.
- **B5, ficha de la app:** cerrar la ficha ya no deja a medias «guardar la confianza y retirar el aviso» (ni
  «pausar o reanudar y avisar al planificador»). Commit `e37f3b5`.
- **W-D, comprobación de avisos:** el script solo da verde si ha leído entera cada respuesta de OSV y cada clave
  `uses` de los flujos; las comprobaciones se lanzan cuando cambian sus ficheros y fallan si su prueba
  desaparece; y su límite (las anclas de YAML) quedó escrito. Commits `af11f3f`, `467dc53`, `b4f18c8`, `dfb19c7`.
- **W-E, documentos:** la tabla de permisos y las reglas de origen de `docs/android.md` como las tiene el código;
  cada asunto pendiente de los planes 4 y 5a con su plan; y el texto ajustado al ancho. Commits `70e077b`,
  `04dd420`, `5d3dc72`, `0ed65f7`, `a5e1906`, `51feb11`.
- **Resultado:** cada bloque pasó su revisión y su CI. En `51feb11`, el último commit, la CI está en verde (motor y
  Android con los tres emuladores) y la huella del APK no cambia: `46eef81e…7372`.

## Decisiones que tomé yo

Son las líneas «Ruling» del registro (`progress.md`), en orden, una por línea. Las tomé sin preguntarte, como
controlador o, desde el 2026-12-08, por boca del director; cada una tiene su coste anotado en el registro.

**Antes de empezar (preparación del plan)**

- No añadir la biblioteca de pruebas de WorkManager; el trabajador se prueba de otra forma, algo más débil.
- La prueba de memoria constante va en el puente nativo, el único sitio con código `unsafe`.
- Orden de las tareas según lo que necesita cada una de las anteriores.
- Un modo «solo hash» en el motor, sin buscar rastreadores, para gastar menos batería con las apps del sistema.
- Instalar o actualizar una app lanza el análisis de esa app.
- Una app es «de confianza» solo si su firma actual es la misma que cuando confiaste en ella.
- Los avisos (Tarea 12) y la navegación desde ellos (Tarea 13) se reparten así, una tarea tras otra.
- Para puntuar, las apps del sistema cuentan como de tienda conocida, para no llenar el móvil de avisos.
- Una app cuyos datos no se pueden leer, o que no tiene APK, se marca «paquete ilegible».
- Se incluyen los nombres de instalador de Samsung, Huawei y Xiaomi con fuentes secundarias.
- La prueba de palabras prohibidas busca palabras enteras; «Seguridad» y «Antivirus» se permiten.
- La base de rastreadores pasa de 11 firmas a entre 60 y 100, conservando las 11 originales.
- Una coincidencia con malware conocido a la que le falta algún dato se muestra como incompleta, nunca completa.
- La pantalla solo guarda el ajuste; un único observador arranca y para el análisis periódico.
- Cada aviso lleva el nombre del paquete como etiqueta, para que no se pisen.
- Se añade una prueba: un DEX inválido deja el análisis incompleto y conserva el hash.
- Una app sin cambios no se reanaliza si el análisis guardado ya es del tipo necesario; con una lista nueva, la
  app que deja de ser malware conocido se vuelve a analizar entera.
- Se acepta una prueba que solo describe el comportamiento actual.
- Arreglos menores de documentos y nombres; la decisión sobre la tarjeta del antivirus, escrita en la especificación.

**Tareas 1 a 9**

- Tarea 1: se arregla ya un archivo ZIP64 que podía gastar tiempo y memoria sin tope, y cada archivo se abre una
  sola vez (con una función más de una biblioteca ya usada, no una dependencia nueva).
- Tarea 4: se corrigen tres rastreadores mal clasificados y cuatro menores; mínimo 60 firmas.
- Tarea 5: no se sube un commit de usar y tirar para ver fallar la prueba de migración (la revisión final la
  ejecutó después y sí detecta migraciones rotas).
- Tarea 6: se acepta el nombre de SuperSU sin verificar (uno erróneo nunca coincide) y tres arreglos pequeños.
- Tarea 6: no hace falta otra revisión para un cambio de una línea en una prueba; la CI lo comprueba.
- Tarea 7: «sin cambios» y «el móvil se reinició» se distinguen con el número de arranque (Tareas 10 y 11).
- Tarea 7: si falla la lectura principal de una app, la app cuenta como ilegible.
- Tarea 7: si no se puede leer quién instaló una app, su origen no puntúa (Tarea 8).
- Tarea 7: lo mismo, en la revisión: hace falta distinguir «origen ilegible» de «origen desconocido».
- Tarea 8: nuevo valor «origen ilegible», que nunca puntúa como «fuera de tienda».
- Tarea 8: con root, las apps del sistema se puntúan igual que las demás, como pide la especificación.
- Tarea 9: se acepta un tipo de error propio del motor para distinguir «sin motor» de «sin lista de hashes».
- Tarea 9: se aceptan las elecciones prudentes: nunca se declara completo lo que no lo es.
- Tarea 9: se acepta reutilizar la función de registro del filtro.
- El director confirma las decisiones de las Tareas 7 a 9, salvo una: «origen ilegible» no se guarda aparte.

**Dependencias y comprobaciones (D1 a G1)**

- Los documentos históricos que dicen «Rust 1.97» no se tocan.
- El plan en curso sí se corrige a la versión nueva de Rust.
- Un modo permisivo de verificación de dependencias solo en el paso que genera un informe; la verificación real
  no cambia.
- No se mueve la referencia base de la verificación de dependencias, para no perder fijaciones.
- Las restricciones de AGP se integran cuando termina la Tarea 10, sin mover el código bajo otro agente.

**Tareas 10 a 14, con la comprobación semanal (G1) y el arreglo del arranque del filtro (S2)**

- Tarea 11: activar el antivirus también revisa las apps si ya hubo un primer análisis, para no perder las
  instaladas mientras estaba apagado.
- Tarea 11: solo la pasada completa hace la primera revisión; «Pausar» se guarda sin caducidad; instalar una app
  la analiza también en pausa.
- Tarea 11: segunda ronda para tres detalles de «Reanudar» y de la notificación de progreso.
- G1: en la comprobación de avisos de acciones de GitHub, lo que no se puede decidir cuenta como afectado.
- S2: cuatro detalles de documentación y pruebas del arranque del filtro pasan a la Tarea 15.
- Tarea 12: el malware conocido nunca se agrupa ni se silencia; el riesgo alto se agrupa con un sonido por
  ejecución; solo se avisa cuando algo cambia.
- Tarea 12: una ronda para unir el código de guardar y borrar sin añadir supresiones.
- Tarea 13: la alerta roja exige el módulo activo; las apps del sistema con malware o riesgo alto suben a la
  lista principal.
- Tarea 13: una ronda de arreglos menores y los puntos de este informe sobre el aviso de root y el permiso.
- Tarea 14: una ronda para los cuatro detalles del filtro DNS, con la instrucción «D» corregida.

**Tarea 15 (orden y deuda)**

- 15a: sin ronda; sus detalles se reparten a las siguientes partes.
- 15b: sin ronda; sus detalles se reparten a 15c.
- 15c-5: se suprime, porque esa prueba ya existía.
- 15c: una ronda para que un fallo al leer una lista no se confunda con un fichero malo.
- 15c: se cierra con la revisión aprobada y la CI en verde.
- 15d: sin ronda; dos detalles a la lista de la revisión final.

**Tarea 17 (auditorías)**

- Una ronda de arreglos en cuatro bloques: motor, origen y toques, textos, y script y documentos (13 commits).
- Motor: un tope de 256 KiB para buscar el directorio ZIP, y la prueba de arm64 ya no puede dar verde en falso.
- Origen: los detalles van a documentos y a la lista manual.
- Textos: los detalles van a documentos, a la lista manual y a la revisión final.
- Script: una respuesta de OSV mal formada hace fallar la comprobación, nunca da «no afectado».
- Script: se comprueba el tipo de cada campo de las respuestas de OSV.
- La Tarea 17 se cierra con el anexo legal favorable y la segunda prueba de fuzzing limpia.

**Revisión final**

- Una ola de arreglos en cinco bloques, uno detrás de otro (W-A a W-E).
- W-A: la prueba hermana con el mismo fallo intermitente se arregla dentro del mismo bloque.
- W-B empieza mientras corre la CI de W-A, porque no tocan los mismos ficheros.

## Preguntas para ti (Plan 6)

El cierre deja dos decisiones para el Plan 6. La primera: ¿quieres que se active la verificación de las firmas de
las dependencias (hoy cada fijación se fía de la primera descarga)? Da más protección y más mantenimiento, y las
notas anteriores ya la daban por obligatoria antes de la primera versión publicada. La segunda: ¿quieres que los
ficheros de flujo de la CI se lean con un analizador de YAML de verdad, lo que añade una dependencia nueva y fijada
al script, junto con la revisión obligatoria de todo cambio en `.github/` en la rama principal, que es la protección
real y no cuesta código?
