# Nota del despacho: párrafo «Privacidad» del README (B-1, dictamen §6.2.3)

Fecha de referencia: 19-12-2026. Base: `readme-privacidad-verificacion.md` (código c9fcf0d). Comprobamos en
`.worktrees/fin2` tres puntos: la vuelta a Quad9 (`EngineConfig.kt:106-108`), la exclusión de los archivos elegidos y
compartidos (`FileScanEntities.kt:32`) y el nombre del archivo en las notificaciones (`FileAlerts.kt:390,406,435`).

Criterio: art. 5.1.a) y art. 12.1 RGPD (información concisa, clara y exacta). El titular no es responsable de estos
datos porque no los recibe. Aun así, el README es una declaración pública. Si dice menos de lo que la app hace, eso
puede usarse en una reclamación o como práctica engañosa. Si dice más, en sentido favorable al usuario, no hay ese
riesgo.

## E1. Vuelta a Quad9 — se acepta el fondo, con otra redacción

El hecho es cierto y hay que decirlo: si eliges «Operador», las consultas pueden ir a un tercero que no elegiste. El
paréntesis propuesto queda largo. Lo pasamos a dos frases cortas y añadimos que la app avisa (`operator_fallback`):
«Si no lo cambias, es Quad9. También usa Quad9 si eliges el de tu operador y tu red no ofrece uno que funcione, y te lo
avisa en Ajustes.»

## E2. Datos guardados — se acepta el fondo, con otra redacción

La lista de la propuesta es correcta, pero conviene simplificarla para el lector. Hacemos dos cambios:
- Escribimos «el tamaño, las fechas y los identificadores del sistema de archivos». Los campos `apkRisk`,
  `apkReasons`, `apkTrackers`, `findings` e `issues` ya caben en «el resultado».
- Ponemos un ejemplo («un ZIP») para que el lector entienda «contiene otros».

Añadimos también «y la cuarentena» a la frase sobre copias y desinstalación. Es cierto (`noBackupFilesDir`), y el
usuario debe saber que desinstalar borra también lo que está en cuarentena. Lo que no hace falta es una frase propia
para `restored_files`: guarda la ruta, el SHA-256 y los metadatos de un archivo que la app ya revisó, así que no es un
dato nuevo.

## E3. Enlace a la política — aceptable solo de forma condicional

La política es `docs/legal/privacidad.md`, el §6.2 de este mismo dictamen. Recomendamos publicarla en el mismo commit
que el README y mantener el enlace. Si el README sale antes, se quita la frase, como propone E3, y se vuelve a poner en
el commit que publique la política. El párrafo de abajo es la versión sin enlace, que vale en los dos casos. Para la
versión con enlace, se añade al final: «Todo el detalle está en la [política de privacidad](docs/legal/privacidad.md).»

Advertencia: la tabla del §6.2.1 tiene los mismos dos defectos. No habla de la vuelta a Quad9 con «Operador». Tampoco
menciona los identificadores del sistema de archivos ni los SHA-256 de lo que contiene cada archivo. Hay que corregirla
antes de publicarla. El §6.2.2 (inglés) necesita la misma corrección.

## Nota «no editado» (archivos elegidos o compartidos sin fila guardada)

No hace falta tocar el texto. «De cada archivo que revisa» dice más de lo que la app guarda, no menos, y eso no
perjudica al usuario. Si un archivo elegido o compartido acaba en cuarentena, su copia y su SHA-256 sí se guardan, y
eso queda cubierto por «la cuarentena».

## Nota del reloj (notificaciones reflejadas)

Sí hace falta un cambio, pero pequeño. Las notificaciones llevan el nombre del archivo, y el sistema o la app del reloj
pueden reflejarlas fuera del móvil. Por eso la frase absoluta «ningún archivo, nombre, […] sale del móvil» no es exacta.
La solución es decir quién envía: «la app no envía fuera del móvil ningún archivo, nombre, […]». No añadimos una frase
sobre relojes: es una función del sistema que el usuario controla, y explicarla alargaría el texto sin ayudar al
lector.

## Párrafo final

--- INICIO ---
EgtKorin analiza en tu móvil y su titular no recibe ningún dato tuyo: la app no envía fuera del móvil ningún archivo, nombre, ruta, hash, resultado ni lista de apps. Solo se conecta a internet para dos cosas: descargar sus listas desde GitHub y, si activas el filtro de webs, reenviar las consultas DNS que no bloquea al DNS de salida que elijas en Ajustes. Si no lo cambias, es Quad9. También usa Quad9 si eliges el de tu operador y tu red no ofrece uno que funcione, y te lo avisa en Ajustes. Esas consultas salen sin cifrar. El antimalware de archivos llega apagado. Si lo activas, pide el permiso de Android «Acceso a todos los archivos» y lo usa solo para leer tus archivos; para mover a su cuarentena un archivo que coincida con la lista de malware conocido (o uno con riesgo, si tú se lo pides); y para devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. De cada archivo que revisa guarda en el móvil la ruta, el SHA-256 y el resultado, y también el tamaño, las fechas y los identificadores del sistema de archivos, que usa para saber si ha cambiado. Si el archivo contiene otros (por ejemplo, un ZIP), guarda también el SHA-256 de cada uno. Esos datos y la cuarentena no entran en las copias de seguridad de Android y se borran al desinstalar EgtKorin. Puedes retirar el permiso cuando quieras en los ajustes de Android.
--- FIN ---
