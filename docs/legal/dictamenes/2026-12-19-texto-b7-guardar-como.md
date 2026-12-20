# Dictamen: texto de B-7, `quarantine_kept_document_not_empty`

Fecha de referencia: 2026-12-19. Rama leída: worktree `b7` (commits `2fb23c5`…`736114b`). Antecede: dictamen
del lote legal final, §5.3.1 (M3 y DNH-M3).

## Veredicto: **Cambio** (dos ajustes)

| | Texto final |
|---|---|
| ES | No restaurado: el documento que elegiste ya tiene contenido, o no se pudo comprobar que esté vacío. EgtKorin no ha escrito en él. El archivo sigue en la cuarentena. Para restaurarlo, elige un nombre nuevo; si vuelve a pasar, elige otra ubicación, por ejemplo una carpeta del móvil. |
| EN | Not restored: the document you chose already has content, or EgtKorin could not check that it is empty. EgtKorin has not written to it. The file stays in the quarantine. To restore it, choose a new name; if this happens again, choose another location, such as a folder on the phone. |

## Motivos

1. **«no escribe encima y no lo ha cambiado» → «no ha escrito en él».** La frase propuesta tiene dos partes. La
   primera es una promesa general («no escribe encima»), y no es del todo cierta: entre la comprobación y la apertura
   queda una ventana mínima. Si otra app escribe en el documento justo en ese momento, EgtKorin puede escribir
   encima. Es muy improbable, pero una promesa general en un antimalware se lee como garantía. Por eso basta con
   decir el hecho de este caso, que siempre es cierto cuando se muestra el mensaje: no ha escrito nada. Esto también
   cubre el «no lo ha cambiado» sin repetirlo. La ventana no es un problema de texto. Recomiendo, sin que bloquee la
   publicación, cerrarla en el código si el sistema lo permite (por ejemplo, abrir sin truncar y comprobar el tamaño
   ya con el descriptor abierto), y dejarla anotada en la lista de riesgos residuales de B-7.
2. **«elige un nombre nuevo» no basta siempre.** Un proveedor que nunca informa del tamaño se rechaza siempre. Con
   ese proveedor, elegir un nombre nuevo lleva al mismo mensaje una y otra vez, y el consejo de la app engañaría
   al usuario. La cláusula añadida le da una salida que funciona (otra ubicación). No nombra proveedores ni
   servicios, para no señalar a terceros.

Lo demás se mantiene: «No restaurado: …» y «El archivo sigue en la cuarentena» / «The file stays in the
quarantine» siguen la misma forma que los demás `quarantine_kept_*`. La disyuntiva «ya tiene contenido, o no se pudo
comprobar» es honesta: la app no sabe cuál de los dos casos es y no lo inventa.

## El documento vacío que queda sin avisar: **no necesita texto**

- **No hay riesgo que advertir.** El documento tiene 0 bytes: ni datos del usuario ni nada del archivo marcado. Esto
  lo distingue de M3 (`quarantine_save_as_left_behind`). Allí la copia incompleta puede contener parte de un archivo
  marcado, y por eso se avisa de que no se abra y se borre. Un archivo vacío no cambia la decisión del usuario ni su
  seguridad. Callarlo no es una omisión engañosa, y no hay tratamiento de datos que informar.
- **Dejarlo es lo correcto.** Cuando no se sabe el tamaño, EgtKorin no puede distinguir el documento vacío que creó
  el selector de un documento del usuario. Borrarlo volvería a abrir DNH-M3. Entre dejar un archivo vacío y
  arriesgarse a borrar uno del usuario, la norma de B-7 obliga a lo primero.
- **No añadir «puedes borrarlo».** En el mensaje de rechazo, el documento puede tener contenido. Invitar a borrarlo
  podría hacer perder datos al usuario por consejo de la propia app.
- **Condiciones:** (a) ningún mensaje de una restauración que paró sin escribir debe decir que «no quedó nada» en la
  carpeta. He revisado los `quarantine_kept_*` actuales y ninguno lo dice. (b) Si en el futuro el documento que
  queda pudiera tener bytes del archivo en cuarentena, ese caso pasa a M3 y lleva su aviso.

Borrador profesional para revisión por el abogado responsable.
