# Pendientes para el Plan 3 (heredados del Plan 2)

Notas que dejaron las revisiones del Plan 2 (canal de listas firmadas). Se tienen en cuenta al
escribir el Plan 3 (app Android).

## Requisitos de la app
- Cargar `data/trackers.json`: el núcleo no lo incrusta y sin `--trackers` la base está vacía.
- La instantánea inicial de listas de la APK se descarga de `lists-current` y se verifica; nunca se compila en el build (KFL2 usa clave aleatoria).
- Aceptar un conjunto de claves públicas de listas (rotación, ver `docs/claves.md`).
- Rechazar manifiestos con `generated_at` demasiado en el futuro (una clave comprometida podría congelar el anti-rollback).
- Mostrar la antigüedad de las listas y avisar cuando estén viejas (GitHub desactiva los flujos programados tras 60 días sin actividad; una fuente caída bloquea la actualización de todas).
- Un análisis incompleto nunca se muestra como limpio (`korin scan` sale con 3).
- Limitar el tamaño de fichero en la frontera JNI (el directorio ZIP de primer nivel ocupa ~3,4× la entrada).
- Avisos de terceros (cargo-about o similar) en la app antes de la primera versión.
- Política de privacidad redactada por el abogado digital (titular: Egt17baa).

## CI y firma
- Flujo de firma de la APK solo en tags; secretos `APK_*`; decidir la firma para F-Droid.
- Fijar `actions/upload-artifact` y `actions/download-artifact` (y las acciones de `core.yml`) a SHA de commit.
- Relanzar un job `publish` antiguo cuando ya hay una publicación posterior repone un manifiesto anterior (los clientes lo rechazan por anti-rollback); añadir comprobación de frescura o documentarlo.
- Un asset con subida a medias cuenta como presente en `release_state`; hoy lo cubre la recuperación manual (§1.11 de `docs/claves.md`).

## Optimización
- Los `.kfl` cambian de nombre en cada compilación (clave SipHash aleatoria), así que los clientes vuelven a descargar todas las listas de dominios cada día. Valorar una clave derivada del contenido sin perder la resistencia a HashDoS.

## Interfaz
- El selector de color de la semilla (Plan 6) debe comprobar el contraste 4,5:1 del texto que se dibuja directamente sobre las manchas (cabecera, «Disponible pronto», botón desactivado) y sobre el relleno de la pestaña seleccionada; hoy solo se verifica para la semilla por defecto.
- Cabecera con acceso a ajustes y «último análisis» en la tarjeta del escudo (spec §7): no están en el Plan 3.
