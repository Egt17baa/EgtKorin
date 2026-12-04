# Política de seguridad

## Informar de una vulnerabilidad

Por favor, **no abra una incidencia pública** para una vulnerabilidad. Use el aviso privado de GitHub:
pestaña **Security** del repositorio → **Report a vulnerability** (avisos de seguridad privados). Indique
qué versión afecta, cómo reproducirlo y el impacto que cree que tiene. Se responderá en cuanto sea
posible y se acordará con usted cuándo publicar la corrección.

Nota para la persona propietaria: el enlace «Report a vulnerability» solo existe si se activa en
**Settings → Code security → Private vulnerability reporting**.

English: please report vulnerabilities privately through the repository's Security tab
("Report a vulnerability"); do not open a public issue.

## Versiones con soporte

Solo se corrigen la rama `main` y la última release publicada.

## Claves de firma

Las listas de bloqueo y la APK se firman con claves que gestiona la persona propietaria del proyecto
(Egt17baa); el procedimiento, la verificación y la rotación están en
[docs/claves.md](docs/claves.md).

Si una clave se ve comprometida o se revoca, el aviso se publicará **en esta sección**, con la fecha,
las versiones afectadas y lo que deben hacer los usuarios. Mientras no haya avisos, no hay ninguna
clave revocada.
