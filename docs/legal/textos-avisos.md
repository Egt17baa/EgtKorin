<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Textos fijos del canal de avisos de falsos positivos

Textos literales que publica `scripts/fp_triage.py` (`.github/workflows/fp-triage.yml`). T1 a T9: dictamen de la tercera
ronda de C0.2, §4.3 (no publicado, `docs/legal/fuentes-de-datos.md` §10.7), con la vía formal puesta; T5, con la frase
que fijó el abogado el 2026-12-22. T6m y T8m: texto del
abogado para una lista formada con varias fuentes (`docs/legal/dictamenes/2026-12-20-textos-t6m-t8m.md`, director
§114.1). T9b, su cierre y T5p: texto del abogado para una publicación que se lee pero no permite contestar y para un
nombre que solo figura en una lista de «Precaución» (`docs/legal/dictamenes/2026-12-20-textos-t9b-t5p.md`, con sus
condiciones de uso; la última frase de T5p, según la nota de corrección del abogado de
`docs/legal/dictamenes/2026-12-20-fp-report-where-no-permitibles.md`); T9 y su cierre quedan para cuando no se puede
leer la publicación. R0 a R5, R9′ y R10: textos del abogado para la revisión mensual y los vigilantes (R2 sin la última
frase de su segunda viñeta, enmienda 73; su línea «sin comprobar»:
`docs/legal/dictamenes/2026-12-20-r2-sin-comprobar.md`). El flujo solo sustituye los marcadores (`<dominio>`, `<lista>`,
`<fuente>`, `<via-fuente>`, `<fuentes>`, `<fecha>`, `<numero>`, `<fecha-hoy>`, `<n>`, `<m>`, `<numeros>`,
`<sin-comprobar>`, `<ultima>`) por datos propios y añade a T1 a T9 (T6m, T8m, T9b, su cierre y T5p incluidos) la línea
«Respuesta automática de EgtKorin.» / «Automatic reply from EgtKorin.».

## T1 · `malformed`

**Español:**

> No hemos podido leer un nombre de dominio válido en este aviso, así que no se ha comprobado nada. Si quieres
> avisar de un dominio, abre un aviso nuevo con el formulario «Falso positivo» y escribe solo el nombre (por ejemplo,
> `ejemplo.com`).

**English:**

> We could not read a valid domain name in this report, so nothing has been checked. To report a domain, open a new
> report with the "False positive" form and write only the name (for example, `example.com`).

## T2 · `duplicate`

**Español:**

> Ya hay un aviso abierto sobre `<dominio>`: #`<numero>`. Las comprobaciones automáticas se hacen allí. Cerramos este
> para no repetirlas.

**English:**

> There is already an open report about `<dominio>`: #`<numero>`. The automatic checks happen there. We are closing
> this one to avoid repeating them.

## T3 · `over_limit`

**Español:**

> Este aviso se ha cerrado sin comprobarlo porque se ha superado el número de avisos que el proceso automático
> atiende a la vez. Puedes abrirlo de nuevo más adelante. Mientras tanto, quien use EgtKorin puede pulsar «Permitir
> este dominio».

**English:**

> This report was closed without being checked because the number of reports the automatic process handles at a
> time has been exceeded. You can open it again later. In the meantime, anyone using EgtKorin can tap "Allow this
> domain".

## T4 · `add_request`

**Español:**

> EgtKorin no añade dominios a sus listas por avisos: sus listas se forman solo con fuentes públicas que se citan en
> `docs/legal/fuentes-de-datos.md`. Si crees que una web es fraudulenta, puedes comunicarlo a esas fuentes o a las
> autoridades de tu país. Este aviso no se ha valorado y se cierra.

**English:**

> EgtKorin does not add domains to its lists because of reports: its lists are built only from the public sources
> listed in `docs/legal/fuentes-de-datos.md`. If you believe a website is fraudulent, you can report it to those
> sources or to the authorities in your country. This report has not been assessed and is now closed.

## T5 · `not_listed`

**Español:**

> `<dominio>` no figura en las listas publicadas por EgtKorin el `<fecha>`, ni tampoco sus dominios superiores. Esto
> **no es una valoración de la web**: solo significa que las listas de esa publicación no lo incluyen. Si ves un bloqueo
> o un aviso sobre este dominio, puede deberse a una versión anterior de las listas en tu dispositivo, que se corrige al
> actualizarlas.

**English:**

> `<dominio>` is not in the lists published by EgtKorin on `<fecha>`, nor are its parent domains. This **is not an
> assessment of the website**: it only means that the lists in that publication do not include it. If you see a block or
> a warning about this domain, it may come from an older version of the lists on your device, which is corrected when
> the lists are updated.

## T6 · `listed_facts`

**Español:**

> Según las listas publicadas por EgtKorin el `<fecha>`, `<dominio>` figura en la lista de `<lista>` porque lo
> incluye la fuente **`<fuente>`**. EgtKorin no ha valorado esta web: muestra el dato de esa fuente.
>
> - **Para pedir la corrección en origen:** `<via-fuente>`. Si la fuente lo retira, EgtKorin lo deja de incluir en
>   la siguiente publicación de sus listas.
> - **Un aviso aquí no retira el dominio por sí solo.** Un dominio sale de las listas por reglas fijas que se
>   aplican solas (por ejemplo, si es una web conocida y muy visitada) o cuando su fuente lo retira.
> - Mientras tanto, quien use EgtKorin puede pulsar «Permitir este dominio».
> - El proceso automático volverá a comprobarlo cada vez que se publiquen las listas, durante un máximo de 14 días,
>   y te dirá el resultado aquí.

**English:**

> According to the lists published by EgtKorin on `<fecha>`, `<dominio>` is in the `<lista>` list because the
> source **`<fuente>`** includes it. EgtKorin has not assessed this website: it shows that source's data.
>
> - **To ask for a correction at the source:** `<via-fuente>`. If the source removes it, EgtKorin stops including it
>   in the next publication of its lists.
> - **A report here does not remove the domain by itself.** A domain leaves the lists through fixed rules that
>   apply by themselves (for example, if it is a well-known, much-visited website) or when its source removes it.
> - In the meantime, anyone using EgtKorin can tap "Allow this domain".
> - The automatic process will check again each time the lists are published, for at most 14 days, and will post
>   the result here.

## T6m · `listed_facts_multi`

**Español:**

> Según las listas publicadas por EgtKorin el `<fecha>`, `<dominio>` figura en la lista de `<lista>`. En esa
> publicación, la lista de `<lista>` se forma con las fuentes siguientes, y al menos una de ellas lo incluye. EgtKorin
> no ha valorado esta web ni indica cuál de esas fuentes lo incluye: muestra el dato de la lista.
>
> `<fuentes>`
>
> - **Para pedir la corrección en origen:** la vía de cada fuente está junto a su nombre. Cuando ninguna de ellas lo
>   incluya, EgtKorin lo deja de incluir en la siguiente publicación de sus listas.
> - **Un aviso aquí no retira el dominio por sí solo.** Un dominio sale de las listas por reglas fijas que se
>   aplican solas (por ejemplo, si es una web conocida y muy visitada) o cuando ninguna de sus fuentes lo incluye.
> - Mientras tanto, quien use EgtKorin puede pulsar «Permitir este dominio».
> - El proceso automático volverá a comprobarlo cada vez que se publiquen las listas, durante un máximo de 14 días,
>   y te dirá el resultado aquí.

**English:**

> According to the lists published by EgtKorin on `<fecha>`, `<dominio>` is in the `<lista>` list. In that
> publication, the `<lista>` list is formed from the following sources, and at least one of them includes it.
> EgtKorin has not assessed this website and does not say which of those sources includes it: it shows the list's
> data.
>
> `<fuentes>`
>
> - **To ask for a correction at the source:** each source's route is next to its name. When none of them includes
>   it, EgtKorin stops including it in the next publication of its lists.
> - **A report here does not remove the domain by itself.** A domain leaves the lists through fixed rules that
>   apply by themselves (for example, if it is a well-known, much-visited website) or when none of its sources
>   includes it.
> - In the meantime, anyone using EgtKorin can tap "Allow this domain".
> - The automatic process will check again each time the lists are published, for at most 14 days, and will post
>   the result here.

## T7 · `left_lists`

**Español:**

> `<dominio>` ya no figura en las listas publicadas por EgtKorin desde la publicación del `<fecha>`. Los
> dispositivos reciben el cambio cuando actualizan sus listas. Esto no es una valoración de la web.

**English:**

> `<dominio>` is no longer in the lists published by EgtKorin since the publication of `<fecha>`. Devices receive
> the change when they update their lists. This is not an assessment of the website.

## T8 · `still_listed_closed`

**Español:**

> Han terminado las comprobaciones automáticas de este aviso. En la última publicación consultada, del `<fecha>`,
> `<dominio>` sigue figurando en la lista de `<lista>` porque lo incluye la fuente **`<fuente>`**. EgtKorin no ha
> valorado esta web.
>
> - Para pedir la corrección en origen: `<via-fuente>`.
> - El dominio queda anotado para la revisión periódica de las listas.
> - Quien use EgtKorin puede pulsar «Permitir este dominio».
> - Si eres titular del dominio y quieres presentar una reclamación formal: seguridad.egt17baa@gmail.com.

**English:**

> The automatic checks for this report have ended. In the last publication checked, of `<fecha>`, `<dominio>` is
> still in the `<lista>` list because the source **`<fuente>`** includes it. EgtKorin has not assessed this website.
>
> - To ask for a correction at the source: `<via-fuente>`.
> - The domain is noted for the periodic review of the lists.
> - Anyone using EgtKorin can tap "Allow this domain".
> - If you hold the domain and want to make a formal complaint: seguridad.egt17baa@gmail.com.

## T8m · `still_listed_closed_multi`

**Español:**

> Han terminado las comprobaciones automáticas de este aviso. En la última publicación consultada, del `<fecha>`,
> `<dominio>` sigue figurando en la lista de `<lista>`. En esa publicación, la lista de `<lista>` se forma con las
> fuentes siguientes, y al menos una de ellas lo incluye. EgtKorin no ha valorado esta web ni indica cuál de esas
> fuentes lo incluye.
>
> `<fuentes>`
>
> - Para pedir la corrección en origen: la vía de cada fuente está junto a su nombre. EgtKorin lo deja de incluir
>   cuando ninguna de ellas lo incluya.
> - El dominio queda anotado para la revisión periódica de las listas.
> - Quien use EgtKorin puede pulsar «Permitir este dominio».
> - Si eres titular del dominio y quieres presentar una reclamación formal: seguridad.egt17baa@gmail.com.

**English:**

> The automatic checks for this report have ended. In the last publication checked, of `<fecha>`, `<dominio>` is
> still in the `<lista>` list. In that publication, the `<lista>` list is formed from the following sources, and at
> least one of them includes it. EgtKorin has not assessed this website and does not say which of those sources
> includes it.
>
> `<fuentes>`
>
> - To ask for a correction at the source: each source's route is next to its name. EgtKorin stops including it
>   when none of them includes it.
> - The domain is noted for the periodic review of the lists.
> - Anyone using EgtKorin can tap "Allow this domain".
> - If you hold the domain and want to make a formal complaint: seguridad.egt17baa@gmail.com.

## T9 · `lists_unreadable`

**Español:**

> Ahora mismo el proceso automático no puede consultar las listas publicadas de EgtKorin, así que no podemos decir
> si `<dominio>` figura en ellas. Se volverá a intentar automáticamente.

**English:**

> Right now the automatic process cannot read EgtKorin's published lists, so we cannot say whether `<dominio>` is in
> them. It will try again automatically.

## T9, cierre · `lists_unreadable_closed`

**Español:**

> No ha sido posible consultar las listas durante el periodo de comprobación. Este aviso se cierra sin resultado.
> Puedes abrir uno nuevo más adelante. Quien use EgtKorin puede pulsar «Permitir este dominio».

**English:**

> It was not possible to read the lists during the checking period. This report is closed without a result. You can
> open a new one later. Anyone using EgtKorin can tap "Allow this domain".

## T9b · `lists_inconclusive`

**Español:**

> Con las listas publicadas por EgtKorin el `<fecha>` no podemos darte una respuesta sobre `<dominio>`. Esto no es una
> valoración de la web. El proceso automático volverá a comprobarlo cada vez que se publiquen las listas y te dirá el
> resultado aquí.

**English:**

> With the lists published by EgtKorin on `<fecha>` we cannot give you an answer about `<dominio>`. This is not an
> assessment of the website. The automatic process will check again each time the lists are published and will post
> the result here.

## T9b, cierre · `lists_inconclusive_closed`

**Español:**

> Han terminado las comprobaciones automáticas de este aviso. Con las listas publicadas durante el periodo de
> comprobación no ha sido posible darte una respuesta sobre `<dominio>`. Este aviso se cierra sin resultado. Puedes
> abrir uno nuevo más adelante. Quien use EgtKorin puede pulsar «Permitir este dominio».

**English:**

> The automatic checks for this report have ended. With the lists published during the checking period it was not
> possible to give you an answer about `<dominio>`. This report is closed without a result. You can open a new one
> later. Anyone using EgtKorin can tap "Allow this domain".

## T5p · `caution_only`

**Español:**

> Según las listas publicadas por EgtKorin el `<fecha>`, `<dominio>` no figura en ninguna lista de peligro, pero
> figura en la lista de «Precaución» de `<lista>`. Esa lista reúne servicios de ese tipo, con los que se pueden
> publicar enlaces o webs de terceros; **no es una valoración de la web** ni dice que sea peligrosa. En EgtKorin
> produce un aviso de precaución, no un bloqueo. Como no se bloquea, no hay nada que permitir.

**English:**

> According to the lists published by EgtKorin on `<fecha>`, `<dominio>` is not in any danger list, but it is in the
> "Caution" list of `<lista>`. That list gathers services of that type, which can be used to publish third parties'
> links or websites; **it is not an assessment of the website** and does not say it is dangerous. In EgtKorin it
> produces a caution warning, not a block. Since it is not blocked, there is nothing to allow.

## R0 · `tracking_title`

**Español:**

> Revisión mensual de avisos que siguen listados

**English:**

> Monthly review of reports still listed

## R1 · `tracking_body`

**Español:**

> Este aviso lo mantiene un proceso automático, sin IA y sin intervención humana. El día 1 de cada mes vuelve a
> comprobar, con la publicación vigente de las listas, los avisos de falsos positivos que se cerraron con el dominio
> todavía en las listas, y publica aquí cuántos siguen y sus números. No valora ninguna web ni retira nada. La revisión
> de esos avisos por el proyecto se anota en `docs/legal/revision-mensual.md`.

**English:**

> This issue is kept by an automatic process, with no AI and no human involvement. On day 1 of each month it checks
> again, against the current publication of the lists, the false-positive reports that were closed with the domain
> still listed, and posts here how many remain and their numbers. It does not assess any website and removes nothing.
> The project's review of those reports is recorded in `docs/legal/revision-mensual.md`.

## R2 · `relation`

**Español:**

> Relación del `<fecha-hoy>`, hecha con la publicación de las listas del `<fecha>`.
>
> - Avisos que siguen listados: `<n>` (`<numeros>`).
> - Avisos cuyo dominio ha salido de las listas desde la relación anterior: `<m>`.
>
> Esta relación solo comprueba si cada dominio sigue en las listas. No valora ninguna web y no retira nada.
>
> Respuesta automática de EgtKorin.

**English:**

> List of `<fecha-hoy>`, made with the publication of the lists of `<fecha>`.
>
> - Reports still listed: `<n>` (`<numeros>`).
> - Reports whose domain has left the lists since the previous list: `<m>`.
>
> This list only checks whether each domain is still in the lists. It does not assess any website and removes nothing.
>
> Automatic reply from EgtKorin.

## R2, sin comprobar · `relation_unchecked`

Línea de R2 solo cuando `<sin-comprobar>` > 0 (avisos de la relación que este mes recibieron T9b o T5p; no entran
en `<n>`): va justo después de la viñeta de «siguen listados» y antes de la de `<m>`. Si `<n>` = 0, se quita la
viñeta de «siguen listados». R3 nunca mientras `<sin-comprobar>` > 0
(`docs/legal/dictamenes/2026-12-20-r2-sin-comprobar.md`).

**Español:**

> - Avisos que no se han podido comprobar con esta publicación y siguen en la relación: `<sin-comprobar>`.

**English:**

> - Reports that could not be checked with this publication and remain in this list: `<sin-comprobar>`.

## R3 · `relation_empty`

**Español:**

> Relación del `<fecha-hoy>`: no hay avisos que sigan listados. Respuesta automática de EgtKorin.

**English:**

> List of `<fecha-hoy>`: there are no reports still listed. Automatic reply from EgtKorin.

## R4 · `relation_unreadable`

**Español:**

> Relación del `<fecha-hoy>`: el proceso automático no ha podido consultar las listas publicadas de EgtKorin, así que
> este mes no se ha vuelto a comprobar ningún aviso y la relación sigue como estaba. Se volverá a intentar
> automáticamente. Respuesta automática de EgtKorin.

**English:**

> List of `<fecha-hoy>`: the automatic process could not read EgtKorin's published lists, so no report has been
> checked again this month and the list stays as it was. It will try again automatically. Automatic reply from
> EgtKorin.

## R5 · `watchdog`

**Español:**

> Hay `<n>` avisos en la relación y no consta ninguna revisión en `docs/legal/revision-mensual.md` en los últimos 45
> días (última anotada: `<ultima>`). Respuesta automática de EgtKorin.

**English:**

> There are `<n>` reports in the list and no review is recorded in `docs/legal/revision-mensual.md` in the last 45
> days (last recorded: `<ultima>`). Automatic reply from EgtKorin.

## R9′ · `watchdog_relisted`

**Español:**

> Hay `<n>` nombres retirados que una fuente ha vuelto a listar y no consta su revisión reciente en
> `docs/legal/revision-mensual.md`. Respuesta automática de EgtKorin.

**English:**

> There are `<n>` withdrawn names that a source has listed again, and no recent review of them is recorded in
> `docs/legal/revision-mensual.md`. Automatic reply from EgtKorin.

## R10 · `watchdog_relisted_unreadable`

**Español:**

> El proceso automático no ha podido leer los recuentos de la publicación vigente de las listas, así que no puede
> decir si hay nombres retirados vueltos a listar. Se volverá a intentar automáticamente. Respuesta automática de
> EgtKorin.

**English:**

> The automatic process could not read the counts of the current publication of the lists, so it cannot say whether
> any withdrawn names have been listed again. It will try again automatically. Automatic reply from EgtKorin.
