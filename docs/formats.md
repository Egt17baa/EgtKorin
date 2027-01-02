# Formatos de fichero de EgtKorin

Especificación de los ficheros que genera `korin` (o el pipeline del plan 2) y que consume el núcleo
Rust en el móvil. Todos los enteros son **little-endian**. Un lector debe rechazar cualquier fichero
que no cumpla exactamente estas reglas; no hay campos opcionales ni compatibilidad hacia atrás.

## KFL2: conjunto de dominios

Uno por categoría (`malware`, `phishing`, `trackers`, `ads`). Lo genera
`korin lists compile --format <hosts|domains|adblock> --out <f.kfl> <entradas>...`, que imprime
`domains=<n> exact=<e> suffix=<s> skipped=<m>`.

### Cabecera (36 bytes)

| Offset | Tamaño | Campo        | Valor                                                      |
|-------:|-------:|--------------|------------------------------------------------------------|
| 0      | 4      | `magic`      | `b"KFL2"`                                                  |
| 4      | 2      | `version`    | u16 = 2                                                    |
| 6      | 2      | reservado    | 0                                                          |
| 8      | 4      | `count`      | u32, número de entradas                                    |
| 12     | 16     | `key`        | clave SipHash de 128 bits, aleatoria (ver «Nombres estables») |
| 28     | 1      | `max_labels` | u8, número de etiquetas de la entrada más profunda          |
| 29     | 7      | reservado    | todo ceros                                                 |

Después vienen `count` valores u64 (8 bytes cada uno), **estrictamente ascendentes**. Longitud total
exacta: `36 + 8 * count`.

### Valor de cada entrada

```
v = (SipHash-2-4(key, nombre_normalizado) & !1) | tipo
```

- `tipo = 1` (**suffix**): bloquea el nombre y todos sus subdominios (reglas adblock `||nombre^`).
- `tipo = 0` (**exact**): bloquea solo ese nombre (ficheros hosts y listas de dominios).
- SipHash-2-4 con salida de 64 bits; `k0 = key[0..8]`, `k1 = key[8..16]` (little-endian), como en la
  implementación de referencia.
- Normalización: minúsculas ASCII, se quita un único punto final; se rechaza si queda vacío, si supera
  253 bytes, si alguna etiqueta está vacía o supera 63 bytes, o si hay caracteres fuera de
  `[a-z0-9-_.]`.
- `max_labels` = máximo número de etiquetas entre las entradas (0 solo si `count = 0`).

La clave se genera con el RNG del sistema **después** de fijar las listas de origen: quien envíe un
nombre a una lista comunitaria no puede elegirlo para que colisione con el de una víctima. Por eso dos
compilaciones independientes de la misma entrada producen bytes distintos con el mismo comportamiento.
La única excepción es `korin lists build --previous-dir` (§ Compilación de listas, «Nombres
estables»): si el conjunto de entradas normalizadas no ha cambiado, se conserva el fichero ya
publicado, con su clave. Un conjunto nuevo **nunca** recibe una clave conocida.

### Búsqueda

Para un nombre consultado normalizado `q` con `L` etiquetas:

1. `q` coincide si contiene `h(q) | 0` o `h(q) | 1` (entrada exacta o sufijo sobre el propio nombre).
2. Cada padre propio `p` de `q` con `2 ≤ etiquetas(p) ≤ max_labels` coincide si contiene `h(p) | 1`.
   Una entrada de una sola etiqueta (`com`) nunca actúa como sufijo.

El resultado es el número de etiquetas de la coincidencia más específica (la primera encontrada,
de `q` hacia sus padres), que el motor usa para la precedencia frente a la lista blanca.

**La pareja con `www.`, solo en las listas de peligro** (`phishing` y `malware`; nunca en `ads` ni
`trackers`): un nombre y el mismo con un solo `www.` delante son un único sitio. La lista publicada no
cambia; lo hace el motor (`www_pair` y `matches_www_pair` en `filter.rs`, `blocking_entries` en
`dns/engine.rs`):

- La pareja de `www.N` es `N`, y la de `N` es `www.N`. `N` tiene al menos dos etiquetas (`www.com` no es
  la pareja de `com`) y no empieza a su vez por otro `www.` así (`www.www.phish.test` no tiene pareja).
- `q` también queda bloqueado si su pareja **es** una entrada, exacta o de sufijo. Un padre de la pareja
  no cuenta, y ningún otro subdominio tampoco: con `phish.test` como entrada exacta, `mail.phish.test` pasa.
  Es un límite a propósito: puede ser el correo o la tienda de una web pirateada, o el cliente de una
  plataforma que nadie tiene apuntada.
- La coincidencia por la pareja vale las etiquetas del nombre **sin** `www.`, y si `q` coincide además por
  sí mismo cuenta la más específica de las dos. Así, un permiso o un nombre de nunca bloquear sobre `N`
  vale también para `www.N` cuando la entrada es `N`. Una entrada `www.N` sigue bloqueando `www.N` aunque
  se permita `N`, y permitir `www.N` no permite `N`, como en cualquier otro nombre y su padre.

El comprobador de enlaces añade dos búsquedas más sobre el mismo conjunto (§ Comprobador: contexto de
listas), con `q` también normalizado:

- `matches_proper_parent(q)`: solo los padres propios `p` de `q` con `2 ≤ etiquetas(p) ≤ max_labels`,
  y cada uno coincide con una entrada de **cualquiera** de los dos tipos (`h(p) | 0` o `h(p) | 1`);
  `q` nunca se busca. Una entrada `duckdns.org` (exacta o de sufijo) da `x.duckdns.org` y no
  `duckdns.org`. Devuelve las etiquetas del padre más específico que coincide.
- `matches_exact_entry(q)`: `q` es él mismo una entrada **exacta** (`h(q) | 0`). Una entrada de sufijo
  para `q` o cualquier entrada de un padre de `q` no lo es.

### Rechazos al cargar

Magic o versión distintos; cualquier byte reservado distinto de cero; longitud distinta de
`36 + 8 * count` (truncado o bytes sobrantes); valores no estrictamente ascendentes (incluye
duplicados); `max_labels = 0` con `count > 0`.

Al escribir, un conjunto con más de `u32::MAX` entradas no cabe en `count`: el serializador devuelve
el error `TooLarge` en lugar de truncar o abortar.

### Reglas de las listas de origen

- **hosts**: `IP nombre [nombre...]` con IP `0.0.0.0`, `127.0.0.1`, `::` o `::1`; entradas exactas. Se
  ignoran `localhost`, `localhost.localdomain`, `local`, `broadcasthost`, `0.0.0.0` e `ip6-*`.
- **domains**: un nombre por línea; entradas exactas. `#` inicia comentario en ambos formatos.
- **adblock**: solo `||nombre^`, sin opciones, como sufijo. En `korin lists build` (lector
  `parse_adblock` de `core/crates/korin-cli/src/formats.rs`; como en
  `suricata-et`) cada línea que no es una entrada cuenta en uno de dos sitios:
  - **`filtered`**, si es una regla bien formada que la política deja fuera: con cualquier opción
    `$...` (por ejemplo `$third-party`: un filtro DNS no puede distinguir primera y tercera parte, o
    `$doc`), una excepción `@@`, una ruta o un puerto, una expresión regular `/.../`, una IP que el
    lector no toma (IPv6 entre corchetes), un comodín `*`, `||nombre` sin `^`, un patrón de URL
    suelto o una regla cosmética (`##`, `#@#`, `#?#`, `#$#`, `#%#`, `$$`…). Nunca entra en el ratio
    de `skipped`;
  - **`skipped`**, si no es una regla bien formada: espacios; `<>"{}#` o la comilla invertida fuera
    de una regla cosmética o de una expresión regular; un nombre vacío o inválido tras `||`
    (`||a..example^`); una lista de opciones `$` vacía o cuya primera opción no es un nombre. Es lo
    único que entra en el ratio (`max_skipped_ratio`): un cambio de formato (una página HTML en
    lugar de la lista) sigue haciendo fallar la compilación. Lo que el ratio ya no ve, una lista que
    pase a tener solo reglas bien formadas pero inútiles (todas `filtered`), lo frenan dos cosas: una
    fuente con 0 entradas válidas hace fallar la compilación, y `--source-min-ratio` (0,5) no deja
    que la fuente baje de la mitad de sus entradas en la compilación anterior (`--previous-sources`;
    no se aplica en la primera compilación de una fuente). Ninguna fuente adblock tiene
    `min_entries`, y `--source-min-entries` vale 1 en la CI. Este control no ve todos los cambios de una fuente.

  `!` es comentario y la cabecera `[Adblock Plus 2.0]` no cuenta. Por eso `!#include x.txt`
  (AdGuard, uBlock) es un comentario: **nunca** se expande ni se descarga nada más que el fichero de
  la fuente, y `||a.example^$doc` se descarta y cuenta en `filtered`
  (`adblock_include_lines_are_not_expanded`, `adblock_doc_rules_are_filtered_and_counted`,
  `adblock_policy_rules_are_filtered`, `adblock_malformed_lines_are_skipped`). Las entradas son
  exactamente las del lector de `korin-core` (`adblock_entries_match_the_core_reader`, y el objetivo de
  fuzz `build_sources`), que usan `korin lists compile` (allí todo lo que no es entrada cuenta en
  `skipped`) y la resta de una fuente `exclude`. La línea `source` de una fuente `adblock` lleva
  ` filtered=<k>` («Informe», abajo).

Los tres formatos siguientes (Plan 5c, Tarea 12; `core/crates/korin-cli/src/formats.rs`) son lectores
por líneas fijos: ni un analizador YAML, ni un motor Suricata, ni expresiones regulares. Lo que no
toman con certeza cuenta en `skipped` (salvo las reglas bien formadas de `suricata-et` que deja fuera
su política, que van a `filtered`, como las de `adblock`); las líneas vacías y las que empiezan por `#` no cuentan.

- **echap-websites** (`ioc.yaml` de Echap): solo los elementos `- <nombre>` de cada clave
  `websites:` (también `- websites:` al empezar un elemento de la lista), como entradas **exactas**.
  El bloque acaba en la primera línea que no es uno de sus elementos (otra clave, el elemento
  siguiente o una línea menos sangrada). Se ignoran sin contar todas las demás claves
  (`names`, `packages`, `certificates`, `c2`, `distribution`…) y los campos de texto libre; un
  elemento de `websites` que no es un nombre (una URL, un `clave: valor`, texto con espacios) y
  un `websites:` con valor en la misma línea (`websites: [a, b]`) cuentan en `skipped`. Admite
  comillas simples o dobles y un comentario ` #` al final. El texto de un escalar de bloque
  (`clave: |`, `clave: >-`…, también un elemento `- |`: toda línea más sangrada que su clave) es
  texto libre: un `websites:` dentro de él no se lee. Ninguna entrada de `data/sources.json`
  lo usa en el 5c (la añade el Plan (ii)).
- **suricata-et** (`emerging-phishing.rules` de Emerging Threats Open; ficha `et-open-phishing`,
  condiciones (a) a (d)). Cada línea es una regla `acción cabecera (opciones)`; las opciones se
  separan por `;` fuera de comillas dobles (`\` escapa). Cada línea cuenta en uno de tres sitios:
  - **`skipped`**, si no es una regla bien formada: sin `acción cabecera (` … `)`, con una comilla sin
    cerrar o texto tras el último `;`, sin `sid`, `msg` o `metadata` o con alguno repetido, un `sid` que
    no es un número, un `msg` sin comillas, un `reference` sin coma, o sin un único `updated_at
    AAAA_MM_DD` que sea una fecha real. Con una fecha de compilación inválida, todas. Es lo único que
    entra en el ratio de `skipped` (`max_skipped_ratio`): un cambio de formato sigue haciendo fallar
    la compilación;
  - **`filtered`**, si está bien formada pero la política la deja fuera; nunca entra en el ratio;
  - una **entrada**, si cumple **todo**:
    - la acción es `alert` (una regla `pass`, que es una excepción, o `drop`/`reject`, nunca);
    - el `sid` está entre **2000000 y 2099999**;
    - cada `reference:url,<destino>` apunta a `proofpoint.com` o `emergingthreats.net` (o a un
      subdominio suyo); las referencias de otro tipo no cuentan;
    - el `msg` no contiene, sin distinguir mayúsculas, `Observed by`, `@`, `h/t`, `compromised` ni
      `legitimate`;
    - el `updated_at` está desde el mismo día **18 meses** antes de la fecha de compilación (la de
      `--generated-at`; el último día del mes si no existe) hasta esa fecha, ambos incluidos; una
      fecha posterior, fuera. Con `max_entry_age_days` (abajo), desde esos días antes si es más
      tarde: el campo solo **acorta** la ventana. La regla que envejece sale en la compilación
      siguiente;
    - quitadas las opciones que no cambian el nombre que casa (`msg`, `reference`, `classtype`,
      `sid`, `rev`, `gid`, `metadata`, `flow`, `fast_pattern`, `nocase`, `target`, `priority`), las
      demás son exactamente una de estas secuencias, con `<buffer>` igual a `dns.query` o `tls.sni`
      y `<n>` un nombre entre comillas sin `|`, `\`, `"` ni `;`:
      `<buffer>; content:"<n>"; bsize:<longitud de n>;` o `<buffer>; bsize:<longitud de n>;
      content:"<n>";` (lo mismo: `bsize` mide todo el buffer) ⇒ `<n>` como entrada
      **exacta**, o `<buffer>; dotprefix; content:".<n>"; endswith;` ⇒ `<n>` como **sufijo** (nunca
      de una sola etiqueta).

  Cualquier otra forma (sin `bsize` o con otra longitud, `startswith`, `endswith` sin `dotprefix`,
  dos `content`, contenido negado o en hexadecimal, `pcre`, otro buffer…) es `filtered`. La línea
  `source` de una fuente `suricata-et` lleva ` filtered=<k>` («Informe», abajo). Su `min_entries` se
  fija con la cuenta medida en la Tarea 15 (`cross_check_sources.py --measure`): con casi todas las
  reglas filtradas, es el suelo que hace fallar cerrado una política que lo filtre todo.
- **hashes-text** (`kind` `hashes`; p. ej. los `.txt` de un zip): una línea aporta un SHA-256 solo
  si, recortada, sin `- ` ni `* ` al principio y sin `,` al final, es exactamente un token de 64
  hexadecimales (mayúsculas o minúsculas). Una línea que contiene `legit` (sin distinguir
  mayúsculas) se descarta y cuenta en `skipped`, aunque tenga un hash; cualquier otra línea sin un
  token así también cuenta.

El formato `json-array` (ScamSniffer) **no existe**: ScamSniffer queda fuera de la V1, y una
fuente con un formato que no está en esta lista se rechaza antes de descargarla
(`scripts/fetch_sources.py`) y al compilar.

## KHS1: conjunto de valores SHA-256

Es el formato de las listas `hashes` (huellas de archivos de malware) y `stalkerware` (huellas de archivos y valores de
parejas de paquete y certificado: «Lista `stalkerware`»). El fichero no dice de qué lista es: lo dice el manifiesto.

Lo genera `korin hashes compile --out <f.khs> <entradas>...`.

| Offset | Tamaño | Campo     | Valor                    |
|-------:|-------:|-----------|--------------------------|
| 0      | 4      | `magic`   | `b"KHS1"`                |
| 4      | 2      | `version` | u16 = 1                  |
| 6      | 2      | reservado | 0                        |
| 8      | 4      | `count`   | u32                      |

Después, `count` digests SHA-256 de 32 bytes, en orden lexicográfico estrictamente ascendente.
Longitud exacta `12 + 32 * count`. Se rechaza además un conjunto que contenga el SHA-256 del fichero
vacío (`e3b0c442…b855`), que coincidiría con cualquier fichero vacío. Al escribir, más de `u32::MAX`
hashes da el error `TooLarge` (`set has more than u32::MAX hashes`). Al leer, no poder reservar
memoria para la copia de los hashes da `OutOfMemory` (`not enough memory for the hash list`; el
proceso no aborta), que a través de JNI sale como `invalid list …: not enough memory for the hash
list`, con el código `memory` (ver «Errores»).

Entrada: un hash hexadecimal de 64 caracteres por línea, o líneas CSV en las que algún campo
(opcionalmente entre comillas dobles) es un hash; gana el primero. `#` comenta la línea.

Entrada por columna (`format: "hashes-csv"` de `sources.json`, `parse_hash_csv_column`): la cabecera es
la primera línea no vacía que no empieza por `#`, y solo se lee el campo de la columna cuyo nombre es
exactamente `column` (tras quitar espacios y comillas); **nunca** se mira otra columna. Se toleran un
BOM inicial, el fin de línea CRLF, las líneas vacías y las líneas `#` antes de la cabecera. Tras la
cabecera, una fila que empieza por `#` se salta y **cuenta** en `skipped` (pendiente CORE-P28: nunca se
pierde en silencio). Comillas RFC 4180 en una sola línea: un campo
entre comillas dobles admite comas y `""` es una comilla; una comilla solo abre un campo al principio
de este, y tras la de cierre solo puede haber espacios antes de la coma. Una fila se **salta** (cuenta
en `skipped`) si tiene una comilla sin cerrar o texto tras la de cierre, más de `CSV_MAX_LINE` (64 KiB)
bytes, más de `CSV_MAX_FIELDS` (256) campos, un número de campos distinto del de la cabecera, o si el
campo de la columna no es exactamente 64 caracteres hexadecimales (mayúsculas o minúsculas; una fila
con `U+FFFD` de la lectura con pérdida tampoco lo es). Errores (`CsvHashError`): sin cabecera, o con una
comilla sin cerrar (`NoHeader`); la cabecera no tiene la columna (`MissingColumn`) o la tiene dos veces
(`DuplicateColumn`); cabecera de más de 64 KiB o de más de 256 campos (`HeaderTooLarge`). Como en la
entrada por líneas, el SHA-256 del fichero vacío se devuelve y lo quita `HashSet256::build` (`korin lists
build` no lo cuenta como entrada de su fuente).

### Lista `stalkerware`

Una lista propia de apps espía conocidas (*stalkerware*), aparte de `hashes`: `stalkerware-<16 hex>.khs`, en formato
KHS1. Junta dos clases de valores, que no se distinguen dentro del fichero: el SHA-256 de un archivo APK y el valor de
una pareja de paquete y certificado. Lo de abajo basta para rehacerla con los mismos datos.

**Valor de una pareja de paquete y certificado** (`package_certificate_value` en `korin-core`,
`scripts/package_certificate.py`): el SHA-256 de estos bytes ASCII, con dos saltos de línea (`0x0A`) y ninguno al final:

1. `egtkorin-package-certificate-v1` y un salto de línea. Separa este valor del SHA-256 de cualquier archivo.
2. El nombre del paquete tal cual, con sus mayúsculas, y un salto de línea.
3. El SHA-1 del certificado de firma en DER, en 40 hexadecimales en minúsculas.

El paquete debe cumplir `[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+` y tener como mucho 255 bytes; el certificado,
ser de 40 hexadecimales (de entrada, en mayúsculas o minúsculas). Si no, no hay valor. Es SHA-1 porque es lo que da la
fuente: aquí identifica un certificado, nunca prueba la integridad de nada. Un paquete solo o un certificado solo no
tienen valor y no pueden coincidir. Vectores, con el paquete `com.example.vector` (91 bytes en los dos casos):

| Bytes que hacen de certificado | SHA-1 | Valor |
|---|---|---|
| `egtkorin test certificate 1` | `9ba9a0d0cbbc7be91ad484176ed38f58d8a339e0` | `21d5e6f5ac30ab78a7422ad96032e0b49bd2f3234d8554210dcab6102ebde43c` |
| `egtkorin test certificate 2` | `90097a76c62a20394a45646b996233d16e79e295` | `80a9c30120f2278d725f9508e6f5fc6a8df8913a45e1f628983ec977ddac1e04` |

**Entrada** (`parse_stalkerware_csv`): el mismo CSV con cabecera de «Entrada por columna», con las mismas reglas y
límites, y cuatro columnas: la del hash (`column`), la del paquete y la del certificado (`pair_columns`) y la del nombre
de la app (`exclude_apps`), que se lee solo para excluir. Que falte una o esté repetida es un error. Cada fila da la
huella de su archivo y, si tiene certificado, su pareja. Una fila sin certificado da solo la huella; una con un
certificado o un paquete que no hacen pareja, también, y se cuenta como saltada. Si más de `max_skipped_ratio` de los
certificados no hacen pareja, es un cambio de formato de la fuente.

**Solo entra lo que alguien ha mirado.** De una fila se usa algo solo si el nombre de su app es uno de los de
`reviewed_names` de la fuente. La de un nombre que no está no se usa: no es un error, no retiene la fuente y no quita
otras; se cuenta aparte (` not_reviewed=<k>` en la línea `source`). Un archivo o una pareja que da también una fila de un
nombre revisado se queda. En `data/sources.json` un nombre se escribe siempre como el SHA-256, en hexadecimal en
minúsculas, de su texto exacto en UTF-8 (el de la celda, sin los espacios de los lados), sin salto de línea:
`printf %s 'Una app' | sha256sum` da `2743f8e84601beb0d14bb8b954150af50773fb92c6c01fedfd41e7be6aca9304`.
Un nombre solo se añade después de que una persona lo haya mirado.

**Una fila saltada que nombra algo que se quita** (la línea tal como viene contiene un nombre, sin distinguir mayúsculas, o un paquete de los de abajo, o una de sus partes
entre comas tiene un valor de `names_also`) es un error del fichero entero: no se sabe qué huella habría que quitar. La fuente queda
retenida ese día y solo falta su lista.

**Lo que se quita.** Una fila no da **ni** huella **ni** pareja si:

1. su app (recortada) es uno de los nombres de `<id>.apps`, sin distinguir mayúsculas, o su valor es uno de `names_also`;
2. su paquete es uno de los de `<id>.packages`, o el de una fila quitada por 1, se llame como se llame su app; o
3. su huella o su pareja es también la de una fila quitada por 1 o por 2, esté donde esté: quitar gana siempre, también a un nombre revisado.

Con varias fuentes, lo que quita una no lo trae otra. Si su certificado es uno de los de `--public-test-certificates`
(claves de prueba públicas, con las que puede firmar cualquiera), la fila da solo su huella, nunca la pareja. Antes de
escribir nada, la compilación vuelve a leer las descargas y la lista terminada, y falla con 2 (`stalkerware_excluded_app`, con el
recuento y sin nombres) si queda en ella un valor de una fila de 1 o 2. `scripts/check_echap.py` repite la comprobación
con otra lectura, en Python: línea a línea y con los mismos límites, sin contar las filas saltadas; también mira que no
haya en la lista nada que solo dé una fila de un nombre sin revisar.

## KPS1: sufijos públicos

La Public Suffix List (<https://publicsuffix.org/>) en la forma que carga el comprobador de enlaces
(`check::psl`). Sirve para hallar el dominio registrable (eTLD+1) de un host y para reconocer un
dominio suelto en un texto; **nunca** la carga el filtro DNS.

**Licencia del contenido.** Las reglas son de la Public Suffix List, Mozilla Foundation and
contributors, bajo **MPL-2.0** (texto en `LICENSES/MPL-2.0.txt`; aviso en NOTICE). El código que la lee y
la escribe es GPL-3.0-only: la MPL-2.0 es de alcance por fichero. Un fichero KPS1 es una forma
transformada de la lista («Modification», MPL §1.10), así que su forma fuente, el
`public_suffix_list.dat` descargado de publicsuffix.org, se publica bajo MPL-2.0 junto a la lista
compilada: `publish_lists.py` adjunta a la misma release el asset `source-psl-<16 hex>.tar.gz` con ese
fichero y su `BUILD.json` (Tarea 13 del Plan 5c). La lista solo se descarga de
`https://publicsuffix.org/list/public_suffix_list.dat`, nunca a través de un *crate*.

### Formato

Texto UTF-8 sin BOM, con `\n` como fin de línea (sin `\r`), y cada línea terminada por `\n`, la última
incluida:

1. La línea `KPS1`.
2. Una regla por línea, al menos una, en ASCII, de una de tres formas:
   - `nombre`: `nombre` es un sufijo público;
   - `*.nombre`: cualquier etiqueta bajo `nombre` es un sufijo público (no `nombre` mismo);
   - `!nombre`: excepción a un comodín; `nombre` no es un sufijo público, su padre sí. Tiene al
     menos dos etiquetas.

Cada `nombre` es exactamente lo que `check::parse_host` hace de él: minúsculas, punycode, sin punto
final, etiquetas de 1 a 63 bytes en `[a-z0-9-_]`, ≤ 253 bytes, y una última etiqueta que no sea un
número (que el estándar URL leería como IPv4). Las líneas van **ordenadas por bytes y sin repetir**.
No hay comentarios ni líneas vacías.

### Rechazos al cargar

Una sola línea mala invalida el fichero entero (`PslError`; los mensajes no llevan texto de la entrada):

- más de **2 MiB** (`TooLarge`, antes de leerlo) o más de **50 000** reglas (`TooManyRules`);
- la primera línea no es exactamente `KPS1` (un BOM, `\r` o minúsculas incluidos) (`BadMagic`);
- una línea que no es una regla válida, vacía, con espacios, con `\r`, sin `\n` final, con bytes no
  ASCII o UTF-8 inválido, o un fichero sin reglas (`BadRule { line }`, con la línea contada desde 1;
  la cabecera es la línea 1);
- una regla que no va después de la anterior en orden de bytes, repetida incluida (`NotSorted`).

**Falla cerrado.** No hay un valor vacío ni por defecto: si el fichero no carga no hay PSL, y quien la
necesita lo trata como lista ausente (problema `ListMissing(Psl)`, resultado incompleto). Una PSL que
no carga nunca se toma por una PSL en la que nada es sufijo público, que haría pasar por conocido un
dominio registrable desconocido.

### Búsqueda

`registrable(host)` sigue el algoritmo de publicsuffix.org sobre las etiquetas del host, de derecha a
izquierda: una regla casa si sus etiquetas coinciden con las últimas del host (`*` casa con una
etiqueta cualquiera). Si casa una excepción, prevalece (la de más etiquetas) y su sufijo público es la
excepción sin su etiqueta izquierda; si no, prevalece la regla que casa con más etiquetas; si no casa
ninguna, la regla por defecto `*` (una etiqueta). El dominio registrable es el sufijo público más una
etiqueta, devuelto como trozo del propio host. Quien llama pasa `Host::ascii` de un host de tipo
`HostKind::Domain`; una dirección IP se distingue antes, por su `HostKind`. Es `None` si el host es él
mismo un sufijo público, y también si se sale del alfabeto o de la forma de un dominio tal como lo
escribe `check::parse_host`: vacío o de más de 253 bytes, una etiqueta vacía o de más de 63 bytes (así
que un punto al principio o al final), un byte fuera de `[a-z0-9-_.]` (así que mayúsculas y no ASCII), o
una última etiqueta que es un número (`127.0.0.1`, `a.0x1f`). No comprueba UTS-46: una etiqueta `xn--`
que no es punycode válido se toma tal cual. Por eso `None` no dice cuál de estos casos es: «es un
sufijo», «no es un nombre de dominio» y «es una dirección» se ven igual. `is_known_suffix(nombre)` es
cierto solo si `nombre` entero es un sufijo público por una regla de la lista, no solo por la regla por
defecto.

Con la lista real (unas 10 600 reglas, 150 KB en KPS1) cargar cuesta unos 1,6 ms en un portátil x86-64;
cada búsqueda son a lo sumo 3 búsquedas binarias por etiqueta, sin reservar memoria. Con un KPS1 hostil
del peor caso (50 000 reglas con dos etiquetas `xn--` cada una, unos 1,45 MB, que pasan todas por
UTS-46) cargar cuesta unos 58 ms en el mismo portátil, y quizá 5 veces más en un móvil lento. Se carga
una vez y tras verificar su firma, pero no debe cargarse en un camino en el que la latencia importe.

### Conversión desde `public_suffix_list.dat`

`kps1_from_psl_dat` (la usa `korin build`) lee el texto (≤ 8 MiB, si no `TooLarge`; se tolera un BOM):

- exige las secciones `// ===BEGIN ICANN DOMAINS===` … `// ===END ICANN DOMAINS===` y
  `// ===BEGIN PRIVATE DOMAINS===` … `// ===END PRIVATE DOMAINS===`, cada una abierta y cerrada una vez;
  si falta alguna, queda abierta o no hay ninguna regla, `BadMagic`; un marcador fuera de sitio o una
  regla fuera de las dos secciones es `BadRule { line }`;
- quita los comentarios (`//`) y las líneas vacías: llevan nombres y correos de personas y no entran en
  la app (`docs/legal/fuentes-de-datos.md` §4.8);
- lee cada regla hasta el primer espacio, como dice el formato de la PSL, y la pasa por
  `check::parse_host` (Unicode a punycode, mayúsculas a minúsculas); como en cualquier host, los
  puntos U+3002, U+FF0E y U+FF61 separan etiquetas igual que `.`; una regla que no da un dominio, o
  que lleva `%` o termina en punto (`.` o uno de esos tres), rechaza el texto entero con
  `BadRule { line }`;
- ordena por bytes, junta las repetidas (la misma regla en Unicode y en punycode), aplica los límites
  de KPS1 y comprueba que el resultado carga.

## confusables.txt: letras que se confunden

La tabla oficial de caracteres confundibles de Unicode (UTS #39), que usa el comprobador de enlaces
(`check::confusables`) para el «esqueleto» de un nombre: dos nombres que se ven iguales tienen el mismo
esqueleto (`раураl`, en cirílico salvo la `l`, y `paypal` dan `paypal`).

**Licencia y versión.** Es `core/crates/korin-core/data/confusables.txt`, copia **sin modificar** de
`https://www.unicode.org/Public/security/latest/confusables.txt`, bajo **Unicode-3.0** (excepción nominativa del
titular; texto en `LICENSES/Unicode-3.0.txt`, aviso en NOTICE, ficha `unicode-confusables` de
`docs/legal/fuentes-de-datos.md`). Versión fijada **18.0.0** (`CONFUSABLES_VERSION`, la línea `# Version:` del
fichero), SHA-256 `6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92` (`CONFUSABLES_SHA256`); una
prueba comprueba los dos valores contra el fichero y contra la ficha. No lleva cabecera SPDX
(`scripts/check_spdx_headers.py`, `EXCEPTIONS`). Se actualiza solo a mano, con una versión nueva fijada y su
SHA-256.

**Empaquetado.** Entra en la biblioteca con `include_str!` (≤ 2 MiB, comprobado al compilar) y se analiza una
sola vez, en el primer uso (`LazyLock`): unos 2 ms y unas 6 700 entradas. No se descarga nunca, no viaja en el
canal de listas ni tiene entrada en `data/sources.json`; cambia solo con una versión nueva de la app.
**Tamaño:** el texto entero (763 128 bytes, unos **745 KiB**, la mayor parte comentarios) queda en `.rodata` de la
`.so` de **cada ABI**; como AGP guarda las bibliotecas nativas sin comprimir, son unos 745 KiB por ABI en el APK,
más unos 100 KB de memoria tras el análisis. Una copia sin comentarios generada al compilar dejaría unos 140 KB de
líneas de datos, pero ya no sería el fichero sin modificar: es una decisión del plan, no un ajuste.
El fichero va en `.gitattributes` con `-text -whitespace`: git no le cambia los finales de línea (con
`core.autocrlf` el SHA-256 dejaría de cuadrar) ni avisa de sus espacios finales, que son de Unicode.

**Lectura.** Cada línea de datos es `origen ; prototipo ; MA # comentario`, con puntos de código en hexadecimal;
las líneas que empiezan por `#` y las vacías se saltan. Una línea mal formada, repetida o con un prototipo de más
de **18** puntos de código (`MAX_PROTOTYPE_CHARS`) no se carga; una prueba exige que el fichero fijado cargue
entero (tantas entradas como su línea `# total:`).

**Esqueleto** (`skeleton`), carácter a carácter:

1. pliega las letras latinas con diacrítico de U+00C0–U+017F que tienen descomposición canónica a su letra
   base (`á` → `a`, `Ş` → `S`), con una tabla propia; las que no la tienen (`Æ`, `Ø`, `ß`, `Ł`, `ı`, `Œ`…) quedan
   para `confusables.txt`;
2. cambia el carácter por su prototipo de `confusables.txt`, si lo tiene;
3. pasa a minúsculas ASCII. Si la minúscula tiene a su vez prototipo (en 18.0.0, solo `m` → `rn`) se usa ese
   prototipo, para que un carácter cuyo prototipo es `M` (la Μ griega) y la `m` latina den lo mismo.

El resultado es su propio esqueleto; cada carácter da a lo sumo 18 puntos de código (`MAX_PROTOTYPE_CHARS`) y
la salida tiene a lo sumo **10 bytes por byte** de entrada (`MAX_SKELETON_BYTES_PER_INPUT_BYTE`; U+FDFA, 3 bytes,
da 30); una prueba lo comprueba para todos los valores escalares. Sirve solo para comparar, nunca para
mostrarlo. **Entrada:** `skeleton` no devuelve error, así que ni mide ni corta: quien llama acota la entrada (un
host de `check::parse_host` tiene a lo sumo 253 puntos de código) y **no** la recorta, porque el esqueleto de un
nombre cortado no es el del nombre. Se le pasa `Host::unicode` (en NFC), nunca `Host::ascii` (el esqueleto de
`xn--…` no compara nada) ni texto sin normalizar. **Limitaciones:** la tabla no pliega todas las letras parecidas;
los hosts que da
`check::parse_host` ya vienen en NFC y en minúsculas (UTS #46). `I` mayúscula es `l` en UTS #39: el esqueleto no
es una conversión a minúsculas.

### Mezcla de alfabetos (`check::scripts`)

`script_of` da la clase de alfabeto de un carácter con una tabla **propia** de rangos de bloques Unicode (datos de
hecho; no es `Scripts.txt`, que necesitaría otra excepción): `Common` (cifras, puntuación, símbolos, espacios y
marcas combinantes), `Latin`, `Greek`, `Cyrillic`, `Armenian`, `Hebrew`, `Arabic`, `Devanagari`, `Thai`,
`Georgian`, `Hangul`, `Han`, `Hiragana`, `Katakana`, `Bopomofo` y `Other` (cualquier otro alfabeto o un punto de
código que la tabla no conoce). Es gruesa: un bloque entero toma el alfabeto de sus letras (la coma árabe o el
danda devanagari cuentan como su alfabeto). Se ha cotejado con `Scripts.txt` 18.0.0 (sin copiarlo): toda letra,
número-letra o marca de esos alfabetos del plano básico tiene aquí su clase (las letras modificadoras latinas
U+02B0–U+02B8 y U+02E0–U+02E4, las letras griegas del bloque fonético U+1D26–U+1D2A, U+1D5D–U+1D61, U+1D66–U+1D6A
y U+1DBF, los números romanos, el hangul y el katakana encerrados de U+3200–U+33FF; el braille es `Other`). Las
letras de esos alfabetos fuera del plano básico (extensiones, letras matemáticas árabes, suplementos de kana) son
`Other`. Algunos caracteres se **mantienen en una clase con nombre**: las coptas U+03E2–U+03EF en `Greek`, el sello
pequeño U+3D000–U+3FC3F en `Han` y ocho
letras que `Scripts.txt` llama `Common` pero cuyo `ScriptExtensions.txt` nombra su alfabeto (U+0374 griega, U+0640
árabe, U+3006 han, U+30FC, U+FF70, U+FF9E y U+FF9F katakana, U+A788 latina), más U+A9CF (javanesa, `Other`). Las
demás diferencias solo cuentan como su alfabeto un signo `Common` de dentro de un bloque, lo que puede dar mezcla
de más pero nunca la oculta.

`is_mixed_script(etiqueta)` es cierto si hay dos o más clases distintas de `Common`, salvo que todas quepan en
una combinación que UTS #39 «Highly Restrictive» permite: `{Latin, Han, Hiragana, Katakana}`,
`{Latin, Han, Bopomofo}` o `{Latin, Han, Hangul}` (o un subconjunto). `Other` junto a cualquier otra clase es
mezcla. Un `false` solo dice
que esta tabla no ve mezcla, **nunca** que la etiqueta sea segura (invariante 1).

## Comprobador: contexto de listas

`check::CheckLists` reúne lo que lee cada comprobación del comprobador de enlaces, mensajes y QR (plan
5c, Tarea 6). Se carga una vez por contexto con `CheckLists::load` y después solo se lee. Cada hueco
(`ListSlot`, con su código en `snake_case`) es una lista o un fichero de datos:

| Hueco | Código | Formato | Uso |
|---|---|---|---|
| `Phishing` | `phishing` | KFL2 | contexto `danger` |
| `Malware` | `malware` | KFL2 | contexto `danger` |
| `Shorteners` | `shorteners` | KFL2 | acortadores («Precaución») |
| `Hosting` | `hosting` | KFL2 | alojamientos gratuitos y DNS dinámico («Precaución») |
| `Psl` | `psl` | KPS1 | dominio registrable |
| `Brands` | `brands` | `marcas.json` (UTF-8) | marcas («Precaución») |
| `Params` | `params` | lista de parámetros (UTF-8) | limpieza del enlace |

Para cada hueco quien llama da `NotGiven` (nada), `Unreadable` (lo tenía, pero no pudo leerlo; por
ejemplo, un fichero que no abre) o los bytes del fichero. **Ausente nunca es vacío:** un hueco sin dar
queda en `missing` como `(hueco, NotGiven)`; uno que no se pudo leer, o cuyos bytes no validan (KFL2 o
KPS1 con cualquier rechazo de su formato, texto que no es UTF-8, `marcas.json` o parámetros que no
cumplen lo de abajo), como `(hueco, Unreadable)`, y su acceso da `None`. `load` nunca falla. Un
fichero válido sin entradas solo existe en KFL2 (`count = 0`); KPS1, `marcas.json` y la lista de
parámetros sin entradas no validan. Quien llama debe informar de cada hueco de `missing`: una lista
que no cargó nunca pasa por una lista en la que nada coincide.

**Ausente por el manifiesto no es un hueco** (plan 5c, Tarea FP-7): quien llama
puede dar además `AbsentByManifest` («el manifiesto firmado instalado no nombra este tipo y el canal no
lo retuvo»). Solo vale para `malware`: queda en `missing` como `(malware, AbsentByManifest)`, no da
ningún problema y `CheckLists::notes` da `["no_list:malware"]`, la nota de todo informe del contexto.
Para cualquier otro hueco `AbsentByManifest` es `NotGiven`: `phishing`, las listas de «Precaución» y los
datos ausentes siguen siendo un hueco. Una lista nombrada que no carga, o retenida por el canal, nunca
llega como ausente.

### Peligro y permisos del usuario

- **`danger`**: un `DnsEngine` con **solo** las listas `phishing` y `malware` y, como lista de
  permitidos, los nombres de nunca bloquear que recibe el filtro (`check::reserved_never_block`, abajo),
  cada uno concedido para **todas** las categorías, igual que la app configura el filtro DNS. «Peligro» es `danger.blocking_entry(host)`: la primera categoría en orden de
  prioridad (malware, phishing) cuya lista casa con `host` según § KFL2, «Búsqueda», y cuyo bloqueo no
  anula ningún permiso, con las etiquetas de la entrada más específica que casa. Son las mismas reglas
  del filtro (`DnsEngine::decide` llama a `blocking_entry`), así que el comprobador y el filtro no se
  contradicen nunca (diseño 5c §11 bis.2). Una lista `phishing` o `malware` ausente no está en
  `danger`, y solo `missing` lo dice.
- **`user`**: un `DnsEngine` sin listas, con las excepciones del usuario (`allow`, cada una con sus
  categorías; una sin categorías es solo para `trackers` y `ads`). «Tú permitiste este dominio en el
  filtro» es `CheckLists::user_allows(host)`: `host` es «Peligro» y
  `user.allow_depth_for(host, cat) >= depth` (la regla del filtro para phishing y malware) se cumple para
  **cada** `(cat, depth)` de `danger.blocking_entries(host)`, todos los bloqueos que no anula nunca
  bloquear, no solo el primero. Así la nota solo sale cuando el filtro, que junta las excepciones del
  usuario con nunca bloquear, deja pasar `host` por todas las listas de peligro: un nombre en `phishing`
  y en `malware` que el usuario permitió solo para `phishing` no la lleva. **No cambia el nivel**
  (diseño 5c §11 bis.3). Nunca bloquear no es una excepción del usuario y no entra en `user`.
- **Tope de nunca bloquear**: el filtro recibe solo los nombres que elige `EngineConfig.reserved`
  (`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/EngineConfig.kt:144-153`, tras
  `parseNeverBlock`): normalizados, sin los inválidos, sin repetidos (queda el primero), en el orden del
  fichero, a lo sumo **256** (`AllowListPolicy.NEVER_BLOCK_ENTRIES`, `AllowListPolicy.kt:20`) y a lo sumo
  **96 KiB** de su JSON (`NEVER_BLOCK_BYTES`, `:21`; cada entrada es el nombre más 67 bytes con su coma,
  así que con nombres de a lo sumo 253 bytes manda siempre el tope de 256). `check::reserved_never_block`
  hace la misma elección con las mismas cifras (`check::limits::NEVER_BLOCK_ENTRIES` y
  `NEVER_BLOCK_BYTES`; una prueba las compara con `AllowListPolicy.kt` y la regla con `EngineConfig.kt`)
  y `CheckLists::load` solo pone esos nombres en `danger`: un nombre más allá del tope, que el filtro
  sigue bloqueando, sigue siendo «Peligro». La entrada es la **salida** de `parseNeverBlock` (N1): por
  JNI, `nativeCheckOpen` rechaza un nombre que no está ya normalizado (§ Comprobador: configuración,
  informe y errores), porque una línea cruda con comentario daría un nombre que el filtro no recibe.
  Sobre esa salida la elección es idempotente: da lo mismo pasarle todos los nombres o los que la app
  ya eligió.

### Qué cubre nunca bloquear

Las piezas se citan por nombre de función, que no se mueve al cambiar el fichero:

- **En la compilación** (`core/crates/korin-cli/src/build.rs`, `apply_never_block`, que `finish` llama
  para los tipos de dominios que bloquean): quita la entrada **igual** a un nombre protegido y la
  entrada de **sufijo** que es padre propio de uno (`proper_parents`). **No** quita un subdominio de un
  nombre protegido: una entrada `x.google.com` de una fuente se queda en `ads`/`trackers`. En
  `phishing`/`malware` la quita antes la regla 1 del control de falsos positivos
  (`core/crates/korin-cli/src/fp.rs`, `danger_rule`), que mira la cadena de la entrada hasta su dominio
  registrable («Control de falsos positivos»). Los tipos de «Precaución»
  (`shorteners`, `hosting`, `psl`) no pasan por ella (`finish` los lleva a `caution_entries`;
  «Compilación de listas», «Tipos de Precaución»).
- **En el filtro y en el contexto `danger`** (`core/crates/korin-core/src/dns/engine.rs`: `allow_depth`,
  `blocking_entries`, `blocking_entry` y `decide`):
  cada nombre de nunca bloquear que cabe en el tope se envía como permiso de todas las categorías
  (`AllowEntry.neverBlock`, en
  `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/EngineConfig.kt`) y casa con su
  nombre y **todos sus subdominios**. Contra `ads`/`trackers` siempre gana (`blocking_entries`); contra
  `phishing`/`malware`, solo si tiene al menos tantas etiquetas como la entrada que bloquea: `google.com` no
  tapa una entrada de phishing `sites.google.com`.
- Por tanto nunca bloquear **no da «Peligro» ni lo quita** en un subdominio más profundo listado, y
  **no dice nada** de una página bajo el host de una plataforma grande: eso es la sección de sitios
  exactos de `hosting` (Tareas 7, 11 y 14), que se lee con `matches_exact_entry`; el resto de
  `hosting` solo vale para subdominios (`matches_proper_parent`).

### `marcas.json`

```json
{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}
```

Con los campos opcionales (`homonyms`, `names`, `names_cased`; si faltan, son listas vacías):

```json
{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo","ejm"],"domains":["ejemplo.test"],
  "homonyms":["ejemplo-ciudad.test"],"names":["Ejemplo Bank","Ejem"],"names_cased":["Ejemplo","EJM"]}]}
```

`check::parse_brands` acepta el fichero entero o nada (`CheckDataError`):

- a lo sumo **256 KiB** (`MAX_BRANDS_JSON_BYTES`), medido antes de leerlo (`TooLarge`);
- JSON con exactamente esa forma: objetos (nunca la forma de *array* de un `struct`), sin campos
  desconocidos, ausentes ni repetidos (`Json`); `version` es **1** (`UnsupportedVersion`);
- de **1** a **500** marcas (`MAX_BRANDS`; ninguna es `Empty`, más es `TooMany`);
- `id`: de 1 a 64 bytes de `[a-z0-9-]` (`BadId`), sin repetir en el fichero (`DuplicateId`);
- `tokens`: de 1 a **32** (`MAX_BRAND_TOKENS`), distintos, cada uno de **3** (`MIN_BRAND_TOKEN_CHARS`)
  a 63 caracteres de `[a-z0-9]` (`BadToken`). Un token de **3** caracteres solo casa **exactamente**
  como parte entera (etiqueta entera o parte entre guiones del host; en una ruta, pieza o parte
  exacta), **nunca** por `skeleton` ni por parecido (`MIN_LOOKALIKE_TOKEN_CHARS` = 4);
- `domains`: de 1 a **256** (`MAX_BRAND_DOMAINS`: cabe la lista de webs de país que publica
  un titular; el tope de bytes del fichero acota el total), distintos, cada uno ya normalizado
  (`domain::normalize` lo deja igual: minúsculas, sin punto final, `[a-z0-9-_.]`, etiquetas de 1 a 63
  bytes, a lo sumo 253) y con al menos dos etiquetas (`BadDomain`);
- `homonyms` (opcional): dominios de **otro titular con el mismo nombre** (la
  web de un ayuntamiento que se llama como un banco), **del propio titular** para páginas de sus
  usuarios (`paypal.me`) o para enlaces cortos (`apple.news`), o **nombres bajo un registro reservado a un
  Estado** (`.mil`), sin afirmar quién es su titular. Las reglas y el tope de `domains` (de 0 a **256**,
  distintos, normalizados, al menos dos etiquetas), y ninguno puede estar también en `domains` de la
  misma marca (`BadHomonym`). En un host que es uno de ellos o cuelga de él, **esa** marca no da
  `brand_in_domain` ni `confusable_brand`. Un homónimo **nunca es oficial**: no calla las señales de
  otra marca ni ninguna otra señal, y no cuenta como «el enlace va a la web oficial» de la marca
  nombrada en un mensaje;
- `names` (opcional): nombres de la marca tal como se escriben en un mensaje, que casan en cualquier
  caja. Cada nombre, en `names` o en `names_cased`: de 1 a **4** palabras (`MAX_BRAND_NAME_WORDS`)
  separadas por **un** espacio, sin espacio al principio ni al final; solo letras (Unicode
  alfabéticas, en NFC), dígitos `0-9`, espacio, `-`, `'`, `.` y `&`; a lo sumo **64** bytes
  (`MAX_BRAND_NAME_BYTES`) y al menos **3** letras o dígitos (`MIN_BRAND_NAME_CHARS`); a lo sumo **16**
  por lista (`MAX_BRAND_NAMES`). Un nombre corto va aquí como cualquier otro (`Ejem` casa con «Ejem:
  …»): la regla «un nombre de 4 letras o menos va en `names_cased`, en mayúsculas» está
  **retirada**. Ningún nombre se repite en la marca, en las dos listas juntas, ni en
  otra marca, comparando con `check::fold_for_match` (minúsculas, sin acentos latinos ni caracteres de
  ancho cero, `skeleton`): dentro de la marca es `BadName`, entre marcas `SharedName` (el índice es el
  de la marca posterior);
- `names_cased` (opcional): nombres que también son palabras corrientes o lugares, que casan solo como
  están escritos. Las reglas de `names`, y cada uno empieza por mayúscula (`BadName`). Una entrada
  escrita **toda en mayúsculas** solo casa con una palabra toda en mayúsculas. Se escriben como se
  escriben normalmente («Correos», «Santander»); todo en mayúsculas solo las siglas que también son
  palabras («ING», «UPS»). Un nombre de esta lista solo está en posición de remitente como todo el
  texto antes del `:` o toda la primera línea.

Una marca sin `names` ni `names_cased` no se reconoce en el texto de un mensaje (sus `tokens` siguen
sirviendo para el host). Un nombre de solo dígitos (`112`) o de letras sin mayúscula (CJK) solo cabe en
`names`.

Los errores dan el índice de la marca (desde 0), nunca su contenido. Los topes de 32 tokens y 256
dominios por marca no son cifras del plan: acotan el trabajo del analizador de marcas por enlace.

### Parámetros de rastreo

Texto UTF-8, una entrada por línea: un nombre (`fbclid`) o un prefijo terminado en `*` (`utm_*`), de
1 a 64 bytes de `[a-z0-9_.-]` antes del `*`. `#` empieza un comentario hasta el final de la línea; se
ignoran los espacios ASCII (espacio, tabulador, `\r`, salto de página) alrededor de la entrada, las
líneas vacías y una marca de orden de bytes al principio. `check::parse_tracking_params` acepta el
fichero entero o nada: a lo sumo **64 KiB** (`MAX_PARAMS_BYTES`, medido antes de leerlo) y **1 000**
líneas (`MAX_PARAMS_LINES`, contando comentarios y vacías), al menos una entrada (`Empty`), sin repetir
un nombre ni un prefijo (`DuplicateParam { line }`); cualquier otra línea es `BadParam { line }` (la
línea se cuenta desde 1). `TrackingParams::matches(nombre)` compara el nombre ya decodificado con cada
nombre exacto y cada prefijo sin distinguir mayúsculas ASCII (`UTM_Source` casa con `utm_*`); un byte
fuera de ASCII no casa nunca.

## Comprobador: señales y niveles

Cada enlace o dominio que se comprueba es un `check::CheckedItem`: el enlace ya analizado
(`ParsedUrl`) y su **registrable**, la parte del host que se resalta («a dónde lleva de verdad»):
`psl.registrable(host)` para un dominio (ninguno si el host es él mismo un sufijo público); **sin PSL,
el host entero**, y el problema `list_missing:psl` o `list_unreadable:psl`; para una dirección IP, la
dirección; ninguno si el enlace no tiene host (plan 5c, Tarea 7).

### Analizadores

Un analizador (`check::Analyzer`) lee el elemento y las listas y **solo añade** señales y problemas a
un `Findings`; nunca lee ni cambia lo que añadió otro, así que uno nuevo se añade a
`check::analyzers()` sin tocar los demás (diseño 5c §7). El nivel lo decide aparte `level_of`. Corren
en este orden:

| Analizador | Señales | Lista que necesita |
|---|---|---|
| `lists` | `list_phishing`, `list_malware`: `danger().blocking_entries(host)`, las reglas del filtro con nunca bloquear; una señal por lista que bloquea | `phishing`, `malware` |
| `scheme` | `scheme_dangerous`, `scheme_unknown`, `http` | — |
| `address` | `ip_host`, `userinfo`, `port`, `long_host`, `many_subdomains` | `psl` (`many_subdomains`) |
| `letters` | `punycode` (si una etiqueta se escribió `xn--…`), `mixed_script` (una por etiqueta) | — |
| `brand` | `brand_in_domain`, `confusable_brand` | `brands`, `psl` |
| `shortener` | `shortener`: `shorteners.matches_normalized(host)` | `shorteners` |
| `hosting` | `hosting`: `hosting.matches_proper_parent(host)` (solo subdominios); `user_content_host`: `hosting.matches_exact_entry(host)` (el host es una entrada exacta, la sección de sitios exactos de contenido de usuario) | `hosting` |

- **Una lista ausente nunca calla.** Un analizador que necesita una lista para un dominio y no la
  tiene añade `list_missing:<hueco>` o `list_unreadable:<hueco>` (según `missing_why`) y no da señal
  de ella. En particular, sin `phishing` o sin `malware`, `danger().blocking_entry` da `None`, y
  `lists` añade el problema de cada lista que falta: ese `None` nunca se lee como «no está en la
  lista». Dos analizadores que necesitan la misma lista dan un solo problema. La lista de
  parámetros (`params`) solo sirve para limpiar el enlace, que no es un resultado de seguridad: su
  falta no añade problema aquí (Tarea 8).
- **Solo dominios.** Las listas se consultan solo para un host de tipo dominio. Una dirección IP da
  siempre `ip_host` y no consulta ninguna lista, así que tampoco da problemas de listas. Un enlace
  sin host (`javascript:`, `mailto:`…) da siempre `scheme_dangerous` o `scheme_unknown`.
- **Nunca bloquear solo cuenta para «Peligro»** (es la lista de permitidos del contexto `danger`): las
  reglas de marca, acortador y alojamiento corren aunque el host sea o cuelgue de un nombre de nunca
  bloquear. «Tú permitiste este dominio» (`user_allows`) no cambia ninguna señal ni el nivel.
- **Umbrales** (plan 5c, «Límites»): `many_subdomains` con **≥ 4** etiquetas a la izquierda del
  registrable (`MANY_SUBDOMAINS_LABELS`; un host que es él mismo un sufijo público no tiene ninguna;
  sin PSL no se calcula y queda el problema de la PSL);
  `long_host` con un host ASCII de **más de 80** bytes (`LONG_HOST_BYTES`). `port` es un puerto
  explícito que no es el del esquema. `scheme_unknown` es todo esquema que no es `http`, `https` ni
  uno peligroso, también `ftp`, `ws` y `wss` (cuyo host sí se comprueba).
- **Marca**. Para cada marca cuyo dominio oficial o cuyo homónimo (`homonyms`) no es el
  host ni lo tiene debajo (`host == d` o `host` acaba en `.d`): `brand_in_domain` si un token es una **etiqueta entera** del
  host tal como se muestra o una **parte entre guiones** de una etiqueta (`ejemplo.cuenta.test`,
  `ejemplo-login.test`).
  También `brand_in_domain`, con el mismo texto, si el nombre va **pegado** a palabras conocidas
  (`ejemplopago.test`, `pagoejemplo.test`): un token en un extremo de una de esas partes, y el resto solo
  una o más palabras de una lista **cerrada, compilada en el motor**, cada una con cifras detrás o sin ellas
  (`ejemploverifica24.test`). Solo cuentan los tokens de **6** caracteres o más, y entre los más cortos
  `bbva`, `bizum` y `seur`, que son uno de los nombres de la marca (`names` o `names_cased`) escrito sin
  espacios. Nunca por parecido, y nunca en la ruta. Las palabras: `acceso`, `accesos`, `account`,
  `activacion`, `activar`, `actualiza`, `actualizar`, `aduana`, `aduanas`, `atencion`, `aviso`, `avisos`,
  `bloqueo`, `clave`, `claves`, `cliente`, `clientes`, `confirma`, `confirmar`, `cuenta`, `cuentas`,
  `datos`, `denuncia`, `denuncias`, `desbloqueo`, `devolucion`, `devoluciones`, `entrega`, `entregas`,
  `envio`, `envios`, `factura`, `facturas`, `identidad`, `incidencia`, `incidencias`, `multa`, `multas`,
  `notificacion`, `notificaciones`, `oficial`, `pagar`, `pago`, `pagos`, `paquete`, `paquetes`,
  `particulares`, `reactivar`, `recibo`, `recibos`, `reembolso`, `reembolsos`, `renovacion`, `renovar`,
  `renueva`, `sancion`, `sanciones`, `secure`, `sede`, `seguimiento`, `segura`, `seguridad`, `seguro`,
  `soporte`, `support`, `tarjeta`, `tarjetas`, `tasas`, `tramite`, `tramites`, `valida`, `validacion`,
  `validar`, `verifica`, `verificacion`, `verificar`, `verify`. EgtKorin reconoce algunas marcas pegadas a palabras
  corrientes, no todas, para no avisar de sitios que no son una estafa: puede no avisar de uno falso. Quién tiene
  cada nombre se buscó en siete terminaciones: `.es`, `.com`, `.net`, `.org`, `.eu`, `.info` y `.cat`. En otra no se
  ha mirado: puede salir un aviso en un sitio que no es una estafa.
  Nunca se mira la forma
  `xn--…`: el punycode pone las letras ASCII de la etiqueta antes de su último `-`, y `eñjemplo.test`
  (`xn--ejemplo-4za.test`) tendría una parte `ejemplo` que no está en el nombre; una etiqueta ASCII es
  igual en las dos formas. Con la PSL, el token solo se compara con las etiquetas del dominio
  registrable y de sus subdominios, **nunca con las que forman el sufijo público** (`paquetes.com` no
  casa con un token `com`, `tienda.ejm` no casa con `ejm` si `ejm` es un TLD). Un host que la PSL
  cargada da por sufijo por una de sus reglas (`blogspot.com`) no tiene ninguna etiqueta que comparar
  (revisión m-3: nadie registra un sufijo). Sin PSL, o si no da registrable por otra razón (un
  nombre de una etiqueta que la lista no conoce), se comparan todas. Si no, `confusable_brand` si
  el `skeleton` del token es, con la misma frontera, el `skeleton` de una etiqueta tal como se muestra
  (la etiqueta se pasa por `skeleton` y se parte por `-`; el token también pasa por `skeleton`, porque
  el de `m` es `rn`); un token de 3 caracteres nunca casa así. Como mucho una señal por marca. Un
  dominio oficial o un homónimo que la PSL da por sufijo
  público (`psl.is_known_suffix`: `co.uk`, `blogspot.com`) **no cuenta**, para que nunca calle la señal
  en todo lo que cuelga de él; sin PSL no se puede saber, y queda el problema de la PSL (la Tarea 14
  rechaza además esas entradas en `marcas.json`).
- **`part`** es el fragmento al que se refiere la señal, a lo sumo **256** bytes
  (`CheckLimits::part_bytes`), cortado en un límite de carácter: el esquema (`scheme_*`, `http`), el
  puerto (`port`), el host ASCII (`ip_host`, `punycode`, `long_host`), la etiqueta tal como se muestra
  (`mixed_script`, `confusable_brand`, `brand_in_domain`), el nombre de la marca tal como está escrito
  en el mensaje (`brand_named_elsewhere`), la pieza de la ruta con sus `%XX` leídos y sin caracteres que no se ven (`brand_in_path`),
  el código de la clase de la petición (`asks_action`: `health_card`, `delivery`, `account`, `money`)
  o el host tal como se
  muestra (las demás; en `userinfo`, el host de verdad, el que va tras la última `@`, nunca lo que va
  antes, que puede llevar una contraseña).

### Señales del mensaje (`check::message`, Tarea 10b)

Solo en `check_text`, nunca en `check_qr`: después de los analizadores de cada elemento, los
analizadores del mensaje (`check::message_analyzers()`: `brand_named_elsewhere`, `brand_in_path`,
`asks_action`, en ese orden) **añaden** a cada elemento enlace o dominio (nunca a un correo) como
mucho una señal de cada código: `brand_named_elsewhere` y `brand_in_path` solo si su host es de tipo
dominio; `asks_action` también si es una dirección IP (revisión m-2). Ninguna es `danger` y ninguna combinación da «Peligro».

- **El texto del mensaje.** `check::item_spans(text, psl, limits)` da los intervalos en bytes de
  **todos** los enlaces, dominios y correos escritos (también los que pasan de `items`), con el mismo
  escáner que `extract`, en orden y sin solaparse: un enlace desde su prefijo hasta su corte (antes de
  quitar la puntuación final), la tira de un dominio suelto entera, un correo desde el principio de su
  parte local (aunque empiece antes de otros intervalos: se juntan con ellos; revisión m-6). Esos
  intervalos se tapan; un nombre escrito dentro de una dirección no nombra la marca, y las palabras de
  un nombre nunca cruzan un intervalo tapado («Banco <enlace> Lindera» no es «Banco Lindera»; revisión
  m-1), así que `part` nunca lleva un enlace dentro.
- **Palabras:** secuencias máximas de letras (alfabéticas Unicode) y dígitos `0-9`, que siguen a
  través de los caracteres que no se ven y de los acentos combinantes `U+0300`–`U+036F`, y acaban en
  su última letra, dígito o acento. «Los que no se ven» (`is_invisible_in_text`) son los que
  `extract` ignora dentro de un nombre (`U+00AD`, `U+034F`, `U+180B`–`U+180F`, `U+200B`–`U+200D`,
  `U+2060`, `U+FE00`–`U+FE0F`, `U+FEFF`: los más corrientes de los que UTS-46 ignora), los controles de dirección
  `U+200E`, `U+200F`, `U+061C`, `U+202A`–`U+202E`, `U+2066`–`U+2069` **y** los demás que no se pintan
  (revisión I-1 del commit 3): `U+2061`–`U+2064`, `U+206A`–`U+206F`, `U+E0000`–`U+E0FFF` (etiquetas y
  selectores de variación suplementarios), `U+1BCA0`–`U+1BCA3`, `U+17B4`–`U+17B5`,
  `U+1D173`–`U+1D17A`. `extract` sigue
  cortando un host en todos ellos salvo los que UTS-46 ignora (ningún navegador abre ese nombre). Se
  comparan con `check::fold_for_match` (sin esos caracteres; minúsculas, sin acentos latinos,
  `skeleton`, minúsculas). Los rellenos hangul `U+115F`, `U+1160`, `U+3164`, `U+FFA0` se ven en
  blanco: separan palabras como un espacio (una palabra acaba en uno y `fold_for_match` lo lee como
  espacio), así que «paquete<U+3164>retenido» son dos palabras y casa. En el
  host de un enlace o pegado al host, delante o detrás, la dirección no está escrita de forma sencilla y el
  informe nunca es completo. Un nombre de `n` palabras casa con `n` palabras seguidas
  iguales (palabras enteras). Un nombre de `names_cased` necesita además que su primera palabra
  empiece por mayúscula o esté toda en mayúsculas; si está escrito todo en mayúsculas, todas sus
  palabras en el texto tienen que estarlo.
- **Un dominio oficial nombra su marca.** Un elemento enlace o dominio cuyo host es uno de
  los `domains` de una marca o cuelga de él (nunca sus `homonyms`), y que no está en `shorteners` ni
  en `hosting`, nombra esa marca; su nombre tal como está escrito es el elemento (sin la puntuación
  final). Así «booking.com: …» o «entra en <dominio oficial>» junto a un enlace acortado nombran la
  marca **para los demás elementos**. Para el propio elemento no cuenta: su marca solo
  cuenta como nombrada, para callarlo a él, si también la nombra el texto u otro elemento. Así un
  elemento nunca se avisa a sí mismo («<oficial>: hola» no da nada), pero «Bultrek\nPaga en
  <oficial de otra marca>» o una redirección abierta en un dominio oficial bajo el remitente de otra
  marca sí dan `brand_named_elsewhere`; en «<oficial A>: … <oficial B>» la señal va sobre B.
  `MessageContext::for_item(i)` es el mensaje tal como lo lee el elemento `i`.
- **Posición de remitente.** En la primera línea con algo (ya tapada), recortada de
  espacios y de los caracteres que no se ven (un BOM o un `U+200B` delante no cuentan; revisión I-1),
  el nombre está en una de estas formas:
  - **toda la línea**, con o sin un `.`, `!` o `:` final («Bultrek», «Bultrek.»);
  - **entre corchetes o paréntesis al principio**: «[Bultrek] …», «(Bultrek) …»;
  - **antes del primer `:`**, con como mucho 4 palabras antes de él: un nombre de `names` que abre la
    línea o que solo tiene delante palabras de la lista cerrada `aviso`, `avisos`, `info`,
    `informacion`, `notificacion`, `alerta`, `mensaje`, `comunicado`, `de`, `del` (comparadas
    plegadas: «Información del Bultrek:», «Aviso de Bultrek:», «Bultrek informa:» sí); un nombre de
    `names_cased` solo si es **todo** el texto antes del `:`.

  Un elemento oficial está en posición de remitente si es toda
  la primera línea con algo (del texto sin tapar) o si la abre y lo siguiente tras él es `:`.
- **Oficial de una marca nombrada:** el host es uno de los `domains` de una marca nombrada para ese
  elemento (por el texto o por otro elemento) o cuelga
  de él (nunca sus `homonyms`) y no está en `shorteners` (`matches_normalized`) ni en `hosting`
  (`matches_proper_parent` o `matches_exact_entry`). Si falta una de esas dos listas, ningún host es
  oficial (y el elemento lleva el problema de la lista).
- **`brand_named_elsewhere`:** el mensaje nombra una marca, el host no es oficial de **ninguna**
  marca nombrada, y hay una marca nombrada en posición de remitente, o el host está en `shorteners`
  o `hosting` (subdominio o entrada exacta), o el mensaje tiene una petición de `asks_action`. `part`: el nombre tal como está escrito, el de la
  posición de remitente si lo hay, si no el primero del texto.
  **Páginas de usuarios del propio titular:** en un elemento, la marca B no cuenta como
  nombrada si el host **es** uno de los `homonyms` de B (coincidencia exacta; un host por debajo de
  él no cuenta: revisión m-1) **y** ese mismo elemento recibe
  `user_content_host` por una entrada exacta de `hosting` (la misma coincidencia que da esa señal,
  no una segunda consulta): «Pagix: … https://pagame.test/juan» da solo `user_content_host`. Por
  elemento y por marca: otro enlace del mensaje conserva su señal, el homónimo de otra marca no
  retira nada, y `brand_in_path` sigue saliendo. Sin la lista `hosting` no hay coincidencia exacta y
  la señal vuelve. La otra mitad de la regla está en los datos: la prueba del carril S
  `test_no_homonym_is_a_public_suffix_or_listed_except_own_user_pages` solo deja que un homónimo sea
  una entrada exacta de contenido de usuario con una fila de registro del tipo «dominio propio para
  las páginas de sus usuarios»; ninguna de las dos mitades se afloja sola.
  Límite aceptado para la lista R: la marca de verdad, como remitente, enlazando a otro
  dominio suyo que no está en `domains` (una encuesta de satisfacción) da la señal igual que la forma
  falsificada; se arregla con datos, añadiendo el dominio oficial verificado.
- **`brand_in_path`:** solo si el host está en `shorteners` o `hosting` (subdominio o entrada
  exacta). La ruta (sin consulta ni fragmento) se parte por `/` y `\`, cada trozo por `.`; cada pieza,
  y si tiene `-` cada parte entre guiones, se compara en minúsculas ASCII con todos los `tokens` de
  todas las marcas: igual; o igual tras `skeleton`; o igual tras quitar letras repetidas seguidas a los
  dos lados (`pppaquetix` ⇒ `paquetix`). Un token de 3 caracteres solo casa igual. Antes de comparar, las
  secuencias `%XX` de cada trozo se leen hasta **tres** veces (solo si dan UTF-8; un separador escrito
  así, `%2F`, también parte) y se quitan los caracteres de control y los que no se ven:
  `%70aquetix`, `%2570aquetix` y `paque%E2%80%8Btix` casan. `part`: la primera pieza o parte que casa,
  tal como queda así leída, sin ninguno de esos caracteres. El host ya da su propia señal, así que esta
  añade un motivo, nunca un nivel.
- **`asks_action` (Tarea 10b commit 3):** una **frase** del texto tapado (partido por `.`, `!`,
  `?`, `¿`, `¡` y saltos de línea; un `.` entre dos dígitos ASCII no parte, el separador de miles de
  «1.500 EUR»; un solo salto de línea no parte si la línea de antes no acaba en `.`,
  `!`, `?` ni `:` y la de después empieza por minúscula, «Su envío\nestá retenido»;
  una línea en blanco siempre parte) tiene una palabra de la columna A y una de la columna B de la
  **misma** clase: palabras enteras comparadas con `fold_for_match`, las de varias palabras seguidas
  y sin un intervalo tapado en medio. Conjunto **cerrado, en español, compilado en el motor**
  (`check::AskClass::words`), sin canal de datos:
  - `health_card`: A `tarjeta sanitaria`; B `caduca`, `caducada`, `caducado`, `renovar`, `renueve`,
    `actualizar`, `actualice`, `renovacion`;
  - `delivery`: A `paquete`, `paquetes`, `envio`, `envios`, `pedido`, `pedidos`, `entrega`; B
    `incidencia`, `incidencias`, `no entregado`, `no entregada`, `retenido`, `retenida`, `aduana`,
    `aduanas`, `tasas`, `falta de datos`, `direccion incompleta`, `direccion incorrecta`,
    `direccion erronea`, `podido entregar`, `pudo entregar`, `podido ser entregado`, `pudo ser
    entregado`;
  - `account`: A `cuenta`, `tarjeta`, `acceso`, `banca`; B `bloqueada`, `bloqueado`, `suspendida`,
    `suspendido`, `desactivada`, `desactivado`, `no autorizado`, `no autorizada`, `caduca`,
    `caducada`. Límite aceptado: la clase de tarjeta no cambia nada, y «su tarjeta de residente
    caduca», aviso corriente de un ayuntamiento, da «Precaución» (fila LB64). No contar las tarjetas que
    no son de pago (de residente, regalo, de transporte, de socio, de puntos…) callaba también mensajes
    de estafa que dicen lo mismo («su tarjeta regalo de 500 euros caduca hoy, recógela en <enlace>»);
  - `money`: A `multa`, `sancion`, `deuda`, `impago`, `reembolso`, `devolucion`,
    `importe reducido`; B `pendiente`, `pendientes`, `pague`, `abone`, `liquide`, `reclame`,
    `evite el recargo`. `importe reducido`, `liquide` y `evite el recargo` solo cuentan junto a otra
    palabra del mensaje: solas las usan avisos corrientes. Límite aceptado: esa otra palabra cuenta en
    cualquier frase del mensaje y en cualquier sentido, así que un aviso corriente de una comunidad de
    propietarios puede dar «Precaución». Las listas son cortas a propósito: las demás formas las usan
    también los avisos verdaderos y las tiendas.

  Se añade a cada elemento enlace o dominio que tiene host (también una dirección IP) y cuyo host no
  es oficial de una marca nombrada **para ese elemento**. Nunca sin enlace; las palabras de
  urgencia solas («urgente», «último aviso», «24 horas») no son señal. `part`: el código de la
  **primera** clase que casa en el orden `health_card`, `delivery`, `account`, `money`. No necesita
  `marcas.json`: sin él, la señal sale en todo enlace (ningún host es oficial) y el elemento lleva
  `list_missing:brands`/`list_unreadable:brands`; sin `shorteners` o `hosting`, su problema.
  **Mensajes que sus palabras no distinguen:** hay mensajes de estafa que dicen lo mismo que un aviso verdadero. Sus
  palabras no son señal: también saldría en el aviso verdadero. Al revés, un ayuntamiento que ordena pagar una multa
  puede dar «Precaución».
  Límites aceptados: solo español; un aviso legítimo que no nombra su marca y habla de una
  tarjeta bloqueada da «Precaución» también en su web oficial (fila LV05). Límites para la lista R
  (filas de excepción de los corpus; «Precaución», nunca «Peligro», y los mensajes de verdad
  también usan esta forma): una tienda con «envío gratis y sin tasas de aduana» (LV02) y un artículo
  compartido sobre una «deuda pendiente» (LV09). Un aviso público que describe la estafa puede dar «Precaución»: no
  hay regla de negación, ni se calla porque el nombre del remitente esté en el dominio (cualquiera puede
  escribirlo). Estas reglas no reconocen todas las formas de escribir un mensaje: dejan fuera algunas que también
  usan los avisos verdaderos y las tiendas.
  **Criterio de los corpus** (`expected` de `sms_corpus_scam.tsv`): una fila espera `asks_action`
  cuando, por la regla de arriba, una frase suya tiene un par A + B de una clase y el mensaje tiene
  un enlace que no es oficial de una marca nombrada para él; si no, no la espera. `expected` nunca está vacío: si la
  regla no da ningún código
  del mensaje, lleva las señales que la fila da de verdad (S23: `brand_in_domain`).
- **Una redirección en un dominio oficial**: un enlace a un dominio oficial de la marca que firma calla las señales
  de marca de ese enlace, pero
  no las de la dirección que lleva dentro, que tiene su tarjeta (§ Informe, «Una dirección escrita dentro de
  un enlace»). El comprobador no abre ningún enlace: adónde lleva uno que no lo dice escrito no lo sabe.
- **Listas:** sin `marcas.json`, `list_missing:brands`/`list_unreadable:brands` y ninguna señal de
  marca; sin `shorteners` o `hosting`, su problema.

### Señales

La gravedad es fija por código: solo una lista da «Peligro» (diseño 5c §4).

| Código | Gravedad | Qué dice |
|---|---|---|
| `list_phishing` | `danger` | el dominio está en la lista de phishing, con las reglas del filtro |
| `list_malware` | `danger` | el dominio está en la lista de malware, con las reglas del filtro |
| `scheme_dangerous` | `caution` | `javascript:`, `data:`, `intent:` o `file:` |
| `scheme_unknown` | `caution` | un esquema que no es `http` ni `https` |
| `http` | `caution` | `http` sin cifrar |
| `ip_host` | `caution` | una dirección IP en lugar de un nombre |
| `userinfo` | `caution` | una `@` antes del host (usuario falso en la dirección) |
| `port` | `caution` | un puerto raro |
| `punycode` | `caution` | una etiqueta escrita como `xn--…` |
| `mixed_script` | `caution` | una etiqueta que mezcla alfabetos |
| `confusable_brand` | `caution` | el nombre de una marca con letras que se confunden |
| `brand_in_domain` | `caution` | el nombre de una marca en un dominio que no es suyo |
| `shortener` | `caution` | un acortador: no se ve a dónde lleva sin abrirlo |
| `hosting` | `caution` | un subdominio de un alojamiento gratuito o un DNS dinámico |
| `user_content_host` | `caution` | un sitio donde cualquiera puede publicar páginas |
| `many_subdomains` | `caution` | muchos subdominios |
| `long_host` | `caution` | una dirección muy larga |
| `qr_wifi_open` | `caution` | QR: una red wifi abierta (Tarea 9) |
| `qr_wifi_weak` | `caution` | QR: una red wifi con WEP (Tarea 9) |
| `qr_premium_number` | `caution` | QR: un SMS o una llamada a un número de tarificación especial (Tarea 9); un texto, también el de un QR, que pide llamar o escribir a uno (§ Informe, `signals`) |
| `brand_named_elsewhere` | `caution` | el mensaje nombra una marca y el enlace no va a su web oficial (Tarea 10b) |
| `brand_in_path` | `caution` | la ruta de un acortador o alojamiento es el nombre de una marca o se escribe como él (Tarea 10b) |
| `asks_action` | `caution` | el mensaje pide una de cuatro cosas (tarjeta sanitaria, paquete, cuenta, dinero) y el enlace no va a la web oficial de una marca que nombra (Tarea 10b) |

### Problemas

Un problema deja incompleta la comprobación, o un elemento de ella.

| Código | Qué dice |
|---|---|
| `list_missing:phishing` | no se dio la lista `phishing` (igual para cada hueco: `list_missing:<hueco>`) |
| `list_missing:malware` | no se dio la lista `malware` |
| `list_missing:shorteners` | no se dio la lista de acortadores |
| `list_missing:hosting` | no se dio la lista de alojamientos |
| `list_missing:psl` | no se dio la PSL |
| `list_missing:brands` | no se dio `marcas.json` |
| `list_missing:params` | no se dio la lista de parámetros (no lo añade ningún analizador) |
| `list_unreadable:phishing` | la lista `phishing` no se pudo leer o no valida (igual para cada hueco: `list_unreadable:<hueco>`) |
| `list_unreadable:malware` | la lista `malware` no se pudo leer o no valida |
| `list_unreadable:shorteners` | la lista de acortadores no se pudo leer o no valida |
| `list_unreadable:hosting` | la lista de alojamientos no se pudo leer o no valida |
| `list_unreadable:psl` | la PSL no se pudo leer o no valida |
| `list_unreadable:brands` | `marcas.json` no se pudo leer o no valida |
| `list_unreadable:params` | la lista de parámetros no se pudo leer o no valida (no lo añade ningún analizador) |
| `too_many_items` | más enlaces o dominios, o más lecturas de un nombre (§ Informe, «Un nombre se lee entero»), que el límite: solo se comprobaron los primeros; de los demás enlaces y dominios, el nombre se busca en las listas de peligro (§ Informe, `more`) |
| `link_too_long` | un enlace más largo que el límite |
| `bad_host` | un host que el URL Standard acepta pero que no es un nombre DNS |
| `unparsable` | un enlace que un navegador no abriría, o un nombre con un escape `%XX` o un `%` roto, con un carácter que UTS-46 cambia o con un salto de línea dentro que no se puede leer (§ Informe, «Un nombre se lee entero»); una dirección que no está escrita con sencillez, un nombre de una lista de peligro a la vista sin tarjeta que lo diga, o un texto con más que leer de lo que admite la última red (§ Informe) |
| `time_limit` | se acabó el plazo |
| `bare_domains_not_searched` | no se buscaron los dominios sueltos del texto (sin PSL) |
| `wifi_password_holds_address` | QR: la contraseña de un wifi, que nunca se muestra, lleva un enlace, un dominio o un correo (Tarea 9) |
| `text_too_long` | un texto de más de 65 536 bytes: no se leyó (por JNI es antes un error `limit`; Tarea 10) |
| `report_too_large` | el informe no cabía en 256 KiB o tenía más de 100 elementos: se quitaron los menos graves, que sí se comprobaron y cuentan para el nivel (Tarea 10) |

### Niveles

`check::level_of(señales, problemas, elementos)`, la primera regla que se cumple:

| Código | Nivel | Regla |
|---|---|---|
| `danger` | Peligro | alguna señal `danger` |
| `caution` | Precaución | alguna señal `caution` |
| `unchecked` | No se pudo comprobar del todo | algún problema |
| `empty` | No hay enlaces que comprobar | ningún elemento |
| `nomatch` | Sin coincidencias | si no |

**Invariante:** un problema sin señal es `unchecked`, nunca `nomatch`: ningún resultado desconocido,
antiguo, incompleto o no verificable se convierte en un resultado de seguridad positivo. Una señal
sigue contando aunque haya problemas (una `caution` con una lista ausente es `caution`).

### Limpieza del enlace (`check::clean`)

`check::clean_url(enlace, parámetros, límites)` quita del enlace los parámetros de rastreo para «Copiar
enlace limpio» (diseño 5c §13.4). **No es un resultado de seguridad:** no lee más lista que la de
parámetros, no añade señales ni problemas y nunca cambia el nivel; el informe la lleva aparte (Tarea 8).

- Solo se limpia un enlace `http` o `https` con host; cualquier otro es `not_applicable`.
- El query se parte por `&`; el nombre de cada segmento es lo que va antes de su primer `=` (el segmento
  entero si no tiene). Se corta, con un `&`, cada segmento cuyo nombre, decodificado por porcentaje para
  comparar, casa con `TrackingParams::matches`. Todo lo demás queda **byte a byte**: esquema, autoridad
  tal como se escribió, ruta, los segmentos que quedan (su codificación, `%2F` o `%2f`, `+`, segmentos
  vacíos) y el fragmento. Si no queda ningún segmento con algo dentro, se quita también el `?`. El
  enlace de partida es `ParsedUrl::input`: sin los espacios de los extremos ni tabuladores ni saltos de
  línea, como lo lee un navegador.
- `removed` da el nombre de cada segmento cortado tal como estaba escrito (sin decodificar), en el orden
  del enlace, una vez por segmento.
- **`not_cleaned`** («no se ha podido limpiar») cuando no se puede partir sin ambigüedad: sin lista de
  parámetros (y sin problema en `issues`); un `;` en el query; un `%` en un nombre que no va seguido de
  dos cifras hexadecimales; un nombre que se decodifica a `&`, `=` o `;`; un resultado que un navegador
  recortaría (acabaría en espacio o carácter de control); o un `ParsedUrl` que no es el que da
  `parse_url` para su propio `input`. Un `+` en un nombre no necesita regla: `+` y el espacio que lee un
  formulario están los dos fuera del alfabeto de la lista. Un byte decodificado fuera de ASCII nunca
  casa con uno de la lista, sea UTF-8 válido o no; lo que va antes sigue contando para un prefijo.
- Un enlace limpio vuelve a dar con `parse_url` el mismo esquema, host, puerto y userinfo, tal como se
  escribe (nada que recortar), y es más corto que el de partida.

| Código | Qué dice |
|---|---|
| `cleaned` | se quitaron parámetros de rastreo: `url` es el enlace sin ellos y `removed` sus nombres |
| `unchanged` | el enlace no tiene parámetros de rastreo |
| `not_cleaned` | no se ha podido limpiar |
| `not_applicable` | no es un enlace `http` o `https` con host, o es la dirección escrita dentro de otro enlace |

### Contenido de un QR (`check::qr`)

`check::classify_qr(contenido, psl, límites)` dice qué es el texto de un QR ya leído (lo lee ZXing
en el proceso aislado; aquí llega como texto no fiable), los campos que se muestran, sus señales, sus
problemas (`issues`), los valores cuyos enlaces se comprueban (`values`; aquí, `text_for_links` es
todos ellos menos los que solo se juzgan) y, en una tarjeta, los mismos valores con las otras lecturas de
sus líneas, si no dan lo mismo (`folded`). Un contenido de más de `qr_bytes` (4 096) bytes es el
error `QrError::TooLarge` («QR content longer than the limit»), antes de leer nada más.

El tipo se decide por el comienzo del contenido, sin mirar los espacios ni la marca de orden de bytes
de los extremos y sin distinguir mayúsculas de minúsculas en el prefijo. **Cualquier forma que no se
lea bien es `text`** y todo el contenido va a `text_for_links`, salvo la contraseña de un wifi: todo
lo que sale pasa antes por la redacción del wifi (abajo).

| Código (`qr.kind`) | Empieza por | Campos | Señales | `text_for_links` |
|---|---|---|---|---|
| `url` | `http://`, `https://`, sin espacios después | — | — | el enlace |
| `wifi` | `WIFI:` | `ssid`, `security` (si hay `T`), `hidden` (si hay `H`) | `qr_wifi_open` (`T:nopass`, `T` vacío o sin `T`), `qr_wifi_weak` (`T:WEP`); `part` es el SSID (vacío si sale de la lectura de ZXing, abajo) | el SSID, los valores de WPA2-Enterprise y WPA3 y lo que va tras el `;;` final |
| `contact` | `MECARD:`, primera línea `BEGIN:VCARD` | `name`, `tel`, `email`, `url` | `qr_premium_number` por cada teléfono (sin `part` si el teléfono se descartó como posible contraseña) | todos sus valores, como dice la tabla de abajo |
| `sms` | `SMSTO:`, `MMSTO:`, `sms:`, `mms:` | `number`, `message` | `qr_premium_number` | el mensaje y todo otro parámetro |
| `tel` | `tel:` | `number` | `qr_premium_number` | sus parámetros |
| `email` | `mailto:` | `to`, `subject` | — | direcciones (también `cc` y `bcc`) y todo otro parámetro |
| `geo` | `geo:` | `coordinates`, `query` | — | los parámetros y todo el query |
| `payment` | `bitcoin:`, `ethereum:`, primera línea `BCD` | `method` (`bitcoin`, `ethereum`, `sepa`), `recipient`, `account` (IBAN, solo `sepa`) | — | todo el query; en `ethereum`, también el destino, la red y la función; en `sepa`, las líneas que no son valores fijos ni el IBAN |
| `text` | cualquier otra cosa | — | — | el contenido entero (redactado) |

**Cada valor se lee solo**, con sus propios límites, y nunca unido a otro. Se lee como **una sola
dirección** (un tabulador o un salto de línea dentro de su host nunca da un resultado limpio) o como un
**mensaje** (§ Informe, «Un tabulador o un salto de línea»):

- Una dirección: un `url`, **cualquier valor que empieza por un esquema y no tiene espacios** (un salto o
  un tabulador no cuentan), los `URL` y `EMAIL` de un contacto o de un evento, las direcciones de un
  `mailto:`, y las de las formas de la segunda tabla de abajo.
- Un mensaje: **todo lo demás**, también una clave que nadie conoce, un segmento sin clave, el nombre de
  una clave o de un parámetro si es más que letras y cifras, y los parámetros de un vCard que son más que
  palabras.

**Qué juzga la puerta** (§ Informe, «Una dirección escrita con sencillez») de cada valor: solo son sintaxis
las claves conocidas y sus separadores, y el valor de una clave conocida se juzga solo.

| Forma | Claves conocidas |
|---|---|
| MECARD | `N`, `TEL`, `TEL-AV`, `EMAIL`, `URL`, `NOTE`, `MEMO`, `ADR`, `ORG`, `BDAY`, `NICKNAME`, `SOUND` |
| vCard y evento de calendario | las propiedades de vCard 2.1, 3.0 y 4.0 y las de iCalendar (`PROPERTIES` en `check/qr.rs`), con o sin grupo `item` y cifras; los `;` de `ADR`, `ORG` y `GEO` separan |
| parámetros de `sms:`, `mailto:`, `geo:`, `bitcoin:` y `ethereum:` | `to`, `cc`, `bcc`, `subject`, `body`, `in-reply-to`, `q`, `z`, `amount`, `label`, `message`, `r`, `lightning`, `time`, `exp`, `address`, `value`, `uint256`, `gas`, `gasLimit`, `gasPrice` |

- **Extensiones.** En todas las formas de esta tabla, una clave que es `X-` y letras, cifras y guiones ASCII
  (`X-SOCIALPROFILE`) es una clave conocida: es sintaxis, y su valor se juzga solo.
- Una clave desconocida se juzga con su valor, como está escrita (`WEB2:ana.garcia` no es sencillo), y
  una línea o un segmento sin clave, también. No es un problema por sí misma.
- **No se juzgan**, porque ninguna app los abre ni hace un enlace de ellos: el nombre de un wifi, su
  contraseña, el `q` de un `geo:` y el `PRODID` de una tarjeta (el programa que la escribió). Un nombre de una
  lista de peligro a la vista en cualquiera de ellos deja igualmente la comprobación sin completar (§ Informe,
  «La última red»).

Otras formas son `text`, pero hay apps que las leen por sus campos, y aquí también: además de cada valor,
sus nombres se buscan en el contenido entero.

| Forma | Una dirección | Un mensaje |
|---|---|---|
| `URL:` o `URI:` y algo sin espacios | lo que sigue | — |
| `URLTO:título:dirección` | la dirección | el título |
| `MEBKM:` | `URL` | `TITLE` |
| `MATMSG:` | `TO` | `SUB`, `BODY` |
| `BIZCARD:` | `E` | `N`, `X`, `T`, `C`, `A`, `B`, `F`, `M` |
| `MECARD:` sin ninguno de sus cuatro campos | `URL`, `EMAIL` | los demás |
| primera línea `BEGIN:` y una palabra (un evento, un vCard que no se lee) | `URL`, `EMAIL` | las demás propiedades |

En `MEBKM:`, `MATMSG:`, `BIZCARD:` y ese `MECARD:`, un `\n` escrito (barra y letra) es una letra para unas apps
y un salto de línea para otras: el valor se lee de las dos maneras, y `phish.test\nGracias` tiene la tarjeta de
`phish.test`.

No se lee, y es todo lo que no se lee:

| Qué | Por qué |
|---|---|
| la contraseña de un wifi | nunca se devuelve; si lleva una dirección, `wifi_password_holds_address` |
| un número de teléfono, unas coordenadas, una dirección `bitcoin:`, un IBAN | se ha comprobado que son solo cifras, o letras y cifras sin punto; si no lo son, se leen |
| `BEGIN`, `END` y `VERSION` de un vCard, y `BCD`, la versión y `SCT`/`INST` de un pago | valores fijos, comprobados; con otro valor, se leen |
| `PHOTO`, `LOGO` y `SOUND` con solo caracteres de base64, sin nada delante o tras `data:<tipo>;base64,` con un tipo `image/…` o `audio/…` de letras, cifras y guiones ASCII; `KEY` con `ENCODING=b` o `BASE64` y solo caracteres de base64 | una imagen, un sonido o una clave, donde no cabe una dirección; con cualquier otro valor, en quoted-printable o si es una imagen SVG (`image/svg+xml`, que puede llevar enlaces), se leen |
| los parámetros y las claves que son solo letras y cifras | no llevan ninguna dirección; el nombre de una propiedad con su grupo (`phish.tel`) sí se busca en las listas de peligro, y si no es una propiedad conocida (`phish.test:hola`) se lee |

Un valor en una codificación que el motor no descodifica se busca tal como está escrito y da `unparsable`,
nunca un resultado completo: `QUOTED-PRINTABLE` en cualquier propiedad de un contacto o de un evento, base64
en una que no sea de las cuatro de arriba, y una palabra `data:…,…` en cualquier valor de cualquier forma,
salvo las imágenes y los sonidos de la tabla de arriba (puede ser una página entera).

**Formas que nunca son un resultado completo** (`check/form.rs`). Los lectores de contactos, de eventos y de
códigos no parten todos igual algunos textos, y ninguna lectura más los seguiría a todos. En un QR decide la
forma del contenido entero, haya o no un nombre de una lista: con una de estas, los `issues` llevan
`unparsable`. Las lecturas siguen y solo añaden peligro o dudas.

| Forma | Ejemplo |
|---|---|
| un escape cortado: un `=`, un final de línea tras él y, después, dos cifras hexadecimales o el escape de otro final (`=0A`, `=0D`). Entre medias, y entre las dos cifras, puede haber más `=` (y `%`, pero solo tras un final de línea: `Hola =%⏎82 euros` vale), más finales, espacios, tabuladores, caracteres de control y `\` (también `%5C`); solo espacios entre las dos cifras no valen (`Total =⏎8 euros`). El `=` puede estar escrito como otro escape (`=3D`, `%3D`, `%253D`), y entonces basta un pliegue detrás; también el final de línea, pero como `%0A`, `%0D` o `\n` no cuenta si no hay otro. No lo es el nombre de una propiedad al principio de su línea (`=⏎BDAY:`, tras el último `=` de una foto) | `=70=⏎=68`, `Total =⏎82 euros` |
| `QUOTED-PRINTABLE` a la vista | `NOTE;ENCODING=QUOTED-PRINTABLE:=48` |
| una tarjeta (`BEGIN:V` a la vista) que no empieza el contenido con una línea entera, tras espacios y una marca BOM, o con un pliegue detrás de esa línea | `Hola⏎BEGIN:VCARD⏎…` |
| una tarjeta con una cabecera (lo que va antes de los primeros `:` de una línea, sin sus pliegues) que lleva un carácter de control, `\`, `^` o un número impar de comillas | `URL;X-A="a:b":…` |
| una tarjeta con una línea sin `:` que empieza por una propiedad que busca ZXing (`URL`, `TEL`, `NOTE`…, con su grupo o sin él) y un `;`: su cabecera acaba en la línea siguiente | `URL;TYPE=WORK⏎NOTE:…` |
| una tarjeta que declara un juego de caracteres que no es UTF-8 ni US-ASCII, o este con caracteres de fuera | `N;CHARSET=ISO-8859-1:…` |
| una tarjeta con un `FN` cuyo valor empieza por `=`, lo declare o no | `FN:=61=62` |
| una tarjeta que declara base64 en algo que no es `PHOTO`, `LOGO`, `SOUND` ni `KEY`, o en una de ellas con un valor que lleva otra cosa que caracteres de base64 | `NOTE;ENCODING=B:SG9sYQ==` |
| un lugar (`geo:`) con un final de línea dentro | `geo:1,2⏎Hola` |


«A la vista» es sin los caracteres hasta el espacio ni los de U+007F a U+009F, sin distinguir mayúsculas y con las
cuatro letras que Java toma por una de ASCII (`İ`, `ı`, `ſ` y el signo kelvin). El coste se acepta: los contactos con
acentos que exporta Android en vCard 2.1 (en quoted-printable), los que declaran otro juego de caracteres,
`ADR;LABEL="Calle: portal"` y `ADR;LABEL="Calle Mayor 3\nBilbao"`, un `ALTREP="http://…"`, un contacto con un enlace que
lleva `charset=` (`NOTE:https://tienda.test/?charset=utf-8&b=1`), uno cuya primera línea acaba en un espacio
(`BEGIN:VCARD ⏎`), y un enlace o un wifi seguido de un contacto salen sin comprobar del todo.

**Una dirección declarada** es la de `URL:`, `URI:` y `URLTO:`, la de cada `URL:` de un `MEBKM:` o un `MECARD:`, la
del `URL` de un contacto o de un evento y un contenido que es solo una dirección. Cada una se juzga como la da cada
lector de su forma a quien la abre: sin los tabuladores ni los finales de línea, que un navegador quita; en una
tarjeta, con sus pliegues (también los de una línea que empieza por un espacio tras un `N` o un `ADR` con más líneas,
que los contactos de Android leen como una propiedad) y con un `\n` escrito como final de línea; en `MEBKM:` y
`MECARD:`, sin las `\`, que en un `URL:` suelto se quedan; y con `http://` delante si no tiene esquema. Su host, el
que abre un navegador, tiene que ser el de un elemento del informe, y si lleva un usuario delante de su `@`, ese
elemento tiene que llevar `userinfo` o ser `danger`. Si no, los `issues` llevan `unparsable`:
`URL:https://banco.test⏎x@otro.test/`, `URL:banco.test @3232235777/`, `URL:192.168.1.1`, `URL:router/`. No cuentan,
porque la persona escribió otra cosa que una web:

- en un contacto, el usuario de lo que es solo un correo (`URL:ana.ruiz@correo.test`), si no se lee como un nombre con
  un sufijo conocido (`URL:banco.test@otro.test` sí cuenta). El dominio del correo tiene su elemento como siempre;
- en un contacto o en un evento, un host sin punto que no es una dirección IP: `n/a`, `-`, `@taller`, `router/`.

Coste aceptado: una dirección IP sin esquema, escrita como sea, en uno de esos campos, también un número solo
(`URL:600123123`, que un navegador abre como `35.197.38.243`; con esquema, `URL:http://192.168.1.1/` es `caution` y
completo), un correo en un `URL:` suelto y `URL;VALUE=uri:tienda.test:8443`, del que un lector da solo `8443`, salen
sin comprobar del todo.

**Un enlace escrito en un texto de un código** (`http://` o `https://`, hasta el final de su host) tiene que cumplir lo
mismo, sin esas dos excepciones, en las líneas y los campos de cada lector: `NOTE:https:https://ana@otro.test/`, o
`DESCRIPTION:https://otro.test\.banco.test/`, donde un navegador acaba el host en la `\`. Un `MECARD:`, `MEBKM:`,
`MATMSG:` o `WIFI:` sin el campo que ZXing le pide (`N:`, `URL:`, `TO:` o `S:`, no vacío y acabado
en `;`), o cuyo nombre no empieza el contenido en mayúsculas, es para él un texto, y se mira también entero:
`MECARD:URL:https://otro.test\.banco.test/;;`. Coste aceptado: un `MECARD:` sin nombre en el que un correo sigue a la web
(`MECARD:URL:https://taller.test;EMAIL:ana@taller.test;;`) sale sin comprobar del todo.
Límites: de algunos códigos EgtKorin no comprueba todo lo que un lector puede enseñar. La app enseña el contenido
que ha leído, salvo si puede llevar la contraseña de una red.
Un contacto en la forma `MEMORY:` que hacen algunos móviles japoneses sale sin comprobar del todo si lleva un correo
(`MAIL1:ana@correo.test`), aunque el dominio del correo tiene su elemento como siempre.

**Las líneas plegadas** de un vCard o de un evento (una que empieza por un espacio o un tabulador sigue a la
anterior) se leen de tres maneras: sin ese espacio, como dicen vCard 3.0, 4.0 e iCalendar; con él, como
vCard 2.1; y sin él, con un CR solo también como final de línea y sin las líneas vacías, como los contactos de
Android. Los campos y los elementos salen de la primera. Los nombres de las otras se buscan en las listas de
peligro, y si alguna no da los mismos nombres que la primera el informe lleva `unparsable`.

- **`fields`** es una lista ordenada de pares (clave, valor); cada valor, como mucho `part_bytes`
  (256) bytes, cortado en un límite de carácter. `tel`, `email`, `url`, `number` y `to` pueden
  repetirse, como mucho `MAX_REPEATED_FIELD` (5) veces cada una; las demás no se muestran, pero van a
  `text_for_links` y dan sus señales. Las señales salen una vez cada una, como mucho
  `signals_per_item`, con `part` de como mucho `part_bytes`. `text_for_links` nunca pasa del triple del
  contenido (una forma que se lee por sus campos y es `text` va por campos y entera, y sus valores con un
  `\n` escrito van de dos maneras).
- **Los valores se guardan tal como se escribieron** (tras sus escapes): pueden llevar caracteres de
  control o de dirección del texto (bidi), y quien los muestra los escapa o los aísla.
- **Wifi.** Segmentos `CLAVE:VALOR` separados por `;`, con `\` que escapa el carácter siguiente
  (`\;`, `\,`, `\:`, `\\`), hasta el primer segmento vacío (el `;;` final); lo que va después sigue
  siendo un wifi y va a `text_for_links`. Las claves (sin distinguir mayúsculas) son `S`, `T`, `P`, `H`
  y las de WPA2-Enterprise y WPA3 (`E`, `A`, `I`, `PH2`, `R`, `K`), que no son campos pero van a
  `text_for_links` (ninguna es una contraseña, y un enlace en ellas se comprueba como cualquier
  otro); cada una una vez. Hace falta un `S` no vacío. Un `;` escapado es parte del valor:
  `S:red\;P:x` es un SSID que escribió el autor, no una clave `P` (la redacción quita igualmente su
  `P:x`, y el SSID queda `red;`). Un `WIFI:` sin ningún segmento de una de esas claves antes del `;;`
  (las claves sin distinguir mayúsculas y sin los caracteres que la redacción ignora; `Wifi: gratis…`)
  no es un wifi: es `text`, entero y redactado. Uno con alguno pero mal formado (sin `S`, una clave
  repetida o desconocida, un segmento sin `:`) es `text`, y su `text_for_links` son solo sus segmentos
  **iniciales** de clave exactamente `S`, `T` o `H`: el primero de cualquier otra clase lo acaba (una
  clave casi `P`, como `\P:`, `XP:`, `PASS:` o `P=`, puede llevar una contraseña).
- **La lectura de ZXing.** ZXing lee un `WIFI:` buscando `S:` y `T:` en cualquier parte (el primer
  valor no vacío de cada uno, hasta su `;` sin escapar). Si esa lectura es una red (hay `S:`) abierta
  (sin `T:`, `T` vacío o `nopass`) o WEP, el resultado lleva `qr_wifi_open` o `qr_wifi_weak` **sin
  `part`** (el SSID que lee puede estar dentro de la contraseña) y es `wifi`, aunque el análisis de
  arriba lo diera por mal formado o por texto: `WIFI:T:nopass;P:x\;S:n;;` y
  `WIFI:S:n\;T:nopass;T:WPA;P:pw;;` son redes abiertas para ZXing. Si el análisis ya dio esa señal,
  no se repite.
- **La contraseña de un wifi nunca se devuelve**, la lleve la forma que la lleve: ni en campos, ni en
  señales, ni en `text_for_links`, ni en la salida `Debug`, ni en un error. Si el contenido tiene una
  **marca `WIFI`** (`wifi:` sin distinguir mayúsculas, con espacios, barras invertidas o caracteres
  invisibles en medio, detrás de cualquier palabra; un salto de línea sí la corta; en un vCard, en sus
  líneas ya desplegadas), cada **clave `P`** pierde su segmento, hasta el `;` que lo acaba o el final:
  - Una clave `P` es una `p` y un `:` (sin distinguir mayúsculas, con esos mismos caracteres en medio)
    que **empieza segmento**: al principio del valor o justo tras un `;`, un `:` o un salto de línea
    (así `\P:` y `P\:` tras un `;` son claves). Una `p:` minúscula dentro de una palabra (`help:`,
    `shop:`) no lo es.
  - **Dentro de un texto wifi**, además, una `P` mayúscula pegada a su `:` es clave en cualquier
    sitio (`XP:`, `AP:Office`), como la encuentra ZXing, que busca el texto `P:` en cualquier parte.
    Un texto wifi empieza justo tras una marca y sigue por los segmentos que vienen (partidos por cada
    `;` sin escapar) hasta el primero vacío (el `;;`), un salto de línea o el final, y solo cuenta si
    uno de esos segmentos empieza por una clave wifi y su `:` (con los caracteres que la redacción
    ignora, así `S\:n` cuenta); en un MECARD sigue por los segmentos siguientes de la tarjeta. Todo un
    contenido `WIFI:` que ZXing lee como wifi (tiene un `S:`) es texto wifi, también tras su `;;`.
    **Fuera de un texto wifi**, una palabra que acaba en `P` antes de un `:` es texto corriente:
    `WIFI: gratis, descarga la APP: https://…`, `Premios en TIENDA.SHOP: entra`, `MAP: https://…` o lo
    que va tras el `;;` de un wifi escrito dentro de un texto no se cortan.
  - Cuando un corte empieza dentro de una palabra (solo puede pasar dentro de un texto wifi), toda la
    palabra, desde el espacio, `;` o salto de línea anterior hasta el final del corte, se pasa también
    por la búsqueda de direcciones (abajo), para que un dominio partido (`TIENDA.SHOP:x`) dé el
    problema.
  - No son claves: la información de usuario y el puerto de un enlace `http://` o `https://`
    (`https://wifi:p:@host`, `HTTPS://EVIL.SHOP:443`), ni el puerto de un nombre de máquina sin
    esquema (`WWW.EVIL.SHOP:8080/LOGIN`: letras, cifras, `-` y puntos, con un punto y la última
    etiqueta de dos o más letras, y de una a cinco cifras tras el `:`), porque son del enlace; ni una
    `P:` seguida de `//` que no empieza segmento (`HTTP://`).
  - **El corte se hace en cada valor tal como lo tiene el analizador de su forma, antes de quitar sus
    escapes**, para que un `;` escapado siga dentro de la contraseña: en los segmentos de `WIFI:` y
    MECARD, en cada línea de un vCard y de un pago SEPA, en el mensaje de `SMSTO:`, en el enlace de un
    `url` y en el contenido de un `text`, el segmento acaba en el siguiente `;` sin escapar (con un
    número par de `\` delante); en un URI (`sms:`, `tel:`, `mailto:`, `geo:`, `bitcoin:`,
    `ethereum:`), que se redacta entero antes de partirlo por `?`, `&` y `=` y de descodificarlo, y en
    un valor vCard, que se desescapa después, acaba en el siguiente `;` sin `\` (ni `%5C`) justo
    delante, porque `\\;` o `%5C;` serían un `;` escapado una vez descodificados. Luego cada valor que
    sale, ya descodificado, se redacta otra vez (con una marca también en los valores descodificados,
    como un `WIFI%3A`).
  - En un vCard con la marca, se descarta el valor de una propiedad cuya cabecera acaba en una clave
    `P` cuyo `:` tomó el vCard como suyo: su último parámetro es `p` tras su `=` (`URL;X=P:secreto`)
    o, sin `=`, acaba en `p` (`URL;P:secreto`, `URL;XP:secreto`). Un valor de parámetro que solo acaba
    en `p`, como el tipo de teléfono `TYPE=voip`, no lo es, y un teléfono de tarificación adicional
    descartado así da igualmente `qr_premium_number`, sin `part`. En un query ya descodificado, se
    descarta el valor cuyo nombre tiene una clave `P` (`xP%3A=secreto`).
  - Esto estrecha el «entero va a `text_for_links`» del plan para `text` (enmienda de la Tarea 9): se
    acepta quitar de más dentro de un texto wifi, como un SSID `AP:Office` que se muestra `A`; una
    contraseña, no. Se aceptan, por raros, algunos casos que no se cortan.
- **Un enlace escondido en la contraseña nunca da un resultado limpio** (enmienda 71). Todo lo
  que se quita por poder ser una contraseña (el `P` de un wifi, cada segmento redactado, los segmentos
  descartados de un `WIFI:` mal formado y lo que va tras su `;;`, los valores separados de su clave
  `P`, la palabra entera de un corte que empieza dentro de una palabra, y los segmentos de clave `P`
  de cada línea del contenido) se pasa, tal cual, desescapado y descodificado, sin devolverlo nunca, por
  `check::extract` con la misma PSL y los mismos límites, tras las tarjetas y con el plazo de la
  comprobación. Lo que no dio tiempo a leer es `time_limit`, no este problema. Si encuentra algo (un enlace, un dominio o
  un correo), `issues` lleva el problema `wifi_password_holds_address`, sin contenido: con él,
  `level_of` da `unchecked` (o `caution` si hay una señal de precaución, o `danger` si hay una de
  peligro), nunca `nomatch`. Así, un enlace o dominio del contenido o sigue entero en
  `text_for_links`, donde se comprueba contra las listas, o da este problema; la redacción nunca lo
  deja en «Sin coincidencias». Cuentan también las demás lecturas de un nombre (§ Informe, «Un nombre
  se lee entero»). Un segmento de clave `P` de una línea del contenido que ningún valor
  ha conservado solo se salta si cada dirección que `check::extract` encuentra en él la encuentra
  también en `text_for_links`. Sin PSL, una palabra con forma de dominio (etiquetas unidas por puntos,
  también los ideográficos y de ancho completo `。`, `｡` y `．`, la última de dos o más letras) lo da
  también: una contraseña como `casa.pepe` cuenta, del lado seguro. En una comprobación, un nombre de la
  contraseña que está en una lista de peligro lo da siempre, tenga el sufijo que tenga (`phish.invalid`). `classify_qr` recibe la PSL
  (`classify_qr(contenido, psl, límites)`) y `QrSummary` lleva `issues` (como mucho ese problema y
  `unparsable`).
- **Contactos.** Los campos son solo nombre, teléfonos, correos y URL; lo demás se lee, pero no se
  muestra. MECARD: `N`, `TEL`, `EMAIL`, `URL`, con los
  escapes del wifi. vCard: líneas desplegadas (una línea que empieza por espacio o tabulador sigue a
  la anterior), sin grupo (`item1.`) ni parámetros; `FN` o, si no hay, los componentes no vacíos de
  `N` unidos por espacios; `TEL` sin `tel:`; hace falta una línea `END:VCARD`. Sin ninguno de los
  cuatro datos (ni un teléfono de tarificación adicional descartado como posible contraseña) es
  `text`.
- **Números.** Se quitan los separadores visuales (espacio, `-`, `.`, `(`, `)`) y los parámetros tras
  `;`; queda un `+` opcional y de 1 a 20 cifras, o no es un número y el contenido es `text` (`*` y
  `#` incluidos). `qr_premium_number` solo para los números españoles de tarificación adicional que
  se saben sin red: `803`, `806`, `807` y `905` de nueve cifras y `118` de cinco (`118AB`), con `+34`,
  `0034` o sin prefijo internacional; otro prefijo internacional no es español. Fuente: el Plan
  nacional de numeración telefónica (anexo del Real Decreto 2296/2004, apéndice «Listado de
  atribuciones y adjudicaciones vigentes»), cuyos números asigna la CNMC; URL y fecha en
  `check/qr.rs`.
- **Pagos.** Solo qué es y el destinatario, nunca el importe. `bitcoin:` (BIP 21): la dirección,
  letras y cifras ASCII. `ethereum:` (EIP-681, con `pay-` opcional): el destino, o el parámetro
  `address` de un `transfer`. `BCD` (EPC069-12): versión `001` o `002`, `SCT` o `INST`, nombre no
  vacío y un IBAN de letras y cifras de como mucho 34.
- **Correo y mapa.** `mailto:` necesita al menos una dirección, todas con `@` (también las de `to=`).
  `geo:` necesita dos o tres números `-?cifras[.cifras]`, con la latitud en ±90 y la longitud en ±180.

## Comprobador: configuración, informe y errores

La comprobación entera (plan 5c, Tarea 10): `check::check_text` y `check::check_qr` (`check/run.rs`)
dan un `CheckReport`, y `CheckReport::to_json` el JSON que cruza JNI. `korin-jni` guarda los contextos
de listas en un registro, como los de análisis: Kotlin solo tiene un número, nunca un puntero. Los
números empiezan en 1, crecen de uno en uno y no se reutilizan nunca; a lo sumo **4** contextos
abiertos a la vez (`MAX_CHECK_CONTEXTS`).

### Métodos JNI

Mismas reglas que § Interfaz JNI (receptor ignorado, firmas sin él, errores como `KorinException`):

| Método | Firma JNI | Resultado |
|---|---|---|
| `nativeCheckOpen(configJson: String): Long` | `(Ljava/lang/String;)J` | Identificador del contexto (> 0). Lee las listas: fuera del hilo principal. |
| `nativeCheckText(check: Long, text: String, budgetMs: Long): String` | `(JLjava/lang/String;J)Ljava/lang/String;` | El informe JSON de un texto. |
| `nativeCheckQr(check: Long, payload: String, budgetMs: Long): String` | `(JLjava/lang/String;J)Ljava/lang/String;` | El informe JSON del contenido de un QR. |
| `nativeCheckClose(check: Long)` | `(J)V` | Nada; cerrar un contexto ya cerrado no hace nada, y una comprobación en curso lo mantiene vivo hasta acabar. |

`configJson` se mide antes de copiarlo (a lo sumo 1 MiB). `text` se mide antes de copiarlo: a lo sumo
65 536 unidades UTF-16 y 131 072 bytes de UTF-8 modificado (cabe cualquier texto de hasta 65 536 bytes
UTF-8: un carácter suplementario son 4 bytes UTF-8 y 6 modificados; NUL, 1 y 2); `payload`, 4 096
unidades y 8 192 bytes. Los dos se decodifican **estrictamente** (`api::decode_java_utf8`): una cadena
Java que no es UTF-16 válido (un sustituto suelto) es un error `content`, nunca un texto con U+FFFD
que se comprobaría en lugar del que dio el usuario. Después el motor vuelve a aplicar sus límites en
bytes UTF-8.

### Configuración

```json
{"lists":{"phishing":"/…/phishing.kfl","malware":null,"shorteners":"/…","hosting":"/…","psl":"/…/psl.kps"},
 "brands":"<texto de marcas.json>","params":"<texto de la lista de parámetros>",
 "allow":[{"domain":"ejemplo.es","categories":["phishing"]}],"never_block":["dns.quad9.net"]}
```

- **Todas las claves son obligatorias**, también las que admiten `null`, salvo `absent_by_manifest`
  (abajo), y una clave desconocida es un
  error (`deny_unknown_fields`): una errata de la app no puede apagar una lista en silencio. Solo
  objetos y cadenas (`korin_core::strict_json`): un objeto escrito como array no vale.
- **`lists`**: la ruta absoluta (a lo sumo 4 096 bytes) de cada lista, o `null` si la app no la tiene.
  `phishing`, `malware`, `shorteners` y `hosting` son KFL2 (a lo sumo 64 MiB cada una); `psl`, KPS1 (a lo
  sumo 2 MiB); todas juntas, a lo sumo 128 MiB (`tunnel::MAX_TOTAL_LIST_BYTES`).
- **`brands`** y **`params`**: el **texto** de `marcas.json` y de la lista de parámetros, o `null`; no
  son rutas.
- **Una lista que no carga no hace fallar la apertura** (arrastre 9): `null` es `NotGiven`
  (`list_missing:<hueco>`); una ruta que no existe, que no es un fichero normal (se abre sin bloquear,
  `O_NONBLOCK` con rustix como en el análisis de apps, y se mira en el descriptor: un FIFO no la
  detiene), que pasa de su tope o del total, un error de lectura o una
  reserva de memoria fallida son `Unreadable` (`list_unreadable:<hueco>`), igual que unos bytes que no
  validan (§ Comprobador: contexto de listas). Cada comprobación lo dice y nunca es completa.
- **`allow`**: las excepciones del usuario tal como las envía `EngineConfig.allow()` al filtro DNS, solo
  en forma de objeto (`domain`, `categories`: `ads`, `trackers`, `phishing`, `malware`; a lo sumo 4), con
  los mismos topes: a lo sumo **10 000** entradas. Una excepción que el filtro no recibe por pasar de su
  tope no debe enviarse aquí: la nota «Tú permitiste este dominio» saldría sin que el filtro la aplique.
- **`never_block`**: la **salida** de `EngineConfig.parseNeverBlock` (N1): nombres ya normalizados
  (`domain::normalize(n) == n`); una línea cruda del fichero, un comentario o mayúsculas son un error.
  A lo sumo **10 000**. `CheckLists::load` elige de ellos los que recibe el filtro (§ Peligro y permisos
  del usuario, «Tope de nunca bloquear»).
- **`absent_by_manifest`** (opcional; plan 5c, Tarea FP-7, enmienda 66, Q4 del
  titular «Decirlo y seguir»): un array de a lo sumo **16** cadenas con los tipos que el **manifiesto
  firmado instalado no nombra** y que el canal **no retuvo** (`withheld`). Solo `"malware"` con
  `"malware": null` en `lists` significa algo: `ListInput::AbsentByManifest`, que queda fuera de lo que
  comprueba esa generación. No es un problema: ningún `list_missing:malware`, «Sin coincidencias» puede
  salir y **todo** informe del contexto lleva la nota `no_list:malware` (§ Informe, `notes`). Cualquier
  otro valor deja su tipo como estaba (`null` es `NotGiven`, `list_missing:<hueco>`): `phishing`, las
  listas de «Precaución» y los datos ausentes siguen siendo un hueco. Una ruta dada para `malware`, se
  lea o no, nunca es ausencia (ilegible es `list_unreadable:malware`). La app escribe la clave solo
  cuando el puntero de la generación instalada dice que su manifiesto no nombra `malware` y no lo
  retuvo (`CheckConfig.absentByManifest`); un tipo retenido es un fallo (`list_missing:<hueco>`).

### Plazo y apertura

El plazo de `budgetMs` (1..=600 000; la app da **3 000 ms**) empieza **al entrar** en
`nativeCheckText`/`nativeCheckQr`: no incluye `nativeCheckOpen`. Lo miran, con un solo
reloj, la búsqueda de enlaces, la unión de los saltos de línea, la puerta (cada 256 pasos: un texto corto se
lee entero aunque el plazo haya pasado, y sus elementos se muestran), el contexto del mensaje (sus palabras, los
nombres de marcas y cada elemento; si no da tiempo no hay contexto, nunca una parte), cada elemento, cada otra lectura de un
nombre, la búsqueda en lo que un QR oculta por si es una contraseña y la última red (tras todo lo demás,
para no quitar tiempo a las tarjetas) y el final. Cuando ha pasado, lo que queda de texto no se lee, los
elementos que quedan salen sin comprobar con `time_limit`, y el informe también lleva `time_limit`: nunca es completo. `more` no cuenta lo
que no se leyó. No lo mira la clasificación de un QR: reparte en campos como mucho 4 096 bytes, dentro ya del
plazo, y no busca nada en ellos. La espera de la app (3 000 + 2 000 ms, Tarea 20)
cubre apertura, comprobación y cierre, y cuenta desde que le toca a esa comprobación (van de una en una; esperar el
turno tiene la misma cota, aparte): una comprobación que la persona dejó a medias no quita tiempo a la siguiente; la apertura con listas de tamaño real tiene su propia cota
(≤ 2 000 ms, Tarea 24).

### Informe

```json
{"version":1,"level":"danger","complete":false,"issues":[],"more":0,"qr":null,
 "signals":[],"items":[{"text":"https://login.phish.test/x","source":"link","level":"danger",
   "host":"login.phish.test","host_unicode":"login.phish.test","registrable":"phish.test",
   "signals":[{"code":"list_phishing","severity":"danger","part":"login.phish.test"}],
   "issues":["list_missing:malware"],"allowed_by_user":false,
   "clean":{"status":"unchanged","url":null,"removed":[]}}],"notes":[]}
```

Siempre estas claves, en este orden, y ninguna más:

| Clave | Valor |
|---|---|
| `version` | `1` |
| `level` | el nivel de toda la comprobación (§ Niveles): las señales de cada elemento, del propio texto y del QR, y todos los problemas |
| `complete` | `true` solo si no se encontró ningún problema, se muestre o no la tarjeta de la que es; `more > 0` siempre trae `too_many_items`. Con `false`, sin elementos, el nivel es `unchecked`, nunca `empty` |
| `issues` | los problemas de toda la comprobación, cada uno una vez y en este orden: `text_too_long`, `bare_domains_not_searched` (sin PSL y con texto no vacío), `too_many_items`, `time_limit`, los del QR (`wifi_password_holds_address`, `unparsable`), los de un elemento, de la puerta, de la última red o de una lectura que ninguna tarjeta muestra (`list_missing:phishing`, `unparsable`…), `report_too_large` |
| `more` | elementos distintos encontrados tras los 20 primeros, sin comprobar (y los que quitó `report_too_large`). De ellos solo se busca el nombre en las listas de peligro, también el host de un enlace: si está en una, sale su tarjeta, salvo que otra del texto ya sea `danger` por ese mismo nombre, por uno del que es subdominio o por un subdominio suyo (con la de `phish.test` no sale la de `otra.phish.test`: el nivel es el mismo y `more` lo cuenta); si no está, no se dice nada más de él. Lo escrito dentro de un enlace que no está entre los 20 primeros de su texto, o de su valor en un código, no se mira |
| `qr` | `null` en un texto; en un QR, `{"kind","fields","signals","redacted"}` |
| `signals` | las señales del propio texto, que no son de ningún elemento, con la forma de las de un elemento; `[]` si no hay ninguna, y siempre en un QR, que tiene las suyas en `qr`. Hoy solo `qr_premium_number`. A lo sumo 32 |
| `items` | los elementos, en el orden del texto; tras ellos, y sin un orden fijo entre unos y otros, las otras lecturas que dicen algo, las direcciones escritas dentro de los enlaces y los nombres de una lista de peligro que pasan del límite, salvo los que dice `more` |
| `notes` | las notas del contexto, cada una una vez: `no_list:malware` cuando `malware` es `AbsentByManifest` (Tarea FP-7); `[]` si no hay ninguna |

- **`qr`**: `kind` (§ Contenido de un QR); `fields`, un objeto cuyas claves son las de `QrSummary.fields`
  y cuyos valores son **siempre listas** de cadenas, en su orden (una clave puede repetirse hasta 5
  veces: `{"tel":["+34…","+34…"]}`); `signals`, las señales del propio QR (`qr_wifi_open`,
  `qr_wifi_weak`, `qr_premium_number`) con la forma de las de un elemento; `redacted`, `true` si el
  contenido leído puede llevar una contraseña de wifi que el informe quitó: es un `wifi`, el contenido o
  alguno de sus valores tiene la **marca `WIFI`** (§ Contenido de un QR, con los caracteres que la
  redacción ignora, como los rellenos hangul U+115F, U+1160, U+3164 y U+FFA0) o se quitó algo por poder
  ser una contraseña (`QrSummary::redacted`). Con `true`, quien muestra el QR **nunca enseña el
  contenido en bruto**, solo los campos; con `false` lo enseña (escapado): así la pantalla no repite la
  regla de la marca y no puede separarse de ella (revisión de la Tarea 22, C-1). La contraseña de un
  wifi nunca está en el informe. `version` sigue en `1` con esta clave obligatoria: el motor y la app se
  compilan juntos y la app no lee informes de otra compilación.
- **`signals`** (`check::calls`): un `qr_premium_number` por cada número de tarificación adicional al que el texto pide
  llamar o escribir, o que da como teléfono, una vez cada uno, con o sin enlaces. `part` es el número sin separadores, con su prefijo si lo
  lleva (`+34806123456`). Con una, el nivel es como poco `caution`, también sin ningún elemento.
  - **El número** tiene nueve cifras y empieza por 803, 806, 807 o 905, con `+34` o `0034` delante o sin él, y con
    blancos, guiones, puntos o paréntesis entre sus cifras.
  - **En la misma frase** se busca una palabra de llamar o de escribir, de una lista cerrada en español. Sin
    ella, el número cuenta también si el texto lo da como teléfono: una palabra como «tel.» justo antes, un trozo que
    empieza por una como «teléfono» o «línea», o «en el» justo antes. Un pedido o una
    cuenta con esas cifras puede dar un aviso de más, y que no haya aviso no quiere decir que llamar sea seguro.
  - **Lo que hay junto al número** dice si es un teléfono o una referencia (un pedido, un expediente, una póliza).
  - **En un QR** de clase `text` se busca igual en su contenido, y la señal va en `qr.signals`. Si `redacted` es `true`,
    `part` va vacío. El texto de un SMS o de un correo que escribiría la persona no se mira.
  - La clave es obligatoria y `version` sigue en `1`, como con `qr.redacted`.
- **Cada elemento**: `text`, el enlace o dominio tal como se escribió (cortado a 4 096 bytes); `source`,
  `link`, `domain` (dominio suelto) o `email` (dominio de un correo); `level`, el de sus señales y
  problemas; `host`, el host ASCII, o `null` si no lo hay (no se pudo leer, o el esquema no tiene host);
  `host_unicode`, el mismo en Unicode (para mostrarlo al lado del ASCII); `registrable`, el dominio
  registrable por la PSL o, si no lo hay (un host que es sufijo público, sin PSL), el host entero
  (arrastre 5), la dirección para una IP, y `null` sin host; `signals`, a lo sumo 32, las de «Peligro» primero, con
  `part` cortado a 256 bytes en un límite de carácter (el nivel se decide antes de cortar);
  `allowed_by_user`, la nota de § Peligro y permisos del usuario (no cambia el nivel); `clean`, la
  limpieza del enlace (§ Limpieza del enlace): `status`, `url` (solo con `cleaned`) y `removed`.
- **Un dominio suelto o de correo** se comprueba sin esquema propio, nunca como un enlace `http://`
  (arrastre 4), y su `clean` es `not_applicable`.
- **Una dirección escrita dentro de un enlace** (`https://a.test/r?u=https%3A%2F%2Fb.test%2Fx`, en botones de
  compartir, entradas con cuenta, correos con seguimiento) tiene su propia tarjeta (`check::inside`).
  - **Dónde.** Tras la primera `/`, `?`, `#` o `\` de un enlace `http`, `https` o `www.`, en cualquier sitio: leyendo
    sus `%XX` hasta tres veces, ahí empieza una dirección si dice `http://` o `https://`, también tras otras palabras
    (`?text=Mira%20https%3A%2F%2Fb.test`), o `//` justo tras un `=`. Con una sola barra tras el esquema, o ninguna, lo
    es si lleva un nombre con un sufijo de la lista (`/https:/b.test`). En la consulta, o tras un `=` o un `&`, acaba en
    el siguiente `&` o `#`. `\`
    vale como `/`, y los tabuladores y los saltos no cuentan, como en un navegador; tampoco los espacios y los
    controles de delante, los que sean y como estén escritos (el `+` de una consulta es un espacio). U+00A0 y U+3000
    no son de ellos.
  - **Qué dice la tarjeta.** `text` es solo el esquema y el host (`https://b.test`): nadie sabe dónde acaba su
    ruta. `source` es `link` y `clean`, `not_applicable`. Lleva todas las señales de ese host, de su usuario y
    de su puerto, y las del mensaje, menos `http`: nadie pidió abrir esa. No hay tarjeta si su dominio
    registrable es el del propio enlace, ni si otra tarjeta del mismo host ya dice lo mismo.
  - **Un signo tras el nombre.** El host acaba en el primer signo que no lleva ningún nombre (`&`, `;`, `,`, `+`,
    un blanco, `!`, `"`, `)`, un emoji…), sin los puntos, `-` y `_` del final: ahí empieza el texto de quien
    comparte (`https://b.test Mira`, `https://b.test!`). Si lo de delante de ese signo no es un sitio, el host sigue
    hasta el primer blanco, `&`, `;`, `,` o `+`: un nombre puede llevar un emoji o una raya (`https://i❤.test Mira`). Un
    número pegado a otra letra o a otro número no es un puerto (`https://b.test:24h`, `https://b.test:13:30`). Pero
    para un navegador esos signos y lo que sigue pueden ser parte del host, o el usuario que va delante de otro
    (`https://b.test,x.c.test`, `https://b.test @c.test`). Por eso se mira también el host que abriría un navegador:
    si es una dirección IP o acaba en un sufijo de la lista y no es el mismo sitio (host y puerto), tiene también su
    tarjeta y es una duda. Si es el mismo, vale lo que dice el texto (`https://b.test o hola@b.test` no lleva
    `userinfo`). Sin la lista de sufijos cuenta cualquier nombre con un punto. Si la dirección lleva una `@`, los blancos
    de su final, el `+` entre ellos, no son del host, y se lee como sin ellos, también en un fragmento:
    `https://b.test+@c.test+` es la misma duda que `https://b.test+@c.test`. Sin ninguna `@`, la dirección se lee
    con ellos y también sin ellos, si no queda otro blanco dentro del host (los saltos y los tabuladores no cuentan) y lo
    que queda es un sitio o no se puede leer: una lectura añade tarjetas o dudas, y no quita ninguna.
    También se lee solo hasta el primer blanco, sin los signos del final de esa palabra, con la misma condición: en
    `https://b.test👟.c.test! Mira` tiene su tarjeta el host de `b.test👟.c.test`. Un emoji pegado a un nombre no cuenta
    si lo que forman no acaba en un sufijo de la lista (`https://b.test👟 Mira`).
  - **Un salto de línea en un código.** Si el contenido de un QR es una sola dirección con un salto, lo que lleva dentro
    se lee como un navegador, que quita el salto, y también solo hasta él, donde la acaban otros lectores. Cada lectura
    tiene sus tarjetas; la parte de un nombre que sigue en la línea siguiente no tiene una con `nomatch`.
  - **Un correo en el texto que sigue** (`https://b.test Pedidos: ana@c.test`, corriente en un botón de compartir) no es
    un usuario ni una duda. Los dos sitios tienen su
    tarjeta, y la de `c.test` no lleva `userinfo`; sus demás señales (listas, acortador, alojamiento, marca) se quedan.
    Si no se lee así, es una duda y lleva `userinfo`: `https://b.test @c.test`, `https://b.test,ana@c.test`,
    `https://b.test ana@93.184.216.34`. Si el texto corta el nombre de detrás de la `@`, suele seguir siendo una duda.
  - **En un texto, una dirección que el enlace corta.** En un texto un enlace acaba donde cambia la escritura y en
    algunos signos (`"`, `'`, `»`, `」`…), y quien lo copia abre también lo pegado detrás. Si la dirección llega hasta
    ese corte, se lee además con lo que sigue, hasta el primer blanco: de
    `https://a.test/r?u=https%3A%2F%2Fb.test中.c.test%2Fx` un navegador abre un host bajo `c.test`. Si así sale otro
    host que puede ser un sitio (una dirección IP o un nombre con un sufijo de la lista), o uno que nadie sabe leer pero
    que acaba en un sufijo de la lista, es una duda: el host entero tiene su tarjeta, como en un QR, y el cortado no
    tiene una con `nomatch` (una con un aviso se queda). Tras un signo, que también puede ser donde acaba la dirección, el
    cortado conserva su tarjeta: tras `»` o `」` salen los dos, y tras `"`, `'` o `！`, con los que nadie sabe leer el host
    entero, solo sale el cortado, con la duda. Si no sale ninguno (`…b.test请看`, `…b.testです`, `…b.test».`), lo pegado
    es el texto que sigue al enlace, por largo que sea, y nada cambia. Dos direcciones escritas sin ningún blanco entre
    ellas (`…b.test请访问www.c.test`, o un correo) sí son una duda: para un navegador son una sola.
  - **Cuántas.** De cada enlace se enseñan las cuatro más graves (primero las de peligro, luego las de precaución y luego
    las que no se pudieron comprobar), en el orden del enlace, y el nivel del informe cuenta todas.
  - El informe **nunca es más completo** por lo que hay dentro de un enlace. Con un `://` escrito sin
    codificar en la ruta, la consulta o el fragmento el informe sigue sin ser completo, y con un nombre de una lista
    a la vista, también.
  - **Dudas** (`unparsable`): más de cuatro direcciones con tarjeta en un enlace; más de 32 direcciones en uno
    con sus dos barras tras un signo del enlace, o más de 32 de las demás, contadas también las del propio sitio del
    enlace (de las que pasan se lee el principio, y solo tienen tarjeta si su host está en una lista de peligro); un host que nadie sabe leer pero que acaba como un nombre
    (`https://b!.test`, `https://b.test,x.c.test`), y si hay un nombre delante, solo si acaba en uno con punto
    (`https://b.test+a+las+8+p.m.` no lo es: nadie puede tener un nombre con un signo justo bajo un sufijo); un host
    que cambia según las veces que se lea (`https://b.test%2F@c.test` da las dos tarjetas) o según se lea como un
    navegador o como un texto; un `%XX` que sigue en el host tras la tercera lectura; y una dirección que solo aparece
    leyendo los `%XX` más de tres veces, que no tiene tarjeta. Uno que el estándar rechaza
    por un signo que ningún host lleva no dice nada, ni uno cuya última etiqueta es un número en cifras ASCII: es una
    dirección o nada (`https://b.test+Mañana+12.09.2026`). Con otras cifras (`２０２６.１２.２５`) sí es una duda,
    aunque ningún navegador lo abra. Es una duda, en cambio, si lo que falla son sus letras y acaba como un
    nombre (`https://xn--a.b.test`, o letras de los dos sentidos en una etiqueta), si tiene la forma de una dirección
    IPv6 (`https://[::01.2.3.4]`), si el signo es `|`, `^`, `<` o `>` y lleva detrás una marca que se combina con él
    (`|` y U+0301), o si, sin un blanco, tiene un `%XX` que solo lo es al cambiar sus caracteres y da un signo de un
    nombre (`https://b％2Etest`, con U+FF05): algún navegador abre uno así. Si
    el propio enlace no se pudo leer, no hay tarjeta con `nomatch` de lo que lleva dentro.
  - **Límites.** No toda dirección escrita dentro de un enlace tiene su tarjeta: se puede escribir de formas que
    EgtKorin no reconoce. Un nombre de una lista de peligro que esté a la vista sale como «Peligro» o impide que el
    informe sea completo. Que un informe sea completo no quiere decir que EgtKorin haya leído todo lo que el enlace
    lleva dentro.
- **Un nombre se lee entero**, igual en un texto que en un enlace: descodificando los `%XX` y después
  con UTS-46, como lee un navegador el host de un enlace. **Una mala noticia puede venir de cualquier
  lectura; una buena, solo del nombre entero.** Ni un escape válido (`%` y dos cifras hexadecimales) ni un
  carácter que UTS-46 cambia o ignora (`™`, `－`, `U+2064`…) cortan un nombre suelto, el dominio de un
  correo o el nombre inicial de un enlace: `%70hish.test/acceso` y `phish%2Etest` son el elemento `domain`
  `%70hish.test` o `phish%2Etest`, con `host` `phish.test`, y `™phish.test` tiene `host` `tmphish.test`. Si
  una tira así, con algún punto, no se puede leer y puede ser un nombre (`%70hish.test%20hoy`; `phish․test`,
  con `U+2024`, y los demás caracteres que UTS-46 cambia por un texto acabado en punto), el elemento sale con
  `unparsable`, y ningún trozo suyo sale con `nomatch`.
  - **Todas las lecturas se buscan**: el nombre entero y cada trozo que otro lector cortaría (en un escape,
    en un carácter que UTS-46 cambia o ignora, en un símbolo, en un cambio de escritura). Un trozo solo se
    añade, tras los demás elementos, si está en una lista de peligro: `™phish.test` y `phish.test™` dan
    `danger` con `phish.test` en la lista. Sin ella, `phish.test™` queda sin comprobar.
  - **Un escape que no deja ser host a la tira** según la norma de URL (un espacio, una `/`) y no esconde
    parte de un nombre: nadie abre la tira entera, y se lee el texto que dicen sus escapes, donde un espacio
    o una `/` separan igual que escritos. `factura%202026.zip` da `2026.zip`, y `exa%20mple.test`, `mple.test`:
    un elemento nunca es un corte en crudo (`202026.zip`), un nombre que nadie escribió.
    Un espacio escrito tal cual en el host de un enlace separa
    igual: de `https://exa mple.phish.test/`, que ningún navegador abre, hay una tarjeta de lo que sigue al
    espacio (`mple.phish.test`), y con `phish.test` en la lista es `danger`. Algunos nombres partidos
    también se buscan unidos en las listas de peligro, y si uno está en una es `danger` igual.
  - **Un `%` roto**, sin dos cifras hexadecimales detrás o con bytes que no son UTF-8, seguido de más nombre:
    con una letra justo a su izquierda nadie puede leer el nombre, y la tira entera sale con `unparsable`
    (`ph%zish.test`), como con esquema. Con una cifra justo a su izquierda, sea lo que sea lo de antes, o
    sin ninguna letra antes, es un signo de tanto por ciento, y el nombre empieza tras él: `50%off.test` da
    `off.test`, e `IVA21%tienda.test`, `tienda.test`. La cifra de un escape (`%B8%80x.test`) no cuenta. Sin
    PSL no se buscan nombres sueltos.
  - **El sufijo.** Un nombre suelto necesita un sufijo de la PSL para ser un elemento. Tras un esquema o
    `www.` (también justo tras un signo, `Banco™www.`) no: también un nombre disfrazado o cortado se busca con cualquier sufijo. Y un nombre suelto
    sin sufijo conocido (`Hola.Gracias`, `phish.invalid`), también disfrazado o cortado por un salto de
    línea, se busca en las listas de peligro entero, sin los signos de alrededor y por los trozos entre dos
    signos.
  - **Tras la primera `/`, `?` o `#`** de una dirección sin esquema, un escape no dice nada de su host:
    `tienda.example/buscar?q=camisa%20roja` da lo mismo que con `https://`. Lo escrito ahí se lee ya
    descodificado (`?u=https%3A%2F%2Fsocio.test` da `socio.test`), y un nombre de una lista de peligro se
    busca igual. Un enlace de más de 4 096 bytes cuyo host se lee es `link_too_long`, esté donde esté; si
    un salto o un signo cortan su host, su elemento es el nombre cortado, con `unparsable`. En los dos casos
    su host se busca en las listas de peligro y el informe nunca es completo.
    Un trozo que queda de un escape de un escape (`2Fphish.test` de `%252Fphish.test`), o que corta un salto
    escapado (`p%0Ahish.test`), no tiene tarjeta: solo se busca en las listas de peligro, y también unido.
  - **Un símbolo** que cabe en un nombre y que UTS-46 no cambia (`👉`, un guion largo, `«`), la puntuación
    china y japonesa y el cambio a una escritura sin espacios acaban el nombre, porque se escriben a su lado.
    No lo acaban los que UTS-46 cambia o que llevan un carácter que ignora (`1️⃣`, `❶`, `🅰️`): son parte de él. El
    nombre entero, con ellos, se busca también, y se añade si está en alguna lista (`list_*`, `shortener`,
    `hosting`, `user_content_host`); si el texto no tiene ningún otro elemento, es su elemento.
  - **Un tabulador o un salto de línea** dentro de un nombre: un navegador los quita de una dirección. El
    nombre unido se busca siempre en las listas de peligro, también entre las líneas de un mensaje
    corriente, donde no dice nada si no está en ninguna. En el host de un enlace (tras un esquema o `www.`)
    y en un texto sin ningún espacio, las líneas solo tienen su propia tarjeta limpia si (i) cada una es un
    nombre entero con sufijo conocido (`https://tienda.test⏎otra.test`), o (ii) la de antes lo es y las dos
    juntas no son un nombre (`https://tienda.test⏎Gracias`). Con un punto o un guion en el corte
    (`https://banco.test⏎.phish.test`) no vale (i). Si no, el nombre está cortado: es un elemento
    con `unparsable` y sus trozos no salen con `nomatch`, aunque lo unido no se pueda leer. También
    `Hola⏎tienda.test` y `Hola⏎www.tienda.test`, que no se distinguen de `phi⏎sh.test`. Tampoco es limpio `https://⏎` seguido de algo
    que no es un nombre con sufijo conocido. En **una dirección de un QR** (§ Contenido de un QR) no hay
    excepciones: su host con un salto dentro nunca es limpio.
    Tras un esquema o `www.`, si los saltos no están dentro del host que abre un navegador (tras la última
    `@`), en un texto sin ningún espacio ese host tiene que ser el de alguna tarjeta. Al final del texto se
    compara sin los signos que una tarjeta tampoco lleva ahí (`https://tienda.test⏎(@ana)`). Si no lo es, los
    `issues` del informe llevan `unparsable`: de `https://x.ex⇥am@⏎ple/` se abre `ple`, y la tarjeta es de `x.ex`. La tarjeta que falta no se añade: si ese
    host es un número, un acortador o se parece a una marca, el informe no es completo, pero no dice por qué.
    Tampoco es completo si tras la `@` hay un host que la norma de URL rechaza, sea por lo que sea, o no hay ninguno: un navegador
    puede abrir algunos (`https://banco.test⇥@⏎xn--a/`), y no se distinguen los que no abre nadie (`https://banco.test⇥@⏎e%es/`).
    En un texto con espacios la regla es más corta. **Una dirección IPv6** se reconoce por su forma: entre los
    corchetes hay `::` o seis `:` o más, y solo los signos que puede llevar una (cifras hexadecimales, `:`, `.` y `x`). Se
    lee en el orden del código de Chromium: se quitan los saltos, se leen los `%XX`, se cambia cada carácter como UTS-46 y se
    leen los `%XX` otra vez, porque un `％` solo es un `%` tras ese cambio (`［::1］:80`, `%5B::1%5D:80` y
    `％5B::1％5D:80` lo son). Con esa forma, si ninguna tarjeta
    es de ese host, el informe no es completo, se pueda leer o no (un navegador puede abrir alguna que la norma de URL
    rechaza, como `[1:0:2:0:3:0%30:4:0]`) y aunque tenga un salto dentro: `http:⏎//[1:0⏎:2:0:3:0:4:0]/`. Vale igual sin
    ningún salto y con una barra o ninguna tras el esquema (`http:/［::1］:80/`), en un texto con espacios y en las
    direcciones de un QR. Unos corchetes sin esa forma no dicen nada
    (`Pincha en http:⏎[enlace]`, `https:⏎[1] Consejo`, `https:⏎[Nota:: recuerda pagar]`, `http:⏎[std::vector]`).
    Una dirección IPv6 se busca además en dos sitios, como texto y como QR. Si el texto empieza por `http:` o `https:`,
    tras la última `@` que va antes de la primera `/`, `\`, `?` o `#` del host, aunque el usuario lleve espacios o saltos: de
    `https://ana maria@[::1]/` un navegador abre `[::1]`, y la tarjeta es de `ana`. Y tras cada `http:` o `https:` del texto,
    diga lo que diga la línea de antes: `Hola⏎http:⏎[::1]/`. En esos dos sitios se buscan también **algunos números que son
    una dirección IPv4** (`https://banco.test seguro@0x7f000001/`, `Hola⏎http:⏎0x7f000001/`).
    En esos mismos dos sitios es una duda, sin tarjeta, **un host con un escape que solo está tras el cambio de UTS-46**: un `%` y
    dos cifras hexadecimales, y al menos uno de los tres signos escrito con otro carácter. Chromium hace de `％` (U+FF05) y
    de `﹪` (U+FE6A) un `%` y después lee el escape: `https://banco.test @corto％2Etest/x` abre `corto.test`. Solo
    cuenta un escape que da un punto o
    un signo que puede ir en un nombre, también si un navegador lo cambia o lo quita. Un porcentaje corriente no
    dice nada, salvo si lo que va detrás da un signo de un nombre.
    Un enlace se puede escribir de formas en que ninguna tarjeta dice el sitio que abre un navegador, y el informe
    puede salir completo. Dudar de todas ellas pondría una duda en mensajes corrientes. Un resultado sin
    coincidencias no quiere decir que el enlace sea de fiar.
  - **Dos puntos finales** (`https://www.ejemplo.test..`): los puntos no entran en el enlace, y la tarjeta es de
    `www.ejemplo.test`. Es el mismo nombre salvo por ellos.
  - Un nombre de más de 4 096 bytes, o más lecturas de las que caben en el límite de trabajo
    (las de los saltos de línea cuentan), da `too_many_items`: nunca un resultado completo.
- **Una dirección escrita con sencillez** (`check/gate.rs`, la puerta). Un informe solo es completo si todo lo
  que podría ser una dirección está escrito de una manera que se lee sin duda. La puerta no comparte nada con
  el extractor y solo añade dudas: mira cada tramo entre espacios que tiene `://`, o un punto que no está en
  uno de sus extremos, también como `%XX`. Si uno no es sencillo, los `issues` del informe llevan
  `unparsable`, también cuando ya lo dice una tarjeta, así que ninguna tarjeta de ese informe es limpia, y
  `complete` es falso. Son sencillos, con la puntuación corriente a los lados:
  - una dirección con o sin `http://` o `https://`, un usuario ASCII, un puerto y una ruta (la ruta no se
    juzga, pero no puede llevar `://`), cuyo host está hecho de etiquetas de letras ASCII, letras del español y
    de sus vecinos, cifras y guiones. Sin esquema, el host lleva un punto (`phish.test@x` no es sencillo).
    Tras un esquema, el host también puede ser una dirección IPv4;
  - una cifra: solo letras y cifras ASCII y `.,+-/:()$%€ºª`, con una cifra tras cada punto (`12.50€/mes`,
    `v1.2.3`, `9.00-14.00`): ningún dominio de primer nivel empieza por una cifra. Cuatro números solos
    (`192.168.1.1`) lo son, porque pueden ser una versión. Sin esquema y con un usuario, un puerto o una ruta
    no lo son (`192.168.1.1/a`, `192.168.1.1:8080`, `ana@192.168.1.1`), ni nada con una `/` o un `:` justo tras
    cuatro partes con puntos entre ellas (`0xb9.0x0a.0x14.0x1e/a`): es una dirección que nadie miró;
  - un ordinal al final (`3.º`, `1.ª`): ningún dominio de primer nivel tiene una sola letra;
  - cualquiera de estos tras una palabra de solo letras y dos puntos (`Web:tienda.test`), y varios de ellos con
    tiras de puntos entre medias.

  No son sencillos, entre otros: un emoji, `®`, `%` o `_` junto a un nombre, otra escritura, dos direcciones
  unidas por una coma, `ftp://`, y un fichero con `_`, `(` o una cifra en su extensión.
  Lo que un lector podría tomar por el nombre de un tramo que no es sencillo se busca en las listas de peligro,
  y tiene tarjeta si está en una. Lo que va antes de una `@`, o en una ruta, no es ese nombre: no da `danger`
  por este motivo (`ana.test@mi_correo.test`, con `ana.test` en la lista, es `unchecked`).
- **La última red** (`check/net.rs`). Ningún informe es completo con un nombre de una lista de peligro **a la
  vista** que ninguna tarjeta `danger` nombra. La red solo añade `unparsable` a los `issues` del informe (en
  una contraseña, `wifi_password_holds_address`): nunca `danger`, nunca una tarjeta, y nunca el texto que
  encontró. Un nombre está a la vista si está entero, con sus propios puntos, guiones y guiones bajos, y a cada
  lado tiene el borde del texto o cualquier cosa que no sea una letra o una cifra ASCII. Un punto, un guion y
  un guion bajo también son lados: `phish.test` está a la vista en `mail.phish.test`,
  `phish.test-Oferta.Corre` y `_phish.test_5G`. Con solo `www.phish.test` en la lista pasa lo mismo, porque
  `phish.test` es su pareja: un informe de `mail.phish.test`, que no es `danger`, tampoco es completo.
  - Mira todos los textos recibidos: el texto pegado y, de un QR, el contenido entero y cada valor, también la
    contraseña de un wifi.
  - Lee el texto como está y descodificado, y otra vez cada texto que sale, hasta el tope de lecturas: `%XX` y, en un QR, también
    `=XX` con sus saltos de línea blandos, los escapes con `\` (`\n` es un salto de línea y también una letra) y
    las líneas plegadas. No están todas las maneras de unir las líneas alrededor de un `=`: por eso un QR con un
    escape que corta un final de línea nunca es completo por su forma (§ Contenido de un QR).
  - En un QR, una línea acaba en un LF, en un CRLF o en un CR solo, y también en varios CR. Un **pliegue** es ese
    final y el espacio o el tabulador que lo sigue, también tras líneas vacías si no corta un escape; un **salto blando**, un
    `=` y ese final, con o sin espacios entre los dos. Donde había uno queda una marca, que se lee de las dos
    maneras: como si no hubiera nada (`phi⏎ sh.test` es `phish.test`) y como el borde de un nombre
    (`hola⏎ phish.test`). Un tabulador vertical o un salto de página del propio texto solo es un borde.
  - Un navegador quita los tabuladores y los saltos de línea antes de descodificar: pueden ir dentro de un
    escape y entre los de un mismo carácter (`%E3⏎%80%82` es un punto). Es siempre otra lectura, además de la de
    quien corta el texto en la línea: de `phish.test%⏎30` lee `phish.test0` y `phish.test%`, con el nombre a la
    vista. En los demás sitios separan, porque sin ellos la línea siguiente quedaría pegada al nombre.
  - Un escape con un signo que UTS-46 cambia (`phish.te％73t`, con U+FF05) se lee también con sus signos en ASCII, como hace
    Chromium. Es una lectura más, y solo la tiene un texto con uno de esos escapes.
  - **`\uXXXX` en un QR no se descodifica**: gastaría el doble de lecturas. En su lugar, un QR con `\`, `u` y
    cuatro cifras hexadecimales en cualquiera de sus lecturas, también con tabuladores, saltos de línea u otras
    `\` entre medias, nunca es completo (`unparsable`), haya o no un nombre de la lista. Por eso sale sin comprobar
    del todo un QR corriente con sus acentos escritos así (`Garc\u00eda`), por ejemplo un JSON.
  - Dentro del nombre puede haber espacios en blanco de varias clases. Cada carácter cuenta como lo lee
    UTS-46 (mayúsculas, ancho, formas de compatibilidad, puntos; los que ignora, como nada), y el nombre se
    compone (NFC). A los lados cuenta el carácter como está escrito: `①phish.test` y `phish.test™` tienen el
    nombre a la vista.
  - Pregunta lo que pregunta una tarjeta: si el nombre es peligroso. De una entrada con subdominios, pregunta
    por el nombre de la entrada.
  - **Nombres que nunca se bloquean.** La red no cuenta un nombre de la lista, y solo en ese sitio del texto, si
    se cumple todo esto:
    - es el final de un nombre más largo, que llega por la izquierda hasta el primer carácter que no es una
      letra, una cifra, un punto, un guion o un guion bajo, y por la derecha no tiene pegado más que puntos;
    - el nombre largo es un host válido y está escrito entero en ASCII, sin nada quitado dentro (un salto de
      línea, un carácter que se ignora);
    - cada entrada de peligro del nombre de la lista queda anulada por un nombre que nunca se bloquea con más
      etiquetas que él, y ninguna otra entrada bloquea el nombre largo;
    - si justo antes hay un salto de línea o algo que se ignora y, antes de eso, un carácter de un nombre que no
      es un punto, el nombre largo con ese carácter delante también cumple lo anterior: quien quita el salto lee
      ese otro nombre.

    Con `phish.test` en la lista y `good.phish.test` entre los que nunca se bloquean, `good.phish.test`,
    `www.good.phish.test`, `ana@good.phish.test` y `Hola:⏎good.phish.test` pasan. No pasan
    `x-good.phish.test`, `good.phish.test-x`, `_good.phish.test`, `good。phish.test`, `Hola⏎good.phish.test`,
    `mail.phish.test`, ni un texto con `phish.test` a la vista en cualquier otro sitio.
  - Hace como mucho 100 000 preguntas por comprobación, entre todos los textos y lo que un QR oculta (un nombre
    que no es ASCII cuenta por 8), lee como mucho 64 descodificaciones de cada texto y mira el plazo. Pasado
    cualquiera de los tres, el informe lleva `unparsable` o `time_limit` y no es completo.
  - **Coste conocido**, solo con un nombre de la lista y nunca `danger`: no son completos un subdominio de una
    entrada exacta, un nombre que acaba en ella tras un guion (`mi-phish.test`), un correo que la lleva antes de
    la `@` y un enlace que la lleva en su ruta.
  - **En la ruta, la consulta o el fragmento de una dirección.** Tras un esquema o `www.`
    (`https://tienda.test/phish.test`) el nombre no tiene tarjeta: el enlace sale con su propio nivel (`nomatch`,
    si no tiene señales) y el informe lleva `unparsable` y no es completo; con su propio `://` dentro
    (`https://tienda.test/?u=https://phish.test`) sí tiene la suya, `danger`. Sin ellos (`tienda.test/phish.test`) el
    nombre es además otro dominio escrito en el texto, con su tarjeta `danger`. Solo si lleva algo pegado que hace
    otro nombre, o que no deja leerlo como un dominio (`tienda.test/mi-phish.test`, `tienda.test/phish.test_`,
    `tienda.test/phish.test@b`), no hay `danger`: las tarjetas que salen dicen `nomatch`, y el informe es
    `unchecked` con `unparsable`. La app no enseña ninguna de esas tarjetas como «Sin coincidencias».
  - **Límite conocido:** un nombre de una lista de peligro se puede escribir de formas que EgtKorin no reconoce. Un
    resultado sin coincidencias no quiere decir que sea de fiar.
- **Dos o más puntos finales** en el nombre de un enlace que acaba ahí (`https://banco.test..`): la tarjeta enseña
  el nombre sin ellos. Con algo detrás (`https://banco.test../x`) es `bad_host`.
- **Un enlace que no se lee** sale `unchecked`, con `link_too_long`, `unparsable` o `bad_host`, sin
  host, y `clean` `not_cleaned` (`not_applicable` en un dominio). Las listas de peligro se consultan aun
  así (con `link_too_long`, su host sale en otro elemento, solo si está en una) con las etiquetas válidas de su host, desde la derecha hasta la primera
  que no lo es; lo que queda delante cuenta como una sola etiqueta que nadie sabe leer: una entrada con
  subdominios la cubre y una exacta solo coincide con un host entero válido (por ejemplo, el de un enlace
  con un puerto imposible). Si coinciden, el elemento es `danger`, con su señal (`part`, la parte leída),
  **y conserva el problema**, sin host ni dominio registrable. Los demás elementos del mismo tramo del
  texto (`https://banco.test` en `https://banco.test@[::01.2.3.4]/x`) no salen si dicen `nomatch`: no se
  da una buena noticia de un trozo de algo sin comprobar. Con cualquier otro nivel sí salen.
  Pero lo que nadie puede leer en la ruta, la consulta o el fragmento de una dirección que sí se leyó no le quita
  su tarjeta: solo quita las de los trozos de su ruta.
- **Tamaño**: a lo sumo **256 KiB** (`MAX_REPORT_BYTES`) y **100 elementos**, que son los 20 del texto con cuatro
  direcciones dentro de cada uno: solo pasa de ahí un texto hecho para ello, con cientos de lecturas de sus
  nombres. Si no cabe, se quedan los `danger`, luego los `caution`, luego los `unchecked` y luego los demás, cada
  grupo desde el principio del texto; los que se quitan se suman a `more`, se añade `report_too_large` y
  `complete` es falso. El nivel es el de todos los elementos, también los quitados; solo `nomatch` o `empty`
  pasa a `unchecked`.
- **Texto del atacante** (arrastre 10): `text`, `part`, los valores de `fields`, `removed` y `url` son
  texto no fiable. El JSON lo escapa siempre y sigue siendo válido con cualquier entrada (comillas,
  barras, controles, `U+2028`, bidi). **La interfaz debe mostrarlo escapado y aislado en
  bidireccionalidad** (`\u2068…\u2069`, Tarea 22), nunca como marcado ni como enlace pulsable.
- **Invariante:** nada desconocido, antiguo, incompleto o no verificable sale `nomatch`: una lista
  ausente, un elemento sin comprobar o un informe cortado dejan `complete` falso y el nivel, como poco,
  `unchecked`.
- **`notes`** (Tarea FP-7): dicen lo que esa generación no mira por alcance, no un fallo. Las lleva todo
  informe del contexto, sea cual sea su nivel (también `danger`, `caution`, `empty`, el de un QR, el de un
  texto demasiado largo y el cortado por `report_too_large`); nunca cambian `level` ni `complete`. La app
  muestra bajo **todo** resultado con `no_list:malware` la línea `shield_detail_no_list` («Sin lista
  disponible: Webs de malware», Tarea 22) y trata una nota que no conoce como un informe dudoso.

#### Códigos del informe

Cada código que cruza JNI. La prueba Rust `codes_match_formats_md` exige que esta tabla tenga
exactamente los `code()` del motor, y la prueba Kotlin `every_engine_code_has_a_kotlin_mapping` (Tarea
20) que `CheckReportParser` los conozca todos.

| Campo | Código |
|---|---|
| `level` | `danger` |
| `level` | `caution` |
| `level` | `nomatch` |
| `level` | `unchecked` |
| `level` | `empty` |
| `severity` | `danger` |
| `severity` | `caution` |
| `signals[].code` | `list_phishing` |
| `signals[].code` | `list_malware` |
| `signals[].code` | `scheme_dangerous` |
| `signals[].code` | `scheme_unknown` |
| `signals[].code` | `http` |
| `signals[].code` | `ip_host` |
| `signals[].code` | `userinfo` |
| `signals[].code` | `port` |
| `signals[].code` | `punycode` |
| `signals[].code` | `mixed_script` |
| `signals[].code` | `confusable_brand` |
| `signals[].code` | `brand_in_domain` |
| `signals[].code` | `shortener` |
| `signals[].code` | `hosting` |
| `signals[].code` | `user_content_host` |
| `signals[].code` | `many_subdomains` |
| `signals[].code` | `long_host` |
| `signals[].code` | `qr_wifi_open` |
| `signals[].code` | `qr_wifi_weak` |
| `signals[].code` | `qr_premium_number` |
| `signals[].code` | `brand_named_elsewhere` |
| `signals[].code` | `brand_in_path` |
| `signals[].code` | `asks_action` |
| `issues[]` | `list_missing:phishing` |
| `issues[]` | `list_missing:malware` |
| `issues[]` | `list_missing:shorteners` |
| `issues[]` | `list_missing:hosting` |
| `issues[]` | `list_missing:psl` |
| `issues[]` | `list_missing:brands` |
| `issues[]` | `list_missing:params` |
| `issues[]` | `list_unreadable:phishing` |
| `issues[]` | `list_unreadable:malware` |
| `issues[]` | `list_unreadable:shorteners` |
| `issues[]` | `list_unreadable:hosting` |
| `issues[]` | `list_unreadable:psl` |
| `issues[]` | `list_unreadable:brands` |
| `issues[]` | `list_unreadable:params` |
| `issues[]` | `too_many_items` |
| `issues[]` | `link_too_long` |
| `issues[]` | `bad_host` |
| `issues[]` | `unparsable` |
| `issues[]` | `time_limit` |
| `issues[]` | `bare_domains_not_searched` |
| `issues[]` | `wifi_password_holds_address` |
| `issues[]` | `text_too_long` |
| `issues[]` | `report_too_large` |
| `qr.kind` | `url` |
| `qr.kind` | `wifi` |
| `qr.kind` | `contact` |
| `qr.kind` | `sms` |
| `qr.kind` | `tel` |
| `qr.kind` | `email` |
| `qr.kind` | `geo` |
| `qr.kind` | `payment` |
| `qr.kind` | `text` |
| `clean.status` | `cleaned` |
| `clean.status` | `unchanged` |
| `clean.status` | `not_cleaned` |
| `clean.status` | `not_applicable` |
| `source` | `link` |
| `source` | `domain` |
| `source` | `email` |
| `notes[]` | `no_list:malware` |

### Errores del comprobador

Con los códigos de § Errores (el tipo de error del 5b). Kotlin decide por el código, nunca por el texto.

| Código | Mensajes |
|---|---|
| `limit` | `configJson larger than 1 MiB`; `too many check contexts`; `check ids exhausted`; `invalid check config: allow has more than 10000 entries`; `invalid check config: never_block has more than 10000 entries`; `invalid check config: absent_by_manifest has more than 16 entries`; `text longer than 64 KiB` (más de 65 536 bytes UTF-8, o la medida previa); `QR content longer than 4 KiB` (más de 4 096); `budget out of range` (fuera de 1..=600 000) |
| `content` | `invalid check config: …` (el texto de serde, cortado a 200 caracteres: clave desconocida o que falta, tipo equivocado, JSON inválido); `invalid check config: list path must be absolute`; `invalid check config: list path too long`; `invalid check config: never_block entry is not a normalised name`; `text is not valid UTF-16`; `QR content is not valid UTF-16` |
| `argument` | `null argument: configJson` / `text` / `payload`; `unknown check handle` (un número que nunca se dio) |
| `internal` | `internal error (panic in native code)`, `JNI error: …` |

En la configuración del comprobador una ruta mala es `content` (es parte del JSON), a diferencia de
`list path must be absolute` del filtro DNS, que es `argument`. **CORE-P09:** desde esta tarea, también
en el filtro DNS (`nativeFilterStart`, `nativeFilterUpdate`) más de 10 000 entradas de `allow` es
`invalid filter config: allow has more than 10000 entries` con código **`limit`**, no `content`.

## Manifiesto firmado

`manifest.json` describe las listas publicadas; `manifest.sig` son los 64 bytes crudos de una firma
Ed25519 sobre el prefijo de contexto `EgtKorin manifest v1\0` (los 20 bytes ASCII
`EgtKorin manifest v1` seguidos de un byte `0x00`, 21 bytes en total) concatenado con **los bytes
exactos** del JSON. El prefijo separa dominios: una firma de la misma clave sobre cualquier otro
artefacto nunca es una firma de manifiesto válida. El cliente verifica la firma antes de analizar
el JSON.

```json
{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[
  {"id":"ads","kind":"ads","file":"ads.kfl","sha256":"<64 hex minúsculas>","size":1234,
   "sources":[{"name":"…","url":"https://…","license":"…"}]}]}
```

- Campos desconocidos: error (salvo dentro de una lista de tipo desconocido, abajo). El manifiesto, cada lista y cada fuente son objetos JSON (un array
  con los valores de los campos es un error) y `kind` es una cadena (`{"ads":null}` es un error).
  `format` = 1. `generated_at` exactamente `YYYY-MM-DDTHH:MM:SSZ` (UTC);
  el cliente rechaza un manifiesto que no sea más reciente que el instalado (anti-rollback).
- `kind`: `ads`, `trackers`, `phishing`, `malware` (ficheros KFL2), `hashes` y `stalkerware` (KHS1), y los tres tipos
  de «Precaución» del comprobador (Plan 5c, Tarea 11): `shorteners` y `hosting` (KFL2) y `psl` (KPS1).
  Los de «Precaución» no bloquean nada: nunca pasan por la lista de nunca bloquear ni entran en la
  configuración del filtro DNS.
- **Tipo desconocido: contrato de compatibilidad de la V1**. Una lista cuyo `kind` es
  una cadena que esta versión no conoce no invalida ni la firma ni el manifiesto: se **ignora entera**.
  Puede ser cualquier objeto JSON con cualquier campo; no se le exige nada salvo `kind`; no se lee,
  no se descarga ni se muestra, y **no** cuenta en la unicidad de `id` y `file` de las listas
  conocidas. Solo se cuenta en `ignored` (`Manifest::ignored`, `"ignored"` de `nativeVerifyManifest`),
  que es un recuento y nada más: la app no la instala y nunca cuenta como lista instalada; una lista
  ignorada nunca puede dar un resultado positivo (invariante 1). **No cambia:** JSON estricto en todo el
  documento, también dentro de la lista ignorada (claves repetidas, números fuera de rango, BOM…); las
  listas de tipo conocido, estrictas (los campos de arriba y ninguno más); los campos de primer nivel,
  estrictos (un campo nuevo ahí podría cambiar lo que significan las listas conocidas); `kind` ausente
  o que no es una cadena, error. Así un canal posterior puede añadir un tipo, con campos nuevos, sin
  que las apps de la V1 dejen de actualizar las listas que conocen. `korin manifest check` rechaza
  `ignored > 0`: quien publica conoce cada tipo que firma, y una errata en un `kind` se detecta antes
  de firmar, nunca llega a un móvil como una lista que falta en silencio.
- `id` no vacío y único; `file` único, 1–128 caracteres de `[A-Za-z0-9._-]`, sin `.` inicial (sin
  rutas); `sha256` y `size` del fichero, que el cliente comprueba al descargarlo.
- `withheld` (opcional; Plan 5c, Tarea FP-3, enmienda 66): lista de los `kind` que el canal **retuvo** en esta
  publicación (`kind_withheld` de `korin lists build`, abajo). Es un fallo de esta publicación, nunca «esta
  generación no trae ese tipo»: el móvil conserva su lista anterior de ese tipo. Solo se escribe si no está
  vacía. Un `kind` repetido, o a la vez en `lists` y en `withheld`, invalida el manifiesto (`korin manifest
  check` lo rechaza antes de firmar); un `kind` desconocido en `withheld` se ignora (no cuenta en `ignored`).
  Todo lector del manifiesto la acepta (`korin`, `fetch_snapshot.py`, `publish_lists.py`,
  `check_notice_covers.py` y la app: `nativeVerifyManifest` la devuelve y `SignedManifest.kt` la lee, Tarea
  FP-7). **En la app** (Tarea FP-7): un tipo retenido es un fallo, nunca alcance (el escudo queda parcial y la
  tarjeta nunca dice «Activo»; el comprobador lo cuenta como `list_missing:<tipo>`), y si la generación activa
  tenía una lista de ese tipo, la nueva generación **conserva esa copia** y el filtro DNS y el comprobador la
  siguen usando: «a device that already has one may keep using the copy it downloaded for up to 7 days after
  that copy's date» (T-WITHHELD-1; los 7 días son `ListsAge.STALE_AFTER_SECONDS`, y una prueba los ata). La
  copia va aparte de las listas de la generación (`ActiveLists.kept`, nunca `files`): los módulos de apps y de
  archivos no la leen, y para ellos un `hashes` retenido falta, como antes de FP-7. Junto a la copia se
  guardan el manifiesto y la firma que la nombraron (`kept-<tipo>.manifest.json` y `kept-<tipo>.manifest.sig`
  en el directorio de la generación). En cada traspaso, en la reconstrucción del puntero y tras un cambio de
  claves se vuelven a comprobar con las claves actuales: la firma de ese manifiesto, su entrada del tipo con
  el nombre de la copia, y el tamaño y el SHA-256 firmados de la copia; en el traspaso, además, el motor la
  vuelve a cargar. Si algo no verifica, la copia se descarta (fallo cerrado: el tipo sigue siendo un fallo).
  Si una de esas comprobaciones no puede terminar ahora (almacenamiento, no un veredicto), el resultado es el
  mismo o ninguno: el traspaso y el cambio de claves no cambian nada y se reintentan (sigue la copia
  verificada en su traspaso), y la reconstrucción del puntero y la confianza del reinicio de la VPN la dejan
  fuera. La copia solo se usa mientras la fecha (`generated_at`) de **su** manifiesto
  conservado está al día según el umbral de listas antiguas de la app (`ListsAge.STALE_AFTER_SECONDS`, 7
  días); pasado el umbral, sin fecha legible o con una fecha posterior al reloj, ni el filtro ni el
  comprobador la cargan (el filtro la quita en cuanto pasa el umbral) y el tipo sigue en falta. Un
  «Peligro» o un aviso de bloqueo que sale de la copia nombra las fuentes y la fecha de ese manifiesto
  conservado, nunca las de la generación activa; sin fecha conocida no se escribe la línea. Si el
  comprobador usó la copia, la línea del tipo en «Qué no se ha podido comprobar» es `check_issue_list_kept`
  (comprobado con la copia anterior, que puede no estar al día), no `check_issue_list_missing`; el código
  sigue siendo `list_missing:<tipo>`, así que nunca sale «Sin coincidencias» (`CheckOutcome.kept`).
  Sin copia utilizable, o si el motor no pudo leerla (`list_unreadable:<tipo>`),
  sigue `check_issue_list_missing`. `publish_lists.py` borra de la release viva los ficheros de un tipo
  retenido y su copia de fuentes (§ Publicación, paso 5): la copia conservada solo
  existe en el móvil.
- `incomplete` (opcional): lista de los `kind` que se **publican** en esta generación sin una fuente que aportaba una
  parte importante de su lista, o que no se sabe cuánto aportaba («Lista incompleta», abajo): `"incomplete":
  ["hashes"]`. No dice qué fuente ni por qué. La app da ese tipo por parcial. Solo se escribe si no está vacía, así
  que un manifiesto sin ella no cambia. Un `kind` repetido (`duplicate incomplete kind`) o que no está en `lists`
  (`an incomplete kind that is not listed`, y por tanto tampoco uno de `withheld`) invalida el manifiesto; un valor que
  no es una lista de cadenas, también. El lector no exige ningún orden y acepta cualquier `kind` conocido; uno
  desconocido se descarta y los demás valen (se cuenta aparte, `Manifest::incomplete_ignored`, no en `ignored`).
  `korin manifest check` rechaza uno desconocido antes de firmar. Es un campo de primer nivel: una versión de la app
  que no lo conozca rechaza el manifiesto entero, así que el lector tiene que estar en la primera. Lo leen también
  `publish_lists.py` (una línea por tipo en las notas de la release: «published incomplete», sin cantidad ni motivo,
  antes de «Not included in this publication:», y al final la frase fija de las retenciones), `fetch_snapshot.py` (lo acepta y avisa: la app compilada con esa copia la da
  por parcial hasta su primera actualización) y `fp_triage.py` (con una lista de nombres incompleta no responde que un
  nombre no figura).
- `carried` (opcional): los tipos de `lists` cuya lista no se generó en esta publicación, sino que se vuelve a
  publicar tal como salió en una anterior, cada uno con la fecha de aquella:
  `"carried":[{"kind":"ads","generated_at":"2026-12-07T06:00:00Z"}]`. `generated_at` es el del **primer** manifiesto
  que llevó esa lista, en la misma forma que el de arriba: si se conserva dos días seguidos, la fecha no cambia. La
  edad de esa lista es la de esa fecha, nunca la del manifiesto. Reglas: cada tipo una vez (`duplicate carried kind`) y
  también en `lists` (`a carried kind that is not listed`, y por tanto nunca uno de `withheld`; sí puede estar en
  `incomplete`); fecha válida (`carried generated_at must be YYYY-MM-DDTHH:MM:SSZ`), anterior a la del manifiesto
  (`a carried kind not older than the manifest`) y como mucho 7 días (604 800 s) más antigua (`a carried kind over 7
  days old`). Si una no se cumple, el manifiesto entero no vale. Un elemento es un objeto con un `kind` de tipo cadena;
  el de un tipo conocido lleva esos dos campos y ninguno más, y el de uno desconocido se descarta entero y se cuenta
  aparte (`Manifest::carried_ignored`); `korin manifest check` lo rechaza antes de firmar. Solo se escribe si no está
  vacío: un manifiesto sin él dice lo mismo que hasta ahora, que todas sus listas son de su fecha. Como `incomplete`,
  es un campo de primer nivel y el lector tiene que estar en la primera versión. `korin lists build` no lo escribe: lo
  haría `scripts/carry_lists.py`, que lo tiene **apagado** («Una lista que se conserva»). `publish_lists.py` rechaza un
  manifiesto que lo lleve sin que su lista, su fecha y sus 7 días salgan del manifiesto anterior verificado.

### Claves

- `korin keygen --public <pub> --secret <key>` crea ambos ficheros (sin sobrescribir; el secreto con
  permisos `0600`) y los vuelca a disco (`fsync` de ambos ficheros y, en Unix, de su directorio) antes de terminar con
  éxito.
- En Unix, `korin manifest sign` rechaza un fichero secreto accesible por el grupo o por otros
  (`modo & 0o077 != 0`) con un mensaje que indica el modo y pide `chmod 600`.
- Fichero secreto: **solo la semilla** Ed25519 de 32 bytes, exactamente 64 caracteres hexadecimales y
  opcionalmente un salto de línea final. La clave pública se deriva siempre de la semilla.
- Fichero público: 64 caracteres hexadecimales (32 bytes) y salto de línea.
- `korin manifest sign --secret <key> --out manifest.sig manifest.json` valida el JSON, firma (firma
  con ruido, verificada antes de escribirla) y escribe la firma de forma atómica.
- `korin manifest verify --public <pub> --sig manifest.sig manifest.json` imprime `OK lists=<n>`.
- `korin manifest check <manifest.json> --max-future-hours <n>` es la validación previa a la firma
  (job `sign` de `lists.yml`, y también el ensayo con clave desechable). Sale con 0 e imprime
  `OK lists=<n> generated_at=<t>` si el JSON (como mucho 1 MiB) es un manifiesto válido (campos
  conocidos, `format` 1, `kind` publicado: nunca `exclude`), tiene al menos una lista, cada lista
  tiene `id` = `kind` y `file` = `<kind>-<16 primeros hex de su sha256>.kfl` (`.khs` para
  `hashes`), y `generated_at` no pasa de la hora actual más `n` horas. Si no, o ante un error de
  uso o de lectura, sale con 2 y no se firma nada. Un nombre desconocido en `incomplete` o en `carried` tampoco se firma.

## sources.json

Configuración de las fuentes de listas que descarga `korin lists build`. Solo pueden figurar fuentes
aprobadas en `docs/legal/fuentes-de-datos.md`. Las listas propias (`data/lists/*.txt`) **no** se
declaran aquí: `korin lists build` las añade siempre a su `kind` con `name: "EgtKorin"`,
`license: "Apache-2.0"` y `url` al fichero en el repositorio. `data/never-block.txt` (un dominio por
línea, `#` comentarios) se aplica después de todas las fuentes.

```json
{"version":1,"sources":[
  {"id":"cert-polska","kind":"phishing","format":"domains",
   "url":"https://hole.cert.pl/domains/v2/domains.txt",
   "attribution_url":"https://cert.pl/en/warning-list/","archive":null,"auth":null,
   "max_bytes":16777216,"name":"CERT Polska Warning List (NASK-PIB)",
   "license":"LicenseRef-CERT-Polska-Warning-List",
   "legal":"docs/legal/fuentes-de-datos.md#cert-polska",
   "confidence":"confirmed","copies":[],
   "c02b_basis":{"via":"channel","date":"2026-12-20","ref":"FP-0",
                 "definition_sha256":"<64 hex>","measured":"fp0-medicion.md §2–§4 (totales)"}}]}
```

Campos desconocidos o ausentes: error. Todos son obligatorios salvo `members`, que es opcional y solo
válido con `archive: "zip"`, `exclude`, opcional, y `column`, obligatorio con `format: "hashes-csv"` y
prohibido con cualquier otro, y `pair_columns` y `reviewed_names`, obligatorios con `kind: "stalkerware"` y prohibidos con cualquier otro.
`max_skipped_ratio`, `min_entries` y `attribution_url` son opcionales.
`confidence`, `copies` y `c02b_basis` son obligatorios en una fuente de `phishing` o `malware` y prohibidos en
cualquier otra (Plan 5c, Tarea FP-2); `max_entry_age_days` hoy es siempre un error. `growth_alarm`, `fp_alarm` y
`exclude_apps` son opcionales (Tarea FP-3). `korin lists build` y `scripts/fetch_sources.py` (`validate_source`,
`validate_alarms`) los comprueban igual (ficheros compartidos de `fixtures/json/sources/`).

| Campo       | Valores                                                                                  |
|-------------|------------------------------------------------------------------------------------------|
| `version`   | entero 1                                                                                 |
| `id`        | `[a-z0-9-]{1,32}`, único                                                                 |
| `kind`      | `ads`, `trackers`, `phishing`, `malware`, `hashes` (con `format` `hashes`, `hashes-csv` o `hashes-text`, y solo con ellos), `stalkerware` (con `format` `hashes-csv`, `column`, `pair_columns`, `exclude_apps` y `reviewed_names`, todos obligatorios; tipo aparte: «Un tipo aparte»), `shorteners`, `hosting`, `psl` (con `format` `psl`, y solo con él; una sola fuente `psl` por fichero), `popularity` (con `format` `crux-csv`, y solo con él; una sola por fichero: la lista de popularidad de la regla 5, Plan 5c, Tarea FP-2, paso 6; `korin lists build` nunca la lee como fuente, nunca la compila ni la publica, no figura en el manifiesto y no da línea `source`: su fichero le llega solo por `--popularity`; un `--hold` sobre ella hace fallar la compilación con 2, `popularity_unusable held`, sin nombrar la fuente ni el motivo), o `exclude`: fuente que se descarga solo para restarla de otra (ver `exclude`); nunca se publica, no genera lista ni figura en el manifiesto. Necesita el formato `hosts`, `domains` o `adblock` y que alguna fuente la nombre en `exclude` |
| `format`    | `hosts`, `domains`, `adblock`, `echap-websites`, `suricata-et` (los cinco, de dominios; los dos últimos, «Reglas de las listas de origen»), `hashes`, `hashes-csv` (una columna de un CSV con cabecera, ver `column` y KHS1, «Entrada por columna»), `hashes-text` («Reglas de las listas de origen»), `psl` (el texto de `public_suffix_list.dat`, que se convierte a KPS1: KPS1, «Conversión desde `public_suffix_list.dat`»), `crux-csv` (solo con `kind` `popularity`: la lista CrUX; ver «Popularidad» en el control de falsos positivos). Cualquier otro (también `json-array`) es error 1, y `scripts/fetch_sources.py` no lo descarga |
| `column`    | solo con `format: "hashes-csv"`, y obligatorio con él: nombre exacto de la columna de SHA-256 en la cabecera del CSV; cadena no vacía de 64 bytes como mucho, sin caracteres de control. **No** pasa al manifiesto |
| `url`       | `https://` (en minúsculas) + host no vacío, sin `usuario@`, sin espacios ni caracteres de control. Una fuente de `kind` `psl` solo puede tener `https://publicsuffix.org/list/public_suffix_list.dat` (`scripts/fetch_sources.py` y `korin lists build` rechazan cualquier otra). Una de `kind` `popularity` nombra una carpeta de GitHub, `https://raw.githubusercontent.com/<dueño>/<repo>/<rama>/<carpeta>/` (acaba en `/`; `scripts/fetch_sources.py` rechaza otra forma): la descarga lista la carpeta con la API de contenidos de GitHub (el *token* de la ejecución solo va ahí), toma el `AAAAMM.csv.gz` más reciente (el mes sale del nombre, nunca de la fecha de descarga), lo descarga y lo descomprime (`max_bytes` para los dos) y lo escribe como `<id>-<AAAAMM>.csv` en la carpeta de descargas; con `--popularity-env <fichero>` añade ahí `POPULARITY=<ruta>` y `POPULARITY_MONTH=<AAAA-MM>` (los flujos pasan `$GITHUB_ENV`). Un listado sin ningún `AAAAMM.csv.gz`, un `.gz` roto o mayor que `max_bytes` hacen fallar la descarga entera (salida 1) |
| `attribution_url` | opcional: la página que `NOTICE` cita para la fuente, con la misma forma que `url`. **Obligatorio** si el host de `url` no es `github.com` ni `raw.githubusercontent.com` (lo comprueba `scripts/test_data_files.py`): `scripts/check_notice_covers.py` deriva el repositorio solo de una URL de GitHub y, si la fuente tiene `attribution_url`, busca esa en `NOTICE` y no la derivada. `korin lists build` solo comprueba su forma. **No** pasa al manifiesto |
| `archive`   | `null` (fichero sin comprimir) o `"zip"`                                                 |
| `members`   | opcional, solo con `archive: "zip"`: patrón *glob* no vacío donde `*` atraviesa `/` (semántica `fnmatch`, p. ej. `*/samples.sha256`). Se extraen los miembros del zip que casan, se ordenan por nombre y se unen con un salto de línea entre ellos |
| `exclude`   | opcional: lista no vacía de `id` distintos de otras fuentes del fichero en `hosts`, `domains` o `adblock` (no la propia, ni una de `echap-websites` o `suricata-et`, que no se restan, ni una de `hashes`, `hashes-csv`, `hashes-text` o `psl`). La fuente que la lleva puede ser de cualquier formato de dominios. Los dominios de esas fuentes se **restan de esta** antes de unirla a su `kind` (las demás fuentes del mismo `kind` no se tocan). No vale en fuentes de `hashes` (ningún formato) ni `exclude` |
| `auth`      | solo `null`: ninguna fuente puede requerir clave (abuse.ch queda fuera, no hay ruta de autenticación) |
| `max_bytes` | entero positivo: tope de la descarga **y** del texto ya descomprimido (miembros del zip unidos); el descargador aplica ambos y `korin lists build` rechaza un fichero descargado mayor |
| `max_skipped_ratio` | opcional: número de 0 a 0,95 (nunca 1) que sustituye a `--max-skipped-ratio` para esta fuente. Por encima de 0,5 exige `min_entries`; sin él `korin lists build` rechaza el fichero (1) y `scripts/test_data_files.py` también. Para fuentes que mezclan formatos por diseño, no para tapar un cambio de formato |
| `min_entries` | opcional: entero positivo; suelo de entradas válidas de esta fuente. Por debajo la compilación falla con 2 nombrando la fuente |
| `name`      | nombre mostrado en el manifiesto, tal como lo fija el dictamen legal                     |
| `license`   | identificador SPDX (o `LicenseRef-...`)                                                  |
| `legal`     | `docs/legal/fuentes-de-datos.md#<ancla>`; la ancla debe existir como encabezado          |
| `pair_columns` | solo con `kind: "stalkerware"`, y obligatorio con él: objeto con exactamente `package` y `certificate`, las columnas del nombre del paquete y del SHA-1 del certificado (KHS1, «Lista `stalkerware`»). Cada una válida como `column`; las cuatro columnas de la fuente (con `column` y la de `exclude_apps`) son distintas. **No** pasa al manifiesto |
| `reviewed_names` | solo con `kind: "stalkerware"`, y obligatorio con él: los nombres de app que pueden entrar (KHS1, «Lista `stalkerware`»), cada uno como el SHA-256 de su texto exacto, 64 cifras hexadecimales en minúsculas; al menos uno, ordenados y sin repetir. Uno que esté también en `names_also` es error 1. **No** pasa al manifiesto |
| `confidence` | solo en `phishing` y `malware`, y obligatorio en ellos: `"confirmed"` (un CERT o un grupo que verifica cada entrada: sus entradas entran solas) o `"community"` (sus entradas necesitan una segunda fuente independiente: regla 6 del control de falsos positivos). `"heuristic"` nunca entra en una lista DNS: es error 1 |
| `copies`    | solo en `phishing` y `malware`, y obligatorio en ellos: lista (puede ser vacía) de `id` distintos de **otras** fuentes del fichero que esta copia o que la copian. A efectos de corroboración la relación es simétrica: si A nombra a B, ni A corrobora a B ni B a A. Un `id` que no existe es error 1 |
| `c02b_basis` | solo en `phishing` y `malware`, y obligatorio en ellos: la base C0.2.b de la fuente, un objeto con exactamente `via` (`"source-filter"` o `"channel"`; `"one-by-one"` es error 1: enmienda 70, no hay conjunto revisado en la V1), `date` (`AAAA-MM-DD`), `ref` (la ficha o el dictamen), `definition_sha256` (64 hex en minúsculas) y `measured` (el informe de la medición). `definition_sha256` es el SHA-256 de la **definición** de la fuente: su entrada sin `c02b_basis`, en JSON canónico (claves ordenadas, sin espacios, UTF-8; `fetch_sources.definition_sha256`). Si la definición cambia (`url`, `format`, `kind`…) sin una medición nueva, `scripts/test_data_files.py` falla (`danger_source_changed_without_new_measurement`); `korin lists build` solo comprueba su forma |
| `growth_alarm` | opcional, solo en el grupo (c) (`ads`, `trackers`, `shorteners`), `hosting`, `stalkerware`, `phishing` y `malware`: objeto con exactamente `group` (`[a-z0-9-]{1,32}`), `max_entries` (entero positivo) y `max_growth` (número mayor que 0 y como mucho 10). Las fuentes de un mismo `group` suman sus entradas válidas y comparten los dos límites (límites distintos en un grupo, o un grupo con fuentes de `stalkerware` y de otro tipo: error 1). Si la suma pasa de `max_entries`, o de `(1 + max_growth)` × la suma anterior (`--previous-counts`), todas las fuentes del grupo quedan retenidas (`growth`). `data/sources.json`: cada fuente del grupo (c) tiene la suya (`max_growth` 0,5; `max_entries` = 2 × sus entradas medidas el día del commit; las secciones de servidores de AdGuard comparten el grupo `adguard`; `adguard-cname-trackers`, otro repositorio, tiene el suyo) |
| `fp_alarm` | opcional, solo en `phishing` y `malware`: objeto con exactamente `max_removed_top10k` (entero ≥ 0) y `max_removed_share` (número de 0 a 1). Si el control de falsos positivos quita a la fuente más entradas cuya cadena está entre los 10 000 primeros nombres de popularidad que `max_removed_top10k`, o una proporción de sus entradas mayor que `max_removed_share`, la fuente queda retenida (`alarm`) |
| `exclude_apps` | solo con `format: "hashes-csv"`; opcional con `kind: "hashes"` y obligatorio con `"stalkerware"`: objeto con exactamente `column` (columna del nombre de la app, válida como `column` y distinta de ella), `names_from` (URL `https` del fichero de nombres), `names_also` (nombres más, cada uno como en `reviewed_names`; puede ser vacía), y `min_names` y `min_packages` (enteros positivos: los nombres y los paquetes distintos que hay que leer de `names_from` como mínimo, sin contar `names_also`; se ponen en **dos tercios, redondeados hacia abajo,** de los que tiene la última copia revisada, y se revisan con ella; en `hashes`, que no lee paquetes, `min_packages` no se usa). `fetch_sources.py` baja `names_from` y escribe `<downloads>/<id>.apps` (un nombre por línea, sacados con un lector de líneas fijo de `watchware.yaml`: el `name: X` de cada entrada y cada `- X` bajo su `names:`, con la sangría de la clave o más) y, si la fuente tiene `pair_columns`, `<downloads>/<id>.packages`, con los paquetes del mismo fichero (cada `- X` bajo su `packages:`). Lo que ese lector no conoce es un fichero ilegible, nunca una lista más corta: una lista entre corchetes, algo tras los dos puntos de `names:` o `packages:` (también un comentario), una de las dos sin ningún elemento, la clave en otro sitio, un valor vacío, partido en líneas, con escapes o que no sea un nombre o un paquete; y un segundo recuento, más simple, de claves y elementos tiene que dar lo mismo. La compilación quita toda fila cuya app esté en esos nombres (sin distinguir mayúsculas) o en `names_also` (el nombre exacto), y en `stalkerware` también toda fila de esos paquetes o del paquete de una fila quitada por su nombre. Fichero ausente, ilegible o con menos líneas distintas que su mínimo (`exclude_unreadable`): en `hashes`, error 2, salvo con `--hold <id>:exclude_unreadable`; en `stalkerware`, la fuente queda retenida |
| `max_entry_age_days` | solo con `format: "suricata-et"`, el único formato con fecha por entrada: entero de 1 a 546 (los 18 meses más cortos posibles), y la regla con `updated_at` de hace más días se filtra. Solo **acorta** la ventana fija de 18 meses de `suricata-et`, nunca la alarga. En otro formato, o fuera de ese rango, es error 1 (también para `scripts/fetch_sources.py`) |

`hashes` es un `kind` de fuente con `format: "hashes"` o `"hashes-csv"`; hoy hay dos fuentes,
`eset-malware-ioc` (zip del repositorio con `members: "*/samples.sha256"`; el prefijo del zip es
`malware-ioc-master/`, por eso el `*` debe atravesar `/`) y `talos-iocs` (zip del repositorio con
`members: "*.txt"`: todos los `.txt` de `IOCs-main/<año>/<mes>/`; mezclan hashes con IP, URL y
dominios, y con `format: "hashes"` solo se toman los SHA-256: el resto cuenta como `skipped`, por eso
fija `max_skipped_ratio: 0.9` con `min_entries: 4500`; el 2026-12-17 daba 9396 entradas y 15305 `skipped`, un 62 %). Los miembros se unen en orden de nombre
con un salto de línea entre ellos, de modo que el último hash de un fichero no se pegue al primero
del siguiente. Ninguna fuente de `data/sources.json` usa hoy `hashes-csv` ni el tipo `stalkerware`.

**`hashes-csv` y una columna renombrada.** Si la fuente renombra o quita la columna, `korin lists
build` falla con 2 (`source <id>: <mensaje> (column "<column>")`), como cualquier otra fuente rota: la
compilación programada de `lists.yml` sale en rojo y la lista publicada sigue siendo la anterior hasta
que se corrija `column`. En el tipo `stalkerware` la fuente queda retenida y las demás listas se publican.

**Fecha del origen y fuente parada** (Plan 5c, Tarea FP-2).
`scripts/fetch_sources.py --upstream-out <fichero> [--previous-counts <source-counts.json>]` escribe, para cada
fuente de `phishing` o `malware`, el día en que cambió su origen por última vez:
`{"version":1,"upstream_changed_at":{"<id>":"AAAA-MM-DD" | "no_date"},"url":{"<id>":"<url>"}}` (la `url` de cada
fuente fechada, para que `publish_lists.py` compruebe que cada fuente de peligro del manifiesto tiene fecha). La fecha sale de la API de *commits* de
GitHub o Codeberg para la ruta del fichero (`raw.githubusercontent.com`, `github.com/…/archive/refs/heads/…`,
`codeberg.org/…/raw/branch/…`; la clave de GitHub solo va a `api.github.com` y nunca se imprime) y, en otro host,
de la cabecera `Last-Modified`. Si la consulta falla, vale la fecha que anotó la publicación anterior
(`source-counts.json`); sin ella, la descarga sale con 1 y no se compila nada. Una fecha posterior a hoy más un
día (`FUTURE_MARGIN_DAYS`, por las zonas horarias) no se cree: cuenta como consulta fallida, y una fecha futura en
el `source-counts.json` anterior se descarta. Solo una fuente cuyo host no tiene
API y cuya respuesta no trae `Last-Modified` es `"no_date"`. Se **retiene** (`holds()`) una fuente sin cambios en
origen durante más de 180 días (`STALE_SOURCE_DAYS`) o fechada en el futuro (`stale`), y una `"no_date"` (`stale_unknown`). Con `--holds-out <fichero>`, como en `lists.yml`, las
retenciones se escriben ahí, una `<id>:<motivo>` por línea, la descarga sigue y la compilación las recibe con
`--hold`; sin esa opción, una fuente de peligro retenida hace salir la descarga con 1 (no se compila nada).
`lists.yml` copia el fichero a `<out>/upstream.json` y `scripts/publish_lists.py` lo publica como
`source-counts.json` (`{"version":1,"sources":{"<id>":{"upstream_changed_at":…}}}`), que la ejecución siguiente
descarga y pasa como `--previous-counts`.

**Una fuente que no se descarga** (no responde, o devuelve algo inválido) hace fallar `scripts/fetch_sources.py`: no
se deja ninguna descarga, la ejecución de `lists.yml` falla y ese día no se actualiza **ninguna** lista; los clientes
conservan las anteriores. Con `--holds-out`, en estos tres casos queda en cambio **retenida** (`unreachable`, de
permiso) y lo demás sigue:

- es de un tipo aparte (`KINDS_APART`; «Un tipo aparte»), esté o no en la publicación anterior;
- la publicación anterior la conocía y no la tenía: ya estaba fuera, y sigue fuera;
- la publicación anterior la tenía, pero ya tiene 3 días o más (`MAX_SILENT_DAYS`, desde su `generated_at`): las listas
  no se quedan congeladas por una sola dirección caída.

La publicación anterior son `--previous-manifest` (el manifiesto anterior, ya verificado) y `--previous-sources` (el
mismo fichero que recibe la compilación). Sin ellas no se retiene ninguna fuente de los demás tipos; tampoco una que no
conocen, que es un error del propio proyecto. La lista de sufijos públicos, la de popularidad y una fuente que otra
resta (`exclude`) nunca se retienen: un día sin red no publica nada. La fuente retenida vuelve sola el día que se
descarga, comparada con el recuento que conserva.

**Una lista que se conserva** (`scripts/carry_lists.py`; **apagado**: `WRITE_CARRIED = False`, hasta que esté publicada
la app que lee `carried`). Encendido, una fuente que no se descarga no frena a las demás ni un solo día: si estaba en la
publicación anterior, se retiene desde el primero y su tipo **entero** se vuelve a publicar tal como está, con la fecha
del manifiesto que lo estrenó en `carried`. Nunca se compila una descarga vieja como si fuera de hoy.

- Como mucho 7 días desde esa fecha. Después queda lo de arriba: la lista sin esa fuente, o ninguna.
- Solo si nada ha podido tener que salir de la lista desde entonces. Si no, el tipo va en `withheld`. Se retiene si ha
  cambiado cualquier fichero de `data/` (retiradas, no bloquear, excepciones, fuentes con su licencia, claves) o de las
  huellas de licencias: `build.out` lleva la línea `inputs sha256=<hex>` con el resumen de todos ellos; si otra fuente de
  la lista está retenida por otra cosa; si una lista de `phishing` o `malware` tiene un nombre de las referencias del
  día; y si el fichero, o la fuente adjunta de una lista copyleft, no está o no es el del manifiesto.
- Nunca se conservan `psl`, la popularidad ni lo que otra fuente resta (sin ellos no hay publicación), ni
  `stalkerware`, cuya lista de exclusión sale de su propia fuente.
- `build.out` lleva una línea `kept <tipo> generated_at=<fecha>` por cada una, y de sus fuentes, los recuentos del día en
  que se compiló. `publish_lists.py` exige que esas líneas y `carried` digan lo mismo, y que la fecha sea la que la lista
  tenía en el manifiesto anterior. Las notas dan el tipo y la fecha, sin motivo.
- `fp_triage.py` no responde por nombre mientras haya una lista de nombres conservada: sus respuestas dan una sola fecha.

**Dos ejecuciones al día** (04:41 y 16:41 UTC). La segunda no hace nada si lo publicado es de ese día (UTC), lleva una
firma válida y está entero: sin `carried`, `withheld` ni `incomplete`, sin fuentes retenidas, y con todo lo demás de esa
publicación (listas, fuentes adjuntas, `list-licences.json`, los recuentos de `source-counts.json`, `NOTICE.txt` y las
notas; `published_defects()`): una publicación cortada después del manifiesto deja lo de la anterior. Si la primera falló o le
faltó algo, la segunda compila y publica como cualquier otra.

## Compilación de listas

```
korin lists build --sources <sources.json> --downloads <dir> --own <data/lists> \
  [--own <shorteners|hosting>=<file>]... [--own-exact <shorteners|hosting>=<file>]... \
  [--caution-exclude <file>] \
  --never-block <file> --restricted <file> --false-positives <file> --exact-user-content <file> \
  --brands <marcas.json> --tenancy <file> --ads-trackers-exceptions <file> \
  (--popularity <file> --popularity-format crux-csv --popularity-top <n> --popularity-expected <n> \
   --popularity-month <YYYY-MM> --popularity-max-age-days <n> --popularity-canaries <file> \
   | --popularity-pending) \
  --out <dir> --generated-at <YYYY-MM-DDTHH:MM:SSZ> \
  [--previous <manifest.json> --previous-sources <build.out> [--previous-dir <dir>]] \
  [--min-ratio <0..1, por defecto 0.5>] [--hashes-allow <file>] \
  [--public-test-certificates <file>] \
  [--source-min-ratio <0..1, por defecto 0.5>] [--source-min-entries <n, por defecto 1>] \
  [--max-excluded-ratio <0..1, por defecto 0.2>] [--max-skipped-ratio <0..1, por defecto 0.5>] \
  [--hold <id>:<licence|gone|unverified|stale|stale_unknown|exclude_unreadable|unreachable>]... \
  [--fp-report <file fuera de --out>] [--previous-counts <source-counts.json>] \
  [--dump-entries <dir fuera de --out>]
```

- **Límites por fuente** (auditoría CI I1, I2, M7). Cualquiera que se rompa hace fallar la compilación
  con 2 y nombra la fuente: nunca se publica como actual una lista que ha perdido casi toda una fuente. Salvo la de una
  fuente que no estaba en la publicación anterior: esa sigue fuera y lo demás se publica («Retenciones y suelo por tipo»).
  - `--previous-sources`: el `build.out` de la compilación publicada: primera línea exacta
    `manifest-sha256 <hex>` (SHA-256 en minúsculas de los bytes del `manifest.json` que escribió; la
    pone `scripts/plan_publish.py stamp`) y después su salida estándar (sus líneas
    `source <id> entries=<n> skipped=<m>`, con ` filtered=<k>` al final en una fuente `adblock` o `suricata-et` o
    ` not_reviewed=<k>` en una de `stalkerware`, que se comprueban y no se usan, y sus líneas `held`, `held-baseline` y `whole`, que `plan_publish.py sources` le pasa
    también; las demás se ignoran; una línea de estas mal formada o repetida es error 1, y `plan_publish.py stamp` la
    rechaza antes de firmar, como un informe cortado, sin la línea `publishable` con la que acaba toda compilación). Cada fuente que estaba debe conservar al menos `--source-min-ratio` ×
    sus entradas válidas de entonces; una fuente nueva no se compara y una quitada de `sources.json`
    es un cambio revisado. Una fuente que aquella compilación **retuvo** (`held <id>`) se compara al volver, con la
    misma proporción, con el recuento de antes de la retención que lleva su línea `held-baseline`, nunca con uno leído
    mientras estaba retenida; sin esa línea es nueva. El recuento va con el `id`: no se cambia el `id` de una fuente mientras
    está retenida, o volvería como nueva. Si no llega, sigue retenida (`returned_short`, «Retenciones y
    suelo por tipo») en vez de hacer fallar la compilación. Todo sale de ese fichero, atado al manifiesto: que falte
    `source-counts.json`, o sea de otro día, no cambia nada de esto. **Obligatorio con `--previous`, y solo con él** (revisión del motor I4, N2;
    si falta uno de los dos, error 1): el flujo de publicación guarda el `build.out` de cada compilación
    publicada y lo pasa a la siguiente. Falla con 2 un fichero cuya primera línea no es
    `manifest-sha256 <hex>` o cuyo hash no es el de los bytes del fichero de `--previous` (un `build.out`
    antiguo o de otra compilación nunca sirve de referencia), uno sin ninguna línea `source` (vacío o truncado) y uno al que le falta la línea
    de una fuente que el manifiesto de `--previous` nombra (por su `url`; si varias fuentes comparten la
    `url`, cada una necesita su línea, salvo la que aquella compilación retuvo: revisión N6) y que `sources.json` aún tiene; uno ausente o ilegible, con 1. Así la comparación por fuente nunca queda apagada en
    silencio: con un recuento anterior se usa siempre la proporción, y `--source-min-entries` solo
    es el suelo de una fuente nueva o de la primera compilación.
  - `--source-min-entries`: mínimo de entradas válidas de cada fuente publicada.
  - `--max-excluded-ratio`: las exclusiones (`exclude`) quitan como mucho esa parte de las entradas de
    una fuente. Además, una fuente excluida que nombra un sufijo de una sola etiqueta (`||com^`, también
    con opciones como `||net^$important`) se rechaza: borraría un TLD entero.
  - `--max-skipped-ratio`: como mucho esa parte de las líneas de una fuente puede rechazarse
    (`skipped / (entradas válidas + skipped)`); más es un cambio de formato en origen. Una fuente puede fijar su propio
    `max_skipped_ratio` (con `min_entries`) en `sources.json`.

- **Entradas.** Cada fuente de `sources.json` se lee de `<downloads>/<id>`, un único fichero de texto
  ya descomprimido por el descargador (que une los miembros de un zip); un fichero mayor que su
  `max_bytes` es un error. Una fuente descargada que no aporta ninguna entrada válida (antes de
  never-block; p. ej. una página de error HTML servida con 200) hace fallar la compilación con 2: no
  se publica una lista que ha perdido una fuente en silencio. Las listas propias están exentas. Los bytes que no son UTF-8 se sustituyen y la línea afectada cuenta como
  `skipped`. Las listas propias son `<own>/<kind>.txt` en formato `domains` (solo para `ads` y
  `trackers`; un `<own>/phishing.txt` o `<own>/malware.txt` es error 1, porque las listas propias no pasan por el
  control de falsos positivos) y se añaden con `name: "EgtKorin"`, `license: "Apache-2.0"` y
  `url: https://github.com/Egt17baa/EgtKorin/blob/main/data/lists/<kind>.txt`.
- **Exclusión por fuente (`exclude`).** Cada fuente nombrada en algún `exclude` se lee de
  `<downloads>/<id>` y se analiza para restar: en formato `adblock` se ignoran las opciones `$…`
  (`||dominio^$doc` cuenta como `||dominio^`), porque restar nunca añade un bloqueo. Si no aporta
  ninguna entrada, la compilación falla con 2 (la resta no se salta en silencio). De la fuente que
  la excluye se quita toda entrada cuyo nombre figure en una fuente excluida o sea subdominio de
  una regla de sufijo (`||dominio^`) de ella; la resta va **antes** de unirla a su `kind` y antes
  de never-block, así que otra fuente del mismo `kind` que liste el dominio por sí misma lo
  conserva. Las fuentes `kind: "exclude"` no generan lista ni aparecen en `sources` del
  manifiesto. Hoy ninguna fuente de `data/sources.json` usa `exclude`: la que lo usaba salió de la V1 con la
  tarea FP-R del Plan 5c (`docs/legal/fuentes-de-datos.md#norwegianlist`).
- **Tipos de Precaución** (Plan 5c, Tarea 11: `shorteners`, `hosting`, `psl`). No bloquean nada:
  **no** pasan por never-block (`removed_never_block` es siempre 0) y nunca entran en la configuración
  del filtro.
  - `psl`: una sola fuente, `format: "psl"`; el texto se convierte a KPS1 con `kps1_from_psl_dat` (KPS1,
    «Conversión desde `public_suffix_list.dat`»). Una línea mala hace fallar la compilación con 2
    (`source <id>: not a usable public_suffix_list.dat: …`): la lista nunca se publica a medias.
    `entries` y las entradas de la fuente son las reglas; `skipped` es 0.
  - Listas propias: `--own <kind>=<fichero>` (cada línea, una entrada de **sufijo**) y
    `--own-exact <kind>=<fichero>` (cada línea, una entrada **exacta**; la sección de sitios
    exactos de contenido de usuario de `hosting`, `data/alojamientos-exactos.txt`), con `kind`
    `shorteners` o `hosting`, una vez por tipo cada opción (otra forma es error 1; un valor sin
    `<kind>=` sigue siendo el directorio de las listas propias de los tipos que bloquean). Formato
    `domains`; cualquier línea inválida, un fichero ausente o un nombre a la vez en `--own` y en
    `--own-exact` del mismo tipo es error 1 (los datos propios nunca se leen a medias). Se añaden con
    `{"name":"EgtKorin (lista propia)","license":"Apache-2.0"}` y
    `url: https://github.com/Egt17baa/EgtKorin/blob/main/data/<nombre del fichero>`, primero la de
    `--own` y después la de `--own-exact`. **Tienen preferencia:** una entrada de una fuente con el mismo
    nombre que una propia se descarta (gana la propia, con su tipo de coincidencia).
  - `--caution-exclude <fichero>` (`data/no-precaucion.txt`): una línea `<tipo> <dominio>` (`tipo`
    `shorteners` o `hosting`), `#` comenta; cualquier otra línea es error 1. Quita de ese tipo la
    entrada de una **fuente** con ese nombre (exacta o de sufijo) y la cuenta en `removed_excluded`;
    **nunca** toca las listas propias (tampoco la sección de sitios exactos).
  - En `hosting`, toda entrada que no venga de `--own-exact` se guarda como **sufijo**, sea cual sea
    el formato de su fuente: las fuentes de alojamiento gratuito valen solo para subdominios
    (condición (b) de `shadowwhisperer-free`), y una entrada exacta de `hosting` significa un sitio
    exacto de contenido de usuario (`matches_exact_entry`, señal `user_content_host`).
- **Control de falsos positivos** (Plan 5c, Tarea FP-1). En toda lista de
  peligro la precisión va antes que la cobertura. Se aplica a las entradas de cada **fuente** de `phishing` y
  `malware` (tipos de peligro) y de `ads`, `trackers` y `shorteners` (grupo (c)), después de leerla (y de su
  `exclude`) y **antes** de unirla a su tipo; las listas propias (`<own>/<kind>.txt`, `--own`) son del proyecto y
  no pasan por él; `hashes`, `psl`, `hosting` y las fuentes `exclude` tampoco. Una entrada quitada **no da nada**:
  ni alarma ni «Precaución», y no pasa a otro tipo.
  - **Ficheros**, todos obligatorios (sin uno, error 1: ninguna compilación corre sin una de sus reglas) y
    leídos enteros (una línea inválida o un fichero ausente es error 1, nunca una regla apagada):
    `--restricted` (`data/sufijos-restringidos.txt`: una regla por línea, `tld:<etiqueta>` —la última etiqueta
    del dominio registrable— o `cc2:<etiqueta>` —su segunda etiqueta bajo cualquier TLD de dos letras—; al
    menos una), `--false-positives` (`data/falsos-positivos.txt`: las tres líneas de cabecera literales de la
    enmienda 73 y, por línea, `<nombre>\t<AAAA-MM-DD>\tretirada:<AAAA-MM-DD>-<n>\t<ids de las fuentes,
    separados por comas>`; el nombre se compara normalizado —mayúsculas, punto final, Unicode o `xn--`—; una
    línea que es un sufijo público, el apex de una plataforma (del conjunto `hosting` de la compilación o de
    `--tenancy`) o un nombre protegido (nunca bloquear u oficial de `marcas.json`), sin fecha, con otra referencia
    o sin el cuarto campo invalida el fichero (error 1); el cuarto campo no hace caducar la línea: solo dice qué
    fuentes son nuevas para los «Recuentos de la regla 7», abajo), `--exact-user-content` (`data/alojamientos-exactos.txt`, formato
    `domains`, al menos un *host*), `--brands` (`data/marcas.json`, leído con las reglas del comprobador; solo sus `domains`
    oficiales, **nunca** sus `homonyms`) y `--tenancy` (`data/plataformas-multiusuario.txt`, **solo de
    compilación, nunca un activo de la app**: `<apex>\t<URL https de la página propia de la plataforma>\t<AAAA-MM-DD>`,
    sin comodines; cada línea, el nombre más estrecho cuyos hijos son clientes distintos; al menos una línea).
    Un fichero sin ninguna línea de datos (vacío o solo con comentarios) es error 1, como el de never-block:
    apagaría su regla en silencio. `--ads-trackers-exceptions` (`data/excepciones-anuncios-rastreo.txt`,
    **solo de compilación**): un nombre exacto normalizado de dos etiquetas o más por línea y nada más (sin
    motivo), cada uno una vez; es el único que puede no tener líneas de datos (sin líneas no quita nada).
  - **PSL:** la de la fuente `psl` de la misma compilación. Sin una PSL legible y con alguna fuente de peligro o
    del grupo (c), o con un `--popularity` que comprobar, la compilación falla con 2 (`fp_psl_missing`); una
    compilación sin fuentes que controlar y con `--popularity-pending` no la necesita.
  - **Definiciones.** `R(E)`, el dominio registrable de la entrada `E`: el más largo entre el de la PSL
    (secciones ICANN y PRIVATE) y, para cada apex del conjunto `hosting` de la misma compilación (todas las
    entradas de las fuentes de `hosting` que `--caution-exclude` no quita, y las de `--own hosting=`) o de
    `--tenancy` que sea padre de `E`, su hijo en el camino de `E`. No tiene `R(E)` un sufijo público, un apex
    de esos conjuntos ni un nombre que no es de dominio (una dirección, una sola etiqueta). La «cadena» es `E`
    y sus padres hasta `R(E)`, nunca más arriba (así `evil.pages.dev` es su propia cadena con `pages.dev` en
    `hosting`, y `x.firebaseio.com` con `firebaseio.com` en `--tenancy`).
  - **Reglas de peligro**, en este orden; la entrada sale por la primera que la toca, que es la que se cuenta:
    (1) `E` es un sufijo público o el apex de una plataforma de `hosting` o de `--tenancy`, o una
    entrada de **sufijo** que es padre de uno o de un nombre de `--exact-user-content` (la exacta sobre
    ese padre se queda); (1b) `E` es una dirección IP literal (todas sus etiquetas numéricas, en decimal o `0x…`, o una IPv6); (2) `E` está en
    `--exact-user-content`; (3) un nombre de la cadena está en never-block o es un dominio oficial de
    `--brands` (los nombres protegidos cubren así sus subdominios hasta `R(E)`; los dominios
    oficiales protegen también en los tipos de peligro), o `E` es una entrada de sufijo padre de un nombre protegido; (4) `R(E)`
    está bajo un sufijo restringido (una regla `cc2:<etiqueta>` toca solo un `R(E)` con una etiqueta propia por
    encima de `<etiqueta>.<cc>`; si la PSL no lista `<etiqueta>.<cc>`, `R(E)` es ese mismo nombre, que es un
    dominio de alguien como cualquier otro, y la entrada se queda: `x.edu.zz` con una PSL sin `edu.zz`); (5) un
    nombre de la cadena es popular (abajo); (6) la fuente es `community` y ninguna otra fuente de peligro
    independiente y no retenida lista la entrada (abajo); (7) `E` es o está bajo un nombre de `--false-positives`, o `E` es una entrada de sufijo padre de uno
    (como la regla 3; en el `--fp-report`, regla 7 y, en `matched`, el nombre retirado que cubre).
    **Coste de esa quita:** mientras la línea siga en pie, el padre y todo lo que cuelga de él dejan de bloquearse.
    Es una pérdida de cobertura («Sin coincidencias» con su límite al lado), nunca una afirmación de que el sitio
    es seguro; ese padre está dentro del mismo dominio registrable que el nombre retirado (una línea sobre un
    sufijo público, una plataforma o un nombre protegido ya se rechaza, y una entrada sobre uno ya se quita). Solo
    las entradas de **sufijo** que cubren el nombre: una entrada exacta sobre el padre o sobre un hermano se queda.
    Levantar la línea, si la reclamación no tenía fundamento, lo decide el proyecto, nunca la compilación.
    **La pareja con `www.`** (KFL2, «Búsqueda»): como el motor bloquea un nombre y el mismo con `www.` como un único
    sitio, la entrada que ninguna regla quita sale también si la regla 1, 1b, 2, 3, 5 o 7 quitaría su pareja, mirada
    como entrada exacta. Se cuenta en esa regla y, en `matched`, va lo que tocó a la pareja. Así, la retirada de `N` o
    de `www.N` saca a los dos. Un sufijo de una regla comodín también cuenta: con `*.zona.test` en la PSL,
    `www.zona.test` es un sufijo público y la entrada exacta `zona.test` sale. La regla 6 mira solo la entrada, y el
    grupo (c) no tiene parejas. Lo mismo hacen never-block en la unión (solo en los tipos de peligro), el recuento de
    nombres vueltos a listar, la comprobación de las listas ya compiladas (la pareja de un sufijo público o de una
    plataforma como entrada ⇒ no se publica nada) y la puerta de salida (`cross_check_sources.py gate`).
  - **Popularidad (regla 5; Tarea FP-2).** Solo en los tipos de
    peligro, **nunca** en `ads`, `trackers` ni `shorteners` (les quitaría un 36 %). Entrada: o los siete
    `--popularity*` o `--popularity-pending`; ninguno, los dos o uno de los siete solo es error 1 (la regla 5 no
    se salta por omisión). `--popularity-format crux-csv`: la cabecera `origin,rank` y una fila
    `<origen>,<tramo>` por línea (el volcado mensual de CrUX); del origen se toma el *host* (sin esquema ni
    puerto, en minúsculas, en punycode, sin punto final); una fila sin esquema `http`/`https`, sin coma o con un
    tramo que no es un entero positivo invalida el fichero; un *host* que no es un dominio (una dirección) se
    salta y se cuenta. Son populares las filas con tramo `<= --popularity-top` (1 000 000): su *host* **y su
    `R(host)`** (PSL, `hosting` y `--tenancy`), con el mejor tramo de cada nombre. Así `https://www.ejemplo.org`
    protege `ejemplo.org` y `https://algo.pages.dev` protege solo `algo.pages.dev`, nunca `pages.dev` ni otro de
    sus inquilinos; una página bajo una plataforma es su propio `R(E)` y se queda por construcción. El tramo es
    el `rank` del informe de la Tarea FP-3. **Falla cerrada** con 2 (`popularity_unusable <motivo>`): fichero
    ausente (`missing`), `--popularity-month` ilegible (`month`), posterior al mes en curso de
    `--generated-at` (`future`: un fichero con nombre de futuro pasaría la frescura para siempre) o con más de
    `--popularity-max-age-days` (60) días desde el **último día del mes del dato** (`old`: 2026-11 vale el
    2027-01-29 y no el 2027-01-31), fichero que no es `crux-csv` (`format`), menos del 90 % de
    `--popularity-expected` filas populares (`short`) o menos del 90 % de los canarios entre los nombres
    populares (`canaries`). `--popularity-canaries`: un nombre por línea, `#` comenta (al menos uno; una línea
    que no es un dominio es error 1); el del repositorio es `scripts/testdata/popularidad-canarios.txt`, con su
    porqué. El mes sale del nombre del fichero descargado (`AAAAMM.csv.gz`), nunca de la fecha de descarga: el
    nombre del fichero que se pasa lleva **exactamente un** mes (un tramo de exactamente seis cifras, `202611.csv`
    da `2026-11`) y es el de `--popularity-month`; un nombre sin mes (`current.csv.gz`), con dos o con otro falla
    cerrada con `month` (revisión de FP-2, m-2 y r1-m1). Un
    `--popularity` dado se valida siempre, aunque la compilación no tenga ninguna lista que filtrar (y entonces
    necesita también la PSL; revisión de FP-2, m-4). El fichero de popularidad nunca está en el repositorio, en un artefacto ni en una publicación.
    `--popularity-pending` (decisión (a) de las notas del plan): la compilación corre sin la regla 5, lo dice y
    acaba `publishable false`; `publish_lists.py` nunca la publica. **Desde el paso 6 de la Tarea FP-2** los dos
    flujos (`lists.yml` y `lists-dry-run.yml`) ya no la usan: pasan el CrUX de la fuente `crux-top-1m` de
    `data/sources.json` (descargado por `fetch_sources.py`, que deja su ruta y su mes en `$GITHUB_ENV`) con
    `--popularity-top 1000000`, `--popularity-expected 1000000`, `--popularity-max-age-days 60` y los canarios del
    repositorio; la puerta de salida (`cross_check_sources.py gate`) y la comprobación de la release viva
    (`check_live_release.py check`) reciben el mismo fichero y el mismo corte (revisión de FP-4, I-3;
    `test_gate_and_korin_use_the_same_popularity`). El fichero queda en la carpeta temporal de descargas de la
    ejecución: ni caché de Actions, ni artefacto, ni release (`test_popularity_file_is_never_an_artifact_or_asset`).
    La licencia de CrUX la vigila la Tarea 18 como la de cualquier fuente (huella de la línea de licencia de la
    página de metodología de Google); su retención hace fallar la compilación (`popularity_unusable held`): la
    regla 5 nunca se desactiva (`fuentes-de-datos.md` §10.2, condición 7).
  - **Naturaleza de la fuente (regla 6; Tarea FP-2).** Una entrada de una fuente `confirmed` entra sola. Una de
    una fuente `community` entra solo si otra fuente de `phishing` o `malware`, que no está en su relación
    `copies` (en ningún sentido) y que no está retenida (las retenidas llegan con `--hold`; una
    fuente retenida no corrobora nada), lista el mismo nombre o una entrada de sufijo que lo
    cubre. Una entrada de sufijo (bloquea todos los subdominios) solo la respalda una entrada de sufijo de la otra
    fuente, del mismo nombre o de un padre; una entrada exacta respalda solo ese nombre (revisión de FP-2, m-5). Las entradas de la otra fuente cuentan tal como se leyeron (tras su `exclude`, antes de sus reglas).
    Sola, sale (no hay «solo Precaución» ni «bloqueo como hoy»: enmienda 70).
  - **Grupo (c):** sale la entrada que es un sufijo público o el apex de una plataforma de `hosting` (`c1`), y
    la que es un dominio oficial de `--brands` o una entrada de sufijo padre de uno (`c3`; la semántica de
    never-block: **sin** sus subdominios y sin copiarlos a `never-block.txt`; decisión (c) del plan, ampliada a
    `shorteners`). Solo en `ads` y `trackers`, sale además la entrada cuyo nombre es
    exactamente uno de `--ads-trackers-exceptions`, sea entrada de nombre o de sufijo (`c4`); una entrada más
    específica (un subdominio) de cualquier fuente se queda, y el fichero nunca toca los tipos de peligro ni los de
    precaución. Si en un tipo quita más del 0,5 % de las entradas de sus fuentes (antes de deduplicar), la
    compilación falla con 2 (`ads_trackers_exceptions`, solo totales) y no publica nada. Cuentan todas las fuentes
    del tipo: una retenida, con sus entradas de la publicación anterior (las de su
    `held-baseline`) o, si no las hay, con su `min_entries`. Sin ninguna de las dos cuenta cero, así que el tope
    es más estrecho, nunca más ancho. La puerta de salida
    (`cross_check_sources.py gate --ads-trackers-exceptions`) falla si un nombre del fichero es una entrada de
    `ads` o `trackers` publicados, o si una entrada de sufijo publicada en ellos está por encima de él (un padre suyo,
    que lo seguiría bloqueando), como con los nombres protegidos (`gate-hit <tipo> rule=exception sha256=<12 hex>`,
    del nombre de la entrada). Never-block sigue actuando después, en la unión, como antes.
  - **Salida:** tras las líneas `source`, una línea por fuente y regla que quitó algo,
    `fp <id> rule=<1|1b|2|3|4|5|6|7|c1|c3|c4> removed=<n>` (entradas de esa fuente antes de deduplicar), en el orden
    fijo de los tipos y de `sources.json`. La línea `source` de cada fuente sigue contando lo leído antes del
    control (la comparación por fuente de `--previous-sources` no cambia). Después, cómo corrió la regla 5:
    `popularity format=crux-csv month=<AAAA-MM> sha256=<hex del fichero> origins=<n> skipped=<m> top=<n>
    canaries=<presentes>/<total>` (el SHA-256 es el del CSV que leyó la regla 5, tras descomprimir el `.csv.gz`
    descargado: la descompresión es determinista, así que cualquiera lo comprueba desde el fichero de origen, y es
    el único hash que la CLI ve; revisión de FP-2, m-3) y `popularity-attribution <atribución literal de la §10.2 de
    fuentes-de-datos.md, condición 6>`, o `popularity pending: rule 5 did not run; this build is never
    published`. La última línea de toda compilación correcta es `publishable true` o `publishable false` (esta
    con `--popularity-pending`): `publish_lists.py` solo publica un `build.out` con la línea `publishable true` y
    ninguna otra línea `publishable` (en `--dry-run` lo dice y sigue). El informe completo, con nombres, es el de `--fp-report`, solo en local.
- **Listas emitidas.** Solo los `kind` con al menos una fuente o una lista propia, en el orden fijo
  `ads, trackers, phishing, malware, hashes, stalkerware, shorteners, hosting, psl`, con `id` = `kind`. Las fuentes
  de cada lista aparecen en el orden de `sources.json` y la propia al final. Nombre del fichero:
  `<kind>-<16 primeros hex del sha256 del fichero>.kfl` (KFL2), `.khs` (KHS1 para `hashes` y `stalkerware`) o `.kps`
  (KPS1 para `psl`).
- **Never-block.** Cada línea del fichero debe ser un dominio válido (una línea inválida es un error,
  para que una errata no anule una protección), y debe haber al menos uno: un fichero vacío o solo con
  comentarios es error 1 (apagaría toda protección, también la regla 3 del control de falsos positivos). Tras normalizar y deduplicar, se elimina toda entrada
  (exacta o sufijo) cuyo nombre esté protegido y toda entrada de **sufijo** que sea padre de un
  nombre protegido: la regla `||example.com^` desaparece entera si `www.example.com` está protegido,
  así que `other.example.com` solo queda bloqueado si alguna fuente lo lista por sí mismo. En `phishing`
  y `malware` se elimina además la entrada cuya pareja con `www.` esté protegida. No se aplica a
  `hashes`.
- **Hashes.** `parse_hash_lines` (KHS1, arriba); el SHA-256 del fichero vacío se descarta y cuenta
  en `skipped`, también en la línea de su fuente: nunca es una entrada válida, así que una fuente cuya
  única fila válida es ese hash no tiene entradas válidas y la compilación se niega (código 2, como
  cualquier fuente muerta; revisión de la Tarea 7c, m5).
- **Hashes permitidos (`--hashes-allow`).** Fichero opcional (`lists.yml` pasa
  `data/hashes-allow.txt`): un SHA-256 por línea en hexadecimal **minúsculo** (64 caracteres), `#`
  inicia un comentario (también al final de la línea), líneas vacías ignoradas. Cualquier otra línea
  es un error 1 (como never-block: una errata no puede dejar marcado como malware un binario
  legítimo). Tras unir todas las fuentes de `hashes` y deduplicar, se quita de la lista todo hash
  que figure en el fichero; es la exclusión manual de binarios legítimos que exige el dictamen de
  `talos-iocs` (condición (c)). Solo afecta a `hashes`. Un fichero vacío no cambia nada.
- **Nombres estables (`--previous-dir`).** Solo junto con `--previous` (si no, error 1).
  `<dir>` contiene ficheros de la publicación anterior (`lists.yml` descarga los que nombra el
  manifiesto anterior ya verificado con su firma). Para cada lista KFL2 de `--previous` se lee
  `<dir>/<file>` solo si `file` es exactamente `<kind>-<16 primeros hex de su sha256>.kfl`, su
  `size` no pasa de 64 MiB y el fichero tiene ese `size` y ese `sha256`. Se reconstruye la lista
  nueva (tras never-block) **con la clave del fichero anterior** y se conserva ese fichero (mismo
  nombre, mismos bytes, mismo `sha256`) solo si:
  1. el resultado es idéntico al fichero anterior (clave, `max_labels` y valores; se comparan
     además los bytes serializados);
  2. no hay dos entradas normalizadas distintas con el mismo valor bajo esa clave; y
  3. ningún nombre de never-block coincide con el conjunto.
  En cualquier otro caso (fichero ausente, con otro tamaño o hash, KFL2 inválido, nombre que no
  sigue el patrón, contenido cambiado) la lista se compila con una clave aleatoria nueva y se avisa
  por stderr (`warning: <id>: …`, o `<id>: changed: …`); la reutilización nunca hace fallar la
  compilación. Si se conserva, stderr dice `<id>: unchanged: keeping the previous file`. Los `.khs`
  y `.kps` no se leen: KHS1 y KPS1 son deterministas, así que una lista sin cambios ya da el mismo
  fichero. En `shorteners` y `hosting` la condición 3 no aplica (no pasan por never-block).
  El fichero conservado tiene el mismo nombre que el publicado, así que `publish_lists.py` no lo
  vuelve a subir y el móvil no lo vuelve a descargar.

  *Por qué no debilita la resistencia a HashDoS* (decisión del Doctor Rust, preferida frente a una
  clave derivada del contenido). La clave aleatoria existe para que nadie conozca la clave antes de
  que se fijen las listas de origen. Al reutilizar, los bytes publicados son **los mismos** que ya
  estaban publicados y aceptados por los móviles: el comportamiento del filtro no cambia en nada, y
  todo conjunto que cambie recibe una clave aleatoria nueva, desconocida hasta después de fijar sus
  entradas. La comparación es exacta sobre los valores bajo la clave antigua, que ya es pública. Las condiciones 2 y
  3 cierran los dos casos que importan. Lo que queda exige un cálculo fuera de alcance y solo mantendría un bloqueo
  que ya existía. Una clave derivada del contenido sería peor.
- **Retenciones y suelo por tipo** (Plan 5c, Tarea FP-3). Una fuente
  **retenida** no se lee ni se compila, no corrobora nada y no figura en el manifiesto. Motivos:
  - de **permiso** (`--hold`): `licence`, `gone`, `unverified`, `stale`, `stale_unknown` y `unreachable` (los tres
    últimos los da `fetch_sources.py`; `stale_unknown` es una fuente sin fecha posible, `"no_date"`, y `unreachable`,
    una que no se descarga: «Una fuente que no se descarga»);
  - de **sospecha** sobre los datos de hoy: `exclude_unreadable` (`--hold`) y los que pone la propia
    compilación: `alarm` (`fp_alarm`), `suffix_rules` (más de 3 entradas de sufijo de una fuente de peligro
    quitadas por la regla 1 o la 5) y `growth` (`growth_alarm`);
  - de una fuente **conocida** que no estaba en la publicación anterior y hoy no está para volver (los pone la compilación, y
    cuentan como de permiso): `returned_short` (trae menos de `--source-min-ratio` × su recuento de antes de la
    retención) y `returned_unfit` (no tiene ninguna entrada válida, no llega a su mínimo, o rompe otro de los «Límites
    por fuente»);
  - solo en un tipo aparte, también puestos por la compilación: `unusable` (sus datos no se pueden leer o usar) y
    `shrunk` (la fuente o su lista encoge demasiado).

  «No estaba en la publicación anterior» es: el `build.out` anterior la retuvo, o no la leyó, o el manifiesto de
  `--previous` no publica ninguna lista de su tipo. Se mira por su `id`: con otra `url` es la misma fuente, y estaba.
  «Conocida» es que el `build.out` anterior tiene una línea `source` o `held` suya. Esa fuente sigue fuera y nunca
  detiene las demás listas: la lista sale con las mismas fuentes que el día anterior y marcada si le falta algo, y la
  fuente vuelve sola el día que trae bastante, porque conserva su recuento. Una que no estaba también cuenta como de
  permiso si hoy cae en un motivo de sospecha. La que sí estaba y hoy encoge o no se puede usar sigue siendo error 2.
  La salida y la nota pública la dicen como a cualquier otra retenida, sin motivo; una persona lo ve, con lo que se leyó,
  en el `--fp-report` de una compilación local.

  **Una fuente nueva** (sin ninguna línea en el `build.out` anterior) que no se puede usar es un error del propio
  proyecto en `sources.json`: error 2, y no se publica nada hasta corregirlo. Si se puede leer pero cae en un motivo de
  sospecha, o llega ya con un `--hold`, se retiene. Mientras ninguna publicación la haya tenido no se la echa en falta: no
  suma en el suelo de su tipo, no marca ninguna lista, no corroboraba nada, y el tipo sin ella cuenta como entero. En un
  tipo que aún no tiene `whole` no se puede saber si es nueva, y se la trata como a las demás.

  **Salvo que falte alguna de las fuentes del último día entero de ese tipo** (ya no está en `sources.json`, o está con
  otro tipo u otro `id`), o que no se sepa cuáles eran: la nueva puede estar en su lugar. Mientras esté retenida, ese día
  no cuenta como entero: el tipo conserva su `whole` y se marca por lo que le falta («Lista incompleta», última condición).
  Vale también para la lista de otro tipo de peligro con una fuente `community` que la nueva podría corroborar. Quitar una
  fuente es un cambio del propio proyecto, así que el tamaño se sigue comparando (`--min-ratio`, error 2).

  **Una fuente que cambia de tipo** y ese día queda retenida no era de la lista de su tipo nuevo: no suma en su suelo, y
  cuenta como de permiso aunque el motivo sea de sospecha.

  `--hold` se repite; un `id` que no es de una fuente publicada, un motivo desconocido o un `id` dado dos
  veces es error 1. Suelo **propio** de un tipo: Σ, sobre **todas** sus fuentes de `sources.json` (retenidas
  incluidas, salvo las que ninguna publicación ha tenido, no eran de ese tipo en su último día entero o entraron después,
  ` joined=` en «Último día entero»), de max(`min_entries`, `--source-min-entries`). Lo que queda de un tipo con retenciones:

  | Retenciones del tipo | Entradas que quedan | Qué pasa |
  |---|---|---|
  | Todas de permiso | llegan al suelo propio, sean más o menos de la mitad de las que tenía | El tipo **se publica** sin esas fuentes |
  | Todas de permiso | por debajo del suelo propio, o ninguna | El tipo se **retiene** (`kind_withheld`, en `withheld` del manifiesto) y el resto se publica |
  | Alguna de sospecha | llegan al mayor del suelo propio y ⌈`--min-ratio` × las entradas de su último día entero⌉ | El tipo se publica sin esas fuentes |
  | Alguna de sospecha | por debajo | Error 2 (`suspicious_hold_guts_kind <kind>: …`, sin fuente ni motivo: es una línea del registro público) y no se escribe nada |

  Así una fuente retenida por permiso nunca detiene las demás listas, ningún día. **Excepción:** la lista de sufijos
  públicos (tipo `psl`) y la de popularidad son controles de todas las demás, no fuentes de una lista; con una de las dos
  retenida no se publica nada (`fp_psl_missing`, `popularity_unusable held`, error 2). Un tipo retenido no se compara con
  `--previous` (ni tamaño ni fuentes). Uno publicado con todas sus retenciones de permiso no se compara por **tamaño**
  (es más pequeño por una ausencia conocida), pero cada fuente presente se sigue comparando consigo misma
  (`--source-min-ratio`).

  **Una fuente retenida de otro tipo de peligro** también puede dejar corta una lista: la de un tipo con una fuente
  `community` a la que la retenida podía corroborar (ninguna nombra a la otra en `copies`). Ese día el tipo no cuenta
  como entero (conserva su `whole`), no se compara por tamaño, se marca solo por lo que le falta («Lista incompleta»,
  última condición, o si no tiene `whole`) y, si se queda sin entradas, se retiene (`kind_withheld <kind> held=<ids>
  entries=0 floor=1`). Lo que la fuente `community` pierde así por la regla 6 no cuenta para su `fp_alarm`.

  Sin ninguna retención, las comprobaciones de siempre no cambian; tampoco el error de una
  lista que queda vacía.

  **Un tipo aparte** (`stands_apart` en `build.rs`, `KINDS_APART` en `fetch_sources.py`: solo `stalkerware`). Lo que
  trae ese día la fuente de otro nunca detiene las demás listas; un error nuestro en un fichero revisado, sí. En ese
  tipo, todo fallo del día de una fuente (descarga, filtro de apps o de paquetes ausente, ilegible o con menos de su mínimo, una fila saltada que nombra algo que se quita, columna que falta,
  texto que no es UTF-8, demasiadas filas rechazadas, encogimiento, crecimiento, licencia) la retiene, aunque sea nueva,
  y con una fuente retenida, por el motivo que sea, el tipo entero se retiene: `held <id>`, `kind_withheld stalkerware
  held=<ids> entries=0 floor=1` y su nombre en `withheld` del manifiesto, que no nombra la fuente en ninguna parte. Las
  demás listas salen byte a byte como si la fuente no existiera. El motivo solo está en el `--fp-report` local. Siguen
  deteniéndolo todo: una entrada mal escrita en `sources.json`, el fichero de `--public-test-certificates` ausente,
  vacío o mal escrito cuando hay una fuente del tipo (error 1), y un valor de una app excluida en la lista terminada
  (error 2). El tipo sale entero o no sale: nunca va en `incomplete`.
- **Último día entero** (`whole`): el último día en que un tipo se compiló sin que le faltara ninguna fuente por una
  retención (una fuente nueva retenida no le falta, salvo en el caso dicho en «Una fuente nueva»). Ese día
  la compilación imprime `whole <kind> entries=<n>` con las entradas de la lista (solo si el tipo tiene alguna fuente en
  `sources.json`) y, en `phishing`, `malware` y `hashes`, ` only=<id>:<n>,…`: de las entradas de la lista final (tras el
  control de falsos positivos, nunca bloquear y `--hashes-allow`), cuántas da cada fuente y ninguna otra.
  En los demás tipos, ` from=<id>,…`: sus fuentes de ese día, sin recuentos.
  Mientras al tipo le falte así una fuente, la compilación repite la línea del `build.out` anterior
  (`--previous-sources`): una lista nunca se compara con otra a la que ya le faltaba una fuente. Solo le añade las
  fuentes que ese día se publican y no estaban en ella (entraron durante la retención), para echarlas de menos si
  después faltan. En ` only=`, el número de una fuente añadida así **no es un recuento**: es el de `entries`, el mayor
  posible, porque no se sabe cuánto da ella sola; si falta, la lista se marca. Las añadidas van también al final de la
  línea, en ` joined=<id>,…`: si una de ellas falta, su mínimo no suma en el suelo propio, porque no era de la lista con
  la que se compara, y lo que se publicaba antes de que entrara se sigue publicando. El día entero siguiente la línea se
  escribe de nuevo, con los recuentos y sin ` joined=`. Con el tipo retenido entero no se añade nada. No se lee de
  `source-counts.json`, que puede faltar o ser de otro día. Sin esa línea, el suelo es solo el propio.
  **La primera publicación con un `build.out` anterior sin líneas `whole`** funciona: sin nada retenido es como
  siempre y las escribe; con una fuente retenida ese día, la conserva con su recuento de la línea `source`, y una lista
  de `phishing`, `malware` o `hashes` sale marcada (no se sabe cuánto daba) hasta que se compile entera.

  > These counts say how much each source added to the last complete list. They are not an assessment of any source.

  El número de una fuente que entró mientras otra estaba retenida (` joined=`) no es un recuento: quiere decir que no se
  sabe cuánto da ella sola.
- **Lista incompleta** (`incomplete` del manifiesto): un tipo `phishing`, `malware` o `hashes` que se publica con
  alguna fuente retenida, por el motivo que sea, se marca si se cumple una de estas:
  - la fuente retenida daba ella sola **más de una de cada 10** entradas de la lista de su último día entero
    (`only × 10 > entries`, en enteros; una de cada 10 justa no se marca). Es una constante de la compilación, no una
    opción;
  - hay dos o más fuentes del tipo retenidas a la vez;
  - no se sabe cuánto daba: no hay `whole` del tipo, o no lleva `only`, o la fuente no estaba ese
    día, o alguna de las que estaban ya no está en `sources.json`;
  - a la lista le falta **más de una de cada 10** entradas de su último día entero, por lo que sea: la fuente retenida
    podía corroborar entradas de otra (`community`), u otra fuente ha encogido mientras tanto. También cuando la regla 6 le
    quita ese día a sus fuentes `community`, estando retenida una fuente que podía corroborarlas, más lo que daba ella
    sola la retenida, más lo que daban solas las que ya no están (menos las entradas que dan solas las que no
    están en la línea `whole` anterior y hoy se publican: solo compensan el día en que entran), suma más de una de cada 10, aunque otra fuente crezca y tape la falta. Cuenta todo lo que quita la
    regla 6, así que puede marcar de más.

  Los recuentos de ese día no cambian mientras dura la retención; la marca se quita, como tarde, el día en que el tipo se compila otra
  vez con todas sus fuentes. En los demás tipos, una lista sin una fuente se publica sin marca.
- **Alarma de crecimiento** (`growth_alarm`): la línea base es `--previous-counts`, el `source-counts.json`
  de la publicación anterior (`{"version":1,"sources":{"<id>":{"entries":<n>,…}}}`, que `publish_lists.py`
  escribe con las líneas `source` de `build.out`). Ausente o ilegible: solo el tope absoluto, y la salida lo
  dice (`growth-baseline none`; con él, `growth-baseline previous`). Un grupo con alguna fuente sin recuento
  anterior solo se compara con el tope, y la salida lo dice (`growth-baseline partial <grupo>`). Una fuente **retenida** (por cualquier motivo) conserva su base
  anterior, nunca el recuento de hoy (revisión de FP-3, I-1): la compilación imprime `held-baseline <id>
  entries=<n>` con el que tenía antes de la retención en el `build.out` anterior (en una compilación sin `--previous`, el
  de `--previous-counts`), y `publish_lists.py` escribe ese en `source-counts.json`
  (sin recuento anterior, la fuente queda sin `entries`). Así la alarma vuelve a retenerla al día siguiente, y al volver se compara con ese recuento («Límites por fuente»).
- **Recuentos de la regla 7** (Plan 5c, Tarea FP-5c; enmienda 73). Una línea
  de `data/falsos-positivos.txt` vale contra **toda** fuente, presente o futura, y **no caduca**. Si una fuente de
  peligro de la compilación (no retenida) que **no** está en el cuarto campo de la línea lista su nombre —una
  entrada que es el nombre o que está bajo él—, la línea se mantiene y la compilación lo cuenta. Una entrada de
  sufijo por encima del nombre (que la regla 7 quita) se cuenta **venga de la fuente que
  venga**, esté o no en el cuarto campo. Una fuente retenida no cuenta ese día, así que una retención corta la
  racha de `retirada_relisted_since`. Tres líneas, después de las de las retenciones y antes de las de popularidad, solo
  totales y una fecha, **nunca** un nombre (los nombres solo en la sección
  `name\tretirada_relisted_by` del `--fp-report` local):
  - `retirada_lines <n>`: líneas de `data/falsos-positivos.txt`;
  - `retirada_relisted <n>`: nombres de esas líneas que alguna fuente nueva para ellos lista hoy, o que una
    entrada de sufijo de cualquier fuente cubre;
  - `retirada_relisted_since <AAAA-MM-DD>|none`: con `retirada_relisted` > 0, el primer día de la racha actual de
    compilaciones con total > 0, sin cortes: el `retirada_relisted_since` de `--previous-counts` si su
    `retirada_relisted` era > 0 y la fecha es real y no posterior a hoy; si no (racha nueva, recuentos anteriores
    ausentes, ilegibles o sin esos campos), el día de `--generated-at`. Con total 0, `none`.

  Sin control de falsos positivos (ninguna fuente que controlar y `--popularity-pending`) no se escriben, y esa
  compilación nunca se publica. `publish_lists.py` los escribe en el primer nivel de `source-counts.json`
  («Publicación», abajo).
- **Guarda de alojamiento** (revisión de FP-1, m-4): una entrada de una fuente ajena de `hosting` que es un
  nombre protegido (nunca bloquear u oficial de `marcas.json`) o un padre de uno, y que no es un sufijo
  público, no cuenta como plataforma para el control de falsos positivos (la regla 3 sigue protegiendo sus
  subdominios) y tampoco se publica en la lista `hosting` (si no, el comprobador
  llamaría «alojamiento gratuito» a los subdominios de un nombre oficial). Línea `fp-guard <id> rule=h3
  not_a_platform=<n>`. Las entradas de una fuente de `hosting` **retenida** no cuentan como plataforma
  (revisión de FP-3, I-2), ni para el control ni para esta guarda.
- **Comprobación de las listas de peligro compiladas.** Antes de escribir nada, y sin depender de las reglas del
  control ni de su orden, se pregunta a cada `phishing` y `malware` compilado si es entrada suya (exacta o de
  sufijo) algún sufijo público de la lista `psl` de la misma compilación o algún nombre de `--own hosting=`,
  `--own-exact hosting=`, `--tenancy` o `--exact-user-content`. De una regla `*.nombre` se preguntan los nombres
  que la cumplen y que traen las fuentes de peligro (y `nombre`, solo si es un dominio de primer nivel); el de una
  excepción `!nombre` no se pregunta. Con uno solo, la compilación falla con 2 (`danger_list_shared_name`), con el
  recuento por tipo y nunca los nombres. No mira las entradas de sufijo que son **padre** de uno de esos nombres:
  las quita antes la regla 1, sin hacer fallar la compilación.
- **Volcado para la puerta de salida (`--dump-entries`, plan 5c Tarea FP-4)**: directorio que **nunca** puede
  estar dentro de `--out` (error 1, la misma comprobación que `--fp-report`). Con la compilación correcta, escribe
  `<tipo>.txt` de cada tipo de peligro (`phishing`, `malware`), de `shorteners` y `hosting` y de `ads` y `trackers`
  compilados: las entradas finales en texto ordenado, una por línea, `||nombre^` si es de sufijo y el nombre si es
  exacta. Solo lo lee `scripts/cross_check_sources.py gate`, la segunda implementación en Python de la PSL y de las
  reglas 1, 1b, 2–5 y 7 (más los canarios y los acortadores imprescindibles). En `ads` y `trackers`
  la compilación aplica solo la resta normal (las reglas c1 y c3 y nunca bloquear), y la puerta
  falla si una entrada es un nombre de nunca bloquear, un dominio oficial de `marcas.json` o uno de
  `APP_AND_SYSTEM_HOSTS`, o una entrada de sufijo por encima de uno de ellos (lo bloquearía): línea
  `gate-hit <tipo> rule=<conjunto> sha256=<12 hex>`, con `never-block`, `brand-official` o `app-and-system`. Un
  nombre por debajo de uno protegido no es fallo: solo se bloquea a sí mismo. La CI nunca lo sube ni lo imprime.
  No es el `entries-<tipo>.txt` de la Tarea 13 (la lista final de un tipo copyleft como fuente adjunta).
- **Informe de quitadas (`--fp-report`)**: fichero TSV que **nunca** puede estar dentro de `--out` (error 1;
  se comprueba con los enlaces simbólicos resueltos)
  y que la CI no escribe ni sube (solo en una compilación local): una fila
  `source\tname\trule\trank\tmatched` por entrada quitada (`rank` solo regla 5; `matched`, el nombre de la
  cadena o la línea que la quitó), ordenadas; una línea vacía y una fila por fuente
  `source\tentries\tremoved\tremoved_by_rule\tremoved_top10k\tremoved_share`; una línea vacía y las filas
  `source\tapp\tremoved` de `exclude_apps`; con una fuente de `stalkerware`, una línea vacía y las filas
  `source\tnames_not_reviewed` (cuántos nombres sin revisar trae, no cuáles); una línea vacía y las filas `source\theld` (id y motivo) de las
  fuentes retenidas; si alguna no estaba para volver, una línea vacía y las filas `source\tstays_out` (id y qué le
  pasaba); y, si alguna, una línea vacía y las filas `name\tretirada_relisted_by` (el nombre de una
  línea de la regla 7 y los ids, separados por comas, de las fuentes que hoy lo vuelven a listar; Tarea FP-5c).
- **Líneas de las retenciones** (después de las `fp`, solo ids, tipos y recuentos, nunca un nombre ni el
  **motivo** de una retención: textos del abogado para FP-3, T-HOLD-RAW y condición (a); el motivo solo está
  dentro de la ejecución y en la sección `source\theld` del `--fp-report` local): `fp-guard …`, `held <id>` por
  fuente retenida, `held-baseline <id> entries=<n>` por fuente retenida con
  recuento anterior, `kind_withheld <kind> held=<ids>
  entries=<n> floor=<m>` y, si alguna fuente tiene `growth_alarm`, `growth-baseline previous|none` (y
  `growth-baseline partial <grupo>`), las líneas `whole` («Último día entero») y, si se publica la lista `stalkerware`,
  `stalkerware files=<n> pairs=<m> excluded_certificates=<k>` (huellas de archivos y parejas de la lista, y filas que dan
  solo su huella por su certificado) y `stalkerware_in_hashes <n>` (huellas de archivos que están también en `hashes`; la
  lista las conserva. `scripts/check_echap.py` lo dice como aviso, solo con el número, y no detiene nada: otra fuente puede
  añadir una de ellas cualquier día. Tiene que ser 0 solo en la compilación de prueba con la que entra la fuente). La CI copia al resumen de la ejecución las `fp`, `fp-guard`,
  `kind_withheld` y `growth-baseline`, y cada `held <id>` como la línea única del abogado (T-HOLD-LOG):
  `source <id>: not used in this publication (project publication rules; not an assessment of the source or
  its data)`. `publish_lists.py` las nombra en las notas de la release con los textos T-HOLD-1/2/3 y
  T-WITHHELD-1 (iguales para todos los motivos).
- **Salida.** `--out` no debe existir (se crea, con sus padres) o debe ser un directorio vacío; si no,
  error 1 sin tocar nada, así nunca se sobrescribe ni se borra nada ni quedan listas viejas junto a
  las nuevas. Se calcula todo en memoria y se comprueba antes de escribir: si falla una comprobación,
  `<out>` no se toca. Cada fichero se escribe de forma atómica (temporal y `rename`); primero las
  listas y al final `manifest.json` (JSON con sangría y salto de línea final). Por lista se imprime
  `<id> entries=<n> skipped=<m> removed_never_block=<r> removed_excluded=<x> removed_allowed=<a> bytes=<b>`
  (entradas únicas; `removed_never_block` cuenta entradas únicas eliminadas; `removed_excluded`,
  entradas de las fuentes, antes de deduplicar, quitadas por `exclude`, más las entradas únicas de las
  fuentes quitadas por `--caution-exclude`; `removed_allowed`, hashes
  únicos quitados por `--hashes-allow`). Después, en la misma salida y en el orden de `sources.json`,
  una línea por fuente publicada (no las listas propias ni las fuentes `exclude`):
  `source <id> entries=<n> skipped=<m>` (`n`, entradas válidas leídas de esa fuente antes de
  deduplicar, de `exclude`, de never-block y de `--hashes-allow`; `m`, sus líneas o filas saltadas, con
  el SHA-256 del fichero vacío). Una fuente `adblock` o `suricata-et` añade ` filtered=<k>`: sus reglas
  bien formadas que la política deja fuera (Plan 5c, Tarea 12), que
  no entran en el ratio de `skipped`. La leen `--previous-sources` (la comprueba y no la usa), `scripts/plan_publish.py` (la
  copia al `build.out` sellado), `scripts/check_echap.py` (la admite) y `scripts/publish_lists.py`, que
  la escribe en `source-counts.json` como `"filtered"`, junto a `"entries"`; ninguna ejecución la vuelve
  a leer.
  En una fuente de `stalkerware`, `n` son sus huellas de archivos más sus parejas, y en `m` cuentan también las filas
  cuyo certificado no hace pareja. Añade ` not_reviewed=<k>`: sus filas bien formadas de un nombre de app que nadie ha
  mirado, que no entran, ni en `n` ni en `m`; `min_entries`, el encogimiento y `growth_alarm` cuentan solo lo que entra.
  `lists.yml` las lee para comprobar la fuente de Echap (`scripts/check_echap.py`).
- **Determinismo.** Con las mismas entradas, `manifest.json` y los `.khs` son idénticos byte a byte,
  salvo `file` y `sha256` de los `.kfl` (la clave SipHash de KFL2 es aleatoria en cada compilación).
  Con `--previous` y `--previous-dir` de la publicación anterior, un `.kfl` cuyo conjunto de entradas
  normalizadas no ha cambiado también es idéntico byte a byte («Nombres estables»).

Códigos de salida:

| Código | Causa |
|-------:|-------|
| 0 | Correcto. |
| 1 | Uso o E/S: argumentos inválidos (opción sin valor o con un valor que empieza por `--`, `--generated-at` con el formato estricto del manifiesto, `--min-ratio` fuera de `0..=1`, `--own`/`--own-exact` con un tipo que no es `shorteners` ni `hosting` o repetido, `--caution-exclude` repetido, falta uno de los ficheros del control de falsos positivos, ni los siete `--popularity*` ni `--popularity-pending`, o los dos, `--popularity-format` que no es `crux-csv`, `--popularity-top`, `--popularity-expected` o `--popularity-max-age-days` que no es un entero positivo), `--out` existente y no vacío o que no es un directorio, `sources.json` inválido (campo desconocido o ausente, `url` mal formada, `auth` no `null`, `members` sin `archive: "zip"`, `kind`/`format` incompatibles, más de una fuente `psl` o una con otra `url`, más de una fuente `popularity`, `column` ausente con `hashes-csv`, presente con otro formato o inválido, `id` repetido, `exclude` mal formado o con un `id` desconocido, propio o de `hashes`, fuente `exclude` que nadie usa, `confidence`/`copies`/`c02b_basis` ausentes en una fuente de peligro o presentes en otra, `confidence` `heuristic`, una base `one-by-one`, `copies` con un `id` desconocido, `max_entry_age_days`…), un fichero de `--popularity-canaries` ilegible, vacío o con una línea que no es un dominio, descarga ausente o demasiado grande, never-block, `--hashes-allow`, `--caution-exclude` o una lista propia de `--own <kind>=`/`--own-exact` inválidos o ausentes, un fichero del control de falsos positivos inválido o ausente, `--previous` ilegible o inválido, `--previous-dir` sin `--previous`, `--previous` sin `--previous-sources` o al revés, `--previous-sources` ilegible o con una línea `source` mal formada, un ratio fuera de `0..=1` o `--source-min-entries` que no es un entero, `growth_alarm`/`fp_alarm`/`exclude_apps` mal formados o en un tipo que no los admite, límites distintos en un grupo de `growth_alarm`, un `--hold` inválido (sin `<id>:<motivo>`, `id` que no es de una fuente publicada, motivo desconocido o `id` repetido), `--fp-report` dentro de `--out`. Un `--previous-counts` ausente o ilegible **no** es un error (solo el tope). Un fichero de `--previous-dir` ausente o que no verifica **no** es un error (aviso y clave nueva). |
| 2 | Comprobación de seguridad: un sufijo público o una plataforma compartida como entrada de una lista de peligro compilada (`danger_list_shared_name`); sin PSL legible con alguna fuente de peligro o del grupo (c), o con un `--popularity` que comprobar (`fp_psl_missing`); una lista de popularidad que no se puede usar (`popularity_unusable missing|month|future|old|format|short|canaries`) o cuya fuente (`kind` `popularity`) tiene un `--hold` (`popularity_unusable held`); una fuente descargada sin ninguna entrada válida, también una fuente excluida (el mensaje nombra su `id`); una fuente `hashes-csv` cuyo CSV no se puede leer (sin cabecera, sin la columna o con ella repetida, cabecera demasiado grande: `source <id>: <mensaje> (column "<column>")`); una fuente `psl` que no da un KPS1; ninguna lista con entradas configuradas (manifiesto vacío); una lista con entradas configuradas y sin ninguna fuente retenida queda vacía; `--generated-at` no es estrictamente posterior al `generated_at` de `--previous`; una lista de `--previous` ya no tiene entradas configuradas; el tamaño de una lista es menor que `--min-ratio` × su `size` en `--previous` (salvo un tipo publicado con fuentes retenidas solo por permiso); o se rompe un «Límite por fuente» (`--previous-sources`, también sin la línea `manifest-sha256` del manifiesto de `--previous`, sin líneas `source` o sin la de una fuente del manifiesto anterior, `--source-min-entries`, `--max-excluded-ratio`, sufijo de una etiqueta en una fuente excluida, `--max-skipped-ratio`); una retención de sospecha sobre una fuente de la publicación anterior deja un tipo bajo su suelo (`suspicious_hold_guts_kind`); una fuente con `exclude_apps` sin fichero de nombres legible o con cero nombres y sin `--hold <id>:exclude_unreadable`. |

## Publicación

`python3 scripts/publish_lists.py --repo Egt17baa/EgtKorin --dir <out> [--dry-run]` publica el
resultado de `korin lists build` + `korin manifest sign` en una única release con tag
`lists-current`, marcada `prerelease: true` y nunca «latest», para no tapar las releases de la app.
Requiere `GITHUB_TOKEN` en el entorno; solo `--dry-run` funciona sin él (con token hace únicamente
lecturas; sin token imprime el plan a partir de `--dir` con el estado previo vacío). El token nunca
se imprime ni aparece en los mensajes de error.

Antes de tocar nada se valida `--dir`: `manifest.sig` de exactamente 64 bytes, y cada `file` del
manifiesto debe casar exactamente con `<kind>-<16 hex>.kfl|.khs|.kps` (`kind` uno de `ads`, `trackers`,
`phishing`, `malware`, `hashes` o, desde el Plan 5c, de los tipos de «Precaución» `shorteners`, `hosting`, `psl`; hex
en minúsculas; sin rutas; qué extensión va con cada tipo lo comprueba `korin manifest check`), existir y coincidir en
`size` y `sha256`; si no, error 1. También debe poder leerse el fichero `--notice` (por defecto `NOTICE` del
repositorio) y no estar vacío. `build.out` (la salida de `korin lists build` con una primera línea
`manifest-sha256 <hex>` del `manifest.json` de `--dir`, escrita por `scripts/plan_publish.py stamp`) es
obligatorio y debe tener esa línea correcta y al menos una línea `source <id> entries=<n> skipped=<m>`
bien formada, y la línea `publishable true` sin ninguna otra línea `publishable` (Plan 5c, Tarea FP-2: una
compilación con `--popularity-pending` acaba `publishable false` y nunca se publica; sin token ni escritura, el
`--dry-run` lo dice y sigue). Solo se publican esos ficheros más `manifest.json`, `manifest.sig`, `build.out`, las
fuentes adjuntas, `list-licences.json` (abajo) y `source-counts.json`, hecho del `upstream.json` de `--dir` (la
salida de `fetch_sources.py --upstream-out`), justo después de `list-licences.json` (se conserva si no cambia; un
`upstream.json` ausente o mal formado, sin ninguna fuente fechada o sin la fecha de alguna fuente de `phishing` o
`malware` que el manifiesto nombra por su `url` es error 1 sin tocar nada: nunca se publica un
`source-counts.json` vacío ni cojo; revisión de FP-2, r1-m3); los bytes subidos son los ya validados.
El estado del vigilante de licencias (`licence-check.json`, Plan 5c, Tarea 18) **no** es un fichero de la publicación:
va en la caché de GitHub Actions (`docs/legal/fuentes-de-datos.md` §4.3) y `publish_lists.py` no
lo sube aunque esté en `--dir`. El *job* `publish` de `lists.yml` acepta exactamente los nombres de la compilación
más `manifest.sig` (`test_lists_workflow.PublishJobNames`).

**Recuentos de la regla 7 en `source-counts.json`** (Plan 5c, Tarea FP-5c; contrato fijo, vectores compartidos
`scripts/testdata/retirada_counts.tsv`, que leen `korin-cli` y `scripts/test_retirada_counts.py`). Además de
`version` y `sources`, el fichero lleva en su **primer nivel**:

```json
{"version": 1, "sources": {"…": {"…": "…"}},
 "retirada_lines": 5, "retirada_relisted": 2, "retirada_relisted_since": "2026-12-18"}
```

- `retirada_lines`, `retirada_relisted`: enteros ≥ 0, `retirada_relisted` ≤ `retirada_lines`;
- `retirada_relisted_since`: `"AAAA-MM-DD"` cuando `retirada_relisted` > 0, `null` cuando es 0.

Salen de las tres líneas `retirada_*` de `build.out` («Recuentos de la regla 7», arriba). Si falta alguna, se
repite, está mal formada o no concuerdan (una fecha sin nombres vueltos a listar, un total positivo sin fecha, más
nombres que líneas), es error 1 y no se publica nada: una compilación que no contó nunca se publica como si no
hubiera nombres vueltos a listar (Invariante 1). Los leen `scripts/fp_triage.py` (`read_release`, el vigilante de
nombres vueltos a listar y la relación mensual: un valor ausente o fuera de esa forma da «no se pudieron leer los
recuentos», nunca silencio) y la compilación siguiente (`--previous-counts`, para arrastrar
`retirada_relisted_since`). Nunca llevan un nombre, una referencia `retirada:` ni el motivo de una línea. Un
`entries-<kind>.txt` suelto en `--dir` nunca se sube.

**Licencia de cada lista** (Plan 5c, tarea 13; dictamen del 2026-12-11, no publicado; `docs/legal/fuentes-de-datos.md`
§10.8). `output_licence` la calcula con las licencias de las fuentes de la lista en el manifiesto: solo permisivas
(MIT, Apache-2.0, BSD-2/3-Clause, ISC, CC0-1.0, Unlicense, CC-BY-4.0, la política de CERT Polska) o ninguna →
`Apache-2.0`; algún `GPL-3.0-only` o `GPL-3.0-or-later` → `GPL-3.0-only`; `CC-BY-SA-4.0` sin GPL → `CC-BY-SA-4.0`;
`MPL-2.0` solo como la lista `psl`, sola. Cualquier otra licencia (CC BY-SA 3.0 o anterior, NC, ND, una
desconocida) o `MPL-2.0` en otro tipo: error 1, no se publica nada. La licencia va en las notas de la release
(«Licence of each list:», una línea por lista; las copyleft con el nombre de su fuente adjunta, y después la frase de
modificación de cada licencia copyleft presente, con la fecha de `generated_at`) y en `list-licences.json`, **no** en
el manifiesto firmado, cuyo formato no cambia.

**Fuente adjunta de una lista copyleft.** Cada lista cuya licencia de salida es copyleft (`CC-BY-SA-4.0`,
`GPL-3.0-only`, `MPL-2.0`) debe tener en `--dir` exactamente su `source-<kind>-<16 hex>.tar.gz` (los 16 hex de su
fichero de lista); falta, ilegible o sin `entries-<kind>.txt` y `BUILD.json`: error 1, no se publica nada (tampoco en
`--dry-run`). Una fuente adjunta de una lista permisiva también es error: el texto de un tipo de peligro (`phishing`,
`malware`, `hashes`) nunca es un asset mientras su licencia de salida sea permisiva. La escribe, en el *job* de
compilación de `lists.yml` (también en la prueba en seco), `python3 scripts/publish_lists.py sources --dir <out>
--downloads <descargas> --sources data/sources.json --own data/lists --korin-version "<korin --version>" --commit
<sha>`: un tar.gz determinista (miembros ordenados por nombre, `mtime` 0, dueño 0 sin nombre, modo 0644, gzip sin
fecha ni nombre) con

- `entries-<kind>.txt`: la lista final en texto, una entrada por línea, ordenada; en una lista KFL2, `nombre` para una
  entrada exacta y `||nombre^` para una de sufijo. Se obtiene de las palabras de las descargas de las fuentes de ese
  tipo y de `data/lists/<kind>.txt`, y se comprueba contra **cada** valor del fichero compilado (su clave SipHash):
  si una sola entrada del fichero no aparece, falla y no escribe nada. En una lista KHS1, los hashes en hexadecimal;
  en una KPS1, sus reglas;
- los ficheros descargados de sus fuentes copyleft que el manifiesto nombra (una fuente retenida no entra, ni hace
  falta su descarga), cada uno con el `id` de la fuente como nombre;
- `BUILD.json`: tipo, fichero de la lista, licencia, frase de modificación con la fecha, `generated_at`, versión de
  `korin`, *commit* de los *scripts* y de los datos propios, y por cada fuente del tipo `id`, `url`, `license`,
  `sha256`, `size`, `fetched_at` (hora de la descarga) e `included` (si su fichero va en el paquete).

Rechaza una `--korin-version` vacía o no imprimible y un `--commit` que no sea un *commit* completo (40 o 64
hexadecimales en minúscula), sin escribir nada. Solo imprime el nombre de cada fuente adjunta con su número de
entradas y de ficheros, nunca una entrada.

**`list-licences.json`** (información legal, no firmada; no es un resultado de seguridad): `{"format": 1, "lists":
{"<kind>": {"file": "<fichero de lista>", "license": "<SPDX de salida>", "source": null | {"name":
"source-<kind>-<16 hex>.tar.gz", "sha256": "<hex>"}}}}`, JSON con claves ordenadas. `scripts/fetch_snapshot.py
--legal-out <dir>` lo descarga y lo contrasta con el manifiesto firmado: nombra todas las listas de la instantánea y
ninguna otra, cada una con su fichero y con la licencia de salida que implican las licencias de sus fuentes
(`output_licence`); cada lista copyleft nombra la fuente adjunta de su fichero, y esta casa con su SHA-256. Si la
release no lo tiene, solo se acepta cuando ninguna lista de la instantánea es copyleft. Con `--refuse-copyleft`,
una lista copyleft en la instantánea es un error: la compilación del APK lo pasaría si `release.yml` dejara de adjuntar
las fuentes, y una prueba ata las dos cosas. Deja ambos en `<dir>`, junto a la instantánea y fuera de ella. `release.yml`
los adjunta a la release del APK, `list-licences.json` siempre: `scripts/check_list_sources.py` exige que sean los de la
instantánea de esa APK, al compilarla y otra vez antes de publicar, y sin ellos no hay release (un ensayo lo dice y
sigue). En `lists-current`, la fuente adjunta de una lista que lleva la APK de alguna release no se borra al cambiar la
lista; si no se puede leer qué llevan, no se borra ninguna. Un tipo retenido sí retira la suya,
también si la lleva una APK: cada release de la APK tiene adjuntas sus propias copias y las conserva, y ni sus notas ni la
app remiten a `lists-current` para ellas. El APK copia `list-licences.json` a sus activos, y la pantalla «Licencias» nombra la licencia de cada lista incluida y, si es copyleft, dice que su
fuente se adjunta a la publicación de esa versión, con su enlace; en una compilación que no es una versión publicada,
que se adjuntó a la publicación de las listas (`lists-current`), con el suyo. La app solo acepta las licencias que el proyecto
puede producir (Apache-2.0, GPL-3.0-only, CC-BY-SA-4.0 y MPL-2.0, esta solo en `psl`), cada una con fuente adjunta
si y solo si es copyleft. Sin el fichero, o con uno que no cumple esto, dice que no puede verificar la licencia de las
listas y remite a la publicación de esa versión o, fuera de una publicada, a la de las listas.

**Un tipo nuevo solo se publica cuando la app lo acepta**. Un manifiesto nombra un tipo solo cuando
el *commit* de la app que acepta los nombres de fichero de ese tipo está en `main`. Una app anterior ignora entera la
entrada de un tipo que no conoce (§«Tipo desconocido»); este orden evita publicar un tipo que ninguna app instala ni
comprueba. En la V1 el orden es: fusionar, publicar las listas con los tipos nuevos (`shorteners`, `hosting`,
`psl`) y después compilar la release de la app que las incluye. `lists.yml` los compila con `--own
shorteners=data/acortadores.txt --own-exact shorteners=data/acortadores-exactos.txt --own hosting=data/alojamientos.txt
--own-exact hosting=data/alojamientos-exactos.txt --caution-exclude data/no-precaucion.txt`. Un acortador propio
exacto cuenta solo con su nombre: sus subdominios son enlaces propios del proveedor (`maps.app.goo.gl`).
`scripts/fetch_snapshot.py` no descarga ni escribe nada de una entrada de
tipo desconocido, ni la busca en `list-licences.json`.

Orden obligatorio:

1. Crear la release si no existe. Sus notas dicen que las listas derivan de fuentes de terceros, cada
   una con su licencia, y enlazan `NOTICE` y `docs/legal/fuentes-de-datos.md` en la rama `main` del
   repositorio; si la release ya existe con otras notas, se actualizan al final del paso 3, porque nombran
   las listas nuevas.
2. Subir cada fichero de lista que no exista ya con ese nombre (el nombre lleva su hash: nunca se
   sobrescribe un fichero). Un fichero ya presente solo se conserva si su `state` es `uploaded`, su
   tamaño coincide y, descargado, su SHA-256 es el del fichero local (auditoría general M2); si no, o si no
   se puede descargar, se borra y se vuelve a subir. Después se adjunta `NOTICE` como asset
   `NOTICE.txt` (atribución para quien descargue solo la release); se sustituye solo si su contenido
   cambia. Las fuentes adjuntas de las listas copyleft se suben justo tras los ficheros de lista y antes de
   `NOTICE.txt`, con la misma regla. También se conserva una ya publicada con el mismo contenido salvo
   `BUILD.json`, para que un mismo nombre no cambie de bytes mientras su lista no cambie; otra con el mismo
   nombre se sustituye. Si algo falla aquí, el manifiesto publicado no se toca.
3. Borrar `build.out` antiguo y subir el nuevo; después borrar `manifest.sig` antiguo y subir el nuevo;
   después borrar `manifest.json` antiguo y subir el nuevo (firma antes que manifiesto). `build.out` va
   atado por SHA-256 al manifiesto nuevo: si la publicación se interrumpe tras subirlo, no casa con el
   manifiesto que sigue publicado y la siguiente ejecución lo rechaza (estado `nosources`, no publica
   sin `bootstrap`). Cada subida va justo después de su borrado, sin ninguna otra llamada en
   medio, para que el hueco sea mínimo. Un cliente que descargue entre medias obtiene firma y
   manifiesto que no casan y conserva sus listas (fallo seguro). Si la publicación se interrumpe en
   este paso, la siguiente ejecución de `lists.yml` lo detecta (falta uno de los dos, o solo quedan
   ficheros de lista) y no publica nada (falla) salvo en una ejecución manual con `bootstrap`, que
   construye sin `--previous`; si están los dos pero no verifican, falla y remite a
   `docs/claves.md` §1.11 («Recuperación»). Justo después del manifiesto se sustituye `list-licences.json` si su
   contenido cambia, y después las notas si cambian: los dos describen las listas nuevas, así que una
   interrupción anterior los deja describiendo el manifiesto que sigue publicado. `fetch_snapshot.py` rechaza un
   `list-licences.json` que no case con el manifiesto firmado.
4. Borrar solo los ficheros que no referencia ni el manifiesto nuevo ni el anterior (el
   `manifest.json` que había en la release antes de publicar). Si no había manifiesto anterior, el
   conjunto previo es vacío; si no se puede leer, no se borra nada. Solo se borran ficheros con nombre
   `<kind>-<16 hex>.kfl|.khs|.kps` y las fuentes adjuntas `source-<kind>-<16 hex>.tar.gz` cuyo fichero de lista se
   borra (la fuente adjunta sigue mientras su lista siga en la release); cualquier otro asset de la release
   (incluidos `NOTICE.txt`, `list-licences.json` y `build.out`) se deja intacto. Los nombres
   duplicados de `manifest.json`/`manifest.sig` se borran todos en el paso 3.
5. **Tipos retenidos**: justo después del manifiesto y la firma nuevos (paso 3) se
   borran todos los ficheros de lista de cada tipo que el manifiesto nuevo nombra en `withheld` y sus fuentes
   adjuntas `source-<kind>-*.tar.gz` (la copia de sus fuentes). Al final se vuelve a listar la release: si
   sigue descargable un fichero de un tipo retenido, o el manifiesto nuevo nombra un fichero que no está, la
   ejecución falla (código 1) y los nombra; el comienzo de la siguiente ejecución los nombra también
   (`start check: …`) y los vuelve a borrar. Las notas dicen «no longer offered for download here» (T-WITHHELD-1)
   solo de esos tipos. Una retención por sospecha que deja un tipo bajo su suelo no llega aquí: la compilación
   sale con 2 y la release no se toca; si a la vez una retención por permiso dejaría fuera un tipo, el error
   añade `permission_hold_waiting` (ese día se resuelve a mano).

Si una subida reintentada responde 422 (`already_exists`), se vuelve a listar y se da por buena si
existe un asset del mismo nombre, `uploaded`, del mismo tamaño y con el mismo SHA-256. Las subidas (`uploads.github.com`, `application/octet-stream`) y el resto de llamadas reintentan
errores de red y 5xx (3 intentos, con espera creciente); un 4xx falla de inmediato. Cualquier fallo
termina con una línea `error: …` en stderr y código 1.

## trackers.json: firmas de SDK de rastreo

`data/trackers.json` es una lista propia del proyecto (no copiada de terceros). El núcleo **no** la
incluye en el binario: `korin scan` solo la carga con `--trackers <f>`; sin esa opción la base de
firmas está vacía y `apk.trackers` es siempre `[]`. La app la lleva dentro del APK, byte a byte, como
el recurso `trackers.json` (`android/app/build.gradle.kts`), y la carga con `TrackerDb::from_json`.
`TrackerDb::from_json` la rechaza entera si no cumple todas estas reglas:

```json
{
  "format": 1,
  "license": "Apache-2.0",
  "trackers": [
    {"id": "admob", "name": "Google AdMob", "category": "ads",
     "prefixes": ["Lcom/google/android/gms/ads/"]}
  ]
}
```

- Como mucho **1 MiB** (1 048 576 bytes): `TrackerDb::from_json` rechaza un documento más largo antes
  de leerlo (`tracker JSON larger than 1 MiB`), sea quien sea quien lo llame.
- Solo existen estos campos, en el objeto raíz y en cada firma: un campo desconocido o ausente es
  un error. La raíz y cada firma son objetos JSON: un array con los valores de los campos
  (`[1,"Apache-2.0",[]]`) es un error.
- `format`: entero, exactamente `1`.
- `license`: obligatorio y exactamente `"Apache-2.0"`, la licencia de los datos propios (el código es GPL-3.0-only
  desde el 2026-12-11; los datos siguen con Apache-2.0); así una lista de
  firmas con otra licencia no se puede cargar por error.
- `id`: no vacío, de como mucho 64 bytes, solo `[a-z0-9-]`, único en el fichero. Es lo que aparece en
  `apk.trackers` del informe de `korin scan`.
- Como mucho **256** firmas. Los dos topes son los de la respuesta del analizador (ver «Respuesta del
  analizador»): una firma fuera de ellos haría fallar la respuesta de toda app que la contenga.
- `name`: nombre para la interfaz, no vacío.
- `category`: una de `ads`, `analytics`, `crash`, `marketing`.
- `prefixes`: al menos uno. Cada prefijo es ASCII, de 3 bytes o más, empieza por `L` y acaba en `/`:
  un prefijo de descriptor de tipo DEX con el paquete separado por `/` (`Lcom/facebook/ads/`).
- **Coincidencia.** Una firma se detecta cuando algún descriptor de tipo de algún DEX del APK
  (`Lcom/facebook/ads/AdView;`) empieza, byte a byte y con distinción de mayúsculas, por alguno de
  sus prefijos. Como el prefijo acaba en `/`, `Lcom/adjust/sdk/` no coincide con
  `Lcom/adjust/sdkx/…`. `apk.trackers` lista los `id` detectados, ordenados y sin repetir.

  La búsqueda usa una tabla de todos los prefijos ordenada por bytes: como cada prefijo acaba en
  `/`, los prefijos posibles de un descriptor son sus trozos hasta cada `/`, y cada uno se busca por
  búsqueda binaria. El resultado es el mismo que comparar cada prefijo con cada descriptor (lo
  comprueba una prueba de propiedades), con coste O(descriptores × barras × log prefijos).

## Análisis de una app instalada (`scan::app`)

El análisis de una app (el APK base y sus splits) son **dos pasos**, que la app ejecuta y guarda uno
tras otro, para que el de rastreadores nunca cueste el hash de un archivo (spec del Plan 5b, §5.2):
el veredicto por hash se guarda antes de leer ninguna estructura, y si el segundo paso falla o el
proceso que lo ejecuta muere, el hash sigue ahí. Ningún archivo se carga entero en memoria.

- `korin_core::scan::hash_app_files(paths, hashes, limits, budget)` es el **paso 1**: devuelve un
  `FileResult` por ruta, en el orden de `paths`: `sha256` (o ninguno), `size` (bytes hasheados),
  `known` (el hash está en `hashes`; siempre `false` sin `hashes`) e `issue`. `budget` es el tiempo
  que le queda (como mucho `max_duration`). **Nunca abre un archivo como ZIP.**
- `korin_core::scan::app_trackers(files, trackers, limits, budget)` es el **paso 2**, sobre
  lectores (`Read + Seek`; en la app, descriptores leídos con `PositionalFile`). Devuelve un
  `AppTrackers`:
  - `trackers`: los `id` de trackers.json encontrados en cualquier DEX de cualquier archivo,
    ordenados y sin repetir;
  - `issues`: por qué el paso quedó incompleto, en el orden en que aparecen y sin repetir. **Vacía
    significa que se analizaron todos los DEX de todos los archivos;**
  - `dex_bytes_read`: los bytes de DEX descomprimidos que leyó esta llamada (contando el byte de
    sondeo), para que la app los reste de su presupuesto.

En la app, el paso 1 corre en su propio proceso (`nativeHashApp`, desde las rutas) y el paso 2 en el
proceso aislado del analizador (`nativeAnalyzeAppFds`, desde descriptores que la app abrió de solo
lectura); su resultado vuelve como una respuesta que la app valida («Respuesta del analizador»). Las
apps del sistema sin análisis completo solo tienen el paso 1.

**Presupuesto por app, no por llamada** (`AppBudget`; spec del Plan 5b, §5.11). El plazo y el tope de
DEX son **de la app**: una app de muchos splits puede analizarse en varias llamadas, y entre todas
tiene 90 s y 512 MiB de DEX, no 90 s y 512 MiB cada una. La app lleva la cuenta de lo que queda y
lo pasa en cada llamada: `AppBudget { duration, dex_bytes }`. El plazo de la llamada es `duration`
desde que empieza (como mucho `max_duration`) y su tope de DEX es el menor de `dex_bytes` y
`max_total_dex_bytes`; la llamada devuelve `dex_bytes_read` y la app resta eso y el tiempo que pasó.
Con el presupuesto agotado, la llamada no lee nada: `time_limit` (sin tiempo) o `dex_too_large` (sin
bytes de DEX, tras el byte de sondeo).

1. **Hash.** Cada archivo se abre una vez y se lee en trozos de 64 KiB con lecturas posicionales; el
   plazo se comprueba antes de cada trozo. **Se lee hasta la longitud que tenía al abrirlo y no más**
   (más una sola lectura de sondeo de un trozo justo después): un archivo que no deja de crecer no
   alarga la lectura ni se come el plazo de los archivos que van detrás (T1-M2). Un archivo que no es
   un fichero regular o no se puede abrir o leer da `unreadable`; uno de más de `max_file_bytes` (por
   su longitud al abrirlo o por los bytes que el sondeo encuentra detrás, si crece) da `too_large`;
   el plazo da `time_limit`. Un archivo cuyos bytes no son exactamente la longitud que tenía al
   abrirlo (encogió, o el sondeo encuentra más) da `unreadable`.
   Todos dejan el archivo **sin hash**: un hash siempre describe los bytes `0..longitud` que el paso 2
   lee con el mismo descriptor.
2. **Rastreadores.** Para cada archivo:
   - antes de que el lector de ZIP lea nada, se acota el número de registros del directorio central
     con el registro de fin de directorio (la misma comprobación que el recorrido de ZIP hace con los
     archivos anidados, ahora sobre `Read + Seek`); más de `max_entries` da `zip_limit`, y un
     localizador ZIP64 que no apunta a su registro da `not_zip` (ver más abajo);
   - con el mismo registro se acotan también los bytes del directorio central, que el lector de ZIP
     guarda en memoria al abrir el archivo (nombres, campos extra y comentarios de todos los
     registros): más de `max_directory_bytes` da `zip_limit`, sin abrirlo, y también más de
     `max_searched_directory_bytes` de búsqueda del inicio del directorio (ver más abajo). El
     archivo conserva su hash;
   - un archivo que el lector no acepta da `not_zip`; un nombre de entrada repetido, `ambiguous` (el
     lector se queda con una copia y Android puede usar otra), y no se lee ningún DEX de ese archivo;
   - **campo extra «Unicode Path» (0x7075; Rust M1).** El lector de ZIP (zip 9.9.0) sustituye el
     nombre de la cabecera por el de ese campo cuando el CRC del campo coincide con el nombre de la
     cabecera, y Android lo ignora y usa el de la cabecera. Por eso se leen además los registros del
     directorio central (una pasada más, acotada por el mismo tope de bytes, que comprueba el plazo
     antes de cada registro, T1-M4) y, para cada entrada con
     ese campo, se compara el nombre de la cabecera con el de cada campo, coincida o no su CRC. Si
     difieren, la regla de `classes*.dex` se aplica a **todos** los nombres (un DEX con cualquiera de
     ellos se analiza) y el archivo da `ambiguous`, aunque la entrada no sea un DEX con ninguno: los
     lectores no se ponen de acuerdo en qué contiene el archivo. Un campo que repite el nombre de la
     cabecera no es ningún problema;
   - solo se descomprimen las entradas `classes.dex` y `classes<N>.dex` **de primer nivel**, una a
     una (un solo DEX en memoria). Cada una se lee hasta su tope más un byte: el menor de
     `max_dex_bytes`, `max_ratio` veces su tamaño comprimido declarado (con un mínimo de 1 MiB) y lo
     que quede del tope de DEX de la llamada. El tamaño comprimido declarado solo cuenta si cabe en
     el archivo y la suma de los de los DEX no lo supera; si no, `dex_invalid`;
   - pasar el tope da `ratio` si mandaba la ratio, `dex_too_large` si mandaba `max_dex_bytes`, y
     `dex_too_large` también si se agotó el tope de DEX de la llamada, que termina el paso;
   - si no se puede reservar el búfer de un DEX (un espacio de direcciones de 32 bits sin hueco
     contiguo), ese DEX da `dex_too_large` y se sigue con los demás: el proceso no aborta;
   - un DEX que no se puede leer o que no es un DEX válido da `dex_invalid`, y se sigue con los
     demás; también uno con algún descriptor de tipo de más de 4096 bytes o sin terminar, que no se
     lee (auditoría M2): sus demás rastreadores se conservan, pero el paso no es completo;
   - el plazo, que se comprueba antes de cada archivo, de cada registro de la pasada «Unicode Path» y
     de cada entrada, da `time_limit` y termina el paso. Lo único que no lo comprueba es el análisis
     del directorio central dentro del lector de ZIP, que está acotado por `max_directory_bytes` y
     `max_searched_directory_bytes` antes de empezar;
   - un split sin DEX no es ningún problema.

Ninguna entrada hace entrar en pánico al análisis. Los códigos de `ScanIssue::code` son estables:
`unreadable`, `too_large`, `not_zip`, `zip_limit`, `ambiguous`, `dex_invalid`, `dex_too_large`,
`ratio`, `time_limit`.

### Límites (`AppLimits`)

| Campo | Valor por defecto |
|-------|-------------------|
| `max_file_bytes` | 4 GiB por archivo hasheado |
| `max_dex_bytes` | 64 MiB por DEX descomprimido |
| `max_total_dex_bytes` | 512 MiB de DEX como mucho por llamada; el presupuesto de la app (`AppBudget::dex_bytes`) lo reparte entre llamadas |
| `max_entries` | 65 535 registros declarados en el directorio central |
| `max_directory_bytes` | 32 MiB de directorio central (ver abajo) |
| `max_searched_directory_bytes` | 256 KiB buscados para encontrar el directorio, sumados sobre los registros de fin (ver abajo) |
| `max_ratio` | `Limits::default().max_ratio` (100) |
| `max_duration` | 90 s como mucho por llamada; el presupuesto de la app (`AppBudget::duration`) lo reparte entre llamadas. Al vencer en el paso 1, todo archivo sin hash sale con `time_limit` y sin hash |

**Divergencia con `scan::Limits`.** `AppLimits` no reutiliza los límites del análisis de ficheros
(`scan::Limits`: 10 000 entradas, 128 MiB por entrada, 512 MiB en total, tres niveles de
anidamiento) aunque la spec del Plan 5a (§7) diga que los límites «salen de las constantes de
`scan::Limits`». Solo `max_ratio` sale de ahí. El resto es propio de una app instalada: los APK de
juegos pesan varios GiB y solo se hashean (en streaming), el directorio central de un APK grande
puede tener decenas de miles de entradas, solo se descomprimen DEX (no hay anidamiento) y hay un
plazo por app. Cambiar `scan::Limits` no cambia el análisis de apps.

**Tope del directorio central (Tarea 17, I1 de la auditoría Rust).** El lector de ZIP (zip 9.9.0)
lee al abrir el archivo todos los registros del directorio central y los guarda en memoria; cada uno
puede llevar hasta 64 KiB de nombre, otros tantos de campos extra y de comentario, así que sin tope
la memoria crece con el tamaño del archivo (medido en la auditoría: 205 MB de pico con un APK de
376 MB). El lector lee el número de registros declarado uno tras otro desde donde empieza el
directorio, hasta el final del archivo si hace falta, **sea cual sea el tamaño de directorio que
declara el registro de fin**; por eso lo que se mide no es ese campo sino los bytes desde el primer
punto donde el lector puede empezar a leer hasta el final del archivo (el directorio, su registro de
fin y el comentario). Si el tamaño declarado no lleva a un registro, el lector busca el primero a
partir del desplazamiento declarado y guarda la posición de cada firma que encuentra (medido:
128 MiB para 32 MiB de firmas); esos bytes cuentan cuatro veces. Un APK real no se acerca al tope: uno
con 65 535 entradas de nombres de recurso de 73 bytes ocupa, entero, unos 14,5 MB. Con este tope el
pico de memoria de abrir el ZIP está acotado y no depende del tamaño del archivo: **unos 80 MB en el
peor caso**, porque los picos del lector se suman (la caché de firmas de una búsqueda fallida sigue
viva mientras se leen los registros de otro registro de fin; revisión de 17c-A, M3).

**Tope de la búsqueda del directorio (Tarea 17, revisión de 17c-A, I1).** Esa caché de firmas dura
mientras el lector prueba un registro de fin tras otro, y cada firma nueva se inserta en orden dentro
de un vector: si un registro de fin anterior busca desde más atrás, cada firma suya se inserta delante
de todas las ya guardadas, y el tiempo crece con el cuadrado de los bytes buscados (medido: 0,8 s con
512 KiB de firmas, 375 s con 8 MiB, fuera del plazo de 90 s, porque el plazo no se comprueba dentro de
esa llamada). Por eso `max_searched_directory_bytes` acota **la suma, sobre todos los registros de fin
que el lector puede probar, de los bytes que buscaría** (de `cd_offset` al registro); un rango que
dos registros comparten cuenta dos veces, lo que solo sobreestima. Un directorio pegado a su registro
de fin no es una búsqueda (el lector lo encuentra con una sola lectura) y no cuenta: todo APK firmado
con el esquema v2 o posterior lo tiene así. Con el tope por defecto, el peor archivo que se deja
abrir tarda entre 152 y 197 ms medidos en x86_64. **Coste conocido:** un archivo que necesita una búsqueda
larga (datos antepuestos, desplazamientos erróneos) sale `zip_limit`, es decir, análisis incompleto,
con su hash comprobado igualmente; Android no instalaría la mayoría de esos archivos.

**ZIP64 con el localizador desplazado.** Si el localizador ZIP64 no apunta a su registro, el lector
de ZIP (zip 9.9.0) recorre el archivo entero buscando uno: guarda la posición de cada firma
`PK\x06\x06` que encuentra y hace dos `seek` por cada una, sin plazo y sin tope de memoria (medido:
unos 40 MB y 0,4 s por MiB de firmas). Un APK bien formado nunca lo necesita, porque Android lee el
registro donde dice el localizador. Por eso la comprobación previa **rechaza ese archivo con
`not_zip` antes de que el lector lo abra**, sin recorrerlo. El recorrido de ZIP hace lo mismo en
todos los niveles, también en los anidados (`zip64_locator`; ver «Recorrido de ZIP»).

**Lecturas posicionales (`PositionalFile`).** `PositionalFile::new(file)` acepta un `File` solo si
`fstat` dice que es un fichero regular (si no, `InvalidInput`, que el análisis da como `unreadable`) y
fija su longitud en ese momento. Lee con `pread` (`FileExt::read_at`) desde un cursor propio: el
desplazamiento del descriptor, que comparten todas sus copias (en la app, también el otro lado de una
llamada Binder), **nunca se usa ni se mueve**. Leer más allá de la longitud fijada es fin de archivo,
así que lo que se añade después no se ve; un archivo que encoge por debajo de ella da un error
(`UnexpectedEof`), nunca una lectura corta tomada por su final.

**Un solo `open` por archivo y paso.** `hash_app_files` abre cada ruta una vez. En Linux y Android
la apertura es no bloqueante (`O_NONBLOCK`, con rustix), así que una FIFO no detiene el análisis; el
descriptor solo se acepta si `fstat` dice que es un fichero regular, y después se le quita
`O_NONBLOCK`. En otros sistemas (la CLI fuera de Linux) la apertura es la normal, que una FIFO puede
bloquear. El paso 2 lee los descriptores que le da la app, también a través de `PositionalFile`:
dentro de una llamada, lo que se añade después de abrirlos no se lee, y si un archivo encoge, ese
archivo da `unreadable`. Los dos pasos abren el archivo por separado (la app lo vuelve a abrir para
el analizador), así que un archivo cambiado entre los dos puede tener rastreadores de otra versión
que su hash; el veredicto por hash no depende de ellos.

## Recorrido de ZIP (`scan::archive`)

`korin_core::scan::walk_zip_reader(r, nombre, limits, top, deadline, visit)` recorre un ZIP desde un
lector (`Read + Seek`; el nivel superior se lee con búfer a través de él, **sin cargarlo entero**) y
los ZIP anidados en memoria. `walk_zip(bytes, nombre, limits, visit)` es el mismo recorrido sobre un
archivo en memoria, para `korin scan` (ver abajo lo que cambia). Ninguna entrada hace entrar en
pánico al recorrido. Devuelve un `Walk`:

- `entries`: las entradas leídas enteras, con su ruta `exterior!/interior!/nombre`, su tamaño real y
  su SHA-256; `unrecorded`: las de nombre o ruta demasiado largos (hasheadas, no visitadas);
- `issues`: **por qué el recorrido quedó incompleto**, sin repetir; `incomplete` es siempre
  `!issues.is_empty()`: toda causa tiene su motivo y ningún límite deja un «completo» en silencio.

`visit` recibe cada entrada registrada, su contenido y sus nombres (`EntryNames`: `shown`, el que da el
lector de ZIP y el de la ruta; `raw`, el de la cabecera, que usa Android; `unicode`, los de los campos
«Unicode Path»; `differ`, si alguno difiere del de la cabecera).

**Límites.** `Limits` (profundidad, entradas, total descomprimido, tamaño de entrada anidada, ratio) y
`TopLevel` (spec del Plan 5b, N4): `max_entry` es el tope de una entrada de **primer nivel**;
`Limits::max_entry_size` es el de las anidadas, nunca más de 32 MiB. `max_directory_bytes` y
`max_searched_directory_bytes` acotan el directorio central **antes de que el lector de ZIP lo
analice**, con la misma cuenta que el análisis de apps (ver «Tope del directorio central» y «Tope de
la búsqueda del directorio»), en **todos los niveles**: en los anidados, como mucho 32 MiB y 256 KiB.
`TopLevel::default()` es 128 MiB por entrada, 32 MiB de directorio y 256 KiB de búsqueda.

**Plazo.** `deadline` (el trait `Deadline`; el reloj de `scan::app` lo implementa) se comprueba antes
de cada nivel, antes de cada registro de la pasada «Unicode Path», antes de cada entrada y antes de
cada bloque de 64 KiB que se descomprime de una entrada. Al vencer, el recorrido **para** y da
`time_limit`; lo ya recorrido se conserva. El análisis del directorio dentro del lector de ZIP no
comprueba el plazo: está acotado antes por los dos topes del directorio.

**Motivos** (`WalkIssue`, con su `code()` estable):

| Motivo | Código | Causa |
|--------|--------|-------|
| `Depth` | `depth` | Un ZIP anidado más hondo que `max_depth`. |
| `Entries` | `entries` | Más entradas que `max_entries` (el recorrido para), o un ZIP anidado cuyo directorio declara más de las que quedan (no se abre). |
| `Total` | `total` | Se agotó `max_total_uncompressed`; el recorrido para. |
| `EntrySize` | `entry_size` | Una entrada mayor que su tope (`TopLevel::max_entry` arriba, `max_entry_size` y 32 MiB anidada), o sin memoria para leerla. |
| `Ratio` | `ratio` | Una entrada que pasa `max_ratio` veces su tamaño comprimido (mínimo 1 MiB). |
| `Directory` | `directory` | Un directorio central por encima de su tope de bytes, de búsqueda o de memoria. |
| `Zip64Locator` | `zip64_locator` | Un localizador ZIP64 que no apunta a su registro, en cualquier nivel. |
| `Unreadable` | `unreadable` | No es un ZIP que el lector acepte, o una entrada no se puede leer: cifrada, método no admitido, cabecera o nombre ilegibles, tamaños declarados fuera del archivo, error de lectura; o la cabecera local de una entrada no coincide con su registro del directorio central, o hay entradas locales que el directorio no nombra (ver abajo). |
| `TimeLimit` | `time_limit` | Venció el plazo; el recorrido para. |
| `UnicodePath` | `unicode_path` | Los lectores no coinciden en el nombre de una entrada: un campo «Unicode Path» la nombra de otro modo que su cabecera (Rust M1), o la cabecera local de otro modo que el directorio central. |
| `Duplicates` | `duplicates` | Un ZIP repite un nombre de entrada (en el primer nivel, además, `top_level_duplicates`). |
| `NameTooLong` | `name_too_long` | Un nombre o una ruta demasiado largos para registrarlos (van a `unrecorded`). |

**«Unicode Path» en el recorrido.** Como en el análisis de apps, se leen los registros del directorio
central de cada nivel y se comparan los nombres. Si difieren, la entrada se recorre igual, el visitante
recibe los dos nombres y el recorrido da `unicode_path`. Los nombres se comparan **antes** de decidir
si la entrada es una carpeta: el lector de ZIP lo decide por el nombre que muestra, que puede ser el del
campo, así que una entrada solo se salta como carpeta si **todos** sus nombres acaban en `/` (Android
solo toma `/` por carpeta; un nombre acabado en `\` es un archivo) **y** no tiene datos (tamaño
comprimido y descomprimido 0); si no, se lee y se hashea como el archivo que ve otro lector. Además, si
el nombre de la cabecera local difiere del del registro del directorio central (un lector en flujo,
como `ZipInputStream`, usa el local), el recorrido da `unicode_path`; las reglas de nombre no se aplican
a ese nombre local.

**Cabecera local y directorio central (revisión de la Tarea 9, o1).** Un lector en flujo sigue las
cabeceras locales; el recorrido lee los datos donde dice el directorio central. Para que los dos no
lean cosas distintas, de cada entrada (también de las carpetas) se comprueba que la cabecera local
coincide con su registro del directorio en el indicador de descriptor de datos (bit 3), el método
(guardado o deflate), el CRC y los dos tamaños (los de 64 bits del campo ZIP64 si la cabecera dice
0xFFFFFFFF). Con descriptor de datos, la cabecera puede llevar ceros, y se lee el descriptor que sigue
a los datos (con o sin firma `PK\x07\x08`, tamaños de 4 u 8 bytes) y debe coincidir con el
directorio. Si algo no coincide, el recorrido da `unreadable` y la entrada se lee igual. Así, una
«carpeta» `d/` con tamaños 0 en el directorio y datos en su cabecera local ya no deja un recorrido
completo. Cada cabecera se lee con un desplazamiento relativo a la posición actual (r2-m1): un lector
con búfer reutiliza su búfer en cabeceras seguidas, en vez de rellenar 8 KiB por entrada.

**Entradas locales que el directorio no nombra (revisión de la Tarea 10, I1).** Un lector en flujo
extrae, en orden, todas las entradas locales que encuentra desde el principio, también las que ningún
registro del directorio nombra. Por eso, tras recorrer un nivel, sus entradas locales, ordenadas por
posición, deben ir seguidas sin hueco: cada una acaba (datos y, con bit 3, descriptor) justo donde
empieza la siguiente. Además, lo que hay antes de la primera no puede empezar por `PK\x03\x04` (un ZIP
pegado delante de otro), y tras la última no puede haber otra cabecera local (sí el bloque de firma de
un APK u otros datos). Entre medias, delante de la primera y tras la última solo se admiten las
«entradas virtuales» de zipflinger (el escritor del Android Gradle Plugin, revisión de la Tarea 10, I4):
cabeceras locales sin nombre, sin indicadores, método 0, CRC 0 y tamaños 0, cuyo campo extra rellena el
hueco que deja una compilación incremental; un lector en flujo las lee como entradas vacías sin nombre.
Una cadena de ellas debe acabar justo donde empieza la entrada siguiente (o, delante de la primera y
tras la última, en algo que no sea otra cabecera local). Si no, el recorrido da `unreadable`. Se leen 4
bytes al principio y tras la última entrada, y 30 por entrada virtual, hasta 65 536 por nivel (más da
`unreadable`), mirando el plazo cada 256 (si vence, `time_limit`); no se busca nada. Un archivo con nombres repetidos ya da `duplicate_names` y no se
comprueba (el lector de ZIP guarda un solo registro por nombre).

**ZIP detrás de otros datos (revisión de la Tarea 9, o3).** Una entrada se recorre como ZIP anidado si
empieza por `PK\x03\x04` **o si en sus últimos 66 KiB hay un registro de fin** cuyo comentario cabe
en ella (un ZIP con datos antepuestos, como un autoextraíble, que abre `java.util.zip.ZipFile`) y que
un lector puede abrir (revisión de la Tarea 10, m4): describe un ZIP vacío, necesita ZIP64, tiene un
localizador ZIP64 (`PK\x06\x07`) justo delante (revisión de la Tarea 10, I3: el directorio está
entonces antes del registro de fin ZIP64, quizá con desplazamientos relativos; decide el recorrido), o
hay una firma de registro del directorio (`PK\x01\x02`) donde dice su desplazamiento o justo antes
del registro de fin según el tamaño del directorio. Si leer esa firma falla, se intenta igual. Un registro
de fin que no apunta a ningún directorio no lo abre ningún lector y no esconde nada: los bytes son
datos sin más. Si un ZIP así no se puede abrir, el recorrido da su motivo (`unreadable`,
`zip64_locator`, `directory`), nunca un completo. `korin scan` (`scan_bytes`) y `scan::file` aplican
lo mismo al archivo de primer nivel. Coste conocido: un recurso que por casualidad acaba como un
registro de fin que apunta a una firma de directorio deja el análisis incompleto. En `scan_bytes` (y `korin scan`), las reglas de
nombre (doble extensión, `.apk`, `classes*.dex` de primer nivel, `vbaProject.bin`) se aplican a
**todos** los nombres; el hallazgo lleva la ruta del nombre que da el lector.

**`walk_zip` y `korin scan`.** `walk_zip` no tiene plazo, su tope de entrada de primer nivel es
`Limits::max_entry_size` (128 MiB por defecto, como siempre en `korin scan`) y los topes del
directorio son los de `TopLevel::default()` (32 MiB y 256 KiB) **también en el nivel superior**: ningún
archivo puede llevar al lector de ZIP a su búsqueda lenta, tampoco desde `korin scan`. Un archivo que
antes se abría tras una búsqueda larga (datos antepuestos, desplazamientos erróneos) sale ahora
incompleto, con `directory`. El localizador ZIP64 desplazado se rechaza en todos los niveles.

## Análisis de archivos (`scan::file`)

`korin_core::scan::analyze_file(r, size, trackers, limits, deadline)` analiza un archivo **desde un
lector** (`Read + Seek`; en la app, el descriptor de solo lectura que recibe el proceso aislado
`:analyzer`), sin cargarlo entero en memoria (spec del Plan 5b, §5.3). Lee solo los primeros `size`
bytes: lo que se añada después no se ve, y un lector que se acaba antes de `size` da `unreadable`
(nunca se toma por un archivo más corto). **No calcula el hash del archivo entero** (eso lo hace la app)
y **nunca inventa un hash**: una entrada que no se leyó entera no aparece en `entries`, y su motivo
está en `issues`. Ninguna entrada lo hace entrar en pánico. Devuelve un `FileAnalysis`:

- `format`: `zip`, `apk` (ZIP con `AndroidManifest.xml` de primer nivel), `officeopenxml` (ZIP con
  `[Content_Types].xml` de primer nivel), `pdf`, `elf`, `pe`, `rar`, `sevenzip`, `gzip`, `tar`
  (`ustar` en el byte 257), `ole2` (`D0CF11E0A1B11AE1`) u `other`, por sus primeros bytes; salvo
  `apk`, que gana a todos: un ZIP con manifiesto de primer nivel detrás de otros datos es un APK (el
  instalador encuentra el ZIP por su registro de fin), y `apk` viene con el formato `apk` y solo con
  él (revisión de la Tarea 11, m1). `image`, `video`, `sound` y `font` solo los dice el análisis por páginas
  (`scan::media`, una lista cerrada de firmas, cada una comprobada con el campo que la sigue);
- `findings`: `{code, path}` con los códigos de «Códigos de hallazgos»; `path` es la ruta interna
  (`a.zip!/b/c`, sin el nombre del archivo) y `""` es el propio archivo [N5]. En el orden de las
  entradas y, dentro de una entrada, en el de la tabla; como mucho 1000 (`findings_cap`);
- `entries`: `(ruta interna, SHA-256)` de cada entrada leída entera, también las de nombre demasiado
  largo (con la ruta recortada que termina en `…`);
- `apk`: los datos de un APK de primer nivel (ver abajo);
- `issues`: los códigos de «Códigos de `issues`», en el orden en que aparecen y sin repetir. **Vacía
  significa análisis completo.**

**Límites (`FileLimits`, spec §5.11).** `max_structure_bytes` 256 MiB: un archivo mayor da
`structure_too_large` **sin leer nada**. `walk`: profundidad 3, 10 000 entradas, 512 MiB
descomprimidos, 32 MiB por entrada anidada, ratio 100. `top`: 64 MiB por entrada de primer nivel,
32 MiB de directorio central y 256 KiB de búsqueda. `max_dex_bytes` 64 MiB y `max_total_dex_bytes`
512 MiB. `max_duration` 60 s, que se suma al `deadline` de quien llama (el primero que venza).

**Plazo.** `deadline` (el trait `Deadline`; en las pruebas y el fuzz, un contador) se comprueba al
empezar, en cada bloque de 64 KiB de un PDF y donde lo comprueba el recorrido de ZIP y el paso de
rastreadores. Al vencer: `time_limit`, el análisis para y se conserva lo ya visto.

**Qué se hace con cada formato.**

- **PDF** (tiene la cabecera `%PDF-` en sus primeros 1024 bytes, donde la aceptan los lectores, no
  solo en el byte 0; auditoría M1): la regla de JavaScript de `korin scan` (un nombre `/JavaScript…`,
  o `/JS` seguido de un delimitador o del final, **con sus escapes `#xx` decodificados**, como los
  leen los lectores: `/J#61vaScript` y `/#4A#53` cuentan) **en flujo**: se lee en bloques de 64 KiB y
  los últimos 35 bytes de cada bloque se vuelven a mirar con el siguiente, así que un nombre partido
  por el borde de un bloque se encuentra. Un `/JS` dentro de un flujo comprimido no se ve (spec §2:
  un límite que se dice, no un motivo de incompleto). La misma regla vale para una entrada de un
  comprimido y para `korin scan`.
- **Solo por hash** (RAR, 7z, gzip, tar, OLE2): `hash_only_format`, tanto el archivo mismo como
  una entrada de un ZIP, APK u Office Open XML a cualquier profundidad (su contenido no se lee;
  auditoría F2). `korin scan` marca `incomplete` en los mismos casos. Lo mismo, con el formato `other`,
  para los demás comprimidos, paquetes e imágenes que el motor reconoce pero no abre (revisión del motor
  I2, N4):
  - comprimidos: bzip2, xz, zstd (también sus tramas saltables), lz4, compress (`.Z`), pack, lzip, lzma,
    lzop, snappy en tramas;
  - archivos y paquetes: CAB (también InstallShield), ar/deb, cpio (texto y binario), xar/pkg, ARJ,
    LHA/LZH, ACE, ZPAQ, Zoo, ARC, StuffIt, RAR anterior a 1.5, tar v7 sin `ustar` (por la suma de su
    cabecera), RPM, WIM, copia de `adb backup`;
  - imágenes: ISO 9660 o UDF (su identificador en los sectores 16 a 18), qcow2, VHD (su pie al final,
    o su copia al principio en los dinámicos), VHDX, VMDK disperso, DMG (bloque `koly` en los últimos
    512 bytes), ext2/3/4, EROFS, F2FS, SquashFS, cramfs, romfs; discos con tabla de particiones GPT
    (`EFI PART` en el byte 512) o MBR; FAT, exFAT, NTFS, XFS, APFS, HFS+ y HFSX por su primer sector o su
    superbloque; un volumen cifrado con LUKS; y de Android: imagen dispersa
    (`sparse`), imagen de arranque (`ANDROID!`, `VNDRBOOT`) y `payload.bin` de OTA (`CrAU`).

  Las firmas cortas o de texto (bzip2, lzip, xar, cpio, LHA, SquashFS, Zoo, ARC…) se comprueban con su
  cabecera (revisión N3), para que un texto que empieza por las mismas letras siga completo; también
  StuffIt 5 (toda la línea de firma y luego una cabecera binaria) y la imagen de arranque `ANDROID!`
  (tamaño del núcleo y, o bien un tamaño de página potencia de dos de 2 a 64 KiB en el byte 36, sea
  cual sea el valor del byte 40 (versiones 0 a 2, y las antiguas de Qualcomm con `dt_size` ahí), o bien
  la versión 3 o 4 con su tamaño de cabecera; revisiones R3 y N2). En los discos, un MBR cuenta si acaba en
  `55 AA` y su tabla es coherente (estado 0 o 0x80, como mucho una partición activa, al menos una entrada con
  tipo, todas las que lo tienen con inicio y tamaño, y las vacías todas a cero); FAT, exFAT y NTFS, por su texto
  fijo en un sector que empieza por un salto o acaba en `55 AA`; LUKS y HFS+, con su versión; XFS y APFS, con
  un tamaño de bloque posible. Un cpio binario cuyo primer nombre acaba más allá de los primeros 4 KiB cuenta como cpio
  igual en el análisis de archivo y en `korin scan` (revisión R2). Las firmas que no están al principio
  se aceptan con un falso positivo pequeño y que solo deja el resultado parcial, nunca completo: el
  número `0xEF53` de ext2/3/4 en el byte 0x438 con su nivel de revisión hasta 6 coincide por azar en
  unos 2⁻¹⁶ de los archivos binarios de más de 1 KiB que no lo son. **La lista no es cerrada**: el contenido de un
  contenedor que el motor no reconoce no se lee; la nota del resultado lo dice. Lo que el motor sí analiza es ZIP
  (con APK y Office Open XML), PDF, ELF, PE y bytes sin contenedor.
- **ZIP, APK, Office Open XML**: un ZIP se reconoce por su cabecera local al principio **o por su
  registro de fin** en los últimos 66 KiB (un ZIP detrás de otros datos, como un autoextraíble, que
  `java.util.zip.ZipFile` abre; revisión de la Tarea 9, o3), sea cual sea el formato de sus primeros
  bytes. Se recorre con `walk_zip_reader` (ver «Recorrido de ZIP») con `walk` y `top`; un archivo que
  acaba como un ZIP pero no se abre da `unreadable` (o `zip64_locator`, `directory`). Las reglas se
  aplican a cada entrada, **con todos sus nombres** (el de la cabecera, el que da el lector y los de
  «Unicode Path»): doble extensión y caracteres de dirección (`double_extension`,
  `misleading_name` [N20]), `vbaProject.bin` (`office_macro`), `.apk` o ZIP anidado con
  `AndroidManifest.xml` cuando el archivo no es un APK (`embedded_apk`), ELF o PE
  (`embedded_executable`; en un APK de primer nivel ni PE ni `lib/<abi>/*.so`) y JavaScript en un PDF
  (`pdf_javascript`, sobre la entrada en memoria). Los motivos del recorrido pasan a `issues` con su
  código (`duplicates` del recorrido es aquí `duplicate_names`).
- **ELF, PE y lo demás**: sin estructura que recorrer (salvo un ZIP detrás); ningún motivo, salvo
  que en sus bytes haya una cabecera local de ZIP verosímil (`PK\x03\x04`, versión ≤ 6.3, un método
  conocido y un nombre de 1 a 4096 bytes): un ZIP cuyo registro de fin no está en los últimos 64 KiB
  no se recorre, pero algún lector lo puede abrir por sus cabeceras locales, así que da `unreadable`
  (auditoría M5). Lo mismo vale para una entrada que no se recorre como ZIP, y `korin scan` marca
  `incomplete`. Se lee en bloques de 64 KiB con el plazo comprobado antes de cada uno.
  Una cabecera verosímil solo cuenta si además lo confirma lo que la rodea.
  Antes de esto, el código máquina que compara con `0x04034b50` (cuatro casos
  en la propia `libkorin_jni.so` x86-64) dejaba como no analizados el APK del proyecto y su biblioteca.
  La confirmación pide dos cosas:
  - su nombre está entero en los bytes y es un nombre: sin NUL ni otros bytes de control;
  - donde sus propios tamaños dicen que acaban sus datos hay un registro de ZIP (`PK` con 3/4, 7/8,
    1/2, 5/6, 6/6, 6/7, 5/5 o 6/8) o el final de los bytes. Con tamaños ZIP64, se toman los del campo
    extra; si no están, la cabecera cuenta como ZIP.

  Con el indicador de descriptor (bit 3) y tamaño 0, como escribe un escritor en flujo
  (`ZipOutputStream` de Java, el `zip` de Rust, Info-ZIP a una tubería), el descriptor se busca tras
  los datos. Vale de dos formas:
  - `PK\x07\x08` con un tamaño comprimido (de 4 u 8 bytes) igual a la distancia desde el inicio de los
    datos, que un lector en flujo toma como el fin de la entrada;
  - el mismo descriptor sin firma, seguido de un registro o del final.

  La salida de un escritor lo cumple si los nombres no llevan bytes de control: APPNOTE 4.3.9 pone el descriptor justo detrás de los
  datos comprimidos.

  Coste (revisión 6 I1). Cada búsqueda tiene un presupuesto de bytes: 8 veces el tamaño de lo que se
  examina más 128 KiB, que caben la cabecera más larga, con su nombre y su campo extra. Lo paga, antes
  de leerlo, cada candidato: 30 bytes de cabecera, y después su nombre y su campo extra según las
  longitudes que declara. También lo pagan cada bloque leído por la búsqueda de un descriptor (entero,
  con sus 24 bytes de margen) y los 4 bytes de cada registro que se mira detrás de unos datos
  (revisión 7 n1). Si se agota, la cabecera cuenta como ZIP (nunca «limpio»). Como todo se paga antes
  de leerlo, lo que leen las confirmaciones, además de una pasada sobre los bytes, es como mucho
  `8 × tamaño + 128 KiB`, exactamente.

  Qué acota cada camino (revisión 6 m4):
  - Lector (el archivo de primer nivel en `analyze_file`): el plazo se comprueba antes de cada bloque
    de 64 KiB del recorrido y antes de cada bloque de la búsqueda de un descriptor. Si vence, da
    `time_limit`.
  - En memoria (cada entrada de un comprimido, y `scan_bytes` para `korin scan`): no hay plazo, solo el
    presupuesto. Lo leído es como mucho una pasada más `8 × tamaño + 128 KiB`. El
    recorrido de un comprimido comprueba el plazo entre una entrada y la siguiente.

  **Límite declarado**: no se marca todo ZIP sin registro de fin (revisión 6 m3). Android no abre esos archivos como
  ZIP: `java.util.zip.ZipFile` necesita el registro de fin y `ZipInputStream` solo lee cabeceras seguidas desde el
  principio.

**APK de primer nivel.** `apk` lleva `package`, `permissions`, `accessibility_service` (un `service`
cuyo `android:permission` es `BIND_ACCESSIBILITY_SERVICE`), `notification_listener`
(`BIND_NOTIFICATION_LISTENER_SERVICE`), `device_admin` (un `receiver` con `BIND_DEVICE_ADMIN`),
`launcher` (alguna `activity` o `activity-alias` habilitada que Android adjunta a la `<application>`,
con un `intent-filter` que Android le adjunta y que tiene la acción `MAIN` y la categoría `LAUNCHER`;
`null` si el manifiesto no se leyó entero, o, con el motivo `launcher_unknown`, si algo que solo el
dispositivo resuelve decide si lo hay; `null` nunca significa «no oculta») y `trackers`. El manifiesto se
analiza en cuanto se recorre su entrada, sin copiarlo; uno repetido, ilegible, cortado o sin paquete da
`manifest`, y sus datos quedan desconocidos (`launcher` `null`). Los rastreadores salen del **paso de
rastreadores de las apps** (`scan::app`) sobre los mismos bytes: los `classes*.dex` de primer nivel,
uno a uno, con `max_dex_bytes`, `max_total_dex_bytes`, la ratio y el plazo; sus motivos pasan a
`dex_invalid`, `dex_too_large`, `ratio`, `time_limit`, `directory` o `unreadable`. Un DEX solo
anidado no es de la app.

**`AndroidManifest.xml` ampliado (`ManifestInfo`).** Los permisos de `service`, `receiver` y
`<application>` se leen **en el peor caso** (revisión del motor R1; más de lo que lee Android, nunca
menos): cuenta todo atributo que podría ser `android:permission`, por su id de recurso (0x01010006) o
por su nombre `permission` en cualquier espacio de nombres y con cualquier id. Se compara el valor
tipado (`getNonConfigurationString`): una cadena se compara; nulo o un número no nombra ningún permiso;
una referencia (`@string/p`, que solo el dispositivo resuelve), un atributo u otro tipo deja el
manifiesto `truncated` (revisión I1). Android da a un `service` o `receiver` sin permiso propio (o con
`@null`) el de la `<application>` que toma (revisión N1); cuál toma y si lee el permiso propio dependen
del árbol y del orden de los atributos, así que el motor no modela esa elección: los permisos BIND de
**cualquier** `<application>` del manifiesto cuentan para **todos** los `service` y `receiver`, tengan
o no permiso propio. Una capacidad de más es aceptable; una de menos, no. Lo ambiguo deja además el
manifiesto `truncated`: varios atributos que podrían ser el permiso en un mismo elemento, o más de una
`<application>` cuando alguna tiene permiso.
Lo mismo vale para la estructura de trozos (revisión del motor N1 de la ronda 4): Android toma el
último *pool* de cadenas y el último mapa de recursos antes del primer nodo y salta los que vienen
después, y el motor no copia esa elección. Todo manifiesto que no tenga la estructura canónica de aapt2
queda `truncated`: cabecera de archivo de 8 bytes, un solo *pool* y como primer trozo (cabecera de 28),
como mucho un mapa de recursos justo detrás (cabecera de 8), y después solo nodos XML (0x0100 a 0x0104)
con cabecera de 16. Así, un segundo *pool* o mapa, uno que llega tras los nodos, un tipo de trozo
desconocido o una cabecera de otro tamaño no pueden ocultar un permiso, un paquete ni un lanzador.
Las cadenas siguen la misma regla (revisión S1 de la ronda 5): una cadena del *pool* solo se lee en la
forma exacta en que la escribe aapt2. Si no, el manifiesto queda `truncated` y `launcher` es `null`
(aunque se haya visto un lanzador). Se exige lo siguiente:
- los desplazamientos acaban donde empiezan las cadenas, y las cadenas acaban donde empiezan los estilos
  (o al final del trozo si no hay estilos);
- cada cadena está dentro de esa zona, con sus longitudes en la forma mínima, el terminador justo en la
  longitud declarada y ningún NUL antes;
- en UTF-8, codificación estricta (sin formas largas ni sustitutos) y una longitud UTF-16 que coincide;
- en UTF-16, un desplazamiento par y ningún sustituto suelto;
- entre todas las cadenas no ocupan más bytes que la zona de cadenas.

También queda `truncated` todo nodo que nombre una cadena que el *pool* no tiene: el espacio de nombres
o el nombre de un elemento; el espacio de nombres, el nombre, el valor crudo o el valor de cadena de un
atributo; el prefijo o la URI de un espacio de nombres. Lo que escribe aapt2 (probado con 9.5.3, *pools*
UTF-16 y UTF-8 con texto no ASCII) sigue completo.
Para el lanzador, el `name` de
`action` y `category` se lee como lo lee Android en un `intent-filter`
(`getAttributeValue(ANDROID, "name")`; revisión de la Tarea 10, I8): el **primer** atributo con espacio
de nombres `android` y nombre `name`, no por id de recurso, y su cadena cruda (`rawValue`), no el dato
tipado; sin cadena cruda el nombre es nulo y no cuenta. Un filtro con hijos `<data>` directos cuenta como Android
lo compara con la intención del lanzador, que no tiene tipo ni datos (`IntentFilter.matchData`;
revisión de la Tarea 10, I6): no la acepta si algún `<data>` tiene `mimeType`, ni si tiene esquemas
(`scheme`) y ninguno está vacío, ni si hay un esquema vacío y también un `host`; un `<data>` solo con
`host` o rutas, sin esquema ni tipo, sí la acepta. Esos atributos se leen por id de recurso
(0x01010026, 0x01010027, 0x01010028) o, sin id, por espacio de nombres y nombre; un valor que no es
una cadena (una referencia) o un `<data>` ilegible deja ese lanzador desconocido, como un
`android:enabled` sin resolver; un `<data android:mimeGroup>` también, porque sus tipos se añaden
en tiempo de ejecución (revisión de la Tarea 10, ronda 4, q2).

Solo cuenta lo que Android lee, y el recorrido copia la forma de sus bucles de análisis
(`ParsingPackageUtils.parseBaseApkTags`, `parseBaseApplication`, `ParsedActivityUtils` y
`ParsedIntentInfoUtils.parseIntentInfo`; revisión de la Tarea 10, I2, m3 y ronda 4, I7 y q1). Cada
bucle mira las etiquetas de inicio de su subárbol: una etiqueta que el bucle conoce y procesa sin
leer sus hijos (`meta-data`, `property`, `action`, `category`, `data`…) deja que el mismo bucle vea
sus hijos; una etiqueta desconocida, o una que consume sus hijos con su propio bucle (`service`,
`receiver`, `provider`, `uses-permission`, `queries`…), oculta su subárbol. Así, en el `<manifest>`
raíz la `<application>` es la primera que su bucle encuentra (también bajo `uses-feature` u otra
etiqueta que no lee hijos; las siguientes se ignoran); en ella cuentan las `activity` y
`activity-alias` también bajo `meta-data`, `property`, `uses-library` y similares; en la actividad,
los `intent-filter` también bajo `meta-data`, `property` o (no en un alias) `layout`; y en el
filtro, `action`, `category` y `data` a cualquier profundidad salvo bajo una etiqueta desconocida
(un `<data scheme>` dentro de una `category` o de otro `<data>` cuenta). Lo que el dispositivo decide
deja el lanzador desconocido (`None` sin motivo `manifest`): `android:featureFlag` (con la bandera
apagada Android salta ese elemento sin saltar sus hijos) en un elemento del camino del lanzador
(`application`, `activity`, `activity-alias`, `intent-filter`, `action`, `category`, `data`) o en uno
cuyo subárbol se salta y que contiene alguno de ellos (revisión de la Tarea 10, I9; en otro, como un
`meta-data` o un `uses-feature`, no cambia nada), una
`<application>` bajo una etiqueta cuyo bucle depende del dispositivo (`permission`, `uses-sdk`,
`instrumentation`…) y una actividad bajo `uses-static-library` (Android la consume según el
`targetSdk`). Una actividad, alias o aplicación con `android:enabled` falso no muestra icono y no
cuenta: `android:enabled` se lee por id de recurso (0x0101000e) como lo lee `TypedArray.getBoolean`
(un número o booleano distinto de 0, o la cadena `1`, `true` o `TRUE`, es verdadero; cualquier otro
número, booleano o cadena es falso). Una referencia a un recurso (`@bool/…`), en la actividad o en
`<application>`, u otro valor que solo el dispositivo resuelve, deja ese lanzador **desconocido**
(revisión de la Tarea 10, I5): `launcher` es `Some(true)` si además hay un lanzador seguro, y si no
`None`, sin motivo `manifest` (el manifiesto se leyó entero; solo ese dato queda sin saber, como en una
app instalada). `launcher` es `Some(true)` si se encontró uno seguro, `Some(false)` si se
leyó todo el manifiesto sin encontrar ninguno (ni seguro ni desconocido) y `None` si el análisis se
cortó (`truncated`) o algo de lo anterior dejó el lanzador desconocido. En el análisis de un archivo
(`scan::file`), un `None` con el manifiesto leído entero añade el motivo `launcher_unknown`: el
resultado es parcial, nunca un resultado completo que calla un lanzador desconocido (revisión de la
Tarea 10, I9).

**Gancho de prueba** (solo con `test-hooks`, ver «Respuesta del analizador»). Un archivo que empieza
por `egtkorin-test-hook:crash` (en mayúsculas o minúsculas; en la biblioteca la marca está en
minúsculas, como la busca android.yml) aborta el proceso; `…:hang` se queda dormido para siempre; `…:probe`
intenta abrir `/data/user/0/io.github.egt17baa.egtkorin/files`, la cuarentena (`no_backup/quarantine`,
o `no_backup` si aún no existe) y una conexión TCP a `10.0.2.2:53`, y devuelve en `issues`
`probe_files_<denied|open>`, `probe_quarantine_<denied|open>` y `probe_net_<denied|open>` (la red
solo es `denied` si el sistema se niega a crear el socket).

**La regla del nombre del propio archivo** (`scan::names::name_findings`) la aplica la app con el
nombre que conoce (el analizador no recibe nombres): doble extensión o algún carácter de control de
dirección (U+202A–U+202E, U+2066–U+2069), sobre **el nombre entero** hasta 12 288 bytes (lo que
ocupan como mucho las 4096 unidades UTF-16 que manda la app; auditoría F3, revisión I3). Un nombre más
largo se mira en sus primeros 12 288 bytes y sus últimos 255 (donde están las extensiones) y el resultado lleva `unread`: no
es completo. La doble extensión se busca en las dos últimas partes del nombre **quitando el relleno**
de cada una (cualquier espacio Unicode, los caracteres que no se dibujan o se ven en blanco y puntos sobrantes;
CORE-P25): `factura.pdf\u{2003}.apk`, `factura.pdf .apk` y `factura.pdf.apk.` cuentan. La extensión de documento se
compara como se ve, también con letras de otra escritura que se parecen a las suyas; la ejecutable, como la lee el
sistema. Lo mismo vale para los nombres de las entradas de un archivo comprimido.

## Salida de `korin scan`

```
korin scan --hashes <file.khs> [--trackers <trackers.json>] [--max-full-scan <bytes>] <path>...
```

Por cada ruta analizada se imprime en stdout una línea JSON, en el orden de los argumentos. Las
claves de cada objeto salen en orden alfabético:

```json
{"path":"e.com","report":{"apk":null,"findings":[{"KnownMalware":{"path":"e.com","sha256":"275a…fd0f"}}],"incomplete":false,"sha256":"275a…fd0f","verdict":"Malware"}}
```

- `path`: la ruta tal y como se pasó en la línea de órdenes.
- `report.verdict`: `"Clean"`, `"Risk"`, `"Malware"` o `"Incomplete"`. Es `Malware` si hay algún
  `KnownMalware`, `Risk` si hay cualquier otro hallazgo, `Incomplete` si no hay ninguno pero el
  informe es `incomplete`, y `Clean` solo si no hay ninguno **y** se analizó entero (auditoría F4).
- `report.sha256`: SHA-256 del fichero entero en hex minúscula.
- `report.findings`: lista de hallazgos con **etiqueta externa** (el formato por defecto de serde):
  cada uno es un objeto con una sola clave, el tipo, cuyo valor lleva los campos:

  | Tipo | Campos | Significado |
  |------|--------|-------------|
  | `KnownMalware` | `path`, `sha256` | El SHA-256 del fichero o de una entrada está en el KHS1. |
  | `DoubleExtension` | `path` | Nombre con doble extensión engañosa (`factura.pdf.exe`). |
  | `OfficeMacro` | `path` | Documento Office con macros. |
  | `EmbeddedApk` | `path` | APK dentro de un contenedor que no es un APK. |
  | `EmbeddedExecutable` | `path` | ELF, o PE con cabecera `PE\0\0` válida, dentro de un contenedor. En un APK no se informa de PE ni de `lib/<abi>/*.so`. |
  | `PdfJavaScript` | `path` | PDF con `/JavaScript` o `/JS`. |

  `path` es el nombre del fichero (solo el último componente, como mucho 255 bytes) y, dentro de
  archivos, `<nombre>!/<entrada>`, anidado (`a.zip!/b.zip!/c.exe`). Una entrada con un nombre
  demasiado largo se recorta a 256 bytes y termina en `…`. Los hallazgos no se repiten y hay dos topes
independientes: como mucho 1000 `KnownMalware` y como mucho 1000 del resto de tipos (hasta 2000 en
total). Si se descarta un hallazgo nuevo por un tope, el informe queda `incomplete`.
- `report.apk`: `null` si el fichero no es un APK; si lo es, `{"package": <string o null>,
  "permissions": [<string>...], "trackers": [<id>...]}` (ver trackers.json; `[]` sin `--trackers`).
- `report.incomplete`: `true` si parte del fichero no se analizó (fichero mayor que
  `--max-full-scan`, 256 MiB por defecto, del que solo se calcula el hash; un límite del recorrido de
  ZIP, también el de un archivo que acaba como un ZIP y no se abre; un DEX que no se pudo leer; un
  manifiesto ambiguo, ilegible o sin paquete; el tope de hallazgos; un RAR, 7z, gzip, tar u OLE2, el
  fichero o una entrada). Un ZIP con datos antepuestos se recorre igual que uno que empieza por
  `PK\x03\x04`. Un informe incompleto nunca es `Clean`.

Una ruta que no se puede leer no produce línea en stdout: se escribe
`error: cannot scan <ruta>: <causa>` en stderr y se sigue con las demás.

Códigos de salida (distintos de los del resto de órdenes, donde 2 es un error de uso):

| Código | Causa |
|-------:|-------|
| 0 | Todas las rutas se analizaron **enteras** y dieron `Clean`. |
| 1 | Todas las rutas se pudieron leer, ninguna dio `Malware` y alguna dio `Risk` (alguna otra puede ser `Incomplete`). |
| 2 | Alguna ruta analizada dio `Malware`, aunque otras no se pudieran analizar. |
| 3 | Error de uso (opción desconocida, sin valor o repetida, `--max-full-scan` que no es un entero, sin `--hashes`, sin rutas), `--hashes` ilegible o que no es un KHS1 válido, `--trackers` ilegible o inválido; o, sin ningún `Malware`, **alguna** ruta no se pudo analizar. |
| 4 | Todas las rutas se pudieron leer, ninguna tiene hallazgos y alguna es `Incomplete` (parte de ella no se analizó). |

Precedencia: `Malware` (2) gana a un error de E/S en otra ruta (`korin scan malware.exe no-existe`
sale con 2); por debajo de eso, un análisis incompleto nunca sale como limpio: si alguna ruta no se
pudo analizar, el código es 3 aunque las demás den `Clean` o `Risk` (`korin scan limpio.txt
no-existe` sale con 3); después `Risk` (1); y un informe `incomplete` sin hallazgos da 4, nunca 0
(`korin scan limpio.txt a.gz` sale con 4). Cada error se escribe en stderr.

## Interfaz JNI

La librería nativa de la app es `libkorin_jni.so` (crate `core/crates/korin-jni`), que se carga con
`System.loadLibrary("korin_jni")`. Implementa las `external fun` del `object` Kotlin
`io.github.egt17baa.egtkorin.core.KorinNative` (símbolos `Java_io_github_egt17baa_egtkorin_core_KorinNative_*`).
Sin `@JvmStatic` son métodos de instancia del singleton: el segundo argumento JNI es el receptor
(`this`, un `jobject`), que el código nativo ignora. Las firmas JNI de la tabla no incluyen el receptor:

| Método | Firma JNI | Resultado |
|--------|-----------|-----------|
| `nativeVersion(): String` | `()Ljava/lang/String;` | Versión del workspace (`0.1.0`). |
| `nativeVerifyManifest(publicKeysHex: Array<String>, sig: ByteArray, manifest: ByteArray): String` | `([Ljava/lang/String;[B[B)Ljava/lang/String;` | JSON compacto de `ManifestInfo`. |
| `nativeCheckListFile(sha256Hex: String, size: Long, bytes: ByteArray)` | `(Ljava/lang/String;J[B)V` | Nada si `bytes` tiene exactamente `size` bytes y ese SHA-256. |
| `nativeCheckListFileAt(sha256Hex: String, size: Long, path: String)` | `(Ljava/lang/String;JLjava/lang/String;)V` | Lo mismo que `nativeCheckListFile`, leyendo el fichero desde su ruta. |
| `nativeValidateListFile(kind: String, path: String)` | `(Ljava/lang/String;Ljava/lang/String;)V` | Nada si la lista carga como en el filtro (o en el comprobador, para los tipos de «Precaución»). |
| `nativeFilterStart(tunFd: Int, configJson: String): Long` | `(ILjava/lang/String;)J` | Identificador del filtro (> 0). |
| `nativePassthroughStart(tunFd: Int, upstreamJson: String): Long` | `(ILjava/lang/String;)J` | Identificador del paso directo de reserva (> 0). |
| `nativeFilterUpdate(handle: Long, configJson: String)` | `(JLjava/lang/String;)V` | Nada; recarga en caliente. |
| `nativeFilterPollEvents(handle: Long, max: Int): String` | `(JI)Ljava/lang/String;` | JSON con los eventos de bloqueo. |
| `nativeFilterStatus(handle: Long): Int` | `(J)I` | `0` en marcha, `1` parado, `2` fallido. |
| `nativeFilterStop(handle: Long)` | `(J)V` | Nada; idempotente. |
| `nativeScanOpen(trackersJson: String, hashesPath: String?): Long` | `(Ljava/lang/String;Ljava/lang/String;)J` | Identificador del contexto de análisis (> 0). |
| `nativeHashApp(scan: Long, paths: Array<String>, budgetMs: Long): String` | `(J[Ljava/lang/String;J)Ljava/lang/String;` | JSON con el hash de los archivos de una app (paso 1). |
| `nativeAnalyzeAppFds(scan: Long, fds: IntArray, budgetMs: Long, dexBudgetBytes: Long): ByteArray` | `(J[IJJ)[B` | Respuesta del paso de rastreadores (paso 2), en el proceso aislado. |
| `nativeHashFd(scan: Long, fd: Int, budgetMs: Long): String` | `(JIJ)Ljava/lang/String;` | JSON con el hash de un archivo, en el proceso de la app. |
| `nativeAnalyzeFileFd(scan: Long, fd: Int, budgetMs: Long): ByteArray` | `(JIJ)[B` | Respuesta del análisis de un archivo, en el proceso aislado. |
| `nativeHashLargeFd(scan: Long, fd: Int, budgetMs: Long): String` | `(JIJ)Ljava/lang/String;` | Lo mismo que `nativeHashFd`, sin límite de tamaño. |
| `nativeAnalyzeFilePage(scan: Long, fd: Int, cursor: String, pageMs: Long, budgetMs: Long): ByteArray` | `(JILjava/lang/String;JJ)[B` | Una página del análisis de un archivo grande, en el proceso aislado. |
| `nativeParsePage(reply: ByteArray, cursor: String): String` | `([BLjava/lang/String;)Ljava/lang/String;` | La página validada, como JSON canónico. |
| `nativeListNames(dirFd: Int, all: Boolean, budgetMs: Long): String` | `(IZJ)Ljava/lang/String;` | Las entradas de una carpeta cuyo nombre no es UTF-8 válido (o todas), por sus bytes, como JSON. |
| `nativeOpenName(dirFd: Int, name: String, dir: Boolean): Int` | `(ILjava/lang/String;Z)I` | Un descriptor nuevo, del llamante, de una de esas entradas. |
| `nativeNameFindings(name: String): Int` | `(Ljava/lang/String;)I` | La regla del nombre: bit 0 doble extensión, bit 1 caracteres de dirección. |
| `nativeParseAnalysis(reply: ByteArray, kind: String): String` | `([BLjava/lang/String;)Ljava/lang/String;` | La respuesta del analizador validada, como JSON canónico. |
| `nativeAnalyzerVersion(): Int` | `()I` | `ANALYZER_VERSION` del motor. |
| `nativeMatchHashes(scan: Long, hashes: Array<ByteArray>): BooleanArray` | `(J[[B)[Z` | Si cada hash está en la lista `hashes`, en el mismo orden. |
| `nativeScanClose(scan: Long)` | `(J)V` | Nada; idempotente. |
| `nativeHeapLiveBytes(): Long` | `()J` | Bytes vivos del montón Rust de la biblioteca (asignador global contador, función de cargo `heap-stats`, solo en la APK debug; sin ella `-1`; en el host `0`). |
| `nativeHeapTakePeakBytes(): Long` | `()J` | Máximo de bytes vivos desde la llamada anterior; el máximo vuelve a empezar desde los vivos; `-1` sin `heap-stats`. |

`nativeVerifyManifest` verifica la firma (ver «Manifiesto firmado») y después valida el JSON. Su
resultado refleja los campos por lista del manifiesto (`sources` incluido, para mostrar fuente y
licencia), con `generated_at` convertido a segundos Unix y sin `format`. `lists` lleva **solo** los
tipos que esta versión conoce (los tres de «Precaución» incluidos); `ignored` cuenta las listas de un
tipo desconocido, que la app no descarga ni instala («Manifiesto firmado», «Tipo desconocido»);
`withheld` (Tarea FP-7), siempre escrito (`[]` si no hay ninguno), los tipos conocidos que el canal
retuvo en esa publicación, e `incomplete`, también siempre escrito, los tipos conocidos de `lists` cuya
lista salió incompleta («Manifiesto firmado»). `carried`, también siempre escrito, lleva los tipos conocidos
de `lists` cuya lista es la de una publicación anterior, con su fecha en segundos Unix
(`{"kind":"ads","generated_at_unix":1796256000}`), siempre anterior a la del manifiesto: la app tiene que
usarla como edad de esa lista:

```json
{"generated_at_unix":1796342400,"lists":[{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"<64 hex>","size":1234,
 "sources":[{"name":"…","url":"https://…","license":"…"}]}],"ignored":0,"withheld":[],"incomplete":[],"carried":[]}
```

La firma vale si la verifica **cualquiera** de las claves de `publicKeysHex` (de 1 a 8, para la
rotación de `docs/claves.md`; si no, `need 1 to 8 public keys`). Cada clave son exactamente 64
caracteres hexadecimales **en minúsculas** (32 bytes; si no, `public key must be 64 lowercase hex
characters`), y una clave mal formada rechaza el conjunto aunque otra verifique (es un error de la
app). Si ninguna verifica: `bad signature` (`bad public key` si todas son puntos inválidos de la
curva). Un manifiesto firmado que no es JSON válido da siempre el mensaje fijo `invalid manifest
JSON`, sin el texto del analizador (citaría bytes del firmante en la interfaz).

Límites, comprobados con la longitud del array antes de leerlo: `manifest` como máximo 1 MiB
(1 048 576 bytes) y `sig` exactamente 64 bytes; solo entonces se copian a Rust (como mucho 1 MiB
más 64 bytes). Orden de los errores: tamaño del manifiesto, longitud de la firma, número de claves,
formato de las claves, firma, contenido; la capa JNI lee los argumentos en ese mismo orden
(`manifest`, `sig` y después las claves). En `nativeCheckListFile`, por
este orden: `sha256Hex` 64 caracteres hexadecimales en minúsculas (`sha256 must be 64 lowercase hex
characters`); `size` no negativo (`negative size`) y como máximo 64 MiB (67 108 864 bytes, igual que
`BundledLists.MAX_LIST_BYTES`; si no, `list file larger than 64 MiB`); y `bytes` exactamente `size`
bytes (`file size does not match manifest`). Ninguna de estas comprobaciones lee ni copia el array.
Después `bytes` **no se copia entero**: se calcula el SHA-256 leyendo el array de Java por trozos
de 64 KiB (`GetByteArrayRegion`), así que la memoria nativa usada es constante (unos 128 KiB) sea
cual sea el tamaño del fichero. Todas las cadenas se **miden antes de copiarlas** (longitud UTF-16 con
`GetStringLength` y después bytes MUTF-8 con `GetStringUTFLength`) y se rechazan si superan su tope:
64 bytes cada clave (`public key must be 64 lowercase hex characters`) y `sha256Hex` (`sha256 must
be 64 lowercase hex characters`), 16 bytes `kind` (`unknown list kind`), 4096 bytes `path` y `hashesPath` (`list
path too long`) y cada elemento de `paths` (`path too long`), y 1 MiB `configJson` (`configJson larger than 1 MiB`), `upstreamJson` (`upstreamJson larger than
1 MiB`) y `trackersJson` (`trackersJson larger than 1 MiB`). Cada elemento de un array de objetos
(`publicKeysHex`, `paths`, `hashes`) se comprueba con `IsInstanceOf` (`java/lang/String` o `[B`)
antes de usarlo: un elemento de otro tipo da `wrong element type: <nombre>`. Después se
decodifican con pérdida (MUTF-8 mal formado pasa a U+FFFD) y la validación las rechaza si no
encajan.

### Filtro DNS

`configJson` (como máximo 1 MiB en bytes MUTF-8; todos los campos obligatorios; un campo
desconocido es un error, para que una errata en la app no desactive una categoría en silencio;
cada objeto del ejemplo tiene que ser un objeto, no un array con los valores de sus campos, y
`block_mode` y cada `kind` o categoría, una cadena, no `{"zero":null}`):

```json
{"upstream":["9.9.9.9:53"],"block_mode":"zero","categories":{"ads":true,"trackers":true,"phishing":true,"malware":true},
 "paused":false,"lists":[{"kind":"ads","path":"/data/…/ads-….kfl"}],"allow":["example.com"]}
```

- `upstream`: de 1 a 4 resolvedores `ip:53` (IPv6 como `[2620:fe::fe]:53`), direcciones unicast
  utilizables: se rechazan `0.0.0.0`/`::`, difusión IPv4, multicast, loopback (`127.0.0.0/8`,
  `::1`) y una IPv6 link-local `fe80::/10` sin identificador de ámbito (con él, `fe80::1%3`, se
  acepta; la `169.254/16` de IPv4 también), con `invalid filter configuration: upstream address
  is not a usable unicast host`. Se usa el primero y los siguientes si falla el envío al
  anterior; con dos o más resolvedores distintos, una consulta sin respuesta en la mitad del
  tiempo (1,5 s de 3 s) se reenvía una vez al siguiente, y un resolvedor que no contesta en dos
  ventanas seguidas pasa al final del orden 30 s (después se vuelve a probar el primero). Puerto
  distinto de 53: `invalid filter configuration: upstream port must be 53`.
- `block_mode`: `zero` (A/AAAA con `0.0.0.0`/`::`) o `nxdomain`.
- `categories`: las cuatro categorías; una desactivada no se carga ni se aplica.
- `paused`: `true` reenvía todo sin filtrar y sin eventos (pausa sin cerrar el túnel).
- `lists`: como mucho una lista KFL2 por categoría (`kind` `ads|trackers|phishing|malware`), con
  ruta absoluta de como mucho 4096 bytes; cada fichero como mucho 64 MiB y todas las listas
  de un motor juntas como mucho 128 MiB. La memoria se reserva con tolerancia a fallos: una lista
  desmesurada da error (el motor en marcha sigue) y nunca aborta el proceso; el pico al cargar
  es de unos 256 MiB en el peor caso (las listas ya cargadas más los bytes y el conjunto de la
  que se lee), además del motor que se sustituye.
- `allow`: excepciones del usuario, como mucho 10 000 (`allow has more than 10000 entries`; el
  array no se llega a construir entero); los nombres inválidos se descartan. Cada excepción cubre
  el nombre y sus subdominios **solo para las categorías para las que se concedió** (auditoría
  stale-trust M5): una cadena (`"ejemplo.com"`) vale solo para `trackers` y `ads`; un objeto
  `{"domain": "ejemplo.com", "categories": ["malware", "ads"]}` (campos obligatorios, como mucho
  cuatro `kind` `ads|trackers|phishing|malware`, nada más) vale para las que nombra. Así, una
  excepción dada cuando el nombre solo estaba en anuncios deja de valer si después lo nombra una
  lista de malware o phishing: se vuelve a bloquear y el usuario puede volver a permitirlo a
  sabiendas. Contra malware o phishing, además, la excepción solo gana si es al menos tan
  específica (tantas etiquetas o más) como la entrada que bloquea.

Errores de `configJson`: `configJson larger than 1 MiB`; `invalid filter config: <detalle>` (JSON
que no encaja; el detalle se recorta a 200 caracteres); `invalid filter configuration: …` (reglas
de `upstream`); `more than one list for category …`; y los de carga de listas (`cannot read list
…`, `list … is larger than 67108864 bytes`, `invalid list …`). `upstreamJson` de
`nativePassthroughStart` es un array JSON con las mismas reglas que `upstream` (como mucho 1 MiB:
`upstreamJson larger than 1 MiB`).

**Descriptor del túnel.** `nativeFilterStart` y `nativePassthroughStart` **asumen la propiedad de
`tunFd` en toda llamada**, salga bien o mal: Kotlin pasa `ParcelFileDescriptor.detachFd()` y no
vuelve a usar ni cerrar ese descriptor. Lo primero que hace el código nativo es envolverlo en un
`OwnedFd` (único `OwnedFd::from_raw_fd` del proyecto, en `korin-jni`); ante cualquier error
posterior (argumento nulo o demasiado largo, configuración inválida, lista que no carga, fallo al
crear el hilo, pánico) ese `OwnedFd` se destruye y **cierra el descriptor una sola vez** antes de
lanzar la excepción; si arranca, el hilo del filtro es su dueño y lo cierra al terminar. Solo un
`tunFd` negativo se rechaza (`invalid tun fd`) sin cerrar nada. Desde Rust solo se usan
`spawn_filter`/`spawn_passthrough` de `korin-core` (puerto 53 y espera de 3 s fijos).

**Identificadores.** Los filtros viven en un registro global en Rust (`Mutex` con un mapa id →
filtro); Kotlin solo recibe números, nunca punteros. Los ids empiezan en 1, crecen de uno en uno y
**no se reutilizan**: un id menor que el siguiente por repartir es conocido (en marcha, o parado y
olvidado) y cualquier otro es desconocido, con `KorinException("unknown filter handle")` en todos
los métodos. Con un id conocido y ya parado: `nativeFilterStop` no hace nada,
`nativeFilterStatus` devuelve `1`, `nativeFilterPollEvents` devuelve `{"dropped":0,"events":[]}`
y `nativeFilterUpdate` lanza `filter is stopped`. `nativeFilterStatus` devuelve `2` si el hilo
terminó de forma anómala: Kotlin lo para (`nativeFilterStop`) y arranca otro.

`nativeFilterUpdate` lee las listas fuera del cerrojo del registro y solo publica el motor nuevo si
todo carga y la configuración es válida; ante cualquier error lanza `KorinException` y el filtro
sigue con el motor y la configuración anteriores. El registro recuerda si cada id es un filtro o un
paso directo de reserva: sobre un paso directo (que no tiene motor y la ignoraría) lanza `filter is
a pass-through`. Si el hilo ya terminó (estado `2`, sin `nativeFilterStop` todavía) lanza `the
filter is not running`: nada recogería la actualización. Si aplicar una actualización provoca un
pánico, el hilo termina con estado `2` (nunca se pierde en silencio).

`nativeFilterStop` quita el filtro del registro y espera a que su hilo termine (lo que cierra el
descriptor). Solo espera la llamada que de verdad lo para: una segunda llamada concurrente con el
mismo id vuelve enseguida, quizá antes de que el hilo haya terminado y el descriptor esté cerrado.

**Nombres aceptados.** Con el filtro activo, el nombre de la pregunta se pasa a minúsculas y solo
se aceptan los bytes `[a-z0-9-_.]`: el guion bajo vale en cualquier etiqueta (`_dmarc.example.com`,
`_sip._udp.example.com`), y cualquier otro byte (`*`, `!`, espacios, UTF-8 sin pasar a punycode)
hace que la consulta se responda con REFUSED, repitiendo la pregunta. En pausa y en el paso directo
de reserva no hay motor que decida: esa consulta se descarta sin respuesta. El filtro solo mira el
nombre de la pregunta; nunca lee los CNAME (ni ningún otro registro) de la respuesta del resolvedor.

**Sockets hacia el resolvedor.** Cada resolvedor tiene un socket UDP conectado, que se sustituye
por uno nuevo (otro puerto de origen) tras 100 consultas o 5 minutos. El contador de 100
solo cuenta los envíos correctos: un envío que falla (búfer lleno, o un error que tumba el socket)
no suma. La edad, en cambio, no tiene temporizador propio:
la caducidad se evalúa al reenviar una consulta, así que un socket inactivo no rota hasta la
siguiente consulta. El socket sustituido (o el de un resolvedor que sale de la configuración)
queda «retirado», abierto solo hasta que acaben sus consultas en curso. Como mucho se mantienen 16
sockets retirados: si hace falta retirar otro, antes se cierra el retirado más antiguo y sus
consultas pendientes reciben SERVFAIL en el acto (solo pasa con un resolvedor que deja de
contestar y muchísimas consultas locales). Así un filtro abre como mucho 20 sockets hacia los
resolvedores (4 activos y 16 retirados). Un error de envío grave en un socket (no el de búfer
lleno) sigue fallando con SERVFAIL todas las consultas en curso de ese socket, que se vuelve a
crear en la siguiente consulta.

**Resolvedores sin EDNS0.** A una consulta sin registro OPT el filtro le añade uno (1232 bytes)
antes de reenviarla. Si el resolvedor contesta FORMERR o NOTIMP (basta la cabecera, porque los
servidores antiguos responden FORMERR sin sección de pregunta), la consulta se reenvía una sola
vez sin el OPT, por el mismo socket y con el mismo identificador, sin ampliar el tiempo de espera
del cliente, y el cliente recibe la respuesta a ese reenvío. Un cliente que no envió OPT nunca
recibe uno: el OPT del resolvedor se quita (y se comprueba; uno mal formado da SERVFAIL) de
cualquier respuesta a esa consulta, también si llega tarde la respuesta al primer envío o si
contesta el siguiente resolvedor. Un segundo FORMERR o NOTIMP solo llega como tal al cliente si
repite la pregunta; uno de solo cabecera (como los de los servidores antiguos) le llega como
SERVFAIL. Lo mismo vale si el reenvío no se puede enviar: la respuesta original sigue el camino
normal, así que una de solo cabecera se convierte en SERVFAIL. Si el OPT era del propio cliente,
no se reenvía nada y el FORMERR o NOTIMP se le pasa sin tocar (con la misma regla de la
pregunta). Con dos o más resolvedores, el reintento en el siguiente resolvedor (si llega) ya va
sin el OPT cuando el reenvío ya se hizo.

**Motores sustituidos.** El hilo del filtro nunca libera un motor sustituido (puede ocupar hasta
128 MiB de listas) ni la configuración que lo acompaña: los guarda y los libera, siempre fuera del
cerrojo del registro, quien llama a `nativeFilterUpdate` (los que se hayan sustituido hasta ese
momento) o el siguiente `nativeFilterPollEvents` (que Kotlin llama más o menos cada segundo). Así,
un motor sustituido se libera hasta un segundo más tarde que antes, pero nunca en el hilo del
filtro ni con el registro bloqueado. Excepción: si `nativeFilterUpdate` falla porque el filtro ya
no está en marcha o rechaza la configuración, el motor nuevo se libera dentro de la llamada, con el
cerrojo tomado (camino de error). El motor en uso cuando el hilo termina lo libera ese hilo.

`nativeFilterPollEvents(handle, max)` toma hasta `max` eventos (como mucho 1024, la capacidad de la
cola; `max` negativo: `max must not be negative`), los más antiguos primero:

```json
{"dropped":0,"events":[{"t":1796342400123,"domain":"x.ads.example.com","category":"ads","src":"10.0.0.2:40000","dst":"10.111.222.1:53"}]}
```

`t` en milisegundos Unix; `category` `ads|trackers|phishing|malware`; `src` y `dst` como
`ip:puerto` (IPv6 entre corchetes); `dropped` cuenta los eventos descartados por cola llena desde
la llamada anterior. Con la cola llena se descarta el evento `ads` o `trackers` más antiguo, nunca uno
de `malware` o `phishing` mientras quede alguno de esos (revisión andc M2: una avalancha de anuncios
no se lleva un aviso de peligro antes de que la app lo lea); si solo hay de peligro, un evento nuevo
de `ads`/`trackers` es el que se descarta, y uno nuevo de peligro descarta el de peligro más antiguo.
El orden de los que quedan se conserva. El formato de la respuesta no cambia.

`nativeValidateListFile(kind, path)` carga el fichero (ruta absoluta, como mucho 64 MiB) igual que
el filtro (`ads|trackers|phishing|malware`: KFL2 con `load_engine`), como conjunto KHS1
(`hashes`) o como el comprobador (`shorteners|hosting`: KFL2 con `DomainSet::from_bytes`; `psl`: KPS1
con `PublicSuffixes::from_kps1`) y lo descarta. Errores, por este orden: `unknown list kind`, `list path too long`, `list
path must be absolute`, `cannot read list …`, `list … is larger than 67108864 bytes`, `invalid list
…`.

`nativeCheckListFileAt(sha256Hex, size, path)` hace la misma comprobación que
`nativeCheckListFile`, con el mismo orden y los mismos mensajes, pero el código nativo lee el
fichero **desde su ruta** en trozos de 64 KiB: la lista nunca pasa por el montón de Java (pendiente
M7 del Plan 4). Antes de abrir nada comprueba, por este orden, `sha256Hex`, `size` (`negative
size`, `list file larger than 64 MiB`) y la ruta (como mucho 4096 bytes y absoluta: `list path too
long`, `list path must be absolute`). El fichero tiene que ser un fichero regular (se mira en la
ruta antes de abrirlo, para no bloquearse con una FIFO, y otra vez en el descriptor abierto); si no
lo es o no se puede abrir, `cannot read list …`, y si falla una lectura, `read error: …`. Se leen
como mucho `size + 1` bytes.

### Análisis de apps

`nativeScanOpen(trackersJson, hashesPath)` abre un **contexto de análisis**: valida `trackersJson`
(el asset `trackers.json`, como mucho 1 MiB; ver «trackers.json») y, si `hashesPath` no es `null`,
carga la lista KHS1 de esa ruta (absoluta, como mucho 64 MiB). Devuelve su identificador. Como
mucho hay **4 contextos abiertos** a la vez. Errores, por este orden: `trackersJson larger than 1
MiB`; `too many scan contexts`; `invalid trackers: <detalle>` (el texto de `TrackerDbError`, p. ej.
`invalid trackers: unexpected license "MIT"`, recortado a 200 caracteres); y los de la lista
(`list path too long`, `list path must be absolute`, `cannot read list …`, `list … is larger than
67108864 bytes`, `invalid list …`).

`nativeHashApp(scan, paths, budgetMs)` es el **paso 1** del análisis de una app (APK base y splits):
`hash_app_files` con los `AppLimits` por defecto y un plazo de `budgetMs` (de 1 a 600 000 ms; como
mucho los 90 s de `max_duration`), en el proceso de la app (ver «Análisis de una app instalada»). El
código nativo **lee cada archivo desde su ruta**: ningún byte de los APK pasa por Java, y **no abre
ningún ZIP ni lee ningún DEX**: el paso de rastreadores no se puede llamar en el proceso de la app. El
plazo se comprueba antes de cada trozo del hash, así que un archivo que aún se está hasheando
entonces sale con `time_limit` y **sin hash**. Siempre fuera del hilo principal. Resultado, compacto
y sin ningún campo de rastreadores:

```json
{"hashes":true,"files":[{"sha256":"<64 hex>","size":1234,"known":false,"issue":null},
 {"sha256":null,"size":0,"known":false,"issue":"unreadable"}]}
```

- `hashes`: si el contexto tiene lista `hashes` (sin ella, `known` es siempre `false` y la app no
  puede decir «sin malware conocido»).
- `files`: uno por ruta, en el orden de `paths`; `sha256` en hexadecimal en minúsculas, o `null`
  exactamente cuando hay `issue`; `size`, los bytes hasheados (`0` sin hash).

Errores, por este orden (un archivo que no se puede leer **no** es un error: sale en `files`):
`need 1 to 64 paths`; para cada ruta, `path too long` (más de 4096 bytes) o `path must be
absolute`; `budget out of range`; `unknown scan handle`. La capa JNI comprueba el número de rutas
antes de leer ningún elemento y mide cada cadena antes de copiarla.

`nativeAnalyzeAppFds(scan, fds, budgetMs, dexBudgetBytes)` es el **paso 2**, el de rastreadores, que
la app solo llama en el proceso aislado `:analyzer` (Plan 5b, Tarea 3): `app_trackers` con los
`AppLimits` por defecto sobre los archivos de 1 a 64 descriptores, con lo que queda del presupuesto
de la app: `budgetMs` (de 1 a 600 000 ms; como mucho 90 s) y `dexBudgetBytes` (de 0 a 512 MiB). Los
descriptores son **prestados**: el código nativo duplica cada uno (`BorrowedFd::borrow_raw` y
`try_clone_to_owned`) y lee la copia con lecturas posicionales (`PositionalFile`), así que **nunca
cierra** el descriptor del llamante, ni usa ni mueve su desplazamiento. El llamante los mantiene
abiertos hasta que la llamada vuelve. Un descriptor que no se puede duplicar o que no es un fichero
regular no se lee y da `unreadable` en `issues`; los demás se analizan. Devuelve la respuesta del
analizador (ver «Respuesta del analizador»), que la app valida con `nativeParseAnalysis`. Errores,
por este orden: `null argument: fds`; `need 1 to 64 fds` (con la longitud del array, antes de
copiarlo); `invalid fd` (alguno negativo, antes de usar ninguno); `budget out of range`; `dex budget
out of range`; `unknown scan handle`.

`nativeHashFd(scan, fd, budgetMs)` es el **paso 1 de un archivo** (Plan 5b, Tarea 11), en el proceso de
la app: el SHA-256 del archivo entero que hay detrás del descriptor y su comparación con la lista
`hashes` del contexto, con un plazo de `budgetMs` (de 1 a 600 000 ms; como mucho **120 s** [N6]: un
hash de 4 GiB en almacenamiento lento pasa de 60 s) y como mucho **4 GiB**. El descriptor es
**prestado**, como en `nativeAnalyzeAppFds`: se duplica y se lee la copia; nunca se cierra el del
llamante. Con un **archivo normal** (`S_ISREG`) se lee con `pread` desde el byte 0, así que el
desplazamiento del descriptor (que comparte con el `ParcelFileDescriptor` de la app tras `dup`) **ni se
usa ni se mueve**, y un archivo de más de 4 GiB da `too_large` por su tamaño, sin leer nada [S5]. Solo
con una **tubería o FIFO** (un proveedor de SAF que entrega el archivo en flujo) se lee en orden con
`read`, esperando los datos con `poll` como mucho hasta el plazo: un escritor que se para da
`time_limit`, nunca un cuelgue; pasar de 4 GiB da `too_large`. Cualquier otro descriptor (un
directorio, un socket) o uno que no se puede duplicar da `unreadable`. Resultado, compacto:

```json
{"hashes":true,"sha256":"<64 hex>","size":1234,"known":false,"issue":null}
```

`sha256` es `null` exactamente cuando hay `issue` (`unreadable`, `too_large` o `time_limit`), y
`size` es entonces `0`: nunca un hash de parte del archivo. Errores, por este orden: `invalid fd`
(negativo, en la capa JNI); `budget out of range`; `unknown scan handle`.

**Cómo lo llama la app** (`files/NativeFileScanEngine`, Plan 5b, Tarea 14). Con `budgetMs` = **120 000**
[N6] (`HASH_BUDGET_MS`), sobre su **propio** contexto (`nativeScanOpen` tras la comprobación del SHA-256 del
motor, con la lista `hashes` **opcional**: sin ella el hash se calcula igual, `known` es `false` y el resultado es
parcial con `no_hash_list`). El JSON se lee con campos y tipos exactos y con los invariantes de arriba; un JSON que
no casa o una `KorinException` dan «sin hash» con `engine_unavailable` (`unreadable` si el tipo es `IO`), nunca un
hash. Un documento que la persona elige o comparte, venga como venga, se copia antes a un fichero privado de
`cacheDir/picked` (`files/ProviderGate`, como mucho 256 MiB), y solo se hashea y analiza esa copia. Uno de
más de 256 MiB no se copia: la app calcula su hash mientras lo lee y lo compara con `nativeMatchHashes`; solo si es un
archivo normal del móvil se puede mirar por dentro, por páginas, y si no, lleva `structure_too_large`. Si no da los
bytes que declaró su proveedor (`OpenableColumns.SIZE`) o si el proveedor falla (`checkError()`), el archivo **ni se
compara ni se analiza**: «No se pudo analizar» (`unreadable`).
Todo archivo de como mucho 256 MiB va a `analyzeFile(pfd, 60 000)`, sea del formato que sea.

`nativeAnalyzeFileFd(scan, fd, budgetMs)` es el **paso 2 de un archivo**, que la app solo llama en el
proceso aislado `:analyzer` (`FileAnalyzerService.analyzeFile`): `analyze_file` (ver «Análisis de
archivos») con los `FileLimits` por defecto y un plazo de `budgetMs` (de 1 a 600 000 ms; el motor para
además a los 60 s), sobre una copia del descriptor leída con lecturas posicionales (`PositionalFile`):
el del llamante nunca se cierra y su desplazamiento ni se usa ni se mueve. **Solo un archivo normal**:
otro descriptor (una tubería, un directorio) o uno que no se puede duplicar da una respuesta cuyo
único motivo es `unreadable`. Devuelve la respuesta de archivo (ver «Respuesta del analizador»), que
la app valida con `nativeParseAnalysis(…, "file")`. Errores, por este orden: `invalid fd`; `budget out
of range`; `unknown scan handle`.

`nativeHashLargeFd(scan, fd, budgetMs)` es `nativeHashFd` para un archivo de **más de 4 GiB**: el mismo
resultado y los mismos errores, sin límite de tamaño (nunca da `too_large`) y con un plazo de como mucho
**10 minutos**. Empezada, no se puede cortar: la app calcula ese hash ella misma, por partes (`LargeHash`), y lo
compara con `nativeMatchHashes`.

`nativeAnalyzeFilePage(scan, fd, cursor, pageMs, budgetMs)` es una **página** del análisis de un archivo
grande (ver «Páginas de un archivo grande»), en el proceso aislado, con el descriptor prestado y solo de un
archivo normal, como en `nativeAnalyzeFileFd`. `cursor` es el `next` de la página anterior, tal como llegó, o
la cadena vacía para la primera; `pageMs` (de 1 a 600 000), el tiempo tras el que la página termina con la
entrada que esté leyendo; `budgetMs` (de 1 a 900 000), lo que le queda al archivo entero: la página que lo
agota es la última y lleva `time_limit`. Errores, por este orden: `invalid fd`; `null argument: cursor`;
`invalid cursor` (con más de 400 bytes, medidos antes de copiarlo); `budget out of range`; `invalid cursor`;
`unknown scan handle`.

`nativeParsePage(reply, cursor)` valida en el proceso de la app la página que se pidió con `cursor` y la
devuelve como JSON canónico. Errores: `null argument: reply`; `reply too large` (antes de copiar nada); `null
argument: cursor`; `invalid cursor`; y los de «Páginas de un archivo grande».

**Nombres que no son UTF-8.** Un archivo puede tener un nombre que no es texto válido, y entonces la app no
puede nombrarlo por su ruta. Estas dos funciones, en el proceso de la app, lo nombran por sus bytes, a partir
de un descriptor abierto de su carpeta (`Os.open(carpeta, O_RDONLY | O_DIRECTORY)`), que solo se toma prestado:

- `nativeListNames(dirFd, all, budgetMs)` da `{"entries":[{"name":"61ff2e61706b","shown":"a�.apk","kind":"file"}],"complete":true}`.
  Con `all` = `false`, solo las entradas cuyo nombre no es UTF-8 válido; con `true`, todas (dentro de una
  carpeta abierta así, ninguna ruta llega a sus archivos). `name` son los bytes en hexadecimal; `shown`, el
  mismo nombre como texto con U+FFFD donde no lo es, **solo para mostrarlo** y para la regla del nombre: dos
  archivos pueden tener el mismo `shown`. `kind` es `file`, `dir` u `other` (enlace, tubería…; un enlace no se
  sigue). Como mucho **1024** entradas y `budgetMs` (de 1 a 600 000 ms). Con `complete` = `false` puede haber más: lo que
  la app diga de esa carpeta es parcial.
- `nativeOpenName(dirFd, name, dir)` abre para leer la entrada de ese `name`, un archivo normal o, con `dir`, una
  carpeta, y devuelve su descriptor, que **la app cierra** (`ParcelFileDescriptor.adoptFd`). No sigue enlaces ni
  se bloquea en una tubería, y solo abre entradas de esa carpeta. Ese descriptor sirve para `nativeHashFd` y para
  el analizador como cualquier otro.

Errores de la primera: `invalid fd`; `budget out of range`; `cannot read the folder` (`IO`). De la segunda:
`invalid fd`; `null argument: name`; `invalid name` (no son de 1 a 255 bytes en hexadecimal en minúsculas, o es
`.`, `..` o lleva `/` o un cero); `not an entry of that kind`; `no such entry` y `cannot open the entry` (`IO`; un
enlace da el último). Un error no dice que el archivo no exista, salvo `no such entry`.

`nativeNameFindings(name)` es la **regla del nombre** del propio archivo (`scan::names`), en el proceso
de la app (el analizador no recibe nombres): bit 0, doble extensión engañosa; bit 1, algún carácter de
control de dirección. Lee el nombre entero. `name` como mucho **4096 unidades UTF-16** (revisión I3),
medidas antes de copiarlo (`name too long`, `LIMIT`; nulo: `null argument: name`); un nombre que la
regla no leyera entero también da `name too long`. Con un nombre válido no pasa dentro de ese límite,
pero un nombre con un **sustituto suelto** (un par UTF-16 roto) se decodifica con pérdida: cada unidad
de MUTF-8 que no forma texto válido pasa a uno o varios U+FFFD (un sustituto suelto, a tres; un carácter
fuera del plano básico del mismo nombre, a seis), y un nombre así de más de unas 1365 unidades puede
superar el límite y dar `name too long` aunque tenga menos de 4096 (revisión N5). Es un error, nunca un
resultado: la app lo trata como regla no aplicada y el resultado es parcial. La app manda el
nombre completo si cabe; uno más largo lo corta **conservando el final** (las últimas 4096 unidades, sin
partir un par sustituto, donde están las extensiones) y el resultado es parcial: la parte que no manda
no se ha mirado.

**Memoria del analizador.** El análisis de un archivo tiene en memoria a la vez, como mucho, una
entrada de primer nivel (64 MiB), la cadena de anidados abierta (32 MiB por nivel) y los directorios
centrales de los niveles abiertos. Un directorio puede ocupar en memoria muchas veces lo que ocupa en el archivo.
Por eso, antes de abrirlo se recorre una vez, sin guardar nada, y se cuenta lo que el lector ZIP va a tener de él:

| Qué guarda el lector | En el archivo | En memoria (x86-64) | Coste contado |
|---|---|---|---|
| Un registro, con su nombre | 46 bytes y el nombre | unos 200 bytes | sus bytes y 210; 420 si el lector no reserva la tabla de una vez |
| Un campo extra vacío, o de un tipo que no tiene datos sueltos | desde 4 bytes | 48 | 48 |
| Un campo extra con datos | desde 5 bytes | 48, los datos y su reserva | 48 y 32 |
| Un nombre o un comentario Unicode | desde 9 bytes | el campo y otra copia | además, sus bytes y 32 |
| Un comentario ASCII | sus bytes | sus bytes | 32 |
| Un comentario con otros bytes | sus bytes | hasta 4 veces | además, 3 veces sus bytes y 32 |
| Los registros anteriores a uno que no se puede leer, solo al abrir | 46 bytes | hasta 190 | 88 por hueco de una tabla de potencia de dos, y la mitad más |
| El sector extensible de ZIP64 | sus bytes | sus bytes | sus bytes |

Si el lector puede pasar de un registro de fin a otro, ese directorio se cuenta como el peor de su tamaño (16 veces).
De las cabeceras locales no queda nada. Topes:

- **El de fuera**, 148 MiB, y 64 más con lo que solo ocupa al abrirlo. Por debajo, sus primeras 10 000 entradas se
  leen siempre.
- **Un APK en el paso de rastreadores**, 120 MiB (`zip_limit`), y 64 más al abrirlo: ahí se tienen a la vez un DEX y sus nombres.
- **Un ZIP de dentro**, 64 MiB entre el suyo y los de los que lo contienen.

Si pasa, `directory`: resultado parcial, y su hash se compara igual. Montón medido (x86-64, de una lectura y por
páginas, lo mismo), que fija `tests/alloc_caps.rs`:

| Archivo | Pico | Límite de la prueba |
|---|---|---|
| Una cadena corriente: 64 MiB → un ZIP de 32 MiB → una entrada de 32 MiB | 128 MiB | 130 MiB |
| La misma con los directorios tan grandes como caben | 191 MiB | 224 MiB |
| Un directorio de cualquiera de las clases de arriba, lo más grande que se abre, con una entrada de 64 MiB | 200 MiB | 224 MiB |
| Tres niveles de comentarios que no son ASCII (31, 20 y 10 MiB de directorio) | 154 MiB | 224 MiB |
| Un APK con un DEX de 64 MiB y 65 535 nombres que no son UTF-8, y el directorio más grande que se abre | 213 MiB | 224 MiB |
| 458 750 registros y el último roto | 129 MiB | 224 MiB |
| 200 000 registros con los campos de las herramientas corrientes | 67 MiB | Se abre |
| Un APK con 8 DEX de 64 MiB | 81 MiB | 224 MiB |
| Entradas de 60 MiB, en archivos de 120 MiB, 1 GiB y 4 GiB | 60 MiB | El mismo en los tres (64 KiB) |
| Una sola entrada de 1 GiB, leída en flujo | 0,2 MiB | 2 MiB |

El proceso aislado debe poder reservar **al menos 256 MiB** de montón nativo. Un DEX o una entrada sin sitio en
la memoria es un motivo de parcial (`dex_too_large`, `entry_size`); si falla otra reserva, el proceso aislado
aborta y la app lo ve como `analyzer_died`: el hash del archivo, ya guardado, sigue contando.

`nativeParseAnalysis(reply, kind)` valida en el proceso de la app una respuesta del analizador del
tipo `kind` (`app` o `file`) y devuelve el **mismo JSON re-serializado por Rust** (canónico: los
campos en el orden de la tabla, sin espacios). La longitud del array se comprueba **antes de
copiarlo** (`reply too large` si pasa de 256 KiB), después `kind` (como mucho 16 bytes; si no es
`app` ni `file`, `unknown reply kind`) y después el contenido (ver «Respuesta del analizador»).
`nativeAnalyzerVersion()` devuelve `ANALYZER_VERSION`: la app no guarda copia propia.

`nativeMatchHashes(scan, hashes)` vuelve a comparar hashes guardados (32 bytes cada uno, como
mucho 200 000) con la lista `hashes` del contexto, sin releer ningún APK, y devuelve un
`BooleanArray` en el mismo orden. Errores, por este orden: `too many hashes`, `hash must be 32
bytes` (comprobado con la longitud de cada array antes de copiarlo), `unknown scan handle`, `scan
has no hash list`.

`nativeScanClose(scan)` cierra el contexto. **Identificadores**: como los del filtro, empiezan en 1
y no se reutilizan; un id nunca repartido da `unknown scan handle` en los cinco métodos, y uno ya
cerrado también en `nativeHashApp`, `nativeAnalyzeAppFds` y `nativeMatchHashes`, mientras que
`nativeScanClose` sobre él no hace nada. El registro guarda un `Arc` de cada contexto y cada llamada lo clona bajo el cerrojo y
trabaja **fuera** de él: un análisis largo no bloquea las demás llamadas, y cerrar un contexto
mientras se analiza solo lo libera cuando ese análisis termina.

### Respuesta del analizador

Lo que el proceso aislado `:analyzer` devuelve a la app (`scan::reply`; spec del Plan 5b, §5.1, «El
resultado es no fiable»). La app **no se fía** de esos bytes: los valida con `nativeParseAnalysis`
antes de leer nada, y una respuesta que no valida cuenta como «No se pudo analizar». El analizador
no da veredicto ni calcula el hash del archivo entero.

Dos versiones, cuya única copia está en Rust:

- `PROTOCOL_VERSION = 1`: la forma de la respuesta y del contrato AIDL del proceso aislado.
- `ANALYZER_VERSION = 6`: las reglas y los límites del analizador. **Se sube con cada cambio que
  pueda alterar un resultado**, para que la app vuelva a analizar lo que vio un analizador anterior.
  La app la lee con `nativeAnalyzerVersion()` [N8]. El 2 (Tarea 29, auditoría Rust I2): una respuesta de
  archivo de más de 256 KiB acorta rutas y conserva primero las entradas marcadas y ejecutables antes de
  quitar ninguna. El 3 (oleada final del Plan 5b, auditoría del motor F1–F4 y menores): atributos AXML
  ilegibles, formatos solo-hash anidados, descriptores DEX de más de 4096 bytes, cabeceras locales fuera
  de un ZIP analizado y partes del nombre sin leer dejan el resultado parcial; se lee la cabecera PDF en
  los primeros 1024 bytes y los escapes `#xx` de los nombres PDF. También en el 3 (primera ronda de
  arreglos de la revisión del motor, antes de publicarse): un `android:permission` de componente que no
  es una cadena simple y cualquier contenedor reconocido que el motor no abre dejan el resultado parcial;
  segunda ronda: un componente sin permiso toma el de la aplicación, las firmas cortas se comprueban con
  su cabecera y se reconocen más contenedores e imágenes. El 4: el motor no cambia;
  se sube porque la app ya no da «Sin coincidencias» a una lectura de 0 bytes (`read_empty`), y las filas
  completas de tamaño 0 que guardó la versión 3 tienen que leerse otra vez. El 5: las imágenes de disco (tabla
  MBR o GPT, FAT, exFAT, NTFS, LUKS, XFS, APFS y HFS+) dejan el resultado parcial.
  El 6: las imágenes, el vídeo, el sonido y los tipos de letra tienen formato propio y solo se compara su hash; un
  archivo de más de 256 MiB se analiza por páginas; un GZIP con otro método que deflate no lo es; y un ZIP de dentro
  solo se abre si su directorio cabe en memoria con los de los que lo contienen, y el de fuera, si cabe el suyo. Una prueba
  (`tests/analyzer_codes.rs`) guarda la huella de las reglas de esta versión, con los datos que llevan dentro (`tests/data/analyzer_rules.txt`), y falla si
  cambia una cosa sin la otra.

Respuesta de una app (`kind` `app`, la del paso de rastreadores), JSON compacto, con los campos en
este orden:

```json
{"v":1,"kind":"app","analyzer":6,"trackers":["fake"],"issues":["not_zip"],"dex_bytes":1234}
```

| Campo | Significado |
|-------|-------------|
| `v` | `PROTOCOL_VERSION`. |
| `kind` | `app`. |
| `analyzer` | `ANALYZER_VERSION`. |
| `trackers` | Los `id` de trackers.json encontrados, ordenados y sin repetir. |
| `issues` | Los códigos de `ScanIssue` de por qué el paso quedó incompleto (vacía si analizó todos los DEX). |
| `dex_bytes` | Los bytes de DEX descomprimidos leídos, con el byte de sondeo: la app los resta de su presupuesto. |

Respuesta de un archivo (`kind` `file`, la de `nativeAnalyzeFileFd`; Plan 5b, Tarea 11), JSON
compacto, con los campos en este orden:

```json
{"v":1,"kind":"file","analyzer":6,"format":"apk","findings":[{"code":"embedded_executable","path":"a.zip!/b"}],
 "entries":[{"path":"a.zip!/b","sha256":"<64 hex>"}],"apk":{"package":"com.example","permissions":["…"],
 "accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":null,"trackers":["fake"]},
 "issues":["launcher_unknown"]}
```

| Campo | Significado |
|-------|-------------|
| `format` | El `FileFormat` en minúsculas (`zip`, `apk`, `officeopenxml`, `pdf`, `elf`, `pe`, `rar`, `sevenzip`, `gzip`, `tar`, `ole2`, `image`, `video`, `sound`, `font`, `other`); los cuatro de medios solo salen de `nativeAnalyzeFilePage`. |
| `findings` | `{code, path}`: un código de «Códigos de hallazgos» y la ruta interna (`""`: el propio archivo). Como mucho 1000. |
| `entries` | `{path, sha256}` de cada entrada leída entera, hash en hexadecimal en minúsculas. Como mucho 10 000. |
| `apk` | `null`, o los datos de un APK de primer nivel: `package` (`null` si no se leyó), `permissions`, los tres booleanos de componentes, `launcher` (`true`, `false` o `null`, que es **desconocido**: ni «oculta» ni «no oculta», y siempre con `launcher_unknown` o `manifest`) y `trackers`. Con el formato `apk` y solo con él. |
| `issues` | Los códigos de «Códigos de `issues`» de origen `scan::file` o la respuesta, sin repetir. **Vacía significa análisis completo.** |

**El codificador** (`encode_file_reply`) nunca escribe más de **256 KiB** y siempre escribe una
respuesta que el validador acepta. Lo que no cabe en los topes se deja fuera y se añade
`result_limit` (el resultado queda parcial, nunca completo): una ruta de más de 4096 bytes (se acorta,
ver abajo), hallazgos o entradas por encima de su tope, un `package` de más de 256 bytes (sale `null`),
un permiso vacío o de más de 256 bytes.

Si la respuesta pasa de 256 KiB (Tarea 29, auditoría Rust I2: el analizador no tiene la lista de
hashes, así que no puede dejar fuera precisamente la entrada que la app reconocería):

1. **ordena las entradas**: primero las que tienen un hallazgo, después las que por su contenido
   parecen ejecutables o instalables (ELF, PE, DEX o ZIP, como un APK o un JAR), después el resto,
   cada grupo en su orden; una entrada cuyo hash ya tiene otra anterior se deja fuera (su hash ya va);
2. **acorta las rutas** de hallazgos y entradas, todas a la misma longitud, la mayor que cabe: una
   ruta acortada es como mucho `…` y sus últimos bytes (el nombre de la entrada); puede quedar solo `…`, nunca vacía;
3. si ni con las rutas más cortas cabe, **deja fuera**, cada cosa desde el final y hasta que quepa:
   los permisos que no son `android.permission.*` (la puntuación de riesgo solo lee esos); las entradas
   que ni tienen hallazgo ni parecen ejecutables; los hallazgos salvo el primero (un archivo con
   hallazgos sigue teniendo uno); los demás permisos; y por último las entradas con hallazgo o
   ejecutables. Mientras tanto las rutas de los hallazgos (las que ve el usuario) tienen 32 bytes (`…` y
   los 32 últimos) y las de las entradas se quedan en `…` (nadie las lee), para conservar tantos hashes
   como quepan; si al final sobra sitio para todas las rutas con 32 bytes o más, se les da.

Una respuesta lleva como mucho unos 2 900 hashes distintos. Lo que aun así no cabe **queda fuera y el resultado es
«incompleto» (`result_limit`), nunca limpio**.

`parse_reply(bytes, kind)` (y `nativeParseAnalysis`) exige, por este orden:

1. como mucho **256 KiB** (`MAX_REPLY_BYTES`), mirado con la longitud antes de copiar nada (`reply too
   large`);
2. JSON con **exactamente** los campos de su `kind` (si es el esperado): ni uno de más
   (`deny_unknown_fields`; un campo del otro tipo tampoco, ni siquiera `null`), ni uno de menos (`apk`, `package` y
   `launcher` pueden ser `null` pero tienen que estar), ni repetido, cada uno de su tipo (la
   respuesta, `apk`, cada hallazgo y cada entrada son objetos, no arrays con los valores de sus
   campos; `kind` es una cadena, no `{"app":null}`); `trackers`
   con como mucho 256 elementos, `issues` con como mucho 16 (app) o 32 (archivo), `findings` 1000,
   `entries` 10 000 y `permissions` 1024 (la lista se corta al leer el elemento que pasa del tope).
   Si no, `invalid reply JSON: <detalle>`, recortado a 200 caracteres;
3. `v == PROTOCOL_VERSION` (`unsupported protocol version`), `analyzer == ANALYZER_VERSION`
   (`analyzer version mismatch`) y el `kind` esperado (`wrong reply kind`);
4. en una respuesta de app: cada `id` de `[a-z0-9-]{1,64}` (`invalid tracker id`) y sin repetidos
   (`duplicate tracker`); cada código de `issues`, uno de los de `ScanIssue::code` (`unknown issue
   code`) y sin repetidos (`duplicate issue`); `dex_bytes` como mucho 512 MiB más el byte de sondeo
   (`dex_bytes out of range`);
5. en una respuesta de archivo: `format` conocido (`unknown file format`); cada hallazgo con un código
   de `FINDING_CODES` (`unknown finding code`) y ruta de como mucho 4096 bytes (`path too long`); cada
   entrada con ruta de como mucho 4096 bytes (`path too long`) y `sha256` de 64 caracteres
   hexadecimales en minúsculas (`invalid entry hash`); en `apk`, `package` de como mucho 256 bytes
   (`package too long`), cada permiso de 1 a 256 bytes (`invalid permission`) y sin repetidos
   (`duplicate permission`), y los rastreadores como en la respuesta de app; cada código de `issues`,
   uno de `ISSUE_CODES` (los `probe_*` del gancho de prueba solo con `test-hooks`; `unknown issue
   code`) y sin repetidos (`duplicate issue`);
6. y, por último, que los campos de una respuesta de archivo casen entre sí (`inconsistent reply`;
   revisión de la Tarea 11, I1 y m1): `apk` no nulo con `format` `apk` y solo con él, un `launcher`
   nulo solo con `launcher_unknown` o `manifest` en `issues`, y los formatos `image`, `video`, `sound`
   y `font`, que solo se conocen por los primeros bytes, solo con `hash_only_format`. Así un dato
   desconocido nunca llega en una respuesta completa, aunque el analizador mienta.

Comprobar que `dex_bytes` no pasa de lo que se pidió y que cada `id` está en las firmas de la app es
cosa de la app, que sabe qué pidió (Plan 5b, Tarea 6); en una respuesta de archivo, que cada
rastreador esté en sus firmas lo comprueba la app (Tarea 14). Validar la respuesta más grande (256 KiB),
de los dos tipos, usa menos de 4 MiB de memoria (`tests/alloc_caps.rs`).

#### Páginas de un archivo grande

`scan::pages` analiza un archivo de más de 256 MiB **con las mismas reglas** que `scan::file`, por partes de
unos segundos y con otros límites. Todas las páginas juntas dicen lo mismo que una sola lectura con esos
límites (`tests/pages.rs` y el objetivo de fuzz `file_pages` lo comparan).

Una página es una respuesta de archivo con `kind` `page` y un campo más al final:

```json
{"v":1,"kind":"page","analyzer":6,"format":"zip","findings":[],"entries":[{"path":"a.txt","sha256":"<64 hex>"}],
 "apk":null,"issues":[],"next":null}
```

- **`next`**: dónde empieza la página siguiente, o `null` en la última. Es un texto de como mucho 400 bytes
  que la app guarda y devuelve **sin mirarlo**: no hay otro estado, así que se puede seguir en otro proceso.
  Solo vale con la misma `ANALYZER_VERSION`; con otra (`invalid cursor`) se empieza de nuevo.
- **La primera página** dice el formato y los datos de `apk`, enteros. Puede no llevar entradas.
  Lee como mucho 512 MiB descomprimidos para saber el formato (si no basta, `total`), más los DEX de un APK
  con los límites de siempre: puede pasar de `pageMs`.
  Las demás llevan `apk` `null`, el mismo `format` y las entradas y hallazgos que siguen.
- **El resultado es el de todas las páginas**: sus listas y sus motivos juntos. Está completo solo cuando ha
  llegado la que tiene `next` `null`, **ninguna** lleva motivos y el archivo ha tenido en todas la misma
  identidad, el mismo tamaño y la misma fecha. Las tres cosas las comprueba la app; si falta una, es parcial.
- **`changed`** es un motivo que solo existe en una página, solo y sin nada más: el archivo no es el de la
  página anterior. En un ZIP se compara el SHA-256 de su índice (desde su primer registro hasta el final del
  archivo), y un cursor después de su última entrada, o de lo último que hay en una, también es de otro; en los
  demás se compara el del principio y el del final (64 KiB cada uno). Eso no ve un cambio en medio de
  los datos: que sea el mismo archivo (su identidad, tamaño y fecha) lo comprueba la app en cada página.
  Ese análisis no sigue: se empieza de nuevo, o queda parcial.

**Límites**, del archivo entero y no de cada página (`next` lleva la cuenta): 4 GiB de archivo
(`structure_too_large`), 10 000 entradas, 8 GiB descomprimidos, 1000 hallazgos; proporción, profundidad e
índice, como en `scan::file`. Una página dura como mucho 15 minutos; los 15 minutos del archivo los suma la
app, que da en `budgetMs` los que quedan. Una página termina con la entrada que esté leyendo, así que una
sola entrada enorme puede pasar de `pageMs`. Tras `time_limit`, `entries` o `total` no hay página siguiente.

**Una entrada de más de 64 MiB se lee en flujo** (hasta 8 GiB): su hash y lo que dicen sus bytes, las mismas
reglas. Si puede ser un ZIP no se abre, y su motivo es `entry_size` (o `unreadable` si lo que tiene es una
cabecera de ZIP que no está al final): su hash se compara y el resultado es parcial. Un manifiesto de más de
64 MiB no se lee (`entry_size`).

**Fotos, vídeo, sonido y fuentes** de más de 256 MiB, por sus primeros bytes y si el archivo no termina como
un ZIP ni es un PDF: su formato, `hash_only_format` y nada más, también por encima de 4 GiB.

Las rutas de una página se acortan como en la respuesta de archivo, sin motivo: las de las entradas a 64
bytes (lo que las identifica es su hash) y las de los hallazgos a 1024. Si los permisos de un APK no caben
en la primera página, quedan fuera los últimos que no son `android.permission.*`, con `result_limit`.

`parse_page(bytes, cursor)` exige lo mismo que `parse_reply` y, además: que `cursor` sea uno; en una página
que no es la primera, `apk` `null` y el formato de su cursor; `changed` solo y nunca en la primera
(`inconsistent reply`); y que `next` sea un cursor del mismo archivo y **más adelante** que `cursor`
(`invalid cursor`): una cadena de páginas siempre termina. Una página trae **tantas** entradas y hallazgos como
cuentan su cursor y `next` entre los dos, y la última, como mucho los que quedan (`inconsistent reply`): todas las
páginas juntas nunca pasan de 10 000 entradas y 1000 hallazgos.

#### Códigos de `issues`

Una sola tabla para todos los motivos de un análisis de archivo incompleto (Plan 5b, S16): los del
analizador (`scan::file`, ver «Análisis de archivos»), el que añade el codificador de la respuesta,
el del hash en el proceso de la app y los de la cola de la app. `korin_core::scan::reply::ISSUE_CODES`
es la copia en Rust de las filas cuyo origen es el analizador (`scan::file` y la respuesta), en este
orden: son los únicos que una respuesta puede traer. Una prueba (`tests/file_scan.rs`,
`issue_codes_match_formats_table`) compara las dos. `AnalyzerCodes` (Kotlin, `core/AnalyzerCodes.kt`)
es la copia de la app de **esta tabla entera** y de la siguiente (`ISSUES`, todos los códigos en este orden;
`APP_QUEUE`, los de origen `nativeHashFd` y cola de la app) y de la de hallazgos (`FINDINGS`, con `apk_high_risk` y
`stalkerware_list_match`, que añade la app: `APP_FINDINGS`); una prueba de la app (`AnalyzerCodesTest`) la compara con este fichero, y la prueba
de textos exige un texto por código.

El fichero común de códigos es `core/crates/korin-core/tests/data/analyzer_codes.tsv`: la cabecera `set` y `code`, y
una línea por código, separada por un tabulador y en el orden de su tabla. Conjuntos: `reply_kind`, `file_format`,
`file_finding` y `app_finding` (hallazgos), `file_issue` y `queue_issue` (motivos), `page_issue` (`changed`) y
`app_issue` (el paso de rastreadores de una app). `tests/analyzer_codes.rs` lo compara con el motor y con este
documento, y `AnalyzerCodesTest` con la app: un código nuevo en uno solo de los sitios es un fallo.

Los `probe_*` del gancho de prueba no están aquí: solo existen con
`test-hooks`.

| Código | Origen | Significado |
|--------|--------|-------------|
| `structure_too_large` | `scan::file` | El archivo pasa de 256 MiB: no se lee nada; solo cuentan su hash y la regla del nombre. |
| `hash_only_format` | `scan::file` | RAR, 7z, gzip, tar u OLE2 (`.doc`, `.xls`, `.ppt`), o cualquier otro contenedor que el motor reconoce y no abre (bzip2, xz, zstd, CAB, ar/deb, cpio, ISO, imágenes de disco y de Android…; revisión I2, N4; la lista no es cerrada), el archivo o una entrada a cualquier profundidad: sin lector propio, solo cuenta su hash. |
| `depth` | `scan::file` | Un comprimido anidado a más de 3 niveles. |
| `entries` | `scan::file` | Más de 10 000 entradas; el recorrido para. |
| `total` | `scan::file` | Más de 512 MiB descomprimidos en total; el recorrido para. |
| `entry_size` | `scan::file` | Una entrada de más de 64 MiB (primer nivel) o de 32 MiB (anidada), o sin memoria para leerla: el análisis sigue con las demás. |
| `ratio` | `scan::file` | Una entrada que se expande más de 100 veces (un DEX también). |
| `directory` | `scan::file` | Un directorio central de más de 32 MiB, o que necesita más de 256 KiB de búsqueda; o que pasa de 148 MiB en memoria o, en un ZIP de dentro, de 64 MiB con los de los que lo contienen. |
| `zip64_locator` | `scan::file` | Un localizador ZIP64 que no apunta a su registro. |
| `unicode_path` | `scan::file` | Los lectores no coinciden en el nombre de una entrada («Unicode Path» o cabecera local). |
| `duplicate_names` | `scan::file` | Un comprimido repite un nombre de entrada. |
| `name_too_long` | `scan::file` | Un nombre o ruta de entrada demasiado largos: se hashea, no se recorre. |
| `dex_invalid` | `scan::file` | Un DEX de primer nivel de un APK que no se puede leer o no es un DEX válido, o con algún descriptor de tipo que no se leyó (más de 4096 bytes o sin terminar). |
| `dex_too_large` | `scan::file` | Un DEX de más de 64 MiB, o más de 512 MiB de DEX en el archivo. |
| `manifest` | `scan::file` | El manifiesto de un APK está repetido, es ilegible o está cortado, o no nombra paquete: sus datos son desconocidos. |
| `launcher_unknown` | `scan::file` | El manifiesto de un APK se leyó entero, pero si la app muestra icono en el lanzador depende de algo que solo el dispositivo resuelve (una referencia, un `mimeGroup`, un `android:featureFlag`…): `launcher` es `null`, que no es «no oculta». |
| `unreadable` | `scan::file` | Error de lectura, archivo más corto que su tamaño, comprimido o entrada ilegibles, cabeceras locales que no coinciden con el directorio central, o una cabecera local de ZIP en unos bytes que no se recorren como ZIP. |
| `time_limit` | `scan::file` | Venció el plazo (60 s o el que dio la app); el análisis para. |
| `findings_cap` | `scan::file` | Más de 1000 hallazgos: los demás se descartan. |
| `result_limit` | respuesta del analizador (Tarea 11) | Algo no cabía en los topes de la respuesta o en sus 256 KiB: se acortaron rutas o se dejó fuera parte (ver «El codificador»). |
| `too_large` | `nativeHashFd` (Tarea 11) | El archivo pasa de 4 GiB: sin hash. |
| `analyzer_died` | cola de la app (Tarea 16) | El proceso aislado murió analizando el archivo. |
| `analyzer_timeout` | cola de la app (Tarea 16) | El proceso aislado no contestó a tiempo y se desenlazó. |
| `analyzer_unavailable` | cola de la app (Tarea 16) | No se pudo enlazar el proceso aislado. |
| `invalid_reply` | cola de la app (Tarea 16) | La respuesta del analizador no validó. |
| `no_hash_list` | cola de la app (Tarea 16) | No hay lista `hashes` instalada: solo reglas. |
| `engine_unavailable` | cola de la app (Tarea 16) | El motor nativo no está disponible. |
| `size_unconfirmed` | cola de la app (Tarea 29, CRY-021) | Un archivo elegido o compartido sin tamaño declarado llegó por un descriptor que no es un archivo normal (una tubería): nada confirma que la copia sea el archivo entero. Una coincidencia de hash sigue valiendo. |
| `read_empty` | cola de la app | La lectura del archivo dio 0 bytes. A través del montaje EgtKorin no distingue un archivo vacío de uno que Android entrega vacío aunque tenga contenido, así que una lectura vacía nunca es «Sin coincidencias»: es una fila incompleta con este código, un límite declarado como `hash_only_format` (no retiene el módulo, no avisa) que además no respalda ningún positivo. Sola en una fila se muestra como «Leído vacío», contada aparte y la última, nunca entre los fallos ni como «Análisis parcial»; junto a otro código de fallo, la fila es ese fallo. Lo añade `FileVerdicts.decide` para todo el que decide (la cola y un archivo elegido o compartido). |

#### Códigos de los archivos grandes y del analizador cerrado

Más motivos que solo pone la app, nunca una respuesta del analizador: los de un archivo de más de 256 MiB y los de quién
cerró el proceso aislado. `changed` lo dice el motor en una página (`page_issue` del fichero común) y la app lo guarda con
ese nombre. Van en `AnalyzerCodes` detrás de los de la tabla anterior, en este orden, y cada uno tiene su texto.

| Código | Origen | Significado |
|--------|--------|-------------|
| `large_waiting` | cola de la app | Un archivo de más de 256 MiB cuyo hash entero ya se ha comparado y que espera su turno para leerse por páginas (o para la siguiente). No dice que el análisis se cortara: sigue después. Retiene el módulo, contado aparte de los fallos. |
| `large_not_compared` | cola de la app | Un archivo de más de 4 GiB que espera su turno incluso para calcular su hash: aún no se ha comparado con nada. Retiene el módulo como `large_waiting`. |
| `large_media_hash_only` | cola de la app | `hash_only_format` de una foto, un vídeo, un sonido o una fuente de más de 256 MiB: el mismo límite declarado, con su propio texto. |
| `changed` | cola de la app | Un archivo de más de 256 MiB cambió dos veces mientras se leía por páginas (su identidad, su tamaño, sus fechas o lo que dice la propia página) y sus bytes ya no eran los mismos. La primera vez se empieza de nuevo; la segunda acaba parcial con este código. |
| `analyzer_killed_retry` | cola de la app | Android cerró el analizador por falta de memoria, o alguien lo mató con `SIGKILL`, mientras analizaba el archivo: no es culpa del archivo y se vuelve a intentar, con las esperas y el tope (6) de una lectura corta. |
| `analyzer_killed` | cola de la app | Lo mismo, sin más intentos: seis veces con ese contenido y ese analizador, o dos en la misma página de un archivo grande. |

#### Códigos de hallazgos

`FINDING_CODES` (Rust) y `FindingCode::code` son la copia de las filas de origen `scan::file`, en este
orden; `apk_high_risk` y `stalkerware_list_match` los añade la app: una respuesta que traiga uno no vale. `AnalyzerCodes.FINDINGS` (Kotlin)
es la tabla entera.

| Código | Origen | Significado |
|--------|--------|-------------|
| `office_macro` | `scan::file` | Un `vbaProject.bin` (documento Office con macros). |
| `embedded_apk` | `scan::file` | Un APK (por su nombre, o un ZIP anidado con manifiesto) dentro de un archivo que no es un APK. |
| `embedded_executable` | `scan::file` | Un ELF, o un PE con cabecera válida, dentro de un contenedor (en un APK, ni PE ni `lib/<abi>/*.so`). |
| `pdf_javascript` | `scan::file` | Un PDF con `/JavaScript` o `/JS` en sus bytes tal cual. |
| `double_extension` | `scan::file` | Un nombre de entrada con doble extensión engañosa. |
| `misleading_name` | `scan::file` | Un nombre de entrada con caracteres de control de dirección. |
| `apk_high_risk` | app (Tarea 14) | Un APK con riesgo alto según `RiskScorer.scoreApkFile`, que puntúa solo los datos conocidos: un `launcher` desconocido no cuenta ni como «oculta» ni como «no oculta» (`Risk.unknown`); su `launcher_unknown` deja el resultado parcial. |
| `stalkerware_list_match` | app | El hash del archivo (ruta nula) o el de una entrada (su ruta) está en la lista `stalkerware`. Es un riesgo que se señala: nunca una coincidencia de malware, y por él no se mueve nada. |

**Ganchos de prueba** (función de cargo `test-hooks`; solo la `.so` de la APK de depuración, como
`heap-stats`; `release.yml` comprueba que el motor de release no la tiene y `core.yml` que nada más
la activa, tampoco `core/fuzz`). En el paso de rastreadores, una entrada de nivel superior llamada
`egtkorin-test-hook-crash` **aborta el proceso**, y una llamada `egtkorin-test-hook-hang` se queda
**dormida para siempre** sin mirar el plazo, como un analizador atascado. Las pruebas en el emulador
los usan para comprobar la caída y el cuelgue del proceso aislado (Tarea 7). Sin la función, esas
entradas son entradas como cualquier otra.

### Errores

Cualquier fallo (firma o JSON inválidos, límites, argumento `null` (mensaje `null argument:
<nombre>`, p. ej. `null argument: sig`; un elemento `null` de `publicKeysHex`, `paths` o `hashes` da `null argument: <nombre>`), error de JNI) y
cualquier pánico de Rust lanzan `io.github.egt17baa.egtkorin.core.KorinException(code, message)`,
con constructor `(String, String)` (`(Ljava/lang/String;Ljava/lang/String;)V`): `code` es el
**código** estable del fallo y `message` el texto de siempre. Kotlin decide por el código
(`KorinException.kind`, `KorinErrorKind`), **nunca** por el texto ni por un prefijo; un código que
Kotlin no conoce se lee como `INTERNAL`, y el constructor `(String)` de Kotlin (solo mensaje) también
da `INTERNAL`. `CsvHashError` (`korin lists build`) no cruza JNI y no tiene código. Lo hace la política
de errores propia de `korin-jni` (`ThrowKorinAndDefault`): si no puede lanzar `KorinException`, lanza
`RuntimeException` con el mismo mensaje, y si tampoco queda ninguna excepción pendiente llama a
`FatalError`; un método nativo nunca devuelve su valor por defecto (`null`/`0`) sin excepción.

| Código | `KorinErrorKind` | Cuándo | Mensajes |
|---|---|---|---|
| `io` | `IO` | Un fichero no se puede abrir o leer (almacenamiento: vale reintentar) | `cannot read list …` (salvo memoria agotada, abajo), `read error: …` |
| `content` | `CONTENT` | Tamaño, hash, formato, firma o JSON que no casan | `signature must be 64 bytes`, `bad signature`, `invalid manifest JSON`, `invalid manifest: …`, `file size does not match manifest`, `file hash does not match manifest`, `invalid list …` (salvo memoria agotada), `invalid filter config: …` (salvo la ruta y el tope de `allow`), `invalid filter configuration: …`, `more than one list for category …`, `invalid trackers: …` (salvo `too many trackers`), `invalid reply JSON: …` y el resto de errores de la respuesta del analizador (`wrong reply kind`, `unknown file format`, `unknown finding code`, `path too long` de una respuesta, `invalid entry hash`, `package too long`, `invalid permission`, `duplicate permission`, `inconsistent reply`, `invalid cursor`…) |
| `limit` | `LIMIT` | Por encima de un límite | `manifest larger than 1 MiB`, `list file larger than 64 MiB`, `list … is larger than 67108864 bytes`, `configJson`/`upstreamJson`/`trackersJson larger than 1 MiB`, `need 1 to 8 public keys`, `need 1 to 64 paths`, `need 1 to 64 fds`, `budget out of range`, `dex budget out of range`, `too many hashes`, `too many scan contexts`, `invalid trackers: too many trackers: …`, `reply too large`, `name too long`, `filter ids exhausted`, `scan ids exhausted`, `invalid filter config: allow has more than 10000 entries` (CORE-P09); los del comprobador, en § Comprobador: configuración, informe y errores, «Errores del comprobador» |
| `memory` | `MEMORY` | Una reserva de memoria falló (el proceso no aborta) | `cannot read list …: out of memory`, `invalid list …: not enough memory for the hash list`, `invalid list …: not enough memory for the list` |
| `argument` | `ARGUMENT` | Un argumento de la app que no vale | `null argument: …`, `wrong element type: …`, `list path must be absolute` (también dentro de `invalid filter config: …`), `list path too long`, `path must be absolute`, `path too long`, `sha256 must be 64 lowercase hex characters`, `hash must be 32 bytes`, `public key must be 64 lowercase hex characters`, `bad public key`, `negative size`, `unknown list kind`, `unknown reply kind`, `invalid fd`, `invalid tun fd`, `max must not be negative`, `unknown filter handle`, `filter is stopped`, `filter is a pass-through`, `unknown scan handle`, `scan has no hash list` |
| `internal` | `INTERNAL` | Un pánico, un fallo de JNI o lo que no debería pasar | `internal error (panic in native code)`, `JNI error: …`, `filter setup failed: …`, `the filter is not running`, `system random number generator failed` dentro de `invalid list …` |

Quién decide por el código: `PointerRecovery` (`checkListAt`: `IO` es almacenamiento, el resto un
fichero que no casa; en la recuperación del puntero, solo `CONTENT` y `LIMIT` (`KorinErrorKind.judgesInput`) son
un veredicto: cualquier otro tipo de `nativeVerifyManifest` o de la comprobación de una lista deja la recuperación
sin concluir, nunca la vacía), `FilterRunner` (una lista que `nativeValidateListFile` rechaza con `CONTENT` o
`LIMIT` queda fuera; con otro tipo, el filtro arranca sin ella y la vuelve a comprobar más tarde) y el
paso de carga de `ListsUpdater` (`checkListAt` y `nativeValidateListFile`, dentro de `engine()`:
solo `CONTENT` y `LIMIT` son `BAD_FILE`; cualquier otro tipo es `STORAGE`, transitorio), la nueva comprobación de las
claves (`revalidate`: solo `CONTENT` y `LIMIT` cuentan como firma que ya no verifica y llevan a `reset()`; cualquier
otro tipo es un error de almacenamiento y no toca nada) y la instantánea de la APK (`BundledLists`: solo `CONTENT` y
`LIMIT` la hacen `Invalid`; con otro tipo queda `Unchecked`, sin veredicto) (Tarea 19, arrastre de la 26). La verificación de la firma y del JSON del manifiesto (`BAD_SIGNATURE` frente a `BAD_FILE`) sigue
decidiendo por el texto fijo `invalid manifest JSON` y no cambia. En el análisis de apps
(`failureOf`), cualquier `KorinException`, también `MEMORY`, es `ENGINE_ERROR`. Nunca se propaga un pánico a la JVM: cada punto de entrada lo captura
(`catch_unwind`) y el perfil `release` mantiene `panic = "unwind"`; `korin-jni` se niega a
compilar (`compile_error!`) si cualquier configuración lo cambia a `abort`. El mensaje de un pánico es
`internal error (panic in native code)`; el resto de mensajes son los de `korin-core` (p. ej.
`bad signature`, `file hash does not match manifest`). Si ya hay una excepción Java pendiente (p.
ej. `OutOfMemoryError`), se deja esa.

Las `.so` de Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `minSdk` 34) se enlazan con
`-z max-page-size=16384` (`core/.cargo/config.toml`): todos los segmentos `LOAD` tienen alineación
`0x4000` (páginas de 16 KB). Cargo lee esa configuración desde el directorio actual y una variable
`RUSTFLAGS` la sustituye: compilar desde `core/` y sin `RUSTFLAGS`. La feature `jvm-test` (prueba en
la JVM del host) es solo para el host: con `target_os = "android"` no compila (`compile_error!`).
