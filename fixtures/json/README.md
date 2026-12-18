# Shared JSON fixtures

One directory per JSON document that more than one reader of the project parses
(decisions-7 §18.4). Every reader runs every file of the directory through its
parser in a test of its own: a file named `accept-*.json` must be accepted, a file
named `reject-*.json` must be rejected, by each reader. So the readers cannot
disagree on odd encodings (array form, duplicate keys, BOM, CR/tab whitespace,
unknown fields, numbers as text or out of range, `NaN`, lone surrogates, bytes that
are not UTF-8, trailing data) or on the rules of the format.

- `trackers/`: `data/trackers.json` (docs/formats.md, «trackers.json»). Readers:
  the engine (`TrackerDb::from_json`, core/crates/korin-core/tests/trackers.rs), the
  app (`TrackerSignatures`, android/app/src/test/.../apps/TrackerSignaturesTest.kt)
  and the data check (scripts/test_data_files.py).
- `sources/`: `data/sources.json` (docs/formats.md, «sources.json»). Readers: `korin
  lists build` (`parse_sources`, core/crates/korin-cli/src/build.rs) and the fetcher
  (`load_sources`, scripts/test_fetch_sources.py). The fetcher runs first and checks
  less: these files pin the encodings and the shape and type of every field both
  read; rules only the build applies (kinds, formats, URLs, bounds) are tested in
  korin-cli alone.
- `manifest/`: the signed lists manifest, a **published** format (docs/formats.md,
  «Manifiesto»). One authority: what `korin manifest verify` accepts
  (`validate_manifest_json`, core/crates/korin-core/tests/manifest.rs). These files are
  at the JSON level only (BOM, repeated keys, NaN and Infinity, numbers out of a double's
  range, lone surrogates, a
  boolean where a number goes, bytes that are not UTF-8, trailing data, comments):
  every Python reader of a manifest refuses what the engine refuses for those
  reasons (scripts/test_strict_json.py). The manifest's field rules are tested in
  Rust only (decisions-7 §20.1).

The files are bytes, not text: some are not UTF-8 on purpose. Do not reformat them.
