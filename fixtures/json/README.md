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

The files are bytes, not text: some are not UTF-8 on purpose. Do not reformat them.
