// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! What the app must know of the analyzer: every code it may answer, in the one file that the app reads too
//! (`data/analyzer_codes.tsv`), and that a change of its rules comes with a new version (`data/analyzer_rules.txt`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use korin_core::hashset::sha256_reader;
use korin_core::scan::pages::CHANGED;
use korin_core::scan::reply::{FINDING_CODES, ISSUE_CODES};
use korin_core::scan::{
    ANALYZER_VERSION, FileFormat, FileIssue, FindingCode, ReplyKind, ScanIssue,
};

fn here(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn read(path: &str) -> String {
    fs::read_to_string(here(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The codes of each set of the common file, in its order.
fn sets() -> BTreeMap<String, Vec<String>> {
    let file = read("tests/data/analyzer_codes.tsv");
    let mut lines = file.lines();
    assert_eq!(lines.next(), Some("set\tcode"));
    let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        let (set, code) = line
            .split_once('\t')
            .unwrap_or_else(|| panic!("no tab: {line:?}"));
        let is_word = |word: &str| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        assert!(is_word(set) && is_word(code), "{line:?}");
        let codes = sets.entry(set.to_string()).or_default();
        assert!(!codes.iter().any(|c| c == code), "twice: {line:?}");
        codes.push(code.to_string());
    }
    sets
}

/// The codes written in the `code` function of `name`: a new one is there although no list has it.
fn written(source: &str, name: &str) -> Vec<String> {
    let arm = format!("{name}::");
    let arms = source.lines().filter_map(|line| {
        let (of, code) = line.trim().split_once(" => \"")?;
        of.starts_with(&arm)
            .then(|| code.trim_end_matches("\",").to_string())
    });
    arms.collect()
}

/// The kinds of reply: the ones of [`ReplyKind`], and a page.
fn written_kinds(reply: &str) -> Vec<String> {
    let mut kinds = written(reply, "ReplyKind");
    assert!(
        kinds
            .iter()
            .all(|kind| ReplyKind::from_code(kind).is_some())
    );
    assert!(read("src/scan/pages.rs").contains("const KIND: &str = \"page\";"));
    kinds.push("page".to_string());
    kinds
}

#[test]
fn every_code_is_in_the_common_file() {
    let sets = sets();
    let (app, file) = (read("src/scan/app.rs"), read("src/scan/file.rs"));
    let reply = read("src/scan/reply.rs");
    let codes = |codes: &[&str]| codes.iter().map(|c| c.to_string()).collect::<Vec<_>>();
    let formats: Vec<&str> = FileFormat::ALL.iter().map(|f| f.code()).collect();
    let findings: Vec<&str> = FindingCode::ALL.iter().map(|f| f.code()).collect();
    let app_issues: Vec<&str> = ScanIssue::ALL.iter().map(|i| i.code()).collect();
    let mut file_issues: Vec<&str> = FileIssue::ALL.iter().map(|i| i.code()).collect();
    // The reply's own, which no reading gives.
    file_issues.push("result_limit");
    for (set, listed, written) in [
        ("app_issue", codes(&app_issues), written(&app, "ScanIssue")),
        (
            "file_finding",
            codes(&findings),
            written(&file, "FindingCode"),
        ),
        ("file_format", codes(&formats), written(&file, "FileFormat")),
        ("page_issue", codes(&[CHANGED]), codes(&[CHANGED])),
    ] {
        assert_eq!(sets.get(set), Some(&listed), "{set}");
        assert_eq!(listed, written, "{set}: not all of them are listed");
    }
    let mut written = written(&file, "FileIssue");
    written.push("result_limit".to_string());
    assert_eq!(sets.get("file_issue"), Some(&codes(&file_issues)));
    assert_eq!(codes(&file_issues), written);
    assert_eq!(codes(&file_issues), ISSUE_CODES);
    assert_eq!(codes(&findings), FINDING_CODES);
    // And the kind of a page's.
    let kinds = written_kinds(&reply);
    assert_eq!(sets.get("reply_kind"), Some(&kinds));
    // The ones that the app adds, and none of another name.
    let names: Vec<&str> = sets.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "app_finding",
            "app_issue",
            "file_finding",
            "file_format",
            "file_issue",
            "page_issue",
            "queue_issue",
            "reply_kind"
        ]
    );
}

/// The codes of the table under `heading` in `docs/formats.md`.
fn table(heading: &str) -> Vec<String> {
    let doc = read("../../../docs/formats.md");
    let start = doc.find(heading).unwrap_or_else(|| panic!("{heading}"));
    let rows = doc.get(start..).unwrap_or_default().lines();
    rows.skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .filter_map(|line| Some(line.strip_prefix("| `")?.split_once('`')?.0.to_string()))
        .collect()
}

#[test]
fn the_common_file_says_what_the_document_says() {
    let sets = sets();
    for (heading, of_engine, of_app) in [
        ("#### Códigos de `issues`", "file_issue", "queue_issue"),
        ("#### Códigos de hallazgos", "file_finding", "app_finding"),
    ] {
        let both = [&sets[of_engine][..], &sets[of_app][..]].concat();
        assert_eq!(table(heading), both, "{heading}");
    }
}

/// The source of a rule without its comments and its tests.
fn rules_of(path: &Path) -> String {
    let source = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let source = match source.find("#[cfg(test)]\nmod tests {") {
        Some(tests) => &source[..tests],
        None => &source[..],
    };
    let lines = source.lines().map(str::trim);
    lines
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// The data files that a source takes in when it is built.
fn data_of(path: &Path, rules: &str) -> Vec<PathBuf> {
    let uses = ["include_str!(", "include_bytes!("].map(|name| rules.split(name).skip(1));
    let uses = uses.into_iter().flatten();
    uses.map(|rest| {
        let file = rest
            .trim_start()
            .strip_prefix('"')
            .and_then(|rest| rest.split_once('"'));
        let (file, _) = file.unwrap_or_else(|| panic!("{}: not a plain path", path.display()));
        path.parent().expect("parent").join(file)
    })
    .collect()
}

/// The constants of `check/limits.rs` that the rules name.
fn limits_in(rules: &str) -> String {
    let limits = rules_of(&here("src/check/limits.rs"));
    let named = |line: &&str| {
        let name = line
            .strip_prefix("pub const ")
            .and_then(|line| line.split_once(':'));
        name.is_some_and(|(name, _)| rules.contains(name))
    };
    limits
        .lines()
        .filter(named)
        .map(|line| format!("{line}\n"))
        .collect()
}

/// The fingerprint of what decides a result: the analyzer, what it takes from the rest of the engine, the data built
/// into them and the crates that read a ZIP.
fn fingerprint() -> String {
    let mut files: Vec<PathBuf> = fs::read_dir(here("src/scan"))
        .expect("src/scan")
        .map(|entry| entry.expect("entry").path())
        .collect();
    files.extend(
        ["hashset.rs", "check/fold.rs", "check/confusables.rs"].map(|file| here("src").join(file)),
    );
    files.sort();
    let mut all = String::new();
    let mut data = Vec::new();
    for file in files {
        let name = file.file_name().expect("name").to_string_lossy();
        let rules = rules_of(&file);
        data.extend(data_of(&file, &rules));
        all += &format!("== {name}\n{rules}");
    }
    let limits = limits_in(&all);
    assert!(limits.contains("MAX_PROTOTYPE_CHARS"), "{limits}");
    all += &format!("== limits\n{limits}");
    let names: Vec<_> = data.iter().filter_map(|file| file.file_name()).collect();
    assert!(names.contains(&"confusables.txt".as_ref()), "{names:?}");
    for file in data {
        let bytes = fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let name = file.file_name().expect("name").to_string_lossy();
        let sum = sha256_reader(&bytes[..]).expect("sha256");
        all += &format!("== {name} {}\n", hex::encode(sum));
    }
    let lock = read("../../Cargo.lock");
    for name in ["flate2", "zip", "zlib-rs"] {
        let mut packages = lock.split("[[package]]\n");
        let package = packages.find(|p| p.starts_with(&format!("name = \"{name}\"\n")));
        let version = package.and_then(|p| p.lines().nth(1));
        all += &format!("== {name} {}\n", version.expect(name));
    }
    hex::encode(sha256_reader(all.as_bytes()).expect("sha256"))
}

/// The app looks again at what an older analyzer saw, and knows it by the version alone.
#[test]
fn a_change_of_the_rules_comes_with_a_new_version() {
    let now = format!("{ANALYZER_VERSION} {}\n", fingerprint());
    let noted = read("tests/data/analyzer_rules.txt");
    assert_eq!(
        noted, now,
        "the analyzer changed: if any result may be another, raise ANALYZER_VERSION. Then write the line on the \
         right in tests/data/analyzer_rules.txt"
    );
}
