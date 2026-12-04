// SPDX-License-Identifier: Apache-2.0
use std::io::{Cursor, Write};

use korin_core::hashset::sha256_reader;
use korin_core::scan::{Limits, walk_zip};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, data) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn nest(levels: usize, leaf: &[u8]) -> Vec<u8> {
    // level 1 is the outermost archive; the leaf file lives in level `levels`.
    let mut cur = build(&[("leaf.txt", leaf)]);
    for i in (1..levels).rev() {
        cur = build(&[(&format!("l{i}.zip"), &cur)]);
    }
    cur
}

fn noop() -> impl FnMut(&korin_core::scan::Entry, &[u8]) {
    |_, _| {}
}

#[test]
fn flat_zip_two_entries() {
    let z = build(&[("a.txt", b"hello"), ("b/c.txt", b"world")]);
    let w = walk_zip(&z, "x.zip", &Limits::default(), &mut noop());
    assert!(!w.incomplete);
    assert_eq!(w.entries.len(), 2);
    assert_eq!(w.entries[0].path, "x.zip!/a.txt");
    assert_eq!(w.entries[1].path, "x.zip!/b/c.txt");
    assert_eq!(w.entries[0].sha256, sha256_reader(&b"hello"[..]).unwrap());
    assert_eq!(w.entries[1].sha256, sha256_reader(&b"world"[..]).unwrap());
    assert_eq!(w.entries[0].size, 5);
}

#[test]
fn nested_zip_path() {
    let inner = build(&[("x.txt", b"deep")]);
    let outer = build(&[("inner.zip", &inner)]);
    let mut visited = Vec::new();
    let w = walk_zip(&outer, "outer.zip", &Limits::default(), &mut |e, _| {
        visited.push(e.path.clone())
    });
    assert!(!w.incomplete);
    assert!(
        w.entries
            .iter()
            .any(|e| e.path == "outer.zip!/inner.zip!/x.txt")
    );
    assert!(w.entries.iter().any(|e| e.path == "outer.zip!/inner.zip"));
    assert!(visited.contains(&"outer.zip!/inner.zip!/x.txt".to_string()));
}

#[test]
fn zip_bomb_total_budget() {
    let big = vec![0u8; 50 * 1024 * 1024];
    let z = build(&[("bomb.bin", &big), ("after.txt", b"after")]);
    // No ratio cap, so the 10 MiB total budget is the binding limit.
    let limits = Limits {
        max_total_uncompressed: 10 * 1024 * 1024,
        max_ratio: u64::MAX,
        ..Limits::default()
    };
    let mut visited = 0;
    let w = walk_zip(&z, "bomb.zip", &limits, &mut |_, _| visited += 1);
    assert!(w.incomplete);
    // The walk stops once the budget is spent: no later entry is even read.
    assert!(w.entries.is_empty());
    assert_eq!(visited, 0);
}

#[test]
fn high_ratio_entry_rejected() {
    let z = build(&[("z.bin", &vec![0u8; 4 * 1024 * 1024])]);
    let limits = Limits {
        max_ratio: 10,
        max_total_uncompressed: u64::MAX,
        max_entry_size: u64::MAX,
        ..Limits::default()
    };
    let w = walk_zip(&z, "z.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert!(w.entries.is_empty());
}

#[test]
fn depth_limit_five_levels() {
    let z = nest(5, b"bottom");
    let limits = Limits {
        max_depth: 3,
        ..Limits::default()
    };
    let w = walk_zip(&z, "top.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert!(!w.entries.iter().any(|e| e.path.ends_with("leaf.txt")));
    // Level 3 archive is walked: its entry l3.zip (level 4 archive) is listed but not entered.
    assert!(
        w.entries
            .iter()
            .any(|e| e.path == "top.zip!/l1.zip!/l2.zip!/l3.zip")
    );
    assert!(!w.entries.iter().any(|e| e.path.contains("l4.zip")));
}

#[test]
fn depth_limit_exact_fit_is_complete() {
    let z = nest(3, b"bottom");
    let limits = Limits {
        max_depth: 3,
        ..Limits::default()
    };
    let w = walk_zip(&z, "top.zip", &limits, &mut noop());
    assert!(!w.incomplete);
    assert!(w.entries.iter().any(|e| e.path.ends_with("leaf.txt")));
}

#[test]
fn not_a_zip() {
    let w = walk_zip(
        b"this is definitely not a zip",
        "x.zip",
        &Limits::default(),
        &mut noop(),
    );
    assert!(w.entries.is_empty());
    assert!(w.incomplete);
    let w = walk_zip(b"", "x.zip", &Limits::default(), &mut noop());
    assert!(w.entries.is_empty());
    assert!(w.incomplete);
}

#[test]
fn max_entries_one() {
    let z = build(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
    let limits = Limits {
        max_entries: 1,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert_eq!(w.entries.len(), 1);
    assert!(w.incomplete);
}

#[test]
fn truncated_zip() {
    let z = build(&[("a.txt", &vec![7u8; 5000]), ("b.txt", b"bbb")]);
    let w = walk_zip(&z[..z.len() / 2], "x.zip", &Limits::default(), &mut noop());
    assert!(w.incomplete);
}

#[test]
fn entry_size_is_the_actual_size() {
    let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let z = build(&[("big.bin", &data), ("small.bin", b"abc")]);
    let w = walk_zip(&z, "x.zip", &Limits::default(), &mut noop());
    assert_eq!(w.entries[0].size, 10_000);
    assert_eq!(w.entries[1].size, 3);
}

#[test]
fn visit_gets_full_contents() {
    let z = build(&[("a.txt", b"hello world")]);
    let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
    let w = walk_zip(&z, "x.zip", &Limits::default(), &mut |e, data| {
        seen.push((e.path.clone(), data.to_vec()))
    });
    assert!(!w.incomplete);
    assert_eq!(
        seen,
        vec![("x.zip!/a.txt".to_string(), b"hello world".to_vec())]
    );
}

#[test]
fn entry_larger_than_max_entry_size_skipped() {
    let z = build(&[("a.bin", &[1u8; 1000]), ("b.bin", b"ok")]);
    let limits = Limits {
        max_entry_size: 100,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert_eq!(w.entries.len(), 1);
    assert_eq!(w.entries[0].path, "x.zip!/b.bin");
}

#[test]
fn small_well_compressed_entry_not_flagged() {
    let z = build(&[("z.bin", &vec![0u8; 64 * 1024])]);
    let limits = Limits {
        max_ratio: 10,
        ..Limits::default()
    };
    let w = walk_zip(&z, "z.zip", &limits, &mut noop());
    assert!(!w.incomplete);
    assert_eq!(w.entries.len(), 1);
}

#[test]
fn budget_exhaustion_stops_walk() {
    let z = build(&[("big.bin", &[1u8; 5000]), ("empty", b""), ("small", b"x")]);
    let limits = Limits {
        max_total_uncompressed: 100,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert!(w.entries.is_empty());
}

#[test]
fn exact_budget_fit_is_complete() {
    let z = build(&[("a", &[1u8; 10]), ("b", &[2u8; 20])]);
    let limits = Limits {
        max_total_uncompressed: 30,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert!(!w.incomplete);
    assert_eq!(w.entries.len(), 2);
}
