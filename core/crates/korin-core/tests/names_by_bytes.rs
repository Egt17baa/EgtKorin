// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `fs::list_names` and `fs::open_name`: files and folders whose name is not
//! valid UTF-8, which the app cannot name by a path.
#![cfg(any(target_os = "linux", target_os = "android"))]
use std::cell::Cell;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use korin_core::fs::{EntryKind, MAX_NAMES, NameList, list_names, open_name};

struct Folder(PathBuf);

impl Folder {
    fn new(case: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!("korin-names-{case}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    fn at(&self, name: &[u8]) -> PathBuf {
        self.0.join(OsStr::from_bytes(name))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn list(dir: &Path, all: bool) -> NameList {
    list_names(File::open(dir).unwrap().as_fd(), all, &|| false).unwrap()
}

fn sorted(mut l: NameList) -> Vec<(Vec<u8>, EntryKind)> {
    l.entries.sort();
    l.entries.into_iter().map(|e| (e.name, e.kind)).collect()
}

#[test]
fn only_names_that_are_not_utf8_are_listed() {
    let dir = Folder::new("list");
    for name in [
        &b"plain.txt"[..],
        "ñ\u{1F600}.txt".as_bytes(),
        b"\xff\xfe.apk",
    ] {
        fs::write(dir.at(name), b"x").unwrap();
    }
    // An encoded surrogate, and a name cut inside a character.
    fs::write(dir.at(b"a\xed\xa0\x80"), b"x").unwrap();
    fs::create_dir(dir.at(b"d\xc3")).unwrap();
    fs::create_dir(dir.at(b"folder")).unwrap();
    symlink("plain.txt", dir.at(b"l\xff")).unwrap();
    let some = list(&dir.0, false);
    assert!(some.complete);
    let want = [
        (b"a\xed\xa0\x80".to_vec(), EntryKind::File),
        (b"d\xc3".to_vec(), EntryKind::Dir),
        (b"l\xff".to_vec(), EntryKind::Other),
        (b"\xff\xfe.apk".to_vec(), EntryKind::File),
    ];
    assert_eq!(sorted(some), want);
    // Inside such a folder no path reaches any file: all of them.
    let all = sorted(list(&dir.0, true));
    assert_eq!(all.len(), 7);
    assert!(all.contains(&(b"plain.txt".to_vec(), EntryKind::File)));
    assert!(all.contains(&(b"folder".to_vec(), EntryKind::Dir)));
}

#[test]
fn a_list_that_is_not_whole_says_so() {
    let dir = Folder::new("limit");
    for n in 0..MAX_NAMES {
        fs::write(dir.at(format!("{n}").as_bytes()), b"").unwrap();
    }
    let whole = list(&dir.0, true);
    assert_eq!((whole.entries.len(), whole.complete), (MAX_NAMES, true));
    fs::write(dir.at(b"one more"), b"").unwrap();
    let cut = list(&dir.0, true);
    assert_eq!((cut.entries.len(), cut.complete), (MAX_NAMES, false));
    // What is not listed does not count.
    assert!(list(&dir.0, false).complete);
    // Nor is one that the time cut.
    let left = Cell::new(5);
    let expired = || {
        left.set(left.get() - 1);
        left.get() < 0
    };
    let fd = File::open(&dir.0).unwrap();
    let cut = list_names(fd.as_fd(), true, &expired).unwrap();
    assert!(!cut.complete && cut.entries.len() <= 5);
}

#[test]
fn a_listing_does_not_move_the_descriptor_it_is_given() {
    let dir = Folder::new("twice");
    fs::write(dir.at(b"\xff"), b"").unwrap();
    let fd = File::open(&dir.0).unwrap();
    for _ in 0..2 {
        let l = list_names(fd.as_fd(), false, &|| false).unwrap();
        assert_eq!(l.entries.len(), 1);
    }
    let file = File::open(dir.at(b"\xff")).unwrap();
    assert!(list_names(file.as_fd(), false, &|| false).is_err());
}

#[test]
fn a_file_opens_by_the_bytes_of_its_name() {
    let dir = Folder::new("open");
    fs::write(dir.at(b"\xff\xfe"), b"the right one").unwrap();
    // The name that a lossy reading gives is another file.
    fs::write(dir.at("\u{fffd}\u{fffd}".as_bytes()), b"another").unwrap();
    fs::create_dir(dir.at(b"d\xff")).unwrap();
    fs::write(dir.at(b"d\xff/inside.txt"), b"deep").unwrap();
    let here = File::open(&dir.0).unwrap();
    let read = |f: std::os::fd::OwnedFd| {
        let mut s = String::new();
        File::from(f).read_to_string(&mut s).unwrap();
        s
    };
    let file = open_name(here.as_fd(), b"\xff\xfe", EntryKind::File).unwrap();
    assert_eq!(read(file), "the right one");
    let inner = open_name(here.as_fd(), b"d\xff", EntryKind::Dir).unwrap();
    let all = list_names(inner.as_fd(), true, &|| false).unwrap();
    assert_eq!(sorted(all), [(b"inside.txt".to_vec(), EntryKind::File)]);
    let file = open_name(inner.as_fd(), b"inside.txt", EntryKind::File).unwrap();
    assert_eq!(read(file), "deep");
}

#[test]
fn only_what_was_asked_for_in_that_folder_opens() {
    let dir = Folder::new("refuse");
    fs::write(dir.at(b"f\xff"), b"x").unwrap();
    fs::create_dir(dir.at(b"d\xff")).unwrap();
    fs::write(dir.at(b"d\xff/in"), b"x").unwrap();
    symlink(OsStr::from_bytes(b"f\xff"), dir.at(b"l\xff")).unwrap();
    symlink(OsStr::from_bytes(b"d\xff"), dir.at(b"m\xff")).unwrap();
    // Some `mkfifo` take no name that is not UTF-8.
    let plain = dir.at(b"p");
    let made = std::process::Command::new("mkfifo").arg(&plain).status();
    assert!(made.unwrap().success());
    fs::rename(plain, dir.at(b"p\xff")).unwrap();
    let here = File::open(&dir.0).unwrap();
    for (name, kind) in [
        (&b"d\xff"[..], EntryKind::File),
        (b"f\xff", EntryKind::Dir),
        (b"l\xff", EntryKind::File),
        (b"m\xff", EntryKind::Dir),
        (b"p\xff", EntryKind::File),
        (b"p\xff", EntryKind::Other),
        (b"f\xff", EntryKind::Other),
        (b"", EntryKind::File),
        (b".", EntryKind::Dir),
        (b"..", EntryKind::Dir),
        (b"d\xff/in", EntryKind::File),
        (b"/etc/passwd", EntryKind::File),
        (b"f\xff\0", EntryKind::File),
        (&[b'a'; 256], EntryKind::File),
        (b"missing", EntryKind::File),
    ] {
        let got = open_name(here.as_fd(), name, kind);
        assert!(got.is_err(), "{name:?} {kind:?}");
    }
}
