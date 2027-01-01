// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Opening files the app names without blocking on them, and the files whose
//! name is not valid UTF-8, which the app can only name by its bytes.

use std::fs::File;
use std::io;
use std::path::Path;

/// Opens `path` for reading without blocking: a plain open of a FIFO waits until a writer
/// appears, so `O_NONBLOCK` is set for the open and cleared on the handle afterwards. Whether it
/// is a regular file is the caller's check, on the handle (`File::metadata`, an fstat), so the
/// check and the reads concern the same file. Used by the app scanner (`scan::app`) and the
/// checker bridge's list files.
///
/// # Errors
///
/// The I/O error of `open(2)` or `fcntl(2)`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn open_read_no_block(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl, open};
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let file = File::from(open(path, flags, Mode::empty())?);
    // Reads of a regular file ignore O_NONBLOCK; clear it all the same.
    let fl = fcntl_getfl(&file)?;
    fcntl_setfl(&file, fl - OFlags::NONBLOCK)?;
    Ok(file)
}

/// Other hosts (the CLI and tests off Linux): a plain open, which a FIFO can block.
///
/// # Errors
///
/// The I/O error of the open.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn open_read_no_block(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Most entries in one [`NameList`].
pub const MAX_NAMES: usize = 1024;

/// Longest name of an entry, in bytes (`NAME_MAX`).
pub const MAX_NAME_BYTES: usize = 255;

/// What an entry of a folder is, itself: a link is never followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A folder.
    Dir,
    /// A link, a FIFO, a socket or a device.
    Other,
}

/// An entry of a folder by the bytes of its name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NamedEntry {
    /// The name as the file system has it.
    pub name: Vec<u8>,
    /// What it is.
    pub kind: EntryKind,
}

/// What [`list_names`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameList {
    /// In the order of the folder.
    pub entries: Vec<NamedEntry>,
    /// Whether the folder was read whole and nothing that had to be listed
    /// is missing. Otherwise there may be more.
    pub complete: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use by_bytes::{list_names, open_name};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod by_bytes {
    use super::{EntryKind, MAX_NAMES, NameList, NamedEntry};
    use rustix::fs::{
        AtFlags, Dir, FileType, Mode, OFlags, fcntl_getfl, fcntl_setfl, fstat, openat, statat,
    };
    use rustix::io::Errno;
    use std::io;
    use std::os::fd::{BorrowedFd, OwnedFd};

    fn kind_of(t: FileType) -> EntryKind {
        match t {
            FileType::RegularFile => EntryKind::File,
            FileType::Directory => EntryKind::Dir,
            _ => EntryKind::Other,
        }
    }

    /// The entries of the folder `dir` whose name is not valid UTF-8, or
    /// every entry with `all` (inside a folder reached by its bytes, no path
    /// names any of them). [`MAX_NAMES`] at most; `expired` is asked before
    /// each entry. The offset of `dir` is not used.
    ///
    /// # Errors
    ///
    /// The I/O error of opening the folder, or of reading it.
    pub fn list_names(
        dir: BorrowedFd<'_>,
        all: bool,
        expired: &dyn Fn() -> bool,
    ) -> io::Result<NameList> {
        let mut list = NameList {
            entries: Vec::new(),
            complete: true,
        };
        for entry in Dir::read_from(dir)? {
            if expired() {
                list.complete = false;
                break;
            }
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.to_bytes();
            if matches!(bytes, b"." | b"..") || (!all && std::str::from_utf8(bytes).is_ok()) {
                continue;
            }
            if list.entries.len() == MAX_NAMES {
                list.complete = false;
                break;
            }
            let kind = match entry.file_type() {
                // Not every file system says it in the listing.
                FileType::Unknown => match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(stat) => kind_of(FileType::from_raw_mode(stat.st_mode)),
                    Err(Errno::NOENT) => continue,
                    Err(_) => {
                        list.complete = false;
                        continue;
                    }
                },
                known => kind_of(known),
            };
            list.entries.push(NamedEntry {
                name: bytes.to_vec(),
                kind,
            });
        }
        Ok(list)
    }

    /// Opens for reading the entry `name` of the folder `dir`, only if it is
    /// itself a regular file or a folder, as `kind` says: a link is not
    /// followed, and a FIFO does not block.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for what is not the name of one entry, or is not of
    /// that kind; else the I/O error.
    pub fn open_name(dir: BorrowedFd<'_>, name: &[u8], kind: EntryKind) -> io::Result<OwnedFd> {
        let refused = |why| io::Error::new(io::ErrorKind::InvalidInput, why);
        if matches!(name, b"" | b"." | b"..") || name.iter().any(|b| matches!(b, b'/' | 0)) {
            return Err(refused("not the name of an entry"));
        }
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let fd = openat(dir, name, flags, Mode::empty())?;
        let is = kind_of(FileType::from_raw_mode(fstat(&fd)?.st_mode));
        if is != kind || is == EntryKind::Other {
            return Err(refused("not an entry of that kind"));
        }
        // Reads of a regular file ignore O_NONBLOCK; clear it all the same.
        let fl = fcntl_getfl(&fd)?;
        fcntl_setfl(&fd, fl - OFlags::NONBLOCK)?;
        Ok(fd)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::open_read_no_block;

    /// A FIFO with no writer opens at once (a plain open would wait forever) and is not a
    /// regular file.
    #[test]
    fn fifo_opens_without_blocking() {
        let dir = std::env::temp_dir().join(format!("korin-fs-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let fifo = dir.join("list.kfl");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            let _ = std::fs::remove_dir_all(&dir);
            return; // no mkfifo on this host
        }
        let file = open_read_no_block(&fifo).expect("opens without a writer");
        assert!(!file.metadata().expect("fstat").is_file());
        let regular = dir.join("regular");
        std::fs::write(&regular, b"x").expect("write");
        assert!(
            open_read_no_block(&regular)
                .expect("open")
                .metadata()
                .expect("fstat")
                .is_file()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
