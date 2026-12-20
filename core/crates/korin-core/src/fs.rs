// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Opening files the app names without blocking on them.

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
