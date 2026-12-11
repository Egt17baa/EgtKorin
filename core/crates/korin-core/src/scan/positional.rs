// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! A reader over an open file that never uses the descriptor's own offset.
//!
//! A descriptor received over Binder (or duplicated with `dup`) shares its
//! file offset with every other copy, in this process and in others: a plain
//! `read` or `seek` would race with them. [`PositionalFile`] keeps its own
//! cursor and reads with positional reads (`pread`), which neither use nor
//! move that shared offset.
//!
//! Its length is fixed when it is wrapped (`fstat`): bytes appended later
//! are past its end, so everything read describes the file as it was then;
//! a file that shrinks below that length is an error
//! ([`io::ErrorKind::UnexpectedEof`]), never a short read taken for its end.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

/// A regular file read at its own cursor, never at the descriptor's offset.
#[derive(Debug)]
pub struct PositionalFile {
    file: File,
    /// The next byte [`Read::read`] reads.
    pos: u64,
    /// Length at [`PositionalFile::new`] (`fstat`); reads stop there.
    len: u64,
}

impl PositionalFile {
    /// Wraps `file` if it is a regular file (`fstat` on the handle itself,
    /// so the check and the reads concern the same file); anything else is
    /// [`io::ErrorKind::InvalidInput`]. The cursor starts at 0, whatever
    /// the descriptor's offset.
    pub fn new(file: File) -> io::Result<PositionalFile> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        Ok(PositionalFile {
            file,
            pos: 0,
            len: meta.len(),
        })
    }

    /// Length of the file when it was wrapped.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the file was empty when it was wrapped.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// One positional read at `offset`, not bounded by [`Self::len`]: the
    /// hash step reads to the real end of the file to see whether it still
    /// has exactly [`Self::len`] bytes.
    pub(crate) fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        read_at(&self.file, buf, offset)
    }
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

/// Windows has no positional read that keeps the offset; the CLI there does
/// not share its handles.
#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

impl Read for PositionalFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        if left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        let n = read_at(&self.file, &mut buf[..want], self.pos)?;
        if n == 0 {
            // End of file before the length it had: it shrank.
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file shorter than when it was opened",
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for PositionalFile {
    /// Positions past the end are allowed (reads there return 0); before
    /// the start, or beyond `u64`, is [`io::ErrorKind::InvalidInput`].
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let (base, delta) = match to {
            SeekFrom::Start(p) => {
                self.pos = p;
                return Ok(p);
            }
            SeekFrom::End(d) => (self.len, d),
            SeekFrom::Current(d) => (self.pos, d),
        };
        let pos = base
            .checked_add_signed(delta)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the start"))?;
        self.pos = pos;
        Ok(pos)
    }

    fn stream_position(&mut self) -> io::Result<u64> {
        Ok(self.pos)
    }
}
