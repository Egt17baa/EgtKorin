// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `korin_jni::api::check_list_file` and `check_list_size` (the JNI-free
//! layer behind `nativeCheckListFile`): every error is one of the documented
//! messages, with its documented kind.
use korin_core::hashset::sha256_reader;
use korin_jni::api::{ErrorKind, MAX_LIST_BYTES, check_list_file, check_list_size};
use libfuzzer_sys::fuzz_target;

// Input layout: sha_mode: u8 | size: 8 bytes LE | file bytes.
// sha_mode 0: real hash; 1: real hash with one nibble changed; 2: uppercase
// real hash; otherwise the raw input (lossy UTF-8) as the hash string.
fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Some((size, bytes)) = rest.split_first_chunk::<8>() else {
        return;
    };
    let size = i64::from_le_bytes(*size);
    let real = hex::encode(sha256_reader(bytes).expect("in-memory read"));
    let sha = match mode {
        0 => real.clone(),
        1 => {
            let flipped = if real.starts_with('0') { "1" } else { "0" };
            format!("{flipped}{}", &real[1..])
        }
        2 => real.to_uppercase(),
        _ => String::from_utf8_lossy(rest).into_owned(),
    };

    let gate = check_list_size(size, bytes.len());
    let len = bytes.len() as u64;
    match u64::try_from(size) {
        Err(_) => assert_eq!(gate.unwrap_err(), "negative size"),
        Ok(s) if s > MAX_LIST_BYTES => {
            assert_eq!(gate.unwrap_err(), "list file larger than 64 MiB")
        }
        Ok(s) if s == len => assert_eq!(gate, Ok(s)),
        Ok(_) => assert_eq!(gate.unwrap_err(), "file size does not match manifest"),
    }

    let size = size.cast_unsigned();
    let r = check_list_file(&sha, size, bytes);
    match (mode, r) {
        (0, r) if size == len => assert_eq!(r, Ok(())),
        (0 | 1, Err(e)) if size > MAX_LIST_BYTES => assert_eq!(e, "list file larger than 64 MiB"),
        (0 | 1, Err(e)) if size != len => assert_eq!(e, "file size does not match manifest"),
        (1, r) => assert_eq!(r.unwrap_err(), "file hash does not match manifest"),
        (2, r) if real != sha => {
            assert_eq!(r.unwrap_err(), "sha256 must be 64 lowercase hex characters");
        }
        (_, Err(e)) => assert!(
            [
                (
                    "sha256 must be 64 lowercase hex characters",
                    ErrorKind::Argument
                ),
                ("list file larger than 64 MiB", ErrorKind::Limit),
                ("file size does not match manifest", ErrorKind::Content),
                ("file hash does not match manifest", ErrorKind::Content),
            ]
            .contains(&(e.message.as_str(), e.kind)),
            "{e:?}"
        ),
        (_, Ok(())) => assert!(size == len && sha == real),
    }
});
