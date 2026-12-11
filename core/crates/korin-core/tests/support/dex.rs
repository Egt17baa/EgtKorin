// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Minimal DEX builder for tests (header, string_ids, type_ids, string data).
#![allow(dead_code)]

pub const STRING_IDS_SIZE: usize = 0x38;
pub const STRING_IDS_OFF: usize = 0x3C;
pub const TYPE_IDS_SIZE: usize = 0x40;
pub const TYPE_IDS_OFF: usize = 0x44;
pub const FILE_SIZE: usize = 0x20;

pub fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn uleb(mut v: usize, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Builds a DEX where string i is `names[i]` and type i refers to string i.
pub fn build_dex(names: &[&str]) -> Vec<u8> {
    let n = names.len();
    let ids_off = 0x70;
    let type_ids_off = ids_off + n * 4;
    let data_off = type_ids_off + n * 4;
    let mut data = Vec::new();
    let mut offs = Vec::new();
    for s in names {
        offs.push(data_off + data.len());
        uleb(s.encode_utf16().count(), &mut data);
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    let mut b = vec![0u8; data_off];
    b[..8].copy_from_slice(b"dex\n039\0");
    put_u32(&mut b, 0x24, 0x70);
    put_u32(&mut b, 0x28, 0x1234_5678);
    put_u32(&mut b, STRING_IDS_SIZE, n as u32);
    put_u32(&mut b, STRING_IDS_OFF, ids_off as u32);
    put_u32(&mut b, TYPE_IDS_SIZE, n as u32);
    put_u32(&mut b, TYPE_IDS_OFF, type_ids_off as u32);
    for (i, o) in offs.iter().enumerate() {
        put_u32(&mut b, ids_off + i * 4, *o as u32);
        put_u32(&mut b, type_ids_off + i * 4, i as u32);
    }
    b.extend_from_slice(&data);
    let len = b.len() as u32;
    put_u32(&mut b, FILE_SIZE, len);
    b
}

/// One string, `n` type_ids all pointing at it.
pub fn build_dex_aliased(name: &str, n: usize) -> Vec<u8> {
    let mut b = build_dex(&[name]);
    let tail = b.split_off(0x70 + 8); // string_id + type_id for the single entry
    b.truncate(0x70 + 4);
    let type_off = 0x70 + 4;
    let data_off = type_off + n * 4;
    b.extend(std::iter::repeat_n(0u8, n * 4));
    b.extend_from_slice(&tail);
    put_u32(&mut b, 0x70, data_off as u32);
    put_u32(&mut b, TYPE_IDS_SIZE, n as u32);
    put_u32(&mut b, TYPE_IDS_OFF, type_off as u32);
    let len = b.len() as u32;
    put_u32(&mut b, FILE_SIZE, len);
    b
}
