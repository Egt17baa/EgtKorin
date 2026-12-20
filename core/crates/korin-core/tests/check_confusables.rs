// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `check::confusables` and `check::scripts`: confusable skeletons (UTS #39,
//! from the vendored `confusables.txt`) and mixed-script labels. `paypal` is
//! only the brand a look-alike imitates; every other name is fabricated.
use korin_core::check::limits::{MAX_PROTOTYPE_CHARS, MAX_SKELETON_BYTES_PER_INPUT_BYTE};
use korin_core::check::{
    CONFUSABLES_SHA256, CONFUSABLES_VERSION, ScriptClass, is_mixed_script, script_of, skeleton,
};
use sha2::{Digest, Sha256};

const VENDORED: &[u8] = include_bytes!("../data/confusables.txt");

#[test]
fn cyrillic_lookalike_skeleton_is_latin() {
    // р (U+0440), а (U+0430), у (U+0443): all Cyrillic, the final `l` is Latin.
    let lookalike = "\u{440}\u{430}\u{443}\u{440}\u{430}l";
    assert_eq!(skeleton(lookalike), "paypal");
    assert_eq!(skeleton(lookalike), skeleton("paypal"));
}

#[test]
fn accented_latin_folds() {
    assert_eq!(skeleton("paypál"), "paypal");
    assert_eq!(skeleton("PAYPÁL"), "paypal");
    assert_eq!(skeleton("çàñóñü"), skeleton("canonu"));
    assert_eq!(skeleton("ŞĞŻĆŇŮ"), skeleton("sgzcnu"));
}

#[test]
fn fold_covers_every_latin_letter_with_a_canonical_diacritic() {
    // Every letter of U+00C0–U+017F with a canonical decomposition folds to its base; the rest
    // (Æ, Ø, Ð, Þ, ß, Đ, Ħ, ı, Ĳ, ĸ, Ŀ, Ł, ŉ, Ŋ, Œ, Ŧ, ſ, × and ÷) are left to `confusables.txt`.
    let pairs: &[(char, &str)] = &[
        ('À', "a"),
        ('Å', "a"),
        ('ÿ', "y"),
        ('Ā', "a"),
        ('ą', "a"),
        ('Ď', "d"),
        ('ě', "e"),
        ('Ĝ', "g"),
        ('ĥ', "h"),
        ('İ', "l"), // folds to `I`, which UTS #39 maps to `l`
        ('ķ', "k"),
        ('ľ', "l"),
        ('ń', "n"),
        ('Ő', "O"),
        ('ř', "r"),
        ('š', "s"),
        ('ţ', "t"),
        ('ũ', "u"),
        ('ŵ', "w"),
        ('Ÿ', "y"),
        ('ž', "z"),
    ];
    for &(c, base) in pairs {
        assert_eq!(
            skeleton(&c.to_string()),
            skeleton(base),
            "{c:?} (U+{:04X})",
            c as u32
        );
    }
}

#[test]
fn skeleton_follows_uts39_prototypes() {
    // 0 → O, 1 → l, I → l, m → rn, then ASCII lowercase.
    assert_eq!(skeleton("g00gle"), skeleton("google"));
    assert_eq!(skeleton("1ink"), skeleton("link"));
    assert_eq!(skeleton("Iink"), skeleton("link"));
    assert_eq!(skeleton("rnail"), skeleton("mail"));
    // A prototype `M` (Greek Μ) lower-cases to `m`, whose own prototype is `rn`.
    assert_eq!(skeleton("\u{39c}ail"), skeleton("mail"));
    assert_eq!(skeleton("MAP"), skeleton("map"));
    // But `I` is `l` in UTS #39, not `i`: the skeleton is not a case fold.
    assert_eq!(skeleton("MAIL"), skeleton("rnall"));
    assert_eq!(skeleton(""), "");
    // Greek ο (U+03BF) and Latin o share a prototype.
    assert_eq!(skeleton("d\u{3bf}main"), skeleton("domain"));
    // Different words keep different skeletons.
    assert_ne!(skeleton("ejemplo"), skeleton("ejemplos"));
}

#[test]
fn skeleton_is_idempotent() {
    for s in [
        "раураl",
        "paypál",
        "ΑΒΓ-123",
        "日本語テスト",
        "xn--80ak6aa92e",
        "ǅǈ",
    ] {
        let once = skeleton(s);
        assert_eq!(skeleton(&once), once, "{s:?}");
    }
}

#[test]
fn skeleton_output_is_bounded() {
    // Every scalar value: one character never becomes more than MAX_PROTOTYPE_CHARS characters, nor
    // more than MAX_SKELETON_BYTES_PER_INPUT_BYTE bytes per byte of its own UTF-8. Both bounds are
    // reached (U+FDFA), so neither constant is larger than the data needs.
    let mut max_chars = 0;
    let mut max_ratio = 0;
    let mut buf = [0u8; 4];
    for c in (0..=0x10_FFFF).filter_map(char::from_u32) {
        let out = skeleton(c.encode_utf8(&mut buf));
        let chars = out.chars().count();
        assert!(
            chars <= MAX_PROTOTYPE_CHARS,
            "U+{:04X}: {chars} chars",
            c as u32
        );
        assert!(
            out.len() <= MAX_SKELETON_BYTES_PER_INPUT_BYTE * c.len_utf8(),
            "U+{:04X}: {} bytes",
            c as u32,
            out.len()
        );
        max_chars = max_chars.max(chars);
        max_ratio = max_ratio.max(out.len().div_ceil(c.len_utf8()));
    }
    assert_eq!(max_chars, MAX_PROTOTYPE_CHARS);
    assert_eq!(max_ratio, MAX_SKELETON_BYTES_PER_INPUT_BYTE);
    // And over a whole string, the bound is per byte of input.
    let s = "\u{FDFA}\u{FDFB}\u{1F75C}mM\u{3c}";
    let out = skeleton(s);
    assert!(out.chars().count() <= s.chars().count() * MAX_PROTOTYPE_CHARS);
    assert!(out.len() <= s.len() * MAX_SKELETON_BYTES_PER_INPUT_BYTE);
}

#[test]
fn mixed_latin_cyrillic_label_is_mixed() {
    // The `а` is Cyrillic (U+0430); the rest is Latin.
    assert!(is_mixed_script("p\u{430}ypal"));
    assert!(is_mixed_script("ejemplo\u{3b1}")); // Latin + Greek α
    assert!(is_mixed_script("\u{5d0}a")); // Hebrew + Latin
}

#[test]
fn all_cyrillic_label_is_not_mixed() {
    assert!(!is_mixed_script(
        "\u{440}\u{430}\u{443}\u{440}\u{430}\u{43b}"
    ));
    assert!(!is_mixed_script("пример-2"));
    assert!(!is_mixed_script("ejemplo"));
    assert!(!is_mixed_script("ελληνικά"));
    assert!(!is_mixed_script(""));
}

#[test]
fn japanese_with_latin_is_allowed() {
    // {Latin, Han, Hiragana, Katakana}, {Latin, Han, Bopomofo}, {Latin, Han, Hangul} and subsets.
    assert!(!is_mixed_script("abc日本語ひらがなカタカナ"));
    assert!(!is_mixed_script("ひらがなカタカナ"));
    assert!(!is_mixed_script("中文ㄅㄆabc"));
    assert!(!is_mixed_script("한국어漢字abc"));
    // But not across those sets.
    assert!(is_mixed_script("한국어ひらがな"));
    assert!(is_mixed_script("ㄅㄆカタカナ"));
    assert!(is_mixed_script("日本\u{430}"));
}

#[test]
fn other_mixed_with_anything_is_mixed() {
    let tamil = "\u{BA4}\u{BAE}\u{BBF}\u{BB4}\u{BCD}";
    assert_eq!(script_of('\u{BA4}'), ScriptClass::Other);
    assert!(!is_mixed_script(tamil));
    assert!(is_mixed_script(&format!("{tamil}a")));
    assert!(is_mixed_script(&format!("{tamil}日本")));
}

#[test]
fn digits_and_hyphen_are_common() {
    for c in "0123456789-._".chars() {
        assert_eq!(script_of(c), ScriptClass::Common, "{c:?}");
    }
    assert!(!is_mixed_script("ejemplo-123"));
    assert!(!is_mixed_script("пример-123"));
    assert!(!is_mixed_script("123-456"));
    // A combining mark takes no script of its own.
    assert_eq!(script_of('\u{301}'), ScriptClass::Common);
    assert!(!is_mixed_script("пр\u{301}имер"));
}

#[test]
fn script_of_covers_each_class() {
    let samples: &[(char, ScriptClass)] = &[
        ('a', ScriptClass::Latin),
        ('Z', ScriptClass::Latin),
        ('é', ScriptClass::Latin),
        ('ſ', ScriptClass::Latin),
        ('ɐ', ScriptClass::Latin),
        ('ｅ', ScriptClass::Latin),
        ('α', ScriptClass::Greek),
        ('ἀ', ScriptClass::Greek),
        ('а', ScriptClass::Cyrillic),
        ('ԯ', ScriptClass::Cyrillic),
        ('ա', ScriptClass::Armenian),
        ('א', ScriptClass::Hebrew),
        ('ب', ScriptClass::Arabic),
        ('ﻻ', ScriptClass::Arabic),
        ('क', ScriptClass::Devanagari),
        ('ก', ScriptClass::Thai),
        ('ა', ScriptClass::Georgian),
        ('한', ScriptClass::Hangul),
        ('ᄀ', ScriptClass::Hangul),
        ('日', ScriptClass::Han),
        ('\u{20000}', ScriptClass::Han),
        ('ひ', ScriptClass::Hiragana),
        ('カ', ScriptClass::Katakana),
        ('ｶ', ScriptClass::Katakana),
        ('ㄅ', ScriptClass::Bopomofo),
        ('ሀ', ScriptClass::Other),
        ('\u{10FFFF}', ScriptClass::Other),
        (' ', ScriptClass::Common),
        ('\u{3002}', ScriptClass::Common),
        ('\u{FF0E}', ScriptClass::Common),
    ];
    for &(c, class) in samples {
        assert_eq!(script_of(c), class, "{c:?} (U+{:04X})", c as u32);
    }
}

#[test]
fn script_of_follows_scripts_txt_for_letters() {
    // Letters (and letter numbers, marks) whose Scripts.txt (18.0.0) script differs from their
    // block's.
    let samples: &[(char, ScriptClass)] = &[
        ('\u{2B0}', ScriptClass::Latin),     // ʰ modifier letter small h
        ('\u{2B8}', ScriptClass::Latin),     // ʸ
        ('\u{2B9}', ScriptClass::Common),    // ʹ
        ('\u{2E0}', ScriptClass::Latin),     // ˠ
        ('\u{2E4}', ScriptClass::Latin),     // ˤ
        ('\u{2E5}', ScriptClass::Common),    // tone letter
        ('\u{3E1}', ScriptClass::Greek),     // ϡ
        ('\u{3E2}', ScriptClass::Greek),     // Ϣ Coptic, kept on Greek
        ('\u{3EF}', ScriptClass::Greek),     // ϯ Coptic, kept on Greek
        ('\u{3F0}', ScriptClass::Greek),     // ϰ
        ('\u{1D25}', ScriptClass::Latin),    // ᴥ
        ('\u{1D26}', ScriptClass::Greek),    // ᴦ small capital gamma
        ('\u{1D2A}', ScriptClass::Greek),    // ᴪ
        ('\u{1D2B}', ScriptClass::Cyrillic), // ᴫ
        ('\u{1D2C}', ScriptClass::Latin),    // ᴬ
        ('\u{1D5D}', ScriptClass::Greek),    // ᵝ
        ('\u{1D61}', ScriptClass::Greek),    // ᵡ
        ('\u{1D62}', ScriptClass::Latin),    // ᵢ
        ('\u{1D66}', ScriptClass::Greek),    // ᵦ
        ('\u{1D6A}', ScriptClass::Greek),    // ᵪ
        ('\u{1D78}', ScriptClass::Cyrillic), // ᵸ
        ('\u{1DBF}', ScriptClass::Greek),    // ᶿ
        ('\u{2071}', ScriptClass::Latin),    // ⁱ
        ('\u{207F}', ScriptClass::Latin),    // ⁿ
        ('\u{2090}', ScriptClass::Latin),    // ₐ
        ('\u{209C}', ScriptClass::Latin),    // ₜ
        ('\u{2126}', ScriptClass::Greek),    // Ω ohm sign
        ('\u{212A}', ScriptClass::Latin),    // K kelvin sign
        ('\u{212B}', ScriptClass::Latin),    // Å angstrom sign
        ('\u{2132}', ScriptClass::Latin),    // Ⅎ
        ('\u{214E}', ScriptClass::Latin),    // ⅎ
        ('\u{2183}', ScriptClass::Latin),    // Ↄ
        ('\u{2184}', ScriptClass::Latin),    // ↄ
        ('\u{3200}', ScriptClass::Hangul),   // ㈀
        ('\u{321E}', ScriptClass::Hangul),
        ('\u{321F}', ScriptClass::Common),
        ('\u{3260}', ScriptClass::Hangul), // ㉠
        ('\u{327E}', ScriptClass::Hangul),
        ('\u{327F}', ScriptClass::Common),
        ('\u{32D0}', ScriptClass::Katakana), // ㋐
        ('\u{32FE}', ScriptClass::Katakana),
        ('\u{32FF}', ScriptClass::Common),
        ('\u{3300}', ScriptClass::Katakana), // ㌀
        ('\u{3357}', ScriptClass::Katakana),
        ('\u{3358}', ScriptClass::Common),
        ('\u{AB65}', ScriptClass::Greek),   // ꭥ
        ('\u{2EA}', ScriptClass::Bopomofo), // ˪ Bopomofo tone mark
        ('\u{2EB}', ScriptClass::Bopomofo),
        ('\u{2EC}', ScriptClass::Common),
        ('\u{215F}', ScriptClass::Common), // ⅟
        ('\u{2160}', ScriptClass::Latin),  // Ⅰ Roman numeral
        ('\u{216F}', ScriptClass::Latin),  // Ⅿ
        ('\u{2188}', ScriptClass::Latin),
        ('\u{2189}', ScriptClass::Common),
        ('\u{302E}', ScriptClass::Hangul), // Hangul single dot tone mark
        ('\u{302F}', ScriptClass::Hangul),
        ('\u{FE2E}', ScriptClass::Cyrillic), // combining titlo left half
        ('\u{FE2F}', ScriptClass::Cyrillic),
        ('\u{1F200}', ScriptClass::Hiragana), // 🈀
        ('\u{2800}', ScriptClass::Other),     // Braille
        ('\u{28FF}', ScriptClass::Other),
        ('\u{27FF}', ScriptClass::Common),
        ('\u{2900}', ScriptClass::Common),
        ('\u{33479}', ScriptClass::Han), // last plane-3 Han ideograph
        ('\u{3D000}', ScriptClass::Han), // Small Seal, kept on Han
        ('\u{3FC3F}', ScriptClass::Han),
    ];
    for &(c, class) in samples {
        assert_eq!(script_of(c), class, "U+{:04X}", c as u32);
    }
    // A Greek letter from the phonetic block next to Latin is a mix.
    assert!(is_mixed_script("p\u{1D66}y"));
    // Coptic and Small Seal stay on a named class (Greek, Han), so a mix with an Other-class script
    // such as Tamil is still seen.
    assert!(is_mixed_script("\u{3E3}\u{BA4}"));
    assert!(is_mixed_script("\u{3D000}\u{BA4}"));
}

#[test]
fn vendored_file_matches_version_and_sha256() {
    let digest = hex::encode(Sha256::digest(VENDORED));
    assert_eq!(digest, CONFUSABLES_SHA256);
    let text = std::str::from_utf8(VENDORED).expect("confusables.txt is UTF-8");
    let version = text
        .lines()
        .take(20)
        .find_map(|l| l.strip_prefix("# Version: "))
        .expect("a `# Version:` header line");
    assert_eq!(version, CONFUSABLES_VERSION);
    assert_eq!(CONFUSABLES_VERSION, "18.0.0");
    // The card in fuentes-de-datos.md carries the same version and SHA-256 (amendment 69).
    let card = include_str!("../../../../docs/legal/fuentes-de-datos.md");
    let section = card
        .split("### unicode-confusables")
        .nth(1)
        .expect("the unicode-confusables card");
    let section = section.split("\n## ").next().unwrap_or(section);
    assert!(
        section.contains(CONFUSABLES_SHA256),
        "card lacks the SHA-256"
    );
    assert!(
        section.contains(&format!("`{CONFUSABLES_VERSION}`")),
        "card lacks the version"
    );
}
