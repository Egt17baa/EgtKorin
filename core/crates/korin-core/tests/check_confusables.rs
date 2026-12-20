// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `check::confusables` and `check::scripts`: confusable skeletons (UTS #39,
//! from the vendored `confusables.txt`) and mixed-script labels. `paypal` is
//! only the brand a look-alike imitates; every other name is fabricated.
use korin_core::check::limits::MAX_PROTOTYPE_CHARS;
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
    // One code point never becomes more than MAX_PROTOTYPE_CHARS code points.
    let s = "\u{FDFA}\u{FDFB}\u{1F75C}m";
    assert!(skeleton(s).chars().count() <= s.chars().count() * MAX_PROTOTYPE_CHARS);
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
