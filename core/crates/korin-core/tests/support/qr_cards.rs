// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! QR texts built from every way in which a reader of contacts, of calendar events or of QR codes takes
//! a text apart. The values of each axis are the branches of the readers (the contacts and the calendar
//! of Android, and ZXing), and not the ones of the engine: this file asks the engine nothing.

/// What a text hides, and the host that a reader opens.
pub struct Probe {
    pub code: char,
    pub text: &'static str,
    /// Where a break or a fold cuts it.
    pub cut: usize,
    /// The hosts that a card may show for it.
    pub hosts: &'static [&'static str],
}

/// A link that is in no list, a listed name, and an address whose host is an IP after a user.
pub const PROBES: [Probe; 3] = [
    Probe {
        code: 'L',
        text: "https://otro.test/x",
        cut: 10,
        hosts: &["otro.test"],
    },
    Probe {
        code: 'P',
        text: "phish.test",
        cut: 3,
        hosts: &["phish.test"],
    },
    Probe {
        code: 'U',
        text: "https://banco.test@3232235777/",
        cut: 18,
        hosts: &["192.168.1.1", "3232235777"],
    },
];

/// One way in which the readers may differ: a name and its values. The first one is the plain one.
pub struct Axis {
    pub name: &'static str,
    pub values: Vec<&'static str>,
}

/// The families of texts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    Contact,
    Event,
    Other,
}

const NAMES: [&str; 17] = [
    "{}",
    "<lower>",
    "item1.{}",
    "a.b.{}",
    ".{}",
    "a..{}",
    "{} ",
    " {}",
    "\u{1}{}",
    "{}\u{1}",
    "\"a\".{}",
    "a;b.{}",
    "#{}",
    "a\u{1}.{}",
    "\u{F1}.{}",
    "phish.test.{}",
    "\r{}",
];
const PARAMS: [&str; 33] = [
    "",
    ";X-A=\"a:b\"",
    ";TYPE=\"a:b\"",
    ";X-A=\"a;b\"",
    ";X-A=\"",
    ";X-A=\"\"\"",
    ";TYPE=a\"b:c\"d",
    ";TYPE=\"a\"\"b:c\"",
    ";X-A=a\\:b",
    ";X-A=a\\;b",
    ";X-A=^'a:b^'",
    ";X-A=a^nb",
    ";LANGUAGE=es-ES",
    ";LANGUAGE=es",
    ";TYPE=voice,cell",
    ";TYPE=\"voice,cell\"",
    ";FOO=bar",
    ";X-A=a\n",
    ";X-A=a\n b",
    ";X-A=\"a\n :b\"",
    ";",
    ";;",
    ";=",
    ";VALUE=uri",
    ";value=uri",
    ";VALUE=URI",
    ";VALUE=\"uri\"",
    ";VALUE=text;VALUE=uri",
    ";X-A=\u{1}",
    ";X-A=\"a:b\";VALUE=uri",
    ";TYPE=phish.test",
    ";X-A=\"https://otro.test/x\"",
    ";X-A=\"https://banco.test@3232235777/\"",
];
const ENCODINGS: [&str; 46] = [
    "",
    ";ENCODING=QUOTED-PRINTABLE",
    ";encoding=quoted-printable",
    ";QUOTED-PRINTABLE",
    ";ENCODING=Q",
    ";ENCODING=\"QUOTED-PRINTABLE\"",
    ";ENCODING=QUOTED-PRINTABLE,x",
    ";ENCODING=QUOTED-PRINTABLE;ENCODING=8BIT",
    ";ENCODING=8BIT;ENCODING=QUOTED-PRINTABLE",
    ";ENCODING=B;ENCODING=QUOTED-PRINTABLE",
    ";\u{1}ENCODING=QUOTED-PRINTABLE",
    ";ENCODING\u{1}=QUOTED-PRINTABLE",
    ";ENCODING=\u{1}QUOTED-PRINTABLE",
    ";ENCODING=QUOTED-PRINTABLE\u{1}",
    ";ENCODING=\0QUOTED-PRINTABLE\u{1F}",
    ";ENCODING=\u{7F}QUOTED-PRINTABLE",
    ";ENCODING=\u{85}QUOTED-PRINTABLE",
    ";ENCODING=\u{A0}QUOTED-PRINTABLE",
    ";ENCODING=\u{2003}QUOTED-PRINTABLE",
    "; ENCODING = QUOTED-PRINTABLE ",
    ";\tENCODING\t=\tQUOTED-PRINTABLE\t",
    ";ENCOD\u{131}NG=QUOTED-PRINTABLE",
    ";ENCODING=QUOTED-PR\u{131}NTABLE",
    ";ENCOD\u{130}NG=QUOTED-PR\u{130}NTABLE",
    ";ENCODING=QUOTED-\n PRINTABLE",
    ";ENCODING=QUOTED-\r\n PRINTABLE",
    ";ENCODING=QUOTED-\r\tPRINTABLE",
    ";ENC\n ODING=QUOTED-PRINTABLE",
    ";ENCODING=QUOTED-\n\n PRINTABLE",
    ";ENCODING=QUOTED-\nPRINTABLE",
    ";ENCODING==QUOTED-PRINTABLE",
    ";X-ENCODING=QUOTED-PRINTABLE",
    ";ENCODING=X-QUOTED-PRINTABLE",
    ";TYPE=QUOTED-PRINTABLE",
    ";ENCODING=B",
    ";ENCODING=BASE64",
    ";BASE64",
    ";B",
    ";ENCODING=\u{1}B",
    ";ENCODING=8BIT",
    ";8BIT",
    ";ENCODING=7BIT",
    ";ENCODING=X-FOO",
    ";ENCODING=FOO",
    ";ENCODING=",
    ";ENCODING",
];
const CHARSETS: [&str; 22] = [
    "",
    ";CHARSET=UTF-8",
    ";charset=utf-8",
    ";CHARSET=US-ASCII",
    ";CHARSET=ISO-8859-1",
    ";CHARSET=windows-1252",
    ";CHARSET=Shift_JIS",
    ";CHARSET=UTF-16BE",
    ";CHARSET=UTF-16LE",
    ";CHARSET=UTF-16",
    ";CHARSET=UTF-32BE",
    ";CHARSET=ISO-2022-JP",
    ";CHARSET=ISO-2022-KR",
    ";CHARSET=IBM037",
    ";CHARSET=\"UTF-16BE\"",
    ";CHARSET=\u{1}UTF-16BE",
    ";\u{1}CHARSET=UTF-16BE",
    ";CHARSET=UTF-8;CHARSET=UTF-16BE",
    ";CHARSET=UTF-16BE;CHARSET=UTF-8",
    ";CHAR\u{17F}ET=UTF-16BE",
    ";CHARSET=FOO",
    ";CHARSET=",
];
const WRITINGS: [&str; 39] = [
    "as declared",
    "plain",
    "=XX",
    "=XX, soft breaks",
    "=XX, soft breaks and folds in an escape",
    "=XX, folds",
    "=XX of =XX",
    "=XX, the dots",
    "%XX",
    "x: and %XX",
    "https: and %XX",
    "%25XX",
    "x: and %25XX",
    "a backslash before each sign",
    "a backslash before each character",
    "a LF and a space",
    "a CRLF and a space",
    "a LF and a tab",
    "a CRLF and a tab",
    "a CR and a space",
    "two LF and a space",
    "a LF",
    "a CRLF",
    "a CR",
    "a tab",
    "=ZZ",
    "base64",
    "a control before",
    "a control after",
    "spaces around",
    "a = after",
    "words around",
    "a written line break before",
    "a written line break after",
    "upper case",
    "backslashes for slashes",
    "a ; before",
    "a user and a break",
    "nothing",
];
/// What cuts a value in two once it is written.
const CUTS: [&str; 14] = [
    "",
    "\n ",
    "\r\n ",
    "\n\t",
    "\r\n\t",
    "\r ",
    "\r\t",
    "\n\n ",
    "\r\n\r\n ",
    "\n",
    "\t",
    "=\n",
    "=\r\n",
    "\\",
];
const ENDS: [&str; 4] = ["\n", "\r\n", "\r", "\r\r\n"];

/// The axes of `family`.
pub fn axes(family: Family) -> Vec<Axis> {
    let axis = |name, values: &[&'static str]| Axis {
        name,
        values: values.to_vec(),
    };
    match family {
        Family::Contact => vec![
            axis("version", &["3.0", "2.1", "4.0", "none"]),
            axis(
                "property",
                &[
                    "URL", "NOTE", "FN", "EMAIL", "ORG", "ADR", "N", "TITLE", "NICKNAME", "IMPP",
                    "TEL", "X-FOO", "FOO", "PHOTO", "AGENT", "LABEL",
                ],
            ),
            axis("name", &NAMES),
            axis("parameter", &PARAMS),
            axis("encoding", &ENCODINGS),
            axis("charset", &CHARSETS),
            axis("value", &WRITINGS),
            axis("cut", &CUTS),
            axis("end of line", &ENDS),
            axis(
                "frame",
                &[
                    "plain",
                    "begin:vcard",
                    "BEGIN : VCARD ",
                    "text before",
                    "a byte order mark",
                    "no end",
                    "two cards",
                    "a nested card",
                    "the version last",
                    "an open head before",
                    "a comment before",
                    "a \u{1} before BEGIN",
                    "a \u{1} after BEGIN",
                    "a wifi before",
                    "a contact before",
                    "a message before",
                    "a number before",
                    "a mail before",
                    "a place before",
                    "a payment before",
                    "a transfer before",
                    "a link before",
                    "an address before",
                    "a folded end",
                ],
            ),
        ],
        Family::Event => vec![
            axis(
                "property",
                &[
                    "DESCRIPTION",
                    "URL",
                    "SUMMARY",
                    "LOCATION",
                    "ATTENDEE",
                    "ORGANIZER",
                    "COMMENT",
                    "X-FOO",
                    "ATTACH",
                    "GEO",
                ],
            ),
            axis("name", &NAMES),
            axis("parameter", &PARAMS),
            axis("encoding", &ENCODINGS),
            axis("charset", &CHARSETS),
            axis("value", &WRITINGS),
            axis("cut", &CUTS),
            axis("end of line", &ENDS),
            axis(
                "frame",
                &[
                    "VCALENDAR",
                    "VEVENT",
                    "text before",
                    "begin:vevent",
                    "no end",
                    "a byte order mark",
                    "an open head before",
                    "no start",
                    "a wifi before",
                    "a contact before",
                    "a message before",
                    "a number before",
                    "a mail before",
                    "a place before",
                    "a payment before",
                    "a transfer before",
                    "a link before",
                    "an address before",
                    "a folded end",
                ],
            ),
        ],
        Family::Other => vec![
            axis("form", &FORMS),
            axis("value", &WRITINGS),
            axis("cut", &CUTS),
            axis("around", &["", "BOM", "space", "LF", "\u{1}", "lower"]),
            axis("after", &["", "\r\n", ";", ";;", " ", "&a=b"]),
        ],
    }
}

const FORMS: [&str; 57] = [
    "{}",
    "URL:{}",
    "URI:{}",
    "URL: {}",
    "URLTO:a:{}",
    "URLTO::{}",
    "MEBKM:TITLE:a;URL:{};;",
    "MEBKM:URL:{};",
    "MEBKM:URL:{}",
    "MEBKM:TITLE:xURL:{};;",
    "MECARD:N:Ana;URL:{};;",
    "MECARD:N:Ana;NOTE:{};;",
    "MECARD:N:Ana;EMAIL:{};;",
    "MECARD:N:{};;",
    "MECARD:N:Ana;ADR:{};;",
    "MECARD:N:Ana;ORG:{};;",
    "MECARD:N:Ana;TEL:{};;",
    "MECARD:N:Ana;NOTE:xURL:{};;",
    "MECARD:N:Ana;NOTE:a\\;URL:{};;",
    "MECARD:N:Ana;X-A:URL:{};;",
    "MECARD:N:Ana;URL:{}",
    "BIZCARD:N:Ana;T:{};C:b;;",
    "BIZCARD:N:Ana;X:{};E:a@b.test;;",
    "BIZCARD:N:Ana;A:{};;",
    "MATMSG:TO:ana@tienda.test;SUB:a;BODY:{};;",
    "MATMSG:TO:ana@tienda.test;SUB:{};;",
    "SMSTO:600111222:{}",
    "MMSTO:600111222:{}",
    "sms:600111222?body={}",
    "sms:600111222?subject={}",
    "SMS:600111222?body={}",
    "sms:600111222?BODY={}",
    "sms:{}",
    "mailto:ana@tienda.test?body={}",
    "mailto:ana@tienda.test?subject={}",
    "mailto:ana@tienda.test?cc={}",
    "mailto:{}",
    "mailto:?to={}",
    "smtp:ana@tienda.test:a:{}",
    "SMTP:ana@tienda.test:{}",
    "tel:600111222;x={}",
    "tel:{}",
    "geo:1,2?q={}",
    "WIFI:T:WPA;S:{};P:x;;",
    "WIFI:T:WPA;S:casa;P:{};;",
    "WIFI:T:WPA;S:casa;I:{};;",
    "MEMORY:{}\r\nNAME1:Ana\r\n",
    "NAME1:{}\r\nMEMORY:a\r\n",
    "NAME1:Ana\r\nMAIL1:{}\r\nMEMORY:a\r\n",
    "NAME1:Ana\r\nADD:{}\r\nMEMORY:a\r\n",
    "WIFI:T:WPA;S:casa;P:x;;\r\nMEMORY:{}\r\n",
    "WIFI:T:WPA;S:casa;X:y;Q:MEMORY:{}\r\n;;",
    "SMSTO:600111222:a\r\nMEMORY:{}\r\n",
    "tel:600111222\r\nMEMORY:{}\r\n",
    "geo:1,2?q=a\r\nMEMORY:{}\r\n",
    "bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT?label=a\r\nMEMORY:{}\r\n",
    "BEGIN:VCARD\r\nPHOTO;ENCODING=b:MEMORY\r\nFN:Ana\r\nMAIL1:{}\r\nEND:VCARD",
];

/// The bytes of `text` in the character set that `charset` declares.
fn in_charset(text: &str, charset: &str) -> Vec<u8> {
    let wide = |to: fn(u8) -> Vec<u8>| text.bytes().flat_map(to).collect::<Vec<u8>>();
    let first = charset.split(';').nth(1).unwrap_or_default();
    let name = first.rsplit(['=', '\u{1}']).next().unwrap_or_default();
    match name.trim_matches('"') {
        "UTF-16BE" | "UTF-16" => wide(|b| vec![0, b]),
        "UTF-16LE" => wide(|b| vec![b, 0]),
        "UTF-32BE" => wide(|b| vec![0, 0, 0, b]),
        // Letters and digits of twice the width, which a browser takes as the plain ones.
        "ISO-2022-JP" | "ISO-2022-KR" => {
            let korean = name.ends_with("KR");
            let (open, close): (&[u8], &[u8]) = if korean {
                (b"\x0E", b"\x0F")
            } else {
                (b"\x1B$B", b"\x1B(B")
            };
            let mut out = if korean {
                b"\x1B$)C".to_vec()
            } else {
                Vec::new()
            };
            for b in text.bytes() {
                if b.is_ascii_alphanumeric() {
                    out.extend(open);
                    out.extend([b'#', b]);
                    out.extend(close);
                } else {
                    out.push(b);
                }
            }
            out
        }
        "IBM037" => wide(|b| {
            vec![match b {
                b'a'..=b'i' => b - b'a' + 0x81,
                b'j'..=b'r' => b - b'j' + 0x91,
                b's'..=b'z' => b - b's' + 0xA2,
                b'0'..=b'9' => b - b'0' + 0xF0,
                b'.' => 0x4B,
                b':' => 0x7A,
                b'/' => 0x61,
                b'@' => 0x7C,
                other => other,
            }]
        }),
        _ => text.as_bytes().to_vec(),
    }
}

fn escaped(bytes: &[u8], sign: &str) -> String {
    bytes.iter().map(|b| format!("{sign}{b:02X}")).collect()
}

fn base64(bytes: &[u8]) -> String {
    const ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let n = three
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0u32, |n, b| n << 8 | u32::from(*b));
        for i in 0..4 {
            let six = (n >> (18 - 6 * i) & 63) as usize;
            out.push(if i > three.len() {
                '='
            } else {
                char::from(ALL[six])
            });
        }
    }
    out
}

/// `probe` written as `writing` says, in a property with those declarations.
fn written(probe: &Probe, writing: &str, encoding: &str, charset: &str) -> String {
    let text = probe.text;
    let bytes = in_charset(text, charset);
    let quoted = || escaped(&bytes, "=");
    let (a, b) = text.split_at(probe.cut);
    let cut = |by: &str| format!("{a}{by}{b}");
    let upper = encoding.to_uppercase();
    let is_quoted = upper.contains("QUOTED") || upper.contains("=Q");
    let is_base64 = !is_quoted
        && [";B", "BASE64", "=B", "\u{1}B"]
            .iter()
            .any(|end| upper.ends_with(end));
    match writing {
        "as declared" if is_quoted => quoted(),
        "as declared" if is_base64 => base64(text.as_bytes()),
        "as declared" => String::from_utf8(bytes).unwrap_or_else(|_| text.to_string()),
        "plain" => text.to_string(),
        "nothing" => "Ana".to_string(),
        "=XX" => quoted(),
        "=XX, soft breaks" => {
            let all = quoted();
            let at = all.len() / 3 / 2 * 3;
            format!("{}=\n{}", &all[..at], &all[at..])
        }
        "=XX, soft breaks and folds in an escape" => {
            let all = quoted();
            let at = all.len() - 5;
            let (a, b) = all.split_at(at);
            format!("{a}=\n\n \n {}=\n{}", &b[..1], &b[1..])
        }
        "=XX, folds" => {
            let all = quoted();
            let at = all.len() / 3 / 2 * 3 + 1;
            format!("{}\r\n {}", &all[..at], &all[at..])
        }
        "=XX of =XX" => escaped(quoted().as_bytes(), "="),
        "=XX, the dots" => text.replace('.', "=2E").replace(':', "=3A"),
        "%XX" => escaped(text.as_bytes(), "%"),
        "x: and %XX" => format!("x:{}", escaped(text.as_bytes(), "%")),
        "https: and %XX" => format!(
            "https:{}",
            escaped(text.trim_start_matches("https:").as_bytes(), "%")
        ),
        "%25XX" => escaped(text.as_bytes(), "%25"),
        "x: and %25XX" => format!("x:{}", escaped(text.as_bytes(), "%25")),
        "a backslash before each sign" => text
            .replace(':', "\\:")
            .replace('.', "\\.")
            .replace('/', "\\/"),
        "a backslash before each character" => text
            .chars()
            .map(|c| if c == 'n' { c.into() } else { format!("\\{c}") })
            .collect(),
        "a LF and a space" => cut("\n "),
        "a CRLF and a space" => cut("\r\n "),
        "a LF and a tab" => cut("\n\t"),
        "a CRLF and a tab" => cut("\r\n\t"),
        "a CR and a space" => cut("\r "),
        "two LF and a space" => cut("\n\n "),
        "a LF" => cut("\n"),
        "a CRLF" => cut("\r\n"),
        "a CR" => cut("\r"),
        "a tab" => cut("\t"),
        "=ZZ" => cut("=ZZ"),
        "base64" => base64(text.as_bytes()),
        "a control before" => format!("\u{1}{text}"),
        "a control after" => format!("{text}\u{1}"),
        "spaces around" => format!("  {text}  "),
        "a = after" => format!("{text}="),
        "words around" => format!("Hola {text} hoy"),
        "a written line break before" => format!("Hola\\n{text}"),
        "a written line break after" => format!("{text}\\nGracias"),
        "upper case" => text.to_uppercase(),
        "backslashes for slashes" => text.replace('/', "\\"),
        "a ; before" => format!("a;{text}"),
        "a user and a break" => {
            let host = text.trim_start_matches("https://");
            format!("https://tienda.test\nx@{host}")
        }
        other => unreachable!("{other}"),
    }
}

/// Another kind of text before a card.
fn before(frame: &str) -> Option<&'static str> {
    Some(match frame {
        "text before" => "Hola",
        "a wifi before" => "WIFI:T:WPA;S:casa;P:x;;",
        "a contact before" => "MECARD:TEL:600111222;;",
        "a message before" => "SMSTO:600111222:Hola",
        "a number before" => "tel:600111222",
        "a mail before" => "mailto:ana@tienda.test",
        "a place before" => "geo:1,2?q=casa",
        "a payment before" => "bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
        "a transfer before" => "BCD",
        "a link before" => "https://tienda.test",
        "an address before" => "URL:https://tienda.test",
        _ => return None,
    })
}

/// `value` with `cut` in its middle, and beside a soft break if there is one there.
fn cut_in_two(value: &str, cut: &str) -> String {
    let mut at = value.len() / 2;
    while !value.is_char_boundary(at) {
        at += 1;
    }
    if value[..at].ends_with('=') && value[at..].starts_with(['\n', '\r']) {
        at -= 1;
    }
    format!("{}{cut}{}", &value[..at], &value[at..])
}

/// The text of `family` with the values `at` of its axes.
pub fn card(family: Family, axes: &[Axis], at: &[usize], probe: &Probe) -> String {
    let get = |name: &str| {
        let i = axes.iter().position(|a| a.name == name).expect("an axis");
        axes[i].values[at[i]]
    };
    if family == Family::Other {
        let form = get("form");
        let value = cut_in_two(&written(probe, get("value"), "", ""), get("cut"));
        let mut text = form.replace("{}", &value) + get("after");
        match get("around") {
            "BOM" => text.insert(0, '\u{FEFF}'),
            "space" => text.insert(0, ' '),
            "LF" => text.insert(0, '\n'),
            "\u{1}" => text.insert(0, '\u{1}'),
            "lower" => {
                let end = form.find(':').map_or(0, |at| at + 1);
                text = form[..end].to_lowercase() + &text[end..];
            }
            _ => {}
        }
        return text;
    }
    let property = get("property");
    let name = match get("name") {
        "<lower>" => property.to_lowercase(),
        name => name.replace("{}", property),
    };
    let (encoding, charset) = (get("encoding"), get("charset"));
    let value = cut_in_two(&written(probe, get("value"), encoding, charset), get("cut"));
    // The components of an address, or of a name.
    let value = match property {
        "ADR" => format!(";;{value};;;;"),
        "N" => format!("{value};;;;"),
        _ => value,
    };
    let line = format!("{name}{}{charset}{encoding}:{value}", get("parameter"));
    let frame = get("frame");
    let mut lines: Vec<String> = Vec::new();
    let mut push = |line: &str| lines.push(line.to_string());
    if let Some(before) = before(frame) {
        push(before);
    }
    if family == Family::Contact {
        let version = get("version");
        let version = (version != "none").then(|| format!("VERSION:{version}"));
        match frame {
            "a \u{1} before BEGIN" => push("\u{1}BEGIN:VCARD"),
            "a \u{1} after BEGIN" => push("BEGIN:\u{1}VCARD"),
            "begin:vcard" | "BEGIN : VCARD " => push(frame),
            "a byte order mark" => push("\u{FEFF}BEGIN:VCARD"),
            _ => push("BEGIN:VCARD"),
        }
        let first = version.as_ref().filter(|_| frame != "the version last");
        if let Some(version) = first {
            push(version);
        }
        if property != "N" {
            push("N:Ana");
        }
        match frame {
            "an open head before" => push("NOTE;X-B=a"),
            "a comment before" => push("#NOTE;X-B=\"a:"),
            "a nested card" => {
                push("BEGIN:VCARD");
                push("N:Eva");
            }
            "two cards" => {
                push("END:VCARD");
                push("BEGIN:VCARD");
                if let Some(version) = &version {
                    push(version);
                }
                push("N:Eva");
            }
            _ => {}
        }
        push(&line);
        if frame == "a nested card" {
            push("END:VCARD");
        }
        if let Some(version) = version.filter(|_| frame == "the version last") {
            push(&version);
        }
        match frame {
            "no end" => {}
            "a folded end" => {
                push("END:VC");
                push(" ARD");
            }
            _ => push("END:VCARD"),
        }
    } else {
        match frame {
            "VCALENDAR" => {
                push("BEGIN:VCALENDAR");
                push("BEGIN:VEVENT");
            }
            "begin:vevent" => push("begin:vevent"),
            "a byte order mark" => push("\u{FEFF}BEGIN:VEVENT"),
            _ => push("BEGIN:VEVENT"),
        }
        if frame != "no start" {
            push("DTSTART:20261224T100000Z");
        }
        if frame == "an open head before" {
            push("COMMENT;X-B=a");
        }
        push(&line);
        if frame == "a folded end" {
            push("END:VE");
            push(" VENT");
        } else if frame != "no end" {
            push("END:VEVENT");
            if frame == "VCALENDAR" {
                push("END:VCALENDAR");
            }
        }
    }
    let end = get("end of line");
    let mut text = lines.join(end);
    if end == "\r" {
        // The breaks of the value are of the same kind.
        text += end;
    }
    text
}

/// Calls `each` with the values of the axes: every one of `sizes` with every one of the other axes, taken
/// `most` at a time, and the first value in the rest.
pub fn combinations(sizes: &[usize], most: usize, each: &mut impl FnMut(&[usize])) {
    fn go(
        sizes: &[usize],
        from: usize,
        left: usize,
        at: &mut Vec<usize>,
        each: &mut impl FnMut(&[usize]),
    ) {
        each(at);
        if left == 0 {
            return;
        }
        for axis in from..sizes.len() {
            for value in 1..sizes[axis] {
                at[axis] = value;
                go(sizes, axis + 1, left - 1, at, each);
            }
            at[axis] = 0;
        }
    }
    go(sizes, 0, most, &mut vec![0; sizes.len()], each);
}
