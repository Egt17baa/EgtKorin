// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The project's own checker data, `data/marcas.json` and `data/parametros-de-rastreo.txt` (Plan 5c
//! Task 14), read by the engine as the app ships them: both files load, and no official domain of
//! any brand raises a brand signal of any brand (§63.5.6).

use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckedItem, ListInput, SignalCode, analyze,
    check_text, parse_brands, parse_tracking_params, parse_url,
};
use korin_core::filter::{DomainSet, MatchKind};

const BRANDS: &str = include_str!("../../../../data/marcas.json");
const PARAMS: &str = include_str!("../../../../data/parametros-de-rastreo.txt");

#[test]
fn real_brands_and_params_load() {
    let brands = parse_brands(BRANDS).expect("data/marcas.json follows parse_brands");
    assert!(brands.len() >= 40, "{} brands", brands.len());
    let params = parse_tracking_params(PARAMS).expect("data/parametros-de-rastreo.txt parses");
    for name in ["utm_source", "utm_campaign", "fbclid", "gclid"] {
        assert!(params.matches(name), "{name}");
    }
    assert!(!params.matches("q"));
}

#[test]
fn no_official_brand_domain_raises_a_brand_signal() {
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::NotGiven,
        malware: ListInput::NotGiven,
        shorteners: ListInput::NotGiven,
        hosting: ListInput::NotGiven,
        psl: ListInput::NotGiven,
        brands: ListInput::Bytes(BRANDS.as_bytes()),
        params: ListInput::NotGiven,
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    let brands = parse_brands(BRANDS).expect("parses");
    let mut wrong = Vec::new();
    for brand in &brands {
        for domain in &brand.domains {
            for link in [
                format!("https://{domain}/"),
                format!("https://www.{domain}/"),
            ] {
                let url = parse_url(&link, &CheckLimits::default()).expect("parses");
                let found = analyze(&CheckedItem::new(url, &lists), &lists);
                for s in &found.signals {
                    if matches!(
                        s.code,
                        SignalCode::BrandInDomain | SignalCode::ConfusableBrand
                    ) {
                        wrong.push(format!(
                            "{} ({}): {link} -> {:?} {}",
                            brand.id, domain, s.code, s.part
                        ));
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "brand signals on official domains:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn no_homonym_raises_a_brand_signal() {
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::NotGiven,
        malware: ListInput::NotGiven,
        shorteners: ListInput::NotGiven,
        hosting: ListInput::NotGiven,
        psl: ListInput::NotGiven,
        brands: ListInput::Bytes(BRANDS.as_bytes()),
        params: ListInput::NotGiven,
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    let brands = parse_brands(BRANDS).expect("parses");
    let homonyms: Vec<_> = brands
        .iter()
        .flat_map(|b| b.homonyms.iter().map(move |h| (b, h)))
        .collect();
    assert!(homonyms.len() >= 5, "{} homonyms", homonyms.len());
    let mut wrong = Vec::new();
    for (brand, homonym) in homonyms {
        for link in [
            format!("https://{homonym}/"),
            format!("https://www.{homonym}/"),
        ] {
            let url = parse_url(&link, &CheckLimits::default()).expect("parses");
            let found = analyze(&CheckedItem::new(url, &lists), &lists);
            for s in &found.signals {
                if matches!(
                    s.code,
                    SignalCode::BrandInDomain | SignalCode::ConfusableBrand
                ) {
                    wrong.push(format!(
                        "{} ({homonym}): {link} -> {:?} {}",
                        brand.id, s.code, s.part
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "brand signals on homonyms:\n{}",
        wrong.join("\n")
    );
}

/// Two names people see in messages: as the sender, with a link that is not the entity's, they are
/// named elsewhere; with its own link, nothing is said.
#[test]
fn names_of_an_app_and_of_a_payments_firm_are_read_as_senders() {
    let kfl = DomainSet::build_with_key([7; 16], Vec::<(String, MatchKind)>::new())
        .to_bytes()
        .expect("serialises");
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::NotGiven,
        malware: ListInput::NotGiven,
        shorteners: ListInput::Bytes(&kfl),
        hosting: ListInput::Bytes(&kfl),
        psl: ListInput::NotGiven,
        brands: ListInput::Bytes(BRANDS.as_bytes()),
        params: ListInput::NotGiven,
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    for (name, own) in [("miDGT", "sede.dgt.gob.es"), ("Redsys", "www.redsys.es")] {
        for (host, warns) in [("otra.test", true), (own, false)] {
            let report = check_text(
                &lists,
                &format!("{name}: consulte sus datos en https://{host}/x"),
                Instant::now() + Duration::from_secs(60),
                &CheckLimits::default(),
            );
            let named = report.items[0]
                .signals
                .iter()
                .any(|s| s.code == SignalCode::BrandNamedElsewhere && s.part == name);
            assert_eq!(named, warns, "{name}, {host}: {report:#?}");
        }
    }
}

/// The lists of the checker's own data, and nothing else.
fn brands_only() -> CheckLists {
    CheckLists::load(CheckListsInput {
        phishing: ListInput::NotGiven,
        malware: ListInput::NotGiven,
        shorteners: ListInput::NotGiven,
        hosting: ListInput::NotGiven,
        psl: ListInput::NotGiven,
        brands: ListInput::Bytes(BRANDS.as_bytes()),
        params: ListInput::NotGiven,
        allow: Vec::new(),
        never_block: Vec::new(),
    })
}

fn names_a_brand(host: &str, lists: &CheckLists) -> bool {
    let url = parse_url(&format!("https://{host}/"), &CheckLimits::default()).expect("parses");
    analyze(&CheckedItem::new(url, lists), lists)
        .signals
        .iter()
        .any(|s| s.code == SignalCode::BrandInDomain)
}

/// The tokens read joined to a word. A new token of `marcas.json` is one more unless the engine
/// leaves it out: before it is added here, look for who has the names it makes with each word of
/// the engine's list, in both orders, under `.es` and `.com`.
const JOINED: &[&str] = &[
    "abanca",
    "agenciatributaria",
    "airbnb",
    "bancamarch",
    "bancomediolanum",
    "bancosabadell",
    "bancosantander",
    "bancsabadell",
    "bbva",
    "bizum",
    "caixabank",
    "catsalut",
    "cetelem",
    "cofidis",
    "correos",
    "correosexpress",
    "cttexpress",
    "deutschebank",
    "dhlexpress",
    "dhlparcel",
    "docusign",
    "dropbox",
    "endesa",
    "energiaxxi",
    "euskaltel",
    "euskotren",
    "facebook",
    "grupocajarural",
    "holaluz",
    "hotmail",
    "ibercaja",
    "ibsalut",
    "icloud",
    "incibe",
    "ingdirect",
    "instagram",
    "jazztel",
    "kutxabank",
    "laboralkutxa",
    "linkedin",
    "masmovil",
    "metrobilbao",
    "metrovalencia",
    "microsoft",
    "mossosdesquadra",
    "movistar",
    "naturgy",
    "netflix",
    "octopusenergy",
    "office365",
    "osakidetza",
    "packlink",
    "paypal",
    "pepephone",
    "pibank",
    "redsys",
    "repsol",
    "revolut",
    "riojasalud",
    "ruralvia",
    "saludinforma",
    "santander",
    "servicioandaluzdesalud",
    "sescam",
    "seur",
    "spotify",
    "totalenergies",
    "unicaja",
    "unicajabanco",
    "vinted",
    "wallapop",
    "whatsapp",
    "zeleris",
];

#[test]
fn only_these_tokens_are_read_joined_to_a_word() {
    let lists = brands_only();
    let brands = parse_brands(BRANDS).expect("parses");
    let mut joined: Vec<&str> = brands
        .iter()
        .flat_map(|b| &b.tokens)
        .map(String::as_str)
        .filter(|t| names_a_brand(&format!("{t}multa.test"), &lists))
        .collect();
    joined.sort_unstable();
    assert_eq!(joined, JOINED);
}

/// The domains of the brands themselves, the tokens and the words that are never read joined, and
/// the parts left out one by one: no signal by the joined name.
#[test]
fn joined_names_that_are_left_out_are_silent() {
    let lists = brands_only();
    for host in [
        "endesaclientes.es",
        "endesapagos.es",
        "endesamovil.es",
        "caixabankfactura.es",
        "facebooksupport.net",
        "facebooksupport.org",
        "supportfacebook.net",
        "endesacliente.net",
        "endesaclientes.net",
        "endesaclientes.org",
        "caixabankfactura.cat",
        "caixabankfactura.net",
        "segurosabadell.test",
        "airbnbsupport.test",
        "clientescofidis.test",
        "tipsaenvios.test",
        "amazonmovil.test",
        "amazonpagos.test",
        "supportorange.test",
        "websabadell.test",
        "portalcorreos.test",
        "sepeinfo.test",
        "vodafoneclientes.test",
        "ayudafacebook.test",
        "multasdgt.test",
        "dgtmulta.test",
        "sededgt24.test",
    ] {
        assert!(!names_a_brand(host, &lists), "{host}");
    }
    for host in [
        "endesafactura.test",
        "bancosantanderclientes.test",
        "verifica24caixabank.test",
        "pagomovistar.test",
    ] {
        assert!(names_a_brand(host, &lists), "{host}");
    }
}

/// The parts left out one by one, whatever the public suffix; the same words in the other order,
/// or with anything more, still count.
#[test]
fn the_parts_left_out_one_by_one_are_silent() {
    let lists = brands_only();
    for part in [
        "abancacuenta",
        "abancaparticulares",
        "abancatarjetas",
        "accesoswhatsapp",
        "accountpaypal",
        "aduanascorreos",
        "airbnbsupport",
        "cetelemclientes",
        "clientesantander",
        "clientescofidis",
        "clientesnaturgy",
        "cuentaabanca",
        "cuentahotmail",
        "cuentasabanca",
        "dropboxsupport",
        "enviosdhlexpress",
        "facebookaccount",
        "facturawhatsapp",
        "hotmailaccount",
        "hotmailsupport",
        "hotmailverify",
        "icloudsecure",
        "instagramaccount",
        "instagramsupport",
        "instagramverify",
        "linkedinsupport",
        "masmovilseguridad",
        "microsoftaccount",
        "microsoftsecure",
        "microsoftsupport",
        "microsoftverify",
        "naturgyclientes",
        "office365support",
        "particularesabanca",
        "paypalaccount",
        "paypalsecure",
        "paypalsupport",
        "paypalverify",
        "renuevamovistar",
        "repsolfacturas",
        "santandercuenta",
        "securefacebook",
        "securehotmail",
        "securemicrosoft",
        "securepaypal",
        "seguridadsantander",
        "seguroabanca",
        "soportemicrosoft",
        "supportinstagram",
        "supportlinkedin",
        "supportmicrosoft",
        "tarjetasabanca",
        "verificawhatsapp",
        "verifyhotmail",
        "verifyinstagram",
        "verifypaypal",
        "whatsappaccount",
        "whatsappenvios",
        "whatsappsecure",
        "whatsappsupport",
        "whatsappverify",
    ] {
        for host in [format!("{part}.test"), format!("www.{part}.test")] {
            assert!(!names_a_brand(&host, &lists), "{host}");
        }
    }
    for host in [
        "cuentapaypal.test",
        "paypalverify24.test",
        "abancacuentas.test",
        "cuentacaixabank.test",
        "correosaduana.test",
        "enviocorreos.test",
        "santanderclientes.test",
        "agenciatributariadevolucion.test",
        "bbvaseguridad24.test",
        "pagosbizum.test",
        "seurentrega.test",
        "soportewhatsapp.test",
    ] {
        assert!(names_a_brand(host, &lists), "{host}");
    }
}
