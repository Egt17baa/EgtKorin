// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The project's own checker data, `data/marcas.json` and `data/parametros-de-rastreo.txt` (Plan 5c
//! Task 14), read by the engine as the app ships them: both files load, and no official domain of
//! any brand raises a brand signal of any brand (§63.5.6).

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckedItem, ListInput, SignalCode, analyze,
    parse_brands, parse_tracking_params, parse_url,
};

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
fn no_homonym_raises_a_signal_of_its_brand() {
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
