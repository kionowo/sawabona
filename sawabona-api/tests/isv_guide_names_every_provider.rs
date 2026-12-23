//! The ISV guide's provider table lists every provider the engine compiles.
//!
//! It said "Sawabona supports five" and had five columns while the engine
//! registered six. The missing one was pawaPay — the mobile-money provider,
//! which is the whole reason a vendor selling into those markets would read
//! that page. The marketing site said six the entire time, because
//! `check-claims.py` counts the adapter crates; the guide a paying customer is
//! sent to had nothing keeping it honest.
//!
//! This counts the same way the site does: the adapter crates under
//! `sawabona-payments/`. A provider added or retired moves the table or fails
//! here.

use std::collections::BTreeSet;

const GUIDE: &str = include_str!("../../docs/guides/ISV-ONBOARDING.md");

/// Display names, for the ones whose crate directory is not the spelling a
/// reader sees.
fn display_name(crate_dir: &str) -> String {
    match crate_dir {
        "pawapay" => "pawaPay".to_string(),
        "paypal" => "PayPal".to_string(),
        other => {
            let mut c = other.chars();
            match c.next() {
                Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        }
    }
}

fn adapters() -> BTreeSet<String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("sawabona-payments");
    std::fs::read_dir(dir)
        .expect("sawabona-payments")
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.strip_prefix("payment-").map(str::to_string)
        })
        .collect()
}

/// The header row of the capability table, as column names.
fn table_columns() -> Vec<String> {
    GUIDE
        .lines()
        .find(|l| l.starts_with("| Capability |"))
        .map(|l| {
            l.split('|')
                .skip(2)
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_table_has_a_column_for_every_compiled_provider() {
    let columns = table_columns();
    assert!(
        !columns.is_empty(),
        "the capability table's header row was not found, so this test is \
         reading nothing"
    );
    for adapter in adapters() {
        let name = display_name(&adapter);
        assert!(
            columns.iter().any(|c| c == &name),
            "`payment-{adapter}` is compiled into the engine and the ISV guide's \
             capability table has no {name:?} column — its columns are {columns:?}. \
             A vendor choosing a provider reads that table."
        );
    }
}

#[test]
fn the_table_invents_no_provider() {
    let names: BTreeSet<String> = adapters().iter().map(|a| display_name(a)).collect();
    for column in table_columns() {
        assert!(
            names.contains(&column),
            "the capability table has a {column:?} column and no `payment-` crate \
             builds it, so a vendor would choose a provider this engine cannot \
             talk to"
        );
    }
}

#[test]
fn the_sentence_above_the_table_counts_them_correctly() {
    const WORDS: [&str; 9] = [
        "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    ];
    let n = adapters().len();
    let expected = WORDS
        .get(n.saturating_sub(2))
        .unwrap_or_else(|| panic!("no spelling for {n} providers"));

    assert!(
        GUIDE.contains(&format!("Sawabona supports {expected}.")),
        "the guide does not say \"Sawabona supports {expected}.\" and {n} adapter \
         crate(s) exist — it said \"five\" for months while six were compiled in"
    );
    assert!(
        GUIDE.contains(&format!("Licensing works with all {expected}.")),
        "the paragraph under it still counts a different number"
    );
}
