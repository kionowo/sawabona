//! Every crate ships the licence its manifest declares.
//!
//! **Why this is a test and not a convention.** Cargo packages what is in the
//! crate's own directory. `license = "BUSL-1.1"` in a manifest names the
//! licence and carries none of its parameters — not the Licensor, not the
//! Change Date, and not the Additional Use Grant, which is the clause that
//! says a customer may license their own products with this and may not run a
//! licensing service for somebody else. That clause IS the commercial
//! boundary, and a published crate without it hands a reader a bare licence
//! name.
//!
//! It found a real one: `sawabona-core` shipped the **Apache-2.0** text while
//! its manifest declared BUSL-1.1 — 201 lines added inside a commit about a
//! Postgres aggregate. A reader trusts the file over the field, so a publish
//! would have granted Apache terms to the engine.
//!
//! The split this enforces is written in three places that must agree: the
//! `[workspace.package]` comment, the Additional Use Grant in the root
//! LICENSE, and `sawabona-proof/NOTICE`.

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("sawabona-core sits one level below the workspace root")
        .to_path_buf()
}

/// The engine: what issues, validates, meters and revokes. Sold.
const BUSL_CRATES: &[&str] = &[
    "sawabona-core",
    "sawabona-api",
    "sawabona-cli",
    "sawabona-payments/payment-stripe",
    "sawabona-payments/payment-paddle",
    "sawabona-payments/payment-flutterwave",
    "sawabona-payments/payment-mollie",
    "sawabona-payments/payment-pawapay",
    "sawabona-payments/payment-paypal",
];

/// The proof kernel: what runs on the machine being restricted. A party
/// subject to a restriction must be able to read what enforces it.
const APACHE_CRATES: &[&str] = &["sawabona-proof", "sawabona-proof-ffi"];

fn licence_text(crate_dir: &str) -> String {
    let path = workspace_root().join(crate_dir).join("LICENSE");
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{crate_dir} would be published with no licence at all: {} ({e})",
            path.display()
        )
    })
}

#[test]
fn every_engine_crate_ships_the_business_source_licence() {
    for crate_dir in BUSL_CRATES {
        let text = licence_text(crate_dir);
        assert!(
            text.starts_with("Business Source License 1.1"),
            "{crate_dir} declares BUSL-1.1 and ships something else"
        );
        assert!(
            text.contains("Additional Use Grant"),
            "{crate_dir} ships a licence without the clause that IS the commercial boundary"
        );
    }
}

#[test]
fn the_proof_kernel_ships_apache_because_it_runs_on_the_restricted_machine() {
    for crate_dir in APACHE_CRATES {
        let text = licence_text(crate_dir);
        assert!(
            text.contains("Apache License"),
            "{crate_dir} is the part a restricted party must be able to read; it \
             must ship Apache-2.0"
        );
    }
}

#[test]
fn the_change_date_is_the_same_in_every_engine_crate() {
    // Four years from the day sales open. Three different dates existed
    // before 2026-09-24, each being the day somebody wrote that file.
    for crate_dir in BUSL_CRATES {
        assert!(
            licence_text(crate_dir).contains("Change Date:          2030-12-23"),
            "{crate_dir} carries a different conversion date"
        );
    }
}
