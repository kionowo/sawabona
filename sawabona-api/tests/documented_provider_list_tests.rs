//! The variable that chooses payment providers, under the name that works.
//!
//! `register_configured_providers()` reads `SAWABONA_PAYMENT_PROVIDERS`.
//! `.env.example` called it `SAWABONA_ENABLED_PAYMENT_PROVIDERS` and described
//! itself as "the authoritative list of variable names the loader recognises",
//! so an operator who listed four providers there got one — the fallback —
//! and nothing said a word about the other three.
//!
//! These drive the real function, so a rename on either side fails here.

use serial_test::serial;

use sawabona_api::services::payment_bootstrap::register_configured_providers;

const VAR: &str = "SAWABONA_PAYMENT_PROVIDERS";

fn with_var<T>(value: Option<&str>, body: impl FnOnce() -> T) -> T {
    let saved = std::env::var(VAR).ok();
    match value {
        Some(v) => std::env::set_var(VAR, v),
        None => std::env::remove_var(VAR),
    }
    let out = body();
    match saved {
        Some(v) => std::env::set_var(VAR, v),
        None => std::env::remove_var(VAR),
    }
    out
}

#[test]
#[serial]
fn unset_falls_back_to_stripe_alone() {
    let registered =
        with_var(None, register_configured_providers).expect("the fallback must not be an error");
    assert_eq!(registered, vec!["stripe"]);
}

#[test]
#[serial]
fn the_old_name_selects_nothing() {
    // Belt and braces: setting only the name the template used to carry leaves
    // the real variable unset, so the fallback applies. This is the silence the
    // rename was about.
    let saved = std::env::var("SAWABONA_ENABLED_PAYMENT_PROVIDERS").ok();
    std::env::set_var(
        "SAWABONA_ENABLED_PAYMENT_PROVIDERS",
        "stripe,paypal,mollie,paddle",
    );
    let registered = with_var(None, register_configured_providers).expect("fallback");
    match saved {
        Some(v) => std::env::set_var("SAWABONA_ENABLED_PAYMENT_PROVIDERS", v),
        None => std::env::remove_var("SAWABONA_ENABLED_PAYMENT_PROVIDERS"),
    }
    assert_eq!(
        registered,
        vec!["stripe"],
        "the old name selected providers, so the two names now both work and \
         the template's claim is still untestable"
    );
}

#[test]
#[serial]
fn an_unknown_name_is_refused_and_quoted() {
    let err = with_var(Some("stripe,paystaq"), register_configured_providers)
        .expect_err("a misspelled provider was accepted");
    assert!(
        err.contains("paystaq"),
        "the refusal does not quote it: {err}"
    );
    assert!(
        err.contains("stripe"),
        "the refusal does not list the valid names: {err}"
    );
}

#[test]
#[serial]
fn an_empty_list_is_refused_rather_than_treated_as_the_fallback() {
    let err = with_var(Some("  , ,"), register_configured_providers)
        .expect_err("an empty list quietly became the default");
    assert!(
        err.contains(VAR),
        "the refusal does not name the variable: {err}"
    );
}

/// A provider named but not compiled in stops the server by name, instead of
/// being dropped from the list.
#[cfg(not(feature = "mollie"))]
#[test]
#[serial]
fn a_provider_left_out_of_the_build_is_refused_by_name() {
    let err = with_var(Some("stripe,mollie"), register_configured_providers)
        .expect_err("a provider absent from the binary was silently skipped");
    assert!(err.contains("mollie"), "{err}");
    assert!(
        err.contains("--features"),
        "the refusal does not say how to get it: {err}"
    );
}

/// The production image is built `--features all-providers`, and this is the
/// value the engine runs with. All four register, in the order written.
#[cfg(feature = "all-providers")]
#[test]
#[serial]
fn the_production_list_registers_every_provider_in_order() {
    let value = "stripe,paddle,mollie,pawapay";
    let registered = with_var(Some(value), register_configured_providers)
        .expect("the production provider list was refused");
    assert_eq!(
        registered,
        value.split(',').collect::<Vec<_>>(),
        "the engine did not register the providers it was asked for"
    );
}

/// Retired providers must fail startup even in the all-providers build.
#[test]
#[serial]
fn retired_providers_are_rejected() {
    for name in ["paypal", "flutterwave"] {
        let err = with_var(Some(name), register_configured_providers)
            .expect_err("retired provider registered");
        assert!(err.contains(name));
        assert!(name
            .parse::<sawabona_core::services::payments::PaymentProvider>()
            .is_err());
    }
    assert_eq!(
        sawabona_core::services::payments::PaymentProvider::ALL.len(),
        4
    );
}
