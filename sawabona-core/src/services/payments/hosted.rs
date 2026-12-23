//! The parts of "open a hosted checkout" that every provider does the same way.
//!
//! Four providers now redirect a buyer to a page the provider hosts, and the
//! first two were written independently. Reading them side by side, the
//! differences were an endpoint, an amount format and where the URL sits in the
//! response — perhaps fifteen lines. Everything around those fifteen lines was
//! the same code twice: refuse without an amount, multiply by seats, mint a
//! reference, copy the metadata and stamp the plan on it, POST, read the URL
//! out.
//!
//! That duplication is not a tidiness problem. The seat multiplication was
//! added to one provider and would have been missed on the next; a five-person
//! team would have been charged for one seat and nothing would have complained.
//! Each helper here is a decision made once so the next provider inherits it
//! instead of re-deciding it.
//!
//! What is deliberately NOT here: the request body and the response path. Those
//! are the provider's own contract, they are checked against its documentation,
//! and pretending they are configuration of a common shape is how you get a
//! builder that fits four providers and lies about the fifth.

use std::collections::BTreeMap;

use chrono::Utc;
use serde_json::Value;

use crate::error::{Error, Result};

use super::CheckoutParams;

/// The metadata key carrying the price the session was opened for.
///
/// A hosted payment page carries no line items, so the webhook that follows has
/// nothing to resolve a product from unless the price travels in the metadata.
/// Stripe's session event was useless for exactly this reason until it was
/// stamped, and every amount-based provider has the same hole by construction.
pub const PLAN_METADATA_KEY: &str = "sawabona_plan_id";

/// What to charge in total, in minor units, or a refusal that names the fix.
///
/// **A provider that needs an amount and is not given one must refuse.** The
/// alternatives are charging zero or charging a default, and both take money
/// decisions away from the person who set the price. The message names the
/// two fields to set, because the operator reading it is looking at a price
/// mapping and not at this file.
pub fn total_minor(params: &CheckoutParams) -> Result<i64> {
    let Some(amount_minor) = params.amount_minor else {
        return Err(Error::ValidationError(
            "this provider is told an amount, not a price id, and the price \
             mapping states none. Set amount_minor and currency on the \
             mapping before selling through it."
                .to_string(),
        ));
    };
    if amount_minor <= 0 {
        return Err(Error::ValidationError(format!(
            "the price mapping states an amount of {amount_minor}; a hosted \
             payment must be for a positive figure"
        )));
    }
    // Seats multiply the charge, exactly as a quantity does elsewhere. A
    // provider that is told a total must be told the TOTAL.
    Ok(amount_minor.saturating_mul(params.seats.max(1) as i64))
}

/// Minor units as the decimal string some providers expect: `1250` → `"12.50"`.
///
/// Sending minor units to a provider that wants this charges a hundred times
/// the price, and the buyer finds out before we do.
///
/// Assumes a two-decimal currency. A provider told an amount in the buyer's
/// currency uses [`major_units_for`] instead: XOF, UGX and JPY have no minor
/// unit, and this would charge a hundredth of the price in them.
pub fn major_units(total_minor: i64) -> String {
    format!("{}.{:02}", total_minor / 100, (total_minor % 100).abs())
}

/// Currencies whose smallest unit IS the unit — no cents.
///
/// ISO 4217 gives every currency an exponent and it is not always 2. The CFA
/// francs of West and Central Africa have none, and neither do several others
/// reached by mobile money. Listed rather than defaulted: guessing 2 for an
/// unknown currency is the safer error, because it under-states an amount
/// rather than multiplying it by a hundred.
pub fn zero_decimal_currency(currency: &str) -> bool {
    matches!(
        currency.to_ascii_uppercase().as_str(),
        "XOF"
            | "XAF"
            | "GNF"
            | "RWF"
            | "UGX"
            | "BIF"
            | "KMF"
            | "DJF"
            | "JPY"
            | "KRW"
            | "VUV"
            | "CLP"
            | "PYG"
            | "VND"
            | "XPF"
    )
}

/// [`major_units`], but right for a currency with no minor unit.
///
/// `major_units(1000)` is `"10.00"`, which is correct for euros and wrong for
/// CFA francs — where 1000 minor units are 1000 francs, and sending `"10.00"`
/// would charge a hundredth of the price.
pub fn major_units_for(total_minor: i64, currency: &str) -> String {
    if zero_decimal_currency(currency) {
        return total_minor.to_string();
    }
    major_units(total_minor)
}

/// The inverse: a provider's decimal string back into minor units.
///
/// `None` when the string is not a number, so a caller reports nothing rather
/// than reporting zero — an amount silently read as zero is how a refund looks
/// like no refund at all.
pub fn minor_units_for(amount: &str, currency: &str) -> Option<i64> {
    let parsed = amount.trim().parse::<f64>().ok()?;
    Some(if zero_decimal_currency(currency) {
        parsed.round() as i64
    } else {
        (parsed * 100.0).round() as i64
    })
}

/// Our own reference for this attempt, echoed back on the webhook.
///
/// The provider does not supply one before the payment exists, and without a
/// reference a redelivery is unidentifiable. Contains the tenant so an operator
/// reading a provider dashboard can tell whose payment it is without a lookup.
pub fn checkout_reference(params: &CheckoutParams) -> String {
    format!(
        "saw-{}-{}",
        params
            .metadata
            .get(super::TENANT_METADATA_KEY)
            .map(|t| t.replace('-', ""))
            .unwrap_or_else(|| "notenant".to_string()),
        Utc::now().timestamp_millis()
    )
}

/// The caller's metadata as a JSON object, with the price stamped on.
///
/// See [`PLAN_METADATA_KEY`] for why the price has to travel here.
pub fn stamped_metadata(params: &CheckoutParams) -> Value {
    let mut meta = serde_json::Map::new();
    for (k, v) in &params.metadata {
        meta.insert(k.clone(), Value::String(v.clone()));
    }
    meta.insert(
        PLAN_METADATA_KEY.to_string(),
        Value::String(params.price_id.clone()),
    );
    Value::Object(meta)
}

/// The buyer's email, or a refusal that names the field to pass.
///
/// Providers that reach a wallet require it and answer "one or more required
/// parameters missing" without it — a message that names nothing and sends the
/// reader through five fields. Refuse here instead, naming the one that is
/// absent.
pub fn customer_email(params: &CheckoutParams) -> Result<String> {
    params
        .metadata
        .get("customer_email")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            Error::ValidationError(
                "this provider requires the buyer's email; pass it as \
                 `customer_email` in the checkout metadata"
                    .to_string(),
            )
        })
}

/// Read the hosted URL out of a response, or say what was returned instead.
///
/// `path` is walked key by key. A provider that answers 200 with no link has
/// accepted something we cannot send anyone to, and the failure must name the
/// provider and the path rather than surface as an empty string that reaches a
/// browser.
pub fn hosted_url(payload: &Value, path: &[&str], provider: &str) -> Result<String> {
    let mut cursor = payload;
    for key in path {
        cursor = &cursor[*key];
    }
    cursor.as_str().map(str::to_string).ok_or_else(|| {
        Error::InternalError(format!(
            "{provider} accepted the payment but returned no hosted link at {}",
            path.join(".")
        ))
    })
}

/// Turn a non-2xx response, or a provider that reports failure inside a 200,
/// into one error an operator can act on.
///
/// `message_keys` are the places this provider puts its explanation, tried in
/// order. Every one of them answers differently and all of them answer
/// something; losing it and reporting "HTTP 400" is what makes a misconfigured
/// account take an afternoon.
pub fn refuse(
    provider: &str,
    status: reqwest::StatusCode,
    payload: &Value,
    message_keys: &[&[&str]],
) -> Error {
    let message = message_keys
        .iter()
        .find_map(|path| {
            let mut cursor = payload;
            for key in path.iter() {
                cursor = &cursor[*key];
            }
            cursor.as_str()
        })
        .unwrap_or("no explanation given");
    Error::InternalError(format!(
        "{provider} refused the payment (HTTP {status}): {message}"
    ))
}

/// Whether a provider's refusal to show a payment means the payment is NOT
/// THERE, as opposed to "could not be asked right now".
///
/// The two lead to opposite outcomes when a refund is being sized. "Not there"
/// is an answer, and asking again gives the same one. Anything else — a 5xx, a
/// 429, a credential the provider rejected — is a question nobody answered, and
/// reading it as "no payment" turned a provider outage into "partial refund":
/// the licence stayed valid and the event was acknowledged, so the provider
/// never asked again.
pub fn payment_is_absent(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::GONE
}

/// The error for a payment that could not be read back, so the caller refuses
/// the event and the provider delivers it again.
pub fn payment_unreadable(provider: &str, payment_ref: &str, status: reqwest::StatusCode) -> Error {
    Error::PaymentProviderError(format!(
        "{provider} could not be asked about payment {payment_ref} (HTTP {status}); \
         ask again later"
    ))
}

/// The metadata a provider echoes back, flattened to string pairs.
///
/// Providers hand back what they were given, but not always as strings — a
/// number stamped as a string can return as a number, and `as_str()` on it
/// yields `None` where the caller expects the tenant it just sent.
pub fn read_metadata(value: &Value) -> BTreeMap<String, String> {
    value
        .as_object()
        .map(|map| {
            map.iter()
                .filter_map(|(k, v)| {
                    let s = match v {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => return None,
                    };
                    Some((k.clone(), s))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> CheckoutParams {
        CheckoutParams {
            price_id: "price_1".to_string(),
            success_url: "https://example.test/ok".to_string(),
            cancel_url: "https://example.test/no".to_string(),
            metadata: BTreeMap::new(),
            checkout_page_url: None,
            one_off: true,
            seats: 1,
            amount_minor: Some(1250),
            currency: Some("EUR".to_string()),
        }
    }

    #[test]
    fn seats_multiply_the_total() {
        let mut p = params();
        p.seats = 5;
        assert_eq!(total_minor(&p).unwrap(), 6250);
    }

    #[test]
    fn zero_seats_is_one_seat_not_a_free_licence() {
        let mut p = params();
        p.seats = 0;
        assert_eq!(total_minor(&p).unwrap(), 1250);
    }

    #[test]
    fn no_amount_is_refused_rather_than_guessed() {
        let mut p = params();
        p.amount_minor = None;
        let err = total_minor(&p).unwrap_err().to_string();
        // The operator is looking at a price mapping, so the message has to
        // name the fields on it.
        assert!(err.contains("amount_minor"), "{err}");
        assert!(err.contains("currency"), "{err}");
    }

    #[test]
    fn a_nonpositive_amount_is_refused() {
        let mut p = params();
        p.amount_minor = Some(0);
        assert!(total_minor(&p).is_err());
        p.amount_minor = Some(-100);
        assert!(total_minor(&p).is_err());
    }

    #[test]
    fn major_units_never_lose_the_cents() {
        assert_eq!(major_units(1250), "12.50");
        assert_eq!(major_units(1205), "12.05");
        assert_eq!(major_units(1200), "12.00");
        assert_eq!(major_units(99), "0.99");
        assert_eq!(major_units(5), "0.05");
    }

    #[test]
    fn the_price_is_stamped_even_when_the_caller_sent_no_metadata() {
        let meta = stamped_metadata(&params());
        assert_eq!(meta[PLAN_METADATA_KEY], "price_1");
    }

    #[test]
    fn the_callers_metadata_survives_the_stamp() {
        let mut p = params();
        p.metadata
            .insert("sawabona_tenant".to_string(), "acme".to_string());
        let meta = stamped_metadata(&p);
        assert_eq!(meta["sawabona_tenant"], "acme");
        assert_eq!(meta[PLAN_METADATA_KEY], "price_1");
    }

    #[test]
    fn the_reference_carries_the_tenant() {
        let mut p = params();
        p.metadata.insert(
            super::super::TENANT_METADATA_KEY.to_string(),
            "acme-corp".to_string(),
        );
        let r = checkout_reference(&p);
        // Dashes are stripped: several providers restrict the character set of
        // a reference, and a tenant slug is the part we do not control.
        assert!(r.starts_with("saw-acmecorp-"), "{r}");
    }

    #[test]
    fn a_missing_email_names_the_field_to_pass() {
        let err = customer_email(&params()).unwrap_err().to_string();
        assert!(err.contains("customer_email"), "{err}");
    }

    #[test]
    fn a_blank_email_is_missing_not_present() {
        let mut p = params();
        p.metadata
            .insert("customer_email".to_string(), "   ".to_string());
        assert!(customer_email(&p).is_err());
    }

    #[test]
    fn the_hosted_url_is_read_from_the_stated_path() {
        let payload = serde_json::json!({"data": {"link": "https://pay.test/x"}});
        assert_eq!(
            hosted_url(&payload, &["data", "link"], "Test").unwrap(),
            "https://pay.test/x"
        );
    }

    #[test]
    fn a_response_with_no_link_names_the_path_it_looked_at() {
        let payload = serde_json::json!({"data": {}});
        let err = hosted_url(&payload, &["data", "link"], "Test")
            .unwrap_err()
            .to_string();
        assert!(err.contains("data.link"), "{err}");
        assert!(err.contains("Test"), "{err}");
    }

    #[test]
    fn a_refusal_keeps_the_providers_own_explanation() {
        let payload = serde_json::json!({"message": "card declined"});
        let err = refuse(
            "Test",
            reqwest::StatusCode::BAD_REQUEST,
            &payload,
            &[&["message"], &["error", "detail"]],
        )
        .to_string();
        assert!(err.contains("card declined"), "{err}");
    }

    #[test]
    fn a_refusal_falls_through_to_the_next_place_the_message_lives() {
        let payload = serde_json::json!({"error": {"detail": "no such price"}});
        let err = refuse(
            "Test",
            reqwest::StatusCode::NOT_FOUND,
            &payload,
            &[&["message"], &["error", "detail"]],
        )
        .to_string();
        assert!(err.contains("no such price"), "{err}");
    }

    #[test]
    fn a_refusal_with_no_message_anywhere_still_reports_the_status() {
        let payload = serde_json::json!({});
        let err = refuse(
            "Test",
            reqwest::StatusCode::BAD_GATEWAY,
            &payload,
            &[&["message"]],
        )
        .to_string();
        assert!(err.contains("502"), "{err}");
    }

    #[test]
    fn echoed_metadata_survives_being_returned_as_a_number() {
        // The tenant goes out as a string and can come back as a number. Read
        // with `as_str()` alone it would vanish, and the licence would be
        // attributed to nobody.
        let value = serde_json::json!({"sawabona_tenant": "acme", "seats": 5});
        let meta = read_metadata(&value);
        assert_eq!(meta.get("sawabona_tenant").unwrap(), "acme");
        assert_eq!(meta.get("seats").unwrap(), "5");
    }
}
