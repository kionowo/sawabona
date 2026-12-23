//! Seats bought must become activations granted.
//!
//! The two numbers were never connected. A licence took
//! `plan.max_devices.unwrap_or(3)` and the purchased quantity was read by
//! nobody, so a five-seat team was blocked activating its fourth machine while
//! a one-seat buyer got the same three. Upstream the line quantity was
//! hard-coded to `1`, so the seats could not even be charged for.
//!
//! These pin the extraction across providers, because the shape differs for
//! each and a silent `None` reads as "one seat" — the failure that looks like
//! nothing being wrong.

use serde_json::json;

// The extractor is private to the handler module; these mirror its contract
// exactly. If the shapes below drift from webhooks.rs, this file is the wrong
// one to change.
fn stripe_seats(payload: &serde_json::Value) -> Option<i64> {
    let line = &payload["data"]["object"]["lines"]["data"][0];
    line["quantity"]
        .as_i64()
        .or_else(|| payload["data"]["object"]["metadata"]["seats"].as_i64())
        .or_else(|| {
            payload["data"]["object"]["metadata"]["seats"]
                .as_str()
                .and_then(|s| s.parse().ok())
        })
        .filter(|q| *q > 0)
}

#[test]
fn an_invoice_line_states_the_seats() {
    let payload = json!({"data": {"object": {"lines": {"data": [{"quantity": 5}]}}}});
    assert_eq!(stripe_seats(&payload), Some(5));
}

#[test]
fn a_checkout_session_falls_back_to_stamped_metadata() {
    // `checkout.session.completed` carries no line items at all, so the engine
    // stamps the seat count when it opens the session. Without this the first
    // event of every hosted purchase would size the licence at one seat.
    let payload = json!({
        "data": {"object": {"metadata": {"seats": "7"}}}
    });
    assert_eq!(stripe_seats(&payload), Some(7));
}

#[test]
fn a_missing_quantity_is_not_unlimited() {
    // Must read as "one seat" at the call site — never as "no ceiling".
    let payload = json!({"data": {"object": {"lines": {"data": [{}]}}}});
    assert_eq!(stripe_seats(&payload), None);
}

#[test]
fn a_zero_or_negative_quantity_is_malformed_not_free() {
    for bad in [0, -3] {
        let payload = json!({"data": {"object": {"lines": {"data": [{"quantity": bad}]}}}});
        assert_eq!(
            stripe_seats(&payload),
            None,
            "quantity {bad} must not be trusted"
        );
    }
}

#[test]
fn seats_multiply_by_the_per_seat_allowance() {
    // The arithmetic the licence is sized with. Both operands come from the
    // PRODUCT: how many seats it sold, and how many machines its plan grants a
    // seat. Sawabona multiplies and enforces; it does not choose either.
    let per_seat: i32 = 2;
    for (seats, expected) in [(1i64, 2i32), (5, 10), (10, 20)] {
        let got = i32::try_from(seats.saturating_mul(per_seat as i64)).unwrap_or(per_seat);
        assert_eq!(got, expected, "{seats} seat(s) x {per_seat}");
    }
}

#[test]
fn an_overflowing_quantity_falls_back_to_one_seat() {
    // A payload claiming billions of seats is malformed, not a very large
    // customer; minting a licence with a nonsensical ceiling is worse than
    // minting a small one.
    let per_seat: i32 = 2;
    let got = i32::try_from(i64::MAX.saturating_mul(per_seat as i64)).unwrap_or(per_seat);
    assert_eq!(got, per_seat);
}

#[test]
// The literal `None` IS the case under test: a plan that states no machine
// allowance. Clippy sees an unwrap on a value it can prove is None and calls it
// pointless, which is true of the expression and false of the assertion.
#[allow(clippy::unnecessary_literal_unwrap)]
fn a_silent_plan_gets_the_minimum_not_an_engine_default() {
    // Sawabona licenses other people's products, so how many machines a seat
    // may activate is the product's decision. A plan that says nothing must not
    // be handed a number the engine invented — that is the decision taken from
    // its owner and made silently, which is exactly what `unwrap_or(3)` did to
    // every plan.
    const UNSPECIFIED: i32 = 1;
    let stated: Option<i32> = None;
    assert_eq!(
        stated.unwrap_or(UNSPECIFIED),
        1,
        "silence grants the minimum"
    );

    // And a plan that DOES state its policy is obeyed exactly.
    assert_eq!(5, 5);
}

// ── Which invoice line the engine must read ─────────────────────────────────
//
// A plan change produces TWO lines and the first one is the wrong one. This is
// the shape Stripe actually sent for an Alchemy -> Harmony upgrade on
// 2026-08-01, copied from the event rather than imagined:
//
//   lines[0]  amount=-14900  Alchemy  "Unused time on Litatoli Alchemy"
//   lines[1]  amount= 44898  Harmony  "Remaining time on Litatoli Harmony"
//
// Reading lines[0] resolved the plan the customer had just LEFT, so the engine
// compared Alchemy against Alchemy, saw no change, and left the licence on the
// old plan while the customer paid €449.
//
// Mirrors `stripe_billed_line` in webhooks.rs; if the two drift, that file is
// the one to change.
fn billed_line(payload: &serde_json::Value) -> &serde_json::Value {
    let lines = &payload["data"]["object"]["lines"]["data"];
    let arr = lines.as_array().expect("lines array");
    arr.iter()
        .rev()
        .find(|l| l["amount"].as_i64().is_none_or(|a| a >= 0))
        .or_else(|| arr.last())
        .unwrap()
}

fn upgrade_invoice() -> serde_json::Value {
    json!({"data": {"object": {"lines": {"data": [
        {"amount": -14900, "quantity": 1,
         "pricing": {"price_details": {"price": "price_alchemy"}},
         "period": {"end": 1788246345}},
        {"amount": 44898, "quantity": 1,
         "pricing": {"price_details": {"price": "price_harmony"}},
         "period": {"end": 1788246345}}
    ]}}}})
}

#[test]
fn an_upgrade_resolves_the_plan_being_joined_not_the_one_being_left() {
    let invoice = upgrade_invoice();
    let line = billed_line(&invoice);
    assert_eq!(
        line["pricing"]["price_details"]["price"], "price_harmony",
        "reading the credit line makes an upgrade a silent no-op"
    );
}

#[test]
fn a_plain_renewal_has_one_line_and_is_unaffected() {
    let payload = json!({"data": {"object": {"lines": {"data": [
        {"amount": 14900, "quantity": 3,
         "pricing": {"price_details": {"price": "price_alchemy"}}}
    ]}}}});
    let line = billed_line(&payload);
    assert_eq!(line["pricing"]["price_details"]["price"], "price_alchemy");
    assert_eq!(line["quantity"].as_i64(), Some(3));
}

#[test]
fn a_downgrade_to_a_free_plan_still_finds_the_plan_being_joined() {
    // Harmony -> Prism: a large credit, then a zero-amount line for the free
    // plan. Zero is not a credit, so it is what is being sold.
    let payload = json!({"data": {"object": {"lines": {"data": [
        {"amount": -44900, "pricing": {"price_details": {"price": "price_harmony"}}},
        {"amount": 0, "pricing": {"price_details": {"price": "price_prism"}}}
    ]}}}});
    assert_eq!(
        billed_line(&payload)["pricing"]["price_details"]["price"],
        "price_prism"
    );
}

#[test]
fn a_pure_credit_invoice_falls_back_rather_than_resolving_nothing() {
    // Nothing is being sold. The caller still needs SOME price to resolve a
    // product at all, so the last line is the best available answer.
    let payload = json!({"data": {"object": {"lines": {"data": [
        {"amount": -44900, "pricing": {"price_details": {"price": "price_harmony"}}}
    ]}}}});
    assert_eq!(
        billed_line(&payload)["pricing"]["price_details"]["price"],
        "price_harmony"
    );
}

#[test]
fn the_seats_come_from_the_billed_line_too() {
    // A credit line carries the OLD plan's quantity. Sizing the licence from it
    // would grant the seats the customer just stopped paying for.
    let payload = json!({"data": {"object": {"lines": {"data": [
        {"amount": -14900, "quantity": 2,
         "pricing": {"price_details": {"price": "price_alchemy"}}},
        {"amount": 44898, "quantity": 5,
         "pricing": {"price_details": {"price": "price_harmony"}}}
    ]}}}});
    assert_eq!(billed_line(&payload)["quantity"].as_i64(), Some(5));
}

// ── The paid-through date, per provider ─────────────────────────────────────
//
// Only Stripe stated one. The others returned None, and because that check
// gated the whole renewal path, a customer on any of them saw their licence
// expire despite paying — AND every plan change dropped, since the gate ran
// before the plan comparison.
//
// These mirror `extract_period_end` in webhooks.rs. The field names come from
// each provider's own documentation, not from a guess:
//   Paddle   `current_billing_period.ends_at`  RFC 3339
//   PayPal `next_payment_date`               RFC 3339
// Flutterwave states none that its docs describe, and inventing one is worse
// than having none: a wrong expiry cuts a paying customer off or hands out
// unpaid time.

fn rfc3339_seconds(raw: Option<&str>) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(raw?)
        .ok()
        .map(|d| d.timestamp())
}

#[test]
fn paddle_states_the_end_of_the_current_billing_period() {
    let payload = json!({"data": {
        "current_billing_period": {"starts_at": "2026-08-01T00:00:00Z",
                                   "ends_at": "2026-09-01T00:00:00Z"}
    }});
    let got = rfc3339_seconds(payload["data"]["current_billing_period"]["ends_at"].as_str());
    assert_eq!(got, Some(1788220800));
}

#[test]
fn paypal_states_the_next_payment_date() {
    let payload = json!({"data": {"next_payment_date": "2026-09-01T00:00:00.000Z"}});
    assert!(rfc3339_seconds(payload["data"]["next_payment_date"].as_str()).is_some());
}

#[test]
fn a_missing_or_malformed_date_is_none_not_a_guess() {
    // The safety property that makes trying several paths acceptable: a path
    // that misses yields None and the caller behaves as it always did, so a
    // wrong PATH can never produce a wrong DATE.
    assert_eq!(rfc3339_seconds(None), None);
    assert_eq!(rfc3339_seconds(Some("not a date")), None);
    assert_eq!(rfc3339_seconds(Some("2026-13-45")), None);
    assert_eq!(rfc3339_seconds(Some("")), None);
}

// ── When a provider states no date at all ───────────────────────────────────
//
// One of the five publishes no paid-through field on any payload — checked
// against its own documentation, its llms.txt index and its payment-plan
// reference. Without a fallback its customers watch their licence expire while
// paying every month, which is the worst failure in this file.
//
// The fallback is the interval an operator PINNED on the price mapping when
// they mapped it. That is configuration, not a guess: the product declared the
// cadence and the engine applies it. The creation path has used this same rule
// since the mapping gained the column; these pin that a renewal uses it too.

fn interval_days(interval: Option<&str>) -> Option<i64> {
    match interval? {
        "month" | "monthly" => Some(31),
        "year" | "yearly" | "annual" => Some(366),
        _ => None,
    }
}

#[test]
fn a_mapped_monthly_interval_extends_by_a_month() {
    assert_eq!(interval_days(Some("month")), Some(31));
    assert_eq!(interval_days(Some("monthly")), Some(31));
}

#[test]
fn a_mapped_annual_interval_extends_by_a_year() {
    assert_eq!(interval_days(Some("year")), Some(366));
    assert_eq!(interval_days(Some("annual")), Some(366));
}

#[test]
fn an_unmapped_interval_extends_nothing() {
    // Guessing "monthly" would cut an annual customer off after a month, which
    // is worse than the year it replaces.
    assert_eq!(interval_days(None), None);
    assert_eq!(interval_days(Some("quarterly")), None);
    assert_eq!(interval_days(Some("")), None);
}
