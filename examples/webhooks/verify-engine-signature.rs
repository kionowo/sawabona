// Verifying a webhook the ENGINE sent you.
//
// This is the direction that needs your code. The engine verifies every
// payment provider's signature itself — you point the provider at
// `POST /api/v1/webhooks/{provider}` and give the engine the provider's
// secret, and you write no handler for it (see README.md). What you do write
// is the other end: when the engine delivers an event to YOUR endpoint, it
// signs the body, and you check that signature before believing the event.
//
// The header is
//
//     Sawabona-Signature: t=<unix seconds>,v1=<hex>
//
// where `v1` is HMAC-SHA256 over the bytes `"<t>.<raw body>"`, keyed with the
// endpoint's signing secret. Three rules the engine's own verifier follows and
// so should yours:
//
//   1. Sign the RAW body, byte for byte. Re-serialising parsed JSON changes
//      the bytes and the signature then never matches.
//   2. Compare in constant time. `==` on two hex strings leaks, one byte at a
//      time, how much of a forged signature was right. `verify_slice` below is
//      the constant-time comparison; it is the reason this example does not
//      recompute a hex string and compare it.
//   3. Bound the timestamp. A valid signature stays valid forever, so a
//      replayed delivery is authentic unless you refuse an old `t`.
//
// Run it — it checks itself against the vector the engine's own test pins
// (`sawabona-core/src/webhooks/mod.rs`, `signature_interop_tests`):
//
//     cargo new /tmp/verify && cd /tmp/verify
//     cargo add hmac@0.12 sha2@0.10 hex@0.4
//     cp .../verify-engine-signature.rs src/main.rs
//     cargo run

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// How far out of date a delivery may be before it is refused as a replay.
const TOLERANCE_SECS: i64 = 300;

#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// The header was absent, or not `t=<digits>,v1=<hex>`.
    Malformed,
    /// `t` is further from now than the tolerance allows.
    TooOld,
    /// The signature does not match the body under this secret.
    BadSignature,
}

/// Parse `t=<unix>,v1=<hex>` into its two parts.
///
/// Unknown parts are ignored rather than refused: the scheme is versioned so
/// that a `v2=` can be added beside `v1=`, and an endpoint that refused the
/// unknown would break on the day it appears.
fn parse_header(header: &str) -> Option<(i64, Vec<u8>)> {
    let mut timestamp = None;
    let mut signature = None;
    for part in header.split(',') {
        let (key, value) = part.trim().split_once('=')?;
        match key {
            "t" => timestamp = value.parse::<i64>().ok(),
            "v1" => signature = hex::decode(value).ok(),
            _ => {}
        }
    }
    Some((timestamp?, signature?))
}

/// Verify one delivery. `now` is passed in so the replay window is testable.
pub fn verify_delivery(
    secret: &[u8],
    raw_body: &[u8],
    header: &str,
    now: i64,
) -> Result<(), Refusal> {
    let (timestamp, presented) = parse_header(header).ok_or(Refusal::Malformed)?;

    if (now - timestamp).abs() > TOLERANCE_SECS {
        return Err(Refusal::TooOld);
    }

    // The signed bytes are "<t>.<body>", not the body alone: the timestamp is
    // inside the MAC, so it cannot be moved forward to refresh a replay.
    let mut signed = timestamp.to_string().into_bytes();
    signed.push(b'.');
    signed.extend_from_slice(raw_body);

    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| Refusal::BadSignature)?;
    mac.update(&signed);
    mac.verify_slice(&presented).map_err(|_| Refusal::BadSignature)
}

fn main() {
    // The vector the engine pins on its side. If this stops matching, one of
    // the two implementations has changed the scheme.
    let secret = b"whsec_test";
    let body = br#"{"id":"evt_1"}"#;
    let timestamp = 1_700_000_000_i64;
    let header = "t=1700000000,v1=c89214b5b5da833daed6f0b8c5bb6bd58cea9022bd80ccc78230f3942d632925";

    assert_eq!(verify_delivery(secret, body, header, timestamp), Ok(()));
    println!("shared vector: verified");

    // A body changed by one byte is refused.
    assert_eq!(
        verify_delivery(secret, br#"{"id":"evt_2"}"#, header, timestamp),
        Err(Refusal::BadSignature)
    );
    println!("mutated body: refused");

    // The right body under the wrong secret is refused.
    assert_eq!(
        verify_delivery(b"whsec_other", body, header, timestamp),
        Err(Refusal::BadSignature)
    );
    println!("wrong secret: refused");

    // An authentic delivery, replayed an hour later, is refused.
    assert_eq!(
        verify_delivery(secret, body, header, timestamp + 3600),
        Err(Refusal::TooOld)
    );
    println!("replay outside the window: refused");

    // A header that is not the scheme is refused before any crypto work.
    assert_eq!(
        verify_delivery(secret, body, "v1=deadbeef", timestamp),
        Err(Refusal::Malformed)
    );
    println!("malformed header: refused");

    println!("\nall five cases behaved as documented");
}
