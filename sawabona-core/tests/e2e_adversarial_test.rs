//! Adversarial e2e — drives the error branches of the auth middleware,
//! the webhook signature gate, and the admin license endpoints that
//! the happy-path e2e suite leaves at low coverage. Every test here
//! intentionally crafts a malformed / unauthorized / state-conflict
//! request and asserts the API returns the documented 4xx code.
//!
//! Coverage motivation: before this file, middleware/auth.rs sat at
//! ~55 %, handlers/licenses.rs at ~73 %, handlers/webhooks.rs at
//! ~46 %, handlers/products.rs at ~49 %. The branches exercised here
//! are the bulk of the missing lines — guard clauses for
//! Conflict (409), Forbidden (403), Unauthorized (401), BadRequest
//! (400), NotFound (404), and ServiceUnavailable (503).

use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use serial_test::serial;
use uuid::Uuid;

const BASE: &str = "http://127.0.0.1:8888";
const REGULAR_KEY: &str = "ApiKey test-admin-key";

fn admin_key() -> String {
    std::env::var("SAWABONA_ADMIN_API_KEY")
        .map(|k| format!("ApiKey {}", k))
        .unwrap_or_else(|_| REGULAR_KEY.to_string())
}

/// What to print when no engine answers.
///
/// Must PANIC here, never `std::process::exit(0)`: Cargo reports an exit(0) as
/// a pass — no `test result:` line, no count, nothing — so tests on a machine
/// with no local engine silently stop running and drift out of step with it for
/// months while nothing says so.
///
/// A test that cannot run must say so in a way that stops someone.
const NO_ENGINE: &str = "\
no Sawabona engine answered at http://127.0.0.1:8888.

These tests drive the real HTTP API. Without an engine they verify nothing, so
they refuse to report success rather than pass silently.

Start one:

  createdb sawabona_e2e_test
  export E2E_DB=postgres://postgres:postgres@localhost:5432/sawabona_e2e_test
  SAWABONA_DATABASE__URL=$E2E_DB sawabona db migrate

  SAWABONA_SERVER__PORT=8888 SAWABONA_SERVER__HOST=127.0.0.1 \\
  SAWABONA_DATABASE__URL=$E2E_DB SAWABONA_DATABASE__AUTO_MIGRATE=false \\
  SAWABONA_ADMIN_API_KEY=<a key> \\
    cargo run --bin sawabona-api

Then run the tests with the same SAWABONA_DATABASE__URL and
SAWABONA_ADMIN_API_KEY. The Stripe tests also need
SAWABONA_STRIPE_WEBHOOK_SECRET to match the engine's.
";

async fn require_server() -> reqwest::Client {
    let c = reqwest::Client::new();
    match c.get(format!("{BASE}/health")).send().await {
        Ok(r) if r.status().is_success() => c,
        _ => {
            panic!("{NO_ENGINE}")
        }
    }
}

#[derive(Debug, Deserialize)]
struct ProductResp {
    id: String,
}
#[derive(Debug, Deserialize)]
struct PlanResp {
    id: String,
}
#[derive(Debug, Deserialize)]
struct LicenseResp {
    id: String,
    key: Option<String>,
}

async fn truncate_all(pool: &sqlx::PgPool) {
    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(pool)
        .await
        .unwrap();
}

/// The database these tests may empty.
///
/// Must point at a database whose name marks it expendable: defaulting to
/// `…@db:5432/sawabona` truncates the development database (`db` resolves to
/// the same PostgreSQL as `localhost`). A name containing "test" is the only
/// signal that the data behind a connection string is expendable.
fn e2e_db_url() -> String {
    let url = std::env::var("SAWABONA_DATABASE__URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_else(|_| "postgres://postgres:postgres@db:5432/sawabona_test".to_string());
    let name = url
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    assert!(
        name.contains("test"),
        "refusing to TRUNCATE database {name:?}: this suite destroys every row \
         in the tables it touches, so it only runs against a disposable database."
    );
    url
}

async fn db_pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .unwrap()
}

/// Create a product + plan + active license tuple — used by tests that
/// need real DB state to attack.
///
/// Setting the scene needs the admin key: catalog mutations became admin-tier,
/// and `REGULAR_KEY` now earns a 403 before the route does anything else. The
/// attacks themselves still go out under `REGULAR_KEY` — that is the point of
/// the file. Only the scaffolding is privileged.
async fn seed_license(client: &reqwest::Client, slug: &str) -> (String, String, String, String) {
    let product: ProductResp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", admin_key())
        .json(&json!({
            "name": format!("Adv {}", slug),
            "slug": slug,
            // A short code of its own: the slug carries a random suffix so runs
            // do not collide, which puts it over the 8 characters a licence-key
            // code allows — see `catalog::effective_key_slug`.
            "key_slug": format!("ad{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "adv",
            "require_gpv": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let plan: PlanResp = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", admin_key())
        .json(&json!({
            "name": "Plan", "product_id": product.id, "tier": "starter",
            "price_monthly": 1999, "max_devices": 3, "description": "p"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lic: LicenseResp = client
        .post(format!("{BASE}/api/v1/licenses"))
        .header("Authorization", admin_key())
        .json(&json!({
            "product_id": product.id, "plan_id": plan.id,
            "max_activations": 3, "duration_days": 365,
            "product_slug": slug
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = lic.key.expect("create must surface plaintext once");
    (product.id, plan.id, lic.id, key)
}

// ─────────────────────────────────────────────────────────────────────
// AUTH MIDDLEWARE
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_auth_rejects_missing_header() {
    let client = require_server().await;
    // Admin route, no Authorization header at all → 401
    let resp = client
        .post(format!("{BASE}/api/v1/products"))
        .json(&json!({
            "name": "Naked", "slug": "naked",
            "version": "1.0", "require_gpv": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    let body = resp.text().await.unwrap_or_default();
    assert!(
        body.to_lowercase().contains("missing") || body.to_lowercase().contains("authorization"),
        "Body should mention missing/authorization: {body}"
    );
}

#[tokio::test]
#[serial]
async fn test_auth_rejects_malformed_header() {
    let client = require_server().await;
    // No "ApiKey " / "Bearer " prefix → 401 "Invalid Authorization header format"
    let resp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", "garbage-no-scheme")
        .json(&json!({"name":"x","slug":"x","version":"1","require_gpv":false}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

#[tokio::test]
#[serial]
async fn test_auth_rejects_wrong_api_key() {
    let client = require_server().await;
    // Well-formed but unknown key → 401 "Invalid API key"
    let resp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", "ApiKey not-a-real-key-zzzzzzzzz")
        .json(&json!({"name":"x","slug":"x","version":"1","require_gpv":false}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

#[tokio::test]
#[serial]
async fn test_auth_rejects_bearer_garbage() {
    let client = require_server().await;
    // Bearer with non-JWT garbage → 401 "Invalid Bearer token"
    let resp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", "Bearer not.a.jwt")
        .json(&json!({"name":"x","slug":"x","version":"1","require_gpv":false}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

// ─────────────────────────────────────────────────────────────────────
// PRODUCT / PLAN / LICENSE VALIDATION ERRORS
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_duplicate_product_slug_409() {
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;

    let body = json!({
        "name": "Dup", "slug": "adv-dup", "version": "1.0",
        "description": "x", "require_gpv": false
    });
    let r1 = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", admin_key())
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 201);

    let r2 = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", admin_key())
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 409);
    pool.close().await;
}

#[tokio::test]
#[serial]
async fn test_plan_empty_tier_400() {
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;
    let (pid, _plid, _lid, _key) = seed_license(&client, "adv-empty-tier").await;

    let resp = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", admin_key())
        .json(&json!({
            "name": "P2", "product_id": pid, "tier": "   ",
            "price_monthly": 100, "max_devices": 1, "description": "x"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    pool.close().await;
}

#[tokio::test]
#[serial]
async fn test_plan_unknown_product_404() {
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", admin_key())
        .json(&json!({
            "name": "Ghost", "product_id": Uuid::new_v4(), "tier": "starter",
            "price_monthly": 100, "max_devices": 1, "description": "x"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

#[tokio::test]
#[serial]
async fn test_product_get_unknown_404() {
    let client = require_server().await;
    let resp = client
        .get(format!("{BASE}/api/v1/products/{}", Uuid::new_v4()))
        .header("Authorization", REGULAR_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

#[tokio::test]
#[serial]
async fn test_validate_unknown_license_404() {
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": "this-key-does-not-exist",
            "proof": { "challenge_id": "no-challenge", "proof": "Zg==" },
            "device_fingerprint": "deadbeef"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

#[tokio::test]
#[serial]
async fn test_validate_unknown_challenge_400() {
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;
    let (_pid, _plid, _lid, key) = seed_license(&client, "adv-bad-chal").await;

    // Real license but a bogus challenge_id → 400 "Challenge not found"
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": key,
            "proof": { "challenge_id": "chal_nonexistent", "proof": "Zg==" },
            "device_fingerprint": "deadbeef"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    let body = resp.text().await.unwrap_or_default();
    assert!(
        body.to_lowercase().contains("challenge"),
        "Should mention challenge: {body}"
    );
    pool.close().await;
}

#[tokio::test]
#[serial]
async fn test_challenge_rejects_a_product_slug_that_is_not_the_licences() {
    // This test was written to catch a silent tightening of the challenge
    // endpoint, and it caught one — years late, because `require_server()`
    // exits 0 when no engine answers, so it had stopped running.
    //
    // The old contract: an unknown `product_slug` was tolerated and the
    // endpoint fell back to `require_gpv = false`.
    //
    // The current contract (geometric_proof.rs): the product is resolved from
    // the LICENCE's `product_id`, and a `product_slug` that does not match it
    // is refused with 400. The caller's claim about which product it holds is
    // advisory; the licence is authoritative. That is the safer of the two, so
    // this test now locks the new contract in rather than the old one.
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;
    let (_pid, _plid, _lid, key) = seed_license(&client, "adv-unknown-prod").await;

    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": key,
            "product_slug": "totally-unknown-product",
            "device_hash": "f".repeat(64)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        400,
        "a product_slug that is not the licence's product must be refused"
    );
    let body = resp.text().await.unwrap_or_default();
    assert!(
        body.contains("does not match"),
        "the refusal must say the slug does not match the licence's product: {body}"
    );

    // And the honest slug still works, on the same licence.
    let ok = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": key,
            "product_slug": "adv-unknown-prod",
            "device_hash": "f".repeat(64)
        }))
        .send()
        .await
        .unwrap();
    assert!(
        ok.status().is_success(),
        "the licence's own product must still get a challenge (got {})",
        ok.status()
    );
    let body: Value = ok.json().await.unwrap();
    assert_eq!(
        body["require_gpv"].as_bool(),
        Some(false),
        "seeded product has require_gpv=false"
    );
    pool.close().await;
}

#[tokio::test]
#[serial]
async fn test_validate_revoked_license_4xx() {
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;
    let (_pid, _plid, lic_id, key) = seed_license(&client, "adv-revoked").await;

    let r = client
        .post(format!("{BASE}/api/v1/licenses/{}/revoke", lic_id))
        .header("Authorization", REGULAR_KEY)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());

    // Try to generate a challenge for the revoked license → must fail
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": key,
            "product_slug": "adv-revoked",
            "device_hash": "f".repeat(64)
        }))
        .send()
        .await
        .unwrap();
    assert!(
        !resp.status().is_success(),
        "Revoked license must not yield a challenge ({})",
        resp.status()
    );
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────
// ADMIN ROUTES — 404 / 409 / 403
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_revoke_unknown_license_404() {
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/revoke", Uuid::new_v4()))
        .header("Authorization", REGULAR_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

#[tokio::test]
#[serial]
async fn test_rotate_unknown_license_404() {
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/rotate", Uuid::new_v4()))
        .header("Authorization", REGULAR_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

#[tokio::test]
#[serial]
async fn test_rotate_revoked_license_409() {
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;
    let (_pid, _plid, lic_id, _key) = seed_license(&client, "adv-rot-rev").await;

    // Revoke first
    let r = client
        .post(format!("{BASE}/api/v1/licenses/{}/revoke", lic_id))
        .header("Authorization", REGULAR_KEY)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());

    // Now rotate → must 409 (Conflict, status != Active)
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/rotate", lic_id))
        .header("Authorization", REGULAR_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 409);
    pool.close().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_unknown_license_404() {
    let client = require_server().await;
    let admin = admin_key();
    if admin == REGULAR_KEY {
        eprintln!("SKIP transfer 404 — SAWABONA_ADMIN_API_KEY not set");
        return;
    }
    let resp = client
        .post(format!(
            "{BASE}/api/v1/licenses/{}/transfer",
            Uuid::new_v4()
        ))
        .header("Authorization", admin)
        .json(&json!({"to_tenant_id": "newtnt", "reason": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

#[tokio::test]
#[serial]
async fn test_transfer_non_admin_403() {
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;
    let (_pid, _plid, lic_id, _key) = seed_license(&client, "adv-tr-403").await;

    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/transfer", lic_id))
        .header("Authorization", REGULAR_KEY)
        .json(&json!({"to_tenant_id": "newtnt", "reason": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    pool.close().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_to_same_tenant_400() {
    let client = require_server().await;
    let admin = admin_key();
    if admin == REGULAR_KEY {
        eprintln!("SKIP transfer same-tenant — SAWABONA_ADMIN_API_KEY not set");
        return;
    }
    let pool = db_pool().await;
    truncate_all(&pool).await;
    let (_pid, _plid, lic_id, _key) = seed_license(&client, "adv-tr-self").await;

    // The tenant that ALREADY holds it, read off the licence rather than
    // named. It was hardcoded `"deftnt"`, which stopped being the engine's
    // default when the default was renamed `default-tenant` — so the request
    // asked for a transfer to a DIFFERENT tenant, the engine performed it and
    // answered 201, and the assertion read as an engine defect. The guard was
    // right all along; the constant had gone stale.
    let holder: String = sqlx::query_scalar("SELECT tenant_id FROM licenses WHERE id = $1")
        .bind(Uuid::parse_str(&lic_id).expect("licence id"))
        .fetch_one(&pool)
        .await
        .expect("read the licence's tenant");
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/transfer", lic_id))
        .header("Authorization", admin)
        .json(&json!({"to_tenant_id": holder, "reason": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        400,
        "Transferring to the source tenant must be a 400"
    );
    pool.close().await;
}

#[tokio::test]
#[serial]
async fn test_offline_token_unknown_license_404() {
    let client = require_server().await;
    // The endpoint either returns 503 (no signing key) or 404 (key set,
    // license missing). Accept both — we only care that it's a 4xx/5xx
    // error path through the handler, not the success path.
    let resp = client
        .post(format!(
            "{BASE}/api/v1/licenses/{}/offline-token?ttl_days=7",
            Uuid::new_v4()
        ))
        .header("Authorization", REGULAR_KEY)
        .send()
        .await
        .unwrap();
    let st = resp.status().as_u16();
    assert!(
        st == 404 || st == 503,
        "Expected 404 or 503 from unknown-license offline-token, got {}",
        st
    );
}

// ─────────────────────────────────────────────────────────────────────
// WEBHOOKS — signature gate
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_webhook_unknown_provider_400() {
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/webhooks/totally-fake-provider"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test]
#[serial]
async fn test_webhook_missing_signature_401() {
    // Stripe webhook with NO Stripe-Signature header → 401
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/webhooks/stripe"))
        .body(r#"{"id":"evt_test"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        401,
        "Missing webhook signature must 401"
    );
    let body = resp.text().await.unwrap_or_default();
    assert!(
        body.to_lowercase().contains("signature"),
        "Body must mention signature: {body}"
    );
}

#[tokio::test]
#[serial]
async fn test_webhook_invalid_signature_401() {
    // Stripe webhook with a syntactically-plausible but wrong sig → 401
    let client = require_server().await;
    let body_str = r#"{"id":"evt_adv","type":"invoice.payment_succeeded","data":{"object":{}}}"#;
    let resp = client
        .post(format!("{BASE}/api/v1/webhooks/stripe"))
        .header(
            "Stripe-Signature",
            "t=1234567890,v1=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        )
        .body(body_str)
        .send()
        .await
        .unwrap();
    let st = resp.status().as_u16();
    // Either 401 (sig mismatch) or 400 (timestamp-too-old / verify error).
    assert!(
        st == 401 || st == 400,
        "Invalid sig must yield 401 or 400, got {}",
        st
    );
}

#[tokio::test]
#[serial]
async fn test_webhook_unconfigured_provider_5xx() {
    // Flutterwave provider config is not seeded in this test DB, so
    // `factory.get_provider(Flutterwave)` returns Err and the handler
    // responds with 500 "Provider not configured". This branch
    // (lines 60-64 of handlers/webhooks.rs) is otherwise unreachable
    // from any happy-path test. Body shape is irrelevant — provider
    // init fails before the body is even read.
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/webhooks/flutterwave"))
        .body(&b"{}"[..])
        .send()
        .await
        .unwrap();
    let st = resp.status().as_u16();
    assert!(
        st == 500 || (400..500).contains(&st),
        "Unconfigured provider must 5xx or 4xx, got {}",
        st
    );
    let body = resp.text().await.unwrap_or_default();
    assert!(!body.is_empty(), "Handler must respond with a body");
}

// ─────────────────────────────────────────────────────────────────────
// GEOMETRIC-PROOF /prove — error branches
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_prove_unknown_challenge_400() {
    let client = require_server().await;
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/prove"))
        .json(&json!({
            "challenge_id": "chal_never_existed",
            "proof_data": base64::engine::general_purpose::STANDARD.encode(b"x"),
        }))
        .send()
        .await
        .unwrap();
    let st = resp.status().as_u16();
    assert!(
        st == 400 || st == 404,
        "Unknown challenge must 400/404, got {}",
        st
    );
}

#[tokio::test]
#[serial]
async fn test_prove_bad_proof_encoding_400() {
    // We can't easily get a valid challenge_id without going through
    // the happy path first — but we CAN drive the base64 decode error
    // branch on the gpv_proof field by sending a real challenge then
    // submitting garbage as the gpv proof. For pure HMAC, a real
    // (require_gpv=false) challenge needs a real proof we can sign,
    // so this test is bounded to the "garbage challenge_id" path
    // above. Kept as a placeholder for future expansion: a future
    // change that tightens the proof_data validation should be
    // exercised here.
    let client = require_server().await;
    // Empty challenge_id field — utoipa-validate min(1) → 400.
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/prove"))
        .json(&json!({
            "challenge_id": "",
            "proof_data": "AAAA",
        }))
        .send()
        .await
        .unwrap();
    let st = resp.status().as_u16();
    assert!(
        (400..500).contains(&st),
        "Empty challenge_id must 4xx, got {}",
        st
    );
}

/// Changing a subscription tariff, which the API could not do.
///
/// `PUT …/prices` refused a second price for a plan already selling at that
/// cadence, telling the caller to "retire that price before mapping another" —
/// and no route retired one. So a tariff could only be changed by an INSERT
/// into the engine's own database, which an ISV cannot do. The refusal was
/// added for a good reason (`ON CONFLICT DO NOTHING` swallowed the new price
/// and read as success) and stopped one step short of the fix.
///
/// What this pins, and what the old behaviour broke: the plan is never without
/// a price and never has two, the retired price is NAMED so the operator knows
/// which row still carries existing subscribers' renewals, and the catalogue
/// offers only the new one.
#[tokio::test]
#[serial]
async fn test_a_new_price_for_the_same_cadence_reprices_the_plan() {
    let client = require_server().await;
    let pool = db_pool().await;
    truncate_all(&pool).await;

    let product: Value = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", admin_key())
        .json(&json!({
            "name": "Reprice", "slug": "adv-reprice", "key_slug": "advrp",
            "version": "1.0", "require_gpv": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let product_id = product["id"].as_str().expect("product id").to_string();

    let plan = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", admin_key())
        .json(&json!({
            "name": "Harmony", "product_id": product_id,
            "tier": "tier2", "price_monthly": 11900
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(plan.status().as_u16(), 201, "plan must be created");

    let map = |price_id: &'static str| {
        let client = client.clone();
        async move {
            client
                .put(format!("{BASE}/api/v1/admin/products/adv-reprice/prices"))
                .header("Authorization", admin_key())
                .json(&json!({
                    "provider": "paddle", "plan": "tier2",
                    "price_id": price_id, "billing_interval": "month"
                }))
                .send()
                .await
                .unwrap()
        }
    };

    let first: Value = map("pri_old").await.json().await.unwrap();
    assert_eq!(first["status"], "mapped");

    let second = map("pri_new").await;
    assert_eq!(
        second.status().as_u16(),
        200,
        "a new price for a cadence already sold is a reprice, not a refusal"
    );
    let second: Value = second.json().await.unwrap();
    assert_eq!(second["status"], "repriced");
    assert_eq!(
        second["retired_price_id"], "pri_old",
        "the retired price must be named: it is the row existing subscribers \
         renew through, and the one an operator must not delete yet"
    );

    // The catalogue offers the new price and not the old.
    let catalogue: Value = client
        .get(format!("{BASE}/api/v1/catalogue"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let offered: Vec<&str> = catalogue["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|i| i["price_id"].as_str())
        .collect();
    assert!(offered.contains(&"pri_new"), "got {offered:?}");
    assert!(!offered.contains(&"pri_old"), "got {offered:?}");

    // And every line says who collects, which the catalogue could not before.
    assert!(catalogue["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["provider"] == "paddle"));

    pool.close().await;
}
