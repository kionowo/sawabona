//! Stripe payment E2E + device-activation proof flow E2E.
//!
//! Per the FU2 (hash-only license keys) webhook contract decision,
//! this file holds **two independent** tests instead of one combined
//! "Stripe → webhook → license → device activates" path:
//!
//!   1. [`stripe_payment_creates_license`] — drives the webhook
//!      handler with a self-signed `invoice.payment_succeeded` payload,
//!      verifies the response shape (`{received, event_id, license_id}`),
//!      and confirms via GET that the license was created with the
//!      right status / max_activations / activations=0. The webhook
//!      response intentionally does NOT carry the plaintext (see
//!      handlers/webhooks.rs comment); this test never inspects it.
//!
//!   2. [`device_activation_proof_flow`] — creates a license via the
//!      admin API (where the plaintext IS surfaced exactly once on the
//!      create response), captures it locally, and drives the
//!      challenge → proof → validate sequence to verify a device gets
//!      activated. Independent of Stripe.
//!
//! The original combined test modelled a flow that doesn't exist in
//! production: no real customer code uses the plaintext "from the
//! webhook response" to activate a device — the customer types it in
//! their own app, having received it through a separate channel
//! (email, receipt metadata, etc.). Splitting decouples the Stripe
//! integration signal from the proof-flow signal so each can fail
//! independently with a clear cause.
//!
//! Requires: Sawabona API running on port 8888
//!           PostgreSQL at db:5432
//!           SAWABONA_STRIPE_WEBHOOK_SECRET in env (or .env)
//!           (Run: SAWABONA_SERVER__PORT=8888 cargo run --bin sawabona-api)

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sawabona_core::proof::{derive_figure_index, derive_proof_key, figure_descriptor};
use sawabona_core::targets::resolve_collection;
use serde::Deserialize;
use serde_json::json;
use serial_test::serial;
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const BASE: &str = "http://127.0.0.1:8888";
/// The key these tests authenticate with.
///
/// Must be an admin-tier key (from `SAWABONA_ADMIN_API_KEY`): catalog mutations
/// are admin-tier, and a *standard* key like `test-admin-key` gets
/// `403 {"error":"forbidden","message":"Forbidden: Admin-tier API key required"}`,
/// whose body parses as a product into `missing field `id`` — naming the
/// response shape, not the missing privilege.
/// Same shape as `e2e_adversarial_test::admin_key`.
fn api_key() -> String {
    std::env::var("SAWABONA_ADMIN_API_KEY")
        .map(|k| format!("ApiKey {}", k))
        .unwrap_or_else(|_| "ApiKey test-admin-key".to_string())
}

/// Skip the entire test if the server is not running.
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
    let client = reqwest::Client::new();
    match client.get(format!("{BASE}/health")).send().await {
        Ok(resp) if resp.status().is_success() => client,
        _ => {
            panic!("{NO_ENGINE}")
        }
    }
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
        .expect("DB connection failed")
}

// ── Response types ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ProductResp {
    id: String,
    slug: String,
    require_gpv: bool,
}

#[derive(Debug, Deserialize)]
struct PlanResp {
    id: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct LicenseResp {
    id: String,
    /// Plaintext key — populated only on the create response (post-FU2).
    /// Reads (GET /licenses/{id}) omit this field.
    #[serde(default)]
    key: Option<String>,
    status: String,
    is_active: bool,
    current_activations: i32,
    max_activations: i32,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ChallengeResp {
    challenge_id: String,
    seed: u64,
    ops: Vec<serde_json::Value>,
    require_gpv: bool,
}

// ── Webhook signature helper ────────────────────────────────────────────────

/// Compute a valid `Stripe-Signature` header value for the Sawabona
/// StripeProvider.
///
/// Mirrors the provider exactly (see payment-stripe/src/provider.rs):
/// the signed content is `{timestamp}.{payload_utf8}` HMAC-SHA256'd with
/// the webhook secret, and the header is formatted `t={timestamp},v1={hex_sig}`.
fn compute_stripe_signature(payload_bytes: &[u8], webhook_secret: &str, timestamp: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(webhook_secret.as_bytes())
        .expect("HMAC can take key of any size");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(payload_bytes);
    let sig_hex = hex::encode(mac.finalize().into_bytes());

    format!("t={},v1={}", timestamp, sig_hex)
}

/// Current Unix timestamp as a string — the provider rejects events whose
/// `t` falls outside a ±300s tolerance window, so a hardcoded constant
/// would be rejected as a replay.
fn now_unix() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs()
        .to_string()
}

// ── Client-side proof computation (mirrors server algorithm) ────────────────

/// The engine selects a figure from the bootstrap secret and folds that
/// figure's canonical descriptor into the final proof key, so a proof is bound
/// to the chosen primitive. Signing with the bootstrap secret alone — what this
/// mirror did — yields `400 Proof verification failed` on every activation.
fn compute_client_proof(
    license_key: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[serde_json::Value],
    device_hash: &str,
) -> String {
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    let bootstrap = sawabona_core::crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32)
        .expect("Key derivation failed");

    // The family is not announced. A client derives it from the same bootstrap
    // secret as the figure index. This struct used to read it off the challenge
    // behind a serde default, so when the field went away the default supplied
    // "greek" and every proof was computed against the wrong figures.
    let target_set = sawabona_core::proof::derive_target_set(&bootstrap, challenge_id);
    let collection = resolve_collection(target_set).expect("resolve target set");
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor =
        figure_descriptor(collection.as_ref(), figure_index).expect("selected figure descriptor");
    let client_secret = derive_proof_key(&bootstrap, challenge_id, &descriptor);

    let mut proof_data = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());
    for op in ops {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = sawabona_core::crypto::hmac_sha256(&client_secret, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }

    let proof = sawabona_core::crypto::hmac_sha256(&client_secret, &proof_data);
    base64::engine::general_purpose::STANDARD.encode(&proof)
}

// ── Shared bootstrap ────────────────────────────────────────────────────────

/// Truncate the license-relevant tables and provision a fresh
/// product + plan via the admin API. Used by both tests so each
/// starts from a clean baseline. `serial_test::serial` keeps the two
/// from racing on the truncate.
async fn truncate_and_seed_product_plan(
    client: &reqwest::Client,
    pool: &sqlx::PgPool,
    product_slug: &str,
    max_devices: i32,
) -> (ProductResp, PlanResp) {
    sqlx::query(
        "TRUNCATE products, licenses, plans, devices, revoked_keys, \
         webhook_event_logs, stripe_product_mappings CASCADE",
    )
    .execute(pool)
    .await
    .expect("Truncate failed");

    let product: ProductResp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": format!("E2E {}", product_slug),
            "slug": product_slug,
            // A short code of its own: the slug carries a random suffix so runs
            // do not collide, which puts it over the 8 characters a licence-key
            // code allows — see `catalog::effective_key_slug`.
            "key_slug": format!("sp{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "Product for E2E test"
        }))
        .send()
        .await
        .expect("Create product failed")
        .json()
        .await
        .expect("Parse product response failed");

    let plan: PlanResp = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": "Pro Monthly",
            "product_id": product.id,
            "tier": "professional",
            "price_monthly": 2999,
            "max_devices": max_devices,
            "description": "Pro plan for E2E test"
        }))
        .send()
        .await
        .expect("Create plan failed")
        .json()
        .await
        .expect("Parse plan response failed");

    (product, plan)
}

// ── Test 1: webhook signal ──────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn stripe_payment_creates_license() {
    let client = require_server().await;
    let pool = db_pool().await;

    // stripe_config is seeded on server startup from env vars.
    // We DON'T truncate it; we just verify it's present so the
    // webhook signature check has something to validate against.
    let stripe_cfg_exists: (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM stripe_config WHERE enabled = true)")
            .fetch_one(&pool)
            .await
            .expect("stripe_config check failed");
    assert!(
        stripe_cfg_exists.0,
        "stripe_config must be seeded — is the server running with SAWABONA_STRIPE_SECRET_KEY?"
    );
    // The signing secret is the PLAINTEXT the server was configured with.
    //
    // This used to read `stripe_config.webhook_secret` straight out of the
    // database and sign with it. That column is now encrypted at rest — it
    // holds a 260-character envelope beginning `eyJrZXlfdmVyc2lvbiI6MSwi`
    // (base64 of `{"key_version":1,…}`) — so the HMAC was computed over
    // ciphertext and every webhook came back
    // `401 {"error":"Invalid webhook signature"}`. Reading it back was never
    // the contract anyway: the file header has always named the env var.
    let webhook_secret = std::env::var("SAWABONA_STRIPE_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            panic!(
                "SAWABONA_STRIPE_WEBHOOK_SECRET must hold the same plaintext the \
                 server runs with — the stored column is encrypted and cannot be \
                 signed with. Start the engine and this test with the same value."
            )
        });

    // Write that plaintext into the provider configuration before signing.
    //
    // The engine is started once for the whole job and configured once, but the
    // configuration is ONE GLOBAL ROW that every test binary shares. The
    // sawabona-api suites `payment_account_resolution_tests` and
    // `checkout_intent_tests` call `update_stripe_config` with signing secrets
    // of their own, and whichever of them ran last is what this webhook is
    // verified against — so this test failed with
    // `401 Invalid webhook signature` depending on the order cargo happened to
    // pick, which is not a property anyone can debug from the message.
    //
    // A test that depends on a configuration establishes it. Through the admin
    // endpoint, which is how an operator would.
    let resp = client
        .put(format!("{BASE}/api/v1/admin/payments/providers/stripe"))
        .header("Authorization", api_key())
        .json(&json!({
            "api_key": "sk_test_e2e_not_a_real_key",
            "webhook_secret": webhook_secret,
            "enabled": true
        }))
        .send()
        .await
        .expect("configure the Stripe provider");
    assert!(
        resp.status().is_success(),
        "configuring the Stripe provider returned {}",
        resp.status()
    );

    let (product, plan) =
        truncate_and_seed_product_plan(&client, &pool, "stripe-webhook-test", 5).await;

    // Map a Stripe price id to the product AND the exact plan it sells (C2)
    // so the webhook handler issues that specific plan rather than guessing.
    let stripe_price_id = "price_e2e_test_stripe_001";
    let product_uuid: Uuid = product.id.parse().expect("product.id is a UUID");
    let plan_uuid: Uuid = plan.id.parse().expect("plan.id is a UUID");
    // Written through the engine's own writer, not a hand-rolled INSERT.
    //
    // The raw statement that used to be here named four columns. When
    // `offer_product_id` was added — the product a price SELLS, which for a
    // bundle is the container and not the member — the statement did not name
    // it, and the test died on a NOT NULL violation describing a column nobody
    // reading this file had heard of. Every column the table gains from now on
    // arrives through this function.
    //
    // `offer_product_id == product_id`: a standalone product is its own offer.
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        sawabona_core::models::OWNER_PAYMENT_ACCOUNT,
        product_uuid,
        product_uuid,
        plan_uuid,
        stripe_price_id,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("Insert stripe_product_mapping failed");

    // Craft the signed webhook payload.
    let event_id = format!(
        "evt_e2e_test_{}",
        Uuid::new_v4().to_string().split('-').next().unwrap()
    );
    let webhook_payload = json!({
        "id": event_id,
        "type": "invoice.payment_succeeded",
        "data": {
            "object": {
                "id": "in_e2e_test_001",
                "customer": "cus_e2e_test_001",
                "lines": {
                    "data": [{ "price": { "id": stripe_price_id } }]
                }
            }
        }
    });
    let payload_bytes = serde_json::to_vec(&webhook_payload).unwrap();
    let timestamp = now_unix();
    let signature = compute_stripe_signature(&payload_bytes, &webhook_secret, &timestamp);

    // Use the real header name Stripe sends: `Stripe-Signature` (no `x-`
    // prefix). This locks the handler's header lookup against regressing
    // back to the non-existent `x-stripe-signature`.
    let resp = client
        .post(format!("{BASE}/api/v1/webhooks/stripe"))
        .header("Stripe-Signature", &signature)
        .header("Content-Type", "application/json")
        .body(payload_bytes)
        .send()
        .await
        .expect("Webhook POST failed");

    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("Parse webhook response failed");
    assert!(
        status.is_success(),
        "Webhook returned {}: {:?}",
        status,
        body
    );

    // Webhook contract: returns `received`, `event_id`, `license_ids`.
    //
    // PLURAL, and deliberately one field rather than two: a payment buys one
    // licence on an ordinary sale and several on a bundle, and a `license_id`
    // beside the list would be the same answer under two names — disagreeing
    // the first time a bundle was sold. This test asserted the singular until
    // 2026-08-20 and had never run to notice.
    // The plaintext is intentionally absent — see handlers/webhooks.rs
    // for the FU2 doctrine comment. We assert the absence to lock the
    // contract: a future regression that adds plaintext here would
    // re-expose it via Stripe's Events dashboard.
    assert_eq!(body["received"], true, "Webhook not received");
    let ids = body["license_ids"]
        .as_array()
        .expect("license_ids must be an array");
    assert_eq!(ids.len(), 1, "one price bought one licence: {body}");
    assert!(
        ids[0].is_string(),
        "license_ids must hold id strings: {body}"
    );
    assert!(
        body.get("key").is_none() && body.get("plaintext").is_none(),
        "Webhook response MUST NOT carry the plaintext key (FU2). Got: {body}"
    );

    let license_id = ids[0].as_str().unwrap();

    // Verify via GET that the license materialised correctly.
    let license: LicenseResp = client
        .get(format!("{BASE}/api/v1/licenses/{}", license_id))
        .header("Authorization", api_key())
        .send()
        .await
        .expect("Get license failed")
        .json()
        .await
        .expect("Parse license response failed");

    assert_eq!(license.status, "active");
    assert!(license.is_active);
    assert_eq!(
        license.max_activations, 5,
        "max_activations must match plan.max_devices"
    );
    assert_eq!(license.current_activations, 0, "no activations yet");
    assert!(
        license.key.is_none(),
        "GET /licenses/{{id}} must omit plaintext post-FU2"
    );
}

// ── Test 2: proof flow ──────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn device_activation_proof_flow() {
    let client = require_server().await;
    let pool = db_pool().await;
    let (product, plan) =
        truncate_and_seed_product_plan(&client, &pool, "proof-flow-test", 3).await;

    // Create a license via the admin API. The plaintext is returned
    // exactly once on this create response — capture it locally.
    let create_resp: LicenseResp = client
        .post(format!("{BASE}/api/v1/licenses"))
        .header("Authorization", api_key())
        .json(&json!({
            "product_id": product.id,
            "plan_id": plan.id,
            "max_activations": 3,
            "duration_days": 365,
            "product_slug": "proof-flow-test"
        }))
        .send()
        .await
        .expect("Create license failed")
        .json()
        .await
        .expect("Parse license response failed");

    let license_id = create_resp.id.clone();
    let license_key: String = create_resp
        .key
        .clone()
        .expect("create_license must return plaintext exactly once");
    assert_eq!(create_resp.status, "active");
    assert_eq!(create_resp.max_activations, 3);
    assert_eq!(create_resp.current_activations, 0);

    // Drive the proof flow.
    let fingerprint = "e2e_proof_device_f0e1d2c3b4a5968778695a4b3c2d1e0f";

    let challenge: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": license_key,
            "product_slug": "proof-flow-test",
            "device_hash": fingerprint
        }))
        .send()
        .await
        .expect("Challenge request failed")
        .json()
        .await
        .expect("Parse challenge response failed");

    let proof = compute_client_proof(
        &license_key,
        &challenge.challenge_id,
        challenge.seed,
        &challenge.ops,
        fingerprint,
    );

    let resp = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": license_key,
            "proof": {
                "challenge_id": challenge.challenge_id,
                "proof": proof
            },
            "device_fingerprint": fingerprint,
            "device_name": "Proof E2E Test Device",
            "device_type": "desktop",
            "device_os": "Linux",
            "device_os_version": "6.8"
        }))
        .send()
        .await
        .expect("Validation request failed");

    let status = resp.status();
    assert!(
        status.is_success(),
        "Device activation failed with {}: {}",
        status,
        resp.text().await.unwrap()
    );

    // Verify the device count incremented.
    let updated_license: LicenseResp = client
        .get(format!("{BASE}/api/v1/licenses/{}", license_id))
        .header("Authorization", api_key())
        .send()
        .await
        .expect("Get license failed")
        .json()
        .await
        .expect("Parse license response failed");
    assert_eq!(
        updated_license.current_activations, 1,
        "activation must register"
    );
}
