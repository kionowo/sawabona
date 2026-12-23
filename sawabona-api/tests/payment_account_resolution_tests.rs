//! One account, one row: what a resolution may never hand back.
//!
//! Choosing the payment account and loading its credentials used to be two
//! statements. The first was exact — `configured_payment_account` refuses to
//! fall back — and the second was not: it read the tenant's row, found nothing,
//! and answered with the engine owner's. Between the two, a tenant's
//! configuration can be deleted (an ISV offboarding, an operator correcting a
//! row), and the pair then describes two different accounts: scope `isv-acme`,
//! credentials ours.
//!
//! Outbound that stamps a checkout `isv-acme` and opens it on our Stripe
//! account, so the ISV's webhook never names the account their own payment was
//! recorded under. Inbound it checks a signature addressed to an ISV against
//! OUR secret, which is how one genuine owner-signed event verifies under any
//! account name a caller invents.
//!
//! There is nothing to interleave any more — the account and the row come out
//! of one statement — so the tests below assert the pairing itself, which is
//! what a race could only ever violate.

mod common;

use hmac::{Hmac, KeyInit, Mac};
use serial_test::serial;
use sha2::Sha256;
use uuid::Uuid;

use sawabona_core::config::Config;
use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    delete_tenant_stripe_config, update_stripe_config, upsert_tenant_stripe_config,
};
use sawabona_core::models::StripeConfig;
use sawabona_core::services::payments::{AccountPolicy, PaymentProvider, PaymentProviderFactory};

type HmacSha256 = Hmac<Sha256>;

const OWNER_SECRET: &str = "whsec_owner_owner_owner_owner_ow01";
const OWNER_KEY: &str = "sk_test_owner_key";

static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

async fn pool() -> sqlx::PgPool {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) =
        std::env::var("DATABASE_URL").or_else(|_| std::env::var("SAWABONA_DATABASE__URL"))
    {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    let _ = sawabona_api::services::payment_bootstrap::register_configured_providers();
    let db = create_pool(&config.database)
        .await
        .expect("test DB connection");
    MIGRATED
        .get_or_init(|| async {
            sawabona_core::db::run_migrations(&db)
                .await
                .expect("migrations");
        })
        .await;
    db
}

fn seal(plain: &str) -> String {
    encode_encrypted_secret(&encrypt_at_rest(plain.as_bytes(), None).expect("encrypt"))
        .expect("encode")
}

/// A signature over `body` made with `secret`, exactly as Stripe makes one.
fn signed_with(secret: &str, body: &[u8]) -> String {
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!(
        "t={},v1={}",
        timestamp,
        hex::encode(mac.finalize().into_bytes())
    )
}

async fn configure_owner(db: &sqlx::PgPool) {
    update_stripe_config(
        db,
        &StripeConfig {
            id: Uuid::new_v4(),
            enabled: true,
            secret_key_encrypted: seal(OWNER_KEY),
            webhook_secret: Some(seal(OWNER_SECRET)),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
    )
    .await
    .expect("owner config");
}

/// Which of the two secrets a resolved provider actually holds.
///
/// The only thing an instance will say about its own credentials, and the thing
/// that matters: a verifier holding the wrong secret accepts the wrong events.
async fn verifies_with(
    provider: &dyn sawabona_core::services::PaymentProviderTrait,
    secret: &str,
) -> bool {
    let body = br#"{"id":"evt_probe","object":"event","type":"ping"}"#;
    let sig = signed_with(secret, body);
    provider.verify_webhook(body, &sig).await.unwrap_or(false)
}

/// The account a resolution names and the credentials it hands back are the
/// same account's — before the tenant's row is deleted and after.
#[tokio::test]
#[serial]
async fn a_resolution_never_pairs_tenant_scope_with_owner_credentials() {
    let db = pool().await;
    configure_owner(&db).await;
    let tenant = format!("isv{}", Uuid::new_v4().simple());
    let tenant_secret = format!("whsec_isv_{}", Uuid::new_v4().simple());
    upsert_tenant_stripe_config(
        &db,
        &tenant,
        true,
        &seal("sk_test_isv_key"),
        Some(&seal(&tenant_secret)),
    )
    .await
    .expect("tenant config");

    let factory = PaymentProviderFactory::new(db.clone());

    // Configured: the ISV's own account, on the ISV's own secret.
    for policy in [AccountPolicy::FallBackToOwner, AccountPolicy::Strict] {
        let resolved = factory
            .resolve_for_account(PaymentProvider::Stripe, Some(&tenant), policy)
            .await
            .expect("resolve")
            .expect("configured");
        assert_eq!(resolved.account, tenant, "{policy:?}");
        assert!(
            verifies_with(resolved.provider.as_ref(), &tenant_secret).await,
            "{policy:?}: the ISV's account must come with the ISV's secret"
        );
        assert!(
            !verifies_with(resolved.provider.as_ref(), OWNER_SECRET).await,
            "{policy:?}: and never with the engine owner's"
        );
    }

    // The row is deleted — the state the old two-read sequence could observe
    // between its two reads.
    assert!(
        delete_tenant_stripe_config(&db, &tenant)
            .await
            .expect("delete"),
        "the tenant's configuration must have existed to be deleted"
    );

    // Inbound: an address with no account behind it belongs to nobody. No
    // credentials are handed out at all, so none can be borrowed.
    let strict = factory
        .resolve_for_account(
            PaymentProvider::Stripe,
            Some(&tenant),
            AccountPolicy::Strict,
        )
        .await
        .expect("resolve");
    assert!(
        strict.is_none(),
        "a webhook address whose account was deleted must be refused, not \
         answered on the owner's secret"
    );

    // Outbound: the fallback is a real rule, and it moves the ACCOUNT too. What
    // must never happen is the tenant's name beside the owner's key.
    let outbound = factory
        .resolve_for_account(
            PaymentProvider::Stripe,
            Some(&tenant),
            AccountPolicy::FallBackToOwner,
        )
        .await
        .expect("resolve")
        .expect("FallBackToOwner always answers");
    assert_eq!(
        outbound.account, "@owner",
        "falling back to the owner's credentials must fall back to the owner's \
         NAME; the pairing (tenant scope, owner key) is the defect"
    );
    assert!(
        verifies_with(outbound.provider.as_ref(), OWNER_SECRET).await,
        "and the credentials must be the ones that name belongs to"
    );
}

/// The same invariant while the row is being deleted and re-created underneath.
///
/// Not a timing test: every resolution is checked against the invariant, so a
/// run that happens to interleave and a run that happens not to both assert the
/// same thing. Only a resolution that read the account and the key separately
/// could fail it.
#[tokio::test]
#[serial]
async fn the_account_and_its_credentials_stay_together_under_a_deletion_race() {
    let db = pool().await;
    configure_owner(&db).await;
    let tenant = format!("isv{}", Uuid::new_v4().simple());
    let tenant_secret = format!("whsec_isv_{}", Uuid::new_v4().simple());
    let sealed_key = seal("sk_test_isv_key");
    let sealed_secret = seal(&tenant_secret);

    let churn = {
        let db = db.clone();
        let tenant = tenant.clone();
        let sealed_key = sealed_key.clone();
        let sealed_secret = sealed_secret.clone();
        tokio::spawn(async move {
            for _ in 0..60 {
                upsert_tenant_stripe_config(&db, &tenant, true, &sealed_key, Some(&sealed_secret))
                    .await
                    .expect("create");
                let _ = delete_tenant_stripe_config(&db, &tenant).await;
            }
        })
    };

    let factory = PaymentProviderFactory::new(db.clone());
    for _ in 0..60 {
        for policy in [AccountPolicy::FallBackToOwner, AccountPolicy::Strict] {
            let Some(resolved) = factory
                .resolve_for_account(PaymentProvider::Stripe, Some(&tenant), policy)
                .await
                .expect("resolve")
            else {
                // Strict, with no row. Nothing was handed out.
                continue;
            };
            if resolved.account == tenant {
                assert!(
                    verifies_with(resolved.provider.as_ref(), &tenant_secret).await,
                    "scope {} came back with credentials that are not its own",
                    resolved.account
                );
            } else {
                assert_eq!(resolved.account, "@owner");
                assert!(
                    verifies_with(resolved.provider.as_ref(), OWNER_SECRET).await,
                    "scope @owner came back with credentials that are not the \
                     owner's"
                );
            }
        }
    }
    churn.await.expect("churn");
    let _ = delete_tenant_stripe_config(&db, &tenant).await;
}

// ── Two sellers, one price identifier ───────────────────────────────────────
//
// A provider-local price id is unique WITHIN a payment account. Stripe
// generates its own, but a Paddle plan code and our Mollie identifiers are
// chosen by hand, so two ISVs both call something `standard-monthly`. The
// catalogue sync wrote no account at all, so both landed in the engine owner's
// scope: one seller's mapping answered the other's question, and neither
// seller's own webhook found anything.

/// Each seller's mapping is reachable only under their own account.
#[tokio::test]
#[serial]
async fn two_sellers_may_hold_the_same_price_identifier() {
    use sawabona_core::db::repositories::{
        insert_provider_price_mapping, provider_price_mappings, PlanRepository, ProductRepository,
    };
    use sawabona_core::models::{Plan, Product};

    let db = pool().await;
    // The collision, spelled the way a human spells one.
    let shared = format!("standard-monthly-{}", Uuid::new_v4().simple());

    let mut seen = Vec::new();
    for label in ["one", "two"] {
        let account = format!("isv{label}{}", Uuid::new_v4().simple());
        let slug = format!("acct-{label}-{}", Uuid::new_v4().simple());
        let product = Product::new(format!("Account scope {label}"), slug, "1.0.0".to_string());
        ProductRepository::create(&db, &product)
            .await
            .expect("product");
        let plan = Plan::new("Team".to_string(), product.id, "team", 4900);
        PlanRepository::create(&db, &plan).await.expect("plan");
        insert_provider_price_mapping(
            &db,
            "stripe",
            &account,
            product.id,
            product.id,
            plan.id,
            &shared,
            Some("month"),
            false,
            None,
            Some(4900),
            Some("EUR"),
        )
        .await
        .expect("each seller maps their own price");
        seen.push((account, product.id));
    }

    for (account, product_id) in &seen {
        let mine = provider_price_mappings(&db, "stripe", account, &shared)
            .await
            .expect("read");
        assert_eq!(
            mine.len(),
            1,
            "{account} must see exactly its own row, not both sellers'"
        );
        assert_eq!(
            mine[0].product_id, *product_id,
            "and it must be their product — answering another seller's question \
             with this row sells a product nobody bought"
        );
    }

    // And the engine owner sees neither: the rows belong to the ISVs.
    assert!(
        provider_price_mappings(&db, "stripe", "@owner", &shared)
            .await
            .expect("read")
            .is_empty(),
        "a price written without an account lands in ours, where the seller's \
         own webhook will never find it"
    );
}

/// A disabled account collects nothing, and its tenant is not handed the
/// owner's account instead. Money it already took is still settled on it, and
/// it can still be looked after.
#[tokio::test]
#[serial]
async fn a_disabled_account_collects_nothing_and_never_falls_back_to_the_owner() {
    use sawabona_core::error::Error;
    let db = pool().await;
    configure_owner(&db).await;
    let tenant = format!("isv{}", Uuid::new_v4().simple());
    let tenant_secret = format!("whsec_isv_{}", Uuid::new_v4().simple());
    upsert_tenant_stripe_config(
        &db,
        &tenant,
        false,
        &seal("sk_test_isv_key"),
        Some(&seal(&tenant_secret)),
    )
    .await
    .expect("tenant config");
    let factory = PaymentProviderFactory::new(db.clone());

    for policy in [AccountPolicy::FallBackToOwner, AccountPolicy::Strict] {
        match factory
            .resolve_for_account(PaymentProvider::Stripe, Some(&tenant), policy)
            .await
        {
            Err(Error::ProviderDisabled(_)) => {}
            Ok(Some(resolved)) => panic!("{policy:?}: resolved to account {}", resolved.account),
            Ok(None) => panic!("{policy:?}: answered no account"),
            Err(other) => panic!("{policy:?}: {other}"),
        }
    }
    assert!(matches!(
        factory
            .get_provider_for(PaymentProvider::Stripe, Some(&tenant))
            .await,
        Err(Error::ProviderDisabled(_))
    ));

    let settled = factory
        .resolve_for_settlement(
            PaymentProvider::Stripe,
            Some(&tenant),
            AccountPolicy::Strict,
        )
        .await
        .expect("resolve")
        .expect("configured");
    assert_eq!(settled.account, tenant);
    assert!(verifies_with(settled.provider.as_ref(), &tenant_secret).await);
    assert!(factory
        .get_provider_for_maintenance(PaymentProvider::Stripe, Some(&tenant))
        .await
        .is_ok());
}
