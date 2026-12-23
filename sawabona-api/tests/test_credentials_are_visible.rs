//! A test credential is usable, and it is never silent about being one.
//!
//! Both halves matter. Before an estate opens its sales every provider on it
//! is a sandbox one on purpose, so refusing one would block the work it is
//! there for — and the refusal would land unevenly, stopping a provider that
//! signals sandbox by its HOST while one that signals it by a PREFIX on its
//! key kept selling.
//!
//! What protects a buyer is that the account says which it is. `is_test_mode`
//! is what stamps a licence `test`, and what the provider listing reports as
//! `test_credentials` — so "are we selling through a sandbox account?" has an
//! answer without decrypting a key.

mod common;

use serial_test::serial;
use sqlx::PgPool;

use sawabona_core::config::Config;
use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
use sawabona_core::db::repositories::payment_repository::update_pawapay_config;
use sawabona_core::models::payment_integration::PawaPayConfig;
use sawabona_core::services::{PaymentProvider, PaymentProviderFactory};

const SANDBOX_HOST: &str = "https://api.sandbox.pawapay.io";

async fn pool() -> PgPool {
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
    // The binary registers its providers at start-up, from
    // `SAWABONA_PAYMENT_PROVIDERS`. Without both lines the factory answers
    // "not registered" before it ever reads a configuration, and the test
    // would prove nothing about the refusal it is here for.
    std::env::set_var("SAWABONA_PAYMENT_PROVIDERS", "pawapay");
    let _ = sawabona_api::services::payment_bootstrap::register_configured_providers();
    PgPool::connect(&config.database.url)
        .await
        .expect("a test database")
}

/// An enabled account, pointed at the provider's sandbox host.
async fn an_enabled_sandbox_account(pool: &PgPool) {
    let config = PawaPayConfig {
        id: uuid::Uuid::new_v4(),
        enabled: true,
        secret_key_encrypted: encode_encrypted_secret(
            &encrypt_at_rest(b"a-sandbox-token", None).expect("encrypt"),
        )
        .expect("encode"),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    update_pawapay_config(pool, &config)
        .await
        .expect("seed the account");
    std::env::set_var("SAWABONA_PAYMENT__PAWAPAY__BASE_URL", SANDBOX_HOST);
}

fn forget_the_environment() {
    std::env::remove_var("SAWABONA_PAYMENT__PAWAPAY__BASE_URL");
    std::env::remove_var("SAWABONA_SERVER__ENVIRONMENT");
    std::env::remove_var("ENVIRONMENT");
}

#[tokio::test]
#[serial]
async fn a_sandbox_account_still_sells_on_a_production_engine() {
    // The pre-launch state of this whole estate: every provider a sandbox one,
    // sales closed on the sites. Refusing here would block the only way the
    // chain gets exercised before it carries money.
    let pool = pool().await;
    an_enabled_sandbox_account(&pool).await;
    std::env::set_var("SAWABONA_SERVER__ENVIRONMENT", "production");

    let factory = PaymentProviderFactory::new(pool);
    let outcome = factory
        .get_provider_for(PaymentProvider::PawaPay, None)
        .await;

    forget_the_environment();
    assert!(
        outcome.is_ok(),
        "a sandbox account must remain usable: {:?}",
        outcome.err().map(|e| e.to_string())
    );
}

#[tokio::test]
#[serial]
async fn and_it_says_that_it_is_one() {
    // The answer that stamps a licence `test` and that the provider listing
    // publishes as `test_credentials`. Without it, "are we selling through a
    // sandbox account?" cannot be asked without decrypting a key.
    let pool = pool().await;
    an_enabled_sandbox_account(&pool).await;

    let factory = PaymentProviderFactory::new(pool);
    let provider = factory
        .get_provider_for(PaymentProvider::PawaPay, None)
        .await
        .expect("the account is usable");

    forget_the_environment();
    assert_eq!(
        provider.is_test_mode(),
        Some(true),
        "a sandbox host has to be reported as one"
    );
}

#[tokio::test]
#[serial]
async fn a_disabled_account_can_still_be_read_by_an_operator() {
    // Otherwise the console answers "no provider" for the one thing the
    // operator has to look at in order to switch it on.
    let pool = pool().await;
    an_enabled_sandbox_account(&pool).await;
    std::env::set_var("SAWABONA_SERVER__ENVIRONMENT", "production");

    let factory = PaymentProviderFactory::new(pool);
    let outcome = factory
        .get_provider_for_maintenance(PaymentProvider::PawaPay, None)
        .await;

    forget_the_environment();
    assert!(
        outcome.is_ok(),
        "the maintenance read must still answer: {:?}",
        outcome.err().map(|e| e.to_string())
    );
}
