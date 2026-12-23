//! Numbers a plan or a licence may carry, refused the same way by every writer:
//! the catalogue service (API and command line) and the database itself.

mod common;

use common::db::TestDatabase;
use common::fixtures::*;
use sawabona_core::config::Config;
use sawabona_core::db::repositories::PlanRepository;
use sawabona_core::services::catalog;
use sawabona_core::Error;
use serial_test::serial;

fn plan_spec(
    product_id: uuid::Uuid,
    price_monthly: i64,
    max_devices: Option<i32>,
) -> catalog::NewPlan {
    catalog::NewPlan {
        product_id,
        name: format!("Numbers {}", uuid::Uuid::new_v4().simple()),
        slug: Some(format!("numbers-{}", uuid::Uuid::new_v4().simple())),
        tier: "team".to_string(),
        price_monthly,
        price_annual: None,
        max_devices,
        max_api_calls: None,
        description: None,
        features: None,
        lease_ttl_secs: None,
        device_capped: None,
        metadata: serde_json::json!({}),
        actor: Some("test".to_string()),
    }
}

#[tokio::test]
#[serial]
async fn the_service_refuses_a_negative_price_and_a_zero_device_limit() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let before = PlanRepository::get_by_product(&pool, product.id)
        .await
        .expect("plans")
        .len();

    for spec in [
        plan_spec(product.id, -100, None),
        plan_spec(product.id, 0, Some(0)),
    ] {
        let err = catalog::create_plan(&pool, spec, None)
            .await
            .expect_err("refused");
        assert!(matches!(err, Error::ValidationError(_)), "{err}");
    }

    assert_eq!(
        PlanRepository::get_by_product(&pool, product.id)
            .await
            .expect("plans")
            .len(),
        before
    );
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn the_service_refuses_a_licence_with_no_activation_or_a_negative_term() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = insert_test_plan(&pool, product.id).await.expect("plan");
    let config = Config::default();

    for (max_activations, duration_days) in [(0, 365), (-5, 365), (1, -30)] {
        let err = catalog::create_license(
            &pool,
            &config.license,
            catalog::NewLicense {
                tenant_id: "deftnt".to_string(),
                product_id: product.id,
                plan_id: plan.id,
                max_activations,
                duration_days,
                product_slug_override: None,
                key_length: None,
                import_key: None,
                device_capped: None,
                scope: Vec::new(),
                metadata: Default::default(),
                quantity: None,
                pending: false,
                environment: "test".to_string(),
                actor: Some("test".to_string()),
            },
        )
        .await
        .err()
        .expect("refused");
        assert!(
            matches!(err, Error::ValidationError(_)),
            "{max_activations}/{duration_days}: {err}"
        );
    }
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn an_update_cannot_make_a_price_negative() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let mut plan = catalog::create_plan(&pool, plan_spec(product.id, 4900, Some(2)), None)
        .await
        .expect("plan");

    plan.price_monthly = -1;
    let err = catalog::update_plan(&pool, &plan, None, None)
        .await
        .expect_err("refused");

    assert!(matches!(err, Error::ValidationError(_)), "{err}");
    let stored = PlanRepository::get_by_id(&pool, plan.id)
        .await
        .expect("read")
        .expect("plan");
    assert_eq!(stored.price_monthly, 4900);
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn the_database_refuses_a_writer_that_skips_the_service() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = insert_test_plan(&pool, product.id).await.expect("plan");

    let err = sqlx::query("UPDATE plans SET price_monthly = -1 WHERE id = $1")
        .bind(plan.id)
        .execute(&pool)
        .await
        .expect_err("a CHECK constraint refuses it");
    assert!(
        err.to_string().contains("plans_price_monthly_nonnegative"),
        "{err}"
    );

    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("licence");
    let err = sqlx::query("UPDATE licenses SET max_activations = 0 WHERE id = $1")
        .bind(license.license.id)
        .execute(&pool)
        .await
        .expect_err("a CHECK constraint refuses it");
    assert!(
        err.to_string()
            .contains("licenses_max_activations_positive"),
        "{err}"
    );
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn old_rows_that_break_a_rule_never_fail_the_migration() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = insert_test_plan(&pool, product.id).await.expect("plan");
    let validated = |pool: sqlx::PgPool| async move {
        sqlx::query_scalar::<_, bool>(
            "SELECT convalidated FROM pg_constraint WHERE conname = 'plans_price_annual_nonnegative'",
        )
        .fetch_one(&pool)
        .await
        .expect("constraint exists")
    };

    // A database from before the rule, holding a row that breaks it.
    sqlx::query("ALTER TABLE plans DROP CONSTRAINT plans_price_annual_nonnegative")
        .execute(&pool)
        .await
        .expect("drop");
    sqlx::query("UPDATE plans SET price_annual = -1 WHERE id = $1")
        .bind(plan.id)
        .execute(&pool)
        .await
        .expect("an old row");

    sawabona_core::db::run_migrations(&pool)
        .await
        .expect("the migration does not fail");
    assert!(
        !validated(pool.clone()).await,
        "binds new writes, old row not yet corrected"
    );

    sqlx::query("UPDATE plans SET price_annual = 0 WHERE id = $1")
        .bind(plan.id)
        .execute(&pool)
        .await
        .expect("corrected");
    sawabona_core::db::run_migrations(&pool)
        .await
        .expect("migrate");
    assert!(
        validated(pool.clone()).await,
        "validated once no row breaks it"
    );
    db.teardown().await;
}
