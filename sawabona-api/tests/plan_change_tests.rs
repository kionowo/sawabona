//! An upgrade must reach the license, not just the invoice.
//!
//! **The bug these pin.** A payment provider does not announce "upgrade". When a
//! customer moves from one plan to another it sends the same invoice event as a
//! renewal, for a price that happens to map to a different plan. The renewal
//! path extended the expiry and never looked at the plan, so the entire plan
//! change was dropped in silence: a customer who moved a €0 tier to a €449 one
//! was charged the new price, kept the old tier's entitlements, and nothing in
//! any log said so. Found on 2026-08-01 by driving a real upgrade through Stripe
//! test mode and reading `max_activations` afterwards — it was still 2 where the
//! new plan grants 3.
//!
//! `max_activations` is the observable that matters: it is DERIVED from the
//! plan, so a license carrying the new plan id with the old ceiling is only
//! half-upgraded and the customer still cannot use what they paid for.
//!
//! Runs against the PostgreSQL configured by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    apply_plan_change, licenses_for_subscription, record_license_subscription, LicenseRepository,
    PlanRepository, ProductRepository,
};
use sawabona_core::models::{License, Plan, Product};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

async fn pool() -> Pool<Postgres> {
    const MIGRATION_LOCK: i64 = 0x5A_11_10_C0;

    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());

    // The shared test database keeps every product every run created, so the

    // per-tenant cap fills up over time; it is not what these tests check.

    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    let pool = create_pool(&config.database)
        .await
        .expect("Failed to connect to the test database");

    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&pool)
        .await
        .expect("take migration lock");
    let migrated = sawabona_core::db::migrations::run_migrations(&pool).await;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&pool)
        .await
        .expect("release migration lock");
    migrated.expect("migrations");
    pool
}

fn tag() -> String {
    Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// A product with two plans — a small one and a bigger one — and a license on
/// the small plan. Mirrors Litatoli Prism (2 machines) and Harmony (3).
struct Fixture {
    license: License,
    small: Plan,
    big: Plan,
}

async fn seed(pool: &Pool<Postgres>, machines_small: i32, machines_big: i32) -> Fixture {
    let t = tag();
    let product = Product::with_tenant(
        "planchange".to_string(),
        format!("Product {t}"),
        format!("planchange-{t}"),
        "1.0.0".to_string(),
    );
    ProductRepository::create(pool, &product)
        .await
        .expect("create product");

    let mut small = Plan::new(format!("Small {t}"), product.id, "small", 0);
    small.max_devices = Some(machines_small);
    PlanRepository::create(pool, &small).await.expect("small");

    let mut big = Plan::new(format!("Big {t}"), product.id, "big", 44900);
    big.max_devices = Some(machines_big);
    PlanRepository::create(pool, &big).await.expect("big");

    let license = License::with_tenant(
        "planchange".to_string(),
        &format!("saw_planchange_test_{}", Uuid::new_v4().simple()),
        product.id,
        small.id,
        machines_small,
        365,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("create license");

    Fixture {
        license,
        small,
        big,
    }
}

#[tokio::test]
async fn an_upgrade_moves_the_plan_and_the_machines_with_it() {
    let pool = pool().await;
    let f = seed(&pool, 2, 3).await;

    let moved = apply_plan_change(&pool, f.license.id, f.big.id, 3)
        .await
        .expect("apply");
    assert!(moved, "the plan differed, so this call is what changed it");

    let after = LicenseRepository::get_by_id(&pool, f.license.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.plan_id, f.big.id, "the license is on the new plan");
    assert_eq!(
        after.max_activations, 3,
        "the ceiling must move with the plan — carrying the new plan id with the \
         old ceiling is the half-upgrade the customer still cannot use"
    );
}

#[tokio::test]
async fn replaying_the_same_upgrade_changes_nothing() {
    // Providers retry. The second delivery of one upgrade must be a no-op, not
    // a second write that looks like another change in the audit trail.
    let pool = pool().await;
    let f = seed(&pool, 2, 3).await;

    assert!(apply_plan_change(&pool, f.license.id, f.big.id, 3)
        .await
        .unwrap());
    assert!(
        !apply_plan_change(&pool, f.license.id, f.big.id, 3)
            .await
            .unwrap(),
        "already on that plan — nothing to change"
    );
}

#[tokio::test]
async fn a_downgrade_lowers_the_ceiling_without_deactivating_anything() {
    // The deliberate asymmetry. A customer on 3 machines who moves to a 2-machine
    // plan keeps all three running; the cap governs the NEXT activation. Kicking
    // a machine off a running install to satisfy an accounting change is the
    // worse failure, and it would happen while nobody is watching.
    let pool = pool().await;
    let f = seed(&pool, 3, 2).await;

    sqlx::query("UPDATE licenses SET current_activations = 3 WHERE id = $1")
        .bind(f.license.id)
        .execute(&pool)
        .await
        .expect("simulate three activated machines");

    apply_plan_change(&pool, f.license.id, f.big.id, 2)
        .await
        .expect("downgrade");

    let after = LicenseRepository::get_by_id(&pool, f.license.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.max_activations, 2, "the new ceiling applies");
    assert_eq!(
        after.current_activations, 3,
        "the machines already running are untouched"
    );
}

#[tokio::test]
async fn a_revoked_license_is_not_resurrected_by_an_upgrade() {
    // Whether a license lives is the kill-switch's decision, not billing's. A
    // late invoice for a revoked license must not quietly make it usable again.
    let pool = pool().await;
    let f = seed(&pool, 2, 3).await;

    sqlx::query("UPDATE licenses SET status = 'revoked' WHERE id = $1")
        .bind(f.license.id)
        .execute(&pool)
        .await
        .expect("revoke");

    let moved = apply_plan_change(&pool, f.license.id, f.big.id, 3)
        .await
        .expect("apply");
    assert!(!moved, "a revoked license must not be moved");

    let after = LicenseRepository::get_by_id(&pool, f.license.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.plan_id, f.small.id, "still on the old plan");
    assert_eq!(after.status.to_string(), "revoked");
}

#[tokio::test]
async fn the_subscription_lookup_reports_the_current_plan() {
    // The renewal path compares the invoice's plan against what the license
    // holds. If the lookup does not carry the plan there is nothing to compare,
    // which is exactly why the upgrade was invisible.
    let pool = pool().await;
    let f = seed(&pool, 2, 3).await;
    let sub = format!("sub_{}", tag());

    record_license_subscription(&pool, f.license.id, "Stripe", "@owner", &sub)
        .await
        .expect("link subscription");

    let found = licenses_for_subscription(&pool, "Stripe", "@owner", &sub)
        .await
        .expect("lookup");
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].plan_id,
        Some(f.small.id),
        "without this the renewal path cannot tell an upgrade from a renewal"
    );
}

// ── The ceiling must eventually bite ────────────────────────────────────────
//
// "A downgrade deactivates nothing" is right at the moment it happens and wrong
// forever after: a customer who moved from 3 machines to 2 kept all three, for
// the cheaper price, permanently. The cap only ever guarded NEW activations.
//
// So the licence is allowed to run over for a grace period and is then brought
// back to its ceiling, oldest-seen machine first.

use sawabona_core::db::repositories::release_devices_over_cap;

mod common;

/// Give the licence `n` active devices, `last_seen_at` staggered so the ranking
/// is unambiguous. Returns them oldest-first.
async fn seed_devices(pool: &Pool<Postgres>, license_id: Uuid, n: i32) -> Vec<Uuid> {
    let mut ids = vec![];
    for i in 0..n {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO devices (id, tenant_id, license_id, name, fingerprint, \
                                  device_type, is_active, last_seen_at, created_at, updated_at) \
             VALUES ($1, 'planchange', $2, $3, $4, 'test', true, \
                     NOW() - ($5 || ' days')::interval, NOW(), NOW())",
        )
        .bind(id)
        .bind(license_id)
        .bind(format!("machine-{i}"))
        .bind(Uuid::new_v4().to_string())
        .bind((n - i).to_string())
        .execute(pool)
        .await
        .expect("insert device");
        ids.push(id);
    }
    sqlx::query("UPDATE licenses SET current_activations = $2 WHERE id = $1")
        .bind(license_id)
        .bind(n)
        .execute(pool)
        .await
        .expect("count");
    ids
}

async fn active_devices(pool: &Pool<Postgres>, license_id: Uuid) -> Vec<Uuid> {
    sqlx::query_as::<_, (Uuid,)>(
        "SELECT id FROM devices WHERE license_id = $1 AND is_active = true \
         ORDER BY last_seen_at ASC",
    )
    .bind(license_id)
    .fetch_all(pool)
    .await
    .expect("list")
    .into_iter()
    .map(|(id,)| id)
    .collect()
}

#[tokio::test]
async fn nothing_is_released_during_the_grace() {
    // The whole point of the grace: the customer changed plan thirty seconds
    // ago and is working on all three machines.
    let pool = pool().await;
    let f = seed(&pool, 3, 2).await;
    seed_devices(&pool, f.license.id, 3).await;

    apply_plan_change(&pool, f.license.id, f.big.id, 2)
        .await
        .expect("downgrade");

    let released = release_devices_over_cap(&pool, f.license.id, 7)
        .await
        .expect("enforce");
    assert!(released.is_empty(), "the grace has not run out");
    assert_eq!(active_devices(&pool, f.license.id).await.len(), 3);
}

#[tokio::test]
async fn after_the_grace_the_least_recently_seen_machine_is_released() {
    let pool = pool().await;
    let f = seed(&pool, 3, 2).await;
    let devices = seed_devices(&pool, f.license.id, 3).await; // oldest first

    apply_plan_change(&pool, f.license.id, f.big.id, 2)
        .await
        .expect("downgrade");
    // Grace expired.
    sqlx::query("UPDATE licenses SET over_cap_since = NOW() - interval '8 days' WHERE id = $1")
        .bind(f.license.id)
        .execute(&pool)
        .await
        .expect("age the clock");

    let released = release_devices_over_cap(&pool, f.license.id, 7)
        .await
        .expect("enforce");

    assert_eq!(released, vec![devices[0]], "the dormant machine goes first");
    let still = active_devices(&pool, f.license.id).await;
    assert_eq!(still.len(), 2, "back to the ceiling, and no further");
    assert!(still.contains(&devices[1]) && still.contains(&devices[2]));

    let after = LicenseRepository::get_by_id(&pool, f.license.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after.current_activations, 2,
        "the counter is recounted, not decremented — the two have drifted before"
    );
}

#[tokio::test]
async fn enforcement_happens_once_not_on_every_validation() {
    // over_cap_since is cleared by the release. Without that, every validation
    // would re-run the ranking and the surviving machines would take turns
    // being cut off — a rotation, not a correction.
    let pool = pool().await;
    let f = seed(&pool, 3, 2).await;
    seed_devices(&pool, f.license.id, 3).await;
    apply_plan_change(&pool, f.license.id, f.big.id, 2)
        .await
        .unwrap();
    sqlx::query("UPDATE licenses SET over_cap_since = NOW() - interval '8 days' WHERE id = $1")
        .bind(f.license.id)
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        release_devices_over_cap(&pool, f.license.id, 7)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        release_devices_over_cap(&pool, f.license.id, 7)
            .await
            .unwrap()
            .is_empty(),
        "a second pass must find nothing to do"
    );
    assert_eq!(active_devices(&pool, f.license.id).await.len(), 2);
}

#[tokio::test]
async fn a_licence_within_its_ceiling_is_never_touched() {
    let pool = pool().await;
    let f = seed(&pool, 3, 2).await;
    seed_devices(&pool, f.license.id, 2).await;

    apply_plan_change(&pool, f.license.id, f.big.id, 2)
        .await
        .unwrap();

    let after = LicenseRepository::get_by_id(&pool, f.license.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        release_devices_over_cap(&pool, f.license.id, 0)
            .await
            .unwrap()
            .is_empty(),
        "two machines on a two-machine plan is not over anything"
    );
    assert_eq!(after.max_activations, 2);
    assert_eq!(active_devices(&pool, f.license.id).await.len(), 2);
}

#[tokio::test]
async fn coming_back_up_a_plan_stops_the_clock() {
    // Downgrade, then change your mind before the grace runs out. Nothing
    // should be released afterwards — the clock must be cleared, not just
    // ignored.
    let pool = pool().await;
    let f = seed(&pool, 3, 2).await;
    seed_devices(&pool, f.license.id, 3).await;

    apply_plan_change(&pool, f.license.id, f.big.id, 2)
        .await
        .unwrap();
    apply_plan_change(&pool, f.license.id, f.small.id, 3)
        .await
        .unwrap();

    sqlx::query(
        "UPDATE licenses SET over_cap_since = NOW() - interval '8 days' \
                 WHERE id = $1 AND over_cap_since IS NOT NULL",
    )
    .bind(f.license.id)
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        release_devices_over_cap(&pool, f.license.id, 7)
            .await
            .unwrap()
            .is_empty(),
        "back within the ceiling — nothing to release"
    );
    assert_eq!(active_devices(&pool, f.license.id).await.len(), 3);
}
