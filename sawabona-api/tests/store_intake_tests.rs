//! What a store purchase does once it has been verified.
//!
//! Verifying a claim is per-store work and refuses until credentials exist.
//! What a verified purchase MEANS is not per-store, and it is what these tests
//! hold down: which plan it buys, which environment it lands in, and what each
//! notification does to it — including the one that says a subscription
//! renewed without saying when it now ends.
//!
//! The invariant underneath all of them: **a store can only ever write a
//! right.** There is no path from here to a licence, and the first of these
//! tests says so.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use chrono::{Duration, Utc};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    PlanRepository, ProductRepository, StoreRepository, UsageRightRepository,
};
use sawabona_core::models::{Plan, Product};
use sawabona_core::services::stores::{
    apply_notification, apply_purchase, Applied, NotificationKind, Store, StoreNotification,
    VerifiedPurchase,
};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

mod common;

async fn pool() -> Pool<Postgres> {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    let pool = create_pool(&config.database).await.expect("pool");
    static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    MIGRATED
        .get_or_init(|| async {
            sawabona_core::db::run_migrations(&pool)
                .await
                .expect("migrations");
        })
        .await;
    pool
}

fn short() -> String {
    Uuid::new_v4()
        .to_string()
        .split('-')
        .next()
        .unwrap()
        .to_string()
}

/// A keyless product, its plan, and a store product mapped to it.
async fn seed(pool: &Pool<Postgres>, store: Store) -> (Product, Plan, String) {
    let slug = format!("store-{}", short());
    let mut product = Product::new(slug.clone(), slug.clone(), "1.0.0".to_string());
    product.issues_key = false;
    product.key_slug = String::new();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");

    let plan = Plan::new("Premium".to_string(), product.id, "premium", 999);
    PlanRepository::create(pool, &plan).await.expect("plan");

    let store_product_id = format!("com.acme.{}.monthly", short());
    StoreRepository::map(
        pool,
        store.as_str(),
        &store_product_id,
        product.id,
        plan.id,
        Some("month"),
        None,
    )
    .await
    .expect("mapping");
    (product, plan, store_product_id)
}

fn purchase(
    store: Store,
    store_product_id: &str,
    subscription_ref: &str,
    days: i64,
    live: bool,
) -> VerifiedPurchase {
    VerifiedPurchase {
        evidence: Default::default(),
        store,
        store_product_id: store_product_id.to_string(),
        subscription_ref: subscription_ref.to_string(),
        expires_at: Utc::now() + Duration::days(days),
        live,
    }
}

#[tokio::test]
async fn a_store_purchase_grants_a_right_and_never_a_licence() {
    let pool = pool().await;
    let (product, plan, store_product_id) = seed(&pool, Store::AppStore).await;
    let tenant = format!("player-{}", short());

    let right_id = apply_purchase(
        &pool,
        &tenant,
        &purchase(
            Store::AppStore,
            &store_product_id,
            &format!("otid-{}", short()),
            30,
            true,
        ),
    )
    .await
    .expect("apply");

    let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
        .await
        .expect("lookup")
        .expect("right");
    assert_eq!(right.id, right_id);
    assert_eq!(right.plan_id, plan.id);
    assert!(right.is_active());

    let licences: i64 = sqlx::query_scalar("SELECT count(*) FROM licenses WHERE tenant_id = $1")
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(licences, 0, "a store purchase minted a licence");
}

#[tokio::test]
async fn a_sandbox_purchase_lands_in_test_and_a_live_app_does_not_see_it() {
    let pool = pool().await;
    let (product, _plan, store_product_id) = seed(&pool, Store::PlayStore).await;
    let tenant = format!("player-{}", short());

    apply_purchase(
        &pool,
        &tenant,
        &purchase(
            Store::PlayStore,
            &store_product_id,
            &format!("tok-{}", short()),
            30,
            false,
        ),
    )
    .await
    .expect("apply");

    assert!(
        UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .expect("lookup")
            .is_none(),
        "a licence tester's purchase unlocked the live app"
    );
    assert!(
        UsageRightRepository::find(&pool, &tenant, product.id, "test")
            .await
            .expect("lookup")
            .is_some()
    );
}

#[tokio::test]
async fn a_store_product_nobody_mapped_is_refused_by_name() {
    let pool = pool().await;
    let tenant = format!("player-{}", short());

    let err = apply_purchase(
        &pool,
        &tenant,
        &purchase(
            Store::AppGallery,
            "com.acme.never.mapped",
            "sub-1",
            30,
            true,
        ),
    )
    .await
    .expect_err("an unmapped product must be refused");

    let msg = err.to_string();
    assert!(msg.contains("com.acme.never.mapped"), "{msg}");
    assert!(msg.contains("admin/stores"), "{msg}");
}

#[tokio::test]
async fn the_four_notifications_reach_the_right_they_name() {
    let pool = pool().await;
    let (product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;

    for (kind, expected_reason) in [
        (NotificationKind::Cancelled, None),
        (NotificationKind::Refunded, Some("right_revoked")),
        (NotificationKind::Expired, Some("right_expired")),
    ] {
        let tenant = format!("player-{}", short());
        let sub = format!("otid-{}", short());
        apply_purchase(
            &pool,
            &tenant,
            &purchase(Store::AppStore, &store_product_id, &sub, 30, true),
        )
        .await
        .expect("apply");

        let applied = apply_notification(
            &pool,
            &StoreNotification {
                evidence: Default::default(),
                store: Store::AppStore,
                subscription_ref: sub.clone(),
                kind,
                expires_at: None,
                live: true,
            },
        )
        .await
        .expect("notification");
        assert!(
            matches!(applied, Applied::Changed(_, k) if k == kind),
            "{applied:?}"
        );

        let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .expect("lookup")
            .expect("right");
        assert_eq!(right.is_active(), kind == NotificationKind::Cancelled);
        assert_eq!(right.refusal_reason(), expected_reason, "{kind:?}");
    }
}

#[tokio::test]
async fn a_renewal_moves_the_period() {
    let pool = pool().await;
    let (product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;
    let tenant = format!("player-{}", short());
    let sub = format!("otid-{}", short());

    apply_purchase(
        &pool,
        &tenant,
        &purchase(Store::AppStore, &store_product_id, &sub, 2, true),
    )
    .await
    .expect("apply");

    let later = Utc::now() + Duration::days(32);
    let applied = apply_notification(
        &pool,
        &StoreNotification {
            evidence: Default::default(),
            store: Store::AppStore,
            subscription_ref: sub,
            kind: NotificationKind::Renewed,
            expires_at: Some(later),
            live: true,
        },
    )
    .await
    .expect("notification");
    assert!(matches!(
        applied,
        Applied::Changed(_, NotificationKind::Renewed)
    ));

    let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
        .await
        .expect("lookup")
        .expect("right");
    assert!(right.expires_at > Utc::now() + Duration::days(30));
    assert!(right.is_active());
}

#[tokio::test]
async fn a_renewal_that_states_no_period_says_so_instead_of_moving_nothing() {
    // Google's case: the notification says "renewed" and names the token, and
    // the new expiry is read back from the Play API. Until that call exists,
    // the right keeps its period — and the caller is told, rather than seeing
    // a renewal reported as applied.
    let pool = pool().await;
    let (product, _plan, store_product_id) = seed(&pool, Store::PlayStore).await;
    let tenant = format!("player-{}", short());
    let sub = format!("tok-{}", short());

    apply_purchase(
        &pool,
        &tenant,
        &purchase(Store::PlayStore, &store_product_id, &sub, 3, true),
    )
    .await
    .expect("apply");
    let before = UsageRightRepository::find(&pool, &tenant, product.id, "live")
        .await
        .expect("lookup")
        .expect("right")
        .expires_at;

    let applied = apply_notification(
        &pool,
        &StoreNotification {
            evidence: Default::default(),
            store: Store::PlayStore,
            subscription_ref: sub,
            kind: NotificationKind::Renewed,
            expires_at: None,
            live: true,
        },
    )
    .await
    .expect("notification");
    assert!(
        matches!(applied, Applied::RenewalWithoutPeriod(_)),
        "{applied:?}"
    );

    let after = UsageRightRepository::find(&pool, &tenant, product.id, "live")
        .await
        .expect("lookup")
        .expect("right")
        .expires_at;
    assert_eq!(
        before, after,
        "the period moved on a renewal that stated none"
    );
}

#[tokio::test]
async fn a_notification_for_a_subscription_we_never_saw_changes_nothing() {
    let pool = pool().await;
    let applied = apply_notification(
        &pool,
        &StoreNotification {
            evidence: Default::default(),
            store: Store::AppGallery,
            subscription_ref: format!("unknown-{}", short()),
            kind: NotificationKind::Refunded,
            expires_at: None,
            live: true,
        },
    )
    .await
    .expect("notification");
    assert_eq!(applied, Applied::NoRight);
}

#[tokio::test]
async fn one_store_subscription_is_one_right_however_many_renewals() {
    let pool = pool().await;
    let (product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;
    let tenant = format!("player-{}", short());
    let sub = format!("otid-{}", short());

    for days in [30, 60, 90] {
        apply_purchase(
            &pool,
            &tenant,
            &purchase(Store::AppStore, &store_product_id, &sub, days, true),
        )
        .await
        .expect("apply");
    }

    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM usage_rights WHERE tenant_id = $1 AND product_id = $2",
    )
    .bind(&tenant)
    .bind(product.id)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(rows, 1, "three renewals made three rights");
}

// ── One subscription pays for one right ─────────────────────────────────
//
// `link_in_tx` used to upsert `usage_right_id = EXCLUDED.usage_right_id`, so
// presenting the same purchase again MOVED the subscription onto whatever right
// the second call had just granted. `apply_purchase` grants to the tenant in
// the request, so replaying a purchase claim under another account took the
// subscription with it — and the refund notification, which finds the right
// THROUGH that row, would then have revoked the thief's right instead of the
// buyer's, leaving the person who paid with nothing and no trace of why.

#[tokio::test]
async fn the_same_purchase_replayed_by_another_account_is_refused() {
    let pool = pool().await;
    let (_product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;
    let buyer = format!("buyer-{}", short());
    let other = format!("other-{}", short());
    let subscription = format!("otid-{}", short());

    let bought = purchase(Store::AppStore, &store_product_id, &subscription, 30, true);
    let buyers_right = apply_purchase(&pool, &buyer, &bought).await.expect("apply");

    let err = apply_purchase(&pool, &other, &bought)
        .await
        .expect_err("the same subscription was allowed to pay for a second account's right");
    let message = err.to_string();
    assert!(
        message.contains(&subscription),
        "the refusal does not name the subscription: {message}"
    );
    assert!(
        message.contains(&buyer),
        "the refusal does not name the account that already holds it: {message}"
    );

    // And the buyer still has theirs, still linked.
    let linked = StoreRepository::right_for_subscription(&pool, "app-store", &subscription)
        .await
        .expect("lookup")
        .expect("link");
    assert_eq!(
        linked.id, buyers_right,
        "the replay moved the subscription off the account that paid"
    );
    assert_eq!(linked.tenant_id, buyer);
}

#[tokio::test]
async fn the_same_account_presenting_it_again_is_a_renewal_and_still_works() {
    let pool = pool().await;
    let (_product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;
    let buyer = format!("buyer-{}", short());
    let subscription = format!("otid-{}", short());

    let first = apply_purchase(
        &pool,
        &buyer,
        &purchase(Store::AppStore, &store_product_id, &subscription, 30, true),
    )
    .await
    .expect("apply");

    // The store restates the period at every renewal; the same account, the
    // same subscription, a later expiry.
    let again = apply_purchase(
        &pool,
        &buyer,
        &purchase(Store::AppStore, &store_product_id, &subscription, 60, true),
    )
    .await
    .expect("a renewal must not be refused as a replay");
    assert_eq!(again, first, "a renewal made a second right");
}

#[tokio::test]
async fn a_refund_revokes_the_right_the_buyer_holds() {
    let pool = pool().await;
    let (_product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;
    let buyer = format!("buyer-{}", short());
    let subscription = format!("otid-{}", short());

    let right_id = apply_purchase(
        &pool,
        &buyer,
        &purchase(Store::AppStore, &store_product_id, &subscription, 30, true),
    )
    .await
    .expect("apply");

    let applied = apply_notification(
        &pool,
        &StoreNotification {
            evidence: Default::default(),
            store: Store::AppStore,
            subscription_ref: subscription.clone(),
            kind: NotificationKind::Refunded,
            expires_at: None,
            live: true,
        },
    )
    .await
    .expect("notify");
    assert!(matches!(applied, Applied::Changed(id, _) if id == right_id));

    let right: sawabona_core::models::UsageRight =
        sqlx::query_as("SELECT * FROM usage_rights WHERE id = $1")
            .bind(right_id)
            .fetch_one(&pool)
            .await
            .expect("right");
    assert_eq!(
        right.tenant_id, buyer,
        "the refund reached another account's right"
    );
    assert!(!right.is_active(), "a refunded right is still usable");
}

#[tokio::test]
async fn a_cancellation_keeps_the_paid_period_active() {
    let pool = pool().await;
    let (_product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;
    let buyer = format!("buyer-{}", short());
    let subscription = format!("otid-{}", short());

    let right_id = apply_purchase(
        &pool,
        &buyer,
        &purchase(Store::AppStore, &store_product_id, &subscription, 30, true),
    )
    .await
    .expect("apply");

    apply_notification(
        &pool,
        &StoreNotification {
            evidence: Default::default(),
            store: Store::AppStore,
            subscription_ref: subscription.clone(),
            kind: NotificationKind::Cancelled,
            expires_at: None,
            live: true,
        },
    )
    .await
    .expect("notify");

    let right: sawabona_core::models::UsageRight =
        sqlx::query_as("SELECT * FROM usage_rights WHERE id = $1")
            .bind(right_id)
            .fetch_one(&pool)
            .await
            .expect("right");
    // A cancellation and a refund are different things for the person who lost
    // access, which is the whole reason they are told apart.
    assert_ne!(
        right.status,
        sawabona_core::models::LicenseStatus::Revoked,
        "a cancellation was applied as a refund"
    );
    assert!(right.is_active());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purchase_refund_and_old_renewal_replays_preserve_terminal_state() {
    use sawabona_core::services::stores::StoreEvidence;
    let pool = pool().await;
    let (product, _, store_id) = seed(&pool, Store::AppStore).await;
    let tenant = format!("replay-{}", short());
    let sub = format!("sub-{}", short());
    let now = Utc::now();
    let mut bought = purchase(Store::AppStore, &store_id, &sub, 30, true);
    bought.evidence = StoreEvidence {
        event_id: Some("purchase-1".into()),
        transaction_id: Some("tx-1".into()),
        purchased_at: Some(now),
        effective_at: Some(now),
        ..Default::default()
    };
    let id = apply_purchase(&pool, &tenant, &bought).await.unwrap();
    let refund = StoreNotification {
        store: Store::AppStore,
        subscription_ref: sub.clone(),
        kind: NotificationKind::Refunded,
        expires_at: None,
        live: true,
        evidence: StoreEvidence {
            event_id: Some("refund-1".into()),
            effective_at: Some(now + Duration::seconds(2)),
            transaction_id: Some("tx-1".into()),
            purchased_at: Some(now),
            ..Default::default()
        },
    };
    apply_notification(&pool, &refund).await.unwrap();
    assert!(apply_purchase(&pool, &tenant, &bought).await.is_err());
    let old_renewal = StoreNotification {
        store: Store::AppStore,
        subscription_ref: sub.clone(),
        kind: NotificationKind::Renewed,
        expires_at: Some(bought.expires_at + Duration::days(30)),
        live: true,
        evidence: StoreEvidence {
            event_id: Some("old-renewal".into()),
            effective_at: Some(now + Duration::seconds(1)),
            purchased_at: Some(now),
            transaction_id: Some("tx-1".into()),
            ..Default::default()
        },
    };
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let a = async {
        barrier.wait().await;
        apply_notification(&pool, &old_renewal).await
    };
    let b = async {
        barrier.wait().await;
        apply_notification(&pool, &refund).await
    };
    let (a, b) = tokio::join!(a, b);
    a.unwrap();
    b.unwrap();
    assert_eq!(
        UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .unwrap()
            .status,
        sawabona_core::models::LicenseStatus::Revoked
    );
    let mut newer = bought.clone();
    newer.expires_at += Duration::days(60);
    newer.evidence = StoreEvidence {
        event_id: Some("purchase-2".into()),
        transaction_id: Some("tx-2".into()),
        purchased_at: Some(now + Duration::seconds(3)),
        effective_at: Some(now + Duration::seconds(3)),
        ..Default::default()
    };
    assert_eq!(apply_purchase(&pool, &tenant, &newer).await.unwrap(), id);
    assert!(
        UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
}

#[tokio::test]
async fn apple_nonrenewal_preserves_paid_access_and_refund_remains_immediate() {
    let pool = pool().await;
    let (product, _, store_id) = seed(&pool, Store::AppStore).await;
    let tenant = format!("paid-{}", short());
    let sub = format!("sub-{}", short());
    let id = apply_purchase(
        &pool,
        &tenant,
        &purchase(Store::AppStore, &store_id, &sub, 30, true),
    )
    .await
    .unwrap();
    let note=sawabona_core::services::stores::app_store::decode_notification_payload(&serde_json::json!({
        "notificationUUID":format!("note-{}",short()),"notificationType":"DID_CHANGE_RENEWAL_STATUS",
        "subtype":"AUTO_RENEW_DISABLED","data":{"originalTransactionId":sub,"environment":"Production"}
    })).unwrap();
    apply_notification(&pool, &note).await.unwrap();
    let mut right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
        .await
        .unwrap()
        .unwrap();
    assert!(right.is_active());
    right.expires_at = Utc::now() - Duration::seconds(1);
    assert!(!right.is_active(), "the paid expiry still ends access");
    let disabled:bool=sqlx::query_scalar("SELECT renewal_disabled FROM store_subscription_state WHERE store='app-store' AND subscription_ref=$1 AND environment='live'")
        .bind(&sub).fetch_one(&pool).await.unwrap();
    assert!(disabled);
    apply_notification(
        &pool,
        &StoreNotification {
            evidence: Default::default(),
            store: Store::AppStore,
            subscription_ref: sub,
            kind: NotificationKind::Refunded,
            expires_at: None,
            live: true,
        },
    )
    .await
    .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM usage_rights WHERE id=$1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "revoked");
}

#[tokio::test]
async fn refunded_annual_right_restores_only_the_new_monthly_paid_period() {
    use sawabona_core::services::stores::StoreEvidence;
    let pool = pool().await;
    for (via_notification, order, with_dates) in [false, true].into_iter().flat_map(|path| {
        (0..3).flat_map(move |order| [false, true].map(move |dates| (path, order, dates)))
    }) {
        let (product, _, store_id) = seed(&pool, Store::AppStore).await;
        let tenant = format!("short-restore-{}", short());
        let sub = format!("sub-{}", short());
        let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let mut annual = purchase(Store::AppStore, &store_id, &sub, 365, true);
        annual.expires_at = now + Duration::days(365);
        annual.evidence = StoreEvidence {
            event_id: Some("annual".into()),
            transaction_id: Some("annual-tx".into()),
            purchased_at: Some(now),
            effective_at: Some(now),
            ..Default::default()
        };
        if !with_dates {
            annual.evidence.purchased_at = None;
        }
        let id = apply_purchase(&pool, &tenant, &annual).await.unwrap();
        let refund = StoreNotification {
            store: Store::AppStore,
            subscription_ref: sub.clone(),
            kind: NotificationKind::Refunded,
            expires_at: None,
            live: true,
            evidence: StoreEvidence {
                event_id: Some("refund-annual".into()),
                transaction_id: Some("annual-tx".into()),
                purchased_at: Some(now),
                effective_at: Some(now + Duration::seconds(3)),
                ..Default::default()
            },
        };
        let mut monthly = annual.clone();
        monthly.expires_at = now + Duration::days(30);
        monthly.evidence = StoreEvidence {
            event_id: Some("monthly".into()),
            transaction_id: Some("monthly-tx".into()),
            store_product_id: Some(store_id.clone()),
            purchased_at: Some(now + Duration::seconds(2)),
            effective_at: Some(now + Duration::seconds(2)),
            ..Default::default()
        };
        if !with_dates {
            monthly.evidence.purchased_at = None;
        }
        let apply_monthly = || async {
            if via_notification {
                let note = StoreNotification {
                    store: Store::AppStore,
                    subscription_ref: sub.clone(),
                    kind: NotificationKind::Renewed,
                    expires_at: Some(monthly.expires_at),
                    live: true,
                    evidence: monthly.evidence.clone(),
                };
                let outcome = apply_notification(&pool, &note).await.unwrap();
                assert!(matches!(
                    outcome,
                    Applied::Changed(_, NotificationKind::Renewed) | Applied::Nothing
                ));
            } else {
                assert_eq!(apply_purchase(&pool, &tenant, &monthly).await.unwrap(), id);
            }
        };
        match order {
            0 => {
                apply_notification(&pool, &refund).await.unwrap();
                apply_monthly().await;
            }
            1 => {
                apply_monthly().await;
                apply_notification(&pool, &refund).await.unwrap();
            }
            _ => {
                let barrier = tokio::sync::Barrier::new(2);
                let a = async {
                    barrier.wait().await;
                    apply_monthly().await;
                };
                let b = async {
                    barrier.wait().await;
                    apply_notification(&pool, &refund).await.unwrap();
                };
                tokio::join!(a, b);
            }
        }
        // Repeat both deliveries; transaction reversals and shorter paid
        // renewals must not depend on which aggregate status was observed first.
        apply_monthly().await;
        assert_eq!(
            apply_notification(&pool, &refund).await.unwrap(),
            Applied::Nothing
        );
        assert!(apply_purchase(&pool, &tenant, &annual).await.is_err());
        // A delayed re-signed refund of the old transaction cannot revoke the
        // genuinely newer payment, even if its delivery timestamp is later.
        let mut delayed = refund.clone();
        delayed.evidence.event_id = Some("delayed-annual-refund".into());
        delayed.evidence.effective_at = Some(now + Duration::seconds(3));
        assert_eq!(
            apply_notification(&pool, &delayed).await.unwrap(),
            Applied::Nothing
        );
        let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(right.id, id);
        assert!(right.is_active());
        assert_eq!(
            right.expires_at, monthly.expires_at,
            "refunded annual time survived (notification={via_notification}, order={order}, dates={with_dates})"
        );
        let consumed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM store_event_history WHERE subscription_ref=$1 AND event_id='delayed-annual-refund'")
            .bind(&sub).fetch_one(&pool).await.unwrap();
        assert_eq!(
            consumed, 1,
            "the authenticated reversal must be durably reconciled"
        );
        let transactions: Vec<(String, bool)> = sqlx::query_as("SELECT transaction_id,reversed_at IS NOT NULL FROM store_paid_transactions WHERE subscription_ref=$1 ORDER BY transaction_id")
            .bind(&sub).fetch_all(&pool).await.unwrap();
        assert_eq!(
            transactions,
            vec![("annual-tx".into(), true), ("monthly-tx".into(), false)]
        );
    }
}

#[tokio::test]
async fn upgrade_preserves_a_historical_refunded_renewal_until_explicit_reconciliation() {
    use sawabona_core::services::stores::{reconcile_verified_purchase, StoreEvidence};
    let pool = pool().await;
    let (product, _, sku) = seed(&pool, Store::AppStore).await;
    let tenant = format!("upgrade-{}", short());
    let sub = format!("sub-{}", short());
    let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    let id = apply_purchase(
        &pool,
        &tenant,
        &purchase(Store::AppStore, &sku, &sub, 365, true),
    )
    .await
    .unwrap();
    // The old engine retained notification ordering and the terminal right,
    // but had no transaction-specific reversal row or receipt for this renewal.
    sqlx::query("UPDATE usage_rights SET status='revoked' WHERE id=$1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE store_subscription_state SET history_reconciled=FALSE,history_cutoff_at=NULL,last_transaction_id='historical-renewal',last_purchase_at=$2,terminal_at=$3,last_effective_at=$3 WHERE subscription_ref=$1")
        .bind(&sub).bind(now-Duration::days(15)).bind(now-Duration::days(10)).execute(&pool).await.unwrap();
    for (event, kind, time) in [
        ("old-renewal", "Renewed", now - Duration::days(15)),
        ("old-refund", "Refunded", now - Duration::days(10)),
    ] {
        sqlx::query("INSERT INTO store_event_history(store,environment,subscription_ref,event_id,kind,effective_at) VALUES('app-store','live',$1,$2,$3,$4)")
            .bind(&sub).bind(event).bind(kind).bind(time).execute(&pool).await.unwrap();
    }
    sawabona_core::db::run_migrations(&pool).await.unwrap();
    let mut historical = purchase(Store::AppStore, &sku, &sub, 365, true);
    historical.evidence = StoreEvidence {
        event_id: Some("previously-unseen-receipt".into()),
        transaction_id: Some("historical-renewal".into()),
        purchased_at: Some(now - Duration::days(15)),
        effective_at: Some(now),
        ..Default::default()
    };
    assert!(apply_purchase(&pool, &tenant, &historical).await.is_err());
    assert!(
        reconcile_verified_purchase(&pool, &tenant, &historical)
            .await
            .is_err(),
        "a signed old receipt is not a current-state lookup"
    );
    let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(right.status, sawabona_core::models::LicenseStatus::Revoked);
    let entries: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM store_paid_transactions WHERE subscription_ref=$1",
    )
    .bind(&sub)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        entries, 0,
        "the refunded historical receipt became a paid-period entry"
    );
    let mut current = purchase(Store::AppStore, &sku, &sub, 30, true);
    current.expires_at = now + Duration::days(30);
    current.evidence = StoreEvidence {
        event_id: Some("provider-current-state".into()),
        transaction_id: Some("current-paid".into()),
        purchased_at: Some(now),
        effective_at: Some(now),
        current_state_verified: true,
        ..Default::default()
    };
    assert_eq!(
        reconcile_verified_purchase(&pool, &tenant, &current)
            .await
            .unwrap(),
        id
    );
    // Reconciliation must not erase the historical boundary and make unknown
    // older transactions implicitly paid on their next presentation.
    assert!(apply_purchase(&pool, &tenant, &historical).await.is_err());
    let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
        .await
        .unwrap()
        .unwrap();
    assert!(right.is_active());
    assert_eq!(right.expires_at, current.expires_at);
    let mut unknown = historical.clone();
    unknown.evidence.event_id = Some("unknown-after-old-refund".into());
    unknown.evidence.transaction_id = Some("another-historical-transaction".into());
    unknown.evidence.purchased_at = Some(now - Duration::days(5));
    assert!(
        apply_purchase(&pool, &tenant, &unknown).await.is_err(),
        "a current-state reconciliation must not bless other unseen historical transactions"
    );
}

async fn basic_and_premium(pool: &Pool<Postgres>) -> (Product, Plan, String, Plan, String) {
    let (product, premium, premium_sku) = seed(pool, Store::AppStore).await;
    let basic = Plan::new("Basic".into(), product.id, "basic", 199);
    PlanRepository::create(pool, &basic).await.unwrap();
    let basic_sku = format!("com.acme.{}.basic", short());
    StoreRepository::map(
        pool,
        "app-store",
        &basic_sku,
        product.id,
        basic.id,
        Some("month"),
        None,
    )
    .await
    .unwrap();
    (product, basic, basic_sku, premium, premium_sku)
}

fn authenticated_period(
    sku: &str,
    sub: &str,
    id: &str,
    purchased: chrono::DateTime<Utc>,
    expires: chrono::DateTime<Utc>,
) -> VerifiedPurchase {
    let mut receipt = purchase(Store::AppStore, sku, sub, 30, true);
    receipt.expires_at = expires;
    receipt.evidence = sawabona_core::services::stores::StoreEvidence {
        event_id: Some(id.into()),
        transaction_id: Some(id.into()),
        store_product_id: Some(sku.into()),
        purchased_at: Some(purchased),
        effective_at: Some(purchased),
        ..Default::default()
    };
    receipt
}

#[tokio::test]
async fn expired_premium_receipt_cannot_replace_active_basic_plan_in_any_order() {
    let pool = pool().await;
    for order in 0..3 {
        let (product, basic, basic_sku, _, premium_sku) = basic_and_premium(&pool).await;
        let tenant = format!("plan-order-{}", short());
        let sub = format!("sub-{}", short());
        let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let paid = authenticated_period(
            &basic_sku,
            &sub,
            "basic-paid",
            now,
            now + Duration::days(60),
        );
        let expired = authenticated_period(
            &premium_sku,
            &sub,
            "premium-expired",
            now - Duration::days(32),
            now - Duration::days(1),
        );
        match order {
            0 => {
                apply_purchase(&pool, &tenant, &paid).await.unwrap();
                apply_purchase(&pool, &tenant, &expired).await.unwrap();
            }
            1 => {
                apply_purchase(&pool, &tenant, &expired).await.unwrap();
                apply_purchase(&pool, &tenant, &paid).await.unwrap();
            }
            _ => {
                let barrier = tokio::sync::Barrier::new(2);
                let a = async {
                    barrier.wait().await;
                    apply_purchase(&pool, &tenant, &paid).await
                };
                let b = async {
                    barrier.wait().await;
                    apply_purchase(&pool, &tenant, &expired).await
                };
                let (a, b) = tokio::join!(a, b);
                a.unwrap();
                b.unwrap();
            }
        }
        for receipt in [&expired, &paid, &expired] {
            apply_purchase(&pool, &tenant, receipt).await.unwrap();
        }
        let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .unwrap();
        assert!(right.is_active());
        assert_eq!(right.plan_id, basic.id, "delivery order {order}");
        assert_eq!(right.expires_at, paid.expires_at);
    }
}

#[tokio::test]
async fn premium_refund_recomputes_basic_plan_and_expiry_in_every_delivery_order() {
    use sawabona_core::services::stores::StoreEvidence;
    let pool = pool().await;
    for order in 0..4 {
        let (product, basic, basic_sku, _, premium_sku) = basic_and_premium(&pool).await;
        let tenant = format!("plan-refund-{}", short());
        let sub = format!("sub-{}", short());
        let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let paid = authenticated_period(
            &basic_sku,
            &sub,
            "basic-paid",
            now,
            now + Duration::days(30),
        );
        let premium = authenticated_period(
            &premium_sku,
            &sub,
            "premium-paid",
            now + Duration::seconds(1),
            now + Duration::days(365),
        );
        let refund = StoreNotification {
            store: Store::AppStore,
            subscription_ref: sub.clone(),
            kind: NotificationKind::Refunded,
            expires_at: None,
            live: true,
            evidence: StoreEvidence {
                event_id: Some("premium-refund".into()),
                transaction_id: Some("premium-paid".into()),
                purchased_at: Some(now + Duration::seconds(1)),
                effective_at: Some(now + Duration::seconds(3)),
                ..Default::default()
            },
        };
        if order == 0 {
            apply_purchase(&pool, &tenant, &paid).await.unwrap();
        }
        apply_purchase(&pool, &tenant, &premium).await.unwrap();
        match order {
            0 => {
                apply_notification(&pool, &refund).await.unwrap();
            }
            1 => {
                apply_notification(&pool, &refund).await.unwrap();
                apply_purchase(&pool, &tenant, &paid).await.unwrap();
            }
            2 => {
                apply_purchase(&pool, &tenant, &paid).await.unwrap();
                apply_notification(&pool, &refund).await.unwrap();
            }
            _ => {
                let barrier = tokio::sync::Barrier::new(2);
                let a = async {
                    barrier.wait().await;
                    apply_purchase(&pool, &tenant, &paid).await
                };
                let b = async {
                    barrier.wait().await;
                    apply_notification(&pool, &refund).await
                };
                let (a, b) = tokio::join!(a, b);
                a.unwrap();
                b.unwrap();
            }
        }
        apply_purchase(&pool, &tenant, &paid).await.unwrap();
        apply_notification(&pool, &refund).await.unwrap();
        assert!(apply_purchase(&pool, &tenant, &premium).await.is_err());
        let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .unwrap();
        assert!(right.is_active());
        assert_eq!(right.plan_id, basic.id, "delivery order {order}");
        assert_eq!(right.expires_at, paid.expires_at);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refund_and_later_nonrenewal_revoke_in_both_orders_and_concurrently() {
    use sawabona_core::services::stores::StoreEvidence;
    let pool = pool().await;
    for order in 0..3 {
        let (product, _, store_id) = seed(&pool, Store::AppStore).await;
        let tenant = format!("refund-order-{}", short());
        let sub = format!("sub-{}", short());
        let now = Utc::now();
        let mut bought = purchase(Store::AppStore, &store_id, &sub, 365, true);
        bought.evidence = StoreEvidence {
            event_id: Some("paid".into()),
            transaction_id: Some("paid-tx".into()),
            purchased_at: Some(now),
            effective_at: Some(now),
            ..Default::default()
        };
        apply_purchase(&pool, &tenant, &bought).await.unwrap();
        let refund = StoreNotification {
            store: Store::AppStore,
            subscription_ref: sub.clone(),
            kind: NotificationKind::Refunded,
            expires_at: None,
            live: true,
            evidence: StoreEvidence {
                event_id: Some("refund".into()),
                transaction_id: Some("paid-tx".into()),
                purchased_at: Some(now),
                effective_at: Some(now + Duration::seconds(1)),
                ..Default::default()
            },
        };
        let mut preference = refund.clone();
        preference.kind = NotificationKind::Cancelled;
        preference.evidence.event_id = Some("nonrenewal".into());
        preference.evidence.effective_at = Some(now + Duration::seconds(2));
        // Preference evidence must never be mistaken for a replacement purchase.
        preference.evidence.transaction_id = Some("preference-not-payment".into());
        preference.evidence.purchased_at = Some(now + Duration::seconds(2));
        match order {
            0 => {
                apply_notification(&pool, &refund).await.unwrap();
                apply_notification(&pool, &preference).await.unwrap();
            }
            1 => {
                apply_notification(&pool, &preference).await.unwrap();
                apply_notification(&pool, &refund).await.unwrap();
            }
            _ => {
                let barrier = tokio::sync::Barrier::new(2);
                let a = async {
                    barrier.wait().await;
                    apply_notification(&pool, &refund).await
                };
                let b = async {
                    barrier.wait().await;
                    apply_notification(&pool, &preference).await
                };
                let (a, b) = tokio::join!(a, b);
                a.unwrap();
                b.unwrap();
            }
        }
        assert_eq!(
            apply_notification(&pool, &refund).await.unwrap(),
            Applied::Nothing
        );
        assert_eq!(
            apply_notification(&pool, &preference).await.unwrap(),
            Applied::Nothing
        );
        let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            right.status,
            sawabona_core::models::LicenseStatus::Revoked,
            "delivery order {order}"
        );
        let (transaction, disabled): (Option<String>, bool) = sqlx::query_as("SELECT last_transaction_id,renewal_disabled FROM store_subscription_state WHERE store='app-store' AND environment='live' AND subscription_ref=$1")
            .bind(&sub).fetch_one(&pool).await.unwrap();
        assert_eq!(transaction.as_deref(), Some("paid-tx"));
        assert!(disabled);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM store_event_history WHERE subscription_ref=$1 AND event_id IN ('refund','nonrenewal')")
            .bind(&sub).fetch_one(&pool).await.unwrap();
        assert_eq!(
            count, 2,
            "duplicate deliveries changed durable event identity"
        );
    }
}

#[tokio::test]
async fn announcement_failure_rolls_back_the_store_grant_and_retry_is_atomic() {
    let pool = pool().await;
    let (product, _, store_id) = seed(&pool, Store::AppStore).await;
    let tenant = format!("atomic-{}", short());
    let sub = format!("sub-{}", short());
    let bought = purchase(Store::AppStore, &store_id, &sub, 30, true);
    let constraint = format!("review_block_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("ALTER TABLE webhook_event_obligations ADD CONSTRAINT {constraint} CHECK(product_id<>'{}'::uuid)",product.id))
        .execute(&pool).await.unwrap();
    let failed = apply_purchase(&pool, &tenant, &bought).await;
    sqlx::query(&format!(
        "ALTER TABLE webhook_event_obligations DROP CONSTRAINT {constraint}"
    ))
    .execute(&pool)
    .await
    .unwrap();
    assert!(failed.is_err());
    assert!(
        UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .is_none()
    );
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM store_event_history WHERE subscription_ref=$1")
            .bind(&sub)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    let id = apply_purchase(&pool, &tenant, &bought).await.unwrap();
    assert_eq!(apply_purchase(&pool, &tenant, &bought).await.unwrap(), id);
    let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM webhook_event_obligations WHERE product_id=$1 AND event_type='right.created'")
        .bind(product.id).fetch_one(&pool).await.unwrap();
    assert_eq!(
        count, 1,
        "retry must not lose or duplicate the announcement"
    );
}

#[tokio::test]
async fn refund_arriving_before_receipt_prevents_stale_initial_grant() {
    let pool = pool().await;
    let (_, _, store_id) = seed(&pool, Store::AppStore).await;
    let sub = format!("early-refund-{}", short());
    apply_notification(
        &pool,
        &StoreNotification {
            evidence: Default::default(),
            store: Store::AppStore,
            subscription_ref: sub.clone(),
            kind: NotificationKind::Refunded,
            expires_at: None,
            live: true,
        },
    )
    .await
    .unwrap();
    assert!(apply_purchase(
        &pool,
        &format!("buyer-{}", short()),
        &purchase(Store::AppStore, &store_id, &sub, 30, true)
    )
    .await
    .is_err());
}

/// Two accounts presenting the same purchase at the same moment.
///
/// The sequential case was refused by a read before the write. Concurrently
/// there is no row yet, so `FOR UPDATE` locked nothing, both transactions saw
/// nothing, and both went on to insert. One won; the other conflicted, its
/// conditional `DO UPDATE` matched no row, and `rows_affected` was zero with no
/// error — so it committed the right it had just granted and simply had no
/// link. Two active rights for one subscription, and a refund could only ever
/// end the one that was linked.
///
/// **A multi-thread runtime, and more than one pair.** On the default
/// current-thread runtime `tokio::join!` polls the first future until it
/// finishes — the two never overlap, and this test passed against the very
/// implementation it exists to catch. Real threads and twenty pairs make the
/// interleaving happen; one pair that does not overlap proves nothing, and
/// twenty that all failed to overlap has not been seen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_accounts_racing_the_same_purchase_leave_exactly_one_right() {
    let pool = pool().await;
    let (product, _plan, store_product_id) = seed(&pool, Store::AppStore).await;

    for attempt in 0..20 {
        let first = format!("racer-a-{}", short());
        let second = format!("racer-b-{}", short());
        let subscription = format!("otid-{}", short());
        let bought = purchase(Store::AppStore, &store_product_id, &subscription, 30, true);

        let (a, b) = tokio::join!(
            apply_purchase(&pool, &first, &bought),
            apply_purchase(&pool, &second, &bought),
        );

        let winners: Vec<(&String, Uuid)> = [(&first, &a), (&second, &b)]
            .into_iter()
            .filter_map(|(tenant, outcome)| outcome.as_ref().ok().map(|id| (tenant, *id)))
            .collect();
        assert_eq!(
            winners.len(),
            1,
            "attempt {attempt}: {} of two racing replays were granted a right — \
             a:{:?} b:{:?}",
            winners.len(),
            a.as_ref().map(|_| "ok").map_err(|e| e.to_string()),
            b.as_ref().map(|_| "ok").map_err(|e| e.to_string()),
        );
        let (winner_tenant, winner_right) = winners[0];

        // The link names the winner, and nobody else.
        let linked = StoreRepository::right_for_subscription(&pool, "app-store", &subscription)
            .await
            .expect("lookup")
            .expect("the winner has no link");
        assert_eq!(linked.id, winner_right, "attempt {attempt}");
        assert_eq!(&linked.tenant_id, winner_tenant, "attempt {attempt}");

        // And the loser holds NOTHING: its grant was rolled back with its
        // transaction, so there is no second active right for this
        // subscription.
        let loser = if winner_tenant == &first {
            &second
        } else {
            &first
        };
        assert!(
            UsageRightRepository::find(&pool, loser, product.id, "live")
                .await
                .expect("lookup")
                .is_none(),
            "attempt {attempt}: the losing replay kept an active right, which a \
             refund would never reach"
        );

        // Counted from the table as well, so a future change that grants under
        // a different product still fails here.
        let rights: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM usage_rights WHERE tenant_id = ANY($1) AND product_id = $2",
        )
        .bind(vec![first.clone(), second.clone()])
        .bind(product.id)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(
            rights, 1,
            "attempt {attempt}: one subscription produced {rights} rights"
        );
    }
}

#[tokio::test]
async fn a_newer_purchase_after_a_known_expiry_restores_access_and_the_old_receipt_does_not() {
    let pool = pool().await;
    let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    // A normal expiry (the period has ended) and a grace-period expiry that the
    // store announces while the receipt still states a later end.
    for (label, old_expiry) in [
        ("expired", now - Duration::hours(1)),
        ("grace-period-expired", now + Duration::days(20)),
    ] {
        for by_notification in [false, true] {
            let (product, basic, basic_sku, premium, premium_sku) = basic_and_premium(&pool).await;
            let tenant = format!("expiry-{}", short());
            let sub = format!("sub-{}", short());
            let old = authenticated_period(
                &premium_sku,
                &sub,
                "old-premium",
                now - Duration::days(30),
                old_expiry,
            );
            apply_purchase(&pool, &tenant, &old).await.unwrap();

            let ended = apply_notification(
                &pool,
                &StoreNotification {
                    evidence: sawabona_core::services::stores::StoreEvidence {
                        event_id: Some(format!("{label}-notice")),
                        transaction_id: Some("old-premium".into()),
                        purchased_at: old.evidence.purchased_at,
                        effective_at: Some(now),
                        ..Default::default()
                    },
                    store: Store::AppStore,
                    subscription_ref: sub.clone(),
                    kind: NotificationKind::Expired,
                    expires_at: None,
                    live: true,
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(ended, Applied::Changed(_, NotificationKind::Expired)),
                "{label}: {ended:?}"
            );
            let reconciled: bool = sqlx::query_scalar(
                "SELECT history_reconciled FROM store_subscription_state WHERE subscription_ref=$1",
            )
            .bind(&sub)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!(
                reconciled,
                "{label}: a known expiry must not quarantine a complete history"
            );

            // The old receipt alone, as a purchase or as a renewal, restores nothing.
            let mut replay = old.clone();
            replay.evidence.event_id = Some(format!("{label}-replay"));
            assert!(
                apply_purchase(&pool, &tenant, &replay).await.is_err(),
                "{label}"
            );
            let renewed_old = apply_notification(
                &pool,
                &StoreNotification {
                    evidence: replay.evidence.clone(),
                    store: Store::AppStore,
                    subscription_ref: sub.clone(),
                    kind: NotificationKind::Renewed,
                    expires_at: Some(old_expiry),
                    live: true,
                },
            )
            .await
            .unwrap();
            assert_eq!(renewed_old, Applied::Nothing, "{label}");
            let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
                .await
                .unwrap()
                .unwrap();
            assert!(
                !right.is_active(),
                "{label}: the old receipt restored access"
            );

            // A genuinely newer signed payment on the same subscription restores.
            let newer = authenticated_period(
                &basic_sku,
                &sub,
                "newer-basic",
                now + Duration::minutes(1),
                now + Duration::days(31),
            );
            assert!(!newer.evidence.current_state_verified);
            if by_notification {
                let applied = apply_notification(
                    &pool,
                    &StoreNotification {
                        evidence: newer.evidence.clone(),
                        store: Store::AppStore,
                        subscription_ref: sub.clone(),
                        kind: NotificationKind::Renewed,
                        expires_at: Some(newer.expires_at),
                        live: true,
                    },
                )
                .await
                .unwrap();
                assert!(
                    matches!(applied, Applied::Changed(_, NotificationKind::Renewed)),
                    "{label}: {applied:?}"
                );
            } else {
                apply_purchase(&pool, &tenant, &newer).await.unwrap();
            }
            let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
                .await
                .unwrap()
                .unwrap();
            assert!(
                right.is_active(),
                "{label}, by notification {by_notification}"
            );
            assert_eq!(right.plan_id, basic.id, "{label}");
            assert_eq!(right.expires_at, newer.expires_at, "{label}");

            // Replaying the old premium receipt afterwards changes nothing.
            let mut late = old.clone();
            late.evidence.event_id = Some(format!("{label}-late-replay"));
            let _ = apply_purchase(&pool, &tenant, &late).await;
            let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
                .await
                .unwrap()
                .unwrap();
            assert_ne!(right.plan_id, premium.id, "{label}");
            assert_eq!(right.expires_at, newer.expires_at, "{label}");
        }
    }
}

/// A store expiry that arrives before the first receipt of the transaction it
/// ends. Stores do not promise delivery order: the grace-period expiry of a
/// transaction can reach us before its purchase does. The old receipt still
/// states a future end, and is authentic — it must not grant what the store
/// already said is over. Both delivery orders must end in the same state.
#[tokio::test]
async fn an_expiry_received_before_the_first_receipt_is_not_bypassed_by_that_receipt() {
    let pool = pool().await;
    let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    let mut finals = Vec::new();
    for expiry_first in [true, false] {
        let (product, basic, basic_sku, premium, premium_sku) = basic_and_premium(&pool).await;
        let tenant = format!("early-expiry-{}", short());
        let sub = format!("sub-{}", short());
        // Grace-period expiry: the receipt still states a later end.
        let old = authenticated_period(
            &premium_sku,
            &sub,
            "old-premium",
            now - Duration::days(30),
            now + Duration::days(20),
        );
        let expiry = |event: &str| StoreNotification {
            evidence: sawabona_core::services::stores::StoreEvidence {
                event_id: Some(event.into()),
                transaction_id: Some("old-premium".into()),
                purchased_at: old.evidence.purchased_at,
                effective_at: Some(now),
                ..Default::default()
            },
            store: Store::AppStore,
            subscription_ref: sub.clone(),
            kind: NotificationKind::Expired,
            expires_at: None,
            live: true,
        };
        let product_id = product.id;
        let active = |pool: Pool<Postgres>, tenant: String| async move {
            UsageRightRepository::find(&pool, &tenant, product_id, "live")
                .await
                .unwrap()
                .is_some_and(|right| right.is_active())
        };

        if expiry_first {
            assert_eq!(
                apply_notification(&pool, &expiry("grace-expired"))
                    .await
                    .unwrap(),
                Applied::NoRight
            );
            // The same notification again, and a second delivery under
            // another id, are harmless.
            assert_eq!(
                apply_notification(&pool, &expiry("grace-expired"))
                    .await
                    .unwrap(),
                Applied::Nothing
            );
            apply_notification(&pool, &expiry("grace-expired-again"))
                .await
                .unwrap();
            // The authentic receipt of the ended transaction grants nothing.
            assert!(
                apply_purchase(&pool, &tenant, &old).await.is_err(),
                "the receipt of an already-expired transaction granted access"
            );
            assert!(!active(pool.clone(), tenant.clone()).await);
            // Nor does it as a renewal.
            apply_notification(
                &pool,
                &StoreNotification {
                    evidence: old.evidence.clone(),
                    store: Store::AppStore,
                    subscription_ref: sub.clone(),
                    kind: NotificationKind::Renewed,
                    expires_at: Some(old.expires_at),
                    live: true,
                },
            )
            .await
            .unwrap();
            assert!(!active(pool.clone(), tenant.clone()).await);
        } else {
            apply_purchase(&pool, &tenant, &old).await.unwrap();
            assert!(active(pool.clone(), tenant.clone()).await);
            apply_notification(&pool, &expiry("grace-expired"))
                .await
                .unwrap();
            assert!(!active(pool.clone(), tenant.clone()).await);
            let mut replay = old.clone();
            replay.evidence.event_id = Some("replay".into());
            assert!(apply_purchase(&pool, &tenant, &replay).await.is_err());
            assert!(!active(pool.clone(), tenant.clone()).await);
        }
        let reconciled: bool = sqlx::query_scalar(
            "SELECT history_reconciled FROM store_subscription_state WHERE subscription_ref=$1",
        )
        .bind(&sub)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            reconciled,
            "an identified expiry must not quarantine a complete history (expiry first: {expiry_first})"
        );

        // A genuinely newer signed payment restores, in either order.
        let newer = authenticated_period(
            &basic_sku,
            &sub,
            "newer-basic",
            now + Duration::minutes(1),
            now + Duration::days(31),
        );
        apply_purchase(&pool, &tenant, &newer).await.unwrap();
        let mut late = old.clone();
        late.evidence.event_id = Some("late-replay".into());
        let _ = apply_purchase(&pool, &tenant, &late).await;
        let right = UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .unwrap()
            .unwrap();
        assert!(right.is_active(), "expiry first: {expiry_first}");
        assert_ne!(right.plan_id, premium.id);
        finals.push((
            right.plan_id == basic.id,
            right.expires_at == newer.expires_at,
        ));
    }
    assert_eq!(finals[0], finals[1], "the two delivery orders disagree");
    assert_eq!(finals[0], (true, true));
}

/// An expiry whose scope cannot be established — here it names a transaction
/// we have never seen and states no purchase time — quarantines the history
/// even when no right exists yet, as it does when one does.
#[tokio::test]
async fn an_unscoped_expiry_before_any_receipt_quarantines_the_history() {
    let pool = pool().await;
    let (_, _, sku) = seed(&pool, Store::AppStore).await;
    let sub = format!("sub-{}", short());
    let now = Utc::now();
    apply_notification(
        &pool,
        &StoreNotification {
            evidence: sawabona_core::services::stores::StoreEvidence {
                event_id: Some("unscoped-expiry".into()),
                transaction_id: Some("never-seen".into()),
                effective_at: Some(now),
                ..Default::default()
            },
            store: Store::AppStore,
            subscription_ref: sub.clone(),
            kind: NotificationKind::Expired,
            expires_at: None,
            live: true,
        },
    )
    .await
    .unwrap();
    let reconciled: bool = sqlx::query_scalar(
        "SELECT history_reconciled FROM store_subscription_state WHERE subscription_ref=$1",
    )
    .bind(&sub)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !reconciled,
        "an unscoped expiry left the history marked complete"
    );
    let receipt = authenticated_period(
        &sku,
        &sub,
        "never-seen",
        now - Duration::days(3),
        now + Duration::days(27),
    );
    assert!(apply_purchase(&pool, &format!("t-{}", short()), &receipt)
        .await
        .is_err());
}
