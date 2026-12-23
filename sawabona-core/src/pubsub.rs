//! Redis pub/sub for plan-change broadcasts (ADR-001 step 2d).
//!
//! Each consuming gateway subscribes to `plan_changed:<product_slug>:*`
//! and invalidates its in-process L1 cache when a write lands.  Sawabona
//! is a publisher only — losing a notification is non-fatal because each
//! gateway also runs an L1 TTL fallback (5 min default).

use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use tracing::warn;

/// Redis publisher for `plan_changed:*` events.
///
/// Constructed once at startup from the same Redis URL used elsewhere
/// (challenge storage).  The struct is `Clone` so handlers can move it
/// into async tasks cheaply.
#[derive(Clone)]
pub struct PlanPubSub {
    conn: ConnectionManager,
}

impl PlanPubSub {
    pub async fn new(url: &str) -> Result<Self, redis::RedisError> {
        let client = redis::Client::open(url)?;
        let conn = ConnectionManager::new(client).await?;
        Ok(Self { conn })
    }

    /// Build the canonical channel name.  Subscribers typically pattern-
    /// match `plan_changed:<product>:*` to invalidate everything for a
    /// product, or `plan_changed:*:*` for global.
    pub fn channel(product_slug: &str, plan_slug: &str) -> String {
        format!("plan_changed:{product_slug}:{plan_slug}")
    }

    /// Publish a `plan_changed` event.  Best-effort: failures are logged
    /// but never propagated — TTL fallback covers correctness.
    pub async fn publish_plan_changed(&self, product_slug: &str, plan_slug: &str) {
        let channel = Self::channel(product_slug, plan_slug);
        let payload = serde_json::json!({
            "product_slug": product_slug,
            "plan_slug": plan_slug,
        })
        .to_string();

        let mut conn = self.conn.clone();
        if let Err(e) = conn.publish::<_, _, i64>(&channel, payload).await {
            warn!(channel, error = ?e, "plan_changed publish failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_format() {
        assert_eq!(
            PlanPubSub::channel("widget", "harmony"),
            "plan_changed:widget:harmony"
        );
    }
}
