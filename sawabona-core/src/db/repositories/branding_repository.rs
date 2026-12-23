//! Whose name is on what an ISV's customers see.
//!
//! An ISV reselling through this engine had our vocabulary in front of their
//! own customers and no way to change it. Two things in particular:
//!
//! - every licence key they issued began `saw_`, and a licence key is pasted
//!   into their product, by their customer, under their brand;
//! - the billing portal the engine builds **on their own payment account** was
//!   headed with a sentence we chose.
//!
//! Both are ours appearing in their house. This is where they say otherwise.
//!
//! Every column is optional and absent means "use the engine's default" — so a
//! deployment that never writes a row behaves exactly as it did before this
//! table existed. Nothing here is a secret and nothing is customer data: it is
//! the ISV's own public identity.
//!
//! **The engine stores and applies it; it does not decide who may have it.**
//! Whether a plan includes white-labelling is commercial policy and belongs to
//! the gateway in front — a self-hosted engine has no gateway and no such
//! condition.

use crate::error::Result;
use crate::key_generation::LicenseKeyConfig;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

/// One ISV's public identity, as this engine will use it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TenantBranding {
    /// Leads every licence key this tenant issues, in place of the engine's
    /// own. `acme_widgets-inc_wid_live_…` rather than `saw_…`.
    pub key_prefix: Option<String>,
    /// The name their customers know them by. Heads the billing portal.
    pub display_name: Option<String>,
    /// Where their customers write. Never ours: an ISV's customer who reaches
    /// us has been sent to the wrong company.
    pub support_email: Option<String>,
    pub logo_url: Option<String>,
    /// `#RRGGBB`.
    pub primary_color: Option<String>,
}

impl TenantBranding {
    /// True when nothing has been said — the engine's own defaults apply.
    pub fn is_empty(&self) -> bool {
        self == &TenantBranding::default()
    }
}

/// What a key prefix may be: the same charset a key segment allows, because it
/// becomes one. A prefix carrying `_` would split the key into seven parts and
/// every parser counting six would read the wrong segment as the tenant.
pub fn is_valid_key_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= 16
        && prefix
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// This tenant's identity, or an empty one where they have said nothing.
///
/// Never an error for "no row": the absence of branding is the normal state,
/// and a caller forced to distinguish it from a failure would get it wrong on
/// the path that mints a key.
pub async fn get_tenant_branding<'e, E>(executor: E, tenant: &str) -> Result<TenantBranding>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        "SELECT key_prefix, display_name, support_email, logo_url, primary_color \
         FROM tenant_branding WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(executor)
    .await?;

    Ok(match row {
        None => TenantBranding::default(),
        Some(r) => TenantBranding {
            key_prefix: r.try_get("key_prefix")?,
            display_name: r.try_get("display_name")?,
            support_email: r.try_get("support_email")?,
            logo_url: r.try_get("logo_url")?,
            primary_color: r.try_get("primary_color")?,
        },
    })
}

/// Replace this tenant's identity with what is given.
///
/// A REPLACEMENT, not a merge: clearing a field is something an ISV must be
/// able to do, and a merge makes "remove my logo" impossible to express.
pub async fn set_tenant_branding(
    pool: &PgPool,
    tenant: &str,
    branding: &TenantBranding,
) -> Result<()> {
    if let Some(prefix) = branding.key_prefix.as_deref() {
        if !is_valid_key_prefix(prefix) {
            return Err(crate::error::Error::ValidationError(format!(
                "key_prefix {prefix:?} must be 1-16 characters of a-z, 0-9 or '-' — \
                 it becomes a segment of every licence key, and a segment \
                 carrying '_' would split the key into seven parts"
            )));
        }
    }
    sqlx::query(
        "INSERT INTO tenant_branding \
             (tenant_id, key_prefix, display_name, support_email, logo_url, primary_color) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             key_prefix = $2, display_name = $3, support_email = $4, \
             logo_url = $5, primary_color = $6, updated_at = NOW()",
    )
    .bind(tenant)
    .bind(&branding.key_prefix)
    .bind(&branding.display_name)
    .bind(&branding.support_email)
    .bind(&branding.logo_url)
    .bind(&branding.primary_color)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forget a tenant's identity. Their keys go back to the engine's prefix.
pub async fn clear_tenant_branding(pool: &PgPool, tenant: &str) -> Result<bool> {
    let r = sqlx::query("DELETE FROM tenant_branding WHERE tenant_id = $1")
        .bind(tenant)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() > 0)
}

/// The key configuration to mint with for `tenant`.
///
/// The engine's own, with the tenant's prefix substituted where they have one.
/// Every mint site calls this instead of reading the config directly — a site
/// that forgot would issue a key under our brand from an ISV's own product,
/// and nothing about the key would say which site produced it.
///
/// A database that cannot be read yields the engine's config unchanged: a
/// licence that is minted with the wrong prefix is recoverable, and one that is
/// not minted at all is a customer who paid and got nothing.
pub async fn key_config_for_tenant(
    pool: &PgPool,
    base: &LicenseKeyConfig,
    tenant: Option<&str>,
) -> LicenseKeyConfig {
    let Some(tenant) = tenant else {
        return base.clone();
    };
    let branding = match get_tenant_branding(pool, tenant).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                "Could not read tenant {}'s branding, minting with the engine's \
                 own prefix: {}",
                tenant,
                e
            );
            return base.clone();
        }
    };
    with_tenant_prefix(base, branding)
}

/// [`key_config_for_tenant`] inside a caller's transaction.
///
/// A failed read is returned rather than replaced by the engine's prefix:
/// inside a transaction the failure has already aborted it, so nothing written
/// after it could commit anyway.
pub async fn key_config_for_tenant_in<'e, E>(
    executor: E,
    base: &LicenseKeyConfig,
    tenant: Option<&str>,
) -> Result<LicenseKeyConfig>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let Some(tenant) = tenant else {
        return Ok(base.clone());
    };
    Ok(with_tenant_prefix(
        base,
        get_tenant_branding(executor, tenant).await?,
    ))
}

/// The engine's key configuration with the tenant's prefix, where it has a valid one.
fn with_tenant_prefix(base: &LicenseKeyConfig, branding: TenantBranding) -> LicenseKeyConfig {
    match branding.key_prefix {
        Some(prefix) if is_valid_key_prefix(&prefix) => LicenseKeyConfig {
            prefix,
            ..base.clone()
        },
        _ => base.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_may_not_carry_the_separator() {
        // The whole reason the charset is narrow: six segments, split on '_'.
        assert!(!is_valid_key_prefix("acme_widgets"));
        assert!(is_valid_key_prefix("acme-widgets"));
    }

    #[test]
    fn a_prefix_is_lowercase_and_short() {
        assert!(is_valid_key_prefix("acme"));
        assert!(is_valid_key_prefix("a1"));
        assert!(!is_valid_key_prefix(""));
        assert!(!is_valid_key_prefix("ACME"));
        assert!(!is_valid_key_prefix("acme widgets"));
        assert!(!is_valid_key_prefix("seventeen-chars-x"));
    }

    #[test]
    fn saying_nothing_is_the_normal_state() {
        assert!(TenantBranding::default().is_empty());
        assert!(!TenantBranding {
            key_prefix: Some("acme".into()),
            ..Default::default()
        }
        .is_empty());
    }
}
