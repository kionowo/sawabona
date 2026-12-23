//! Provider-agnostic payment bootstrap.
//!
//! Reads `SAWABONA_PAYMENT_PROVIDERS` (comma-separated, lowercase, e.g.
//! `stripe`, `stripe,paypal`) and registers the corresponding factories.
//! A provider name in the env var that is not compiled in (its cargo
//! feature is disabled) is rejected at startup with a clear error — we do
//! not silently ignore it.
//!
//! When the env var is unset, the default is `stripe` (matching the
//! historical behavior of the binary). The framework itself remains
//! provider-agnostic; this module is the binary's wiring.

use sawabona_core::services::payments::get_provider_registry_mut;
use std::sync::Arc;
use tracing::info;

/// Names supported when compiled in. Used both for parsing the env var and
/// for the error message listing the available choices.
const ALL_PROVIDER_NAMES: &[&str] = &[
    "stripe",
    "flutterwave",
    "paypal",
    "paddle",
    "mollie",
    "pawapay",
];

/// Register every payment provider listed in `SAWABONA_PAYMENT_PROVIDERS`.
/// Returns the list of names actually registered, in order.
pub fn register_configured_providers() -> Result<Vec<&'static str>, String> {
    let raw = sawabona_core::secret_env::var("SAWABONA_PAYMENT_PROVIDERS")
        .unwrap_or_else(|_| "stripe".to_string());
    let requested: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if requested.is_empty() {
        return Err(
            "SAWABONA_PAYMENT_PROVIDERS resolved to an empty list. Set it to a \
             comma-separated provider list (e.g. \"stripe\" or \"stripe,paypal\") \
             or unset it to fall back to the default \"stripe\"."
                .to_string(),
        );
    }

    let mut registered: Vec<&'static str> = Vec::with_capacity(requested.len());
    let mut guard = get_provider_registry_mut();
    let registry: &mut sawabona_core::services::payments::registry::ProviderRegistry = &mut guard;

    for name in &requested {
        let canonical = match name.as_str() {
            "stripe" => register_stripe(registry),
            "flutterwave" => register_flutterwave(registry),
            "paypal" => register_paypal(registry),
            "paddle" => register_paddle(registry),
            "mollie" => register_mollie(registry),
            "pawapay" => register_pawapay(registry),
            other => {
                return Err(format!(
                    "Unknown payment provider {other:?} in SAWABONA_PAYMENT_PROVIDERS. \
                     Valid names: {}.",
                    ALL_PROVIDER_NAMES.join(", ")
                ));
            }
        };

        match canonical {
            Some(canonical_name) => registered.push(canonical_name),
            None => {
                return Err(format!(
                    "Provider {name:?} is not compiled into this binary. Rebuild \
                     sawabona-api with `--features {name}` (or `--features all-providers`)."
                ));
            }
        }
    }

    info!(providers = ?registered, "Payment providers registered");
    Ok(registered)
}

// Each `register_<name>` returns `Some(canonical_name)` when the
// corresponding cargo feature is enabled, `None` otherwise. The cfg-gated
// branches make the linker drop the unused factory crates entirely.

fn register_stripe(
    _registry: &mut sawabona_core::services::payments::registry::ProviderRegistry,
) -> Option<&'static str> {
    #[cfg(feature = "stripe")]
    {
        _registry.register(Arc::new(sawabona_payment_stripe::StripeProviderFactory));
        Some("stripe")
    }
    #[cfg(not(feature = "stripe"))]
    {
        None
    }
}

fn register_paddle(
    _registry: &mut sawabona_core::services::payments::registry::ProviderRegistry,
) -> Option<&'static str> {
    #[cfg(feature = "paddle")]
    {
        _registry.register(Arc::new(sawabona_payment_paddle::PaddleProviderFactory));
        Some("paddle")
    }
    #[cfg(not(feature = "paddle"))]
    {
        None
    }
}

fn register_mollie(
    _registry: &mut sawabona_core::services::payments::registry::ProviderRegistry,
) -> Option<&'static str> {
    #[cfg(feature = "mollie")]
    {
        _registry.register(Arc::new(sawabona_payment_mollie::MollieProviderFactory));
        Some("mollie")
    }
    #[cfg(not(feature = "mollie"))]
    {
        None
    }
}

fn register_pawapay(
    _registry: &mut sawabona_core::services::payments::registry::ProviderRegistry,
) -> Option<&'static str> {
    #[cfg(feature = "pawapay")]
    {
        _registry.register(Arc::new(sawabona_payment_pawapay::PawaPayProviderFactory));
        Some("pawapay")
    }
    #[cfg(not(feature = "pawapay"))]
    {
        None
    }
}

fn register_flutterwave(
    _registry: &mut sawabona_core::services::payments::registry::ProviderRegistry,
) -> Option<&'static str> {
    #[cfg(feature = "flutterwave")]
    {
        _registry.register(Arc::new(
            sawabona_payment_flutterwave::FlutterwaveProviderFactory,
        ));
        Some("flutterwave")
    }
    #[cfg(not(feature = "flutterwave"))]
    {
        None
    }
}

fn register_paypal(
    _registry: &mut sawabona_core::services::payments::registry::ProviderRegistry,
) -> Option<&'static str> {
    #[cfg(feature = "paypal")]
    {
        _registry.register(Arc::new(sawabona_payment_paypal::PayPalProviderFactory));
        Some("paypal")
    }
    #[cfg(not(feature = "paypal"))]
    {
        None
    }
}
